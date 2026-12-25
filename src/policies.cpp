// Firewall policies, among them the one that keeps a client off the internet. They are changed through UniFi's official
// API, which has other ids for them than the console's own interface, and takes a policy only as a whole: what is left
// out of one makes it match more traffic than before. So each is read in both right before it is changed, everything
// nobody has touched is sent back word for word, and one that the official API doesn't know completely isn't edited.
#include <map>
#include <set>
#include <tuple>

#include "rules.h"
#include "send.h"

namespace net {

using namespace sending;

namespace {
const std::string kPolicies = V + "firewall-policies";

const Zone* outside(const Net& n) {
  for (const Zone& z : n.zones)
    if (z.key == "external") return &z;
  return nullptr;
}
const Zone* zoneOf(const Net& n, const Client& c) {
  for (const Zone& z : n.zones)
    if (std::find(z.networks.begin(), z.networks.end(), c.networkId) != z.networks.end()) return &z;
  return nullptr;
}
bool samePair(const Policy& a, const Policy& b) { return a.from.zoneId == b.from.zoneId && a.to.zoneId == b.to.zoneId; }

/** What is known, with the policies as they are now. */
Net with(const Net& n, const fc::JsonDoc& policies) {
  Net fresh = n;
  read::policies(listIn(policies), fresh);
  fresh.index();
  return fresh;
}
/** Whether two readings of a policy say the same, apart from its place and what can be switched here. */
bool alike(const Policy& a, const Policy& b) {
  auto all = [](const Policy& p) { return std::tie(p.name, p.action, p.protocol, p.protocolNot, p.ip, p.states, p.schedule, p.icmp, p.ipsec, p.answers, p.from, p.to); };
  return all(a) == all(b);
}
struct Found {
  Doc list, one;   // every policy as the console's own interface has them, and this one as the official API does
  std::string id;  // there
  Net now;         // what is known, with that list
};
/**
 * The same policy in the official API, which has other ids for them: it goes by name and zones, and by its place where
 * several share those. All of it is read afresh, and if the policy isn't what the person was shown, nothing is done.
 */
Found find(Source& s, const std::string& at, const Net& n, const Policy& p) {
  Found f{fetch(s, kPolicies)};
  const Net& fresh = f.now = with(n, *f.list);
  const Policy* q = fresh.policy(p.id);
  if (!q) throw Stop{"The policy is no longer on the console."};
  if (!alike(*q, p)) throw Stop{changedSince("The policy")};
  const Zone *a = n.zone(p.from.zoneId), *b = n.zone(p.to.zoneId);
  std::vector<std::pair<std::string, int>> hits;  // id and place
  for (int from = 0; a && b;) {
    const Doc d = fetch(s, at + "firewall/policies?limit=200&offset=" + std::to_string(from));
    const fc::Json list = d->root()["data"];
    for (fc::Json x : list)
      if (x["name"].view() == p.name && x["source"]["zoneId"].view() == a->ext && x["destination"]["zoneId"].view() == b->ext) hits.push_back({x["id"].str(), x["index"].i(-1)});
    from += static_cast<int>(list.size());
    if (!list.size() || from >= d->root()["totalCount"].i()) break;
  }
  // With one of several missing over there, the one that is left could be another than this.
  if (std::count_if(fresh.policies.begin(), fresh.policies.end(), [&](const Policy& x) { return x.name == p.name && samePair(x, p); }) != static_cast<ptrdiff_t>(hits.size()))
    throw Stop{"This policy can't be identified in the official API."};
  if (hits.size() > 1) {
    // A place only says which one it is as long as nobody moves them between the two readings.
    if (byId(*fetch(s, kPolicies), p.id)["index"].i(-1) != q->index) throw Stop{"The policies are being changed on the console right now. Try again."};
    std::erase_if(hits, [&](const auto& h) { return h.second != q->index; });
  }
  if (hits.size() != 1) throw Stop{"This policy can't be identified in the official API."};
  f.id = hits[0].first;
  f.one = fetch(s, at + "firewall/policies/" + f.id);
  const fc::Json o = f.one->root();
  if (o["name"].view() != p.name || o["action"]["type"].view() != q->action || o["enabled"].flag() != q->on) throw Stop{"This policy can't be identified in the official API."};
  return f;
}
std::string stranded(const Net& n, const Change& c);
/** Stops a change that would keep this PC from the console, by the policies as they are there right now. Those that were shown can be some minutes old. */
void notStranded(const Net& now, const Change& c) {
  if (const std::string no = stranded(now, c); !no.empty()) throw Stop{no};
}
/** What no edit is meant to change: everything but the counters, and what is named. */
Matters allBut(std::set<std::string_view> changed) {
  return [changed = std::move(changed)](std::string_view k) { return k != "hits" && k != "last_hit" && k != "index" && !changed.count(k); };
}
std::string sideEffectsOf(Source& s, const Found& f, const std::string& id, const Matters& matters) {
  return sideEffects(s, kPolicies, "policy", byId(*f.list, id), [&](const fc::JsonDoc& d) { return byId(d, id); }, matters);
}

/** Enables or disables a policy. `id` becomes its id in the official API. */
Outcome toggle(Source& s, const std::string& at, const Net& n, const Policy& p, bool on, std::string& id) {
  const Found f = find(s, at, n, p);
  id = f.id;
  if (f.one->root()["enabled"].flag() == on) return {Outcome::Already, ""};
  notStranded(f.now, {Change::Policy, p.id, 0, on});
  Outcome o = answered(s.send(fc::HttpsWriter::Put, at + "firewall/policies/" + id, enabled(f.one->root(), on)));
  if (o.how == Outcome::Done) o.text = sideEffectsOf(s, f, p.id, allBut({"enabled"}));
  return o;
}

// ---- their order ----------------------------------------------------------------------------------
/** The ids of the person's policies for two zones, in their order: those before the built-in ones, and those after them. */
struct Order {
  std::string path;
  std::vector<std::string> before, after;
  std::string text() const {
    fc::JsonOut b;
    b.obj().obj("orderedFirewallPolicyIds");
    for (const auto* list : {&before, &after}) {
      b.arr(list == &before ? "beforeSystemDefined" : "afterSystemDefined");
      for (const std::string& id : *list) b.s({}, id);
      b.end();
    }
    return b.end().end().take();
  }
};
std::string orderPath(const std::string& at, const Net& n, const Policy& like) {
  return at + "firewall/policies/ordering?sourceFirewallZoneId=" + n.zone(like.from.zoneId)->ext + "&destinationFirewallZoneId=" + n.zone(like.to.zoneId)->ext;
}
Order orderAt(Source& s, const std::string& path) {
  const Doc d = fetch(s, path);
  const fc::Json now = d->root()["orderedFirewallPolicyIds"];
  return {path, now["beforeSystemDefined"].strings(), now["afterSystemDefined"].strings()};
}

/** For one that stops traffic, and for one that lets it through. */
constexpr const char *kLate = "The policy couldn't be moved to the top of the list. An earlier policy may still allow some traffic.",
                     *kLateToo = "The policy couldn't be moved to the top of the list. An earlier policy may still block this traffic.";
/** Moves a policy in front of the person's others for the same two zones, which stay in their order. `like` has those zones, and what it does. */
Outcome first(Source& s, const std::string& at, const Net& n, const Policy& like, const std::string& id) {
  const char* const late = like.action == "ALLOW" ? kLateToo : kLate;
  Outcome o{Outcome::Failed, late};
  if (id.empty()) return o;
  try {
    for (bool sent = false;; sent = true) {
      Order now = orderAt(s, orderPath(at, n, like));
      if (!now.before.empty() && now.before[0] == id) return {sent ? Outcome::Done : Outcome::Already, "", true};
      if (sent) return {Outcome::Failed, late};  // whatever the answer was, this second look tells what came of it
      std::erase(now.before, id), std::erase(now.after, id);
      now.before.insert(now.before.begin(), id);
      o = answered(s.send(fc::HttpsWriter::Put, now.path, now.text()));
      if (o.how != Outcome::Done) o.text = late;
    }
  } catch (const Stop&) {
  }
  return o;
}
/** Enables a policy that is there already, and puts it first. */
Outcome revive(Source& s, const std::string& at, const Net& n, const Policy& p) {
  std::string id;
  const Outcome o = toggle(s, at, n, p, true, id);
  if (o.how != Outcome::Done && o.how != Outcome::Already) return o;
  const Outcome m = first(s, at, n, p, id);
  return o.how == Outcome::Already ? m : Outcome{Outcome::Done, m.text.empty() ? o.text : m.text, m.top};
}

/**
 * The person's policies that a policy can change places with, in their order: those for the same two zones on the same
 * side of the built-in ones. It is one of them.
 */
std::vector<const Policy*> neighboursOf(const Net& n, const Policy& p) {
  std::vector<const Policy*> v;
  bool mine = false;
  for (const Policy* x : between(n, p.from.zoneId, p.to.zoneId)) {
    if (x->builtin) {
      if (mine) break;
      v.clear();
      continue;
    }
    v.push_back(x), mine |= x->id == p.id;
  }
  return mine ? v : std::vector<const Policy*>();
}
constexpr const char* kReordered = "The order of these policies has been changed on the console in the meantime. Check it and try again.";
/** Puts a policy right behind another one, or in front of the others. */
Outcome move(Source& s, const std::string& at, const Net& n, const Change& c) {
  const Net now = with(n, *fetch(s, kPolicies));
  const Policy *shown = n.policy(c.id), *p = now.policy(c.id);
  if (!p) throw Stop{"The policy is no longer on the console."};
  if (p->on != shown->on) throw Stop{changedSince("The policy")};
  const auto were = neighboursOf(n, *shown), are = neighboursOf(now, *p);
  if (present(now, c) == c.text) return {Outcome::Already, ""};
  const Policy* other_ = c.text.empty() ? nullptr : n.policy(c.text);
  if (!std::equal(were.begin(), were.end(), are.begin(), are.end(), [](const Policy* a, const Policy* b) { return a->id == b->id; }) || (!other_ && !c.text.empty())) throw Stop{kReordered};
  notStranded(now, c);
  const std::string id = find(s, at, n, *shown).id, behind = other_ ? find(s, at, n, *other_).id : "";
  Order o = orderAt(s, orderPath(at, n, *p));
  std::vector<std::string>& list = std::find(o.after.begin(), o.after.end(), id) != o.after.end() ? o.after : o.before;
  // The two ways to read them have to agree on how many there are, or one would be put somewhere else than it was shown.
  constexpr const char* other = "The official API lists these policies in another order. Move the policy in UniFi.";
  if (list.size() != are.size() || std::erase(list, id) != 1) throw Stop{other};
  auto to = list.begin();
  if (!behind.empty() && (to = std::find(list.begin(), list.end(), behind)) == list.end()) throw Stop{other};
  list.insert(behind.empty() ? to : to + 1, id);
  return answered(s.send(fc::HttpsWriter::Put, o.path, o.text()));
}

// ---- one in the official API's words --------------------------------------------------------------
void side(fc::JsonOut& b, const Net& n, const char* key, Match m) {
  b.obj(key).s("zoneId", n.zone(m.zoneId)->ext);
  if (m.what == Match::Any && !m.macs.empty()) m.what = Match::Macs, m.values = std::move(m.macs), m.macs.clear();
  if (m.what != Match::Any || !m.ports.empty()) {
    b.obj("trafficFilter");
    auto list = [&](const char* type, const char* filter, const char* of) { b.s("type", type).obj(filter).arr(of); };
    switch (m.what) {
      case Match::Macs:
      case Match::Clients:
        list("MAC_ADDRESS", "macAddressFilter", "macAddresses");
        for (const std::string& v : m.values) b.s({}, v);
        b.end().end();
        break;
      case Match::Ips:
        b.s("type", "IP_ADDRESS").obj("ipAddressFilter").s("type", "IP_ADDRESSES").b("matchOpposite", m.not_).arr("items");
        for (const std::string& v : m.values) {
          if (const size_t dash = v.find('-'); dash != std::string::npos) b.obj().s("type", "IP_ADDRESS_RANGE").s("start", fc::trim(v.substr(0, dash))).s("stop", fc::trim(v.substr(dash + 1))).end();
          else b.obj().s("type", v.find('/') == std::string::npos ? "IP_ADDRESS" : "SUBNET").s("value", v).end();
        }
        b.end().end();
        break;
      case Match::Networks:
        list("NETWORK", "networkFilter", "networkIds");
        for (const std::string& v : m.values) b.s({}, n.network(v)->ext);
        b.end().b("matchOpposite", m.not_).end();
        break;
      case Match::Regions:
        list("REGION", "regionFilter", "regions");
        for (const std::string& v : m.values) b.s({}, v);
        b.end().end();
        break;
      case Match::Domains:
        b.s("type", "DOMAIN").obj("domainFilter").s("type", "DOMAINS").arr("domains");
        for (const std::string& v : m.values) b.s({}, v);
        b.end().end();
        break;
      case Match::Apps:
        list("APPLICATION", "applicationFilter", "applicationIds");
        for (const std::string& v : m.values) b.raw({}, v);
        b.end().end();
        break;
      case Match::AppKinds:
        list("APPLICATION_CATEGORY", "applicationCategoryFilter", "applicationCategoryIds");
        for (const std::string& v : m.values) b.raw({}, v);
        b.end().end();
        break;
      default: b.s("type", "PORT");
    }
    if (!m.macs.empty() && (m.what == Match::Ips || m.what == Match::Networks)) b.s("macAddressFilter", m.macs[0]);
    if (!m.ports.empty()) {
      b.obj("portFilter").s("type", "PORTS").b("matchOpposite", m.portsNot).arr("items");
      for (const auto& [from, to] : portsIn(m.ports)) {
        if (from == to) b.obj().s("type", "PORT_NUMBER").n("value", from).end();
        else b.obj().s("type", "PORT_NUMBER_RANGE").n("start", from).n("stop", to).end();
      }
      b.end().end();
    }
    b.end();
  }
  b.end();
}
void action(fc::JsonOut& b, const Policy& p) {
  b.obj("action").s("type", p.action);
  if (p.action == "ALLOW") b.b("allowReturnTraffic", p.answers);
  b.end();
}
/** `own`: how the official API has the protocol already, if that stays. It can say more about it than is known here. */
void scope(fc::JsonOut& b, const Policy& p, fc::Json own = {}) {
  b.obj("ipProtocolScope").s("ipVersion", p.ip == "IPV4" ? "IPV4" : p.ip == "IPV6" ? "IPV6" : "IPV4_AND_IPV6");
  if (own) {
    copy(b, "protocolFilter", own);
    b.end();
    return;
  }
  if (p.protocol == "tcp_udp") b.obj("protocolFilter").s("type", "PRESET").obj("preset").s("name", "TCP_UDP").end().end();
  else if (!p.protocol.empty() && p.protocol.find_first_not_of("0123456789") == std::string::npos) b.obj("protocolFilter").s("type", "PROTOCOL_NUMBER").n("protocolNumber", atoi(p.protocol.c_str())).b("matchOpposite", p.protocolNot).end();
  else if (p.protocol != "all") b.obj("protocolFilter").s("type", "NAMED_PROTOCOL").obj("protocol").s("name", fc::upper(p.protocol)).end().b("matchOpposite", p.protocolNot).end();
  b.end();
}
void states(fc::JsonOut& b, const Policy& p) {
  if (p.states.empty()) return;
  b.arr("connectionStateFilter");
  for (const std::string& s : fc::split(p.states, ',')) b.s({}, s);
  b.end();
}
void schedule(fc::JsonOut& b, const Hours& h) {
  if (h.always()) return;
  static const char* const days[] = {"MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY", "SUNDAY"};
  b.obj("schedule").s("mode", h.days == 127 ? "EVERY_DAY" : "EVERY_WEEK");
  if (h.days != 127) {
    b.arr("repeatOnDays");
    for (int i = 0; i < 7; i++)
      if (h.days >> i & 1) b.s({}, days[i]);
    b.end();
  }
  const auto clock = [](int m) { return fc::fmt("%02d:%02d", m / 60 % 24, m % 60); };
  if (h.from != h.until) b.obj("timeFilter").s("startTime", clock(h.from)).s("stopTime", clock(h.until)).end();
  b.end();
}
/** A new one. */
std::string inFull(const Net& n, const Policy& p) {
  fc::JsonOut b;
  b.obj().b("enabled", p.on).s("name", p.name);
  if (!p.note.empty()) b.s("description", p.note);
  action(b, p);
  side(b, n, "source", p.from), side(b, n, "destination", p.to);
  scope(b, p), states(b, p);
  b.b("loggingEnabled", p.log).b("reportFlowEnabled", p.reports);
  schedule(b, p.hours);
  return b.end().take();
}
bool sameProtocol(const Policy& a, const Policy& b) { return a.protocol == b.protocol && a.protocolNot == b.protocolNot && a.icmp == b.icmp; }
bool sameScope(const Policy& a, const Policy& b) { return sameProtocol(a, b) && a.ip == b.ip; }
bool sameAction(const Policy& a, const Policy& b) { return a.action == b.action && (a.action != "ALLOW" || a.answers == b.answers); }
/** One that is there already: `own` is what the official API says about it, and only what is different is written anew. */
std::string rewritten(const Net& n, fc::Json own, const Policy& was, const Policy& is) {
  fc::JsonOut b;
  b.obj();
  bool noted = false;
  for (fc::Json c : own) {
    const std::string_view k = c.key();
    if (k == "id" || k == "index" || k == "metadata" || (k == "schedule" && was.hours != is.hours) || (k == "connectionStateFilter" && was.states != is.states)) continue;
    if (k == "name") b.s("name", is.name);
    else if (k == "action" && !sameAction(was, is)) action(b, is);
    else if (k == "source" && was.from != is.from) side(b, n, "source", is.from);
    else if (k == "destination" && was.to != is.to) side(b, n, "destination", is.to);
    else if (k == "ipProtocolScope" && !sameScope(was, is)) scope(b, is, sameProtocol(was, is) ? c["protocolFilter"] : fc::Json());
    else if (k == "description" && was.note != is.note) {
      if (!is.note.empty()) b.s("description", is.note);
    } else copy(b, k, c);
    noted |= k == "description";
  }
  if (!noted && !is.note.empty()) b.s("description", is.note);
  if (was.states != is.states) states(b, is);
  if (was.hours != is.hours) schedule(b, is.hours);
  return b.end().take();
}
/** What the edit is about, by the names in the console's own interface. */
std::set<std::string_view> changesIn(const Policy& was, const Policy& is) {
  std::set<std::string_view> v;
  if (was.name != is.name) v.insert("name");
  if (was.note != is.note) v.insert("description");
  if (!sameAction(was, is)) v.insert({"action", "create_allow_respond"});
  if (was.from != is.from) v.insert("source");
  if (was.to != is.to) v.insert("destination");
  if (!sameScope(was, is)) v.insert({"protocol", "ip_version", "match_opposite_protocol", "icmp_typename", "icmp_v6_typename"});
  if (was.states != is.states) v.insert({"connection_state_type", "connection_states"});
  if (was.hours != is.hours) v.insert("schedule");
  return v;
}
/** Whether the official API has words for one end. It has none for "all except" these countries, or for more than one hardware address besides a network. */
bool expressible(const Match& m) {
  const bool alone = m.what == Match::Ips || m.what == Match::Networks;
  return m.what == Match::Other || ((alone || !m.not_) && (m.what == Match::Any || m.macs.size() <= (alone ? 1u : 0u)));
}
constexpr const char* kPartly = "The official API doesn't know every condition of this policy, and an edit could lose one. Edit it in UniFi.";
/** Whether the official API knows every condition of a policy that the console's own interface shows. What it doesn't know would be lost. */
bool whole(fc::Json o, const Policy& p) {
  auto end = [](fc::Json s, const Match& m) {
    const fc::Json f = s["trafficFilter"];
    const std::string_view type = f["type"].view();
    if (static_cast<bool>(f["portFilter"]) != !m.ports.empty()) return false;
    const bool mac = static_cast<bool>(f["macAddressFilter"]);
    if (!expressible(m)) return false;
    switch (m.what) {
      case Match::Any: return m.macs.empty() ? type.empty() || type == "PORT" : type == "MAC_ADDRESS" && f["macAddressFilter"]["macAddresses"].size() == m.macs.size();
      case Match::Clients:
      case Match::Macs: return type == "MAC_ADDRESS" && f["macAddressFilter"]["macAddresses"].size() == m.values.size();
      case Match::Ips: return type == "IP_ADDRESS" && f["ipAddressFilter"]["items"].size() == m.values.size() && f["ipAddressFilter"]["matchOpposite"].flag() == m.not_ && mac != m.macs.empty();
      case Match::Networks: return type == "NETWORK" && f["networkFilter"]["networkIds"].size() == m.values.size() && f["networkFilter"]["matchOpposite"].flag() == m.not_ && mac != m.macs.empty();
      case Match::Domains: return type == "DOMAIN" && f["domainFilter"]["domains"].size() == m.values.size();
      case Match::Apps: return type == "APPLICATION" && f["applicationFilter"]["applicationIds"].size() == m.values.size();
      case Match::AppKinds: return type == "APPLICATION_CATEGORY" && f["applicationCategoryFilter"]["applicationCategoryIds"].size() == m.values.size();
      case Match::Regions: return type == "REGION" && f["regionFilter"]["regions"].size() == m.values.size();
      default: return !type.empty() && type != "PORT";
    }
  };
  const fc::Json scope = o["ipProtocolScope"], protocol = scope["protocolFilter"];
  const std::string version = p.ip == "IPV4" ? "IPV4" : p.ip == "IPV6" ? "IPV6" : "IPV4_AND_IPV6";
  std::vector<std::string> states = o["connectionStateFilter"].strings();
  if (states.size() == 4) states.clear();  // all there are
  return end(o["source"], p.from) && end(o["destination"], p.to) && scope["ipVersion"].view() == version && static_cast<bool>(protocol) == (p.protocol != "all") &&
         static_cast<bool>(protocol["protocol"]["typenameFilter"]) == !p.icmp.empty() && protocol["matchOpposite"].flag() == p.protocolNot &&
         fc::join(states, ",").size() == p.states.size() && static_cast<bool>(o["ipsecFilter"]) == (p.ipsec != Policy::Either) && static_cast<bool>(o["schedule"]) == !p.schedule.empty() &&
         (p.action != "ALLOW" || o["action"]["allowReturnTraffic"].flag() == p.answers);
}

/** Creates a policy in front of the person's others for its two zones. */
Outcome create(Source& s, const std::string& at, const Net& n, Policy p) {
  p.note = kMade, p.reports = true;
  const fc::HttpReply reply = s.send(fc::HttpsWriter::Post, at + "firewall/policies", inFull(n, p));
  if (!reply.done()) return answered(reply);
  const Outcome m = first(s, at, n, p, fc::JsonDoc(reply.body).root()["id"].str());
  return {Outcome::Done, m.text, m.top};
}
/** What one end matches, in one form: the console has several for one and the same address, and may give a list back in another order. */
Match plain(Match m) {
  if (m.what == Match::Any && !m.macs.empty()) m.what = Match::Macs, m.values = std::move(m.macs), m.macs.clear();
  if (m.what == Match::Clients) m.what = Match::Macs;
  for (std::string& v : m.values) v = m.what == Match::Networks ? v : m.what == Match::Ips ? canonical(v) : fc::lower(v);
  std::sort(m.values.begin(), m.values.end());
  std::erase(m.ports, ' ');
  if (auto v = portsIn(m.ports); !v.empty()) {
    std::sort(v.begin(), v.end());
    m.ports.clear();
    for (const auto& [from, to] : v) m.ports += std::to_string(from) + "-" + std::to_string(to) + ",";
  }
  return m;
}
constexpr const char* kTaken = "A policy with this name already exists. Check it on the Firewall page.";
/** One of Linkglass's with the same name between the same zones. It said the same when it was made. */
const Policy* namesakeOf(const Net& n, const Policy& r) {
  for (const Policy& p : n.policies)
    if (!p.builtin && p.name == r.name && p.action == r.action && samePair(p, r)) return &p;
  return nullptr;
}
/** Whether it comes before every other policy somebody made for its two zones. */
bool leads(const Net& n, const Policy& p) {
  for (const Policy& x : n.policies)
    if (!x.builtin && samePair(x, p)) return x.id == p.id;
  return false;
}
/** What makes a policy what it is, in one form. */
auto saysOf(const Policy& p) { return std::tuple(p.action, p.protocol, p.protocolNot, p.ip, p.states, p.schedule, p.icmp, p.ipsec, plain(p.from), plain(p.to)); }
/** The same, with its name and what somebody wrote about it. */
bool same(const Policy& a, const Policy& b) { return a.name == b.name && a.note == b.note && saysOf(a) == saysOf(b) && (a.action != "ALLOW" || a.answers == b.answers); }

/** The policy that keeps a client off the internet. */
Policy withoutInternet(const Net& n, const Client& k) {
  Policy p;
  p.name = std::string(kBlock) + nameOf(k) + " (" + k.mac + ")", p.action = "BLOCK", p.protocol = "all", p.ip = "BOTH";
  p.from.zoneId = zoneOf(n, k)->id, p.from.what = Match::Macs, p.from.values = {k.mac}, p.to.zoneId = outside(n)->id;
  return p;
}
constexpr const char* kEdited = "The policy that blocks this client has been edited. Change it on the Firewall page.";
/** Whether a policy still is what Linkglass makes: about one address, and all of its traffic at any time. Otherwise it has become somebody's own. */
bool untouched(const Policy& p, const std::string& mac) {
  const bool any = p.from.what == Match::Any;
  if (!any && ((p.from.what != Match::Macs && p.from.what != Match::Clients) || !p.from.macs.empty())) return false;
  const std::vector<std::string>& v = any ? p.from.macs : p.from.values;
  if (v.size() != 1 || fc::lower(v[0]) != mac || p.from.not_ || !p.from.ports.empty()) return false;
  Policy rest = p;
  rest.on = true, rest.from = {};
  return catchesAll(rest) && p.ip != "IPV4";
}
/** Whether one of Linkglass's policies is what keeps a client off the internet. One before it can let the client through. */
bool decides(const Net& n, const Policy& p, const std::string& mac) {
  const Trial t = tryConnection(n, {End::Client, mac}, {End::Internet}, "tcp", 443);
  return p.on && (t.answer == Trial::Unknown || t.decided == p.id);
}

/** Saves a policy from the editor. */
Outcome edit(Source& s, const std::string& at, const Net& n, const Change& c) {
  const Policy& is = *c.rule;
  if (!c.before) {  // an earlier try may have created it already, if only the answer to that got lost
    const Net now = with(n, *fetch(s, kPolicies));
    if (std::any_of(now.policies.begin(), now.policies.end(), [&](const Policy& p) { return !p.builtin && samePair(p, is) && same(p, is); })) return {Outcome::Already, ""};
    notStranded(now, c);
    return answered(s.send(fc::HttpsWriter::Post, at + "firewall/policies", inFull(n, is)));
  }
  const Policy& was = *c.before;
  const Found f = find(s, at, n, was);
  if (f.now.policy(was.id)->on != was.on) throw Stop{changedSince("The policy")};
  const fc::Json own = f.one->root();
  if (const std::string_view origin = own["metadata"]["origin"].view(); !origin.empty() && origin != "USER_DEFINED") throw Stop{"The console manages this policy itself. It can't be edited."};
  if (!whole(own, was)) throw Stop{kPartly};
  const auto changed = changesIn(was, is);
  if (changed.empty()) return {Outcome::Already, ""};
  notStranded(f.now, c);
  Outcome o = answered(s.send(fc::HttpsWriter::Put, at + "firewall/policies/" + f.id, rewritten(n, own, was, is)));
  if (o.how == Outcome::Done) o.text = sideEffectsOf(s, f, was.id, allBut(changed));
  return o;
}
}  // namespace

// ---- which ones Linkglass made --------------------------------------------------------------------
/** Without the mark that Linkglass puts at the end of a name. */
static std::string unmarked(const std::string& s) {
  const size_t k = s.size() - std::min(s.size(), kOwn.size());
  return k && s.compare(k, std::string::npos, kOwn) == 0 ? s.substr(0, k) : s;
}
bool ours(const Policy& p) { return !p.builtin && (p.note == kMade || !blockedIn(p.name).empty() || unmarked(p.name) != p.name); }
const Policy* twinOf(const Net& n, const Policy& r) {
  const Policy* found = nullptr;
  for (const Policy& p : n.policies)
    if (ours(p) && samePair(p, r) && saysOf(p) == saysOf(r) && (!found || (p.on && !found->on))) found = &p;
  return found;
}
std::string blockedIn(std::string_view policy) {
  if (!fc::startsWith(policy, kBlock)) return "";
  for (size_t at = policy.rfind('('); at != std::string_view::npos && at; at = policy.rfind('(', at - 1)) {
    if (at + 18 >= policy.size() || policy[at + 18] != ')') continue;
    const std::string mac = fc::lower(policy.substr(at + 1, 17));
    size_t i = 0;
    while (i < 17 && (i % 3 == 2 ? mac[i] == ':' : isxdigit(static_cast<unsigned char>(mac[i])))) i++;
    if (i == 17) return mac;
  }
  return "";
}
/** Linkglass's policies against a client: the one for the zone it is in, or one for another zone. */
static const Policy* blocks(const Net& n, const std::string& mac, bool here) {
  const Client* k = n.client(mac);
  const Zone *in = k ? zoneOf(n, *k) : nullptr, *z = outside(n);
  if (!in || !z) return nullptr;
  const Policy* found = nullptr;
  for (const Policy& p : n.policies)
    if (!p.builtin && p.action == "BLOCK" && p.to.zoneId == z->id && (p.from.zoneId == in->id) == here && blockedIn(p.name) == mac)
      if (!found || (p.on && !found->on)) found = &p;
  return found;
}
const Policy* blockOf(const Net& n, const std::string& mac) { return blocks(n, mac, true); }
const Policy* blockElsewhere(const Net& n, const std::string& mac) { return blocks(n, mac, false); }

Change removal(const Policy& p) {
  Change c{Change::Remove, p.id};
  c.text = p.name;  // it is still spoken of when it is gone
  return c;
}
Change editing(const Policy& p, const Policy* old) {
  Change c{Change::Edit, old ? old->id : ""};
  const auto r = std::make_shared<Policy>(p);
  if (old && old->hours == r->hours) r->schedule = old->schedule, r->dated = old->dated;
  else if (!r->dated) r->schedule = hoursText(r->hours);
  c.rule = r;
  if (old) c.before = std::make_shared<const Policy>(*old);
  return c;
}
Change moving(const Net& n, const Policy& p, const std::string& behind) {
  Change c{Change::Move, p.id};
  c.text = behind, c.was = present(n, c);
  return c;
}
bool alike(const Match& a, const Match& b) { return plain(a) == plain(b); }
std::vector<const Policy*> movable(const Net& n, const Policy& p) { return p.builtin ? std::vector<const Policy*>() : neighboursOf(n, p); }

// ---- what comes of it -----------------------------------------------------------------------------
namespace {
/** The policies as they would be after a change. */
std::vector<Policy> amended(const Net& n, const Change& c) {
  std::vector<Policy> v = n.policies;
  auto spot = [&](const std::string& id) { return std::find_if(v.begin(), v.end(), [&](const Policy& p) { return !id.empty() && p.id == id; }); };
  auto top = [&](const Policy& p) { return std::find_if(v.begin(), v.end(), [&](const Policy& x) { return samePair(x, p); }); };
  auto last = [&](const Policy& p) { return std::find_if(v.begin(), v.end(), [&](const Policy& x) { return samePair(x, p) && x.builtin; }); };
  const Policy* gone = nullptr;
  switch (c.kind) {
    case Change::Policy:
      if (const auto it = spot(c.id); it != v.end()) it->on = c.on;
      break;
    case Change::Remove: gone = n.policy(c.id); break;
    case Change::Create:
      if ((gone = twinOf(n, *c.rule)) != nullptr) v.erase(spot(gone->id)), gone = nullptr;
      v.insert(top(*c.rule), *c.rule);
      break;
    case Change::Edit: {
      Policy p = *c.rule;
      const auto it = c.before ? spot(c.id) : v.end();
      if (c.before) p.on = it != v.end() ? it->on : c.before->on;
      if (it != v.end() && samePair(*it, p)) {
        *it = p;
        break;
      }
      if (it != v.end()) v.erase(it);
      v.insert(last(p), p);
      break;
    }
    case Change::Move:
      if (const auto it = spot(c.id); it != v.end()) {
        const Policy p = *it;
        const auto all = neighboursOf(n, p);
        v.erase(it);
        const auto behind = spot(c.text);
        if (behind != v.end()) v.insert(behind + 1, p);
        else v.insert(spot(all.size() > 1 ? all[all[0]->id == p.id ? 1 : 0]->id : ""), p);
      }
      break;
    case Change::Internet:
      if (c.on) gone = blockOf(n, c.id);
      else if (const Client* k = n.client(c.id); k && zoneOf(n, *k) && outside(n)) {
        const Policy p = withoutInternet(n, *k);
        v.insert(top(p), p);
      }
      break;
    default: break;
  }
  if (gone)
    if (const auto it = spot(gone->id); it != v.end()) v.erase(it);
  return v;
}
/** An address of a network that nobody has. It stands for everybody there. */
std::string unused(const Net& n, const Network& w) {
  uint32_t first, last;
  if (!edges(w, first, last)) return "";
  for (uint32_t ip = last - 1; ip > first; ip--)
    if (const std::string s = ipText(ip); s != w.address && !clientAt(n, s)) return s;
  return "";
}
/** The addresses at which devices can reach the console: the one Linkglass uses, or if that is none in these networks, all it has there. */
std::vector<std::string> consoleOf(const Net& n) {
  uint32_t ip = 0, first, last;
  auto inside = [&](const std::string& at) { return ipv4(at, ip) && std::any_of(n.networks.begin(), n.networks.end(), [&](const Network& w) { return edges(w, first, last) && ip > first && ip < last; }); };
  const std::string told = n.consoleAt.empty() ? "" : n.consoleAt[0];
  for (const std::string& at : {n.way.to, told})
    if (inside(at)) return {at};
  std::vector<std::string> v;
  for (const std::string& at : n.consoleAt)
    if (inside(at)) v.push_back(at);
  if (v.empty() && ipv4(told, ip)) v.push_back(told);
  return v;
}
constexpr const char *kStrands = "This PC could no longer reach the console, and the change couldn't be undone from here.",
                     *kUnclear = "This PC might no longer reach the console, and Linkglass can't check every condition here. Make this change in UniFi.";
/** Whether hours cover a minute of the week. Monday begins with 0. */
bool during(const Hours& h, int minute) {
  const int day = minute / 1440, at = minute % 1440;
  auto on = [&](int d) { return (h.days >> d % 7 & 1) != 0; };
  if (h.from <= h.until) return on(day) && (h.from == h.until || (at >= h.from && at < h.until));
  return (on(day) && at >= h.from) || (on(day + 6) && at < h.until);
}
/** What becomes of connections with a change of the policies. */
struct Outlook {
  using Given = std::map<std::string, int>;  // what is taken for granted about conditions that can't be checked here
  struct Answers {
    Trial::Answer now = Trial::Unknown, then = Trial::Unknown;
    bool told = false, thenTold = false;  // whether policies that are listed decide about all of its packets
    std::string open;                     // the first of those conditions that nothing is given about
    bool lost() const { return now != Trial::Blocked && then == Trial::Blocked; }
    bool unclear() const { return now != Trial::Blocked && told && !thenTold; }
  };
  const Net& n;
  std::vector<Policy> after;
  std::vector<std::pair<std::string, std::string>> zones;  // what the change is about

  Outlook(const Net& net, const Change& c) : n(net), after(amended(net, c)), zones(about(net, c)) {}
  /** The zones whose policies a change is about. */
  static std::vector<std::pair<std::string, std::string>> about(const Net& n, const Change& c) {
    std::vector<std::pair<std::string, std::string>> v;
    if (const Policy* p = n.policy(c.id)) v.push_back({p->from.zoneId, p->to.zoneId});
    if (c.rule) v.push_back({c.rule->from.zoneId, c.rule->to.zoneId});
    if (const Client* k = c.kind == Change::Internet ? n.client(c.id) : nullptr; k && zoneOf(n, *k) && outside(n)) v.push_back({zoneOf(n, *k)->id, outside(n)->id});
    return v;
  }
  /** Whether a connection has anything to do with that. Replies go the other way. */
  static bool concerns(const Net& n, const std::vector<std::pair<std::string, std::string>>& zones, End from, End to) {
    resolve(n, from), resolve(n, to);
    return std::any_of(zones.begin(), zones.end(), [&](const auto& z) { return (z.first == from.zoneId && z.second == to.zoneId) || (z.first == to.zoneId && z.second == from.zoneId); });
  }
  /**
   * What is asked about a policy, by a name that is the same wherever the answer has to be: whether the PC that opens a
   * connection is in some list, for one, is as true for the replies, and for every policy with that list.
   */
  static std::string key(const Policy& p, Unsure what, bool back) {
    if (what == Unsure::Time) return "time " + p.id + " " + p.schedule;
    if (what == Unsure::Hidden) return (back ? "back " : "there ") + p.id;
    const Match m = plain(what == Unsure::Source ? p.from : p.to);
    std::string s = (what == Unsure::Source) != back ? "from " : "to ";
    // What is on a list of UniFi's own isn't known here, nor whether two of them are the same.
    if (m.what == Match::Other || m.ports.find_first_not_of("0123456789,-: ") != std::string::npos) s += (what == Unsure::Source ? "source of " : "destination of ") + p.id + " ";
    return s + std::to_string(m.what) + (m.not_ ? "!" : "=") + fc::join(m.values, " ") + "|" + fc::join(m.macs, " ") + (m.portsNot ? "|!" : "|") + m.ports;
  }

  /** Whether a connection gets through at one minute of the week, now and after the change. */
  Answers at(int minute, const End& from, const End& to, const char* proto, int port, const Given& given = {}) const {
    Answers a;
    const Judge judge = [&](const Policy& p, Unsure what, bool back) {
      if (what == Unsure::Time && !p.dated) return during(p.hours, minute) ? 1 : 0;
      const std::string k = key(p, what, back);
      if (const auto it = given.find(k); it != given.end()) return it->second;
      if (a.open.empty()) a.open = k;
      return -1;
    };
    const Trial now = tryConnection(n, from, to, proto, port, &n.policies, judge), then = tryConnection(n, from, to, proto, port, &after, judge);
    a.now = now.answer, a.told = !now.untold, a.then = then.answer, a.thenTold = !then.untold;
    return a;
  }
  /** One minute out of each stretch of the week in which the same policies apply to a connection. None if the change has nothing to do with it. */
  std::vector<int> stretches(End from, End to) const {
    if (!concerns(n, zones, from, to)) return {};
    resolve(n, from), resolve(n, to);
    std::vector<Hours> hours;
    for (const auto* list : {&n.policies, static_cast<const std::vector<Policy>*>(&after)})
      for (const Policy& p : *list)
        if (p.on && !p.schedule.empty() && !p.dated && ((p.from.zoneId == from.zoneId && p.to.zoneId == to.zoneId) || (p.from.zoneId == to.zoneId && p.to.zoneId == from.zoneId)) && std::find(hours.begin(), hours.end(), p.hours) == hours.end()) hours.push_back(p.hours);
    std::vector<int> all{0}, v;
    for (const Hours& h : hours)
      for (int d = 0; d < 7; d++)
        for (const int m : {h.from, h.until}) all.push_back(d * 1440 + (h.from == h.until ? 0 : m));
    std::set<std::vector<bool>> seen;
    for (const int m : all) {
      std::vector<bool> which;
      for (const Hours& h : hours) which.push_back(during(h, m));
      if (seen.insert(which).second) v.push_back(m);
    }
    return v;
  }
  /**
   * Whether a connection can be lost, or nobody knows, with each of the conditions met or not. `tries`: how many more cases
   * to go through. `works`: whether there is one in which it gets through now.
   */
  bool canLose(int minute, const End& from, const End& to, const char* proto, int port, const Given& given, int& tries, bool& works) const {
    const Answers a = at(minute, from, to, proto, port, given);
    works |= a.now != Trial::Blocked;
    if (a.lost() || a.unclear()) return true;
    if (a.open.empty()) return false;
    if (--tries < 0) return true;  // more than anybody could follow
    Given more = given;
    for (const int met : {1, 0})
      if (more[a.open] = met; canLose(minute, from, to, proto, port, more, tries, works)) return true;
    return false;
  }
};
/** Whether a change surely stops no traffic: it takes away something that did, adds something that lets more through, or changes nothing about it. */
bool harmless(const Net& n, const Change& c) {
  const Policy* p = n.policy(c.id);
  switch (c.kind) {
    case Change::Policy: return p && (p->action == "ALLOW") == c.on;
    case Change::Remove: return p && p->action != "ALLOW";
    case Change::Create: return c.rule->action == "ALLOW";
    case Change::Edit: return c.before ? saysOf(*c.before) == saysOf(*c.rule) && sameAction(*c.before, *c.rule) : c.rule->action == "ALLOW";
    case Change::Internet: return c.on;
    default: return false;
  }
}
/** Why a change can't be made from here: this PC could no longer reach the console, always, at some time of the week, or as far as can be told. Nothing if it still can. */
std::string stranded(const Net& n, const Change& c) {
  const OwnWay way = ownWay(n);
  const End &from = way.pc, &to = way.console;
  if (way.inside || !way.pcKnown || !way.consoleKnown || harmless(n, c) || !Outlook::concerns(n, Outlook::about(n, c), from, to)) return "";
  const Outlook o(n, c);
  const std::vector<int> minutes = o.stretches(from, to);
  for (const int m : minutes)
    if (o.at(m, from, to, "tcp", n.consolePort).lost()) return kStrands;
  bool works = false;
  for (const int m : minutes)
    if (int tries = 400; o.canLose(m, from, to, "tcp", n.consolePort, {}, tries, works)) return kUnclear;
  return works ? "" : kUnclear;  // it is connected at this moment, so if that can't be according to the policies, there is more to them than is known here
}
/** What to say about a change that could have that effect where nobody can tell, because one end of the connection is somewhere the console doesn't know. */
std::string unchecked(const Net& n, const Change& c) {
  const OwnWay way = ownWay(n);
  if (way.inside || (way.pcKnown && way.consoleKnown) || c.kind == Change::Internet || harmless(n, c)) return "";
  auto near_ = [&](const std::string& zone) { return way.pcKnown ? zone == way.pc.zoneId : !way.consoleKnown || zone == way.console.zoneId; };
  auto part = [&](const Policy* p) { return p && (near_(p->from.zoneId) || near_(p->to.zoneId)) && touches(*p, "tcp", n.consolePort); };
  if (!part(n.policy(c.id)) && !part(c.rule.get())) return "";
  return std::string(way.pcKnown ? "The address of the console isn't in any of these networks." : "This PC isn't among the clients of the console.") + " Linkglass can't tell whether it would lose its own connection.";
}
/**
 * Who can no longer do what everybody needs: get an address and names from the gateway, reach the internet, and for
 * UniFi's devices, the console. `by`: the policy that has this effect, if there is one.
 */
void losses(std::vector<std::string>& v, const Outlook& o, const Policy* by = nullptr) {
  const Net& n = o.n;
  const bool lets = by && by->action == "ALLOW";
  struct { std::vector<std::string> names, leases, web, gear; } all[3];  // always, by its own schedule, and by that of another policy
  Outlook::Given given;
  if (by && by->dated && !lets) given[Outlook::key(*by, Unsure::Time, false)] = 1;
  /** Which of these it is, or -1 for a connection that still gets through as before. */
  auto lost = [&](const End& from, const End& to, const char* proto, int port) {
    bool some = false, always = !by || !by->dated, own = by && !by->schedule.empty();
    for (const int m : o.stretches(from, to)) {
      const auto a = o.at(m, from, to, proto, port, given);
      always &= a.then == Trial::Blocked;
      if (a.now != Trial::Allowed || a.then != Trial::Blocked) continue;
      some = true, own &= by && (by->dated || during(by->hours, m) != lets);
    }
    return !some ? -1 : always ? 0 : own ? 1 : 2;
  };
  for (const Network& w : n.networks) {
    const std::string ip = w.on ? unused(n, w) : "";
    if (ip.empty()) continue;
    const End from{End::Address, ip};
    if (const int k = lost(from, {End::Gateway}, "udp", 53); k >= 0) all[k].names.push_back(w.name);
    if (const int k = w.dhcp ? lost(from, {End::Gateway, kEverybody}, "udp", 67) : -1; k >= 0) all[k].leases.push_back(w.name);
    if (const int k = lost(from, {End::Internet}, "tcp", 443); k >= 0) all[k].web.push_back(w.name);
  }
  for (const Device& d : n.devices) {
    int k = -1;
    if (d.kind != Kind::Gateway && !d.ip.empty())
      for (const std::string& at : consoleOf(n)) k = k < 0 ? lost({End::Address, d.ip}, {End::Address, at}, "tcp", 8080) : k;
    if (k >= 0) all[k].gear.push_back(d.name);
  }
  for (int k = 0; k < 3; k++) {
    const auto& [names, leases, web, gear] = all[k];
    const std::string times = !k ? "" : k == 2 ? "At the times of another policy, " : lets ? "Outside these times, " : "During these times, ";
    const std::string when = k ? times + "clients on " : "Clients on ", console = k ? times + "the console loses" : "The console loses";
    if (!names.empty() && names == leases) {
      v.push_back(when + fc::listOf(names) + " can't use the DHCP and DNS servers of the gateway. They get no addresses, and can't open websites.");
    } else {
      if (!leases.empty()) v.push_back(when + fc::listOf(leases) + " get no addresses from the gateway's DHCP server.");
      if (!names.empty()) v.push_back(when + fc::listOf(names) + " can't use the gateway's DNS server, and can't open websites without another one.");
    }
    if (!web.empty()) v.push_back(when + fc::listOf(web) + " have no internet access.");
    if (!gear.empty()) v.push_back(console + " its connection to " + fc::listOf(gear) + ", and can't manage " + (gear.size() == 1 ? "it" : "them") + " any more.");
  }
}
/** Whether it lets connections in from the internet. */
bool letsIn(const Net& n, const Policy& p) {
  const Zone* a = n.zone(p.from.zoneId);
  return p.on && p.action == "ALLOW" && a && a->key == "external" && n.zone(p.to.zoneId) && (p.states.empty() || p.states.find("NEW") != std::string::npos);
}
bool fromAnyone(const Policy& p) { return (p.from.what == Match::Any && p.from.macs.empty()) || p.from.not_; }
/** What it lets in from the internet, if that is more than it should. */
void openings(std::vector<std::string>& v, const Net& n, const Policy& p) {
  if (!letsIn(n, p)) return;
  const Zone* b = n.zone(p.to.zoneId);
  const bool anyone = fromAnyone(p);
  if (anyone && b->key == "gateway") v.push_back("Anyone on the internet can reach the gateway itself" + std::string(p.to.ports.empty() || portIn(p.to.ports, 443) != p.to.portsNot ? ", its login page included." : "."));
  else if (anyone && p.to.what == Match::Any && p.to.ports.empty()) v.push_back("Anyone on the internet can reach every client in " + zoneName(n, b->id) + ", as far as IPv6 or a port forward leads there.");
  else if (anyone) v.push_back("Anyone on the internet can use this. Only allow it if it is meant for everybody.");
  else v.push_back("This opens your network to an address on the internet. Only allow it if you know who uses it.");
}
/** What becomes of replies, where a policy is about those as well. */
std::string replies(const Net& n, const std::vector<Policy>& after, const Policy& p) {
  if (!stopsReplies(n, after, p)) return "";
  return "It also stops the replies to connections opened in the other direction.";
}
/** Whether a hardware address is one the device made up, which it may do again. */
bool random(const std::string& mac) { return mac.size() > 1 && (mac[1] == '2' || mac[1] == '6' || mac[1] == 'a' || mac[1] == 'e'); }
/** "Internal to Internet: TCP 443 to VAULT (block)" */
std::string told(const Net& n, const Policy& p) { return zoneName(n, p.from.zoneId) + " to " + zoneName(n, p.to.zoneId) + ": " + describe(n, p) + " (" + fc::lower(p.action) + ")"; }
}  // namespace

// ---- a change of one ------------------------------------------------------------------------------
Outcome policies::send(Source& s, const Net& n, const Change& c) {
  using W = fc::HttpsWriter;
  const std::string at = site(s);
  switch (c.kind) {
    case Change::Policy: {
      std::string id;
      return toggle(s, at, n, *n.policy(c.id), c.on, id);
    }
    case Change::Logging:
    case Change::Reporting: {
      const Found f = find(s, at, n, *n.policy(c.id));
      fc::JsonOut b;
      b.obj().b(c.kind == Change::Logging ? "loggingEnabled" : "reportFlowEnabled", c.on).end();
      return answered(s.send(W::Patch, at + "firewall/policies/" + f.id, b.text()));
    }
    // The console may already have a policy that isn't known here yet, from a try whose answer got lost. Or one that
    // somebody disabled, or put another in front of that decides otherwise. That one is used, and no second is made.
    case Change::Create: {
      const Net now = with(n, *fetch(s, kPolicies));
      notStranded(now, c);
      if (const Policy* p = twinOf(now, *c.rule)) return revive(s, at, now, *p);
      if (namesakeOf(now, *c.rule)) throw Stop{kTaken};
      return create(s, at, n, *c.rule);
    }
    case Change::Edit: return edit(s, at, n, c);
    case Change::Move: return move(s, at, n, c);
    case Change::Remove: {
      const Found f = find(s, at, n, *n.policy(c.id));
      if (f.now.policy(c.id)->on != n.policy(c.id)->on) throw Stop{changedSince("The policy")};
      notStranded(f.now, c);
      return answered(s.send(W::Delete, at + "firewall/policies/" + f.id, ""));
    }
    case Change::Internet: {
      const Client* k = n.client(c.id);
      if (c.on) return answered(s.send(W::Delete, at + "firewall/policies/" + find(s, at, n, *blockOf(n, c.id)).id, ""));
      const Net now = with(n, *fetch(s, kPolicies));
      const Policy* p = blockOf(now, c.id);
      if (p && !untouched(*p, k->mac)) throw Stop{kEdited};
      return p ? revive(s, at, now, *p) : create(s, at, n, withoutInternet(n, *k));
    }
    default: throw Stop{"Unknown change."};
  }
}
Outcome finish(Source& s, const Net& n, const Change& c) {
  const Policy* p = c.kind == Change::Internet && !c.on ? blockOf(n, c.id) : c.kind == Change::Create ? twinOf(n, *c.rule) : nullptr;
  if (!p) return {Outcome::Already, ""};
  try {
    const std::string at = site(s);
    return first(s, at, n, *p, find(s, at, n, *p).id);
  } catch (const Stop&) {
    return {Outcome::Failed, p->action == "ALLOW" ? kLateToo : kLate};
  }
}
std::string policies::behind(const Net& n, const std::string& id) {
  const Policy* p = n.policy(id);
  std::string last;
  if (p)
    for (const Policy* x : neighboursOf(n, *p)) {
      if (x->id == p->id) break;
      last = x->id;
    }
  return last;
}
bool policies::shows(const Net& n, const Change& c) {
  const Policy* p = n.policy(c.id);
  switch (c.kind) {
    case Change::Policy: return p && p->on == c.on;
    case Change::Logging: return p && p->log == c.on;
    case Change::Reporting: return p && p->reports == c.on;
    case Change::Create: {
      const Policy* q = twinOf(n, *c.rule);
      if (!q) q = namesakeOf(n, *c.rule);  // the console may write it in a way that isn't known here
      return q && q->on;
    }
    case Change::Edit:
      if (c.before) return p && samePair(*p, *c.rule) && same(*p, *c.rule);
      return std::any_of(n.policies.begin(), n.policies.end(), [&](const Policy& x) { return !x.builtin && samePair(x, *c.rule) && same(x, *c.rule); });
    case Change::Move: return p && behind(n, c.id) == c.text;
    case Change::Internet: return (!blockOf(n, c.id) || !blockOf(n, c.id)->on) == c.on;
    default: return !p;
  }
}
bool policies::astray(const Net& n, const Change& c) {
  if (c.kind != Change::Edit) return false;
  const Policy* p = c.before ? n.policy(c.id) : namesakeOf(n, *c.rule);
  return p && !policies::shows(n, c) && (!c.before || !same(*p, *c.before));
}

/** A connection that a policy is about, if it names one of everything. */
static bool example(const Net& n, const Policy& p, End& from, End& to, std::string& proto, int& port) {
  auto one = [&](const Match& m, End& e) {
    const Zone* z = n.zone(m.zoneId);
    if (m.what == Match::Macs && m.values.size() == 1) e = {End::Client, m.values[0]};
    else if (m.what == Match::Ips && m.values.size() == 1 && m.values[0].find('/') == std::string::npos) e = {End::Address, m.values[0]};
    else if (m.what == Match::Any && z && z->key == "gateway") e = {End::Gateway};
    else return false;
    return true;
  };
  proto = p.protocol == "all" || p.protocol == "tcp_udp" ? "tcp" : p.protocol, port = p.to.ports.empty() ? 443 : atoi(p.to.ports.c_str());
  return one(p.from, from) && one(p.to, to) && (proto == "tcp" || proto == "udp" || proto == "icmp");
}
bool opensUp(const Net& n, const Policy& p) { return letsIn(n, p) && fromAnyone(p); }

std::string overruled(const Net& n, const Change& c) {
  if (c.kind == Change::Create) {
    const Policy* p = twinOf(n, *c.rule);
    End from, to;
    std::string proto;
    int port = 0;
    if (!p || !p->schedule.empty() || !example(n, *p, from, to, proto, port)) return "";
    const Trial t = tryConnection(n, from, to, proto, port);
    const bool lets = p->action == "ALLOW";
    if (t.maybe || t.decided.empty() || t.decided == p->id || t.answer != (lets ? Trial::Blocked : Trial::Allowed)) return "";
    const Policy* by = n.policy(t.decided);
    const std::string other = by && !by->name.empty() ? quoted(by->name) : "another one";
    if (by && !samePair(*by, *p)) return "The policy is on the console, but " + other + " stops the replies to this traffic.";
    return "The policy is on the console, but " + other + " comes before it and still " + (lets ? "blocks" : "allows") + " this traffic.";
  }
  if (c.kind != Change::Internet) return "";
  const Policy* p = blockOf(n, c.id);
  if ((p && p->on) == c.on) return "";
  const Trial t = tryConnection(n, {End::Client, c.id}, {End::Internet}, "tcp", 443);
  if (t.answer != (c.on ? Trial::Blocked : Trial::Allowed)) return "";
  const Policy* by = n.policy(t.decided);
  const std::string other = by && !by->name.empty() ? quoted(by->name) : "another one";
  if (c.on) return "The policy that blocked this client is deleted, but " + other + " still blocks its internet access.";
  return "The policy is on the console, but " + other + " comes before it and still allows internet access. Block the client again to move the policy to the top of the list.";
}

/** Why the official API can't take a policy with these ends, or nothing. */
static std::string unwritable(const Net& n, const Policy& p) {
  const Zone *a = n.zone(p.from.zoneId), *b = n.zone(p.to.zoneId);
  if (!a || !b) return "The firewall zone of this traffic is unknown.";
  if (a->ext.empty() || b->ext.empty()) return "This console doesn't offer the official API for firewall zones.";
  for (const Match* m : {&p.from, &p.to})
    if (m->what == Match::Networks)
      for (const std::string& id : m->values)
        if (!n.network(id) || n.network(id)->ext.empty()) return "This console doesn't offer the official API for this network.";
  return "";
}
std::string policies::barred(const Net& n, const Change& c) {
  if (c.kind == Change::Create || c.kind == Change::Edit) {
    if (!c.rule) return "Unknown change.";
    if (!n.told("policies") && n.zone(c.rule->from.zoneId) && n.zone(c.rule->to.zoneId)) return "Firewall policies aren't available.";
  }
  const Policy* p = n.policy(c.id);
  switch (c.kind) {
    case Change::Logging:
    case Change::Reporting: return !p ? "The policy is no longer listed." : c.kind == Change::Reporting && !p->canReport ? "Flow logging isn't available for this policy." : "";
    case Change::Policy:
      if (!p) return "The policy is no longer listed.";
      if (p->builtin) return "Built-in policies can't be disabled.";
      return stranded(n, c);
    case Change::Remove:
      if (!p) return "The policy is no longer listed.";
      if (p->builtin) return "Built-in policies can't be deleted.";
      return stranded(n, c);
    case Change::Create: {
      const Policy& r = *c.rule;
      if (const std::string no = unwritable(n, r); !no.empty()) return no;
      if (r.action != "ALLOW") {  // that could cut off the way to undo it as well
        if (n.zone(r.to.zoneId)->key == "gateway" && n.zone(r.from.zoneId)->key != "external") return "Blocking traffic to the gateway could cut off the console. Add such a policy on the Firewall page.";
        for (const std::string& ip : r.to.values)
          if (ip == n.way.to || std::find(n.consoleAt.begin(), n.consoleAt.end(), ip) != n.consoleAt.end()) return "The console runs at this address. Blocking it could cut Linkglass off.";
      }
      const Policy* q = twinOf(n, r);
      if (q && q->on && leads(n, *q)) return "This policy already exists.";
      return !q && namesakeOf(n, r) ? kTaken : stranded(n, c);
    }
    case Change::Edit:
      if (!c.before) return "";
      if (!p) return "The policy is no longer listed.";
      if (p->builtin) return "Built-in policies can't be edited.";
      if (!expressible(p->from) || !expressible(p->to)) return kPartly;
      return !samePair(*p, *c.before) || !same(*p, *c.before) || p->on != c.before->on ? changedSince("The policy") : "";
    case Change::Move:
      if (!p) return "The policy is no longer listed.";
      if (p->builtin) return "Built-in policies can't be moved.";
      if (neighboursOf(n, *p).size() < 2) return "There is no other custom policy for these zones.";
      return c.was && *c.was != behind(n, c.id) ? kReordered : "";
    case Change::Internet: {
      const Client* k = n.client(c.id);
      if (!k) return "The client is no longer listed.";
      if (k->blocked) return "This client is blocked from the network. Unblock it first.";
      p = blockOf(n, c.id);
      if (p && !untouched(*p, k->mac)) return kEdited;
      if (c.on) return p ? "" : "Linkglass has no policy that blocks this client.";
      const Zone *a = zoneOf(n, *k), *b = outside(n);
      if (!a || !b) return "The firewall zone of this client is unknown.";
      if (a->ext.empty() || b->ext.empty()) return "This console doesn't offer the official API for firewall zones.";
      return p && decides(n, *p, c.id) ? "Internet access is already blocked." : stranded(n, c);
    }
    default: return "Unknown change.";
  }
}

/** What is wrong with one end of a policy, or nothing. `was` is how the console has it: what is in there only has to go with another protocol or IP version. */
static std::string wrongEnd(const Net& n, const Match& m, const Match* was, const Policy& p, bool rescoped) {
  const Zone* z = n.zone(m.zoneId);
  if (!z) return "Select a zone.";
  auto version = [&](const std::string& address) -> std::string {
    const bool six = address.find(':') != std::string::npos;
    return p.ip != (six ? "IPV4" : "IPV6") ? "" : six ? "This policy is only about IPv4, but has an IPv6 address." : "This policy is only about IPv6, but has an IPv4 address.";
  };
  const std::string protocol = m.ports.empty() ? "" : p.protocol != "tcp" && p.protocol != "udp" && p.protocol != "tcp_udp" ? "Ports need the protocol TCP or UDP." : p.protocolNot ? "Ports can't be combined with an excluded protocol." : "";
  if (was && *was == m) {
    if (!rescoped) return "";
    if (m.what == Match::Ips)
      for (const std::string& v : m.values)
        if (std::string no = version(v); !no.empty()) return no;
    return protocol;
  }
  const bool portList = was && m.ports == was->ports && m.ports.find_first_not_of("0123456789,- ") != std::string::npos;
  if (m.what == Match::Other || portList) return "This condition can only be changed in UniFi.";
  const bool list = m.what != Match::Any;
  if (list && m.values.empty()) {
    switch (m.what) {
      case Match::Ips: return "Enter an IP address or subnet.";
      case Match::Networks: return "Select at least one network.";
      case Match::Domains: return "Enter a domain.";
      case Match::Regions: return "Select at least one country.";
      case Match::Apps: return "Select at least one app.";
      case Match::AppKinds: return "Select at least one category.";
      default: return "Select at least one client.";
    }
  }
  for (const std::string& v : m.values) {
    if (m.what == Match::Networks) {
      const Network* w = n.network(v);
      if (!w) return "One of the networks is no longer listed.";
      if (std::find(z->networks.begin(), z->networks.end(), v) == z->networks.end()) return w->name + " isn't in the zone " + zoneName(n, z->id) + ".";
    }
    if (m.what == Match::Domains && !isDomain(v)) return quoted(v) + " isn't a domain.";
    if (m.what == Match::Ips) {
      uint32_t from, to;
      const size_t dash = v.find('-');
      Exclusion e;
      const bool range = dash != std::string::npos;
      if (range ? !ipv4(fc::trim(v.substr(0, dash)), from) || !ipv4(fc::trim(v.substr(dash + 1)), to) || from >= to : !targeted(v, e)) return quoted(v) + " isn't an IP address, subnet or range.";
      if (std::string no = version(v); !no.empty()) return no;
    }
  }
  if (m.ports.empty()) return m.portsNot ? "Enter a port such as 443, or a range such as 8000-8100." : "";
  const auto ports = portsIn(m.ports);
  if (ports.empty()) return "Enter a port such as 443, or a range such as 8000-8100.";
  return ports.size() > 15 ? "A policy can have up to 15 ports and ranges." : protocol;
}
bool policies::unedited(const Change& c) { return c.before && changesIn(*c.before, *c.rule).empty(); }
std::string policies::invalid(const Net& n, const Change& c) {
  if (c.kind == Change::Move) return !c.text.empty() && !n.policy(c.text) ? "Select a position." : n.policy(c.id) && behind(n, c.id) == c.text ? "Select another position." : stranded(n, c);
  if (c.kind != Change::Create && c.kind != Change::Edit) return "";
  if (!c.rule->hours.days) return "Select at least one day.";
  if (c.kind == Change::Create) return "";
  const Policy &p = *c.rule, *was = c.before.get();
  if (fc::trim(p.name).empty()) return "Enter a name.";
  if (fc::lengthOf(p.name) > 128) return "A name can have up to 128 characters.";
  if (!was || was->name != p.name || !samePair(*was, p))
    for (const Policy& x : n.policies)
      if (x.id != c.id && !x.builtin && x.name == p.name && samePair(x, p)) return "Another policy for these zones has this name.";
  const bool rescoped = was && !sameScope(*was, p);
  std::string no = wrongEnd(n, p.from, was ? &was->from : nullptr, p, rescoped);
  if (no.empty()) no = wrongEnd(n, p.to, was ? &was->to : nullptr, p, rescoped);
  if (no.empty() && (p.to.what == Match::Macs || p.to.what == Match::Clients) && !(was && was->to == p.to)) no = "A destination can't be selected by its MAC address.";
  if (no.empty() && ((p.protocol == "icmp" && p.ip != "IPV4") || (p.protocol == "icmpv6" && p.ip != "IPV6"))) no = p.protocol == "icmp" ? "ICMP is part of IPv4." : "ICMPv6 is part of IPv6.";
  if (no.empty()) no = unwritable(n, p);
  // What answers a connection to the internet comes back in any case, and nobody but the gateway can let more of it in.
  if (no.empty() && p.action == "ALLOW" && p.answers && !(was && was->answers && samePair(*was, p)))
    for (const Match* m : {&p.from, &p.to})
      if (const Zone* z = n.zone(m->zoneId); z && z->key == "external") no = "Return traffic can't be allowed between these zones.";
  return no.empty() ? stranded(n, c) : no;
}

std::string policies::verb(const Change& c) {
  switch (c.kind) {
    case Change::Create: return c.rule->action == "ALLOW" ? "Allow" : "Block";
    case Change::Edit: return c.before ? "Save" : "Add";
    case Change::Move: return "Move";
    case Change::Remove: return "Delete";
    default: return c.on ? "Enable" : "Disable";
  }
}
std::string policies::subject(const Net& n, const Change& c) {
  if (c.kind == Change::Create || c.kind == Change::Edit) return unmarked(c.before ? c.before->name : c.rule->name);
  if (c.kind == Change::Remove) return unmarked(c.text);
  return n.policy(c.id) ? n.policy(c.id)->name : "";
}
std::string policies::question(const Net& n, const Change& c) {
  const std::string who = quoted(subject(n, c));
  switch (c.kind) {
    case Change::Logging: return verb(c) + " syslog logging for " + who + "?";
    case Change::Reporting: return verb(c) + " flow logging for " + who + "?";
    case Change::Create: return verb(c) + " this traffic?";
    case Change::Edit: return c.before ? "Edit policy " + who : "Add firewall policy";
    case Change::Move: return "Move policy " + who;
    default: return verb(c) + " policy " + who + "?";
  }
}
std::string policies::noted(const Net& n, const Change& c) {
  const std::string who = "Firewall policy " + subject(n, c);
  switch (c.kind) {
    case Change::Policy: return who + (c.on ? " enabled" : " disabled");
    case Change::Logging: return who + (c.on ? ": syslog logging enabled" : ": syslog logging disabled");
    case Change::Reporting: return who + (c.on ? ": flow logging enabled" : ": flow logging disabled");
    case Change::Create: {
      const Policy* p = twinOf(n, *c.rule);
      return who + (!p ? " created" : p->on ? " moved to the top of the list" : " enabled");
    }
    case Change::Edit: return who + (c.before ? " changed" : " created");
    case Change::Move: return who + " moved";
    default: return who + " deleted";
  }
}
std::vector<std::string> policies::effects(const Net& n, const Change& c) {
  std::vector<std::string> v;
  const Policy* p = n.policy(c.id);
  switch (c.kind) {
    case Change::Policy:
      if (!p) break;
      v = {told(n, *p) + ".", c.on ? "The gateway applies it again in its place in the list." : "Traffic it matches is decided by the policies after it. The policy is kept and can be enabled again."};
      if (const Outlook o(n, c); c.on) {
        Policy on = *p;
        on.on = true;
        losses(v, o, &on);
        if (const std::string s = replies(n, o.after, on); !s.empty()) v.push_back(s);
        openings(v, n, on);
      } else {
        losses(v, o);
      }
      break;
    case Change::Logging: v = {c.on ? "The gateway writes a syslog entry for matching traffic. It is only kept if the console sends its logs to a syslog server." : "The gateway stops writing syslog entries for this policy."}; break;
    case Change::Reporting:
      if (p) {
        const std::string pages = p->action == "ALLOW" ? "Flows page" : "Blocked and Flows pages";
        v = {c.on ? "From now on, traffic that matches this policy is listed on the " + pages + "." : "Traffic that matches this policy is no longer listed on the " + pages + ". The policy keeps working."};
        if (c.on && p->hits >= 10000) v.push_back("The console keeps a limited number of flows. A policy that matches this often can shorten how far back the log goes.");
      }
      break;
    case Change::Create: {
      const Policy &r = *c.rule, *q = twinOf(n, r);
      const Zone* a = n.zone(r.from.zoneId);
      const std::string policy = "firewall policy " + quoted(subject(n, c)), zones = " the list for " + zoneName(n, r.from.zoneId) + " to " + zoneName(n, r.to.zoneId) + ".";
      v = {!q ? "Creates the " + policy + ", first in" + zones : q->on ? "Moves the " + policy + ", which Linkglass created before, to the top of" + zones : "Enables the " + policy + ", which Linkglass created before, first in" + zones};
      if (r.action == "ALLOW" && a && a->key == "external") v.push_back("This opens your network to an address on the internet. Only allow it if you know who uses it.");
      if (r.action == "ALLOW") v.push_back("Intrusion prevention, region blocking and content filters still apply.");
      if (const std::string s = replies(n, amended(n, c), r); !s.empty()) v.push_back(s);
      if (r.from.what == Match::Macs && r.from.values.size() == 1 && random(r.from.values[0])) v.push_back("This client uses a private MAC address. The policy no longer matches if that changes.");
      break;
    }
    case Change::Edit: {
      Policy r = *c.rule;
      if (c.before) r.on = c.before->on;
      if (!n.zone(r.from.zoneId) || !n.zone(r.to.zoneId)) break;
      const std::string zones = zoneName(n, r.from.zoneId) + " to " + zoneName(n, r.to.zoneId);
      v = {told(n, r) + "."};
      if (c.before) {  // a new name or description alone changes nothing about the traffic
        Policy as = r;
        as.name = c.before->name;
        if (alike(*c.before, as)) break;
      }
      const Outlook o(n, c);
      const std::vector<Policy>& after = o.after;
      std::vector<const Policy*> pair;
      int own = 0, at = -1;
      for (const Policy& x : after)
        if (samePair(x, r)) {
          own += !x.builtin && x.id != c.id;
          if (x.id == c.id && x.name == r.name) at = static_cast<int>(pair.size());
          pair.push_back(&x);
        }
      const bool dead = at >= 0 && neverRead(pair)[static_cast<size_t>(at)];
      if (!c.before || !samePair(*c.before, r)) v.push_back(own ? "It comes last among your policies for " + zones + ". The first match decides, so you may have to move it up." : "It is your only policy for " + zones + ", and comes before the built-in ones.");
      if (!r.on) {
        v.push_back("The policy is disabled and has no effect until it is enabled.");
        break;
      }
      if (dead) v.push_back("An earlier policy already decides about all of this traffic, so this one has no effect.");
      losses(v, o, &r);
      if (const std::string s = replies(n, after, r); !s.empty()) v.push_back(s + " To let them through, set Connection State to New and Invalid.");
      openings(v, n, r);
      std::vector<std::string> away;
      if (r.from.what == Match::Macs)
        for (const std::string& mac : r.from.values)
          if (const Client* k = n.client(fc::lower(mac)); k && zoneOf(n, *k) && zoneOf(n, *k)->id != r.from.zoneId) away.push_back(nameOf(*k));
      if (!away.empty()) v.push_back((away.size() > 3 ? std::to_string(away.size()) + " of these clients" : fc::listOf(away)) + (away.size() == 1 ? " isn't" : " aren't") + " in the zone " + zoneName(n, r.from.zoneId) + " at the moment. The policy only applies there.");
      if (r.from.what == Match::Macs && std::any_of(r.from.values.begin(), r.from.values.end(), random)) v.push_back("At least one of these clients uses a private MAC address. The policy no longer matches it if that changes.");
      break;
    }
    case Change::Move: {
      const Policy* q = n.policy(c.text);
      if (!p) break;
      v = {told(n, *p) + ".", q ? "It is applied right after " + quoted(q->name) + ". The first policy that matches decides." : "It is applied before all of your other policies for these zones. The first one that matches decides."};
      losses(v, {n, c}, p);
      break;
    }
    case Change::Remove:
      if (!p) break;
      v = {told(n, *p) + ".", "Traffic it matches is decided by the policies after it. To keep the policy for later, disable it instead."};
      losses(v, {n, c});
      break;
    default: break;
  }
  if (std::string s = unchecked(n, c); !v.empty() && !s.empty()) v.push_back(std::move(s));
  return v;
}

}  // namespace net
