#include "change.h"

#include <set>
#include <tuple>

#include "live.h"
#include "rules.h"

namespace net {

namespace {
const std::string O = "/proxy/network/integration/v1/", A = "/proxy/network/api/s/default/";

std::string quoted(const std::string& s) { return "\xE2\x80\x9C" + s + "\xE2\x80\x9D"; }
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

void copy(fc::JsonOut& o, std::string_view key, fc::Json v) {
  if (v.isObj()) {
    o.obj(key);
    for (fc::Json c : v) copy(o, c.key(), c);
    o.end();
  } else if (v.isArr()) {
    o.arr(key);
    for (fc::Json c : v) copy(o, {}, c);
    o.end();
  } else if (v.isStr()) {
    o.s(key, v.view());
  } else {
    o.raw(key, v.isNum() ? v.str() : !v ? "null" : v.flag() ? "true" : "false");
  }
}
/** The same object with "enabled" as wanted, without the parts that only the console writes. */
std::string enabled(const fc::JsonDoc& d, bool on) {
  fc::JsonOut o;
  o.obj();
  for (fc::Json c : d.root()) {
    if (c.key() == "enabled") o.b("enabled", on);
    else if (c.key() != "id" && c.key() != "metadata" && c.key() != "index") copy(o, c.key(), c);
  }
  o.end();
  return o.take();
}

/** Whether two values say the same, in whatever order their parts were written. */
bool same(fc::Json a, fc::Json b) {
  if (a.isObj() && b.isObj()) {
    for (fc::Json c : a)
      if (!same(c, b[c.key()])) return false;
    for (fc::Json c : b)
      if (!a[c.key()] && c) return false;
    return true;
  }
  if (a.isArr() && b.isArr()) {
    if (a.size() != b.size()) return false;
    std::vector<bool> used(b.size());
    for (fc::Json x : a) {
      size_t i = 0;
      while (i < b.size() && (used[i] || !same(x, b[i]))) i++;
      if (i == b.size()) return false;
      used[i] = true;
    }
    return true;
  }
  if (!a || !b) return !a && !b;
  if (a.isStr() || b.isStr()) return a.isStr() && b.isStr() && a.view() == b.view();
  if (a.isNum() || b.isNum()) return a.isNum() && b.isNum() && a.num() == b.num();
  return !a.isObj() && !b.isObj() && !a.isArr() && !b.isArr() && a.flag() == b.flag();
}
using Matters = std::function<bool(std::string_view name)>;  // whether a setting should have stayed as it was
/** The settings that differ between two readings of one thing, by name. */
std::vector<std::string> differences(fc::Json a, fc::Json b, Matters matters) {
  std::set<std::string> names;
  auto side = [&](fc::Json x, fc::Json y) {
    for (fc::Json c : x)
      if (matters(c.key()) && !same(c, y[c.key()])) names.insert(std::string(c.key()));
  };
  side(a, b), side(b, a);
  return {names.begin(), names.end()};
}
fc::Json byId(const fc::JsonDoc& d, const std::string& id) {
  const fc::Json list = d.root();
  for (fc::Json x : list["data"].isArr() ? list["data"] : list)
    if (x["_id"].view() == id) return x;
  return {};
}

struct Stop {  // thrown when it can't go on, before anything was sent
  std::string why;
};
struct Wiped {  // some answers hold a password: they are overwritten when they are let go of, whatever the reason
  void operator()(fc::JsonDoc* d) const { d->wipe(), delete d; }
};
using Doc = std::unique_ptr<fc::JsonDoc, Wiped>;
/** Reads something the change depends on. */
Doc read(Source& s, const std::string& path) {
  fc::HttpReply r = s.get(path, 15000);
  Doc d(new fc::JsonDoc(std::move(r.body)));
  if (r.ok() && d->ok() && !read::refused(*d)) return d;
  const bool official = fc::startsWith(path, O);
  if (r.status == 401 || r.status == 403) throw Stop{official ? "The API key isn't allowed to use UniFi's official API." : "The API key isn't allowed to read this setting."};
  if (r.status == 404) throw Stop{official ? "The console doesn't know this item, or doesn't offer the official API." : "The console doesn't know this item."};
  if (r.ok()) throw Stop{"The console gave no usable answer."};
  throw Stop{r.status ? fc::fmt("The console returned error %d.", r.status) : (r.error.empty() ? "The console isn't responding" : r.error) + "."};
}
/** The undocumented API gives a code when it refuses. What those that come up here mean. */
std::string meaning(const std::string& code) {
  static constexpr std::pair<std::string_view, const char*> known[] = {{"api.err.UnknownStation", "The client isn't connected."},
                                                                       {"api.err.IdInvalid", "The console no longer has a record of this client."},
                                                                       {"api.err.InvalidFixedIP", "This address can't be used as a fixed IP."},
                                                                       {"api.err.FixedIpAlreadyUsedByClient", "Another client has this fixed IP."},
                                                                       {"api.err.LocalDnsRecordRequiresFixedIp", "The client's local DNS record needs a fixed IP."}};
  for (const auto& [is, means] : known)
    if (code == is) return means;
  return code.empty() ? "" : code + ".";
}
/** What a change was answered with, in words. The answer can hold the whole object, a password with it, and isn't kept. */
Outcome answered(fc::HttpReply r) {
  const Doc d(new fc::JsonDoc(std::move(r.body)));
  const fc::Json meta = d->root()["meta"];
  if (r.done() && !read::refused(*d)) return {Outcome::Done, ""};
  if (!r.sent) return {Outcome::Failed, (r.error.empty() ? "The console isn't responding" : r.error) + ". Nothing was changed."};
  if (r.status == 401 || r.status == 403) return {Outcome::Failed, "The API key isn't allowed to make this change."};
  if (!r.status || r.status >= 500)
    return {Outcome::Unsure, (r.status ? fc::fmt("The console returned error %d", r.status) : std::string("The console didn't confirm the change")) + ". Check whether it was applied before trying again."};
  std::string say = meta ? meaning(meta["msg"].str()) : d->root()["message"].str();
  if (say.size() > 240) say = say.substr(0, say.rfind(' ', 240)) + "\xE2\x80\xA6";
  return {Outcome::Failed, "The console rejected the change" + (r.done() ? "" : fc::fmt(" (error %d)", r.status)) + (say.empty() ? "." : ": " + say)};
}
/** After a change was accepted: what else became different, which should be nothing. It has been made by now, whatever comes of looking. */
std::string sideEffects(Source& s, const std::string& list, const fc::JsonDoc& before, const std::string& id, const std::string& what, Matters matters) {
  try {
    const Doc after = read(s, list);
    const auto v = differences(byId(before, id), byId(*after, id), matters);
    return v.empty() ? "" : "Other settings of this " + what + " changed too: " + fc::join(v, ", ") + ".";
  } catch (const Stop&) {
    return "The change was accepted, but the other settings of this " + what + " couldn't be compared.";
  }
}

std::string site(Source& s) {
  const Doc d = read(s, O + "sites");
  for (fc::Json x : d->root()["data"])
    if (x["internalReference"].view() == "default") return O + "sites/" + x["id"].str() + "/";
  throw Stop{"The console doesn't list its site in the official API."};
}

const std::string kWlans = "/proxy/network/api/s/default/rest/wlanconf", kPolicies = "/proxy/network/v2/api/site/default/firewall-policies";

/** What is known, with the policies as they are now. */
Net with(const Net& n, const fc::JsonDoc& policies) {
  Net fresh = n;
  const fc::Json r = policies.root();
  read::policies(r["data"].isArr() ? r["data"] : r, fresh);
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
};
/**
 * The same policy in the official API, which has other ids for them: it goes by name and zones, and by its place where
 * several share those. All of it is read afresh, and if the policy isn't what the person was shown, nothing is done.
 */
Found find(Source& s, const std::string& at, const Net& n, const Policy& p) {
  Found f{read(s, kPolicies)};
  const Net fresh = with(n, *f.list);
  const Policy* q = fresh.policy(p.id);
  if (!q) throw Stop{"The policy is no longer on the console."};
  if (!alike(*q, p)) throw Stop{"The policy has been changed on the console in the meantime. Check it and try again."};
  const Zone *a = n.zone(p.from.zoneId), *b = n.zone(p.to.zoneId);
  std::vector<std::pair<std::string, int>> hits;  // id and place
  for (int from = 0; a && b;) {
    const Doc d = read(s, at + "firewall/policies?limit=200&offset=" + std::to_string(from));
    const fc::Json list = d->root()["data"];
    for (fc::Json x : list)
      if (x["name"].view() == p.name && x["source"]["zoneId"].view() == a->ext && x["destination"]["zoneId"].view() == b->ext) hits.push_back({x["id"].str(), x["index"].i(-1)});
    from += static_cast<int>(list.size());
    if (!list.size() || from >= d->root()["totalCount"].i()) break;
  }
  // With one of several missing over there, the one that is left could be another than this.
  if (std::count_if(fresh.policies.begin(), fresh.policies.end(), [&](const Policy& x) { return x.name == p.name && x.from.zoneId == p.from.zoneId && x.to.zoneId == p.to.zoneId; }) != static_cast<ptrdiff_t>(hits.size()))
    throw Stop{"This policy can't be identified in the official API."};
  if (hits.size() > 1) {
    // A place only says which one it is as long as nobody moves them between the two readings.
    if (byId(*read(s, kPolicies), p.id)["index"].i(-1) != q->index) throw Stop{"The policies are being changed on the console right now. Try again."};
    std::erase_if(hits, [&](const auto& h) { return h.second != q->index; });
  }
  if (hits.size() != 1) throw Stop{"This policy can't be identified in the official API."};
  f.id = hits[0].first;
  f.one = read(s, at + "firewall/policies/" + f.id);
  const fc::Json o = f.one->root();
  if (o["name"].view() != p.name || o["action"]["type"].view() != q->action || o["enabled"].flag() != q->on) throw Stop{"This policy can't be identified in the official API."};
  return f;
}

/** Enables or disables a policy. `id` becomes its id in the official API. */
Outcome toggle(Source& s, const std::string& at, const Net& n, const Policy& p, bool on, std::string& id) {
  const Found f = find(s, at, n, p);
  id = f.id;
  if (f.one->root()["enabled"].flag() == on) return {Outcome::Already, ""};
  Outcome o = answered(s.send(fc::HttpsWriter::Put, at + "firewall/policies/" + id, enabled(*f.one, on)));
  if (o.how == Outcome::Done) o.text = sideEffects(s, kPolicies, *f.list, p.id, "policy", [](std::string_view k) { return k != "enabled" && k != "hits" && k != "last_hit" && k != "index"; });
  return o;
}

constexpr const char* kLate = "The policy couldn't be moved to the top of the list. An earlier policy may still allow some traffic.";
/** Moves a policy in front of the person's others for the same two zones, which stay in their order. */
Outcome first(Source& s, const std::string& at, const std::string& from, const std::string& to, const std::string& id) {
  Outcome o{Outcome::Failed, kLate};
  if (id.empty()) return o;
  const std::string path = at + "firewall/policies/ordering?sourceFirewallZoneId=" + from + "&destinationFirewallZoneId=" + to;
  try {
    for (bool sent = false;; sent = true) {
      const Doc d = read(s, path);
      const fc::Json now = d->root()["orderedFirewallPolicyIds"];
      if (now["beforeSystemDefined"][size_t{0}].view() == id) return {sent ? Outcome::Done : Outcome::Already, "", true};
      if (sent) return {Outcome::Failed, kLate};  // whatever the answer was, this second look tells what came of it
      fc::JsonOut b;
      b.obj().obj("orderedFirewallPolicyIds").arr("beforeSystemDefined").s({}, id);
      for (const char* list : {"beforeSystemDefined", "afterSystemDefined"}) {
        if (list[0] == 'a') b.end().arr(list);
        for (fc::Json x : now[list])
          if (x.view() != id) b.s({}, x.view());
      }
      b.end().end().end();
      o = answered(s.send(fc::HttpsWriter::Put, path, b.text()));
      if (o.how != Outcome::Done) o.text = kLate;
    }
  } catch (const Stop&) {
  }
  return o;
}

constexpr const char* kEdited = "The policy that blocks this client has been edited. Change it in UniFi.";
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

/** What people set for a client. The rest of its record is what the console has noticed, and changes all the time. */
bool setting(std::string_view name) {
  static const std::set<std::string_view> all = {"name", "note", "blocked", "use_fixedip", "fixed_ip", "local_dns_record", "local_dns_record_enabled", "fixed_ap_enabled", "fixed_ap_mac", "virtual_network_override_enabled", "virtual_network_override_id", "usergroup_id"};
  return all.count(name) != 0;
}
/** Somebody else was quicker. */
std::string changedSince(const Change& c) { return std::string(c.kind == Change::Name ? "The name" : "The fixed IP") + " has been changed on the console in the meantime. Check it and try again."; }
/** The client the console runs on, where that is no gateway but a Cloud Key or a computer. Or null. */
const Client* consoleOn(const Net& n) {
  for (const Client& c : n.clients)
    if (c.online && !c.ip.empty() && std::find(n.consoleAt.begin(), n.consoleAt.end(), c.ip) != n.consoleAt.end()) return &c;
  return nullptr;
}
/** The network a client is on, or was last: only an address in it is of any use to it. */
const Network* homeOf(const Net& n, const Client& k) { return n.network(k.networkId); }

/** A Wi-Fi network. The undocumented API changes only what it is given, and the network's password stays where it is. */
Outcome forWifi(Source& s, const Net& n, const Change& c) {
  const Doc before = read(s, kWlans);
  const fc::Json was = byId(*before, c.id);
  if (!was) throw Stop{"The Wi-Fi network is no longer on the console."};
  if (was["name"].view() != n.wlan(c.id)->name) throw Stop{"The Wi-Fi network has been renamed on the console in the meantime. Check it and try again."};
  if (was["enabled"].flag(true) == c.on) return {Outcome::Already, ""};
  Outcome o = answered(s.send(fc::HttpsWriter::Put, kWlans + "/" + c.id, fc::JsonOut().obj().b("enabled", c.on).end().text()));
  if (o.how == Outcome::Done) o.text = sideEffects(s, kWlans, *before, c.id, "network", [](std::string_view k) { return k != "enabled"; });
  return o;
}

/** The four about a client. The console keeps a record of each, and three of them change it. */
Outcome forClient(Source& s, const Net& n, const Change& c) {
  using W = fc::HttpsWriter;
  const Client& k = *n.record(c.id);
  fc::JsonOut b;
  b.obj();
  if (c.kind == Change::Reconnect) return answered(s.send(W::Post, A + "cmd/stamgr", b.s("cmd", "kick-sta").s("mac", k.mac).end().text()));
  const std::string path = A + "rest/user/" + k.id;
  const Doc before = read(s, path);
  const fc::Json was = byId(*before, k.id);
  if (fc::lower(was["mac"].view()) != k.mac) throw Stop{"The console lists another client under this ID."};
  Outcome o;
  if (c.kind == Change::Access) {
    if (was["blocked"].flag() == !c.on) return {Outcome::Already, ""};
    o = answered(s.send(W::Post, A + "cmd/stamgr", b.s("cmd", c.on ? "unblock-sta" : "block-sta").s("mac", k.mac).end().text()));
  } else {
    const std::string now = c.kind == Change::Name ? was["name"].str() : was["use_fixedip"].flag() ? was["fixed_ip"].str() : "";
    if (now == c.text) return {Outcome::Already, ""};
    if (now != c.was.value_or(present(n, c))) throw Stop{changedSince(c)};
    if (c.kind == Change::Name && c.text.empty()) b.s("name", "");
    else if (c.kind == Change::Name) b.s("name", c.text).b("noted", true);  // as UniFi marks a record that somebody has written in
    else if (c.text.empty()) b.b("use_fixedip", false);
    else b.b("use_fixedip", true).s("fixed_ip", c.text).s("network_id", homeOf(n, *n.client(c.id))->id);
    o = answered(s.send(W::Put, path, b.end().text()));
  }
  if (o.how != Outcome::Done) return o;
  o.text = sideEffects(s, path, *before, k.id, "client", [&](std::string_view x) {
    const bool own = c.kind == Change::Access ? x == "blocked" : c.kind == Change::Name ? x == "name" : x == "use_fixedip" || x == "fixed_ip";
    return setting(x) && !own;
  });
  return o;
}

Outcome tried(Source& s, const Net& n, const Change& c) {
  using W = fc::HttpsWriter;
  if (c.kind == Change::Wifi) return forWifi(s, n, c);
  if (c.kind >= Change::Reconnect) return forClient(s, n, c);
  const std::string at = site(s);
  switch (c.kind) {
    case Change::Restart:
    case Change::PowerCycle: {
      const Device* d = n.device(c.id);
      const std::string dev = at + "devices/" + d->ext;
      if (fc::lower(read(s, dev)->root()["macAddress"].str()) != d->mac) throw Stop{"The console's official API lists another device under this ID."};
      if (c.kind == Change::Restart) return answered(s.send(W::Post, dev + "/actions", R"({"action":"RESTART"})"));
      return answered(s.send(W::Post, dev + "/interfaces/ports/" + std::to_string(c.port) + "/actions", R"({"action":"POWER_CYCLE"})"));
    }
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
    case Change::Internet: {
      const Client* k = n.client(c.id);
      if (c.on) return answered(s.send(W::Delete, at + "firewall/policies/" + find(s, at, n, *blockOf(n, c.id)).id, ""));
      const std::string from = zoneOf(n, *k)->ext, to = outside(n)->ext;
      // The console may have one that isn't known here yet, from a try whose answer got lost.
      const Net now = with(n, *read(s, kPolicies));
      if (const Policy* p = blockOf(now, c.id)) {  // it is there, but somebody disabled it, or put a policy in front of it that lets the client through
        if (!untouched(*p, k->mac)) throw Stop{kEdited};
        std::string id;
        const Outcome o = toggle(s, at, now, *p, true, id);
        if (o.how != Outcome::Done && o.how != Outcome::Already) return o;
        const Outcome m = first(s, at, from, to, id);
        return o.how == Outcome::Already ? m : Outcome{Outcome::Done, m.text.empty() ? o.text : m.text, m.top};
      }
      fc::JsonOut b;
      b.obj().b("enabled", true).s("name", std::string(kBlock) + nameOf(*k) + " (" + k->mac + ")").s("description", "Created by Linkglass");
      b.obj("action").s("type", "BLOCK").end();
      b.obj("source").s("zoneId", from).obj("trafficFilter").s("type", "MAC_ADDRESS").obj("macAddressFilter").arr("macAddresses").s({}, k->mac).end().end().end().end();
      b.obj("destination").s("zoneId", to).end();
      b.obj("ipProtocolScope").s("ipVersion", "IPV4_AND_IPV6").end();
      b.b("loggingEnabled", false).b("reportFlowEnabled", true).end();
      const fc::HttpReply r = s.send(W::Post, at + "firewall/policies", b.text());
      if (!r.done()) return answered(r);
      const Outcome m = first(s, at, from, to, fc::JsonDoc(r.body).root()["id"].str());
      return {Outcome::Done, m.text, m.top};
    }
    default: throw Stop{"Unknown change."};
  }
}
/** Whether one of Linkglass's policies is what keeps a client off the internet. One before it can let the client through. */
bool decides(const Net& n, const Policy& p, const std::string& mac) {
  const Trial t = tryConnection(n, {End::Client, mac}, {End::Internet}, "tcp", 443);
  return p.on && (t.answer == Trial::Unknown || t.decided == p.id);
}
}  // namespace

Outcome apply(Source& s, const Net& n, const Change& c) {
  std::string no = barred(n, c);
  if (no.empty()) no = invalid(n, c);
  if (no.empty()) {
    try {
      return tried(s, n, c);
    } catch (const Stop& e) {
      no = e.why;
    }
  }
  return {Outcome::Failed, no + " Nothing was changed."};
}
Outcome finish(Source& s, const Net& n, const Change& c) {
  const Client* k = n.client(c.id);
  const Policy* p = c.kind == Change::Internet && !c.on ? blockOf(n, c.id) : nullptr;
  if (!k || !p) return {Outcome::Already, ""};
  try {
    const std::string at = site(s);
    return first(s, at, zoneOf(n, *k)->ext, outside(n)->ext, find(s, at, n, *p).id);
  } catch (const Stop&) {
    return {Outcome::Failed, kLate};
  }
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
std::vector<const Device*> below(const Net& n, const std::string& mac) {
  std::vector<const Device*> v;
  std::set<std::string> seen{mac};
  for (bool more = true; more;) {
    more = false;
    for (const Device& d : n.devices)
      if (!seen.count(d.mac) && seen.count(d.upMac)) seen.insert(d.mac), v.push_back(&d), more = true;
  }
  return v;
}

bool cutsOff(const Net& n, const Change& c, const std::string& mac) {
  const Client* k = n.client(mac);
  if (!k || !k->online) return false;
  auto behind = [&](const std::string& device) {
    if (k->at == device) return true;
    for (const Device* d : below(n, device))
      if (d->mac == k->at) return true;
    return false;
  };
  if (c.kind == Change::Restart) return behind(c.id);
  if (c.kind == Change::Wifi) return !c.on && !k->wired && n.wlan(c.id) && k->ssid == n.wlan(c.id)->name;
  if (c.kind == Change::Internet || c.kind == Change::Access) return !c.on && c.id == mac;
  if (c.kind == Change::Reconnect) return c.id == mac;
  if (c.kind != Change::PowerCycle) return false;
  if (k->at == c.id && k->port == c.port) return true;
  for (const Device& d : n.devices)
    if (d.upMac == c.id && d.upPort == c.port && behind(d.mac)) return true;
  return false;
}
bool shows(const Net& n, const Change& c) {
  switch (c.kind) {
    case Change::Wifi: return n.wlan(c.id) && n.wlan(c.id)->on == c.on;
    case Change::Policy: return n.policy(c.id) && n.policy(c.id)->on == c.on;
    case Change::Logging: return n.policy(c.id) && n.policy(c.id)->log == c.on;
    case Change::Reporting: return n.policy(c.id) && n.policy(c.id)->reports == c.on;
    case Change::Internet: return (!blockOf(n, c.id) || !blockOf(n, c.id)->on) == c.on;
    case Change::Access: return n.record(c.id) && n.record(c.id)->blocked == !c.on;
    case Change::Name:
    case Change::Address: return n.record(c.id) && present(n, c) == c.text;
    default: return true;  // nothing to see but the device going away and coming back
  }
}
std::string overruled(const Net& n, const Change& c) {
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

std::string barred(const Net& n, const Change& c) {
  switch (c.kind) {
    case Change::Restart:
    case Change::PowerCycle: {
      const Device* d = n.device(c.id);
      if (!d) return "The device is no longer listed.";
      if (!d->online()) return "The device is offline.";
      if (d->ext.empty()) return "This console doesn't offer the official API for this device.";
      if (c.kind == Change::Restart) return "";
      const Port* p = d->port(c.port);
      return !p || !p->poe ? "This port doesn't supply PoE." : !p->feeding ? "This port isn't supplying power." : "";
    }
    case Change::Wifi: return n.wlan(c.id) ? "" : "The Wi-Fi network is no longer listed.";
    case Change::Policy:
    case Change::Logging:
    case Change::Reporting: {
      const Policy* p = n.policy(c.id);
      if (!p) return "The policy is no longer listed.";
      if (c.kind == Change::Policy && p->builtin) return "Built-in policies can't be disabled.";
      return c.kind == Change::Reporting && !p->canReport ? "Flow reporting isn't available for this policy." : "";
    }
    case Change::Internet: {
      const Client* k = n.client(c.id);
      if (!k) return "The client is no longer listed.";
      if (k->blocked) return "This client is blocked from the network. Unblock it first.";
      const Policy* p = blockOf(n, c.id);
      if (p && !untouched(*p, k->mac)) return kEdited;
      if (c.on) return p ? "" : "Linkglass has no policy that blocks this client.";
      const Zone *a = zoneOf(n, *k), *b = outside(n);
      if (!a || !b) return "The firewall zone of this client is unknown.";
      if (a->ext.empty() || b->ext.empty()) return "This console doesn't offer the official API for firewall zones.";
      return p && decides(n, *p, c.id) ? "Internet access is already blocked." : "";
    }
    case Change::Reconnect:
    case Change::Access:
    case Change::Name:
    case Change::Address: {
      const Client* k = n.client(c.id);
      if (!k) return "The client is no longer listed.";
      if (!n.record(c.id)) return n.missing.count("records") ? "This console doesn't give access to its client settings." : n.told("records") ? "The console has no settings for this client." : "Loading client settings.";
      if (c.kind == Change::Reconnect) return k->wired ? "Only wireless clients can be reconnected." : k->online ? "" : "The client is offline.";
      if (c.kind == Change::Access) return k->blocked != c.on ? c.on ? "This client isn't blocked." : "This client is already blocked." : !c.on && k == consoleOn(n) ? "The console runs on this client. Blocking it would cut the console off." : "";
      if (c.was && *c.was != present(n, c)) return changedSince(c);
      if (c.kind == Change::Name || !present(n, c).empty()) return "";
      const Network* w = homeOf(n, *k);
      return !w ? "The network of this client is unknown." : !w->dhcp ? "Fixed IPs need the DHCP server of " + w->name + ", which is off." : "";
    }
  }
  return "Unknown change.";
}

std::string present(const Net& n, const Change& c) {
  const Client* r = n.record(c.id);
  return !r ? "" : c.kind == Change::Name ? r->name : c.kind == Change::Address ? r->fixedIp : "";
}
std::string invalid(const Net& n, const Change& c) {
  if (!typed(c)) return "";
  if (c.kind == Change::Name) {
    if (c.text.empty()) return present(n, c).empty() ? "Enter a name." : "";
    return std::count_if(c.text.begin(), c.text.end(), [](char x) { return (x & 0xC0) != 0x80; }) > 128 ? "A name can have up to 128 characters." : "";
  }
  const Client *k = n.client(c.id), *r = n.record(c.id);
  const Network* w = k ? homeOf(n, *k) : nullptr;
  if (c.text.empty()) return present(n, c).empty() ? "Enter an IP address." : r && !r->dns.empty() ? "Used by a local DNS record. Remove that in UniFi first." : "";
  uint32_t ip, first, last;
  if (!ipv4(c.text, ip) || ipText(ip) != c.text) return "Enter an IPv4 address.";
  if (!w || !w->dhcp || !edges(*w, first, last)) return "This client's network has no DHCP server.";
  if (ip < first || ip > last) return "The address has to be in " + w->name + " (" + subnetText(*w) + ").";
  if (ip == first || ip == last) return "This address can't be given to a client.";
  if (c.text == w->address) return "The gateway uses this address.";
  for (const Device& d : n.devices)
    if (d.ip == c.text) return d.name + " uses this address.";
  for (const Client& x : n.clients)
    if (x.mac != c.id && x.online && x.ip == c.text) return nameOf(x) + " uses this address.";
  if (n.known)
    for (const auto& [mac, x] : *n.known)
      if (mac != c.id && x.fixedIp == c.text) return nameOf(n.client(mac) ? *n.client(mac) : x) + " has this fixed IP.";
  return "";
}

std::string verb(const Net& n, const Change& c) {
  const bool none = c.text.empty() && !present(n, c).empty();
  switch (c.kind) {
    case Change::Restart: return "Restart";
    case Change::PowerCycle: return "Power Cycle";
    case Change::Internet: return c.on ? "Allow" : "Block";
    case Change::Reconnect: return "Reconnect";
    case Change::Access: return c.on ? "Unblock" : "Block";
    case Change::Name: return none ? "Remove Name" : "Rename";
    case Change::Address: return none ? "Remove Fixed IP" : "Set Fixed IP";
    default: return c.on ? "Enable" : "Disable";
  }
}

static std::string subject(const Net& n, const Change& c) {
  const Device* d = n.device(c.id);
  const Client* k = n.client(c.id);
  switch (c.kind) {
    case Change::Restart: return d ? d->name : "device";
    case Change::PowerCycle: return (d ? d->name : "device") + ", port " + std::to_string(c.port);
    case Change::Wifi: return n.wlan(c.id) ? n.wlan(c.id)->name : "";
    case Change::Policy:
    case Change::Logging:
    case Change::Reporting: return n.policy(c.id) ? n.policy(c.id)->name : "";
    default: return k ? nameOf(*k) : "client";
  }
}
std::string question(const Net& n, const Change& c) {
  const std::string who = subject(n, c);
  switch (c.kind) {
    case Change::Restart: return "Restart " + who + "?";
    case Change::PowerCycle: return "Power cycle " + who + "?";
    case Change::Wifi: return verb(n, c) + " Wi-Fi network " + quoted(who) + "?";
    case Change::Policy: return verb(n, c) + " policy " + quoted(who) + "?";
    case Change::Logging: return verb(n, c) + " logging for " + quoted(who) + "?";
    case Change::Reporting: return verb(n, c) + " flow reporting for " + quoted(who) + "?";
    case Change::Internet: return verb(n, c) + " internet access for " + who + "?";
    case Change::Reconnect:
    case Change::Access: return verb(n, c) + " " + who + "?";
    case Change::Name: return "Rename " + who;
    case Change::Address: return "Fixed IP for " + who;
  }
  return "";
}
std::string noted(const Net& n, const Change& c, bool works) {
  const std::string who = subject(n, c);
  switch (c.kind) {
    case Change::Restart: return who + ": restart requested";  // whether it was done is not for the console's settings to tell
    case Change::PowerCycle: return who + ": power cycle requested";
    case Change::Wifi: return "Wi-Fi network " + who + (c.on ? " enabled" : " disabled");
    case Change::Policy: return "Firewall policy " + who + (c.on ? " enabled" : " disabled");
    case Change::Logging: return "Firewall policy " + who + (c.on ? ": logging enabled" : ": logging disabled");
    case Change::Reporting: return "Firewall policy " + who + (c.on ? ": flow reporting enabled" : ": flow reporting disabled");
    case Change::Internet: return who + (c.on ? works ? ": internet access allowed" : ": block policy deleted" : works ? ": internet access blocked" : ": block policy set");
    case Change::Reconnect: return who + ": reconnect requested";
    case Change::Access: return who + (c.on ? ": unblocked" : ": blocked");
    case Change::Name: return who + (c.text.empty() ? ": name removed" : ": renamed to " + quoted(c.text));
    case Change::Address: return who + (c.text.empty() ? ": fixed IP removed" : ": fixed IP set to " + c.text);
  }
  return "";
}

std::string named(const Net& n, const Change& c, std::string sentence) {
  if (sentence.size() > 1 && islower(static_cast<unsigned char>(sentence[1]))) sentence[0] = static_cast<char>(tolower(static_cast<unsigned char>(sentence[0])));
  const bool policy = c.kind == Change::Policy || c.kind == Change::Logging || c.kind == Change::Reporting;
  return (c.kind == Change::Wifi ? "Wi-Fi network " : policy ? "Firewall policy " : "") + subject(n, c) + ": " + sentence;
}

/** Whether a hardware address is one the device made up, which it may do again. */
static bool random(const std::string& mac) { return mac.size() > 1 && (mac[1] == '2' || mac[1] == '6' || mac[1] == 'a' || mac[1] == 'e'); }

std::vector<std::string> effects(const Net& n, const Change& c) {
  std::vector<std::string> v;
  auto clientsOn = [&](const std::string& mac) {
    auto it = n.onDevice.find(mac);
    return it == n.onDevice.end() ? 0 : static_cast<int>(it->second.size());
  };
  /** Who goes offline with a device: everyone on it and on what hangs off it. */
  auto offline = [&](const Device& d) -> std::string {
    int clients = clientsOn(d.mac);
    std::vector<std::string> gear;
    for (const Device* x : below(n, d.mac)) clients += clientsOn(x->mac), gear.push_back(x->name);
    if (!clients && gear.empty()) return "No clients or devices are connected to it.";
    std::string s = clients ? fc::plural(clients, "client", "clients") : "";
    if (!gear.empty()) s += (s.empty() ? "" : " and ") + fc::plural(static_cast<long long>(gear.size()), "device", "devices") + " (" + fc::listOf(gear) + ")";
    return s + (clients + static_cast<int>(gear.size()) == 1 ? " loses its connection" : " lose their connection") + " until it is back online.";
  };
  switch (c.kind) {
    case Change::Restart: {
      const Device* d = n.device(c.id);
      if (!d) break;
      if (d->kind == Kind::Gateway) v = {"The internet connection and traffic between networks stop until it is back online."};
      v.push_back(offline(*d));
      if (d->code == n.consoleCode) v.push_back("The console runs on this device, so Linkglass is disconnected too.");
      v.push_back("A restart takes a few minutes.");
      break;
    }
    case Change::PowerCycle: {
      std::vector<std::string> who;
      std::string rest;
      for (const Device& x : n.devices)
        if (x.upMac == c.id && x.upPort == c.port) who.push_back(x.name), rest = offline(x);
      if (auto it = n.onPort.find({c.id, c.port}); it != n.onPort.end())
        for (int i : it->second) who.push_back(nameOf(n.clients[i]));
      v = {"PoE on this port is switched off and on again. " + (who.empty() ? "The device connected to it restarts." : fc::listOf(who) + (who.size() == 1 ? " restarts." : " restart."))};
      if (!rest.empty()) v.push_back(rest);
      break;
    }
    case Change::Wifi: {
      const Wlan* w = n.wlan(c.id);
      if (!w) break;
      if (c.on) v = {"Access points start broadcasting it, and known clients reconnect."};
      else v = {"Access points stop broadcasting it. " + (w->clients ? fc::plural(w->clients, "client is", "clients are") + " connected and will be disconnected." : std::string("No clients are connected."))};
      v.push_back("The network keeps its password and other settings.");
      break;
    }
    case Change::Policy:
      if (const Policy* p = n.policy(c.id)) {
        const std::string what = zoneName(n, p->from.zoneId) + " to " + zoneName(n, p->to.zoneId) + ": " + describe(n, *p) + " (" + fc::lower(p->action) + ")";
        v = {what + ".", c.on ? "The gateway applies it again in its place in the list." : "Traffic it matches is decided by the policies after it. The policy is kept and can be enabled again."};
      }
      break;
    case Change::Logging: v = {c.on ? "The gateway writes a syslog entry for matching traffic. It is only kept if the console sends its logs to a syslog server." : "The gateway stops writing syslog entries for this policy."}; break;
    case Change::Reporting: v = {c.on ? "Traffic that matches this policy is listed on the Flows page." : "Traffic that matches this policy is no longer listed on the Flows page. The policy keeps working."}; break;
    case Change::Internet: {
      const Client* k = n.client(c.id);
      if (!k) break;
      if (c.on) {
        v = {"Deletes the firewall policy that Linkglass created to block it."};
        break;
      }
      if (const Policy* p = blockOf(n, c.id)) {
        v = {std::string(p->on ? "Moves the firewall policy that Linkglass created to block it to the top of the list for its zone." : "Enables the firewall policy that Linkglass created to block it, first in the list for its zone."), "Access to the local network stays as it is."};
        break;
      }
      v = {"Creates a firewall policy that blocks traffic from its MAC address (" + k->mac + ") to the internet, first in the list for its zone.", "Access to the local network stays as it is. The policy can be removed here or in UniFi."};
      if (random(k->mac)) v.push_back("This client uses a private MAC address. The policy no longer matches if that changes.");
      break;
    }
    case Change::Reconnect: v = {"The access point disconnects it. Most clients are back within a few seconds, and may choose another access point or band."}; break;
    case Change::Access:
      if (c.on) {
        v = {"It can connect to the network again."};
        if (const Policy* p = blockOf(n, c.id); p && p->on) v.push_back("Its internet access stays blocked by the firewall policy that Linkglass created.");
        break;
      }
      v = {"The client is disconnected and can't use the network, wired or wireless, until it is unblocked here or in UniFi."};
      if (barred(n, {Change::Internet, c.id, 0, false}).empty()) v.push_back("To block only its internet access, use Internet Access instead.");
      if (random(c.id)) v.push_back("This client uses a private MAC address. The block no longer applies if that changes.");
      break;
    case Change::Name: v = {"The name is stored on the console, so it changes in UniFi too." + std::string(present(n, c).empty() ? "" : " Leave the field empty to remove it.")}; break;
    case Change::Address: {
      const Client* k = n.client(c.id);
      const Network* w = k ? homeOf(n, *k) : nullptr;
      v = {"The DHCP server" + (w ? " of " + w->name : "") + " reserves the address for this client, which gets it the next time it connects or renews its lease." + (present(n, c).empty() ? "" : " Leave the field empty to remove the fixed IP.")};
      if (random(c.id)) v.push_back("This client uses a private MAC address. The fixed IP no longer applies if that changes.");
      break;
    }
  }
  if (const Client* own = consoleOn(n); own && c.id == own->mac) {
    if (c.kind == Change::Address) v.push_back("The console runs on this client. At a new address, Linkglass and your UniFi devices have to find it again.");
    if (c.kind == Change::Internet && !c.on) v.push_back("The console runs on this client. Without internet access it gets no updates and can't be reached from outside.");
    if (c.kind == Change::Reconnect) v.push_back("The console runs on this client, so Linkglass is disconnected for a moment too.");
  } else if (own && cutsOff(n, c, own->mac)) {
    v.push_back("The console is connected through it, so Linkglass can lose its connection too.");
  }
  return v;
}

}  // namespace net
