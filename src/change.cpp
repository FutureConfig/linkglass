#include "change.h"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <set>
#include <tuple>

#include "rules.h"
#include "send.h"

namespace net {

namespace sending {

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
std::string enabled(fc::Json was, bool on) {
  fc::JsonOut o;
  o.obj();
  for (fc::Json c : was) {
    if (c.key() == "enabled") o.b("enabled", on);
    else if (c.key() != "id" && c.key() != "metadata" && c.key() != "index") copy(o, c.key(), c);
  }
  o.end();
  return o.take();
}

/** Whether two values say the same, in whatever order their parts were written. */
static bool same(fc::Json a, fc::Json b) {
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
std::vector<std::string> differences(fc::Json a, fc::Json b, const Matters& matters) {
  std::set<std::string> names;
  auto side = [&](fc::Json x, fc::Json y) {
    for (fc::Json c : x)
      if (matters(c.key()) && !same(c, y[c.key()])) names.insert(std::string(c.key()));
  };
  side(a, b), side(b, a);
  return {names.begin(), names.end()};
}
fc::Json byId(const fc::JsonDoc& d, const std::string& id) {
  for (fc::Json x : listIn(d))
    if (x["_id"].view() == id) return x;
  return {};
}

Doc fetch(Source& s, const std::string& path, const std::string& gone) {
  fc::HttpReply r = s.get(path, 15000);
  Doc d(new fc::JsonDoc(std::move(r.body)));
  if (r.ok() && d->ok() && !read::refused(*d)) return d;
  const bool official = fc::startsWith(path, O);
  if (r.status == 401 || r.status == 403) throw Stop{official ? "The API key isn't allowed to use UniFi's official API." : "The API key isn't allowed to read this setting."};
  if (r.status == 404) throw Stop{!gone.empty() ? gone : official ? "The console doesn't know this item, or doesn't offer the official API." : "The console doesn't know this item."};
  if (r.ok()) throw Stop{"The console gave no usable answer."};
  throw Stop{r.status ? fc::fmt("The console returned error %d.", r.status) : (r.error.empty() ? "The console isn't responding" : r.error) + "."};
}
/** The undocumented API gives a code when it refuses. What those that come up here mean. */
static std::string meaning(const std::string& code) {
  static constexpr std::pair<std::string_view, const char*> known[] = {{"api.err.UnknownStation", "The client isn't connected."},
                                                                       {"api.err.UnknownDevice", "The console doesn't know this device."},
                                                                       {"api.err.DeviceOffline", "The device is offline."},
                                                                       {"api.err.IdInvalid", "It is no longer on the console."},
                                                                       {"api.err.NotFound", "The console doesn't know this command."},
                                                                       {"api.err.NoPermission", "The API key isn't allowed to do this."},
                                                                       {"api.err.InvalidPayload", "The console doesn't accept these values."},
                                                                       {"api.err.InvalidObject", "The console doesn't accept these values."},
                                                                       {"api.err.InvalidValue", "The console doesn't accept these values."},
                                                                       {"api.err.ObjectReferredBy", "Something else on the console still uses it."},
                                                                       {"api.err.InvalidTarget", "The access point can't do this scan."},
                                                                       {"api.err.InvalidFixedIP", "This address can't be used as a fixed IP."},
                                                                       {"api.err.FixedIpAlreadyUsedByClient", "Another client has this fixed IP."},
                                                                       {"api.err.LocalDnsRecordRequiresFixedIp", "The client's local DNS record needs a fixed IP."}};
  for (const auto& [is, means] : known)
    if (code == is) return means;
  return code.empty() ? "" : code + ".";
}
Outcome answered(fc::HttpReply r) {
  const Doc d(new fc::JsonDoc(std::move(r.body)));
  const fc::Json meta = d->root()["meta"];
  if (r.done() && !read::refused(*d)) return {Outcome::Done, ""};
  if (!r.sent) return {Outcome::Failed, (r.error.empty() ? "The console isn't responding" : r.error) + ". Nothing was changed."};
  if (r.status == 401 || r.status == 403) return {Outcome::Failed, "The API key isn't allowed to make this change."};
  if (!r.status || r.status >= 500)
    return {Outcome::Unsure, (r.status ? fc::fmt("The console returned error %d", r.status) : std::string("The console didn't confirm the change")) + ". Check whether it was applied before trying again."};
  std::string say = meta ? meta["msg"].str() : d->root()["message"].str();
  if (meta || fc::startsWith(say, "api.err.")) say = meaning(say);
  if (say.size() > 240) say = say.substr(0, say.rfind(' ', 240)) + "\xE2\x80\xA6";
  return {Outcome::Failed, "The console rejected the change" + (r.done() ? "" : fc::fmt(" (error %d)", r.status)) + (say.empty() ? "." : ": " + say)};
}
std::string sideEffects(Source& s, const std::string& path, const std::string& what, fc::Json before, const std::function<fc::Json(const fc::JsonDoc&)>& find, const Matters& matters) {
  try {
    const Doc after = fetch(s, path);
    const auto v = differences(before, find(*after), matters);
    return v.empty() ? "" : "Other settings of this " + what + " changed too: " + fc::join(v, ", ") + ".";
  } catch (const Stop&) {
    return "The change was accepted, but the other settings of this " + what + " couldn't be compared.";
  }
}

std::string site(Source& s) {
  const Doc d = fetch(s, O + "sites");
  for (fc::Json x : d->root()["data"])
    if (x["internalReference"].view() == "default") return O + "sites/" + x["id"].str() + "/";
  throw Stop{"The console doesn't list its site in the official API."};
}

}  // namespace sending

using namespace sending;

namespace {
/** The same for one of a list, by its id. */
std::string sideEffects(Source& s, const std::string& list, const fc::JsonDoc& before, const std::string& id, const std::string& what, const Matters& matters) {
  return sending::sideEffects(s, list, what, byId(before, id), [&](const fc::JsonDoc& d) { return byId(d, id); }, matters);
}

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

const std::string kWlans = A + "rest/wlanconf", kScans = A + "stat/spectrum-scan", kExclusions = A + "get/setting/ips_suppression", kPolicies = V + "firewall-policies", kLimits = A + "rest/usergroup";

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
  Found f{fetch(s, kPolicies)};
  const Net fresh = with(n, *f.list);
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
  if (std::count_if(fresh.policies.begin(), fresh.policies.end(), [&](const Policy& x) { return x.name == p.name && x.from.zoneId == p.from.zoneId && x.to.zoneId == p.to.zoneId; }) != static_cast<ptrdiff_t>(hits.size()))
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

/** Enables or disables a policy. `id` becomes its id in the official API. */
Outcome toggle(Source& s, const std::string& at, const Net& n, const Policy& p, bool on, std::string& id) {
  const Found f = find(s, at, n, p);
  id = f.id;
  if (f.one->root()["enabled"].flag() == on) return {Outcome::Already, ""};
  Outcome o = answered(s.send(fc::HttpsWriter::Put, at + "firewall/policies/" + id, enabled(f.one->root(), on)));
  if (o.how == Outcome::Done) o.text = sideEffects(s, kPolicies, *f.list, p.id, "policy", [](std::string_view k) { return k != "enabled" && k != "hits" && k != "last_hit" && k != "index"; });
  return o;
}

/** For one that stops traffic, and for one that lets it through. */
constexpr const char *kLate = "The policy couldn't be moved to the top of the list. An earlier policy may still allow some traffic.",
                     *kLateToo = "The policy couldn't be moved to the top of the list. An earlier policy may still block this traffic.";
/** Moves a policy in front of the person's others for the same two zones, which stay in their order. `like` has those zones, and what it does. */
Outcome first(Source& s, const std::string& at, const Net& n, const Policy& like, const std::string& id) {
  const char* const late = like.action == "ALLOW" ? kLateToo : kLate;
  Outcome o{Outcome::Failed, late};
  if (id.empty()) return o;
  const std::string path = at + "firewall/policies/ordering?sourceFirewallZoneId=" + n.zone(like.from.zoneId)->ext + "&destinationFirewallZoneId=" + n.zone(like.to.zoneId)->ext;
  try {
    for (bool sent = false;; sent = true) {
      const Doc d = fetch(s, path);
      const fc::Json now = d->root()["orderedFirewallPolicyIds"];
      if (now["beforeSystemDefined"][size_t{0}].view() == id) return {sent ? Outcome::Done : Outcome::Already, "", true};
      if (sent) return {Outcome::Failed, late};  // whatever the answer was, this second look tells what came of it
      fc::JsonOut b;
      b.obj().obj("orderedFirewallPolicyIds").arr("beforeSystemDefined").s({}, id);
      for (const char* list : {"beforeSystemDefined", "afterSystemDefined"}) {
        if (list[0] == 'a') b.end().arr(list);
        for (fc::Json x : now[list])
          if (x.view() != id) b.s({}, x.view());
      }
      b.end().end().end();
      o = answered(s.send(fc::HttpsWriter::Put, path, b.text()));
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

/** One end of a policy in the official API's words. */
void side(fc::JsonOut& b, const Net& n, const char* key, const Match& m) {
  b.obj(key).s("zoneId", n.zone(m.zoneId)->ext);
  if (m.what != Match::Any || !m.ports.empty()) {
    b.obj("trafficFilter");
    auto list = [&](const char* type, const char* filter, const char* of) { b.s("type", type).obj(filter).arr(of); };
    switch (m.what) {
      case Match::Macs:
        list("MAC_ADDRESS", "macAddressFilter", "macAddresses");
        for (const std::string& v : m.values) b.s({}, v);
        b.end().end();
        break;
      case Match::Ips:
        b.s("type", "IP_ADDRESS").obj("ipAddressFilter").s("type", "IP_ADDRESSES").b("matchOpposite", false).arr("items");
        for (const std::string& v : m.values) b.obj().s("type", v.find('/') == std::string::npos ? "IP_ADDRESS" : "SUBNET").s("value", v).end();
        b.end().end();
        break;
      case Match::Networks:
        list("NETWORK", "networkFilter", "networkIds");
        for (const std::string& v : m.values) b.s({}, n.network(v)->ext);
        b.end().b("matchOpposite", false).end();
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
      default: b.s("type", "PORT");
    }
    if (!m.ports.empty()) {
      b.obj("portFilter").s("type", "PORTS").b("matchOpposite", false).arr("items");
      for (const std::string& v : fc::split(m.ports, ',')) b.obj().s("type", "PORT_NUMBER").n("value", atoi(v.c_str())).end();
      b.end().end();
    }
    b.end();
  }
  b.end();
}
/** A policy as the official API wants it. */
std::string inFull(const Net& n, const Rule& r) {
  const Policy& p = r.policy;
  fc::JsonOut b;
  b.obj().b("enabled", true).s("name", p.name).s("description", kMade);
  b.obj("action").s("type", p.action);
  if (p.action == "ALLOW") b.b("allowReturnTraffic", p.answers);
  b.end();
  side(b, n, "source", p.from), side(b, n, "destination", p.to);
  b.obj("ipProtocolScope").s("ipVersion", p.ip == "IPV4" ? "IPV4" : p.ip == "IPV6" ? "IPV6" : "IPV4_AND_IPV6");
  if (p.protocol == "tcp_udp") b.obj("protocolFilter").s("type", "PRESET").obj("preset").s("name", "TCP_UDP").end().end();
  else if (p.protocol != "all") b.obj("protocolFilter").s("type", "NAMED_PROTOCOL").obj("protocol").s("name", fc::upper(p.protocol)).end().b("matchOpposite", false).end();
  b.end().b("loggingEnabled", false).b("reportFlowEnabled", true);
  if (!r.hours.always()) {
    static const char* const days[] = {"MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY", "SUNDAY"};
    b.obj("schedule").s("mode", r.hours.days == 127 ? "EVERY_DAY" : "EVERY_WEEK");
    if (r.hours.days != 127) {
      b.arr("repeatOnDays");
      for (int i = 0; i < 7; i++)
        if (r.hours.days >> i & 1) b.s({}, days[i]);
      b.end();
    }
    const auto clock = [](int m) { return fc::fmt("%02d:%02d", m / 60 % 24, m % 60); };
    if (r.hours.from != r.hours.until) b.obj("timeFilter").s("startTime", clock(r.hours.from)).s("stopTime", clock(r.hours.until)).end();
    b.end();
  }
  return b.end().take();
}
/** Creates a policy in front of the person's others for its two zones. */
Outcome create(Source& s, const std::string& at, const Net& n, const Rule& r) {
  const fc::HttpReply reply = s.send(fc::HttpsWriter::Post, at + "firewall/policies", inFull(n, r));
  if (!reply.done()) return answered(reply);
  const Outcome m = first(s, at, n, r.policy, fc::JsonDoc(reply.body).root()["id"].str());
  return {Outcome::Done, m.text, m.top};
}
/** What one end matches, in one form: the console has several for one and the same address. */
Match plain(Match m) {
  if (m.what == Match::Any && !m.macs.empty()) m.what = Match::Macs, m.values = std::move(m.macs), m.macs.clear();
  if (m.what == Match::Clients) m.what = Match::Macs;
  for (std::string& v : m.values) v = m.what == Match::Networks ? v : fc::lower(v);
  std::sort(m.values.begin(), m.values.end());
  return m;
}
constexpr const char* kTaken = "A policy with this name already exists. Check it on the Firewall page.";
/** One of Linkglass's with the same name between the same zones. It said the same when it was made. */
const Policy* namesakeOf(const Net& n, const Rule& r) {
  for (const Policy& p : n.policies)
    if (!p.builtin && p.name == r.policy.name && p.action == r.policy.action && p.from.zoneId == r.policy.from.zoneId && p.to.zoneId == r.policy.to.zoneId) return &p;
  return nullptr;
}
/** Whether it comes before every other policy somebody made for its two zones. */
bool leads(const Net& n, const Policy& p) {
  for (const Policy& x : n.policies)
    if (!x.builtin && x.from.zoneId == p.from.zoneId && x.to.zoneId == p.to.zoneId) return x.id == p.id;
  return false;
}
/** The policy that keeps a client off the internet. */
Rule withoutInternet(const Net& n, const Client& k) {
  Rule r;
  Policy& p = r.policy;
  p.name = std::string(kBlock) + nameOf(k) + " (" + k.mac + ")", p.action = "BLOCK", p.protocol = "all", p.ip = "BOTH";
  p.from.zoneId = zoneOf(n, k)->id, p.from.what = Match::Macs, p.from.values = {k.mac}, p.to.zoneId = outside(n)->id;
  return r;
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
  static const std::set<std::string_view> all = {"name", "note", "blocked", "use_fixedip", "fixed_ip", "local_dns_record", "local_dns_record_enabled", "fixed_ap_enabled", "fixed_ap_mac", "virtual_network_override_enabled", "virtual_network_override_id", "usergroup_id", "fingerprint_override", "dev_id_override"};
  return all.count(name) != 0;
}
/** The same for a device. */
bool deviceSetting(std::string_view name) {
  static const std::set<std::string_view> all = {"name", "led_override", "led_override_color", "led_override_color_brightness", "port_overrides", "config_network", "mgmt_network_id", "disabled", "stp_priority", "stp_version", "jumboframe_enabled", "flowctrl_enabled", "snmp_contact", "snmp_location", "outdoor_mode_override", "lcm_brightness", "lcm_brightness_override", "lcm_night_mode_enabled"};
  return all.count(name) != 0;
}
/** What is set by a change of one thing, in the middle of a sentence. */
const char* settingOf(Change::Kind k) {
  switch (k) {
    case Change::Led: return "LED setting";
    case Change::Address: return "fixed IP";
    case Change::Note: return "note";
    case Change::Host: return "local DNS name";
    case Change::Limit: return "speed limit";
    case Change::Lock: return "access point";
    case Change::Type: return "device type";
    default: return "name";
  }
}
std::string changedSince(const Change& c) { return sending::changedSince(std::string("The ") + settingOf(c.kind)); }
/** What it should be then, in the form of present(). */
std::string wanted(const Change& c) { return c.kind == Change::Limit ? c.limit->id : c.kind == Change::Type ? c.type ? std::to_string(c.type) : "" : c.text; }
/** The client the console runs on, where that is no gateway but a Cloud Key or a computer. Or null. */
const Client* consoleOn(const Net& n) {
  for (const Client& c : n.clients)
    if (c.online && !c.ip.empty() && std::find(n.consoleAt.begin(), n.consoleAt.end(), c.ip) != n.consoleAt.end()) return &c;
  return nullptr;
}
/** The network a client is on, or was last: only an address in it is of any use to it. */
const Network* homeOf(const Net& n, const Client& k) { return n.network(k.networkId); }
/** A client that is listed, or one the console only has on record. */
const Client* known(const Net& n, const std::string& mac) {
  const Client* c = n.client(mac);
  return c ? c : n.record(mac);
}

/** A Wi-Fi network. The undocumented API changes only what it is given, and the network's password stays where it is. */
Outcome forWifi(Source& s, const Net& n, const Change& c) {
  const Doc before = fetch(s, kWlans);
  const fc::Json was = byId(*before, c.id);
  if (!was) throw Stop{"The Wi-Fi network is no longer on the console."};
  if (was["name"].view() != n.wlan(c.id)->name) throw Stop{"The Wi-Fi network has been renamed on the console in the meantime. Check it and try again."};
  if (was["enabled"].flag(true) == c.on) return {Outcome::Already, ""};
  Outcome o = answered(s.send(fc::HttpsWriter::Put, kWlans + "/" + c.id, fc::JsonOut().obj().b("enabled", c.on).end().text()));
  if (o.how == Outcome::Done) o.text = sideEffects(s, kWlans, *before, c.id, "network", [](std::string_view k) { return k != "enabled"; });
  return o;
}

/** Has an access point measure its channels. The answer comes at once, the results when it is done. */
Outcome forScan(Source& s, const Net& n, const Change& c) {
  const Device& d = *n.device(c.id);
  Net fresh = n;  // somebody else may have started one
  read::scans(fetch(s, kScans)->root()["data"], fresh);
  if (scanningOf(fresh, d.mac)) return {Outcome::Already, ""};
  fc::JsonOut b;
  b.obj().s("cmd", c.kind == Change::FullScan ? "spectrum-scan" : "quick-scan").s("mac", d.mac);
  if (c.kind == Change::QuickScan) b.s("scan-band", c.band == Band::G2 ? "ng" : c.band == Band::G5 ? "na" : "6e").n("scan-bw", radioOf(d, c.band)->width);
  return answered(s.send(fc::HttpsWriter::Post, A + "cmd/devmgr", b.end().text()));
}

constexpr std::string_view wayName(const Exclusion& e) { return e.way == Exclusion::Source ? "src" : e.way == Exclusion::Destination ? "dest" : "both"; }
/** The console's lists of what is left alone, with one entry more or less, and all else in them as it was. */
std::string excluding(fc::Json was, const Exclusion& e, bool on) {
  const bool all = e.value.empty();
  auto is = [&](fc::Json j) { return j["mode"].view() == e.mode && j["value"].view() == e.value && j["direction"].str("both") == wayName(e); };
  fc::JsonOut o;
  o.obj();
  /** A list of addresses. `mine`: this is the one the entry goes in, or comes from. */
  auto addresses = [&](const char* key, fc::Json list, bool mine) {
    o.arr(key);
    for (fc::Json x : list)
      if (on || !mine || !is(x)) copy(o, {}, x);
    if (on && mine && !all) o.obj().s("mode", e.mode).s("value", e.value).s("direction", wayName(e)).end();
    o.end();
  };
  /** The signatures. One can be in there more than once, and counts as suppressed for all traffic if any of them says so. */
  auto signatures = [&](fc::Json list) {
    bool met = false;
    o.arr("alerts");
    for (fc::Json a : list) {
      if (a["id"].i64() != e.signature || a["gid"].i(1) != e.gid) {
        copy(o, {}, a);
        continue;
      }
      const bool first = !met;
      met = true;
      if (!on && all) continue;
      bool left = on;  // without an address it would suppress nothing, and goes too
      for (fc::Json x : a["tracking"]) left = left || !is(x);
      if (!left) continue;
      o.obj();
      for (fc::Json c : a) {
        if (c.key() == "type" && on && all) o.s("type", "all");
        else if (c.key() == "tracking") addresses("tracking", c, !on || first);
        else copy(o, c.key(), c);
      }
      if (!a["tracking"].isArr() && on && first) addresses("tracking", {}, true);
      o.end();
    }
    if (on && !met) {
      o.obj().n("id", static_cast<double>(e.signature)).n("gid", e.gid);
      if (!e.name.empty()) o.s("signature", e.name);
      if (!e.category.empty()) o.s("category", e.category);
      o.s("type", all ? "all" : "track");
      addresses("tracking", {}, true);
      o.end();
    }
    o.end();
  };
  bool wrote = false;
  for (fc::Json c : was) {
    if (c.key() == "whitelist" && !e.signature) addresses("whitelist", c, true), wrote = true;
    else if (c.key() == "alerts" && e.signature) signatures(c), wrote = true;
    else copy(o, c.key(), c);
  }
  if (!wrote && e.signature) signatures({});
  if (!wrote && !e.signature) addresses("whitelist", {}, true);
  return o.end().take();
}
bool listed(const std::vector<Exclusion>& all, const Exclusion& e) {
  return std::any_of(all.begin(), all.end(), [&](const Exclusion& x) { return x.same(e); });
}
/** A signature that is suppressed for all traffic has no use for single addresses. */
bool covered(const std::vector<Exclusion>& all, Exclusion e) {
  if (!e.signature || e.value.empty()) return false;
  e.way = Exclusion::Both, e.mode.clear(), e.value.clear();
  return listed(all, e);
}
constexpr const char* kSuppressed = "This signature is already suppressed for all traffic.";
/** What intrusion prevention leaves alone. The console only takes all of it at once, so it is read right before. */
Outcome forExclusion(Source& s, const Change& c) {
  const Exclusion& e = *c.exclusion;
  auto lists = [](const Doc& d) { return d->root()["data"][size_t{0}]; };
  const Doc before = fetch(s, kExclusions);
  if (!lists(before)["whitelist"].isArr() && !lists(before)["alerts"].isArr()) throw Stop{"The console gave no usable answer."};
  Net was, is;
  read::exclusions(before->root()["data"], was);
  if (listed(was.exclusions, e) == c.on) return {Outcome::Already, ""};
  if (c.on && covered(was.exclusions, e)) throw Stop{kSuppressed};
  Outcome o = answered(s.send(fc::HttpsWriter::Put, A + "set/setting/ips_suppression", excluding(lists(before), e, c.on)));
  if (o.how != Outcome::Done) return o;
  auto kept = [&](const Net& a, const Net& b) {  // all but the entry itself, and what it says for all traffic
    return std::all_of(a.exclusions.begin(), a.exclusions.end(), [&](const Exclusion& x) { return x.same(e) || (e.value.empty() && x.signature == e.signature && x.gid == e.gid) || listed(b.exclusions, x); });
  };
  try {
    read::exclusions(fetch(s, kExclusions)->root()["data"], is);
    if (!kept(was, is) || !kept(is, was)) o.text = "Other exclusions changed too.";
  } catch (const Stop&) {
    o.text = "The change was accepted, but the other exclusions couldn't be compared.";
  }
  return o;
}

/** Flashes the LED of a device, or changes its name or what the LED does. The undocumented API changes only what it is given. */
Outcome forDevice(Source& s, const Net& n, const Change& c) {
  using W = fc::HttpsWriter;
  const Device& d = *n.device(c.id);
  fc::JsonOut b;
  b.obj();
  if (c.kind == Change::Locate) return answered(s.send(W::Post, A + "cmd/devmgr", b.s("cmd", c.on ? "set-locate" : "unset-locate").s("mac", d.mac).end().text()));
  const std::string path = A + "stat/device/" + d.mac;
  const Doc before = fetch(s, path);
  const fc::Json was = byId(*before, d.id);
  if (fc::lower(was["mac"].view()) != d.mac) throw Stop{"The device is no longer on the console."};
  const bool title = c.kind == Change::Title;
  const std::string now = title ? was["name"].str() : was["led_override"].str("default");
  if (now == c.text) return {Outcome::Already, ""};
  if (now != c.was.value_or(present(n, c))) throw Stop{changedSince(c)};
  Outcome o = answered(s.send(W::Put, A + "rest/device/" + d.id, b.s(title ? "name" : "led_override", c.text).end().text()));
  if (o.how == Outcome::Done) o.text = sideEffects(s, path, *before, d.id, "device", [&](std::string_view x) { return deviceSetting(x) && x != (title ? "name" : "led_override"); });
  return o;
}

/** Older consoles have a path of its own for it. It is only tried when the other was refused, so that no more than one test starts. */
Outcome forSpeedTest(Source& s, const Net& n, const Change& c) {
  using W = fc::HttpsWriter;
  Net fresh = n;
  read::gateway(fetch(s, A + "stat/device/" + c.id)->root()["data"], fresh);
  if (fresh.testing) return {Outcome::Already, ""};
  const fc::HttpReply r = s.send(W::Post, A + "cmd/devmgr", fc::JsonOut().obj().s("cmd", "speedtest").s("mac", c.id).end().text());
  const bool refused = r.sent && (r.status == 400 || r.status == 404 || r.status == 405 || (r.done() && read::refused(fc::JsonDoc(r.body))));
  return answered(refused ? s.send(W::Post, A + "cmd/devmgr/speedtest", "{}") : r);
}

/** The id of the speed limit to give to a client: the chosen one, one with the same speeds, or a new one. `made` is the name of that. */
std::string limitFor(Source& s, const SpeedLimit& l, std::string& made, Outcome& o) {
  Net all;
  read::limits(fetch(s, kLimits)->root()["data"], all);
  auto fits = [&](const Net& in) -> std::string {
    for (const SpeedLimit& x : in.limits)
      if (l.id.empty() ? !x.builtin && x.down == l.down && x.up == l.up : x.id == l.id) return x.id;
    return "";
  };
  if (l.id.empty() && l.none()) return "";
  std::string id = fits(all);
  if (id.empty() && !l.id.empty()) throw Stop{"The speed limit is no longer on the console."};
  if (!id.empty()) return id;
  o = answered(s.send(fc::HttpsWriter::Post, kLimits, fc::JsonOut().obj().s("name", limitText(l)).n("qos_rate_max_down", l.down).n("qos_rate_max_up", l.up).end().text()));
  if (o.how != Outcome::Done) return "";
  made = limitText(l);
  try {
    read::limits(fetch(s, kLimits)->root()["data"], all);
    id = fits(all);
  } catch (const Stop&) {
  }
  if (id.empty()) o = {Outcome::Failed, "The speed limit was created, but the console doesn't list it yet. Try again."};
  return id;
}

/** Those about a client. The console keeps a record of each, and most of them change it. */
Outcome forClient(Source& s, const Net& n, const Change& c) {
  using W = fc::HttpsWriter;
  const Client& k = *n.record(c.id);
  fc::JsonOut b;
  b.obj();
  auto manage = [&](const char* cmd) { return answered(s.send(W::Post, A + "cmd/stamgr", b.s("cmd", cmd).s("mac", k.mac).end().text())); };
  if (c.kind == Change::Reconnect) return manage("kick-sta");
  const std::string path = A + "rest/user/" + k.id;
  const Doc before = fetch(s, path);
  if (fc::lower(byId(*before, k.id)["mac"].view()) != k.mac) throw Stop{"The console lists another client under this ID."};
  Net now;
  now.limits = n.limits;
  read::records(before->root()["data"], now);
  const Client* is = now.record(k.mac);
  if (!is) throw Stop{"The console gave no usable answer."};
  if (c.kind == Change::Forget) {
    if (is->blocked) throw Stop{"This client is blocked. Unblock it first."};
    return answered(s.send(W::Post, A + "cmd/stamgr", b.s("cmd", "forget-sta").arr("macs").s({}, k.mac).end().end().text()));
  }
  Outcome o;
  std::string made;  // a speed limit that was created on the way
  if (c.kind == Change::Access) {
    if (is->blocked == !c.on) return {Outcome::Already, ""};
    o = manage(c.on ? "unblock-sta" : "block-sta");
  } else {
    const std::string then = present(now, c);
    if (then == wanted(c) && (c.kind != Change::Limit || !c.limit->id.empty() || c.limit->none())) return {Outcome::Already, ""};
    if (then != c.was.value_or(present(n, c))) throw Stop{changedSince(c)};
    const bool none = c.text.empty();
    switch (c.kind) {
      case Change::Name:
      case Change::Note:
        b.s(c.kind == Change::Name ? "name" : "note", c.text);
        if (!none) b.b("noted", true);  // as UniFi marks a record that somebody has written in
        break;
      case Change::Address:
        b.b("use_fixedip", !none);
        if (!none) b.s("fixed_ip", c.text).s("network_id", homeOf(n, *known(n, c.id))->id);
        break;
      case Change::Host:
        if (!none && is->fixedIp.empty()) throw Stop{"A local DNS name needs a fixed IP. Set one first."};
        b.b("local_dns_record_enabled", !none).s("local_dns_record", c.text);
        break;
      case Change::Lock:
        b.b("fixed_ap_enabled", !none);
        if (!none) b.s("fixed_ap_mac", c.text);
        break;
      case Change::Limit: {
        const std::string id = limitFor(s, *c.limit, made, o);
        if (o.how != Outcome::Done && !o.text.empty()) return o;
        if (id == then) return {Outcome::Already, ""};
        b.s("usergroup_id", id);
        break;
      }
      case Change::Type:
        if (c.type) b.s("mac", k.mac).n("dev_id_override", static_cast<double>(c.type)).s("search_query", "");
        break;
      default: throw Stop{"Unknown change."};
    }
    b.end();
    if (c.kind != Change::Type) o = answered(s.send(W::Put, path, b.text()));
    else o = answered(s.send(c.type ? W::Put : W::Delete, V + "station/" + k.mac + "/fingerprint_override", c.type ? b.text() : ""));
  }
  if (o.how != Outcome::Done) {
    if (!made.empty()) o.text += " The speed limit " + quoted(made) + " was created, and can be selected now.";
    return o;
  }
  static const std::map<Change::Kind, std::set<std::string_view>> own = {{Change::Access, {"blocked"}},
                                                                        {Change::Name, {"name"}},
                                                                        {Change::Address, {"use_fixedip", "fixed_ip"}},
                                                                        {Change::Note, {"note"}},
                                                                        {Change::Host, {"local_dns_record", "local_dns_record_enabled"}},
                                                                        {Change::Limit, {"usergroup_id"}},
                                                                        {Change::Lock, {"fixed_ap_enabled", "fixed_ap_mac"}},
                                                                        {Change::Type, {"fingerprint_override", "dev_id_override"}}};
  o.text = sideEffects(s, path, *before, k.id, "client", [&](std::string_view x) { return setting(x) && !own.at(c.kind).count(x); });
  return o;
}

Outcome tried(Source& s, const Net& n, const Change& c) {
  using W = fc::HttpsWriter;
  if (c.kind == Change::Wifi) return forWifi(s, n, c);
  if (scans(c)) return forScan(s, n, c);
  if (c.kind == Change::Exclude) return forExclusion(s, c);
  if (c.kind == Change::Locate || c.kind == Change::Led || c.kind == Change::Title) return forDevice(s, n, c);
  if (c.kind == Change::SpeedTest) return forSpeedTest(s, n, c);
  if (aboutItem(c)) return items::send(s, n, c);
  if (aboutRecord(c)) return forClient(s, n, c);
  const std::string at = site(s);
  switch (c.kind) {
    case Change::Restart:
    case Change::PowerCycle: {
      const Device* d = n.device(c.id);
      const std::string dev = at + "devices/" + d->ext;
      if (fc::lower(fetch(s, dev)->root()["macAddress"].str()) != d->mac) throw Stop{"The console's official API lists another device under this ID."};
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
    // The console may already have a policy that isn't known here yet, from a try whose answer got lost. Or one that
    // somebody disabled, or put another in front of that decides otherwise. That one is used, and no second is made.
    case Change::Create: {
      const Net now = with(n, *fetch(s, kPolicies));
      if (const net::Policy* p = twinOf(now, *c.rule)) return revive(s, at, now, *p);
      if (namesakeOf(now, *c.rule)) throw Stop{kTaken};
      return create(s, at, n, *c.rule);
    }
    case Change::Remove: return answered(s.send(W::Delete, at + "firewall/policies/" + find(s, at, n, *n.policy(c.id)).id, ""));
    case Change::Internet: {
      const Client* k = n.client(c.id);
      if (c.on) return answered(s.send(W::Delete, at + "firewall/policies/" + find(s, at, n, *blockOf(n, c.id)).id, ""));
      const Net now = with(n, *fetch(s, kPolicies));
      const net::Policy* p = blockOf(now, c.id);
      if (p && !untouched(*p, k->mac)) throw Stop{kEdited};
      return p ? revive(s, at, now, *p) : create(s, at, n, withoutInternet(n, *k));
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
  return {Outcome::Failed, no + (scans(c) ? " No scan was started." : c.kind == Change::SpeedTest ? " No speed test was started." : " Nothing was changed.")};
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

/** Without the mark that Linkglass puts at the end of a name. */
static std::string unmarked(const std::string& s) {
  const size_t k = s.size() - std::min(s.size(), kOwn.size());
  return k && s.compare(k, std::string::npos, kOwn) == 0 ? s.substr(0, k) : s;
}
bool ours(const Policy& p) { return !p.builtin && (p.note == kMade || !blockedIn(p.name).empty() || unmarked(p.name) != p.name); }
Change removal(const Policy& p) {
  Change c{Change::Remove, p.id};
  c.text = p.name;  // it is still spoken of when it is gone
  return c;
}
const Policy* twinOf(const Net& n, const Rule& r) {
  auto says = [](const Policy& p) { return std::tuple(p.action, p.protocol, p.protocolNot, p.ip, p.states, p.schedule, p.icmp, p.ipsec, plain(p.from), plain(p.to)); };
  const Policy* found = nullptr;
  for (const Policy& p : n.policies)
    if (ours(p) && p.from.zoneId == r.policy.from.zoneId && p.to.zoneId == r.policy.to.zoneId && says(p) == says(r.policy) && (!found || (p.on && !found->on))) found = &p;
  return found;
}

bool targeted(std::string_view typed, Exclusion& e) {
  const std::string s = fc::trim(typed);
  const size_t slash = s.find('/');
  const std::string ip = s.substr(0, slash);
  unsigned char a[16] = {};
  const bool four = inet_pton(AF_INET, ip.c_str(), a) == 1, six = !four && inet_pton(AF_INET6, ip.c_str(), a) == 1;
  if (!four && !six) return false;
  const int whole = four ? 32 : 128;
  int bits = whole;
  if (slash != std::string::npos) {
    const std::string b = s.substr(slash + 1);
    if (b.empty() || b.size() > 3 || b.find_first_not_of("0123456789") != std::string::npos) return false;
    bits = atoi(b.c_str());
    if (bits > whole || bits < (four ? 8 : 16)) return false;
    for (int i = bits; i < whole; i++) a[i / 8] &= static_cast<unsigned char>(~(0x80 >> i % 8));  // the console refuses a subnet that is written as one of its addresses
  }
  char out[64] = {};
  inet_ntop(four ? AF_INET : AF_INET6, a, out, sizeof out);
  e.mode = bits < whole ? "subnet" : "ip";
  e.value = bits < whole ? std::string(out) + "/" + std::to_string(bits) : out;
  return true;
}
std::string targetOf(const Net& n, const Exclusion& e) {
  if (e.value.empty()) return "all traffic";
  const Network* w = e.mode == "network" ? n.network(e.value) : nullptr;
  return w ? w->name : e.value;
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

Change scan(const Net& n, const std::string& ap, Band band) {
  Change c{band == Band::None ? Change::FullScan : Change::QuickScan, ap};
  c.band = band;
  for (const Scan& s : n.scans)
    if (s.ap == ap && (band == Band::None || s.band == band)) c.since = std::max(c.since, s.at);
  return c;
}

Change speedTest(const Net& n) {
  const Device* g = n.gateway();
  Change c{Change::SpeedTest, g ? g->mac : ""};
  for (const SpeedTest& t : n.speeds) c.since = std::max(c.since, t.t);
  return c;
}
static std::string idOf(const Item& i) {
  return std::visit([](const auto& x) -> std::string {
    if constexpr (std::is_same_v<std::decay_t<decltype(x)>, Regions>) return "";
    else return x.id;
  }, i);
}
static Change withItem(Change::Kind kind, const Item& i) {
  Change c{kind, idOf(i)};
  c.item = std::make_shared<const Item>(i);
  return c;
}
Change switching(const Item& i, bool on) {
  Change c = withItem(Change::Switch, i);
  c.on = on;
  return c;
}
Change saving(const Item& i, const Item* old) {
  Change c = withItem(Change::Save, i);
  if (old) c.old = std::make_shared<const Item>(*old);
  return c;
}
Change deleting(const Item& i) { return withItem(Change::Delete, i); }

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
  if (c.kind == Change::FullScan) {  // only its Wi-Fi is off
    const Device* ap = n.device(c.id);
    if (!ap || ap->scanRadio) return false;
    if (k->at == c.id) return !k->wired;
    const auto gone = meshedTo(n, c.id);
    return std::any_of(gone.begin(), gone.end(), [&](const Device* d) { return d->mac == k->at; });
  }
  if (c.kind == Change::Wifi) return !c.on && !k->wired && n.wlan(c.id) && k->ssid == n.wlan(c.id)->name;
  if (c.kind == Change::Internet || c.kind == Change::Access) return !c.on && c.id == mac;
  if (c.kind == Change::Reconnect) return c.id == mac;
  if (c.kind == Change::Lock) return c.id == mac && !c.text.empty() && k->at != c.text;
  if (c.kind != Change::PowerCycle) return false;
  if (k->at == c.id && k->port == c.port) return true;
  for (const Device& d : n.devices)
    if (d.upMac == c.id && d.upPort == c.port && behind(d.mac)) return true;
  return false;
}
std::vector<std::string> parts(const Change& c) {
  if (scans(c)) return {"scans"};
  if (aboutItem(c)) return items::parts(c);
  if (aboutRecord(c)) {
    std::vector<std::string> v = {"records", "clients", "facts", "past"};
    if (c.kind == Change::Limit) v.push_back("limits");
    return v;
  }
  switch (c.kind) {
    case Change::Wifi: return {"wlans", "clients"};
    case Change::Exclude: return {"exclusions"};
    case Change::SpeedTest: return {"gateway", "speeds"};
    case Change::Policy:
    case Change::Logging:
    case Change::Reporting:
    case Change::Create:
    case Change::Remove:
    case Change::Internet: return {"policies", "grid"};
    default: return {"devices"};
  }
}
std::string unseen(const Net& n, const Change& c) {
  if (scans(c)) return "The console accepted the command, but the access point hasn't started scanning.";
  if (c.kind == Change::SpeedTest) return "The console accepted the command, but no speed test has started.";
  if (aboutItem(c) && items::astray(n, c)) return "The console accepted the change, but reports other values than these. Check it.";
  return "The console accepted the change but still reports the previous setting.";
}
bool shows(const Net& n, const Change& c) {
  switch (c.kind) {
    case Change::QuickScan:
    case Change::FullScan: {
      if (scanningOf(n, c.id)) return true;
      const Change now = scan(n, c.id, c.band);  // a short one can be over before anybody looks
      return now.since > c.since;
    }
    case Change::Wifi: return n.wlan(c.id) && n.wlan(c.id)->on == c.on;
    case Change::Policy: return n.policy(c.id) && n.policy(c.id)->on == c.on;
    case Change::Logging: return n.policy(c.id) && n.policy(c.id)->log == c.on;
    case Change::Reporting: return n.policy(c.id) && n.policy(c.id)->reports == c.on;
    case Change::Create: {
      const net::Policy* p = twinOf(n, *c.rule);
      if (!p) p = namesakeOf(n, *c.rule);  // the console may write it in a way that isn't known here
      return p && p->on;
    }
    case Change::Remove: return !n.policy(c.id);
    case Change::Exclude: return listed(n.exclusions, *c.exclusion) == c.on;
    case Change::Internet: return (!blockOf(n, c.id) || !blockOf(n, c.id)->on) == c.on;
    case Change::Access: return n.record(c.id) && n.record(c.id)->blocked == !c.on;
    case Change::Name:
    case Change::Address:
    case Change::Note:
    case Change::Host:
    case Change::Lock: return n.record(c.id) && present(n, c) == c.text;
    case Change::Type: return n.record(c.id) && present(n, c) == wanted(c);
    case Change::Limit: {
      if (!n.record(c.id) || !c.limit->id.empty() || c.limit->none()) return n.record(c.id) && present(n, c) == c.limit->id;
      const SpeedLimit* l = n.limit(present(n, c));
      return l && !l->builtin && l->down == c.limit->down && l->up == c.limit->up;
    }
    case Change::Forget: return n.known && !n.record(c.id);
    case Change::Locate: return n.device(c.id) && n.device(c.id)->locating == c.on;
    case Change::Led:
    case Change::Title: return n.device(c.id) && present(n, c) == c.text;
    case Change::SpeedTest: return n.testing || speedTest(n).since > c.since;
    case Change::Switch:
    case Change::Save:
    case Change::Delete: return items::shows(n, c);
    default: return true;  // nothing to see but the device going away and coming back
  }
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
    return "The policy is on the console, but " + (by && !by->name.empty() ? quoted(by->name) : "another one") + " comes before it and still " + (lets ? "blocks" : "allows") + " this traffic.";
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

std::string barred(const Net& n, const Change& c) {
  if (aboutItem(c)) return items::barred(n, c);
  switch (c.kind) {
    case Change::Locate:
    case Change::Led:
    case Change::Title: {
      const Device* d = n.device(c.id);
      if (!d || d->id.empty()) return "The device is no longer listed.";
      if (c.kind != Change::Title && !d->online()) return "The device is offline.";
      if (c.kind == Change::Led && d->led.empty()) return "The LED of this device can't be changed.";
      return c.was && *c.was != present(n, c) ? changedSince(c) : "";
    }
    case Change::SpeedTest: {
      const Device* g = n.device(c.id);
      if (!g || g->kind != Kind::Gateway) return "This network has no UniFi gateway.";
      return !g->online() ? "The gateway is offline." : n.testing ? "A speed test is already running." : "";
    }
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
    case Change::QuickScan:
    case Change::FullScan: {
      const Device* d = n.device(c.id);
      if (!d) return "The access point is no longer listed.";
      if (!d->online()) return "The access point is offline.";
      if (d->radios.empty()) return "This device has no Wi-Fi radios.";
      if (scanningOf(n, c.id)) return "This access point is already scanning.";
      if (!d->upWired) return "This access point has a wireless uplink, which a scan would interrupt.";
      if (c.kind == Change::FullScan) return "";
      const Radio* r = radioOf(*d, c.band);
      if (!r || !r->channel) return std::string("The ") + bandName(c.band) + " radio of this access point is off.";
      return d->quickScan ? "" : "This access point doesn't support quick scans.";
    }
    case Change::Wifi: return n.wlan(c.id) ? "" : "The Wi-Fi network is no longer listed.";
    case Change::Policy:
    case Change::Logging:
    case Change::Reporting: {
      const Policy* p = n.policy(c.id);
      if (!p) return "The policy is no longer listed.";
      if (c.kind == Change::Policy && p->builtin) return "Built-in policies can't be disabled.";
      return c.kind == Change::Reporting && !p->canReport ? "Flow logging isn't available for this policy." : "";
    }
    case Change::Create: {
      if (!c.rule) return "Unknown change.";
      const net::Policy& p = c.rule->policy;
      const Zone *a = n.zone(p.from.zoneId), *b = n.zone(p.to.zoneId);
      if (!a || !b) return "The firewall zone of this traffic is unknown.";
      if (!n.told("policies")) return "Firewall policies aren't available.";
      if (a->ext.empty() || b->ext.empty()) return "This console doesn't offer the official API for firewall zones.";
      for (const Match* m : {&p.from, &p.to})
        if (m->what == Match::Networks)
          for (const std::string& id : m->values)
            if (!n.network(id) || n.network(id)->ext.empty()) return "This console doesn't offer the official API for this network.";
      if (p.action != "ALLOW") {  // that could cut off the way to undo it as well
        if (b->key == "gateway" && a->key != "external") return "Blocking traffic to the gateway could cut off the console. Do this in UniFi.";
        for (const std::string& ip : p.to.values)
          if (std::find(n.consoleAt.begin(), n.consoleAt.end(), ip) != n.consoleAt.end()) return "The console runs at this address. Blocking it could cut Linkglass off.";
      }
      if (const net::Policy* q = twinOf(n, *c.rule)) return q->on && leads(n, *q) ? "This policy already exists." : "";
      return namesakeOf(n, *c.rule) ? kTaken : "";
    }
    case Change::Remove: {
      const net::Policy* p = n.policy(c.id);
      return !p ? "The policy is no longer listed." : ours(*p) ? "" : "Linkglass only deletes policies it created. Delete this one in UniFi.";
    }
    case Change::Exclude: {
      if (!c.exclusion) return "Unknown change.";
      const Exclusion& e = *c.exclusion;
      if (!n.told("exclusions")) return n.missing.count("exclusions") ? "This console doesn't give access to these settings." : "Loading intrusion prevention settings.";
      if (!e.signature && !e.name.empty()) return "The console gives no number for this signature.";
      if (c.on && covered(n.exclusions, e)) return kSuppressed;
      if (listed(n.exclusions, e) != c.on) return "";
      return !c.on ? "This exclusion is no longer listed." : e.signature ? "This signature is already suppressed." : "This address is already excluded.";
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
    default: break;
  }
  if (!aboutRecord(c)) return "Unknown change.";
  const Client *k = known(n, c.id), *r = n.record(c.id);
  if (!k) return "The client is no longer listed.";
  if (!r) return n.missing.count("records") ? "This console doesn't give access to its client settings." : n.told("records") ? "The console has no settings for this client." : "Loading client settings.";
  if (c.was && *c.was != present(n, c)) return changedSince(c);
  const bool has = !present(n, c).empty();
  switch (c.kind) {
    case Change::Reconnect: return k->wired ? "Only wireless clients can be reconnected." : k->online ? "" : "The client is offline.";
    case Change::Access: return k->blocked != c.on ? c.on ? "This client isn't blocked." : "This client is already blocked." : !c.on && k == consoleOn(n) ? "The console runs on this client. Blocking it would cut the console off." : "";
    case Change::Address: {
      if (has) return "";
      const Network* w = homeOf(n, *k);
      return !w ? "The network of this client is unknown." : !w->dhcp ? "Fixed IPs need the DHCP server of " + w->name + ", which is off." : "";
    }
    case Change::Host: return has || !r->fixedIp.empty() ? "" : "A local DNS name needs a fixed IP. Set one first.";
    case Change::Limit:
      if (!n.told("limits")) return n.missing.count("limits") ? "This console doesn't give access to its speed limits." : "Loading speed limits.";
      return has || !k->wired ? "" : "Speed limits only apply to wireless clients.";
    case Change::Lock: return has || !k->wired ? "" : "Only wireless clients can be locked to an access point.";
    case Change::Forget: return k->online ? "The client is connected, and would be listed again." : k->blocked ? "This client is blocked. Unblock it first." : "";
    default: return "";
  }
}

std::string hostFor(const Net& n, const Client& k) {
  std::string s;
  for (const char c : fc::lower(k.name.empty() ? k.host : k.name)) {
    if (isalnum(static_cast<unsigned char>(c)) && static_cast<unsigned char>(c) < 128) s += c;
    else if ((c == ' ' || c == '.' || c == '-' || c == '_') && !s.empty() && s.back() != '-') s += '-';
  }
  s.resize(std::min<size_t>(s.size(), 63));
  while (!s.empty() && s.back() == '-') s.pop_back();
  const Network* w = homeOf(n, k);
  return s.empty() ? "" : s + "." + (w && !w->domain.empty() ? w->domain : "home.arpa");  // that domain is meant for networks at home
}
std::string present(const Net& n, const Change& c) {
  if (c.kind == Change::Title || c.kind == Change::Led) {
    const Device* d = n.device(c.id);
    return !d ? "" : c.kind == Change::Title ? d->given : d->led;
  }
  const Client* r = n.record(c.id);
  if (!r) return "";
  switch (c.kind) {
    case Change::Name: return r->name;
    case Change::Address: return r->fixedIp;
    case Change::Note: return r->note;
    case Change::Host: return r->dns;
    case Change::Lock: return r->lock;
    case Change::Type: return r->type ? std::to_string(r->type) : "";
    case Change::Limit: {
      const SpeedLimit* l = n.limit(r->limit);
      return l && l->builtin ? "" : r->limit;  // without one of its own, that of the Wi-Fi network applies
    }
    default: return "";
  }
}
/** How many characters there are in UTF-8. */
static size_t lengthOf(const std::string& s) {
  return static_cast<size_t>(std::count_if(s.begin(), s.end(), [](char x) { return (x & 0xC0) != 0x80; }));
}
std::string invalid(const Net& n, const Change& c) {
  if (c.kind == Change::Exclude && c.on && (!c.exclusion->signature || !c.exclusion->mode.empty())) {
    Exclusion e = *c.exclusion;
    if (e.value.empty()) return "Enter an IP address or subnet.";
    return e.mode == "network" || (targeted(e.value, e) && e.value == c.exclusion->value) ? "" : "Enter an IP address, or a subnet such as 192.0.2.0/24.";
  }
  if (c.kind == Change::Create && !c.rule->hours.days) return "Select at least one day.";
  if (aboutItem(c)) return items::invalid(n, c);
  const bool has = !present(n, c).empty();
  switch (c.kind) {
    case Change::Title:
      if (c.text.empty()) return "Enter a name.";
      return lengthOf(c.text) > 128 ? "A name can have up to 128 characters." : "";
    case Change::Led: return c.text == "on" || c.text == "off" || c.text == "default" ? "" : "Select what the LED does.";
    case Change::Name:
      if (c.text.empty()) return has ? "" : "Enter a name.";
      return lengthOf(c.text) > 128 ? "A name can have up to 128 characters." : "";
    case Change::Note:
      if (c.text.empty()) return has ? "" : "Enter a note.";
      return lengthOf(c.text) > 1000 ? "A note can have up to 1,000 characters." : "";
    case Change::Host: {
      if (c.text.empty()) return has ? "" : "Enter a name such as nas.home.arpa.";
      if (!isDomain(c.text) || c.text[0] == '*') return "Enter a name such as nas.home.arpa.";
      const std::string name = fc::lower(c.text);
      if (n.known)
        for (const auto& [mac, x] : *n.known)
          if (mac != c.id && fc::lower(x.dns) == name) return nameOf(n.client(mac) ? *n.client(mac) : x) + " has this local DNS name.";
      for (const DnsRecord& x : n.dns)
        if (x.on && x.type != DnsRecord::Forward && fc::lower(x.domain) == name) return "There is a DNS record for this name.";
      return "";
    }
    case Change::Lock: {
      if (c.text.empty()) return has ? "" : "Select an access point.";
      const Device* d = n.device(c.text);
      return d && !d->radios.empty() ? "" : "Select an access point.";
    }
    case Change::Type: return c.type > 0 || has ? "" : "Select a device type.";
    case Change::Limit: {
      if (!c.limit) return "Unknown change.";
      auto off = [](int rate) { return rate != -1 && (rate < 2 || rate > 100000); };  // the console takes no others
      if (c.limit->id.empty() && c.limit->none()) return has ? "" : "Select or enter a speed limit.";
      return off(c.limit->down) || off(c.limit->up) ? "Enter a speed of up to 100 Mbps." : "";
    }
    case Change::Address: break;
    default: return "";
  }
  const Client *k = known(n, c.id), *r = n.record(c.id);
  const Network* w = k ? homeOf(n, *k) : nullptr;
  if (c.text.empty()) return !has ? "Enter an IP address." : r && !r->dns.empty() ? "The local DNS name of this client needs it. Remove that first." : "";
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
  if (aboutItem(c)) return items::verb(c);
  const bool none = c.text.empty() && !present(n, c).empty();
  switch (c.kind) {
    case Change::Locate: return c.on ? "Locate" : "Stop Locating";
    case Change::Led: return "Apply";
    case Change::Title: return "Rename";
    case Change::SpeedTest: return "Start Test";
    case Change::Restart: return "Restart";
    case Change::PowerCycle: return "Power Cycle";
    case Change::QuickScan:
    case Change::FullScan: return "Start Scan";
    case Change::Create: return c.rule->policy.action == "ALLOW" ? "Allow" : "Block";
    case Change::Remove: return "Delete";
    case Change::Exclude: return !c.on ? "Remove" : c.exclusion->signature ? "Suppress" : "Exclude";
    case Change::Internet: return c.on ? "Allow" : "Block";
    case Change::Reconnect: return "Reconnect";
    case Change::Access: return c.on ? "Unblock" : "Block";
    case Change::Name: return none ? "Remove Name" : "Rename";
    case Change::Address: return none ? "Remove Fixed IP" : "Set Fixed IP";
    case Change::Note: return none ? "Remove Note" : "Save Note";
    case Change::Host: return none ? "Remove Name" : "Set Name";
    case Change::Limit: return c.limit->id.empty() && c.limit->none() && !present(n, c).empty() ? "Remove Limit" : "Set Limit";
    case Change::Lock: return none ? "Remove Lock" : "Lock";
    case Change::Type: return !c.type && !present(n, c).empty() ? "Reset" : "Apply";
    case Change::Forget: return "Remove";
    default: return c.on ? "Enable" : "Disable";
  }
}

static std::string subject(const Net& n, const Change& c) {
  if (aboutItem(c)) return items::subject(c);
  const Device* d = n.device(c.id);
  const Client* k = known(n, c.id);
  switch (c.kind) {
    case Change::Restart:
    case Change::QuickScan:
    case Change::FullScan:
    case Change::Locate:
    case Change::Led:
    case Change::Title: return d ? d->name : "device";
    case Change::SpeedTest: return "Speed test";
    case Change::PowerCycle: return (d ? d->name : "device") + ", port " + std::to_string(c.port);
    case Change::Wifi: return n.wlan(c.id) ? n.wlan(c.id)->name : "";
    case Change::Policy:
    case Change::Logging:
    case Change::Reporting: return n.policy(c.id) ? n.policy(c.id)->name : "";
    case Change::Create: return unmarked(c.rule->policy.name);
    case Change::Remove: return unmarked(c.text);
    case Change::Exclude: return "Intrusion prevention";
    default: return k ? nameOf(*k) : "client";
  }
}
/** An exclusion in the middle of a sentence: "203.0.113.9", "signature X for 203.0.113.9". */
static std::string excluded(const Net& n, const Exclusion& e) {
  if (!e.signature) return targetOf(n, e);
  const std::string s = "signature " + (e.name.empty() ? std::to_string(e.signature) : quoted(e.name));
  return e.value.empty() ? s : s + " for " + targetOf(n, e);
}
std::string question(const Net& n, const Change& c) {
  if (aboutItem(c)) return items::question(c);
  const std::string who = subject(n, c);
  switch (c.kind) {
    case Change::Locate: return (c.on ? "Locate " : "Stop locating ") + who + "?";
    case Change::Led: return "LED of " + who;
    case Change::Title: return "Rename " + who;
    case Change::SpeedTest: return "Start a speed test?";
    case Change::Restart: return "Restart " + who + "?";
    case Change::PowerCycle: return "Power cycle " + who + "?";
    case Change::QuickScan: return std::string("Start a quick ") + bandName(c.band) + " scan on " + who + "?";
    case Change::FullScan: return "Start a full scan on " + who + "?";
    case Change::Wifi: return verb(n, c) + " Wi-Fi network " + quoted(who) + "?";
    case Change::Policy: return verb(n, c) + " policy " + quoted(who) + "?";
    case Change::Logging: return verb(n, c) + " syslog logging for " + quoted(who) + "?";
    case Change::Reporting: return verb(n, c) + " flow logging for " + quoted(who) + "?";
    case Change::Create: return verb(n, c) + " this traffic?";
    case Change::Remove: return "Delete policy " + quoted(who) + "?";
    case Change::Exclude: {
      const Exclusion& e = *c.exclusion;
      if (e.signature) return (c.on ? "Suppress " : "Stop suppressing ") + excluded(n, e) + "?";
      if (e.value.empty()) return "Exclude an address from intrusion prevention?";  // it is still to be typed
      return c.on ? "Exclude " + excluded(n, e) + " from intrusion prevention?" : "Remove the exclusion of " + excluded(n, e) + "?";
    }
    case Change::Internet: return verb(n, c) + " internet access for " + who + "?";
    case Change::Reconnect:
    case Change::Access: return verb(n, c) + " " + who + "?";
    case Change::Name: return "Rename " + who;
    case Change::Address: return "Fixed IP for " + who;
    case Change::Note: return "Note for " + who;
    case Change::Host: return "Local DNS name for " + who;
    case Change::Limit: return "Speed limit for " + who;
    case Change::Lock: return "Access point lock for " + who;
    case Change::Type: return "Device type of " + who;
    case Change::Forget: return "Remove " + who + "?";
    default: return "";
  }
}
std::string underWay(const Change& c, bool accepted) {
  if (c.kind == Change::SpeedTest) return accepted ? "Waiting for the speed test to start\xE2\x80\xA6" : "Starting the speed test\xE2\x80\xA6";
  if (scans(c)) return accepted ? "Waiting for the access point to start the scan\xE2\x80\xA6" : "Starting the scan\xE2\x80\xA6";
  return accepted ? "Waiting for the console to report the new setting\xE2\x80\xA6" : "Applying the change\xE2\x80\xA6";
}
std::string noted(const Net& n, const Change& c, bool works) {
  if (aboutItem(c)) return items::noted(c);
  const std::string who = subject(n, c);
  switch (c.kind) {
    case Change::Locate: return who + (c.on ? ": locating started" : ": locating stopped");
    case Change::Led: return who + (c.text == "default" ? ": LED follows the site setting" : ": LED turned " + c.text);
    case Change::Title: return who + ": renamed to " + quoted(c.text);
    case Change::SpeedTest: return "Speed test started";
    case Change::Restart: return who + ": restart requested";  // whether it was done is not for the console's settings to tell
    case Change::PowerCycle: return who + ": power cycle requested";
    case Change::QuickScan: return who + ": " + bandName(c.band) + " quick scan started";
    case Change::FullScan: return who + ": full scan started";
    case Change::Wifi: return "Wi-Fi network " + who + (c.on ? " enabled" : " disabled");
    case Change::Policy: return "Firewall policy " + who + (c.on ? " enabled" : " disabled");
    case Change::Logging: return "Firewall policy " + who + (c.on ? ": syslog logging enabled" : ": syslog logging disabled");
    case Change::Reporting: return "Firewall policy " + who + (c.on ? ": flow logging enabled" : ": flow logging disabled");
    case Change::Create: {
      const net::Policy* p = twinOf(n, *c.rule);
      return "Firewall policy " + who + (!p ? " created" : p->on ? " moved to the top of the list" : " enabled");
    }
    case Change::Remove: return "Firewall policy " + who + " deleted";
    case Change::Exclude: return who + ": " + excluded(n, *c.exclusion) + (c.exclusion->signature ? c.on ? " suppressed" : " no longer suppressed" : c.on ? " excluded" : " no longer excluded");
    case Change::Internet: return who + (c.on ? works ? ": internet access allowed" : ": block policy deleted" : works ? ": internet access blocked" : ": block policy set");
    case Change::Reconnect: return who + ": reconnect requested";
    case Change::Access: return who + (c.on ? ": unblocked" : ": blocked");
    case Change::Name: return who + (c.text.empty() ? ": name removed" : ": renamed to " + quoted(c.text));
    case Change::Address: return who + (c.text.empty() ? ": fixed IP removed" : ": fixed IP set to " + c.text);
    case Change::Note: return who + (c.text.empty() ? ": note removed" : ": note changed");
    case Change::Host: return who + (c.text.empty() ? ": local DNS name removed" : ": local DNS name set to " + c.text);
    case Change::Limit: return who + (c.limit->id.empty() && c.limit->none() ? ": speed limit removed" : ": speed limit set to " + limitText(*c.limit));
    case Change::Lock: return who + (c.text.empty() ? ": access point lock removed" : ": locked to " + (n.device(c.text) ? n.device(c.text)->name : "an access point"));
    case Change::Type: return who + (c.type ? ": device type set to " + c.text : ": device type reset");
    case Change::Forget: return who + ": removed from the console";
    default: return "";
  }
}

std::string named(const Net& n, const Change& c, std::string sentence) {
  if (sentence.size() > 1 && !fc::startsWith(sentence, "UniFi") && islower(static_cast<unsigned char>(sentence[1]))) sentence[0] = static_cast<char>(tolower(static_cast<unsigned char>(sentence[0])));
  const bool policy = c.kind >= Change::Policy && c.kind <= Change::Remove;
  return (c.kind == Change::Wifi ? "Wi-Fi network " : policy ? "Firewall policy " : "") + subject(n, c) + ": " + sentence;
}

/** Whether a hardware address is one the device made up, which it may do again. */
static bool random(const std::string& mac) { return mac.size() > 1 && (mac[1] == '2' || mac[1] == '6' || mac[1] == 'a' || mac[1] == 'e'); }

std::vector<std::string> effects(const Net& n, const Change& c) {
  if (aboutItem(c)) return items::effects(n, c);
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
    case Change::QuickScan: {
      const Device* d = n.device(c.id);
      const Radio* r = d ? radioOf(*d, c.band) : nullptr;
      if (!r) break;
      v = {fc::fmt("Measures how busy every %s channel is, %d MHz wide like the one in use. This can take a few minutes.", bandName(c.band), r->width),
           "Clients stay connected. Calls, games and video can stutter while the radio is listening on other channels."};
      break;
    }
    case Change::FullScan: {
      const Device* d = n.device(c.id);
      if (!d) break;
      v = {"Measures how busy every channel is, on all bands and at every width. This takes 5 to 10 minutes."};
      if (d->scanRadio) {
        v.push_back("The access point has a separate radio for scans, so its Wi-Fi stays on.");
        break;
      }
      int clients = 0;
      if (auto it = n.onDevice.find(d->mac); it != n.onDevice.end())
        for (int i : it->second) clients += !n.clients[i].wired;
      v.push_back("Its Wi-Fi is off until the scan is done. " + (clients ? fc::plural(clients, "client loses its connection or moves", "clients lose their connection or move") + " to another access point." : std::string("No clients are connected.")));
      std::vector<std::string> gear;
      for (const Device* x : meshedTo(n, d->mac)) gear.push_back(x->name);
      if (!gear.empty()) v.push_back(fc::listOf(gear) + (gear.size() == 1 ? " is" : " are") + " connected through it and " + (gear.size() == 1 ? "goes" : "go") + " offline too.");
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
    case Change::Reporting:
      if (const Policy* p = n.policy(c.id)) {
        const std::string pages = p->action == "ALLOW" ? "Flows page" : "Blocked and Flows pages";
        v = {c.on ? "From now on, traffic that matches this policy is listed on the " + pages + "." : "Traffic that matches this policy is no longer listed on the " + pages + ". The policy keeps working."};
        if (c.on && p->hits >= 10000) v.push_back("The console keeps a limited number of flows. A policy that matches this often can shorten how far back the log goes.");
      }
      break;
    case Change::Create: {
      const net::Policy& p = c.rule->policy;
      const net::Policy* q = twinOf(n, *c.rule);
      const Zone* a = n.zone(p.from.zoneId);
      const std::string policy = "firewall policy " + quoted(subject(n, c)), zones = " the list for " + zoneName(n, p.from.zoneId) + " to " + zoneName(n, p.to.zoneId) + ".";
      v = {!q ? "Creates the " + policy + ", first in" + zones : q->on ? "Moves the " + policy + ", which Linkglass created before, to the top of" + zones : "Enables the " + policy + ", which Linkglass created before, first in" + zones};
      if (p.action == "ALLOW" && a && a->key == "external") v.push_back("This opens your network to an address on the internet. Only allow it if you know who uses it.");
      if (p.action == "ALLOW") v.push_back("Intrusion prevention, region blocking and content filters still apply.");
      if (p.from.what == Match::Macs && p.from.values.size() == 1 && random(p.from.values[0])) v.push_back("This client uses a private MAC address. The policy no longer matches if that changes.");
      break;
    }
    case Change::Remove:
      if (const net::Policy* p = n.policy(c.id))
        v = {zoneName(n, p->from.zoneId) + " to " + zoneName(n, p->to.zoneId) + ": " + describe(n, *p) + " (" + fc::lower(p->action) + ").", "Traffic it matches is decided by the policies after it. To keep the policy for later, disable it instead."};
      break;
    case Change::Exclude: {
      const Exclusion& e = *c.exclusion;
      const std::string to = targetOf(n, e), traffic = e.value.empty() ? "All traffic" : (e.way == Exclusion::Source ? "Traffic from " : e.way == Exclusion::Destination ? "Traffic to " : "Traffic from and to ") + to;
      if (e.signature) v = {traffic + " that matches this signature is " + (c.on ? "no longer detected, blocked or logged. All other signatures stay active." : "detected again.")};
      else v = {traffic + (c.on ? " is no longer checked for threats. Known attacks can pass unless a firewall policy blocks them." : " is checked for threats again.")};
      if (c.on) v.push_back("This can be undone on the Blocked page or in UniFi.");
      break;
    }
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
    case Change::Locate: v = {c.on ? "Its LED flashes until you stop it here or in UniFi. Clients aren't affected." : "Its LED stops flashing."}; break;
    case Change::Led: v = {"The setting is stored on the console and sent to the device. The site default is what UniFi is set to for all devices."}; break;
    case Change::Title: v = {"The name is stored on the console, so it changes in UniFi too."}; break;
    case Change::SpeedTest: v = {"The gateway measures how fast your internet connection is. It uses the whole connection for up to a minute, so calls, games and video can stutter."}; break;
    case Change::Note: v = {"The note is stored on the console, so it changes in UniFi too." + std::string(present(n, c).empty() ? "" : " Leave the field empty to remove it.")}; break;
    case Change::Host: {
      const Client* r = n.record(c.id);
      v = {"The gateway's DNS answers this name with the client's fixed IP" + (r && !r->fixedIp.empty() ? ", " + r->fixedIp : "") + "." + (present(n, c).empty() ? "" : " Leave the field empty to remove the name."), "DNS is interrupted for a second or two."};
      break;
    }
    case Change::Limit: v = {"Applies to this client on all of your Wi-Fi networks. Its other settings stay as they are."}; break;
    case Change::Lock: {
      const Client* k = n.client(c.id);
      const Device *to = n.device(c.text), *at = k && k->online && !k->wired ? n.device(k->at) : nullptr;
      if (c.text.empty()) v = {"The client can use every access point."};
      else v = {"The client can only connect to this access point. Where that is out of range or off, it has no Wi-Fi."};
      if (to && !to->online()) v.push_back(to->name + " is offline.");
      if (to && at && at != to) v.push_back("It is connected to " + at->name + " now, and loses that connection.");
      if (!c.text.empty() && random(c.id)) v.push_back("This client uses a private MAC address. The lock no longer applies if that changes.");
      break;
    }
    case Change::Type: v = {"Changes the icon and the device type that UniFi and Linkglass show for this client. Nothing else depends on it."}; break;
    case Change::Forget: {
      const Client* r = n.record(c.id);
      std::vector<std::string> what;
      if (r && !r->name.empty()) what.push_back("its name");
      if (r && !r->fixedIp.empty()) what.push_back("its fixed IP (" + r->fixedIp + ")");
      if (r && !r->note.empty()) what.push_back("its note");
      what.push_back("its history");
      v = {"The console deletes everything it has stored about this client: " + fc::listOf(what) + ". This can't be undone.", "If it connects again, it is listed as a new client."};
      break;
    }
    default: break;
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
