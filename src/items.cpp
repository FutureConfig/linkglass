// Port forwards, DNS records, policy-based routes, content filters and region blocking: what is added, edited, switched
// or deleted as a whole. Each is read again right before it is changed, and stays as it is if somebody else has changed
// it since the person was shown it.
#include <set>

#include "rules.h"
#include "send.h"

namespace net {

using namespace sending;

namespace {

struct Sort {
  const char *noun, *part;     // what one is called, and the part of the model they are in
  std::string list, add, one;  // where all of them are, where a new one goes, and where each one is, with its id at the end
  void (*read)(fc::Json, Net&);
};
const Sort& sortOf(const Item& i) {
  static const Sort all[] = {{"port forward", "forwards", A + "rest/portforward", A + "rest/portforward", A + "rest/portforward/", read::forwards},
                             {"DNS record", "dns", "dns/policies?limit=200", "dns/policies", "dns/policies/", read::dns},  // on the site of the official API
                             {"policy-based route", "detours", V + "trafficroutes", "", V + "trafficroutes/", read::detours},
                             {"content filter", "filters", V + "content-filtering", V + "content-filtering/create", V + "content-filtering/", read::filters},
                             {"region blocking", "regions", A + "get/setting/usg_geo", "", "", read::regions}};
  return all[i.index()];
}
template <typename T>
const T* as(const Item& i) {
  return std::get_if<T>(&i);
}
/** At the beginning of a sentence: "The port forward". There is only one region blocking. */
std::string the(const Item& i) { return as<Regions>(i) ? "Region blocking" : std::string("The ") + sortOf(i).noun; }

const std::vector<Forward>& all(const Net& n, const Forward&) { return n.forwards; }
const std::vector<DnsRecord>& all(const Net& n, const DnsRecord&) { return n.dns; }
const std::vector<Detour>& all(const Net& n, const Detour&) { return n.detours; }
const std::vector<ContentFilter>& all(const Net& n, const ContentFilter&) { return n.filters; }

bool isOn(const Item& i) {
  return std::visit([](const auto& x) { return x.on; }, i);
}
/** The item as a picture of the network has it, or nothing. */
std::optional<Item> current(const Net& n, const Item& i) {
  return std::visit([&](const auto& x) -> std::optional<Item> {
    if constexpr (std::is_same_v<std::decay_t<decltype(x)>, Regions>) return n.regions;
    else {
      for (const auto& y : all(n, x))
        if (!x.id.empty() && y.id == x.id) return y;
      return std::nullopt;
    }
  }, i);
}

void tidy(std::vector<std::string>& v, bool fold = false) {
  if (fold)
    for (std::string& s : v) s = fc::lower(s);
  std::sort(v.begin(), v.end());
  v.erase(std::unique(v.begin(), v.end()), v.end());
}
std::string address(const std::string& s) {
  Exclusion e;
  return targeted(s, e) ? e.value : s;
}
/** Brings an item in one form: the console may sort a list, or write a domain in small letters. */
void plain(Forward& f) {
  std::erase(f.port, ' '), std::erase(f.toPort, ' ');
  if (f.toPort.empty()) f.toPort = f.port;
  if (f.wan.empty()) f.wan = "wan";
}
void plain(DnsRecord& r) {
  r.domain = fc::lower(r.domain);
  if (r.type != DnsRecord::Txt) r.value = fc::lower(address(r.value));
}
void plain(Detour& d) { tidy(d.values, true), tidy(d.clients, true), tidy(d.networks); }
void plain(ContentFilter& f) { tidy(f.networks), tidy(f.clients, true), tidy(f.categories), tidy(f.blocked, true), tidy(f.allowed, true), tidy(f.safe); }
void plain(Regions& r) { tidy(r.codes, true); }
/** Whether two say the same, no matter which of them is on. */
bool same(Item a, Item b) {
  if (a.index() != b.index()) return false;
  std::visit([](auto& x) { plain(x); }, a), std::visit([](auto& x) { plain(x); }, b);
  return std::visit([&](const auto& x) { return x.same(std::get<std::decay_t<decltype(x)>>(b)); }, a);
}
/** One that is just like it, by whatever id. */
bool listed(const Net& n, const Item& i, bool on) {
  return std::visit([&](const auto& x) {
    if constexpr (std::is_same_v<std::decay_t<decltype(x)>, Regions>) return same(n.regions, x) && n.regions.on == on;
    else {
      const auto& v = all(n, x);
      return std::any_of(v.begin(), v.end(), [&](const auto& y) { return y.on == on && same(y, x); });
    }
  }, i);
}

// ---- what is sent ---------------------------------------------------------------------------------
/** The settings that are written for each kind. All others stay as the console has them. */
const std::set<std::string_view>& written(const Item& i) {
  static const std::set<std::string_view> all[] = {{"enabled", "name", "proto", "dst_port", "fwd", "fwd_port", "pfwd_interface", "log", "src", "src_limiting_enabled", "src_limiting_type"},
                                                  {"enabled", "type", "domain", "ipv4Address", "ipv6Address", "targetDomain", "mailServerDomain", "text", "serverDomain", "ipAddress", "ttlSeconds", "priority", "weight", "port", "service", "protocol"},
                                                  {"enabled"},
                                                  {"enabled", "name", "categories", "network_ids", "client_macs", "allow_list", "block_list", "safe_search"},
                                                  {"enabled", "action", "countries", "traffic_direction"}};
  return all[i.index()];
}
void theRest(fc::JsonOut& b, const Item& i, fc::Json own) {
  for (fc::Json c : own)
    if (!written(i).count(c.key()) && c.key() != "id" && c.key() != "metadata") copy(b, c.key(), c);
}
/** The console keeps what it isn't given of a port forward, so an edit has only what is different. */
std::string body(const Forward& f, const Forward* was) {
  auto inside = [](const Forward& x) { return x.toPort.empty() ? x.port : x.toPort; };
  fc::JsonOut b;
  b.obj();
  if (!was || f.on != was->on) b.b("enabled", f.on);
  if (!was || f.name != was->name) b.s("name", f.name);
  if (!was || f.wan != was->wan) b.s("pfwd_interface", f.wan.empty() ? "wan" : f.wan);
  if (!was) b.s("destination_ip", "any").arr("destination_ips").end();
  if (!was || f.proto != was->proto) b.s("proto", f.proto);
  if (!was || f.port != was->port) b.s("dst_port", f.port);
  if (!was || f.to != was->to) b.s("fwd", f.to);
  if (!was || inside(f) != inside(*was)) b.s("fwd_port", inside(f));
  if (!was || f.log != was->log) b.b("log", f.log);
  if (!was || f.from != was->from) {
    const bool all = f.from == "any";
    b.b("src_limiting_enabled", !all).s("src", f.from);
    if (!all) b.s("src_limiting_type", "ip");
  }
  return b.end().take();
}
/** The official API takes a record as a whole. */
std::string body(const DnsRecord& r, fc::Json own) {
  const DnsForm form = formOf(r.type);
  const bool mail = r.type == DnsRecord::Mx, service = r.type == DnsRecord::Srv;
  fc::JsonOut b;
  b.obj().s("type", form.type).b("enabled", r.on).s("domain", r.domain).s(form.value, r.value);
  if (r.type == DnsRecord::A || r.type == DnsRecord::Aaaa || r.type == DnsRecord::Cname) b.n("ttlSeconds", r.ttl);
  if (mail || service) b.n("priority", r.priority);
  if (service) b.s("service", r.service).s("protocol", r.protocol).n("port", r.port).n("weight", r.weight);
  theRest(b, r, own);
  return b.end().take();
}
/** So does the other one with a content filter. */
std::string body(const ContentFilter& f, fc::Json own) {
  fc::JsonOut b;
  b.obj().b("enabled", f.on).s("name", f.name);
  auto list = [&](const char* key, const std::vector<std::string>& v) {
    b.arr(key);
    for (const std::string& s : v) b.s({}, s);
    b.end();
  };
  list("categories", f.categories), list("network_ids", f.networks), list("client_macs", f.clients), list("allow_list", f.allowed), list("block_list", f.blocked), list("safe_search", f.safe);
  if (!own) b.obj("schedule").s("mode", "ALWAYS").arr("repeat_on_days").end().b("time_all_day", true).end();
  theRest(b, f, own);
  return b.end().take();
}
/** And with the section of the settings that region blocking is in. */
std::string body(const Regions& r, fc::Json section) {
  fc::JsonOut b;
  bool wrote = false;
  auto filtering = [&](fc::Json own) {
    b.obj("ip_filtering").b("enabled", r.on).s("action", r.only ? "allow" : "block").s("traffic_direction", r.way).s("countries", fc::join(r.codes, ","));
    theRest(b, r, own);
    b.end(), wrote = true;
  };
  b.obj();
  for (fc::Json c : section) {
    if (c.key() == "ip_filtering") filtering(c);
    else copy(b, c.key(), c);
  }
  if (!wrote) filtering({});
  return b.end().take();
}

/** The object of an item in an answer: one of a list, the only one there is, or a section of the settings. */
fc::Json ownIn(const fc::JsonDoc& d, const Item& i, const std::string& id) {
  const fc::Json list = listIn(d);
  if (as<Regions>(i)) return list[size_t{0}];
  if (list.isObj()) return list["id"].view() == id ? list : fc::Json();
  for (fc::Json x : list)
    if (x["_id"].view() == id || x["id"].view() == id) return x;
  return {};
}
}  // namespace

Outcome items::send(Source& s, const Net&, const Change& c) {
  using W = fc::HttpsWriter;
  const Item& i = *c.item;
  const Sort& sort = sortOf(i);
  const std::string at = as<DnsRecord>(i) ? site(s) : "";
  const Item* shown = c.kind == Change::Save ? c.old.get() : &i;
  Net fresh;
  if (!shown) {
    // An earlier try may have added it already, if only the answer to that got lost.
    sort.read(listIn(*fetch(s, at + sort.list)), fresh);
    if (listed(fresh, i, isOn(i))) return {Outcome::Already, ""};
    const std::string text = as<Forward>(i) ? body(*as<Forward>(i), nullptr) : as<DnsRecord>(i) ? body(*as<DnsRecord>(i), {}) : as<ContentFilter>(i) ? body(*as<ContentFilter>(i), {}) : "";
    if (text.empty()) throw Stop{"Unknown change."};
    return answered(s.send(W::Post, at + sort.add, text));
  }
  const std::string gone = the(i) + " is no longer on the console.", one = at + sort.one + c.id;
  const std::string path = as<DnsRecord>(i) ? one : sort.list;
  const Doc before = fetch(s, path, gone);
  const fc::Json own = ownIn(*before, i, c.id);
  sort.read(listIn(*before), fresh);
  const std::optional<Item> now = current(fresh, i);
  if (!own || !now) throw Stop{gone};
  if (!same(*now, *shown) || (c.kind == Change::Save && isOn(*now) != isOn(*shown))) throw Stop{changedSince(the(i))};
  if (c.kind == Change::Delete) return answered(s.send(W::Delete, one, ""));
  const bool on = c.kind == Change::Switch ? c.on : isOn(i);
  if (isOn(*now) == on && (c.kind == Change::Switch || same(*now, i))) return {Outcome::Already, ""};
  std::string text;
  if (c.kind == Change::Switch) {
    Regions r;
    if (as<Regions>(*now)) r = *as<Regions>(*now), r.on = on;
    text = as<Forward>(i) ? fc::JsonOut().obj().b("enabled", on).end().take() : as<Regions>(i) ? body(r, own) : enabled(own, on);
  } else if (const Forward* f = as<Forward>(i)) {
    text = body(*f, as<Forward>(*now));
  } else {
    text = as<DnsRecord>(i) ? body(*as<DnsRecord>(i), own) : as<ContentFilter>(i) ? body(*as<ContentFilter>(i), own) : as<Regions>(i) ? body(*as<Regions>(i), own) : "";
  }
  if (text.empty()) throw Stop{"Unknown change."};
  Outcome o = answered(s.send(W::Put, as<Regions>(i) ? A + "set/setting/usg_geo" : one, text));
  if (o.how != Outcome::Done) return o;
  auto part = [&](fc::Json x) { return as<Regions>(i) ? x["ip_filtering"] : x; };
  o.text = sideEffects(s, path, sort.noun, part(own), [&](const fc::JsonDoc& d) { return part(ownIn(d, i, c.id)); },
                       [&](std::string_view key) { return c.kind == Change::Switch ? key != "enabled" && key != "metadata" : !written(i).count(key) && key != "metadata"; });
  return o;
}

std::vector<std::string> items::parts(const Change& c) {
  const std::string part = sortOf(*c.item).part;
  if (as<Forward>(*c.item)) return {part, "policies"};  // the console makes a firewall policy for each
  if (as<DnsRecord>(*c.item)) return {part, "site"};
  if (as<Detour>(*c.item)) return {part, "routes"};
  return {part};
}
bool items::shows(const Net& n, const Change& c) {
  if (!n.told(sortOf(*c.item).part)) return false;
  const std::optional<Item> now = current(n, *c.item);
  if (c.kind == Change::Delete) return !now;
  if (c.kind == Change::Switch) return now && isOn(*now) == c.on;
  return !c.old ? listed(n, *c.item, isOn(*c.item)) : now && same(*now, *c.item) && isOn(*now) == isOn(*c.item);
}
bool items::astray(const Net& n, const Change& c) {
  const std::optional<Item> now = c.kind == Change::Save && c.old ? current(n, *c.item) : std::nullopt;
  return now && !items::shows(n, c) && (!same(*now, *c.old) || isOn(*now) != isOn(*c.old));
}

std::string listedAs(const Net& n, const Item& i) {
  return std::visit([&](const auto& x) -> std::string {
    if constexpr (!std::is_same_v<std::decay_t<decltype(x)>, Regions>)
      for (const auto& y : all(n, x))
        if (same(y, x)) return y.id;
    return "";
  }, i);
}

// ---- in words -------------------------------------------------------------------------------------
namespace {
std::string protocolOf(const Forward& f) { return f.proto == "tcp_udp" || f.proto.empty() ? "TCP and UDP" : fc::upper(f.proto); }
/** What a port forward is about: "TCP 443" */
std::string serviceOf(const Forward& f) { return protocolOf(f) + " " + portsText(f.port); }
/** Who has an address: "VAULT (192.168.1.10)", or the address */
std::string holderOf(const Net& n, const std::string& ip) {
  std::string who = whoHas(n, ip);
  for (const Device& d : n.devices)
    if (d.ip == ip && who == ip) who = d.name;
  return who == ip ? ip : who + " (" + ip + ")";
}
std::string shortly(const std::vector<std::string>& v, const char* one, const char* many) {
  if (v.size() <= 3) return fc::listOf(v);
  return v[0] + ", " + v[1] + " and " + fc::plural(static_cast<long long>(v.size()) - 2, one, many);
}
std::string countries(const std::vector<std::string>& codes) {
  std::vector<std::string> v;
  for (const std::string& c : codes) v.push_back(countryName(c));
  return shortly(v, "more country", "more countries");
}
std::string networks(const Net& n, const std::vector<std::string>& ids) {
  std::vector<std::string> v;
  for (const std::string& id : ids) v.push_back(n.network(id) ? n.network(id)->name : "an unknown network");
  return shortly(v, "more network", "more networks");
}
std::string clients(const Net& n, const std::vector<std::string>& macs) {
  std::vector<std::string> v;
  for (const std::string& m : macs) {
    const Client* k = n.client(fc::lower(m));
    if (!k) k = n.record(fc::lower(m));
    v.push_back(k ? nameOf(*k) : m);
  }
  return shortly(v, "more client", "more clients");
}
/** The services that usually listen on these ports and are attacked all the time. */
std::vector<std::string> targets(const std::string& ports) {
  static constexpr std::pair<int, const char*> known[] = {{21, "FTP"}, {22, "SSH"}, {23, "Telnet"}, {25, "SMTP"}, {135, "Windows RPC"}, {139, "NetBIOS"}, {445, "Windows file sharing"}, {1433, "SQL Server"}, {3306, "MySQL"}, {3389, "Remote Desktop"}, {5432, "PostgreSQL"}, {5900, "VNC"}, {8123, "Home Assistant"}, {27017, "MongoDB"}};
  std::vector<std::string> v;
  for (const auto& [port, name] : known)
    for (const auto& [from, to] : portsIn(ports))
      if (port >= from && port <= to && (v.empty() || v.back() != name)) v.push_back(name);
  return v;
}
std::string described(const Net& n, const Detour& d) {
  std::vector<std::string> who;
  if (d.everyone) who.push_back("all clients");
  if (!d.networks.empty()) who.push_back(networks(n, d.networks));
  if (!d.clients.empty()) who.push_back(clients(n, d.clients));
  const std::string to = d.what == Detour::Domains ? shortly(d.values, "more domain", "more domains") : d.what == Detour::Regions ? countries(d.values) : d.what == Detour::Addresses ? shortly(d.values, "more address", "more addresses") : "the internet";
  return "Traffic" + (who.empty() ? "" : " from " + fc::listOf(who)) + " to " + (to.empty() ? "selected destinations" : to);
}
std::string linkOf(const Net& n, const Detour& d) {
  const auto it = n.links.find(d.link);
  return it == n.links.end() || it->second.empty() ? "another connection" : it->second;
}
std::string blocked(const Net& n, const ContentFilter& f) {
  std::vector<std::string> what;
  for (const std::string& c : f.categories) what.push_back(topicName(c));
  std::string s = "The gateway blocks " + (what.empty() ? "nothing" : shortly(what, "more category", "more categories"));
  if (!f.networks.empty() || !f.clients.empty()) s += " for " + (f.networks.empty() ? clients(n, f.clients) : networks(n, f.networks));
  return s + (f.schedule.empty() ? "." : ": " + f.schedule + ".");
}

/** Whether two port forwards want the same connections. */
bool collide(const Forward& a, const Forward& b) {
  auto any = [](const std::string& wan) { return wan == "both" || wan == "all"; };
  auto both = [](const Forward& f) { return f.proto == "tcp_udp" || f.proto.empty(); };
  if (a.wan != b.wan && !any(a.wan) && !any(b.wan) && !(a.wan.empty() || b.wan.empty())) return false;
  if (a.proto != b.proto && !both(a) && !both(b)) return false;
  if (a.from != b.from && a.from != "any" && b.from != "any") return false;
  for (const auto& [from, to] : portsIn(a.port))
    for (const auto& [x, y] : portsIn(b.port))
      if (from <= y && x <= to) return true;
  return false;
}
std::string wrong(const Net& n, const Forward& f, const Forward* old) {
  if (fc::trim(f.name).empty()) return "Enter a name.";
  if (fc::lengthOf(f.name) > 128) return "A name can have up to 128 characters.";
  const auto out = portsIn(f.port), in = portsIn(f.toPort.empty() ? f.port : f.toPort);
  if (out.empty()) return "Enter a port such as 443, or a range such as 8000-8100.";
  if (in.empty()) return "Enter an internal port such as 443, or a range such as 8000-8100.";
  if (out.size() > 15 || in.size() > 15) return "A port forward can have up to 15 ports and ranges.";
  bool fits = out.size() == in.size();
  for (size_t k = 0; fits && k < out.size(); k++) fits = out[k].second - out[k].first == in[k].second - in[k].first;
  if (!fits) return "Enter as many internal ports as external ones.";
  uint32_t ip, first, last;
  if (!ipv4(f.to, ip) || ipText(ip) != f.to) return "Enter the IPv4 address of the client.";
  for (const Network& w : n.networks) {
    if (f.to == w.address) return "The gateway uses this address.";
    if (edges(w, first, last) && (ip == first || ip == last)) return "No client can have this address.";
  }
  Exclusion e;
  if (f.from != "any" && !f.listed && !(old && old->from == f.from) && (!targeted(f.from, e) || e.value.find(':') != std::string::npos || e.value != f.from)) return "Enter an IPv4 address, or a subnet such as 203.0.113.0/24.";
  if (!f.on) return "";
  for (const Forward& x : n.forwards)
    if (x.on && (f.id.empty() || x.id != f.id) && collide(f, x)) return "This port is already forwarded to " + whoHas(n, x.to) + (x.name.empty() ? "" : " (" + x.name + ")") + ".";
  return "";
}
std::string wrong(const Net&, const DnsRecord& r, const DnsRecord*) {
  const bool star = fc::startsWith(r.domain, "*."), name = r.type == DnsRecord::Cname || r.type == DnsRecord::Mx || r.type == DnsRecord::Srv;
  if (r.domain.empty()) return "Enter a domain such as nas.home.arpa.";
  if (r.domain.size() > 127) return "A domain can have up to 127 characters.";
  if (!isDomain(r.domain)) return "Enter a domain such as nas.home.arpa.";
  if (star && r.type != DnsRecord::A && r.type != DnsRecord::Aaaa) return "Only A and AAAA records can have a wildcard.";
  Exclusion e;
  const bool ip = targeted(r.value, e) && e.mode == "ip", six = ip && e.value.find(':') != std::string::npos;
  if (r.type == DnsRecord::A && (!ip || six)) return "Enter an IPv4 address.";
  if (r.type == DnsRecord::Aaaa && !six) return "Enter an IPv6 address.";
  if (r.type == DnsRecord::Forward && !ip) return "Enter the IP address of a DNS server.";
  if (name && (!isDomain(r.value) || r.value[0] == '*')) return r.type == DnsRecord::Cname ? "Enter the domain it points to." : "Enter the domain of the server.";
  if (r.type == DnsRecord::Txt && (r.value.empty() || r.value.size() > 1024)) return r.value.empty() ? "Enter a text." : "A text can have up to 1,024 characters.";
  if (r.type == DnsRecord::Srv) {
    auto label = [](const std::string& s) { return s.size() > 1 && s[0] == '_' && isDomain(s) && s.find('.') == std::string::npos; };
    if (!label(r.service)) return "Enter a service such as _sip.";
    if (!label(r.protocol)) return "Enter a protocol such as _tcp.";
    if (r.port < 1 || r.port > 65535) return "Enter a port from 1 to 65535.";
    if (r.weight < 0 || r.weight > 65535) return "Enter a weight from 0 to 65535.";
  }
  if ((r.type == DnsRecord::Mx || r.type == DnsRecord::Srv) && (r.priority < 0 || r.priority > 65535)) return "Enter a priority from 0 to 65535.";
  const int most = r.type == DnsRecord::Cname ? 604800 : 86400;
  if ((r.type == DnsRecord::A || r.type == DnsRecord::Aaaa || r.type == DnsRecord::Cname) && (r.ttl < 0 || r.ttl > most)) return fc::fmt("Enter a TTL from 0 to %d seconds.", most);
  return "";
}
std::string wrong(const Net&, const Detour&, const Detour*) { return "Policy-based routes can only be edited in UniFi."; }
std::string wrong(const Net& n, const ContentFilter& f, const ContentFilter* old) {
  if (fc::trim(f.name).empty()) return "Enter a name.";
  if (fc::lengthOf(f.name) > 128) return "A name can have up to 128 characters.";
  if (f.categories.empty()) return "Select at least one category.";
  if (f.networks.empty() == f.clients.empty()) return f.networks.empty() ? "Select at least one network or client." : "Select either networks or clients.";
  for (const std::string& id : f.networks)
    if (!n.network(id)) return "One of the networks is no longer listed.";
  auto had = [](const std::vector<std::string>* v, const std::string& s) { return v && std::find(v->begin(), v->end(), s) != v->end(); };
  for (const std::string& s : f.blocked)
    if (!isDomain(s) && !had(old ? &old->blocked : nullptr, s)) return quoted(s) + " isn't a domain.";
  for (const std::string& s : f.allowed) {
    if (!isDomain(s) && !had(old ? &old->allowed : nullptr, s)) return quoted(s) + " isn't a domain.";
    if (had(&f.blocked, s)) return s + " is both allowed and blocked.";
  }
  return "";
}
std::string wrong(const Net&, const Regions& r, const Regions*) {
  if (r.codes.empty() && r.on) return "Select at least one country.";
  return r.codes.size() > 150 ? "Up to 150 countries can be selected." : "";
}
}  // namespace

std::string items::barred(const Net& n, const Change& c) {
  if (!c.item) return "Unknown change.";
  const Item& i = *c.item;
  const std::string part = sortOf(i).part;
  if (!n.told(part.c_str())) return n.missing.count(part) ? "This console doesn't give access to these settings." : "Loading the settings.";
  if (as<Detour>(i) && c.kind != Change::Switch) return "Policy-based routes can only be edited in UniFi.";
  const Item* shown = c.kind == Change::Save ? c.old.get() : &i;
  if (!shown) return "";
  const std::optional<Item> now = current(n, i);
  if (const Forward* f = as<Forward>(*shown); f && f->upnp) return "A program on this client opened the port with UPnP. Only that can change it.";
  if (const DnsRecord* r = as<DnsRecord>(*shown); r && r->type == DnsRecord::Other) return "This type of record can only be changed in UniFi.";
  if (!now) return the(i) + " is no longer listed.";
  if (!same(*now, *shown) || (c.kind == Change::Save && isOn(*now) != isOn(*shown))) return changedSince(the(i));
  if (c.kind != Change::Switch || !c.on) return "";
  // What is wrong with an item only matters once it does something.
  Item whole = *now;
  std::visit([](auto& x) { x.on = true; }, whole);
  if (as<Regions>(whole)) return wrong(n, *as<Regions>(whole), nullptr);
  return as<Forward>(whole) ? wrong(n, *as<Forward>(whole), as<Forward>(*now)) : "";
}
std::string items::invalid(const Net& n, const Change& c) {
  if (c.kind != Change::Save) return "";
  return std::visit([&](const auto& x) -> std::string {
    using T = std::decay_t<decltype(x)>;
    const T* old = c.old ? as<T>(*c.old) : nullptr;
    std::string no = wrong(n, x, old);
    if constexpr (!std::is_same_v<T, Regions>)
      if (no.empty())
        for (const T& y : all(n, x))
          if (y.id != x.id && std::is_same_v<T, DnsRecord> && same(y, x)) no = "This record already exists.";
    return no;
  }, *c.item);
}

/** A domain that a content filter is told to let through, and nothing else. */
static bool passes(const Change& c) { return c.kind == Change::Save && c.old && !c.text.empty(); }
std::string items::verb(const Change& c) { return c.kind == Change::Switch ? c.on ? "Enable" : "Disable" : c.kind == Change::Delete ? "Delete" : passes(c) ? "Allow" : c.old ? "Save" : "Add"; }

/** What one is called, or what it is about if nobody gave it a name. */
static std::string called(const Item& i) {
  if (const Forward* f = as<Forward>(i)) return f->name.empty() ? serviceOf(*f) : f->name;
  if (const DnsRecord* r = as<DnsRecord>(i)) return nameOf(*r);
  if (const Detour* d = as<Detour>(i)) return d->name.empty() ? "Unnamed" : d->name;
  if (const ContentFilter* f = as<ContentFilter>(i)) return f->name.empty() ? "Unnamed" : f->name;
  return "";
}
std::string items::subject(const Change& c) {
  if (as<Regions>(*c.item)) return "Region blocking";
  std::string noun = sortOf(*c.item).noun;
  noun[0] = static_cast<char>(toupper(static_cast<unsigned char>(noun[0])));
  return noun + " " + called(*c.item);
}
std::string items::question(const Change& c) {
  const std::string noun = sortOf(*c.item).noun, it = as<Regions>(*c.item) ? noun : noun + " " + quoted(called(c.old ? *c.old : *c.item));
  if (passes(c)) return "Allow " + c.text + "?";
  if (c.kind == Change::Save) return c.old ? "Edit " + it : "Add " + noun;
  return verb(c) + " " + it + "?";
}
std::string items::noted(const Change& c) { return passes(c) ? c.text + " allowed" : subject(c) + (c.kind == Change::Switch ? c.on ? " enabled" : " disabled" : c.kind == Change::Delete ? " deleted" : c.old ? " changed" : " added"); }

static void tell(std::vector<std::string>& v, const Net& n, const Forward& f, bool active, bool gone) {
  const std::string what = "Connections from the internet to " + serviceOf(f), who = holderOf(n, f.to);
  if (!active) {
    v = {what + " are " + (f.on ? "no longer " : "not ") + "passed on to " + who + ".", gone ? "To keep the port forward for later, disable it instead." : "The port forward is kept and can be enabled again."};
    return;
  }
  const std::string port = f.toPort.empty() || f.toPort == f.port ? "" : ", " + std::string(portsIn(f.toPort).size() == 1 && f.toPort.find('-') == std::string::npos ? "port " : "ports ") + portsText(f.toPort);
  v = {what + " are passed on to " + who + port + ". " + (f.listed ? "Only the addresses on its list get through." : f.from != "any" ? "Only " + f.from + " gets through." : "Anyone on the internet can reach it, unless a firewall policy blocks that.")};
  if (const auto t = targets(f.toPort.empty() ? f.port : f.toPort); !t.empty() && f.from == "any")
    v.push_back((t.size() == 1 ? "This is the usual port of " + t[0] + ", which is" : "These are the usual ports of " + fc::listOf(t) + ", which are") + " attacked all the time. A VPN is the safer way in.");
  if (std::find(n.consoleAt.begin(), n.consoleAt.end(), f.to) != n.consoleAt.end()) v.push_back("The console runs at this address, and could be reached from the internet.");
  uint32_t ip = 0, first, last;
  const bool inside = ipv4(f.to, ip) && std::any_of(n.networks.begin(), n.networks.end(), [&](const Network& w) { return edges(w, first, last) && ip > first && ip < last; });
  for (const Client& k : n.clients)
    if (k.online && k.ip == f.to && k.fixedIp != f.to) v.push_back(nameOf(k) + " has no fixed IP. If its address changes, the port forward leads nowhere.");
  if (!inside) v.push_back("This address isn't in any of your networks.");
  else if (who == f.to) v.push_back("No client has this address at the moment.");
}
static void tell(std::vector<std::string>& v, const Net& n, const DnsRecord& r, bool active, bool gone) {
  const std::string name = called(r);
  if (!active && !r.on) v = {"The record is disabled and has no effect."};
  else if (!active) v = {(r.type == DnsRecord::Forward ? "Questions about " + name + " go to the usual DNS servers again." : "The gateway no longer answers for " + name + " itself.") + (gone ? "" : " The record is kept and can be enabled again.")};
  else switch (r.type) {
    case DnsRecord::Cname: v = {"The gateway answers " + name + " with the address of " + r.value + "."}; break;
    case DnsRecord::Mx: v = {"The gateway gives " + r.value + " as the mail server of " + name + "."}; break;
    case DnsRecord::Txt: v = {"The gateway answers questions for the TXT record of " + name + " with this text."}; break;
    case DnsRecord::Srv: v = {"The gateway gives " + r.value + fc::fmt(", port %d,", r.port) + " as the server for " + name + "."}; break;
    case DnsRecord::Forward: v = {"The gateway asks " + r.value + " about " + name + " and everything below it."}; break;
    default: v = {"The gateway answers " + name + " with " + r.value + "."};
  }
  const std::string domain = fc::lower(r.domain);
  if (active) {
    std::vector<std::string> others;
    for (const DnsRecord& x : n.dns)
      if (x.on && x.id != r.id && x.type == r.type && r.type != DnsRecord::Txt && fc::lower(x.domain) == domain && called(x) == name) others.push_back(x.value);
    if (!others.empty()) v.push_back("Another record of this type has the same domain: " + shortly(others, "more", "more") + ". Clients can get either answer.");
    if (n.known && r.type != DnsRecord::Forward)
      for (const auto& [mac, k] : *n.known)
        if (fc::lower(k.dns) == domain) v.push_back(nameOf(n.client(mac) ? *n.client(mac) : k) + " has this local DNS name too.");
  }
  if (r.on || active) v.push_back("DNS is interrupted for a second or two.");
  if (!active && std::any_of(n.consoleAt.begin(), n.consoleAt.end(), [&](const std::string& at) { return fc::lower(at) == domain; })) v.push_back("Linkglass reaches the console by this name, and could lose its connection.");
}
static void tell(std::vector<std::string>& v, const Net& n, const Detour& d, bool active, bool) {
  const std::string link = linkOf(n, d), what = described(n, d);
  if (active) v = {what + " goes over " + link + ". " + (d.strict ? "If that is down, the traffic is stopped." : "If that is down, it takes the default route.")};
  else v = {what + " takes the default route instead of " + link + ".", "The policy-based route is kept and can be enabled again."};
  v.push_back("Connections that are open can break off.");
}
static void tell(std::vector<std::string>& v, const Net& n, const ContentFilter& f, bool active, bool gone) {
  if (!active) {
    v = {(f.networks.empty() ? clients(n, f.clients) : networks(n, f.networks)) + ": this filter " + (f.on ? "no longer blocks" : "doesn't block") + " anything.", gone ? "To keep the filter for later, disable it instead." : "The filter is kept and can be enabled again."};
    return;
  }
  v = {blocked(n, f)};
  if (std::find(f.categories.begin(), f.categories.end(), "ADVERTISEMENT") != f.categories.end()) v.push_back("Some websites and apps don't work properly while their ads are blocked. You can allow single domains.");
}
static void tell(std::vector<std::string>& v, const Net& n, const Regions& r, bool active, bool) {
  if (!active) {
    v = {r.on ? "Traffic is no longer blocked by country. The selected countries are kept." : "Region blocking stays off."};
    return;
  }
  const std::string way = r.way == "ingress" ? "Traffic from " : r.way == "egress" ? "Traffic to " : "Traffic from and to ";
  v = {way + (r.only ? "every country except " : "") + countries(r.codes) + " is blocked. Websites and services with servers there can stop working."};
  std::set<std::string> homes;
  for (const Wan& w : n.wans)
    if (!w.country.empty() && (std::find(r.codes.begin(), r.codes.end(), w.country) != r.codes.end()) != r.only) homes.insert(countryName(w.country));
  if (!homes.empty()) v.push_back("This includes the country of your internet connection (" + fc::listOf({homes.begin(), homes.end()}) + "). Most of the internet could stop working.");
}
std::vector<std::string> items::effects(const Net& n, const Change& c) {
  std::vector<std::string> v;
  if (const ContentFilter* f = as<ContentFilter>(*c.item); f && passes(c))
    return {"Content filter " + quoted(called(*c.item)) + " no longer blocks this domain for " + (f->networks.empty() ? clients(n, f->clients) : networks(n, f->networks)) + ".", "It is added to the filter's allowed domains, and can be removed there."};
  const bool active = c.kind == Change::Switch ? c.on : c.kind == Change::Save && isOn(*c.item);
  std::visit([&](const auto& x) { tell(v, n, x, active, c.kind == Change::Delete); }, *c.item);
  if (c.kind == Change::Save && !active) v = {the(*c.item) + (as<Regions>(*c.item) ? " stays off." : " is disabled and has no effect until it is enabled.")};
  return v;
}

}  // namespace net
