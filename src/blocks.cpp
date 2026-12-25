#include "blocks.h"

#include "rules.h"

namespace net {

const char* reasonName(Reason r) {
  static const char* const names[] = {"Custom Policy", "Built-in Policy", "Intrusion Prevention", "Region Blocking", "Ad Blocking", "Content Filtering", "Protection", "Other"};
  return names[static_cast<int>(r)];
}

namespace {
/** The console's words for it. Those that came with a later version than this was written for still say most of it. */
Reason reason(const Net& n, const std::string& type, const std::string& kind, const std::string& id) {
  auto says = [&](const char* s) { return type.find(s) != std::string::npos || kind.find(s) != std::string::npos; };
  if (says("REGION") || says("GEO") || says("COUNTRY")) return Reason::Region;
  if (says("INTRUSION") || says("SIGNATURE") || says("MALICIOUS")) return Reason::Threat;
  if (says("AD_BLOCK")) return Reason::Ads;
  if (says("CONTENT")) return Reason::Content;
  if (says("FIREWALL") || says("CONNTRACK")) {
    if (const Policy* p = n.policy(id)) return p->builtin ? Reason::BuiltIn : Reason::Custom;
    return says("PREDEFINED") || says("CONNTRACK") || id.empty() ? Reason::BuiltIn : Reason::Custom;  // one that has been deleted since
  }
  if (says("PROTECTION") || says("ZERO_DAY") || says("NEXT_AI")) return Reason::Protection;
  return Reason::Other;
}
bool stops(const Policy& p) { return p.action == "BLOCK" || p.action == "REJECT"; }
const Zone* zoneWith(const Net& n, const std::string& network) {
  for (const Zone& z : n.zones)
    if (!network.empty() && std::find(z.networks.begin(), z.networks.end(), network) != z.networks.end()) return &z;
  return nullptr;
}
const Zone* zoneCalled(const Net& n, std::string_view key) {
  for (const Zone& z : n.zones)
    if (z.key == key) return &z;
  return nullptr;
}
bool isSix(const std::string& ip) { return ip.find(':') != std::string::npos; }
/** What one end is called: a name of its own if it has one here, or its address. */
std::string nameAt(const Net& n, const Flow::Side& s) {
  if (const Client* c = n.client(s.mac)) return nameOf(*c);
  if (const Device* d = n.device(s.mac)) return d->name;
  return s.ip;
}
std::string networkOf(const Net& n, const Flow::Side& s) {
  if (n.network(s.networkId)) return s.networkId;
  if (const Client* c = n.client(s.mac); c && n.network(c->networkId)) return c->networkId;
  End e{End::Address, s.ip};
  return resolve(n, e) ? e.networkId : "";
}
/** The name of a policy: short enough, and with Linkglass's mark at the end. */
std::string marked(std::string s) {
  constexpr size_t kMost = 110;
  if (s.size() > kMost) {
    size_t end = kMost;
    while (end && (s[end] & 0xC0) == 0x80) end--;  // not in the middle of a letter
    s.resize(end);
  }
  return s + std::string(kOwn);
}
Match exactly(Match::What what, const std::string& zone, std::string value) {
  Match m;
  m.zoneId = zone, m.what = what, m.values = {std::move(value)};
  return m;
}
/** IPV4 or IPV6 if an address is named, else both. */
std::string versionOf(const Policy& p) {
  for (const Match* m : {&p.from, &p.to})
    if (m->what == Match::Ips) return isSix(m->values[0]) ? "IPV6" : "IPV4";
  return "BOTH";
}
}  // namespace

Reason reasonOf(const Net& n, const Flow& f) { return reason(n, f.policyType, f.policyKind, f.policyId); }
Reason reasonOf(const Net& n, const FlowStats::Item& i) { return reason(n, i.type, "", i.key); }

const Forward* forwardOf(const Net& n, const Flow& f) {
  if (f.way != Flow::Incoming || !f.to.port) return nullptr;
  const std::string proto = fc::lower(f.protocol);
  for (const Forward& x : n.forwards) {
    if (!x.on || (!x.proto.empty() && x.proto != "tcp_udp" && x.proto != proto)) continue;
    // Either as it arrived at the gateway, or as it was led on to the client.
    const bool there = f.to.ip == x.to;
    if (there ? portIn(x.toPort.empty() ? x.port : x.toPort, f.to.port) : !n.client(f.to.mac) && portIn(x.port, f.to.port)) return &x;
  }
  return nullptr;
}
std::vector<int> forwardedPorts(const Net& n) {
  std::set<int> all;
  for (const Forward& x : n.forwards)
    for (const std::string* list : {&x.port, &x.toPort})
      for (const std::string& raw : fc::split(*list, ',')) {
        const std::string s = fc::trim(raw);
        const size_t dash = s.find_first_of("-:");
        const int a = atoi(s.c_str()), b = dash == std::string::npos ? a : atoi(s.c_str() + dash + 1);
        for (int p = a; x.on && p > 0 && p <= std::min({b, a + 99, 65535}) && all.size() < 400; p++) all.insert(p);
      }
  return {all.begin(), all.end()};
}

std::vector<Group> grouped(const Net& n, const std::vector<std::shared_ptr<const Flow>>& flows) {
  std::vector<Group> v;
  std::unordered_map<std::string, size_t> at;
  for (const auto& f : flows) {
    if (!f->blocked) continue;
    const Reason r = reasonOf(n, *f);
    std::string key = std::to_string(static_cast<int>(r)) + "|" + (!f->threat.empty() ? f->threat : !f->policyId.empty() ? f->policyId : f->policy) + "|";
    // Whoever knocks from outside tries many ports. On the inside, where it was going is what matters.
    if (f->way == Flow::Incoming) key += f->from.ip;
    else key += (f->from.mac.empty() ? f->from.ip : f->from.mac) + "|" + (f->to.domain.empty() ? f->to.ip : f->to.domain) + "|" + f->protocol + std::to_string(f->to.port);
    const auto [it, isNew] = at.try_emplace(key, v.size());
    if (isNew) v.push_back({key, f, r, 0, f->t});
    Group& g = v[it->second];
    if (f->t > g.last->t) g.last = f;
    g.first = std::min(g.first, f->t), g.count += f->count;
    if (const int port = f->to.port) {
      const auto p = std::lower_bound(g.ports.begin(), g.ports.end(), port);
      if (p == g.ports.end() || *p != port) g.ports.insert(p, port);
    }
    g.forwarded = g.forwarded || forwardOf(n, *f);
  }
  std::stable_sort(v.begin(), v.end(), [](const Group& a, const Group& b) { return a.last->t > b.last->t; });
  return v;
}

std::vector<const Policy*> unlisted(const Net& n) {
  std::vector<const Policy*> v;
  for (const Policy& p : n.policies)
    if (p.on && stops(p) && p.hits > 0 && !p.reports && p.canReport) v.push_back(&p);
  std::stable_sort(v.begin(), v.end(), [](const Policy* a, const Policy* b) { return a->hits > b->hits; });
  return v;
}

std::vector<Barrier> barriers(const Net& n) {
  std::vector<Barrier> v;
  auto policy = [&](const Policy& p) { v.push_back({Barrier::Policy, p.id, p.name.empty() ? "Unnamed" : p.name, zoneName(n, p.from.zoneId) + " to " + zoneName(n, p.to.zoneId) + ": " + describe(n, p), p.on, &p}); };
  auto networks = [&](const std::vector<std::string>& ids) {
    std::vector<std::string> names;
    for (const std::string& id : ids)
      if (const Network* w = n.network(id)) names.push_back(w->name);
    return fc::listOf(names);
  };
  for (const Policy& p : n.policies)
    if (!p.builtin && stops(p)) policy(p);
  for (const Client& c : n.clients)
    if (c.blocked) v.push_back({Barrier::Client, c.mac, nameOf(c), "All traffic of this client, wired and wireless"});
  if (n.told("guard") && !n.guard.mode.empty()) {
    const std::string where = networks(n.guard.networks);
    v.push_back({Barrier::Threats, "", "Intrusion Prevention", !n.guard.on() ? "Known threats" : fc::plural(n.guard.categories, "threat category", "threat categories") + (where.empty() ? "" : " on " + where) + (n.guard.stops() ? "" : ". Detection only"), n.guard.stops()});
  }
  if (n.told("regions")) {
    const Regions& r = n.regions;
    const std::string way = r.way == "ingress" ? "Traffic from " : r.way == "egress" ? "Traffic to " : "Traffic from and to ", many = fc::plural(static_cast<long long>(r.codes.size()), "country", "countries");
    v.push_back({Barrier::Region, "", "Region Blocking", r.codes.empty() ? "No countries selected" : way + (r.only ? "all but " + many : many), r.on});
  }
  for (const ContentFilter& f : n.filters) {
    std::vector<std::string> what;
    if (f.ads) what.push_back("ads");
    if (const size_t k = f.categories.size() - f.ads) what.push_back(fc::plural(static_cast<long long>(k), "category", "categories"));
    if (!f.blocked.empty()) what.push_back(fc::plural(static_cast<long long>(f.blocked.size()), "domain", "domains"));
    std::string s = what.empty() ? "Nothing selected" : fc::listOf(what), who = networks(f.networks);
    if (!f.clients.empty()) who += (who.empty() ? "" : " and ") + fc::plural(static_cast<long long>(f.clients.size()), "client", "clients");
    s[0] = static_cast<char>(toupper(static_cast<unsigned char>(s[0])));
    v.push_back({Barrier::Content, f.id, f.name.empty() ? "Content Filter" : f.name, s + (who.empty() ? "" : " on " + who), f.on});
  }
  std::vector<const Policy*> own;
  for (const Policy& p : n.policies)
    if (p.builtin && stops(p)) own.push_back(&p);
  std::stable_sort(own.begin(), own.end(), [](const Policy* a, const Policy* b) { return a->hits > b->hits; });
  for (const Policy* p : own) policy(*p);
  return v;
}

const Zone* zoneOf(const Net& n, const Flow& f, bool source) {
  const Flow::Side& s = source ? f.from : f.to;
  if (const Zone* z = n.zone(s.zoneId)) return z;
  if (const Zone* z = zoneWith(n, s.networkId)) return z;
  if (f.way != Flow::Local && source == (f.way == Flow::Incoming)) return zoneCalled(n, "external");
  if (const Device* d = n.device(s.mac); d && d->kind == Kind::Gateway) return zoneCalled(n, "gateway");
  if (const Client* c = n.client(s.mac))
    if (const Zone* z = zoneWith(n, c->networkId)) return z;
  End e{End::Address, s.ip};
  return resolve(n, e) ? n.zone(e.zoneId) : nullptr;
}

std::string unallowable(const Net& n, const Flow& f) {
  switch (reasonOf(n, f)) {
    case Reason::Custom:
    case Reason::BuiltIn: break;
    case Reason::Threat: return "Intrusion prevention runs before firewall policies. Exclude the address or suppress the signature instead.";
    case Reason::Region: return "Region blocking runs before firewall policies. Edit its countries instead.";
    case Reason::Ads:
    case Reason::Content: return "A content filter blocked this, not a firewall policy. Allow the domain there instead.";
    default: return "This traffic wasn't blocked by a firewall policy.";
  }
  if (const Policy* p = n.policy(f.policyId); p && !p->states.empty() && p->states.find("NEW") == std::string::npos) return "Only packets that belong to no open connection were blocked. Allowing them has no use.";
  if (f.to.ip.empty() || (f.from.ip.empty() && f.from.mac.empty())) return "The console gives no address for this traffic.";
  return "";
}
const ContentFilter* filterOf(const Net& n, const Flow& f, std::string& no) {
  const std::string domain = fc::lower(f.to.domain);
  no = domain.empty() ? "The console gives no domain for this traffic." : n.told("filters") ? "" : n.missing.count("filters") ? "This console doesn't give access to its content filters." : "Loading the content filters.";
  if (!no.empty()) return nullptr;
  const Client* c = n.client(f.from.mac);
  const std::string home = !f.from.networkId.empty() ? f.from.networkId : c ? c->networkId : "";
  auto in = [](const std::vector<std::string>& v, const std::string& s) { return !s.empty() && std::find(v.begin(), v.end(), s) != v.end(); };
  std::vector<const ContentFilter*> v;
  bool passed = false;
  for (const ContentFilter& x : n.filters) {
    if (!x.on || (!in(x.clients, f.from.mac) && !in(x.networks, home))) continue;
    if (in(x.allowed, domain)) passed = true;
    else v.push_back(&x);
  }
  auto narrow = [&](auto&& is) {
    std::vector<const ContentFilter*> w;
    for (const ContentFilter* x : v)
      if (is(x)) w.push_back(x);
    if (!w.empty()) v = w;
  };
  if (v.size() > 1) narrow([&](const ContentFilter* x) { return x->name == f.policy; });
  if (v.size() > 1) narrow([&](const ContentFilter* x) { return x->ads == (reasonOf(n, f) == Reason::Ads); });
  if (v.size() == 1) return v[0];
  no = !v.empty() ? "Several content filters cover this client. Allow the domain in each of them under Rules." : passed ? "This domain has been allowed since then." : "No enabled content filter covers this client any more.";
  return nullptr;
}
Change passing(const ContentFilter& x, const std::string& domain) {
  const Item old = x;
  ContentFilter y = x;
  const std::string d = fc::lower(domain);
  std::erase_if(y.blocked, [&](const std::string& s) { return fc::lower(s) == d; });
  y.allowed.push_back(d);
  Change c = saving(y, &old);
  c.text = d;
  return c;
}
bool toDomain(const Flow& f) { return f.way == Flow::Outgoing && !f.to.domain.empty() && f.to.port != 53 && f.to.port != 853; }
Change allowing(const Net& n, const Flow& f, Blocking::What to) {
  auto r = std::make_shared<Policy>();
  Policy& p = *r;
  const Zone *a = zoneOf(n, f, true), *b = zoneOf(n, f, false);
  const std::string from = a ? a->id : "", into = b ? b->id : "";
  const bool outside = (a && a->key == "external") || (b && b->key == "external"), domain = to == Blocking::Domain && toDomain(f);
  std::string proto = fc::lower(f.protocol);
  if (proto == "ipv6-icmp" || (proto == "icmp" && isSix(f.to.ip))) proto = "icmpv6";
  p.action = "ALLOW", p.answers = !outside;
  p.protocol = proto == "tcp" || proto == "udp" || proto == "icmp" || proto == "icmpv6" ? proto : "all";
  p.from = f.from.mac.empty() || (a && a->key == "external") ? exactly(Match::Ips, from, f.from.ip) : exactly(Match::Macs, from, f.from.mac);
  if (b && b->key == "gateway") p.to.zoneId = into;  // all of its addresses, the one outside may change
  else p.to = domain ? exactly(Match::Domains, into, f.to.domain) : exactly(Match::Ips, into, f.to.ip);
  const bool port = f.to.port && (proto == "tcp" || proto == "udp");
  if (port) p.to.ports = std::to_string(f.to.port);
  p.ip = proto == "icmp" ? "IPV4" : proto == "icmpv6" ? "IPV6" : versionOf(p);
  const std::string service = p.protocol == "all" ? "" : " " + fc::upper(p.protocol) + (port ? " " + p.to.ports : "");
  p.name = marked("Allow " + nameAt(n, f.from) + " to " + (domain ? f.to.domain : nameAt(n, f.to)) + service);
  Change c{Change::Create, f.way == Flow::Incoming ? f.to.mac : f.from.mac, 0, true};
  c.rule = std::move(r);
  return c;
}

std::vector<Blocking::What> whats(const Flow& f) {
  const Flow::Side& away = f.way == Flow::Incoming ? f.from : f.to;
  std::vector<Blocking::What> v;
  if (!away.ip.empty()) v.push_back(Blocking::Address);
  if (f.way == Flow::Outgoing && !away.domain.empty()) v.push_back(Blocking::Domain);
  if (f.way == Flow::Outgoing && (f.cat || f.app)) v.push_back(Blocking::App);
  if (f.way != Flow::Local && !away.region.empty()) v.push_back(Blocking::Country);
  return v;
}
std::vector<Blocking::Who> whos(const Net& n, const Flow& f) {
  const bool in = f.way == Flow::Incoming;
  const Flow::Side& home = in ? f.to : f.from;
  const Zone* z = zoneOf(n, f, !in);
  std::vector<Blocking::Who> v;
  const bool gate = z && z->key == "gateway";
  if (!gate && (in ? !home.ip.empty() : !home.mac.empty() || !home.ip.empty())) v.push_back(Blocking::Client);
  if (!gate && !networkOf(n, home).empty()) v.push_back(Blocking::Network);
  v.push_back(Blocking::Zone);
  return v;
}
Change blocking(const Net& n, const Flow& f, const Blocking& how, const std::string& called) {
  const bool in = f.way == Flow::Incoming;
  const Flow::Side &away = in ? f.from : f.to, &home = in ? f.to : f.from;
  const Zone *a = zoneOf(n, f, !in), *b = zoneOf(n, f, in);
  const std::string here = a ? a->id : "", there = b ? b->id : "", network = networkOf(n, home);
  auto r = std::make_shared<Policy>();
  Policy& p = *r;
  Match &inner = in ? p.to : p.from, &outer = in ? p.from : p.to;
  std::string what = f.way == Flow::Local ? nameAt(n, away) : away.ip, who;
  switch (how.what) {
    case Blocking::Address: outer = exactly(Match::Ips, there, away.ip); break;
    case Blocking::Domain: outer = exactly(Match::Domains, there, away.domain), what = away.domain; break;
    case Blocking::App: outer = exactly(Match::Apps, there, std::to_string(f.cat * 65536 + f.app)), what = called; break;
    case Blocking::Country: outer = exactly(Match::Regions, there, away.region), what = called.empty() ? away.region : called; break;
  }
  switch (how.who) {
    case Blocking::Client: inner = in || home.mac.empty() ? exactly(Match::Ips, here, home.ip) : exactly(Match::Macs, here, home.mac), who = nameAt(n, home); break;
    case Blocking::Network: inner = exactly(Match::Networks, here, network), who = n.network(network) ? n.network(network)->name : ""; break;
    case Blocking::Zone: inner.zoneId = here, who = zoneName(n, here); break;
  }
  p.action = "BLOCK", p.protocol = "all", p.ip = versionOf(p);
  // Whoever is in that country, or on the other network, still gets to answer. One address on the internet is cut off for good.
  if (f.way == Flow::Local || (in && how.what == Blocking::Country)) p.states = usualStates(n, p.from.zoneId, p.to.zoneId);
  p.hours = how.hours, p.schedule = hoursText(how.hours);
  std::string when = p.schedule;  // in a name, without a dash that not every keyboard has
  if (const size_t dash = when.find("\xE2\x80\x93"); dash != std::string::npos) when.replace(dash, 3, "-");
  if (fc::startsWith(when, "Every")) when[0] = 'e';
  p.name = marked("Block " + what + (in ? " to " : " for ") + who + (when.empty() ? "" : ", " + when));
  Change c{Change::Create, how.who == Blocking::Client ? home.mac : ""};
  c.rule = std::move(r);
  return c;
}

Change listing(const Exclusion& e, bool on) {
  Change c{Change::Exclude, "", 0, on};
  c.exclusion = std::make_shared<const Exclusion>(e);
  return c;
}
Change exclusion(const Flow& f, Exclusion::Way way) {
  Exclusion e;
  e.way = way;
  const std::string& ip = way == Exclusion::Destination ? f.to.ip : f.from.ip;
  if (!targeted(ip, e)) e.mode = "ip", e.value = ip;
  return listing(e, true);
}
Change suppression(const Flow& f, Exclusion::Way way) {
  Exclusion e;
  e.signature = f.signature, e.gid = f.gid, e.name = f.threat.empty() ? "Unnamed" : f.threat, e.category = f.category, e.way = way;
  if (way != Exclusion::Both) targeted(way == Exclusion::Source ? f.from.ip : f.to.ip, e);
  return listing(e, true);
}

}  // namespace net
