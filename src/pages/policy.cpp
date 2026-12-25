// The editor for firewall policies, and what else can be done with one.
#include "forms.h"

namespace app {
using namespace forms;

namespace {
using net::Change;
using net::Match;
using net::Policy;

// ---- what one end is about -----------------------------------------------------------------------------------------
struct Kind {
  const char *key, *name;
  Match::What what;
  bool not_;
};
constexpr Kind kKinds[] = {{"any", "Any", Match::Any, false},
                           {"networks", "Networks", Match::Networks, false},
                           {"clients", "Clients", Match::Macs, false},
                           {"ips", "IP Addresses", Match::Ips, false},
                           {"domains", "Domains", Match::Domains, false},
                           {"countries", "Countries", Match::Regions, false},
                           {"apps", "Apps", Match::Apps, false},
                           {"categories", "App Categories", Match::AppKinds, false},
                           {"list", "Matching List", Match::Other, false},
                           {"!networks", "All Networks Except", Match::Networks, true},
                           {"!ips", "All IP Addresses Except", Match::Ips, true}};

/** One end of a policy while it is edited. */
struct Side {
  bool source = false;
  Match was;      // how the console has it
  Match m;        // its zone, and which of those kinds is picked
  List networks = listOf({}), clients = listOf({}), countries = listOf({});
  TextField addresses, domains, ports;

  void set(const Match& x) {
    was = m = x;
    if (m.what == Match::Any && !m.macs.empty()) m.what = Match::Macs, m.values = m.macs;  // another way to write the same
    if (m.what == Match::Clients) m.what = Match::Macs;
    if (m.what == Match::Networks) networks = listOf(m.values);
    if (m.what == Match::Macs) clients = listOf(m.values);
    if (m.what == Match::Regions) countries = listOf(m.values);
    if (m.what == Match::Ips) addresses.set(fc::join(m.values, ", "));
    if (m.what == Match::Domains) domains.set(fc::join(m.values, ", "));
    std::string s;
    for (const std::string& p : fc::split(m.ports, ',')) s += (s.empty() ? "" : ", ") + fc::trim(p);
    if (!portList()) ports.set(s);
  }
  /** Whether its ports are a list that UniFi keeps under a name of its own. */
  bool portList() const { return was.ports.find_first_not_of("0123456789,-: ") != std::string::npos; }
  const Kind& kind() const {
    for (const Kind& k : kKinds)
      if (k.what == m.what && k.not_ == (m.not_ && (m.what == Match::Networks || m.what == Match::Ips))) return k;
    return kKinds[8];
  }
  /** Whether it can be picked for its zone. */
  bool fits(const Kind& k) const {
    const net::Zone* z = N->zone(m.zoneId);
    const bool outside = z && z->key == "external", nets = z && !z->networks.empty();
    switch (k.what) {
      case Match::Any:
      case Match::Ips: return true;
      case Match::Networks: return nets;
      case Match::Macs: return nets && source;
      case Match::Domains: return outside && !source;
      case Match::Regions: return outside;
      default: return false;
    }
  }
  /** Those, and the one it has. */
  std::vector<Choice> kinds(const std::string& typed) const {
    std::vector<Choice> v;
    for (const Kind& k : kKinds)
      if (const bool now = &k == &kind(); (now || fits(k)) && has(k.name, typed)) v.push_back({k.key, k.name, "", nullptr, {}, now});
    return v;
  }
  void pick(const std::string& key) {
    for (const Kind& k : kKinds)
      if (key == k.key) m.what = k.what, m.not_ = k.not_;
    addresses.focused = m.what == Match::Ips, domains.focused = m.what == Match::Domains, ports.focused = false;
  }
  void move(const std::string& zone) {
    m.zoneId = zone;
    const net::Zone* z = N->zone(zone);
    std::erase_if(*networks, [&](const std::string& id) { return !z || !among(z->networks, id); });
    if (!fits(kind())) m.what = Match::Any, m.not_ = false;
  }
  /** What is picked and typed. If it matches the same as before, it is left as the console has it. */
  Match value(bool ports_) const {
    Match x;
    x.zoneId = m.zoneId, x.what = m.what, x.not_ = m.not_;
    switch (m.what) {
      case Match::Any: break;
      case Match::Networks: x.values = *networks; break;
      case Match::Macs: x.values = *clients; break;
      case Match::Regions: x.values = *countries; break;
      case Match::Ips:
        for (const std::string& typed : addressesOf(addresses))  // one that was there before stays as it is
          if (const std::string v = among(was.values, typed) ? typed : net::canonical(typed); !among(x.values, v)) x.values.push_back(v);
        break;
      case Match::Domains: x.values = domainsOf(domains); break;
      default: x.values = was.values;
    }
    if (m.what == was.what && m.what != Match::Any) x.macs = was.macs;
    if (ports_ && portList()) {
      x.ports = was.ports, x.portsNot = was.portsNot;
    } else if (ports_) {
      x.ports = ports.value(), x.portsNot = m.portsNot && !x.ports.empty();
      for (const char* dash : {"\xE2\x80\x93", " and "})  // as they are shown elsewhere
        for (size_t at = x.ports.find(dash); at != std::string::npos; at = x.ports.find(dash)) x.ports.replace(at, strlen(dash), *dash == ' ' ? "," : "-");
      std::erase(x.ports, ' ');
    }
    return net::alike(x, was) ? was : x;
  }
};

const char* zoneIcon(const net::Zone& z) { return z.key == "external" ? I_GLOBE : z.key == "gateway" ? I_GATEWAY : I_NETWORKS; }
/** The networks of a zone, if they are called something else. */
std::string inZone(const net::Zone& z) {
  if (z.networks.size() > 2) return std::to_string(z.networks.size()) + " networks";
  const std::string v = fc::listOf(named(z.networks, networkName));
  return v == net::zoneName(*N, z.id) ? "" : v;
}
std::vector<Choice> zoneChoices(const std::string& typed) {
  std::vector<Choice> v;
  for (const net::Zone& z : N->zones)
    if (has(net::zoneName(*N, z.id) + " " + fc::listOf(named(z.networks, networkName)), typed)) v.push_back({z.id, net::zoneName(*N, z.id), inZone(z), zoneIcon(z), z.key == "external" ? acc(pal::down) : z.key == "gateway" ? acc(pal::cyan) : col(pal::soft)});
  return v;
}

// ---- the protocol --------------------------------------------------------------------------------------------------
constexpr std::pair<const char*, const char*> kProtocols[] = {{"all", "All"}, {"tcp_udp", "TCP/UDP"}, {"tcp", "TCP"}, {"udp", "UDP"}, {"icmp", "ICMP"}, {"icmpv6", "ICMPv6"}, {"esp", "ESP"}, {"ah", "AH"}, {"gre", "GRE"}, {"sctp", "SCTP"}};
std::string protocolName(const std::string& key) {
  for (const auto& [k, name] : kProtocols)
    if (key == k) return name;
  return fc::upper(key);
}
bool hasPorts(const Policy& p) { return !p.protocolNot && (p.protocol == "tcp" || p.protocol == "udp" || p.protocol == "tcp_udp"); }

struct PolicyForm {
  std::shared_ptr<const Policy> old;
  Policy p;
  Side from, to;
  TextField name, note;
  std::optional<std::string> states;  // which connections a policy blocks, once somebody has picked it
  bool timed = false;
  Times times;
  /** Which connections it is about: as picked, as the console has it, or what is usual between its zones. */
  std::string about() const {
    const bool lets = p.action == "ALLOW";
    if (!lets && states) return *states;
    if (old && (old->action == "ALLOW") == lets) return old->states;
    return lets ? "" : net::usualStates(*N, p.from.zoneId, p.to.zoneId);
  }
};

/** The lines about one end of it. */
void sideLines(Lines& l, const std::shared_ptr<PolicyForm>& s, Side& e, bool ports) {
  const std::shared_ptr<Side> at(s, &e);  // keeps the form while a list is open
  const net::Zone* z = N->zone(e.m.zoneId);
  if (l.open("Zone", z ? net::zoneName(*N, z->id) : "", "Select", z ? inZone(*z) : "")) choose(l.at, "Zone", marked(zoneChoices, e.m.zoneId), [at](const std::string& id) { at->move(id); });
  if (l.open("Match", e.kind().name, "")) choose(l.at, "Match", [at](const std::string& typed) { return at->kinds(typed); }, [at](const std::string& key) { at->pick(key); });
  const float room = l.r.w - l.names - 46;
  switch (e.m.what) {
    case Match::Networks:
      if (l.open("Networks", shortly(named(*e.networks, networkName), room), "Select")) several(l.at, "Network", e.networks, [at](const std::string& typed) {
        std::vector<Choice> v = networkChoices(typed);
        const net::Zone* in_ = N->zone(at->m.zoneId);
        std::erase_if(v, [&](const Choice& c) { return !in_ || !among(in_->networks, c.key); });
        return v;
      }, networkName);
      break;
    case Match::Macs:
      if (l.open("Clients", shortly(named(*e.clients, [](const std::string& mac) { return nameFor(fc::lower(mac)); }), room), "Select")) several(l.at, "Name or IP address", e.clients, [at](const std::string& typed) {
        std::vector<Choice> v = clientChoices(typed);
        std::stable_partition(v.begin(), v.end(), [&](const Choice& c) {  // those that are in the zone come first
          const net::Client* k = N->client(c.key);
          const net::Zone* in_ = N->zone(at->m.zoneId);
          return k && in_ && among(in_->networks, k->networkId);
        });
        return v;
      }, [](const std::string& mac) { return nameFor(fc::lower(mac)); });
      break;
    case Match::Regions:
      if (l.open("Countries", shortly(named(*e.countries, countryName), room), "Select")) several(l.at, "Country", e.countries, countryChoices, countryName);
      break;
    case Match::Ips: {
      bool list = false;
      l.type("Addresses", e.addresses, "192.168.1.10, 10.0.0.0/8", 0, "", &list);
      if (list) choose(l.at, "Name or IP address", addressChoices, [at](const std::string& ip) {
        std::vector<std::string> v = addressesOf(at->addresses);
        if (!among(v, ip)) v.push_back(ip);
        at->addresses.set(fc::join(v, ", "));
      });
      break;
    }
    case Match::Domains: l.type("Domains", e.domains, "example.com, example.org"); break;
    case Match::Apps: l.says("Apps", std::to_string(e.was.values.size()), "Selected in UniFi"); break;
    case Match::AppKinds: l.says("Categories", std::to_string(e.was.values.size()), "Selected in UniFi"); break;
    default: break;
  }
  if (e.m.what == e.was.what && e.m.what != Match::Any && !e.was.macs.empty()) l.says("MAC Address", fc::listOf(e.was.macs));
  if (!ports) return;
  if (e.portList()) return l.says("Port", e.was.portsNot ? "All Except a Port List" : "Port List", "Selected in UniFi");
  const bool typed = !e.ports.w.empty();
  l.type("Port", e.ports, "Any", typed || e.m.portsNot ? l.r.w - l.names - 70 : 0);
  if ((typed || e.m.portsNot) && l.draw && chip({l.r.r() - 62, l.y - 38, 62, 26}, "Except", e.m.portsNot)) e.m.portsNot = !e.m.portsNot, dirty(2);
}

float policyForm(const std::shared_ptr<PolicyForm>& s, const R& r, Change& c, std::string& wrong, bool draw) {
  constexpr float kApart = 28, kNames = 112;
  const float half = (r.w - kApart) / 2, x2 = r.x + half + kApart;
  Policy& p = s->p;
  Lines a{{r.x, r.y, half, 0}, draw, kNames}, b{{x2, r.y, half, 0}, draw, kNames};

  a.type("Name", s->name, "Policy name");
  static const char* const actions[] = {"ALLOW", "BLOCK", "REJECT"};
  if (const int hit = a.pick("Action", {"Allow", "Block", "Reject"}, p.action == actions[0] ? 0 : p.action == actions[1] ? 1 : 2); hit >= 0) p.action = actions[hit], dirty(2);

  const std::string protocol = protocolName(p.protocol);
  if (b.open("Protocol", p.protocolNot ? "All Except " + protocol : protocol, "", p.icmp.empty() ? "" : titled(p.icmp)))
    choose(b.at, "Protocol", [s](const std::string& typed) {
      std::vector<Choice> v;
      const Policy& q = s->p;
      if (const Policy* o = s->old.get(); o && (o->protocolNot || std::none_of(std::begin(kProtocols), std::end(kProtocols), [&](const auto& x) { return o->protocol == x.first; })))
        if (const std::string name = (o->protocolNot ? "All Except " : "") + protocolName(o->protocol); has(name, typed)) v.push_back({"", name, "", nullptr, {}, q.protocol == o->protocol && q.protocolNot == o->protocolNot});
      for (const auto& [key, name] : kProtocols)
        if (has(name, typed)) v.push_back({key, name, "", nullptr, {}, !q.protocolNot && q.protocol == key});
      return v;
    }, [s](const std::string& key) {
      Policy& q = s->p;
      const Policy* o = s->old.get();
      if (key == q.protocol && !q.protocolNot) return;
      if (q.protocol == "icmp" || q.protocol == "icmpv6") q.ip = o && o->protocol != q.protocol ? o->ip : "BOTH";
      if (o && (key.empty() || (key == o->protocol && !o->protocolNot))) {  // back to what it was
        q.protocol = o->protocol, q.protocolNot = o->protocolNot, q.icmp = o->icmp;
      } else {
        q.protocol = key, q.protocolNot = false, q.icmp.clear();
      }
      if (q.protocol == "icmp" || q.protocol == "icmpv6") q.ip = q.protocol == "icmp" ? "IPV4" : "IPV6";
    });
  static const char* const versions[] = {"BOTH", "IPV4", "IPV6"};
  if (p.protocol == "icmp" || p.protocol == "icmpv6") b.says("IP Version", p.protocol == "icmp" ? "IPv4" : "IPv6");
  else if (const int hit = b.pick("IP Version", {"Both", "IPv4", "IPv6"}, p.ip == versions[1] ? 1 : p.ip == versions[2] ? 2 : 0); hit >= 0) p.ip = versions[hit], dirty(2);

  auto rule = [&] {  // a line across, and both columns go on under it
    const float y = std::max(a.y, b.y) + 2;
    if (draw) fill({r.x, y, r.w, 1}, col(pal::border));
    a.y = b.y = y + 14;
  };
  rule();
  if (draw) text(r.x, a.y - 1, F_CAPS, acc(pal::cyan), "SOURCE"), text(x2, a.y - 1, F_CAPS, acc(pal::cyan), "DESTINATION");
  a.y += 26, b.y += 26;
  const bool ports = hasPorts(p) || (p.protocol == "all" && !p.protocolNot);
  sideLines(a, s, s->from, ports), sideLines(b, s, s->to, ports);
  rule();

  p.name = fc::trim(s->name.value()), p.note = fc::trim(s->note.value());
  p.from = s->from.value(ports), p.to = s->to.value(ports);
  p.states = s->about();
  const net::Zone *from = N->zone(p.from.zoneId), *to = N->zone(p.to.zoneId);
  // Answers to what somebody here has asked on the internet come back in any case.
  const bool answers = p.action == "ALLOW" && from && to && from->key != "external" && to->key != "external";
  if (answers) {
    a.name("Return Traffic");
    if (draw && chip({a.r.x + a.names, a.y, 82, 26}, "Auto Allow", p.answers)) p.answers = !p.answers, dirty(2);
    a.y += 38;
  }
  const bool simple = p.action != "ALLOW" && (p.states.empty() || p.states == net::kOpening);
  if (simple) {
    if (const int hit = a.pick("Connection State", {"All", "New and Invalid"}, !p.states.empty()); hit >= 0) s->states = hit ? net::kOpening : "", dirty(2);
  } else if (!p.states.empty()) {
    (answers ? b : a).says("Connection State", net::statesText(p));
  }
  if (!s->old) {
    Lines& l = answers || simple ? b : a;
    l.name("Logging");
    if (draw && chip({l.r.x + l.names, l.y, 92, 26}, "Flow Logging", p.reports)) p.reports = !p.reports, dirty(2);
    if (draw && chip({l.r.x + l.names + 97, l.y, 98, 26}, "Syslog Logging", p.log)) p.log = !p.log, dirty(2);
    l.y += 38;
  }
  if (p.ipsec != Policy::Either) b.says("IPsec", p.ipsec == Policy::Inside ? "IPsec Traffic Only" : "Non-IPsec Traffic Only", "Set in UniFi");

  Lines w{{r.x, r.y, r.w, 0}, draw, kNames};
  w.y = std::max(a.y, b.y);
  if (p.dated) w.says("Schedule", p.schedule, "Set in UniFi");
  else {
    if (const int hit = w.pick("Schedule", {"Always", "Custom"}, s->timed); hit >= 0) s->timed = hit != 0, dirty(2);
    if (s->timed) s->times.lines(w);
    p.hours = s->timed ? s->times.hours(wrong) : net::Hours{};
  }
  std::vector<TextField*> times;
  times.swap(w.fields);
  w.type("Description", s->note, "Optional");
  for (const auto* v : {&b.fields, &times}) a.fields.insert(a.fields.end(), v->begin(), v->end());  // the Tab key goes through all of them
  w.fields.insert(w.fields.begin(), a.fields.begin(), a.fields.end());

  Policy now = p;
  if (!answers) now.answers = s->old && s->old->from.zoneId == p.from.zoneId && s->old->to.zoneId == p.to.zoneId && p.action == s->old->action && s->old->answers;
  c = net::editing(now, s->old.get());
  return w.end();
}

/** Where a policy can go: in front of the others it can change places with, or after one of them. */
std::vector<Choice> places(const std::string& id, const std::string& typed) {
  std::vector<Choice> v;
  const Policy* p = N->policy(id);
  if (!p) return v;
  const auto all = net::movable(*N, *p);
  size_t place = 1;
  auto add = [&](const std::string& key, const std::string& name) {
    if (has(name, typed)) v.push_back({key, name, fc::fmt("%zu of %zu", place, all.size())});
    place++;
  };
  add("", "First");
  for (const Policy* x : all)
    if (x->id != id) add(x->id, "After \xE2\x80\x9C" + (x->name.empty() ? "Unnamed" : x->name) + "\xE2\x80\x9D");
  return v;
}
}  // namespace

void editPolicy(const Policy* p, const std::string& from, const std::string& to) {
  auto s = std::make_shared<PolicyForm>();
  s->from.source = true;
  if (p) {
    s->old = std::make_shared<const Policy>(*p), s->p = *p;
    s->from.set(p->from), s->to.set(p->to);
    s->name.set(p->name), s->note.set(p->note);
    s->timed = !p->hours.always();
    if (s->timed) s->times = Times(p->hours);
  } else {
    Policy& q = s->p;  // one that makes a difference
    q.action = net::reach(*N, from, to) == net::Reach::All ? "BLOCK" : "ALLOW", q.protocol = "all", q.ip = "BOTH", q.answers = q.reports = true;
    Match a, b;
    a.zoneId = from, b.zoneId = to;
    s->from.set(a), s->to.set(b);
    q.from = a, q.to = b, q.states = s->about();
  }
  begin(s->name);
  ask(net::editing(s->p, s->old.get()), [s](const R& r, Change& c, std::string& wrong, bool draw) { return policyForm(s, r, c, wrong, draw); }, true, 760);
}
void movePolicy(const Policy& p) {
  const Change c = net::moving(*N, p, net::present(*N, net::moving(*N, p, "")));
  auto behind = std::make_shared<std::string>(c.text);
  ask(c, [behind, id = p.id](const R& r, Change& x, std::string&, bool draw) {
    Lines l{r, draw};
    std::string name, place;
    for (const Choice& k : places(id, ""))
      if (k.key == *behind) name = k.name, place = k.sub;
    if (l.open("Position", name, "Select", place)) choose(l.at, "Position", marked([id](const std::string& typed) { return places(id, typed); }, *behind), [behind](const std::string& key) { *behind = key; });
    x.text = *behind;
    return l.end();
  }, true);
}
std::vector<Tool> policyTools(const Policy& p) {
  if (p.builtin) return {};
  auto with = [id = p.id](void (*act)(const Policy&)) {
    return [id, act] {
      if (const Policy* x = N->policy(id)) act(*x);
    };
  };
  return {{"Move", with(movePolicy), net::barred(*N, net::moving(*N, p, ""))},
          {"Edit", with([](const Policy& x) { editPolicy(&x); }), net::barred(*N, net::editing(p, &p))},
          {"Delete", with([](const Policy& x) { ask(net::removal(x)); }), net::barred(*N, net::removal(p))}};
}
std::string policyMade() {
  static double given = 0;
  const auto c = live->changing();
  if (!c || c->phase != net::Changing::Done || c->at <= given || fc::unixNow() - c->at > 20 || c->what.kind != Change::Edit) return "";
  given = c->at;
  const Policy& r = *c->what.rule;
  for (const Policy& p : N->policies)
    if (!p.builtin && p.name == r.name && p.from.zoneId == r.from.zoneId && p.to.zoneId == r.to.zoneId) return p.id;
  return "";
}

}  // namespace app
