#include "rules.h"

namespace net {

namespace {
/** An IPv4 address as a number; false for anything else. */
bool address(std::string_view s, uint32_t& out) {
  uint32_t v = 0;
  int parts = 0;
  size_t i = 0;
  while (i < s.size()) {
    int n = 0, digits = 0;
    while (i < s.size() && s[i] >= '0' && s[i] <= '9' && digits < 4) n = n * 10 + (s[i++] - '0'), digits++;
    if (!digits || n > 255 || ++parts > 4) return false;
    v = v << 8 | static_cast<uint32_t>(n);
    if (i < s.size() && (s[i++] != '.' || i == s.size())) return false;
  }
  out = v;
  return parts == 4;
}
bool inSubnet(std::string_view subnet, uint32_t ip) {
  const size_t slash = subnet.find('/');
  uint32_t base;
  if (!address(subnet.substr(0, slash), base)) return false;
  const int bits = slash == std::string_view::npos ? 32 : std::clamp(atoi(std::string(subnet.substr(slash + 1)).c_str()), 0, 32);
  const uint32_t mask = bits ? ~0u << (32 - bits) : 0;
  return (ip & mask) == (base & mask);
}
const Zone* zoneByKey(const Net& n, const char* key) {
  for (const Zone& z : n.zones)
    if (z.key == key) return &z;
  return nullptr;
}
std::string zoneOf(const Net& n, const std::string& networkId) {
  if (const Network* w = n.network(networkId); w && !w->zoneId.empty() && n.zone(w->zoneId)) return w->zoneId;
  for (const Zone& z : n.zones)
    if (std::find(z.networks.begin(), z.networks.end(), networkId) != z.networks.end()) return z.id;
  return "";
}
std::string whoHas(const Net& n, const std::string& ip) {
  for (const Client& c : n.clients)
    if (c.ip == ip || c.fixedIp == ip) return nameOf(c);
  return ip;
}

enum class Fit : uint8_t { No, Yes, CannotTell };
Fit fits(const Net& n, const Match& m, const End& e, int port) {
  if (!m.ports.empty()) {
    if (m.ports.find_first_not_of("0123456789,-: ") != std::string::npos) return Fit::CannotTell;
    if (portIn(m.ports, port) == m.portsNot) return Fit::No;
  }
  bool in = false;
  switch (m.what) {
    case Match::Any: return Fit::Yes;
    case Match::Ips:
      if (e.ip.empty()) return Fit::CannotTell;  // some address on the internet
      in = covers(m.values, e.ip);
      break;
    case Match::Networks: in = std::find(m.values.begin(), m.values.end(), e.networkId) != m.values.end(); break;
    case Match::Clients:
    case Match::Macs:
      for (const std::string& v : m.values) in |= !e.mac.empty() && fc::lower(v) == e.mac;
      break;
    default: return Fit::CannotTell;
  }
  return in != m.not_ ? Fit::Yes : Fit::No;
}
bool isNew(const Policy& p) { return p.states.empty() || p.states.find("NEW") != std::string::npos; }
bool speaks(const Policy& p, const std::string& proto) {
  const bool in = p.protocol == "all" || p.protocol == proto || (p.protocol == "tcp_udp" && proto != "icmp");
  return p.protocol == "all" || in != p.protocolNot;
}
}  // namespace

bool covers(const std::vector<std::string>& list, std::string_view ip) {
  uint32_t v;
  if (!address(ip, v)) return false;
  for (const std::string& s : list) {
    if (const size_t dash = s.find('-'); dash != std::string::npos) {
      uint32_t a, b;
      if (address(fc::trim(s.substr(0, dash)), a) && address(fc::trim(s.substr(dash + 1)), b) && v >= a && v <= b) return true;
    } else if (inSubnet(s, v)) {
      return true;
    }
  }
  return false;
}

bool portIn(std::string_view ports, int port) {
  if (ports.empty()) return true;
  for (const std::string& raw : fc::split(ports, ',')) {
    const std::string s = fc::trim(raw);
    const size_t dash = s.find_first_of("-:");
    const int a = atoi(s.c_str()), b = dash == std::string::npos ? a : atoi(s.c_str() + dash + 1);
    if (port >= a && port <= b && a > 0) return true;
  }
  return false;
}
std::string portsText(std::string_view ports) {
  std::vector<std::string> v;
  for (const std::string& raw : fc::split(ports, ',')) {
    std::string s = fc::trim(raw);
    if (const size_t dash = s.find_first_of("-:"); dash != std::string::npos) s = s.substr(0, dash) + " to " + s.substr(dash + 1);
    if (!s.empty()) v.push_back(s);
  }
  if (v.size() > 4) {
    const size_t more = v.size() - 3;
    v.resize(3);
    v.push_back(std::to_string(more) + " more");
  }
  return fc::listOf(v);
}

std::string zoneName(const Net& n, const std::string& id) {
  const Zone* z = n.zone(id);
  return !z ? "?" : z->key == "external" ? "Internet" : z->name;
}

bool resolve(const Net& n, End& e) {
  e.ip.clear(), e.networkId.clear(), e.zoneId.clear(), e.mac.clear();
  switch (e.kind) {
    case End::Internet:
      e.name = "Internet";
      if (const Zone* z = zoneByKey(n, "external")) e.zoneId = z->id;
      break;
    case End::Gateway:
      e.name = n.gateway() ? n.gateway()->name : "Gateway";
      if (const Zone* z = zoneByKey(n, "gateway")) e.zoneId = z->id;
      break;
    case End::Client: {
      const Client* c = n.client(e.id);
      if (!c) return false;
      e.name = nameOf(*c), e.ip = c->ip, e.mac = c->mac, e.networkId = c->networkId;
      e.zoneId = zoneOf(n, c->networkId);
      break;
    }
    case End::Address: {
      uint32_t v;
      if (!address(e.id, v)) return false;
      e.ip = e.name = e.id;
      for (const Network& w : n.networks) {
        if (!inSubnet(w.subnet, v)) continue;
        if (w.address == e.id) {
          e.kind = End::Gateway;
          return resolve(n, e);
        }
        for (const Client& c : n.clients)
          if (c.ip == e.id) {
            e.kind = End::Client, e.id = c.mac;
            return resolve(n, e);
          }
        e.networkId = w.id, e.zoneId = zoneOf(n, w.id);
        return !e.zoneId.empty();
      }
      if (const Zone* z = zoneByKey(n, "external")) e.zoneId = z->id;
    }
  }
  return !e.zoneId.empty();
}

std::vector<const Policy*> between(const Net& n, const std::string& from, const std::string& to) {
  std::vector<const Policy*> v;
  for (const Policy& p : n.policies)
    if (p.from.zoneId == from && p.to.zoneId == to) v.push_back(&p);
  return v;
}

namespace {
/** Matches any packet, apart from which connection it belongs to. */
bool matchesAnything(const Policy& p) {
  return p.on && p.schedule.empty() && !p.ipsec && p.from.what == Match::Any && p.to.what == Match::Any && p.to.ports.empty() && p.from.ports.empty() && p.protocol == "all" && !p.protocolNot;
}
}  // namespace
bool catchesAll(const Policy& p) { return matchesAnything(p) && isNew(p) && p.ip != "IPV6"; }
std::vector<bool> neverRead(const std::vector<const Policy*>& list) {
  static const char* const states[] = {"NEW", "ESTABLISHED", "RELATED", "INVALID"};
  std::vector<bool> dead;
  unsigned decided = 0;  // a bit for each state, over IPv4 and over IPv6
  for (const Policy* p : list) {
    unsigned mine = 0;
    for (int i = 0; i < 4; i++)
      if (p->states.empty() || p->states.find(states[i]) != std::string::npos) mine |= (p->ip != "IPV6" ? 1u << i : 0) | (p->ip != "IPV4" ? 16u << i : 0);
    dead.push_back(p->on && !(mine & ~decided));
    if (matchesAnything(*p)) decided |= mine;
  }
  return dead;
}

Reach reach(const Net& n, const std::string& from, const std::string& to) {
  auto it = n.grid.find({from, to});
  const std::string word = it == n.grid.end() ? "" : it->second.action;
  if (word == "allow_all") return Reach::All;
  if (word == "block_all" || word == "return_traffic") return Reach::Nothing;  // only answers to what the other side began
  // The console leaves the mixed ones open. The policies tell.
  bool any = false, lets = false, stops = false;
  for (const Policy* p : between(n, from, to)) {
    if (!p->on || !isNew(*p) || p->ip == "IPV6") continue;
    any = true;
    (p->action == "ALLOW" ? lets : stops) = true;
    if (catchesAll(*p)) break;
  }
  if (!any) return Reach::Never;
  return lets && stops ? Reach::Some : lets ? Reach::All : Reach::Nothing;
}

std::string describe(const Net& n, const Policy& p) {
  if (!p.states.empty() && !isNew(p)) {
    if (p.states == "INVALID") return "packets that belong to nothing";
    return "answers to open connections";
  }
  auto side = [&](const Match& m) -> std::string {
    std::vector<std::string> v;
    switch (m.what) {
      case Match::Any: return "";
      case Match::Ips:
        for (const std::string& s : m.values) v.push_back(whoHas(n, s));
        break;
      case Match::Networks:
        for (const std::string& s : m.values) v.push_back(n.network(s) ? n.network(s)->name : "a network");
        break;
      case Match::Clients:
      case Match::Macs:
        for (const std::string& s : m.values) {
          const Client* c = n.client(fc::lower(s));
          v.push_back(c ? nameOf(*c) : s);
        }
        break;
      case Match::Domains: v = m.values; break;
      case Match::Apps: return m.values.size() == 1 ? "an app" : std::to_string(m.values.size()) + " apps";
      case Match::Regions: return m.values.size() == 1 ? "a country" : std::to_string(m.values.size()) + " countries";
      case Match::Other: return "a saved list";
    }
    std::string s = v.size() > 2 ? std::to_string(v.size()) + (m.what == Match::Ips ? " addresses" : m.what == Match::Networks ? " networks" : m.what == Match::Domains ? " websites" : " devices") : fc::listOf(v);
    return m.not_ ? "all but " + s : s;
  };
  static const std::pair<const char*, const char*> names[] = {{"all", ""}, {"tcp", "TCP"}, {"udp", "UDP"}, {"tcp_udp", "TCP and UDP"}, {"icmp", "Ping"}, {"icmpv6", "Ping (IPv6)"}};
  std::string proto = p.protocol;
  for (auto& [k, v] : names)
    if (p.protocol == k) proto = v;
  std::string s = p.protocolNot && !proto.empty() ? "all but " + proto : proto;
  if (!p.to.ports.empty()) {
    if (p.protocol == "tcp_udp" || s.empty()) s = "port " + portsText(p.to.ports);
    else s += " " + portsText(p.to.ports);
    if (p.to.portsNot) s = "all ports but " + portsText(p.to.ports);
  }
  const std::string from = side(p.from), to = side(p.to);
  if (!to.empty()) s += (s.empty() ? "anything to " : " to ") + to;
  if (!from.empty()) s += (s.empty() ? "anything from " : " from ") + from;
  if (p.ip == "IPV6") s += s.empty() ? "anything over IPv6" : " (IPv6)";
  if (p.ip == "IPV4" && s.empty()) s = "anything over IPv4";
  if (!p.schedule.empty()) s += (s.empty() ? "anything" : std::string()) + ", at set times";
  return s.empty() ? "anything" : s;
}

Trial tryConnection(const Net& n, End from, End to, const std::string& proto, int port) {
  Trial r;
  const bool a = resolve(n, from), b = resolve(n, to);
  r.from = from.zoneId, r.to = to.zoneId;
  if (!a || !b) {
    r.verdict = n.zones.empty() ? "The console hasn't listed its firewall zones." : "No telling where " + (a ? to : from).name + " is.";
    return r;
  }
  const std::string what = proto == "icmp" ? "ping" : (proto == "udp" ? "UDP " : "TCP ") + std::to_string(port);
  if (from.kind != End::Internet && from.kind != End::Gateway && !from.networkId.empty() && from.networkId == to.networkId) {
    const Network* w = n.network(from.networkId);
    r.answer = Trial::Direct;
    r.verdict = "Goes straight there. Both are on " + (w ? w->name : "the same network") + ", so the firewall never sees it.";
    for (const End* e : {&from, &to})
      if (const Client* c = n.client(e->mac); c && !c->wired)
        for (const Wlan& l : n.wlans)
          if (l.name == c->ssid && l.isolated) {
            r.answer = Trial::Blocked;
            r.verdict = "Blocked. " + l.name + " keeps its devices apart from each other.";
          }
    return r;
  }
  // From outside, something has to forward the port first.
  if (from.kind == End::Internet && to.kind != End::Gateway && proto != "icmp") {
    if (!n.told("forwards")) {
      r.verdict = "The console hasn't listed its port forwards, so there is no telling.";
      return r;
    }
    const Forward* hit = nullptr;
    for (const Forward& f : n.forwards)
      if (f.on && portIn(f.port, port) && f.to == to.ip && (f.proto == proto || f.proto == "tcp_udp" || f.proto.empty())) hit = &f;
    if (!hit) {
      r.steps.push_back({2, "Port forward for " + what + " to " + to.name, "none", ""});
      r.answer = Trial::Blocked;
      r.verdict = "Blocked. Nothing forwards " + what + " to " + to.name + ".";
      return r;
    }
    r.steps.push_back({1, "Port forward " + (hit->name.empty() ? what : hit->name) + (hit->upnp ? ", opened by the device itself" : ""), "found", ""});
    if (const int inside = atoi(hit->toPort.c_str()); inside > 0 && hit->toPort.find_first_of("-,") == std::string::npos) port = inside;
  }
  if (!n.told("policies")) {
    r.verdict = "The console hasn't listed its policies, so there is no telling.";
    return r;
  }
  int at = 0;
  for (const Policy* p : between(n, from.zoneId, to.zoneId)) {
    if (!isNew(*p) || p->ip == "IPV6") continue;  // these say nothing about a new IPv4 connection
    at++;
    const std::string name = std::to_string(at) + "  " + (p->name.empty() ? describe(n, *p) : p->name);
    if (!p->on) {
      r.steps.push_back({0, name, "turned off", p->id});
      continue;
    }
    const Fit s = fits(n, p->from, from, 0), d = fits(n, p->to, to, port);
    if (!speaks(*p, proto) || s == Fit::No || d == Fit::No) {
      r.steps.push_back({0, name, "no match", p->id});
      continue;
    }
    if (s == Fit::CannotTell || d == Fit::CannotTell || !p->schedule.empty()) {
      r.maybe = true;
      r.steps.push_back({3, name, !p->schedule.empty() ? "at set times" : "only for some", p->id});
      continue;
    }
    const bool ok = p->action == "ALLOW";
    r.steps.push_back({ok ? 1 : 2, name, ok ? "allows it" : p->action == "REJECT" ? "refuses it" : "blocks it", p->id});
    r.answer = ok ? Trial::Allowed : Trial::Blocked;
    r.decided = p->id;
    r.verdict = std::string(ok ? "Allowed" : "Blocked") + (p->builtin ? " by the built-in policy " : " by your policy ") + (p->name.empty() ? std::to_string(at) : "\xE2\x80\x9C" + p->name + "\xE2\x80\x9D") + ".";
    break;
  }
  if (r.answer == Trial::Unknown) {
    const Reach g = reach(n, from.zoneId, to.zoneId);
    if (g == Reach::All || g == Reach::Nothing) {
      r.answer = g == Reach::All ? Trial::Allowed : Trial::Blocked;
      r.verdict = std::string(g == Reach::All ? "Allowed" : "Blocked") + " by what the gateway does when no policy matches.";
    } else {
      r.verdict = "None of the policies the console listed decides about this.";
    }
  }
  return r;
}

}  // namespace net
