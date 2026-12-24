#include "rules.h"

namespace net {

bool ipv4(std::string_view s, uint32_t& out) {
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
std::vector<std::pair<int, int>> portsIn(std::string_view s) {
  std::vector<std::pair<int, int>> v;
  auto number = [](const std::string& x) { return x.empty() || x.size() > 5 || x.find_first_not_of("0123456789") != std::string::npos ? 0 : atoi(x.c_str()); };
  for (const std::string& part : fc::split(s, ',')) {
    const std::string p = fc::trim(part);
    const size_t dash = p.find('-');
    const int from = number(fc::trim(p.substr(0, dash))), to = dash == std::string::npos ? from : number(fc::trim(p.substr(dash + 1)));
    if (from < 1 || to < from || to > 65535) return {};
    v.push_back({from, to});
  }
  return v;
}
bool isDomain(std::string_view s) {
  if (fc::startsWith(s, "*.")) s.remove_prefix(2);
  if (s.empty() || s.size() > 253) return false;
  size_t label = 0;
  char last = '.';
  for (const char c : s) {
    if (c == '.' ? last == '.' || last == '-' : !(isalnum(static_cast<unsigned char>(c)) || c == '_' || (c == '-' && last != '.'))) return false;
    label = c == '.' ? 0 : label + 1;
    if (label > 63) return false;
    last = c;
  }
  uint32_t ip;
  return last != '.' && last != '-' && !ipv4(s, ip);
}
std::string ipText(uint32_t v) { return fc::fmt("%u.%u.%u.%u", v >> 24, v >> 16 & 255, v >> 8 & 255, v & 255); }
static int bitsOf(const Network& w) {
  const size_t slash = w.subnet.find('/');
  return slash == std::string::npos ? 32 : std::clamp(atoi(w.subnet.c_str() + slash + 1), 1, 32);
}
bool edges(const Network& w, uint32_t& first, uint32_t& last) {
  uint32_t ip = 0;
  const size_t slash = w.subnet.find('/');
  if (slash == std::string::npos || !ipv4(std::string_view(w.subnet).substr(0, slash), ip)) return false;
  const uint32_t mask = ~0u << (32 - bitsOf(w));
  first = ip & mask, last = first | ~mask;
  return true;
}
std::string subnetText(const Network& w) {
  uint32_t first, last;
  return edges(w, first, last) ? ipText(first) + "/" + std::to_string(bitsOf(w)) : w.subnet;
}

namespace {
bool inSubnet(std::string_view subnet, uint32_t ip) {
  const size_t slash = subnet.find('/');
  uint32_t base;
  if (!ipv4(subnet.substr(0, slash), base)) return false;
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
}  // namespace
const Client* clientAt(const Net& n, const std::string& ip) {
  if (ip.empty()) return nullptr;
  for (const Client& c : n.clients)
    if ((c.ip == ip && !c.kept) || c.fixedIp == ip) return &c;  // what somebody had long ago may be another's by now
  return nullptr;
}
std::string whoHas(const Net& n, const std::string& ip) {
  const Client* c = clientAt(n, ip);
  return c ? nameOf(*c) : ip;
}

namespace {
enum class Fit : uint8_t { No, Yes, CannotTell };
Fit fits(const Net& n, const Match& m, const End& e, int port) {
  if (!m.ports.empty()) {
    if (m.ports.find_first_not_of("0123456789,-: ") != std::string::npos) return Fit::CannotTell;
    if (portIn(m.ports, port) == m.portsNot) return Fit::No;
  }
  if (!m.macs.empty() && std::none_of(m.macs.begin(), m.macs.end(), [&](const std::string& v) { return fc::lower(v) == e.mac; })) return Fit::No;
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
  if (!ipv4(ip, v)) return false;
  for (const std::string& s : list) {
    if (const size_t dash = s.find('-'); dash != std::string::npos) {
      uint32_t a, b;
      if (ipv4(fc::trim(s.substr(0, dash)), a) && ipv4(fc::trim(s.substr(dash + 1)), b) && v >= a && v <= b) return true;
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
    if (const size_t dash = s.find_first_of("-:"); dash != std::string::npos) s = s.substr(0, dash) + "\xE2\x80\x93" + s.substr(dash + 1);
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
  return !z ? "?" : z->key == "external" ? "Internet" : z->name.empty() ? "?" : z->name;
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
      if (!ipv4(e.id, v)) return false;
      e.ip = e.name = e.id;
      for (const Network& w : n.networks) {
        if (!inSubnet(w.subnet, v)) continue;
        if (w.address == e.id) {
          e.kind = End::Gateway;
          return resolve(n, e);
        }
        for (const Client& c : n.clients)
          if (c.ip == e.id && !c.kept) {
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
  return p.on && p.schedule.empty() && !p.ipsec && p.from.what == Match::Any && p.from.macs.empty() && p.to.what == Match::Any && p.to.macs.empty() && p.to.ports.empty() && p.from.ports.empty() && p.protocol == "all" && !p.protocolNot;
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
    if (p.states == "INVALID") return "Invalid packets";
    return "Return traffic";
  }
  auto side = [&](const Match& m) -> std::string {
    std::vector<std::string> v;
    auto gear = [&](const std::vector<std::string>& macs) {
      for (const std::string& s : macs) {
        const Client* c = n.client(fc::lower(s));
        v.push_back(c ? nameOf(*c) : s);
      }
    };
    switch (m.what) {
      case Match::Any:
        if (m.macs.empty()) return "";
        gear(m.macs);
        break;
      case Match::Ips:
        for (const std::string& s : m.values) v.push_back(whoHas(n, s));
        break;
      case Match::Networks:
        for (const std::string& s : m.values) v.push_back(n.network(s) ? n.network(s)->name : "unknown network");
        break;
      case Match::Clients:
      case Match::Macs: gear(m.values); break;
      case Match::Domains: v = m.values; break;
      case Match::Apps: return fc::plural(static_cast<long long>(m.values.size()), "app", "apps");
      case Match::Regions: return fc::plural(static_cast<long long>(m.values.size()), "country", "countries");
      case Match::Other: return "a matching list";
    }
    std::string s = v.size() > 2 ? std::to_string(v.size()) + (m.what == Match::Ips ? " addresses" : m.what == Match::Networks ? " networks" : m.what == Match::Domains ? " websites" : " devices") : fc::listOf(v);
    if (m.not_) s = "all except " + s;
    if (m.what != Match::Any && !m.macs.empty()) s += " with MAC address " + fc::listOf(m.macs);
    return s;
  };
  static const std::pair<const char*, const char*> names[] = {{"all", ""}, {"tcp", "TCP"}, {"udp", "UDP"}, {"tcp_udp", "TCP/UDP"}, {"icmp", "Ping"}, {"icmpv6", "Ping (IPv6)"}};
  std::string proto = p.protocol;
  for (auto& [k, v] : names)
    if (p.protocol == k) proto = v;
  std::string s = p.protocolNot && !proto.empty() ? "All except " + proto : proto;
  if (!p.to.ports.empty()) {
    if (p.protocol == "tcp_udp" || s.empty()) s = "Port " + portsText(p.to.ports);
    else s += " " + portsText(p.to.ports);
    if (p.to.portsNot) s = "All ports except " + portsText(p.to.ports);
  }
  const std::string from = side(p.from), to = side(p.to);
  if (!to.empty()) s += (s.empty() ? "Any traffic to " : " to ") + to;
  if (!from.empty()) s += (s.empty() ? "Any traffic from " : " from ") + from;
  if (p.ip == "IPV6") s += s.empty() ? "Any IPv6 traffic" : " (IPv6)";
  if (p.ip == "IPV4" && s.empty()) s = "Any IPv4 traffic";
  if (!p.schedule.empty()) s += (s.empty() ? "Any traffic" : std::string()) + ", scheduled";
  return s.empty() ? "Any traffic" : s;
}

Trial tryConnection(const Net& n, End from, End to, const std::string& proto, int port) {
  Trial r;
  const bool a = resolve(n, from), b = resolve(n, to);
  r.from = from.zoneId, r.to = to.zoneId;
  for (const End* e : {&from, &to})
    if (const Client* c = n.client(e->mac); c && c->blocked) {
      r.answer = Trial::Blocked;
      r.verdict = "Blocked. " + e->name + " is blocked from the network.";
      return r;
    }
  if (!a || !b) {
    r.verdict = n.zones.empty() ? "Firewall zones aren't available." : "The firewall zone of " + (a ? to : from).name + " is unknown.";
    return r;
  }
  const std::string what = proto == "icmp" ? "ping" : (proto == "udp" ? "UDP " : "TCP ") + std::to_string(port);
  if (from.kind != End::Internet && from.kind != End::Gateway && !from.networkId.empty() && from.networkId == to.networkId) {
    const Network* w = n.network(from.networkId);
    r.answer = Trial::Direct;
    r.verdict = "Direct. Both are on " + (w ? w->name : "the same network") + ", so the gateway firewall isn't involved.";
    for (const End* e : {&from, &to})
      if (const Client* c = n.client(e->mac); c && !c->wired)
        for (const Wlan& l : n.wlans)
          if (l.name == c->ssid && l.isolated) {
            r.answer = Trial::Blocked;
            r.verdict = "Blocked. Client isolation is on for " + l.name + ".";
          }
    return r;
  }
  // From outside, something has to forward the port first.
  if (from.kind == End::Internet && to.kind != End::Gateway && proto != "icmp") {
    if (!n.told("forwards")) {
      r.verdict = "Port forwards aren't available, so the result is unknown.";
      return r;
    }
    const Forward* hit = nullptr;
    for (const Forward& f : n.forwards)
      if (f.on && portIn(f.port, port) && f.to == to.ip && (f.proto == proto || f.proto == "tcp_udp" || f.proto.empty())) hit = &f;
    if (!hit) {
      r.steps.push_back({2, "Port forward for " + what + " to " + to.name, "not found", ""});
      r.answer = Trial::Blocked;
      r.verdict = "Blocked. No port forward for " + what + " to " + to.name + ".";
      return r;
    }
    r.steps.push_back({1, "Port forward " + (hit->name.empty() ? what : hit->name) + (hit->upnp ? " (UPnP)" : ""), "found", ""});
    if (const int inside = atoi(hit->toPort.c_str()); inside > 0 && hit->toPort.find_first_of("-,") == std::string::npos) port = inside;
  }
  if (!n.told("policies")) {
    r.verdict = "Firewall policies aren't available, so the result is unknown.";
    return r;
  }
  int at = 0;
  for (const Policy* p : between(n, from.zoneId, to.zoneId)) {
    if (!isNew(*p) || p->ip == "IPV6") continue;  // these say nothing about a new IPv4 connection
    at++;
    const std::string name = std::to_string(at) + "  " + (p->name.empty() ? describe(n, *p) : p->name);
    if (!p->on) {
      r.steps.push_back({0, name, "disabled", p->id});
      continue;
    }
    const Fit s = fits(n, p->from, from, 0), d = fits(n, p->to, to, port);
    if (!speaks(*p, proto) || s == Fit::No || d == Fit::No) {
      r.steps.push_back({0, name, "no match", p->id});
      continue;
    }
    if (s == Fit::CannotTell || d == Fit::CannotTell || !p->schedule.empty()) {
      r.maybe = true;
      r.steps.push_back({3, name, !p->schedule.empty() ? "scheduled" : "conditional", p->id});
      continue;
    }
    const bool ok = p->action == "ALLOW";
    r.steps.push_back({ok ? 1 : 2, name, ok ? "allow" : p->action == "REJECT" ? "reject" : "block", p->id});
    r.answer = ok ? Trial::Allowed : Trial::Blocked;
    r.decided = p->id;
    r.verdict = std::string(ok ? "Allowed" : "Blocked") + (p->builtin ? " by built-in policy " : " by custom policy ") + (p->name.empty() ? std::to_string(at) : "\xE2\x80\x9C" + p->name + "\xE2\x80\x9D") + ".";
    break;
  }
  if (r.answer == Trial::Unknown) {
    const Reach g = reach(n, from.zoneId, to.zoneId);
    if (g == Reach::All || g == Reach::Nothing) {
      r.answer = g == Reach::All ? Trial::Allowed : Trial::Blocked;
      r.verdict = std::string(g == Reach::All ? "Allowed" : "Blocked") + " by the default action.";
    } else {
      r.verdict = "No policy matches this traffic.";
    }
  }
  return r;
}

}  // namespace net
