#include <winsock2.h>
#include <ws2tcpip.h>

#include <array>
#include <set>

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
bool loops(std::string_view ip) { return ip == "::1" || fc::startsWith(ip, "127."); }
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
constexpr int kPicked = 0;  // a port that a client picks afresh for each connection: some high one
Fit portFits(const Match& m, int port) {
  if (m.ports.empty()) return Fit::Yes;
  if (m.ports.find_first_not_of("0123456789,-: ") != std::string::npos) return Fit::CannotTell;
  if (port != kPicked) return portIn(m.ports, port) != m.portsNot ? Fit::Yes : Fit::No;
  std::string s = m.ports;
  std::replace(s.begin(), s.end(), ':', '-');
  auto list = portsIn(s);
  std::sort(list.begin(), list.end());
  int next = 32768;  // from here on there are gaps in the list
  bool some = false;
  for (const auto& [from, to] : list) {
    some |= to >= 32768;
    if (from <= next) next = std::max(next, to + 1);
  }
  const Fit in = next > 65535 ? Fit::Yes : some ? Fit::CannotTell : Fit::No;
  return !m.portsNot || in == Fit::CannotTell ? in : in == Fit::Yes ? Fit::No : Fit::Yes;
}
/** Whether an address is one of those that are only used inside a network, and so in no country. */
bool isPrivate(const std::string& ip) { return covers({"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "fc00::/7", "fe80::/10"}, ip); }
bool isSix(std::string_view ip) { return ip.find(':') != std::string_view::npos; }
Fit fits(const Net& n, const Match& m, const End& e, int port) {
  const Fit at = portFits(m, port);
  if (at == Fit::No) return at;
  if (!m.macs.empty() && std::none_of(m.macs.begin(), m.macs.end(), [&](const std::string& v) { return fc::lower(v) == e.mac; })) return Fit::No;
  bool in = false;
  switch (m.what) {
    case Match::Any: return at;
    case Match::Ips:
      if (e.ip.empty()) return Fit::CannotTell;  // some address on the internet
      in = covers(m.values, e.ip);
      break;
    case Match::Networks: in = std::find(m.values.begin(), m.values.end(), e.networkId) != m.values.end(); break;
    case Match::Clients:
    case Match::Macs:
      for (const std::string& v : m.values) in |= !e.mac.empty() && fc::lower(v) == e.mac;
      break;
    case Match::Regions:
      if (!isPrivate(e.ip)) return Fit::CannotTell;
      break;
    default: return Fit::CannotTell;
  }
  return in != m.not_ ? at : Fit::No;
}
bool isNew(const Policy& p) { return p.states.empty() || p.states.find("NEW") != std::string::npos; }
/** Whether it is about packets of a connection that is open already, as replies are. */
bool isReply(const Policy& p) { return p.states.empty() || p.states.find("ESTABLISHED") != std::string::npos; }
bool speaks(const Policy& p, const std::string& proto, bool back = false) {
  const bool in = (p.protocol == proto && (proto != "icmp" || p.icmp.empty() || p.icmp == (back ? "ECHO_REPLY" : "ECHO_REQUEST"))) || (p.protocol == "tcp_udp" && proto != "icmp") || p.protocol == (proto == "tcp" ? "6" : proto == "udp" ? "17" : "1");
  return p.protocol == "all" || in != p.protocolNot;
}
}  // namespace

static bool coversSix(const std::vector<std::string>& list, std::string_view ip) {
  using Bytes = std::array<uint8_t, 16>;
  auto read = [](std::string_view s, Bytes& b) { return inet_pton(AF_INET6, fc::trim(s).c_str(), b.data()) == 1; };
  Bytes v, a, b;
  if (!read(ip, v)) return false;
  for (const std::string& s : list) {
    if (const size_t dash = s.find('-'); dash != std::string::npos) {
      if (read(s.substr(0, dash), a) && read(s.substr(dash + 1), b) && a <= v && v <= b) return true;
      continue;
    }
    const size_t slash = s.find('/');
    if (!read(s.substr(0, slash), a)) continue;
    const int bits = slash == std::string::npos ? 128 : std::clamp(atoi(s.c_str() + slash + 1), 0, 128);
    bool same = true;
    for (int i = 0; i < bits && same; i++) same = !((a[i / 8] ^ v[i / 8]) >> (7 - i % 8) & 1);
    if (same) return true;
  }
  return false;
}
bool covers(const std::vector<std::string>& list, std::string_view ip) {
  uint32_t v;
  if (!ipv4(ip, v)) return coversSix(list, ip);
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

/** Whether the gateway itself has an address: in one of the networks, or on the side of the internet. */
static bool isGateways(const Net& n, const std::string& ip) {
  const Device* g = n.gateway();
  return !ip.empty() && ((g && g->ip == ip) || std::any_of(n.networks.begin(), n.networks.end(), [&](const Network& w) { return w.address == ip; }) || std::any_of(n.wans.begin(), n.wans.end(), [&](const Wan& w) { return w.ip == ip; }));
}
/** The network an address belongs to, or null. */
static const Network* networkAt(const Net& n, uint32_t ip) {
  for (const Network& w : n.networks)
    if (inSubnet(w.subnet, ip)) return &w;
  return nullptr;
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
      if (uint32_t v; ipv4(e.id, v)) e.ip = e.id;
      if (!e.at.empty()) e.ip = e.at;
      break;
    case End::Client: {
      const Client* c = n.client(e.id);
      if (!c) return false;
      e.name = nameOf(*c), e.ip = c->ip, e.mac = c->mac, e.networkId = c->networkId;
      if (uint32_t v; !e.at.empty()) {  // which also says what network it is in
        const Network* w = ipv4(e.at, v) ? networkAt(n, v) : n.network(c->networkId);
        e.ip = e.at, e.networkId = w ? w->id : "";
      }
      e.zoneId = zoneOf(n, e.networkId);
      break;
    }
    case End::Address: {
      uint32_t v;
      if (!ipv4(e.id, v)) return false;
      if (isGateways(n, e.id)) {
        e.kind = End::Gateway;
        return resolve(n, e);
      }
      e.ip = e.name = e.id;
      const bool own = e.id == n.way.from && !n.way.mac.empty();  // this PC, which knows its MAC itself
      if (own) e.mac = n.way.mac;
      if (const Network* w = networkAt(n, v)) {
        for (const Client& c : n.clients)
          if (own ? c.mac == n.way.mac : c.ip == e.id && !c.kept) {
            if (own) e.at = e.id;
            e.kind = End::Client, e.id = c.mac;
            return resolve(n, e);
          }
        e.networkId = w->id, e.zoneId = zoneOf(n, w->id);
        return !e.zoneId.empty();
      }
      if (const Zone* z = zoneByKey(n, "external")) e.zoneId = z->id;
    }
  }
  return !e.zoneId.empty();
}

const Client* consoleHost(const Net& n) {
  if (loops(n.way.to)) return n.thisPc();
  for (const Client& c : n.clients)
    if (c.online && !c.ip.empty() && (c.ip == n.way.to || std::find(n.consoleAt.begin(), n.consoleAt.end(), c.ip) != n.consoleAt.end())) return &c;
  return nullptr;
}
static Hops up(const Net& n, const std::string& device, int port) {
  Hops v;
  if (port) v.push_back({device, port});
  std::set<std::string> seen;
  for (const Device* d = n.device(device); d && seen.insert(d->mac).second; d = n.device(d->upMac))
    if (d->upWired && d->upPort) v.push_back({d->upMac, d->upPort});
  return v;
}
Hops hops(const Net& n, const Client& k) { return up(n, k.at, k.wired ? k.port : 0); }
std::optional<Hops> consoleHops(const Net& n) {
  if (const Client* host = consoleHost(n)) return hops(n, *host);
  const Device* g = n.gateway();
  if (g && !g->code.empty() && g->code == n.consoleCode) return Hops();
  // One of UniFi's own devices isn't among the clients. It is among the devices, or all there is to see of it is its address at a port.
  auto its = [&](const std::string& ip) { return !ip.empty() && !isGateways(n, ip) && (ip == n.way.to || std::find(n.consoleAt.begin(), n.consoleAt.end(), ip) != n.consoleAt.end()); };
  for (const Device& d : n.devices)
    if (its(d.ip)) return up(n, d.mac, 0);
  Hops v;
  for (const Device& d : n.devices)
    for (const Port& p : d.ports)
      if (p.up && p.seenNow && !p.uplink && p.idx != d.ownPort && its(p.seenIp))
        for (auto& x : up(n, d.mac, p.idx)) v.push_back(std::move(x));
  if (!v.empty()) return v;
  auto inside = [&](const std::string& ip) { return isPrivate(ip) && isGateways(n, ip); };
  if (inside(n.way.to) || std::any_of(n.consoleAt.begin(), n.consoleAt.end(), inside)) return Hops();
  if (uint32_t at; ipv4(n.way.to, at) && !isPrivate(n.way.to) && !isGateways(n, n.way.to)) return Hops();
  return std::nullopt;
}
OwnWay ownWay(const Net& n) {
  OwnWay w;
  const Client* own = n.way.from.empty() ? n.thisPc() : n.client(n.way.mac);
  std::string from = n.way.from, to = n.way.to;
  if (from.empty() && own) from = own->ip;
  // Before there was an answer: the address it was told, or one that the console says it has.
  for (const std::string& at : n.consoleAt)
    if (uint32_t v; to.empty() && ipv4(at, v)) to = at;
  if (loops(to) || (!to.empty() && to == from)) {
    w.inside = true;
    return w;
  }
  const bool open = !to.empty() && !isPrivate(to);  // an address on the internet
  if (!isSix(to)) {
    w.console = {End::Address, to};
    // Where a private address leads that is in none of the networks, there is no telling. Nor behind a port that is passed on.
    w.consoleKnown = resolve(n, w.console) && (w.console.kind != End::Address || !w.console.networkId.empty() || open) &&
                     !(open && w.console.kind == End::Gateway && std::any_of(n.forwards.begin(), n.forwards.end(), [&](const Forward& f) { return f.on && f.proto != "udp" && portIn(f.port, n.consolePort); }));
  } else if (const Device* g = n.gateway(); g && (g->code == n.consoleCode || std::any_of(n.consoleAt.begin(), n.consoleAt.end(), [&](const std::string& at) { return isGateways(n, at); }))) {
    w.console = {End::Gateway, "", to};
    w.consoleKnown = resolve(n, w.console);
  } else if (const Client* host = consoleHost(n)) {
    w.console = {End::Client, host->mac, to};
    w.consoleKnown = resolve(n, w.console);
  }
  // An address alone is no proof that this PC is here, since other places have the same ones. The console has to know
  // it, or be reached at an address inside. Whoever asks the gateway at its address on the internet otherwise comes from there.
  if (own && own->online) {
    w.pc = {End::Client, own->mac, n.way.from};
    w.pcKnown = resolve(n, w.pc);
  } else if (open && w.consoleKnown && w.console.kind == End::Gateway) {
    w.pc = {End::Internet};
    w.pcKnown = resolve(n, w.pc);
  } else if (!isSix(from)) {
    w.pc = {End::Address, from};
    w.pcKnown = resolve(n, w.pc) && !w.pc.networkId.empty() && (n.here.empty() || (w.consoleKnown && !open));
  }
  w.inside = w.pcKnown && w.consoleKnown && !w.pc.mac.empty() && w.pc.mac == w.console.mac;
  return w;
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
  return p.on && p.schedule.empty() && p.ipsec == Policy::Either && !p.vague && p.from.what == Match::Any && p.from.macs.empty() && p.to.what == Match::Any && p.to.macs.empty() && p.to.ports.empty() && p.from.ports.empty() && p.protocol == "all" && !p.protocolNot;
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
      case Match::Apps: v = {fc::plural(static_cast<long long>(m.values.size()), "app", "apps")}; break;
      case Match::AppKinds: v = {fc::plural(static_cast<long long>(m.values.size()), "app category", "app categories")}; break;
      case Match::Regions:
        for (const std::string& s : m.values) v.push_back(countryName(s));
        break;
      case Match::Other: return "a matching list";
    }
    std::string s = v.size() > 2 ? std::to_string(v.size()) + (m.what == Match::Ips ? " addresses" : m.what == Match::Networks ? " networks" : m.what == Match::Domains ? " websites" : m.what == Match::Regions ? " countries" : " devices") : fc::listOf(v);
    if (m.not_) s = "all except " + s;
    if (m.what != Match::Any && !m.macs.empty()) s += " with MAC address " + fc::listOf(m.macs);
    return s;
  };
  static const std::pair<const char*, const char*> names[] = {{"all", ""}, {"tcp", "TCP"}, {"udp", "UDP"}, {"tcp_udp", "TCP/UDP"}, {"icmp", "Ping"}, {"icmpv6", "Ping (IPv6)"}};
  std::string proto = (!p.protocol.empty() && p.protocol.find_first_not_of("0123456789") == std::string::npos ? "Protocol " : "") + fc::upper(p.protocol);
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
  if (const std::string& ports = p.from.ports; !ports.empty()) s += std::string(s.empty() ? "Any traffic" : "") + (p.from.portsNot ? ", all source ports except " : ports.find_first_of(",-:") == std::string::npos ? ", source port " : ", source ports ") + portsText(ports);
  if (p.ip == "IPV6" && p.protocol != "icmpv6") s += s.empty() ? "Any IPv6 traffic" : " (IPv6)";
  if (p.ip == "IPV4" && s.empty()) s = "Any IPv4 traffic";
  if (const std::string kind = p.ipsec == Policy::Inside ? "IPsec" : "non-IPsec"; p.ipsec != Policy::Either) s = s.empty() ? "Any " + kind + " traffic" : s + " (" + kind + ")";
  if (!p.schedule.empty()) s += (s.empty() ? "Any traffic" : std::string()) + ", scheduled";
  return s.empty() ? "Any traffic" : s;
}

std::string statesText(const Policy& p) {
  if (p.states.empty()) return "All";
  std::vector<std::string> v = fc::split(p.states, ',');
  for (std::string& s : v) s = s.substr(0, 1) + fc::lower(s.substr(1));
  return fc::listOf(v);
}

std::string usualStates(const Net& n, const std::string& fromZone, const std::string& toZone) {
  const Zone* z = n.zone(toZone);
  const Reach back = reach(n, toZone, fromZone);
  return z && z->key != "external" && (back == Reach::All || back == Reach::Some) ? kOpening : "";
}

Trial tryConnection(const Net& n, End from, End to, const std::string& proto, int port, const std::vector<Policy>* policies, const Judge& judge) {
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
  // The gateway has an address in each network. Whoever is there talks to that one, and gets the replies from it.
  auto gatewayFor = [&](const End& e) {
    const Network* w = n.network(e.networkId);
    return w ? w->address : "";
  };
  const bool six = isSix(from.ip) || isSix(to.ip);
  if (to.kind == End::Gateway && to.ip.empty() && !six) to.ip = gatewayFor(from);
  if (from.kind == End::Gateway && from.ip.empty() && !six) from.ip = gatewayFor(to);
  const std::vector<Policy>& list = policies ? *policies : n.policies;
  auto remote = [&](const End& e) {
    const Zone* z = n.zone(e.zoneId);
    return z && z->key == "vpn";
  };
  const bool tunnel = remote(from) || remote(to);  // of one kind or another
  auto titled = [&](const Policy& p, int at) { return p.name.empty() ? std::to_string(at) : "\xE2\x80\x9C" + p.name + "\xE2\x80\x9D"; };
  /** Whether a policy is about the packets from one end to the other: 1 yes, 0 no, -1 there is no telling. And what comes of that. */
  auto applies = [&](const Policy& p, const End& a, int aPort, const End& b, int bPort, bool back) -> std::pair<int, const char*> {
    if (!p.on) return {0, "disabled"};
    const Fit s = fits(n, p.from, a, aPort), d = fits(n, p.to, b, bPort);
    if (!speaks(p, proto, back) || s == Fit::No || d == Fit::No || (p.ipsec == Policy::Inside && !tunnel)) return {0, "no match"};
    const std::pair<Unsure, bool> open[] = {{Unsure::Time, !p.schedule.empty()}, {Unsure::Source, s == Fit::CannotTell}, {Unsure::Destination, d == Fit::CannotTell}, {Unsure::Hidden, p.vague || (p.ipsec != Policy::Either && tunnel)}};
    for (const auto& [what, so] : open)
      if (const int is = !so ? 1 : judge ? judge(p, what, back) : -1; is <= 0) return {is, !is ? "no match" : what == Unsure::Time ? "scheduled" : "conditional"};
    return {1, p.action == "ALLOW" ? "allow" : p.action == "REJECT" ? "reject" : "block"};
  };
  /**
   * The policy that decides about packets from one end to the other, or null. `first`: about the one that opens the
   * connection. `each` gets every policy on the way there.
   */
  auto decides = [&](const End& a, int aPort, const End& b, int bPort, bool first, bool back, auto&& each) -> const Policy* {
    int at = 0;
    bool asked = first;
    // For a policy with return traffic the console makes another one, which lets the replies through. It comes after the
    // ones that people have made, and before the console's own.
    auto returns = [&]() -> const Policy* {
      asked = true;
      for (const Policy& p : list) {
        if (p.builtin || !p.answers || p.action != "ALLOW" || p.from.zoneId != b.zoneId || p.to.zoneId != a.zoneId || p.ip == (six ? "IPV4" : "IPV6")) continue;
        const int is = applies(p, b, bPort, a, aPort, !back).first;
        if (is) each(p, p.name + " (Return)", is < 0 ? 3 : 1, is < 0 ? "conditional" : "allow", 0);
        if (is > 0) return &p;
      }
      return nullptr;
    };
    for (const Policy& p : list) {
      if (p.from.zoneId != a.zoneId || p.to.zoneId != b.zoneId) continue;
      if (p.builtin && !asked)
        if (const Policy* x = returns()) return x;
      if (!(first ? isNew(p) : isReply(p)) || !p.parent.empty() || p.ip == (six ? "IPV4" : "IPV6")) continue;  // these say nothing about it
      const std::string name = std::to_string(++at) + "  " + (p.name.empty() ? describe(n, p) : p.name);
      const auto [is, end] = applies(p, a, aPort, b, bPort, back);
      each(p, name, is < 0 ? 3 : !is ? 0 : p.action == "ALLOW" ? 1 : 2, end, at);
      if (is > 0) return &p;
    }
    return asked ? nullptr : returns();
  };
  decides(from, kPicked, to, port, true, false, [&](const Policy& p, const std::string& name, int mark, const char* end, int at) {
    r.maybe |= mark == 3;
    r.steps.push_back({mark, name, end, p.id});
    if (mark != 1 && mark != 2) return;
    r.answer = mark == 1 ? Trial::Allowed : Trial::Blocked;
    r.decided = p.id;
    r.verdict = std::string(mark == 1 ? "Allowed" : "Blocked") + (p.builtin ? " by built-in policy " : " by custom policy ") + titled(p, at) + ".";
  });
  if (r.answer == Trial::Unknown) {
    r.untold = true;
    const Reach g = policies ? Reach::Never : reach(n, from.zoneId, to.zoneId);  // what the console says about two zones is only true for the policies it has
    if (g == Reach::All || g == Reach::Nothing) {
      r.answer = g == Reach::All ? Trial::Allowed : Trial::Blocked;
      r.verdict = std::string(g == Reach::All ? "Allowed" : "Blocked") + " by the default action.";
    } else {
      r.verdict = "No policy matches this traffic.";
    }
  }
  if (r.answer != Trial::Allowed) return r;
  if (to.ip == kEverybody) to.ip = gatewayFor(from);
  /** What comes after the first packet. */
  auto rest = [&](const End& a, int aPort, const End& b, int bPort, bool back) {
    const Policy* by = decides(a, aPort, b, bPort, false, back, [&](const Policy& p, const std::string& name, int mark, const char* end, int at) {
      if (mark < 2 || (mark == 3 && std::any_of(r.steps.begin(), r.steps.end(), [&](const Trial::Step& s) { return s.mark == 3 && s.policy == p.id; }))) return;
      r.maybe |= mark == 3;
      r.steps.push_back({mark, (back ? "Replies: " : "Later packets: ") + (at ? name.substr(name.find("  ") + 2) : name), end, p.id});
      if (mark == 3) return;
      r.answer = Trial::Blocked;
      r.decided = p.id;
      r.verdict = std::string("Blocked. The ") + (p.builtin ? "built-in" : "custom") + " policy " + titled(p, at) + (back ? " stops the replies." : " stops the packets that follow the first one.");
    });
    r.untold |= !by;
  };
  if (proto == "tcp") rest(from, kPicked, to, port, false);
  if (r.answer == Trial::Allowed) rest(to, port, from, kPicked, true);
  return r;
}

namespace {
/** Whether something can be about what both ends of two policies say. Only where it surely can't, it is false. */
bool meet(const Net& n, const Match& a, const Match& b) {
  /** Some that are in a list: where two lists have anything in common, the beginning of one is in the other. */
  auto some = [&](const Match& m) {
    std::vector<End> v;
    if (m.not_) return v;
    if (m.what == Match::Macs || m.what == Match::Clients)
      for (const std::string& mac : m.values) v.push_back({End::Client, fc::lower(mac)});
    if (m.what == Match::Any)
      for (const std::string& mac : m.macs) v.push_back({End::Client, fc::lower(mac)});
    if (m.what == Match::Ips)
      for (const std::string& ip : m.values) v.push_back({End::Address, fc::trim(ip.substr(0, ip.find_first_of("/-")))});
    if (m.what == Match::Networks)
      for (const std::string& id : m.values)
        if (uint32_t first, last; n.network(id) && edges(*n.network(id), first, last)) v.push_back({End::Address, ipText(first)});
    return v;
  };
  bool told = false;
  for (const auto& [one, other] : {std::pair(&a, &b), std::pair(&b, &a)})
    for (End e : some(*one)) {
      if (!resolve(n, e)) return true;
      told = true;
      Match rest = *other;
      rest.ports.clear();
      if (fits(n, rest, e, kPicked) != Fit::No) return true;
    }
  return !told;
}
}  // namespace
bool touches(const Policy& p, const std::string& proto, int port) {
  auto fit = [&](int from, int to) { return portFits(p.from, from) != Fit::No && portFits(p.to, to) != Fit::No; };
  return speaks(p, proto) && (fit(kPicked, port) || fit(port, kPicked));
}
bool stopsReplies(const Net& n, const std::vector<Policy>& all, const Policy& p) {
  if (!p.on || p.action == "ALLOW" || !isReply(p) || portFits(p.to, kPicked) == Fit::No) return false;
  if (p.to.what == Match::Domains || p.to.what == Match::Apps || p.to.what == Match::AppKinds) return false;  // those are asked, and don't ask
  for (const Policy& x : all) {  // in the order in which the gateway reads them
    if (x.id == p.id && x.name == p.name) break;
    if (x.from.zoneId == p.from.zoneId && x.to.zoneId == p.to.zoneId && matchesAnything(x) && isReply(x) && (x.ip == "BOTH" || x.ip == p.ip)) return false;
  }
  auto lets = [&](const Policy& x) {
    if (!x.on || x.action != "ALLOW" || !isNew(x)) return false;
    if (x.ip != "BOTH" && p.ip != "BOTH" && x.ip != p.ip) return false;
    if (x.protocol != "all" && p.protocol != "all" && !x.protocolNot && !p.protocolNot && x.protocol != p.protocol && !(x.protocol == "tcp_udp" && speaks(x, p.protocol)) && !(p.protocol == "tcp_udp" && speaks(p, x.protocol))) return false;
    if (const auto from = portsIn(p.from.ports), to = portsIn(x.to.ports); !from.empty() && !to.empty() && !p.from.portsNot && !x.to.portsNot &&
        std::none_of(from.begin(), from.end(), [&](const auto& a) { return std::any_of(to.begin(), to.end(), [&](const auto& b) { return a.first <= b.second && b.first <= a.second; }); })) return false;
    return meet(n, p.from, x.to) && meet(n, p.to, x.from);
  };
  for (const Policy& x : all) {
    if (x.from.zoneId != p.to.zoneId || x.to.zoneId != p.from.zoneId) continue;
    if (lets(x)) return true;
    if (catchesAll(x)) break;
  }
  return false;
}

}  // namespace net
