// The networks: what each is for, who has which address in it, and what goes through.
#include "../app.h"

namespace app {

namespace {
bool g_side = false;
Table g_table{1};
Scroll g_rightScroll, g_mapScroll;

int countOn(const net::Network& w) {
  int n = 0;
  for (const net::Client& c : N->clients) n += c.online && c.networkId == w.id;
  return n;
}

// ---- the list ------------------------------------------------------------------------------------------------
constexpr float kRow = 34;
float listHigh() { return 34 + 25 + N->networks.size() * kRow + 12; }
Rows networkRows(const std::vector<const net::Network*>& v) {
  Rows o = {{"Name", "Status", "VLAN", "Subnet", "Gateway IP", "Zone", "DHCP Server", "DHCP Range Start", "DHCP Range End", "DHCP Leases", "Lease Time (s)", "Clients", "Download (Mbps)", "Upload (Mbps)", "Internet Access", "Isolation", "Guest Network", "IPv6", "mDNS", "IGMP Snooping"}};
  auto is = [](bool on) { return std::string(on ? "On" : "Off"); };
  for (const net::Network* w : v)
    o.push_back({w->name, w->on ? "Enabled" : "Disabled", std::to_string(w->vlan), net::subnetText(*w), w->address, w->zoneId.empty() ? "" : zoneName(*N, w->zoneId), is(w->dhcp), w->dhcp ? w->dhcpFrom : "", w->dhcp ? w->dhcpTo : "", w->dhcp && w->leases >= 0 ? std::to_string(w->leases) : "", w->dhcp && w->leaseTime > 0 ? plain(w->leaseTime) : "", std::to_string(countOn(*w)), megabits(w->down), megabits(w->up), w->internet ? "Allowed" : "Blocked", is(w->isolated), w->guest ? "Yes" : "No", is(w->ipv6), is(w->mdns), is(w->igmp)});
  return o;
}
void list(const R& r, const net::Network* on) {
  panel(r, "NETWORKS", pal::cyan, "");
  std::vector<const net::Network*> v;
  for (const net::Network& w : N->networks) v.push_back(&w);
  Table& t = g_table;
  const bool zone = r.w > 760, plenty = r.w > 620;
  t.cols = {{"Name", 23}, {"VLAN", 11}, {"Subnet", 20}};
  if (zone) t.cols.push_back({"Zone", 14});
  t.cols.push_back({"DHCP Leases", 20, 0, true});
  if (plenty) t.cols.push_back({"Clients", 10, 2, true});
  t.cols.push_back({"Down", 13, 2, true}), t.cols.push_back({"Up", 13, 2, true});
  if (t.sort >= static_cast<int>(t.cols.size())) t.sort = 1;
  t.head({r.x + 8, r.y + 34, r.w - 24, 24});
  const int cZone = zone ? 3 : -1, cPool = zone ? 4 : 3, cClients = plenty ? cPool + 1 : -1, cDown = cPool + 1 + plenty, cUp = cDown + 1;
  std::stable_sort(v.begin(), v.end(), [&](const net::Network* a, const net::Network* b) {
    double k = 0;
    if (t.sort == 0) k = compareText(a->name, b->name);
    else if (t.sort == 1) k = a->vlan - b->vlan;
    else if (t.sort == 2) k = compareText(a->subnet, b->subnet);
    else if (t.sort == cZone) k = compareText(zoneName(*N, a->zoneId), zoneName(*N, b->zoneId));
    else if (t.sort == cPool) k = (a->pool > 0 ? 1.0 * a->leases / a->pool : 0) - (b->pool > 0 ? 1.0 * b->leases / b->pool : 0);
    else if (t.sort == cClients) k = countOn(*a) - countOn(*b);
    else if (t.sort == cDown) k = a->down - b->down;
    else if (t.sort == cUp) k = a->up - b->up;
    return t.desc ? k > 0 : k < 0;
  });
  exportButton(r.r() - 10, r.y + 18, "networks", [&] { return networkRows(v); });
  int cur = -1;
  for (size_t i = 0; i < v.size(); i++)
    if (v[i] == on) cur = static_cast<int>(i);
  const R body{r.x + 8, r.y + 59, r.w - 12, r.h - 66};
  const int hit = t.rows(body, static_cast<int>(v.size()), kRow, cur, [&](int i, const R& row0, bool) {
    const net::Network& w = *v[i];
    const R row{row0.x, row0.y, row0.w - 12, row0.h};
    const Color ink = col(w.on ? pal::text3 : pal::dim);
    const R b = t.cell(row, 0);
    rfill({b.x + 8, b.cy() - 5, 10, 10}, 2.5f, w.on ? acc(hueOf(&w)) : col(pal::faint));
    textC(b.x + 26, b.cy(), F_BOLD, i == cur ? acc(pal::cyan) : col(w.on ? pal::text : pal::dim), fit(F_BOLD, w.name, b.w - 30));
    t.put(row, 1, std::to_string(w.vlan), ink);
    t.put(row, 2, net::subnetText(w), ink);
    if (zone) t.put(row, cZone, w.zoneId.empty() ? "" : zoneName(*N, w.zoneId), ink);
    const R p = t.cell(row, cPool);
    if (w.dhcp && w.pool > 0 && w.leases < 0) {
      t.put(row, cPool, std::to_string(w.pool), ink);
    } else if (w.dhcp && w.pool > 0) {
      const bool tight = w.leases > w.pool * 0.9;
      const std::string s = std::to_string(w.leases) + " of " + std::to_string(w.pool);
      const float bw = std::max(20.f, p.w - 92);
      bar({p.x + 8, p.cy() - 3, bw, 6}, static_cast<float>(w.leases) / w.pool, tight ? acc(pal::warn) : acc(hueOf(&w)));
      textC(p.x + 16 + bw, p.cy(), F_BODY, tight ? acc(pal::warn) : ink, fit(F_BODY, s, p.w - bw - 18));
    } else {
      t.put(row, cPool, w.on ? "DHCP off" : "Disabled", col(pal::dim));
    }
    if (plenty) t.put(row, cClients, std::to_string(countOn(w)), ink);
    rateCell(t.cell(row, cDown), w.down, pal::down);
    rateCell(t.cell(row, cUp), w.up, pal::up);
  });
  if (hit >= 0) pick(v[hit]->id), g_side = true;
  if (const int to = t.keys(body, static_cast<int>(v.size()), kRow, cur); to >= 0) pick(v[to]->id);
}

// ---- every address -----------------------------------------------------------------------------------------------
struct Holder {
  const net::Client* c = nullptr;
  const net::Device* d = nullptr;
  bool gateway = false, kept = false;  // kept: set aside for a client that is away
};
void addresses(const R& r, const net::Network& w) {
  card(r, 12, col(pal::panel), col(pal::border));
  const Color hue = acc(hueOf(&w));
  const float tw = text(r.x + 16, r.y + 10, F_CAPS, hue, "IP ADDRESSES: " + fc::upper(w.name));
  uint32_t ip = 0, from = 0, to = 0;
  const size_t slash = w.subnet.find('/');
  if (slash == std::string::npos || !net::ipv4(w.subnet.substr(0, slash), ip)) return empty(r, "No subnet", "The gateway doesn't route this network, so its IP addresses aren't known.");
  const int bits = std::clamp(atoi(w.subnet.c_str() + slash + 1), 8, 30);
  const uint32_t mask = ~0u << (32 - bits), base = ip & mask, size = ~mask + 1;
  const bool pool = w.dhcp && net::ipv4(w.dhcpFrom, from) && net::ipv4(w.dhcpTo, to);

  std::unordered_map<uint32_t, Holder> who;
  std::set<uint32_t> blocks;  // the parts of 256 that have somebody in them
  auto put = [&](const std::string& s) -> Holder* {
    uint32_t v;
    if (!net::ipv4(s, v) || (v & mask) != base) return nullptr;
    blocks.insert(v >> 8);
    return &who[v];
  };
  int here = 0, away = 0, gear = 0;
  auto keep = [&](const net::Client& c) {
    if (c.fixedIp.empty()) return;
    if (Holder* h = put(c.fixedIp); h && !h->c) h->c = &c, h->kept = true;
  };
  for (const net::Client& c : N->clients) {
    if (c.online || !c.kept)  // after a day, somebody else may have the address
      if (Holder* h = put(c.ip); h && (!h->c || c.online)) h->c = &c;
    if (c.fixedIp != c.ip || c.kept) keep(c);
  }
  if (N->known)  // those who haven't been here for longer than that
    for (const auto& [mac, k] : *N->known)
      if (!N->client(mac)) keep(k);
  for (const net::Device& d : N->devices)
    if (d.kind != net::Kind::Gateway)
      if (Holder* h = put(d.ip)) h->d = &d;
  if (Holder* h = put(w.address)) h->gateway = true;
  for (auto& [k, h] : who) (h.gateway || h.d ? gear : h.c && h.c->online && !h.kept ? here : away)++;

  // What the colours mean, from the right.
  float x = r.r() - 16;
  auto key = [&](const std::string& s, const std::function<void(const R&)>& draw) {
    const float sw = textW(F_SMALL, s);
    if (x - sw - 30 < r.x + tw + 40) return;
    text(x - sw, r.y + 10, F_SMALL, col(pal::dim), s);
    draw({x - sw - 16, r.y + 12, 11, 11});
    x -= sw + 30;
  };
  const Color free = col(0x141926), byHand = col(0x0A0C12);
  key("Free (outside DHCP range)", [&](const R& c) { rfill(c, 2.5f, byHand), rstroke(c, 2.5f, col(0x1A1F2C)); });
  if (pool) key("Free", [&](const R& c) { rfill(c, 2.5f, free), rstroke(c, 2.5f, col(0x262D3D)); });
  key(std::to_string(away) + " offline", [&](const R& c) { rfill(c, 2.5f, fade(hue, 0.22f)), rstroke(c, 2.5f, fade(hue, 0.45f)); });
  key(std::to_string(here) + " in use", [&](const R& c) { rfill(c, 2.5f, fade(hue, 0.85f)); });
  if (gear > 1) key(std::to_string(gear) + " UniFi devices", [&](const R& c) { rfill(c, 2.5f, acc(pal::cyan, 0.8f)); });

  // As large as fits. A big network is shown by the parts of 256 where something is.
  std::vector<uint32_t> starts;
  if (size <= 1024) {
    for (uint32_t b = base; b < base + size; b += std::min(size, 256u)) starts.push_back(b);
  } else {
    if (pool) blocks.insert(from >> 8);
    for (uint32_t b : blocks) starts.push_back(b << 8);
    if (starts.size() > 16) starts.resize(16);
  }
  const uint32_t per = std::min(size, 256u);
  const R room{r.x + 14, r.y + 38, r.w - 24, r.h - 50};
  const float label = 44, gap = 3;
  // Sixteen in a row reads best, or eight where that makes room for names, as long as the rows don't get too thin.
  const float space = room.h - (starts.size() - 1) * 12.f;
  auto wide = [&](int c) { return std::floor((room.w - label - 10 - (c - 1) * gap) / c); };
  auto high = [&](int c) { return space / (std::max<uint32_t>(1, (per + c - 1) / c) * starts.size()) - gap; };
  const int cols = wide(16) < 76 && high(8) >= 18 ? 8 : high(16) >= 18 ? 16 : 32, rows = std::max(1, (static_cast<int>(per) + cols - 1) / cols);
  const float cw = wide(cols), ch = std::floor(std::clamp(space / (rows * starts.size()) - gap, 14.f, 62.f));
  const float blockH = rows * (ch + gap) + 12, all = starts.size() * blockH - 12;
  const bool names = cw >= 76, two = ch >= 34;
  pushClip(room);
  const float off = scroll(g_mapScroll, room, all), x0 = room.x + label;
  const Holder* hit = nullptr;
  uint32_t hitAt = 0;
  for (size_t b = 0; b < starts.size(); b++)
    for (uint32_t i = 0; i < per; i++) {
      const uint32_t a = starts[b] + i;
      const R c{x0 + (i % cols) * (cw + gap), room.y + b * blockH + (i / cols) * (ch + gap) - off, cw, ch};
      if (c.b() < room.y || c.y > room.b()) continue;
      if (i % cols == 0) textC(x0 - 8, c.cy(), F_TINY, col(pal::dim), (starts.size() > 1 && i == 0 ? std::to_string(a >> 8 & 255) : "") + "." + std::to_string(a & 255), 2);
      if (a == base || a == base + size - 1) continue;  // the network's own name and the one for everybody
      const auto it = who.find(a);
      const bool given = pool && a >= from && a <= to;
      const float rad = std::min(4.f, ch / 4);
      if (it == who.end()) {
        rfill(c, rad, given ? free : byHand);
        rstroke(c, rad, col(given ? 0x262D3D : 0x171C28));
      } else {
        const Holder& h = it->second;
        const bool lit = h.gateway || h.d || (h.c && h.c->online && !h.kept);
        const Color ink = h.gateway ? col(0xF4F7FF) : h.d ? acc(pal::cyan) : hue;
        if (lit) rfill(c, rad, fade(ink, h.gateway ? 0.92f : 0.80f));
        else rfill(c, rad, fade(ink, 0.18f)), rstroke(c, rad, fade(ink, 0.45f));
        const Color on = lit ? col(0x05070B) : col(pal::text3);
        const std::string num = std::to_string(a & 255);
        if (names) {  // room to say who it is
          const std::string who_ = h.gateway ? "Gateway" : h.d ? h.d->name : nameOf(*h.c);
          if (two) {
            textC(c.x + 7, c.y + 12, F_TINY, fade(on, 0.75f), num);
            textC(c.x + 7, c.b() - 13, F_SMALL, on, fit(F_SMALL, who_, c.w - 12));
          } else {
            const float nw = textC(c.x + 6, c.cy(), F_TINY, fade(on, 0.75f), num);
            textC(c.x + 11 + nw, c.cy(), F_SMALL, on, fit(F_SMALL, who_, c.w - nw - 16));
          }
        } else if (cw >= 21 && ch >= 15) {
          textC(c.cx(), c.cy(), F_TINY, on, num, 1);
        }
      }
      if (hover(c)) {
        rstroke(c.inset(-1), rad + 1, col(0xFFFFFF, 0.8f), 1.4f);
        hitAt = a;
        if (it != who.end()) hit = &it->second;
      }
    }
  popClip();
  if (!hitAt) return;
  std::vector<TipLine> l;
  const bool given = pool && hitAt >= from && hitAt <= to;
  if (hit) {
    l.push_back({hit->gateway ? N->gateway() ? N->gateway()->name : "Gateway" : hit->d ? hit->d->name : nameOf(*hit->c), col(pal::text), F_SMALLB});
    l.push_back({net::ipText(hitAt), col(pal::text3)});
    if (hit->c) {
      l.push_back({hit->kept ? "Reserved" : hit->c->online ? placeOf(*N, *hit->c) : hit->c->seen > 0 ? "Last seen " + fc::agoOf(hit->c->seen) : "Offline", col(pal::dim)});
      if (!hit->c->fixedIp.empty() && !hit->kept) l.push_back({"Fixed IP", col(pal::dim)});
      else if (pool && !given && hit->c->online) l.push_back({"Outside the DHCP range (static IP or old lease)", col(pal::dim)});
    }
  } else {
    l.push_back({net::ipText(hitAt), col(pal::text), F_SMALLB});
    l.push_back({given ? "Free (DHCP range)" : "Free (outside DHCP range)", col(pal::dim)});
  }
  tip(l);
  if (hit && (hit->d || (hit->c && N->client(hit->c->mac)))) {
    cursor(IDC_HAND);
    if (clicked(room)) go(hit->d ? Page::Device : Page::Clients, hit->d ? hit->d->mac : hit->c->mac);
  } else if (hit && hit->gateway && N->gateway()) {
    cursor(IDC_HAND);
    if (clicked(room)) go(Page::Device, N->gateway()->mac);
  }
}

// ---- one network -----------------------------------------------------------------------------------------------------
std::vector<Fact> about(const net::Network& w) {
  std::vector<Fact> f;
  if (!w.on) f.push_back({"Status", "Disabled", pal::warn});
  f.push_back({"Traffic", "\xE2\x86\x93 " + rate0(w.down) + "  \xE2\x86\x91 " + rate0(w.up)});
  f.push_back({"VLAN", w.vlan > 1 ? std::to_string(w.vlan) : "1 (untagged)"});
  if (!w.address.empty()) f.push_back({"Gateway IP", w.address, pal::text, std::nullopt, true});
  if (w.dhcp && !w.dhcpFrom.empty()) {
    f.push_back({"DHCP Range", w.dhcpFrom + "\xE2\x80\x93" + w.dhcpTo.substr(w.dhcpTo.rfind('.') + 1)});
    if (w.leaseTime > 0) f.push_back({"Lease Time", net::leaseText(w.leaseTime)});
  } else {
    f.push_back({"DHCP Server", "Off"});
  }
  if (!w.domain.empty()) f.push_back({"Domain", w.domain, pal::text, std::nullopt, true});
  if (!w.zoneId.empty()) f.push_back({"Firewall Zone", zoneName(*N, w.zoneId), pal::text, View{Page::Firewall, ""}});
  f.push_back({"Internet Access", w.internet ? "Allowed" : "Blocked", w.internet ? pal::text : pal::warn});
  if (w.isolated) f.push_back({"Isolation", "On"});
  if (w.guest) f.push_back({"Guest Network", "Yes"});
  f.push_back({"IPv6", w.ipv6 ? "On" : "Off", w.ipv6 ? pal::text : pal::dim});
  f.push_back({"mDNS", w.mdns ? "On" : "Off", w.mdns ? pal::text : pal::dim});
  f.push_back({"IGMP Snooping", w.igmp ? "On" : "Off", w.igmp ? pal::text : pal::dim});
  // Where it comes out.
  std::vector<std::string> names;
  for (const net::Wlan& l : N->wlans)
    if (l.networkId == w.id && l.on) names.push_back(l.name);
  if (!names.empty()) f.push_back({"SSIDs", fc::listOf(names), pal::text, View{Page::Wifi, ""}});
  int ports = 0;
  for (const net::Device& d : N->devices)
    for (const net::Port& p : d.ports)
      if (const net::Network* in_ = N->network(p)) ports += in_->id == w.id && p.up && !plugged(d, p.idx).gear;
  if (ports) f.push_back({"Active Ports", std::to_string(ports)});
  return f;
}
float busiest(const R& at, const net::Network& w, float least, bool draw) {
  constexpr float kLine = 24;
  std::vector<const net::Client*> v;
  for (const net::Client& c : N->clients)
    if (c.online && c.networkId == w.id) v.push_back(&c);
  const size_t all = v.size();
  static std::unordered_map<std::string, float> smooth;  // so that the order holds still for a while
  static double since = 0;
  if (draw && now() - since > 4) {
    since = now(), smooth.clear();
    for (const net::Client& c : N->clients) smooth[c.mac] = static_cast<float>(c.down + c.up);
  }
  std::sort(v.begin(), v.end(), [&](const net::Client* a, const net::Client* b) {
    const float x = smooth[a->mac], y = smooth[b->mac];
    return x != y ? x > y : compareText(nameOf(*a), nameOf(*b)) < 0;
  });
  const size_t fits = static_cast<size_t>(std::max(6.f, (least - 48 - 26) / kLine));
  if (v.size() > fits) v.resize(fits);
  const float h = std::max(least, 36 + (all ? v.size() * kLine : 60) + (all > v.size() ? 26 : 0) + 10);
  if (!draw) return at.y + h;
  const R r{at.x, at.y, at.w, h};
  panel(r, "CONNECTED CLIENTS", pal::teal, all ? fc::plural(static_cast<long long>(all), "client", "clients") + ", by traffic" : "");
  if (!all) {
    empty({r.x, r.y + 30, r.w, r.h - 30}, "No clients connected", "");
    return at.y + h;
  }
  float y = r.y + 36;
  for (const net::Client* c : v) {
    const R row{r.x + 8, y, r.w - 16, kLine};
    y += kLine;
    if (hover(row)) rfill(row, 5, col(pal::row)), cursor(IDC_HAND);
    icon(c->wired ? I_CABLE : I_WIFI, r.x + 15, row.cy() - 7, 14, c->wired ? col(pal::soft) : acc(bandColor(c->band)), 1.4f);
    textC(r.x + 37, row.cy(), F_BODY, col(pal::text), fit(F_BODY, nameOf(*c), r.w - 37 - 186));
    rateCell({r.r() - 178, row.y, 86, row.h}, c->down, pal::down);
    rateCell({r.r() - 94, row.y, 86, row.h}, c->up, pal::up);
    if (clicked(row)) go(Page::Clients, c->mac);
  }
  if (all > v.size() && link(r.x + 16, y + 6, F_SMALL, "Show all " + std::to_string(all), acc(pal::cyan))) findClients(w.name);
  return at.y + h;
}
void side(const R& r, const net::Network& w) {
  const R room{r.x, r.y, r.w + 10, r.h};
  const std::vector<Fact> f = about(w);
  const float top = factPanel({0, 0, r.w, 0}, "", 0, "", f, false) + kGap, need = top + busiest({0, 0, r.w, 0}, w, 0, false);
  pushClip(room);
  const float y = r.y - scroll(g_rightScroll, room, need);
  factPanel({r.x, y, r.w, 0}, fc::upper(w.name), hueOf(&w), "", f);
  busiest({r.x, y + top, r.w, 0}, w, std::max(0.f, r.h - top), true);
  popClip();
}
}  // namespace

void networksPage(const R& page) {
  static int tab = 0;
  static uint64_t opened = 0;
  if (view().opened != opened) {
    opened = view().opened;
    const std::string& id = view().id;
    if (!id.empty()) tab = id == "leases" ? 1 : fc::startsWith(id, "dns") ? 2 : id == "routes" ? 3 : 0;
    if (fc::startsWith(id, "dns:")) openRecord(id.substr(4));
  }
  static const std::vector<std::string> tabs = {"Networks", "DHCP Leases", "DNS Records", "Routes"};
  const R a = header(page, "Networks", {counted("networks", N->networks.size(), "network", "networks"), fc::plural(N->online, "client", "clients")}, [](float right, float cy) {
    const float w = segmentedW(tabs);
    if (const int hit = segmented(right - w, cy - 13, tabs, tab); hit >= 0) tab = hit, dirty(2);
    return right - w - 10;
  });
  if (tab == 1) return leasesView(a);
  if (tab == 2) return dnsView(a);
  if (tab == 3) return routesView(a);
  if (N->networks.empty()) {
    card(a, 12, col(pal::panel), col(pal::border));
    if (!untold(a, "networks", "networks")) empty(a, "No networks", "");
    return;
  }
  const net::Network* w = N->network(view().id);
  if (!w) w = &N->networks[0];
  static std::string was;
  if (was != w->id) was = w->id, g_mapScroll = {}, g_rightScroll = {};
  R left = a;
  if (a.w < 900) {
    const std::vector<std::string> parts = {"All Networks", w->name.size() > 18 ? "Details" : w->name};
    const float tw = segmentedW(parts);
    const int hit = segmented(a.r() - tw, a.y, parts, g_side);
    if (hit >= 0) g_side = hit != 0;
    left = {a.x, a.y + 34, a.w, a.h - 34};
    if (g_side) return side(left, *w);
  } else {
    const float sw = a.w > 1900 ? 420.f : 352.f;
    left.w = a.w - sw - kGap;
    side({a.r() - sw, a.y, sw, a.h}, *w);
  }
  const float h = std::min(listHigh(), left.h * 0.55f);
  list({left.x, left.y, left.w, h}, w);
  addresses({left.x, left.y + h + kGap, left.w, left.h - h - kGap}, *w);
}

}  // namespace app
