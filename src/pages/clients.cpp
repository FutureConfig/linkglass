// Everything that is on the network, or was in the last day, and one of them in full.
#include "../app.h"

namespace app {

namespace {
enum Col { Name, Place, Netw, Addr, Signal, Down, Up, Day, Stay, What };
const Column kCols[] = {{"Name", 25}, {"Connected To", 19}, {"Network", 14.5f}, {"IP Address", 17}, {"Link", 17, 0, true}, {"Down", 12, 2, true}, {"Up", 12, 2, true}, {"24 h Usage", 12, 2, true}, {"Uptime", 13.5f, 2, true}, {"Device Type", 25}};
int g_by = Down;      // the column it is sorted by
bool g_desc = true;
int g_which = 0;      // everything, by cable, by Wi-Fi, gone, blocked
int g_span = 0;       // of the graph
bool g_side = false;  // in a narrow window: one client instead of the list
TextField g_filter;
Table g_table;
Scroll g_sideScroll;
const std::vector<std::string> kSpans = {"5 min", "1 h", "24 h", "7 d", "30 d"};

bool matches(const net::Client& c, const std::vector<std::string>& words) {
  if (words.empty()) return true;
  const net::Network* w = N->network(c.networkId);
  const std::string all = fc::lower(nameOf(c) + " " + c.host + " " + c.ip + " " + c.mac + " " + c.maker + " " + c.model + " " + placeOf(*N, c) + " " + (w ? w->name : c.network) + " " + c.ssid + " " + (c.wired ? "wired cable" : "wi-fi wifi") + " " + c.dns);
  return std::all_of(words.begin(), words.end(), [&](const std::string& s) { return all.find(s) != std::string::npos; });
}
double stay(const net::Client& c) { return c.since > 0 ? fc::unixNow() - c.since : 0; }
double order(const net::Client& a, const net::Client& b, int by) {
  auto cmp = [](double x, double y) { return x < y ? -1.0 : x > y ? 1.0 : 0.0; };
  switch (by) {
    case Name: return compareText(nameOf(a), nameOf(b));
    case Place: return compareText(placeOf(*N, a), placeOf(*N, b));
    case Netw: {
      const net::Network *x = N->network(a.networkId), *y = N->network(b.networkId);
      return compareText(x ? x->name : a.network, y ? y->name : b.network);
    }
    case Addr: return compareText(a.ip, b.ip);
    case Signal: return a.wired != b.wired ? cmp(a.wired, b.wired) : a.wired ? cmp(a.linkMbps, b.linkMbps) : cmp(a.signal, b.signal);
    case Down: return cmp(a.down, b.down);
    case Up: return cmp(a.up, b.up);
    case Day: return cmp(a.dayBytes, b.dayBytes);
    case Stay: return cmp(a.online ? stay(a) : a.seen - 1e12, b.online ? stay(b) : b.seen - 1e12);
    default: return compareText(a.maker + a.model, b.maker + b.model);
  }
}
/** The model is the console's guess; without one there is still the maker, from the hardware address. */
std::string deviceType(const net::Client& c) { return !c.model.empty() ? c.model : c.maker.empty() ? "" : net::brandOf(c.maker); }
/** The hardware address belongs to whoever made the network adapter, which needn't be who made the device. */
bool adapterOnly(const net::Client& c) {
  if (c.model.empty() || c.model == c.maker) return false;
  const std::string brand = net::brandOf(c.maker), first = fc::lower(brand.substr(0, brand.find(' ')));
  return !first.empty() && fc::lower(c.model).find(first) == std::string::npos;
}
void clientIcon(const net::Client& c, float cx, float cy) {
  if (!c.online) return ring(cx, cy, 3.2f, col(pal::faint), 1.3f);
  if (c.wired) icon(I_CABLE, cx - 7, cy - 7, 14, col(pal::soft), 1.4f);
  else icon(I_WIFI, cx - 7, cy - 7, 14, acc(c.signal <= -80 ? pal::warn : bandColor(c.band)), 1.5f);
}

// ---- the list ---------------------------------------------------------------------------------------
}  // namespace
Rows clientRows(const std::vector<std::string>& macs) {
  Rows v = {{"Name", "Status", "Connected To", "Network", "Wi-Fi", "Band", "Signal (dBm)", "Link Speed (Mbps)", "IP Address", "MAC Address", "Download (Mbps)", "Upload (Mbps)", "24 h Usage (bytes)", "Connected Since", "Last Seen", "Vendor", "Device Type"}};
  for (const std::string& m : macs) {
    const net::Client* c = N->client(m);
    if (!c) continue;
    const net::Network* w = N->network(c->networkId);
    const bool air = c->online && !c->wired;
    v.push_back({nameOf(*c), c->blocked ? "Blocked" : c->online ? "Online" : "Offline", placeOf(*N, *c), w ? w->name : c->network, c->wired ? "" : c->ssid, air ? net::bandName(c->band) : "", air && c->signal ? std::to_string(c->signal) : "", c->online && c->linkMbps ? std::to_string(c->linkMbps) : "", c->ip, c->mac, c->online ? megabits(c->down) : "", c->online ? megabits(c->up) : "", plain(std::floor(c->dayBytes)), stamp(c->online ? c->since : 0), stamp(c->online ? 0 : c->seen), c->maker, deviceType(*c)});
  }
  return v;
}
namespace {
void list(const R& r) {
  std::vector<std::string> words;
  for (const std::string& s : fc::split(fc::lower(g_filter.value()), ' '))
    if (!s.empty()) words.push_back(s);

  // Who is shown, in an order that holds still: rates change every second, the rows only every few.
  static std::vector<std::string> rows;
  static double sorted = 0;
  static std::string was;
  const std::string now_ = std::to_string(g_by) + (g_desc ? "d" : "a") + std::to_string(g_which) + fc::join(words, " ") + "|" + std::to_string(N->clients.size()) + "," + std::to_string(N->online);
  if (now_ != was || now() - sorted > (g_by >= Signal && g_by <= Day ? 6 : 1.5)) {
    was = now_, sorted = now();
    std::vector<const net::Client*> v;
    for (const net::Client& c : N->clients)
      if ((g_which == 0 || (g_which == 1 && c.online && c.wired) || (g_which == 2 && c.online && !c.wired) || (g_which == 3 && !c.online && !c.blocked && !c.kept) || (g_which == 4 && c.blocked)) && matches(c, words)) v.push_back(&c);
    std::sort(v.begin(), v.end(), [](const net::Client* a, const net::Client* b) {
      if (a->online != b->online) return a->online;
      const double k = order(*a, *b, g_by);
      if (k != 0) return g_desc ? k > 0 : k < 0;
      return compareText(nameOf(*a), nameOf(*b)) < 0;
    });
    rows.clear();
    for (const net::Client* c : v) rows.push_back(c->mac);
    dirty();
  }

  card(r, 12, col(pal::panel), col(pal::border));
  const float field = std::min(280.f, r.w * 0.45f);
  if (textField(g_filter, {r.x + 10, r.y + 8, field, 28}, "Search by name, IP, MAC or vendor", true)) dirty(2);
  if (keyWith('F', true)) g_filter.focused = true, g_filter.anchor = 0, g_filter.caret = g_filter.w.size(), dirty(2);
  if (g_filter.focused && key(VK_ESCAPE)) {
    if (g_filter.w.empty()) g_filter.focused = false;
    g_filter.clear(), dirty(2);
  }
  double down = 0, up = 0;
  for (const std::string& m : rows)
    if (const net::Client* c = N->client(m)) down += c->down, up += c->up;
  const float used = 26 + field;
  if (r.w - used > 360) text(r.x + used, r.y + 14, F_SMALL, col(pal::dim), words.empty() ? std::to_string(rows.size()) + " clients" : fc::plural(static_cast<long long>(rows.size()), "match", "matches"));
  const float before = exportButton(r.r() - 10, r.y + 22, "clients", [&] { return clientRows(rows); });
  if (r.w - used > 260) downUp(before - 8, r.y + 12, down, up, F_BOLD);

  // The columns there is room for.
  std::vector<int> cols = {Name, Place, Signal, Down, Up};
  if (r.w > 640) cols.insert(cols.begin() + 2, Netw);
  if (r.w > 760) cols.insert(cols.begin() + 3, Addr);
  if (r.w > 860) cols.push_back(Day);
  if (r.w > 980) cols.push_back(Stay);
  if (r.w > 1240) cols.push_back(What);
  Table& t = g_table;
  t.cols.clear();
  t.sort = -1, t.desc = g_desc;
  for (size_t i = 0; i < cols.size(); i++) {
    t.cols.push_back(kCols[cols[i]]);
    if (cols[i] == g_by) t.sort = static_cast<int>(i);
  }
  if (t.head({r.x + 8, r.y + 42, r.w - 24, 24})) g_by = cols[t.sort], g_desc = t.desc, dirty(2);

  const R body{r.x + 8, r.y + 67, r.w - 12, r.h - 74};
  if (rows.empty()) return empty(body, words.empty() ? "No clients" : "No matches", words.empty() ? "" : "Search by part of a name, an IP address such as 192.168.1, a MAC address or a vendor.");
  int cur = -1;
  for (size_t i = 0; i < rows.size(); i++)
    if (rows[i] == view().id) cur = static_cast<int>(i);
  static std::string shown;
  if (cur >= 0 && shown != view().id) scrollTo(t.scroll, cur * 23.f, 27, body.h), shown = view().id;
  const int hit = t.rows(body, static_cast<int>(rows.size()), 23, cur, [&](int i, const R& row0, bool) {
    const net::Client* c = N->client(rows[i]);
    if (!c) return;
    const R w{row0.x, row0.y, row0.w - 12, row0.h};
    const Color dimmed = col(pal::dim);
    for (size_t k = 0; k < cols.size(); k++) {
      const int n = static_cast<int>(k);
      const R b = t.cell(w, n);
      switch (cols[k]) {
        case Name: {
          clientIcon(*c, b.x + 15, b.cy());
          const bool own = isThisPc(*c);
          const std::string s = fit(F_BODY, nameOf(*c), b.w - 34 - (own ? 48 : 0));
          const float tw = textC(b.x + 29, b.cy(), F_BODY, c->online ? i == cur ? acc(pal::cyan) : col(pal::text) : dimmed, s);
          if (own) textC(b.x + 36 + tw, b.cy(), F_NOTE, col(pal::soft), "This PC");
          break;
        }
        case Place: {
          const net::Device* d = N->device(c->at);
          if (d) t.put(w, n, fitBoth(F_BODY, d->name, c->wired && c->port ? " " + std::to_string(c->port) : "", b.w - 14), col(c->online ? pal::text3 : pal::dim));
          break;
        }
        case Netw:
          if (const net::Network* x = N->network(c->networkId)) networkTag(b.x + 8, b.cy(), x, b.w - 12);
          else t.put(w, n, c->network, dimmed);
          break;
        case Addr: t.put(w, n, c->ip, col(c->online ? pal::text3 : pal::dim)); break;
        case Signal:
          if (c->blocked) t.put(w, n, "Blocked", col(pal::warn));
          if (!c->online || c->blocked) break;
          if (c->wired) {
            t.put(w, n, c->linkMbps ? net::speedName(c->linkMbps) : "Wired", col(c->linkMbps && c->linkMbps < 1000 ? pal::warn : pal::text3));
          } else {
            bar({b.x + 8, b.cy() - 3, 34, 6}, signalPart(c->signal), acc(signalColor(c->signal)));
            textC(b.x + 50, b.cy(), F_BODY, col(c->signal <= -80 ? pal::warn : pal::text3), fit(F_BODY, dbm(c->signal), b.w - 54));
          }
          break;
        case Down: rateCell(b, c->online ? c->down : 0, pal::down); break;
        case Up:
          if (c->online) rateCell(b, c->up, pal::up);
          else if (c->seen > 0) t.put(w, n, fc::agoOf(c->seen), dimmed, F_SMALL);
          break;
        case Day:
          if (c->dayBytes >= 1e5) t.put(w, n, amount(c->dayBytes), col(pal::text3));
          break;
        case Stay:
          if (c->online && c->since > 0) t.put(w, n, fc::spanOf(stay(*c)), col(stay(*c) < 900 ? pal::text : pal::dim));
          break;
        case What: t.put(w, n, deviceType(*c), dimmed); break;
      }
    }
  });
  if (hit >= 0) shown = rows[hit], pick(rows[hit]), g_side = true;
  if (const int to = t.keys(body, static_cast<int>(rows.size()), 23, cur); to >= 0) shown = rows[to], pick(rows[to]);
}

// ---- one of them ---------------------------------------------------------------------------------------
float who(const R& at, const net::Client& c, bool draw) {
  const float h = 270;
  if (!draw) return at.y + h;
  const R r{at.x, at.y, at.w, h};
  card(r, 12, col(pal::panel), col(pal::border));
  const float bw = buttonW("Rename", B_TOOL) - 6;
  changeButton({r.r() - 12 - bw, r.y + 11, bw, 22}, {net::Change::Name, c.mac}, "Rename", B_TOOL);
  text(r.x + 16, r.y + 12, F_MED, col(c.online ? pal::text : pal::dim), fit(F_MED, nameOf(c), r.w - bw - 40));
  std::string about = c.blocked ? "Blocked" : "";
  auto add = [&](const std::string& s) { about += (about.empty() || s.empty() ? "" : ", ") + s; };
  if (!c.online && c.seen > 0) add((c.blocked ? "last seen " : "Last seen ") + fc::agoOf(c.seen));
  if (isThisPc(c)) add("This PC");
  add(deviceType(c));
  text(r.x + 16, r.y + 36, F_SMALL, col(pal::dim), fit(F_SMALL, about, r.w - 32));
  const int hit = segmented(r.x + 12, r.y + 58, kSpans, g_span);
  if (hit >= 0) g_span = hit, dirty(2);

  const R g{r.x + 12, r.y + 118, r.w - 24, r.b() - r.y - 130};
  if (g_span > 1) {  // what the console remembers
    static std::shared_ptr<const net::Usage> used;
    latest(used, live->past->usage(c.mac, static_cast<net::Range>(g_span - 2)));
    if (used->told) {
      const std::string up = "\xE2\x86\x91 " + amount(used->up);
      text(r.r() - 16, r.y + 92, F_MED, acc(pal::up), up, 2);
      text(r.r() - 32 - textW(F_MED, up), r.y + 92, F_MED, acc(pal::down), "\xE2\x86\x93 " + amount(used->down), 2);
    }
    usageBars({g.x, g.y, g.w, g.h + 6}, *used);
    return at.y + h;
  }
  if (c.online) downUp(r.r() - 16, r.y + 92, c.down, c.up);
  const double span = g_span ? 3600 : 300, t1 = fc::unixNow() - (g_span ? 0 : 2.5), t0 = t1 - span;
  static std::string of;
  static uint64_t version = 0;
  static double from = 0;
  static std::vector<net::Sample> s;
  if (of != c.mac || version != news || from > t0) of = c.mac, version = news, from = t0 - 60, s = live->client(c.mac, from);
  Dyn moves;
  if (c.online) moving();
  float peak = 0;
  for (const net::Sample& v : s)
    if (v.t >= t0) peak = std::max({peak, v.down, v.up});
  const float topAt = static_cast<float>(roundTop(peak * 1.04)), top = anim(hid("clienttop"), topAt, 7);
  gridLines(g, t0, t1);
  curve(g, t0, t1, top, s.size(), [&](size_t i) { return std::pair(s[i].t, s[i].down); }, {pal::down, 1.7f, 0.28f});
  curve(g, t0, t1, top, s.size(), [&](size_t i) { return std::pair(s[i].t, s[i].up); }, {pal::up, 1.5f, 0.16f});
  if (peak > 0) text(g.x + 4, g.y, F_NOTE, col(pal::dim), topName(topAt));
  if (s.size() < 2) textC(g.cx(), g.cy(), F_SMALL, col(pal::dim), c.online ? "No data yet" : "No data: offline while the app was open", 1);
  if (const int i = readAt(g, t0, t1, s.size(), [&](size_t k) { return s[k].t; }); i >= 0)
    tip({{whenText(s[i].t, span), col(pal::text2), F_SMALLB}, {"\xE2\x86\x93 " + rate0(s[i].down), acc(pal::down)}, {"\xE2\x86\x91 " + rate0(s[i].up), acc(pal::up)}});
  return at.y + h;
}
/** What it has used the most, over a day or as long as the graph above goes back. */
float apps(const R& at, const net::Client& c, bool draw) {
  constexpr float kRow = 24, kRows = 4;
  const float h = 34 + kRows * kRow + 36;
  if (!draw) return at.y + h;
  const R r{at.x, at.y, at.w, h};
  static std::shared_ptr<const net::Usage> used;
  live->past->wantNames();
  latest(used, live->past->usage(c.mac, static_cast<net::Range>(std::max(0, g_span - 2))));
  panel(r, "TOP APPS", pal::violet, "Last " + kSpans[std::max(2, g_span)]);
  const float mid = r.y + 34 + kRows * kRow / 2;
  if (!used->told) {
    Dyn turns;
    if (used->error.empty()) moving(), spinner(r.cx(), mid, 8, acc(pal::cyan));
    else textC(r.cx(), mid, F_BODY, col(pal::dim), fit(F_BODY, used->error, r.w - 32), 1);
  } else if (used->apps.empty()) {
    textC(r.cx(), mid, F_BODY, col(pal::dim), "No usage recorded", 1);
  }
  for (size_t i = 0; i < used->apps.size() && i < kRows; i++) appRow({r.x + 8, r.y + 34 + i * kRow, r.w - 16, kRow}, *used, used->apps[i], false);
  float w = 0;
  const float y = r.b() - 26;
  if (link(r.x + 16, y, F_SMALL, "Traffic History", acc(pal::cyan), &w)) go(Page::Traffic, c.mac);
  if (link(r.x + 16 + w + 18, y, F_SMALL, "Flows", acc(pal::cyan))) go(Page::Flows, c.mac);
  return at.y + h;
}

/** Its way to the internet, drawn from top to bottom. */
float path(const R& at, const net::Client& c, bool draw) {
  const Way w = trace(*N, c.mac);
  if (w.hops.empty()) return at.y - kGap;
  constexpr float kRow = 42;
  const float h = 38 + 30 + kRow * w.hops.size() + 6;
  if (!draw) return at.y + h;
  const R r{at.x, at.y, at.w, h};
  static std::shared_ptr<const net::PathTimes> times;
  latest(times, live->past->path(c.mac));
  const bool timed = std::any_of(times->hops.begin(), times->hops.end(), [](const net::PathTimes::Hop& p) { return p.gateway >= 0; });
  panel(r, "NETWORK PATH", pal::cyan, timed ? "Latency to the gateway" : "");
  const float x = r.x + 29;
  float y = r.y + 38 + 15;
  auto stop = [&](float cy, const char* ico, bool own) {
    circle(x, cy, 13, col(pal::sel));
    ring(x, cy, 13, own ? acc(pal::cyan, 1, 0.4f) : col(0x3A4560), own ? 1.8f : 1.2f);
    icon(ico, x - 7, cy - 7, 14, own ? acc(pal::cyan) : col(pal::text2), 1.4f);
  };
  // The links first, so that the stops cover their ends.
  float yy = y;
  for (const Way::Hop& p : w.hops) {
    const uint32_t color = p.air ? bandColor(p.air->band) : speedColor(p.mbps);
    line(x, yy + 13, x, yy + kRow - 13, acc(color, 0.55f), p.air ? 1.5f : 2.4f);
    yy += kRow;
  }
  if (!reducedMotion() && c.online && !silent()) {
    Dyn lights;
    moving();
    const float len = kRow * w.hops.size();
    auto run = [&](double load, uint32_t color, bool down) {
      const int n = load < 6000 ? 0 : 1 + static_cast<int>(std::lround(len / 40 * heat(load)));
      for (int i = 0; i < n; i++) {
        const float u = static_cast<float>(std::fmod(now() * 46 / len + static_cast<double>(i) / n + (down ? 0 : 0.31), 1.0));
        const float cy = y + (down ? 1 - u : u) * len;
        if (std::fabs(std::remainder(cy - y, kRow)) < 13) continue;  // behind a stop
        if (glow() > 0) circle(x, cy, 4.4f, acc(color, 0.2f * glow()));
        circle(x, cy, 1.9f, acc(color, 1, 0.6f));
      }
    };
    run(c.down, pal::down, true), run(c.up, pal::up, false);
  }
  stop(y, c.wired ? I_CABLE : I_WIFI, true);
  textC(x + 24, y, F_BOLD, col(pal::text), fit(F_BOLD, nameOf(c), r.w - 70));
  for (const Way::Hop& p : w.hops) {
    y += kRow;
    stop(y, p.ico, false);
    const bool net = p.ico == I_GLOBE;
    // The link is what leads here, so it is told beside the line, and what the device measures beside the device.
    const std::string how = p.air ? std::string(net::bandName(p.air->band)) + ", " + dbm(p.air->signal) : p.mbps ? net::speedName(p.mbps) : "";
    const bool narrow = !p.air && p.mbps && p.mbps == w.slowest && w.slowest < 1000;
    textC(x + 24, y - kRow / 2, F_NOTE, col(narrow || (p.air && p.air->signal <= -80) ? pal::warn : pal::soft), how);
    const net::PathTimes::Hop* took = net ? nullptr : times->hop(p.open.id);
    const double ms = net ? N->line1() ? N->line1()->latency : 0 : took ? took->gateway : -1;
    const float hw = ms > 0 ? textC(r.r() - 16, y, F_SMALL, col(pal::text3), fc::fmt(ms < 9.95 ? "%.1f ms" : "%.0f ms", ms), 2) : 0;
    if (ms > 0 && hover({r.r() - 22 - hw, y - 10, hw + 12, 20})) {
      std::vector<TipLine> l = {{net ? "Gateway to the internet" : p.name + " to the gateway", col(pal::text), F_SMALLB}, {fc::fmt("%.1f ms", ms) + (took && took->jitter >= 0 ? fc::fmt(", jitter %.1f ms", took->jitter) : ""), col(pal::text3)}};
      if (took && took->next >= 0 && took->next != took->gateway) l.push_back({fc::fmt("%.1f ms to the next device", took->next), col(pal::text3)});
      if (!net && ms >= 5) l.push_back({"Switches answer these tests with low priority. Traffic passes faster.", col(pal::dim)});
      tip(l);
    }
    const std::string name = net ? N->line1() && !N->line1()->isp.empty() ? N->line1()->isp : "Internet" : p.name + (p.port ? ", port " + std::to_string(p.port) : "");
    const std::string s = fit(F_BODY, name, r.w - 78 - hw);
    if (link(x + 24, y - lineH(F_BODY) / 2, F_BODY, s, col(pal::text2))) {
      if (p.port) selectPort(p.open.id, p.port);
      go(p.open.page, p.open.id);
    }
  }
  return at.y + h;
}

/** Whether the firewall lets it reach the internet, and a switch where Linkglass can change that. */
std::optional<Fact> internet(const net::Client& c) {
  static std::optional<Fact> f;
  static uint64_t of = 0;
  static std::string mac;
  if (of == news && mac == c.mac) return f;
  of = news, mac = c.mac, f.reset();
  if (!N->told("policies") || !N->told("zones") || !N->told("networks")) return f;
  const net::Network* w = N->network(c.networkId);
  if (w && !w->internet) return f = Fact{"Internet Access", "Blocked for network " + w->name, pal::warn};
  // What decides is the first policy that matches, which need not be the one Linkglass made.
  const net::Trial t = net::tryConnection(*N, {net::End::Client, c.mac}, {net::End::Internet}, "tcp", 443);
  const net::Policy *own = net::blockOf(*N, c.mac), *by = N->policy(t.decided);
  const auto change = [&](bool on) { f->change = net::Change{net::Change::Internet, c.mac, 0, on}; };
  if (own && own->on && (by == own || t.answer == net::Trial::Unknown)) {
    f = Fact{"Internet Access", "Blocked", pal::warn};
    change(true);
  } else if (t.answer == net::Trial::Blocked) {
    f = Fact{"Internet Access", by && !by->name.empty() ? "Blocked by " + by->name : "Blocked by the firewall", pal::warn};
  } else if (t.answer == net::Trial::Allowed) {
    const net::Policy* away = net::blockElsewhere(*N, c.mac);
    if (own && own->on) f = Fact{"Internet Access", by && !by->name.empty() ? "Allowed by " + by->name : "Allowed", pal::warn};
    else if (away && away->on) f = Fact{"Internet Access", "Allowed (blocked in " + net::zoneName(*N, away->from.zoneId) + ")"};
    else f = Fact{"Internet Access", "Allowed"};
    change(false);
  }
  // A policy with a schedule says something else at other times, and that may be now.
  const bool timed = std::any_of(t.steps.begin(), t.steps.end(), [&](const net::Trial::Step& s) {
    const net::Policy* p = s.mark == 3 ? N->policy(s.policy) : nullptr;
    return p && !p->schedule.empty() && (p->action == "ALLOW") != (t.answer == net::Trial::Allowed);
  });
  if (f && timed) f->value += " (schedule applies)";
  return f;
}
std::vector<Fact> about(const net::Client& c) {
  std::vector<Fact> f;
  if (!c.wired && c.online) {
    if (!c.ssid.empty()) f.push_back({"SSID", c.ssid});
    f.push_back({"Signal", dbm(c.signal) + (c.noise < 0 ? fc::fmt(" (SNR %d dB)", c.signal - c.noise) : ""), c.signal <= -80 ? pal::warn : pal::text});
    f.push_back({"Channel", std::to_string(c.channel) + (c.width ? " (" + std::to_string(c.width) + " MHz)" : "")});
    if (!c.standard.empty()) f.push_back({"Wi-Fi Standard", c.standard + (c.streams ? ", " + fc::plural(c.streams, "spatial stream", "spatial streams") : "")});
    if (c.toMbps > 0) f.push_back({"Link Rate", fc::fmt("\xE2\x86\x93 %.0f  \xE2\x86\x91 %.0f Mbps", c.toMbps, c.fromMbps)});
    f.push_back({"Retries", fc::fmt("%.0f%%", c.retries), c.retries >= 15 ? pal::warn : pal::text});
    if (c.roams > 0) f.push_back({"Roams", std::to_string(c.roams)});
  }
  if (c.wired && c.online && c.port)
    if (const net::Device* d = N->device(c.at))
      if (const net::Port* p = d->port(c.port); p && p->up && plugged(*d, c.port).client == c.mac)
        f.push_back({"Port Traffic", "\xE2\x86\x93 " + rate0(downOf(*p)) + "  \xE2\x86\x91 " + rate0(upOf(*p))});
  const net::Network* w = N->network(c.networkId);
  f.push_back({"Network", w ? w->name : c.network.empty() ? "Unknown" : c.network, pal::text, std::nullopt, false, -1, w});
  f.push_back({"Network Access", c.blocked ? "Blocked" : "Allowed", c.blocked ? pal::warn : pal::text});
  f.back().change = net::Change{net::Change::Access, c.mac, 0, c.blocked};
  if (!c.blocked && isThisPc(c)) f.back().no = "This PC can't be blocked from here: it would lose its connection to the console.";
  if (!c.blocked)
    if (const std::optional<Fact> way = internet(c)) f.push_back(*way);
  if (!c.ip.empty()) f.push_back({"IP Address", c.ip, pal::text, std::nullopt, true});
  f.push_back({"Fixed IP", c.fixedIp.empty() ? "None" : c.fixedIp, c.fixedIp.empty() ? pal::dim : pal::text, std::nullopt, !c.fixedIp.empty()});
  f.back().change = net::Change{net::Change::Address, c.mac}, f.back().act = c.fixedIp.empty() ? "Set" : "Edit";
  if (!c.dns.empty()) f.push_back({"Local DNS Name", c.dns, pal::text, std::nullopt, true});
  if (!c.host.empty() && c.host != nameOf(c)) f.push_back({"Hostname", c.host});
  f.push_back({"MAC Address", c.mac, pal::text, std::nullopt, true});
  if (!c.maker.empty()) f.push_back({adapterOnly(c) ? "Network Adapter" : "Manufacturer", net::brandOf(c.maker)});
  if (c.online && c.since > 0) f.push_back({"Uptime", fc::spanOf(stay(c))});
  if (c.online && c.since > 0 && !c.wired) f.back().change = net::Change{net::Change::Reconnect, c.mac}, f.back().act = "Reconnect";
  if (c.online && c.downBytes + c.upBytes > 1e5) {
    // The gateway counts what goes over a cable, and begins again when it restarts.
    const net::Device* gate = N->gateway();
    const bool again = c.wired && gate && gate->uptime > 0 && c.since > 0 && gate->uptime < stay(c) - 120;
    f.push_back({again ? "Traffic in " + fc::spanOf(gate->uptime) : "Session Traffic", "\xE2\x86\x93 " + amount(c.downBytes) + "  \xE2\x86\x91 " + amount(c.upBytes)});
  }
  if (c.dayBytes >= 1e5) f.push_back({"24 h Usage", amount(c.dayBytes)});
  if (c.first > 0) f.push_back({"First Seen", fc::dayOf(c.first)});
  return f;
}

void side(const R& r) {
  const net::Client* c = N->client(view().id);
  if (!c) {
    card(r, 12, col(pal::panel), col(pal::border));
    return empty(r, "Select a client", "Traffic, network path and details are shown here.");
  }
  static std::string of;
  if (of != c->mac) of = c->mac, g_sideScroll = {};
  auto parts = [&](float y, bool draw) {
    y = who({r.x, y, r.w, 0}, *c, draw) + kGap;
    y = apps({r.x, y, r.w, 0}, *c, draw) + kGap;
    y = placesPanel({r.x, y, r.w, 0}, c->mac, g_span == 3 ? 7 : g_span == 4 ? 30 : 1, true, draw) + kGap;
    if (c->online) y = path({r.x, y, r.w, 0}, *c, draw) + kGap;
    return factPanel({r.x, y, r.w, 0}, "DETAILS", pal::teal, "", about(*c), draw) + kGap;
  };
  const float need = parts(0, false), rest = std::max(150.f, r.h - need);
  const R room{r.x, r.y, r.w + 10, r.h};  // the bar stands in the margin
  pushClip(room);
  const float off = scroll(g_sideScroll, room, need + rest), y = parts(r.y - off, true);
  const R last{r.x, y, r.w, rest};
  panel(last, "RECENT EVENTS", pal::blue);
  happenings({last.x + 8, last.y + 32, last.w - 12, last.h - 38}, nullptr, "client " + c->mac, [&](const net::Happening& h) { return h.mac == c->mac; }, "No recent events", "Events are recorded while the app is open.");
  popClip();
}
}  // namespace

void findClients(const std::string& words) {
  g_filter.set(words);
  g_which = 0, g_side = false;
  go(Page::Clients);
}

void clientsPage(const R& page) {
  if (view().id.empty() || !N->client(view().id)) {  // start with something worth seeing: this PC, or whoever is busiest
    const net::Client* c = thisPc();
    if (!c)
      for (const net::Client& x : N->clients)
        if (x.online && (!c || x.down + x.up > c->down + c->up)) c = &x;
    if (c) pick(c->mac);
  }
  int gone = 0, blocked = 0;
  for (const net::Client& c : N->clients) gone += !c.online && !c.blocked && !c.kept, blocked += c.blocked;
  if (g_which == 4 && !blocked) g_which = 0;
  const R a = header(page, "Clients", {std::to_string(N->online) + " online", std::to_string(N->online - N->wireless) + " wired", std::to_string(N->wireless) + " wireless", gone ? std::to_string(gone) + " offline in the last 24 h" : "", blocked ? std::to_string(blocked) + " blocked" : ""}, [&](float right, float cy) {
    std::vector<std::string> names = {"All", "Wired", "Wireless", "Offline"};
    if (blocked) names.push_back("Blocked");
    const float w = segmentedW(names);
    const int hit = segmented(right - w, cy - 13, names, g_which);
    if (hit >= 0) g_which = hit, dirty(2);
    return right - w - 10;
  });
  if (a.w < 900) {
    const std::vector<std::string> names = {"List", "Details"};
    const float w = segmentedW(names);
    const int hit = segmented(a.r() - w, a.y, names, g_side);
    if (hit >= 0) g_side = hit != 0;
    const R rest{a.x, a.y + 34, a.w, a.h - 34};
    if (g_side) side(rest);
    else list(rest);
    return;
  }
  const float sw = a.w > 1900 ? 420.f : 352.f;
  list({a.x, a.y, a.w - sw - kGap, a.h});
  side({a.r() - sw, a.y, sw, a.h});
}

}  // namespace app
