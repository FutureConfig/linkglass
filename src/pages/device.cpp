// One device: what is plugged into it or who is on its radios, and what goes through.
#include "../app.h"

namespace app {

namespace {
std::string g_dev;       // the device the picks below belong to
std::set<int> g_picked;  // its picked ports
int g_show = 0;          // what the sockets say: speed, network, PoE, traffic
int g_span = 0;
bool g_all = false;      // list the ports with nothing in them as well
bool g_side = false;     // in a narrow window: the details instead of the ports
Scroll g_sideScroll;
Table g_ports{0, false, {}, {{"Port", 8.5f}, {"Plugged in", 24}, {"Network", 16}, {"Speed", 14}, {"PoE", 9, 2, true}, {"Down", 12, 2, true}, {"Up", 12, 2, true}, {"Errors", 9, 2, true}}, {}};
Table g_onAp{2, false, {}, {{"Name", 27}, {"Band", 12}, {"Signal", 17}, {"Radio speed", 17}, {"Sent twice", 11, 2, true}, {"Down", 12, 2, true}, {"Up", 12, 2, true}}, {}};
const double kSpans[] = {600, 3600, 6 * 3600};
const std::vector<std::string> kSpanNames = {"10 min", "1 h", "6 h"};

std::string portsName(const std::set<int>& s) {
  std::vector<std::string> runs;
  for (auto it = s.begin(); it != s.end();) {
    const int a = *it;
    int b = a;
    for (++it; it != s.end() && *it == b + 1; ++it) b++;
    runs.push_back(std::to_string(a) + (b > a + 1 ? " to " + std::to_string(b) : ""));
    if (b == a + 1) runs.push_back(std::to_string(b));
  }
  return (s.size() > 1 ? "PORTS " : "PORT ") + fc::upper(fc::listOf(runs));
}
void pickPort(int idx, bool more) {
  if (more) {
    if (!g_picked.erase(idx)) g_picked.insert(idx);
  } else if (g_picked.size() == 1 && g_picked.count(idx)) {
    g_picked.clear();
  } else {
    g_picked = {idx};
  }
  dirty(2);
}

// ---- the front --------------------------------------------------------------------------------------
/** The front panel as big as it fits: in one line, or in more when there are many sockets. */
Faceplate front(const net::Device& d, float room) {
  Faceplate f;
  for (float w = 92; w >= 40; w -= 2) {
    f = faceplate(d, w, w >= 46 ? std::max(w, 60.f) : 48, 50, w >= 46 ? 6.f : 4.f, 7, w >= 46 ? 18.f : 14.f);
    if (f.w <= room) return f;
  }
  constexpr float kLow = 38;
  f = faceplate(d, 46, 56, kLow, 6, 6, 18);
  float x0 = 0, y = 0;
  f.w = 0;
  for (Faceplate::Cell& c : f.cells) {
    if (c.r.r() - x0 > room) x0 = c.r.x, y += kLow * 2 + 6 + 12;
    c.r.x -= x0, c.r.y += y;
    f.w = std::max(f.w, c.r.r());
  }
  f.h += y;
  return f;
}

void socket(const net::Device& d, const net::Port& p, const R& r) {
  const bool fiber = p.media != net::Media::Copper, lit = p.up && d.online(), on = g_picked.count(p.idx) != 0, hov = hover(r);
  const double load = p.rx + p.tx;
  uint32_t c = 0;
  float a = 0.3f;
  std::string s;
  switch (g_show) {
    case 0:
      if (lit) c = speedColor(p.speed), a = 0.24f + 0.32f * heat(load), s = p.speed >= 1000 ? fc::fmt(p.speed % 1000 ? "%.1f G" : "%.0f G", p.speed / 1000.0) : std::to_string(p.speed) + " M";
      break;
    case 1:
      if (lit || !p.networkId.empty()) {
        const net::Network* w = N->network(p.networkId);
        if (w) c = hueOf(w), s = w->name, a = lit ? 0.34f : 0.10f;
      }
      break;
    case 2:
      if (p.feeding && lit) c = pal::up, s = fc::fmt("%.1f W", p.watts), a = 0.10f + static_cast<float>(std::min(p.watts, 30.0)) / 45;
      break;
    default:
      if (lit && load > 6000) c = pal::down, s = load >= 124875000 ? fc::fmt("%.1f G", load / 125e6) : fc::fmt(load >= 1243750 ? "%.0f M" : "%.1f M", load / 125000), a = 0.08f + 0.6f * heat(load);
  }
  if (!p.on) s = "off";
  const float rad = fiber ? 4.f : 7.f;
  if (on) halo(r, rad, 9, acc(pal::cyan, 0.35f + 0.2f * glow()));
  rfill(r, rad, col(pal::field));
  if (c) rfill(r, rad, acc(c, a));
  if (on) rstroke(r, rad, acc(pal::cyan, 1, 0.5f), 2);
  else rstroke(r, rad, hov ? col(0xFFFFFF, 0.6f) : c ? acc(c, lit ? 0.6f : 0.25f) : col(0x262D3D));
  const bool low = r.h < 45;
  text(r.x + (low ? 5 : 6), r.y + (low ? 1 : 3), F_KEY, col(lit ? pal::text2 : pal::dim), std::to_string(p.idx));
  const int font = textW(F_SMALLB, s) <= r.w - 6 ? F_SMALLB : F_NOTE;
  textC(r.cx(), r.y + (low ? 23 : 32), font, col(lit ? pal::text : pal::dim), fit(font, s, r.w - 4), 1);
  if (c && lit) rfill({r.x + 6, r.b() - (low ? 6 : 7), r.w - 12, 3}, 1.5f, acc(c, 1, 0.3f));
  if (lit && (p.risen > 20 || speedBefore(d, p.idx))) mark(r.r() - 10, r.y + 11, 1);
  if (hov) cursor(IDC_HAND), tip(portTip(d, p));
  Click k;
  if (clicked(r, &k)) pickPort(p.idx, k.more);
}

/** Draws the sockets in a panel; returns its lower edge. */
float frontPanel(const R& at, const net::Device& d) {
  const float room = at.w - 32 - 34 - 27;
  const Faceplate f = front(d, room);
  const float h = 34 + 6 + f.h + 28 + 14;
  const R in_ = panel({at.x, at.y, at.w, h}, "PORTS", pal::cyan, at.w > 700 ? "Click one, or hold Ctrl to pick several." : "");
  std::vector<std::string> names = {"Speed", "Network", "PoE", "Traffic"};
  const bool poe = d.poeBudget > 0 || std::any_of(d.ports.begin(), d.ports.end(), [](const net::Port& p) { return p.poe; });
  if (!poe) names.erase(names.begin() + 2);
  int cur = !poe && g_show == 3 ? 2 : g_show;
  const float sw = segmentedW(names);
  textC(at.r() - 12 - sw - 9, at.y + 18, F_SMALL, col(pal::dim), "Show", 2);
  const int hit = segmented(at.r() - 12 - sw, at.y + 5, names, cur);
  if (hit >= 0) g_show = !poe && hit == 2 ? 3 : hit, dirty(2);

  const R plate{at.x + std::round((at.w - (f.w + 61)) / 2), in_.y + 6, f.w + 61, f.h + 28};
  Click k;
  vgrad(plate.inset(1), col(0x151A25), col(0x10141D));
  rstroke(plate, 10, col(0x2A3246));
  if (d.online()) halo({plate.x + 16, plate.cy() - 4.5f, 9, 9}, 4.5f, 8, col(0x96BEFF, 0.5f));
  circle(plate.x + 20.5f, plate.cy(), 4.5f, d.online() ? acc(0xF4F7FF, 1, 0.5f) : col(pal::faint));
  for (const Faceplate::Cell& c : f.cells) socket(d, *d.port(c.idx), {plate.x + 44 + c.r.x, plate.y + 14 + c.r.y, c.r.w, c.r.h});
  if (!g_picked.empty() && clicked(plate, &k)) g_picked.clear(), dirty(2);
  return at.y + h;
}

// ---- traffic -------------------------------------------------------------------------------------------
/** What went over the picked ports, or over the device's own way out while none is. */
const std::vector<net::Sample>& flow(const net::Device& d, double t0) {
  static std::string of;
  static uint64_t version = 0;
  static double from = 0;
  static std::vector<net::Sample> v;
  std::string key = d.mac;
  for (int p : g_picked) key += "," + std::to_string(p);
  if (key == of && version == news && from <= t0) return v;
  of = key, version = news, from = t0 - 60;
  if (g_picked.empty()) return v = live->device(d.mac, from);
  std::map<double, std::pair<float, float>> sum;
  for (int p : g_picked)
    for (const net::Sample& s : live->port(d.mac, p, from)) sum[s.t].first += s.down, sum[s.t].second += s.up;
  v.clear();
  for (auto& [t, s] : sum) v.push_back({t, s.first, s.second});
  return v;
}

void traffic(const R& r, const net::Device& d) {
  double down = 0, up = 0;
  for (int i : g_picked)
    if (const net::Port* p = d.port(i); p && p->up) down += downOf(*p), up += upOf(*p);
  std::string sub = d.kind == net::Kind::Gateway ? "to and from the internet" : "to and from the rest of the network";
  if (g_picked.empty()) down = d.rx, up = d.tx;
  else if (g_picked.size() == 1) sub = plugged(d, *g_picked.begin()).name;
  else sub = std::to_string(g_picked.size()) + " ports together";
  const bool steps = g_picked.empty() ? !d.quick : d.kind != net::Kind::Gateway;
  if (const double at = g_picked.empty() ? d.rated : d.seen; steps && at > 0 && d.online()) sub += (sub.empty() ? "as of " : ", as of ") + fc::agoOf(at);
  const R in_ = panel(r, "TRAFFIC", pal::down, "");
  const float tw = textW(F_CAPS, "TRAFFIC");
  text(r.x + 25 + tw, r.y + 10, F_SMALL, col(pal::dim), fit(F_SMALL, sub, r.w - tw - 270));
  downUp(r.r() - 16, r.y + 8, down, up);
  const R g{r.x + 12, r.y + 38, r.w - 24, r.b() - r.y - 50};
  if (g.h < 20) return;
  const double span = kSpans[g_span], t1 = fc::unixNow(), t0 = t1 - span;
  Dyn moves;
  moving();
  const auto& s = flow(d, t0);
  float peak = 0;
  for (const net::Sample& v : s)
    if (v.t >= t0) peak = std::max({peak, v.down, v.up});
  const float topAt = static_cast<float>(roundTop(peak * 1.04)), top = anim(hid("flowtop"), topAt, 7);
  gridLines(g, t0, t1);
  curve(g, t0, t1, top, s.size(), [&](size_t i) { return std::pair(s[i].t, s[i].down); }, {pal::down, 1.7f, 0.28f, 1, steps});
  curve(g, t0, t1, top, s.size(), [&](size_t i) { return std::pair(s[i].t, s[i].up); }, {pal::up, 1.5f, 0.16f, 1, steps});
  if (peak > 0) text(g.x + 4, g.y, F_NOTE, col(pal::dim), topName(topAt));
  if (s.size() < 2) {
    const bool idle = !g_picked.empty() && std::none_of(g_picked.begin(), g_picked.end(), [&](int i) { return d.port(i)->up; });
    textC(g.cx(), g.cy(), F_SMALL, col(pal::dim), idle ? "Nothing is plugged in." : steps ? "Nothing to draw yet. The device reports about every half minute." : "Nothing to draw yet.", 1);
  } else if (s.front().t > t0 + span * 0.3) {
    const float x = static_cast<float>(g.x + (s.front().t - t0) / span * g.w);
    textC(x - 12, g.cy(), F_SMALL, col(pal::dim), "the app was opened here  \xE2\x86\x92", 2);
  }
  if (const int i = readAt(g, t0, t1, s.size(), [&](size_t k) { return s[k].t; }); i >= 0)
    tip({{whenText(s[i].t, span), col(pal::text2), F_SMALLB}, {"\xE2\x86\x93 " + rate0(s[i].down), acc(pal::down)}, {"\xE2\x86\x91 " + rate0(s[i].up), acc(pal::up)}});
}

// ---- the list of ports ------------------------------------------------------------------------------------
void portList(const R& r, const net::Device& d) {
  size_t used = 0;
  for (const net::Port& p : d.ports) used += p.up;
  card(r, 12, col(pal::panel), col(pal::border));
  const float w0 = text(r.x + 16, r.y + 10, F_CAPS, acc(pal::teal), g_all ? "ALL PORTS" : "IN USE");
  text(r.x + 25 + w0, r.y + 10, F_SMALL, col(pal::dim), fit(F_SMALL, "Live speeds, and errors in the last hour.", r.w - w0 - 180));
  const std::vector<std::string> names = {"In use", "All"};
  const float sw = segmentedW(names);
  const int hit = segmented(r.r() - 12 - sw, r.y + 5, names, g_all);
  if (hit >= 0) g_all = hit != 0, dirty(2);

  std::vector<const net::Port*> v;
  for (const net::Port& p : d.ports)
    if (g_all || p.up) v.push_back(&p);
  Table& t = g_ports;
  const bool poe = std::any_of(d.ports.begin(), d.ports.end(), [](const net::Port& p) { return p.poe; });
  t.cols[4] = poe ? Column{"PoE", 9, 2, true} : Column{"", 0};
  if (!poe && t.sort == 4) t.sort = 0, t.desc = false;
  t.head({r.x + 8, r.y + 34, r.w - 24, 24});
  std::stable_sort(v.begin(), v.end(), [&](const net::Port* a, const net::Port* b) {
    double k = 0;
    switch (t.sort) {
      case 0: k = a->idx - b->idx; break;
      case 1: k = compareText(plugged(d, a->idx).name, plugged(d, b->idx).name); break;
      case 2: {
        const net::Network *x = N->network(a->networkId), *y = N->network(b->networkId);
        k = compareText(x ? x->name : "", y ? y->name : "");
        break;
      }
      case 3: k = (a->up ? a->speed : 0) - (b->up ? b->speed : 0); break;
      case 4: k = a->watts - b->watts; break;
      case 5: k = downOf(*a) - downOf(*b); break;
      case 6: k = upOf(*a) - upOf(*b); break;
      case 7: k = static_cast<double>(a->risen - b->risen); break;
    }
    return t.desc ? k > 0 : k < 0;
  });
  const R list{r.x + 8, r.y + 59, r.w - 12, r.h - 66};
  if (v.empty()) return empty(list, "Nothing is plugged in", "");
  bool more = false;
  for (const Click& c : in.clicks) more |= c.more;
  const int row = t.rows(list, static_cast<int>(v.size()), 23, -1, [&](int i, const R& row0, bool hov) {
    const net::Port& p = *v[i];
    const R w{row0.x, row0.y, row0.w - 12, row0.h};
    const bool on = g_picked.count(p.idx) != 0, lit = p.up && d.online();
    if (on) rfill(row0, 5, acc(pal::cyan, 0.09f));
    const Plugged what = plugged(d, p.idx);
    const Color ink = on ? acc(pal::cyan) : col(lit ? pal::text : pal::dim);
    t.put(w, 0, std::to_string(p.idx), ink);
    t.put(w, 1, !p.on ? "turned off" : lit ? what.name : p.name, what.quiet && !on ? col(pal::dim) : ink);
    const net::Network* net = N->network(p.networkId);
    const R nc = t.cell(w, 2);
    if (what.gear && p.tagged != net::Port::NoneOf) textC(nc.x + 8, nc.cy(), F_BODY, col(pal::text3), "All networks");
    else if (net) networkTag(nc.x + 8, nc.cy(), net, nc.w - 12);
    if (lit) {
      const int was = speedBefore(d, p.idx);
      const R sc = t.cell(w, 3);
      std::string s = net::speedName(p.speed);
      if (was && textW(F_BODY, s + ", was " + net::speedName(was)) < sc.w - 14) s += ", was " + net::speedName(was);
      else if (was) mark(sc.x + 20 + textW(F_BODY, s), sc.cy(), 1);
      t.put(w, 3, s, col(was ? pal::warn : pal::text3));
      if (p.feeding) t.put(w, 4, fc::fmt("%.1f W", p.watts), col(pal::text3));
      rateCell(t.cell(w, 5), downOf(p), pal::down);
      rateCell(t.cell(w, 6), upOf(p), pal::up);
      t.put(w, 7, std::to_string(p.risen), col(p.risen > 20 ? pal::warn : p.risen ? pal::text3 : pal::soft));
    }
    if (hov) tip(portTip(d, p));
  });
  if (row >= 0) pickPort(v[row]->idx, more);
}

// ---- one port, in full --------------------------------------------------------------------------------------
std::vector<Fact> portFacts(const net::Device& d) {
  std::vector<Fact> f;
  if (g_picked.size() > 1) {
    double watts = 0, bytes = 0;
    std::vector<std::string> names;
    int errors = 0, up = 0;
    for (int i : g_picked) {
      const net::Port* p = d.port(i);
      if (!p) continue;
      up += p->up, watts += p->feeding ? p->watts : 0, errors += static_cast<int>(p->risen), bytes += p->rxBytes + p->txBytes;
    }
    f.push_back({"In use", std::to_string(up) + " of " + std::to_string(g_picked.size())});
    if (watts > 0) f.push_back({"PoE", fc::fmt("%.1f W", watts)});
    f.push_back({"Moved since it started", amount(bytes)});
    f.push_back({"Errors in the last hour", std::to_string(errors), errors > 20 ? pal::warn : pal::text});
    for (int i : g_picked)
      if (const Plugged w = plugged(d, i); !w.name.empty() && f.size() < 14) f.push_back({"Port " + std::to_string(i), w.name, pal::text, w.open});
    return f;
  }
  const net::Port* p = d.port(*g_picked.begin());
  if (!p) return f;
  const bool lit = p->up && d.online();
  const Plugged w = plugged(d, p->idx);
  if (!p->name.empty()) f.push_back({"Called", p->name});
  if (lit) {
    f.push_back({"Plugged in", w.name, w.quiet ? pal::dim : pal::text, w.open.id.empty() ? std::nullopt : std::optional(w.open)});
    const int was = speedBefore(d, p->idx);
    if (p->speed > 0) f.push_back({"Speed", net::speedName(p->speed) + (p->full ? "" : ", one way at a time") + (was ? ", was " + net::speedName(was) : ""), was || !p->full ? pal::warn : pal::text});
  } else {
    f.push_back({"Plugged in", p->on ? "nothing" : "turned off", pal::dim});
    if (p->seenAt > 0 && !p->seenMac.empty()) {
      const net::Client* c = N->client(p->seenMac);
      const auto known = N->facts.find(p->seenMac);
      std::string who = c ? nameOf(*c) : known != N->facts.end() && !known->second.name.empty() ? known->second.name : net::nameless("", p->seenMac);
      f.push_back({"Last here", who + ", " + fc::agoOf(p->seenAt), pal::text, c ? std::optional(View{Page::Clients, c->mac}) : std::nullopt});
    }
  }
  if (p->top > 0 && (!lit || p->top != p->speed)) f.push_back({"Can do", net::speedName(p->top)});
  const net::Network* net = N->network(p->networkId);
  f.push_back({"Network", net ? net->name : "none", net ? pal::text : pal::dim, std::nullopt, false, -1, net});
  if (p->tagged == net::Port::All) f.push_back({"Carries as well", "all other networks"});
  else if (p->tagged == net::Port::Some) f.push_back({"Carries as well", fc::plural(static_cast<long long>(N->networks.size()) - 1 - static_cast<long long>(p->excluded.size()), "other network", "other networks")});
  else f.push_back({"Carries as well", "nothing else"});
  if (p->isolated) f.push_back({"Kept apart", "from other such ports"});
  if (p->poe) f.push_back({"PoE", p->feeding ? fc::fmt("%.1f W", p->watts) + (p->poeClass.empty() ? "" : ", " + fc::lower(p->poeClass)) : "nothing drawn", p->feeding ? pal::text : pal::dim});
  if (p->bundle) f.push_back({"Bundle", p->bundle == p->idx ? "leads one" : "with port " + std::to_string(p->bundle)});
  if (lit && (p->stp == "blocking" || p->stp == "discarding")) f.push_back({"Held back", "to keep a loop from forming", pal::warn});
  if (p->rxBytes + p->txBytes > 0) f.push_back({"Moved since it started", "\xE2\x86\x93 " + amount(p->uplink ? p->rxBytes : p->txBytes) + "  \xE2\x86\x91 " + amount(p->uplink ? p->txBytes : p->rxBytes)});
  if (lit) f.push_back({"Errors in the last hour", std::to_string(p->risen), p->risen > 20 ? pal::warn : pal::text});
  if (p->errors) f.push_back({"Errors since it started", std::to_string(p->errors)});
  if (p->drops) f.push_back({"Dropped packets", std::to_string(p->drops)});
  if (p->linkDowns) f.push_back({"Link lost", fc::plural(p->linkDowns, "time", "times")});
  if (p->module) {
    f.push_back({"Module", p->moduleName.empty() ? "yes" : p->moduleName});
    if (p->moduleTemp > 0) f.push_back({"Module temperature", fc::fmt("%.0f \xC2\xB0""C", p->moduleTemp), p->moduleTemp > 75 ? pal::warn : pal::text});
    if (p->moduleRx < 0 && p->moduleRx > -60) f.push_back({"Light received", fc::fmt("\xE2\x88\x92%.1f dBm", -p->moduleRx), p->moduleRx < -16 ? pal::warn : pal::text});
  }
  return f;
}

// ---- the device itself ---------------------------------------------------------------------------------------
std::vector<Fact> deviceFacts(const net::Device& d) {
  std::vector<Fact> f;
  f.push_back({"Model", d.model.empty() ? d.code : d.model});
  if (!d.online()) f.push_back({"State", net::stateName(d) + (d.seen > 0 ? ", last seen " + fc::agoOf(d.seen) : ""), pal::badText});
  if (const net::Device* up = N->device(d.upMac)) f.push_back({"Connected to", up->name + (d.upWired ? d.upPort ? ", port " + std::to_string(d.upPort) : "" : ", over the air"), pal::text, View{Page::Device, up->mac}});
  if (d.upSpeed && d.kind != net::Kind::Gateway && d.upWired) f.push_back({"At", net::speedName(d.upSpeed), d.upSpeed < 1000 ? pal::warn : pal::text});
  if (d.cpu >= 0) f.push_back({"Processor", fc::fmt("%.0f%%", d.cpu), pal::text, std::nullopt, false, static_cast<float>(d.cpu / 100)});
  if (d.mem >= 0) f.push_back({"Memory", fc::fmt("%.0f%%", d.mem), pal::text, std::nullopt, false, static_cast<float>(d.mem / 100)});
  if (d.poeBudget > 0) f.push_back({"PoE", fc::fmt("%.0f of %.0f W", d.poeUsed, d.poeBudget), pal::text, std::nullopt, false, static_cast<float>(d.poeUsed / d.poeBudget)});
  if (d.temps.size() > 1)
    for (auto& [name, t] : d.temps) f.push_back({name + " temperature", fc::fmt("%.0f \xC2\xB0""C", t), d.hot ? pal::badText : pal::text});
  else if (d.temp > -200) f.push_back({"Temperature", fc::fmt("%.0f \xC2\xB0""C", d.temp), d.hot ? pal::badText : pal::text});
  for (const net::Device::Disk& k : d.disks)
    if (k.size > 0) f.push_back({k.name, amount(k.used) + " of " + amount(k.size), pal::text, std::nullopt, false, static_cast<float>(k.used / k.size)});
  if (!d.version.empty()) f.push_back({"Firmware", d.version + (d.upgradable ? d.nextVersion.empty() ? ", update ready" : ", " + d.nextVersion + " is ready" : "")});
  if (d.kind != net::Kind::Gateway && !d.ip.empty()) f.push_back({"Address", d.ip, pal::text, std::nullopt, true});
  f.push_back({"MAC", d.mac, pal::text, std::nullopt, true});
  if (d.uptime > 0 && d.online()) f.push_back({"Running for", fc::spanOf(d.uptime)});
  return f;
}
std::vector<Fact> lineFacts() {
  std::vector<Fact> f;
  for (const net::Wan& w : N->wans) {
    if (w.ifname.empty() && !w.up) continue;
    if (N->wans.size() > 1) f.push_back({w.name, !w.up ? "down" : w.active ? "in use" : "ready to take over", !w.up ? pal::badText : pal::text, std::nullopt, false, -1, nullptr, true});
    if (!w.isp.empty()) f.push_back({"Provider", w.isp});
    if (!w.ip.empty()) f.push_back({"Public address", w.ip, pal::text, std::nullopt, true});
    if (w.capDown > 0) f.push_back({"Plan", "\xE2\x86\x93 " + net::speedName(static_cast<int>(w.capDown)) + "  \xE2\x86\x91 " + net::speedName(static_cast<int>(w.capUp))});
    if (w.uptime >= 0) f.push_back({"Up", fc::fmt(w.uptime >= 99.95 ? "%.0f%% of the time" : "%.2f%% of the time", w.uptime), w.uptime < 99 ? pal::warn : pal::text});
    int tests = 0;
    for (const net::Wan::Monitor& m : w.monitors)
      if (++tests <= 4) f.push_back({m.target + (m.type == "dns" ? " (DNS)" : ""), m.latency > 0 ? fc::fmt("%.0f ms", m.latency) : "no answer", m.latency > 0 ? pal::text : pal::warn});
  }
  return f;
}

// ---- a gateway's line ------------------------------------------------------------------------------------------
void answers(const R& r) {
  const auto& s = N->line;
  const double t1 = fc::unixNow(), t0 = t1 - 86400;
  double sum = 0;
  int n = 0;
  float peak = 0;
  for (const net::LinePoint& p : s)
    if (p.latency > 0) sum += p.latency, n++, peak = std::max(peak, static_cast<float>(std::max(p.latency, p.latencyMax)));
  panel(r, "ANSWERS IN", pal::cyan, "the last day, average and slowest");
  if (n) text(r.r() - 16, r.y + 8, F_MED, col(pal::text), fc::fmt("%.0f ms", sum / n), 2);
  const R g{r.x + 12, r.y + 38, r.w - 24, r.h - 50};
  if (!n) return empty(g, "", "The console has nothing recorded.");
  static const float tops[] = {10, 20, 30, 50, 100, 200, 300, 500, 1000, 2000, 5000};
  float top = 5000;
  for (float v : tops)
    if (peak <= v) {
      top = v;
      break;
    }
  gridLines(g, t0, t1);
  outages(g, t0, t1);
  curve(g, t0, t1, top, s.size(), [&](size_t i) { return std::pair(s[i].t, static_cast<float>(s[i].latencyMax)); }, {pal::violet, 1.2f, 0.10f, 0.6f});
  curve(g, t0, t1, top, s.size(), [&](size_t i) { return std::pair(s[i].t, static_cast<float>(s[i].latency)); }, {pal::cyan, 1.7f, 0.2f});
  text(g.x + 4, g.y, F_NOTE, col(pal::dim), fc::fmt("%.0f ms", top));
  Dyn d;
  if (const int i = readAt(g, t0, t1, s.size(), [&](size_t k) { return s[k].t; }); i >= 0) {
    std::vector<TipLine> t = {{fc::dayOf(s[i].t) + ", " + fc::clockOf(s[i].t), col(pal::text2), F_SMALLB}};
    if (s[i].out) t.push_back({"no connection", col(pal::badText)});
    if (s[i].latency > 0) t.push_back({fc::fmt("%.0f ms", s[i].latency), acc(pal::cyan)}), t.push_back({fc::fmt("%.0f ms at the slowest", s[i].latencyMax), acc(pal::violet)});
    tip(t);
  }
}
void speedTests(const R& r) {
  static std::string key;  // the connection it shows
  std::vector<std::string> keys, names;
  for (const net::Wan& w : N->wans)
    if (std::any_of(N->speeds.begin(), N->speeds.end(), [&](const net::SpeedTest& v) { return v.wan == w.key; })) keys.push_back(w.key), names.push_back(fit(F_BODY, w.name, 110));
  if (std::find(keys.begin(), keys.end(), key) == keys.end()) {
    const net::Wan* w = N->line1();
    key = w && std::find(keys.begin(), keys.end(), w->key) != keys.end() ? w->key : keys.empty() ? "" : keys[0];
  }
  std::vector<net::SpeedTest> s;
  for (const net::SpeedTest& v : N->speeds)
    if (key.empty() || v.wan == key) s.push_back(v);
  panel(r, "SPEED TESTS", pal::down, s.empty() ? "" : "the last " + std::to_string(std::min<size_t>(s.size(), 60)));
  float down = 0;
  if (keys.size() > 1) {
    const int cur = static_cast<int>(std::find(keys.begin(), keys.end(), key) - keys.begin()), hit = segmented(r.r() - 12 - segmentedW(names), r.y + 36, names, cur);
    if (hit >= 0) key = keys[hit], dirty(2);
    down = 12;
  }
  const R g{r.x + 12, r.y + 38 + down, r.w - 24, r.h - 50 - down};
  if (s.empty()) return empty(g, "", "The console hasn't run any.");
  downUp(r.r() - 16, r.y + 8, s.back().down * 125000, s.back().up * 125000);
  const size_t first = s.size() > 60 ? s.size() - 60 : 0, n = s.size() - first;
  float peak = 1;
  for (size_t i = first; i < s.size(); i++) peak = std::max({peak, static_cast<float>(s[i].down), static_cast<float>(s[i].up)});
  const float top = static_cast<float>(roundTop(peak * 125000, true)) / 125000;
  const float high = g.h - 20;  // room above the top line for its label
  for (int i = 0; i < 4; i++) fill({g.x, std::round(g.b() - 1 - high * (4 - i) / 4), g.w, 1}, col(0xFFFFFF, 0.05f));
  fill({g.x, g.b() - 1, g.w, 1}, col(0xFFFFFF, 0.11f));
  const float step = n > 1 ? (g.w - 12) / (n - 1) : 0;
  auto at = [&](size_t i, double v) { return Pt{g.x + 6 + i * step, g.b() - 1 - static_cast<float>(v) / top * high}; };
  std::vector<Pt> d, u;
  for (size_t i = 0; i < n; i++) d.push_back(at(i, s[first + i].down)), u.push_back(at(i, s[first + i].up));
  if (n > 1) poly(u, acc(pal::up, 0.45f), 1.2f), poly(d, acc(pal::down, 0.45f), 1.2f);
  for (const Pt& p : u) circle(p.x, p.y, 2.2f, acc(pal::up, 1, 0.3f));
  for (const Pt& p : d) circle(p.x, p.y, 2.2f, acc(pal::down, 1, 0.3f));
  text(g.x + 4, g.y, F_NOTE, col(pal::dim), topName(top * 125000));
  if (hover(g) && n) {
    Dyn m;
    const size_t i = static_cast<size_t>(std::clamp(std::round(step > 0 ? (in.mx - g.x - 6) / step : 0.f), 0.f, static_cast<float>(n - 1)));
    const net::SpeedTest& v = s[first + i];
    fill({d[i].x - 0.5f, g.y, 1, g.h}, col(0xFFFFFF, 0.25f));
    tip({{fc::dayOf(v.t) + ", " + fc::clockOf(v.t), col(pal::text2), F_SMALLB}, {"\xE2\x86\x93 " + rate0(v.down * 125000), acc(pal::down)}, {"\xE2\x86\x91 " + rate0(v.up * 125000), acc(pal::up)}, {fc::fmt("answers in %.0f ms", v.latency), col(pal::dim)}});
  }
}

// ---- an access point's radios -------------------------------------------------------------------------------------
/** Every port in use on a small graph of its own. */
void eachPort(const R& r, const net::Device& d) {
  std::vector<const net::Port*> v;
  for (const net::Port& p : d.ports)
    if (p.up) v.push_back(&p);
  const R in_ = panel(r, "PORT BY PORT", pal::down, "the same time, each on its own scale");
  if (v.empty()) return empty(in_, "Nothing is plugged in", "");
  static Scroll s;
  constexpr float kHigh = 62;
  const R room{r.x + 14, r.y + 36, r.w - 22, r.h - 44};
  const int n = std::max(1, static_cast<int>((room.w - 6 + 8) / 208));
  const float w = (room.w - 6 - (n - 1) * 8) / n;
  const int rows = (static_cast<int>(v.size()) + n - 1) / n;
  static std::string of;
  static uint64_t version = 0;
  static int spanWas = -1;
  static std::map<int, std::vector<net::Sample>> data;
  const double span = kSpans[g_span], t1 = fc::unixNow(), t0 = t1 - span;
  if (of != d.mac || version != news || spanWas != g_span) {
    of = d.mac, version = news, spanWas = g_span, data.clear();
    for (const net::Port* p : v) data[p->idx] = live->port(d.mac, p->idx, t0 - 60);
  }
  pushClip(room);
  const float off = scroll(s, room, rows * (kHigh + 8) - 8);
  for (size_t i = 0; i < v.size(); i++) {
    const net::Port& p = *v[i];
    const R c{room.x + (i % n) * (w + 8), room.y + (i / n) * (kHigh + 8) - off, w, kHigh};
    if (c.b() < room.y || c.y > room.b()) continue;
    const bool on = g_picked.count(p.idx) != 0, hov = hover(c);
    card(c, 7, col(0x0A0D13), on ? acc(pal::cyan) : col(hov ? pal::borderHover : pal::border));
    const std::vector<net::Sample>& q = data[p.idx];
    float peak = 12500;  // a tenth of a megabit: less is a flat line
    for (const net::Sample& x : q)
      if (x.t >= t0) peak = std::max({peak, x.down, x.up});
    const R g{c.x + 1, c.y + 22, c.w - 2, c.h - 24};
    if (peak > 12500) {
      curve(g, t0, t1, peak * 1.1f, q.size(), [&](size_t k) { return std::pair(q[k].t, q[k].down); }, {pal::down, 1.4f, 0.22f, 0.95f, true});
      curve(g, t0, t1, peak * 1.1f, q.size(), [&](size_t k) { return std::pair(q[k].t, q[k].up); }, {pal::up, 1.2f, 0.12f, 0.95f, true});
    } else {
      fill({g.x + 7, g.b() - 8, g.w - 14, 1}, col(0xFFFFFF, 0.09f));
    }
    const bool up = upOf(p) > downOf(p);
    const std::string load = rate(std::max(upOf(p), downOf(p)));
    const float lw = load.empty() ? 0 : text(c.r() - 8, c.y + 5, F_SMALLB, acc(up ? pal::up : pal::down), (up ? "\xE2\x86\x91 " : "\xE2\x86\x93 ") + load, 2);
    const float iw = text(c.x + 8, c.y + 5, F_SMALLB, col(on ? pal::cyan : pal::dim), std::to_string(p.idx));
    text(c.x + 14 + iw, c.y + 5, F_SMALL, col(pal::text2), fit(F_SMALL, plugged(d, p.idx).name, c.w - iw - lw - 30));
    if (hov) cursor(IDC_HAND), tip(portTip(d, p));
    Click k;
    if (clicked(c, &k)) pickPort(p.idx, k.more);
  }
  popClip();
}
}  // namespace

void radioCard(const R& r, const net::Device& d, const net::Radio& a, double span, bool named) {
  card(r, 9, col(0x0A0D13), col(pal::border));
  const std::string resent = fc::fmt("%.0f%% sent twice", a.retries);
  const Color busy = col(a.busy > 70 ? pal::warn : pal::text), twice = col(a.retries >= 15 ? pal::warn : pal::dim);
  text(r.r() - 12, r.y + 5, F_MED, busy, std::to_string(a.busy) + "%", 2);
  if (named) {
    const float bw = textW(F_BOLD, net::bandName(a.band)), w = text(r.x + 12, r.y + 8, F_BOLD, col(pal::text), fit(F_BOLD, d.name, r.w - bw - 80));
    text(r.x + 19 + w, r.y + 8, F_BOLD, acc(bandColor(a.band)), net::bandName(a.band));
    const float rw = text(r.r() - 12, r.y + 27, F_SMALL, twice, resent, 2);
    text(r.x + 12, r.y + 27, F_SMALL, col(pal::dim), fit(F_SMALL, "channel " + std::to_string(a.channel) + ", " + fc::plural(a.clients, "client", "clients"), r.w - rw - 32));
  } else {
    const float w = text(r.x + 12, r.y + 8, F_BOLD, acc(bandColor(a.band)), net::bandName(a.band));
    text(r.x + 20 + w, r.y + 8, F_BODY, col(pal::text), fit(F_BODY, fc::fmt("channel %d", a.channel), r.w - w - 90));
    std::vector<std::string> about;
    if (a.width) about.push_back(std::to_string(a.width) + " MHz wide");
    if (a.power > 0) about.push_back(fc::fmt("%.0f dBm", a.power));
    if (!a.standard.empty()) about.push_back(a.standard);
    text(r.x + 12, r.y + 27, F_SMALL, col(pal::dim), fit(F_SMALL, fc::join(about, ", "), r.w - 24));
    text(r.x + 12, r.b() - 25, F_SMALL, col(pal::text3), fc::plural(a.clients, "client", "clients"));
    text(r.r() - 12, r.b() - 25, F_SMALL, twice, resent, 2);
  }

  const R g{r.x + 12, r.y + 50, r.w - 24, r.h - 50 - (named ? 12 : 34)};
  const double t1 = fc::unixNow(), t0 = t1 - span;
  Dyn moves;
  const std::vector<net::AirSample> s = live->air(d.mac, a.band, t0 - 60);
  const float yLimit = std::round(g.b() - g.h * 0.6f);
  fill({g.x, yLimit, g.w, 1}, col(0xFFFFFF, 0.08f));
  textB(g.r(), yLimit - 3, F_TINY, col(pal::dim), "60%", 2);
  fill({g.x, g.b() - 1, g.w, 1}, col(0xFFFFFF, 0.11f));
  pushClip(g);
  auto layer = [&](auto part, const Color& c, const Color& edge) {  // the part's top is drawn, what is below it covers the rest
    std::vector<Pt> p;
    for (size_t i = 1; i < s.size(); i++) {
      const float x0 = static_cast<float>(g.x + (s[i - 1].t - t0) / span * g.w), x1 = static_cast<float>(g.x + (s[i].t - t0) / span * g.w), y = g.b() - 1 - std::min(1.f, part(s[i]) / 100) * (g.h - 1);
      p.push_back({x0, y}), p.push_back({x1, y});
    }
    if (p.size() < 2) return;
    area(p, g.y, g.b(), c, c);
    poly(p, edge, 1.2f);
  };
  layer([](const net::AirSample& v) { return v.sending + v.receiving + v.others; }, col(0x222838), col(pal::soft));
  layer([](const net::AirSample& v) { return v.sending + v.receiving; }, col(0x4D4222), acc(pal::up));
  layer([](const net::AirSample& v) { return v.sending; }, col(0x57203F), acc(pal::down));
  popClip();
  if (s.size() < 2) textC(g.cx(), g.y + g.h * 0.2f, F_SMALL, col(pal::dim), "Nothing to draw yet", 1);
  if (const int i = readAt(g, t0, t1, s.size(), [&](size_t k) { return s[k].t; }); i >= 0)
    tip({{whenText(s[i].t, span), col(pal::text2), F_SMALLB}, {fc::fmt("%.0f%% sending", s[i].sending), acc(pal::down)}, {fc::fmt("%.0f%% receiving", s[i].receiving), acc(pal::up)}, {fc::fmt("%.0f%% everyone else", s[i].others), col(pal::text3)}});
}
float airKeys(float right, float y) {
  float x = right;
  auto key = [&](const char* s, const Color& c) {
    const float tw = textW(F_SMALL, s);
    text(x - tw, y, F_SMALL, col(pal::dim), s);
    rfill({x - tw - 13, y + 4, 8, 8}, 2, c);
    x -= tw + 26;
  };
  key("everyone else", col(pal::soft)), key("receiving", acc(pal::up)), key("sending", acc(pal::down));
  return x;
}

namespace {
void radios(const R& r, const net::Device& d) {
  card(r, 12, col(pal::panel), col(pal::border));
  const float w = text(r.x + 16, r.y + 10, F_CAPS, acc(pal::up), "AIRTIME");
  const float x = airKeys(r.r() - 16, r.y + 10);
  text(r.x + 25 + w, r.y + 10, F_SMALL, col(pal::dim), fit(F_SMALL, "How busy each radio is. Over 60% feels slow.", x - r.x - w - 34));
  if (d.radios.empty()) return empty({r.x, r.y + 30, r.w, r.h - 30}, "No radios reported", "");
  const float n = static_cast<float>(d.radios.size()), cw = (r.w - 28 - (n - 1) * 10) / n;
  for (size_t i = 0; i < d.radios.size(); i++) radioCard({r.x + 14 + i * (cw + 10), r.y + 38, cw, r.h - 52}, d, d.radios[i], kSpans[g_span], false);
}
void onAir(const R& r, const net::Device& d) {
  std::vector<const net::Client*> v;
  if (auto it = N->onDevice.find(d.mac); it != N->onDevice.end())
    for (int i : it->second) v.push_back(&N->clients[i]);
  panel(r, "ON IT NOW", pal::teal, v.empty() ? "" : fc::plural(static_cast<long long>(v.size()), "client", "clients"));
  Table& t = g_onAp;
  t.head({r.x + 8, r.y + 34, r.w - 24, 24});
  std::sort(v.begin(), v.end(), [&](const net::Client* a, const net::Client* b) {
    double k = 0;
    switch (t.sort) {
      case 1: k = static_cast<int>(a->band) - static_cast<int>(b->band); break;
      case 2: k = a->signal - b->signal; break;
      case 3: k = a->toMbps - b->toMbps; break;
      case 4: k = a->retries - b->retries; break;
      case 5: k = a->down - b->down; break;
      case 6: k = a->up - b->up; break;
    }
    if (k == 0) return compareText(nameOf(*a), nameOf(*b)) < 0 != (t.sort == 0 && t.desc);
    return t.desc ? k > 0 : k < 0;
  });
  const R list{r.x + 8, r.y + 59, r.w - 12, r.h - 66};
  if (v.empty()) return empty(list, "Nobody is on this access point", "");
  const int hit = t.rows(list, static_cast<int>(v.size()), 23, -1, [&](int i, const R& row0, bool) {
    const net::Client& c = *v[i];
    const R w{row0.x, row0.y, row0.w - 12, row0.h};
    t.put(w, 0, nameOf(c), col(pal::text));
    if (c.wired) return t.put(w, 1, "cable", col(pal::dim));
    const R b = t.cell(w, 1), s = t.cell(w, 2);
    circle(b.x + 12, b.cy(), 3.5f, acc(bandColor(c.band)));
    textC(b.x + 22, b.cy(), F_BODY, col(pal::text3), net::bandName(c.band));
    bar({s.x + 8, s.cy() - 3, 40, 6}, signalPart(c.signal), acc(signalColor(c.signal)));
    textC(s.x + 56, s.cy(), F_BODY, col(c.signal <= -80 ? pal::warn : pal::text3), dbm(c.signal));
    t.put(w, 3, fc::fmt("%.0f / %.0f Mbps", c.toMbps, c.fromMbps), col(pal::text3));
    t.put(w, 4, fc::fmt("%.0f%%", c.retries), col(c.retries >= 15 ? pal::warn : pal::soft));
    rateCell(t.cell(w, 5), c.down, pal::down);
    rateCell(t.cell(w, 6), c.up, pal::up);
  });
  if (hit >= 0) go(Page::Clients, v[hit]->mac);
}
float wifiNames(const R& at, const net::Device& d, bool draw) {
  struct Name {
    std::string ssid;
    std::set<net::Band> bands;
    int clients = 0;
  };
  std::vector<Name> v;
  for (const net::Vap& a : d.vaps) {
    if (!a.up || a.ssid.empty()) continue;
    auto it = std::find_if(v.begin(), v.end(), [&](const Name& x) { return x.ssid == a.ssid; });
    if (it == v.end()) v.push_back({a.ssid}), it = v.end() - 1;
    it->bands.insert(a.band);
  }
  if (v.empty()) return at.y - kGap;
  if (auto it = N->onDevice.find(d.mac); it != N->onDevice.end())
    for (int i : it->second)
      for (Name& x : v) x.clients += N->clients[i].ssid == x.ssid;
  std::vector<Fact> f;
  for (const Name& x : v) {
    std::string bands;
    for (net::Band b : x.bands) bands += (bands.empty() ? "" : " + ") + std::string(net::bandShort(b));
    f.push_back({x.ssid, fc::plural(x.clients, "client", "clients") + ", " + bands + " GHz"});
  }
  return factPanel(at, "WI-FI NAMES", pal::cyan, "", f, draw);
}

// ---- the column beside it --------------------------------------------------------------------------------------------
void side(const R& r, const net::Device& d) {
  const bool ap = d.kind == net::Kind::Ap && d.ports.size() < 6, gate = d.kind == net::Kind::Gateway;
  auto parts = [&](float y0, bool draw) {
    float y = y0;
    const std::vector<Fact> own = deviceFacts(d);
    if (!g_picked.empty()) {
      const std::string title = portsName(g_picked);
      y = factPanel({r.x, y, r.w, 0}, title, pal::cyan, g_picked.size() == 1 ? plugged(d, *g_picked.begin()).name : "", portFacts(d), draw) + kGap;
    }
    if (gate)
      if (const std::vector<Fact> f = lineFacts(); !f.empty()) y = factPanel({r.x, y, r.w, 0}, "INTERNET", pal::down, "", f, draw) + kGap;
    y = factPanel({r.x, y, r.w, 0}, gate ? "THIS GATEWAY" : ap ? "THIS ACCESS POINT" : d.kind == net::Kind::Switch ? "THIS SWITCH" : "THIS DEVICE", pal::cyan, "", own, draw) + kGap;
    if (ap) y = wifiNames({r.x, y, r.w, 0}, d, draw) + kGap;
    return y;
  };
  const float need = parts(0, false), rest = std::max(190.f, r.h - need);
  const R room{r.x, r.y, r.w + 10, r.h};  // the bar stands in the margin
  pushClip(room);
  const float off = scroll(g_sideScroll, room, need + rest), y = parts(r.y - off, true);
  const R last{r.x, y, r.w, rest};
  panel(last, "RECENT", pal::blue);
  happenings({last.x + 8, last.y + 32, last.w - 12, last.h - 38}, nullptr, "device " + d.mac, [&](const net::Happening& h) {
    if (h.mac == d.mac || (gate && h.kind == net::Happening::Line)) return true;
    const net::Client* c = h.mac.empty() ? nullptr : N->client(h.mac);
    return c && c->at == d.mac && h.kind != net::Happening::Line;
  }, "Nothing lately", "What happens to it is noted here while the app is open.");
  popClip();
}
}  // namespace

void selectPort(const std::string& mac, int idx) {
  g_dev = mac;
  g_picked = {idx};
}

void devicePage(const R& page) {
  const net::Device* d = N->device(view().id);
  if (!d) {
    const R a = header(page, "Device", {});
    return empty(a, "This device is gone", "The console no longer lists it.");
  }
  if (g_dev != d->mac) g_dev = d->mac, g_picked.clear(), g_sideScroll = {}, g_ports.scroll = {}, g_onAp.scroll = {};
  std::erase_if(g_picked, [&](int i) { return !d->port(i); });
  const bool ap = d->kind == net::Kind::Ap && d->ports.size() < 6, gate = d->kind == net::Kind::Gateway;

  std::vector<std::string> about = {d->model};
  if (!d->online()) {
    about.push_back(net::stateName(*d));
  } else {
    int used = 0;
    for (const net::Port& p : d->ports) used += p.up;
    if (ap) about.push_back(fc::plural(d->clients ? d->clients : static_cast<int>(N->onDevice.count(d->mac) ? N->onDevice.at(d->mac).size() : 0), "client", "clients"));
    else about.push_back(std::to_string(used) + " of " + std::to_string(d->ports.size()) + " ports in use");
    if (d->poeBudget > 0) about.push_back(fc::fmt("%.0f of %.0f W PoE", d->poeUsed, d->poeBudget));
    if (d->temp > -200) about.push_back(fc::fmt("%.0f \xC2\xB0""C", d->temp));
    if (d->uptime > 0) about.push_back("up " + fc::spanOf(d->uptime));
    if (const net::Device* up = N->device(d->upMac); up && !gate) about.push_back("connected to " + up->name + (d->upPort ? ", port " + std::to_string(d->upPort) + "," : "") + (d->upWired && d->upSpeed ? " at " + net::speedName(d->upSpeed) : ""));
  }
  const R a = header(page, d->name, about, [](float right, float cy) {
    const float w = segmentedW(kSpanNames);
    const int hit = segmented(right - w, cy - 13, kSpanNames, g_span);
    if (hit >= 0) g_span = hit, dirty(2);
    return right - w - 10;
  });

  R left = a;
  if (a.w < 900) {
    const std::vector<std::string> names = {ap ? "Radios" : "Ports", "Details"};
    const float w = segmentedW(names);
    const int hit = segmented(a.r() - w, a.y, names, g_side);
    if (hit >= 0) g_side = hit != 0;
    left = {a.x, a.y + 34, a.w, a.h - 34};
    if (g_side) return side(left, *d);
  } else {
    const float sw = a.w > 1900 ? 420.f : 352.f;
    left.w = a.w - sw - kGap;
    side({left.r() + kGap, a.y, sw, a.h}, *d);
  }

  if (ap) {
    const float h1 = std::clamp(left.h * 0.32f, 190.f, 280.f), h2 = std::clamp(left.h * 0.24f, 130.f, 220.f);
    radios({left.x, left.y, left.w, h1}, *d);
    traffic({left.x, left.y + h1 + kGap, left.w, h2}, *d);
    onAir({left.x, left.y + h1 + h2 + 2 * kGap, left.w, left.h - h1 - h2 - 2 * kGap}, *d);
    return;
  }
  float y = d->ports.empty() ? left.y : frontPanel(left, *d) + kGap;
  const float rest = left.b() - y;
  if (left.w > 1300 && !gate) {  // side by side when there is the width
    const float lw = std::round(left.w * 0.45f), h1 = rest > 460 ? std::clamp(rest * 0.45f, 240.f, 400.f) : rest;
    traffic({left.x, y, lw, h1}, *d);
    if (h1 < rest) eachPort({left.x, y + h1 + kGap, lw, rest - h1 - kGap}, *d);
    portList({left.x + lw + kGap, y, left.w - lw - kGap, rest}, *d);
    return;
  }
  if (gate) {
    const float h1 = std::clamp(rest * 0.27f, 110.f, 260.f), h2 = std::clamp(rest * 0.32f, 120.f, 280.f), half = (left.w - kGap) / 2;
    traffic({left.x, y, left.w, h1}, *d);
    y += h1 + kGap;
    answers({left.x, y, half, h2});
    speedTests({left.x + half + kGap, y, half, h2});
    y += h2 + kGap;
  } else {
    const float h1 = std::clamp(rest * 0.27f, rest < 340 ? 104.f : 120.f, 240.f);
    traffic({left.x, y, left.w, h1}, *d);
    y += h1 + kGap;
  }
  portList({left.x, y, left.w, left.b() - y}, *d);
}

}  // namespace app
