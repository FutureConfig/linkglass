// One device: what is plugged into it or who is on its radios, and what goes through.
#include "../app.h"

namespace app {

namespace {
std::string g_dev;       // the device the picks below belong to
std::set<int> g_picked;  // its picked ports
int g_show = 0;          // what the sockets say: speed, network, PoE, traffic
int g_span = 0;
int g_list = 0;          // the ports with something in them, all of them, or the SFP modules
bool g_side = false;     // in a narrow window: the details instead of the ports
Scroll g_sideScroll;
Table g_ports{0, false, {}, {{"Port", 8.5f}, {"Connected Device", 24}, {"Network", 16}, {"Speed", 14}, {"PoE", 9, 2, true}, {"Down", 12, 2, true}, {"Up", 12, 2, true}, {"Errors", 9, 2, true}}, {}};
Table g_modules;
Table g_onAp{2, false, {}, {{"Name", 27}, {"Band", 12}, {"Signal", 17}, {"Link Rate", 17}, {"Retries", 11, 2, true}, {"Down", 12, 2, true}, {"Up", 12, 2, true}}, {}};
const double kSpans[] = {600, 3600, 6 * 3600};
const std::vector<std::string> kSpanNames = {"10 min", "1 h", "6 h"};

std::string portsName(const std::set<int>& s) {
  std::vector<std::string> runs;
  for (auto it = s.begin(); it != s.end();) {
    const int a = *it;
    int b = a;
    for (++it; it != s.end() && *it == b + 1; ++it) b++;
    runs.push_back(std::to_string(a) + (b > a + 1 ? "\xE2\x80\x93" + std::to_string(b) : ""));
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
      if (const net::Network* w = N->network(p)) c = hueOf(w), s = w->name, a = lit ? 0.34f : 0.10f;
      break;
    case 2:
      if (p.feeding && lit) c = pal::up, s = fc::fmt("%.1f W", p.watts), a = 0.10f + static_cast<float>(std::min(p.watts, 30.0)) / 45;
      break;
    default:
      if (lit && load > 6000) c = pal::down, s = load >= 124875000 ? fc::fmt("%.1f G", load / 125e6) : fc::fmt(load >= 1243750 ? "%.0f M" : "%.1f M", load / 125000), a = 0.08f + 0.6f * heat(load);
  }
  if (!p.on) s = "Off";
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
  const R in_ = panel({at.x, at.y, at.w, h}, "PORTS", pal::cyan, at.w > 700 ? "Click to select. Hold Ctrl to select several." : "");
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
  std::string sub = d.kind == net::Kind::Gateway ? "Internet" : "Uplink";
  if (g_picked.empty()) down = d.rx, up = d.tx;
  else if (g_picked.size() == 1) sub = plugged(d, *g_picked.begin()).name;
  else sub = std::to_string(g_picked.size()) + " ports combined";
  const bool steps = g_picked.empty() ? !d.quick : d.kind != net::Kind::Gateway;
  if (const double at = g_picked.empty() ? d.rated : d.seen; steps && at > 0 && d.online()) sub += (sub.empty() ? "Updated " : ", updated ") + fc::agoOf(at);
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
    textC(g.cx(), g.cy(), F_SMALL, col(pal::dim), idle ? "No device connected" : steps ? "No data yet. This device reports about every 30 seconds." : "No data yet", 1);
  } else if (s.front().t > t0 + span * 0.3) {
    const float x = static_cast<float>(g.x + (s.front().t - t0) / span * g.w);
    textC(x - 12, g.cy(), F_SMALL, col(pal::dim), "App opened  \xE2\x86\x92", 2);
  }
  if (const int i = readAt(g, t0, t1, s.size(), [&](size_t k) { return s[k].t; }); i >= 0)
    tip({{whenText(s[i].t, span), col(pal::text2), F_SMALLB}, {"\xE2\x86\x93 " + rate0(s[i].down), acc(pal::down)}, {"\xE2\x86\x91 " + rate0(s[i].up), acc(pal::up)}});
}

// ---- the list of ports ------------------------------------------------------------------------------------
std::string lightText(double dbm) { return fc::fmt(dbm < 0 ? "\xE2\x88\x92%.1f dBm" : "%.1f dBm", std::fabs(dbm)); }
std::string heatText(double c) { return fc::fmt("%.0f \xC2\xB0""C", c); }
/** Little light for a link of that speed: it may still work, but without much to spare. */
bool faint(const net::Port& p) { return p.up && p.module->rx < (p.speed >= 10000 ? -12 : -16); }
constexpr double kHotModule = 75;
/** Whether a module measures anything. Copper ones and DAC cables mostly don't. */
bool measures(const net::Port& p) { return p.module && (p.module->tx || p.module->rx || p.module->temp || p.module->bias || p.module->volts); }
Rows moduleRows(const net::Device& d, const std::vector<const net::Port*>& v) {
  Rows o = {{"Device", "Port", "Connected Device", "Module", "Type", "Serial Number", "Link Speed (Mbps)", "TX Power (dBm)", "RX Power (dBm)", "Temperature (\xC2\xB0""C)", "Bias Current (mA)", "Voltage (V)", "Fault", "Signal Lost", "Errors (Last Hour)", "Link Drops"}};
  auto figure = [](double x) { return x ? plain(x) : ""; };
  for (const net::Port* p : v) {
    const net::Module& m = *p->module;
    const bool lit = p->up && d.online();
    o.push_back({d.name, std::to_string(p->idx), lit ? plugged(d, p->idx).name : "", m.name, m.type, m.serial, lit ? std::to_string(p->speed) : "", figure(m.tx), figure(m.rx), figure(m.temp), figure(m.bias), figure(m.volts), m.fault ? "Yes" : "", m.lost ? "Yes" : "", std::to_string(p->risen), std::to_string(p->linkDowns)});
  }
  return o;
}
/** What is in the SFP ports, and what it reports. Where nothing does, the links they make have to tell how they are doing. */
void moduleList(const R& r, const net::Device& d, float right, float cy) {
  enum { Idx, Who, Name, Type, Tx, Rx, Heat, Bias, Volts, Serial, Speed, Errors, Drops };
  static const Column all[] = {{"Port", 8}, {"Connected Device", 20}, {"Module", 25}, {"Type", 14}, {"TX Power", 12, 2, true}, {"RX Power", 12, 2, true}, {"Temperature", 13, 2, true}, {"Bias Current", 13, 2, true}, {"Voltage", 10, 2, true},
                               {"Serial Number", 18}, {"Speed", 13}, {"Errors", 10, 2, true}, {"Link Drops", 11, 2, true}};
  static int by = Idx;
  const bool readings = std::any_of(d.ports.begin(), d.ports.end(), measures);
  std::vector<int> cols = readings ? std::vector<int>{Idx, Name, Type, Tx, Rx, Heat} : std::vector<int>{Idx, Name, Type, Speed, Errors, Drops};
  if (r.w > 860 && readings) cols.push_back(Bias), cols.push_back(Volts);
  if (r.w > 860 && !readings) cols.insert(cols.begin() + 3, Serial);
  if (r.w > 700) cols.insert(cols.begin() + 1, Who);
  Table& t = g_modules;
  t.cols.clear(), t.sort = -1;
  for (int c : cols) {
    if (c == by) t.sort = static_cast<int>(t.cols.size());
    t.cols.push_back(all[c]);
  }
  if (t.head({r.x, r.y, r.w - 12, 24})) by = cols[t.sort], dirty(2);

  std::vector<const net::Port*> v;
  for (const net::Port& p : d.ports)
    if (p.module) v.push_back(&p);
  std::stable_sort(v.begin(), v.end(), [&](const net::Port* a, const net::Port* b) {
    const net::Module &x = *a->module, &y = *b->module;
    const double k = by == Who ? compareText(plugged(d, a->idx).name, plugged(d, b->idx).name) : by == Name ? compareText(x.name, y.name) : by == Type ? compareText(x.type, y.type)
                   : by == Tx ? x.tx - y.tx : by == Rx ? x.rx - y.rx : by == Heat ? x.temp - y.temp : by == Bias ? x.bias - y.bias : by == Volts ? x.volts - y.volts
                   : by == Serial ? compareText(x.serial, y.serial) : by == Speed ? (a->up ? a->speed : 0) - (b->up ? b->speed : 0) : by == Errors ? static_cast<double>(a->risen - b->risen) : by == Drops ? a->linkDowns - b->linkDowns : a->idx - b->idx;
    return t.desc ? k > 0 : k < 0;
  });
  exportButton(right, cy, "sfp modules " + d.name, [&] { return moduleRows(d, v); });
  bool more = false;
  for (const Click& c : in.clicks) more |= c.more;
  const int row = t.rows({r.x, r.y + 25, r.w, r.h - 25}, static_cast<int>(v.size()), 23, -1, [&](int i, const R& row0, bool hov) {
    const net::Port& p = *v[i];
    const net::Module& m = *p.module;
    const R w{row0.x, row0.y, row0.w - 12, row0.h};
    const bool on = g_picked.count(p.idx) != 0, lit = p.up && d.online();
    if (on) rfill(row0, 5, acc(pal::cyan, 0.09f));
    const Color ink = on ? acc(pal::cyan) : col(lit ? pal::text : pal::dim), soft = col(lit ? pal::text3 : pal::dim);
    for (size_t k = 0; k < cols.size(); k++) {
      const int n = static_cast<int>(k);
      switch (cols[k]) {
        case Idx: t.put(w, n, std::to_string(p.idx), ink); break;
        case Who: t.put(w, n, lit ? plugged(d, p.idx).name : "", soft); break;
        case Name: t.put(w, n, m.name.empty() ? "Unknown" : m.name, m.name.empty() ? col(pal::dim) : ink); break;
        case Type: t.put(w, n, m.type, soft); break;
        case Tx:
          if (m.fault) t.put(w, n, "Fault", col(pal::badText));
          else if (m.tx) t.put(w, n, lightText(m.tx), soft);
          break;
        case Rx:
          if (m.lost) t.put(w, n, "No signal", col(lit ? pal::warn : pal::dim));
          else if (m.rx) t.put(w, n, lightText(m.rx), faint(p) ? col(pal::warn) : soft);
          break;
        case Heat:
          if (m.temp) t.put(w, n, heatText(m.temp), m.temp > kHotModule ? col(pal::warn) : soft);
          break;
        case Bias:
          if (m.bias > 0) t.put(w, n, fc::fmt("%.1f mA", m.bias), soft);
          break;
        case Volts:
          if (m.volts > 0) t.put(w, n, fc::fmt("%.2f V", m.volts), soft);
          break;
        case Serial: t.put(w, n, m.serial, soft); break;
        case Speed:
          if (m.fault) t.put(w, n, "Fault", col(pal::badText));
          else if (lit) t.put(w, n, net::speedName(p.speed), col(speedBefore(d, p.idx) ? pal::warn : pal::text3));
          else if (m.lost) t.put(w, n, "No signal", col(pal::dim));
          break;
        case Errors:
          if (lit) t.put(w, n, std::to_string(p.risen), col(p.risen > 20 ? pal::warn : p.risen ? pal::text3 : pal::soft));
          break;
        case Drops: t.put(w, n, std::to_string(p.linkDowns), col(!lit ? pal::dim : p.linkDowns ? pal::text3 : pal::soft)); break;
      }
    }
    if (hov) tip(portTip(d, p));
  });
  if (row >= 0) pickPort(v[row]->idx, more);
}
void portList(const R& r, const net::Device& d) {
  size_t used = 0;
  for (const net::Port& p : d.ports) used += p.up;
  card(r, 12, col(pal::panel), col(pal::border));
  std::vector<std::string> names = {"Active", "All"};
  const auto modules = std::count_if(d.ports.begin(), d.ports.end(), [](const net::Port& p) { return p.module.has_value(); }), sensors = std::count_if(d.ports.begin(), d.ports.end(), measures);
  if (modules) names.push_back("SFP");
  const int which = g_list < static_cast<int>(names.size()) ? g_list : 0;
  const float w0 = text(r.x + 16, r.y + 10, F_CAPS, acc(pal::teal), which == 2 ? "SFP MODULES" : which ? "ALL PORTS" : "ACTIVE PORTS"), sw = segmentedW(names) + 32;
  const char* const note = which < 2 ? "Live traffic. Errors are for the last hour." : !sensors ? "These modules have no optical readings. Errors are for the last hour." : sensors < modules ? "Copper modules and DAC cables have no optical readings." : "Readings from the modules' own sensors.";
  text(r.x + 25 + w0, r.y + 10, F_SMALL, col(pal::dim), fit(F_SMALL, note, r.w - w0 - sw - 50));
  const int hit = segmented(r.r() - 12 - sw, r.y + 5, names, which);
  if (hit >= 0) g_list = hit, dirty(2);
  if (which == 2) return moduleList({r.x + 8, r.y + 34, r.w - 12, r.h - 41}, d, r.r() - 10, r.y + 18);

  std::vector<const net::Port*> v;
  for (const net::Port& p : d.ports)
    if (which || p.up) v.push_back(&p);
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
        const net::Network *x = N->network(*a), *y = N->network(*b);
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
  exportButton(r.r() - 10, r.y + 18, "ports " + d.name, [&] {
    std::vector<PortAt> at;
    for (const net::Port* p : v) at.push_back({&d, p});
    return portRows(at);
  });
  const R list{r.x + 8, r.y + 59, r.w - 12, r.h - 66};
  if (v.empty()) return empty(list, "No active ports", "");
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
    t.put(w, 1, !p.on ? "Disabled" : lit ? what.name : p.name, what.quiet && !on ? col(pal::dim) : ink);
    const net::Network* net = what.wan ? nullptr : N->network(p);
    const R nc = t.cell(w, 2);
    if (what.gear && !what.wan && p.tagged != net::Port::NoneOf) textC(nc.x + 8, nc.cy(), F_BODY, col(pal::text3), "All networks");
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
    f.push_back({"Active Ports", std::to_string(up) + " of " + std::to_string(g_picked.size())});
    if (watts > 0) f.push_back({"PoE Usage", fc::fmt("%.1f W", watts)});
    f.push_back({"Total Traffic", amount(bytes)});
    f.push_back({"Errors (Last Hour)", std::to_string(errors), errors > 20 ? pal::warn : pal::text});
    for (int i : g_picked)
      if (const Plugged w = plugged(d, i); !w.name.empty() && f.size() < 14) f.push_back({"Port " + std::to_string(i), w.name, pal::text, w.open});
    return f;
  }
  const net::Port* p = d.port(*g_picked.begin());
  if (!p) return f;
  const bool lit = p->up && d.online();
  const Plugged w = plugged(d, p->idx);
  if (!p->name.empty()) f.push_back({"Port Name", p->name});
  if (lit) {
    f.push_back({"Connected Device", w.name, w.quiet ? pal::dim : pal::text, w.open.id.empty() ? std::nullopt : std::optional(w.open)});
    const int was = speedBefore(d, p->idx);
    if (p->speed > 0) f.push_back({"Link Speed", net::speedName(p->speed) + (p->full ? "" : ", half duplex") + (was ? ", was " + net::speedName(was) : ""), was || !p->full ? pal::warn : pal::text});
  } else {
    f.push_back({"Connected Device", p->on ? "None" : "Port disabled", pal::dim});
    if (p->seenAt > 0 && !p->seenMac.empty()) {
      const net::Client* c = N->client(p->seenMac);
      const auto known = N->facts.find(p->seenMac);
      std::string who = c ? nameOf(*c) : known != N->facts.end() && !known->second.name.empty() ? known->second.name : net::nameless("", p->seenMac);
      f.push_back({"Last Connected", who + ", " + fc::agoOf(p->seenAt), pal::text, c ? std::optional(View{Page::Clients, c->mac}) : std::nullopt});
    }
  }
  if (p->top > 0 && (!lit || p->top != p->speed)) f.push_back({"Max Speed", net::speedName(p->top)});
  const net::Network* net = N->network(*p);
  f.push_back({"Native Network", net ? net->name : "None", net ? pal::text : pal::dim, std::nullopt, false, -1, net});
  std::vector<std::string> tagged;
  for (const net::Network& x : N->networks)
    if (&x != net && std::find(p->excluded.begin(), p->excluded.end(), x.id) == p->excluded.end()) tagged.push_back(x.name);
  const bool some = p->tagged == net::Port::Some && !tagged.empty();
  f.push_back({"Tagged VLANs", some ? fc::listOf(tagged) : p->tagged == net::Port::All ? "All" : "None"});
  if (p->isolated) f.push_back({"Port Isolation", "On"});
  if (p->held) f.push_back({"Speed Setting", "Fixed, " + net::speedName(p->held)});
  if (p->poe) {
    f.push_back({"PoE", p->feeding ? fc::fmt("%.1f W", p->watts) + (p->poeClass.empty() ? "" : ", " + p->poeClass) : p->poeMode == "off" ? "Off" : "Not in use", p->feeding ? pal::text : pal::dim});
    if (p->feeding) f.back().change = net::Change{net::Change::PowerCycle, d.mac, p->idx}, f.back().act = "Power Cycle";
  }
  if (p->bundle) f.push_back({"Link Aggregation", p->bundle == p->idx ? "Primary port" : "With port " + std::to_string(p->bundle)});
  if (lit && (p->stp == "blocking" || p->stp == "discarding")) f.push_back({"Spanning Tree", "Blocking (loop prevention)", pal::warn});
  if (p->rxBytes + p->txBytes > 0) f.push_back({"Total Traffic", "\xE2\x86\x93 " + amount(p->uplink ? p->rxBytes : p->txBytes) + "  \xE2\x86\x91 " + amount(p->uplink ? p->txBytes : p->rxBytes)});
  if (lit) f.push_back({"Errors (Last Hour)", std::to_string(p->risen), p->risen > 20 ? pal::warn : pal::text});
  if (p->errors) f.push_back({"Total Errors", std::to_string(p->errors)});
  if (p->drops) f.push_back({"Dropped Packets", std::to_string(p->drops)});
  if (p->linkDowns) f.push_back({"Link Drops", std::to_string(p->linkDowns)});
  if (p->module) {
    const net::Module& m = *p->module;
    f.push_back({"SFP Module", m.name.empty() ? "Installed" : m.name});
    if (!m.type.empty()) f.push_back({"Module Type", m.type});
    if (!m.serial.empty()) f.push_back({"Module Serial Number", m.serial, pal::text, std::nullopt, true});
    // What follows comes from the module's own sensors. Only those with a laser measure light.
    if (m.tx) f.push_back({"TX Optical Power", lightText(m.tx)});
    if (m.rx) f.push_back({"RX Optical Power", lightText(m.rx), faint(*p) ? pal::warn : pal::text});
    if (m.bias > 0) f.push_back({"Laser Bias Current", fc::fmt("%.1f mA", m.bias)});
    if (m.volts > 0) f.push_back({"Module Voltage", fc::fmt("%.2f V", m.volts)});
    if (m.temp) f.push_back({"Module Temperature", heatText(m.temp), m.temp > kHotModule ? pal::warn : pal::text});
    if (m.lost) f.push_back({"RX Signal", "No signal", lit ? pal::warn : pal::dim});
    if (m.fault) f.push_back({"Transmitter", "Fault", pal::badText});
  }
  return f;
}

// ---- the device itself ---------------------------------------------------------------------------------------
std::vector<Fact> deviceFacts(const net::Device& d) {
  std::vector<Fact> f;
  f.push_back({"Model", d.model.empty() ? d.code : d.model});
  if (!d.online()) f.push_back({"Status", net::stateName(d) + (d.seen > 0 ? ", last seen " + fc::agoOf(d.seen) : ""), d.updating() ? pal::warn : pal::badText});
  else if (d.state != 1) f.push_back({"Status", net::stateName(d), pal::warn});
  if (const net::Device* up = N->device(d.upMac)) f.push_back({"Uplink", up->name + (d.upWired ? d.upPort ? ", port " + std::to_string(d.upPort) : "" : " (wireless)"), pal::text, View{Page::Device, up->mac}});
  if (d.upSpeed && d.kind != net::Kind::Gateway && d.upWired) f.push_back({"Uplink Speed", net::speedName(d.upSpeed), d.upSpeed < 1000 ? pal::warn : pal::text});
  if (d.cpu >= 0) f.push_back({"CPU", fc::fmt("%.0f%%", d.cpu), pal::text, std::nullopt, false, static_cast<float>(d.cpu / 100)});
  if (d.mem >= 0) f.push_back({"Memory", fc::fmt("%.0f%%", d.mem), pal::text, std::nullopt, false, static_cast<float>(d.mem / 100)});
  if (d.poeBudget > 0) f.push_back({"PoE Usage", fc::fmt("%.0f of %.0f W", d.poeUsed, d.poeBudget), pal::text, std::nullopt, false, static_cast<float>(d.poeUsed / d.poeBudget)});
  if (d.temps.size() > 1)
    for (auto& [name, t] : d.temps) f.push_back({name + " Temperature", fc::fmt("%.0f \xC2\xB0""C", t), d.hot ? pal::badText : pal::text});
  else if (d.temp > -200) f.push_back({"Temperature", fc::fmt("%.0f \xC2\xB0""C", d.temp), d.hot ? pal::badText : pal::text});
  for (const net::Device::Disk& k : d.disks)
    if (k.size > 0) f.push_back({k.name, amount(k.used) + " of " + amount(k.size), pal::text, std::nullopt, false, static_cast<float>(k.used / k.size)});
  if (!d.version.empty()) {
    f.push_back({"Firmware", d.version + (!d.upgradable ? "" : d.nextVersion.empty() ? " (update available)" : " (" + net::versionText(d.nextVersion) + " available)")});
    if (d.upgradable && !d.nextVersion.empty()) f.back().change = net::installing(d, false), f.back().act = "Update";
  }
  if (!d.lastVersion.empty()) {
    f.push_back({"Previous Version", net::versionText(d.lastVersion)});
    f.back().change = net::installing(d, true), f.back().act = "Revert";
  }
  if (d.kind != net::Kind::Gateway && !d.ip.empty()) f.push_back({"IP Address", d.ip, pal::text, std::nullopt, true});
  f.push_back({"MAC Address", d.mac, pal::text, std::nullopt, true});
  if (d.uptime > 0 && d.online()) f.push_back({"Uptime", fc::spanOf(d.uptime)});
  return f;
}
/** What can be set for it. */
std::vector<Fact> deviceSettings(const net::Device& d) {
  using C = net::Change;
  std::vector<Fact> f;
  f.push_back({"Name", d.given.empty() ? "None" : d.given, d.given.empty() ? pal::dim : pal::text});
  f.back().change = C{C::Title, d.mac}, f.back().act = "Rename";
  if (!d.led.empty()) {  // the console has no such setting for the others
    f.push_back({"LED", d.led == "on" ? "On" : d.led == "off" ? "Off" : "Site Default"});
    f.back().act = "Edit", f.back().no = net::barred(*N, C{C::Led, d.mac}), f.back().run = [mac = d.mac] { editLed(mac); };
  }
  f.push_back({"Locate", d.locating ? "LED flashing" : "Off", d.locating ? pal::text : pal::dim});
  f.back().change = C{C::Locate, d.mac, 0, !d.locating};
  return f;
}
/** What is set for its radios. What they do is on their cards, and can be something else. */
std::vector<Fact> radioFacts(const net::Device& d) {
  std::vector<Fact> f;
  for (const net::Radio& r : d.radios) {
    const bool off = r.powerMode == "disabled";
    f.push_back({net::bandName(r.band), off ? "Disabled" : "", pal::dim, std::nullopt, false, -1, nullptr, true});
    f.back().act = "Edit", f.back().no = net::barred(*N, net::setting(d, r)), f.back().run = [mac = d.mac, name = r.name] { editRadio(mac, name); };
    if (off) continue;
    f.push_back({"Channel", (r.setChannel ? std::to_string(r.setChannel) : r.channel ? "Auto (" + std::to_string(r.channel) + ")" : "Auto") + (r.setWidth ? ", " + std::to_string(r.setWidth) + " MHz" : "")});
    f.push_back({"Transmit Power", net::powerName(net::setupOf(r)) + (r.powerMode != "custom" && r.power > 0 ? fc::fmt(" (%.0f dBm)", r.power) : "")});
    f.push_back({"Minimum RSSI", r.floor ? dbm(r.floor) : "Off", r.floor ? pal::text : pal::dim});
  }
  return f;
}
std::vector<Fact> lineFacts() {
  std::vector<Fact> f;
  for (const net::Wan& w : N->wans) {
    if (w.ifname.empty() && !w.up) continue;
    if (N->wans.size() > 1) f.push_back({w.name, !w.up ? "Down" : w.active ? "Active" : "Standby", !w.up ? pal::badText : pal::text, std::nullopt, false, -1, nullptr, true});
    if (!w.isp.empty()) f.push_back({"ISP", w.isp});
    if (!w.ip.empty()) f.push_back({"Public IP", w.ip, pal::text, std::nullopt, true});
    if (w.capDown > 0) f.push_back({"ISP Plan", "\xE2\x86\x93 " + net::speedName(static_cast<int>(w.capDown)) + "  \xE2\x86\x91 " + net::speedName(static_cast<int>(w.capUp))});
    if (w.uptime >= 0) f.push_back({"Uptime", fc::fmt(w.uptime >= 99.95 ? "%.0f%%" : "%.2f%%", w.uptime), w.uptime < 99 ? pal::warn : pal::text});
    int tests = 0;
    for (const net::Wan::Monitor& m : w.monitors)
      if (++tests <= 4) f.push_back({m.target + (m.type == "dns" ? " (DNS)" : ""), m.latency > 0 ? fc::fmt("%.0f ms", m.latency) : "No response", m.latency > 0 ? pal::text : pal::warn});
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
  panel(r, "LATENCY", pal::cyan, "Last 24 hours, average and peak");
  if (n) text(r.r() - 16, r.y + 8, F_MED, col(pal::text), fc::fmt("%.0f ms", sum / n), 2);
  const R g{r.x + 12, r.y + 38, r.w - 24, r.h - 50};
  if (!n) return empty(g, "", "No data recorded");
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
    if (s[i].out) t.push_back({"Outage", col(pal::badText)});
    if (s[i].latency > 0) t.push_back({fc::fmt("%.0f ms", s[i].latency), acc(pal::cyan)}), t.push_back({fc::fmt("Peak %.0f ms", s[i].latencyMax), acc(pal::violet)});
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
  panel(r, "SPEED TESTS", pal::down);
  float x = r.x + 16 + textW(F_CAPS, "SPEED TESTS") + 10;
  if (N->testing) {
    Dyn turns;
    moving(), spinner(x + 6, r.y + 18, 5, acc(pal::cyan));
    x += 18 + text(x + 18, r.y + 10, F_SMALL, col(pal::dim), "Running");
  } else {
    const float w = buttonW("Run Test", B_TOOL) - 6;
    changeButton({x, r.y + 8, w, 21}, net::speedTest(*N), "Run Test", B_TOOL), x += w;
  }
  // The last result is beside that where there is room for it, and otherwise under it.
  const bool beside = r.r() - x > 226;
  float down = 0;
  if (keys.size() > 1) {
    const int cur = static_cast<int>(std::find(keys.begin(), keys.end(), key) - keys.begin()), hit = segmented(beside ? r.r() - 12 - segmentedW(names) : r.x + 12, r.y + 36, names, cur);
    if (hit >= 0) key = keys[hit], dirty(2);
    down = 12;
  }
  if (!beside && !s.empty()) down = 12, downUp(r.r() - 16, r.y + 34, s.back().down * 125000, s.back().up * 125000, F_BOLD);
  const R g{r.x + 12, r.y + 38 + down, r.w - 24, r.h - 50 - down};
  if (s.empty()) return empty(g, "", "No speed tests yet");
  if (beside) downUp(r.r() - 16, r.y + 8, s.back().down * 125000, s.back().up * 125000);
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
    tip({{fc::dayOf(v.t) + ", " + fc::clockOf(v.t), col(pal::text2), F_SMALLB}, {"\xE2\x86\x93 " + rate0(v.down * 125000), acc(pal::down)}, {"\xE2\x86\x91 " + rate0(v.up * 125000), acc(pal::up)}, {fc::fmt("Latency %.0f ms", v.latency), col(pal::dim)}});
  }
}

// ---- an access point's radios -------------------------------------------------------------------------------------
/** Every port in use on a small graph of its own. */
void eachPort(const R& r, const net::Device& d) {
  std::vector<const net::Port*> v;
  for (const net::Port& p : d.ports)
    if (p.up) v.push_back(&p);
  const R in_ = panel(r, "TRAFFIC BY PORT", pal::down, "Same time range, separate scales");
  if (v.empty()) return empty(in_, "No active ports", "");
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
  const std::string resent = fc::fmt("%.0f%% retries", a.retries);
  const Color busy = col(a.busy > 70 ? pal::warn : pal::text), twice = col(a.retries >= 15 ? pal::warn : pal::dim);
  text(r.r() - 12, r.y + 5, F_MED, busy, std::to_string(a.busy) + "%", 2);
  if (named) {
    const float bw = textW(F_BOLD, net::bandName(a.band)), w = text(r.x + 12, r.y + 8, F_BOLD, col(pal::text), fit(F_BOLD, d.name, r.w - bw - 80));
    text(r.x + 19 + w, r.y + 8, F_BOLD, acc(bandColor(a.band)), net::bandName(a.band));
    const float rw = text(r.r() - 12, r.y + 27, F_SMALL, twice, resent, 2);
    text(r.x + 12, r.y + 27, F_SMALL, col(pal::dim), fit(F_SMALL, "Channel " + std::to_string(a.channel) + ", " + fc::plural(a.clients, "client", "clients"), r.w - rw - 32));
  } else {
    const float w = text(r.x + 12, r.y + 8, F_BOLD, acc(bandColor(a.band)), net::bandName(a.band));
    text(r.x + 20 + w, r.y + 8, F_BODY, col(pal::text), fit(F_BODY, fc::fmt("Channel %d", a.channel), r.w - w - 90));
    std::vector<std::string> about;
    if (a.width) about.push_back(std::to_string(a.width) + " MHz");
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
  if (s.size() < 2) textC(g.cx(), g.y + g.h * 0.2f, F_SMALL, col(pal::dim), "No data yet", 1);
  if (const int i = readAt(g, t0, t1, s.size(), [&](size_t k) { return s[k].t; }); i >= 0)
    tip({{whenText(s[i].t, span), col(pal::text2), F_SMALLB}, {fc::fmt("Transmit %.0f%%", s[i].sending), acc(pal::down)}, {fc::fmt("Receive %.0f%%", s[i].receiving), acc(pal::up)}, {fc::fmt("Interference %.0f%%", s[i].others), col(pal::text3)}});
}
float airKeys(float right, float y) {
  float x = right;
  auto key = [&](const char* s, const Color& c) {
    const float tw = textW(F_SMALL, s);
    text(x - tw, y, F_SMALL, col(pal::dim), s);
    rfill({x - tw - 13, y + 4, 8, 8}, 2, c);
    x -= tw + 26;
  };
  key("Interference", col(pal::soft)), key("Receive", acc(pal::up)), key("Transmit", acc(pal::down));
  return x;
}

namespace {
void radios(const R& r, const net::Device& d) {
  card(r, 12, col(pal::panel), col(pal::border));
  const float w = text(r.x + 16, r.y + 10, F_CAPS, acc(pal::up), "CHANNEL UTILISATION");
  const float x = airKeys(r.r() - 16, r.y + 10);
  text(r.x + 25 + w, r.y + 10, F_SMALL, col(pal::dim), fit(F_SMALL, "Performance drops above 60%.", x - r.x - w - 34));
  if (d.radios.empty()) return empty({r.x, r.y + 30, r.w, r.h - 30}, "No radios reported", "");
  const float n = static_cast<float>(d.radios.size()), cw = (r.w - 28 - (n - 1) * 10) / n;
  for (size_t i = 0; i < d.radios.size(); i++) radioCard({r.x + 14 + i * (cw + 10), r.y + 38, cw, r.h - 52}, d, d.radios[i], kSpans[g_span], false);
}
void onAir(const R& r, const net::Device& d) {
  std::vector<const net::Client*> v;
  if (auto it = N->onDevice.find(d.mac); it != N->onDevice.end())
    for (int i : it->second) v.push_back(&N->clients[i]);
  panel(r, "CONNECTED CLIENTS", pal::teal, v.empty() ? "" : fc::plural(static_cast<long long>(v.size()), "client", "clients"));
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
  if (v.empty()) return empty(list, "No clients connected", "");
  exportButton(r.r() - 10, r.y + 18, "clients " + d.name, [&] {
    std::vector<std::string> macs;
    for (const net::Client* c : v) macs.push_back(c->mac);
    return clientRows(macs);
  });
  const int hit = t.rows(list, static_cast<int>(v.size()), 23, -1, [&](int i, const R& row0, bool) {
    const net::Client& c = *v[i];
    const R w{row0.x, row0.y, row0.w - 12, row0.h};
    t.put(w, 0, nameOf(c), col(pal::text));
    if (c.wired) return t.put(w, 1, "Wired", col(pal::dim));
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
  return factPanel(at, "WI-FI NETWORKS", pal::cyan, "", f, draw);
}

// ---- the column beside it --------------------------------------------------------------------------------------------
void side(const R& r, const net::Device& d) {
  const bool ap = d.kind == net::Kind::Ap && d.ports.size() < 6, gate = d.kind == net::Kind::Gateway;
  auto parts = [&](float y0, bool draw) {
    float y = y0;
    const std::vector<Fact> own = deviceFacts(d);
    if (!g_picked.empty()) {
      const std::string title = portsName(g_picked);
      std::vector<Tool> edit;
      if (const net::Port* p = d.port(*g_picked.begin()); p && g_picked.size() == 1) edit = {{"Edit", [mac = d.mac, idx = p->idx] { editPort(mac, idx); }, net::barred(*N, net::setting(*N, d, *p))}};
      y = factPanel({r.x, y, r.w, 0}, title, pal::cyan, g_picked.size() == 1 ? plugged(d, *g_picked.begin()).name : "", portFacts(d), draw, {}, edit) + kGap;
      const std::vector<int> ports(g_picked.begin(), g_picked.end());
      if (d.kind == net::Kind::Switch && d.online()) y = macPanel({r.x, y, r.w, 0}, d, ports, draw) + kGap;
      y = plugPanel({r.x, y, r.w, 0}, d, ports, draw) + kGap;
    }
    if (gate)
      if (const std::vector<Fact> f = lineFacts(); !f.empty()) y = factPanel({r.x, y, r.w, 0}, "INTERNET", pal::down, "", f, draw) + kGap;
    y = factPanel({r.x, y, r.w, 0}, "SETTINGS", pal::orange, "", deviceSettings(d), draw) + kGap;
    if (!d.radios.empty()) y = factPanel({r.x, y, r.w, 0}, "RADIOS", pal::up, "", radioFacts(d), draw) + kGap;
    y = factPanel({r.x, y, r.w, 0}, "DETAILS", pal::cyan, "", own, draw) + kGap;
    if (ap) y = wifiNames({r.x, y, r.w, 0}, d, draw) + kGap;
    return y;
  };
  const float need = parts(0, false), rest = std::max(190.f, r.h - need);
  const R room{r.x, r.y, r.w + 10, r.h};  // the bar stands in the margin
  pushClip(room);
  const float off = scroll(g_sideScroll, room, need + rest), y = parts(r.y - off, true);
  const R last{r.x, y, r.w, rest};
  panel(last, "RECENT EVENTS", pal::blue);
  if (link(last.r() - 16 - textW(F_SMALL, "System Log"), last.y + 10, F_SMALL, "System Log", acc(pal::cyan))) showLog({.mac = d.mac});
  happenings({last.x + 8, last.y + 32, last.w - 12, last.h - 38}, nullptr, "device " + d.mac, [&](const net::Happening& h) {
    if (h.mac == d.mac || (gate && h.kind == net::Happening::Line)) return true;
    const net::Client* c = h.mac.empty() ? nullptr : N->client(h.mac);
    return c && c->at == d.mac && h.kind != net::Happening::Line;
  }, "No recent events", "Events are recorded while the app is open.");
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
    return empty(a, "Device not found", "The console no longer lists this device.");
  }
  if (g_dev != d->mac) g_dev = d->mac, g_picked.clear(), g_sideScroll = {}, g_ports.scroll = {}, g_modules.scroll = {}, g_onAp.scroll = {};
  std::erase_if(g_picked, [&](int i) { return !d->port(i); });
  const bool ap = d->kind == net::Kind::Ap && d->ports.size() < 6, gate = d->kind == net::Kind::Gateway;

  std::vector<std::string> about = {d->model};
  if (!d->online()) {
    about.push_back(net::stateName(*d));
  } else {
    int used = 0;
    for (const net::Port& p : d->ports) used += p.up;
    if (d->state != 1) about.push_back(net::stateName(*d));
    if (ap) about.push_back(fc::plural(d->clients ? d->clients : static_cast<int>(N->onDevice.count(d->mac) ? N->onDevice.at(d->mac).size() : 0), "client", "clients"));
    else about.push_back(std::to_string(used) + " of " + std::to_string(d->ports.size()) + " ports in use");
    if (d->poeBudget > 0) about.push_back(fc::fmt("%.0f of %.0f W PoE", d->poeUsed, d->poeBudget));
    if (d->temp > -200) about.push_back(fc::fmt("%.0f \xC2\xB0""C", d->temp));
    if (d->uptime > 0) about.push_back("uptime " + fc::spanOf(d->uptime));
    if (const net::Device* up = N->device(d->upMac); up && !gate) about.push_back("uplink: " + up->name + (d->upPort ? ", port " + std::to_string(d->upPort) + "," : "") + (d->upWired && d->upSpeed ? " at " + net::speedName(d->upSpeed) : ""));
  }
  const R a = header(page, d->name, about, [&](float right, float cy) {
    const float w = segmentedW(kSpanNames), bw = buttonW("Restart", B_TOOL);
    const int hit = segmented(right - w, cy - 13, kSpanNames, g_span);
    if (hit >= 0) g_span = hit, dirty(2);
    changeButton({right - w - 10 - bw, cy - 13, bw, 26}, {net::Change::Restart, d->mac}, "Restart", B_TOOL);
    return right - w - bw - 20;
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
