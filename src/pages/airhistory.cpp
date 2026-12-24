// How the Wi-Fi did over the last weeks: each radio with the channels it was on, every client's averages, how loud the
// access points hear each other, and which channels were changed.
#include "../app.h"

namespace app {

namespace {
using net::Band;
enum { Busy, Retries, Signal, Experience, Traffic };
const std::vector<std::string> kSpans = {"24 h", "7 d", "30 d", "60 d"}, kMetrics = {"Utilisation", "Retries", "Signal", "Experience", "Traffic"};
const std::string kLast[] = {"the last 24 hours", "the last 7 days", "the last 30 days", "the last 60 days"};
constexpr int kDays[] = {1, 7, 30, 60};
int g_span = 1, g_metric = Busy, g_part = 0;  // part: what a narrow window shows
Scroll g_leftScroll, g_changeScroll, g_pairScroll;

struct Kept_ {
  std::shared_ptr<const net::AirHistory> h;
  std::map<Band, net::AirPoint> mean;
};
std::map<std::string, Kept_> g_air;  // by access point
std::shared_ptr<const net::ChannelChanges> g_changes;

float valueOf(const net::AirPoint& p, int metric) {
  switch (metric) {
    case Busy: return p.busy >= 0 ? p.busy : Trend::kNone;
    case Retries: return p.retries >= 0 ? p.retries : Trend::kNone;
    case Signal: return p.signal < 0 ? p.signal : Trend::kNone;
    case Experience: return p.experience >= 0 ? p.experience : Trend::kNone;
    default: return static_cast<float>(p.down + p.up);
  }
}
Measure measureOf(int metric) { return metric == Signal ? Measure::Signal : metric == Traffic ? Measure::Bytes : Measure::Percent; }

// ---- the channels a radio was on --------------------------------------------------------------------------------
struct Stretch {
  double from, to;
  int channel;  // 0 if that isn't known
};
/** The newest first. */
std::vector<Stretch> channelsOf(const std::string& ap, Band b, int channel, double t0, double t1) {
  std::vector<Stretch> v;
  double end = t1;
  for (const net::ChannelChange& c : g_changes->list) {
    if (c.ap != ap || c.band != b || c.t >= end) continue;
    if (c.t <= t0) {
      if (c.to) channel = c.to;
      break;
    }
    v.push_back({c.t, end, c.to ? c.to : channel});
    end = c.t, channel = c.from;
  }
  v.push_back({t0, end, channel});
  return v;
}

// ---- one radio -----------------------------------------------------------------------------------------------------
struct Radio {
  const net::Device* d = nullptr;
  const net::Radio* r = nullptr;
  const std::vector<net::AirPoint>* v = nullptr;
  net::AirPoint mean;
};
constexpr float kLabel = 44, kStrip = 13;
R plotOf(const R& c) { return {c.x + 12 + kLabel, c.y + 34, c.w - 24 - kLabel, c.h - 34 - kStrip - 6 - 22}; }

void radio(const R& c, const Radio& o, const Scale& scale, double t0, double t1, double cross) {
  const uint32_t hue = airColor(o.d->mac);
  card(c, 10, col(0x0F131B), col(pal::border));
  const R plot = plotOf(c), strip{plot.x, plot.b() + 4, plot.w, kStrip}, whole{plot.x, plot.y, plot.w, strip.b() - plot.y};
  const auto middle = [&](size_t i) { return (*o.v)[i].t + (*o.v)[i].span / 2; };
  int at = -1;  // under the line that all the graphs share
  if (cross > 0 && o.v)
    for (size_t i = 0; i < o.v->size(); i++)
      if (at < 0 || std::fabs(middle(i) - cross) < std::fabs(middle(at) - cross)) at = static_cast<int>(i);
  const float v = valueOf(at >= 0 ? (*o.v)[at] : o.mean, g_metric);
  const std::string say = v <= Trend::kNone ? "" : figure(measureOf(g_metric), v);
  const float right = say.empty() ? c.r() - 12 : c.r() - 20 - textC(c.r() - 12, c.y + 18, F_BOLD, col(pal::text), say, 2);
  const std::string of = g_metric == Traffic ? "Total" : "Average";
  const float before = !say.empty() && at < 0 && c.w > 300 ? right - textC(right, c.y + 18, F_NOTE, col(pal::dim), of, 2) - 8 : right;
  dot(c.x + 16, c.y + 18, acc(hue));
  const float bw = textW(F_SMALL, net::bandName(o.r->band));
  const float nw = textC(c.x + 26, c.y + 18, F_BODY, col(pal::text), fit(F_BODY, o.d->name, before - c.x - 26 - bw - 8));
  textC(c.x + 33 + nw, c.y + 18, F_SMALL, acc(bandColor(o.r->band)), net::bandName(o.r->band));

  timeLines(whole, t0, t1);
  if (!o.v || o.v->empty()) return void(textC(plot.cx(), plot.cy(), F_BODY, col(pal::dim), "No data", 1));
  fill({plot.x, plot.b() - 1, plot.w, 1}, col(0xFFFFFF, 0.11f));
  Trend t;
  t.scale = scale, t.bars = g_metric == Traffic, t.color = t.bars ? pal::down : hue, t.other = t.bars ? pal::up : pal::soft;
  for (const net::AirPoint& p : *o.v) t.points.push_back({p.t, p.span, valueOf(p, g_metric), t.bars ? static_cast<float>(p.up) : g_metric == Busy ? std::max(0.f, p.others) : 0});
  scaleLines(plot, scale);
  const int hit = trend(plot, t0, t1, t);
  if (at >= 0 && hit < 0) fill({static_cast<float>(plot.x + (middle(at) - t0) / (t1 - t0) * plot.w) - 0.5f, whole.y, 1, whole.h}, col(0xFFFFFF, 0.16f));

  // Under it the channel it was on at the time.
  const std::vector<Stretch> was = channelsOf(o.d->mac, o.r->band, o.r->channel, t0, t1);
  auto X = [&](double when) { return static_cast<float>(plot.x + (when - t0) / (t1 - t0) * plot.w); };
  for (size_t i = 0; i < was.size(); i++) {
    const R s{X(was[i].from), strip.y, std::max(1.f, X(was[i].to) - X(was[i].from) - 1), strip.h};
    if (!was[i].channel) continue;
    const std::string n = std::to_string(was[i].channel);
    fill(s, acc(hue, i % 2 ? 0.16f : 0.30f));
    if (textW(F_TINY, n) + 4 <= s.w) textC(s.cx(), s.cy(), F_TINY, col(pal::text3), n, 1);
    if (hover(s)) tip({{"Channel " + n, col(pal::text), F_SMALLB}, {was[i].from <= t0 ? "Until " + (i ? timeOf(was[i].to, false) : "now") : timeOf(was[i].from, false) + " to " + (i ? timeOf(was[i].to, false) : "now"), col(pal::text3)}});
  }
  if (hit < 0) return;
  const net::AirPoint& p = (*o.v)[hit];
  std::string who = o.d->name + ", " + net::bandName(o.r->band);
  for (const Stretch& s : was)
    if (s.channel && s.from <= middle(hit) && middle(hit) < s.to) who += ", channel " + std::to_string(s.channel);
  std::vector<TipLine> l = {{stretchText(p.t, p.span), col(pal::text2), F_SMALLB}, {who, acc(hue)}};
  if (p.busy >= 0) l.push_back({"Utilisation " + figure(Measure::Percent, p.busy) + (p.others >= 0 ? ", other networks " + figure(Measure::Percent, p.others) : ""), col(pal::text3)});
  if (p.retries >= 0) l.push_back({"Retries " + figure(Measure::Percent, p.retries), col(pal::text3)});
  if (p.signal < 0) l.push_back({"Signal " + figure(Measure::Signal, p.signal) + (p.weakest < 0 ? ", weakest " + figure(Measure::Signal, p.weakest) : ""), col(pal::text3)});
  if (p.experience >= 0) l.push_back({"Experience " + figure(Measure::Percent, p.experience), col(pal::text3)});
  if (p.clients) l.push_back({fc::plural(p.clients, "client", "clients") + (p.down + p.up > 0 ? ", " + amounts(p.down, p.up) : ""), col(pal::text3)});
  tip(l);
}

// ---- all of them ---------------------------------------------------------------------------------------------------
Rows radioTable(const std::vector<Radio>& all) {
  Rows v = {{"Time", "Duration (s)", "Access Point", "Band", "Utilisation (%)", "Other Networks (%)", "Retries (%)", "Average Signal (dBm)", "Weakest Signal (dBm)", "Experience (%)", "Clients", "Download (bytes)", "Upload (bytes)"}};
  auto part = [](float x) { return x < 0 ? "" : plain(std::round(x * 100) / 100); };
  for (const Radio& o : all)
    if (o.v)
      for (const net::AirPoint& p : *o.v) v.push_back({stamp(p.t), plain(p.span), o.d->name, net::bandName(o.r->band), part(p.busy), part(p.others), part(p.retries), p.signal < 0 ? plain(std::round(p.signal)) : "", p.weakest < 0 ? plain(std::round(p.weakest)) : "", part(p.experience), std::to_string(p.clients), plain(std::floor(p.down)), plain(std::floor(p.up))});
  return v;
}
float headHeight(float w) { return w < 24 + segmentedW(kMetrics) + 10 + segmentedW(kSpans) + 36 ? 72.f : 40.f; }

void radios(const R& a, const std::vector<Radio>& all, const std::vector<int>& cells, int columns, float high) {
  card(a, 12, col(pal::panel), col(pal::border));
  const float mw = segmentedW(kMetrics), sw = segmentedW(kSpans), before = exportButton(a.r() - 10, a.y + 19, "wi-fi history", [&] { return radioTable(all); });
  const bool two = headHeight(a.w) > 50;
  if (const int hit = segmented(before - 6 - sw, a.y + 6, kSpans, g_span); hit >= 0) g_span = hit, dirty(2);
  if (const int hit = segmented(two ? a.x + 12 : before - 16 - sw - mw, a.y + (two ? 39 : 6), kMetrics, g_metric); hit >= 0) g_metric = hit, dirty(2);
  const float room = two ? before - 16 - sw - a.x - 16 : before - 26 - sw - mw - a.x - 16;
  if (textW(F_CAPS, "WI-FI HISTORY") <= room) {
    const float tw = text(a.x + 16, a.y + 10, F_CAPS, acc(pal::cyan), "WI-FI HISTORY");
    const char* also = g_metric == Busy ? "Other networks in grey" : g_metric == Signal ? "Average of the connected clients" : "";
    if (*also && textW(F_SMALL, also) + tw + 12 <= room) text(a.x + 25 + tw, a.y + 10, F_SMALL, col(pal::dim), also);
  }

  const float top = a.y + headHeight(a.w), cw = (a.w - 28 - (columns - 1) * 10) / columns;
  const net::Kept* first = nullptr;
  bool any = false;
  for (const auto& [mac, k] : g_air)
    if (any |= k.h->at > 0; !first || k.h->error.empty()) first = k.h.get();
  if (!any && first) return void(pending({a.x + 14, top, a.w - 28, a.b() - top - 10}, *first, "Wi-Fi history"));
  const double t1 = fc::unixNow(), t0 = t1 - kDays[g_span] * 86400.;
  // The same scale for all, so that they compare. Far less goes over 2.4 GHz, so amounts have one for each band.
  std::map<Band, float> most;
  for (const Radio& o : all)
    if (o.v)
      for (const net::AirPoint& p : *o.v) {
        float& m = most[g_metric == Traffic ? o.r->band : Band::None];
        m = std::max(m, valueOf(p, g_metric));
      }
  auto scaleOf = [&](Band b) {
    if (g_metric == Experience) return scaleFor(Measure::Percent, 100);
    if (g_metric != Traffic) return scaleFor(measureOf(g_metric), most[Band::None]);
    return scaleFor(Measure::Bytes, most[b] * (kDays[g_span] > 1 ? 1.f : cw < 360 ? 3.f : 2.f));  // some of five minutes are drawn as one
  };
  auto place = [&](size_t i) { return R{a.x + 14 + (i % columns) * (cw + 10), top + (i / columns) * (high + 10), cw, high}; };
  double cross = 0;
  for (size_t i = 0; i < cells.size(); i++)
    if (const R p = plotOf(place(i)); cells[i] >= 0 && hover(p)) cross = t0 + (in.mx - p.x) / p.w * (t1 - t0);
  for (size_t i = 0; i < cells.size(); i++)
    if (cells[i] >= 0) radio(place(i), all[cells[i]], scaleOf(all[cells[i]].r->band), t0, t1, cross);
}

// ---- its clients ---------------------------------------------------------------------------------------------------
enum Col { Name, Ap, Band_, Sig, Ret, Exp, Roams, Std, Share };
const Column kCols[] = {{"Client", 25}, {"Access Point", 17}, {"Band", 9}, {"Signal", 11, 2, true}, {"Retries", 10, 2, true}, {"Experience", 11, 2}, {"Roams", 9, 2, true}, {"Standard", 12}, {"Traffic Share", 13, 2, true}};
int g_by = Ret;
bool g_desc = true;
Table g_table;

Rows clientTable(const std::vector<net::WifiClients::Row>& all) {
  Rows v = {{"Client", "MAC Address", "Access Point", "Band", "Channel", "Channel Width (MHz)", "Average Signal (dBm)", "Retries (%)", "Experience (%)", "Roams", "Standard", "Traffic Share (%)"}};
  for (const auto& c : all) v.push_back({nameFor(c.mac), c.mac, c.ap.empty() ? "" : deviceName(c.ap), c.band == Band::None ? "" : net::bandName(c.band), c.channel ? std::to_string(c.channel) : "", c.width ? std::to_string(c.width) : "", c.signal ? std::to_string(c.signal) : "", c.retries >= 0 ? plain(std::round(c.retries * 100) / 100) : "", c.experience >= 0 ? std::to_string(c.experience) : "", std::to_string(c.roams), c.standard, plain(std::round(c.share * 100) / 100)});
  return v;
}
void clients(const R& r) {
  static std::shared_ptr<const net::WifiClients> w;
  static std::vector<net::WifiClients::Row> v;
  static std::pair<int, bool> sorted;
  if (auto is = live->past->wifiClients(kDays[g_span]); is != w) latest(w, std::move(is)), v = w->list, sorted = {-1, false};
  panel(r, "CLIENTS", pal::blue, w->at ? fc::plural(static_cast<long long>(v.size()), "client", "clients") + " in " + kLast[g_span] : "", 30);
  exportButton(r.r() - 10, r.y + 18, "wi-fi clients", [&] { return clientTable(v); });
  std::vector<int> cols = {Name, Ap};
  if (r.w > 560) cols.push_back(Band_);
  for (int c : {Sig, Ret, Exp}) cols.push_back(c);
  if (r.w > 660) cols.push_back(Roams);
  if (r.w > 860) cols.push_back(Std);
  if (r.w > 760) cols.push_back(Share);
  Table& t = g_table;
  t.cols.clear(), t.sort = -1, t.desc = g_desc;
  for (size_t i = 0; i < cols.size(); i++) {
    t.cols.push_back(kCols[cols[i]]);
    if (cols[i] == g_by) t.sort = static_cast<int>(i);
  }
  if (t.head({r.x + 8, r.y + 33, r.w - 24, 24})) g_by = cols[t.sort], g_desc = t.desc, dirty(2);
  const R room{r.x + 8, r.y + 59, r.w - 12, r.h - 65};
  if (pending(room, *w, "The list of clients")) return;
  if (v.empty()) return empty(room, "No clients recorded", "");
  if (sorted != std::pair{g_by, g_desc}) {
    sorted = {g_by, g_desc};
    std::stable_sort(v.begin(), v.end(), [](const auto& a, const auto& b) {
      auto cmp = [](double x, double y) { return x < y ? -1 : x > y ? 1 : 0; };
      const int c = g_by == Name ? compareText(nameFor(a.mac), nameFor(b.mac)) : g_by == Ap ? compareText(deviceName(a.ap), deviceName(b.ap)) : g_by == Band_ ? cmp(static_cast<int>(a.band), static_cast<int>(b.band)) : g_by == Sig ? cmp(a.signal ? a.signal : -200, b.signal ? b.signal : -200) : g_by == Ret ? cmp(a.retries, b.retries) : g_by == Exp ? cmp(a.experience, b.experience) : g_by == Roams ? cmp(a.roams, b.roams) : g_by == Std ? compareText(a.standard, b.standard) : cmp(a.share, b.share);
      return g_desc ? c > 0 : c < 0;
    });
  }
  const int hit = t.rows(room, static_cast<int>(v.size()), 24, -1, [&](int i, const R& row0, bool) {
    const auto& c = v[i];
    const R row{row0.x, row0.y, row0.w - 12, row0.h};
    const Color ink = col(pal::text3);
    for (size_t k = 0; k < cols.size(); k++) {
      const int n = static_cast<int>(k);
      const R b = t.cell(row, n);
      switch (cols[k]) {
        case Name: t.put(row, n, nameFor(c.mac), col(pal::text)); break;
        case Ap:
          if (c.ap.empty()) break;
          dot(b.x + 12, b.cy(), acc(airColor(c.ap)), 3.2f);
          textC(b.x + 22, b.cy(), F_BODY, ink, fit(F_BODY, deviceName(c.ap), b.w - 30));
          break;
        case Band_:
          if (c.band != Band::None) t.put(row, n, net::bandName(c.band), ink);
          break;
        case Sig:
          if (c.signal) t.put(row, n, dbm(c.signal), col(c.signal <= -80 ? pal::warn : pal::text3));
          break;
        case Ret:
          if (c.retries >= 0) t.put(row, n, figure(Measure::Percent, c.retries), col(c.retries >= 25 ? pal::warn : pal::text3));
          break;
        case Exp:
          if (c.experience >= 0) t.put(row, n, std::to_string(c.experience) + "%", col(c.experience < 70 ? pal::warn : pal::text3));
          break;
        case Roams:
          if (c.roams) t.put(row, n, withCommas(c.roams), ink);
          break;
        case Std: t.put(row, n, c.standard, ink); break;
        case Share:
          if (c.share > 0) t.put(row, n, c.share < 0.1f ? "<0.1%" : figure(Measure::Percent, c.share), ink);
          break;
      }
    }
  });
  if (hit >= 0) go(Page::History, v[hit].mac);
}

// ---- how loud the access points hear each other -----------------------------------------------------------------------
struct Pair {
  const net::Device *a, *b;
  std::map<Band, int> signal;  // the louder of the two ways
  int best = -200;
};
float pairs(const R& at, const std::vector<const net::Device*>& aps, bool draw) {
  if (aps.size() < 2) return at.y - kGap;
  static std::shared_ptr<const net::Ears> ears;
  std::vector<std::string> macs;
  for (const net::Device* d : aps) macs.push_back(d->mac);
  latest(ears, live->past->ears(macs));
  std::vector<Pair> v;
  std::set<Band> bands;
  for (size_t i = 0; i < aps.size(); i++)
    for (size_t k = i + 1; k < aps.size(); k++) {
      Pair p{aps[i], aps[k], {}, -200};
      for (Band b : {Band::G2, Band::G5, Band::G6}) {
        const net::Ears::Ear *x = ears->find(p.a->mac, p.b->mac, b), *y = ears->find(p.b->mac, p.a->mac, b);
        if (!x && !y) continue;
        p.signal[b] = std::max(x ? x->signal : -200, y ? y->signal : -200), p.best = std::max(p.best, p.signal[b]), bands.insert(b);
      }
      v.push_back(p);
    }
  std::stable_sort(v.begin(), v.end(), [](const Pair& x, const Pair& y) { return x.best > y.best; });
  constexpr float kRow = 24;
  const float h = 56 + std::min<size_t>(v.size(), 8) * kRow + 8;
  if (!draw) return at.y + h;
  const R r{at.x, at.y, at.w, h};
  panel(r, "ACCESS POINT SIGNAL", pal::teal, "Between access points");
  const R room{r.x, r.y + 56, r.w, r.h - 62};
  if (pending({room.x, room.y - 16, room.w, room.h + 14}, *ears, "The signal between access points")) return at.y + h;
  if (bands.empty()) return empty({room.x, room.y - 16, room.w, room.h + 14}, "The access points don't hear each other", ""), at.y + h;
  const float bw = 66, right = r.r() - 16;
  float x = right;
  for (auto b = bands.rbegin(); b != bands.rend(); ++b, x -= bw) text(x, r.y + 36, F_NOTE, col(pal::dim), net::bandName(*b), 2);
  const float names = x - r.x - 24;
  pushClip(room);
  float y = room.y - scroll(g_pairScroll, room, v.size() * kRow);
  for (const Pair& p : v) {
    const R row{r.x + 8, y, r.w - 16, kRow};
    y += kRow;
    if (row.b() < room.y || row.y > room.b()) continue;
    const bool hov = hover(row);
    if (hov) rfill(row, 5, col(pal::row));
    const float half = (names - 20) / 2;
    dot(r.x + 20, row.cy(), acc(airColor(p.a->mac)), 3.2f);
    const float w = textC(r.x + 29, row.cy(), F_BODY, col(pal::text), fit(F_BODY, p.a->name, half));
    dot(r.x + 29 + w + 14, row.cy(), acc(airColor(p.b->mac)), 3.2f);
    textC(r.x + 29 + w + 23, row.cy(), F_BODY, col(pal::text), fit(F_BODY, p.b->name, names - w - 34));
    x = right;
    for (auto b = bands.rbegin(); b != bands.rend(); ++b, x -= bw) {
      const auto it = p.signal.find(*b);
      textC(x, row.cy(), F_BODY, it == p.signal.end() ? col(pal::faint) : col(pal::text3), it == p.signal.end() ? "\xE2\x80\x93" : dbm(it->second), 2);
    }
    if (!hov) continue;
    std::vector<TipLine> l = {{p.a->name + " and " + p.b->name, col(pal::text), F_SMALLB}};
    for (Band b : bands) {
      const net::Ears::Ear *m = ears->find(p.a->mac, p.b->mac, b), *n = ears->find(p.b->mac, p.a->mac, b);
      if (m) l.push_back({fc::fmt("%s: %s hears %s", net::bandName(b), p.a->name.c_str(), dbm(m->signal).c_str()), col(pal::text3)});
      if (n) l.push_back({fc::fmt("%s: %s hears %s", net::bandName(b), p.b->name.c_str(), dbm(n->signal).c_str()), col(pal::text3)});
      const net::Radio *f = nullptr, *g = nullptr;
      for (const net::Radio& q : p.a->radios)
        if (q.band == b && q.channel) f = &q;
      for (const net::Radio& q : p.b->radios)
        if (q.band == b && q.channel) g = &q;
      if (!f || !g) continue;
      const auto [f0, f1] = net::spanOf(b, f->channel, f->width);
      const auto [g0, g1] = net::spanOf(b, g->channel, g->width);
      if (f0 < g1 && g0 < f1) l.push_back({fc::fmt("Their %s channels overlap, so they share the air time.", net::bandName(b)), acc(pal::warn)});
    }
    tip(l);
  }
  popClip();
  return at.y + h;
}

// ---- changes of channels ---------------------------------------------------------------------------------------------
Rows changeTable() {
  Rows v = {{"Time", "Access Point", "Band", "Previous Channel", "Channel", "Changed By"}};
  for (const net::ChannelChange& c : g_changes->list) v.push_back({stamp(c.t), deviceName(c.ap), net::bandName(c.band), c.from ? std::to_string(c.from) : "", c.to ? std::to_string(c.to) : "", c.who.empty() ? "Channel AI" : c.who});
  return v;
}
void changes(const R& r) {
  const auto& list = g_changes->list;
  struct Line {
    std::string day;  // a heading
    const net::ChannelChange* c = nullptr;
  };
  static std::vector<Line> lines;
  static std::pair<std::shared_ptr<const net::ChannelChanges>, std::string> from;  // the lines point into it
  if (const std::pair is{g_changes, fc::dayOf(fc::unixNow() - 86400 * 2)}; is != from) {
    from = is, lines.clear();
    std::string day;
    for (const net::ChannelChange& c : list) {
      if (std::string d = fc::dayOf(c.t); d != day) lines.push_back({day = std::move(d)});
      lines.push_back({"", &c});
    }
  }
  const double back = list.empty() ? 0 : fc::unixNow() - list.back().t;
  panel(r, "CHANNEL CHANGES", pal::orange, g_changes->listed && !list.empty() ? std::to_string(list.size()) + " in " + fc::plural(static_cast<long long>(std::ceil(back / 86400)), "day", "days") : "", 30);
  if (!list.empty()) exportButton(r.r() - 10, r.y + 18, "channel changes", changeTable);
  const R room{r.x, r.y + 36, r.w - 4, r.h - 44};
  if (list.empty() && pending(room, *g_changes, "The list of channel changes")) return;
  if (list.empty()) return empty(room, "No channel changes", "");
  constexpr float kRow = 23;
  pushClip(room);
  float y = room.y - scroll(g_changeScroll, room, lines.size() * kRow);
  for (const Line& l : lines) {
    const R row{r.x + 8, y, r.w - 20, kRow};
    y += kRow;
    if (row.b() < room.y || row.y > room.b()) continue;
    if (!l.c) {
      textC(r.x + 16, row.cy() + 2, F_SMALLB, col(pal::soft), l.day);
      continue;
    }
    const net::ChannelChange& c = *l.c;
    if (hover(row)) rfill(row, 5, col(pal::row)), tip({{deviceName(c.ap) + ", " + net::bandName(c.band), col(pal::text), F_SMALLB}, {timeOf(c.t), col(pal::text3)}, {"Changed by " + (c.who.empty() ? "Channel AI" : c.who), col(pal::text3)}});
    const float tw = 46;
    textC(r.x + 16, row.cy(), F_SMALL, col(pal::dim), fc::clockOf(c.t));
    dot(r.x + 20 + tw, row.cy(), acc(airColor(c.ap)), 3.2f);
    const std::string way = c.to ? (c.from ? std::to_string(c.from) + " \xE2\x86\x92 " : "") + std::to_string(c.to) : "";
    const float w = std::max(74.f, textC(row.r() - 6, row.cy(), F_BODY, col(pal::text), way, 2)), bw = textW(F_SMALL, net::bandName(c.band)), end = row.r() - 18 - w;
    const float nw = textC(r.x + 30 + tw, row.cy(), F_BODY, col(pal::text3), fit(F_BODY, deviceName(c.ap), end - r.x - 30 - tw - bw - 10));
    textC(r.x + 38 + tw + nw, row.cy(), F_SMALL, col(pal::dim), net::bandName(c.band) + (c.who.empty() ? "" : ", " + c.who));
  }
  popClip();
}
}  // namespace

void airHistoryView(const R& a) {
  net::Past& past = *live->past;
  latest(g_changes, past.channels());
  std::vector<Radio> all;
  std::vector<const net::Device*> aps;
  std::set<Band> bands;
  std::set<std::string> there;
  for (const net::Device& d : N->devices) {
    if (d.radios.empty()) continue;
    aps.push_back(&d), there.insert(d.mac);
    Kept_& k = g_air[d.mac];
    if (auto h = past.air(d.mac, kDays[g_span]); h != k.h) {
      latest(k.h, std::move(h)), k.mean.clear();
      for (const auto& [b, v] : k.h->radios) k.mean[b] = net::average(v);
    }
    const auto first = static_cast<std::ptrdiff_t>(all.size());
    for (const net::Radio& r : d.radios) {
      if (r.band == Band::None) continue;
      const auto it = k.h->radios.find(r.band);
      all.push_back({&d, &r, it == k.h->radios.end() ? nullptr : &it->second, it == k.h->radios.end() ? net::AirPoint{} : k.mean[r.band]});
      bands.insert(r.band);
    }
    std::stable_sort(all.begin() + first, all.end(), [](const Radio& p, const Radio& q) { return p.r->band < q.r->band; });
  }
  std::erase_if(g_air, [&](const auto& k) { return !there.count(k.first); });

  R left = a, right{};
  if (a.w < 900) {
    const std::vector<std::string> tabs = {"Radios", "Clients", "Channel Changes"};
    const float w = segmentedW(tabs);
    if (const int hit = segmented(a.r() - w, a.y, tabs, g_part); hit >= 0) g_part = hit, dirty(2);
    left = {a.x, a.y + 34, a.w, a.h - 34};
    if (g_part == 1) return clients(left);
    if (g_part == 2) right = left;
  } else {
    const float sw = a.w > 1900 ? 420.f : 352.f;
    left.w = a.w - sw - kGap, right = {left.r() + kGap, a.y, sw, a.h};
  }
  if (right.w > 0) {
    const float y = pairs(right, aps, true) + kGap;
    changes({right.x, y, right.w, std::max(120.f, right.b() - y)});
    if (a.w < 900) return;
  }
  // One column for each access point and one row for each band while they fit, or else as they come.
  std::vector<int> cells;
  int n = static_cast<int>(aps.size());
  const float inner = left.w - 28;
  if (n > 0 && (inner + 10) / n - 10 >= 250 && bands.size() > 1) {
    for (Band b : bands)
      for (const net::Device* d : aps) {
        int it = -1;
        for (size_t i = 0; i < all.size(); i++)
          if (all[i].d == d && all[i].r->band == b) it = static_cast<int>(i);
        cells.push_back(it);
      }
  } else {
    for (size_t i = 0; i < all.size(); i++) cells.push_back(static_cast<int>(i));
    n = std::clamp(static_cast<int>((inner + 10) / 300), 1, std::max(1, static_cast<int>(cells.size())));
  }
  const int rows = std::max(1, (static_cast<int>(cells.size()) + n - 1) / n);
  const bool alone = a.w < 900;
  const float head = headHeight(left.w), high = std::clamp((left.h * (alone ? 1.f : 0.62f) - head - 6) / rows - 10, 150.f, 250.f), airH = head + rows * (high + 10) + 4;
  const float table = alone ? 0 : std::max(240.f, left.h - airH - kGap), need = airH + (alone ? 0 : kGap + table);
  const R room{left.x, left.y, left.w + 8, left.h};
  pushClip(room);
  const float y = left.y - scroll(g_leftScroll, room, need);
  radios({left.x, y, left.w, airH}, all, cells, n, high);
  if (!alone) clients({left.x, y + airH + kGap, left.w, table});
  popClip();
}

}  // namespace app
