// Where a client has been: its access points or switches over a day up to three months, how good the connection was,
// and each session with the access points it roamed between.
#include "../app.h"

namespace app {

namespace {
using net::Band;
using net::Session;
const std::vector<std::string> kSpans = {"24 h", "7 d", "30 d", "90 d"}, kMetrics = {"Signal", "Retries", "Experience", "Traffic"};
const std::string kLast[] = {"the last 24 hours", "the last 7 days", "the last 30 days", "the last 90 days"};
constexpr int kDays[] = {1, 7, 30, 90};
enum { Signal, Retries, Experience, Traffic };
int g_span = 1, g_metric = Signal;
bool g_side = false;   // in a narrow window: the details instead of the list
double g_picked = -1;  // which session is picked: when it began, or 0 for the one that is going on
Table g_table{0, true, {}, {}, {}};
Scroll g_sideScroll;
std::shared_ptr<const net::ClientHistory> g_history;
std::shared_ptr<const net::Sessions> g_sessions;
std::shared_ptr<const net::ConsoleLog> g_log;

/** A session as it is listed: one the console has kept, or the one that is going on. */
struct Line {
  double from = 0, to = 0;
  bool now = false, wired = false;
  std::string at, ip;  // where it was in the end, or is
  int port = 0, roams = 0, experience = -1;
  int lost = 0;        // how many of the roams aren't among the stays
  Band band = Band::None;
  double down = 0, up = 0;
  std::vector<Session::Stay> stays;
  double length() const { return to - from; }
  double key() const { return now ? 0 : from; }
};
std::vector<Line> g_lines;

uint32_t placeColor(const std::string& mac) {
  const net::Device* d = N->device(mac);
  return !d ? pal::soft : d->radios.empty() ? pal::green : airColor(mac);
}
std::string placeText(const Line& l) { return deviceName(l.at) + (l.wired && l.port ? ", port " + std::to_string(l.port) : ""); }

/** The session that is going on. Its roaming comes from the console's log, which only lists finished sessions with theirs. */
std::optional<Line> current(const std::string& mac) {
  const net::Client* c = N->client(mac);
  if (!c || !c->online || c->since <= 0) return std::nullopt;
  Line l;
  l.from = c->since, l.to = fc::unixNow(), l.now = true, l.wired = c->wired, l.at = c->at, l.ip = c->ip, l.port = c->port;
  l.roams = c->wired ? 0 : c->roams, l.experience = c->wired ? -1 : c->experience, l.band = c->band, l.down = c->downBytes, l.up = c->upBytes;
  if (c->wired) return l;
  std::vector<const net::LogEntry*> roams;
  for (const auto& e : g_log->list)
    if (e->event == "CLIENT_ROAMED" && e->t > c->since && !e->before.empty() && !e->device.empty()) roams.push_back(e.get());
  std::reverse(roams.begin(), roams.end());  // the oldest first
  const int found = static_cast<int>(roams.size());
  l.roams = std::max(l.roams, found), l.lost = l.roams - found;
  if (!found && l.lost) return l;
  double t = l.lost && found ? 0 : c->since;  // where it was before the first one that is known, it wasn't all the time
  std::string at = roams.empty() ? c->at : roams[0]->before;
  Band band = roams.empty() ? c->band : roams[0]->bandBefore;
  for (const net::LogEntry* e : roams) {
    if (t > 0) l.stays.push_back({t, e->t - t, at, band, -1});
    t = e->t, at = e->device, band = e->band;
  }
  l.stays.push_back({t, l.to - t, at, band == Band::None && at == c->at ? c->band : band, -1});
  return l;
}
void gather(const std::string& mac) {
  g_lines.clear();
  if (auto l = current(mac)) g_lines.push_back(std::move(*l));
  for (const Session& s : g_sessions->list) {
    if (!g_lines.empty() && g_lines[0].now && s.from > g_lines[0].from - 5) continue;  // it is the one that is going on
    Line l;
    l.from = s.from, l.to = s.to, l.wired = s.wired, l.at = s.at, l.ip = s.ip, l.port = s.port, l.experience = s.experience, l.down = s.down, l.up = s.up, l.stays = s.stays;
    l.roams = std::max(0, static_cast<int>(s.stays.size()) - 1);
    if (!s.stays.empty()) l.at = s.stays.back().ap, l.band = s.stays.back().band;
    if (l.band == Band::None && !l.wired)  // the console doesn't say for a short one; what it measured then does
      for (const net::ClientPoint& p : g_history->points)
        for (const net::ClientPoint::Part& a : p.parts)
          if (a.at == l.at && p.t < l.to && p.t + p.span > l.from) l.band = a.band;
    g_lines.push_back(std::move(l));
  }
}
void pickLine(double key) { g_picked = key, g_sideScroll = {}, dirty(2); }

// ---- the whole time at a glance ---------------------------------------------------------------------------------
void timeline(const R& r, const std::string& mac, bool wired, const std::vector<net::ClientHistory::Place>& places) {
  const double t1 = fc::unixNow(), t0 = t1 - kDays[g_span] * 86400.;
  const int metric = wired ? Traffic : g_metric;
  panel(r, "CONNECTION HISTORY", pal::cyan);
  float x = r.x + 16 + textW(F_CAPS, "CONNECTION HISTORY") + 14, w = 0;
  const float right = wired ? r.r() - 16 : r.r() - 12 - segmentedW(kMetrics);
  if (!wired)
    if (const int hit = segmented(right, r.y + 5, kMetrics, g_metric); hit >= 0) g_metric = hit, dirty(2);
  auto go_ = [&](const char* name, const std::function<void()>& open) {
    if (x + textW(F_SMALL, name) > right - 12) return;
    if (link(x, r.y + 10, F_SMALL, name, acc(pal::cyan), &w)) open();
    x += w + 14;
  };
  if (N->client(mac)) go_("Client Details", [&] { go(Page::Clients, mac); });
  go_("System Log", [&] { showLog({.mac = mac}); });
  go_("Traffic", [&] { go(Page::Traffic, mac); });

  const R room{r.x + 16, r.y + 44, r.w - 32, r.h - 50};
  if (pending(room, *g_history, "Connection history")) return;
  if (g_history->points.empty()) return empty(room, "No connections recorded", "The console has no record of this client from " + kLast[g_span] + ".");
  constexpr float kRow = 19;
  const size_t shown = std::min<size_t>(places.size(), 8);
  const float side_ = std::clamp(r.w * 0.17f, 96.f, 200.f), rows = shown * kRow;
  const R plot{room.x + side_, room.y, room.w - side_, room.h - rows - 34}, ribbon{plot.x, plot.b() + 10, plot.w, rows}, whole{plot.x, plot.y, plot.w, ribbon.b() - plot.y};
  auto X = [&](double t) { return static_cast<float>(plot.x + (std::clamp(t, t0, t1) - t0) / (t1 - t0) * plot.w); };

  // The session that is picked.
  for (const Line& l : g_lines)
    if (l.key() == g_picked && l.to > t0) {
      const float a = X(l.from), b = std::max(a + 2, X(l.to));
      const bool wide = b - a > 14;  // a short one would look like a stray dash with a line on top
      fill({a, whole.y - 4, b - a, whole.h + 4}, col(0xFFFFFF, wide ? 0.045f : 0.1f));
      if (wide) fill({a, whole.y - 5, b - a, 2}, acc(pal::cyan));
    }
  timeLines(whole, t0, t1);
  fill({plot.x, plot.b() - 1, plot.w, 1}, col(0xFFFFFF, 0.11f));

  Trend t;
  const bool colours = metric != Traffic && places.size() > 1;
  float most = 0;
  for (const net::ClientPoint& p : g_history->points) {
    Trend::Point o{p.t, p.span};
    double sum = 0, weight = 0, down = 0, up = 0;
    for (const net::ClientPoint::Part& a : p.parts) {
      down += a.down, up += a.up;
      const double by = metric == Retries ? a.sent : a.seconds;
      const float v = metric == Signal ? a.signal < 0 ? a.signal : Trend::kNone : metric == Retries ? a.retries : a.experience;
      if (metric != Traffic && by > 0 && (metric == Signal ? v > Trend::kNone : v >= 0)) sum += v * by, weight += by;
    }
    if (metric == Traffic) o.v = static_cast<float>(down + up), o.part = static_cast<float>(up);
    else if (weight > 0) o.v = static_cast<float>(sum / weight);
    if (colours && !p.parts.empty()) o.color = placeColor(p.parts[0].at);
    if (o.v > most) most = o.v;
    t.points.push_back(o);
  }
  t.bars = metric == Traffic;
  if (t.bars) t.color = pal::down, t.other = pal::up;
  if (t.bars && kDays[g_span] == 1) most *= 2;  // several of five minutes are drawn as one
  t.scale = scaleFor(metric == Signal ? Measure::Signal : metric == Traffic ? Measure::Bytes : Measure::Percent, metric == Experience ? 100 : most);
  scaleLines(plot, t.scale);
  int at = trend(plot, t0, t1, t);

  // Where it was: a row for each place, the fuller the longer it was there.
  float y = ribbon.y;
  for (size_t i = 0; i < shown; i++, y += kRow) {
    const uint32_t c = placeColor(places[i].at);
    dot(room.x + 4, y + kRow / 2, acc(c), 3.5f);
    textC(room.x + 14, y + kRow / 2, F_SMALL, col(pal::text3), fit(F_SMALL, deviceName(places[i].at), side_ - 24));
    rfill({plot.x, y + 3, plot.w, kRow - 6}, 3, col(0x12161F));
    for (const net::ClientPoint& p : g_history->points)
      for (const net::ClientPoint::Part& a : p.parts)
        if (a.at == places[i].at && p.t + p.span > t0) {
          const float x0 = X(p.t), x1 = X(p.t + p.span);
          fill({x0, y + 3, std::max(1.f, x1 - x0), kRow - 6}, acc(c, 0.10f + 0.80f * static_cast<float>(std::clamp(a.seconds / std::max(1.0, p.span), 0.0, 1.0))));
        }
  }
  const auto middle = [&](size_t i) { return g_history->points[i].t + g_history->points[i].span / 2; };
  if (const int low = readAt({ribbon.x, plot.b(), ribbon.w, ribbon.b() - plot.b()}, t0, t1, g_history->points.size(), middle); low >= 0) at = low;
  if (at < 0) return;
  const net::ClientPoint& p = g_history->points[at];
  fill({X(middle(at)) - 0.5f, whole.y, 1, whole.h}, col(0xFFFFFF, 0.12f));
  std::vector<TipLine> say = {{stretchText(p.t, p.span), col(pal::text2), F_SMALLB}};
  double down = 0, up = 0;
  for (size_t i = 0; i < p.parts.size(); i++) {
    const net::ClientPoint::Part& a = p.parts[i];
    down += a.down, up += a.up;
    if (i >= 4) continue;
    std::string s = deviceName(a.at);
    if (a.band != Band::None) s += std::string(", ") + net::bandName(a.band) + (a.channel ? fc::fmt(", channel %d", a.channel) + (a.width ? fc::fmt(" (%d MHz)", a.width) : "") : "");
    say.push_back({s + (p.parts.size() > 1 || a.seconds < p.span * 0.95 ? ", " + fc::spanOf(a.seconds) : ""), acc(placeColor(a.at))});
    std::string q = a.signal < 0 ? "Signal " + figure(Measure::Signal, a.signal) : "";
    if (a.retries >= 0) q += (q.empty() ? "Retries " : ", retries ") + figure(Measure::Percent, a.retries);
    if (a.experience >= 0) q += (q.empty() ? "Experience " : ", experience ") + figure(Measure::Percent, a.experience);
    if (!q.empty()) say.push_back({q, col(pal::text3)});
  }
  if (down + up > 0) say.push_back({amounts(down, up), col(pal::text3)});
  tip(say);
  if (hover(whole)) cursor(IDC_HAND);
  if (Click k; clicked(whole, &k)) {
    const double when = t0 + (k.x - whole.x) / whole.w * (t1 - t0);
    for (const Line& l : g_lines)
      if (l.from <= when && when <= l.to) return pickLine(l.key());
  }
}

// ---- each session -----------------------------------------------------------------------------------------------
enum Col { From, Length, Place, Band_, Roams, Quality, Down, Up, Addr };
const Column kCols[] = {{"Connected", 18, 0, true}, {"Duration", 13, 2, true}, {"Access Point", 22}, {"Band", 10}, {"Roams", 9, 2, true}, {"Experience", 12, 2}, {"Download", 13, 2, true}, {"Upload", 13, 2, true}, {"IP Address", 17}};
int g_by = From;
bool g_desc = true;

Rows table() {
  Rows v = {{"Connected", "Disconnected", "Duration (s)", "Connected To", "Port", "Band", "Roams", "Experience (%)", "Download (bytes)", "Upload (bytes)", "IP Address"}};
  for (const Line& l : g_lines)
    v.push_back({stamp(l.from), l.now ? "" : stamp(l.to), plain(std::floor(l.length())), deviceName(l.at), l.port ? std::to_string(l.port) : "", l.band == Band::None ? "" : net::bandName(l.band), l.wired ? "" : std::to_string(l.roams), l.experience >= 0 ? std::to_string(l.experience) : "", l.wired && !l.now ? "" : plain(std::floor(l.down)), l.wired && !l.now ? "" : plain(std::floor(l.up)), l.ip});
  return v;
}
void list(const R& r, const std::string& mac, bool wired) {
  panel(r, "SESSIONS", pal::teal, g_sessions->at ? fc::plural(static_cast<long long>(g_lines.size()), "session", "sessions") + " in " + kLast[g_span] : "", 30);
  exportButton(r.r() - 10, r.y + 18, "sessions " + nameFor(mac), table);
  std::vector<int> cols = {From, Length, Place};
  if (!wired) cols.push_back(Band_);
  if (!wired) cols.push_back(Roams);
  if (!wired && r.w > 700) cols.push_back(Quality);
  if (r.w > 580) cols.push_back(Down), cols.push_back(Up);
  if (r.w > 800) cols.push_back(Addr);
  Table& t = g_table;
  t.cols.clear(), t.sort = -1, t.desc = g_desc;
  for (size_t i = 0; i < cols.size(); i++) {
    t.cols.push_back(kCols[cols[i]]);
    if (cols[i] == Place && wired) t.cols.back().name = "Switch Port";
    if (cols[i] == g_by) t.sort = static_cast<int>(i);
  }
  if (t.head({r.x + 8, r.y + 33, r.w - 24, 24})) g_by = cols[t.sort], g_desc = t.desc, dirty(2);
  const R room{r.x + 8, r.y + 59, r.w - 12, r.h - 65};
  if (g_lines.empty() && pending(room, *g_sessions, "The list of sessions")) return;
  if (g_lines.empty()) return empty(room, "No sessions recorded", "The console has no record of this client from " + kLast[g_span] + ".");
  static std::vector<int> v;
  v.resize(g_lines.size());
  for (size_t i = 0; i < v.size(); i++) v[i] = static_cast<int>(i);
  std::stable_sort(v.begin(), v.end(), [&](int i, int k) {
    const Line &a = g_lines[i], &b = g_lines[k];
    auto cmp = [](double x, double y) { return x < y ? -1 : x > y ? 1 : 0; };
    const int c = g_by == Length ? cmp(a.length(), b.length()) : g_by == Place ? compareText(placeText(a), placeText(b)) : g_by == Band_ ? cmp(static_cast<int>(a.band), static_cast<int>(b.band)) : g_by == Roams ? cmp(a.roams, b.roams) : g_by == Quality ? cmp(a.experience, b.experience) : g_by == Down ? cmp(a.down, b.down) : g_by == Up ? cmp(a.up, b.up) : g_by == Addr ? compareText(a.ip, b.ip) : cmp(a.from, b.from);
    return g_desc ? c > 0 : c < 0;
  });
  int cur = -1;
  for (size_t i = 0; i < v.size(); i++)
    if (g_lines[v[i]].key() == g_picked) cur = static_cast<int>(i);
  static double shownAt = -1;
  constexpr float kRow = 25;
  if (cur >= 0 && shownAt != g_picked) scrollTo(t.scroll, cur * kRow, kRow + 4, room.h), shownAt = g_picked;
  const int hit = t.rows(room, static_cast<int>(v.size()), kRow, cur, [&](int i, const R& row0, bool) {
    const Line& l = g_lines[v[i]];
    const R row{row0.x, row0.y, row0.w - 12, row0.h};
    const Color ink = col(pal::text3);
    for (size_t k = 0; k < cols.size(); k++) {
      const int n = static_cast<int>(k);
      const R b = t.cell(row, n);
      switch (cols[k]) {
        case From: t.put(row, n, timeOf(l.from, false), col(i == cur ? pal::cyan : pal::text)); break;
        case Length: t.put(row, n, fc::spanOf(l.length()), ink); break;
        case Place:
          dot(b.x + 12, b.cy(), acc(placeColor(l.at)), 3.2f);
          textC(b.x + 22, b.cy(), F_BODY, col(pal::text), fit(F_BODY, placeText(l) + (l.now ? " (now)" : ""), b.w - 30));
          break;
        case Band_:
          if (l.band != Band::None) t.put(row, n, net::bandName(l.band), ink);
          break;
        case Roams:
          if (l.roams) t.put(row, n, std::to_string(l.roams), ink);
          break;
        case Quality:
          if (l.experience >= 0) t.put(row, n, std::to_string(l.experience) + "%", col(l.experience < 70 ? pal::warn : pal::text3));
          break;
        case Down:
          if (l.down > 0) t.put(row, n, amount(l.down), ink);
          break;
        case Up:
          if (l.up > 0) t.put(row, n, amount(l.up), ink);
          break;
        case Addr: t.put(row, n, l.ip, ink); break;
      }
    }
  });
  int to = !overlayOpen() ? t.keys(room, static_cast<int>(v.size()), kRow, cur) : -1;
  if (hit >= 0) to = hit, g_side = true;
  if (to >= 0) shownAt = g_lines[v[to]].key(), pickLine(shownAt);
}

// ---- the one that is picked ----------------------------------------------------------------------------------------
float session(const R& at, const Line& l, bool draw) {
  std::vector<Fact> f = {{"Connected", timeOf(l.from, false)}};
  if (!l.now) f.push_back({"Disconnected", timeOf(l.to, false)});
  f.push_back({"Duration", fc::spanOf(l.length()) + (l.now ? " so far" : "")});
  const net::Device* d = N->device(l.at);
  if (l.wired) f.push_back({"Switch Port", placeText(l), pal::text, d ? std::optional(View{Page::Device, l.at}) : std::nullopt});
  else f.push_back({l.now ? "Access Point" : "Last Access Point", placeText(l), pal::text, d ? std::optional(View{Page::Device, l.at}) : std::nullopt});
  if (l.band != Band::None) f.push_back({"Band", net::bandName(l.band)});
  if (!l.wired) f.push_back({"Roams", std::to_string(l.roams)});
  if (l.experience >= 0) f.push_back({"Experience", std::to_string(l.experience) + "%", l.experience < 70 ? pal::warn : pal::text});
  if (l.down + l.up > 0) f.push_back({"Traffic", amounts(l.down, l.up)});
  if (!l.ip.empty()) f.push_back({"IP Address", l.ip, pal::text, std::nullopt, true});
  return factPanel(at, l.now ? "CURRENT SESSION" : "SESSION", pal::teal, "", f, draw);
}
float roaming(const R& at, const Line& l, bool draw) {
  if (l.wired || (l.stays.size() < 2 && !l.lost)) return at.y - kGap;
  constexpr float kRow = 24;
  const float h = 36 + l.stays.size() * kRow + (l.lost ? 26 : 0) + 8;
  if (!draw) return at.y + h;
  const R r{at.x, at.y, at.w, h};
  panel(r, "ROAMING", pal::violet, "Newest first");
  float y = r.y + 36, tw = 0;
  for (const Session::Stay& s : l.stays) tw = std::max(tw, textW(F_SMALL, timeOf(s.t, false)) + 10);
  for (size_t i = l.stays.size(); i-- > 0;) {
    const Session::Stay& s = l.stays[i];
    const R row{r.x + 8, y, r.w - 16, kRow};
    y += kRow;
    textC(r.x + 16, row.cy(), F_SMALL, col(pal::dim), timeOf(s.t, false));
    dot(r.x + 20 + tw, row.cy(), acc(placeColor(s.ap)), 3.2f);
    const float w = textC(r.r() - 16, row.cy(), F_SMALL, col(pal::dim), fc::spanOf(s.seconds), 2);
    const std::string band = s.band == Band::None ? "" : net::bandName(s.band);
    const float bw = textW(F_SMALL, band), room = r.r() - 16 - w - 12 - (r.x + 30 + tw);
    const float nw = textC(r.x + 30 + tw, row.cy(), F_BODY, col(pal::text), fit(F_BODY, deviceName(s.ap), room - (room > 110 ? bw + 10 : 0)));
    if (room > 110) textC(r.x + 38 + tw + nw, row.cy(), F_SMALL, col(pal::dim), band);
  }
  if (l.lost) textC(r.x + 16, y + 11, F_SMALL, col(pal::dim), fit(F_SMALL, fc::plural(l.lost, "earlier roam is", "earlier roams are") + " no longer in the console's log.", r.w - 32));
  return at.y + h;
}
void side(const R& r, const std::string& mac) {
  const Line* l = nullptr;
  for (const Line& x : g_lines)
    if (x.key() == g_picked) l = &x;
  auto parts = [&](float y, bool draw) {
    y = placesPanel({r.x, y, r.w, 0}, mac, kDays[g_span], false, draw) + kGap;
    if (!l) return y - kGap;
    y = session({r.x, y, r.w, 0}, *l, draw) + kGap;
    return roaming({r.x, y, r.w, 0}, *l, draw);
  };
  const R room{r.x, r.y, r.w + 10, r.h};
  const float need = parts(0, false);
  pushClip(room);
  parts(r.y - scroll(g_sideScroll, room, need), true);
  popClip();
}
}  // namespace

float placesPanel(const R& at, const std::string& mac, int days, bool more, bool draw) {
  static std::shared_ptr<const net::ClientHistory> h;
  static std::vector<net::ClientHistory::Place> v;
  if (auto is = live->past->client(mac, days); is != h) latest(h, std::move(is)), v = h->places();
  constexpr float kRow = 24, kMost = 6;
  const size_t n = std::min<size_t>(v.size(), static_cast<size_t>(kMost));
  const float high = 36 + std::max<size_t>(1, n) * kRow + (more ? 28 : 8);
  if (!draw) return at.y + high;
  const R r{at.x, at.y, at.w, high};
  double all = 0;
  for (const auto& p : v) all += p.seconds;
  const std::string span = days == 1 ? "24 hours" : std::to_string(days) + " days";
  panel(r, "TIME CONNECTED", pal::blue, h->at && all > 0 && all < days * 86400 * 0.995 ? fc::spanOf(all) + " in the last " + span : "Last " + span);
  const R none{r.x, r.y + 34, r.w, kRow};
  if (!h->at && h->error.empty()) turning(none);
  else if (v.empty()) textC(r.cx(), none.cy(), F_BODY, col(pal::dim), fit(F_BODY, h->error.empty() ? "No connections recorded" : h->error, r.w - 32), 1);
  float y = r.y + 36;
  for (size_t i = 0; i < n; i++, y += kRow) {
    const R row{r.x + 8, y, r.w - 16, kRow};
    const float part = static_cast<float>(v[i].seconds / std::max(1.0, all)), nw = r.w * 0.42f, x = r.x + 30 + nw;
    if (hover(row)) {
      rfill(row, 5, col(pal::row));
      std::vector<TipLine> t = {{deviceName(v[i].at), col(pal::text), F_SMALLB}, {fc::spanOf(v[i].seconds), col(pal::text3)}};
      if (v[i].signal < 0) t.push_back({"Average signal " + figure(Measure::Signal, v[i].signal), col(pal::text3)});
      tip(t);
    }
    dot(r.x + 20, row.cy(), acc(placeColor(v[i].at)), 3.2f);
    textC(r.x + 30, row.cy(), F_BODY, col(pal::text), fit(F_BODY, deviceName(v[i].at), nw - 8));
    bar({x, row.cy() - 3, r.r() - 62 - x, 6}, part, acc(placeColor(v[i].at)));
    textC(r.r() - 16, row.cy(), F_BODY, col(pal::text3), part > 0 && part < 0.0095f ? "<1%" : fc::fmt("%.0f%%", part * 100), 2);
  }
  if (more && link(r.x + 16, r.b() - 25, F_SMALL, "Connection History", acc(pal::cyan))) go(Page::History, mac);
  return at.y + high;
}

void historyPage(const R& page) {
  const std::string mac = view().id;
  static std::string of;
  if (of != mac) of = mac, g_picked = -1, g_side = false, g_sideScroll = {}, g_table.scroll = {}, g_history.reset(), g_sessions.reset(), g_log.reset();
  net::Past& past = *live->past;
  const net::Client* c = N->client(mac);
  static std::vector<net::ClientHistory::Place> places;
  static std::tuple<std::string, std::shared_ptr<const net::ClientHistory>, std::shared_ptr<const net::Sessions>, std::shared_ptr<const net::ConsoleLog>, uint64_t> from;
  if (auto h = past.client(mac, kDays[g_span]); h != g_history) latest(g_history, std::move(h)), places = g_history->places();
  latest(g_sessions, past.sessions(mac, kDays[g_span]));
  const bool roamed = c && c->online && !c->wired && c->roams > 0;
  latest(g_log, roamed ? past.log({.mac = mac}, true, g_log && !g_log->list.empty() && g_log->list.back()->t > c->since) : g_log ? g_log : std::make_shared<const net::ConsoleLog>());
  if (const std::tuple is{mac, g_history, g_sessions, g_log, news}; is != from) from = is, gather(mac);
  if (g_sessions->at && !g_lines.empty() && std::none_of(g_lines.begin(), g_lines.end(), [](const Line& l) { return l.key() == g_picked; })) g_picked = g_lines[0].key();
  const bool wired = c ? c->wired : !g_lines.empty() && g_lines[0].wired;

  std::string now_ = !c || !c->online ? c && c->seen > 0 ? "Last seen " + fc::agoOf(c->seen) : "Offline" : "Connected to " + placeOf(*N, *c);
  const R a = header(page, nameFor(mac), {now_, g_sessions->at ? fc::plural(static_cast<long long>(g_lines.size()), "session", "sessions") : "", places.empty() || wired ? "" : fc::plural(static_cast<long long>(places.size()), "access point", "access points")}, [](float right, float cy) {
    const float w = segmentedW(kSpans);
    if (const int hit = segmented(right - w, cy - 13, kSpans, g_span); hit >= 0) g_span = hit, dirty(2);
    return right - w - 10;
  });
  R left = a;
  if (a.w < 900) {
    const std::vector<std::string> tabs = {"Sessions", "Details"};
    const float w = segmentedW(tabs);
    if (const int hit = segmented(a.r() - w, a.y, tabs, g_side); hit >= 0) g_side = hit != 0;
    left = {a.x, a.y + 34, a.w, a.h - 34};
    if (g_side) return side(left, mac);
  } else {
    const float sw = a.w > 1900 ? 420.f : 352.f;
    left.w = a.w - sw - kGap;
    side({left.r() + kGap, a.y, sw, a.h}, mac);
  }
  const float h = std::clamp(left.h * 0.36f, 170.f, 380.f) + std::min<size_t>(places.size(), 8) * 19;
  timeline({left.x, left.y, left.w, h}, mac, wired, places);
  list({left.x, left.y + h + kGap, left.w, left.h - h - kGap}, mac, wired);
}

}  // namespace app
