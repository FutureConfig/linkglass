// How much went over each internet connection, by day and by month.
#include "../app.h"

namespace app {

namespace {
using net::LineUsage;
std::string g_line;     // which connection, or all of them
double g_month = 0;     // when the month begins that is picked; 0 for the current one
bool g_side = false;
Table g_table{0, true, {}, {}, {}};
Scroll g_sideScroll;

std::string lineName(const std::string& key) {
  for (const net::Wan& w : N->wans)
    if (w.key == key) return w.name;
  return key;
}
std::string monthName(const LineUsage::Month& m) {
  static const char* const names[] = {"January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"};
  return std::string(names[std::clamp(m.month, 1, 12) - 1]) + " " + std::to_string(m.year);
}
/** What of a month there are figures for, in days. */
double daysOf(const LineUsage::Month& m) { return std::max(0.04, (std::min(m.to, fc::unixNow()) - std::max(m.from, m.since)) / 86400); }
/** The console began to keep figures only after the month had begun. */
bool partial(const LineUsage::Month& m) { return m.since > m.from + 86400; }

struct Row {
  std::string key;
  const LineUsage::Month* m;
  double topDown = 0, topUp = 0, latency = 0, availability = -1;
};
std::vector<Row> rowsOf(const LineUsage& u) {
  std::vector<Row> v;
  for (const auto& [key, months] : u.lines) {
    if (!g_line.empty() && key != g_line) continue;
    for (const LineUsage::Month& m : months) {
      Row r{key, &m};
      double late = 0, there = 0, heard = 0, kept = 0;
      for (const LineUsage::Day& d : m.days) {
        r.topDown = std::max(r.topDown, d.topDown), r.topUp = std::max(r.topUp, d.topUp);
        if (d.latency > 0) late += d.latency, heard++;
        if (d.availability >= 0) there += d.availability, kept++;
      }
      if (heard > 0) r.latency = late / heard;
      if (kept > 0) r.availability = there / kept;
      v.push_back(r);
    }
  }
  return v;
}
std::string percentText(double v) { return v < 0 ? "" : fc::fmt(v >= 99.995 ? "%.0f%%" : "%.2f%%", v); }

/** A month by its days. */
void graph(const R& r, const LineUsage& u, const LineUsage::Month* m) {
  std::vector<std::string> keys = {""}, names = {"All"};
  const float each = std::max(40.f, (r.w - 210) / static_cast<float>(u.lines.size()) - 22);  // a name of the user's own can be long
  for (const auto& [key, months] : u.lines) keys.push_back(key), names.push_back(fit(F_SMALL, lineName(key), each));
  float right = exportButton(r.r() - 10, r.y + 18, "data usage", [&] {
    Rows o = {{"Date", "Connection", "Download (bytes)", "Upload (bytes)", "Peak Download (Mbps)", "Peak Upload (Mbps)", "Latency (ms)", "Availability (%)"}};
    for (const auto& [key, months] : u.lines)
      if (g_line.empty() || key == g_line)
        for (const LineUsage::Month& x : months)
          for (const LineUsage::Day& d : x.days) o.push_back({stamp(d.from + 43200).substr(0, 10), lineName(key), plain(std::floor(d.down)), plain(std::floor(d.up)), plain(std::round(d.topDown * 8e-4) / 100), plain(std::round(d.topUp * 8e-4) / 100), d.latency > 0 ? plain(std::round(d.latency * 10) / 10) : "", d.availability >= 0 ? plain(std::round(d.availability * 1000) / 1000) : ""});
    return o;
  }) - 6;
  if (names.size() > 2) {
    const float w = segmentedW(names);
    int cur = 0;
    for (size_t i = 0; i < keys.size(); i++)
      if (keys[i] == g_line) cur = static_cast<int>(i);
    if (const int hit = segmented(right - w, r.y + 5, names, cur); hit >= 0) g_line = keys[hit], dirty(2);
    right -= w + 10;
  }
  const float tw = text(r.x + 16, r.y + 10, F_CAPS, acc(pal::down), "DATA USAGE");
  if (!m) return;
  std::map<double, LineUsage::Day> days;  // all connections together
  double since = 0;
  for (const auto& [key, months] : u.lines) {
    if (!g_line.empty() && key != g_line) continue;
    for (const LineUsage::Month& x : months) {
      if (x.from != m->from) continue;
      since = since ? std::min(since, x.since) : x.since;
      for (const LineUsage::Day& d : x.days) {
        LineUsage::Day& o = days[d.from];
        o.from = d.from, o.to = d.to, o.down += d.down, o.up += d.up, o.topDown = std::max(o.topDown, d.topDown), o.topUp = std::max(o.topUp, d.topUp), o.latency = std::max(o.latency, d.latency);
        o.availability = o.availability < 0 ? d.availability : d.availability < 0 ? o.availability : std::min(o.availability, d.availability);
      }
    }
  }
  std::string sub = monthName(*m) + (g_line.empty() || names.size() < 3 ? "" : ", " + lineName(g_line));
  if (since > m->from + 86400) sub += ". Figures begin on " + shortDay(since) + ".";
  double down = 0, up = 0;
  for (const auto& [from, d] : days) down += d.down, up += d.up;
  const std::string got = "\xE2\x86\x93 " + amount(down), sent = "\xE2\x86\x91 " + amount(up);
  const float room = right - r.x - 35 - tw, sums = textW(F_SMALLB, got) + textW(F_SMALLB, sent) + 26;
  float x = r.x + 25 + tw;
  x += text(x, r.y + 10, F_SMALL, col(pal::dim), fit(F_SMALL, sub, room > sums + 120 ? room - sums : room)) + 14;
  if (x + sums - 14 < right) text(x + 12 + text(x, r.y + 10, F_SMALLB, acc(pal::down), got), r.y + 10, F_SMALLB, acc(pal::up), sent);
  const R plot{r.x + 16 + 54, r.y + 44, r.w - 32 - 54, r.h - 44 - 30};
  double most = 0;
  Trend t;
  t.bars = true, t.color = pal::down, t.other = pal::up;
  for (const auto& [from, d] : days) t.points.push_back({d.from, d.to - d.from, static_cast<float>(d.down + d.up), static_cast<float>(d.up)}), most = std::max(most, d.down + d.up);
  t.scale = scaleFor(Measure::Bytes, static_cast<float>(most));
  timeLines(plot, m->from, m->to);
  scaleLines(plot, t.scale);
  if (const int i = trend(plot, m->from, m->to, t); i >= 0) {
    auto it = days.begin();
    std::advance(it, i);
    const LineUsage::Day& d = it->second;
    std::vector<TipLine> l = {{fc::dayOf(d.from + 43200), col(pal::text2), F_SMALLB}, {"\xE2\x86\x93 " + amount(d.down), acc(pal::down)}, {"\xE2\x86\x91 " + amount(d.up), acc(pal::up)}};
    if (d.topDown + d.topUp > 0) l.push_back({"Peak \xE2\x86\x93 " + rate0(d.topDown) + "  \xE2\x86\x91 " + rate0(d.topUp), col(pal::text3)});
    if (d.latency > 0) l.push_back({fc::fmt("Latency %.0f ms", d.latency), col(pal::text3)});
    if (d.availability >= 0) l.push_back({"Availability " + percentText(d.availability), col(d.availability < 99.9 ? pal::warn : pal::text3)});
    tip(l);
  }
}

enum Col { Month, Conn, Down, Up, Total, Daily, TopDown, TopUp, Late, There };
const Column kCols[] = {{"Month", 20, 0, true}, {"Connection", 17}, {"Download", 13, 2, true}, {"Upload", 13, 2, true}, {"Total", 13, 2, true}, {"Daily Average", 14, 2, true}, {"Peak Down", 13, 2, true}, {"Peak Up", 13, 2, true}, {"Latency", 11, 2, true}, {"Availability", 13, 2, true}};
void months(const R& r, const LineUsage& u, const LineUsage::Month* on) {
  static int by = Month;
  static bool desc = true;
  std::vector<Row> v = rowsOf(u);
  panel(r, "MONTHS", pal::teal, "Click to show a month");
  std::vector<int> cols = {Month};
  if (u.lines.size() > 1) cols.push_back(Conn);
  for (int c : {Down, Up, Total}) cols.push_back(c);
  if (r.w > 720) cols.push_back(Daily);
  if (r.w > 900) cols.push_back(TopDown), cols.push_back(TopUp);
  if (r.w > 1080) cols.push_back(Late);
  if (r.w > 800) cols.push_back(There);
  Table& t = g_table;
  t.cols.clear(), t.sort = -1, t.desc = desc;
  for (size_t i = 0; i < cols.size(); i++) {
    t.cols.push_back(kCols[cols[i]]);
    if (cols[i] == by) t.sort = static_cast<int>(i);
  }
  if (t.head({r.x + 8, r.y + 33, r.w - 24, 24})) by = cols[t.sort], desc = t.desc, dirty(2);
  std::stable_sort(v.begin(), v.end(), [](const Row& a, const Row& b) {
    auto value = [](const Row& x) { return by == Month ? x.m->from : by == Down ? x.m->down : by == Up ? x.m->up : by == Total ? x.m->all() : by == Daily ? x.m->all() / daysOf(*x.m) : by == TopDown ? x.topDown : by == TopUp ? x.topUp : by == Late ? x.latency : x.availability; };
    if (by == Conn) return desc ? lineName(a.key) > lineName(b.key) : lineName(a.key) < lineName(b.key);
    return desc ? value(a) > value(b) : value(a) < value(b);
  });
  const R body{r.x + 8, r.y + 59, r.w - 12, r.h - 65};
  const int hit = t.rows(body, static_cast<int>(v.size()), 26, -1, [&](int i, const R& row0, bool hov) {
    const Row& x = v[i];
    const bool cur = on && x.m->from == on->from;
    if (cur) rfill(row0, 5, acc(pal::cyan, 0.09f));
    const R row{row0.x, row0.y, row0.w - 12, row0.h};
    const Color ink = col(pal::text3);
    for (size_t k = 0; k < cols.size(); k++) {
      const int n = static_cast<int>(k);
      switch (cols[k]) {
        case Month: t.put(row, n, monthName(*x.m), cur ? acc(pal::cyan) : col(pal::text)); break;
        case Conn: t.put(row, n, lineName(x.key), ink); break;
        case Down: t.put(row, n, amount(x.m->down), ink); break;
        case Up: t.put(row, n, amount(x.m->up), ink); break;
        case Total: t.put(row, n, amount(x.m->all()), col(pal::text)); break;
        case Daily: t.put(row, n, amount(x.m->all() / daysOf(*x.m)), ink); break;
        case TopDown: t.put(row, n, rate0(x.topDown), ink); break;
        case TopUp: t.put(row, n, rate0(x.topUp), ink); break;
        case Late:
          if (x.latency > 0) t.put(row, n, fc::fmt("%.0f ms", x.latency), ink);
          break;
        case There: t.put(row, n, percentText(x.availability), col(x.availability >= 0 && x.availability < 99.9 ? pal::warn : pal::text3)); break;
      }
    }
    if (hov && partial(*x.m)) tip("Figures begin on " + shortDay(x.m->since));
  });
  if (hit >= 0) g_month = v[hit].m->from, dirty(2);
}
/** The month so far, for each connection. */
void side(const R& r, const LineUsage& u) {
  const double now_ = fc::unixNow();
  auto parts = [&](float y, bool draw) {
    for (const auto& [key, months] : u.lines) {
      if (months.empty() || (!g_line.empty() && key != g_line)) continue;
      const LineUsage::Month& m = months.back();
      const LineUsage::Month* before = months.size() > 1 ? &months[months.size() - 2] : nullptr;
      const bool going = m.to > now_;
      std::vector<Fact> f = {{"Download", amount(m.down)}, {"Upload", amount(m.up)}, {"Total", amount(m.all())}, {"Daily Average", amount(m.all() / daysOf(m))}};
      if (going && !partial(m) && now_ - m.from > 3 * 86400) f.push_back({"Projected Total", amount(m.all() * (m.to - m.from) / (now_ - m.from))});
      if (before) f.push_back({"Previous Month", amount(before->all()) + (partial(*before) ? ", since " + shortDay(before->since) : "")});
      y = factPanel({r.x, y, r.w, 0}, fc::upper(lineName(key)), pal::down, going ? "This month" : monthName(m), f, draw) + kGap;
    }
    return y - kGap;
  };
  const R room{r.x, r.y, r.w + 10, r.h};
  const float need = parts(0, false);
  pushClip(room);
  parts(r.y - scroll(g_sideScroll, room, need), true);
  popClip();
}
}  // namespace

void dataUsageView(const R& a) {
  static std::shared_ptr<const LineUsage> u;
  latest(u, live->past->lines());
  if (!u->at || u->lines.empty()) {
    card(a, 12, col(pal::panel), col(pal::border));
    if (!pending(a, *u, "Data usage")) empty(a, "No data usage recorded", "The console has no figures for your internet connections.");
    return;
  }
  if (!g_line.empty() && !u->lines.count(g_line)) g_line.clear();
  const LineUsage::Month* m = nullptr;  // the one that is picked, or else the latest
  for (const auto& [key, months] : u->lines)
    for (const LineUsage::Month& x : months)
      if ((g_line.empty() || key == g_line) && (g_month ? x.from == g_month : !m || x.from > m->from)) m = &x;
  R left = a;
  if (a.w < 900) {
    const std::vector<std::string> tabs = {"Months", "This Month"};
    const float w = segmentedW(tabs);
    if (const int hit = segmented(a.r() - w, a.y, tabs, g_side); hit >= 0) g_side = hit != 0;
    left = {a.x, a.y + 34, a.w, a.h - 34};
    if (g_side) return side(left, *u);
  } else {
    const float sw = a.w > 1900 ? 420.f : 352.f;
    left.w = a.w - sw - kGap;
    side({left.r() + kGap, a.y, sw, a.h}, *u);
  }
  const float h = std::clamp(left.h * 0.45f, 190.f, 460.f);
  const R top{left.x, left.y, left.w, h};
  card(top, 12, col(pal::panel), col(pal::border));
  graph(top, *u, m);
  months({left.x, left.y + h + kGap, left.w, left.h - h - kGap}, *u, m);
}

}  // namespace app
