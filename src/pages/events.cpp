// What happened: everything the app noticed, and what the console reported about the line and failed joins.
#include "../app.h"

namespace app {

namespace {
int g_which = 0;  // everything, trouble, internet, devices, clients, changes
bool g_side = false;
TextField g_filter;
Scroll g_scroll, g_rightScroll;

struct Line {
  double t = 0;
  int group = 0;   // 2 internet, 3 devices, 4 clients, 5 changed from here
  int weight = 0;  // 1 worth a look, 2 something broke, 3 it works again
  const char* ico = nullptr;
  std::string text, mac, more;
  int port = 0;
};
/** The app's own log and the console's reports, oldest first. Put together again when there is news. */
const std::vector<Line>& lines() {
  static std::vector<Line> v;
  static uint64_t of = 0;
  static double alerts = -1, joins = -1;
  auto stamp = [](const char* part) {
    const auto it = N->fetched.find(part);
    return it == N->fetched.end() ? 0 : it->second;
  };
  if (of == logNews && alerts == stamp("line") && joins == stamp("joins")) return v;
  of = logNews, alerts = stamp("line"), joins = stamp("joins");
  v.clear();
  using H = net::Happening;
  for (const H& h : *Log) {
    const int group = h.kind == H::Line ? 2 : h.kind == H::Gear || h.kind == H::Software || h.kind == H::Speed ? 3 : h.kind == H::Changed ? 5 : 4;
    v.push_back({h.t, group, h.weight, happeningIcon(h), h.text, h.mac, "", h.port});
  }
  for (const net::Alert& a : N->alerts) v.push_back({a.t, 2, a.severity == "HIGH" || a.severity == "CRITICAL" ? 2 : 1, I_GLOBE, titleOf(*N, a), "", a.text, 0});
  for (const net::JoinTrouble& j : N->joins.troubles) {
    const net::Client* c = N->client(j.mac);
    const net::Device* d = N->device(j.ap);
    v.push_back({j.t, 4, 1, I_WIFI, (c ? nameOf(*c) : nameOf(j)) + ": " + troubleText(j, true) + (d ? " on " + d->name : "") + (j.times > 1 ? " (" + std::to_string(j.times) + " times)" : ""), j.mac, "", 0});
  }
  std::stable_sort(v.begin(), v.end(), [](const Line& a, const Line& b) { return a.t < b.t; });
  return v;
}
void open(const Line& l) {
  if (l.port) selectPort(l.mac, l.port);
  if (l.mac.empty() && l.group == 5) {
    go(fc::startsWith(l.text, "Wi-Fi") ? Page::Wifi : Page::Firewall);
  } else if (l.mac.empty()) {
    if (N->gateway()) go(Page::Device, N->gateway()->mac);
  } else {
    go(N->device(l.mac) ? Page::Device : Page::Clients, l.mac);
  }
}
bool canOpen(const Line& l) { return l.mac.empty() ? l.group == 5 || N->gateway() : N->device(l.mac) || N->client(l.mac); }

// ---- the list ---------------------------------------------------------------------------------------------------
void list(const R& r) {
  const std::vector<Line>& all = lines();
  // Rows of one height, newest first, with a heading for each day.
  struct Row {
    int line;  // -1: a day
    std::string day;
  };
  static std::vector<Row> rows;
  static std::string was;
  static int found = 0;
  const std::string key_ = std::to_string(logNews) + "," + std::to_string(all.size()) + "," + std::to_string(g_which) + "," + g_filter.value() + "," + fc::dayOf(fc::unixNow() - 86400 * 9) + (all.empty() ? "" : std::to_string(all.back().t));
  if (key_ != was) {
    was = key_, rows.clear(), found = 0;
    std::vector<std::string> words;
    for (const std::string& s : fc::split(fc::lower(g_filter.value()), ' '))
      if (!s.empty()) words.push_back(s);
    std::string day;
    for (int i = static_cast<int>(all.size()) - 1; i >= 0; i--) {
      const Line& l = all[i];
      if (g_which == 1 ? !l.weight : g_which && l.group != g_which) continue;
      if (!words.empty()) {
        const std::string s = fc::lower(l.text + " " + l.more + " " + l.mac);
        if (!std::all_of(words.begin(), words.end(), [&](const std::string& w) { return s.find(w) != std::string::npos; })) continue;
      }
      if (std::string d = fc::dayOf(l.t); d != day) rows.push_back({-1, day = d});
      rows.push_back({i, ""});
      found++;
    }
  }

  card(r, 12, col(pal::panel), col(pal::border));
  static const std::vector<std::string> kinds = {"All", "Issues", "Internet", "Devices", "Clients", "Changes"};
  const float before = exportButton(r.r() - 10, r.y + 22, "events", [&] {
    Rows o = {{"Time", "Type", "Severity", "Event", "Details", "MAC Address", "Port"}};
    for (const Row& x : rows)
      if (x.line >= 0) {
        const Line& l = all[x.line];
        o.push_back({app::stamp(l.t), l.group == 2 ? "Internet" : l.group == 3 ? "Device" : l.group == 5 ? "Change" : "Client", l.weight == 2 ? "Critical" : l.weight == 1 ? "Warning" : l.weight == 3 ? "Resolved" : "Normal", l.text, l.more, l.mac, l.port ? std::to_string(l.port) : ""});
      }
    return o;
  });
  const float sw = segmentedW(kinds), field = std::min(280.f, before - 24 - sw - r.x - 10);
  const bool one = field >= 150;  // it all fits in one line
  const R f{r.x + 10, r.y + 8, one ? field : std::min(280.f, before - 18 - r.x), 28};
  if (textField(g_filter, f, "Search events", true)) g_scroll = {}, dirty(2);
  if (const int hit = segmented(one ? before - 8 - sw : r.x + 10, one ? r.y + 9 : r.y + 42, kinds, g_which); hit >= 0) g_which = hit, g_scroll = {}, dirty(2);
  const float top = one ? 44.f : 76.f, x0 = f.r() + 16, room0 = (one ? before - 16 - sw : before - 8) - x0;
  if (keyWith('F', true)) g_filter.focused = true, g_filter.anchor = 0, g_filter.caret = g_filter.w.size(), dirty(2);
  if (g_filter.focused && key(VK_ESCAPE)) {
    if (g_filter.w.empty()) g_filter.focused = false;
    g_filter.clear(), dirty(2);
  }
  if (room0 > 60) textC(x0, r.y + 22, F_SMALL, col(pal::dim), fc::plural(found, "event", "events"));
  fill({r.x + 8, r.y + top, r.w - 16, 1}, col(pal::border));
  const R body{r.x + 8, r.y + top + 2, r.w - 12, r.h - top - 8};
  if (rows.empty() && g_which == 5 && g_filter.value().empty()) return empty(body, "No changes yet", "Changes made from Linkglass are listed here.");
  if (rows.empty()) return empty(body, all.empty() ? "No events yet" : "No matches", all.empty() ? "Connections, roaming, link speed changes and outages are recorded while the app is open." : "");
  constexpr float kRow = 27;
  // The keys move the page: there is nothing to pick here.
  if (!g_filter.focused) {
    const float page = body.h - kRow;
    if (key(VK_NEXT)) g_scroll.target += page, dirty(2);
    if (key(VK_PRIOR)) g_scroll.target -= page, dirty(2);
    if (key(VK_HOME)) g_scroll.target = 0, dirty(2);
    if (key(VK_END)) g_scroll.target = 1e9f, dirty(2);
    if (key(VK_DOWN)) g_scroll.target += kRow, dirty(2);
    if (key(VK_UP)) g_scroll.target -= kRow, dirty(2);
  }
  pushClip(body);
  const float off = scroll(g_scroll, body, rows.size() * kRow + 8);
  const int first = std::max(0, static_cast<int>(off / kRow)), last = std::min(static_cast<int>(rows.size()) - 1, static_cast<int>((off + body.h) / kRow));
  for (int i = first; i <= last; i++) {
    const R row{body.x, body.y + 4 + i * kRow - off, body.w - 12, kRow};
    if (rows[i].line < 0) {
      const float w = text(row.x + 8, row.y + 9, F_SMALLB, col(pal::text2), rows[i].day);
      fill({row.x + 18 + w, row.y + 17, row.w - 26 - w, 1}, col(0xFFFFFF, 0.05f));
      continue;
    }
    const Line& l = all[rows[i].line];
    const bool can = canOpen(l), hov = hover(row);
    if (hov && can) rfill(row, 5, col(pal::row)), cursor(IDC_HAND);
    const Color ink = weightColor(l.weight);
    textC(row.x + 8, row.cy(), F_SMALL, col(pal::dim), fc::clockOf(l.t, true));
    icon(l.ico, row.x + 72, row.cy() - 7, 14, l.weight ? ink : col(pal::soft), 1.4f);
    const float room = row.w - 106, w = textC(row.x + 98, row.cy(), F_BODY, ink, fit(F_BODY, l.text, room));
    if (!l.more.empty() && room - w > 60) textC(row.x + 110 + w, row.cy(), F_BODY, col(pal::dim), fit(F_BODY, l.more, room - w - 12));
    if (hov && textW(F_BODY, l.text) > room) tip({{l.text, col(pal::text2)}});
    else if (hov && !l.more.empty() && w + 12 + textW(F_BODY, l.more) > room) tip({{l.more, col(pal::text2)}});
    if (can && clicked(row)) open(l);
  }
  popClip();
}

// ---- beside it --------------------------------------------------------------------------------------------------------
/** How much happened in each hour of the last day, or each day of the last month. */
float when(const R& at, bool draw) {
  constexpr float h = 190;
  if (!draw) return at.y + h;
  static int span = 0;
  const R r{at.x, at.y, at.w, h};
  const std::vector<std::string> names = {"24 h", "14 days"};
  panel(r, span ? "EVENTS PER DAY" : "EVENTS PER HOUR", pal::blue, "");
  const float sw = segmentedW(names);
  const int hit = segmented(r.r() - 12 - sw, r.y + 5, names, span);
  if (hit >= 0) span = hit, dirty(2);
  const int n = span ? 14 : 24;
  const double step = span ? 86400 : 3600;
  const fc::Wall w = fc::wallOf(fc::unixNow());
  // The last bar is the hour, or the day, that isn't over yet.
  const double start = std::floor(fc::unixNow() / 60) * 60 - w.minute * 60 - (span ? w.hour * 3600 : 0) - (n - 1) * step;
  std::vector<int> calm(n), bad(n);
  int top = 4;
  for (const Line& l : lines()) {
    const int i = static_cast<int>(std::floor((l.t - start) / step));
    if (i < 0 || i >= n) continue;
    (l.weight == 1 || l.weight == 2 ? bad : calm)[i]++;
    top = std::max(top, calm[i] + bad[i]);
  }
  const R g{r.x + 16, r.y + 58, r.w - 32, r.h - 58 - 30};
  float kx = r.x + 16;
  for (auto& [name, c] : {std::pair<const char*, Color>{"Normal", acc(pal::blue)}, {"Issues", acc(pal::warn)}}) {
    rfill({kx, r.y + 39, 8, 8}, 2, c);
    kx += 13 + text(kx + 13, r.y + 35, F_SMALL, col(pal::dim), name) + 14;
  }
  text(g.r(), r.y + 35, F_NOTE, col(pal::dim), "Peak " + std::to_string(top), 2);
  fill({g.x, g.b(), g.w, 1}, col(0xFFFFFF, 0.13f));
  const float bw = g.w / n;
  for (int i = 0; i < n; i++) {
    const R b{g.x + i * bw + 1, g.y, bw - 2, g.h};
    const float hb = std::round(g.h * bad[i] / top), hc = std::round(g.h * calm[i] / top);
    const bool hov = hover({b.x - 1, g.y - 6, bw, g.h + 24});
    if (hov) fill({b.x - 1, g.y - 6, bw, g.h + 6}, col(0xFFFFFF, 0.05f));
    if (bad[i]) rfill({b.x, g.b() - std::max(2.f, hb), b.w, std::max(2.f, hb)}, 2, acc(pal::warn, 0.9f));
    if (calm[i]) rfill({b.x, g.b() - hb - (bad[i] ? 2 : 0) - std::max(2.f, hc), b.w, std::max(2.f, hc)}, 2, acc(pal::blue, 0.85f));
    const double t = start + i * step + 60;
    if (i % (span ? 3 : 6) == (n - 1) % (span ? 3 : 6)) textC(b.cx(), g.b() + 12, F_TINY, col(pal::dim), span ? fc::fmt("%d", fc::wallOf(t).day) : fc::fmt("%02d", fc::wallOf(t).hour), 1);
    if (hov) tip({{span ? fc::dayOf(t) : fc::dayOf(t) + fc::fmt(", %02d:00", fc::wallOf(t).hour), col(pal::text2), F_SMALLB}, {fc::plural(calm[i] + bad[i], "event", "events"), col(pal::text3)}, {bad[i] ? fc::plural(bad[i], "issue", "issues") : "No issues", col(bad[i] ? pal::warn : pal::dim)}});
  }
  return at.y + h;
}
/** Who comes, goes and changes access point the most. */
float restless(const R& at, bool draw) {
  struct Who {
    std::string mac, name;
    int moves = 0, joins = 0;
  };
  static std::vector<Who> v;
  static uint64_t of = 0;
  if (of != logNews) {
    of = logNews;
    std::unordered_map<std::string, Who> m;
    for (const net::Happening& h : *Log) {
      if (h.mac.empty() || h.t < fc::unixNow() - 7 * 86400) continue;
      if (h.kind == net::Happening::Move) m[h.mac].moves++;
      else if (h.kind == net::Happening::Join) m[h.mac].joins++;
    }
    v.clear();
    for (auto& [mac, w] : m)
      if (const net::Client* c = N->client(mac); c && w.moves + w.joins > 1) v.push_back({mac, nameOf(*c), w.moves, w.joins});
    std::sort(v.begin(), v.end(), [](const Who& a, const Who& b) { return a.moves + a.joins != b.moves + b.joins ? a.moves + a.joins > b.moves + b.joins : a.name < b.name; });
    if (v.size() > 8) v.resize(8);
  }
  if (v.empty()) return at.y - kGap;
  constexpr float kRow = 25;
  const float h = 36 + v.size() * kRow + 10;
  if (!draw) return at.y + h;
  const R r{at.x, at.y, at.w, h};
  panel(r, "FREQUENT RECONNECTS", pal::violet, "Last 7 days");
  const float most = static_cast<float>(v[0].moves + v[0].joins);
  float y = r.y + 36;
  for (const Who& w : v) {
    const R row{r.x + 8, y, r.w - 16, kRow};
    y += kRow;
    const bool hov = hover(row);
    if (hov) rfill(row, 5, col(pal::row)), cursor(IDC_HAND), tip({{w.name, col(pal::text), F_SMALLB}, {"Roamed " + fc::plural(w.moves, "time", "times"), col(pal::text3)}, {"Connected " + fc::plural(w.joins, "time", "times"), col(pal::text3)}});
    textC(r.x + 16, row.cy(), F_BODY, col(pal::text), fit(F_BODY, w.name, r.w * 0.42f));
    const float x = r.x + r.w * 0.5f, room = r.r() - 48 - x;
    bar({x, row.cy() - 3, room, 6}, (w.moves + w.joins) / most, acc(pal::violet));
    textC(r.r() - 16, row.cy(), F_BODY, col(pal::text3), std::to_string(w.moves + w.joins), 2);
    if (clicked(row)) g_filter.set(w.name), g_which = 0, g_scroll = {}, g_side = false, dirty(2);
  }
  return at.y + h;
}
float outagesList(const R& at, float least, bool draw) {
  std::vector<const Line*> v;
  for (const Line& l : lines())
    if (l.group == 2 && l.weight) v.push_back(&l);
  std::reverse(v.begin(), v.end());
  if (v.size() > 8) v.resize(8);
  constexpr float kRow = 40;
  const float h = std::max(least, 36 + (v.empty() ? 60 : v.size() * kRow) + 10);
  if (!draw) return at.y + h;
  const R r{at.x, at.y, at.w, h};
  panel(r, "INTERNET ISSUES", pal::down, "");
  if (v.empty()) {
    empty({r.x, r.y + 30, r.w, r.h - 30}, "No issues recorded", "");
    return at.y + h;
  }
  float y = r.y + 36;
  for (const Line* l : v) {
    const R row{r.x + 8, y, r.w - 16, kRow};
    y += kRow;
    if (hover(row)) rfill(row, 5, col(pal::row)), cursor(IDC_HAND);
    text(r.x + 16, row.y + 2, F_BODY, l->weight == 1 ? col(pal::text) : weightColor(l->weight), fit(F_BODY, l->text, r.w - 32));
    text(r.x + 16, row.y + 20, F_SMALL, col(pal::dim), fit(F_SMALL, fc::dayOf(l->t) + ", " + fc::clockOf(l->t) + (l->more.empty() ? "" : ". " + l->more), r.w - 32));
    if (hover(row) && !l->more.empty()) tip({{l->more, col(pal::text2)}});
    if (clicked(row)) open(*l);
  }
  return at.y + h;
}
void side(const R& r) {
  auto parts = [&](float y, bool draw) {
    y = when({r.x, y, r.w, 0}, draw) + kGap;
    return restless({r.x, y, r.w, 0}, draw) + kGap;
  };
  const float top = parts(0, false), need = top + outagesList({0, 0, r.w, 0}, 0, false);
  const R room{r.x, r.y, r.w + 10, r.h};
  pushClip(room);
  const float off = scroll(g_rightScroll, room, need), y = parts(r.y - off, true);
  outagesList({r.x, y, r.w, 0}, std::max(0.f, r.h - top), true);
  popClip();
}
}  // namespace

std::vector<std::string> eventsAbout() {
  int day = 0, trouble = 0;
  for (const Line& l : lines())
    if (l.t > fc::unixNow() - 86400) day++, trouble += l.weight == 1 || l.weight == 2;
  return {fc::plural(day, "event", "events") + " in the last 24 h", trouble ? fc::plural(trouble, "issue", "issues") : "no issues", lines().empty() ? "" : "since " + fc::dayIn(lines().front().t)};
}
void eventsView(const R& a) {
  if (a.w < 900) {
    const std::vector<std::string> tabs = {"List", "Summary"};
    const float w = segmentedW(tabs);
    const int hit = segmented(a.r() - w, a.y, tabs, g_side);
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
