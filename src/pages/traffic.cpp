// What the console remembers about usage: how much each client and app has used in the last hours, days and months.
#include "../app.h"

namespace app {

namespace {
using net::Range;
using net::Usage;
const std::vector<std::string> kRanges = {"24 h", "7 d", "30 d", "90 d"};
int g_range = 0;
std::string g_who;  // the client that is picked, or nobody
bool g_side = false;
Table g_table{5, true, {}, {}, {}};
Scroll g_appScroll;
std::shared_ptr<const Usage> g_all, g_one;

/** What a bar covers. Its ends may lie a few hours beside midnight, where the console cuts its days. */
std::string spanName(const Usage::Bar& b) {
  const double len = b.to - b.from;
  if (len < 10 * 3600) return fc::dayOf(b.from) + ", " + fc::clockOf(b.from) + " to " + fc::clockOf(b.to);
  if (len < 40 * 3600) return fc::dayOf(b.from + len / 2);
  return shortDay(b.from + 43200) + " to " + shortDay(b.to - 43200);
}
std::string whoName(const Usage::Who& w) {
  const net::Client* c = N->client(w.mac);
  const net::Device* d = N->device(w.mac);
  return c ? nameOf(*c) : d ? d->name : w.name.empty() ? net::nameless("", w.mac) : w.name;
}

// ---- the list of clients ---------------------------------------------------------------------------------------
void clients(const R& r) {
  const Usage& u = *g_all;
  panel(r, "CLIENTS", pal::teal, u.told ? "Click to show one client" : "", 30);
  Table& t = g_table;
  const bool wide = r.w > 760;
  t.cols = {{"Client", 25}, {wide ? "Network" : "", wide ? 14.f : 0.f}, {"Top App", 19}, {"Download", 12, 2, true}, {"Upload", 12, 2, true}, {"Total", 18, 2, true}};
  t.head({r.x + 8, r.y + 32, r.w - 24, 24});
  const R room{r.x + 8, r.y + 58, r.w - 16, r.h - 64};
  if (!u.told) {
    if (!u.error.empty()) return empty(room, "Usage is not available", u.error + ".");
    return turning(room);
  }
  static std::shared_ptr<const Usage> of;
  static std::vector<const Usage::Who*> v;
  static std::pair<int, bool> by{-1, false};
  if (of != g_all || by != std::pair(t.sort, t.desc)) {
    of = g_all, by = {t.sort, t.desc}, v.clear();
    for (const Usage::Who& w : u.clients) v.push_back(&w);
    auto app = [](const Usage::Who* w) { return w->apps.empty() ? std::string() : live->past->appName(w->apps[0].cat, w->apps[0].app); };
    auto network = [](const Usage::Who* w) { const net::Client* c = N->client(w->mac); return c ? c->network : std::string(); };
    std::stable_sort(v.begin(), v.end(), [&](const Usage::Who* a, const Usage::Who* b) {
      if (t.sort > 2) {
        const double x = t.sort == 3 ? a->down : t.sort == 4 ? a->up : a->all(), y = t.sort == 3 ? b->down : t.sort == 4 ? b->up : b->all();
        return t.desc ? x > y : x < y;
      }
      const int c = t.sort == 0 ? compareText(whoName(*a), whoName(*b)) : t.sort == 1 ? compareText(network(a), network(b)) : compareText(app(a), app(b));
      return t.desc ? c > 0 : c < 0;
    });
  }
  const int count = static_cast<int>(v.size());
  if (!count) return empty(room, "No usage recorded", "The console has no traffic recorded for this period.");
  exportButton(r.r() - 10, r.y + 18, "usage by client " + kRanges[g_range], [&] {
    Rows o = {{"Client", "IP Address", "MAC Address", "Network", "Top App", "Download (bytes)", "Upload (bytes)", "Total (bytes)"}};
    for (const Usage::Who* w : v) {
      const net::Client* c = N->client(w->mac);
      o.push_back({whoName(*w), c ? c->ip : "", w->mac, c ? c->network : "", w->apps.empty() ? "" : live->past->appName(w->apps[0].cat, w->apps[0].app), plain(std::floor(w->down)), plain(std::floor(w->up)), plain(std::floor(w->all()))});
    }
    return o;
  });
  double most = 1;
  for (const Usage::Who* w : v) most = std::max(most, w->all());
  int cur = -1;
  for (int i = 0; i < count && cur < 0; i++)
    if (v[i]->mac == g_who) cur = i;
  constexpr float kRow = 25;
  const int hit = t.rows(room, count, kRow, cur, [&](int i, const R& row, bool) {
    const Usage::Who& w = *v[i];
    const net::Client* c = N->client(w.mac);
    t.put(row, 0, whoName(w), col(pal::text));
    if (wide && c) {
      const R b = t.cell(row, 1);
      if (const net::Network* on = N->network(c->networkId)) networkTag(b.x + 8, b.cy(), on, b.w - 12);
    }
    if (!w.apps.empty()) t.put(row, 2, live->past->appName(w.apps[0].cat, w.apps[0].app), col(pal::text3));
    t.put(row, 3, amount(w.down), col(pal::text3));
    t.put(row, 4, amount(w.up), col(pal::text3));
    const R b = t.cell(row, 5);
    const float full = b.w - 84;
    if (full > 24) bar({b.x + 8, b.cy() - 3, full, 6}, static_cast<float>(w.all() / most), acc(pal::teal));
    t.put(row, 5, amount(w.all()), col(pal::text));
  });
  int to = !overlayOpen() ? t.keys(room, count, kRow, cur) : -1;
  if (hit >= 0) to = hit;
  if (to >= 0) g_who = hit >= 0 && hit == cur ? "" : v[to]->mac, g_appScroll = {}, dirty(2);
}

// ---- the graph over it ----------------------------------------------------------------------------------------------
void graph(const R& r) {
  const Usage& u = g_who.empty() ? *g_all : *g_one;
  std::string name = "All clients";
  if (!g_who.empty()) {
    Usage::Who w{g_who, "", 0, 0, {}};
    for (const Usage::Who& x : g_all->clients)
      if (x.mac == g_who) w.name = x.name;
    name = whoName(w);
  }
  card(r, 12, col(pal::panel), col(pal::border));
  float x = r.x + 16;
  x += text(x, r.y + 10, F_CAPS, acc(pal::down), "USAGE") + 9;
  x += text(x, r.y + 10, F_SMALL, col(pal::dim), fit(F_SMALL, name + ", last " + kRanges[g_range], r.w * 0.4f)) + 14;
  if (!g_who.empty()) {
    float w = 0;
    if (link(x, r.y + 10, F_SMALL, "All Clients", acc(pal::cyan), &w)) g_who.clear(), g_appScroll = {}, dirty(2);
    x += w + 12;
    if (N->client(g_who)) {
      if (link(x, r.y + 10, F_SMALL, "Client Details", acc(pal::cyan), &w)) go(Page::Clients, g_who);
      x += w + 12;
    }
    if (link(x, r.y + 10, F_SMALL, "Flows", acc(pal::cyan))) go(Page::Flows, g_who);
  }
  if (u.told) {
    const std::string up = "\xE2\x86\x91 " + amount(u.up);
    text(r.r() - 16, r.y + 8, F_MED, acc(pal::up), up, 2);
    text(r.r() - 32 - textW(F_MED, up), r.y + 8, F_MED, acc(pal::down), "\xE2\x86\x93 " + amount(u.down), 2);
  }
  usageBars({r.x + 12, r.y + 38, r.w - 24, r.h - 48}, u);
}

// ---- apps -------------------------------------------------------------------------------------------------------------
void side(const R& r) {
  const Usage& u = g_who.empty() ? *g_all : *g_one;
  panel(r, "APPS", pal::violet, u.told ? fc::plural(static_cast<long long>(u.apps.size()), "app", "apps") : "", 30);
  const R room{r.x + 8, r.y + 34, r.w - 12, r.h - 40};
  if (!u.told) {
    if (!u.error.empty()) return empty(room, "Usage is not available", u.error + ".");
    return turning(room);
  }
  if (u.apps.empty()) return empty(room, "No usage recorded", "The console has no traffic recorded for this period.");
  exportButton(r.r() - 10, r.y + 18, "usage by app " + kRanges[g_range], [&] {
    Rows o = {{"App", "Category", "Download (bytes)", "Upload (bytes)", "Total (bytes)"}};
    for (const Usage::App& a : u.apps) o.push_back({live->past->appName(a.cat, a.app), live->past->catName(a.cat), plain(std::floor(a.down)), plain(std::floor(a.up)), plain(std::floor(a.all()))});
    return o;
  });
  constexpr float kRow = 38;
  pushClip(room);
  const float off = scroll(g_appScroll, room, u.apps.size() * kRow);
  for (size_t i = 0; i < u.apps.size(); i++) {
    const R row{room.x, room.y + i * kRow - off, room.w - 10, kRow};
    if (row.b() < room.y || row.y > room.b()) continue;
    appRow(row, u, u.apps[i], true);
  }
  popClip();
}
}  // namespace

void usageBars(const R& r, const net::Usage& u) {
  const std::vector<Usage::Bar>& v = u.bars;
  const R g{r.x, r.y, r.w, r.h - 18};
  for (int i = 1; i < 4; i++) fill({g.x, std::round(g.y + g.h * i / 4), g.w, 1}, col(0xFFFFFF, 0.05f));
  fill({g.x, g.b() - 1, g.w, 1}, col(0xFFFFFF, 0.11f));
  if (v.empty()) return;
  double most = 0;
  bool any = false, all = true;
  for (const Usage::Bar& b : v) most = std::max(most, b.down + b.up), any |= b.known, all &= b.known;
  const double top = roundAmount(most * 1.02), t0 = v.front().from, t1 = v.back().to;
  auto at = [&](double t) { return static_cast<float>(g.x + (t - t0) / (t1 - t0) * g.w); };
  const float gap = g.w / v.size() > 14 ? 3.f : g.w / v.size() > 6 ? 2.f : 1.f;
  int over = -1;
  for (size_t i = 0; i < v.size(); i++) {
    const Usage::Bar& b = v[i];
    const float mid = (at(b.from) + at(b.to)) / 2, w = std::clamp(std::round(at(b.to) - at(b.from) - gap), 1.f, 44.f), x0 = std::round(mid - w / 2);
    if (hover({at(b.from), g.y, at(b.to) - at(b.from), r.h})) over = static_cast<int>(i), fill({x0, g.y, w, g.h - 1}, col(0xFFFFFF, 0.05f));
    if (!b.known) {
      if (u.error.empty()) fill({x0, g.y + g.h * 0.72f, w, g.h * 0.28f - 1}, col(0xFFFFFF, 0.025f));
      continue;
    }
    if (b.down + b.up <= 0) continue;
    const float base = g.b() - 1;
    const float hd = static_cast<float>(b.down / top * (g.h - 8)), hu = static_cast<float>(b.up / top * (g.h - 8)), between = hd > 3 && hu > 3 ? 1.5f : 0.f;
    // Large areas stay calm on an HDR screen, only their upper edge is bright.
    auto block = [&, &x0 = x0, &w = w](float y, float h, uint32_t c) {
      fill({x0, y, w, h}, col(c, 0.55f));
      fill({x0, y, w, std::min(h, 2.f)}, acc(c));
    };
    if (hd > 0.4f) block(base - hd, hd, pal::down);
    if (hu > 0.4f) block(base - hd - hu, std::max(1.f, hu - between), pal::up);
  }
  if (most > 0) text(g.x + 4, g.y - 2, F_NOTE, col(pal::dim), roundName(top));
  // Below: the hours of a day, or days, as many as there is room for.
  const double len = v.size() > 1 ? v[1].from - v[0].from : 86400;
  float free = r.x - 1;
  for (const Usage::Bar& b : v) {
    const fc::Wall w = fc::wallOf(b.from + 60);
    std::string s;
    if (len < 2 * 3600) s = w.hour % 3 ? "" : fc::clockOf(b.from);
    else if (len < 10 * 3600) s = w.hour >= 4 ? "" : g.w > 520 ? fc::dayOf(b.from + 43200) : shortDay(b.from + 43200);
    else s = shortDay(b.from + std::min(43200.0, (b.to - b.from) / 2));
    const float x = at(b.from) + 2, sw = textW(F_NOTE, s);
    if (s.empty() || x < free || x + sw > r.r()) continue;
    text(x, g.b() + 4, F_NOTE, col(pal::dim), s);
    free = x + sw + 14;
  }
  if (!any && u.error.empty()) turning(g);
  else if (!any) textC(g.cx(), g.cy(), F_BODY, col(pal::dim), fit(F_BODY, u.error, g.w - 20), 1);
  else if (most <= 0 && all) textC(g.cx(), g.cy(), F_SMALL, col(pal::dim), "No usage recorded", 1);
  if (over >= 0 && v[over].known) {
    const Usage::Bar& b = v[over];
    tip({{spanName(b) + (b.to > fc::unixNow() ? " (so far)" : ""), col(pal::text2), F_SMALLB}, {"\xE2\x86\x93 " + amount(b.down), acc(pal::down)}, {"\xE2\x86\x91 " + amount(b.up), acc(pal::up)}, {"Total " + amount(b.down + b.up), col(pal::text3)}});
  }
}
void appRow(const R& row, const net::Usage& u, const net::Usage::App& a, bool tall) {
  const std::string known = live->past->appName(a.cat, a.app), cat = live->past->catName(a.cat), name = known.empty() ? cat.empty() ? "Unidentified" : cat : known;
  const float part = static_cast<float>(a.all() / std::max(1.0, u.all())), most = static_cast<float>(u.apps.empty() ? 1 : a.all() / std::max(1.0, u.apps[0].all()));
  const std::string sum = amount(a.all()), share = part >= 0.0995f ? fc::fmt("%.0f%%", part * 100) : fc::fmt("%.1f%%", part * 100);
  const float x = row.x + 8, right = row.r() - 8;
  if (hover(row)) {
    rfill(row, 5, col(pal::row));
    tip({{name, col(pal::text), F_SMALLB}, {cat, col(pal::text3)}, {"\xE2\x86\x93 " + amount(a.down), acc(pal::down)}, {"\xE2\x86\x91 " + amount(a.up), acc(pal::up)}});
  }
  if (tall) {
    textC(x, row.y + 13, F_BODY, col(pal::text), fit(F_BODY, name, row.w - 130));
    textC(right, row.y + 13, F_BODY, col(pal::text3), sum, 2);
    bar({x, row.y + 26, row.w - 66, 5}, most, acc(pal::violet));
    textC(right, row.y + 28, F_SMALL, col(pal::dim), share, 2);
    return;
  }
  const float nw = row.w * 0.42f;
  textC(x, row.cy(), F_BODY, col(pal::text), fit(F_BODY, name, nw));
  bar({x + nw + 8, row.cy() - 3, right - 66 - (x + nw + 8), 6}, most, acc(pal::violet));
  textC(right, row.cy(), F_BODY, col(pal::text3), sum, 2);
}

void trafficPage(const R& page) {
  static View last;
  static bool lines = false;  // the internet connections instead of the clients
  static const std::vector<std::string> tabs = {"Clients and Apps", "Data Usage"};
  if (last != view()) {
    last = view();
    if (!last.id.empty()) lines = last.id == "usage";
    if (!last.id.empty() && !lines) g_who = last.id, g_appScroll = {};
  }
  if (lines) {
    const R a = header(page, "Traffic", {"Internet connections"}, [](float right, float cy) {
      const float w = segmentedW(tabs);
      if (segmented(right - w, cy - 13, tabs, 1) == 0) lines = false, dirty(2);
      return right - w - 10;
    });
    return dataUsageView(a);
  }
  net::Past& past = *live->past;
  past.wantNames();
  latest(g_all, past.usage("", static_cast<Range>(g_range)));
  if (g_who.empty()) g_one.reset();
  else latest(g_one, past.usage(g_who, static_cast<Range>(g_range)));

  const Usage& u = *g_all;
  const R a = header(page, "Traffic", u.told ? std::vector<std::string>{amounts(u.down, u.up) + " in the last " + kRanges[g_range], fc::plural(static_cast<long long>(u.clients.size()), "client", "clients"), fc::plural(static_cast<long long>(u.apps.size()), "app", "apps")} : std::vector<std::string>{}, [](float right, float cy) {
    const float w = segmentedW(kRanges);
    const int hit = segmented(right - w, cy - 13, kRanges, g_range);
    if (hit >= 0) g_range = hit, dirty(2);
    const float tw = segmentedW(tabs);
    if (segmented(right - w - 10 - tw, cy - 13, tabs, 0) == 1) lines = true, dirty(2);
    return right - w - tw - 20;
  });
  if (!g_who.empty() && !overlayOpen() && last.id.empty() && key(VK_ESCAPE)) g_who.clear(), g_appScroll = {}, dirty(2);

  R left = a;
  if (a.w < 900) {
    const std::vector<std::string> parts = {"Clients", "Apps"};
    const float w = segmentedW(parts);
    const int hit = segmented(a.r() - w, a.y, parts, g_side);
    if (hit >= 0) g_side = hit != 0;
    left = {a.x, a.y + 34, a.w, a.h - 34};
    if (g_side) return side(left);
  } else {
    const float sw = a.w > 1900 ? 420.f : 352.f;
    left.w = a.w - sw - kGap;
    side({left.r() + kGap, a.y, sw, a.h});
  }
  const float h = std::clamp(left.h * 0.36f, 150.f, 420.f);
  if (g_who.empty() || g_one) graph({left.x, left.y, left.w, h});
  clients({left.x, left.y + h + kGap, left.w, left.h - h - kGap});
}

}  // namespace app
