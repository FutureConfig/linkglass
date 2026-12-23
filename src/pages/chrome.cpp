// What surrounds every page: the sidebar, the tools at the top right, news about the connection, and the boxes
// that open over a page (Find, Settings).
#include "../app.h"

namespace app {

namespace {
enum class Over : uint8_t { None, Find, Settings, Choose } g_over = Over::None;
struct {
  R anchor;
  std::string hint, last;
  std::function<std::vector<Choice>(const std::string&)> make;
  std::function<void(const std::string&)> took;
  TextField field;
  std::vector<Choice> list;
  int at = 0;
  Scroll scroll;
} g_choose;
TextField g_find;
int g_findAt = 0;
Scroll g_findScroll, g_navScroll;

struct Trace {
  uint64_t version = ~0ull;
  std::vector<net::Sample> s;
};
/** The last minutes of a device's uplink, fetched again only when there is news. */
const std::vector<net::Sample>& traceOf(const std::string& mac) {
  static std::unordered_map<std::string, Trace> all;
  Trace& t = all[mac];
  if (t.version != news) t = {news, live->device(mac, fc::unixNow() - 320)};
  return t.s;
}

int levelOf(const net::Device& d) {
  int l = d.online() ? 0 : 2;
  for (const net::Check& c : checksNow())
    if (c.where == net::Check::OnDevice && c.id == d.mac) l = std::max(l, c.level);
  return l;
}
}  // namespace

void mark(float cx, float cy, int level) {
  if (level == 0) return circle(cx, cy, 3.5f, acc(pal::green));
  if (level == 1) return shape({{cx, cy - 4.4f}, {cx + 4.8f, cy + 3.8f}, {cx - 4.8f, cy + 3.8f}}, acc(pal::warn));
  shape({{cx, cy - 5}, {cx + 5, cy}, {cx, cy + 5}, {cx - 5, cy}}, acc(pal::bad));
}

const std::vector<net::Check>& checksNow() {
  static std::vector<net::Check> v;
  static double at = -1;
  static bool demo = false;
  if (now() - at > 1 || demo != N->demo || v.empty()) {
    at = now(), demo = N->demo;
    v = net::checks(*N, *Log, fc::unixNow());
  }
  return v;
}
void goTo(const net::Check& c) {
  switch (c.where) {
    case net::Check::OnDevice:
      if (c.port) selectPort(c.id, c.port);
      go(Page::Device, c.id);
      break;
    case net::Check::OnClient: go(Page::Clients, c.id); break;
    case net::Check::OnWifi: go(Page::Wifi); break;
    case net::Check::OnNetworks: go(Page::Networks); break;
    case net::Check::OnEvents: go(Page::Events); break;
    default: break;
  }
}

// ---- sidebar ------------------------------------------------------------------------------------
void sidebar(const R& r) {
  fill(r, col(pal::side));
  fill({r.r() - 1, r.y, 1, r.h}, col(pal::border));
  static const std::string brand = [] {
    std::string s = APP_NAME;
    for (char& c : s) c = static_cast<char>(toupper(static_cast<unsigned char>(c)));
    return s;
  }();
  const float bw = text(r.x + 22, r.y + 16, F_BRAND, acc(pal::cyan), brand);
  const bool beside = textW(F_SMALL, N->console) < r.w - bw - 54;
  if (beside) text(r.r() - 22, r.y + 16, F_SMALL, col(pal::dim), N->console, 2);
  else text(r.x + 22, r.y + 33, F_SMALL, col(pal::dim), fit(F_SMALL, N->console, r.w - 44));
  const float brandH = beside ? 42.f : 58.f;

  int mine = 0;
  for (const net::Policy& p : N->policies) mine += !p.builtin;
  const float x = r.x + 10, w = r.w - 21, foot = 46;
  const R room{r.x, r.y + brandH, r.w - 1, r.h - brandH - foot};
  const float need = 30 + 34 + 30.f * N->devices.size() + 34 + 120 + 34 + 30;
  pushClip(room);
  float y = room.y - scroll(g_navScroll, room, need);
  auto row = [&](bool on) -> std::pair<R, bool> {
    const R b{x, y, w, 30};
    y += 30;
    const bool hov = hover(b) && room.has(in.mx, in.my);
    if (on) {
      rfill(b, 7, col(pal::sel));
      rfill({b.x, b.y + 7, 3, 16}, 1.5f, acc(pal::cyan, 1, 0.5f));
    } else if (hov) {
      rfill(b, 7, col(pal::plate));
    }
    if (hov) cursor(IDC_HAND);
    return {b, hov};
  };
  auto page = [&](Page p, const char* ico, const char* name, const std::string& count) {
    const bool on = view().page == p;
    const auto [b, hov] = row(on);
    icon(ico, b.x + 12, b.y + 7, 16, on ? acc(pal::cyan) : col(hov ? pal::text2 : pal::soft));
    textC(b.x + 38, b.cy(), F_BODY, col(on || hov ? pal::text : pal::text3), name);
    textC(b.r() - 10, b.cy(), F_SMALL, col(pal::dim), count, 2);
    if (clicked(b)) jump(p);
  };
  auto head = [&](const char* s) {
    text(x + 12, y + 12, F_CAPS, col(pal::soft), s);
    y += 34;
  };
  auto count = [](size_t n) { return n ? std::to_string(n) : std::string(); };

  page(Page::Overview, I_OVERVIEW, "Overview", "");
  if (!N->devices.empty()) head("DEVICES");
  const double t = fc::unixNow() - live->beat() * 1.3;
  for (const net::Device& d : N->devices) {
    const bool on = view().page == Page::Device && view().id == d.mac;
    const auto [b, hov] = row(on);
    const int level = levelOf(d);
    mark(b.x + 20, b.cy(), level);
    // The name first; its traffic takes what is left.
    const std::string state = d.online() ? "" : net::stateName(d);
    const float whole = b.r() - 10 - (b.x + 38), sw = state.empty() ? 0 : textW(F_SMALL, state) + 10;
    const float left = whole - textC(b.x + 38, b.cy(), F_BODY, col(on || hov ? pal::text : pal::text3), fit(F_BODY, d.name, whole - sw)) - 10;
    const R spark{b.r() - 10 - std::min(62.f, left), b.y + 6, std::min(62.f, left), 18};
    if (!state.empty()) {
      textC(b.r() - 10, b.cy(), F_SMALL, col(pal::badText), state, 2);
    } else if (spark.w >= 30) {
      Dyn moves;
      const auto& s = traceOf(d.mac);
      float top = 250000;  // next to nothing stays low
      for (const net::Sample& v : s) top = std::max(top, v.down + v.up);
      curve(spark, t - 300, t, top * 1.05f, s.size(), [&](size_t i) { return std::pair(s[i].t, s[i].down + s[i].up); }, {pal::cyan, 1.2f, 0.12f, 0.9f, !d.quick});
    }
    if (clicked(b)) jump(Page::Device, d.mac);
  }
  head("NETWORK");
  page(Page::Clients, I_CLIENTS, "Clients", count(N->online));
  page(Page::Wifi, I_WIFI, "Wi-Fi", count(N->wlans.size()));
  page(Page::Networks, I_NETWORKS, "Networks", count(N->networks.size()));
  page(Page::Firewall, I_FIREWALL, "Firewall", count(mine));
  head("HISTORY");
  page(Page::Events, I_EVENTS, "Events", "");
  popClip();

  const R f{x, r.b() - foot, w, 34};
  if (N->demo) {
    if (button(f, "Connect to your console")) disconnect();
    return;
  }
  fill({r.x, r.b() - foot - 1, r.w - 1, 1}, col(pal::border));
  const bool fine = link_.phase == net::Link::Live;
  mark(f.x + 20, f.cy() - 4, link_.phase == net::Link::Connecting || link_.phase == net::Link::Trouble ? 1 : fine ? 0 : 2);
  textC(f.x + 38, f.cy() - 4, F_SMALL, col(pal::dim), fine ? fc::fmt("Live, answers in %.0f ms", link_.ms) : link_.phase == net::Link::Connecting ? "Connecting" : link_.phase == net::Link::Trouble ? "Not answering" : "Not connected");
}

// ---- top right --------------------------------------------------------------------------------------
void findBox(const R& r) {
  const bool hov = hover(r);
  card(r, 8, col(pal::field), col(hov ? pal::borderHover : pal::border));
  icon("M7 11.500a4.500 4.500 0 1 0 0-9 4.500 4.500 0 0 0 0 9zM10.500 10.500L14 14", r.x + 11, r.cy() - 7, 14, col(pal::dim), 1.5f);
  textC(r.x + 32, r.cy(), F_BODY, col(hov ? pal::text2 : pal::dim), r.w < 200 ? "Find" : "Find anything");
  const float w = textW(F_KEY, "Ctrl K") + 10;
  const R k{r.r() - w - 6, r.cy() - 9, w, 18};
  if (r.w >= 200) rstroke(k, 4, col(0x252B39)), textC(k.cx(), k.cy(), F_KEY, col(pal::dim), "Ctrl K", 1);
  if (hov) cursor(IDC_HAND);
  if (clicked(r)) openFind();
}
float headerTools(float right, float cy) {
  static const char* levels[] = {"off", "subtle", "vivid", "max"};
  const bool tight = G.W < 1160;
  float x = right - buttonW("Settings", B_TOOL);
  if (button({x, cy - 13, right - x, 26}, "Settings", B_TOOL)) openSettings();
  if (G.hdr && !tight) {
    const std::string s = (G.maxNits > 0 ? fc::fmt("HDR %.0f nits", G.maxNits) : "HDR") + "  \xC2\xB7  " + levels[hdrLevel()];
    const float w = textW(F_SMALL, s) + 22;
    x -= w + 10;
    const R b{x, cy - 13, w, 26};
    const bool hov = hover(b);
    card(b, 7, col(hov ? pal::btnHover : pal::panel), acc(pal::hdr, hov ? 0.9f : 0.55f));
    textC(b.cx(), b.cy(), F_SMALL, acc(pal::hdr, 1, hdrLevel() ? 0.6f : 0), s, 1);
    if (hov) cursor(IDC_HAND), tip("How brightly the colours shine on this HDR monitor");
    if (clicked(b)) cfg.hdr = (hdrLevel() + 1) % 4, setHdrLevel(cfg.hdr), saveSettings();
  }
  const float w = tight ? 104.f : 232.f;
  x -= w + 10;
  findBox({x, cy - 14, w, 28});
  return x;
}

// ---- the connection ------------------------------------------------------------------------------------
void banner(R& a) {
  const net::Link& l = link_;
  if (N->devices.empty() || N->demo || l.phase == net::Link::Live || l.phase == net::Link::Connecting) return;
  const bool trouble = l.phase == net::Link::Trouble;
  if (trouble && !silent()) return;  // a hiccup
  const uint32_t c = trouble ? pal::warn : pal::bad;
  const char* act = trouble ? "Try now" : "Connect again";
  const float w = buttonW(act), tw = a.w - 38 - 14 - w - 8;
  const std::string s = l.text + (fc::unixNow() - l.good < 3 ? "" : " What you see is from " + fc::agoOf(l.good) + ".");
  const float th = para({0, 0, tw, 0}, F_BODY, col(pal::text), s, 19, false);
  const R r{a.x, a.y + 12, a.w, std::max(44.f, th + 22)};
  card(r, 10, col(c, 0.10f), col(c, 0.45f));
  mark(r.x + 20, r.cy(), trouble ? 1 : 2);
  para({r.x + 38, r.cy() - th / 2, tw, th}, F_BODY, col(pal::text), s, 19);
  a.y += r.h + 6, a.h -= r.h + 6;
  if (button({r.r() - 8 - w, r.cy() - 15, w, 30}, act)) {
    if (trouble) live->refresh();
    else disconnect();
  }
}

bool waiting(const R& a) {
  if (!N->devices.empty()) return false;
  const bool wrong = link_.phase == net::Link::WrongCert, bad = wrong || link_.phase == net::Link::Refused;
  const bool slow = link_.phase == net::Link::Trouble;
  const float cy = a.cy() - 20;
  if (!bad && !slow) {
    spinner(a.cx(), cy - 40, 13, acc(pal::cyan));
    moving();
    text(a.cx(), cy, F_BOLD, col(pal::text2), "Asking the console", 1);
    return true;
  }
  mark(a.cx(), cy - 34, bad ? 2 : 1);
  text(a.cx(), cy - 14, F_BOLD, col(pal::text), wrong ? "The certificate isn't the one from before" : bad ? "The console won't let the app in" : "The console can't be reached", 1);
  const R box{a.cx() - 220, cy + 12, 440, 80};
  const std::string say = link_.text + (bad ? "" : " The app keeps trying.");
  const float h = para(box, F_BODY, col(pal::dim), say, 19, false);
  para(box, F_BODY, col(pal::dim), say, 19, true, true);
  const char *first = bad ? "Connect again" : "Try again", *second = bad ? "Try again" : "Connect to another";
  const float w1 = buttonW(first, B_GO), w2 = buttonW(second);
  const float x = a.cx() - (w1 + w2 + 10) / 2;
  const bool one = button({x, box.y + h + 18, w1, 32}, first, B_GO), two = button({x + w1 + 10, box.y + h + 18, w2, 32}, second);
  if (bad ? one : two) disconnect();
  else if (one || two) live->refresh();
  return true;
}

// ---- Find ------------------------------------------------------------------------------------------------
namespace {
struct Hit {
  int score = 0;
  std::string title, sub, kind;
  const char* ico;
  Color tint;
  View to;
  int port = 0;
};
/** 0 if some word is nowhere in it; more for a better place. */
int match(const std::vector<std::string>& words, const std::string& name, const std::vector<std::string>& also) {
  int score = 1;
  const std::string n = fc::lower(name);
  for (const std::string& w : words) {
    if (fc::startsWith(n, w)) score += 40;
    else if (n.find(" " + w) != std::string::npos) score += 25;
    else if (n.find(w) != std::string::npos) score += 12;
    else {
      bool there = false;
      for (const std::string& a : also) there |= fc::lower(a).find(w) != std::string::npos;
      if (!there) return 0;
      score += 4;
    }
  }
  return score;
}
std::vector<Hit> search(const std::string& q) {
  std::vector<std::string> words;
  for (const std::string& w : fc::split(fc::lower(q), ' '))
    if (!w.empty()) words.push_back(w);
  std::vector<Hit> v;
  auto add = [&](int score, Hit h) {
    if (score > 0) h.score = score, v.push_back(std::move(h));
  };
  for (const net::Client& c : N->clients) {
    std::string flat = c.mac;
    std::erase(flat, ':');
    const net::Network* w = N->network(c.networkId);
    const int s = match(words, nameOf(c), {c.host, c.ip, c.mac, flat, c.maker, c.model, c.ssid, w ? w->name : "", placeOf(*N, c)});
    add(s ? s + (c.online ? 5 : 0) : 0, {0, nameOf(c), (c.online ? placeOf(*N, c) : "last seen " + fc::agoOf(c.seen)) + (c.ip.empty() ? "" : "  \xC2\xB7  " + c.ip), c.online ? "client" : "offline", c.wired ? I_CABLE : I_WIFI, c.online ? c.wired ? acc(pal::green) : acc(bandColor(c.band)) : col(pal::faint), {Page::Clients, c.mac}});
  }
  for (const net::Device& d : N->devices) {
    add(match(words, d.name, {d.model, d.ip, d.mac, "device", d.kind == net::Kind::Ap ? "access point" : d.kind == net::Kind::Switch ? "switch" : "gateway router"}) + (words.empty() ? 3 : 1),
        {0, d.name, d.model + (d.ip.empty() ? "" : "  \xC2\xB7  " + d.ip), "device", d.kind == net::Kind::Ap ? I_AP : d.kind == net::Kind::Gateway ? I_GATEWAY : I_SWITCH, acc(pal::cyan), {Page::Device, d.mac}});
    if (words.empty()) continue;
    for (const net::Port& p : d.ports)
      if (!p.name.empty()) add(match(words, p.name, {d.name}) - 1, {0, p.name, d.name + ", port " + std::to_string(p.idx), "port", I_CABLE, col(pal::soft), {Page::Device, d.mac}, p.idx});
  }
  for (const net::Network& w : N->networks) add(match(words, w.name, {w.subnet, "network vlan " + std::to_string(w.vlan)}), {0, w.name, w.subnet, "network", I_NETWORKS, acc(hueOf(&w)), {Page::Networks, w.id}});
  for (const net::Wlan& w : N->wlans) add(match(words, w.name, {"wi-fi wifi wireless ssid"}), {0, w.name, w.security, "Wi-Fi", I_WIFI, acc(pal::cyan), {Page::Wifi}});
  if (!words.empty())
    for (const net::Policy& p : N->policies)
      if (!p.builtin && !p.name.empty()) add(match(words, p.name, {"firewall policy"}) - 2, {0, p.name, zoneName(*N, p.from.zoneId) + " to " + zoneName(*N, p.to.zoneId), "policy", I_FIREWALL, col(pal::soft), {Page::Firewall, p.id}});
  static const std::tuple<const char*, const char*, Page> pages[] = {{"Overview", I_OVERVIEW, Page::Overview}, {"Clients", I_CLIENTS, Page::Clients}, {"Wi-Fi", I_WIFI, Page::Wifi}, {"Networks", I_NETWORKS, Page::Networks}, {"Firewall", I_FIREWALL, Page::Firewall}, {"Events", I_EVENTS, Page::Events}};
  for (auto& [name, ico, p] : pages)
    if (!words.empty()) add(match(words, name, {}), {0, name, "", "page", ico, col(pal::text2), {p}});
  std::stable_sort(v.begin(), v.end(), [](const Hit& a, const Hit& b) { return a.score > b.score; });
  if (v.size() > 60) v.resize(60);
  return v;
}

void findOver() {
  const float w = std::min(620.f, G.W - 60);
  static std::vector<Hit> hits;
  static uint64_t seen = ~0ull;
  static std::string last = "\x01";
  const std::string q = fc::trim(g_find.value());
  if (q != last || seen != news) {
    if (q != last) g_findAt = 0, g_findScroll = {};
    last = q, seen = news;
    hits = search(q);
  }
  const int n = static_cast<int>(hits.size());
  const float rowH = 34, shownH = std::min({n * rowH, 10 * rowH, G.H - 190});
  const R box{(G.W - w) / 2, 84, w, 58 + (n ? shownH + 10 : 44)};
  shadow(box, 12, 26, 0.9f);
  card(box, 12, col(pal::panel), col(0x2A3348));
  textField(g_find, {box.x + 10, box.y + 10, box.w - 20, 38}, "A client, device, network, address or port", true);
  if (!n) {
    text(box.cx(), box.y + 64, F_BODY, col(pal::dim), "Nothing by that name", 1);
  }
  const int before = g_findAt;
  if (key(VK_DOWN)) g_findAt++;
  if (key(VK_UP)) g_findAt--;
  g_findAt = std::clamp(g_findAt, 0, std::max(0, n - 1));
  const R list{box.x + 6, box.y + 58, box.w - 12, shownH};
  if (before != g_findAt) scrollTo(g_findScroll, g_findAt * rowH, rowH, list.h);
  bool open = key(VK_RETURN) && n;
  pushClip(list);
  const float off = scroll(g_findScroll, list, n * rowH);
  static float mx = 0, my = 0;
  const bool moved = in.mx != mx || in.my != my;
  mx = in.mx, my = in.my;
  for (int i = 0; i < n; i++) {
    const R row{list.x, list.y + i * rowH - off, list.w - (g_findScroll.max > 0 ? 10 : 0), rowH};
    if (row.b() < list.y || row.y > list.b()) continue;
    const Hit& h = hits[i];
    const bool hov = hover(row) && list.has(in.mx, in.my);
    if (hov && moved) g_findAt = i;
    if (i == g_findAt) rfill(row, 7, col(pal::sel));
    icon(h.ico, row.x + 12, row.cy() - 8, 16, h.tint, 1.4f);
    const float kw = textC(row.r() - 12, row.cy(), F_SMALL, col(pal::soft), h.kind, 2);
    const float tw = textC(row.x + 40, row.cy(), F_BODY, col(pal::text), fit(F_BODY, h.title, row.w * 0.5f));
    textC(row.x + 40 + tw + 12, row.cy(), F_SMALL, col(pal::dim), fit(F_SMALL, h.sub, row.w - 40 - tw - 24 - kw - 12));
    if (hov) cursor(IDC_HAND);
    if (clicked(row) && list.has(in.mx, in.my)) g_findAt = i, open = true;
  }
  popClip();
  if (open) {
    const Hit h = hits[g_findAt];
    g_over = Over::None;
    if (h.port) selectPort(h.to.id, h.port);
    go(h.to.page, h.to.id);
    return;
  }
  if (key(VK_ESCAPE) || (in.pressed && !box.has(in.mx, in.my))) g_over = Over::None;
}

// ---- a list to pick from --------------------------------------------------------------------------------------
void chooseOver() {
  auto& c = g_choose;
  const std::string q = fc::trim(c.field.value());
  if (q != c.last) c.last = q, c.at = 0, c.scroll = {}, c.list = c.make(q);
  const int n = static_cast<int>(c.list.size());
  constexpr float kRow = 30;
  const float w = std::max(c.anchor.w, 320.f), listH = std::max(1, std::min(n, 9)) * kRow, h = 46 + listH + 6;
  float y = c.anchor.b() + 4;
  if (y + h > G.H - 8) y = std::max(8.f, c.anchor.y - h - 4);
  const R box{std::clamp(c.anchor.x, 8.f, std::max(8.f, G.W - w - 8)), y, w, h};
  shadow(box, 10, 18, 0.85f);
  card(box, 10, col(0x131722), col(0x2A3348));
  textField(c.field, {box.x + 7, box.y + 7, box.w - 14, 30}, c.hint, true);
  if (!n) textC(box.cx(), box.y + 46 + kRow / 2, F_BODY, col(pal::dim), "Nothing by that name", 1);
  const int before = c.at;
  if (key(VK_DOWN)) c.at++;
  if (key(VK_UP)) c.at--;
  c.at = std::clamp(c.at, 0, std::max(0, n - 1));
  const R list{box.x + 5, box.y + 44, box.w - 10, listH};
  if (before != c.at) scrollTo(c.scroll, c.at * kRow, kRow, list.h);
  bool took = key(VK_RETURN) && n;
  pushClip(list);
  const float off = scroll(c.scroll, list, n * kRow);
  static float mx = 0, my = 0;
  const bool moved = in.mx != mx || in.my != my;
  mx = in.mx, my = in.my;
  for (int i = 0; i < n; i++) {
    const R row{list.x, list.y + i * kRow - off, list.w - (c.scroll.max > 0 ? 10 : 0), kRow};
    if (row.b() < list.y || row.y > list.b()) continue;
    const Choice& o = c.list[i];
    const bool hov = hover(row);
    if (hov && moved) c.at = i;
    if (i == c.at) rfill(row, 6, col(pal::seg));
    if (o.ico) icon(o.ico, row.x + 9, row.cy() - 7, 14, o.tint, 1.4f);
    const float sw = std::min(textW(F_SMALL, o.sub), row.w * 0.5f);
    textC(row.r() - 9, row.cy(), F_SMALL, col(pal::dim), fit(F_SMALL, o.sub, sw + 1), 2);
    textC(row.x + 32, row.cy(), F_BODY, col(pal::text), fit(F_BODY, o.name, row.w - 52 - sw));
    if (hov) cursor(IDC_HAND);
    if (clicked(row)) c.at = i, took = true;
  }
  popClip();
  if (took) {
    const std::string key_ = c.list[c.at].key;
    g_over = Over::None;
    dirty(2);
    return c.took(key_);
  }
  if (key(VK_ESCAPE) || (in.pressed && !box.has(in.mx, in.my))) g_over = Over::None, dirty(2);
}

// ---- Settings --------------------------------------------------------------------------------------------------
void settingsOver() {
  const float w = 560, h = N->demo ? 432.f : 454.f;
  const R box{(G.W - w) / 2, std::max(20.f, (G.H - h) / 2 - 20), w, h};
  shadow(box, 14, 30, 0.9f);
  card(box, 14, col(pal::panel), col(0x2A3348));
  const float x = box.x + 26, vx = box.x + 150, rw = box.r() - 26 - vx;
  float y = box.y + 22;
  text(x, y, F_MED, col(pal::text), "Settings");
  const float cw = buttonW("Close");
  if (button({box.r() - 20 - cw, y - 4, cw, 32}, "Close")) g_over = Over::None;
  y += 46;
  auto line = [&](const char* name) { text(x, y, F_BODY, col(pal::dim), name); };

  line("Console");
  if (N->demo) {
    text(vx, y, F_BODY, col(pal::text), "None. This is an invented network to look around in.");
    y += 26;
    if (link(vx, y, F_BODY, "Connect to your console", acc(pal::cyan))) g_over = Over::None, disconnect();
  } else {
    text(vx, y, F_BODY, col(pal::text), fit(F_BODY, N->console + (N->consoleModel.empty() ? "" : "  \xC2\xB7  " + N->consoleModel) + (N->app.empty() ? "" : "  \xC2\xB7  Network " + N->app), rw));
    y += 22;
    if (!cfg.host.empty() && !masked()) text(vx, y, F_BODY, col(pal::dim), cfg.host + (cfg.port == 443 ? "" : ":" + std::to_string(cfg.port)));
    y += 24;
    if (link(vx, y, F_BODY, "Disconnect and forget the key", acc(pal::cyan))) {
      fc::wipe(cfg.key);
      cfg.host.clear(), cfg.cert.clear(), cfg.console.clear();
      saveSettings();
      g_over = Over::None;
      disconnect();
    }
  }
  y += 38;
  line("Brightness");
  if (G.hdr) {
    text(vx, y, F_BODY, col(pal::text), G.maxNits > 0 ? fc::fmt("This monitor reaches %.0f nits. Ordinary white is %.0f.", G.maxNits, G.sdrNits) : fc::fmt("Ordinary white is %.0f nits. This monitor doesn't say how bright it can go.", G.sdrNits));
    const int hit = segmented(vx, y + 26, {"Off", "Subtle", "Vivid", "Max"}, hdrLevel());
    if (hit >= 0) cfg.hdr = hit, setHdrLevel(hit), saveSettings();
    y += 68;
  } else {
    para({vx, y, rw, 40}, F_BODY, col(pal::text), "This monitor isn't in HDR mode. On one that is, the colours can shine brighter than white.", 19);
    y += 54;
  }
  line("Keys");
  static const std::pair<const char*, const char*> keys[] = {{"Ctrl K", "find anything"}, {"Esc", "go back"}, {"F5", "ask for everything again"}, {"Ctrl 1 to 6", "open a page"}};
  for (auto& [k, what] : keys) {
    text(vx, y, F_BODY, col(pal::text2), k);
    text(vx + 90, y, F_BODY, col(pal::dim), what);
    y += 21;
  }
  y += 14;
  line("About");
  text(vx, y, F_BODY, col(pal::text), APP_NAME " " APP_VERSION ", open source under the MIT licence");
  y += 24;
  para({vx, y, rw, 90}, F_BODY, col(pal::dim), "This version can only look. It asks the console questions and has no way to change anything on it.", 19);
  y += 44;
  para({vx, y, rw, 60}, F_SMALL, col(pal::soft), "Not made, endorsed or supported by Ubiquiti. UniFi is a trademark of Ubiquiti Inc.", 17);
  if (key(VK_ESCAPE) || (in.pressed && !box.has(in.mx, in.my))) g_over = Over::None;
}
}  // namespace

void openFind() {
  g_over = Over::Find;
  g_find.clear();
  g_find.focused = true;
  g_findAt = 0;
  g_findScroll = {};
  dirty(2);
}
void choose(const R& anchor, std::string_view hint, std::function<std::vector<Choice>(const std::string&)> make, std::function<void(const std::string&)> took) {
  if (!painting()) return;
  g_choose = {anchor, std::string(hint), "\x01", std::move(make), std::move(took), {}, {}, 0, {}};
  g_choose.field.focused = true;
  g_over = Over::Choose;
  dirty(2);
}
void openSettings() {
  g_over = Over::Settings;
  dirty(2);
}
bool overlayOpen() { return g_over != Over::None; }
void overlays() {
  const float a = anim(hid("over"), overlayOpen() && g_over != Over::Choose ? 1.f : 0.f, 26.f);
  if (a > 0.01f) fill({0, 0, G.W, G.H}, col(0x020306, 0.55f * a));
  if (g_over == Over::Find) findOver();
  else if (g_over == Over::Settings) settingsOver();
  else if (g_over == Over::Choose) chooseOver();
}

}  // namespace app
