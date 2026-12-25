// What surrounds every page: the sidebar, the tools at the top right, news about the connection, and the boxes
// that open over a page (Find, Settings, the one that asks before a change).
#include "../app.h"

#include <shellapi.h>

#include <mutex>

namespace app {

namespace {
enum class Over : uint8_t { None, Find, Settings, Confirm } g_over = Over::None;
bool g_choosing = false;  // a list to pick from is open, over the page or over one of those
bool g_fresh = false;     // what is on top was opened in this frame
struct {
  R anchor;
  std::string hint, last;
  std::function<std::vector<Choice>(const std::string&)> make;
  std::function<void(const std::string&)> took;
  bool several = false;
  TextField field;
  std::vector<Choice> list;
  int at = 0;
  Scroll scroll;
} g_choose;
struct {
  net::Change what;
  bool sent = false;     // and this box shows how it goes
  double ready = 0;      // the button that sends it works from here on, not under a double click
  std::string title;     // as it was when it was asked: a new name would change it
  TextField field;       // for a name or an address
  Form form;             // what can still be picked
  bool enter = false;    // whether the Enter key confirms it
  float w = 460;         // how wide the box is
  bool touched = false;  // somebody has begun to fill it in, so that what is missing is worth a warning
  float top = 0, high = 0;  // while there is such a form the box keeps its place, in a window of this height
  float bottom = 0;         // where the box ends
  Scroll scroll;            // of the form, in a window that hasn't room for all of it
  const TextField* seen = nullptr;  // the field it was scrolled to last
  bool used = false;                // something was typed or clicked in it, which a click beside the box doesn't throw away
} g_confirm;
double g_told = 0;  // the change whose result that box has shown
std::mutex g_newsMu;
std::vector<std::pair<std::string, int>> g_news;  // what else is to be said for a moment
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
  int l = d.updating() ? 1 : d.online() ? 0 : 2;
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
    case net::Check::OnEvents: go(Page::Logs); break;
    case net::Check::OnTree: go(Page::Ports, "tree"); break;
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
  const float need = 30 + 34 + 30.f * N->devices.size() + 34 + 180 + 34 + 90;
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
    const bool on = view().page == p || (p == Page::Clients && view().page == Page::History);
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
    const std::string state = d.online() && !d.updating() ? "" : net::stateName(d);
    const float whole = b.r() - 10 - (b.x + 38), sw = state.empty() ? 0 : textW(F_SMALL, state) + 10;
    const float left = whole - textC(b.x + 38, b.cy(), F_BODY, col(on || hov ? pal::text : pal::text3), fit(F_BODY, d.name, whole - sw)) - 10;
    const R spark{b.r() - 10 - std::min(62.f, left), b.y + 6, std::min(62.f, left), 18};
    if (!state.empty()) {
      textC(b.r() - 10, b.cy(), F_SMALL, col(d.updating() ? pal::warn : pal::badText), state, 2);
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
  page(Page::Ports, I_PORTS, "Ports", "");
  page(Page::Networks, I_NETWORKS, "Networks", count(N->networks.size()));
  page(Page::Firewall, I_FIREWALL, "Firewall", count(mine));
  page(Page::Blocked, I_BLOCKED, "Blocked", "");
  head("HISTORY");
  page(Page::Logs, I_EVENTS, "Logs", "");
  page(Page::Flows, I_FLOWS, "Flows", "");
  page(Page::Traffic, I_TRAFFIC, "Traffic", "");
  popClip();

  const R f{x, r.b() - foot, w, 34};
  if (N->demo) {
    if (button(f, "Connect to a Console")) disconnect();
    return;
  }
  fill({r.x, r.b() - foot - 1, r.w - 1, 1}, col(pal::border));
  const bool fine = link_.phase == net::Link::Live;
  mark(f.x + 20, f.cy() - 4, link_.phase == net::Link::Connecting || link_.phase == net::Link::Trouble ? 1 : fine ? 0 : 2);
  textC(f.x + 38, f.cy() - 4, F_SMALL, col(pal::dim), fine ? fc::fmt("Live, %.0f ms response", link_.ms) : link_.phase == net::Link::Connecting ? "Connecting" : link_.phase == net::Link::Trouble ? "Not responding" : "Not connected");
}

// ---- top right --------------------------------------------------------------------------------------
void findBox(const R& r) {
  const bool hov = hover(r);
  card(r, 8, col(pal::field), col(hov ? pal::borderHover : pal::border));
  icon("M7 11.500a4.500 4.500 0 1 0 0-9 4.500 4.500 0 0 0 0 9zM10.500 10.500L14 14", r.x + 11, r.cy() - 7, 14, col(pal::dim), 1.5f);
  textC(r.x + 32, r.cy(), F_BODY, col(hov ? pal::text2 : pal::dim), "Search");
  const float w = textW(F_KEY, "Ctrl K") + 10;
  const R k{r.r() - w - 6, r.cy() - 9, w, 18};
  if (r.w >= 200) rstroke(k, 4, col(0x252B39)), textC(k.cx(), k.cy(), F_KEY, col(pal::dim), "Ctrl K", 1);
  if (hov) cursor(IDC_HAND);
  if (clicked(r)) openFind();
}
float headerTools(float right, float cy) {
  static const char* levels[] = {"Off", "Subtle", "Vivid", "Max"};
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
    if (hov) cursor(IDC_HAND), tip("HDR brightness");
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
  const char* act = trouble ? "Retry" : "Reconnect";
  const float w = buttonW(act), tw = a.w - 38 - 14 - w - 8;
  const std::string s = l.text + (fc::unixNow() - l.good < 3 ? "" : " Showing data from " + fc::agoOf(l.good) + ".");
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
    text(a.cx(), cy, F_BOLD, col(pal::text2), "Loading", 1);
    return true;
  }
  mark(a.cx(), cy - 34, bad ? 2 : 1);
  text(a.cx(), cy - 14, F_BOLD, col(pal::text), wrong ? "The certificate has changed" : bad ? "Access denied by the console" : "Console unreachable", 1);
  const R box{a.cx() - 220, cy + 12, 440, 80};
  const std::string say = link_.text + (bad ? "" : " Retrying automatically.");
  const float h = para(box, F_BODY, col(pal::dim), say, 19, false);
  para(box, F_BODY, col(pal::dim), say, 19, true, true);
  const char *first = bad ? "Reconnect" : "Retry", *second = bad ? "Retry" : "Use Another Console";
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
  std::string flows;  // what to look for in the flows
  std::string log;    // or in the console's log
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
  auto client = [&](const net::Client& c, const char* kind) {
    std::string flat = c.mac;
    std::erase(flat, ':');
    const net::Network* w = N->network(c.networkId);
    const int s = match(words, nameOf(c), {c.host, c.ip, c.fixedIp, c.dns, c.mac, flat, c.maker, c.model, c.ssid, w ? w->name : "", placeOf(*N, c), c.note});
    const std::string at = c.online ? placeOf(*N, c) : c.seen > 0 ? "last seen " + fc::agoOf(c.seen) : "";
    add(s ? s + (c.online ? 5 : 0) : 0, {0, nameOf(c), at + (at.empty() || c.ip.empty() ? "" : "  \xC2\xB7  ") + c.ip, kind, c.wired ? I_CABLE : I_WIFI, c.online ? c.wired ? acc(pal::green) : acc(bandColor(c.band)) : col(pal::faint), {Page::Clients, c.mac}});
  };
  for (const net::Client& c : N->clients) client(c, c.online ? "Client" : "Offline");
  if (!words.empty() && N->known)
    for (const auto& [mac, c] : *N->known)
      if (!c.mac.empty() && !N->client(mac)) client(c, "Inactive");
  for (const net::Device& d : N->devices) {
    const int s = match(words, d.name, {d.model, d.ip, d.mac, "device", d.kind == net::Kind::Ap ? "access point" : d.kind == net::Kind::Switch ? "switch" : "gateway router"});
    add(s ? s + (words.empty() ? 3 : 1) : 0,
        {0, d.name, d.model + (d.ip.empty() ? "" : "  \xC2\xB7  " + d.ip), "Device", d.kind == net::Kind::Ap ? I_AP : d.kind == net::Kind::Gateway ? I_GATEWAY : I_SWITCH, acc(pal::cyan), {Page::Device, d.mac}});
    if (words.empty()) continue;
    for (const net::Port& p : d.ports)
      if (!p.name.empty()) add(match(words, p.name, {d.name}) - 1, {0, p.name, d.name + ", port " + std::to_string(p.idx), "Port", I_CABLE, col(pal::soft), {Page::Device, d.mac}, p.idx});
  }
  for (const net::Network& w : N->networks) add(match(words, w.name, {w.subnet, "network vlan " + std::to_string(w.vlan)}), {0, w.name, w.subnet, "Network", I_NETWORKS, acc(hueOf(&w)), {Page::Networks, w.id}});
  for (const net::Wlan& w : N->wlans) add(match(words, w.name, {"wi-fi wifi wireless ssid"}), {0, w.name, w.security, "Wi-Fi", I_WIFI, acc(pal::cyan), {Page::Wifi}});
  if (!words.empty())
    for (const net::Policy& p : N->policies)
      if (!p.builtin && !p.name.empty()) add(match(words, p.name, {"firewall policy"}) - 2, {0, p.name, zoneName(*N, p.from.zoneId) + " to " + zoneName(*N, p.to.zoneId), "Policy", I_FIREWALL, col(pal::soft), {Page::Firewall, p.id}});
  if (!words.empty()) {
    for (const net::Forward& f : N->forwards) {
      const net::Client* c = net::clientAt(*N, f.to);
      const std::string who = c ? nameOf(*c) : f.to;
      add(match(words, f.name.empty() ? "Port " + f.port : f.name, {"port forward", f.port, who, f.to}) - 1, {0, f.name.empty() ? "Port " + f.port : f.name, f.port + " to " + who, "Port Forward", I_FIREWALL, col(f.on ? pal::soft : pal::faint), {Page::Firewall, f.id}});
    }
    for (const net::DnsRecord& d : N->dns) add(match(words, net::nameOf(d), {"dns record", net::typeName(d.type), d.value}) - 1, {0, net::nameOf(d), std::string(net::typeName(d.type)) + "  \xC2\xB7  " + d.value, "DNS Record", I_NETWORKS, col(d.on ? pal::soft : pal::faint), {Page::Networks, "dns:" + d.id}});
    for (const net::Detour& d : N->detours) add(match(words, d.name, {"policy-based route", fc::join(d.values, " ")}) - 1, {0, d.name, N->links.count(d.link) ? "Over " + N->links.at(d.link) : "", "Policy-Based Route", I_NETWORKS, col(d.on ? pal::soft : pal::faint), {Page::Networks, "routes"}});
    for (const net::ContentFilter& f : N->filters) add(match(words, f.name, {"content filter", f.ads ? "ad blocking" : ""}) - 1, {0, f.name, "", "Content Filter", I_BLOCKED, col(f.on ? pal::soft : pal::faint), {Page::Blocked, "rules:" + f.id}});
  }
  struct Place {
    const char *name, *also, *ico;
    View to;
  };
  static const Place pages[] = {{"Overview", "", I_OVERVIEW, {Page::Overview}}, {"Clients", "", I_CLIENTS, {Page::Clients}}, {"Wi-Fi", "channels", I_WIFI, {Page::Wifi}}, {"Wi-Fi History", "channel changes signal utilisation retries", I_WIFI, {Page::Wifi, "history"}}, {"Ports", "", I_PORTS, {Page::Ports, "ports"}}, {"Spanning Tree", "stp root bridge", I_PORTS, {Page::Ports, "tree"}}, {"Port History", "connected disconnected", I_PORTS, {Page::Ports, "history"}},
                                {"Networks", "", I_NETWORKS, {Page::Networks}}, {"DHCP Leases", "ip addresses", I_NETWORKS, {Page::Networks, "leases"}}, {"DNS Records", "local domains hosts cname", I_NETWORKS, {Page::Networks, "dns"}}, {"Routes", "routing table", I_NETWORKS, {Page::Networks, "routes"}}, {"Policy-Based Routes", "vpn kill switch", I_NETWORKS, {Page::Networks, "routes"}},
                                {"Firewall", "", I_FIREWALL, {Page::Firewall}}, {"Port Forwards", "port forwarding nat upnp open ports", I_FIREWALL, {Page::Firewall}}, {"Blocked", "", I_BLOCKED, {Page::Blocked}}, {"Blocking Rules", "intrusion prevention ips exclusions suppressed signatures", I_BLOCKED, {Page::Blocked, "rules"}},
                                {"Region Blocking", "country countries geo", I_BLOCKED, {Page::Blocked, "rules:region"}}, {"Content Filters", "ad blocking ads safe search", I_BLOCKED, {Page::Blocked, "rules"}},
                                {"Events", "logs", I_EVENTS, {Page::Logs, "events"}}, {"System Log", "", I_EVENTS, {Page::Logs, "system"}}, {"Audit", "logs admin changes settings", I_EVENTS, {Page::Logs, "audit"}}, {"Flows", "", I_FLOWS, {Page::Flows}}, {"Traffic", "", I_TRAFFIC, {Page::Traffic}}, {"Data Usage", "internet month traffic", I_TRAFFIC, {Page::Traffic, "usage"}}};
  for (const Place& p : pages)
    if (!words.empty()) add(match(words, p.name, {p.also}), {0, p.name, "", "Page", p.ico, col(pal::text2), p.to});
  if (const net::Device* g = N->gateway(); g && !words.empty()) add(match(words, "Speed Test", {"internet bandwidth"}), {0, "Speed Test", g->name, "Page", I_GATEWAY, col(pal::text2), {Page::Device, g->mac}});
  std::stable_sort(v.begin(), v.end(), [](const Hit& a, const Hit& b) { return a.score > b.score; });
  if (v.size() > 60) v.resize(60);
  // An address or a domain out there is in no list here, but it may be in the log.
  if (const std::string s = fc::trim(q); s.size() > 2) v.push_back({0, "Flows matching \xE2\x80\x9C" + s + "\xE2\x80\x9D", "", "Flows", I_FLOWS, col(pal::text2), {Page::Flows}, 0, s});
  if (const std::string s = fc::trim(q); s.size() > 2) v.push_back({0, "System log entries matching \xE2\x80\x9C" + s + "\xE2\x80\x9D", "", "System Log", I_EVENTS, col(pal::text2), {Page::Logs}, 0, "", s});
  return v;
}

void findOver() {
  const float w = std::min(620.f, G.W - 60);
  static std::vector<Hit> hits;
  static uint64_t seen = ~0ull;
  static std::string last = "\x01";
  const std::string q = fc::trim(g_find.value());
  if (!q.empty())
    for (const char* part : {"site", "dns", "detours", "filters"}) live->want(part, part[0] == 's' ? 3600 : 300);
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
  textField(g_find, {box.x + 10, box.y + 10, box.w - 20, 38}, "Search clients, devices, networks, IPs, ports and flows", true);
  if (!n) {
    text(box.cx(), box.y + 64, F_BODY, col(pal::dim), "No results", 1);
  }
  const int before = g_findAt;
  while (key(VK_DOWN)) g_findAt++;
  while (key(VK_UP)) g_findAt--;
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
    if (!h.flows.empty()) return showFlows({.text = h.flows});
    if (!h.log.empty()) return showLog({.text = h.log});
    if (h.port) selectPort(h.to.id, h.port);
    go(h.to.page, h.to.id);
    return;
  }
  if (key(VK_ESCAPE) || dismissed(box)) g_over = Over::None;
}

// ---- a list to pick from --------------------------------------------------------------------------------------
void chooseOver() {
  auto& c = g_choose;
  const std::string q = fc::trim(c.field.value());
  static uint64_t seen = 0;
  const bool opened = c.last == "\x01";
  auto make = [&] {  // names that begin with what was typed come first
    c.list = c.make(q), seen = news;
    if (!q.empty()) std::stable_partition(c.list.begin(), c.list.end(), [low = fc::lower(q)](const Choice& x) { return fc::startsWith(fc::lower(x.name), low); });
  };
  if (q != c.last) c.last = q, c.at = 0, c.scroll = {}, make();
  else if (seen != news) make();  // some lists are still on their way when they are opened
  const int n = static_cast<int>(c.list.size());
  constexpr float kRow = 30;
  const float foot = c.several ? 36.f : 0.f, w = std::max(c.anchor.w, 320.f), listH = std::max(1, std::min(n, 9)) * kRow, h = 46 + listH + 6 + foot;
  float y = c.anchor.b() + 4;
  if (y + h > G.H - 8) y = std::max(8.f, c.anchor.y - h - 4);
  const R box{std::clamp(c.anchor.x, 8.f, std::max(8.f, G.W - w - 8)), y, w, h};
  shadow(box, 10, 18, 0.85f);
  card(box, 10, col(0x131722), col(0x2A3348));
  textField(c.field, {box.x + 7, box.y + 7, box.w - 14, 30}, c.hint, true);
  if (!n) textC(box.cx(), box.y + 46 + kRow / 2, F_BODY, col(pal::dim), "No results", 1);
  const int before = c.at;
  if (opened && !c.several)  // it begins at what is picked now
    for (int i = 0; i < n; i++)
      if (c.list[i].on) c.at = i;
  while (key(VK_DOWN)) c.at++;
  while (key(VK_UP)) c.at--;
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
    float x = row.x + 9;
    if (c.several) {
      const R b{x, row.cy() - 7.5f, 15, 15};
      card(b, 4, o.on ? acc(pal::cyan, 0.9f) : col(pal::field), o.on ? acc(pal::cyan) : col(pal::borderHover));
      if (o.on) icon("M3.6 8.4l2.9 2.9 6-6.400", b.x, b.y, 15, col(0x04131A), 2.f);
      x += 23;
    }
    if (o.ico) icon(o.ico, x, row.cy() - 7, 14, o.tint, 1.4f);
    else if (o.on && !c.several) icon("M3.6 8.4l2.9 2.9 6-6.400", x, row.cy() - 7, 14, acc(pal::cyan), 1.8f);
    if (o.ico || !c.several) x += 23;
    const float sw = std::min(textW(F_SMALL, o.sub), row.w * 0.5f);
    textC(row.r() - 9, row.cy(), F_SMALL, col(pal::dim), fit(F_SMALL, o.sub, sw + 1), 2);
    textC(x, row.cy(), F_BODY, col(pal::text), fit(F_BODY, o.name, row.r() - 20 - sw - x));
    if (hov) cursor(IDC_HAND);
    if (clicked(row)) c.at = i, took = true;
  }
  popClip();
  bool done = false;
  if (c.several) {
    const float bw = buttonW("Done", B_TOOL);
    done = button({box.r() - 8 - bw, box.b() - 34, bw, 26}, "Done", B_TOOL);
  }
  if (took) {
    const std::string key_ = c.list[c.at].key;
    g_confirm.touched = true;
    dirty(2);
    if (!c.several) return g_choosing = false, c.took(key_);
    c.took(key_);
    make();
    c.field.anchor = 0, c.field.caret = c.field.w.size();  // the next name takes the place of this one
  }
  if (done || key(VK_ESCAPE) || dismissed(box)) g_choosing = false, dirty(2);
}

// ---- before a change ---------------------------------------------------------------------------------------------
bool under(const net::Changing& c) { return c.phase == net::Changing::Sending || c.phase == net::Changing::Waiting; }
/** Puts what is there now into the field: to be typed over or, for an address a client happens to have, to be kept. */
void fillIn() {
  using C = net::Change;
  C& c = g_confirm.what;
  if (!net::typed(c) || c.was) return;
  const net::Device* d = c.kind == C::Title ? N->device(c.id) : nullptr;
  const net::Client* k = N->client(c.id) ? N->client(c.id) : N->record(c.id);
  if (c.kind == C::Title ? !d : !N->record(c.id)) return;  // its record can still be on the way
  c.was = net::present(*N, c);
  std::string s = *c.was;
  if (s.empty()) s = d ? d->name : c.kind == C::Name ? nameOf(*k) : c.kind == C::Address ? k->ip : c.kind == C::Host ? net::hostFor(*N, *k) : "";
  g_confirm.field.set(s);
  if (c.kind != C::Note) g_confirm.field.anchor = 0;
  g_confirm.field.focused = true;
}
/** What is shown in the box should be how it is now, and some of it is only read while somebody wants it. */
void keepFresh(const net::Change& c) {
  using C = net::Change;
  if (!live) return;
  if (net::aboutRecord(c)) live->want("records", 5);
  if (c.kind == C::Limit) live->want("limits", 5);
  if (c.kind == C::Type) live->want("types", 86400);
  if (c.kind == C::Host) live->want("site", 3600), live->want("dns", 30);  // no other name should be the same
  if (c.kind == C::Exclude) live->want("exclusions", 5);
  if (net::aboutSetup(c) || net::aboutPolicy(c)) live->want(net::parts(c)[0].c_str(), 5);
  if (c.kind == C::SetRadio) live->want("allowed", 600), live->want("tuning", 60), live->want("scans", 120);
  if (!net::aboutItem(c)) return;
  live->want(net::parts(c)[0].c_str(), 5);
  if (std::holds_alternative<net::DnsRecord>(*c.item)) live->want("site", 3600);
  if (std::holds_alternative<net::ContentFilter>(*c.item)) live->want("topics", 3600);
}
/** What it does to the connection of the PC this runs on, for one that does something to it. */
std::string toThisPc(const net::Change& c) {
  using C = net::Change;
  switch (c.kind) {
    case C::Internet: return "This is the PC Linkglass runs on.";
    case C::Reconnect: return "This is the PC Linkglass runs on, which is offline until then.";
    case C::Wifi: return "This PC is connected to it. To enable it again you will need another connection to the console.";
    case C::FullScan: return "This PC is connected through it and can lose its connection.";
    case C::SetPort: return "This PC is connected through this port. If it loses its connection, the change can't be undone from here.";
    case C::SetRadio: return std::string("This PC is connected through it and is offline for ") + net::radioOff(*N, c) + ".";
    case C::SetWifi: {
      const auto *w = c.setup ? std::get_if<net::WifiSetup>(c.setup.get()) : nullptr, *was = c.shown ? std::get_if<net::WifiSetup>(c.shown.get()) : nullptr;
      const bool key = w && w->password, off = w && was && !w->off.empty() && !net::sameTimes(w->off, was->off);
      if (off) return std::string("This PC is connected to it") + (key ? ", and needs the new password to connect again. " : ". ") + "While the network is off, it needs another connection to the console.";
      return key ? "This PC is connected to it, and needs the new password to connect again." : "This PC is connected to it and is offline for a moment.";
    }
    default: return "This PC is connected through it and goes offline as well.";
  }
}
/** Whether the button that sends it is red: something goes off or away by it. */
bool grave(const net::Change& c) {
  using C = net::Change;
  switch (c.kind) {
    case C::Restart:
    case C::PowerCycle:
    case C::Update:
    case C::Revert:
    case C::Remove:
    case C::Delete:
    case C::Forget: return true;
    case C::FullScan: return N->device(c.id) && !N->device(c.id)->scanRadio;
    case C::Exclude: return c.on;
    case C::Policy:
      if (const net::Policy* p = c.on ? N->policy(c.id) : nullptr) {
        net::Policy then = *p;
        then.on = true;
        return net::opensUp(*N, then);
      }
      return !c.on;
    case C::Wifi:
    case C::Internet:
    case C::Access:
    case C::Create: return !c.on;
    default: break;
  }
  if (c.rule) return net::opensUp(*N, *c.rule) && !(c.before && net::opensUp(*N, *c.before));
  if (!c.setup || !c.shown) return false;
  if (const auto *a = std::get_if<net::PortSetup>(c.shown.get()), *b = std::get_if<net::PortSetup>(c.setup.get()); a && b) return (a->on && !b->on) || (a->poe != b->poe && b->poe == "off");
  if (const auto *a = std::get_if<net::WifiSetup>(c.shown.get()), *b = std::get_if<net::WifiSetup>(c.setup.get()); a && b) return b->password || a->lock != b->lock;
  return false;
}
void confirmOver() {
  net::Change& c = g_confirm.what;
  fillIn();
  const bool allowed = cfg.changes || N->demo, form = g_confirm.form && allowed && !g_confirm.sent && !masked();
  const auto state = live ? live->changing() : nullptr;
  keepFresh(c);
  if (form && active() && (in.pressed || !in.keys.empty() || !in.chars.empty())) g_confirm.touched = true;
  const bool note = c.kind == net::Change::Note;
  const float w = std::min(allowed && !masked() ? g_confirm.w : 460.f, G.W - 40), inner = w - 48;  // a wide form comes after the question whether changes are allowed
  std::string wrong;
  const float formH = form ? g_confirm.form({0, 0, inner, 0}, c, wrong, false) : 0;
  if (form) g_confirm.title = net::question(*N, c);  // it goes with what is picked
  const std::string no = masked() ? "Changes aren't available while names are hidden." : g_confirm.sent ? "" : net::barred(*N, c);
  std::string title = g_confirm.title;
  std::vector<std::pair<std::string, Color>> say;
  int mark_ = -1;
  bool busy = false;
  if (g_confirm.sent && state) {
    busy = under(*state);
    const Color ink = col(pal::text2);
    if (busy) say = {{net::underWay(c, state->phase == net::Changing::Waiting), ink}};
    else if (state->phase == net::Changing::Done && state->text.empty()) return void(g_over = Over::None);  // the notice at the bottom says so
    else g_told = state->at, say = {{state->text, ink}}, mark_ = state->phase == net::Changing::Failed ? 2 : 1, title = state->phase == net::Changing::Failed ? "Change Failed" : state->phase == net::Changing::Unsure ? "Change Not Confirmed" : "Change Applied";
  } else if (!no.empty() && (masked() || !g_confirm.form)) {
    say = {{no, col(pal::text2)}};
  } else if (!allowed) {
    title = "Allow changes to this console?";
    say = {{"Linkglass is read-only until you allow changes. You confirm each change before it is sent, and can turn this off again in Settings.", col(pal::text2)}};
  } else if (form && (!wrong.empty() || !(wrong = net::invalid(*N, c)).empty() || !(wrong = no).empty())) {
    say = {{wrong, col(g_confirm.touched ? pal::warn : pal::dim)}};
  } else {
    for (const std::string& s : net::effects(*N, c)) say.push_back({s, col(pal::text2)});
    if (std::any_of(N->clients.begin(), N->clients.end(), [&](const net::Client& k) { return isThisPc(k) && net::cutsOff(*N, c, k.mac); }))
      say.push_back({toThisPc(c), col(pal::warn)});
  }

  const bool asking = !g_confirm.sent && (no.empty() || (g_confirm.form && !masked())), typing = asking && allowed && net::typed(c);
  const float lead = busy || mark_ >= 0 ? 26.f : 0.f, head = 34 + para({0, 0, inner, 0}, F_MED, {}, title, 24, false);
  float need = typing ? note ? 144.f : 66.f : 0.f;
  for (auto& [s, ink] : say) need += para({0, 0, inner - lead, 0}, F_BODY, ink, s, 19, false) + 8;
  // The form moves where there isn't room for all of it. What the change will do stays in sight.
  const float formShown = std::min(formH, std::max(150.f, G.H - 40 - head - 74 - need));
  const bool cut = formShown < formH;
  if (cut) need += 8;
  const float high = need + formShown + head + 74;
  if (!form || g_confirm.high != G.H) g_confirm.top = std::max(20.f, (G.H - high) / 2 - 20), g_confirm.high = form ? G.H : 0;
  const R box{(G.W - w) / 2, std::clamp(g_confirm.top, 20.f, std::max(20.f, G.H - high - 20)), w, high};
  g_confirm.bottom = box.b();
  if (form && active() && (!in.chars.empty() || (in.pressed && box.has(in.downX, in.downY)))) g_confirm.used = true;
  shadow(box, 14, 30, 0.9f);
  card(box, 14, col(pal::panel), col(0x2A3348));
  para({box.x + 24, box.y + 20, inner, 200}, F_MED, col(pal::text), title, 24);
  float y = box.y + head;
  if (busy) moving(), spinner(box.x + 32, y + 9, 7, acc(pal::cyan));
  if (mark_ >= 0) mark(box.x + 31, y + 9, mark_);
  if (form) {
    const R part{box.x + 1, y - 4, w - 2, formShown + 4};
    inFocus = {};
    if (cut) pushClip(part);
    const float off = cut ? scroll(g_confirm.scroll, part, formH + 4) : 0;
    g_confirm.form({box.x + 24, y - off, inner, 0}, c, wrong, true);
    if (cut) {
      popClip();
      fill({part.x, part.b(), part.w, 1}, col(pal::border));
      if (inFocus.field != g_confirm.seen && inFocus.field) scrollTo(g_confirm.scroll, inFocus.at.y + off - part.y - 8, inFocus.at.h + 16, part.h);
      g_confirm.seen = inFocus.field;
      y += 8;
    }
    y += formShown;
  }
  if (typing) {
    const float fh = note ? 112.f : 34.f;
    if (note) textArea(g_confirm.field, {box.x + 24, y, inner, fh}, "Note", 2000);
    else textField(g_confirm.field, {box.x + 24, y, inner, fh}, c.kind == net::Change::Address ? "IP address" : c.kind == net::Change::Host ? "nas.home.arpa" : "Name");
    c.text = fc::trim(g_confirm.field.value());
    wrong = net::invalid(*N, c);
    if (c.text != net::present(*N, c)) textC(box.x + 24, y + fh + 14, F_SMALL, col(pal::warn), fit(F_SMALL, wrong, inner));
    y += fh + 32;
  }
  for (auto& [s, ink] : say) y += para({box.x + 24 + lead, y, inner - lead, 400}, F_BODY, ink, s, 19) + 8;

  const std::string go = allowed ? net::verb(*N, c) : "Allow Changes", other = asking ? "Cancel" : "Close";
  float right = box.r() - 24;
  const float by = box.b() - 24 - 34;
  if (asking) {
    const float gw = std::max(96.f, buttonW(go));
    // One change at a time, and none that would leave everything as it is.
    const bool idle = typing ? c.text == net::present(*N, c) : form && (net::aboutSetup(c) || net::aboutPolicy(c) ? net::untouched(c) : (c.kind == net::Change::Save || c.kind == net::Change::Led || net::aboutRecord(c)) && net::shows(*N, c));
    const bool can = now() >= g_confirm.ready && !(state && under(*state)) && wrong.empty() && !idle;
    if (button({right - gw, by, gw, 34}, go, allowed && grave(c) ? B_DANGER : B_GO, can) || ((typing || (form && g_confirm.enter)) && can && (key(VK_RETURN) || keyWith(VK_RETURN, true)))) {
      if (!allowed) cfg.changes = true, saveSettings(), g_confirm.ready = now() + 0.5;
      else if (live->change(c)) g_confirm.sent = true, g_confirm.form = nullptr;
      dirty(2);
    }
    if (now() < g_confirm.ready) moving();
    right -= gw + 10;
  }
  const float ow = std::max(86.f, buttonW(other));
  if (button({right - ow, by, ow, 34}, other) || key(VK_ESCAPE) || (!(form && g_confirm.used) && dismissed(box))) g_over = Over::None, dirty(2);
}
struct Note {
  double at;  // when it came to this, which also tells them apart
  bool under;
  int mark;
  std::string text;
  double stay, since = 0;
};
std::vector<Note> g_notes;
double g_noted = 0;  // how far the last change was
/** How the last changes went, for a moment each. What a box says about its own change isn't said twice. */
void notice() {
  std::vector<Note>& notes = g_notes;
  const auto c = live ? live->changing() : nullptr;
  {
    static double count = 0;
    std::lock_guard<std::mutex> lk(g_newsMu);
    for (auto& [text, how] : g_news) notes.push_back({count -= 1, false, how, std::move(text), how ? 12. : 5.});
    g_news.clear();
  }
  if (!c || c->at != g_noted) std::erase_if(notes, [](const Note& x) { return x.under; });  // that one has come further, or its console is gone
  if (c && c->at != g_noted) {
    g_noted = c->at;
    // What was done, and what the console said about it: a warning can come with a change that was made.
    const bool done = c->phase == net::Changing::Done, clean = done && c->text.empty();
    if (under(*c)) notes.push_back({g_noted, true, 0, net::named(*N, c->what, net::underWay(c->what, false)), 1e9});
    else notes.push_back({g_noted, false, c->phase == net::Changing::Failed ? 2 : clean ? 0 : 1, done && c->works ? c->noted + (clean ? "" : ". " + c->text) : net::named(*N, c->what, c->text), clean ? 5. : 20.});
  }
  std::erase_if(notes, [](const Note& x) { return x.at == g_told || (x.since && now() - x.since > x.stay); });
  const bool above = g_over == Over::Confirm && g_confirm.bottom > G.H - 70;  // they would hide the buttons of a box that comes down this far
  float y = above ? 22 : G.H - 22 - updateBarH();
  for (size_t i = notes.size(); i-- > 0;) {  // the latest at the edge, and those from before next to it
    Note& x = notes[i];
    if (x.at == g_noted && g_over == Over::Confirm && g_confirm.sent) continue;
    if (!x.since) x.since = now();
    moving();
    const double age = now() - x.since;
    const float a = static_cast<float>(std::clamp(std::min(age / 0.15, (x.stay - age) / 0.4), 0., 1.));
    const float w = std::min({G.W - kSide - 60, 640.f, textW(F_BODY, x.text) + 62}), h = std::max(40.f, para({0, 0, w - 58, 0}, F_BODY, {}, x.text, 19, false) + 21);
    const R box{kSide + (G.W - kSide - w) / 2, above ? y : y - h, w, h};
    shadow(box, 10, 18, 0.7f * a);
    card(box, 10, col(0x131722, a), col(0x2A3348, a));
    const float cy = box.y + 20;
    if (x.under) spinner(box.x + 22, cy, 7, acc(pal::cyan, a));
    else mark(box.x + 22, cy, x.mark);
    if (h > 41) para({box.x + 40, box.y + 11, w - 58, h}, F_BODY, col(pal::text, a), x.text, 19);
    else textC(box.x + 40, cy, F_BODY, col(pal::text, a), fit(F_BODY, x.text, w - 56));
    y += above ? h + 8 : -h - 8;
  }
}

// ---- Settings --------------------------------------------------------------------------------------------------
Scroll g_settingsScroll;
void settingsOver() {
  static float all = 560;  // how high it is under its title, as it was drawn last
  const float w = 560, h = std::min(68 + all, G.H - 40);
  const R box{(G.W - w) / 2, std::max(20.f, (G.H - h) / 2 - 20), w, h}, part{box.x + 1, box.y + 60, w - 2, h - 61};
  shadow(box, 14, 30, 0.9f);
  card(box, 14, col(pal::panel), col(0x2A3348));
  const float x = box.x + 26, vx = box.x + 150, rw = box.r() - 26 - vx;
  text(x, box.y + 22, F_MED, col(pal::text), "Settings");
  const float cw = buttonW("Close");
  if (button({box.r() - 20 - cw, box.y + 18, cw, 32}, "Close")) g_over = Over::None;
  pushClip(part);
  const float first = box.y + 68 - scroll(g_settingsScroll, part, all + 7);
  float y = first;
  auto line = [&](const char* name) { text(x, y, F_BODY, col(pal::dim), name); };

  line("Console");
  if (N->demo) {
    text(vx, y, F_BODY, col(pal::text), "Demo network (no console connected)");
    y += 26;
    if (link(vx, y, F_BODY, "Connect to a Console", acc(pal::cyan))) g_over = Over::None, disconnect();
  } else {
    text(vx, y, F_BODY, col(pal::text), fit(F_BODY, N->console + (N->models.count(N->consoleCode) ? "  \xC2\xB7  " + N->models.at(N->consoleCode) : "") + (N->app.empty() ? "" : "  \xC2\xB7  Network " + N->app), rw));
    y += 22;
    if (!cfg.host.empty() && !masked()) text(vx, y, F_BODY, col(pal::dim), cfg.host + (cfg.port == 443 ? "" : ":" + std::to_string(cfg.port)));
    y += 24;
    if (link(vx, y, F_BODY, "Disconnect and Delete API Key", acc(pal::cyan))) {
      fc::wipe(cfg.key);
      cfg.host.clear(), cfg.cert.clear(), cfg.console.clear(), cfg.changes = false;
      saveSettings();
      g_over = Over::None;
      disconnect();
    }
  }
  y += 38;
  line("HDR Brightness");
  if (G.hdr) {
    text(vx, y, F_BODY, col(pal::text), G.maxNits > 0 ? fc::fmt("Peak brightness %.0f nits, SDR white %.0f nits", G.maxNits, G.sdrNits) : fc::fmt("SDR white %.0f nits. This monitor doesn't report its peak brightness.", G.sdrNits));
    const int hit = segmented(vx, y + 26, {"Off", "Subtle", "Vivid", "Max"}, hdrLevel());
    if (hit >= 0) cfg.hdr = hit, setHdrLevel(hit), saveSettings();
    y += 68;
  } else {
    para({vx, y, rw, 40}, F_BODY, col(pal::text), "This monitor isn't in HDR mode. In HDR mode, accent colours can be brighter than white.", 19);
    y += 54;
  }
  if (!N->demo) {
    line("Changes");
    if (checkbox(vx, y + 1, "Allow Changes", cfg.changes)) cfg.changes = !cfg.changes, saveSettings(), dirty(2);
    y += 39 + para({vx + 25, y + 22, rw - 25, 40}, F_SMALL, col(pal::dim), "Restart, update and set up devices with their ports and radios, manage clients and Wi-Fi networks, and edit firewall policies, port forwards, DNS records, content filters and region blocking.", 17);
  }
  if (!N->demo) {
    line("Notifications");
    static constexpr std::pair<const char*, int> kinds[] = {{"Internet", TELL_INTERNET}, {"Devices", TELL_DEVICES}, {"Link Speed", TELL_LINKS}, {"Threats", TELL_THREATS}, {"New Clients", TELL_CLIENTS}};
    for (int i = 0; i < 5; i++)
      if (checkbox(vx + i % 3 * 128, y + 1 + i / 3 * 25, kinds[i].first, cfg.tell & kinds[i].second)) cfg.tell ^= kinds[i].second, saveSettings(), dirty(2);
    y += 52;
    const int off = cfg.tell ? notificationsOff() : 0;
    const float tw = text(vx, y, F_SMALL, off ? acc(pal::warn) : col(pal::dim), off == 1 ? "Notifications for " APP_NAME " are turned off in Windows." : off ? "Notifications are turned off in Windows." : "Shown by Windows while " APP_NAME " is running.");
    if (off ? link(vx + tw + 12, y, F_SMALL, "Windows Settings", acc(pal::cyan)) : link(vx + tw + 12, y, F_SMALL, "Send Test", acc(pal::cyan))) {
      if (off) ShellExecuteW(nullptr, L"open", L"ms-settings:notifications", nullptr, nullptr, SW_SHOWNORMAL);
      else notifyTest();
    }
    y += 36;
  }
  if (*APP_REPO) {
    line("Updates");
    bool close = false;
    y += updateSettings(vx, y, rw, close) + 19;
    if (close) g_over = Over::None;
  }
  line("Shortcuts");
  static const std::pair<const char*, const char*> keys[] = {{"Ctrl K", "Search"}, {"F5", "Refresh"}, {"Esc", "Back"}, {"Ctrl 1 to 0", "Open a page"}};
  for (int i = 0; i < 4; i++) {
    const float kx = vx + i % 2 * 160;
    text(kx, y + i / 2 * 21, F_BODY, col(pal::text2), keys[i].first);
    text(kx + (i % 2 ? 90 : 62), y + i / 2 * 21, F_BODY, col(pal::dim), keys[i].second);
  }
  y += 56;
  line("About");
  text(vx, y, F_BODY, col(pal::text), APP_NAME " " APP_VERSION ", open source under the MIT licence");
  y += 24;
  para({vx, y, rw, 90}, F_BODY, col(pal::dim), "Nothing on the console is changed without your confirmation.", 19);
  y += 26;
  y += para({vx, y, rw, 60}, F_SMALL, col(pal::soft), "Not made, endorsed or supported by Ubiquiti. UniFi is a trademark of Ubiquiti Inc.", 17) + 22;
  popClip();
  if (std::abs(y - first - all) > 0.5f) all = y - first, moving();
  if (key(VK_ESCAPE) || dismissed(box)) g_over = Over::None;
}
}  // namespace

void announce(const std::string& text, int how) {
  {
    std::lock_guard<std::mutex> lk(g_newsMu);
    g_news.push_back({text, how});
  }
  poke();
}
static void open(Over o) { g_over = o, g_choosing = false, g_fresh = true, dirty(2); }
void openFind() {
  g_find.clear();
  g_find.focused = true;
  g_findAt = 0;
  g_findScroll = {};
  open(Over::Find);
}
void choose(const R& anchor, std::string_view hint, std::function<std::vector<Choice>(const std::string&)> make, std::function<void(const std::string&)> took, bool several) {
  if (!painting()) return;
  g_choose = {anchor, std::string(hint), "\x01", std::move(make), std::move(took), several, {}, {}, 0, {}};
  g_choose.field.focused = true;
  g_choosing = g_fresh = true, dirty(2);
}
void ask(const net::Change& c, Form form, bool enter, float w) {
  if (!painting()) return;
  g_confirm = {c, false, now() + 0.35, net::question(*N, c), {}, std::move(form), enter, w};
  open(Over::Confirm);
}
void openSettings() { g_settingsScroll = {}, open(Over::Settings); }
bool overlayOpen() { return overlayLayer() != 0; }
bool confirming() { return g_over == Over::Confirm; }
bool telling() {
  const auto c = live ? live->changing() : nullptr;
  std::lock_guard<std::mutex> lk(g_newsMu);
  return !g_notes.empty() || !g_news.empty() || (c && c->at != g_noted);
}
int overlayLayer() { return g_choosing ? 2 : g_over != Over::None; }
void overlays() {
  // A tap goes down and up at once, and isn't meant for what it opened as well.
  if (g_over != Over::Confirm && (g_confirm.form || g_confirm.what.setup)) g_confirm = {};  // what somebody typed isn't kept
  auto fresh = [] {
    if (g_fresh) in.pressed = false, in.clicks.clear();
    g_fresh = false;
  };
  fresh();
  const float a = anim(hid("over"), g_over != Over::None ? 1.f : 0.f, 26.f);
  if (a > 0.01f) fill({0, 0, G.W, G.H}, col(0x020306, 0.55f * a));
  if (g_over == Over::Find) findOver();
  else if (g_over == Over::Settings) settingsOver();
  else if (g_over == Over::Confirm) confirmOver();
  if (g_choosing) {
    fresh();
    setLayer(2);
    chooseOver();
    setLayer(1);
  }
  notice();
}

}  // namespace app
