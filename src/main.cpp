// The window, the thread that draws in it, and what is remembered between runs.
#include "app.h"
#include "update.h"

#include <dwmapi.h>
#include <shellapi.h>
#include <windowsx.h>
#include <winsock2.h>
#include <iphlpapi.h>
#include <wtsapi32.h>

namespace app {

Settings cfg;
std::unique_ptr<net::Live> live;
std::shared_ptr<const net::Net> N = std::make_shared<net::Net>();
std::shared_ptr<const std::vector<net::Happening>> Log = std::make_shared<std::vector<net::Happening>>();
uint64_t news = 1, logNews = 1;
net::Link link_;
std::string env;
bool background = false;

namespace {
HWND g_hwnd = nullptr;
std::atomic<bool> g_quit{false}, g_locked{false}, g_screenOff{false};
constexpr int kCannotRun = static_cast<int>(0xC0000001);  // as after a crash, so that the version before this one comes back if it was replaced just now
std::atomic<bool> g_failed{false};  // this one can't
bool g_new = false;                 // it has just replaced that one
std::atomic<bool> g_again{false};   // a new version is in place: start it at the end
bool g_small = false;               // the window was minimised then
std::atomic<LPCWSTR> g_cursor{IDC_ARROW};
bool g_moving = false, g_demo = false, g_keep = true, g_mask = false;
View g_view;
std::vector<View> g_back;
uint64_t g_opened = 0;
std::mutex g_askMu;
std::string g_ask;  // a page the script wants opened
constexpr UINT WM_APP_CURSOR = WM_APP + 1;

std::wstring settingsFile() { return fc::appDir() + L"\\settings.json"; }
}  // namespace

// ---- which page -------------------------------------------------------------------------------
const View& view() { return g_view; }
void go(Page p, const std::string& id) {
  if (g_view.page == p && g_view.id == id) return;
  g_back.push_back(g_view);
  if (g_back.size() > 50) g_back.erase(g_back.begin());
  g_view = {p, id, ++g_opened};
  dirty(2);
}
void pick(const std::string& id) {
  if (g_view.id == id) return;
  g_view.id = id;
  dirty(2);
}
void jump(Page p, const std::string& id) {
  g_back.clear();
  g_view = {p, id, ++g_opened};
  dirty(2);
}
bool canGoBack() { return !g_back.empty(); }
void goBack() {
  if (g_back.empty()) return;
  g_view = g_back.back();
  g_back.pop_back();
  dirty(2);
}
void moving() { g_moving = true; }
bool silent() {
  if (!live || N->demo || link_.phase == net::Link::Live) return false;
  return link_.phase != net::Link::Trouble || fc::unixNow() - link_.good > 6;  // trouble may be over in a moment
}

// ---- the console ------------------------------------------------------------------------------
/** Where what happened on a console is kept. */
std::wstring eventsFile(const std::string& cert) { return fc::appDir() + L"\\events-" + fc::wide(cert.substr(0, 12)) + L".jsonl"; }
/** And since when the networks around it have been there. */
std::wstring aroundFile(const std::string& cert) { return fc::appDir() + L"\\around-" + fc::wide(cert.substr(0, 12)) + L".json"; }
void sameConsole(const std::string& was, const std::string& is) {
  if (!g_keep) return;
  MoveFileExW(eventsFile(was).c_str(), eventsFile(is).c_str(), 0);
  MoveFileExW(aroundFile(was).c_str(), aroundFile(is).c_str(), 0);
}
void openConsole(const std::string& host, int port, const std::string& cert, const std::string& key) {
  live.reset();
  const bool keep = g_keep && !g_mask;
  auto source = net::consoleSource(host, port, cert, key);
  if (g_mask) source = net::maskedSource(std::move(source));
  live = std::make_unique<net::Live>(std::move(source), keep ? eventsFile(cert) : L"", [] { poke(); }, keep ? aroundFile(cert) : L"");
  cfg.refused = false;
  jump(Page::Overview);
}
void openDemo() {
  live.reset();
  live = std::make_unique<net::Live>(net::demoSource(), L"", [] { poke(); });
  jump(Page::Overview);
}
void disconnect() {
  if (live && !N->demo && link_.phase == net::Link::Refused) cfg.refused = true;
  live.reset();
  N = std::make_shared<net::Net>(), news++;
  Log = std::make_shared<std::vector<net::Happening>>(), logNews++;
  link_ = {};
  jump(Page::Overview);
}

bool masked() { return g_mask; }

const net::Client* thisPc() { return N->thisPc(); }
bool isThisPc(const net::Client& c) { return c.online && std::find(N->here.begin(), N->here.end(), c.mac) != N->here.end(); }

// ---- settings ----------------------------------------------------------------------------------
static constexpr std::pair<const char*, int> kTell[] = {{"internet", TELL_INTERNET}, {"devices", TELL_DEVICES}, {"links", TELL_LINKS}, {"threats", TELL_THREATS}, {"clients", TELL_CLIENTS}};
void loadSettings() {
  std::string text;
  if (!fc::readFile(settingsFile(), text)) return;
  fc::JsonDoc doc(std::move(text));
  const fc::Json j = doc.root();
  cfg.host = j["host"].str(), cfg.port = std::clamp(j["port"].i(443), 1, 65535);
  cfg.cert = j["certificate"].str(), cfg.key = j["key"].str(), cfg.console = j["console"].str();
  cfg.hdr = std::clamp(j["hdr"].i(2), 0, 3);
  cfg.span = std::clamp(j["span"].i(60), 60, 86400);
  cfg.changes = j["changes"].flag();
  if (const fc::Json t = j["notifications"]) {
    cfg.tell = 0;
    for (const fc::Json one : t)
      for (auto& [name, bit] : kTell)
        if (one.str() == name) cfg.tell |= bit;
  }
  cfg.updates = j["updates"].flag(true);
  if (const fc::Json w = j["window"]; w.size() == 5) {
    cfg.place.length = sizeof cfg.place;
    cfg.place.rcNormalPosition = {w[0].i(), w[1].i(), w[2].i(), w[3].i()};
    cfg.place.showCmd = w[4].i() ? SW_SHOWMAXIMIZED : SW_SHOWNORMAL;
    const RECT& r = cfg.place.rcNormalPosition;
    cfg.placed = r.right - r.left >= 400 && r.bottom - r.top >= 300;
  }
}
void saveSettings() {
  if (!g_keep) return;
  fc::JsonOut j;
  j.obj().s("host", cfg.host).n("port", cfg.port).s("certificate", cfg.cert).s("key", cfg.key).s("console", cfg.console).n("hdr", cfg.hdr).n("span", cfg.span).b("changes", cfg.changes).arr("notifications");
  for (auto& [name, bit] : kTell)
    if (cfg.tell & bit) j.s("", name);
  j.end().b("updates", cfg.updates);
  if (cfg.placed) {
    const RECT& r = cfg.place.rcNormalPosition;
    j.arr("window").n("", r.left).n("", r.top).n("", r.right).n("", r.bottom).n("", cfg.place.showCmd == SW_SHOWMAXIMIZED).end();
  }
  fc::writeFileAtomic(settingsFile(), j.end().text());
}

namespace {
/** Can anybody see the window? Not while it is minimised, on another desktop or behind other windows, nor while the PC is locked. */
bool inView() {
  if (background) return true;  // an automated run sits behind everything on purpose, or runs while the screen is off
  if (IsIconic(g_hwnd) || g_locked || g_screenOff) return false;
  DWORD cloaked = 0;
  if (SUCCEEDED(DwmGetWindowAttribute(g_hwnd, DWMWA_CLOAKED, &cloaked, sizeof cloaked)) && cloaked) return false;
  RECT rc;
  if (!GetWindowRect(g_hwnd, &rc)) return false;
  for (int i = 0; i < 9; i++) {
    const HWND w = WindowFromPoint({rc.left + (rc.right - rc.left) * (1 + i % 3 * 2) / 6, rc.top + (rc.bottom - rc.top) * (1 + i / 3 * 2) / 6});
    if (w && GetAncestor(w, GA_ROOT) == g_hwnd) return true;
  }
  return false;
}

// ---- drawing ------------------------------------------------------------------------------------
void openByName(const std::string& s) {
  const size_t colon = s.find(':');
  const std::string page = s.substr(0, colon), name = colon == std::string::npos ? "" : s.substr(colon + 1);
  static const std::pair<const char*, Page> pages[] = {{"overview", Page::Overview}, {"device", Page::Device}, {"clients", Page::Clients}, {"history", Page::History}, {"wifi", Page::Wifi}, {"ports", Page::Ports}, {"networks", Page::Networks}, {"firewall", Page::Firewall}, {"blocked", Page::Blocked}, {"logs", Page::Logs}, {"flows", Page::Flows}, {"traffic", Page::Traffic}};
  std::string id;
  if (!name.empty()) {  // without one it is the page itself: a hidden network has no name either
    for (const net::Device& d : N->devices)
      if (d.name == name) id = d.mac;
    for (const net::Client& c : N->clients)
      if (nameOf(c) == name) id = c.mac;
    if (id.empty() && N->known)
      for (const auto& [mac, c] : *N->known)
        if (nameOf(c) == name) id = mac;
    if (page == "wifi" && N->around)
      for (const net::Neighbour& o : *N->around)
        if (o.ssid == name || o.bssid == name) id = o.bssid;
  } else if (page == "history") {  // whoever has moved about most
    int most = -1;
    for (const net::Client& c : N->clients)
      if (c.online && c.roams > most) most = c.roams, id = c.mac;
  }
  if (id.empty() && (page == "ports" || page == "networks" || page == "firewall" || page == "blocked" || page == "logs" || page == "traffic" || (page == "wifi" && name == "history"))) id = name;  // one of its tabs, or what is listed there
  for (auto& [word, p] : pages)
    if (page == word) jump(p, id);
}

void content() {
  setLayer(0);
  R area{12, 0, G.W - 24, G.H - 12};
  if (!live) {
    updateBar(area);
    return connectPage({0, 0, G.W, area.b() + 12});
  }
  sidebar({0, 0, kSide, G.H});
  area.x += kSide, area.w -= kSide;
  banner(area);
  const bool less = updateBarH() > 0;
  updateBar(area);
  if (less) pushClip({kSide, 0, G.W - kSide, area.b() + kGap / 2});  // a low window has no room for all of some pages then
  if (!waiting(area)) switch (g_view.page) {
    case Page::Overview: overview(area); break;
    case Page::Device: devicePage(area); break;
    case Page::Clients: clientsPage(area); break;
    case Page::History: historyPage(area); break;
    case Page::Wifi: wifiPage(area); break;
    case Page::Ports: portsPage(area); break;
    case Page::Networks: networksPage(area); break;
    case Page::Firewall: firewallPage(area); break;
    case Page::Blocked: blockedPage(area); break;
    case Page::Logs: logsPage(area); break;
    case Page::Flows: flowsPage(area); break;
    case Page::Traffic: trafficPage(area); break;
  }
  if (less) popClip();
  if (keyWith('K', true)) openFind();
  if (key(VK_F5) && live) live->refresh();
  if (key(VK_ESCAPE) || key(VK_BROWSER_BACK) || keyWith(VK_LEFT, false, true)) goBack();
  static const Page numbered[] = {Page::Overview, Page::Clients, Page::Wifi, Page::Ports, Page::Networks, Page::Firewall, Page::Blocked, Page::Logs, Page::Flows, Page::Traffic};
  for (int i = 0; i < 10; i++)
    if (keyWith('0' + (i + 1) % 10, true)) jump(numbered[i]);
}
void over() {
  setLayer(1);
  overlays();
  setLayer(overlayLayer());
  drawTip();
}

void render() {
  fc::nameThread(L"render");
  SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
  if (!init(g_hwnd)) {
    if (IsWindow(g_hwnd)) {  // it can have been closed already
      g_failed = true;
      if (!g_new) MessageBoxW(background ? nullptr : g_hwnd, L"Direct3D could not be started.", APP_WIDE(APP_NAME), MB_ICONERROR);
    }
    PostMessageW(g_hwnd, WM_CLOSE, 0, 0);
    return;
  }
  setHdrLevel(cfg.hdr);
  bool visible = true, focused = true;
  double looked = 0;
  uint64_t seen = ~0ull;
  LPCWSTR shape = IDC_ARROW;
  while (!g_quit) {
    const double t = fc::nowSec();
    if (t - looked > 0.3) {
      looked = t;
      if (const bool v = inView(); v != visible) visible = v, dirty(2);
      focused = background || GetForegroundWindow() == g_hwnd;
      if (live) live->visible(visible);
    }
    takeInput();
    notifications();
    if (updates() && !g_again.exchange(true)) PostMessageW(g_hwnd, WM_CLOSE, 0, 0);
    if (!visible) {
      wait(200);
      continue;
    }
    if (live) {
      if (auto n = live->net(); n != N) N = std::move(n), news++;
      if (auto l = live->log(); l != Log) Log = std::move(l), logNews++;
      link_ = live->link();
    }
    {
      std::lock_guard<std::mutex> lk(g_askMu);
      if (!g_ask.empty() && (!live || !N->devices.empty())) openByName(g_ask), g_ask.clear();
    }
    // The still layer is painted again when there is news, and once a second for what it says about time.
    const uint64_t is = (news + logNews) * 1000003 + link_.phase * 7 + static_cast<uint64_t>(t) * 131;
    if (is != seen) seen = is, dirty();
    if (!begin()) {
      wait(50);
      continue;
    }
    g_moving = false;
    setTopLayer(overlayLayer());
    frame(content, over);
    if (const LPCWSTR c = cursorWanted(); c != shape) {
      g_cursor = shape = c;
      PostMessageW(g_hwnd, WM_APP_CURSOR, 0, 0);
    }
    // 60 frames a second are plenty for this, and half of that when another window is in use.
    const int sync = std::clamp(static_cast<int>(std::lround(refreshRate() / (focused ? 60 : 30))), 1, 4);
    if (!end(sync)) Sleep(100);
    if (!g_moving && settled()) wait(250);
  }
  shutdown();
}

// ---- the window ----------------------------------------------------------------------------------
std::thread g_render;
void stopDrawing() {
  g_quit = true;
  poke();
  if (g_render.joinable()) g_render.join();
}
void rememberPlace(HWND h) {
  cfg.place.length = sizeof cfg.place;
  cfg.placed = GetWindowPlacement(h, &cfg.place) != 0;
  if (cfg.place.showCmd == SW_SHOWMINIMIZED) cfg.place.showCmd = cfg.place.flags & WPF_RESTORETOMAXIMIZED ? SW_SHOWMAXIMIZED : SW_SHOWNORMAL;
}

LRESULT CALLBACK wndProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
  const float x = static_cast<float>(GET_X_LPARAM(lp)), y = static_cast<float>(GET_Y_LPARAM(lp));
  switch (msg) {
    case WM_SIZE:
      if (wp != SIZE_MINIMIZED) requestResize(LOWORD(lp), HIWORD(lp));
      poke();
      return 0;
    case WM_MOUSEMOVE: {
      TRACKMOUSEEVENT t{sizeof t, TME_LEAVE, h, 0};
      TrackMouseEvent(&t);
      onMouseMove(x, y);
      return 0;
    }
    case WM_MOUSELEAVE: onLeave(); return 0;
    case WM_LBUTTONDOWN:
    case WM_LBUTTONDBLCLK:
      if (!background) SetCapture(h);  // a drag carries on past the window's edge
      onButton(0, true, msg == WM_LBUTTONDBLCLK, x, y);
      return 0;
    case WM_LBUTTONUP:
      onButton(0, false, false, x, y);
      if (GetCapture() == h) ReleaseCapture();
      return 0;
    case WM_RBUTTONUP: onButton(1, false, false, x, y); return 0;
    case WM_CAPTURECHANGED:
      if (reinterpret_cast<HWND>(lp) != h) onButton(0, false, false, -1e5f, -1e5f);
      return 0;
    case WM_XBUTTONUP:
      if (GET_XBUTTON_WPARAM(wp) == XBUTTON1) onKey(VK_BROWSER_BACK);
      return TRUE;
    case WM_MOUSEWHEEL: onWheel(GET_WHEEL_DELTA_WPARAM(wp) / static_cast<float>(WHEEL_DELTA)); return 0;
    case WM_CHAR: onChar(static_cast<wchar_t>(wp)); return 0;
    case WM_KEYDOWN: onKey(static_cast<int>(wp)); return 0;
    case WM_SYSKEYDOWN:
      if (wp != VK_LEFT) break;
      onKey(VK_LEFT);
      return 0;
    case WM_SETCURSOR:
      if (LOWORD(lp) != HTCLIENT) break;
      SetCursor(LoadCursorW(nullptr, g_cursor));
      return TRUE;
    case WM_APP_CURSOR: {
      POINT p;
      if (!background && (GetCapture() == h || (GetCursorPos(&p) && WindowFromPoint(p) == h))) SetCursor(LoadCursorW(nullptr, g_cursor));
      return 0;
    }
    case WM_APP_FRONT:
      if (IsIconic(h)) ShowWindow(h, SW_RESTORE);
      SetForegroundWindow(h);
      return 0;
    case WM_DPICHANGED: {
      const RECT* r = reinterpret_cast<const RECT*>(lp);
      SetWindowPos(h, nullptr, r->left, r->top, r->right - r->left, r->bottom - r->top, SWP_NOZORDER | SWP_NOACTIVATE);
      requestHdrCheck();
      return 0;
    }
    case WM_DISPLAYCHANGE:
    case WM_EXITSIZEMOVE:
    case WM_SETTINGCHANGE: requestHdrCheck(); break;
    case WM_GETMINMAXINFO: {
      const float s = GetDpiForWindow(h) / 96.f;
      auto* m = reinterpret_cast<MINMAXINFO*>(lp);
      m->ptMinTrackSize = {static_cast<LONG>(940 * s), static_cast<LONG>(640 * s)};
      return 0;
    }
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: ValidateRect(h, nullptr); return 0;
    case WM_WTSSESSION_CHANGE:
      if (wp == WTS_SESSION_LOCK) g_locked = true;
      if (wp == WTS_SESSION_UNLOCK) g_locked = false;
      return 0;
    case WM_POWERBROADCAST:
      if (wp == PBT_POWERSETTINGCHANGE) {
        const auto* s = reinterpret_cast<const POWERBROADCAST_SETTING*>(lp);
        if (s && s->PowerSetting == GUID_SESSION_DISPLAY_STATUS && s->DataLength >= sizeof(DWORD)) g_screenOff = *reinterpret_cast<const DWORD*>(s->Data) == 0;
        requestHdrCheck();
        SetTimer(h, 1, 3000, nullptr);  // a monitor that is just waking up doesn't say yet how bright it can go
      }
      return TRUE;
    case WM_TIMER:
      KillTimer(h, wp);
      requestHdrCheck();
      return 0;
    case WM_ENDSESSION:
      if (wp) {  // Windows is going down, and won't wait for wWinMain to get to its end
        rememberPlace(h);
        stopDrawing();
        saveSettings();
        live.reset();
        stopUpdates();
      }
      return 0;
    case WM_DESTROY:
      g_small = IsIconic(h) != 0;
      rememberPlace(h);
      PostQuitMessage(0);
      return 0;
  }
  return DefWindowProcW(h, msg, wp, lp);
}

// ---- for tests and pictures -------------------------------------------------------------------------
/** Plays a script into the window: "wait 2; view device:Core; move 300 200; click 300 200; key ctrl+k; type sam; shot a.png; save a.csv; quit". */
void drive(std::string script) {
  fc::nameThread(L"script");
  auto number = [](const std::vector<std::string>& w, size_t i) { return i < w.size() ? static_cast<float>(atof(w[i].c_str())) : 0.f; };
  std::replace(script.begin(), script.end(), '\n', ';');
  for (const std::string& raw : fc::split(script, ';')) {
    const std::string line = fc::trim(raw);
    if (line.empty() || g_quit) continue;
    const std::vector<std::string> w = fc::split(line, ' ');
    const std::string rest = fc::trim(line.substr(w[0].size()));
    const float s = G.scale, x = number(w, 1) * s, y = number(w, 2) * s;
    if (w[0] == "wait") Sleep(static_cast<DWORD>(number(w, 1) * 1000));
    else if (w[0] == "move") onMouseMove(x, y);
    else if (w[0] == "click" || w[0] == "tap" || w[0] == "cclick" || w[0] == "rclick" || w[0] == "double") {
      onMouseMove(x, y);
      Sleep(60);
      const int b = w[0] == "rclick";
      const bool more = w[0] == "cclick";  // with Ctrl held
      onButton(b, true, false, x, y, more);
      if (w[0] != "tap") Sleep(30);  // a finger's press and release come together
      onButton(b, false, false, x, y, more);
      if (w[0] == "double") onButton(0, true, true, x, y), Sleep(30), onButton(0, false, false, x, y);
    } else if (w[0] == "drag") {
      const float x2 = number(w, 3) * s, y2 = number(w, 4) * s;
      onMouseMove(x, y), Sleep(50), onButton(0, true, false, x, y);
      for (int i = 1; i <= 20; i++) Sleep(16), onMouseMove(x + (x2 - x) * i / 20, y + (y2 - y) * i / 20);
      onButton(0, false, false, x2, y2);
    } else if (w[0] == "wheel") onWheel(number(w, 1));
    else if (w[0] == "key") {
      Key k{0, false, false, false};
      for (const std::string& part : fc::split(fc::lower(rest), '+')) {
        static const std::pair<const char*, int> names[] = {{"esc", VK_ESCAPE}, {"enter", VK_RETURN}, {"up", VK_UP}, {"down", VK_DOWN}, {"left", VK_LEFT}, {"right", VK_RIGHT}, {"tab", VK_TAB}, {"f5", VK_F5}, {"home", VK_HOME}, {"end", VK_END}, {"back", VK_BACK}, {"delete", VK_DELETE}};
        if (part == "ctrl") k.ctrl = true;
        else if (part == "shift") k.shift = true;
        else if (part == "alt") k.alt = true;
        else if (part.size() == 1) k.vk = toupper(part[0]);
        for (auto& [n, vk] : names)
          if (part == n) k.vk = vk;
      }
      onKey(k);
    } else if (w[0] == "type") {
      for (wchar_t c : fc::wide(rest)) onChar(c), Sleep(15);
    } else if (w[0] == "view") {
      std::lock_guard<std::mutex> lk(g_askMu);
      g_ask = rest;
      poke();
    } else if (w[0] == "size") {
      RECT r{0, 0, static_cast<LONG>(x), static_cast<LONG>(y)};
      AdjustWindowRectExForDpi(&r, WS_OVERLAPPEDWINDOW, FALSE, 0, GetDpiForWindow(g_hwnd));
      SetWindowPos(g_hwnd, nullptr, 0, 0, r.right - r.left, r.bottom - r.top, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
      Sleep(200);
    } else if (w[0] == "shot") {
      wchar_t full[MAX_PATH] = L"";
      GetFullPathNameW(fc::wide(rest).c_str(), MAX_PATH, full, nullptr);
      std::atomic<bool> done{false};
      captureNextFrame(full, &done);
      poke();
      for (int i = 0; i < 500 && !done; i++) Sleep(10);
      captureNextFrame(L"", nullptr);
    } else if (w[0] == "save") {  // where the next table goes: "save a.csv" and then a click, or "save sessions: a.csv"
      const size_t name = rest.find(": ");
      wchar_t full[MAX_PATH] = L"";
      GetFullPathNameW(fc::wide(name == std::string::npos ? rest : rest.substr(name + 2)).c_str(), MAX_PATH, full, nullptr);
      exportTo(full, name == std::string::npos ? "" : rest.substr(0, name));
    } else if (w[0] == "notify") {
      letNotify();
    } else if (w[0] == "stats") {
      fc::writeFileAtomic(fc::wide(rest), fc::fmt("still %.2f ms, moving %.2f ms, total %.2f ms, %.0f fps, %.0fx%.0f at %.2f\n", timing.still, timing.moving, timing.total, timing.fps, G.W, G.H, G.scale));
    } else if (w[0] == "quit") PostMessageW(g_hwnd, WM_CLOSE, 0, 0);
  }
}

/** --env: the address and the key from a developer's own file. Nothing of it is kept. */
bool openFromFile(const std::string& path) {
  std::string text, host, key;
  if (!fc::readFile(fc::wide(path), text)) return false;
  for (const std::string& raw : fc::split(text, '\n')) {
    std::string l = fc::trim(raw);
    const size_t eq = l.find('=');
    if (eq != std::string::npos) {
      std::string v = fc::trim(l.substr(eq + 1));
      if (v.size() > 1 && (v[0] == '"' || v[0] == '\'')) v = v.substr(1, v.size() - 2);
      const std::string name = fc::trim(l.substr(0, eq));
      if (name == "UNIFI_HOST") host = v;
      if (name == "UNIFI_API_KEY") key = v;
      fc::wipe(v);
    }
    fc::wipe(l);
  }
  fc::wipe(text);
  if (fc::startsWith(host, "https://")) host = host.substr(8);
  int port = 443;
  if (const size_t c = host.find(':'); c != std::string::npos) port = atoi(host.c_str() + c + 1), host = host.substr(0, c);
  const fc::HttpReply r = fc::HttpsReader(host, port).look("/api/system");
  if (r.cert != cfg.cert) cfg.changes = false;  // that was allowed for the console in the settings
  if (r.ok()) openConsole(host, port, r.cert, key);
  fc::wipe(key);
  return r.ok();
}
}  // namespace

int run(HINSTANCE inst, int show) {
  SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
  fc::setApp(APP_WIDE(APP_NAME));
  std::string script, size, standIn, was;
  bool keep = false;
  int argc = 0;
  LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
  for (int i = 1; argv && i < argc; i++) {
    const std::string a = fc::utf8(argv[i]), next = i + 1 < argc ? fc::utf8(argv[i + 1]) : "";
    if (a == "--demo") g_demo = true;
    else if (a == "--mask") g_mask = true;
    else if (a == "--env") env = next, i++;
    else if (a == "--size") size = next, i++;
    else if (a == "--keep") keep = true;
    else if (a == "--updates") standIn = fc::startsWith(next, "http://127.0.0.1:") ? next : "", i++;  // asks this instead of GitHub
    else if (fc::startsWith(a, "--updated=")) was = fc::versionFrom(a.substr(10)).text();  // from the version before this one, which has just put it in place
    else if (a == "--script") script = next, background = true, i++;  // stays behind the windows of whoever is at the PC
  }
  LocalFree(argv);
  g_new = !was.empty();
  if (background) ownClipboard();
  const bool remembers = !background || keep;  // a scripted run starts afresh and leaves nothing behind, unless told otherwise
  g_keep = remembers && env.empty();
  if (remembers) loadSettings();

  WNDCLASSEXW wc{sizeof wc};
  wc.style = CS_DBLCLKS;
  wc.lpfnWndProc = wndProc;
  wc.hInstance = inst;
  wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
  wc.hIcon = LoadIconW(inst, MAKEINTRESOURCEW(1));
  wc.hbrBackground = CreateSolidBrush(RGB(6, 7, 10));
  wc.lpszClassName = APP_WIDE(APP_NAME) L"Window";
  RegisterClassExW(&wc);

  const float s = GetDpiForSystem() / 96.f;
  int w = static_cast<int>(1640 * s), h = static_cast<int>(1000 * s);
  if (const size_t by = size.find('x'); by != std::string::npos) {
    RECT r{0, 0, static_cast<LONG>(atoi(size.c_str()) * s), static_cast<LONG>(atoi(size.c_str() + by + 1) * s)};
    AdjustWindowRectExForDpi(&r, WS_OVERLAPPEDWINDOW, FALSE, 0, GetDpiForSystem());
    w = r.right - r.left, h = r.bottom - r.top;
  }
  g_hwnd = CreateWindowExW(WS_EX_NOREDIRECTIONBITMAP, wc.lpszClassName, g_demo ? APP_WIDE(APP_NAME) L" \x2013 demo" : APP_WIDE(APP_NAME), WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, w, h, nullptr, nullptr, inst, nullptr);
  if (!g_hwnd) return kCannotRun;
  const BOOL dark = TRUE;
  DwmSetWindowAttribute(g_hwnd, 20 /*DWMWA_USE_IMMERSIVE_DARK_MODE*/, &dark, sizeof dark);
  const COLORREF caption = RGB(9, 11, 15);
  DwmSetWindowAttribute(g_hwnd, 35 /*DWMWA_CAPTION_COLOR*/, &caption, sizeof caption);

  if (g_demo) {
    openDemo();
  } else if (!env.empty()) {
    openFromFile(env);
  } else if (remembers && !cfg.host.empty()) {
    std::string k = fc::unprotect(cfg.key);
    if (!k.empty()) openConsole(cfg.host, cfg.port, cfg.cert, k);
    fc::wipe(k);
  }

  if (background) {
    SetWindowPos(g_hwnd, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    ShowWindow(g_hwnd, SW_SHOWNOACTIVATE);
    SetWindowPos(g_hwnd, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
  } else if (cfg.placed && size.empty()) {
    if (show != SW_SHOWNORMAL && show != SW_SHOWDEFAULT) {  // a shortcut that asks for minimised or maximised
      if (cfg.place.showCmd == SW_SHOWMAXIMIZED) cfg.place.flags |= WPF_RESTORETOMAXIMIZED;
      cfg.place.showCmd = show;
    }
    SetWindowPlacement(g_hwnd, &cfg.place);  // Windows pulls it back on screen if the monitor is gone
  } else {
    ShowWindow(g_hwnd, show);
  }
  WTSRegisterSessionNotification(g_hwnd, NOTIFY_FOR_THIS_SESSION);
  RegisterPowerSettingNotification(g_hwnd, &GUID_SESSION_DISPLAY_STATUS, DEVICE_NOTIFY_WINDOW_HANDLE);
  startUpdates(!g_demo && !g_mask, standIn, was);
  g_render = std::thread(render);
  std::thread player;
  if (!script.empty()) player = std::thread(drive, script);

  MSG m;
  while (GetMessageW(&m, nullptr, 0, 0) > 0) {
    TranslateMessage(&m);
    DispatchMessageW(&m);
  }
  stopDrawing();
  if (player.joinable()) player.join();
  saveSettings();
  live.reset();
  if (g_again) startNewVersion(g_small ? SW_SHOWMINNOACTIVE : SW_SHOWNORMAL);
  else stopUpdates();
  return g_failed ? kCannotRun : 0;
}

}  // namespace app

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR, int show) { return app::run(inst, show); }
