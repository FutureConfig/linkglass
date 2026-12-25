// Input, animation and the widgets of ui.h. The page runs in up to two passes a frame, so everything here that
// changes state (a click taken, a key used, the wheel turned) happens in the moving pass, which always runs, or
// once per frame for what the still layer has to agree with (scrolling, easing).
#include "ui.h"

namespace ui {

Input in;

// ---- input ----------------------------------------------------------------------------------
namespace {
std::mutex g_mu;
struct Raw {
  float mx = -1e5f, my = -1e5f, wheel = 0, downX = 0, downY = 0;
  bool down = false, pressed = false, any = false;
  std::vector<Click> clicks;
  std::vector<Key> keys;
  std::wstring chars;
} g_raw;
HANDLE g_wake = CreateEventW(nullptr, FALSE, FALSE, nullptr);
std::atomic<double> g_lastInput{0};
int g_top = 0, g_layer = 0;
LPCWSTR g_cursor = IDC_ARROW;

struct Touch {  // what every handler on the window's thread does
  std::lock_guard<std::mutex> lk{g_mu};
  Touch() { g_raw.any = true; }
  ~Touch() {
    g_lastInput = fc::nowSec();
    SetEvent(g_wake);
  }
};
bool held(int vk) { return GetKeyState(vk) < 0; }
}  // namespace

void onMouseMove(float x, float y) {
  Touch t;
  g_raw.mx = x;
  g_raw.my = y;
}
void onButton(int button, bool down, bool dbl, float x, float y, bool more) {
  Touch t;
  more |= held(VK_CONTROL) || held(VK_SHIFT);
  g_raw.mx = x;
  g_raw.my = y;
  if (button == 0 && down) {
    g_raw.down = g_raw.pressed = true;
    g_raw.downX = x;
    g_raw.downY = y;
    if (dbl) g_raw.clicks.push_back({x, y, x, y, 0, true, more});
  } else if (button == 0 && g_raw.down) {
    g_raw.down = false;
    g_raw.clicks.push_back({x, y, g_raw.downX, g_raw.downY, 0, false, more});
  } else if (button == 1 && !down) {
    g_raw.clicks.push_back({x, y, x, y, 1, false});
  }
}
void onWheel(float notches) {
  Touch t;
  g_raw.wheel += notches;
}
void onKey(int vk) { onKey(Key{vk, held(VK_SHIFT), held(VK_CONTROL), held(VK_MENU)}); }
void onKey(const Key& k) {
  Touch t;
  if (g_raw.keys.size() < 64) g_raw.keys.push_back(k);
}
void onChar(wchar_t c) {
  Touch t;
  if (g_raw.chars.size() < 512) g_raw.chars += c;
}
void onLeave() {
  Touch t;
  if (!g_raw.down) g_raw.mx = g_raw.my = -1e5f;
}
void poke() { SetEvent(g_wake); }
void wait(DWORD ms) { WaitForSingleObject(g_wake, ms); }
double lastInputAt() { return g_lastInput; }

void takeInput() {
  std::lock_guard<std::mutex> lk(g_mu);
  const float s = G.scale > 0 ? 1 / G.scale : 1;
  in.mx = g_raw.mx * s;
  in.my = g_raw.my * s;
  in.down = g_raw.down;
  in.downX = g_raw.downX * s;
  in.downY = g_raw.downY * s;
  in.pressed = g_raw.pressed;
  in.wheel = g_raw.wheel;
  in.clicks.swap(g_raw.clicks);
  in.keys.swap(g_raw.keys);
  in.chars.swap(g_raw.chars);
  for (Click& c : in.clicks) c.x *= s, c.y *= s, c.px *= s, c.py *= s;
  if (g_raw.any) dirty(2);  // once with the input, once more with what it changed
  g_raw.clicks.clear();
  g_raw.keys.clear();
  g_raw.chars.clear();
  g_raw.wheel = 0;
  g_raw.pressed = g_raw.any = false;
  g_cursor = IDC_ARROW;
  g_layer = 0;
}

void setTopLayer(int l) { g_top = l; }
void setLayer(int l) { g_layer = l; }
bool active() { return g_layer >= g_top; }
bool hover(const R& r) { return active() && r.has(in.mx, in.my) && inClip(in.mx, in.my); }
void cursor(LPCWSTR shape) {
  if (painting()) g_cursor = shape;
}
LPCWSTR cursorWanted() { return g_cursor; }

namespace {
bool take(const R& r, int button, bool needPress, Click* out) {
  if (!painting() || !active()) return false;
  for (auto it = in.clicks.begin(); it != in.clicks.end(); ++it) {
    if (it->button != button || it->dbl || !r.has(it->x, it->y) || !inClip(it->x, it->y) || (needPress && !r.has(it->px, it->py))) continue;
    if (out) *out = *it;
    in.clicks.erase(it);
    return true;
  }
  return false;
}
}  // namespace
bool clicked(const R& r, Click* out) { return take(r, 0, true, out); }
bool rightClicked(const R& r, Click* out) { return take(r, 1, false, out); }
bool dragging(const R& r) { return active() && in.down && r.has(in.downX, in.downY); }
bool dismissed(const R& box) {
  if (!painting() || !active() || !in.pressed || box.has(in.downX, in.downY)) return false;
  std::lock_guard<std::mutex> lk(g_mu);
  g_raw.downX = g_raw.downY = in.downX = in.downY = -1e5f;  // so its release is no click on anything
  in.clicks.clear();
  return true;
}
bool keyWith(int vk, bool ctrl, bool alt) {
  if (!painting() || !active()) return false;
  for (auto it = in.keys.begin(); it != in.keys.end(); ++it)
    if (it->vk == vk && it->ctrl == ctrl && it->alt == alt) {
      in.keys.erase(it);
      return true;
    }
  return false;
}
bool key(int vk) { return keyWith(vk, false, false); }
float wheelIn(const R& r) {
  if (!painting() || !hover(r)) return 0;
  float w = in.wheel;
  in.wheel = 0;
  return w;
}

// ---- animation ------------------------------------------------------------------------------
namespace {
struct Eased {
  float v;
  uint32_t frame;
};
std::unordered_map<uint64_t, Eased> g_anim;
}  // namespace

float anim(uint64_t id, float target, float rate) {
  auto [it, fresh] = g_anim.try_emplace(id, Eased{target, G.frame});
  Eased& e = it->second;
  if (fresh || e.frame == G.frame) return e.v;  // both passes of a frame see the same value
  e.frame = G.frame;
  if (e.v == target) return target;
  e.v += (target - e.v) * (1.f - std::exp(-rate * dt()));
  if (std::fabs(target - e.v) < 0.004f * std::max(1.f, std::fabs(target))) e.v = target;
  dirty(e.v == target ? 1 : 2);
  return e.v;
}
void animSet(uint64_t id, float v) { g_anim[id] = {v, G.frame}; }
uint64_t hid(std::string_view s, uint64_t salt) { return fc::fnv64(s) ^ (salt * 0x9E3779B97F4A7C15ull); }

// ---- buttons --------------------------------------------------------------------------------
namespace {
uint64_t at(const char* what, const R& r) { return hid(what, static_cast<uint64_t>(r.x * 31 + r.y * 7919 + r.w)); }
}  // namespace

float buttonW(std::string_view label, int style) { return std::ceil(textW(style == B_GO ? F_BOLD : style == B_TOOL ? F_SMALL : F_BODY, label)) + (style == B_GO ? 32.f : style == B_TOOL ? 22.f : 28.f); }

bool button(const R& r, std::string_view label, int style, bool enabled) {
  const bool hov = enabled && hover(r);
  const float h = anim(at("button", r), hov ? 1.f : 0.f, 22.f), rad = style == B_TOOL ? 7.f : 8.f;
  Color bg, edge, ink;
  int font = F_BODY;
  switch (style) {
    case B_GO:
      bg = mix(acc(pal::cyan, 0.18f), acc(pal::cyan, 0.30f), h);
      edge = acc(pal::cyan, 0.6f + 0.3f * h);
      ink = col(pal::text);
      font = F_BOLD;
      break;
    case B_DANGER:
      bg = mix(col(pal::bad, 0.14f), col(pal::bad, 0.26f), h);
      edge = col(pal::bad, 0.55f);
      ink = mix(col(0xFFC9CE), col(0xFFFFFF), h);
      break;
    default:
      bg = mix(col(style == B_TOOL ? pal::panel : pal::btn), col(pal::btnHover), h);
      edge = mix(col(pal::border), col(pal::borderHover), h);
      ink = mix(col(pal::text2), col(pal::text), h);
      if (style == B_TOOL) font = F_SMALL;
  }
  const float a = enabled ? 1.f : 0.45f;
  card(r, rad, fade(bg, a), fade(edge, a));
  textC(r.cx(), r.cy(), font, fade(ink, a), label, 1);
  if (hov) cursor(IDC_HAND);
  return enabled && clicked(r);
}

bool link(float x, float y, int font, std::string_view s, const Color& c, float* w) {
  const float tw = textW(font, s), th = lineH(font);
  if (w) *w = tw;
  const R r{x - 2, y - 2, tw + 4, th + 4};
  const bool hov = hover(r);
  text(x, y, font, hov ? mix(c, col(0xFFFFFF, c.a), 0.55f) : c, s);
  if (hov) {
    line(x, y + th - 1.5f, x + tw, y + th - 1.5f, fade(c, 0.6f), 1);
    cursor(IDC_HAND);
  }
  return clicked(r);
}

namespace {
constexpr float kSegPad = 11;
}
float segmentedW(const std::vector<std::string>& items) {
  float w = 6;
  for (auto& s : items) w += std::ceil(textW(F_SMALL, s)) + 2 * kSegPad;
  return w;
}
int segmented(float x, float y, const std::vector<std::string>& items, int cur) {
  const R box{x, y, segmentedW(items), 26};
  card(box, 7, col(pal::panel), col(pal::border));
  int hit = -1;
  float cx = x + 3, onX = cx, onW = 0;
  for (size_t i = 0; i < items.size(); i++) {
    float w = std::ceil(textW(F_SMALL, items[i])) + 2 * kSegPad;
    if (static_cast<int>(i) == cur) onX = cx, onW = w;
    cx += w;
  }
  if (onW > 0) {
    const float ax = anim(at("segx", box), onX, 24.f), aw = anim(at("segw", box), onW, 24.f);
    rfill({ax, y + 3, aw, 20}, 5, col(pal::seg));
  }
  cx = x + 3;
  for (size_t i = 0; i < items.size(); i++) {
    float w = std::ceil(textW(F_SMALL, items[i])) + 2 * kSegPad;
    const R c{cx, y, w, 26};
    const bool on = static_cast<int>(i) == cur, hov = hover(c);
    textC(c.cx(), c.cy(), F_SMALL, col(on || hov ? pal::text : pal::dim), items[i], 1);
    if (hov && !on) cursor(IDC_HAND);
    if (clicked(c)) hit = static_cast<int>(i);
    cx += w;
  }
  return hit;
}

bool checkbox(float x, float y, std::string_view label, bool on) {
  const R hit{x - 4, y - 4, 28 + textW(F_BODY, label) + 4, 24};
  const bool hov = hover(hit);
  const R box{x, y, 16, 16};
  const float t = anim(at("check", box), on ? 1.f : 0.f, 26.f);
  card(box, 4, mix(col(pal::field), acc(pal::cyan, 0.9f), t), mix(col(hov ? pal::borderHover : pal::edge), acc(pal::cyan), t));
  if (t > 0.05f) icon("M3.6 8.4l2.9 2.9 6-6.400", x, y, 16, col(0x04131A, t), 2.f);
  textC(x + 25, box.cy(), F_BODY, col(hov ? pal::text : pal::text2), label);
  if (hov) cursor(IDC_HAND);
  return clicked(hit);
}

bool toggle(float right, float cy, bool on, bool enabled) {
  const R box{right - 32, cy - 9, 32, 18};
  const bool hov = enabled && hover(box.inset(-4, -3));
  const float t = anim(at("toggle", box), on ? 1.f : 0.f, 22.f), a = enabled ? 1.f : 0.45f;
  card(box, 9, fade(mix(col(hov ? pal::btnHover : pal::btn), acc(pal::cyan, hov ? 0.5f : 0.38f), t), a), fade(mix(col(hov ? pal::borderHover : pal::edge), acc(pal::cyan, 0.9f), t), a));
  circle(box.x + 9 + 14 * t, cy, 5.5f, fade(mix(col(pal::dim), col(0xFFFFFF), t), a));
  if (hov) cursor(IDC_HAND);
  return enabled && clicked(box.inset(-4, -3));
}
void spinner(float cx, float cy, float rad, const Color& c) {
  Dyn d;
  ring(cx, cy, rad, fade(c, 0.18f), 2.f);
  const float a = static_cast<float>(std::fmod(now() * 5.2, 6.2831853));
  arc(cx, cy, rad, a, a + 1.7f, c, 2.f);
}

// ---- text field -----------------------------------------------------------------------------
namespace {
struct ClipboardLock {
  bool ok = false;
  ClipboardLock() {
    for (int i = 0; i < 6 && !(ok = OpenClipboard(G.hwnd)); i++) Sleep(8);
  }
  ~ClipboardLock() {
    if (ok) CloseClipboard();
  }
};
bool g_ownClipboard = false;
std::wstring g_clip;
/** What is on the clipboard, without its line breaks unless `lines` are wanted. */
std::wstring pasteText(size_t most, bool lines) {
  std::wstring s, out;
  if (g_ownClipboard) s = g_clip;
  else {
    ClipboardLock lk;
    if (!lk.ok) return out;
    if (HANDLE h = GetClipboardData(CF_UNICODETEXT)) {
      if (auto* p = static_cast<const wchar_t*>(GlobalLock(h))) {
        s.assign(p, wcsnlen(p, most * 2));
        GlobalUnlock(h);
      }
    }
  }
  out.reserve(std::min(most, s.size()));
  for (wchar_t c : s)
    if (out.size() < most && (c >= 32 || (lines && c == L'\n'))) out += c;
  fc::wipe(s);  // it can be a password
  return out;
}
bool wordish(wchar_t c) { return iswalnum(c) != 0; }

/** What the keys do to a field that has the focus. With several lines, `across` says where the caret goes by those that lead from one to another. */
bool typeInto(TextField& f, size_t most, const std::function<size_t(int)>& across = nullptr) {
  bool changed = false;
  if (f.password && f.w.capacity() < most) f.w.reserve(most);  // growing would leave copies of a password behind
  auto lo = [&] { return std::min(f.caret, f.anchor); };
  auto hi = [&] { return std::max(f.caret, f.anchor); };
  auto cut = [&] {
    if (lo() == hi()) return false;
    const size_t at = lo();
    f.w.erase(at, hi() - at);
    f.caret = f.anchor = at;
    return true;
  };
  auto put = [&](const std::wstring& s) {
    if (s.empty() || f.w.size() - (hi() - lo()) + s.size() > most) return;
    cut();
    f.w.insert(f.caret, s);
    f.caret = f.anchor = f.caret + s.size();
    changed = true;
  };
  for (auto it = in.keys.begin(); it != in.keys.end();) {
    const Key k = *it;
    bool used = true, along = false;
    auto go = [&](size_t to) {
      f.caret = to;
      if (!k.shift) f.anchor = to;
    };
    auto word = [&](int dir) {
      size_t p = f.caret;
      if (f.password) return dir < 0 ? size_t(0) : f.w.size();
      if (dir < 0) {
        while (p > 0 && !wordish(f.w[p - 1])) p--;
        while (p > 0 && wordish(f.w[p - 1])) p--;
      } else {
        while (p < f.w.size() && wordish(f.w[p])) p++;
        while (p < f.w.size() && !wordish(f.w[p])) p++;
      }
      return p;
    };
    if (k.alt) used = false;
    else if (k.vk == VK_LEFT) go(k.ctrl ? word(-1) : !k.shift && lo() != hi() ? lo() : f.caret ? f.caret - 1 : 0);
    else if (k.vk == VK_RIGHT) go(k.ctrl ? word(1) : !k.shift && lo() != hi() ? hi() : std::min(f.caret + 1, f.w.size()));
    else if (across && (k.vk == VK_UP || k.vk == VK_DOWN)) go(across(k.vk)), along = true;
    else if (across && !k.ctrl && (k.vk == VK_HOME || k.vk == VK_END)) go(across(k.vk));
    else if (across && !k.ctrl && k.vk == VK_RETURN) put(L"\n");
    else if (k.vk == VK_HOME) go(0);
    else if (k.vk == VK_END) go(f.w.size());
    else if (k.vk == VK_BACK || k.vk == VK_DELETE) {
      if (!cut()) {
        size_t to = k.vk == VK_BACK ? (k.ctrl ? word(-1) : f.caret ? f.caret - 1 : 0) : (k.ctrl ? word(1) : std::min(f.caret + 1, f.w.size()));
        f.anchor = to;
        cut();
      }
      changed = true;
    } else if (k.ctrl && k.vk == 'A') f.anchor = 0, f.caret = f.w.size();
    else if (k.ctrl && k.vk == 'V') {
      std::wstring s = pasteText(most, across != nullptr);
      put(s);
      fc::wipe(s);
    }
    else if (k.ctrl && (k.vk == 'C' || k.vk == 'X')) {
      if ((!f.password || f.shown) && lo() != hi()) {
        std::wstring part = f.w.substr(lo(), hi() - lo());
        std::string s = fc::utf8(part);
        copyText(s, f.password);
        if (f.password) fc::wipe(part), fc::wipe(s);
        if (k.vk == 'X') changed = cut();
      }
    } else used = false;
    if (used) {
      if (!along) f.goal = -1;
      f.blink = now();
      it = in.keys.erase(it);
    } else ++it;
  }
  for (wchar_t c : in.chars)
    if (c >= 32 && c != 127) put(std::wstring(1, c)), f.blink = now(), f.goal = -1;
  in.chars.clear();
  return changed;
}
}  // namespace

void ownClipboard() { g_ownClipboard = true; }
namespace {
bool onClipboard(UINT format, const void* data, size_t size) {
  HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, size);
  if (!h) return false;
  if (void* p = GlobalLock(h)) {
    memcpy(p, data, size);
    GlobalUnlock(h);
    if (SetClipboardData(format, h)) return true;
  }
  GlobalFree(h);
  return false;
}
}  // namespace
bool copyText(std::string_view s, bool secret) {
  std::wstring w = fc::wide(s);
  bool done = false;
  if (g_ownClipboard) {
    g_clip = w, done = true;
  } else if (ClipboardLock lk; lk.ok && EmptyClipboard()) {
    const DWORD yes = 1;
    done = (!secret || onClipboard(RegisterClipboardFormatW(L"ExcludeClipboardContentFromMonitorProcessing"), &yes, sizeof yes)) && onClipboard(CF_UNICODETEXT, w.c_str(), (w.size() + 1) * sizeof(wchar_t));
  }
  if (secret) fc::wipe(w);
  return done;
}

bool textField(TextField& f, const R& r, std::string_view placeholder, bool search, std::string_view hint) {
  bool changed = false;
  const bool hov = hover(r);
  if (hov) cursor(IDC_IBEAM);
  const float padL = search ? 32.f : 10.f;
  const int font = r.h < 30 ? F_SMALL : F_BODY;
  const R box{r.x + padL, r.y, r.w - padL - 10, r.h};
  // What has been measured or drawn is remembered for a while. The characters of a password go there one by one, so that nothing has the whole.
  const bool dots = f.password && !f.shown, apart = f.password && f.shown;
  auto first = [&](size_t i) { return fc::utf8(dots ? std::wstring(i, L'\x2022') : f.w.substr(0, i)); };
  auto one = [&](size_t i) { return fc::utf8(std::wstring(1, f.w[i])); };
  auto xOf = [&](size_t i) {
    if (!apart) return textW(font, first(i));
    float x = 0;
    for (size_t k = 0; k < i; k++) x += textW(font, one(k));
    return x;
  };
  auto indexAt = [&](float x) {
    size_t best = 0;
    float bd = 1e9f;
    for (size_t i = 0; i <= f.w.size(); i++) {
      float d = std::fabs(xOf(i) - (x - box.x + f.scroll));
      if (d < bd) bd = d, best = i;
    }
    return best;
  };
  if (painting() && active()) {
    if (in.pressed && r.has(in.mx, in.my)) {
      f.focused = true;
      f.blink = now();
      f.caret = f.anchor = indexAt(in.mx);
    } else if (in.pressed) {
      f.focused = false;
    } else if (f.focused && in.down && r.has(in.downX, in.downY)) {
      f.caret = indexAt(in.mx);
    }
    for (Click& c : in.clicks)
      if (c.dbl && r.has(c.x, c.y)) f.anchor = 0, f.caret = f.w.size();
  }
  if (f.focused && painting() && active()) {
    changed = typeInto(f, 512);
    const float cx = xOf(f.caret);
    if (cx - f.scroll > box.w - 2) f.scroll = cx - box.w + 2;
    if (cx - f.scroll < 0) f.scroll = cx;
    f.scroll = std::clamp(f.scroll, 0.f, std::max(0.f, xOf(f.w.size()) - box.w + 4));
  }
  rfill(r, 8, col(pal::field));
  if (f.focused) rstroke(r.inset(-1), 9, acc(pal::cyan), 1.6f);
  else rstroke(r, 8, col(hov ? pal::borderHover : pal::border));
  if (search) icon("M7 11.500a4.500 4.500 0 1 0 0-9 4.500 4.500 0 0 0 0 9zM10.500 10.500L14 14", r.x + 11, r.cy() - 7, 14, col(pal::dim), 1.5f);
  if (!hint.empty() && !f.focused && f.w.empty()) {
    const float hw = textW(F_KEY, hint) + 10;
    const R k{r.r() - hw - 6, r.cy() - 9, hw, 18};
    rstroke(k, 4, col(0x252B39));
    textC(k.cx(), k.cy(), F_KEY, col(pal::dim), hint, 1);
  }
  pushClip({box.x - 1, box.y, box.w + 2, box.h});
  if (f.w.empty()) textC(box.x, box.cy(), font, col(pal::dim), placeholder);
  else {
    if (f.focused && f.caret != f.anchor) {
      const float a = xOf(std::min(f.caret, f.anchor)), b = xOf(std::max(f.caret, f.anchor));
      fill({box.x + a - f.scroll, box.cy() - 9, b - a, 18}, acc(pal::cyan, 0.3f));
    }
    if (float x = box.x - f.scroll; !apart) textC(x, box.cy(), font, col(pal::text), first(f.w.size()));
    else
      for (size_t i = 0; i < f.w.size(); i++) x += textC(x, box.cy(), font, col(pal::text), one(i));
  }
  if (f.focused) {
    Dyn d;
    if (std::fmod(now() - f.blink, 1.06) < 0.6) fill({box.x + xOf(std::min(f.caret, f.w.size())) - f.scroll, box.cy() - 8, 1.3f, 16}, col(pal::text));
  }
  popClip();
  return changed;
}

bool textArea(TextField& f, const R& r, std::string_view placeholder, size_t most) {
  constexpr float kLead = 19;
  const R box{r.x + 10, r.y + 7, r.w - 22, r.h - 14};
  const bool hov = hover(r);
  if (hov) cursor(IDC_IBEAM);
  std::string s = fc::utf8(f.w);
  auto index = [&](float x, float y) { return std::min(paraIndex(box.w, F_BODY, s, kLead, x, y), f.w.size()); };
  auto under = [&] { return index(in.mx - box.x, in.my - box.y + f.scroll); };
  auto at = [&] { return paraPoint(box.w, F_BODY, s, kLead, f.caret); };
  bool changed = false;
  if (painting() && active()) {
    const size_t was = f.caret;
    if (in.pressed && r.has(in.mx, in.my)) {
      f.focused = true, f.blink = now(), f.goal = -1;
      f.caret = f.anchor = under();
    } else if (in.pressed) {
      f.focused = false;
    } else if (f.focused && in.down && r.has(in.downX, in.downY)) {
      f.caret = under();
    }
    for (Click& c : in.clicks)
      if (c.dbl && r.has(c.x, c.y)) {
        while (f.anchor > 0 && wordish(f.w[f.anchor - 1])) f.anchor--;
        while (f.caret < f.w.size() && wordish(f.w[f.caret])) f.caret++;
      }
    if (f.focused)
      changed = typeInto(f, most, [&](int vk) {
        s = fc::utf8(f.w);
        const Pt p = at();
        if (vk == VK_HOME) return index(-1, p.y + kLead / 2);
        if (vk == VK_END) return index(1e5f, p.y + kLead / 2);
        if (f.goal < 0) f.goal = p.x;
        const float y = p.y + kLead * (vk == VK_UP ? -0.5f : 1.5f);
        return y < 0 ? size_t(0) : y > paraPoint(box.w, F_BODY, s, kLead, f.w.size()).y + kLead ? f.w.size() : index(f.goal, y);
      });
    if (changed) s = fc::utf8(f.w);
    const float high = paraPoint(box.w, F_BODY, s, kLead, f.w.size()).y + kLead, before = f.scroll;
    f.scroll -= wheelIn(r) * 3 * kLead;
    if (changed || f.caret != was) f.scroll = std::clamp(f.scroll, at().y + kLead - box.h, at().y);
    f.scroll = std::clamp(f.scroll, 0.f, std::max(0.f, high - box.h));
    if (f.scroll != before) dirty(2);
  }
  rfill(r, 8, col(pal::field));
  if (f.focused) rstroke(r.inset(-1), 9, acc(pal::cyan), 1.6f);
  else rstroke(r, 8, col(hov ? pal::borderHover : pal::border));
  pushClip({box.x - 1, r.y + 2, box.w + 3, r.h - 4});
  if (s.empty()) para({box.x, box.y, box.w, 0}, F_BODY, col(pal::dim), placeholder, kLead);
  if (f.focused && f.caret != f.anchor)
    for (const R& x : paraRange(box.w, F_BODY, s, kLead, std::min(f.caret, f.anchor), std::max(f.caret, f.anchor) - std::min(f.caret, f.anchor)))
      fill({box.x + x.x, box.y + x.y - f.scroll, std::max(3.f, x.w), x.h}, acc(pal::cyan, 0.3f));
  para({box.x, box.y - f.scroll, box.w, 0}, F_BODY, col(pal::text), s, kLead);
  if (f.focused) {
    Dyn d;
    const Pt p = at();
    if (std::fmod(now() - f.blink, 1.06) < 0.6) fill({box.x + p.x, box.y + p.y - f.scroll + 1.5f, 1.3f, 16}, col(pal::text));
  }
  popClip();
  if (const float high = paraPoint(box.w, F_BODY, s, kLead, f.w.size()).y + kLead; high > box.h + 1) {
    const float barH = std::max(18.f, box.h * box.h / high);
    rfill({r.r() - 7, box.y + (box.h - barH) * f.scroll / (high - box.h), 4, barH}, 2, col(0x2A3348));
  }
  return changed;
}

// ---- scrolling ------------------------------------------------------------------------------
float scroll(Scroll& s, const R& view, float contentH) {
  s.max = std::max(0.f, contentH - view.h);
  const float barH = std::max(28.f, view.h * view.h / std::max(contentH, 1.f));
  const R track{view.r() - 9, view.y, 9, view.h};
  if (s.stamp != G.frame) {
    s.stamp = G.frame;
    if (hover(view) && in.wheel != 0 && s.max > 0) {
      s.target -= in.wheel * 69;  // three rows
      in.wheel = 0;
    }
    if (s.max > 0 && in.pressed && active() && track.has(in.mx, in.my)) {
      const float top = view.y + (view.h - barH) * (s.pos / s.max);
      s.grab = true;
      s.grabAt = in.my >= top && in.my <= top + barH ? in.my - top : barH / 2;
    }
    if (!in.down) s.grab = false;
    if (s.grab && view.h > barH) s.target = s.pos = (in.my - s.grabAt - view.y) / (view.h - barH) * s.max;
    s.target = std::clamp(s.target, 0.f, s.max);
    s.pos = std::clamp(s.pos, 0.f, s.max);
    if (s.pos != s.target) {
      s.pos += (s.target - s.pos) * (1.f - std::exp(-24.f * dt()));
      if (std::fabs(s.pos - s.target) < 0.3f) s.pos = s.target;
      dirty(2);
    }
  }
  if (s.max > 0) {
    const bool hot = s.grab || hover(track);
    const float w = hot ? 6.f : 4.f;
    rfill({view.r() - 2 - w, view.y + 2 + (view.h - 4 - barH) * (s.pos / s.max), w, barH}, w / 2, col(hot ? 0x465272 : 0x2A3348));
  }
  return std::round(s.pos * G.scale) / G.scale;
}
void scrollTo(Scroll& s, float y, float h, float viewH) {
  if (y < s.target) s.target = y;
  if (y + h > s.target + viewH) s.target = y + h - viewH;
  dirty(2);
}

// ---- tooltips and menus ---------------------------------------------------------------------
namespace {
std::vector<TipLine> g_tip;
std::string g_hint, g_hintShown;
double g_hintSince = 0;
}  // namespace

void tip(std::vector<TipLine> lines) {
  if (painting() && active()) g_tip = std::move(lines);
}
void tip(std::string_view hint) {
  if (painting() && active()) g_hint = hint;
}
void drawTip() {
  std::vector<TipLine> lines;
  lines.swap(g_tip);
  std::string hint;
  hint.swap(g_hint);
  if (hint != g_hintShown) g_hintShown = hint, g_hintSince = now();
  if (lines.empty() && !hint.empty() && now() - g_hintSince > 0.45) lines.push_back({hint, col(pal::text2), F_SMALL});
  if (lines.empty()) return;
  const float most = std::min(520.f, G.W - 34);  // a longer line goes on in the next
  auto high = [&](const TipLine& l) { return textW(l.font, l.s) <= most ? 17 : para({0, 0, most, 0}, l.font, l.c, l.s, 17, false); };
  float w = 0, h = 14;
  for (const TipLine& l : lines) w = std::max(w, std::min(most, textW(l.font, l.s))), h += high(l);
  w += 22;
  float x = in.mx + 16, y = in.my + 18;
  if (x + w > G.W - 6) x = std::max(6.f, in.mx - w - 10);
  if (y + h > G.H - 6) y = std::max(6.f, in.my - h - 10);
  const R r{std::round(x), std::round(y), w, h};
  shadow(r, 8, 12, 0.8f);
  card(r, 8, col(0x161B28, 0.985f), col(0x2A3348));
  float ty = r.y + 7;
  for (const TipLine& l : lines) {
    if (textW(l.font, l.s) <= most) textC(r.x + 11, ty + 8.5f, l.font, l.c, l.s);
    else para({r.x + 11, ty, most, 0}, l.font, l.c, l.s, 17);
    ty += high(l);
  }
}

int menu(const R& anchor, const std::vector<std::string>& items, int checked, float width) {
  const float ih = 28, pad = 5, h = items.size() * ih + pad * 2;
  float x = std::clamp(anchor.x, 6.f, std::max(6.f, G.W - width - 6)), y = anchor.b() + 4;
  if (y + h > G.H - 6) y = std::max(6.f, anchor.y - h - 4);
  const R box{x, y, width, h};
  shadow(box, 9, 16, 0.8f);
  card(box, 9, col(0x131722, 0.99f), col(0x2A3348));
  int hit = -1;
  for (size_t i = 0; i < items.size(); i++) {
    const R row{box.x + pad, box.y + pad + i * ih, box.w - 2 * pad, ih};
    const bool hov = hover(row);
    if (hov) rfill(row, 6, col(pal::seg)), cursor(IDC_HAND);
    if (static_cast<int>(i) == checked) icon("M3.6 8.4l2.9 2.9 6-6.400", row.x + 7, row.cy() - 7, 14, acc(pal::cyan), 1.8f);
    textC(row.x + 28, row.cy(), F_BODY, col(hov ? pal::text : pal::text2), items[i]);
    if (clicked(row)) hit = static_cast<int>(i);
  }
  if (hit >= 0) return hit;
  if (key(VK_ESCAPE)) return -2;
  if (painting() && active() && in.pressed && !box.has(in.mx, in.my)) return -2;
  return -1;
}

}  // namespace ui
