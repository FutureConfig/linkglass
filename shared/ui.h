#pragma once
// An immediate-mode UI on Direct2D for windows that glow: Farsight's look, Heirloom's widgets.
//
// Colour. The UI is drawn in ordinary (gamma-encoded) sRGB, but in floating point, so a value may go above 1
// (brighter than white) or below 0 (more saturated than sRGB). A small shader turns the finished picture into
// linear light at the brightness Windows uses for white, so accents really shine on an HDR monitor and
// everything else looks the same as on any other.
//
// Two passes. The page's code runs as plain functions, twice. Pass 0 paints what only changes with data or
// input into a cached layer, and only when something did. Pass 1 runs every frame and paints what moves (graphs,
// lights, tooltips) on top of that layer. A primitive is drawn in the pass that matches the scope it is in: put
// moving things in a Dyn scope. An idle frame costs a copy and a few dozen shapes.
#include "util.h"

#include <d2d1_3.h>
#include <d3d11_1.h>
#include <dwrite_3.h>
#include <dxgi1_6.h>
#include <wrl/client.h>

namespace ui {

using Microsoft::WRL::ComPtr;
using Color = D2D1_COLOR_F;

struct Pt {
  float x, y;
};
struct R {
  float x = 0, y = 0, w = 0, h = 0;
  bool has(float px, float py) const { return px >= x && py >= y && px < x + w && py < y + h; }
  float r() const { return x + w; }
  float b() const { return y + h; }
  float cx() const { return x + w * 0.5f; }
  float cy() const { return y + h * 0.5f; }
  R inset(float d) const { return {x + d, y + d, w - 2 * d, h - 2 * d}; }
  R inset(float dx, float dy) const { return {x + dx, y + dy, w - 2 * dx, h - 2 * dy}; }
  D2D1_RECT_F d2d() const { return D2D1::RectF(x, y, x + w, y + h); }
};

// ---- colour ---------------------------------------------------------------------------------
namespace pal {
constexpr uint32_t bg = 0x06070A, side = 0x090B0F, panel = 0x0D1016, card = 0x0C0F15, plate = 0x11151E, field = 0x080A0F,
                   btn = 0x131722, btnHover = 0x1B2130, sel = 0x161B28, seg = 0x222A3B, row = 0x171C28, border = 0x1A1F2C,
                   borderHover = 0x33405C, edge = 0x252C3D, text = 0xE8ECF4, text2 = 0xC4CAD8, text3 = 0xB9C0D0, dim = 0x8C94A8,
                   soft = 0x7C849A, faint = 0x565E72, cyan = 0x1FD5FF, blue = 0x5B7CFF, violet = 0xB46CFF, green = 0x4DFF88,
                   teal = 0x4DFFB4, orange = 0xFF7A45, down = 0xFF55C8, up = 0xFFD45E, warn = 0xFFB020, bad = 0xFF4D5E,
                   badText = 0xFF7582, hdr = 0xFFC233;
}
/** A plain colour at the brightness of ordinary white text. */
Color col(uint32_t rgb, float a = 1.f);
/** An accent: more saturated than sRGB on a wide-gamut HDR monitor, and brighter by `boost` (0 = as white, 1 = all the headroom there is). */
Color acc(uint32_t rgb, float a = 1.f, float boost = 0.f);
Color mix(const Color& a, const Color& b, float t);
inline Color fade(Color c, float a) {
  c.a *= a;
  return c;
}

enum Font {
  F_TINY,   // 10.5, axis labels
  F_KEY,    // 11
  F_NOTE,   // 11.5, model names
  F_SMALL,  // 12
  F_SMALLB, // 12 semibold
  F_BODY,   // 13
  F_BOLD,   // 13 semibold
  F_CAPS,   // 11.5 bold, panel titles
  F_BRAND,  // 11.5 bold, widely spaced
  F_MED,    // 17 semibold, big numbers
  F_HEAD,   // 22 semibold, page titles
  F_MONO,   // 12, addresses in a column
  F_COUNT
};

// ---- device ---------------------------------------------------------------------------------
struct Gfx {
  HWND hwnd = nullptr;
  ComPtr<ID2D1Factory1> factory;
  ComPtr<ID2D1DeviceContext> dc;
  ComPtr<IDWriteFactory> dw;
  ComPtr<ID2D1SolidColorBrush> brush;
  ComPtr<ID2D1StrokeStyle> round;
  float scale = 1;     // pixels per DIP
  float W = 0, H = 0;  // client size in DIPs
  UINT pw = 0, ph = 0;
  bool hdr = false;
  float sdrNits = 80, maxNits = 80;  // maxNits is 0 when an HDR monitor doesn't say
  uint32_t frame = 0;
  uint32_t gen = 1;    // goes up when the device is made anew: drop anything that belongs to the old one
};
extern Gfx G;

bool init(HWND hwnd);
void shutdown();
/** From WM_SIZE or a DPI change, on any thread; applied at the next begin(). */
void requestResize(UINT w, UINT h);
/** From WM_DISPLAYCHANGE and the like: look at the monitor again. */
void requestHdrCheck();
/** How much of the monitor's headroom accents use: 0 none, 1 subtle, 2 vivid, 3 all of it. */
void setHdrLevel(int level);
int hdrLevel();
/** How strong halos are drawn, by level. */
float glow();

/** Starts a frame; false if there is nothing to draw on. */
bool begin();
/** Runs `content` in the passes that are due, then `over` on top of everything. */
void frame(const std::function<void()>& content, const std::function<void()>& over);
/** Shows the frame, waiting for `sync` refreshes of the monitor. False if the window is covered. */
bool end(int sync);
double refreshRate();
/** Saves the next frame as a PNG; `done` is set once it is written. */
void captureNextFrame(const std::wstring& path, std::atomic<bool>* done);
/** The still layer has to be painted again (for `frames` frames). */
void dirty(int frames = 1);
bool settled();  // nothing is waiting to be painted
bool painting();  // true in the pass that handles input and moving things (it always runs)
struct Dyn {      // what is drawn while one of these exists moves by itself
  Dyn();
  ~Dyn();
  bool prev;
};
struct Timing {
  double still = 0, moving = 0, total = 0, fps = 0;  // milliseconds, smoothed
};
extern Timing timing;

// ---- drawing --------------------------------------------------------------------------------
void fill(const R& r, const Color& c);
void rfill(const R& r, float rad, const Color& c);
void rstroke(const R& r, float rad, const Color& c, float w = 1.f);
/** A panel: rounded, filled, with a hairline border. */
void card(const R& r, float rad, const Color& bg, const Color& border);
void line(float x1, float y1, float x2, float y2, const Color& c, float w = 1.f);
void circle(float cx, float cy, float rad, const Color& c);
void ring(float cx, float cy, float rad, const Color& c, float w = 1.f);
void arc(float cx, float cy, float rad, float from, float to, const Color& c, float w);  // radians, clockwise from 3 o'clock
void poly(const std::vector<Pt>& p, const Color& c, float w);
/** The area under a line, down to y1, fading from `top` to `bottom`. */
void area(const std::vector<Pt>& p, float y0, float y1, const Color& top, const Color& bottom);
void shape(const std::vector<Pt>& p, const Color& c);  // a filled polygon
void bezier(Pt a, Pt b, Pt c, Pt d, const Color& col, float w);
Pt bezierAt(Pt a, Pt b, Pt c, Pt d, float t);
void vgrad(const R& r, const Color& top, const Color& bottom);
/** A soft halo around a rounded box. */
void halo(const R& r, float rad, float size, const Color& c);
void shadow(const R& r, float rad, float spread, float strength);
/** An icon given as an SVG path on a 16 x 16 grid, stroked. */
void icon(const char* path, float x, float y, float size, const Color& c, float w = 1.3f);
/** Everything drawn while one of these exists is scaled by s and then moved. The mouse stays in the window's own units. */
struct Zoom {
  Zoom(float s, float dx, float dy);
  ~Zoom();
  D2D1_MATRIX_3X2_F prev;
};
/** Nothing outside r is drawn until popClip(), nor does it get input. */
void pushClip(const R& r);
void popClip();
bool inClip(float x, float y);

// ---- text -----------------------------------------------------------------------------------
/** One line with its top at y; align 0 left, 1 centre, 2 right. Returns the width. */
float text(float x, float y, int font, const Color& c, std::string_view s, int align = 0);
/** The same, centred on cy. */
float textC(float x, float cy, int font, const Color& c, std::string_view s, int align = 0);
/** The same, standing on a baseline. */
float textB(float x, float baseline, int font, const Color& c, std::string_view s, int align = 0);
float textW(int font, std::string_view s);
float lineH(int font);
/** Cut to fit maxW, with an ellipsis. */
std::string fit(int font, std::string_view s, float maxW);
/** Wrapped text; returns the height used. `leading` is the distance between lines. */
float para(const R& r, int font, const Color& c, std::string_view s, float leading = 18.f, bool draw = true, bool centred = false);
/** Where things are in text that para() wraps at `w`: which character is at a point, and where one begins. They count as Windows does, in UTF-16. */
size_t paraIndex(float w, int font, std::string_view s, float leading, float x, float y);
Pt paraPoint(float w, int font, std::string_view s, float leading, size_t index);
/** What some of it covers, a box for each line. */
std::vector<R> paraRange(float w, int font, std::string_view s, float leading, size_t from, size_t count);

// ---- input ----------------------------------------------------------------------------------
struct Click {
  float x, y;    // where it was released
  float px, py;  // where it was pressed
  int button;    // 0 left, 1 right
  bool dbl;
  bool more = false;  // with Ctrl or Shift: add it to what is picked
};
struct Key {
  int vk;
  bool shift, ctrl, alt;
};
struct Input {
  float mx = -1e5f, my = -1e5f;
  float wheel = 0;  // notches this frame, up is positive
  bool down = false;
  float downX = 0, downY = 0;
  bool pressed = false;  // the left button went down this frame
  std::vector<Click> clicks;
  std::vector<Key> keys;
  std::wstring chars;
};
extern Input in;
void onMouseMove(float x, float y);  // these from the window thread, in pixels
void onButton(int button, bool down, bool dbl, float x, float y, bool more = false);
void onWheel(float notches);
void onKey(int vk);  // with the modifiers held right now
void onKey(const Key& k);
void onChar(wchar_t c);
void onLeave();
void takeInput();  // render thread, once a frame, before begin()
double lastInputAt();
/** The render thread sleeps here between frames when nothing moves; input, a new size or poke() ends it early. */
void wait(DWORD ms);
void poke();

/** Only the top layer gets input: 0 the page, higher over it. */
void setTopLayer(int l);
void setLayer(int l);
bool active();
bool hover(const R& r);
bool clicked(const R& r, Click* out = nullptr);
bool rightClicked(const R& r, Click* out = nullptr);
bool dragging(const R& r);
/** The button went down beside a box, which closes it. What lies behind the box doesn't get that click. */
bool dismissed(const R& box);
bool key(int vk);              // pressed this frame, with neither Ctrl nor Alt; used up
bool keyWith(int vk, bool ctrl, bool alt = false);
void cursor(LPCWSTR shape);
LPCWSTR cursorWanted();
/** The notches turned over r, taken so that nothing around it scrolls as well. */
float wheelIn(const R& r);

// ---- animation ------------------------------------------------------------------------------
float anim(uint64_t id, float target, float rate = 18.f);
void animSet(uint64_t id, float v);
float dt();
double now();
uint64_t hid(std::string_view s, uint64_t salt = 0);
/** Windows' "Animation effects" is off: hold still what only decorates. */
bool reducedMotion();

// ---- widgets --------------------------------------------------------------------------------
enum BtnStyle { B_PLAIN, B_GO, B_TOOL, B_DANGER };
float buttonW(std::string_view label, int style = B_PLAIN);
bool button(const R& r, std::string_view label, int style = B_PLAIN, bool enabled = true);
/** Text that acts when clicked. Returns true when it was. */
bool link(float x, float y, int font, std::string_view s, const Color& c, float* w = nullptr);
float segmentedW(const std::vector<std::string>& items);
/** One of several, 26 high; returns the one clicked or -1. */
int segmented(float x, float y, const std::vector<std::string>& items, int cur);
bool checkbox(float x, float y, std::string_view label, bool on);
/** A switch, 32 wide, ending at `right`. Returns true when it was clicked: it doesn't move by itself. */
bool toggle(float right, float cy, bool on, bool enabled = true);
void spinner(float cx, float cy, float rad, const Color& c);

struct TextField {
  std::wstring w;
  size_t caret = 0, anchor = 0;
  bool focused = false;
  bool password = false, shown = false;  // dots stand for the characters of a password, unless somebody wants to see them
  double blink = 0;
  float scroll = 0;
  float goal = -1;  // where the arrow keys stay when they go up and down through several lines
  std::string value() const { return fc::utf8(w); }
  void set(const std::string& s) {
    w = fc::wide(s);
    caret = anchor = w.size();
  }
  /** Also overwrites what was typed. */
  void clear() {
    fc::wipe(w);
    caret = anchor = 0;
  }
};
/** Returns true if the text changed. Esc and Enter are left to the caller. */
bool textField(TextField& f, const R& r, std::string_view placeholder, bool search = false, std::string_view hint = {});
/** The same for several lines, up to `most` characters. Enter begins another line; with Ctrl it is left to the caller. */
bool textArea(TextField& f, const R& r, std::string_view placeholder, size_t most = 1000);

struct Scroll {
  float pos = 0, target = 0, max = 0;
  bool grab = false;
  float grabAt = 0;
  uint32_t stamp = 0;
};
/** Moves with the wheel over `view` and draws the bar at its right edge. Returns how far down the content is. */
float scroll(Scroll& s, const R& view, float contentH);
/** Brings y..y+h of the content into a view that is viewH high. */
void scrollTo(Scroll& s, float y, float h, float viewH);

struct TipLine {
  std::string s;
  Color c;
  int font = F_SMALL;
};
/** Shown beside the pointer at the end of the frame: at once for facts about a drawing, after a moment for a hint. */
void tip(std::vector<TipLine> lines);
void tip(std::string_view hint);
void drawTip();
/** A popup under `anchor`, called every frame while open. Returns the item chosen, -1 none yet, -2 dismissed. */
int menu(const R& anchor, const std::vector<std::string>& items, int checked, float width = 200);
/** `secret`: a password stays out of the clipboard history, and isn't sent to this person's other PCs. */
bool copyText(std::string_view s, bool secret = false);
/** For automated runs: copying and pasting stay within the app and leave the clipboard of whoever is at the PC alone. */
void ownClipboard();

}  // namespace ui
