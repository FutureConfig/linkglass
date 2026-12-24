// The pieces every page is made of, and how figures are written.
#include "../app.h"

namespace app {

const char* I_OVERVIEW = "M2.5 2.5h4.500v4.500H2.500zM9 2.500h4.500v4.500H9zM2.500 9h4.500v4.500H2.500zM9 9h4.500v4.500H9z";
const char* I_CLIENTS = "M5.5 7.2a2.2 2.2 0 1 0 0-4.4 2.2 2.2 0 0 0 0 4.4zM1.8 13c.2-2.300 1.700-3.600 3.700-3.600s3.500 1.300 3.700 3.600M10.500 3.200a2 2 0 0 1 0 3.800M11.300 9.600c1.700.3 2.800 1.500 2.900 3.400";
const char* I_WIFI = "M1.800 6.200a9 9 0 0 1 12.400 0M4 8.700a5.800 5.800 0 0 1 8 0M6.100 11.100a2.700 2.700 0 0 1 3.800 0M8 13.200h.01";
const char* I_NETWORKS = "M6 2.500h4v3H6zM1.800 10.500h4v3h-4zM10.200 10.500h4v3h-4zM8 5.500V8M3.800 10.500V8h8.400v2.500";
const char* I_FIREWALL = "M8 1.800l5 1.800v4c0 3.200-2.100 5.500-5 6.600-2.900-1.100-5-3.400-5-6.600v-4z";
const char* I_BLOCKED = "M8 14A6 6 0 1 0 8 2a6 6 0 0 0 0 12zM3.800 3.800l8.400 8.400";
const char* I_EVENTS = "M3 4h.01M3 8h.01M3 12h.01M5.800 4H13M5.800 8H13M5.800 12H13";
const char* I_GEAR = "M8 10.200a2.200 2.200 0 1 0 0-4.400 2.200 2.200 0 0 0 0 4.400zM8 1.800v1.700M8 12.500v1.700M1.800 8h1.700M12.500 8h1.700M3.600 3.600l1.200 1.200M11.200 11.200l1.200 1.200M3.600 12.400l1.200-1.200M11.200 4.800l1.200-1.200";
const char* I_SWITCH = "M1.800 5h12.400v6H1.800zM4 8h1M6.500 8h1M9 8h1M11.500 8h.5";
const char* I_AP = "M8 13.500a5.500 5.500 0 1 0 0-11 5.500 5.500 0 0 0 0 11zM8 10.200a2.200 2.200 0 1 0 0-4.400 2.200 2.200 0 0 0 0 4.400z";
const char* I_GATEWAY = "M8 1.800v4M5.800 4L8 1.800 10.200 4M1.800 8h12.400v5H1.800zM4.500 10.500h.01M7 10.500h.01M9.500 10.500h2";
const char* I_CABLE = "M5 2v3M8 2v3M4 5h5v3a2.500 2.500 0 0 1-5 0zM6.500 10.500V12a2 2 0 0 0 4 0V9a2 2 0 0 1 3.500-1.300";
const char* I_BACK = "M9.800 3.500L5.300 8l4.500 4.500";
const char* I_GLOBE = "M8 14A6 6 0 1 0 8 2a6 6 0 0 0 0 12zM2.200 8h11.600M8 2c1.700 1.700 2.500 3.700 2.500 6S9.700 12.300 8 14C6.300 12.300 5.500 10.300 5.500 8S6.300 3.700 8 2z";
const char* I_UPDATE = "M8 2.500v7M5 6.800l3 3 3-3M3 13h10";
const char* I_NEW = "M8 3v10M3 8h10";
const char* I_MOVE = "M2.500 5.500h9M9 3l2.500 2.500L9 8M13.500 10.500h-9M7 8l-2.500 2.500L7 13";
const char* I_LEAVE = "M6.500 3H3.500v10h3M7.500 8h6M11 5.500L13.500 8 11 10.500";
const char* I_CHANGED = "M2.500 5h4.500M11.500 5h2M2.500 11h2M9 11h4.500M9.200 3v4M6.800 9v4";
const char* I_FLOWS = "M2 8h3.500c2.200 0 2.200-4 4.400-4H14M5.500 8c2.200 0 2.200 4 4.400 4H14M12 2.200L14 4l-2 1.800M12 10.200l2 1.800-2 1.800";
const char* I_TRAFFIC = "M3 13V8.500M6.300 13V3.500M9.700 13V6.500M13 13V9.800";
const char* I_PORTS = "M2.500 2.500h11v11h-11zM5 11V6.500h6V11M6.800 6.500V5h2.400v1.500";
const char* I_EXPORT = "M8 2.500v7M5.200 6.800L8 9.600l2.800-2.800M3 10.500V13h10v-2.500";
const char* I_ADMIN = "M8 7.500a2.500 2.500 0 1 0 0-5 2.500 2.500 0 0 0 0 5zM3 13.500c.3-2.600 2.300-4 5-4s4.700 1.400 5 4";
const char* I_SPEED = "M2.500 11.500a5.800 5.800 0 1 1 11 0M8 10.500l2.800-3.800";

// ---- figures ----------------------------------------------------------------------------------
std::string rate(double v) {
  const double m = v / 125000;
  if (m < 0.05) return "";
  if (m >= 999.5) return fc::fmt(m >= 9950 ? "%.0f Gbps" : "%.1f Gbps", m / 1000);
  return fc::fmt(m >= 9.95 ? "%.0f Mbps" : "%.1f Mbps", m);
}
std::string rate0(double v) {
  const std::string s = rate(v);
  return s.empty() ? "0 Mbps" : s;
}
std::string amount(double b) {
  static const char* unit[] = {"bytes", "KB", "MB", "GB", "TB", "PB"};
  int u = 0;
  while (b >= 999.5 && u < 5) b /= 1000, u++;
  return fc::fmt(u == 0 || b >= 99.95 ? "%.0f %s" : "%.1f %s", b, unit[u]);
}
std::string roughly(double n) { return n >= 1e6 ? fc::fmt("%.1f M", n / 1e6) : n >= 1e4 ? fc::fmt("%.0f k", n / 1e3) : n >= 1e3 ? fc::fmt("%.1f k", n / 1e3) : fc::fmt("%.0f", n); }
std::string withCommas(int64_t n) {
  std::string s = std::to_string(n);
  for (int i = static_cast<int>(s.size()) - 3; i > 0; i -= 3) s.insert(i, ",");
  return s;
}
std::string titled(std::string s) {
  for (size_t i = 0; i < s.size(); i++) {
    if (s[i] == '_' || s[i] == '-') s[i] = ' ';
    const int c = static_cast<unsigned char>(s[i]);
    s[i] = static_cast<char>(!i || s[i - 1] == ' ' ? toupper(c) : tolower(c));
  }
  return s;
}
float heat(double v) { return static_cast<float>(std::clamp(std::log10(1 + std::max(0.0, v) / 125000) / 3.6, 0.0, 1.0)); }
uint32_t speedColor(int mbps) { return mbps >= 10000 ? pal::cyan : mbps >= 2500 ? pal::teal : mbps >= 1000 ? pal::green : mbps > 0 ? pal::warn : pal::faint; }
uint32_t bandColor(net::Band b) { return b == net::Band::G6 ? pal::teal : b == net::Band::G5 ? pal::cyan : pal::violet; }
uint32_t hueOf(const net::Network* w) {
  // In this order neighbours can be told apart with any kind of colour vision.
  static const uint32_t hues[] = {pal::blue, pal::orange, pal::teal, pal::violet, pal::up, pal::cyan, pal::down, pal::green};
  return w ? hues[w->hue % std::size(hues)] : pal::soft;
}
uint32_t airColor(const std::string& mac) {
  static const uint32_t hues[] = {pal::cyan, pal::violet, pal::teal, pal::orange, pal::up, pal::blue, pal::green, pal::down};
  size_t i = 0;
  for (const net::Device& d : N->devices) {
    if (d.mac == mac) return hues[i % std::size(hues)];
    i += !d.radios.empty();
  }
  return pal::soft;
}
uint32_t signalColor(int v) { return v <= -80 ? pal::warn : pal::cyan; }
std::string dbm(int v) { return v < 0 ? "\xE2\x88\x92" + std::to_string(-v) + "\xC2\xA0""dBm" : "Unknown"; }
float signalPart(int v) { return v < 0 ? (v + 95) / 45.f : 0; }
std::string portName(const net::Device& d, int idx) {
  const net::Port* p = d.port(idx);
  return d.name + ", port " + std::to_string(idx) + (p && !p->name.empty() ? " (" + p->name + ")" : "");
}
std::string deviceName(const std::string& mac) {
  const net::Device* d = N->device(mac);
  return d ? d->name : net::nameless("", mac);
}
std::string nameFor(const std::string& mac, std::string_view said) {
  if (const net::Device* d = N->device(mac)) return d->name;
  std::string s;
  for (const net::Client* c : {N->client(mac), N->record(mac)})
    if (c && s.empty()) {
      s = nameOf(*c);
      if (!said.empty() && s == net::nameless(c->maker, c->mac)) s.clear();
    }
  if (!s.empty()) return s;
  const auto f = N->facts.find(mac);
  return f != N->facts.end() && !f->second.name.empty() ? f->second.name : said.empty() ? net::nameless("", mac) : std::string(said);
}
std::optional<View> viewFor(const std::string& mac) {
  if (N->device(mac)) return View{Page::Device, mac};
  return N->client(mac) || N->record(mac) ? std::optional(View{Page::Clients, mac}) : std::nullopt;
}
std::string amounts(double down, double up) { return "\xE2\x86\x93 " + amount(down) + "  \xE2\x86\x91 " + amount(up); }
int compareText(const std::string& a, const std::string& b) {
  if (a.empty() != b.empty()) return a.empty() ? 1 : -1;
  return fc::compareNatural(a, b);
}

// ---- pieces -----------------------------------------------------------------------------------
R panel(const R& r, std::string_view title, uint32_t color, std::string_view sub, float keep) {
  card(r, 12, col(pal::panel), col(pal::border));
  const float w = text(r.x + 16, r.y + 10, F_CAPS, acc(color), fit(F_CAPS, title, r.w - 32 - keep));
  if (!sub.empty()) text(r.x + 16 + w + 9, r.y + 10, F_SMALL, col(pal::dim), fit(F_SMALL, sub, r.w - w - 41 - keep));
  return {r.x + 16, r.y + 34, r.w - 32, r.h - 46};
}
void downUp(float right, float y, double down, double up, int font) {
  const std::string d = "\xE2\x86\x93 " + rate0(down), u = "\xE2\x86\x91 " + rate0(up);
  const float w = textW(font, u), gap = font == F_MED ? 16.f : 12.f;
  text(right, y, font, acc(pal::up), u, 2);
  text(right - w - gap, y, font, acc(pal::down), d, 2);
}
std::string fitBoth(int font, const std::string& name, const std::string& tail, float maxW) { return fit(font, name, maxW - textW(font, tail)) + tail; }
void rateCell(const R& c, double v, uint32_t color) {
  const std::string s = rate(v);
  if (s.empty()) return;
  rfill({c.x + 3, c.cy() - 8.5f, c.w - 6, 17}, 4, acc(color, 0.05f + 0.36f * heat(v)));
  textC(c.r() - 8, c.cy(), F_BODY, col(pal::text), s, 2);
}
void dot(float cx, float cy, const Color& c, float rad) { circle(cx, cy, rad, c); }
float networkTag(float x, float cy, const net::Network* w, float maxW, int font) {
  rfill({x, cy - 4, 8, 8}, 2, w ? acc(hueOf(w)) : col(pal::faint));
  return 15 + textC(x + 15, cy, font, col(w ? pal::text : pal::dim), fit(font, w ? w->name : "Unknown", maxW - 15));
}
void bar(const R& r, float part, const Color& c) {
  rfill(r, r.h / 2, col(0x1A2030));
  part = std::clamp(part, 0.f, 1.f);
  if (part > 0) rfill({r.x, r.y, std::max(r.h, r.w * part), r.h}, r.h / 2, c);
}
float facts(const R& r, const std::vector<Fact>& all, bool draw) {
  constexpr float kLine = 23, kApart = 13;
  float y = r.y;
  if (!draw) {
    for (const Fact& f : all) y += kLine + (f.head && &f != &all[0] ? kApart : 0);
    return y;
  }
  static std::string copied;
  static double copiedAt = -1e9;
  float widest = 0;  // so that all the bars are in line
  for (const Fact& f : all)
    if (f.part >= 0) widest = std::max(widest, textW(F_BODY, f.value));
  for (const Fact& f : all) {
    if (f.head && &f != &all[0]) fill({r.x, y + kApart / 2, r.w, 1}, col(pal::border)), y += kApart;
    if (const R at{r.x - 8, y, r.w + 8 - (f.change || f.on || f.act ? 46 : -8), kLine}; f.pick) {
      if (hover(at)) rfill(at, 5, col(pal::row)), cursor(IDC_HAND);
      if (clicked(at)) f.pick();
    }
    const float cy = y + kLine / 2, nw = textC(r.x, cy, f.head ? F_BOLD : F_BODY, col(f.head ? pal::text : pal::dim), fit(f.head ? F_BOLD : F_BODY, f.name, r.w * 0.62f - (f.part >= 0 ? 40 : 0)));
    float x1 = r.r();
    if (f.run && f.act) {
      const float bw = buttonW(f.act, B_TOOL) - 6;
      const R b{x1 - bw, y + 1, bw, 21};
      if (button(b, f.act, B_TOOL, f.no.empty())) f.run();
      if (!f.no.empty() && hover(b)) tip(f.no);
      x1 -= bw + 10;
    }
    if (f.on) {
      if (toggle(x1, cy, *f.on)) f.run();
      x1 -= 42;
    }
    if (f.change) {
      if (f.act) {
        const float bw = buttonW(f.act, B_TOOL) - 6;
        changeButton({x1 - bw, y + 1, bw, 21}, *f.change, f.act, B_TOOL), x1 -= bw + 10;
      } else {
        const std::string no = !f.no.empty() ? f.no : net::barred(*N, *f.change);
        if (toggle(x1, cy, !f.change->on, no.empty())) ask(*f.change);
        if (!no.empty() && hover({x1 - 36, y, 40, kLine})) tip(no);
        x1 -= 42;
      }
    }
    const float end = x1, room = x1 - r.x - nw - 14 - (f.part >= 0 ? 66 : 0) - (f.net ? 15 : 0);
    const std::string s = fit(F_BODY, f.value, room);
    const float w = textW(F_BODY, s);
    const R hit{x1 - w - 4, y, w + 8, kLine};
    const bool can = f.open || f.copies, hov = can && hover(hit);
    const Color c = f.open ? hov ? mix(acc(pal::cyan), col(0xFFFFFF), 0.5f) : acc(pal::cyan) : col(hov ? 0xFFFFFF : f.color);
    textC(x1, cy, F_BODY, c, s, 2);
    if (hov) {
      line(x1 - w, cy + 8.5f, x1, cy + 8.5f, fade(c, 0.5f), 1);
      cursor(IDC_HAND);
      if (f.copies) tip({{copied == f.value && now() - copiedAt < 1.6 ? "Copied" : "Click to copy " + f.value, col(pal::text2)}});
      else if (s != f.value) tip({{f.value, col(pal::text2)}});
    } else if (s != f.value && hover({r.x, y, r.w, kLine})) {
      tip({{f.value, col(pal::text2)}});
    }
    if (can && clicked(hit)) {
      if (f.copies && copyText(f.value)) copied = f.value, copiedAt = now(), dirty(2);
      if (f.open) go(f.open->page, f.open->id);
    }
    x1 -= w + 10;
    if (f.net) rfill({x1 - 5, cy - 4, 8, 8}, 2, acc(hueOf(f.net))), x1 -= 15;
    if (f.part >= 0) bar({std::min(x1, std::max(end - widest - 10, r.x + nw + 64)) - 54, cy - 2.5f, 54, 5}, f.part, f.part > 0.9f ? acc(pal::warn) : acc(pal::cyan));
    y += kLine;
  }
  return y;
}
float tools(float right, float y, const std::vector<Tool>& v, bool draw) {
  for (size_t i = v.size(); i-- > 0;) {
    if (!v[i].label) {
      if (draw && closed(right + 12, y - 8)) v[i].run();
      right -= 28;
      continue;
    }
    const float w = buttonW(v[i].label, B_TOOL) - 6;
    right -= w;
    if (draw) {
      const R b{right, y, w, 21};
      if (button(b, v[i].label, B_TOOL, v[i].no.empty())) v[i].run();
      if (!v[i].no.empty() && hover(b)) tip(v[i].no);
    }
    right -= 6;
  }
  return right;
}
Fact itemSwitch(const net::Item& item, bool on) {
  Fact f{"Enabled", ""};
  f.change = net::switching(item, !on);
  return f;
}
std::vector<Tool> itemTools(const net::Item& item, std::function<void()> edit) {
  const net::Change gone = net::deleting(item);
  return {{"Edit", std::move(edit), net::barred(*N, net::saving(item, &item))}, {"Delete", [gone] { ask(gone); }, net::barred(*N, gone)}};
}
Tool addTool(const net::Item& blank, std::function<void()> edit) { return {"Add", std::move(edit), net::barred(*N, net::saving(blank))}; }
std::string justAdded(const net::Item& blank) {
  static double given = 0;
  const auto c = live->changing();
  if (!c || c->phase != net::Changing::Done || c->at <= given || fc::unixNow() - c->at > 20 || c->what.kind != net::Change::Save || c->what.old || c->what.item->index() != blank.index()) return "";
  given = c->at;
  return net::listedAs(*N, *c->what.item);
}
float factPanel(const R& at, std::string_view title, uint32_t color, std::string_view sub, const std::vector<Fact>& f, bool draw, std::string_view note, const std::vector<Tool>& buttons) {
  const float nh = note.empty() ? 0 : para({0, 0, at.w - 32, 0}, F_SMALL, {}, note, 17, false) + 6, h = 34 + facts({0, 0, 0, 0}, f, false) + nh + 10;
  if (!draw) return at.y + h;
  const R r{at.x, at.y, at.w, h};
  const float y = facts(panel(r, title, color, sub, buttons.empty() ? 0 : r.r() - 6 - tools(r.r() - 12, 0, buttons, false)), f);
  tools(r.r() - 12, r.y + 8, buttons);
  if (nh > 0) para({at.x + 16, y + 3, at.w - 32, nh}, F_SMALL, col(pal::dim), note, 17);
  return at.y + h;
}
void topPanel(const R& r, const char* title, uint32_t color, std::string_view sub, const std::vector<Top>& v, const std::string& none, const char* unit) {
  constexpr float kRow = 24;
  panel(r, title, color, sub);
  if (v.empty()) {
    const R in_{r.x, r.y + 30, r.w, r.h - 34};
    if (!none.empty()) return textC(in_.cx(), in_.cy(), F_BODY, col(pal::dim), fit(F_BODY, none, r.w - 24), 1), void();
    Dyn turns;
    moving();
    return spinner(in_.cx(), in_.cy(), 8, acc(pal::cyan));
  }
  float y = r.y + 36;
  for (const Top& t : v) {
    const R row{r.x + 8, y, r.w - 16, kRow};
    if (row.b() > r.b() - 4) break;
    y += kRow;
    if (t.act && hover(row)) rfill(row, 5, col(pal::row)), cursor(IDC_HAND);
    if (hover(row)) {
      std::vector<TipLine> l = {{t.name, col(pal::text), F_SMALLB}};
      if (!t.note.empty()) l.push_back({t.note, col(pal::text3)});
      l.push_back({withCommas(static_cast<int64_t>(t.n)) + " " + unit + (t.blocked > 0 ? ", " + withCommas(static_cast<int64_t>(t.blocked)) + " blocked" : ""), col(pal::dim)});
      tip(l);
    }
    const float nw = r.w * 0.5f, x = r.x + 16 + nw + 8, room = r.r() - 62 - x;
    textC(r.x + 16, row.cy(), F_BODY, col(pal::text), fit(F_BODY, t.name, nw));
    const float part = static_cast<float>(t.n / std::max(1.0, v[0].n)), no = static_cast<float>(t.blocked / std::max(1.0, t.n));
    bar({x, row.cy() - 3, room, 6}, part, acc(color));
    if (no > 0 && no < 1 && room * part * no > 1) rfill({x + room * part * (1 - no), row.cy() - 3, room * part * no, 6}, 3, col(pal::bad));
    else if (no >= 1) bar({x, row.cy() - 3, room, 6}, part, col(pal::bad));
    textC(r.r() - 16, row.cy(), F_BODY, col(pal::text3), roughly(t.n), 2);
    if (t.act && clicked(row)) t.act();
  }
}
void empty(const R& r, std::string_view title, std::string_view s) {
  const float w = std::min(r.w - 24, 380.f), h = para({0, 0, w, 0}, F_BODY, col(pal::dim), s, 19, false);
  const float y = r.cy() - (h + 26) / 2;
  text(r.cx(), y, F_BOLD, col(pal::text2), title, 1);
  para({r.cx() - w / 2, y + 26, w, h}, F_BODY, col(pal::dim), s, 19, true, true);
}
bool untold(const R& r, const char* part, const char* what) {
  if (N->told(part)) return false;
  const bool never = N->missing.count(part) != 0;
  empty(r, never ? std::string("This console doesn't provide ") + what : std::string("Loading ") + what, never ? "This may need a newer version of UniFi Network." : "");
  return true;
}
std::string counted(const char* part, size_t n, const char* one, const char* many) { return N->told(part) ? fc::plural(static_cast<long long>(n), one, many) : ""; }

void changeButton(const R& r, const net::Change& c, std::string_view label, int style) {
  const std::string no = net::barred(*N, c);
  if (button(r, label, style, no.empty())) ask(c);
  if (!no.empty() && hover(r)) tip(no);
}
R header(const R& a, const std::string& title, const std::vector<std::string>& facts, const std::function<float(float, float)>& tools) {
  const float y = a.y + 14, cy = y + 23;
  float right = headerTools(a.r() - 4, cy);
  if (tools) right = tools(right - 10, cy);
  float x = a.x + 6;
  if (canGoBack()) {
    const R b{x - 4, y + 1, 24, 26};
    const bool hov = hover(b);
    if (hov) rfill(b, 7, col(pal::btnHover)), cursor(IDC_HAND), tip("Back (Esc)");
    icon(I_BACK, b.x + 4, b.y + 5, 16, col(hov ? pal::text : pal::dim), 1.6f);
    if (clicked(b)) goBack();
    x += 26;
  }
  const float room = right - x - 12;
  text(x, y, F_HEAD, col(pal::text), fit(F_HEAD, title, room));
  std::string line;  // as many as fit
  for (const std::string& f : facts) {
    if (f.empty()) continue;
    const std::string more = line + (line.empty() ? "" : "  \xC2\xB7  ") + f;
    if (!line.empty() && textW(F_SMALL, more) > room) break;
    line = more;
  }
  text(x, y + 28, F_SMALL, col(pal::dim), fit(F_SMALL, line, room));
  return {a.x, a.y + 70, a.w, a.h - 70};
}

Faceplate faceplate(const net::Device& d, float copper, float fiber, float high, float gap, float rowGap, float groupGap) {
  Faceplate f;
  f.h = 2 * high + rowGap;
  // Sockets of one kind that follow each other are one group. A gateway's sockets for the internet stand apart.
  auto kindOf = [](const net::Port& p) {
    if (p.media != net::Media::Copper) return p.media >= net::Media::Sfp28 ? 3 : 2;
    return fc::startsWith(p.role, "wan") ? 1 : 0;
  };
  float x = 0;
  for (size_t i = 0; i < d.ports.size();) {
    size_t end = i + 1;
    while (end < d.ports.size() && kindOf(d.ports[end]) == kindOf(d.ports[i])) end++;
    const int n = static_cast<int>(end - i), kind = kindOf(d.ports[i]);
    const bool two = kind >= 2 ? n >= 2 : n >= 6;
    const float w = kind >= 2 ? fiber : copper;
    if (i) x += groupGap;
    for (int k = 0; k < n; k++) f.cells.push_back({d.ports[i + k].idx, {x + (two ? k / 2 : k) * (w + gap), two ? (k & 1) * (high + rowGap) : (high + rowGap) / 2, w, high}});
    x += (two ? (n + 1) / 2 : n) * (w + gap) - gap;
    i = end;
  }
  f.w = x;
  return f;
}

// ---- what is plugged in where -------------------------------------------------------------------
Plugged plugged(const net::Device& d, int idx) {
  if (d.kind == net::Kind::Gateway)
    for (const net::Wan& w : N->wans)
      if (w.port == idx) return {w.name, {Page::Device, d.mac}, "", true, false, true};
  for (const net::Device& x : N->devices)
    if (x.upMac == d.mac && x.upPort == idx && x.mac != d.mac) return {x.name, {Page::Device, x.mac}, "", true};
  if (const net::Device* up = N->device(d.upMac); up && idx == d.ownPort) return {up->name, {Page::Device, up->mac}, "", true};
  if (auto it = N->onPort.find({d.mac, idx}); it != N->onPort.end() && !it->second.empty()) {
    const net::Client& c = N->clients[it->second[0]];
    return {nameOf(c) + (it->second.size() > 1 ? " and " + std::to_string(it->second.size() - 1) + " more" : ""), {Page::Clients, c.mac}, c.mac};
  }
  const net::Port* p = d.port(idx);
  if (p && p->bundle && p->bundle != idx) return plugged(d, p->bundle);
  if (!p || !p->up) return {};
  if (p->seenMac.empty() || p->seenAt <= 0) return {"Never connected", {}, "", false, true};
  const net::Client* c = N->client(p->seenMac);
  const auto known = N->facts.find(p->seenMac);
  const std::string who = c ? nameOf(*c) : known != N->facts.end() && !known->second.name.empty() ? known->second.name : net::nameless("", p->seenMac);
  return {who + ", last seen " + fc::agoOf(p->seenAt), c ? View{Page::Clients, c->mac} : View{}, "", false, true};
}
int speedBefore(const net::Device& d, int idx) {
  const net::Port* p = d.port(idx);
  return p && p->up && p->was > p->speed ? p->was : 0;
}
std::vector<TipLine> portTip(const net::Device& d, const net::Port& p) {
  std::vector<TipLine> t = {{portName(d, p.idx), col(pal::text), F_SMALLB}};
  if (!p.up || !d.online()) {
    t.push_back({!d.online() ? net::stateName(d) : p.on ? "Not connected" : "Disabled", col(pal::dim)});
    return t;
  }
  const std::string what = plugged(d, p.idx).name, speed = net::speedName(p.speed);
  t.push_back({what.empty() ? speed.empty() ? "Connected" : speed : what + (speed.empty() ? "" : ", " + speed), col(pal::text3)});
  if (const int was = speedBefore(d, p.idx)) t.push_back({"Previously " + net::speedName(was), col(pal::warn)});
  if (p.rx + p.tx > 6000) t.push_back({"\xE2\x86\x93 " + rate0(downOf(p)) + "   \xE2\x86\x91 " + rate0(upOf(p)), acc(pal::down)});
  if (p.feeding) t.push_back({fc::fmt("PoE %.1f W", p.watts), col(pal::dim)});
  if (p.risen > 0) t.push_back({fc::plural(p.risen, "error", "errors") + " in the last hour", col(pal::warn)});
  return t;
}

Way trace(const net::Net& n, const std::string& mac) {
  Way w;
  w.c = n.client(mac);
  if (!w.c || !w.c->online) return w;
  const net::Device* d = n.device(w.c->at);
  int port = w.c->wired ? w.c->port : 0, mbps = w.c->wired ? w.c->linkMbps : 0;
  const net::Client* air = w.c->wired ? nullptr : w.c;
  for (int i = 0; d && i < 12; i++) {
    w.hops.push_back({d->name, port, {Page::Device, d->mac}, d->kind == net::Kind::Gateway ? I_GATEWAY : d->kind == net::Kind::Ap ? I_AP : I_SWITCH, mbps, air});
    air = nullptr;
    if (mbps > 0) w.slowest = w.slowest ? std::min(w.slowest, mbps) : mbps;
    if (port) w.sockets.insert({d->mac, port});
    if (d->kind == net::Kind::Gateway) {
      const net::Wan* line = n.line1();
      if (line && line->port) {
        w.sockets.insert({d->mac, line->port});
        if (port) w.through.push_back({d->mac, port, line->port});
      }
      w.cables.insert("internet");
      w.hops.push_back({"internet", 0, {Page::Device, d->mac}, I_GLOBE, line ? line->speed : 0, nullptr});
      break;
    }
    const net::Device* up = n.device(d->upMac);
    if (!up) break;
    if (d->ownPort) {
      w.sockets.insert({d->mac, d->ownPort});
      if (port) w.through.push_back({d->mac, port, d->ownPort});
    }
    w.cables.insert(d->mac);
    mbps = d->upWired ? d->upSpeed : 0;
    port = d->upPort;
    d = up;
  }
  return w;
}

// ---- graphs ----------------------------------------------------------------------------------
void gridLines(const R& r, double t0, double t1) {
  const double span = t1 - t0;
  const double step = span <= 30 ? 5 : span <= 90 ? 10 : span <= 900 ? 60 : span <= 4000 ? 600 : span <= 30000 ? 3600 : 10800;
  for (int i = 1; i < 4; i++) fill({r.x, std::round(r.y + r.h * i / 4), r.w, 1}, col(0xFFFFFF, 0.05f));
  for (double k = std::floor(t1 / step) * step; k > t0; k -= step) fill({static_cast<float>(r.x + (k - t0) / span * r.w), r.y, 1, r.h}, col(0xFFFFFF, 0.05f));
  fill({r.x, r.b() - 1, r.w, 1}, col(0xFFFFFF, 0.11f));
}

void outages(const R& r, double t0, double t1) {
  for (const net::LinePoint& p : N->line) {
    if (!p.out || p.t + 300 < t0 || p.t > t1) continue;
    const float x0 = r.x + static_cast<float>(std::max(0.0, (p.t - t0) / (t1 - t0))) * r.w, x1 = r.x + static_cast<float>(std::min(1.0, (p.t + 300 - t0) / (t1 - t0))) * r.w;
    fill({x0, r.y, std::max(2.f, x1 - x0), r.h}, acc(pal::bad, 0.28f));
  }
}
int readAt(const R& r, double t0, double t1, size_t n, const std::function<double(size_t)>& at) {
  if (!n || !hover(r)) return -1;
  const double t = t0 + (in.mx - r.x) / r.w * (t1 - t0);
  size_t lo = 0, hi = n;  // the first one after t
  while (lo < hi) {
    const size_t mid = (lo + hi) / 2;
    if (at(mid) < t) lo = mid + 1;
    else hi = mid;
  }
  if (lo == n || (lo > 0 && t - at(lo - 1) < at(lo) - t)) lo--;
  const float x = static_cast<float>(r.x + (at(lo) - t0) / (t1 - t0) * r.w);
  if (std::fabs(x - in.mx) > 60) return -1;
  fill({x - 0.5f, r.y, 1, r.h}, col(0xFFFFFF, 0.25f));
  return static_cast<int>(lo);
}
std::string whenText(double t, double span) { return span > 80000 ? fc::dayOf(t) + ", " + fc::clockOf(t) : fc::clockOf(t, true); }

std::string topName(double v) { return net::speedName(static_cast<int>(v / 125000 + 0.5)); }
double roundTop(double v, bool fine) {
  if (fine)
    for (double ten = 1; ten < 1e6; ten *= 10)
      for (double s : {1.0, 1.5, 2.0, 2.5, 3.0, 4.0, 5.0, 6.0, 8.0})
        if (v <= s * ten * 125000) return s * ten * 125000;
  static const double steps[] = {1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 10000, 20000, 50000};
  for (double s : steps)
    if (v <= s * 125000) return s * 125000;
  return 100000 * 125000.0;
}

void curve(const R& r, double t0, double t1, float top, size_t n, const std::function<std::pair<double, float>(size_t)>& at, const Curve& c) {
  if (n < 2 || t1 <= t0 || top <= 0) return;
  static std::vector<Pt> p;  // only this thread draws
  p.clear();
  auto X = [&](double t) { return static_cast<float>(r.x + (t - t0) / (t1 - t0) * r.w); };
  auto Y = [&](float v) { return r.b() - 1 - std::clamp(v / top, 0.f, 1.02f) * (r.h - 6); };
  const double px = (t1 - t0) / r.w;  // seconds a DIP
  auto [ft, fv] = at(0);
  if (c.steps) {
    float last = Y(at(std::min<size_t>(1, n - 1)).second);
    p.push_back({X(ft), last});
    for (size_t i = 1; i < n; i++) {
      auto [t, v] = at(i);
      const float y = Y(v), x0 = X(at(i - 1).first);
      if (y != last) p.push_back({x0, y});
      p.push_back({X(t), last = y});
    }
  } else if ((at(n - 1).first - ft) / static_cast<double>(n - 1) > px * 5) {
    // Few points: a smooth line through them that never swings past them (monotone cubic).
    std::vector<std::pair<double, float>> q(n);
    for (size_t i = 0; i < n; i++) q[i] = at(i);
    std::vector<float> d(n - 1), m(n);
    for (size_t i = 0; i + 1 < n; i++) d[i] = (q[i + 1].second - q[i].second) / static_cast<float>(std::max(1e-3, q[i + 1].first - q[i].first));
    m[0] = d[0], m[n - 1] = d[n - 2];
    for (size_t i = 1; i + 1 < n; i++) m[i] = d[i - 1] * d[i] <= 0 ? 0 : 2 * d[i - 1] * d[i] / (d[i - 1] + d[i]);
    p.push_back({X(q[0].first), Y(q[0].second)});
    for (size_t i = 0; i + 1 < n; i++) {
      const float h = static_cast<float>(std::max(1e-3, q[i + 1].first - q[i].first));
      const int k = std::clamp(static_cast<int>(h / px / 3), 1, 60);
      for (int j = 1; j <= k; j++) {
        const float u = static_cast<float>(j) / k, u2 = u * u, u3 = u2 * u;
        const float v = q[i].second * (2 * u3 - 3 * u2 + 1) + h * m[i] * (u3 - 2 * u2 + u) + q[i + 1].second * (3 * u2 - 2 * u3) + h * m[i + 1] * (u3 - u2);
        p.push_back({X(q[i].first + h * u), Y(v)});
      }
    }
  } else {
    // More points than room: the highest of each two DIPs, so that a spike is never lost.
    float bin = -1e9f, best = 0;
    for (size_t i = 0; i < n; i++) {
      auto [t, v] = at(i);
      const float x = X(t), b = std::floor(x / 2);
      if (b != bin) {
        if (bin > -1e8f) p.push_back({bin * 2 + 1, Y(best)});
        bin = b, best = v;
      } else {
        best = std::max(best, v);
      }
    }
    p.push_back({bin * 2 + 1, Y(best)});
  }
  pushClip(r);
  if (c.fill > 0) area(p, r.y, r.b(), acc(c.color, c.fill), acc(c.color, 0.02f));
  if (const float g = glow(); g > 0 && c.alpha > 0.6f) poly(p, acc(c.color, 0.15f * g), c.width + 4.5f);
  poly(p, acc(c.color, c.alpha, 0.35f), c.width);
  popClip();
}

std::string timeOf(double t, bool seconds) {
  static const char* const months[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
  const fc::Wall w = fc::wallOf(t), n = fc::wallOf(fc::unixNow());
  return w.day == n.day && w.month == n.month ? fc::clockOf(t, seconds) : fc::fmt("%d %s ", w.day, months[std::clamp(w.month, 1, 12) - 1]) + fc::clockOf(t);
}

// ---- filters and details -----------------------------------------------------------------------
static const char* const kCross = "M4.800 4.800l6.400 6.400M11.200 4.800l-6.400 6.400";
int picker(const R& r, const char* label, const std::string& value) {
  const bool hov = hover(r), set = !value.empty();
  rfill(r, 7, set ? acc(pal::cyan, 0.13f) : col(pal::panel));
  rstroke(r, 7, set ? acc(pal::cyan, 0.5f) : col(hov ? pal::borderHover : pal::border));
  textC(r.x + 10, r.cy(), F_SMALL, col(set || hov ? pal::text : pal::dim), fit(F_SMALL, set ? value : label, r.w - 32));
  const R x{r.r() - 24, r.y, 24, r.h};
  icon(set ? kCross : "M4.5 6.500l3.500 3.500 3.500-3.500", x.x + 5, r.cy() - 7, 14, col(hover(x) && set ? pal::text : pal::soft), 1.4f);
  if (hov) cursor(IDC_HAND);
  if (!clicked(r)) return 0;
  return set && x.has(in.mx, in.my) ? 2 : 1;
}
bool closed(float right, float y) {
  const R x{right - 34, y + 6, 24, 24};
  if (hover(x)) rfill(x, 6, col(pal::btnHover)), cursor(IDC_HAND), tip("Close (Esc)");
  icon(kCross, x.x + 4, x.y + 4, 16, col(hover(x) ? pal::text : pal::dim), 1.4f);
  return clicked(x);
}

// ---- tables ----------------------------------------------------------------------------------
bool Table::head(const R& r) {
  float total = 0;
  for (const Column& c : cols) total += c.share;
  xs.assign(1, r.x);
  for (const Column& c : cols) xs.push_back(xs.back() + c.share / total * r.w);
  bool changed = false;
  for (size_t i = 0; i < cols.size(); i++) {
    const Column& c = cols[i];
    if (!*c.name) continue;
    const R h{xs[i], r.y, xs[i + 1] - xs[i], 24};
    const bool on = sort == static_cast<int>(i), hov = !fixed && hover(h);
    const std::string s = fit(F_SMALL, std::string(c.name) + (on ? desc ? " \xE2\x96\xBE" : " \xE2\x96\xB4" : ""), h.w - (on ? 4 : 12));
    textC(c.align == 2 ? h.r() - 8 : c.align == 1 ? h.cx() : h.x + 8, h.cy(), F_SMALL, col(on || hov ? pal::text2 : pal::dim), s, c.align);
    if (hov) cursor(IDC_HAND);
    if (!fixed && clicked(h)) {
      if (on) desc = !desc;
      else sort = static_cast<int>(i), desc = c.big;
      changed = true;
    }
  }
  fill({r.x, r.y + 24, r.w, 1}, col(pal::border));
  return changed;
}
int Table::rows(const R& r, int count, float rowH, int selected, const std::function<void(int, const R&, bool)>& draw) {
  int hit = -1;
  pushClip(r);
  const float off = ui::scroll(scroll, r, count * rowH + 4);
  const int first = std::max(0, static_cast<int>(off / rowH)), last = std::min(count - 1, static_cast<int>((off + r.h) / rowH) + 1);
  for (int i = first; i <= last; i++) {
    const R row{r.x, r.y + 2 + i * rowH - off, r.w, rowH};
    const bool hov = hover(row) && r.has(in.mx, in.my) && !scroll.grab;
    if (i == selected) rfill(row, 5, acc(pal::cyan, 0.10f));
    else if (hov) rfill(row, 5, col(pal::row));
    draw(i, row, hov);
    if (hov) {
      cursor(IDC_HAND);
      if (clicked(row)) hit = i;
    }
  }
  popClip();
  return hit;
}
int Table::keys(const R& r, int count, float rowH, int cur) {
  if (count <= 0) return -1;
  const int page = std::max(1, static_cast<int>(r.h / rowH) - 1);
  int to = -1;
  if (key(VK_DOWN)) to = cur + 1;
  else if (key(VK_UP)) to = cur < 0 ? count - 1 : cur - 1;
  else if (key(VK_NEXT)) to = cur + page;
  else if (key(VK_PRIOR)) to = cur - page;
  else if (key(VK_HOME)) to = 0;
  else if (key(VK_END)) to = count - 1;
  else return -1;
  to = std::clamp(to, 0, count - 1);
  scrollTo(scroll, to * rowH, rowH + 4, r.h);
  return to;
}
void Table::put(const R& row, int c, std::string_view s, const Color& color, int font) const {
  const R b = cell(row, c);
  const int a = cols[c].align;
  textC(a == 2 ? b.r() - 8 : a == 1 ? b.cx() : b.x + 8, b.cy(), font, color, fit(font, s, b.w - 14), a);
}

// ---- happenings ------------------------------------------------------------------------------
std::string troubleText(const net::JoinTrouble& t, bool inside) {
  const std::string& s = t.reason;
  auto has = [&](const char* w) { return s.find(w) != std::string::npos || t.stage.find(w) != std::string::npos; };
  if (has("DHCP")) return "DHCP failed";
  if (has("DNS")) return "DNS failed";
  if (has("WPA") || has("PASSWORD") || has("PSK")) return inside ? "wrong password" : "Wrong password";
  if (has("AUTH")) return inside ? "authentication rejected" : "Authentication rejected";
  if (has("ASSOC")) return inside ? "association failed" : "Association failed";
  std::string plain = fc::lower(s.empty() ? t.stage : s);
  std::replace(plain.begin(), plain.end(), '_', ' ');
  return (inside ? "failed: " : "Failed: ") + plain;
}
const char* happeningIcon(const net::Happening& h) {
  using H = net::Happening;
  switch (h.kind) {
    case H::Leave: return I_LEAVE;
    case H::Move: return I_MOVE;
    case H::Speed: return I_SPEED;
    case H::Gear: return I_SWITCH;
    case H::Line: return I_GLOBE;
    case H::Software: return I_UPDATE;
    case H::Fresh: return I_NEW;
    case H::Changed: return I_CHANGED;
    default: break;
  }
  const net::Client* c = N->client(h.mac);
  return c && !c->wired ? I_WIFI : I_CABLE;
}
Color weightColor(int w) { return w == 2 ? col(pal::badText) : w == 1 ? col(pal::warn) : w == 3 ? acc(pal::green) : col(pal::text); }
void openHappening(const net::Happening& h) {
  const View v = happeningView(h);
  if (h.port) selectPort(h.mac, h.port);
  go(v.page, v.id);
}
void happenings(const R& r, Scroll* s, const std::string& key, const std::function<bool(const net::Happening&)>& keep, std::string_view none, std::string_view why) {
  // Which ones, and how high each is with its wrapped text: worked out again only when there is another.
  struct Laid {
    uint64_t of = 0;
    float w = 0;
    std::string today;
    std::vector<int> which;
    std::vector<float> ys;
  };
  static std::map<std::string, Laid> all;
  const float w = r.w - 76;
  const std::string today = fc::dayOf(fc::unixNow());
  if (all.size() > 60) all.clear();
  Laid& l = all[key];
  if (l.of != logNews || l.w != w || l.today != today) {
    l = {logNews, w, today, {}, {4}};
    std::string day;
    for (int i = static_cast<int>(Log->size()) - 1; i >= 0 && l.which.size() < 200; i--) {
      const net::Happening& h = (*Log)[i];
      if (!keep(h)) continue;
      const std::string d = fc::dayOf(h.t);
      l.which.push_back(i);
      l.ys.push_back(l.ys.back() + (d != day ? 26 : 0) + para({0, 0, w, 0}, F_BODY, col(0), h.text, 18, false) + 9);
      day = d;
    }
  }
  if (l.which.empty()) return empty(r, none, why);
  pushClip(r);
  const float off = s ? scroll(*s, r, l.ys.back() + 6) : 0;
  std::string day;
  for (size_t i = 0; i < l.which.size(); i++) {
    const net::Happening& h = (*Log)[l.which[i]];
    const std::string d = fc::dayOf(h.t);
    const bool first = d != day;
    day = d;
    float y = r.y + l.ys[i] - off;
    const float end = r.y + l.ys[i + 1] - off;
    if (end < r.y) continue;
    if (y > r.b() || (!s && end > r.b() + 6)) break;
    if (first) text(r.x + 8, y + 5, F_SMALLB, col(pal::soft), d), y += 26;
    const R row{r.x, y, r.w - 10, end - y};
    const bool hov = hover(row);
    if (hov) rfill(row, 5, col(pal::row)), cursor(IDC_HAND);
    text(r.x + 8, y + 5, F_SMALL, col(pal::dim), fc::clockOf(h.t));
    para({r.x + 54, y + 4, w, 200}, F_BODY, weightColor(h.weight), h.text, 18);
    if (hov && clicked(row)) openHappening(h);
  }
  popClip();
}
View happeningView(const net::Happening& h) {
  if (h.mac.empty()) return {h.kind == net::Happening::Line && N->gateway() ? Page::Device : Page::Logs, N->gateway() ? N->gateway()->mac : ""};
  if (N->device(h.mac)) return {Page::Device, h.mac};
  return {Page::Clients, h.mac};
}

}  // namespace app
