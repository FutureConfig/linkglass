// The air: who is on which channel, how busy each radio is, who hears it badly, and what scans of the channels found.
#include "../app.h"

namespace app {

namespace {
using net::Band;
int g_span = 0;
int g_tab = 0;  // the channels, the neighbouring networks, the scans, the history
bool g_side = false;
Scroll g_leftScroll, g_rightScroll, g_scanScroll;
const double kSpans[] = {600, 3600, 6 * 3600};
const std::vector<std::string> kSpanNames = {"10 min", "1 h", "6 h"}, kTabs = {"Channels", "Neighbouring Networks", "RF Scan", "History"};

struct Own {  // one of the network's own radios
  const net::Device* d;
  const net::Radio* r;
  uint32_t color;
  int from, to;  // the MHz it covers
};
std::vector<Own> ownRadios() {
  std::vector<Own> v;
  for (const net::Device& d : N->devices) {
    if (!d.online()) continue;
    const uint32_t c = airColor(d.mac);
    const auto first = static_cast<std::ptrdiff_t>(v.size());
    for (const net::Radio& r : d.radios) {
      if (!r.channel) continue;
      auto [a, b] = net::spanOf(r.band, r.channel, r.width);
      v.push_back({&d, &r, c, a, b});
    }
    std::stable_sort(v.begin() + first, v.end(), [](const Own& p, const Own& q) { return p.r->band < q.r->band; });
  }
  return v;
}
bool meet(int a0, int a1, int b0, int b1) { return a0 < b1 && b0 < a1; }
bool radar(Band b, int from, int to) { return b == Band::G5 && meet(from, to, 5250, 5730); }

// ---- the channels ----------------------------------------------------------------------------------------
/** A band laid out from left to right, without the stretch no Wi-Fi may use. */
struct Axis {
  Band band = Band::None;
  float x = 0, w = 0, slope = 10;
  std::vector<std::pair<int, int>> parts;
  std::vector<int> ticks;
  static constexpr float kNotch = 20;
  float px() const {
    int all = 0;
    for (auto& p : parts) all += p.second - p.first;
    return (w - kNotch * (parts.size() - 1)) / all;
  }
  float at(int mhz) const {
    float o = x;
    const float k = px();
    for (size_t i = 0; i < parts.size(); i++) {
      if (mhz <= parts[i].second || i + 1 == parts.size()) return std::clamp(o + (mhz - parts[i].first) * k, x, x + w);
      o += (parts[i].second - parts[i].first) * k + kNotch;
    }
    return x + w;
  }
  static int mhzOf(Band b, int channel) { return b == Band::G2 ? 2407 + 5 * channel : (b == Band::G6 ? 5950 : 5000) + 5 * channel; }
};
/** Bands beside each other between `left` and `right`, each with its part of the width. */
std::vector<Axis> axes(const std::vector<Band>& bands, float left, float right, float gap, bool high) {
  std::vector<Axis> v;
  float shares = 0, x = left;
  for (Band b : bands) {
    if (b == Band::G2) v.push_back({b, 0, 31, 10, {{2399, 2485}}, {1, 6, 11}});
    else if (b == Band::G5) v.push_back({b, 0, 69, 10, {{5165, 5335}, {5490, high ? 5900 : 5835}}, {36, 52, 100, 116, 132, 149}});
    else v.push_back({b, 0, 60, 6, {{5940, 7120}}, {1, 33, 65, 97, 129, 161, 193, 225}});
    shares += v.back().w;
  }
  for (Axis& a : v) a.w = (right - left - gap * (v.size() - 1)) * a.w / shares, a.x = x, x += a.w + gap;
  return v;
}
std::vector<Pt> hump(float a, float b, float y, float s, float base) {
  s = std::min(s, (b - a) * 0.45f);
  std::vector<Pt> p;
  constexpr int n = 10;
  for (int i = 0; i <= n; i++) p.push_back(bezierAt({a - s, base}, {a - s * 0.3f, base}, {a - s * 0.2f, y}, {a + s * 0.5f, y}, static_cast<float>(i) / n));
  for (int i = 0; i <= n; i++) p.push_back(bezierAt({b - s * 0.5f, y}, {b + s * 0.2f, y}, {b + s * 0.3f, base}, {b + s, base}, static_cast<float>(i) / n));
  return p;
}
/** Percent of the time the channel was busy when last scanned, by its lowest and highest MHz. */
struct Heard {
  int from, to, channel, busy;
  /** Its own part of the band: on 2.4 GHz channels are 5 MHz apart but 20 wide. */
  std::pair<int, int> cell(Band b) const { return b == Band::G2 ? std::pair((from + to) / 2 - 2, (from + to) / 2 + 3) : std::pair(from, to); }
};
std::vector<Heard> scanned(Band b) {
  std::map<int, Heard> best;  // the narrowest figure for each channel, the worst of what the access points heard
  for (const net::Scan& s : N->scans) {
    if (s.band != b) continue;
    for (const net::ScanChannel& c : s.channels) {
      auto [from, to] = net::spanOf(b, c.channel, c.width);
      auto [it, fresh] = best.try_emplace(c.channel, Heard{from, to, c.channel, c.busy});
      Heard& h = it->second;
      if (!fresh && (to - from < h.to - h.from || (to - from == h.to - h.from && c.busy > h.busy))) h = {from, to, c.channel, c.busy};
    }
  }
  std::vector<Heard> v;
  for (auto& [k, h] : best) v.push_back(h);
  return v;
}

void channels(const R& r, const std::vector<Own>& own) {
  card(r, 12, col(pal::panel), col(pal::border));
  const float tw = text(r.x + 16, r.y + 10, F_CAPS, acc(pal::cyan), "CHANNELS");
  float kx = r.r() - 16;
  auto key = [&](const std::string& s, const Color& c) {
    const float w = textW(F_SMALL, s);
    text(kx - w, r.y + 10, F_SMALL, col(pal::dim), s);
    rfill({kx - w - 13, r.y + 14, 8, 8}, 2, c);
    kx -= w + 26;
  };
  double scannedAt = 0;
  for (const net::Scan& s : N->scans) scannedAt = std::max(scannedAt, s.at);
  if (scannedAt > 0) key("Utilisation at last scan", acc(pal::up));
  key("Neighbouring networks", col(pal::soft));
  std::vector<std::pair<std::string, uint32_t>> names;
  for (const Own& o : own)
    if (names.empty() || names.back().first != o.d->name) names.push_back({o.d->name, o.color});
  if (names.size() <= 6)
    for (size_t i = names.size(); i-- > 0;)
      if (kx - textW(F_SMALL, names[i].first) > r.x + tw + 60) key(names[i].first, acc(names[i].second));
  const std::string how = "Height shows signal strength. Your access points are always at the top.";
  text(r.x + 25 + tw, r.y + 10, F_SMALL, col(pal::dim), textW(F_SMALL, how) < kx - r.x - tw - 40 ? how : fit(F_SMALL, "Height shows signal strength.", kx - r.x - tw - 40));

  // Which bands, and how much width each gets.
  const float left = r.x + 46, right = r.r() - 14;
  std::vector<Band> used;
  for (Band b : {Band::G2, Band::G5, Band::G6})
    if (std::any_of(own.begin(), own.end(), [&](const Own& o) { return o.r->band == b; })) used.push_back(b);
  int high = 0;  // the highest channel in use on 5 GHz
  for (const net::Neighbour& o : N->neighbours) high = o.band == Band::G5 ? std::max(high, o.channel) : high;
  for (const Own& o : own) high = o.r->band == Band::G5 ? std::max(high, o.r->channel) : high;
  if (used.empty()) return empty(r, "No active radios", "");
  std::vector<Axis> bands = axes(used, left, right, 34, high > 165);
  for (Axis& a : bands)
    if (a.band == Band::G2) a.slope = a.w * 0.05f;

  // Yours that use the very same channel. Their names go above each other, or it says how many they are.
  struct Group {
    Band band;
    int from, to;
    std::vector<const Own*> who;
    bool crowd() const { return who.size() > 4; }
  };
  std::vector<Group> groups;
  auto groupOf = [&](const Own& o) { return std::find_if(groups.begin(), groups.end(), [&](const Group& g) { return g.band == o.r->band && g.from == o.from && g.to == o.to; }); };
  for (const Own& o : own) {
    auto g = groupOf(o);
    if (g == groups.end()) g = groups.insert(g, Group{o.r->band, o.from, o.to, {}});
    g->who.push_back(&o);
  }
  int pile = 0;  // the most names above each other
  for (const Group& g : groups) {
    int n = 0;
    for (const Group& h : groups)
      if (h.band == g.band && meet(h.from, h.to, g.from, g.to)) n += h.crowd() ? 1 : static_cast<int>(h.who.size());
    pile = std::max(pile, n);
  }
  const float base = r.b() - 56, top = r.y + 56 + std::max(0.f, 16 - (base - r.y - 56) * 0.053f) + 14 * std::clamp(pile - 1, 0, 4);  // the names stay clear of the band's
  auto Y = [&](float dbm) { return base - std::clamp((dbm + 95) / 57, 0.f, 1.f) * (base - top); };
  for (int v : {-40, -60, -80}) {
    for (const Axis& a : bands) fill({a.x, std::round(Y(static_cast<float>(v))), a.w, 1}, col(0xFFFFFF, 0.055f));
    textC(left - 7, Y(static_cast<float>(v)), F_KEY, col(pal::dim), "\xE2\x88\x92" + std::to_string(-v), 2);
  }
  textC(left - 7, Y(-40) - 16, F_KEY, col(pal::dim), "dBm", 2);
  if (scannedAt > 0) textC(left - 7, base + 9, F_TINY, col(pal::dim), "util.", 2);

  struct Drawn {  // to find again under the pointer
    const Own* own = nullptr;
    const net::Neighbour* other = nullptr;
    const Axis* axis = nullptr;
    float a = 0, b = 0, y = 0;
  };
  std::vector<Drawn> all;
  for (const Axis& a : bands) {
    text(a.x, r.y + 34, F_SMALLB, col(pal::text3), net::bandName(a.band));
    fill({a.x, base, a.w, 1}, col(0xFFFFFF, 0.16f));
    for (int t : a.ticks) text(a.at(Axis::mhzOf(a.band, t)), base + 16, F_NOTE, col(pal::dim), std::to_string(t), 1);
    if (a.band == Band::G5) {
      const float r1 = a.at(5250), r2 = a.at(5730);
      fill({r1, base + 34, r2 - r1, 1}, col(pal::dim, 0.35f));
      if (r2 - r1 > 150) text((r1 + r2) / 2, base + 37, F_KEY, col(pal::dim), "DFS (radar)", 1);
    }
    for (const Heard& h : scanned(a.band)) {
      const float x0 = a.at(h.cell(a.band).first), x1 = a.at(h.cell(a.band).second);
      rfill({x0 + 1, base + 5, std::max(2.f, x1 - x0 - 2), 8}, 2, acc(pal::up, 0.06f + 0.94f * std::min(1.f, h.busy / 100.f)));
    }

    // The neighbours: loudest first, so draw them backwards. In a crowd only the loudest of a channel are filled.
    std::vector<Drawn> v;
    std::map<std::pair<int, int>, int> crowd;
    for (const net::Neighbour& o : N->neighbours) {
      if (o.band != a.band) continue;
      auto [from, to] = net::spanOf(o.band, o.channel, o.width);
      if (crowd[{from, to}]++ >= 7) continue;
      v.push_back({nullptr, &o, &a, a.at(from), a.at(to), Y(static_cast<float>(o.signal))});
    }
    crowd.clear();
    for (size_t i = v.size(); i-- > 0;) {
      const Drawn& o = v[i];
      const std::vector<Pt> p = hump(o.a, o.b, o.y, a.slope, base);
      const bool loud = i < 12;
      if (loud) area(p, o.y, base, col(pal::dim, 0.15f), col(pal::dim, 0.05f));
      poly(p, col(pal::dim, loud ? 0.42f : 0.2f), 1);
    }
    all.insert(all.end(), v.begin(), v.end());

    // Yours, all at the top: an access point can't hear itself.
    std::vector<Drawn> mine;
    for (const Own& o : own)
      if (o.r->band == a.band) mine.push_back({&o, nullptr, &a, a.at(o.from), a.at(o.to), 0});
    std::sort(mine.begin(), mine.end(), [](const Drawn& p, const Drawn& q) { return p.a != q.a ? p.a < q.a : p.own->d->name < q.own->d->name; });
    std::vector<R> labels;
    for (size_t i = 0; i < mine.size(); i++) {
      Drawn& o = mine[i];
      int under = 0;
      for (size_t k = 0; k < i; k++) under += mine[k].a < o.b && o.a < mine[k].b;
      o.y = Y(-41.f - 3.5f * std::min(under, 5));
      const std::vector<Pt> p = hump(o.a, o.b, o.y, a.slope, base);
      const float busy = std::min(1.f, o.own->r->busy / 100.f);
      if (under < 4) area(p, o.y, base, acc(o.own->color, 0.16f + 0.5f * busy), acc(o.own->color, 0.03f));
      if (glow() > 0) poly(p, acc(o.own->color, 0.15f * glow()), 6.5f);
      poly(p, acc(o.own->color, 1, 0.35f), 1.8f);
    }
    std::set<const Group*> said;
    for (const Drawn& o : mine) {
      const Group& g = *groupOf(*o.own);
      if (g.crowd() && !said.insert(&g).second) continue;
      const float cx = (o.a + o.b) / 2;
      const std::string wide = std::to_string(o.own->r->width) + " MHz";
      std::string name;
      R at;
      for (const float room : {180.f, std::max(o.b - o.a + a.slope, 74.f)}) {  // the whole name if there is a place for it
        name = g.crowd() ? std::to_string(g.who.size()) + " APs" : fit(F_SMALLB, o.own->d->name, std::min(room, a.w));
        if (g.crowd() && textW(F_SMALLB, name) > o.b - o.a + a.slope - 10) name = std::to_string(g.who.size());
        const float w = textW(F_SMALLB, name), lx = std::clamp(cx, a.x + w / 2, a.x + a.w - w / 2);
        at = {lx - w / 2 - 4, o.y - 20, w + 8, 16};
        for (bool moved = true; moved;) {  // names on the same channel go above each other
          moved = false;
          for (const R& l : labels)
            if (l.x < at.r() && at.x < l.r() && l.y < at.b() && at.y < l.b()) at.y = l.y - 16, moved = true;
        }
        if (at.y > r.y + 48 || (at.y > r.y + 32 && at.x > a.x + textW(F_SMALLB, net::bandName(a.band)) + 8)) break;
      }
      if (at.y < r.y + 30) continue;  // no room for it; pointing there tells
      labels.push_back(at);
      text(at.cx(), at.y, F_SMALLB, col(pal::text), name, 1);
      if (o.own->r->width >= 40 && textW(F_NOTE, wide) + 12 < o.b - o.a && std::none_of(mine.begin(), mine.end(), [&](const Drawn& q) { return &q != &o && q.a < o.b && o.a < q.b; })) text(cx, o.y + 7, F_NOTE, col(pal::text3), wide, 1);
    }
    all.insert(all.begin(), mine.begin(), mine.end());
  }

  // What is under the pointer.
  Dyn d;
  const R plot{left, top - 34, right - left, base - top + 48};
  if (!hover(plot)) return;
  std::vector<TipLine> t;
  int more = 0;
  for (const Drawn& o : all) {
    if (in.mx < o.a - o.axis->slope * 0.4f || in.mx > o.b + o.axis->slope * 0.4f || (in.my < o.y - 3 && in.my < base)) continue;
    if (t.size() >= 11) {
      more++;
      continue;
    }
    if (o.own) {
      poly(hump(o.a, o.b, o.y, o.axis->slope, base), col(0xFFFFFF, 0.5f), 1.2f);
      t.push_back({o.own->d->name + ", channel " + std::to_string(o.own->r->channel), acc(o.own->color), F_SMALLB});
      t.push_back({fc::fmt("%d MHz, %d%% utilisation, ", o.own->r->width, o.own->r->busy) + fc::plural(o.own->r->clients, "client", "clients"), col(pal::text3)});
    } else {
      poly(hump(o.a, o.b, o.y, o.axis->slope, base), col(0xFFFFFF, 0.35f), 1);
      const net::Device* by = N->device(o.other->by);
      t.push_back({(o.other->ssid.empty() ? "Hidden SSID" : o.other->ssid) + ", " + dbm(o.other->signal) + (o.other->width > 20 ? fc::fmt(", %d MHz", o.other->width) : "") + (by ? ", seen by " + by->name : ""), col(pal::dim)});
    }
  }
  if (more) t.push_back({fc::fmt("and %d more", more), col(pal::dim)});
  for (const Axis& a : bands)
    for (const Heard& h : scanned(a.band))
      if (in.mx >= a.at(h.cell(a.band).first) && in.mx < a.at(h.cell(a.band).second)) {
        t.push_back({fc::fmt("Channel %d: %d%% utilisation, scanned ", h.channel, h.busy) + fc::agoOf(scannedAt), acc(pal::up)});
        break;
      }
  if (!t.empty()) tip(t);
}

// ---- advice --------------------------------------------------------------------------------------------------
struct Advice {
  std::string title, text;
  uint32_t color = pal::teal;
  const net::Device* about = nullptr;
  const net::Radio* radio = nullptr;
  int better = 0;  // a channel with less on it
};
Advice advise(const std::vector<Own>& own) {
  if (own.empty()) return {};
  /** How bad a stretch of the air is for one of the access points: 0 is empty. */
  struct Air {
    int busy = 0, loudest = -100;
    const net::Neighbour* who = nullptr;
    double bad() const { return std::max(0, loudest + 88) + busy * 0.8; }
  };
  auto airOf = [&](const Own& o, int from, int to, int channel = 0) {  // without a channel it is the one in use
    Air a;
    for (const net::Neighbour& x : N->neighbours) {
      auto [f, t] = net::spanOf(x.band, x.channel, x.width);
      if (x.band == o.r->band && meet(f, t, from, to) && x.signal > a.loudest) a.loudest = x.signal, a.who = &x;
    }
    a.busy = channel ? std::max(0, net::usedAt(*N, o.d->mac, o.r->band, channel, o.r->width)) : o.r->others;
    return a;
  };
  auto others = [&](const Own& o, int from, int to) {
    for (const Own& x : own)
      if (x.d != o.d && x.r->band == o.r->band && meet(x.from, x.to, from, to)) return &x;
    return static_cast<const Own*>(nullptr);
  };
  const Own* worst = nullptr;
  const Own* with = nullptr;
  double most = 0;
  for (const Own& o : own) {
    const Own* x = others(o, o.from, o.to);
    const Air a = airOf(o, o.from, o.to);
    const double score = (x ? 40 + o.r->busy : 0) + (a.loudest > -72 && a.busy >= 10 ? a.bad() : 0);
    if (score > most) most = score, worst = &o, with = x;
  }
  if (N->neighbours.empty() && !with) return {};
  if (!worst) return {"NO CHANNEL CONFLICTS", "Your access points don't overlap, and neighbouring networks on their channels are weak."};

  Advice v;
  v.color = pal::violet, v.about = worst->d, v.radio = worst->r;
  const Air now_ = airOf(*worst, worst->from, worst->to);
  const std::string band = net::bandName(worst->r->band), channel = std::to_string(worst->r->channel);
  if (with) {
    v.title = "CHANNEL OVERLAP: " + fc::upper(worst->d->name) + " AND " + fc::upper(with->d->name);
    v.text = (with->r->channel != worst->r->channel ? "Channels " + channel + " and " + std::to_string(with->r->channel) + " overlap on " + band : "Both use channel " + channel + " on " + band) + ", so they share the same capacity.";
  } else {
    v.title = "INTERFERENCE ON " + fc::upper(worst->d->name);
    v.text = "On " + band + ", a neighbouring network on channel " + std::to_string(now_.who->channel) + " is received at " + dbm(now_.loudest) + ". Neighbouring networks use " + std::to_string(now_.busy) + "% of the channel.";
  }
  // A better place, if the last scan knows one.
  std::vector<int> places;
  const int w = worst->r->width;
  if (worst->r->band == Band::G2) places = {1, 6, 11};
  if (worst->r->band == Band::G5)
    for (int c = 36; c <= 161; c += std::max(4, w / 5)) {
      if (c > 64 && c < 100) c = 100;
      if (c > 144 && c < 149) c = 149;
      if (c + w / 5 <= 68 || (c >= 100 && c + w / 5 <= 148) || (c >= 149 && c + w / 5 <= 165)) places.push_back(c);
    }
  if (const auto can = net::channelsFor(*N, *worst->r, w); !can.empty()) std::erase_if(places, [&](int c) { return std::find(can.begin(), can.end(), c) == can.end(); });
  int best = 0;
  Air bestAir;
  double score = with ? 1e9 : now_.bad() * 0.5;
  for (int c : places) {
    auto [from, to] = net::spanOf(worst->r->band, c, w);
    if (meet(from, to, worst->from, worst->to) || others(*worst, from, to)) continue;
    const Air a = airOf(*worst, from, to, c);
    if (a.bad() < score) score = a.bad(), best = c, bestAir = a;
  }
  if (best && net::scanOf(*N, worst->d->mac, worst->r->band)) {
    auto [from, to] = net::spanOf(worst->r->band, best, w);
    v.better = best;
    v.text += " Channel " + std::to_string(best) + (bestAir.loudest < -88 && bestAir.busy < 10 ? " is free." : fc::fmt(" has less interference: %d%% utilisation at the last scan.", bestAir.busy));
    if (radar(worst->r->band, from, to)) v.text += std::string(" It is a DFS channel: access points check for radar for ") + net::radarWait(best, w) + " before using it.";
  } else if (with && worst->r->band == Band::G2) {
    v.text += " 2.4 GHz has only three channels that don't overlap. Turning 2.4 GHz off on one access point can help.";
  }
  return v;
}
float adviceCard(const R& at, const Advice& a, bool draw) {
  if (a.title.empty()) return at.y - kGap;
  const float h = 34 + para({0, 0, at.w - 32, 0}, F_BODY, col(0), a.text, 19, false) + 14;
  if (!draw) return at.y + h;
  const R r{at.x, at.y, at.w, h};
  card(r, 12, col(pal::panel), a.about ? acc(a.color, 0.45f) : col(pal::border));
  float right = r.r() - 16;
  if (a.about) right = tools(r.r() - 12, r.y + 8, {{"Edit", [mac = a.about->mac, radio = a.radio->name, better = a.better] { editRadio(mac, radio, better); }, net::barred(*N, net::setting(*a.about, *a.radio))}});
  text(r.x + 16, r.y + 10, F_CAPS, acc(a.color), fit(F_CAPS, a.title, right - r.x - 16));
  para({r.x + 16, r.y + 33, r.w - 32, h}, F_BODY, col(pal::text2), a.text, 19);
  return at.y + h;
}

// ---- the names it sends out -------------------------------------------------------------------------------------
float names(const R& at, bool draw) {
  constexpr float kRow = 40;
  const float h = 34 + 25 + kRow * std::max<size_t>(1, N->wlans.size()) + 8;
  if (!draw) return at.y + h;
  const R r{at.x, at.y, at.w, h};
  panel(r, "WI-FI NETWORKS", pal::cyan, "");
  static Table t{-1, false, {}, {{"SSID", 36}, {"Network", 25}, {"Clients", 13, 2}, {"", 14}, {"On", 12, 2}}, {}};
  const R head{r.x + 8, r.y + 34, r.w - 16, 24};
  t.xs.assign(1, head.x);
  for (const Column& c : t.cols) {
    t.xs.push_back(t.xs.back() + c.share / 100 * head.w);
    textC(c.align == 2 ? t.xs.back() - 8 : t.xs[t.xs.size() - 2] + 8, head.cy(), F_SMALL, col(pal::dim), c.name, c.align);
  }
  fill({head.x, head.b(), head.w, 1}, col(pal::border));
  float y = head.b() + 2;
  if (N->wlans.empty()) textC(r.x + 16, y + kRow / 2, F_BODY, col(pal::dim), N->told("wlans") ? "None" : N->missing.count("wlans") ? "Not available on this console" : "");
  for (const net::Wlan& w : N->wlans) {
    const R row{head.x, y, head.w, kRow};
    y += kRow;
    int now_ = 0;
    for (const net::Client& c : N->clients) now_ += c.online && !c.wired && c.ssid == w.name;
    const bool hov = hover(row);
    if (hov) rfill(row, 5, col(pal::row)), cursor(IDC_HAND);
    std::vector<std::string> bands;
    for (Band x : w.bands) bands.push_back(net::bandShort(x));
    const R first = t.cell(row, 0), b = t.cell(row, 1);
    textC(first.x + 8, row.cy() - 8, F_BOLD, col(w.on ? pal::text : pal::dim), fit(F_BOLD, w.name, first.w - 12));
    textC(first.x + 8, row.cy() + 9, F_SMALL, w.open ? acc(pal::warn) : col(pal::dim), fit(F_SMALL, w.open ? "Open" : w.security, first.w - 12));
    if (!bands.empty()) textC(b.x + 8, row.cy() + 9, F_SMALL, col(pal::dim), fit(F_SMALL, fc::join(bands, ", ") + " GHz", b.w - 12));
    const net::Network* on = N->network(w.networkId);
    if (on) networkTag(b.x + 8, row.cy() - (bands.empty() ? 0 : 8), on, b.w - 12);
    t.put(row, 2, std::to_string(now_), col(now_ ? pal::text : pal::dim));
    const net::Change other{net::Change::Wifi, w.id, 0, !w.on};
    const std::string no = net::barred(*N, other), locked = net::barred(*N, net::setting(w));
    const R ed = t.cell(row, 3), sw = t.cell(row, 4);
    const float bw = buttonW("Edit", B_TOOL) - 6;
    const R eb{ed.r() - bw, ed.cy() - 10.5f, bw, 21};
    if (button(eb, "Edit", B_TOOL, locked.empty())) editWifi(w.id);
    if (toggle(sw.r() - 6, sw.cy(), w.on, no.empty())) ask(other);
    if (hover(sw)) {
      tip(no.empty() ? w.on ? "Disable this network" : "Enable this network" : no);
    } else if (hover(eb)) {
      if (!locked.empty()) tip(locked);
    } else if (hov) {
      std::vector<TipLine> l = {{w.name, col(pal::text), F_SMALLB}, {w.open ? "Open (no password)" : w.security, col(w.open ? pal::warn : pal::text3)}};
      if (w.hidden) l.push_back({"Hidden SSID", col(pal::dim)});
      if (w.isolated) l.push_back({"Client isolation on", col(pal::dim)});
      if (w.guest) l.push_back({"Guest network", col(pal::dim)});
      if (w.fastRoaming) l.push_back({"Fast roaming on", col(pal::dim)});
      for (const net::Hours& x : w.off) l.push_back({"Off " + net::hoursText(x), col(pal::dim)});
      if (now_) l.push_back({"Click to show its clients", col(pal::dim)});
      tip(l);
    }
    if (clicked({row.x, row.y, ed.x - row.x, row.h})) findClients(w.name);
  }
  return at.y + h;
}

float weakest(const R& at, bool draw) {
  static std::vector<const net::Client*> v;
  v.clear();
  for (const net::Client& c : N->clients)
    if (c.online && !c.wired && c.signal < 0) v.push_back(&c);
  std::sort(v.begin(), v.end(), [](const net::Client* a, const net::Client* b) { return a->signal != b->signal ? a->signal < b->signal : a->mac < b->mac; });
  if (v.size() > 8) v.resize(8);
  if (v.empty()) return at.y - kGap;
  constexpr float kRow = 26;
  const float h = 36 + kRow * v.size() + 10;
  if (!draw) return at.y + h;
  const R r{at.x, at.y, at.w, h};
  panel(r, "WEAKEST SIGNAL", pal::warn, "Signal and retries");
  float y = r.y + 36;
  const float x1 = r.r() - 16, xSignal = x1 - 38, xBar = xSignal - 56 - 40, place = std::clamp(r.w * 0.21f, 58.f, 130.f);
  for (const net::Client* c : v) {
    const R row{r.x + 8, y, r.w - 16, kRow};
    y += kRow;
    const bool hov = hover(row);
    if (hov) rfill(row, 5, col(pal::row)), cursor(IDC_HAND);
    const net::Device* d = N->device(c->at);
    const Color ink = c->signal <= -80 ? acc(pal::warn) : col(pal::text2);
    textC(r.x + 16, row.cy(), F_BODY, col(pal::text), fit(F_BODY, nameOf(*c), xBar - place - r.x - 26));
    if (d) textC(xBar - place, row.cy(), F_SMALL, col(pal::dim), fit(F_SMALL, d->name, place - 8));
    bar({xBar, row.cy() - 3, 34, 6}, (c->signal + 95) / 45.f, acc(signalColor(c->signal)));
    textC(xSignal, row.cy(), F_BODY, ink, dbm(c->signal), 2);
    textC(x1, row.cy(), F_BODY, col(c->retries >= 15 ? pal::warn : pal::text3), fc::fmt("%.0f%%", c->retries), 2);
    if (clicked(row)) go(Page::Clients, c->mac);
  }
  return at.y + h;
}

float joins(const R& at, float least, bool draw) {
  const net::Joins& j = N->joins;
  constexpr float kRow = 40;
  const size_t n = std::min<size_t>(j.troubles.size(), 6);
  const float h = std::max(least, 36 + (n ? n * kRow : 60) + 10);
  if (!draw) return at.y + h;
  const R r{at.x, at.y, at.w, h};
  panel(r, "CONNECTION ATTEMPTS", pal::teal, j.success >= 0 ? fc::fmt("%.0f%% of %d successful", j.success, j.tried) : "");
  if (!n) {
    const R room{r.x, r.y + 30, r.w, r.h - 30};
    if (!untold(room, "joins", "connection attempts")) empty(room, "No failed connections", "");
    return at.y + h;
  }
  float y = r.y + 36;
  for (size_t i = 0; i < n; i++) {
    const net::JoinTrouble& t = j.troubles[i];
    const R row{r.x + 8, y, r.w - 16, kRow};
    y += kRow;
    const net::Client* c = N->client(t.mac);
    const bool hov = c && hover(row);
    if (hov) rfill(row, 5, col(pal::row)), cursor(IDC_HAND);
    const float w = text(r.r() - 16, row.y + 3, F_SMALL, col(pal::dim), fc::agoOf(t.t), 2);
    text(r.x + 16, row.y + 2, F_BODY, col(pal::text), fit(F_BODY, c ? nameOf(*c) : nameOf(t), r.w - w - 44));
    const net::Device* d = N->device(t.ap);
    text(r.x + 16, row.y + 20, F_SMALL, col(pal::dim), fit(F_SMALL, troubleText(t) + (d ? " on " + d->name : "") + (t.times > 1 ? " (" + std::to_string(t.times) + " times)" : ""), r.w - 32));
    if (c && clicked(row)) go(Page::Clients, c->mac);
  }
  return at.y + h;
}

// ---- the two columns --------------------------------------------------------------------------------------------
void air(const R& r, const std::vector<Own>& own) {
  // One column for each access point and one row for each band while they fit, or else as they come.
  std::vector<const Own*> cards;
  std::vector<const net::Device*> aps;
  std::set<Band> bands;
  for (const Own& o : own) {
    if (aps.empty() || aps.back() != o.d) aps.push_back(o.d);
    bands.insert(o.r->band);
  }
  const float inner = r.w - 28;
  int n = static_cast<int>(aps.size());
  if (n > 0 && (inner + 10) / n - 10 >= 216 && bands.size() > 1) {
    for (Band b : bands)
      for (const net::Device* d : aps) {
        const Own* it = nullptr;
        for (const Own& o : own)
          if (o.d == d && o.r->band == b) it = &o;
        cards.push_back(it);
      }
  } else {
    for (const Own& o : own) cards.push_back(&o);
    n = std::clamp(static_cast<int>((inner + 10) / 226), 1, std::max(1, static_cast<int>(cards.size())));
  }
  const int rows = (static_cast<int>(cards.size()) + n - 1) / n;
  const float high = std::clamp((r.h * 0.42f - 48) / rows - 10, 112.f, 190.f), airH = 38 + rows * (high + 10) + 4;
  const float chart = std::max(290.f, r.h - airH - kGap);
  const R room{r.x, r.y, r.w + 8, r.h};
  pushClip(room);
  const float y = r.y - scroll(g_leftScroll, room, chart + kGap + airH);
  channels({r.x, y, r.w, chart}, own);
  const R a{r.x, y + chart + kGap, r.w, airH};
  card(a, 12, col(pal::panel), col(pal::border));
  const float spans = segmentedW(kSpanNames);
  if (const int hit = segmented(a.r() - 12 - spans, a.y + 6, kSpanNames, g_span); hit >= 0) g_span = hit, dirty(2);
  const float tw = text(a.x + 16, a.y + 10, F_CAPS, acc(pal::up), "CHANNEL UTILISATION"), kx = airKeys(a.r() - 24 - spans, a.y + 10);
  text(a.x + 25 + tw, a.y + 10, F_SMALL, col(pal::dim), fit(F_SMALL, "Performance drops above 60%.", kx - a.x - tw - 34));
  const float cw = (inner - (n - 1) * 10) / n;
  for (size_t i = 0; i < cards.size(); i++) {
    if (!cards[i]) continue;
    const R c{a.x + 14 + (i % n) * (cw + 10), a.y + 38 + (i / n) * (high + 10), cw, high};
    radioCard(c, *cards[i]->d, *cards[i]->r, kSpans[g_span], true);
    if (hover({c.x, c.y, c.w, 46})) cursor(IDC_HAND);
    if (clicked({c.x, c.y, c.w, 46})) go(Page::Device, cards[i]->d->mac);
  }
  popClip();
}
void side(const R& r, const std::vector<Own>& own) {
  static Advice a;
  static uint64_t version = 0;
  if (version != news) version = news, a = advise(own);
  auto parts = [&](float y, float least, bool draw) {
    y = names({r.x, y, r.w, 0}, draw) + kGap;
    y = adviceCard({r.x, y, r.w, 0}, a, draw) + kGap;
    y = weakest({r.x, y, r.w, 0}, draw) + kGap;
    return joins({r.x, y, r.w, 0}, least, draw);
  };
  const R room{r.x, r.y, r.w + 10, r.h};
  const float need = parts(0, 0, false), own_ = joins({0, 0, r.w, 0}, 0, false);
  pushClip(room);
  const float off = scroll(g_rightScroll, room, need);
  parts(r.y - off, own_ + std::max(0.f, r.h - need), true);
  popClip();
}

// ---- scans of the channels ----------------------------------------------------------------------------------------
constexpr float kCell = 21, kLabel = 52;
/** One band as one access point measured it: a line for each width, with the channels where they are in the band. */
void grid(const R& r, const Axis& a, const net::Device& d, const net::Radio& radio, const net::Scan& s, const std::set<int>& widths) {
  const uint32_t hue = airColor(d.mac);
  float y = r.y;
  const net::ScanChannel* under = nullptr;
  for (int w : widths) {
    textC(a.x - 8, y + kCell / 2, F_NOTE, col(pal::dim), std::to_string(w) + " MHz", 2);
    for (const net::ScanChannel& c : s.channels) {
      if (c.width != w) continue;
      const auto [from, to] = net::spanOf(a.band, c.channel, c.width);
      const auto [lo, hi] = Heard{from, to, c.channel, c.busy}.cell(a.band);
      const float x0 = a.at(lo) + 1, x1 = a.at(hi) - 1, part = c.busy / 100.f;
      const R cell{x0, y + 1, std::max(3.f, x1 - x0), kCell - 2};
      rfill(cell, 3, acc(pal::up, 0.07f + 0.86f * part));
      const std::string n = std::to_string(c.busy), percent = n + "%";
      const std::string& s1 = textW(F_KEY, percent) + 2 < cell.w ? percent : n;
      if (textW(F_KEY, s1) < cell.w) textC(cell.cx(), cell.cy(), F_KEY, part > 0.5f ? col(0x14100A) : col(pal::text2), s1, 1);
      if (hover({a.at(lo), y, a.at(hi) - a.at(lo), kCell})) rstroke(cell, 3, col(0xFFFFFF, 0.6f), 1.2f), under = &c;
    }
    y += kCell;
  }
  // The channels by number, as many as there is room for, and what the radio uses now.
  if (radio.channel) {
    const auto [from, to] = net::spanOf(a.band, radio.channel, radio.width);
    rfill({a.at(from), y + 3, std::max(4.f, a.at(to) - a.at(from)), 3}, 1.5f, acc(hue, 1, 0.3f));
  }
  std::set<int> numbers;
  int width = *widths.begin();
  for (const net::ScanChannel& c : s.channels)
    if (c.width == width) numbers.insert(c.channel);
  auto middle = [&](int c) {
    const auto [from, to] = net::spanOf(a.band, c, width);
    return a.at((from + to) / 2);
  };
  float last = -1e9f;
  bool fits = true;
  for (int c : numbers) {
    const float w = textW(F_TINY, std::to_string(c)), x = middle(c);
    fits &= x - w / 2 > last + 3, last = x + w / 2;
  }
  if (!fits) {
    std::erase_if(numbers, [&](int c) { return std::find(a.ticks.begin(), a.ticks.end(), c) == a.ticks.end(); });
  }
  for (int c : numbers) text(middle(c), y + 9, F_TINY, col(pal::dim), std::to_string(c), 1);
  if (!under) return;
  const auto [from, to] = net::spanOf(a.band, under->channel, under->width);
  std::vector<TipLine> t = {{fc::fmt("Channel %d, %d MHz", under->channel, under->width), col(pal::text), F_SMALLB}, {fc::fmt("Utilisation %d%%", under->busy), acc(pal::up)}};
  if (under->noise) t.push_back({"Interference " + dbm(under->noise), col(pal::text3)});
  int count = 0, loudest = -200;
  for (const net::Neighbour& o : N->neighbours) {
    const auto [f, u] = net::spanOf(o.band, o.channel, o.width);
    if (o.band != a.band || !meet(f, u, from, to)) continue;
    for (const net::Neighbour::Ear& e : o.heard)
      if (e.ap == d.mac) count++, loudest = std::max(loudest, e.signal);
  }
  t.push_back({count ? fc::plural(count, "neighbouring network", "neighbouring networks") + ", strongest " + dbm(loudest) : "No neighbouring networks", col(pal::text3)});
  if (radar(a.band, from, to)) t.push_back({"DFS channel (radar)", col(pal::dim)});
  tip(t);
}
/** What one access point found, and the buttons to have it look again. Returns its lower edge. */
float scanCard(const R& at, const net::Device& d, bool draw) {
  struct Block {
    const net::Radio* radio;
    const net::Scan* scan;
    std::set<int> widths;
  };
  std::vector<Block> v;
  size_t lines = 1;
  for (const net::Radio& r : d.radios) {
    if (r.band == Band::None) continue;
    Block b{&r, net::scanOf(*N, d.mac, r.band), {}};
    if (b.scan)
      for (const net::ScanChannel& c : b.scan->channels) b.widths.insert(c.width);
    lines = std::max(lines, b.widths.size());
    v.push_back(std::move(b));
  }
  std::sort(v.begin(), v.end(), [](const Block& a, const Block& b) { return a.radio->band < b.radio->band; });
  constexpr float kHead = 34, kFoot = 26;
  const bool beside = at.w >= 860;
  float h = 38;
  if (beside) h += kHead + lines * kCell + kFoot;
  else
    for (const Block& b : v) h += kHead + std::max<size_t>(1, b.widths.size()) * kCell + kFoot;
  h += 6;
  if (!draw) return at.y + h;

  const R r{at.x, at.y, at.w, h};
  card(r, 12, col(pal::panel), col(pal::border));
  const net::Scanning* busy = net::scanningOf(*N, d.mac);
  float full = buttonW("Full Scan", B_TOOL);
  if (std::any_of(v.begin(), v.end(), [](const Block& b) { return b.scan != nullptr; })) exportButton(r.r() - 10, r.y + 19, "channel scan " + d.name, [&] {
    Rows o = {{"Access Point", "Band", "Channel", "Channel Width (MHz)", "Utilisation (%)", "Interference (dBm)", "In Use", "Scanned"}};
    for (const Block& b : v)
      if (b.scan)
        for (const net::ScanChannel& c : b.scan->channels) o.push_back({d.name, net::bandName(b.scan->band), std::to_string(c.channel), std::to_string(c.width), std::to_string(c.busy), c.noise ? std::to_string(c.noise) : "", c.channel == b.radio->channel && c.width == b.radio->width ? "Yes" : "", stamp(b.scan->at)});
    return o;
  });
  full += 30;
  changeButton({r.r() - 12 - full, r.y + 7, full - 30, 24}, net::scan(*N, d.mac), "Full Scan", B_TOOL);
  const float tw = text(r.x + 16, r.y + 11, F_CAPS, acc(airColor(d.mac)), fit(F_CAPS, fc::upper(d.name), r.w * 0.5f));
  double last = 0;
  for (const Block& b : v)
    if (b.scan) last = std::max(last, b.scan->at);
  float sx = r.x + 25 + tw;
  if (busy) {
    Dyn turns;
    moving();
    spinner(sx + 7, r.y + 19, 6, acc(pal::cyan));
    sx += 20;
  }
  const std::string state = busy ? busy->full ? "Full scan in progress. This takes 5 to 10 minutes." : std::string("Scanning ") + (busy->band == Band::None ? "" : net::bandName(busy->band)) : !d.online() ? net::stateName(d) : last > 0 ? "Last scan " + fc::agoOf(last) : "Not scanned yet";
  text(sx, r.y + 11, F_SMALL, col(pal::dim), fit(F_SMALL, state, r.r() - full - 24 - sx));

  std::vector<Band> bands;
  for (const Block& b : v) bands.push_back(b.radio->band);
  const float left = r.x + 16 + kLabel, right = r.r() - 16;
  std::vector<Axis> a = axes(bands, left, right, 24 + kLabel, true);
  float y = r.y + 38;
  for (size_t i = 0; i < v.size(); i++) {
    const Block& b = v[i];
    if (!beside) a[i].x = left, a[i].w = right - left;
    // Only what was scanned: that is less than what Wi-Fi may use, on 2.4 GHz above all.
    if (b.scan) {
      int lo = 1 << 20, hi = 0;
      for (const net::ScanChannel& c : b.scan->channels) {
        const auto [from, to] = net::spanOf(a[i].band, c.channel, c.width);
        const auto [f, t] = Heard{from, to, c.channel, 0}.cell(a[i].band);
        lo = std::min(lo, f), hi = std::max(hi, t);
      }
      if (a[i].band != Band::G5) a[i].parts = {{lo, hi}};
      else a[i].parts = {{5170, 5330}, {5490, std::max(hi, 5730)}};
    }
    const float x0 = a[i].x - kLabel;
    const float bw = text(x0, y + 7, F_SMALLB, col(pal::text2), net::bandName(b.radio->band));
    const net::Change quick = net::scan(*N, d.mac, b.radio->band);
    const float qw = buttonW("Quick Scan", B_TOOL), qx = a[i].x + a[i].w - qw;
    changeButton({qx, y + 3, qw, 24}, quick, "Quick Scan", B_TOOL);
    std::string now_ = b.radio->channel ? fc::fmt("Channel %d, %d MHz", b.radio->channel, b.radio->width) : "Radio off";
    if (b.scan && b.scan->at > 0 && last - b.scan->at > 300) now_ += ", scanned " + fc::agoOf(b.scan->at);
    text(x0 + bw + 9, y + 8, F_SMALL, col(pal::dim), fit(F_SMALL, now_, qx - x0 - bw - 17));
    const R room{x0, y + kHead, a[i].x + a[i].w - x0, (beside ? lines : std::max<size_t>(1, b.widths.size())) * kCell};
    if (b.scan) grid(room, a[i], d, *b.radio, *b.scan, b.widths);
    else textC(room.cx(), room.cy() + 4, F_BODY, col(pal::dim), "No scan results", 1);
    if (!beside) y += kHead + room.h + kFoot;
  }
  return at.y + h;
}
void scansView(const R& r) {
  live->want("scans", N->scanning.empty() ? 30 : 4);
  if (!N->told("scans")) return card(r, 12, col(pal::panel), col(pal::border)), untold(r, "scans", "scan results"), void();
  std::vector<const net::Device*> aps;
  for (const net::Device& d : N->devices)
    if (!d.radios.empty()) aps.push_back(&d);
  const std::string how = "Quick Scan measures one band while clients stay connected. Full Scan measures all bands at every width and interrupts the access point's Wi-Fi for 5 to 10 minutes.";
  auto parts = [&](float y, bool draw) {
    y += para({r.x + 4, y + 2, r.w - 8, 0}, F_SMALL, col(pal::dim), "Shows how much of the time each channel is in use. " + how, 17, draw) + 12;
    for (const net::Device* d : aps) y = scanCard({r.x, y, r.w, 0}, *d, draw) + kGap;
    return y - kGap;
  };
  const R room{r.x, r.y, r.w + 10, r.h};
  const float need = parts(0, false);
  pushClip(room);
  parts(r.y - scroll(g_scanScroll, room, need), true);
  popClip();
}
}  // namespace

void wifiPage(const R& page) {
  static uint64_t opened = 0;
  if (view().opened != opened) opened = view().opened, g_tab = view().id.empty() ? g_tab : view().id == "history" ? 3 : 1;  // or it was opened for one of the networks around
  live->want("neighbours", 30);
  if (g_tab < 2) live->want("scans", 120), live->want("allowed", 3600);
  const std::vector<Own> own = ownRadios();
  std::set<const net::Device*> aps;
  for (const Own& o : own) aps.insert(o.d);
  int names_ = 0;
  for (const net::Wlan& w : N->wlans) names_ += w.on;
  const R a = header(page, "Wi-Fi", {counted("wlans", names_, "SSID", "SSIDs"), fc::plural(static_cast<long long>(aps.size()), "access point", "access points"), fc::plural(N->wireless, "client", "clients"), N->neighbours.empty() ? "" : std::to_string(N->neighbours.size()) + " neighbouring networks"}, [](float right, float cy) {
    const float w = segmentedW(kTabs);
    const int hit = segmented(right - w, cy - 13, kTabs, g_tab);
    if (hit >= 0) g_tab = hit, dirty(2);
    return right - w - 10;
  });
  if (g_tab == 3 && std::any_of(N->devices.begin(), N->devices.end(), [](const net::Device& d) { return !d.radios.empty(); })) return airHistoryView(a);
  if (own.empty()) {
    card(a, 12, col(pal::panel), col(pal::border));
    return empty(a, "No access points", "No access points are online.");
  }
  if (g_tab == 1) return neighboursView(a);
  if (g_tab == 2) return scansView(a);
  if (a.w < 900) {
    const std::vector<std::string> tabs = {"Channel Utilisation", "SSIDs and Clients"};
    const float w = segmentedW(tabs);
    const int hit = segmented(a.r() - w, a.y, tabs, g_side);
    if (hit >= 0) g_side = hit != 0;
    const R rest{a.x, a.y + 34, a.w, a.h - 34};
    if (g_side) side(rest, own);
    else air(rest, own);
    return;
  }
  const float sw = a.w > 1900 ? 420.f : 352.f;
  air({a.x, a.y, a.w - sw - kGap, a.h}, own);
  side({a.r() - sw, a.y, sw, a.h}, own);
}

}  // namespace app
