// The air: who is on which channel, how busy each radio is, and who hears it badly.
#include "../app.h"

namespace app {

namespace {
using net::Band;
int g_span = 0;
bool g_side = false;
Scroll g_leftScroll, g_rightScroll;
const double kSpans[] = {600, 3600, 6 * 3600};
const std::vector<std::string> kSpanNames = {"10 min", "1 h", "6 h"};

struct Own {  // one of the network's own radios
  const net::Device* d;
  const net::Radio* r;
  uint32_t color;
  int from, to;  // the MHz it covers
};
std::vector<Own> ownRadios() {
  // In this order neighbours can be told apart with any kind of colour vision.
  static const uint32_t hues[] = {pal::cyan, pal::violet, pal::teal, pal::orange, pal::up, pal::blue, pal::green, pal::down};
  std::vector<Own> v;
  int i = 0;
  for (const net::Device& d : N->devices) {
    if (d.radios.empty()) continue;
    const uint32_t c = hues[i++ % std::size(hues)];
    if (!d.online()) continue;
    for (const net::Radio& r : d.radios) {
      if (!r.channel) continue;
      auto [a, b] = net::spanOf(r.band, r.channel, r.width);
      v.push_back({&d, &r, c, a, b});
    }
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
  int from, to, channel, busy, others, count;
  /** Its own part of the band: on 2.4 GHz channels are 5 MHz apart but 20 wide. */
  std::pair<int, int> cell(Band b) const { return b == Band::G2 ? std::pair((from + to) / 2 - 2, (from + to) / 2 + 3) : std::pair(from, to); }
};
std::vector<Heard> scanned(Band b, const std::string& ap = {}) {
  std::map<int, Heard> best;  // the narrowest figure for each channel, the worst of what the access points heard
  for (const net::Scan& s : N->scans) {
    if (s.band != b || (!ap.empty() && s.ap != ap)) continue;
    for (const net::ScanChannel& c : s.channels) {
      auto [from, to] = net::spanOf(b, c.channel, c.width);
      auto [it, fresh] = best.try_emplace(c.channel, Heard{from, to, c.channel, c.busy, c.others, c.neighbours});
      Heard& h = it->second;
      if (fresh) continue;
      if (to - from < h.to - h.from) h = {from, to, c.channel, c.busy, c.others, c.neighbours};
      else if (to - from == h.to - h.from && c.busy > h.busy) h = {from, to, c.channel, c.busy, c.others, c.neighbours};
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
  std::vector<Axis> bands;
  const float left = r.x + 46, right = r.r() - 14, gap = 34;
  auto any = [&](Band b) { return std::any_of(own.begin(), own.end(), [&](const Own& o) { return o.r->band == b; }); };
  int high = 0;  // the highest channel in use on 5 GHz
  for (const net::Neighbour& o : N->neighbours) high = o.band == Band::G5 ? std::max(high, o.channel) : high;
  for (const Own& o : own) high = o.r->band == Band::G5 ? std::max(high, o.r->channel) : high;
  if (any(Band::G2)) bands.push_back({Band::G2, 0, 31, 10, {{2399, 2485}}, {1, 6, 11}});
  if (any(Band::G5)) bands.push_back({Band::G5, 0, 69, 10, {{5165, 5335}, {5490, high > 165 ? 5900 : 5835}}, {36, 52, 100, 116, 132, 149}});
  if (any(Band::G6)) bands.push_back({Band::G6, 0, 60, 6, {{5940, 7120}}, {1, 33, 65, 97, 129, 161, 193, 225}});
  if (bands.empty()) return empty(r, "No active radios", "");
  float shares = 0, x = left;
  for (const Axis& a : bands) shares += a.w;
  for (Axis& a : bands) {
    a.w = (right - left - gap * (bands.size() - 1)) * a.w / shares, a.x = x, x += a.w + gap;
    if (a.band == Band::G2) a.slope = a.w * 0.05f;
  }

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
};
Advice advise(const std::vector<Own>& own) {
  if (own.empty()) return {};
  /** How bad a stretch of the air is for one of the access points: 0 is empty. */
  struct Air {
    int busy = 0, loudest = -100;
    const net::Neighbour* who = nullptr;
    double bad() const { return std::max(0, loudest + 88) + busy * 0.8; }
  };
  auto airOf = [&](const Own& o, int from, int to, bool here) {
    Air a;
    for (const net::Neighbour& x : N->neighbours) {
      auto [f, t] = net::spanOf(x.band, x.channel, x.width);
      if (x.band == o.r->band && meet(f, t, from, to) && x.signal > a.loudest) a.loudest = x.signal, a.who = &x;
    }
    if (here) return a.busy = o.r->others, a;
    for (const Heard& h : scanned(o.r->band, o.d->mac))
      if (meet(h.from, h.to, from, to)) a.busy = std::max(a.busy, h.busy);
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
    const Air a = airOf(o, o.from, o.to, true);
    const double score = (x ? 40 + o.r->busy : 0) + (a.loudest > -72 && a.busy >= 10 ? a.bad() : 0);
    if (score > most) most = score, worst = &o, with = x;
  }
  if (N->neighbours.empty() && !with) return {};
  if (!worst) return {"NO CHANNEL CONFLICTS", "Your access points don't overlap, and neighbouring networks on their channels are weak."};

  Advice v;
  v.color = pal::violet, v.about = worst->d;
  const Air now_ = airOf(*worst, worst->from, worst->to, true);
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
  int best = 0;
  Air bestAir;
  double score = with ? 1e9 : now_.bad() * 0.5;
  for (int c : places) {
    auto [from, to] = net::spanOf(worst->r->band, c, w);
    if (meet(from, to, worst->from, worst->to) || others(*worst, from, to)) continue;
    const Air a = airOf(*worst, from, to, false);
    if (a.bad() < score) score = a.bad(), best = c, bestAir = a;
  }
  if (best && !scanned(worst->r->band, worst->d->mac).empty()) {
    auto [from, to] = net::spanOf(worst->r->band, best, w);
    v.text += " Channel " + std::to_string(best) + (bestAir.loudest < -88 && bestAir.busy < 10 ? " is free." : fc::fmt(" has less interference: %d%% utilisation at the last scan.", bestAir.busy));
    if (radar(worst->r->band, from, to)) v.text += " It is a DFS channel: access points check for radar for a minute before using it.";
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
  text(r.x + 16, r.y + 10, F_CAPS, acc(a.color), fit(F_CAPS, a.title, r.w - 32));
  para({r.x + 16, r.y + 33, r.w - 32, h}, F_BODY, col(pal::text2), a.text, 19);
  return at.y + h;
}

// ---- the names it sends out -------------------------------------------------------------------------------------
float names(const R& at, bool draw) {
  constexpr float kRow = 28;
  const float h = 34 + 25 + kRow * std::max<size_t>(1, N->wlans.size()) + 8;
  if (!draw) return at.y + h;
  const R r{at.x, at.y, at.w, h};
  panel(r, "WI-FI NETWORKS", pal::cyan, "");
  static Table t{-1, false, {}, {{"SSID", 30}, {"Network", 24}, {"GHz", 17}, {"Clients", 15, 2}, {"On", 14, 2}}, {}};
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
    t.put(row, 0, w.name, col(w.on ? pal::text : pal::dim), F_BOLD);
    const R b = t.cell(row, 1);
    const net::Network* on = N->network(w.networkId);
    if (on) networkTag(b.x + 8, b.cy(), on, b.w - 12);
    std::string bands;
    for (Band x : w.bands) bands += (bands.empty() ? "" : ", ") + std::string(net::bandShort(x));
    t.put(row, 2, bands, col(pal::text3));
    t.put(row, 3, std::to_string(now_), col(now_ ? pal::text : pal::dim));
    const net::Change other{net::Change::Wifi, w.id, 0, !w.on};
    const std::string no = net::barred(*N, other);
    const R sw = t.cell(row, 4);
    if (toggle(sw.r() - 6, sw.cy(), w.on, no.empty())) ask(other);
    if (hover(sw)) {
      tip(no.empty() ? w.on ? "Disable this network" : "Enable this network" : no);
    } else if (hov) {
      std::vector<TipLine> l = {{w.name, col(pal::text), F_SMALLB}, {w.open ? "Open (no password)" : w.security, col(w.open ? pal::warn : pal::text3)}};
      if (w.hidden) l.push_back({"Hidden SSID", col(pal::dim)});
      if (w.isolated) l.push_back({"Client isolation on", col(pal::dim)});
      if (w.guest) l.push_back({"Guest network", col(pal::dim)});
      if (w.fastRoaming) l.push_back({"Fast roaming on", col(pal::dim)});
      if (now_) l.push_back({"Click to show its clients", col(pal::dim)});
      tip(l);
    }
    if (clicked({row.x, row.y, sw.x - row.x, row.h})) findClients(w.name);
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
  const float tw = text(a.x + 16, a.y + 10, F_CAPS, acc(pal::up), "CHANNEL UTILISATION"), kx = airKeys(a.r() - 16, a.y + 10);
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
}  // namespace

void wifiPage(const R& page) {
  live->want("neighbours", 30), live->want("scans", 120);
  const std::vector<Own> own = ownRadios();
  std::set<const net::Device*> aps;
  for (const Own& o : own) aps.insert(o.d);
  int names_ = 0;
  for (const net::Wlan& w : N->wlans) names_ += w.on;
  const R a = header(page, "Wi-Fi", {counted("wlans", names_, "SSID", "SSIDs"), fc::plural(static_cast<long long>(aps.size()), "access point", "access points"), fc::plural(N->wireless, "client", "clients"), N->neighbours.empty() ? "" : std::to_string(N->neighbours.size()) + " neighbouring networks"}, [](float right, float cy) {
    const float w = segmentedW(kSpanNames);
    const int hit = segmented(right - w, cy - 13, kSpanNames, g_span);
    if (hit >= 0) g_span = hit, dirty(2);
    return right - w - 10;
  });
  if (own.empty()) {
    card(a, 12, col(pal::panel), col(pal::border));
    return empty(a, "No access points", "No access points are online.");
  }
  if (a.w < 900) {
    const std::vector<std::string> tabs = {"Channels", "Networks and Clients"};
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
