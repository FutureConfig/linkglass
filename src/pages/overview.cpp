// The first page: the internet line, how everything is wired, and who is on.
#include "../app.h"

namespace app {

namespace {
std::string g_hot;  // the client whose way to the internet is lit up
Scroll g_wireScroll;

// ---- the internet ------------------------------------------------------------------------------
const int kSpans[] = {60, 300, 3600, 86400};

void internet(const R& r) {
  card(r, 12, col(pal::panel), col(pal::border));
  const net::Wan* w = N->line1();
  float x = r.x + 16;
  x += text(x, r.y + 10, F_CAPS, acc(pal::down), "INTERNET") + 9;
  if (w) {
    std::vector<std::string> about;
    if (!w->isp.empty()) about.push_back(w->isp);
    if (w->capDown > 0) about.push_back(net::speedName(static_cast<int>(w->capDown)) + " plan");
    const float left = r.w - (x - r.x) - 260;  // beside the figures at the right
    x += text(x, r.y + 10, F_SMALL, col(pal::dim), fit(F_SMALL, fc::join(about, ", "), left)) + (about.empty() ? 0 : 14);
    if (r.r() - x > 330 && link(x, r.y + 10, F_SMALL, "Data Usage", acc(pal::cyan))) go(Page::Traffic, "usage");
    std::string s = !w->up ? "Connection down" : "";
    for (const net::Check& c : checksNow()) {
      if (c.name == "Internet" && w->up) s = "Latency " + c.value;
      if (c.name == "Outages") s += "  \xC2\xB7  outages: " + c.value;
    }
    text(r.x + 16, r.y + 28, F_SMALL, col(w->up ? pal::dim : pal::badText), fit(F_SMALL, s, r.w - 300));
    downUp(r.r() - 16, r.y + 11, w->down, w->upl);
  }
  const R g{r.x + 12, r.y + 54, r.w - 24, r.h - 66};
  Dyn moves;
  moving();
  // What happened a moment ago, so that the line moves evenly although the figures come in steps.
  const double span = cfg.span, t1 = fc::unixNow() - (span < 3600 ? live->beat() * 1.25 : 0), t0 = t1 - span;
  static std::vector<net::LineSample> s;
  static uint64_t of = ~0ull;
  static double from = 0;
  if (of != news || from > t0 || t0 - from > span * 0.05 + 2) {
    of = news, from = t0;
    s = live->internet(t0 - 5);
    if (span >= 3600) {  // before the app was opened: what the console remembers, every five minutes
      std::vector<net::LineSample> all;
      const double own = s.empty() ? t1 + 1 : s.front().t;
      for (const net::LinePoint& p : N->line)
        if (p.t >= t0 - 300 && p.t < own) all.push_back({p.t, static_cast<float>(p.down), static_cast<float>(p.up), static_cast<float>(p.latency)});
      all.insert(all.end(), s.begin(), s.end());
      s.swap(all);
    }
  }
  float peak = 0;
  for (const net::LineSample& v : s)
    if (v.t >= t0 - 5) peak = std::max({peak, v.down, v.up});
  const float top = anim(hid("nettop"), static_cast<float>(roundTop(peak * 1.04)), 7);
  gridLines(g, t0, t1);
  if (span >= 3600) outages(g, t0, t1);
  curve(g, t0, t1, top, s.size(), [&](size_t i) { return std::pair(s[i].t, s[i].down); }, {pal::down, 1.7f, 0.30f});
  curve(g, t0, t1, top, s.size(), [&](size_t i) { return std::pair(s[i].t, s[i].up); }, {pal::up, 1.5f, 0.12f});
  text(g.x + 4, g.y, F_NOTE, col(pal::dim), topName(roundTop(peak * 1.04)));
  if (const int i = readAt(g, t0, t1, s.size(), [&](size_t k) { return s[k].t; }); i >= 0) {
    const net::LineSample& v = s[i];
    const float vx = static_cast<float>(g.x + (v.t - t0) / span * g.w);
    auto Y = [&](float a) { return g.b() - 1 - std::min(a / top, 1.02f) * (g.h - 6); };
    circle(vx, Y(v.down), 3.5f, acc(pal::down, 1, 0.5f));
    circle(vx, Y(v.up), 3.5f, acc(pal::up, 1, 0.5f));
    std::vector<TipLine> tips = {{whenText(v.t, span), col(pal::text2), F_SMALLB}, {"\xE2\x86\x93 " + rate0(v.down), acc(pal::down)}, {"\xE2\x86\x91 " + rate0(v.up), acc(pal::up)}};
    if (v.latency > 0) tips.push_back({fc::fmt("Latency %.0f ms", v.latency), col(pal::dim)});
    tip(tips);
  }
}

// ---- the drawing -----------------------------------------------------------------------------------
struct Plate {
  const net::Device* d;
  R r;
  float ports;  // where its sockets begin
  Faceplate face;
  std::string say[2];
  int row = 0;
};
struct Spot {
  const net::Device* d;
  float x, y, rad, room;  // room: how wide its name may be
};
struct Wire {
  const net::Device *d, *up;
  std::vector<Pt> p;     // one curve after the other: a point, then three more for each
  std::vector<Pt> line;  // the same as short straight pieces
  std::vector<float> far_;  // how far along each of those begins
  bool under = false, air = false;
  float len = 0;

  void to(Pt b, Pt c, Pt e) {
    const Pt a = p.back();
    p.insert(p.end(), {b, c, e});
    if (line.empty()) line.push_back(a), far_.push_back(0);
    const int n = 4 + static_cast<int>(std::hypot(e.x - a.x, e.y - a.y) / 9);
    for (int i = 1; i <= n; i++) {
      const Pt q = bezierAt(a, b, c, e, static_cast<float>(i) / n);
      len += std::hypot(q.x - line.back().x, q.y - line.back().y);
      line.push_back(q), far_.push_back(len);
    }
  }
  Pt at(float u) const {
    const float s = u * len;
    const size_t i = std::clamp<size_t>(std::upper_bound(far_.begin(), far_.end(), s) - far_.begin(), 1, line.size() - 1);
    const float f = (s - far_[i - 1]) / std::max(far_[i] - far_[i - 1], 0.001f);
    return {line[i - 1].x + (line[i].x - line[i - 1].x) * f, line[i - 1].y + (line[i].y - line[i - 1].y) * f};
  }
};
struct Drawing {
  std::vector<Plate> plates;
  std::vector<Spot> spots;
  std::vector<Wire> wires;
  float s = 1, w = 0, h = 0;  // scale, and size before it
  const Plate* plate(const std::string& mac) const {
    for (const Plate& p : plates)
      if (p.d->mac == mac) return &p;
    return nullptr;
  }
  std::optional<R> socket(const std::string& mac, int idx) const {
    const Plate* p = plate(mac);
    const R* c = p ? p->face.at(idx) : nullptr;
    return c ? std::optional(R{p->r.x + p->ports + c->x, p->r.y + 16 + c->y, c->w, c->h}) : std::nullopt;
  }
};
constexpr float kPlate = 60, kApRow = 230;

Drawing arrange(const net::Net& n, float W, float H) {
  Drawing o;
  // How far each device is from the gateway, over other switches.
  std::vector<std::vector<Plate>> rows;
  std::vector<const net::Device*> aps;
  auto depth = [&](const net::Device* d) {
    int l = 0;
    for (const net::Device* p = d; p && l < 12; p = n.device(p->upMac)) {
      if (p->kind == net::Kind::Gateway) return l;
      l++;
    }
    return std::max(l - (n.gateway() ? 0 : 1), 0);
  };
  for (const net::Device& d : n.devices) {
    if (d.kind == net::Kind::Ap && d.ports.size() < 6) {
      aps.push_back(&d);
      continue;
    }
    Plate p{&d};
    p.face = faceplate(d, 14, 17, 12, 3, 4, 9);
    double sum = 0;
    int used = 0;
    for (const net::Port& q : d.ports) used += q.up, sum += (q.rx + q.tx) / 2;
    if (!d.online() || d.updating()) p.say[0] = net::stateName(d);
    else if (d.kind == net::Kind::Gateway) p.say[0] = d.cpu >= 0 ? fc::fmt("CPU %.0f%%", d.cpu) : "", p.say[1] = d.mem >= 0 ? fc::fmt("Memory %.0f%%", d.mem) : "";
    else p.say[0] = d.poeBudget > 0 ? fc::fmt("%.0f W PoE", d.poeUsed) : sum < 6000 ? "Idle" : rate0(sum), p.say[1] = std::to_string(used) + " of " + std::to_string(d.ports.size()) + " in use";
    p.ports = std::max(92.f, std::ceil(std::max(textW(F_BOLD, d.name), textW(F_NOTE, d.model))) + 32);
    p.r = {0, 0, p.ports + p.face.w + 26 + std::ceil(std::max({textW(F_SMALL, p.say[0]), textW(F_NOTE, p.say[1]), 62.f})), kPlate};
    p.row = depth(&d);
    while (static_cast<int>(rows.size()) <= p.row) rows.emplace_back();
    rows[p.row].push_back(std::move(p));
  }
  std::erase_if(rows, [](auto& r) { return r.empty(); });
  // A row that is much too wide becomes two.
  const float most = std::max(760.f, W / 0.85f);
  for (size_t i = 0; i < rows.size(); i++) {
    float sum = 0;
    for (size_t k = 0; k < rows[i].size(); k++) {
      sum += rows[i][k].r.w + 16;
      if (sum > most && k) {
        std::vector<Plate> rest(std::make_move_iterator(rows[i].begin() + k), std::make_move_iterator(rows[i].end()));
        rows[i].erase(rows[i].begin() + k, rows[i].end());
        rows.insert(rows.begin() + i + 1, std::move(rest));
        break;
      }
    }
  }
  float need = 760;
  for (auto& row : rows) {
    float sum = 0;
    for (Plate& p : row) sum += p.r.w + 16;
    need = std::max(need, sum);
  }
  const int nr = static_cast<int>(rows.size()), cols = std::clamp(static_cast<int>(need / 216), 1, std::max(1, static_cast<int>(aps.size())));
  const int ar = aps.empty() ? 0 : (static_cast<int>(aps.size()) + cols - 1) / cols;
  const float low0 = 22 + nr * kPlate + std::max(0, nr - 1) * 24.f, H0 = low0 + ar * kApRow + (ar ? 0 : 20);
  o.s = std::clamp(std::min(W / need, H / H0), 0.72f, 1.3f);
  o.w = std::clamp(W / o.s, need, std::max(need, 1400.f));
  o.h = std::max(H / o.s, H0);
  const float gap = nr ? std::clamp((o.h - 22 - nr * kPlate - ar * 216) / nr, 24.f, 46.f) : 0;

  // Each row under the last, its boxes in the order of the sockets they hang off.
  float y = ar ? 22 : std::max(22.f, (o.h - H0) / 2);
  auto hangs = [&](const net::Device* d) {
    const auto s = o.socket(d->upMac, d->upPort);
    return s ? s->cx() : 1e6f;
  };
  for (auto& row : rows) {
    std::stable_sort(row.begin(), row.end(), [&](const Plate& a, const Plate& b) { return hangs(a.d) < hangs(b.d); });
    float sum = 0;
    for (Plate& p : row) sum += p.r.w;
    const float space = (o.w - sum) / (row.size() + 1);
    float x = space;
    for (Plate& p : row) {
      p.r.x = std::round(x), p.r.y = y;
      x += p.r.w + space;
    }
    for (Plate& p : row) o.plates.push_back(std::move(p));
    y += kPlate + gap;
  }
  const float low = nr ? y - gap : 0;
  std::stable_sort(aps.begin(), aps.end(), [&](const net::Device* a, const net::Device* b) {
    const Plate *pa = o.plate(a->upMac), *pb = o.plate(b->upMac);
    if (pa != pb && pa && pb && pa->r.y == pb->r.y) return pa->r.x < pb->r.x;
    return hangs(a) < hangs(b);
  });
  for (size_t i = 0; i < aps.size(); i++) {
    const int rowOf = static_cast<int>(i) / cols, inRow = std::min(cols, static_cast<int>(aps.size()) - rowOf * cols);
    const float ha = (o.h - low) / ar, cw = o.w / inRow, rad = std::max(50.f, std::min({112.f, (ha - 26) / 2 - 8, cw / 2 - 16}));
    o.spots.push_back({aps[i], cw * (i % cols + 0.5f), low + ha * (rowOf + 1) - 28 - rad, rad, cw - 14});
  }

  // Cables. One that goes further down than the next row passes between the boxes on its way, or beside them.
  std::vector<Pt> passed;  // so that no two take the same place
  auto pass = [&](float y, float want) -> std::optional<float> {
    auto open = [&](float x) {
      if (x < 6 || x > o.w - 6) return false;
      for (const Plate& p : o.plates)
        if (p.r.y == y && x > p.r.x - 9 && x < p.r.r() + 9) return false;
      for (const Pt& q : passed)
        if (q.y == y && std::fabs(q.x - x) < 7) return false;
      return true;
    };
    for (float d = 0; d < o.w; d += 2)
      for (const float x : {want - d, want + d})
        if (open(x)) return x;
    return std::nullopt;
  };
  auto wire = [&](const net::Device* d, Pt to) {
    const net::Device* up = n.device(d->upMac);
    if (!up) return;
    Wire w{d, up};
    Pt from{};
    const Plate* box = o.plate(up->mac);
    if (box) {
      const auto s = o.socket(up->mac, d->upPort);
      from = s ? Pt{s->cx(), s->b()} : Pt{box->r.cx(), box->r.b()};
    } else {
      for (const Spot& s : o.spots)
        if (s.d == up) from = {s.x, s.y};
      w.air = true;
    }
    w.air |= !d->upWired;
    w.p = {from};
    if (w.air) {
      w.to({from.x + (to.x - from.x) * 0.3f, from.y}, {from.x + (to.x - from.x) * 0.7f, to.y}, to);
      o.wires.push_back(std::move(w));
      return;
    }
    auto down = [&](Pt e) {
      const Pt a = w.p.back();
      const float k = (e.y - a.y) * 0.55f;
      w.to({a.x, a.y + k}, {e.x, e.y - k}, e);
    };
    std::set<float> between;
    for (const Plate& p : o.plates)
      if (box && p.r.y > box->r.y && p.r.b() < to.y) between.insert(p.r.y);
    for (const float y : between) {
      const Pt a = w.p.back();
      const auto x = pass(y, a.x + (to.x - a.x) * (y + kPlate / 2 - a.y) / std::max(to.y - a.y, 1.f));
      if (!x) {
        w.under = true;
        continue;
      }
      passed.push_back({*x, y});
      down({*x, y - 2});
      down({*x, y + kPlate + 2});
    }
    down(to);
    o.wires.push_back(std::move(w));
  };
  for (const Plate& p : o.plates) {
    const auto s = o.socket(p.d->mac, p.d->ownPort);
    wire(p.d, s ? Pt{s->cx(), s->y} : Pt{p.r.cx(), p.r.y});
  }
  for (const Spot& s : o.spots) wire(s.d, {s.x, s.y - 17});
  return o;
}

double noise(double n) {
  const double s = std::sin(n * 127.1 + 311.7) * 43758.5453;
  return s - std::floor(s);
}

/** Lights running along a cable, more of them the more it carries. */
void pulses(const Wire& w, double down, double up, float seed) {
  const double t = now();
  auto run = [&](double load, uint32_t color, bool back, float shift) {
    const int n = std::min(8, static_cast<int>(std::lround(w.len / 34 * std::clamp(std::log10(1 + load / 125000) / 2.6, 0.0, 1.0))));
    for (int i = 0; i < n; i++) {
      float u = static_cast<float>(std::fmod(t * 62 / w.len + static_cast<double>(i) / n + shift, 1.0));
      if (back) u = 1 - u;
      const Pt p = w.at(u);
      if (glow() > 0) circle(p.x, p.y, 4.6f, acc(color, 0.2f * glow()));
      circle(p.x, p.y, 1.9f, acc(color, 1, 0.6f));
    }
  };
  run(down, pal::down, false, seed);
  run(up, pal::up, true, seed + 0.37f);
}

void wiring(const R& view) {
  static Drawing o;
  static std::shared_ptr<const net::Net> of;
  static float fw = 0, fh = 0;
  if (of != N || fw != view.w || fh != view.h) of = N, fw = view.w, fh = view.h, o = arrange(*N, view.w, view.h);
  pushClip(view);
  const float off = scroll(g_wireScroll, view, o.h * o.s);
  const float ox = view.x + std::max(0.f, (view.w - o.w * o.s) / 2), oy = view.y - off, S = o.s;
  auto over = [&](const R& r) { return view.has(in.mx, in.my) && hover({ox + r.x * S, oy + r.y * S, r.w * S, r.h * S}); };
  const Way way = trace(*N, g_hot);
  const float g = glow();
  std::vector<TipLine> tips;
  std::string pick;
  View open;
  int openPort = 0;
  {
    Zoom z(S, ox, oy);
    const net::Device* gate = N->gateway();
    const net::Wan* line1 = N->line1();
    std::optional<Wire> outside;
    if (gate && line1)
      if (const auto s = o.socket(gate->mac, line1->port)) {
        Wire w{gate, nullptr};
        w.p = {{s->cx(), -8}};
        w.to({s->cx(), 0}, {s->cx(), s->y - 8}, {s->cx(), s->y});
        outside = w;
      }
    auto cable = [&](const Wire& w, int mbps, bool hot) {
      const uint32_t c = w.air ? pal::cyan : speedColor(mbps);
      if (!w.d->online()) return poly(w.line, col(pal::faint, 0.5f), 1.5f);
      if (hot) {
        poly(w.line, acc(c, 0.10f + 0.08f * g), 9);
        poly(w.line, acc(c, 0.95f, 0.4f), 2.6f);
      } else {
        poly(w.line, acc(c, w.air ? 0.22f : 0.34f), w.air ? 1.4f : 2.2f);
      }
    };
    for (const Wire& w : o.wires)
      if (w.under) cable(w, w.d->upSpeed, way.cables.count(w.d->mac) != 0);

    // Front panels.
    for (const Plate& p : o.plates) {
      const R& r = p.r;
      const R name{r.x, r.y, p.ports - 8, r.h};
      const bool hov = over(name), on = p.d->online();
      card(r, 9, col(on ? pal::plate : 0x0C0F15), col(hov ? pal::borderHover : pal::edge));
      textB(r.x + 14, r.y + 27, F_BOLD, col(on ? pal::text : pal::dim), p.d->name);
      textB(r.x + 14, r.y + 44, F_NOTE, col(pal::dim), p.d->model);
      textB(r.r() - 14, r.y + 27, F_SMALL, col(p.d->updating() ? pal::warn : on ? pal::text3 : pal::badText), p.say[0], 2);
      textB(r.r() - 14, r.y + 44, F_NOTE, col(pal::dim), p.say[1], 2);
      if (hov) open = {Page::Device, p.d->mac};
    }
    if (outside) cable(*outside, line1->speed ? line1->speed : 1000, way.cables.count("internet") != 0);
    for (const Wire& w : o.wires)
      if (!w.under) cable(w, w.d->upSpeed, way.cables.count(w.d->mac) != 0);
    for (auto& [mac, a, b] : way.through) {  // inside each switch on the way
      const auto p = o.socket(mac, a), q = o.socket(mac, b);
      const Plate* pl = o.plate(mac);
      if (!p || !q || !pl) continue;
      const float y = pl->r.y + 30;
      const std::vector<Pt> bend = {{p->cx(), p->cy()}, {p->cx(), y}, {q->cx(), y}, {q->cx(), q->cy()}};
      poly(bend, acc(pal::cyan, 0.16f * g), 7);
      poly(bend, acc(pal::cyan, 1, 0.3f), 2);
    }

    // Sockets.
    for (const Plate& p : o.plates)
      for (const Faceplate::Cell& c : p.face.cells) {
            const net::Port* q = p.d->port(c.idx);
        const R r{p.r.x + p.ports + c.r.x, p.r.y + 16 + c.r.y, c.r.w, c.r.h};
        const bool lit = q->up && p.d->online(), hot = way.sockets.count({p.d->mac, c.idx}) != 0;
        const uint32_t co = speedColor(q->speed);
        const double load = q->rx + q->tx;
        if (!lit) {
          card(r, 2.5f, col(pal::field), col(0x262D3D, q->on ? 1.f : 0.5f));
        } else {
          if (hot || load > 125000000.0) halo(r, 3, 7, acc(co, 0.55f * g));
          rfill(r, 2.5f, col(0x0A0D13));
          rfill(r, 2.5f, acc(co, hot ? 0.95f : 0.30f, hot ? 0.5f : 0));
          rstroke(r, 2.5f, hot ? col(0xFFFFFF) : acc(co, 0.75f), hot ? 1.3f : 1);
          if (!hot) {
            Dyn lights;
            const double busy = std::clamp(std::log10(1 + load / 125000) / 3.4, 0.05, 1.0);
            if (reducedMotion() || silent() || noise(std::floor(now() * (5 + busy * 9)) + c.idx * 7 + p.r.x) < 0.25 + busy * 0.6) rfill(r.inset(0.8f), 2, acc(co, 0.48f, 0.4f));
          }
        }
        if (!over({r.x - 1.5f, r.y - 2, r.w + 3, r.h + 4})) continue;
        open = {Page::Device, p.d->mac}, openPort = c.idx;
        tips = portTip(*p.d, *q);
        if (const std::string who = plugged(*p.d, c.idx).client; lit && !who.empty()) pick = who;
      }

    // Access points: rings at -50, -65 and -80 dBm, and the clients where their signal puts them.
    bool named = false;
    for (const Spot& s : o.spots) {
      const bool on = s.d->online(), isAp = way.c && !way.c->wired && way.c->at == s.d->mac;
      auto radius = [&](int v) { return 30 + (std::clamp(static_cast<float>(-v), 42.f, 86.f) - 42) / 44 * (s.rad - 34); };
      for (int v : {-50, -65, -80}) {
        ring(s.x, s.y, radius(v), col(pal::dim, on ? 0.17f : 0.08f));
        if (!named) textB(s.x, s.y + radius(v) - 4, F_TINY, col(pal::dim), "\xE2\x88\x92" + std::to_string(-v), 1);
      }
      named = true;
      std::string note = on && !s.d->updating() ? s.d->model : net::stateName(*s.d);
      if (on && textW(F_BOLD, s.d->name) + 7 + textW(F_NOTE, note) > s.room) note.clear();  // the name matters more than the model
      const float w2 = note.empty() ? 0 : 7 + textW(F_NOTE, note);
      const std::string name = fit(F_BOLD, s.d->name, s.room - w2);
      const float w1 = textW(F_BOLD, name), x0 = s.x - (w1 + w2) / 2, base = s.y + s.rad + 19;
      textB(x0, base, F_BOLD, col(on ? pal::text : pal::dim), name);
      textB(x0 + w1 + 7, base, F_NOTE, col(s.d->updating() ? pal::warn : on ? pal::dim : pal::badText), note);
      std::vector<const net::Client*> mine;
      if (auto it = N->onDevice.find(s.d->mac); it != N->onDevice.end() && on)
        for (int i : it->second)
          if (!N->clients[i].wired) mine.push_back(&N->clients[i]);
      std::sort(mine.begin(), mine.end(), [](const net::Client* a, const net::Client* b) { return a->mac < b->mac; });
      const int n = static_cast<int>(mine.size());
      int nearest = -1;  // the pointer picks the closest one, so that nobody has to hit a dot exactly
      float close = 15;
      for (int i = 0; i < n; i++) {
        const net::Client& c = *mine[i];
        const float f = (i + 0.5f) / n, q = f < 0.5f ? f * 2 : (f - 0.5f) * 2, ang = ((f < 0.5f ? -62 : 112) + q * 130) * 0.01745329f, rr = radius(c.signal < 0 ? c.signal : -86);
        const float x = s.x + std::cos(ang) * rr, y = s.y + std::sin(ang) * rr, size = 3 + 2.6f * heat(c.down + c.up);
        if (const float gap = std::hypot(ox + x * S - in.mx, oy + y * S - in.my); gap < close) close = gap, nearest = i;
        const bool hot = way.c == &c;
        const uint32_t co = c.signal <= -80 ? pal::warn : c.signal < 0 ? bandColor(c.band) : pal::dim;
        if (hot) {
          line(s.x, s.y, x, y, acc(co, 0.2f * g), 8);
          line(s.x, s.y, x, y, acc(co, 1, 0.4f), 2);
        } else if (c.down + c.up > 60000) {
          line(s.x, s.y, x, y, acc(co, 0.2f), 1);
        }
        circle(x, y, size + (hot ? 6 : 3.5f), acc(co, hot ? 0.35f : 0.14f));
        circle(x, y, size, acc(co, 1, hot ? 0.8f : 0.2f));
        if (c.signal <= -80) ring(x, y, size + 3, acc(co, 0.9f), 1.2f);  // not by colour alone
        if (hot) {
          const bool right = std::cos(ang) >= 0;
          textC(x + (right ? 14 : -14), y, F_BOLD, col(pal::text), nameOf(c), right ? 0 : 2);
        }
      }
      const bool hov = over({s.x - 17, s.y - 17, 34, 34});
      if (nearest >= 0 && !hov && hover(view)) {
        const net::Client& c = *mine[nearest];
        pick = c.mac;
        open = {Page::Clients, c.mac};
        tips = {{nameOf(c), col(pal::text), F_SMALLB}, {s.d->name + ", " + net::bandName(c.band) + ", " + dbm(c.signal), col(pal::text3)}};
        if (c.down + c.up > 6000) tips.push_back({"\xE2\x86\x93 " + rate0(c.down) + "   \xE2\x86\x91 " + rate0(c.up), acc(pal::down)});
      }
      circle(s.x, s.y, 17, col(pal::sel));
      ring(s.x, s.y, 17, isAp ? acc(pal::cyan, 1, 0.4f) : col(hov ? pal::cyan : 0x3A4560), isAp ? 2.f : 1.2f);
      ring(s.x, s.y, 8.5f, on ? acc(pal::cyan, isAp ? 1.f : 0.6f) : col(pal::faint), 2);
      if (hov) {
        open = {Page::Device, s.d->mac};
        tips = {{s.d->name, col(pal::text), F_SMALLB}, {fc::plural(n, "client", "clients"), col(pal::text3)}};
        for (const net::Radio& r : s.d->radios)
          if (r.channel) tips.push_back({std::string(net::bandName(r.band)) + ", channel " + std::to_string(r.channel) + ", " + std::to_string(r.busy) + "% utilisation", col(pal::dim)});
      }
    }

    if (!reducedMotion() && !silent()) {
      Dyn lights;
      moving();
      float seed = 0;
      if (outside && line1->up) pulses(*outside, line1->down, line1->upl, 0);
      for (const Wire& w : o.wires) {
        seed += 0.13f;
        if (w.d->online()) pulses(w, w.d->rx, w.d->tx, seed);
      }
    }
  }
  if (!pick.empty() && painting() && pick != g_hot) g_hot = pick, dirty(2);
  if (!tips.empty()) tip(tips);
  if (!open.id.empty() && hover(view)) {
    cursor(IDC_HAND);
    if (clicked(view)) {
      if (openPort) selectPort(open.id, openPort);
      go(open.page, open.id);
    }
  }
  popClip();
}

void wiringPanel(const R& r) {
  size_t ports = 0;
  int used = 0;
  std::set<int> speeds;
  std::set<net::Band> bands;
  for (const net::Device& d : N->devices) {
    if (d.kind != net::Kind::Ap) ports += d.ports.size();
    for (const net::Port& p : d.ports)
      if (p.up && d.kind != net::Kind::Ap) used++, speeds.insert(std::max(p.speed, 0));
    for (const net::Radio& a : d.radios) bands.insert(a.band);
  }
  card(r, 12, col(pal::panel), col(pal::border));
  // What the colours mean, from the right.
  float x = r.r() - 16;
  const float base = r.y + 10;
  auto key = [&](const std::string& s, uint32_t c, bool round) {
    const float w = textW(F_SMALL, s);
    text(x - w, base, F_SMALL, col(pal::dim), s);
    if (round) circle(x - w - 9, base + 8, 3.5f, acc(c));
    else rfill({x - w - 13, base + 4, 8, 8}, 2, acc(c));
    x -= w + 26;
  };
  for (auto it = speeds.begin(); it != speeds.end();) {  // speeds of one colour share an entry: "10 to 100 Mbps"
    const int lo = *it;
    int hi = lo;
    while (++it != speeds.end() && speedColor(*it) == speedColor(lo)) hi = *it;
    const std::string from = net::speedName(lo);
    key((hi != lo ? from.substr(0, from.find(' ')) + " to " : "") + (lo > 0 ? net::speedName(hi) : "Unknown speed"), speedColor(lo), false);
  }
  x -= 8;
  for (net::Band b : bands)
    if (b != net::Band::None) key(net::bandName(b), bandColor(b), true);
  const float w = text(r.x + 16, base, F_CAPS, acc(pal::cyan), "TOPOLOGY");
  std::string sub = fc::fmt("%zu ports, %d in use. Hover over a port or client to trace its path.", ports, used);
  if (textW(F_SMALL, sub) > x - r.x - w - 40) sub = fc::fmt("%zu ports, %d in use", ports, used);
  text(r.x + 25 + w, base, F_SMALL, col(pal::dim), fit(F_SMALL, sub, x - r.x - w - 40));

  const float foot = 37;
  wiring({r.x + 1, r.y + 34, r.w - 2, r.h - 34 - foot});
  fill({r.x + 1, r.b() - foot, r.w - 2, 1}, col(pal::border));
  const float cy = r.b() - foot / 2;
  const Way way = trace(*N, g_hot);
  if (!way.c || !way.c->online) {
    textC(r.x + 16, cy, F_BODY, col(pal::dim), "Hover over a port or client to see its path to the internet.");
    return;
  }
  float tx = r.x + 16;
  const float right = r.r() - 16;
  tx += textC(tx, cy, F_BOLD, col(pal::text), nameOf(*way.c)) + 9;
  const std::string slow = way.slowest ? "Slowest link: " + net::speedName(way.slowest) : "";
  const float sw = textW(F_BODY, slow);
  std::string path;
  for (const Way::Hop& h : way.hops) {
    path += " \xE2\x86\x92 " + h.name;
    if (h.air) path += std::string(" (") + net::bandName(h.air->band) + ", " + dbm(h.air->signal) + ")";
    else if (h.port && h.ico == I_SWITCH) path += " " + std::to_string(h.port);
  }
  tx += textC(tx, cy, F_BODY, col(pal::text3), fit(F_BODY, fc::trim(path), right - tx - sw - 12)) + 12;
  if (tx + sw <= right + 1) textC(tx, cy, F_BODY, col(way.slowest && way.slowest < 1000 ? pal::warn : pal::dim), slow);
}

// ---- lists --------------------------------------------------------------------------------------------
Table g_clients{2, true, {}, {{"Name", 35}, {"Connected To", 27}, {"Down", 19, 2, true}, {"Up", 19, 2, true}}, {}};
Scroll g_eventScroll, g_healthScroll;
int g_tab = 0;

void clientList(const R& r) {
  static std::vector<std::string> order;
  static double settled = 0;
  Table& t = g_clients;
  t.cols[2].share = t.cols[3].share = 7100 / (r.w - 8);  // room for "999 Mbps"; the names get what is left
  t.cols[0].share = (100 - 2 * t.cols[2].share) * 0.55f;
  t.cols[1].share = (100 - 2 * t.cols[2].share) * 0.45f;
  const bool again = t.head({r.x, r.y, r.w - 8, 24});
  // The order holds still for ten seconds at a time, or nobody could read it.
  if (again || now() - settled > 10 || order.size() != static_cast<size_t>(N->online)) {
    settled = now();
    std::vector<const net::Client*> v;
    for (const net::Client& c : N->clients)
      if (c.online) v.push_back(&c);
    std::sort(v.begin(), v.end(), [&](const net::Client* a, const net::Client* b) {
      int d = 0;
      if (t.sort == 1) d = compareText(placeOf(*N, *a), placeOf(*N, *b));
      if (t.sort == 2) d = a->down < b->down ? -1 : a->down > b->down;
      if (t.sort == 3) d = a->up < b->up ? -1 : a->up > b->up;
      if (t.sort != 0 && d) return t.desc ? d > 0 : d < 0;
      d = compareText(nameOf(*a), nameOf(*b));
      return t.sort == 0 && t.desc ? d > 0 : d < 0;
    });
    order.clear();
    for (const net::Client* c : v) order.push_back(c->mac);
    dirty();
  }
  const R list{r.x, r.y + 25, r.w, r.h - 25};
  const int hit = t.rows(list, static_cast<int>(order.size()), 23, -1, [&](int i, const R& row0, bool hov) {
    const net::Client* c = N->client(order[i]);
    if (!c) return;
    const R row{row0.x, row0.y, row0.w - 8, row0.h};
    if (hov && painting() && g_hot != c->mac) g_hot = c->mac, dirty(2);
    const net::Device* d = N->device(c->at);
    t.put(row, 0, nameOf(*c), g_hot == c->mac ? acc(pal::cyan) : col(pal::text));
    const std::string tail = !d ? "" : c->wired ? c->port ? " " + std::to_string(c->port) : "" : c->signal < 0 ? " \xE2\x88\x92" + std::to_string(-c->signal) : "";
    if (d) t.put(row, 1, fitBoth(F_SMALL, d->name, tail, t.cell(row, 1).w - 14), col(!c->wired && c->signal <= -80 ? pal::warn : pal::dim), F_SMALL);
    rateCell(t.cell(row, 2), c->down, pal::down);
    rateCell(t.cell(row, 3), c->up, pal::up);
  });
  if (hit >= 0) go(Page::Clients, order[hit]);
  if (order.empty() && !untold(list, "clients", "clients")) empty(list, "No clients connected", "");
}

void eventList(const R& r) {
  happenings(r, &g_eventScroll, "all", [](const net::Happening&) { return true; }, "No events yet", "Connections, link speed changes and outages are listed here as they happen.");
}

void healthList(const R& r) {
  std::vector<net::Check> v = checksNow();
  std::stable_sort(v.begin(), v.end(), [](const net::Check& a, const net::Check& b) { return a.level > b.level; });
  const float x = r.x + 128, w = r.r() - 14 - x;
  float total = 6;
  for (const net::Check& c : v) total += 10 + para({0, 0, w, 0}, F_BODY, col(0), c.value, 18, false) + (c.why.empty() ? 0 : para({0, 0, w, 0}, F_SMALL, col(0), c.why, 17, false));
  pushClip(r);
  float y = r.y + 4 - scroll(g_healthScroll, r, total);
  for (const net::Check& c : v) {
    const float h1 = para({0, 0, w, 0}, F_BODY, col(0), c.value, 18, false), h2 = c.why.empty() ? 0 : para({0, 0, w, 0}, F_SMALL, col(0), c.why, 17, false);
    const R row{r.x, y, r.w - 10, 10 + h1 + h2};
    const bool can = c.where != net::Check::Nowhere, hov = can && hover(row) && r.has(in.mx, in.my);
    if (hov) rfill(row, 5, col(pal::row)), cursor(IDC_HAND);
    mark(r.x + 14, y + 14, c.level);
    text(r.x + 28, y + 5, F_BODY, col(pal::text3), fit(F_BODY, c.name, x - r.x - 34));
    para({x, y + 5, w, 100}, F_BODY, col(c.level == 2 ? pal::badText : c.level ? pal::warn : pal::text), c.value, 18);
    if (h2 > 0) para({x, y + 5 + h1, w, 100}, F_SMALL, col(pal::dim), c.why, 17);
    if (hov && clicked(row)) goTo(c);
    y += row.h;
  }
  popClip();
}

/** A panel with a row of titles to pick from. `which` holds what each title shows. */
void lists(const R& r, const std::vector<int>& which, int& cur) {
  static const char* names[] = {"CLIENTS", "EVENTS", "HEALTH"};
  card(r, 12, col(pal::panel), col(pal::border));
  int bad = 0;
  for (const net::Check& c : checksNow()) bad += c.level > 0;
  if (std::find(which.begin(), which.end(), cur) == which.end()) cur = which[0];
  float x = r.x + 16;
  for (int i : which) {
    const bool on = cur == i;
    const float w = textW(F_CAPS, names[i]);
    const std::string badge = i == 2 && bad ? std::to_string(bad) : "";
    const float bw = badge.empty() ? 0 : textW(F_NOTE, badge) + 13;
    const R b{x - 6, r.y + 6, w + bw + 14, 28};
    const bool hov = hover(b);
    text(x, r.y + 10, F_CAPS, on ? acc(pal::cyan) : col(hov ? pal::text2 : pal::dim), names[i]);
    if (on && which.size() > 1) rfill({x, r.y + 29, w, 2}, 1, acc(pal::cyan, 1, 0.4f));
    if (bw > 0) {
      const R c{x + w + 6, r.y + 11, bw, 17};
      card(c, 8.5f, acc(pal::warn, 0.22f), acc(pal::warn, 0.8f));
      textC(c.cx(), c.cy(), F_NOTE, col(pal::text), badge, 1);
    }
    if (hov && !on) cursor(IDC_HAND);
    if (clicked(b)) cur = i, dirty(2);
    x += w + bw + 20;
  }
  const R room{r.x + 8, r.y + 38, r.w - 12, r.h - 44};
  if (cur == 0) clientList(room);
  else if (cur == 1) eventList(room);
  else healthList(room);
}
}  // namespace

void overview(const R& page) {
  if (g_hot.empty() || !N->client(g_hot)) {
    const net::Client* c = thisPc();
    if (!c)
      for (const net::Client& x : N->clients)
        if (x.online && (!c || x.down + x.up > c->down + c->up)) c = &x;
    if (c) g_hot = c->mac;
  }
  std::vector<std::string> facts = {fc::plural(static_cast<long long>(N->devices.size()), "device", "devices"), fc::plural(N->online, "client", "clients")};
  if (!N->app.empty()) facts.push_back("Network " + N->app.substr(0, N->app.find('.', N->app.find('.') + 1)));
  if (const net::Device* g = N->gateway(); g && g->uptime > 0) facts.push_back("uptime " + fc::spanOf(g->uptime));
  const R a = header(page, "Overview", facts, [](float right, float cy) {
    int cur = 0;
    for (int i = 0; i < 4; i++)
      if (kSpans[i] == cfg.span) cur = i;
    const std::vector<std::string> names = {"1 min", "5 min", "1 h", "24 h"};
    const float w = segmentedW(names);
    const int hit = segmented(right - w, cy - 13, names, cur);
    if (hit >= 0) cfg.span = kSpans[hit], saveSettings();
    return right - w - 10;
  });
  const bool narrow = a.w < 900, wide = a.w > 2000;
  const float lw = narrow ? 0 : wide ? std::round(std::clamp(a.w * 0.2f, 420.f, 540.f)) : a.w > 1500 ? 420.f : 384.f, main = a.w - (narrow ? 0 : lw + kGap) - (wide ? lw + kGap : 0);
  const float net = std::round(std::clamp(a.h * 0.21f, 150.f, 240.f));
  internet({a.x, a.y, main, net});
  const R low{a.x, a.y + net + kGap, main, a.h - net - kGap};
  if (narrow) {
    static bool showLists = false;
    const std::vector<std::string> names = {"Topology", "Lists"};
    const float w = segmentedW(names);
    const int hit = segmented(low.x + low.w - w, low.y, names, showLists);
    if (hit >= 0) showLists = hit != 0;
    const R rest{low.x, low.y + 34, low.w, low.h - 34};
    if (showLists) lists(rest, {0, 1, 2}, g_tab);
    else wiringPanel(rest);
    return;
  }
  wiringPanel(low);
  if (wide) {
    static int second = 2;
    lists({a.x + main + kGap, a.y, lw, a.h}, {0}, g_tab);
    lists({a.x + main + 2 * kGap + lw, a.y, lw, a.h}, {2, 1}, second);
  } else {
    lists({a.x + main + kGap, a.y, lw, a.h}, {0, 1, 2}, g_tab);
  }
}

}  // namespace app
