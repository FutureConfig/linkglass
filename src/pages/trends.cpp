// Graphs of what the console has kept over days and weeks: averages as lines and amounts as bars, over an axis of
// hours, days or dates.
#include "../app.h"

namespace app {

void turning(const R& r) {
  Dyn turns;
  moving();
  spinner(r.cx(), r.cy(), 9, acc(pal::cyan));
}
bool pending(const R& r, const net::Kept& k, std::string_view what) {
  if (k.at) return false;
  if (k.error.empty()) turning(r);
  else empty(r, std::string(what) + " is not available", k.error + ".");
  return true;
}

// ---- figures ----------------------------------------------------------------------------------
double roundAmount(double v) {
  double ten = 1000;
  while (ten * 10 < v) ten *= 10;
  for (double s : {1.0, 1.5, 2.0, 2.5, 3.0, 4.0, 5.0, 6.0, 8.0, 10.0})
    if (v <= s * ten) return s * ten;
  return v;
}
std::string roundName(double v) {
  static const char* const unit[] = {"bytes", "KB", "MB", "GB", "TB", "PB"};
  int u = 0;
  while (v >= 999 && u < 5) v /= 1000, u++;
  return fc::fmt("%g %s", v, unit[u]);
}
std::string figure(Measure m, float v) {
  if (m == Measure::Bytes) return amount(v);
  if (m == Measure::Signal) return dbm(static_cast<int>(std::lround(v)));
  return fc::fmt(v > 0 && v < 9.95f ? "%.1f%%" : "%.0f%%", v);
}

// ---- the two axes -----------------------------------------------------------------------------
static const char* const kMonths[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
std::string shortDay(double t) {
  const fc::Wall w = fc::wallOf(t);
  return fc::fmt("%d %s", w.day, kMonths[std::clamp(w.month, 1, 12) - 1]);
}
std::string stretchText(double t, double span) {
  if (span < 20 * 3600) return fc::dayOf(t) + ", " + fc::clockOf(t) + " to " + fc::clockOf(t + span);
  return span < 40 * 3600 ? fc::dayOf(t + span / 2) : shortDay(t) + " to " + shortDay(t + span);
}
void timeLines(const R& r, double t0, double t1) {
  static const char* const week[] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
  const double len = t1 - t0;
  auto X = [&](double t) { return static_cast<float>(r.x + (t - t0) / len * r.w); };
  auto put = [&](float x, const std::string& s, bool strong) {
    const float w = textW(F_NOTE, s);
    if (x - w / 2 >= r.x - 6 && x + w / 2 <= r.r() + 6) text(x, r.b() + 5, F_NOTE, col(strong ? pal::text3 : pal::dim), s, 1);
  };
  auto mark = [&](double t) {
    if (t > t0) fill({std::round(X(t)), r.y, 1, r.h}, col(0xFFFFFF, 0.05f));
  };
  fill({r.x, r.b() - 1, r.w, 1}, col(0xFFFFFF, 0.11f));
  if (len <= 40 * 3600) {
    int step = 12;
    for (int s : {1, 2, 3, 4, 6})
      if (r.w / (len / 3600) * s > 58) {
        step = s;
        break;
      }
    for (double t = fc::midnight(t0); t < t1; t += 3600) {
      const int hour = fc::wallOf(t + 1).hour;
      if (hour % step || t < t0) continue;
      mark(t), put(X(t), hour ? fc::clockOf(t + 1) : shortDay(t + 1), !hour);
    }
    return;
  }
  const float day = static_cast<float>(r.w / (len / 86400));
  int step = 30;
  for (int s : {1, 2, 3, 5, 7, 10, 14})
    if (day * s > 56) {
      step = s;
      break;
    }
  for (int back = 0; back < 400; back++) {
    const double t = fc::midnight(t1, back);
    if (t + 86400 < t0) break;
    if (std::lround(t / 86400) % step) continue;  // counted from a fixed day, so that it is the same ones tomorrow
    mark(t);
    const fc::Wall w = fc::wallOf(t + 43200);
    if (step > 1) put(X(t), shortDay(t + 43200), false);
    else put(X(t) + day / 2, day > 78 ? fc::fmt("%s %d", week[std::clamp(w.weekday, 0, 6)], w.day) : shortDay(t + 43200), false);
  }
}
Scale scaleFor(Measure m, float most) {
  if (m == Measure::Signal) return {m, -95, -35, {{-40.f, "\xE2\x88\x92" "40 dBm"}, {-60.f, "\xE2\x88\x92" "60"}, {-80.f, "\xE2\x88\x92" "80"}}};
  if (m == Measure::Percent) {
    float top = 100;
    for (float s : {80.f, 60.f, 40.f, 20.f, 10.f, 5.f})
      if (most <= s * 0.97f) top = s;
    return {m, 0, top, {{top, fc::fmt("%.0f%%", top)}, {top / 2, fc::fmt("%g%%", top / 2)}}};
  }
  const double top = roundAmount(most * 1.02);
  return {m, 0, static_cast<float>(top), {{static_cast<float>(top), roundName(top)}, {static_cast<float>(top / 2), roundName(top / 2)}}};
}
static float yOf(const R& r, const Scale& s, float v) { return r.b() - 1 - std::clamp((v - s.low) / (s.high - s.low), 0.f, 1.f) * (r.h - 8); }
void scaleLines(const R& r, const Scale& s) {
  for (const auto& [v, name] : s.marks) {
    const float y = std::round(yOf(r, s, v));
    fill({r.x, y, r.w, 1}, col(0xFFFFFF, 0.055f));
    textC(r.x - 8, y, F_KEY, col(pal::dim), name, 2);
  }
}

// ---- one graph --------------------------------------------------------------------------------
int trend(const R& r, double t0, double t1, const Trend& t) {
  const double len = t1 - t0;
  if (t.points.empty() || len <= 0) return -1;
  auto X = [&](double at) { return static_cast<float>(r.x + (at - t0) / len * r.w); };
  // What would be closer together than can be told apart becomes one.
  struct Piece {
    double from, to, weight;
    float v, part;
    uint32_t color;
  };
  static std::vector<Piece> v;  // only this thread draws
  v.clear();
  const double least = len / r.w * (t.bars ? 5 : 2.6);
  for (const Trend::Point& p : t.points) {
    if (p.t + p.span <= t0 || p.t >= t1) continue;
    const bool none = p.v <= Trend::kNone;
    if (!v.empty() && p.t + p.span - v.back().from < least * 1.001 && p.t - v.back().to < 1) {
      Piece& o = v.back();
      o.to = p.t + p.span;
      if (none) continue;
      if (o.weight <= 0) o.v = p.v, o.part = p.part, o.color = p.color;
      else if (t.bars) o.v += p.v, o.part += p.part;
      else o.v += static_cast<float>((p.v - o.v) * p.span / (o.weight + p.span)), o.part += static_cast<float>((p.part - o.part) * p.span / (o.weight + p.span)), o.color = p.color;
      o.weight += p.span;
      continue;
    }
    v.push_back({p.t, p.t + p.span, none ? 0 : p.span, none ? 0 : p.v, none ? 0 : p.part, p.color});
  }
  pushClip({r.x, r.y - 2, r.w, r.h + 4});
  const float base = r.b() - 1;
  if (t.bars) {
    for (const Piece& p : v) {
      if (p.weight <= 0 || p.v <= 0) continue;
      const float a = std::round(X(p.from)), w = std::round(X(p.to)) - a, gap = w > 14 ? 3.f : w > 6 ? 2.f : 1.f;
      const float high = base - yOf(r, t.scale, p.v), top = high * std::clamp(p.part / p.v, 0.f, 1.f), rest = high - top, between = rest > 3 && top > 3 ? 1.5f : 0.f;
      auto block = [&](float y, float h, uint32_t c) {  // large areas stay calm on an HDR screen, only their upper edge is bright
        fill({a, y, std::max(1.f, w - gap), h}, col(c, 0.55f));
        fill({a, y, std::max(1.f, w - gap), std::min(h, 2.f)}, acc(c));
      };
      if (rest > 0.4f) block(base - rest, rest, t.color);
      if (top > 0.4f) block(base - high, std::max(1.f, top - between), t.other);
    }
  } else {
    static std::vector<Pt> p, q;
    for (size_t i = 0; i < v.size();) {
      if (v[i].weight <= 0) {
        i++;
        continue;
      }
      size_t end = i + 1;  // as long as nothing is missing in between
      while (end < v.size() && v[end].weight > 0 && v[end].from - v[end - 1].to < (v[end - 1].to - v[end - 1].from) * 0.6) end++;
      p.clear(), q.clear();
      bool parts = false;
      for (size_t k = i; k < end; k++) {
        const float x = X((v[k].from + v[k].to) / 2);
        p.push_back({x, yOf(r, t.scale, v[k].v)}), q.push_back({x, yOf(r, t.scale, v[k].part)});
        parts |= v[k].part > 0;
      }
      if (p.size() == 1) p = {{X(v[i].from), p[0].y}, {X(v[i].to), p[0].y}}, q = {{p[0].x, q[0].y}, {p[1].x, q[0].y}};
      if (!v[i].color) area(p, r.y, base, acc(t.color, 0.2f), acc(t.color, 0.02f));
      if (parts) area(q, r.y, base, acc(t.other, 0.42f), acc(t.other, 0.10f)), poly(q, acc(t.other, 0.8f), 1.1f);
      // In one colour, or in that of each point, which then goes for the way to it.
      static std::vector<Pt> run;
      for (size_t k = 0; k + 1 < p.size();) {
        const auto hue = [&](size_t n) { return v[std::min(i + n, end - 1)].color; };
        const uint32_t c = hue(k + 1) ? hue(k + 1) : t.color;
        run.assign(1, p[k]);
        while (k + 1 < p.size() && (hue(k + 1) ? hue(k + 1) : t.color) == c) run.push_back(p[++k]);
        if (const float g = glow(); g > 0) poly(run, acc(c, 0.13f * g), 5.5f);
        poly(run, acc(c, 1, 0.3f), 1.7f);
      }
      i = end;
    }
  }
  popClip();
  const int hit = readAt(r, t0, t1, t.points.size(), [&](size_t i) { return t.points[i].t + t.points[i].span / 2; });
  if (hit >= 0 && !t.bars && t.points[hit].v > Trend::kNone) {
    const Trend::Point& at = t.points[hit];
    circle(X(at.t + at.span / 2), yOf(r, t.scale, at.v), 3.2f, acc(at.color ? at.color : t.color, 1, 0.5f));
  }
  return hit;
}

}  // namespace app
