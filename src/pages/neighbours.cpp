// The networks around: every one that the access points have heard in the last 30 days, and one of them in full.
#include "../app.h"

namespace app {

namespace {
using net::Band;
using net::Neighbour;
enum Col { Name, Bssid, Vendor, Security, BandOf, Channel, Width, Seen, Signal, By, Each };  // Each: from here on one for every access point
int g_by = Signal;  // the column it is sorted by
bool g_desc = true;
int g_band = 0, g_age = 1, g_which = 0;
std::string g_ap;  // only what this access point hears
TextField g_text;
Table g_table;
Scroll g_sideScroll;
constexpr float kRow = 24;
const std::vector<std::string> kAges = {"1 h", "24 h", "7 d", "30 d"}, kWhich = {"All", "Overlapping", "New", "Unknown"};
const double kSpans[] = {3600, 86400, 7 * 86400., 30 * 86400.};

struct Row {
  const Neighbour* o;
  int signal = -200;  // the loudest of those that count
  std::string by;
  double seen = 0;
  bool shares = false, fresh = false, known = false, namesake = false;
};
std::vector<const net::Device*> accessPoints() {
  std::vector<const net::Device*> v;
  for (const net::Device& d : N->devices)
    if (!d.radios.empty()) v.push_back(&d);
  return v;
}
/** "WPA3/WPA2-Personal (AES/CCMP)" is "WPA3/WPA2" in a table. */
std::string shortSecurity(std::string s) {
  s = s.substr(0, s.find(" ("));
  if (const size_t p = s.find("-Personal"); p != std::string::npos) s.erase(p);
  if (const size_t p = s.find("-Enterprise"); p != std::string::npos) s[p] = ' ';
  return s;
}
std::string minus(int v) { return "\xE2\x88\x92" + std::to_string(-v); }
std::string nameIn(const Neighbour& o) { return o.ssid.empty() ? "Hidden SSID" : o.ssid; }
int signalAt(const Neighbour& o, const std::string& ap, double oldest) {
  for (const Neighbour::Ear& e : o.heard)
    if (e.ap == ap && e.seen >= oldest) return e.signal;
  return -200;
}

/** The ones that pass the filters, in order. They point into the picture `g_of`, which is kept for as long. */
std::vector<Row> g_rows;
std::shared_ptr<const net::Net> g_of;
void gather(const std::vector<Band>& bands, const std::vector<const net::Device*>& aps) {
  static std::string last;
  static uint64_t version = 0;
  const std::string now_ = fc::fmt("%d %d %d %d %d ", g_by, g_desc, g_band, g_age, g_which) + g_ap + " " + g_text.value();
  if (now_ == last && version == news) return;
  if (now_ != last) dirty(2);
  last = now_, version = news, g_of = N;
  g_rows.clear();
  std::vector<std::string> words;
  for (const std::string& s : fc::split(fc::lower(g_text.value()), ' '))
    if (!s.empty()) words.push_back(s);
  static const std::vector<Neighbour> none;
  const std::vector<Neighbour>& all = g_age < 2 ? N->neighbours : N->around ? *N->around : none;
  const double t = fc::unixNow(), oldest = t - kSpans[g_age];
  for (const Neighbour& o : all) {
    if (g_band && o.band != bands[g_band - 1]) continue;
    Row r{&o};
    for (const Neighbour::Ear& e : o.heard) {
      if (e.seen < oldest || (!g_ap.empty() && e.ap != g_ap)) continue;
      r.seen = std::max(r.seen, e.seen);
      if (e.signal > r.signal) r.signal = e.signal, r.by = e.ap;
    }
    if (r.by.empty()) continue;
    const net::Neighbourhood::Met* m = N->hood ? N->hood->met(o.bssid) : nullptr;
    r.known = m && m->known, r.fresh = m && N->hood->fresh(o.bssid, t), r.namesake = net::namesake(*N, o);
    for (const net::OwnRadio& x : net::sharing(*N, o)) r.shares |= g_ap.empty() || x.device->mac == g_ap;
    if ((g_which == 1 && !r.shares) || (g_which == 2 && !r.fresh) || (g_which == 3 && r.known)) continue;
    if (!words.empty()) {
      const std::string s = fc::lower(nameIn(o) + " " + o.bssid + " " + o.maker + " " + o.security + " " + std::to_string(o.channel));
      if (!std::all_of(words.begin(), words.end(), [&](const std::string& w) { return s.find(w) != std::string::npos; })) continue;
    }
    g_rows.push_back(std::move(r));
  }
  auto cmp = [](double a, double b) { return a < b ? -1 : a > b ? 1 : 0; };
  auto order = [&](const Row& a, const Row& b) -> int {
    switch (g_by) {
      case Name: return compareText(a.o->ssid, b.o->ssid);
      case Bssid: return a.o->bssid.compare(b.o->bssid);
      case Vendor: return compareText(net::brandOf(a.o->maker), net::brandOf(b.o->maker));
      case Security: return compareText(a.o->security, b.o->security);
      case BandOf:
      case Channel: return a.o->band != b.o->band ? cmp(static_cast<int>(a.o->band), static_cast<int>(b.o->band)) : cmp(a.o->channel, b.o->channel);
      case Width: return cmp(a.o->width, b.o->width);
      case Seen: return cmp(a.seen, b.seen);
      case By: {
        const net::Device *x = N->device(a.by), *y = N->device(b.by);
        return compareText(x ? x->name : "", y ? y->name : "");
      }
      case Signal: return cmp(a.signal, b.signal);
      default: {
        const size_t i = static_cast<size_t>(g_by - Each);
        return i < aps.size() ? cmp(signalAt(*a.o, aps[i]->mac, oldest), signalAt(*b.o, aps[i]->mac, oldest)) : 0;
      }
    }
  };
  std::sort(g_rows.begin(), g_rows.end(), [&](const Row& a, const Row& b) {
    if (const int k = order(a, b)) return g_desc ? k > 0 : k < 0;
    return a.signal != b.signal ? a.signal > b.signal : a.o->bssid < b.o->bssid;
  });
}
const Neighbour* picked() {
  if (view().id.empty()) return nullptr;
  for (const Neighbour& o : N->neighbours)
    if (o.bssid == view().id) return &o;
  if (N->around)
    for (const Neighbour& o : *N->around)
      if (o.bssid == view().id) return &o;
  return nullptr;
}

// ---- the filters ---------------------------------------------------------------------------------------------
float filters(const R& r, const std::vector<Band>& bands, const std::vector<const net::Device*>& aps, bool draw) {
  Shelf shelf{r};
  const R f = shelf.place(std::min(250.f, r.w));
  if (draw && textField(g_text, f, "SSID, BSSID, vendor or channel", true)) g_table.scroll = {}, dirty(2);
  auto pick_ = [&](const std::vector<std::string>& names, int& which) {
    const R b = shelf.place(segmentedW(names));
    if (!draw) return;
    if (const int hit = segmented(b.x, b.y, names, which); hit >= 0) which = hit, g_table.scroll = {}, dirty(2);
  };
  if (bands.size() > 1) {
    std::vector<std::string> names = {"All Bands"};
    for (Band b : bands) names.push_back(net::bandName(b));
    pick_(names, g_band);
  }
  pick_(kAges, g_age);
  pick_(kWhich, g_which);
  if (aps.size() > 1) {
    const net::Device* d = N->device(g_ap);
    const std::string value = d ? d->name : "";
    const R b = shelf.place(value.empty() ? 124.f : std::clamp(textW(F_SMALL, value) + 38, 124.f, 220.f));
    const int hit = draw ? picker(b, "Access Point", value) : 0;
    if (hit == 2) g_ap.clear(), dirty(2);
    if (hit == 1)
      choose(b, "Name", [](const std::string& typed) {
        std::vector<Choice> v;
        for (const net::Device* x : accessPoints())
          if (fc::lower(x->name).find(fc::lower(typed)) != std::string::npos) v.push_back({x->mac, x->name, x->model, I_AP, acc(airColor(x->mac))});
        return v;
      }, [](const std::string& mac) { g_ap = mac, g_table.scroll = {}, dirty(2); });
  }
  return shelf.height();
}
void clearFilters() { g_text.clear(), g_band = 0, g_age = 1, g_which = 0, g_ap.clear(), g_table.scroll = {}, dirty(2); }

// ---- the list ---------------------------------------------------------------------------------------------------
Rows neighbourRows(const std::vector<const net::Device*>& aps) {
  Rows o = {{"SSID", "BSSID", "Vendor", "Security", "Band", "Channel", "Channel Width (MHz)", "Status", "Last Seen", "Signal (dBm)"}};
  for (const net::Device* d : aps) o[0].push_back(d->name + " (dBm)");
  const double oldest = fc::unixNow() - kSpans[g_age];
  for (const Row& x : g_rows) {
    const Neighbour& n = *x.o;
    o.push_back({n.ssid, n.bssid, n.maker, n.security, net::bandName(n.band), std::to_string(n.channel), std::to_string(n.width), x.namesake ? "Your SSID" : x.fresh ? "New" : x.known ? "Known" : "", stamp(x.seen), std::to_string(x.signal)});
    for (const net::Device* d : aps) {
      const int s = signalAt(n, d->mac, oldest);
      o.back().push_back(s > -200 ? std::to_string(s) : "");
    }
  }
  return o;
}
void list(const R& r, const std::vector<const net::Device*>& aps) {
  const std::string_view part = g_age < 2 ? "neighbours" : "around";
  int fresh = 0;
  for (const Row& x : g_rows) fresh += x.fresh;
  panel(r, "NEIGHBOURING NETWORKS", pal::cyan, N->told(part.data()) ? fc::plural(static_cast<long long>(g_rows.size()), "network", "networks") + " in the last " + kAges[g_age] + (fresh && g_which != 2 ? ", " + std::to_string(fresh) + " new" : "") : "", 110);
  const bool filtered = !g_text.w.empty() || g_band || g_which || !g_ap.empty();
  const float before = g_rows.empty() ? r.r() - 8 : exportButton(r.r() - 10, r.y + 18, "neighbouring networks", [&] { return neighbourRows(aps); });
  if (filtered && link(before - 8 - textW(F_SMALL, "Clear Filters"), r.y + 10, F_SMALL, "Clear Filters", acc(pal::cyan))) clearFilters();

  // The columns there is room for, by what each needs: with enough of it, what each access point hears.
  float left = r.w - 24 - 520;  // what these take: the name, the band, the channel, the signal and the time
  auto fits = [&](float w) { return left >= w && (left -= w, true); };
  const bool several = g_ap.empty() && aps.size() > 1, each = several && r.w > 920 && fits(64 * static_cast<float>(aps.size())), by = several && !each && fits(104);
  const bool width = fits(68), vendor = fits(120), bssid = fits(138), security = fits(88);
  std::vector<std::pair<int, Column>> cols = {{Name, {"SSID", 172 + std::max(0.f, left) * 0.5f}}};
  if (bssid) cols.push_back({Bssid, {"BSSID", 138}});
  if (vendor) cols.push_back({Vendor, {"Vendor", 120}});
  if (security) cols.push_back({Security, {"Security", 88}});
  cols.push_back({BandOf, {"Band", 66}});
  cols.push_back({Channel, {"Channel", 84}});
  if (width) cols.push_back({Width, {"Width", 68}});
  cols.push_back({Seen, {"Last Seen", 86, 0, true}});
  cols.push_back({Signal, {"Signal", 112, 0, true}});
  if (by) cols.push_back({By, {"Access Point", 104}});
  if (each)
    for (size_t i = 0; i < aps.size(); i++) cols.push_back({Each + static_cast<int>(i), {aps[i]->name.c_str(), 64, 2, true}});
  Table& t = g_table;
  t.cols.clear();
  t.sort = -1, t.desc = g_desc;
  for (size_t i = 0; i < cols.size(); i++) {
    t.cols.push_back(cols[i].second);
    if (cols[i].first == g_by) t.sort = static_cast<int>(i);
  }
  if (t.head({r.x + 8, r.y + 32, r.w - 24, 24})) g_by = cols[t.sort].first, g_desc = t.desc, dirty(2);

  const R room{r.x + 8, r.y + 58, r.w - 12, r.h - 64};
  if (g_rows.empty()) {
    if (untold(room, part.data(), "neighbouring networks")) return;
    return empty(room, filtered ? "No matches" : "No neighbouring networks", filtered ? "" : "Access points find them while they listen on other channels.");
  }
  int cur = -1;
  for (size_t i = 0; i < g_rows.size() && cur < 0; i++)
    if (g_rows[i].o->bssid == view().id) cur = static_cast<int>(i);
  static std::string shown;
  if (cur >= 0 && shown != view().id) scrollTo(t.scroll, cur * kRow, kRow + 4, room.h), shown = view().id;
  const double oldest = fc::unixNow() - kSpans[g_age];
  const int count = static_cast<int>(g_rows.size());
  const int hit = t.rows(room, count, kRow, cur, [&](int i, const R& row0, bool) {
    const Row& x = g_rows[i];
    const Neighbour& o = *x.o;
    const R w{row0.x, row0.y, row0.w - 12, row0.h};
    const Color plain = col(pal::text3), dimmed = col(pal::dim);
    for (size_t k = 0; k < cols.size(); k++) {
      const int n = static_cast<int>(k);
      const R b = t.cell(w, n);
      switch (cols[k].first) {
        case Name: {
          const char* tag = x.namesake ? "Your SSID" : x.fresh ? "New" : x.known ? "Known" : "";
          const float gw = *tag ? textW(F_NOTE, tag) + 8 : 0;
          const float tw = textC(b.x + 8, b.cy(), F_BODY, i == cur ? acc(pal::cyan) : col(o.ssid.empty() ? pal::dim : pal::text), fit(F_BODY, nameIn(o), b.w - 14 - gw));
          textC(b.x + 16 + tw, b.cy(), F_NOTE, x.namesake ? acc(pal::warn) : x.fresh ? acc(pal::teal) : col(pal::soft), tag);
          break;
        }
        case Bssid: textC(b.x + 8, b.cy(), F_MONO, dimmed, fit(F_MONO, o.bssid, b.w - 12)); break;
        case Vendor: t.put(w, n, net::brandOf(o.maker), plain); break;
        case Security: t.put(w, n, shortSecurity(o.security), plain); break;
        case BandOf: t.put(w, n, net::bandName(o.band), plain); break;
        case Channel: {
          float at = b.x + 16 + textC(b.x + 8, b.cy(), F_BODY, plain, std::to_string(o.channel));
          for (const net::OwnRadio& own : net::sharing(*N, o))
            if (at < b.r() - 6) dot(at + 3, b.cy(), acc(airColor(own.device->mac)), 3), at += 10;
          break;
        }
        case Width: t.put(w, n, std::to_string(o.width) + " MHz", plain); break;
        case Seen: t.put(w, n, fc::agoOf(x.seen), dimmed); break;
        case Signal:
          bar({b.x + 8, b.cy() - 3, 34, 6}, signalPart(x.signal), col(pal::soft));
          textC(b.x + 50, b.cy(), F_BODY, plain, fit(F_BODY, dbm(x.signal), b.w - 54));
          break;
        case By:
          if (const net::Device* d = N->device(x.by)) t.put(w, n, d->name, plain);
          break;
        default:
          if (const int s = signalAt(o, aps[cols[k].first - Each]->mac, oldest); s > -200) t.put(w, n, minus(s), col(s == x.signal ? pal::text : pal::dim));
      }
    }
  });
  int to = !g_text.focused && !overlayOpen() ? t.keys(room, count, kRow, cur) : -1;
  if (hit >= 0) to = hit == cur ? -2 : hit;
  if (to == -2) pick(""), dirty(2);
  else if (to >= 0) shown = g_rows[to].o->bssid, pick(shown), g_sideScroll = {}, dirty(2);
}

// ---- one of them ---------------------------------------------------------------------------------------------------
void details(const R& r, const Neighbour& o) {
  const net::Neighbourhood* hood = N->hood.get();
  const net::Neighbourhood::Met* m = hood ? hood->met(o.bssid) : nullptr;
  const auto [from, to] = net::spanOf(o.band, o.channel, o.width);
  std::vector<Fact> f = {{"SSID", o.ssid.empty() ? "Hidden" : o.ssid}, {"BSSID", o.bssid, pal::text, std::nullopt, true}};
  if (!o.maker.empty()) f.push_back({"Vendor", o.maker});
  if (!o.security.empty()) f.push_back({"Security", o.security});
  f.push_back({"Band", net::bandName(o.band)});
  f.push_back({"Channel", std::to_string(o.channel)});
  f.push_back({"Channel Width", std::to_string(o.width) + " MHz"});
  f.push_back({"Frequency", fc::fmt("%d\xE2\x80\x93%d MHz", from, to)});
  f.push_back({"Last Seen", o.seen > 0 ? fc::agoOf(o.seen) : "Unknown"});
  if (m) {
    f.push_back({"First Seen", hood->firstSeen(o.bssid)});
    f.push_back({"Known Network", ""});
    f.back().on = m->known, f.back().run = [bssid = o.bssid, known = m->known] { live->know(bssid, !known), dirty(2); };
  }
  std::vector<Fact> heard, shared;
  for (const Neighbour::Ear& e : o.heard)
    if (const net::Device* d = N->device(e.ap)) {
      heard.push_back({d->name, dbm(e.signal) + (e.seen < o.seen - 3600 ? ", " + fc::agoOf(e.seen) : ""), pal::text, View{Page::Device, d->mac}});
      if (e.seen >= o.seen - 3600) heard.back().part = signalPart(e.signal);
    }
  for (const net::OwnRadio& x : net::sharing(*N, o)) shared.push_back({x.device->name, fc::fmt("Channel %d, %d MHz", x.radio->channel, x.radio->width), pal::text, View{Page::Device, x.device->mac}});
  const std::string warning = net::namesake(*N, o) && !(m && m->known) ? "This network has the same name as one of yours, but isn't sent by your access points. Devices could connect to it by mistake. If it belongs to you, for example an access point of another brand, turn on Known Network." : "";

  auto parts = [&](float y, bool draw) {
    if (!warning.empty()) {
      const float h = 34 + para({0, 0, r.w - 32, 0}, F_BODY, {}, warning, 19, false) + 14;
      if (draw) {
        card({r.x, y, r.w, h}, 12, col(pal::panel), acc(pal::warn, 0.45f));
        text(r.x + 16, y + 10, F_CAPS, acc(pal::warn), "SAME SSID AS YOURS");
        para({r.x + 16, y + 33, r.w - 32, h}, F_BODY, col(pal::text2), warning, 19);
      }
      y += h + kGap;
    }
    y = factPanel({r.x, y, r.w, 0}, "NETWORK DETAILS", pal::cyan, "", f, draw) + kGap;
    if (!heard.empty()) y = factPanel({r.x, y, r.w, 0}, "SIGNAL", pal::teal, "By access point", heard, draw) + kGap;
    if (!shared.empty()) y = factPanel({r.x, y, r.w, 0}, "SHARED CHANNELS", pal::violet, "Access points on the same channel", shared, draw) + kGap;
    return y - kGap;
  };
  const R room{r.x, r.y, r.w + 10, r.h};  // the bar stands in the margin
  const float need = parts(0, false);
  pushClip(room);
  parts(r.y - scroll(g_sideScroll, room, need), true);
  if (closed(r.r(), r.y - g_sideScroll.pos)) pick(""), dirty(2);
  popClip();
}
}  // namespace

void neighboursView(const R& r) {
  live->want("around", 300);
  const std::vector<const net::Device*> aps = accessPoints();
  if (!g_ap.empty() && !N->device(g_ap)) g_ap.clear();
  std::vector<Band> bands;
  for (Band b : {Band::G2, Band::G5, Band::G6})
    if ((N->around && std::any_of(N->around->begin(), N->around->end(), [&](const Neighbour& o) { return o.band == b; })) || std::any_of(N->neighbours.begin(), N->neighbours.end(), [&](const Neighbour& o) { return o.band == b; })) bands.push_back(b);
  if (g_band > static_cast<int>(bands.size())) g_band = 0;
  const Neighbour* one = picked();
  if (one && !overlayOpen() && !g_text.focused && key(VK_ESCAPE)) pick(""), one = nullptr, dirty(2);

  const float fh = filters({r.x, r.y, r.w, 0}, bands, aps, false);
  filters({r.x, r.y, r.w, 0}, bands, aps, true);
  gather(bands, aps);
  R rest{r.x, r.y + fh + kGap, r.w, r.h - fh - kGap};
  const float sw = r.w > 1900 ? 420.f : 352.f;
  if (one && rest.w < 760) return details(rest, *one);  // one at a time in a narrow window
  if (one) {
    details({rest.r() - sw, rest.y, sw, rest.h}, *one);
    rest.w -= sw + kGap;
  }
  list(rest, aps);
}

}  // namespace app
