#include "air.h"

#include "change.h"
#include "health.h"

namespace net {

namespace {
constexpr double kDay = 86400, kForget = 90 * kDay;
}

bool Neighbourhood::look(const std::vector<Neighbour>& list, bool whole, double now) {
  if (!since && !whole) return false;
  const bool begins = !since;
  bool news = begins;
  for (const Neighbour& o : list) {
    double there = now;  // some access point may have heard it for the last time days ago
    for (const Neighbour::Ear& e : o.heard)
      if (e.seen > 0) there = std::min(there, e.seen);
    const auto [it, isNew] = all.try_emplace(o.bssid);
    Met& m = it->second;
    if (isNew) m = {there, begins ? 0 : std::min(read, there), 0, false}, news = true;
    else if (there < m.first) m.first = there, m.after = std::min(m.after, there);
    m.last = std::max(m.last, std::min(o.seen, now));
  }
  if (begins) since = now;
  if (whole) read = now;
  if (whole) std::erase_if(all, [&](const auto& x) { return !x.second.known && x.second.last < now - kForget; });
  return news;
}
const Neighbourhood::Met* Neighbourhood::met(const std::string& bssid) const {
  const auto it = all.find(bssid);
  return it == all.end() ? nullptr : &it->second;
}
bool Neighbourhood::fresh(const std::string& bssid, double now) const {
  const Met* m = met(bssid);
  return m && !m->known && m->after > 0 && m->first > now - kDay;
}
std::string Neighbourhood::firstSeen(const std::string& bssid) const {
  const Met* m = met(bssid);
  if (!m) return "";
  if (m->after <= 0) return fc::dayOf(m->first) + " or earlier";
  if (m->first - m->after < 2 * 3600) return fc::dayOf(m->first) + ", " + fc::clockOf(m->first);
  const std::string a = fc::dayIn(m->after), b = fc::dayIn(m->first);
  return a == b ? fc::dayOf(m->first) : "Between " + a + " and " + b;
}

std::string Neighbourhood::text() const {
  fc::JsonOut j;
  j.obj().n("since", std::floor(since)).n("read", std::floor(read)).obj("networks");
  for (const auto& [bssid, m] : all) j.arr(bssid).n({}, std::floor(m.first)).n({}, std::floor(m.after)).n({}, std::floor(m.last)).b({}, m.known).end();
  return j.end().end().text();
}
Neighbourhood Neighbourhood::from(const std::string& text) {
  Neighbourhood h;
  const fc::JsonDoc d(text);
  const fc::Json j = d.root();
  h.since = j["since"].num(), h.read = j["read"].num();
  if (h.since <= 0) return {};
  for (fc::Json x : j["networks"]) h.all[std::string(x.key())] = {x[size_t{0}].num(), x[size_t{1}].num(), x[size_t{2}].num(), x[size_t{3}].flag()};
  return h;
}

const Radio* radioOf(const Device& d, Band b) {
  for (const Radio& r : d.radios)
    if (r.band == b) return &r;
  return nullptr;
}
std::vector<OwnRadio> sharing(const Net& n, const Neighbour& o) {
  std::vector<OwnRadio> v;
  const auto [a0, a1] = spanOf(o.band, o.channel, o.width);
  for (const Neighbour::Ear& e : o.heard) {
    const Device* d = n.device(e.ap);
    const Radio* r = d && d->online() ? radioOf(*d, o.band) : nullptr;
    if (!r || !r->channel) continue;
    const auto [b0, b1] = spanOf(r->band, r->channel, r->width);
    if (a0 < b1 && b0 < a1) v.push_back({d, r, e.signal});
  }
  return v;
}
bool namesake(const Net& n, const Neighbour& o) {
  return !o.ssid.empty() && std::any_of(n.wlans.begin(), n.wlans.end(), [&](const Wlan& w) { return w.name == o.ssid; });
}

const Scanning* scanningOf(const Net& n, const std::string& ap) {
  for (const Scanning& s : n.scanning)
    if (s.ap == ap) return &s;
  return nullptr;
}
const Scan* scanOf(const Net& n, const std::string& ap, Band b) {
  for (const Scan& s : n.scans)
    if (s.ap == ap && s.band == b) return &s;
  return nullptr;
}
int usedAt(const Net& n, const std::string& ap, Band b, int channel, int width) {
  const Scan* s = scanOf(n, ap, b);
  int worst = -1;
  for (const int part : s ? channelsIn(b, channel, width) : std::vector<int>{}) {
    const auto [from, to] = spanOf(b, part, 20);
    const ScanChannel* best = nullptr;  // the narrowest measurement that covers it
    for (const ScanChannel& x : s->channels) {
      const auto [f, t] = spanOf(b, x.channel, x.width);
      if (f <= from && t >= to && (!best || x.width < best->width)) best = &x;
    }
    if (best) worst = std::max(worst, best->busy);
  }
  return worst;
}
std::vector<const Device*> meshedTo(const Net& n, const std::string& ap) {
  std::vector<const Device*> v;
  for (const Device& d : n.devices) {
    if (d.upMac != ap || d.upWired) continue;
    v.push_back(&d);
    for (const Device* x : below(n, d.mac)) v.push_back(x);
  }
  return v;
}

}  // namespace net
