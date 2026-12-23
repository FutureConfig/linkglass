#include "health.h"

namespace net {

std::pair<int, int> spanOf(Band b, int channel, int width) {
  if (b == Band::G2) {
    const int mid = channel == 14 ? 2484 : 2407 + 5 * channel;
    return {mid - width / 2, mid + width / 2};
  }
  // On 5 and 6 GHz a wide channel is one of a fixed set, named by any of the 20 MHz channels in it.
  const int first = b == Band::G6 ? 1 : channel >= 149 ? 149 : 36, base = b == Band::G6 ? 5950 : 5000;
  const int wide = std::max(1, width / 20), block = (channel - first) / 4 / wide * wide;
  const int low = base + 5 * (first + block * 4) - 10;
  return {low, low + std::max(20, width)};
}

std::vector<Check> checks(const Net& n, const std::vector<Happening>& log, double now) {
  std::vector<Check> v;
  auto add = [&](std::string name, std::string value, int level = 0, std::string why = "", Check::Where where = Check::Nowhere, std::string id = "", int port = 0) {
    v.push_back({std::move(name), std::move(value), std::move(why), level, where, std::move(id), port});
  };
  const Device* gw = n.gateway();
  const std::string gate = gw ? gw->mac : "";
  auto dbm = [](int s) { return "\xE2\x88\x92" + std::to_string(std::abs(s)) + "\xC2\xA0""dBm"; };

  // The line to the internet.
  if (!n.wans.empty()) {
    const Wan* w = n.line1();
    std::vector<double> usual;
    int out = 0, outages = 0;  // stretches of five minutes, and how often they came
    bool before = false;
    for (const LinePoint& p : n.line) {
      if (p.latency > 0) usual.push_back(p.latency);
      const bool now_ = p.out && p.t > now - 86400;
      out += now_, outages += now_ && !before, before = now_;
    }
    std::sort(usual.begin(), usual.end());
    const double lo = usual.empty() ? 0 : usual[usual.size() / 10], hi = usual.empty() ? 0 : usual[usual.size() * 9 / 10];
    if (!w->up) {
      add(w->name, "down", 2, "", Check::OnDevice, gate);
    } else {
      std::string s = w->latency > 0 ? fc::fmt("%.0f ms", w->latency) : "up";
      if (!usual.empty()) s += lo == hi ? fc::fmt(", usually %.0f", lo) : fc::fmt(", usually %.0f to %.0f", lo, hi);
      const bool slow = w->latency > 60 && !usual.empty() && w->latency > hi * 3;
      add("Internet", s, slow, slow ? "Answers take much longer than they usually do." : "", Check::OnDevice, gate);
    }
    if (!n.line.empty()) {
      // Five minutes is how closely the console looks back, so the app's own notes say it better if they are there.
      double first = 0, total = 0;
      int times = 0;
      for (const Happening& h : log) {
        if (h.kind != Happening::Line || h.t < now - 86400) continue;
        if (h.weight == 2) times++, first = h.t;
        else if (first) total += h.t - first, first = 0;
      }
      if (times) add("Dropouts", std::to_string(times) + " in the last day" + (total > 0 ? ", " + fc::spanOf(total) : ""), times > 2, "", Check::OnEvents);
      else if (out) add("Dropouts", fc::fmt(outages == 1 ? "%d in the last day, up to %d min" : "%d in the last day, up to %d min together", outages, out * 5), out > 3, "", Check::OnEvents);
      else add("Dropouts", "none in the last day");
    }
    for (const Wan& x : n.wans)
      if (&x != w && !x.ifname.empty()) add(x.name, x.up ? "ready to take over" : "not connected", !x.up && x.availability >= 0 && !x.ip.empty(), "", Check::OnDevice, gate);
  }

  // Devices.
  std::vector<std::string> gone, newer;
  std::string goneId, newerId;
  const Device* warm = nullptr;
  double used = 0, budget = 0;
  const Device* strained = nullptr;
  for (const Device& d : n.devices) {
    if (!d.online()) gone.push_back(d.name), goneId = d.mac;
    if (d.upgradable) newer.push_back(d.name), newerId = d.mac;
    if (d.temp > -200 && (!warm || d.temp > warm->temp)) warm = &d;
    used += d.poeUsed, budget += d.poeBudget;
    if (d.poeBudget > 0 && d.poeUsed > d.poeBudget * 0.85) strained = &d;
  }
  if (!gone.empty()) add("Devices", fc::listOf(gone) + (gone.size() == 1 ? " is offline" : " are offline"), 2, "", Check::OnDevice, goneId);

  // Cables: slower than they were, slower than two UniFi devices should be, or damaging what they carry.
  int slow = 0, bad = 0, held = 0;
  Check slowest{"Link speeds", "all as fast as they were", "", 0}, worst{"Port errors", "none coming in", "", 0};
  int64_t most = 0;
  for (const Device& d : n.devices)
    for (const Port& p : d.ports) {
      if (!p.up) continue;
      const std::string name = d.name + ", port " + std::to_string(p.idx);
      held += p.stp == "blocking" || p.stp == "discarding";
      if (p.risen > most) most = p.risen, worst = {"Port errors", name + ": " + std::to_string(p.risen) + " in the last hour", "Usually a damaged cable, a loose plug or a module that is failing.", p.risen > 20, Check::OnDevice, d.mac, p.idx};
      bad += p.risen > 20;
      const bool drop = p.was > p.speed;
      bool between = false;
      for (const Device& x : n.devices) between |= x.upMac == d.mac && x.upPort == p.idx && x.online() && p.speed < 1000;
      if (!drop && !between) continue;
      slow++;
      slowest = {"Link speeds", name + " is at " + speedName(p.speed), "Usually a damaged cable or a loose plug.", 1, Check::OnDevice, d.mac, p.idx};
      if (drop) slowest.why = "It was at " + speedName(p.was) + " before " + (p.wasAt > now - 72000 ? "" : fc::dayOf(p.wasAt) + " ") + fc::clockOf(p.wasAt) + ". " + slowest.why;
    }
  if (slow > 1) slowest.value += fc::fmt(", and %d more", slow - 1);
  if (bad > 1) worst.value += fc::fmt(", and %d more ports", bad - 1);
  if (!n.devices.empty()) v.push_back(slowest), v.push_back(worst);
  if (budget > 0) add("PoE", fc::fmt("%.0f of %.0f W", used, budget), strained != nullptr, strained ? strained->name + " has little left for another device." : "", Check::OnDevice, strained ? strained->mac : "");
  if (held) add("Loops", fc::plural(held, "port", "ports") + " held back to keep a loop from forming");

  // Wi-Fi.
  std::vector<const Client*> weak;
  for (const Client& c : n.clients)
    if (c.online && !c.wired && c.signal <= -80 && c.signal > -120) weak.push_back(&c);
  std::sort(weak.begin(), weak.end(), [](const Client* a, const Client* b) { return a->signal < b->signal; });
  if (weak.empty()) {
    if (n.wireless) add("Weak signal", "nobody", 0, "", Check::OnWifi);
  } else {
    const Client& c = *weak[0];
    std::string why = c.retries >= 8 ? fc::fmt("It sends one packet in %.0f again. A closer access point would help.", 100 / c.retries) : "A closer access point would help.";
    add("Weak signal", weak.size() == 1 ? nameOf(c) + ", " + dbm(c.signal) : std::to_string(weak.size()) + " devices, weakest " + nameOf(c) + ", " + dbm(c.signal), 1, why, Check::OnClient, c.mac);
  }
  struct Air {
    const Device* d;
    const Radio* r;
  };
  std::vector<Air> air;
  for (const Device& d : n.devices)
    if (d.online())
      for (const Radio& r : d.radios)
        if (r.channel) air.push_back({&d, &r});
  if (!air.empty()) {
    std::string clash;
    for (size_t i = 0; i < air.size(); i++)
      for (size_t k = i + 1; k < air.size(); k++) {
        if (air[i].d == air[k].d || air[i].r->band != air[k].r->band) continue;
        auto [a0, a1] = spanOf(air[i].r->band, air[i].r->channel, air[i].r->width);
        auto [b0, b1] = spanOf(air[k].r->band, air[k].r->channel, air[k].r->width);
        if (a0 < b1 && b0 < a1 && clash.empty()) clash = air[i].d->name + " and " + air[k].d->name + " share a channel on " + bandName(air[i].r->band);
      }
    add("Channels", clash.empty() ? "no two of yours overlap" : clash, 0, "", Check::OnWifi);
    const Air* busy = &air[0];
    for (const Air& a : air)
      if (a.r->busy > busy->r->busy) busy = &a;
    add("Airtime", "busiest is " + busy->d->name + ", " + bandName(busy->r->band) + ", " + std::to_string(busy->r->busy) + "%", busy->r->busy > 70, busy->r->busy > 70 ? "Above about 60% everything on that radio feels slow." : "", Check::OnWifi);
  }
  if (n.joins.tried > 20 && n.joins.success >= 0) add("Wi-Fi joins", fc::fmt("%.0f%% go well", n.joins.success), n.joins.success < 80, "", Check::OnEvents);

  // Room left.
  const Network* tight = nullptr;
  bool counted = false;
  for (const Network& w : n.networks) {
    if (!w.dhcp || w.pool <= 0 || w.leases < 0) continue;
    counted = true;
    if (w.leases > w.pool * 0.9) tight = &w;
  }
  if (tight) add("Addresses", fc::fmt("%s has %d of %d left", tight->name.c_str(), std::max(0, tight->pool - tight->leases), tight->pool), 1, "When they run out, new devices can't join.", Check::OnNetworks);
  else if (counted) add("Addresses", "plenty left on every network", 0, "", Check::OnNetworks);
  if (!n.devices.empty()) add("Firmware", newer.empty() ? "all " + std::to_string(n.devices.size()) + " up to date" : "there is an update for " + fc::listOf(newer), 0, "", newer.empty() ? Check::Nowhere : Check::OnDevice, newerId);
  if (warm) add("Temperature", "warmest is " + warm->name + fc::fmt(", %.0f \xC2\xB0""C", warm->temp), warm->hot ? 2 : warm->temp > 90, warm->hot ? "It says it is overheating." : "", Check::OnDevice, warm->mac);
  return v;
}

}  // namespace net
