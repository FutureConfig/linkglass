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

bool held(const Port& p) { return p.stp == "blocking" || p.stp == "discarding"; }
Tree spanningTree(const Net& n) {
  Tree t;
  struct Link {
    const Device* to;
    int port, there;
  };
  std::map<const Device*, std::vector<Link>> links;
  std::map<std::string, int> said;
  int priority = -1;
  auto joins = [](const Device& d) { return d.online() && (d.kind == Kind::Gateway || d.kind == Kind::Switch || d.stpPriority >= 0) && !d.ports.empty(); };
  t.equal = true;
  for (const Device& d : n.devices) {
    if (!joins(d)) continue;
    links[&d];
    if (const Device* up = n.device(d.upMac); up && up != &d && d.upWired && joins(*up)) links[&d].push_back({up, d.ownPort, d.upPort}), links[up].push_back({&d, d.upPort, d.ownPort});
    if (d.stpPriority < 0) continue;
    if (t.bridges++) t.equal &= d.stpPriority == priority;
    priority = d.stpPriority;
    if (!d.stpRoot.empty()) said[d.stpRoot]++;
  }
  if (t.bridges < 2) t.equal = false;
  if (!t.bridges) return t;
  // What the switches say, or else what the rules make of it: the lowest priority, then the lowest address.
  for (const auto& [mac, times] : said)
    if (t.rootMac.empty() || times > said[t.rootMac]) t.rootMac = mac;
  if (t.rootMac.empty()) {
    const Device* best = nullptr;
    for (const auto& [d, l] : links)
      if (d->stpPriority >= 0 && (!best || std::pair{d->stpPriority, d->mac} < std::pair{best->stpPriority, best->mac})) best = d;
    t.rootMac = best->mac;
  }
  t.root = n.device(t.rootMac);
  if (t.root && !links.count(t.root)) t.root = nullptr;

  auto away = [&](const Device* from, const std::function<void(const Device*, int)>& visit) {
    std::deque<std::pair<const Device*, int>> next = {{from, 0}};
    std::set<const Device*> seen = {from};
    while (!next.empty()) {
      const auto [d, steps] = next.front();
      next.pop_front(), visit(d, steps);
      for (const Link& l : links[d])
        if (seen.insert(l.to).second) next.push_back({l.to, steps + 1});
    }
  };
  if (const Device* gate = n.gateway(); gate && links.count(gate)) {
    int best = 1000;
    size_t most = 0;
    away(gate, [&](const Device* d, int steps) {  // of two that are equally close, the one that more hangs off
      if (d->stpPriority < 0 || steps > best || (steps == best && links[d].size() <= most)) return;
      best = steps, most = links[d].size(), t.nearest = d;
    });
  }
  std::set<const Device*> done;
  const std::function<void(const Device*, const Device*, int, int, int)> down = [&](const Device* d, const Device* up, int depth, int port, int upPort) {
    if (!done.insert(d).second) return;
    t.nodes.push_back({d, up, depth, port, upPort, d->stpPriority >= 0});
    std::vector<Link> l = links[d];
    std::stable_sort(l.begin(), l.end(), [](const Link& a, const Link& b) { return a.port < b.port; });
    for (const Link& x : l) down(x.to, d, depth + 1, x.there, x.port);
  };
  if (t.root) down(t.root, nullptr, 0, 0, 0);
  for (const Device& d : n.devices)
    if (links.count(&d)) down(&d, nullptr, 0, 0, 0);
  return t;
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
      add(w->name, "Down", 2, "", Check::OnDevice, gate);
    } else {
      std::string s = w->latency > 0 ? fc::fmt("%.0f ms", w->latency) : "Up";
      if (!usual.empty()) s += lo == hi ? fc::fmt(", typically %.0f", lo) : fc::fmt(", typically %.0f to %.0f", lo, hi);
      const bool slow = w->latency > 60 && !usual.empty() && w->latency > hi * 3;
      add("Internet", s, slow, slow ? "Latency is much higher than usual." : "", Check::OnDevice, gate);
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
      if (times) add("Outages", std::to_string(times) + " in the last 24 h" + (total > 0 ? ", " + fc::spanOf(total) : ""), times > 2, "", Check::OnEvents);
      else if (out) add("Outages", fc::fmt(outages == 1 ? "%d in the last 24 h, up to %d min" : "%d in the last 24 h, up to %d min in total", outages, out * 5), out > 3, "", Check::OnEvents);
      else add("Outages", "None in the last 24 h");
    }
    for (const Wan& x : n.wans)
      if (&x != w && !x.ifname.empty()) add(x.name, x.up ? "Standby" : "Not connected", !x.up && x.availability >= 0 && !x.ip.empty(), "", Check::OnDevice, gate);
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
  int slow = 0, bad = 0, closed = 0;
  Check slowest{"Link Speeds", "Normal", "", 0}, worst{"Port Errors", "None", "", 0};
  int64_t most = 0;
  for (const Device& d : n.devices)
    for (const Port& p : d.ports) {
      if (!p.up) continue;
      const std::string name = d.name + ", port " + std::to_string(p.idx);
      closed += held(p);
      if (p.risen > most) most = p.risen, worst = {"Port Errors", name + ": " + std::to_string(p.risen) + " in the last hour", "Usually caused by a damaged cable, a loose connector or a failing module.", p.risen > 20, Check::OnDevice, d.mac, p.idx};
      bad += p.risen > 20;
      const bool drop = p.was > p.speed;
      bool between = false;
      for (const Device& x : n.devices) between |= x.upMac == d.mac && x.upPort == p.idx && x.online() && p.speed < 1000;
      if (!drop && !between) continue;
      slow++;
      slowest = {"Link Speeds", name + " is at " + speedName(p.speed), "Usually caused by a damaged cable or a loose connector.", 1, Check::OnDevice, d.mac, p.idx};
      if (drop) slowest.why = "Previously " + speedName(p.was) + ", until " + (p.wasAt > now - 72000 ? "" : fc::dayIn(p.wasAt) + " ") + fc::clockOf(p.wasAt) + ". " + slowest.why;
    }
  if (slow > 1) slowest.value += fc::fmt(", and %d more", slow - 1);
  if (bad > 1) worst.value += fc::fmt(", and %d more ports", bad - 1);
  if (!n.devices.empty()) v.push_back(slowest), v.push_back(worst);
  if (budget > 0) add("PoE", fc::fmt("%.0f of %.0f W", used, budget), strained != nullptr, strained ? strained->name + " is close to its PoE limit." : "", Check::OnDevice, strained ? strained->mac : "");
  if (const Tree t = spanningTree(n); t.bridges > 1 && t.root) add("Spanning Tree", "Root: " + t.root->name + (closed ? ", " + fc::plural(closed, "port", "ports") + " blocked to prevent a loop" : ""), t.poor(), t.poor() ? "All switches have the same priority, so the one with the lowest MAC address became the root. " + t.nearest->name + " is closer to the gateway." : "", Check::OnTree);
  else if (closed) add("Spanning Tree", fc::plural(closed, "port", "ports") + " blocked to prevent a loop", 0, "", Check::OnTree);

  // Wi-Fi.
  std::vector<const Client*> weak;
  for (const Client& c : n.clients)
    if (c.online && !c.wired && c.signal <= -80 && c.signal > -120) weak.push_back(&c);
  std::sort(weak.begin(), weak.end(), [](const Client* a, const Client* b) { return a->signal < b->signal; });
  if (weak.empty()) {
    if (n.wireless) add("Weak Signal", "None", 0, "", Check::OnWifi);
  } else {
    const Client& c = *weak[0];
    std::string why = c.retries >= 8 ? fc::fmt("Retry rate %.0f%%. A closer access point would help.", c.retries) : "A closer access point would help.";
    add("Weak Signal", weak.size() == 1 ? nameOf(c) + ", " + dbm(c.signal) : std::to_string(weak.size()) + " clients, weakest: " + nameOf(c) + ", " + dbm(c.signal), 1, why, Check::OnClient, c.mac);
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
    add("Channels", clash.empty() ? "No overlap between your access points" : clash, 0, "", Check::OnWifi);
    const Air* busy = &air[0];
    for (const Air& a : air)
      if (a.r->busy > busy->r->busy) busy = &a;
    add("Channel Utilisation", "Highest: " + busy->d->name + ", " + bandName(busy->r->band) + ", " + std::to_string(busy->r->busy) + "%", busy->r->busy > 70, busy->r->busy > 70 ? "Performance drops above about 60%." : "", Check::OnWifi);
  }
  if (n.joins.tried > 20 && n.joins.success >= 0) add("Wi-Fi Connections", fc::fmt("%.0f%% successful", n.joins.success), n.joins.success < 80, "", Check::OnEvents);

  // Room left.
  const Network* tight = nullptr;
  bool counted = false;
  for (const Network& w : n.networks) {
    if (!w.dhcp || w.pool <= 0 || w.leases < 0) continue;
    counted = true;
    if (w.leases > w.pool * 0.9) tight = &w;
  }
  if (tight) add("DHCP Leases", fc::fmt("%s: %d of %d available", tight->name.c_str(), std::max(0, tight->pool - tight->leases), tight->pool), 1, "When none are left, new devices can't connect.", Check::OnNetworks);
  else if (counted) add("DHCP Leases", "Available on all networks", 0, "", Check::OnNetworks);
  if (!n.devices.empty()) add("Firmware", newer.empty() ? "All " + std::to_string(n.devices.size()) + " devices up to date" : "Update available for " + fc::listOf(newer), 0, "", newer.empty() ? Check::Nowhere : Check::OnDevice, newerId);
  if (warm) add("Temperature", "Highest: " + warm->name + fc::fmt(", %.0f \xC2\xB0""C", warm->temp), warm->hot ? 2 : warm->temp > 90, warm->hot ? "The device reports overheating." : "", Check::OnDevice, warm->mac);
  return v;
}

}  // namespace net
