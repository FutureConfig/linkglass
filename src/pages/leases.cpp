// The addresses the gateway has given out, and where it sends what isn't for itself.
#include "../app.h"

namespace app {

namespace {
int cmp(double a, double b) { return a < b ? -1 : a > b ? 1 : 0; }

// ---- addresses -------------------------------------------------------------------------------------------------
enum Col { Client, Ip, Mac, Netw, Type, Expires, Status };
const Column kCols[] = {{"Client", 26}, {"IP Address", 17}, {"MAC Address", 20}, {"Network", 17}, {"Type", 11}, {"Expires", 17}, {"Status", 11}};
int g_by = Ip, g_which = 0;
bool g_desc = false, g_side = false;
std::string g_net;  // only this network's
TextField g_find;
Table g_table;
Scroll g_poolScroll;
const std::vector<std::string> kWhich = {"All", "Dynamic", "Fixed IP", "Offline"};

std::string nameOfLease(const net::Lease& l) {
  if (N->client(l.mac) || N->device(l.mac) || N->record(l.mac) || l.name.empty()) return nameFor(l.mac);
  return l.name;
}
/** A fixed IP outside the subnet of the network that its client is in. The gateway can't give it out there. */
bool misplaced(const net::Lease& l) {
  const net::Network* w = N->network(l.networkId);
  uint32_t ip, first, last;
  return l.fixed && w && net::ipv4(l.ip, ip) && net::edges(*w, first, last) && (ip < first || ip > last);
}
std::string leaseType(const net::Lease& l) { return l.fixed ? "Fixed IP" : "Dynamic"; }
std::string leaseState(const net::Lease& l) { return !l.known ? "" : l.online ? "Online" : "Offline"; }
std::string leaseEnd(const net::Lease& l, double now) { return l.until <= 0 ? "" : l.until <= now ? "Expired" : "In " + fc::spanOf(l.until - now); }

Rows leaseTable(const std::vector<const net::Lease*>& v) {
  Rows o = {{"Client", "IP Address", "MAC Address", "Network", "Type", "Expires", "Status"}};
  for (const net::Lease* l : v) {
    const net::Network* w = N->network(l->networkId);
    o.push_back({nameOfLease(*l), l->ip, l->mac, w ? w->name : "", leaseType(*l), stamp(l->until), leaseState(*l)});
  }
  return o;
}
void leases(const R& r) {
  std::vector<std::string> words;
  for (const std::string& s : fc::split(fc::lower(g_find.value()), ' '))
    if (!s.empty()) words.push_back(s);
  std::vector<const net::Lease*> v;
  for (const net::Lease& l : N->leases) {
    if ((!g_net.empty() && l.networkId != g_net) || (g_which == 1 && l.fixed) || (g_which == 2 && !l.fixed) || (g_which == 3 && (l.online || !l.known))) continue;
    if (!words.empty()) {
      const net::Network* w = N->network(l.networkId);
      const std::string all = fc::lower(nameOfLease(l) + " " + l.name + " " + l.ip + " " + l.mac + " " + (w ? w->name : "") + " " + leaseType(l));
      if (!std::all_of(words.begin(), words.end(), [&](const std::string& s) { return all.find(s) != std::string::npos; })) continue;
    }
    v.push_back(&l);
  }
  card(r, 12, col(pal::panel), col(pal::border));
  const float before = exportButton(r.r() - 10, r.y + 22, "dhcp leases", [&] { return leaseTable(v); }), sw = segmentedW(kWhich);
  if (const int hit = segmented(before - 8 - sw, r.y + 9, kWhich, g_which); hit >= 0) g_which = hit, dirty(2);
  const float field = std::min(280.f, before - 24 - sw - r.x - 10);
  if (textField(g_find, {r.x + 10, r.y + 8, field, 28}, "Search by name, IP or MAC", true)) dirty(2);
  if (keyWith('F', true)) g_find.focused = true, g_find.anchor = 0, g_find.caret = g_find.w.size(), dirty(2);
  if (g_find.focused && key(VK_ESCAPE)) {
    if (g_find.w.empty()) g_find.focused = false;
    g_find.clear(), dirty(2);
  }
  if (const float room = before - 24 - sw - r.x - 26 - field; room > 60) text(r.x + 26 + field, r.y + 14, F_SMALL, col(pal::dim), N->told("leases") ? fc::plural(static_cast<long long>(v.size()), "lease", "leases") : "");

  std::vector<int> cols = {Client, Ip};
  if (r.w > 760) cols.push_back(Mac);
  if (r.w > 620) cols.push_back(Netw);
  cols.push_back(Type), cols.push_back(Expires);
  if (r.w > 700) cols.push_back(Status);
  Table& t = g_table;
  t.cols.clear(), t.sort = -1, t.desc = g_desc;
  for (size_t i = 0; i < cols.size(); i++) {
    t.cols.push_back(kCols[cols[i]]);
    if (cols[i] == g_by) t.sort = static_cast<int>(i);
  }
  if (t.head({r.x + 8, r.y + 42, r.w - 24, 24})) g_by = cols[t.sort], g_desc = t.desc, dirty(2);
  const R body{r.x + 8, r.y + 67, r.w - 12, r.h - 74};
  if (untold(body, "leases", "DHCP leases")) return;
  if (v.empty()) return empty(body, words.empty() && g_net.empty() && !g_which ? "No DHCP leases" : "No matches", "");
  std::stable_sort(v.begin(), v.end(), [](const net::Lease* a, const net::Lease* b) {
    const net::Network *x = N->network(a->networkId), *y = N->network(b->networkId);
    const int c = g_by == Client ? compareText(nameOfLease(*a), nameOfLease(*b)) : g_by == Ip ? compareText(a->ip, b->ip) : g_by == Mac ? compareText(a->mac, b->mac) : g_by == Netw ? compareText(x ? x->name : "", y ? y->name : "") : g_by == Type ? cmp(a->fixed, b->fixed) : g_by == Expires ? cmp(a->until > 0 ? a->until : 1e12, b->until > 0 ? b->until : 1e12) : compareText(leaseState(*a), leaseState(*b));
    return g_desc ? c > 0 : c < 0;
  });
  const double now_ = fc::unixNow();
  const int hit = t.rows(body, static_cast<int>(v.size()), 23, -1, [&](int i, const R& row0, bool hov) {
    const net::Lease& l = *v[i];
    const R row{row0.x, row0.y, row0.w - 12, row0.h};
    const Color ink = col(pal::text3);
    for (size_t k = 0; k < cols.size(); k++) {
      const int n = static_cast<int>(k);
      const R b = t.cell(row, n);
      switch (cols[k]) {
        case Client:
          if (l.online || !l.known) dot(b.x + 13, b.cy(), l.known ? acc(pal::green) : col(pal::soft), 3.2f);
          else ring(b.x + 13, b.cy(), 3.2f, col(pal::faint), 1.3f);
          textC(b.x + 25, b.cy(), F_BODY, col(pal::text), fit(F_BODY, nameOfLease(l), b.w - 32));
          break;
        case Ip: t.put(row, n, l.ip, misplaced(l) ? acc(pal::warn) : ink); break;
        case Mac: t.put(row, n, l.mac, ink); break;
        case Netw:
          if (const net::Network* w = N->network(l.networkId)) networkTag(b.x + 8, b.cy(), w, b.w - 12);
          break;
        case Type: t.put(row, n, leaseType(l), ink); break;
        case Expires: t.put(row, n, leaseEnd(l, now_), col(l.until > 0 && l.until <= now_ ? pal::dim : pal::text3)); break;
        case Status: t.put(row, n, leaseState(l), col(l.online ? pal::text3 : pal::dim)); break;
      }
    }
    if (!hov || (l.until <= 0 && !misplaced(l))) return;
    std::vector<TipLine> about = {{nameOfLease(l), col(pal::text), F_SMALLB}};
    if (l.until > 0) about.push_back({(l.until > now_ ? "Expires " : "Expired ") + timeOf(l.until, false), col(pal::text3)});
    if (misplaced(l)) {
      const net::Client* c = N->client(l.mac);
      about.push_back({"This fixed IP isn't in the subnet of " + N->network(l.networkId)->name + ", so it isn't used.", acc(pal::warn)});
      if (c && c->online && !c->ip.empty()) about.push_back({"Current IP address: " + c->ip, col(pal::text3)});
    }
    tip(about);
  });
  if (hit >= 0)
    if (const auto about = viewFor(v[hit]->mac)) go(about->page, about->id);
}
/** How many addresses each network has left. */
void pools(const R& r) {
  std::vector<const net::Network*> v;
  for (const net::Network& w : N->networks)
    if (w.dhcp) v.push_back(&w);
  constexpr float kRow = 62;
  const float h = std::min(r.h, 40 + std::max<size_t>(1, v.size()) * kRow + 6);
  const R p{r.x, r.y, r.w, h}, room{r.x + 4, r.y + 36, r.w - 8, h - 42};
  panel(p, "ADDRESS POOLS", pal::cyan, g_net.empty() ? "Click to filter" : "");
  if (!g_net.empty() && closed(p.r(), p.y)) g_net.clear(), dirty(2);
  if (v.empty()) return empty(room, "No DHCP servers", "");
  pushClip(room);
  float y = room.y - scroll(g_poolScroll, room, v.size() * kRow);
  for (const net::Network* w : v) {
    const R row{r.x + 8, y, r.w - 16, kRow - 4};
    y += kRow;
    if (row.b() < room.y || row.y > room.b()) continue;
    const bool on = g_net == w->id;
    if (on) rfill(row, 7, acc(pal::cyan, 0.09f));
    if (hover(row)) rfill(row, 7, col(pal::row)), cursor(IDC_HAND);
    int held = 0, fixed = 0;
    for (const net::Lease& l : N->leases) held += l.networkId == w->id, fixed += l.networkId == w->id && l.fixed;
    networkTag(row.x + 8, row.y + 13, w, row.w - 130);
    const std::string s = w->pool > 0 && w->leases >= 0 ? withCommas(w->leases) + " of " + withCommas(w->pool) : N->told("leases") ? withCommas(held) : "";
    textC(row.r() - 8, row.y + 13, F_BODY, col(pal::text), s, 2);
    if (w->pool > 0 && w->leases >= 0) {
      const float part = static_cast<float>(w->leases) / w->pool;
      bar({row.x + 8, row.y + 27, row.w - 16, 5}, part, part > 0.9f ? acc(pal::warn) : acc(hueOf(w)));
    }
    const std::string range = w->dhcpFrom.empty() || w->dhcpTo.empty() ? w->subnet : w->dhcpFrom + " to " + w->dhcpTo;
    textC(row.x + 8, row.y + 44, F_SMALL, col(pal::dim), fit(F_SMALL, range, row.w - 16 - (fixed ? 70 : 0)));
    if (fixed) textC(row.r() - 8, row.y + 44, F_SMALL, col(pal::dim), std::to_string(fixed) + " fixed", 2);
    if (clicked(row)) g_net = on ? "" : w->id, g_table.scroll = {}, g_side = false, dirty(2);
  }
  popClip();
}

// ---- policy-based routes -------------------------------------------------------------------------------------------
std::string outOf(const std::string& id);
std::string sourceOf(const net::Detour& d) {
  if (d.everyone) return "All Clients";
  std::vector<std::string> v;
  for (const std::string& id : d.networks) v.push_back(N->network(id) ? N->network(id)->name : "Unknown Network");
  for (const std::string& mac : d.clients) v.push_back(nameFor(mac));
  return v.empty() ? "None" : fc::listOf(v);
}
std::string aimOf(const net::Detour& d) {
  std::vector<std::string> v = d.values;
  if (d.what == net::Detour::Regions)
    for (std::string& s : v) s = net::countryName(s);
  return d.what == net::Detour::All ? "All Traffic" : v.empty() ? "None" : fc::listOf(v);
}
/** Which traffic leaves over another connection than the rest, with a switch for each. */
float detours(const R& at, float most, bool draw) {
  constexpr float kRow = 28;
  static Table t{0, false, {}, {}, {}};
  const auto& v = N->detours;
  const float h = std::min(most, 34 + 24 + v.size() * kRow + 10);
  if (!draw) return h;
  const R r{at.x, at.y, at.w, h};
  panel(r, "POLICY-BASED ROUTES", pal::violet, "Evaluated before the routing table");
  t.fixed = true, t.sort = -1;
  const bool wide = r.w > 760;
  t.cols = {{"Name", 24}, {"Source", 20}, {"Destination", 26}, {"Interface", 17}};
  if (wide) t.cols.push_back({"Kill Switch", 12});
  t.cols.push_back({"", 9});
  t.head({r.x + 8, r.y + 33, r.w - 24, 24});
  t.rows({r.x + 8, r.y + 58, r.w - 12, h - 64}, static_cast<int>(v.size()), kRow, -1, [&](int i, const R& row0, bool hov) {
    const net::Detour& d = v[i];
    const R row{row0.x, row0.y, row0.w - 12, row0.h};
    const Color ink = col(d.on ? pal::text3 : pal::dim);
    const std::string out = outOf(d.link);
    t.put(row, 0, d.name.empty() ? "Unnamed" : d.name, col(d.on ? pal::text : pal::dim));
    t.put(row, 1, sourceOf(d), ink);
    t.put(row, 2, aimOf(d), ink);
    t.put(row, 3, out.empty() ? "Unknown" : out, ink);
    if (wide) t.put(row, 4, d.strict ? "On" : "Off", ink);
    const net::Change c = net::switching(d, !d.on);
    const std::string no = net::barred(*N, c);
    const float right = row.r() - 6;
    if (toggle(right, row.cy(), d.on, no.empty())) ask(c);
    if (!no.empty() && hover({right - 36, row.y, 40, row.h})) return tip(no);
    if (hov && in.mx < right - 44)
      tip({{d.name + (d.on ? "" : " (disabled)"), col(pal::text), F_SMALLB}, {sourceOf(d) + ": " + aimOf(d), col(pal::text3)}, {"Over " + (out.empty() ? "an unknown connection" : out), col(pal::text3)}, {d.strict ? "Kill switch: without that connection, this traffic is blocked." : "Without that connection, this traffic uses the default route.", col(pal::dim)}});
  });
  return h;
}

// ---- routes ------------------------------------------------------------------------------------------------------
enum RCol { To, Kind, Via, Out, Distance, In, Note };
const Column kRoutes[] = {{"Destination", 20}, {"Type", 15}, {"Next Hop", 17}, {"Interface", 17}, {"Distance", 10, 2}, {"Table", 15}, {"Description", 24}};
Table g_routes{0, false, {}, {}, {}};

std::string kindOf(const net::Route& r) {
  static const std::map<std::string, std::string> names = {{"Kernel", "Connected"}, {"Static", "Static"}, {"PBR", "Policy-Based"}, {"DHCP", "DHCP"}, {"RA", "Router Advertisement"}, {"BGP", "BGP"}, {"OSPF", "OSPF"}};
  const auto it = names.find(r.kind);
  return it == names.end() ? r.kind : it->second;
}
/** The name of the network or connection behind an id. */
std::string outOf(const std::string& id) {
  if (const net::Network* w = N->network(id)) return w->name;
  const auto it = N->links.find(id);
  return it == N->links.end() ? "" : it->second;
}
std::string viaOf(const net::Route& r) { return r.drop ? "Dropped" : r.hops.empty() ? "" : r.hops[0].via.empty() ? "Directly connected" : r.hops[0].via; }
/** The console keeps a table for each internet connection under a name of its own making. */
std::string tableOf(const net::Route& r) {
  if (r.table.empty()) return "Main";
  if (r.table.size() < 30) return r.table;
  return r.hops.empty() || outOf(r.hops[0].out).empty() ? "Separate" : outOf(r.hops[0].out);
}
std::string noteOf(const net::Route& r) { return !r.note.empty() ? r.note : r.drop && r.kind == "PBR" ? "Kill switch of a policy-based route" : r.to == "0.0.0.0/0" || r.to == "::/0" ? "Default route" : ""; }
void routes(const R& r) {
  std::vector<const net::Route*> v;
  for (const net::Route& x : N->routes) v.push_back(&x);
  panel(r, "ROUTING TABLE", pal::cyan, N->told("routes") ? fc::plural(static_cast<long long>(v.size()), "route", "routes") : "");
  exportButton(r.r() - 10, r.y + 18, "routes", [&] {
    Rows o = {{"Destination", "Type", "Next Hop", "Interface", "In Use", "Distance", "Weight", "Table", "Description"}};
    for (const net::Route* x : v)
      for (size_t i = 0; i < std::max<size_t>(1, x->hops.size()); i++) {
        const net::Route::Hop h = i < x->hops.size() ? x->hops[i] : net::Route::Hop{};
        o.push_back({x->to, kindOf(*x), x->drop ? "Dropped" : h.via, outOf(h.out), h.used ? "Yes" : "No", x->distance < 0 ? "" : std::to_string(x->distance), h.weight ? std::to_string(h.weight) : "", tableOf(*x), noteOf(*x)});
      }
    return o;
  });
  std::vector<int> cols = {To, Kind, Via, Out};
  if (r.w > 760) cols.push_back(Distance);
  if (r.w > 640) cols.push_back(In);
  if (r.w > 900) cols.push_back(Note);
  static int by = To;
  static bool desc = false;
  Table& t = g_routes;
  t.cols.clear(), t.sort = -1, t.desc = desc;
  for (size_t i = 0; i < cols.size(); i++) {
    t.cols.push_back(kRoutes[cols[i]]);
    if (cols[i] == by) t.sort = static_cast<int>(i);
  }
  if (t.head({r.x + 8, r.y + 33, r.w - 24, 24})) by = cols[t.sort], desc = t.desc, dirty(2);
  const R body{r.x + 8, r.y + 59, r.w - 12, r.h - 65};
  if (untold(body, "routes", "routes")) return;
  if (v.empty()) return empty(body, "No routes", "");
  std::stable_sort(v.begin(), v.end(), [](const net::Route* a, const net::Route* b) {
    auto out = [](const net::Route* x) { return x->hops.empty() ? std::string() : outOf(x->hops[0].out); };
    const int c = by == To ? compareText(a->to, b->to) : by == Kind ? compareText(kindOf(*a), kindOf(*b)) : by == Via ? compareText(viaOf(*a), viaOf(*b)) : by == Out ? compareText(out(a), out(b)) : by == Distance ? cmp(a->distance, b->distance) : by == In ? compareText(tableOf(*a), tableOf(*b)) : compareText(noteOf(*a), noteOf(*b));
    return desc ? c > 0 : c < 0;
  });
  t.rows(body, static_cast<int>(v.size()), 25, -1, [&](int i, const R& row0, bool hov) {
    const net::Route& x = *v[i];
    const R row{row0.x, row0.y, row0.w - 12, row0.h};
    const Color ink = col(pal::text3);
    for (size_t k = 0; k < cols.size(); k++) {
      const int n = static_cast<int>(k);
      const R b = t.cell(row, n);
      switch (cols[k]) {
        case To: t.put(row, n, x.to, col(pal::text)); break;
        case Kind: t.put(row, n, kindOf(x), ink); break;
        case Via: t.put(row, n, viaOf(x) + (x.hops.size() > 1 ? " and " + std::to_string(x.hops.size() - 1) + " more" : ""), x.drop ? acc(pal::warn) : col(x.hops.empty() || x.hops[0].via.empty() ? pal::dim : pal::text3)); break;
        case Out:
          if (x.hops.empty()) break;
          if (const net::Network* w = N->network(x.hops[0].out)) networkTag(b.x + 8, b.cy(), w, b.w - 12);
          else if (const std::string s = outOf(x.hops[0].out); !s.empty()) icon(I_GLOBE, b.x + 6, b.cy() - 6, 12, col(pal::soft), 1.3f), textC(b.x + 23, b.cy(), F_BODY, ink, fit(F_BODY, s, b.w - 28));
          break;
        case Distance:
          if (x.distance >= 0) t.put(row, n, std::to_string(x.distance), ink);
          break;
        case In: t.put(row, n, tableOf(x), ink); break;
        case Note: t.put(row, n, noteOf(x), col(pal::dim)); break;
      }
    }
    if (!hov) return;
    std::vector<TipLine> l = {{x.to, col(pal::text), F_SMALLB}};
    for (const net::Route::Hop& h : x.hops) {
      const std::string out = outOf(h.out);
      if (!out.empty() || !h.via.empty()) l.push_back({(h.via.empty() ? "" : "Through " + h.via) + (out.empty() ? "" : (h.via.empty() ? "On " : " on ") + out) + (h.used ? "" : " (not in use)"), col(pal::text3)});
    }
    if (const std::string s = noteOf(x); !s.empty()) l.push_back({s, col(pal::text3)});
    if (!x.table.empty()) l.push_back({"Only for traffic that a policy or a rule sends to this table.", col(pal::dim)});
    tip(l);
  });
}
}  // namespace

void leasesView(const R& a) {
  live->want("leases", 30);
  if (!g_net.empty() && !N->network(g_net)) g_net.clear();
  R left = a;
  if (a.w < 900) {
    const std::vector<std::string> tabs = {"Leases", "Address Pools"};
    const float w = segmentedW(tabs);
    if (const int hit = segmented(a.r() - w, a.y, tabs, g_side); hit >= 0) g_side = hit != 0;
    left = {a.x, a.y + 34, a.w, a.h - 34};
    return g_side ? pools(left) : leases(left);
  }
  const float sw = a.w > 1900 ? 420.f : 352.f;
  left.w = a.w - sw - kGap;
  pools({left.r() + kGap, a.y, sw, a.h});
  leases(left);
}
void routesView(const R& a) {
  live->want("routes", 60), live->want("detours", 60);
  const float h = N->detours.empty() ? 0 : detours(a, std::max(120.f, a.h * 0.4f), true) + kGap;
  routes({a.x, a.y + h, a.w, a.h - h});
}

}  // namespace app
