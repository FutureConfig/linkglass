// Who can reach what: the zones against each other, the policies between two of them, and a connection to try.
#include "../app.h"

namespace app {

namespace {
using net::End;
using net::Policy;
using net::Reach;
using net::Trial;

int g_list = 0;            // the policies of the pair, or all of the owner's
bool g_side = false;       // in a narrow window: trying instead of the rules
std::string g_policy;      // the one that is picked
std::string g_forward;     // or a port forward
bool g_reveal = false;     // it was picked on another page: the list goes to it
End g_from, g_to;
int g_proto = 0;           // TCP, UDP, ping
TextField g_port;
Table g_table, g_mine;
Scroll g_rightScroll, g_leftScroll;
const std::vector<std::string> kProtos = {"TCP", "UDP", "Ping"};

std::vector<const net::Zone*> zones() {
  std::vector<const net::Zone*> v;
  for (const net::Zone& z : N->zones) v.push_back(&z);
  auto rank = [](const net::Zone* z) { return z->key == "external" ? 0 : z->key == "gateway" ? 9 : z->networks.empty() ? 5 : 1; };
  std::stable_sort(v.begin(), v.end(), [&](const net::Zone* a, const net::Zone* b) { return rank(a) < rank(b); });
  return v;
}
uint32_t reachColor(Reach r) { return r == Reach::All ? pal::green : r == Reach::Some ? pal::cyan : r == Reach::Nothing ? pal::badText : pal::dim; }
const char* reachWord(Reach r) { return r == Reach::All ? "Allow" : r == Reach::Some ? "Partial" : r == Reach::Nothing ? "Block" : ""; }
uint32_t actionColor(const std::string& a) { return a == "ALLOW" ? pal::green : pal::badText; }
std::string actionWord(const std::string& a) { return a == "ALLOW" ? "Allow" : a == "REJECT" ? "Reject" : "Block"; }
int mineBetween(const std::string& a, const std::string& b) {
  int n = 0;
  for (const Policy& p : N->policies) n += !p.builtin && p.from.zoneId == a && p.to.zoneId == b;
  return n;
}
/** A port forward by its id. Those that a program has asked for have none. */
std::string keyOf(const net::Forward& f) { return f.id.empty() ? f.proto + " " + f.port + " " + f.to : f.id; }
const net::Forward* forwardOf(const std::string& key) {
  for (const net::Forward& f : N->forwards)
    if (keyOf(f) == key) return &f;
  return nullptr;
}
void pickForward(const net::Forward& f);
/** The two zones that are picked: the page's id is "from>to", or the id of a policy or a port forward. */
std::pair<std::string, std::string> pairOf() {
  const std::string& id = view().id;
  if (const size_t p = id.find('>'); p != std::string::npos) return {id.substr(0, p), id.substr(p + 1)};
  if (const Policy* p = N->policy(id)) {
    const std::pair on(p->from.zoneId, p->to.zoneId);
    g_policy = p->id, g_list = 0, g_reveal = true;
    pick(on.first + ">" + on.second);  // others can be picked from here
    return on;
  }
  if (const net::Forward* f = id.empty() ? nullptr : forwardOf(id)) {
    pick(""), g_side = true;
    pickForward(*f);
    if (!view().id.empty()) return pairOf();
  }
  const auto z = zones();
  if (z.size() < 2) return {};
  return {z[0]->id, z[1]->id};
}
void pickPair(const std::string& a, const std::string& b) {
  g_policy.clear();
  g_table.scroll = {};
  g_list = 0;
  pick(a + ">" + b);
}
/** The picked pair follows the connection that is tried. */
void follow() {
  End a = g_from, b = g_to;
  if (net::resolve(*N, a) && net::resolve(*N, b) && a.zoneId != b.zoneId) pickPair(a.zoneId, b.zoneId);
}
void tryForward(const net::Forward& f) {
  g_from = {End::Internet, ""};
  g_to = {End::Address, f.to};
  g_proto = f.proto == "udp" ? 1 : 0;
  g_port.set(std::to_string(atoi(f.port.c_str())));
  follow();
}
/** Shows it, and what the firewall says about somebody who comes in through it. */
void pickForward(const net::Forward& f) {
  tryForward(f);
  g_policy.clear(), g_forward = keyOf(f), g_rightScroll = {}, dirty(2);
}

// ---- the zones against each other -----------------------------------------------------------------------------
float gridHigh(size_t n, float row) { return 34 + 26 + n * row + 10; }
void grid(const R& r, const std::vector<const net::Zone*>& z, const std::pair<std::string, std::string>& on) {
  card(r, 12, col(pal::panel), col(pal::border));
  const float tw = text(r.x + 16, r.y + 10, F_CAPS, acc(pal::cyan), "ZONE MATRIX");
  text(r.x + 25 + tw, r.y + 10, F_SMALL, col(pal::dim), fit(F_SMALL, "Sources on the left, destinations across the top. Numbers count custom policies.", r.w - tw - 41));
  const float head = std::clamp(r.w * 0.13f, 74.f, 120.f), w = (r.w - 24 - head) / z.size(), top = r.y + 60, h = (r.b() - 10 - top) / z.size();
  int hovRow = -1, hovCol = -1;
  for (size_t i = 0; i < z.size(); i++)
    for (size_t k = 0; k < z.size(); k++)
      if (hover({r.x + 12 + head + k * w, top + i * h, w, h})) hovRow = static_cast<int>(i), hovCol = static_cast<int>(k);
  textC(r.x + 16, r.y + 46, F_SMALL, col(pal::dim), "Source");
  for (size_t k = 0; k < z.size(); k++) {
    const bool lit = z[k]->id == on.second || hovCol == static_cast<int>(k);
    textC(r.x + 12 + head + (k + 0.5f) * w, r.y + 46, F_SMALLB, col(lit ? pal::text : pal::dim), fit(F_SMALLB, zoneName(*N, z[k]->id), w - 6), 1);
  }
  for (size_t i = 0; i < z.size(); i++) {
    const float y = top + i * h;
    const bool lit = z[i]->id == on.first || hovRow == static_cast<int>(i);
    textC(r.x + 16, y + h / 2, F_BOLD, col(lit ? pal::text : pal::text3), fit(F_BOLD, zoneName(*N, z[i]->id), head - 8));
    for (size_t k = 0; k < z.size(); k++) {
      const R c{r.x + 12 + head + k * w + 3, y + 3, w - 6, h - 6};
      const Reach a = net::reach(*N, z[i]->id, z[k]->id);
      const bool picked = z[i]->id == on.first && z[k]->id == on.second, hov = hover(c);
      if (a == Reach::Never) {
        rstroke(c, 7, col(0xFFFFFF, 0.03f));
        continue;
      }
      const uint32_t color = reachColor(a);
      if (picked) halo(c, 7, 9, acc(pal::cyan, 0.3f + 0.2f * glow()));
      rfill(c, 7, col(pal::panel));
      rfill(c, 7, acc(color, picked ? 0.22f : hov ? 0.18f : a == Reach::Nothing ? 0.06f : 0.10f));
      if (picked) rstroke(c, 7, acc(pal::cyan, 1, 0.4f), 1.8f);
      else rstroke(c, 7, acc(color, hov ? 0.6f : 0.24f));
      const int mine = mineBetween(z[i]->id, z[k]->id);
      const std::string word = reachWord(a), num = mine ? std::to_string(mine) : "";
      const float ww = textW(F_BODY, word), nw = mine ? textW(F_KEY, num) + 11 : 0, x = c.cx() - (ww + (mine ? nw + 6 : 0)) / 2;
      textC(x, c.cy(), F_BODY, a == Reach::Nothing ? col(color) : acc(color), word);
      if (mine) {
        const R b{x + ww + 6, c.cy() - 7.5f, nw, 15};
        rfill(b, 7.5f, col(0xFFFFFF, 0.11f));
        textC(b.cx(), b.cy(), F_KEY, col(pal::text), num, 1);
      }
      if (hov) {
        const auto v = net::between(*N, z[i]->id, z[k]->id);
        cursor(IDC_HAND);
        tip({{zoneName(*N, z[i]->id) + " to " + zoneName(*N, z[k]->id), col(pal::text), F_SMALLB},
             {a == Reach::All ? "All traffic allowed" : a == Reach::Nothing ? "Blocked, except return traffic" : "Some traffic allowed", acc(color)},
             {mine ? std::to_string(mine) + (mine == 1 ? " custom policy, " : " custom policies, ") + std::to_string(v.size() - mine) + " built-in" : fc::plural(static_cast<long long>(v.size()), "built-in policy", "built-in policies"), col(pal::dim)}});
      }
      if (clicked(c)) pickPair(z[i]->id, z[k]->id);
    }
  }
}

// ---- the policies of a pair --------------------------------------------------------------------------------------
enum class Show : uint8_t { Either, Pair, Mine };  // either: with a switch
/** Why no policy can be added for two zones, or nothing. */
std::string noNewPolicy(const std::pair<std::string, std::string>& on) {
  Policy p;
  p.from.zoneId = on.first, p.to.zoneId = on.second;
  return net::barred(*N, net::editing(p));
}
/** Who one end of a policy is about, in full. */
std::string endText(const net::Match& m) {
  std::vector<std::string> v;
  const auto count = static_cast<long long>(m.values.size());
  if (m.what == net::Match::Apps) return fc::plural(count, "app", "apps");  // the console tells only their numbers
  if (m.what == net::Match::AppKinds) return fc::plural(count, "app category", "app categories");
  for (const std::string& s : m.values) {
    const net::Client* c = m.what == net::Match::Clients || m.what == net::Match::Macs ? N->client(fc::lower(s)) : nullptr;
    const net::Network* w = m.what == net::Match::Networks ? N->network(s) : nullptr;
    v.push_back(c ? nameOf(*c) : w ? w->name : m.what == net::Match::Regions ? countryName(s) : s);
  }
  return (m.not_ ? "All except " : "") + fc::listOf(v);
}
Rows policyRows(const std::vector<const Policy*>& v, const std::vector<bool>& dead) {
  Rows o = {{"Name", "Status", "Action", "Source Zone", "Source", "Destination Zone", "Destination", "Match", "IP Version", "Schedule", "Hits", "Last Hit", "Type", "Syslog Logging", "Flow Logging", "Description"}};
  for (size_t i = 0; i < v.size(); i++) {
    const Policy& p = *v[i];
    o.push_back({p.name, !p.on ? "Disabled" : dead[i] ? "Shadowed" : "Enabled", actionWord(p.action), zoneName(*N, p.from.zoneId), p.from.what == net::Match::Any ? "Any" : endText(p.from), zoneName(*N, p.to.zoneId), p.to.what == net::Match::Any ? "Any" : endText(p.to), net::describe(*N, p), p.ip == "BOTH" ? "Both" : p.ip == "IPV6" ? "IPv6" : "IPv4", p.schedule, p.hits >= 0 ? std::to_string(p.hits) : "", stamp(p.hits ? p.lastHit : 0), p.builtin ? "Built-in" : "Custom", p.log ? "On" : "Off", p.canReport ? p.reports ? "On" : "Off" : "", p.note});
  }
  return o;
}
void policies(const R& r, const std::pair<std::string, std::string>& on, Show show = Show::Either) {
  card(r, 12, col(pal::panel), col(pal::border));
  const std::vector<Tool> add = {{"Add", [on] { editPolicy(nullptr, on.first, on.second); }, noNewPolicy(on)}};
  float sw = 38 + (r.r() - tools(r.r(), 0, add, false));  // the buttons at the end
  if (show == Show::Either) {
    const std::vector<std::string> names = {"Selected Zones", "All Custom"};
    sw += segmentedW(names) + 8;
    const int hit = segmented(r.r() - sw, r.y + 5, names, g_list);
    if (hit >= 0) g_list = hit, g_table.scroll = {}, dirty(2);
  }
  const bool mine = show == Show::Mine || (show == Show::Either && g_list);
  const std::string title = mine ? "CUSTOM POLICIES" : fc::upper(zoneName(*N, on.first)) + " TO " + fc::upper(zoneName(*N, on.second));
  const float tw = text(r.x + 16, r.y + 10, F_CAPS, acc(pal::blue), fit(F_CAPS, title, r.w - sw - 50));
  if (r.w - sw - tw > 200) text(r.x + 25 + tw, r.y + 10, F_SMALL, col(pal::dim), fit(F_SMALL, mine ? "Click a policy to select its zones." : "Evaluated from the top. The first match applies.", r.w - sw - tw - 60));

  std::vector<const Policy*> v;
  if (mine) {
    for (const Policy& p : N->policies)
      if (!p.builtin) v.push_back(&p);
  } else {
    v = net::between(*N, on.first, on.second);
  }
  const std::vector<bool> dead = mine ? std::vector<bool>(v.size()) : net::neverRead(v);
  if (!v.empty()) exportButton(r.r() - 10, r.y + 18, mine ? "custom policies" : "policies " + zoneName(*N, on.first) + " to " + zoneName(*N, on.second), [&] { return policyRows(v, dead); });
  tools(r.r() - 38, r.y + 8, add);

  Table& t = show == Show::Mine ? g_mine : g_table;
  t.sort = -1;
  if (mine) t.cols = {{"Zones", 24}, {"Policy", 28}, {"Match", 26}, {"Action", 10}, {"Hits", 12, 2}};
  else t.cols = {{"", 5}, {"Policy", 33}, {"Match", 35}, {"Action", 12}, {"Hits", 15, 2}};
  t.head({r.x + 8, r.y + 34, r.w - 24, 24});
  t.sort = -1;
  const R list{r.x + 8, r.y + 59, r.w - 12, r.h - 66};
  if (v.empty()) {
    if (untold(list, "policies", "policies")) return;
    if (mine) return empty(list, "No custom policies", "Only the built-in policies apply.");
    const Reach a = net::reach(*N, on.first, on.second);
    return empty(list, a == Reach::Never ? "No policies" : std::string("No policies. Default action: ") + reachWord(a), "");
  }
  const bool fallback = !mine && std::none_of(v.begin(), v.end(), [](const Policy* p) { return net::catchesAll(*p); });
  const int picked = [&] {
    for (size_t i = 0; i < v.size(); i++)
      if (v[i]->id == g_policy) return static_cast<int>(i);
    return -1;
  }();
  if (g_reveal && show != Show::Mine) {
    g_reveal = false;
    if (picked >= 0) scrollTo(t.scroll, picked * 25.f, 29, list.h);
  }
  const int rows = static_cast<int>(v.size()) + fallback;
  const int row = t.rows(list, rows, 25, picked, [&](int i, const R& row0, bool hov) {
    const R w{row0.x, row0.y, row0.w - 12, row0.h};
    if (i >= static_cast<int>(v.size())) {
      const Reach a = net::reach(*N, on.first, on.second);
      t.put(w, 1, "Default", col(pal::dim));
      t.put(w, 2, "All other traffic", col(pal::dim));
      if (a == Reach::All || a == Reach::Nothing) t.put(w, 3, reachWord(a), fade(col(reachColor(a)), 0.7f));
      return;
    }
    const Policy& p = *v[i];
    const bool answers = !p.states.empty() && p.states.find("NEW") == std::string::npos, unread = dead[i], quiet = !p.on || answers || unread;
    if (mine) t.put(w, 0, zoneName(*N, p.from.zoneId) + " to " + zoneName(*N, p.to.zoneId), col(pal::text3));
    else t.put(w, 0, std::to_string(i + 1), col(pal::soft));
    const R b = t.cell(w, 1);
    const std::string tag = !p.on ? "Disabled" : unread ? "Shadowed" : "";
    const float gw = tag.empty() ? 0 : textW(F_NOTE, tag) + 8, nw = textC(b.x + 8, b.cy(), p.builtin ? F_BODY : F_BOLD, i == picked ? acc(pal::cyan) : col(quiet ? pal::dim : p.builtin ? pal::text3 : pal::text), fit(p.builtin ? F_BODY : F_BOLD, p.name.empty() ? "Unnamed" : p.name, b.w - 14 - gw));
    if (!tag.empty()) textC(b.x + 16 + nw, b.cy(), F_NOTE, col(pal::soft), tag);
    t.put(w, 2, net::describe(*N, p), col(quiet ? pal::dim : pal::text3));
    t.put(w, 3, actionWord(p.action), quiet ? fade(col(actionColor(p.action)), 0.6f) : p.action == "ALLOW" ? acc(actionColor(p.action)) : col(actionColor(p.action)));
    if (p.hits >= 0) t.put(w, 4, withCommas(p.hits), col(p.hits && !quiet ? pal::text3 : pal::dim));
    if (hov) {
      std::vector<TipLine> l = {{p.name.empty() ? "Unnamed" : p.name, col(pal::text), F_SMALLB}, {actionWord(p.action) + ": " + net::describe(*N, p), col(pal::text3)}};
      if (p.lastHit > 0 && p.hits) l.push_back({"Last hit " + fc::agoOf(p.lastHit), col(pal::dim)});
      if (unread) l.push_back({"Earlier policies already match all of this traffic", col(pal::warn)});
      tip(l);
    }
  });
  // From the list of everything, the grid and the pair follow. The keys belong to the pair when both are there.
  auto take = [&](const Policy& p) {
    if (show == Show::Mine) pickPair(p.from.zoneId, p.to.zoneId);
    else if (mine) pick(p.from.zoneId + ">" + p.to.zoneId);
    g_policy = p.id, dirty(2);
  };
  if (row >= 0 && row < static_cast<int>(v.size())) {
    if (v[row]->id == g_policy) g_policy.clear(), dirty(2);
    else take(*v[row]);
  }
  if (show == Show::Mine) return;
  if (const int to = t.keys(list, static_cast<int>(v.size()), 25, picked); to >= 0) take(*v[to]);
}

// ---- trying a connection ------------------------------------------------------------------------------------------
std::string endName(End e) {
  if (e.kind == End::Client && e.id.empty()) return "Select";
  net::resolve(*N, e);
  return e.name.empty() ? e.id : e.name;
}
const char* endIcon(End e) {
  net::resolve(*N, e);
  if (e.kind == End::Internet) return I_GLOBE;
  if (e.kind == End::Gateway) return I_GATEWAY;
  const net::Client* c = N->client(e.mac);
  return c ? c->wired ? I_CABLE : I_WIFI : I_GLOBE;
}
std::vector<Choice> ends(const std::string& typed) {
  std::vector<Choice> v;
  const std::string q = fc::lower(typed);
  auto fits = [&](const std::string& s) { return q.empty() || fc::lower(s).find(q) != std::string::npos; };
  if (fits("internet anywhere")) v.push_back({"internet", "Internet", "Any external address", I_GLOBE, acc(pal::down)});
  if (fits("gateway " + (N->gateway() ? N->gateway()->name : ""))) v.push_back({"gateway", N->gateway() ? N->gateway()->name : "Gateway", "This gateway", I_GATEWAY, acc(pal::cyan)});
  std::vector<const net::Client*> c;
  for (const net::Client& x : N->clients)
    if (fits(nameOf(x) + " " + x.ip + " " + x.host + " " + (N->network(x.networkId) ? N->network(x.networkId)->name : ""))) c.push_back(&x);
  std::sort(c.begin(), c.end(), [](const net::Client* a, const net::Client* b) { return a->online != b->online ? a->online : compareText(nameOf(*a), nameOf(*b)) < 0; });
  for (const net::Client* x : c) {
    const net::Network* w = N->network(x->networkId);
    v.push_back({x->mac, nameOf(*x), (w ? w->name + "  " : "") + x->ip, x->wired ? I_CABLE : I_WIFI, x->online ? acc(hueOf(w)) : col(pal::faint)});
  }
  End e{End::Address, typed};
  if (typed.find('.') != std::string::npos && net::resolve(*N, e) && e.kind == End::Address) v.insert(v.begin(), {"ip " + typed, typed, zoneName(*N, e.zoneId), I_GLOBE, acc(pal::up)});
  return v;
}
End endOf(const std::string& key) {
  if (key == "internet") return {End::Internet, ""};
  if (key == "gateway") return {End::Gateway, ""};
  if (fc::startsWith(key, "ip ")) return {End::Address, key.substr(3)};
  return {End::Client, key};
}
void endField(const R& r, const char* label, End& e, bool source) {
  text(r.x, r.y, F_SMALL, col(pal::dim), label);
  const R f{r.x, r.y + 19, r.w, 32};
  const bool hov = hover(f);
  rfill(f, 7, col(pal::field));
  rstroke(f, 7, col(hov ? pal::borderHover : pal::edge));
  icon(endIcon(e), f.x + 9, f.cy() - 7, 14, col(pal::soft), 1.4f);
  textC(f.x + 30, f.cy(), F_BODY, col(pal::text), fit(F_BODY, endName(e), f.w - 52));
  icon("M4.5 6.500l3.500 3.500 3.500-3.500", f.r() - 20, f.cy() - 7, 14, col(pal::soft), 1.4f);
  if (hov) cursor(IDC_HAND);
  if (clicked(f)) choose(f, "Name or IP address", ends, [source](const std::string& key) {
    (source ? g_from : g_to) = endOf(key);
    follow();
  });
}
void flow(const R& r, const Trial& t) {
  const bool ok = t.answer == Trial::Allowed, direct = t.answer == Trial::Direct, stopped = t.answer == Trial::Blocked;
  const uint32_t hue = ok ? pal::green : direct ? pal::cyan : stopped ? pal::bad : pal::warn;
  const float a = r.x + 24, b = r.r() - 24, m = r.cx(), y = r.y + 26, half = 19;
  auto node = [&](float x, const char* ico, const Color& c, bool lit) {
    if (lit && glow() > 0) halo({x - 15, y - 15, 30, 30}, 15, 7, fade(c, 0.25f * glow()));
    circle(x, y, 15, col(pal::sel));
    ring(x, y, 15, lit ? c : col(0x3A4560), 1.7f);
    icon(ico, x - 8, y - 8, 16, lit ? c : col(pal::soft), 1.4f);
  };
  line(a + 15, y, direct ? b - 15 : m - half, y, acc(pal::cyan, 0.45f), 2.2f);
  if (!direct) {
    if (ok) line(m + half, y, b - 15, y, acc(pal::green, 0.5f), 2.2f);
    else
      for (float x = m + half + 4; x < b - 18; x += 9) line(x, y, x + 3, y, col(pal::dim, 0.4f), 2.2f);
  }
  if (!reducedMotion() && t.answer != Trial::Unknown) {
    Dyn d;
    moving();
    const float end = stopped ? m - half : b - 15;
    for (int i = 0; i < 8; i++) {
      const float u = static_cast<float>(std::fmod(now() * 0.42 + i / 8.0, 1.0)), x = a + 15 + u * (end - a - 15), last = stopped ? std::clamp((u - 0.8f) / 0.2f, 0.f, 1.f) : 0;
      if (!stopped && !direct && std::fabs(x - m) < half) continue;
      const uint32_t c = ok && x > m ? pal::green : last > 0.35f ? pal::bad : pal::cyan;
      if (glow() > 0) circle(x, y, 5, acc(c, 0.2f * glow() * (1 - last * 0.6f)));
      circle(x, y, 2.2f, acc(c, 1 - last * 0.7f, 0.6f));
    }
  }
  node(a, endIcon(g_from), acc(pal::cyan), true);
  node(b, endIcon(g_to), acc(direct ? pal::cyan : pal::green), ok || direct);
  if (!direct) {
    const std::vector<Pt> p = {{m, y - 18}, {m + 14, y - 12}, {m + 14, y + 1}, {m + 12, y + 8}, {m + 7, y + 14}, {m, y + 18}, {m - 7, y + 14}, {m - 12, y + 8}, {m - 14, y + 1}, {m - 14, y - 12}};
    std::vector<Pt> q = p;
    q.push_back(p[0]);
    if (glow() > 0) poly(q, acc(hue, 0.16f * glow()), 8);
    shape(p, col(0x10141D));
    shape(p, acc(hue, 0.18f));
    poly(q, acc(hue, 1, 0.35f), 1.7f);
    if (ok) poly({{m - 6, y}, {m - 1.5f, y + 5}, {m + 6.5f, y - 5}}, acc(hue, 1, 0.35f), 2.3f);
    else if (stopped) line(m - 5.5f, y - 5.5f, m + 5.5f, y + 5.5f, acc(hue, 1, 0.35f), 2.3f), line(m + 5.5f, y - 5.5f, m - 5.5f, y + 5.5f, acc(hue, 1, 0.35f), 2.3f);
    else textC(m, y, F_MED, acc(hue), "?", 1);
    text(m, y + 26, F_SMALL, col(pal::dim), "Gateway", 1);
  }
  const float room = direct ? r.w * 0.46f : r.w * 0.34f;
  text(r.x + 6, y + 26, F_SMALLB, col(pal::text2), fit(F_SMALLB, endName(g_from), room));
  text(r.r() - 6, y + 26, F_SMALLB, col(pal::text2), fit(F_SMALLB, endName(g_to), room), 2);
}
float trial(const R& at, float least, bool draw) {
  static Trial t;
  static std::string of;
  const int port = std::clamp(atoi(g_port.value().c_str()), 0, 65535);
  const std::string key_ = std::to_string(news) + "|" + std::to_string(g_from.kind) + g_from.id + "|" + std::to_string(g_to.kind) + g_to.id + "|" + std::to_string(g_proto) + "|" + std::to_string(port);
  if (key_ != of) {
    of = key_;
    t = net::tryConnection(*N, g_from, g_to, g_proto == 0 ? "tcp" : g_proto == 1 ? "udp" : "icmp", port);
    if (g_proto < 2 && !port) t = {}, t.verdict = "Enter a port.";
  }
  constexpr float kStep = 21;
  const float vh = para({0, 0, at.w - 32, 0}, F_BOLD, col(0), t.verdict, 20, false);
  // Long lists: the start is less interesting than what decided.
  const size_t shown = std::min<size_t>(t.steps.size(), 9), skipped = t.steps.size() - shown;
  const float h = std::max(least, 34 + 56 + 10 + 34 + 78 + vh + 8 + (skipped ? kStep : 0) + shown * kStep + (t.maybe ? 40 : 0) + 14);
  if (!draw) return at.y + h;
  const R r{at.x, at.y, at.w, h};
  const uint32_t hue = t.answer == Trial::Allowed ? pal::green : t.answer == Trial::Blocked ? pal::bad : t.answer == Trial::Direct ? pal::cyan : pal::border;
  card(r, 12, col(pal::panel), t.answer == Trial::Unknown ? col(pal::border) : acc(hue, 0.4f));
  const float tw = text(r.x + 16, r.y + 10, F_CAPS, acc(pal::cyan), "CONNECTION TEST");
  text(r.x + 25 + tw, r.y + 10, F_SMALL, col(pal::dim), fit(F_SMALL, "Simulated. No traffic is sent.", r.w - tw - 41));
  float y = r.y + 36;
  const float half = (r.w - 32 - 10) / 2;
  endField({r.x + 16, y, half, 52}, "Source", g_from, true);
  endField({r.x + 26 + half, y, half, 52}, "Destination", g_to, false);
  y += 62;
  const int hit = segmented(r.x + 16, y + 3, kProtos, g_proto);
  if (hit >= 0) g_proto = hit, dirty(2);
  if (g_proto < 2) {
    const float sx = r.x + 16 + segmentedW(kProtos) + 14, pw = textW(F_SMALL, "Port");
    textC(sx, y + 16, F_SMALL, col(pal::dim), "Port");
    if (textField(g_port, {sx + pw + 8, y, std::min(90.f, r.r() - 16 - sx - pw - 8), 32}, "443")) {
      std::erase_if(g_port.w, [](wchar_t c) { return c < '0' || c > '9'; });
      if (g_port.w.size() > 5) g_port.w.resize(5);
      g_port.caret = std::min(g_port.caret, g_port.w.size()), g_port.anchor = std::min(g_port.anchor, g_port.w.size());
      dirty(2);
    }
  }
  y += 44;
  flow({r.x + 10, y, r.w - 20, 62}, t);
  y += 76;
  para({r.x + 16, y, r.w - 32, vh}, F_BOLD, t.answer == Trial::Allowed ? acc(pal::green) : t.answer == Trial::Blocked ? col(pal::badText) : t.answer == Trial::Direct ? acc(pal::cyan) : col(pal::text2), t.verdict, 20);
  y += vh + 8;
  if (skipped) textC(r.x + 37, y + kStep / 2, F_BODY, col(pal::dim), fc::plural(static_cast<long long>(skipped), "earlier policy", "earlier policies") + " skipped"), y += kStep;
  for (size_t i = skipped; i < t.steps.size(); i++) {
    const Trial::Step& s = t.steps[i];
    const Color c = s.mark == 1 ? acc(pal::green) : s.mark == 2 ? col(pal::badText) : s.mark == 3 ? acc(pal::warn) : col(pal::dim);
    const float cy = y + kStep / 2, mx = r.x + 22;
    if (s.mark == 1) poly({{mx - 4, cy}, {mx - 1, cy + 3.4f}, {mx + 4.5f, cy - 3.4f}}, c, 1.8f);
    else if (s.mark == 2) line(mx - 3.5f, cy - 3.5f, mx + 3.5f, cy + 3.5f, c, 1.8f), line(mx + 3.5f, cy - 3.5f, mx - 3.5f, cy + 3.5f, c, 1.8f);
    else if (s.mark == 3) textC(mx, cy, F_BOLD, c, "?", 1);
    else circle(mx, cy, 1.6f, c);
    const float ew = textC(r.r() - 16, cy, F_SMALL, c, s.end, 2);
    const std::string line_ = fit(F_BODY, s.text, r.w - 62 - ew);
    if (s.policy.empty()) textC(r.x + 37, cy, F_BODY, col(s.mark ? pal::text : pal::dim), line_);
    else if (link(r.x + 37, cy - lineH(F_BODY) / 2, F_BODY, line_, col(s.mark ? pal::text : pal::dim))) follow(), g_policy = s.policy, dirty(2);
    y += kStep;
  }
  if (t.maybe) para({r.x + 16, y + 6, r.w - 32, 40}, F_SMALL, col(pal::dim), "A policy marked ? depends on a condition that can't be checked here, such as a matching list or a schedule.", 17);
  return at.y + h;
}

// ---- port forwards --------------------------------------------------------------------------------------------------
std::string protocolOf(const net::Forward& f) { return f.proto == "tcp_udp" ? "TCP/UDP" : fc::upper(f.proto); }
std::vector<Fact> forwardFacts(const net::Forward& f) {
  std::vector<Fact> v;
  v.push_back({"Protocol", protocolOf(f)});
  v.push_back({"Port", net::portsText(f.port)});
  if (const net::Client* c = net::clientAt(*N, f.to)) v.push_back({"Client", nameOf(*c), pal::text, View{Page::Clients, c->mac}});
  v.push_back({"Forward To", f.to, pal::text, std::nullopt, true});
  v.push_back({"Internal Port", net::portsText(f.toPort.empty() ? f.port : f.toPort)});
  v.push_back({"Source", f.listed ? "List of Addresses" : f.from.empty() || f.from == "any" ? "Any" : f.from});
  if (N->wans.size() > 1 && !f.wan.empty()) {
    std::string on = "All Interfaces";
    for (const net::Wan& w : N->wans)
      if (fc::lower(w.key) == f.wan) on = w.name;
    v.push_back({"Interface", on});
  }
  if (f.log) v.push_back({"Syslog Logging", "On"});
  if (f.bytes > 0) v.push_back({"Received", amount(f.bytes)});
  if (f.lease > 0) v.push_back({"Expires In", fc::spanOf(f.lease)});
  v.push_back({"Created By", f.upnp ? "UPnP" : "Admin"});
  if (!f.upnp) v.push_back(itemSwitch(f, f.on));
  return v;
}
float forwards(const R& at, float least, bool draw) {
  constexpr float kRow = 42;
  const auto& v = N->forwards;
  const float h = std::max(least, 36 + (v.empty() ? 64 : v.size() * kRow) + 10);
  if (!draw) return at.y + h;
  const R r{at.x, at.y, at.w, h};
  const float edge = r.r() - (v.empty() ? 12 : 38);
  const std::vector<Tool> add = {addTool(net::Forward{}, [] { editForward(nullptr); })};
  panel(r, "PORT FORWARDS", pal::orange, v.empty() ? "" : "Open to the internet", r.r() - tools(edge, 0, add, false));
  tools(edge, r.y + 8, add);
  if (!v.empty()) exportButton(r.r() - 10, r.y + 18, "port forwards", [&] {
    Rows o = {{"Name", "Status", "Protocol", "Port", "Source", "Forward IP", "Forward Port", "Client", "Created By", "Received (bytes)"}};
    for (const net::Forward& f : v) {
      const std::string who = net::whoHas(*N, f.to);
      o.push_back({f.name, f.on ? "Enabled" : "Disabled", protocolOf(f), f.port, f.from.empty() || f.from == "any" ? "Any" : f.from, f.to, f.toPort.empty() ? f.port : f.toPort, who == f.to ? "" : who, f.upnp ? "UPnP" : "Admin", plain(std::floor(f.bytes))});
    }
    return o;
  });
  if (v.empty()) {
    const R room{r.x, r.y + 30, r.w, r.h - 30};
    if (!untold(room, "forwards", "port forwards")) empty(room, "No port forwards", "");
    return at.y + h;
  }
  float y = r.y + 36;
  for (const net::Forward& f : v) {
    const R row{r.x + 8, y, r.w - 16, kRow};
    y += kRow;
    const bool hov = hover(row), on = keyOf(f) == g_forward;
    if (on) rfill(row, 6, acc(pal::cyan, 0.13f));
    else if (hov) rfill(row, 6, col(pal::row));
    if (hov) cursor(IDC_HAND);
    const std::string proto = protocolOf(f);
    const float w = text(r.r() - 16, row.y + 4, F_BODY, col(f.on ? pal::text2 : pal::dim), proto + " " + net::portsText(f.port), 2);
    text(r.x + 16, row.y + 4, F_BOLD, on ? acc(pal::cyan) : col(f.on ? pal::text : pal::dim), fit(F_BOLD, f.name.empty() ? "Unnamed" : f.name, r.w - w - 44));
    std::string about = "to " + net::whoHas(*N, f.to) + (f.toPort.empty() || f.toPort == f.port ? "" : ", port " + net::portsText(f.toPort));
    if (!f.on) about += ", disabled";
    else if (f.from != "any" && !f.from.empty()) about += ", source " + f.from;
    const float bw = f.bytes > 1e5 ? text(r.r() - 16, row.y + 22, F_SMALL, col(pal::dim), amount(f.bytes) + " received", 2) : 0;
    const float aw = text(r.x + 16, row.y + 22, F_SMALL, col(pal::dim), fit(F_SMALL, about, r.w - 44 - bw));
    if (f.upnp && r.w - aw - bw > 200) text(r.x + 24 + aw, row.y + 22, F_SMALL, acc(pal::warn), fit(F_SMALL, "Opened by UPnP", r.w - aw - bw - 52));
    if (hov) tip({{(f.name.empty() ? "Unnamed" : f.name) + (f.on ? "" : " (disabled)"), col(pal::text), F_SMALLB}, {proto + " " + net::portsText(f.port) + " " + about, col(pal::text3)}, {f.upnp ? "Opened by the device using UPnP" : "Created manually", col(f.upnp ? pal::warn : pal::dim)}});
    if (!clicked(row)) continue;
    if (on) g_forward.clear(), dirty(2);
    else pickForward(f);
  }
  return at.y + h;
}

void side(const R& r, bool withForwards) {
  const Policy* p = nullptr;
  for (const Policy& x : N->policies)
    if (x.id == g_policy) p = &x;
  if (const std::string id = justAdded(net::Forward{}); !id.empty()) g_forward = id, p = nullptr, g_policy.clear();
  if (p) g_forward.clear();  // one or the other
  const net::Forward* f = g_forward.empty() ? nullptr : forwardOf(g_forward);
  auto parts = [&](float y, bool draw) {
    const float top = y;
    if (p) y = factPanel({r.x, y, r.w, 0}, fc::upper(p->name.empty() ? "Policy" : p->name), pal::blue, "", policyFacts(*p), draw, "", policyTools(*p)) + kGap;
    if (f) y = factPanel({r.x, y, r.w, 0}, fc::upper(f->name.empty() ? "Port Forward" : f->name), pal::orange, "", forwardFacts(*f), draw, f->upnp ? "A program on this client opened the port with UPnP. Only that can change it." : "", f->upnp ? std::vector<Tool>() : itemTools(*f, [key = g_forward] {
      if (const net::Forward* one = forwardOf(key)) editForward(one);
    })) + kGap;
    return trial({r.x, y, r.w, 0}, withForwards || !draw ? 0 : r.h - (y - top), draw) + (withForwards ? kGap : 0);
  };
  const float top = parts(0, false), need = top + (withForwards ? forwards({0, 0, r.w, 0}, 0, false) : 0);
  const R room{r.x, r.y, r.w + 10, r.h};
  pushClip(room);
  const float off = scroll(g_rightScroll, room, need);
  const float y = parts(r.y - off, true);
  if (withForwards) forwards({r.x, y, r.w, 0}, std::max(0.f, r.h - top), true);
  popClip();
}
}  // namespace

std::vector<Fact> policyFacts(const net::Policy& p) {
  std::vector<Fact> f;
  f.push_back({"Action", actionWord(p.action), p.action == "ALLOW" ? pal::green : pal::badText});
  f.push_back({"Source Zone", zoneName(*N, p.from.zoneId), pal::text, std::nullopt});
  if (p.from.what != net::Match::Any) f.push_back({"Source", p.from.values.empty() ? "Matching list" : endText(p.from)});
  if (!p.from.macs.empty()) f.push_back({"Source MAC Address", fc::listOf(p.from.macs)});
  f.push_back({"Destination Zone", zoneName(*N, p.to.zoneId)});
  if (p.to.what != net::Match::Any) f.push_back({"Destination", p.to.values.empty() ? "Matching list" : endText(p.to)});
  f.push_back({"Match", net::describe(*N, p)});
  if (p.ip != "BOTH") f.push_back({"IP Version", p.ip == "IPV6" ? "IPv6" : "IPv4"});
  if (p.ipsec != net::Policy::Either) f.push_back({"IPsec", p.ipsec == net::Policy::Inside ? "IPsec Traffic Only" : "Non-IPsec Traffic Only"});
  if (!p.states.empty() || p.action != "ALLOW") f.push_back({"Connection State", net::statesText(p)});
  if (!p.schedule.empty()) f.push_back({"Schedule", p.schedule});
  if (p.hits >= 0) f.push_back({"Hits", withCommas(p.hits)});
  if (p.lastHit > 0 && p.hits) f.push_back({"Last Hit", fc::agoOf(p.lastHit)});
  if (!p.builtin && p.action == "ALLOW") f.push_back({"Auto Allow Return Traffic", p.answers ? "On" : "Off"});
  f.push_back({"Type", p.builtin ? "Built-in" : net::ours(p) ? "Created by Linkglass" : "Custom"});
  if (!p.note.empty() && p.note != net::kMade) f.push_back({"Description", p.note});
  auto set = [&](const char* name, bool on, net::Change::Kind k) {
    f.push_back({name, "", pal::text});
    f.back().change = net::Change{k, p.id, 0, !on};
  };
  set("Enabled", p.on, net::Change::Policy);
  set("Syslog Logging", p.log, net::Change::Logging);
  if (p.canReport) set("Flow Logging", p.reports, net::Change::Reporting);
  return f;
}

void firewallPage(const R& page) {
  int mine = 0;
  for (const Policy& p : N->policies) mine += !p.builtin;
  const R a = header(page, "Firewall", {counted("zones", N->zones.size(), "zone", "zones"), counted("policies", mine, "custom policy", "custom policies"), N->told("policies") ? std::to_string(N->policies.size() - mine) + " built-in" : "", counted("forwards", N->forwards.size(), "port forward", "port forwards")});
  const auto z = zones();
  if (z.size() < 2) {
    card(a, 12, col(pal::panel), col(pal::border));
    const bool failed = N->told("zones") || N->missing.count("zones");
    return empty(a, failed ? "This console doesn't provide firewall zones" : "Loading firewall policies", failed ? "Zone-based policies need UniFi Network 9 or later. This console may still use the older firewall rules." : "");
  }
  static bool started = false;
  if (!started) {  // something worth seeing to begin with: a forward, or this PC from outside
    started = true;
    const net::Forward* f = nullptr;
    for (const net::Forward& x : N->forwards)
      if (!f && x.on && !x.upnp) f = &x;
    const net::Client* pc = thisPc();
    g_from = {End::Internet, ""};
    if (f) g_to = {End::Address, f->to}, g_proto = f->proto == "udp", g_port.set(std::to_string(atoi(f->port.c_str())));
    else g_to = pc ? End{End::Client, pc->mac} : End{End::Gateway, ""}, g_port.set("443");
    // An address that belongs to a client is better known by its name.
    if (End e = g_to; net::resolve(*N, e) && e.kind == End::Client) g_to = {End::Client, e.mac};
  }
  if (const std::string id = policyMade(); !id.empty()) pick(id);
  const auto on = pairOf();
  const float sw = a.w > 1900 ? 420.f : 352.f;
  R left = a;
  if (a.w < 900) {
    const std::vector<std::string> tabs = {"Policies", N->policy(g_policy) ? "Details" : "Test and Forwards"};
    const float w = segmentedW(tabs);
    const int hit = segmented(a.r() - w, a.y, tabs, g_side);
    if (hit >= 0) g_side = hit != 0;
    left = {a.x, a.y + 34, a.w, a.h - 34};
    if (g_side) return side(left, true);
  } else {
    left.w = a.w - sw - kGap;
    side({a.r() - sw, a.y, sw, a.h}, left.w <= 1300 || mine);
  }
  if (left.w > 1300) {  // side by side when there is the width
    const float gw = std::round(left.w * 0.47f), gh = std::min(gridHigh(z.size(), 64), left.h - 160);
    grid({left.x, left.y, gw, gh}, z, on);
    const R f{left.x, left.y + gh + kGap, gw, left.h - gh - kGap};
    if (mine) {
      policies(f, on, Show::Mine);
    } else {
      pushClip(f);
      const float off = scroll(g_leftScroll, f, forwards({0, 0, f.w, 0}, 0, false));
      forwards({f.x, f.y - off, f.w, 0}, f.h, true);
      popClip();
    }
    policies({left.x + gw + kGap, left.y, left.w - gw - kGap, left.h}, on, Show::Pair);
    return;
  }
  const float gh = std::min(gridHigh(z.size(), std::clamp((left.h * 0.5f - 70) / z.size(), 33.f, 56.f)), left.h - 170);
  grid({left.x, left.y, left.w, gh}, z, on);
  policies({left.x, left.y + gh + kGap, left.w, left.h - gh - kGap}, on);
}

}  // namespace app
