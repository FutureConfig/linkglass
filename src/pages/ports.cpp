// Every port of every device in one table, how the switches keep their links free of loops, and what was plugged in
// and out.
#include "../app.h"

namespace app {

namespace {
int g_tab = 0;  // all ports, the spanning tree, the history
const std::vector<std::string> kTabs = {"All Ports", "Spanning Tree", "Port History"};

using At = PortAt;
void open(const std::string& mac, int port) { selectPort(mac, port), go(Page::Device, mac); }
int cmp(double a, double b) { return a < b ? -1 : a > b ? 1 : 0; }
std::vector<std::string> wordsOf(const TextField& f) {
  std::vector<std::string> v;
  for (const std::string& s : fc::split(fc::lower(f.value()), ' '))
    if (!s.empty()) v.push_back(s);
  return v;
}
bool has(const std::string& all, const std::vector<std::string>& words) {
  return std::all_of(words.begin(), words.end(), [&](const std::string& s) { return all.find(s) != std::string::npos; });
}
void searchField(TextField& f, const R& r, const char* hint) {
  if (textField(f, r, hint, true)) dirty(2);
  if (keyWith('F', true)) f.focused = true, f.anchor = 0, f.caret = f.w.size(), dirty(2);
  if (f.focused && key(VK_ESCAPE)) {
    if (f.w.empty()) f.focused = false;
    f.clear(), dirty(2);
  }
}
/** The name of the device in front of a row, dimmed when it is the same as in the row above. */
void deviceCell(const Table& t, const R& row, int c, const net::Device& d, bool again) {
  const R b = t.cell(row, c);
  if (!again) icon(d.kind == net::Kind::Gateway ? I_GATEWAY : d.kind == net::Kind::Ap ? I_AP : I_SWITCH, b.x + 8, b.cy() - 7, 14, col(pal::soft), 1.3f);
  textC(b.x + 29, b.cy(), F_BODY, col(again ? pal::dim : pal::text), fit(F_BODY, d.name, b.w - 36));
}

// ---- all ports -------------------------------------------------------------------------------------------------
enum Col { Dev, Num, What, Netw, Speed, Poe, Down, Up, Errors, Total, Name };
const Column kCols[] = {{"Device", 19}, {"Port", 7}, {"Connected Device", 24}, {"Network", 15}, {"Link Speed", 11, 0, true}, {"PoE", 9, 2, true}, {"Down", 11, 2, true}, {"Up", 11, 2, true}, {"Errors", 8, 2, true}, {"Total Traffic", 12, 2, true}, {"Port Name", 16}};
int g_by = Dev;
bool g_desc = false;
int g_which = 0;
const std::vector<std::string> kWhich = {"Active", "Unused", "PoE", "All"};
TextField g_find;
Table g_ports;

}  // namespace
Rows portRows(const std::vector<PortAt>& v) {
  Rows o = {{"Device", "Port", "Port Name", "Status", "Connected Device", "Network", "Link Speed (Mbps)", "Max Speed (Mbps)", "PoE (W)", "Download (Mbps)", "Upload (Mbps)", "Errors (Last Hour)", "Total Errors", "Dropped Packets", "Link Drops", "Total Traffic (bytes)", "Spanning Tree Role", "Spanning Tree State", "SFP Module"}};
  for (const PortAt& x : v) {
    const net::Port& p = *x.p;
    const net::Network* w = N->network(p.networkId);
    const bool lit = p.up && x.d->online();
    o.push_back({x.d->name, std::to_string(p.idx), p.name, !p.on ? "Disabled" : lit ? "Active" : "Not connected", lit ? plugged(*x.d, p.idx).name : "", w ? w->name : "", lit && p.speed ? std::to_string(p.speed) : "", p.top ? std::to_string(p.top) : "", p.feeding ? plain(p.watts) : "", megabits(downOf(p)), megabits(upOf(p)), std::to_string(p.risen), std::to_string(p.errors), std::to_string(p.drops), std::to_string(p.linkDowns), plain(std::floor(p.rxBytes + p.txBytes)), lit ? titled(p.stpRole) : "", lit ? titled(p.stp) : "", p.module ? p.module->name : ""});
  }
  return o;
}
namespace {
void allPorts(const R& r) {
  const std::vector<std::string> words = wordsOf(g_find);
  std::vector<At> v;
  for (const net::Device& d : N->devices)
    for (const net::Port& p : d.ports) {
      const bool lit = p.up && d.online();
      if (g_which == 0 ? !lit : g_which == 1 ? lit : g_which == 2 && !p.feeding) continue;
      if (!words.empty()) {
        const net::Network* w = N->network(p.networkId);
        const Plugged what = plugged(d, p.idx);
        if (!has(fc::lower(d.name + " port " + std::to_string(p.idx) + " " + p.name + " " + what.name + " " + what.client + " " + (w ? w->name : "") + " " + net::speedName(p.speed) + (p.module ? " sfp " + p.module->name : "")), words)) continue;
      }
      v.push_back({&d, &p});
    }
  card(r, 12, col(pal::panel), col(pal::border));
  const float before = exportButton(r.r() - 10, r.y + 22, "ports", [&] { return portRows(v); }), sw = segmentedW(kWhich);
  if (const int hit = segmented(before - 8 - sw, r.y + 9, kWhich, g_which); hit >= 0) g_which = hit, dirty(2);
  const float field = std::min(280.f, before - 24 - sw - r.x - 10);
  searchField(g_find, {r.x + 10, r.y + 8, field, 28}, "Search by device, client or network");
  if (const float room = before - 24 - sw - r.x - 26 - field; room > 60) text(r.x + 26 + field, r.y + 14, F_SMALL, col(pal::dim), fc::plural(static_cast<long long>(v.size()), "port", "ports"));

  std::vector<int> cols = {Dev, Num, What};
  if (r.w > 700) cols.push_back(Netw);
  cols.push_back(Speed);
  if (r.w > 860) cols.push_back(Poe);
  cols.push_back(Down), cols.push_back(Up);
  if (r.w > 940) cols.push_back(Errors);
  if (r.w > 1040) cols.push_back(Total);
  if (r.w > 1180 && std::any_of(v.begin(), v.end(), [](const At& x) { return !x.p->name.empty(); })) cols.push_back(Name);
  Table& t = g_ports;
  t.cols.clear(), t.sort = -1, t.desc = g_desc;
  for (size_t i = 0; i < cols.size(); i++) {
    t.cols.push_back(kCols[cols[i]]);
    if (cols[i] == g_by) t.sort = static_cast<int>(i);
  }
  if (t.head({r.x + 8, r.y + 42, r.w - 24, 24})) g_by = cols[t.sort], g_desc = t.desc, dirty(2);
  const R body{r.x + 8, r.y + 67, r.w - 12, r.h - 74};
  if (v.empty()) return empty(body, words.empty() ? "No ports" : "No matches", "");

  // Rates change every second; the order holds still for a few.
  static std::map<std::pair<std::string, int>, double> was;
  static double sorted = 0;
  static int by = -1;
  if (by != g_by || now() - sorted > 6) {
    by = g_by, sorted = now(), was.clear();
    for (const At& x : v) was[{x.d->mac, x.p->idx}] = g_by == Down ? downOf(*x.p) : g_by == Up ? upOf(*x.p) : 0;
  }
  auto rateOf = [&](const At& x) {
    const auto it = was.find({x.d->mac, x.p->idx});
    return it == was.end() ? 0 : it->second;
  };
  std::map<const net::Port*, std::string> names;
  if (g_by == What)
    for (const At& x : v) names[x.p] = x.p->up ? plugged(*x.d, x.p->idx).name : "";
  std::stable_sort(v.begin(), v.end(), [&](const At& a, const At& b) {
    const net::Port &p = *a.p, &q = *b.p;
    int c = 0;
    switch (g_by) {
      case Dev: c = a.d == b.d ? cmp(p.idx, q.idx) : a.d < b.d ? -1 : 1; break;  // in the order of the sidebar
      case Num: c = cmp(p.idx, q.idx); break;
      case What: c = compareText(names[a.p], names[b.p]); break;
      case Netw: {
        const net::Network *x = N->network(p.networkId), *y = N->network(q.networkId);
        c = compareText(x ? x->name : "", y ? y->name : "");
        break;
      }
      case Speed: c = cmp(p.up ? p.speed : 0, q.up ? q.speed : 0); break;
      case Poe: c = cmp(p.feeding ? p.watts : 0, q.feeding ? q.watts : 0); break;
      case Down:
      case Up: c = cmp(rateOf(a), rateOf(b)); break;
      case Errors: c = cmp(static_cast<double>(p.risen), static_cast<double>(q.risen)); break;
      case Total: c = cmp(p.rxBytes + p.txBytes, q.rxBytes + q.txBytes); break;
      case Name: c = compareText(p.name, q.name); break;
    }
    return g_desc ? c > 0 : c < 0;
  });
  const int hit = t.rows(body, static_cast<int>(v.size()), 23, -1, [&](int i, const R& row0, bool hov) {
    const net::Device& d = *v[i].d;
    const net::Port& p = *v[i].p;
    const R row{row0.x, row0.y, row0.w - 12, row0.h};
    const bool lit = p.up && d.online();
    const Plugged what = plugged(d, p.idx);
    const Color ink = col(pal::text3);
    for (size_t k = 0; k < cols.size(); k++) {
      const int n = static_cast<int>(k);
      const R b = t.cell(row, n);
      switch (cols[k]) {
        case Dev: deviceCell(t, row, n, d, i > 0 && v[i - 1].d == &d); break;
        case Num: t.put(row, n, std::to_string(p.idx), col(lit ? pal::text : pal::dim)); break;
        case What: t.put(row, n, !p.on ? "Disabled" : lit ? what.name : "", col(lit && !what.quiet ? pal::text : pal::dim)); break;
        case Netw:
          if (what.wan) break;
          if (what.gear && p.tagged != net::Port::NoneOf) t.put(row, n, "All networks", ink);
          else if (const net::Network* w = N->network(p.networkId)) networkTag(b.x + 8, b.cy(), w, b.w - 12);
          break;
        case Speed:
          if (!lit) break;
          t.put(row, n, net::speedName(p.speed), col(speedBefore(d, p.idx) || !p.full ? pal::warn : pal::text3));
          if (net::held(p)) mark(b.x + 20 + textW(F_BODY, net::speedName(p.speed)), b.cy(), 1);
          break;
        case Poe:
          if (p.feeding) t.put(row, n, fc::fmt("%.1f W", p.watts), ink);
          break;
        case Down:
          if (lit) rateCell(b, downOf(p), pal::down);
          break;
        case Up:
          if (lit) rateCell(b, upOf(p), pal::up);
          break;
        case Errors:
          if (lit) t.put(row, n, std::to_string(p.risen), col(p.risen > 20 ? pal::warn : p.risen ? pal::text3 : pal::soft));
          break;
        case Total:
          if (p.rxBytes + p.txBytes > 0) t.put(row, n, amount(p.rxBytes + p.txBytes), ink);
          break;
        case Name: t.put(row, n, p.name, ink); break;
      }
    }
    if (hov) tip(portTip(d, p));
  });
  if (hit >= 0) open(v[hit].d->mac, v[hit].p->idx);
}

// ---- the spanning tree --------------------------------------------------------------------------------------------
Scroll g_treeScroll, g_treeSide;
Table g_roles{0, false, {}, {}, {}};
int g_part = 0;

void tag(float x, float cy, const char* s, uint32_t c) {
  const float w = textW(F_KEY, s) + 12;
  rfill({x, cy - 8, w, 16}, 4, acc(c, 0.16f));
  textC(x + 6, cy, F_KEY, acc(c), s);
}
void tree(const R& r, const net::Tree& t) {
  panel(r, "SPANNING TREE", pal::cyan, fc::plural(t.bridges, "switch", "switches"));
  constexpr float kRow = 46, kIn = 28;
  const bool wide = r.w > 760;
  const float right = r.r() - 28, w1 = 96, w2 = 100, w3 = 118;
  if (wide) {
    text(right - w3 - w2, r.y + 36, F_NOTE, col(pal::dim), "Priority", 2);
    text(right - w3, r.y + 36, F_NOTE, col(pal::dim), "Path Cost", 2);
    text(right, r.y + 36, F_NOTE, col(pal::dim), "State Changes", 2);
  } else {
    text(right, r.y + 36, F_NOTE, col(pal::dim), "Priority", 2);
  }
  const float end = wide ? right - w3 - w2 - w1 : right - w1;
  const R room{r.x + 8, r.y + 54, r.w - 12, r.h - 60};
  pushClip(room);
  const float top = room.y - scroll(g_treeScroll, room, t.nodes.size() * kRow);
  constexpr int kDeep = 14;
  float at[kDeep + 1] = {};  // where the last device of each depth stands, for the lines
  for (size_t i = 0; i < t.nodes.size(); i++) {
    const net::Tree::Node& n = t.nodes[i];
    const int depth = std::min(n.depth, kDeep);
    const R row{room.x, top + i * kRow, room.w - 12, kRow};
    const float x = row.x + 12 + depth * kIn, cy = row.cy();
    if (hover(row)) rfill(row, 6, col(pal::row)), cursor(IDC_HAND);
    if (depth > 0) {
      const float px = x - kIn + 11;
      line(px, at[depth - 1] + 14, px, cy, col(pal::faint), 1.3f), line(px, cy, x - 4, cy, col(pal::faint), 1.3f);
    }
    at[depth] = cy;
    const bool root = n.d == t.root;
    const net::Port* own = n.port ? n.d->port(n.port) : nullptr;
    ring(x + 11, cy, 12.5f, root ? acc(pal::green) : col(pal::faint), 1.3f);
    icon(n.d->kind == net::Kind::Gateway ? I_GATEWAY : I_SWITCH, x + 4, cy - 7, 14, root ? acc(pal::green) : col(pal::text3), 1.3f);
    const float nw = textC(x + 34, cy - 8, F_BODY, col(pal::text), fit(F_BODY, n.d->name, end - x - 34 - (root ? 60 : 0)));
    if (root) tag(x + 42 + nw, cy - 8, "ROOT", pal::green);
    std::string how = root ? "Root bridge" : !n.up ? "Not linked to the root" : (n.port ? "Port " + std::to_string(n.port) + " to " : "To ") + n.up->name + (n.upPort ? ", port " + std::to_string(n.upPort) : "");
    if (own && own->speed) how += ", " + net::speedName(own->speed);
    textC(x + 34, cy + 9, F_SMALL, col(pal::dim), fit(F_SMALL, how, end - x - 34));
    const std::string priority = n.bridge ? withCommas(n.d->stpPriority) : "";
    if (wide) {
      textC(right - w3 - w2, cy, F_BODY, col(root ? pal::text : pal::text3), priority, 2);
      if (own && own->stpCost && n.up && n.bridge) textC(right - w3, cy, F_BODY, col(pal::text3), withCommas(own->stpCost), 2);
      if (own && n.bridge) textC(right, cy, F_BODY, col(pal::text3), withCommas(own->stpChanges), 2);
    } else {
      textC(right, cy, F_BODY, col(root ? pal::text : pal::text3), priority, 2);
    }
    if (!n.bridge && hover(row)) tip(n.d->kind == net::Kind::Gateway ? "The gateway takes no part in the spanning tree." : "This device takes no part in the spanning tree.");
    if (clicked(row)) {
      if (own) open(n.d->mac, n.port);
      else go(Page::Device, n.d->mac);
    }
  }
  popClip();
}
enum Role { RSwitch, RPort, RWhat, RRole, RState, RCost, RChanges };
const Column kRoles[] = {{"Switch", 22}, {"Port", 8}, {"Connected Device", 28}, {"Role", 14}, {"State", 14}, {"Path Cost", 12, 2, true}, {"State Changes", 14, 2, true}};
Rows roleTable(const std::vector<At>& v) {
  Rows o = {{"Switch", "Port", "Connected Device", "Role", "State", "Path Cost", "State Changes"}};
  for (const At& x : v) o.push_back({x.d->name, std::to_string(x.p->idx), plugged(*x.d, x.p->idx).name, titled(x.p->stpRole), titled(x.p->stp), std::to_string(x.p->stpCost), std::to_string(x.p->stpChanges)});
  return o;
}
void roles(const R& r) {
  static int by = RSwitch;
  static bool desc = false;
  std::vector<At> v;
  for (const net::Device& d : N->devices)
    for (const net::Port& p : d.ports)
      if (d.stpPriority >= 0 && d.online() && p.up && !p.stp.empty() && p.stp != "disabled") v.push_back({&d, &p});
  panel(r, "PORT ROLES", pal::blue, fc::plural(static_cast<long long>(v.size()), "active port", "active ports"), 30);
  exportButton(r.r() - 10, r.y + 18, "spanning tree", [&] { return roleTable(v); });
  std::vector<int> cols = {RSwitch, RPort, RWhat, RRole, RState};
  if (r.w > 760) cols.push_back(RCost);
  if (r.w > 640) cols.push_back(RChanges);
  Table& t = g_roles;
  t.cols.clear(), t.sort = -1, t.desc = desc;
  for (size_t i = 0; i < cols.size(); i++) {
    t.cols.push_back(kRoles[cols[i]]);
    if (cols[i] == by) t.sort = static_cast<int>(i);
  }
  if (t.head({r.x + 8, r.y + 33, r.w - 24, 24})) by = cols[t.sort], desc = t.desc, dirty(2);
  const R body{r.x + 8, r.y + 59, r.w - 12, r.h - 65};
  if (v.empty()) return empty(body, "No active ports", "");
  std::stable_sort(v.begin(), v.end(), [&](const At& a, const At& b) {
    const net::Port &p = *a.p, &q = *b.p;
    const int c = by == RSwitch ? a.d == b.d ? cmp(p.idx, q.idx) : a.d < b.d ? -1 : 1 : by == RPort ? cmp(p.idx, q.idx) : by == RWhat ? compareText(plugged(*a.d, p.idx).name, plugged(*b.d, q.idx).name) : by == RRole ? compareText(p.stpRole, q.stpRole) : by == RState ? compareText(p.stp, q.stp) : by == RCost ? cmp(p.stpCost, q.stpCost) : cmp(p.stpChanges, q.stpChanges);
    return desc ? c > 0 : c < 0;
  });
  const int hit = t.rows(body, static_cast<int>(v.size()), 23, -1, [&](int i, const R& row0, bool) {
    const net::Device& d = *v[i].d;
    const net::Port& p = *v[i].p;
    const R row{row0.x, row0.y, row0.w - 12, row0.h};
    const Color ink = col(pal::text3);
    for (size_t k = 0; k < cols.size(); k++) {
      const int n = static_cast<int>(k);
      switch (cols[k]) {
        case RSwitch: deviceCell(t, row, n, d, i > 0 && v[i - 1].d == &d); break;
        case RPort: t.put(row, n, std::to_string(p.idx), col(pal::text)); break;
        case RWhat: {
          const Plugged what = plugged(d, p.idx);
          t.put(row, n, what.name, col(what.quiet ? pal::dim : pal::text));
          break;
        }
        case RRole: t.put(row, n, titled(p.stpRole), p.stpRole == "root" ? acc(pal::green) : ink); break;
        case RState: t.put(row, n, net::held(p) ? "Blocked" : titled(p.stp), net::held(p) ? acc(pal::warn) : ink); break;
        case RCost:
          if (p.stpCost) t.put(row, n, withCommas(p.stpCost), ink);
          break;
        case RChanges: t.put(row, n, withCommas(p.stpChanges), ink); break;
      }
    }
  });
  if (hit >= 0) open(v[hit].d->mac, v[hit].p->idx);
}
void treeSide(const R& r, const net::Tree& t) {
  std::vector<Fact> f;
  if (t.root) {
    f = {{"Switch", t.root->name, pal::text, View{Page::Device, t.root->mac}}, {"Model", t.root->model.empty() ? t.root->code : t.root->model}, {"Priority", withCommas(t.root->stpPriority)}, {"MAC Address", t.root->mac, pal::text, std::nullopt, true}};
    if (!t.root->stpVersion.empty()) f.push_back({"Protocol", fc::upper(t.root->stpVersion)});
  } else {
    f = {{"MAC Address", t.rootMac, pal::text, std::nullopt, true}};
  }
  std::string note;
  if (!t.root) note = "The root isn't one of your UniFi switches. Another device on the network has a lower priority.";
  else if (t.equal) note = "All switches have the same priority, so the one with the lowest MAC address is the root. " + (t.poor() ? t.nearest->name + " is closer to the gateway. Give it a lower priority, such as 4,096, to make it the root." : "Give it a lower priority, such as 4,096, so that it stays the root when a switch is added.");
  else if (t.nearest && t.nearest != t.root) note = t.nearest->name + " is closer to the gateway than the root.";
  std::vector<At> closed;
  for (const net::Device& d : N->devices)
    for (const net::Port& p : d.ports)
      if (p.up && d.online() && net::held(p)) closed.push_back({&d, &p});
  auto parts = [&](float y, bool draw) {
    y = factPanel({r.x, y, r.w, 0}, "ROOT BRIDGE", pal::green, "", f, draw) + kGap;
    if (!note.empty()) {
      const bool warns = t.equal || !t.root;
      const float h = para({0, 0, r.w - 58, 0}, F_BODY, {}, note, 18, false) + 24;
      if (draw) {
        const R b{r.x, y, r.w, h};
        card(b, 12, col(pal::panel), warns ? acc(pal::warn, 0.45f) : col(pal::border));
        mark(b.x + 22, b.y + 21, warns);
        para({b.x + 40, b.y + 12, b.w - 58, h}, F_BODY, col(pal::text2), note, 18);
      }
      y += h + kGap;
    }
    std::vector<Fact> b;
    for (const At& x : closed) b.push_back({x.d->name + ", port " + std::to_string(x.p->idx), plugged(*x.d, x.p->idx).name, pal::text, View{Page::Device, x.d->mac}});
    if (b.empty()) b.push_back({"Blocked Ports", "None"});
    return factPanel({r.x, y, r.w, 0}, "BLOCKED PORTS", pal::orange, "", b, draw, closed.empty() ? "" : "Blocked to prevent a loop. They take over when the other link fails.");
  };
  const R room{r.x, r.y, r.w + 10, r.h};
  const float need = parts(0, false);
  pushClip(room);
  parts(r.y - scroll(g_treeSide, room, need), true);
  popClip();
}
void treeView(const R& a) {
  static net::Tree t;
  static std::shared_ptr<const net::Net> of;  // it points into this one
  if (of != N) of = N, t = net::spanningTree(*N);
  if (!t.bridges) {
    card(a, 12, col(pal::panel), col(pal::border));
    return empty(a, "No spanning tree", "None of the devices that are online report a spanning tree.");
  }
  R left = a;
  if (a.w < 900) {
    const std::vector<std::string> tabs = {"Switches", "Port Roles", "Details"};
    const float w = segmentedW(tabs);
    if (const int hit = segmented(a.r() - w, a.y, tabs, g_part); hit >= 0) g_part = hit, dirty(2);
    left = {a.x, a.y + 34, a.w, a.h - 34};
    return g_part == 1 ? roles(left) : g_part == 2 ? treeSide(left, t) : tree(left, t);
  }
  const float sw = a.w > 1900 ? 420.f : 352.f;
  left.w = a.w - sw - kGap;
  treeSide({left.r() + kGap, a.y, sw, a.h}, t);
  const float h = std::clamp(62 + t.nodes.size() * 46.f, 130.f, left.h * 0.55f);
  tree({left.x, left.y, left.w, h}, t);
  roles({left.x, left.y + h + kGap, left.w, left.h - h - kGap});
}

// ---- what was plugged in and out ---------------------------------------------------------------------------------
std::shared_ptr<const net::PortHistory> g_plugs;
TextField g_findPlug;
int g_kind = 0;
const std::vector<std::string> kKinds = {"All", "Connected", "Disconnected", "Issues"};
Table g_plugTable{0, true, {}, {}, {}};
const Column kPlugCols[] = {{"Time", 17, 0, true}, {"Event", 23}, {"Client", 26}, {"Switch", 20}, {"Port", 8, 0, true}, {"Link Speed", 12, 0, true}, {"Duration", 15, 2, true}};

std::string whoOf(const net::PortEvent& e) { return e.mac.empty() ? e.name : N->client(e.mac) || N->device(e.mac) || N->record(e.mac) || e.name.empty() ? nameFor(e.mac) : e.name; }
/** The console now and then has a client at the port that leads to its switch. Nobody was plugged in there. */
bool passing(const net::PortEvent& e) {
  if ((e.kind != net::PortEvent::In && e.kind != net::PortEvent::Out) || e.mac.empty() || N->device(e.mac)) return false;
  const net::Device* d = N->device(e.device);
  return d && d->port(e.port) && plugged(*d, e.port).gear;
}
Rows plugTable(const std::vector<const net::PortEvent*>& v) {
  Rows o = {{"Time", "Event", "Client", "MAC Address", "Switch", "Port", "Link Speed (Mbps)", "Time Connected (s)"}};
  for (const net::PortEvent* e : v) o.push_back({stamp(e->t), plugText(*e), whoOf(*e), e->mac, deviceName(e->device), std::to_string(e->port), e->speed ? std::to_string(e->speed) : "", e->seconds > 0 ? plain(std::floor(e->seconds)) : ""});
  return o;
}
void plugs(const R& r) {
  latest(g_plugs, live->past->plugs());
  const std::vector<std::string> words = wordsOf(g_findPlug);
  std::vector<const net::PortEvent*> v;
  std::map<std::string, int> best;  // the fastest each client was, to tell when it is slower
  for (const net::PortEvent& e : g_plugs->list) {
    if (passing(e)) continue;
    int& top = best[e.mac];
    top = std::max(top, e.speed);
    const bool odd = e.kind == net::PortEvent::Trouble || e.kind == net::PortEvent::Over;
    if ((g_kind == 1 && e.kind != net::PortEvent::In) || (g_kind == 2 && e.kind != net::PortEvent::Out) || (g_kind == 3 && !odd)) continue;
    if (words.empty() || has(fc::lower(whoOf(e) + " " + e.mac + " " + deviceName(e.device) + " port " + std::to_string(e.port) + " " + plugText(e)), words)) v.push_back(&e);
  }
  card(r, 12, col(pal::panel), col(pal::border));
  const float before = exportButton(r.r() - 10, r.y + 22, "port history", [&] { return plugTable(v); }), sw = segmentedW(kKinds);
  if (const int hit = segmented(before - 8 - sw, r.y + 9, kKinds, g_kind); hit >= 0) g_kind = hit, dirty(2);
  const float field = std::min(280.f, before - 24 - sw - r.x - 10);
  searchField(g_findPlug, {r.x + 10, r.y + 8, field, 28}, "Search by client, switch or port");
  if (const float room = before - 24 - sw - r.x - 26 - field; room > 150 && g_plugs->at && !g_plugs->list.empty()) text(r.x + 26 + field, r.y + 14, F_SMALL, col(pal::dim), fit(F_SMALL, fc::plural(static_cast<long long>(v.size()), "event", "events") + " since " + shortDay(g_plugs->list.back().t), room));
  Table& t = g_plugTable;
  const size_t cols = r.w > 720 ? std::size(kPlugCols) : 5;
  if (t.cols.size() != cols) t.cols.assign(kPlugCols, kPlugCols + cols), t.sort = std::min(t.sort, 4);
  t.head({r.x + 8, r.y + 42, r.w - 24, 24});
  const R body{r.x + 8, r.y + 67, r.w - 12, r.h - 74};
  if (g_plugs->list.empty() && pending(body, *g_plugs, "The history of the ports")) return;
  if (v.empty()) return empty(body, g_plugs->list.empty() ? "Nothing recorded" : "No matches", g_plugs->list.empty() ? "The console has no port events from the last days." : "");
  std::stable_sort(v.begin(), v.end(), [&](const net::PortEvent* a, const net::PortEvent* b) {
    const int c = t.sort == 0 ? cmp(a->t, b->t) : t.sort == 1 ? cmp(a->kind, b->kind) : t.sort == 2 ? compareText(whoOf(*a), whoOf(*b)) : t.sort == 3 ? compareText(deviceName(a->device), deviceName(b->device)) : t.sort == 4 ? cmp(a->port, b->port) : t.sort == 5 ? cmp(a->speed, b->speed) : cmp(a->seconds, b->seconds);
    return t.desc ? c > 0 : c < 0;
  });
  const int hit = t.rows(body, static_cast<int>(v.size()), 24, -1, [&](int i, const R& row0, bool) {
    const net::PortEvent& e = *v[i];
    const R row{row0.x, row0.y, row0.w - 12, row0.h}, b = t.cell(row, 1);
    const Color ink = col(pal::text3);
    t.put(row, 0, timeOf(e.t, false), col(pal::text));
    dot(b.x + 12, b.cy(), plugColor(e), 3.2f);
    textC(b.x + 22, b.cy(), F_BODY, ink, fit(F_BODY, plugText(e), b.w - 30));
    t.put(row, 2, whoOf(e), col(pal::text));
    t.put(row, 3, deviceName(e.device), ink);
    t.put(row, 4, std::to_string(e.port), ink);
    if (cols < 6) return;
    if (e.speed) t.put(row, 5, net::speedName(e.speed), col(e.speed < best[e.mac] ? pal::warn : pal::text3));
    if (e.seconds > 0) t.put(row, 6, fc::spanOf(e.seconds), ink);
  });
  if (hit >= 0 && N->device(v[hit]->device)) open(v[hit]->device, v[hit]->port);
}
}  // namespace

std::string plugText(const net::PortEvent& e) {
  switch (e.kind) {
    case net::PortEvent::In: return "Connected";
    case net::PortEvent::Out: return "Disconnected";
    case net::PortEvent::Trouble: return e.what.empty() ? "Issue Detected" : e.what;
    case net::PortEvent::Over: return (e.what.empty() ? "Issue" : e.what) + " (resolved)";
    default: return "Port Settings Changed";
  }
}
Color plugColor(const net::PortEvent& e) {
  return e.kind == net::PortEvent::In || e.kind == net::PortEvent::Over ? acc(pal::green) : e.kind == net::PortEvent::Out ? col(pal::soft) : e.kind == net::PortEvent::Trouble ? acc(pal::warn) : acc(pal::blue);
}
float macPanel(const R& at, const net::Device& d, const std::vector<int>& ports, bool draw) {
  static std::shared_ptr<const net::MacTable> m;
  static Scroll s;
  latest(m, live->past->macs(d.mac, ports));
  std::vector<std::pair<int, const net::MacTable::Entry*>> v;
  for (const auto& [port, list] : m->ports)
    for (const net::MacTable::Entry& e : list) v.push_back({port, &e});
  std::stable_sort(v.begin(), v.end(), [](const auto& a, const auto& b) { return a.second->age < b.second->age; });
  constexpr float kRow = 23;
  const float h = 36 + std::clamp<size_t>(v.size(), 1, 10) * kRow + 8;
  if (!draw) return at.y + h;
  const R r{at.x, at.y, at.w, h};
  panel(r, "MAC ADDRESSES", pal::violet, m->at && !v.empty() ? std::to_string(v.size()) + " behind " + (ports.size() == 1 ? "this port" : "these ports") : "", 30);
  if (!v.empty()) exportButton(r.r() - 10, r.y + 18, "mac addresses " + d.name, [&] {
    Rows o = {{"MAC Address", "Name", "Switch", "Port", "VLAN", "Last Active (s ago)"}};
    for (const auto& [port, e] : v) o.push_back({e->mac, nameFor(e->mac), d.name, std::to_string(port), std::to_string(e->vlan), plain(e->age)});
    return o;
  });
  const R room{r.x, r.y + 36, r.w - 4, h - 42};
  if (v.empty()) {
    if (!m->at && m->error.empty()) turning(room);
    else textC(r.cx(), room.y + kRow / 2, F_BODY, col(pal::dim), fit(F_BODY, m->error.empty() ? "None" : m->error, r.w - 32), 1);
    return at.y + h;
  }
  pushClip(room);
  float y = room.y - scroll(s, room, v.size() * kRow);
  for (const auto& [port, e] : v) {
    const R row{r.x + 8, y, r.w - 20, kRow};
    y += kRow;
    if (row.b() < room.y || row.y > room.b()) continue;
    const std::optional<View> about = viewFor(e->mac);
    const net::Network* w = nullptr;
    for (const net::Network& x : N->networks)
      if (x.vlan == e->vlan) w = &x;
    if (hover(row)) {
      rfill(row, 5, col(pal::row));
      if (about) cursor(IDC_HAND);
      tip({{nameFor(e->mac), col(pal::text), F_SMALLB}, {(w ? w->name + ", " : "") + "VLAN " + std::to_string(e->vlan) + ", port " + std::to_string(port), col(pal::text3)}, {e->age < 2 ? "Active now" : "Active " + fc::spanOf(e->age) + " ago", col(pal::text3)}});
    }
    const float mw = textC(r.r() - 18, row.cy(), F_SMALL, col(pal::dim), e->mac, 2);
    if (w) rfill({r.x + 16, row.cy() - 4, 8, 8}, 2, acc(hueOf(w)));
    textC(r.x + 31, row.cy(), F_BODY, col(about ? pal::text : pal::text3), fit(F_BODY, nameFor(e->mac), r.w - 60 - mw));
    if (about && clicked(row)) go(about->page, about->id);
  }
  popClip();
  return at.y + h;
}
float plugPanel(const R& at, const net::Device& d, const std::vector<int>& ports, bool draw) {
  static std::shared_ptr<const net::PortHistory> h;
  latest(h, live->past->plugs());
  std::vector<const net::PortEvent*> v;
  for (const net::PortEvent& e : h->list)
    if (e.device == d.mac && std::find(ports.begin(), ports.end(), e.port) != ports.end() && !passing(e)) v.push_back(&e);
  constexpr float kRow = 23;
  const size_t n = std::min<size_t>(v.size(), 6);
  const float high = 36 + std::max<size_t>(1, n) * kRow + 30;
  if (!draw) return at.y + high;
  const R r{at.x, at.y, at.w, high}, first{r.x, r.y + 36, r.w, kRow};
  panel(r, "PORT HISTORY", pal::blue, v.size() > n ? "Last " + std::to_string(n) + " of " + std::to_string(v.size()) : "");
  if (link(r.x + 16, r.b() - 25, F_SMALL, "All Port History", acc(pal::cyan))) go(Page::Ports, "history");
  if (v.empty()) {
    if (!h->at && h->error.empty()) turning(first);
    else textC(r.cx(), first.cy(), F_BODY, col(pal::dim), fit(F_BODY, h->error.empty() ? "Nothing recorded" : h->error, r.w - 32), 1);
    return at.y + high;
  }
  float y = first.y, tw = 0;
  for (size_t i = 0; i < n; i++) tw = std::max(tw, textW(F_SMALL, timeOf(v[i]->t, false)) + 10);
  for (size_t i = 0; i < n; i++, y += kRow) {
    const net::PortEvent& e = *v[i];
    const R row{r.x + 8, y, r.w - 16, kRow};
    const std::string who = whoOf(e);
    if (hover(row)) {
      rfill(row, 5, col(pal::row));
      std::vector<TipLine> l = {{plugText(e), col(pal::text), F_SMALLB}, {timeOf(e.t) + ", port " + std::to_string(e.port), col(pal::text3)}};
      if (!who.empty()) l.push_back({who, col(pal::text3)});
      if (e.speed) l.push_back({net::speedName(e.speed), col(pal::text3)});
      if (e.seconds > 0) l.push_back({"Connected for " + fc::spanOf(e.seconds), col(pal::text3)});
      tip(l);
    }
    textC(r.x + 16, row.cy(), F_SMALL, col(pal::dim), timeOf(e.t, false));
    dot(r.x + 20 + tw, row.cy(), plugColor(e), 3.2f);
    const float w = textC(r.x + 30 + tw, row.cy(), F_BODY, col(pal::text), fit(F_BODY, plugText(e), r.w - 46 - tw)), rest = r.w - 60 - tw - w;
    if (rest > 40) textC(r.r() - 16, row.cy(), F_SMALL, col(pal::dim), fit(F_SMALL, who, rest), 2);
  }
  return at.y + high;
}

void portsPage(const R& page) {
  static uint64_t opened = 0;
  if (view().opened != opened) {
    opened = view().opened;
    if (!view().id.empty()) g_tab = view().id == "history" ? 2 : view().id == "tree" ? 1 : 0;
  }
  int all = 0, used = 0;
  double watts = 0;
  for (const net::Device& d : N->devices)
    for (const net::Port& p : d.ports) all++, used += p.up && d.online(), watts += p.feeding ? p.watts : 0;
  const R a = header(page, "Ports", {fc::plural(all, "port", "ports"), std::to_string(used) + " active", watts > 0 ? fc::fmt("%.0f W PoE", watts) : ""}, [](float right, float cy) {
    const float w = segmentedW(kTabs);
    if (const int hit = segmented(right - w, cy - 13, kTabs, g_tab); hit >= 0) g_tab = hit, dirty(2);
    return right - w - 10;
  });
  if (g_tab == 1) return treeView(a);
  if (g_tab == 2) return plugs(a);
  allPorts(a);
}

}  // namespace app
