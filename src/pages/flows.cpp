// The flows the console has logged: who connected to what, and what the firewall made of it.
#include "../app.h"

namespace app {

namespace {
using net::Flow;
net::FlowFilter g_filter;
TextField g_text;
double g_typed = 0;  // when something was last typed, 0 once it has been searched for
bool g_live = true;
int g_period = 1;  // of the figures at the top
std::shared_ptr<const net::Flows> g_flows;
std::shared_ptr<const net::FlowStats> g_stats[4];
std::shared_ptr<const Flow> g_picked;
Table g_table{-1, false, {}, {}, {}};
Scroll g_sideScroll, g_topScroll;
const std::vector<std::string> kPeriods = {"1 h", "24 h", "7 d", "30 d"};
constexpr float kRow = 24;

// What the console can filter by. It refuses other names.
const char* const kServices[] = {"HTTPS", "HTTP", "DNS", "NTP", "SSH", "TELNET", "FTP", "TFTP", "SMTP", "IMAP", "IMAPS", "POP3", "POP3S", "DHCP_CLIENT", "DHCP_SERVER", "ECHO", "SNMP", "SYSLOG", "RTSP", "LDAP", "KERBEROS", "BGP"};
std::string serviceName(const std::string& s) {
  static const std::map<std::string, const char*> names = {{"DHCP_CLIENT", "DHCP Client"}, {"DHCP_SERVER", "DHCP Server"}, {"TELNET", "Telnet"}, {"ECHO", "Echo"}, {"SYSLOG", "Syslog"}, {"KERBEROS", "Kerberos"}};
  auto it = names.find(s);
  return it == names.end() ? s : it->second;
}
std::string serviceOf(const Flow& f) {
  if (!f.service.empty()) return serviceName(f.service);
  return f.to.port && f.protocol != "ICMP" ? f.protocol + " " + std::to_string(f.to.port) : f.protocol;
}
std::string kindName(const std::string& k) {
  static const std::map<std::string, const char*> names = {{"PREDEFINED_FIREWALL_RULE", "Built-in Policy"}, {"FIREWALL_POLICY", "Custom Policy"}, {"CONNTRACK", "Connection Tracking"}, {"POLICY_BASED_ROUTING", "Policy-Based Route"},
                                                           {"SIGNATURE", "Intrusion Prevention"}, {"REGION_BLOCKING", "Region Blocking"}, {"AD_BLOCKING", "Ad Blocking"}, {"CONTENT_FILTERING", "Content Filtering"}};
  if (auto it = names.find(k); it != names.end()) return it->second;
  std::string s = fc::lower(k);  // one that came with a later version
  for (size_t i = 0; i < s.size(); i++) {
    if (s[i] == '_') s[i] = ' ';
    if (!i || s[i - 1] == ' ') s[i] = static_cast<char>(toupper(static_cast<unsigned char>(s[i])));
  }
  return s;
}
/** The name of whoever is at one end: as it is called here, or a domain, or an address. */
std::string endName(const Flow::Side& s) {
  if (const net::Client* c = s.mac.empty() ? nullptr : N->client(s.mac)) return nameOf(*c);
  if (const net::Device* d = s.mac.empty() ? nullptr : N->device(s.mac)) return d->name;
  if (s.region.empty() && !s.name.empty()) return s.name;
  return !s.domain.empty() ? s.domain : !s.name.empty() ? s.name : s.ip;
}
std::optional<View> endView(const Flow::Side& s) {
  if (!s.mac.empty() && N->client(s.mac)) return View{Page::Clients, s.mac};
  if (!s.mac.empty() && N->device(s.mac)) return View{Page::Device, s.mac};
  return std::nullopt;
}
std::string timeOf(double t) {
  static const char* const months[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
  const fc::Wall w = fc::wallOf(t), n = fc::wallOf(fc::unixNow());
  return w.day == n.day && w.month == n.month ? fc::clockOf(t, true) : fc::fmt("%d %s ", w.day, months[std::clamp(w.month, 1, 12) - 1]) + fc::clockOf(t);
}
std::string appOf(const Flow& f) { return f.cat || f.app ? live->past->appName(f.cat, f.app) : ""; }
std::string many(double n) { return n >= 1e6 ? fc::fmt("%.1f M", n / 1e6) : n >= 1e4 ? fc::fmt("%.0f k", n / 1e3) : n >= 1e3 ? fc::fmt("%.1f k", n / 1e3) : fc::fmt("%.0f", n); }

void filter(const net::FlowFilter& f) {
  if (f == g_filter) return;
  g_filter = f;
  g_table.scroll = {}, g_picked.reset();
  dirty(2);
}
void filterBy(const std::function<void(net::FlowFilter&)>& change) {
  net::FlowFilter f = g_filter;
  change(f);
  filter(f);
}

// ---- the filters ---------------------------------------------------------------------------------------------
/** A field that opens a list. Clicked on its cross it goes back to `Any`. Returns 1 to open the list, 2 to clear. */
int picker(const R& r, const char* label, const std::string& value) {
  const bool hov = hover(r), set = !value.empty();
  rfill(r, 7, set ? acc(pal::cyan, 0.13f) : col(pal::panel));
  rstroke(r, 7, set ? acc(pal::cyan, 0.5f) : col(hov ? pal::borderHover : pal::border));
  textC(r.x + 10, r.cy(), F_SMALL, col(set || hov ? pal::text : pal::dim), fit(F_SMALL, set ? value : label, r.w - 32));
  const R x{r.r() - 24, r.y, 24, r.h};
  icon(set ? "M4.800 4.800l6.400 6.400M11.200 4.800l-6.400 6.400" : "M4.5 6.500l3.500 3.500 3.500-3.500", x.x + 5, r.cy() - 7, 14, col(hover(x) && set ? pal::text : pal::soft), 1.4f);
  if (hov) cursor(IDC_HAND);
  if (!clicked(r)) return 0;
  return set && x.has(in.mx, in.my) ? 2 : 1;
}
std::vector<Choice> clientChoices(const std::string& typed) {
  std::vector<Choice> v;
  const std::string q = fc::lower(typed);
  std::vector<const net::Client*> c;
  for (const net::Client& x : N->clients)
    if (q.empty() || fc::lower(nameOf(x) + " " + x.ip + " " + x.host + " " + x.mac).find(q) != std::string::npos) c.push_back(&x);
  std::sort(c.begin(), c.end(), [](const net::Client* a, const net::Client* b) { return a->online != b->online ? a->online : compareText(nameOf(*a), nameOf(*b)) < 0; });
  for (const net::Client* x : c) v.push_back({x->mac, nameOf(*x), x->ip, x->wired ? I_CABLE : I_WIFI, x->online ? acc(hueOf(N->network(x->networkId))) : col(pal::faint)});
  return v;
}
std::vector<Choice> regionChoices(const std::string& typed) {
  std::vector<Choice> v;
  const std::string q = fc::lower(typed);
  for (const auto& s : g_stats)
    if (s)
      for (const net::FlowStats::Item& i : s->regions) {
        const std::string name = countryName(i.key);
        const bool listed = std::any_of(v.begin(), v.end(), [&](const Choice& c) { return c.key == i.key; });
        if (!listed && (q.empty() || fc::lower(name + " " + i.key).find(q) != std::string::npos)) v.push_back({i.key, name, i.key, I_GLOBE, acc(pal::violet)});
      }
  return v;
}
std::vector<Choice> serviceChoices(const std::string& typed) {
  std::vector<Choice> v;
  const std::string q = fc::lower(typed);
  if (const int port = atoi(typed.c_str()); port > 0 && port < 65536) v.push_back({"port " + std::to_string(port), "Port " + std::to_string(port), "Destination port", I_CABLE, acc(pal::up)});
  for (const char* s : kServices)
    if (const std::string name = serviceName(s); q.empty() || fc::lower(name).find(q) != std::string::npos) v.push_back({s, name, "", I_CABLE, acc(pal::cyan)});
  return v;
}
/** Draws the filters from left to right, in as many lines as they need. Returns the height used. */
float filters(const R& r, bool draw) {
  constexpr float kH = 26, kApart = 8;
  float x = r.x, y = r.y;
  const float liveW = textW(F_SMALL, "Live") + 48;
  auto place = [&](float w) {
    if (x > r.x && x + w > r.r() - (y == r.y ? liveW + kApart : 0)) x = r.x, y += kH + kApart;
    const R b{x, y, w, kH};
    x += w + kApart;
    return b;
  };
  const R f = place(std::min(250.f, r.w - liveW - kApart));
  if (draw) {
    if (textField(g_text, f, "Name, IP address or domain", true)) g_typed = now();
    if (key(VK_RETURN) && g_text.focused) g_typed = std::min(g_typed, 1e-9);
    if (g_typed && now() - g_typed > 0.6) g_typed = 0, filterBy([](net::FlowFilter& q) { q.text = fc::trim(g_text.value()); });
    if (g_typed) moving();
  }
  auto pick = [&](const std::vector<std::string>& names, int net::FlowFilter::* which) {
    const R b = place(segmentedW(names));
    if (!draw) return;
    if (const int hit = segmented(b.x, b.y, names, g_filter.*which); hit >= 0) filterBy([&](net::FlowFilter& q) { q.*which = hit; });
  };
  pick({"All", "Allowed", "Blocked"}, &net::FlowFilter::action);
  pick({"All", "Outgoing", "Incoming", "Local"}, &net::FlowFilter::way);
  pick({"Any Risk", "Medium and High", "High"}, &net::FlowFilter::risk);
  auto field = [&](const char* label, const std::string& value, float w, const char* hint, std::vector<Choice> (*make)(const std::string&), void (*took)(net::FlowFilter&, const std::string&)) {
    const R b = place(value.empty() ? w : std::clamp(textW(F_SMALL, value) + 38, w, 220.f));
    if (!draw) return;
    const int hit = picker(b, label, value);
    if (hit == 1) choose(b, hint, make, [took](const std::string& key) { filterBy([&](net::FlowFilter& q) { took(q, key); }); });
    if (hit == 2) filterBy([&](net::FlowFilter& q) { took(q, ""); });
  };
  const net::Client* c = g_filter.mac.empty() ? nullptr : N->client(g_filter.mac);
  const net::Device* d = g_filter.mac.empty() ? nullptr : N->device(g_filter.mac);
  field("Client", c ? nameOf(*c) : d ? d->name : g_filter.mac, 104, "Name or IP address", clientChoices, [](net::FlowFilter& q, const std::string& key) { q.mac = key; });
  field("Country", g_filter.region.empty() ? "" : countryName(g_filter.region), 104, "Country", regionChoices, [](net::FlowFilter& q, const std::string& key) { q.region = key; });
  field("Service", g_filter.port ? "Port " + std::to_string(g_filter.port) : serviceName(g_filter.service), 104, "Service or port", serviceChoices, [](net::FlowFilter& q, const std::string& key) {
    const bool port = fc::startsWith(key, "port ");
    q.service = port ? "" : key, q.port = port ? atoi(key.c_str() + 5) : 0;
  });
  if (draw) {
    textC(r.r() - 40, r.y + kH / 2, F_SMALL, col(pal::dim), "Live", 2);
    if (hover({r.r() - liveW, r.y, liveW, kH})) tip("Show new flows as they arrive");
    if (toggle(r.r(), r.y + kH / 2, g_live)) g_live = !g_live, dirty(2);
  }
  return y + kH - r.y;
}

// ---- the figures at the top -------------------------------------------------------------------------------------
struct Top {
  std::string name, note;
  double n = 0, blocked = 0;
  std::function<void()> act;
};
void topPanel(const R& r, const char* title, uint32_t color, const std::vector<Top>& v, const net::FlowStats& s) {
  panel(r, title, color, "Last " + kPeriods[g_period]);
  if (v.empty()) {
    const R in_{r.x, r.y + 30, r.w, r.h - 34};
    if (!s.error.empty() || s.at) return textC(in_.cx(), in_.cy(), F_BODY, col(pal::dim), s.error.empty() ? "None" : fit(F_BODY, s.error, r.w - 24), 1), void();
    Dyn turns;
    moving();
    return spinner(in_.cx(), in_.cy(), 8, acc(pal::cyan));
  }
  float y = r.y + 36;
  for (const Top& t : v) {
    const R row{r.x + 8, y, r.w - 16, kRow};
    if (row.b() > r.b() - 4) break;
    y += kRow;
    if (t.act && hover(row)) rfill(row, 5, col(pal::row)), cursor(IDC_HAND);
    if (hover(row)) {
      std::vector<TipLine> l = {{t.name, col(pal::text), F_SMALLB}};
      if (!t.note.empty()) l.push_back({t.note, col(pal::text3)});
      l.push_back({fc::fmt("%.0f flows", t.n) + (t.blocked > 0 ? fc::fmt(", %.0f blocked", t.blocked) : ""), col(pal::dim)});
      tip(l);
    }
    const float nw = r.w * 0.5f, x = r.x + 16 + nw + 8, room = r.r() - 62 - x;
    textC(r.x + 16, row.cy(), F_BODY, col(pal::text), fit(F_BODY, t.name, nw));
    const float part = static_cast<float>(t.n / std::max(1.0, v[0].n)), no = static_cast<float>(t.blocked / std::max(1.0, t.n));
    bar({x, row.cy() - 3, room, 6}, part, acc(color));
    if (no > 0 && no < 1 && room * part * no > 1) rfill({x + room * part * (1 - no), row.cy() - 3, room * part * no, 6}, 3, col(pal::bad));
    else if (no >= 1) bar({x, row.cy() - 3, room, 6}, part, col(pal::bad));
    textC(r.r() - 16, row.cy(), F_BODY, col(pal::text3), many(t.n), 2);
    if (t.act && clicked(row)) t.act();
  }
}
/** The largest of each kind. Beside each other over the list, or under each other in a column of their own. */
void tops(const R& r, bool column) {
  const net::FlowStats& s = *g_stats[g_period];
  std::vector<Top> clients, places, stopped, lands;
  for (const auto& i : s.clients) {
    const net::Client* c = N->client(i.key);
    const net::Device* d = N->device(i.key);
    clients.push_back({c ? nameOf(*c) : d ? d->name : i.name.empty() ? i.key : i.name, c ? c->ip : "", i.n, 0, [mac = i.key] { filterBy([&](net::FlowFilter& f) { f.mac = mac; }); }});
  }
  for (const auto& i : s.destinations) places.push_back({i.key, countryName(i.name), i.n, 0, [at = i.key] { g_text.set(at), filterBy([&](net::FlowFilter& f) { f.text = at; }); }});
  for (const auto& i : s.policies) {
    stopped.push_back({i.name, "", i.n, i.n, nullptr});
    if (N->policy(i.key)) stopped.back().note = "Click to open the policy", stopped.back().act = [id = i.key] { go(Page::Firewall, id); };
  }
  for (const auto& i : s.regions) lands.push_back({countryName(i.key), "", i.n, i.blocked, [code = i.key] { filterBy([&](net::FlowFilter& f) { f.region = code; }); }});
  struct Card {
    const char* title;
    uint32_t color;
    const std::vector<Top>* v;
  };
  const Card all[] = {{"TOP CLIENTS", pal::cyan, &clients}, {"TOP DESTINATIONS", pal::down, &places}, {"BLOCKED BY POLICY", pal::bad, &stopped}, {"COUNTRIES", pal::violet, &lands}};
  const int n = column || r.w >= 1240 ? 4 : r.w >= 880 ? 3 : 2;
  for (int i = 0; i < n; i++) {
    const float size = ((column ? r.h : r.w) - (n - 1) * kGap) / n;
    topPanel(column ? R{r.x, r.y + i * (size + kGap), r.w, size} : R{r.x + i * (size + kGap), r.y, size, r.h}, all[i].title, all[i].color, *all[i].v, s);
  }
}

// ---- the list -----------------------------------------------------------------------------------------------------
void list(const R& r) {
  const net::Flows& s = *g_flows;
  const auto& v = s.list;
  std::string sub = v.empty() ? "" : fc::plural(static_cast<long long>(v.size()), "flow", "flows") + " since " + timeOf(s.end ? v.back()->t : std::max(s.back, v.back()->t));
  if (!s.error.empty() && !v.empty()) sub += ". " + s.error;
  panel(r, "FLOWS", pal::cyan, sub);
  if (!g_filter.none() && link(r.r() - 16 - textW(F_SMALL, "Clear Filters"), r.y + 10, F_SMALL, "Clear Filters", acc(pal::cyan))) g_text.clear(), g_typed = 0, filter({});
  Table& t = g_table;
  const bool wide = r.w > 860, wider = r.w > 1100;
  t.cols = {{"", 2.2f}, {"Time", 9}, {"Source", 19}, {"Destination", 27}, {"Service", 10}, {wide ? "App" : "", wide ? 13.f : 0.f}, {"Action", 8}, {wider ? "Policy" : "", wider ? 16.f : 0.f}, {"Data", 8, 2}};
  t.fixed = true;
  t.head({r.x + 8, r.y + 32, r.w - 24, 24});
  const R room{r.x + 8, r.y + 58, r.w - 16, r.h - 64};

  // New flows push the others down. What is being looked at stays where it is.
  static std::shared_ptr<const net::Flows> before;
  if (before && before != g_flows && before->filter == s.filter && t.scroll.target > kRow * 0.5f && !before->list.empty()) {
    const size_t at = std::min(before->list.size() - 1, static_cast<size_t>(t.scroll.target / kRow));
    const std::string& id = before->list[at]->id;
    for (size_t i = at; i < v.size(); i++)
      if (v[i]->id == id) {
        t.scroll.pos += (i - at) * kRow, t.scroll.target += (i - at) * kRow;
        break;
      }
  }
  before = g_flows;

  const int count = static_cast<int>(v.size());
  int cur = -1;
  if (g_picked)
    for (int i = 0; i < count && cur < 0; i++)
      if (v[i]->id == g_picked->id) cur = i;
  if (!count) {
    if (!s.error.empty()) return empty(room, "Flows are not available", s.error + ".");
    if (s.end) return empty(room, "No flows found", s.filter.none() ? "The console has no flows recorded." : "No recorded flow matches these filters.");
    Dyn turns;
    moving();
    spinner(room.cx(), room.cy() - 14, 10, acc(pal::cyan));
    return textC(room.cx(), room.cy() + 14, F_SMALL, col(pal::dim), s.back > 0 && fc::unixNow() - s.back > 60 ? "Searched back to " + timeOf(s.back) : "Loading flows\xE2\x80\xA6", 1), void();
  }
  const int hit = t.rows(room, count + 1, kRow, cur, [&](int i, const R& row, bool hov) {
    if (i == count) {  // the last line says what comes after it
      if (s.end) return textC(row.cx(), row.cy(), F_SMALL, col(pal::dim), "No older flows", 1), void();
      if (count >= 10000) return textC(row.cx(), row.cy(), F_SMALL, col(pal::dim), "Only the latest 10,000 flows are shown. Use the filters to see older ones.", 1), void();
      Dyn turns;
      moving();
      return spinner(row.cx(), row.cy(), 7, acc(pal::cyan));
    }
    const Flow& f = *v[i];
    if (f.risk || !f.threat.empty()) mark(row.x + 14, row.cy(), f.risk > 1 ? 2 : 1);
    const Color ink = col(f.blocked ? pal::text3 : pal::text);
    t.put(row, 1, timeOf(f.t), col(pal::text3));
    for (const Flow::Side* e : {&f.from, &f.to}) {
      // For a lookup, the name that was asked for says more than the server that was asked.
      const R b = t.cell(row, e == &f.from ? 2 : 3);
      const std::string name = endName(*e), more = f.way == Flow::Incoming && e == &f.to ? "" : e->domain != name && !e->domain.empty() ? e->domain : countryName(e->region);
      const float nw = textC(b.x + 8, b.cy(), F_BODY, ink, fit(F_BODY, name, b.w - 14));
      if (!more.empty() && b.w - nw - 26 > 40) textC(b.x + 18 + nw, b.cy(), F_SMALL, col(pal::soft), fit(F_SMALL, more, b.w - nw - 26));
    }
    t.put(row, 4, serviceOf(f), col(pal::text3));
    if (wide) t.put(row, 5, appOf(f), col(pal::text3));
    t.put(row, 6, f.blocked ? "Blocked" : "Allowed", col(f.blocked ? pal::badText : pal::dim));
    if (wider) t.put(row, 7, f.threat.empty() ? f.policy : f.threat, col(f.threat.empty() ? pal::dim : pal::warn));
    if (f.bytes > 0) t.put(row, 8, amount(f.bytes), col(pal::text3));
  });
  int to = !g_text.focused && !overlayOpen() ? t.keys(room, count, kRow, cur) : -1;
  if (hit >= 0 && hit < count) to = hit == cur ? -2 : hit;
  if (to == -2) g_picked.reset(), dirty(2);
  else if (to >= 0) g_picked = v[to], g_sideScroll = {}, dirty(2);
}

// ---- one flow, in full ----------------------------------------------------------------------------------------------
std::vector<Fact> flowFacts(const Flow& f) {
  std::vector<Fact> v;
  v.push_back({"Action", f.blocked ? "Blocked" : "Allowed", f.blocked ? pal::badText : pal::green});
  if (!f.policy.empty()) v.push_back({"Policy", f.policy, pal::text, N->policy(f.policyId) ? std::optional(View{Page::Firewall, f.policyId}) : std::nullopt});
  if (!f.policyKind.empty()) v.push_back({"Policy Type", kindName(f.policyKind)});
  if (!f.threat.empty() && f.threat != f.policy) v.push_back({"Signature", f.threat, pal::warn});
  v.push_back({"Risk", f.risk > 1 ? "High" : f.risk ? "Medium" : "Low", f.risk > 1 ? pal::badText : f.risk ? pal::warn : pal::text});
  v.push_back({"Direction", f.way == Flow::Incoming ? "Incoming" : f.way == Flow::Local ? "Local" : "Outgoing"});
  v.push_back({"Protocol", f.protocol});
  if (!f.service.empty()) v.push_back({"Service", serviceName(f.service)});
  if (const std::string a = appOf(f); !a.empty()) {
    v.push_back({"App", a});
    if (const std::string c = live->past->catName(f.cat); !c.empty() && c != a) v.push_back({"Category", c});
  }
  const auto moment = [](double t) { return fc::dayOf(t) + ", " + fc::clockOf(t, true); };
  if (f.began > 0) v.push_back({"Start Time", moment(f.began)});
  v.push_back({f.began > 0 ? "End Time" : "Time", moment(f.ended > 0 ? f.ended : f.t)});
  if (f.began > 0 && f.ended > f.began) v.push_back({"Duration", fc::spanOf(f.ended - f.began)});
  if (f.count > 1) v.push_back({"Connections", std::to_string(f.count)});
  // Which way is which can only be told for what was opened from the inside.
  if (f.bytes > 0 && f.way == Flow::Outgoing) v.push_back({"Traffic", "\xE2\x86\x93 " + amount(f.down) + "  \xE2\x86\x91 " + amount(f.up)});
  else if (f.bytes > 0) v.push_back({"Traffic", amount(f.bytes)});
  if (f.packets > 0) v.push_back({"Packets", std::to_string(f.packets)});
  return v;
}
std::vector<Fact> endFacts(const Flow::Side& s) {
  std::vector<Fact> v;
  auto filterFact = [&](Fact f, const std::function<void(net::FlowFilter&)>& change) {
    f.act = "Filter", f.run = [change] { filterBy(change); };
    v.push_back(std::move(f));
  };
  const std::optional<View> page = endView(s);
  const std::string name = endName(s);
  if (page) filterFact({"Name", name, pal::text, page}, [mac = s.mac](net::FlowFilter& f) { f.mac = mac; });
  else if (name != s.ip && name != s.domain) v.push_back({"Name", name});
  if (!s.domain.empty()) v.push_back({"Domain", s.domain, pal::text, std::nullopt, true});
  if (!s.ip.empty()) v.push_back({"IP Address", s.ip, pal::text, std::nullopt, true});
  if (!s.mac.empty()) v.push_back({"MAC Address", s.mac, pal::text, std::nullopt, true});
  if (s.port) v.push_back({"Port", std::to_string(s.port)});
  if (!s.network.empty()) v.push_back({"Network", s.network});
  if (!s.zone.empty()) v.push_back({"Zone", s.zone});
  if (!s.region.empty()) filterFact({"Country", countryName(s.region)}, [code = s.region](net::FlowFilter& f) { f.region = code; });
  return v;
}
void details(const R& r) {
  const std::shared_ptr<const Flow> f = g_picked;  // a click below may let go of it
  auto parts = [&](float y, bool draw) {
    y = factPanel({r.x, y, r.w, 0}, "FLOW DETAILS", pal::cyan, "", flowFacts(*f), draw) + kGap;
    y = factPanel({r.x, y, r.w, 0}, "SOURCE", pal::teal, "", endFacts(f->from), draw) + kGap;
    return factPanel({r.x, y, r.w, 0}, "DESTINATION", pal::down, "", endFacts(f->to), draw);
  };
  const R room{r.x, r.y, r.w + 10, r.h};  // the bar stands in the margin
  const float need = parts(0, false);
  pushClip(room);
  parts(r.y - scroll(g_sideScroll, room, need), true);
  const R x{r.r() - 34, r.y - g_sideScroll.pos + 6, 24, 24};
  if (hover(x)) rfill(x, 6, col(pal::btnHover)), cursor(IDC_HAND), tip("Close (Esc)");
  icon("M4.800 4.800l6.400 6.400M11.200 4.800l-6.400 6.400", x.x + 4, x.y + 4, 16, col(hover(x) ? pal::text : pal::dim), 1.4f);
  if (clicked(x)) g_picked.reset(), dirty(2);
  popClip();
}
}  // namespace

void showFlows(const net::FlowFilter& f) {
  g_text.set(f.text), g_typed = 0;
  filter(f);
  go(Page::Flows);
}

void flowsPage(const R& page) {
  static View last;
  if (last != view()) {
    last = view();
    if (!last.id.empty()) g_text.clear(), filter({last.id});
  }
  net::Past& past = *live->past;
  past.wantNames();
  // Near the end of what is there, more is fetched.
  const bool more = !g_flows || g_flows->list.size() * kRow < g_table.scroll.target + G.H + 1400;
  latest(g_flows, past.flows(g_filter, g_live, more));
  latest(g_stats[g_period], past.stats(g_period));
  const net::FlowStats& s = *g_stats[g_period];
  double allowed = 0, blocked = 0, risky = 0;
  for (int i = 0; i < 3; i++) allowed += s.allowed[i], blocked += s.blocked[i], risky += i ? s.allowed[i] + s.blocked[i] : 0;
  std::vector<std::string> about;
  if (s.at) about = {many(allowed + blocked) + " flows in the last " + kPeriods[g_period], allowed + blocked > 0 ? fc::fmt("%.1f%% blocked", blocked / (allowed + blocked) * 100) : "", many(risky) + " medium or high risk"};
  const R a = header(page, "Flows", about, [](float right, float cy) {
    const float w = segmentedW(kPeriods);
    const int hit = segmented(right - w, cy - 13, kPeriods, g_period);
    if (hit >= 0) g_period = hit, dirty(2);
    return right - w - 10;
  });
  latest(g_stats[g_period], past.stats(g_period));  // another period may have been picked just now
  if (g_picked && !overlayOpen() && !g_text.focused && key(VK_ESCAPE)) g_picked.reset(), dirty(2);

  const float fh = filters({a.x, a.y, a.w, 0}, false);
  filters({a.x, a.y, a.w, 0}, true);
  R rest{a.x, a.y + fh + kGap, a.w, a.h - fh - kGap};
  const bool column = a.w > 1900;  // room for a column of its own
  const float sw = column ? 420.f : 352.f;
  if (column) {
    const R side{rest.r() - sw, rest.y, sw, rest.h};
    if (g_picked) details(side);
    else tops(side, true);
    return list({rest.x, rest.y, rest.w - sw - kGap, rest.h});
  }
  if (g_picked && rest.w < 760) return details(rest);  // one at a time in a narrow window
  if (g_picked) {
    details({rest.r() - sw, rest.y, sw, rest.h});
    rest.w -= sw + kGap;
  }
  if (rest.h > 470) {
    const float h = 44 + kRow * std::clamp(std::floor((rest.h - 380) / 60), 3.f, 8.f);
    tops({rest.x, rest.y, rest.w, h}, false);
    rest.y += h + kGap, rest.h -= h + kGap;
  }
  list(rest);
}

}  // namespace app
