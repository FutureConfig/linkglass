// What the gateway stops: who tried what and why, everything that is set up to block, and what can be done about a flow.
#include "../app.h"
#include "blocks.h"

namespace app {

namespace {
using net::Barrier;
using net::Blocking;
using net::Exclusion;
using net::Flow;
using net::Group;
using net::Reason;

int g_tab = 0, g_period = 1, g_scope = 0, g_type = 0, g_kind = 0;
bool g_whole = false;   // the whole period is wanted, for a file
bool g_narrow = false;  // in a narrow window: intrusion prevention instead of the rules
std::string g_mac;      // only what this client is part of
std::shared_ptr<const net::Flows> g_flows;
std::shared_ptr<const net::FlowStats> g_stats[4];
std::vector<Group> g_groups;  // of g_flows, within the period
std::string g_picked, g_rule;
Table g_table{-1, false, {}, {}, {}}, g_rules{-1, false, {}, {}, {}};
Scroll g_sideScroll, g_rulesScroll;
constexpr float kRow = 24;
const std::vector<std::string> kTabs = {"Traffic", "Rules"}, kPeriods = {"1 h", "24 h", "7 d", "30 d"};
const double kSpans[] = {3600, 86400, 7 * 86400., 30 * 86400.};
/** What the console can filter by. It has no word of its own for region blocking, which comes under protection. */
const std::pair<const char*, const char*> kTypes[] = {{"", ""}, {"FIREWALL", "Firewall Policy"}, {"INTRUSION_PREVENTION", "Intrusion Prevention"}, {"CONTENT_FILTERING", "Content Filtering"}, {"AD_BLOCKING", "Ad Blocking"}, {"PROTECTION", "Protection"}};

// ---- the boxes that ask what exactly to allow, to block or to leave alone ------------------------------------------
/** An address, with the name of who has it. */
std::string addressOf(const Flow::Side& s) {
  const std::string name = endName(s);
  return s.ip + (name.empty() || name == s.ip || (!N->client(s.mac) && !N->device(s.mac)) ? "" : " (" + name + ")");
}

struct Plan {
  std::shared_ptr<const Flow> f;
  std::vector<Blocking::What> whats;
  std::vector<Blocking::Who> whos;
  int what = 0, who = 0;
  bool timed = false, whole = false;  // at certain times; all day on certain days
  uint8_t days = 127;
  TextField from, until;
  std::string called(Blocking::What w) const { return w == Blocking::App ? appOf(*f) : w == Blocking::Country ? countryName((f->way == Flow::Incoming ? f->from : f->to).region) : ""; }
  net::Change change(Blocking::What w, Blocking::Who by, const net::Hours& h = {}) const { return net::blocking(*N, *f, {w, by, h}, called(w)); }
};
Plan planFor(const std::shared_ptr<const Flow>& f) {
  Plan p{f, net::whats(*f), net::whos(*N, *f)};
  if (appOf(*f).empty()) std::erase(p.whats, Blocking::App);  // its name isn't known yet
  p.from.set("21:00"), p.until.set("07:00");
  return p;
}
float blockForm(Plan& p, const R& r, net::Change& c, std::string& wrong, bool draw) {
  const Flow& f = *p.f;
  const bool in_ = f.way == Flow::Incoming;
  const Flow::Side &away = in_ ? f.from : f.to, &home = in_ ? f.to : f.from;
  const Blocking::What what = p.whats[p.what];
  const Blocking::Who who = p.whos[p.who];
  net::Hours h;
  if (p.timed) {
    const int from = net::minutesOf(p.from.value()), until = net::minutesOf(p.until.value());
    h.days = p.days;
    if (!p.whole && (from < 0 || until < 0)) wrong = "Enter times such as 21:00.";
    else if (!p.whole) h.from = from, h.until = until;
  }
  c = p.change(what, who, h);
  const net::Match& inner = in_ ? c.rule->policy.to : c.rule->policy.from;
  const net::Network* w = who == Blocking::Network && !inner.values.empty() ? N->network(inner.values[0]) : nullptr;

  Lines l{r, draw};
  std::vector<std::string> names;
  for (Blocking::What k : p.whats) names.push_back(k == Blocking::Address ? "IP Address" : k == Blocking::Domain ? "Domain" : k == Blocking::App ? "App" : "Country");
  if (const int hit = l.pick(in_ ? "Source" : "Destination", names, p.what, what == Blocking::Address ? addressOf(away) : what == Blocking::Domain ? away.domain : p.called(what)); hit >= 0) p.what = hit, dirty(2);
  names.clear();
  for (Blocking::Who k : p.whos) names.push_back(k == Blocking::Client ? "Client" : k == Blocking::Network ? "Network" : "Zone");
  if (const int hit = l.pick(in_ ? "Destination" : "Source", names, p.who, who == Blocking::Client ? endName(home) : w ? w->name : net::zoneName(*N, inner.zoneId)); hit >= 0) p.who = hit, dirty(2);
  if (const int hit = l.pick("Schedule", {"Always", "Custom"}, p.timed); hit >= 0) p.timed = hit != 0, dirty(2);
  if (!p.timed) return l.end();

  l.name("Days");
  constexpr float kApart = 5;
  const float cw = (r.w - l.names - 6 * kApart) / 7;
  static const char* const days[] = {"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"};
  for (int i = 0; draw && i < 7; i++)
    if (chip({r.x + l.names + i * (cw + kApart), l.y, cw, 26}, days[i], p.days >> i & 1)) p.days ^= 1 << i, dirty(2);
  l.y += 38;
  l.name("Time");
  if (draw) {
    const float x = r.x + l.names;
    if (checkbox(r.r() - 74, l.y + 4, "All Day", p.whole)) p.whole = !p.whole, dirty(2);
    if (!p.whole) {
      l.fields = {&p.from, &p.until};
      bool typed = textField(p.from, {x, l.y - 1, 66, 28}, "21:00");
      textC(x + 78, l.y + 13, F_BODY, col(pal::dim), "to", 1);
      typed |= textField(p.until, {x + 90, l.y - 1, 66, 28}, "07:00");
      if (typed) dirty(2);
      if (h.from > h.until || (h.from && h.from == h.until)) textC(x + 164, l.y + 13, F_SMALL, col(pal::dim), "next day");
    }
  }
  l.y += 42;
  return l.end();
}
void block(const std::shared_ptr<const Flow>& f) {
  auto p = std::make_shared<Plan>(planFor(f));
  if (p->whats.empty() || p->whos.empty()) return;
  ask(p->change(p->whats[0], p->whos[0]), [p](const R& r, net::Change& c, std::string& wrong, bool draw) { return blockForm(*p, r, c, wrong, draw); });
}
void allow(const std::shared_ptr<const Flow>& f) {
  if (!net::toDomain(*f)) return ask(net::allowing(*N, *f));
  ask(net::allowing(*N, *f), [f, named = std::make_shared<int>(0)](const R& r, net::Change& c, std::string&, bool draw) {
    Lines l{r, draw};
    if (const int hit = l.pick("Destination", {"IP Address", "Domain"}, *named, *named ? f->to.domain : f->to.ip); hit >= 0) *named = hit, dirty(2);
    c = net::allowing(*N, *f, *named ? Blocking::Domain : Blocking::Address);
    return l.end();
  });
}
/** For which of its two addresses a flow is to be left alone, or for `all` traffic. */
void spare(const std::shared_ptr<const Flow>& f, bool all) {
  std::vector<std::pair<std::string, Exclusion::Way>> ways;
  if (all) ways.push_back({"All Traffic", Exclusion::Both});
  if (!f->from.ip.empty()) ways.push_back({"Source", Exclusion::Source});
  if (!f->to.ip.empty()) ways.push_back({"Destination", Exclusion::Destination});
  if (ways.empty()) return;
  auto make = [f, all](Exclusion::Way w) { return all ? net::suppression(*f, w) : net::exclusion(*f, w); };
  // Without anything else to go by it is the address on the internet.
  const auto cur = std::make_shared<int>(!all && ways.size() > 1 && f->way == Flow::Outgoing ? 1 : 0);
  ask(make(ways[*cur].second), [f, ways, make, cur, all](const R& r, net::Change& c, std::string&, bool draw) {
    Lines l{r, draw};
    std::vector<std::string> names;
    for (const auto& w : ways) names.push_back(w.first);
    const Exclusion::Way w = ways[*cur].second;
    if (const int hit = l.pick(all ? "Applies To" : "IP Address", names, *cur, w == Exclusion::Both ? "Every source and destination" : addressOf(w == Exclusion::Source ? f->from : f->to)); hit >= 0) *cur = hit, dirty(2);
    c = make(ways[*cur].second);
    return l.end();
  });
}
/** An address that somebody types. */
void exclude() {
  struct Typed {
    TextField field;
    int way = 0;
  };
  auto t = std::make_shared<Typed>();
  t->field.focused = true;
  ask(net::listing({}, true), [t](const R& r, net::Change& c, std::string&, bool draw) {
    Lines l{r, draw};
    l.type("Address", t->field, "IP address or subnet");
    static const char* const about[] = {"Traffic from and to this address", "Traffic from this address", "Traffic to this address"};
    if (const int hit = l.pick("Direction", {"Both", "Source", "Destination"}, t->way, about[t->way]); hit >= 0) t->way = hit, dirty(2);
    Exclusion e;
    const std::string s = fc::trim(t->field.value());
    if (!net::targeted(s, e)) e.value = s;
    e.way = static_cast<Exclusion::Way>(t->way);
    c = net::listing(e, true);
    return l.end();
  }, true);
}

/** Why none of these can be done, or nothing if one of them can. */
std::string noneOf(const std::vector<net::Change>& v) {
  std::string why;
  for (const net::Change& c : v) {
    const std::string no = net::barred(*N, c);
    if (no.empty()) return "";
    if (why.empty()) why = no;
  }
  return why.empty() ? "The console gives no address for this traffic." : why;
}
struct Acts {
  std::vector<Fact> facts;
  std::string note;
};
/** Stopped because of a list of addresses, such as "Malicious Hosts", and not for what the traffic looks like. */
bool fromList(const Flow& f) { return !f.signature && !f.threat.empty() && f.threat == titled(f.category); }
Acts actsFor(const std::shared_ptr<const Flow>& f) {
  Acts a;
  auto add = [&](const char* name, const char* label, std::string no, std::function<void()> run) {
    a.facts.push_back({name, "", pal::text});
    Fact& x = a.facts.back();
    x.act = label, x.no = std::move(no), x.run = std::move(run);
  };
  const Reason why = net::reasonOf(*N, *f);
  if (f->blocked && why == Reason::Threat) {
    add("Exclude Address", "Exclude", noneOf({net::exclusion(*f, Exclusion::Source), net::exclusion(*f, Exclusion::Destination)}), [f] { spare(f, false); });
    if (fromList(*f)) a.note = "Blocked by a list of known addresses. There is no signature to suppress.";
    else add("Suppress Signature", "Suppress", noneOf({net::suppression(*f), net::suppression(*f, Exclusion::Source), net::suppression(*f, Exclusion::Destination)}), [f] { spare(f, true); });
  } else if (f->blocked && why == Reason::Region) {
    a.note = "Region blocking runs before firewall policies.";
    add("Countries", "Edit", net::barred(*N, net::saving(N->regions, std::make_shared<net::Item>(N->regions).get())), editRegions);
  } else if (f->blocked && (why == Reason::Ads || why == Reason::Content)) {
    if (const net::ContentFilter* x = net::filterOf(*N, *f, a.note))
      add("Allow Domain", "Allow", net::barred(*N, net::passing(*x, f->to.domain)), [f] {
        std::string no;
        if (const net::ContentFilter* y = net::filterOf(*N, *f, no)) ask(net::passing(*y, f->to.domain));
      });
  } else if (f->blocked) {
    a.note = net::unallowable(*N, *f);
    std::vector<net::Change> v = {net::allowing(*N, *f)};
    if (net::toDomain(*f)) v.push_back(net::allowing(*N, *f, Blocking::Domain));
    if (a.note.empty()) add("Allow This Traffic", "Allow", noneOf(v), [f] { allow(f); });
  }
  if (!f->blocked || why == Reason::Threat) {
    const Plan p = planFor(f);
    std::vector<net::Change> v;
    for (Blocking::What w : p.whats)
      for (Blocking::Who k : p.whos) v.push_back(p.change(w, k));
    add(f->way == Flow::Incoming ? "Block Source" : "Block Destination", "Block", noneOf(v), [f] { block(f); });
  }
  return a;
}
}  // namespace

std::optional<View> policyView(const Flow& f) {
  if (N->policy(f.policyId)) return View{Page::Firewall, f.policyId};
  const Reason why = net::reasonOf(*N, f);
  if (why == Reason::Region) return View{Page::Blocked, "rules:region"};
  if (why == Reason::Ads || why == Reason::Content)
    for (const net::ContentFilter& x : N->filters)
      if (x.name == f.policy) return View{Page::Blocked, "rules:" + x.id};
  return std::nullopt;
}
float actionPanel(const R& r, const std::shared_ptr<const Flow>& f, bool draw) {
  static std::shared_ptr<const Flow> of;
  static uint64_t at = 0;
  static Acts a;
  const Reason why = f->blocked ? net::reasonOf(*N, *f) : Reason::Other;
  if (why == Reason::Threat) live->want("exclusions", 30);
  if (why == Reason::Region) live->want("regions", 30);
  if (why == Reason::Ads || why == Reason::Content) live->want("filters", 30);
  if (of != f || at != news) of = f, at = news, a = actsFor(f);
  return factPanel(r, "ACTIONS", pal::orange, "", a.facts, draw, a.note);
}

namespace {
// ---- the traffic -------------------------------------------------------------------------------------------------------
net::FlowFilter asked() {
  net::FlowFilter f;
  f.action = 2, f.mac = g_mac, f.type = kTypes[g_type].first;
  f.way = g_scope == 1 ? 4 : g_scope ? 2 : 0;
  if (g_scope == 3) f.ports = net::forwardedPorts(*N);
  return f;
}
void again() { g_table.scroll = {}, g_picked.clear(), dirty(2); }
/** The groups, worked out again when there are other flows or another policy or port forward. */
void gather(double from) {
  static std::shared_ptr<const net::Flows> of;
  static double when = 0;
  double is = std::floor(from / 60);
  for (const char* part : {"policies", "forwards"})
    if (const auto it = N->fetched.find(part); it != N->fetched.end()) is += it->second;
  if (of == g_flows && when == is) return;
  of = g_flows, when = is;
  std::vector<std::shared_ptr<const Flow>> v;
  for (const auto& f : g_flows->list)
    if (f->t >= from) v.push_back(f);
  g_groups = net::grouped(*N, v);
  dirty(2);
}
std::string policyIn(const Flow& f) { return !f.threat.empty() ? f.threat : !f.policy.empty() ? f.policy : f.policyKind == "CONNTRACK" ? "Connection Tracking" : titled(f.policyKind); }
/** "TCP 22, 23, 2323 +9" */
std::string portsIn(const Group& g, float maxW) {
  const std::string proto = g.last->protocol;
  if (g.ports.empty()) return proto;
  const size_t n = g.ports.size();
  std::string s;
  for (size_t k = std::min(n, static_cast<size_t>(std::max(1.f, maxW / 18))); k > 0; k--) {
    s = proto + " ";
    for (size_t i = 0; i < k; i++) s += (i ? ", " : "") + std::to_string(g.ports[i]);
    if (k < n) s += " +" + std::to_string(n - k);
    if (textW(F_BODY, s) <= maxW) break;
  }
  return s;
}

/** The policies that block without a word in the log, each with the switch that changes that. */
void silentPanel(const R& r, const std::vector<const net::Policy*>& v) {
  panel(r, "NOT IN THE FLOW LOG", pal::warn, "Flow logging is off");
  float y = r.y + 36;
  for (const net::Policy* p : v) {
    const R row{r.x + 8, y, r.w - 16, kRow};
    if (row.b() > r.b() - 4) break;
    y += kRow;
    const std::string where = net::zoneName(*N, p->from.zoneId) + " to " + net::zoneName(*N, p->to.zoneId), hits = roughly(static_cast<double>(p->hits));
    const R sw{r.r() - 52, row.y, 44, kRow}, rest{row.x, row.y, sw.x - row.x, kRow};
    const net::Change c{net::Change::Reporting, p->id, 0, true};
    const std::string no = net::barred(*N, c);
    if (hover(rest)) {
      rfill(row, 5, col(pal::row)), cursor(IDC_HAND);
      tip({{p->name.empty() ? "Unnamed" : p->name, col(pal::text), F_SMALLB}, {where + ": " + net::describe(*N, *p), col(pal::text3)}, {withCommas(p->hits) + " hits" + (p->lastHit > 0 ? ", the last " + fc::agoOf(p->lastHit) : ""), col(pal::dim)}});
    }
    if (hover(sw)) tip(no.empty() ? "Flow logging" : no);
    if (clicked(rest)) go(Page::Firewall, p->id);
    if (toggle(r.r() - 16, row.cy(), false, no.empty())) ask(c);
    const float hw = textC(sw.x - 6, row.cy(), F_BODY, col(pal::text3), hits, 2), room = sw.x - 6 - hw - 12 - (r.x + 16);
    const float nw = textC(r.x + 16, row.cy(), F_BODY, col(pal::text), fit(F_BODY, p->name.empty() ? "Unnamed" : p->name, room));
    if (room - nw > 60) textC(r.x + 24 + nw, row.cy(), F_SMALL, col(pal::soft), fit(F_SMALL, where, room - nw - 8));
  }
}
void cards(const R& r) {
  const net::FlowStats& s = *g_stats[g_period];
  std::vector<Top> why, who, what;
  double by[net::kReasons] = {}, listed = 0, all = 0;
  for (const auto& i : s.policies) by[static_cast<int>(net::reasonOf(*N, i))] += i.n, listed += i.n;
  for (double n : s.blocked) all += n;
  by[static_cast<int>(Reason::Other)] += std::max(0.0, all - listed);
  for (int i = 0; i < net::kReasons; i++) {
    if (by[i] <= 0) continue;
    static const int types[net::kReasons] = {1, 1, 2, 5, 4, 3, 5, 0};
    why.push_back({net::reasonName(static_cast<Reason>(i)), "", by[i]});
    if (types[i]) why.back().act = [t = types[i]] { g_type = g_type == t ? 0 : t, again(); };
  }
  std::stable_sort(why.begin(), why.end(), [](const Top& a, const Top& b) { return a.n > b.n; });
  for (const auto& i : s.stopped) {
    const net::Client* c = N->client(i.key);
    const net::Device* d = N->device(i.key);
    who.push_back({c ? nameOf(*c) : d ? d->name : i.name.empty() ? i.key : i.name, c ? c->ip : d ? d->ip : "", i.n, 0, [mac = i.key] { g_mac = g_mac == mac ? "" : mac, again(); }});
  }
  for (const auto& i : s.policies) {
    what.push_back({i.name.empty() ? net::reasonName(net::reasonOf(*N, i)) : i.name, net::reasonName(net::reasonOf(*N, i)), i.n});
    if (N->policy(i.key)) what.back().act = [id = i.key] { go(Page::Firewall, id); };
  }
  const auto quiet = net::unlisted(*N);
  const std::string none = !s.error.empty() ? s.error : s.at ? "None" : "", last = "Last " + kPeriods[g_period];
  const int most = r.w >= 1240 ? 4 : r.w >= 880 ? 3 : 2, n = std::min(most, quiet.empty() ? 3 : 4);
  const float w = (r.w - (n - 1) * kGap) / n;
  int at = 0;
  auto place = [&] { return R{r.x + at++ * (w + kGap), r.y, w, r.h}; };
  topPanel(place(), "BLOCKED BY REASON", pal::bad, last, why, none, "blocked");
  if (n > 2 || quiet.empty()) topPanel(place(), "TOP BLOCKED CLIENTS", pal::cyan, last, who, none, "blocked");
  if (n > 3 || (n > 2 && quiet.empty())) topPanel(place(), "TOP POLICIES AND SIGNATURES", pal::orange, last, what, none, "blocked");
  if (!quiet.empty()) silentPanel(place(), quiet);
}

float filters(const R& r, bool draw) {
  Shelf shelf{r};
  std::vector<std::string> scopes = {"All", "From Inside", "From Outside"};
  if (!net::forwardedPorts(*N).empty()) scopes.push_back("Forwarded Ports");
  const R b = shelf.place(segmentedW(scopes));
  if (draw)
    if (const int hit = segmented(b.x, b.y, scopes, g_scope); hit >= 0 && hit != g_scope) g_scope = hit, again();
  auto field = [&](const char* label, const std::string& value, const char* hint, std::vector<Choice> (*make)(const std::string&), void (*took)(const std::string&)) {
    const R at = shelf.place(value.empty() ? 104.f : std::clamp(textW(F_SMALL, value) + 38, 104.f, 220.f));
    if (!draw) return;
    const int hit = picker(at, label, value);
    if (hit == 1) choose(at, hint, make, [took](const std::string& key) { took(key), again(); });
    if (hit == 2) took(""), again();
  };
  field("Reason", kTypes[g_type].second, "Reason", [](const std::string& typed) {
    std::vector<Choice> v;
    for (int i = 1; i < static_cast<int>(std::size(kTypes)); i++)
      if (fc::lower(kTypes[i].second).find(fc::lower(typed)) != std::string::npos) v.push_back({std::to_string(i), kTypes[i].second, "", I_BLOCKED, acc(pal::orange)});
    return v;
  }, [](const std::string& key) { g_type = std::clamp(atoi(key.c_str()), 0, static_cast<int>(std::size(kTypes)) - 1); });
  const net::Client* c = g_mac.empty() ? nullptr : N->client(g_mac);
  const net::Device* d = g_mac.empty() ? nullptr : N->device(g_mac);
  field("Client", c ? nameOf(*c) : d ? d->name : g_mac, "Name or IP address", clientChoices, [](const std::string& key) { g_mac = key; });
  return shelf.height();
}

Rows groupRows() {
  Rows o = {{"First Seen", "Last Seen", "Direction", "Source", "Source IP", "Source MAC", "Source Country", "Destination", "Destination IP", "Destination Domain", "Destination Country", "Protocol", "Destination Ports", "Forwarded", "Reason", "Policy", "Signature", "Risk", "Attempts"}};
  auto land = [](const Flow::Side& s) { return s.region.empty() ? "" : countryName(s.region); };
  for (const Group& g : g_groups) {
    const Flow& f = *g.last;
    std::vector<std::string> ports;
    for (int p : g.ports) ports.push_back(std::to_string(p));
    o.push_back({stamp(g.first), stamp(f.t), wayName(f.way), endName(f.from), f.from.ip, f.from.mac, land(f.from), endName(f.to), f.to.ip, f.to.domain, land(f.to), f.protocol, fc::join(ports, " "), g.forwarded ? "Yes" : "No", net::reasonName(g.reason), f.policy, f.threat == f.policy ? "" : f.threat, f.risk > 1 ? "High" : f.risk ? "Medium" : "Low", std::to_string(g.count)});
  }
  return o;
}
void list(const R& r, double from) {
  const net::Flows& s = *g_flows;
  int attempts = 0;
  double oldest = fc::unixNow();
  for (const Group& g : g_groups) attempts += g.count, oldest = std::min(oldest, g.first);
  std::string sub = g_groups.empty() ? "" : withCommas(attempts) + (attempts == 1 ? " attempt since " : " attempts since ") + timeOf(s.end || s.back <= from ? oldest : std::max(s.back, from), false);
  if (!s.error.empty() && !g_groups.empty()) sub += ". " + s.error;
  const bool filtered = g_scope || g_type || !g_mac.empty();
  panel(r, "BLOCKED TRAFFIC", pal::bad, sub, filtered ? 110.f : 30.f);
  const float before = exportButton(r.r() - 10, r.y + 18, "blocked traffic", groupRows, [&] {
    g_whole = !s.end && s.back > from && s.error.empty() && s.list.size() < 10000;
    const double now_ = fc::unixNow();
    return g_whole ? static_cast<float>(std::clamp(std::max((now_ - s.back) / (now_ - from), s.list.size() / 10000.), 0., 0.99)) : 1.f;
  });
  if (filtered && link(before - 8 - textW(F_SMALL, "Clear Filters"), r.y + 10, F_SMALL, "Clear Filters", acc(pal::cyan))) g_scope = g_type = 0, g_mac.clear(), again();
  Table& t = g_table;
  const bool wide = r.w > 820, wider = r.w > 1060;
  t.cols = {{"", 2}, {"Last Seen", 10}, {"Source", 20}, {"Destination", 17}, {"Ports", 20.5f}, {wider ? "Reason" : "", wider ? 14.f : 0.f}, {wide ? "Policy or Signature" : "Policy", 20.5f}, {"Attempts", r.w > 760 ? 9.f : 11.f, 2}};
  t.fixed = true;
  t.head({r.x + 8, r.y + 32, r.w - 24, 24});
  const R room{r.x + 8, r.y + 58, r.w - 16, r.h - 64};
  const int count = static_cast<int>(g_groups.size());
  const bool whole = s.end || s.back <= from || s.list.size() >= 10000;
  if (!count) {
    if (!s.error.empty()) return empty(room, "Flows are not available", s.error + ".");
    if (whole) return empty(room, "No blocked traffic", g_scope || g_type || !g_mac.empty() ? "No recorded flow matches these filters." : "The flow log has no blocked traffic from this period.");
    Dyn turns;
    moving();
    return spinner(room.cx(), room.cy() - 14, 10, acc(pal::cyan));
  }
  int cur = -1;
  for (int i = 0; i < count && cur < 0; i++)
    if (g_groups[i].key == g_picked) cur = i;
  const int hit = t.rows(room, count + 1, kRow, cur, [&](int i, const R& row, bool hov) {
    if (i == count) {  // the last line says what comes after it
      // The console keeps fewer flows than it counts, so the figures at the top can go back further.
      if (s.list.size() >= 10000) return textC(row.cx(), row.cy(), F_SMALL, col(pal::dim), "Only the latest 10,000 flows are shown. Use the filters to see older ones.", 1), void();
      if (whole) return textC(row.cx(), row.cy(), F_SMALL, col(pal::dim), s.end && !s.list.empty() && s.list.back()->t > from + 1800 ? "The flow log doesn't go back any further" : "No older flows in this period", 1), void();
      Dyn turns;
      moving();
      return spinner(row.cx(), row.cy(), 7, acc(pal::cyan));
    }
    const Group& g = g_groups[i];
    const Flow& f = *g.last;
    if (f.risk > 1) mark(row.x + 13, row.cy(), 2);
    t.put(row, 1, timeOf(f.t), col(pal::text3));
    for (const Flow::Side* e : {&f.from, &f.to}) {
      const R b = t.cell(row, e == &f.from ? 2 : 3);
      const std::string name = endName(*e), more = f.way == Flow::Incoming && e == &f.to ? "" : e->domain != name && !e->domain.empty() ? e->domain : countryName(e->region);
      const float nw = textC(b.x + 8, b.cy(), F_BODY, col(pal::text), fit(F_BODY, name, b.w - 14));
      if (!more.empty() && b.w - nw - 26 > 40) textC(b.x + 18 + nw, b.cy(), F_SMALL, col(pal::soft), fit(F_SMALL, more, b.w - nw - 26));
    }
    const R b = t.cell(row, 4);
    const float gw = g.forwarded ? textW(F_NOTE, "Forwarded") + 8 : 0;
    const std::string ports = portsIn(g, b.w - 14 - gw);
    const bool tagged = g.forwarded && textW(F_BODY, ports) + gw <= b.w - 14;  // otherwise the colour says it
    const float pw = textC(b.x + 8, b.cy(), F_BODY, g.forwarded && !tagged ? acc(pal::warn) : col(pal::text3), fit(F_BODY, ports, b.w - 14));
    if (tagged) textC(b.x + 16 + pw, b.cy(), F_NOTE, acc(pal::warn), "Forwarded");
    if (hov && g.forwarded && b.has(in.mx, in.my))
      if (const net::Forward* w = net::forwardOf(*N, f)) tip("Port " + std::to_string(f.to.port) + " is forwarded to " + net::whoHas(*N, w->to));
    if (wider) t.put(row, 5, net::reasonName(g.reason), col(pal::dim));
    t.put(row, 6, policyIn(f), col(f.threat.empty() ? pal::text3 : pal::warn));
    t.put(row, 7, withCommas(g.count), col(g.count > 1 ? pal::text : pal::dim));
  });
  int to = !overlayOpen() ? t.keys(room, count, kRow, cur) : -1;
  if (hit >= 0 && hit < count) to = hit == cur ? -2 : hit;
  if (to == -2) g_picked.clear(), dirty(2);
  else if (to >= 0) g_picked = g_groups[to].key, g_sideScroll = {}, dirty(2);
}

std::vector<Fact> groupFacts(const Group& g) {
  const Flow& f = *g.last;
  const auto moment = [](double t) { return fc::dayOf(t) + ", " + fc::clockOf(t, true); };
  std::vector<Fact> v = {{"Reason", net::reasonName(g.reason), pal::badText}};
  if (fromList(f)) v.push_back({"Threat List", f.threat, pal::warn});
  else if (!f.threat.empty()) v.push_back({"Signature", f.threat, pal::warn});
  else v.push_back({"Policy", policyIn(f), pal::text, policyView(f)});
  if (!f.category.empty() && !fromList(f)) v.push_back({"Category", titled(f.category)});
  v.push_back({"Risk", f.risk > 1 ? "High" : f.risk ? "Medium" : "Low", f.risk > 1 ? pal::badText : f.risk ? pal::warn : pal::text});
  v.push_back({"Direction", wayName(f.way)});
  v.push_back({"Attempts", withCommas(g.count)});
  if (g.first < f.t - 1) v.push_back({"First Seen", moment(g.first)});
  v.push_back({"Last Seen", moment(f.t)});
  v.push_back({"Protocol", f.protocol});
  if (g.ports.size() > 1) {
    std::string s;
    for (int p : g.ports) s += (s.empty() ? "" : ", ") + std::to_string(p);
    v.push_back({withCommas(static_cast<int64_t>(g.ports.size())) + " Ports", s});
  }
  if (const net::Forward* w = g.forwarded ? net::forwardOf(*N, f) : nullptr) v.push_back({"Port Forward", (w->name.empty() ? "Port " + net::portsText(w->port) : w->name) + " to " + net::whoHas(*N, w->to), pal::warn});
  return v;
}
void details(const R& r, const Group& g) {
  const auto apply = [](const std::function<void(net::FlowFilter&)>& change) {
    net::FlowFilter f;
    f.action = 2, change(f);
    showFlows(f);
  };
  auto ends = [&](bool source) {
    const Flow::Side& s = source ? g.last->from : g.last->to;
    std::vector<Fact> v = endFacts(*g.last, source, "Flows", apply);
    if (!N->client(s.mac) && !N->device(s.mac))
      for (Fact& x : v)
        if (x.name == "IP Address") x.act = "Flows", x.run = [ip = s.ip] { showFlows({.text = ip, .action = 2}); };
    return v;
  };
  const std::shared_ptr<const Flow> f = g.last;
  const std::vector<Fact> about = groupFacts(g), from = ends(true), to = ends(false);
  auto parts = [&](float y, bool draw) {
    y = factPanel({r.x, y, r.w, 0}, "BLOCKED TRAFFIC", pal::bad, "", about, draw) + kGap;
    y = actionPanel({r.x, y, r.w, 0}, f, draw) + kGap;
    y = factPanel({r.x, y, r.w, 0}, "SOURCE", pal::teal, "", from, draw) + kGap;
    return factPanel({r.x, y, r.w, 0}, "DESTINATION", pal::down, "", to, draw);
  };
  const R room{r.x, r.y, r.w + 10, r.h};  // the bar stands in the margin
  const float need = parts(0, false);
  pushClip(room);
  parts(r.y - scroll(g_sideScroll, room, need), true);
  if (closed(r.r(), r.y - g_sideScroll.pos)) g_picked.clear(), dirty(2);
  popClip();
}
void traffic(const R& a) {
  if (g_scope == 3 && net::forwardedPorts(*N).empty()) g_scope = 0;
  const double from = fc::unixNow() - kSpans[g_period];
  // What is in sight, and enough before it to count by. The rest comes when somebody scrolls down to it.
  const bool more = std::exchange(g_whole, false) || !g_flows || (g_flows->back > from && (g_flows->list.size() < 2000 || g_groups.size() * kRow < g_table.scroll.target + G.H + 400));
  latest(g_flows, live->past->flows(asked(), true, more));
  gather(from);
  const Group* one = nullptr;
  for (const Group& g : g_groups)
    if (g.key == g_picked) one = &g;
  if (one && !overlayOpen() && key(VK_ESCAPE)) g_picked.clear(), one = nullptr, dirty(2);
  const Group kept = one ? *one : Group{};  // a click in the list may let go of it

  const float fh = filters({a.x, a.y, a.w, 0}, false), sw = a.w > 1900 ? 420.f : 352.f;
  filters({a.x, a.y, a.w, 0}, true);
  R rest{a.x, a.y + fh + kGap, a.w, a.h - fh - kGap};
  if (one && rest.w < 760) return details(rest, kept);  // one at a time in a narrow window
  if (one) {
    details({rest.r() - sw, rest.y, sw, rest.h}, kept);
    rest.w -= sw + kGap;
  }
  if (rest.h > 470) {
    const float h = 44 + kRow * std::clamp(std::floor((rest.h - 380) / 60), 3.f, 6.f);
    cards({rest.x, rest.y, rest.w, h});
    rest.y += h + kGap, rest.h -= h + kGap;
  }
  list(rest, from);
}

// ---- everything that blocks -----------------------------------------------------------------------------------------------
std::string kindOf(const Barrier& b) {
  switch (b.kind) {
    case Barrier::Policy: return b.policy->builtin ? "Built-in Policy" : "Custom Policy";
    case Barrier::Client: return "Blocked Client";
    case Barrier::Content: return "Content Filter";
    default: return "Protection";
  }
}
std::string keyOf(const Barrier& b) { return std::to_string(b.kind) + b.id; }
std::string stateOf(const Barrier& b) { return b.on ? "Enabled" : b.kind == Barrier::Threats && N->guard.on() ? "Detection Only" : "Disabled"; }
std::vector<std::string> namesOf(const std::vector<std::string>& ids) {
  std::vector<std::string> v;
  for (const std::string& id : ids)
    if (const net::Network* w = N->network(id)) v.push_back(w->name);
    else if (id.find(':') != std::string::npos) v.push_back(nameFor(id));
  return v;
}
void openRule(const std::string& key) { g_rule = key, g_rulesScroll = {}, dirty(2); }
/** The rule that the page was opened for: "rules:region", or a content filter after "rules:". */
std::string ruleAsked() {
  const std::string& id = view().id;
  return id == "rules:region" ? std::to_string(Barrier::Region) : fc::startsWith(id, "rules:") ? std::to_string(Barrier::Content) + id.substr(6) : "";
}
/** Each on a line of its own, and how many more there are. */
void lines(std::vector<Fact>& to, const char* name, const std::vector<std::string>& all, size_t most) {
  for (size_t i = 0; i < all.size() && i < most; i++) {
    const bool rest = i + 1 == most && all.size() > most;
    to.push_back({i ? "" : name, rest ? std::to_string(all.size() - i) + " more" : all[i], rest ? pal::dim : pal::text});
  }
}
std::vector<Fact> guardFacts() {
  const net::Guard& g = N->guard;
  if (!N->told("guard") || g.mode.empty()) return {{N->missing.count("guard") || N->told("guard") ? "Not available" : "Loading", ""}};
  std::vector<Fact> v = {{"Mode", g.stops() ? "Detect and Block" : g.on() ? "Detection Only" : "Off", g.stops() ? pal::green : pal::warn}};
  if (!g.on()) return v;
  std::vector<std::string> others;
  for (const net::Network& w : N->networks)
    if (std::find(g.networks.begin(), g.networks.end(), w.id) == g.networks.end()) others.push_back(w.name);
  if (const std::string s = fc::listOf(namesOf(g.networks)); !s.empty()) v.push_back({"Networks", s});
  if (!g.networks.empty() && !others.empty()) v.push_back({"Networks Not Covered", fc::listOf(others), pal::warn});
  v.push_back({"Threat Categories", std::to_string(g.categories)});
  return v;
}
/** The entries of one of the two lists, each with a button that takes it off. */
std::vector<Fact> spared(bool signatures) {
  if (!N->told("exclusions")) return {{N->missing.count("exclusions") ? "Not available" : "Loading", ""}};
  std::vector<Fact> v;
  for (const Exclusion& e : N->exclusions) {
    if ((e.signature != 0) != signatures) continue;
    const std::string to = net::targetOf(*N, e), side = e.way == Exclusion::Source ? "Source" : e.way == Exclusion::Destination ? "Destination" : "Source and Destination";
    if (signatures) v.push_back({e.name.empty() ? "Signature " + std::to_string(e.signature) : e.name, e.value.empty() ? "All Traffic" : (e.way == Exclusion::Source ? "From " : e.way == Exclusion::Destination ? "To " : "") + to});
    else v.push_back({side, to});
    v.back().change = net::listing(e, false), v.back().act = "Remove";
  }
  if (v.empty()) v.push_back({"None", ""});
  return v;
}
/** Region blocking with its switch. `most`: how many countries are listed one by one. */
std::vector<Fact> regionFacts(size_t most) {
  if (!N->told("regions")) return {{N->missing.count("regions") ? "Not available" : "Loading", ""}};
  const net::Regions& r = N->regions;
  std::vector<std::string> lands;
  for (const std::string& code : r.codes) lands.push_back(countryName(code));
  std::sort(lands.begin(), lands.end(), [](const std::string& a, const std::string& b) { return compareText(a, b) < 0; });
  std::vector<Fact> v = {itemSwitch(r, r.on)};
  if (lands.empty()) return v.push_back({"Countries", "None"}), v;
  v.push_back({"Action", r.only ? "Allow Selected Only" : "Block Selected"});
  v.push_back({"Direction", r.way == "ingress" ? "Incoming" : r.way == "egress" ? "Outgoing" : "Both"});
  if (most || lands.size() < 4) lines(v, "Countries", lands, std::max<size_t>(most, 3));
  else v.push_back({"Countries", std::to_string(lands.size())});
  return v;
}
/** Every content filter with its switch. A click on one shows all of it. */
std::vector<Fact> filterList() {
  if (!N->told("filters")) return {{N->missing.count("filters") ? "Not available" : "Loading", ""}};
  std::vector<Fact> v;
  for (const net::ContentFilter& f : N->filters) {
    v.push_back(itemSwitch(f, f.on));
    v.back().name = f.name.empty() ? "Content Filter" : f.name, v.back().value = fc::listOf(namesOf(f.clients.empty() ? f.networks : f.clients));
    v.back().pick = [key = std::to_string(Barrier::Content) + f.id] { openRule(g_rule == key ? "" : key); };
  }
  if (v.empty()) v.push_back({"None", ""});
  return v;
}
std::vector<Fact> filterFacts(const net::ContentFilter& f) {
  std::vector<Fact> v = {{"Name", f.name.empty() ? "Content Filter" : f.name}, itemSwitch(f, f.on)};
  std::vector<std::string> kinds, engines;
  for (const std::string& s : f.categories) kinds.push_back(net::topicName(s));
  for (const std::string& s : f.safe) engines.push_back(s == "YOUTUBE" ? "YouTube" : titled(s));
  lines(v, "Networks", namesOf(f.networks), 12), lines(v, "Clients", namesOf(f.clients), 12);
  lines(v, "Blocked Categories", kinds, 12);
  lines(v, "Blocked Domains", f.blocked, 12), lines(v, "Allowed Domains", f.allowed, 12);
  if (!engines.empty()) v.push_back({"Safe Search", fc::listOf(engines)});
  v.push_back({"Schedule", f.schedule.empty() ? "Always" : f.schedule});
  return v;
}
/** One of the rules in full. */
std::vector<Fact> ruleFacts(const Barrier& b) {
  if (b.kind == Barrier::Policy) {
    std::vector<Fact> v = policyFacts(*b.policy);
    v.insert(v.begin(), {"Name", b.name, pal::text, View{Page::Firewall, b.id}});
    return v;
  }
  if (b.kind == Barrier::Client) {
    std::vector<Fact> v = {{"Name", b.name, pal::text, View{Page::Clients, b.id}}, {"MAC Address", b.id, pal::text, std::nullopt, true}, {"Network Access", "Blocked", pal::warn}};
    v.back().change = net::Change{net::Change::Access, b.id, 0, true};
    return v;
  }
  if (b.kind == Barrier::Region) return regionFacts(40);
  for (const net::ContentFilter& f : N->filters)
    if (b.kind == Barrier::Content && f.id == b.id) return filterFacts(f);
  return {};
}
void rulesSide(const R& r, const Barrier* b) {
  const std::vector<Fact> guard = guardFacts(), addresses = spared(false), signatures = spared(true), filters = filterList();
  const std::vector<Fact> facts = b && b->kind != Barrier::Threats ? ruleFacts(*b) : std::vector<Fact>{};
  static const char* const titles[] = {"POLICY", "BLOCKED CLIENT", "", "REGION BLOCKING", "CONTENT FILTER"};
  const bool told = N->told("exclusions"), region = b && b->kind == Barrier::Region;
  std::vector<Tool> countries = itemTools(N->regions, editRegions), buttons;
  countries.pop_back();  // it can't be deleted
  if (region) buttons = countries;
  if (b && b->kind == Barrier::Content)
    for (const net::ContentFilter& f : N->filters)
      if (f.id == b->id) buttons = itemTools(f, [id = f.id] {
        for (const net::ContentFilter& x : N->filters)
          if (x.id == id) return editFilter(&x);
      });
  buttons.push_back({nullptr, [] { openRule(""); }, ""});
  auto parts = [&](float y, bool draw) {
    if (!facts.empty()) y = factPanel({r.x, y, r.w, 0}, titles[b->kind], pal::blue, "", facts, draw, "", buttons) + kGap;
    if (!region) y = factPanel({r.x, y, r.w, 0}, "REGION BLOCKING", pal::down, "", regionFacts(0), draw, "", countries) + kGap;
    y = factPanel({r.x, y, r.w, 0}, "CONTENT FILTERS", pal::green, "", filters, draw, "", {addTool(net::ContentFilter{}, [] { editFilter(nullptr); })}) + kGap;
    y = factPanel({r.x, y, r.w, 0}, "INTRUSION PREVENTION", pal::orange, "", guard, draw) + kGap;
    y = factPanel({r.x, y, r.w, 0}, "EXCLUSIONS", pal::teal, "Not checked for threats", addresses, draw, "", {{"Add", exclude, told ? "" : N->missing.count("exclusions") ? "This console doesn't give access to these settings." : "Loading the settings."}}) + kGap;
    return factPanel({r.x, y, r.w, 0}, "SUPPRESSED SIGNATURES", pal::violet, "Not detected", signatures, draw);
  };
  const R room{r.x, r.y, r.w + 10, r.h};
  const float need = parts(0, false);
  pushClip(room);
  parts(r.y - scroll(g_rulesScroll, room, need), true);
  popClip();
}
void rulesList(const R& r, const std::vector<Barrier>& all) {
  std::vector<const Barrier*> v;
  int on = 0;
  for (const Barrier& b : all) {
    const bool builtin = b.policy && b.policy->builtin;
    if (g_kind && builtin != (g_kind == 2)) continue;
    v.push_back(&b), on += b.on;
  }
  panel(r, "BLOCKING RULES", pal::bad, on < static_cast<int>(v.size()) ? std::to_string(v.size() - on) + " disabled" : "", 30);
  Table& t = g_rules;
  const bool wide = r.w > 760, wider = r.w > 960;
  t.cols = {{"Name", 24}, {wide ? "Type" : "", wide ? 13.f : 0.f}, {"Blocks", 33}, {"State", 10}, {"Hits", 9, 2, true}, {wider ? "Last Hit" : "", wider ? 11.f : 0.f, 0, true}, {wide ? "Flow Log" : "", wide ? 8.f : 0.f}};
  if (t.head({r.x + 8, r.y + 32, r.w - 24, 24})) dirty(2);
  auto hits = [](const Barrier* b) { return b->policy ? static_cast<double>(b->policy->hits) : -2; };
  auto seen = [](const Barrier* b) { return b->policy && b->policy->hits ? b->policy->lastHit : 0; };
  auto diff = [](double a, double b) { return a < b ? -1 : a > b ? 1 : 0; };
  if (t.sort >= 0)
    std::stable_sort(v.begin(), v.end(), [&](const Barrier* a, const Barrier* b) {
      const int k = t.sort == 0 ? compareText(a->name, b->name) : t.sort == 1 ? compareText(kindOf(*a), kindOf(*b)) : t.sort == 2 ? compareText(a->about, b->about) : t.sort == 3 ? compareText(stateOf(*a), stateOf(*b)) : t.sort == 4 ? diff(hits(a), hits(b)) : t.sort == 5 ? diff(seen(a), seen(b)) : diff(a->policy ? a->policy->reports : -1, b->policy ? b->policy->reports : -1);
      return t.desc ? k > 0 : k < 0;
    });
  if (!v.empty()) exportButton(r.r() - 10, r.y + 18, "blocking rules", [&] {
    Rows o = {{"Name", "Type", "Blocks", "State", "Hits", "Last Hit", "Flow Logging"}};
    for (const Barrier* b : v) o.push_back({b->name, kindOf(*b), b->about, stateOf(*b), b->policy && b->policy->hits >= 0 ? std::to_string(b->policy->hits) : "", stamp(seen(b)), b->policy && b->policy->canReport ? b->policy->reports ? "On" : "Off" : ""});
    return o;
  });
  const R room{r.x + 8, r.y + 58, r.w - 12, r.h - 64};
  if (v.empty()) {
    if (untold(room, "policies", "policies")) return;
    return empty(room, g_kind == 1 ? "No rules of your own" : "No blocking rules", g_kind == 1 ? "Only built-in policies block traffic." : "");
  }
  int cur = -1;
  const int count = static_cast<int>(v.size());
  for (int i = 0; i < count && cur < 0; i++)
    if (keyOf(*v[i]) == g_rule) cur = i;
  const int hit = t.rows(room, count, kRow, cur, [&](int i, const R& row0, bool hov) {
    const Barrier& b = *v[i];
    const net::Policy* p = b.policy;
    const R w{row0.x, row0.y, row0.w - 12, row0.h};
    const bool own = !p || !p->builtin;
    t.put(w, 0, b.name, i == cur ? acc(pal::cyan) : col(b.on ? own ? pal::text : pal::text3 : pal::dim), own ? F_BOLD : F_BODY);
    if (wide) t.put(w, 1, kindOf(b), col(pal::dim));
    t.put(w, 2, b.about, col(b.on ? pal::text3 : pal::dim));
    t.put(w, 3, stateOf(b), col(b.on ? pal::text3 : pal::dim));
    if (p && p->hits >= 0) t.put(w, 4, withCommas(p->hits), col(p->hits ? pal::text3 : pal::dim));
    if (wider && seen(&b) > 0) t.put(w, 5, fc::agoOf(p->lastHit), col(pal::dim));
    if (wide && p && p->canReport) t.put(w, 6, p->reports ? "On" : "Off", col(!p->reports && p->on && p->hits > 0 ? pal::warn : pal::dim));
    if (hov && textW(F_BODY, b.about) > t.cell(w, 2).w - 14) tip({{b.name, col(pal::text), F_SMALLB}, {b.about, col(pal::text3)}});
  });
  int to = !overlayOpen() ? t.keys(room, count, kRow, cur) : -1;
  if (hit >= 0) to = hit == cur ? -2 : hit;
  if (to == -2) g_rule.clear(), dirty(2);
  else if (to >= 0) g_rule = keyOf(*v[to]), g_rulesScroll = {}, dirty(2);
}
void rules(const R& a, const std::vector<Barrier>& all) {
  if (const std::string id = justAdded(net::ContentFilter{}); !id.empty()) openRule(std::to_string(Barrier::Content) + id);
  const Barrier* one = nullptr;
  for (const Barrier& b : all)
    if (keyOf(b) == g_rule) one = &b;
  const bool led = canGoBack() && ruleAsked() == g_rule;  // from somewhere else, and Esc goes back there
  if (one && !led && !overlayOpen() && key(VK_ESCAPE)) g_rule.clear(), one = nullptr, dirty(2);
  const std::vector<std::string> kinds = {"All", "Custom", "Built-in"}, parts = {"Rules", "Protection"};
  const bool narrow = a.w < 900;
  if (!narrow || !g_narrow)
    if (const int hit = segmented(a.x, a.y, kinds, g_kind); hit >= 0) g_kind = hit, g_rules.scroll = {}, dirty(2);
  if (narrow)
    if (const int hit = segmented(a.r() - segmentedW(parts), a.y, parts, g_narrow); hit >= 0) g_narrow = hit != 0, dirty(2);
  const R rest{a.x, a.y + 26 + kGap, a.w, a.h - 26 - kGap};
  if (narrow) return g_narrow || one ? rulesSide(rest, g_narrow ? nullptr : one) : rulesList(rest, all);
  const float sw = a.w > 1900 ? 420.f : 352.f;
  rulesSide({rest.r() - sw, rest.y, sw, rest.h}, one);
  rulesList({rest.x, rest.y, rest.w - sw - kGap, rest.h}, all);
}
}  // namespace

void blockedPage(const R& page) {
  live->past->wantNames();
  latest(g_stats[g_period], live->past->stats(g_period));
  std::vector<Barrier> all;
  std::vector<std::string> about;
  static uint64_t opened = 0;
  static std::map<uint64_t, int> tabs;  // what was open when the page was left for another view of it
  if (view().opened != opened) {
    opened = view().opened;
    if (const auto was = tabs.find(opened); was != tabs.end()) g_tab = was->second;
    else if (fc::startsWith(view().id, "rules")) g_tab = 1, g_kind = 0, g_narrow = false, openRule(ruleAsked());
  }
  if (g_tab) {
    for (const char* part : {"guard", "exclusions", "regions", "filters"}) live->want(part, 30);
    all = net::barriers(*N);
    about = {counted("policies", static_cast<size_t>(std::count_if(all.begin(), all.end(), [](const Barrier& b) { return b.on; })), "active rule", "active rules")};
  } else if (const net::FlowStats& s = *g_stats[g_period]; s.at) {
    double blocked = 0, total = 0;
    for (int i = 0; i < 3; i++) blocked += s.blocked[i], total += s.blocked[i] + s.allowed[i];
    about = {roughly(blocked) + " flows blocked in the last " + kPeriods[g_period], total > 0 ? fc::fmt("%.1f%% of all flows", blocked / total * 100) : ""};
  }
  const R a = header(page, "Blocked", about, [](float right, float cy) {
    float x = right - segmentedW(kTabs);
    if (const int hit = segmented(x, cy - 13, kTabs, g_tab); hit >= 0) g_tab = hit, dirty(2);
    if (g_tab) return x - 10;
    x -= segmentedW(kPeriods) + 10;
    if (const int hit = segmented(x, cy - 13, kPeriods, g_period); hit >= 0) g_period = hit, again();
    return x - 10;
  });
  tabs[opened] = g_tab;
  latest(g_stats[g_period], live->past->stats(g_period));  // another period may have been picked just now
  if (g_tab) rules(a, all);
  else traffic(a);
}

}  // namespace app
