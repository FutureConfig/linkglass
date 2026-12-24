// What was written down: by this app, by the console, and about who changed which setting.
#include "../app.h"

namespace app {

namespace {
using net::LogEntry;
using Entry = std::shared_ptr<const LogEntry>;
const std::vector<std::string> kTabs = {"Events", "System Log", "Audit"}, kLevels = {"Any Severity", "Medium and Higher", "High and Higher"}, kWhat = {"All", "Changes by Admins", "Automatic Changes", "Admin Access"};
int g_tab = 0;

net::LogFilter g_filter;
TextField g_text;
double g_typed = 0;  // when something was last typed, 0 once it has been searched for
std::shared_ptr<const net::ConsoleLog> g_log, g_audit;
std::shared_ptr<const net::LogCounts> g_counts;
bool g_whole = false, g_wholeAudit = false;  // all of it is wanted, for a file
Entry g_picked, g_change;                    // of the log, and of the audit
Scroll g_sideScroll;

TextField g_find;    // in the audit
std::string g_admin;  // only what this one did
int g_what = 0;

constexpr float kRow = 25;

const char* severityName(int s) {
  static const char* const names[] = {"Low", "Medium", "High", "Very High"};
  return names[std::clamp(s, 0, 3)];
}
uint32_t severityColor(int s) { return s > 2 ? pal::badText : s > 1 ? pal::warn : pal::text; }
const char* iconOf(const LogEntry& e) {
  if (e.event == "CLIENT_ROAMED") return I_MOVE;
  if (fc::startsWith(e.event, "CLIENT_DISCONNECTED")) return I_LEAVE;
  if (e.event == "CLIENT_CONNECTED_WIRED") return I_CABLE;
  if (fc::startsWith(e.event, "CLIENT")) return I_WIFI;
  if (e.category == "AUDIT") return e.event == "MADE_CHANGES" ? I_CHANGED : I_ADMIN;
  if (e.category == "INTERNET_AND_WAN" || fc::startsWith(e.event, "NETWORK_WAN") || fc::startsWith(e.event, "ISP")) return I_GLOBE;
  if (e.category == "SOFTWARE_UPDATES") return I_UPDATE;
  if (net::routing(e.event)) return I_FLOWS;
  if (e.category == "SECURITY") return I_FIREWALL;
  if (e.event == "AP_CHANGED_CHANNELS") return I_AP;
  if (e.category == "UNIFI_DEVICES") return I_SWITCH;
  return I_EVENTS;
}
std::vector<std::string> wordsIn(TextField& f) {
  std::vector<std::string> v;
  for (const std::string& s : fc::split(fc::lower(f.value()), ' '))
    if (!s.empty()) v.push_back(s);
  return v;
}

// ---- entries under a heading for each day ------------------------------------------------------------------------
struct Days {
  struct Row {
    int entry = -1;
    std::string day;
  };
  std::vector<Entry> list;
  std::vector<Row> rows;
  std::vector<int> rowOf;  // of each entry
  Scroll scroll;
  std::string of;          // what it was made from

  /** `key` names the filter. The same with more in it stays at what is being looked at. */
  void set(const std::string& key, std::vector<Entry> v) {
    std::string top;
    float beside = 0;
    if (key != of) {
      scroll = {};
    } else if (scroll.target > kRow * 0.5f) {
      for (size_t i = static_cast<size_t>(scroll.target / kRow); i < rows.size() && top.empty(); i++)
        if (rows[i].entry >= 0) top = list[rows[i].entry]->id, beside = scroll.target - i * kRow;
    }
    of = key, list = std::move(v), rows.clear(), rowOf.clear();
    std::string day;
    for (size_t i = 0; i < list.size(); i++) {
      if (std::string d = fc::dayOf(list[i]->t); d != day) rows.push_back({-1, day = std::move(d)});
      rowOf.push_back(static_cast<int>(rows.size()));
      rows.push_back({static_cast<int>(i), ""});
      if (!top.empty() && list[i]->id == top) {
        const float to = rowOf.back() * kRow + beside, by = to - scroll.target;
        scroll.pos += by, scroll.target += by, top.clear();
      }
    }
  }
  int find(const Entry& e) const {
    for (size_t i = 0; e && i < list.size(); i++)
      if (list[i]->id == e->id) return static_cast<int>(i);
    return -1;
  }
  /** Draws what is in sight. Returns the entry that was clicked, or -1. `tail` draws the last line. */
  int draw(const R& r, int cur, const std::function<void(const LogEntry&, const R&, bool)>& row, const std::function<void(const R&)>& tail) {
    int hit = -1;
    const int count = static_cast<int>(rows.size()) + 1;
    pushClip(r);
    const float off = ui::scroll(scroll, r, count * kRow + 4);
    const int first = std::max(0, static_cast<int>(off / kRow)), last = std::min(count - 1, static_cast<int>((off + r.h) / kRow) + 1);
    for (int i = first; i <= last; i++) {
      const R b{r.x, r.y + 2 + i * kRow - off, r.w - 12, kRow};
      if (i == count - 1) {
        tail(b);
      } else if (rows[i].entry < 0) {
        const float w = text(b.x + 8, b.y + 8, F_SMALLB, col(pal::text2), rows[i].day);
        fill({b.x + 18 + w, b.y + 16, b.w - 26 - w, 1}, col(0xFFFFFF, 0.05f));
      } else {
        const bool hov = hover(b) && r.has(in.mx, in.my) && !scroll.grab;
        if (rows[i].entry == cur) rfill(b, 5, acc(pal::cyan, 0.10f));
        else if (hov) rfill(b, 5, col(pal::row));
        row(*list[rows[i].entry], b, hov);
        if (hov) cursor(IDC_HAND);
        if (hov && clicked(b)) hit = rows[i].entry;
      }
    }
    popClip();
    return hit;
  }
  /** The arrow keys, Home, End and the page keys: which entry to go to from `cur`, or -1. */
  int keys(const R& r, int cur) {
    if (list.empty()) return -1;
    const int n = static_cast<int>(list.size()), page = std::max(1, static_cast<int>(r.h / kRow) - 2);
    int to = 0;
    if (key(VK_DOWN)) to = cur + 1;
    else if (key(VK_UP)) to = cur - 1;
    else if (key(VK_NEXT)) to = cur + page;
    else if (key(VK_PRIOR)) to = cur - page;
    else if (key(VK_END)) to = n - 1;
    else if (!key(VK_HOME)) return -1;
    to = std::clamp(to, 0, n - 1);
    // The heading of the day comes into sight with its first entry.
    const int at = rowOf[to], from = at > 0 && rows[at - 1].entry < 0 ? at - 1 : at;
    scrollTo(scroll, from * kRow, (at - from + 1) * kRow + 4, r.h);
    return to;
  }
  bool nearEnd(float view) const { return rows.size() * kRow < scroll.target + view + 1400; }
};
Days g_days, g_audits;

/** The last line of a list says what comes after it. */
void tail(const R& b, const net::ConsoleLog& l, bool any) {
  if (l.end && any) textC(b.cx(), b.cy(), F_SMALL, col(pal::dim), "No older entries", 1);
  if (l.end || !any) return;
  if (!l.error.empty()) return textC(b.cx(), b.cy(), F_SMALL, col(pal::warn), l.error, 1), void();
  Dyn turns;
  moving();
  spinner(b.cx(), b.cy(), 7, acc(pal::cyan));
}
/** In place of a list with nothing in it. */
void nothing(const R& r, const net::ConsoleLog& l, bool filtered) {
  if (!l.error.empty() && !l.at) return empty(r, "The log isn't available", l.error + ".");
  if (l.end) return empty(r, filtered ? "No matches" : "No entries", filtered ? "Nothing in the log matches these filters." : "The console has nothing in its log.");
  turning(r);
}
bool threat(const LogEntry& e) { return fc::startsWith(e.event, "THREAT"); }
/** Which client had this address at that time: only one that has been connected without a break since then. */
const net::Client* holder(const std::string& ip, double t) {
  for (const net::Client& c : N->clients)
    if (c.online && c.ip == ip && c.since > 0 && c.since <= t) return &c;
  return nullptr;
}
/** Clients and devices are called what they are called everywhere else, also if they had another name back then. */
std::string named(const LogEntry& e, const LogEntry::Piece& p) {
  if (!p.about.empty()) return nameFor(p.about, p.text);
  const net::Client* c = p.name && threat(e) ? holder(p.text, e.t) : nullptr;  // some threats come with addresses only
  return c ? nameOf(*c) + " (" + p.text + ")" : p.text;
}
}  // namespace
std::string said(const LogEntry& e) {
  std::string s;
  for (const LogEntry::Piece& p : e.text) s += named(e, p);
  return s;
}
namespace {
std::string nameIn(const LogEntry& e, const std::string& mac) {
  for (const LogEntry::Piece& p : e.text)
    if (p.about == mac) return named(e, p);
  return nameFor(mac);
}
/** The message in one line, the names in it brighter. */
void message(const LogEntry& e, float x, float cy, float room, bool quiet) {
  const float end = x + room;
  const std::string all = said(e);
  const bool fits = textW(F_BODY, all) <= room;
  size_t at = 0;
  for (const LogEntry::Piece& p : e.text) {
    const Color c = col(p.name ? quiet ? pal::text3 : pal::text : pal::dim);
    const std::string t = named(e, p);
    // The last one that is drawn has to leave room for the ellipsis, or take it in.
    if (!fits && x + textW(F_BODY, t) + 40 > end) {
      const std::string s = fit(F_BODY, std::string_view(all).substr(at), end - x);
      if (s.size() <= t.size() + 3) return textC(x, cy, F_BODY, c, s), void();
    }
    x += textC(x, cy, F_BODY, c, t);
    at += t.size();
  }
}

// ---- the values of a change ---------------------------------------------------------------------------------------
std::string itemOf(const net::AuditValues::Change& c) {
  const bool port = fc::startsWith(c.property, "port_overrides") && !c.item.empty() && std::all_of(c.item.begin(), c.item.end(), [](unsigned char k) { return isdigit(k); });
  return port ? "Port " + c.item : c.item;
}
std::string wayOf(const net::AuditValues::Change& c) {
  using C = net::AuditValues::Change;
  if (c.secret) return "Hidden";
  if (c.kind == C::Add) return "Added " + (c.to.empty() ? "an entry" : c.to);
  if (c.kind == C::Remove) return "Removed " + (c.from.empty() ? "an entry" : c.from);
  return (c.from.empty() ? "None" : c.from) + " \xE2\x86\x92 " + (c.to.empty() ? "None" : c.to);
}
/** What an entry of the audit changed, in one line. The values come one by one, for what is in sight. */
std::string changeText(const LogEntry& e) {
  if (e.event != "MADE_CHANGES") return said(e);
  if (!e.activity.empty()) {
    const std::shared_ptr<const net::AuditValues> v = live->past->audit(e.activity);
    if (!v->changes.empty()) {
      const net::AuditValues::Change& c = v->changes[0];
      const std::string item = itemOf(c);
      return net::settingName(c.property) + (item.empty() ? "" : " (" + item + ")") + ": " + wayOf(c) + (v->changes.size() > 1 ? ", and " + std::to_string(v->changes.size() - 1) + " more" : "");
    }
  }
  return !e.setting.empty() ? e.setting : e.count ? fc::plural(e.count, "change", "changes") : said(e);
}
float changesPanel(const R& at, const LogEntry& e, bool draw) {
  if (e.activity.empty()) return at.y - kGap;
  const std::shared_ptr<const net::AuditValues> v = live->past->audit(e.activity);
  const float w = at.w - 32;
  float h = 36;
  for (const net::AuditValues::Change& c : v->changes) h += 20 + para({0, 0, w, 0}, F_BODY, {}, wayOf(c), 19, false) + 9;
  if (v->changes.empty()) h += 40;
  if (!draw) return at.y + h + 4;
  const R r{at.x, at.y, at.w, h + 4};
  panel(r, "CHANGES", pal::orange, v->changes.size() > 1 ? std::to_string(v->changes.size()) + " settings" : "");
  if (v->changes.empty()) {
    if (!v->at && v->error.empty()) turning({r.x, r.y + 30, r.w, 40});
    else textC(r.cx(), r.y + 52, F_BODY, col(pal::dim), fit(F_BODY, v->error.empty() ? "No values recorded" : v->error, w), 1);
    return r.b();
  }
  float y = r.y + 36;
  for (const net::AuditValues::Change& c : v->changes) {
    const std::string item = itemOf(c);
    const float iw = item.empty() ? 0 : text(r.r() - 16, y + 1, F_SMALL, col(pal::dim), fit(F_SMALL, item, w * 0.5f), 2) + 10;
    text(r.x + 16, y, F_BODY, col(pal::dim), fit(F_BODY, net::settingName(c.property), w - iw));
    y += 20;
    y += para({r.x + 16, y, w, 0}, F_BODY, col(c.secret ? pal::dim : pal::text), wayOf(c), 19) + 9;
  }
  return r.b();
}

// ---- one entry, in full -----------------------------------------------------------------------------------------------
void filter(const net::LogFilter& f) {
  if (f == g_filter) return;
  g_filter = f, g_picked.reset(), g_whole = false;
  dirty(2);
}
void filterBy(const std::function<void(net::LogFilter&)>& change) {
  net::LogFilter f = g_filter;
  change(f);
  filter(f);
}
std::vector<Fact> entryFacts(const LogEntry& e, bool filters) {
  std::vector<Fact> v = {{"Event", e.title}, {"Time", fc::dayOf(e.t) + ", " + fc::clockOf(e.t, true)}, {"Severity", severityName(e.severity), severityColor(e.severity)}};
  if (!e.category.empty()) v.push_back({"Category", net::categoryName(e.category)});
  auto who = [&](const char* name, const std::string& mac) {
    if (mac.empty()) return;
    Fact f{name, nameIn(e, mac), pal::text, viewFor(mac)};
    if (filters) f.act = "Filter", f.run = [mac] { filterBy([&](net::LogFilter& q) { q.mac = mac; }); };
    v.push_back(std::move(f));
  };
  if (!e.who.empty()) v.push_back({"Admin", e.who});
  if (!e.ip.empty()) v.push_back({"IP Address", e.ip, pal::text, std::nullopt, true});
  if (!e.platform.empty()) v.push_back({"Platform", e.platform});
  if (!e.section.empty()) v.push_back({"Section", e.section});
  if (!e.object.empty() && e.device.empty()) v.push_back({"Object", e.object});
  if (!e.setting.empty()) v.push_back({"Setting", e.setting});
  who("Client", e.client);
  if (!e.before.empty()) who("Previous Access Point", e.before), who("Access Point", e.device);
  else who("Device", e.device);
  if (e.port) v.push_back({"Port", std::to_string(e.port)});
  for (const auto& [name, value] : e.facts)
    if (const net::Client* c = threat(e) ? holder(value, e.t) : nullptr) v.push_back({name, nameOf(*c) + " (" + value + ")", pal::text, viewFor(c->mac)});
    else if (name != "Access Point" && name != "Previous Access Point" && name != "Port") v.push_back({name, value});
  if (threat(e)) {  // the log doesn't say what it was, the flow does
    net::FlowFilter q{.mac = e.client, .risk = 1};
    for (const auto& [name, value] : e.facts) {  // some only have the addresses of both ends: the one outside finds it best
      if (!q.mac.empty() || (name != "Source" && name != "Destination")) continue;
      net::End end{net::End::Address, value};
      if (q.text.empty() || !net::resolve(*N, end) || end.networkId.empty()) q.text = value;
    }
    if (!q.mac.empty() || !q.text.empty()) {
      Fact f{"Related Flows", ""};
      f.act = "Show", f.run = [q] { showFlows(q); };
      v.push_back(std::move(f));
    }
  }
  return v;
}
void details(const R& r, Entry& picked, bool filters) {
  const Entry e = picked;  // a click below may let go of it
  auto parts = [&](float y, bool draw) {
    y = factPanel({r.x, y, r.w, 0}, "EVENT DETAILS", pal::cyan, "", entryFacts(*e, filters), draw, said(*e)) + kGap;
    return changesPanel({r.x, y, r.w, 0}, *e, draw);
  };
  const R room{r.x, r.y, r.w + 10, r.h};  // the bar stands in the margin
  const float need = parts(0, false);
  pushClip(room);
  parts(r.y - scroll(g_sideScroll, room, need), true);
  if (closed(r.r(), r.y - g_sideScroll.pos)) picked.reset(), dirty(2);
  popClip();
}
/** Picks what was clicked or gone to with the keys. */
void pickFrom(Days& d, const R& body, int cur, int hit, bool typing, Entry& picked) {
  int to = !typing && !overlayOpen() ? d.keys(body, cur) : -1;
  if (hit >= 0) to = hit == cur ? -2 : hit;
  if (to == -2) picked.reset(), dirty(2);
  else if (to >= 0) picked = d.list[to], g_sideScroll = {}, dirty(2);
}

// ---- the console's log --------------------------------------------------------------------------------------------------
std::vector<std::pair<std::string, int>> byCount(const std::map<std::string, int>& m) {
  std::vector<std::pair<std::string, int>> v(m.begin(), m.end());
  std::stable_sort(v.begin(), v.end(), [](const auto& a, const auto& b) { return a.second > b.second; });
  return v;
}
int routed() {
  int n = 0;
  for (const auto& [name, k] : g_counts->events) n += net::routing(name) ? k : 0;
  return n;
}
std::vector<Choice> countedChoices(const std::map<std::string, int>& m, std::string (*name)(const std::string&), const char* ico, const std::string& typed) {
  std::vector<Choice> v;
  const std::string q = fc::lower(typed);
  for (const auto& [key, n] : byCount(m))
    if (const std::string s = name(key); q.empty() || fc::lower(s).find(q) != std::string::npos) v.push_back({key, s, withCommas(n), ico, acc(pal::cyan)});
  return v;
}
std::vector<Choice> whoChoices(const std::string& typed) {
  std::vector<Choice> v;
  const std::string q = fc::lower(typed);
  for (const net::Device& d : N->devices)
    if (q.empty() || fc::lower(d.name + " " + d.ip + " " + d.mac).find(q) != std::string::npos) v.push_back({d.mac, d.name, d.ip, d.radios.empty() ? I_SWITCH : I_AP, acc(pal::cyan)});
  for (Choice& c : clientChoices(typed)) v.push_back(std::move(c));
  return v;
}
/** Draws the filters from left to right, in as many lines as they need. Returns the height used. */
float filters(const R& r, bool draw) {
  constexpr float kH = Shelf::kH;
  const char* const routes = "Policy-Based Routing";
  const bool some = routed() > 0;
  const float keep = some ? textW(F_SMALL, routes) + 48 : 0;
  Shelf shelf{r, some ? keep + Shelf::kApart : 0};
  const R f = shelf.place(std::min(250.f, r.w - keep - Shelf::kApart));
  if (draw) {
    if (textField(g_text, f, "Search log", true)) g_typed = now();
    if (key(VK_RETURN) && g_text.focused) g_typed = std::min(g_typed, 1e-9);
    if (g_typed && now() - g_typed > 0.6) g_typed = 0, filterBy([](net::LogFilter& q) { q.text = fc::trim(g_text.value()); });
    if (g_typed) moving();
    if (keyWith('F', true)) g_text.focused = true, g_text.anchor = 0, g_text.caret = g_text.w.size(), dirty(2);
  }
  const R s = shelf.place(segmentedW(kLevels));
  if (draw)
    if (const int hit = segmented(s.x, s.y, kLevels, g_filter.severity); hit >= 0) filterBy([&](net::LogFilter& q) { q.severity = hit; });
  auto field = [&](const char* label, const std::string& value, float w, const char* hint, const std::function<std::vector<Choice>(const std::string&)>& make, std::string net::LogFilter::* which) {
    const R b = shelf.place(value.empty() ? w : std::clamp(textW(F_SMALL, value) + 38, w, 240.f));
    if (!draw) return;
    const int hit = picker(b, label, value);
    if (hit == 1) choose(b, hint, make, [which](const std::string& key) { filterBy([&](net::LogFilter& q) { q.*which = key; }); });
    if (hit == 2) filterBy([&](net::LogFilter& q) { (q.*which).clear(); });
  };
  field("Category", g_filter.category.empty() ? "" : net::categoryName(g_filter.category), 104, "Category", [](const std::string& typed) { return countedChoices(g_counts->categories, net::categoryName, I_EVENTS, typed); }, &net::LogFilter::category);
  field("Event", g_filter.event.empty() ? "" : net::eventName(g_filter.event), 104, "Event", [](const std::string& typed) { return countedChoices(g_counts->events, net::eventName, I_EVENTS, typed); }, &net::LogFilter::event);
  field("Client or Device", g_filter.mac.empty() ? "" : nameFor(g_filter.mac), 130, "Name or IP address", whoChoices, &net::LogFilter::mac);
  if (draw && some) {
    textC(r.r() - 40, r.y + kH / 2, F_SMALL, col(pal::dim), routes, 2);
    if (hover({r.r() - keep, r.y, keep, kH})) tip({{"Show policy-based routing entries", col(pal::text), F_SMALLB}, {withCommas(routed()) + " entries: clients that started or stopped using a policy-based route", col(pal::text3)}});
    if (toggle(r.r(), r.y + kH / 2, g_filter.routing)) filterBy([](net::LogFilter& q) { q.routing = !q.routing; });
  }
  return shelf.height();
}
Rows logTable(const std::vector<Entry>& v) {
  Rows o = {{"Time", "Severity", "Category", "Event", "Message", "Client", "Client MAC Address", "Device", "Device MAC Address", "Port"}};
  for (const Entry& e : v) o.push_back({stamp(e->t), severityName(e->severity), net::categoryName(e->category), e->title, said(*e), e->client.empty() ? "" : nameIn(*e, e->client), e->client, e->device.empty() ? "" : nameIn(*e, e->device), e->device, e->port ? std::to_string(e->port) : ""});
  return o;
}
void logList(const R& r) {
  const net::ConsoleLog& l = *g_log;
  static uint64_t made = 0;
  static std::string day;
  if (const std::string today = fc::dayOf(fc::unixNow() - 9 * 86400); made != l.version || day != today) {
    made = l.version, day = today;
    const net::LogFilter& f = l.filter;
    g_days.set(f.category + "|" + f.event + "|" + f.mac + "|" + f.text + "|" + std::to_string(f.severity) + "|" + std::to_string(f.routing), l.list);
  }
  const auto& v = g_days.list;
  const bool filtered = !(g_filter == net::LogFilter{.routing = g_filter.routing});
  panel(r, "SYSTEM LOG", pal::blue, "");
  float right = exportButton(r.r() - 10, r.y + 18, "system log", [&] { return logTable(v); }, [&] { return g_whole = !l.end && l.error.empty() && v.size() < 20000, g_whole ? 0.f : 1.f; }) - 8;
  if (filtered) {
    const float w = textW(F_SMALL, "Clear Filters");
    if (link(right - w, r.y + 10, F_SMALL, "Clear Filters", acc(pal::cyan))) g_text.clear(), g_typed = 0, filter({.routing = g_filter.routing});
    right -= w + 12;
  }
  const float x = r.x + 25 + textW(F_CAPS, "SYSTEM LOG");
  if (!v.empty()) text(x, r.y + 10, F_SMALL, col(pal::dim), fit(F_SMALL, fc::plural(static_cast<long long>(v.size()), "entry", "entries") + " since " + timeOf(v.back()->t, false) + (l.error.empty() ? "" : ". " + l.error), right - x));
  fill({r.x + 8, r.y + 36, r.w - 16, 1}, col(pal::border));
  const R body{r.x + 8, r.y + 38, r.w - 12, r.h - 44};
  if (v.empty()) return nothing(body, l, filtered);
  const bool titles = r.w > 720;
  const int cur = g_days.find(g_picked), hit = g_days.draw(body, cur, [&](const LogEntry& e, const R& row, bool hov) {
    textC(row.x + 8, row.cy(), F_SMALL, col(pal::dim), fc::clockOf(e.t, true));
    if (e.severity > 1) mark(row.x + 79, row.cy(), e.severity - 1);
    else icon(iconOf(e), row.x + 72, row.cy() - 7, 14, col(pal::soft), 1.4f);
    float at = row.x + 98;
    if (titles) textC(at, row.cy(), F_BODY, col(severityColor(e.severity)), fit(F_BODY, e.title, 196)), at += 210;
    message(e, at, row.cy(), row.r() - 8 - at, titles);
    if (hov && at + textW(F_BODY, said(e)) > row.r() - 8) tip({{said(e), col(pal::text2)}});
  }, [&](const R& b) { tail(b, l, true); });
  pickFrom(g_days, body, cur, hit, g_text.focused, g_picked);
}
/** What the log is made of. */
void summary(const R& r) {
  std::vector<Top> kinds, events;
  const std::string none = g_counts->at ? "None" : g_counts->error;
  for (const auto& [key, n] : byCount(g_counts->categories)) kinds.push_back({net::categoryName(key), "", static_cast<double>(n), 0, [key = key] { filterBy([&](net::LogFilter& q) { q.category = q.category == key ? "" : key; }); }});
  for (const auto& [key, n] : byCount(g_counts->events)) events.push_back({net::eventName(key), "", static_cast<double>(n), 0, [key = key] { filterBy([&](net::LogFilter& q) { q.event = q.event == key ? "" : key; }); }});
  const float h = std::min(r.h * 0.45f, 36.f + std::max<size_t>(3, kinds.size()) * 24 + 8);
  topPanel({r.x, r.y, r.w, h}, "CATEGORIES", pal::blue, "Last 90 days", kinds, none, "entries");
  topPanel({r.x, r.y + h + kGap, r.w, std::min(r.h - h - kGap, 36.f + std::max<size_t>(3, events.size()) * 24 + 8)}, "EVENT TYPES", pal::violet, "Last 90 days", events, none, "entries");
}
void systemLog(const R& a) {
  latest(g_counts, live->past->counts());
  const bool whole = std::exchange(g_whole, false);
  latest(g_log, live->past->log(g_filter, true, whole || !g_log || g_days.nearEnd(G.H)));
  if (g_picked && !overlayOpen() && !g_text.focused && key(VK_ESCAPE)) g_picked.reset(), dirty(2);
  if (g_text.focused && key(VK_ESCAPE)) {
    if (g_text.w.empty()) g_text.focused = false;
    else g_text.clear(), g_typed = 0, filterBy([](net::LogFilter& q) { q.text.clear(); });
    dirty(2);
  }
  const float fh = filters({a.x, a.y, a.w, 0}, false);
  filters({a.x, a.y, a.w, 0}, true);
  R rest{a.x, a.y + fh + kGap, a.w, a.h - fh - kGap};
  const float sw = a.w > 1900 ? 420.f : 352.f;
  if (g_picked && rest.w < 760) return details(rest, g_picked, true);  // one at a time in a narrow window
  if (g_picked || rest.w >= 900) {
    const R side{rest.r() - sw, rest.y, sw, rest.h};
    if (g_picked) details(side, g_picked, true);
    else summary(side);
    rest.w -= sw + kGap;
  }
  logList(rest);
}

// ---- who changed what ----------------------------------------------------------------------------------------------------
bool shows(const LogEntry& e, const std::vector<std::string>& words) {
  const bool change = e.event == "MADE_CHANGES";
  if ((g_what == 1 && (!change || e.automatic)) || (g_what == 2 && (!change || !e.automatic)) || (g_what == 3 && change)) return false;
  if (!g_admin.empty() && e.who != g_admin) return false;
  if (words.empty()) return true;
  const std::string s = fc::lower(e.who + " " + e.object + " " + e.section + " " + e.setting + " " + said(e) + " " + e.ip + " " + e.platform);
  return std::all_of(words.begin(), words.end(), [&](const std::string& w) { return s.find(w) != std::string::npos; });
}
std::string sourceOf(const LogEntry& e) { return e.platform + (e.platform.empty() || e.ip.empty() ? "" : ", ") + e.ip; }
std::string targetOf(const LogEntry& e) { return e.object.empty() ? e.section : e.device.empty() ? e.object : nameFor(e.device, e.object); }
Rows auditTable(const std::vector<Entry>& v) {
  Rows o = {{"Time", "Admin", "Event", "Section", "Object", "Setting", "Item", "Before", "After", "IP Address", "Platform"}};
  for (const Entry& e : v) {
    const std::vector<std::string> head = {stamp(e->t), e->who, e->title, e->section, e->object.empty() ? "" : targetOf(*e)};
    auto add = [&](std::string setting, std::string item, std::string from, std::string to) {
      std::vector<std::string> row = head;
      for (std::string* s : {&setting, &item, &from, &to}) row.push_back(std::move(*s));
      row.push_back(e->ip), row.push_back(e->platform);
      o.push_back(std::move(row));
    };
    const std::shared_ptr<const net::AuditValues> k = e->activity.empty() ? nullptr : live->past->audit(e->activity);
    if (!k || k->changes.empty()) add(e->setting, "", "", "");
    else
      for (const net::AuditValues::Change& c : k->changes) add(net::settingName(c.property), itemOf(c), c.secret ? "Hidden" : c.from, c.secret ? "Hidden" : c.to);
  }
  return o;
}
void auditList(const R& r) {
  const net::ConsoleLog& l = *g_audit;
  const std::vector<std::string> words = wordsIn(g_find);
  const std::string key_ = std::to_string(g_what) + "|" + g_admin + "|" + fc::join(words, " ");
  static std::string made;
  if (const std::string is = key_ + "|" + std::to_string(l.version) + "|" + fc::dayOf(fc::unixNow() - 9 * 86400); made != is) {
    made = is;
    std::vector<Entry> v;
    for (const Entry& e : l.list)
      if (shows(*e, words)) v.push_back(e);
    g_audits.set(key_, std::move(v));
  }
  const auto& v = g_audits.list;
  const bool filtered = g_what || !g_admin.empty() || !words.empty();

  card(r, 12, col(pal::panel), col(pal::border));
  // For a file, everything is read to the end first, with the values of each change.
  const float before = exportButton(r.r() - 10, r.y + 22, "audit", [&] { return auditTable(v); }, [&]() -> float {
    g_wholeAudit = !l.end && l.error.empty();
    if (g_wholeAudit) return 0;
    size_t there = 0;
    for (const Entry& e : v) {
      const std::shared_ptr<const net::AuditValues> k = e->activity.empty() ? nullptr : live->past->audit(e->activity);
      there += !k || k->at || !k->error.empty();
    }
    return v.empty() ? 1.f : static_cast<float>(there) / v.size();
  });
  const float sw = segmentedW(kWhat), field = std::min(280.f, before - 24 - sw - r.x - 10);
  const bool one = field >= 150;  // it all fits in one line
  const R f{r.x + 10, r.y + 8, one ? field : before - 18 - r.x, 28};
  if (textField(g_find, f, "Search by admin, device or setting", true)) dirty(2);
  if (keyWith('F', true)) g_find.focused = true, g_find.anchor = 0, g_find.caret = g_find.w.size(), dirty(2);
  if (const int hit = segmented(one ? before - 8 - sw : r.x + 10, one ? r.y + 9 : r.y + 42, kWhat, g_what); hit >= 0) g_what = hit, dirty(2);
  const float top = one ? 44.f : 76.f;
  if (const float x = f.r() + 16, room = before - 16 - sw - x; one && room > 90 && !v.empty()) text(x, r.y + 14, F_SMALL, col(pal::dim), fit(F_SMALL, fc::plural(static_cast<long long>(v.size()), "entry", "entries") + " since " + shortDay(v.back()->t), room));
  fill({r.x + 8, r.y + top, r.w - 16, 1}, col(pal::border));
  const R body{r.x + 8, r.y + top + 2, r.w - 12, r.h - top - 8};
  if (v.empty()) return nothing(body, l, filtered);
  const bool wide = r.w > 860, middle = r.w > 560;
  const int cur = g_audits.find(g_change), hit = g_audits.draw(body, cur, [&](const LogEntry& e, const R& row, bool hov) {
    textC(row.x + 8, row.cy(), F_SMALL, col(pal::dim), fc::clockOf(e.t, true));
    icon(iconOf(e), row.x + 72, row.cy() - 7, 14, e.automatic ? col(pal::soft) : acc(pal::orange), 1.4f);
    float x = row.x + 98;
    const float end = row.r() - 8, room = end - x, who = room * (wide ? 0.15f : middle ? 0.2f : 0.3f), what = middle ? room * (wide ? 0.21f : 0.27f) : 0, from = wide ? room * 0.2f : 0;
    textC(x, row.cy(), F_BODY, col(e.automatic ? pal::dim : pal::text), fit(F_BODY, e.who, who - 12)), x += who;
    const bool change = e.event == "MADE_CHANGES";
    if (middle && change) textC(x, row.cy(), F_BODY, col(pal::text3), fit(F_BODY, targetOf(e), what - 12));
    if (middle) x += what;
    const std::string s = change ? (middle ? "" : targetOf(e) + ": ") + changeText(e) : e.title;
    textC(x, row.cy(), F_BODY, col(change ? e.automatic ? pal::text3 : pal::text : pal::dim), fit(F_BODY, s, end - from - x - 12));
    if (wide) textC(end, row.cy(), F_SMALL, col(pal::dim), fit(F_SMALL, sourceOf(e), from), 2);
    if (hov && textW(F_BODY, s) > end - from - x - 12) tip({{s, col(pal::text2)}});
  }, [&](const R& b) { tail(b, l, true); });
  pickFrom(g_audits, body, cur, hit, g_find.focused, g_change);
}
/** Who changed how much, and which settings. Of what has been read so far. */
void auditSummary(const R& r) {
  static uint64_t of = 0;
  static std::vector<std::pair<std::string, int>> admins, settings;
  if (of != g_audit->version) {
    of = g_audit->version;
    std::map<std::string, int> a, s;
    for (const Entry& e : g_audit->list) {
      a[e->who]++;
      if (e->event == "MADE_CHANGES") s[e->setting.empty() ? e->section : e->setting]++;
    }
    admins = byCount(a), settings = byCount(s);
  }
  std::vector<Top> who, what;
  for (const auto& [name, n] : admins) who.push_back({name, "", static_cast<double>(n), 0, [name = name] { g_admin = g_admin == name ? "" : name, dirty(2); }});
  for (const auto& [name, n] : settings) what.push_back({name, "", static_cast<double>(n), 0, [name = name] { g_find.set(name), dirty(2); }});
  const std::string none = !g_audit->error.empty() ? g_audit->error : g_audit->at ? "None" : "";
  const std::string sub = g_audit->list.empty() ? "" : "Since " + shortDay(g_audit->list.back()->t);
  const float h = std::min(r.h * 0.45f, 36.f + std::max<size_t>(3, who.size()) * 24 + 8);
  const R top{r.x, r.y, r.w, h};
  topPanel(top, "ADMINS", pal::orange, g_admin.empty() ? sub : g_admin, who, none, "entries");
  if (!g_admin.empty() && closed(top.r(), top.y)) g_admin.clear(), dirty(2);
  topPanel({r.x, r.y + h + kGap, r.w, std::min(r.h - h - kGap, 36.f + std::max<size_t>(3, what.size()) * 24 + 8)}, "CHANGED SETTINGS", pal::violet, sub, what, none, "changes");
}
void audit(const R& a) {
  const bool whole = std::exchange(g_wholeAudit, false);
  latest(g_audit, live->past->log({.category = "AUDIT"}, true, whole || !g_audit || g_audit->list.size() < 1000 || g_audits.nearEnd(G.H)));
  if (g_find.focused && key(VK_ESCAPE)) {
    if (g_find.w.empty()) g_find.focused = false;
    g_find.clear(), dirty(2);
  } else if (g_change && !overlayOpen() && key(VK_ESCAPE)) {
    g_change.reset(), dirty(2);
  }
  R rest = a;
  const float sw = a.w > 1900 ? 420.f : 352.f;
  if (g_change && rest.w < 760) return details(rest, g_change, false);
  if (g_change || rest.w >= 900) {
    const R side{rest.r() - sw, rest.y, sw, rest.h};
    if (g_change) details(side, g_change, false);
    else auditSummary(side);
    rest.w -= sw + kGap;
  }
  auditList(rest);
}
}  // namespace

void showLog(const net::LogFilter& f) {
  g_text.set(f.text), g_typed = 0;
  filter(f);
  g_tab = 1;
  go(Page::Logs, "system");
}

void logsPage(const R& page) {
  static uint64_t opened = 0;
  if (view().opened != opened) {
    opened = view().opened;
    if (!view().id.empty()) g_tab = view().id == "system" ? 1 : view().id == "audit" ? 2 : 0;
  }
  std::vector<std::string> about;
  if (g_tab == 0) {
    about = eventsAbout();
  } else if (g_tab == 1 && g_counts && g_counts->at) {
    int64_t n = 0;
    for (const auto& [name, k] : g_counts->events) n += k;
    about = {withCommas(n) + " entries in the last 90 days"};
  } else if (g_tab == 2 && g_audit && !g_audit->list.empty()) {
    about = {(g_audit->end ? "" : "Last ") + fc::plural(static_cast<long long>(g_audit->list.size()), "entry", "entries"), "since " + shortDay(g_audit->list.back()->t)};
  }
  const R a = header(page, "Logs", about, [](float right, float cy) {
    const float w = segmentedW(kTabs);
    if (const int hit = segmented(right - w, cy - 13, kTabs, g_tab); hit >= 0) g_tab = hit, dirty(2);
    return right - w - 10;
  });
  if (g_tab == 1) systemLog(a);
  else if (g_tab == 2) audit(a);
  else eventsView(a);
}

}  // namespace app
