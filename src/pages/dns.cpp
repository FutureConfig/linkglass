// The names and domains that the gateway's DNS answers itself, or asks another server about.
#include "../app.h"

namespace app {

namespace {
using D = net::DnsRecord;
enum Col { Domain, Type, Value, Client, Ttl, Status };
const Column kCols[] = {{"Domain", 28}, {"Type", 13}, {"Value", 26}, {"Client", 20}, {"TTL", 11, 2, true}, {"Status", 12}};
int g_by = Domain, g_at = 0;
bool g_desc = false, g_side = false;
std::string g_key;  // the one that is picked
TextField g_find;
Table g_table;
Scroll g_sideScroll;

/** One of the list: a record, or the local DNS name of a client, which the console keeps with the client. */
struct Name {
  const D* record = nullptr;
  const net::Client *owner = nullptr, *at = nullptr;  // owner: whose name it is. at: who has the address
  std::string key() const { return record ? record->id : owner->mac; }
  std::string domain() const { return record ? net::nameOf(*record) : owner->dns; }
  const std::string& value() const { return record ? record->value : owner->fixedIp; }
  const char* type() const { return record ? net::typeName(record->type) : net::typeName(D::A); }
  bool on() const { return !record || record->on; }
  std::string ttl() const { return record && record->ttl ? std::to_string(record->ttl) : ""; }
};
std::vector<Name> names() {
  std::vector<Name> v;
  for (const D& d : N->dns) v.push_back({&d, nullptr, d.type == D::A || d.type == D::Forward ? net::clientAt(*N, d.value) : nullptr});
  for (const net::Client& c : N->clients)
    if (!c.dns.empty()) v.push_back({nullptr, &c, &c});
  if (N->known)
    for (const auto& [mac, c] : *N->known)
      if (!c.dns.empty() && !N->client(mac)) v.push_back({nullptr, &c, &c});
  return v;
}
Rows table(const std::vector<Name>& v) {
  Rows o = {{"Domain", "Type", "Value", "Client", "TTL (seconds)", "Priority", "Weight", "Port", "Status", "Source"}};
  for (const Name& x : v) {
    const D* d = x.record;
    const bool srv = d && d->type == D::Srv;
    o.push_back({x.domain(), x.type(), x.value(), x.at ? nameOf(*x.at) : "", x.ttl(), d && (srv || d->type == D::Mx) ? std::to_string(d->priority) : "", srv ? std::to_string(d->weight) : "", srv ? std::to_string(d->port) : "", x.on() ? "Enabled" : "Disabled", d ? "DNS record" : "Client"});
  }
  return o;
}
void order(std::vector<Name>& v) {
  auto cmp = [](int a, int b) { return a < b ? -1 : a > b ? 1 : 0; };
  std::stable_sort(v.begin(), v.end(), [&](const Name& a, const Name& b) {
    auto who = [](const Name& x) { return x.at ? nameOf(*x.at) : std::string(); };
    const int c = g_by == Domain ? compareText(a.domain(), b.domain()) : g_by == Type ? compareText(a.type(), b.type()) : g_by == Value ? compareText(a.value(), b.value()) : g_by == Client ? compareText(who(a), who(b)) : g_by == Ttl ? cmp(atoi(a.ttl().c_str()), atoi(b.ttl().c_str())) : cmp(a.on(), b.on());
    return g_desc ? c > 0 : c < 0;
  });
}
void list(const R& r, const std::vector<Name>& all) {
  std::vector<std::string> words;
  for (const std::string& s : fc::split(fc::lower(g_find.value()), ' '))
    if (!s.empty()) words.push_back(s);
  std::vector<Name> v;
  for (const Name& x : all) {
    const std::string text_ = fc::lower(x.domain() + " " + x.type() + " " + x.value() + " " + (x.at ? nameOf(*x.at) : ""));
    if (std::all_of(words.begin(), words.end(), [&](const std::string& s) { return text_.find(s) != std::string::npos; })) v.push_back(x);
  }

  card(r, 12, col(pal::panel), col(pal::border));
  const float edge = all.empty() ? r.r() - 12 : exportButton(r.r() - 10, r.y + 22, "dns records", [&] { return table(v); }) - 6;
  const float before = tools(edge, r.y + 11, {addTool(D{}, [] { editRecord(nullptr); })});
  const float field = std::min(280.f, before - r.x - 20);
  if (textField(g_find, {r.x + 10, r.y + 8, field, 28}, "Search by domain, IP or client", true)) dirty(2);
  if (keyWith('F', true)) g_find.focused = true, g_find.anchor = 0, g_find.caret = g_find.w.size(), dirty(2);
  if (g_find.focused && key(VK_ESCAPE)) {
    if (g_find.w.empty()) g_find.focused = false;
    g_find.clear(), dirty(2);
  }
  if (const float room = before - r.x - 26 - field; room > 90) text(r.x + 26 + field, r.y + 14, F_SMALL, col(pal::dim), N->told("dns") || !all.empty() ? fc::plural(static_cast<long long>(v.size()), "record", "records") : "");

  std::vector<int> cols = {Domain, Type, Value};
  if (r.w > 560) cols.push_back(Client);
  if (r.w > 720) cols.push_back(Ttl);
  if (r.w > 640) cols.push_back(Status);
  Table& t = g_table;
  t.cols.clear(), t.sort = -1, t.desc = g_desc;
  for (size_t i = 0; i < cols.size(); i++) {
    t.cols.push_back(kCols[cols[i]]);
    if (cols[i] == g_by) t.sort = static_cast<int>(i);
  }
  if (t.head({r.x + 8, r.y + 42, r.w - 24, 24})) g_by = cols[t.sort], g_desc = t.desc, dirty(2);
  const R body{r.x + 8, r.y + 67, r.w - 12, r.h - 74};
  if (all.empty() && untold(body, "dns", "DNS records")) return;
  if (v.empty()) return empty(body, words.empty() ? "No DNS records" : "No matches", words.empty() ? "Records give your own names to addresses, such as nas.home.arpa to 192.168.1.10." : "");
  int cur = -1;
  for (size_t i = 0; i < v.size(); i++)
    if (v[i].key() == g_key) cur = static_cast<int>(i);
  static std::string shown;
  if (cur >= 0 && shown != g_key) scrollTo(t.scroll, cur * 25.f, 29, body.h), shown = g_key;
  const int hit = t.rows(body, static_cast<int>(v.size()), 25, cur, [&](int i, const R& row0, bool hov) {
    const Name& x = v[i];
    const R row{row0.x, row0.y, row0.w - 12, row0.h};
    const Color ink = col(x.on() ? pal::text3 : pal::dim);
    for (size_t k = 0; k < cols.size(); k++) {
      const int n = static_cast<int>(k);
      switch (cols[k]) {
        case Domain: t.put(row, n, x.domain(), i == cur ? acc(pal::cyan) : col(x.on() ? pal::text : pal::dim)); break;
        case Type: t.put(row, n, x.type(), ink); break;
        case Value: t.put(row, n, x.value(), ink); break;
        case Client: t.put(row, n, x.at ? nameOf(*x.at) : "", ink); break;
        case Ttl: t.put(row, n, x.ttl().empty() ? x.record && x.record->type > D::Cname ? "" : "Automatic" : x.ttl() + " s", ink); break;
        case Status: t.put(row, n, x.on() ? "Enabled" : "Disabled", ink); break;
      }
    }
    if (hov && !x.on()) tip("Disabled");
  });
  auto take = [&](int i) { g_key = shown = v[i].key(), g_sideScroll = {}, dirty(2); };
  if (hit >= 0) take(hit), g_side = true;
  if (const int to = t.keys(body, static_cast<int>(v.size()), 25, cur); to >= 0) take(to);
}

std::vector<Fact> about(const Name& x) {
  std::vector<Fact> f;
  const D* d = x.record;
  const D::Type type = d ? d->type : D::A;
  f.push_back({"Type", x.type()});
  f.push_back({"Domain", d ? d->domain : x.domain(), pal::text, std::nullopt, true});
  if (type == D::Srv) f.push_back({"Service", d->service}), f.push_back({"Protocol", d->protocol});
  static const char* const value[] = {"IPv4 Address", "IPv6 Address", "Target", "Mail Server", "Text", "Server", "DNS Server", "Value"};
  if (!x.value().empty()) f.push_back({value[type], x.value(), pal::text, std::nullopt, true});
  if (x.at) f.push_back({"Client", nameOf(*x.at), pal::text, View{Page::Clients, x.at->mac}});
  if (type == D::Srv) f.push_back({"Port", std::to_string(d->port)});
  if (type == D::Srv || type == D::Mx) f.push_back({"Priority", std::to_string(d->priority)});
  if (type == D::Srv) f.push_back({"Weight", std::to_string(d->weight)});
  if (d && type <= D::Cname) f.push_back({"TTL", d->ttl ? fc::plural(d->ttl, "second", "seconds") : "Automatic"});
  if (d) f.push_back(itemSwitch(*d, d->on));
  return f;
}
void side(const R& r, const Name& x) {
  const R room{r.x, r.y, r.w + 10, r.h};
  const std::string title = fc::upper(x.domain());
  std::vector<Tool> buttons;
  if (x.record) {
    buttons = itemTools(*x.record, [id = x.record->id] {
      for (const D& d : N->dns)
        if (d.id == id) return editRecord(&d);
    });
  } else {
    const net::Change c{net::Change::Host, x.owner->mac};
    buttons = {{"Edit", [c] { ask(c); }, net::barred(*N, c)}};
  }
  const std::string note = x.record ? "" : "This name is set for the client and follows its fixed IP.";
  const std::vector<Fact> f = about(x);
  const float need = factPanel({0, 0, r.w, 0}, title, 0, "", f, false, note);
  pushClip(room);
  factPanel({r.x, r.y - scroll(g_sideScroll, room, need), r.w, 0}, title, pal::teal, "", f, true, note, buttons);
  popClip();
}
}  // namespace

void openRecord(const std::string& key) { g_key = key, g_side = !key.empty(); }

void dnsView(const R& a) {
  live->want("site", 3600), live->want("dns", 60);
  if (const std::string id = justAdded(D{}); !id.empty()) openRecord(id);
  std::vector<Name> all = names();
  order(all);
  const Name* one = nullptr;
  const int count = static_cast<int>(all.size());
  for (int i = 0; i < count; i++)
    if (all[i].key() == g_key) one = &all[i], g_at = i;
  const bool told = N->told("dns") || N->missing.count("dns");
  if (!one && told && count) one = &all[std::min(g_at, count - 1)], g_key = one->key();  // something to look at, and the next one when it was deleted
  if (!one && (told || a.w < 900)) return list(a, all);
  if (a.w < 900) {
    const std::vector<std::string> tabs = {"Records", "Details"};
    const float w = segmentedW(tabs);
    if (const int hit = segmented(a.r() - w, a.y, tabs, g_side); hit >= 0) g_side = hit != 0;
    const R rest{a.x, a.y + 34, a.w, a.h - 34};
    return g_side ? side(rest, *one) : list(rest, all);
  }
  const float sw = a.w > 1900 ? 420.f : 352.f;
  if (one) side({a.r() - sw, a.y, sw, a.h}, *one);
  list({a.x, a.y, a.w - sw - kGap, a.h}, all);
}

}  // namespace app
