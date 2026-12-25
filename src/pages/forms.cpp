// The boxes in which something is set, added or edited. Each is a form in the box that asks before a change: that says
// under it what the change will do, and sends it.
#include "forms.h"

namespace app {

// ---- the lines of a form -------------------------------------------------------------------------------------------
static const char* const kDown = "M4.5 6.500l3.500 3.500 3.500-3.500";
InFocus inFocus;

void Lines::name(const char* s) const {
  if (draw) textC(r.x, y + 13, F_BODY, col(pal::dim), s);
}
int Lines::pick(const char* label, const std::vector<std::string>& items, int cur, std::string_view value) {
  int hit = -1;
  name(label);
  if (items.size() == 1) {  // nothing to pick from
    says("", std::string(value), items[0]);
    return -1;
  }
  if (draw) hit = segmented(r.x + names, y, items, cur), text(r.x + names + 2, y + 31, F_SMALL, col(pal::text2), fit(F_SMALL, value, r.w - names - 2));
  y += value.empty() ? 38 : 60;
  return hit;
}
void Lines::says(const char* label, const std::string& value, std::string_view sub) {
  name(label);
  if (draw) {
    const float x = r.x + names + 2, w = textC(x, y + 13, F_BODY, col(pal::text), fit(F_BODY, value, r.w - names - 80));
    textC(x + w + 8, y + 13, F_SMALL, col(pal::dim), fit(F_SMALL, sub, r.r() - x - w - 8));
  }
  y += 38;
}
void Lines::note(std::string_view text) {
  constexpr float kLine = 17;
  y += para({r.x + names + 2, y - 4, r.w - names - 2, 0}, F_SMALL, col(pal::dim), text, kLine, draw) + 8;
}
bool Lines::type(const char* label, TextField& f, std::string_view placeholder, float w, std::string_view unit, bool* list) {
  name(label);
  bool changed = false;
  if (draw) {
    fields.push_back(&f);
    const float room = r.w - names - (list ? 34 : 0);
    const R b{r.x + names, y - 2, w > 0 ? std::min(w, room) : room, 30};
    changed = textField(f, b, placeholder);
    if (f.focused) inFocus = {&f, b};
    textC(b.r() + 10, b.cy(), F_BODY, col(pal::dim), unit);
    if (list) {
      const R k{b.r() + 4, b.y, 30, 30};
      const bool hov = hover(k);
      card(k, 8, col(hov ? pal::btnHover : pal::btn), col(hov ? pal::borderHover : pal::border));
      icon(kDown, k.cx() - 7, k.cy() - 7, 14, col(hov ? pal::text : pal::soft), 1.4f);
      if (hov) cursor(IDC_HAND);
      at = {b.x, b.y, k.r() - b.x, b.h};
      *list = clicked(k);
    }
    if (changed) dirty(2);
  }
  y += 38;
  return changed;
}
bool Lines::write(const char* label, TextField& f, std::string_view placeholder, int lines, size_t most) {
  name(label);
  const float h = lines * 19.f + 14;
  bool changed = false;
  if (draw) {
    fields.push_back(&f);
    const R b{r.x + names, y - 2, r.w - names, h};
    changed = textArea(f, b, placeholder, most);
    if (f.focused) inFocus = {&f, b};
    if (changed) dirty(2);
  }
  y += h + 8;
  return changed;
}
bool Lines::open(const char* label, const std::string& value, std::string_view none, std::string_view sub) {
  name(label);
  bool hit = false;
  if (draw) {
    at = {r.x + names, y - 2, r.w - names, 30};
    const bool hov = hover(at);
    rfill(at, 8, col(pal::field));
    rstroke(at, 8, col(hov ? pal::borderHover : pal::border));
    const float sw = sub.empty() ? 0 : std::min(textW(F_SMALL, sub), at.w * 0.55f);
    if (sw > 0) textC(at.r() - 28, at.cy(), F_SMALL, col(pal::dim), fit(F_SMALL, sub, sw + 1), 2);
    textC(at.x + 10, at.cy(), F_BODY, col(value.empty() ? pal::dim : pal::text), fit(F_BODY, value.empty() ? none : value, at.w - 42 - sw));
    icon(kDown, at.r() - 22, at.cy() - 7, 14, col(hov ? pal::text : pal::soft), 1.4f);
    if (hov) cursor(IDC_HAND);
    hit = clicked(at);
  }
  y += 38;
  return hit;
}
float Lines::end() {
  if (!draw || !painting() || !active() || fields.empty()) return y - r.y;
  for (auto k = in.keys.begin(); k != in.keys.end(); ++k) {
    if (k->vk != VK_TAB || k->ctrl || k->alt) continue;
    const size_t n = fields.size();
    size_t cur = k->shift ? 0 : n - 1;
    for (size_t i = 0; i < n; i++)
      if (fields[i]->focused) cur = i;
    for (TextField* f : fields) f->focused = false;
    TextField& to = *fields[(cur + (k->shift ? n - 1 : 1)) % n];
    to.focused = true, to.anchor = 0, to.caret = to.w.size(), to.blink = now();
    in.keys.erase(k);
    dirty(2);
    break;
  }
  return y - r.y;
}
bool chip(const R& b, std::string_view label, bool on) {
  const bool hov = hover(b);
  rfill(b, 6, on ? acc(pal::cyan, 0.16f) : col(pal::field));
  rstroke(b, 6, on ? acc(pal::cyan, 0.5f) : col(hov ? pal::borderHover : pal::edge));
  textC(b.cx(), b.cy(), F_SMALL, col(on || hov ? pal::text : pal::dim), label, 1);
  if (hov) cursor(IDC_HAND);
  return clicked(b);
}

namespace forms {
bool has(const std::string& s, const std::string& typed) {
  const std::string all = fc::lower(s);
  for (const std::string& w : fc::split(fc::lower(typed), ' '))
    if (!w.empty() && all.find(w) == std::string::npos) return false;
  return true;
}
bool among(const std::vector<std::string>& v, const std::string& s) { return std::find(v.begin(), v.end(), s) != v.end(); }
std::string shortly(const std::vector<std::string>& v, float room) {
  std::string s = v.empty() ? "" : v[0] + (v.size() > 1 ? fc::fmt(" and %zu more", v.size() - 1) : "");
  std::string names = v.empty() ? "" : v[0];
  for (size_t i = 1; i < v.size(); i++) {
    const size_t rest = v.size() - i - 1;
    const std::string t = rest ? names + ", " + v[i] + fc::fmt(" and %zu more", rest) : names + (i > 1 ? ", " : " and ") + v[i];
    if (textW(F_BODY, t) > room) break;
    names += ", " + v[i], s = t;
  }
  return s;
}
Make marked(Make make, const std::string& picked) {
  return [make, picked](const std::string& typed) {
    std::vector<Choice> v = make(typed);
    for (Choice& c : v) c.on = c.key == picked;
    return v;
  };
}
void several(const R& at, std::string_view hint, List picked, Make all, std::function<std::string(const std::string&)> name) {
  choose(at, hint, [picked, all, name, first = *picked](const std::string& typed) {
    std::vector<Choice> v = all(typed);
    for (const std::string& key : first)
      if (std::none_of(v.begin(), v.end(), [&](const Choice& c) { return c.key == key; }) && has(name(key), typed)) v.push_back({key, name(key), ""});
    for (Choice& c : v) c.on = among(*picked, c.key);
    std::stable_partition(v.begin(), v.end(), [&](const Choice& c) { return among(first, c.key); });
    return v;
  }, [picked](const std::string& key) {
    if (const auto it = std::find(picked->begin(), picked->end(), key); it != picked->end()) picked->erase(it);
    else picked->push_back(key);
  }, true);
}
List listOf(const std::vector<std::string>& v) { return std::make_shared<std::vector<std::string>>(v); }
std::vector<std::string> named(const std::vector<std::string>& keys, const std::function<std::string(const std::string&)>& name) {
  std::vector<std::string> v;
  for (const std::string& k : keys) v.push_back(name(k));
  return v;
}
int number(const TextField& f, int none) {
  const std::string s = fc::trim(f.value());
  if (s.empty()) return none;
  return s.size() > 9 || s.find_first_not_of("0123456789") != std::string::npos ? -1 : atoi(s.c_str());
}

std::vector<Choice> addressChoices(const std::string& typed) {
  std::vector<Choice> v;
  uint32_t ip;
  if (net::ipv4(typed, ip) && net::whoHas(*N, typed) == typed) v.push_back({typed, typed, "", I_GLOBE, acc(pal::up)});
  for (const Choice& c : clientChoices(typed)) {
    const net::Client* k = N->client(c.key);
    const std::string at = !k->fixedIp.empty() ? k->fixedIp : k->ip;
    if (!at.empty()) v.push_back({at, c.name, at, c.ico, c.tint});
  }
  return v;
}
std::vector<Choice> networkChoices(const std::string& typed) {
  std::vector<Choice> v;
  for (const net::Network& w : N->networks)
    if (has(w.name + " " + w.subnet, typed)) v.push_back({w.id, w.name, net::subnetText(w), I_NETWORKS, acc(hueOf(&w))});
  return v;
}
std::string networkName(const std::string& id) { return N->network(id) ? N->network(id)->name : "Unknown"; }
std::vector<Choice> countryChoices(const std::string& typed) {
  static const std::vector<std::pair<std::string, std::string>> all = [] {
    std::vector<std::pair<std::string, std::string>> v;  // by what Windows calls them
    EnumSystemGeoNames(GEOCLASS_NATION, [](PWSTR geo, LPARAM to) -> BOOL {
      const std::string code = fc::utf8(geo);
      if (code.size() == 2 && isupper(static_cast<unsigned char>(code[0])) && isupper(static_cast<unsigned char>(code[1])) && countryName(code) != code) reinterpret_cast<decltype(v)*>(to)->push_back({code, countryName(code)});
      return TRUE;
    }, reinterpret_cast<LPARAM>(&v));
    std::sort(v.begin(), v.end(), [](const auto& a, const auto& b) { return compareText(a.second, b.second) < 0; });
    return v;
  }();
  std::vector<Choice> v;
  for (const auto& [code, name] : all)
    if (has(name + " " + code, typed)) v.push_back({code, name, code});
  return v;
}
void begin(TextField& f) { f.focused = true, f.anchor = 0; }
/** The parts of a text with commas, spaces or ends of lines between them. */
static std::vector<std::string> partsOf(std::string s) {
  std::replace_if(s.begin(), s.end(), [](char c) { return c == '\n' || c == ',' || c == ';' || c == '\t'; }, ' ');
  return fc::split(s, ' ');
}
std::vector<std::string> domainsOf(const TextField& f) {
  std::vector<std::string> v;
  for (std::string d : partsOf(fc::lower(f.value()))) {
    if (const size_t at = d.find("://"); at != std::string::npos) d = d.substr(at + 3);
    d = d.substr(0, d.find('/'));
    if (!d.empty() && !among(v, d)) v.push_back(d);
  }
  return v;
}
std::vector<std::string> addressesOf(const TextField& f) {
  std::string s = f.value();
  for (const char* gap : {" -", "- "})  // a range is one, also with spaces in it
    for (size_t at = s.find(gap); at != std::string::npos; at = s.find(gap)) s.replace(at, 2, "-");
  std::vector<std::string> v;
  for (const std::string& a : partsOf(s))
    if (!a.empty() && !among(v, a)) v.push_back(a);
  return v;
}

Times::Times(const net::Hours& h) : days(h.days), whole(h.from == h.until) {
  auto clock = [](int m) { return fc::fmt("%02d:%02d", m / 60 % 24, m % 60); };
  from.set(clock(whole ? 21 * 60 : h.from)), until.set(clock(whole ? 7 * 60 : h.until));
}
net::Hours Times::hours(std::string& wrong) const {
  net::Hours h{days};
  if (whole) return h;
  h.from = net::minutesOf(from.value()), h.until = net::minutesOf(until.value());
  if (h.from < 0 || h.until < 0) wrong = "Enter times such as 21:00.", h.from = h.until = 0;
  else if (h.from == h.until) wrong = "Enter two different times, or select All Day.";
  return h;
}
void Times::lines(Lines& l) {
  constexpr float kApart = 5;
  static const char* const names[] = {"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"};
  const float x = l.r.x + l.names, cw = std::min(52.f, (l.r.w - l.names - 6 * kApart) / 7);
  l.name("Days");
  for (int i = 0; l.draw && i < 7; i++)
    if (chip({x + i * (cw + kApart), l.y, cw, 26}, names[i], days >> i & 1)) days ^= 1 << i, dirty(2);
  l.y += 38;
  l.name("Time");
  if (l.draw) {
    if (checkbox(x + 7 * cw + 6 * kApart - 74, l.y + 4, "All Day", whole)) whole = !whole, dirty(2);
    if (!whole) {
      bool typed = false;
      for (TextField* f : {&from, &until}) {
        const R b{f == &from ? x : x + 90, l.y - 1, 66, 28};
        l.fields.push_back(f);
        typed |= textField(*f, b, f == &from ? "21:00" : "07:00");
        if (f->focused) inFocus = {f, b};
      }
      textC(x + 78, l.y + 13, F_BODY, col(pal::dim), "to", 1);
      if (typed) dirty(2);
      std::string wrong;
      if (const net::Hours h = hours(wrong); wrong.empty() && h.from > h.until) textC(x + 164, l.y + 13, F_SMALL, col(pal::dim), "next day");
    }
  }
  l.y += 42;
}
}  // namespace forms
using namespace forms;

namespace {
using net::Change;

// ---- a client, and a device ---------------------------------------------------------------------------------------
/** What is typed in megabits a second, in the console's kilobits. -1 for no limit, 0 for what is no speed. */
int kilobits(const TextField& f) {
  std::string s = fc::trim(f.value());
  if (s.empty()) return -1;
  std::replace(s.begin(), s.end(), ',', '.');
  if (s.size() > 9 || s.find_first_not_of("0123456789.") != std::string::npos || std::count(s.begin(), s.end(), '.') > 1) return 0;
  return static_cast<int>(std::lround(atof(s.c_str()) * 1000));
}
struct LimitForm {
  std::string id;    // of the one that is picked
  bool own = false;  // other speeds than those
  TextField down, up;
};
std::vector<Choice> limitChoices(const std::string& typed) {
  std::vector<Choice> v;
  auto add = [&](const std::string& key, const std::string& name, const std::string& sub) {
    if (has(name + " " + sub, typed)) v.push_back({key, name, sub});
  };
  add("", "None", "");
  for (const net::SpeedLimit& l : N->limits)
    if (!l.builtin) add(l.id, l.name, net::limitText(l));
  add("+", "Custom", "");
  return v;
}
float limitForm(const std::shared_ptr<LimitForm>& s, const R& r, Change& c, bool draw) {
  Lines l{r, draw};
  const net::SpeedLimit* one = s->own || s->id.empty() ? nullptr : N->limit(s->id);
  if (l.open("Speed Limit", s->own ? "Custom" : one ? one->name : "", "None", one ? net::limitText(*one) : ""))
    choose(l.at, "Speed limit", marked(limitChoices, s->own ? "+" : s->id), [s](const std::string& key) {
      s->own = key == "+", s->id = s->own ? "" : key;
      s->down.focused = s->own, s->up.focused = false;
    });
  net::SpeedLimit to;
  if (one) to = *one;
  if (s->own) {
    l.type("Download", s->down, "No limit", 104, "Mbps");
    l.type("Upload", s->up, "No limit", 104, "Mbps");
    to.down = kilobits(s->down), to.up = kilobits(s->up);
  }
  c.limit = std::make_shared<const net::SpeedLimit>(to);
  return l.end();
}

std::vector<Choice> apChoices(const std::string& typed) {
  std::vector<Choice> v;
  if (typed.empty()) v.push_back({"", "None", ""});
  for (const net::Device& d : N->devices)
    if (!d.radios.empty() && has(d.name + " " + d.model, typed)) v.push_back({d.mac, d.name, d.online() ? fc::plural(d.clients, "client", "clients") : "Offline", I_AP, d.online() ? acc(airColor(d.mac)) : col(pal::faint)});
  return v;
}
/** By what they are called and what kind of device they are. There are thousands, and nobody reads through more than some. */
std::vector<Choice> typeChoices(const std::string& typed) {
  std::vector<Choice> v;
  if (typed.empty()) v.push_back({"0", "Detected Automatically", ""});
  if (!N->types) return v;
  for (const net::DeviceType& t : *N->types)
    if (has(t.name + " " + t.kind, typed)) v.push_back({std::to_string(t.id), t.name, t.kind});
  std::stable_partition(v.begin(), v.end(), [&](const Choice& c) { return fc::startsWith(fc::lower(c.name), fc::lower(typed)); });
  if (v.size() > 300) v.resize(300);
  return v;
}
std::string typeOf(int64_t id) {
  if (N->types)
    for (const net::DeviceType& t : *N->types)
      if (t.id == id) return t.name;
  return "";
}

// ---- a port forward -----------------------------------------------------------------------------------------------
struct ForwardForm {
  std::optional<net::Item> old;
  net::Forward f;
  TextField name, port, to, toPort, from;
  bool limited = false;  // not everybody on the internet gets through
};
/** The connections to the internet it can listen on. */
std::vector<Choice> wanChoices(const std::string& typed) {
  std::vector<Choice> v;
  for (const net::Wan& w : N->wans)
    if (has(w.name + " " + w.isp, typed)) v.push_back({fc::lower(w.key), w.name, w.isp, I_GLOBE, acc(pal::cyan)});
  if (has("all interfaces", typed)) v.push_back({N->wans.size() > 2 ? "all" : "both", "All Interfaces", "", I_GLOBE, col(pal::soft)});
  return v;
}
float forwardForm(const std::shared_ptr<ForwardForm>& s, const R& r, Change& c, bool draw) {
  Lines l{r, draw, 104};
  net::Forward& f = s->f;
  l.type("Name", s->name, "Web server");
  static const char* const protos[] = {"tcp_udp", "tcp", "udp"};
  int proto = 0;
  for (int i = 0; i < 3; i++)
    if (f.proto == protos[i]) proto = i;
  if (const int hit = l.pick("Protocol", {"TCP/UDP", "TCP", "UDP"}, proto); hit >= 0) f.proto = protos[hit], dirty(2);
  l.type("Port", s->port, "443 or 8000-8100");
  bool list = false;
  l.type("Forward To", s->to, "IP address", 0, "", &list);
  if (list) choose(l.at, "Name or IP address", marked(addressChoices, fc::trim(s->to.value())), [s](const std::string& ip) { s->to.set(ip); });
  l.type("Internal Port", s->toPort, "Same as Port");
  if (f.listed) l.says("Source", "List of Addresses", "Kept in UniFi");
  else {
    if (const int hit = l.pick("Source", {"Any", "Address"}, s->limited); hit >= 0) s->limited = hit != 0, s->from.focused = s->limited, dirty(2);
    if (s->limited) l.type("Source IP", s->from, "Address or subnet");
  }
  if (N->wans.size() > 1) {
    const net::Wan* w = nullptr;
    for (const net::Wan& x : N->wans)
      if (fc::lower(x.key) == (f.wan.empty() ? "wan" : f.wan)) w = &x;
    if (l.open("Interface", w ? w->name : "All Interfaces", "", w ? w->isp : "")) choose(l.at, "Interface", marked(wanChoices, w ? fc::lower(w->key) : f.wan), [s](const std::string& key) { s->f.wan = key; });
  }
  f.name = fc::trim(s->name.value()), f.port = s->port.value(), f.to = fc::trim(s->to.value()), f.toPort = s->toPort.value();
  std::erase(f.port, ' '), std::erase(f.toPort, ' ');
  if (f.toPort.empty()) f.toPort = f.port;
  const net::Forward* was = s->old ? &std::get<net::Forward>(*s->old) : nullptr;
  if (!f.listed) f.from = s->limited ? fc::trim(s->from.value()) : was && was->from.empty() ? "" : "any";
  c = net::saving(f, s->old ? &*s->old : nullptr);
  return l.end();
}

// ---- a DNS record -------------------------------------------------------------------------------------------------
struct RecordForm {
  std::optional<net::Item> old;
  net::DnsRecord d;
  TextField domain, value, ttl, service, protocol, port, priority, weight;
};
constexpr std::pair<net::DnsRecord::Type, const char*> kRecords[] = {{net::DnsRecord::A, "IPv4 address of a name"},     {net::DnsRecord::Aaaa, "IPv6 address of a name"},   {net::DnsRecord::Cname, "Another name for a domain"},
                                                                     {net::DnsRecord::Mx, "Mail server of a domain"},   {net::DnsRecord::Txt, "Text for a domain"},         {net::DnsRecord::Srv, "Server and port of a service"},
                                                                     {net::DnsRecord::Forward, "DNS server for a domain"}};
std::vector<Choice> recordChoices(const std::string& typed) {
  std::vector<Choice> v;
  for (const auto& [type, about] : kRecords)
    if (has(std::string(net::typeName(type)) + " " + about, typed)) v.push_back({std::to_string(type), net::typeName(type), about});
  return v;
}
float recordForm(const std::shared_ptr<RecordForm>& s, const R& r, Change& c, bool draw) {
  using D = net::DnsRecord;
  Lines l{r, draw, 104};
  D& d = s->d;
  std::string about;
  for (const auto& [type, text] : kRecords)
    if (type == d.type) about = text;
  if (s->old) l.says("Type", net::typeName(d.type), about);
  else if (l.open("Type", net::typeName(d.type), "", about)) choose(l.at, "Type", marked(recordChoices, std::to_string(d.type)), [s](const std::string& key) { s->d.type = static_cast<D::Type>(atoi(key.c_str())), s->domain.focused = true; });
  l.type("Domain", s->domain, d.type == D::Srv || d.type == D::Mx || d.type == D::Txt ? "example.com" : d.type == D::Forward ? "corp.example.com" : "nas.home.arpa");
  if (d.type == D::Srv) {
    l.type("Service", s->service, "_sip", 120);
    l.type("Protocol", s->protocol, "_tcp", 120);
  }
  bool list = false;
  switch (d.type) {
    case D::Aaaa: l.type("IPv6 Address", s->value, "2001:db8::10"); break;
    case D::Cname: l.type("Target", s->value, "server.home.arpa"); break;
    case D::Mx: l.type("Mail Server", s->value, "mail.example.com"); break;
    case D::Txt: l.write("Text", s->value, "v=spf1 -all", 3, 1024); break;
    case D::Srv: l.type("Server", s->value, "sip.example.com"); break;
    case D::Forward: l.type("DNS Server", s->value, "IP address", 0, "", &list); break;
    default: l.type("IPv4 Address", s->value, "IP address", 0, "", &list);
  }
  if (list) choose(l.at, "Name or IP address", marked(addressChoices, fc::trim(s->value.value())), [s](const std::string& ip) { s->value.set(ip); });
  if (d.type == D::Srv) l.type("Port", s->port, "5060", 120);
  if (d.type == D::Mx || d.type == D::Srv) l.type("Priority", s->priority, "10", 120);
  if (d.type == D::Srv) l.type("Weight", s->weight, "0", 120);
  const bool ttl = d.type == D::A || d.type == D::Aaaa || d.type == D::Cname;
  if (ttl) l.type("TTL", s->ttl, "Automatic", 120, "seconds");
  d.domain = fc::trim(s->domain.value()), d.value = fc::trim(s->value.value());
  d.service = d.type == D::Srv ? fc::trim(s->service.value()) : "", d.protocol = d.type == D::Srv ? fc::trim(s->protocol.value()) : "";
  d.ttl = ttl ? number(s->ttl, 0) : 0;
  d.priority = d.type == D::Mx || d.type == D::Srv ? number(s->priority, 10) : 0;
  d.port = d.type == D::Srv ? number(s->port, -1) : 0, d.weight = d.type == D::Srv ? number(s->weight, 0) : 0;
  c = net::saving(d, s->old ? &*s->old : nullptr);
  return l.end();
}

// ---- region blocking ----------------------------------------------------------------------------------------------
struct RegionForm {
  net::Item old;
  net::Regions g;
  List codes;
};
float regionForm(const std::shared_ptr<RegionForm>& s, const R& r, Change& c, bool draw) {
  Lines l{r, draw};
  net::Regions& g = s->g;
  if (const int hit = l.pick("Status", {"On", "Off"}, !g.on); hit >= 0) g.on = !hit, dirty(2);
  if (const int hit = l.pick("Action", {"Block Selected", "Allow Selected Only"}, g.only); hit >= 0) g.only = hit != 0, dirty(2);
  static const char* const ways[] = {"both", "ingress", "egress"};
  if (const int hit = l.pick("Direction", {"Both", "Incoming", "Outgoing"}, g.way == ways[1] ? 1 : g.way == ways[2] ? 2 : 0); hit >= 0) g.way = ways[hit], dirty(2);
  if (l.open("Countries", shortly(named(*s->codes, countryName), r.w - l.names - 46), "Select")) several(l.at, "Country", s->codes, countryChoices, countryName);
  g.codes = *s->codes;
  c = net::saving(g, &s->old);
  return l.end();
}

// ---- a content filter ---------------------------------------------------------------------------------------------
struct FilterForm {
  std::optional<net::Item> old;
  net::ContentFilter f;
  bool byClient = false;
  List networks, clients, categories;
  TextField name, blocked, allowed;
};
std::vector<Choice> topicChoices(const std::string& typed) {
  std::vector<Choice> v;
  for (const std::string& t : N->topics)
    if (has(net::topicName(t), typed)) v.push_back({t, net::topicName(t), ""});
  std::stable_partition(v.begin(), v.end(), [](const Choice& c) { return c.key == "ADVERTISEMENT"; });  // what most people come for
  return v;
}
float filterForm(const std::shared_ptr<FilterForm>& s, const R& r, Change& c, std::string& wrong, bool draw) {
  Lines l{r, draw, 116};
  net::ContentFilter& f = s->f;
  l.type("Name", s->name, "Ads");
  if (const int hit = l.pick("Applies To", {"Networks", "Clients"}, s->byClient); hit >= 0) s->byClient = hit != 0, dirty(2);
  const float room = r.w - l.names - 46;
  auto client = [](const std::string& mac) { return nameFor(mac); };
  if (l.open(s->byClient ? "Clients" : "Networks", s->byClient ? shortly(named(*s->clients, client), room) : shortly(named(*s->networks, networkName), room), "Select")) {
    if (s->byClient) several(l.at, "Name or IP address", s->clients, clientChoices, client);
    else several(l.at, "Network", s->networks, networkChoices, networkName);
  }
  if (l.open("Categories", shortly(named(*s->categories, net::topicName), room), "Select")) several(l.at, "Category", s->categories, topicChoices, net::topicName);
  l.write("Blocked Domains", s->blocked, "One in each line", 2, 20000);
  l.write("Allowed Domains", s->allowed, "One in each line", 2, 20000);
  l.name("Safe Search");
  static const std::pair<const char*, const char*> engines[] = {{"GOOGLE", "Google"}, {"YOUTUBE", "YouTube"}, {"BING", "Bing"}};
  for (int i = 0; draw && i < 3; i++) {
    const auto it = std::find(f.safe.begin(), f.safe.end(), engines[i].first);
    if (!chip({r.x + l.names + i * 78, l.y, 72, 26}, engines[i].second, it != f.safe.end())) continue;
    if (it != f.safe.end()) f.safe.erase(it);
    else f.safe.push_back(engines[i].first);
    dirty(2);
  }
  l.y += 38;
  f.name = fc::trim(s->name.value()), f.categories = *s->categories;
  f.networks = s->byClient ? std::vector<std::string>() : *s->networks, f.clients = s->byClient ? *s->clients : std::vector<std::string>();
  f.blocked = domainsOf(s->blocked), f.allowed = domainsOf(s->allowed);
  if (!N->told("topics")) wrong = N->missing.count("topics") ? "This console doesn't list its categories." : "Loading categories.";
  c = net::saving(f, s->old ? &*s->old : nullptr);
  return l.end();
}
}  // namespace

void editLimit(const std::string& mac) {
  Change c{Change::Limit, mac};
  c.was = net::present(*N, c);
  auto s = std::make_shared<LimitForm>();
  s->id = N->limit(*c.was) && !c.was->empty() ? *c.was : "", s->own = s->id.empty();
  begin(s->down);
  c.limit = std::make_shared<const net::SpeedLimit>();
  ask(c, [s](const R& r, Change& x, std::string&, bool draw) { return limitForm(s, r, x, draw); }, true);
}
void editLock(const std::string& mac) {
  Change c{Change::Lock, mac};
  c.was = net::present(*N, c);
  const net::Client* k = N->client(mac);
  c.text = !c.was->empty() || !k || k->wired || !N->device(k->at) || N->device(k->at)->radios.empty() ? *c.was : k->at;  // without one yet, the one it is on
  auto ap = std::make_shared<std::string>(c.text);
  ask(c, [ap](const R& r, Change& x, std::string&, bool draw) {
    Lines l{r, draw};
    const net::Device* d = N->device(*ap);
    if (l.open("Access Point", d ? d->name : *ap, "None")) choose(l.at, "Access point", marked(apChoices, *ap), [ap](const std::string& key) { *ap = key; });
    x.text = *ap;
    return l.end();
  }, true);
}
void editType(const std::string& mac) {
  Change c{Change::Type, mac};
  c.was = net::present(*N, c);
  auto id = std::make_shared<int64_t>(atoll(c.was->c_str()));
  ask(c, [id](const R& r, Change& x, std::string& wrong, bool draw) {
    Lines l{r, draw};
    x.type = *id, x.text = *id ? typeOf(*id) : "";
    if (l.open("Device Type", *id ? x.text.empty() ? "Unknown" : x.text : "", "Detected Automatically")) choose(l.at, "Search device types", marked(typeChoices, std::to_string(*id)), [id](const std::string& key) { *id = atoll(key.c_str()); });
    if (!N->told("types")) wrong = N->missing.count("types") ? "This console doesn't list its device types." : "Loading device types.";
    return l.end();
  }, true);
}
void editLed(const std::string& mac) {
  Change c{Change::Led, mac};
  c.was = net::present(*N, c), c.text = *c.was;
  ask(c, [](const R& r, Change& x, std::string&, bool draw) {
    static const char* const words[] = {"on", "off", "default"};
    Lines l{r, draw};
    if (const int hit = l.pick("LED", {"On", "Off", "Site Default"}, x.text == words[0] ? 0 : x.text == words[1] ? 1 : 2); hit >= 0) x.text = words[hit], dirty(2);
    return l.end();
  }, true);
}
void editForward(const net::Forward* f) {
  auto s = std::make_shared<ForwardForm>();
  if (f) {
    s->old = *f, s->f = *f;
    s->name.set(f->name), s->port.set(f->port), s->to.set(f->to), s->toPort.set(f->toPort);  // also if it is the same: another port outside isn't one inside yet
    s->limited = !f->listed && !f->from.empty() && f->from != "any";
    if (s->limited) s->from.set(f->from);
  } else {
    s->f.proto = "tcp_udp", s->f.from = "any", s->f.wan = "wan";
  }
  begin(s->name);
  ask(net::saving(s->f, s->old ? &*s->old : nullptr), [s](const R& r, Change& c, std::string&, bool draw) { return forwardForm(s, r, c, draw); }, true);
}
void editRecord(const net::DnsRecord* d) {
  auto s = std::make_shared<RecordForm>();
  if (d) {
    s->old = *d, s->d = *d;
    s->domain.set(d->domain), s->value.set(d->value), s->service.set(d->service), s->protocol.set(d->protocol);
    if (d->ttl) s->ttl.set(std::to_string(d->ttl));
    if (d->port) s->port.set(std::to_string(d->port));
    s->priority.set(std::to_string(d->priority)), s->weight.set(std::to_string(d->weight));
  }
  begin(s->domain);
  ask(net::saving(s->d, s->old ? &*s->old : nullptr), [s](const R& r, Change& c, std::string&, bool draw) { return recordForm(s, r, c, draw); }, true);
}
void editRegions() {
  auto s = std::make_shared<RegionForm>(RegionForm{N->regions, N->regions, listOf(N->regions.codes)});
  if (s->g.codes.empty()) s->g.on = true;  // it is set up for the first time
  ask(net::saving(s->g, &s->old), [s](const R& r, Change& c, std::string&, bool draw) { return regionForm(s, r, c, draw); }, true);
}
void editFilter(const net::ContentFilter* f) {
  auto s = std::make_shared<FilterForm>();
  if (f) {
    s->old = *f, s->f = *f;
    s->name.set(f->name), s->blocked.set(fc::join(f->blocked, "\n")), s->allowed.set(fc::join(f->allowed, "\n"));
    s->byClient = !f->clients.empty();
  }
  s->networks = listOf(s->f.networks), s->clients = listOf(s->f.clients), s->categories = listOf(s->f.categories);
  begin(s->name);
  ask(net::saving(s->f, s->old ? &*s->old : nullptr), [s](const R& r, Change& c, std::string& wrong, bool draw) { return filterForm(s, r, c, wrong, draw); }, true);
}

}  // namespace app
