// The settings of ports, radios and Wi-Fi networks, and the firmware of devices. A mistake in one of these can cut
// somebody off, so each is read right before it is changed and compared with what the person was shown, and read again
// afterwards to see that all the rest stayed as it was. The console takes the ports of a device only as one list, and
// its radios too: the others in it go back exactly as they came.
#include <iterator>
#include <set>

#include "air.h"
#include "rules.h"
#include "send.h"

namespace net {

using namespace sending;

namespace {
const std::string kWlans = A + "rest/wlanconf";

std::string networkName(const Net& n, const std::string& id) {
  const Network* w = n.network(id);
  return w ? w->name : id.empty() ? "no network" : "a network that isn't listed";
}
const char* radioWord(Band b) { return b == Band::G2 ? "ng" : b == Band::G5 ? "na" : "6e"; }
/** A radio by its name. Some access points have two for one band. */
const Radio* radioAt(const Device* d, const Change& c) {
  if (d)
    for (const Radio& r : d->radios)
      if (r.band == c.band && (c.text.empty() || r.name == c.text)) return &r;
  return nullptr;
}
const char* const kPowers[] = {"auto", "low", "medium", "high", "custom"};
constexpr int kWidths[] = {20, 40, 80, 160, 240, 320};

/** What is set, as the person was shown it and as it should become. Without the first it is only asked whether anything can be changed. */
template <typename T>
const T* shownOf(const Change& c) { return c.shown ? std::get_if<T>(c.shown.get()) : nullptr; }
template <typename T>
const T* wantedOf(const Change& c) { return c.setup ? std::get_if<T>(c.setup.get()) : nullptr; }
/** The same as it is on the console now. Nothing if it is gone. */
std::optional<Setup> presentOf(const Net& n, const Change& c) {
  const Device* d = n.device(c.id);
  if (c.kind == Change::SetPort) {
    if (const Port* p = d ? d->port(c.port) : nullptr) return setupOf(n, *p);
  } else if (c.kind == Change::SetRadio) {
    if (const Radio* r = radioAt(d, c)) return setupOf(*r);
  } else if (const Wlan* w = n.wlan(c.id)) {
    return setupOf(*w);
  }
  return std::nullopt;
}

/**
 * Who needs a port to be as it is, so that anything can be changed back from here: the console, or this PC on its way to
 * it. That also goes for one that both are behind and don't need themselves, since its own device would lose the console.
 */
std::string neededAt(const Net& n, const std::string& mac, int port) {
  const std::pair<std::string, int> at{mac, port};
  auto on = [&](const Hops& v) { return std::find(v.begin(), v.end(), at) != v.end(); };
  if (const auto its = consoleHops(n); its && on(*its)) return "The console is connected through this port.";
  std::vector<std::string> own = {n.way.mac};  // with two adapters connected, the one that Linkglass reaches the console over
  if (const Client* c = n.client(n.way.mac); !c || !c->online) own = n.here;
  for (const std::string& m : own)
    if (const Client* c = n.client(m); c && c->online && on(hops(n, *c))) return "This PC reaches the console through this port, and could lose it.";
  return "";
}

/** Who is connected to a port, and how many clients are on the devices there. */
struct There {
  std::vector<const Device*> gear;
  std::vector<const Client*> clients;
  int behind = 0;
  bool none() const { return gear.empty() && clients.empty(); }
  bool one() const { return gear.size() + clients.size() == 1; }
  /** "VAULT", "Kitchen and VAULT", "Kitchen, VAULT and 4 more" */
  std::string names() const {
    std::vector<std::string> v;
    for (const Device* d : gear) v.push_back(d->name);
    for (const Client* c : clients) v.push_back(nameOf(*c));
    if (v.size() > 4) {
      const std::string rest = std::to_string(v.size() - 3) + " more";
      v.resize(3), v.push_back(rest);
    }
    return fc::listOf(v);
  }
};
There at(const Net& n, const std::string& mac, int port) {
  There t;
  for (const Device& d : n.devices)
    if (d.upMac == mac && d.upPort == port && d.upWired) t.gear.push_back(&d);
  if (const auto it = n.onPort.find({mac, port}); it != n.onPort.end())
    for (const int i : it->second) t.clients.push_back(&n.clients[i]);
  for (const Client& c : n.clients)
    if (c.online && std::any_of(t.gear.begin(), t.gear.end(), [&](const Device* d) { return through(n, c, d->mac); })) t.behind++;
  return t;
}
/** The networks whose traffic goes through a port, the untagged one among them. */
std::set<std::string> carried(const Net& n, const PortSetup& s) {
  std::set<std::string> v;
  if (!s.on) return v;
  if (!s.networkId.empty()) v.insert(s.networkId);
  if (s.tagged != Port::NoneOf)
    for (const Network& w : n.networks)
      if (s.tagged == Port::All || std::find(s.excluded.begin(), s.excluded.end(), w.id) == s.excluded.end()) v.insert(w.id);
  return v;
}
std::string namesOf(const Net& n, const std::set<std::string>& ids) {
  std::vector<std::string> v;
  for (const Network& w : n.networks)
    if (ids.count(w.id)) v.push_back(w.name);
  return fc::listOf(v);
}
/** Whether it changes anything but the name. */
bool beyondName(const PortSetup& a, PortSetup b) {
  b.name = a.name;
  return a != b;
}
bool beyondNameAndPoe(const PortSetup& a, PortSetup b) {
  b.poe = a.poe;
  return beyondName(a, b);
}

// ---- in the console's words ----------------------------------------------------------------------
/** The parts of an object, with those that `by` has in their place. One that is null there is left out. */
void merge(fc::JsonOut& o, fc::Json was, fc::Json by) {
  std::set<std::string_view> done;
  for (fc::Json c : by) done.insert(c.key());
  for (fc::Json c : was)
    if (c && !done.count(c.key())) copy(o, c.key(), c);
  for (fc::Json c : by)
    if (c) copy(o, c.key(), c);
}
/** What becomes different about a port. */
std::string patch(const Net& n, fc::Json own, const PortSetup& was, const PortSetup& is) {
  fc::JsonOut o;
  o.obj();
  if (is.name != was.name) is.name.empty() ? o.raw("name", "null") : o.s("name", is.name);
  if (is.on != was.on || !is.sameNetworks(was)) {
    const Network* lan = n.untagged();
    const bool all = is.on && is.tagged == Port::All, some = is.on && is.tagged == Port::Some;
    o.s("forward", !is.on ? "disabled" : !all && !some ? "native" : all && lan && lan->id == is.networkId ? "all" : "customize");
    o.s("native_networkconf_id", is.on ? is.networkId : "").s("tagged_vlan_mgmt", all ? "auto" : some ? "custom" : "block_all");
    if (some || own["excluded_networkconf_ids"]) {
      o.arr("excluded_networkconf_ids");
      for (const std::string& id : some ? is.excluded : std::vector<std::string>()) o.s({}, id);
      o.end();
    }
    if (is.on != was.on) o.b("port_security_enabled", !is.on).arr("port_security_mac_address").end();  // the console's own way to switch a port off
  }
  if (is.poe != was.poe) o.s("poe_mode", is.poe);
  if (is.speed != was.speed) {
    o.b("autoneg", !is.speed);
    if (is.speed) o.n("speed", is.speed).b("full_duplex", true);
    else o.raw("speed", "null").raw("full_duplex", "null");
  }
  if (is.poe != was.poe || is.speed != was.speed) o.s("setting_preference", "manual");
  return o.end().take();
}
/** Everything that is set for the ports of a device, with what becomes different about one. */
std::string portList(fc::Json device, int port, const std::string& patched) {
  const fc::JsonDoc by(patched);
  fc::JsonOut o;
  o.obj().arr("port_overrides");
  bool met = false;
  for (fc::Json e : device["port_overrides"]) {
    const bool mine = e["port_idx"].i() == port;
    o.obj();
    merge(o, e, mine ? by.root() : fc::Json());
    o.end();
    met |= mine;
  }
  if (!met) {
    o.obj().n("port_idx", port);
    merge(o, {}, by.root());
    o.end();
  }
  return o.end().end().take();
}

/**
 * What can be set for a radio. The rest of what the console says about one is what it is capable of, and what it does
 * right now. Anything that isn't known here counts as a setting: left out of the list, it would go back to its default.
 */
bool radioSetting(fc::Json r, std::string_view k) {
  if (k == "tx_power") return r["tx_power_mode"].view() == "custom";
  if (k == "min_rssi") return r["min_rssi_enabled"].flag();
  if (k == "sens_level") return r["sens_level_enabled"].flag();
  if (k == "assisted_roaming_rssi") return r["assisted_roaming_enabled"].flag();
  for (const char* fact : {"has_", "is_11", "radio_caps", "builtin_", "current_"})
    if (fc::startsWith(k, fact)) return false;
  return k != "nss" && k != "min_txpower" && k != "max_txpower";
}
std::string patch(fc::Json own, const RadioSetup& was, const RadioSetup& is) {
  fc::JsonOut o;
  o.obj();
  auto number = [&](const char* key, int v) { own[key].isStr() && own[key].view() != "auto" ? o.s(key, std::to_string(v)) : o.n(key, v); };  // some consoles write a number as a text
  if (is.channel != was.channel && is.channel) number("channel", is.channel);
  else if (is.channel != was.channel) o.s("channel", "auto");
  if (is.width != was.width) number("ht", is.width);
  if (is.power != was.power || is.dbm != was.dbm) {
    o.s("tx_power_mode", is.power);
    if (is.power == "custom") number("tx_power", is.dbm);
    else o.raw("tx_power", "null");
  }
  if (is.floor != was.floor) {
    o.b("min_rssi_enabled", is.floor != 0);
    if (is.floor) number("min_rssi", is.floor);
    else o.raw("min_rssi", "null");
  }
  return o.end().take();
}
std::string radioList(fc::Json device, const Radio& r, const std::string& patched) {
  const fc::JsonDoc by(patched);
  fc::JsonOut o;
  o.obj().arr("radio_table");
  for (fc::Json e : device["radio_table"]) {
    fc::JsonOut kept;
    kept.obj();
    for (fc::Json c : e)
      if (c && radioSetting(e, c.key())) copy(kept, c.key(), c);
    const fc::JsonDoc set(kept.end().take());
    o.obj();
    merge(o, set.root(), e["name"].view() == r.name && e["radio"].view() == radioWord(r.band) ? by.root() : fc::Json());
    o.end();
  }
  return o.end().end().take();
}

/** When a Wi-Fi network is off, as the console has it: what goes past midnight is split in two, and nothing overlaps. */
void writeTimes(fc::JsonOut& o, fc::Json own, const std::vector<Hours>& off) {
  static constexpr const char* const names[] = {"mon", "tue", "wed", "thu", "fri", "sat", "sun"};
  constexpr int kDay = 1440;
  const std::vector<bool> week = weekOf(off);
  std::map<std::pair<int, int>, int> parts;  // on which days something begins at a time and lasts that long
  for (int d = 0; d < 7; d++)
    for (int m = 0; m < kDay; m++) {
      const int from = m;
      while (m < kDay && week[d * kDay + m]) m++;
      if (m > from) parts[{from, m - from}] |= 1 << d;
    }
  o.b("schedule_enabled", !off.empty()).arr("schedule_with_duration");
  for (const auto& [at, days] : parts) {
    o.obj().arr("start_days_of_week");
    for (int i = 0; i < 7; i++)
      if (days >> i & 1) o.s({}, names[i]);
    o.end().n("start_hour", at.first / 60).n("start_minute", at.first % 60).n("duration_minutes", at.second).end();
  }
  o.end();
  if (own["schedule_reversed"].flag()) o.b("schedule_reversed", false);  // left from an earlier schedule, it would turn these into the times when the network is on
}
/** The console reads the four settings about WPA3 together. Management frames have to be protected for it, and older clients can't do that. */
void writeLock(fc::JsonOut& o, fc::Json own, Wlan::Lock lock) {
  const bool three = lock == Wlan::Wpa3 || lock == Wlan::Wpa23, both = lock == Wlan::Wpa23;
  o.s("security", "wpapsk").s("wpa_mode", "wpa2").s("wpa_enc", "ccmp");
  o.b("wpa3_support", three).b("wpa3_transition", both).b("wpa3_fast_roaming", three && own["wpa3_fast_roaming"].flag()).b("wpa3_enhanced_192", lock == Wlan::Wpa3 && own["wpa3_enhanced_192"].flag());
  if (lock == Wlan::Wpa3) o.s("pmf_mode", "required");
  else if (both || own["pmf_mode"].view() == "required") o.s("pmf_mode", "optional");
}

// ---- sending it ----------------------------------------------------------------------------------
/** What is known, with a device as it is now. Throws if the console has no such device any more. */
Net with(const Net& n, const fc::JsonDoc& d, const Device& was) {
  if (fc::lower(byId(d, was.id)["mac"].view()) != was.mac) throw Stop{"The device is no longer on the console."};
  Net fresh = n;
  read::gateway(listIn(d), fresh);
  fresh.index();
  return fresh;
}
/** The names of settings in a list whose entries should all have stayed as they were, but for `changed` in one of them. */
struct Rest {
  std::vector<std::string> others, here;  // the other entries that are different, and the settings of this one
};
/**
 * Compares a list before and after. `mine` is the key of the entry that was changed. A setting only counts if it was
 * there before, since the console fills in what it takes for granted, and says some things in several ways: whether
 * those mean the same is for `alike` to say.
 */
Rest compared(fc::Json was, fc::Json is, const char* key, const std::string& mine, const std::set<std::string_view>& changed, const std::function<bool(fc::Json entry, std::string_view name)>& counts,
              const std::function<bool(const std::string& id)>& alike) {
  auto idOf = [&](fc::Json e) { return e[key].isNum() ? std::to_string(e[key].i()) : e[key].str(); };
  Rest r;
  std::set<std::string> seen;
  for (fc::Json a : was) {
    const std::string id = idOf(a);
    if (!seen.insert(id).second) continue;
    fc::Json b;
    for (fc::Json x : is)
      if (idOf(x) == id) b = x;
    const auto v = differences(a, b, [&](std::string_view k) { return a[k] && counts(a, k) && (id != mine || !changed.count(k)); });
    if (id == mine) r.here = v;
    else if (!v.empty() || !alike(id)) r.others.push_back(id);
  }
  return r;
}

std::string othersToo(const char* what, const std::vector<std::string>& which) { return std::string("The settings of other ") + what + " changed too: " + fc::listOf(which) + ". Check them in UniFi."; }

Outcome forPort(Source& s, const Net& n, const Change& c) {
  const Device& d = *n.device(c.id);
  const PortSetup &was = *shownOf<PortSetup>(c), &is = *wantedOf<PortSetup>(c);
  const std::string path = A + "stat/device/" + d.mac;
  const Doc before = fetch(s, path);
  const Net now = with(n, *before, d);
  if (presentOf(now, c) == Setup(is)) return {Outcome::Already, ""};
  if (std::string no = setups::barred(now, c); !no.empty()) throw Stop{no};
  if (std::string no = setups::invalid(now, c); !no.empty()) throw Stop{no};
  const fc::Json own = byId(*before, d.id);
  fc::Json entry;
  for (fc::Json e : own["port_overrides"])
    if (e["port_idx"].i() == c.port) entry = e;
  // A setting that is left out of the list goes back to its default. So a list that isn't there although there are settings is no list to send back.
  const Network* lan = now.untagged();
  auto standard = [&](const Port& p) {
    const PortSetup x = setupOf(now, p);
    return x.on && x.name.empty() && x.tagged == Port::All && x.poe != "off" && !x.speed && (!lan || x.networkId.empty() || x.networkId == lan->id) && !p.isolated && !p.reserved && !p.bundle && p.job.empty() && p.profile.empty();
  };
  const std::vector<Port>& ports = now.device(d.mac)->ports;
  if (!own["port_overrides"].isArr() && !std::all_of(ports.begin(), ports.end(), standard)) throw Stop{"The console doesn't say what is set for the other ports, and they could lose it. Change this port in UniFi."};
  const std::string by = patch(n, entry, was, is);
  Outcome o = answered(s.send(fc::HttpsWriter::Put, A + "rest/device/" + d.id, portList(own, c.port, by)));
  if (o.how != Outcome::Done) return o;
  try {
    const Doc after = fetch(s, path);
    const Net then = with(n, *after, d);
    const Device &a = *now.device(d.mac), &b = *then.device(d.mac);
    static const std::set<std::string_view> several = {"forward", "native_networkconf_id", "tagged_vlan_mgmt", "excluded_networkconf_ids", "port_security_enabled", "port_security_mac_address", "setting_preference"};
    const fc::JsonDoc words(by);
    std::set<std::string_view> changed;
    for (fc::Json x : words.root()) changed.insert(x.key());
    const Rest r = compared(own["port_overrides"], byId(*after, d.id)["port_overrides"], "port_idx", std::to_string(c.port), changed, [&](fc::Json, std::string_view k) { return !several.count(k); },
                            [&](const std::string& id) {
                              const Port *x = a.port(atoi(id.c_str())), *y = b.port(atoi(id.c_str()));
                              return !x || (y && setupOf(n, *x) == setupOf(n, *y) && x->reserved == y->reserved);
                            });
    const auto rest = differences(own, byId(*after, d.id), [](std::string_view k) { return deviceSetting(k) && k != "port_overrides"; });
    if (!r.others.empty()) o.text = othersToo("ports", r.others);
    else if (!r.here.empty()) o.text = "Other settings of this port changed too: " + fc::join(r.here, ", ") + ".";
    else if (!rest.empty()) o.text = "Other settings of this device changed too: " + fc::join(rest, ", ") + ".";
  } catch (const Stop&) {
    o.text = "The change was accepted, but the settings of the other ports couldn't be compared.";
  }
  return o;
}

Outcome forRadio(Source& s, const Net& n, const Change& c) {
  const Device& d = *n.device(c.id);
  const RadioSetup &was = *shownOf<RadioSetup>(c), &is = *wantedOf<RadioSetup>(c);
  const std::string path = A + "stat/device/" + d.mac;
  const Doc before = fetch(s, path);
  const Net now = with(n, *before, d);
  if (presentOf(now, c) == Setup(is)) return {Outcome::Already, ""};
  if (std::string no = setups::barred(now, c); !no.empty()) throw Stop{no};
  if (std::string no = setups::invalid(now, c); !no.empty()) throw Stop{no};
  const Radio r = *radioAt(now.device(d.mac), c);
  const fc::Json own = byId(*before, d.id);
  fc::Json entry;
  for (fc::Json e : own["radio_table"])
    if (e["name"].view() == r.name && e["radio"].view() == radioWord(r.band)) entry = e;
  if (!entry) throw Stop{"This radio is no longer listed."};
  const std::string by = patch(entry, was, is);
  Outcome o = answered(s.send(fc::HttpsWriter::Put, A + "rest/device/" + d.id, radioList(own, r, by)));
  if (o.how != Outcome::Done) return o;
  try {
    const Doc after = fetch(s, path);
    const Net then = with(n, *after, d);
    const fc::JsonDoc words(by);
    std::set<std::string_view> changed;
    for (fc::Json x : words.root()) changed.insert(x.key());
    const Rest rest = compared(own["radio_table"], byId(*after, d.id)["radio_table"], "name", r.name, changed, [](fc::Json e, std::string_view k) { return radioSetting(e, k); }, [](const std::string&) { return true; });
    std::vector<std::string> bands;
    for (const std::string& name : rest.others)
      for (const Radio& x : now.device(d.mac)->radios)
        if (x.name == name) bands.push_back(bandName(x.band));
    const auto other = differences(own, byId(*after, d.id), [](std::string_view k) { return deviceSetting(k); });
    if (!rest.others.empty()) o.text = othersToo("radios", bands.empty() ? rest.others : bands);
    else if (!rest.here.empty()) o.text = "Other settings of this radio changed too: " + fc::join(rest.here, ", ") + ".";
    else if (!other.empty()) o.text = "Other settings of this device changed too: " + fc::join(other, ", ") + ".";
  } catch (const Stop&) {
    o.text = "The change was accepted, but the settings of the other radios couldn't be compared.";
  }
  return o;
}

/** The undocumented API changes only what it is given. The password that a network has is never taken out of the answer, only compared. */
Outcome forWifi(Source& s, const Net& n, const Change& c) {
  const WifiSetup &was = *shownOf<WifiSetup>(c), &is = *wantedOf<WifiSetup>(c);
  const Doc before = fetch(s, kWlans);
  const fc::Json own = byId(*before, c.id);
  if (!own) throw Stop{"The Wi-Fi network is no longer on the console."};
  if (own["name"].view() != n.wlan(c.id)->name) throw Stop{"The Wi-Fi network has been renamed on the console in the meantime. Check it and try again."};
  Net now = n;
  read::wlans(listIn(*before), now);
  now.index();
  const bool key = is.password && own["x_passphrase"].view() != is.password->text();
  if (presentOf(now, c) == Setup(is) && !key) return {Outcome::Already, ""};
  if (std::string no = setups::barred(now, c); !no.empty()) throw Stop{no};
  if (std::string no = setups::invalid(now, c); !no.empty()) throw Stop{no};
  std::set<std::string_view> changed;
  std::string body;
  {
    fc::JsonOut o;
    o.room(4096).obj();
    if (is.lock != was.lock) writeLock(o, own, is.lock), changed.insert({"security", "wpa_mode", "wpa_enc", "wpa3_support", "wpa3_transition", "wpa3_fast_roaming", "wpa3_enhanced_192", "pmf_mode"});
    if (key) o.s("x_passphrase", is.password->text()), changed.insert("x_passphrase");
    if (!sameTimes(is.off, was.off)) writeTimes(o, own, is.off), changed.insert({"schedule_enabled", "schedule_with_duration", "schedule_reversed"});
    body = o.end().take();
  }
  Outcome o = answered(s.send(fc::HttpsWriter::Put, kWlans + "/" + c.id, body));
  fc::wipe(body);
  const bool lost = o.how == Outcome::Unsure;
  if (o.how != Outcome::Done && !(lost && key)) return o;
  // Whether the password is the new one can only be seen here, also when the answer got lost.
  try {
    Doc after = fetch(s, kWlans);
    auto has = [&](std::string_view key) { return byId(*after, c.id)["x_passphrase"].view() == key; };
    if (lost && !has(is.password->text())) Sleep(1000), after = fetch(s, kWlans);
    if (key && !has(is.password->text())) {
      const std::string so = lost ? o.text.substr(0, o.text.find(". ")) : "The console accepted the change";
      const std::string_view old = own["x_passphrase"].view();
      if (!old.empty() && has(old)) return {Outcome::Unsure, so + (lost ? " and" : " but") + " still has the previous password.", false, true};
      return {Outcome::Unsure, so + (lost ? ", and" : ", but") + " Linkglass couldn't check the new password. Look it up in UniFi.", false, true};  // the answer can come without it
    }
    o = {Outcome::Done, ""};
    const auto rest = differences(own, byId(*after, c.id), [&](std::string_view k) { return !changed.count(k); });
    if (!rest.empty()) o.text = "Other settings of this network changed too: " + fc::join(rest, ", ") + ".";
  } catch (const Stop&) {
    if (lost) o.looked = true;
    else o.text = "The change was accepted, but the other settings of this network couldn't be compared.";
  }
  return o;
}

/** Whether firmware comes from where UniFi's own does. */
bool fromMaker(const std::string& url) {
  if (!fc::startsWith(url, "https://")) return false;
  const std::string host = fc::lower(url.substr(8, url.find_first_of("/:?#@\\", 8) - 8));
  if (const size_t end = 8 + host.size(); end >= url.size() || url[end] != '/') return false;
  for (const std::string home : {"ui.com", "ubnt.com"})
    if (host == home || host.ends_with("." + home)) return true;
  return false;
}
Outcome forFirmware(Source& s, const Net& n, const Change& c) {
  using W = fc::HttpsWriter;
  const Device& d = *n.device(c.id);
  const Net now = with(n, *fetch(s, A + "stat/device/" + d.mac), d);
  if (now.device(d.mac)->build == c.text) return {Outcome::Already, ""};
  if (std::string no = setups::barred(now, c); !no.empty()) throw Stop{no};
  fc::JsonOut b;
  b.obj().s("cmd", c.kind == Change::Update ? "upgrade" : "upgrade-external").s("mac", d.mac);
  if (c.kind == Change::Revert) {
    const Doc back = fetch(s, V + "device/" + d.mac + "/fw-revert-options", "The console no longer has the previous firmware of this device.");
    const std::string url = back->root()["previous_firmware_url"].str();
    if (back->root()["previous_firmware_version"].view() != c.text) throw Stop{"The console offers another version now. Check it and try again."};
    if (!fromMaker(url)) throw Stop{"The console names an address for this firmware that isn't one of Ubiquiti's."};
    b.s("url", url);
  }
  return answered(s.send(W::Post, A + "cmd/devmgr", b.end().text()));
}
}  // namespace

// ---- what is set ----------------------------------------------------------------------------------
PortSetup setupOf(const Net& n, const Port& p) {
  PortSetup s;
  s.name = p.name, s.on = p.on, s.poe = p.poeMode, s.speed = p.held, s.tagged = Port::NoneOf;
  if (!p.on) return s;
  const Network* w = n.network(p);
  s.networkId = w ? w->id : p.networkId;
  s.tagged = p.tagged;
  if (p.tagged == Port::Some) s.excluded = p.excluded;
  std::sort(s.excluded.begin(), s.excluded.end());
  s.excluded.erase(std::unique(s.excluded.begin(), s.excluded.end()), s.excluded.end());
  if (s.tagged == Port::Some && s.excluded.empty()) s.tagged = Port::All;
  return s;
}
RadioSetup setupOf(const Radio& r) { return {r.setChannel, r.setWidth, r.powerMode, r.powerMode == "custom" ? r.setPower : 0, r.floor}; }
WifiSetup setupOf(const Wlan& w) { return {w.lock, w.off, nullptr}; }

Change installing(const Device& d, bool back) {
  Change c{back ? Change::Revert : Change::Update, d.mac};
  c.text = back ? d.lastVersion : d.nextVersion;
  return c;
}
bool setups::unedited(const Change& c) {
  const WifiSetup* w = wantedOf<WifiSetup>(c);
  return c.setup && c.shown && *c.setup == *c.shown && !(w && w->password);
}
static Change withSetup(Change::Kind kind, const std::string& id, Setup s) {
  Change c{kind, id};
  c.setup = c.shown = std::make_shared<const Setup>(std::move(s));
  return c;
}
Change setting(const Net& n, const Device& d, const Port& p) {
  Change c = withSetup(Change::SetPort, d.mac, setupOf(n, p));
  c.port = p.idx;
  return c;
}
Change setting(const Device& d, const Radio& r) {
  Change c = withSetup(Change::SetRadio, d.mac, setupOf(r));
  c.band = r.band, c.text = r.name;
  return c;
}
Change setting(const Wlan& w) { return withSetup(Change::SetWifi, w.id, setupOf(w)); }

std::string fixedPort(const Net& n, const Device& d, const Port& p) {
  if (fc::startsWith(p.role, "wan")) return "This port is an internet connection. Its other settings can be changed in UniFi.";
  if (p.job == "aggregate" || p.bundle) return "This port is part of a link aggregation group. Its other settings can be changed in UniFi.";
  if (p.uplink || d.ownPort == p.idx) return d.name + " is connected to the network through this port. Its other settings can be changed in UniFi.";
  if (!p.job.empty()) return "This port mirrors another one. Its other settings can be changed in UniFi.";
  const std::string who = neededAt(n, d.mac, p.idx);
  return who.empty() ? "" : who + " Its other settings can be changed in UniFi.";
}
std::string portName(const std::string& typed, const std::string& was) {
  const std::string name = fc::trim(typed);
  if (name == fc::trim(was)) return was;
  return read::givenName(name) ? name : "";
}
std::string profiled(const Port& p) { return p.profile.empty() ? "" : "This port has a port profile, which decides about its networks and speed."; }
std::string fixedLock(const Wlan& w) {
  if (w.lock == Wlan::Enterprise) return "Clients of this network sign in at a RADIUS server. Change its security in UniFi.";
  if (w.keys) return "This network has several passwords. Change them in UniFi.";
  return w.lock == Wlan::Other ? "Linkglass doesn't know the security of this network. Change it in UniFi." : "";
}
std::vector<int> channelsIn(Band b, int channel, int width) {
  const int wide = std::max(1, width / 20);
  std::vector<int> v;
  if (b == Band::G2 || wide == 1) return {channel};
  const int base = b == Band::G6 ? 1 : channel >= 149 ? 149 : channel >= 100 ? 100 : 36, from = base + (channel - base) / 4 / wide * wide * 4;
  for (int i = 0; i < wide; i++) v.push_back(from + i * 4);
  return v;
}
/** Weather radar uses some of the channels, and an access point can have to listen longer there. */
static bool amongWeather(int channel, int width) {
  const auto all = channelsIn(Band::G5, channel, width);
  return std::any_of(all.begin(), all.end(), [](int x) { return x >= 120 && x <= 128; });
}
const char* radarWait(int channel, int width) { return amongWeather(channel, width) ? "up to ten minutes" : "a minute"; }
/** The channel and width a radio will have after a change of it, if it then has to listen for radar. Otherwise 0. */
static std::pair<int, int> underRadar(const Net& n, const Change& c) {
  const RadioSetup *was = shownOf<RadioSetup>(c), *is = wantedOf<RadioSetup>(c);
  const Radio* r = radioAt(n.device(c.id), c);
  if (c.band != Band::G5 || !r || !was || !is) return {};
  const int channel = is->channel ? is->channel : !was->channel && is->width == was->width ? r->channel : 0;  // one that is chosen automatically most likely stays
  const int width = is->width ? is->width : r->width;
  const auto all = channel ? channelsIn(c.band, channel, width) : std::vector<int>();
  return std::any_of(all.begin(), all.end(), [&](int x) { return std::find(n.allowed.radar.begin(), n.allowed.radar.end(), x) != n.allowed.radar.end(); }) ? std::pair(channel, width) : std::pair(0, 0);
}
const char* radioOff(const Net& n, const Change& c) {
  const auto [channel, width] = underRadar(n, c);
  return !channel ? "up to a minute" : amongWeather(channel, width) ? "up to ten minutes" : "up to two minutes";
}
std::vector<int> channelsFor(const Net& n, const Radio& r, int width) {
  const auto it = n.allowed.channels.find({r.band, width});
  if (it == n.allowed.channels.end()) return {};
  std::vector<int> v = it->second;
  if (r.band == Band::G5 && !r.radar)
    std::erase_if(v, [&](int c) {
      const auto all = channelsIn(r.band, c, width);
      return std::any_of(all.begin(), all.end(), [&](int x) { return std::find(n.allowed.radar.begin(), n.allowed.radar.end(), x) != n.allowed.radar.end(); });
    });
  return v;
}
std::string poeName(const std::string& mode) { return mode == "auto" ? "On" : mode == "off" || mode.empty() ? "Off" : mode == "pasv24" ? "24 V Passive" : mode == "passthrough" ? "Passthrough" : mode; }
std::string powerName(const RadioSetup& r) {
  return r.power == "custom" ? std::to_string(r.dbm) + " dBm" : r.power == "auto" ? "Auto" : r.power == "low" ? "Low" : r.power == "medium" ? "Medium" : r.power == "high" ? "High" : r.power == "disabled" ? "Off" : r.power;
}

// ---- a change of one ------------------------------------------------------------------------------
Outcome setups::send(Source& s, const Net& n, const Change& c) {
  switch (c.kind) {
    case Change::SetPort: return forPort(s, n, c);
    case Change::SetRadio: return forRadio(s, n, c);
    case Change::SetWifi: return forWifi(s, n, c);
    default: return forFirmware(s, n, c);
  }
}
std::vector<std::string> setups::parts(const Change& c) { return c.kind == Change::SetWifi ? std::vector<std::string>{"wlans", "clients"} : std::vector<std::string>{"devices"}; }
bool setups::shows(const Net& n, const Change& c) {
  if (c.kind == Change::Update || c.kind == Change::Revert) {
    const Device* d = n.device(c.id);
    return d && (d->state == 4 || d->build == c.text);
  }
  return c.setup && presentOf(n, c) == *c.setup;
}
bool setups::astray(const Net& n, const Change& c) {
  if (c.kind == Change::Update || c.kind == Change::Revert || !c.shown) return false;
  const auto now = presentOf(n, c);
  return now && *now != *c.setup && *now != *c.shown;
}
std::string setups::beside(const Net& before, const Net& after, const Change& c) {
  const Device *a = before.device(c.id), *b = after.device(c.id);
  std::vector<std::string> v;
  if (!a || !b) return "";
  if (c.kind == Change::SetPort) {
    for (const Port& p : a->ports)
      if (const Port* q = b->port(p.idx); q && p.idx != c.port && setupOf(before, p) != setupOf(after, *q)) v.push_back(std::to_string(p.idx));
  } else if (c.kind == Change::SetRadio) {
    for (const Radio& r : a->radios)
      for (const Radio& q : b->radios)
        if (q.name == r.name && q.band == r.band && r.name != c.text && setupOf(r) != setupOf(q)) v.push_back(bandName(r.band));
  }
  return v.empty() ? "" : othersToo(c.kind == Change::SetPort ? "ports" : "radios", v);
}
bool setups::cutsOff(const Net& n, const Change& c, const Client& k) {
  switch (c.kind) {
    case Change::Update:
    case Change::Revert: return through(n, k, c.id);
    case Change::SetPort: {
      const PortSetup *was = shownOf<PortSetup>(c), *is = wantedOf<PortSetup>(c);
      if (!was || !is || !beyondName(*was, *is)) return false;
      const There t = at(n, c.id, c.port);
      return std::find(t.clients.begin(), t.clients.end(), &k) != t.clients.end() || std::any_of(t.gear.begin(), t.gear.end(), [&](const Device* d) { return through(n, k, d->mac); });
    }
    case Change::SetRadio: {
      if (c.setup == c.shown || !c.setup || *c.setup == *c.shown) return false;
      if (!k.wired && k.at == c.id && k.band == c.band) return true;
      const auto gone = meshedTo(n, c.id);
      return std::any_of(gone.begin(), gone.end(), [&](const Device* d) { return d->mac == k.at; });
    }
    default: {
      const Wlan* w = n.wlan(c.id);
      const WifiSetup *was = shownOf<WifiSetup>(c), *is = wantedOf<WifiSetup>(c);
      return w && was && is && (is->password || is->lock != was->lock || (!is->off.empty() && !sameTimes(is->off, was->off))) && !k.wired && k.ssid == w->name;
    }
  }
}

/** A device that is being updated, and that this one is connected through, or the other way round. */
static const Device* busyNear(const Net& n, const Device& d) {
  for (const Device* x : below(n, d.mac))
    if (x->updating()) return x;
  std::set<std::string> seen{d.mac};
  for (const Device* x = n.device(d.upMac); x && seen.insert(x->mac).second; x = n.device(x->upMac))
    if (x->updating()) return x;
  return nullptr;
}
std::string setups::barred(const Net& n, const Change& c) {
  if (c.kind == Change::SetWifi) {
    const Wlan* w = n.wlan(c.id);
    if (!w) return "The Wi-Fi network is no longer listed.";
    if (!fixedLock(*w).empty() && w->oddTimes) return "The settings of this network can only be changed in UniFi.";
    return c.shown && *presentOf(n, c) != *c.shown ? changedSince("The Wi-Fi network") : "";
  }
  const Device* d = n.device(c.id);
  if (!d || d->id.empty()) return "The device is no longer listed.";
  const bool update = c.kind == Change::Update;
  if ((update || c.kind == Change::Revert) && d->code == n.consoleCode && d->kind == Kind::Gateway) return "The console runs on this device. Update it in UniFi OS.";
  if (d->updating()) return update && !d->awaiting() ? "This device is already being updated." : std::string("This device ") + installingNow(*d) + ". Wait until it is done.";
  if (!d->online()) return "The device is offline.";
  if (c.kind == Change::SetPort) {
    if (!d->port(c.port)) return "The port is no longer listed.";
    if (std::string no = installingBehind(n, c.id, c.port); !no.empty()) return no;
    return c.shown && *presentOf(n, c) != *c.shown ? changedSince("The port") : "";
  }
  if (d->state != 1) return "This device is applying other settings right now. Try again in a minute.";
  if (c.kind == Change::SetRadio) {
    const Radio* r = radioAt(d, c);
    if (!r) return "This radio is no longer listed.";
    if (r->powerMode == "disabled") return "This radio is switched off. Switch it on in UniFi first.";
    if (!d->upWired) return "This access point has a wireless uplink, which the change would interrupt. Do this in UniFi.";
    if (scanningOf(n, c.id)) return "This access point is scanning. Wait until it is done.";
    for (const Device* x : meshedTo(n, c.id))
      if (x->updating()) return x->name + " is connected through this access point and " + installingNow(*x) + ". Wait until it is done.";
    return c.shown && *presentOf(n, c) != *c.shown ? changedSince("The radio") : "";
  }
  if (update ? !d->upgradable || d->nextVersion.empty() : d->lastVersion.empty()) return update ? "The console has no update for this device." : "The console doesn't have the previous firmware of this device.";
  if ((update ? d->nextVersion : d->lastVersion) != c.text) return "The console offers another version now. Check it and try again.";
  if (const Device* x = busyNear(n, *d)) return x->name + " " + installingNow(*x) + ", and " + (through(n, Client{.at = d->mac}, x->mac) ? "this device is connected through it" : "is connected through this device") + ". Wait until it is done.";
  return "";
}

std::string setups::invalid(const Net& n, const Change& c) {
  if (c.kind == Change::Update || c.kind == Change::Revert) return "";
  if (!c.setup || !c.shown) return "Unknown change.";
  if (c.kind == Change::SetWifi) {
    const Wlan* w = n.wlan(c.id);
    const WifiSetup *was = shownOf<WifiSetup>(c), *is = wantedOf<WifiSetup>(c);
    if (!w || !was || !is) return "Unknown change.";
    const bool lock = is->lock != was->lock;
    if (lock || is->password)
      if (const std::string no = fixedLock(*w); !no.empty()) return no;
    if (lock && is->lock != Wlan::Wpa2 && is->lock != Wlan::Wpa23 && is->lock != Wlan::Wpa3) return "Select the security of this network.";
    if (is->lock != Wlan::Wpa2 && lock && w->simple) return "Enhanced IoT connectivity doesn't work with WPA3. Turn it off in UniFi first.";
    if (lock && is->lock == Wlan::Wpa2 && std::find(w->bands.begin(), w->bands.end(), Band::G6) != w->bands.end()) return "6 GHz needs WPA3.";
    if (lock && is->lock == Wlan::Wpa2 && w->mlo) return "Multi-Link Operation needs WPA3.";
    if (is->password) {
      const std::string& p = is->password->text();
      if (is->lock == Wlan::Open) return "An open network has no password.";
      if (p.size() < 8 || p.size() > 63) return "A password has 8 to 63 characters.";
      if (!std::all_of(p.begin(), p.end(), [](char x) { return x >= ' ' && x <= '~'; })) return "A password can have letters without accents, digits, spaces and common symbols.";
    } else if (lock && was->lock == Wlan::Open) {
      return "Enter a password.";
    }
    if (std::any_of(is->off.begin(), is->off.end(), [](const Hours& h) { return !h.days; })) return "Select at least one day.";
    if (!sameTimes(is->off, was->off)) {
      if (w->oddTimes) return "This network has a schedule that can only be changed in UniFi.";
      if (sameTimes(is->off, {Hours{}})) return "This would switch the network off for good. Disable it instead.";
    }
    return "";
  }
  const Device* d = n.device(c.id);
  if (c.kind == Change::SetPort) {
    const Port* p = d ? d->port(c.port) : nullptr;
    const PortSetup *was = shownOf<PortSetup>(c), *is = wantedOf<PortSetup>(c);
    if (!p || !was || !is) return "Unknown change.";
    if (fc::lengthOf(is->name) > 128) return "A name can have up to 128 characters.";
    if (beyondName(*was, *is))
      if (const std::string no = fixedPort(n, *d, *p); !no.empty()) return no;
    if (!p->profile.empty() && beyondNameAndPoe(*was, *is)) return profiled(*p);
    if (is->poe != was->poe && (!p->poe || (is->poe != "auto" && is->poe != "off"))) return "Select whether the port supplies power.";
    if (is->on != was->on && p->reserved) return std::string("Only certain devices can use this port, and ") + (is->on ? "enabling" : "disabling") + " it would delete their list. Do this in UniFi.";
    if (!is->on) return "";
    if (!was->on || !is->sameNetworks(*was)) {
      if (!is->networkId.empty() && is->networkId != was->networkId && !n.network(is->networkId)) return "Select a network.";
      if (carried(n, *is).empty()) return "Select at least one network, or disable the port.";
    }
    if (is->speed != was->speed && is->speed && std::find(p->speeds.begin(), p->speeds.end(), is->speed) == p->speeds.end()) return "Select a speed the port can run at.";
    return "";
  }
  const Radio* r = radioAt(d, c);
  const RadioSetup *was = shownOf<RadioSetup>(c), *is = wantedOf<RadioSetup>(c);
  if (!r || !was || !is) return "Unknown change.";
  if (is->width != was->width || is->channel != was->channel) {
    if (std::find(std::begin(kWidths), std::end(kWidths), is->width) == std::end(kWidths) || is->width > r->widest) return "Select a channel width.";
    if (!n.told("allowed")) return n.missing.count("allowed") ? "This console doesn't say which channels are allowed." : "Loading the allowed channels.";
    const auto can = channelsFor(n, *r, is->width);
    const std::string wide = std::to_string(is->width) + " MHz.";
    if (can.empty() && is->width != was->width) return "This width isn't allowed on this band.";
    if (can.empty() && is->channel) return "The console doesn't list the channels for " + wide + " Set the channel in UniFi.";  // it already has a width that is new to this app or the console
    if (is->channel && std::find(can.begin(), can.end(), is->channel) == can.end()) return "Channel " + std::to_string(is->channel) + " can't be used with " + wide;
  }
  if (is->power != was->power || is->dbm != was->dbm) {
    if (std::find_if(std::begin(kPowers), std::end(kPowers), [&](const char* x) { return is->power == x; }) == std::end(kPowers)) return "Select the transmit power.";
    if (is->power == "custom" && (!r->most || is->dbm < r->least || is->dbm > r->most)) return r->most ? fc::fmt("Enter a power from %d to %d dBm.", r->least, r->most) : "This radio doesn't say which power it can use.";
  }
  if (is->floor != was->floor && is->floor && (is->floor > -67 || is->floor < -90)) return "Enter a signal from \xE2\x88\x92" "90 to " + signalText(-67) + ".";
  return "";
}

std::string setups::verb(const Change& c) { return c.kind == Change::Update ? "Update" : c.kind == Change::Revert ? "Revert" : "Apply"; }
std::string setups::subject(const Net& n, const Change& c) {
  if (c.kind == Change::SetWifi) return n.wlan(c.id) ? n.wlan(c.id)->name : "Wi-Fi network";
  const std::string d = n.device(c.id) ? n.device(c.id)->name : "device";
  return c.kind == Change::SetPort ? d + ", port " + std::to_string(c.port) : c.kind == Change::SetRadio ? d + ", " + bandName(c.band) : d;
}
/** The version to install, with the number of its build only where the one it has now is the same without. */
static std::string versionOf(const Net& n, const Change& c) {
  const Device* d = n.device(c.id);
  return d && d->build != c.text && versionText(d->build) == versionText(c.text) ? c.text : versionText(c.text);
}
std::string setups::question(const Net& n, const Change& c) {
  const std::string who = subject(n, c);
  if (c.kind == Change::Update || c.kind == Change::Revert) return verb(c) + " " + who + " to " + versionOf(n, c) + "?";
  return "Settings of " + who;
}
/** The parts of a setting that become different, with what they become. */
static std::vector<std::pair<std::string, std::string>> news(const Net& n, const Change& c) {
  std::vector<std::pair<std::string, std::string>> v;
  if (!c.setup || !c.shown) return v;
  if (const PortSetup *a = shownOf<PortSetup>(c), *b = wantedOf<PortSetup>(c); a && b) {
    if (a->on != b->on) v.push_back({"status", b->on ? "enabled" : "disabled"});
    if (a->name != b->name) v.push_back({"name", b->name.empty() ? "name removed" : "renamed to " + quoted(b->name)});
    if (a->on && b->on && !b->sameNetworks(*a)) v.push_back({"network", a->networkId != b->networkId ? "network set to " + networkName(n, b->networkId) : "tagged networks changed"});
    if (a->poe != b->poe) v.push_back({"PoE", b->poe == "off" ? "PoE turned off" : "PoE turned on"});
    if (a->speed != b->speed) v.push_back({"speed", b->speed ? "speed set to " + speedName(b->speed) : "speed negotiated again"});
  } else if (const RadioSetup *x = shownOf<RadioSetup>(c), *y = wantedOf<RadioSetup>(c); x && y) {
    if (x->channel != y->channel) v.push_back({"channel", y->channel ? "channel set to " + std::to_string(y->channel) : "channel chosen automatically"});
    if (x->width != y->width) v.push_back({"channel width", "channel width set to " + std::to_string(y->width) + " MHz"});
    if (x->power != y->power || x->dbm != y->dbm) v.push_back({"transmit power", "transmit power set to " + powerName(*y)});
    if (x->floor != y->floor) v.push_back({"minimum RSSI", y->floor ? "minimum RSSI set to " + signalText(y->floor) : "minimum RSSI turned off"});
  } else if (const WifiSetup *p = shownOf<WifiSetup>(c), *q = wantedOf<WifiSetup>(c); p && q) {
    if (p->lock != q->lock) v.push_back({"security", std::string("security set to ") + lockName(q->lock)});
    if (q->password) v.push_back({"password", "password changed"});
    if (!sameTimes(p->off, q->off)) v.push_back({"schedule", q->off.empty() ? "schedule removed" : "schedule changed"});
  }
  return v;
}
std::string setups::noted(const Net& n, const Change& c) {
  const std::string who = subject(n, c);
  if (c.kind == Change::Update) return who + ": update to " + versionOf(n, c) + " started";
  if (c.kind == Change::Revert) return who + ": revert to " + versionOf(n, c) + " started";
  const auto v = news(n, c);
  if (v.size() == 1) return (c.kind == Change::SetWifi ? "Wi-Fi network " : "") + who + ": " + v[0].second;
  std::vector<std::string> names;
  for (const auto& x : v) names.push_back(x.first);
  return (c.kind == Change::SetWifi ? "Wi-Fi network " : "") + who + ": " + (names.empty() ? "settings" : fc::listOf(names)) + " changed";
}

static void ofPort(std::vector<std::string>& v, const Net& n, const Change& c, const PortSetup& was, const PortSetup& is) {
  const Device& d = *n.device(c.id);
  const Port& p = *d.port(c.port);
  const There t = at(n, c.id, c.port);
  if (!beyondName(was, is)) {
    if (was.name != is.name) v.push_back("The name is stored on the console, so it changes in UniFi too.");
    return;
  }
  const std::string who = t.names(), lose = t.one() ? " loses its connection" : " lose their connection", more = t.behind ? ", with " + fc::plural(t.behind, "client", "clients") + " behind " + (t.gear.size() == 1 ? "it" : "them") : "";
  if (t.none() && p.up) {  // such as a PC that is asleep
    const Client* k = n.client(p.seenMac);
    const auto known = n.facts.find(p.seenMac);
    const std::string last = k ? nameOf(*k) : known == n.facts.end() ? "" : known->second.name;
    v.push_back(last.empty() ? "Something is connected to this port that the console doesn't know." : "Something is connected to this port. The last client seen there was " + last + ".");
  } else if (t.none()) {
    v.push_back("Nothing is connected to this port right now.");
  } else {
    v.push_back(who + (t.one() ? " is" : " are") + " connected to this port" + more + ".");
  }
  if (was.on && !is.on && !t.none()) v.push_back(who + lose + " until the port is enabled again.");
  if (const Network* lan = n.untagged(); was.on && !is.on && (was.tagged != Port::All || (lan && was.networkId != lan->id))) v.push_back("The console doesn't keep the networks of a disabled port. They have to be selected again when it is enabled.");
  if (!was.on && is.on) v.push_back("The port works again, " + (is.networkId.empty() ? "for tagged traffic only." : "with the network " + networkName(n, is.networkId) + "."));
  if (was.on && is.on && was.networkId != is.networkId) {
    const std::string from = networkName(n, was.networkId), to = networkName(n, is.networkId);
    if (is.networkId.empty()) v.push_back("Untagged traffic is dropped from now on. " + (t.none() ? "Most clients don't tag theirs." : who + lose + " unless " + (t.one() ? "it tags its" : "they tag their") + " traffic."));
    else if (!t.gear.empty()) v.push_back(fc::listOf([&] { std::vector<std::string> x; for (const Device* g : t.gear) x.push_back(g->name); return x; }()) + (t.gear.size() == 1 ? " moves" : " move") + " from " + from + " to " + to + ". If the console can't be reached from there, " + (t.gear.size() == 1 ? "it goes" : "they go") + " offline until this is undone.");
    if (!is.networkId.empty() && !t.clients.empty()) v.push_back((t.clients.size() == 1 ? nameOf(*t.clients[0]) + " moves" : fc::plural(static_cast<long long>(t.clients.size()), "client moves", "clients move")) + " from " + from + " to " + to + " and " + (t.clients.size() == 1 ? "needs" : "need") + " a new IP address there. Many clients only ask for one after they reconnect.");
  }
  if (was.on && is.on && !is.sameNetworks(was)) {
    std::set<std::string> gone, added;
    const auto a = carried(n, was), b = carried(n, is);
    std::set_difference(a.begin(), a.end(), b.begin(), b.end(), std::inserter(gone, gone.end())), std::set_difference(b.begin(), b.end(), a.begin(), a.end(), std::inserter(added, added.end()));
    if (was.networkId != is.networkId && was.tagged == Port::NoneOf) gone.erase(was.networkId);  // that has been said
    if (was.networkId != is.networkId && is.tagged == Port::NoneOf) added.erase(is.networkId);
    if (!gone.empty()) v.push_back(namesOf(n, gone) + (gone.size() == 1 ? " no longer passes" : " no longer pass") + " through this port." + (t.gear.empty() ? "" : " Clients on " + std::string(gone.size() == 1 ? "it" : "them") + " behind " + (t.gear.size() == 1 ? t.gear[0]->name : "these devices") + " lose their connection."));
    if (!added.empty()) v.push_back(namesOf(n, added) + (added.size() == 1 ? " passes" : " pass") + " through this port as well.");
  }
  if (was.poe != is.poe) {
    if (is.poe != "off") v.push_back("The port supplies power to a device that asks for it.");
    else if (!p.feeding) v.push_back("The port no longer supplies power.");
    else v.push_back(fc::fmt("The port stops supplying power (%.1f W right now). ", p.watts) + (t.none() ? "The device connected to it switches off." : who + (t.one() ? " switches off" : " switch off") + " unless " + (t.one() ? "it has" : "they have") + " another power supply."));
  }
  if (was.speed != is.speed) {
    v.push_back(is.speed ? "The link is interrupted for a few seconds. A device that can't run at " + speedName(is.speed) + " gets no connection at all." : std::string("The link is interrupted for a few seconds while both ends agree on a speed."));
  }
  if (n.demo) return;
  const bool pc = n.thisPc() != nullptr, console = consoleHops(n).has_value();
  if (!pc && !console) v.push_back("Neither this PC nor the console is among the clients. Linkglass can't tell whether they are connected through this port.");
  else if (!pc) v.push_back("This PC isn't among the clients of the console. Linkglass can't tell whether it is connected through this port.");
  else if (!console) v.push_back("The console isn't among the clients. Linkglass can't tell whether it is connected through this port.");
}
static void ofRadio(std::vector<std::string>& v, const Net& n, const Change& c, const RadioSetup& was, const RadioSetup& is) {
  if (was == is) return;
  std::vector<const Client*> on;
  for (const Client& k : n.clients)
    if (k.online && !k.wired && k.at == c.id && k.band == c.band) on.push_back(&k);
  v.push_back("The radio restarts. " + (on.empty() ? "No clients are connected to it." : fc::plural(static_cast<long long>(on.size()), "client is", "clients are") + " disconnected for " + radioOff(n, c) + ", or " + (on.size() == 1 ? "moves" : "move") + " to another access point or band."));
  std::vector<std::string> gear;
  for (const Device* x : meshedTo(n, c.id)) gear.push_back(x->name);
  if (!gear.empty()) v.push_back(fc::listOf(gear) + (gear.size() == 1 ? " is" : " are") + " connected through this access point and can go offline for a few minutes.");
  if (const auto [channel, width] = underRadar(n, c); channel) v.push_back(std::string("Radar has priority on this channel. The radio listens for ") + radarWait(channel, width) + " before it starts, and leaves the channel if it detects radar.");
  if (c.band == Band::G2 && is.width > 20 && is.width != was.width) v.push_back("At 40 MHz, a 2.4 GHz network takes up most of the band and gets in the way of others nearby.");
  if (is.channel && is.channel != was.channel && n.tuning.moves(c.id, c.band)) v.push_back("Channel AI is on for this radio and can change the channel again. To keep it, exclude the access point from Channel AI in UniFi.");
  if (is.floor != was.floor && is.floor) {
    std::vector<std::string> weak;
    for (const Client* k : on)
      if (k->signal && k->signal < is.floor) weak.push_back(nameOf(*k));
    const size_t many = weak.size();
    if (many > 3) weak.resize(3), weak.push_back(std::to_string(many - 3) + " more");
    v.push_back("Clients with a signal weaker than " + signalText(is.floor) + " are disconnected, so that they look for a closer access point. " + (many ? "Right now that is " + fc::listOf(weak) + "." : "Right now that is nobody."));
  }
}
static void ofWifi(std::vector<std::string>& v, const Net& n, const Change& c, const WifiSetup& was, const WifiSetup& is) {
  const Wlan& w = *n.wlan(c.id);
  const std::string now = w.clients ? " " + fc::plural(w.clients, "client is", "clients are") + " connected now." : " No clients are connected now.";
  if (is.password) {
    if (was.lock == Wlan::Open) v.push_back("Clients need the password from now on." + now);
    else v.push_back("Every client is disconnected until it is given the new password, also those that can only be reached over this network." + now);
  }
  if (is.lock != was.lock) {
    if (is.lock == Wlan::Wpa3) v.push_back("Only clients with WPA3 can connect. Older devices, and many smart home devices and printers, can't.");
    else if (is.lock == Wlan::Wpa23) v.push_back("Clients with WPA3 use it, all others WPA2. A few older devices can't connect to a network that offers both.");
    else if (was.lock != Wlan::Open) v.push_back("Clients use WPA2, also those that could do WPA3.");
    if (!is.password) v.push_back("All clients are disconnected for a moment. Some may ask for the password again." + now);
    if (was.lock == Wlan::Wpa3 && w.strong3) v.push_back("192-bit encryption needs WPA3 alone and is turned off.");
    if (is.lock == Wlan::Wpa2 && w.fast3) v.push_back("Fast roaming with WPA3 is turned off.");
  }
  if (!sameTimes(is.off, was.off)) {
    if (is.off.empty()) v.push_back("The access points broadcast the network at all times.");
    else v.push_back("The access points switch the network off at these times: " + fc::join([&] { std::vector<std::string> x; for (const Hours& h : is.off) x.push_back(hoursText(h)); return x; }(), "; ") + ". Its clients are disconnected then.");
  }
  if (!v.empty()) v.push_back("Applying this can interrupt the other Wi-Fi networks for a few seconds too.");
}
std::vector<std::string> setups::effects(const Net& n, const Change& c) {
  std::vector<std::string> v;
  const Device* d = n.device(c.id);
  if (c.kind == Change::Update || c.kind == Change::Revert) {
    if (!d) return v;
    const bool back = c.kind == Change::Revert;
    const std::string takes = fc::plural(d->updateTakes > 0 ? static_cast<long long>(std::ceil(d->updateTakes / 60)) : 5, "minute", "minutes");
    v = {std::string("Installs the ") + (back ? "firmware it had before" : "new firmware") + " and restarts. This usually takes " + takes + "."};
    if (d->kind == Kind::Gateway) v.push_back("The internet connection and traffic between networks stop until it is back online.");
    v.push_back(offline(n, *d));
    v.push_back(back ? "Settings that the older firmware doesn't know have no effect. The console offers " + versionText(d->build) + " again afterwards." : d->lastVersion.empty() ? "The version it has now is " + versionText(d->build) + "." : "The version it has now is " + versionText(d->build) + ". The console may offer to go back to it afterwards.");
    v.push_back("Don't disconnect it from power until it is back online.");
    return v;
  }
  if (!c.setup || !c.shown || !presentOf(n, c)) return v;
  if (const PortSetup *a = shownOf<PortSetup>(c), *b = wantedOf<PortSetup>(c); a && b) ofPort(v, n, c, *a, *b);
  else if (const RadioSetup *x = shownOf<RadioSetup>(c), *y = wantedOf<RadioSetup>(c); x && y) ofRadio(v, n, c, *x, *y);
  else if (const WifiSetup *p = shownOf<WifiSetup>(c), *q = wantedOf<WifiSetup>(c); p && q) ofWifi(v, n, c, *p, *q);
  return v;
}

}  // namespace net
