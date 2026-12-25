// From the console's answers to the model. Field names are UniFi Network's own; anything missing keeps the
// model's default, so an older or newer console gives a thinner picture rather than a wrong one. Passwords and
// keys that come along in the same answers (x_passphrase, x_authkey and the like) are never read.
#include "change.h"
#include "model.h"

namespace net {

using fc::Json;

const char* bandName(Band b) {
  static const char* n[] = {"", "2.4 GHz", "5 GHz", "6 GHz"};
  return n[static_cast<int>(b)];
}
const char* bandShort(Band b) {
  static const char* n[] = {"", "2.4", "5", "6"};
  return n[static_cast<int>(b)];
}
Band bandOf(std::string_view r) {
  return r == "ng" || r == "2g" ? Band::G2 : r == "na" || r == "5g" ? Band::G5 : r == "6e" || r == "6g" ? Band::G6 : Band::None;
}
const char* lockName(Wlan::Lock l) {
  static constexpr const char* all[] = {"Open", "WPA2", "WPA2/WPA3", "WPA3", "Enterprise", "Other"};
  return all[l];
}
std::string speedName(int mbps) {
  if (mbps <= 0) return "";
  if (mbps < 1000) return fc::fmt("%d Mbps", mbps);
  return mbps % 1000 ? fc::fmt("%.1f Gbps", mbps / 1000.0) : fc::fmt("%d Gbps", mbps / 1000);
}
std::string signalText(int dbm) { return (dbm < 0 ? "\xE2\x88\x92" : "") + std::to_string(std::abs(dbm)) + "\xC2\xA0""dBm"; }
std::string leaseText(double s) {
  const long long n = static_cast<long long>(s);
  return n % 86400 == 0 ? fc::plural(n / 86400, "day", "days") : n % 3600 == 0 ? fc::plural(n / 3600, "hour", "hours") : fc::spanOf(s);
}
std::string limitText(const SpeedLimit& l) {
  auto rate = [](int kbit) { return kbit < 1000 ? fc::fmt("%d kbps", kbit) : kbit % 1000 ? fc::fmt("%.1f Mbps", kbit / 1000.0) : fc::fmt("%d Mbps", kbit / 1000); };
  if (l.none()) return "No limit";
  return (l.down < 0 ? "" : rate(l.down) + " down") + (l.down < 0 || l.up < 0 ? "" : ", ") + (l.up < 0 ? "" : rate(l.up) + " up");
}
std::string countryName(const std::string& code) {
  static std::mutex mu;
  static std::unordered_map<std::string, std::string> known;
  std::lock_guard<std::mutex> lk(mu);
  auto [it, fresh] = known.emplace(code, code);
  if (fresh && code.size() == 2) {
    wchar_t name[128];
    std::wstring w = fc::wide(code);
    if (GetGeoInfoEx(w.data(), GEO_FRIENDLYNAME, name, static_cast<int>(std::size(name))) > 0) it->second = fc::utf8(name);
  }
  return it->second;
}
std::string topicName(const std::string& category) {
  static const std::unordered_map<std::string, std::string> known = {{"advertisement", "Ads"}, {"apis", "APIs"}, {"cipa", "CIPA"}, {"dga", "DGA"}, {"dns", "DNS"}, {"ecommerce", "E-commerce"}, {"ip", "IP"}, {"it", "IT"}, {"voip", "VoIP"}, {"and", "and"}, {"for", "for"}, {"of", "of"}, {"to", "to"}};
  std::vector<std::string> v = fc::split(fc::lower(category), '_');
  for (std::string& w : v) {
    if (const auto it = known.find(w); it != known.end()) w = it->second;
    else if (!w.empty()) w[0] = static_cast<char>(toupper(static_cast<unsigned char>(w[0])));
  }
  return fc::join(v, " ");
}
DnsForm formOf(DnsRecord::Type t) {
  static constexpr DnsForm all[] = {{"A_RECORD", "ipv4Address"}, {"AAAA_RECORD", "ipv6Address"}, {"CNAME_RECORD", "targetDomain"}, {"MX_RECORD", "mailServerDomain"}, {"TXT_RECORD", "text"}, {"SRV_RECORD", "serverDomain"}, {"FORWARD_DOMAIN", "ipAddress"}, {"", ""}};
  return all[t];
}
std::string nameOf(const DnsRecord& r) { return r.type == DnsRecord::Srv ? r.service + "." + r.protocol + "." + r.domain : r.domain; }
const char* typeName(DnsRecord::Type t) {
  static constexpr const char* all[] = {"A", "AAAA", "CNAME", "MX", "TXT", "SRV", "Forward", "Other"};
  return all[t];
}
std::string stateName(const Device& d) {
  if (d.updating()) return d.awaiting() ? "Update Pending" : "Updating";
  switch (d.state) {
    case 0: return "Offline";
    case 1: return "Online";
    case 2: return "Pending Adoption";
    case 5: return "Provisioning";
    case 6: return "Not Responding";
    case 7: return "Adopting";
    case 9:
    case 10: return "Adoption Failed";
    case 11: return "Isolated";
    default: return fc::fmt("Status %d", d.state);
  }
}
std::string brandOf(const std::string& maker) {
  std::string s = maker;
  for (bool again = true; again;) {
    again = false;
    while (!s.empty() && strchr(" ,.", s.back())) s.pop_back();
    const size_t at = s.find_last_of(" ,");
    if (at == std::string::npos) break;
    const std::string last = fc::lower(s.substr(at + 1));
    for (const char* x : {"inc", "ltd", "co", "co.,ltd", "llc", "corp", "corporation", "gmbh", "ag", "ab", "sa", "s.a", "bv", "b.v", "kg", "limited", "company"})
      if (last == x) s.resize(at), again = true;
  }
  return s.empty() ? maker : s;
}
namespace {
/** The console gives a client without a name its hardware address for one. */
bool isMac(const std::string& s) {
  if (s.size() != 17) return false;
  for (size_t i = 0; i < 17; i++)
    if (i % 3 == 2 ? s[i] != ':' && s[i] != '-' : !isxdigit(static_cast<unsigned char>(s[i]))) return false;
  return true;
}
}  // namespace
std::string nameless(const std::string& maker, const std::string& mac) {
  return (maker.empty() ? "Unnamed" : brandOf(maker)) + " " + (mac.size() >= 5 ? mac.substr(mac.size() - 5) : mac);
}
std::string nameOf(const Client& c) {
  for (const std::string* s : {&c.name, &c.host})
    if (!s->empty() && !isMac(*s)) return *s;
  return nameless(c.maker, c.mac);
}
std::string nameOf(const JoinTrouble& t) { return t.who.empty() || isMac(t.who) ? nameless("", t.mac) : t.who; }
std::string titleOf(const Net& n, const Alert& a) {
  std::string who = a.called;
  for (const Wan& w : n.wans)
    if (w.key == a.wan) who = w.name;
  return who.empty() ? a.title : who + ": " + a.title;
}
std::string versionText(const std::string& build) {
  const auto v = fc::split(build, '.');
  const bool plain = v.size() == 4 && std::all_of(v.begin(), v.end(), [](const std::string& s) { return !s.empty() && s.find_first_not_of("0123456789") == std::string::npos; });
  return plain ? v[0] + "." + v[1] + "." + v[2] : build;
}
std::vector<bool> weekOf(const std::vector<Hours>& v) {
  constexpr int kDay = 1440;
  std::vector<bool> all(7 * kDay);
  for (const Hours& h : v) {
    const bool whole = h.from == h.until;
    const int from = whole ? 0 : h.from, lasts = whole ? kDay : (h.until - h.from + kDay) % kDay;
    for (int d = 0; d < 7; d++)
      for (int m = 0; (h.days >> d & 1) && m < lasts; m++) all[(d * kDay + from + m) % all.size()] = true;
  }
  return all;
}
std::string hoursText(const Hours& h) {
  static const char* const days[] = {"Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"};
  if (h.always()) return "";
  std::vector<std::string> v;
  int runs = 0, first = 0;  // how many stretches of days there are, and where one starts
  for (int i = 0; i < 7; i++) {
    if (!(h.days >> i & 1)) continue;
    v.push_back(days[i]);
    if (!(h.days >> (i + 6) % 7 & 1)) runs++, first = i;
  }
  const std::string s = v.empty() ? "Never" : v.size() == 7 ? "Every day" : runs == 1 && v.size() > 2 ? std::string(days[first]) + " to " + days[(first + v.size() - 1) % 7] : fc::listOf(v);
  const auto clock = [](int m) { return fc::fmt("%02d:%02d", m / 60 % 24, m % 60); };
  return h.from == h.until ? s : s + ", " + clock(h.from) + "\xE2\x80\x93" + clock(h.until);
}
int minutesOf(std::string_view typed) {
  const std::string s = fc::trim(typed);
  const size_t colon = s.find_first_of(":.");
  const std::string h = s.substr(0, colon), m = colon == std::string::npos ? "00" : s.substr(colon + 1);
  const auto number = [](const std::string& x, size_t least) { return x.size() >= least && x.size() <= 2 && std::all_of(x.begin(), x.end(), [](char c) { return c >= '0' && c <= '9'; }); };
  if (!number(h, 1) || !number(m, 2) || atoi(m.c_str()) > 59) return -1;
  const int at = atoi(h.c_str()) * 60 + atoi(m.c_str());
  return at < 1440 ? at : at == 1440 ? 0 : -1;  // 24:00 is midnight too
}
std::string placeOf(const Net& n, const Client& c) {
  const Device* d = n.device(c.at);
  if (!d) return "";
  return c.wired && c.port ? d->name + ", port " + std::to_string(c.port) : d->name;
}

void Net::index() {
  deviceAt.clear(), clientAt.clear(), networkAt.clear(), wlanAt.clear(), zoneAt.clear(), onPort.clear(), onDevice.clear();
  online = wireless = 0;
  for (size_t i = 0; i < devices.size(); i++) deviceAt[devices[i].mac] = static_cast<int>(i);
  for (size_t i = 0; i < networks.size(); i++) networkAt[networks[i].id] = static_cast<int>(i);
  for (size_t i = 0; i < wlans.size(); i++) wlanAt[wlans[i].id] = static_cast<int>(i);
  for (size_t i = 0; i < zones.size(); i++) zoneAt[zones[i].id] = static_cast<int>(i);
  for (Network& w : networks) w.clients = 0;
  for (Wlan& w : wlans) w.clients = 0;
  for (size_t i = 0; i < clients.size(); i++) {
    Client& c = clients[i];
    clientAt[c.mac] = static_cast<int>(i);
    if (!c.online) continue;
    online++;
    wireless += !c.wired;
    onDevice[c.at].push_back(static_cast<int>(i));
    if (c.wired && c.port) onPort[{c.at, c.port}].push_back(static_cast<int>(i));
    if (auto it = networkAt.find(c.networkId); it != networkAt.end()) networks[it->second].clients++;
    if (!c.wired)
      for (Wlan& w : wlans)
        if (w.name == c.ssid) w.clients++;
  }
  // What a device moves over its uplink is what the sockets at the two ends of the cable count. The console's own
  // figure for it is something else: it is the same for a whole row of switches.
  auto through = [](const Device& d, const Port& p, bool down) {
    double sum = 0;  // of the whole bundle, if it is one
    for (const Port& q : d.ports)
      if (q.idx == p.idx || (q.bundle && q.bundle == (p.bundle ? p.bundle : p.idx))) sum += down ? q.rx : q.tx;
    return sum;
  };
  for (Device& d : devices) {
    d.rated = d.seen;
    if (d.kind == Kind::Gateway) d.quick = true;
    if (d.kind == Kind::Gateway || !d.upWired) continue;
    const Device* up = device(d.upMac);
    const Port *there = up ? up->port(d.upPort) : nullptr, *own = d.port(d.ownPort);
    const bool mine = own && own->up && own->uplink;
    if (there && there->up && (up->kind == Kind::Gateway || !mine)) {
      d.rx = through(*up, *there, false), d.tx = through(*up, *there, true);
      d.rated = up->seen, d.quick = up->kind == Kind::Gateway;
    } else if (mine) {
      d.rx = through(d, *own, true), d.tx = through(d, *own, false);
    }
  }
}

namespace read {
bool givenName(const std::string& s) {
  const std::string l = fc::lower(s);
  size_t i = 0;
  for (const char* head : {"port", "sfp28", "sfp+", "sfp", "qsfp28", "eth"})
    if (fc::startsWith(l, head)) {
      i = strlen(head);
      break;
    }
  if (!i) return !s.empty();
  while (i < l.size() && (l[i] == ' ' || l[i] == '-')) i++;
  while (i < l.size() && isdigit(static_cast<unsigned char>(l[i]))) i++;
  return i < l.size();
}
namespace {

double when(Json j) {  // the console writes some times in seconds and some in milliseconds
  double t = j.num();
  return t > 1e11 ? t / 1000 : t;
}

Media mediaOf(std::string_view m) {
  if (m == "SFP") return Media::Sfp;
  if (m == "SFP+") return Media::SfpPlus;
  if (m == "SFP28") return Media::Sfp28;
  if (fc::startsWith(m, "QSFP")) return Media::Qsfp;
  return Media::Copper;
}
int topOf(std::string_view m, int speed) {
  const int top = m == "FE" ? 100 : m == "2P5GE" ? 2500 : m == "5GE" ? 5000 : m == "SFP+" || m == "XG" || m == "10GE" ? 10000 : m == "SFP28" ? 25000 : fc::startsWith(m, "QSFP") ? 100000 : 1000;
  return std::max(top, speed);
}

/** The speeds a port can be held to, from the console's bits for them. The last bit is for agreeing on one, which nearly all can. */
std::vector<int> speedsOf(int64_t caps) {
  static constexpr std::pair<int, int> bits[] = {{1, 10}, {3, 100}, {5, 1000}, {6, 2500}, {7, 5000}, {8, 10000}, {13, 25000}};
  std::vector<int> v;
  for (const auto& [bit, speed] : bits)
    if (caps >> bit & 1) v.push_back(speed);
  return v;
}

/** `set`: what somebody has set for this port, if anybody has. The port itself only follows once the device reports again. */
Port port(Json p, Json set) {
  auto own = [&](const char* key) { return set[key] ? set[key] : p[key]; };
  auto is = [&](const char* key) { return set["portconf_id"].view().empty() ? own(key) : p[key]; };  // a profile overrules the rest
  Port o;
  o.idx = p["port_idx"].i();
  o.name = (set ? set : p)["name"].str();  // one that is set without a name has none, whatever the port was called before
  if (!givenName(o.name)) o.name.clear();
  const std::string media = p["media"].str("GE");
  o.media = mediaOf(media);
  o.up = p["up"].flag();
  o.on = p["enable"].flag(true) && is("forward").view() != "disabled";
  o.speed = o.up ? p["speed"].i() : 0;  // an empty port still names a speed
  o.top = topOf(media, o.speed);
  o.uplink = p["is_uplink"].flag();
  o.full = p["full_duplex"].flag(true);
  o.poe = p["port_poe"].flag();
  o.watts = p["poe_power"].num();
  o.feeding = o.poe && p["poe_enable"].flag() && o.watts > 0;
  o.poeClass = p["poe_class"].str();
  if (o.poeClass == "Unknown") o.poeClass.clear();
  o.rx = o.up ? p["rx_bytes-r"].num() : 0;
  o.tx = o.up ? p["tx_bytes-r"].num() : 0;
  o.rxBytes = p["rx_bytes"].num();
  o.txBytes = p["tx_bytes"].num();
  o.errors = p["rx_errors"].i64() + p["tx_errors"].i64();
  o.drops = p["rx_dropped"].i64() + p["tx_dropped"].i64();
  o.linkDowns = p["link_down_count"].i();
  o.addresses = p["mac_table_count"].i();
  o.networkId = is("native_networkconf_id").str();
  const std::string_view tag = is("tagged_vlan_mgmt").view(), fwd = is("forward").view();
  o.tagged = tag == "block_all" || fwd == "native" ? Port::NoneOf : tag == "custom" ? Port::Some : Port::All;
  o.excluded = is("excluded_networkconf_ids").strings();
  o.untold = !is("native_networkconf_id").isStr();
  if (o.poe) o.poeMode = own("poe_mode").str("auto");
  o.speeds = speedsOf(p["speed_caps"].i64());
  if (set["autoneg"] && !set["autoneg"].flag()) o.held = set["speed"].i();
  o.profile = set["portconf_id"].str();
  if (o.job = is("op_mode").str(); o.job == "switch") o.job.clear();
  o.reserved = is("port_security_enabled").flag() && is("port_security_mac_address").size() > 0;
  o.isolated = p["isolation"].flag();
  o.stp = p["stp_state"].str(), o.stpRole = p["stp_role"].str(), o.stpCost = p["stp_pathcost"].i();
  for (Json c : p["stp_state_change_count"]) o.stpChanges += c["change_count"].i();
  o.anomalies = p["anomalies"].i();
  o.role = p["network_name"].str();
  Json last = p["last_connection"];
  o.seenMac = fc::lower(last["mac"].view());
  o.seenIp = last["ip"].str();
  o.seenNow = last["connected"].flag();
  o.seenAt = when(last["last_seen"]);
  if (p["sfp_found"].flag()) {
    Module& m = o.module.emplace();
    std::string maker = brandOf(fc::trim(p["sfp_vendor"].str()));
    if (maker == "UBNT" || maker == "UbiquitiNetworks") maker = "Ubiquiti";  // its own modules say it in several ways
    m.name = fc::trim(maker + " " + p["sfp_part"].str());
    m.type = fc::trim(p["sfp_compliance"].str());
    if (const size_t at = m.type.find("Base-"); at != std::string::npos) m.type.replace(at, 4, "BASE");  // the standard's own spelling; some send that already
    m.serial = fc::trim(p["sfp_serial"].str());
    m.lost = p["sfp_rxfault"].flag() || p["sfp_rx_los"].flag();  // as a switch calls it, and as a gateway does
    m.fault = p["sfp_txfault"].flag() || p["sfp_tx_fault"].flag();
    m.temp = p["sfp_temperature"].num(), m.volts = p["sfp_voltage"].num(), m.bias = p["sfp_current"].num();
    m.rx = p["sfp_rxpower"].num(), m.tx = p["sfp_txpower"].num();
    if (m.type.empty()) m.type = m.rx || m.tx ? "Optical" : m.name.find("DAC") != std::string::npos ? "DAC" : "";  // a gateway doesn't say
  }
  o.bundle = p["aggregated_by"].isNum() ? p["aggregated_by"].i() : 0;
  return o;
}

void radios(Json d, Device& o) {
  for (Json r : d["radio_table"]) {
    Radio a;
    a.name = r["name"].str();
    a.band = bandOf(r["radio"].view());
    a.channel = r["channel"].i();
    a.width = r["ht"].i();
    a.streams = r["nss"].i();
    a.power = r["tx_power"].num();
    a.autoPower = r["tx_power_mode"].view() == "auto";
    auto number = [&](const char* key) { return r[key].isStr() ? atoi(r[key].str().c_str()) : r[key].i(); };  // some are texts, and "auto" is none
    a.setChannel = number("channel"), a.setWidth = number("ht"), a.powerMode = r["tx_power_mode"].str("auto");
    if (a.powerMode == "custom") a.setPower = number("tx_power");
    if (r["min_rssi_enabled"].flag()) a.floor = number("min_rssi");
    a.least = r["min_txpower"].i(), a.most = r["max_txpower"].i();
    const bool newer = r["is_11ac"].flag() || r["is_11ax"].flag() || r["is_11be"].flag(), wide = r["has_ht160"].flag();
    a.widest = std::max(a.band == Band::G2 ? 40 : a.band == Band::G6 ? r["has_eht320"].flag() ? 320 : wide ? 160 : 80 : wide ? 160 : newer ? 80 : 40, a.setWidth);
    a.radar = r["has_dfs"].flag() || r["has_fccdfs"].flag();
    a.standard = r["is_11be"].flag() ? "Wi-Fi 7" : r["is_11ax"].flag() ? "Wi-Fi 6" : r["is_11ac"].flag() ? "Wi-Fi 5" : "Wi-Fi 4";
    for (Json s : d["radio_table_stats"]) {
      if (s["radio"].view() != r["radio"].view() || s["name"].view() != r["name"].view()) continue;
      if (s["channel"].i()) a.channel = s["channel"].i();
      if (s["bw"].i()) a.width = s["bw"].i();
      if (s["tx_power"].num()) a.power = s["tx_power"].num();
      a.clients = s["num_sta"].i();
      a.busy = std::clamp(s["cu_total"].i(), 0, 100);
      a.sending = std::clamp(s["cu_self_tx"].i(), 0, a.busy);
      a.receiving = std::clamp(s["cu_self_rx"].i(), 0, a.busy - a.sending);
      a.others = a.busy - a.sending - a.receiving;
      a.retries = s["tx_retries_pct"].num();
      a.experience = s["satisfaction"].i(-1);
    }
    if (a.band != Band::None) o.radios.push_back(a);
  }
  std::sort(o.radios.begin(), o.radios.end(), [](const Radio& a, const Radio& b) { return a.band > b.band; });
  for (Json v : d["vap_table"]) {
    Vap a;
    a.ssid = v["essid"].str();
    a.wlanId = v["wlanconf_id"].str();
    a.bssid = fc::lower(v["bssid"].view());
    a.band = bandOf(v["radio"].view());
    a.channel = v["channel"].i();
    a.clients = v["num_sta"].i();
    a.experience = v["satisfaction"].i(-1);
    a.rxBytes = v["rx_bytes"].num();
    a.txBytes = v["tx_bytes"].num();
    a.guest = v["is_guest"].flag();
    a.up = v["up"].flag(true);
    if (!a.ssid.empty()) o.vaps.push_back(a);
  }
}

Device device(Json d, const Net& n) {
  Device o;
  o.id = d["_id"].str();
  o.ext = d["external_id"].str();
  o.mac = fc::lower(d["mac"].view());
  o.name = o.given = d["name"].str();
  o.code = d["model"].str();
  auto m = n.models.find(o.code);
  if (m == n.models.end()) m = n.models.find(d["shortname"].str());
  o.model = m != n.models.end() ? m->second : d["shortname"].str(o.code);
  o.ip = d["ip"].str();
  o.build = d["version"].str();
  o.version = d["displayable_version"].str(o.build);
  o.nextVersion = d["upgrade_to_firmware"].str();
  if (!d["previous_firmware_url"].view().empty() && !d["firmware_revert"].isObj()) o.lastVersion = d["previous_firmware_version"].str();
  o.updateTakes = d["upgrade_duration"].num();
  const std::string type = d["type"].str();
  o.kind = d["is_gateway"].flag() || type == "udm" || type == "ugw" || type == "uxg" ? Kind::Gateway : type == "usw" ? Kind::Switch : type == "uap" ? Kind::Ap : Kind::Other;
  if (o.name.empty()) o.name = o.model;
  o.state = d["state"].i(1);
  o.upgradable = d["upgradable"].flag();
  o.uptime = d["uptime"].num();
  o.seen = when(d["last_seen"]);
  o.connected = when(d["connected_at"]);
  o.cpu = d["system-stats"]["cpu"].num(-1);
  o.mem = d["system-stats"]["mem"].num(-1);
  o.hot = d["overheating"].flag();
  if (d["has_temperature"].flag() && d["general_temperature"].isNum()) o.temp = d["general_temperature"].num();
  for (Json t : d["temperatures"]) {
    o.temps.emplace_back(t["name"].str(), t["value"].num());
    if (fc::lower(t["type"].view()) == "cpu" || fc::lower(t["name"].view()) == "cpu") o.temp = t["value"].num();
  }
  if (o.temp < -200 && !o.temps.empty()) o.temp = o.temps[0].second;
  for (Json s : d["storage"]) o.disks.push_back({s["name"].str(), s["size"].num(), s["used"].num()});
  o.poeBudget = d["total_max_effective_power"].num(d["total_max_power"].num());
  o.poeUsed = d["total_used_power"].num();
  Json up = d["uplink"];
  o.upMac = fc::lower(up["uplink_mac"].view());
  o.upPort = up["uplink_remote_port"].i();
  o.ownPort = up["port_idx"].i();
  o.upSpeed = up["up"].flag(true) ? up["speed"].i() : 0;
  o.upWired = up["type"].view() != "wireless";
  o.rx = up["rx_bytes-r"].num();
  o.tx = up["tx_bytes-r"].num();
  o.clients = d["num_sta"].i();
  o.experience = d["satisfaction"].i(-1);
  if (d["stp_priority"]) o.stpPriority = d["stp_priority"].i(-1);
  o.stpVersion = d["stp_version"].str(), o.stpRoot = fc::lower(d["root_switch"].view());
  o.led = d["led_override"].str(o.kind == Kind::Ap ? "default" : "");
  o.locating = d["locating"].flag();
  o.quickScan = !d["wifi_caps2"].isNum() || (d["wifi_caps2"].i64() & 128) != 0;
  for (Json r : d["scan_radio_table"]) o.scanRadio |= r["radio"].view() == "scan";
  std::map<int, Json> set;
  for (Json p : d["port_overrides"]) set[p["port_idx"].i()] = p;
  for (Json p : d["port_table"])
    if (const int idx = p["port_idx"].i(); idx > 0) o.ports.push_back(port(p, set.count(idx) ? set[idx] : Json()));
  std::sort(o.ports.begin(), o.ports.end(), [](const Port& a, const Port& b) { return a.idx < b.idx; });
  double drawn = 0;
  for (const Port& p : o.ports) drawn += p.feeding ? p.watts : 0;
  if (o.poeUsed <= 0) o.poeUsed = drawn;
  radios(d, o);
  return o;
}

/** The settings of the internet connections may come in before the connections themselves. */
void sold(Net& n, const std::string& key, Json c) {
  Wan& s = n.sold[key];
  s.name = c["name"].str(s.name);
  s.type = c["wan_type"].str(s.type);
  s.capDown = c["wan_provider_capabilities"]["download_kilobits_per_second"].num(s.capDown * 1000) / 1000;
  s.capUp = c["wan_provider_capabilities"]["upload_kilobits_per_second"].num(s.capUp * 1000) / 1000;
}
void dress(Net& n) {
  for (Wan& x : n.wans) {
    const auto it = n.sold.find(x.key);
    if (it == n.sold.end()) continue;
    const Wan& s = it->second;
    if (!s.name.empty()) x.name = s.name;
    if (!s.isp.empty()) x.isp = s.isp;
    x.type = s.type, x.capDown = s.capDown, x.capUp = s.capUp, x.uptime = s.uptime;
  }
}

// The gateway's record also carries the internet connections, and what each network is doing right now.
void internet(Json d, Net& n) {
  for (int i = 1; i <= 4; i++) {
    Json w = d["wan" + std::to_string(i)];
    if (!w.isObj()) continue;
    const std::string key = i == 1 ? "WAN" : "WAN" + std::to_string(i);
    auto it = std::find_if(n.wans.begin(), n.wans.end(), [&](const Wan& x) { return x.key == key; });
    if (it == n.wans.end()) {
      Wan fresh;
      fresh.key = key;
      fresh.name = i == 1 ? "Internet" : "Internet " + std::to_string(i);
      it = n.wans.insert(n.wans.end(), std::move(fresh));
    }
    Wan& o = *it;
    const std::string status = d["last_wan_status"][key].str();
    o.ifname = w["uplink_ifname"].str(w["ifname"].view());
    o.port = w["port_idx"].i();
    o.speed = w["up"].flag() ? w["speed"].i() : 0;
    o.ip = w["ip"].str();
    o.up = w["up"].flag() && !o.ip.empty() && status != "offline";
    o.active = o.up && (w["is_uplink"].flag() || (w["ifname"].isStr() && w["ifname"].view() == d["uplink"]["name"].view()));
    o.down = o.up ? w["rx_bytes-r"].num() : 0;
    o.upl = o.up ? w["tx_bytes-r"].num() : 0;
    o.latency = w["latency"].num();
    o.availability = w["availability"].num(-1);
    if (std::string isp = d["geo_info"][key]["isp_name"].str(d["last_geo_info"][key]["isp_name"].view()); !isp.empty()) o.isp = isp;
    o.country = d["geo_info"][key]["country_code"].str(o.country);
    Json s = d["uptime_stats"][key];
    o.monitors.clear();
    for (const char* list : {"monitors", "alerting_monitors"})
      for (Json m : s[list]) {  // the two lists overlap
        Wan::Monitor x{m["target"].str(), m["type"].str(), m["latency_average"].num(), m["availability"].num()};
        if (std::none_of(o.monitors.begin(), o.monitors.end(), [&](const Wan::Monitor& y) { return y.target == x.target && y.type == x.type; })) o.monitors.push_back(std::move(x));
      }
    if (o.latency <= 0) o.latency = s["latency_average"].num();
  }
  bool any = false;
  for (Wan& w : n.wans) {
    if (w.active && any) w.active = false;  // one is in use at a time as far as the picture goes
    any |= w.active;
  }
  dress(n);
  const Json tests = d["speedtest-pending-interfaces"];  // an older console only has the state of the last test
  n.testing = tests.isArr() ? tests.size() > 0 : d["speedtest-status"]["status_summary"].i() == 1;
  for (Json t : d["network_table"]) {
    const std::string id = t["_id"].str();
    for (Network& w : n.networks) {
      if (w.id != id) continue;
      w.leases = t["active_dhcp_lease_count"].i(-1);
      w.down = t["tx_bytes-r"].num();  // the gateway sends what a network downloads
      w.up = t["rx_bytes-r"].num();
      if (t["ip"].isStr()) w.address = t["ip"].str();
    }
  }
}

uint32_t ipv4(std::string_view s) {
  uint32_t v = 0;
  for (const std::string& p : fc::split(s, '.')) v = v << 8 | (atoi(p.c_str()) & 255);
  return v;
}

std::string wifiName(std::string_view proto) {
  if (proto == "be") return "Wi-Fi 7";
  if (proto == "ax" || proto == "ax-6e") return "Wi-Fi 6";
  if (proto == "ac") return "Wi-Fi 5";
  if (proto == "ng" || proto == "na" || proto == "n") return "Wi-Fi 4";
  return proto.empty() ? "" : "802.11" + std::string(proto);
}
}  // namespace

void devices(Json data, Net& n) {
  std::vector<Device> all;
  for (Json d : data) {
    if (!d["adopted"].flag(true) || d["mac"].view().empty()) continue;
    all.push_back(device(d, n));
    if (all.back().kind == Kind::Gateway) internet(d, n);
  }
  // A gateway first, then switches from the middle of the network outwards, then access points.
  auto depth = [&](const Device& d) {
    int k = 0;
    for (const Device* at = &d; k < 12 && !at->upMac.empty(); k++) {
      auto it = std::find_if(all.begin(), all.end(), [&](const Device& x) { return x.mac == at->upMac; });
      if (it == all.end() || &*it == at) break;
      at = &*it;
    }
    return k;
  };
  std::vector<std::pair<int, size_t>> order;
  for (size_t i = 0; i < all.size(); i++) order.push_back({depth(all[i]), i});
  std::sort(order.begin(), order.end(), [&](auto& a, auto& b) {
    const Device &x = all[a.second], &y = all[b.second];
    if (x.kind != y.kind) return x.kind < y.kind;
    if (a.first != b.first) return a.first < b.first;
    return fc::compareNatural(x.name, y.name) < 0;
  });
  std::vector<Device> sorted;
  for (auto& o : order) sorted.push_back(std::move(all[o.second]));
  n.devices = std::move(sorted);
}

void gateway(Json data, Net& n) {
  for (Json d : data) {
    Device g = device(d, n);
    if (g.mac.empty()) continue;
    for (Device& x : n.devices)
      if (x.mac == g.mac) x = g;
    internet(d, n);
  }
}

namespace {
/** What every list of clients says about one: who it is, its settings, and where it was last. */
Client person(Json s) {
  Client c;
  c.mac = fc::lower(s["mac"].view());
  if (s["unifi_device"].flag()) c.mac.clear();
  c.id = s["_id"].str();
  c.name = s["name"].str();
  c.host = s["hostname"].str();
  c.maker = s["oui"].str();
  c.ip = s["last_ip"].str();
  if (s["use_fixedip"].flag()) c.fixedIp = s["fixed_ip"].str();
  if (s["local_dns_record_enabled"].flag()) c.dns = s["local_dns_record"].str();
  c.note = s["note"].str(), c.limit = s["usergroup_id"].str();
  if (s["fixed_ap_enabled"].flag()) c.lock = fc::lower(s["fixed_ap_mac"].view());
  if (s["fingerprint_override"].flag()) c.type = s["dev_id_override"].i64();
  c.networkId = s["last_connection_network_id"].str();
  if (s["virtual_network_override_enabled"].flag() && s["virtual_network_override_id"].isStr()) c.networkId = s["virtual_network_override_id"].str();
  c.network = s["last_connection_network_name"].str();
  c.wired = s["is_wired"].flag();
  c.guest = s["is_guest"].flag();
  c.blocked = s["blocked"].flag();
  c.at = fc::lower(s["last_uplink_mac"].view());
  c.port = c.wired ? s["last_uplink_remote_port"].i() : 0;
  c.first = when(s["first_seen"]);
  c.seen = when(s["last_seen"]);
  return c;
}
/** Those who aren't here can't say themselves what has been set for them. And who is blocked is listed however long ago that was. */
void settle(Net& n) {
  if (!n.known) return;
  std::erase_if(n.clients, [&](const Client& c) { return c.kept && !n.record(c.mac); });  // removed on the console
  std::unordered_map<std::string, bool> listed;
  for (Client& c : n.clients) {
    listed[c.mac] = true;
    const Client* k = n.record(c.mac);
    if (!k) continue;
    c.id = k->id, c.blocked = k->blocked, c.fixedIp = k->fixedIp, c.dns = k->dns, c.note = k->note, c.lock = k->lock, c.limit = k->limit, c.type = k->type;
    if (!k->name.empty() || c.kept) c.name = k->name;  // the other lists have another name for those without one
  }
  for (const auto& [mac, k] : *n.known) {
    if (!k.blocked || listed.count(mac)) continue;
    Client& c = n.clients.emplace_back(k);
    c.online = false, c.kept = true;
    if (const auto f = n.facts.find(mac); f != n.facts.end()) {
      if (!f->second.maker.empty()) c.maker = f->second.maker;
      c.model = f->second.model;
    }
  }
}
}  // namespace

void clients(Json data, Net& n) {
  std::vector<Client> all;
  std::unordered_map<std::string, bool> here;
  const double now = fc::unixNow();
  for (Json s : data) {
    Client c = person(s);
    if (c.mac.empty() || !here.emplace(c.mac, true).second) continue;
    c.ip = s["ip"].str(c.ip);
    if (!s["virtual_network_override_enabled"].flag() || !s["virtual_network_override_id"].isStr()) c.networkId = s["network_id"].str(c.networkId);
    c.network = s["network"].str(c.network);
    c.vlan = s["gw_vlan"].i(s["vlan"].i());
    const double up = s["uptime"].num();
    c.since = up > 0 ? now - up : when(s["assoc_time"]);
    if (c.wired) {
      c.at = fc::lower(s["sw_mac"].str(c.at.empty() ? s["gw_mac"].view() : c.at));
      c.port = s["sw_port"].i(c.port);
      c.linkMbps = s["wired_rate_mbps"].i();
      c.down = s["wired-tx_bytes-r"].num(s["tx_bytes-r"].num());  // the network sends what a client downloads
      c.up = s["wired-rx_bytes-r"].num(s["rx_bytes-r"].num());
      c.downBytes = s["wired-tx_bytes"].num(s["tx_bytes"].num());
      c.upBytes = s["wired-rx_bytes"].num(s["rx_bytes"].num());
    } else {
      c.at = fc::lower(s["ap_mac"].str(c.at));
      c.ssid = s["essid"].str();
      c.band = bandOf(s["radio"].view());
      c.channel = s["channel"].i();
      c.width = s["channel_width"].i(s["channelWidth"].i());
      c.streams = s["nss"].i();
      c.signal = s["signal"].i();
      c.noise = s["noise"].i();
      c.standard = wifiName(s["radio_proto"].view());
      c.toMbps = s["tx_rate"].num() / 1000;
      c.fromMbps = s["rx_rate"].num() / 1000;
      c.retries = s["wifi_tx_retries_percentage"].num();
      c.roams = s["roam_count"].i();
      c.moved = when(s["latest_assoc_time"]);
      c.down = s["tx_bytes-r"].num();
      c.up = s["rx_bytes-r"].num();
      c.downBytes = s["tx_bytes"].num();
      c.upBytes = s["rx_bytes"].num();
    }
    c.experience = s["satisfaction"].i(-1);
    if (auto it = n.facts.find(c.mac); it != n.facts.end()) {
      const Fact& f = it->second;
      if (c.name.empty()) c.name = f.name;
      c.model = f.model;
      if (!f.maker.empty()) c.maker = f.maker;
      c.dayBytes = f.dayBytes;
    }
    all.push_back(std::move(c));
  }
  for (Client& c : n.clients)
    if (!here.count(c.mac)) {
      if (c.online) {  // it left just now, and stays in the list until the console says who was here in the last day
        c.online = false, c.band = Band::None, c.experience = -1, c.ssid.clear(), c.standard.clear();
        c.linkMbps = c.channel = c.width = c.streams = c.signal = c.noise = c.roams = 0;
        c.retries = c.toMbps = c.fromMbps = c.down = c.up = c.downBytes = c.upBytes = c.since = c.moved = 0;
        if (c.seen <= 0) c.seen = now;
      } else if (!c.kept && now - c.seen > 25 * 3600) {
        continue;  // not every console says who was here
      }
      all.push_back(std::move(c));
    }
  n.clients = std::move(all);
  settle(n);
}

void clientFacts(Json data, Net& n) {
  for (Json s : data) {
    const std::string mac = fc::lower(s["mac"].view());
    if (mac.empty()) continue;
    Fact& f = n.facts[mac];
    f.name = s["display_name"].str();
    f.model = s["model_name"].str();
    f.maker = s["oui"].str();
    f.network = s["network_name"].str();
    f.type = s["fingerprint"]["has_override"].flag() ? s["fingerprint"]["dev_id_override"].i64() : 0;
    f.dayBytes = s["usage_bytes"].num();
    const auto at = n.clientAt.find(mac);
    if (at == n.clientAt.end() || at->second >= static_cast<int>(n.clients.size())) continue;
    Client& c = n.clients[at->second];
    if (c.mac != mac) continue;
    if (c.name.empty()) c.name = f.name;
    c.model = f.model;
    if (!f.maker.empty()) c.maker = f.maker;
    c.dayBytes = f.dayBytes;
  }
}

void past(Json data, Net& n) {
  std::vector<Client> all, kept;
  std::unordered_map<std::string, bool> here;
  const double now = fc::unixNow();
  for (Client& c : n.clients) {
    if (c.online) here[c.mac] = true, all.push_back(std::move(c));
    else if (c.kept || now - c.seen < 120) kept.push_back(std::move(c));  // it may take a moment to be counted among them
  }
  for (Json s : data) {
    Client c = person(s);
    if (c.mac.empty() || here.count(c.mac)) continue;
    here[c.mac] = true;
    c.online = false;
    c.name = s["display_name"].str();
    c.model = s["model_name"].str();
    all.push_back(std::move(c));
  }
  for (Client& c : kept)
    if (!here.count(c.mac)) all.push_back(std::move(c));
  n.clients = std::move(all);
  settle(n);
}
void records(Json data, Net& n) {
  auto all = std::make_shared<std::unordered_map<std::string, Client>>();
  for (Json s : data)
    if (Client c = person(s); !c.mac.empty()) c.online = false, all->insert_or_assign(c.mac, std::move(c));  // who is online is in the other lists
  // Who had a record and has none now was removed on the console.
  if (n.known) std::erase_if(n.clients, [&](const Client& c) { return !c.online && n.record(c.mac) && !all->count(c.mac); });
  n.known = std::move(all);
  settle(n);
}
void limits(Json data, Net& n) {
  n.limits.clear();
  for (Json g : data) n.limits.push_back({g["_id"].str(), g["name"].str(), g["qos_rate_max_down"].i(-1), g["qos_rate_max_up"].i(-1), g["attr_no_delete"].flag()});
  std::stable_sort(n.limits.begin(), n.limits.end(), [](const SpeedLimit& a, const SpeedLimit& b) { return a.builtin != b.builtin ? a.builtin : fc::compareNatural(a.name, b.name) < 0; });
}
void types(Json data, Net& n) {
  auto all = std::make_shared<std::vector<DeviceType>>();
  std::unordered_map<std::string, std::string> kinds;
  for (Json k : data["dev_type_ids"]) kinds[std::string(k.key())] = k.str();
  for (Json t : data["dev_ids"]) {
    DeviceType o{atoll(std::string(t.key()).c_str()), t["name"].str()};
    if (const auto k = kinds.find(t["dev_type_id"].str()); k != kinds.end()) o.kind = k->second;
    if (o.id > 0 && !o.name.empty()) all->push_back(std::move(o));
  }
  std::sort(all->begin(), all->end(), [](const DeviceType& a, const DeviceType& b) {
    const int c = _stricmp(a.name.c_str(), b.name.c_str());
    return c ? c < 0 : a.id < b.id;
  });
  n.types = std::move(all);
}

void networks(Json data, Net& n) {
  std::vector<Network> all;
  n.links.clear();
  for (Json w : data) {
    const std::string purpose = w["purpose"].str();
    n.links[w["_id"].str()] = w["name"].str();
    if (purpose == "wan") {
      sold(n, w["wan_networkgroup"].str("WAN"), w);
      dress(n);
      continue;
    }
    if (purpose == "remote-user-vpn" || purpose == "vpn-client" || purpose == "site-vpn") continue;
    Network o;
    o.id = w["_id"].str();
    o.name = w["name"].str();
    o.purpose = purpose;
    o.vlan = w["vlan_enabled"].flag() ? w["vlan"].i(1) : 1;
    o.subnet = w["ip_subnet"].str();
    o.address = o.subnet.substr(0, o.subnet.find('/'));
    o.on = w["enabled"].flag(true);
    o.dhcp = w["dhcpd_enabled"].flag();
    o.dhcpFrom = w["dhcpd_start"].str();
    o.dhcpTo = w["dhcpd_stop"].str();
    o.leaseTime = w["dhcpd_leasetime"].num();
    if (o.dhcp && !o.dhcpFrom.empty() && !o.dhcpTo.empty()) o.pool = static_cast<int>(std::clamp<int64_t>(int64_t{ipv4(o.dhcpTo)} - ipv4(o.dhcpFrom) + 1, 0, 1 << 24));
    o.internet = w["internet_access_enabled"].flag(true);
    o.isolated = w["network_isolation_enabled"].flag();
    o.mdns = w["mdns_enabled"].flag();
    o.igmp = w["igmp_snooping"].flag();
    o.ipv6 = w["ipv6_enabled"].flag() || (w["ipv6_interface_type"].isStr() && w["ipv6_interface_type"].view() != "none");
    o.guest = purpose == "guest";
    o.domain = w["domain_name"].str();
    o.zoneId = w["firewall_zone_id"].str();
    o.ext = w["external_id"].str();
    for (const Network& old : n.networks)
      if (old.id == o.id) o.leases = old.leases, o.down = old.down, o.up = old.up;
    all.push_back(std::move(o));
  }
  std::sort(all.begin(), all.end(), [](const Network& a, const Network& b) { return a.vlan < b.vlan; });
  for (size_t i = 0; i < all.size(); i++) all[i].hue = static_cast<int>(i);
  n.networks = std::move(all);
}

/** When a Wi-Fi network is off. The console has a beginning and a length for some days of the week, and splits what goes past midnight. */
static std::vector<Hours> offTimes(Json w, bool& odd) {
  std::vector<Hours> v;
  if (w["schedule_enabled"] && !w["schedule_enabled"].flag()) return v;
  static const char* const names[] = {"mon", "tue", "wed", "thu", "fri", "sat", "sun"};
  for (Json e : w["schedule_with_duration"]) {
    Hours h;
    h.days = 0;
    for (const std::string& d : e["start_days_of_week"].strings())
      for (int i = 0; i < 7; i++)
        if (fc::startsWith(fc::lower(d), names[i])) h.days |= 1 << i;
    const int from = e["start_hour"].i() * 60 + e["start_minute"].i(), lasts = e["duration_minutes"].i();
    if (!h.days || from < 0 || from >= 1440 || lasts < 1 || lasts > 1440 || (lasts == 1440 && from)) {
      odd = true;
      continue;
    }
    h.from = from, h.until = (from + lasts) % 1440;
    v.push_back(h);
  }
  for (size_t i = 0; i < v.size(); i++) {  // one until midnight and one from then on are the same night
    if (v[i].until || !v[i].from) continue;
    const int next = (v[i].days << 1 | v[i].days >> 6) & 127;
    for (size_t k = 0; k < v.size(); k++)
      if (k != i && !v[k].from && v[k].until && v[k].until < v[i].from && v[k].days == next) {
        v[i].until = v[k].until;
        v.erase(v.begin() + static_cast<ptrdiff_t>(k));
        i = static_cast<size_t>(-1);  // the places have changed: look through all of them again
        break;
      }
  }
  odd |= (w["schedule_reversed"].flag() && !v.empty()) || (v.empty() && w["schedule"].size() > 0);
  std::sort(v.begin(), v.end(), [](const Hours& a, const Hours& b) { return std::tie(a.from, a.until, a.days) < std::tie(b.from, b.until, b.days); });
  return v;
}

void wlans(Json data, Net& n) {
  n.wlans.clear();
  for (Json w : data) {
    Wlan o;
    o.id = w["_id"].str();
    o.name = w["name"].str();
    o.networkId = w["networkconf_id"].str();
    o.on = w["enabled"].flag(true);
    o.hidden = w["hide_ssid"].flag();
    o.guest = w["is_guest"].flag();
    o.isolated = w["l2_isolation"].flag();
    o.fastRoaming = w["fast_roaming_enabled"].flag();
    const std::string_view sec = w["security"].view();
    o.open = sec == "open";
    const bool wpa3 = w["wpa3_support"].flag(), both = w["wpa3_transition"].flag();
    o.lock = o.open ? Wlan::Open : sec == "wpaeap" ? Wlan::Enterprise : sec != "wpapsk" ? Wlan::Other : wpa3 ? both ? Wlan::Wpa23 : Wlan::Wpa3 : Wlan::Wpa2;
    o.security = o.lock == Wlan::Enterprise && !(wpa3 && !both) ? "WPA2 Enterprise" : o.lock == Wlan::Enterprise ? "WPA3 Enterprise" : lockName(o.lock);
    o.off = offTimes(w, o.oddTimes);
    o.keys = w["private_preshared_keys_enabled"].flag(), o.simple = w["enhanced_iot"].flag(), o.mlo = w["mlo_enabled"].flag();
    o.fast3 = w["wpa3_fast_roaming"].flag(), o.strong3 = w["wpa3_enhanced_192"].flag();
    for (Json b : w["wlan_bands"])
      if (Band x = bandOf(b.view()); x != Band::None) o.bands.push_back(x);
    if (o.bands.empty()) {
      const std::string_view b = w["wlan_band"].view();
      if (b != "5g") o.bands.push_back(Band::G2);
      if (b != "2g") o.bands.push_back(Band::G5);
    }
    std::sort(o.bands.begin(), o.bands.end());
    n.wlans.push_back(std::move(o));
  }
}

void zones(Json data, Net& n) {
  n.zones.clear();
  for (Json z : data) {
    Zone o{z["_id"].str(), z["name"].str(), z["zone_key"].str(), z["external_id"].str(), z["network_ids"].strings()};
    if ((o.key == "vpn" || o.key == "dmz") && fc::lower(o.name) == o.key) o.name = fc::upper(o.name);  // it writes "Vpn"
    n.zones.push_back(std::move(o));
  }
}

void grid(Json data, Net& n) {
  n.grid.clear();
  for (Json row : data)
    for (Json c : row["data"]) n.grid[{row["_id"].str(), c["_id"].str()}] = {c["action"].str(), c["policy_count"].i()};
}

/** "21:30" in minutes after midnight, or -1. */
static int minutes(std::string_view s) {
  int h = 0, m = 0;
  const size_t colon = s.find(':');
  if (colon == std::string_view::npos || colon < 1 || colon > 2 || s.size() < colon + 3) return -1;
  for (size_t i = 0; i < colon + 3; i++)
    if (i != colon && (s[i] < '0' || s[i] > '9')) return -1;
  h = atoi(std::string(s.substr(0, colon)).c_str()), m = atoi(std::string(s.substr(colon + 1, 2)).c_str());
  return h > 24 || m > 59 ? -1 : (h * 60 + m) % 1440;
}
/** "2026-12-24" as "24 December" in the words the rest of the app uses. */
static std::string dateText(const std::string& s) {
  int y = 0, m = 0, d = 0;
  static const char* const months[] = {"January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"};
  if (sscanf_s(s.c_str(), "%d-%d-%d", &y, &m, &d) != 3 || m < 1 || m > 12 || d < 1 || d > 31) return "";
  return std::to_string(d) + " " + months[m - 1] + " " + std::to_string(y);
}
/**
 * When a policy or filter applies, or nothing for always. One that can't be made out says so rather than nothing.
 * `every` becomes the hours if they are the same every week, and nothing if they aren't.
 */
static std::string scheduleText(Json s, std::optional<Hours>* every = nullptr) {
  const std::string mode = s["mode"].str("ALWAYS");
  if (every) every->reset();
  if (mode == "ALWAYS") {
    if (every) *every = Hours();
    return "";
  }
  const std::string unclear = "At set times";
  Hours h;
  const int from = minutes(s["time_range_start"].view()), until = minutes(s["time_range_end"].view());
  const bool whole = mode != "EVERY_DAY" && mode != "ONE_TIME_ONLY" && s["time_all_day"].flag();
  if (!whole && (from < 0 || until < 0)) return unclear;
  if (!whole) h.from = from, h.until = until;
  if (mode == "EVERY_WEEK" || mode == "CUSTOM") {
    h.days = 0;
    static const char* const names[] = {"mon", "tue", "wed", "thu", "fri", "sat", "sun"};
    for (const std::string& d : s["repeat_on_days"].strings())
      for (int i = 0; i < 7; i++)
        if (fc::startsWith(fc::lower(d), names[i])) h.days |= 1 << i;
    if (!h.days && mode == "CUSTOM") h.days = 127;
    if (!h.days) return unclear;
  }
  std::string t = hoursText(h);
  const bool round = h.from && h.from == h.until;  // from 21:00 to 21:00: a whole day or none of it, and only the console knows
  if (round) t = (t.empty() ? "Every day" : t) + fc::fmt(", %02d:%02d\xE2\x80\x93%02d:%02d", h.from / 60, h.from % 60, h.until / 60, h.until % 60);
  if (every && !round && (mode == "EVERY_DAY" || mode == "EVERY_WEEK")) *every = h;
  if (mode == "ONE_TIME_ONLY") {
    const std::string day = dateText(s["date"].str());
    if (day.empty()) return unclear;
    t = day + (t.empty() ? "" : t.substr(t.find(',')));
  } else if (mode == "CUSTOM") {
    const std::string a = dateText(s["date_start"].str()), b = dateText(s["date_end"].str());
    if (a.empty() || b.empty()) return unclear;
    t = (t.empty() ? "Every day" : t) + ", " + a + " to " + b;
  } else if (mode != "EVERY_DAY" && mode != "EVERY_WEEK") {
    return unclear;
  }
  return t.empty() ? "Every day" : t;
}

/** The states of a connection that a policy is about, always in the same order. All of them are as good as none. */
static std::string inOrder(const std::vector<std::string>& states) {
  std::vector<std::string> v;
  for (const char* s : {"NEW", "INVALID", "ESTABLISHED", "RELATED"})
    if (std::find(states.begin(), states.end(), s) != states.end()) v.push_back(s);
  if (v.size() == 4) return "";
  for (const std::string& s : states)  // one that isn't known here
    if (std::find(v.begin(), v.end(), s) == v.end()) v.push_back(s);
  return fc::join(v, ",");
}

void policies(Json data, Net& n) {
  n.policies.clear();
  auto side = [](Json s) {
    Match m;
    m.zoneId = s["zone_id"].str();
    const std::string what = s["matching_target"].str("ANY");
    static const struct {
      const char* name;
      Match::What what;
      const char* list;
    } kinds[] = {{"IP", Match::Ips, "ips"}, {"NETWORK", Match::Networks, "network_ids"}, {"CLIENT", Match::Clients, "client_macs"}, {"MAC", Match::Macs, "macs"},
                 {"WEB", Match::Domains, "web_domains"}, {"DOMAIN", Match::Domains, "domains"}, {"APP", Match::Apps, "app_ids"}, {"APP_CATEGORY", Match::AppKinds, "app_category_ids"},
                 {"REGION", Match::Regions, "regions"}};
    auto macs = [&] {  // in a list of clients, in a list of addresses, or a single one
      std::vector<std::string> v;
      for (const char* list : {"client_macs", "macs"})
        if (v.empty()) v = s[list].strings();
      if (v.empty() && !s["mac"].view().empty()) v.push_back(s["mac"].str());
      return v;
    };
    if (what != "ANY") {
      m.what = Match::Other;
      for (auto& k : kinds)
        if (what == k.name) m.what = k.what, m.values = s[k.list].strings();
      if ((m.what == Match::Macs || m.what == Match::Clients) && (m.values = macs()).empty()) m.what = Match::Other;
      if (s["matching_target_type"].view() == "OBJECT") m.what = Match::Other, m.values.clear();  // a named list kept elsewhere
    }
    if (s["match_mac"].flag() && m.what != Match::Macs && m.what != Match::Clients && (m.macs = macs()).empty()) m.what = Match::Other;
    m.not_ = s["match_opposite_ips"].flag() || s["match_opposite_networks"].flag();
    if (s["port_matching_type"].view() == "SPECIFIC") m.ports = s["port"].str();
    else if (s["port_matching_type"].view() == "OBJECT") m.ports = "a port list";
    m.portsNot = s["match_opposite_ports"].flag();
    return m;
  };
  for (Json p : data) {
    Policy o;
    o.id = p["_id"].str();
    o.origin = p["origin_id"].str();
    o.name = p["name"].str();
    o.action = p["action"].str();
    o.protocol = p["protocol"].str("all");
    o.protocolNot = p["match_opposite_protocol"].flag();
    o.ip = p["ip_version"].str("BOTH");
    o.index = p["index"].i();
    o.on = p["enabled"].flag(true);
    o.builtin = p["predefined"].flag();
    o.log = p["logging"].flag();
    o.reports = p["report_flow"].flag();
    o.canReport = p["report_flow_supported"].flag(true);
    if (p["match_ip_sec"].flag()) o.ipsec = p["match_ip_sec_type"].view() == "MATCH_NON_IP_SEC" ? Policy::Outside : Policy::Inside;
    const std::string st = p["connection_state_type"].str("ALL");
    if (st == "RESPOND_ONLY") o.states = "ESTABLISHED,RELATED";
    else if (st == "CUSTOM") o.states = inOrder(p["connection_states"].strings());
    o.answers = p["create_allow_respond"].flag();
    if (o.protocol == "icmp" || o.protocol == "icmpv6")
      if (const Json type = p[o.protocol == "icmp" ? "icmp_typename" : "icmp_v6_typename"]; type.isStr() && type.view() != "ANY") o.icmp = type.str();
    std::optional<Hours> every;
    o.schedule = scheduleText(p["schedule"], &every);
    o.hours = every.value_or(Hours()), o.dated = !every;
    o.note = p["description"].str();
    o.from = side(p["source"]);
    o.to = side(p["destination"]);
    // One of Linkglass's own, should the console write its address in a way that isn't known here: the name has it too.
    if (const std::string mac = blockedIn(o.name); !mac.empty() && o.from.what == Match::Other && p["source"]["matching_target_type"].view() != "OBJECT") o.from.what = Match::Macs, o.from.values = {mac};
    o.hits = p["hits"].i64(-1);
    o.lastHit = when(p["last_hit"]);
    n.policies.push_back(std::move(o));
  }
  std::stable_sort(n.policies.begin(), n.policies.end(), [](const Policy& a, const Policy& b) { return a.index < b.index; });
  static constexpr std::string_view returns = " (Return)";
  std::map<std::pair<std::string, std::string>, const Policy*> last;
  auto madeFor = [&](const Policy& p) {  // it says so, or its name does
    auto it = std::find_if(n.policies.begin(), n.policies.end(), [&](const Policy& x) { return !x.builtin && x.id == p.origin; });
    if (it == n.policies.end() && p.name.ends_with(returns)) it = std::find_if(n.policies.begin(), n.policies.end(), [&](const Policy& x) { return !x.builtin && x.answers && x.from.zoneId == p.to.zoneId && x.to.zoneId == p.from.zoneId && x.name + std::string(returns) == p.name; });
    return it == n.policies.end() ? "" : it->id;
  };
  for (Policy& p : n.policies) {
    if (!p.builtin) continue;
    if ((p.parent = madeFor(p)) != "") p.origin.clear();
    // A policy that stops everything is the last one. If others follow, it is only about some of it, such as guests who haven't signed in.
    if (p.on) last[{p.from.zoneId, p.to.zoneId}] = &p;
  }
  for (Policy& p : n.policies)
    if (p.builtin && p.action != "ALLOW" && p.states.empty() && p.from.what == Match::Any && p.from.macs.empty() && last[{p.from.zoneId, p.to.zoneId}] != &p) p.vague = true;
}

void forwards(Json data, Net& n) {
  n.forwards.clear();
  for (Json f : data) {
    Forward o;
    o.id = f["_id"].str();
    o.name = f["name"].str();
    o.proto = f["proto"].str();
    o.port = f["dst_port"].str();
    o.to = f["fwd"].str();
    o.toPort = f["fwd_port"].str();
    o.from = f["src"].str("any");
    if (f["src_limiting_enabled"] && !f["src_limiting_enabled"].flag()) o.from = "any";  // what is left of an earlier limit
    else if (f["src_limiting_type"].isStr() && f["src_limiting_type"].view() != "ip") o.from = "an address list", o.listed = true;
    if (o.from.empty()) o.from = "any";
    o.wan = f["pfwd_interface"].str();
    o.upnp = f["is_upnp"].i() != 0 || f["is_upnp"].flag();
    o.on = o.upnp || f["enabled"].flag(true);
    o.log = f["log"].flag();
    o.bytes = f["rx_bytes"].num();
    o.packets = f["rx_packets"].num();
    o.lease = f["lease_duration"].num();
    n.forwards.push_back(std::move(o));
  }
  std::stable_sort(n.forwards.begin(), n.forwards.end(), [](const Forward& a, const Forward& b) { return a.upnp < b.upnp; });
}

void detours(Json data, Net& n) {
  n.detours.clear();
  for (Json r : data) {
    Detour o;
    o.id = r["_id"].str(), o.name = r["description"].str(r["name"].view()), o.link = r["network_id"].str();
    o.on = r["enabled"].flag(true), o.strict = r["kill_switch_enabled"].flag();
    const std::string what = r["matching_target"].str("INTERNET");
    if (what == "DOMAIN") {
      o.what = Detour::Domains;
      for (Json d : r["domains"]) o.values.push_back(d["domain"].str(d.view()));
    } else if (what == "REGION") {
      o.what = Detour::Regions, o.values = r["regions"].strings();
    } else if (what == "IP") {
      o.what = Detour::Addresses;
      for (Json a : r["ip_addresses"]) o.values.push_back(a["ip_or_subnet"].str(a.view()));
      for (Json a : r["ip_ranges"]) o.values.push_back(a["ip_start"].str() + "-" + a["ip_stop"].str());
    }
    for (Json t : r["target_devices"]) {
      const std::string type = t["type"].str();
      if (type == "ALL_CLIENTS") o.everyone = true;
      else if (!t["client_mac"].view().empty()) o.clients.push_back(fc::lower(t["client_mac"].view()));
      else if (!t["network_id"].view().empty()) o.networks.push_back(t["network_id"].str());
    }
    n.detours.push_back(std::move(o));
  }
}

void site(Json data, Net& n) {
  for (Json s : data)
    if (s["internalReference"].view() == "default") n.site = s["id"].str();
  if (n.site.empty()) n.missing["dns"] = "The console lists no site";  // the records are asked for by its id
}
void dns(Json data, Net& n) {
  n.dns.clear();
  auto one = [&](Json r) {
    DnsRecord o;
    o.type = DnsRecord::Other;
    o.id = r["id"].str(), o.domain = r["domain"].str(), o.on = r["enabled"].flag(true);
    for (int t = 0; t < DnsRecord::Other; t++)
      if (const DnsForm f = formOf(static_cast<DnsRecord::Type>(t)); r["type"].view() == f.type) o.type = static_cast<DnsRecord::Type>(t), o.value = r[f.value].str();
    o.service = r["service"].str(), o.protocol = r["protocol"].str();
    o.ttl = r["ttlSeconds"].i(), o.priority = r["priority"].i(), o.weight = r["weight"].i(), o.port = r["port"].i();
    n.dns.push_back(std::move(o));
  };
  if (data.isObj()) one(data);  // a single record, asked for by its id
  else
    for (Json r : data) one(r);
  std::stable_sort(n.dns.begin(), n.dns.end(), [](const DnsRecord& a, const DnsRecord& b) { return fc::compareNatural(a.domain, b.domain) < 0; });
}

void leases(Json data, Net& n) {
  n.leases.clear();
  for (Json l : data.isArr() ? data : data["dhcp_lease_info"]) {
    Lease o;
    o.mac = fc::lower(l["mac"].view()), o.ip = l["ip"].str(), o.networkId = l["network_id"].str();
    for (const char* k : {"display_name", "name", "hostname"})
      if (o.name.empty()) o.name = l[k].str();
    o.until = when(l["lease_expiration_time"] ? l["lease_expiration_time"] : l["lease_expiry"]);
    o.fixed = l["use_fixedip"].flag();
    o.known = l["status"] || l["state"];  // a UniFi device has a state instead
    o.online = l["status"].view() == "online" || l["state"].view() == "CONNECTED";
    if (!o.mac.empty() || !o.ip.empty()) n.leases.push_back(std::move(o));
  }
}
void routes(Json data, Net& n) {
  n.routes.clear();
  for (Json r : data.isArr() ? data : data["items"]) {
    Route o;
    o.to = r["destination"].str(), o.kind = r["origin"].str(), o.table = r["table"].str(), o.note = r["description"].str();
    if (fc::startsWith(o.note, "WAN_DEFAULT_GATEWAY")) o.note = "Default gateway of the connection";
    o.distance = r["distance"].i(-1), o.drop = r["type"].view() == "blackhole";
    for (Json h : r["nexthops"]) o.hops.push_back({h["gateway"].str(), h["interface"].str(), h["in_use"].flag(true), h["weight"].i()});
    n.routes.push_back(std::move(o));
  }
}

void guard(Json data, Net& n) {
  const Json s = data.isArr() ? data[size_t{0}] : data;
  n.guard = {s["ips_mode"].str(), s["enabled_networks"].strings(), static_cast<int>(s["enabled_categories"].size())};
}
void exclusions(Json data, Net& n) {
  n.exclusions.clear();
  const Json s = data.isArr() ? data[size_t{0}] : data;
  auto traffic = [](Exclusion e, Json j) {
    e.way = j["direction"].view() == "src" ? Exclusion::Source : j["direction"].view() == "dest" ? Exclusion::Destination : Exclusion::Both;
    e.mode = j["mode"].str(), e.value = j["value"].str();
    return e;
  };
  for (Json j : s["whitelist"])
    if (!j["value"].view().empty()) n.exclusions.push_back(traffic({}, j));
  for (Json a : s["alerts"]) {
    Exclusion e{a["id"].i64(), a["gid"].i(1), a["signature"].str(), a["category"].str()};
    if (!e.signature) continue;
    if (a["type"].view() == "all") n.exclusions.push_back(e);
    else
      for (Json j : a["tracking"])
        if (!j["value"].view().empty()) n.exclusions.push_back(traffic(e, j));
  }
}
void regions(Json data, Net& n) {
  const Json s = (data.isArr() ? data[size_t{0}] : data)["ip_filtering"];
  n.regions = {s["enabled"].flag(), s["action"].view() == "allow", s["traffic_direction"].str("both")};
  for (const std::string& c : fc::split(s["countries"].view(), ','))
    if (std::string code = fc::trim(c); !code.empty()) n.regions.codes.push_back(std::move(code));
}
void allowed(Json data, Net& n) {
  n.allowed = {};
  static constexpr std::pair<const char*, Band> bands[] = {{"channels_ng", Band::G2}, {"channels_na", Band::G5}, {"channels_6e", Band::G6}};
  auto numbers = [](Json list) {
    std::vector<int> v;
    for (Json c : list)
      if (c.i() > 0) v.push_back(c.i());
    std::sort(v.begin(), v.end());
    v.erase(std::unique(v.begin(), v.end()), v.end());
    return v;
  };
  for (Json d : data) {
    for (const auto& [key, band] : bands)
      for (const int width : {20, 40, 80, 160, 240, 320})
        if (auto v = numbers(d[width == 20 ? std::string(key) : key + ("_" + std::to_string(width))]); !v.empty()) n.allowed.channels[{band, width}] = std::move(v);
    n.allowed.radar = numbers(d["channels_na_dfs"]);
    break;
  }
}
void tuning(Json data, Net& n) {
  n.tuning = {};
  for (Json s : data) {
    const std::vector<std::string> what = s["optimize"].strings();
    n.tuning.on = s["enabled"].flag() && std::find(what.begin(), what.end(), "channel") != what.end();
    for (const std::string& b : s["radios"].strings())
      if (const Band x = bandOf(b); x != Band::None) n.tuning.bands.push_back(x);
    for (const std::string& m : s["exclude_devices"].strings()) n.tuning.except.push_back(fc::lower(m));
    break;
  }
}
void filters(Json data, Net& n) {
  n.filters.clear();
  for (Json f : data) {
    ContentFilter o;
    o.id = f["id"].str(f["_id"].view()), o.name = f["name"].str(), o.schedule = scheduleText(f["schedule"]);
    o.on = f["enabled"].flag(true);
    o.networks = f["network_ids"].strings(), o.clients = f["client_macs"].strings(), o.categories = f["categories"].strings();
    o.blocked = f["block_list"].strings(), o.allowed = f["allow_list"].strings(), o.safe = f["safe_search"].strings();
    o.ads = std::find(o.categories.begin(), o.categories.end(), "ADVERTISEMENT") != o.categories.end();
    n.filters.push_back(std::move(o));
  }
}

void topics(Json data, Net& n) {
  n.topics = data.strings();
  std::sort(n.topics.begin(), n.topics.end(), [](const std::string& a, const std::string& b) { return topicName(a) < topicName(b); });
}

/** The console has a row for each access point that hears a network. Here they are one. */
static std::vector<Neighbour> heard(Json data, const Net& n) {
  std::unordered_map<std::string, Neighbour> all;
  std::unordered_map<std::string, bool> ours;
  for (const Device& d : n.devices)
    for (const Vap& v : d.vaps) ours[v.bssid] = true;
  for (Json r : data) {
    const std::string bssid = fc::lower(r["bssid"].view());
    if (bssid.empty() || ours.count(bssid)) continue;
    const Neighbour::Ear ear{fc::lower(r["ap_mac"].view()), std::clamp(r["signal"].i(-100), -120, 0), when(r["last_seen"])};
    Neighbour& o = all[bssid];
    if (o.heard.empty() || ear.seen > o.seen) {  // it can have moved to another channel: the latest is right
      o.bssid = bssid;
      o.ssid = r["essid"].str();
      o.security = r["security"].str();
      o.maker = r["oui"].str();
      o.channel = r["channel"].i();
      o.band = bandOf(r["band"].str(r["radio"].view()));
      if (o.band == Band::None) o.band = o.channel > 14 ? Band::G5 : Band::G2;
      o.width = std::clamp(r["bw"].i(20), 20, 320);
      o.seen = ear.seen;
      o.unifi = r["is_ubnt"].flag() || r["is_unifi"].flag();
    }
    auto same = std::find_if(o.heard.begin(), o.heard.end(), [&](const Neighbour::Ear& e) { return e.ap == ear.ap; });
    if (same == o.heard.end()) o.heard.push_back(ear);
    else if (ear.seen > same->seen) *same = ear;
  }
  std::vector<Neighbour> v;
  for (auto& [k, o] : all) {
    std::sort(o.heard.begin(), o.heard.end(), [](const Neighbour::Ear& a, const Neighbour::Ear& b) { return a.signal != b.signal ? a.signal > b.signal : a.ap < b.ap; });
    o.signal = o.heard[0].signal, o.by = o.heard[0].ap;
    v.push_back(std::move(o));
  }
  std::sort(v.begin(), v.end(), [](const Neighbour& a, const Neighbour& b) { return a.signal != b.signal ? a.signal > b.signal : a.bssid < b.bssid; });
  return v;
}
void neighbours(Json data, Net& n) { n.neighbours = heard(data, n); }
void around(Json data, Net& n) { n.around = std::make_shared<const std::vector<Neighbour>>(heard(data, n)); }

void scans(Json data, Net& n) {
  n.scans.clear(), n.scanning.clear();
  for (Json d : data) {
    const std::string ap = fc::lower(d["mac"].view());
    const Json quick = d["quick_scan_state"];
    if (quick["in_progress"].flag() || d["quickscan_scanning"].flag()) n.scanning.push_back({ap, false, bandOf(quick["last_band"].view())});
    else if (d["spectrum_scanning"].flag()) n.scanning.push_back({ap, true});
    for (Json s : d["scans"]) {
      Scan o{ap, bandOf(s["radio"].view())};
      o.at = when(s["spectrum_table_time"]);  // one band can have been scanned since the others were
      if (o.at <= 0) o.at = when(d["spectrum_scan_timestamp"]);
      for (Json c : s["spectrum_table"]) {
        const int dbm = c["interference"].i();
        o.channels.push_back({c["channel"].i(), std::clamp(c["width"].i(20), 20, 320), std::clamp(c["utilization"].i(), 0, 100), dbm < 0 && dbm > -120 ? dbm : 0});
      }
      if (!o.channels.empty() && o.band != Band::None) n.scans.push_back(std::move(o));
    }
  }
}

void line(Json data, Net& n) {
  n.line.clear();
  for (Json s : data["wan_status"]["statistics"])
    n.line.push_back({when(s["timestamp"]), s["received_bytes_rate_avg"].num(), s["transmitted_bytes_rate_avg"].num(), s["latency"].num(), s["latency_max"].num(), s["downtime"].flag()});
  std::sort(n.line.begin(), n.line.end(), [](const LinePoint& a, const LinePoint& b) { return a.t < b.t; });
  n.alerts.clear();
  for (Json a : data["internet_alerts"]["data"]) {
    // Titles come with holes in them, and In Headline Style: "{WAN_ID} Packet Loss Detected".
    const std::string title = a["title_raw"].str();
    Alert o{when(a["timestamp"]), "", a["message"].str(), a["severity"].str()};
    for (size_t i = 0; i < title.size();) {
      if (const size_t end = title[i] == '{' ? title.find('}', i) : std::string::npos; end != std::string::npos) {
        const std::string key = title.substr(i + 1, end - i - 1);
        Json v = a["parameters"][key];
        const std::string what = v["name"].str(v["value"].str(v["id"].view()));
        if (i == 0 && key == "WAN_ID") o.wan = v["id"].str("WAN"), o.called = what.empty() ? "Internet" : what;
        else o.title += what;
        i = end + 1;
        continue;
      }
      size_t end = std::min(title.find_first_of(" {", i), title.size());
      if (end == i) end++;
      std::string word = title.substr(i, end - i);
      const bool headline = std::none_of(word.begin() + 1, word.end(), [](unsigned char c) { return isupper(c) || isdigit(c); });
      if (headline && word.size() > 1 && (!o.title.empty() || !o.called.empty())) word[0] = static_cast<char>(tolower(static_cast<unsigned char>(word[0])));
      o.title += word;
      i = end;
    }
    o.title = fc::trim(o.title);
    n.alerts.push_back(std::move(o));
  }
  std::sort(n.alerts.begin(), n.alerts.end(), [](const Alert& a, const Alert& b) { return a.t > b.t; });
}

void speeds(Json data, Net& n) {
  n.speeds.clear();
  for (Json s : data) n.speeds.push_back({when(s["time"]), s["download_mbps"].num(), s["upload_mbps"].num(), s["latency_ms"].num(), s["wan_networkgroup"].str("WAN")});
  std::sort(n.speeds.begin(), n.speeds.end(), [](const SpeedTest& a, const SpeedTest& b) { return a.t < b.t; });
}

void joins(Json data, Net& n) {
  Joins o;
  Json a = data["attempts"];
  o.tried = a["total_attempts"].i();
  o.failed = a["failed_client_connections"].i();
  o.success = a["success_ratio"].num(-1);
  o.association = a["association_ratio"].num(-1);
  o.authentication = a["authentication_ratio"].num(-1);
  o.dhcp = a["dhcp_ratio"].num(-1);
  o.dns = a["dns_ratio"].num(-1);
  for (Json g : data["event_groups"]) {
    const std::string stage = g["failure_stage"].str();
    if (stage == "SUCCESS" || stage.empty()) continue;
    JoinTrouble t;
    t.stage = stage;
    t.t = when(g["start_time"]);
    t.mac = fc::lower(g["client"]["mac"].view());
    t.who = g["client"]["name"].str(g["client"]["hostname"].view());
    for (Json e : g["events"]) {
      if (e["failure_reason"].view() == "SUCCESS") continue;
      t.times++;
      if (t.reason.empty()) t.reason = e["failure_reason"].str(), t.ap = fc::lower(e["ap_mac"].view());
      t.t = std::max(t.t, when(e["start_time"]));
    }
    o.troubles.push_back(std::move(t));
  }
  std::sort(o.troubles.begin(), o.troubles.end(), [](const JoinTrouble& x, const JoinTrouble& y) { return x.t > y.t; });
  n.joins = std::move(o);
}

void wans(Json data, Net& n) {
  for (Json w : data) {
    Json c = w["configuration"];
    const std::string key = c["wan_networkgroup"].str("WAN");
    sold(n, key, c);
    n.sold[key].uptime = w["statistics"]["uptime_percentage"].num(-1);
    n.sold[key].isp = w["details"]["service_provider"]["name"].str();
  }
  dress(n);
}

void models(Json data, Net& n) {
  Json list = data["model_list"].isArr() ? data["model_list"] : data;
  for (Json m : list) {
    const std::string full = m["model_fullName"].str(m["model_abbreviation"].view());
    if (full.empty()) continue;
    for (const char* k : {"model_name", "sku", "model_abbreviation"})
      if (std::string code = m[k].str(); !code.empty()) n.models.emplace(code, full);
  }
  for (Device& d : n.devices)
    if (auto it = n.models.find(d.code); it != n.models.end()) d.model = it->second;
}

bool refused(const fc::JsonDoc& answer) {
  const std::string_view rc = answer.root()["meta"]["rc"].view();
  return !rc.empty() && rc != "ok";
}

void system(Json data, Net& n) {
  for (Json s : data) {
    for (std::string& ip : s["ip_addrs"].strings())
      if (std::find(n.consoleAt.begin(), n.consoleAt.end(), ip) == n.consoleAt.end()) n.consoleAt.push_back(std::move(ip));
    n.console = s["name"].str(s["hostname"].view());
    n.consoleCode = s["ubnt_device_type"].str();
    n.app = s["version"].str();
    n.os = s["console_display_version"].str();
  }
}

void status(Json data, Net& n) {
  n.healthWord = data["health"].str();
  n.health = data["average_satisfaction"].i(-1);
}

}  // namespace read
}  // namespace net
