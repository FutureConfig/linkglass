// What the console has kept: which question brings which history, and how its answer is read. Everything here only
// reads. Long histories come from UniFi Network's own statistics, which hold about twelve weeks; the rest from the
// lists the console keeps of sessions, ports and its own log.
#include "record.h"

#include <array>

#include "live.h"

namespace net {

using fc::Json;

namespace {
const std::string A = "/proxy/network/api/s/default/", V = "/proxy/network/v2/api/site/default/", kSeries = "/proxy/network/v2/api/stats/recent/series";
constexpr double kDay = 86400, kEight = 8 * 3600;

std::string ms(double t) { return fc::fmt("%.0f", t * 1000); }
/** A time in seconds, whichever of the two the console gives it in. 0 if there is none, or none that can be right. */
double seconds(Json j) {
  const double t = j.num() > 1e11 ? j.num() / 1000 : j.num();
  return t > 1e9 && t < 4e9 ? t : 0;
}
float share(double part, double whole) { return whole > 0 ? static_cast<float>(std::clamp(100 * part / whole, 0.0, 100.0)) : -1; }
float percent(Json j) { return j.isNum() ? static_cast<float>(std::clamp(j.num(), 0.0, 100.0)) : -1; }
float dbmOf(Json j) { return j.isNum() && j.num() < 0 ? static_cast<float>(j.num()) : 0; }
bool isMac(std::string_view s) {
  if (s.size() != 17) return false;
  for (size_t i = 0; i < 17; i++)
    if (i % 3 == 2 ? s[i] != ':' : !isxdigit(static_cast<unsigned char>(s[i]))) return false;
  return true;
}
/** "36:80" is channel 36, 80 MHz wide. */
void channelFrom(std::string_view s, int& channel, int& width) {
  const std::string v(s);
  const size_t colon = v.find(':');
  channel = std::clamp(atoi(v.c_str()), 0, 253);
  width = colon == std::string::npos ? 0 : std::clamp(atoi(v.c_str() + colon + 1), 0, 320);
}

/** "fast_roaming_enabled" as a heading: "Fast Roaming Enabled". */
std::string titled(std::string_view s) {
  static const std::map<std::string, const char*> words = {{"ip", "IP"}, {"ips", "IPs"}, {"ipv4", "IPv4"}, {"ipv6", "IPv6"}, {"dns", "DNS"}, {"dhcp", "DHCP"}, {"dhcpd", "DHCP"}, {"dhcpdv6", "DHCPv6"}, {"ssid", "SSID"}, {"ssids", "SSIDs"}, {"vlan", "VLAN"}, {"stp", "STP"}, {"igmp", "IGMP"}, {"mac", "MAC"}, {"wan", "WAN"}, {"lan", "LAN"}, {"wlan", "Wi-Fi"}, {"wlanconf", "Wi-Fi"}, {"wifi", "Wi-Fi"},
                                                        {"vpn", "VPN"}, {"nat", "NAT"}, {"qos", "QoS"}, {"poe", "PoE"}, {"led", "LED"}, {"upnp", "UPnP"}, {"mtu", "MTU"}, {"wpa", "WPA"}, {"wpa3", "WPA3"}, {"ng", "2.4 GHz"}, {"na", "5 GHz"}, {"6e", "6 GHz"}, {"2g", "2.4 GHz"}, {"5g", "5 GHz"}, {"6g", "6 GHz"}, {"ntp", "NTP"}, {"snmp", "SNMP"}, {"ssh", "SSH"}, {"radius", "RADIUS"},
                                                        {"isp", "ISP"}, {"rssi", "RSSI"}, {"networkconf", "Network"}, {"conf", "Settings"}, {"config", "Settings"}, {"id", "ID"}, {"dfs", "DFS"}, {"mdns", "mDNS"}, {"unifi", "UniFi"}, {"dpi", "DPI"}, {"ap", "AP"}, {"aps", "APs"}, {"and", "and"}, {"of", "of"}, {"or", "or"}, {"to", "to"}, {"by", "by"}};
  std::string out;
  for (std::string w : fc::split(fc::lower(s), '_')) {
    if (w.empty()) continue;
    if (const auto it = words.find(w); it != words.end()) w = it->second;
    else w[0] = static_cast<char>(toupper(static_cast<unsigned char>(w[0])));
    out += (out.empty() ? "" : " ") + w;
  }
  return out;
}

/** Asks for one thing and hands what came to `take`. If nothing usable came, `k` says why. */
bool fetch(Source& s, Kept& k, const std::string& path, const std::string* body, const std::function<void(Json)>& take) {
  fc::HttpReply r = body ? s.ask(path, *body, 30000) : s.get(path, 30000);
  const fc::JsonDoc doc(std::move(r.body));
  if (!r.ok() || !doc.ok() || read::refused(doc)) return k.error = trouble(r), false;
  take(doc.root());
  return k.error.clear(), true;
}
bool fetch(Source& s, Kept& k, const std::string& path, const std::function<void(Json)>& take) { return fetch(s, k, path, nullptr, take); }

/**
 * A series from the console's statistics, up to now. The console chooses the steps by how much is asked for at once: five
 * minutes for a day, an hour for a week, eight hours for two months and four days beyond that. So longer ones are
 * asked for in two parts.
 */
bool series(Source& s, Kept& k, const std::string& schema, const std::string& projection, const std::string& filter, int days, const std::function<void(Json)>& take) {
  const double now = fc::unixNow();
  std::vector<double> at = {now - days * kDay, now};
  if (days > 60) at.insert(at.begin() + 1, std::floor((now - days * kDay / 2) / kEight) * kEight);
  for (size_t i = 0; i + 1 < at.size(); i++)
    if (!fetch(s, k, kSeries + "?schema=" + schema + "&start=" + ms(at[i]) + "&end=" + ms(at[i + 1]) + "&projection=" + projection + (filter.empty() ? "" : "&filter=" + filter), take)) return false;
  return true;
}
std::string only(const char* field, const std::string& mac) { return std::string(field) + ".eq(%27" + mac + "%27)"; }
double again(int days) { return days <= 1 ? 120 : days <= 7 ? 600 : 1800; }
}  // namespace

std::string trouble(const fc::HttpReply& r) {
  if (r.status == 404) return "This console doesn't provide this data";
  if (r.status == 401 || r.status == 403) return "The API key has no access to this data";
  if (r.ok()) return "The console gave no usable answer";
  return r.status ? fc::fmt("The console returned error %d", r.status) : "The console isn't responding";
}

// ---- what the figures say -----------------------------------------------------------------------------------
AirPoint average(const std::vector<AirPoint>& v) {
  AirPoint o;
  double time = 0, heard = 0, there = 0, busy = 0, others = 0, retried = 0, signal = 0, good = 0, rated = 0;
  for (const AirPoint& p : v) {
    if (p.busy >= 0) time += p.span, busy += p.busy * p.span, others += std::max(0.f, p.others) * p.span;
    if (p.retries >= 0) retried += p.retries * p.sent, heard += p.sent;
    if (p.signal < 0) signal += p.signal * p.span, there += p.span, o.weakest = std::min(o.weakest, p.weakest);
    if (p.experience >= 0) good += p.experience * p.span, rated += p.span;
    o.sent += p.sent, o.down += p.down, o.up += p.up, o.span += p.span, o.clients = std::max(o.clients, p.clients);
  }
  if (!v.empty()) o.t = v.front().t;
  if (time > 0) o.busy = static_cast<float>(busy / time), o.others = static_cast<float>(others / time);
  if (heard > 0) o.retries = static_cast<float>(retried / heard);
  if (there > 0) o.signal = static_cast<float>(signal / there);
  if (rated > 0) o.experience = static_cast<float>(good / rated);
  return o;
}
std::vector<ClientHistory::Place> ClientHistory::places() const {
  std::map<std::string, std::pair<Place, double>> m;  // and the time its signal was measured
  for (const ClientPoint& p : points)
    for (const ClientPoint::Part& x : p.parts) {
      auto& [o, heard] = m[x.at];
      o.at = x.at, o.seconds += x.seconds;
      if (x.signal < 0) o.signal += static_cast<float>(x.signal * x.seconds), heard += x.seconds;
    }
  std::vector<Place> v;
  for (auto& [ap, x] : m) {
    if (x.second > 0) x.first.signal /= static_cast<float>(x.second);
    v.push_back(x.first);
  }
  std::sort(v.begin(), v.end(), [](const Place& a, const Place& b) { return a.seconds != b.seconds ? a.seconds > b.seconds : a.at < b.at; });
  return v;
}
const PathTimes::Hop* PathTimes::hop(const std::string& mac) const {
  for (const Hop& h : hops)
    if (h.mac == mac) return &h;
  return nullptr;
}
const Ears::Ear* Ears::find(const std::string& by, const std::string& ap, Band b) const {
  const Ear* best = nullptr;
  double latest = 0;
  for (const Ear& e : list)
    if (e.by == by && e.ap == ap && e.band == b) latest = std::max(latest, e.seen);
  for (const Ear& e : list)
    if (e.by == by && e.ap == ap && e.band == b && e.seen > latest - 3600 && (!best || e.signal > best->signal)) best = &e;
  return best;
}
std::string LogEntry::line() const {
  std::string s;
  for (const Piece& p : text) s += p.text;
  return s;
}
bool routing(std::string_view event) { return fc::startsWith(event, "POLICY_BASED_ROUTING"); }

// ---- words --------------------------------------------------------------------------------------------------
std::string settingName(const std::string& property) {
  static const std::map<std::string, const char*> known = {
      {"radio_table.channel", "Channel"}, {"radio_table.ht", "Channel Width"}, {"radio_table.tx_power_mode", "Transmit Power"}, {"radio_table.tx_power", "Transmit Power"}, {"radio_table.min_rssi", "Minimum RSSI"}, {"radio_table.min_rssi_enabled", "Minimum RSSI"},
      {"stp_priority", "Spanning Tree Priority"}, {"stp_version", "Spanning Tree Protocol"}, {"fast_roaming_enabled", "Fast Roaming"}, {"hide_ssid", "Hidden SSID"}, {"enabled_networks", "Networks"}, {"enabled", "Enabled"}, {"name", "Name"}, {"x_passphrase", "Password"},
      {"wpa3_support", "WPA3"}, {"l2_isolation", "Client Isolation"}, {"dhcpd_enabled", "DHCP Server"}, {"dhcpd_start", "DHCP Range Start"}, {"dhcpd_stop", "DHCP Range End"}, {"dhcpd_leasetime", "DHCP Lease Time"}, {"ip_subnet", "Subnet"}, {"use_fixedip", "Fixed IP"}, {"fixed_ip", "Fixed IP"},
      {"port_overrides", "Port Settings"}, {"native_networkconf_id", "Native Network"}, {"poe_mode", "PoE"}, {"igmp_snooping", "IGMP Snooping"}, {"ips_mode", "Intrusion Prevention"}, {"suricata_version", "Intrusion Prevention Engine"}, {"blocked", "Blocked"}, {"networkconf_id", "Network"}};
  std::string p;  // without which one of them it is: "radio_table[ra0].channel"
  int in = 0;
  for (char c : property) {
    if (c == '[') in++;
    if (!in) p += c;
    if (c == ']' && in) in--;
  }
  if (const auto it = known.find(p); it != known.end()) return it->second;
  std::string s = titled(p.substr(p.rfind('.') + 1));
  if (const size_t at = s.rfind(" Enabled"); at != std::string::npos && at + 8 == s.size() && at) s.resize(at);
  return s;
}
std::string sectionName(const std::string& id) {
  static const std::map<std::string, const char*> known = {{"DEVICE", "Device"}, {"WLAN_CONFIGURATION", "Wi-Fi"}, {"NETWORK_CONFIGURATION", "Network"}, {"SETTINGS_SECURITY", "Security"}, {"CLIENT", "Client"}, {"USER", "Client"}};
  if (const auto it = known.find(id); it != known.end()) return it->second;
  std::string s = fc::startsWith(id, "SETTINGS_") ? id.substr(9) : id;
  if (const size_t at = s.rfind("_CONFIGURATION"); at != std::string::npos && at + 14 == s.size() && at) s.resize(at);
  return titled(s);
}
std::string categoryName(const std::string& category) {
  static const std::map<std::string, const char*> known = {{"CLIENT_DEVICES", "Clients"}, {"INTERNET_AND_WAN", "Internet"}, {"UNIFI_DEVICES", "UniFi Devices"}, {"SOFTWARE_UPDATES", "Updates"}, {"UNIFI_ETHERNET_PORTS", "Ports"}, {"VPN", "VPN"}};
  const auto it = known.find(category);
  return it != known.end() ? it->second : titled(category);
}
std::string eventName(const std::string& event) {
  static const std::map<std::string, const char*> known = {
      {"CLIENT_ROAMED", "Wi-Fi Client Roamed"}, {"CLIENT_CONNECTED_WIRELESS", "Wi-Fi Client Connected"}, {"CLIENT_DISCONNECTED_WIRELESS", "Wi-Fi Client Disconnected"}, {"CLIENT_CONNECTED_WIRED", "Wired Client Connected"}, {"CLIENT_DISCONNECTED_WIRED", "Wired Client Disconnected"},
      {"MADE_CHANGES", "Settings Changed"}, {"ADMIN_ACCESS", "Admin Access"}, {"AP_CHANGED_CHANNELS", "AP Channel Change"}, {"DEVICE_UNREACHABLE", "Device Offline"}, {"MULTIPLE_DEVICES_UNREACHABLE", "Multiple Devices Offline"},
      {"NETWORK_WAN_FAILED", "Internet Down"}, {"NETWORK_WAN_FAILED_TEMPORARY", "Internet Temporarily Down"}, {"NETWORK_WAN_FAILED_MULTIPLE_TIMES", "Internet Down Multiple Times"}, {"NETWORK_WAN_RESTORED", "Internet Restored"}, {"NETWORK_FAILED_OVER_TO_BACKUP_WAN", "Internet Failover"}, {"NETWORK_FAILED_OVER_TO_BACKUP_WAN_TEMPORARY", "Temporary Internet Failover"}, {"ISP_PACKET_LOSS", "Internet Packet Loss"},
      {"FIRMWARE_UPDATED", "Device Updated"}, {"FIRMWARE_UPDATE_AVAILABLE", "Device Update Available"}, {"BULK_FIRMWARE_UPDATE_AVAILABLE", "Device Updates Available"}, {"NETWORK_UPDATED", "UniFi Network Updated"},
      {"THREAT_BLOCKED", "Threat Blocked"}, {"THREAT_DETECTED", "Threat Detected"}, {"POLICY_BASED_ROUTING_STARTED", "Policy-Based Route Started"}, {"POLICY_BASED_ROUTING_STOPPED", "Policy-Based Route Stopped"}};
  const auto it = known.find(event);
  return it != known.end() ? it->second : titled(event);
}
bool secretSetting(const std::string& property) {
  const std::string p = fc::lower(property);
  if (p.find("x_") == 0 || p.find(".x_") != std::string::npos || p.find("].x_") != std::string::npos) return true;  // UniFi's own mark for them
  for (const char* w : {"pass", "secret", "psk", "token", "private", "credential", "auth_key", "authkey", "api_key", "apikey", "_key", "key_", "community", "certificate", "pin_code"})
    if (p.find(w) != std::string::npos) return true;
  return false;
}
std::string logQuery(const LogFilter& f, const std::vector<std::string>& events, double from, double to, int page) {
  static const char* const levels[] = {"LOW", "MEDIUM", "HIGH", "VERY_HIGH"};
  fc::JsonOut o;
  o.obj().raw("timestampFrom", ms(from)).raw("timestampTo", ms(to)).n("pageNumber", 0).n("pageSize", page);
  if (!f.category.empty()) o.arr("categories").s({}, f.category).end();
  if (f.severity > 0) {
    o.arr("severities");
    for (int i = std::min(f.severity, 3); i < 4; i++) o.s({}, levels[i]);
    o.end();
  }
  if (!f.mac.empty()) o.arr("clientDeviceMacs").s({}, f.mac).end();
  if (!events.empty()) {
    o.arr("events");
    for (const std::string& e : events) o.s({}, e);
    o.end();
  }
  if (!f.text.empty()) o.s("searchText", f.text);
  return o.end().take();
}

// ---- the answers -------------------------------------------------------------------------------------------
namespace read {

void air(Json series, AirHistory& h) {
  for (Json s : series)
    for (Json p : s["series"])
      for (Json b : p["byRadioBand"]) {
        const Band band = bandOf(b["radioBand"].view());
        if (band == Band::None) continue;
        AirPoint a;
        a.t = seconds(p["timestamp"]), a.span = p["duration"].num() / 1000;
        if (!a.t) continue;
        a.busy = percent(b["avgTotalCuPct"]), a.others = std::min(a.busy, percent(b["avgInterfCuPct"]));  // now and then the console has more for a part than for the whole
        a.sent = b["wifiTxAttemptPackets"].num(), a.retries = share(b["wifiTxRetryPackets"].num(), a.sent);
        a.experience = percent(b["avgClientSatisfactionScore"]);
        a.signal = dbmOf(b["avgClientSignalDbm"]), a.weakest = dbmOf(b["avgWeakestClientSignalDbm"]);
        a.down = b["txBytes"].num(), a.up = b["rxBytes"].num(), a.clients = b["distinctClientCount"].i();
        std::vector<AirPoint>& v = h.radios[band];
        if (!v.empty() && v.back().t >= a.t) v.pop_back();  // where two parts meet
        v.push_back(a);
      }
}
void client(Json series, ClientHistory& h) {
  for (Json s : series)
    for (Json p : s["series"]) {
      ClientPoint c;
      c.t = seconds(p["timestamp"]), c.span = p["duration"].num() / 1000;
      if (!c.t) continue;
      for (Json d : p["byDevice"]) {
        ClientPoint::Part x;
        // It is counted at the client's end: what it received is its download.
        x.at = fc::lower(d["deviceMac"].view()), x.seconds = std::clamp(d["durationMs"].num() / 1000, 0.0, std::max(c.span, 0.0));
        x.sent = d["wifiRxAttemptPackets"].num(), x.retries = share(d["wifiRxRetryPackets"].num(), x.sent);
        x.signal = dbmOf(d["avgSignalDbm"]), x.experience = percent(d["avgSatisfactionScore"]);
        x.down = d["rxBytes"].num(), x.up = d["txBytes"].num();
        double most = -1;
        for (Json b : d["byRadioBand"])
          if (b["durationMs"].num() > most) most = b["durationMs"].num(), x.band = bandOf(b["radioBand"].view()), channelFrom(b["mostCommonChannelDescriptor"].view(), x.channel, x.width);
        if (!x.at.empty()) c.parts.push_back(x);
      }
      std::stable_sort(c.parts.begin(), c.parts.end(), [](const auto& a, const auto& b) { return a.seconds > b.seconds; });
      if (!h.points.empty() && h.points.back().t >= c.t) h.points.pop_back();
      h.points.push_back(std::move(c));
    }
}
void sessions(Json data, Sessions& s) {
  for (Json j : data) {
    Session o;
    o.wired = j["is_wired"].flag();
    o.at = fc::lower(j[o.wired ? "sw_mac" : "ap_mac"].view());
    if (o.at.empty()) continue;  // the gateway's own note about the same time
    o.port = std::clamp(j["sw_port"].i(), 0, 999);
    o.from = seconds(j["assoc_time"]), o.to = o.from + std::max(0.0, j["duration"].num());
    o.ip = j["ip"].str(), o.down = j["tx_bytes"].num(), o.up = j["rx_bytes"].num();
    o.experience = j["satisfaction_avg"].num(-1) > 0 ? std::min(100, j["satisfaction_avg"].i()) : -1;
    for (Json r : j["roaming_sessions"]) {
      Session::Stay x;
      x.t = seconds(r["start_time"]), x.seconds = std::max(0.0, r["duration"].num());
      x.ap = fc::lower(r["ap_mac"].view()), x.band = bandOf(r["radio_band"].view());
      x.experience = r["satisfaction_avg"].num(-1) > 0 ? std::min(100, r["satisfaction_avg"].i()) : -1;
      if (x.t && !x.ap.empty()) o.stays.push_back(x);
    }
    std::stable_sort(o.stays.begin(), o.stays.end(), [](const auto& a, const auto& b) { return a.t < b.t; });
    if (o.from > 0) s.list.push_back(std::move(o));
  }
  std::stable_sort(s.list.begin(), s.list.end(), [](const Session& a, const Session& b) { return a.from > b.from; });
}
void path(Json data, PathTimes& p) {
  for (Json h : data["hops"]) {
    PathTimes::Hop o;
    o.mac = fc::lower(h["mac"].view());
    for (const char* family : {"ipv4", "ipv6"})
      for (Json t : h["pathmon"]["targets"]) {
        if (t["family"].view() != family || t["state"].view() != "reachable" || !t["latencyUs"].isNum()) continue;
        const double took = t["latencyUs"].num() / 1000;
        if (t["type"].view() == "gateway" && o.gateway < 0) o.gateway = took, o.jitter = t["jitterUs"].isNum() ? t["jitterUs"].num() / 1000 : -1;
        if (t["type"].view() == "uplink" && o.next < 0) o.next = took;
      }
    if (!o.mac.empty()) p.hops.push_back(o);
  }
}
void ears(Json data, const std::string& by, Ears& e) {
  for (Json x : data) {
    Ears::Ear o{by, fc::lower(x["mac"].view()), bandOf(x["band"].view()), x["channel"].i(), x["channel_width"].i(), x["signal"].i(), seconds(x["last_seen"])};
    if (!o.ap.empty() && o.ap != by && o.signal < 0) e.list.push_back(o);
  }
}
void wifiClients(Json data, WifiClients& w) {
  for (Json x : data["client_details"]) {
    WifiClients::Row o;
    const Json c = x["client"];
    o.mac = fc::lower(c["mac"].view()), o.name = c["name"].str(c["hostname"].view()), o.ap = fc::lower(x["last_ap_mac"].view());
    o.band = bandOf(x["band"].view()), o.channel = x["channel"].i(), o.width = x["channel_width"].i();
    o.signal = x["signal_avg"].i(), o.experience = x["satisfaction_avg"].i(-1), o.roams = x["roams_count"].i();
    o.retries = percent(x["tx_retries_percentage"]), o.share = std::max(0.f, percent(x["total_traffic_percentage"]));
    const std::string s = x["standard"].str();
    o.standard = fc::startsWith(s, "WIFI_") ? "Wi-Fi " + s.substr(5) : s;
    if (!o.mac.empty()) w.list.push_back(std::move(o));
  }
}
void lines(Json series, LineUsage::Month month, LineUsage& u) {
  std::map<std::string, LineUsage::Month> m;
  std::map<std::pair<std::string, double>, std::array<double, 4>> weights;  // for the averages of a day: sums and time of both
  for (Json s : series)
    for (Json p : s["series"]) {
      const double t = seconds(p["timestamp"]), span = p["duration"].num() / 1000;
      if (!t) continue;
      for (Json g : p["byNetworkGroup"]) {
        const std::string key = g["networkGroup"].str();
        if (key.empty()) continue;
        LineUsage::Month& o = m.try_emplace(key, month).first->second;
        if (!o.since) o.since = t;
        // The steps are eight hours long and begin at UTC's midnight, so each goes to the day that most of it is in. If that
        // is half and half, it is the evening's, and what is still running isn't tomorrow's.
        const double day = fc::midnight(std::clamp(std::min(t + span / 2 - 1, fc::unixNow()), month.from, month.to - 1));
        if (o.days.empty() || o.days.back().from != day) o.days.push_back({day, fc::midnight(day + 12 * 3600, -1)});
        LineUsage::Day& d = o.days.back();
        const double down = g["rxBytes"].num(), up = g["txBytes"].num();
        d.down += down, d.up += up, o.down += down, o.up += up;
        d.topDown = std::max(d.topDown, g["maxRxRateBps"].num() / 8), d.topUp = std::max(d.topUp, g["maxTxRateBps"].num() / 8);
        std::array<double, 4>& w = weights[{key, day}];
        if (g["avgLatencyMs"].num() > 0) w[0] += g["avgLatencyMs"].num() * span, w[1] += span, d.latency = static_cast<float>(w[0] / w[1]);
        if (g["avgAvailabilityPct"].isNum()) w[2] += g["avgAvailabilityPct"].num() * span, w[3] += span, d.availability = static_cast<float>(w[2] / w[3]);
      }
    }
  for (auto& [key, o] : m) {
    std::vector<LineUsage::Month>& v = u.lines[key];
    std::erase_if(v, [&](const LineUsage::Month& x) { return x.from == o.from; });
    v.push_back(std::move(o));
    std::sort(v.begin(), v.end(), [](const auto& a, const auto& b) { return a.from < b.from; });
  }
}
void macs(Json data, MacTable& m) {
  for (Json d : data)
    for (Json p : d["ports"]) {
      std::vector<MacTable::Entry>& v = m.ports[p["port_idx"].i()];
      for (Json x : p["mac_table"]) v.push_back({fc::lower(x["mac"].view()), x["vlan"].i(), x["age"].num()});
      std::stable_sort(v.begin(), v.end(), [](const auto& a, const auto& b) { return a.age < b.age; });
    }
}
void counts(Json data, LogCounts& c) {
  for (Json x : data["events"]) c.events[x["name"].str()] += x["count"].i();
  for (Json x : data["categories"]) c.categories[x["name"].str()] += x["count"].i();
}

namespace {
/** "FE", "GbE" and "2.5 GbE" in the log, "GE" and "2P5GE" elsewhere. */
int mbpsOf(std::string_view media) {
  static const std::map<std::string_view, int> known = {{"FE", 100}, {"GE", 1000}, {"GbE", 1000}, {"2P5GE", 2500}, {"SFP", 1000}, {"SFP+", 10000}, {"SFP28", 25000}, {"QSFP", 40000}, {"QSFP28", 100000}};
  if (const auto it = known.find(media); it != known.end()) return it->second;
  const double n = atof(std::string(media).c_str());
  return n > 0 && n <= 800 && media.ends_with("E") ? static_cast<int>(n * 1000) : 0;
}
/** What stands in for a "{NAME}" in one of the console's sentences. */
std::string said(std::string_view key, Json p, bool channel) {
  if (key == "SETTING_NAME") return settingName(p["id"].str());
  if (key == "SECTION") {
    const std::string s = sectionName(p["id"].str(p["name"].view()));
    return s.size() > 1 && islower(static_cast<unsigned char>(s[1])) && s.find('-') == std::string::npos ? fc::lower(s) : s;
  }
  if (key == "ADMIN" && (p["id"].view() == "UNKNOWN" || p["name"].view().empty())) return channel ? "Channel AI" : "UniFi Network";
  const std::string s = p["name"].str(p["id"].view());
  if (key == "CONNECTION_SPEED" && mbpsOf(s)) return speedName(mbpsOf(s));
  return p["enclosed_with_brackets"].flag() && !s.empty() ? "(" + s + ")" : s;
}
std::string platformOf(Json p) {
  static const std::map<std::string, const char*> known = {{"web", "Web"}, {"ios", "iOS"}, {"android", "Android"}, {"api", "API"}};
  const std::string s = p["name"].str(p["id"].view());
  const auto it = known.find(fc::lower(s));
  return it != known.end() ? it->second : s;
}
/** "WiFi" the way the rest of the app spells it. */
std::string spelled(std::string s) {
  for (size_t at; (at = s.find("WiFi")) != std::string::npos;) s.replace(at, 4, "Wi-Fi");
  return s;
}
}  // namespace

LogEntry entry(Json e) {
  static const char* const levels[] = {"LOW", "MEDIUM", "HIGH", "VERY_HIGH"};
  LogEntry o;
  const Json p = e["parameters"];
  o.id = e["id"].str(), o.event = e["event"].str(e["key"].view()), o.category = e["category"].str(), o.t = seconds(e["timestamp"]);
  for (int i = 0; i < 4; i++)
    if (e["severity"].view() == levels[i]) o.severity = i;
  const bool channel = p["SETTING_NAME"]["id"].view() == "radio_table.channel";
  auto fill = [&](std::string_view raw, const std::function<void(LogEntry::Piece)>& put) {
    while (!raw.empty()) {
      const size_t a = raw.find('{'), b = a == std::string_view::npos ? a : raw.find('}', a);
      if (b == std::string_view::npos) return put({std::string(raw)});
      if (a) put({std::string(raw.substr(0, a))});
      const std::string_view key = raw.substr(a + 1, b - a - 1);
      const std::string id = fc::lower(p[key]["id"].view());
      const bool about = isMac(id) && (key.find("CLIENT") != std::string_view::npos || key.find("DEVICE") != std::string_view::npos || key == "OBJECT");
      put({said(key, p[key], channel), about ? id : "", true});
      raw.remove_prefix(b + 1);
    }
  };
  fill(e["title_raw"].str(e["title"].view()), [&](const LogEntry::Piece& x) { o.title += x.text; });
  // With a threat whose other end is an address on the internet, the console has the client at both ends.
  const bool both = isMac(fc::lower(p["SRC_CLIENT"]["id"].view())) && p["SRC_CLIENT"]["id"].view() == p["DST_CLIENT"]["id"].view();
  std::string message = e["message_raw"].str(e["message"].view());
  constexpr std::string_view kBoth = "from {SRC_CLIENT} to {DST_CLIENT}";
  if (const size_t at = message.find(kBoth); both && at != std::string::npos) message.replace(at, kBoth.size(), "on {DST_CLIENT}");
  fill(message, [&](LogEntry::Piece x) {
    if (!x.name) x.text = spelled(std::move(x.text));
    if (!x.text.empty()) o.text.push_back(std::move(x));
  });
  if (!o.text.empty() && !o.text.back().name && o.text.back().text.ends_with(": ")) {  // "... settings. Source IP: " and then nothing
    std::string& s = o.text.back().text;
    if (const size_t at = s.rfind(". "); at != std::string::npos) s.resize(at + 1);
  }
  o.title = spelled(fc::trim(o.title));
  if (o.title.empty()) o.title = titled(o.event);
  auto mac = [&](std::initializer_list<const char*> keys) {
    for (const char* k : keys)
      if (const std::string id = fc::lower(p[k]["id"].view()); isMac(id)) return id;
    return std::string();
  };
  o.client = mac({"CLIENT", "SRC_CLIENT", "DST_CLIENT"}), o.device = mac({"DEVICE_TO", "DEVICE_WITH_PORT", "OBJECT", "DEVICE"});
  o.port = std::clamp(p["PORT"]["id"].i(p["PORT"]["name"].i()), 0, 999);
  o.before = mac({"DEVICE_FROM"}), o.band = bandOf(p["RADIO_BAND"]["name"].view()), o.bandBefore = bandOf(p["PREVIOUS_RADIO_BAND"]["name"].view());
  if (p["ADMIN"] || o.category == "AUDIT") {
    o.automatic = p["ADMIN"]["id"].view() == "UNKNOWN" || p["ADMIN"]["name"].view().empty();
    o.who = said("ADMIN", p["ADMIN"], channel);
    o.activity = p["ADMIN_ACTIVITY_ID"]["id"].str(), o.platform = platformOf(p["PLATFORM"]);
    if (o.category == "AUDIT") o.ip = p["IP"]["name"].str();
    if (e["message_raw"].view().find("{OBJECT}") != std::string_view::npos) o.object = said("OBJECT", p["OBJECT"], channel);  // otherwise it is a name of the console's own
    o.section = p["SECTION"] ? sectionName(p["SECTION"]["id"].str(p["SECTION"]["name"].view())) : "", o.setting = p["SETTING_NAME"] ? settingName(p["SETTING_NAME"]["id"].str()) : "";
    o.count = std::clamp(p["COUNT"]["name"].i(p["COUNT"]["id"].i()), 0, 9999);
  }
  static const std::pair<const char*, const char*> shown[] = {{"WLAN", "SSID"}, {"NETWORK", "Network"}, {"IP", "IP Address"}, {"DEVICE_FROM", "Previous Access Point"}, {"DEVICE_TO", "Access Point"}, {"CHANNEL", "Channel"}, {"PREVIOUS_CHANNEL", "Previous Channel"}, {"CHANNEL_WIDTH", "Channel Width"}, {"RADIO_BAND", "Band"}, {"PREVIOUS_RADIO_BAND", "Previous Band"},
                                                              {"SIGNAL_STRENGTH", "Signal"}, {"PREVIOUS_SIGNAL_STRENGTH", "Previous Signal"}, {"AVG_UTILIZATION", "Channel Utilisation"}, {"AVG_INTERFERENCE", "Interference"}, {"CONNECTION_SPEED", "Link Speed"}, {"DURATION", "Time Connected"}, {"DATA_DOWN", "Downloaded"}, {"DATA_UP", "Uploaded"},
                                                              {"SRC_CLIENT", "Source"}, {"DST_CLIENT", "Destination"}, {"SRC_IP", "Source"}, {"DST_IP", "Destination"}, {"WAN_ID", "Internet Connection"}, {"ISP_NAME", "ISP"}, {"FAILOVER_WAN_ID", "Failover Connection"}, {"FAILOVER_ISP_NAME", "Failover ISP"}, {"PREVIOUS_VERSION", "Previous Version"}, {"VERSION", "Version"}, {"INTERFACE", "Interface"}, {"PORT", "Port"}};
  for (const auto& [key, name] : shown) {
    const std::string_view k = key;
    const Json x = p[key];
    std::string v = x["name"].str();
    if (v.empty() || (k == "IP" && !o.ip.empty()) || (both && k.ends_with("_CLIENT"))) continue;
    if (k.find("RADIO_BAND") != std::string_view::npos) v = bandOf(v) == Band::None ? v : bandName(bandOf(v));
    if (k.find("SIGNAL") != std::string_view::npos) v = "\xE2\x88\x92" + std::to_string(std::abs(atoi(v.c_str()))) + " dBm";
    if (k == "CHANNEL_WIDTH") v += " MHz";
    if (k == "AVG_UTILIZATION" || k == "AVG_INTERFERENCE") v += v.find('%') == std::string::npos ? "%" : "";
    if (k == "CONNECTION_SPEED" && mbpsOf(v)) v = speedName(mbpsOf(v));
    if (k == "DURATION" && x["id"].num() > 0) v = fc::spanOf(x["id"].num());
    o.facts.push_back({name, v});
  }
  return o;
}
bool plug(const LogEntry& e, Json raw, PortEvent& p) {
  if (e.event != "CLIENT_CONNECTED_WIRED" && e.event != "CLIENT_DISCONNECTED_WIRED") return false;
  const Json v = raw["parameters"];
  p.kind = e.event == "CLIENT_CONNECTED_WIRED" ? PortEvent::In : PortEvent::Out, p.t = e.t, p.device = e.device, p.port = e.port, p.mac = e.client;
  p.name = v["CLIENT"]["name"].str(), p.speed = mbpsOf(v["CONNECTION_SPEED"]["name"].view()), p.seconds = v["DURATION"]["id"].num();
  return p.t && p.port > 0 && !p.device.empty();
}
void plugs(Json data, PortHistory& h) {
  for (Json x : data) {
    static const std::map<std::string_view, PortEvent::Kind> kinds = {{"CLIENT_CONNECTED", PortEvent::In}, {"DEVICE_CONNECTED", PortEvent::In}, {"CLIENT_DISCONNECTED", PortEvent::Out}, {"DEVICE_DISCONNECTED", PortEvent::Out}, {"ANOMALY_STARTED", PortEvent::Trouble}, {"ANOMALY_ENDED", PortEvent::Over}, {"CONFIG_MODIFIED", PortEvent::Settings}};
    const auto kind = kinds.find(x["type"].view());
    if (kind == kinds.end()) continue;
    PortEvent p{kind->second, seconds(x["timestamp"]), fc::lower(x["source_mac"].view()), std::clamp(x["port_idx"].i(), 0, 999), fc::lower(x["mac"].view()), x["name"].str(), titled(x["anomaly_type"].view())};
    // The log tells the same with more to it.
    const bool twice = std::any_of(h.list.begin(), h.list.end(), [&](const PortEvent& o) { return o.device == p.device && o.port == p.port && o.kind == p.kind && o.mac == p.mac && std::abs(o.t - p.t) < 120; });
    if (p.t && p.port > 0 && !p.device.empty() && !twice) h.list.push_back(std::move(p));
  }
}
void settle(PortHistory& h) {
  std::stable_sort(h.list.begin(), h.list.end(), [](const PortEvent& a, const PortEvent& b) { return a.t > b.t; });
  // The log is minutes late with some of what the list of the ports told at once. Whoever left a port twice without coming
  // back in between left it once: at the earlier time, and with everything that either knows.
  std::vector<PortEvent> v;
  for (PortEvent& e : h.list) {
    const bool moves = e.kind == PortEvent::In || e.kind == PortEvent::Out;
    const auto next = std::find_if(v.rbegin(), v.rend(), [&](const PortEvent& o) { return o.device == e.device && o.port == e.port && o.mac == e.mac && (o.kind == PortEvent::In || o.kind == PortEvent::Out); });
    if (moves && !e.mac.empty() && next != v.rend() && next->kind == e.kind && next->t - e.t < 1800) {
      next->t = e.t;
      if (next->name.empty()) next->name = std::move(e.name);
      if (!next->speed) next->speed = e.speed;
      if (next->seconds <= 0) next->seconds = e.seconds;
    } else {
      v.push_back(std::move(e));
    }
  }
  std::stable_sort(v.begin(), v.end(), [](const PortEvent& a, const PortEvent& b) { return a.t > b.t; });
  h.list = std::move(v);
}
void values(Json data, AuditValues& v) {
  v.who = data["admin"]["name"].str(), v.ip = data["ip"].str(), v.platform = data["platform"].str();
  for (Json u : data["updates"]) {
    AuditValues::Change c;
    c.property = u["property_path"].str(u["property"].view());
    c.kind = u["type"].view() == "ADD" ? AuditValues::Change::Add : u["type"].view() == "REMOVE" || u["type"].view() == "DELETE" ? AuditValues::Change::Remove : AuditValues::Change::Update;
    c.item = u["collection_key_value_reference_name"].str(u["collection_key_value"].view());
    c.secret = secretSetting(c.property) || secretSetting(u["property"].str());
    auto text = [&](const char* value, const char* named) -> std::string {
      const Json j = u[value];
      if (!j || c.secret) return "";
      if (const std::string s = u[named].str(); !s.empty()) return s;
      std::string s;
      if (j.isArr()) {
        size_t n = 0;
        for (Json x : j)
          if (!x.isObj() && !x.isArr() && n++ < 12) s += (s.empty() ? "" : ", ") + x.str();
        return n ? s + (j.size() > 12 ? fc::fmt(" and %d more", static_cast<int>(j.size()) - 12) : "") : j.size() ? fc::plural(static_cast<long long>(j.size()), "entry", "entries") : "None";
      }
      if (j.isObj()) return "Changed";  // whatever is in there may be a secret of its own
      if (!j.isStr() && !j.isNum()) return j.flag() ? "On" : "Off";
      if (c.property.ends_with("leasetime") && j.num() > 0) return leaseText(j.num());
      s = j.str();
      if (s.size() <= 200) return s;
      size_t end = 200;
      while (end && (s[end] & 0xC0) == 0x80) end--;  // not in the middle of a letter
      return s.substr(0, end) + "\xE2\x80\xA6";
    };
    c.from = text("old_value", "old_value_reference_name"), c.to = text("new_value", "new_value_reference_name");
    v.changes.push_back(std::move(c));
  }
}
void channels(Json data, ChannelChanges& c) {
  for (Json e : data) {
    const Json p = e["parameters"];
    const double t = seconds(e["timestamp"]);
    if (!t) continue;
    if (e["event"].view() == "MADE_CHANGES" && p["SETTING_NAME"]["id"].view() == "radio_table.channel") {
      const bool own = p["ADMIN"]["id"].view() == "UNKNOWN";
      c.list.push_back({t, p["ADMIN_ACTIVITY_ID"]["id"].str(), fc::lower(p["OBJECT"]["id"].view()), own ? "" : p["ADMIN"]["name"].str()});
    } else if (e["event"].view() == "AP_CHANGED_CHANNELS") {
      ChannelChange o{t, "", fc::lower(p["DEVICE"]["id"].view()), "", bandOf(p["CHANNEL"]["radio_band"].view()), p["PREVIOUS_CHANNEL"]["name"].i(), p["CHANNEL"]["name"].i()};
      // The access point reports what the console has just had it do.
      ChannelChange* same = nullptr;
      for (ChannelChange& x : c.list)
        if (!x.id.empty() && !x.to && x.ap == o.ap && std::abs(x.t - t) < 600 && (!same || std::abs(x.t - t) < std::abs(same->t - t))) same = &x;
      if (same) same->band = o.band, same->from = o.from, same->to = o.to;
      else if (o.to) c.list.push_back(std::move(o));
    }
  }
  std::stable_sort(c.list.begin(), c.list.end(), [](const auto& a, const auto& b) { return a.t > b.t; });
}
bool channelValues(Json data, ChannelChange& c) {
  for (Json u : data["updates"])
    if (u["property"].view() == "radio_table.channel") {
      const std::string band = u["collection_key_value_reference_name"].str();
      for (Band b : {Band::G2, Band::G5, Band::G6})
        if (band == bandName(b)) c.band = b;
      return c.from = u["old_value"].i(), c.to = u["new_value"].i(), c.to > 0;
    }
  return false;
}
}  // namespace read

// ---- the questions -----------------------------------------------------------------------------------------
std::shared_ptr<const AirHistory> Past::air(const std::string& ap, int days) {
  return keep<AirHistory>(fc::fmt("air %d ", days) + ap, again(days), [ap, days](Source& s, AirHistory& h) {
    AirHistory next;
    if (series(s, h, "wirelessBySiteByDevice", "nested(byRadioBand)", only("deviceMac", ap), days, [&](Json j) { read::air(j, next); })) h = std::move(next), h.at = fc::unixNow();
  });
}
std::shared_ptr<const ClientHistory> Past::client(const std::string& mac, int days) {
  return keep<ClientHistory>(fc::fmt("client %d ", days) + mac, again(days), [mac, days](Source& s, ClientHistory& h) {
    ClientHistory next;
    if (series(s, h, "activityBySiteByClient", "nested(byDevice)", only("clientId", mac), days, [&](Json j) { read::client(j, next); })) h = std::move(next), h.at = fc::unixNow();
  });
}
std::shared_ptr<const Sessions> Past::sessions(const std::string& mac, int days) {
  return keep<Sessions>(fc::fmt("sessions %d ", days) + mac, 60, [mac, days](Source& s, Sessions& h) {
    Sessions next;
    const double now = fc::unixNow();
    // The console goes by when a session began, and one from long before may have lasted into this time. It keeps 90 days.
    if (!fetch(s, h, A + fc::fmt("stat/session?type=all&mac=%s&start=%.0f&end=%.0f", mac.c_str(), now - 100 * kDay, now), [&](Json j) { read::sessions(j["data"], next); })) return;
    std::erase_if(next.list, [&](const Session& x) { return x.to < now - days * kDay; });
    h = std::move(next), h.at = now;
  });
}
std::shared_ptr<const PathTimes> Past::path(const std::string& mac) {
  return keep<PathTimes>("path " + mac, 10, [mac](Source& s, PathTimes& h) {
    PathTimes next;
    const double now = fc::unixNow();
    if (fetch(s, h, V + "observability/client/" + mac + "/topology/at/" + ms(now), [&](Json j) { read::path(j, next); })) h = std::move(next), h.at = now;
  });
}
std::shared_ptr<const Ears> Past::ears(const std::vector<std::string>& aps) {
  return keep<Ears>("ears " + std::to_string(aps.size()), 120, [aps](Source& s, Ears& h) {
    Ears next;
    for (const std::string& ap : aps)
      if (!fetch(s, h, V + "observability/ap/" + ap + "/neighbors", [&](Json j) { read::ears(j.isArr() ? j : j["data"], ap, next); })) return;
    h = std::move(next), h.at = fc::unixNow();
  });
}
std::shared_ptr<const WifiClients> Past::wifiClients(int days) {
  return keep<WifiClients>(fc::fmt("wifi clients %d", days), again(days), [days](Source& s, WifiClients& h) {
    WifiClients next;
    const double now = fc::unixNow();
    if (fetch(s, h, V + "wifi-stats/details?start=" + ms(now - days * kDay) + "&end=" + ms(now), [&](Json j) { read::wifiClients(j, next); })) h = std::move(next), h.at = now;
  });
}
std::shared_ptr<const ChannelChanges> Past::channels() {
  return keep<ChannelChanges>("channels", 600, [](Source& s, ChannelChanges& h) {
    const double now = fc::unixNow();
    if (now - h.listed > 590) {
      ChannelChanges next;
      LogFilter audit;
      audit.category = "AUDIT";
      const std::string path = V + "system-log/all", made = logQuery(audit, {"MADE_CHANGES"}, now - 90 * kDay, now, 1000), moved = logQuery({}, {"AP_CHANGED_CHANNELS"}, now - 90 * kDay, now, 1000);
      for (const std::string* q : {&made, &moved})
        if (!fetch(s, h, path, q, [&](Json j) { read::channels(j["data"], next); })) return;
      for (ChannelChange& c : next.list)  // what was looked up before
        if (!c.id.empty() && !c.to)
          for (const ChannelChange& old : h.list)
            if (old.id == c.id && old.to) c = old;
      next.listed = now;
      h = std::move(next);
    }
    // The audit keeps the channels of each change under an address of its own: the latest first, a few at a time.
    int left = 8;
    for (auto c = h.list.begin(); c != h.list.end() && left;) {
      if (c->id.empty() || c->to) {
        ++c;
        continue;
      }
      bool about = false;
      left--;
      Kept no;
      if (!fetch(s, no, V + "system-log/admin-activity/" + c->id, [&](Json j) { about = read::channelValues(j, *c); }) && no.error != trouble({.status = 404})) return void(h.error = no.error);
      about ? ++c : c = h.list.erase(c);
    }
    h.at = now, h.more = !left;
  });
}
std::shared_ptr<const LineUsage> Past::lines() {
  return keep<LineUsage>("lines", 600, [](Source& s, LineUsage& h) {
    const double now = fc::unixNow();
    double from = fc::midnight(now, fc::wallOf(now).day - 1), to = fc::midnight(from + 40 * kDay, fc::wallOf(from + 40 * kDay).day - 1);
    const double had = h.at;
    for (int back = 0; back < 4 && (!back || had < to + kDay); back++) {  // the last hours of a month come in when it is over
      const fc::Wall w = fc::wallOf(from + 3600);
      const LineUsage::Month month{w.year, w.month, from, to};
      if (!fetch(s, h, kSeries + "?schema=wanBySite&start=" + ms(from) + "&end=" + ms(std::min(now, to)) + "&projection=nested(byNetworkGroup)", [&](Json j) { read::lines(j, month, h); })) return;
      to = from, from = fc::midnight(from - 3600, fc::wallOf(from - 3600).day - 1);
    }
    h.at = now;
  });
}
std::shared_ptr<const PortHistory> Past::plugs() {
  return keep<PortHistory>("plugs", 60, [](Source& s, PortHistory& h) {
    const double now = fc::unixNow();
    PortHistory next;
    const std::string wired = logQuery({}, {"CLIENT_CONNECTED_WIRED", "CLIENT_DISCONNECTED_WIRED"}, now - 90 * kDay, now, 1000);
    const bool log = fetch(s, h, V + "system-log/all", &wired, [&](Json j) {
      for (Json e : j["data"])
        if (PortEvent p; read::plug(read::entry(e), e, p)) next.list.push_back(std::move(p));
    });
    if (!fetch(s, h, V + "ports/history/timeline?start=" + ms(now - 90 * kDay) + "&end=" + ms(now), [&](Json j) { read::plugs(j.isArr() ? j : j["data"], next); }) && !log) return;
    read::settle(next);
    h = std::move(next), h.at = now;
  });
}
std::shared_ptr<const MacTable> Past::macs(const std::string& device, const std::vector<int>& ports) {
  std::string key = "macs " + device;
  for (int p : ports) key += " " + std::to_string(p);
  return keep<MacTable>(key, 15, [device, ports](Source& s, MacTable& h) {
    fc::JsonOut q;
    q.arr().obj().s("mac", device).arr("ports");
    for (int p : ports) q.n({}, p);
    const std::string body = q.end().end().end().take();
    MacTable next;
    if (fetch(s, h, V + "ports/mac-tables", &body, [&](Json j) { read::macs(j, next); })) h = std::move(next), h.at = fc::unixNow();
  });
}
std::shared_ptr<const AuditValues> Past::audit(const std::string& id) {
  return keep<AuditValues>("audit " + id, kForever, [id](Source& s, AuditValues& h) {
    AuditValues next;
    if (fetch(s, h, V + "system-log/admin-activity/" + id, [&](Json j) { read::values(j, next); })) h = std::move(next), h.at = fc::unixNow();
  });
}
std::shared_ptr<const LogCounts> Past::counts() {
  return keep<LogCounts>("counts", 120, [](Source& s, LogCounts& h) {
    LogCounts next;
    const double now = fc::unixNow();
    const std::string all = "{\"timestampFrom\":" + ms(now - 90 * kDay) + ",\"timestampTo\":" + ms(now) + "}";
    if (fetch(s, h, V + "system-log/count", &all, [&](Json j) { read::counts(j, next); })) h = std::move(next), h.at = now;
  });
}

}  // namespace net
