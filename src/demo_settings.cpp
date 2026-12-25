#include "demo_settings.h"

#include <set>

#include "demo_items.h"
#include "demo_policies.h"
#include "send.h"

namespace net {

using fc::Json;
using fc::JsonOut;
using sending::copy;

namespace {
bool oneOf(std::string_view s, std::initializer_list<std::string_view> all) { return std::find(all.begin(), all.end(), s) != all.end(); }
bool onlyThese(Json o, const std::set<std::string_view>& known) {
  for (Json c : o)
    if (!c || !known.count(c.key())) return false;
  return o.isObj();
}
/** The first channels of those that make up a wide one. */
std::vector<int> channels(bool five, int width) {
  std::vector<int> v;
  if (!five) {
    for (int c = 1; c <= 11 && width <= 40; c++) v.push_back(c);
    return v;
  }
  auto add = [&](int from, int to) { for (int c = from; c <= to; c += 4) v.push_back(c); };
  add(36, 64), add(100, width == 160 ? 128 : 144);
  if (width < 160) add(149, width == 20 ? 165 : 161);
  return v;
}
}  // namespace

std::string channelRow() {
  JsonOut o;
  o.obj().s("key", "US").s("code", "840").s("name", "United States");
  auto list = [&](const std::string& key, const std::vector<int>& v) {
    o.arr(key);
    for (int c : v) o.n({}, c);
    o.end();
  };
  for (const int width : {20, 40, 80, 160}) {
    const std::string end = width == 20 ? "" : "_" + std::to_string(width);
    if (width <= 40) list("channels_ng" + end, channels(false, width));
    list("channels_na" + end, channels(true, width));
  }
  std::vector<int> radar = channels(true, 20);
  std::erase_if(radar, [](int c) { return c < 52 || c > 144; });
  list("channels_na_dfs", radar);
  return o.arr("channels_6e").end().end().take();
}

std::string takePorts(Json sent, const std::vector<Socket>& sockets, std::string& kept) {
  static const std::set<std::string_view> known = {"port_idx", "name", "poe_mode", "forward", "native_networkconf_id", "tagged_vlan_mgmt", "excluded_networkconf_ids", "voice_networkconf_id", "autoneg", "speed", "full_duplex",
                                                   "setting_preference", "port_security_enabled", "port_security_mac_address", "isolation", "op_mode", "mirror_port_idx", "stp_port_mode", "portconf_id"};
  if (!sent.isArr()) return "api.err.InvalidPayload";
  std::set<int> met;
  JsonOut o;
  o.arr();
  for (Json e : sent) {
    const auto s = std::find_if(sockets.begin(), sockets.end(), [&](const Socket& x) { return x.idx == e["port_idx"].i(); });
    if (s == sockets.end() || !met.insert(s->idx).second || !onlyThese(e, known)) return "api.err.InvalidPayload";
    const std::string_view way = e["forward"].view(), tagged = e["tagged_vlan_mgmt"].view(), lan = e["native_networkconf_id"].view(), poe = e["poe_mode"].view();
    auto real = [](std::string_view id) { return std::find(kHouseNets.begin(), kHouseNets.end(), id) != kHouseNets.end(); };
    if (e["name"] && (e["name"].view().empty() || fc::lengthOf(e["name"].view()) > 128)) return "api.err.InvalidPortName";
    if ((!way.empty() && !oneOf(way, {"all", "customize", "native", "disabled"})) || (!tagged.empty() && !oneOf(tagged, {"auto", "block_all", "custom"})) || (!lan.empty() && !real(lan))) return "api.err.InvalidPortOverride";
    for (Json id : e["excluded_networkconf_ids"])
      if (!real(id.view())) return "api.err.InvalidPortOverride";
    if (e["poe_mode"] && (!s->poe || !oneOf(poe, {"auto", "off"}))) return "api.err.InvalidPoeMode";
    if (e["autoneg"] && !e["autoneg"].flag()) {
      const std::pair<int, int> bits[] = {{1, 10}, {3, 100}, {5, 1000}, {6, 2500}, {7, 5000}, {8, 10000}, {13, 25000}};
      if (!e["full_duplex"].flag() || std::none_of(std::begin(bits), std::end(bits), [&](const auto& b) { return b.second == e["speed"].i() && (s->caps >> b.first & 1); })) return "api.err.InvalidPortSpeed";
    } else if (e["speed"]) {
      return "api.err.InvalidPortSpeed";
    }
    // A port that is only told to be off, and not closed to everybody as well, comes back open.
    const bool closed = e["port_security_enabled"].flag() && e["port_security_mac_address"].isArr() && !e["port_security_mac_address"].size();
    o.obj();
    for (Json c : e)
      if (c.key() == "forward" && way == "disabled" && !closed) o.s("forward", "all");
      else if (c.key() != "excluded_networkconf_ids" || c.size()) copy(o, c.key(), c);
    if (!way.empty() && !e["voice_networkconf_id"]) o.s("voice_networkconf_id", "");
    o.end();
  }
  kept = o.end().take();
  return "";
}

std::string takeRadios(Json sent, Json now, std::string& kept) {
  static const std::set<std::string_view> known = {"name", "radio", "channel", "ht", "tx_power_mode", "tx_power", "min_rssi_enabled", "min_rssi", "antenna_gain", "antenna_id", "vwire_enabled", "hard_noise_floor_enabled", "sens_level_enabled",
                                                   "sens_level", "loadbalance_enabled", "maxsta", "backup_channel", "channel_optimization_enabled", "radio_identifiers", "assisted_roaming_enabled", "assisted_roaming_rssi"};
  if (!sent.isArr() || sent.size() != now.size()) return "api.err.InvalidRadioTable";  // whoever is left out could lose its settings
  JsonOut o;
  o.arr();
  for (Json was : now) {
    Json e;
    for (Json x : sent)
      if (x["name"].view() == was["name"].view() && x["radio"].view() == was["radio"].view()) e = x;
    if (!e || !onlyThese(e, known)) return "api.err.InvalidRadioTable";
    const bool five = was["radio"].view() == "na", custom = e["tx_power_mode"].view() == "custom", least = e["min_rssi_enabled"].flag();
    const int width = atoi(e["ht"].str().c_str()), power = e["tx_power"].i(), floor = e["min_rssi"].i();
    const auto can = channels(five, width);
    if (!e["ht"].isStr() || !oneOf(e["ht"].view(), {"20", "40", "80", "160"}) || (!five && width > 40) || (width == 160 && !was["has_ht160"].flag())) return "api.err.InvalidChannelWidth";
    if (e["channel"].isStr() ? e["channel"].view() != "auto" : std::find(can.begin(), can.end(), e["channel"].i()) == can.end()) return "api.err.InvalidChannel";
    if (!oneOf(e["tx_power_mode"].view(), {"auto", "high", "medium", "low", "custom", "disabled"}) || custom != static_cast<bool>(e["tx_power"]) || (custom && (power < was["min_txpower"].i() || power > was["max_txpower"].i()))) return "api.err.InvalidTxPower";
    if (least != static_cast<bool>(e["min_rssi"]) || (least && (floor < -90 || floor > -67))) return "api.err.InvalidMinRssi";
    o.obj();
    for (Json c : was)
      if (!known.count(c.key())) copy(o, c.key(), c);
    for (Json c : e) copy(o, c.key(), c);
    o.end();
  }
  kept = o.end().take();
  return "";
}

std::string takeWifi(Json sent, Json now, std::string& kept) {
  static const std::set<std::string_view> known = {"enabled", "x_passphrase", "security", "wpa_mode", "wpa_enc", "wpa3_support", "wpa3_transition", "wpa3_fast_roaming", "wpa3_enhanced_192", "pmf_mode", "schedule_enabled", "schedule_with_duration", "schedule_reversed"};
  if (!onlyThese(sent, known) || !sent.size()) return "api.err.InvalidPayload";
  // Some settings only make sense together: a console that gets one of them falls back to its own idea of the others.
  auto together = [&](std::initializer_list<const char*> all) {
    const auto n = std::count_if(all.begin(), all.end(), [&](const char* k) { return static_cast<bool>(sent[k]); });
    return !n || n == static_cast<ptrdiff_t>(all.size());
  };
  if (!together({"wpa3_support", "wpa3_transition", "wpa3_fast_roaming", "wpa3_enhanced_192"}) || !together({"schedule_enabled", "schedule_with_duration"})) return "api.err.InvalidPayload";
  std::string next = merged(now, sent);
  const fc::JsonDoc d(next);
  const Json w = d.root();
  const std::string_view key = w["x_passphrase"].view(), frames = w["pmf_mode"].view();
  if (!oneOf(w["security"].view(), {"open", "wpapsk"}) || w["wpa_mode"].view() != "wpa2") return "api.err.InvalidWlanSecurity";
  if (w["security"].view() == "wpapsk" && (key.size() < 8 || key.size() > 63 || !std::all_of(key.begin(), key.end(), [](char c) { return c >= ' ' && c <= '~'; }))) return "api.err.InvalidPassphrase";
  const bool three = w["wpa3_support"].flag(), both = w["wpa3_transition"].flag(), fast = w["wpa3_fast_roaming"].flag(), strong = w["wpa3_enhanced_192"].flag();
  if ((!three && (both || fast || strong)) || (both && strong) || (three && frames != (both ? "optional" : "required"))) return "api.err.InvalidWpa3Setting";
  for (Json e : w["schedule_with_duration"]) {
    const int hour = e["start_hour"].i(-1), minute = e["start_minute"].i(-1), lasts = e["duration_minutes"].i();
    for (Json day : e["start_days_of_week"])
      if (!oneOf(day.view(), {"mon", "tue", "wed", "thu", "fri", "sat", "sun"})) return "api.err.InvalidSchedule";
    if (!e["start_days_of_week"].size() || hour < 0 || hour > 23 || minute < 0 || minute > 59 || lasts < 1 || hour * 60 + minute + lasts > 1440) return "api.err.InvalidSchedule";  // past midnight the access points get it wrong
  }
  kept = std::move(next);
  return "";
}

}  // namespace net
