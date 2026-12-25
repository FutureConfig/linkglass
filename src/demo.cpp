// An invented house, answering the way a console does, so that the whole app can be tried, tested and shown
// without one. Everything goes through the same parser as real answers. Names, addresses and figures are made up;
// public addresses are from the ranges set aside for documentation.
#include "demo_items.h"
#include "demo_policies.h"
#include "demo_settings.h"
#include "live.h"
#include "rules.h"
#include "send.h"

#include <array>
#include <bit>

namespace net {
namespace {
using fc::JsonOut;

// ---- figures that move ----------------------------------------------------------------------
double hash(double n) {
  const double s = std::sin(n * 127.1 + 311.7) * 43758.5453;
  return s - std::floor(s);
}
/** Smooth noise between 0 and 1. */
double wave(double t, double seed) {
  const double i = std::floor(t), f = t - i, u = f * f * (3 - 2 * f);
  return hash(i + seed * 57.3) * (1 - u) + hash(i + 1 + seed * 57.3) * u;
}
/** For everything that goes up and down. It starts over after a day or so, which makes it wrong for how long something has lasted: see `opened`. */
double clock(double unixTime) { return std::fmod(unixTime, 100000.0); }

double lineDown(double t) { return 330 + 640 * std::max(0.0, wave(t / 9, 3) - 0.35) + 70 * wave(t * 0.7, 4) + 34 * wave(t * 1.3, 5); }
double lineUp(double t) { return 34 + 20 * wave(t / 5, 8) + 8 * wave(t * 0.9, 9); }

// ---- the house ------------------------------------------------------------------------------
enum { GW, CORE, RACK, SHOP, HALL, LOFT, KIT, GEAR };
struct Gear {
  const char *name, *type, *code, *full, *mac, *ip;
};
const Gear kGear[GEAR] = {
    {"Gateway", "udm", "UDMPRO", "UDM Pro", "02:00:5e:10:00:01", "192.0.2.61"},
    {"Core", "usw", "USAGGPRO", "USW Pro Aggregation", "02:00:5e:10:00:02", "192.168.1.2"},
    {"Study rack", "usw", "US24PRO", "USW Pro 24 PoE", "02:00:5e:10:00:03", "192.168.1.3"},
    {"Workshop", "usw", "US68P", "USW Pro 8 PoE", "02:00:5e:10:00:04", "192.168.1.4"},
    {"Hallway", "uap", "UALR6v2", "U6 Long-Range", "02:00:5e:10:00:05", "192.168.1.5"},
    {"Loft", "uap", "UALR6v2", "U6 Long-Range", "02:00:5e:10:00:06", "192.168.1.6"},
    {"Kitchen", "uap", "U7HD", "UAP AC HD", "02:00:5e:10:00:07", "192.168.1.7"},
};
// What each hangs off: device, port there, its own port, Mbps.
const int kUp[GEAR][4] = {{-1, 0, 10, 10000}, {GW, 11, 1, 10000}, {CORE, 2, 25, 10000}, {CORE, 28, 9, 10000}, {RACK, 2, 1, 1000}, {RACK, 24, 1, 1000}, {SHOP, 2, 1, 1000}};

enum { HOME, THINGS, CAMS, GUESTS };
const std::vector<std::string>& kNet = kHouseNets;
const char* kNetName[] = {"Home", "Things", "Cameras", "Guests"};
const int kVlan[] = {1, 20, 30, 40};
const char* kSubnet[] = {"192.168.1.1/24", "192.168.20.1/24", "192.168.30.1/24", "192.168.40.1/24"};

struct Radios {
  int ch2, ch5;
  double load2[4], load5[4];  // sending, receiving, everyone else, sent twice
};
const Radios kAir[3] = {{1, 36, {14, 9, 23, 4}, {11, 4, 6, 1}}, {11, 149, {7, 5, 19, 3}, {9, 5, 26, 6}}, {6, 52, {8, 14, 16, 11}, {4, 2, 5, 1}}};

struct Who {
  const char* name;
  int at, port;      // a switch and its port, or an access point and 0
  int band, dbm;     // Wi-Fi: 2 or 5
  double down, up;   // Mbps, about
  int net;
  bool web;          // its traffic goes to the internet
  int mbps;          // of its cable
  const char *maker, *model;
  double day, hours;  // GB in a day; how long it has been on
};
const Who kWho[] = {
    {"FORGE", CORE, 6, 0, 0, 6180, 212, HOME, false, 10000, "Super Micro", "Server", 412, 940},
    {"VAULT", CORE, 5, 0, 0, 214, 6190, HOME, false, 10000, "Synology", "RS1221+", 530, 988},
    {"ATLAS", CORE, 7, 0, 0, 0, 9.1, HOME, true, 10000, "ASUSTek", "Windows PC", 96, 3.2},
    {"Living room TV", RACK, 3, 0, 0, 24.8, 0.4, THINGS, true, 1000, "LG Electronics", "webOS TV", 18.4, 5.1},
    {"Game console", RACK, 4, 0, 0, 0, 0, HOME, true, 1000, "Sony", "PlayStation 5", 6.2, 2.2},
    {"Media player", RACK, 5, 0, 0, 5.2, 0.1, THINGS, true, 1000, "Apple", "Apple TV 4K", 3.1, 300},
    {"STUDIO", RACK, 7, 0, 0, 3.2, 28.4, HOME, true, 1000, "Dell", "Windows PC", 22.5, 11},
    {"Studio iMac", RACK, 9, 0, 0, 18.6, 2.2, HOME, true, 1000, "Apple", "iMac", 9.6, 28},
    {"Porch camera", RACK, 11, 0, 0, 0, 6.2, CAMS, false, 1000, "Reolink", "RLC-810A", 66, 988},
    {"Driveway camera", RACK, 12, 0, 0, 0, 8.1, CAMS, false, 1000, "Reolink", "RLC-810A", 87, 988},
    {"Side gate camera", RACK, 13, 0, 0, 0, 5.7, CAMS, false, 1000, "Reolink", "RLC-520", 61, 988},
    {"Back door camera", RACK, 14, 0, 0, 0, 5.9, CAMS, false, 100, "Reolink", "RLC-520", 63, 0.4444},
    {"Alarm panel", RACK, 15, 0, 0, 0, 0, THINGS, false, 100, "Honeywell", "Vista", 0.01, 988},
    {"Door intercom", RACK, 16, 0, 0, 0.1, 0.2, THINGS, false, 1000, "2N", "IP Verso", 0.4, 610},
    {"UPS", RACK, 17, 0, 0, 0, 0, HOME, false, 100, "APC", "Smart-UPS", 0.01, 988},
    {"Desk phone", RACK, 18, 0, 0, 0.1, 0.1, HOME, false, 1000, "Yealink", "T54W", 0.1, 988},
    {"Heating bridge", RACK, 20, 0, 0, 0, 0, THINGS, false, 100, "tado", "Internet Bridge", 0.02, 988},
    {"Workshop PC", SHOP, 1, 0, 0, 6.4, 0.8, HOME, true, 1000, "HP", "Windows PC", 2.8, 4.4},
    {"3D printer", SHOP, 3, 0, 0, 0, 0.3, THINGS, false, 1000, "Prusa Research", "MK4", 0.2, 26},
    {"CNC controller", SHOP, 4, 0, 0, 0, 0, THINGS, false, 100, "Buildbotics", "Controller", 0.01, 120},
    {"Sam's iPhone", HALL, 0, 5, -54, 86, 6.4, HOME, true, 0, "Apple", "iPhone", 7.4, 1.1},
    {"Ava's iPhone", HALL, 0, 5, -61, 12, 1.1, HOME, true, 0, "Apple", "iPhone", 4.8, 6},
    {"Ava's watch", HALL, 0, 2, -60, 0, 0, HOME, true, 0, "Apple", "Apple Watch", 0.05, 6},
    {"Front door lock", HALL, 0, 2, -63, 0, 0, THINGS, true, 0, "Yale", "Linus", 0.01, 300},
    {"Doorbell", HALL, 0, 2, -66, 0, 2.8, THINGS, true, 0, "Reolink", "Video Doorbell", 29, 300},
    {"Robot vacuum", HALL, 0, 2, -71, 0, 0.1, THINGS, true, 0, "Roborock", "S8", 0.1, 41},
    {"Thermostat", HALL, 0, 2, -58, 0, 0, THINGS, true, 0, "ecobee", "Smart Thermostat", 0.03, 988},
    {"Hall lamp", HALL, 0, 2, -47, 0, 0, THINGS, true, 0, "Shelly", "Bulb", 0.01, 988},
    {"Ava's iPad", LOFT, 0, 5, -57, 38, 1.9, HOME, true, 0, "Apple", "iPad", 5.5, 3.5},
    {"Sam's MacBook", LOFT, 0, 5, -52, 21, 3.3, HOME, true, 0, "Apple", "MacBook Pro", 11.9, 7.8},
    {"Loft speaker", LOFT, 0, 5, -64, 1.4, 0, THINGS, true, 0, "Sonos", "One", 0.6, 200},
    {"Headset", LOFT, 0, 5, -55, 9, 0.6, HOME, true, 0, "Meta", "Quest 3", 2.6, 0.8},
    {"Office printer", LOFT, 0, 2, -59, 0, 0, HOME, false, 0, "Brother", "HL-L2350DW", 0.02, 988},
    {"Desk lamp", LOFT, 0, 2, -46, 0, 0, THINGS, true, 0, "Shelly", "Bulb", 0.01, 988},
    {"Kitchen speaker", KIT, 0, 5, -50, 1.4, 0, THINGS, true, 0, "Sonos", "One", 0.7, 200},
    {"Kitchen tablet", KIT, 0, 5, -56, 4.1, 0.3, HOME, true, 0, "Samsung", "Galaxy Tab", 1.9, 52},
    {"Fridge", KIT, 0, 2, -49, 0, 0, THINGS, true, 0, "Bosch", "Series 8", 0.02, 988},
    {"Garden camera", KIT, 0, 2, -81, 0, 4.2, THINGS, false, 0, "Reolink", "Argus", 38, 0.7},
    {"Gate sensor", KIT, 0, 2, -84, 0, 0, THINGS, true, 0, "Shelly", "Door/Window", 0.01, 12},
    {"Sprinkler", KIT, 0, 2, -76, 0, 0, THINGS, true, 0, "Rachio", "3", 0.02, 988},
    {"Weather station", KIT, 0, 2, -78, 0, 0, THINGS, true, 0, "Ecowitt", "GW2000", 0.05, 6.2},
};
constexpr int kCount = static_cast<int>(std::size(kWho));
constexpr int kAtlas = 2, kSam = 20;

/** Those who were here in the last day. They count on from the others. */
struct Past {
  const char *name, *maker, *model;
  int net, at, port;
  double hours;
};
const Past kGone[] = {{"Rosa's phone", "Google", "Pixel 9", GUESTS, HALL, 0, 5.5}, {"Ava's Kindle", "Amazon", "Kindle", HOME, LOFT, 0, 11.2}, {"Old laptop", "Lenovo", "ThinkPad", HOME, RACK, 1, 19}};
constexpr int kAll = kCount + static_cast<int>(std::size(kGone));
/** Those who haven't been here for months. The console has nothing but its record of them, until somebody removes that. */
const Past kLong[] = {{"Ava's old iPhone", "Apple", "iPhone 11", HOME, HALL, 0, 97 * 24}, {"Lodger's laptop", "Dell", "Latitude", GUESTS, LOFT, 0, 164 * 24}, {"Baby monitor", "Philips", "Avent", THINGS, KIT, 0, 351 * 24}, {"Old NAS", "Synology", "DS214", HOME, CORE, 8, 402 * 24}};
constexpr int kEver = kAll + static_cast<int>(std::size(kLong)), kOldNas = kEver - 1;
const Past& pastOf(int i) { return i < kAll ? kGone[i - kCount] : kLong[i - kAll]; }

std::string macOf(int i) { return i < kCount ? fc::fmt("02:00:5e:20:00:%02x", i + 1) : i < kAll ? fc::fmt("02:00:5e:20:00:f%d", i - kCount + 1) : fc::fmt("02:00:5e:20:01:%02x", i - kAll + 1); }
std::string idOf(int i) { return fc::fmt("cl-%d", i); }
int netOf(int i);
bool fixedIp(int i) { return i < 2; }

/** What had been set for some of them before the app came: a note, a speed limit, and the access point they are locked to. */
struct Care {
  int who;
  const char *note, *limit;
  int lock;
};
const Care kCare[] = {{1, "Backups run at 02:00. The drives were replaced in March.", "", 0}, {28, "", "ug-1", 0}, {32, "The toner is in the cupboard below it.", "", LOFT}, {35, "", "ug-1", 0},
                      {37, "Solar powered. If it goes offline in winter, charge it by cable.", "", 0}, {kAll - 1, "Stored for the old tax software.", "", 0}, {kOldNas, "Replaced by VAULT", "", 0}};
const Care& careOf(int i) {
  static const Care none{-1, "", "", 0};
  const auto* c = std::find_if(std::begin(kCare), std::end(kCare), [&](const Care& x) { return x.who == i; });
  return c == std::end(kCare) ? none : *c;
}

/** Part of the console's catalogue of clients. */
const char* const kKinds[] = {"Smartphone", "Tablet", "Computer", "TV and Media Player", "Game Console", "Camera", "Speaker", "Printer", "Storage", "Smart Home", "VoIP Phone", "Wearable"};
struct Type {
  int id;
  const char* name;
  int kind;
};
const Type kTypes[] = {{101, "iPhone", 0},          {102, "Pixel 9", 0},       {103, "Galaxy S25", 0},    {104, "Fairphone 5", 0},     {111, "iPad", 1},           {112, "Galaxy Tab", 1},      {113, "Kindle", 1},          {121, "Windows PC", 2},
                       {122, "MacBook Pro", 2},     {123, "iMac", 2},          {124, "ThinkPad", 2},      {125, "Raspberry Pi 5", 2},  {126, "Linux Server", 2},   {131, "Apple TV 4K", 3},     {132, "webOS TV", 3},        {133, "Bravia TV", 3},
                       {134, "Shield TV", 3},       {141, "PlayStation 5", 4}, {142, "Xbox Series X", 4}, {143, "Switch 2", 4},        {144, "Quest 3", 4},        {151, "RLC-810A", 5},        {152, "RLC-520", 5},         {153, "Argus", 5},
                       {154, "Video Doorbell", 5},  {161, "Sonos One", 6},     {162, "Sonos Era 100", 6}, {163, "HomePod mini", 6},    {171, "HL-L2350DW", 7},     {172, "EcoTank ET-2850", 7}, {181, "RS1221+", 8},         {182, "DS923+", 8},
                       {191, "Smart Plug", 9},      {192, "Smart Bulb", 9},    {193, "Thermostat", 9},    {194, "Robot Vacuum", 9},    {195, "Door Lock", 9},      {196, "Weather Station", 9}, {197, "Sprinkler Control", 9}, {198, "Heating Bridge", 9},
                       {201, "T54W", 10},           {202, "IP Verso", 10},     {211, "Apple Watch", 11},  {212, "Galaxy Watch", 11}};
const Type* typeAt(int64_t id) {
  const auto* t = std::find_if(std::begin(kTypes), std::end(kTypes), [&](const Type& x) { return x.id == id; });
  return t == std::end(kTypes) ? nullptr : t;
}

/** Port forwards, routes, records, filters and speed limits as the house came with them. */
Stored asItCame() {
  Stored k;
  auto row = [&](const char* list, const char* id, const std::string& rest) { k[list].push_back({id, std::string(R"({")") + (std::string_view(list) == "dns/policies" ? "id" : "_id") + R"(":")" + id + R"(",)" + rest + "}"}); };
  const std::string open = R"("pfwd_interface":"wan","destination_ip":"any","destination_ips":[],"enabled":true,"log":false,"proto":"tcp",)", anyone = R"(,"src_limiting_enabled":false,"src":"any")";
  row("rest/portforward", "pf-1", open + R"("name":"Terraria","dst_port":"7777","fwd":"192.168.1.11","fwd_port":"7777")" + anyone);
  row("rest/portforward", "pf-2", open + R"("name":"Jellyfin","dst_port":"8096","fwd":"192.168.1.10","fwd_port":"8096")" + anyone);
  row("rest/portforward", "pf-3", open + R"("name":"Home Assistant","dst_port":"8123","fwd":"192.168.1.10","fwd_port":"8123","src_limiting_enabled":true,"src_limiting_type":"ip","src":"203.0.113.0/24")");
  row("rest/usergroup", "ug-0", R"("name":"Default","qos_rate_max_down":-1,"qos_rate_max_up":-1,"attr_hidden_id":"Default","attr_no_delete":true)");
  row("rest/usergroup", "ug-1", R"("name":"Tablets","qos_rate_max_down":50000,"qos_rate_max_up":10000)");
  const std::string by = R"("ip_addresses":[],"ip_ranges":[],"regions":[],"network_id":"net-vpn","next_hop":"",)";
  row("trafficroutes", "tr-1", by + R"("description":"TV over Sweden","enabled":true,"kill_switch_enabled":false,"matching_target":"DOMAIN","domains":[{"domain":"films.example.com","ports":[],"port_ranges":[]},{"domain":"audio.example.net","ports":[],"port_ranges":[]}],"target_devices":[{"client_mac":")" + macOf(3) + R"(","type":"CLIENT"}])");
  row("trafficroutes", "tr-2", by + R"("description":"Guests through the VPN","enabled":false,"kill_switch_enabled":true,"matching_target":"INTERNET","domains":[],"target_devices":[{"network_id":"net-guests","type":"NETWORK"}])");
  const std::string own = R"("metadata":{"origin":"USER_DEFINED"},"enabled":true,)";
  row("dns/policies", "dns-1", own + R"("type":"A_RECORD","domain":"jellyfin.home.arpa","ipv4Address":"192.168.1.10","ttlSeconds":0)");
  row("dns/policies", "dns-2", own + R"("type":"A_RECORD","domain":"*.apps.home.arpa","ipv4Address":"192.168.1.10","ttlSeconds":300)");
  row("dns/policies", "dns-3", own + R"("type":"CNAME_RECORD","domain":"photos.home.arpa","targetDomain":"vault.home.arpa","ttlSeconds":3600)");
  row("dns/policies", "dns-4", own + R"("type":"SRV_RECORD","domain":"home.arpa","service":"_sip","protocol":"_tcp","serverDomain":"vault.home.arpa","port":5060,"priority":0,"weight":5)");
  row("dns/policies", "dns-5", R"("metadata":{"origin":"USER_DEFINED"},"enabled":false,"type":"FORWARD_DOMAIN","domain":"lab.home.arpa","ipAddress":"192.168.1.11")");
  const std::string always = R"("allow_list":[],"schedule":{"mode":"ALWAYS","repeat_on_days":[],"time_all_day":true},"enabled":true,)";
  row("content-filtering", "cf-1", always + R"("name":"Ads","categories":["ADVERTISEMENT"],"network_ids":["net-home","net-guests"],"client_macs":[],"block_list":[],"safe_search":[])");
  row("content-filtering", "cf-2", always + R"("name":"Tablets","categories":["GAMBLING","ADULT"],"network_ids":[],"client_macs":[")" + macOf(28) + R"(",")" + macOf(35) + R"("],"block_list":["casino.example.org"],"safe_search":["YOUTUBE"])");
  row("get/setting/usg_geo", "set-geo", R"("key":"usg_geo","ip_filtering":{"enabled":false,"action":"block","countries":"","traffic_direction":"both"})");
  return k;
}

// ---- what was changed from the app -------------------------------------------------------------
using Rules = std::shared_ptr<const std::vector<HousePolicy>>;
const Rules& rulesAsTheyCame();
const char* const kSsid[] = {"Rivera", "Rivera Things", "Rivera Guest"};
std::string wifiAsItCame(int s);
/** The house as it was left. Every answer is made from a copy, so that nothing changes halfway through one. */
struct State {
  struct Ssid {
    std::string text;            // everything that is set for it, as JSON
    bool on = true, only3 = false;  // only3: clients without WPA3 can't connect
    std::vector<Hours> off;      // when it isn't there
    double at = 0, keyAt = 0;    // when it was changed or switched on, and when it got another password
  };
  std::array<Ssid, 3> ssids{{{wifiAsItCame(0)}, {wifiAsItCame(1)}, {wifiAsItCame(2), true, false, {{127, 60, 360}}}}};
  Rules rules = rulesAsTheyCame();              // the firewall policies, in the order in which they are read
  std::vector<std::pair<double, Rules>> eras;   // the same after each change, and since when
  int made = 0;                                 // how many were added, for their ids
  struct Marks {
    int log = -1, report = -1;  // -1: as it came
    double reportAt = 0;
  };
  std::map<std::string, Marks> builtin;         // the switches of policies that belong to the gateway, by id
  struct Plug {
    bool on = true, power = true;
    int native = 0, speed = 0;  // the network of whatever isn't tagged, or -1 for none, and the speed it is held to
    unsigned carries = 15;      // all the networks that pass, a bit for each
    double at = 0;              // when the link was last interrupted by a change
    bool boots = false;         // whoever is there got its power back with that
    bool same(const Plug& o) const { return on == o.on && power == o.power && native == o.native && speed == o.speed && carries == o.carries; }
  };
  std::map<std::pair<int, int>, Plug> plugs;    // the ports of the devices whose ports were changed
  std::map<int, std::vector<std::pair<double, std::string>>> ports, radios;  // what was set for them, as JSON, and when
  struct Tune {
    int channel, width, dbm, floor;
    double at = 0;
  };
  std::map<std::pair<int, bool>, Tune> tunes;   // the radios that were changed, by their access point, on 5 GHz or not
  struct Firmware {
    std::string build, next, last;  // what runs, what the console offers, and what it can go back to
    std::string was;                // what ran until it was installed
    double at = 0;                  // when it was told to install it
  };
  std::map<int, Firmware> firmware;
  struct Person {
    std::optional<std::string> name, fixed, host, note, limit;  // set from the app, or as they came
    std::optional<int> lock, type;                              // an access point, 0 for none, and a number from the catalogue
    std::string ip;                                             // from its last lease, if that isn't the one it had at first
    double fixedAt = 0;
    bool blocked = false, gone = false;  // gone: removed from the console's records
    double since = 0, back = 0;          // when it was blocked, and when it is here again after that or after a reconnect
  };
  std::map<std::string, Person> people;         // clients, by MAC
  struct Tag {
    std::optional<std::string> name;
    std::string led = "default";
    bool flashing = false;
  };
  std::map<int, Tag> tags;                      // what was set for a device
  Stored kept = asItCame();
  std::map<std::string, std::pair<int, int>> rates = {{"ug-1", {50000, 10000}}};  // the speed limits of those that are kept, down and up in kbit/s
  std::vector<double> tests;                    // when speed tests were started
  std::map<int, double> restarted;              // a device, and when
  std::map<std::pair<int, int>, double> cycled;  // a port, and when
  struct Look {
    int gear, band;  // 2 or 5, or 0 for all of it
    double at;
    double end() const { return at + (band ? 20 : 45); }
  };
  std::vector<Look> looks;                      // scans of the channels
  std::string spared;                           // what intrusion prevention leaves alone, once that was changed: the whole section
  std::vector<std::pair<Exclusion, double>> spares;  // the same, and since when
  struct Shield {
    double since = 0;
    std::vector<ContentFilter> filters;
    Regions regions;
  };
  std::vector<Shield> shields;                  // the content filters and region blocking after each change to them
  double begun = fc::unixNow();                 // when the house was opened
  double u = 0;                                 // the moment of the question
};
thread_local const State* house = nullptr;
std::string wifiAsItCame(int s) {
  static const int nets[] = {HOME, THINGS, GUESTS};
  JsonOut o;
  o.obj().s("_id", fc::fmt("wlan-%d", s)).s("name", kSsid[s]).s("x_passphrase", "an invented password").s("networkconf_id", kNet[nets[s]]).b("enabled", true).b("is_guest", s == 2).b("l2_isolation", s == 2);
  o.s("security", s == 2 ? "open" : "wpapsk").s("wpa_mode", "wpa2").s("wpa_enc", "ccmp").b("wpa3_support", s == 0).b("wpa3_transition", s == 0).b("wpa3_fast_roaming", false).b("wpa3_enhanced_192", false).s("pmf_mode", s ? "disabled" : "optional").b("fast_roaming_enabled", s == 0);
  o.arr("wlan_bands").s("", "2g");
  if (s != 1) o.s("", "5g");
  o.end().arr("schedule_with_duration");
  if (s == 2) {
    o.obj().s("name", "Night").arr("start_days_of_week");
    for (const char* d : {"mon", "tue", "wed", "thu", "fri", "sat", "sun"}) o.s("", d);
    o.end().n("start_hour", 1).n("start_minute", 0).n("duration_minutes", 300).end();
  }
  o.end();
  if (s == 2) o.b("schedule_enabled", true);
  return o.end().take();
}
/** A port that was changed, or null while it is as it came. */
const State::Plug* plugAt(int g, int port) {
  if (!house) return nullptr;
  const auto it = house->plugs.find({g, port});
  return it == house->plugs.end() ? nullptr : &it->second;
}
/** Whose port is only in one network: those in the study and the workshop that somebody is plugged into. */
int ownerOf(int g, int port) {
  for (int i = 0; i < kCount && g != CORE; i++)
    if (kWho[i].at == g && kWho[i].port == port) return i;
  return -1;
}
/** What a port supplies, in watts. */
double wattsAt(int g, int port) {
  static const std::map<std::pair<int, int>, double> all = {{{RACK, 2}, 10.4}, {{RACK, 11}, 6.2}, {{RACK, 12}, 5.8}, {{RACK, 13}, 6.4}, {{RACK, 14}, 5.9}, {{RACK, 16}, 4.2}, {{RACK, 18}, 3.9}, {{RACK, 24}, 9.1}, {{SHOP, 2}, 9.8}};
  const auto it = all.find({g, port});
  return it == all.end() ? 0 : it->second;
}
int netOf(int i) {
  if (i >= kCount) return pastOf(i).net;
  const State::Plug* p = kWho[i].band ? nullptr : plugAt(kWho[i].at, kWho[i].port);
  return p && p->native >= 0 ? p->native : kWho[i].net;
}
/** The network it was in at some time, by the clock of the house. */
int netThen(int i, double unixTime) {
  const State::Plug* p = i < kCount && !kWho[i].band ? plugAt(kWho[i].at, kWho[i].port) : nullptr;
  return p && unixTime < p->at ? kWho[i].net : netOf(i);
}
const State::Tune* tuneOf(int g, bool five) {
  if (!house) return nullptr;
  const auto it = house->tunes.find({g, five});
  return it == house->tunes.end() ? nullptr : &it->second;
}
int channelNow(int g, bool five) { return tuneOf(g, five) ? tuneOf(g, five)->channel : five ? kAir[g - HALL].ch5 : kAir[g - HALL].ch2; }
int widthNow(int g, bool five) { return tuneOf(g, five) ? tuneOf(g, five)->width : five ? 80 : 20; }
int powerNow(int g, bool five) { return tuneOf(g, five) ? tuneOf(g, five)->dbm : five ? 23 : 15; }
/** The firmware of each device, and what the console has for it besides. */
State::Firmware firmwareOf(int g) {
  if (house)
    if (const auto it = house->firmware.find(g); it != house->firmware.end()) return it->second;
  if (g == GW) return {"5.1.4.31210"};
  if (g < HALL) return {"7.3.112.16104", "", g == SHOP ? "" : "7.2.120.15980"};
  return {"8.0.33.17904", g == KIT ? "8.0.41.18120" : "", g == KIT ? "" : "8.0.28.17711"};
}
bool within(const Hours& h, double t);
/** When the house was opened. What had been going on for some time by then goes on from there. */
double opened(double unixTime) { return house ? std::min(house->begun, unixTime) : unixTime; }
constexpr double kRestart = 40, kCycle = 12, kTest = 25, kInstall = 45, kReplug = 4, kRetune = 12;  // how long they take here
/** When a device last came back, 0 if it was never away. `off`: whether it is away right now. */
double backAt(int g, bool& off) {
  double back = 0;
  auto away = [&](double at, double takes) {
    if (house->u > at + 2 && house->u < at + takes) off = true;
    back = std::max(back, at + takes);
  };
  for (; house && g >= 0; g = kUp[g][0]) {
    if (auto it = house->restarted.find(g); it != house->restarted.end()) away(it->second, kRestart);
    if (auto it = house->cycled.find({kUp[g][0], kUp[g][1]}); it != house->cycled.end()) away(it->second, kRestart);
    if (auto it = house->firmware.find(g); it != house->firmware.end()) away(it->second.at + 10, kInstall - 10);
    if (const State::Plug* p = plugAt(kUp[g][0], kUp[g][1])) {
      away(p->at, p->boots ? kRestart : kReplug);
      // It has its address on the first network, and nobody finds it anywhere else.
      if (!p->on || p->native != HOME || p->speed > kUp[g][3] || (!p->power && wattsAt(kUp[g][0], kUp[g][1]))) off = true;
    }
  }
  return back;
}
bool dark(int g) {
  bool off = false;
  backAt(g, off);
  return off;
}
/** What was changed about a client, or null. */
const State::Person* changed(int i) {
  if (!house) return nullptr;
  const auto it = house->people.find(macOf(i));
  return it == house->people.end() ? nullptr : &it->second;
}
/** The name somebody gave it, or nothing. */
std::string given(int i) {
  const State::Person* p = changed(i);
  return p && p->name ? *p->name : i < kCount ? kWho[i].name : pastOf(i).name;
}
/** "Sam's iPhone" calls itself "sams-iphone". */
std::string hostOf(int i) {
  std::string s = fc::lower(i < kCount ? kWho[i].name : pastOf(i).name);
  std::erase(s, '\''), std::replace(s.begin(), s.end(), ' ', '-');
  return s;
}
std::string called(int i) { return given(i).empty() ? hostOf(i) : given(i); }
std::string ipOf(int i) {
  if (const State::Person* p = changed(i)) {
    // A new fixed IP comes with the next lease: when it is back, or a little later by itself.
    if (p->fixed && !p->fixed->empty() && covers({kSubnet[netOf(i)]}, *p->fixed) && (house->u > p->fixedAt + 45 || (p->back > p->fixedAt && house->u >= p->back))) return *p->fixed;
    if (!p->ip.empty()) return p->ip;
  }
  return fc::fmt("192.168.%d.%d", netOf(i) == HOME ? 1 : kVlan[netOf(i)], fixedIp(i) ? 11 - i : i < kCount ? 100 + i * 37 % 127 : 140 + (i - kCount) * 9);
}
/** The fixed IP that is set for it, or nothing. */
std::string fixedOf(int i) {
  const State::Person* p = changed(i);
  return p && p->fixed ? *p->fixed : fixedIp(i) ? fc::fmt("192.168.1.%d", 11 - i) : i == kOldNas ? "192.168.1.14" : "";
}
/** Its name in the house's DNS, or nothing. */
std::string hostIn(int i) {
  const State::Person* p = changed(i);
  return p && p->host ? *p->host : i == 1 ? "vault.home.arpa" : "";
}
std::string noteOf(int i) {
  const State::Person* p = changed(i);
  return p && p->note ? *p->note : careOf(i).note;
}
/** The id of its speed limit, or nothing. */
std::string limitOf(int i) {
  const State::Person* p = changed(i);
  return p && p->limit ? *p->limit : careOf(i).limit;
}
/** The access point it is locked to, or 0. */
int lockOf(int i) {
  const State::Person* p = changed(i);
  return p && p->lock ? *p->lock : careOf(i).lock;
}
/** The type somebody gave it, or null. */
const Type* typeOf(int i) {
  const State::Person* p = changed(i);
  return p && p->type ? typeAt(*p->type) : nullptr;
}
std::string modelOf(int i) { return typeOf(i) ? typeOf(i)->name : i < kCount ? kWho[i].model : pastOf(i).model; }
/** Where a client is by itself, and where it is now: somebody has to walk about. */
int homeAt(int i) { return kWho[i].band && lockOf(i) ? lockOf(i) : kWho[i].at; }
int placeOf(int i, double t) { return i == kSam && !lockOf(i) && std::fmod(t, 600) > 430 ? LOFT : homeAt(i); }
/** What a device is called. */
std::string titleOf(int g) {
  if (house)
    if (const auto it = house->tags.find(g); it != house->tags.end() && it->second.name) return *it->second.name;
  return kGear[g].name;
}
/** The settings that come along wherever a client is listed. */
void settings(JsonOut& j, int i) {
  const State::Person* p = changed(i);
  j.b("blocked", p && p->blocked).b("use_fixedip", !fixedOf(i).empty());
  if (!given(i).empty()) j.s("name", given(i));
  if (!fixedOf(i).empty()) j.s("fixed_ip", fixedOf(i));
  if (!hostIn(i).empty()) j.b("local_dns_record_enabled", true).s("local_dns_record", hostIn(i));
  if (!noteOf(i).empty()) j.s("note", noteOf(i)).b("noted", true);
  j.s("usergroup_id", limitOf(i)).b("fixed_ap_enabled", lockOf(i) > 0);
  if (lockOf(i)) j.s("fixed_ap_mac", kGear[lockOf(i)].mac);
  if (const Type* t = typeOf(i)) j.b("fingerprint_override", true).n("dev_id_override", t->id);
}
/** Whether an access point is scanning all of its bands, for which its Wi-Fi is off. `back`: until when it last did. */
bool listening(int g, double& back) {
  bool now = false;
  for (const State::Look& k : house->looks)
    if (k.gear == g && !k.band) now |= house->u > k.at + 2 && house->u < k.end(), back = std::max(back, k.end());
  return now;
}
int ssidOf(int i) { return kWho[i].net == HOME ? 0 : kWho[i].net == GUESTS ? 2 : 1; }
/** Whether a network gets from a device to the gateway. */
bool passes(int g, int net) {
  for (; g != GW; g = kUp[g][0])
    if (const State::Plug* p = plugAt(kUp[g][0], kUp[g][1]); p && !(p->carries >> net & 1)) return false;
  return true;
}
/** The same for a client. */
double seenAgain(int i, bool& off) {
  const Who& w = kWho[i];
  const int at = homeAt(i);
  double back = house ? backAt(at, off) : 0;
  auto away = [&](double since, double takes) { off |= house->u > since + 1 && house->u < since + takes, back = std::max(back, since + takes); };
  if (house) off |= !passes(at, netOf(i));
  if (house && w.band) {
    const State::Ssid& s = house->ssids[ssidOf(i)];
    off |= !s.on || (s.only3 && w.band == 2) || listening(at, back) || std::any_of(s.off.begin(), s.off.end(), [](const Hours& h) { return within(h, house->u); });
    back = std::max(back, s.at);
    if (s.keyAt) away(s.keyAt, 15 + 150 * hash(i * 1.7));  // somebody goes about and types it in
    if (const State::Tune* r = tuneOf(at, w.band == 5)) {
      away(r->at, kRetune);
      off |= r->floor && w.dbm < r->floor;
    }
  } else if (house) {
    if (auto it = house->cycled.find({w.at, w.port}); it != house->cycled.end()) away(it->second, kCycle);
    if (const State::Plug* p = plugAt(w.at, w.port)) {
      away(p->at, p->boots && wattsAt(w.at, w.port) ? kCycle : kReplug);
      off |= !p->on || p->native < 0 || p->speed > w.mbps || (!p->power && wattsAt(w.at, w.port));
    }
  }
  if (const State::Person* p = changed(i)) off |= p->blocked || house->u < p->back, back = std::max(back, p->back);
  return back;
}
bool present(int i) {
  bool off = false;
  seenAgain(i, off);
  return !off;
}

struct Flow {
  double d = 0, u = 0;
  Flow& operator+=(const Flow& o) {
    d += o.d, u += o.u;
    return *this;
  }
};
Flow flowOf(int i, double t);
Flow webFlow(double t) {
  Flow f;
  for (int i = 0; i < kCount; i++)
    if (kWho[i].web && i != kAtlas) f += flowOf(i, t);
  return f;
}
Flow flowOf(int i, double t) {
  const Who& w = kWho[i];
  if (!present(i)) return {};
  if (i == kAtlas) return {std::max(0.0, lineDown(t) - webFlow(t).d), w.up * (0.8 + 0.4 * wave(t / 1.7, 100 + i))};
  if (w.down > 1000 || w.up > 1000) return {w.down * (0.97 + 0.05 * wave(t, i)), w.up * (0.97 + 0.05 * wave(t, i + 9))};
  Flow f{w.down * (0.8 + 0.4 * wave(t / 1.7, 100 + i)), w.up * (0.8 + 0.4 * wave(t / 1.7, 300 + i))};
  if (house && w.band)
    if (const auto it = house->rates.find(limitOf(i)); it != house->rates.end()) {  // held back by it
      if (it->second.first > 0) f.d = std::min(f.d, it->second.first / 1000.0);
      if (it->second.second > 0) f.u = std::min(f.u, it->second.second / 1000.0);
    }
  if (const State::Plug* p = w.band ? nullptr : plugAt(w.at, w.port); p && p->speed) f.d = std::min(f.d, p->speed * 0.94), f.u = std::min(f.u, p->speed * 0.94);
  return f;
}
/** What goes over a device's uplink. */
Flow gearFlow(int g, double t) {
  if (g == GW || g == CORE) return {lineDown(t), lineUp(t)};
  Flow f;
  for (int i = 0; i < kCount; i++)
    if (placeOf(i, t) == g) f += flowOf(i, t);
  for (int k = 0; k < GEAR; k++)
    if (kUp[k][0] == g) f += gearFlow(k, t);
  return f;
}
constexpr double kMbps = 125000;  // bytes per second

// Switches and access points only tell the console how they are every so often.
double toldAt(int g, double t) { return g == GW ? std::floor(t) : std::floor((t + g * 9) / 35) * 35 - g * 9; }

// ---- where everybody was --------------------------------------------------------------------
// The last weeks of every client. The console's list of sessions, its log, its statistics and the history of the ports
// are all made from this, so that they agree with each other and with how the house is now.
constexpr double kDay = 86400, kKept = 88 * kDay, kOpen = 1e12;
constexpr double kPower = 988.1 * 3600;                   // so long ago the power was out for a few minutes
constexpr double kUpdated[] = {5.2 * kDay, 28.9 * 3600};  // and the access points in the hallway and the loft were back after an update

struct Stay {
  double from, to;
  int at;  // the access point or switch
};
struct Visit {
  double from, to;  // kOpen while it lasts
  std::vector<Stay> stays;
};
int atOf(int i) { return i < kCount ? kWho[i].at : kGone[i - kCount].at; }
int portOf(int i) { return i < kCount ? kWho[i].port : kGone[i - kCount].port; }
int bandAt(int i) { return i < kCount ? kWho[i].band : portOf(i) ? 0 : 5; }
double signalAt(int i, int at) {
  const double best = i < kCount ? kWho[i].dbm : -62;
  return std::max(-91.0, best - (at == atOf(i) ? 0 : i == kSam ? 5 : 6 + std::floor(10 * hash(i * 3.3 + at))));
}
/** The hour of the day in the house. */
double hourOf(double t) {
  static const double zone = [] {
    const double now = std::floor(fc::unixNow());
    const fc::Wall w = fc::wallOf(now);
    return w.hour * 3600 + w.minute * 60 + w.second - std::fmod(now, kDay);
  }();
  return std::fmod(t + zone + kDay, kDay) / 3600;
}
bool weekend(double midnight) { return fc::wallOf(midnight + kDay / 2).weekday % 6 == 0; }

/** What somebody uses for some hours: from about when to when, and on how many of the days from Monday to Friday and at the weekend. */
struct Use {
  int who;
  double from, to, often, weekend;
};
const Use kUse[] = {{kAtlas, 17, 23.4, .85, .95}, {3, 17.4, 22.7, .95, 1}, {4, 19.4, 21.8, .4, .7}, {6, 8.1, 18.2, .96, .2}, {17, 9.5, 12.6, .3, .7}, {28, 6.9, 7.8, .8, .5}, {28, 16.4, 22.5, .95, 1}, {29, 8.2, 17.8, .95, .3}, {29, 20.1, 22.3, .35, .5}, {31, 19.9, 21.2, .3, .6}, {kCount, 18.5, 22, .08, .3}, {kCount + 1, 21.4, 22.7, .6, .6}, {kCount + 2, 14, 17.5, .12, .25}};
bool nowAndThen(int i) { return std::any_of(std::begin(kUse), std::end(kUse), [&](const Use& x) { return x.who == i; }); }
/** Sam and Ava take their phones along, and Ava a watch. */
bool carried(int i) { return i >= kSam && i <= kSam + 2; }
int roomAt(double hour, double luck) {
  if (hour < 8.2) return luck < 0.7 ? KIT : HALL;
  if (hour < 18) return luck < 0.45 ? LOFT : luck < 0.8 ? HALL : KIT;
  if (hour < 19.6) return luck < 0.75 ? KIT : HALL;
  return luck < 0.72 ? HALL : luck < 0.88 ? KIT : LOFT;
}
/** Which access points a client was on during a visit. */
void walk(int i, Visit& v, double now) {
  auto put = [&](double t, int at) {
    if (!v.stays.empty() && v.stays.back().at == at) return;
    if (!v.stays.empty()) v.stays.back().to = t;
    v.stays.push_back({t, v.to, at});
  };
  const double seed = std::floor(v.from / 60) * 0.013 + i;
  int n = 0;
  auto h = [&] { return hash(seed + ++n * 3.7); };
  if (!bandAt(i)) return put(v.from, atOf(i));
  if (carried(i) || i == 28) {
    put(v.from, i == 28 ? LOFT : HALL);  // through the front door
    const double last = v.to == kOpen ? std::max(v.from, now - 900 - 2400 * h()) : v.to - 120;
    for (double t = v.from + 240 + 900 * h(); t < last;) {
      const double hour = hourOf(t);
      const bool night = hour >= 22.8 || hour < 6.6;
      put(t, night ? LOFT : roomAt(hour, h()));
      t += night ? 3600 * std::fmod(30.6 - hour, 24) + 2400 * h() : 60 * (9 + 75 * std::pow(h(), 1.5));
    }
    if (v.to == kOpen) put(last, atOf(i));
  } else if (i == 25) {  // cleans the kitchen in the morning
    put(v.from, HALL);
    for (double t = fc::midnight(v.from) + 36000; t < std::min(v.to, now) - 3600; t += kDay)
      if (const double at = t + 900 * h(); h() < 0.7 && at > v.from + 600) put(at, KIT), put(at + 1300 + 900 * h(), HALL);
  } else {
    put(v.from, i == 29 && v.to != kOpen && hourOf(v.from) > 19 ? HALL : atOf(i));
  }
  for (int g : {HALL, LOFT}) {  // while one is updated, its clients go to another
    const double t = now - kUpdated[g - HALL] - 100, back = t + 130 + 900 * h();
    for (size_t k = 0; k < v.stays.size(); k++) {
      if (Stay& s = v.stays[k]; s.at == g && s.from < t - 5 && s.to > t + 5) {
        const double to = s.to;
        const int there = g == LOFT ? HALL : KIT;
        s.to = t;
        if (back < to - 5) v.stays.insert(v.stays.begin() + k + 1, {{t, back, there}, {back, to, g}});
        else v.stays.insert(v.stays.begin() + k + 1, {t, to, there});
        break;
      }
    }
  }
}
/** The visits of a client before the house was opened and the one that was going on by then, the oldest first. */
std::vector<Visit> lived(int i, double now) {
  auto h = [&](double n) { return hash(n * 1.37 + (i == kSam + 2 ? kSam + 1 : i) * 23.9); };
  const double since = now - (i < kCount ? kWho[i].hours : kGone[i - kCount].hours) * 3600, cut = now - kPower, oldest = now - kKept;
  std::vector<std::pair<double, double>> on;  // the latest first
  if (i < kCount) on.push_back({since, kOpen});
  else on.push_back({since - 3600 * (1.4 + 2 * h(1)), since});
  double end = on[0].first;
  if (i == kCount - 1) {
    // It is new.
  } else if (carried(i)) {
    end -= 3600 * (0.6 + 5 * h(2));  // out until then
    for (int d = 0; end > oldest; d++) {
      const double day = fc::midnight(now, d);
      const bool rest = weekend(day);
      if (rest && h(d + .3) < 0.3) continue;  // stayed at home
      const double out = day + 3600 * (rest ? 10.4 + 2.2 * h(d + .1) : 7.8 + 0.7 * h(d + .1)), home = out + 3600 * (rest ? 1.5 + 4 * h(d + .2) : 8.6 + 1.9 * h(d + .2));
      if (home < end - 600) on.push_back({home, end});
      end = std::min(end, out);
    }
  } else if (nowAndThen(i)) {
    for (int d = 0; d < 89; d++)
      for (size_t k = std::size(kUse); k--;) {
        const Use& x = kUse[k];
        const double day = fc::midnight(now, d), from = day + 3600 * (x.from + 1.1 * h(d + .5 + k * 101) - 0.55), to = day + 3600 * (x.to + 1.4 * h(d + .6 + k * 101) - 0.7);
        if (x.who == i && h(d + .4 + k * 101) < (weekend(day) ? x.weekend : x.often) && to > from + 600 && to < end - 1200) on.push_back({from, to}), end = from;
      }
  } else {
    static const double loose[] = {0.9, 2.2, 5.1, 9.7, 17.4, 29.8};  // days ago: the cable to the camera at the back door
    for (int k = 0; end > oldest; k++) {
      const double a = h(k + .11), b = h(k + .12);
      double days = 8 + 37 * a, away = 8 + 190 * b;
      if (i == 37 || i == 38) days = 0.02 + 0.55 * a * a, away = 60 + 1100 * b;  // too far from the access point
      if (i == 18) days = 0.3 + 1.7 * a, away = 3600 * (4 + 36 * b);
      if (i == 7) days = 0.6 + 2.9 * a, away = 3600 * (5 + 7 * b);
      if (i == 35) days = 1 + 5 * a, away = 60 + 9000 * b;
      end -= away;
      const double from = i == 11 && k < 6 ? now - loose[k] * kDay : end - days * kDay;
      on.push_back({from, end}), end = from;
    }
  }
  std::vector<Visit> v;
  for (auto it = on.rbegin(); it != on.rend(); ++it) {
    auto [from, to] = *it;
    if (to < oldest) continue;
    if (from < cut && to > cut) {
      if (cut - from > 600) v.push_back({from, cut - 2, {}});  // whoever had only just come is there from afterwards
      from = cut + 150 + 200 * h(.9);
      if (to - from < 600) continue;
    }
    v.push_back({from, to, {}});
  }
  for (Visit& x : v)
    if (i != kSam || x.to != kOpen) walk(i, x, now);
  return v;
}
/** The same, kept: it is asked for all the time. */
const std::vector<Visit>& before(int i, double begun) {
  thread_local double of = 0;
  thread_local std::array<std::vector<Visit>, kAll> all;
  if (of != begun) of = begun, all.fill({});
  if (all[i].empty()) all[i] = lived(i, begun);
  return all[i];
}
/** What became of the visit that was going on when the house was opened: it still is, or it ended, and another one may have begun. */
std::vector<Visit> lately(int i, double u) {
  const double begun = opened(u);
  std::vector<Visit> v = {before(i, begun).back()};
  if (i >= kCount) return v;
  auto pace = [&](Visit& x) {  // Sam walks up and down
    for (double t = x.from; i == kSam && t < u;) {
      const double k = clock(t), at = std::fmod(k, 600);
      const int place = placeOf(i, k);
      if (x.stays.empty() || x.stays.back().at != place) {
        if (!x.stays.empty()) x.stays.back().to = t;
        x.stays.push_back({t, kOpen, place});
      }
      t += std::min(at > 430 ? 600 - at : 430 - at, 100000 - k) + 0.001;
    }
  };
  pace(v[0]);
  bool off = false;
  const double back = seenAgain(i, off);
  if (back <= begun && !off) return v;
  const State::Person* p = changed(i);
  Visit& x = v[0];
  x.to = std::max(x.from + 1, p && p->since > begun && (off || p->since < back) ? p->since : back > begun ? std::min(u - 1, back - 4) : u - 1);
  while (x.stays.size() > 1 && x.stays.back().from >= x.to) x.stays.pop_back();
  x.stays.back().to = x.to;
  if (off) return v;
  v.push_back({back, kOpen, {}});
  if (i == kSam) pace(v[1]);
  if (v[1].stays.empty()) v[1].stays = {{back, kOpen, placeOf(i, clock(u))}};
  return v;
}
/** All of a client's visits up to this moment, the oldest first. The last one is open while it is here. */
std::vector<Visit> visits(int i, double u) {
  std::vector<Visit> v = before(i, opened(u));
  v.pop_back();
  for (Visit& x : lately(i, u)) v.push_back(std::move(x));
  return v;
}
/** Until when an address is somebody's, or 0 if that is over. Halfway through its time a lease is renewed. */
double leasedUntil(int i, double u) {
  const double lasts = netOf(i) == GUESTS ? 14400 : kDay;
  const Visit v = lately(i, u).back();
  const double until = v.from + std::floor((std::min(v.to, u) - v.from) / lasts * 2) * lasts / 2 + lasts;
  return until > u ? until : 0;
}

/** A radio that the console moved to another channel by itself, a little after three at night. */
struct Move {
  double t;
  int g;
  bool five;
  int from, to;
};
/** All of them, the latest first, back from the channels of today. */
const std::vector<Move>& moves(double begun) {
  thread_local double of = 0;
  thread_local std::vector<Move> v;
  if (of == begun) return v;
  of = begun, v.clear();
  int on[3][2];
  for (int g = 0; g < 3; g++) on[g][0] = kAir[g].ch2, on[g][1] = kAir[g].ch5;
  for (int d = 0; d < 88; d++)
    for (int g = 2; g >= 0; g--)
      for (int five = 1; five >= 0; five--) {
        const double seed = d * 7.3 + g * 2.1 + five, t = fc::midnight(begun, d) + 3 * 3600 + 120 + 25 * hash(d) + g * 4 + five;
        if (t > begun || hash(seed) > (five ? 0.04 : 0.3)) continue;
        static const std::vector<int> choices[] = {{1, 6, 11}, {36, 52, 100, 149}};
        std::vector<int> others = choices[five];
        std::erase(others, on[g][five]);
        const int was = others[static_cast<size_t>(hash(seed + .5) * others.size())];
        v.push_back({t, HALL + g, five == 1, was, on[g][five]});
        on[g][five] = was;
      }
  return v;
}
int channelAt(int g, bool five, double t, double u) {
  int c = five ? kAir[g - HALL].ch5 : kAir[g - HALL].ch2;
  if (const State::Tune* r = tuneOf(g, five); r && t >= r->at) return r->channel;
  for (const Move& m : moves(opened(u))) {
    if (m.t < t) break;
    if (m.g == g && m.five == five) c = m.from;
  }
  return c;
}

/** What hangs off a port: the address and the VLAN of each. */
std::vector<std::pair<std::string, int>> behind(int g, int port, double t) {
  std::vector<std::pair<std::string, int>> v;
  const std::function<void(int, int)> all = [&](int d, int from) {  // everything at a device, except where it was asked from
    v.push_back({kGear[d].mac, kVlan[HOME]});
    for (int i = 0; i < kCount; i++)
      if (placeOf(i, t) == d && present(i)) v.push_back({macOf(i), kVlan[netOf(i)]});
    for (int k = 0; k < GEAR; k++)
      if (kUp[k][0] == d && k != from && !dark(k)) all(k, d);
    if (kUp[d][0] >= 0 && kUp[d][0] != from) all(kUp[d][0], d);
  };
  for (int i = 0; i < kCount; i++)
    if (kWho[i].at == g && kWho[i].port == port && present(i)) v.push_back({macOf(i), kVlan[netOf(i)]});
  for (int k = 0; k < GEAR; k++)
    if (kUp[k][0] == g && kUp[k][1] == port && !dark(k)) all(k, g);
  if (kUp[g][0] >= 0 && kUp[g][2] == port) all(kUp[g][0], g);
  return v;
}

// ---- answers --------------------------------------------------------------------------------
std::string wrap(const std::function<void(JsonOut&)>& rows) {
  JsonOut j;
  j.obj().obj("meta").s("rc", "ok").end().arr("data");
  rows(j);
  return j.end().end().text();
}

/** The networks around the house. */
struct Near {
  const char* ssid;
  int channel, width;
  int dbm[3];         // in the hallway, the loft and the kitchen. 0: not heard there
  int security;       // of the ones below
  const char* maker;
  double seen;        // hours ago, 0: all the time
  double first;       // days ago
  bool known = false;
};
const char* const kSecurity[] = {"Open", "WPA2-Personal (AES/CCMP)", "WPA3/WPA2-Personal (AES/CCMP)", "WPA3-Personal (AES/CCMP)", "WPA2-Enterprise (AES/CCMP)"};
const Near kNear[] = {
    {"Harbor View", 1, 20, {-72, -78, 0}, 1, "Netgear", 0, 400, true},
    {"Harbor View Guest", 2, 20, {0, -81, -88}, 0, "Netgear", 0, 400, true},
    {"", 4, 20, {-90, 0, -83}, 1, "Arris Group, Inc.", 0, 310},
    {"Maple 12", 6, 20, {-68, -74, -79}, 1, "AVM GmbH", 0, 400, true},
    {"PrintServer", 6, 20, {-86, -79, 0}, 1, "HP Inc.", 0, 122},
    {"", 9, 20, {0, 0, -85}, 3, "", 0, 71},
    {"TheLanBeforeTime", 11, 20, {-74, -80, -83}, 1, "ASUSTek Computer Inc.", 0, 400},
    {"Harbor View", 11, 20, {-84, -80, 0}, 1, "Netgear", 0, 188, true},
    {"Harbor View 5G", 36, 80, {-83, 0, -79}, 2, "Netgear", 0, 400, true},
    {"", 44, 40, {-84, 0, 0}, 1, "Sagemcom", 0, 96},
    {"Unit 4", 60, 20, {0, -86, 0}, 1, "TP-Link Systems Inc.", 0, 240},
    {"Maple 12", 132, 40, {0, -88, -82}, 2, "AVM GmbH", 0, 400, true},
    {"Northwind", 149, 80, {-76, -61, -84}, 1, "ASUSTek Computer Inc.", 0, 12},
    {"", 157, 40, {0, -77, 0}, 1, "Sagemcom", 0, 96},
    {"Rivera", 6, 20, {-81, 0, -70}, 1, "TP-Link Systems Inc.", 0, 0.15},
    {"DIRECT-4b-OfficeJet", 6, 20, {0, -83, 0}, 1, "HP Inc.", 5.2, 160},
    {"Pixel_4821", 1, 20, {-79, 0, 0}, 3, "", 0.7, 0.06},
    {"Cedar Lane", 100, 80, {0, -87, -85}, 2, "eero inc.", 2.4, 44},
    {"", 116, 80, {0, -89, 0}, 4, "Cisco Systems, Inc", 9.1, 25},
    {"Unit 4", 6, 20, {0, -85, 0}, 1, "TP-Link Systems Inc.", 33, 240},
    {"AndroidAP3F", 6, 20, {-77, 0, 0}, 1, "", 53, 2.3},
    {"Blue Heron Cafe", 11, 20, {0, -90, 0}, 0, "Ubiquiti Inc", 82, 66},
    {"VAN-GUEST-17", 1, 20, {-82, 0, 0}, 1, "Teltonika", 121, 5.1},
    {"", 8, 20, {0, 0, -88}, 1, "", 147, 90},
    {"Birch House", 149, 80, {0, -88, 0}, 2, "eero inc.", 198, 51},
    {"SmartTV_5511", 40, 20, {-88, 0, 0}, 1, "LG Electronics", 266, 104},
    {"TheLanBeforeTime_5G", 52, 80, {-86, -90, 0}, 1, "ASUSTek Computer Inc.", 317, 130},
    {"Lou's iPhone", 6, 20, {-75, 0, -80}, 3, "", 411, 17.2},
    {"Setup-A91C", 11, 20, {-80, 0, 0}, 0, "Espressif Inc.", 508, 21.3},
    {"Harbor View IoT", 1, 20, {-74, -81, 0}, 1, "Netgear", 631, 210, true},
};
std::string nearMac(size_t k) { return fc::fmt("02:00:5e:40:00:%02x", static_cast<int>(k)); }

struct Air {
  double sending, receiving, others;
};
Air airOf(int g, bool five, double told) {
  const double* l = five ? kAir[g - HALL].load5 : kAir[g - HALL].load2;
  auto w = [&](int k, double q) { return 0.62 + 0.55 * wave(told / q / 10, g * 10 + five * 5 + k) + 0.22 * wave(told / 23, g * 9 + k); };
  return {std::round(l[0] * w(1, 3)), std::round(l[1] * w(2, 4)), std::round(l[2] * w(3, 6))};
}

/** What sits in an SFP port. Only a module with a laser says how it is doing. The gateway and the switches put it differently. */
void module(JsonOut& j, int g, int n, double t) {
  struct Optic {
    int gear, port;
    const char *part, *type;
    double tx, rx, bias, temp;
  };
  static const Optic optics[] = {{GW, 10, "LR-10G-1310", "10GBase-LR", -2.1, -6.4, 34.8, 46}, {CORE, 2, "SR-10G-850", "10GBase-SR", -2.4, -3.1, 6.9, 41}, {RACK, 25, "SR-10G-850", "10GBase-SR", -2.6, -2.9, 6.7, 43}, {CORE, 28, "LR-10G-1310", "10GBase-LR", -1.9, -9.8, 33.1, 40}, {SHOP, 9, "LR-10G-1310", "10GBase-LR", -2.2, -9.2, 35.0, 36}, {CORE, 7, "RJ45-10G-T", "10GBase-T", 0, 0, 0, 0}};
  const Optic* o = std::find_if(std::begin(optics), std::end(optics), [&](const Optic& x) { return x.gear == g && x.port == n; });
  if (o == std::end(optics)) o = nullptr;
  j.s("sfp_vendor", "Example Optics").s("sfp_part", o ? o->part : "DAC-10G-1M").s("sfp_serial", fc::fmt("EX%d%05d", g + 1, n * 1377));
  if (g != GW) j.s("sfp_compliance", o ? o->type : "DAC");
  j.b(g == GW ? "sfp_rx_los" : "sfp_rxfault", false).b(g == GW ? "sfp_tx_fault" : "sfp_txfault", false);
  if (!o || !o->bias) return;
  const std::pair<const char*, double> readings[] = {{"sfp_temperature", o->temp + 1.5 * wave(t / 60, n)}, {"sfp_voltage", 3.29 + 0.01 * wave(t / 20, n)}, {"sfp_current", o->bias + 0.2 * wave(t / 9, n)}, {"sfp_txpower", o->tx + 0.06 * wave(t / 7, n)}, {"sfp_rxpower", o->rx + 0.12 * wave(t / 5, n)}};
  for (const auto& [name, v] : readings)
    if (g == GW) j.n(name, v);
    else j.s(name, fc::fmt("%.3f", v));
}
struct Jack {
  int first, last;
  const char* media;
  bool poe;
  int64_t caps() const { return 1 << 20 | (media[0] == 'G' ? 0b101010 : media[4] == '2' ? 1 << 13 | 1 << 8 : 1 << 8 | 1 << 5); }  // the last bit: both ends agree on one
};
const std::vector<Jack> kJacks[] = {
    {{1, 8, "GE", false}, {9, 9, "GE", false}, {10, 11, "SFP+", false}},
    {{1, 28, "SFP+", false}, {29, 32, "SFP28", false}},
    {{1, 24, "GE", true}, {25, 26, "SFP+", false}},
    {{1, 8, "GE", true}, {9, 10, "SFP+", false}},
};
std::vector<Socket> socketsOf(int g) {
  std::vector<Socket> v;
  for (const Jack& k : kJacks[g])
    for (int n = k.first; n <= k.last; n++) v.push_back({n, k.poe, k.caps()});
  return v;
}
/** What was set for the ports of a device by some time, as JSON. The house came with one network for each socket that somebody is plugged into. */
std::string portsSet(int g, double by) {
  if (house)
    if (const auto it = house->ports.find(g); it != house->ports.end())
      for (auto k = it->second.rbegin(); k != it->second.rend(); ++k)
        if (k->first <= by) return k->second;
  JsonOut j;
  j.arr();
  for (const Socket& s : socketsOf(g))
    if (const int who = ownerOf(g, s.idx); who >= 0) {
      j.obj().n("port_idx", s.idx).s("setting_preference", "auto").s("forward", "native").s("native_networkconf_id", kNet[kWho[who].net]).s("tagged_vlan_mgmt", "block_all").s("voice_networkconf_id", "");
      if (kWho[who].net == CAMS) j.b("isolation", true);
      j.end();
    }
  return j.end().take();
}
/** What that makes of a port. */
State::Plug plugIn(fc::Json e) {
  State::Plug p;
  const std::string_view lan = e["native_networkconf_id"].view(), tagged = e["tagged_vlan_mgmt"].view(), way = e["forward"].view();
  auto number = [](std::string_view id) { return static_cast<int>(std::find(kNet.begin(), kNet.end(), id) - kNet.begin()); };
  p.on = way != "disabled", p.power = e["poe_mode"].view() != "off", p.speed = e["autoneg"] && !e["autoneg"].flag() ? e["speed"].i() : 0;
  p.native = !e["native_networkconf_id"] ? HOME : lan.empty() ? -1 : number(lan);
  if (tagged == "block_all" || way == "native") p.carries = 0;
  if (tagged == "custom")
    for (fc::Json x : e["excluded_networkconf_ids"]) p.carries &= ~(1u << number(x.view()));
  if (p.native >= 0) p.carries |= 1u << p.native;
  return p;
}
void ports(JsonOut& j, int g, double t, double unixTime) {
  const double told = toldAt(g, t);
  j.raw("port_overrides", portsSet(g, unixTime));
  const fc::JsonDoc known(portsSet(g, unixTime - (t - told)));  // the device itself tells of it when it reports the next time
  j.arr("port_table");
  for (const Jack& k : kJacks[g])
    for (int n = k.first; n <= k.last; n++) {
      int who = -1, gear = -1, speed = 0;
      for (int i = 0; i < kCount; i++)
        if (kWho[i].at == g && kWho[i].port == n && present(i)) who = i, speed = kWho[i].mbps;
      fc::Json set;
      for (fc::Json e : known.root())
        if (e["port_idx"].i() == n) set = e;
      const State::Plug* plug = plugAt(g, n);
      for (int i = 0; i < GEAR; i++)
        if (kUp[i][0] == g && kUp[i][1] == n && !dark(i)) gear = i, speed = kUp[i][3];
      const bool uplink = kUp[g][2] == n;
      if (uplink) speed = kUp[g][3];
      if (plug && plug->speed) speed = std::min(speed, plug->speed);
      Flow f = who >= 0 ? flowOf(who, told) : gear >= 0 || uplink ? gearFlow(uplink ? g : gear, told) : Flow();
      if (g == CORE && uplink) f = {lineDown(told), lineUp(told)};
      double watts = (plug && !(plug->power && plug->on)) || (house && house->cycled.count({g, n}) && house->u < house->cycled.at({g, n}) + 6) ? 0 : wattsAt(g, n);
      if (watts) watts *= 0.97 + 0.06 * wave(told / 20, n);
      j.obj().n("port_idx", n).s("name", set["name"].str(fc::fmt("%s %d", k.media[0] == 'S' ? "SFP+" : "Port", n))).s("media", k.media).b("up", speed > 0).b("enable", !plug || plug->on).n("speed", speed ? speed : 1000).b("full_duplex", true).b("is_uplink", uplink);
      j.b("port_poe", k.poe).b("poe_enable", watts > 0).s("poe_power", fc::fmt("%.2f", watts)).s("poe_class", watts > 0 ? "Class 4" : "Unknown").n("speed_caps", static_cast<double>(k.caps())).s("op_mode", "switch");
      // What is set comes back word for word. A port nobody has touched only says that everything passes.
      if (k.poe) j.s("poe_mode", set["poe_mode"].str("auto"));
      j.s("forward", set["forward"].str("all")).b("autoneg", set["autoneg"].flag(true)).b("isolation", set["isolation"].flag());
      for (const char* key : {"native_networkconf_id", "tagged_vlan_mgmt", "excluded_networkconf_ids", "voice_networkconf_id", "setting_preference", "port_security_enabled", "port_security_mac_address"})
        if (set[key]) sending::copy(j, key, set[key]);
      j.n("tx_bytes-r", (uplink ? f.u : f.d) * kMbps).n("rx_bytes-r", (uplink ? f.d : f.u) * kMbps);
      const double day = who >= 0 ? kWho[who].day * 1e9 * 12 : speed ? 3.1e12 : 0;
      j.n("tx_bytes", day * (uplink ? 0.2 : 0.8)).n("rx_bytes", day * (uplink ? 0.8 : 0.2)).n("rx_errors", g == RACK && n == 14 ? 212 : 0).n("tx_errors", 0).n("rx_dropped", g == RACK && n == 14 ? 31 : 0).n("tx_dropped", 0);
      j.n("link_down_count", g == RACK && n == 14 ? 7 : speed ? 1 : 0).n("mac_table_count", static_cast<double>(behind(g, n, t).size()));
      j.s("stp_state", speed ? "forwarding" : "disabled").s("stp_role", !speed || g == GW ? "disabled" : uplink && g != CORE ? "root" : "designated").n("stp_pathcost", speed >= 10000 ? 2000 : speed == 100 ? 200000 : 20000).arr("stp_state_change_count").obj().n("mst", 0).n("change_count", g == RACK && n == 14 ? 15 : speed ? 2 : 0).end().end().b("aggregated_by", false).b("sfp_found", k.media[0] == 'S' && speed > 0);
      if (k.media[0] == 'S' && speed) module(j, g, n, told);
      if (g == GW) j.s("network_name", n == 10 ? "wan" : n == 9 ? "wan2" : "lan");
      if (who >= 0) j.obj("last_connection").s("mac", macOf(who)).s("ip", ipOf(who)).b("connected", true).n("last_seen", std::floor(unixTime - (t - told))).end();
      else if (g == RACK && n == 1) j.obj("last_connection").s("mac", "02:00:5e:20:00:f3").s("ip", "192.168.1.158").b("connected", false).n("last_seen", std::floor(opened(unixTime) - kGone[2].hours * 3600)).end();
      j.end();
    }
  j.end();
}

/** Takes what was set for the ports of a device. */
void plugIn(State& to, int g, const std::string& next, double u) {
  const std::string before = portsSet(g, u);
  const fc::JsonDoc was(before), is(next);
  auto& log = to.ports[g];
  if (log.empty()) log.push_back({0, before});
  log.push_back({u, next});
  for (const Socket& s : socketsOf(g)) {
    auto of = [&](const fc::JsonDoc& d) {
      for (fc::Json e : d.root())
        if (e["port_idx"].i() == s.idx) return plugIn(e);
      return State::Plug();
    };
    const State::Plug a = of(was), b = of(is);
    if (a.same(b)) continue;
    State::Plug& k = to.plugs[{g, s.idx}];
    const double at = a.on != b.on || a.power != b.power || a.native != b.native || a.speed != b.speed ? u : k.at;
    k = b, k.at = at, k.boots = b.on && b.power && !(a.on && a.power);
  }
}
/** Where the console gets the firmware from that a device had before. Nobody asks there for it. */
std::string olderAt(int g, const std::string& build) { return "https://fw-download.ubnt.com/data/example/" + std::string(kGear[g].code) + "-" + build + ".bin"; }
/** The console's number for what a device is doing. */
int stateOf(int g, bool off) {
  if (const State::Firmware fw = firmwareOf(g); fw.at && house->u > fw.at + 2 && house->u < fw.at + kInstall) return 4;
  if (off) return 0;
  auto busy = [&](double since, double takes) { return house->u > since + 1 && house->u < since + takes; };
  for (const bool five : {false, true})
    if (const State::Tune* r = g >= HALL ? tuneOf(g, five) : nullptr; r && busy(r->at, kRetune)) return 5;
  if (const auto it = house->ports.find(g); it != house->ports.end() && busy(it->second.back().first, kReplug)) return 5;
  return 1;
}
/** The radios of an access point with everything that is set for them and that they can do, as JSON. */
std::string radiosSet(int g) {
  if (house)
    if (const auto it = house->radios.find(g); it != house->radios.end()) return it->second.back().second;
  JsonOut j;
  j.arr();
  for (const bool five : {false, true}) {
    const bool newer = g != KIT;
    j.obj().s("name", five ? "wifi1" : "wifi0").s("radio", five ? "na" : "ng");
    if (g == LOFT && five) j.s("channel", "auto");
    else j.n("channel", channelNow(g, five));
    j.s("ht", five ? "80" : "20").s("tx_power_mode", "auto").b("min_rssi_enabled", false).n("antenna_gain", five ? 5 : 4).n("antenna_id", -1).b("vwire_enabled", true).b("hard_noise_floor_enabled", false).b("sens_level_enabled", false);
    j.n("nss", five || g == KIT ? 4 : 2).b("is_11ax", newer).b("is_11ac", true).n("min_txpower", 6).n("max_txpower", five ? 26 : newer ? 24 : 25).b("has_dfs", five).b("has_fccdfs", five).b("has_ht160", five && newer).end();
  }
  return j.end().take();
}
/** Takes what was set for the radios of an access point. */
void tune(State& to, int g, fc::Json was, const std::string& next, double u) {
  const fc::JsonDoc is(next);
  for (const size_t k : {0, 1}) {
    const fc::Json a = was[k], b = is.root()[k];
    if (std::all_of(b.begin(), b.end(), [&](fc::Json x) { return a[x.key()].view() == x.view() && a[x.key()].num() == x.num() && a[x.key()].flag() == x.flag(); }) && a.size() == b.size()) continue;
    const bool five = k == 1;
    const int width = atoi(b["ht"].str().c_str()), most = b["max_txpower"].i(), now = channelNow(g, five);
    const std::string_view power = b["tx_power_mode"].view();
    State::Tune t{};
    t.width = width, t.channel = b["channel"].isNum() ? b["channel"].i() : width == 160 && now > 128 ? 36 : now;
    t.dbm = power == "custom" ? b["tx_power"].i() : power == "high" ? most : power == "medium" ? most - 6 : power == "low" ? b["min_txpower"].i() : five ? 23 : 15;
    t.floor = b["min_rssi_enabled"].flag() ? b["min_rssi"].i() : 0, t.at = u;
    to.tunes[{g, five}] = t;
  }
  to.radios[g].push_back({u, next});
}
void gear(JsonOut& j, int g, double unixTime) {
  const double t = clock(unixTime), told = toldAt(g, t), at = unixTime - (t - told);
  const Gear& d = kGear[g];
  bool off = false;
  double back = backAt(g, off);
  if (back > unixTime) back = 0;  // until then the console has what it said last
  j.obj().s("_id", fc::fmt("dev-%d", g)).s("external_id", fc::fmt("dev-ext-%d", g)).s("mac", d.mac).s("name", titleOf(g)).s("type", d.type).s("model", d.code).s("shortname", d.code).s("ip", d.ip).b("adopted", true).n("state", stateOf(g, off)).b("is_gateway", g == GW);
  const State::Firmware fw = firmwareOf(g);
  const std::string runs = unixTime < fw.at + kInstall ? fw.was : fw.build;
  const bool more = !fw.next.empty() && runs == fw.build;
  j.s("version", runs).s("displayable_version", versionText(runs)).b("upgradable", more).n("upgrade_duration", g < HALL ? 300 : 180);
  if (more) j.s("upgrade_to_firmware", fw.next);
  if (!fw.last.empty() && runs == fw.build) j.s("previous_firmware_version", fw.last).s("previous_firmware_url", olderAt(g, fw.last));
  const auto tag = house->tags.find(g);
  j.b("locating", tag != house->tags.end() && tag->second.flashing);
  if (g != GW) j.s("led_override", tag == house->tags.end() ? "default" : tag->second.led);
  const double since = unixTime - opened(unixTime), up = kPower - 180 + since;
  j.n("uptime", back ? std::max(1.0, unixTime - back) : g == HALL || g == LOFT ? kUpdated[g - HALL] + since : up).n("last_seen", std::floor(at)).n("connected_at", std::floor(unixTime - up)).n("num_sta", 0).n("satisfaction", g == KIT ? 86 : 97);
  j.obj("system-stats").s("cpu", fc::fmt("%.1f", (g == GW ? 14 : 5 + g) + 9 * wave(told / 3, 77 + g))).s("mem", fc::fmt("%.1f", g == GW ? 61.2 : 32.0 + g)).end();
  if (g == GW) {
    j.arr("temperatures");
    j.obj().s("name", "CPU").s("type", "cpu").n("value", 52 + 2 * wave(told / 30, 7)).end();
    j.obj().s("name", "Local").s("type", "board").n("value", 44).end();
    j.end().arr("storage");
    j.obj().s("name", "Internal").s("mount_point", "/").n("size", 14e9).n("used", 6.3e9).end();
    j.obj().s("name", "Drive 1").s("mount_point", "/volume1").n("size", 4e12).n("used", 2.9e12).end();
    j.end();
  } else if (g < HALL) {
    j.b("has_temperature", true).n("general_temperature", g == CORE ? 52 : g == RACK ? 47 : 41);
  }
  if (g == RACK) j.n("total_max_effective_power", 400).n("total_used_power", 51.9);
  if (g == SHOP) j.n("total_max_effective_power", 120).n("total_used_power", 9.8);
  if (g > GW && g < HALL) j.s("stp_version", "rstp").s("stp_priority", g == CORE ? "4096" : "32768").s("root_switch", kGear[CORE].mac);
  const Flow f = gearFlow(g, told);
  j.obj("uplink").b("up", true).s("type", "wire").n("speed", kUp[g][3]).n("port_idx", kUp[g][2]).n("rx_bytes-r", f.d * kMbps).n("tx_bytes-r", f.u * kMbps);
  if (g == GW) j.s("name", "eth9");
  else j.s("uplink_mac", kGear[kUp[g][0]].mac).n("uplink_remote_port", kUp[g][1]);
  j.end();
  if (g <= SHOP) ports(j, g, t, unixTime);
  if (g == GW) {
    j.obj("wan1").b("up", true).b("is_uplink", true).s("ifname", "eth9").s("uplink_ifname", "eth9").n("port_idx", 10).n("speed", 10000).s("ip", d.ip).n("rx_bytes-r", f.d * kMbps).n("tx_bytes-r", f.u * kMbps).n("latency", 9).n("availability", 100).end();
    j.obj("last_wan_status").s("WAN", "online").end();
    j.obj("geo_info").obj("WAN").s("isp_name", "Example Fiber").s("country_code", "US").end().end();
    const bool testing = !house->tests.empty() && unixTime > house->tests.back() + 1 && unixTime < house->tests.back() + kTest;
    j.arr("speedtest-pending-interfaces");
    if (testing) j.s("", "WAN");
    j.end().obj("speedtest-status").n("status_summary", testing ? 1 : 2).end();
    j.obj("uptime_stats").obj("WAN").n("latency_average", 9).n("availability", 100).arr("monitors");
    static const char* targets[] = {"ping.example.net", "dns.example.net", "www.example.com"};
    for (int i = 0; i < 3; i++) j.obj().s("target", targets[i]).s("type", i == 1 ? "dns" : "icmp").n("latency_average", 8 + i * 2).n("availability", 100).end();
    j.end().end().end();
    j.arr("network_table");
    for (int k = 0; k < 4; k++) {
      Flow nf;
      int leases = 0;
      for (int i = 0; i < kCount; i++)
        if (netOf(i) == k && kWho[i].web) nf += flowOf(i, told);
      for (int i = 0; i < kAll; i++) leases += netOf(i) == k && fixedOf(i).empty() && leasedUntil(i, unixTime) > 0;
      j.obj().s("_id", kNet[k]).s("ip", fc::split(kSubnet[k], '/')[0]).n("active_dhcp_lease_count", leases).n("tx_bytes-r", nf.d * kMbps).n("rx_bytes-r", nf.u * kMbps).end();
    }
    j.end();
  }
  if (g >= HALL) {
    const Radios& a = kAir[g - HALL];
    int on2 = 0, on5 = 0;
    for (int i = 0; i < kCount; i++)
      if (placeOf(i, t) == g && present(i)) (kWho[i].band == 5 ? on5 : on2)++;
    j.raw("radio_table", radiosSet(g)).arr("radio_table_stats");
    for (int b = 0; b < 2; b++) {
      const double* l = b ? a.load5 : a.load2;
      const auto [s, r, o] = airOf(g, b != 0, told);
      j.obj().s("radio", b ? "na" : "ng").s("name", b ? "wifi1" : "wifi0").n("channel", channelNow(g, b)).n("bw", widthNow(g, b)).n("tx_power", powerNow(g, b)).n("num_sta", b ? on5 : on2).n("cu_total", s + r + o).n("cu_self_tx", s).n("cu_self_rx", r).n("tx_retries_pct", l[3]).n("satisfaction", b ? 98 : 91).end();
    }
    j.end().n("wifi_caps2", g == KIT ? 48 : 5246704).arr("scan_radio_table").end().arr("vap_table");
    for (int s = 0; s < 3; s++)
      for (int b = 0; b < (s == 1 ? 1 : 2); b++) j.obj().s("essid", kSsid[s]).s("wlanconf_id", fc::fmt("wlan-%d", s)).s("bssid", fc::fmt("02:00:5e:30:%02x:%02x", g, s * 2 + b)).s("radio", b ? "na" : "ng").n("channel", channelNow(g, b)).n("num_sta", 0).b("up", true).end();
    j.end();
  }
  j.end();
}

double usedIn(int i, double from, double to, bool all = false);
double downPart(int i);
void clientRow(JsonOut& j, int i, double unixTime) {
  const Who& w = kWho[i];
  const double t = clock(unixTime);
  const int at = placeOf(i, t);
  const Flow f = flowOf(i, std::floor(t));
  bool off = false;
  double back = seenAgain(i, off);
  if (off) return;
  if (back > unixTime) back = 0;  // it hasn't gone yet
  const int net = netOf(i);
  j.obj().s("_id", idOf(i)).s("mac", macOf(i)).s("hostname", hostOf(i)).s("oui", w.maker).s("ip", ipOf(i)).s("network_id", kNet[net]).s("network", kNetName[net]).n("vlan", kVlan[net]).n("gw_vlan", kVlan[net]).b("is_wired", !w.band);
  j.n("first_seen", opened(unixTime) - 86400.0 * (i == kCount - 1 ? 0.26 : 200 + i * 9)).n("last_seen", std::floor(unixTime) - 1).n("uptime", back ? std::max(1.0, unixTime - back) : w.hours * 3600 + unixTime - opened(unixTime)).n("satisfaction", w.dbm < -75 ? 62 : 98);
  settings(j, i);
  const Visit visit = lately(i, unixTime).back();
  const double used = usedIn(i, visit.from, unixTime, true), down = std::round(used * downPart(i)), up = std::round(used) - down;
  if (!w.band) {
    const State::Plug* p = plugAt(at, w.port);
    j.s("sw_mac", kGear[at].mac).n("sw_port", w.port).n("wired_rate_mbps", p && p->speed ? std::min(p->speed, w.mbps) : w.mbps).n("wired-tx_bytes-r", f.d * kMbps).n("wired-rx_bytes-r", f.u * kMbps).n("wired-tx_bytes", down).n("wired-rx_bytes", up);
  } else {
    const bool five = w.band == 5;
    const double sig = signalAt(i, at) + powerNow(at, five) - (five ? 23 : 15) + std::round(2.4 * (wave(t / 7, i) - 0.5));
    const double rate = five ? 1201 * std::clamp((sig + 92) / 40, 0.2, 1.0) : 287 * std::clamp((sig + 94) / 40, 0.06, 1.0);
    j.s("ap_mac", kGear[at].mac).s("essid", w.net == HOME ? "Rivera" : "Rivera Things").s("radio", five ? "na" : "ng").s("radio_proto", at == KIT ? (five ? "ac" : "ng") : "ax").n("channel", channelNow(at, five)).n("channel_width", widthNow(at, five)).n("nss", 2);
    j.n("signal", sig).n("noise", five ? -96 : -91).n("tx_rate", std::round(rate) * 1000).n("rx_rate", std::round(rate * 0.8) * 1000).n("wifi_tx_retries_percentage", w.dbm < -80 ? 22 : w.dbm < -70 ? 12 : 3).n("roam_count", static_cast<double>(visit.stays.size() - 1));
    j.n("tx_bytes-r", f.d * kMbps).n("rx_bytes-r", f.u * kMbps).n("tx_bytes", down).n("rx_bytes", up);
  }
  j.end();
}

// ---- the firewall ---------------------------------------------------------------------------
const char* kZones[] = {"External", "Home", "Things", "Cameras", "Guests", "Gateway"};
const char* kZoneKey[] = {"external", "internal", "", "", "hotspot", "gateway"};
/** From the row, to the column: A all, B nothing, S some, blank for nothing to say. */
const char* kReach[] = {"-SBBBS", "AAASBA", "SSABBS", "BSBBBS", "ABBBBS", "AAAAA-"};
struct Rule {
  int from, to;
  const char *name, *action, *proto, *ports, *ip, *who;  // ip: the far end; who: clients at this end, or "list"
  int hits;
};
const Rule kRules[] = {
    {0, 1, "Known bad addresses", "BLOCK", "all", "", "", "list", 1204},
    {0, 1, "Jellyfin", "ALLOW", "tcp", "8096", "192.168.1.10", "", 86},
    {0, 1, "Home Assistant", "ALLOW", "tcp", "8123", "192.168.1.10", "203.0.113.0/24", 12},
    {0, 1, "Block everything else", "BLOCK", "all", "", "", "", 9310},
    {0, 5, "WireGuard", "ALLOW", "udp", "51820", "", "", 31},
    {0, 5, "Block everything else", "BLOCK", "all", "", "", "", 22918},
    {1, 0, "No plain DNS", "BLOCK", "tcp_udp", "53", "", "", 318},
    {1, 0, "Kids' tablets after 21:00", "BLOCK", "all", "", "", "28,35", 44},
    {1, 2, "Full access", "ALLOW", "all", "", "", "", 2118},
    {1, 3, "Watch the cameras", "ALLOW", "tcp", "443,554", "", "", 604},
    {2, 0, "TV and speakers", "ALLOW", "all", "", "", "3,5,30,34", 4871},
    {2, 0, "Vacuum stays home", "BLOCK", "all", "", "", "25", 912},
    {2, 0, "Everything else", "ALLOW", "all", "", "", "", 1066},
    {2, 1, "TV to VAULT", "ALLOW", "tcp", "8096", "192.168.1.10", "", 143},
    {2, 1, "Speakers to VAULT", "ALLOW", "tcp", "445", "192.168.1.10", "", 67},
    {2, 1, "Block everything else", "BLOCK", "all", "", "", "", 2240},
    {2, 5, "DNS and time only", "ALLOW", "udp", "53,123", "", "", 8402},
    {3, 0, "Cameras stay home", "BLOCK", "all", "", "", "", 3377},
    {3, 1, "Recording", "ALLOW", "tcp", "445", "192.168.1.10", "", 96204},
    {3, 5, "DNS and time only", "ALLOW", "udp", "53,123", "", "", 2911},
    {4, 0, "Known bad addresses", "BLOCK", "all", "", "", "list", 0},
    {4, 0, "Everything else", "ALLOW", "all", "", "", "", 0},
    {4, 5, "DNS and sign-in page", "ALLOW", "tcp_udp", "53,8880", "", "", 0},
};
std::string zoneId(int z) { return fc::fmt("zone-%d", z); }
/** Those of the rules that block without a word in the log of flows. */
bool quiet(int rule) { return rule == 0 || rule == 3 || rule == 7 || rule == 15; }
constexpr int kTablets = 7, kWatching = 9;
/** When a rule applies. */
Hours hoursOf(int rule) { return rule == kTablets ? Hours{127, 21 * 60, 7 * 60} : Hours{}; }

/** Ids of the policies the house came with, and of those that belong to the gateway. */
std::string ruleId(int i) { return fc::fmt("pol-%d-%d", 10000 + i, 10001 + i); }
const Rules& rulesAsTheyCame() {
  static const Rules all = [] {
    auto v = std::make_shared<std::vector<HousePolicy>>();
    for (const Rule& r : kRules) {
      const int i = static_cast<int>(v->size());
      HousePolicy p;
      p.id = ruleId(i), p.name = r.name, p.action = r.action, p.proto = r.proto, p.index = 10000 + i, p.hits = r.hits, p.hours = hoursOf(i), p.reports = !quiet(i), p.answers = i == kWatching;
      p.from.zone = r.from, p.to.zone = r.to, p.to.ports = r.ports;
      if (p.action == "BLOCK" && !*r.ports && !*r.who) p.states = "CUSTOM";  // answers to what the other side began still get through
      if (*r.ip) p.to.what = "IP", p.to.values = {r.ip};
      const std::string who = r.who;
      if (who == "list") p.from.what = "LIST";
      else if (who.find('/') != std::string::npos) p.from.what = "IP", p.from.values = {who};
      else if (!who.empty()) {
        p.from.what = "CLIENT";
        for (const std::string& k : fc::split(who, ',')) p.from.values.push_back(macOf(atoi(k.c_str())));
      }
      v->push_back(std::move(p));
    }
    return v;
  }();
  return all;
}
constexpr int kLate = 2147480000;  // the place of the first that comes after those of the gateway
/** The person's policies at some time, or null while they were as they came. */
const std::vector<HousePolicy>* rulesAt(double t) {
  const std::vector<HousePolicy>* v = nullptr;
  if (house)
    for (const auto& [since, rules] : house->eras)
      if (since < t) v = rules.get();
  return v;
}
/** Every policy of the house, with those that belong to the gateway. */
std::vector<HousePolicy> policiesNow() {
  std::vector<HousePolicy> v = house ? *house->rules : *rulesAsTheyCame();
  auto marked = [&](HousePolicy& p) {  // what can be switched for one of the gateway's own
    if (!house) return;
    if (const auto m = house->builtin.find(p.id); m != house->builtin.end()) p.log = m->second.log > 0, p.reports = m->second.report < 0 ? p.reports : m->second.report > 0;
  };
  // One for the replies to each that asks for it. They come before everything else of the gateway.
  for (size_t i = 0, mine = v.size(); i < mine; i++) {
    if (v[i].action != "ALLOW" || !v[i].answers) continue;
    HousePolicy p = v[i];
    p.parent = p.id, p.id = "pol-ret-" + p.id, p.name += " (Return)", p.note.clear(), p.index = 30000 + static_cast<int>(v.size() - mine), p.states = "RESPOND_ONLY", p.builtin = p.reports = true, p.answers = p.log = false, p.hits = 0, p.since = 0;
    std::swap(p.from, p.to);
    marked(p);
    v.push_back(std::move(p));
  }
  int at = 30000;
  for (int f = 0; f < 6; f++)
    for (int k = 0; k < 6; k++) {
      const char c = kReach[f][k];
      if (c == '-') continue;
      auto builtin = [&](const char* name, bool open, int index, const char* states) {
        HousePolicy p;
        p.id = fc::fmt("pol-%d-%d", index, at), p.name = name, p.action = open ? "ALLOW" : "BLOCK", p.index = index + 1000, p.states = states, p.reports = open, p.builtin = true;
        p.from.zone = f, p.to.zone = k, p.hits = open ? 0 : f == 2 && k == 3 ? 118 : f == 3 && k == 2 ? 64 : 0;
        marked(p);
        v.push_back(std::move(p));
      };
      const int index = at++;
      builtin("Allow Return Traffic", true, index, "RESPOND_ONLY");
      const bool open = c == 'A' || k == 0;
      builtin(open ? "Allow All Traffic" : "Block All Traffic", open, 2147450000 + at, "ALL");
    }
  return v;
}

// ---- the past -----------------------------------------------------------------------------------
struct App {
  int cat, id;
  const char* name;
};
const std::pair<int, const char*> kCats[] = {{0, "Instant Messengers"}, {3, "File Sharing"}, {4, "Media Streaming"}, {5, "Mail and Collaboration"}, {8, "Online Games"}, {9, "Network Management"}, {13, "Web Services"}, {20, "Social Networks"}, {255, "Unidentified"}};
enum { NETFLIX, YOUTUBE, SPOTIFY, STEAM, PSN, QUEST, WEB, ICLOUD, UPDATE, DROPBOX, TEAMS, WHATSAPP, INSTAGRAM, DNS, NTP, OTHER, APPS };
const App kApps[APPS] = {{4, 31, "Netflix"}, {4, 12, "YouTube"}, {4, 88, "Spotify"}, {8, 5, "Steam"}, {8, 17, "PlayStation Network"}, {8, 61, "Meta Quest"}, {13, 1, "Web Browsing"}, {13, 9, "iCloud"},
                         {13, 24, "Windows Update"}, {3, 7, "Dropbox"}, {5, 40, "Microsoft Teams"}, {0, 6, "WhatsApp"}, {20, 3, "Instagram"}, {9, 53, "DNS"}, {9, 123, "NTP"}, {255, 1, "Unidentified"}};
/** Where each of them goes. */
struct Spot {
  const char *host, *region;
  int port;
  const char* proto;
};
const Spot kSpots[APPS] = {{"cdn.films.example.com", "US", 443, "TCP"}, {"video.example.com", "US", 443, "UDP"}, {"audio.example.net", "SE", 443, "TCP"}, {"content.games.example.com", "DE", 443, "TCP"},
                           {"play.example.net", "GB", 443, "TCP"}, {"vr.example.com", "IE", 443, "UDP"}, {"www.example.org", "US", 443, "TCP"}, {"sync.example.net", "US", 443, "TCP"},
                           {"update.example.com", "NL", 443, "TCP"}, {"files.example.com", "US", 443, "TCP"}, {"meet.example.com", "IE", 3478, "UDP"}, {"chat.example.net", "US", 443, "TCP"},
                           {"photos.example.com", "US", 443, "UDP"}, {"dns.example.net", "US", 53, "UDP"}, {"time.example.org", "US", 123, "UDP"}, {"device.example.net", "DE", 8883, "TCP"}};
using Mix = std::vector<std::pair<int, double>>;
/** What a client is used for, in shares of its traffic. */
const Mix& mixOf(int i) {
  static const Mix phone = {{YOUTUBE, .3}, {INSTAGRAM, .24}, {ICLOUD, .17}, {WEB, .16}, {SPOTIFY, .08}, {WHATSAPP, .05}}, tv = {{NETFLIX, .56}, {YOUTUBE, .39}, {WEB, .05}}, games = {{PSN, .88}, {YOUTUBE, .09}, {WEB, .03}},
                   pc = {{STEAM, .41}, {WEB, .2}, {YOUTUBE, .17}, {UPDATE, .12}, {TEAMS, .1}}, work = {{DROPBOX, .46}, {TEAMS, .28}, {WEB, .17}, {UPDATE, .09}}, mac = {{ICLOUD, .36}, {TEAMS, .27}, {WEB, .22}, {YOUTUBE, .15}},
                   headset = {{QUEST, .82}, {YOUTUBE, .18}}, speaker = {{SPOTIFY, .97}, {NTP, .03}}, thing = {{OTHER, .86}, {DNS, .08}, {NTP, .06}};
  const std::string_view m = kWho[i].model, k = kWho[i].maker;
  if (i == 6) return work;
  if (m == "Windows PC") return pc;
  if (m == "iMac" || m == "MacBook Pro") return mac;
  if (m == "iPhone" || m == "iPad" || m == "Galaxy Tab") return phone;
  if (m == "webOS TV" || m == "Apple TV 4K") return tv;
  return m == "PlayStation 5" ? games : m == "Quest 3" ? headset : k == "Sonos" ? speaker : thing;
}
bool person(int i) { return i >= kCount || (&mixOf(i) != &mixOf(12) && std::string_view(kWho[i].maker) != "Sonos"); }  // used by somebody, so not at night
/** How much goes on at an hour of the day, about 1 on average. */
double lively(double hour) { return 0.06 + 2.3 * std::exp(-std::pow(std::remainder(hour - 20.5, 24) / 3.4, 2)) + 0.9 * std::exp(-std::pow((hour - 8) / 2.1, 2)) + 0.35 * std::exp(-std::pow((hour - 14) / 3.5, 2)); }
/** Bytes a client exchanges in an hour in which it is on: with the internet, or with anyone. */
double hourly(int i, double hour, bool all) {
  const double day = i < kCount ? kWho[i].day * (kWho[i].web || all ? 1 : 0.0006) : 0.4;
  const double busy = !person(i) ? 1 : lively(hourOf(hour * 3600 + 1800)) * (nowAndThen(i) ? 2 : carried(i) ? 1.3 : 1);
  return day * 1e9 / 24 * busy * (0.35 + 1.3 * hash(hour * 1.37 + i * 17)) * (0.45 + 1.1 * hash(std::floor(hour / 24) * 3.1 + i * 7));
}
/** The same for a time in which it was here all along. */
double usedIn(int i, double from, double to, bool all) {
  double sum = 0;
  for (double h = std::floor(from / 3600); h * 3600 < to; h++) sum += hourly(i, h, all) * (std::min(to, (h + 1) * 3600) - std::max(from, h * 3600)) / 3600;
  return sum;
}
/** What each client used between two moments. */
std::vector<double> usedBetween(double from, double to, double u) {
  std::vector<double> v(kCount);
  from = std::max(from, u - kKept), to = std::min(to, u);
  for (int i = 0; i < kCount; i++)
    for (const Visit& x : visits(i, u))
      if (x.from < to && x.to > from) v[i] += usedIn(i, std::max(from, x.from), std::min(to, x.to));
  return v;
}
double downPart(int i) {
  if (i == kAtlas || i >= kCount) return 0.93;
  const Who& w = kWho[i];
  return w.down + w.up > 0.2 ? std::clamp(w.down / (w.down + w.up), w.web ? 0.08 : 0.01, 0.96) : person(i) ? 0.9 : 0.3;
}

std::string trafficAnswer(const std::string& mac, double from, double to, double u) {
  const std::vector<double> used = usedBetween(from, to, u);
  JsonOut j;
  std::map<int, std::array<double, 2>> all;
  auto app = [&](int a, double d, double up) {
    j.obj().n("application", kApps[a].id).n("category", kApps[a].cat).n("bytes_received", std::round(d)).n("bytes_transmitted", std::round(up)).n("total_bytes", std::round(d) + std::round(up)).n("activity_seconds", 60).end();
  };
  j.obj().arr("client_usage_by_app");
  for (int i = 0; i < kCount; i++) {
    if (used[i] < 1 || (!mac.empty() && mac != macOf(i))) continue;
    j.obj().obj("client").s("mac", macOf(i)).s("name", called(i)).s("oui", kWho[i].maker).b("is_wired", !kWho[i].band).end().arr("usage_by_app");
    for (auto [a, share] : mixOf(i)) {
      const double b = used[i] * share, d = b * downPart(i);
      app(a, d, b - d);
      all[a][0] += d, all[a][1] += b - d;
    }
    j.end().end();
  }
  j.end();
  if (mac.empty()) {
    j.arr("total_usage_by_app");
    for (auto& [a, b] : all) app(a, b[0], b[1]);
    j.end();
  }
  return j.end().text();
}

std::string builtinId(int from, int to) {
  int at = 30000;
  for (int f = 0; f < 6; f++)
    for (int k = 0; k < 6; k++) {
      if (kReach[f][k] == '-') continue;
      at++;
      if (f == from && k == to) return fc::fmt("pol-%d-%d", 2147450000 + at, at);
    }
  return "";
}
struct Seen {  // one invented flow
  double t = 0, sec = 0, down = 0, up = 0;
  int from = -1, to = -1;       // clients, or -1 for somebody outside
  int zoneFrom = 0, zoneTo = 0;  // 5: the gateway itself
  std::string away, domain, region, policyId, policy, kind = "FIREWALL_POLICY", type = "FIREWALL";
  const char *proto = "TCP", *service = "OTHER";
  int port = 443, ownPort = 0, app = -1, risk = 0;
  bool blocked = false;
  int rule = -1;                // the one that decided, of the house's own
  int sign = -1;                // what intrusion prevention recognised, of the ones below
};
constexpr double kSlot = 3.7;  // seconds from one to the next, about
struct Sign {
  int64_t id;  // 0: found by its address, not by what it did
  const char *name, *category;
};
const Sign kSigns[] = {{9000101, "SSH brute force attempt", "scan"}, {9000102, "Telnet login scan", "scan"}, {9000103, "Remote Desktop scan", "scan"}, {9000104, "Web application scan", "web-server"}, {0, "Malicious Hosts", "MALICIOUS_HOSTS"}};
std::string awayIp(const Seen& f, bool source) {
  const int who = source ? f.from : f.to;
  return who >= 0 ? ipOf(who) : (source ? f.zoneFrom : f.zoneTo) == 5 ? kGear[GW].ip : f.away;
}
/** Whether intrusion prevention was told to leave this alone. */
bool spared(const Seen& f) {
  return house && std::any_of(house->spares.begin(), house->spares.end(), [&](const auto& x) {
    const Exclusion& e = x.first;
    if (f.t < x.second || (e.signature && e.signature != kSigns[f.sign].id)) return false;
    auto at = [&](bool source) {
      const int who = source ? f.from : f.to;
      return e.mode == "network" ? who >= 0 && kNet[netOf(who)] == e.value : covers({e.value}, awayIp(f, source));
    };
    return e.value.empty() || (e.way != Exclusion::Destination && at(true)) || (e.way != Exclusion::Source && at(false));
  });
}
/** The content filters and region blocking at some time, or null while they were as they came. */
const State::Shield* shieldAt(double t) {
  const State::Shield* s = nullptr;
  if (house)
    for (const State::Shield& x : house->shields)
      if (x.since < t) s = &x;
  return s;
}
/** The content filter that keeps a client from a website of some kind, or null. */
const ContentFilter* filtering(const State::Shield& s, int who, const std::string& site, const char* kind) {
  auto in = [](const std::vector<std::string>& v, const std::string& x) { return std::find(v.begin(), v.end(), x) != v.end(); };
  for (const ContentFilter& f : s.filters)
    if (f.on && (in(f.clients, macOf(who)) || in(f.networks, kNet[netOf(who)])) && !in(f.allowed, site) && (in(f.blocked, site) || in(f.categories, kind))) return &f;
  return nullptr;
}
bool within(const Hours& h, double t) {
  const fc::Wall w = fc::wallOf(t);
  const int m = w.hour * 60 + w.minute, today = (w.weekday + 6) % 7;
  auto on = [&](int day) { return h.days >> ((day + 7) % 7) & 1; };
  if (h.from == h.until) return on(today);
  if (h.from < h.until) return on(today) && m >= h.from && m < h.until;
  return (on(today) && m >= h.from) || (on(today - 1) && m < h.until);
}
/** Whether a policy is about a flow. */
bool about(const HousePolicy& r, const Seen& f) {
  auto end = [&](const HousePolicy::End& e, bool source) {
    const int who = source ? f.from : f.to;
    auto any = [&](auto&& is) { return std::any_of(e.values.begin(), e.values.end(), is); };
    if (e.zone != (source ? f.zoneFrom : f.zoneTo) || (!e.ports.empty() && portIn(e.ports, source ? f.ownPort : f.port) == e.otherPorts)) return false;
    if (!e.mac.empty() && (who < 0 || e.mac != macOf(who))) return false;
    if (e.what == "CLIENT" || e.what == "MAC") return who >= 0 && any([&](const std::string& v) { return v == macOf(who); });
    if (e.what == "IP") return covers(e.values, awayIp(f, source)) != e.other;
    if (e.what == "NETWORK") return who >= 0 && any([&](const std::string& v) { return v == kNet[netThen(who, f.t)]; }) != e.other;
    if (e.what == "WEB") return any([&](const std::string& v) { return f.domain == v || (f.domain.size() > v.size() && f.domain.compare(f.domain.size() - v.size() - 1, std::string::npos, "." + v) == 0); });
    if (e.what == "APP") return f.app >= 0 && any([&](const std::string& v) { return v == std::to_string(kApps[f.app].cat * 65536 + kApps[f.app].id); });
    if (e.what == "APP_CATEGORY") return f.app >= 0 && any([&](const std::string& v) { return v == std::to_string(kApps[f.app].cat); });
    if (e.what == "REGION") return any([&](const std::string& v) { return v == f.region; });
    return e.what == "ANY";  // who is on a list, nobody knows
  };
  const std::string proto = fc::lower(f.proto);
  const bool fits = r.proto == "all" || (r.proto == proto || (r.proto == "tcp_udp" && (proto == "tcp" || proto == "udp"))) != r.otherProto;
  return r.on && fits && r.ip != "IPV6" && within(r.hours, f.t) && end(r.from, true) && end(r.to, false);
}
/** Whether the console lists it: not if the policy that decided keeps quiet about what it does. */
bool listed(const Seen& f) {
  if (const auto* rules = rulesAt(f.t))
    for (const HousePolicy& r : *rules)
      if (r.id == f.policyId) return r.reports;
  const bool came = f.rule < 0 ? !(f.blocked && f.kind == "PREDEFINED_FIREWALL_RULE") : !quiet(f.rule);
  if (!house || f.policyId.empty()) return came;
  const auto m = house->builtin.find(f.policyId);
  return m == house->builtin.end() || m->second.report < 0 || f.t < m->second.reportAt ? came : m->second.report > 0;
}
Seen flowAt(double k) {
  auto h = [&](double n) { return hash(k * 1.618 + n * 29.7); };
  Seen f;
  f.t = (k + h(1)) * kSlot, f.sec = 1 + 240 * std::pow(h(2), 3), f.ownPort = 49152 + static_cast<int>(16000 * h(3));
  auto by = [&](int rule) { f.rule = rule, f.policyId = ruleId(rule), f.policy = kRules[rule].name, f.blocked = std::string_view(kRules[rule].action) == "BLOCK"; };
  auto builtin = [&](bool open) { f.policyId = builtinId(f.zoneFrom, f.zoneTo), f.policy = open ? "Allow All Traffic" : "Block All Traffic", f.kind = "PREDEFINED_FIREWALL_RULE", f.blocked = !open; };
  auto size = [&](double share) { f.down = std::pow(10, 3 + 5 * h(4)) * share, f.up = std::pow(10, 3 + 5 * h(4)) * (1 - share); };
  const double what = h(5);
  if (what < 0.68) {  // somebody uses something
    static const int people[] = {2, 3, 4, 5, 6, 7, 17, 20, 21, 28, 29, 30, 31, 34, 35};
    f.from = h(6) < 0.86 ? people[static_cast<int>(h(7) * std::size(people))] : 22 + static_cast<int>(h(7) * 18);
    if (!kWho[f.from].web) f.from = 26;
    double share = h(8);
    for (auto [a, part] : mixOf(f.from))
      if (f.app < 0 || share > 0) f.app = a, share -= part;
    const Spot& s = kSpots[f.app];
    f.domain = s.host, f.region = s.region, f.port = s.port, f.proto = s.proto, f.service = s.port == 443 ? "HTTPS" : s.port == 53 ? "DNS" : s.port == 123 ? "NTP" : "OTHER";
    f.away = fc::fmt("198.51.100.%d", 10 + f.app * 9 + static_cast<int>(4 * h(9)));
    f.zoneFrom = netThen(f.from, f.t) + 1, f.zoneTo = 0;
    size(downPart(f.from));
    if (f.from == 25) by(11);
    else if ((f.from == 28 || f.from == 35) && within(hoursOf(kTablets), f.t)) by(kTablets);
    else if (f.zoneFrom == THINGS + 1) by(f.from == 3 || f.from == 5 || f.from == 30 || f.from == 34 ? 10 : 12);
    else if (f.port == 53) by(6);
    else builtin(true);
  } else if (what < 0.86) {  // inside the house
    static const std::array<int, 4> ways[] = {{8, 1, 445, 18}, {9, 1, 445, 18}, {10, 1, 445, 18}, {11, 1, 445, 18}, {3, 1, 8096, 13}, {30, 1, 445, 14}, {2, 1, 445, -1}, {0, 1, 2049, -1}, {7, 1, 445, -1}, {29, 32, 631, -1}, {2, 9, 554, 9}, {25, 2, 445, 15}, {24, 9, 80, -1}};
    const auto& w = ways[static_cast<int>(h(6) * std::size(ways))];
    f.from = w[0], f.to = w[1], f.port = w[2], f.zoneFrom = netThen(f.from, f.t) + 1, f.zoneTo = netThen(f.to, f.t) + 1;
    size(0.3);
    if (w[3] < 0 || f.zoneFrom != kWho[f.from].net + 1 || f.zoneTo != kWho[f.to].net + 1) builtin(kReach[f.zoneFrom][f.zoneTo] == 'A');
    else by(w[3]);
  } else if (what < 0.955) {  // somebody knocks
    static const int doors[] = {22, 23, 3389, 445, 8080, 5060, 22, 23, 1433, 5900, 8443};
    static const char* const lands[] = {"US", "NL", "SG", "BR", "DE", "IN", "GB", "KR"};
    const int who = 1 + static_cast<int>(250 * std::pow(h(8), 1.8));  // some are at it more than others
    f.port = doors[static_cast<int>(h(6) * std::size(doors))], f.region = lands[who * 5 % std::size(lands)], f.away = fc::fmt("203.0.113.%d", who);
    f.zoneFrom = 0, f.zoneTo = 5;
    const bool open = h(11) < 0.12;  // this port leads on into the house
    if (open) f.to = 1, f.port = 8096, f.zoneTo = 1, size(0.03);
    f.service = f.port == 22 ? "SSH" : f.port == 23 ? "TELNET" : "OTHER";
    by(open ? 1 : 5);
    // What intrusion prevention recognises never gets as far as the firewall.
    const int sign = who % 23 == 0 ? 4 : h(9) > 0.4 ? -1 : f.port == 22 ? 0 : f.port == 23 ? 1 : f.port == 3389 ? 2 : open ? 3 : -1;
    if (f.sign = sign; sign >= 0 && !spared(f)) f.kind = kSigns[sign].id ? "SIGNATURE" : "MALICIOUS_HOSTS", f.type = "INTRUSION_PREVENTION", f.policy = kSigns[sign].name, f.policyId.clear(), f.rule = -1, f.blocked = true, f.risk = h(10) < 0.3 ? 2 : 1;
    else f.sign = -1;
  } else if (what > 0.988) {  // what the filters for the web leave out
    static const struct {
      const char *host, *region;
      bool ad;
    } sites[] = {{"ads.example.com", "US", true}, {"tracker.example.net", "IE", true}, {"banner.example.org", "NL", true}, {"casino.example.org", "US", false}};
    static const int people[] = {28, 35, 20, 21, 29};
    f.from = people[static_cast<int>(h(6) * std::size(people))], f.zoneFrom = kWho[f.from].net + 1, f.app = WEB;
    const int site = static_cast<int>(h(7) * (f.from == 28 || f.from == 35 ? 4 : 3));
    f.domain = sites[site].host, f.region = sites[site].region, f.away = fc::fmt("198.51.100.%d", 201 + site), f.service = "HTTPS", f.blocked = true;
    f.type = f.kind = sites[site].ad ? "AD_BLOCKING" : "CONTENT_FILTERING", f.policy = sites[site].ad ? "Ads" : "Tablets";
    if (const State::Shield* s = shieldAt(f.t)) {
      if (const ContentFilter* x = filtering(*s, f.from, f.domain, sites[site].ad ? "ADVERTISEMENT" : "GAMBLING")) f.policy = x->name;
      else f.type = "FIREWALL", builtin(true), size(0.9);
    }
  } else {  // a thing that may not
    static const int kept[] = {8, 9, 10, 25};
    f.from = kept[static_cast<int>(h(6) * std::size(kept))], f.zoneFrom = kWho[f.from].net + 1, f.app = OTHER;
    f.domain = "device.example.net", f.region = "DE", f.port = 8883, f.away = "198.51.100.147";
    by(f.from == 25 ? 11 : 17);
  }
  if (const State::Shield* s = shieldAt(f.t); s && s->regions.on && !f.region.empty()) {
    const bool in = f.from < 0, chosen = std::find(s->regions.codes.begin(), s->regions.codes.end(), f.region) != s->regions.codes.end();
    if (chosen != s->regions.only && s->regions.way != (in ? "egress" : "ingress"))
      f.type = "PROTECTION", f.kind = "REGION_BLOCKING", f.policy = "Region Blocking", f.policyId.clear(), f.rule = f.sign = -1, f.blocked = true;
  }
  if (const auto* rules = f.type == "FIREWALL" ? rulesAt(f.t) : nullptr) {  // somebody has changed them: they are read from the top
    const auto r = std::find_if(rules->begin(), rules->end(), [&](const HousePolicy& x) { return about(x, f); });
    f.rule = -1;
    if (r != rules->end()) f.policyId = r->id, f.policy = r->name, f.kind = "FIREWALL_POLICY", f.blocked = r->action != "ALLOW";
    else builtin(kReach[f.zoneFrom][f.zoneTo] == 'A' || !f.zoneTo);
    if (f.down + f.up == 0) size(0.4);
  }
  if (f.blocked) f.down = f.up = f.sec = 0;
  return f;
}
const char* const kRisks[] = {"low", "medium", "high"};
void sideRow(JsonOut& j, const char* key, const Seen& f, bool source) {
  const int who = source ? f.from : f.to, zone = source ? f.zoneFrom : f.zoneTo;
  j.obj(key);
  if (who >= 0) j.s("mac", macOf(who)).s("client_name", called(who)).s("client_oui", kWho[who].maker).s("ip", ipOf(who)).s("network_id", kNet[netThen(who, f.t)]).s("network_name", kNetName[netThen(who, f.t)]);
  else if (zone == 5) j.s("mac", kGear[GW].mac).s("device_name", titleOf(GW)).s("ip", "192.0.2.61");
  else j.s("ip", f.away).s("region", f.region);
  if (who < 0 && !f.domain.empty()) j.arr("domains").s("", f.domain).end();
  j.n("port", source ? f.ownPort : f.port).s("zone_id", zoneId(zone)).s("zone_name", kZones[zone]).end();
}
/** The flows that pass a filter, the way the console's own page asks for them. */
std::string flowsAnswer(const std::string& body, double u) {
  const fc::JsonDoc d(body);
  const fc::Json q = d.root();
  const double from = std::max(q["timestampFrom"].num() / 1000, u - 36 * 3600), to = std::min(q["timestampTo"].num() / 1000, u - 4);
  const int size = std::clamp(q["pageSize"].i(50), 1, 1000);
  auto in = [&](const char* key, std::string_view is) {
    const fc::Json list = q[key];
    if (!list.size()) return true;
    for (fc::Json x : list)
      if (x.str() == is) return true;
    return false;
  };
  const std::string words = fc::lower(q["search_text"].str());
  JsonOut j;
  j.obj().arr("data");
  int n = 0;
  for (double k = std::floor(to / kSlot); n < size && (k + 1) * kSlot > from; k--) {
    const Seen f = flowAt(k);
    if (f.t < from || f.t > to || !listed(f)) continue;
    const char* way = f.zoneFrom == 0 ? "incoming" : f.zoneTo == 0 ? "outgoing" : "local";
    const std::string a = f.from >= 0 ? macOf(f.from) : "", b = f.to >= 0 ? macOf(f.to) : "";
    if (!in("action", f.blocked ? "blocked" : "allowed") || !in("risk", kRisks[f.risk]) || !in("direction", way) || !in("source_mac", a) || !in("destination_mac", b) || !in("service", f.service) || !in("destination_port", std::to_string(f.port)) || !in("policy_type", f.type)) continue;
    if (!in("source_region", f.from < 0 ? f.region : "") || !in("destination_region", f.from >= 0 && f.to < 0 ? f.region : "")) continue;
    if (!words.empty() && fc::lower((f.from >= 0 ? called(f.from) + " " + ipOf(f.from) : f.away) + " " + (f.to >= 0 ? called(f.to) + " " + ipOf(f.to) : f.away) + " " + f.domain).find(words) == std::string::npos) continue;
    n++;
    j.obj().s("id", fc::fmt("flow-%.0f", k)).n("time", std::round(f.t * 1000)).s("action", f.blocked ? "blocked" : "allowed").s("risk", kRisks[f.risk]).s("direction", way).s("protocol", f.proto).s("service", f.service).n("count", 1);
    if (!f.blocked) {
      j.n("flow_start_time", std::round((f.t - f.sec) * 1000)).n("flow_end_time", std::round(f.t * 1000)).n("duration_milliseconds", std::round(f.sec * 1000));
      j.obj("traffic_data").n("bytes_rx", std::round(f.down)).n("bytes_tx", std::round(f.up)).n("bytes_total", std::round(f.down) + std::round(f.up)).n("packets_total", 4 + std::floor((f.down + f.up) / 900)).end();
    }
    if (f.app >= 0) j.obj("application").n("app", kApps[f.app].id).n("cat", kApps[f.app].cat).end();
    sideRow(j, "source", f, true), sideRow(j, "destination", f, false);
    j.arr("policies").obj().s("id", f.policyId.empty() ? "" : "o-" + f.policyId).s("name", f.policy).s("type", f.type).s("internal_type", f.kind);
    if (f.sign >= 0) j.s("ips_category", kSigns[f.sign].category);
    j.end().end();
    if (f.sign >= 0 && kSigns[f.sign].id) j.obj("ips").s("signature", f.policy).n("signature_id", static_cast<double>(kSigns[f.sign].id)).s("category_name", kSigns[f.sign].category).end();
    j.end();
  }
  return j.end().b("has_next", false).n("page_number", 0).n("total_element_count", n).end().text();
}
std::string flowStats(const std::string& period, size_t most, double u) {
  const double span = period == "HOUR" ? 3600 : 86400, times = period == "WEEK" ? 7 : period == "MONTH" ? 30 : 1;
  double allowed[3] = {}, blocked[3] = {};
  std::map<std::string, std::array<double, 2>> regions;
  std::map<std::string, double> clients, stopped, policies;
  std::map<std::string, std::string> types;
  std::map<std::string, std::pair<double, std::string>> places;
  std::map<int, double> apps;
  for (double k = std::floor((u - span) / kSlot); k * kSlot < u - 4; k++) {
    const Seen f = flowAt(k);
    if (!listed(f)) continue;
    (f.blocked ? blocked : allowed)[f.risk] += times;
    if (!f.region.empty()) regions[f.region][0] += times, regions[f.region][1] += f.blocked * times;
    if (f.from >= 0) clients[macOf(f.from)] += times;
    if (f.zoneTo == 0) places[f.domain].first += times, places[f.domain].second = f.region;
    if (f.blocked) policies[f.policyId + "|" + f.policy] += times, types[f.policyId + "|" + f.policy] = f.type;
    if (f.blocked && f.from >= 0) stopped[macOf(f.from)] += times;
    if (f.app >= 0) apps[f.app] += (f.down + f.up) * times;
  }
  JsonOut j;
  j.obj();
  auto risks = [&](const char* key, const double* v) {
    j.obj(key);
    for (int i = 0; i < 3; i++)
      if (v[i]) j.n(kRisks[i], v[i]);
    j.end();
  };
  risks("allowed_count_by_risk", allowed), risks("blocked_count_by_risk", blocked);
  for (int b = 0; b < 2; b++) {
    j.obj(b ? "blocked_count_by_region" : "all_count_by_region");
    for (auto& [r, v] : regions)
      if (v[b]) j.n(r, v[b]);
    j.end();
  }
  auto top = [&](const char* key, auto& from, auto value, auto row) {
    std::vector<std::pair<std::string, double>> v;
    for (auto& [k, x] : from) v.push_back({k, value(x)});
    std::sort(v.begin(), v.end(), [](auto& a, auto& b) { return a.second > b.second; });
    j.arr(key);
    for (size_t i = 0; i < v.size() && i < most; i++) j.obj(), row(v[i].first), j.n("count", v[i].second).end();
    j.end();
  };
  auto client = [&](const std::string& mac) { j.s("client_mac", mac).s("client_name", called(static_cast<int>(strtol(mac.c_str() + 15, nullptr, 16) - 1))); };
  top("top_all_count_by_client", clients, [](double n) { return n; }, client);
  top("top_blocked_count_by_client", stopped, [](double n) { return n; }, client);
  top("top_all_count_by_destination", places, [](auto& x) { return x.first; }, [&](const std::string& d) { j.s("destination", d).s("mostFrequentRegion", places[d].second); });
  top("top_blocked_count_by_policy", policies, [](double n) { return n; }, [&](const std::string& id) { j.s("policy_id", id.substr(0, id.find('|'))).s("policy_name", id.substr(id.find('|') + 1)).s("policy_type", types[id]); });
  std::vector<std::pair<int, double>> a(apps.begin(), apps.end());
  std::sort(a.begin(), a.end(), [](auto& x, auto& y) { return x.second > y.second; });
  j.arr("top_all_traffic_by_application");
  for (auto& [i, b] : a) j.obj().n("application_id", kApps[i].id).n("category_id", kApps[i].cat).n("bytes", std::round(b)).end();
  return j.end().end().text();
}

// ---- what the console has kept --------------------------------------------------------------------
int clientAt(std::string_view mac) {
  int i = 0;
  while (i < kAll && macOf(i) != mac) i++;
  return i < kAll ? i : -1;
}
int gearAt(std::string_view mac) {
  int g = 0;
  while (g < GEAR && kGear[g].mac != mac) g++;
  return g < GEAR ? g : -1;
}
const char* ssidFor(int i) { return netOf(i) == HOME ? "Rivera" : netOf(i) == GUESTS ? "Rivera Guest" : "Rivera Things"; }
int contentOf(int i) { return i < kCount && kWho[i].dbm < -75 ? 60 : 97; }
std::string mediaOf(int mbps) { return mbps >= 10000 ? "10 GbE" : mbps >= 1000 ? "GbE" : "FE"; }
/** The cable at the back door has got worse: it used to be good for 1 Gbps. */
int speedThen(int i, const Visit& v) { return i == 11 && v.to != kOpen ? 1000 : i < kCount ? kWho[i].mbps : 1000; }

/** The steps in which the console tells of a time: the longer that is, the longer they are. */
struct Steps {
  double step, first;
  int n;
  Steps(double from, double to, double u) {
    const double span = to - from;
    step = span < 1.01 * kDay ? 300 : span < 7.01 * kDay ? 3600 : span < 62 * kDay ? 8 * 3600 : 4 * kDay;
    from = std::max(from, u - 79.6 * kDay), to = std::min(to, u);
    first = std::floor(from / step) * step, n = std::max(0, static_cast<int>(std::ceil((to - first) / step)));
  }
  double at(int k) const { return first + k * step; }
  /** Hands out the part that something had in each of them. */
  template <class F>
  void split(double from, double to, F&& take) const {
    for (int k = std::max(0, static_cast<int>(std::floor((from - first) / step))); k < n && at(k) < to; k++) take(k, std::max(from, at(k)), std::min(to, at(k) + step));
  }
};
struct Sum {  // of one step
  double time = 0, signal = 0, weakest = 0, down = 0, up = 0;
  uint64_t who = 0;
  void add(int i, int at, double from, double to) {
    const double used = usedIn(i, from, to, true), s = bandAt(i) ? signalAt(i, at) + 3 * (wave(from / 4000, i) - 0.5) : 0;
    time += to - from, signal += s * (to - from), weakest = std::min(weakest, s - 4 * hash(from / 300 + i)), who |= 1ull << i;
    down += used * downPart(i), up += used * (1 - downPart(i));
  }
};
/** How busy a channel was at some time. In the evening more goes on, here and around the house. */
Air airThen(int g, bool five, double t, double u) {
  static const double around[3][3] = {{23, 34, 27}, {25, 31, 19}, {24, 16, 29}};  // what the neighbours take of the channels 1, 6 and 11
  const double* l = five ? kAir[g - HALL].load5 : kAir[g - HALL].load2;
  const int c = channelAt(g, five, t, u), now = channelNow(g, five);
  const double others = five ? l[2] * (c == now ? 1 : 0.5 + hash(c + g)) : around[g - HALL][c / 5];
  const double before = std::clamp((u - t) / 5400, 0.0, 1.0), much = lively(hourOf(t));  // the last figures lead to the ones of now
  auto w = [&](int k, double least, double more) { return (0.75 + 0.5 * wave(t / 5400, g * 10 + five * 5 + k)) * (1 + before * (least + more * much - 1)); };
  return {l[0] * w(1, 0.3, 0.6), l[1] * w(2, 0.35, 0.55), others * w(3, 0.55, 0.4)};
}
std::string airSeries(int g, double from, double to, double u) {
  const Steps s(from, to, u);
  std::vector<std::array<Sum, 2>> sums(s.n);
  for (int i = 0; i < kAll; i++)
    if (bandAt(i))
      for (const Visit& v : visits(i, u))
        for (const Stay& x : v.stays)
          if (x.at == g) s.split(x.from, std::min(x.to, u), [&](int k, double a, double b) { sums[k][bandAt(i) == 5].add(i, g, a, b); });
  JsonOut j;
  j.arr().obj().s("siteId", "site-1").s("deviceMac", kGear[g].mac).arr("series");
  for (int k = 0; k < s.n; k++) {
    j.obj().n("timestamp", s.at(k) * 1000).n("duration", s.step * 1000).arr("byRadioBand");
    for (int five = 0; five < 2; five++) {
      const Sum& x = sums[k][five];
      const double t = std::min(s.at(k) + s.step / 2, u);
      const Air a = airThen(g, five == 1, t, u);
      const double total = std::min(97.0, a.sending + a.receiving + a.others), sent = 40 * s.step / 60 + x.down / 900;
      const double again = (five ? kAir[g - HALL].load5[3] : kAir[g - HALL].load2[3]) * (0.6 + 0.022 * a.others) * (0.7 + 0.6 * wave(t / 9000, g * 3 + five + 40));
      j.obj().s("radioBand", five ? "na" : "ng").n("distinctClientCount", std::popcount(x.who)).n("rxBytes", std::round(x.up)).n("txBytes", std::round(x.down));
      j.n("avgTotalCuPct", total).n("avgRxSelfCuPct", a.receiving).n("avgTxSelfCuPct", a.sending).n("avgInterfCuPct", a.others).n("wifiTxAttemptPackets", std::round(sent)).n("wifiTxRetryPackets", std::round(sent * again / 100));
      if (x.time > 0) j.n("avgClientSatisfactionScore", (five ? 97 : g == KIT ? 84 : 92) - again / 3).n("avgClientSignalDbm", x.signal / x.time).n("avgWeakestClientSignalDbm", x.weakest);
      j.end();
    }
    j.end().end();
  }
  return j.end().end().end().text();
}
std::string clientSeries(int i, double from, double to, double u) {
  const Steps s(from, to, u);
  std::vector<std::map<int, Sum>> sums(s.n);
  for (const Visit& v : visits(i, u))
    for (const Stay& x : v.stays) s.split(x.from, std::min(x.to, u), [&](int k, double a, double b) { sums[k][x.at].add(i, x.at, a, b); });
  const bool five = bandAt(i) == 5;
  JsonOut j;
  j.arr().obj().s("siteId", "site-1").s("clientId", macOf(i)).arr("series");
  for (int k = 0; k < s.n; k++) {
    if (sums[k].empty()) continue;
    j.obj().n("timestamp", s.at(k) * 1000).n("duration", s.step * 1000).arr("byDevice");
    for (const auto& [g, x] : sums[k]) {
      j.obj().s("deviceMac", kGear[g].mac).n("durationMs", std::round(x.time * 1000)).n("rxBytes", std::round(x.down)).n("txBytes", std::round(x.up));
      if (bandAt(i)) {
        const double tries = 30 + x.down / 900, signal = x.signal / x.time, again = std::max(1.5, (-58 - signal) * 0.75) * (0.6 + 0.8 * wave(s.at(k) / 7000, i));
        j.n("wifiRxAttemptPackets", std::round(tries)).n("wifiRxRetryPackets", std::round(tries * again / 100)).n("avgSatisfactionScore", contentOf(i) - 4 * hash(s.at(k) / 300 + i)).n("avgSignalDbm", signal);
        j.arr("byRadioBand").obj().s("radioBand", five ? "na" : "ng").n("durationMs", std::round(x.time * 1000)).n("avgSignalDbm", signal).s("mostCommonChannelDescriptor", fc::fmt("%d:%d", channelAt(g, five, s.at(k), u), five ? 80 : 20)).end().end();
      }
      j.end();
    }
    j.end().end();
  }
  return j.end().end().end().text();
}

/** When the line was down: how long ago, and for how many seconds. The fourth time the power was out. */
const double kOutages[][2] = {{9420, 112}, {3.4 * kDay, 41}, {17.3 * kDay, 1290}, {kPower, 215}, {61.2 * kDay, 340}, {74.6 * kDay, 58}};
std::string lineSeries(double from, double to, double u) {
  const Steps s(from, to, u);
  std::vector<std::array<double, 2>> used(s.n);
  for (int i = 0; i < kCount; i++)
    for (const Visit& v : visits(i, u))
      s.split(v.from, std::min(v.to, u), [&](int k, double a, double b) {
        const double x = usedIn(i, a, b);
        used[k][0] += x * downPart(i), used[k][1] += x * (1 - downPart(i));
      });
  JsonOut j;
  j.arr().obj().s("siteId", "site-1").arr("series");
  for (int k = 0; k < s.n; k++) {
    const double t = s.at(k), lasts = std::min(s.step, u - t);
    double out = 0;
    for (const auto& [ago, took] : kOutages) out += std::max(0.0, std::min(t + lasts, opened(u) - ago + took) - std::max(t, opened(u) - ago));
    j.obj().n("timestamp", t * 1000).n("duration", s.step * 1000).arr("byNetworkGroup").obj().s("networkGroup", "WAN").n("rxBytes", std::round(used[k][0])).n("txBytes", std::round(used[k][1]));
    j.n("maxRxRateBps", std::round(1e6 * (610 + 320 * hash(t / 3600)))).n("maxTxRateBps", std::round(1e6 * (180 + 640 * std::pow(hash(t / 3600 + .5), 2)))).n("avgLatencyMs", 8.2 + 2.4 * wave(t / kDay, 61));
    j.n("avgAvailabilityPct", 100 - 100 * out / lasts).n("uptimeS", lasts - out).n("downtimeS", out).s("mostCommonIspName", "Example Fiber").end().end().end();
  }
  return j.end().end().end().text();
}

std::string sessionRows(int i, double from, double to, double u) {
  return wrap([&](JsonOut& j) {
    if (i < 0) return;
    for (const Visit& v : visits(i, u)) {
      if (v.to == kOpen || v.from < from || v.from > to) continue;
      const bool wired = !bandAt(i);
      const double used = wired ? 0 : usedIn(i, v.from, v.to, true);
      j.obj().s("_id", fc::fmt("ses-%d-%.0f", i, v.from)).s("mac", macOf(i)).n("assoc_time", std::floor(v.from)).n("duration", std::floor(v.to - v.from)).n("rx_bytes", std::round(used * (1 - downPart(i)))).n("tx_bytes", std::round(used * downPart(i))).b("is_wired", wired).s("ip", ipOf(i));
      if (wired) j.s("sw_mac", kGear[atOf(i)].mac).s("sw_port", std::to_string(portOf(i)));
      else j.s("ap_mac", kGear[v.stays.back().at].mac).n("satisfaction_avg", contentOf(i) - 3);
      j.arr("roaming_sessions");
      for (size_t k = wired ? v.stays.size() : v.stays.size() > 20 ? v.stays.size() - 20 : 0; k < v.stays.size(); k++) {
        const Stay& x = v.stays[k];
        j.obj().n("start_time", std::floor(x.from)).n("duration", std::floor(x.to - x.from)).s("ap_mac", kGear[x.at].mac).s("radio_band", bandAt(i) == 5 ? "na" : "ng").n("satisfaction_avg", contentOf(i) - 5 * hash(x.from)).end();
      }
      j.end().end();
    }
  });
}
std::string wifiRows(double from, double to, double u) {
  struct Row {
    int i, roams = 0, last = 0;
    double used = 0, time = 0, signal = 0;
  };
  std::vector<Row> v;
  double all = 0;
  for (int i = 0; i < kAll; i++) {
    Row r{i};
    if (!bandAt(i)) continue;
    for (const Visit& x : visits(i, u))
      for (size_t k = 0; k < x.stays.size(); k++) {
        const Stay& s = x.stays[k];
        const double a = std::max(from, s.from), b = std::min({to, s.to, u});
        if (b <= a) continue;
        r.roams += k > 0 && s.from > from, r.last = s.at, r.time += b - a, r.signal += signalAt(i, s.at) * (b - a), r.used += usedIn(i, a, b, true);
      }
    if (r.time > 0) v.push_back(r), all += r.used;
  }
  JsonOut j;
  j.obj().arr("client_details");
  for (const Row& r : v) {
    const bool five = bandAt(r.i) == 5;
    const double signal = std::round(r.signal / r.time);
    j.obj().s("band", five ? "na" : "ng").n("channel", channelAt(r.last, five, u, u)).n("channel_width", widthNow(r.last, five)).s("last_ap_mac", kGear[r.last].mac).n("roams_count", r.roams).n("satisfaction_avg", contentOf(r.i) - 2).n("signal_avg", signal).s("standard", r.last != KIT ? "WIFI_6" : five ? "WIFI_5" : "WIFI_4");
    j.n("total_traffic_percentage", 100 * r.used / std::max(all, 1.0)).n("tx_retries_percentage", std::max(1.4, (-58 - signal) * 0.75)).obj("client").s("mac", macOf(r.i)).s("name", called(r.i)).s("hostname", hostOf(r.i)).end().end();
  }
  return j.end().end().text();
}
std::string pathOf(int i, double u) {
  static const double took[GEAR] = {0, 0.21, 0.34, 0.39, 0.94, 1.07, 1.32};  // ms to the gateway
  JsonOut j;
  j.obj().arr("hops").obj().s("mac", macOf(i)).s("name", called(i)).s("deviceType", "client").end();
  for (int g = placeOf(i, clock(u)); g >= 0; g = kUp[g][0]) {
    j.obj().s("mac", kGear[g].mac).s("name", titleOf(g)).s("deviceType", kGear[g].type);
    if (g != GW) {
      const double w = 0.85 + 0.5 * wave(u / 30, g + 80), step = took[g] - took[kUp[g][0]];
      j.obj("pathmon").arr("targets");
      for (int k = 0; k < 2; k++) j.obj().s("type", k ? "uplink" : "gateway").s("family", "ipv4").n("latencyUs", std::round(1000 * w * (k ? step : took[g]))).n("jitterUs", std::round(1000 * took[g] * (0.05 + 0.15 * wave(u / 20, g + 90)))).s("state", "reachable").s("targetMac", kGear[k ? kUp[g][0] : GW].mac).end();
      j.end().end();
    }
    j.end();
  }
  return j.end().obj("isp").s("name", "Example Fiber").end().end().text();
}
std::string earsOf(int g, double u) {
  static const int dbm[3][2] = {{-57, -68}, {-61, -72}, {-73, -84}};  // hallway and loft, hallway and kitchen, loft and kitchen
  JsonOut j;
  j.arr();
  for (int k = HALL; k <= KIT; k++)
    for (int five = 0; k != g && five < 2; five++)
      j.obj().s("band", five ? "na" : "ng").s("bssid", fc::fmt("02:00:5e:30:%02x:%02x", k, five)).n("channel", channelNow(k, five != 0)).n("channel_width", widthNow(k, five != 0)).n("last_seen", std::floor(u) - 20).s("mac", kGear[k].mac).s("name", kGear[k].name).n("signal", dbm[g + k - HALL * 2 - 1][five] - (g > k ? 1 : 0)).end();
  return j.end().text();
}
std::string macRows(const std::string& body, double u) {
  const fc::JsonDoc d(body);
  JsonOut j;
  j.arr();
  for (fc::Json x : d.root()) {
    const int g = gearAt(x["mac"].view());
    if (g < 0) continue;
    j.obj().s("mac", kGear[g].mac).arr("ports");
    for (fc::Json p : x["ports"]) {
      j.obj().n("port_idx", p.i()).arr("mac_table");
      for (const auto& [mac, vlan] : behind(g, p.i(), clock(u))) j.obj().s("mac", mac).n("vlan", vlan).n("age", std::floor(270 * std::pow(hash(std::floor(u / 40) + mac.back() * 7 + mac[mac.size() - 2]), 2))).end();
      j.end().end();
    }
    j.end().end();
  }
  return j.end().text();
}
constexpr double kLoop = 12.4 * kDay;  // so long ago somebody plugged one cable into two sockets in the workshop
std::string plugRows(double from, double to, double u) {
  JsonOut j;
  j.arr();
  auto row = [&](double t, const char* type, int g, int port, int i, const char* trouble = nullptr) {
    if (t < std::max(from, u - 30 * kDay) || t > std::min(to, u)) return;
    j.obj().n("timestamp", std::floor(t * 1000)).s("type", type).n("port_idx", port).s("source_mac", kGear[g].mac).s("source_name", titleOf(g));
    if (i >= 0) j.s("mac", macOf(i)).s("name", called(i));
    if (trouble) j.s("anomaly_type", trouble);
    j.end();
  };
  for (int i = 0; i < kAll; i++)
    if (!bandAt(i))
      for (const Visit& v : visits(i, u)) row(v.from, "CLIENT_CONNECTED", atOf(i), portOf(i), i), row(v.to, "CLIENT_DISCONNECTED", atOf(i), portOf(i), i);
  const double begun = opened(u);
  row(begun - kLoop, "ANOMALY_STARTED", SHOP, 6, -1, "NETWORK_LOOP_DETECTED_BY_STP"), row(begun - kLoop + 236, "ANOMALY_ENDED", SHOP, 6, -1, "NETWORK_LOOP_DETECTED_BY_STP");
  row(begun - 6.1 * kDay, "CONFIG_MODIFIED", RACK, 1, -1);
  return j.end().text();
}
std::string leaseRows(double u) {
  JsonOut j;
  j.obj().arr("dhcp_lease_info");
  for (int i = 0; i < kAll; i++) {
    const std::string fixed = fixedOf(i);
    const double until = leasedUntil(i, u);
    if ((!until && fixed.empty()) || (changed(i) && changed(i)->gone)) continue;
    j.obj().s("ip", ipOf(i)).s("mac", macOf(i)).s("display_name", called(i)).s("hostname", hostOf(i)).s("network_id", kNet[netOf(i)]).n("lease_expiration_time", fixed.empty() ? std::floor(until) : 0).s("status", i < kCount && present(i) ? "online" : "offline").b("use_fixedip", !fixed.empty());
    if (!fixed.empty()) j.s("fixed_ip", fixed);
    j.end();
  }
  return j.end().end().text();
}
std::string routeRows() {
  JsonOut j;
  j.obj().arr("items");
  auto row = [&](const std::string& to, const char* origin, const char* at, const char* gateway, const char* note) {
    j.obj().s("destination", to).s("type", "unicast").s("origin", origin).n("scope", gateway ? 0 : 253);
    if (gateway) j.n("distance", 1).s("description", note);
    j.arr("nexthops").obj().s("interface", at).b("in_use", true).n("weight", 1);
    if (gateway) j.s("gateway", gateway);
    j.end().end().end();
  };
  for (int k = 0; k < 4; k++) row(fc::fmt("192.168.%d.0/24", kVlan[k]), "Kernel", kNet[k].c_str(), nullptr, "");
  row("10.20.0.0/16", "Static", kNet[HOME].c_str(), "192.168.1.10", "Virtual machines on VAULT");
  row("0.0.0.0/0", "Static", "net-wan", "192.0.2.1", "WAN_DEFAULT_GATEWAY:net-wan");
  return j.end().b("truncated", false).end().text();
}

// ---- the console's own log -----------------------------------------------------------------------
struct Saying {
  const char *event, *category, *part, *severity, *title, *text;
};
enum Told { ROAMED, AIR_IN, AIR_OUT, WIRE_IN, WIRE_OUT, EDIT, EDITS, CAME, MOVED, DOWN, BACK, LOSS, DARK, UPDATED, OFFERED, NEWER, THREAT, TOLD };
const Saying kTold[TOLD] = {
    {"CLIENT_ROAMED", "CLIENT_DEVICES", "MONITORING_WIFI", "LOW", "WiFi Client Roamed", "{CLIENT} roamed from {DEVICE_FROM} to {DEVICE_TO}. Connection Info: {WIFI_STATS}. Roaming Decision: {PREVIOUS_SIGNAL_STRENGTH} dBm to {SIGNAL_STRENGTH} dBm."},
    {"CLIENT_CONNECTED_WIRELESS", "CLIENT_DEVICES", "MONITORING_WIFI", "LOW", "WiFi Client Connected", "{CLIENT} connected to {WLAN} on {DEVICE}. Connection Info: {WIFI_STATS}. IP: {IP}"},
    {"CLIENT_DISCONNECTED_WIRELESS", "CLIENT_DEVICES", "MONITORING_WIFI", "LOW", "WiFi Client Disconnected", "{CLIENT} disconnected from {WLAN}. Time Connected: {DURATION}. Data Used: {DATA_UP} (up) / {DATA_DOWN} (down). Last Connected To: {DEVICE} at {SIGNAL_STRENGTH} dBm."},
    {"CLIENT_CONNECTED_WIRED", "CLIENT_DEVICES", "MONITORING_WIRED", "LOW", "Wired Client Connected", "{CLIENT} connected to {NETWORK} on {DEVICE_WITH_PORT}. Link Speed: {CONNECTION_SPEED}. IP: {IP}"},
    {"CLIENT_DISCONNECTED_WIRED", "CLIENT_DEVICES", "MONITORING_WIRED", "LOW", "Wired Client Disconnected", "{CLIENT} disconnected from {NETWORK} on {DEVICE_WITH_PORT}. Time Connected: {DURATION}. Data Used: {DATA_UP} (up) / {DATA_DOWN} (down)."},
    {"MADE_CHANGES", "AUDIT", "SYSTEM_ADMIN", "MEDIUM", "Config Modified", "{ADMIN} made a change to {SETTING_NAME} in {OBJECT} {SECTION} settings. Source IP: {IP}"},
    {"MADE_CHANGES", "AUDIT", "SYSTEM_ADMIN", "MEDIUM", "Config Modified", "{ADMIN} made {COUNT} changes to {OBJECT} {SECTION} settings."},
    {"ADMIN_ACCESS", "AUDIT", "SYSTEM_ADMIN", "MEDIUM", "Network Accessed", "{ADMIN} accessed UniFi Network using the {PLATFORM}. Source IP: {IP}"},
    {"AP_CHANGED_CHANNELS", "UNIFI_DEVICES", "SYSTEM_WIFI", "LOW", "AP Channel Change", "{DEVICE} moved to channel {CHANNEL} from {PREVIOUS_CHANNEL}."},
    {"NETWORK_WAN_FAILED", "INTERNET_AND_WAN", "INTERNET_OUTAGE_AND_FAILOVER", "VERY_HIGH", "{WAN_ID} Internet Down", "Internet connection {WAN_ID} {ISP_NAME} on port {PORT} is down."},
    {"NETWORK_WAN_FAILED_TEMPORARY", "INTERNET_AND_WAN", "INTERNET_OUTAGE_AND_FAILOVER", "MEDIUM", "{WAN_ID} Temporary Internet Disconnection", "Internet connection {WAN_ID} {ISP_NAME} on port {PORT} is restored after a temporary disconnection."},
    {"ISP_PACKET_LOSS", "INTERNET_AND_WAN", "INTERNET_PERFORMANCE", "MEDIUM", "{WAN_ID} Packet Loss Detected", "Internet connection {WAN_ID} {ISP_NAME} on port {PORT} is experiencing packet loss."},
    {"MULTIPLE_DEVICES_UNREACHABLE", "UNIFI_DEVICES", "SYSTEM_DEVICES", "VERY_HIGH", "Multiple Devices Offline", "Multiple devices went offline."},
    {"FIRMWARE_UPDATED", "SOFTWARE_UPDATES", "SYSTEM_DEVICES", "MEDIUM", "Device Updated", "{DEVICE} has updated to {VERSION}"},
    {"FIRMWARE_UPDATE_AVAILABLE", "SOFTWARE_UPDATES", "SYSTEM_DEVICES", "MEDIUM", "Device Update Available", "{DEVICE} is ready to update to {VERSION}"},
    {"NETWORK_UPDATED", "SOFTWARE_UPDATES", "SYSTEM_NETWORK", "MEDIUM", "Network Updated", "UniFi Network has updated to {VERSION}"},
    {"THREAT_BLOCKED", "SECURITY", "SECURITY_INTRUSION_PREVENTION", "HIGH", "Threat Detected and Blocked", "A network intrusion attempt from {SRC_IP} to {DST_IP} has been detected and blocked."},
};
struct Entry {
  double t;
  Told kind;
  std::string id, with;  // with: what stands in for the names in braces, as JSON
};

/** What Sam and Ava have changed: how many days ago and when, what, and the values before and after. */
struct Edited {
  int days;
  double hour;
  const char *who, *section, *objectId, *object, *setting, *values;
};
const Edited kEdited[] = {
    {2, 20.4, "Sam", "WLAN_CONFIGURATION", "wlan-0", "Rivera", "fast_roaming_enabled", R"([{"property":"fast_roaming_enabled","property_path":"fast_roaming_enabled","type":"UPDATE","old_value":false,"new_value":true}])"},
    {6, 18.9, "Sam", "NETWORK_CONFIGURATION", "net-guests", "Guests", "dhcpd_leasetime", R"([{"property":"dhcpd_leasetime","property_path":"dhcpd_leasetime","type":"UPDATE","old_value":86400,"new_value":14400}])"},
    {9, 9.7, "Ava", "WLAN_CONFIGURATION", "wlan-1", "Rivera Things", "x_passphrase", R"([{"property":"x_passphrase","property_path":"x_passphrase","type":"UPDATE","old_value":"an older invented password","new_value":"an invented password"}])"},
    {13, 21.2, "Sam", "DEVICE", "02:00:5e:10:00:02", "Core", "stp_priority", R"([{"property":"stp_priority","property_path":"stp_priority","type":"UPDATE","old_value":"32768","new_value":"4096"}])"},
    {20, 19.6, "Sam", "SETTINGS_SECURITY", "set-ips", "ips", "enabled_networks", R"([{"property":"enabled_networks","property_path":"enabled_networks","type":"ADD","old_value":null,"new_value":"net-guests","new_value_reference_name":"Guests"}])"},
    {33, 11.1, "Sam", "WLAN_CONFIGURATION", "wlan-1", "Rivera Things", nullptr, R"([{"property":"hide_ssid","property_path":"hide_ssid","type":"UPDATE","old_value":true,"new_value":false},{"property":"l2_isolation","property_path":"l2_isolation","type":"UPDATE","old_value":true,"new_value":false}])"},
    {47, 16.3, "Sam", "NETWORK_CONFIGURATION", "net-cams", "Cameras", "internet_access_enabled", R"([{"property":"internet_access_enabled","property_path":"internet_access_enabled","type":"UPDATE","old_value":true,"new_value":false}])"},
    {71, 10.2, "Ava", "WLAN_CONFIGURATION", "wlan-2", "Rivera Guest", "enabled", R"([{"property":"enabled","property_path":"enabled","type":"UPDATE","old_value":false,"new_value":true}])"},
};
/** The computer it was done from. */
int deskOf(std::string_view who) { return who == "Sam" ? kAtlas : 28; }
/** "act-move-0" and "act-3": the console keeps the values of each change under an address of its own. */
std::string valuesOf(const std::string& id, double u) {
  JsonOut j;
  j.obj().s("operation", "UPDATED");
  const size_t k = static_cast<size_t>(std::max(0, atoi(id.c_str() + id.rfind('-') + 1)));
  if (fc::startsWith(id, "act-move-")) {
    const std::vector<Move>& v = moves(opened(u));
    if (k >= v.size()) return "";
    const char* name = v[k].five ? "wifi1" : "wifi0";
    j.s("change_key", "DEVICE").arr("updates").obj().s("property", "radio_table.channel").s("property_path", fc::fmt("radio_table[%s].channel", name)).s("type", "UPDATE").n("old_value", v[k].from).n("new_value", v[k].to).s("collection_key_value", name).s("collection_key_value_reference_name", v[k].five ? "5 GHz" : "2.4 GHz").end().end();
    return j.end().text();
  }
  if (!fc::startsWith(id, "act-") || k >= std::size(kEdited)) return "";
  const Edited& c = kEdited[k];
  const std::string_view section = c.section;
  j.s("change_key", section == "DEVICE" ? "DEVICE" : section[0] == 'W' ? "WIFI" : section[0] == 'N' ? "NETWORK" : "SECURITY").raw("updates", c.values);
  return j.obj("admin").s("name", std::string(c.who) + " Rivera").end().s("ip", ipOf(deskOf(c.who))).s("platform", "WEB").end().text();
}
std::string sizeText(double bytes) {
  static const char* const units[] = {"B", "KB", "MB", "GB", "TB"};
  int k = 0;
  for (; bytes >= 1000 && k < 4; k++) bytes /= 1000;
  return fc::fmt("%.*f %s", k ? 2 : 0, bytes, units[k]);
}
/** Everything the log has to tell up to this moment, the latest first. */
std::vector<Entry> logged(double u) {
  std::vector<Entry> v;
  const double begun = opened(u);
  auto add = [&](double t, Told kind, const std::string& id, auto&& with) {
    if (t > u - 1 || t < u - 90 * kDay) return;
    JsonOut p;
    p.obj(), with(p), p.obj("CONSOLE_NAME").s("id", "site-1").s("name", "Rivera house").end();
    v.push_back({t, kind, id, p.end().take()});
  };
  auto part = [](JsonOut& p, const char* key, const std::string& id, const std::string& name) { p.obj(key).s("id", id).s("name", name).end(); };
  auto device = [](JsonOut& p, const char* key, int g) { p.obj(key).s("id", kGear[g].mac).s("name", titleOf(g)).s("model", kGear[g].code).s("model_name", kGear[g].full).s("ip", kGear[g].ip).end(); };

  // Who came, moved and went. The console keeps this for about a week.
  const double week = u - 8 * kDay;
  for (int i = 0; i < kAll; i++) {
    const bool five = bandAt(i) == 5, wired = !bandAt(i);
    auto client = [&](JsonOut& p) { part(p, "CLIENT", macOf(i), called(i)); };
    auto radio = [&](JsonOut& p, int g, double t, const char* channel, const char* band, const char* signal) {
      part(p, channel, "", std::to_string(channelAt(g, five, t, u))), part(p, band, "", five ? "na" : "ng"), part(p, signal, "", fc::fmt("%.0f", signalAt(i, g)));
    };
    auto air = [&](JsonOut& p, int g, double t) {
      radio(p, g, t, "CHANNEL", "RADIO_BAND", "SIGNAL_STRENGTH"), part(p, "CHANNEL_WIDTH", "", five ? "80" : "20"), part(p, "WLAN", fc::fmt("wlan-%d", netOf(i) == HOME ? 0 : netOf(i) == GUESTS ? 2 : 1), ssidFor(i));
      part(p, "WIFI_STATS", "", fc::fmt("Ch. %d (%s, %d MHz), %.0f dBm", channelAt(g, five, t, u), five ? "5 GHz" : "2.4 GHz", five ? 80 : 20, signalAt(i, g)));
    };
    auto cable = [&](JsonOut& p) { device(p, "DEVICE_WITH_PORT", atOf(i)), part(p, "PORT", "", std::to_string(portOf(i))), p.obj("NETWORK").s("id", kNet[netOf(i)]).s("name", kNetName[netOf(i)]).n("vlan_id", kVlan[netOf(i)]).end(); };
    for (const Visit& x : visits(i, u)) {
      if (x.to < week) continue;
      const std::string id = fc::fmt("log-%d-%.0f-", i, x.from);
      if (x.from > week) add(x.from, wired ? WIRE_IN : AIR_IN, id + "in", [&](JsonOut& p) {
        client(p), part(p, "IP", "", ipOf(i));
        if (wired) cable(p), part(p, "CONNECTION_SPEED", macOf(i), mediaOf(speedThen(i, x)));
        else device(p, "DEVICE", x.stays[0].at), air(p, x.stays[0].at, x.from);
      });
      for (size_t k = 1; k < x.stays.size(); k++) {
        const Stay &a = x.stays[k - 1], &b = x.stays[k];
        if (b.from > week && a.at != b.at) add(b.from, ROAMED, id + fc::fmt("%.0f", b.from), [&](JsonOut& p) { client(p), device(p, "DEVICE_FROM", a.at), device(p, "DEVICE_TO", b.at), air(p, b.at, b.from), radio(p, a.at, b.from, "PREVIOUS_CHANNEL", "PREVIOUS_RADIO_BAND", "PREVIOUS_SIGNAL_STRENGTH"); });
      }
      if (x.to != kOpen) add(x.to, wired ? WIRE_OUT : AIR_OUT, id + "out", [&](JsonOut& p) {
        const double used = usedIn(i, x.from, x.to, true), down = used * downPart(i), up = used - down, lasted = std::floor(x.to - x.from);
        client(p), part(p, "DURATION", fc::fmt("%.0f", lasted), fc::spanOf(lasted)), part(p, "DATA_DOWN", fc::fmt("%.0f", down), sizeText(down)), part(p, "DATA_UP", fc::fmt("%.0f", up), sizeText(up));
        if (wired) cable(p);
        else device(p, "DEVICE", x.stays.back().at), air(p, x.stays.back().at, x.to);
      });
    }
  }

  // What the console changed by itself, and what the access point then did.
  const std::vector<Move>& all = moves(begun);
  for (size_t n = 0; n < all.size(); n++) {
    const Move& m = all[n];
    const int k = static_cast<int>(n);
    add(m.t, EDIT, fc::fmt("log-move-%d", k), [&](JsonOut& p) { part(p, "ADMIN", "UNKNOWN", ""), part(p, "ADMIN_ACTIVITY_ID", fc::fmt("act-move-%d", k), ""), part(p, "OBJECT", kGear[m.g].mac, kGear[m.g].name), part(p, "SECTION", "DEVICE", ""), p.obj("SETTING_NAME").s("collection", "radio_table").s("id", "radio_table.channel").end(); });
    if (const double then = m.t + 26 + 31 * hash(k); then > week) add(then, MOVED, fc::fmt("log-moved-%d", k), [&](JsonOut& p) {
      device(p, "DEVICE", m.g), part(p, "RADIO_BAND", "", m.five ? "na" : "ng");
      for (bool old : {false, true}) p.obj(old ? "PREVIOUS_CHANNEL" : "CHANNEL").s("name", std::to_string(old ? m.from : m.to)).s("radio_band", m.five ? "na" : "ng").end();
    });
  }
  auto admin = [&](JsonOut& p, const std::string& who, int from, const char* platform) { part(p, "ADMIN", "admin-" + fc::lower(who), who + " Rivera"), part(p, "IP", "", ipOf(from)), part(p, "PLATFORM", fc::upper(platform), platform); };
  for (size_t n = 0; n < std::size(kEdited); n++) {
    const Edited& c = kEdited[n];
    const int k = static_cast<int>(n);
    const double t = fc::midnight(begun, c.days) + c.hour * 3600;
    add(t, c.setting ? EDIT : EDITS, fc::fmt("log-change-%d", k), [&](JsonOut& p) {
      admin(p, c.who, deskOf(c.who), "web"), part(p, "ADMIN_ACTIVITY_ID", fc::fmt("act-%d", k), ""), part(p, "OBJECT", c.objectId, c.object), part(p, "SECTION", c.section, "");
      if (c.setting) p.obj("SETTING_NAME").s("id", c.setting).end();
      else part(p, "COUNT", "", "2");
    });
    add(t - 260, CAME, fc::fmt("log-came-%d", k), [&](JsonOut& p) { admin(p, c.who, deskOf(c.who), "web"); });
  }
  for (int d = 0; d < 31; d++)
    if (const bool sam = hash(d * 5.1) < 0.7; hash(d * 1.9) < 0.45) add(fc::midnight(begun, d) + 3600 * (9 + 13 * hash(d * 2.3)), CAME, fc::fmt("log-seen-%d", d), [&](JsonOut& p) { admin(p, sam ? "Sam" : "Ava", sam ? kSam : kSam + 1, "iOS"); });

  // The line and the devices.
  auto line = [&](JsonOut& p) { part(p, "WAN_ID", "WAN", "WAN1"), part(p, "ISP_NAME", "", "Example Fiber"), part(p, "PORT", "", "10"), device(p, "DEVICE", GW); };
  for (size_t n = 0; n < std::size(kOutages); n++) {
    const double from = begun - kOutages[n][0], took = kOutages[n][1];
    if (took > 300) add(from, DOWN, fc::fmt("log-line-%d", static_cast<int>(n)), line);
    add(from + took, BACK, fc::fmt("log-line-%d-back", static_cast<int>(n)), [&](JsonOut& p) { line(p), part(p, "DURATION", fc::fmt("%.0f", took), fc::spanOf(took)); });
  }
  for (double ago : {71000.0, 26.4 * kDay, 52.7 * kDay}) add(begun - ago, LOSS, fc::fmt("log-loss-%.0f", ago), line);
  add(begun - kPower + 60, DARK, "log-dark", [&](JsonOut& p) { part(p, "COUNT", "", "6"); });
  auto version = [&](double ago, Told kind, int g, const char* was, const char* is) {
    add(begun - ago, kind, fc::fmt("log-version-%d", g), [&](JsonOut& p) {
      if (g >= 0) device(p, "DEVICE", g);
      if (was) part(p, "PREVIOUS_VERSION", was, was);
      part(p, "VERSION", is, is);
    });
  };
  version(kUpdated[1], UPDATED, LOFT, "8.0.28", "8.0.33"), version(kUpdated[0], UPDATED, HALL, "8.0.28", "8.0.33"), version(2.8 * kDay, OFFERED, KIT, nullptr, "8.0.41"), version(9.3 * kDay, NEWER, -1, "11.2.41", "11.2.48");

  // Now and then an attack got as far as a port that leads into the house. The flows of the same time have it too.
  thread_local std::map<int, Seen> threats;
  for (int d = static_cast<int>(std::floor(u / kDay)), oldest = d - 30; d > oldest; d--) {
    const auto [it, fresh] = threats.try_emplace(d);
    Seen& f = it->second;
    if (fresh) {
      const State* const as = std::exchange(house, nullptr);  // the way it was before anything was changed
      const double from = std::ceil((d + hash(d)) * kDay / kSlot);
      for (double k = from; k < from + 9000 && !f.t; k++)
        if (Seen x = flowAt(k); x.sign >= 0 && x.to >= 0 && x.risk == 2) f = std::move(x);
      house = as;
    }
    if (f.t && !spared(f)) add(f.t, THREAT, fc::fmt("log-threat-%d", d), [&](JsonOut& p) { part(p, "SRC_IP", f.away, f.away), part(p, "DST_IP", ipOf(f.to), ipOf(f.to)), device(p, "DEVICE", GW); });
  }
  std::stable_sort(v.begin(), v.end(), [](const Entry& a, const Entry& b) { return a.t > b.t; });
  return v;
}
void logRow(JsonOut& j, const Entry& e) {
  const Saying& k = kTold[e.kind];
  j.obj().s("id", e.id).n("timestamp", std::floor(e.t * 1000)).s("key", k.event).s("event", k.event).s("category", k.category).s("subcategory", k.part).s("severity", k.severity).s("status", "NEW").s("title_raw", k.title).s("message_raw", k.text).raw("parameters", e.with).end();
}
std::string logAnswer(const std::string& body, bool counts, double u) {
  const fc::JsonDoc d(body);
  const fc::Json q = d.root();
  const double from = q["timestampFrom"].num() / 1000, to = q["timestampTo"].num(u * 1000) / 1000;
  const std::string words = fc::lower(q["searchText"].str());
  auto among = [](fc::Json list, std::string_view s) {
    if (!list.size()) return true;
    for (fc::Json x : list)
      if (x.view() == s) return true;
    return false;
  };
  std::vector<Entry> v = logged(u);
  std::erase_if(v, [&](const Entry& e) {
    const Saying& k = kTold[e.kind];
    if (e.t < from || e.t > to || !among(q["severities"], k.severity) || !among(q["categories"], k.category) || !among(q["events"], k.event)) return true;
    if (const fc::Json macs = q["clientDeviceMacs"]; macs.size()) {
      bool has = false;
      for (fc::Json m : macs) has |= e.with.find("\"" + m.str() + "\"") != std::string::npos;
      if (!has) return true;
    }
    if (words.empty()) return false;
    JsonOut o;
    logRow(o, e);
    const fc::JsonDoc one(o.take());
    const LogEntry x = read::entry(one.root());
    return fc::lower(x.title + " " + x.line()).find(words) == std::string::npos;
  });
  JsonOut j;
  j.obj();
  if (counts) {
    std::map<std::string, int> events, categories;
    for (const Entry& e : v) events[kTold[e.kind].event]++, categories[kTold[e.kind].category]++;
    for (const auto* m : {&categories, &events}) {
      j.arr(m == &events ? "events" : "categories");
      for (const auto& [name, n] : *m) j.obj().s("name", name).n("count", n).end();
      j.end();
    }
    return j.end().text();
  }
  const size_t size = static_cast<size_t>(std::clamp(q["pageSize"].i(50), 1, 1000)), first = static_cast<size_t>(std::max(0, q["pageNumber"].i())) * size;
  j.arr("data");
  for (size_t k = first; k < v.size() && k < first + size; k++) logRow(j, v[k]);
  return j.end().n("page_number", q["pageNumber"].i()).n("total_element_count", static_cast<double>(v.size())).n("total_page_count", static_cast<double>((v.size() + size - 1) / size)).end().text();
}

// ---- UniFi's official API, as far as changes need it ----------------------------------------------
int endNumber(const std::string& s) { return atoi(s.c_str() + s.rfind('-') + 1); }
class Demo : public Source {
  /** The house at this moment, for as long as one answer takes. */
  struct At {
    State state;
    explicit At(Demo& d) {
      std::lock_guard<std::mutex> lk(d.mu_);
      state = d.state_;
      state.u = fc::unixNow();
      house = &state;
    }
    ~At() { house = nullptr; }
  };

 public:
  bool demo() const override { return true; }
  std::vector<std::string> here() const override { return {"02:00:5e:20:00:03"}; }

  fc::HttpReply get(const std::string& path, int) override {
    const At now(*this);
    fc::HttpReply r;
    r.ms = 7 + 5 * hash(fc::nowSec());
    if (dark(GW)) return r;  // the console is the gateway
    if (path.find("/stats/recent/series?") != std::string::npos) {
      r.body = series(path, now.state.u), r.status = r.body.empty() ? 404 : 200;
      return r;
    }
    if (path.find("/fingerprint_devices/") != std::string::npos) return r.body = catalogue(), r.status = 200, r;
    const size_t in = path.find("/default/"), official = path.find("/integration/v1/");
    const std::string p = path.substr(in == std::string::npos ? official + 16 : in + 9), what = p.substr(0, p.find('?'));
    if (in == std::string::npos) r.body = answerOfficial(p);
    else if (what == "stat/rogueap") r.body = nearby(now.state.u, param(p, "start"));
    else if (what == "traffic" || fc::startsWith(what, "traffic/")) r.body = trafficAnswer(what.size() > 8 ? what.substr(8) : "", param(p, "start") / 1000, param(p, "end") / 1000, now.state.u);
    else if (what == "traffic-flow-latest-statistics") r.body = flowStats(p.substr(p.find("period=") + 7, p.find('&') - p.find("period=") - 7), static_cast<size_t>(std::max(10.0, param(p, "top"))), now.state.u);
    else if (what == "stat/session") r.body = sessionRows(clientAt(p.substr(p.find("mac=") + 4, 17)), param(p, "start"), param(p, "end"), now.state.u);
    else if (what == "wifi-stats/details") r.body = wifiRows(param(p, "start") / 1000, param(p, "end") / 1000, now.state.u);
    else if (what == "ports/history/timeline") r.body = plugRows(param(p, "start") / 1000, param(p, "end") / 1000, now.state.u);
    else r.body = answer(what, now.state.u);
    r.status = r.body.empty() ? 404 : 200;
    return r;
  }
  fc::HttpReply ask(const std::string& path, const std::string& body, int) override {
    const At now(*this);
    fc::HttpReply r;
    if (dark(GW)) return r;
    if (path.size() > 14 && path.compare(path.size() - 14, 14, "/traffic-flows") == 0) r.body = flowsAnswer(body, now.state.u);
    else if (path.ends_with("/system-log/all") || path.ends_with("/system-log/count")) r.body = logAnswer(body, path.ends_with("count"), now.state.u);
    else if (path.ends_with("/ports/mac-tables")) r.body = macRows(body, now.state.u);
    r.status = r.body.empty() ? 404 : 200;
    return r;
  }
  fc::HttpReply send(fc::HttpsWriter::Method m, const std::string& path, const std::string& body) override {
    const At now(*this);
    fc::HttpReply r;
    if (dark(GW)) return r;
    r.sent = true;
    static const std::string old = "/api/s/default/", web = "/v2/api/site/default/", official = "/integration/v1/sites/site-1/";
    const fc::JsonDoc d(body);
    auto below = [&](const std::string& root) {
      const size_t at = path.find(root);
      return at == std::string::npos ? std::string() : path.substr(at + root.size());
    };
    const std::string p = below(old) + below(web) + below(official);
    {
      std::lock_guard<std::mutex> lk(mu_);
      r.status = state_.kept.take(m, p, d.root(), r.body);
      if (r.done() && (fc::startsWith(p, "content-filtering") || p == "set/setting/usg_geo")) {
        Net n;
        JsonOut all;
        all.arr();
        for (const Stored::Row& row : state_.kept.rows("content-filtering")) all.raw("", row.text);
        read::filters(fc::JsonDoc(all.end().take()).root(), n);
        read::regions(fc::JsonDoc(state_.kept.rows("get/setting/usg_geo")[0].text).root(), n);
        state_.shields.push_back({now.state.u, std::move(n.filters), std::move(n.regions)});
      }
      if (r.done() && fc::startsWith(p, "rest/usergroup"))
        for (const Stored::Row& row : state_.kept.rows("rest/usergroup")) {
          const fc::JsonDoc g(row.text);
          state_.rates[row.id] = {g.root()["qos_rate_max_down"].i(-1), g.root()["qos_rate_max_up"].i(-1)};
        }
    }
    if (!r.status) r.status = p.empty() ? 404 : !below(official).empty() ? change(m, p, d.root(), now.state.u, r.body) : !below(web).empty() ? changeType(m, p, d.root(), r.body) : changeOther(m, p, d.root(), now.state.u, r.body);
    if (r.status == 404) r.body = R"({"statusCode":404,"message":"Not found"})";
    return r;
  }

  void prime(History& h) override {
    const double now = fc::unixNow();
    for (double u = std::floor(now) - 1800; u < now; u += 1) {
      const double t = clock(u);
      h.internet.push_back({u, static_cast<float>(lineDown(t) * kMbps), static_cast<float>(lineUp(t) * kMbps), static_cast<float>(8.4 + 1.6 * wave(t / 4, 61))});
      if (std::fmod(u, 2) < 1)
        for (int i = 0; i < kCount; i++) {
          const Flow f = flowOf(i, t);
          h.clients[macOf(i)].push_back({u, static_cast<float>(f.d * kMbps), static_cast<float>(f.u * kMbps)});
        }
    }
    for (int g = 0; g < GEAR; g++)
      for (double u = std::floor(now) - (g == GW ? 1800 : 6 * 3600); u < now; u += g == GW ? 1 : 35) {
        const double t = clock(u);
        const Flow f = gearFlow(g, t);
        h.devices[kGear[g].mac].push_back({u, static_cast<float>(f.d * kMbps), static_cast<float>(f.u * kMbps)});
        if (g >= HALL)
          for (int b = 0; b < 2; b++) {
            const Air a = airOf(g, b != 0, t);
            h.air[{kGear[g].mac, b ? Band::G5 : Band::G2}].push_back({u, static_cast<float>(a.sending), static_cast<float>(a.receiving), static_cast<float>(a.others)});
          }
        for (int i = 0; i < kCount; i++)
          if (kWho[i].at == g && kWho[i].port) {
            const Flow c = flowOf(i, t);
            h.ports[{kGear[g].mac, kWho[i].port}].push_back({u, static_cast<float>(c.d * kMbps), static_cast<float>(c.u * kMbps)});
          }
        for (int k = 0; k < GEAR; k++) {
          if (kUp[k][0] != g && k != g) continue;
          const Flow c = gearFlow(k, t);
          h.ports[{kGear[g].mac, k == g ? kUp[g][2] : kUp[k][1]}].push_back({u, static_cast<float>(c.d * kMbps), static_cast<float>(c.u * kMbps)});
        }
      }
    struct Old {
      double ago;
      Happening::Kind kind;
      int weight;
      const char* mac;
      const char* text;
      int port = 0, was = 0;
    };
    const std::string back = macOf(11), wx = macOf(kCount - 1);
    const Old old[] = {
        {29.0 * 3600, Happening::Software, 0, kGear[LOFT].mac, "Loft was updated to 8.0.33"},
        {28.9 * 3600, Happening::Gear, 3, kGear[LOFT].mac, "Loft is back online after 1 min 40 s"},
        {22370, Happening::Fresh, 1, wx.c_str(), "New client on Things: Weather station"},
        {9420, Happening::Line, 2, "", "Internet went down"},
        {9308, Happening::Line, 3, "", "Internet is back up after 1 min 52 s"},
        {1620, Happening::Speed, 1, kGear[RACK].mac, "Study rack, port 14: link speed dropped from 1 Gbps to 100 Mbps", 14, 1000},
    };
    for (const Old& o : old) h.log.push_back({now - o.ago, o.kind, o.weight, o.mac, o.text, o.port, o.was});
    h.cables[{kGear[RACK].mac, 14}] = {back, 1000, now - 1650, 100, now - 1620, true};
    // People coming home, moving about and going to bed, the way the console has it.
    const At there(*this);
    for (int i = 0; i < kAll; i++)
      for (const Visit& v : visits(i, now)) {
        const std::string mac = macOf(i), name = called(i);
        auto add = [&](double t, Happening::Kind kind, const std::string& text) {
          if (t > now - 6 * kDay && t < now) h.log.push_back({t, kind, 0, mac, name + text});
        };
        if (i != kCount - 1) add(v.from, Happening::Join, " connected to " + (bandAt(i) ? std::string(ssidFor(i)) + " on " + kGear[v.stays[0].at].name : kGear[atOf(i)].name + fc::fmt(", port %d at ", portOf(i)) + speedName(speedThen(i, v))));
        for (size_t k = i == kSam && v.to == kOpen ? std::max<size_t>(v.stays.size(), 2) - 1 : 1; k < v.stays.size(); k++)
          if (v.stays[k].at != v.stays[k - 1].at) add(v.stays[k].from, Happening::Move, std::string(" roamed from ") + kGear[v.stays[k - 1].at].name + " to " + kGear[v.stays[k].at].name);
        add(v.to, Happening::Leave, " disconnected after " + fc::spanOf(v.to - v.from));
      }
    h.hood.since = now - 380 * 86400, h.hood.read = now - 600;
    for (size_t k = 0; k < std::size(kNear); k++) {
      const double first = now - kNear[k].first * 86400;
      h.hood.all[nearMac(k)] = {std::max(first, h.hood.since), first > h.hood.since ? first - 900 : 0, now - kNear[k].seen * 3600, kNear[k].known};
    }
    h.log.push_back({now - 3.4 * 86400, Happening::Line, 2, "", "Internet went down"});
    h.log.push_back({now - 3.4 * 86400 + 41, Happening::Line, 3, "", "Internet is back up after 41 s"});
    h.log.push_back({now - kUpdated[0] - 360, Happening::Software, 0, kGear[HALL].mac, "Hallway was updated to 8.0.33"});
    h.log.push_back({now - kUpdated[0], Happening::Gear, 3, kGear[HALL].mac, "Hallway is back online after 1 min 40 s"});
    std::stable_sort(h.log.begin(), h.log.end(), [](const Happening& a, const Happening& b) { return a.t < b.t; });
  }

 private:
  static double param(const std::string& path, const char* name) {
    const size_t at = path.find(std::string(name) + "=");
    return at == std::string::npos ? 0 : atof(path.c_str() + at + strlen(name) + 1);
  }
  /** The console's statistics, for as much of them as the app asks for. */
  static std::string series(const std::string& path, double u) {
    const double from = param(path, "start") / 1000, to = param(path, "end") / 1000;
    if (path.find("schema=wanBySite&") != std::string::npos) return lineSeries(from, to, u);
    const size_t at = path.find("%27");
    const std::string mac = at == std::string::npos ? "" : path.substr(at + 3, 17);
    const int g = gearAt(mac), i = clientAt(mac);
    if (path.find("schema=wirelessBySiteByDevice&") != std::string::npos) return g >= HALL ? airSeries(g, from, to, u) : "[]";
    if (path.find("schema=activityBySiteByClient&") != std::string::npos) return i >= 0 ? clientSeries(i, from, to, u) : "[]";
    return "";
  }
  static std::string answerOfficial(const std::string& whole) {
    const std::string p = whole.substr(0, whole.find('?'));
    const double offset = param(whole, "offset");
    JsonOut j;
    auto page = [&](size_t total, size_t limit, const std::function<void(size_t)>& row) {
      const size_t from = static_cast<size_t>(offset), to = std::min(total, from + limit);
      j.obj().n("offset", offset).n("limit", static_cast<double>(limit)).n("count", static_cast<double>(to > from ? to - from : 0)).n("totalCount", static_cast<double>(total)).arr("data");
      for (size_t i = from; i < to; i++) row(i);
      return j.end().end().text();
    };
    if (p == "sites") return page(1, 25, [&](size_t) { j.obj().s("id", "site-1").s("internalReference", "default").s("name", "Default").end(); });
    if (p == "dpi/categories") return page(std::size(kCats), 200, [&](size_t i) { j.obj().n("id", kCats[i].first).s("name", kCats[i].second).end(); });
    if (p == "dpi/applications") return page(APPS, 10, [&](size_t i) { j.obj().n("id", kApps[i].cat * 65536 + kApps[i].id).s("name", kApps[i].name).end(); });
    if (!fc::startsWith(p, "sites/site-1/")) return "";
    const std::string q = p.substr(13);
    if (fc::startsWith(q, "devices/dev-ext-")) {
      const int g = endNumber(q);
      return g < 0 || g >= GEAR ? "" : j.obj().s("id", fc::fmt("dev-ext-%d", g)).s("macAddress", kGear[g].mac).s("name", titleOf(g)).end().text();
    }
    if (q == "dns/policies" || fc::startsWith(q, "dns/policies/")) {
      const Stored::Rows& all = house->kept.rows("dns/policies");
      if (q == "dns/policies") return page(all.size(), static_cast<size_t>(std::clamp(param(whole, "limit"), 1.0, 200.0)), [&](size_t i) { j.raw("", all[i].text); });
      const auto one = std::find_if(all.begin(), all.end(), [&](const Stored::Row& r) { return q == "dns/policies/" + r.id; });
      return one == all.end() ? "" : one->text;
    }
    if (q == "firewall/policies/ordering") {
      const auto [from, to] = zonesIn(whole);
      j.obj().obj("orderedFirewallPolicyIds");
      for (const bool late : {false, true}) {
        j.arr(late ? "afterSystemDefined" : "beforeSystemDefined");
        for (const HousePolicy& x : *house->rules)
          if (x.from.zone == from && x.to.zone == to && (x.index >= kLate) == late) j.s("", "of-" + x.id);
        j.end();
      }
      return j.end().end().text();
    }
    if (q == "firewall/policies" || fc::startsWith(q, "firewall/policies/")) {
      const std::vector<HousePolicy> all = policiesNow();
      if (q == "firewall/policies") return page(all.size(), 50, [&](size_t i) { officialPolicy(j, all[i]); });
      const auto one = std::find_if(all.begin(), all.end(), [&](const HousePolicy& x) { return q == "firewall/policies/of-" + x.id; });
      if (one == all.end()) return "";
      return officialPolicy(j, *one), j.text();
    }
    return "";
  }
  /** The two zones in a question about the order of their policies. */
  static std::pair<int, int> zonesIn(const std::string& path) {
    auto zone = [&](const char* name) {
      const size_t at = path.find(name);
      return at == std::string::npos ? -1 : endNumber(path.substr(at, path.find('&', at) - at));
    };
    return {zone("sourceFirewallZoneId="), zone("destinationFirewallZoneId=")};
  }
  /** Does what a console would, to the invented house. Returns the status it answers with. */
  int change(fc::HttpsWriter::Method m, const std::string& p, fc::Json b, double u, std::string& say) {
    using W = fc::HttpsWriter;
    std::lock_guard<std::mutex> lk(mu_);
    const std::vector<std::string> v = fc::split(p.substr(0, p.find('?')), '/');
    if (m == W::Post && v[0] == "devices" && v.back() == "actions") {
      const int g = endNumber(v[1]);
      if (g < 0 || g >= GEAR) return 404;
      if (v.size() == 3 && b["action"].view() == "RESTART") return state_.restarted[g] = u, 200;
      if (v.size() == 6 && b["action"].view() == "POWER_CYCLE") return state_.cycled[{g, atoi(v[4].c_str())}] = u, 200;
      return 400;
    }
    if (v.size() < 2 || v[0] != "firewall" || v[1] != "policies") return 404;
    auto no = [&](int status, const std::string& why) {
      say = JsonOut().obj().n("statusCode", status).s("statusName", status == 404 ? "NOT_FOUND" : "BAD_REQUEST").s("code", "api.firewall.invalid").s("message", why).end().text();
      return status;
    };
    // Every change makes a new list of the person's own policies. The one before stays true for what has happened by then.
    std::vector<HousePolicy> all = *state_.rules;
    auto keep = [&] {
      std::stable_sort(all.begin(), all.end(), [](const HousePolicy& x, const HousePolicy& y) { return x.index < y.index; });
      state_.rules = std::make_shared<const std::vector<HousePolicy>>(std::move(all));
      state_.eras.push_back({u, state_.rules});
      return 200;
    };
    auto last = [&](const HousePolicy& k) {
      int i = 9999;
      for (const HousePolicy& x : all)
        if (x.id != k.id && x.from.zone == k.from.zone && x.to.zone == k.to.zone && x.index < kLate) i = std::max(i, x.index);
      return i + 1;
    };
    if (m == W::Post) {
      HousePolicy k;
      if (v.size() != 2) return 404;
      if (const std::string why = policyFrom(b, k); !why.empty()) return no(400, why);
      k.id = "pol-own-" + std::to_string(++state_.made), k.since = u, k.index = last(k);
      JsonOut o;
      officialPolicy(o, k), say = o.text(), all.push_back(k), keep();
      return 201;
    }
    if (v.size() != 3) return 404;
    if (v[2] == "ordering") {
      const auto [from, to] = zonesIn(p);
      const fc::Json lists = b["orderedFirewallPolicyIds"];
      if (m != W::Put) return 404;
      std::vector<HousePolicy> pair;
      for (const bool late : {false, true}) {
        const fc::Json list = lists[late ? "afterSystemDefined" : "beforeSystemDefined"];
        if (!list.isArr()) return no(400, "Property 'orderedFirewallPolicyIds' is invalid");
        int place = late ? kLate : 10000;
        for (fc::Json id : list) {
          const auto it = std::find_if(all.begin(), all.end(), [&](const HousePolicy& x) { return id.view() == "of-" + x.id && x.from.zone == from && x.to.zone == to; });
          if (it == all.end()) return no(400, "Unknown firewall policy");
          pair.push_back(*it), pair.back().index = place++, all.erase(it);
        }
      }
      if (std::any_of(all.begin(), all.end(), [&](const HousePolicy& x) { return x.from.zone == from && x.to.zone == to; })) return no(400, "The list has to name every policy of these zones");
      all.insert(all.end(), pair.begin(), pair.end());
      return keep();
    }
    const std::string id = v[2].size() > 3 ? v[2].substr(3) : "";
    const auto it = std::find_if(all.begin(), all.end(), [&](const HousePolicy& x) { return x.id == id; });
    const bool own = it != all.end();
    if (!own) {
      const auto theirs = policiesNow();
      if (std::none_of(theirs.begin(), theirs.end(), [&](const HousePolicy& x) { return x.id == id; })) return no(404, "Not found");
      if (m != W::Patch) return no(400, "Only policies with the origin USER_DEFINED can be changed");
    }
    if (m == W::Delete) return all.erase(it), keep();
    if (m == W::Patch) {
      const bool log = static_cast<bool>(b["loggingEnabled"]), on = b[log ? "loggingEnabled" : "reportFlowEnabled"].flag();
      if (b.size() != 1 || (!log && !b["reportFlowEnabled"])) return no(400, "Unknown property");
      if (own) return (log ? it->log : it->reports) = on, keep();
      State::Marks& k = state_.builtin[id];
      return log ? k.log = on : (k.reportAt = u, k.report = on), 200;
    }
    HousePolicy k;
    if (const std::string why = policyFrom(b, k); !why.empty()) return no(400, why);
    k.id = it->id, k.hits = it->hits, k.since = it->since;
    k.index = k.from.zone == it->from.zone && k.to.zone == it->to.zone ? it->index : last(k);
    auto sorted = [](std::vector<std::string> x) { return std::sort(x.begin(), x.end()), x; };
    if (it->from.what == "CLIENT" && k.from.what == "MAC" && sorted(it->from.values) == sorted(k.from.values)) k.from.what = "CLIENT";  // the other API has one word for both
    return *it = k, keep();
  }
  /** The same for a client or a Wi-Fi network, through the API that isn't documented. That one gives a code when it refuses. */
  int changeOther(fc::HttpsWriter::Method m, const std::string& p, fc::Json b, double u, std::string& say) {
    using W = fc::HttpsWriter;
    auto refuse = [&](const std::string& code) {
      say = JsonOut().obj().obj("meta").s("rc", "error").s("msg", code).end().arr("data").end().end().text();
      return 400;
    };
    auto no = [&](const char* code) { return refuse(std::string("api.err.") + code); };
    if (m == W::Put && fc::startsWith(p, "rest/wlanconf/")) {
      const int s = endNumber(p);
      if (s < 0 || s > 2 || p != fc::fmt("rest/wlanconf/wlan-%d", s)) return no("IdInvalid");
      std::lock_guard<std::mutex> lk(mu_);
      State::Ssid& w = state_.ssids[s];
      const fc::JsonDoc was(w.text);
      std::string next;
      if (const std::string why = takeWifi(b, was.root(), next); !why.empty()) return refuse(why);
      Net before, after;
      read::wlans(fc::JsonDoc("[" + w.text + "]").root(), before), read::wlans(fc::JsonDoc("[" + next + "]").root(), after);
      const Wlan &x = before.wlans[0], &y = after.wlans[0];
      if ((y.on && !x.on) || y.lock != x.lock) w.at = u;
      if (b["x_passphrase"] && was.root()["x_passphrase"].view() != b["x_passphrase"].view()) w.keyAt = u;
      w.on = y.on, w.only3 = y.lock == Wlan::Wpa3, w.off = y.off, w.text = std::move(next);
      return say = wrap([](JsonOut&) {}), 200;
    }
    if (m == W::Put && p == "set/setting/ips_suppression") {
      auto fits = [](fc::Json list) {
        return std::all_of(list.begin(), list.end(), [](fc::Json x) {
          const std::string_view mode = x["mode"].view(), way = x["direction"].view();
          return (mode == "ip" || mode == "subnet" || mode == "network") && (way == "both" || way == "src" || way == "dest") && !x["value"].view().empty();
        });
      };
      const fc::Json alerts = b["alerts"];
      if (!alerts.isArr() || !b["whitelist"].isArr() || !fits(b["whitelist"])) return no("Invalid");
      for (fc::Json a : alerts)
        if (!a["id"].isNum() || !a["gid"].isNum() || !fits(a["tracking"]) || (a["type"].view() != "all" && (a["type"].view() != "track" || !a["tracking"].size()))) return no("Invalid");
      Net now;
      read::exclusions(b, now);
      std::lock_guard<std::mutex> lk(mu_);
      std::vector<std::pair<Exclusion, double>> all;
      for (const Exclusion& e : now.exclusions) {
        double since = u;
        for (const auto& [x, t] : state_.spares)
          if (x.same(e)) since = t;
        all.push_back({e, since});
      }
      JsonOut o;
      sending::copy(o, {}, b);
      return state_.spares = std::move(all), state_.spared = o.text(), say = wrap([](JsonOut&) {}), 200;
    }
    if (m == W::Post && p == "cmd/devmgr") {
      const std::string_view cmd = b["cmd"].view(), band = b["scan-band"].view();
      const int g = gearAt(b["mac"].view());
      const bool scan = cmd == "spectrum-scan" || cmd == "quick-scan";
      if (g < 0 || (scan && g < HALL)) return no("UnknownDevice");
      if (cmd == "quick-scan" && (g == KIT || !b["scan-bw"].isNum())) return no("InvalidTarget");
      std::lock_guard<std::mutex> lk(mu_);
      if (cmd == "set-locate" || cmd == "unset-locate") state_.tags[g].flashing = cmd[0] == 's';
      if (cmd == "speedtest" && g == GW) state_.tests.push_back(u);
      if (cmd == "upgrade" || cmd == "upgrade-external") {
        const State::Firmware fw = firmwareOf(g);
        const bool older = cmd != "upgrade";
        const std::string to = !older ? fw.next : !fw.last.empty() && b["url"].view() == olderAt(g, fw.last) ? fw.last : "";
        bool off = false;
        backAt(g, off);
        if (!to.empty() && stateOf(g, off) == 1) state_.firmware[g] = {to, older ? fw.build : "", older ? "" : fw.build, fw.build, u};
      }
      if (scan) state_.looks.push_back({g, cmd == "spectrum-scan" ? 0 : band == "na" ? 5 : 2, u});
      return say = wrap([](JsonOut&) {}), 200;  // a console says so to commands it doesn't know, too
    }
    if (m == W::Put && fc::startsWith(p, "rest/device/")) {
      const int g = endNumber(p);
      if (g < 0 || g >= GEAR || p != fc::fmt("rest/device/dev-%d", g)) return no("IdInvalid");
      const std::string_view led = b["led_override"].view();
      if ((b["name"] && b["name"].view().empty()) || (b["led_override"] && led != "on" && led != "off" && led != "default")) return no("InvalidValue");
      std::string sockets, radios;
      const fc::JsonDoc air(g >= HALL ? radiosSet(g) : "[]");
      if (b["port_overrides"])
        if (const std::string why = takePorts(b["port_overrides"], socketsOf(g), sockets); !why.empty()) return refuse(why);
      if (b["radio_table"])
        if (const std::string why = g < HALL ? "api.err.InvalidPayload" : takeRadios(b["radio_table"], air.root(), radios); !why.empty()) return refuse(why);
      std::lock_guard<std::mutex> lk(mu_);
      if (!sockets.empty()) plugIn(state_, g, sockets, u);
      if (!radios.empty()) tune(state_, g, air.root(), radios, u);
      if (b["name"]) state_.tags[g].name = b["name"].str();
      if (!led.empty()) state_.tags[g].led = led;
      return say = wrap([](JsonOut&) {}), 200;
    }
    const bool command = m == W::Post && p == "cmd/stamgr";
    if (!command && (m != W::Put || !fc::startsWith(p, "rest/user/"))) return 404;
    const std::string_view cmd = b["cmd"].view();
    if (command && cmd == "forget-sta") {  // a console says that it is done, whoever it is about
      std::lock_guard<std::mutex> lk(mu_);
      for (int i = kCount; i < kEver; i++)
        for (fc::Json mac : b["macs"])
          if (mac.view() == macOf(i)) state_.people[macOf(i)].gone = true;
      return say = wrap([](JsonOut&) {}), 200;
    }
    int i = 0;
    while (i < kEver && (command ? macOf(i) != b["mac"].view() : p != "rest/user/" + idOf(i))) i++;
    if (i == kEver || (changed(i) && changed(i)->gone)) return no(command ? "UnknownStation" : "IdInvalid");
    std::lock_guard<std::mutex> lk(mu_);
    State::Person& x = state_.people[macOf(i)];
    say = wrap([](JsonOut&) {});
    if (command && cmd == "kick-sta") return i < kCount && present(i) ? x.back = u + 4, 200 : no("UnknownStation");
    if (command && cmd == "block-sta") return x.blocked = true, x.since = u, 200;
    if (command && cmd == "unblock-sta") return x.blocked = false, x.back = u + 3, 200;
    if (command) return no("InvalidArgs");
    const fc::Json host = b["local_dns_record_enabled"], lock = b["fixed_ap_enabled"], limit = b["usergroup_id"];
    const int to = lock.flag() ? gearAt(b["fixed_ap_mac"].view()) : 0;
    const Stored::Rows& limits = state_.kept.rows("rest/usergroup");
    if (host.flag() && b["local_dns_record"].view().empty()) return no("LocalDnsRecordMissing");
    if (host.flag() && fixedOf(i).empty()) return no("LocalDnsRecordRequiresFixedIp");
    if (lock.flag() && to < HALL) return no("InvalidPayload");
    if (!limit.view().empty() && std::none_of(limits.begin(), limits.end(), [&](const Stored::Row& r) { return r.id == limit.view(); })) return no("InvalidPayload");
    if (b["name"].isStr()) x.name = b["name"].str();
    if (b["note"].isStr()) x.note = b["note"].str();
    if (host) x.host = host.flag() ? b["local_dns_record"].str() : "";
    if (limit.isStr()) x.limit = limit.str();
    if (lock) {
      if (i < kCount && to && to != homeAt(i)) x.back = u + 6;  // it has to leave the one it is on
      x.lock = to;
    }
    if (!b["use_fixedip"]) return 200;
    const std::string ip = b["use_fixedip"].flag() ? b["fixed_ip"].str() : "";
    if (ip.empty() && !hostIn(i).empty()) return no("LocalDnsRecordRequiresFixedIp");
    if (!ip.empty() && !covers({kSubnet[netOf(i)]}, ip)) return no("InvalidFixedIP");
    return x.ip = ipOf(i), x.fixed = ip, x.fixedAt = u, 200;
  }
  /** The type of a client, the one thing about it that goes through the newer of the two. */
  int changeType(fc::HttpsWriter::Method m, const std::string& p, fc::Json b, std::string& say) {
    using W = fc::HttpsWriter;
    const std::vector<std::string> v = fc::split(p, '/');
    if (v.size() != 3 || v[0] != "station" || v[2] != "fingerprint_override" || (m != W::Put && m != W::Delete)) return 404;
    if (clientAt(v[1]) < 0 && !fc::startsWith(v[1], "02:00:5e:20:01:")) return 404;
    if (m == W::Put && (b["mac"].view() != v[1] || !typeAt(b["dev_id_override"].i64()))) return say = R"({"code":"api.err.InvalidPayload","message":"Unknown device","errorCode":400})", 400;
    std::lock_guard<std::mutex> lk(mu_);
    return state_.people[v[1]].type = m == W::Put ? b["dev_id_override"].i() : 0, 200;
  }
  /** The console's catalogue of clients. */
  static std::string catalogue() {
    JsonOut j;
    j.obj().obj("dev_ids");
    for (const Type& t : kTypes) j.obj(std::to_string(t.id)).s("name", t.name).s("dev_type_id", std::to_string(t.kind + 1)).end();
    j.end().obj("dev_type_ids");
    for (size_t i = 0; i < std::size(kKinds); i++) j.s(std::to_string(i + 1), kKinds[i]);
    return j.end().end().text();
  }
  /** The networks around, as each access point hears them: those of the last day, or back to `start`. */
  static std::string nearby(double u, double start) {
    const double t = clock(u), oldest = start > 0 ? start : u - 86400;
    return wrap([&](JsonOut& o) {
      for (size_t k = 0; k < std::size(kNear); k++) {
        const Near& n = kNear[k];
        const char* band = n.channel > 14 ? "na" : "ng";
        for (int g = 0; g < 3; g++) {
          const double seen = u - (n.seen > 0 ? n.seen * 3600 + g * 900 : 20 + static_cast<double>(k) + g * 7);
          if (!n.dbm[g] || seen < oldest) continue;
          o.obj().s("essid", n.ssid).s("bssid", nearMac(k)).n("channel", n.channel).n("bw", n.width).s("band", band).s("radio", band).n("signal", n.dbm[g] + std::round(3 * (wave(t / 40, static_cast<double>(k) + g * 40) - 0.5)));
          o.s("security", kSecurity[n.security]).s("oui", n.maker).s("ap_mac", kGear[HALL + g].mac).n("last_seen", std::floor(seen)).b("is_ubnt", fc::startsWith(n.maker, "Ubiquiti")).end();
        }
      }
    });
  }
  /** What the access points found when they last scanned their channels, and which of them is at it. */
  static std::string scanned(double u) {
    static const int ch5[] = {36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161}, load5[] = {14, 11, 2, 3, 9, 41};
    return wrap([&](JsonOut& o) {
      for (int g = HALL; g <= KIT; g++) {
        const State::Look* busy = nullptr;
        const double before = house->begun - (g == KIT ? 3.2 * 86400 : 5400 + g * 60);
        double done[2] = {before, before};
        int times[2] = {};
        for (const State::Look& k : house->looks) {
          if (k.gear != g) continue;
          if (u < k.end()) busy = &k;
          else
            for (int b = 0; b < 2; b++)
              if (!k.band || k.band == (b ? 5 : 2)) done[b] = k.end(), times[b]++;
        }
        o.obj().s("mac", kGear[g].mac).n("spectrum_scan_timestamp", std::floor(std::max(done[0], done[1]) * 1000)).b("spectrum_scanning", busy && !busy->band).b("quickscan_scanning", busy && busy->band);
        o.obj("quick_scan_state").b("in_progress", busy && busy->band).s("last_band", busy && busy->band == 5 ? "na" : "ng").s("last_width", busy && busy->band == 5 ? "80" : "20").end().arr("scans");
        auto row = [&](int channel, int width, int busy_) { o.obj().n("channel", channel).n("width", width).n("utilization", std::min(100, busy_)).n("interference", -95 + std::round(busy_ * 0.3)).n("other_bss_count", 0).end(); };
        o.obj().s("radio", "ng").n("spectrum_table_time", std::floor(done[0])).arr("spectrum_table");
        for (int c = 1; c <= 11; c++) row(c, 20, static_cast<int>(18 + 30 * hash(c * 3 + g + times[0] * 50)));
        o.end().end().obj().s("radio", "na").n("spectrum_table_time", std::floor(done[1])).arr("spectrum_table");
        for (int width = 1; width <= (g == KIT ? 4 : 8); width *= 2)
          for (int i = 0; i + width <= (width == 8 ? 16 : 24); i += width) {
            int most = 0;  // a wide channel is as busy as the busiest of its parts
            for (int k = i; k < i + width; k++) most = std::max(most, static_cast<int>(load5[k / 4] * (k % 4 == (k / 4 + g) % 4 ? 1 : 0.2 + 0.7 * hash(k * 5 + g * 9 + times[1] * 50)) + 4 * hash(k / 4 + g)));
            row(ch5[i], width * 20, most);
          }
        o.end().end().end().end();
      }
    });
  }
  static std::string answer(const std::string& p, double u) {
    JsonOut j;
    if (p == "stat/device") return wrap([&](JsonOut& o) {
      for (int g = 0; g < GEAR; g++) gear(o, g, u);
    });
    if (fc::startsWith(p, "device/") && p.ends_with("/fw-revert-options")) {
      const int g = gearAt(p.substr(7, 17));
      const State::Firmware fw = g < 0 ? State::Firmware() : firmwareOf(g);
      return fw.last.empty() ? "" : j.obj().s("previous_firmware_version", fw.last).s("previous_firmware_url", olderAt(g, fw.last)).end().text();
    }
    if (p == "stat/current-channel") return wrap([](JsonOut& o) { o.raw("", channelRow()); });
    if (p == "get/setting/radio_ai") return wrap([](JsonOut& o) {
      o.obj().s("_id", "set-ai").s("key", "radio_ai").b("enabled", true).s("setting_preference", "manual").s("cron_expr", "0 3 * * *").arr("optimize").s("", "channel").end().arr("radios").s("", "ng").s("", "na").end().arr("exclude_devices").end().arr("channels_blacklist").end().end();
    });
    if (fc::startsWith(p, "stat/device/")) return gearAt(p.substr(12)) < 0 ? "" : wrap([&](JsonOut& o) { gear(o, gearAt(p.substr(12)), u); });
    if (p == "content-filtering/categories") {
      j.arr();
      for (const std::string& t : kTopics) j.s("", t);
      return j.end().text();
    }
    if (p == "content-filtering" || p == "trafficroutes") {
      j.arr();
      for (const Stored::Row& r : house->kept.rows(p)) j.raw("", r.text);
      return j.end().text();
    }
    if (p == "rest/portforward" || p == "rest/usergroup" || p == "get/setting/usg_geo") return wrap([&](JsonOut& o) {
      for (const Stored::Row& r : house->kept.rows(p)) o.raw("", r.text);
    });
    if (p == "stat/sta") return wrap([&](JsonOut& o) {
      for (int i = 0; i < kCount; i++) clientRow(o, i, u);
    });
    if (p == "clients/active") {
      j.arr();
      for (int i = 0; i < kCount; i++)
        if (present(i)) j.obj().s("mac", macOf(i)).s("display_name", called(i)).s("model_name", modelOf(i)).s("oui", kWho[i].maker).s("network_name", kNetName[netOf(i)]).n("usage_bytes", kWho[i].day * 1e9).end();
      return j.end().text();
    }
    if (p == "clients/history" || p == "rest/user" || fc::startsWith(p, "rest/user/")) {
      // Those who aren't here, or the record of everybody, or of one.
      const bool history = p[0] == 'c';
      auto row = [&](JsonOut& o, int i) {
        const State::Person* x = changed(i);
        const Past* g = i < kCount ? nullptr : &pastOf(i);
        if (x && x->gone) return;
        const int at = g ? g->at : kWho[i].at, port = g ? g->port : kWho[i].port, net = netOf(i);
        o.obj().s("_id", idOf(i)).s("mac", macOf(i)).s("hostname", g ? "" : hostOf(i)).s("oui", g ? g->maker : kWho[i].maker).s("last_ip", ipOf(i)).b("is_wired", port > 0).b("is_guest", net == GUESTS);
        settings(o, i);
        if (history) o.s("display_name", called(i)).s("model_name", modelOf(i));
        o.s("last_connection_network_id", kNet[net]).s("last_connection_network_name", kNetName[net]).s("last_uplink_mac", kGear[at].mac).n("last_uplink_remote_port", port);
        o.n("first_seen", opened(u) - 86400 * (!g ? 200 : i >= kAll ? 900 : i > kCount ? 300 : 0.4)).n("last_seen", x && x->blocked ? x->since : g ? opened(u) - g->hours * 3600 : u - 2).end();
      };
      if (!history) return wrap([&](JsonOut& o) {
        for (int i = 0; i < kEver; i++)
          if (p == "rest/user" || p == "rest/user/" + idOf(i)) row(o, i);
      });
      j.arr();
      for (int i = 0; i < kAll; i++)
        if (i >= kCount || !present(i)) row(j, i);
      return j.end().text();
    }
    if (p == "rest/networkconf") return wrap([&](JsonOut& o) {
      for (int k = 0; k < 4; k++) {
        const std::string net = fc::split(kSubnet[k], '/')[0], base = net.substr(0, net.rfind('.'));
        o.obj().s("_id", kNet[k]).s("name", kNetName[k]).s("purpose", k == GUESTS ? "guest" : "corporate").b("vlan_enabled", k > 0).n("vlan", kVlan[k]).s("ip_subnet", kSubnet[k]).b("enabled", true);
        o.b("dhcpd_enabled", true).s("dhcpd_start", base + ".100").s("dhcpd_stop", base + (k == HOME ? ".249" : k == GUESTS ? ".199" : ".229")).n("dhcpd_leasetime", k == GUESTS ? 14400 : 86400).b("internet_access_enabled", k != CAMS).b("network_isolation_enabled", k == CAMS || k == GUESTS);
        o.b("mdns_enabled", k < 2).b("igmp_snooping", k < 2).s("domain_name", k == HOME ? "home.arpa" : "").s("firewall_zone_id", zoneId(k + 1)).s("external_id", fc::fmt("net-ext-%d", k)).s("ipv6_interface_type", "none").end();
      }
      o.obj().s("_id", "net-vpn").s("name", "Sweden VPN").s("purpose", "vpn-client").s("vpn_type", "wireguard-client").b("enabled", true).end();
      o.obj().s("_id", "net-wan").s("name", "Internet").s("purpose", "wan").s("wan_networkgroup", "WAN").s("wan_type", "dhcp").obj("wan_provider_capabilities").n("download_kilobits_per_second", 1e6).n("upload_kilobits_per_second", 1e6).end().end();
    });
    if (p == "rest/wlanconf") return wrap([&](JsonOut& o) {
      for (const State::Ssid& w : house->ssids) o.raw("", w.text);
    });
    if (p == "firewall/zone") {
      j.arr();
      for (int z = 0; z < 6; z++) {
        j.obj().s("_id", zoneId(z)).s("external_id", fc::fmt("zone-ext-%d", z)).s("name", kZones[z]).s("zone_key", kZoneKey[z]).arr("network_ids");
        if (z >= 1 && z <= 4) j.s("", kNet[z - 1]);
        j.end().end();
      }
      return j.end().text();
    }
    if (p == "firewall/zone-matrix") {
      j.arr();
      for (int f = 0; f < 6; f++) {
        j.obj().s("_id", zoneId(f)).s("name", kZones[f]).arr("data");
        for (int k = 0; k < 6; k++) {
          int count = 0;
          for (const HousePolicy& r : *house->rules) count += r.from.zone == f && r.to.zone == k;
          const char c = kReach[f][k];
          j.obj().s("_id", zoneId(k)).n("policy_count", count);
          if (c == 'A') j.s("action", "allow_all");
          else if (c == 'B') j.s("action", "block_all");
          else j.raw("action", "null");
          j.end();
        }
        j.end().end();
      }
      return j.end().text();
    }
    if (p == "firewall-policies") {
      j.arr();
      for (const HousePolicy& x : policiesNow()) policyRow(j, x, u);
      return j.end().text();
    }
    if (p == "stat/portforward") return wrap([&](JsonOut& o) {
      static const std::map<std::string, double> bytes = {{"pf-1", 4.1e8}, {"pf-2", 8.8e9}, {"pf-3", 2.2e7}};
      for (const Stored::Row& r : house->kept.rows("rest/portforward")) {
        const double n = bytes.count(r.id) ? bytes.at(r.id) : 0;
        o.raw("", merged(fc::JsonDoc(r.text).root(), fc::JsonDoc(JsonOut().obj().n("rx_bytes", n).n("rx_packets", std::round(n / 900)).end().take()).root()));
      }
      o.obj().s("name", "Game console").s("proto", "udp").s("dst_port", "9308").s("fwd", ipOf(4)).s("fwd_port", "9308").s("src", "any").s("pfwd_interface", "wan").b("enabled", true).n("rx_bytes", 1.6e7).n("rx_packets", 17778).n("is_upnp", 1).n("lease_duration", 5400).end();
    });
    if (p == "wan/enriched-configuration") return j.arr().obj().obj("configuration").s("name", "Internet").s("wan_networkgroup", "WAN").s("wan_type", "dhcp").obj("wan_provider_capabilities").n("download_kilobits_per_second", 1e6).n("upload_kilobits_per_second", 1e6).end().end()
        .obj("details").obj("service_provider").s("name", "Example Fiber").n("asn", 64500).end().end().obj("statistics").n("uptime_percentage", 99.87).end().end().end().text();
    if (p == "wan/WAN/isp-status") {
      j.obj().obj("wan_status").arr("statistics");
      const double step = 300, last = std::floor(u / step) * step;
      for (int i = 287; i >= 0; i--) {
        const double at = last - i * step, k = clock(at);
        const fc::Wall w = fc::wallOf(at);
        const double busy = 0.12 + 0.88 * std::pow(std::max(0.0, std::sin((w.hour + w.minute / 60.0 - 7) / 24 * 6.2832)), 0.8);
        const bool out = u - at > 9200 && u - at < 9500;
        j.obj().n("timestamp", at * 1000).n("received_bytes_rate_avg", out ? 0 : std::round((20 + 460 * busy * wave(k / 1900, 71) + 60 * wave(k / 500, 72)) * kMbps)).n("transmitted_bytes_rate_avg", out ? 0 : std::round((9 + 40 * busy * wave(k / 1500, 73)) * kMbps)).n("latency", 8 + std::round(3 * wave(k / 900, 74))).n("latency_max", 13 + std::round(20 * std::pow(wave(k / 600, 75), 6))).b("downtime", out).end();
      }
      j.end().end().obj("internet_alerts").arr("data");
      j.obj().n("timestamp", (u - 9420) * 1000).s("title_raw", "{WAN_ID} Temporary Internet Disconnection").s("message", "The provider's gateway stopped responding for 1 min 52 s.").s("severity", "MEDIUM").obj("parameters").obj("WAN_ID").s("id", "WAN").s("name", "WAN1").end().end().end();
      j.obj().n("timestamp", (u - 71000) * 1000).s("title_raw", "{WAN_ID} Packet Loss Detected").s("message", "3% of the test packets were lost over 5 minutes.").s("severity", "LOW").obj("parameters").obj("WAN_ID").s("id", "WAN").s("name", "WAN1").end().end().end();
      return j.end().end().end().text();
    }
    if (p == "speedtest") {
      j.arr();
      const double day = std::floor(u / 86400) * 86400;
      for (int i = 60; i >= 1; i--) j.obj().n("time", (day - (i - 1) * 86400 + 11000 - 86400) * 1000).n("download_mbps", std::round(941 - 38 * std::pow(hash(i), 3) - (i == 17 ? 520 : 0))).n("upload_mbps", std::round(932 - 30 * std::pow(hash(i + 90), 3))).n("latency_ms", 8 + std::floor(3 * hash(i + 40))).s("wan_networkgroup", "WAN").end();
      for (double at : house->tests)  // those somebody started
        if (u >= at + kTest) j.obj().n("time", std::floor((at + kTest) * 1000)).n("download_mbps", std::round(936 - 20 * hash(at))).n("upload_mbps", std::round(925 - 20 * hash(at + 1))).n("latency_ms", 8).s("wan_networkgroup", "WAN").end();
      return j.end().text();
    }
    if (p == "wifi-connectivity") {
      j.obj().obj("attempts").n("total_attempts", 412).n("failed_client_connections", 11).n("success_ratio", 97).n("association_ratio", 99).n("authentication_ratio", 98).n("dhcp_ratio", 100).n("dns_ratio", 100).end().arr("event_groups");
      struct Fail {
        int who;
        const char *stage, *reason;
        int times;
        double ago;
      };
      static const Fail fails[] = {{37, "ASSOCIATION", "ASSOCIATION_FAILURE", 5, 2590}, {38, "AUTHENTICATION", "WPA_AUTHENTICATION_FAILURE", 3, 15800}, {25, "ASSOCIATION", "ASSOCIATION_FAILURE", 2, 40100}, {40, "AUTHENTICATION", "WPA_AUTHENTICATION_FAILURE", 1, 22400}};
      for (const Fail& f : fails) {
        j.obj().s("failure_stage", f.stage).n("start_time", (u - f.ago) * 1000).obj("client").s("mac", macOf(f.who)).s("name", called(f.who)).end().arr("events");
        for (int i = 0; i < f.times; i++) j.obj().s("failure_reason", f.reason).s("ap_mac", kGear[kWho[f.who].at].mac).n("start_time", (u - f.ago - i * 20) * 1000).end();
        j.end().end();
      }
      return j.end().end().text();
    }
    if (p == "active-leases") return leaseRows(u);
    if (p == "routes") return routeRows();
    if (fc::startsWith(p, "system-log/admin-activity/")) return valuesOf(p.substr(26), u);
    if (fc::startsWith(p, "observability/")) {
      const std::vector<std::string> v = fc::split(p, '/');
      const int g = gearAt(v[2]), i = clientAt(v[2]);
      return v[1] == "ap" ? g >= HALL ? earsOf(g, u) : "" : i >= 0 && i < kCount ? pathOf(i, u) : "";
    }
    if (p == "network_status") return j.obj().s("health", "good").n("average_satisfaction", 96).end().text();
    if (p == "models") {
      j.obj().arr("model_list");
      for (int g = 0; g < GEAR; g++)
        if (g != LOFT) j.obj().s("model_name", kGear[g].code).s("model_fullName", kGear[g].full).end();
      return j.end().end().text();
    }
    if (p == "stat/sysinfo") return wrap([&](JsonOut& o) { o.obj().s("name", "Rivera house").s("hostname", "gateway").s("ubnt_device_type", kGear[GW].code).s("version", "11.2.48").s("console_display_version", "5.1.4").arr("ip_addrs").s({}, "192.168.1.1").end().end(); });
    if (p == "stat/spectrum-scan") return scanned(u);
    if (p == "get/setting/ips") return wrap([&](JsonOut& o) {
      o.obj().s("_id", "set-ips").s("ips_mode", "ips").arr("enabled_networks").s("", kNet[HOME]).s("", kNet[THINGS]).s("", kNet[GUESTS]).end().arr("enabled_categories");
      for (const char* c : {"botcc", "dos", "emerging-dns", "emerging-exploit", "emerging-malware", "emerging-scan", "emerging-sql", "emerging-telnet", "emerging-web_server", "emerging-worm", "malicious-hosts", "tor"}) o.s("", c);
      o.end().end();
    });
    if (p == "get/setting/ips_suppression") return wrap([&](JsonOut& o) {
      if (house && !house->spared.empty()) return void(o.raw("", house->spared));
      o.obj().s("_id", "set-spared").s("site_id", "site-1").arr("alerts").obj().n("id", 9000140).n("gid", 1).s("signature", "Outdated TLS version").s("category", "policy").s("type", "track").arr("tracking");
      o.obj().s("mode", "ip").s("value", ipOf(1)).s("direction", "src").end().end().end().end();
      o.arr("whitelist").obj().s("mode", "ip").s("value", "198.51.100.250").s("direction", "both").end().end().end();
    });
    return "";
  }
  std::mutex mu_;
  State state_;
};
}  // namespace

std::unique_ptr<Source> demoSource() { return std::make_unique<Demo>(); }

}  // namespace net
