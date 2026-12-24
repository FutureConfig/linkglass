// An invented house, answering the way a console does, so that the whole app can be tried, tested and shown
// without one. Everything goes through the same parser as real answers. Names, addresses and figures are made up;
// public addresses are from the ranges set aside for documentation.
#include "live.h"
#include "rules.h"

#include <array>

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
const char* kNet[] = {"net-home", "net-things", "net-cams", "net-guests"};
const char* kNetName[] = {"Home", "Things", "Cameras", "Guests"};
const int kVlan[] = {1, 20, 30, 40};
const char* kSubnet[] = {"192.168.1.1/24", "192.168.20.1/24", "192.168.30.1/24", "192.168.40.1/24"};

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
    {"Game console", RACK, 4, 0, 0, 0, 0, HOME, true, 1000, "Sony", "PlayStation 5", 6.2, 9},
    {"Media player", RACK, 5, 0, 0, 5.2, 0.1, THINGS, true, 1000, "Apple", "Apple TV 4K", 3.1, 300},
    {"STUDIO", RACK, 7, 0, 0, 3.2, 28.4, HOME, true, 1000, "Dell", "Windows PC", 22.5, 11},
    {"Studio iMac", RACK, 9, 0, 0, 18.6, 2.2, HOME, true, 1000, "Apple", "iMac", 9.6, 28},
    {"Porch camera", RACK, 11, 0, 0, 0, 6.2, CAMS, false, 1000, "Reolink", "RLC-810A", 66, 988},
    {"Driveway camera", RACK, 12, 0, 0, 0, 8.1, CAMS, false, 1000, "Reolink", "RLC-810A", 87, 988},
    {"Side gate camera", RACK, 13, 0, 0, 0, 5.7, CAMS, false, 1000, "Reolink", "RLC-520", 61, 988},
    {"Back door camera", RACK, 14, 0, 0, 0, 5.9, CAMS, false, 100, "Reolink", "RLC-520", 63, 0.6},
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

std::string macOf(int i) { return i < kCount ? fc::fmt("02:00:5e:20:00:%02x", i + 1) : fc::fmt("02:00:5e:20:00:f%d", i - kCount + 1); }
std::string idOf(int i) { return fc::fmt("cl-%d", i); }
int netOf(int i) { return i < kCount ? kWho[i].net : kGone[i - kCount].net; }
bool fixedIp(int i) { return i < 2; }
int placeOf(int i, double t) { return i == kSam && std::fmod(t, 600) > 430 ? LOFT : kWho[i].at; }  // somebody has to walk about

// ---- what was changed from the app -------------------------------------------------------------
/** The house as it was left. Every answer is made from a copy, so that nothing changes halfway through one. */
struct State {
  bool wifi[3] = {true, true, true};
  double wifiAt[3] = {};
  struct Marks {
    int on = -1, log = -1, report = -1;  // -1: as it came
    double reportAt = 0;
  };
  std::map<std::string, Marks> policies;  // by id
  struct Made {  // a policy made from the app
    struct End {
      int zone = 0;
      std::string what = "ANY";  // in the words of the console's own interface: "MAC", "IP", "WEB"
      std::vector<std::string> values;
      std::string ports;
    };
    std::string id, name, note, action, proto = "all", ip = "BOTH";
    End from, to;
    bool answers = false;
    Hours hours;
    double since = 0;
  };
  std::vector<Made> rules;
  int made = 0;                                 // how many there have been, for their ids
  std::vector<std::string> first;               // those moved before the others, by id
  struct Person {
    std::optional<std::string> name, fixed;  // set from the app, or as they came
    std::string ip;                          // from its last lease, if that isn't the one it had at first
    double fixedAt = 0;
    bool blocked = false;
    double since = 0, back = 0;  // when it was blocked, and when it is here again after that or after a reconnect
  };
  std::map<std::string, Person> people;         // clients, by MAC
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
  double begun = fc::unixNow();                 // when the house was opened
  double u = 0;                                 // the moment of the question
};
thread_local const State* house = nullptr;
/** When the house was opened. What had been going on for some time by then goes on from there. */
double opened(double unixTime) { return house ? std::min(house->begun, unixTime) : unixTime; }
constexpr double kRestart = 40, kCycle = 12;  // how long they take here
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
  return p && p->name ? *p->name : i < kCount ? kWho[i].name : kGone[i - kCount].name;
}
/** "Sam's iPhone" calls itself "sams-iphone". */
std::string hostOf(int i) {
  std::string s = fc::lower(i < kCount ? kWho[i].name : kGone[i - kCount].name);
  std::erase(s, '\''), std::replace(s.begin(), s.end(), ' ', '-');
  return s;
}
std::string called(int i) { return given(i).empty() ? hostOf(i) : given(i); }
std::string ipOf(int i) {
  if (const State::Person* p = changed(i)) {
    // A new fixed IP comes with the next lease: when it is back, or a little later by itself.
    if (p->fixed && !p->fixed->empty() && (house->u > p->fixedAt + 45 || (p->back > p->fixedAt && house->u >= p->back))) return *p->fixed;
    if (!p->ip.empty()) return p->ip;
  }
  return fc::fmt("192.168.%d.%d", netOf(i) == HOME ? 1 : kVlan[netOf(i)], fixedIp(i) ? 11 - i : i < kCount ? 100 + i * 37 % 127 : 140 + (i - kCount) * 9);
}
/** The fixed IP that is set for it, or nothing. */
std::string fixedOf(int i) {
  const State::Person* p = changed(i);
  return p && p->fixed ? *p->fixed : fixedIp(i) ? fc::fmt("192.168.1.%d", 11 - i) : "";
}
/** The settings that come along wherever a client is listed. */
void settings(JsonOut& j, int i) {
  const State::Person* p = changed(i);
  j.b("blocked", p && p->blocked).b("use_fixedip", !fixedOf(i).empty());
  if (!given(i).empty()) j.s("name", given(i));
  if (!fixedOf(i).empty()) j.s("fixed_ip", fixedOf(i));
  if (i == 1) j.b("local_dns_record_enabled", true).s("local_dns_record", "vault.home.arpa");
}
/** Whether an access point is scanning all of its bands, for which its Wi-Fi is off. `back`: until when it last did. */
bool listening(int g, double& back) {
  bool now = false;
  for (const State::Look& k : house->looks)
    if (k.gear == g && !k.band) now |= house->u > k.at + 2 && house->u < k.end(), back = std::max(back, k.end());
  return now;
}
int ssidOf(int i) { return kWho[i].net == HOME ? 0 : kWho[i].net == GUESTS ? 2 : 1; }
/** The same for a client. */
double seenAgain(int i, bool& off) {
  const Who& w = kWho[i];
  double back = house ? backAt(w.at, off) : 0;
  if (house && w.band) off |= !house->wifi[ssidOf(i)] || listening(w.at, back), back = std::max(back, house->wifiAt[ssidOf(i)]);
  else if (house)
    if (auto it = house->cycled.find({w.at, w.port}); it != house->cycled.end()) off |= house->u > it->second + 1 && house->u < it->second + kCycle, back = std::max(back, it->second + kCycle);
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
  return {w.down * (0.8 + 0.4 * wave(t / 1.7, 100 + i)), w.up * (0.8 + 0.4 * wave(t / 1.7, 300 + i))};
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

struct Radios {
  int ch2, ch5;
  double load2[4], load5[4];  // sending, receiving, everyone else, sent twice
};
const Radios kAir[3] = {{1, 36, {14, 9, 23, 4}, {11, 4, 6, 1}}, {11, 149, {7, 5, 19, 3}, {9, 5, 26, 6}}, {6, 52, {8, 14, 16, 11}, {4, 2, 5, 1}}};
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
void ports(JsonOut& j, int g, double t, double unixTime) {
  struct Kind {
    int first, last;
    const char* media;
    bool poe;
  };
  static const std::vector<Kind> kinds[] = {
      {{1, 8, "GE", false}, {9, 9, "GE", false}, {10, 11, "SFP+", false}},
      {{1, 28, "SFP+", false}, {29, 32, "SFP28", false}},
      {{1, 24, "GE", true}, {25, 26, "SFP+", false}},
      {{1, 8, "GE", true}, {9, 10, "SFP+", false}},
  };
  static const std::map<std::pair<int, int>, double> watts = {{{RACK, 2}, 10.4}, {{RACK, 11}, 6.2}, {{RACK, 12}, 5.8}, {{RACK, 13}, 6.4}, {{RACK, 14}, 5.9}, {{RACK, 16}, 4.2}, {{RACK, 18}, 3.9}, {{RACK, 24}, 9.1}, {{SHOP, 2}, 9.8}};
  const double told = toldAt(g, t);
  j.arr("port_table");
  for (const Kind& k : kinds[g])
    for (int n = k.first; n <= k.last; n++) {
      int who = -1, gear = -1, speed = 0;
      for (int i = 0; i < kCount; i++)
        if (kWho[i].at == g && kWho[i].port == n && present(i)) who = i, speed = kWho[i].mbps;
      for (int i = 0; i < GEAR; i++)
        if (kUp[i][0] == g && kUp[i][1] == n && !dark(i)) gear = i, speed = kUp[i][3];
      const bool uplink = kUp[g][2] == n;
      if (uplink) speed = kUp[g][3];
      Flow f = who >= 0 ? flowOf(who, told) : gear >= 0 || uplink ? gearFlow(uplink ? g : gear, told) : Flow();
      if (g == CORE && uplink) f = {lineDown(told), lineUp(told)};
      auto w = watts.find({g, n});
      if (house && house->cycled.count({g, n}) && house->u < house->cycled.at({g, n}) + 6) w = watts.end();
      const int net = who >= 0 ? kWho[who].net : HOME;
      const bool access = who >= 0 && g != CORE;
      j.obj().n("port_idx", n).s("name", fc::fmt("%s %d", k.media[0] == 'S' ? "SFP+" : "Port", n)).s("media", k.media).b("up", speed > 0).b("enable", true).n("speed", speed ? speed : 1000).b("full_duplex", true).b("is_uplink", uplink);
      j.b("port_poe", k.poe).b("poe_enable", w != watts.end()).s("poe_power", w == watts.end() ? "0.00" : fc::fmt("%.2f", w->second * (0.97 + 0.06 * wave(told / 20, n)))).s("poe_class", w == watts.end() ? "Unknown" : "Class 4");
      j.n("tx_bytes-r", (uplink ? f.u : f.d) * kMbps).n("rx_bytes-r", (uplink ? f.d : f.u) * kMbps);
      const double day = who >= 0 ? kWho[who].day * 1e9 * 12 : speed ? 3.1e12 : 0;
      j.n("tx_bytes", day * (uplink ? 0.2 : 0.8)).n("rx_bytes", day * (uplink ? 0.8 : 0.2)).n("rx_errors", g == RACK && n == 14 ? 212 : 0).n("tx_errors", 0).n("rx_dropped", g == RACK && n == 14 ? 31 : 0).n("tx_dropped", 0);
      j.n("link_down_count", g == RACK && n == 14 ? 7 : speed ? 1 : 0).n("mac_table_count", gear >= 0 ? 12 : uplink ? 31 : who >= 0 ? 1 : 0).s("native_networkconf_id", kNet[net]).s("tagged_vlan_mgmt", access ? "block_all" : "auto").s("forward", access ? "native" : "all");
      j.b("isolation", net == CAMS).s("stp_state", speed ? "forwarding" : "disabled").b("aggregated_by", false).b("sfp_found", k.media[0] == 'S' && speed > 0);
      if (k.media[0] == 'S' && speed) module(j, g, n, told);
      if (g == GW) j.s("network_name", n == 10 ? "wan" : n == 9 ? "wan2" : "lan");
      if (who >= 0) j.obj("last_connection").s("mac", macOf(who)).s("ip", ipOf(who)).b("connected", true).n("last_seen", std::floor(unixTime - (t - told))).end();
      else if (g == RACK && n == 1) j.obj("last_connection").s("mac", "02:00:5e:20:00:f3").s("ip", "192.168.1.158").b("connected", false).n("last_seen", std::floor(opened(unixTime) - kGone[2].hours * 3600)).end();
      j.end();
    }
  j.end();
}

void gear(JsonOut& j, int g, double unixTime) {
  const double t = clock(unixTime), told = toldAt(g, t), at = unixTime - (t - told);
  const Gear& d = kGear[g];
  bool off = false;
  const double back = backAt(g, off);
  j.obj().s("_id", fc::fmt("dev-%d", g)).s("external_id", fc::fmt("dev-ext-%d", g)).s("mac", d.mac).s("name", d.name).s("type", d.type).s("model", d.code).s("shortname", d.code).s("ip", d.ip).b("adopted", true).n("state", off ? 0 : 1).b("is_gateway", g == GW);
  j.s("version", g == GW ? "5.1.4.31210" : "7.3.112.16104").s("displayable_version", g == GW ? "5.1.4" : g >= HALL ? "8.0.33" : "7.3.112").b("upgradable", g == KIT);
  if (g == KIT) j.s("upgrade_to_firmware", "8.0.41");
  const double up = 41.25 * 86400 + unixTime - opened(unixTime);
  j.n("uptime", back ? std::max(1.0, unixTime - back) : g == LOFT ? up - 9 * 86400 : up).n("last_seen", std::floor(at)).n("connected_at", std::floor(unixTime - up)).n("num_sta", 0).n("satisfaction", g == KIT ? 86 : 97);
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
  const Flow f = gearFlow(g, told);
  j.obj("uplink").b("up", true).s("type", "wire").n("speed", kUp[g][3]).n("port_idx", kUp[g][2]).n("rx_bytes-r", f.d * kMbps).n("tx_bytes-r", f.u * kMbps);
  if (g == GW) j.s("name", "eth9");
  else j.s("uplink_mac", kGear[kUp[g][0]].mac).n("uplink_remote_port", kUp[g][1]);
  j.end();
  if (g <= SHOP) ports(j, g, t, unixTime);
  if (g == GW) {
    j.obj("wan1").b("up", true).b("is_uplink", true).s("ifname", "eth9").s("uplink_ifname", "eth9").n("port_idx", 10).n("speed", 10000).s("ip", d.ip).n("rx_bytes-r", f.d * kMbps).n("tx_bytes-r", f.u * kMbps).n("latency", 9).n("availability", 100).end();
    j.obj("last_wan_status").s("WAN", "online").end();
    j.obj("geo_info").obj("WAN").s("isp_name", "Example Fiber").end().end();
    j.obj("uptime_stats").obj("WAN").n("latency_average", 9).n("availability", 100).arr("monitors");
    static const char* targets[] = {"ping.example.net", "dns.example.net", "www.example.com"};
    for (int i = 0; i < 3; i++) j.obj().s("target", targets[i]).s("type", i == 1 ? "dns" : "icmp").n("latency_average", 8 + i * 2).n("availability", 100).end();
    j.end().end().end();
    j.arr("network_table");
    for (int k = 0; k < 4; k++) {
      Flow nf;
      int leases = 0;
      for (int i = 0; i < kCount; i++)
        if (kWho[i].net == k) leases += !fixedIp(i), nf += kWho[i].web ? flowOf(i, told) : Flow();
      j.obj().s("_id", kNet[k]).s("ip", fc::split(kSubnet[k], '/')[0]).n("active_dhcp_lease_count", leases + (k == HOME ? 2 : 0)).n("tx_bytes-r", nf.d * kMbps).n("rx_bytes-r", nf.u * kMbps).end();
    }
    j.end();
  }
  if (g >= HALL) {
    const Radios& a = kAir[g - HALL];
    int on2 = 0, on5 = 0;
    for (int i = 0; i < kCount; i++)
      if (placeOf(i, t) == g && present(i)) (kWho[i].band == 5 ? on5 : on2)++;
    j.arr("radio_table");
    j.obj().s("radio", "ng").s("name", "wifi0").n("channel", a.ch2).n("ht", 20).n("nss", g == KIT ? 4 : 2).b("is_11ax", g != KIT).b("is_11ac", true).s("tx_power_mode", "auto").end();
    j.obj().s("radio", "na").s("name", "wifi1").n("channel", a.ch5).n("ht", 80).n("nss", 4).b("is_11ax", g != KIT).b("is_11ac", true).s("tx_power_mode", "auto").end();
    j.end().arr("radio_table_stats");
    for (int b = 0; b < 2; b++) {
      const double* l = b ? a.load5 : a.load2;
      const auto [s, r, o] = airOf(g, b != 0, told);
      j.obj().s("radio", b ? "na" : "ng").s("name", b ? "wifi1" : "wifi0").n("channel", b ? a.ch5 : a.ch2).n("bw", b ? 80 : 20).n("tx_power", b ? 23 : 15).n("num_sta", b ? on5 : on2).n("cu_total", s + r + o).n("cu_self_tx", s).n("cu_self_rx", r).n("tx_retries_pct", l[3]).n("satisfaction", b ? 98 : 91).end();
    }
    j.end().n("wifi_caps2", g == KIT ? 48 : 5246704).arr("scan_radio_table").end().arr("vap_table");
    static const char* names[] = {"Rivera", "Rivera Things", "Rivera Guest"};
    for (int s = 0; s < 3; s++)
      for (int b = 0; b < (s == 1 ? 1 : 2); b++) j.obj().s("essid", names[s]).s("wlanconf_id", fc::fmt("wlan-%d", s)).s("bssid", fc::fmt("02:00:5e:30:%02x:%02x", g, s * 2 + b)).s("radio", b ? "na" : "ng").n("channel", b ? a.ch5 : a.ch2).n("num_sta", 0).b("up", true).end();
    j.end();
  }
  j.end();
}

void clientRow(JsonOut& j, int i, double unixTime) {
  const Who& w = kWho[i];
  const double t = clock(unixTime);
  const int at = placeOf(i, t);
  const Flow f = flowOf(i, std::floor(t));
  bool off = false;
  const double back = seenAgain(i, off);
  if (off) return;
  j.obj().s("_id", idOf(i)).s("mac", macOf(i)).s("hostname", hostOf(i)).s("oui", w.maker).s("ip", ipOf(i)).s("network_id", kNet[w.net]).s("network", kNetName[w.net]).n("vlan", kVlan[w.net]).n("gw_vlan", kVlan[w.net]).b("is_wired", !w.band);
  j.n("first_seen", opened(unixTime) - 86400.0 * (i == kCount - 1 ? 0.26 : 200 + i * 9)).n("last_seen", std::floor(unixTime) - 1).n("uptime", back ? std::max(1.0, unixTime - back) : w.hours * 3600 + unixTime - opened(unixTime)).n("satisfaction", w.dbm < -75 ? 62 : 98);
  settings(j, i);
  const double day = w.day * 1e9;
  if (!w.band) {
    j.s("sw_mac", kGear[at].mac).n("sw_port", w.port).n("wired_rate_mbps", w.mbps).n("wired-tx_bytes-r", f.d * kMbps).n("wired-rx_bytes-r", f.u * kMbps).n("wired-tx_bytes", day * 0.8).n("wired-rx_bytes", day * 0.2);
  } else {
    const bool five = w.band == 5;
    const Radios& a = kAir[at - HALL];
    const double sig = w.dbm + (at == w.at ? 0 : -5) + std::round(2.4 * (wave(t / 7, i) - 0.5));
    const double rate = five ? 1201 * std::clamp((sig + 92) / 40, 0.2, 1.0) : 287 * std::clamp((sig + 94) / 40, 0.06, 1.0);
    j.s("ap_mac", kGear[at].mac).s("essid", w.net == HOME ? "Rivera" : "Rivera Things").s("radio", five ? "na" : "ng").s("radio_proto", at == KIT ? (five ? "ac" : "ng") : "ax").n("channel", five ? a.ch5 : a.ch2).n("channel_width", five ? 80 : 20).n("nss", 2);
    j.n("signal", sig).n("noise", five ? -96 : -91).n("tx_rate", std::round(rate) * 1000).n("rx_rate", std::round(rate * 0.8) * 1000).n("wifi_tx_retries_percentage", w.dbm < -80 ? 22 : w.dbm < -70 ? 12 : 3).n("roam_count", i == kSam ? 14 : 0);
    j.n("tx_bytes-r", f.d * kMbps).n("rx_bytes-r", f.u * kMbps).n("tx_bytes", day * 0.7).n("rx_bytes", day * 0.3);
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
constexpr int kTablets = 7;
/** When a rule applies. */
Hours hoursOf(int rule) { return rule == kTablets ? Hours{127, 21 * 60, 7 * 60} : Hours{}; }

/** One end of a policy, as the console's own interface writes it. */
void endRow(JsonOut& j, const char* key, const State::Made::End& e) {
  static const std::map<std::string, const char*> lists = {{"MAC", "macs"}, {"CLIENT", "client_macs"}, {"IP", "ips"}, {"NETWORK", "network_ids"}, {"WEB", "web_domains"}, {"APP", "app_ids"}, {"REGION", "regions"}};
  const bool elsewhere = e.what == "LIST";  // addresses that are kept in a list of their own
  j.obj(key).s("zone_id", zoneId(e.zone)).s("matching_target", elsewhere ? "IP" : e.what).s("matching_target_type", elsewhere ? "OBJECT" : e.what == "ANY" ? "ANY" : "SPECIFIC");
  if (const auto it = lists.find(e.what); it != lists.end()) {
    j.arr(it->second);
    for (const std::string& v : e.values) e.what == "APP" ? j.raw("", v) : j.s("", v);
    j.end();
  }
  j.s("port_matching_type", e.ports.empty() ? "ANY" : "SPECIFIC");
  if (!e.ports.empty()) j.s("port", e.ports);
  j.end();
}
void hoursRow(JsonOut& j, const Hours& h) {
  static const char* const days[] = {"mon", "tue", "wed", "thu", "fri", "sat", "sun"};
  j.obj("schedule").s("mode", h.always() ? "ALWAYS" : h.days == 127 ? "EVERY_DAY" : "EVERY_WEEK");
  if (h.days != 127) {
    j.arr("repeat_on_days");
    for (int i = 0; i < 7; i++)
      if (h.days >> i & 1) j.s("", days[i]);
    j.end().b("time_all_day", h.from == h.until);
  }
  if (h.from != h.until) j.s("time_range_start", fc::fmt("%02d:%02d", h.from / 60, h.from % 60)).s("time_range_end", fc::fmt("%02d:%02d", h.until / 60, h.until % 60));
  j.end();
}

void policyRows(JsonOut& j, double unixTime) {
  int at = 10000;
  auto head = [&](const std::string& id, const std::string& name, const std::string& action, const std::string& proto, int index, bool builtin, const char* states, bool reports, const Hours& hours, const State::Made* own) {
    const State::Marks m = house && house->policies.count(id) ? house->policies.at(id) : State::Marks{};
    j.obj().s("_id", id).s("origin_id", "o-" + id).s("name", name).s("action", action).s("protocol", proto).s("ip_version", own ? own->ip : "BOTH").b("enabled", m.on != 0).b("predefined", builtin).n("index", index).s("connection_state_type", states);
    if (std::string_view(states) == "CUSTOM") j.arr("connection_states").s("", "NEW").s("", "INVALID").end();
    j.b("create_allow_respond", own && own->answers).b("logging", m.log > 0).b("report_flow", m.report < 0 ? reports : m.report > 0).b("report_flow_supported", std::string_view(states) != "RESPOND_ONLY");
    if (own && !own->note.empty()) j.s("description", own->note);
    hoursRow(j, hours);
  };
  auto made = [&](const State::Made& r, int index) {
    head(r.id, r.name, r.action, r.proto, index, false, "ALL", true, r.hours, &r);
    endRow(j, "source", r.from), endRow(j, "destination", r.to);
    j.n("hits", std::floor((unixTime - r.since) / 9)).n("last_hit", unixTime * 1000).end();
  };
  std::vector<std::string> front;  // whatever was moved to the top last comes first
  for (size_t i = house ? house->first.size() : 0; i-- > 0;)
    for (const State::Made& r : house->rules)
      if (r.id == house->first[i] && std::find(front.begin(), front.end(), r.id) == front.end()) front.push_back(r.id), made(r, 9000 + static_cast<int>(front.size()));
  for (const Rule& r : kRules) {
    const int i = static_cast<int>(&r - kRules), index = at++;
    head(fc::fmt("pol-%d-%d", index, at), r.name, r.action, r.proto, index, false, std::string_view(r.action) == "BLOCK" && !*r.ports && !*r.who ? "CUSTOM" : "ALL", !quiet(i), hoursOf(i), nullptr);  // answers to what the other side began still get through
    State::Made::End from{r.from}, to{r.to, *r.ip ? "IP" : "ANY", {}, r.ports};
    if (*r.ip) to.values = {r.ip};
    const std::string who = r.who;
    if (who == "list") from.what = "LIST";
    else if (who.find('/') != std::string::npos) from.what = "IP", from.values = {who};
    else if (!who.empty()) {
      from.what = "CLIENT";
      for (const std::string& k : fc::split(who, ',')) from.values.push_back(macOf(atoi(k.c_str())));
    }
    endRow(j, "source", from), endRow(j, "destination", to);
    j.n("hits", r.hits).n("last_hit", (unixTime - 40 - r.hits % 900) * 1000).end();
  }
  if (house)
    for (const State::Made& r : house->rules)
      if (std::find(front.begin(), front.end(), r.id) == front.end()) made(r, at++);
  at = 30000;
  for (int f = 0; f < 6; f++)
    for (int k = 0; k < 6; k++) {
      const char c = kReach[f][k];
      if (c == '-') continue;
      auto builtin = [&](const char* name, bool open, int index, const char* states) {
        head(fc::fmt("pol-%d-%d", index, at), name, open ? "ALLOW" : "BLOCK", "all", index, true, states, open, {}, nullptr);
        endRow(j, "source", {f}), endRow(j, "destination", {k});
        const int hits = open ? 0 : f == 2 && k == 3 ? 118 : f == 3 && k == 2 ? 64 : 0;
        if (hits) j.n("hits", hits).n("last_hit", (unixTime - 2000 - hits) * 1000);
        j.end();
      };
      const int index = at++;
      builtin("Allow Return Traffic", true, index, "RESPOND_ONLY");
      const bool open = c == 'A' || k == 0;
      builtin(open ? "Allow All Traffic" : "Block All Traffic", open, 2147450000 + at, "ALL");
    }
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
bool person(int i) { return &mixOf(i) != &mixOf(12) && std::string_view(kWho[i].maker) != "Sonos"; }  // used by somebody, so not at night
/** Bytes a client exchanged with the internet in one hour. */
double hourly(int i, double hour, int clockHour) {
  const Who& w = kWho[i];
  const double day = std::floor(hour / 24), h = clockHour + 0.5;
  const double busy = !person(i) ? 1 : 0.06 + 2.3 * std::exp(-std::pow((h - 20.5) / 3.4, 2)) + 0.9 * std::exp(-std::pow((h - 8) / 2.1, 2)) + 0.35 * std::exp(-std::pow((h - 14) / 3.5, 2));
  return w.day * 1e9 / 24 * (w.web ? 1 : 0.0006) * busy * (0.35 + 1.3 * hash(hour * 1.37 + i * 17)) * (0.45 + 1.1 * hash(day * 3.1 + i * 7));
}
constexpr double kKept = 88 * 86400.0;
/** What each client used between two moments. */
std::vector<double> usedBetween(double from, double to, double u) {
  std::vector<double> v(kCount);
  from = std::max(from, u - kKept), to = std::min(to, u);
  for (double h = std::floor(from / 3600); h * 3600 < to; h++) {
    const double part = (std::min(to, (h + 1) * 3600) - std::max(from, h * 3600)) / 3600;
    const int clockHour = fc::wallOf(h * 3600 + 1).hour;
    for (int i = 0; i < kCount; i++) v[i] += part * hourly(i, h, clockHour);
  }
  return v;
}
double downPart(int i) { return i == kAtlas ? 0.93 : kWho[i].web && kWho[i].down + kWho[i].up > 0.2 ? std::clamp(kWho[i].down / (kWho[i].down + kWho[i].up), 0.08, 0.96) : person(i) ? 0.9 : 0.3; }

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

/** Ids of the policies in the order policyRows writes them. */
std::string ruleId(int i) { return fc::fmt("pol-%d-%d", 10000 + i, 10001 + i); }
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
bool within(const Hours& h, double t) {
  const fc::Wall w = fc::wallOf(t);
  const int m = w.hour * 60 + w.minute, today = (w.weekday + 6) % 7;
  auto on = [&](int day) { return h.days >> ((day + 7) % 7) & 1; };
  if (h.from == h.until) return on(today);
  if (h.from < h.until) return on(today) && m >= h.from && m < h.until;
  return (on(today) && m >= h.from) || (on(today - 1) && m < h.until);
}
/** Whether a policy made from the app is about a flow. */
bool about(const State::Made& r, const Seen& f) {
  auto end = [&](const State::Made::End& e, bool source) {
    const int who = source ? f.from : f.to;
    auto any = [&](auto&& is) { return std::any_of(e.values.begin(), e.values.end(), is); };
    if (e.zone != (source ? f.zoneFrom : f.zoneTo) || !portIn(e.ports, source ? f.ownPort : f.port)) return false;
    if (e.what == "MAC") return who >= 0 && any([&](const std::string& v) { return v == macOf(who); });
    if (e.what == "IP") return covers(e.values, awayIp(f, source));
    if (e.what == "NETWORK") return who >= 0 && any([&](const std::string& v) { return v == kNet[netOf(who)]; });
    if (e.what == "WEB") return any([&](const std::string& v) { return f.domain == v || (f.domain.size() > v.size() && f.domain.compare(f.domain.size() - v.size() - 1, std::string::npos, "." + v) == 0); });
    if (e.what == "APP") return f.app >= 0 && any([&](const std::string& v) { return v == std::to_string(kApps[f.app].cat * 65536 + kApps[f.app].id); });
    if (e.what == "REGION") return any([&](const std::string& v) { return v == f.region; });
    return true;
  };
  const std::string proto = fc::lower(f.proto);
  return f.t > r.since && (r.proto == "all" || r.proto == proto || r.proto == "tcp_udp") && r.ip != "IPV6" && within(r.hours, f.t) && end(r.from, true) && end(r.to, false);
}
/** The one of them that decides about a flow, or null. */
const State::Made* deciding(const Seen& f) {
  const State::Made* found = nullptr;
  ptrdiff_t best = -1;  // whatever was moved to the top last comes first
  for (const State::Made& r : house->rules) {
    if (const auto m = house->policies.find(r.id); (m != house->policies.end() && !m->second.on) || !about(r, f)) continue;
    ptrdiff_t place = -1;
    for (size_t i = 0; i < house->first.size(); i++)
      if (house->first[i] == r.id) place = static_cast<ptrdiff_t>(i);
    if (place >= 0 ? place > best : !found && f.rule < 0) found = &r, best = place;
  }
  return found;
}
/** Whether the console lists it: not if the policy that decided keeps quiet about what it does. */
bool listed(const Seen& f) {
  const bool came = f.rule < 0 ? !(f.blocked && f.kind == "PREDEFINED_FIREWALL_RULE") : !quiet(f.rule);
  if (!house || f.policyId.empty()) return came;
  const auto m = house->policies.find(f.policyId);
  return m == house->policies.end() || m->second.report < 0 || f.t < m->second.reportAt ? came : m->second.report > 0;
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
    f.zoneFrom = kWho[f.from].net + 1, f.zoneTo = 0;
    size(downPart(f.from));
    if (f.from == 25) by(11);
    else if ((f.from == 28 || f.from == 35) && within(hoursOf(kTablets), f.t)) by(kTablets);
    else if (kWho[f.from].net == THINGS) by(f.from == 3 || f.from == 5 || f.from == 30 || f.from == 34 ? 10 : 12);
    else if (f.port == 53) by(6);
    else builtin(true);
  } else if (what < 0.86) {  // inside the house
    static const std::array<int, 4> ways[] = {{8, 1, 445, 18}, {9, 1, 445, 18}, {10, 1, 445, 18}, {11, 1, 445, 18}, {3, 1, 8096, 13}, {30, 1, 445, 14}, {2, 1, 445, -1}, {0, 1, 2049, -1}, {7, 1, 445, -1}, {29, 32, 631, -1}, {2, 9, 554, 9}, {25, 2, 445, 15}, {24, 9, 80, -1}};
    const auto& w = ways[static_cast<int>(h(6) * std::size(ways))];
    f.from = w[0], f.to = w[1], f.port = w[2], f.zoneFrom = kWho[f.from].net + 1, f.zoneTo = kWho[f.to].net + 1;
    size(0.3);
    if (w[3] < 0) builtin(kReach[f.zoneFrom][f.zoneTo] == 'A');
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
  } else {  // a thing that may not
    static const int kept[] = {8, 9, 10, 25};
    f.from = kept[static_cast<int>(h(6) * std::size(kept))], f.zoneFrom = kWho[f.from].net + 1, f.app = OTHER;
    f.domain = "device.example.net", f.region = "DE", f.port = 8883, f.away = "198.51.100.147";
    by(f.from == 25 ? 11 : 17);
  }
  if (const State::Made* r = house && f.type == "FIREWALL" ? deciding(f) : nullptr) {
    f.policyId = r->id, f.policy = r->name, f.kind = "FIREWALL_POLICY", f.blocked = r->action != "ALLOW", f.rule = -1;
    if (f.down + f.up == 0) size(0.4);
  }
  if (f.blocked) f.down = f.up = f.sec = 0;
  return f;
}
const char* const kRisks[] = {"low", "medium", "high"};
void sideRow(JsonOut& j, const char* key, const Seen& f, bool source) {
  const int who = source ? f.from : f.to, zone = source ? f.zoneFrom : f.zoneTo;
  j.obj(key);
  if (who >= 0) j.s("mac", macOf(who)).s("client_name", called(who)).s("client_oui", kWho[who].maker).s("ip", ipOf(who)).s("network_id", kNet[kWho[who].net]).s("network_name", kNetName[kWho[who].net]);
  else if (zone == 5) j.s("mac", kGear[GW].mac).s("device_name", kGear[GW].name).s("ip", "192.0.2.61");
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

// ---- UniFi's official API, as far as changes need it ----------------------------------------------
int endNumber(const std::string& s) { return atoi(s.c_str() + s.rfind('-') + 1); }
/** The firewall policies as the official API shows them. */
void officialPolicies(double u, const std::function<void(fc::Json, const std::string& id)>& each) {
  JsonOut o;
  o.arr();
  policyRows(o, u);
  const fc::JsonDoc d(o.end().text());
  for (fc::Json p : d.root()) each(p, "of-" + p["_id"].str());
}
void officialPolicy(JsonOut& j, fc::Json p, const std::string& id) {
  auto side = [&](const char* key) { j.obj(key).s("zoneId", "zone-ext-" + std::to_string(endNumber(p[key]["zone_id"].str()))).end(); };
  j.obj().s("id", id).b("enabled", p["enabled"].flag()).s("name", p["name"].str()).n("index", p["index"].i()).obj("action").s("type", p["action"].str()).end();
  side("source"), side("destination");
  j.obj("ipProtocolScope").s("ipVersion", "IPV4_AND_IPV6").end().b("loggingEnabled", p["logging"].flag()).b("reportFlowEnabled", p["report_flow"].flag());
  j.obj("metadata").s("origin", p["predefined"].flag() ? "SYSTEM_DEFINED" : "USER_DEFINED").b("configurable", true).end().end();
}
/** A new policy in the official API's words, taken in the way a console does. Returns why it wouldn't be, or null. */
const char* madeFrom(fc::Json b, State::Made& k) {
  auto end = [](fc::Json j, State::Made::End& e) -> const char* {
    if (!fc::startsWith(j["zoneId"].str(), "zone-ext-")) return "Unknown zone";
    e.zone = endNumber(j["zoneId"].str());
    const fc::Json f = j["trafficFilter"];
    if (!f) return nullptr;
    static const struct {
      const char *type, *what, *filter, *list;
    } kinds[] = {{"MAC_ADDRESS", "MAC", "macAddressFilter", "macAddresses"}, {"IP_ADDRESS", "IP", "ipAddressFilter", "items"}, {"NETWORK", "NETWORK", "networkFilter", "networkIds"}, {"DOMAIN", "WEB", "domainFilter", "domains"},
                 {"APPLICATION", "APP", "applicationFilter", "applicationIds"}, {"REGION", "REGION", "regionFilter", "regions"}, {"PORT", "ANY", "", ""}};
    const auto* kind = std::find_if(std::begin(kinds), std::end(kinds), [&](auto& x) { return f["type"].view() == x.type; });
    if (kind == std::end(kinds)) return "Unknown traffic filter";
    e.what = kind->what;
    const fc::Json in = f[kind->filter], ports = f["portFilter"];
    if ((e.what == "IP" || e.what == "NETWORK") && !in["matchOpposite"]) return "matchOpposite is required";
    for (fc::Json x : in[kind->list]) {
      const std::string v = x.isObj() ? x["value"].str() : x.str();
      if (e.what == "NETWORK" && !fc::startsWith(v, "net-ext-")) return "Unknown network";
      e.values.push_back(e.what == "NETWORK" ? kNet[std::clamp(endNumber(v), 0, 3)] : v);
    }
    if (e.what != "ANY" && e.values.empty()) return "The filter is empty";
    if (e.what == "ANY" && !ports) return "The filter is empty";
    if (ports && (!ports["matchOpposite"] || ports["type"].view() != "PORTS" || !ports["items"].size())) return "The port filter is incomplete";
    std::vector<std::string> list;
    for (fc::Json x : ports["items"]) list.push_back(x["value"].str());
    e.ports = fc::join(list, ",");
    return nullptr;
  };
  k.name = b["name"].str(), k.note = b["description"].str(), k.action = b["action"]["type"].str();
  if (k.name.empty() || !b["enabled"] || !b["loggingEnabled"]) return "A required field is missing";
  for (const char* no : {end(b["source"], k.from), end(b["destination"], k.to)})
    if (no) return no;
  if (k.to.what == "MAC") return "A destination can't be a MAC address";
  const fc::Json answers = b["action"]["allowReturnTraffic"], scope = b["ipProtocolScope"], proto = scope["protocolFilter"], when = b["schedule"];
  if ((k.action != "ALLOW" && k.action != "BLOCK" && k.action != "REJECT") || (k.action == "ALLOW") != static_cast<bool>(answers)) return "The action is incomplete";
  k.answers = answers.flag();
  if (k.answers && (!k.from.zone || !k.to.zone)) return "Return traffic can't be allowed between these zones";
  const std::string ip = scope["ipVersion"].str();
  if (ip != "IPV4" && ip != "IPV6" && ip != "IPV4_AND_IPV6") return "Unknown IP version";
  k.ip = ip.size() == 4 ? ip : "BOTH";
  if (proto) k.proto = fc::lower(proto["type"].view() == "PRESET" ? proto["preset"]["name"].str() : proto["matchOpposite"] ? proto["protocol"]["name"].str() : "");
  if (k.proto.empty() || (k.proto == "icmp" && ip != "IPV4") || (k.proto == "icmpv6" && ip != "IPV6")) return "The protocol doesn't fit";
  if (!when) return nullptr;
  static const char* const days[] = {"MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY", "SUNDAY"};
  const auto minutes = [&](const char* key) {
    const std::string t = when["timeFilter"][key].str("00:00");
    return atoi(t.c_str()) * 60 + atoi(t.c_str() + 3);
  };
  k.hours.from = minutes("startTime"), k.hours.until = minutes("stopTime");
  if (when["mode"].view() == "EVERY_DAY") return when["timeFilter"] ? nullptr : "The schedule has no times";
  if (when["mode"].view() != "EVERY_WEEK" || !when["repeatOnDays"].size()) return "The schedule is incomplete";
  k.hours.days = 0;
  for (fc::Json d : when["repeatOnDays"])
    for (int i = 0; i < 7; i++) k.hours.days |= static_cast<uint8_t>((d.view() == days[i]) << i);
  return nullptr;
}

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

  fc::HttpReply get(const std::string& path, int) override {
    const At now(*this);
    fc::HttpReply r;
    r.ms = 7 + 5 * hash(fc::nowSec());
    if (dark(GW)) return r;  // the console is the gateway
    const size_t in = path.find("/default/"), official = path.find("/integration/v1/");
    const std::string p = path.substr(in == std::string::npos ? official + 16 : in + 9), what = p.substr(0, p.find('?'));
    if (in == std::string::npos) r.body = answerOfficial(p, now.state.u);
    else if (what == "stat/rogueap") r.body = nearby(now.state.u, param(p, "start"));
    else if (what == "traffic" || fc::startsWith(what, "traffic/")) r.body = trafficAnswer(what.size() > 8 ? what.substr(8) : "", param(p, "start") / 1000, param(p, "end") / 1000, now.state.u);
    else if (what == "traffic-flow-latest-statistics") r.body = flowStats(p.substr(p.find("period=") + 7, p.find('&') - p.find("period=") - 7), static_cast<size_t>(std::max(10.0, param(p, "top"))), now.state.u);
    else r.body = answer(what, now.state.u);
    r.status = r.body.empty() ? 404 : 200;
    return r;
  }
  fc::HttpReply ask(const std::string& path, const std::string& body, int) override {
    const At now(*this);
    fc::HttpReply r;
    if (dark(GW)) return r;
    if (path.size() > 14 && path.compare(path.size() - 14, 14, "/traffic-flows") == 0) r.body = flowsAnswer(body, now.state.u), r.status = 200;
    else r.status = 404;
    return r;
  }
  fc::HttpReply send(fc::HttpsWriter::Method m, const std::string& path, const std::string& body) override {
    const At now(*this);
    fc::HttpReply r;
    if (dark(GW)) return r;
    r.sent = true;
    const size_t own = path.find("/api/s/default/");
    const fc::JsonDoc d(body);
    if (own == std::string::npos) r.status = change(m, path.substr(path.find("/sites/site-1/") + 14), d.root(), now.state.u, r.body);
    else r.status = changeOther(m, path.substr(own + 15), d.root(), now.state.u, r.body);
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
    const std::string back = macOf(11), sam = macOf(kSam), atlas = macOf(kAtlas), garden = macOf(37), game = macOf(4), wx = macOf(kCount - 1), headset = macOf(31);
    const Old old[] = {
        {29.0 * 3600, Happening::Software, 0, kGear[LOFT].mac, "Loft was updated to 8.0.33"},
        {28.9 * 3600, Happening::Gear, 3, kGear[LOFT].mac, "Loft is back online after 1 min 40 s"},
        {22370, Happening::Fresh, 1, wx.c_str(), "New client on Things: Weather station"},
        {14100, Happening::Leave, 0, game.c_str(), "Game console disconnected after 2 h 31 min"},
        {9420, Happening::Line, 2, "", "Internet went down"},
        {9308, Happening::Line, 3, "", "Internet is back up after 1 min 52 s"},
        {7900, Happening::Join, 0, game.c_str(), "Game console connected to Study rack, port 4 at 1 Gbps"},
        {4680, Happening::Join, 0, headset.c_str(), "Headset connected to Rivera on Loft"},
        {2580, Happening::Join, 0, garden.c_str(), "Garden camera connected to Rivera Things on Kitchen"},
        {1620, Happening::Speed, 1, kGear[RACK].mac, "Study rack, port 14: link speed dropped from 1 Gbps to 100 Mbps", 14, 1000},
        {1600, Happening::Join, 0, back.c_str(), "Back door camera connected to Study rack, port 14 at 100 Mbps"},
        {720, Happening::Join, 0, atlas.c_str(), "ATLAS connected to Core, port 7 at 10 Gbps"},
        {95, Happening::Move, 0, sam.c_str(), "Sam's iPhone roamed from Loft to Hallway"},
    };
    for (const Old& o : old) h.log.push_back({now - o.ago, o.kind, o.weight, o.mac, o.text, o.port, o.was});
    h.cables[{kGear[RACK].mac, 14}] = {back, 1000, now - 1650, 100, now - 1620, true};
    // The days before: people coming home, moving about and going to bed.
    static const int roamers[] = {20, 21, 22, 25, 28, 29, 31};
    for (int day = 1; day <= 6; day++)
      for (int who : roamers) {
        const double base = now - day * 86400.0 - 4 * 3600 * hash(day * 31 + who), stay = std::floor((2.2 + 9 * hash(day * 17 + who * 2)) * 60) * 60;
        const std::string mac = macOf(who), name = kWho[who].name, ssid = kWho[who].net == HOME ? "Rivera" : "Rivera Things";
        const int steps = 1 + static_cast<int>(4 * hash(day * 7 + who * 3));
        int ap = HALL + static_cast<int>(3 * hash(day + who * 5)) % 3;
        h.log.push_back({base - stay, Happening::Join, 0, mac, name + " connected to " + ssid + " on " + kGear[ap].name});
        for (int s = 0; s < steps; s++) {
          const int next = HALL + (ap - HALL + 1 + (hash(day * 11 + s * 5 + who) > 0.5)) % 3;
          h.log.push_back({base - stay * (0.92 - 0.2 * s) + 900 * hash(s + who * day), Happening::Move, 0, mac, name + " roamed from " + kGear[ap].name + " to " + kGear[next].name});
          ap = next;
        }
        h.log.push_back({base, Happening::Leave, 0, mac, name + " disconnected after " + fc::spanOf(stay)});
      }
    h.hood.since = now - 380 * 86400, h.hood.read = now - 600;
    for (size_t k = 0; k < std::size(kNear); k++) {
      const double first = now - kNear[k].first * 86400;
      h.hood.all[nearMac(k)] = {std::max(first, h.hood.since), first > h.hood.since ? first - 900 : 0, now - kNear[k].seen * 3600, kNear[k].known};
    }
    h.log.push_back({now - 3.4 * 86400, Happening::Line, 2, "", "Internet went down"});
    h.log.push_back({now - 3.4 * 86400 + 41, Happening::Line, 3, "", "Internet is back up after 41 s"});
    h.log.push_back({now - 5.2 * 86400, Happening::Software, 0, kGear[RACK].mac, "Study rack was updated to 7.3.112"});
    std::stable_sort(h.log.begin(), h.log.end(), [](const Happening& a, const Happening& b) { return a.t < b.t; });
  }

 private:
  static double param(const std::string& path, const char* name) {
    const size_t at = path.find(std::string(name) + "=");
    return at == std::string::npos ? 0 : atof(path.c_str() + at + strlen(name) + 1);
  }
  static std::string answerOfficial(const std::string& whole, double u) {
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
      return g < 0 || g >= GEAR ? "" : j.obj().s("id", fc::fmt("dev-ext-%d", g)).s("macAddress", kGear[g].mac).s("name", kGear[g].name).end().text();
    }
    if (q == "firewall/policies/ordering") {
      auto zone = [&](const char* name) {
        const size_t at = whole.find(name);
        return zoneId(at == std::string::npos ? 0 : endNumber(whole.substr(at, whole.find('&', at) - at)));
      };
      const std::string from = zone("sourceFirewallZoneId="), to = zone("destinationFirewallZoneId=");
      j.obj().obj("orderedFirewallPolicyIds").arr("beforeSystemDefined");
      officialPolicies(u, [&](fc::Json f, const std::string& id) {
        if (!f["predefined"].flag() && f["source"]["zone_id"].view() == from && f["destination"]["zone_id"].view() == to) j.s("", id);
      });
      return j.end().arr("afterSystemDefined").end().end().end().text();
    }
    if (q == "firewall/policies" || fc::startsWith(q, "firewall/policies/")) {
      std::vector<std::string> rows;
      std::string one;
      officialPolicies(u, [&](fc::Json f, const std::string& id) {
        JsonOut o;
        officialPolicy(o, f, id);
        rows.push_back(o.text());
        if (q == "firewall/policies/" + id) one = o.text();
      });
      return q == "firewall/policies" ? page(rows.size(), 50, [&](size_t i) { j.raw("", rows[i]); }) : one;
    }
    return "";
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
    if (v.size() < 2 || v[1] != "policies") return 404;
    if (m == W::Post && v.size() == 2) {
      State::Made k;
      if (const char* no = madeFrom(b, k)) return say = JsonOut().obj().n("statusCode", 400).s("message", no).end().text(), 400;
      k.id = "pol-own-" + std::to_string(++state_.made), k.since = u;
      say = JsonOut().obj().s("id", "of-" + k.id).end().text();
      return state_.rules.push_back(k), 200;
    }
    if (m == W::Put && v.back() == "ordering") {
      const std::string id = b["orderedFirewallPolicyIds"]["beforeSystemDefined"][size_t{0}].str();
      return id.size() > 3 ? state_.first.push_back(id.substr(3)), 200 : 400;
    }
    const std::string id = v.back().size() > 3 ? v.back().substr(3) : "";
    if (m == W::Delete) return std::erase_if(state_.rules, [&](const State::Made& x) { return x.id == id; }) ? 200 : 404;
    State::Marks& k = state_.policies[id];
    if (m == W::Put && b["name"].size() == 0 && !b["name"].view().empty() && !b["id"]) return k.on = b["enabled"].flag(), 200;
    if (m == W::Patch && b["loggingEnabled"]) return k.log = b["loggingEnabled"].flag(), 200;
    if (m == W::Patch && b["reportFlowEnabled"]) return k.report = b["reportFlowEnabled"].flag(), k.reportAt = u, 200;
    return 400;
  }
  /** The same for a client or a Wi-Fi network, through the API that isn't documented. That one gives a code when it refuses. */
  int changeOther(fc::HttpsWriter::Method m, const std::string& p, fc::Json b, double u, std::string& say) {
    using W = fc::HttpsWriter;
    auto no = [&](const char* code) {
      say = JsonOut().obj().obj("meta").s("rc", "error").s("msg", std::string("api.err.") + code).end().arr("data").end().end().text();
      return 400;
    };
    if (m == W::Put && fc::startsWith(p, "rest/wlanconf/")) {
      const int s = endNumber(p);
      if (s < 0 || s > 2 || !b["enabled"]) return no("InvalidPayload");
      std::lock_guard<std::mutex> lk(mu_);
      if (b["enabled"].flag() && !state_.wifi[s]) state_.wifiAt[s] = u;
      return state_.wifi[s] = b["enabled"].flag(), say = wrap([](JsonOut&) {}), 200;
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
      auto copy = [&](auto&& self, std::string_view key, fc::Json x) -> void {
        if (x.isObj() || x.isArr()) {
          x.isObj() ? o.obj(key) : o.arr(key);
          for (fc::Json c : x) self(self, c.key(), c);
          o.end();
        } else if (x.isStr()) o.s(key, x.view());
        else o.raw(key, x.isNum() ? x.str() : x.flag() ? "true" : "false");
      };
      copy(copy, {}, b);
      return state_.spares = std::move(all), state_.spared = o.text(), say = wrap([](JsonOut&) {}), 200;
    }
    if (m == W::Post && p == "cmd/devmgr") {
      const std::string_view cmd = b["cmd"].view(), band = b["scan-band"].view();
      int g = HALL;
      while (g <= KIT && b["mac"].view() != kGear[g].mac) g++;
      if (g > KIT) return no("UnknownDevice");
      if (cmd == "quick-scan" && (g == KIT || !b["scan-bw"].isNum())) return no("InvalidTarget");
      std::lock_guard<std::mutex> lk(mu_);
      if (cmd == "spectrum-scan" || cmd == "quick-scan") state_.looks.push_back({g, cmd == "spectrum-scan" ? 0 : band == "na" ? 5 : 2, u});
      return say = wrap([](JsonOut&) {}), 200;  // a console says so to commands it doesn't know, too
    }
    const bool command = m == W::Post && p == "cmd/stamgr";
    if (!command && (m != W::Put || !fc::startsWith(p, "rest/user/"))) return 404;
    int i = 0;
    while (i < kAll && (command ? macOf(i) != b["mac"].view() : p != "rest/user/" + idOf(i))) i++;
    if (i == kAll) return no(command ? "UnknownStation" : "IdInvalid");
    std::lock_guard<std::mutex> lk(mu_);
    State::Person& x = state_.people[macOf(i)];
    say = wrap([](JsonOut&) {});
    const std::string_view cmd = b["cmd"].view();
    if (command && cmd == "kick-sta") return i < kCount && present(i) ? x.back = u + 4, 200 : no("UnknownStation");
    if (command && cmd == "block-sta") return x.blocked = true, x.since = u, 200;
    if (command && cmd == "unblock-sta") return x.blocked = false, x.back = u + 3, 200;
    if (command) return no("InvalidArgs");
    if (b["name"].isStr()) x.name = b["name"].str();
    if (!b["use_fixedip"]) return 200;
    const std::string ip = b["use_fixedip"].flag() ? b["fixed_ip"].str() : "";
    if (ip.empty() && i == 1) return no("LocalDnsRecordRequiresFixedIp");
    if (!ip.empty() && !covers({kSubnet[netOf(i)]}, ip)) return no("InvalidFixedIP");
    return x.ip = ipOf(i), x.fixed = ip, x.fixedAt = u, 200;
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
    if (fc::startsWith(p, "stat/device/")) return wrap([&](JsonOut& o) { gear(o, GW, u); });
    if (p == "stat/sta") return wrap([&](JsonOut& o) {
      for (int i = 0; i < kCount; i++) clientRow(o, i, u);
    });
    if (p == "clients/active") {
      j.arr();
      for (int i = 0; i < kCount; i++)
        if (present(i)) j.obj().s("mac", macOf(i)).s("display_name", called(i)).s("model_name", kWho[i].model).s("oui", kWho[i].maker).s("network_name", kNetName[kWho[i].net]).n("usage_bytes", kWho[i].day * 1e9).end();
      return j.end().text();
    }
    if (p == "clients/history" || p == "rest/user" || fc::startsWith(p, "rest/user/")) {
      // Those who aren't here, or the record of everybody, or of one.
      const bool history = p[0] == 'c';
      auto row = [&](JsonOut& o, int i) {
        const State::Person* x = changed(i);
        const Past* g = i < kCount ? nullptr : &kGone[i - kCount];
        const int at = g ? g->at : kWho[i].at, port = g ? g->port : kWho[i].port, net = netOf(i);
        o.obj().s("_id", idOf(i)).s("mac", macOf(i)).s("hostname", g ? "" : hostOf(i)).s("oui", g ? g->maker : kWho[i].maker).s("last_ip", ipOf(i)).b("is_wired", port > 0).b("is_guest", net == GUESTS);
        settings(o, i);
        if (history) o.s("display_name", called(i)).s("model_name", g ? g->model : kWho[i].model);
        o.s("last_connection_network_id", kNet[net]).s("last_connection_network_name", kNetName[net]).s("last_uplink_mac", kGear[at].mac).n("last_uplink_remote_port", port);
        o.n("first_seen", opened(u) - 86400 * (!g ? 200 : i > kCount ? 300 : 0.4)).n("last_seen", x && x->blocked ? x->since : g ? opened(u) - g->hours * 3600 : u - 2).end();
      };
      if (!history) return wrap([&](JsonOut& o) {
        for (int i = 0; i < kAll; i++)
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
      o.obj().s("_id", "net-wan").s("name", "Internet").s("purpose", "wan").s("wan_networkgroup", "WAN").s("wan_type", "dhcp").obj("wan_provider_capabilities").n("download_kilobits_per_second", 1e6).n("upload_kilobits_per_second", 1e6).end().end();
    });
    if (p == "rest/wlanconf") return wrap([&](JsonOut& o) {
      static const char* names[] = {"Rivera", "Rivera Things", "Rivera Guest"};
      static const int nets[] = {HOME, THINGS, GUESTS};
      for (int s = 0; s < 3; s++) {
        o.obj().s("_id", fc::fmt("wlan-%d", s)).s("name", names[s]).s("x_passphrase", "an invented password").s("networkconf_id", kNet[nets[s]]).b("enabled", !house || house->wifi[s]).b("is_guest", s == 2).b("l2_isolation", s == 2).s("security", s == 2 ? "open" : "wpapsk").b("wpa3_support", s == 0).b("wpa3_transition", s == 0).b("fast_roaming_enabled", s == 0).arr("wlan_bands").s("", "2g");
        if (s != 1) o.s("", "5g");
        o.end().end();
      }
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
          for (const Rule& r : kRules) count += r.from == f && r.to == k;
          if (house)
            for (const State::Made& r : house->rules) count += r.from.zone == f && r.to.zone == k;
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
      policyRows(j, u);
      return j.end().text();
    }
    if (p == "stat/portforward") return wrap([&](JsonOut& o) {
      auto row = [&](const char* name, const char* proto, int port, const std::string& to, int toPort, bool upnp, double bytes) {
        o.obj().s("name", name).s("proto", proto).s("dst_port", std::to_string(port)).s("fwd", to).s("fwd_port", std::to_string(toPort)).s("src", "any").s("pfwd_interface", "wan").b("enabled", true).n("rx_bytes", bytes).n("rx_packets", bytes / 900);
        if (upnp) o.n("is_upnp", 1).n("lease_duration", 5400);
        o.end();
      };
      row("Terraria", "tcp", 7777, ipOf(0), 7777, false, 4.1e8);
      row("Jellyfin", "tcp", 8096, ipOf(1), 8096, false, 8.8e9);
      row("Home Assistant", "tcp", 8123, ipOf(1), 8123, false, 2.2e7);
      row("Game console", "udp", 9308, ipOf(4), 9308, true, 1.6e7);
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
    if (p == "get/setting/usg_geo") return wrap([&](JsonOut& o) { o.obj().s("_id", "set-geo").s("key", "usg_geo").obj("ip_filtering").b("enabled", false).s("action", "block").s("countries", "").s("traffic_direction", "both").end().end(); });
    if (p == "content-filtering") {
      j.arr();
      j.obj().s("id", "cf-1").s("name", "Ads").b("enabled", true).arr("categories").s("", "ADVERTISEMENT").end().arr("network_ids").s("", kNet[HOME]).s("", kNet[GUESTS]).end().arr("client_macs").end().arr("allow_list").end().arr("block_list").end().obj("schedule").s("mode", "ALWAYS").end().end();
      j.obj().s("id", "cf-2").s("name", "Tablets").b("enabled", true).arr("categories").s("", "GAMBLING").s("", "ADULT").end().arr("network_ids").end().arr("client_macs").s("", macOf(28)).s("", macOf(35)).end().arr("allow_list").end().arr("block_list").s("", "casino.example.org").end().obj("schedule").s("mode", "ALWAYS").end().end();
      return j.end().text();
    }
    return "";
  }
  std::mutex mu_;
  State state_;
};
}  // namespace

std::unique_ptr<Source> demoSource() { return std::make_unique<Demo>(); }

}  // namespace net
