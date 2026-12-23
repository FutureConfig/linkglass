// An invented house, answering the way a console does, so that the whole app can be tried, tested and shown
// without one. Everything goes through the same parser as real answers. Names, addresses and figures are made up;
// public addresses are from the ranges set aside for documentation.
#include "live.h"

namespace net {
namespace {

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

std::string macOf(int i) { return fc::fmt("02:00:5e:20:00:%02x", i + 1); }
bool fixedIp(int i) { return i < 2; }
std::string ipOf(int i) {
  const int v = kWho[i].net == HOME ? 1 : kVlan[kWho[i].net];
  return fc::fmt("192.168.%d.%d", v, fixedIp(i) ? 11 - i : 100 + i * 37 % 127);
}
int placeOf(int i, double t) { return i == kSam && std::fmod(t, 600) > 430 ? LOFT : kWho[i].at; }  // somebody has to walk about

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
using fc::JsonOut;
std::string wrap(const std::function<void(JsonOut&)>& rows) {
  JsonOut j;
  j.obj().obj("meta").s("rc", "ok").end().arr("data");
  rows(j);
  return j.end().end().text();
}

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

void ports(JsonOut& j, int g, double t) {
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
        if (kWho[i].at == g && kWho[i].port == n) who = i, speed = kWho[i].mbps;
      for (int i = 0; i < GEAR; i++)
        if (kUp[i][0] == g && kUp[i][1] == n) gear = i, speed = kUp[i][3];
      const bool uplink = kUp[g][2] == n;
      if (uplink) speed = kUp[g][3];
      Flow f = who >= 0 ? flowOf(who, told) : gear >= 0 || uplink ? gearFlow(uplink ? g : gear, told) : Flow();
      if (g == CORE && uplink) f = {lineDown(told), lineUp(told)};
      auto w = watts.find({g, n});
      const int net = who >= 0 ? kWho[who].net : HOME;
      const bool access = who >= 0 && g != CORE;
      j.obj().n("port_idx", n).s("name", fc::fmt("%s %d", k.media[0] == 'S' ? "SFP+" : "Port", n)).s("media", k.media).b("up", speed > 0).b("enable", true).n("speed", speed ? speed : 1000).b("full_duplex", true).b("is_uplink", uplink);
      j.b("port_poe", k.poe).b("poe_enable", w != watts.end()).s("poe_power", w == watts.end() ? "0.00" : fc::fmt("%.2f", w->second * (0.97 + 0.06 * wave(told / 20, n)))).s("poe_class", w == watts.end() ? "Unknown" : "Class 4");
      j.n("tx_bytes-r", (uplink ? f.u : f.d) * kMbps).n("rx_bytes-r", (uplink ? f.d : f.u) * kMbps);
      const double day = who >= 0 ? kWho[who].day * 1e9 * 12 : speed ? 3.1e12 : 0;
      j.n("tx_bytes", day * (uplink ? 0.2 : 0.8)).n("rx_bytes", day * (uplink ? 0.8 : 0.2)).n("rx_errors", g == RACK && n == 14 ? 212 : 0).n("tx_errors", 0).n("rx_dropped", g == RACK && n == 14 ? 31 : 0).n("tx_dropped", 0);
      j.n("link_down_count", g == RACK && n == 14 ? 7 : speed ? 1 : 0).n("mac_table_count", gear >= 0 ? 12 : uplink ? 31 : who >= 0 ? 1 : 0).s("native_networkconf_id", kNet[net]).s("tagged_vlan_mgmt", access ? "block_all" : "auto").s("forward", access ? "native" : "all");
      j.b("isolation", net == CAMS).s("stp_state", speed ? "forwarding" : "disabled").b("aggregated_by", false).b("sfp_found", k.media[0] == 'S' && speed > 0);
      if (k.media[0] == 'S' && speed) j.s("sfp_vendor", "Example Optics").s("sfp_part", "DAC-10G-1M");
      if (g == GW) j.s("network_name", n == 10 ? "wan" : n == 9 ? "wan2" : "lan");
      if (who >= 0) j.obj("last_connection").s("mac", macOf(who)).s("ip", ipOf(who)).b("connected", true).n("last_seen", std::floor(told)).end();
      else if (g == RACK && n == 1) j.obj("last_connection").s("mac", "02:00:5e:20:00:f3").s("ip", "192.168.1.158").b("connected", false).n("last_seen", std::floor(t - 2.3 * 86400)).end();
      j.end();
    }
  j.end();
}

void gear(JsonOut& j, int g, double unixTime) {
  const double t = clock(unixTime), told = toldAt(g, t), at = unixTime - (t - told);
  const Gear& d = kGear[g];
  j.obj().s("_id", fc::fmt("dev-%d", g)).s("mac", d.mac).s("name", d.name).s("type", d.type).s("model", d.code).s("shortname", d.code).s("ip", d.ip).b("adopted", true).n("state", 1).b("is_gateway", g == GW);
  j.s("version", g == GW ? "5.1.4.31210" : "7.3.112.16104").s("displayable_version", g == GW ? "5.1.4" : g >= HALL ? "8.0.33" : "7.3.112").b("upgradable", g == KIT);
  if (g == KIT) j.s("upgrade_to_firmware", "8.0.41");
  const double up = 41.25 * 86400 + clock(unixTime);
  j.n("uptime", g == LOFT ? up - 9 * 86400 : up).n("last_seen", std::floor(at)).n("connected_at", std::floor(unixTime - up)).n("num_sta", 0).n("satisfaction", g == KIT ? 86 : 97);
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
  if (g <= SHOP) ports(j, g, t);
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
      if (placeOf(i, t) == g) (kWho[i].band == 5 ? on5 : on2)++;
    j.arr("radio_table");
    j.obj().s("radio", "ng").s("name", "wifi0").n("channel", a.ch2).n("ht", 20).n("nss", g == KIT ? 4 : 2).b("is_11ax", g != KIT).b("is_11ac", true).s("tx_power_mode", "auto").end();
    j.obj().s("radio", "na").s("name", "wifi1").n("channel", a.ch5).n("ht", 80).n("nss", 4).b("is_11ax", g != KIT).b("is_11ac", true).s("tx_power_mode", "auto").end();
    j.end().arr("radio_table_stats");
    for (int b = 0; b < 2; b++) {
      const double* l = b ? a.load5 : a.load2;
      const auto [s, r, o] = airOf(g, b != 0, told);
      j.obj().s("radio", b ? "na" : "ng").s("name", b ? "wifi1" : "wifi0").n("channel", b ? a.ch5 : a.ch2).n("bw", b ? 80 : 20).n("tx_power", b ? 23 : 15).n("num_sta", b ? on5 : on2).n("cu_total", s + r + o).n("cu_self_tx", s).n("cu_self_rx", r).n("tx_retries_pct", l[3]).n("satisfaction", b ? 98 : 91).end();
    }
    j.end().arr("vap_table");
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
  j.obj().s("_id", fc::fmt("cl-%d", i)).s("mac", macOf(i)).s("name", w.name).s("hostname", fc::lower(w.name)).s("oui", w.maker).s("ip", ipOf(i)).s("network_id", kNet[w.net]).s("network", kNetName[w.net]).n("vlan", kVlan[w.net]).n("gw_vlan", kVlan[w.net]).b("is_wired", !w.band);
  j.n("first_seen", unixTime - 86400.0 * (i == kCount - 1 ? 0.26 : 200 + i * 9)).n("last_seen", std::floor(unixTime) - 1).n("uptime", w.hours * 3600 + t).n("satisfaction", w.dbm < -75 ? 62 : 98);
  if (fixedIp(i)) j.b("use_fixedip", true).s("fixed_ip", ipOf(i));
  if (i == 1) j.b("local_dns_record_enabled", true).s("local_dns_record", "vault.home.arpa");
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

void policyRows(JsonOut& j, double unixTime) {
  int at = 10000;
  auto side = [&](const char* key, int zone, const std::string& ips, const std::string& ports, const std::vector<std::string>& macs, bool list) {
    j.obj(key).s("zone_id", zoneId(zone)).s("matching_target", !macs.empty() ? "CLIENT" : !ips.empty() || list ? "IP" : "ANY").s("matching_target_type", list ? "OBJECT" : ips.empty() ? "ANY" : "SPECIFIC");
    if (!ips.empty()) j.arr("ips").s("", ips).end();
    if (!macs.empty()) {
      j.arr("client_macs");
      for (const std::string& m : macs) j.s("", m);
      j.end();
    }
    j.s("port_matching_type", ports.empty() ? "ANY" : "SPECIFIC");
    if (!ports.empty()) j.s("port", ports);
    j.end();
  };
  auto head = [&](const std::string& name, const char* action, const char* proto, int index, bool builtin, const char* states) {
    j.obj().s("_id", fc::fmt("pol-%d-%d", index, at)).s("name", name).s("action", action).s("protocol", proto).s("ip_version", "BOTH").b("enabled", true).b("predefined", builtin).n("index", index).s("connection_state_type", states);
    if (std::string_view(states) == "CUSTOM") j.arr("connection_states").s("", "NEW").s("", "INVALID").end();
    j.b("create_allow_respond", false).b("logging", false);
    j.obj("schedule").s("mode", name[0] == 'K' && name[1] == 'i' ? "EVERY_DAY" : "ALWAYS").end();
  };
  for (const Rule& r : kRules) {
    head(r.name, r.action, r.proto, at++, false, std::string_view(r.action) == "BLOCK" && !*r.ports && !*r.who ? "CUSTOM" : "ALL");  // answers to what the other side began still get through
    std::vector<std::string> macs;
    const std::string who = r.who;
    const bool list = who == "list", range = who.find('/') != std::string::npos;
    if (!who.empty() && !list && !range)
      for (const std::string& i : fc::split(who, ',')) macs.push_back(macOf(atoi(i.c_str())));
    side("source", r.from, range ? who : "", "", macs, list);
    side("destination", r.to, r.ip, r.ports, {}, false);
    j.n("hits", r.hits).n("last_hit", (unixTime - 40 - r.hits % 900) * 1000).end();
  }
  at = 30000;
  for (int f = 0; f < 6; f++)
    for (int k = 0; k < 6; k++) {
      const char c = kReach[f][k];
      if (c == '-') continue;
      head("Allow Return Traffic", "ALLOW", "all", at++, true, "RESPOND_ONLY");
      side("source", f, "", "", {}, false);
      side("destination", k, "", "", {}, false);
      j.end();
      const bool open = c == 'A' || k == 0;
      head(open ? "Allow All Traffic" : "Block All Traffic", open ? "ALLOW" : "BLOCK", "all", 2147450000 + at, true, "ALL");
      side("source", f, "", "", {}, false);
      side("destination", k, "", "", {}, false);
      j.end();
    }
}

class Demo : public Source {
 public:
  bool demo() const override { return true; }

  fc::HttpReply get(const std::string& path, int) override {
    fc::HttpReply r;
    const std::string p = path.substr(path.find("/default/") + 9);
    r.body = answer(p.substr(0, p.find('?')), fc::unixNow());
    r.status = r.body.empty() ? 404 : 200;
    r.ms = 7 + 5 * hash(fc::nowSec());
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
        {28.9 * 3600, Happening::Gear, 3, kGear[LOFT].mac, "Loft is back after 1 min 40 s"},
        {22370, Happening::Fresh, 1, wx.c_str(), "New device on Things: Weather station"},
        {14100, Happening::Leave, 0, game.c_str(), "Game console left after 2 h 31 min"},
        {9420, Happening::Line, 2, "", "Internet went down"},
        {9308, Happening::Line, 3, "", "Internet is back after 1 min 52 s"},
        {7900, Happening::Join, 0, game.c_str(), "Game console connected to Study rack, port 4 at 1 Gbps"},
        {4680, Happening::Join, 0, headset.c_str(), "Headset joined Rivera on Loft"},
        {2580, Happening::Join, 0, garden.c_str(), "Garden camera joined Rivera Things on Kitchen"},
        {1620, Happening::Speed, 1, kGear[RACK].mac, "Study rack, port 14 dropped to 100 Mbps. It was at 1 Gbps.", 14, 1000},
        {1600, Happening::Join, 0, back.c_str(), "Back door camera connected to Study rack, port 14 at 100 Mbps"},
        {720, Happening::Join, 0, atlas.c_str(), "ATLAS connected to Core, port 7 at 10 Gbps"},
        {95, Happening::Move, 0, sam.c_str(), "Sam's iPhone moved from Loft to Hallway"},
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
        h.log.push_back({base - stay, Happening::Join, 0, mac, name + " joined " + ssid + " on " + kGear[ap].name});
        for (int s = 0; s < steps; s++) {
          const int next = HALL + (ap - HALL + 1 + (hash(day * 11 + s * 5 + who) > 0.5)) % 3;
          h.log.push_back({base - stay * (0.92 - 0.2 * s) + 900 * hash(s + who * day), Happening::Move, 0, mac, name + " moved from " + kGear[ap].name + " to " + kGear[next].name});
          ap = next;
        }
        h.log.push_back({base, Happening::Leave, 0, mac, name + " left after " + fc::spanOf(stay)});
      }
    h.log.push_back({now - 3.4 * 86400, Happening::Line, 2, "", "Internet went down"});
    h.log.push_back({now - 3.4 * 86400 + 41, Happening::Line, 3, "", "Internet is back after 41 s"});
    h.log.push_back({now - 5.2 * 86400, Happening::Software, 0, kGear[RACK].mac, "Study rack was updated to 7.3.112"});
    std::stable_sort(h.log.begin(), h.log.end(), [](const Happening& a, const Happening& b) { return a.t < b.t; });
  }

 private:
  static std::string answer(const std::string& p, double u) {
    JsonOut j;
    const double t = clock(u);
    if (p == "stat/device") return wrap([&](JsonOut& o) {
      for (int g = 0; g < GEAR; g++) gear(o, g, u);
    });
    if (fc::startsWith(p, "stat/device/")) return wrap([&](JsonOut& o) { gear(o, GW, u); });
    if (p == "stat/sta") return wrap([&](JsonOut& o) {
      for (int i = 0; i < kCount; i++) clientRow(o, i, u);
    });
    if (p == "clients/active") {
      j.arr();
      for (int i = 0; i < kCount; i++) j.obj().s("mac", macOf(i)).s("display_name", kWho[i].name).s("model_name", kWho[i].model).s("oui", kWho[i].maker).s("network_name", kNetName[kWho[i].net]).n("usage_bytes", kWho[i].day * 1e9).end();
      return j.end().text();
    }
    if (p == "clients/history") {
      struct Past {
        const char *name, *maker, *model;
        int net, at, port;
        double hours;
      };
      static const Past gone[] = {{"Rosa's phone", "Google", "Pixel 9", GUESTS, HALL, 0, 5.5}, {"Ava's Kindle", "Amazon", "Kindle", HOME, LOFT, 0, 11.2}, {"Old laptop", "Lenovo", "ThinkPad", HOME, RACK, 1, 19}};
      j.arr();
      for (const Past& g : gone) {
        const int i = static_cast<int>(&g - gone);
        j.obj().s("mac", fc::fmt("02:00:5e:20:00:f%d", i + 1)).s("display_name", g.name).s("hostname", "").s("oui", g.maker).s("model_name", g.model).s("last_ip", fc::fmt("192.168.%d.%d", g.net == HOME ? 1 : kVlan[g.net], 140 + i * 9)).b("is_wired", g.port > 0).b("is_guest", g.net == GUESTS);
        j.s("last_connection_network_id", kNet[g.net]).s("last_connection_network_name", kNetName[g.net]).s("last_uplink_mac", kGear[g.at].mac).n("last_uplink_remote_port", g.port).n("first_seen", u - 86400 * (i ? 300 : 0.4)).n("last_seen", u - g.hours * 3600).end();
      }
      return j.end().text();
    }
    if (p == "rest/networkconf") return wrap([&](JsonOut& o) {
      for (int k = 0; k < 4; k++) {
        const std::string net = fc::split(kSubnet[k], '/')[0], base = net.substr(0, net.rfind('.'));
        o.obj().s("_id", kNet[k]).s("name", kNetName[k]).s("purpose", k == GUESTS ? "guest" : "corporate").b("vlan_enabled", k > 0).n("vlan", kVlan[k]).s("ip_subnet", kSubnet[k]).b("enabled", true);
        o.b("dhcpd_enabled", true).s("dhcpd_start", base + ".100").s("dhcpd_stop", base + (k == HOME ? ".249" : k == GUESTS ? ".199" : ".229")).n("dhcpd_leasetime", k == GUESTS ? 14400 : 86400).b("internet_access_enabled", k != CAMS).b("network_isolation_enabled", k == CAMS || k == GUESTS);
        o.b("mdns_enabled", k < 2).b("igmp_snooping", k < 2).s("domain_name", k == HOME ? "home.arpa" : "").s("firewall_zone_id", zoneId(k + 1)).s("ipv6_interface_type", "none").end();
      }
      o.obj().s("_id", "net-wan").s("name", "Internet").s("purpose", "wan").s("wan_networkgroup", "WAN").s("wan_type", "dhcp").obj("wan_provider_capabilities").n("download_kilobits_per_second", 1e6).n("upload_kilobits_per_second", 1e6).end().end();
    });
    if (p == "rest/wlanconf") return wrap([&](JsonOut& o) {
      static const char* names[] = {"Rivera", "Rivera Things", "Rivera Guest"};
      static const int nets[] = {HOME, THINGS, GUESTS};
      for (int s = 0; s < 3; s++) {
        o.obj().s("_id", fc::fmt("wlan-%d", s)).s("name", names[s]).s("networkconf_id", kNet[nets[s]]).b("enabled", true).b("is_guest", s == 2).b("l2_isolation", s == 2).s("security", s == 2 ? "open" : "wpapsk").b("wpa3_support", s == 0).b("wpa3_transition", s == 0).b("fast_roaming_enabled", s == 0).arr("wlan_bands").s("", "2g");
        if (s != 1) o.s("", "5g");
        o.end().end();
      }
    });
    if (p == "firewall/zone") {
      j.arr();
      for (int z = 0; z < 6; z++) {
        j.obj().s("_id", zoneId(z)).s("name", kZones[z]).s("zone_key", kZoneKey[z]).arr("network_ids");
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
      j.obj().n("timestamp", (u - 9420) * 1000).s("title_raw", "{WAN_ID} Temporary Internet Disconnection").s("message", "The provider's gateway stopped answering for 1 min 52 s.").s("severity", "MEDIUM").obj("parameters").obj("WAN_ID").s("id", "WAN").s("name", "WAN1").end().end().end();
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
        j.obj().s("failure_stage", f.stage).n("start_time", (u - f.ago) * 1000).obj("client").s("mac", macOf(f.who)).s("name", kWho[f.who].name).end().arr("events");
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
    if (p == "stat/sysinfo") return wrap([&](JsonOut& o) { o.obj().s("name", "Rivera house").s("hostname", "gateway").s("version", "11.2.48").s("console_display_version", "5.1.4").end(); });
    if (p == "stat/rogueap") return wrap([&](JsonOut& o) {
      static const int near2[][2] = {{1, -72}, {2, -81}, {4, -83}, {6, -68}, {6, -79}, {9, -85}, {11, -74}, {11, -80}};
      static const int near5[][3] = {{36, 80, -79}, {44, 40, -84}, {60, 20, -86}, {132, 40, -82}, {149, 80, -61}, {157, 40, -77}};
      static const char* names[] = {"Harbor View", "NETGEAR-Guest", "", "Maple 12", "PrintServer", "", "TheLanBeforeTime", "Harbor View", "Harbor View 5G", "", "Unit 4", "Maple 12", "Northwind", ""};
      int k = 0;
      auto row = [&](int ch, int bw, int dbm, const char* band) {
        o.obj().s("essid", names[k]).s("bssid", fc::fmt("02:00:5e:40:00:%02x", k)).n("channel", ch).n("bw", bw).s("band", band).s("radio", band).n("signal", dbm + std::round(3 * (wave(t / 40, k) - 0.5))).s("security", k == 1 ? "Open" : k % 5 == 0 ? "WPA3-Personal" : "WPA2-Personal (AES/CCMP)").s("oui", k % 3 ? "Example Devices" : "").s("ap_mac", kGear[k == 12 ? LOFT : HALL + k % 3].mac).n("last_seen", u - 20 - k).end();
        k++;
      };
      for (auto& r : near2) row(r[0], 20, r[1], "ng");
      for (auto& r : near5) row(r[0], r[1], r[2], "na");
    });
    if (p == "stat/spectrum-scan") return wrap([&](JsonOut& o) {
      static const int ch2[] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}, ch5[] = {36, 52, 100, 116, 132, 149};
      for (int g = HALL; g <= KIT; g++) {
        o.obj().s("mac", kGear[g].mac).n("spectrum_scan_timestamp", (u - 5400) * 1000).arr("scans");
        o.obj().s("radio", "ng").arr("spectrum_table");
        for (int c : ch2) o.obj().n("channel", c).n("width", 20).n("utilization", std::round(18 + 30 * hash(c * 3 + g))).n("interference", std::round(6 + 14 * hash(c + g * 5))).n("other_bss_count", std::floor(1 + 4 * hash(c * 7 + g))).end();
        o.end().end().obj().s("radio", "na").arr("spectrum_table");
        static const int load5[] = {14, 11, 2, 3, 9, 41};
        for (int i = 0; i < 6; i++) o.obj().n("channel", ch5[i]).n("width", 80).n("utilization", load5[i] + std::floor(4 * hash(i + g))).n("interference", load5[i] / 3).n("other_bss_count", load5[i] > 8 ? 1 + i % 2 : 0).end();
        o.end().end().end().end();
      }
    });
    return "";
  }
};
}  // namespace

std::unique_ptr<Source> demoSource() { return std::make_unique<Demo>(); }

}  // namespace net
