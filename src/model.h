#pragma once
// What the app knows about a network. Plain data: read.cpp fills it from the console's answers, live.cpp keeps
// it up to date, the pages draw it. Rates are bytes per second, link speeds Mbps, times seconds since 1970.
#include <optional>

#include "util.h"

namespace net {

enum class Media : uint8_t { Copper, Sfp, SfpPlus, Sfp28, Qsfp };
enum class Band : uint8_t { None, G2, G5, G6 };
enum class Kind : uint8_t { Gateway, Switch, Ap, Other };

struct Module {  // what sits in an SFP socket, as far as it says
  std::string name, type, serial;  // maker and part; "10GBASE-SR", "DAC"
  bool lost = false, fault = false;  // no signal arrives; its transmitter reports a fault
  double temp = 0, volts = 0, bias = 0, rx = 0, tx = 0;  // °C, V, mA, dBm, dBm. 0: not measured, as copper and DACs have no laser
};

struct Port {
  int idx = 0;
  std::string name;  // empty while it still has the name it came with
  Media media = Media::Copper;
  int top = 1000;  // the fastest it can go
  bool up = false, on = true, uplink = false, full = true;
  int speed = 0;  // 0 while nothing is linked
  int was = 0;       // it ran at this speed before, for the same device at the other end, and is slower now
  double wasAt = 0;  // when it got slower
  bool poe = false, feeding = false;
  double watts = 0;
  std::string poeClass;
  double rx = 0, tx = 0;            // as the port sees it: rx arrives through the cable
  double rxBytes = 0, txBytes = 0;  // since the device started
  int64_t errors = 0, drops = 0;
  int64_t risen = 0;  // errors in the last hour, as far as the app has watched
  int linkDowns = 0, addresses = 0;
  std::string networkId;  // the untagged one
  enum Tagged : uint8_t { All, NoneOf, Some } tagged = All;
  std::vector<std::string> excluded;  // when Some
  bool isolated = false;
  std::string stp, stpRole;  // spanning tree: "forwarding", "discarding"; "root", "designated", "alternate"
  int stpCost = 0, stpChanges = 0;
  int anomalies = 0;  // what the console finds odd about it right now
  std::string role;  // a gateway's ports: "lan", "wan", "wan2"
  std::string seenMac, seenIp;
  bool seenNow = false;
  double seenAt = 0;
  std::optional<Module> module;
  int bundle = 0;  // the first port of the bundle it belongs to
};

struct Radio {
  std::string name;  // "wifi0", which is how some answers call it
  Band band = Band::None;
  int channel = 0, width = 0, streams = 0;
  double power = 0;  // dBm
  bool autoPower = false;
  int clients = 0;
  int busy = 0, sending = 0, receiving = 0, others = 0;  // percent of the air time
  double retries = 0;                 // percent
  int experience = -1;
  std::string standard;
};
struct Vap {
  std::string ssid, wlanId, bssid;
  Band band = Band::None;
  int channel = 0, clients = 0, experience = -1;
  double rxBytes = 0, txBytes = 0;
  bool guest = false, up = false;
};

struct Device {
  std::string id, mac, name, code, model, ip, version, nextVersion;
  std::string ext;  // its id in the official API; a zone has one too
  Kind kind = Kind::Other;
  int state = 1;  // the console's own number: 1 is connected
  bool upgradable = false;
  double uptime = 0, seen = 0, connected = 0;
  double cpu = -1, mem = -1, temp = -300;
  bool hot = false;
  std::vector<std::pair<std::string, double>> temps;
  struct Disk {
    std::string name;
    double size = 0, used = 0;
  };
  std::vector<Disk> disks;
  double poeBudget = 0, poeUsed = 0;
  std::string upMac;            // what it hangs off
  int upPort = 0, ownPort = 0;  // the port there, and its own
  int upSpeed = 0;
  bool upWired = true;
  int clients = 0;
  double rx = 0, tx = 0;  // over its uplink, as the socket there counts it
  double rated = 0;       // when those two were measured
  bool quick = false;     // measured every second, not every half minute
  int experience = -1;
  int stpPriority = -1;              // a switch's in the spanning tree, the lowest becomes the root. -1: it has none
  std::string stpVersion, stpRoot;  // "rstp"; the MAC of the root, as far as it knows
  std::vector<Port> ports;
  std::vector<Radio> radios;
  std::vector<Vap> vaps;
  bool quickScan = true;   // it can measure one band and keep its clients
  bool scanRadio = false;  // it has a radio only for scanning, so that a full scan leaves its Wi-Fi on
  bool online() const { return state == 1 || state == 4 || state == 5; }
  const Port* port(int idx) const {
    for (const Port& p : ports)
      if (p.idx == idx) return &p;
    return nullptr;
  }
};

struct Client {
  std::string mac, id, name, host, ip, fixedIp, dns, maker, model, networkId, network, ssid, at;  // at: the device it hangs off
  bool wired = true, guest = false, online = true, blocked = false;
  bool kept = false;  // it is listed because it is blocked, or was a moment ago, not because it was here in the last day
  int port = 0, vlan = 0, linkMbps = 0;
  Band band = Band::None;
  int channel = 0, width = 0, streams = 0, signal = 0, noise = 0, experience = -1, roams = 0;
  double retries = 0;
  double toMbps = 0, fromMbps = 0;  // radio rates, to and from the client
  std::string standard;
  double down = 0, up = 0;       // now
  double dayBytes = 0;           // in the last day
  double downBytes = 0, upBytes = 0;  // since it joined
  double since = 0, seen = 0, first = 0;
  double moved = 0;  // when it came to the access point it is on
};

struct Wan {
  std::string key, name, ip, isp, type, ifname;  // key: "WAN", "WAN2"
  bool up = false, active = false;
  int port = 0, speed = 0;
  double down = 0, upl = 0;
  double latency = 0, availability = -1;
  double capDown = 0, capUp = 0;  // what the line is sold as, Mbps
  double uptime = -1;             // percent
  struct Monitor {
    std::string target, type;
    double latency = 0, availability = 0;
  };
  std::vector<Monitor> monitors;
};

struct Network {
  std::string id, name, subnet, address, purpose, zoneId, domain, dhcpFrom, dhcpTo;
  std::string ext;  // its id in the official API
  int vlan = 1, hue = 0;
  bool on = true, dhcp = false, internet = true, isolated = false, mdns = false, igmp = false, guest = false, ipv6 = false;
  int pool = 0, clients = 0;
  int leases = -1;  // -1: the gateway doesn't say
  double leaseTime = 0, down = 0, up = 0;
};
struct Wlan {
  std::string id, name, networkId, security;
  bool on = true, hidden = false, guest = false, isolated = false, fastRoaming = false, open = false;
  std::vector<Band> bands;
  int clients = 0;
};

struct Zone {
  std::string id, name, key;
  std::string ext;
  std::vector<std::string> networks;
};
/** When something applies: on some days of the week, from one time to another. */
struct Hours {
  uint8_t days = 127;       // a bit for each, Monday first
  int from = 0, until = 0;  // minutes after midnight. The same twice is the whole day; an end before the beginning is on the next day
  bool always() const { return days == 127 && from == until; }
  bool operator==(const Hours&) const = default;
};
struct Match {
  std::string zoneId;
  enum What : uint8_t { Any, Ips, Networks, Clients, Macs, Domains, Apps, Regions, Other } what = Any;
  std::vector<std::string> values;  // addresses, subnets and ranges; ids; MACs; names
  bool not_ = false;
  std::vector<std::string> macs;  // on top of that, only traffic from these hardware addresses; none for any
  std::string ports;  // "443", "80,8000-8100"; empty for any
  bool portsNot = false;
  bool operator==(const Match&) const = default;
};
struct Policy {
  std::string id, name, action, protocol, ip, states, icmp;  // action: ALLOW, BLOCK, REJECT; ip: BOTH, IPV4, IPV6
  std::string schedule;  // "Every day, 21:00\xE2\x80\x9306:00"; empty for always
  std::string origin;    // the id it goes by in the log of flows
  std::string note;      // what somebody wrote about it
  int index = 0;
  bool on = true, builtin = false, answers = false, protocolNot = false, log = false, ipsec = false;
  bool reports = false, canReport = false;  // what it matches is listed among the flows
  Match from, to;
  int64_t hits = -1;
  double lastHit = 0;
};
struct Verdict {
  std::string action;  // what the console's own grid says for a pair of zones
  int policies = 0;
};
struct Forward {
  std::string name, proto, port, to, toPort, from, wan;
  bool on = true, upnp = false, log = false;
  double bytes = 0, packets = 0, lease = 0;
};

struct Lease {  // an address the gateway has given out
  std::string mac, ip, name, networkId;
  double until = 0;  // 0: it doesn't end
  bool fixed = false, online = false, known = true;  // known: the console says whether it is online
};
struct Route {
  std::string to, kind, table, note;  // "192.168.20.0/24"; "Kernel", "Static", "PBR"; which table, for one that isn't in the main one
  int distance = -1;
  bool drop = false;  // what goes there is thrown away
  struct Hop {
    std::string via, out;  // the next address, and the network or connection it is reached over
    bool used = true;
    int weight = 0;
  };
  std::vector<Hop> hops;
};

/** What intrusion prevention watches, and what it does. */
struct Guard {
  std::string mode;                   // "ips" stops what it finds, "ids" only reports it, "disabled"
  std::vector<std::string> networks;  // the ids of those it watches
  int categories = 0;                 // of threats it looks for
  bool on() const { return !mode.empty() && mode != "disabled"; }
  bool stops() const { return on() && mode != "ids"; }
};
/** Traffic it leaves alone: from or to one address, for one signature or for all of them. */
struct Exclusion {
  int64_t signature = 0;       // 0 for every signature
  int gid = 1;                 // together with this, a signature's number
  std::string name, category;  // of the signature
  enum Way : uint8_t { Both, Source, Destination } way = Both;
  std::string mode, value;     // "ip" and an address, "subnet", or "network" and its id. Both empty for all traffic
  /** Whether it is about the same. What the signature is called doesn't matter. */
  bool same(const Exclusion& o) const { return signature == o.signature && (!signature || gid == o.gid) && way == o.way && mode == o.mode && value == o.value; }
};
/** Countries that are blocked as a whole, or the only ones that aren't. */
struct Regions {
  bool on = false, only = false;  // only: the listed ones are allowed, and all others blocked
  std::string way;                // "both", "ingress", "egress"
  std::vector<std::string> codes;
};
/** Kinds of websites that are blocked for some networks or clients. */
struct ContentFilter {
  std::string id, name, schedule;
  bool on = true, ads = false;
  std::vector<std::string> networks, clients, categories, blocked, allowed;  // ids, MACs, and domains for the last two
};

struct Neighbour {
  struct Ear {
    std::string ap;
    int signal = -100;
    double seen = 0;
  };
  std::string ssid, bssid, security, maker, by;  // by: the access point that hears it best
  Band band = Band::None;
  int channel = 0, width = 20, signal = -100;
  double seen = 0;
  bool unifi = false;
  std::vector<Ear> heard;  // by which access points, loudest first
};
struct Neighbourhood;
struct ScanChannel {
  int channel = 0, width = 20, busy = 0;  // busy: percent of the time
  int noise = 0;                          // interference, dBm. 0: not measured
};
struct Scan {  // what an access point found on one band
  std::string ap;
  Band band = Band::None;
  double at = 0;
  std::vector<ScanChannel> channels;
};
struct Scanning {  // an access point that is at it right now
  std::string ap;
  bool full = false;  // every band at every width, not only one band as it is used
  Band band = Band::None;
};

struct LinePoint {
  double t = 0, down = 0, up = 0, latency = 0, latencyMax = 0;
  bool out = false;
};
struct SpeedTest {
  double t = 0, down = 0, up = 0, latency = 0;
  std::string wan;
};
struct Alert {
  double t = 0;
  std::string title, text, severity;  // title: "packet loss detected"
  std::string wan, called;            // the connection it is about, and the console's word for it
};
struct JoinTrouble {
  double t = 0;
  std::string who, mac, stage, reason, ap;
  int times = 0;
};
struct Joins {
  int tried = 0, failed = 0;
  double success = -1, association = -1, authentication = -1, dhcp = -1, dns = -1;
  std::vector<JoinTrouble> troubles;
};

struct Fact {  // what the console worked out about a client: how to call it, what it is
  std::string name, model, maker, network;
  double dayBytes = 0;
};

/** A moment of the whole network. Never changed once it is handed out. */
struct Net {
  uint64_t version = 0;
  double at = 0;
  std::string console, consoleCode, app, os;  // consoleCode: the model it runs on; app: version of UniFi Network
  std::vector<std::string> consoleAt;         // its addresses, the one Linkglass reaches it at among them
  bool demo = false;

  std::vector<Device> devices;
  std::vector<Client> clients;  // online, then those seen in the last day and those that are blocked
  /** The settings of every client the console has met, by MAC, however long ago. Their name is the one somebody gave them, or empty. */
  std::shared_ptr<const std::unordered_map<std::string, Client>> known;
  std::vector<Wan> wans;
  std::vector<Network> networks;
  std::vector<Wlan> wlans;
  std::vector<Zone> zones;
  std::vector<Policy> policies;
  std::map<std::pair<std::string, std::string>, Verdict> grid;  // by zone ids, from and to
  std::vector<Forward> forwards;
  std::vector<Lease> leases;
  std::vector<Route> routes;
  Guard guard;
  std::vector<Exclusion> exclusions;
  Regions regions;
  std::vector<ContentFilter> filters;
  std::vector<Neighbour> neighbours;                       // heard in the last day
  std::shared_ptr<const std::vector<Neighbour>> around;    // the same for the last 30 days, which is as long as the console keeps them
  std::shared_ptr<const Neighbourhood> hood;               // what this PC remembers about them: see air.h
  std::vector<Scan> scans;
  std::vector<Scanning> scanning;
  std::vector<LinePoint> line;  // the last day of the internet line, every five minutes
  std::vector<SpeedTest> speeds;
  std::vector<Alert> alerts;
  Joins joins;
  int health = -1;  // the console's own score, 0 to 100
  std::string healthWord;

  std::unordered_map<std::string, Fact> facts;           // by MAC
  std::map<std::string, Wan> sold;                       // what the settings say about each internet connection, by key
  std::map<std::string, std::string> links;              // the names of everything a route can go over, by the id in the settings
  std::unordered_map<std::string, std::string> models;   // friendly names, by model code
  std::map<std::string, double> fetched;                 // when each part last came in
  std::map<std::string, std::string> missing;            // parts this console would not give, and why

  // Lookups, made by index().
  std::unordered_map<std::string, int> deviceAt, clientAt, networkAt, wlanAt, zoneAt;
  std::map<std::pair<std::string, int>, std::vector<int>> onPort;  // clients by device and port
  std::unordered_map<std::string, std::vector<int>> onDevice;      // clients by device
  int online = 0, wireless = 0;

  /** Whether the console has answered for this part. Before that, an empty list doesn't mean there are none. */
  bool told(const char* part) const { return fetched.count(part) != 0; }
  void index();
  const Device* device(const std::string& mac) const { return find(devices, deviceAt, mac); }
  const Client* client(const std::string& mac) const { return find(clients, clientAt, mac); }
  const Client* record(const std::string& mac) const {
    if (!known) return nullptr;
    const auto it = known->find(mac);
    return it == known->end() ? nullptr : &it->second;
  }
  const Network* network(const std::string& id) const { return find(networks, networkAt, id); }
  const Wlan* wlan(const std::string& id) const { return find(wlans, wlanAt, id); }
  const Zone* zone(const std::string& id) const { return find(zones, zoneAt, id); }
  const Policy* policy(const std::string& id) const {
    for (const Policy& p : policies)
      if (!id.empty() && (p.id == id || p.origin == id)) return &p;
    return nullptr;
  }
  const Device* gateway() const {
    for (const Device& d : devices)
      if (d.kind == Kind::Gateway) return &d;
    return nullptr;
  }
  const Wan* line1() const {  // the connection in use
    for (const Wan& w : wans)
      if (w.active) return &w;
    return wans.empty() ? nullptr : &wans[0];
  }

 private:
  template <typename T>
  static const T* find(const std::vector<T>& v, const std::unordered_map<std::string, int>& at, const std::string& key) {
    auto it = at.find(key);
    return it == at.end() ? nullptr : &v[it->second];
  }
};

const char* bandName(Band b);   // "2.4 GHz"
const char* bandShort(Band b);  // "2.4"
Band bandOf(std::string_view console);  // "ng" and "2g", "na" and "5g", "6e" and "6g"
std::string speedName(int mbps);  // "2.5 Gbps", "100 Mbps"
std::string leaseText(double seconds);  // "1 day"
std::string stateName(const Device& d);
/** What something is called: its name, or failing that what little is known. */
std::string nameOf(const Client& c);
std::string nameOf(const JoinTrouble& t);
/** For something nobody has named: "Espressif a1:b2" */
std::string nameless(const std::string& maker, const std::string& mac);
/** A maker without the small print: "Sonos" for "Sonos, Inc." */
std::string brandOf(const std::string& maker);
/** "Fiber: packet loss detected" */
std::string titleOf(const Net& n, const Alert& a);
/** "Every day, 21:00\xE2\x80\x9306:00", "Monday to Friday"; nothing for always. */
std::string hoursText(const Hours& h);
/** "21:00", "9.30" or "7", as somebody typed it, in minutes after midnight. -1 for anything else. */
int minutesOf(std::string_view typed);
/** Where a client is plugged in or which access point it is on: "Study rack, port 7". */
std::string placeOf(const Net& n, const Client& c);

/** Turning the console's answers into the above. Each takes the answer's data and changes only its own part. */
namespace read {
using fc::Json;
/** The undocumented API can say no with status 200. */
bool refused(const fc::JsonDoc& answer);
void devices(Json data, Net& n);
void gateway(Json data, Net& n);  // the gateway's own record alone, which changes every second
void clients(Json data, Net& n);
void clientFacts(Json data, Net& n);
void past(Json data, Net& n);     // clients that were here in the last day
void records(Json data, Net& n);  // what the console keeps about each client it has met
void networks(Json data, Net& n);
void wlans(Json data, Net& n);
void zones(Json data, Net& n);
void grid(Json data, Net& n);
void policies(Json data, Net& n);
void forwards(Json data, Net& n);
void leases(Json data, Net& n);
void routes(Json data, Net& n);
void guard(Json data, Net& n);
void exclusions(Json data, Net& n);
void regions(Json data, Net& n);
void filters(Json data, Net& n);
void neighbours(Json data, Net& n);
void around(Json data, Net& n);
void scans(Json data, Net& n);
void line(Json data, Net& n);
void speeds(Json data, Net& n);
void joins(Json data, Net& n);
void wans(Json data, Net& n);
void models(Json data, Net& n);
void system(Json data, Net& n);
void status(Json data, Net& n);
}  // namespace read

}  // namespace net
