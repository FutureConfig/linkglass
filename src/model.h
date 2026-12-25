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
  // What somebody can set for it. Its name, networks and isolation are above.
  std::string poeMode;      // "auto", "off", "pasv24", "passthrough"; empty without PoE
  std::vector<int> speeds;  // the ones it can be held to, Mbps
  int held = 0;             // the one it is held to. 0: the two ends agree on one
  std::string profile;      // the id of a port profile, which decides about everything but its name and PoE
  std::string job;          // "mirror" or "aggregate", for one that isn't an ordinary port
  bool reserved = false;    // only the devices on its list may use it
  bool untold = false;      // the console says nothing about its network, which is the default one then: see Net::network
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
  // What is set for it. It can be doing something else: after it has heard radar, for example.
  int setChannel = 0, setWidth = 0;     // 0: the access point chooses
  std::string powerMode;                // "auto", "high", "medium", "low", "custom", "disabled"
  int setPower = 0;                     // dBm, for "custom"
  int floor = 0;                        // clients with a weaker signal are disconnected, dBm. 0: none are
  int least = 0, most = 0, widest = 0;  // the power and width it is capable of: dBm, MHz
  bool radar = false;                   // it can use channels that radar has the first right to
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
  std::string given;  // the name somebody gave it, or empty: then it goes by its model
  std::string ext;    // its id in the official API; a zone has one too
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
  std::string build;        // its firmware as the console compares it, which can be longer than the version it shows
  std::string lastVersion;  // the firmware it had before, if the console can install that again
  double updateTakes = 0;   // how long the console expects an update to take, in seconds
  std::string led;         // its status LED: "on", "off", or "default" for what the site is set to. Empty: it doesn't say
  bool locating = false;   // the LED flashes, so that somebody can find it
  bool quickScan = true;   // it can measure one band and keep its clients
  bool scanRadio = false;  // it has a radio only for scanning, so that a full scan leaves its Wi-Fi on
  double flashing = 0;     // since when it has been installing firmware, also before it begins and while it is offline for that. Live knows
  bool online() const { return state == 1 || state == 4 || state == 5; }
  /** It is installing firmware, or has been told to, and must not lose its power. */
  bool updating() const { return state == 4 || flashing > 0; }
  /** It has been told to and hasn't begun yet. */
  bool awaiting() const { return updating() && state != 4 && online(); }
  const Port* port(int idx) const {
    for (const Port& p : ports)
      if (p.idx == idx) return &p;
    return nullptr;
  }
};

struct Client {
  std::string mac, id, name, host, ip, fixedIp, dns, maker, model, networkId, network, ssid, at;  // at: the device it hangs off
  std::string note, lock, limit;  // lock: the MAC of the only access point it may use. limit: the id of its speed limit; empty for the default one
  int64_t type = 0;               // the device type somebody chose for it, by its number in UniFi's catalogue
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
  std::string country;                           // where its address is registered: "DE"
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
/** Each minute of the week from Monday on: whether one of these covers it. */
std::vector<bool> weekOf(const std::vector<Hours>& v);
/** Whether two lists cover the same, however they divide it. */
inline bool sameTimes(const std::vector<Hours>& a, const std::vector<Hours>& b) { return a == b || weekOf(a) == weekOf(b); }
struct Wlan {
  std::string id, name, networkId, security;
  bool on = true, hidden = false, guest = false, isolated = false, fastRoaming = false, open = false;
  std::vector<Band> bands;
  int clients = 0;
  enum Lock : uint8_t { Open, Wpa2, Wpa23, Wpa3, Enterprise, Other } lock = Wpa2;
  std::vector<Hours> off;       // when the access points don't broadcast it
  bool oddTimes = false;        // it has a schedule that can't be put like that
  bool keys = false;            // it has several passwords, each for a network of its own
  bool simple = false;          // UniFi's enhanced IoT connectivity, which goes without WPA3
  bool mlo = false;             // Wi-Fi 7 clients can use several bands at once, which takes WPA3
  bool fast3 = false, strong3 = false;  // fast roaming and 192-bit encryption for WPA3
};
struct Match {
  std::string zoneId;
  enum What : uint8_t { Any, Ips, Networks, Clients, Macs, Domains, Apps, AppKinds, Regions, Other } what = Any;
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
  Hours hours;           // the same, where it is the same every week
  bool dated = false;    // it isn't, or can't be made out
  std::string origin;    // the id it goes by in the log of flows
  std::string parent;    // the policy the console has made this one for, to let the replies through
  std::string note;      // what somebody wrote about it
  int index = 0;
  bool on = true, builtin = false, answers = false, protocolNot = false, log = false;
  bool vague = false;    // a built-in one with a condition that the console doesn't list
  enum Tunnel : uint8_t { Either, Inside, Outside } ipsec = Either;  // whether it has to come through an IPsec tunnel
  bool reports = false, canReport = false;  // what it matches is listed among the flows
  Match from, to;
  int64_t hits = -1;
  double lastHit = 0;
};
struct Verdict {
  std::string action;  // what the console's own grid says for a pair of zones
  int policies = 0;
};
/** A port that the gateway passes on from the internet to somebody inside. */
struct Forward {
  std::string id, name, proto, port, to, toPort;  // proto: "tcp", "udp", "tcp_udp". Ports as the console writes them: "443", "8000-8100"
  std::string from, wan;                          // from: "any", or the address or subnet that alone gets through. wan: "wan", "wan2", "both"
  bool on = true, upnp = false, log = false;      // upnp: a program inside has asked for it, and only that can change it
  bool listed = false;                            // who gets through is on a list of addresses that is kept elsewhere
  double bytes = 0, packets = 0, lease = 0;
  /** Whether what people set is the same. */
  bool same(const Forward& o) const { return name == o.name && proto == o.proto && port == o.port && to == o.to && toPort == o.toPort && from == o.from && wan == o.wan && log == o.log && listed == o.listed; }
};
/** A name that the gateway's DNS answers for itself, or a domain it asks another server about. */
struct DnsRecord {
  enum Type : uint8_t { A, Aaaa, Cname, Mx, Txt, Srv, Forward, Other } type = A;
  std::string id, domain, value;  // value: an address, another name, or a text
  std::string service, protocol;  // of an SRV record: "_sip", "_tcp"
  int ttl = 0, priority = 0, weight = 0, port = 0;
  bool on = true;
  bool same(const DnsRecord& o) const { return type == o.type && domain == o.domain && value == o.value && service == o.service && protocol == o.protocol && ttl == o.ttl && priority == o.priority && weight == o.weight && port == o.port; }
};
/** How the official API writes one: "A_RECORD", and what it calls the value. */
struct DnsForm {
  const char *type, *value;
};
DnsForm formOf(DnsRecord::Type t);
/** "A", "MX", "Forward" */
const char* typeName(DnsRecord::Type t);
/** The name it answers for. That of an SRV record has the service before the domain: "_sip._tcp.home.arpa" */
std::string nameOf(const DnsRecord& r);
/** Traffic that goes another way than the rest: a policy-based route. */
struct Detour {
  std::string id, name, link;  // link: the connection or VPN it goes over, by its id in the settings
  enum What : uint8_t { All, Domains, Addresses, Regions } what = All;
  std::vector<std::string> values;             // the domains, addresses or countries it is about
  std::vector<std::string> clients, networks;  // whose traffic: MACs, and ids
  bool on = true, everyone = false;
  bool strict = false;  // the kill switch: without that connection, the traffic is stopped
  bool same(const Detour& o) const { return name == o.name && link == o.link && what == o.what && values == o.values && clients == o.clients && networks == o.networks && everyone == o.everyone && strict == o.strict; }
};
/** How fast a client may be over Wi-Fi. */
struct SpeedLimit {
  std::string id, name;
  int down = -1, up = -1;  // kbit/s. -1: as fast as it can
  bool builtin = false;    // the default one, which can't be deleted
  bool none() const { return down < 0 && up < 0; }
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
  std::string way = "both";       // "both", "ingress", "egress"
  std::vector<std::string> codes;
  bool same(const Regions& o) const { return only == o.only && way == o.way && codes == o.codes; }
};
/** Kinds of websites that are blocked for some networks or clients. */
struct ContentFilter {
  std::string id, name, schedule;
  bool on = true, ads = false;
  std::vector<std::string> networks, clients, categories, blocked, allowed;  // ids, MACs, and domains for the last two
  std::vector<std::string> safe;  // the search engines that are held to their safe search: "GOOGLE", "YOUTUBE", "BING"
  bool same(const ContentFilter& o) const {
    return name == o.name && schedule == o.schedule && networks == o.networks && clients == o.clients && categories == o.categories && blocked == o.blocked && allowed == o.allowed && safe == o.safe;
  }
};

/** The channels that are allowed in the country the console is set to. */
struct Allowed {
  std::map<std::pair<Band, int>, std::vector<int>> channels;  // by band and width, MHz
  std::vector<int> radar;                                     // those on 5 GHz that radar has the first right to
};
/** Channel AI: the console changes the channels itself now and then. */
struct Tuning {
  bool on = false;
  std::vector<Band> bands;
  std::vector<std::string> except;  // the MACs of access points it leaves alone
  /** Whether it can change the channel of this radio. */
  bool moves(const std::string& ap, Band b) const { return on && std::find(bands.begin(), bands.end(), b) != bands.end() && std::find(except.begin(), except.end(), ap) == except.end(); }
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
  int64_t type = 0;  // the device type somebody chose
  double dayBytes = 0;
};
struct DeviceType {  // one that UniFi knows and has a picture of
  int64_t id = 0;
  std::string name, kind;  // "Samsung Galaxy S8 Plus", "Smartphone"
};

/** A moment of the whole network. Never changed once it is handed out. */
struct Net {
  uint64_t version = 0;
  double at = 0;
  std::string console, consoleCode, app, os;  // consoleCode: the model it runs on; app: version of UniFi Network
  std::vector<std::string> consoleAt;         // its addresses, the one Linkglass reaches it at among them
  int consolePort = 443;
  /** Linkglass's connection to the console: the addresses at both ends, and the MAC of the adapter of this PC it goes over. Empty until there was one. */
  struct Way {
    std::string from, to, mac;  // mac: also empty for an adapter that has none, such as that of a VPN
  } way;
  std::vector<std::string> here;  // the MACs of this PC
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
  std::vector<DnsRecord> dns;
  std::vector<Detour> detours;
  std::vector<SpeedLimit> limits;
  std::vector<Lease> leases;
  std::vector<Route> routes;
  Guard guard;
  std::vector<Exclusion> exclusions;
  Regions regions;
  std::vector<ContentFilter> filters;
  Allowed allowed;
  Tuning tuning;
  std::vector<std::string> topics;                         // the kinds of websites those can block, in the console's words
  std::vector<Neighbour> neighbours;                       // heard in the last day
  std::shared_ptr<const std::vector<Neighbour>> around;    // the same for the last 30 days, which is as long as the console keeps them
  std::shared_ptr<const Neighbourhood> hood;               // what this PC remembers about them: see air.h
  std::vector<Scan> scans;
  std::vector<Scanning> scanning;
  std::vector<LinePoint> line;  // the last day of the internet line, every five minutes
  std::vector<SpeedTest> speeds;
  bool testing = false;  // a speed test is running
  std::vector<Alert> alerts;
  Joins joins;
  int health = -1;  // the console's own score, 0 to 100
  std::string healthWord;

  std::unordered_map<std::string, Fact> facts;           // by MAC
  std::map<std::string, Wan> sold;                       // what the settings say about each internet connection, by key
  std::map<std::string, std::string> links;              // the names of everything a route can go over, by the id in the settings
  std::unordered_map<std::string, std::string> models;   // friendly names, by model code
  std::shared_ptr<const std::vector<DeviceType>> types;  // what a client can be, by name
  std::string site;                                      // the id of this site in the official API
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
  /** This PC, if it is on this network. With two adapters connected, the one that Linkglass reaches the console over. */
  const Client* thisPc() const {
    if (const Client* c = client(way.mac); c && c->online) return c;
    for (const std::string& m : here)
      if (const Client* c = client(m); c && c->online) return c;
    return nullptr;
  }
  const Client* record(const std::string& mac) const {
    if (!known) return nullptr;
    const auto it = known->find(mac);
    return it == known->end() ? nullptr : &it->second;
  }
  const Network* network(const std::string& id) const { return find(networks, networkAt, id); }
  /** The one without a tag, which a port is in when nobody has set another. */
  const Network* untagged() const {
    for (const Network& w : networks)
      if (w.vlan == 1) return &w;
    return nullptr;
  }
  /** What is untagged at a port, or null. */
  const Network* network(const Port& p) const { return p.untold && p.on && !p.role.starts_with("wan") ? untagged() : network(p.networkId); }
  const Wlan* wlan(const std::string& id) const { return find(wlans, wlanAt, id); }
  const Zone* zone(const std::string& id) const { return find(zones, zoneAt, id); }
  const SpeedLimit* limit(const std::string& id) const {
    for (const SpeedLimit& l : limits)
      if (l.id == id || (id.empty() && l.builtin)) return &l;
    return nullptr;
  }
  const Policy* policy(const std::string& id) const {
    if (id.empty()) return nullptr;
    for (const Policy& p : policies)
      if (p.id == id) return &p;
    for (const Policy& p : policies)
      if (p.origin == id) return &p;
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

/** "WPA2/WPA3" */
const char* lockName(Wlan::Lock l);
const char* bandName(Band b);   // "2.4 GHz"
const char* bandShort(Band b);  // "2.4"
Band bandOf(std::string_view console);  // "ng" and "2g", "na" and "5g", "6e" and "6g"
std::string speedName(int mbps);  // "2.5 Gbps", "100 Mbps"
std::string signalText(int dbm);  // "-75 dBm", with a real minus sign
std::string leaseText(double seconds);  // "1 day"
/** "20 Mbps down, 5 Mbps up"; "No limit" without one. */
std::string limitText(const SpeedLimit& l);
/** "DE" in the words of this Windows. */
std::string countryName(const std::string& code);
/** What a content filter blocks: "ADVERTISEMENT" as "Ads", "DATING_AND_RELATIONSHIPS" as "Dating and Relationships". */
std::string topicName(const std::string& category);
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
/** "7.1.26" for "7.1.26.15869": without the number of the build. */
std::string versionText(const std::string& build);
/** "21:00", "9.30" or "7", as somebody typed it, in minutes after midnight. -1 for anything else. */
int minutesOf(std::string_view typed);
/** Where a client is plugged in or which access point it is on: "Study rack, port 7". */
std::string placeOf(const Net& n, const Client& c);

/** Turning the console's answers into the above. Each takes the answer's data and changes only its own part. */
namespace read {
using fc::Json;
/** The undocumented API can say no with status 200. */
bool refused(const fc::JsonDoc& answer);
/** Whether somebody has given a port this name. "Port 7" and "SFP+ 2" are what one is called without. */
bool givenName(const std::string& s);
void devices(Json data, Net& n);
void gateway(Json data, Net& n);  // the gateway's own record alone, which changes every second
void clients(Json data, Net& n);
void clientFacts(Json data, Net& n);
void past(Json data, Net& n);     // clients that were here in the last day
void records(Json data, Net& n);  // what the console keeps about each client it has met
void limits(Json data, Net& n);
void types(Json data, Net& n);
void networks(Json data, Net& n);
void wlans(Json data, Net& n);
void zones(Json data, Net& n);
void grid(Json data, Net& n);
void policies(Json data, Net& n);
void forwards(Json data, Net& n);
void detours(Json data, Net& n);
void site(Json data, Net& n);
void dns(Json data, Net& n);
void leases(Json data, Net& n);
void routes(Json data, Net& n);
void guard(Json data, Net& n);
void exclusions(Json data, Net& n);
void regions(Json data, Net& n);
void allowed(Json data, Net& n);
void tuning(Json data, Net& n);
void filters(Json data, Net& n);
void topics(Json data, Net& n);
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
