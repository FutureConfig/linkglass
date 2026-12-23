// Tests of everything below the drawing: text and JSON, reading answers, keeping up to date, the firewall.
//   tests.exe                    all of it, on made-up data
//   tests.exe --env <file>       also asks a real console (GET only) and prints counts and types, never values
#include <cstdio>
#include <cstring>

#include "health.h"
#include "live.h"
#include "rules.h"

using namespace net;

static int g_failed = 0, g_passed = 0;
#define CHECK(x) check((x), #x, __LINE__)
static void check(bool ok, const char* what, int line) {
  if (ok) g_passed++;
  else g_failed++, printf("  FAILED line %d: %s\n", line, what);
}

static void text() {
  printf("text and JSON\n");
  CHECK(fc::utf8(fc::wide("Zo\xC3\xAB \xE2\x86\x92 \xF0\x9F\x8F\xA0")) == "Zo\xC3\xAB \xE2\x86\x92 \xF0\x9F\x8F\xA0");
  CHECK(fc::compareNatural("Port 2", "Port 10") < 0);
  CHECK(fc::listOf({"a", "b", "c"}) == "a, b and c");
  CHECK(fc::plural(1, "port", "ports") == "1 port" && fc::plural(3, "port", "ports") == "3 ports");
  fc::JsonDoc d(R"({"a":[1,2.5,-3e2,"x\u00e9\n",true,null,{}],"b":{"c":"12.5"},"d":"\ud83c\udfe0"})");
  CHECK(d.ok());
  fc::Json r = d.root();
  CHECK(r["a"].size() == 7 && r["a"][1].num() == 2.5 && r["a"][2].num() == -300);
  CHECK(r["a"][3].str() == "x\xC3\xA9\n" && r["a"][4].flag() && !r["a"][5]);
  CHECK(r["b"]["c"].num() == 12.5 && r["d"].str() == "\xF0\x9F\x8F\xA0");
  CHECK(!r["nope"]["deeper"][3] && r["nope"].num(7) == 7);
  for (const char* bad : {"", "{", "[1,]", "{\"a\":}", "{\"a\" 1}", "nul", "[1] x", "\"\\u12\"", "{\"a\":1,}", "[\"\\ud83c\"]x"}) CHECK(!fc::JsonDoc(bad).ok());
  CHECK(!fc::JsonDoc(std::string(100000, '[')).ok());  // no running out of stack
  const std::string written = R"({"k\"":"a\\b\n","l":[1,false]})";
  CHECK(fc::JsonOut().obj().s("k\"", "a\\b\n").arr("l").n("", 1).b("", false).end().end().text() == written);
  CHECK(fc::JsonOut().arr().n("", 1766440860.25).n("", 0.125).n("", -2.5e9).end().text() == "[1766440860.25,0.125,-2500000000]");
  CHECK(fc::sha256Hex("abc", 3) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  const std::string secret = fc::protect("not a real key");
  CHECK(!secret.empty() && secret.find("not a real") == std::string::npos && fc::unprotect(secret) == "not a real key" && fc::unprotect("00ff").empty());
  CHECK(speedName(100) == "100 Mbps" && speedName(2500) == "2.5 Gbps" && speedName(10000) == "10 Gbps" && speedName(0).empty());
}

/** Everything the demo answers, read by the same code as a console's answers. */
static Net everything(Source& src) {
  Net n;
  auto ask = [&](const char* p, void (*f)(fc::Json, Net&)) {
    fc::HttpReply r = src.get(std::string("/proxy/network/x/default/") + p, 0);
    fc::JsonDoc d(r.body);
    CHECK(r.ok() && d.ok());
    f(d.root()["meta"].isObj() ? d.root()["data"] : d.root(), n);
    n.index();
  };
  ask("models", read::models);
  ask("stat/device", read::devices);
  ask("stat/sta", read::clients);
  ask("rest/networkconf", read::networks);
  ask("rest/wlanconf", read::wlans);
  ask("clients/active", read::clientFacts);
  ask("clients/history", read::past);
  ask("wan/enriched-configuration", read::wans);
  ask("wan/WAN/isp-status", read::line);
  ask("speedtest", read::speeds);
  ask("wifi-connectivity", read::joins);
  ask("network_status", read::status);
  ask("stat/sysinfo", read::system);
  ask("firewall/zone", read::zones);
  ask("firewall/zone-matrix", read::grid);
  ask("firewall-policies", read::policies);
  ask("stat/portforward", read::forwards);
  ask("stat/rogueap", read::neighbours);
  ask("stat/spectrum-scan", read::scans);
  for (const char* part : {"forwards", "policies"}) n.fetched[part] = 1;
  return n;
}

static Net demoNet() { return everything(*demoSource()); }

static std::string macNamed(const Net& n, const char* name) {
  for (const Client& c : n.clients)
    if (nameOf(c) == name) return c.mac;
  return "";
}

/** What a real console does that nobody would make up. */
static void oddities() {
  printf("a real console's oddities\n");
  auto put = [](Net& n, const char* json, void (*f)(fc::Json, Net&)) {
    fc::JsonDoc d(json);
    CHECK(d.ok());
    f(d.root(), n), n.index();
  };
  // The settings of the internet lines may come in before the lines themselves, and the lists of what they are tested against overlap.
  Net n;
  put(n, R"([{"configuration":{"name":"Fiber","wan_networkgroup":"WAN","wan_provider_capabilities":{"download_kilobits_per_second":2000000}},"statistics":{"uptime_percentage":99.5}}])", read::wans);
  CHECK(n.wans.empty());
  put(n, R"([{"type":"udm","model":"UDMPRO","mac":"02:00:5e:00:00:01","state":1,"adopted":true,"last_seen":100,"wan1":{"up":true,"is_uplink":true,"ip":"192.0.2.9","port_idx":9},
    "uptime_stats":{"WAN":{"monitors":[{"target":"a","type":"icmp"},{"target":"b","type":"icmp"}],"alerting_monitors":[{"target":"a","type":"icmp"},{"target":"a","type":"dns"}]}},
    "port_table":[{"port_idx":1,"up":true,"rx_bytes-r":7,"tx_bytes-r":70},{"port_idx":2,"up":true,"aggregated_by":3,"rx_bytes-r":1,"tx_bytes-r":10},{"port_idx":3,"up":true,"rx_bytes-r":2,"tx_bytes-r":20}]},
    {"type":"usw","mac":"02:00:5e:00:00:02","state":1,"adopted":true,"last_seen":90,"uplink":{"uplink_mac":"02:00:5e:00:00:01","uplink_remote_port":1,"port_idx":5,"up":true,"rx_bytes-r":999,"tx_bytes-r":999},
    "port_table":[{"port_idx":5,"up":true,"is_uplink":true,"rx_bytes-r":60,"tx_bytes-r":6},{"port_idx":6,"up":true,"rx_bytes-r":3,"tx_bytes-r":30}]},
    {"type":"uap","mac":"02:00:5e:00:00:03","state":1,"adopted":true,"last_seen":80,"uplink":{"uplink_mac":"02:00:5e:00:00:02","uplink_remote_port":6,"port_idx":1,"up":true,"rx_bytes-r":999,"tx_bytes-r":999}},
    {"type":"uap","mac":"02:00:5e:00:00:04","state":1,"adopted":true,"last_seen":80,"uplink":{"uplink_mac":"02:00:5e:00:00:03","type":"wireless","up":true,"rx_bytes-r":44,"tx_bytes-r":4}},
    {"type":"usw","mac":"02:00:5e:00:00:05","state":1,"adopted":true,"last_seen":90,"uplink":{"uplink_mac":"02:00:5e:00:00:01","uplink_remote_port":3,"port_idx":1,"up":true,"rx_bytes-r":999,"tx_bytes-r":999}}])", read::devices);
  CHECK(n.wans.size() == 1 && n.wans[0].name == "Fiber" && n.wans[0].capDown == 2000 && n.wans[0].uptime == 99.5 && n.wans[0].monitors.size() == 3);
  // What goes over an uplink is what the sockets at its ends count, not what the console makes of it.
  auto moves = [&](const char* mac, double rx, double tx, double at, bool quick) {
    const Device* d = n.device(mac);
    return d && d->rx == rx && d->tx == tx && d->rated == at && d->quick == quick;
  };
  CHECK(moves("02:00:5e:00:00:02", 70, 7, 100, true));  // from the gateway, which measures every second
  CHECK(moves("02:00:5e:00:00:03", 30, 3, 90, false));  // from the switch's socket, when the switch last reported
  CHECK(moves("02:00:5e:00:00:04", 44, 4, 80, false));  // over the air there is no socket
  CHECK(moves("02:00:5e:00:00:05", 30, 3, 100, true));  // two cables together

  Client c;
  c.name = c.host = c.mac = "02:00:5e:12:34:56";
  CHECK(nameOf(c) == "Unnamed 34:56");
  c.maker = "GIGA-BYTE TECHNOLOGY CO. , Ltd.";
  CHECK(nameOf(c) == "GIGA-BYTE TECHNOLOGY 34:56" && brandOf("Samsung Electronics Co.,Ltd") == "Samsung Electronics" && brandOf("Sonos, Inc.") == "Sonos" && brandOf("Co.") == "Co");
  c.host = "den-pc";
  CHECK(nameOf(c) == "den-pc");

  put(n, R"({"internet_alerts":{"data":[{"timestamp":2,"title_raw":"{WAN_ID} ISP DNS Is Slow","parameters":{"WAN_ID":{"id":"WAN","name":"WAN1"}}},{"timestamp":1,"title_raw":"Internet Moved To {FAILOVER_WAN_ID}","parameters":{"FAILOVER_WAN_ID":{"id":"WAN2","name":"WAN2"}}}]}})", read::line);
  CHECK(n.alerts.size() == 2 && titleOf(n, n.alerts[0]) == "Fiber: ISP DNS is slow" && titleOf(n, n.alerts[1]) == "Internet moved to WAN2");
  put(n, R"([{"_id":"z1","name":"Vpn","zone_key":"vpn"},{"_id":"z2","name":"Vpn friends","zone_key":""}])", read::zones);
  CHECK(n.zone("z1")->name == "VPN" && n.zone("z2")->name == "Vpn friends");

  // Three outages, two of them right after each other.
  const double t = fc::unixNow();
  for (int i = 0; i < 200; i++) n.line.push_back({t - (200 - i) * 300, 0, 0, 5, 6, i == 40 || i == 41 || i == 90});
  bool said = false;
  for (const Check& k : checks(n, {}, t)) said |= k.name == "Dropouts" && k.value == "2 in the last day, up to 15 min together";
  CHECK(said);
}

static void reading() {
  printf("reading answers\n");
  Net n = demoNet();
  CHECK(n.devices.size() == 7 && n.devices[0].kind == Kind::Gateway && n.devices[1].name == "Core" && n.devices[4].kind == Kind::Ap);
  CHECK(n.online == 41 && n.wireless == 21 && n.clients.size() == 44);
  const Device* rack = nullptr;
  for (const Device& d : n.devices)
    if (d.name == "Study rack") rack = &d;
  CHECK(rack && rack->ports.size() == 26 && rack->model == "USW Pro 24 PoE" && rack->poeBudget == 400);
  if (!rack) return;
  const Port* p14 = rack->port(14);
  CHECK(p14 && p14->speed == 100 && p14->errors == 212 && p14->feeding && p14->name.empty() && p14->top == 1000);
  CHECK(rack->port(25)->uplink && rack->port(25)->media == Media::SfpPlus && rack->port(1)->speed == 0 && !rack->port(1)->up);
  CHECK(n.device(rack->upMac)->name == "Core" && rack->upPort == 2);
  auto it = n.onPort.find({rack->mac, 14});
  CHECK(it != n.onPort.end() && nameOf(n.clients[it->second[0]]) == "Back door camera");
  const Client* vault = n.client(macNamed(n, "VAULT"));
  CHECK(vault && vault->linkMbps == 10000 && vault->fixedIp == vault->ip && vault->model == "RS1221+" && vault->up > vault->down);
  const Client* sam = n.client(macNamed(n, "Sam's iPhone"));
  CHECK(sam && !sam->wired && sam->band == Band::G5 && sam->signal < -40 && sam->toMbps > 100 && sam->standard == "Wi-Fi 6");
  CHECK(n.wans.size() == 1 && n.wans[0].active && n.wans[0].isp == "Example Fiber" && n.wans[0].capDown == 1000 && n.wans[0].monitors.size() == 3);
  CHECK(n.networks.size() == 4 && n.networks[1].name == "Things" && n.networks[1].vlan == 20 && n.networks[0].pool == 150 && n.networks[0].clients > 5);
  CHECK(n.wlans.size() == 3 && n.wlans[0].bands.size() == 2 && n.wlans[2].open && n.wlans[0].security == "WPA2 and WPA3" && n.wlans[0].clients > 5);
  CHECK(n.line.size() == 288 && n.line.front().t < n.line.back().t && n.line.back().t < fc::unixNow() + 1);
  CHECK(n.alerts.size() == 2 && titleOf(n, n.alerts[0]) == "Internet: temporary internet disconnection");
  CHECK(n.joins.troubles.size() == 4 && n.joins.troubles[0].times == 5 && n.neighbours.size() == 14 && n.scans.size() == 6);
  CHECK(n.forwards.size() == 4 && n.forwards.back().upnp && n.zones.size() == 6 && n.policies.size() > 23 && n.console == "Rivera house");
  double down = 0;
  for (const Client& c : n.clients) down += c.online ? c.down : 0;
  CHECK(down > 0);

  // What an older, newer or half-empty console might say must not break anything.
  for (const char* odd : {"{}", "[]", "null", "[null]", "[{}]", "{\"data\":null}", "[{\"mac\":\"02:00:00:00:00:09\"}]", "[{\"mac\":\"02:00:00:00:00:09\",\"port_table\":[{}],\"radio_table\":[{}],\"uplink\":null,\"type\":\"udm\",\"wan1\":{},\"wan2\":null}]",
                          "[{\"_id\":5,\"name\":null,\"data\":[{}],\"scans\":[{}],\"events\":3,\"ip_subnet\":\"x/99\"}]", "\"text\"", "12"}) {
    fc::JsonDoc d(odd);
    CHECK(d.ok());
    for (auto f : {read::devices, read::gateway, read::clients, read::clientFacts, read::past, read::networks, read::wlans, read::zones, read::grid, read::policies, read::forwards, read::neighbours, read::scans, read::line, read::speeds, read::joins,
                   read::wans, read::models, read::system, read::status}) {
      Net m = n;
      f(d.root(), m);
      m.index();
    }
  }
  g_passed++;
}

static void firewall() {
  printf("the firewall\n");
  CHECK(covers({"10.0.0.0/8"}, "10.200.3.4") && !covers({"10.0.0.0/8"}, "11.0.0.1") && covers({"192.168.1.5-192.168.1.9"}, "192.168.1.7") && !covers({"192.168.1.5-192.168.1.9"}, "192.168.1.10"));
  CHECK(covers({"1.2.3.4"}, "1.2.3.4") && !covers({"1.2.3.4"}, "1.2.3.40") && !covers({"fe80::/10"}, "1.2.3.4") && !covers({"1.2.3.4"}, "1.2.3") && covers({"0.0.0.0/0"}, "8.8.8.8"));
  CHECK(portIn("80,443", 443) && !portIn("80,443", 44) && portIn("8000-8100", 8050) && portIn("", 5) && portIn("22, 8000:8100", 8100) && !portIn("x", 0));
  CHECK(portsText("80,443,8000-8100") == "80, 443 and 8000 to 8100");
  Net n = demoNet();
  auto who = [&](const char* s) { return End{End::Client, macNamed(n, s)}; };
  const End web{End::Internet, ""}, gate{End::Gateway, ""};
  auto t = [&](End a, End b, const char* proto, int port) { return tryConnection(n, a, b, proto, port); };
  CHECK(t(web, who("VAULT"), "tcp", 8096).answer == Trial::Allowed);
  CHECK(t(web, who("VAULT"), "udp", 8096).answer == Trial::Blocked);
  CHECK(t(web, who("VAULT"), "tcp", 22).verdict == "Blocked. Nothing forwards TCP 22 to VAULT.");
  Net less = n;  // what the console didn't list can't decide anything
  less.fetched.erase("forwards"), less.forwards.clear();
  CHECK(tryConnection(less, web, who("VAULT"), "tcp", 8096).answer == Trial::Unknown && tryConnection(less, who("ATLAS"), web, "tcp", 443).answer == Trial::Allowed);
  less = n, less.fetched.erase("policies"), less.policies.clear();
  CHECK(tryConnection(less, who("ATLAS"), web, "tcp", 443).answer == Trial::Unknown && tryConnection(less, web, who("VAULT"), "tcp", 8096).answer == Trial::Unknown);
  Trial mc = t(web, who("FORGE"), "tcp", 7777);  // forwarded, but no policy lets it in
  CHECK(mc.answer == Trial::Blocked && mc.verdict == "Blocked by your policy \xE2\x80\x9C" "Block everything else\xE2\x80\x9D." && mc.steps.front().mark == 1);
  Trial ha = t(web, who("VAULT"), "tcp", 8123);  // allowed only from one range of addresses
  CHECK(ha.answer == Trial::Blocked && ha.maybe);
  CHECK(t({End::Address, "203.0.113.9"}, who("VAULT"), "tcp", 8123).answer == Trial::Allowed);
  CHECK(t(who("Porch camera"), who("VAULT"), "tcp", 445).answer == Trial::Allowed && t(who("Porch camera"), who("VAULT"), "tcp", 80).answer == Trial::Blocked);
  CHECK(t(who("Porch camera"), web, "tcp", 443).answer == Trial::Blocked && t(who("ATLAS"), web, "tcp", 443).answer == Trial::Allowed && t(who("ATLAS"), web, "udp", 53).answer == Trial::Blocked);
  CHECK(t(who("Robot vacuum"), web, "tcp", 443).answer == Trial::Blocked && t(who("Doorbell"), web, "tcp", 443).answer == Trial::Allowed);
  CHECK(t(who("ATLAS"), who("VAULT"), "tcp", 445).answer == Trial::Direct);
  CHECK(t(who("ATLAS"), who("Porch camera"), "tcp", 554).answer == Trial::Allowed && t(who("ATLAS"), who("Porch camera"), "tcp", 22).answer == Trial::Blocked);
  CHECK(t(web, gate, "udp", 51820).answer == Trial::Allowed && t(web, gate, "tcp", 22).answer == Trial::Blocked);
  CHECK(t({End::Address, "192.168.20.1"}, web, "tcp", 443).steps.size() >= 1);  // the gateway's own address
  CHECK(t({End::Address, "nonsense"}, web, "tcp", 443).answer == Trial::Unknown);
  auto zone = [&](const char* name) {
    for (const Zone& z : n.zones)
      if (z.name == name) return z.id;
    return std::string();
  };
  CHECK(reach(n, zone("Home"), zone("Things")) == Reach::All && reach(n, zone("Guests"), zone("Home")) == Reach::Nothing && reach(n, zone("Things"), zone("Home")) == Reach::Some && reach(n, zone("Gateway"), zone("Gateway")) == Reach::Never);
  auto rules = between(n, zone("Things"), zone("Home"));
  CHECK(rules.size() >= 4 && describe(n, *rules[0]) == "TCP 8096 to VAULT" && describe(n, *rules[2]) == "anything");
  // Which ones are never read: what an earlier one already decided, state by state.
  Policy any, answers, block, off, v6;
  answers.states = "ESTABLISHED,RELATED", block.action = "BLOCK", off.on = false, v6.ip = "IPV6";
  for (Policy* p : {&any, &answers, &block, &off, &v6}) p->protocol = "all";
  Policy news = block;
  news.states = "NEW,INVALID";
  auto dead = [](std::vector<const Policy*> v) {
    std::string s;
    for (bool b : neverRead(v)) s += b ? 'x' : '.';
    return s;
  };
  CHECK(dead({&any, &answers, &block}) == ".xx" && dead({&news, &answers, &block}) == "..x" && dead({&news, &block}) == "..");
  CHECK(dead({&off, &block, &off}) == "..." && dead({&v6, &block, &v6}) == "..x");
  CHECK(catchesAll(any) && catchesAll(news) && !catchesAll(answers) && !catchesAll(off) && !catchesAll(v6));
  // Every pair of ends gives an answer in words.
  int asked = 0;
  for (const Client& a : n.clients)
    for (const End& b : {web, gate, who("VAULT"), who("Porch camera"), who("Fridge")})
      for (const char* proto : {"tcp", "udp", "icmp"}) asked += !t({End::Client, a.mac}, b, proto, 443).verdict.empty();
  CHECK(asked == static_cast<int>(n.clients.size()) * 15);
}

/** Remembers what it was asked. */
class Echo : public Source {
 public:
  std::string asked;
  fc::HttpReply get(const std::string& path, int) override {
    asked = path;
    fc::HttpReply r;
    r.status = 200;
    r.body = R"({"data":[{"mac":"9C:05:D6:11:22:33","name":"Dana's laptop","hostname":"DANA-PC","ip":"10.4.7.20","ip_subnet":"10.4.7.1/24","wan_ip":"8.8.4.4","ipv6":"2a02:1234::9/64","x_psk":"hunter2","essid":"Dana's Wi-Fi","port_idx":3,"rate":-1.5e3,"up":true,"none":null,"list":["10.4.7.20","9c:05:d6:11:22:33"]},{"name":"Port 4","media":"GE"},{"name":"Allow All Traffic","predefined":true},{"name":"Allow Dana","predefined":false},{"name":"Allow Port Forward Dana's game","predefined":true,"source":{"name":"Dana"}},{"name":"Dana's game","fwd":"10.4.7.20"}]})";
    return r;
  }
};
static void hiding() {
  printf("hiding names\n");
  auto owned = std::make_unique<Echo>();
  Echo& echo = *owned;
  auto src = maskedSource(std::move(owned));
  const std::string a = src->get("/x", 0).body, low = fc::lower(a);
  for (const char* s : {"dana", "hunter2", "9c:05", "10.4.", "8.8.4", "2a02", "x_psk"}) CHECK(low.find(s) == std::string::npos);
  fc::JsonDoc d(a);
  fc::Json o = d.root()["data"][size_t(0)];
  CHECK(d.ok() && o["port_idx"].i() == 3 && o["rate"].num() == -1500 && o["up"].flag() && !o["none"] && o["ip"].str() == o["list"][size_t(0)].str() && fc::lower(o["mac"].view()) == o["list"][1].str());
  CHECK(o["ip"].str().substr(0, o["ip"].str().rfind('.')) == o["ip_subnet"].str().substr(0, o["ip_subnet"].str().rfind('.')));  // still in its network
  CHECK(d.root()["data"][1]["name"].str() == "Port 4" && d.root()["data"][2]["name"].str() == "Allow All Traffic");
  CHECK(d.root()["data"][4]["name"].str() == "Allow Port Forward " + d.root()["data"][5]["name"].str());  // made by the console, with the owner's word in it
  src->get("/stat/device/" + o["mac"].str(), 0);
  CHECK(echo.asked == "/stat/device/9c:05:d6:11:22:33");  // the console is asked about the real one

  // The demo, seen through it: other names, the same network.
  const Net was = demoNet();
  auto through = maskedSource(demoSource());
  const Net is = everything(*through);
  CHECK(is.clients.size() == was.clients.size() && is.devices.size() == was.devices.size() && is.online == was.online && is.onPort.size() == was.onPort.size() && is.policies.size() == was.policies.size() && is.neighbours.size() == was.neighbours.size());
  std::unordered_map<std::string, int> names;
  for (const Client& c : was.clients) names[nameOf(c)]++, names[c.mac]++, names[c.host]++;
  for (const Device& x : was.devices) names[x.mac]++, names[x.name]++;
  for (const Wlan& w : was.wlans) names[w.name]++;
  names.erase("Gateway"), names.erase("");
  size_t seen = 0;
  int differ = 0;
  for (const Client& c : is.clients) seen += names.count(nameOf(c)) + names.count(c.mac) + names.count(c.host) + (c.name.empty() && c.host.empty());
  for (const Device& x : is.devices) seen += names.count(x.mac) + names.count(x.name);
  for (const Wlan& w : is.wlans) seen += names.count(w.name);
  CHECK(seen == 0 && is.console != was.console);
  for (size_t i = 0; i < is.clients.size() && i < was.clients.size(); i++) {
    const Client &x = is.clients[i], &y = was.clients[i];
    differ += (is.device(x.at) == nullptr) != (was.device(y.at) == nullptr) || x.port != y.port;
    for (const char* proto : {"tcp", "udp"}) differ += tryConnection(is, {End::Client, x.mac}, {End::Internet, ""}, proto, 443).answer != tryConnection(was, {End::Client, y.mac}, {End::Internet, ""}, proto, 443).answer;
  }
  CHECK(differ == 0);
}

/** Answers whatever the test wants, to see how changes and failures are noticed. */
class Script : public Source {
 public:
  std::mutex mu;
  std::unique_ptr<Source> house = demoSource();
  std::function<bool(const std::string&, fc::HttpReply&)> twist;
  std::atomic<int> asked{0};
  fc::HttpReply get(const std::string& path, int ms) override {
    asked++;
    fc::HttpReply r = house->get(path, ms);
    std::lock_guard<std::mutex> lk(mu);
    if (twist) twist(path, r);
    return r;
  }
};
static bool waitFor(const std::function<bool()>& f, double seconds = 8) {
  for (const double end = fc::nowSec() + seconds; fc::nowSec() < end; Sleep(10))
    if (f()) return true;
  return false;
}
static std::string replaced(std::string s, const std::string& a, const std::string& b) {
  for (size_t p = 0; (p = s.find(a, p)) != std::string::npos; p += b.size()) s.replace(p, a.size(), b);
  return s;
}

static void keepingUp() {
  printf("keeping up to date\n");
  wchar_t tmp[MAX_PATH];
  GetTempPathW(MAX_PATH, tmp);
  const std::wstring file = std::wstring(tmp) + L"net-log-" + std::to_wstring(GetCurrentProcessId()) + L".jsonl";
  DeleteFileW(file.c_str());
  auto owned = std::make_unique<Script>();
  Script& s = *owned;
  std::atomic<int> changes{0};
  const double began = fc::unixNow() + 1;
  const std::string fast = "\"port_idx\":7,\"name\":\"SFP+ 7\",\"media\":\"SFP+\",\"up\":true,\"enable\":true,\"speed\":10000", slow = replaced(fast, "10000", "1000"), out = replaced(replaced(fast, "10000", "0"), "\"up\":true", "\"up\":false");
  auto speed = [](const Live& l) { const Port* p = l.net()->device("02:00:5e:10:00:02")->port(7); return std::pair(p->speed, p->was); };
  {
    Live live(std::move(owned), file, [&] { changes++; });
    CHECK(waitFor([&] { auto n = live.net(); return n->online == 41 && n->policies.size() > 23 && !n->networks.empty() && !n->speeds.empty() && n->facts.size() == 41; }));
    CHECK(live.link().phase == Link::Live && live.net()->neighbours.empty());
    CHECK(waitFor([&] { live.want("neighbours", 10); return !live.net()->neighbours.empty(); }));
    CHECK(waitFor([&] { return live.internet(0).size() >= 3; }));
    CHECK(!live.client(macNamed(*live.net(), "FORGE"), 0).empty() && !live.port("02:00:5e:10:00:03", 14, 0).empty() && !live.device("02:00:5e:10:00:03", 0).empty());
    // What was there at the start is not news, but the console still knows who came and left while the app was closed.
    CHECK(waitFor([&] { return !live.log()->empty(); }));
    {
      auto log = live.log();
      int left = 0, came = 0, fresh = 0;
      for (const Happening& h : *log) {
        CHECK(h.t < began && h.t > began - 7 * 86400 && h.kind != Happening::Gear);
        left += h.text == "Rosa's phone left", came += h.text == "Sam's iPhone joined Rivera on Hallway" || h.text == "Sam's iPhone joined Rivera on Loft", fresh += h.kind == Happening::Fresh;
      }
      CHECK(left == 1 && came == 1 && fresh == 2);  // the weather station, and the visitor's phone
      CHECK(std::is_sorted(log->begin(), log->end(), [](const Happening& a, const Happening& b) { return a.t < b.t; }));
    }
    const std::string core = "02:00:5e:10:00:02";
    {
      std::lock_guard<std::mutex> lk(s.mu);
      s.twist = [&](const std::string& p, fc::HttpReply& r) {
        if (p.find("stat/device") != std::string::npos && p.find("stat/device/") == std::string::npos) r.body = replaced(r.body, "\"mac\":\"02:00:5e:10:00:05\",\"name\":\"Hallway\",\"type\":\"uap\"", "\"mac\":\"02:00:5e:10:00:05\",\"state\":0,\"name\":\"Hallway\",\"type\":\"uap\"");
        if (p.find("stat/sta") != std::string::npos) r.body = replaced(r.body, "\"sw_mac\":\"02:00:5e:10:00:03\",\"sw_port\":4", "\"sw_mac\":\"02:00:5e:10:00:03\",\"sw_port\":6");
        return true;
      };
    }
    auto noted = [&](const char* text) {
      return waitFor([&] {
        auto log = live.log();
        for (const Happening& h : *log)
          if (h.text == text) return true;
        return false;
      });
    };
    CHECK(noted("Game console moved from Study rack, port 4 to Study rack, port 6"));
    CHECK(noted("Hallway went offline"));
    auto port7 = [&](const std::string& as) {
      {
        std::lock_guard<std::mutex> lk(s.mu);
        s.twist = [&fast, as](const std::string& p, fc::HttpReply& r) {
          if (p.find("stat/device") != std::string::npos) r.body = replaced(r.body, fast, as);
          return true;
        };
      }
      live.refresh();
    };
    CHECK(speed(live) == std::pair(10000, 0));
    port7(slow);  // a computer that slows down may just be asleep, so that waits
    CHECK(waitFor([&] { return speed(live).first == 1000; }) && speed(live).second == 0);
    Live::patience = 0;
    CHECK(noted("Core, port 7 dropped to 1 Gbps. It was at 10 Gbps.") && speed(live) == std::pair(1000, 10000));
    port7(fast);
    CHECK(noted("Core, port 7 is back at 10 Gbps") && speed(live) == std::pair(10000, 0));
    port7(out);  // unplugged, and back in with a worse cable
    CHECK(waitFor([&] { return speed(live).first == 0; }));
    port7(slow);
    CHECK(waitFor([&] { return speed(live) == std::pair(1000, 10000); }));
    port7(fast);
    CHECK(waitFor([&] { return speed(live) == std::pair(10000, 0); }));
    CHECK(waitFor([&] { auto n = live.net(); return n->device("02:00:5e:10:00:05")->online(); }));
    {
      std::lock_guard<std::mutex> lk(s.mu);
      s.twist = [&](const std::string&, fc::HttpReply& r) {
        r.status = 401, r.body = "{}";
        return true;
      };
    }
    CHECK(waitFor([&] { return live.link().phase == Link::Refused; }));
    const int before = s.asked;
    Sleep(1500);
    CHECK(s.asked - before <= 4);  // a console that says no is not hammered
    CHECK(live.net()->online == 41);  // and what was known is kept
    {
      std::lock_guard<std::mutex> lk(s.mu);
      s.twist = [&](const std::string& p, fc::HttpReply& r) {
        if (p.find("wifi-connectivity") != std::string::npos) r.status = 404, r.body = "";
        if (p.find("network_status") != std::string::npos) r.body = "<html>";
        return true;
      };
    }
    live.refresh();
    CHECK(waitFor([&] { return live.link().phase == Link::Live && live.net()->missing.count("joins") == 1; }));
    {
      std::lock_guard<std::mutex> lk(s.mu);
      s.twist = [&](const std::string&, fc::HttpReply& r) {
        r = {};
        r.error = "The connection was cut off";
        return true;
      };
    }
    CHECK(waitFor([&] { return live.link().phase == Link::Trouble; }) && live.link().text == "The console isn't answering. The connection was cut off.");
    s.mu.lock();
    s.twist = nullptr;
    s.mu.unlock();
    CHECK(waitFor([&] { return live.link().phase == Link::Live; }, 12));  // and it finds its way back by itself
    live.visible(false);
    Sleep(1200);
    const int quiet = s.asked;
    Sleep(2000);
    CHECK(s.asked - quiet <= 3);
    CHECK(changes > 10);
  }
  std::string kept;
  CHECK(fc::readFile(file, kept) && kept.find("Hallway went offline") != std::string::npos);
  {
    Live again(demoSource(), file, nullptr);
    bool found = false;
    for (const Happening& h : *again.log()) found |= h.text == "Hallway went offline" && h.weight == 2 && std::fabs(h.t - began) < 60;
    CHECK(found);
  }
  // While the app was closed, a cable got slower and a device got new firmware.
  auto house = [&](bool isSlow) {
    auto h = std::make_unique<Script>();
    h->twist = [&fast, &slow, isSlow](const std::string& p, fc::HttpReply& r) {
      if (p.find("stat/device") == std::string::npos) return true;
      r.body = replaced(r.body, "\"displayable_version\":\"8.0.33\"", "\"displayable_version\":\"8.0.34\"");
      if (isSlow) r.body = replaced(r.body, fast, slow);
      return true;
    };
    return h;
  };
  auto count = [](const Live& l, const char* part) {
    int c = 0;
    for (const Happening& h : *l.log()) c += h.text.find(part) != std::string::npos;
    return c;
  };
  {
    Live again(house(true), file, nullptr);
    CHECK(waitFor([&] { return again.net()->online == 41 && speed(again) == std::pair(1000, 10000); }));
    CHECK(count(again, " was updated to 8.0.34") == 3 && count(again, "Core, port 7 dropped to 1 Gbps") == 3);
  }
  {
    Live again(house(false), file, nullptr);
    CHECK(waitFor([&] { return count(again, "Core, port 7 is back at 10 Gbps") == 3; }) && speed(again) == std::pair(10000, 0));
    CHECK(waitFor([&] { auto n = again.net(); return n->fetched.count("past") && n->fetched.count("networks"); }));
    Sleep(300);
  }
  {  // opened again on the same file: nothing is noted twice
    Live again(house(false), file, nullptr);
    const size_t had = again.log()->size();
    CHECK(waitFor([&] { auto n = again.net(); return n->online == 41 && n->fetched.count("past") && n->fetched.count("networks"); }));
    Sleep(300);
    CHECK(again.log()->size() == had);
  }
  Live::patience = 600;
  DeleteFileW(file.c_str());
}

/** The app's own reader against a real console. Prints how much came back, never what. */
static int real(const char* envPath) {
  std::string env, host, key;
  if (!fc::readFile(fc::wide(envPath), env)) return printf("cannot read that file\n"), 1;
  for (std::string l : fc::split(env, '\n')) {
    l = fc::trim(l);
    const size_t eq = l.find('=');
    if (eq == std::string::npos) continue;
    std::string v = fc::trim(l.substr(eq + 1));
    if (v.size() > 1 && (v[0] == '"' || v[0] == '\'')) v = v.substr(1, v.size() - 2);
    if (fc::trim(l.substr(0, eq)) == "UNIFI_HOST") host = v;
    if (fc::trim(l.substr(0, eq)) == "UNIFI_API_KEY") key = v;
    fc::wipe(v), fc::wipe(l);
  }
  fc::wipe(env);
  if (fc::startsWith(host, "https://")) host = host.substr(8);
  int port = 443;
  if (const size_t c = host.find(':'); c != std::string::npos) port = atoi(host.c_str() + c + 1), host = host.substr(0, c);
  fc::HttpsReader look(host, port);
  const fc::HttpReply seen = look.look("/api/system");
  printf("a console: %s, certificate seen: %s, found as this PC's gateway: %s\n", seen.ok() ? "yes" : "no", seen.cert.empty() ? "no" : "yes", fc::defaultGateway() == host ? "yes" : "no");
  if (!seen.ok()) return 1;
  Live live(consoleSource(host, port, seen.cert, key), L"", nullptr);
  fc::wipe(key);
  const double t0 = fc::nowSec();
  waitFor([&] { return !live.net()->devices.empty() && live.net()->online > 0; }, 10);
  printf("first picture after %.0f ms\n", (fc::nowSec() - t0) * 1000);
  waitFor([&] { live.want("neighbours", 10), live.want("scans", 10); return live.net()->fetched.size() + live.net()->missing.size() >= 20; }, 20);
  printf("everything after %.0f ms\n", (fc::nowSec() - t0) * 1000);
  Sleep(12000);
  auto n = live.net();
  const Link l = live.link();
  int up = 0, ports = 0, radios = 0, vaps = 0, unnamed = 0, placed = 0, networked = 0, rated = 0, upnp = 0, mine = 0, zoned = 0, sig = 0;
  for (const Device& d : n->devices) {
    printf("  device: kind %d, %zu ports, %zu radios, %zu names on the air, model known %d, hangs off a known device %d, temp %d, cpu %d, poe budget %d, bays %zu\n", static_cast<int>(d.kind), d.ports.size(), d.radios.size(), d.vaps.size(), d.model != d.code, n->device(d.upMac) != nullptr, d.temp > -200, d.cpu >= 0, d.poeBudget > 0, d.disks.size());
    ports += static_cast<int>(d.ports.size()), radios += static_cast<int>(d.radios.size()), vaps += static_cast<int>(d.vaps.size());
    for (const Port& p : d.ports) up += p.up;
  }
  for (const Client& c : n->clients) {
    if (!c.online) continue;
    unnamed += c.name.empty() && c.host.empty(), placed += n->device(c.at) != nullptr, networked += n->network(c.networkId) != nullptr, rated += c.down + c.up > 0;
    sig += !c.wired && c.signal < 0 && c.band != Band::None && c.channel > 0 && c.toMbps > 0;
  }
  for (const Forward& f : n->forwards) upnp += f.upnp;
  for (const Policy& p : n->policies) mine += !p.builtin, zoned += n->zone(p.from.zoneId) && n->zone(p.to.zoneId);
  printf("phase %d, %d answers, %.0f ms each, beat %.2f s\n", l.phase, l.answers, l.ms, live.beat());
  printf("%zu devices, %d ports (%d up), %d radios, %d on air\n", n->devices.size(), ports, up, radios, vaps);
  printf("%d clients online (%d wireless, %d with full radio facts), %zu in all; without a name %d, on a known device %d, on a known network %d, moving something %d, facts %zu\n", n->online, n->wireless, sig, n->clients.size(), unnamed, placed, networked, rated, n->facts.size());
  printf("%zu lines (%d active, up %d, isp known %d, sold speed known %d), %zu networks, %zu wifi names\n", n->wans.size(), n->line1() ? n->line1()->active : 0, n->line1() ? n->line1()->up : 0, n->line1() && !n->line1()->isp.empty(), n->line1() && n->line1()->capDown > 0, n->networks.size(), n->wlans.size());
  printf("%zu zones, %zu policies (%d of the owner's, %d between known zones), grid %zu, %zu forwards (%d by upnp)\n", n->zones.size(), n->policies.size(), mine, zoned, n->grid.size(), n->forwards.size(), upnp);
  printf("%zu neighbours, %zu scans, %zu line points, %zu speed tests, %zu alerts, %zu failed joins, health %d\n", n->neighbours.size(), n->scans.size(), n->line.size(), n->speeds.size(), n->alerts.size(), n->joins.troubles.size(), n->health);
  printf("internet samples in the last 10 s: %zu\n", live.internet(fc::unixNow() - 10).size());
  for (auto& [k, v] : n->missing) printf("missing: %s, %s\n", k.c_str(), v.c_str());
  // The whole grid and every pair of kinds of ends, judged without falling over.
  std::map<int, int> reaches, answers;
  for (const Zone& a : n->zones)
    for (const Zone& b : n->zones) reaches[static_cast<int>(reach(*n, a.id, b.id))]++;
  for (const Client& c : n->clients) {
    answers[tryConnection(*n, {End::Client, c.mac}, {End::Internet, ""}, "tcp", 443).answer]++;
    answers[tryConnection(*n, {End::Internet, ""}, {End::Client, c.mac}, "tcp", 443).answer]++;
    answers[tryConnection(*n, {End::Client, c.mac}, {End::Gateway, ""}, "udp", 53).answer]++;
  }
  printf("grid: never %d, all %d, some %d, nothing %d; trials: unknown %d, allowed %d, blocked %d, direct %d\n", reaches[0], reaches[1], reaches[2], reaches[3], answers[0], answers[1], answers[2], answers[3]);
  return 0;
}

int main(int argc, char** argv) {
  text();
  oddities();
  reading();
  firewall();
  hiding();
  keepingUp();
  printf("%d checks passed, %d failed\n", g_passed, g_failed);
  for (int i = 1; i + 1 < argc; i++)
    if (!strcmp(argv[i], "--env")) return real(argv[i + 1]) + g_failed;
  return g_failed != 0;
}
