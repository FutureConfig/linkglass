// Tests of everything below the drawing: text and JSON, reading answers, keeping up to date, the firewall.
//   tests.exe                    all of it, on made-up data
//   tests.exe --env <file>       also asks a real console, reading only, and prints counts and types, never values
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
  ask("rest/user", read::records);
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

  // An SFP module without a signal, one that failed, and one that says nothing.
  put(n, R"([{"type":"usw","mac":"02:00:5e:00:00:06","state":1,"adopted":true,"port_table":[{"port_idx":1,"sfp_found":true,"sfp_vendor":"A","sfp_part":"B ","sfp_rxfault":true,"sfp_txfault":false,"sfp_rxpower":"-40.000","sfp_txpower":"nan","sfp_temperature":""},
    {"port_idx":2,"sfp_found":true,"sfp_compliance":"10GBASE-T","sfp_rx_los":false,"sfp_tx_fault":true,"sfp_rxpower":-3.5},{"port_idx":3,"sfp_found":false,"sfp_part":"gone"},{"port_idx":4,"sfp_found":true},
    {"port_idx":5,"sfp_found":true,"sfp_vendor":"UbiquitiNetworks","sfp_part":"EX-DAC-10"},{"port_idx":6,"sfp_found":true,"sfp_vendor":"Ubiquiti Inc.","sfp_part":"EX-RJ45-10","sfp_compliance":"10GBase-T"},
    {"port_idx":7,"sfp_found":true,"sfp_vendor":"UBNT","sfp_part":"EX-MM-10","sfp_rx_los":false,"sfp_rxpower":"-3.7","sfp_txpower":"-2.2"},{"port_idx":8,"sfp_found":true,"sfp_vendor":"UBNT","sfp_part":"EX-RJ45-1"}]}])", read::devices);
  const Device* sfp = n.device("02:00:5e:00:00:06");
  CHECK(sfp->port(1)->module->name == "A B" && sfp->port(1)->module->lost && !sfp->port(1)->module->fault && sfp->port(1)->module->rx == -40 && !sfp->port(1)->module->tx && !sfp->port(1)->module->temp);
  CHECK(sfp->port(2)->module->type == "10GBASE-T" && !sfp->port(2)->module->lost && sfp->port(2)->module->fault && sfp->port(2)->module->rx == -3.5 && !sfp->port(3)->module && sfp->port(4)->module && sfp->port(4)->module->name.empty() && sfp->port(4)->module->type.empty());
  auto is = [&](int port, const char* name, const char* type) { return sfp->port(port)->module->name == name && sfp->port(port)->module->type == type; };
  CHECK(is(5, "Ubiquiti EX-DAC-10", "DAC") && is(6, "Ubiquiti EX-RJ45-10", "10GBASE-T") && is(7, "Ubiquiti EX-MM-10", "Optical") && is(8, "Ubiquiti EX-RJ45-1", ""));

  {  // Who comes and goes: one listed twice, one without a time, and nobody else to say who was here.
    const std::string a = "02:00:5e:00:01:01", b = "02:00:5e:00:01:02", old = "02:00:5e:00:01:03";
    Net m;
    put(m, R"([{"mac":"02:00:5e:00:01:01","hostname":"a"},{"mac":"02:00:5e:00:01:01","hostname":"a"},{"mac":"02:00:5e:00:01:02","hostname":"b","last_seen":5}])", read::clients);
    CHECK(m.clients.size() == 2 && m.online == 2);
    put(m, "[]", read::clients);
    CHECK(m.clients.size() == 2 && !m.online && m.client(a)->seen > fc::unixNow() - 5 && m.client(b)->seen == 5);
    put(m, "[]", read::clients);
    CHECK(m.clients.size() == 1 && m.client(a));
    // Blocked long ago: listed until its record goes, by the name it has there.
    put(m, R"([{"_id":"x","mac":"02:00:5e:00:01:03","name":"Old phone","hostname":"old","blocked":true}])", read::records);
    put(m, "[]", read::clients);
    CHECK(m.clients.size() == 2 && m.client(old)->kept && nameOf(*m.client(old)) == "Old phone" && !m.client(old)->seen);
    put(m, R"([{"_id":"x","mac":"02:00:5e:00:01:03","name":"","hostname":"old","blocked":true}])", read::records);
    CHECK(nameOf(*m.client(old)) == "old");
    put(m, "[]", read::records);
    CHECK(m.clients.size() == 1);
  }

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
  for (const Check& k : checks(n, {}, t)) said |= k.name == "Outages" && k.value == "2 in the last 24 h, up to 15 min in total";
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
  {  // what is in the SFP ports: only a module with a laser has readings, and the gateway puts them differently
    const Device *core = n.device("02:00:5e:10:00:02"), *gate = n.gateway();
    auto about = [](double a, double b, double by) { return std::fabs(a - b) <= by; };
    const auto sr = core->port(2)->module, copper = core->port(7)->module, dac = core->port(5)->module, wan = gate->port(10)->module;
    CHECK(sr && sr->name == "Example Optics SR-10G-850" && sr->type == "10GBASE-SR" && sr->serial == "EX202754" && about(sr->tx, -2.4, 0.1) && about(sr->rx, -3, 0.2) && about(sr->bias, 7, 0.2) && about(sr->volts, 3.3, 0.02) && about(sr->temp, 42, 1) && !sr->lost && !sr->fault);
    CHECK(copper && copper->type == "10GBASE-T" && !copper->tx && !copper->rx && !copper->temp && dac && dac->type == "DAC" && !core->port(3)->module && !rack->port(3)->module);
    CHECK(wan && wan->type == "Optical" && about(wan->rx, -6.3, 0.2) && about(wan->temp, 47, 1.1));
  }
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
    for (auto f : {read::devices, read::gateway, read::clients, read::clientFacts, read::past, read::records, read::networks, read::wlans, read::zones, read::grid, read::policies, read::forwards, read::neighbours, read::scans, read::line, read::speeds, read::joins,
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
  CHECK(portsText("80,443,8000-8100") == "80, 443 and 8000\xE2\x80\x93" "8100");
  Net n = demoNet();
  auto who = [&](const char* s) { return End{End::Client, macNamed(n, s)}; };
  const End web{End::Internet, ""}, gate{End::Gateway, ""};
  auto t = [&](End a, End b, const char* proto, int port) { return tryConnection(n, a, b, proto, port); };
  CHECK(t(web, who("VAULT"), "tcp", 8096).answer == Trial::Allowed);
  CHECK(t(web, who("VAULT"), "udp", 8096).answer == Trial::Blocked);
  CHECK(t(web, who("VAULT"), "tcp", 22).verdict == "Blocked. No port forward for TCP 22 to VAULT.");
  Net less = n;  // what the console didn't list can't decide anything
  less.fetched.erase("forwards"), less.forwards.clear();
  CHECK(tryConnection(less, web, who("VAULT"), "tcp", 8096).answer == Trial::Unknown && tryConnection(less, who("ATLAS"), web, "tcp", 443).answer == Trial::Allowed);
  less = n, less.fetched.erase("policies"), less.policies.clear();
  CHECK(tryConnection(less, who("ATLAS"), web, "tcp", 443).answer == Trial::Unknown && tryConnection(less, web, who("VAULT"), "tcp", 8096).answer == Trial::Unknown);
  Trial mc = t(web, who("FORGE"), "tcp", 7777);  // forwarded, but no policy lets it in
  CHECK(mc.answer == Trial::Blocked && mc.verdict == "Blocked by custom policy \xE2\x80\x9C" "Block everything else\xE2\x80\x9D." && mc.steps.front().mark == 1);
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
  CHECK(rules.size() >= 4 && describe(n, *rules[0]) == "TCP 8096 to VAULT" && describe(n, *rules[2]) == "Any traffic");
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

static bool has(const std::string& s, const char* what) { return s.find(what) != std::string::npos; }

/** Remembers what it was asked. */
class Echo : public Source {
 public:
  std::string asked, said;
  int sent = 0;
  fc::HttpReply ask(const std::string& path, const std::string& body, int ms) override {
    said = body;
    return get(path, ms);
  }
  fc::HttpReply send(fc::HttpsWriter::Method, const std::string& path, const std::string&) override {
    sent++;
    return get(path, 0);
  }
  std::string other;  // an answer in place of the usual one
  fc::HttpReply get(const std::string& path, int) override {
    asked = path;
    fc::HttpReply r;
    r.status = 200;
    if (!other.empty()) {
      r.body = other;
      return r;
    }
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
  // The policies Linkglass makes carry a client's name and address: both are replaced, and it still knows its own.
  echo.other = R"x([{"name":"Dana's phone","mac":"9c:05:d6:11:22:34"},{"name":"Block internet: Dana's phone (9c:05:d6:11:22:34)"},{"name":"Block internet: Dana (work) (9C:05:D6:11:22:34)"},{"name":"Dana 10.4.7.20"},{"name":"9c:05:d6:11:22:34 Dana"},{"name":"10.4.7.20"},{"name":"Block internet: Dana"},{"policies":[{"name":"Block internet: Dana's phone (9c:05:d6:11:22:34)"}]},{"last_uplink_name":"Dana's switch","connection_network_name":"Dana's network","uplink":{"uplink_device_name":"Dana's switch"},"destination":{"id":"dana.example.com","domains":["dana.example.com"]}}])x";
  const std::string b = src->get("/firewall-policies", 0).body;
  fc::JsonDoc e(b);
  const fc::Json rows = e.root();
  const std::string phone = rows[size_t(0)]["name"].str(), at = rows[size_t(0)]["mac"].str();
  CHECK(!has(fc::lower(b), "dana") && !has(fc::lower(b), "9c:05") && !has(b, "10.4.") && !phone.empty() && at.size() == 17);
  CHECK(rows[1]["name"].str() == "Block internet: " + phone + " (" + at + ")" && fc::startsWith(rows[2]["name"].view(), "Block internet: ") && has(rows[2]["name"].str(), (" (" + at + ")").c_str()) && !rows[3]["name"].view().empty());
  CHECK(rows[7]["policies"][size_t(0)]["name"].str() == rows[1]["name"].str());
  CHECK(rows[8]["last_uplink_name"].str() == rows[8]["uplink"]["uplink_device_name"].str() && rows[8]["destination"]["domains"][size_t(0)].str().size() > 3 && !rows[8]["destination"]["id"]);
  echo.other.clear();
  src->get("/stat/device/" + o["mac"].str(), 0);
  CHECK(echo.asked == "/stat/device/9c:05:d6:11:22:33");  // the console is asked about the real one

  {  // a blocked client of the demo, seen through it
    auto home = demoSource();
    const std::string tv = macNamed(demoNet(), "Living room TV");
    CHECK(apply(*home, demoNet(), {Change::Internet, tv, 0, false}).how == Outcome::Done);
    auto hidden = maskedSource(std::move(home));
    const Net n = everything(*hidden);
    int blocks = 0;
    for (const Client& c : n.clients)
      if (const Policy* p = blockOf(n, c.mac)) blocks += p->name == "Block internet: " + nameOf(c) + " (" + c.mac + ")" && !has(p->name, "TV") && tryConnection(n, {End::Client, c.mac}, {End::Internet}, "tcp", 443).decided == p->id;
    CHECK(blocks == 1);
  }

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
  std::vector<std::string> questions;
  fc::HttpReply ask(const std::string& path, const std::string& body, int ms) override {
    fc::HttpReply r = house->ask(path, body, ms);
    std::lock_guard<std::mutex> lk(mu);
    questions.push_back(body);
    if (twist) twist(path, r);
    return r;
  }
  /** Every change that was sent: "PUT /proxy/... {...}". */
  std::vector<std::string> sent;
  std::function<bool(const std::string&, fc::HttpReply&)> meddle;  // true: the house never hears of it
  bool lost = false;  // it does what it is told, but the answer never arrives
  fc::HttpReply send(fc::HttpsWriter::Method m, const std::string& path, const std::string& body) override {
    static const char* const names[] = {"POST ", "PUT ", "PATCH ", "DELETE "};
    fc::HttpReply r;
    std::lock_guard<std::mutex> lk(mu);
    sent.push_back(names[m] + path + " " + body);
    if (meddle && meddle(sent.back(), r)) return r;
    if (!lost) return house->send(m, path, body);
    house->send(m, path, body);
    r.sent = true;
    return r;
  }
};
static bool waitFor(const std::function<bool()>& f, double seconds = 8) {
  for (const double end = fc::nowSec() + seconds; fc::nowSec() < end; Sleep(10))
    if (f()) return true;
  return false;
}
static std::string replaced(std::string s, const std::string& a, const std::string& b) {
  for (size_t p = 0; !a.empty() && (p = s.find(a, p)) != std::string::npos; p += b.size()) s.replace(p, a.size(), b);
  return s;
}

/** A connected app to try changes on. */
struct Bench {
  std::unique_ptr<Script> owned = std::make_unique<Script>();
  Script& s = *owned;
  Live live{std::move(owned), L"", nullptr};
  Bench() {
    CHECK(waitFor([&] { auto n = live.net(); return n->told("devices") && n->told("clients") && n->told("wlans") && n->told("policies") && n->told("zones") && n->told("networks") && n->told("system"); }));
  }
  Changing run(const Change& c) {
    {
      std::lock_guard<std::mutex> lk(s.mu);
      s.sent.clear();
    }
    CHECK(live.change(c));
    CHECK(waitFor([&] { return live.changing()->phase > Changing::Waiting; }, 20));
    return *live.changing();
  }
  std::vector<std::string> sent() {
    std::lock_guard<std::mutex> lk(s.mu);
    return s.sent;
  }
  /** From now on the console's answers look like this. */
  void twist(std::function<bool(const std::string&, fc::HttpReply&)> f) {
    std::lock_guard<std::mutex> lk(s.mu);
    s.twist = std::move(f);
  }
  /** And this happens to what is sent. */
  void meddle(std::function<bool(const std::string&, fc::HttpReply&)> f) {
    std::lock_guard<std::mutex> lk(s.mu);
    s.meddle = std::move(f);
  }
  Policy policyNamed(const char* name, const char* from) {
    auto n = live.net();
    for (const Policy& p : n->policies)
      if (p.name == name && zoneName(*n, p.from.zoneId) == from) return p;
    return Policy{};
  }
  /** The last line of the log about a change, and how many there are. */
  std::pair<std::string, int> lastNote() {
    std::pair<std::string, int> v;
    auto log = live.log();
    for (const Happening& h : *log)
      if (h.kind == Happening::Changed) v.first = h.text, v.second++;
    return v;
  }
};

static void changing() {
  printf("changing things\n");
  Bench b;
  Script& s = b.s;
  Live& live = b.live;
  const std::string rack = "02:00:5e:10:00:03", loft = "02:00:5e:10:00:06", gate = "02:00:5e:10:00:01";
  auto run = [&](const Change& c) { return b.run(c); };
  auto sent = [&] { return b.sent(); };
  auto policyNamed = [&](const char* name, const char* from) { return b.policyNamed(name, from); };

  // A Wi-Fi network: only that one setting is sent, and the password isn't.
  const Change off{Change::Wifi, "wlan-2", 0, false};
  CHECK(question(*live.net(), off) == "Disable Wi-Fi network \xE2\x80\x9CRivera Guest\xE2\x80\x9D?" && effects(*live.net(), off).size() == 2 && verb(*live.net(), off) == "Disable");
  CHECK(live.change(off) && !live.change(off));  // one at a time
  CHECK(waitFor([&] { return live.changing()->phase > Changing::Waiting; }));
  Changing r = *live.changing();
  CHECK(r.phase == Changing::Done && r.text.empty() && !live.net()->wlan("wlan-2")->on && live.net()->wlan("wlan-0")->on);
  auto out = sent();
  CHECK(out == std::vector<std::string>{R"(PUT /proxy/network/api/s/default/rest/wlanconf/wlan-2 {"enabled":false})"});
  r = run({Change::Wifi, "wlan-2", 0, false});  // is so already
  CHECK(r.phase == Changing::Done && sent().empty());
  CHECK(run({Change::Wifi, "wlan-2", 0, true}).phase == Changing::Done && live.net()->wlan("wlan-2")->on);

  // Policies.
  const Policy vacuum = policyNamed("Vacuum stays home", "Things");
  CHECK(run({Change::Policy, vacuum.id, 0, false}).phase == Changing::Done && !live.net()->policy(vacuum.id)->on);
  CHECK(sent().size() == 1 && has(sent()[0], "PUT /proxy/network/integration/v1/sites/site-1/firewall/policies/of-") && has(sent()[0], "\"enabled\":false"));
  CHECK(run({Change::Policy, vacuum.id, 0, true}).phase == Changing::Done && live.net()->policy(vacuum.id)->on);
  CHECK(run({Change::Logging, vacuum.id, 0, true}).phase == Changing::Done && live.net()->policy(vacuum.id)->log);
  CHECK(sent().size() == 1 && fc::startsWith(sent()[0], "PATCH ") && has(sent()[0], " {\"loggingEnabled\":true}"));
  CHECK(run({Change::Reporting, vacuum.id, 0, false}).phase == Changing::Done && !live.net()->policy(vacuum.id)->reports);
  Change c{Change::Policy, policyNamed("Allow All Traffic", "Home").id, 0, false};
  CHECK(barred(*live.net(), c) == "Built-in policies can't be disabled.");
  r = run(c);
  CHECK(r.phase == Changing::Failed && has(r.text, "Nothing was changed.") && sent().empty());

  // Keeping a client off the internet, and letting it back on.
  const std::string tv = macNamed(*live.net(), "Living room TV");
  CHECK(!blockOf(*live.net(), tv) && barred(*live.net(), {Change::Internet, tv, 0, true}) == "Linkglass has no policy that blocks this client.");
  r = run({Change::Internet, tv, 0, false});
  out = sent();
  CHECK(r.phase == Changing::Done && r.text.empty() && blockOf(*live.net(), tv) && !blockOf(*live.net(), macNamed(*live.net(), "Ava's iPad")));
  CHECK(out.size() == 2 && has(out[0], "POST ") && has(out[0], "\"macAddresses\":[\"02:00:5e:20:00:04\"]") && has(out[0], "\"destination\":{\"zoneId\":\"zone-ext-0\"}") && has(out[0], "\"source\":{\"zoneId\":\"zone-ext-2\""));
  CHECK(has(out[1], "PUT ") && has(out[1], "/firewall/policies/ordering?sourceFirewallZoneId=zone-ext-2&destinationFirewallZoneId=zone-ext-0 {\"orderedFirewallPolicyIds\":{\"beforeSystemDefined\":[\"of-pol-own-1\",") && has(out[1], "\"afterSystemDefined\":[]}}"));
  {  // it comes before the policy that would have let the TV out
    auto n = live.net();
    int block = 0, allow = 0;
    for (const Policy& p : n->policies) {
      if (&p - n->policies.data() == blockOf(*n, tv) - n->policies.data()) block = p.index;
      if (p.name == "TV and speakers") allow = p.index;
    }
    CHECK(block && allow && block < allow);
  }
  CHECK(barred(*live.net(), {Change::Internet, tv, 0, false}) == "Internet access is already blocked.");
  CHECK(run({Change::Internet, tv, 0, true}).phase == Changing::Done && !blockOf(*live.net(), tv) && sent().size() == 1 && fc::startsWith(sent()[0], "DELETE "));

  // A port's power, and restarts.
  CHECK(barred(*live.net(), {Change::PowerCycle, rack, 3}) == "This port isn't supplying power." && barred(*live.net(), {Change::PowerCycle, rack, 25}) == "This port doesn't supply PoE.");
  c = {Change::PowerCycle, rack, 11};
  CHECK(effects(*live.net(), c).size() == 1 && has(effects(*live.net(), c)[0], "Porch camera restarts."));
  CHECK(run(c).phase == Changing::Done && sent().size() == 1 && has(sent()[0], "/devices/dev-ext-2/interfaces/ports/11/actions {\"action\":\"POWER_CYCLE\"}"));
  c = {Change::Restart, rack};
  std::string all = fc::join(effects(*live.net(), c), " ");
  CHECK(question(*live.net(), c) == "Restart Study rack?" && has(all, "2 devices (Hallway and Loft) lose their connection") && !has(all, "Linkglass is disconnected"));
  CHECK(has(fc::join(effects(*live.net(), {Change::Restart, gate}), " "), "Linkglass is disconnected") && below(*live.net(), gate).size() == 6);
  {  // who is cut off by it
    auto n = live.net();
    const std::string ipad = macNamed(*n, "Ava's iPad"), forge = macNamed(*n, "FORGE"), lamp = macNamed(*n, "Desk lamp");
    CHECK(cutsOff(*n, {Change::Restart, loft}, ipad) && cutsOff(*n, {Change::Restart, rack}, ipad) && cutsOff(*n, {Change::PowerCycle, rack, 24}, ipad) && !cutsOff(*n, {Change::PowerCycle, rack, 2}, ipad) && !cutsOff(*n, {Change::Restart, rack}, forge));
    CHECK(cutsOff(*n, {Change::Wifi, "wlan-0", 0, false}, ipad) && !cutsOff(*n, {Change::Wifi, "wlan-1", 0, false}, ipad) && cutsOff(*n, {Change::Wifi, "wlan-1", 0, false}, lamp) && !cutsOff(*n, {Change::Wifi, "wlan-0", 0, true}, ipad) && cutsOff(*n, {Change::Internet, forge, 0, false}, forge));
  }
  CHECK(run({Change::Restart, loft}).phase == Changing::Done && sent().size() == 1 && has(sent()[0], "POST /proxy/network/integration/v1/sites/site-1/devices/dev-ext-5/actions {\"action\":\"RESTART\"}"));
  CHECK(waitFor([&] { live.refresh(); Sleep(200); return !live.net()->device(loft)->online(); }, 12));
  CHECK(barred(*live.net(), {Change::Restart, loft}) == "The device is offline.");
  {
    int noted = 0, restart = 0;
    auto log = live.log();
    for (const Happening& h : *log) noted += h.kind == Happening::Changed, restart += h.text == "Loft: restart requested via Linkglass" && h.mac == loft;
    CHECK(noted == 10 && restart == 1);
  }

  // When it goes wrong. Never sent a second time, whatever happens.
  auto broken = [&](std::function<bool(fc::HttpReply&)> f) {
    b.meddle([f](const std::string&, fc::HttpReply& a) { return f(a); });
    const Changing x = run({Change::Wifi, "wlan-1", 0, false});
    CHECK(sent().size() == 1 && live.net()->wlan("wlan-1")->on);
    return x;
  };
  r = broken([](fc::HttpReply& a) { a.sent = true, a.status = 400, a.body = R"({"statusCode":400,"message":"'name' must not be blank"})"; return true; });
  CHECK(r.phase == Changing::Failed && r.text == "The console rejected the change (error 400): 'name' must not be blank");
  CHECK(named(*live.net(), r.what, r.text) == "Wi-Fi network Rivera Things: the console rejected the change (error 400): 'name' must not be blank" && named(*live.net(), {Change::Internet, tv, 0, false}, "TLS isn't available.") == "Living room TV: TLS isn't available.");
  r = broken([](fc::HttpReply& a) { a.sent = true, a.status = 403; return true; });
  CHECK(r.phase == Changing::Failed && has(r.text, "API key isn't allowed"));
  r = broken([](fc::HttpReply& a) { a.error = "The connection was refused"; return true; });
  CHECK(r.phase == Changing::Failed && r.text == "The connection was refused. Nothing was changed.");
  // Without an answer it looks for itself.
  Live::settling = 2;
  r = broken([](fc::HttpReply& a) { a.sent = true; return true; });
  CHECK(r.phase == Changing::Unsure && r.text == "The console didn't confirm the change and still reports the previous setting.");
  r = broken([](fc::HttpReply& a) { a.sent = true, a.status = 502; return true; });
  CHECK(r.phase == Changing::Unsure && r.text == "The console returned error 502 and still reports the previous setting.");
  r = broken([](fc::HttpReply& a) { a.sent = true, a.status = 200; return true; });  // says yes, does nothing
  CHECK(r.phase == Changing::Unsure && r.text == "The console accepted the change but still reports the previous setting.");
  {
    std::lock_guard<std::mutex> lk(s.mu);
    s.meddle = nullptr, s.lost = true;
  }
  for (bool on : {false, true}) {  // it was applied, only the answer went missing
    r = run({Change::Wifi, "wlan-1", 0, on});
    CHECK(r.phase == Changing::Done && r.text.empty() && sent().size() == 1 && live.net()->wlan("wlan-1")->on == on);
  }
  {  // a device that is told to restart can't be looked at: that stays open
    r = run({Change::PowerCycle, rack, 24});
    CHECK(r.phase == Changing::Unsure && r.text == "The console didn't confirm the change. Check whether it was applied before trying again." && sent().size() == 1);
  }
  {
    std::lock_guard<std::mutex> lk(s.mu);
    s.lost = false;
  }
  {  // another network under the same id: hands off
    std::lock_guard<std::mutex> lk(s.mu);
    s.meddle = nullptr;
    s.twist = [](const std::string& p, fc::HttpReply& a) { if (has(p, "rest/wlanconf")) a.body = replaced(a.body, "Rivera Things", "Somebody else"); return true; };
  }
  // (What is known has to be from before that. In the end it is read again, with the other name.)
  r = run({Change::Wifi, "wlan-1", 0, false});
  CHECK(r.phase == Changing::Failed && r.text == "The Wi-Fi network has been renamed on the console in the meantime. Check it and try again. Nothing was changed." && sent().empty());
  {
    std::lock_guard<std::mutex> lk(s.mu);
    s.twist = [](const std::string& p, fc::HttpReply& a) { if (has(p, "rest/wlanconf")) a.body = replaced(a.body, "wlan-1", "wlan-9"); return true; };
  }
  r = run({Change::Wifi, "wlan-1", 0, false});
  CHECK(r.phase == Changing::Failed && has(r.text, " Nothing was changed.") && sent().empty());
  {
    std::lock_guard<std::mutex> lk(s.mu);
    s.twist = nullptr;
  }
  CHECK(waitFor([&] { live.refresh(); return live.net()->wlan("wlan-1") && live.net()->wlan("wlan-1")->name == "Rivera Things"; }));
  {  // a setting that changed along with it is reported
    std::lock_guard<std::mutex> lk(s.mu);
    s.twist = [&](const std::string& p, fc::HttpReply& a) { if (has(p, "rest/wlanconf") && !s.sent.empty()) a.body = replaced(a.body, "\"name\":\"Rivera Things\"", "\"name\":\"Rivera Things\",\"hide_ssid\":true"); return true; };
  }
  r = run({Change::Wifi, "wlan-1", 0, false});
  CHECK(r.phase == Changing::Done && r.text == "Other settings of this network changed too: hide_ssid.");
}

/** What a real console does that the demo doesn't: answers go missing, and other people change things too. */
static void disturbed() {
  printf("changing things, disturbed\n");
  Bench b;
  Script& s = b.s;
  Live& live = b.live;
  Live::settling = 2;
  const std::string late = "The policy couldn't be moved to the top of the list. An earlier policy may still allow some traffic.";
  auto failing = [](fc::HttpReply& a) { a.status = 500, a.body.clear(); return true; };

  // The change is made, and then the console can't be asked for a moment, or for longer. It is never called unchanged.
  int fail = 1;
  b.twist([&](const std::string& p, fc::HttpReply& a) { return has(p, "rest/wlanconf") && !s.sent.empty() && fail-- > 0 ? failing(a) : true; });
  Changing r = b.run({Change::Wifi, "wlan-1", 0, false});
  CHECK(r.phase == Changing::Done && r.text == "The change was accepted, but the other settings of this network couldn't be compared." && !live.net()->wlan("wlan-1")->on);
  CHECK(b.lastNote() == std::pair(std::string("Wi-Fi network Rivera Things disabled via Linkglass"), 1));
  fail = 1000;
  r = b.run({Change::Wifi, "wlan-1", 0, true});
  CHECK(r.phase == Changing::Unsure && r.text == "The console accepted the change, but its settings couldn't be read again to check it." && b.lastNote() == std::pair(std::string("Wi-Fi network Rivera Things enabled via Linkglass"), 2));
  b.twist(nullptr);
  CHECK(waitFor([&] { live.refresh(); return live.net()->wlan("wlan-1")->on; }));

  // The log tells what was confirmed from what wasn't, and nothing about what was turned down.
  b.meddle([](const std::string&, fc::HttpReply& a) { a.sent = true, a.status = 200; return true; });
  r = b.run({Change::Wifi, "wlan-1", 0, false});
  CHECK(r.phase == Changing::Unsure && b.lastNote() == std::pair(std::string("Wi-Fi network Rivera Things disabled via Linkglass (not confirmed by the console)"), 3));
  b.meddle([](const std::string&, fc::HttpReply& a) { a.sent = true, a.status = 400; return true; });
  CHECK(b.run({Change::Wifi, "wlan-1", 0, false}).phase == Changing::Failed && b.lastNote().second == 3);
  b.meddle(nullptr);

  // The same settings in another order are the same settings.
  auto after = [&](const char* was, const char* is) {
    b.twist([&s, was, is](const std::string& p, fc::HttpReply& a) { if (has(p, "rest/wlanconf")) a.body = replaced(a.body, "\"name\":\"Rivera Things\"", std::string("\"name\":\"Rivera Things\",") + (s.sent.empty() ? was : is)); return true; });
    const Changing x = b.run({Change::Wifi, "wlan-1", 0, !live.net()->wlan("wlan-1")->on});
    CHECK(x.phase == Changing::Done);
    return x.text;
  };
  CHECK(after(R"("x":[1,{"a":"5g","b":2.50},"q"])", R"("x":["q",{"b":2.5,"a":"5g"},1])").empty() && after(R"("x":null)", R"("y":null)").empty());
  CHECK(after(R"("x":[1,1,2])", R"("x":[1,2,2])") == "Other settings of this network changed too: x." && after(R"("x":1,"y":"1")", R"("x":"1","y":"1","z":false)") == "Other settings of this network changed too: x, z.");
  b.twist(nullptr);

  // Blocking a client takes two steps. The first one's answer gets lost, and the second is made all the same.
  const std::string tv = macNamed(*live.net(), "Living room TV");
  const Change block{Change::Internet, tv, 0, false}, allow{Change::Internet, tv, 0, true};
  auto decided = [&] { const Trial t = tryConnection(*live.net(), {End::Client, tv}, {End::Internet}, "tcp", 443); return std::pair(t.answer, live.net()->policy(t.decided) ? live.net()->policy(t.decided)->name : ""); };
  const std::string own = "Block internet: Living room TV (" + tv + ")";
  auto lose = [&](bool on) { std::lock_guard<std::mutex> lk(s.mu); s.lost = on; };
  CHECK(decided() == std::pair(Trial::Allowed, std::string("TV and speakers")));
  lose(true);
  r = b.run(block);
  auto out = b.sent();
  CHECK(r.phase == Changing::Done && r.text.empty() && out.size() == 2 && fc::startsWith(out[0], "POST ") && has(out[1], "/ordering?"));
  CHECK(waitFor([&] { return decided() == std::pair(Trial::Blocked, own); }));
  r = b.run(allow);
  CHECK(r.phase == Changing::Done && b.sent().size() == 1 && decided().first == Trial::Allowed);
  lose(false);

  // The second step doesn't work: the policy is there, but one before it still lets the TV out, and the app says so.
  b.meddle([](const std::string& what, fc::HttpReply& a) { return has(what, "/ordering?") ? a.sent = true, a.status = 500, true : false; });
  r = b.run(block);
  CHECK(r.phase == Changing::Done && !r.works && r.text == overruled(*live.net(), block) && has(r.text, "but \xE2\x80\x9CTV and speakers\xE2\x80\x9D comes before it and still allows internet access."));
  CHECK(blockOf(*live.net(), tv)->on && decided() == std::pair(Trial::Allowed, std::string("TV and speakers")) && b.lastNote().first == "Living room TV: block policy set via Linkglass (not in effect)");
  const int notes = b.lastNote().second;
  CHECK(barred(*live.net(), block).empty() && fc::startsWith(effects(*live.net(), block)[0], "Moves the firewall policy"));
  r = b.run(block);  // once more, and only the second step
  CHECK(r.phase == Changing::Failed && r.text == late && b.sent().size() == 1 && b.lastNote().second == notes);
  b.twist([&](const std::string& p, fc::HttpReply& a) { return has(p, "/ordering?") ? failing(a) : true; });
  r = b.run(block);
  CHECK(r.phase == Changing::Failed && r.text == late && b.sent().empty() && b.lastNote().second == notes);
  b.meddle(nullptr), b.twist(nullptr);
  r = b.run(block);
  CHECK(r.phase == Changing::Done && r.works && r.text.empty() && b.sent().size() == 1 && has(b.sent()[0], "/ordering?") && b.lastNote() == std::pair(std::string("Living room TV: internet access blocked via Linkglass"), notes + 1));
  CHECK(waitFor([&] { return decided() == std::pair(Trial::Blocked, own); }) && barred(*live.net(), block) == "Internet access is already blocked.");
  // Somebody disables it: blocking the client enables it again and makes no other.
  CHECK(b.run({Change::Policy, blockOf(*live.net(), tv)->id, 0, false}).phase == Changing::Done && decided().first == Trial::Allowed && fc::startsWith(effects(*live.net(), block)[0], "Enables the firewall policy"));
  r = b.run(block);
  CHECK(r.phase == Changing::Done && r.text.empty() && b.sent().size() == 1 && has(b.sent()[0], "\"enabled\":true") && decided() == std::pair(Trial::Blocked, own));

  // Somebody adds another client to it, or puts another one in: from then on it isn't Linkglass's to delete.
  b.twist([&](const std::string&, fc::HttpReply& a) { a.body = replaced(a.body, "\"macs\":[\"" + tv + "\"]", "\"macs\":[\"" + tv + "\",\"02:00:5e:20:00:09\"]"); return true; });
  CHECK(waitFor([&] { live.refresh(); return blockOf(*live.net(), tv) && blockOf(*live.net(), tv)->from.values.size() == 2; }));
  r = b.run(allow);
  CHECK(r.phase == Changing::Failed && r.text == "The policy that blocks this client has been edited. Change it in UniFi. Nothing was changed." && b.sent().empty());
  b.twist([&](const std::string&, fc::HttpReply& a) { a.body = replaced(a.body, "\"macs\":[\"" + tv + "\"]", "\"macs\":[\"02:00:5e:20:00:09\"]"); return true; });
  CHECK(waitFor([&] { live.refresh(); return blockOf(*live.net(), tv)->from.values == std::vector<std::string>{"02:00:5e:20:00:09"}; }));
  r = b.run(allow);
  CHECK(r.phase == Changing::Failed && b.sent().empty() && !barred(*live.net(), block).empty());
  b.twist(nullptr);
  CHECK(waitFor([&] { live.refresh(); return blockOf(*live.net(), tv)->from.values == std::vector<std::string>{tv}; }));

  // The second step fails, and then nothing can be read any more: nobody knows whether the TV is blocked, and nobody claims it.
  CHECK(b.run(allow).phase == Changing::Done);
  b.meddle([](const std::string& what, fc::HttpReply& a) { return has(what, "/ordering?") ? a.sent = true, a.status = 500, true : false; });
  b.twist([&](const std::string& p, fc::HttpReply& a) { return has(p, "/default/firewall-policies") && !s.sent.empty() ? failing(a) : true; });
  r = b.run(block);
  CHECK(r.phase == Changing::Unsure && has(r.text, "couldn't be read again") && b.lastNote().first == "Living room TV: internet access blocked via Linkglass (not confirmed by the console)");
  b.meddle(nullptr), b.twist(nullptr);
  CHECK(waitFor([&] { live.refresh(); return blockOf(*live.net(), tv) != nullptr; }) && b.run(block).phase == Changing::Done && decided() == std::pair(Trial::Blocked, own));

  // The TV moves to another network, in another zone: the policy no longer applies to it, and blocking it takes one for that zone.
  auto lives = [&](const char* net) { return waitFor([&] { live.refresh(); const auto n = live.net(); const Client* c = n->client(tv); return c && c->networkId == net; }); };
  b.twist([&](const std::string&, fc::HttpReply& a) {
    for (size_t p = 0; (p = a.body.find("\"mac\":\"" + tv + "\"", p)) != std::string::npos; p++)
      if (const size_t at = a.body.find("net-things", p); at < a.body.find('}', p)) a.body.replace(at, 10, "net-home");
    return true;
  });
  CHECK(lives("net-home") && !blockOf(*live.net(), tv) && blockElsewhere(*live.net(), tv) && decided().first == Trial::Allowed && barred(*live.net(), block).empty());
  r = b.run(block);
  out = b.sent();
  CHECK(r.phase == Changing::Done && r.text.empty() && out.size() == 2 && has(out[0], "\"source\":{\"zoneId\":\"zone-ext-1\"") && has(out[1], "sourceFirewallZoneId=zone-ext-1&"));
  CHECK(waitFor([&] { return decided() == std::pair(Trial::Blocked, own); }) && blockOf(*live.net(), tv)->id != blockElsewhere(*live.net(), tv)->id);
  CHECK(b.run(allow).phase == Changing::Done && b.sent().size() == 1 && !blockOf(*live.net(), tv) && blockElsewhere(*live.net(), tv) && decided().first == Trial::Allowed);
  b.twist(nullptr);
  CHECK(lives("net-things") && blockOf(*live.net(), tv) && !blockElsewhere(*live.net(), tv));

  // Somebody changes the policy in UniFi so that it doesn't block everything any more. Then it isn't called blocked, and Linkglass keeps its hands off.
  const std::string lists = "/default/firewall-policies", mine = "\"name\":\"" + own + "\"", edited = "The policy that blocks this client has been edited. Change it in UniFi.";
  const auto stale = live.net();
  CHECK(barred(*stale, allow).empty() && barred(*stale, block) == "Internet access is already blocked.");
  const std::pair<const char*, const char*> edits[] = {
      {"\"mode\":\"ALWAYS\"", "\"mode\":\"EVERY_DAY\""}, {"\"protocol\":\"all\"", "\"protocol\":\"udp\""}, {"\"protocol\":\"all\"", "\"match_opposite_protocol\":true,\"protocol\":\"all\""},
      {"\"ip_version\":\"BOTH\"", "\"ip_version\":\"IPV4\""}, {"\"ip_version\":\"BOTH\"", "\"ip_version\":\"IPV6\""}, {"\"connection_state_type\":\"ALL\"", "\"connection_state_type\":\"RESPOND_ONLY\""},
      {"\"macs\":[", "\"match_opposite_ips\":true,\"macs\":["}, {"\"macs\":[", "\"port_matching_type\":\"SPECIFIC\",\"port\":\"443\",\"macs\":["}, {"\"matching_target\":\"ANY\"", "\"matching_target\":\"IP\",\"ips\":[\"203.0.113.9\"]"},
      {"\"schedule\":", "\"match_ip_sec\":true,\"schedule\":"}};
  for (const auto& [is, becomes] : edits) {
    b.twist([&](const std::string& p, fc::HttpReply& a) {
      const size_t at = has(p, lists.c_str()) ? a.body.find(mine) : std::string::npos;
      if (at == std::string::npos) return true;
      const size_t end = std::min(a.body.find("\"_id\":", at), a.body.size());
      const std::string row = a.body.substr(at, end - at), other = replaced(row, is, becomes);
      CHECK(row != other);
      return a.body.replace(at, end - at, other), true;
    });
    CHECK(waitFor([&] { live.refresh(); return barred(*live.net(), allow) == edited; }) && barred(*live.net(), block) == edited);
    for (const Change& c : {block, allow}) CHECK((r = b.run(c)).phase == Changing::Failed && r.text == edited + " Nothing was changed." && b.sent().empty());
    // Nor does it if that happened a moment ago, and what Linkglass has on the screen is older.
    Net before = *stale;
    std::erase_if(before.policies, [&](const Policy& p) { return p.name == own; });
    before.index();
    CHECK(apply(s, before, block).text == edited + " Nothing was changed." && apply(s, *stale, allow).how == Outcome::Failed && b.sent().empty());
  }
  b.twist(nullptr);
  CHECK(waitFor([&] { live.refresh(); return barred(*live.net(), allow).empty(); }) && decided() == std::pair(Trial::Blocked, own));

  // Linkglass's policy goes, and another one still keeps the TV off the internet. That isn't called allowed.
  b.twist([&](const std::string& p, fc::HttpReply& a) {
    if (has(p, lists.c_str())) a.body.insert(a.body.find('[') + 1, R"({"_id":"theirs","name":"Things stay home","action":"BLOCK","protocol":"all","enabled":true,"predefined":false,"index":9500,"source":{"zone_id":"zone-2","matching_target":"ANY"},"destination":{"zone_id":"zone-0","matching_target":"ANY"}},)");
    return true;
  });
  CHECK(waitFor([&] { live.refresh(); return live.net()->policy("theirs") != nullptr; }) && decided() == std::pair(Trial::Blocked, own));
  r = b.run(allow);
  CHECK(r.phase == Changing::Done && !r.works && r.text == "The policy that blocked this client is deleted, but \xE2\x80\x9CThings stay home\xE2\x80\x9D still blocks its internet access." && !blockOf(*live.net(), tv));
  CHECK(decided() == std::pair(Trial::Blocked, std::string("Things stay home")) && b.lastNote().first == "Living room TV: block policy deleted via Linkglass (another policy still blocks it)");
  b.twist(nullptr);
  CHECK(waitFor([&] { live.refresh(); return !live.net()->policy("theirs"); }) && decided().first == Trial::Allowed);

  // A policy that Linkglass doesn't know of yet, as after a try whose answer got lost: it is used, and no second one is made.
  const auto without = live.net();
  auto made = [&] { int k = 0; for (const std::string& x : b.sent()) k += fc::startsWith(x, "POST "); return k; };
  CHECK(!blockOf(*without, tv) && apply(s, *without, block).how == Outcome::Done && made() == 1);
  const Outcome again = apply(s, *without, block);
  CHECK(again.how == Outcome::Already && again.top && made() == 1);
  CHECK(waitFor([&] { live.refresh(); return decided() == std::pair(Trial::Blocked, own); }));
  r = b.run(allow);
  CHECK(r.phase == Changing::Done && r.works && r.text.empty() && !blockOf(*live.net(), tv) && b.lastNote().first == "Living room TV: internet access allowed via Linkglass");

  // Two policies with one name: the place tells them apart, for as long as nobody moves them.
  const Policy vacuum = b.policyNamed("Vacuum stays home", "Things"), speakers = b.policyNamed("TV and speakers", "Things");
  const std::string official = "firewall/policies?limit";
  auto twins = [](fc::HttpReply& a) { a.body = replaced(a.body, "\"name\":\"TV and speakers\"", "\"name\":\"Vacuum stays home\""); return true; };
  auto place = [](fc::HttpReply& a, int from, int to) { a.body = replaced(a.body, fc::fmt("\"index\":%d,", from), fc::fmt("\"index\":%d,", to)); return true; };
  auto known = [&](const char* name) { return waitFor([&] { live.refresh(); return live.net()->policy(speakers.id)->name == name; }); };
  b.twist([&](const std::string&, fc::HttpReply& a) { return twins(a); });
  CHECK(known("Vacuum stays home"));
  for (const Policy& p : {vacuum, speakers}) CHECK(b.run({Change::Logging, p.id, 0, true}).phase == Changing::Done && b.sent().size() == 1 && has(b.sent()[0], ("/firewall/policies/of-" + p.id + " ").c_str()) && live.net()->policy(p.id)->log);
  Sleep(300);
  b.twist([&, listed = false](const std::string& p, fc::HttpReply& a) mutable {
    if (has(p, official.c_str())) listed = true;
    return twins(a) && (listed && has(p, lists.c_str()) ? place(a, vacuum.index, vacuum.index + 500) : true);
  });
  r = b.run({Change::Logging, vacuum.id, 0, false});
  CHECK(r.phase == Changing::Failed && r.text == "The policies are being changed on the console right now. Try again. Nothing was changed." && b.sent().empty());
  b.twist([&](const std::string& p, fc::HttpReply& a) { return twins(a) && (has(p, official.c_str()) ? place(a, vacuum.index, vacuum.index + 500) : true); });
  CHECK(waitFor([&] { live.refresh(); return live.net()->policy(vacuum.id)->index == vacuum.index; }));
  r = b.run({Change::Logging, vacuum.id, 0, false});
  CHECK(r.phase == Changing::Failed && r.text == "This policy can't be identified in the official API. Nothing was changed." && b.sent().empty());
  // One of the two is missing in the official API. What is left there is the other one, and isn't touched in its place.
  b.twist([&](const std::string& p, fc::HttpReply& a) { if (has(p, lists.c_str())) a.body = replaced(a.body, "\"name\":\"TV and speakers\",\"action\":\"ALLOW\"", "\"name\":\"Vacuum stays home\",\"action\":\"BLOCK\""); return true; });
  CHECK(waitFor([&] { live.refresh(); return live.net()->policy(speakers.id)->action == "BLOCK"; }));
  r = b.run({Change::Logging, speakers.id, 0, false});
  CHECK(r.phase == Changing::Failed && r.text == "This policy can't be identified in the official API. Nothing was changed." && b.sent().empty());
  b.twist(nullptr);
  CHECK(known("TV and speakers"));

  // It isn't what it was when the person clicked.
  struct Case {
    std::string is, becomes, why;
  };
  const std::string row = "\"name\":\"Vacuum stays home\",\"action\":\"BLOCK\"", changed = "The policy has been changed on the console in the meantime. Check it and try again. Nothing was changed.";
  for (const Case& c : {Case{row, replaced(row, "BLOCK", "ALLOW"), changed}, Case{row, replaced(row, "home", "here"), changed}, Case{macNamed(*live.net(), "Robot vacuum"), tv, changed}, Case{"\"_id\":\"" + vacuum.id, "\"_id\":\"another", "The policy is no longer on the console. Nothing was changed."}}) {
    Sleep(300);
    b.twist([&](const std::string& p, fc::HttpReply& a) { if (has(p, lists.c_str())) CHECK(has(a.body, c.is.c_str())), a.body = replaced(a.body, c.is, c.becomes); return true; });
    r = b.run({Change::Policy, vacuum.id, 0, false});
    CHECK(r.phase == Changing::Failed && r.text == c.why && b.sent().empty());
    b.twist(nullptr);
    CHECK(waitFor([&] { live.refresh(); const auto n = live.net(); const Policy* p = n->policy(vacuum.id); return p && p->name == vacuum.name && p->action == "BLOCK" && p->from.values == vacuum.from.values; }));
  }
  // And the official API's own answer has to fit as well.
  b.twist([&](const std::string& p, fc::HttpReply& a) { if (has(p, ("policies/of-" + vacuum.id).c_str())) a.body = replaced(a.body, "\"BLOCK\"", "\"REJECT\""); return true; });
  r = b.run({Change::Policy, vacuum.id, 0, false});
  CHECK(r.phase == Changing::Failed && has(r.text, "can't be identified") && b.sent().empty());
}

/** Reconnecting, blocking and naming a client, and its fixed IP: what only the undocumented API can do. */
static void aboutClients() {
  printf("changing clients\n");
  Bench b;
  Script& s = b.s;
  Live& live = b.live;
  Live::settling = 2;
  CHECK(waitFor([&] { return live.net()->told("records") && live.net()->told("past") && live.net()->told("facts"); }));
  const auto first = live.net();
  const std::string A = "/proxy/network/api/s/default/", pad = macNamed(*first, "Ava's iPad"), tv = macNamed(*first, "Living room TV"), vault = macNamed(*first, "VAULT"), forge = macNamed(*first, "FORGE"), kindle = macNamed(*first, "Ava's Kindle"), user = A + "rest/user/cl-28 ";
  auto now = [&](const std::string& mac) { const auto n = live.net(); const Client* c = n->client(mac); return c ? *c : Client{}; };
  auto soon = [&](const std::function<bool()>& f) { return waitFor([&] { live.refresh(); Sleep(100); return f(); }, 12); };
  auto only = [&](const std::string& what) { return b.sent() == std::vector<std::string>{what}; };
  auto said = [&](const char* what) { return b.lastNote().first == std::string(what) + " via Linkglass"; };
  auto can = [&](const Change& c) { return barred(*live.net(), c); };

  // Reconnecting. The client is away for a moment, and stays in the list.
  CHECK(can({Change::Reconnect, pad}).empty() && can({Change::Reconnect, tv}) == "Only wireless clients can be reconnected." && can({Change::Reconnect, kindle}) == "The client is offline." && can({Change::Reconnect, "02:00:5e:00:00:00"}) == "The client is no longer listed.");
  CHECK(question(*first, {Change::Reconnect, pad}) == "Reconnect Ava's iPad?" && cutsOff(*first, {Change::Reconnect, pad}, pad) && !cutsOff(*first, {Change::Reconnect, pad}, tv) && effects(*first, {Change::Reconnect, pad}).size() == 1);
  Changing r = b.run({Change::Reconnect, pad});
  CHECK(r.phase == Changing::Done && r.text.empty() && only("POST " + A + "cmd/stamgr {\"cmd\":\"kick-sta\",\"mac\":\"" + pad + "\"}") && said("Ava's iPad: reconnect requested"));
  CHECK(soon([&] { return !now(pad).online; }));
  {
    const Client c = now(pad);
    CHECK(nameOf(c) == "Ava's iPad" && c.model == "iPad" && c.ip == first->client(pad)->ip && !c.kept && !c.signal && !c.since && c.ssid.empty() && !c.down && c.seen > fc::unixNow() - 60);
  }
  CHECK(soon([&] { return now(pad).online; }) && now(pad).signal < 0 && live.net()->clients.size() == first->clients.size());

  // Blocking.
  const Change block{Change::Access, pad, 0, false}, unblock{Change::Access, pad, 0, true};
  CHECK(can(block).empty() && can(unblock) == "This client isn't blocked." && question(*first, block) == "Block Ava's iPad?" && has(fc::join(effects(*first, block), " "), "use Internet Access instead") && cutsOff(*first, block, pad) && !cutsOff(*first, unblock, pad));
  r = b.run(block);
  CHECK(r.phase == Changing::Done && r.text.empty() && only("POST " + A + "cmd/stamgr {\"cmd\":\"block-sta\",\"mac\":\"" + pad + "\"}") && said("Ava's iPad: blocked") && now(pad).blocked);
  CHECK(soon([&] { return !now(pad).online; }) && now(pad).blocked && !now(pad).kept && nameOf(now(pad)) == "Ava's iPad" && live.net()->online == first->online - 1);
  CHECK(can(block) == "This client is already blocked." && can(unblock).empty() && can({Change::Internet, pad, 0, false}) == "This client is blocked from the network. Unblock it first." && question(*live.net(), unblock) == "Unblock Ava's iPad?");
  for (const auto& [from, to] : {std::pair(End{End::Client, pad}, End{End::Internet}), std::pair(End{End::Client, forge}, End{End::Client, pad})}) {
    const Trial t = tryConnection(*live.net(), from, to, "tcp", 443);
    CHECK(t.answer == Trial::Blocked && t.verdict == "Blocked. Ava's iPad is blocked from the network.");
  }
  size_t before = b.sent().size();
  CHECK(apply(s, *first, block).how == Outcome::Already && b.sent().size() == before);  // somebody else was quicker
  r = b.run(unblock);
  CHECK(r.phase == Changing::Done && only("POST " + A + "cmd/stamgr {\"cmd\":\"unblock-sta\",\"mac\":\"" + pad + "\"}") && said("Ava's iPad: unblocked") && !now(pad).blocked && soon([&] { return now(pad).online; }));

  // Somebody who was blocked long ago is listed too, and doesn't get in the way of whoever has the address now.
  const std::string old = "02:00:5e:20:00:99", away = "02:00:5e:20:00:98";
  b.twist([&](const std::string& p, fc::HttpReply& a) {
    if (has(p, "/rest/user") && !has(p, "/rest/user/"))
      a.body.insert(a.body.find("\"data\":[") + 8, "{\"_id\":\"cl-99\",\"mac\":\"" + old + "\",\"name\":\"Old phone\",\"blocked\":true,\"last_ip\":\"" + first->client(pad)->ip + "\",\"last_seen\":1000000,\"is_wired\":false,\"last_connection_network_id\":\"net-home\"},{\"_id\":\"cl-98\",\"mac\":\"" + away +
                                                          "\",\"hostname\":\"den-pc\",\"last_seen\":1000000,\"use_fixedip\":true,\"fixed_ip\":\"192.168.1.60\"},");
    return true;
  });
  CHECK(soon([&] { return live.net()->client(old) != nullptr; }) && now(old).blocked && now(old).kept && !now(old).online && now(old).name == "Old phone" && !live.net()->client(away) && live.net()->online == first->online);
  CHECK(whoHas(*live.net(), first->client(pad)->ip) == "Ava's iPad" && can({Change::Access, old, 0, true}).empty() && invalid(*live.net(), {Change::Address, pad, 0, false, "192.168.1.60"}) == "den-pc has this fixed IP.");
  b.twist(nullptr);
  CHECK(soon([&] { return !live.net()->client(old); }) && live.net()->clients.size() == first->clients.size());

  // A name: what the list shows, the search finds and the console has.
  Change name{Change::Name, pad, 0, false, "Kids \"iPad\" \xC3\xA4"};
  CHECK(present(*live.net(), name) == "Ava's iPad" && verb(*live.net(), name) == "Rename" && question(*live.net(), name) == "Rename Ava's iPad" && invalid(*live.net(), name).empty());
  r = b.run(name);
  CHECK(r.phase == Changing::Done && r.text.empty() && only("PUT " + user + "{\"name\":\"Kids \\\"iPad\\\" \xC3\xA4\",\"noted\":true}") && said("Ava's iPad: renamed to \xE2\x80\x9CKids \"iPad\" \xC3\xA4\xE2\x80\x9D") && r.noted == "Ava's iPad: renamed to \xE2\x80\x9CKids \"iPad\" \xC3\xA4\xE2\x80\x9D" && nameOf(now(pad)) == name.text);
  CHECK(b.run(name).phase == Changing::Done && b.sent().empty());  // it is called that already
  name.text.clear();
  CHECK(invalid(*live.net(), name).empty() && verb(*live.net(), name) == "Remove Name");
  r = b.run(name);
  CHECK(r.phase == Changing::Done && only("PUT " + user + "{\"name\":\"\"}") && said("Kids \"iPad\" \xC3\xA4: name removed") && soon([&] { return nameOf(now(pad)) == "avas-ipad"; }) && present(*live.net(), name).empty());
  CHECK(invalid(*live.net(), name) == "Enter a name." && verb(*live.net(), name) == "Rename" && apply(s, *live.net(), name).text == "Enter a name. Nothing was changed.");
  for (int i = 0; i < 129; i++) name.text += "\xC3\xA4";
  CHECK(invalid(*live.net(), name) == "A name can have up to 128 characters.");
  name.text.resize(256);
  CHECK(invalid(*live.net(), name).empty());
  name.text = "Ava's iPad";
  CHECK(b.run(name).phase == Changing::Done && nameOf(now(pad)) == "Ava's iPad");

  // A fixed IP: only one that the client's network has and nobody else.
  auto wrong = [&](const std::string& mac, const std::string& ip) { return invalid(*live.net(), {Change::Address, mac, 0, false, ip}); };
  for (const char* ip : {"192.168.1", "192.168.1.300", "192.168.001.7", "192.168.1.7/24", "192.168.1.7 ", "fe80::1", "x"}) CHECK(wrong(pad, ip) == "Enter an IPv4 address.");
  CHECK(wrong(pad, "") == "Enter an IP address." && wrong(pad, "192.168.20.7") == "The address has to be in Home (192.168.1.0/24)." && wrong(tv, "192.168.20.7").empty() && wrong(pad, now(pad).ip).empty());
  CHECK(wrong(pad, "192.168.1.0") == "This address can't be given to a client." && wrong(pad, "192.168.1.255") == wrong(pad, "192.168.1.0") && wrong(pad, "192.168.1.1") == "The gateway uses this address." && wrong(pad, "192.168.1.2") == "Core uses this address." && wrong(pad, "192.168.1.10") == "VAULT uses this address.");
  CHECK(wrong(vault, "") == "Used by a local DNS record. Remove that in UniFi first." && wrong(vault, "192.168.1.12").empty() && wrong(forge, "").empty());
  Change fixed{Change::Address, pad, 0, false, "192.168.1.77"};
  CHECK(can(fixed).empty() && present(*live.net(), fixed).empty() && verb(*live.net(), fixed) == "Set Fixed IP" && question(*live.net(), fixed) == "Fixed IP for Ava's iPad");
  r = b.run(fixed);
  CHECK(r.phase == Changing::Done && r.text.empty() && only("PUT " + user + "{\"use_fixedip\":true,\"fixed_ip\":\"192.168.1.77\",\"network_id\":\"net-home\"}") && said("Ava's iPad: fixed IP set to 192.168.1.77") && now(pad).fixedIp == "192.168.1.77" && now(pad).ip != "192.168.1.77");
  CHECK(b.run({Change::Reconnect, pad}).phase == Changing::Done && soon([&] { return now(pad).online && now(pad).ip == "192.168.1.77"; }));
  CHECK(b.run({Change::Address, kindle, 0, false, "192.168.1.88"}).phase == Changing::Done && now(kindle).fixedIp == "192.168.1.88" && wrong(pad, "192.168.1.88") == "Ava's Kindle has this fixed IP.");  // one that is away
  fixed.text.clear();
  CHECK(verb(*live.net(), fixed) == "Remove Fixed IP");
  r = b.run(fixed);
  CHECK(r.phase == Changing::Done && only("PUT " + user + "{\"use_fixedip\":false}") && said("Ava's iPad: fixed IP removed") && now(pad).fixedIp.empty());
  {  // without a DHCP server there is nobody to give it out, but one that is set can go
    Net n = *live.net();
    for (Network& w : n.networks) w.dhcp = false;
    CHECK(barred(n, fixed) == "Fixed IPs need the DHCP server of Home, which is off." && barred(n, {Change::Address, forge}).empty() && invalid(n, {Change::Address, forge}).empty() && invalid(n, {Change::Address, forge, 0, false, "192.168.1.12"}) == "This client's network has no DHCP server.");
    n.networks.clear(), n.index();
    CHECK(barred(n, fixed) == "The network of this client is unknown.");
    // Not every console gives its records away.
    n.known.reset(), n.missing["records"] = "";
    CHECK(barred(n, name) == "This console doesn't give access to its client settings." && barred(n, block) == barred(n, name) && apply(s, n, name).how == Outcome::Failed);
  }

  // What the console says when it refuses, with an error or without one.
  fixed.text = "192.168.1.77";
  auto refused = [&](int status, const char* code) {
    b.meddle([=](const std::string&, fc::HttpReply& a) { return a.sent = true, a.status = status, a.body = std::string(R"({"meta":{"rc":"error","msg":")") + code + R"("},"data":[]})", true; });
    r = b.run(fixed);
    CHECK(r.phase == Changing::Failed && b.sent().size() == 1 && now(pad).fixedIp.empty());
    return r.text;
  };
  CHECK(refused(400, "api.err.InvalidFixedIP") == "The console rejected the change (error 400): This address can't be used as a fixed IP." && refused(200, "api.err.FixedIpAlreadyUsedByClient") == "The console rejected the change: Another client has this fixed IP.");
  CHECK(refused(400, "api.err.SomethingNew") == "The console rejected the change (error 400): api.err.SomethingNew." && refused(200, "") == "The console rejected the change." && refused(403, "api.err.NoPermission") == "The API key isn't allowed to make this change.");
  b.meddle(nullptr);

  // It isn't what it was when the person saw it, or not the client they saw.
  const std::string row = "\"mac\":\"" + pad + "\"";
  auto differs = [&](const std::string& is, const std::string& becomes, const Change& c) {
    b.twist([=](const std::string& p, fc::HttpReply& a) { if (has(p, "/rest/user/")) a.body = replaced(a.body, is, becomes); return true; });
    r = b.run(c);
    b.twist(nullptr);
    CHECK(r.phase == Changing::Failed && b.sent().empty());
    return r.text;
  };
  name.text = "Kids iPad";
  CHECK(differs("Ava's iPad", "Tablet", name) == "The name has been changed on the console in the meantime. Check it and try again. Nothing was changed.");
  CHECK(differs("\"use_fixedip\":false", "\"use_fixedip\":true,\"fixed_ip\":\"192.168.1.70\"", fixed) == "The fixed IP has been changed on the console in the meantime. Check it and try again. Nothing was changed.");
  for (const Change& c : {name, fixed, block}) CHECK(differs(row, "\"mac\":\"" + tv + "\"", c) == "The console lists another client under this ID. Nothing was changed.");
  for (const Change& c : {name, fixed, block}) CHECK(differs("cl-28", "cl-77", c) == "The console lists another client under this ID. Nothing was changed.");

  {  // The app has seen the new name by then: what counts is the one the person was shown.
    b.twist([](const std::string& p, fc::HttpReply& a) { if (has(p, "/rest/user") || has(p, "/stat/sta")) a.body = replaced(a.body, "Ava's iPad", "Tablet"); return true; });
    CHECK(soon([&] { return present(*live.net(), name) == "Tablet"; }));
    Change shown = name;
    shown.was = "Ava's iPad";
    CHECK(can(shown) == "The name has been changed on the console in the meantime. Check it and try again.");
    r = b.run(shown);
    CHECK(r.phase == Changing::Failed && r.text == can(shown) + " Nothing was changed." && b.sent().empty());
    shown.was = "Tablet";
    CHECK(can(shown).empty());
    b.twist(nullptr);
    CHECK(soon([&] { return present(*live.net(), name) == "Ava's iPad"; }) && !can(shown).empty());
    shown = fixed, shown.was = "192.168.1.70";
    CHECK(can(shown) == "The fixed IP has been changed on the console in the meantime. Check it and try again.");
    shown.was = "";
    CHECK(can(shown).empty());
  }
  {  // Where the console isn't the gateway, it can be one of the clients.
    Net n = *live.net();
    CHECK(n.consoleAt == std::vector<std::string>{"192.168.1.1"} && can({Change::Access, vault, 0, false}).empty());
    n.consoleAt.push_back(n.client(vault)->ip);
    auto says = [&](const Change& c, const char* what) { return has(fc::join(effects(n, c), " "), what); };
    CHECK(barred(n, {Change::Access, vault, 0, false}) == "The console runs on this client. Blocking it would cut the console off." && barred(n, {Change::Access, forge, 0, false}).empty());
    CHECK(says({Change::Address, vault, 0, false, "192.168.1.12"}, "At a new address, Linkglass and your UniFi devices have to find it again.") && says({Change::Internet, vault, 0, false}, "it gets no updates") && !says({Change::Internet, forge, 0, false}, "console"));
    CHECK(says({Change::Restart, "02:00:5e:10:00:02"}, "The console is connected through it") && !says({Change::Restart, "02:00:5e:10:00:03"}, "The console"));
  }

  // Something else changed along with it. What the console notices by itself doesn't count.
  b.twist([&](const std::string& p, fc::HttpReply& a) { if (has(p, "/rest/user/") && !s.sent.empty()) a.body = replaced(a.body, row, row + ",\"note\":\"x\",\"noted\":true,\"satisfaction\":4,\"usergroup_id\":\"g\""); return true; });
  r = b.run(name);
  CHECK(r.phase == Changing::Done && r.text == "Other settings of this client changed too: note, usergroup_id." && nameOf(now(pad)) == "Kids iPad");
  b.twist(nullptr);

  // Answers go missing: it looks for itself, and never sends anything twice.
  auto lose = [&](bool on) { std::lock_guard<std::mutex> lk(s.mu); s.lost = on; };
  lose(true);
  name.text = "Ava's iPad";
  for (const Change& c : {name, fixed, block, unblock}) CHECK((r = b.run(c)).phase == Changing::Done && r.text.empty() && b.sent().size() == 1 && shows(*live.net(), c));
  CHECK(soon([&] { return now(pad).online; }));
  r = b.run({Change::Reconnect, pad});  // nothing would show that
  CHECK(r.phase == Changing::Unsure && r.text == "The console didn't confirm the change. Check whether it was applied before trying again." && b.sent().size() == 1 && b.lastNote().first == "Ava's iPad: reconnect requested via Linkglass (not confirmed by the console)");
  lose(false);
  b.meddle([](const std::string&, fc::HttpReply& a) { return a.sent = true, a.status = 200, true; });  // says yes, does nothing
  name.text = "Kids iPad", fixed.text = "192.168.1.78";
  for (const Change& c : {name, fixed, block}) CHECK((r = b.run(c)).phase == Changing::Unsure && r.text == "The console accepted the change but still reports the previous setting." && b.sent().size() == 1);
  b.meddle(nullptr);
  b.twist([&](const std::string& p, fc::HttpReply& a) { if (has(p, "/rest/user") && !s.sent.empty()) a.status = 500, a.body.clear(); return true; });
  r = b.run(name);
  CHECK(r.phase == Changing::Unsure && r.text == "The console accepted the change, but its settings couldn't be read again to check it.");
  b.twist(nullptr);
  CHECK(soon([&] { return nameOf(now(pad)) == "Kids iPad"; }));

  // An answer that says no isn't an answer, whatever its status.
  auto refuse = [&](const std::string& path, bool one) {
    b.twist([&s, path, one](const std::string& p, fc::HttpReply& a) {
      if (!s.sent.empty() && has(p, path.c_str()) && has(p, (path + "/").c_str()) == one) a.body = R"({"meta":{"rc":"error","msg":"api.err.Busy"},"data":[]})";
      return true;
    });
  };
  refuse("/rest/user", true);
  name.text = "Ava's iPad";
  r = b.run(name);
  CHECK(r.phase == Changing::Done && r.text == "The change was accepted, but the other settings of this client couldn't be compared." && nameOf(now(pad)) == name.text);
  refuse("/rest/user", false);
  name.text = "Kids iPad";
  r = b.run(name);
  CHECK(r.phase == Changing::Unsure && r.text == "The console accepted the change, but its settings couldn't be read again to check it." && live.net()->record(pad));
  CHECK(soon([&] { return live.net()->missing.count("records") != 0; }) && live.net()->record(pad));  // after a few of those, the page says so
  refuse("/stat/sta", false);
  live.refresh();
  Sleep(1500);
  CHECK(live.net()->online == first->online && soon([&] { return !live.net()->missing.count("records"); }));
  b.twist(nullptr);
  CHECK(soon([&] { return nameOf(now(pad)) == "Kids iPad"; }));

  // A box that is opened soon gets new data, also when the last came a moment ago.
  double had = live.net()->fetched.at("records");
  live.refresh();
  CHECK(waitFor([&] { return live.net()->fetched.at("records") > had; }));
  had = live.net()->fetched.at("records");
  CHECK(waitFor([&] { live.want("records", 1); return live.net()->fetched.at("records") > had; }, 4));
}

/** How a console writes down whose traffic a policy is about has more than one form, and no paper says which one it uses. */
static void forms() {
  printf("policies about one address\n");
  Bench b;
  const std::string tv = macNamed(*b.live.net(), "Living room TV"), other = "02:00:5e:20:00:09", as = "\"matching_target\":\"MAC\",\"matching_target_type\":\"ANY\",\"macs\":[\"" + tv + "\"]";
  std::string big = tv;
  for (char& c : big) c = static_cast<char>(toupper(c));
  const Change block{Change::Internet, tv, 0, false}, allow{Change::Internet, tv, 0, true};
  const auto answer = [&](const std::string& mac) { return tryConnection(*b.live.net(), {End::Client, mac}, {End::Internet}, "tcp", 443); };
  int met = 0;
  const std::string all[] = {
      "\"matching_target\":\"MAC\",\"matching_target_type\":\"SPECIFIC\",\"macs\":[\"" + big + "\"]",
      "\"matching_target\":\"MAC\",\"mac\":\"" + tv + "\",\"client_macs\":[]",
      "\"matching_target\":\"CLIENT\",\"client_macs\":[\"" + tv + "\"]",
      "\"matching_target\":\"CLIENT\",\"macs\":[\"" + tv + "\"]",
      "\"matching_target\":\"ANY\",\"match_mac\":true,\"mac\":\"" + tv + "\"",
      "\"matching_target\":\"ANY\",\"match_mac\":true,\"macs\":[\"" + big + "\"]",
      "\"matching_target\":\"MAC_ADDRESS\",\"addresses\":[\"" + tv + "\"]",  // a form nobody has seen yet: its name says it
      "\"matching_target\":\"MAC\",\"mac_list\":[\"" + tv + "\"]",
  };
  for (const std::string& form : all) {
    b.twist([&, form](const std::string&, fc::HttpReply& a) {
      met += has(a.body, as.c_str());
      a.body = replaced(a.body, as, form);
      return true;
    });
    met = 0;
    Changing r = b.run(block);
    const auto n = b.live.net();
    const Policy* p = blockOf(*n, tv);
    CHECK(met > 0 && r.phase == Changing::Done && r.text.empty() && r.works && p && answer(tv).answer == Trial::Blocked && answer(tv).decided == p->id);
    CHECK(p && answer(other).decided != p->id && has(describe(*n, *p), "from Living room TV") && barred(*n, block) == "Internet access is already blocked.");
    r = b.run(allow);
    CHECK(r.phase == Changing::Done && r.text.empty() && !blockOf(*b.live.net(), tv) && answer(tv).answer == Trial::Allowed);
  }
  // An address that comes on top of something else, and one that is on a list kept elsewhere.
  Net n = *b.live.net();
  auto one = [&](const std::string& source) {
    const fc::JsonDoc d(R"([{"_id":"p","name":"Mine","action":"BLOCK","protocol":"all","enabled":true,"predefined":false,"index":1,"source":{"zone_id":")" + tryConnection(n, {End::Client, tv}, {End::Internet}, "tcp", 443).from + "\"," + source + R"(},"destination":{"zone_id":"zone-0","matching_target":"ANY"}}])");
    Net x = n;
    read::policies(d.root(), x);
    x.index();
    const Trial a = tryConnection(x, {End::Client, tv}, {End::Internet}, "tcp", 443);
    return std::pair(a.decided == "p" ? 'y' : a.maybe ? '?' : 'n', describe(x, x.policies[0]));
  };
  const std::string ip = n.client(tv)->ip, there = "\"matching_target\":\"IP\",\"ips\":[\"" + ip + "\"],\"match_mac\":true,\"mac\":\"";
  CHECK(one(there + tv + "\"") == std::pair('y', "Any traffic from Living room TV with MAC address " + tv) && one(there + other + "\"").first == 'n' && one("\"matching_target\":\"IP\",\"ips\":[\"10.9.9.9\"],\"match_mac\":true,\"mac\":\"" + tv + "\"").first == 'n');
  CHECK(one("\"matching_target\":\"IP\",\"ips\":[\"" + ip + "\"],\"match_mac\":false").first == 'y' && one("\"matching_target\":\"IP\",\"ips\":[\"" + ip + "\"],\"match_mac\":true").first == '?');
  CHECK(one("\"matching_target\":\"MAC\",\"matching_target_type\":\"OBJECT\",\"macs\":[\"" + other + "\"]").first == '?' && one("\"matching_target\":\"MAC\",\"macs\":[]").first == '?');
  CHECK(blockedIn("Block internet: Dana (02:00:5E:20:00:09) (" + big + ")") == tv && blockedIn("Block internet: Dana (" + tv + ") for now") == tv && blockedIn("Block internet: Dana").empty() && blockedIn("Dana (" + tv + ")").empty() && blockedIn("Block internet: (02:00:5e:20:00:0g)").empty());

  // The console's own word on the order counts for more than what its other list looks like.
  b.twist([&](const std::string&, fc::HttpReply& a) { a.body = replaced(a.body, "\"index\":9001", "\"index\":29000"); return true; });
  Changing r = b.run(block);
  CHECK(r.phase == Changing::Done && r.text.empty() && r.works && blockOf(*b.live.net(), tv)->index == 29000 && b.lastNote().first == "Living room TV: internet access blocked via Linkglass");
}

static void history() {
  printf("history\n");
  // The pieces: side by side, up to now, and on the borders of what a console stores.
  for (int i = 0; i < 4000; i++) {
    const double now = 1766440860.0 + i * 8011.0;  // a year, in steps that hit every hour
    for (int r = 0; r < 4; r++)
      for (bool coarse : {false, true}) {
        const auto v = cuts(static_cast<Range>(r), now, coarse);
        const double grain = coarse || r > 1 ? 8 * 3600 : 3600;
        bool ok = !v.empty() && v.back().from < now && v.back().to >= now && v.size() <= (r == 0 ? 24u : r == 1 ? 42u : r == 2 ? 30u : 13u) && v.size() >= (r == 0 ? (coarse ? 3u : 23u) : r == 1 ? (coarse ? 6u : 36u) : r == 2 ? 29u : 12u);
        for (size_t k = 0; k < v.size(); k++) ok = ok && v[k].to > v[k].from && std::fmod(v[k].from, grain) == 0 && (!k || v[k].from == v[k - 1].to);
        if (!ok) CHECK(ok && "cuts");
      }
  }
  CHECK(true);

  Script s;
  Past past(s, nullptr);
  past.wantNames();
  auto full = [&](const std::string& mac, Range r) {
    std::shared_ptr<const Usage> u;
    CHECK(waitFor([&] {
      u = past.usage(mac, r);
      if (!u->told) return false;
      for (const Usage::Bar& b : u->bars)
        if (!b.known) return false;
      return true;
    }));
    return u;
  };
  auto sum = [](const Usage& u) {
    double n = 0;
    for (const Usage::Bar& b : u.bars) n += b.down + b.up;
    return n;
  };
  const std::string atlas = "02:00:5e:20:00:03";
  for (Range r : {Range::Day, Range::Week, Range::Month, Range::Quarter}) {
    const auto all = full("", r), one = full(atlas, r);
    CHECK(std::abs(sum(*all) / all->all() - 1) < 0.25 && all->apps.size() > 10 && all->clients.size() > 30 && all->clients[0].all() >= all->clients[1].all() && all->apps[0].all() >= all->apps[1].all());
    CHECK(std::abs(sum(*one) / one->all() - 1) < 0.01 && one->apps.size() == 5 && one->clients.empty() && one->all() < all->all());
    for (const Usage::Who& w : all->clients)
      if (w.mac == atlas) CHECK(std::abs(w.all() / one->all() - 1) < 0.01 && w.name == "ATLAS");
  }
  CHECK(waitFor([&] { past.wantNames(); return !past.appName(4, 31).empty(); }) && past.appName(4, 31) == "Netflix" && past.catName(4) == "Media Streaming" && past.appName(9, 9).empty());
  {  // a console that stores older traffic in larger steps: every hour of a step gets the whole of it
    std::lock_guard<std::mutex> lk(s.mu);
    s.twist = [&](const std::string& p, fc::HttpReply& a) {
      if (!has(p, "/traffic/")) return true;
      const double from = atof(p.c_str() + p.find("start=") + 6), to = atof(p.c_str() + p.find("end=") + 4), step = 8 * 3600e3;
      const std::string wide = p.substr(0, p.find('?')) + fc::fmt("?start=%.0f&end=%.0f", std::floor(from / step) * step, std::ceil(to / step) * step);
      a = s.house->get(wide, 0);
      return true;
    };
  }
  past.refresh();
  Sleep(50);
  const std::string studio = "02:00:5e:20:00:07";
  CHECK(waitFor([&] { const auto u = past.usage(studio, Range::Week); return u->told && u->bars.size() <= 8 && u->bars.back().known && u->bars.front().known; }));
  CHECK(sum(*past.usage(studio, Range::Week)) < past.usage(studio, Range::Week)->all() * 1.05);
  // That is known for every client from then on. One alone may use too little to tell.
  const auto whole7 = full("", Range::Week), least = full(whole7->clients.back().mac, Range::Week);
  CHECK(least->bars.size() <= 8 && sum(*least) < least->all() * 1.05 + 1);
  CHECK(past.usage(atlas, Range::Week)->bars.size() <= 8 && sum(*full(atlas, Range::Week)) < past.usage(atlas, Range::Week)->all() * 1.05);  // also one that was looked at before
  CHECK(past.usage("02:00:5e:20:00:09", Range::Week)->bars.size() <= 8 && past.usage(atlas, Range::Month)->bars.size() >= 29);
  {  // More than the whole means larger steps, unless it comes from an hour that has only just ended and still grows.
    Usage u;
    u.at = 1766440860, u.down = 1e9;
    for (int i = 0; i < 24; i++) u.bars.push_back({u.at - 86400 + i * 3600. - 300, u.at - 82800 + i * 3600. - 300, 4e7, 0, true});
    CHECK(!overlapping(u));
    u.bars.back().down = 9e8;
    CHECK(u.bars.back().to == u.at - 300 && !overlapping(u));
    u.bars[22].down = 9e8;
    CHECK(overlapping(u));
  }
  // An answer goes missing. It is asked for again soon, and the rest is neither thrown away nor taken for the whole.
  for (const bool totals : {true, false}) {
    auto left = std::make_shared<int>(1);
    {
      std::lock_guard<std::mutex> lk(s.mu);
      s.twist = [=](const std::string& p, fc::HttpReply& a) {
        if (!has(p, "/traffic/")) return true;
        const double hours = (atof(p.c_str() + p.find("end=") + 4) - atof(p.c_str() + p.find("start=") + 6)) / 3600e3;
        if ((hours > 20) == totals && (*left)-- > 0) a.status = 500, a.body.clear();
        return true;
      };
    }
    const auto u = full(totals ? "02:00:5e:20:00:06" : "02:00:5e:20:00:08", Range::Day);
    CHECK(*left < 0 && u->bars.size() >= 23 && std::abs(sum(*u) / u->all() - 1) < 0.01);
  }
  {
    std::lock_guard<std::mutex> lk(s.mu);
    s.twist = [](const std::string&, fc::HttpReply& a) { a.status = 500, a.body.clear(); return true; };
  }
  CHECK(waitFor([&] { return !past.usage("02:00:5e:20:00:04", Range::Day)->error.empty(); }) && past.usage("02:00:5e:20:00:04", Range::Day)->error == "The console returned error 500");
  {
    std::lock_guard<std::mutex> lk(s.mu);
    s.twist = [](const std::string&, fc::HttpReply& a) { a.status = 200, a.body = R"({"meta":{"rc":"error"},"data":[]})"; return true; };
  }
  CHECK(waitFor([&] { return past.usage("02:00:5e:20:00:04", Range::Day)->error == "The console gave no usable answer"; }));
  {
    std::lock_guard<std::mutex> lk(s.mu);
    s.twist = nullptr;
  }
  CHECK(waitFor([&] { const auto u = past.usage("02:00:5e:20:00:04", Range::Day); return u->told && u->error.empty(); }));

  // Flows.
  auto list = [&](const FlowFilter& f, size_t want, bool more = false) {
    std::shared_ptr<const Flows> v;
    CHECK(waitFor([&] { v = past.flows(f, false, more); return v->list.size() >= want || v->end; }, 20));
    std::set<std::string> ids;
    for (size_t i = 0; i < v->list.size(); i++) {
      if (!ids.insert(v->list[i]->id).second || (i && v->list[i]->t > v->list[i - 1]->t) || v->list[i]->t < v->back) CHECK(false && "in order, and each once");
    }
    return v;
  };
  auto v = list({}, 100);
  CHECK(v->list.size() >= 100 && v->list.size() <= 200 && v->error.empty() && v->at - v->list[0]->t < 60);
  const size_t was = v->list.size();
  const double back = v->back;
  v = list({}, was + 300, true);
  CHECK(v->back < back);
  int blocked = 0, local = 0, incoming = 0;
  for (const auto& f : v->list) blocked += f->blocked, local += f->way == Flow::Local, incoming += f->way == Flow::Incoming;
  CHECK(blocked > 5 && local > 20 && incoming > 10 && blocked < static_cast<int>(v->list.size()) / 2);
  FlowFilter f;
  f.mac = atlas;
  v = list(f, 100);
  for (const auto& x : v->list)
    if (x->from.mac != atlas && x->to.mac != atlas) CHECK(false && "of this client");
  f = {};
  f.mac = "02:00:5e:20:00:02";  // the server: mostly at the receiving end
  v = list(f, 100);
  {  // the two ends are asked for one by one: nothing may be missing in between
    const double since = v->back, until = v->at - 30;
    std::shared_ptr<const Flows> whole;
    CHECK(waitFor([&] { whole = past.flows({}, false, true); return whole->back > 0 && whole->back <= since; }, 20));
    std::set<std::string> want, have;
    for (const auto& x : whole->list)
      if (x->t >= since && x->t < until && (x->from.mac == f.mac || x->to.mac == f.mac)) want.insert(x->id);
    for (const auto& x : v->list)
      if (x->t < until) have.insert(x->id);
    CHECK(want == have && want.size() > 50);
  }
  int as[2] = {};
  for (const auto& x : v->list) as[x->to.mac == f.mac]++;
  CHECK(as[1] > 50);
  f = {}, f.action = 2, f.way = 2;
  v = list(f, 60);
  for (const auto& x : v->list)
    if (!x->blocked || x->way != Flow::Incoming || x->bytes) CHECK(false && "blocked and incoming");
  CHECK(v->list.size() >= 60 && v->list[0]->policy == "Block everything else" || v->list[0]->threat == "SSH brute force attempt");
  f = {}, f.region = "NL";
  v = list(f, 60);
  for (const auto& x : v->list)
    if (x->from.region != "NL" && x->to.region != "NL") CHECK(false && "to or from there");
  f = {}, f.service = "DNS";
  v = list(f, 20);
  for (const auto& x : v->list)
    if (x->service != "DNS" || x->to.port != 53) CHECK(false && "DNS");
  f = {}, f.text = "nobody has this name";
  CHECK(waitFor([&] { v = past.flows(f, false, true); return v->end; }, 20) && v->list.empty());
  {  // new ones come in at the top while somebody is looking
    past.flows({}, true, false);
    CHECK(waitFor([&] { return past.flows({}, true, false)->list.size() >= 100; }));
    const std::string top = past.flows({}, true, false)->list[0]->id;
    CHECK(waitFor([&] { return past.flows({}, true, false)->list[0]->id != top; }, 20));
  }
  {  // F5 brings the list up to date, also when nobody asked for new ones to be added
    auto questions = [&] { std::lock_guard<std::mutex> lk(s.mu); return s.questions.size(); };
    CHECK(waitFor([&] { return past.flows({}, false, false)->list.size() >= 100; }));
    Sleep(300);
    const size_t before = questions();
    for (int i = 0; i < 20; i++) past.flows({}, false, false), Sleep(10);
    CHECK(questions() == before);
    const auto old = past.flows({}, false, false);
    Sleep(1000);  // the version is what tells them apart, not the time
    past.refresh();
    CHECK(past.flows({}, false, false) == old);  // it stays until the new one is there
    CHECK(waitFor([&] { return past.flows({}, false, false)->at > old->at; }) && questions() == before + 1 && past.flows({}, false, false)->list.size() >= 100);
  }
  CHECK(waitFor([&] { return past.stats(0)->at > 0; }));
  const auto st = past.stats(0);
  CHECK(st->clients.size() == 10 && st->clients[0].n >= st->clients[9].n && !st->regions.empty() && st->regions[0].n >= st->regions.back().n && st->allowed[0] > st->blocked[0] && st->blocked[0] > 0 && !st->policies.empty() && !st->destinations.empty() && !st->apps.empty());

  // What is asked, word for word, and what odd answers are read as.
  f = {}, f.mac = atlas, f.action = 2, f.risk = 1, f.way = 3, f.service = "DNS", f.port = 53, f.text = "a\"b";
  const std::string whole = R"({"timestampFrom":1766440000000,"timestampTo":1766443600500,"pageNumber":0,"pageSize":200,"skip_count":true,"action":["blocked"],"risk":["medium","high"],"direction":["local"],"source_mac":["02:00:5e:20:00:03"],"service":["DNS"],"destination_port":[53],"search_text":"a\"b"})";
  CHECK(flowQuery(f, 1766440000, 1766443600.5, 200, 1) == whole);
  f = {}, f.region = "DE", f.risk = 2;
  const char *coming = R"("risk":["high"],"source_region":["DE"])", *going = R"("destination_region":["DE"])";
  CHECK(has(flowQuery(f, 1, 2, 100, 2), coming) && has(flowQuery(f, 1, 2, 100, 1), going));
  {  // with names hidden: filters are asked for with the stand-ins, and nothing real comes back
    Live masked(maskedSource(demoSource()), L"", nullptr);
    Past& p = *masked.past;
    std::shared_ptr<const Flows> seen;
    CHECK(waitFor([&] { seen = p.flows({}, false, false); return seen->list.size() >= 100; }, 20));
    std::string land, who;
    std::set<std::string> domains;
    for (const auto& x : seen->list) {
      if (!x->to.region.empty()) land = x->to.region, domains.insert(x->to.domain);
      if (!x->from.mac.empty()) who = x->from.mac;
    }
    CHECK(!land.empty() && !who.empty() && domains.size() > 3);
    for (const std::string& d : domains)
      if (has(d, "example")) CHECK(false && "a real domain");
    FlowFilter only;
    only.region = land;
    CHECK(waitFor([&] { seen = p.flows(only, false, false); return seen->list.size() >= 20; }, 20));
    for (const auto& x : seen->list)
      if (x->from.region != land && x->to.region != land) CHECK(false && "the stand-in for this country");
    only = {}, only.mac = who;
    CHECK(waitFor([&] { seen = p.flows(only, false, false); return seen->list.size() >= 20; }, 20));
    for (const auto& x : seen->list)
      if (x->from.mac != who && x->to.mac != who) CHECK(false && "the stand-in for this client");
  }
  for (const char* odd : {"{}", "[]", "null", R"({"id":5,"time":"x","source":[],"destination":7,"policies":{},"traffic_data":null,"application":"a"})"}) {
    const fc::JsonDoc d(odd);
    const Flow x = flowFrom(d.root());
    CHECK(x.bytes == 0 && x.from.mac.empty() && x.policy.empty() && x.count == 1);
  }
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
  auto speed = [](const Live& l) {
    const auto n = l.net();
    const Device* d = n->device("02:00:5e:10:00:02");
    const Port* p = d ? d->port(7) : nullptr;
    return p ? std::pair(p->speed, p->was) : std::pair(0, 0);
  };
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
        if (h.t >= began && h.kind == Happening::Move) continue;  // the phone that wanders about did so just now
        CHECK(h.t < began && h.t > began - 7 * 86400 && h.kind != Happening::Gear);
        left += h.text == "Rosa's phone disconnected", came += h.text == "Sam's iPhone connected to Rivera on Hallway" || h.text == "Sam's iPhone connected to Rivera on Loft", fresh += h.kind == Happening::Fresh;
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
    CHECK(noted("Core, port 7: link speed dropped from 10 Gbps to 1 Gbps") && speed(live) == std::pair(1000, 10000));
    port7(fast);
    CHECK(noted("Core, port 7: link speed restored to 10 Gbps") && speed(live) == std::pair(10000, 0));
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
        r.error = "The connection was closed";
        return true;
      };
    }
    CHECK(waitFor([&] { return live.link().phase == Link::Trouble; }) && live.link().text == "The console isn't responding. The connection was closed.");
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
    CHECK(count(again, " was updated to 8.0.34") == 3 && count(again, "Core, port 7: link speed dropped from 10 Gbps to 1 Gbps") == 3);
  }
  {
    Live again(house(false), file, nullptr);
    CHECK(waitFor([&] { return count(again, "Core, port 7: link speed restored to 10 Gbps") == 3; }) && speed(again) == std::pair(10000, 0));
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
  // What could be changed about the clients, had anybody asked, and what is in the SFP ports. (Nothing is sent. Reasons can have names in them, so only their kinds are told.)
  int recorded = 0, called = 0, fixed = 0, blocked_ = 0, can[4] = {}, modules = 0, lit = 0, dark = 0;
  std::map<std::string, int> refused, types;
  for (const Client& c : n->clients) {
    const Client* r = n->record(c.mac);
    recorded += r != nullptr, called += r && !r->name.empty(), fixed += !c.fixedIp.empty(), blocked_ += c.blocked;
    for (int k = 0; k < 4; k++) can[k] += barred(*n, {static_cast<Change::Kind>(Change::Reconnect + k), c.mac}).empty();
    if (!c.online || c.ip.empty() || !barred(*n, {Change::Address, c.mac}).empty()) continue;
    const std::string why = invalid(*n, {Change::Address, c.mac, 0, false, c.ip});  // the address it has should do
    refused[why.empty() ? "fine" : has(why, " uses this address.") ? "somebody else uses it" : has(why, " has this fixed IP.") ? "reserved" : has(why, "has to be in") ? "another network's" : why]++;
  }
  printf("%zu records; of %zu clients: with a record %d, named %d, with a fixed IP %d, blocked %d; could be reconnected %d, unblocked %d, renamed %d, given a fixed IP %d\n", n->known ? n->known->size() : 0, n->clients.size(), recorded, called, fixed, blocked_, can[0], can[1], can[2], can[3]);
  for (auto& [why, times] : refused) printf("  their present address as a fixed IP: %s %d\n", why.c_str(), times);
  for (const Device& d : n->devices)
    for (const Port& p : d.ports)
      if (p.module) modules++, types[p.module->type.empty() ? "type unknown" : p.module->type]++, lit += p.module->rx && p.module->tx, dark += p.module->lost || p.module->fault;
  printf("%d SFP modules, %d with optical readings, %d without a signal or with a fault\n", modules, lit, dark);
  for (auto& [type, times] : types) printf("  %s: %d\n", type.c_str(), times);
  // What it remembers: usage, and the log of flows.
  Past& past = *live.past;
  const Client* busy = nullptr;
  for (const Client& c : n->clients)
    if (c.online && (!busy || c.down + c.up > busy->down + busy->up)) busy = &c;
  auto timed = [&](const std::function<bool()>& f, double most = 40) {
    const double t = fc::nowSec();
    waitFor(f, most);
    return fc::nowSec() - t;
  };
  past.wantNames();
  static const char* const spans[] = {"day", "week", "month", "quarter"};
  for (const std::string& who : {std::string(), busy ? busy->mac : std::string("none")})
    for (int r = 0; r < 4; r++) {
      std::shared_ptr<const Usage> u;
      const double took = timed([&] {
        past.wantNames();
        u = past.usage(who, static_cast<Range>(r));
        return !u->error.empty() || (u->told && std::all_of(u->bars.begin(), u->bars.end(), [](const Usage::Bar& b) { return b.known; }));
      });
      double bars = 0, apps = 0, clients = 0;
      int known = 0, used = 0, named = 0, strangers = 0;
      for (const Usage::Bar& b : u->bars) bars += b.down + b.up, known += b.known, used += b.down + b.up > 0;
      for (const Usage::App& a : u->apps) apps += a.all(), named += !past.appName(a.cat, a.app).empty();
      for (const Usage::Who& w : u->clients) clients += w.all(), strangers += !n->client(w.mac);
      const double all = std::max(1.0, u->all());
      printf("usage, %s, %s: told %d after %.1f s, %zu bars (%d known, %d with usage), %zu apps (%d named), %zu clients (%d unknown); bars %.2f, apps %.2f, clients %.2f of the total %s\n", who.empty() ? "everybody" : "one client", spans[r], u->told, took,
             u->bars.size(), known, used, u->apps.size(), named, u->clients.size(), strangers, bars / all, apps / all, clients / all, u->error.c_str());
    }
  std::vector<std::pair<const char*, FlowFilter>> filters(7);
  filters[0].first = "all", filters[1].first = "blocked", filters[2].first = "one client", filters[3].first = "DNS", filters[4].first = "incoming", filters[5].first = "a quiet client", filters[6].first = "high risk";
  if (const auto all = past.usage("", Range::Day); !all->clients.empty()) filters[5].second.mac = all->clients.back().mac;
  filters[6].second.risk = 2;
  filters[1].second.action = 1 + 1, filters[2].second.mac = busy ? busy->mac : "", filters[3].second.service = "DNS", filters[4].second.way = 2;
  for (auto& [name, f] : filters) {
    std::shared_ptr<const Flows> v;
    const double took = timed([&, &f = f] { return v = past.flows(f, false, false), !v->error.empty() || v->end || v->list.size() >= 100; });
    int named = 0, ruled = 0, blocked = 0, known = 0, bytes = 0, late = 0;
    for (size_t k = 0; k < v->list.size(); k++) {
      const Flow& x = *v->list[k];
      named += n->client(x.from.mac) || n->client(x.to.mac), ruled += n->policy(x.policyId) != nullptr, blocked += x.blocked, known += x.app > 0 && !past.appName(x.cat, x.app).empty(), bytes += x.bytes > 0;
      late += k && x.t > v->list[k - 1]->t;
    }
    printf("flows, %s: %zu after %.1f s, back %.1f h, a client in %d, a known policy in %d, blocked %d, named app %d, with bytes %d, out of order %d %s\n", name, v->list.size(), took, (fc::unixNow() - v->back) / 3600, named, ruled, blocked, known, bytes, late, v->error.c_str());
  }
  for (int k = 0; k < 4; k++) {
    std::shared_ptr<const FlowStats> v;
    const double took = timed([&] { return v = past.stats(k), v->at > 0 || !v->error.empty(); });
    const double yes = v->allowed[0] + v->allowed[1] + v->allowed[2], no = v->blocked[0] + v->blocked[1] + v->blocked[2];
    printf("statistics %d: after %.1f s, some allowed %d, some blocked %d, %zu clients, %zu destinations, %zu regions, %zu policies, %zu apps %s\n", k, took, yes > 0, no > 0, v->clients.size(), v->destinations.size(), v->regions.size(), v->policies.size(), v->apps.size(), v->error.c_str());
  }
  return 0;
}

int main(int argc, char** argv) {
  setvbuf(stdout, nullptr, _IONBF, 0);
  wchar_t tmp[MAX_PATH];
  GetTempPathW(MAX_PATH, tmp);
  const std::wstring dir = std::wstring(tmp) + L"linkglass-tests-" + std::to_wstring(GetCurrentProcessId());
  CreateDirectoryW(dir.c_str(), nullptr);
  fc::setAppDir(dir);
  text();
  oddities();
  reading();
  firewall();
  hiding();
  changing();
  disturbed();
  aboutClients();
  forms();
  history();
  keepingUp();
  DeleteFileW((dir + L"\\log.txt").c_str()), RemoveDirectoryW(dir.c_str());
  printf("%d checks passed, %d failed\n", g_passed, g_failed);
  for (int i = 1; i + 1 < argc; i++)
    if (!strcmp(argv[i], "--env")) return real(argv[i + 1]) + g_failed;
  return g_failed != 0;
}
