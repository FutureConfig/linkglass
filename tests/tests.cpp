// Tests of everything below the drawing: text and JSON, reading answers, keeping up to date, the firewall.
//   tests.exe                    all of it, on made-up data
//   tests.exe --env <file>       also asks a real console, reading only, and prints counts and types, never values
#include <cstdio>
#include <cstring>

#include "air.h"
#include "blocks.h"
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
  ask("stat/rogueap?start=1000&end=9000000000", read::around);
  ask("stat/spectrum-scan", read::scans);
  ask("get/setting/ips", read::guard);
  ask("get/setting/ips_suppression", read::exclusions);
  ask("get/setting/usg_geo", read::regions);
  ask("content-filtering", read::filters);
  for (const char* part : {"forwards", "policies", "guard", "exclusions", "regions", "filters"}) n.fetched[part] = 1;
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
  CHECK(n.joins.troubles.size() == 4 && n.joins.troubles[0].times == 5 && n.neighbours.size() == 19 && n.around && n.around->size() == 30 && n.scans.size() == 6);
  CHECK(n.forwards.size() == 4 && n.forwards.back().upnp && n.zones.size() == 6 && n.policies.size() > 23 && n.console == "Rivera house");
  double down = 0;
  for (const Client& c : n.clients) down += c.online ? c.down : 0;
  CHECK(down > 0);

  // What an older, newer or half-empty console might say must not break anything.
  for (const char* odd : {"{}", "[]", "null", "[null]", "[{}]", "{\"data\":null}", "[{\"mac\":\"02:00:00:00:00:09\"}]", "[{\"mac\":\"02:00:00:00:00:09\",\"port_table\":[{}],\"radio_table\":[{}],\"uplink\":null,\"type\":\"udm\",\"wan1\":{},\"wan2\":null}]",
                          "[{\"_id\":5,\"name\":null,\"data\":[{}],\"scans\":[{}],\"events\":3,\"ip_subnet\":\"x/99\"}]", "\"text\"", "12"}) {
    fc::JsonDoc d(odd);
    CHECK(d.ok());
    for (auto f : {read::devices, read::gateway, read::clients, read::clientFacts, read::past, read::records, read::networks, read::wlans, read::zones, read::grid, read::policies, read::forwards, read::neighbours, read::around, read::scans, read::line, read::speeds, read::joins,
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

using FlowList = std::vector<std::shared_ptr<const Flow>>;
/** The newest flows that pass a filter. */
static FlowList flowsOf(Source& src, const FlowFilter& f, double hours = 30) {
  const double now = fc::unixNow();
  const fc::JsonDoc d(src.ask("/proxy/network/v2/api/site/default/traffic-flows", flowQuery(f, now - hours * 3600, now, 1000, 1), 0).body);
  FlowList v;
  for (fc::Json x : d.root()["data"]) v.push_back(std::make_shared<const Flow>(flowFrom(x)));
  return v;
}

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
  // Policies made out of a flow, the settings that block, and nothing that could be a key.
  echo.other = R"x([{"name":"Allow Dana's phone to 8.8.4.4 TCP 443 (Linkglass)","description":"Created by Linkglass","destination":{"regions":["PT"],"web_domains":["dana.example.com"]}},{"region":"PT"},{"ip_filtering":{"countries":"PT,NL"}},{"utm_token":"hunter2","auth_token_x":"hunter2","radius_secret":"hunter2","adopt_password":"hunter2","allow_list":["dana.example.com"],"block_list":["games.example.com","other.example.com"],"dns_filters":[{"allowed_sites":["dana.example.com"],"blocked_sites":[]}]},{"mode":"ip","value":"8.8.4.4","direction":"src"},{"ip":"8.8.4.4"},{"description":"Dana's own"}])x";
  const std::string made = src->get("/get/setting/ips", 0).body;
  fc::JsonDoc g(made);
  const fc::Json set = g.root();
  for (const char* s : {"dana", "hunter2", "8.8.4.4", "example.com", "token", "secret", "password", "\"PT", "NL"}) CHECK(!has(made, s));
  CHECK(fc::startsWith(set[size_t(0)]["name"].view(), "Allow ") && has(set[size_t(0)]["name"].str(), " (Linkglass)") && set[size_t(0)]["description"].str() == kMade && set[6]["description"].str().size() > 3 && set[6]["description"].str() != kMade);
  const std::string pt = set[1]["region"].str();
  CHECK(pt.size() == 2 && set[size_t(0)]["destination"]["regions"][size_t(0)].str() == pt && set[2]["ip_filtering"]["countries"].str().substr(0, 3) == pt + "," && set[2]["ip_filtering"]["countries"].str().size() == 5);
  CHECK(set[3]["allow_list"][size_t(0)].str() == set[size_t(0)]["destination"]["web_domains"][size_t(0)].str() && set[3]["block_list"].size() == 2 && set[4]["value"].str() == set[5]["ip"].str() && !set[4]["value"].view().empty());
  // What intrusion prevention found is nobody's secret, and the Blocked page goes by the words.
  echo.other = R"x([{"policies":[{"type":"INTRUSION_PREVENTION","internal_type":"MALICIOUS_HOSTS","name":"Malicious Hosts","ips_category":"MALICIOUS_HOSTS"},{"type":"FIREWALL","name":"Dana's hosts"}]},{"policy_type":"INTRUSION_PREVENTION","policy_name":"ET SCAN Telnet"},{"policy_type":"FIREWALL","policy_name":"Dana's hosts"}])x";
  fc::JsonDoc h(src->get("/traffic-flow-latest-statistics", 0).body);
  const fc::Json said = h.root(), named = said[size_t(0)]["policies"];
  CHECK(named[size_t(0)]["name"].str() == "Malicious Hosts" && said[1]["policy_name"].str() == "ET SCAN Telnet" && !has(fc::lower(named[1]["name"].str()), "dana") && named[1]["name"].str().size() > 3 && named[1]["name"].str() == said[2]["policy_name"].str());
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
  {  // a policy Linkglass made for the demo, seen through it: it is still known as one of its own, and says no names
    auto home = demoSource();
    const Net was = demoNet();
    FlowFilter f;
    f.action = 1, f.mac = macNamed(was, "ATLAS"), f.way = 1;
    const auto flows = flowsOf(*home, f);
    CHECK(!flows.empty());
    if (!flows.empty()) CHECK(apply(*home, was, blocking(was, *flows[0], {Blocking::Domain, Blocking::Client})).how == Outcome::Done);
    auto hidden = maskedSource(std::move(home));
    const Net n = everything(*hidden);
    int own = 0;
    for (const Policy& p : n.policies)
      if (ours(p)) own += fc::startsWith(p.name, "Block ") && !has(p.name, "ATLAS") && !has(p.name, "example") && p.note == kMade && p.to.what == Match::Domains && !has(p.to.values.at(0), "example");
    CHECK(own == 1 && n.told("filters") && n.filters.size() == 2 && n.exclusions.size() == 2);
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
  const Change listed{Change::Reporting, vacuum.id, 0, true};
  Net busy = *live.net();
  for (Policy& p : busy.policies) p.hits = p.id == vacuum.id ? 70000 : p.hits;
  CHECK(question(busy, listed) == "Enable flow logging for \xE2\x80\x9CVacuum stays home\xE2\x80\x9D?" && effects(*live.net(), listed) == std::vector<std::string>{"From now on, traffic that matches this policy is listed on the Blocked and Flows pages."} && effects(busy, listed).size() == 2 && has(effects(busy, listed)[1], "how far back the log goes"));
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

/** The networks around, what is remembered about them, and what scans of the channels found. */
static void theAir() {
  printf("the networks around\n");
  const std::string hall = "02:00:5e:10:00:05", loft = "02:00:5e:10:00:06", kitchen = "02:00:5e:10:00:07";
  auto put = [](Net& n, const std::string& json, void (*f)(fc::Json, Net&)) {
    fc::JsonDoc d(json);
    CHECK(d.ok());
    f(d.root(), n), n.index();
  };
  Net n = demoNet();
  {  // the rows of several access points are one network: the latest one says where it is, the loudest how well it is heard
    Net m = n;
    CHECK(n.device(hall)->vaps[0].bssid == "02:00:5e:30:04:00");  // one of their own among them is no neighbour
    put(m, R"([{"essid":"Before","bssid":"02:00:5E:40:01:01","channel":1,"bw":20,"band":"ng","signal":-60,"ap_mac":"02:00:5e:10:00:05","last_seen":1000},
      {"essid":"After","bssid":"02:00:5e:40:01:01","channel":11,"bw":40,"band":"ng","signal":-80,"ap_mac":"02:00:5e:10:00:06","last_seen":2000},
      {"essid":"Before","bssid":"02:00:5e:40:01:01","channel":1,"bw":20,"band":"ng","signal":-50,"ap_mac":"02:00:5e:10:00:06","last_seen":900},
      {"essid":"Rivera","bssid":"02:00:5e:30:04:00","channel":1,"ap_mac":"02:00:5e:10:00:06","last_seen":2000},{"essid":"No address","last_seen":2000},
      {"bssid":"02:00:5e:40:01:02","channel":149,"signal":7,"bw":4000}])", read::neighbours);
    CHECK(m.neighbours.size() == 2);
    const Neighbour* a = nullptr;
    const Neighbour* b = nullptr;
    for (const Neighbour& o : m.neighbours) (o.bssid == "02:00:5e:40:01:01" ? a : b) = &o;
    CHECK(a && a->ssid == "After" && a->channel == 11 && a->width == 40 && a->seen == 2000 && a->signal == -60 && a->by == hall && a->heard.size() == 2 && a->heard[1].ap == loft && a->heard[1].signal == -80);
    CHECK(b && b->ssid.empty() && b->band == Band::G5 && b->width == 320 && b->signal == 0 && b->heard.size() == 1);
  }
  auto named = [&](const char* ssid, int channel) -> const Neighbour& {
    for (const Neighbour& o : *n.around)
      if (o.ssid == ssid && o.channel == channel) return o;
    static const Neighbour none;
    return none;
  };
  // Who shares a channel with whom: only what hears it counts.
  auto shares = [&](const Neighbour& o) {
    std::string s;
    for (const OwnRadio& x : sharing(n, o)) s += x.device->name + " " + bandShort(x.radio->band) + ";";
    return s;
  };
  CHECK(shares(named("Northwind", 149)) == "Loft 5;" && shares(named("Harbor View 5G", 36)) == "Hallway 5;" && shares(named("Unit 4", 60)).empty() && shares(named("Cedar Lane", 100)).empty());
  CHECK(shares(named("", 4)) == "Kitchen 2.4;Hallway 2.4;" && shares(named("PrintServer", 6)).empty());  // where it is heard, the channel is another one
  CHECK(namesake(n, named("Rivera", 6)) && !namesake(n, named("Harbor View", 1)) && !namesake(n, named("", 4)));

  {  // since when they have been there
    const double t = 1.7e9, day = 86400;
    auto one = [](const char* bssid, double seen) {
      Neighbour o;
      o.bssid = bssid, o.seen = seen, o.heard = {{"ap", -70, seen}};
      return o;
    };
    Neighbourhood h;
    CHECK(!h.look({one("a", t)}, false, t) && h.all.empty());  // the list of one day says nothing about who is new
    CHECK(h.look({one("a", t - 10), one("b", t - 20 * day)}, true, t) && h.since == t && !h.fresh("a", t) && h.met("b")->first == t - 20 * day);
    CHECK(has(h.firstSeen("a"), " or earlier") && h.firstSeen("zz").empty());
    CHECK(!h.look({one("a", t + 50), one("b", t - 20 * day)}, true, t + 100) && h.met("a")->last == t + 50 && h.met("a")->first == t - 10);
    CHECK(h.look({one("a", t + 100), one("c", t + 160)}, false, t + 200) && h.fresh("c", t + 200) && h.met("c")->after == t + 100 && !has(h.firstSeen("c"), "earlier") && !h.fresh("c", t + 2 * day));
    h.all["c"].known = true;
    CHECK(!h.fresh("c", t + 200));
    // The app was closed for a week: it came some time in between, and is only new if that was within a day.
    CHECK(h.look({one("d", t + 7 * day), one("e", t + 5 * day)}, true, t + 7 * day + 5) && h.fresh("d", t + 7 * day + 5) && !h.fresh("e", t + 7 * day + 5) && fc::startsWith(h.firstSeen("d"), "Between "));
    const Neighbourhood back = Neighbourhood::from(h.text());
    CHECK(back.since == h.since && back.read == h.read && back.all.size() == h.all.size() && back.met("c")->known && back.met("d")->after == h.met("d")->after && back.met("e")->first == h.met("e")->first);
    CHECK(Neighbourhood::from("").all.empty() && Neighbourhood::from("{\"networks\":{\"a\":[1]}}").all.empty() && Neighbourhood::from("{\"since\":5,\"networks\":{\"a\":7}}").met("a")->first == 0);
    // What nobody has heard for months is forgotten, unless somebody marked it.
    h.look({one("a", t + 200 * day)}, true, t + 200 * day);
    CHECK(h.met("a") && h.met("c") && !h.met("b") && !h.met("d"));
  }

  // Scans: each band has its own time, and an access point can be at it.
  put(n, R"([{"mac":"02:00:5e:10:00:05","spectrum_scan_timestamp":1700000000000,"spectrum_scanning":true,"scans":[{"radio":"ng","spectrum_table":[{"channel":1,"width":20,"utilization":130,"interference":-88},{"channel":6,"width":20,"utilization":20,"interference":7}]},
      {"radio":"na","spectrum_table_time":1700000500,"spectrum_table":[{"channel":36,"width":80,"utilization":5}]}]},
    {"mac":"02:00:5e:10:00:06","quick_scan_state":{"in_progress":true,"last_band":"na"},"scans":[{"radio":"ng","spectrum_table":[]}]},{"mac":"02:00:5e:10:00:07"}])", read::scans);
  CHECK(n.scans.size() == 2 && scanOf(n, hall, Band::G2)->at == 1700000000 && scanOf(n, hall, Band::G5)->at == 1700000500 && !scanOf(n, loft, Band::G2) && !scanOf(n, hall, Band::G6));
  CHECK(scanOf(n, hall, Band::G2)->channels[0].busy == 100 && scanOf(n, hall, Band::G2)->channels[0].noise == -88 && !scanOf(n, hall, Band::G2)->channels[1].noise);
  CHECK(scanningOf(n, hall) && scanningOf(n, hall)->full && scanningOf(n, loft) && !scanningOf(n, loft)->full && scanningOf(n, loft)->band == Band::G5 && !scanningOf(n, kitchen));
  CHECK(barred(n, scan(n, hall)) == "This access point is already scanning." && barred(n, scan(n, loft, Band::G2)) == "This access point is already scanning.");
}

/** Having an access point scan the channels. */
static void scanning() {
  printf("scanning the channels\n");
  const std::string hall = "02:00:5e:10:00:05", loft = "02:00:5e:10:00:06", kitchen = "02:00:5e:10:00:07", rack = "02:00:5e:10:00:03";
  Bench b;
  auto net = [&] { return b.live.net(); };
  auto scanned = [&] {
    CHECK(waitFor([&] { b.live.want("scans", 1); return !net()->scans.empty(); }));
  };
  scanned();
  Change c = scan(*net(), hall, Band::G5);
  const double before = c.since;
  CHECK(before > 0 && question(*net(), c) == "Start a quick 5 GHz scan on Hallway?" && verb(*net(), c) == "Start Scan" && effects(*net(), c).size() == 2 && has(effects(*net(), c)[0], "80 MHz wide"));
  CHECK(!cutsOff(*net(), c, macNamed(*net(), "Ava's iPad")));
  Changing r = b.run(c);
  CHECK(r.phase == Changing::Done && r.text.empty() && b.lastNote().first == "Hallway: 5 GHz quick scan started via Linkglass");
  CHECK(b.sent() == std::vector<std::string>{R"(POST /proxy/network/api/s/default/cmd/devmgr {"cmd":"quick-scan","mac":"02:00:5e:10:00:05","scan-band":"na","scan-bw":80})"});
  CHECK(scanningOf(*net(), hall) && !scanningOf(*net(), hall)->full && scanningOf(*net(), hall)->band == Band::G5 && barred(*net(), scan(*net(), hall)) == "This access point is already scanning." && barred(*net(), scan(*net(), loft)).empty());
  r = b.run(c);  // already on its way
  CHECK(r.phase == Changing::Failed && r.text == "This access point is already scanning. No scan was started." && b.sent().empty());
  {  // the console has it already, only this app doesn't know
    Net old = *net();
    old.scanning.clear();
    const Outcome o = apply(b.s, old, scan(old, hall, Band::G2));
    CHECK(o.how == Outcome::Already && b.sent().empty());
  }

  // What can't be done, and why.
  Net n = *net();
  auto no = [&](const Change& x) { return barred(n, x); };
  CHECK(no(scan(n, kitchen, Band::G2)) == "This access point doesn't support quick scans." && no(scan(n, kitchen)).empty() && no(scan(n, rack)) == "This device has no Wi-Fi radios." && no(scan(n, "02:00:5e:10:00:99")) == "The access point is no longer listed.");
  CHECK(no(scan(n, loft, Band::G6)) == "The 6 GHz radio of this access point is off.");
  for (Device& d : n.devices)
    if (d.mac == loft) d.upWired = false, d.upMac = hall;
  CHECK(has(no(scan(n, loft, Band::G5)), "wireless uplink") && has(no(scan(n, loft)), "wireless uplink"));
  n.scanning.clear();
  const std::string ipad = macNamed(n, "Ava's iPad");  // on the access point in the loft
  CHECK(n.client(ipad)->at == loft && cutsOff(n, scan(n, loft), ipad) && cutsOff(n, scan(n, hall), ipad) && !cutsOff(n, scan(n, kitchen), ipad) && !cutsOff(n, scan(n, hall, Band::G5), ipad));
  CHECK(meshedTo(n, hall).size() == 1 && has(fc::join(effects(n, scan(n, hall)), " "), "Loft is connected through it and goes offline too."));
  for (Device& d : n.devices)
    if (d.mac == hall) d.scanRadio = true;
  CHECK(!cutsOff(n, scan(n, hall), ipad) && has(fc::join(effects(n, scan(n, hall)), " "), "its Wi-Fi stays on") && !has(fc::join(effects(n, scan(n, hall)), " "), "Its Wi-Fi is off"));

  // Refused, unheard, and without an answer.
  Live::settling = 2;
  c = scan(*net(), loft, Band::G2);
  b.meddle([](const std::string&, fc::HttpReply& a) { a.sent = true, a.status = 400, a.body = R"({"meta":{"rc":"error","msg":"api.err.InvalidTarget"},"data":[]})"; return true; });
  r = b.run(c);
  CHECK(r.phase == Changing::Failed && has(r.text, "The access point can't do this scan."));
  b.meddle([](const std::string&, fc::HttpReply& a) { a.sent = true, a.status = 200, a.body = R"({"meta":{"rc":"ok"},"data":[]})"; return true; });  // it says so to anything
  r = b.run(c);
  CHECK(r.phase == Changing::Unsure && r.text == "The console accepted the command, but the access point hasn't started scanning." && has(b.lastNote().first, "not confirmed by the console"));
  b.meddle([](const std::string&, fc::HttpReply& a) { a.sent = true; return true; });
  r = b.run(c);
  CHECK(r.phase == Changing::Unsure && b.sent().size() == 1);
  b.meddle(nullptr);
  r = b.run(c);
  CHECK(r.phase == Changing::Done && b.sent().size() == 1 && has(b.sent()[0], "\"scan-band\":\"ng\",\"scan-bw\":20"));
  // And when it is over there is something newer to look at.
  CHECK(waitFor([&] { b.live.want("scans", 1); return !scanningOf(*net(), hall) && scanOf(*net(), hall, Band::G5) && scanOf(*net(), hall, Band::G5)->at > before + 60; }, 30));
  CHECK(scanOf(*net(), hall, Band::G2)->at < before + 60);
  Live::settling = 15;

  // Marking a network as known, and that this is still so the next time.
  const std::wstring file = fc::appDir() + L"\\around.json";
  std::string bssid;
  for (int run = 0; run < 2; run++) {
    Live live(demoSource(), L"", nullptr, file);
    CHECK(waitFor([&] { auto m = live.net(); return m->hood && m->around && !m->around->empty(); }));
    if (!run) bssid = live.net()->around->front().bssid;
    const auto* m = live.net()->hood->met(bssid);
    CHECK(m && m->known == (run == 1));
    live.know(bssid, true), live.know("nobody", true);
    CHECK(live.net()->hood->met(bssid)->known && !live.net()->hood->met("nobody"));
  }
  DeleteFileW(file.c_str());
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
  const std::string tv = macNamed(*b.live.net(), "Living room TV"), other = "02:00:5e:20:00:09", as = "\"matching_target\":\"MAC\",\"matching_target_type\":\"SPECIFIC\",\"macs\":[\"" + tv + "\"]";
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

static const Policy& policyOf(const Change& c) { return c.rule->policy; }
static std::string shortName(const Change& c) { return policyOf(c).name.substr(0, policyOf(c).name.rfind(" (Linkglass)")); }

/** What was blocked and why, what blocks, and the policies that are made out of a flow. */
static void blockedTraffic() {
  printf("blocked traffic\n");
  auto src = demoSource();
  const Net n = everything(*src);
  auto make = [](double t, Flow::Way way, const char* from, const char* to, int port, const char* type, const char* kind, const char* policy = "", const char* id = "") {
    auto f = std::make_shared<Flow>();
    f->id = fc::fmt("%.0f-%s-%d", t, from, port), f->t = t, f->way = way, f->blocked = true, f->protocol = "TCP", f->policyType = type, f->policyKind = kind, f->policy = policy, f->policyId = id;
    (strlen(from) == 17 ? f->from.mac : f->from.ip) = from, (strlen(to) == 17 ? f->to.mac : f->to.ip) = to, f->to.port = port;
    if (f->policyType == "INTRUSION_PREVENTION") f->threat = policy;
    return f;
  };
  auto idOf = [&](const char* name, bool origin) {
    for (const Policy& p : n.policies)
      if (p.name == name) return origin ? p.origin : p.id;
    return std::string();
  };
  const std::string vacuum = macNamed(n, "Robot vacuum"), atlas = macNamed(n, "ATLAS"), vault = macNamed(n, "VAULT");
  auto why = [&](const char* type, const char* kind, const std::string& id = "") { return reasonOf(n, *make(1, Flow::Outgoing, "10.0.0.1", "10.0.0.2", 1, type, kind, "x", id.c_str())); };
  CHECK(why("FIREWALL", "CONNTRACK") == Reason::BuiltIn && why("FIREWALL", "FIREWALL_POLICY", idOf("Vacuum stays home", false)) == Reason::Custom && why("FIREWALL", "FIREWALL_POLICY", idOf("Vacuum stays home", true)) == Reason::Custom);
  CHECK(why("FIREWALL", "PREDEFINED_FIREWALL_RULE", idOf("Block All Traffic", true)) == Reason::BuiltIn && why("FIREWALL", "PREDEFINED_FIREWALL_RULE", "gone") == Reason::BuiltIn && why("FIREWALL", "FIREWALL_POLICY", "gone") == Reason::Custom);
  CHECK(why("INTRUSION_PREVENTION", "SIGNATURE") == Reason::Threat && why("INTRUSION_PREVENTION", "MALICIOUS_HOSTS") == Reason::Threat && why("AD_BLOCKING", "") == Reason::Ads && why("CONTENT_FILTERING", "") == Reason::Content && why("PROTECTION", "GEO_IP") == Reason::Region && why("ZERO_DAY", "") == Reason::Protection && why("QOS", "") == Reason::Other && why("", "") == Reason::Other);
  CHECK(reasonOf(n, FlowStats::Item{"", "SSH", 1, 1, "INTRUSION_PREVENTION"}) == Reason::Threat && reasonOf(n, FlowStats::Item{idOf("Vacuum stays home", true), "", 1, 1, "FIREWALL"}) == Reason::Custom && reasonOf(n, FlowStats::Item{"", "", 1, 1, "FIREWALL"}) == Reason::BuiltIn);
  CHECK(std::string(reasonName(Reason::Threat)) == "Intrusion Prevention" && std::string(reasonName(Reason::Other)) == "Other" && static_cast<int>(Reason::Other) == kReasons - 1);

  // Whoever knocks from outside is one line for each reason, however many ports they try. On the inside it is who wanted to go where.
  FlowList list = {make(100, Flow::Incoming, "203.0.113.9", "192.0.2.61", 23, "INTRUSION_PREVENTION", "SIGNATURE", "Scan"), make(90, Flow::Incoming, "203.0.113.9", "192.0.2.61", 22, "INTRUSION_PREVENTION", "SIGNATURE", "Scan"),
                   make(95, Flow::Incoming, "203.0.113.9", "192.0.2.61", 22, "INTRUSION_PREVENTION", "SIGNATURE", "Scan"), make(80, Flow::Incoming, "203.0.113.9", "192.0.2.61", 443, "FIREWALL", "CONNTRACK"),
                   make(70, Flow::Incoming, "203.0.113.10", "192.168.1.10", 8096, "INTRUSION_PREVENTION", "SIGNATURE", "Scan"), make(120, Flow::Outgoing, vacuum.c_str(), "198.51.100.1", 443, "FIREWALL", "FIREWALL_POLICY", "V", "v"),
                   make(110, Flow::Outgoing, vacuum.c_str(), "198.51.100.1", 8883, "FIREWALL", "FIREWALL_POLICY", "V", "v"), make(60, Flow::Outgoing, vacuum.c_str(), "198.51.100.1", 443, "FIREWALL", "FIREWALL_POLICY", "V", "v")};
  auto open = make(200, Flow::Outgoing, vacuum.c_str(), "198.51.100.1", 443, "FIREWALL", "FIREWALL_POLICY");
  open->blocked = false;
  list.push_back(open);
  auto four = make(90, Flow::Incoming, "203.0.113.9", "192.0.2.61", 22, "INTRUSION_PREVENTION", "SIGNATURE", "Scan");
  four->count = 4, list[1] = four;
  const std::vector<Group> g = grouped(n, list);
  CHECK(g.size() == 5 && g[0].last->t == 120 && g[0].count == 2 && g[0].first == 60 && g[0].ports == std::vector<int>{443} && g[1].count == 1 && g[1].ports == std::vector<int>{8883});
  CHECK(g[2].count == 6 && g[2].first == 90 && g[2].last->t == 100 && (g[2].ports == std::vector<int>{22, 23}) && g[2].reason == Reason::Threat && !g[2].forwarded && g[3].reason == Reason::BuiltIn && g[3].count == 1 && g[4].forwarded);
  CHECK(grouped(n, {}).empty());

  // Port forwards: as they are aimed at from outside, and where they lead.
  CHECK(forwardedPorts(n) == (std::vector<int>{7777, 8096, 8123, 9308}));
  CHECK(forwardOf(n, *list[4]) && forwardOf(n, *list[4])->name == "Jellyfin" && !forwardOf(n, *list[0]) && !forwardOf(n, *make(1, Flow::Outgoing, "192.168.1.10", "198.51.100.1", 8096, "", "")));
  CHECK(forwardOf(n, *make(1, Flow::Incoming, "203.0.113.9", "192.0.2.61", 8123, "", "")) && !forwardOf(n, *make(1, Flow::Incoming, "203.0.113.9", "192.0.2.61", 9308, "", "")));  // that one is for UDP
  {
    Net x = n;
    x.forwards[0].port = "7000-7400, 80", x.forwards[1].on = false, x.forwards[2].port = "0";
    const auto ports = forwardedPorts(x);
    CHECK(ports.front() == 80 && std::count_if(ports.begin(), ports.end(), [](int p) { return p >= 7000 && p < 7500; }) == 100 && !std::count(ports.begin(), ports.end(), 8096) && !std::count(ports.begin(), ports.end(), 0));
  }

  // The demo's own.
  FlowFilter f;
  f.action = 2;
  std::map<Reason, int> by;
  for (const char* type : {"", "AD_BLOCKING", "CONTENT_FILTERING"}) {
    f.type = type;
    for (const auto& x : flowsOf(*src, f)) by[reasonOf(n, *x)]++;
  }
  CHECK(by[Reason::Custom] > 100 && by[Reason::Threat] > 20 && by[Reason::Ads] > 20 && by[Reason::Content] > 0 && by.size() == 4);
  f = {}, f.action = 2, f.way = 4;
  int wrong = 0;
  for (const auto& x : flowsOf(*src, f)) wrong += x->way == Flow::Incoming || !x->blocked;
  f = {}, f.ports = {22, 8096}, f.type = "INTRUSION_PREVENTION";
  int signs = 0, forwards = 0;
  for (const auto& x : flowsOf(*src, f)) signs += x->signature > 0 && !x->category.empty(), forwards += forwardOf(n, *x) != nullptr, wrong += (x->to.port != 22 && x->to.port != 8096) || x->threat.empty() || !x->blocked;
  CHECK(signs > 5 && forwards > 0 && wrong == 0);

  // Policies that block without a word in the log, and everything that blocks.
  const auto quiet = unlisted(n);
  CHECK(quiet.size() == 6 && quiet[0]->hits == 9310 && quiet[1]->hits == 2240 && quiet[2]->name == "Known bad addresses" && quiet[3]->builtin && quiet[5]->name == "Kids' tablets after 21:00");
  auto all = barriers(n);
  auto find = [&](const std::string& name) {
    for (const Barrier& b : all)
      if (b.name == name) return b;
    return Barrier{Barrier::Policy, "?"};
  };
  CHECK(all.size() > 20 && all[0].kind == Barrier::Policy && all.back().policy->builtin && find("Vacuum stays home").about == "Things to Internet: Any traffic from Robot vacuum" && find("Vacuum stays home").on);
  CHECK(find("Intrusion Prevention").about == "12 threat categories on Home, Things and Guests" && find("Intrusion Prevention").on && find("Region Blocking").about == "No countries selected" && !find("Region Blocking").on);
  CHECK(find("Ads").about == "Ads on Home and Guests" && find("Tablets").about == "2 categories and 1 domain on 2 clients" && find("Ads").kind == Barrier::Content);
  {
    Net x = n;
    x.clients[0].blocked = true, x.guard.mode = "ids", x.regions = {true, true, "ingress", {"AQ", "BV"}}, x.filters.clear();
    all = barriers(x);
    CHECK(find(nameOf(x.clients[0])).kind == Barrier::Client && find("Region Blocking").about == "Traffic from all but 2 countries" && has(find("Intrusion Prevention").about, ". Detection only") && !find("Intrusion Prevention").on && find("Ads").id == "?");
    x.guard.mode = "disabled";
    all = barriers(x);
    CHECK(find("Intrusion Prevention").about == "Known threats" && !find("Intrusion Prevention").on);
    x.fetched.clear(), all = barriers(x);
    CHECK(find("Intrusion Prevention").id == "?" && find("Region Blocking").id == "?");
  }

  // Where the two ends of a flow are, if the console doesn't say.
  auto zone = [&](const Flow& x, bool source) { return zoneOf(n, x, source) ? zoneOf(n, x, source)->name : std::string("none"); };
  auto x = make(1, Flow::Outgoing, vacuum.c_str(), "198.51.100.1", 443, "FIREWALL", "FIREWALL_POLICY", "V", "v");
  CHECK(zone(*x, true) == "Things" && zone(*x, false) == "External");
  x->from.zoneId = "zone-3";
  CHECK(zone(*x, true) == "Cameras");
  x->from = {}, x->from.networkId = "net-guests";
  CHECK(zone(*x, true) == "Guests");
  x = make(1, Flow::Local, "192.168.30.99", "192.168.1.1", 443, "FIREWALL", "CONNTRACK");
  CHECK(zone(*x, true) == "Cameras" && zone(*x, false) == "Gateway");
  x->from.ip = "fe80::1";
  CHECK(zone(*x, true) == "none" && has(barred(n, allowing(n, *x)), "zone of this traffic is unknown"));
  x = make(1, Flow::Incoming, "203.0.113.9", "02:00:5e:10:00:01", 22, "FIREWALL", "CONNTRACK");
  CHECK(zone(*x, true) == "External" && zone(*x, false) == "Gateway");

  // Letting a flow through, as narrow as it was.
  f = {}, f.action = 2, f.mac = vacuum, f.ports = {8883};
  const FlowList robot = flowsOf(*src, f);
  CHECK(!robot.empty());
  if (robot.empty()) return;
  const std::string there = robot[0]->to.ip;
  Change c = allowing(n, *robot[0]);
  const Policy p = policyOf(c);
  CHECK(c.kind == Change::Create && c.on && c.id == vacuum && p.action == "ALLOW" && !p.answers && p.ip == "IPV4" && p.protocol == "tcp" && p.from.what == Match::Macs && p.from.values == std::vector<std::string>{vacuum} && p.to.what == Match::Ips && p.to.values == std::vector<std::string>{there} && p.to.ports == "8883");
  CHECK(p.name == "Allow Robot vacuum to " + there + " TCP 8883 (Linkglass)" && barred(n, c).empty() && invalid(n, c).empty() && unallowable(n, *robot[0]).empty());
  CHECK(question(n, c) == "Allow this traffic?" && verb(n, c) == "Allow" && noted(n, c) == "Firewall policy " + shortName(c) + " created" && named(n, c, "The console isn't responding.") == "Firewall policy " + shortName(c) + ": the console isn't responding.");
  const auto text = effects(n, c);
  CHECK(text.size() == 3 && text[0] == "Creates the firewall policy \xE2\x80\x9C" + shortName(c) + "\xE2\x80\x9D, first in the list for Things to Internet." && has(text[2], "private MAC"));
  c = allowing(n, *robot[0], Blocking::Domain);
  CHECK(policyOf(c).to.what == Match::Domains && policyOf(c).to.values == std::vector<std::string>{"device.example.net"} && policyOf(c).ip == "BOTH" && shortName(c) == "Allow Robot vacuum to device.example.net TCP 8883");
  Flow lookup = *robot[0];  // the domain of a lookup isn't where it goes
  lookup.to.port = 53, lookup.protocol = "UDP";
  CHECK(toDomain(*robot[0]) && !toDomain(lookup) && policyOf(allowing(n, lookup, Blocking::Domain)).to.what == Match::Ips && shortName(allowing(n, lookup, Blocking::Domain)) == "Allow Robot vacuum to " + there + " UDP 53");
  lookup.to.port = 443, lookup.to.domain.clear();
  CHECK(!toDomain(lookup));
  x = make(1, Flow::Local, "02:00:5e:20:00:1a", "192.168.1.10", 445, "FIREWALL", "FIREWALL_POLICY", "B", "");
  c = allowing(n, *x);
  CHECK(policyOf(c).answers && policyOf(c).from.zoneId == "zone-2" && policyOf(c).to.zoneId == "zone-1");  // between two networks the answer has to be let through too
  x = make(1, Flow::Incoming, "203.0.113.9", "192.0.2.61", 51820, "FIREWALL", "FIREWALL_POLICY", "B", "");
  x->protocol = "UDP", x->to.mac = "02:00:5e:10:00:01";
  c = allowing(n, *x);
  CHECK(shortName(c) == "Allow 203.0.113.9 to Gateway UDP 51820" && policyOf(c).to.what == Match::Any && policyOf(c).to.ports == "51820" && policyOf(c).protocol == "udp" && policyOf(c).from.what == Match::Ips && has(fc::join(effects(n, c), " "), "opens your network"));
  x->protocol = "ICMP", x->to.port = 0;
  CHECK(shortName(allowing(n, *x)) == "Allow 203.0.113.9 to Gateway ICMP" && policyOf(allowing(n, *x)).ip == "IPV4" && policyOf(allowing(n, *x)).protocol == "icmp");
  x->protocol = "IPv6-ICMP", x->from.ip = "2001:db8::9";
  CHECK(policyOf(allowing(n, *x)).ip == "IPV6" && policyOf(allowing(n, *x)).protocol == "icmpv6");
  x->protocol = "GRE";
  CHECK(shortName(allowing(n, *x)) == "Allow 2001:db8::9 to Gateway" && policyOf(allowing(n, *x)).protocol == "all");
  // Where a policy is of no use.
  auto useless = [&](const char* type, const char* kind, const char* to = "10.0.0.2") { return unallowable(n, *make(1, Flow::Outgoing, "10.0.0.1", to, 1, type, kind)); };
  CHECK(has(useless("INTRUSION_PREVENTION", "SIGNATURE"), "Intrusion prevention runs before") && has(useless("PROTECTION", "GEO"), "Region blocking runs") && has(useless("AD_BLOCKING", ""), "content filter") && has(useless("ZERO_DAY", ""), "wasn't blocked by a firewall policy") && has(useless("FIREWALL", "CONNTRACK", ""), "gives no address") && useless("FIREWALL", "CONNTRACK").empty());
  {
    Net y = n;
    for (Policy& q : y.policies) q.states = "INVALID";
    CHECK(has(unallowable(y, *make(1, Flow::Outgoing, "10.0.0.1", "10.0.0.2", 1, "FIREWALL", "FIREWALL_POLICY", "V", y.policies[0].id.c_str())), "no open connection"));
  }

  // Blocking more of the same.
  f = {}, f.action = 1, f.mac = atlas, f.way = 1;
  const FlowList mine = flowsOf(*src, f);
  CHECK(mine.size() > 10 && whats(*mine[0]).size() == 4 && whos(n, *mine[0]).size() == 3);
  const Flow& m = *mine[0];
  Blocking how;
  c = blocking(n, m, how);
  CHECK(!c.on && c.id == atlas && policyOf(c).action == "BLOCK" && policyOf(c).protocol == "all" && policyOf(c).to.ports.empty() && shortName(c) == "Block " + m.to.ip + " for ATLAS" && barred(n, c).empty() && question(n, c) == "Block this traffic?" && verb(n, c) == "Block");
  how = {Blocking::Domain, Blocking::Network, {31, 8 * 60, 15 * 60 + 30}};
  c = blocking(n, m, how);
  CHECK(shortName(c) == "Block " + m.to.domain + " for Home, Monday to Friday, 08:00-15:30" && c.id.empty() && policyOf(c).from.what == Match::Networks && policyOf(c).from.values == std::vector<std::string>{"net-home"} && policyOf(c).to.what == Match::Domains && policyOf(c).schedule == "Monday to Friday, 08:00\xE2\x80\x93" "15:30" && c.rule->hours == how.hours);
  how = {Blocking::App, Blocking::Zone};
  c = blocking(n, m, how, "Netflix");
  CHECK(shortName(c) == "Block Netflix for Home" && policyOf(c).to.values == std::vector<std::string>{std::to_string(m.cat * 65536 + m.app)} && policyOf(c).from.what == Match::Any && policyOf(c).ip == "BOTH");
  c = blocking(n, m, {Blocking::Country, Blocking::Client}, "Ireland");
  CHECK(shortName(c) == "Block Ireland for ATLAS" && policyOf(c).to.what == Match::Regions && policyOf(c).to.values == std::vector<std::string>{m.to.region} && shortName(blocking(n, m, {Blocking::Country})) == "Block " + m.to.region + " for ATLAS");
  x = make(1, Flow::Incoming, "203.0.113.9", "192.168.1.10", 8096, "FIREWALL", "FIREWALL_POLICY");
  x->from.region = "NL", x->to.mac = vault;
  CHECK((whats(*x) == std::vector<Blocking::What>{Blocking::Address, Blocking::Country}) && shortName(blocking(n, *x, {})) == "Block 203.0.113.9 to VAULT" && policyOf(blocking(n, *x, {})).from.what == Match::Ips && policyOf(blocking(n, *x, {})).to.what == Match::Ips && shortName(blocking(n, *x, {Blocking::Country, Blocking::Zone}, "Netherlands")) == "Block Netherlands to Home");
  x->to.mac = "02:00:5e:10:00:01", x->to.ip = "192.0.2.61";
  CHECK(whos(n, *x) == std::vector<Blocking::Who>{Blocking::Zone} && barred(n, blocking(n, *x, {Blocking::Address, Blocking::Zone})).empty());
  x = make(1, Flow::Local, atlas.c_str(), "192.168.1.1", 443, "FIREWALL", "FIREWALL_POLICY");
  CHECK(whats(*x) == std::vector<Blocking::What>{Blocking::Address} && has(barred(n, blocking(n, *x, {})), "could cut off the console"));
  {
    Net y = n;
    y.consoleAt.push_back("192.168.1.10");
    x = make(1, Flow::Local, vacuum.c_str(), "192.168.1.10", 443, "FIREWALL", "FIREWALL_POLICY");
    CHECK(has(barred(y, blocking(y, *x, {})), "The console runs at this address") && barred(y, allowing(y, *x)).empty());
    y.zones[1].ext.clear();
    CHECK(has(barred(y, blocking(y, m, {})), "official API for firewall zones"));
    y = n;
    for (Network& w : y.networks) w.ext.clear();
    CHECK(has(barred(y, blocking(y, m, {Blocking::Address, Blocking::Network})), "official API for this network") && barred(y, blocking(y, m, {})).empty());
  }
  how = {}, how.hours.days = 0;
  CHECK(invalid(n, blocking(n, m, how)) == "Select at least one day.");
  {  // a long name is cut, in one piece
    Net y = n;
    for (Client& k : y.clients)
      if (k.mac == atlas) k.name = std::string(97, 'x') + "\xC3\xA9\xC3\xA9\xC3\xA9";
    const std::string s = policyOf(blocking(y, m, {})).name;
    CHECK(s.size() <= 122 && has(s, " (Linkglass)") && fc::utf8(fc::wide(s)) == s);
  }

  // Times.
  CHECK(hoursText({}).empty() && hoursText({127, 21 * 60, 6 * 60}) == "Every day, 21:00\xE2\x80\x93" "06:00" && hoursText({96, 0, 0}) == "Saturday and Sunday" && hoursText({31, 0, 0}) == "Monday to Friday" && hoursText({124, 0, 0}) == "Wednesday to Sunday" && hoursText({97, 60, 120}) == "Saturday to Monday, 01:00\xE2\x80\x93" "02:00" && hoursText({21, 0, 0}) == "Monday, Wednesday and Friday" && hoursText({65, 0, 0}) == "Monday and Sunday" && hoursText({126, 0, 0}) == "Tuesday to Sunday" && hoursText({0, 0, 0}) == "Never" && hoursText({4, 0, 90}) == "Wednesday, 00:00\xE2\x80\x93" "01:30");
  auto when = [](const char* schedule) {
    Net y;
    const fc::JsonDoc d(std::string(R"([{"_id":"p","name":"x","schedule":)") + schedule + "}]");
    read::policies(d.root(), y);
    return y.policies.empty() ? std::string("none") : y.policies[0].schedule;
  };
  CHECK(when(R"({"mode":"ALWAYS"})").empty() && when("null").empty() && when(R"({"mode":"EVERY_DAY","time_range_start":"21:00","time_range_end":"06:00"})") == hoursText({127, 21 * 60, 6 * 60}) && when(R"({"mode":"EVERY_WEEK","repeat_on_days":["mon","wed"],"time_all_day":true,"time_range_start":"09:00","time_range_end":"12:00"})") == "Monday and Wednesday");
  CHECK(when(R"({"mode":"EVERY_WEEK","repeat_on_days":["sat","sun"],"time_range_start":"09:00","time_range_end":"12:00"})") == "Saturday and Sunday, 09:00\xE2\x80\x93" "12:00" && when(R"({"mode":"EVERY_DAY"})") == "At set times" && when(R"({"mode":"SOMETHING_NEW"})") == "At set times");
  CHECK(minutesOf("21:00") == 1260 && minutesOf("9.30") == 570 && minutesOf(" 7 ") == 420 && minutesOf("0:05") == 5 && minutesOf("23:59") == 1439 && minutesOf("24:00") == 0);
  for (const char* s : {"", "x", ":", "7:", ":30", "7:5", "7:60", "25", "24:01", "123", "-1", "1:2:3", "7:00pm"}) CHECK(minutesOf(s) == -1);
  int tablets = 0;
  for (const Policy& q : n.policies) tablets += q.name == "Kids' tablets after 21:00" && q.schedule == "Every day, 21:00\xE2\x80\x93" "07:00";
  CHECK(tablets == 1);
}

/** Making policies out of flows, and taking them away again. */
static void creating() {
  printf("creating policies\n");
  Bench b;
  const std::string at = "/proxy/network/integration/v1/sites/site-1/firewall/policies";
  auto net = [&] { return b.live.net(); };
  auto lost = [&](bool on) {
    std::lock_guard<std::mutex> lk(b.s.mu);
    b.s.lost = on;
  };
  const std::string vacuum = macNamed(*net(), "Robot vacuum"), atlas = macNamed(*net(), "ATLAS");
  FlowFilter f;
  f.action = 2, f.mac = vacuum, f.ports = {8883};
  const FlowList robot = flowsOf(*b.s.house, f);
  f = {}, f.action = 1, f.mac = atlas, f.way = 1;
  const FlowList mine = flowsOf(*b.s.house, f);
  CHECK(!robot.empty() && !mine.empty());
  if (robot.empty() || mine.empty()) return;
  const Flow &x = *robot[0], &m = *mine[0];
  const Change allow = allowing(*net(), x);
  const std::string name = shortName(allow);
  const size_t before = net()->policies.size();
  Changing r = b.run(allow);
  auto out = b.sent();
  const std::string body = R"({"enabled":true,"name":"Allow Robot vacuum to )" + x.to.ip + R"j( TCP 8883 (Linkglass)","description":"Created by Linkglass","action":{"type":"ALLOW","allowReturnTraffic":false},"source":{"zoneId":"zone-ext-2","trafficFilter":{"type":"MAC_ADDRESS","macAddressFilter":{"macAddresses":["02:00:5e:20:00:1a"]}}},"destination":{"zoneId":"zone-ext-0","trafficFilter":{"type":"IP_ADDRESS","ipAddressFilter":{"type":"IP_ADDRESSES","matchOpposite":false,"items":[{"type":"IP_ADDRESS","value":")j" + x.to.ip + R"("}]},"portFilter":{"type":"PORTS","matchOpposite":false,"items":[{"type":"PORT_NUMBER","value":8883}]}}},"ipProtocolScope":{"ipVersion":"IPV4","protocolFilter":{"type":"NAMED_PROTOCOL","protocol":{"name":"TCP"},"matchOpposite":false}},"loggingEnabled":false,"reportFlowEnabled":true})";
  CHECK(r.phase == Changing::Done && r.text.empty() && r.works && out.size() == 2 && out[0] == "POST " + at + " " + body);
  CHECK(out.size() == 2 && has(out[1], ("PUT " + at + "/ordering?sourceFirewallZoneId=zone-ext-2&destinationFirewallZoneId=zone-ext-0 {\"orderedFirewallPolicyIds\":{\"beforeSystemDefined\":[\"of-pol-own-1\",").c_str()));
  const auto after = net();
  const Policy* p = twinOf(*after, *allow.rule);
  CHECK(p && ours(*p) && p->on && p->note == kMade && after->policies.size() == before + 1 && barred(*after, allow) == "This policy already exists." && b.lastNote().first == "Firewall policy " + name + " created via Linkglass");
  if (!p) return;
  const Trial t = tryConnection(*after, {End::Client, vacuum}, {End::Address, x.to.ip}, "tcp", 8883);
  CHECK(t.answer == Trial::Allowed && t.decided == p->id && tryConnection(*after, {End::Client, vacuum}, {End::Address, x.to.ip}, "tcp", 443).answer == Trial::Blocked);

  // Somebody disabled it: it is enabled, and no second one is made.
  const std::string id = p->id;
  CHECK(b.run({Change::Policy, id, 0, false}).phase == Changing::Done && barred(*net(), allow).empty() && has(effects(*net(), allow)[0], "Enables the firewall policy \xE2\x80\x9C") && noted(*net(), allow) == "Firewall policy " + name + " enabled");
  r = b.run(allow), out = b.sent();
  CHECK(r.phase == Changing::Done && r.text.empty() && out.size() == 1 && has(out[0], "PUT ") && has(out[0], "\"enabled\":true") && net()->policies.size() == before + 1 && net()->policy(id)->on);
  {  // It is on the console, but not known here yet, as after an answer that got lost.
    Net old = *net();
    std::erase_if(old.policies, [&](const Policy& q) { return q.id == id; });
    old.index();
    {
      std::lock_guard<std::mutex> lk(b.s.mu);
      b.s.sent.clear();
    }
    CHECK(barred(old, allow).empty() && apply(b.s, old, allow).how == Outcome::Already && b.sent().empty());
  }

  // Blocking, some of it at certain times.
  const Change night = blocking(*net(), m, {Blocking::Domain, Blocking::Network, {127, 22 * 60, 6 * 60}});
  r = b.run(night), out = b.sent();
  CHECK(r.phase == Changing::Done && r.text.empty() && out.size() == 2 && out[0] == "POST " + at + R"( {"enabled":true,"name":"Block )" + m.to.domain + R"j( for Home, every day, 22:00-06:00 (Linkglass)","description":"Created by Linkglass","action":{"type":"BLOCK"},"source":{"zoneId":"zone-ext-1","trafficFilter":{"type":"NETWORK","networkFilter":{"networkIds":["net-ext-0"],"matchOpposite":false}}},"destination":{"zoneId":"zone-ext-0","trafficFilter":{"type":"DOMAIN","domainFilter":{"type":"DOMAINS","domains":[")j" + m.to.domain + R"("]}}},"ipProtocolScope":{"ipVersion":"IPV4_AND_IPV6"},"loggingEnabled":false,"reportFlowEnabled":true,"schedule":{"mode":"EVERY_DAY","timeFilter":{"startTime":"22:00","stopTime":"06:00"}}})");
  {
    const auto now = net();
    const Policy* q = twinOf(*now, *night.rule);
    CHECK(q && q->schedule == "Every day, 22:00\xE2\x80\x93" "06:00" && b.lastNote().first == "Firewall policy Block " + m.to.domain + " for Home, every day, 22:00-06:00 created via Linkglass");
  }
  const std::string both = "\"ipProtocolScope\":{\"ipVersion\":\"IPV4_AND_IPV6\"},\"loggingEnabled\":false,\"reportFlowEnabled\":true";
  const std::pair<Blocking, std::string> others[] = {
      {{Blocking::App, Blocking::Zone, {}}, "\"source\":{\"zoneId\":\"zone-ext-1\"},\"destination\":{\"zoneId\":\"zone-ext-0\",\"trafficFilter\":{\"type\":\"APPLICATION\",\"applicationFilter\":{\"applicationIds\":[" + std::to_string(m.cat * 65536 + m.app) + "]}}}," + both + "}"},
      {{Blocking::Country, Blocking::Client, {5, 0, 0}}, "\"trafficFilter\":{\"type\":\"REGION\",\"regionFilter\":{\"regions\":[\"" + m.to.region + "\"]}}}," + both + ",\"schedule\":{\"mode\":\"EVERY_WEEK\",\"repeatOnDays\":[\"MONDAY\",\"WEDNESDAY\"]}}"},
      {{Blocking::Address, Blocking::Client, {64, 60, 90}}, "\"schedule\":{\"mode\":\"EVERY_WEEK\",\"repeatOnDays\":[\"SUNDAY\"],\"timeFilter\":{\"startTime\":\"01:00\",\"stopTime\":\"01:30\"}}}"}};
  for (const auto& [how, part] : others) {
    const Change c = blocking(*net(), m, how, "Something");
    r = b.run(c), out = b.sent();
    CHECK(r.phase == Changing::Done && r.text.empty() && out.size() == 2 && has(out[0], part.c_str()) && twinOf(*net(), *c.rule) && barred(*net(), c) == "This policy already exists.");
  }
  CHECK(!twinOf(*net(), *blocking(*net(), m, {}).rule));  // the one for Sundays is another

  // What Linkglass made, it can delete. Nothing else.
  std::vector<Change> made;
  for (const Policy& q : net()->policies)
    if (ours(q)) made.push_back(removal(q));
  CHECK(made.size() == 5);
  const Change alien = removal(b.policyNamed("Vacuum stays home", "Things"));
  CHECK(has(barred(*net(), alien), "only deletes policies it created") && b.run(alien).phase == Changing::Failed && b.sent().empty());
  for (const Change& c : made) {
    CHECK(has(question(*net(), c), "Delete policy \xE2\x80\x9C") && !has(question(*net(), c), "(Linkglass)") && effects(*net(), c).size() == 2 && verb(*net(), c) == "Delete");
    r = b.run(c), out = b.sent();
    CHECK(r.phase == Changing::Done && r.text.empty() && out.size() == 1 && has(out[0], ("DELETE " + at + "/of-" + c.id).c_str()) && !net()->policy(c.id) && has(b.lastNote().first, " deleted via Linkglass"));
  }
  CHECK(net()->policies.size() == before && barred(*net(), made[0]) == "The policy is no longer listed.");

  // When it goes wrong.
  const double settling = Live::settling;
  Live::settling = 2;
  b.meddle([](const std::string&, fc::HttpReply& a) { a.sent = true, a.status = 400, a.body = R"({"statusCode":400,"message":"no"})"; return true; });
  r = b.run(allow);
  CHECK(r.phase == Changing::Failed && has(r.text, "The console rejected the change (error 400): no") && b.sent().size() == 1 && !twinOf(*net(), *allow.rule));
  b.meddle([](const std::string& what, fc::HttpReply& a) { a.sent = true, a.status = 500; return has(what, "/ordering"); });
  r = b.run(allow);
  CHECK(r.phase == Changing::Done && r.text == "The policy is on the console, but \xE2\x80\x9CVacuum stays home\xE2\x80\x9D comes before it and still blocks this traffic." && !r.works && twinOf(*net(), *allow.rule) && has(b.lastNote().first, "(another policy still blocks it)"));
  b.meddle(nullptr);
  r = b.run(allow), out = b.sent();  // once more, and only its place is still to do
  CHECK(r.phase == Changing::Done && r.text.empty() && r.works && out.size() == 1 && has(out[0], "/ordering") && has(b.lastNote().first, " moved to the top of the list via Linkglass"));
  CHECK(b.run(removal(*twinOf(*net(), *allow.rule))).phase == Changing::Done);
  lost(true);  // it does as it is told, and nobody hears of it
  r = b.run(allow), out = b.sent();
  CHECK(r.phase == Changing::Done && r.text.empty() && out.size() == 2 && has(out[0], "POST ") && has(out[1], "/ordering") && twinOf(*net(), *allow.rule));
  if (const Policy* q = twinOf(*net(), *allow.rule)) {
    r = b.run(removal(*q));
    CHECK(r.phase == Changing::Done && r.text.empty() && b.sent().size() == 1 && !twinOf(*net(), *allow.rule));
  }
  lost(false);
  // The console writes the address in a way nobody has seen yet: it goes by the name then, and no second one is made.
  b.twist([](const std::string&, fc::HttpReply& a) { a.body = replaced(a.body, "\"matching_target\":\"MAC\"", "\"matching_target\":\"MAC_ADDRESS\""), a.body = replaced(a.body, "\"macs\":[", "\"hardware\":["); return true; });
  r = b.run(allow);
  CHECK(r.phase == Changing::Done && r.text.empty() && !twinOf(*net(), *allow.rule) && barred(*net(), allow) == "A policy with this name already exists. Check it on the Firewall page.");
  r = b.run(allow);
  CHECK(r.phase == Changing::Failed && b.sent().empty());
  b.twist(nullptr);
  Live::settling = settling;
}

/** What intrusion prevention leaves alone: two lists that are only saved as a whole. */
static void exclusions() {
  printf("exclusions\n");
  Exclusion e;
  auto typed = [&](const char* s) {
    e = {};
    return targeted(s, e) ? e.mode + " " + e.value : std::string("no");
  };
  CHECK(typed(" 192.0.2.1 ") == "ip 192.0.2.1" && typed("192.0.2.77/24") == "subnet 192.0.2.0/24" && typed("192.0.2.1/32") == "ip 192.0.2.1" && typed("2001:DB8:0::1") == "ip 2001:db8::1" && typed("2001:db8::77/64") == "subnet 2001:db8::/64" && typed("10.0.0.0/8") == "subnet 10.0.0.0/8");
  for (const char* s : {"", "x", "192.0.2", "192.0.2.300", "192.0.2.1/", "192.0.2.1/33", "0.0.0.0/0", "10.0.0.0/7", "192.0.2.1/2x", "192.0.2.1-192.0.2.9", "::/0", "example.com", "192.0.2.1 192.0.2.2"}) CHECK(typed(s) == "no");

  Bench b;
  auto net = [&] { return b.live.net(); };
  Flow f;
  f.threat = "SSH brute force attempt", f.category = "scan", f.signature = 9000101, f.from.ip = "203.0.113.7", f.to.ip = "192.0.2.61", f.policyType = "INTRUSION_PREVENTION";
  const Change address = exclusion(f, Exclusion::Source);
  CHECK(barred(*net(), address) == "Loading intrusion prevention settings.");
  CHECK(waitFor([&] { b.live.want("exclusions", 5); return net()->told("exclusions"); }) && net()->exclusions.size() == 2);
  const std::string put = "PUT /proxy/network/api/s/default/set/setting/ips_suppression ";
  auto ran = [&](const Change& x) {
    const Changing r = b.run(x);
    const auto out = b.sent();
    CHECK(r.phase == Changing::Done && r.text.empty() && out.size() == 1 && fc::startsWith(out[0], put));
    return out.empty() ? std::string() : out[0].substr(put.size());
  };
  auto off = [](Change x) {
    x.on = false;
    return x;
  };
  const std::string head = R"({"_id":"set-spared","site_id":"site-1","alerts":[{"id":9000140,"gid":1,"signature":"Outdated TLS version","category":"policy","type":"track","tracking":[{"mode":"ip","value":"192.168.1.10","direction":"src"}]})", white = R"(],"whitelist":[{"mode":"ip","value":"198.51.100.250","direction":"both"})";
  const std::string from = R"({"mode":"ip","value":"203.0.113.7","direction":"src"})", dest = R"({"mode":"ip","value":"192.0.2.61","direction":"dest"})", ssh = R"(,{"id":9000101,"gid":1,"signature":"SSH brute force attempt","category":"scan","type":)", rest = white + "," + from + "]}";
  CHECK(question(*net(), address) == "Exclude 203.0.113.7 from intrusion prevention?" && verb(*net(), address) == "Exclude" && has(effects(*net(), address)[0], "Traffic from 203.0.113.7 is no longer checked for threats."));
  CHECK(question(*net(), listing({}, true)) == "Exclude an address from intrusion prevention?" && invalid(*net(), listing({}, true)) == "Enter an IP address or subnet.");
  CHECK(ran(address) == head + rest);
  CHECK(barred(*net(), address) == "This address is already excluded." && b.lastNote().first == "Intrusion prevention: 203.0.113.7 excluded via Linkglass" && barred(*net(), exclusion(f, Exclusion::Destination)).empty());
  // A signature: for one address, for a second one, then for all.
  const Change one = suppression(f, Exclusion::Destination), two = suppression(f, Exclusion::Source), all = suppression(f);
  CHECK(question(*net(), one) == "Suppress signature \xE2\x80\x9CSSH brute force attempt\xE2\x80\x9D for 192.0.2.61?" && question(*net(), all) == "Suppress signature \xE2\x80\x9CSSH brute force attempt\xE2\x80\x9D?" && verb(*net(), all) == "Suppress");
  CHECK(ran(one) == head + ssh + "\"track\",\"tracking\":[" + dest + "]}" + rest && barred(*net(), one) == "This signature is already suppressed.");
  CHECK(ran(two) == head + ssh + "\"track\",\"tracking\":[" + dest + "," + from + "]}" + rest && net()->exclusions.size() == 5);
  CHECK(question(*net(), off(two)) == "Stop suppressing signature \xE2\x80\x9CSSH brute force attempt\xE2\x80\x9D for 203.0.113.7?" && ran(off(two)) == head + ssh + "\"track\",\"tracking\":[" + dest + "]}" + rest);
  CHECK(ran(all) == head + ssh + "\"all\",\"tracking\":[" + dest + "]}" + rest);
  CHECK(barred(*net(), two) == "This signature is already suppressed for all traffic." && barred(*net(), all) == "This signature is already suppressed." && b.lastNote().first == "Intrusion prevention: signature \xE2\x80\x9CSSH brute force attempt\xE2\x80\x9D suppressed via Linkglass");
  CHECK(ran(off(all)) == head + rest && barred(*net(), off(all)) == "This exclusion is no longer listed.");
  CHECK(ran(one) == head + ssh + "\"track\",\"tracking\":[" + dest + "]}" + rest && ran(off(one)) == head + rest);  // without an address it would do nothing, and goes
  CHECK(question(*net(), off(address)) == "Remove the exclusion of 203.0.113.7?" && ran(off(address)) == head + white + "]}" && net()->exclusions.size() == 2);
  f.signature = 0;
  CHECK(has(barred(*net(), suppression(f)), "gives no number for this signature") && barred(*net(), exclusion(f, Exclusion::Source)).empty());
  // Typed by hand.
  Exclusion hand;
  CHECK(invalid(*net(), listing(hand, true)) == "Enter an IP address or subnet.");
  hand.value = "192.0.2.5/24";
  CHECK(has(invalid(*net(), listing(hand, true)), "such as 192.0.2.0/24") && targeted("192.0.2.5/24", hand) && invalid(*net(), listing(hand, true)).empty());
  CHECK(has(ran(listing(hand, true)), R"(,{"mode":"subnet","value":"192.0.2.0/24","direction":"both"}]})") && ran(listing(hand, false)) == head + white + "]}");
  hand = {}, hand.mode = "network", hand.value = "net-guests";
  CHECK(question(*net(), listing(hand, true)) == "Exclude Guests from intrusion prevention?" && invalid(*net(), listing(hand, true)).empty());

  // What is in there that isn't known here stays as it is. A list that has never been used may be missing.
  std::string text;
  const auto ok = [](fc::HttpReply& a) { a.sent = true, a.status = 200, a.body = R"({"meta":{"rc":"ok"},"data":[]})"; };
  auto with = [&](const std::string& section) {
    b.twist(nullptr);
    text = R"({"meta":{"rc":"ok"},"data":[)" + section + "]}";
    b.meddle([&](const std::string& what, fc::HttpReply& a) { return text = R"({"meta":{"rc":"ok"},"data":[)" + what.substr(what.find('{')) + "]}", ok(a), true; });
    b.twist([&](const std::string& path, fc::HttpReply& a) { if (has(path, "ips_suppression")) a.body = text; return true; });
    const double since = fc::unixNow();
    b.live.refresh();
    CHECK(waitFor([&] { b.live.want("exclusions", 5); return net()->fetched.at("exclusions") > since + 0.05; }));
  };
  f.signature = 9000101;
  const std::string deep = R"({"_id":"a","new":{"deep":[1,null,true,"x\"y"]},"whitelist":[{"mode":"ip","value":"192.0.2.9","direction":"both","note":"mine"}],"alerts":[{"id":9000101,"gid":1,"type":"track","extra":7,"tracking":[{"mode":"network","value":"net-home","direction":"src"})", tail = R"(]},{"id":9000101,"gid":3,"type":"all","tracking":[]}]})";
  with(deep + tail);
  CHECK(ran(two) == deep + "," + from + tail);
  with(R"({"_id":"a","whitelist":[]})");
  CHECK(ran(two) == R"({"_id":"a","whitelist":[],"alerts":[{"id":9000101,"gid":1,"signature":"SSH brute force attempt","category":"scan","type":"track","tracking":[)" + from + "]}]}");
  with(R"({"_id":"a","alerts":[]})");
  CHECK(ran(address) == R"({"_id":"a","alerts":[],"whitelist":[)" + from + "]}");
  // A console that keeps these somewhere else: nothing is sent.
  with(R"({"_id":"a"})");
  Changing r = b.run(address);
  CHECK(r.phase == Changing::Failed && has(r.text, "gave no usable answer. Nothing was changed.") && b.sent().empty());
  with(R"({"_id":"a","alerts":[],"whitelist":[]})");
  b.meddle([](const std::string&, fc::HttpReply& a) { a.sent = true, a.status = 400, a.body = R"({"meta":{"rc":"error","msg":"api.err.Invalid"},"data":[]})"; return true; });
  r = b.run(address);
  CHECK(r.phase == Changing::Failed && has(r.text, "The console rejected the change") && b.sent().size() == 1);
  // It takes the entry, and drops another one with it.
  with(R"({"_id":"a","alerts":[],"whitelist":[{"mode":"ip","value":"192.0.2.9","direction":"both"}]})");
  b.meddle([&](const std::string&, fc::HttpReply& a) { return text = R"({"data":[{"alerts":[],"whitelist":[)" + from + "]}]}", ok(a), true; });
  r = b.run(address);
  CHECK(r.phase == Changing::Done && r.text == "Other exclusions changed too.");
  b.twist(nullptr), b.meddle(nullptr);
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
  CHECK(v->list.size() >= 60 && (v->list[0]->policy == "Block everything else" || !v->list[0]->threat.empty()));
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
  CHECK(st->clients.size() > 10 && st->clients.size() <= 30 && st->clients[0].n >= st->clients[9].n && !st->stopped.empty() && st->stopped[0].n >= st->stopped.back().n && !st->policies[0].type.empty() && !st->regions.empty() && st->regions[0].n >= st->regions.back().n && st->allowed[0] > st->blocked[0] && st->blocked[0] > 0 && !st->policies.empty() && !st->destinations.empty() && !st->apps.empty());

  // What is asked, word for word, and what odd answers are read as.
  f = {}, f.mac = atlas, f.action = 2, f.risk = 1, f.way = 3, f.service = "DNS", f.ports = {53}, f.text = "a\"b";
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
  {  // what intrusion prevention found: by its signature, or because the address is on a list and there is no signature
    const fc::JsonDoc a(R"({"policies":[{"type":"INTRUSION_PREVENTION","internal_type":"SIGNATURE","name":"Scan","ips_category":"SCAN"}],"ips":{"signature":"Telnet login scan","signature_id":9000102,"category_name":"scan"}})");
    const fc::JsonDoc b(R"({"policies":[{"type":"INTRUSION_PREVENTION","internal_type":"MALICIOUS_HOSTS","name":"Malicious Hosts","ips_category":"MALICIOUS_HOSTS"}]})");
    const Flow x = flowFrom(a.root()), y = flowFrom(b.root());
    CHECK(x.threat == "Telnet login scan" && x.signature == 9000102 && x.category == "scan" && y.threat == "Malicious Hosts" && !y.signature && y.category == "MALICIOUS_HOSTS");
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
  // What is blocked, and what could be done about it. (Nothing is sent.)
  waitFor([&] {
    n = live.net();
    int there = 0;
    for (const char* part : {"guard", "exclusions", "regions", "filters"}) live.want(part, 5), there += n->told(part) || n->missing.count(part);
    return there == 4;
  }, 15);
  printf("intrusion prevention: known %d, on %d, blocks %d, %zu networks of %zu, %d categories, %zu exclusions; region blocking on %d, %zu countries; %zu content filters\n", n->told("guard"), n->guard.on(), n->guard.stops(), n->guard.networks.size(), n->networks.size(), n->guard.categories, n->exclusions.size(), n->regions.on, n->regions.codes.size(), n->filters.size());
  int kinds[5] = {}, reasons[kReasons] = {}, inside = 0, forwarded = 0, several = 0, able[6] = {}, attempts = 0;
  for (const Barrier& b : barriers(*n)) kinds[b.kind]++;
  printf("what blocks: %d policies, %d clients, %d protections, %d content filters; %zu policies block without flow logging; %zu ports are forwarded\n", kinds[Barrier::Policy], kinds[Barrier::Client], kinds[Barrier::Threats] + kinds[Barrier::Region], kinds[Barrier::Content], unlisted(*n).size(), forwardedPorts(*n).size());
  FlowFilter stopped;
  stopped.action = 2;
  std::shared_ptr<const Flows> f;
  const double took = timed([&] { return f = past.flows(stopped, false, true), !f->error.empty() || f->end || (f->back > 0 && f->back < fc::unixNow() - 86400); }, 120);
  const std::vector<Group> groups = grouped(*n, f->list);
  for (const Group& g : groups) {
    const Flow& x = *g.last;
    reasons[static_cast<int>(g.reason)]++, inside += x.way != Flow::Incoming, forwarded += g.forwarded, several += g.count > 1, attempts += g.count;
    able[0] += unallowable(*n, x).empty() && barred(*n, allowing(*n, x)).empty(), able[1] += barred(*n, exclusion(x, Exclusion::Source)).empty(), able[2] += barred(*n, exclusion(x, Exclusion::Destination)).empty(), able[3] += barred(*n, suppression(x)).empty();
    able[4] += barred(*n, blocking(*n, x, {Blocking::Address, whos(*n, x)[0]})).empty(), able[5] += zoneOf(*n, x, true) && zoneOf(*n, x, false);
  }
  printf("blocked: %zu flows after %.1f s, back %.1f h, %zu groups (%d of several, %d attempts), %d from inside, %d on a forwarded port %s\n", f->list.size(), took, (fc::unixNow() - f->back) / 3600, groups.size(), several, attempts, inside, forwarded, f->error.c_str());
  for (int k = 0; k < kReasons; k++)
    if (reasons[k]) printf("  %s: %d groups\n", reasonName(static_cast<Reason>(k)), reasons[k]);
  printf("could be allowed %d, source excluded %d, destination excluded %d, signature suppressed %d, address blocked %d; both zones known %d\n", able[0], able[1], able[2], able[3], able[4], able[5]);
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
  theAir();
  scanning();
  disturbed();
  aboutClients();
  forms();
  blockedTraffic();
  creating();
  exclusions();
  history();
  keepingUp();
  DeleteFileW((dir + L"\\log.txt").c_str()), RemoveDirectoryW(dir.c_str());
  printf("%d checks passed, %d failed\n", g_passed, g_failed);
  for (int i = 1; i + 1 < argc; i++)
    if (!strcmp(argv[i], "--env")) return real(argv[i + 1]) + g_failed;
  return g_failed != 0;
}
