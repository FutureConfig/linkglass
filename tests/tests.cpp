// Tests of everything below the drawing: text and JSON, reading answers, keeping up to date, the firewall.
//   tests.exe                    all of it, on made-up data
//   tests.exe --env <file>       also asks a real console, reading only, and prints counts and types, never values
#include <atomic>
#include <cstdio>
#include <cstring>

#include "air.h"
#include "blocks.h"
#include "health.h"
#include "live.h"
#include "reach.h"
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
  ask("content-filtering/categories", read::topics);
  ask("trafficroutes", read::detours);
  ask("rest/usergroup", read::limits);
  auto askAt = [&](const std::string& p, void (*f)(fc::Json, Net&)) {  // these are elsewhere
    const fc::HttpReply r = src.get(p, 0);
    const fc::JsonDoc d(r.body);
    CHECK(r.ok() && d.ok());
    f(d.root()["data"].isArr() ? d.root()["data"] : d.root(), n);
  };
  askAt("/proxy/network/v2/api/fingerprint_devices/0", read::types);
  askAt("/proxy/network/integration/v1/sites", read::site);
  askAt("/proxy/network/integration/v1/sites/" + n.site + "/dns/policies?limit=200", read::dns);
  for (const char* part : {"forwards", "policies", "guard", "exclusions", "regions", "filters", "topics", "detours", "limits", "types", "site", "dns"}) n.fetched[part] = 1;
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
                   read::wans, read::models, read::system, read::status, read::leases, read::routes, read::guard, read::exclusions, read::regions, read::filters, read::topics, read::limits, read::types, read::detours, read::site, read::dns}) {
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
  CHECK(wrong(vault, "") == "The local DNS name of this client needs it. Remove that first." && wrong(vault, "192.168.1.12").empty() && wrong(forge, "").empty());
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

/** What was added with the everyday switches: settings of clients and devices, port forwards, routes, records and filters. */
static void everyday() {
  printf("everyday settings\n");
  const Net n = demoNet();
  auto named = [&](const char* who) { return *n.record(macNamed(n, who)); };
  auto gear = [&](const char* name) {
    for (const Device& d : n.devices)
      if (d.name == name) return d;
    return Device{};
  };
  CHECK(n.limits.size() == 2 && n.limits[0].builtin && n.limits[0].none() && limitText(n.limits[0]) == "No limit" && n.limits[1].name == "Tablets" && limitText(n.limits[1]) == "50 Mbps down, 10 Mbps up");
  CHECK(n.limit("") == &n.limits[0] && n.limit("ug-1") == &n.limits[1] && !n.limit("ug-7"));
  CHECK(limitText({"", "", 512, -1}) == "512 kbps down" && limitText({"", "", -1, 2500}) == "2.5 Mbps up");
  CHECK(named("VAULT").dns == "vault.home.arpa" && has(named("VAULT").note, "Backups run") && named("Ava's iPad").limit == "ug-1" && named("Office printer").lock == gear("Loft").mac && named("ATLAS").lock.empty() && !named("ATLAS").type);
  int away = 0;
  for (const auto& [mac, c] : *n.known) away += !n.client(mac);
  CHECK(away == 4);  // they are only on record
  CHECK(gear("Core").led == "default" && gear("Gateway").led.empty() && gear("Core").given == "Core" && !gear("Core").locating && !n.testing && n.wans[0].country == "US" && countryName("US").size() > 2 && countryName("??") == "??");
  CHECK(n.dns.size() == 5 && n.dns[0].domain == "*.apps.home.arpa" && n.dns[0].type == DnsRecord::A && n.dns[0].ttl == 300 && n.dns[1].type == DnsRecord::Srv && n.dns[1].port == 5060 && n.dns[1].value == "vault.home.arpa" && n.dns[3].type == DnsRecord::Forward && !n.dns[3].on && n.dns[4].type == DnsRecord::Cname);
  CHECK(n.detours.size() == 2 && n.detours[0].what == Detour::Domains && n.detours[0].values.size() == 2 && n.detours[0].clients.size() == 1 && n.detours[0].on && n.detours[1].what == Detour::All && n.detours[1].networks.size() == 1 && n.detours[1].strict && n.links.at(n.detours[0].link) == "Sweden VPN");
  CHECK(n.types && n.types->size() > 30 && std::is_sorted(n.types->begin(), n.types->end(), [](const DeviceType& a, const DeviceType& b) { return _stricmp(a.name.c_str(), b.name.c_str()) < 0; }) && !n.types->front().kind.empty());
  CHECK(n.topics.size() == 32 && topicName("ADVERTISEMENT") == "Ads" && topicName("DATING_AND_RELATIONSHIPS") == "Dating and Relationships" && topicName("PEER_TO_PEER") == "Peer to Peer" && topicName("INTERNET_CALLING_AND_VOIP") == "Internet Calling and VoIP" && topicName("DNS_TUNNELING") == "DNS Tunneling" && topicName("").empty());
  CHECK(n.forwards[2].name == "Home Assistant" && n.forwards[2].from == "203.0.113.0/24" && n.forwards[0].from == "any" && n.forwards[0].id == "pf-1" && n.forwards.back().id.empty() && n.filters[1].safe.size() == 1);

  // Ports and domains as somebody types them.
  using P = std::vector<std::pair<int, int>>;
  const P one{{443, 443}}, three{{80, 80}, {443, 443}, {8000, 8100}};
  CHECK(portsIn("443") == one && portsIn(" 80, 443,8000-8100 ") == three);
  for (const char* bad : {"", "0", "65536", "80,", ",80", "80-", "90-80", "a", "80 81", "1-2-3", "-5", "80;81", "999999999999"}) CHECK(portsIn(bad).empty());
  for (const char* good : {"nas", "nas.home.arpa", "NAS.Home.arpa", "*.home.arpa", "_sip._tcp.home.arpa", "a-b.c1", "1.example", "xn--bcher-kva.example"}) CHECK(isDomain(good));
  for (const char* bad : {"", ".", "a..b", ".a", "a.", "-a.b", "a-.b", "a b", "a/b", "http://a.b", "*", "*a.b", "a.*.b", "b\xC3\xBC" "cher.example"}) CHECK(!isDomain(bad));
  CHECK(!isDomain(std::string(64, 'a') + ".b") && isDomain(std::string(63, 'a') + ".b"));

  // What else a console could say.
  Net m;
  auto put = [&](const char* json, void (*f)(fc::Json, Net&)) {
    const fc::JsonDoc d(json);
    CHECK(d.ok());
    f(d.root(), m);
  };
  put(R"([{"_id":"a","name":"Old limit","dst_port":"80","fwd":"192.168.1.9","fwd_port":"80","src":"198.51.100.7","src_limiting_enabled":false},{"_id":"b","dst_port":"81","fwd":"192.168.1.9","src_limiting_enabled":true,"src_limiting_type":"firewall_group","src_firewall_group_id":"g","enabled":false},
         {"_id":"c","dst_port":"82","fwd":"192.168.1.9","src":""},{"dst_port":"83","is_upnp":true,"enabled":false}])", read::forwards);
  CHECK(m.forwards[0].from == "any" && m.forwards[1].listed && !m.forwards[1].on && m.forwards[1].toPort.empty() && m.forwards[2].from == "any" && m.forwards[2].on && m.forwards[3].upnp && m.forwards[3].on);
  put(R"([{"_id":"a","matching_target":"IP","ip_addresses":[{"ip_or_subnet":"198.51.100.0/24"}],"ip_ranges":[{"ip_start":"192.0.2.1","ip_stop":"192.0.2.9"}],"target_devices":[{"type":"ALL_CLIENTS"}]},{"_id":"b","matching_target":"REGION","regions":["SE"],"target_devices":[{"client_mac":"02:00:5E:00:00:0A"}]}])", read::detours);
  CHECK(m.detours[0].everyone && m.detours[0].values.size() == 2 && m.detours[0].values[1] == "192.0.2.1-192.0.2.9" && m.detours[1].what == Detour::Regions && m.detours[1].clients[0] == "02:00:5e:00:00:0a" && m.detours[1].on);
  put(R"([{"id":"a","type":"NAPTR_RECORD","domain":"x"},{"id":"b","type":"MX_RECORD","domain":"y","mailServerDomain":"mail.y","priority":10,"enabled":false}])", read::dns);
  CHECK(m.dns.size() == 2 && m.dns[0].type == DnsRecord::Other && m.dns[0].on && m.dns[1].type == DnsRecord::Mx && m.dns[1].value == "mail.y" && m.dns[1].priority == 10 && !m.dns[1].on);
  put(R"({"id":"b","type":"TXT_RECORD","domain":"y","text":"v=spf1 -all"})", read::dns);
  CHECK(m.dns.size() == 1 && m.dns[0].type == DnsRecord::Txt && m.dns[0].value == "v=spf1 -all");
  put(R"([{"_id":"d","type":"udm","model":"UDMPRO","mac":"02:00:5e:00:00:01","adopted":true,"state":1,"wan1":{"up":true,"ip":"192.0.2.9"},"speedtest-status":{"status_summary":1}}])", read::devices);
  CHECK(m.testing && m.devices[0].given.empty() && m.devices[0].led.empty());
  put(R"([{"_id":"d","type":"udm","model":"UDMPRO","mac":"02:00:5e:00:00:01","adopted":true,"state":1,"wan1":{"up":true,"ip":"192.0.2.9"},"speedtest-status":{"status_summary":1},"speedtest-pending-interfaces":[]}])", read::devices);
  CHECK(!m.testing);

  // Hidden names stay hidden in the new parts too, and what is no name stays as it is.
  auto through = maskedSource(demoSource());
  const Net h = everything(*through);
  std::string all;
  for (const DnsRecord& r : h.dns) all += r.domain + " " + r.value + "\n";
  for (const Detour& d : h.detours) all += d.name + " " + fc::join(d.values, " ") + "\n";
  for (const SpeedLimit& l : h.limits) all += l.name + "\n";
  for (const Forward& f : h.forwards) all += f.name + " " + f.to + "\n";
  for (const auto& [mac, c] : *h.known) all += c.name + " " + c.note + " " + c.dns + "\n";
  for (const char* s : {"home.arpa", "example", "forge", "jellyfin", "Jellyfin", "Sweden", "Tablets", "Terraria", "Backups", "VAULT", "Ava"}) CHECK(!has(all, s));
  CHECK(h.dns.size() == 5 && h.detours.size() == 2 && h.limits[0].name == "Default" && h.types && h.types->size() == n.types->size() && h.types->front().name == n.types->front().name && h.topics == n.topics && h.wans[0].country.size() == 2 && h.wans[0].country != "US" && h.site == n.site);
}

/** Renaming a device, its LED, finding it, and a speed test. */
static void aboutDevices() {
  printf("changing devices\n");
  Bench b;
  Script& s = b.s;
  Live& live = b.live;
  Live::settling = 2;
  const std::string A = "/proxy/network/api/s/default/", core = "02:00:5e:10:00:02", gate = "02:00:5e:10:00:01", loft = "02:00:5e:10:00:06", dev = A + "rest/device/dev-1 ", cmd = "POST " + A + "cmd/devmgr ";
  auto now = [&](const std::string& mac) { return *live.net()->device(mac); };
  auto only = [&](const std::string& what) { return b.sent() == std::vector<std::string>{what}; };
  auto said = [&](const char* what) { return b.lastNote().first == std::string(what) + " via Linkglass"; };
  auto can = [&](const Change& c) { return barred(*live.net(), c); };

  // A name.
  Change title{Change::Title, core, 0, false, "Core \"10G\""};
  CHECK(typed(title) && can(title).empty() && present(*live.net(), title) == "Core" && question(*live.net(), title) == "Rename Core" && verb(*live.net(), title) == "Rename" && effects(*live.net(), title).size() == 1);
  Changing r = b.run(title);
  CHECK(r.phase == Changing::Done && r.text.empty() && only("PUT " + dev + "{\"name\":\"Core \\\"10G\\\"\"}") && said("Core: renamed to \xE2\x80\x9C" "Core \"10G\"\xE2\x80\x9D") && now(core).name == title.text);
  CHECK(b.run(title).phase == Changing::Done && b.sent().empty());
  title.text.clear();
  CHECK(invalid(*live.net(), title) == "Enter a name." && apply(s, *live.net(), title).how == Outcome::Failed);
  title.text = std::string(129, 'x');
  CHECK(invalid(*live.net(), title) == "A name can have up to 128 characters.");
  title.text = "Core";
  auto twisted = [&](const std::string& is, const std::string& becomes, const Change& c) {
    b.twist([=](const std::string& p, fc::HttpReply& a) { if (has(p, "/stat/device/")) a.body = replaced(a.body, is, becomes); return true; });
    r = b.run(c);
    b.twist(nullptr);
    CHECK(r.phase == Changing::Failed && b.sent().empty());
    return r.text;
  };
  CHECK(twisted("Core \\\"10G\\\"", "Attic", title) == "The name has been changed on the console in the meantime. Check it and try again. Nothing was changed.");
  CHECK(twisted("dev-1", "dev-9", title) == "The device is no longer on the console. Nothing was changed." && twisted(core, loft, title) == "The device is no longer on the console. Nothing was changed.");
  Change shown = title;
  shown.was = "Attic";
  CHECK(has(can(shown), "in the meantime"));
  CHECK(b.run(title).phase == Changing::Done && now(core).name == "Core");

  // The LED.
  Change led{Change::Led, loft, 0, false, "off"};
  CHECK(!typed(led) && can(led).empty() && present(*live.net(), led) == "default" && can({Change::Led, gate, 0, false, "off"}) == "The LED of this device can't be changed." && invalid(*live.net(), {Change::Led, loft, 0, false, "blue"}) == "Select what the LED does.");
  r = b.run(led);
  CHECK(r.phase == Changing::Done && only("PUT " + A + "rest/device/dev-5 {\"led_override\":\"off\"}") && said("Loft: LED turned off") && now(loft).led == "off");
  led.text = "default";
  CHECK(b.run(led).phase == Changing::Done && said("Loft: LED follows the site setting") && now(loft).led == "default");

  // Finding it.
  const Change find{Change::Locate, loft, 0, true}, stop{Change::Locate, loft, 0, false};
  CHECK(question(*live.net(), find) == "Locate Loft?" && verb(*live.net(), stop) == "Stop Locating");
  r = b.run(find);
  CHECK(r.phase == Changing::Done && only(cmd + "{\"cmd\":\"set-locate\",\"mac\":\"" + loft + "\"}") && said("Loft: locating started") && now(loft).locating && !now(core).locating);
  r = b.run(stop);
  CHECK(r.phase == Changing::Done && only(cmd + "{\"cmd\":\"unset-locate\",\"mac\":\"" + loft + "\"}") && said("Loft: locating stopped") && !now(loft).locating);
  {
    Net n = *live.net();
    for (Device& d : n.devices) d.state = 0;
    CHECK(barred(n, find) == "The device is offline." && barred(n, led) == "The device is offline." && barred(n, title).empty() && barred(n, {Change::Locate, "02:00:5e:00:00:00", 0, true}) == "The device is no longer listed.");
  }

  // Something else changed along with it, answers go missing, and a console that says yes and does nothing.
  b.twist([&](const std::string& p, fc::HttpReply& a) { if (has(p, "/stat/device/") && !s.sent.empty()) a.body = replaced(a.body, "\"locating\":false", "\"locating\":true,\"uptime\":5,\"jumboframe_enabled\":true"); return true; });
  title.text = "Middle";
  r = b.run(title);
  CHECK(r.phase == Changing::Done && r.text == "Other settings of this device changed too: jumboframe_enabled.");
  b.twist(nullptr);
  title.text = "Core";
  { std::lock_guard<std::mutex> lk(s.mu); s.lost = true; }
  for (const Change& c : {title, find, stop}) CHECK((r = b.run(c)).phase == Changing::Done && b.sent().size() == 1 && shows(*live.net(), c));
  { std::lock_guard<std::mutex> lk(s.mu); s.lost = false; }
  b.meddle([](const std::string&, fc::HttpReply& a) { return a.sent = true, a.status = 200, true; });
  title.text = "Middle", led.text = "on";
  for (const Change& c : {title, led, find}) CHECK((r = b.run(c)).phase == Changing::Unsure && r.text == "The console accepted the change but still reports the previous setting." && b.sent().size() == 1);
  b.meddle(nullptr);

  // A speed test. Older consoles have another path for it, which is only tried when they said no.
  Change test = speedTest(*live.net());
  CHECK(waitFor([&] { live.want("speeds", 1); return live.net()->told("speeds"); }));
  test = speedTest(*live.net());
  CHECK(test.id == gate && test.since > fc::unixNow() - 3 * 86400 && can(test).empty() && question(*live.net(), test) == "Start a speed test?" && verb(*live.net(), test) == "Start Test" && effects(*live.net(), test).size() == 1);
  b.meddle([](const std::string& what, fc::HttpReply& a) { return a.sent = true, a.status = 404, a.body = R"({"meta":{"rc":"error","msg":"api.err.NotFound"},"data":[]})", !has(what, "devmgr/speedtest"); });
  r = b.run(test);
  CHECK(r.phase == Changing::Failed && b.sent().size() == 2 && b.sent()[1] == cmd.substr(0, cmd.size() - 1) + "/speedtest {}" && has(r.text, "The console rejected the change (error 404)"));
  b.meddle([](const std::string&, fc::HttpReply& a) { return a.sent = true, true; });  // no answer: it may have started, so nothing else is tried
  r = b.run(test);
  CHECK(r.phase == Changing::Unsure && b.sent().size() == 1 && r.text == "The console didn't confirm the change. Check whether it was applied before trying again.");
  b.meddle(nullptr);
  r = b.run(test);
  CHECK(r.phase == Changing::Done && only(cmd + "{\"cmd\":\"speedtest\",\"mac\":\"" + gate + "\"}") && said("Speed test started") && live.net()->testing);
  CHECK(can(test) == "A speed test is already running." && apply(s, *live.net(), test).text == "A speed test is already running. No speed test was started.");
  {
    Net n = *live.net();
    n.testing = false;
    CHECK(!shows(n, test) && apply(s, n, test).how == Outcome::Already);  // somebody else started one a moment ago
    n.speeds.push_back({test.since + 600});
    CHECK(shows(n, test));
    n.devices.clear(), n.index();
    CHECK(barred(n, speedTest(n)) == "This network has no UniFi gateway.");
  }
}

/** Notes, local DNS names, speed limits, the access point lock and the device type of a client, and removing one. */
static void clientSettings() {
  printf("changing client settings\n");
  Bench b;
  Script& s = b.s;
  Live& live = b.live;
  Live::settling = 2;
  CHECK(waitFor([&] { live.want("limits", 1), live.want("types", 60); return live.net()->told("records") && live.net()->told("past") && live.net()->told("facts") && live.net()->told("limits") && live.net()->told("types"); }));
  const auto first = live.net();
  const std::string A = "/proxy/network/api/s/default/", V = "/proxy/network/v2/api/site/default/", pad = macNamed(*first, "Ava's iPad"), tv = macNamed(*first, "Living room TV"), vault = macNamed(*first, "VAULT"), kindle = macNamed(*first, "Ava's Kindle"), sam = macNamed(*first, "Sam's iPhone");
  const std::string hall = "02:00:5e:10:00:05", loft = "02:00:5e:10:00:06", old = "02:00:5e:20:01:01", nas = "02:00:5e:20:01:04", user = "PUT " + A + "rest/user/cl-28 ";
  auto now = [&](const std::string& mac) { const Client* c = live.net()->record(mac); return c ? *c : Client{}; };
  auto soon = [&](const std::function<bool()>& f) { return waitFor([&] { live.refresh(); Sleep(100); return f(); }, 12); };
  auto only = [&](const std::string& what) { return b.sent() == std::vector<std::string>{what}; };
  auto said = [&](const std::string& what) { return b.lastNote().first == what + " via Linkglass"; };
  auto can = [&](const Change& c) { return barred(*live.net(), c); };
  auto wrong = [&](const Change& c) { return invalid(*live.net(), c); };
  auto done = [&](const Change& c, const std::string& sent, const std::string& note) {
    const Changing r = b.run(c);
    return r.phase == Changing::Done && r.text.empty() && only(sent) && said(note) && shows(*live.net(), c);
  };

  // A note, over more than one line, and also for somebody who hasn't been here for months.
  Change note{Change::Note, pad, 0, false, "Screen \"cracked\"\nWarranty until May"};
  CHECK(typed(note) && can(note).empty() && wrong(note).empty() && present(*live.net(), note).empty() && question(*live.net(), note) == "Note for Ava's iPad" && verb(*live.net(), note) == "Save Note");
  CHECK(done(note, user + "{\"note\":\"Screen \\\"cracked\\\"\\nWarranty until May\",\"noted\":true}", "Ava's iPad: note changed") && now(pad).note == note.text);
  note.text.clear();
  CHECK(verb(*live.net(), note) == "Remove Note" && done(note, user + "{\"note\":\"\"}", "Ava's iPad: note removed") && now(pad).note.empty() && wrong(note) == "Enter a note.");
  note.text = std::string(1001, 'x');
  CHECK(wrong(note) == "A note can have up to 1,000 characters.");
  CHECK(!live.net()->client(old) && done({Change::Note, old, 0, false, "Given away"}, "PUT " + A + "rest/user/cl-44 {\"note\":\"Given away\",\"noted\":true}", "Ava's old iPhone: note changed") && now(old).note == "Given away");

  // A name in the house's DNS. It needs a fixed IP, and nobody else may have it.
  Change host{Change::Host, pad, 0, false, "pad.home.arpa"};
  CHECK(can(host) == "A local DNS name needs a fixed IP. Set one first." && can({Change::Host, vault}).empty() && wrong({Change::Host, vault}).empty() && present(*live.net(), {Change::Host, vault}) == "vault.home.arpa");
  CHECK(b.run({Change::Address, pad, 0, false, "192.168.1.77"}).phase == Changing::Done && can(host).empty() && wrong(host).empty());
  CHECK(done(host, user + "{\"local_dns_record_enabled\":true,\"local_dns_record\":\"pad.home.arpa\"}", "Ava's iPad: local DNS name set to pad.home.arpa") && now(pad).dns == "pad.home.arpa");
  CHECK(wrong({Change::Address, pad}) == "The local DNS name of this client needs it. Remove that first.");
  for (const char* no : {"pad home", "*.home.arpa", "-x", "pad..arpa"}) CHECK(wrong({Change::Host, pad, 0, false, no}) == "Enter a name such as nas.home.arpa.");
  CHECK(wrong({Change::Host, pad, 0, false, "VAULT.home.arpa"}) == "VAULT has this local DNS name.");
  CHECK(waitFor([&] { live.want("site", 60), live.want("dns", 1); return live.net()->told("dns"); }) && wrong({Change::Host, pad, 0, false, "Jellyfin.home.arpa"}) == "There is a DNS record for this name." && wrong({Change::Host, pad, 0, false, "lab.home.arpa"}).empty());
  host.text.clear();
  CHECK(verb(*live.net(), host) == "Remove Name" && done(host, user + "{\"local_dns_record_enabled\":false,\"local_dns_record\":\"\"}", "Ava's iPad: local DNS name removed") && now(pad).dns.empty() && wrong(host) == "Enter a name such as nas.home.arpa.");
  CHECK(has(fc::join(effects(*live.net(), {Change::Host, vault}), " "), "192.168.1.10") && has(fc::join(effects(*live.net(), {Change::Host, vault}), " "), "DNS is interrupted"));

  // A speed limit: one that is there, one that has to be made first, and none.
  auto limited = [&](const std::string& mac, SpeedLimit l) { Change c{Change::Limit, mac}; c.limit = std::make_shared<const SpeedLimit>(std::move(l)); return c; };
  CHECK(present(*live.net(), limited(pad, {})) == "ug-1" && can(limited(tv, {})) == "Speed limits only apply to wireless clients." && can(limited(sam, {})).empty() && wrong(limited(sam, {})) == "Select or enter a speed limit.");
  CHECK(verb(*live.net(), limited(pad, {})) == "Remove Limit" && done(limited(pad, {}), user + "{\"usergroup_id\":\"\"}", "Ava's iPad: speed limit removed") && now(pad).limit.empty());
  CHECK(done(limited(pad, {"ug-1", "Tablets", 50000, 10000}), user + "{\"usergroup_id\":\"ug-1\"}", "Ava's iPad: speed limit set to 50 Mbps down, 10 Mbps up") && live.net()->limit(now(pad).limit)->name == "Tablets");
  Changing r = b.run(limited(pad, {"", "", 5000, -1}));
  const std::vector<std::string> both = {"POST " + A + "rest/usergroup {\"name\":\"5 Mbps down\",\"qos_rate_max_down\":5000,\"qos_rate_max_up\":-1}", user + "{\"usergroup_id\":\"ug-own-1\"}"};
  CHECK(r.phase == Changing::Done && r.text.empty() && b.sent() == both && live.net()->limits.size() == 3 && shows(*live.net(), limited(pad, {"", "", 5000, -1})));
  CHECK(soon([&] { return live.net()->client(pad)->down <= 5000 * 125.0 * 1.01; }));  // and the house keeps to it
  CHECK(b.run(limited(pad, {"", "", 5000, -1})).phase == Changing::Done && b.sent().empty());                // it has that already
  CHECK(done(limited(sam, {"", "", 5000, -1}), "PUT " + A + "rest/user/cl-20 {\"usergroup_id\":\"ug-own-1\"}", "Sam's iPhone: speed limit set to 5 Mbps down"));  // the same one, not a second
  for (const SpeedLimit& l : {SpeedLimit{"", "", 1, -1}, SpeedLimit{"", "", 0, 5000}, SpeedLimit{"", "", 100001, -1}, SpeedLimit{"", "", 5000, -2}}) CHECK(wrong(limited(pad, l)) == "Enter a speed of up to 100 Mbps.");
  r = b.run(limited(pad, {"ug-9", "Gone", 9000, -1}));
  CHECK(r.phase == Changing::Failed && r.text == "The speed limit is no longer on the console. Nothing was changed." && b.sent().empty());
  b.meddle([](const std::string& what, fc::HttpReply& a) { return a.sent = true, a.status = 400, a.body = R"({"meta":{"rc":"error","msg":"api.err.InvalidPayload"},"data":[]})", has(what, "rest/user/"); });
  r = b.run(limited(pad, {"", "", 7000, 700}));
  CHECK(r.phase == Changing::Failed && b.sent().size() == 2 && r.text == "The console rejected the change (error 400): The console doesn't accept these values. The speed limit \xE2\x80\x9C" "7 Mbps down, 700 kbps up\xE2\x80\x9D was created, and can be selected now.");
  b.meddle([](const std::string& what, fc::HttpReply& a) { return a.sent = true, a.status = 400, a.body = R"({"meta":{"rc":"error","msg":"api.err.InvalidPayload"},"data":[]})", has(what, "rest/usergroup"); });
  r = b.run(limited(pad, {"", "", 8000, 800}));
  CHECK(r.phase == Changing::Failed && b.sent().size() == 1 && r.text == "The console rejected the change (error 400): The console doesn't accept these values." && now(pad).limit == "ug-own-1");
  b.meddle(nullptr);

  // The lock to an access point. The client leaves the one it is on.
  Change lock{Change::Lock, pad, 0, false, hall};
  CHECK(can(lock).empty() && wrong(lock).empty() && can({Change::Lock, tv, 0, false, hall}) == "Only wireless clients can be locked to an access point." && wrong({Change::Lock, pad, 0, false, "02:00:5e:10:00:02"}) == "Select an access point." && wrong({Change::Lock, pad}) == "Select an access point.");
  CHECK(cutsOff(*live.net(), lock, pad) && !cutsOff(*live.net(), {Change::Lock, pad, 0, false, loft}, pad) && has(fc::join(effects(*live.net(), lock), " "), "It is connected to Loft now"));
  CHECK(done(lock, user + "{\"fixed_ap_enabled\":true,\"fixed_ap_mac\":\"" + hall + "\"}", "Ava's iPad: locked to Hallway") && now(pad).lock == hall);
  CHECK(soon([&] { const auto n = live.net(); return n->client(pad)->online && n->client(pad)->at == hall; }));
  lock.text.clear();
  CHECK(verb(*live.net(), lock) == "Remove Lock" && done(lock, user + "{\"fixed_ap_enabled\":false}", "Ava's iPad: access point lock removed") && now(pad).lock.empty());

  // The device type goes another way, and only changes what is shown.
  Change type{Change::Type, pad, 0, false, "Kindle"};
  type.type = 113;
  CHECK(can(type).empty() && wrong(type).empty() && wrong({Change::Type, pad}) == "Select a device type." && question(*live.net(), type) == "Device type of Ava's iPad");
  CHECK(done(type, "PUT " + V + "station/" + pad + "/fingerprint_override {\"mac\":\"" + pad + "\",\"dev_id_override\":113,\"search_query\":\"\"}", "Ava's iPad: device type set to Kindle") && now(pad).type == 113 && soon([&] { return live.net()->client(pad)->model == "Kindle"; }));
  CHECK(verb(*live.net(), {Change::Type, pad}) == "Reset" && done({Change::Type, pad}, "DELETE " + V + "station/" + pad + "/fingerprint_override ", "Ava's iPad: device type reset") && !now(pad).type);

  // Removing one. Only the console's record goes, and only of somebody who isn't here.
  CHECK(can({Change::Forget, pad}) == "The client is connected, and would be listed again." && can({Change::Forget, old}).empty() && can({Change::Forget, kindle}).empty() && question(*live.net(), {Change::Forget, old}) == "Remove Ava's old iPhone?");
  CHECK(has(effects(*live.net(), {Change::Forget, nas})[0], "its name, its fixed IP (192.168.1.14), its note and its history. This can't be undone."));
  CHECK(wrong({Change::Address, pad, 0, false, "192.168.1.14"}) == "Old NAS has this fixed IP." && done({Change::Forget, nas}, "POST " + A + "cmd/stamgr {\"cmd\":\"forget-sta\",\"macs\":[\"" + nas + "\"]}", "Old NAS: removed from the console"));
  CHECK(!live.net()->record(nas) && wrong({Change::Address, pad, 0, false, "192.168.1.14"}).empty() && can({Change::Forget, nas}) == "The client is no longer listed.");
  CHECK(live.net()->client(kindle) && b.run({Change::Forget, kindle}).phase == Changing::Done && soon([&] { return !live.net()->client(kindle) && !live.net()->record(kindle); }));
  b.twist([&](const std::string& p, fc::HttpReply& a) { if (has(p, "/rest/user/")) a.body = replaced(a.body, "\"blocked\":false", "\"blocked\":true"); return true; });
  r = b.run({Change::Forget, old});
  CHECK(r.phase == Changing::Failed && r.text == "This client is blocked. Unblock it first. Nothing was changed." && b.sent().empty());
  b.twist(nullptr);

  // Each of them stays as it is when it isn't what the person was shown.
  struct Same {
    Change c;
    const char *is, *becomes, *what;
  };
  note.text = "New", host.text = "pad.home.arpa", lock.text = hall;
  for (const Same& x : {Same{note, "\"usergroup_id\"", "\"note\":\"Someone else's\",\"usergroup_id\"", "note"}, Same{host, "\"usergroup_id\"", "\"local_dns_record_enabled\":true,\"local_dns_record\":\"x.y\",\"usergroup_id\"", "local DNS name"},
                        Same{lock, "\"fixed_ap_enabled\":false", "\"fixed_ap_enabled\":true,\"fixed_ap_mac\":\"02:00:5e:10:00:07\"", "access point"}, Same{type, "\"usergroup_id\"", "\"fingerprint_override\":true,\"dev_id_override\":101,\"usergroup_id\"", "device type"},
                        Same{limited(pad, {"ug-1", "Tablets", 50000, 10000}), "ug-own-1", "ug-own-2", "speed limit"}}) {
    b.twist([=](const std::string& p, fc::HttpReply& a) { if (has(p, "/rest/user/")) a.body = replaced(a.body, x.is, x.becomes); return true; });
    r = b.run(x.c);
    b.twist(nullptr);
    CHECK(r.phase == Changing::Failed && b.sent().empty() && r.text == std::string("The ") + x.what + " has been changed on the console in the meantime. Check it and try again. Nothing was changed.");
  }

  // Answers go missing, and a console that says yes and does nothing.
  { std::lock_guard<std::mutex> lk(s.mu); s.lost = true; }
  for (const Change& c : {note, host, lock, type, limited(pad, {"ug-1", "Tablets", 50000, 10000}), Change{Change::Forget, old}}) CHECK((r = b.run(c)).phase == Changing::Done && r.text.empty() && b.sent().size() == 1 && shows(*live.net(), c));
  { std::lock_guard<std::mutex> lk(s.mu); s.lost = false; }
  b.meddle([](const std::string&, fc::HttpReply& a) { return a.sent = true, a.status = 200, true; });
  for (const Change& c : {Change{Change::Note, pad}, Change{Change::Host, pad}, Change{Change::Lock, pad}, Change{Change::Type, pad}, limited(pad, {}), Change{Change::Forget, "02:00:5e:20:01:02"}})
    CHECK((r = b.run(c)).phase == Changing::Unsure && r.text == "The console accepted the change but still reports the previous setting." && b.sent().size() == 1);
  b.meddle(nullptr);
  {  // a console that keeps these settings to itself
    Net n = *live.net();
    n.fetched.erase("limits");
    CHECK(barred(n, limited(pad, {})) == "Loading speed limits.");
    n.missing["limits"] = "";
    CHECK(barred(n, limited(pad, {})) == "This console doesn't give access to its speed limits.");
  }
}

/** Port forwards, DNS records, policy-based routes, content filters and region blocking: adding, editing, switching and deleting. */
static void aboutItems() {
  printf("changing port forwards, records, routes and filters\n");
  Bench b;
  Script& s = b.s;
  Live& live = b.live;
  Live::settling = 2;
  auto all = [&] {
    for (const char* part : {"forwards", "site", "dns", "detours", "filters", "regions", "topics"}) live.want(part, 1);
    const auto n = live.net();
    return n->told("forwards") && n->told("dns") && n->told("detours") && n->told("filters") && n->told("regions");
  };
  CHECK(waitFor(all));
  const std::string A = "/proxy/network/api/s/default/", V = "/proxy/network/v2/api/site/default/", D = "/proxy/network/integration/v1/sites/site-1/dns/policies", none = " Nothing was changed.";
  auto only = [&](const std::string& what) { return b.sent() == std::vector<std::string>{what}; };
  auto said = [&](const std::string& what) { return b.lastNote().first == what + " via Linkglass"; };
  auto can = [&](const Change& c) { return barred(*live.net(), c); };
  auto wrong = [&](const Change& c) { return invalid(*live.net(), c); };
  auto tells = [&](const Change& c) { return fc::join(effects(*live.net(), c), " "); };
  auto done = [&](const Change& c, const std::string& sent, const std::string& note) {
    const Changing r = b.run(c);
    const bool ok = r.phase == Changing::Done && r.text.empty() && only(sent) && said(note) && shows(*live.net(), c);
    if (!ok) printf("  got: %s | %s | %s\n", r.text.c_str(), b.sent().empty() ? "" : b.sent()[0].c_str(), b.lastNote().first.c_str());
    return ok;
  };
  auto forward = [&](const char* name) {
    for (const Forward& f : live.net()->forwards)
      if (f.name == name) return f;
    return Forward{};
  };
  auto record = [&](const char* domain) {
    for (const DnsRecord& r : live.net()->dns)
      if (r.domain == domain) return r;
    return DnsRecord{};
  };
  auto filter = [&](const char* name) {
    for (const ContentFilter& f : live.net()->filters)
      if (f.name == name) return f;
    return ContentFilter{};
  };
  auto route = [&](const char* name) {
    for (const Detour& d : live.net()->detours)
      if (d.name == name) return d;
    return Detour{};
  };

  // ---- port forwards
  Forward f = forward("Jellyfin");
  CHECK(f.id == "pf-2" && can(switching(f, false)).empty() && question(*live.net(), switching(f, false)) == "Disable port forward \xE2\x80\x9CJellyfin\xE2\x80\x9D?" && verb(*live.net(), switching(f, false)) == "Disable");
  CHECK(tells(switching(f, false)) == "Connections from the internet to TCP 8096 are no longer passed on to VAULT (192.168.1.10). The port forward is kept and can be enabled again.");
  CHECK(done(switching(f, false), "PUT " + A + "rest/portforward/pf-2 {\"enabled\":false}", "Port forward Jellyfin disabled") && !forward("Jellyfin").on);
  CHECK(tells(switching(f, true)) == "Connections from the internet to TCP 8096 are passed on to VAULT (192.168.1.10). Anyone on the internet can reach it, unless a firewall policy blocks that.");
  CHECK(done(switching(f, true), "PUT " + A + "rest/portforward/pf-2 {\"enabled\":true}", "Port forward Jellyfin enabled") && forward("Jellyfin").on);
  Changing r = b.run(switching(f, true));
  CHECK(r.phase == Changing::Done && b.sent().empty());  // it is on already
  Forward e = f;
  e.port = "443, 8096", e.toPort = "8920, 8096", e.from = "203.0.113.0/24", e.proto = "tcp_udp";
  const Item was = f;
  CHECK(wrong(saving(e, &was)).empty() && question(*live.net(), saving(e, &was)) == "Edit port forward \xE2\x80\x9CJellyfin\xE2\x80\x9D" && verb(*live.net(), saving(e, &was)) == "Save" && has(tells(saving(e, &was)), "Only 203.0.113.0/24 gets through."));
  CHECK(done(saving(e, &was), "PUT " + A + "rest/portforward/pf-2 {\"proto\":\"tcp_udp\",\"dst_port\":\"443, 8096\",\"fwd_port\":\"8920, 8096\",\"src_limiting_enabled\":true,\"src\":\"203.0.113.0/24\",\"src_limiting_type\":\"ip\"}", "Port forward Jellyfin changed"));
  CHECK(forward("Jellyfin").from == "203.0.113.0/24" && forward("Jellyfin").bytes > 1e9);
  const Item edited = forward("Jellyfin");
  CHECK(b.run(saving(f, &edited)).phase == Changing::Done && forward("Jellyfin").from == "any" && forward("Jellyfin").port == "8096");
  Forward fresh{"", "Web", "tcp", "443", "192.168.1.10", "", "any", "wan"};
  fresh.on = true;
  CHECK(can(saving(fresh)).empty() && question(*live.net(), saving(fresh)) == "Add port forward" && verb(*live.net(), saving(fresh)) == "Add");
  CHECK(done(saving(fresh), "POST " + A + "rest/portforward {\"enabled\":true,\"name\":\"Web\",\"pfwd_interface\":\"wan\",\"destination_ip\":\"any\",\"destination_ips\":[],\"proto\":\"tcp\",\"dst_port\":\"443\",\"fwd\":\"192.168.1.10\",\"fwd_port\":\"443\",\"log\":false,\"src_limiting_enabled\":false,\"src\":\"any\"}", "Port forward Web added"));
  CHECK(live.net()->forwards.size() == 5 && forward("Web").id == "pf-own-1" && forward("Web").toPort == "443");
  CHECK(tells(deleting(forward("Web"))) == "Connections from the internet to TCP 443 are no longer passed on to VAULT (192.168.1.10). To keep the port forward for later, disable it instead.");
  CHECK(done(deleting(forward("Web")), "DELETE " + A + "rest/portforward/pf-own-1 ", "Port forward Web deleted") && live.net()->forwards.size() == 4);
  // What can't be: one that a program opened, one that somebody else changed or deleted, and settings that make no sense.
  CHECK(has(can(switching(live.net()->forwards.back(), false)), "opened the port with UPnP") && has(can(deleting(live.net()->forwards.back())), "opened the port with UPnP"));
  CHECK(can(deleting(fresh)) == "The port forward is no longer listed.");
  Forward other = f;
  other.to = "192.168.1.11";
  CHECK(can(switching(other, false)) == "The port forward has been changed on the console in the meantime. Check it and try again." && b.run(switching(other, false)).text == can(switching(other, false)) + none && b.sent().empty());
  auto bad = [&](const std::function<void(Forward&)>& how) { Forward x = fresh; how(x); return wrong(saving(x)); };
  CHECK(bad([](Forward& x) { x.name = " "; }) == "Enter a name." && bad([](Forward& x) { x.port = ""; }) == "Enter a port such as 443, or a range such as 8000-8100." && bad([](Forward& x) { x.port = "0"; }) == bad([](Forward& x) { x.port = "90-80"; }) && bad([](Forward& x) { x.toPort = "x"; }) == "Enter an internal port such as 443, or a range such as 8000-8100.");
  CHECK(bad([](Forward& x) { x.toPort = "80,81"; }) == "Enter as many internal ports as external ones." && bad([](Forward& x) { x.port = "80-90", x.toPort = "80-91"; }) == "Enter as many internal ports as external ones." && bad([](Forward& x) { x.port = "80-90", x.toPort = "180-190"; }).empty());
  CHECK(bad([](Forward& x) { x.port = "1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16"; }) == "A port forward can have up to 15 ports and ranges.");
  for (const char* to : {"", "x", "192.168.1", "192.168.001.7", "fe80::1", "192.168.1.7/24"}) CHECK(bad([&](Forward& x) { x.to = to; }) == "Enter the IPv4 address of the client.");
  CHECK(bad([](Forward& x) { x.to = "192.168.20.1"; }) == "The gateway uses this address." && bad([](Forward& x) { x.to = "192.168.1.255"; }) == "No client can have this address.");
  for (const char* from : {"", "x", "203.0.113.9/24", "2001:db8::1"}) CHECK(bad([&](Forward& x) { x.from = from; }) == "Enter an IPv4 address, or a subnet such as 203.0.113.0/24.");
  CHECK(bad([](Forward& x) { x.port = "8000-9000", x.toPort = ""; }) == "This port is already forwarded to VAULT (Jellyfin)." && bad([](Forward& x) { x.port = "7777", x.proto = "udp"; }).empty() && bad([](Forward& x) { x.port = "7777", x.proto = "tcp_udp"; }) == "This port is already forwarded to FORGE (Terraria).");
  CHECK(bad([](Forward& x) { x.port = "9308", x.proto = "udp"; }) == "This port is already forwarded to Game console (Game console)." && bad([](Forward& x) { x.port = "8096", x.on = false; }).empty());
  auto warns = [&](const std::function<void(Forward&)>& how) { Forward x = fresh; how(x); return tells(saving(x)); };
  CHECK(has(warns([](Forward& x) { x.port = "3389"; }), "This is the usual port of Remote Desktop, which is attacked all the time. A VPN is the safer way in.") && has(warns([](Forward& x) { x.port = "2222", x.toPort = "22"; }), "SSH") && !has(warns([](Forward& x) { x.port = "22", x.from = "203.0.113.7"; }), "attacked"));
  CHECK(has(warns([](Forward& x) { x.port = "20-25"; }), "These are the usual ports of FTP, SSH, Telnet and SMTP, which are attacked all the time.") && has(warns([](Forward& x) { x.to = "192.168.1.200"; }), "No client has this address at the moment.") && has(warns([](Forward& x) { x.to = "10.9.8.7"; }), "This address isn't in any of your networks."));
  CHECK(has(tells(saving([&] { Forward x = fresh; x.to = live.net()->client(macNamed(*live.net(), "ATLAS"))->ip; return x; }())), "ATLAS has no fixed IP. If its address changes, the port forward leads nowhere."));
  CHECK(warns([](Forward& x) { x.on = false; }) == "The port forward is disabled and has no effect until it is enabled.");

  // ---- DNS records, in the official API
  DnsRecord a = record("jellyfin.home.arpa");
  CHECK(done(switching(a, false), "PUT " + D + "/dns-1 {\"enabled\":false,\"type\":\"A_RECORD\",\"domain\":\"jellyfin.home.arpa\",\"ipv4Address\":\"192.168.1.10\",\"ttlSeconds\":0}", "DNS record jellyfin.home.arpa disabled") && !record("jellyfin.home.arpa").on);
  a = record("jellyfin.home.arpa");
  DnsRecord c = a;
  c.value = "192.168.1.11", c.ttl = 600, c.on = true;
  const Item before = a;
  CHECK(has(tells(saving(c, &before)), "The gateway answers jellyfin.home.arpa with 192.168.1.11.") && has(tells(saving(c, &before)), "DNS is interrupted for a second or two."));
  CHECK(done(saving(c, &before), "PUT " + D + "/dns-1 {\"type\":\"A_RECORD\",\"enabled\":true,\"domain\":\"jellyfin.home.arpa\",\"ipv4Address\":\"192.168.1.11\",\"ttlSeconds\":600}", "DNS record jellyfin.home.arpa changed") && record("jellyfin.home.arpa").value == "192.168.1.11" && record("jellyfin.home.arpa").on);
  struct New {
    DnsRecord r;
    const char *sent, *called;
  };
  auto made = [](DnsRecord::Type t, const char* domain, const char* value) { DnsRecord x; x.type = t, x.domain = domain, x.value = value, x.on = true; return x; };
  DnsRecord mail = made(DnsRecord::Mx, "home.arpa", "mail.home.arpa"), sip = made(DnsRecord::Srv, "home.arpa", "pbx.home.arpa");
  mail.priority = 10, sip.service = "_sip", sip.protocol = "_udp", sip.port = 5060, sip.priority = 1, sip.weight = 2;
  const std::vector<New> records = {{made(DnsRecord::A, "*.lab.home.arpa", "192.168.1.11"), "\"A_RECORD\",\"enabled\":true,\"domain\":\"*.lab.home.arpa\",\"ipv4Address\":\"192.168.1.11\",\"ttlSeconds\":0", "*.lab.home.arpa"},
                                    {made(DnsRecord::Aaaa, "six.home.arpa", "2001:db8::10"), "\"AAAA_RECORD\",\"enabled\":true,\"domain\":\"six.home.arpa\",\"ipv6Address\":\"2001:db8::10\",\"ttlSeconds\":0", "six.home.arpa"},
                                    {made(DnsRecord::Cname, "www.home.arpa", "vault.home.arpa"), "\"CNAME_RECORD\",\"enabled\":true,\"domain\":\"www.home.arpa\",\"targetDomain\":\"vault.home.arpa\",\"ttlSeconds\":0", "www.home.arpa"},
                                    {mail, "\"MX_RECORD\",\"enabled\":true,\"domain\":\"home.arpa\",\"mailServerDomain\":\"mail.home.arpa\",\"priority\":10", "home.arpa"},
                                    {made(DnsRecord::Txt, "note.home.arpa", "v=spf1 \"-all\""), "\"TXT_RECORD\",\"enabled\":true,\"domain\":\"note.home.arpa\",\"text\":\"v=spf1 \\\"-all\\\"\"", "note.home.arpa"},
                                    {sip, "\"SRV_RECORD\",\"enabled\":true,\"domain\":\"home.arpa\",\"serverDomain\":\"pbx.home.arpa\",\"priority\":1,\"service\":\"_sip\",\"protocol\":\"_udp\",\"port\":5060,\"weight\":2", "_sip._udp.home.arpa"},
                                    {made(DnsRecord::Forward, "corp.example", "198.51.100.53"), "\"FORWARD_DOMAIN\",\"enabled\":true,\"domain\":\"corp.example\",\"ipAddress\":\"198.51.100.53\"", "corp.example"}};
  const size_t had = live.net()->dns.size();
  for (const New& x : records) {
    CHECK(can(saving(x.r)).empty() && wrong(saving(x.r)).empty() && effects(*live.net(), saving(x.r)).size() >= 2);
    CHECK(done(saving(x.r), "POST " + D + " {\"type\":" + x.sent + "}", std::string("DNS record ") + x.called + " added"));
    CHECK(wrong(saving(x.r)) == "This record already exists.");
  }
  CHECK(live.net()->dns.size() == had + records.size() && b.run(deleting(record("corp.example"))).phase == Changing::Done && only("DELETE " + D + "/dns-own-7 ") && said("DNS record corp.example deleted") && live.net()->dns.size() == had + records.size() - 1);
  auto no = [&](DnsRecord::Type t, const char* domain, const char* value, const std::function<void(DnsRecord&)>& how = nullptr) { DnsRecord x = made(t, domain, value); if (t == DnsRecord::Srv) x.service = "_sip", x.protocol = "_udp", x.port = 5060; if (how) how(x); return wrong(saving(x)); };
  CHECK(no(DnsRecord::A, "", "192.0.2.1") == "Enter a domain such as nas.home.arpa." && no(DnsRecord::A, "a b", "192.0.2.1") == no(DnsRecord::A, "", "192.0.2.1") && no(DnsRecord::Cname, "*.home.arpa", "x.y") == "Only A and AAAA records can have a wildcard.");
  CHECK(no(DnsRecord::A, "x.y", "2001:db8::1") == "Enter an IPv4 address." && no(DnsRecord::A, "x.y", "192.0.2.0/24") == "Enter an IPv4 address." && no(DnsRecord::Aaaa, "x.y", "192.0.2.1") == "Enter an IPv6 address." && no(DnsRecord::Forward, "x.y", "dns.example") == "Enter the IP address of a DNS server." && no(DnsRecord::Forward, "x.y", "2001:db8::1").empty());
  CHECK(no(DnsRecord::Cname, "x.y", "") == "Enter the domain it points to." && no(DnsRecord::Mx, "x.y", "*.y") == "Enter the domain of the server." && no(DnsRecord::Txt, "x.y", "") == "Enter a text." && no(DnsRecord::Txt, "x.y", std::string(1025, 'x').c_str()) == "A text can have up to 1,024 characters.");
  CHECK(no(DnsRecord::Srv, "x.y", "z.y", [](DnsRecord& x) { x.service = "sip"; }) == "Enter a service such as _sip." && no(DnsRecord::Srv, "x.y", "z.y", [](DnsRecord& x) { x.protocol = "udp"; }) == "Enter a protocol such as _tcp." && no(DnsRecord::Srv, "x.y", "z.y", [](DnsRecord& x) { x.port = 0; }) == "Enter a port from 1 to 65535." && no(DnsRecord::Srv, "x.y", "z.y", [](DnsRecord& x) { x.weight = -1; }) == "Enter a weight from 0 to 65535." && no(DnsRecord::Srv, "x.y", "z.y").empty());
  CHECK(no(DnsRecord::Mx, "x.y", "z.y", [](DnsRecord& x) { x.priority = 65536; }) == "Enter a priority from 0 to 65535." && no(DnsRecord::A, "x.y", "192.0.2.1", [](DnsRecord& x) { x.ttl = 86401; }) == "Enter a TTL from 0 to 86400 seconds." && no(DnsRecord::Cname, "x.y", "z.y", [](DnsRecord& x) { x.ttl = 86401; }).empty());
  CHECK(has(tells(saving(made(DnsRecord::A, "jellyfin.home.arpa", "192.168.1.12"))), "Another record of this type has the same domain: 192.168.1.11. Clients can get either answer.") && has(tells(saving(made(DnsRecord::A, "vault.home.arpa", "192.168.1.12"))), "VAULT has this local DNS name too."));
  {
    Net n = *live.net();
    n.consoleAt.push_back("jellyfin.home.arpa");
    CHECK(has(fc::join(effects(n, deleting(record("jellyfin.home.arpa"))), " "), "Linkglass reaches the console by this name"));
    n.fetched.erase("dns");
    CHECK(barred(n, saving(mail)) == "Loading the settings.");
    n.site.clear(), read::site(fc::JsonDoc("[]").root(), n);
    CHECK(barred(n, saving(mail)) == "This console doesn't give access to these settings.");
    DnsRecord odd = record("jellyfin.home.arpa");
    odd.type = DnsRecord::Other;
    CHECK(can(deleting(odd)) == "This type of record can only be changed in UniFi.");
  }
  r = b.run(saving(made(DnsRecord::A, "photos.home.arpa", "192.168.1.300")));
  CHECK(r.phase == Changing::Failed && r.text == "Enter an IPv4 address." + none && b.sent().empty());

  // ---- policy-based routes: only on and off
  const Detour guests = route("Guests through the VPN");
  CHECK(can(switching(guests, true)).empty() && tells(switching(guests, true)) == "Traffic from Guests to the internet goes over Sweden VPN. If that is down, the traffic is stopped. Connections that are open can break off.");
  r = b.run(switching(guests, true));
  CHECK(r.phase == Changing::Done && r.text.empty() && b.sent().size() == 1 && fc::startsWith(b.sent()[0], "PUT " + V + "trafficroutes/tr-2 {\"_id\":\"tr-2\",") && has(b.sent()[0], "\"enabled\":true") && has(b.sent()[0], "\"kill_switch_enabled\":true") && has(b.sent()[0], "\"target_devices\":[{\"network_id\":\"net-guests\",\"type\":\"NETWORK\"}]") && said("Policy-based route Guests through the VPN enabled") && route("Guests through the VPN").on);
  CHECK(can(deleting(guests)) == "Policy-based routes can only be edited in UniFi." && can(saving(guests)) == can(deleting(guests)));
  CHECK(tells(switching(route("TV over Sweden"), false)) == "Traffic from Living room TV to films.example.com and audio.example.net takes the default route instead of Sweden VPN. The policy-based route is kept and can be enabled again. Connections that are open can break off.");

  // ---- content filters
  const ContentFilter tablets = filter("Tablets"), ads = filter("Ads");
  CHECK(tells(switching(ads, true)) == "The gateway blocks Ads for Home and Guests. Some websites and apps don't work properly while their ads are blocked. You can allow single domains.");
  r = b.run(switching(ads, false));
  CHECK(r.phase == Changing::Done && r.text.empty() && fc::startsWith(b.sent()[0], "PUT " + V + "content-filtering/cf-1 {\"_id\":\"cf-1\",") && has(b.sent()[0], "\"enabled\":false") && said("Content filter Ads disabled") && !filter("Ads").on && filter("Ads").categories.size() == 1);
  ContentFilter t = tablets;
  t.categories.push_back("SOCIAL_NETWORKS"), t.allowed = {"kids.example.org"}, t.blocked.clear();
  const Item shown = tablets;
  CHECK(wrong(saving(t, &shown)).empty() && tells(saving(t, &shown)) == "The gateway blocks Gambling, Adult and Social Networks for Ava's iPad and Kitchen tablet.");
  r = b.run(saving(t, &shown));
  CHECK(r.phase == Changing::Done && r.text.empty() && b.sent().size() == 1 && fc::startsWith(b.sent()[0], "PUT " + V + "content-filtering/cf-2 {\"enabled\":true,\"name\":\"Tablets\",\"categories\":[\"GAMBLING\",\"ADULT\",\"SOCIAL_NETWORKS\"],\"network_ids\":[],\"client_macs\":[") && has(b.sent()[0], "\"allow_list\":[\"kids.example.org\"],\"block_list\":[],\"safe_search\":[\"YOUTUBE\"]") && has(b.sent()[0], "\"schedule\":{\"mode\":\"ALWAYS\",\"repeat_on_days\":[],\"time_all_day\":true}"));
  CHECK(filter("Tablets").categories.size() == 3 && filter("Tablets").allowed.size() == 1 && filter("Tablets").blocked.empty() && filter("Tablets").safe.size() == 1);
  ContentFilter things;
  things.name = "Things", things.networks = {"net-things"}, things.categories = {"MALWARE", "PHISHING"}, things.on = true;
  CHECK(done(saving(things), "POST " + V + "content-filtering/create {\"enabled\":true,\"name\":\"Things\",\"categories\":[\"MALWARE\",\"PHISHING\"],\"network_ids\":[\"net-things\"],\"client_macs\":[],\"allow_list\":[],\"block_list\":[],\"safe_search\":[],\"schedule\":{\"mode\":\"ALWAYS\",\"repeat_on_days\":[],\"time_all_day\":true}}", "Content filter Things added"));
  CHECK(done(deleting(filter("Things")), "DELETE " + V + "content-filtering/cf-own-1 ", "Content filter Things deleted") && live.net()->filters.size() == 2);
  auto off = [&](const std::function<void(ContentFilter&)>& how) { ContentFilter x = things; how(x); return wrong(saving(x)); };
  CHECK(off([](ContentFilter& x) { x.name.clear(); }) == "Enter a name." && off([](ContentFilter& x) { x.categories.clear(); }) == "Select at least one category." && off([](ContentFilter& x) { x.networks.clear(); }) == "Select at least one network or client." && off([](ContentFilter& x) { x.clients = {"02:00:5e:20:00:01"}; }) == "Select either networks or clients.");
  CHECK(off([](ContentFilter& x) { x.networks = {"net-gone"}; }) == "One of the networks is no longer listed." && off([](ContentFilter& x) { x.blocked = {"a b"}; }) == "\xE2\x80\x9C" "a b\xE2\x80\x9D isn't a domain." && off([](ContentFilter& x) { x.blocked = {"x.y"}, x.allowed = {"x.y"}; }) == "x.y is both allowed and blocked.");

  // What one of them blocked can be let through from the flow itself.
  Flow hit;
  std::string cause;
  hit.blocked = true, hit.from.mac = macNamed(*live.net(), "Ava's iPhone"), hit.policyType = "AD_BLOCKING", hit.policy = "Ads", hit.to.domain = "Tracker.example.net";
  CHECK(!filterOf(*live.net(), hit, cause) && cause == "No enabled content filter covers this client any more.");
  CHECK(b.run(switching(filter("Ads"), true)).phase == Changing::Done);
  {
    const Net n = *live.net();
    const ContentFilter* x = filterOf(n, hit, cause);
    CHECK(x && x->name == "Ads" && cause.empty());
    const Change pass = passing(*x, hit.to.domain);
    CHECK(question(n, pass) == "Allow tracker.example.net?" && verb(n, pass) == "Allow" && can(pass).empty() && wrong(pass).empty());
    CHECK(tells(pass) == "Content filter \xE2\x80\x9C" "Ads\xE2\x80\x9D no longer blocks this domain for Home and Guests. It is added to the filter's allowed domains, and can be removed there.");
    r = b.run(pass);
    CHECK(r.phase == Changing::Done && r.text.empty() && b.sent().size() == 1 && fc::startsWith(b.sent()[0], "PUT " + V + "content-filtering/cf-1 {") && has(b.sent()[0], "\"allow_list\":[\"tracker.example.net\"],\"block_list\":[]") && said("tracker.example.net allowed"));
    CHECK(!filterOf(*live.net(), hit, cause) && cause == "This domain has been allowed since then.");
    ContentFilter own = *x;
    own.blocked = {"Casino.example.org", "b.example.org"}, own.allowed = {"a.example.org"};
    const Change freed = passing(own, "casino.EXAMPLE.org");
    const ContentFilter& now = std::get<ContentFilter>(*freed.item);
    CHECK(now.blocked == std::vector<std::string>{"b.example.org"} && now.allowed.size() == 2 && now.allowed[1] == "casino.example.org" && std::get<ContentFilter>(*freed.old).blocked.size() == 2);
    // More than one for the same client: the console says which, or what they are for does.
    Net y = n;
    ContentFilter more = *x;
    more.id = "cf-x", more.name = "More", more.networks.clear(), more.clients = {hit.from.mac};
    y.filters.push_back(more);
    CHECK((x = filterOf(y, hit, cause)) && x->name == "Ads");
    hit.policy = "More";
    CHECK((x = filterOf(y, hit, cause)) && x->name == "More");
    hit.policy.clear();
    CHECK(!filterOf(y, hit, cause) && cause == "Several content filters cover this client. Allow the domain in each of them under Rules.");
    y.filters.back().ads = false;
    CHECK((x = filterOf(y, hit, cause)) && x->name == "Ads");
    hit.policyType = "CONTENT_FILTERING";
    CHECK((x = filterOf(y, hit, cause)) && x->name == "More");
    y.fetched.erase("filters");
    CHECK(!filterOf(y, hit, cause) && cause == "Loading the content filters.");
    y.missing["filters"] = "404";
    CHECK(!filterOf(y, hit, cause) && cause == "This console doesn't give access to its content filters.");
    hit.to.domain.clear();
    CHECK(!filterOf(n, hit, cause) && cause == "The console gives no domain for this traffic.");
  }
  // The id of what was just added, by what it says.
  DnsRecord like = record("jellyfin.home.arpa");
  CHECK(!like.id.empty() && listedAs(*live.net(), like) == like.id);
  const std::string known = like.id;
  like.id.clear(), like.on = !like.on;
  CHECK(listedAs(*live.net(), like) == known);
  like.value = "192.168.1.77";
  CHECK(listedAs(*live.net(), like).empty() && listedAs(*live.net(), live.net()->regions).empty());
  CHECK(nameOf(record("home.arpa")) == "_sip._tcp.home.arpa" && nameOf(like) == "jellyfin.home.arpa");

  // ---- region blocking
  const Regions idle = live.net()->regions;
  CHECK(!idle.on && idle.codes.empty() && can(switching(idle, true)) == "Select at least one country.");
  Regions two{true, false, "ingress", {"KP", "RU"}};
  const Item empty = idle;
  CHECK(can(saving(two, &empty)).empty() && question(*live.net(), saving(two, &empty)) == "Edit region blocking" && has(tells(saving(two, &empty)), "Traffic from ") && has(tells(saving(two, &empty)), " is blocked. Websites and services with servers there can stop working.") && !has(tells(saving(two, &empty)), "Your internet connection"));
  CHECK(done(saving(two, &empty), "PUT " + A + "set/setting/usg_geo {\"_id\":\"set-geo\",\"key\":\"usg_geo\",\"ip_filtering\":{\"enabled\":true,\"action\":\"block\",\"traffic_direction\":\"ingress\",\"countries\":\"KP,RU\"}}", "Region blocking changed") && live.net()->regions.on && live.net()->regions.codes.size() == 2);
  CHECK(done(switching(live.net()->regions, false), "PUT " + A + "set/setting/usg_geo {\"_id\":\"set-geo\",\"key\":\"usg_geo\",\"ip_filtering\":{\"enabled\":false,\"action\":\"block\",\"traffic_direction\":\"ingress\",\"countries\":\"KP,RU\"}}", "Region blocking disabled") && live.net()->regions.codes.size() == 2);
  CHECK(can(switching(live.net()->regions, true)).empty() && question(*live.net(), switching(live.net()->regions, true)) == "Enable region blocking?");
  Regions home{true, false, "both", {"US"}}, inside{true, true, "both", {"SE", "DE"}};
  CHECK(has(tells(saving(home, &empty)), "This includes the country of your internet connection (") && has(tells(saving(inside, &empty)), "every country except ") && has(tells(saving(inside, &empty)), "). Most of the internet could stop working.") && !has(tells(saving(Regions{true, true, "both", {"US"}}, &empty)), "This includes"));
  Regions many{true, false, "both", {}};
  CHECK(wrong(saving(many, &empty)) == "Select at least one country.");
  for (int i = 0; i < 151; i++) many.codes.push_back({static_cast<char>('A' + i / 26), static_cast<char>('A' + i % 26)});
  CHECK(wrong(saving(many, &empty)) == "Up to 150 countries can be selected.");

  // ---- all of them: somebody else was quicker, the console says no, answers go missing
  const Item items[] = {forward("Jellyfin"), record("jellyfin.home.arpa"), route("TV over Sweden"), filter("Tablets"), live.net()->regions};
  const char* const lists[] = {"rest/portforward", "dns/policies/", "trafficroutes", "content-filtering", "get/setting/usg_geo"};
  const std::pair<const char*, const char*> edits[] = {{"\"fwd_port\":\"8096\"", "\"fwd_port\":\"9\""}, {"192.168.1.11", "192.168.1.99"}, {"films.example.com", "shows.example.com"}, {"GAMBLING", "GAMING"}, {"KP,RU", "KP"}};
  const char* const nouns[] = {"The port forward", "The DNS record", "The policy-based route", "The content filter", "Region blocking"};
  auto direct = [&](const Net& n, const Change& x) {  // without waiting for what the console's data says
    {
      std::lock_guard<std::mutex> lk(s.mu);
      s.sent.clear();
    }
    return apply(s, n, x);
  };
  auto lose = [&](bool on) { std::lock_guard<std::mutex> lk(s.mu); s.lost = on; };
  for (size_t i = 0; i < std::size(items); i++) {
    const bool on = i != 4;  // region blocking is off by now
    const Change flip = switching(items[i], !on), back = switching(items[i], on);
    auto settled = [&] { return waitFor([&] { return all() && can(flip).empty() && shows(*live.net(), back); }); };
    CHECK(settled());
    const Net n = *live.net();
    b.twist([=](const std::string& p, fc::HttpReply& x) { if (has(p, lists[i])) x.body = replaced(x.body, edits[i].first, edits[i].second); return true; });
    Outcome o = direct(n, flip);
    CHECK(o.how == Outcome::Failed && o.text == std::string(nouns[i]) + " has been changed on the console in the meantime. Check it and try again." + none && b.sent().empty());
    if (i < 4) {
      b.twist([=](const std::string& p, fc::HttpReply& x) {
        if (has(p, lists[i])) x.body = i == 1 ? "" : "[]", x.status = i == 1 ? 404 : 200;
        return true;
      });
      o = direct(n, flip);
      CHECK(o.how == Outcome::Failed && o.text == std::string(nouns[i]) + " is no longer on the console." + none && b.sent().empty());
    }
    b.twist([&, i](const std::string& p, fc::HttpReply& x) { if (has(p, lists[i]) && !s.sent.empty()) x.body = replaced(x.body, edits[i].first, edits[i].second); return true; });
    o = direct(n, flip);  // it was changed, and so was something else
    CHECK(o.how == Outcome::Done && has(o.text, "Other settings of this ") && b.sent().size() == 1);
    b.twist(nullptr);
    CHECK(direct(n, back).how == Outcome::Done && direct(n, back).how == Outcome::Already && b.sent().empty());
    b.meddle([](const std::string&, fc::HttpReply& x) { return x.sent = true, x.status = 400, x.body = R"({"statusCode":400,"message":"That doesn't work"})", true; });
    o = direct(n, flip);
    CHECK(o.how == Outcome::Failed && o.text == "The console rejected the change (error 400): That doesn't work" && b.sent().size() == 1);
    CHECK(settled());
    b.meddle([](const std::string&, fc::HttpReply& x) { return x.sent = true, x.status = 200, true; });
    CHECK((r = b.run(flip)).phase == Changing::Unsure && r.text == "The console accepted the change but still reports the previous setting.");
    b.meddle(nullptr);
    lose(true);
    CHECK((r = b.run(flip)).phase == Changing::Done && b.sent().size() == 1 && shows(*live.net(), flip));
    lose(false);
    CHECK(b.run(back).phase == Changing::Done);
    Net less = n;
    less.fetched.erase(i == 0 ? "forwards" : i == 1 ? "dns" : i == 2 ? "detours" : i == 3 ? "filters" : "regions");
    CHECK(barred(less, flip) == "Loading the settings." && direct(less, flip).how == Outcome::Failed && b.sent().empty());
  }
  // A new one whose answer got lost is found again, and isn't added twice.
  const Net earlier = *live.net();
  for (const Change& x : {saving(fresh), saving(things), saving(made(DnsRecord::A, "tv.home.arpa", "192.168.20.9"))}) {
    lose(true);
    CHECK((r = b.run(x)).phase == Changing::Done && r.text.empty() && b.sent().size() == 1);
    lose(false);
    CHECK(direct(earlier, x).how == Outcome::Already && b.sent().empty());
  }
  // The console says yes, but has something else by then than what was asked for.
  const Forward web = forward("Web");
  const Item listed = web;
  Forward moved = web;
  moved.port = "444";
  b.meddle([](const std::string&, fc::HttpReply& x) { return x.sent = true, x.status = 200, true; });
  b.twist([&](const std::string& p, fc::HttpReply& x) { if (has(p, "/portforward") && !s.sent.empty()) x.body = replaced(x.body, "\"dst_port\":\"443\"", "\"dst_port\":\"445\""); return true; });
  r = b.run(saving(moved, &listed));
  CHECK(r.phase == Changing::Unsure && r.text == "The console accepted the change, but reports other values than these. Check it.");
  b.meddle(nullptr), b.twist(nullptr);

  // The simulated console does what it is told: from then on it blocks by country, and what came before stays as it was.
  const double then = fc::unixNow();
  const Item earlierOnes = live.net()->regions;
  CHECK(waitFor([&] { return all() && can(saving(Regions{true, true, "both", {"AQ"}}, &earlierOnes)).empty(); }));
  CHECK(b.run(saving(Regions{true, true, "both", {"AQ"}}, &earlierOnes)).phase == Changing::Done);
  FlowFilter stopped;
  stopped.action = 2, stopped.type = "PROTECTION";
  FlowList seen;
  CHECK(waitFor([&] { Sleep(500); return !(seen = flowsOf(s, stopped)).empty(); }, 60));
  for (const auto& x : seen) CHECK(x->t > then && x->policy == "Region Blocking" && reasonOf(*live.net(), *x) == Reason::Region && !unallowable(*live.net(), *x).empty());
}

/** A console without the official API has no DNS records to show, and says so instead of loading them forever. */
static void withoutSites() {
  Bench b;
  b.twist([](const std::string& p, fc::HttpReply& r) {
    if (p.find("/integration/v1/sites") != std::string::npos) r.status = 404, r.body = "";
    return true;
  });
  CHECK(waitFor([&] { return b.live.want("site", 5), b.live.want("dns", 5), b.live.net()->missing.count("dns") != 0; }));
  CHECK(!b.live.net()->told("dns") && barred(*b.live.net(), saving(DnsRecord{})) == "This console doesn't give access to these settings.");
}

/** What this PC does itself. Both only with itself, or simulated. */
static void reaching() {
  printf("ping and Wake-on-LAN\n");
  const std::vector<Ping::Reply> v = {{1, 4}, {2, -1}, {3, 2}, {4, 9}}, lost = {{1, -1}};
  Ping::Sum s = Ping::sum(v);
  CHECK(s.asked == 4 && s.lost == 1 && s.least == 2 && s.mean == 5 && s.most == 9);
  s = Ping::sum(v, 2.5);
  CHECK(s.asked == 2 && s.lost == 0 && s.least == 2 && s.mean == 5.5f && s.most == 9);
  s = Ping::sum(lost);
  CHECK(s.asked == 1 && s.lost == 1 && s.least == 0 && s.mean == 0 && s.most == 0 && Ping::sum({}).asked == 0);

  static std::atomic<int> news{0}, asked{0};  // the thread that asks can outlive this for a moment
  auto count = [&](const Ping& p) { return p.state()->replies.size(); };
  {
    const Ping p("192.0.2.1", [] { news++; }, [] { return asked++ % 2 ? -1.f : 3.f; });
    CHECK(waitFor([&] { return count(p) >= 3; }));
    const auto now = p.state();
    CHECK(now->error.empty() && now->replies[0].ms == 3 && now->replies[1].ms == -1 && now->replies[2].ms == 3 && now->replies[1].t - now->replies[0].t > 0.8 && news >= 2);
    Sleep(4300);  // nobody looks
    const int at = asked;
    Sleep(1500);
    CHECK(asked == at && count(p) >= 5);
    CHECK(waitFor([&] { count(p); return asked > at; }));
  }
  Sleep(100);
  const int at = asked;
  Sleep(1300);
  CHECK(asked == at);  // it ends with its page
  {
    const Ping p("127.0.0.1", [] { news++; });
    CHECK(waitFor([&] { return count(p) > 0; }));
    CHECK(p.state()->error.empty() && p.state()->replies[0].ms >= 0 && p.state()->replies[0].ms < 900);
  }
  for (const char* ip : {"", "fe80::1", "192.168.1"}) {
    const Ping p(ip, [] { news++; });
    CHECK(waitFor([&] { return !p.state()->error.empty(); }) && p.state()->error == "This client has no IPv4 address." && !count(p));
  }

  const std::string packet = wakePacket("02:00:5E:20:00:3f"), own("\x02\x00\x5e\x20\x00\x3f", 6);
  CHECK(packet.size() == 102 && packet.substr(0, 6) == std::string(6, '\xFF') && packet.substr(6, 6) == own && packet.substr(96) == own && wakePacket("02-00-5e-20-00-3f") == packet && wakePacket("02005e20003f") == packet);
  CHECK(wakePacket("").empty() && wakePacket("02:00:5e:20:00").empty() && wakePacket("02:00:5e:20:00:3f:01").empty() && wakePacket("02:00:5e:20:00:zz").empty() && wake("nobody") == "This client has no valid MAC address.");
}

/** A name for a client in the local DNS, and who has an address. */
static void workedOut() {
  printf("names and addresses\n");
  auto src = demoSource();
  Net n = everything(*src);
  Client k;
  k.mac = "02:00:5e:20:00:99", k.networkId = "net-home", k.name = "Office Printer", k.host = "x";
  CHECK(hostFor(n, k) == "office-printer.home.arpa");
  k.name = "", k.host = "ESP_12.local";
  CHECK(hostFor(n, k) == "esp-12-local.home.arpa");
  k.name = " -- \xC3\x96l & Gas_ ";
  CHECK(hostFor(n, k) == "l-gas.home.arpa");
  k.name = "\xE6\x97\xA5\xE6\x9C\xAC";
  CHECK(hostFor(n, k).empty());
  k.name = std::string(80, 'a');
  CHECK(hostFor(n, k) == std::string(63, 'a') + ".home.arpa");
  k.name = "NAS";
  for (Network& w : n.networks) w.domain = w.id == "net-home" ? "lan.example" : "";
  CHECK(hostFor(n, k) == "nas.lan.example");
  k.networkId = "net-things";
  CHECK(hostFor(n, k) == "nas.home.arpa");

  const Client* c = clientAt(n, "192.168.1.10");
  CHECK(c && nameOf(*c) == "VAULT" && !clientAt(n, "") && !clientAt(n, "192.168.1.254") && whoHas(n, "192.168.1.10") == "VAULT" && whoHas(n, "192.168.1.254") == "192.168.1.254");
  for (Client& x : n.clients)
    if (nameOf(x) == "VAULT") x.kept = true, x.fixedIp.clear();
  CHECK(!clientAt(n, "192.168.1.10"));  // that was long ago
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

/** What the console has kept: how its answers are read, the odd ones too. */
static void records() {
  printf("what the console has kept\n");
  const std::string hall = "02:00:5e:10:00:05", loft = "02:00:5e:10:00:06", rack = "02:00:5e:10:00:03", phone = "02:00:5e:20:00:15";
  const double t0 = 1766440800;  // a whole hour
  auto reading = [](const std::string& text, const auto& take) {
    const fc::JsonDoc d(text);
    CHECK(d.ok());
    take(d.root());
  };
  auto near_ = [](double a, double b) { return std::abs(a - b) < 0.01; };

  {  // The air around an access point. A long time comes in two parts that meet, and a part can be said to be more than the whole.
    auto part = [&](double from, int busy) {
      std::string s = R"([{"siteId":"s","deviceMac":"02:00:5e:10:00:05","series":[)";
      for (int i = 0; i < 2; i++)
        s += (i ? "," : "") + fc::fmt(R"({"timestamp":%.0f,"duration":3600000,"byRadioBand":[{"radioBand":"na","distinctClientCount":%d,"rxBytes":1000,"txBytes":9000,"avgClientSatisfactionScore":90,"avgClientSignalDbm":-60.5,"avgWeakestClientSignalDbm":%d,)", (from + i * 3600) * 1000, i + 1, -70 - i) +
             fc::fmt(R"("avgTotalCuPct":%d,"avgInterfCuPct":50,"wifiTxRetryPackets":10,"wifiTxAttemptPackets":%d},{"radioBand":"ng","distinctClientCount":0,"avgTotalCuPct":null},{"radioBand":"zz","avgTotalCuPct":99}]})", busy + i * 20, 100 * (i + 1));
      return s + "]}]";
    };
    AirHistory h;
    reading(part(t0, 40), [&](fc::Json j) { read::air(j, h); }), reading(part(t0 + 3600, 80), [&](fc::Json j) { read::air(j, h); });
    const std::vector<AirPoint>&far_ = h.radios[Band::G5], &none = h.radios[Band::G2];
    CHECK(h.radios.size() == 2 && far_.size() == 3 && far_[1].t == t0 + 3600 && far_[1].busy == 80 && far_[0].others == 40 && far_[1].others == 50 && far_[0].retries == 10 && far_[2].retries == 5 && far_[0].down == 9000 && far_[0].up == 1000);
    CHECK(none.size() == 3 && none[0].busy < 0 && none[0].others < 0 && none[0].retries < 0 && none[0].experience < 0 && none[0].signal == 0);
    const AirPoint all = average(far_), no = average(none), nothing = average({});
    CHECK(near_(all.busy, 220 / 3.) && near_(all.others, 140 / 3.) && near_(all.retries, 7.5) && near_(all.signal, -60.5) && all.weakest == -71 && all.experience == 90 && all.down == 27000 && all.clients == 2 && all.span == 10800);
    CHECK(no.busy < 0 && no.retries < 0 && no.signal == 0 && nothing.busy < 0 && nothing.span == 0);
  }
  {  // Where a client was. What it received is its download.
    ClientHistory h;
    reading(R"([{"clientId":"c","series":[{"timestamp":1766440800000,"duration":3600000,"byDevice":[{"deviceMac":"02:00:5E:10:00:06","durationMs":600000,"rxBytes":5,"txBytes":1,"wifiRxRetryPackets":3,"wifiRxAttemptPackets":100,"avgSatisfactionScore":97.5,"avgSignalDbm":-70,"byRadioBand":[{"radioBand":"ng","durationMs":100000,"mostCommonChannelDescriptor":"11:20"},{"radioBand":"na","durationMs":500000,"mostCommonChannelDescriptor":"149:80"}]},{"deviceMac":"02:00:5e:10:00:05","durationMs":1800000,"rxBytes":50,"txBytes":10,"avgSignalDbm":-50}]},)"
            R"({"timestamp":1766444400000,"duration":3600000,"byDevice":[{"deviceMac":"02:00:5e:10:00:06","durationMs":99999999999,"avgSignalDbm":-60},{"deviceMac":""},{"deviceMac":"02:00:5e:10:00:03","durationMs":-5}]}]}])",
            [&](fc::Json j) { read::client(j, h); });
    CHECK(h.points.size() == 2 && h.points[0].parts.size() == 2 && h.points[0].parts[0].at == hall && h.points[0].parts[0].down == 50 && h.points[0].parts[0].retries < 0 && h.points[0].parts[0].band == Band::None);
    const ClientPoint::Part& x = h.points[0].parts[1];
    CHECK(x.at == loft && x.band == Band::G5 && x.channel == 149 && x.width == 80 && x.retries == 3 && x.experience == 97.5f && x.up == 1);
    const auto p = h.places();  // never more than all of the time, and the signal by how long it was heard
    CHECK(p.size() == 3 && p[0].at == loft && p[0].seconds == 4200 && near_(p[0].signal, (-70 * 600 - 60 * 3600) / 4200.) && p[1].at == hall && p[1].seconds == 1800 && p[2].at == rack && p[2].seconds == 0 && p[2].signal == 0);
  }
  {  // Its sessions. The gateway keeps a note of its own about each, which says nothing about where.
    Sessions h;
    reading(R"([{"mac":"m","assoc_time":1766440800,"duration":7200,"rx_bytes":10,"tx_bytes":90,"is_wired":false,"ap_mac":"02:00:5E:10:00:05","ip":"192.168.1.205","satisfaction_avg":94,"roaming_sessions":[{"start_time":1766444400,"duration":3600,"ap_mac":"02:00:5e:10:00:05","radio_band":"na","satisfaction_avg":-1},{"start_time":1766440800,"duration":3600,"ap_mac":"02:00:5e:10:00:06","radio_band":"ng","satisfaction_avg":90},{"start_time":1766440800}]},)"
            R"({"mac":"m","assoc_time":1766460800,"duration":60,"is_wired":true,"sw_mac":"02:00:5e:10:00:03","sw_port":"7"},{"mac":"m","assoc_time":1766460800,"duration":60},{"mac":"m","ap_mac":"02:00:5e:10:00:05"},{"mac":"m","assoc_time":1766430800,"duration":-60,"ap_mac":"02:00:5e:10:00:05","satisfaction_avg":0}])",
            [&](fc::Json j) { read::sessions(j, h); });
    CHECK(h.list.size() == 3 && h.list[0].wired && h.list[0].at == rack && h.list[0].port == 7 && h.list[0].to == h.list[0].from + 60 && h.list[0].experience < 0);
    CHECK(h.list[1].at == hall && h.list[1].down == 90 && h.list[1].up == 10 && h.list[1].experience == 94 && h.list[1].ip == "192.168.1.205" && h.list[1].stays.size() == 2 && h.list[1].stays[0].ap == loft && h.list[1].stays[0].band == Band::G2 && h.list[1].stays[1].band == Band::G5 && h.list[1].stays[1].experience < 0);
    CHECK(h.list[2].to == h.list[2].from && h.list[2].experience < 0);
  }
  {  // How long the way takes: IPv4 before IPv6, and nothing that isn't there yet.
    PathTimes h;
    reading(R"({"hops":[{"mac":"02:00:5e:20:00:15"},{"mac":"02:00:5e:10:00:05","pathmon":{"targets":[{"type":"gateway","family":"ipv6","latencyUs":900,"state":"reachable"},{"type":"gateway","family":"ipv4","latencyUs":1500,"jitterUs":250,"state":"reachable"},{"type":"uplink","family":"ipv4","latencyUs":700,"state":"pending"},{"type":"uplink","family":"ipv6","latencyUs":600,"state":"reachable"}]}},{"mac":"02:00:5e:10:00:03","pathmon":{"targets":[{"type":"gateway","family":"ipv4","state":"reachable"}]}},{"name":"x"}],"isp":{}})", [&](fc::Json j) { read::path(j, h); });
    CHECK(h.hops.size() == 3 && h.hop(hall)->gateway == 1.5 && h.hop(hall)->jitter == 0.25 && h.hop(hall)->next == 0.6 && h.hop(rack)->gateway < 0 && h.hop(phone)->next < 0 && !h.hop(loft));
  }
  {  // Who hears whom: the loudest of the last hour, not one from before.
    Ears e;
    reading(R"([{"band":"ng","mac":"02:00:5e:10:00:06","channel":11,"channel_width":20,"last_seen":1766440800,"signal":-61},{"band":"ng","mac":"02:00:5e:10:00:06","channel":11,"last_seen":1766440000,"signal":-57},{"band":"ng","mac":"02:00:5e:10:00:06","channel":1,"last_seen":1766400000,"signal":-40},{"band":"na","mac":"02:00:5e:10:00:05","signal":-1},{"band":"na","mac":"02:00:5e:10:00:06","signal":0}])", [&](fc::Json j) { read::ears(j, hall, e); });
    CHECK(e.list.size() == 3 && e.find(hall, loft, Band::G2)->signal == -57 && !e.find(hall, loft, Band::G5) && !e.find(loft, hall, Band::G2));
  }
  {
    WifiClients w;
    reading(R"({"client_details":[{"band":"na","channel":36,"channel_width":80,"client":{"mac":"02:00:5E:20:00:15","hostname":"Sams-iPhone"},"last_ap_mac":"02:00:5e:10:00:05","roams_count":7,"satisfaction_avg":97,"signal_avg":-54,"standard":"WIFI_6E","total_traffic_percentage":12.5,"tx_retries_percentage":120},{"client":{}}]})", [&](fc::Json j) { read::wifiClients(j, w); });
    CHECK(w.list.size() == 1 && w.list[0].mac == phone && w.list[0].name == "Sams-iPhone" && w.list[0].standard == "Wi-Fi 6E" && w.list[0].retries == 100 && w.list[0].share == 12.5f && w.list[0].roams == 7 && w.list[0].ap == hall && w.list[0].width == 80);
  }
  {  // What went over each line: steps of eight hours that begin at UTC's midnight, for the days of this PC's clock.
    const double from = fc::midnight(t0, fc::wallOf(t0).day - 1), to = fc::midnight(from + 40 * 86400, fc::wallOf(from + 40 * 86400).day - 1);
    LineUsage u;
    std::string s = R"([{"series":[)";
    int steps = 0;
    for (double t = std::floor(from / 28800) * 28800; t < to; t += 28800, steps++)
      s += (steps ? "," : "") + fc::fmt(R"({"timestamp":%.0f,"duration":28800000,"byNetworkGroup":[{"networkGroup":"WAN","rxBytes":300,"txBytes":100,"maxRxRateBps":%d,"maxTxRateBps":80,"avgLatencyMs":%d,"avgAvailabilityPct":99.5},{"networkGroup":""}%s]})", t * 1000, 800 + steps * 8, steps % 2 ? 10 : 0, steps > 80 ? R"(,{"networkGroup":"WAN2","rxBytes":7,"txBytes":0})" : "");
    const LineUsage::Month month{2025, 12, from, to};
    for (int twice = 0; twice < 2; twice++) reading(s + "]}]", [&](fc::Json j) { read::lines(j, month, u); });
    CHECK(u.lines.size() == 2 && u.lines["WAN"].size() == 1 && u.lines["WAN2"].size() == 1);
    const LineUsage::Month& m = u.lines["WAN"][0];
    double down = 0;
    bool ok = m.days.size() == 31 && m.days.front().from == from && m.days.back().to == to;
    for (size_t i = 0; i < m.days.size(); i++) down += m.days[i].down, ok &= m.days[i].down >= 600 && m.days[i].down <= 1200 && m.days[i].latency == 10 && m.days[i].availability == 99.5f && (!i || m.days[i].from == m.days[i - 1].to);
    CHECK(ok && down == m.down && m.down == steps * 300 && m.up == steps * 100 && m.days.back().topDown == 100 + steps - 1 && m.days[0].topUp == 10 && u.lines["WAN2"][0].since > from + 26 * 86400);
  }
  {
    MacTable m;
    reading(R"([{"mac":"02:00:5e:10:00:03","ports":[{"port_idx":2,"mac_table":[{"mac":"02:00:5E:20:00:15","vlan":1,"age":90},{"mac":"02:00:5e:10:00:05","vlan":1,"age":3}]},{"port_idx":3}]}])", [&](fc::Json j) { read::macs(j, m); });
    CHECK(m.ports.size() == 2 && m.ports[2].size() == 2 && m.ports[2][0].mac == hall && m.ports[2][1].mac == phone && m.ports[2][1].age == 90 && m.ports[3].empty());
  }

  // The console's log. It leaves the names out of its sentences and says them next to it.
  auto entryOf = [&](const char* event, const char* category, const char* title, const char* text, const std::string& with, const char* severity = "LOW") {
    LogEntry e;
    reading(fc::fmt(R"({"id":"x","timestamp":1766440860123,"event":"%s","category":"%s","severity":"%s","title_raw":"%s","message_raw":"%s","parameters":)", event, category, severity, title, text) + with + "}", [&](fc::Json j) { e = read::entry(j); });
    return e;
  };
  auto fact = [](const LogEntry& e, const char* name) {
    for (const auto& [k, v] : e.facts)
      if (k == name) return v;
    return std::string("-");
  };
  {
    const LogEntry e = entryOf("CLIENT_ROAMED", "CLIENT_DEVICES", "WiFi Client Roamed", "{CLIENT} roamed from {DEVICE_FROM} to {DEVICE_TO}. Connection Info: {WIFI_STATS}. Roaming Decision: {PREVIOUS_SIGNAL_STRENGTH} dBm to {SIGNAL_STRENGTH} dBm.",
                               R"({"CLIENT":{"id":"02:00:5E:20:00:15","name":"Sam's WiFi {phone}"},"DEVICE_FROM":{"id":"02:00:5e:10:00:06","name":"Loft"},"DEVICE_TO":{"id":"02:00:5e:10:00:05","name":"Hallway"},"WIFI_STATS":{"name":"Ch. 36 (5 GHz, 80 MHz), -54 dBm"},"CHANNEL":{"name":"36"},"CHANNEL_WIDTH":{"name":"80"},"RADIO_BAND":{"name":"na"},"PREVIOUS_RADIO_BAND":{"name":"ng"},"SIGNAL_STRENGTH":{"name":"-54"},"PREVIOUS_SIGNAL_STRENGTH":{"name":"-71"},"AVG_UTILIZATION":{"name":"17"}})");
    CHECK(e.title == "Wi-Fi Client Roamed" && e.line() == "Sam's WiFi {phone} roamed from Loft to Hallway. Connection Info: Ch. 36 (5 GHz, 80 MHz), -54 dBm. Roaming Decision: -71 dBm to -54 dBm." && near_(e.t, 1766440860.123));
    CHECK(e.client == phone && e.device == hall && e.before == loft && e.band == Band::G5 && e.bandBefore == Band::G2 && e.severity == 0 && e.text[0].about == phone && e.text[0].name && e.text[2].about == loft && !e.text[1].name && e.text[1].about.empty() && e.who.empty() && !e.automatic);
    CHECK(fact(e, "Signal") == "\xE2\x88\x92" "54 dBm" && fact(e, "Band") == "5 GHz" && fact(e, "Previous Band") == "2.4 GHz" && fact(e, "Channel Width") == "80 MHz" && fact(e, "Channel Utilisation") == "17%");
  }
  {  // Changes: by a person, by the console itself, and several at once.
    const char* const text = "{ADMIN} made a change to {SETTING_NAME} in {OBJECT} {SECTION} settings. Source IP: {IP}";
    const LogEntry own = entryOf("MADE_CHANGES", "AUDIT", "Config Modified", text, R"({"ADMIN":{"id":"UNKNOWN","name":""},"ADMIN_ACTIVITY_ID":{"id":"act-7"},"OBJECT":{"id":"02:00:5e:10:00:05","name":"Hallway"},"SECTION":{"id":"DEVICE"},"SETTING_NAME":{"collection":"radio_table","id":"radio_table.channel"}})", "MEDIUM");
    CHECK(own.automatic && own.who == "Channel AI" && own.line() == "Channel AI made a change to Channel in Hallway device settings." && own.device == hall && own.activity == "act-7" && own.object == "Hallway" && own.section == "Device" && own.setting == "Channel" && own.severity == 1 && own.platform.empty());
    const LogEntry hers = entryOf("MADE_CHANGES", "AUDIT", "Config Modified", text, R"({"ADMIN":{"id":"a1","name":"Ava Rivera"},"ADMIN_ACTIVITY_ID":{"id":"act-8"},"OBJECT":{"id":"wlan-1","name":"Rivera Things"},"SECTION":{"id":"WLAN_CONFIGURATION"},"SETTING_NAME":{"id":"x_passphrase"},"IP":{"name":"192.168.1.195"},"PLATFORM":{"id":"WEB","name":"web"}})");
    CHECK(!hers.automatic && hers.who == "Ava Rivera" && hers.line() == "Ava Rivera made a change to Password in Rivera Things Wi-Fi settings. Source IP: 192.168.1.195" && hers.ip == "192.168.1.195" && hers.platform == "Web" && hers.device.empty() && fact(hers, "IP Address") == "-");
    const LogEntry several = entryOf("MADE_CHANGES", "AUDIT", "Config Modified", "{ADMIN} made {COUNT} changes to {OBJECT} {SECTION} settings.", R"({"ADMIN":{"id":"UNKNOWN","name":null},"OBJECT":{"id":"02:00:5e:10:00:05","name":"Hallway"},"SECTION":{"id":"DEVICE"},"COUNT":{"name":"2"}})");
    CHECK(several.count == 2 && several.automatic && several.who == "UniFi Network" && several.setting.empty() && several.line() == "UniFi Network made 2 changes to Hallway device settings.");
  }
  {  // A cable, a line, and an attack.
    const LogEntry in = entryOf("CLIENT_CONNECTED_WIRED", "CLIENT_DEVICES", "Wired Client Connected", "{CLIENT} connected to {NETWORK} on {DEVICE_WITH_PORT}. Link Speed: {CONNECTION_SPEED}. IP: {IP}", R"({"CLIENT":{"id":"02:00:5e:20:00:0c","name":"Back door camera"},"NETWORK":{"id":"n","name":"Cameras"},"DEVICE_WITH_PORT":{"id":"02:00:5e:10:00:03","name":"Study rack"},"PORT":{"name":"14"},"CONNECTION_SPEED":{"id":"02:00:5e:20:00:0c","name":"FE"},"IP":{"name":"192.168.30.126"},"DURATION":{"id":"3790","name":"x"}})");
    CHECK(in.line() == "Back door camera connected to Cameras on Study rack. Link Speed: 100 Mbps. IP: 192.168.30.126" && in.device == rack && in.port == 14 && fact(in, "Link Speed") == "100 Mbps" && fact(in, "Time Connected") == fc::spanOf(3790) && fact(in, "IP Address") == "192.168.30.126");
    const LogEntry down = entryOf("NETWORK_WAN_FAILED", "INTERNET_AND_WAN", "{WAN_ID} Internet Down", "Internet connection {WAN_ID} {ISP_NAME} on port {PORT} is down.", R"({"WAN_ID":{"id":"WAN","name":"WAN1"},"ISP_NAME":{"name":"Example Fiber","enclosed_with_brackets":true},"PORT":{"name":"10"}})", "VERY_HIGH");
    CHECK(down.title == "WAN1 Internet Down" && down.line() == "Internet connection WAN1 (Example Fiber) on port 10 is down." && down.severity == 3 && down.client.empty() && fact(down, "ISP") == "Example Fiber");
    const LogEntry threat = entryOf("THREAT_BLOCKED", "SECURITY", "Threat Detected and Blocked", "From {SRC_CLIENT} to {DST_CLIENT}.", R"({"SRC_CLIENT":{"id":"203.0.113.9","name":"203.0.113.9"},"DST_CLIENT":{"id":"02:00:5e:20:00:02","name":"VAULT"}})", "HIGH");
    CHECK(threat.client == "02:00:5e:20:00:02" && threat.severity == 2 && threat.text[1].about.empty() && threat.text[3].about == "02:00:5e:20:00:02" && fact(threat, "Source") == "203.0.113.9");
    const LogEntry same = entryOf("THREAT_BLOCKED", "SECURITY", "Threat Detected and Blocked", "A network intrusion attempt from {SRC_CLIENT} to {DST_CLIENT} has been detected and blocked.", R"({"SRC_CLIENT":{"id":"02:00:5e:20:00:02","name":"VAULT"},"DST_CLIENT":{"id":"02:00:5e:20:00:02","name":"VAULT"}})", "HIGH");
    CHECK(same.line() == "A network intrusion attempt on VAULT has been detected and blocked." && same.client == "02:00:5e:20:00:02" && fact(same, "Source") == "-" && fact(same, "Destination") == "-");
    const LogEntry outside = entryOf("THREAT_BLOCKED", "SECURITY", "Threat Detected and Blocked", "A network intrusion attempt from {SRC_IP} to {DST_IP} has been detected and blocked.", R"({"SRC_IP":{"id":"203.0.113.9","name":"203.0.113.9","not_actionable":true},"DST_IP":{"id":"192.168.1.10","name":"192.168.1.10","not_actionable":true}})", "HIGH");
    CHECK(outside.line() == "A network intrusion attempt from 203.0.113.9 to 192.168.1.10 has been detected and blocked." && outside.client.empty() && fact(outside, "Source") == "203.0.113.9" && fact(outside, "Destination") == "192.168.1.10");
  }
  for (const char* odd : {"{", "}{", "{}", "{NOBODY}", "{CLIENT", "a {CLIENT} b {", ""})  // sentences that don't end
    for (const char* with : {"null", "{}", "[]", "7", R"({"CLIENT":7,"PORT":{"id":-1e99},"COUNT":{"name":"x"}})", R"({"CLIENT":{"id":[],"name":{}},"":{"name":"z"}})"}) {
      const LogEntry e = entryOf("SOMETHING_NEW", "NEW_THINGS", odd, odd, with);
      CHECK(!e.title.empty() && e.port >= 0 && e.client.empty() && e.line().size() < 20);
    }
  CHECK(read::entry(fc::Json()).title.empty() && read::entry(fc::Json()).t == 0);
  CHECK(settingName("radio_table[wifi1].channel") == "Channel" && settingName("dhcpd_leasetime") == "DHCP Lease Time" && settingName("port_overrides[3].poe_mode") == "PoE Mode" && settingName("poe_mode") == "PoE");
  CHECK(settingName("internet_access_enabled") == "Internet Access" && settingName("enabled") == "Enabled" && settingName("") == "" && settingName("wpa3_transition") == "WPA3 Transition" && settingName("a[b") == "A");
  CHECK(sectionName("SETTINGS_SECURITY") == "Security" && sectionName("PORT_PROFILE_CONFIGURATION") == "Port Profile" && categoryName("CLIENT_DEVICES") == "Clients" && categoryName("POWER") == "Power" && eventName("CLIENT_ROAMED") == "Wi-Fi Client Roamed" && eventName("DEVICE_ADOPTED") == "Device Adopted" && routing("POLICY_BASED_ROUTING_STARTED") && !routing("CLIENT_ROAMED"));
  for (const char* s : {"x_passphrase", "wlan.x_iapp_key", "a[1].x_y", "radius_secret", "private_preshared_keys", "PSK", "ssh_password", "snmp_community", "api_key", "auth_token"}) CHECK(secretSetting(s));
  for (const char* s : {"channel", "name", "hide_ssid", "stp_priority", "dhcpd_leasetime", "enabled_networks", "port_overrides"}) CHECK(!secretSetting(s));

  {  // What changed. A password is never read, not even its length.
    AuditValues v;
    reading(R"({"operation":"UPDATED","updates":[{"property":"radio_table.channel","property_path":"radio_table[wifi1].channel","type":"UPDATE","old_value":36,"new_value":149,"collection_key_value":"wifi1","collection_key_value_reference_name":"5 GHz"},{"property":"x_passphrase","property_path":"x_passphrase","type":"UPDATE","old_value":"hunter2","new_value":"hunter3"},{"property":"enabled_networks","type":"ADD","old_value":null,"new_value":"net-7","new_value_reference_name":"Guests"},{"property":"dhcpd_leasetime","type":"UPDATE","old_value":86400,"new_value":"14400"},)"
            R"({"property":"hide_ssid","type":"UPDATE","old_value":true,"new_value":false},{"property":"list","type":"REMOVE","old_value":["a","b"],"new_value":[]},{"property":"thing","type":"UPDATE","old_value":{"x_passphrase":"hunter2"},"new_value":[{"x_passphrase":"hunter2"}]},{"property":"note","type":"UPDATE","old_value":"","new_value":7}],"admin":{"name":"Sam Rivera"},"ip":"192.168.1.174","platform":"WEB"})",
            [&](fc::Json j) { read::values(j, v); });
    CHECK(v.changes.size() == 8 && v.who == "Sam Rivera" && v.ip == "192.168.1.174" && v.platform == "WEB");
    using C = AuditValues::Change;
    auto is = [&](size_t i, C::Kind kind, const std::string& from, const std::string& to) { return v.changes[i].kind == kind && v.changes[i].from == from && v.changes[i].to == to; };
    CHECK(is(0, C::Update, "36", "149") && v.changes[0].item == "5 GHz" && settingName(v.changes[0].property) == "Channel" && !v.changes[0].secret);
    CHECK(is(1, C::Update, "", "") && v.changes[1].secret && is(2, C::Add, "", "Guests") && is(3, C::Update, "1 day", "4 hours") && is(4, C::Update, "On", "Off") && is(5, C::Remove, "a, b", "None") && is(6, C::Update, "Changed", "1 entry") && is(7, C::Update, "", "7"));
    for (const C& c : v.changes) CHECK(!has(c.from + c.to, "hunter"));
  }
  {  // Channels: the audit says that there was a change, the access point says half a minute later which one. Older ones are looked up.
    ChannelChanges c;
    reading(R"([{"event":"MADE_CHANGES","timestamp":1766440800000,"parameters":{"ADMIN":{"id":"UNKNOWN"},"ADMIN_ACTIVITY_ID":{"id":"a"},"OBJECT":{"id":"02:00:5e:10:00:05"},"SETTING_NAME":{"id":"radio_table.channel"}}},{"event":"MADE_CHANGES","timestamp":1766440790000,"parameters":{"ADMIN":{"id":"u","name":"Sam Rivera"},"ADMIN_ACTIVITY_ID":{"id":"b"},"OBJECT":{"id":"02:00:5e:10:00:06"},"SETTING_NAME":{"id":"radio_table.channel"}}},{"event":"MADE_CHANGES","timestamp":1766440700000,"parameters":{"SETTING_NAME":{"id":"name"}}}])", [&](fc::Json j) { read::channels(j, c); });
    reading(R"([{"event":"AP_CHANGED_CHANNELS","timestamp":1766440830000,"parameters":{"DEVICE":{"id":"02:00:5e:10:00:05"},"CHANNEL":{"name":"11","radio_band":"ng"},"PREVIOUS_CHANNEL":{"name":"6","radio_band":"ng"}}},{"event":"AP_CHANGED_CHANNELS","timestamp":1766450830000,"parameters":{"DEVICE":{"id":"02:00:5e:10:00:05"},"CHANNEL":{"name":"100","radio_band":"na"},"PREVIOUS_CHANNEL":{"name":"52","radio_band":"na"}}}])", [&](fc::Json j) { read::channels(j, c); });
    CHECK(c.list.size() == 3 && c.list[0].to == 100 && c.list[0].id.empty() && c.list[0].band == Band::G5 && c.list[1].id == "a" && c.list[1].from == 6 && c.list[1].to == 11 && c.list[1].who.empty() && c.list[2].id == "b" && !c.list[2].to && c.list[2].who == "Sam Rivera");
    reading(R"({"updates":[{"property":"name"},{"property":"radio_table.channel","old_value":1,"new_value":6,"collection_key_value_reference_name":"2.4 GHz"}]})", [&](fc::Json j) { CHECK(read::channelValues(j, c.list[2]) && c.list[2].band == Band::G2 && c.list[2].from == 1 && c.list[2].to == 6); });
    reading(R"({"updates":[{"property":"name"}]})", [&](fc::Json j) { ChannelChange x; CHECK(!read::channelValues(j, x)); });
  }
  {  // Ports. The log and the list of the ports tell the same, one of them minutes late, and each knows something the other doesn't.
    PortHistory h;
    const std::string cam = "02:00:5e:20:00:0c";
    h.list = {{PortEvent::Out, t0 + 400, rack, 14, cam, "Back door camera", "", 0, 7200}, {PortEvent::In, t0 + 500, rack, 14, cam, "Back door camera", "", 100}};
    reading(R"([{"type":"CLIENT_DISCONNECTED","timestamp":1766440800000,"port_idx":14,"source_mac":"02:00:5E:10:00:03","mac":"02:00:5e:20:00:0c"},{"type":"CLIENT_CONNECTED","timestamp":1766441310000,"port_idx":14,"source_mac":"02:00:5e:10:00:03","mac":"02:00:5e:20:00:0c"},{"type":"ANOMALY_STARTED","timestamp":1766441000000,"port_idx":3,"source_mac":"02:00:5e:10:00:03","anomaly_type":"NETWORK_LOOP_DETECTED_BY_STP"},{"type":"CONFIG_MODIFIED","timestamp":1766441100000,"port_idx":3,"source_mac":"02:00:5e:10:00:03"},{"type":"DEVICE_UPDATED","timestamp":1766441000000,"port_idx":3,"source_mac":"02:00:5e:10:00:03"},{"type":"CLIENT_CONNECTED","timestamp":1766441000000,"port_idx":0,"source_mac":"02:00:5e:10:00:03"}])", [&](fc::Json j) { read::plugs(j, h); });
    CHECK(h.list.size() == 5);
    read::settle(h);
    CHECK(h.list.size() == 4 && h.list[0].kind == PortEvent::In && h.list[0].speed == 100 && h.list[1].kind == PortEvent::Settings && h.list[2].kind == PortEvent::Trouble && h.list[2].what == "Network Loop Detected by STP" && h.list[3].kind == PortEvent::Out && h.list[3].t == t0 && h.list[3].name == "Back door camera" && h.list[3].seconds == 7200);
    const size_t was = h.list.size();  // whoever really went twice came back in between
    h.list.push_back({PortEvent::Out, t0 + 900, rack, 14, cam}), read::settle(h);
    CHECK(h.list.size() == was + 1 && h.list[0].t == t0 + 900);
  }
  {  // What has no time, or one that can't be, has no place in a list by time. And a long value isn't cut in the middle of a letter.
    PortHistory h;
    reading(R"([{"type":"CLIENT_CONNECTED","port_idx":1,"source_mac":"02:00:5e:10:00:03"},{"type":"CLIENT_CONNECTED","timestamp":4294967295,"port_idx":1,"source_mac":"02:00:5e:10:00:03"},{"type":"CLIENT_CONNECTED","timestamp":1766440800,"port_idx":1,"source_mac":"02:00:5e:10:00:03"}])", [&](fc::Json j) { read::plugs(j, h); });
    CHECK(h.list.size() == 1 && h.list[0].t == t0);
    ChannelChanges c;
    reading(R"([{"event":"AP_CHANGED_CHANNELS","timestamp":0,"parameters":{"DEVICE":{"id":"02:00:5e:10:00:05"},"CHANNEL":{"name":"11","radio_band":"ng"}}}])", [&](fc::Json j) { read::channels(j, c); });
    CHECK(c.list.empty());
    AirHistory a;
    reading(R"([{"series":[{"duration":3600000,"byRadioBand":[{"radioBand":"na","avgTotalCuPct":5}]}]}])", [&](fc::Json j) { read::air(j, a); });
    CHECK(a.radios.empty());
    AuditValues v;
    std::string name = "a";
    for (int i = 0; i < 150; i++) name += "\xC3\xA9";
    reading("{\"updates\":[{\"property\":\"name\",\"old_value\":\"short\",\"new_value\":\"" + name + "\"}]}", [&](fc::Json j) { read::values(j, v); });
    CHECK(v.changes.size() == 1 && v.changes[0].from == "short" && v.changes[0].to == name.substr(0, 199) + "\xE2\x80\xA6");
  }
  {
    LogFilter f;
    f.category = "AUDIT", f.severity = 2, f.mac = phone, f.text = "a\"b";
    const std::string whole = R"({"timestampFrom":1000,"timestampTo":2500,"pageNumber":0,"pageSize":50,"categories":["AUDIT"],"severities":["HIGH","VERY_HIGH"],"clientDeviceMacs":["02:00:5e:20:00:15"],"events":["A","B"],"searchText":"a\"b"})";
    CHECK(logQuery(f, {"A", "B"}, 1, 2.5, 50) == whole && !has(logQuery({}, {}, 1, 2, 50), "events") && !has(logQuery({}, {}, 1, 2, 50), "severities"));
  }
  {  // a year of days, each beginning when the last one ends, whatever the clocks do in between
    bool ok = true;
    for (int i = 0; i < 9000; i++) {
      const double t = 1766440860.0 + i * 3517.0, a = fc::midnight(t), b = fc::midnight(t, -1), before = fc::midnight(t, 1);
      ok &= a <= t && t < b && b - a >= 23 * 3600 && b - a <= 25 * 3600 && fc::midnight(a) == a && fc::midnight(b - 1) == a && fc::midnight(a - 1) == before && fc::wallOf(a + 7200).day == fc::wallOf(t).day;
    }
    CHECK(ok);
  }
  // A file for a spreadsheet: what a name could do in there, it doesn't.
  CHECK(fc::csv({{"Name", "Signal"}, {"Zo\xC3\xAB, upstairs", "-54"}, {"=1+1", "+3.5"}, {"-cmd", "@x"}, {" a", "say \"hi\"\n"}, {}, {"", ""}}) == "\xEF\xBB\xBFName,Signal\r\n\"Zo\xC3\xAB, upstairs\",-54\r\n'=1+1,+3.5\r\n'-cmd,'@x\r\n\" a\",\"say \"\"hi\"\"\n\"\r\n\r\n,\r\n");
}

/** Leases, routes, and the spanning tree. */
static void ways() {
  printf("leases, routes and the spanning tree\n");
  Net n = demoNet();
  auto src = demoSource();
  auto ask = [&](const char* p, void (*f)(fc::Json, Net&)) {
    const fc::JsonDoc d(src->get(std::string("/proxy/network/v2/api/site/default/") + p, 0).body);
    CHECK(d.ok());
    f(d.root(), n);
  };
  ask("active-leases", read::leases), ask("routes", read::routes);
  std::set<std::string> given;
  int online = 0, fixed = 0;
  bool ok = true;
  for (const Lease& l : n.leases) {
    const Client* c = n.client(l.mac);
    const Network* w = n.network(l.networkId);
    ok &= given.insert(l.ip).second && w && l.known && (l.fixed ? l.until == 0 : l.until > fc::unixNow()), online += l.online, fixed += l.fixed;
    ok &= !l.online || (c && c->online && c->ip == l.ip && c->networkId == l.networkId && nameOf(*c) == l.name);
  }
  CHECK(ok && online == n.online && fixed == 2 && n.leases.size() > static_cast<size_t>(online));
  for (const Network& w : n.networks)  // the figure on each network is the number of them
    if (w.leases >= 0) CHECK(w.leases == std::count_if(n.leases.begin(), n.leases.end(), [&](const Lease& l) { return l.networkId == w.id; }));
  CHECK(n.routes.size() == 6 && n.routes.back().to == "0.0.0.0/0" && n.routes.back().note == "Default gateway of the connection" && n.routes.back().distance == 1 && n.routes[0].distance < 0 && n.links.size() >= 5);
  for (const Route& r : n.routes) CHECK(r.hops.size() == 1 && n.links.count(r.hops[0].out) && !r.drop);
  {
    const fc::JsonDoc d(R"({"items":[{"destination":"0.0.0.0/0","type":"blackhole","origin":"PBR","table":"251","nexthops":[{"interface":"None"}]},{"nexthops":7},{}]})"), e(R"({"dhcp_lease_info":[{"mac":"02:00:5E:10:00:05","ip":"192.168.1.5","name":"AP","state":"CONNECTED","lease_expiration_time":1766440800},{"mac":"02:00:5e:20:00:15","status":"offline"},{},{"ip":"192.168.1.9","hostname":"h"}]})");
    Net o;
    read::routes(d.root(), o), read::leases(e.root(), o);
    CHECK(o.routes.size() == 3 && o.routes[0].drop && o.routes[0].table == "251" && o.routes[1].hops.empty() && o.leases.size() == 3 && o.leases[0].online && o.leases[0].until == 1766440800 && !o.leases[1].online && o.leases[1].known && !o.leases[2].known && o.leases[2].name == "h");
  }

  // The tree: which one is the root, and whether that was meant to be.
  auto named = [&](const char* name) { return const_cast<Device*>(&*std::find_if(n.devices.begin(), n.devices.end(), [&](const Device& d) { return d.name == name; })); };
  auto check_ = [&] {
    for (const Check& c : checks(n, {}, fc::unixNow()))
      if (c.name == "Spanning Tree") return c;
    return Check();
  };
  Device *core = named("Core"), *rack = named("Study rack"), *shop = named("Workshop");
  {
    const Tree t = spanningTree(n);
    CHECK(t.root == core && t.nearest == core && !t.equal && !t.poor() && t.bridges == 3 && t.nodes.size() == 4 && t.nodes[0].d == core && t.nodes[0].depth == 0 && !t.nodes[0].up);
    for (const Tree::Node& x : t.nodes)
      if (x.d != core) CHECK(x.up == core && x.depth == 1 && x.port > 0 && x.upPort > 0 && x.bridge == (x.d->kind == Kind::Switch));
    CHECK(check_().level == 0 && check_().value == "Root: Core" && check_().where == Check::OnTree);
  }
  for (Device* d : {core, rack, shop}) d->stpPriority = 32768, d->stpRoot = shop->mac;  // nobody ever set one, so the lowest address decides
  {
    const Tree t = spanningTree(n);
    CHECK(t.root == shop && t.nearest == core && t.equal && t.poor() && t.nodes[0].d == shop && t.nodes[1].d == core && t.nodes.back().depth == 2 && check_().level == 1 && has(check_().value, "Workshop") && has(check_().why, "Core is closer to the gateway."));
  }
  for (Device* d : {core, rack, shop}) d->stpRoot.clear();  // switches that don't say which one it is
  CHECK(spanningTree(n).root == core);  // the one with the lowest address of the three
  rack->stpPriority = 0;
  CHECK(spanningTree(n).root == rack && !spanningTree(n).poor());
  for (Device* d : {core, rack, shop}) d->stpRoot = "02:00:5e:77:00:01";  // a switch of another make, that the console doesn't know
  CHECK(!spanningTree(n).root && spanningTree(n).rootMac == "02:00:5e:77:00:01" && !spanningTree(n).poor() && spanningTree(n).nodes.size() == 4 && check_().name.empty());
  core->ports[3].stp = "discarding", core->ports[3].up = true;
  CHECK(held(core->ports[3]) && !held(core->ports[4]) && check_().value == "1 port blocked to prevent a loop" && check_().level == 0);
  core->upMac = shop->mac, core->upWired = true;  // a circle, which is wrong, but no reason to hang
  CHECK(spanningTree(n).nodes.size() >= 3);
  for (Device& d : n.devices) d.stpPriority = -1;
  CHECK(spanningTree(n).nodes.empty() && spanningTree(Net()).nodes.empty());
}

/** The histories the way the pages ask for them, on a house whose past has to agree with itself. */
static void histories() {
  printf("histories\n");
  Script s;
  Past past(s, nullptr);
  const Net n = everything(*s.house);
  const std::string hall = "02:00:5e:10:00:05", loft = "02:00:5e:10:00:06", kitchen = "02:00:5e:10:00:07", rack = "02:00:5e:10:00:03", sam = "02:00:5e:20:00:15";
  auto got = [&](const auto& ask) {  // all of it
    auto k = ask();
    CHECK(waitFor([&] { return k = ask(), (k->at > 0 && !k->more) || !k->error.empty(); }, 20) && k->error.empty());
    return k;
  };
  auto twist = [&](std::function<bool(const std::string&, fc::HttpReply&)> f) {
    std::lock_guard<std::mutex> lk(s.mu);
    s.twist = std::move(f);
  };
  auto questions = [&] {
    std::lock_guard<std::mutex> lk(s.mu);
    return s.questions;
  };
  auto now = [] { return fc::unixNow(); };

  // The air: finer steps for less time, up to now, and today's channels at the end.
  for (const auto& [days, step] : {std::pair(1, 300), {7, 3600}, {30, 28800}, {60, 28800}}) {
    const auto h = got([&] { return past.air(loft, days); });
    CHECK(h->radios.size() == 2);
    for (const auto& [band, v] : h->radios) {
      bool ok = v.size() > days * 86400. / step - 2 && v.size() < days * 86400. / step + 4 && v.back().t + v.back().span >= now() - 400 && v.front().t <= now() - days * 86400. + step;
      for (size_t i = 0; i < v.size(); i++) ok &= v[i].span == step && (!i || std::abs(v[i].t - v[i - 1].t - step) < 1) && v[i].busy > 0 && v[i].busy <= 97 && v[i].others <= v[i].busy && v[i].retries >= 0 && v[i].signal <= 0;
      CHECK(ok);
    }
  }
  // Every client: its statistics, its sessions and what is on right now are one story.
  const double week = 7 * 86400;
  int walked = 0;
  for (const Client& c : n.clients) {
    if (!c.online && c.seen < now() - week) continue;
    const auto h = got([&] { return past.client(c.mac, 7); });
    const auto v = got([&] { return past.sessions(c.mac, 7); });
    double there = 0, been = c.online ? now() - std::max(c.since, now() - week) : 0;
    bool ok = !h->points.empty();
    for (const ClientHistory::Place& p : h->places()) there += p.seconds, ok &= n.device(p.at) != nullptr && (p.signal < 0) == !c.wired;
    for (size_t i = 0; i < v->list.size(); i++) {
      const Session& x = v->list[i];
      been += x.to - std::max(x.from, now() - week), walked += static_cast<int>(x.stays.size()) > 1;
      ok &= x.wired == c.wired && x.to >= x.from && x.to <= (i ? v->list[i - 1].from : c.online ? c.since : now()) + 1 && n.device(x.at) && (x.wired ? x.port == c.port && x.stays.empty() : !x.stays.empty() && x.stays.back().ap == x.at);
      for (size_t k = 1; k < x.stays.size(); k++) ok &= std::abs(x.stays[k].t - x.stays[k - 1].t - x.stays[k - 1].seconds) < 2;
    }
    if (c.online) ok &= std::any_of(h->points.back().parts.begin(), h->points.back().parts.end(), [&](const auto& p) { return p.at == c.at || c.mac == sam; });
    if (!ok || std::abs(there - been) > 3700) CHECK(false && "one story"), printf("  %s: %.1f h of statistics, %.1f h of sessions\n", nameOf(c).c_str(), there / 3600, been / 3600);
  }
  CHECK(walked > 20);
  {  // in three months nobody left before coming, or came back before leaving
    bool ok = true;
    for (const Client& c : n.clients) {
      double next = now() + 1;
      for (const Session& x : got([&] { return past.sessions(c.mac, 90); })->list) ok &= x.from < x.to && x.to <= next + 1, next = x.from;
    }
    CHECK(ok);
  }
  CHECK(got([&] { return past.client(sam, 90); })->points.size() > 180 && got([&] { return past.sessions(sam, 90); })->list.size() > 60);

  // What was plugged in: who is there now came at the time it says, and nobody left who is still there.
  const auto plugs = got([&] { return past.plugs(); });
  CHECK(std::is_sorted(plugs->list.begin(), plugs->list.end(), [](const PortEvent& a, const PortEvent& b) { return a.t > b.t; }));
  for (const Client& c : n.clients) {
    if (!c.online || !c.wired) continue;
    const auto last = std::find_if(plugs->list.begin(), plugs->list.end(), [&](const PortEvent& e) { return e.mac == c.mac; });
    if (last == plugs->list.end()) CHECK(c.since < now() - 29 * 86400);
    else CHECK(last->kind == PortEvent::In && std::abs(last->t - c.since) < 130 && last->port == c.port && last->device == c.at);
  }
  int loops = 0;
  for (const PortEvent& e : plugs->list) loops += e.what == "Network Loop Detected by STP";
  CHECK(loops == 2);
  std::vector<int> all;
  for (const Port& p : n.device(rack)->ports) all.push_back(p.idx);
  const auto macs = got([&] { return past.macs(rack, all); });
  auto behind = [&](int port, const std::string& mac) {
    const auto it = macs->ports.find(port);
    return it != macs->ports.end() && std::any_of(it->second.begin(), it->second.end(), [&](const auto& e) { return e.mac == mac; });
  };
  for (const Client& c : n.clients)
    if (c.online && c.wired && c.at == rack) CHECK(behind(c.port, c.mac));
  CHECK(behind(2, hall) && behind(24, loft) && !behind(1, hall));

  // Wi-Fi: who is there, the channels and how the access points hear each other.
  const auto air = got([&] { return past.wifiClients(1); });
  float share = 0;
  for (const auto& r : air->list) share += r.share;
  for (const Client& c : n.clients)
    if (c.online && !c.wired) CHECK(std::any_of(air->list.begin(), air->list.end(), [&](const auto& r) { return r.mac == c.mac && r.band == c.band && r.name == nameOf(c) && (r.ap == c.at || r.roams > 0); }));
  CHECK(std::abs(share - 100) < 0.5f);
  const auto moved = got([&] { return past.channels(); });
  std::map<std::pair<std::string, Band>, int> channel;
  bool chain = moved->list.size() > 60;
  for (const ChannelChange& c : moved->list) {  // backwards from today's
    const Device* d = n.device(c.ap);
    int& was = channel[{c.ap, c.band}];
    if (!was && d)
      for (const Radio& r : d->radios)
        if (r.band == c.band) was = r.channel;
    chain &= d && c.to == was && c.from > 0 && c.from != c.to && c.who.empty() && !c.id.empty();
    was = c.from;
  }
  CHECK(chain);
  const std::vector<std::string> aps = {hall, loft, kitchen};
  const auto ears = got([&] { return past.ears(aps); });
  for (const std::string& a : aps)
    for (const std::string& b : aps)
      for (Band band : {Band::G2, Band::G5}) CHECK((a == b) == !ears->find(a, b, band));
  {  // the way from the phone to the internet: over the same devices as everything else says, and further takes longer
    const Client* c = n.client("02:00:5e:20:00:16");
    const auto way = got([&] { return past.path(c->mac); });
    std::vector<std::string> want = {c->mac};
    for (const Device* d = n.device(c->at); d; d = n.device(d->upMac)) want.push_back(d->mac);
    bool ok = way->hops.size() == want.size() && want.size() >= 4;
    for (size_t i = 0; ok && i < want.size(); i++) ok &= way->hops[i].mac == want[i] && (i < 2 || i + 1 == want.size() || way->hops[i].gateway < way->hops[i - 1].gateway);
    CHECK(ok && way->hops[1].next > 0 && way->hops[1].next < way->hops[1].gateway);
  }

  // The line, month by month.
  const auto line = got([&] { return past.lines(); });
  CHECK(line->lines.size() == 1 && line->lines.count("WAN"));
  const std::vector<LineUsage::Month>& months = line->lines.at("WAN");
  CHECK(months.size() >= 3 && months.back().month == fc::wallOf(now()).month && months.front().since > months.front().from);
  int broken = 0;
  for (size_t i = 0; i < months.size(); i++) {
    double down = 0;
    bool ok = !i || months[i].from == months[i - 1].to;
    for (const LineUsage::Day& d : months[i].days) down += d.down, broken += d.availability < 100, ok &= d.from >= months[i].from && d.to <= months[i].to && d.from <= now() && d.topDown > 0 && d.latency > 5;
    CHECK(ok && std::abs(down - months[i].down) < 1 && (months[i].down > months[i].up || months[i].days.size() < 4));  // backups run at night
  }
  CHECK(broken >= 5 && broken <= 9);  // six outages, and one can touch two days

  // The log: a page at a time and only when somebody wants more, each entry once, and as many as the console counts.
  const auto counts = got([&] { return past.counts(); });
  int entries = 0, others = 0;
  for (const auto& [name, k] : counts->events) entries += k;
  for (const auto& [name, k] : counts->categories) others += k;
  CHECK(entries > 500 && entries == others);
  auto listed = [&](const LogFilter& f, size_t want) {
    std::shared_ptr<const ConsoleLog> l;
    CHECK(waitFor([&] { return l = past.log(f, false, l && !l->list.empty() && l->list.size() < want), l->at > 0 && (l->end || l->list.size() >= want); }, 20) && l->error.empty());
    std::set<std::string> ids;
    bool ok = true;
    for (size_t i = 0; i < l->list.size(); i++) ok &= ids.insert(l->list[i]->id).second && (!i || l->list[i]->t <= l->list[i - 1]->t) && !l->list[i]->title.empty() && !l->list[i]->line().empty() && !has(l->list[i]->line(), "{");
    CHECK(ok);
    return l;
  };
  CHECK(listed({}, 1)->list.size() == 100);
  size_t asked = questions().size();
  for (int i = 0; i < 20; i++) past.log({}, false, false), Sleep(10);
  CHECK(questions().size() == asked);
  const auto log = listed({}, 1000000);
  CHECK(log->end && std::abs(static_cast<int>(log->list.size()) - entries) <= 2 && questions().size() <= asked + entries / 200 + 2);  // one may just have come in
  LogFilter f;
  f.mac = sam;
  for (const auto& e : listed(f, 100)->list) CHECK(e->client == sam && has(e->line(), "Sam's iPhone"));
  f = {}, f.event = "CLIENT_DISCONNECTED_WIRED";
  CHECK(static_cast<int>(listed(f, 100000)->list.size()) == counts->events.at(f.event));
  f = {}, f.severity = 2;
  for (const auto& e : listed(f, 100000)->list) CHECK(e->severity >= 2);
  f = {}, f.text = "Packet Loss";
  CHECK(listed(f, 100000)->list.size() == 3);
  f = {}, f.text = "nothing says this";
  CHECK(listed(f, 1)->list.empty() && listed(f, 1)->end);
  {  // the audit, and what each change was
    f = {}, f.category = "AUDIT";
    const auto audit = listed(f, 100000);
    CHECK(static_cast<int>(audit->list.size()) == counts->categories.at("AUDIT"));
    int people = 0, hidden = 0, own = 0;
    for (const auto& e : audit->list) {
      if (e->activity.empty()) continue;
      own += e->automatic, people += !e->automatic;
      if (e->automatic && own > 3) continue;
      const auto v = got([&] { return past.audit(e->activity); });
      CHECK(!v->changes.empty() && (e->automatic ? v->who.empty() && e->who == "Channel AI" : v->who == e->who && v->ip == e->ip && v->platform == "WEB") && (e->count ? static_cast<int>(v->changes.size()) == e->count : settingName(v->changes[0].property) == e->setting));
      for (const auto& c : v->changes) hidden += c.secret, CHECK(c.secret ? c.from.empty() && c.to.empty() : !c.to.empty() && !has(c.from + c.to, "password"));
    }
    CHECK(people == 8 && hidden == 1 && own == static_cast<int>(moved->list.size()));
  }

  // Where policy-based routes fill the log, everything else is asked for by name.
  twist([](const std::string& p, fc::HttpReply& a) {
    if (p.ends_with("system-log/count")) a.body = replaced(a.body, "\"events\":[", "\"events\":[{\"name\":\"POLICY_BASED_ROUTING_STARTED\",\"count\":9000},");
    return true;
  });
  past.refresh();
  CHECK(waitFor([&] { return past.counts()->events.count("POLICY_BASED_ROUTING_STARTED") == 1; }));
  f = {}, f.severity = 1;
  listed(f, 50);
  auto about = [&](const char* text) {
    for (const std::string& q : questions())
      if (has(q, text)) return q;
    return std::string();
  };
  CHECK(has(about(R"("severities":["MEDIUM","HIGH","VERY_HIGH"])"), R"("events":["ADMIN_ACCESS")") && !has(about(R"("severities":["MEDIUM","HIGH","VERY_HIGH"])"), "POLICY_BASED"));
  f.severity = 3, f.routing = true;
  listed(f, 50);
  CHECK(!has(about(R"("severities":["VERY_HIGH"])"), "events"));

  {  // An entry comes in while somebody is looking, and one that was there before isn't told again.
    twist([](const std::string& p, fc::HttpReply& a) {
      if (p.ends_with("system-log/all")) a.body = replaced(a.body, "\"data\":[", fc::fmt(R"("data":[{"id":"without a time","event":"DEVICE_UNREACHABLE"},{"id":"brand new","timestamp":%.0f,"event":"DEVICE_UNREACHABLE","title_raw":"Device Offline","message_raw":"{DEVICE} went offline.","parameters":{"DEVICE":{"name":"Loft"}}}%s)", fc::unixNow() * 1000, has(a.body, "\"data\":[]") ? "" : ","));
      return true;
    });
    f = {}, f.event = "FIRMWARE_UPDATED";
    std::shared_ptr<const ConsoleLog> l;
    CHECK(waitFor([&] { return l = past.log(f, true, false), l->at > 0; }) && l->list.size() == 3 && l->list[0]->line() == "Loft went offline.");
    f.event = "NETWORK_UPDATED";
    twist(nullptr);
    CHECK(waitFor([&] { return l = past.log(f, true, false), l->at > 0; }) && l->list.size() == 1);
    twist([](const std::string& p, fc::HttpReply& a) {
      if (p.ends_with("system-log/all")) a.body = fc::fmt(R"({"data":[{"id":"later","timestamp":%.0f,"event":"NETWORK_UPDATED","title_raw":"x","message_raw":"y"}]})", fc::unixNow() * 1000);
      return true;
    });
    CHECK(waitFor([&] { return l = past.log(f, true, false), l->list.size() == 2; }, 15) && l->list[0]->id == "later" && l->end);
  }

  // Something goes wrong: it is said, what was known stays, and it is asked for again.
  twist([](const std::string& p, fc::HttpReply& a) {
    if (has(p, "/series?") || has(p, "wifi-stats")) a.status = 500, a.body.clear();
    if (has(p, "/neighbors") || has(p, "mac-tables")) a.status = 404, a.body.clear();
    if (has(p, "stat/session")) a.body = R"({"meta":{"rc":"error"},"data":[]})";
    return true;
  });
  CHECK(waitFor([&] { return !past.air(kitchen, 7)->error.empty(); }) && past.air(kitchen, 7)->error == "The console returned error 500" && !past.air(kitchen, 7)->at);
  CHECK(waitFor([&] { return !past.macs(rack, {1})->error.empty(); }) && past.macs(rack, {1})->error == "This console doesn't provide this data");
  CHECK(waitFor([&] { return !past.sessions(sam, 1)->error.empty(); }) && past.sessions(sam, 1)->error == "The console gave no usable answer");
  past.refresh();
  std::shared_ptr<const AirHistory> h;
  CHECK(waitFor([&] { return h = past.air(loft, 7), !h->error.empty(); }) && h->radios.size() == 2 && h->at > 0);
  twist(nullptr);
  CHECK(waitFor([&] { return h = past.air(loft, 7), h->error.empty(); }) && waitFor([&] { return past.air(kitchen, 7)->at > 0; }));
  {  // and what is there isn't asked for again before its time, nor when nobody looks
    CHECK(waitFor([&] { return past.path(sam)->at > 0; }));
    Sleep(200);
    const int before = s.asked;
    for (int i = 0; i < 30; i++) past.air(loft, 7), past.air(kitchen, 7), Sleep(10);
    CHECK(s.asked == before && !past.busy());
  }
}

/** The histories with names hidden: nothing of the house in any of them, and the same stand-ins as everywhere else. */
static void hidingThePast() {
  printf("hiding names in the histories\n");
  const Net was = demoNet();
  auto stood = std::make_unique<Script>();
  Script& s = *stood;
  s.house = maskedSource(demoSource());
  std::string told;
  s.twist = [&](const std::string& p, fc::HttpReply& r) {
    for (const char* part : {"/series?", "stat/session", "wifi-stats", "observability", "system-log", "/ports/", "active-leases", "/routes"})
      if (has(p, part)) return told += r.body + "\n", true;
    return true;
  };
  Live live(std::move(stood), L"", nullptr);
  CHECK(waitFor([&] { return live.want("leases", 30), live.want("routes", 30), live.net()->online == was.online && !live.net()->leases.empty() && !live.net()->routes.empty(); }));
  const auto n = live.net();
  Past& past = *live.past;
  auto got = [&](const auto& ask) {
    auto k = ask();
    CHECK(waitFor([&] { return k = ask(), (k->at > 0 && !k->more) || !k->error.empty(); }, 20) && k->error.empty());
    return k;
  };
  auto stand = [&](const char* name) {  // both lists are in the same order
    for (size_t i = 0; i < was.clients.size(); i++)
      if (nameOf(was.clients[i]) == name) return n->clients[i];
    return Client();
  };
  const Client phone = stand("Sam's iPhone"), camera = stand("Back door camera");
  std::vector<std::string> aps;
  for (const Device& d : n->devices)
    if (!d.radios.empty()) aps.push_back(d.mac);
  auto known = [&](const std::string& mac) { return n->device(mac) || n->client(mac); };
  int unknown = 0, entries = 0, pieces = 0;
  for (const auto& p : got([&] { return past.client(phone.mac, 7); })->places()) unknown += !n->device(p.at), entries++;
  for (const Session& x : got([&] { return past.sessions(phone.mac, 7); })->list) unknown += !n->device(x.at), entries++;
  for (const auto& x : got([&] { return past.wifiClients(1); })->list) unknown += !n->client(x.mac) || nameOf(*n->client(x.mac)) != x.name || !n->device(x.ap), entries++;
  for (const auto& x : got([&] { return past.path(phone.mac); })->hops) unknown += !known(x.mac), entries++;
  for (const auto& x : got([&] { return past.ears(aps); })->list) unknown += !n->device(x.ap) || !x.signal, entries++;
  for (const auto& x : got([&] { return past.plugs(); })->list) unknown += !n->device(x.device) || (!x.mac.empty() && !known(x.mac)), entries++;
  for (const auto& x : got([&] { return past.channels(); })->list) unknown += !n->device(x.ap) || !x.to || x.band == Band::None, entries++;
  for (const auto& [port, v] : got([&] { return past.macs(camera.at, {camera.port}); })->ports)
    for (const auto& x : v) unknown += x.mac != camera.mac, entries++;
  for (const Lease& l : n->leases) unknown += !n->client(l.mac) || nameOf(*n->client(l.mac)) != l.name || !n->network(l.networkId), entries++;
  CHECK(unknown == 0 && entries > 250 && !got([&] { return past.air(aps[0], 7); })->radios.empty() && got([&] { return past.lines(); })->lines.count("WAN") && got([&] { return past.counts(); })->events.count("CLIENT_ROAMED"));
  CHECK(n->routes.size() == 6 && n->routes.back().to == "0.0.0.0/0" && n->routes.back().note == "Default gateway of the connection" && n->links.count(n->routes[4].hops[0].out));
  std::shared_ptr<const ConsoleLog> log;
  CHECK(waitFor([&] { return log = past.log({}, false, true), log->end; }, 20) && log->list.size() > 500);
  for (const auto& e : log->list) {
    for (const LogEntry::Piece& p : e->text) {
      if (p.about.empty()) continue;
      const Client* c = n->client(p.about);
      pieces++, unknown += !known(p.about) || p.text != (c ? nameOf(*c) : n->device(p.about)->name);
    }
    if (e->event == "CLIENT_CONNECTED_WIRED" && n->client(e->client)) unknown += e->port != n->client(e->client)->port;
    if (e->event == "CLIENT_ROAMED") unknown += e->band == Band::None || !n->device(e->before) || !has(e->line(), " dBm");
    if (!e->activity.empty() && !e->automatic) {
      const auto v = got([&] { return past.audit(e->activity); });
      unknown += v->who != e->who || v->ip != e->ip || v->changes.empty();
    }
  }
  CHECK(unknown == 0 && pieces > 500);
  LogFilter only;
  only.mac = phone.mac;
  CHECK(waitFor([&] { return log = past.log(only, false, false), log->at > 0; }) && log->list.size() >= 50 && log->list[0]->client == phone.mac);
  std::lock_guard<std::mutex> lk(s.mu);
  for (const char* t : {"Sam's", "Ava's", "Rosa's", "Rivera", "VAULT", "FORGE", "ATLAS", "Example Fiber", "invented", "Virtual machines", "Study rack", "Workshop"}) CHECK(!has(told, t));
  int slipped = 0;
  for (const Client& c : was.clients) slipped += has(told, ("\"" + c.mac + "\"").c_str()) + has(told, ("\"" + nameOf(c) + "\"").c_str()) + (!c.host.empty() && has(told, ("\"" + c.host + "\"").c_str()));
  for (const Device& x : was.devices) slipped += has(told, ("\"" + x.mac + "\"").c_str()) + (x.name != "Gateway" && has(told, ("\"" + x.name + "\"").c_str()));
  for (const char* w : {"Home", "Things", "Cameras", "Guests"}) slipped += has(told, (std::string("\"") + w + "\"").c_str());
  CHECK(slipped == 0 && told.size() > 100000);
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
      int left = 0, came = 0, fresh = 0, back = 0;
      for (const Happening& h : *log) {
        if (h.t >= began && h.kind == Happening::Move) continue;  // the phone that wanders about did so just now
        CHECK(h.t < began && h.t > began - 7 * 86400);
        back += h.kind == Happening::Gear && (h.text == "Hallway restarted" || h.text == "Loft restarted");
        left += h.text == "Rosa's phone disconnected", came += h.text == "Sam's iPhone connected to Rivera on Hallway" || h.text == "Sam's iPhone connected to Rivera on Loft", fresh += h.kind == Happening::Fresh;
      }
      CHECK(left == 1 && came == 1 && fresh == 2 && back == 2);  // fresh: the weather station, and the visitor's phone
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
    {  // what Windows is told about: only what has happened since, and each thing once
      std::map<std::string, int> news;
      auto take = [&] {
        for (const Happening& h : live.fresh()) news[h.text]++, CHECK(h.t >= began - 1);
      };
      take();
      CHECK(news["Hallway went offline"] == 1 && news["Game console moved from Study rack, port 4 to Study rack, port 6"] == 1 && !news.count("Hallway restarted"));
      take();
      CHECK(news["Hallway went offline"] == 1);
    }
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

/** What a real console has kept, in counts. */
static void kept(Live& live) {
  Past& past = *live.past;
  auto n = live.net();
  auto all = [&](const auto& ask, double most = 40) {
    auto k = ask();
    const double t = fc::nowSec();
    waitFor([&] { return k = ask(), k->at > 0 || !k->error.empty(); }, most);
    return std::pair(k, fc::fmt("%.1f s%s%s", fc::nowSec() - t, k->error.empty() ? "" : ", ", k->error.c_str()));
  };
  std::vector<std::string> aps;
  const Client *air = nullptr, *cable = nullptr;
  for (const Device& d : n->devices)
    if (d.online() && !d.radios.empty()) aps.push_back(d.mac);
  for (const Client& c : n->clients)
    if (c.online && (!(c.wired ? cable : air) || c.down + c.up > (c.wired ? cable : air)->down + (c.wired ? cable : air)->up)) (c.wired ? cable : air) = &c;
  for (int days : {1, 7, 30, 60})
    if (!aps.empty()) {
      const auto [h, took] = all([&] { return past.air(aps[0], days); });
      for (const auto& [band, v] : h->radios) {
        const AirPoint a = average(v);
        printf("Wi-Fi, %d days, %s: %zu points of %.0f min after %s; utilisation %.0f, others %.0f, retries %.1f, experience %.0f, signal %.0f\n", days, bandName(band), v.size(), v.back().span / 60, took.c_str(), a.busy, a.others, a.retries, a.experience, a.signal);
      }
    }
  for (const Client* c : {air, cable})
    for (int days : {1, 7, 30, 90}) {
      if (!c) continue;
      const auto [h, took] = all([&] { return past.client(c->mac, days); });
      const auto [v, took2] = all([&] { return past.sessions(c->mac, days); });
      double there = 0;
      int known = 0, stays = 0;
      for (const auto& p : h->places()) there += p.seconds, known += n->device(p.at) != nullptr;
      for (const Session& x : v->list) stays += static_cast<int>(x.stays.size());
      printf("a %s client, %d days: %zu points at %zu places (%d known), %.1f h, after %s; %zu sessions with %d stays after %s\n", c->wired ? "wired" : "wireless", days, h->points.size(), h->places().size(), known, there / 3600, took.c_str(), v->list.size(), stays, took2.c_str());
    }
  if (air) {
    const auto [p, took] = all([&] { return past.path(air->mac); });
    int timed_ = 0, known = 0;
    for (const auto& x : p->hops) timed_ += x.gateway >= 0, known += n->device(x.mac) != nullptr;
    printf("the way to the internet: %zu hops (%d known, %d measured) after %s\n", p->hops.size(), known, timed_, took.c_str());
  }
  {
    const auto [e, took] = all([&] { return past.ears(aps); });
    const auto [w, took2] = all([&] { return past.wifiClients(7); });
    const auto [c, took3] = all([&] { return past.channels(); });
    printf("access points heard by others: %zu after %s; %zu clients in a week after %s; %zu changes of channels after %s\n", e->list.size(), took.c_str(), w->list.size(), took2.c_str(), c->list.size(), took3.c_str());
  }
  {
    const auto [u, took] = all([&] { return past.lines(); });
    for (const auto& [key, v] : u->lines)
      for (const auto& m : v) printf("data usage, %s, %d-%02d: %zu days, from the first on %d, some %d\n", key.c_str(), m.year, m.month, m.days.size(), m.since < m.from + 86400, m.all() > 0);
    const auto [p, took2] = all([&] { return past.plugs(); });
    int how[5] = {}, known = 0, fast = 0;
    for (const PortEvent& e : p->list) how[e.kind]++, known += n->device(e.device) != nullptr, fast += e.speed > 0;
    printf("data usage after %s; ports: %d connected, %d disconnected, %d anomalies, %d over, %d changed (%d on known devices, %d with a speed) after %s\n", took.c_str(), how[0], how[1], how[2], how[3], how[4], known, fast, took2.c_str());
  }
  for (const Device& d : n->devices) {
    if (d.kind != Kind::Switch || !d.online()) continue;
    std::vector<int> in;
    for (const Port& p : d.ports)
      if (p.up) in.push_back(p.idx);
    const auto [m, took] = all([&] { return past.macs(d.mac, in); });
    size_t macs = 0;
    int known = 0;
    for (const auto& [port, v] : m->ports) {
      macs += v.size();
      for (const auto& x : v) known += n->client(x.mac) || n->device(x.mac);
    }
    printf("a switch: %zu addresses (%d known) behind %zu ports after %s\n", macs, known, m->ports.size(), took.c_str());
  }
  {
    const auto [c, took] = all([&] { return past.counts(); });
    int routed = 0, others = 0;
    for (const auto& [name, k] : c->events) (routing(name) ? routed : others) += k;
    printf("the log: %zu kinds of events, %d entries and %d about policy-based routes, after %s\n", c->events.size(), others, routed, took.c_str());
    std::vector<std::pair<const char*, LogFilter>> lists(5);
    lists[0].first = "all", lists[1].first = "internet", lists[1].second.category = "INTERNET_AND_WAN", lists[2].first = "a client", lists[2].second.mac = air ? air->mac : "", lists[3].first = "high and above", lists[3].second.severity = 2, lists[4].first = "audit", lists[4].second.category = "AUDIT";
    for (auto& [name, x] : lists) {
      std::shared_ptr<const ConsoleLog> l;
      const double t = fc::nowSec();
      waitFor([&, &x = x] { return l = past.log(x, false, true), l->end || l->list.size() >= 2000 || !l->error.empty(); }, 40);
      int titled = 0, open = 0, routes = 0, disorder = 0, about = 0, automatic = 0;
      for (size_t i = 0; i < l->list.size(); i++) {
        const LogEntry& e = *l->list[i];
        titled += !e.title.empty() && !e.line().empty(), open += has(e.line(), "{"), routes += routing(e.event), disorder += i && e.t > l->list[i - 1]->t, about += n->client(e.client) || n->device(e.device), automatic += e.automatic;
      }
      printf("the log, %s: %zu after %.1f s, end %d; with a title and a text %d, names missing %d, about something known %d, automatic %d, policy-based routes %d, out of order %d %s\n", name, l->list.size(), fc::nowSec() - t, l->end, titled, open, about, automatic, routes, disorder, l->error.c_str());
    }
  }
  waitFor([&] { return live.want("leases", 5), live.want("routes", 5), n = live.net(), (n->told("leases") || n->missing.count("leases")) && (n->told("routes") || n->missing.count("routes")); }, 20);
  int until = 0, stay = 0, there = 0, over = 0, thrown = 0;
  for (const Lease& x : n->leases) until += x.until > 0, stay += x.fixed, there += x.online;
  for (const Route& r : n->routes) {
    thrown += r.drop;
    for (const auto& x : r.hops) over += n->links.count(x.out) != 0;
  }
  const Tree tree = spanningTree(*n);
  printf("%zu leases: %d online, %d that end, %d fixed; %zu routes: %d over a known network or connection, %d dropping; spanning tree: %d switches, root known %d, all the same priority %d\n", n->leases.size(), there, until, stay, n->routes.size(), over, thrown, tree.bridges, tree.root != nullptr, tree.equal);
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
  kept(live);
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
  everyday();
  aboutDevices();
  clientSettings();
  aboutItems();
  withoutSites();
  reaching();
  workedOut();
  forms();
  blockedTraffic();
  creating();
  exclusions();
  history();
  records();
  ways();
  histories();
  hidingThePast();
  keepingUp();
  DeleteFileW((dir + L"\\log.txt").c_str()), RemoveDirectoryW(dir.c_str());
  printf("%d checks passed, %d failed\n", g_passed, g_failed);
  for (int i = 1; i + 1 < argc; i++)
    if (!strcmp(argv[i], "--env")) return real(argv[i + 1]) + g_failed;
  return g_failed != 0;
}
