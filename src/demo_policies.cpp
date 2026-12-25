#include "demo_policies.h"

#include "change.h"
#include "rules.h"

namespace net {

using fc::Json;
using fc::JsonOut;

const std::vector<std::string> kHouseNets = {"net-home", "net-things", "net-cams", "net-guests"};

namespace {
const char* const kDays[] = {"MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY", "SUNDAY"};
std::string clock(int minutes) { return fc::fmt("%02d:%02d", minutes / 60, minutes % 60); }

/** What one end can be about, in both languages. */
struct Kind {
  const char *what, *list;            // in the console's own interface
  const char *type, *filter, *items;  // in the official API
  bool from, to;                      // at which end
};
const Kind kKinds[] = {{"CLIENT", "client_macs", "MAC_ADDRESS", "macAddressFilter", "macAddresses", true, false},
                       {"MAC", "macs", "MAC_ADDRESS", "macAddressFilter", "macAddresses", true, false},
                       {"IP", "ips", "IP_ADDRESS", "ipAddressFilter", "items", true, true},
                       {"NETWORK", "network_ids", "NETWORK", "networkFilter", "networkIds", true, true},
                       {"WEB", "web_domains", "DOMAIN", "domainFilter", "domains", false, true},
                       {"APP", "app_ids", "APPLICATION", "applicationFilter", "applicationIds", false, true},
                       {"APP_CATEGORY", "app_category_ids", "APPLICATION_CATEGORY", "applicationCategoryFilter", "applicationCategoryIds", false, true},
                       {"REGION", "regions", "REGION", "regionFilter", "regions", true, true}};
const Kind* kindOf(const std::string& what) {
  const auto* k = std::find_if(std::begin(kKinds), std::end(kKinds), [&](const Kind& x) { return what == x.what; });
  return k == std::end(kKinds) ? nullptr : k;
}
bool numbers(const std::string& what) { return what == "APP" || what == "APP_CATEGORY"; }

void endRow(JsonOut& j, const char* key, const HousePolicy::End& e) {
  const bool elsewhere = e.what == "LIST";
  j.obj(key).s("zone_id", fc::fmt("zone-%d", e.zone)).s("matching_target", elsewhere ? "IP" : e.what).s("matching_target_type", elsewhere ? "OBJECT" : e.what == "ANY" ? "ANY" : "SPECIFIC");
  if (const Kind* k = kindOf(e.what)) {
    j.arr(k->list);
    for (const std::string& v : e.values) numbers(e.what) ? j.raw({}, v) : j.s({}, v);
    j.end();
  }
  if (e.what == "IP") j.b("match_opposite_ips", e.other);
  if (e.what == "NETWORK") j.b("match_opposite_networks", e.other);
  if (!e.mac.empty()) j.b("match_mac", true).s("mac", e.mac);
  j.s("port_matching_type", e.ports.empty() ? "ANY" : "SPECIFIC").b("match_opposite_ports", e.otherPorts);
  if (!e.ports.empty()) j.s("port", e.ports);
  j.end();
}

/** The official API keeps no order in its lists, and seldom gives them back the way they came. */
template <typename T>
std::vector<T> shuffled(std::vector<T> v) {
  std::reverse(v.begin(), v.end());
  return v;
}
void officialEnd(JsonOut& j, const char* key, const HousePolicy::End& e) {
  j.obj(key).s("zoneId", fc::fmt("zone-ext-%d", e.zone));
  const Kind* k = kindOf(e.what);
  if (!k && e.what != "LIST" && e.ports.empty()) return void(j.end());
  j.obj("trafficFilter").s("type", k ? k->type : e.what == "LIST" ? "IP_ADDRESS" : "PORT");
  if (e.what == "LIST") j.obj("ipAddressFilter").s("type", "TRAFFIC_MATCHING_LIST").b("matchOpposite", e.other).s("trafficMatchingListId", "list-ext-1").end();
  if (k) {
    j.obj(k->filter);
    if (e.what == "IP") j.s("type", "IP_ADDRESSES");
    if (e.what == "WEB") j.s("type", "DOMAINS");
    if (e.what == "IP" || e.what == "NETWORK") j.b("matchOpposite", e.other);
    j.arr(k->items);
    for (const std::string& v : shuffled(e.values)) {
      if (e.what == "IP") {
        if (const size_t dash = v.find('-'); dash != std::string::npos) j.obj().s("type", "IP_ADDRESS_RANGE").s("start", v.substr(0, dash)).s("stop", v.substr(dash + 1)).end();
        else j.obj().s("type", v.find('/') == std::string::npos ? "IP_ADDRESS" : "SUBNET").s("value", v).end();
      } else if (e.what == "NETWORK") {
        j.s({}, fc::fmt("net-ext-%d", static_cast<int>(std::find(kHouseNets.begin(), kHouseNets.end(), v) - kHouseNets.begin())));
      } else {
        numbers(e.what) ? j.raw({}, v) : j.s({}, v);
      }
    }
    j.end().end();
  }
  if (!e.mac.empty()) j.s("macAddressFilter", e.mac);
  if (!e.ports.empty()) {
    j.obj("portFilter").s("type", "PORTS").b("matchOpposite", e.otherPorts).arr("items");
    for (const auto& [from, to] : shuffled(portsIn(e.ports))) {
      if (from == to) j.obj().s("type", "PORT_NUMBER").n("value", from).end();
      else j.obj().s("type", "PORT_NUMBER_RANGE").n("start", from).n("stop", to).end();
    }
    j.end().end();
  }
  j.end().end();
}

/** The official API takes nothing it doesn't know. */
std::string unknown(Json o, std::initializer_list<std::string_view> known) {
  for (Json c : o)
    if (std::find(known.begin(), known.end(), c.key()) == known.end()) return "Unknown property '" + std::string(c.key()) + "'";
  return "";
}
std::string missing(Json o, std::initializer_list<const char*> all) {
  for (const char* k : all)
    if (!o[k]) return "Property '" + std::string(k) + "' is required";
  return "";
}

std::string endFrom(Json b, bool source, HousePolicy::End& e) {
  if (const std::string no = unknown(b, {"zoneId", "trafficFilter"}); !no.empty()) return no;
  const std::string zone = b["zoneId"].str();
  if (!fc::startsWith(zone, "zone-ext-") || (e.zone = atoi(zone.c_str() + 9)) > 5) return "Unknown zone";
  const Json f = b["trafficFilter"];
  if (!f) return "";
  if (const std::string no = unknown(f, {"type", "macAddressFilter", "ipAddressFilter", "networkFilter", "domainFilter", "applicationFilter", "applicationCategoryFilter", "regionFilter", "portFilter"}); !no.empty()) return no;
  const std::string type = f["type"].str();
  const Json ports = f["portFilter"];
  if (type == "PORT") {
    if (!ports) return "The filter is empty";
  } else {
    const auto* k = std::find_if(std::begin(kKinds), std::end(kKinds), [&](const Kind& x) { return type == x.type && std::string_view(x.what) != "CLIENT"; });
    if (k == std::end(kKinds)) return "Unknown traffic filter";
    if (source ? !k->from : !k->to) return std::string("A ") + (source ? "source" : "destination") + " can't have the filter " + type;
    e.what = k->what;
    const Json in = f[k->filter];
    const bool opposite = e.what == "IP" || e.what == "NETWORK", list = e.what == "IP" && in["type"].view() == "TRAFFIC_MATCHING_LIST";
    if (const std::string no = missing(in, {list ? "trafficMatchingListId" : k->items}); !no.empty()) return no;
    if (static_cast<bool>(in["matchOpposite"]) != opposite) return opposite ? "Property 'matchOpposite' is required" : "Unknown property 'matchOpposite'";
    if (e.what == "IP" && !list && in["type"].view() != "IP_ADDRESSES") return "Property 'type' is required";
    if (e.what == "WEB" && in["type"].view() != "DOMAINS") return "Property 'type' is required";
    e.other = in["matchOpposite"].flag();
    if (list) e.what = "LIST";
    for (Json x : in[k->items]) {
      std::string v = x.isObj() ? x["value"].str() : x.str();
      Exclusion a;
      uint32_t first, last;
      if (e.what == "NETWORK") {
        const size_t at = fc::startsWith(v, "net-ext-") ? static_cast<size_t>(atoi(v.c_str() + 8)) : kHouseNets.size();
        if (at >= kHouseNets.size()) return "Unknown network";
        if (!e.zone) return "Networks can't be selected for this zone";
        v = kHouseNets[at];
      } else if (e.what == "IP" && x["type"].view() == "IP_ADDRESS_RANGE") {
        v = x["start"].str() + "-" + x["stop"].str();
        if (!ipv4(x["start"].str(), first) || !ipv4(x["stop"].str(), last) || first >= last) return "Invalid range";
      } else if (e.what == "IP") {
        if (!targeted(v, a) || (a.mode == "ip") != (x["type"].view() == "IP_ADDRESS")) return "Invalid IP address";
      } else if (numbers(e.what) ? !x.isNum() : !x.isStr() || v.empty()) {
        return "Invalid value";
      }
      e.values.push_back(v);
    }
    if (e.values.empty() && !list) return "The filter is empty";
    if (const Json mac = f["macAddressFilter"]; mac && e.what != "MAC") {
      if (!source || !mac.isStr() || !opposite) return "Unknown property 'macAddressFilter'";
      e.mac = mac.str();
    }
  }
  if (!ports) return "";
  if (const std::string no = missing(ports, {"type", "matchOpposite", "items"}); !no.empty()) return no;
  if (ports["type"].view() != "PORTS") return "Unknown port filter";
  std::vector<std::string> list;
  for (Json x : ports["items"]) {
    const bool range = x["type"].view() == "PORT_NUMBER_RANGE";
    const int from = x[range ? "start" : "value"].i(), to = range ? x["stop"].i() : from;
    if (from < 1 || to > 65535 || (range ? from >= to : x["type"].view() != "PORT_NUMBER")) return "Invalid port";
    list.push_back(std::to_string(from) + (range ? "-" + std::to_string(to) : ""));
  }
  if (list.empty()) return "The filter is empty";
  e.ports = fc::join(list, ","), e.otherPorts = ports["matchOpposite"].flag();
  return "";
}

std::string scheduleFrom(Json s, Hours& h) {
  if (!s) return "";
  if (const std::string no = unknown(s, {"mode", "timeFilter", "repeatOnDays"}); !no.empty()) return no;
  const Json time = s["timeFilter"];
  const bool daily = s["mode"].view() == "EVERY_DAY";
  if (!daily && s["mode"].view() != "EVERY_WEEK") return "Unknown schedule";
  if (daily && !time) return "Property 'timeFilter' is required";
  if (daily == static_cast<bool>(s["repeatOnDays"])) return daily ? "Unknown property 'repeatOnDays'" : "Property 'repeatOnDays' is required";
  if (time) {
    h.from = minutesOf(time["startTime"].str()), h.until = minutesOf(time["stopTime"].str());
    if (h.from < 0 || h.until < 0 || h.from == h.until) return "Invalid time";
  }
  if (daily) return "";
  h.days = 0;
  for (Json d : s["repeatOnDays"]) {
    const auto* day = std::find(std::begin(kDays), std::end(kDays), d.view());
    if (day == std::end(kDays)) return "Invalid day";
    h.days |= static_cast<uint8_t>(1 << (day - kDays));
  }
  return h.days ? "" : "Property 'repeatOnDays' must not be empty";
}
}  // namespace

void policyRow(JsonOut& j, const HousePolicy& p, double now) {
  static const char* const days[] = {"mon", "tue", "wed", "thu", "fri", "sat", "sun"};
  j.obj().s("_id", p.id);
  if (!p.parent.empty()) j.s("origin_type", "custom_firewall_rule");
  j.s("origin_id", p.parent.empty() ? "o-" + p.id : p.parent).s("name", p.name).s("action", p.action).s("protocol", p.proto).b("match_opposite_protocol", p.otherProto).s("ip_version", p.ip);
  j.b("enabled", p.on).b("predefined", p.builtin).n("index", p.index).s("connection_state_type", p.states);
  if (p.states == "CUSTOM") j.arr("connection_states").s({}, "NEW").s({}, "INVALID").end();
  j.b("create_allow_respond", p.answers).b("logging", p.log).b("report_flow", p.reports).b("report_flow_supported", p.states != "RESPOND_ONLY");
  if (!p.note.empty()) j.s("description", p.note);
  const Hours& h = p.hours;
  j.obj("schedule").s("mode", h.always() ? "ALWAYS" : h.days == 127 ? "EVERY_DAY" : "EVERY_WEEK");
  if (h.days != 127) {
    j.arr("repeat_on_days");
    for (int i = 0; i < 7; i++)
      if (h.days >> i & 1) j.s({}, days[i]);
    j.end().b("time_all_day", h.from == h.until);
  }
  if (h.from != h.until) j.s("time_range_start", clock(h.from)).s("time_range_end", clock(h.until));
  j.end();
  endRow(j, "source", p.from), endRow(j, "destination", p.to);
  if (p.since) j.n("hits", std::floor((now - p.since) / 9)).n("last_hit", now * 1000);
  else if (!p.builtin) j.n("hits", p.hits).n("last_hit", (now - 40 - p.hits % 900) * 1000);
  else if (p.hits) j.n("hits", p.hits).n("last_hit", (now - 2000 - p.hits) * 1000);
  j.end();
}

static bool numbered(const std::string& proto) { return !proto.empty() && proto.find_first_not_of("0123456789") == std::string::npos; }
void officialPolicy(JsonOut& j, const HousePolicy& p) {
  j.obj().s("id", "of-" + p.id).b("enabled", p.on).s("name", p.name);
  if (!p.note.empty()) j.s("description", p.note);
  j.n("index", p.index).obj("action").s("type", p.action);
  if (p.action == "ALLOW") j.b("allowReturnTraffic", p.answers);
  j.end();
  officialEnd(j, "source", p.from), officialEnd(j, "destination", p.to);
  j.obj("ipProtocolScope").s("ipVersion", p.ip == "BOTH" ? "IPV4_AND_IPV6" : p.ip);
  if (p.proto == "tcp_udp") j.obj("protocolFilter").s("type", "PRESET").obj("preset").s("name", "TCP_UDP").end().end();
  else if (numbered(p.proto)) j.obj("protocolFilter").s("type", "PROTOCOL_NUMBER").n("protocolNumber", atoi(p.proto.c_str())).b("matchOpposite", p.otherProto).end();
  else if (p.proto != "all") j.obj("protocolFilter").s("type", "NAMED_PROTOCOL").obj("protocol").s("name", fc::upper(p.proto)).end().b("matchOpposite", p.otherProto).end();
  j.end();
  if (p.states != "ALL") {
    j.arr("connectionStateFilter");
    for (const char* s : {p.states == "CUSTOM" ? "INVALID" : "RELATED", p.states == "CUSTOM" ? "NEW" : "ESTABLISHED"}) j.s({}, s);
    j.end();
  }
  j.b("loggingEnabled", p.log).b("reportFlowEnabled", p.reports);
  if (const Hours& h = p.hours; !h.always()) {
    j.obj("schedule").s("mode", h.days == 127 ? "EVERY_DAY" : "EVERY_WEEK");
    if (h.days != 127) {
      j.arr("repeatOnDays");
      for (int i = 0; i < 7; i++)
        if (h.days >> i & 1) j.s({}, kDays[i]);
      j.end();
    }
    if (h.from != h.until) j.obj("timeFilter").s("startTime", clock(h.from)).s("stopTime", clock(h.until)).end();
    j.end();
  }
  j.obj("metadata").s("origin", !p.parent.empty() ? "DERIVED" : p.builtin ? "SYSTEM_DEFINED" : "USER_DEFINED").b("configurable", true).end().end();
}

std::string policyFrom(Json b, HousePolicy& p) {
  std::string no = unknown(b, {"enabled", "name", "description", "action", "source", "destination", "ipProtocolScope", "connectionStateFilter", "ipsecFilter", "loggingEnabled", "reportFlowEnabled", "schedule"});
  if (no.empty()) no = missing(b, {"enabled", "name", "action", "source", "destination", "ipProtocolScope", "loggingEnabled"});
  if (!no.empty()) return no;
  p.name = b["name"].str(), p.note = b["description"].str(), p.on = b["enabled"].flag(), p.log = b["loggingEnabled"].flag(), p.reports = b["reportFlowEnabled"].flag();
  if (fc::trim(p.name).empty() || fc::lengthOf(p.name) > 128) return "Property 'name' is invalid";
  p.action = b["action"]["type"].str(), p.answers = b["action"]["allowReturnTraffic"].flag();
  if ((p.action != "ALLOW" && p.action != "BLOCK" && p.action != "REJECT") || (p.action == "ALLOW") != static_cast<bool>(b["action"]["allowReturnTraffic"])) return "Property 'action' is invalid";
  if (no = endFrom(b["source"], true, p.from); no.empty()) no = endFrom(b["destination"], false, p.to);
  if (!no.empty()) return no;
  if (p.answers && (!p.from.zone || !p.to.zone)) return "Return traffic can't be allowed between these zones";

  const Json scope = b["ipProtocolScope"], proto = scope["protocolFilter"];
  const std::string version = scope["ipVersion"].str(), type = proto["type"].str();
  if (version != "IPV4" && version != "IPV6" && version != "IPV4_AND_IPV6") return "Property 'ipVersion' is invalid";
  p.ip = version.size() == 4 ? version : "BOTH", p.proto = "all";
  if (type == "PRESET") p.proto = fc::lower(proto["preset"]["name"].view());
  else if (type == "NAMED_PROTOCOL") p.proto = proto["matchOpposite"] ? fc::lower(proto["protocol"]["name"].view()) : "", p.otherProto = proto["matchOpposite"].flag();
  else if (type == "PROTOCOL_NUMBER") p.proto = proto["matchOpposite"] && proto["protocolNumber"].isNum() ? std::to_string(proto["protocolNumber"].i()) : "", p.otherProto = proto["matchOpposite"].flag();
  else if (proto) return "Property 'protocolFilter' is invalid";
  if (p.proto.empty() || (numbered(p.proto) && atoi(p.proto.c_str()) > 255) || (type == "PRESET") != (p.proto == "tcp_udp") || (p.proto == "icmp" && p.ip != "IPV4") || (p.proto == "icmpv6" && p.ip != "IPV6")) return "Property 'protocolFilter' is invalid";
  if ((!p.from.ports.empty() || !p.to.ports.empty()) && p.proto != "tcp" && p.proto != "udp" && p.proto != "tcp_udp") return "Ports need the protocol TCP or UDP";
  if (const Json states = b["connectionStateFilter"]) {
    std::vector<std::string> v = states.strings();
    std::sort(v.begin(), v.end());
    if (v != std::vector<std::string>{"INVALID", "NEW"}) return "Property 'connectionStateFilter' is invalid";
    p.states = "CUSTOM";
  }
  return scheduleFrom(b["schedule"], p.hours);
}

}  // namespace net
