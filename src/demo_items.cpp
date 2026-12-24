#include "demo_items.h"

#include "rules.h"
#include "send.h"

namespace net {

using fc::Json;
using fc::JsonOut;
using sending::copy;

const std::vector<std::string> kTopics = {"FAMILY", "ADVERTISEMENT", "ADULT", "ALCOHOL", "ANONYMIZERS", "ARTIFICIAL_INTELLIGENCE", "AUDIO_STREAMING", "BOTNETS", "CHAT", "CRYPTOCURRENCY", "CRYPTOMINING", "DATING_AND_RELATIONSHIPS", "DRUGS", "ECOMMERCE",
                                          "FILE_SHARING", "FORUMS", "GAMBLING", "GAMING", "HACKING", "HATE_SPEECH_AND_EXTREMISM", "MALWARE", "NEWLY_REGISTERED_DOMAINS", "NEWS_AND_MEDIA", "PARKED_DOMAINS", "PEER_TO_PEER", "PHISHING", "SHOPPING", "SOCIAL_NETWORKS",
                                          "SPYWARE", "VIDEO_STREAMING", "VIOLENCE", "WEAPONS"};

std::string merged(Json was, Json with) {
  JsonOut o;
  o.obj();
  for (Json c : was) copy(o, c.key(), with[c.key()] ? with[c.key()] : c);
  for (Json c : with)
    if (!was[c.key()]) copy(o, c.key(), c);
  return o.end().take();
}

namespace {
bool oneOf(std::string_view s, std::initializer_list<std::string_view> all) { return std::find(all.begin(), all.end(), s) != all.end(); }
bool isIp(const std::string& s, bool six) {
  Exclusion e;
  return targeted(s, e) && e.mode == "ip" && (e.value.find(':') != std::string::npos) == six;
}

// Each says what is wrong with an object, or nothing.
std::string forward(Json f) {
  const auto out = portsIn(f["dst_port"].view()), in = portsIn(f["fwd_port"].view());
  const std::string from = f["src"].str();
  Exclusion e;
  const bool lists = !out.empty() && !in.empty() && out.size() <= 15 && in.size() <= 15, limited = f["src_limiting_enabled"].flag();
  if (f["name"].view().empty() || !f["enabled"] || !lists || !isIp(f["fwd"].str(), false)) return "api.err.InvalidPayload";
  if (!oneOf(f["proto"].view(), {"tcp", "udp", "tcp_udp"}) || !oneOf(f["pfwd_interface"].view(), {"wan", "wan2", "both", "all"})) return "api.err.InvalidPayload";
  return limited && f["src_limiting_type"].view() == "ip" && !targeted(from[0] == '!' ? from.substr(1) : from, e) ? "api.err.InvalidPayload" : "";
}
std::string limit(Json g) {
  auto fits = [](Json rate) { return rate.isNum() && (rate.i() == -1 || (rate.i() >= 2 && rate.i() <= 100000)); };
  return g["name"].view().empty() || g["name"].view().size() > 128 || !fits(g["qos_rate_max_down"]) || !fits(g["qos_rate_max_up"]) ? "api.err.InvalidPayload" : "";
}
std::string route(Json r) {
  const bool whole = r["_id"].isStr() && r["enabled"] && r["description"].isStr() && !r["network_id"].view().empty() && r["target_devices"].size() && r["kill_switch_enabled"];
  return whole && oneOf(r["matching_target"].view(), {"INTERNET", "DOMAIN", "IP", "REGION"}) ? "" : "The route is incomplete";
}
std::string filter(Json f) {
  for (const char* list : {"categories", "network_ids", "client_macs", "allow_list", "block_list"})
    if (!f[list].isArr()) return std::string(list) + " is required";
  if (f["name"].view().empty() || !f["enabled"]) return "name and enabled are required";
  if (!f["categories"].size()) return "categories must not be empty";
  for (Json c : f["categories"])
    if (std::find(kTopics.begin(), kTopics.end(), c.view()) == kTopics.end()) return "Unknown category";
  if (!f["network_ids"].size() == !f["client_macs"].size()) return "Either network_ids or client_macs is required";
  return oneOf(f["schedule"]["mode"].view(), {"ALWAYS", "EVERY_DAY", "EVERY_WEEK", "CUSTOM", "ONE_TIME_ONLY"}) ? "" : "schedule is required";
}
std::string geo(Json s) {
  const Json f = s["ip_filtering"];
  if (!f["enabled"] || !oneOf(f["action"].view(), {"block", "allow"}) || !oneOf(f["traffic_direction"].view(), {"both", "ingress", "egress"}) || !f["countries"].isStr()) return "api.err.InvalidPayload";
  const std::vector<std::string> codes = fc::split(f["countries"].view(), ',');
  const bool fit = f["countries"].view().empty() || std::all_of(codes.begin(), codes.end(), [](const std::string& c) { return c.size() == 2 && isupper(static_cast<unsigned char>(c[0])) && isupper(static_cast<unsigned char>(c[1])); });
  return fit && codes.size() <= 150 ? "" : "api.err.InvalidPayload";
}
std::string record(Json r) {
  static const struct {
    const char* type;
    std::vector<std::string_view> keys;  // the value first
  } kinds[] = {{"A_RECORD", {"ipv4Address", "ttlSeconds"}}, {"AAAA_RECORD", {"ipv6Address", "ttlSeconds"}}, {"CNAME_RECORD", {"targetDomain", "ttlSeconds"}}, {"MX_RECORD", {"mailServerDomain", "priority"}},
               {"TXT_RECORD", {"text"}}, {"SRV_RECORD", {"serverDomain", "service", "protocol", "port", "priority", "weight"}}, {"FORWARD_DOMAIN", {"ipAddress"}}};
  const auto* kind = std::find_if(std::begin(kinds), std::end(kinds), [&](const auto& k) { return r["type"].view() == k.type; });
  if (kind == std::end(kinds)) return "Unknown record type";
  for (Json c : r)
    if (!oneOf(c.key(), {"type", "enabled", "domain"}) && std::find(kind->keys.begin(), kind->keys.end(), c.key()) == kind->keys.end()) return "Unknown property '" + std::string(c.key()) + "'";
  for (std::string_view k : kind->keys)
    if (!r[k]) return "Property '" + std::string(k) + "' is required";
  const std::string name = r["domain"].str(), value = r[kind->keys[0]].str();
  const char what = kind->type[0] == 'A' && kind->type[1] == 'A' ? '6' : kind->type[0];  // A, 6 for AAAA, C, M, T, S, F
  if (!r["enabled"] || name.empty() || name.size() > 127 || value.empty() || value.size() > (what == 'T' ? 1024u : 127u)) return "Property 'domain' is invalid";
  if (name.find('*') != std::string::npos && what != 'A' && what != '6') return "Wildcards are not allowed for this record type";
  if ((what == 'A' && !isIp(value, false)) || (what == '6' && !isIp(value, true)) || (what == 'F' && !isIp(value, false) && !isIp(value, true))) return "Property '" + std::string(kind->keys[0]) + "' is invalid";
  if (what == 'S' && (r["service"].view()[0] != '_' || r["protocol"].view()[0] != '_')) return "Property 'service' is invalid";
  const int ttl = r["ttlSeconds"].i();
  return ttl < 0 || ttl > (what == 'C' ? 604800 : 86400) ? "Property 'ttlSeconds' is invalid" : "";
}

/** One kind of list, and how the console deals with it. */
struct List {
  const char *at, *add, *ids;          // where it is, where a new one goes if that is allowed, and how their ids begin
  enum { Old, New, Official } api;     // they have different answers
  bool merges;                         // a change can have only what is to be different. The others take an object as a whole
  std::string (*wrong)(Json);
};
const List kLists[] = {{"rest/portforward", "rest/portforward", "pf", List::Old, true, forward},
                       {"rest/usergroup", "rest/usergroup", "ug", List::Old, true, limit},
                       {"trafficroutes", nullptr, "tr", List::New, false, route},
                       {"content-filtering", "content-filtering/create", "cf", List::New, false, filter},
                       {"dns/policies", "dns/policies", "dns", List::Official, false, record}};
}  // namespace

const Stored::Rows& Stored::rows(const std::string& list) const {
  static const Rows none;
  const auto it = lists_.find(list);
  return it == lists_.end() ? none : it->second;
}

int Stored::take(fc::HttpsWriter::Method m, const std::string& path, Json b, std::string& say) {
  using W = fc::HttpsWriter;
  int api = List::Old;
  auto refuse = [&](int status, const std::string& why) {
    JsonOut o;
    if (api == List::Old) o.obj().obj("meta").s("rc", "error").s("msg", why).end().arr("data").end().end();
    else if (api == List::New) o.obj().s("code", "api.err.Invalid").s("message", why).n("errorCode", status).end();
    else o.obj().n("statusCode", status).s("statusName", status == 404 ? "NOT_FOUND" : "BAD_REQUEST").s("code", "api.request.invalid").s("message", why).end();
    say = o.take();
    return status;
  };
  auto accept = [&](const std::string& text, int status = 200) {
    say = api == List::Old ? JsonOut().obj().obj("meta").s("rc", "ok").end().arr("data").raw({}, text).end().end().take() : text;
    return status;
  };
  if (path == "set/setting/usg_geo") {
    Rows& r = lists_["get/setting/usg_geo"];
    if (m != W::Put || r.empty()) return 404;
    if (const std::string no = geo(b); !no.empty()) return refuse(400, no);
    r[0].text = merged(fc::JsonDoc(r[0].text).root(), b);
    return accept(r[0].text);
  }
  for (const List& l : kLists) {
    if (!fc::startsWith(path, l.at)) continue;
    api = l.api;
    Rows& r = lists_[l.at];
    const char* const key = l.api == List::Official ? "id" : "_id";
    auto kept = [&](Json what, const std::string& id) {
      JsonOut o;
      o.obj().s(key, id);
      for (Json c : what)
        if (c.key() != key) copy(o, c.key(), c);
      if (l.api == List::Official) o.obj("metadata").s("origin", "USER_DEFINED").end();
      return o.end().take();
    };
    if (m == W::Post) {
      if (!l.add || path != l.add) return 404;
      if (b[key]) return refuse(400, l.api == List::Official ? "Unknown property 'id'" : "api.err.InvalidPayload");
      if (const std::string no = l.wrong(b); !no.empty()) return refuse(400, no);
      Row row{std::string(l.ids) + "-own-" + std::to_string(++made_[l.at]), ""};
      r.push_back({row.id, kept(b, row.id)});
      return accept(r.back().text, l.api == List::Official ? 201 : 200);
    }
    const std::string id = path.size() > strlen(l.at) + 1 ? path.substr(strlen(l.at) + 1) : "";
    const auto it = std::find_if(r.begin(), r.end(), [&](const Row& x) { return x.id == id; });
    if (it == r.end()) return l.api == List::Old ? refuse(400, "api.err.IdInvalid") : refuse(404, "Not found");
    const fc::JsonDoc was(it->text);
    if (m == W::Delete) {
      if (was.root()["attr_no_delete"].flag()) return refuse(400, "api.err.ObjectReferredBy");
      r.erase(it);
      say = api == List::Old ? R"({"meta":{"rc":"ok"},"data":[]})" : "";
      return 200;
    }
    if (m != W::Put) return 404;
    std::string next = l.merges ? merged(was.root(), b) : "";
    if (!l.merges) {
      const std::string no = l.wrong(b);  // before the id is put in, which the official API doesn't take
      if (!no.empty()) return refuse(400, no);
      next = kept(b, id);
    } else if (const std::string no = l.wrong(fc::JsonDoc(next).root()); !no.empty()) {
      return refuse(400, no);
    }
    it->text = next;
    return accept(it->text);
  }
  return 0;
}

}  // namespace net
