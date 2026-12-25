// Stand-ins for everything that tells whose network this is, for pictures that others may see (--mask). Every answer
// is rewritten before anything reads it: names become other words of about the same length, hardware addresses and
// public addresses become made-up ones. The same thing gets the same stand-in everywhere, until the app is closed.
#include <random>
#include <unordered_set>

#include "live.h"

namespace net {

namespace {
bool hexDigit(char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }
bool digit(char c) { return c >= '0' && c <= '9'; }
/** The length of a hardware address at `p`, or 0. */
size_t macAt(std::string_view s, size_t p) {
  if (p + 17 > s.size() || (p && (hexDigit(s[p - 1]) || s[p - 1] == ':'))) return 0;
  for (size_t i = 0; i < 17; i++)
    if (i % 3 == 2 ? s[p + i] != ':' && s[p + i] != '-' : !hexDigit(s[p + i])) return 0;
  return p + 17 < s.size() && (hexDigit(s[p + 17]) || s[p + 17] == ':') ? 0 : 17;
}
size_t ip4At(std::string_view s, size_t p, int (&o)[4]) {
  if (p && (digit(s[p - 1]) || s[p - 1] == '.')) return 0;
  size_t i = p;
  for (int k = 0; k < 4; k++) {
    if (k && (i >= s.size() || s[i++] != '.')) return 0;
    const size_t from = i;
    for (o[k] = 0; i < s.size() && digit(s[i]) && i - from < 3; i++) o[k] = o[k] * 10 + s[i] - '0';
    if (i == from || o[k] > 255) return 0;
  }
  return i < s.size() && (digit(s[i]) || (s[i] == '.' && i + 1 < s.size() && digit(s[i + 1]))) ? 0 : i - p;
}
bool looksLikeIp6(std::string_view s) {
  int colons = 0;
  for (char c : s) {
    if (c == ':') colons++;
    else if (!hexDigit(c) && c != '/' && c != '.' && c != '%') return false;
  }
  return colons >= 2;
}
/** Fields that could hold a key or a password. Nothing here reads them, and nothing passes them on. */
bool secret(std::string_view key) {
  if (fc::startsWith(key, "x_")) return true;
  for (const char* s : {"token", "password", "passphrase", "secret"})
    if (key.find(s) != std::string_view::npos) return true;
  return false;
}
/** The parts of a log entry that are figures and fixed words, though they come as names. */
bool plain(std::string_view parameter) {
  static const std::unordered_set<std::string_view> known = {"CHANNEL", "PREVIOUS_CHANNEL", "CHANNEL_WIDTH", "PREVIOUS_CHANNEL_WIDTH", "RADIO_BAND", "PREVIOUS_RADIO_BAND", "SIGNAL_STRENGTH", "PREVIOUS_SIGNAL_STRENGTH", "AVG_UTILIZATION", "AVG_INTERFERENCE", "WIFI_STATS", "DURATION", "DATA_UP", "DATA_DOWN", "CONNECTION_SPEED", "COUNT", "PLATFORM", "VERSION", "PREVIOUS_VERSION", "WAN_ID", "FAILOVER_WAN_ID"};
  return known.count(parameter) != 0;
}
/** "192.168.4.0/24" and nothing else. */
bool onlyAddress(std::string_view v) {
  int o[4];
  size_t n = v.empty() || !digit(v[0]) ? 0 : ip4At(v, 0, o);
  if (!n) return v == "::/0";
  if (n < v.size() && v[n] == '/')
    for (n++; n < v.size() && digit(v[n]);) n++;
  return n == v.size();
}
/** Names that say nothing about anybody: they come with the equipment. */
bool generic(std::string_view v) {
  static const std::unordered_set<std::string_view> known = {"", "Default", "Internal", "External", "Gateway", "Vpn", "Hotspot", "Dmz", "WAN", "WAN2", "LAN", "wan", "wan2", "lan", "CPU", "Local", "PHY"};
  if (known.count(v)) return true;
  for (const char* s : {"Port ", "SFP", "Internet"})
    if (v.substr(0, strlen(s)) == s && v.size() < 12) return true;
  size_t i = 0;  // eth4, wifi0, ra1
  while (i < v.size() && v[i] >= 'a' && v[i] <= 'z') i++;
  return i > 1 && i < 6 && i < v.size() && v.size() - i < 3 && digit(v[i]) && digit(v.back());
}

class Masked : public Source {
 public:
  explicit Masked(std::unique_ptr<Source> inner) : inner_(std::move(inner)) {
    std::random_device r;
    seed_ = (static_cast<uint64_t>(r()) << 32) | r();
    third_ = 1 + static_cast<int>(seed_ % 62);
  }
  void cancel() override { inner_->cancel(); }

  fc::HttpReply get(const std::string& path, int ms) override {
    return rewritten(inner_->get(unmasked(path), ms), path.find("/models") != std::string::npos || path.find("/dpi/") != std::string::npos || path.find("/fingerprint_devices/") != std::string::npos ? Same : Change);
  }
  fc::HttpReply ask(const std::string& path, const std::string& body, int ms) override { return rewritten(inner_->ask(path, unmasked(body), ms), path.ends_with("system-log/count") ? Same : Change); }  // kinds of events, and how many
  /** The names in it would be the stand-ins, so nothing goes through. */
  fc::HttpReply send(fc::HttpsWriter::Method, const std::string&, const std::string&) override {
    fc::HttpReply no;
    no.error = "Changes aren't available while names are hidden";
    return no;
  }

 private:
  enum Mode { Change, Same, Rule };  // Rule: a policy, whose name may end in one of the owner's words
  /** With the real hardware and private addresses and countries in place of the stand-ins. */
  std::string unmasked(std::string real) {
    std::lock_guard<std::mutex> lk(mu_);
    for (size_t p = 0; p < real.size(); p++)
      if (macAt(real, p) || (p > 2 && real.compare(p - 3, 3, "%27") == 0 && macAt(std::string_view(real).substr(p), 0)))  // the 7 of a quotation mark isn't part of it
        if (auto it = realMac_.find(real.substr(p, 17)); it != realMac_.end()) real.replace(p, 17, it->second);
    if (const size_t p = real.find("_region\":[\""); p != std::string::npos)
      for (auto& [is, stand] : region_)
        if (real.compare(p + 11, stand.size(), stand) == 0) {
          real.replace(p + 11, stand.size(), is);
          break;
        }
    return real;
  }
  fc::HttpReply rewritten(fc::HttpReply r, Mode mode) {
    r.from.clear(), r.to.clear();  // real addresses
    if (!r.ok()) {
      r.body.clear();
      return r;
    }
    fc::JsonDoc d(std::move(r.body));
    if (!d.ok()) {
      r.body = "?";
      return r;
    }
    fc::JsonOut out;
    std::lock_guard<std::mutex> lk(mu_);
    write(out, {}, d.root(), mode);
    r.body = out.text();
    return r;
  }
  void write(fc::JsonOut& o, std::string_view key, fc::Json v, Mode mode) {
    if (v.isObj()) {
      // What came with the gateway is called the same everywhere, and so are the signatures and lists of intrusion prevention.
      const bool threat = (mode == Rule && v["type"].view() == "INTRUSION_PREVENTION") || v["policy_type"].view() == "INTRUSION_PREVENTION";
      const Mode inside = threat ? Same : mode != Change ? mode : v["predefined"].flag() ? Rule : !v["zone_key"].view().empty() || key == "temperatures" ? Same : Change;
      const bool end = key == "source" || key == "destination";  // of a flow: its id can be the domain
      const bool entry = !v["message_raw"].view().empty();  // of the console's log: the same with the names left out, which come after it
      o.obj(key);
      if (key == "parameters") {
        for (fc::Json c : v) {
          const std::string_view n = c["name"].view();
          if (!plain(c.key()) && !(c.key() == "PORT" && n.size() < 4 && std::all_of(n.begin(), n.end(), digit))) {
            write(o, c.key(), c, Change);
            continue;
          }
          o.obj(c.key());
          for (fc::Json x : c) write(o, x.key(), x, x.key() == "name" ? Same : Change);  // next to a speed is the address of whom it is about
          o.end();
        }
        return void(o.end());
      }
      for (fc::Json c : v)
        if (!secret(c.key()) && !(end && c.key() == "id") && !(entry && (c.key() == "title" || c.key() == "message"))) write(o, key.find("_by_region") != std::string_view::npos ? region(c.key()) : addresses(c.key()), c, !c.isObj() && !c.isArr() ? inside : mode == Same ? Same : Change);
      o.end();
    } else if (v.isArr()) {
      o.arr(key);
      for (fc::Json c : v) {
        if (c.isStr() && mode != Same) o.s({}, word(key, c.view()));
        else write(o, {}, c, mode == Same || key == "temperatures" ? Same : key == "policies" ? Rule : Change);
      }
      o.end();
    } else if (v.isStr()) {
      o.s(key, mode == Same ? std::string(v.view()) : mode == Rule && key == "name" ? rule(v.view()) : word(key, v.view()));
    } else if (v.isNum()) {
      o.raw(key, v.str());
    } else {
      o.raw(key, !v ? "null" : v.flag() ? "true" : "false");
    }
  }

  /** "Allow Port Forward Holiday photos": the first words are the console's, the rest is the owner's. */
  std::string rule(std::string_view v) {
    static const std::unordered_set<std::string> known = {"allow", "block", "reject", "all", "any", "traffic", "return", "invalid", "unauthorized", "authorized", "post-authorization", "restrictions", "port", "forward", "forwards", "neighbor", "neighbour", "router", "solicitations", "advertisements", "link-local", "public", "private", "dhcp", "dhcpv6", "dns", "mdns", "icmp", "icmpv6", "igmp", "ntp", "hotspot", "portal", "guest", "gateway", "internal", "external", "internet", "vpn", "dmz", "server", "client", "access", "to", "from", "the", "and", "for", "isolated", "networks", "network"};
    if (const std::string own = ours(v); !own.empty()) return own;
    size_t at = 0;
    while (at < v.size()) {
      const size_t end = std::min(v.find(' ', at), v.size());
      if (!known.count(fc::lower(v.substr(at, end - at)))) break;
      at = std::min(end + 1, v.size());
    }
    return std::string(v.substr(0, at)) + (at < v.size() ? standIn(std::string(v.substr(at))) : "");
  }

  std::string word(std::string_view key, std::string_view v) {
    static const std::unordered_set<std::string_view> names = {"name", "client_name", "device_name", "host_name", "domain", "targetDomain", "mailServerDomain", "serverDomain", "text", "domains", "web_domains", "allow_list", "block_list", "allowed_sites", "blocked_sites", "destination", "zone_name", "hostname", "display_name", "essid", "network_name", "last_connection_network_name", "connection_network_name", "last_uplink_name", "uplink_device_name", "network", "isp_name", "isp_organization", "domain_name", "local_dns_record", "desc", "description", "target", "city", "country_name", "address", "anonymous_id", "serial", "sfp_serial", "note", "last_1x_identity", "wan_username", "mostCommonIspName", "source_name", "display_property_value", "old_value", "new_value", "collection_key_value", "collection_key_value_reference_name", "old_value_reference_name", "new_value_reference_name"};
    if (key == "message") return "";
    if (key == "region" || key == "regions" || key == "mostFrequentRegion" || key == "country_code") return region(v);
    if (key == "countries") {  // "NL,PT"
      std::string all;
      for (const std::string& c : fc::split(v, ',')) all += (all.empty() ? "" : ",") + region(c);
      return all;
    }
    if (key == "policy_name") return rule(v);
    if (key == "description" && (v == kMade || fc::startsWith(v, "WAN_DEFAULT_GATEWAY"))) return std::string(v);
    if (v == "::/0") return "::/0";
    if ((key == "old_value" || key == "new_value") && !v.empty() && std::all_of(v.begin(), v.end(), digit)) return std::string(v);
    const std::string s = addresses(v);
    if (!names.count(key) || generic(v) || onlyAddress(v) || v == bandName(Band::G2) || v == bandName(Band::G5) || v == bandName(Band::G6)) return s;
    if (const std::string own = ours(v); !own.empty()) return own;
    return s == v || wordy(v) ? standIn(std::string(v)) : s;
  }
  /** "Block internet: Dana's phone (9c:...)", "Allow Dana's phone to 192.0.2.1 (Linkglass)": policies Linkglass made. It knows them by the end of their names. */
  std::string ours(std::string_view v) {
    if (v.size() > kOwn.size() && v.substr(v.size() - kOwn.size()) == kOwn) return rule(v.substr(0, v.size() - kOwn.size())) + std::string(kOwn);
    const size_t at = v.rfind(" (");
    if (!fc::startsWith(v, kBlock) || at == std::string_view::npos || at < kBlock.size() || !macAt(v, at + 2)) return "";
    return std::string(kBlock) + standIn(std::string(v.substr(kBlock.size(), at - kBlock.size()))) + " (" + mac(fc::lower(v.substr(at + 2, 17))) + ")";
  }
  /** Whether a name has more in it than addresses. */
  static bool wordy(std::string_view v) {
    if (looksLikeIp6(v)) return false;
    int o[4];
    for (size_t p = 0; p < v.size();) {
      if (const size_t n = std::max(macAt(v, p), digit(v[p]) ? ip4At(v, p, o) : 0)) p += n;
      else if (v[p] & 0x80 || (v[p] | 32) >= 'a' && (v[p] | 32) <= 'z') return true;
      else p++;
    }
    return false;
  }

  std::string addresses(std::string_view v) {
    std::string out;
    if (looksLikeIp6(v) && !macAt(v, 0)) {
      auto [it, fresh] = ip6_.try_emplace(std::string(v), static_cast<int>(ip6_.size()) + 1);
      const size_t slash = v.find('/');
      return fc::fmt("2001:db8::%x", it->second) + (slash == std::string_view::npos ? "" : std::string(v.substr(slash)));
    }
    for (size_t p = 0; p < v.size();) {
      int o[4];
      if (const size_t n = macAt(v, p)) {
        out += mac(fc::lower(v.substr(p, n))), p += n;
      } else if (const size_t m = digit(v[p]) ? ip4At(v, p, o) : 0) {
        if (o[0] == 0 || o[0] == 127 || o[0] >= 224) out += v.substr(p, m);
        else if (o[0] == 10) out += fc::fmt("10.20.%d.%d", o[2] ^ third_, o[3]);
        else if (o[0] == 172 && o[1] >= 16 && o[1] < 32) out += fc::fmt("172.20.%d.%d", o[2] ^ third_, o[3]);
        else if (o[0] == 192 && o[1] == 168) out += fc::fmt("192.168.%d.%d", o[2] ^ third_, o[3]);
        else out += fc::fmt("203.0.113.%d", o[3]);
        p += m;
      } else {
        out += v[p++];
      }
    }
    return out;
  }
  /** Another country, always the same one for each. */
  std::string region(std::string_view v) {
    if (v.empty()) return "";
    static constexpr std::string_view codes =
        "ADAEAFAGAIALAMAOARASATAUAWAXAZBABBBDBEBFBGBHBIBJBMBNBOBRBSBTBWBYBZCACDCFCGCHCICKCLCMCNCOCRCUCVCWCYCZDEDJDKDMDO"
        "DZECEEEGERESETFIFJFMFOFRGAGBGDGEGFGGGHGIGLGMGNGPGQGRGTGUGWGYHKHNHRHTHUIDIEILIMINIQIRISITJEJMJOJPKEKGKHKIKMKNKR"
        "KWKYKZLALBLCLILKLRLSLTLULVLYMAMCMDMEMGMHMKMLMMMNMOMPMQMRMSMTMUMVMWMXMYMZNANCNENGNINLNONPNRNUNZOMPAPEPFPGPHPKPL"
        "PMPRPSPTPWPYQARERORSRURWSASBSCSDSESGSISKSLSMSNSOSRSSSTSVSXSYSZTCTDTGTHTJTKTLTMTNTOTRTTTVTWTZUAUGUSUYUZVAVCVEVG"
        "VIVNVUWFWSYEYTZAZMZW";
    const std::string real(v);
    if (auto it = region_.find(real); it != region_.end()) return it->second;
    const size_t all = codes.size() / 2;
    std::string other = "ZZ";
    for (size_t i = 0; i < all; i++) {
      const std::string c(codes.substr((seed_ % all + (region_.size() + i) * 97) % all * 2, 2));
      if (c == real || std::any_of(region_.begin(), region_.end(), [&](const auto& r) { return r.second == c; })) continue;
      other = c;
      break;
    }
    return region_[real] = other;
  }
  std::string mac(const std::string& real) {
    auto it = mac_.find(real);
    if (it != mac_.end()) return it->second;
    const uint64_t h = fc::fnv64(real, seed_);
    std::string s = fc::fmt("02:00:5e:%02x:%02x:%02x", static_cast<int>(h >> 40 & 255), static_cast<int>(h >> 24 & 255), static_cast<int>(h >> 8 & 255));
    while (realMac_.count(s)) s = fc::fmt("02:00:5e:%02x:%02x:%02x", static_cast<int>(mac_.size() >> 8 & 255), static_cast<int>(mac_.size() & 255), static_cast<int>(realMac_.size() * 7 & 255));
    realMac_[s] = real;
    return mac_[real] = s;
  }
  /** Other words, about as long. */
  std::string standIn(const std::string& real) {
    if (auto it = word_.find(real); it != word_.end()) return it->second;
    static const char* const words[] = {"Elm", "Oak", "Ash", "Fern", "Moss", "Dune", "Reed", "Lake", "Birch", "Cedar", "Maple", "Heron", "Otter", "Finch", "Amber", "Slate", "Willow", "Meadow", "Harbor", "Pebble", "Linden", "Quartz", "Juniper", "Lantern", "Thistle", "Orchard", "Magnolia", "Sandpiper"};
    const size_t want = fc::lengthOf(real);
    uint64_t h = fc::fnv64(real, seed_);
    std::string s;
    for (int guard = 0; guard < 40 && s.size() + 4 <= std::max<size_t>(want, 4); guard++) {
      const std::string_view w = words[h % std::size(words)];
      h = h * 6364136223846793005ull + 1442695040888963407ull;
      h ^= h >> 29;
      if (s.size() + w.size() + !s.empty() <= std::max<size_t>(want, 4)) s += (s.empty() ? "" : " ") + std::string(w);
    }
    if (s.empty()) s = "Elm";
    for (int n = 2; !used_.insert(s).second; n++) s = s.substr(0, s.find_last_not_of("0123456789 ") + 1) + " " + std::to_string(n);
    return word_[real] = s;
  }

  std::unique_ptr<Source> inner_;
  std::mutex mu_;
  uint64_t seed_ = 0;
  int third_ = 0;
  std::unordered_map<std::string, std::string> mac_, realMac_, word_, region_;
  std::unordered_map<std::string, int> ip6_;
  std::unordered_set<std::string> used_;
};
}  // namespace

std::unique_ptr<Source> maskedSource(std::unique_ptr<Source> inner) { return std::make_unique<Masked>(std::move(inner)); }

}  // namespace net
