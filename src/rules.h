#pragma once
// Reads the firewall the way the gateway does: which policy would decide about a new connection, and why.
// Nothing is sent anywhere; this works on the rules the console listed.
#include "model.h"

namespace net {

/** One end of a connection to try. */
struct End {
  enum Kind : uint8_t { Internet, Gateway, Client, Address } kind = Internet;
  std::string id;                                // a client's MAC, or an address
  std::string ip, networkId, zoneId, name, mac;  // worked out by resolve()
};
/** Fills in address, network and zone. False if there is no telling where it is. */
bool resolve(const Net& n, End& e);

struct Trial {
  enum Answer : uint8_t { Unknown, Allowed, Blocked, Direct } answer = Unknown;
  struct Step {
    int mark = 0;  // 0 passed over, 1 lets it through, 2 stops it, 3 cannot tell from here
    std::string text, end, policy;
  };
  std::string verdict;
  std::vector<Step> steps;
  std::string from, to;  // zones
  std::string decided;   // the policy that did
  bool maybe = false;    // something on the way could not be judged from here
};
/** proto is "tcp", "udp" or "icmp". */
Trial tryConnection(const Net& n, End from, End to, const std::string& proto, int port);

/** What a policy is about, in a few words: "TCP 443 to VAULT", "anything". */
std::string describe(const Net& n, const Policy& p);
std::string zoneName(const Net& n, const std::string& id);
/** The policies between two zones in the order the gateway reads them. */
std::vector<const Policy*> between(const Net& n, const std::string& from, const std::string& to);
/** Whether it decides about every new connection, so that no later one gets to. */
bool catchesAll(const Policy& p);
/** For each policy in a list: whether the ones before it already decide about everything it could match. */
std::vector<bool> neverRead(const std::vector<const Policy*>& list);
enum class Reach : uint8_t { Never, All, Some, Nothing };
Reach reach(const Net& n, const std::string& from, const std::string& to);

/** The name of the client that has an address, or the address. */
std::string whoHas(const Net& n, const std::string& ip);
/** The client itself, or null. */
const Client* clientAt(const Net& n, const std::string& ip);
/** An IPv4 address as a number; false for anything else. */
bool ipv4(std::string_view s, uint32_t& out);
std::string ipText(uint32_t ip);
/** The first and the last address of a network's subnet, which nobody can have. False without a subnet. */
bool edges(const Network& w, uint32_t& first, uint32_t& last);
/** 192.168.1.0/24 rather than the gateway's own address in it. */
std::string subnetText(const Network& w);
/** Whether an IPv4 address is in a list of addresses, subnets ("10.0.0.0/8") and ranges ("10.0.0.1-10.0.0.9"). */
bool covers(const std::vector<std::string>& list, std::string_view ip);
/** Whether a port is in "80", "80,443" or "8000-8100". An empty list has them all. */
bool portIn(std::string_view ports, int port);
std::string portsText(std::string_view ports);
/** The ports in "80, 443, 8000-8100", from and to. Nothing if it is anything else. */
std::vector<std::pair<int, int>> portsIn(std::string_view s);
/** Whether it can be a domain: "nas", "nas.home.arpa", "_dmarc.example.com", "*.home.arpa". */
bool isDomain(std::string_view s);

}  // namespace net
