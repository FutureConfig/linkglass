#pragma once
// Reads the firewall the way the gateway does: which policy would decide about a new connection, and why.
// Nothing is sent anywhere; this works on the rules the console listed.
#include <functional>

#include "model.h"

namespace net {

/** One end of a connection to try. */
struct End {
  enum Kind : uint8_t { Internet, Gateway, Client, Address } kind = Internet;
  std::string id;                                // a client's MAC, or an address; the gateway's can be left out
  std::string at;                                // the address a client uses, if that isn't left to what the console lists for it
  std::string ip, networkId, zoneId, name, mac;  // worked out by resolve()
};
/** Fills in address, network and zone. False if there is no telling where it is. */
bool resolve(const Net& n, End& e);
/** Linkglass's own connection to the console, as the firewall sees it. */
struct OwnWay {
  End pc, console;
  bool pcKnown = false, consoleKnown = false;  // whether there is any telling where that end is
  bool inside = false;                         // the console runs on this PC, so nothing comes between them
};
OwnWay ownWay(const Net& n);
/** The client that the console runs on, where that is no gateway but a Cloud Key or a computer. Or null. */
const Client* consoleHost(const Net& n);
/** The ports between something and the gateway: the device and the number, its own first. */
using Hops = std::vector<std::pair<std::string, int>>;
Hops hops(const Net& n, const Client& k);
/** Those of the console. None where that is the gateway, or out on the internet. Nothing at all if there is no telling where it is. */
std::optional<Hops> consoleHops(const Net& n);

/** Where a client that has no address yet sends its request for one. */
inline constexpr const char* kEverybody = "255.255.255.255";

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
  bool untold = false;   // no policy that is listed decides about some of its packets
};
/** What can't be told from here about a policy that a connection gets to. */
enum class Unsure : uint8_t {
  Time,         // whether it applies now: it has a schedule
  Source,       // whether it is about this traffic by where that comes from: a list that is kept elsewhere, say
  Destination,  // or by where it goes
  Hidden        // or by a condition that the console doesn't list
};
/** Answers that with 1 for yes and 0 for no. With -1 a policy is passed over. `back`: it is asked about the replies. */
using Judge = std::function<int(const Policy&, Unsure, bool back)>;
/**
 * proto is "tcp", "udp" or "icmp". With `policies`, those decide instead of the ones the console has now, and `judge` is
 * asked about what can't be told from here. Nobody is connected by a first packet alone: the later ones have to get
 * through as well, and the replies, which are for the policies of the other direction.
 */
Trial tryConnection(const Net& n, End from, End to, const std::string& proto, int port, const std::vector<Policy>* policies = nullptr, const Judge& judge = nullptr);
/** Whether a policy also stops replies to connections that its destination opens to its source. `all`: the policies it is among. */
bool stopsReplies(const Net& n, const std::vector<Policy>& all, const Policy& p);

/** Whether a policy can have to do with connections to a port, by its protocol and ports: with what goes there, or with the replies. */
bool touches(const Policy& p, const std::string& proto, int port);

/** What a policy is about, in a few words: "TCP 443 to VAULT", "anything". */
std::string describe(const Net& n, const Policy& p);
/** The packets it is about by what they have to do with a connection: "All", "New and Invalid". */
std::string statesText(const Policy& p);
/** The states of a policy that keeps connections from being opened, and leaves those alone that are open already. */
inline constexpr const char* kOpening = "NEW,INVALID";
/** Which states a new policy is about that blocks traffic between two zones: these where the other side can open connections to this one and needs the replies, otherwise all. */
std::string usualStates(const Net& n, const std::string& fromZone, const std::string& toZone);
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
/** Whether an address is the one a PC has for itself. */
bool loops(std::string_view ip);
std::string ipText(uint32_t ip);
/** The first and the last address of a network's subnet, which nobody can have. False without a subnet. */
bool edges(const Network& w, uint32_t& first, uint32_t& last);
/** 192.168.1.0/24 rather than the gateway's own address in it. */
std::string subnetText(const Network& w);
/** Whether an address is in a list of addresses, subnets ("10.0.0.0/8") and ranges ("10.0.0.1-10.0.0.9"). */
bool covers(const std::vector<std::string>& list, std::string_view ip);
/** Whether a port is in "80", "80,443" or "8000-8100". An empty list has them all. */
bool portIn(std::string_view ports, int port);
std::string portsText(std::string_view ports);
/** The ports in "80, 443, 8000-8100", from and to. Nothing if it is anything else. */
std::vector<std::pair<int, int>> portsIn(std::string_view s);
/** Whether it can be a domain: "nas", "nas.home.arpa", "_dmarc.example.com", "*.home.arpa". */
bool isDomain(std::string_view s);

}  // namespace net
