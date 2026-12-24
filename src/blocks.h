#pragma once
// What the gateway stops and why, and the changes that follow from it: letting a flow through, blocking one like it, or
// telling intrusion prevention to leave it alone. Nothing is asked or sent here.
#include <set>

#include "change.h"
#include "past.h"

namespace net {

/** What stopped a flow. */
enum class Reason : uint8_t { Custom, BuiltIn, Threat, Region, Ads, Content, Protection, Other };
constexpr int kReasons = 8;
/** "Custom Policy", "Intrusion Prevention" */
const char* reasonName(Reason r);
Reason reasonOf(const Net& n, const Flow& f);
/** The same for a line of the statistics about policies. */
Reason reasonOf(const Net& n, const FlowStats::Item& i);

/** Blocked flows that are about the same: one client and where it wanted to go, or one address on the internet. */
struct Group {
  std::string key;
  std::shared_ptr<const Flow> last;  // the latest of them
  Reason reason = Reason::Other;
  int count = 0;
  double first = 0;         // when the earliest was
  std::vector<int> ports;   // the destination's, in order
  bool forwarded = false;   // at least one was aimed at a port that is forwarded to a client
};
/** The latest first. */
std::vector<Group> grouped(const Net& n, const std::vector<std::shared_ptr<const Flow>>& flows);

/** The port forward a flow from outside was aimed at, or null. */
const Forward* forwardOf(const Net& n, const Flow& f);
/** The ports of every forward that is on, as seen from outside and where they lead to. Long ranges only in part. */
std::vector<int> forwardedPorts(const Net& n);

/** The policies that have blocked something and don't list it among the flows. Those with the most hits first. */
std::vector<const Policy*> unlisted(const Net& n);

/** One thing that is set up to block, of whatever kind. */
struct Barrier {
  enum Kind : uint8_t { Policy, Client, Threats, Region, Content } kind = Policy;
  std::string id;           // the policy's, the client's MAC, the content filter's
  std::string name, about;  // "Vacuum stays home", "Things to Internet: any traffic from Robot vacuum"
  bool on = true;
  const net::Policy* policy = nullptr;
};
/** Everything that blocks: what somebody set up first, then the built-in policies with the most hits. */
std::vector<Barrier> barriers(const Net& n);

/** The zone one end of a flow is in: as the console says, or going by its network and address. Or null. */
const Zone* zoneOf(const Net& n, const Flow& f, bool source);

/** How to block what a flow was about. */
struct Blocking {
  enum What : uint8_t { Address, Domain, App, Country } what = Address;
  enum Who : uint8_t { Client, Network, Zone } who = Client;  // on the inside
  Hours hours;
};
/** Why a policy wouldn't get a blocked flow through, or nothing. */
std::string unallowable(const Net& n, const Flow& f);
/** The content filter that blocked a flow: the one it names, or the only one that is enabled for this client. Or null, and why. */
const ContentFilter* filterOf(const Net& n, const Flow& f, std::string& no);
/** Has a content filter let a domain through from now on. */
Change passing(const ContentFilter& x, const std::string& domain);
/** Whether the domain of a flow is where it was going. That of a DNS lookup is only what was asked about. */
bool toDomain(const Flow& f);
/** The policy that lets it through: from this client to this address and port, or to the domain it had asked for. */
Change allowing(const Net& n, const Flow& f, Blocking::What to = Blocking::Address);
/** What can be blocked about a flow, and for whom. */
std::vector<Blocking::What> whats(const Flow& f);
std::vector<Blocking::Who> whos(const Net& n, const Flow& f);
/** The policy for it. `called` is the name of the app or country. */
Change blocking(const Net& n, const Flow& f, const Blocking& how, const std::string& called = {});

/** Has intrusion prevention leave an address alone: the one at the source or the destination of a flow. */
Change exclusion(const Flow& f, Exclusion::Way way);
/** Has it leave out the signature that a flow matched: for all traffic, or for one of its two addresses. */
Change suppression(const Flow& f, Exclusion::Way way = Exclusion::Both);
/** Takes an entry off the console's list, or puts one on it. */
Change listing(const Exclusion& e, bool on);

}  // namespace net
