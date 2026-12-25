#pragma once
// The invented console's side of policies.cpp: a firewall policy of the house, in the words of the console's own
// interface and in those of the official API. That one takes a policy only as a whole, and here it refuses what a
// console is known to refuse, so that a wrong request fails here and not on somebody's network.
#include "model.h"
#include "util.h"

namespace net {

struct HousePolicy {
  struct End {
    int zone = 0;
    std::string what = "ANY";  // in the words of the console's own interface: "CLIENT", "IP", "WEB". "LIST": addresses that are kept in a list of their own
    std::vector<std::string> values;
    std::string ports;
    std::string mac;                         // of a client, which has to fit as well as its network or address
    bool other = false, otherPorts = false;  // everything but these
  };
  std::string id, name, note, action, proto = "all", ip = "BOTH";
  std::string parent;  // of one that the gateway has made for the replies to what another one allows: that one's id
  End from, to;
  std::string states = "ALL";  // "CUSTOM": only new and invalid connections. "RESPOND_ONLY": only answers
  bool on = true, log = false, reports = true, builtin = false;
  bool answers = false, otherProto = false;
  Hours hours;
  int index = 0;
  int hits = 0;      // how often it had matched when the house was opened
  double since = 0;  // when it was made, if that was later
};
/** The networks of the house, by their ids. */
extern const std::vector<std::string> kHouseNets;

/** As the console's own interface has it. */
void policyRow(fc::JsonOut& j, const HousePolicy& p, double now);
/** As the official API has it. */
void officialPolicy(fc::JsonOut& j, const HousePolicy& p);
/** Takes one that was sent to the official API. Returns why a console wouldn't, or nothing. */
std::string policyFrom(fc::Json b, HousePolicy& p);

}  // namespace net
