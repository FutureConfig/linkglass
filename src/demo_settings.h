#pragma once
// The invented console's side of settings.cpp: what it takes for the ports and the radios of a device and for a Wi-Fi
// network, and in which words it keeps that. It refuses what a console is known to refuse, and also what one would take
// and ruin something with, so that a wrong request fails here and not on somebody's network.
#include "util.h"

namespace net {

/** A port of a device, as far as it limits what can be set for it. */
struct Socket {
  int idx = 0;
  bool poe = false;
  int64_t caps = 0;  // the speeds, in the console's bits
};

// Each returns why it wouldn't be taken, or nothing. `kept` becomes what is there from then on.
std::string takePorts(fc::Json sent, const std::vector<Socket>& sockets, std::string& kept);
std::string takeRadios(fc::Json sent, fc::Json now, std::string& kept);
std::string takeWifi(fc::Json sent, fc::Json now, std::string& kept);

/** The channels that are allowed where the house is, as the console lists them. */
std::string channelRow();

}  // namespace net
