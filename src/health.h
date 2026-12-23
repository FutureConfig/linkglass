#pragma once
// Goes through the picture looking for what is wrong, or about to be.
#include "live.h"

namespace net {

struct Check {
  std::string name, value, why;
  int level = 0;  // 1 worth a look, 2 broken
  enum Where : uint8_t { Nowhere, OnDevice, OnClient, OnWifi, OnNetworks, OnEvents } where = Nowhere;
  std::string id;  // the device or client
  int port = 0;
};
std::vector<Check> checks(const Net& n, const std::vector<Happening>& log, double now);

/** The part of the band a radio covers, in MHz. */
std::pair<int, int> spanOf(Band b, int channel, int width);

}  // namespace net
