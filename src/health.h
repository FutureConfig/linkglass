#pragma once
// Goes through the picture looking for what is wrong, or about to be.
#include "live.h"

namespace net {

struct Check {
  std::string name, value, why;
  int level = 0;  // 1 worth a look, 2 broken
  enum Where : uint8_t { Nowhere, OnDevice, OnClient, OnWifi, OnNetworks, OnEvents, OnTree } where = Nowhere;
  std::string id;  // the device or client
  int port = 0;
};
std::vector<Check> checks(const Net& n, const std::vector<Happening>& log, double now);

/** The spanning tree: which way every switch goes to the one at its root. */
struct Tree {
  struct Node {
    const Device* d = nullptr;
    const Device* up = nullptr;  // the next one on the way to the root
    int depth = 0;
    int port = 0, upPort = 0;    // its own port that leads there, and the port at the other end
    bool bridge = false;         // it takes part; a gateway only passes the messages on
  };
  std::vector<Node> nodes;       // each followed by those that hang off it. The root is the first, if it is one of the devices
  const Device* root = nullptr;
  const Device* nearest = nullptr;  // the switch closest to the gateway
  std::string rootMac;
  int bridges = 0;
  bool equal = false;            // all of them have the same priority, so that the lowest MAC decides
  bool poor() const { return equal && root && nearest && root != nearest; }
};
Tree spanningTree(const Net& n);
/** Whether spanning tree keeps a port closed, as it would make a loop. */
bool held(const Port& p);

/** The part of the band a radio covers, in MHz. */
std::pair<int, int> spanOf(Band b, int channel, int width);

}  // namespace net
