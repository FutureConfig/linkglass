#pragma once
// The networks around this one. The console says when it last heard each of them, but not since when they have been
// there, so this PC writes down when it first saw them in the console's list.
#include "model.h"

namespace net {

struct Neighbourhood {
  struct Met {
    double first = 0;    // the earliest it is known to have been there
    double after = 0;    // the last look at the list without it. 0: it was in the very first one
    double last = 0;     // when an access point last heard it
    bool known = false;  // somebody marked it as known
  };
  double since = 0, read = 0;  // when the first look was, and the last at the whole list
  std::unordered_map<std::string, Met> all;  // by BSSID

  /** Takes in what the console lists. `whole` is for its longest list; without a look at that one there is nothing to compare with. True if there was something new. */
  bool look(const std::vector<Neighbour>& list, bool whole, double now);
  const Met* met(const std::string& bssid) const;
  /** Came up in the last day, and nobody marked it as known. */
  bool fresh(const std::string& bssid, double now) const;
  /** "Today, 14:05", "3 October or earlier", "Between Monday and today" */
  std::string firstSeen(const std::string& bssid) const;

  std::string text() const;
  static Neighbourhood from(const std::string& text);
};

/** The radio of a device for one band, or null. */
const Radio* radioOf(const Device& d, Band b);
/** One of the network's own radios. */
struct OwnRadio {
  const Device* device = nullptr;
  const Radio* radio = nullptr;
  int signal = -100;  // how loud the neighbour is there
};
/** Those that share at least a part of their channel with a neighbour, and hear it. The loudest first. */
std::vector<OwnRadio> sharing(const Net& n, const Neighbour& o);
/** Whether it goes by the name of one of the network's own, without being one of its access points. */
bool namesake(const Net& n, const Neighbour& o);

/** What an access point is scanning right now, or null. */
const Scanning* scanningOf(const Net& n, const std::string& ap);
/** What it found when it last scanned a band, or null. */
const Scan* scanOf(const Net& n, const std::string& ap, Band b);
/** How much of the time a channel of this width was in use when it last scanned, by its busiest part, in percent. -1: not known. */
int usedAt(const Net& n, const std::string& ap, Band b, int channel, int width);
/** What drops off the network while an access point's Wi-Fi is off: the devices connected to it wirelessly, and what hangs off those. */
std::vector<const Device*> meshedTo(const Net& n, const std::string& ap);

}  // namespace net
