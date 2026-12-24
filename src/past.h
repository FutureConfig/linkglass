#pragma once
// What the console remembers: how much each client and app has used, the list of flows, its own log, and the
// histories in record.h. Pages say every frame what they show, and only that is asked for, in small steps on
// threads of its own, so that a slow answer never holds up the live picture.
#include <condition_variable>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>

#include "record.h"

namespace net {

class Source;

// ---- traffic by client and app ------------------------------------------------------------------------
enum class Range : uint8_t { Day, Week, Month, Quarter };

struct Usage {
  struct App {
    int cat = 0, app = 0;
    double down = 0, up = 0;
    double all() const { return down + up; }
  };
  struct Who {
    std::string mac, name;  // name: what the console called it, for one that is no longer listed
    double down = 0, up = 0;
    std::vector<App> apps;  // the largest first
    double all() const { return down + up; }
  };
  struct Bar {
    double from = 0, to = 0, down = 0, up = 0;
    bool known = false;
  };
  double from = 0, to = 0;
  double down = 0, up = 0;
  std::vector<Bar> bars;     // the oldest first
  std::vector<App> apps;     // the largest first
  std::vector<Who> clients;  // the largest first, when asked about everybody
  bool told = false;         // the totals are in
  double at = 0;             // when they came
  std::string error;
  double all() const { return down + up; }
};
/** The pieces a range is cut into, on the borders of what a console stores: recent traffic by the hour, older by eight hours. */
std::vector<Usage::Bar> cuts(Range r, double now, bool coarse = false);
/** Whether the pieces that are over add up to more than the whole: the console stores even recent traffic in larger steps then. */
bool overlapping(const Usage& u);

// ---- flows ----------------------------------------------------------------------------------------------
struct Flow {
  struct Side {
    std::string mac, ip, name, domain, region, network, zone;  // region: "DE"
    std::string networkId, zoneId;
    int port = 0;
  };
  std::string id, protocol, service, policy, policyId, policyKind, threat;
  std::string policyType;  // "FIREWALL", "INTRUSION_PREVENTION"; the kind says more closely what decided
  int64_t signature = 0;   // the number of the threat that was found, 0 if the console doesn't give it
  int gid = 1;
  std::string category;    // of the threat: "emerging-scan"
  double t = 0, began = 0, ended = 0;
  bool blocked = false;
  int risk = 0;  // 0 low, 1 medium, 2 high
  enum Way : uint8_t { Outgoing, Incoming, Local } way = Outgoing;
  int cat = 0, app = 0, count = 1;
  double bytes = 0, down = 0, up = 0;
  int64_t packets = 0;
  Side from, to;
};
struct FlowFilter {
  std::string mac;      // a client at either end
  std::string text;     // the console's own search: names, addresses, domains
  int action = 0;       // 1 allowed, 2 blocked
  int risk = 0;         // 1 medium and high, 2 high
  int way = 0;          // 1 outgoing, 2 incoming, 3 local, 4 outgoing and local: all that began inside
  std::string region;   // at the far end
  std::string service;  // "DNS"
  std::vector<int> ports;  // the destination's, any of these
  std::string type;     // of the policy that decided: "FIREWALL"
  bool operator==(const FlowFilter&) const = default;
  bool none() const { return *this == FlowFilter{}; }
};
struct Flows {
  FlowFilter filter;
  std::vector<std::shared_ptr<const Flow>> list;  // the newest first
  double back = 0;    // everything after this has been looked through
  bool end = false;   // and there is nothing before it
  double at = 0;      // when it was last brought up to date
  uint64_t version = 0;
  std::string error;
};
struct FlowStats {
  struct Item {
    std::string key, name;  // a MAC, an address or domain, a policy's id, a country
    double n = 0, blocked = 0;
    std::string type;       // a policy's: "FIREWALL"
  };
  double allowed[3] = {}, blocked[3] = {};  // by risk
  std::vector<Item> clients, destinations, regions, policies;
  std::vector<Item> stopped;  // the clients whose traffic was blocked most often
  std::vector<Usage::App> apps;
  double at = 0;
  std::string error;
};
/** One flow as the console tells it. */
Flow flowFrom(fc::Json j);
/** The filter as the console wants it, for one page of the flows between two moments. `side`: 1 the client is the source, 2 the destination. */
std::string flowQuery(const FlowFilter& f, double from, double to, int page, int side);

class Past {
 public:
  Past(Source& s, std::function<void()> changed);
  ~Past();
  Past(const Past&) = delete;
  Past& operator=(const Past&) = delete;

  /** Traffic of one client, or of everybody for "". Never null; fills up while the page keeps asking. */
  std::shared_ptr<const Usage> usage(const std::string& mac, Range r);
  /** The flows that pass a filter. `fresh`: keep looking for new ones; `more`: go further back. */
  std::shared_ptr<const Flows> flows(const FlowFilter& f, bool fresh, bool more);
  /** The last hour, day, week or month in figures. */
  std::shared_ptr<const FlowStats> stats(int period);
  /** The console's own log. `fresh`: keep looking for new entries; `more`: go further back. */
  std::shared_ptr<const ConsoleLog> log(const LogFilter& f, bool fresh, bool more);
  /** What is in it, over as long as it reaches back. */
  std::shared_ptr<const LogCounts> counts();
  /** The values before and after a change, by the id its entry gives. */
  std::shared_ptr<const AuditValues> audit(const std::string& id);
  // Up to 90 days of how something was. The console keeps Wi-Fi figures of an access point for about 80.
  std::shared_ptr<const AirHistory> air(const std::string& ap, int days);
  std::shared_ptr<const ClientHistory> client(const std::string& mac, int days);
  std::shared_ptr<const Sessions> sessions(const std::string& mac, int days);
  std::shared_ptr<const WifiClients> wifiClients(int days);
  std::shared_ptr<const ChannelChanges> channels();
  std::shared_ptr<const LineUsage> lines();
  std::shared_ptr<const PortHistory> plugs();
  // How it is right now.
  std::shared_ptr<const PathTimes> path(const std::string& client);
  std::shared_ptr<const Ears> ears(const std::vector<std::string>& aps);
  std::shared_ptr<const MacTable> macs(const std::string& device, const std::vector<int>& ports);
  /** "Netflix"; until the console has told its names, nothing. */
  std::string appName(int cat, int app) const;
  std::string catName(int cat) const;
  /** Names the page needs. */
  void wantNames();
  /** Ask again for all of it, when it is next looked at. */
  void refresh();
  /** Something is being asked for right now, because of a page. */
  bool busy() const;

 private:
  struct Want {
    double seen = 0;  // when a page last asked
    double due = 0;
    int flying = 0, fails = 0;
  };
  struct UsageJob : Want {
    std::string mac;
    Range range = Range::Day;
    Usage now;                 // what is known so far
    std::vector<int> todo;     // the bars still to ask for; -1 for the totals
    bool broken = false;       // something in this round didn't come, so it isn't complete
    std::shared_ptr<const Usage> shown;
  };
  struct FlowJob : Want {
    struct Side {
      int end;      // which end the filter is about: 0 neither, 1 the source, 2 the destination
      double back;  // looked through down to here
      double step;  // how far the next question reaches, in seconds
    };
    FlowFilter filter;
    std::vector<Side> sides;
    std::vector<std::shared_ptr<const Flow>> list;
    std::unordered_map<std::string, bool> ids;
    double top = 0;  // and up to here
    bool fresh = false, more = false, end = false;
    bool begun = false;        // the first answer is in, and shown
    double newer = 0;          // when to look for new ones
    std::string error;
    std::shared_ptr<const Flows> shown;
  };
  struct StatsJob : Want {
    std::shared_ptr<const FlowStats> shown;
  };
  struct LogJob : Want {
    LogFilter filter;
    std::vector<std::shared_ptr<const LogEntry>> list;
    std::unordered_map<std::string, bool> ids;
    double top = 0, back = 0;  // looked through from there down to here
    bool fresh = false, more = false, end = false, begun = false;
    double newer = 0;          // when to look for new ones
    std::string error;
    std::shared_ptr<const ConsoleLog> shown;
  };
  static constexpr double kForever = 1e12;  // for what never changes
  struct KeptJob : Want {
    double again = 60;
    std::function<std::shared_ptr<const Kept>(Source&, const Kept&)> ask;
    std::shared_ptr<const Kept> shown;
  };
  /** The history of that name, asked for again after so many seconds. `ask` gets what was known before, and runs on a thread. */
  template <typename T>
  std::shared_ptr<const T> keep(const std::string& name, double again, std::function<void(Source&, T&)> ask) {
    std::lock_guard<std::mutex> lk(mu_);
    KeptJob& j = kept_[name];
    if (!j.shown) {
      j.again = again, j.shown = std::make_shared<const T>();
      j.ask = [ask = std::move(ask)](Source& s, const Kept& old) {
        auto next = std::make_shared<T>(static_cast<const T&>(old));
        ask(s, *next);
        return std::shared_ptr<const Kept>(std::move(next));
      };
    }
    seen(j);
    return std::static_pointer_cast<const T>(j.shown);
  }
  void seen(KeptJob& j);
  void work();
  bool askUsage(std::unique_lock<std::mutex>& lk, double now);
  bool askFlows(std::unique_lock<std::mutex>& lk, double now);
  bool askStats(std::unique_lock<std::mutex>& lk, double now);
  bool askNames(std::unique_lock<std::mutex>& lk, double now);
  bool askLog(std::unique_lock<std::mutex>& lk, double now);
  bool askKept(std::unique_lock<std::mutex>& lk, double now);
  void plan(UsageJob& j);
  void show(UsageJob& j);
  void show(FlowJob& j);
  void show(LogJob& j);

  Source& source_;
  std::function<void()> changed_;
  mutable std::mutex mu_;
  std::condition_variable wake_;
  bool stop_ = false;
  std::map<std::pair<std::string, int>, UsageJob> usage_;
  bool coarse_[4] = {};  // for each range: this console stores even recent traffic in larger steps
  std::shared_ptr<FlowJob> flows_;
  StatsJob stats_[4];
  std::vector<std::shared_ptr<LogJob>> logs_;  // the last few that were looked at
  std::map<std::string, KeptJob> kept_;
  std::unordered_map<int, std::string> apps_, cats_;
  bool named_ = false;
  double namesWanted_ = 0, namesDue_ = 0;
  std::vector<std::thread> threads_;
};

}  // namespace net
