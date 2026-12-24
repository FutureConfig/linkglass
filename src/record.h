#pragma once
// What the console has kept: how the Wi-Fi did over the last weeks, where a client has been, what was plugged in,
// how much went over each line, its own log and who changed what. Plain data, and the functions that read it out
// of the console's answers. past.h asks for it while a page shows it.
#include "model.h"

namespace fc {
struct HttpReply;
}

namespace net {

/** What all of these have in common. */
struct Kept {
  double at = 0;      // when it came in; 0 until then
  bool more = false;  // the rest is still to come
  std::string error;
};
/** Why there is no answer, in plain words. */
std::string trouble(const fc::HttpReply& r);

// ---- Wi-Fi over days and weeks ----------------------------------------------------------------------------
struct AirPoint {
  double t = 0, span = 0;               // from when, and for how long, in seconds
  float busy = -1, others = -1;         // percent of the air time, and what other networks take of it. -1: not measured
  float retries = -1, experience = -1;  // percent
  float signal = 0, weakest = 0;        // of its clients, dBm. 0: there were none
  double sent = 0, down = 0, up = 0;    // packets it sent, and bytes
  int clients = 0;
};
struct AirHistory : Kept {
  std::map<Band, std::vector<AirPoint>> radios;  // the oldest first
};
/** The averages over a whole history. Hours in which much was sent count for more where it is about packets. */
AirPoint average(const std::vector<AirPoint>& v);

struct ClientPoint {
  struct Part {  // at one access point or switch
    std::string at;
    double seconds = 0, sent = 0, down = 0, up = 0;
    float signal = 0, retries = -1, experience = -1;
    Band band = Band::None;
    int channel = 0, width = 0;
  };
  double t = 0, span = 0;
  std::vector<Part> parts;  // where it was longest first
};
struct ClientHistory : Kept {
  std::vector<ClientPoint> points;
  struct Place {
    std::string at;
    double seconds = 0;
    float signal = 0;
  };
  /** Where it was in all this time, the longest first. */
  std::vector<Place> places() const;
};

struct Session {
  struct Stay {
    double t = 0, seconds = 0;
    std::string ap;
    Band band = Band::None;
    int experience = -1;
  };
  double from = 0, to = 0;
  std::string at, ip;  // the access point or the switch
  int port = 0, experience = -1;
  bool wired = false;
  double down = 0, up = 0;
  std::vector<Stay> stays;  // at each access point, the oldest first; empty for a wired one
};
struct Sessions : Kept {
  std::vector<Session> list;  // the newest first, without the one that is still going on
};

/** How long an answer takes on the way from a client to the internet, as each device on it measures that. */
struct PathTimes : Kept {
  struct Hop {
    std::string mac;
    double gateway = -1, jitter = -1;  // to the gateway, in ms. -1: not measured
    double next = -1;                  // to the device before it
  };
  std::vector<Hop> hops;
  const Hop* hop(const std::string& mac) const;
};

/** How loud the access points of this network hear each other. */
struct Ears : Kept {
  struct Ear {
    std::string by, ap;  // who hears whom
    Band band = Band::None;
    int channel = 0, width = 0, signal = 0;
    double seen = 0;
  };
  std::vector<Ear> list;
  /** The loudest that `by` hears of `ap` on a band, or null. */
  const Ear* find(const std::string& by, const std::string& ap, Band b) const;
};

struct ChannelChange {
  double t = 0;
  std::string id;        // the console keeps the values under this
  std::string ap, who;   // who: the admin; empty if the console did it by itself
  Band band = Band::None;
  int from = 0, to = 0;  // 0 until the values are in
};
struct ChannelChanges : Kept {
  std::vector<ChannelChange> list;  // the newest first
  double listed = 0;                // when the list itself came in
};

struct WifiClients : Kept {
  struct Row {
    std::string mac, name, ap;
    Band band = Band::None;
    int channel = 0, width = 0, signal = 0, experience = -1, roams = 0;
    float retries = -1, share = 0;  // percent; share: of all traffic over Wi-Fi
    std::string standard;
  };
  std::vector<Row> list;
};

// ---- internet connections ---------------------------------------------------------------------------------
struct LineUsage : Kept {
  struct Day {
    double from = 0, to = 0, down = 0, up = 0;
    double topDown = 0, topUp = 0;  // the highest rate, bytes per second
    float latency = 0, availability = -1;
  };
  struct Month {
    int year = 0, month = 0;
    double from = 0, to = 0, down = 0, up = 0;
    double since = 0;  // the first figure in it: later than `from` if the console hasn't kept all of it
    std::vector<Day> days;
    double all() const { return down + up; }
  };
  std::map<std::string, std::vector<Month>> lines;  // by "WAN", "WAN2", the oldest first
};

// ---- ports ------------------------------------------------------------------------------------------------
struct PortEvent {
  enum Kind : uint8_t { In, Out, Trouble, Over, Settings } kind = In;  // plugged in and out; something odd began and ended; its settings were changed
  double t = 0;
  std::string device;     // the switch or gateway
  int port = 0;
  std::string mac, name;  // of what is at the other end
  std::string what;       // was odd: "Network Loop Detected by STP"
  int speed = 0;          // Mbps
  double seconds = 0;     // how long it had been there
};
struct PortHistory : Kept {
  std::vector<PortEvent> list;  // the newest first
};
struct MacTable : Kept {
  struct Entry {
    std::string mac;
    int vlan = 0;
    double age = 0;  // seconds since something came from it
  };
  std::map<int, std::vector<Entry>> ports;
};

// ---- the console's own log --------------------------------------------------------------------------------
struct LogEntry {
  struct Piece {
    std::string text;
    std::string about;  // the MAC of the client or device this names
    bool name = false;  // it was filled in
  };
  std::string id, event, category;  // in the console's words: "CLIENT_ROAMED", "CLIENT_DEVICES"
  double t = 0;
  int severity = 0;                 // 0 low, 1 medium, 2 high, 3 very high
  std::string title;                // "Wi-Fi Client Roamed"
  std::vector<Piece> text;
  std::string client, device;       // MACs; device: where it is now, for a client that roamed
  int port = 0;
  std::string before;               // where it was before that
  Band band = Band::None, bandBefore = Band::None;
  std::string who, activity, ip, platform;  // of a change: the admin, and the id the values are kept under
  std::string object, section, setting;     // of a change: what was changed, the part of the settings it is in, and which one
  int count = 0;                            // of a change: how many settings at once, if it was more than one
  bool automatic = false;                   // no person did it
  std::vector<std::pair<std::string, std::string>> facts;  // what else it says: "Channel", "36 (5 GHz)"
  std::string line() const;
};
struct LogFilter {
  std::string category;   // "INTERNET_AND_WAN"; empty for all
  std::string event;      // only "CLIENT_ROAMED"
  std::string mac, text;
  int severity = 0;       // at least this
  bool routing = false;   // also what policy-based routes do, which can be most of it
  bool operator==(const LogFilter&) const = default;
};
struct ConsoleLog {
  LogFilter filter;
  std::vector<std::shared_ptr<const LogEntry>> list;  // the newest first
  bool end = false;    // there is nothing before the last of them
  double at = 0;
  uint64_t version = 0;
  std::string error;
};
/** How often each thing is in the log, over as long as it reaches back. */
struct LogCounts : Kept {
  std::map<std::string, int> events, categories;
};
/** The events of policy-based routes. */
bool routing(std::string_view event);
/** The filter as the console wants it. `events`: only these, if there are any. */
std::string logQuery(const LogFilter& f, const std::vector<std::string>& events, double from, double to, int page);

/** What a change was: the values before and after. */
struct AuditValues : Kept {
  struct Change {
    enum Kind : uint8_t { Update, Add, Remove } kind = Update;  // of a value, or to a list of them
    std::string property;  // "radio_table.channel"
    std::string item;      // which of several it is about: "5 GHz"
    std::string from, to;  // empty: there was nothing. Passwords and keys are never kept
    bool secret = false;
  };
  std::vector<Change> changes;
  std::string who, ip, platform;
};
/** "radio_table.channel" is the setting "Channel". */
std::string settingName(const std::string& property);
/** "DEVICE" is the part "Device". */
std::string sectionName(const std::string& id);
std::string categoryName(const std::string& category);
/** "CLIENT_ROAMED" is a "Wi-Fi Client Roamed". */
std::string eventName(const std::string& event);
/** Whether a setting is a password, a key or something else that must not be shown. */
bool secretSetting(const std::string& property);

/** Reading the answers. Each adds to what is there. */
namespace read {
void air(Json series, AirHistory& h);
void client(Json series, ClientHistory& h);
void sessions(Json data, Sessions& s);
void path(Json data, PathTimes& p);
void ears(Json data, const std::string& by, Ears& e);
void wifiClients(Json data, WifiClients& w);
void lines(Json series, LineUsage::Month month, LineUsage& u);
void macs(Json data, MacTable& m);
void plugs(Json data, PortHistory& p);  // the console's own list of them
void settle(PortHistory& p);            // puts them in order, and makes one of what was told twice
void values(Json data, AuditValues& v);
void counts(Json data, LogCounts& c);
LogEntry entry(Json e);
/** What an entry says about a port, or nothing. */
bool plug(const LogEntry& e, Json raw, PortEvent& p);
/** The changes of channels among the entries: from the audit, and from the log itself. */
void channels(Json data, ChannelChanges& c);
/** The answer about one of them. False if it wasn't about a channel. */
bool channelValues(Json data, ChannelChange& c);
}  // namespace read

}  // namespace net
