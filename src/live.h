#pragma once
// Keeps the picture of the network up to date. A few threads ask the console for one part at a time, each part as
// often as it changes, and every answer makes a new Net. Changes go the other way, one at a time and only when the
// person has confirmed them: see change.h for everything that can be changed.
#include <condition_variable>
#include <set>
#include <thread>

#include "air.h"
#include "change.h"
#include "http.h"
#include "model.h"
#include "past.h"

namespace net {

struct Sample {
  double t = 0;
  float down = 0, up = 0;  // bytes per second
};
struct LineSample {
  double t = 0;
  float down = 0, up = 0, latency = 0;
};

struct AirSample {  // percent of a radio's air time
  double t = 0;
  float sending = 0, receiving = 0, others = 0;
};

/** Something the app noticed by comparing two moments. */
struct Happening {
  enum Kind : uint8_t { Join, Leave, Move, Speed, Gear, Line, Software, Fresh, Changed };
  double t = 0;
  Kind kind = Join;
  int weight = 0;   // 1 worth a look, 2 something broke, 3 it works again
  std::string mac;  // the client or device it is about
  std::string text;
  int port = 0, was = 0;  // a changed link: which port, and its speed before
};

struct Cable {  // how fast a port runs for whoever is at the other end
  std::string who;     // a client or device, or "internet"
  int speed = 0;       // as fast as it has been
  double t = 0;        // when it last was
  int other = 0;       // slower than that now
  double since = 0;    // since then
  bool told = false;   // and that has been noted
};

struct History {
  std::deque<LineSample> internet;
  std::unordered_map<std::string, std::deque<Sample>> clients, devices;
  std::map<std::pair<std::string, int>, std::deque<Sample>> ports;
  std::map<std::pair<std::string, Band>, std::deque<AirSample>> air;
  std::vector<Happening> log;
  std::map<std::pair<std::string, int>, Cable> cables;  // by device and port
  std::map<std::string, std::string> versions;          // by device, and "network" for UniFi Network itself
  Neighbourhood hood;
};

/** Where answers come from: a console, or the demo. */
class Source {
 public:
  virtual ~Source() = default;
  virtual fc::HttpReply get(const std::string& path, int timeoutMs) = 0;
  /** A search, which is asked with POST because its filter goes in the body. */
  virtual fc::HttpReply ask(const std::string& path, const std::string& body, int timeoutMs) = 0;
  /** Changes something. Only change.cpp, policies.cpp, items.cpp and settings.cpp call this. */
  virtual fc::HttpReply send(fc::HttpsWriter::Method m, const std::string& path, const std::string& body) = 0;
  virtual bool demo() const { return false; }
  /** The address it is reached at. */
  virtual std::string address() const { return ""; }
  virtual int port() const { return 443; }
  /** The MACs of this PC, as the console knows it. */
  virtual std::vector<std::string> here() const { return {}; }
  /** The one of the adapter that has this address. */
  virtual std::string adapter(const std::string&) const { return ""; }
  /** Lets go of every question still open. Nothing is asked after this. */
  virtual void cancel() {}
  /** What happened before the app was opened, if the source can tell. */
  virtual void prime(History&) {}
};
std::unique_ptr<Source> demoSource();
std::unique_ptr<Source> consoleSource(const std::string& host, int port, const std::string& cert, const std::string& key);
/** The same answers, with stand-ins for every name and address. */
std::unique_ptr<Source> maskedSource(std::unique_ptr<Source> inner);

/** A change that is under way, or the last one. */
struct Changing {
  Change what;
  enum Phase : uint8_t { Sending, Waiting, Done, Failed, Unsure } phase = Sending;  // Waiting: accepted, but not in the console's data yet
  std::string text;
  double at = 0;
  bool works = true;  // false: it was applied, and doesn't do what it was for
  std::string noted;  // what was done, as the log has it. A client's name in it is the one it had before
};

struct Link {  // how it is going with the console
  enum Phase : uint8_t { Connecting, Live, Trouble, Refused, WrongCert } phase = Connecting;
  std::string text;   // what is wrong, in plain words
  double since = 0;   // when this phase began
  double good = 0;    // the last good answer
  double ms = 0;      // how long answers take
  int answers = 0;
};

class Live {
 public:
  /** `log` is the file that remembers what happened between runs, `hood` the one for the networks around; empty to keep nothing. `changed` is called from any thread. */
  Live(std::unique_ptr<Source> source, const std::wstring& log, std::function<void()> changed, const std::wstring& hood = L"");
  ~Live();
  Live(const Live&) = delete;
  Live& operator=(const Live&) = delete;

  std::shared_ptr<const Net> net() const;
  Link link() const;
  /** Someone is looking. When not, the console is asked much less often. */
  void visible(bool on);
  /** A page that needs a part (more often) says so every frame. */
  void want(const char* part, double every);
  /** Ask for everything again now. */
  void refresh();
  /** Changes something on the console. One at a time: false, and nothing done, while another is under way. */
  bool change(const Change& c);
  std::shared_ptr<const Changing> changing() const;
  /** A device was told to install firmware, and hasn't come back with it yet. */
  bool firmware() const;
  /** Marks a neighbouring network as known, or takes that back. This stays on this PC. */
  void know(const std::string& bssid, bool known);
  /** What the console remembers: usage and flows. */
  std::unique_ptr<Past> past;

  // The last hours, oldest first, starting with the sample just before `from`.
  std::vector<LineSample> internet(double from) const;
  std::vector<Sample> client(const std::string& mac, double from) const;
  std::vector<Sample> device(const std::string& mac, double from) const;
  std::vector<Sample> port(const std::string& mac, int idx, double from) const;
  std::vector<AirSample> air(const std::string& mac, Band b, double from) const;
  std::shared_ptr<const std::vector<Happening>> log() const;
  /** What was noticed since this was last asked. */
  std::vector<Happening> fresh();
  /** Tells this connection from the next. */
  const double began = fc::nowSec();

  /** How long the console takes between two measurements of the internet line, in seconds. */
  double beat() const;

  /** How long a computer's cable has to stay slower before that counts, in seconds. */
  static inline double patience = 600;
  /** How long the console gets to show a change it accepted, in seconds. */
  static inline double settling = 15;
  /** How long a device can take to install firmware before that counts as failed, in seconds. */
  static inline double installing = 900;
  /** How long it can take to begin with that. It has to download the firmware first. */
  static inline double starting = 300;

 private:
  struct Job {
    std::string name;
    std::function<std::string(const Net&)> path;
    double every, hidden;
    void (*read)(fc::Json, Net&);
    bool core = false;      // without it there is no picture
    bool onDemand = false;  // only while a page wants it
    double due = 0, wantedUntil = 0, wantedEvery = 0;
    double asked = 0;  // when it was, for what is known now
    bool busy = false;
    int fails = 0;
  };
  void work();
  void hand();
  void took(Job& j, const fc::HttpReply& r, const fc::JsonDoc& doc, double asked);
  void failed(Job& j, const fc::HttpReply& r, bool nonsense);
  void phase(Link::Phase p, const std::string& text);
  double pace(const Job& j) const;
  void record(const Net& n, const std::string& part, double t);
  void compare(const Net& was, const Net& is, const std::string& part, double t);
  void catchUp(const Net& n, double t);
  void watch(const Net& n, const Device& d, Port& p, double t);
  void newVersion(const std::string& mac, const std::string& name, const std::string& version);
  void keepHood(Net& n, bool now);
  std::string knownLine() const;
  void note(Happening::Kind kind, int weight, const std::string& mac, const std::string& text, double t = 0, int port = 0, int was = 0);

  std::unique_ptr<Source> source_;
  std::wstring logFile_, hoodFile_;
  std::function<void()> changed_;
  mutable std::mutex mu_;
  std::condition_variable wake_;
  bool stop_ = false, visible_ = true;
  double heldUntil_ = 0, beat_ = 1, keptAt_ = 0, hoodAt_ = 0, hereAt_ = -1e9;
  std::vector<Job> jobs_;
  std::shared_ptr<const Net> net_;
  std::shared_ptr<const std::vector<Happening>> log_;
  std::vector<Happening> fresh_;
  std::shared_ptr<const Changing> changing_;
  Link link_;
  History past_;
  bool caughtUp_ = false;
  std::unordered_map<std::string, double> informed_, rated_;  // when each device last reported, and when its uplink was measured
  struct Presence {
    double seen = 0;
    bool here = false;
    std::string at, name;
    int port = 0;
    double since = 0;
  };
  std::unordered_map<std::string, Presence> presence_;
  std::unordered_map<std::string, double> gone_;  // devices and lines that are down, and since when
  struct Install {
    std::string from, to;  // the builds
    double since = 0, takes = 0;
    bool begun = false;
  };
  std::unordered_map<std::string, Install> installs_;  // devices that were told to install firmware
  std::map<std::pair<std::string, int>, std::pair<double, int64_t>> errorsAt_;  // each port's error count an hour ago or less
  bool met_ = false;                              // the first list of clients is in
  std::vector<std::thread> threads_;
};

/** What the thing plugged into a port receives, and what it sends. */
inline double downOf(const Port& p) { return p.uplink ? p.rx : p.tx; }
inline double upOf(const Port& p) { return p.uplink ? p.tx : p.rx; }

}  // namespace net
