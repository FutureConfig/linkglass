#pragma once
// Everything Linkglass can change on a console, and how it does. Each change is about one thing, and is sent once,
// after the person has read what it will do and confirmed it. There is no other way to change anything: a new kind of
// change starts with a new line in the list below.
//
// Restarts, power cycles, firewall policies and DNS records go through UniFi's official API. For all the rest there is
// only the one of the console's own web interface, which isn't documented: the official one has nothing for it, or takes
// a thing only as a whole, which can reset settings it doesn't know.
#include <variant>

#include "model.h"

namespace net {

class Source;

/** Something on the console that is added, edited, switched or deleted as a whole. */
using Item = std::variant<Forward, DnsRecord, Detour, ContentFilter, Regions>;

/** A password on its way to the console. It is overwritten as soon as it has been sent, or when nobody needs it any more. */
class Secret {
 public:
  /** Takes it over: what was passed is overwritten. */
  explicit Secret(std::string& typed) : text_(typed) { fc::wipe(typed); }
  ~Secret() { fc::wipe(text_); }
  Secret(const Secret&) = delete;
  Secret& operator=(const Secret&) = delete;
  const std::string& text() const { return text_; }
  void forget() { fc::wipe(text_); }

 private:
  std::string text_;
};
/** What can be set for a port. A field that says more than one thing about it is in Port. */
struct PortSetup {
  std::string name;
  bool on = true;
  std::string poe;        // as in Port::poeMode
  std::string networkId;  // the untagged one. Empty: there is none
  Port::Tagged tagged = Port::All;
  std::vector<std::string> excluded;  // when Some, in order
  int speed = 0;                      // Mbps. 0: the two ends agree on one
  bool sameNetworks(const PortSetup& o) const { return networkId == o.networkId && tagged == o.tagged && (tagged != Port::Some || excluded == o.excluded); }
  /** A port that is off has no networks. */
  bool operator==(const PortSetup& o) const { return name == o.name && on == o.on && poe == o.poe && speed == o.speed && (!on || sameNetworks(o)); }
};
/** What can be set for a radio of an access point. */
struct RadioSetup {
  int channel = 0, width = 0;  // channel 0: the access point chooses
  std::string power;           // as in Radio::powerMode
  int dbm = 0;                 // for "custom"
  int floor = 0;               // clients with a weaker signal are disconnected, dBm. 0: none are
  bool operator==(const RadioSetup&) const = default;
};
/** Who gets into a Wi-Fi network, and when it is there. */
struct WifiSetup {
  Wlan::Lock lock = Wlan::Wpa2;
  std::vector<Hours> off;
  std::shared_ptr<Secret> password = {};  // the new one. Null: the one it has stays
  bool operator==(const WifiSetup& o) const { return lock == o.lock && sameTimes(off, o.off); }
};
using Setup = std::variant<PortSetup, RadioSetup, WifiSetup>;
PortSetup setupOf(const Net& n, const Port& p);
RadioSetup setupOf(const Radio& r);
WifiSetup setupOf(const Wlan& w);

struct Change {
  enum Kind : uint8_t {
    Restart, PowerCycle, QuickScan, FullScan, Locate, Led, Title, SpeedTest,           // a device
    Update, Revert, SetPort, SetRadio, SetWifi,                                        // its firmware; the settings of a port, a radio or a Wi-Fi network
    Wifi, Policy, Logging, Reporting, Create, Edit, Move, Remove, Exclude,             // a Wi-Fi network, a firewall policy, intrusion prevention
    Switch, Save, Delete,                                                              // an item. Save: a new one, or one that is edited
    Internet, Reconnect, Access, Name, Address, Note, Host, Limit, Lock, Type, Forget  // a client. All but the first need the console's record of it
  } kind = Restart;
  std::string id;    // a device's or a client's MAC, or the id of a Wi-Fi network, a policy or an item
  int port = 0;
  bool on = false;   // what it should become, where that can be said. For Create: it lets traffic through. For Exclude: added, or taken off the list
  std::string text;  // what is typed or chosen, empty to do without: a name, a fixed IP, a note, "off" for the LED, the MAC of an access point, a version
  std::optional<std::string> was = {};  // what it was when the person was asked: if somebody else has changed it since, it stays
  Band band = Band::None;               // the one to scan, or the radio's
  double since = 0;                     // when the results are from that a scan or a speed test is to replace
  std::shared_ptr<const net::Policy> rule = {};     // the policy to create, for the client `id` if it is about one, or what it is edited to
  std::shared_ptr<const net::Policy> before = {};   // for Edit: how the person was shown it. Null for a new one
  std::shared_ptr<const Setup> setup = {};          // for a port, a radio or a Wi-Fi network: what is set
  std::shared_ptr<const Setup> shown = {};          // and how the person was shown it
  std::shared_ptr<const Exclusion> exclusion = {};  // what intrusion prevention is to leave alone, or to look at again
  std::shared_ptr<const Item> item = {};            // what is switched or deleted, as the person was shown it, or what is saved
  std::shared_ptr<const Item> old = {};             // for Save: how the person was shown it. Null for a new one
  std::shared_ptr<const SpeedLimit> limit = {};     // without an id, one with these speeds is looked for, or made
  int64_t type = 0;                                 // the device type, by UniFi's number. 0: the one it has found itself
};
/** Has an access point measure its channels: one band as it is used now, or without one everything it can. */
Change scan(const Net& n, const std::string& ap, Band band = Band::None);
inline bool scans(const Change& c) { return c.kind == Change::QuickScan || c.kind == Change::FullScan; }
/** Measures how fast the internet connection is. */
Change speedTest(const Net& n);
/** Installs the firmware the console offers for a device, or with `back` the one it had before. */
Change installing(const Device& d, bool back = false);
/** The settings of a port, a radio or a Wi-Fi network, to be changed from how they are now. */
Change setting(const Net& n, const Device& d, const Port& p);
Change setting(const Device& d, const Radio& r);
Change setting(const Wlan& w);
inline bool aboutSetup(const Change& c) { return c.kind >= Change::Update && c.kind <= Change::SetWifi; }
/** Whether nothing has been changed yet about the settings or the policy somebody has open. */
bool untouched(const Change& c);
Change switching(const Item& i, bool on);
/** Without `old`, it is a new one. */
Change saving(const Item& i, const Item* old = nullptr);
Change deleting(const Item& i);
/** The id of the one that is listed and says the same, or nothing. */
std::string listedAs(const Net& n, const Item& i);
inline bool aboutItem(const Change& c) { return c.kind >= Change::Switch && c.kind <= Change::Delete; }
inline bool aboutPolicy(const Change& c) { return c.kind >= Change::Policy && c.kind <= Change::Remove; }
/** Whether it changes, or needs, what the console has on record about a client. */
inline bool aboutRecord(const Change& c) { return c.kind >= Change::Reconnect; }

struct Outcome {
  enum How : uint8_t { Done, Already, Failed, Unsure } how = Failed;  // Unsure: it may have been changed, and nobody said so
  std::string text;
  bool top = false;  // for a client that is blocked: the console says that the policy comes before all others somebody made
  bool looked = false;  // it has been looked at already: the console's lists don't tell whether a password is the new one
};
/** Asks the console for what it needs to know, sends the change once, and looks at what came of it. */
Outcome apply(Source& s, const Net& n, const Change& c);
/** The rest of a change whose answer got lost, once the console's data shows that it was made. */
Outcome finish(Source& s, const Net& n, const Change& c);
/** The parts of the console's data to read again. The first is the one that shows whether it was made. */
std::vector<std::string> parts(const Change& c);
/** For a change whose answer got lost: what else became different with it, or nothing. */
std::string beside(const Net& before, const Net& after, const Change& c);
/** Whether the console's own data shows it by now. */
bool shows(const Net& n, const Change& c);
/** What to say if it doesn't, although the console has accepted it. */
std::string unseen(const Net& n, const Change& c);
/** How the console's data looks then: "still reports the previous setting", or what fits something new or deleted. */
const char* asBefore(const Change& c);
/** Why traffic still passes although its policy is there, or doesn't although its policy is gone: another one decides. Or nothing. */
std::string overruled(const Net& n, const Change& c);

/** Why it can't be done, or nothing. */
std::string barred(const Net& n, const Change& c);
/** Whether the person has to type what it should become. */
inline bool typed(const Change& c) { return c.kind == Change::Title || (c.kind >= Change::Name && c.kind <= Change::Host); }
/** What somebody has set there by now, such as the name or fixed IP of a client. Empty if nobody has. */
std::string present(const Net& n, const Change& c);
/** A local DNS name to begin with, made of what a client is called and the domain of its network: "office-printer.home.arpa". */
std::string hostFor(const Net& n, const Client& k);
/** What is wrong with what was typed, or nothing. */
std::string invalid(const Net& n, const Change& c);
/** "Restart Study rack?" */
std::string question(const Net& n, const Change& c);
/** What will happen, and to whom. A sentence or two each. */
std::vector<std::string> effects(const Net& n, const Change& c);
/** Whether a client loses its own connection by it, for a while or for good. */
bool cutsOff(const Net& n, const Change& c, const std::string& mac);
/** What the button says: "Restart", "Disable". */
std::string verb(const Net& n, const Change& c);
/** While it is on its way: "Applying the change…", and once it has been accepted. */
std::string underWay(const Change& c, bool accepted);
/** What was done: "Study rack: restart requested". */
std::string noted(const Net& n, const Change& c, bool works = true);
/** A sentence about it, with its name in front: "Study rack: the console isn't responding." */
std::string named(const Net& n, const Change& c, std::string sentence);

/** Whether a policy lets in anyone on the internet. */
bool opensUp(const Net& n, const Policy& p);
/** Why only the name of a port can be changed from here, or nothing: it is an uplink, or on the way to the console. */
std::string fixedPort(const Net& n, const Device& d, const Port& p);
/** The name to send for what somebody typed: none for "Port 7", which a port is called without one, and nothing new if only spaces around it are different. */
std::string portName(const std::string& typed, const std::string& was);
/** Why only its name and PoE can be changed: it has a port profile. */
std::string profiled(const Port& p);
/** Why the password and security of a Wi-Fi network can't be changed from here, or nothing. */
std::string fixedLock(const Wlan& w);
/** The channels a radio can use at a width, as far as the country and the access point allow. */
std::vector<int> channelsFor(const Net& n, const Radio& r, int width);
/** The 20 MHz channels that a wider one takes up: 36, 40, 44 and 48 for channel 40 at 80 MHz. */
std::vector<int> channelsIn(Band b, int channel, int width);
/** How long a radio listens for radar before it uses a DFS channel: "a minute". */
const char* radarWait(int channel, int width);
/** How long the clients of a radio are without it after a change: "up to a minute", and longer where it listens for radar first. */
const char* radioOff(const Net& n, const Change& c);
/** "On", "Off", "24 V Passive" */
std::string poeName(const std::string& mode);
/** "Auto", "Medium", "20 dBm" */
std::string powerName(const RadioSetup& r);

/** An address or subnet as somebody typed it, for an exclusion. False if it is neither, or covers too much. */
bool targeted(std::string_view typed, Exclusion& e);
/** An address, subnet or range in one form: 192.168.30.0/24 also where any other address of that subnet stands. Anything else stays as it is. */
std::string canonical(const std::string& s);
/** What an exclusion is about: "203.0.113.9", "Things", or "all traffic". */
std::string targetOf(const Net& n, const Exclusion& e);

/** What Linkglass writes about each policy it makes out of a flow, and how the name of one ends. */
inline constexpr std::string_view kMade = "Created by Linkglass", kOwn = " (Linkglass)";
/** Whether Linkglass made it by itself, and not somebody in the editor. */
bool ours(const Policy& p);
Change removal(const Policy& p);
/** Saves what somebody has entered. Without `old`, it is a new one. */
Change editing(const Policy& p, const Policy* old = nullptr);
/** Puts a custom policy right after another one, or with an empty id in front of all those it can change places with. */
Change moving(const Net& n, const Policy& p, const std::string& behind);
/** The custom policies it can change places with, and itself, in their order: those for the same two zones, on the same side of the built-in ones. */
std::vector<const Policy*> movable(const Net& n, const Policy& p);
/** Whether two ends of a policy match the same. The console has several ways to write it. */
bool alike(const Match& a, const Match& b);
/** The policy on the console that already says what this one is to say, if Linkglass made it. Or null. */
const Policy* twinOf(const Net& n, const Policy& r);

/** How the names of the policies begin that Linkglass makes to keep a client off the internet. The client's MAC is in them too. */
inline constexpr std::string_view kBlock = "Block internet: ";
/** The MAC in the name of such a policy, or nothing if Linkglass didn't make it. */
std::string blockedIn(std::string_view policy);
/** The one for a client in the zone it is in now, or null. */
const Policy* blockOf(const Net& n, const std::string& mac);
/** One for another zone, where the client was when it was blocked. It has no effect as long as the client is elsewhere. */
const Policy* blockElsewhere(const Net& n, const std::string& mac);
/** Every device that hangs off this one, however far down. */
std::vector<const Device*> below(const Net& n, const std::string& mac);

}  // namespace net
