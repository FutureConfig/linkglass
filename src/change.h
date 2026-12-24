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

/** A policy to create. It is written down the way the console's own are read. */
struct Rule {
  Policy policy;
  Hours hours;
};

/** Something on the console that is added, edited, switched or deleted as a whole. */
using Item = std::variant<Forward, DnsRecord, Detour, ContentFilter, Regions>;

struct Change {
  enum Kind : uint8_t {
    Restart, PowerCycle, QuickScan, FullScan, Locate, Led, Title, SpeedTest,           // a device
    Wifi, Policy, Logging, Reporting, Create, Remove, Exclude,                         // a Wi-Fi network, a firewall policy, intrusion prevention
    Switch, Save, Delete,                                                              // an item. Save: a new one, or one that is edited
    Internet, Reconnect, Access, Name, Address, Note, Host, Limit, Lock, Type, Forget  // a client. All but the first need the console's record of it
  } kind = Restart;
  std::string id;    // a device's or a client's MAC, or the id of a Wi-Fi network, a policy or an item
  int port = 0;
  bool on = false;   // what it should become, where that can be said. For Create: it lets traffic through. For Exclude: added, or taken off the list
  std::string text;  // what is typed or chosen, empty to do without: a name, a fixed IP, a note, "off" for the LED, the MAC of an access point
  std::optional<std::string> was = {};  // what it was when the person was asked: if somebody else has changed it since, it stays
  Band band = Band::None;               // the one to scan
  double since = 0;                     // when the results are from that a scan or a speed test is to replace
  std::shared_ptr<const Rule> rule = {};            // the policy to create, for the client `id` if it is about one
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
Change switching(const Item& i, bool on);
/** Without `old`, it is a new one. */
Change saving(const Item& i, const Item* old = nullptr);
Change deleting(const Item& i);
/** The id of the one that is listed and says the same, or nothing. */
std::string listedAs(const Net& n, const Item& i);
inline bool aboutItem(const Change& c) { return c.kind >= Change::Switch && c.kind <= Change::Delete; }
/** Whether it changes, or needs, what the console has on record about a client. */
inline bool aboutRecord(const Change& c) { return c.kind >= Change::Reconnect; }

struct Outcome {
  enum How : uint8_t { Done, Already, Failed, Unsure } how = Failed;  // Unsure: it may have been changed, and nobody said so
  std::string text;
  bool top = false;  // for a client that is blocked: the console says that the policy comes before all others somebody made
};
/** Asks the console for what it needs to know, sends the change once, and looks at what came of it. */
Outcome apply(Source& s, const Net& n, const Change& c);
/** The rest of a change whose answer got lost, once the console's data shows that it was made. */
Outcome finish(Source& s, const Net& n, const Change& c);
/** The parts of the console's data to read again. The first is the one that shows whether it was made. */
std::vector<std::string> parts(const Change& c);
/** Whether the console's own data shows it by now. */
bool shows(const Net& n, const Change& c);
/** What to say if it doesn't, although the console has accepted it. */
std::string unseen(const Net& n, const Change& c);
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

/** An address or subnet as somebody typed it, for an exclusion. False if it is neither, or covers too much. */
bool targeted(std::string_view typed, Exclusion& e);
/** What an exclusion is about: "203.0.113.9", "Things", or "all traffic". */
std::string targetOf(const Net& n, const Exclusion& e);

/** What Linkglass writes about each policy it makes, and how the name of one ends that was made out of a flow. */
inline constexpr std::string_view kMade = "Created by Linkglass", kOwn = " (Linkglass)";
/** Whether Linkglass made it. It deletes no others. */
bool ours(const Policy& p);
/** Deletes one of those. */
Change removal(const Policy& p);
/** The policy on the console that already says what this one is to say, if Linkglass made it. Or null. */
const Policy* twinOf(const Net& n, const Rule& r);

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
