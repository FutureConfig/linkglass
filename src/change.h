#pragma once
// Everything Linkglass can change on a console, and how it does. Each change is about one thing, and is sent once,
// after the person has read what it will do and confirmed it. There is no other way to change anything: a new kind of
// change starts with a new line in the list below.
//
// They go through UniFi's official API, except for Wi-Fi and the last four, which use the API of the console's own web
// interface. That one isn't documented, but the official one has nothing for reconnecting, blocking or naming a client,
// or for its fixed IP, and it only takes a Wi-Fi network as a whole, which can reset settings it doesn't know.
#include "model.h"

namespace net {

class Source;

struct Change {
  enum Kind : uint8_t { Restart, PowerCycle, Wifi, Policy, Logging, Reporting, Internet, Reconnect, Access, Name, Address } kind = Restart;
  std::string id;    // a device's or a client's MAC, or the id of a Wi-Fi network or a policy
  int port = 0;
  bool on = false;   // what it should become, where that can be said
  std::string text;  // a client's new name or fixed IP; empty to do without
  std::optional<std::string> was = {};  // the one it had when the person was asked: if somebody else has changed it since, it stays
};

struct Outcome {
  enum How : uint8_t { Done, Already, Failed, Unsure } how = Failed;  // Unsure: it may have been changed, and nobody said so
  std::string text;
  bool top = false;  // for a client that is blocked: the console says that the policy comes before all others somebody made
};
/** Asks the console for what it needs to know, sends the change once, and looks at what came of it. */
Outcome apply(Source& s, const Net& n, const Change& c);
/** The rest of a change whose answer got lost, once the console's data shows that it was made. */
Outcome finish(Source& s, const Net& n, const Change& c);
/** Whether the console's own data shows it by now. */
bool shows(const Net& n, const Change& c);
/** Why a client still gets out although its policy is there, or doesn't although its policy is gone: another one decides. Or nothing. */
std::string overruled(const Net& n, const Change& c);

/** Why it can't be done, or nothing. */
std::string barred(const Net& n, const Change& c);
/** Whether the person has to type what it should become. */
inline bool typed(const Change& c) { return c.kind == Change::Name || c.kind == Change::Address; }
/** The name or fixed IP a client has now, as far as somebody has set one. */
std::string present(const Net& n, const Change& c);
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
/** What was done: "Study rack: restart requested". */
std::string noted(const Net& n, const Change& c, bool works = true);
/** A sentence about it, with its name in front: "Study rack: the console isn't responding." */
std::string named(const Net& n, const Change& c, std::string sentence);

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
