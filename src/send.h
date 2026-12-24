#pragma once
// What change.cpp and items.cpp have in common: reading a setting right before it is changed, the console's answer in
// words, and the look at what else became different. Nothing outside those two needs this, but for the invented console,
// which copies what it is given with the same copy().
#include "change.h"
#include "live.h"

namespace net::sending {

/** Where the official API is, and the two of the console's own web interface. */
inline const std::string O = "/proxy/network/integration/v1/", A = "/proxy/network/api/s/default/", V = "/proxy/network/v2/api/site/default/";

struct Stop {  // thrown when it can't go on, before anything was sent
  std::string why;
};
struct Wiped {  // some answers hold a password: they are overwritten when they are let go of, whatever the reason
  void operator()(fc::JsonDoc* d) const { d->wipe(), delete d; }
};
using Doc = std::unique_ptr<fc::JsonDoc, Wiped>;
/** Reads something the change depends on. `gone`: what to say if the console doesn't have it. */
Doc fetch(Source& s, const std::string& path, const std::string& gone = "");
/** The list in an answer: some come as they are, some in an envelope. */
inline fc::Json listIn(const fc::JsonDoc& d) { return d.root()["data"].isArr() ? d.root()["data"] : d.root(); }
/** The one of a list that has this id. */
fc::Json byId(const fc::JsonDoc& d, const std::string& id);
/** What a change was answered with, in words. The answer can hold the whole object, a password with it, and isn't kept. */
Outcome answered(fc::HttpReply r);
/** Where the console's site is in the official API. */
std::string site(Source& s);

void copy(fc::JsonOut& o, std::string_view key, fc::Json v);
/** The same object with "enabled" as wanted, without the parts that only the console writes. */
std::string enabled(fc::Json was, bool on);

using Matters = std::function<bool(std::string_view name)>;  // whether a setting should have stayed as it was
/** The settings that differ between two readings of one thing, by name. */
std::vector<std::string> differences(fc::Json a, fc::Json b, const Matters& matters);
/** After a change was accepted: what else became different, which should be nothing. It has been made by now, whatever comes of looking. */
std::string sideEffects(Source& s, const std::string& path, const std::string& what, fc::Json before, const std::function<fc::Json(const fc::JsonDoc&)>& find, const Matters& matters);

inline std::string quoted(const std::string& s) { return "\xE2\x80\x9C" + s + "\xE2\x80\x9D"; }
/** Somebody else was quicker. */
inline std::string changedSince(const std::string& what) { return what + " has been changed on the console in the meantime. Check it and try again."; }

}  // namespace net::sending

/** Port forwards, DNS records, policy-based routes, content filters and region blocking. change.h says what each of these is for. */
namespace net::items {

Outcome send(Source& s, const Net& n, const Change& c);
std::vector<std::string> parts(const Change& c);
bool shows(const Net& n, const Change& c);
/** Whether it became something else than it was, and than it should. */
bool astray(const Net& n, const Change& c);
std::string barred(const Net& n, const Change& c);
std::string invalid(const Net& n, const Change& c);
std::string verb(const Change& c);
/** "Port forward Jellyfin" */
std::string subject(const Change& c);
std::string question(const Change& c);
std::string noted(const Change& c);
std::vector<std::string> effects(const Net& n, const Change& c);

}  // namespace net::items
