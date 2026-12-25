#pragma once
// Keeps an app up to date from the releases of its repository on GitHub.
//
// Shortly after the start, and once a day, it asks GitHub for the latest release, unless that is switched off. A newer
// version is only offered. install() asks again, downloads the exe of that release, and puts it in place of this copy
// if it is the file that was published: it has the size GitHub lists, the SHA-256 published beside it in
// <file>.sha256, and that version in its own details. Windows doesn't let a running program be overwritten. But its file
// can have a second name, and then the usual one can go to the new file in a single step, so that there is an app under
// that name at every moment. start() then starts the new one, which deletes the old one.
//
// All it sends is the app's name and version. It asks at the two addresses the app was built with, and nothing in an
// answer says where to go next, apart from GitHub's redirect to where it keeps the files of a release.
#include "util.h"

#include <compare>
#include <thread>

namespace fc {

struct Version {
  int a = -1, b = 0, c = 0;
  bool ok() const { return a >= 0; }
  auto operator<=>(const Version&) const = default;
  std::string text() const;
};
/** "1.2.3", with or without a v before it. Anything else isn't a version. */
Version versionFrom(std::string_view s);
/** The version a program says it is, in its own details. For the one this is called from, that is always the version it was started with. */
Version versionIn(const std::wstring& exe);

struct Update {  // where it stands
  enum Phase : uint8_t {
    Idle,         // nobody has asked yet
    Latest,       // there is no newer one
    Unknown,      // nobody knows: `text` says why
    Available,    // there is a newer one. This copy can't be replaced if `stuck` says why, and `text` why the last check had no answer
    Downloading,  // `part` of it
    Installing,
    Installed,  // in place, for start() to start
    Failed,     // `text` says why. This copy is as it was
  } phase = Idle;
  bool checking = false;
  std::string version;   // the newer one
  double published = 0;  // when it was released
  double checked = 0;    // when GitHub last had an answer
  std::string text, stuck;
  float part = 0;
};

class Updater {
 public:
  struct From {
    std::string name;      // the app's
    std::string file;      // what its releases call the exe
    std::string version;   // of this copy
    std::string latest;    // where GitHub describes the latest release
    std::string releases;  // the page with all of them, which their files are under
    double first = 5, again = 86400, retry = 1800;  // seconds until the first check, the next one, and the next one after no answer
    double watch = 10;                              // for how long start() looks after the new version, in seconds
  };
  /** `exe` is this copy. `changed` is called from another thread whenever state() is another one. */
  Updater(From from, const std::wstring& exe, std::function<void()> changed);
  /** Drops a download, but never stops halfway through replacing the exe. */
  ~Updater();
  Updater(const Updater&) = delete;
  Updater& operator=(const Updater&) = delete;

  /** Whether it asks without being told to. Off until this is called. */
  void automatic(bool on);
  void check();
  void install();
  /** Drops the download. The new version is still offered. */
  void cancel();
  std::shared_ptr<const Update> state() const;

  enum Started : uint8_t {
    New,      // it runs
    Back,     // Windows doesn't start it, or it crashed at once. This copy is in its place again
    Neither,  // the same, but this copy couldn't take its place again
  };
  /** Ends all this and starts the exe that is in place now, with `arguments` and with --updated=<this version>, so that it knows what it follows. */
  Started start(const std::wstring& arguments, int show);

 private:
  bool end();
  struct Work;
  std::shared_ptr<Work> w_;
  std::thread thread_;
};

/** This program's own exe. */
std::wstring thisExe();
/** What came after the program in a command line, without what start() has added to it. */
std::wstring argumentsOf(std::wstring_view commandLine);

}  // namespace fc
