// New versions of the app: the bar that offers one, the part of Settings about them, and when to start again.
#include "../app.h"
#include "update.h"

#include <shellapi.h>

namespace app {
namespace {
using U = fc::Update;
constexpr float kBar = 52;
constexpr double kSoon = 0.5;  // seconds in which a click is still meant for what was there before
const std::string kReleases = "https://github.com/" APP_REPO "/releases";

std::unique_ptr<fc::Updater> g_updater;
std::shared_ptr<const U> g_is = std::make_shared<U>();  // this frame's
std::string g_was;           // the version this one has replaced, until somebody has read it
bool g_byItself = false;     // this run may look for one without being told to, if the settings allow it
bool g_looks = false;        // and has begun to
bool g_now = false;          // "Restart Now" was clicked
U::Phase g_later = U::Idle;  // "Not Now" was clicked then, about what the check at that time had found
double g_laterAt = 0;
double g_since = -1, g_gone = -1;  // when what can be clicked changed, and when the bar was put away

void open(const std::string& url) {
  if (!background) ShellExecuteW(nullptr, L"open", fc::wide(url).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}
void openNotes(const std::string& version) { open(kReleases + "/tag/v" + version); }
std::string released() {  // " yesterday", " on 3 December"
  if (g_is->published <= 0) return "";
  const std::string day = fc::dayIn(g_is->published);
  return (day == "today" || day == "yesterday" ? " " : " on ") + day;
}
enum class Says : uint8_t { Nothing, Newer, Updated };
Says says() {
  switch (g_is->phase) {
    case U::Available:
    case U::Failed:
      if (g_is->phase != g_later || g_is->checked != g_laterAt) return Says::Newer;
      break;
    case U::Downloading:
    case U::Installing:
    case U::Installed: return Says::Newer;
    default: break;
  }
  return g_was.empty() ? Says::Nothing : Says::Updated;
}
void install() { g_later = U::Idle, g_updater->install(); }
/** Until when a restart would interrupt something or lose something that was typed, or nothing if it wouldn't. */
const char* busy() {
  const auto c = live ? live->changing() : nullptr;
  if (connecting()) return "once you are connected";
  if (confirming() || (c && (c->phase == net::Changing::Sending || c->phase == net::Changing::Waiting))) return "when the current change is finished";
  if (exporting() || !IsWindowEnabled(G.hwnd)) return "when the file is saved";
  if (live && live->firmware()) return "when the firmware is installed";
  return telling() ? "in a moment" : nullptr;
}
}  // namespace

void startUpdates(bool byItself, const std::string& standIn, const std::string& was) {
  g_byItself = byItself;
  if (was != APP_VERSION) g_was = was;
  if (!*APP_REPO || (background && standIn.empty())) return;
  fc::Updater::From from{APP_NAME, APP_EXE ".exe", APP_VERSION, "https://api.github.com/repos/" APP_REPO "/releases/latest", kReleases};
  if (!standIn.empty()) from.latest = standIn + "/repos/" APP_REPO "/releases/latest", from.releases = standIn + "/" APP_REPO "/releases";
  g_updater = std::make_unique<fc::Updater>(std::move(from), fc::thisExe(), [] { poke(); });
}
void stopUpdates() { g_updater.reset(); }
void startNewVersion(int show) {
  if (!g_updater) return;  // Windows is going down
  const auto how = g_updater->start(fc::argumentsOf(GetCommandLineW()), show);
  g_updater.reset();
  if (how == fc::Updater::New || background) return;
  MessageBoxW(nullptr, how == fc::Updater::Back ? L"The new version of " APP_WIDE(APP_NAME) L" couldn't be started. Version " APP_WIDE(APP_VERSION) L" is back in its place."
                                                : L"The new version of " APP_WIDE(APP_NAME) L" couldn't be started. Please download it again from github.com/" APP_WIDE(APP_REPO) L"/releases.",
              APP_WIDE(APP_NAME), MB_ICONWARNING);
}

bool updates() {
  if (!g_updater) return false;
  if (g_byItself && !g_looks && live) g_looks = true, g_updater->automatic(cfg.updates);  // the first page has no Settings to turn this off
  if (auto u = g_updater->state(); u != g_is) {
    const bool other = u->phase != g_is->phase || u->version != g_is->version;
    if (other) g_since = fc::nowSec();
    if (other || u->checking != g_is->checking || u->checked != g_is->checked || u->text != g_is->text) dirty(2);
    g_is = std::move(u);
  }
  return g_is->phase == U::Installed && (g_now || !busy());
}

float updateBarH() { return says() == Says::Nothing ? 0 : kBar + kGap; }

void updateBar(R& a) {
  const Says what = says();
  static Says before = Says::Nothing;
  const double t = fc::nowSec();
  if (what != before) before = what, g_since = t;
  const R r{a.x, a.b() - kBar, a.w, kBar};
  if (what == Says::Nothing) {
    if (t - g_gone < kSoon) std::erase_if(in.clicks, [&](const Click& c) { return r.has(c.x, c.y); });  // the second half of a double click
    return;
  }
  const U& u = *g_is;
  const bool newer = what == Says::Newer, failed = newer && u.phase == U::Failed, going = newer && !failed && u.phase != U::Available;
  const std::string name = APP_NAME " " + u.version;
  a.h -= kBar + kGap;
  card(r, 10, col(pal::panel), failed ? col(pal::bad, 0.45f) : acc(pal::cyan, 0.45f));

  const float x = r.x + 42;
  float right = r.r() - 11;
  auto act = [&](const char* label, int style = B_PLAIN) {  // from the right end to the left
    const float w = buttonW(label, style);
    right -= w + 8;
    return button({right + 8, r.cy() - 15, w, 30}, label, style) && t - g_since > kSoon;
  };
  std::string title;
  std::vector<std::string> sub;  // the first one there is room for
  if (going) {
    title = (u.phase == U::Downloading ? "Downloading " : u.phase == U::Installing ? "Installing " : "Restarting with ") + name;
    sub = {APP_NAME " restarts when it is installed. Your settings are kept.", APP_NAME " restarts when it is installed."};
    if (const char* until = u.phase == U::Installed && !g_now ? busy() : nullptr) {
      title = name + " is installed", sub = {APP_NAME " restarts " + std::string(until) + "."};
      if (act("Restart Now", B_GO)) g_now = true;
    }
    if (u.phase == U::Downloading && act("Cancel")) g_updater->cancel();
    Dyn d;
    if (u.phase == U::Downloading) {
      textC(right - 3, r.cy(), F_BODY, col(pal::text2), fc::fmt("%.0f%%", std::floor(u.part * 100)), 2);
      bar({right - 210, r.cy() - 2, 160, 4}, u.part, acc(pal::cyan));
      right -= 224;
    }
    spinner(r.x + 22, r.cy(), 7, acc(pal::cyan));
    moving();
  } else if (newer) {
    if (act("Not Now")) g_later = u.phase, g_laterAt = u.checked, g_gone = t, dirty(2);
    if (failed) {
      title = name + " couldn't be installed", sub = {u.text + " You still have " APP_VERSION ".", u.text};
      const float rest = right - (buttonW("Try Again", B_GO) + 8) - (buttonW("Download Page") + 8) - x;
      if (textW(F_SMALL, u.text) <= rest && act("Download Page")) openNotes(u.version);  // the reason goes first
      if (act("Try Again", B_GO)) install();
    } else if (!u.stuck.empty()) {
      title = name + " is available", sub = {"You have " APP_VERSION ". " + u.stuck, u.stuck};
      if (act("Download Page", B_GO)) openNotes(u.version);
    } else {
      title = name + " is available";
      sub = {"You have " APP_VERSION ". " APP_NAME " restarts to install it."};
      if (const std::string day = released(); !day.empty()) sub.insert(sub.begin(), "Released" + day + ". " + sub[0]);
      if (act("What's New")) openNotes(u.version);
      if (act("Install Update", B_GO)) install();
    }
  } else {
    title = APP_NAME " was updated to " APP_VERSION, sub = {"The previous version was " + g_was + "."};
    if (act("OK", B_GO)) g_was.clear(), g_gone = t, dirty(2);
    if (act("What's New")) openNotes(APP_VERSION);
  }
  if (failed) mark(r.x + 22, r.cy(), 2);
  else if (!going) icon(newer ? "M8 2.500v8M4.500 7.200L8 10.700l3.500-3.500M3 13.500h10" : "M3 8.500l3.300 3.300L13 4.800", r.x + 14, r.cy() - 8, 16, acc(newer ? pal::cyan : pal::green), 1.5f);
  const float w = right - x;
  size_t i = 0;
  while (i + 1 < sub.size() && textW(F_SMALL, sub[i]) > w) i++;
  text(x, r.y + 8, F_BOLD, col(pal::text), fit(F_BOLD, title, w));
  text(x, r.y + 27, F_SMALL, col(pal::dim), fit(F_SMALL, sub[i], w));
}

float updateSettings(float x, float y, float w, bool& close) {
  const float top = y;
  const U& u = *g_is;
  const std::string name = APP_NAME " " + u.version;
  const int font = g_byItself ? F_SMALL : F_BODY;
  if (g_byItself) {
    if (checkbox(x, y + 1, "Check Automatically", cfg.updates)) {
      cfg.updates = !cfg.updates, saveSettings(), dirty(2);
      if (g_updater) g_updater->automatic(cfg.updates);
    }
    y += 25;
  }
  std::string s;
  switch (u.phase) {
    case U::Idle: s = "Not checked yet."; break;
    case U::Latest: s = "Up to date. Checked " + fc::agoOf(u.checked) + "."; break;
    case U::Unknown: s = u.text + (u.checked > 0 ? " Last checked " + fc::agoOf(u.checked) + "." : ""); break;
    case U::Available:
      s = name + " is available" + (released().empty() ? "" : ", released" + released()) + ".";
      for (const std::string& more : {u.stuck, u.text})
        if (!more.empty()) s += " " + more;
      break;
    case U::Downloading: s = "Downloading " + name + "\xE2\x80\xA6"; break;
    case U::Installing: s = "Installing " + name + "\xE2\x80\xA6"; break;
    case U::Installed: s = name + " is installed."; break;
    case U::Failed: s = name + " couldn't be installed. " + u.text; break;
  }
  if (u.checking) s = "Checking for a new version\xE2\x80\xA6";
  y += para({x, y, w, 60}, font, u.phase == U::Unknown && !u.checking ? acc(pal::warn) : col(g_byItself ? pal::dim : pal::text), s, g_byItself ? 17.f : 19.f) + (g_byItself ? 5 : 7);
  auto act = [&](const char* label, bool can = true) {  // one that can't be used now keeps its place, so that the next one doesn't come under the pointer
    float lw = 0;
    const bool hit = can ? link(x, y, font, label, acc(pal::cyan), &lw) : (lw = text(x, y, font, col(pal::soft), label), false);
    x += lw + 18;
    return hit && fc::nowSec() - g_since > kSoon;
  };
  const bool offered = u.phase == U::Available || u.phase == U::Failed;
  if (u.phase == U::Downloading) {
    if (act("Cancel")) g_updater->cancel();
  } else if (u.phase == U::Installing || u.phase == U::Installed) {
  } else if (offered && u.stuck.empty()) {
    if (act(u.phase == U::Failed ? "Try Again" : "Install Update", !u.checking)) install(), close = true;
  } else if (act("Check Now", !u.checking) && g_updater) {
    g_updater->check();
  }
  if (act(u.version.empty() ? "All Releases" : "What's New")) u.version.empty() ? open(kReleases) : openNotes(u.version);
  return y + 17 - top;
}

}  // namespace app
