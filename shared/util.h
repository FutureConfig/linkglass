#pragma once
// Small things every FutureConfig app needs: UTF-8 text, JSON, files, clocks, and keeping a secret with
// Windows' own data protection. Nothing here knows which app it is in, except through setApp().
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace fc {

// ---- text -----------------------------------------------------------------------------------
std::wstring wide(std::string_view s);
std::string utf8(std::wstring_view w);
std::string fmt(const char* f, ...);
std::string lower(std::string_view s);
std::string upper(std::string_view s);
std::string trim(std::string_view s);
bool startsWith(std::string_view s, std::string_view head);
/** Compares names the way File Explorer does, so "Port 2" sorts before "Port 10". */
int compareNatural(const std::string& a, const std::string& b);
std::vector<std::string> split(std::string_view s, char sep);
std::string join(const std::vector<std::string>& v, std::string_view sep);
/** "a, b and c" */
std::string listOf(const std::vector<std::string>& v);
std::string plural(long long n, const char* one, const char* many);
/** How many characters there are in UTF-8. */
size_t lengthOf(std::string_view s);
/** Rows of cells as the text of a CSV file, so that a spreadsheet opens it as it is. */
std::string csv(const std::vector<std::vector<std::string>>& rows);

// ---- JSON: a parsed document, and views into it ----------------------------------------------
class Json;
class JsonDoc {
 public:
  /** Takes the text over. On bad input ok() is false and root() is null. */
  explicit JsonDoc(std::string text);
  JsonDoc(const JsonDoc&) = delete;
  JsonDoc& operator=(const JsonDoc&) = delete;
  /** Overwrites the text: an answer can hold passwords and keys, also ones that nobody asked for. */
  ~JsonDoc() { wipe(); }
  bool ok() const { return ok_; }
  Json root() const;
  size_t size() const { return text_.size(); }

 private:
  friend class Json;
  enum Type : uint8_t { Null, Bool, Num, Str, Arr, Obj };
  struct Node {
    Type type = Null;
    bool flag = false;
    double num = 0;
    std::string_view str, key;
    uint32_t next = 0;   // the next sibling, 0 for none
    uint32_t first = 0;  // the first child, 0 for none
    uint32_t count = 0;
  };
  void wipe();
  bool value(size_t& p, uint32_t at, int depth);
  bool string(size_t& p, std::string_view& out);
  void space(size_t& p) const;
  std::string text_;
  std::deque<std::string> unescaped_;
  std::vector<Node> nodes_;
  bool ok_ = false;
};

class Json {
 public:
  Json() = default;
  explicit operator bool() const { return node() != nullptr && node()->type != JsonDoc::Null; }
  bool isObj() const { return is(JsonDoc::Obj); }
  bool isArr() const { return is(JsonDoc::Arr); }
  bool isStr() const { return is(JsonDoc::Str); }
  bool isNum() const { return is(JsonDoc::Num); }
  /** A member of an object, or null if there is none. */
  Json operator[](std::string_view key) const;
  Json operator[](size_t i) const;
  size_t size() const { return node() ? node()->count : 0; }
  std::string_view key() const { return node() ? node()->key : std::string_view(); }
  /** Text; a number comes back as it was written. */
  std::string str(std::string_view fallback = {}) const;
  std::string_view view() const { return isStr() ? node()->str : std::string_view(); }
  /** A number, or text that holds one ("12.5", as UniFi writes PoE watts). */
  double num(double fallback = 0) const;
  int64_t i64(int64_t fallback = 0) const { return static_cast<int64_t>(std::clamp(num(static_cast<double>(fallback)), -4e18, 4e18)); }
  int i(int fallback = 0) const { return static_cast<int>(std::clamp(num(fallback), -2147483648.0, 2147483647.0)); }
  bool flag(bool fallback = false) const;
  std::vector<std::string> strings() const;

  struct It {
    const JsonDoc* d;
    uint32_t i;
    Json operator*() const;
    It& operator++();
    bool operator!=(const It& o) const { return i != o.i; }
  };
  It begin() const { return {doc_, node() ? node()->first : 0}; }
  It end() const { return {doc_, 0}; }

 private:
  friend class JsonDoc;
  Json(const JsonDoc* d, uint32_t i) : doc_(d), at_(i) {}
  const JsonDoc::Node* node() const { return doc_ && at_ ? &doc_->nodes_[at_] : nullptr; }
  bool is(JsonDoc::Type t) const { return node() && node()->type == t; }
  const JsonDoc* doc_ = nullptr;
  uint32_t at_ = 0;
};

/** Writes JSON. Commas look after themselves. */
class JsonOut {
 public:
  JsonOut& obj(std::string_view key = {}) { return open(key, '{'); }
  JsonOut& arr(std::string_view key = {}) { return open(key, '['); }
  JsonOut& end();
  JsonOut& s(std::string_view key, std::string_view v);
  JsonOut& n(std::string_view key, double v);
  JsonOut& b(std::string_view key, bool v);
  JsonOut& raw(std::string_view key, std::string_view json);
  const std::string& text() const { return out_; }
  /** Room for so many bytes at once, so that growing leaves no copies of a password behind. */
  JsonOut& room(size_t bytes) { return out_.reserve(bytes), *this; }
  /** The text itself rather than a copy, at the end. */
  std::string take() { return std::move(out_); }

 private:
  JsonOut& open(std::string_view key, char c);
  void lead(std::string_view key);
  void quote(std::string_view v);
  std::string out_, stack_;
  bool first_ = true;
};

// ---- files ----------------------------------------------------------------------------------
/** Names the app once at start-up: its settings live in %LOCALAPPDATA%\<name>. */
void setApp(const std::wstring& name);
/** The settings folder, made on first use. Tests point it elsewhere with setAppDir. */
std::wstring appDir();
void setAppDir(const std::wstring& dir);
bool readFile(const std::wstring& path, std::string& out);
/** Writes beside the file and swaps it in, so a crash never leaves half a file. */
bool writeFileAtomic(const std::wstring& path, std::string_view data);
bool appendFile(const std::wstring& path, std::string_view data);
/** One line in <settings folder>\log.txt. Never pass it a key, an address or a name. */
void logLine(const std::string& s);

// ---- clocks ---------------------------------------------------------------------------------
/** Seconds that only go forward, for animation and intervals. */
double nowSec();
/** Seconds since 1970, UTC. */
double unixNow();
struct Wall {
  int year, month, day, hour, minute, second, weekday;
};
Wall wallOf(double unixTime);
/** When the local day began that was `back` days before the one of this moment. */
double midnight(double unixTime, int back = 0);
/** "21:14" */
std::string clockOf(double unixTime, bool seconds = false);
/** "Today", "Yesterday", "Monday", "3 October" */
std::string dayOf(double unixTime);
/** The same in the middle of a sentence: "since yesterday". */
std::string dayIn(double unixTime);
/** "just now", "12 s ago", "4 min ago", "3 h ago", "2 days ago" */
std::string agoOf(double unixTime);
/** "41 d 6 h", "3 h 20 min", "52 s" */
std::string spanOf(double seconds);

// ---- hashes and secrets ---------------------------------------------------------------------
std::string sha256Hex(const void* data, size_t n);
std::string hex(const void* data, size_t n);
std::vector<uint8_t> unhex(std::string_view s);
uint64_t fnv64(std::string_view s, uint64_t seed = 1469598103934665603ull);
/** Encrypts for this Windows user on this PC (DPAPI). Empty on failure. */
std::string protect(std::string_view secret);
std::string unprotect(std::string_view hexBlob);
/** Overwrites the characters before letting go of them, also what a longer text has left behind the end. */
void wipe(std::string& s);
void wipe(std::wstring& s);

struct ComInit {
  HRESULT hr;
  ComInit() : hr(CoInitializeEx(nullptr, COINIT_MULTITHREADED)) {}
  ~ComInit() {
    if (SUCCEEDED(hr)) CoUninitialize();
  }
};
void nameThread(const wchar_t* name);

}  // namespace fc
