#include "util.h"

#include <bcrypt.h>
#include <dpapi.h>
#include <shlobj.h>
#include <shlwapi.h>

#include <charconv>
#include <cstdarg>

namespace fc {

// ---- text ------------------------------------------------------------------------------------
std::wstring wide(std::string_view s) {
  if (s.empty()) return {};
  int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
  std::wstring w(n, 0);
  MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
  return w;
}
std::string utf8(std::wstring_view w) {
  if (w.empty()) return {};
  int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
  std::string s(n, 0);
  WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
  return s;
}
std::string fmt(const char* f, ...) {
  va_list ap, ap2;
  va_start(ap, f);
  va_copy(ap2, ap);
  int n = _vscprintf(f, ap);
  va_end(ap);
  std::string s(n > 0 ? n : 0, 0);
  if (n > 0) vsnprintf(s.data(), s.size() + 1, f, ap2);
  va_end(ap2);
  return s;
}
std::string lower(std::string_view s) {
  std::wstring w = wide(s);
  if (!w.empty()) CharLowerBuffW(w.data(), static_cast<DWORD>(w.size()));
  return utf8(w);
}
std::string upper(std::string_view s) {
  std::wstring w = wide(s);
  if (!w.empty()) CharUpperBuffW(w.data(), static_cast<DWORD>(w.size()));
  return utf8(w);
}
std::string trim(std::string_view s) {
  auto sp = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
  while (!s.empty() && sp(s.front())) s.remove_prefix(1);
  while (!s.empty() && sp(s.back())) s.remove_suffix(1);
  return std::string(s);
}
bool startsWith(std::string_view s, std::string_view head) { return s.substr(0, head.size()) == head; }
int compareNatural(const std::string& a, const std::string& b) { return StrCmpLogicalW(wide(a).c_str(), wide(b).c_str()); }
std::vector<std::string> split(std::string_view s, char sep) {
  std::vector<std::string> out;
  size_t p = 0;
  while (p <= s.size()) {
    size_t q = s.find(sep, p);
    if (q == std::string_view::npos) q = s.size();
    out.emplace_back(s.substr(p, q - p));
    p = q + 1;
  }
  return out;
}
std::string join(const std::vector<std::string>& v, std::string_view sep) {
  std::string out;
  for (size_t i = 0; i < v.size(); i++) {
    if (i) out += sep;
    out += v[i];
  }
  return out;
}
std::string listOf(const std::vector<std::string>& v) {
  std::string out;
  for (size_t i = 0; i < v.size(); i++) {
    if (i) out += i + 1 == v.size() ? " and " : ", ";
    out += v[i];
  }
  return out;
}
size_t lengthOf(std::string_view s) {
  return static_cast<size_t>(std::count_if(s.begin(), s.end(), [](char x) { return (x & 0xC0) != 0x80; }));
}
std::string plural(long long n, const char* one, const char* many) { return fmt("%lld %s", n, n == 1 ? one : many); }
std::string csv(const std::vector<std::vector<std::string>>& rows) {
  std::string out = "\xEF\xBB\xBF";  // tells Excel that it is UTF-8
  for (const std::vector<std::string>& row : rows) {
    for (size_t i = 0; i < row.size(); i++) {
      std::string s = row[i];
      char* end = nullptr;
      strtod(s.c_str(), &end);
      // A name that begins like a formula would be run as one, and anybody can name their phone. A negative number is fine.
      if (!s.empty() && strchr("=+-@\t\r", s[0]) && end != s.c_str() + s.size()) s.insert(0, "'");
      if (s.find_first_of(",\"\r\n") != std::string::npos || (!s.empty() && (s.front() == ' ' || s.back() == ' '))) {
        std::string q = "\"";
        for (char c : s) q += c == '"' ? "\"\"" : std::string(1, c);
        s = q + "\"";
      }
      out += (i ? "," : "") + s;
    }
    out += "\r\n";
  }
  return out;
}

// ---- JSON ------------------------------------------------------------------------------------
JsonDoc::JsonDoc(std::string text) : text_(std::move(text)) {
  nodes_.reserve(text_.size() / 14 + 16);
  nodes_.emplace_back();  // 0 means "none"
  nodes_.emplace_back();
  size_t p = 0;
  if (text_.size() >= 3 && memcmp(text_.data(), "\xEF\xBB\xBF", 3) == 0) p = 3;
  ok_ = value(p, 1, 0);
  if (ok_) {
    space(p);
    ok_ = p == text_.size();
  }
  if (!ok_) nodes_.resize(1);
}
void JsonDoc::wipe() {
  ok_ = false;
  nodes_.clear();
  for (std::string& u : unescaped_) fc::wipe(u);
  unescaped_.clear();
  fc::wipe(text_);
}
Json JsonDoc::root() const { return ok_ ? Json(this, 1) : Json(); }
void JsonDoc::space(size_t& p) const {
  while (p < text_.size() && (text_[p] == ' ' || text_[p] == '\n' || text_[p] == '\r' || text_[p] == '\t')) p++;
}
bool JsonDoc::string(size_t& p, std::string_view& out) {
  if (p >= text_.size() || text_[p] != '"') return false;
  size_t from = ++p;
  while (p < text_.size() && text_[p] != '"' && text_[p] != '\\') p++;
  if (p >= text_.size()) return false;
  if (text_[p] == '"') {
    out = std::string_view(text_).substr(from, p - from);
    p++;
    return true;
  }
  // It can be a password. With all the room it can need from the start, no part of it stays behind somewhere when it grows.
  size_t end = p;
  while (end < text_.size() && text_[end] != '"') end += text_[end] == '\\' ? 2 : 1;
  std::string& s = unescaped_.emplace_back();
  s.reserve(std::min(end, text_.size()) - from);
  s.append(text_, from, p - from);
  auto hex4 = [&](uint32_t& v) {
    if (p + 4 > text_.size()) return false;
    v = 0;
    for (int i = 0; i < 4; i++) {
      char c = text_[p++];
      int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
      if (d < 0) return false;
      v = v * 16 + d;
    }
    return true;
  };
  while (p < text_.size() && text_[p] != '"') {
    char c = text_[p++];
    if (c != '\\') {
      s += c;
      continue;
    }
    if (p >= text_.size()) return false;
    c = text_[p++];
    if (c == 'n') s += '\n';
    else if (c == 't') s += '\t';
    else if (c == 'r') s += '\r';
    else if (c == 'b') s += '\b';
    else if (c == 'f') s += '\f';
    else if (c == 'u') {
      uint32_t v;
      if (!hex4(v)) return false;
      if (v >= 0xD800 && v < 0xDC00 && p + 1 < text_.size() && text_[p] == '\\' && text_[p + 1] == 'u') {
        p += 2;
        uint32_t lo;
        if (!hex4(lo)) return false;
        v = lo >= 0xDC00 && lo < 0xE000 ? 0x10000 + ((v - 0xD800) << 10) + (lo - 0xDC00) : 0xFFFD;
      } else if (v >= 0xD800 && v < 0xE000) {
        v = 0xFFFD;
      }
      if (v < 0x80) s += static_cast<char>(v);
      else if (v < 0x800) (s += static_cast<char>(0xC0 | v >> 6)) += static_cast<char>(0x80 | (v & 63));
      else if (v < 0x10000) ((s += static_cast<char>(0xE0 | v >> 12)) += static_cast<char>(0x80 | (v >> 6 & 63))) += static_cast<char>(0x80 | (v & 63));
      else (((s += static_cast<char>(0xF0 | v >> 18)) += static_cast<char>(0x80 | (v >> 12 & 63))) += static_cast<char>(0x80 | (v >> 6 & 63))) += static_cast<char>(0x80 | (v & 63));
    } else {
      s += c;
    }
  }
  if (p >= text_.size()) return false;
  p++;
  out = s;
  return true;
}
bool JsonDoc::value(size_t& p, uint32_t at, int depth) {
  if (depth > 64) return false;
  space(p);
  if (p >= text_.size()) return false;
  char c = text_[p];
  if (c == '{' || c == '[') {
    const bool obj = c == '{';
    const char close = obj ? '}' : ']';
    nodes_[at].type = obj ? Obj : Arr;
    p++;
    uint32_t prev = 0, count = 0;
    for (;;) {
      space(p);
      if (p >= text_.size()) return false;
      if (text_[p] == close) {
        p++;
        break;
      }
      if (count) {
        if (text_[p] != ',') return false;
        p++;
        space(p);
      }
      std::string_view key;
      if (obj) {
        if (!string(p, key)) return false;
        space(p);
        if (p >= text_.size() || text_[p] != ':') return false;
        p++;
      }
      uint32_t me = static_cast<uint32_t>(nodes_.size());
      nodes_.emplace_back();
      nodes_[me].key = key;
      if (prev) nodes_[prev].next = me;
      else nodes_[at].first = me;
      prev = me;
      count++;
      if (!value(p, me, depth + 1)) return false;
    }
    nodes_[at].count = count;
    return true;
  }
  if (c == '"') {
    std::string_view s;
    if (!string(p, s)) return false;
    nodes_[at].type = Str;
    nodes_[at].str = s;
    return true;
  }
  auto word = [&](const char* w, Type t, bool flag) {
    size_t n = strlen(w);
    if (text_.compare(p, n, w) != 0) return false;
    p += n;
    nodes_[at].type = t;
    nodes_[at].flag = flag;
    return true;
  };
  if (c == 't') return word("true", Bool, true);
  if (c == 'f') return word("false", Bool, false);
  if (c == 'n') return word("null", Null, false);
  double v = 0;
  auto r = std::from_chars(text_.data() + p, text_.data() + text_.size(), v);
  if (r.ec != std::errc() || r.ptr == text_.data() + p || !std::isfinite(v)) return false;
  size_t e = r.ptr - text_.data();
  nodes_[at].type = Num;
  nodes_[at].num = v;
  nodes_[at].str = std::string_view(text_).substr(p, e - p);
  p = e;
  return true;
}
Json Json::operator[](std::string_view key) const {
  if (!isObj()) return {};
  for (uint32_t i = node()->first; i; i = doc_->nodes_[i].next)
    if (doc_->nodes_[i].key == key) return Json(doc_, i);
  return {};
}
Json Json::operator[](size_t n) const {
  if (!isArr() && !isObj()) return {};
  uint32_t i = node()->first;
  while (i && n--) i = doc_->nodes_[i].next;
  return Json(doc_, i);
}
Json Json::It::operator*() const { return Json(d, i); }
Json::It& Json::It::operator++() {
  i = d->nodes_[i].next;
  return *this;
}
std::string Json::str(std::string_view fallback) const {
  if (isStr() || isNum()) return std::string(node()->str);
  return std::string(fallback);
}
double Json::num(double fallback) const {
  if (isNum()) return node()->num;
  if (isStr()) {
    double v;
    std::string_view s = node()->str;
    auto r = std::from_chars(s.data(), s.data() + s.size(), v);
    if (r.ec == std::errc() && r.ptr != s.data() && std::isfinite(v)) return v;
  }
  return fallback;
}
bool Json::flag(bool fallback) const { return is(JsonDoc::Bool) ? node()->flag : fallback; }
std::vector<std::string> Json::strings() const {
  std::vector<std::string> out;
  if (isArr())
    for (Json v : *this) out.push_back(v.str());
  return out;
}

JsonOut& JsonOut::open(std::string_view key, char c) {
  lead(key);
  out_ += c;
  stack_ += c == '{' ? '}' : ']';
  first_ = true;
  return *this;
}
JsonOut& JsonOut::end() {
  out_ += stack_.back();
  stack_.pop_back();
  first_ = false;
  return *this;
}
void JsonOut::lead(std::string_view key) {
  if (!first_) out_ += ',';
  first_ = false;
  if (!key.empty()) {
    quote(key);
    out_ += ':';
  }
}
void JsonOut::quote(std::string_view v) {
  out_ += '"';
  for (char c : v) {
    if (c == '"' || c == '\\') (out_ += '\\') += c;
    else if (c == '\n') out_ += "\\n";
    else if (static_cast<unsigned char>(c) < 32) out_ += fmt("\\u%04x", c);
    else out_ += c;
  }
  out_ += '"';
}
JsonOut& JsonOut::s(std::string_view key, std::string_view v) {
  lead(key);
  quote(v);
  return *this;
}
JsonOut& JsonOut::n(std::string_view key, double v) {
  lead(key);
  if (v == std::floor(v) && std::fabs(v) < 9e15) out_ += fmt("%lld", static_cast<long long>(v));
  else out_ += fmt(std::fabs(v) < 1e5 ? "%.6g" : "%.15g", v);  // a time with a fraction needs all its digits
  return *this;
}
JsonOut& JsonOut::b(std::string_view key, bool v) { return raw(key, v ? "true" : "false"); }
JsonOut& JsonOut::raw(std::string_view key, std::string_view json) {
  lead(key);
  out_ += json;
  return *this;
}

// ---- files -----------------------------------------------------------------------------------
namespace {
std::wstring g_appName = L"FutureConfig", g_appDir;
std::mutex g_fileMu;
}  // namespace
void setApp(const std::wstring& name) { g_appName = name; }
void setAppDir(const std::wstring& dir) {
  std::lock_guard<std::mutex> lk(g_fileMu);
  g_appDir = dir;
  CreateDirectoryW(dir.c_str(), nullptr);
}
std::wstring appDir() {
  std::lock_guard<std::mutex> lk(g_fileMu);
  if (g_appDir.empty()) {
    PWSTR p = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &p))) g_appDir = std::wstring(p) + L"\\" + g_appName;
    CoTaskMemFree(p);
    CreateDirectoryW(g_appDir.c_str(), nullptr);
  }
  return g_appDir;
}
bool readFile(const std::wstring& path, std::string& out) {
  HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
  if (f == INVALID_HANDLE_VALUE) return false;
  LARGE_INTEGER n{};
  GetFileSizeEx(f, &n);
  bool ok = n.QuadPart < (1ll << 30);
  out.resize(ok ? static_cast<size_t>(n.QuadPart) : 0);
  DWORD got = 0;
  if (ok && !out.empty()) ok = ReadFile(f, out.data(), static_cast<DWORD>(out.size()), &got, nullptr) && got == out.size();
  CloseHandle(f);
  return ok;
}
bool writeFileAtomic(const std::wstring& path, std::string_view data) {
  std::wstring tmp = path + L".new";
  HANDLE f = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
  if (f == INVALID_HANDLE_VALUE) return false;
  DWORD wr = 0;
  bool ok = WriteFile(f, data.data(), static_cast<DWORD>(data.size()), &wr, nullptr) && wr == data.size() && FlushFileBuffers(f);
  CloseHandle(f);
  if (ok) ok = MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
  if (!ok) DeleteFileW(tmp.c_str());
  return ok;
}
bool appendFile(const std::wstring& path, std::string_view data) {
  HANDLE f = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS, 0, nullptr);
  if (f == INVALID_HANDLE_VALUE) return false;
  DWORD wr = 0;
  bool ok = WriteFile(f, data.data(), static_cast<DWORD>(data.size()), &wr, nullptr) != 0;
  CloseHandle(f);
  return ok;
}
void logLine(const std::string& s) {
  static std::mutex mu;
  std::wstring path = appDir() + L"\\log.txt";
  std::lock_guard<std::mutex> lk(mu);
  WIN32_FILE_ATTRIBUTE_DATA a{};
  if (GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &a) && a.nFileSizeLow > 512 * 1024)
    MoveFileExW(path.c_str(), (path + L".old").c_str(), MOVEFILE_REPLACE_EXISTING);
  Wall w = wallOf(unixNow());
  appendFile(path, fmt("%04d-%02d-%02d %02d:%02d:%02d  ", w.year, w.month, w.day, w.hour, w.minute, w.second) + s + "\r\n");
}

// ---- clocks ----------------------------------------------------------------------------------
double nowSec() {
  static const double freq = [] {
    LARGE_INTEGER f;
    QueryPerformanceFrequency(&f);
    return static_cast<double>(f.QuadPart);
  }();
  LARGE_INTEGER c;
  QueryPerformanceCounter(&c);
  return c.QuadPart / freq;
}
double unixNow() {
  FILETIME ft;
  GetSystemTimePreciseAsFileTime(&ft);
  uint64_t t = static_cast<uint64_t>(ft.dwHighDateTime) << 32 | ft.dwLowDateTime;
  return static_cast<double>(t) / 1e7 - 11644473600.0;
}
Wall wallOf(double unixTime) {
  uint64_t t = static_cast<uint64_t>((unixTime + 11644473600.0) * 1e7);
  FILETIME ft{static_cast<DWORD>(t), static_cast<DWORD>(t >> 32)};
  SYSTEMTIME u{}, l{};
  FileTimeToSystemTime(&ft, &u);
  SystemTimeToTzSpecificLocalTime(nullptr, &u, &l);
  return {l.wYear, l.wMonth, l.wDay, l.wHour, l.wMinute, l.wSecond, l.wDayOfWeek};
}
std::string clockOf(double t, bool seconds) {
  Wall w = wallOf(t);
  return seconds ? fmt("%02d:%02d:%02d", w.hour, w.minute, w.second) : fmt("%02d:%02d", w.hour, w.minute);
}
static int dayNumber(const Wall& w) {  // days since some fixed day, by the calendar
  const int y = w.year - (w.month < 3), m = w.month + (w.month < 3 ? 9 : -3);
  return 365 * y + y / 4 - y / 100 + y / 400 + (m * 153 + 2) / 5 + w.day;
}
double midnight(double now, int back) {
  const Wall w = wallOf(now);
  const int day = dayNumber(w) - back;
  double t = std::floor(now) - w.hour * 3600 - w.minute * 60 - w.second - back * 86400.0;
  if (dayNumber(wallOf(t)) >= day && dayNumber(wallOf(t - 1)) < day) return t;
  // The clocks were changed in between, in some countries at midnight itself: look for the first second of that day.
  double before = t - 7200;
  for (t += 7200; t - before > 1;) {
    const double half = std::floor((before + t) / 2);
    (dayNumber(wallOf(half)) >= day ? t : before) = half;
  }
  return t;
}
std::string dayOf(double t) {
  static const char* const days[] = {"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"};
  static const char* const months[] = {"January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"};
  Wall w = wallOf(t), n = wallOf(unixNow());
  int d = dayNumber(n) - dayNumber(w);
  if (d == 0) return "Today";
  if (d == 1) return "Yesterday";
  if (d > 1 && d < 7) return days[w.weekday];
  std::string s = fmt("%d %s", w.day, months[std::clamp(w.month, 1, 12) - 1]);
  return w.year == n.year ? s : s + fmt(" %d", w.year);
}
std::string dayIn(double t) {
  const std::string s = dayOf(t);
  return s == "Today" || s == "Yesterday" ? lower(s) : s;
}
std::string agoOf(double t) {
  double d = unixNow() - t;
  if (d < 3) return "just now";
  if (d < 100) return fmt("%d s ago", static_cast<int>(d));
  if (d < 5400) return fmt("%d min ago", static_cast<int>(d / 60 + 0.5));
  if (d < 129600) return fmt("%d h ago", static_cast<int>(d / 3600 + 0.5));
  return fmt("%d days ago", static_cast<int>(d / 86400 + 0.5));
}
std::string spanOf(double s) {
  long long t = static_cast<long long>(std::max(0.0, s));
  if (t < 60) return fmt("%lld s", t);
  if (t < 3600) return t % 60 && t < 600 ? fmt("%lld min %lld s", t / 60, t % 60) : fmt("%lld min", t / 60);
  if (t < 86400) return fmt("%lld h %lld min", t / 3600, t / 60 % 60);
  return fmt("%lld d %lld h", t / 86400, t / 3600 % 24);
}

// ---- hashes and secrets ----------------------------------------------------------------------
std::string hex(const void* data, size_t n) {
  static const char* d = "0123456789abcdef";
  std::string s;
  s.reserve(n * 2);
  for (size_t i = 0; i < n; i++) {
    uint8_t b = static_cast<const uint8_t*>(data)[i];
    s += d[b >> 4];
    s += d[b & 15];
  }
  return s;
}
std::vector<uint8_t> unhex(std::string_view s) {
  std::vector<uint8_t> out;
  auto v = [](char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; };
  if (s.size() % 2) return out;
  for (size_t i = 0; i < s.size(); i += 2) {
    int a = v(s[i]), b = v(s[i + 1]);
    if (a < 0 || b < 0) return {};
    out.push_back(static_cast<uint8_t>(a << 4 | b));
  }
  return out;
}
std::string sha256Hex(const void* data, size_t n) {
  uint8_t h[32] = {};
  if (BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, static_cast<PUCHAR>(const_cast<void*>(data)), static_cast<ULONG>(n), h, 32) != 0) return {};
  return hex(h, 32);
}
uint64_t fnv64(std::string_view s, uint64_t seed) {
  for (char c : s) seed = (seed ^ static_cast<uint8_t>(c)) * 1099511628211ull;
  return seed;
}
namespace {
DATA_BLOB entropyBlob() {
  static const char e[] = "FutureConfig key store v1";
  return {sizeof(e) - 1, reinterpret_cast<BYTE*>(const_cast<char*>(e))};
}
}  // namespace
std::string protect(std::string_view secret) {
  DATA_BLOB in{static_cast<DWORD>(secret.size()), reinterpret_cast<BYTE*>(const_cast<char*>(secret.data()))}, out{}, e = entropyBlob();
  if (!CryptProtectData(&in, nullptr, &e, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) return {};
  std::string s = hex(out.pbData, out.cbData);
  LocalFree(out.pbData);
  return s;
}
std::string unprotect(std::string_view hexBlob) {
  std::vector<uint8_t> b = unhex(hexBlob);
  if (b.empty()) return {};
  DATA_BLOB in{static_cast<DWORD>(b.size()), b.data()}, out{}, e = entropyBlob();
  if (!CryptUnprotectData(&in, nullptr, &e, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) return {};
  std::string s(reinterpret_cast<char*>(out.pbData), out.cbData);
  SecureZeroMemory(out.pbData, out.cbData);
  LocalFree(out.pbData);
  return s;
}
void wipe(std::string& s) {
  s.resize(s.capacity());
  SecureZeroMemory(s.data(), s.size());
  s.clear();
}
void wipe(std::wstring& s) {
  s.resize(s.capacity());
  SecureZeroMemory(s.data(), s.size() * sizeof(wchar_t));
  s.clear();
}
void nameThread(const wchar_t* name) { SetThreadDescription(GetCurrentThread(), name); }

}  // namespace fc
