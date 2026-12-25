#include "update.h"

#include <winhttp.h>

#include <array>
#include <condition_variable>

namespace fc {

// ---- versions -------------------------------------------------------------------------------
std::string Version::text() const { return ok() ? fmt("%d.%d.%d", a, b, c) : std::string(); }
Version versionFrom(std::string_view s) {
  if (!s.empty() && (s[0] == 'v' || s[0] == 'V')) s.remove_prefix(1);
  int part[3] = {}, n = 0;
  for (const std::string& p : split(s, '.')) {
    if (n == 3 || p.empty() || p.size() > 6 || p.find_first_not_of("0123456789") != std::string::npos) return {};
    part[n++] = atoi(p.c_str());
  }
  return n == 3 ? Version{part[0], part[1], part[2]} : Version{};
}
Version versionIn(const std::wstring& exe) {
  DWORD none = 0;
  const DWORD n = GetFileVersionInfoSizeW(exe.c_str(), &none);
  if (!n) return {};
  std::vector<uint8_t> all(n);
  VS_FIXEDFILEINFO* f = nullptr;
  UINT size = 0;
  if (!GetFileVersionInfoW(exe.c_str(), 0, n, all.data()) || !VerQueryValueW(all.data(), L"\\", reinterpret_cast<void**>(&f), &size) || !f || size < sizeof *f || f->dwSignature != 0xFEEF04BD) return {};
  return {HIWORD(f->dwFileVersionMS), LOWORD(f->dwFileVersionMS), HIWORD(f->dwFileVersionLS)};
}

// ---- small things ---------------------------------------------------------------------------
namespace {
constexpr size_t kMost = 64u << 20;  // an exe is a few MB

const wchar_t kFresh[] = L".new-version", kOld[] = L".old-version";  // after the name of the exe

bool exists(const std::wstring& path) { return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES; }
std::string nameOf(const std::wstring& path) { return utf8(path.substr(path.find_last_of(L'\\') + 1)); }
/** When a file was written, and its size: that tells it from others with the same name before or after it. (A USB stick can use the number of a file again.) Zeros if there is none. */
using Written = std::array<DWORD, 4>;
Written writtenAt(const std::wstring& path) {
  WIN32_FILE_ATTRIBUTE_DATA d{};
  if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &d)) return {};
  return {d.ftLastWriteTime.dwHighDateTime, d.ftLastWriteTime.dwLowDateTime, d.nFileSizeHigh, d.nFileSizeLow};
}
/** Tries for three seconds, or until it has been `enough`: whoever checks new files for viruses can hold on to one for a moment. Returns 0 or Windows' error. */
DWORD patiently(const std::function<bool()>& act, const std::function<bool()>& enough = {}) {
  for (int i = 0;; i++) {
    if (act()) return 0;
    const DWORD e = GetLastError();
    if (i == 20 || (e != ERROR_SHARING_VIOLATION && e != ERROR_ACCESS_DENIED && e != ERROR_LOCK_VIOLATION) || (enough && enough())) return e ? e : ERROR_GEN_FAILURE;
    Sleep(150);
  }
}
DWORD moveFile(const std::wstring& from, const std::wstring& to, DWORD how = 0, const std::function<bool()>& enough = {}) {
  return patiently([&] { return MoveFileExW(from.c_str(), to.c_str(), MOVEFILE_WRITE_THROUGH | how) != 0; }, enough);
}
/** Under its own name from the start: nothing is done with it before it has been read again. */
bool save(const std::wstring& path, const std::string& data) {
  const HANDLE f = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
  if (f == INVALID_HANDLE_VALUE) return false;
  DWORD n = 0;
  const bool ok = WriteFile(f, data.data(), static_cast<DWORD>(data.size()), &n, nullptr) && n == data.size() && FlushFileBuffers(f);
  const DWORD e = GetLastError();
  return CloseHandle(f), SetLastError(e), ok;
}
/** Copies that run from the same exe take turns with the files beside it. */
struct Turn {
  Turn(const std::wstring& exe, DWORD most) {
    const std::string name = lower(utf8(exe));
    h_ = CreateMutexW(nullptr, FALSE, (L"Local\\update-" + wide(sha256Hex(name.data(), name.size()))).c_str());
    const DWORD r = h_ ? WaitForSingleObject(h_, most) : WAIT_OBJECT_0;
    mine = r == WAIT_OBJECT_0 || r == WAIT_ABANDONED;  // abandoned: the one before has crashed
  }
  ~Turn() {
    if (h_ && mine) ReleaseMutex(h_);
    if (h_) CloseHandle(h_);
  }
  Turn(const Turn&) = delete;
  Turn& operator=(const Turn&) = delete;
  bool mine;

 private:
  HANDLE h_;
};
std::string inWords(DWORD e) {
  switch (e) {
    case ERROR_WINHTTP_NAME_NOT_RESOLVED:
    case ERROR_WINHTTP_CANNOT_CONNECT: return "GitHub can't be reached.";
    case ERROR_WINHTTP_TIMEOUT: return "GitHub didn't answer in time.";
    case ERROR_WINHTTP_CONNECTION_ERROR: return "The connection to GitHub was closed.";
    case ERROR_WINHTTP_SECURE_FAILURE: return "A secure connection to GitHub couldn't be established.";
    default: return fmt("Windows error %lu.", e);
  }
}
/** "2026-12-25T05:11:51Z" */
double timeOf(const std::string& iso) {
  int y = 0, mo = 0, d = 0, h = 0, mi = 0, s = 0;
  if (sscanf_s(iso.c_str(), "%4d-%2d-%2dT%2d:%2d:%2dZ", &y, &mo, &d, &h, &mi, &s) != 6 || y < 2000) return 0;
  const SYSTEMTIME t{static_cast<WORD>(y), static_cast<WORD>(mo), 0, static_cast<WORD>(d), static_cast<WORD>(h), static_cast<WORD>(mi), static_cast<WORD>(s), 0};
  FILETIME f;
  if (!SystemTimeToFileTime(&t, &f)) return 0;
  return static_cast<double>((static_cast<uint64_t>(f.dwHighDateTime) << 32) | f.dwLowDateTime) / 1e7 - 11644473600.0;
}
/** "<64 hex digits>  linkglass.exe", or nothing. */
std::string sumIn(const std::string& text) {
  const size_t n = std::min(text.find_first_not_of("0123456789abcdefABCDEF"), text.size());
  return n == 64 ? lower(text.substr(0, 64)) : std::string();
}

struct Answer {
  int status = 0;        // 0: none, see error
  bool limited = false;  // too many requests came from this network
  std::string body, error;
  std::string said() const {
    if (!status) return error;
    if (status == HTTP_STATUS_PROXY_AUTH_REQ) return "The proxy server of this network asks for a password.";
    return limited ? "Too many requests to GitHub from this network. Try again in an hour." : fmt("GitHub answered with HTTP status %d.", status);
  }
};
struct Release {
  Version version;
  double published = 0;
  size_t size = 0;   // of its exe, or 0 if it has none
  bool sum = false;  // its checksum is there
};
struct Closing {
  void operator()(void* h) const { WinHttpCloseHandle(h); }
};
using Handle = std::unique_ptr<void, Closing>;
}  // namespace

// ---- the thread that does it ------------------------------------------------------------------
struct Updater::Work {
  From from;
  Version mine;
  std::wstring exe, fresh, old;  // the usual name of this copy, and what a new one and one from before are called beside it
  Written own{};                 // the file this copy runs from
  std::function<void()> changed;

  std::mutex mu;  // for all of these
  std::condition_variable wake;
  std::shared_ptr<const Update> state = std::make_shared<Update>();
  bool automatic = false, wantCheck = false, wantInstall = false, dropped = false, off = false;
  HINTERNET open = nullptr;  // the request that is under way

  std::mutex placing;  // held while the exe is replaced, so that nothing ends halfway
  std::wstring aside;  // with it: what this copy is called since it made way

  template <typename F>
  void put(F change) {
    {
      std::lock_guard<std::mutex> lk(mu);
      auto next = std::make_shared<Update>(*state);
      change(*next);
      state = std::move(next);
      if (off) return;
    }
    changed();
  }
  bool stopped() {
    std::lock_guard<std::mutex> lk(mu);
    return off;
  }

  void run();
  bool check();
  void install();
  bool place();
  bool back();
  std::string obstacle() const;
  bool latest(Release& r, std::string& why);
  Answer get(const std::string& url, const wchar_t* headers, size_t most, const std::function<void(size_t)>& more = {});
  bool tidy() const;
};

/** One GET. Without TLS only to this PC, for tests with a stand-in for GitHub. */
Answer Updater::Work::get(const std::string& url, const wchar_t* headers, size_t most, const std::function<void(size_t)>& more) {
  Answer out;
  const std::wstring u = wide(url);
  URL_COMPONENTS c{sizeof c};
  c.dwHostNameLength = c.dwUrlPathLength = c.dwExtraInfoLength = static_cast<DWORD>(-1);
  const bool good = WinHttpCrackUrl(u.c_str(), 0, 0, &c) != 0 && c.lpszHostName && c.lpszUrlPath;
  const std::wstring host = good ? std::wstring(c.lpszHostName, c.dwHostNameLength) : std::wstring(), path = good ? std::wstring(c.lpszUrlPath) : std::wstring();
  const bool tls = c.nScheme == INTERNET_SCHEME_HTTPS;
  if (!good || (!tls && (c.nScheme != INTERNET_SCHEME_HTTP || host != L"127.0.0.1"))) return out.error = "This address isn't allowed.", out;

  const Handle session(WinHttpOpen(wide(from.name + "/" + from.version).c_str(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
  const Handle connection(session ? WinHttpConnect(session.get(), host.c_str(), c.nPort, 0) : nullptr);
  HINTERNET r = connection ? WinHttpOpenRequest(connection.get(), L"GET", path.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, tls ? WINHTTP_FLAG_SECURE : 0) : nullptr;
  if (!r) return out.error = inWords(GetLastError()), out;
  DWORD without = WINHTTP_DISABLE_COOKIES;
  WinHttpSetOption(r, WINHTTP_OPTION_DISABLE_FEATURE, &without, sizeof without);
  WinHttpSetTimeouts(r, 10000, 10000, 15000, 30000);
  {
    std::lock_guard<std::mutex> lk(mu);
    if (off || dropped) return WinHttpCloseHandle(r), out;
    open = r;
  }
  DWORD status = 0, n = sizeof status;
  if (!WinHttpSendRequest(r, headers, static_cast<DWORD>(-1), WINHTTP_NO_REQUEST_DATA, 0, 0, 0) || !WinHttpReceiveResponse(r, nullptr) ||
      !WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &status, &n, WINHTTP_NO_HEADER_INDEX)) {
    out.error = inWords(GetLastError());
  } else {
    wchar_t rest[16] = L"";
    n = sizeof rest;
    out.limited = status == 429 || (status == 403 && WinHttpQueryHeaders(r, WINHTTP_QUERY_CUSTOM, L"x-ratelimit-remaining", rest, &n, WINHTTP_NO_HEADER_INDEX) && !wcscmp(rest, L"0"));
    DWORD length = 0;
    n = sizeof length;
    if (!WinHttpQueryHeaders(r, WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &length, &n, WINHTTP_NO_HEADER_INDEX)) length = 0;
    for (DWORD some = 1, got = 0; status == 200 && some && out.error.empty();) {
      if (!WinHttpQueryDataAvailable(r, &some)) {
        out.error = inWords(GetLastError());
      } else if (out.body.size() + some > most) {
        out.error = "GitHub sent more than expected.";
      } else if (some) {
        const size_t had = out.body.size();
        out.body.resize(had + some);
        if (!WinHttpReadData(r, out.body.data() + had, some, &got)) out.error = inWords(GetLastError());
        out.body.resize(had + got);
        if (more) more(out.body.size());
      } else if (out.body.size() < length) {  // WinHTTP says nothing about an end that came too soon
        out.error = inWords(ERROR_WINHTTP_CONNECTION_ERROR);
      }
    }
    if (out.error.empty()) out.status = static_cast<int>(status);
  }
  std::lock_guard<std::mutex> lk(mu);
  if (open) WinHttpCloseHandle(std::exchange(open, nullptr));  // unless whoever ends all this was first
  return out;
}

/** Asks for the latest release. A tag that isn't "v" and a version doesn't count as one. False if there was no answer. */
bool Updater::Work::latest(Release& r, std::string& why) {
  Answer a = get(from.latest, L"Accept: application/vnd.github+json\r\nX-GitHub-Api-Version: 2022-11-28\r\n", 4u << 20);
  if (a.status == 404) return true;  // there hasn't been a release yet
  if (a.status != 200) return why = a.said(), false;
  const JsonDoc d(std::move(a.body));
  const Json j = d.root();
  if (!d.ok() || !j.isObj()) return why = "GitHub's answer couldn't be read.", false;
  const std::string tag = j["tag_name"].str();
  const Version v = versionFrom(tag);
  if (tag != "v" + v.text() || j["draft"].flag() || j["prerelease"].flag()) return true;
  r.version = v;
  r.published = timeOf(j["published_at"].str());
  for (const Json f : j["assets"]) {
    const std::string name = f["name"].str();
    const double size = f["size"].num();
    if (name == from.file && size > 0 && size <= static_cast<double>(kMost)) r.size = static_cast<size_t>(size);
    if (name == from.file + ".sha256") r.sum = true;
  }
  return true;
}

/** Why this copy can't be replaced by another one, or nothing. */
std::string Updater::Work::obstacle() const {
  const std::wstring dir = exe.substr(0, exe.find_last_of(L'\\'));
  const size_t up = dir.find_last_of(L'\\');
  if (up != std::wstring::npos && !_wcsicmp(dir.c_str() + up + 1, L"build") && exists(dir.substr(0, up) + L"\\build.cmd") && exists(dir.substr(0, up) + L"\\src\\version.h"))
    return "This copy was built from source. Build the new version the same way.";
  // A file has to be written beside the exe, and the exe renamed, if nobody has done that already. Another program that has it open right now doesn't count.
  auto can = [](const std::wstring& path, DWORD access, DWORD share, DWORD how, DWORD flags) {
    const HANDLE f = CreateFileW(path.c_str(), access, share, nullptr, how, flags, nullptr);
    if (f == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_SHARING_VIOLATION || GetLastError() == ERROR_FILE_NOT_FOUND;
    return CloseHandle(f), true;
  };
  const bool both = can(exe + L".test", GENERIC_WRITE, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE) && can(exe, DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, OPEN_EXISTING, 0);
  return both ? "" : from.name + " isn't allowed to change files in " + utf8(dir) + ".";
}

/** Whether GitHub had an answer. */
bool Updater::Work::check() {
  put([](Update& u) { u.checking = true; });
  Release r;
  std::string why;
  const bool answered = latest(r, why), newer = r.version > mine;
  const std::string stuck = !newer ? "" : r.size && r.sum ? obstacle() : "This release has no files for an update.";
  if (answered && !r.version.ok()) why = "No release was found.";
  put([&](Update& u) {
    u.checking = false;
    if (answered) {
      u.phase = newer ? Update::Available : r.version.ok() ? Update::Latest : Update::Unknown;
      u.version = newer ? r.version.text() : "", u.published = newer ? r.published : 0;
      u.checked = unixNow(), u.stuck = stuck, u.text = why;
    } else if (u.phase != Update::Failed) {  // what is known already stays true
      if (u.phase != Update::Available) u.phase = Update::Unknown;
      u.text = why;
    }
  });
  return answered;
}

/** This copy takes its usual name again, if it has made way and nothing is there any more. */
bool Updater::Work::back() {
  if (aside.empty() || exists(exe) || moveFile(aside, exe)) return false;
  return aside.clear(), true;
}

/** Gives the usual name to the new file. If that can't be done, this copy keeps it. */
bool Updater::Work::place() {
  if (!exists(exe)) return !moveFile(fresh, exe);  // somebody has renamed this copy
  const DWORD kind = GetFileAttributesW(exe.c_str());
  const bool fixed = kind != INVALID_FILE_ATTRIBUTES && (kind & FILE_ATTRIBUTE_READONLY);
  if (fixed) SetFileAttributesW(exe.c_str(), kind & ~FILE_ATTRIBUTE_READONLY);  // nothing takes the place of such a file
  auto enough = [this] { return stopped(); };
  auto other = [this] {  // another name for this copy. The version before it can still have the first one, and run in another window
    std::wstring s = old;
    for (int i = 2; !DeleteFileW(s.c_str()) && exists(s); i++) s = old + L"-" + std::to_wstring(i);
    return s;
  };

  // With a second name for this copy, the usual one can go to the new file in a single step.
  std::wstring to = other();
  DWORD no = CreateHardLinkW(to.c_str(), exe.c_str(), nullptr) ? 0 : ERROR_INVALID_FUNCTION;
  if (!no) {
    no = moveFile(fresh, exe, MOVEFILE_REPLACE_EXISTING, enough);
    if (no) to = other();  // versions of Windows that don't allow this may not let go of a second name either, for as long as the program runs
  }
  // Not every drive has second names. There this copy makes way first, and comes back if the new one can't follow. Until one
  // of them has done that, there is no app under this name. So it only begins once nobody holds on to the new one.
  auto free = [this] {
    const HANDLE f = CreateFileW(fresh.c_str(), DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    return f != INVALID_HANDLE_VALUE && CloseHandle(f);
  };
  if (no && no != ERROR_SHARING_VIOLATION && !stopped() && !patiently(free, enough) && !moveFile(exe, to, 0, enough)) {
    no = moveFile(fresh, exe, 0, enough);
    if (no) moveFile(to, exe);
  }
  if (!no || !exists(exe)) aside = to;
  if (no && fixed) SetFileAttributesW(exe.c_str(), kind);
  return !no;
}

void Updater::Work::install() {
  auto fail = [&](const std::string& why) {
    put([&](Update& u) {
      const bool wanted = !std::exchange(dropped, false);
      u.phase = wanted ? Update::Failed : Update::Available, u.text = wanted ? why : "", u.part = 0;
    });
  };
  put([](Update& u) { u.phase = Update::Downloading, u.text.clear(), u.part = 0; });
  {
    std::lock_guard<std::mutex> hold(placing);
    back();
  }
  std::string why = obstacle();
  if (!why.empty()) return fail(why);

  // The last check can be a day old. Since then the release may have been taken back, or followed by another.
  Release r;
  if (!latest(r, why)) return fail(why);
  if (r.version <= mine) return fail("It is no longer the latest release.");
  if (!r.size || !r.sum) return fail("This release has no files for an update.");
  const std::string version = r.version.text(), file = from.releases + "/download/v" + version + "/" + from.file;
  put([&](Update& u) { u.version = version, u.published = r.published; });

  const Answer sum = get(file + ".sha256", L"Accept: application/octet-stream\r\n", 4096);
  if (sum.status != 200) return fail(sum.said());
  const std::string want = sumIn(sum.body);
  if (want.empty()) return fail("The checksum of this release couldn't be read.");
  auto right = [&](const std::string& s) { return s.size() == r.size && sha256Hex(s.data(), s.size()) == want; };
  auto there = [&] {  // another copy that runs has done it
    std::string is;
    return readFile(exe, is) && right(is);
  };
  const bool done = there();
  Answer a;
  if (!done) {
    size_t shown = 0;
    a = get(file, L"Accept: application/octet-stream\r\n", r.size, [&](size_t got) {
      if (got - shown < r.size / 100 && got < r.size) return;
      shown = got;
      put([&](Update& u) { u.part = static_cast<float>(got) / static_cast<float>(r.size); });
    });
    if (a.status != 200) return fail(a.said());
  }
  bool wanted = true;
  put([&](Update& u) {
    if ((wanted = !dropped)) u.phase = Update::Installing, u.part = 1;
  });
  if (!wanted) return fail("");
  if (!done) {
    // Nothing is replaced before this is known to be what was published.
    if (!right(a.body)) return fail("The download doesn't match the published checksum.");
    const Turn turn(exe, 15000);
    if (!turn.mine) return fail("Another window of " + from.name + " is installing an update.");
    if (!there()) {
      auto enough = [this] { return stopped(); };
      std::string saved;
      Version is;
      if (patiently([&] { return save(fresh, a.body); }, enough) || patiently([&] { return readFile(fresh, saved); }, enough) || saved != a.body) why = "The download couldn't be saved.";
      else if (patiently([&] { return (is = versionIn(fresh)).ok(); }, enough) || is != r.version) why = "The download isn't version " + version + ".";
      std::lock_guard<std::mutex> hold(placing);
      const bool ends = stopped();
      if (why.empty() && !ends && !place()) why = "Windows didn't let the new version be put in place." + (exists(exe) ? std::string() : " This copy is now called " + nameOf(aside) + ".");
      DeleteFileW(fresh.c_str());
      if (!why.empty()) return fail(why);
      if (ends) return;
    }
  }
  put([](Update& u) { u.phase = Update::Installed; });
}

/** Deletes what an update leaves behind. A copy that made way can only go once it has ended: false if something is still there. */
bool Updater::Work::tidy() const {
  const Turn turn(exe, 0);
  if (!turn.mine) return false;
  DeleteFileW(fresh.c_str());
  WIN32_FIND_DATAW f;
  const HANDLE find = FindFirstFileW((old + L"*").c_str(), &f);
  if (find == INVALID_HANDLE_VALUE) return true;
  const std::wstring dir = exe.substr(0, exe.find_last_of(L'\\') + 1);
  bool gone = true;
  do gone &= DeleteFileW((dir + f.cFileName).c_str()) != 0;
  while (FindNextFileW(find, &f));
  FindClose(find);
  return gone;
}

void Updater::Work::run() {
  nameThread(L"update");
  const double start = nowSec();
  double due = start + from.first;
  bool left = !tidy();
  std::unique_lock<std::mutex> lk(mu);
  for (;;) {
    auto now = [&] { return automatic && nowSec() >= due; };
    // A wait doesn't go on while the PC sleeps, so it is never a long one.
    const bool was = automatic;
    const double most = left ? 0.5 : was ? std::clamp(due - nowSec(), 0.0, 600.0) : 600.0;
    wake.wait_for(lk, std::chrono::duration<double>(most), [&] { return off || wantCheck || wantInstall || automatic != was || now(); });
    if (off) return;
    if (left) {
      lk.unlock();
      left = !tidy() && nowSec() < start + 20;
      lk.lock();
    }
    const Update::Phase p = state->phase;
    const bool place = std::exchange(wantInstall, false) && (p == Update::Available || p == Update::Failed), ask = std::exchange(wantCheck, false) || now();
    if (p == Update::Installed) due = nowSec() + from.again;  // all that is left is to start it
    if (p == Update::Installed || (!place && !ask)) continue;
    lk.unlock();
    bool answered = true;
    if (place) install();
    else answered = check();
    lk.lock();
    due = nowSec() + (answered ? from.again : from.retry);
  }
}

// ---- from outside -------------------------------------------------------------------------------
Updater::Updater(From from, const std::wstring& exe, std::function<void()> changed) : w_(std::make_shared<Work>()) {
  w_->mine = versionFrom(from.version);
  w_->from = std::move(from);
  w_->exe = exe, w_->fresh = exe + kFresh, w_->old = exe + kOld, w_->own = writtenAt(exe);
  w_->changed = std::move(changed);
  thread_ = std::thread([w = w_] { w->run(); });
}
Updater::~Updater() { end(); }
/** True if this copy had to take its name back: something has taken the new version away. */
bool Updater::end() {
  {
    std::lock_guard<std::mutex> lk(w_->mu);
    w_->off = true;
    if (w_->open) WinHttpCloseHandle(std::exchange(w_->open, nullptr));
  }
  w_->wake.notify_all();
  // Closing a request ends it at once, other than while Windows looks up a name. The thread has a hold on all it needs.
  if (thread_.joinable()) {
    if (WaitForSingleObject(thread_.native_handle(), 3000) == WAIT_OBJECT_0) thread_.join();
    else thread_.detach();
  }
  std::lock_guard<std::mutex> hold(w_->placing);
  return w_->back();
}
void Updater::automatic(bool on) {
  {
    std::lock_guard<std::mutex> lk(w_->mu);
    w_->automatic = on;
  }
  w_->wake.notify_all();
}
void Updater::check() {
  {
    std::lock_guard<std::mutex> lk(w_->mu);
    w_->wantCheck = true;
  }
  w_->wake.notify_all();
}
void Updater::install() {
  {
    std::lock_guard<std::mutex> lk(w_->mu);
    w_->wantInstall = true;
  }
  w_->wake.notify_all();
}
void Updater::cancel() {
  std::lock_guard<std::mutex> lk(w_->mu);
  if (w_->state->phase != Update::Downloading) return;
  w_->dropped = true;
  if (w_->open) WinHttpCloseHandle(std::exchange(w_->open, nullptr));
}
std::shared_ptr<const Update> Updater::state() const {
  std::lock_guard<std::mutex> lk(w_->mu);
  return w_->state;
}
Updater::Started Updater::start(const std::wstring& arguments, int show) {
  if (end()) return Back;
  const Work& w = *w_;
  const std::wstring line = L"\"" + w.exe + L"\" " + arguments + (arguments.empty() ? L"" : L" ") + L"--updated=" + wide(w.from.version);
  STARTUPINFOW si{sizeof si};
  si.dwFlags = STARTF_USESHOWWINDOW, si.wShowWindow = static_cast<WORD>(show);
  PROCESS_INFORMATION p{};
  SetErrorMode(GetErrorMode() | SEM_FAILCRITICALERRORS);  // the new one takes this over: if it needs something this Windows doesn't have, it ends at once instead of waiting behind a box
  const DWORD no = patiently([&] {
    std::wstring own = line;  // Windows may write into it
    return CreateProcessW(w.exe.c_str(), own.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &p) != 0;
  });
  if (!no) {
    AllowSetForegroundWindow(p.dwProcessId);
    DWORD code = 0;
    const bool over = WaitForSingleObject(p.hProcess, static_cast<DWORD>(w.from.watch * 1000)) == WAIT_OBJECT_0 && GetExitCodeProcess(p.hProcess, &code);
    CloseHandle(p.hThread), CloseHandle(p.hProcess);
    if (over && code) Sleep(1000);  // a virus scanner ends a program first, and then takes its file
    if ((!over || code < 0x80000000) && exists(w.exe)) return New;  // it runs, or somebody has closed it again
  }
  // It has crashed, this PC only runs programs it knows, or a virus scanner has taken it.
  const Turn turn(w.exe, 15000);
  if (const Written is = writtenAt(w.exe); is == w.own && is != Written{}) return Back;  // another window has done it
  const std::wstring was = w.aside.empty() ? w.old : w.aside;
  return exists(was) && !moveFile(was, w.exe, MOVEFILE_REPLACE_EXISTING) ? Back : Neither;
}

// ---- this program ---------------------------------------------------------------------------------
std::wstring thisExe() {
  static const std::wstring exe = [] {
    std::wstring s(32768, L'\0');
    s.resize(GetModuleFileNameW(nullptr, s.data(), static_cast<DWORD>(s.size())));
    return s;
  }();
  return exe;
}
std::wstring argumentsOf(std::wstring_view all) {
  const bool quoted = !all.empty() && all[0] == L'"';
  const size_t end = quoted ? all.find(L'"', 1) : all.find_first_of(L" \t");
  std::wstring s(end == std::wstring_view::npos ? std::wstring_view() : all.substr(end + 1));
  for (size_t at; (at = s.find(L"--updated=")) != std::wstring::npos;) s.erase(at, std::min(s.find_first_of(L" \t", at), s.size()) - at);
  const size_t first = s.find_first_not_of(L" \t");
  return first == std::wstring::npos ? L"" : s.substr(first, s.find_last_not_of(L" \t") + 1 - first);
}

}  // namespace fc
