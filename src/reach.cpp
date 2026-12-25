#include "util.h"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <iphlpapi.h>
#include <icmpapi.h>

#include <condition_variable>
#include <mutex>
#include <set>
#include <thread>

#include "reach.h"
#include "rules.h"

namespace net {

/** Shared with the thread that asks, which may still wait for an answer when nobody wants it any more. */
struct Ping::Work {
  uint32_t ip = 0;
  bool valid = false;
  std::function<void()> news;
  std::function<float()> pretend;
  std::mutex mu;
  std::condition_variable wake;
  std::shared_ptr<const State> state = std::make_shared<State>();
  double looked = fc::nowSec();
  bool stop = false;

  /** One question. -1 if nothing answers it within a second. */
  float ask(HANDLE icmp) const {
    char data[32] = {};
    uint8_t answer[256];
    const double from = fc::nowSec();
    const DWORD n = IcmpSendEcho(icmp, htonl(ip), data, sizeof data, nullptr, answer, sizeof answer, 1000);
    const float took = static_cast<float>((fc::nowSec() - from) * 1000);
    const auto* r = reinterpret_cast<const ICMP_ECHO_REPLY*>(answer);
    if (!n || r->Status != IP_SUCCESS) return -1;  // this also comes from a router that finds nobody there
    // Windows only counts whole milliseconds, and the time measured here has the way through Windows in it.
    return std::clamp(took, static_cast<float>(r->RoundTripTime), static_cast<float>(r->RoundTripTime) + 1);
  }
  void run() {
    fc::nameThread(L"ping");
    const HANDLE icmp = pretend ? INVALID_HANDLE_VALUE : IcmpCreateFile();
    if (!valid || (!pretend && icmp == INVALID_HANDLE_VALUE)) {
      auto s = std::make_shared<State>();
      s->error = valid ? "Windows can't send pings at the moment." : "This client has no IPv4 address.";
      {
        std::lock_guard<std::mutex> lk(mu);
        state = s;
      }
      return news();
    }
    std::unique_lock<std::mutex> lk(mu);
    while (!stop) {
      const double due = fc::nowSec() + kEvery;
      if (fc::nowSec() - looked < 3) {
        lk.unlock();
        Reply r{fc::unixNow()};
        r.ms = pretend ? pretend() : ask(icmp);
        lk.lock();
        if (stop) break;
        auto s = std::make_shared<State>(*state);
        std::erase_if(s->replies, [&](const Reply& x) { return x.t < r.t - kKeep; });
        s->replies.push_back(r);
        state = std::move(s);
        lk.unlock();
        news();
        lk.lock();
      }
      wake.wait_for(lk, std::chrono::duration<double>(std::max(0.05, due - fc::nowSec())), [&] { return stop; });
    }
    if (icmp != INVALID_HANDLE_VALUE) IcmpCloseHandle(icmp);
  }
};

Ping::Ping(const std::string& ip, std::function<void()> news, std::function<float()> pretend) : work_(std::make_shared<Work>()) {
  work_->valid = ipv4(ip, work_->ip);
  work_->news = std::move(news), work_->pretend = std::move(pretend);
  std::thread([w = work_] { w->run(); }).detach();
}
Ping::~Ping() {
  {
    std::lock_guard<std::mutex> lk(work_->mu);
    work_->stop = true;
  }
  work_->wake.notify_all();
}
std::shared_ptr<const Ping::State> Ping::state() const {
  std::lock_guard<std::mutex> lk(work_->mu);
  work_->looked = fc::nowSec();
  return work_->state;
}
Ping::Sum Ping::sum(const std::vector<Reply>& v, double since) {
  Sum s;
  double all = 0;
  for (const Reply& r : v) {
    if (r.t < since) continue;
    s.asked++;
    if (r.ms < 0) {
      s.lost++;
      continue;
    }
    s.least = s.asked - s.lost == 1 ? r.ms : std::min(s.least, r.ms), s.most = std::max(s.most, r.ms), all += r.ms;
  }
  if (s.asked > s.lost) s.mean = static_cast<float>(all / (s.asked - s.lost));
  return s;
}

std::string wakePacket(const std::string& mac) {
  std::string own;
  int digits = 0, v = 0;
  for (const char c : fc::lower(mac)) {
    if (c == ':' || c == '-') continue;
    const int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
    if (d < 0) return "";
    v = v * 16 + d;
    if (++digits % 2 == 0) own += static_cast<char>(v), v = 0;
  }
  if (digits != 12) return "";
  std::string s(6, '\xFF');
  for (int i = 0; i < 16; i++) s += own;
  return s;
}
/** Calls `f` with the hardware address of each adapter that is connected, and the adapter itself. */
template <typename F>
static void adapters(const F& f) {
  ULONG n = 64 * 1024;
  std::vector<uint8_t> buf(n);
  if (GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()), &n) != ERROR_SUCCESS) return;
  for (auto* a = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()); a; a = a->Next)
    if (a->PhysicalAddressLength == 6 && a->OperStatus == IfOperStatusUp) {
      const BYTE* m = a->PhysicalAddress;
      f(fc::fmt("%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]), *a);
    }
}
std::vector<std::string> ownMacs() {
  std::vector<std::string> v;
  adapters([&](std::string mac, const IP_ADAPTER_ADDRESSES&) { v.push_back(std::move(mac)); });
  return v;
}
std::string ownMac(const std::string& ip) {
  std::string found;
  adapters([&](const std::string& mac, const IP_ADAPTER_ADDRESSES& a) {
    for (auto* u = a.FirstUnicastAddress; u; u = u->Next) {
      const sockaddr* s = u->Address.lpSockaddr;
      const void* at = s->sa_family == AF_INET ? static_cast<const void*>(&reinterpret_cast<const sockaddr_in*>(s)->sin_addr) : s->sa_family == AF_INET6 ? &reinterpret_cast<const sockaddr_in6*>(s)->sin6_addr : nullptr;
      char text[INET6_ADDRSTRLEN] = {};
      if (at && inet_ntop(s->sa_family, at, text, sizeof text) && ip == text) found = mac;
    }
  });
  return found;
}
std::string wake(const std::string& mac) {
  const std::string packet = wakePacket(mac);
  if (packet.empty()) return "This client has no valid MAC address.";
  WSADATA w;
  if (WSAStartup(MAKEWORD(2, 2), &w)) return "Windows can't use the network at the moment.";
  // Out of every adapter, to everybody there: which of them the client is behind isn't known.
  ULONG n = 64 * 1024;
  std::vector<uint8_t> buf(n);
  int sent = 0;
  auto list = [&] { return GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()), &n); };
  ULONG how = list();
  if (how == ERROR_BUFFER_OVERFLOW) buf.resize(n), how = list();
  if (how == ERROR_SUCCESS)
    for (auto* a = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()); a; a = a->Next) {
      if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
      for (auto* u = a->FirstUnicastAddress; u; u = u->Next) {
        if (!u->Address.lpSockaddr || u->Address.lpSockaddr->sa_family != AF_INET || u->OnLinkPrefixLength > 30) continue;
        sockaddr_in own = *reinterpret_cast<const sockaddr_in*>(u->Address.lpSockaddr);
        own.sin_port = 0;
        const SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (s == INVALID_SOCKET) continue;
        const BOOL yes = TRUE;
        setsockopt(s, SOL_SOCKET, SO_BROADCAST, reinterpret_cast<const char*>(&yes), sizeof yes);
        if (bind(s, reinterpret_cast<const sockaddr*>(&own), sizeof own) == 0) {
          const uint32_t hosts = u->OnLinkPrefixLength ? ~0u >> u->OnLinkPrefixLength : ~0u;
          sockaddr_in to{};
          to.sin_family = AF_INET, to.sin_port = htons(9);
          int went = 0;
          for (const uint32_t ip : {~0u, static_cast<uint32_t>(ntohl(own.sin_addr.s_addr)) | hosts}) {
            to.sin_addr.s_addr = htonl(ip);
            went += sendto(s, packet.data(), static_cast<int>(packet.size()), 0, reinterpret_cast<const sockaddr*>(&to), sizeof to) == static_cast<int>(packet.size());
          }
          sent += went > 0;
        }
        closesocket(s);
      }
    }
  WSACleanup();
  return sent ? "" : "This PC isn't connected to a network.";
}

}  // namespace net
