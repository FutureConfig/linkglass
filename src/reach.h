#pragma once
// What this PC does to a client itself, without the console: ask whether it answers, and wake it up.
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace net {

/** Asks an address once a second whether it is there. It stops when this goes away, and rests while nobody looks at the answers. */
class Ping {
 public:
  struct Reply {
    double t = 0;   // when it was asked
    float ms = -1;  // how long the answer took. -1: none came within a second
  };
  struct State {
    std::vector<Reply> replies;  // the oldest first
    std::string error;           // why Windows can't ask at all
  };
  struct Sum {
    int asked = 0, lost = 0;
    float least = 0, mean = 0, most = 0;  // of those that were answered
  };
  static constexpr double kEvery = 1, kKeep = 600;  // seconds
  /** `news` is called after each answer, from another thread. With `pretend` nothing is sent, and that says how long the answer took. */
  Ping(const std::string& ip, std::function<void()> news, std::function<float()> pretend = nullptr);
  ~Ping();
  Ping(const Ping&) = delete;
  Ping& operator=(const Ping&) = delete;
  std::shared_ptr<const State> state() const;
  static Sum sum(const std::vector<Reply>& v, double since = 0);

 private:
  struct Work;
  const std::shared_ptr<Work> work_;
};

/** The hardware addresses of this PC's network adapters, as far as they are connected. */
std::vector<std::string> ownMacs();
/** That of the adapter which has an IP address. Empty if none has it, or if it has no hardware address. */
std::string ownMac(const std::string& ip);

/** What wakes up a device: six bytes of 255 and then its hardware address, sixteen times. Empty if that is none. */
std::string wakePacket(const std::string& mac);
/** Sends that to everybody on the networks this PC is connected to. Returns what went wrong, or nothing. Whether the device wakes up is up to its own settings. */
std::string wake(const std::string& mac);

}  // namespace net
