#include "live.h"

#include "reach.h"

namespace net {

namespace {
class Console : public Source {
 public:
  Console(const std::string& host, int port, const std::string& cert, const std::string& key) : host_(host), port_(port), reader_(host, port), writer_(host, port) {
    reader_.pin(cert), writer_.pin(cert);
    reader_.secret("X-API-KEY", key), writer_.secret("X-API-KEY", key);
    const std::string site = "/proxy/network/v2/api/site/default/";
    reader_.questions({site + "traffic-flows", site + "system-log/all", site + "system-log/count", site + "ports/mac-tables"});
  }
  fc::HttpReply get(const std::string& path, int timeoutMs) override {
    return twice([&] { return reader_.get(path, timeoutMs); });
  }
  fc::HttpReply ask(const std::string& path, const std::string& body, int timeoutMs) override {
    return twice([&] { return reader_.ask(path, body, timeoutMs); });
  }
  fc::HttpReply send(fc::HttpsWriter::Method m, const std::string& path, const std::string& body) override {
    return twice([&] { return writer_.send(m, path, body); });
  }
  std::string address() const override { return host_; }
  int port() const override { return port_; }
  std::vector<std::string> here() const override { return ownMacs(); }
  std::string adapter(const std::string& ip) const override { return ownMac(ip); }
  void cancel() override { reader_.cancel(), writer_.cancel(); }

 private:
  /** Once more if the console has a new certificate that is in order. Nothing was sent the first time then. */
  template <typename F>
  fc::HttpReply twice(const F& f) {
    fc::HttpReply r = f();
    if (!r.wrongCert) return r;
    // One that Windows trusts for this address gets renewed now and then. One the console signed itself does not.
    const std::string renewed = reader_.trusted("/api/system");
    if (renewed.empty()) return r;
    reader_.pin(renewed), writer_.pin(renewed);
    return f();
  }
  const std::string host_;
  const int port_;
  fc::HttpsReader reader_;
  fc::HttpsWriter writer_;
};

constexpr size_t kInternet = 3 * 3600, kEach = 3600, kLog = 6000;
constexpr double kLogDays = 30, kHoodDays = 30;

template <typename S>
void push(std::deque<S>& d, const S& s, size_t cap) {
  if (!d.empty() && s.t <= d.back().t) return;
  d.push_back(s);
  if (d.size() > cap) d.pop_front();
}
/** What the devices were like when the app was last open: how fast each cable ran, and which version was on what. */
void knownFrom(const fc::Json& j, History& h) {
  h.cables.clear(), h.versions.clear();
  for (const fc::Json c : j["cables"]) h.cables[{c["m"].str(), c["p"].i()}] = {c["w"].str(), c["s"].i(), c["t"].num(), c["o"].i(), c["f"].num(), c["k"].flag()};
  for (const fc::Json v : j["versions"]) h.versions[std::string(v.key())] = v.str();
}
std::string lineOf(const Happening& h) {
  fc::JsonOut j;
  j.obj().n("t", h.t).n("k", h.kind).n("w", h.weight).s("m", h.mac).s("s", h.text);
  if (h.port) j.n("p", h.port).n("q", h.was);
  return j.end().text() + "\n";
}
/** Version 0.1.0 put some of these another way, and what it noted stays in the log for a month. */
std::string reworded(std::string s, int kind) {
  using H = Happening;
  static constexpr struct {
    int kind;
    std::string_view was, now;
  } words[] = {{H::Join, " joined ", " connected to "}, {H::Leave, " left", " disconnected"}, {H::Gear, " stopped answering", " stopped responding"}, {H::Gear, " is back", " is back online"},
               {H::Line, " is back", " is back up"}, {H::Line, "Traffic now goes through ", "Failover: traffic now uses "}, {H::Line, " has a new public address", " has a new public IP"},
               {H::Fresh, "New device", "New client"}, {H::Speed, " is back at ", ": link speed restored to "}, {H::Speed, " went from ", ": link speed changed from "}};
  for (auto& w : words)
    if (const size_t at = s.rfind(w.was); w.kind == kind && at != std::string::npos && s.find(w.now) == std::string::npos) s.replace(at, w.was.size(), w.now);
  if (const size_t at = s.rfind(" moved "); kind == H::Move && at != std::string::npos && s.find(", port ") == std::string::npos) s.replace(at, 7, " roamed ");
  if (kind == H::Speed)
    for (auto [verb, before] : {std::pair<std::string_view, std::string_view>{" dropped to ", ". It was at "}, {" runs at ", " now. It was at "}}) {
      const size_t a = s.rfind(verb), b = s.rfind(before);
      if (a == std::string::npos || b == std::string::npos || b < a) continue;
      std::string from = s.substr(b + before.size());
      from.resize(std::min(from.size(), from.find("bps") + 3));
      s = s.substr(0, a) + ": link speed dropped from " + from + " to " + s.substr(a + verb.size(), b - a - verb.size());
    }
  return s;
}
template <typename S>
std::vector<S> since(const std::deque<S>& d, double from) {
  auto it = std::lower_bound(d.begin(), d.end(), from, [](const S& s, double t) { return s.t < t; });
  if (it != d.begin()) --it;
  return {it, d.end()};
}
}  // namespace

std::unique_ptr<Source> consoleSource(const std::string& host, int port, const std::string& cert, const std::string& key) {
  return std::make_unique<Console>(host, port, cert, key);
}

Live::Live(std::unique_ptr<Source> source, const std::wstring& log, std::function<void()> changed, const std::wstring& hood)
    : source_(std::move(source)), logFile_(log), hoodFile_(hood), changed_(std::move(changed)) {
  auto first = std::make_shared<Net>();
  first->demo = source_->demo();
  first->consolePort = source_->port();
  if (std::string at = source_->address(); !at.empty()) first->consoleAt.push_back(std::move(at));
  net_ = first;
  link_.since = fc::unixNow();

  static const std::string A = "/proxy/network/api/s/default/", V = "/proxy/network/v2/api/site/default/", O = "/proxy/network/integration/v1/";
  auto fixed = [](std::string p) { return [p](const Net&) { return p; }; };
  auto line = [](const Net& n) {
    const Wan* w = n.line1();
    return V + "wan/" + (w ? w->key : "WAN") + "/isp-status";
  };
  auto gate = [](const Net& n) {
    const Device* g = n.gateway();
    return g ? A + "stat/device/" + g->mac : std::string();
  };
  auto month = [](const Net&) {  // one look back is asked for by its beginning and end; without them the console goes back a day
    const double t = std::floor(fc::unixNow());
    return A + fc::fmt("stat/rogueap?start=%.0f&end=%.0f", t - kHoodDays * 86400, t + 3600);
  };
  auto names = [](const Net& n) { return n.site.empty() ? std::string() : O + "sites/" + n.site + "/dns/policies?limit=200"; };
  // Seconds between questions, while someone is looking and while not. Switches and access points report to the
  // console every half minute or so, the gateway measures its line about once a second.
  jobs_ = {
      {"devices", fixed(A + "stat/device"), 5, 30, read::devices, true},
      {"clients", fixed(A + "stat/sta"), 2, 15, read::clients, true},
      {"networks", fixed(A + "rest/networkconf"), 60, 600, read::networks},
      {"gateway", gate, 1, 5, read::gateway, true},
      {"models", fixed(V + "models"), 3600, 3600, read::models},
      {"system", fixed(A + "stat/sysinfo"), 300, 1800, read::system},
      {"wlans", fixed(A + "rest/wlanconf"), 60, 600, read::wlans},
      {"facts", fixed(V + "clients/active?includeTrafficUsage=true&includeUnifiDevices=true"), 20, 300, read::clientFacts},
      {"past", fixed(V + "clients/history?onlyNonBlocked=false&includeUnifiDevices=false&withinHours=24"), 60, 600, read::past},
      {"records", fixed(A + "rest/user"), 60, 900, read::records},
      {"wans", fixed(V + "wan/enriched-configuration"), 120, 900, read::wans},
      {"status", fixed(V + "network_status"), 60, 600, read::status},
      {"line", line, 120, 600, read::line},
      {"speeds", fixed(V + "speedtest"), 600, 3600, read::speeds},
      {"joins", fixed(V + "wifi-connectivity"), 120, 900, read::joins},
      {"zones", fixed(V + "firewall/zone"), 600, 3600, read::zones},
      {"grid", fixed(V + "firewall/zone-matrix"), 600, 3600, read::grid},
      {"policies", fixed(V + "firewall-policies"), 600, 3600, read::policies},
      {"forwards", fixed(A + "stat/portforward"), 60, 900, read::forwards},
      {"neighbours", fixed(A + "stat/rogueap"), 30, 30, read::neighbours, false, true},
      {"around", month, 900, 3600, read::around},
      {"scans", fixed(A + "stat/spectrum-scan"), 60, 60, read::scans, false, true},
      {"guard", fixed(A + "get/setting/ips"), 60, 60, read::guard, false, true},
      {"exclusions", fixed(A + "get/setting/ips_suppression"), 60, 60, read::exclusions, false, true},
      {"regions", fixed(A + "get/setting/usg_geo"), 60, 60, read::regions, false, true},
      {"allowed", fixed(A + "stat/current-channel"), 600, 600, read::allowed, false, true},
      {"tuning", fixed(A + "get/setting/radio_ai"), 60, 60, read::tuning, false, true},
      {"filters", fixed(V + "content-filtering"), 60, 60, read::filters, false, true},
      {"topics", fixed(V + "content-filtering/categories"), 3600, 3600, read::topics, false, true},
      {"leases", fixed(V + "active-leases"), 30, 30, read::leases, false, true},
      {"routes", fixed(V + "routes"), 60, 60, read::routes, false, true},
      {"detours", fixed(V + "trafficroutes"), 60, 60, read::detours, false, true},
      {"site", fixed(O + "sites"), 3600, 3600, read::site, false, true},
      {"dns", names, 60, 60, read::dns, false, true},
      {"limits", fixed(A + "rest/usergroup"), 60, 60, read::limits, false, true},
      {"types", fixed("/proxy/network/v2/api/fingerprint_devices/0"), 86400, 86400, read::types, false, true},
  };

  source_->prime(past_);
  if (std::string text; !hoodFile_.empty() && fc::readFile(hoodFile_, text)) past_.hood = Neighbourhood::from(text);
  if (!logFile_.empty()) {
    std::string text;
    fc::readFile(logFile_, text);
    const double oldest = fc::unixNow() - kLogDays * 86400;
    size_t lines = 0;
    std::string known;  // the newest line about what the devices were like
    for (const std::string& l : fc::split(text, '\n')) {
      if (l.empty()) continue;
      lines++;
      fc::JsonDoc d(l);
      fc::Json j = d.root();
      if (!d.ok() || j["t"].num() < oldest) continue;
      if (j["cables"]) {
        known = l;
        continue;
      }
      past_.log.push_back({j["t"].num(), static_cast<Happening::Kind>(std::clamp(j["k"].i(), 0, static_cast<int>(Happening::Changed))), j["w"].i(), j["m"].str(), reworded(j["s"].str(), j["k"].i()), j["p"].i(), j["q"].i()});
    }
    if (!known.empty()) knownFrom(fc::JsonDoc(known).root(), past_);
    std::stable_sort(past_.log.begin(), past_.log.end(), [](const Happening& a, const Happening& b) { return a.t < b.t; });
    if (past_.log.size() > kLog) past_.log.erase(past_.log.begin(), past_.log.end() - kLog);
    if (lines > past_.log.size() + 500) {  // write it afresh now and then, without what is too old
      std::string kept;
      for (const Happening& h : past_.log) kept += lineOf(h);
      if (!known.empty()) kept += known + "\n";
      fc::writeFileAtomic(logFile_, kept);
    }
  }
  log_ = std::make_shared<const std::vector<Happening>>(past_.log);
  keptAt_ = fc::unixNow();
  past = std::make_unique<Past>(*source_, changed_);
  for (int i = 0; i < 4; i++) threads_.emplace_back([this] { work(); });
  threads_.emplace_back([this] { hand(); });
}

Live::~Live() {
  {
    std::lock_guard<std::mutex> lk(mu_);
    stop_ = true;
  }
  wake_.notify_all();
  source_->cancel();
  for (std::thread& t : threads_) t.join();
  past.reset();
  if (!logFile_.empty() && caughtUp_) fc::appendFile(logFile_, knownLine());
  if (!hoodFile_.empty() && past_.hood.since) fc::writeFileAtomic(hoodFile_, past_.hood.text());
}

std::shared_ptr<const Net> Live::net() const {
  std::lock_guard<std::mutex> lk(mu_);
  return net_;
}
Link Live::link() const {
  std::lock_guard<std::mutex> lk(mu_);
  return link_;
}
std::shared_ptr<const std::vector<Happening>> Live::log() const {
  std::lock_guard<std::mutex> lk(mu_);
  return log_;
}
std::vector<Happening> Live::fresh() {
  std::lock_guard<std::mutex> lk(mu_);
  return std::exchange(fresh_, {});
}
double Live::beat() const {
  std::lock_guard<std::mutex> lk(mu_);
  return beat_;
}
void Live::visible(bool on) {
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (visible_ == on) return;
    visible_ = on;
    if (on)  // what went stale meanwhile is asked for at once
      for (Job& j : jobs_) j.due = std::min(j.due, fc::nowSec() + (j.every < 10 ? 0 : 1));
  }
  wake_.notify_all();
}
void Live::want(const char* part, double every) {
  bool now = false;
  {
    std::lock_guard<std::mutex> lk(mu_);
    const double t = fc::nowSec();
    for (Job& j : jobs_) {
      if (j.name != part) continue;
      if (j.wantedUntil < t || every < j.wantedEvery) {  // the page was just opened, or something on it is under way
        auto it = net_->fetched.find(j.name);
        const double age = it == net_->fetched.end() ? 1e9 : fc::unixNow() - it->second;
        if (j.fails == 0) j.due = std::min(j.due, t + std::max(0., every - age)), now = true;
      }
      j.wantedUntil = t + 3;
      j.wantedEvery = every;
    }
  }
  if (now) wake_.notify_all();
}
bool Live::change(const Change& c) {
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (changing_ && (changing_->phase == Changing::Sending || changing_->phase == Changing::Waiting)) return false;
    changing_ = std::make_shared<const Changing>(Changing{c, Changing::Sending, "", fc::unixNow()});
  }
  wake_.notify_all();
  return true;
}
std::shared_ptr<const Changing> Live::changing() const {
  std::lock_guard<std::mutex> lk(mu_);
  return changing_;
}
bool Live::firmware() const {
  std::lock_guard<std::mutex> lk(mu_);
  const double t = fc::unixNow();
  return std::any_of(installs_.begin(), installs_.end(), [&](const auto& x) { return t - x.second.since < std::max(installing, 3 * x.second.takes) + 60; });
}
void Live::know(const std::string& bssid, bool known) {
  {
    std::lock_guard<std::mutex> lk(mu_);
    const auto it = past_.hood.all.find(bssid);
    if (it == past_.hood.all.end() || it->second.known == known) return;
    it->second.known = known;
    auto next = std::make_shared<Net>(*net_);
    next->version++;
    keepHood(*next, true);
    net_ = next;
  }
  if (changed_) changed_();
}
/** Hands out what is remembered about the networks around, and saves it now or once in a while. */
void Live::keepHood(Net& n, bool now) {
  n.hood = std::make_shared<const Neighbourhood>(past_.hood);
  const double t = fc::nowSec();
  if (hoodFile_.empty() || (!now && t - hoodAt_ < 900)) return;
  hoodAt_ = t;
  fc::writeFileAtomic(hoodFile_, past_.hood.text());
}
/** Carries out one change at a time, and waits until the console's own data shows it. */
void Live::hand() {
  fc::nameThread(L"console changes");
  std::unique_lock<std::mutex> lk(mu_);
  std::shared_ptr<const Net> n;
  auto turn = [&](Changing::Phase p, const std::string& text, bool works = true) {
    auto next = std::make_shared<Changing>(*changing_);
    next->phase = p, next->text = text, next->at = fc::unixNow(), next->works = works, next->noted = noted(*n, next->what, works);
    changing_ = std::move(next);
    lk.unlock();
    if (changed_) changed_();
    lk.lock();
  };
  while (!stop_) {
    if (!changing_ || changing_->phase != Changing::Sending) {
      wake_.wait_for(lk, std::chrono::seconds(1));
      continue;
    }
    const Change c = changing_->what;
    n = net_;
    lk.unlock();
    Outcome o = apply(*source_, *n, c);
    lk.lock();
    const bool done = o.how == Outcome::Done, unsure = o.how == Outcome::Unsure, visible = c.kind != Change::Restart && c.kind != Change::PowerCycle && c.kind != Change::Reconnect;
    const bool block = (c.kind == Change::Internet && !c.on) || c.kind == Change::Create;  // that takes two steps: the policy, and its place in the list
    // One line in the log for whatever has been sent, once it is as clear as it gets what came of it.
    auto noting = [&](bool confirmed, bool works = true) {
      if (done || unsure) note(Happening::Changed, confirmed && works ? 0 : 1, n->device(c.id) || n->client(c.id) ? c.id : "", noted(*n, c, works) + " via Linkglass" + (!confirmed ? " (not confirmed by the console)" : works ? "" : c.on ? " (another policy still blocks it)" : " (not in effect)"));
    };
    const std::vector<std::string> parts = net::parts(c);
    const bool firmware = c.kind == Change::Update || c.kind == Change::Revert, reports = c.kind == Change::SetPort || c.kind == Change::SetRadio;
    const double most = settling * (firmware ? 6 : reports ? 3 : 1);  // the device itself has to report before some things look any different
    if (const Device* d = firmware && (done || unsure) ? n->device(c.id) : nullptr) installs_[c.id] = {d->build, c.text, fc::unixNow(), d->updateTakes};
    auto look = [&] {
      for (Job& j : jobs_)
        if (std::find(parts.begin(), parts.end(), j.name) != parts.end()) {
          j.due = 0;
          if (j.onDemand) j.wantedUntil = std::max(j.wantedUntil, fc::nowSec() + 2);  // also if its page has been left by now
        }
      wake_.notify_all();
    };
    if (stop_ || !visible || o.looked || o.how == Outcome::Failed) {
      noting(done);
      if (stop_) break;
      look();
      turn(done ? Changing::Done : unsure ? Changing::Unsure : Changing::Failed, o.text);
      continue;
    }
    // Whatever the answer was, the console's own data says in a moment whether the change is there. Unless that doesn't come.
    turn(Changing::Waiting, "");
    bool looked = false, seen = false;
    const Job& tells = *std::find_if(jobs_.begin(), jobs_.end(), [&](const Job& j) { return j.name == parts[0]; });
    auto wait = [&] {
      const double since = fc::nowSec();
      do {
        look();
        wake_.wait_for(lk, std::chrono::milliseconds(700));
        looked = tells.asked >= since, seen = looked && shows(*net_, c);
      } while (!stop_ && !seen && fc::nowSec() < since + most);
    };
    wait();
    if (seen && unsure) o.text = beside(*n, *net_, c);  // it was applied after all
    if (!stop_ && seen && unsure && block) {  // the second one is still to come
      const std::shared_ptr<const Net> after = net_;
      lk.unlock();
      const Outcome rest = finish(*source_, *after, c);
      lk.lock();
      o.text = rest.text, o.top = rest.top;
      if (!stop_) wait();
      seen |= o.text.empty();
    }
    const std::string but = looked && seen && !o.top ? overruled(*net_, c) : "";
    noting(seen || (done && !looked && (!block || o.text.empty())), but.empty());
    if (stop_) break;
    if (!but.empty()) turn(Changing::Done, but, false);
    else if (seen || o.how == Outcome::Already) turn(Changing::Done, o.text);
    else if (looked) turn(Changing::Unsure, done ? unseen(*net_, c) : scans(c) || firmware || c.kind == Change::SpeedTest ? o.text : o.text.substr(0, o.text.find(". ")) + " and " + asBefore(c) + ".");
    else turn(Changing::Unsure, done ? "The console accepted the change, but its settings couldn't be read again to check it." : o.text);
  }
}
void Live::refresh() {
  past->refresh();
  {
    std::lock_guard<std::mutex> lk(mu_);
    heldUntil_ = 0;
    for (Job& j : jobs_) j.due = 0;
  }
  wake_.notify_all();
}

std::vector<LineSample> Live::internet(double from) const {
  std::lock_guard<std::mutex> lk(mu_);
  return since(past_.internet, from);
}
std::vector<Sample> Live::client(const std::string& mac, double from) const {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = past_.clients.find(mac);
  return it == past_.clients.end() ? std::vector<Sample>() : since(it->second, from);
}
std::vector<Sample> Live::device(const std::string& mac, double from) const {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = past_.devices.find(mac);
  return it == past_.devices.end() ? std::vector<Sample>() : since(it->second, from);
}
std::vector<Sample> Live::port(const std::string& mac, int idx, double from) const {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = past_.ports.find({mac, idx});
  return it == past_.ports.end() ? std::vector<Sample>() : since(it->second, from);
}

std::vector<AirSample> Live::air(const std::string& mac, Band b, double from) const {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = past_.air.find({mac, b});
  return it == past_.air.end() ? std::vector<AirSample>() : since(it->second, from);
}

double Live::pace(const Job& j) const {
  if (!visible_) return j.hidden;
  return j.wantedUntil > fc::nowSec() && j.wantedEvery > 0 ? std::min(j.every, j.wantedEvery) : j.every;
}

void Live::work() {
  fc::nameThread(L"console reader");
  std::unique_lock<std::mutex> lk(mu_);
  while (!stop_) {
    const double now = fc::nowSec();
    Job* next = nullptr;
    double soonest = now + 1;
    for (Job& j : jobs_) {
      if (j.busy || (j.onDemand && j.wantedUntil < now)) continue;
      const double due = std::max(j.due, heldUntil_);
      if (due < soonest) soonest = due, next = &j;
    }
    if (!next || soonest > now) {
      wake_.wait_for(lk, std::chrono::duration<double>(std::clamp(soonest - now, 0.005, 1.0)));
      continue;
    }
    const std::string path = next->path(*net_);
    if (path.empty()) {  // it needs something else first
      next->due = now + 0.25;
      continue;
    }
    next->busy = true;
    lk.unlock();
    fc::HttpReply r = source_->get(path, 15000);
    fc::JsonDoc doc(std::move(r.body));
    lk.lock();
    next->busy = false;
    if (stop_) break;
    const bool refused = read::refused(doc);
    if (r.ok() && doc.ok() && !refused) took(*next, r, doc, now);
    else failed(*next, r, r.ok() && !(refused && !next->core && next->fails > 2));
    lk.unlock();
    if (changed_) changed_();
    lk.lock();
  }
}

void Live::phase(Link::Phase p, const std::string& text) {
  if (link_.phase != p) link_.since = fc::unixNow();
  link_.phase = p;
  link_.text = text;
}

void Live::took(Job& j, const fc::HttpReply& r, const fc::JsonDoc& doc, double asked) {
  const double t = fc::unixNow();
  j.fails = 0, j.asked = asked;
  j.due = std::max(asked + pace(j), fc::nowSec() + 0.1);
  fc::Json root = doc.root(), data = root["data"].isArr() ? root["data"] : root;
  auto next = std::make_shared<Net>(*net_);
  j.read(data, *next);
  // A laptop goes from the cable to Wi-Fi and back.
  const bool look = j.name == "clients" && asked - hereAt_ > 15;
  if (look) hereAt_ = asked, next->here = source_->here();
  if (look || r.from != next->way.from || r.to != next->way.to) next->way = {r.from, r.to, r.from.empty() ? "" : source_->adapter(r.from)};
  next->at = t;
  next->fetched[j.name] = t;
  next->missing.erase(j.name);
  next->version++;
  if (j.name == "devices" || j.name == "gateway")
    for (Device& d : next->devices) {
      const Device* o = net_->device(d.mac);
      const double since = o ? o->flashing : 0;
      const auto told = installs_.find(d.mac);
      if (told != installs_.end() && (d.state == 4 || !d.online())) told->second.begun = true;
      const bool soon = told != installs_.end() && !told->second.begun && d.build == told->second.from && t - told->second.since < starting;
      d.flashing = d.state == 4 ? since ? since : t : since && !d.online() && t - since < installing ? since : soon ? told->second.since : 0;
      for (Port& p : d.ports) {  // errors count from when the device started; what matters is whether they are still coming
        auto [it, fresh] = errorsAt_.try_emplace({d.mac, p.idx}, t, p.errors);
        if (p.errors < it->second.second || t - it->second.first > 3600) it->second = {t, p.errors};
        p.risen = p.errors - it->second.second;
      }
    }
  next->index();
  if (j.name == "neighbours" || j.name == "around") {
    const bool whole = j.name == "around";
    const bool isNew = past_.hood.look(whole ? *next->around : next->neighbours, whole, t);
    if (past_.hood.since) keepHood(*next, isNew);
  }
  record(*next, j.name, t);
  if (j.name == "devices" || j.name == "gateway")
    for (Device& d : next->devices)
      for (Port& p : d.ports) watch(*next, d, p, t);
  compare(*net_, *next, j.name, t);
  catchUp(*next, t);
  if (!logFile_.empty() && caughtUp_ && t - keptAt_ > 6 * 3600) keptAt_ = t, fc::appendFile(logFile_, knownLine());  // in case it never gets to close
  net_ = next;
  link_.good = t;
  link_.answers++;
  if (j.name == "gateway" || j.name == "clients") link_.ms = link_.ms ? link_.ms + (r.ms - link_.ms) * 0.1 : r.ms;
  heldUntil_ = 0;
  if (j.core) phase(Link::Live, "");
}

void Live::failed(Job& j, const fc::HttpReply& r, bool nonsense) {
  const double now = fc::nowSec();
  j.fails++;
  const double later = std::min(30.0, std::pow(2.0, std::min(j.fails, 6) - 1));
  if (r.wrongCert) {
    phase(Link::WrongCert, "The certificate at this address isn't the one you connected to. Nothing was sent.");
    heldUntil_ = now + 20;
  } else if (r.status == 401 || (r.status == 403 && j.core)) {
    phase(Link::Refused, "The console rejected the API key. It may have been deleted, or its owner may no longer be an admin.");
    heldUntil_ = now + 30;
  } else if (r.status == 0) {
    const bool plain = r.error.empty() || r.code == ERROR_WINHTTP_TIMEOUT || r.code == ERROR_WINHTTP_CANNOT_CONNECT;
    phase(Link::Trouble, "The console isn't responding." + (plain ? "" : " " + r.error + "."));
    heldUntil_ = now + later;
  } else if (r.status == 429) {
    heldUntil_ = now + std::max(5.0, later);
  } else if (r.status >= 500) {
    if (j.core) {
      phase(Link::Trouble, "The console is reachable, but UniFi Network isn't responding. It may be starting up.");
      heldUntil_ = now + later;
    }
    j.due = now + later * 4;
    return;
  } else if (!nonsense) {  // this console does not have it
    auto next = std::make_shared<Net>(*net_);
    next->missing[j.name] = r.ok() ? "The console refused to answer" : fc::fmt("The console returned %d", r.status);
    if (j.name == "site") next->missing["dns"] = next->missing[j.name];  // and those can't be asked for without it
    next->version++;
    net_ = next;
    j.due = now + (r.ok() ? later : 900);  // one that says no with status 200 may only be busy
    return;
  }
  if (nonsense && j.fails == 1) fc::logLine("could not read the answer for " + j.name);
  j.due = now + later;
}

// ---- the last hours --------------------------------------------------------------------------
void Live::record(const Net& n, const std::string& part, double t) {
  if (part == "clients") {
    for (const Client& c : n.clients)
      if (c.online) push(past_.clients[c.mac], {t, static_cast<float>(c.down), static_cast<float>(c.up)}, kEach);
    return;
  }
  if (part != "gateway" && part != "devices") return;
  if (const Wan* w = n.line1()) {
    const LineSample s{t, static_cast<float>(w->down), static_cast<float>(w->upl), static_cast<float>(w->latency)};
    const bool same = !past_.internet.empty() && past_.internet.back().down == s.down && past_.internet.back().up == s.up;
    const double gap = past_.internet.empty() ? 0 : t - past_.internet.back().t;
    if (!same || gap > 4) {  // the same figures twice are the same measurement, asked for twice
      if (gap > 0.2 && gap < 15) beat_ += (gap - beat_) * 0.2;
      push(past_.internet, s, kInternet);
    }
  }
  for (const Device& d : n.devices) {
    if (!d.online()) continue;
    if (double& last = rated_[d.mac]; d.rated != last) last = d.rated, push(past_.devices[d.mac], {t, static_cast<float>(d.rx), static_cast<float>(d.tx)}, kEach);
    double& last = informed_[d.mac];
    if (d.seen == last) continue;
    last = d.seen;
    for (const Port& p : d.ports)
      if (p.up) push(past_.ports[{d.mac, p.idx}], {t, static_cast<float>(downOf(p)), static_cast<float>(upOf(p))}, kEach);
    for (const Radio& r : d.radios)
      if (r.channel) push(past_.air[{d.mac, r.band}], {t, static_cast<float>(r.sending), static_cast<float>(r.receiving), static_cast<float>(r.others)}, kEach);
  }
}

// ---- noticing what happened -------------------------------------------------------------------
void Live::note(Happening::Kind kind, int weight, const std::string& mac, const std::string& text, double t, int port, int was) {
  Happening h{t ? t : fc::unixNow(), kind, weight, mac, text, port, was};
  past_.log.push_back(h);
  if (fresh_.size() < 100) fresh_.push_back(h);
  if (past_.log.size() > kLog) past_.log.erase(past_.log.begin(), past_.log.begin() + kLog / 10);
  log_ = std::make_shared<const std::vector<Happening>>(past_.log);
  if (!logFile_.empty()) fc::appendFile(logFile_, lineOf(h));
}

/** The first time everything is there: what the console still knows about the time the app was closed. */
void Live::catchUp(const Net& n, double t) {
  if (caughtUp_) return;
  for (const char* part : {"devices", "clients", "past", "networks"})
    if (!n.fetched.count(part) && !n.missing.count(part)) return;
  caughtUp_ = true;
  if (source_->demo()) return;
  using H = Happening;
  const size_t before = past_.log.size();
  // An event is known when the app noticed the same thing itself around that time.
  auto known = [&](const std::string& mac, double at, double around, std::initializer_list<H::Kind> kinds) {
    for (const H& h : past_.log)
      if (h.mac == mac && std::fabs(h.t - at) < around && std::find(kinds.begin(), kinds.end(), h.kind) != kinds.end()) return true;
    return false;
  };
  auto add = [&](double at, H::Kind kind, int weight, const std::string& mac, const std::string& text) { past_.log.push_back({at, kind, weight, mac, text, 0, 0}); };
  for (const Client& c : n.clients) {
    const bool isNew = c.first > t - 7 * 86400 && c.first < t;
    if (isNew && !known(c.mac, c.first, 1e9, {H::Fresh})) add(c.first, H::Fresh, 1, c.mac, "New client" + (c.network.empty() ? "" : " on " + c.network) + ": " + nameOf(c));
    if (!c.online) {
      if (c.seen > t - 86400 && c.seen < t && !known(c.mac, c.seen, 300, {H::Leave})) add(c.seen, H::Leave, 0, c.mac, nameOf(c) + " disconnected");
      continue;
    }
    if (c.since < t - 86400 || c.since > t) continue;
    const Device* d = n.device(c.at);
    const bool roamed = c.moved > c.since + 60;
    if (!known(c.mac, c.since, 300, {H::Join, H::Fresh})) {
      if (c.wired) add(c.since, H::Join, 0, c.mac, nameOf(c) + " connected" + (d ? " to " + d->name + (c.port ? ", port " + std::to_string(c.port) : "") : ""));
      else add(c.since, H::Join, 0, c.mac, nameOf(c) + " connected to " + (c.ssid.empty() ? "Wi-Fi" : c.ssid) + (d && !roamed ? " on " + d->name : ""));
    }
    if (roamed && d && c.moved < t && !known(c.mac, c.moved, 300, {H::Move, H::Join})) add(c.moved, H::Move, 0, c.mac, nameOf(c) + " roamed to " + d->name);
  }
  for (const Device& d : n.devices)
    if (const double at = t - d.uptime; d.online() && d.uptime > 0 && d.uptime < 14 * 86400.0 && !known(d.mac, at, 900, {H::Gear})) add(at, H::Gear, 1, d.mac, d.name + " restarted");
  if (past_.log.size() == before) return;
  std::string lines;
  for (size_t i = before; i < past_.log.size(); i++) lines += lineOf(past_.log[i]);
  if (!logFile_.empty()) fc::appendFile(logFile_, lines);
  std::stable_sort(past_.log.begin(), past_.log.end(), [](const H& a, const H& b) { return a.t < b.t; });
  log_ = std::make_shared<const std::vector<H>>(past_.log);
}

/** Notices a cable that runs slower than it did for the same device, also if it was unplugged or the app was closed in between. */
void Live::watch(const Net& n, const Device& d, Port& p, double t) {
  if (!d.online() || !p.up || !p.speed) return;
  std::vector<std::string> there;
  bool gear = true;
  if (p.uplink && n.device(d.upMac) && d.upPort) return;  // the other end tells
  for (const Device& x : n.devices)
    if (x.upMac == d.mac && x.upPort == p.idx && x.online()) there.push_back(x.mac);
  for (const Wan& w : n.wans)
    if (d.kind == Kind::Gateway && w.port == p.idx) there.push_back("internet");
  if (p.uplink) there.push_back("up");
  if (there.empty()) {
    gear = false;
    if (auto on = n.onPort.find({d.mac, p.idx}); on != n.onPort.end())
      for (int i : on->second) there.push_back(n.clients[i].mac);
    std::sort(there.begin(), there.end());
  }
  if (there.empty()) return;  // with nobody there, or asleep, the speed says nothing
  Cable& c = past_.cables[{d.mac, p.idx}];
  if (std::find(there.begin(), there.end(), c.who) == there.end()) {
    c = {there.front(), p.speed, t};
    return;
  }
  const std::string name = d.name + ", port " + std::to_string(p.idx);
  if (p.speed >= c.speed) {
    if (p.speed == c.speed && c.told) note(Happening::Speed, 3, d.mac, name + ": link speed restored to " + speedName(p.speed), t, p.idx, c.other);
    else if (p.speed > c.speed) note(Happening::Speed, 0, d.mac, name + ": link speed changed from " + speedName(c.told ? c.other : c.speed) + " to " + speedName(p.speed), t, p.idx, c.told ? c.other : c.speed);
    c = {c.who, p.speed, t};
    return;
  }
  if (c.other != p.speed) c.other = p.speed, c.since = t, c.told = false;
  // A computer that goes to sleep drops its own link to a crawl, and counts as here for some minutes more. That is no fault.
  if (!c.told && (gear || t - c.since > patience)) {
    c.told = true;
    note(Happening::Speed, 1, d.mac, name + ": link speed dropped from " + speedName(c.speed) + " to " + speedName(p.speed), c.since, p.idx, c.speed);
  }
  if (!c.told) return;
  if (t - c.since > 14 * 86400) c = {c.who, p.speed, t};  // that is how it is, then
  else p.was = c.speed, p.wasAt = c.since;
}
/** Whether one version comes before another, as 8.0.28 does before 8.0.33. */
static bool earlier(const std::string& a, const std::string& b) {
  const auto x = fc::split(a, '.'), y = fc::split(b, '.');
  for (size_t i = 0; i < std::min(x.size(), y.size()); i++)
    if (const int apart = atoi(x[i].c_str()) - atoi(y[i].c_str())) return apart < 0;
  return false;
}
void Live::newVersion(const std::string& mac, const std::string& name, const std::string& version) {
  if (version.empty()) return;
  std::string& known = past_.versions[mac.empty() ? "network" : mac];
  if (!known.empty() && known != version) note(Happening::Software, 0, mac, name + (earlier(version, known) ? " was reverted to " : " was updated to ") + version);
  known = version;
}
/** What the devices are like now, for the next time the app opens. */
std::string Live::knownLine() const {
  fc::JsonOut j;
  j.obj().n("t", fc::unixNow()).arr("cables");
  for (auto& [at, c] : past_.cables) {
    j.obj().s("m", at.first).n("p", at.second).s("w", c.who).n("s", c.speed).n("t", c.t);
    if (c.other) j.n("o", c.other).n("f", c.since).b("k", c.told);
    j.end();
  }
  j.end().obj("versions");
  for (auto& [mac, v] : past_.versions) j.s(mac, v);
  return j.end().end().text() + "\n";
}

void Live::compare(const Net& was, const Net& is, const std::string& part, double t) {
  auto placed = [&](const std::string& at, int port, bool wired) {
    const Device* d = is.device(at);
    return !d ? std::string() : wired && port ? d->name + ", port " + std::to_string(port) : d->name;
  };
  if (part == "clients" || (part == "devices" && was.devices.empty())) {
    if (is.devices.empty() || !is.fetched.count("clients")) return;  // the places need their names: whichever comes last starts it
    for (const Client& c : is.clients) {
      if (!c.online) continue;
      Presence& p = presence_[c.mac];
      const bool back = !p.here;
      if (back && met_) {
        const std::string where = placed(c.at, c.port, c.wired);
        if (c.first > t - 900) note(Happening::Fresh, 1, c.mac, "New client" + (c.network.empty() ? "" : " on " + c.network) + ": " + nameOf(c));
        else if (c.wired) note(Happening::Join, 0, c.mac, nameOf(c) + (where.empty() ? " connected" : " connected to " + where) + (c.linkMbps ? " at " + speedName(c.linkMbps) : ""));
        else note(Happening::Join, 0, c.mac, nameOf(c) + " connected to " + (c.ssid.empty() ? "Wi-Fi" : c.ssid) + (where.empty() ? "" : " on " + where));
      } else if (!back && !c.at.empty() && !p.at.empty() && (p.at != c.at || (c.wired && c.port && p.port && p.port != c.port))) {
        const std::string from = placed(p.at, p.port, c.wired), to = placed(c.at, c.port, c.wired);
        if (!from.empty() && !to.empty()) note(Happening::Move, 0, c.mac, nameOf(c) + (c.wired ? " moved from " : " roamed from ") + from + " to " + to);
      }
      p = {t, true, c.at, nameOf(c), c.port, c.since};
    }
    // Phones come and go for a moment when they roam, so nobody has left until they have been away a while.
    for (auto& [mac, p] : presence_)
      if (p.here && t - p.seen > 45) {
        p.here = false;
        const double stay = p.seen - p.since;
        if (met_) note(Happening::Leave, 0, mac, p.name + " disconnected" + (p.since > 0 && stay > 60 ? " after " + fc::spanOf(stay) : ""), p.seen);
      }
    met_ = true;
    return;
  }
  if (part != "devices" && part != "gateway") {
    if (part == "system") newVersion("", "UniFi Network", is.app);
    return;
  }
  for (const Device& d : is.devices) {
    if (d.online()) newVersion(d.mac, d.name, d.version);
    if (const auto it = installs_.find(d.mac); it != installs_.end()) {
      const Install i = it->second;
      const bool failed = d.build == i.from && d.state == 1 && t - i.since > std::max(installing, 3 * i.takes);
      if (failed) note(Happening::Software, 1, d.mac, d.name + ": " + versionText(i.to) + " wasn't installed. It still runs " + versionText(d.build));
      if (failed || (d.online() && d.build != i.from)) installs_.erase(it);
    }
    const Device* o = was.device(d.mac);
    if (!o) {
      if (!was.devices.empty()) note(Happening::Gear, 0, d.mac, d.name + " was added");
      continue;
    }
    if (o->online() && !d.online()) {
      gone_[d.mac] = t;
      if (d.flashing) note(Happening::Gear, 0, d.mac, d.name + " is restarting for its firmware update");
      else note(Happening::Gear, 2, d.mac, d.name + (d.state == 6 ? " stopped responding" : " went offline"));
    } else if (o->flashing && !d.flashing && !d.online()) {
      note(Happening::Gear, 2, d.mac, d.name + " hasn't come back online since its firmware update");
    } else if (!o->online() && d.online()) {
      auto it = gone_.find(d.mac);
      note(Happening::Gear, 3, d.mac, d.name + " is back online" + (it == gone_.end() ? "" : " after " + fc::spanOf(t - it->second)));
      gone_.erase(d.mac);
    } else if (d.online() && o->uptime > 300 && d.uptime > 0 && d.uptime + 120 < o->uptime) {
      note(Happening::Gear, 1, d.mac, d.name + " restarted");
    }
  }
  for (const Wan& w : is.wans) {
    auto it = std::find_if(was.wans.begin(), was.wans.end(), [&](const Wan& x) { return x.key == w.key; });
    if (it == was.wans.end()) continue;
    if (it->up && !w.up) {
      gone_[w.key] = t;
      note(Happening::Line, 2, "", w.name + " went down");
    } else if (!it->up && w.up) {
      auto g = gone_.find(w.key);
      note(Happening::Line, 3, "", w.name + " is back up" + (g == gone_.end() ? "" : " after " + fc::spanOf(t - g->second)));
      gone_.erase(w.key);
    } else if (w.up && !it->active && w.active) {
      note(Happening::Line, 1, "", "Failover: traffic now uses " + w.name);
    }
    if (w.up && it->up && !it->ip.empty() && !w.ip.empty() && it->ip != w.ip) note(Happening::Line, 0, "", w.name + " has a new public IP");
  }
}

}  // namespace net
