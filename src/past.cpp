#include "past.h"

#include "live.h"

namespace net {

namespace {
const std::string O = "/proxy/network/integration/v1/", V = "/proxy/network/v2/api/site/default/";
constexpr double kHour = 3600, kDay = 86400, kEight = 8 * 3600;
constexpr double kWanted = 3;       // seconds a page's interest lasts
constexpr double kOldest = 31 * kDay;  // no console keeps flows for longer
constexpr size_t kFlows = 10000, kEntries = 20000;

std::string ms(double t) { return fc::fmt("%.0f", t * 1000); }
double snap(double t, double step) { return std::floor(t / step + 0.5) * step; }
double later(int fails) { return std::min(60.0, std::pow(2.0, std::min(fails, 6))); }

std::vector<Usage::App> appsFrom(fc::Json list) {
  std::vector<Usage::App> v;
  for (fc::Json a : list) v.push_back({a["category"].i(), a["application"].i(), a["bytes_received"].num(), a["bytes_transmitted"].num()});
  std::sort(v.begin(), v.end(), [](const Usage::App& a, const Usage::App& b) { return a.all() > b.all(); });
  return v;
}
Usage::Who whoFrom(fc::Json j) {
  Usage::Who w;
  const fc::Json c = j["client"];
  w.mac = fc::lower(c["mac"].str()), w.name = c["name"].str();
  if (w.name.empty()) w.name = c["hostname"].str();
  w.apps = appsFrom(j["usage_by_app"]);
  for (const Usage::App& a : w.apps) w.down += a.down, w.up += a.up;
  return w;
}
Flow::Side sideFrom(fc::Json j) {
  Flow::Side s;
  s.mac = fc::lower(j["mac"].str()), s.ip = j["ip"].str(), s.port = std::clamp(j["port"].i(), 0, 65535);
  for (const char* k : {"client_name", "device_name", "host_name"})
    if (s.name.empty()) s.name = j[k].str();
  for (fc::Json d : j["domains"])
    if (s.domain.empty()) s.domain = d.str();
  s.region = j["region"].str(), s.network = j["network_name"].str(), s.zone = j["zone_name"].str();
  s.networkId = j["network_id"].str(), s.zoneId = j["zone_id"].str();
  return s;
}
}  // namespace

std::vector<Usage::Bar> cuts(Range r, double now, bool coarse) {
  std::vector<double> at;
  if (r == Range::Day && !coarse) {
    const fc::Wall w = fc::wallOf(now);
    const double hour = std::floor(now) - w.minute * 60 - w.second;
    for (int i = -23; i <= 1; i++) at.push_back(hour + i * kHour);
  } else if (r == Range::Day) {
    const double step = std::floor(now / kEight) * kEight;
    for (int i = -3; i <= 1; i++) at.push_back(step + i * kEight);
  } else if (r == Range::Week && !coarse) {
    for (int d = 6; d >= 0; d--)
      for (int h = 0; h < 24; h += 4) at.push_back(snap(fc::midnight(now, d) + h * kHour, kHour));
    at.push_back(snap(fc::midnight(now, -1), kHour));
  } else {
    const int step = r == Range::Quarter ? 7 : 1, n = r == Range::Quarter ? 13 : r == Range::Month ? 30 : 7;
    for (int i = n; i >= 0; i--) at.push_back(snap(fc::midnight(now, i * step - 1), kEight));
  }
  std::vector<Usage::Bar> v;
  for (size_t i = 0; i + 1 < at.size() && at[i] < now; i++) v.push_back({at[i], at[i + 1]});
  return v;
}
bool overlapping(const Usage& u) {
  double sum = 0;
  for (const Usage::Bar& b : u.bars)
    if (b.to < u.at - 900) sum += b.down + b.up;  // what has only just ended may have grown since the whole was asked for
  return sum > u.all() * 1.05 + 1e6;
}

Flow flowFrom(fc::Json j) {
  Flow f;
  f.id = j["id"].str(), f.t = j["time"].num() / 1000;
  f.began = j["flow_start_time"].num() / 1000, f.ended = j["flow_end_time"].num() / 1000;
  f.blocked = j["action"].view() == "blocked";
  f.risk = j["risk"].view() == "high" ? 2 : j["risk"].view() == "medium" ? 1 : 0;
  f.way = j["direction"].view() == "incoming" ? Flow::Incoming : j["direction"].view() == "local" ? Flow::Local : Flow::Outgoing;
  f.protocol = j["protocol"].str(), f.service = j["service"].str();
  if (f.service == "OTHER") f.service.clear();
  f.cat = j["application"]["cat"].i(), f.app = j["application"]["app"].i(), f.count = std::clamp(j["count"].i(1), 1, 100000);
  const fc::Json d = j["traffic_data"];
  f.bytes = d["bytes_total"].num(), f.down = d["bytes_rx"].num(), f.up = d["bytes_tx"].num(), f.packets = d["packets_total"].i64();
  f.from = sideFrom(j["source"]), f.to = sideFrom(j["destination"]);
  for (fc::Json p : j["policies"]) {
    // Several may be named: the one that decided is the one that isn't only about the route it took.
    if (!f.policyKind.empty() && p["internal_type"].view() == "POLICY_BASED_ROUTING") continue;
    f.policy = p["name"].str(), f.policyId = p["id"].str(), f.policyKind = p["internal_type"].str(p["type"].view()), f.policyType = p["type"].str();
    if (p["type"].view() == "INTRUSION_PREVENTION") f.threat = p["name"].str(), f.category = p["ips_category"].str();
  }
  const fc::Json ips = j["ips"];
  if (const std::string s = ips["signature"].str(); !s.empty()) f.threat = s;  // the policy may only have the name of its kind
  f.signature = ips["signature_id"].i64(), f.gid = ips["gid"].i(1);
  if (const std::string c = ips["category_name"].str(); !c.empty()) f.category = c;
  return f;
}

std::string flowQuery(const FlowFilter& f, double from, double to, int page, int side) {
  fc::JsonOut o;
  auto list = [&](const char* key, std::initializer_list<const char*> v) {
    o.arr(key);
    for (const char* s : v) o.s({}, s);
    o.end();
  };
  o.obj().raw("timestampFrom", ms(from)).raw("timestampTo", ms(to)).n("pageNumber", 0).n("pageSize", page).b("skip_count", true);
  if (f.action) list("action", {f.action == 1 ? "allowed" : "blocked"});
  if (f.risk == 1) list("risk", {"medium", "high"});
  if (f.risk == 2) list("risk", {"high"});
  if (f.way == 4) list("direction", {"outgoing", "local"});
  else if (f.way) list("direction", {f.way == 1 ? "outgoing" : f.way == 2 ? "incoming" : "local"});
  if (!f.mac.empty()) list(side == 2 ? "destination_mac" : "source_mac", {f.mac.c_str()});
  if (!f.region.empty()) list(side == 2 ? "source_region" : "destination_region", {f.region.c_str()});
  if (!f.service.empty()) list("service", {f.service.c_str()});
  if (!f.ports.empty()) {
    o.arr("destination_port");
    for (int p : f.ports) o.n({}, p);
    o.end();
  }
  if (!f.type.empty()) list("policy_type", {f.type.c_str()});
  if (!f.text.empty()) o.s("search_text", f.text);
  o.end();
  return o.text();
}

Past::Past(Source& s, std::function<void()> changed) : source_(s), changed_(std::move(changed)) {
  for (int i = 0; i < 2; i++) threads_.emplace_back([this] { work(); });
}
Past::~Past() {
  {
    std::lock_guard<std::mutex> lk(mu_);
    stop_ = true;
  }
  wake_.notify_all();
  for (std::thread& t : threads_) t.join();
}

std::shared_ptr<const Usage> Past::usage(const std::string& mac, Range r) {
  std::lock_guard<std::mutex> lk(mu_);
  const double now = fc::nowSec();
  if (usage_.size() > 40)  // what nobody has looked at for longest goes
    if (auto old = std::min_element(usage_.begin(), usage_.end(), [](auto& a, auto& b) { return a.second.seen < b.second.seen; }); !old->second.flying && now - old->second.seen > 60) usage_.erase(old);
  UsageJob& j = usage_[{mac, static_cast<int>(r)}];
  if (!j.shown) {
    j.mac = mac, j.range = r;
    j.now.bars = cuts(r, fc::unixNow(), coarse_[static_cast<int>(r)]);
    show(j);
  }
  const bool idle = now - j.seen > kWanted;
  j.seen = now;
  if (idle && !j.todo.empty()) j.todo.clear(), j.broken = true;  // the page was left half way, and the rest of that round may be hours old
  if (idle) wake_.notify_all();
  return j.shown;
}
std::shared_ptr<const Flows> Past::flows(const FlowFilter& f, bool fresh, bool more) {
  std::lock_guard<std::mutex> lk(mu_);
  const double now = fc::nowSec();
  bool ring = false;
  if (!flows_ || !(flows_->filter == f)) {
    flows_ = std::make_shared<FlowJob>();
    flows_->filter = f;
    show(*flows_);
  }
  ring = now - flows_->seen > kWanted || (more && !flows_->more) || (fresh && !flows_->fresh);
  flows_->seen = now, flows_->fresh = fresh, flows_->more = more;
  if (ring) wake_.notify_all();
  return flows_->shown;
}
std::shared_ptr<const FlowStats> Past::stats(int period) {
  std::lock_guard<std::mutex> lk(mu_);
  StatsJob& j = stats_[std::clamp(period, 0, 3)];
  const double now = fc::nowSec();
  const bool idle = now - j.seen > kWanted;
  j.seen = now;
  if (!j.shown) j.shown = std::make_shared<FlowStats>();
  if (idle) wake_.notify_all();
  return j.shown;
}
void Past::wantNames() {
  std::lock_guard<std::mutex> lk(mu_);
  namesWanted_ = fc::nowSec();
}
std::string Past::appName(int cat, int app) const {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = apps_.find(cat * 65536 + app);
  return it == apps_.end() ? std::string() : it->second;
}
std::string Past::catName(int cat) const {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = cats_.find(cat);
  return it == cats_.end() ? std::string() : it->second;
}
void Past::refresh() {
  {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto& [k, j] : usage_) j.due = 0, j.fails = 0;
    for (StatsJob& j : stats_) j.due = 0, j.fails = 0;
    if (flows_) flows_ = [&] {
      auto j = std::make_shared<FlowJob>();
      j->filter = flows_->filter, j->seen = flows_->seen, j->shown = flows_->shown;
      return j;
    }();
    for (auto& [k, j] : kept_)
      if (j.again < kForever || !j.shown->at) j.due = 0, j.fails = 0;
    for (auto& old : logs_) {
      auto j = std::make_shared<LogJob>();
      j->filter = old->filter, j->seen = old->seen, j->shown = old->shown, old = std::move(j);
    }
    namesDue_ = 0;
  }
  wake_.notify_all();
}
bool Past::busy() const {
  std::lock_guard<std::mutex> lk(mu_);
  const double now = fc::nowSec();
  for (auto& [k, j] : usage_)
    if (j.flying && now - j.seen < kWanted) return true;
  for (const StatsJob& j : stats_)
    if (j.flying && now - j.seen < kWanted) return true;
  for (auto& [k, j] : kept_)
    if (j.flying && now - j.seen < kWanted) return true;
  for (const auto& j : logs_)
    if (j->flying && now - j->seen < kWanted) return true;
  return flows_ && flows_->flying;
}

void Past::work() {
  fc::nameThread(L"console history");
  std::unique_lock<std::mutex> lk(mu_);
  while (!stop_) {
    const double now = fc::nowSec();
    if (askUsage(lk, now) || askNames(lk, now) || askFlows(lk, now) || askStats(lk, now) || askLog(lk, now) || askKept(lk, now)) {
      if (stop_) break;
      lk.unlock();
      if (changed_) changed_();
      lk.lock();
    } else {
      wake_.wait_for(lk, std::chrono::milliseconds(400));
    }
  }
}

// ---- usage ---------------------------------------------------------------------------------------------

void Past::show(UsageJob& j) {
  Usage u = j.now;
  if (!u.bars.empty()) u.from = u.bars.front().from, u.to = std::min(u.bars.back().to, fc::unixNow());
  j.shown = std::make_shared<const Usage>(std::move(u));
}
/** What to ask for now. Pieces that ended a while ago stay as they are. */
void Past::plan(UsageJob& j) {
  const double t = fc::unixNow();
  std::vector<Usage::Bar> v = cuts(j.range, t, coarse_[static_cast<int>(j.range)]);
  j.todo.clear(), j.broken = false;
  for (int i = static_cast<int>(v.size()) - 1; i >= 0; i--) {
    for (const Usage::Bar& old : j.now.bars)
      if (old.from == v[i].from && old.to == v[i].to) v[i] = old;
    if (!v[i].known || v[i].to > j.now.at - 900) j.todo.insert(j.todo.begin(), i);  // the last of the list is asked for first
  }
  j.todo.push_back(-1);
  j.now.bars = std::move(v);
}

bool Past::askUsage(std::unique_lock<std::mutex>& lk, double now) {
  UsageJob* j = nullptr;
  for (auto& [key, x] : usage_) {
    if (now - x.seen > kWanted || x.due > now) continue;
    if (x.todo.empty() && !x.flying) plan(x);
    if (!x.todo.empty() && (!j || x.seen > j->seen)) j = &x;
  }
  if (!j) return false;
  const int part = j->todo.back();
  j->todo.pop_back();
  j->flying++;
  const double t = fc::unixNow();
  const Usage::Bar bar = part >= 0 ? j->now.bars[part] : Usage::Bar{j->now.bars.front().from, t};
  const std::string span = "?start=" + ms(bar.from) + "&end=" + ms(std::min(bar.to, t)), mac = j->mac;
  const std::pair key{mac, static_cast<int>(j->range)};
  lk.unlock();
  fc::HttpReply r = source_.get(V + "traffic" + (mac.empty() ? "" : "/" + mac) + span + "&includeUnidentified=true", 20000);
  const fc::JsonDoc doc(std::move(r.body));
  const fc::Json root = doc.root();
  std::vector<Usage::Who> who;
  for (fc::Json c : root["client_usage_by_app"]) who.push_back(whoFrom(c));
  lk.lock();
  if (stop_) return true;
  auto it = usage_.find(key);
  if (it == usage_.end()) return true;
  j = &it->second;
  j->flying--;
  if (!r.ok() || !doc.ok() || read::refused(doc)) {
    if (!j->broken) j->fails++;
    j->broken = true;
    j->due = fc::nowSec() + later(j->fails);
    j->todo.clear();
    j->now.error = trouble(r);
    show(*j);
    return true;
  }
  double down = 0, up = 0;
  for (const Usage::Who& w : who) down += w.down, up += w.up;
  if (part == -1) {
    j->now.told = true, j->now.at = t, j->now.down = down, j->now.up = up, j->now.error.clear();
    if (mac.empty()) {
      j->now.apps = appsFrom(root["total_usage_by_app"]);
      std::sort(who.begin(), who.end(), [](const Usage::Who& a, const Usage::Who& b) { return a.all() > b.all(); });
      j->now.clients = std::move(who);
    } else {
      j->now.apps = who.empty() ? std::vector<Usage::App>() : std::move(who[0].apps);
    }
  } else {
    for (Usage::Bar& b : j->now.bars)
      if (b.from == bar.from && b.to == bar.to) b.down = down, b.up = up, b.known = true;
  }
  if (j->todo.empty() && !j->flying && !j->broken) {
    j->fails = 0;
    bool& coarse = coarse_[static_cast<int>(j->range)];
    if (!coarse && overlapping(j->now)) {
      coarse = true;
      for (auto& [k, x] : usage_)
        if (x.range == j->range) x.now.bars.clear(), x.due = 0, plan(x), show(x);
    } else {
      static constexpr double again[] = {60, 300, 900, 1800};
      j->due = fc::nowSec() + again[static_cast<int>(j->range)];
    }
  }
  show(*j);
  return true;
}

// ---- flows ---------------------------------------------------------------------------------------------

void Past::show(FlowJob& j) {
  static uint64_t version = 0;
  auto f = std::make_shared<Flows>();
  for (const FlowJob::Side& s : j.sides) f->back = std::max(f->back, s.back);
  // What one side brought from further back waits for the other one: the list has no gaps that fill up later.
  f->list.assign(j.list.begin(), std::partition_point(j.list.begin(), j.list.end(), [&](const auto& x) { return x->t >= f->back; }));
  f->filter = j.filter, f->end = j.end, f->at = fc::unixNow(), f->error = j.error, f->version = ++version;
  j.shown = std::move(f);
}

bool Past::askFlows(std::unique_lock<std::mutex>& lk, double now) {
  // How far back a question reaches depends on the console: a search with few results goes through every flow of that
  // time, which takes a busy console half a minute for some hours. So the first ones are short, and the time they take
  // says how long the next may be.
  constexpr double kShort = 600, kLong = 7 * kDay;
  const std::shared_ptr<FlowJob> j = flows_;
  if (!j || now - j->seen > kWanted || j->flying || j->due > now) return false;
  const double t = fc::unixNow();
  const FlowFilter f = j->filter;
  const double start = f.none() ? kHour : kShort;
  if (j->sides.empty()) {
    // The console can't look at both ends at once: a client or a country is asked for as the source and as the destination.
    const bool ends = !f.mac.empty() || !f.region.empty();
    if (!ends) j->sides.push_back({0, t, start});
    if (ends && f.way != 2) j->sides.push_back({1, t, start});
    if (ends && f.way != 1) j->sides.push_back({2, t, start});
    j->top = t, j->newer = now + 5;
  }
  const bool up = j->fresh && now >= j->newer;
  if (!up && (j->end || j->list.size() >= kFlows || (j->begun && !j->more && j->shown->list.size() >= 100))) return false;
  // Going back, it is the turn of the side that got the least far, and it goes no further than the other one did.
  FlowJob::Side* next = &j->sides[0];
  for (FlowJob::Side& s : j->sides)
    if (s.back > next->back) next = &s;
  const double b = up ? t : next->back;
  double a = up ? j->top - 120 : b - next->step;
  std::vector<int> sides;
  for (const FlowJob::Side& s : j->sides) {
    if (up || &s == next) sides.push_back(s.end);
    if (!up && s.back < b) a = std::max(a, s.back);
  }
  const int page = j->list.empty() ? 100 : 200;
  j->flying++;
  lk.unlock();
  std::vector<std::shared_ptr<const Flow>> got;
  double edge = a;  // complete down to here
  bool full = false, ok = true;
  fc::HttpReply bad;
  const double asked = fc::nowSec();
  for (int side : sides) {
    fc::HttpReply r = source_.ask(V + "traffic-flows", flowQuery(f, a, b, page, side), 30000);
    const fc::JsonDoc doc(std::move(r.body));
    const fc::Json list = doc.root()["data"];
    if (!r.ok() || !doc.ok() || !list.isArr() || read::refused(doc)) {
      ok = false, bad = r;
      break;
    }
    double last = b;
    for (fc::Json x : list) got.push_back(std::make_shared<const Flow>(flowFrom(x))), last = std::min(last, got.back()->t);
    if (static_cast<int>(list.size()) >= page) full = true, edge = std::max(edge, last);
  }
  const double took = fc::nowSec() - asked;
  lk.lock();
  j->flying--;
  if (stop_ || flows_ != j) return true;
  if (!ok) {
    if (!up && took > 10 && b - a > kShort) {  // too much at once
      next->step = std::max(kShort, (b - a) / 4);
      return true;
    }
    j->fails++;
    j->due = fc::nowSec() + later(j->fails);
    j->error = trouble(bad);
    show(*j);
    return true;
  }
  j->fails = 0, j->error.clear();
  if (up && full && edge > j->top) {  // too many came in between: start again from the newest
    j->list.clear(), j->ids.clear(), j->end = false;
    for (FlowJob::Side& s : j->sides) s.back = edge, s.step = start;
  }
  const size_t before = j->list.size();
  for (auto& x : got)
    if (x->t >= edge && x->t < t + kDay && j->ids.emplace(x->id, true).second) j->list.push_back(std::move(x));
  if (j->list.size() != before) std::stable_sort(j->list.begin(), j->list.end(), [](const auto& p, const auto& q) { return p->t > q->t; });
  if (up) {
    j->top = b, j->newer = fc::nowSec() + 5;
  } else {
    j->more = false;  // answered: whoever needs even more asks again
    next->back = edge < b ? edge : b - 0.001;
    if (took > 4) next->step = std::max(kShort, (b - a) / 2);
    else if (!full && took < 1 && b - a > next->step * 0.9) next->step = std::min(kLong, next->step * (took < 0.3 ? 4 : 2));
    j->end = std::all_of(j->sides.begin(), j->sides.end(), [&](const FlowJob::Side& s) { return s.back <= t - kOldest; });
  }
  j->begun = true;
  show(*j);
  return true;
}

bool Past::askStats(std::unique_lock<std::mutex>& lk, double now) {
  static const char* const names[] = {"HOUR", "DAY", "WEEK", "MONTH"};
  static constexpr double again[] = {60, 300, 900, 1800};
  int i = 0;
  while (i < 4 && (now - stats_[i].seen > kWanted || stats_[i].due > now || stats_[i].flying)) i++;
  if (i == 4) return false;
  stats_[i].flying++;
  lk.unlock();
  fc::HttpReply r = source_.get(V + "traffic-flow-latest-statistics?period=" + names[i] + "&top=30", 30000);
  const fc::JsonDoc doc(std::move(r.body));
  const fc::Json d = doc.root();
  auto s = std::make_shared<FlowStats>();
  if (r.ok() && doc.ok() && !read::refused(doc)) {
    static const char* const risks[] = {"low", "medium", "high"};
    for (int k = 0; k < 3; k++) s->allowed[k] = d["allowed_count_by_risk"][risks[k]].num(), s->blocked[k] = d["blocked_count_by_risk"][risks[k]].num();
    for (fc::Json x : d["top_all_count_by_client"]) s->clients.push_back({fc::lower(x["client_mac"].str()), x["client_name"].str(), x["count"].num()});
    for (fc::Json x : d["top_all_count_by_destination"]) s->destinations.push_back({x["destination"].str(), x["mostFrequentRegion"].str(), x["count"].num()});
    for (fc::Json x : d["top_blocked_count_by_policy"]) s->policies.push_back({x["policy_id"].str(), x["policy_name"].str(), x["count"].num(), x["count"].num(), x["policy_type"].str()});
    for (fc::Json x : d["top_blocked_count_by_client"]) s->stopped.push_back({fc::lower(x["client_mac"].str()), x["client_name"].str(), x["count"].num(), x["count"].num()});
    for (fc::Json x : d["all_count_by_region"]) s->regions.push_back({std::string(x.key()), "", x.num(), d["blocked_count_by_region"][x.key()].num()});
    std::stable_sort(s->regions.begin(), s->regions.end(), [](const FlowStats::Item& a, const FlowStats::Item& b) { return a.n > b.n; });
    for (fc::Json x : d["top_all_traffic_by_application"]) s->apps.push_back({x["category_id"].i(), x["application_id"].i(), x["bytes"].num(), 0});
    s->at = fc::unixNow();
  }
  lk.lock();
  StatsJob& j = stats_[i];
  j.flying--;
  if (s->at) {
    j.fails = 0, j.due = fc::nowSec() + again[i];
  } else {
    if (j.shown) *s = *j.shown;
    s->error = trouble(r);
    j.due = fc::nowSec() + later(++j.fails);
  }
  j.shown = std::move(s);
  return true;
}

// ---- the console's own log -------------------------------------------------------------------------------

std::shared_ptr<const ConsoleLog> Past::log(const LogFilter& f, bool fresh, bool more) {
  if (!f.routing && f.event.empty()) counts();  // says what else is in it
  std::lock_guard<std::mutex> lk(mu_);
  const double now = fc::nowSec();
  auto it = std::find_if(logs_.begin(), logs_.end(), [&](const auto& j) { return j->filter == f; });
  if (it == logs_.end()) {
    if (logs_.size() >= 6) logs_.erase(std::min_element(logs_.begin(), logs_.end(), [](const auto& a, const auto& b) { return a->seen < b->seen; }));
    logs_.push_back(std::make_shared<LogJob>());
    it = logs_.end() - 1;
    (*it)->filter = f;
    show(**it);
  }
  LogJob& j = **it;
  const bool ring = now - j.seen > kWanted || (more && !j.more) || (fresh && !j.fresh);
  j.seen = now, j.fresh = fresh, j.more = more;
  if (ring) wake_.notify_all();
  return j.shown;
}
void Past::show(LogJob& j) {
  static uint64_t version = 0;
  auto l = std::make_shared<ConsoleLog>();
  l->filter = j.filter, l->list = j.list, l->end = j.end, l->at = j.begun ? fc::unixNow() : 0, l->error = j.error, l->version = ++version;
  j.shown = std::move(l);
}
bool Past::askLog(std::unique_lock<std::mutex>& lk, double now) {
  constexpr double kReach = 120 * kDay, kAgain = 10;
  std::shared_ptr<LogJob> j;
  bool up = false;
  for (const auto& x : logs_) {
    if (now - x->seen > kWanted || x->flying || x->due > now) continue;
    const bool newer = x->begun && x->fresh && now >= x->newer, older = !x->end && x->list.size() < kEntries && (!x->begun || x->more);
    if ((newer || older) && (!j || x->seen > j->seen)) j = x, up = newer;
  }
  if (!j) return false;
  // What policy-based routes do can fill most of the log. The console can't leave something out, so it is asked for
  // everything else by name.
  std::vector<std::string> events;
  if (!j->filter.event.empty()) {
    events.push_back(j->filter.event);
  } else if (!j->filter.routing) {
    const auto it = kept_.find("counts");
    const auto c = it == kept_.end() ? nullptr : std::static_pointer_cast<const LogCounts>(it->second.shown);
    if (!c || (!c->at && c->error.empty())) return false;
    if (std::any_of(c->events.begin(), c->events.end(), [](const auto& e) { return routing(e.first); })) {
      for (const auto& [name, n] : c->events)
        if (!routing(name)) events.push_back(name);
      if (events.empty()) events.push_back("DEVICE_UNREACHABLE");  // there is nothing else, and no names would mean all
    }
  }
  // An entry can be of a kind that wasn't in the log before, so looking for new ones goes back a little.
  const double t = fc::unixNow(), b = up || !j->begun ? t : j->back, a = up ? j->top - 300 : t - kReach;
  const int page = j->begun ? 200 : 100;
  const std::string query = logQuery(j->filter, events, a, b, page);
  j->flying++;
  lk.unlock();
  fc::HttpReply r = source_.ask(V + "system-log/all", query, 30000);
  const fc::JsonDoc doc(std::move(r.body));
  const fc::Json list = doc.root()["data"];
  const bool ok = r.ok() && doc.ok() && list.isArr() && !read::refused(doc);
  std::vector<std::shared_ptr<const LogEntry>> got;
  double last = b;
  if (ok)
    for (fc::Json e : list)
      if (auto x = std::make_shared<const LogEntry>(read::entry(e)); x->t) last = std::min(last, x->t), got.push_back(std::move(x));
  const bool full = !got.empty() && static_cast<int>(list.size()) >= page;
  lk.lock();
  j->flying--;
  if (stop_ || std::find(logs_.begin(), logs_.end(), j) == logs_.end()) return true;
  if (!ok) {
    j->due = fc::nowSec() + later(++j->fails), j->error = trouble(r);
    show(*j);
    return true;
  }
  j->fails = 0, j->error.clear();
  if (up && full && last > j->top) j->list.clear(), j->ids.clear(), j->end = false, j->back = last;  // too many came in between
  const size_t before = j->list.size();
  for (auto& e : got)
    if (j->ids.emplace(e->id, true).second) j->list.push_back(std::move(e));
  if (j->list.size() != before) std::stable_sort(j->list.begin(), j->list.end(), [](const auto& p, const auto& q) { return p->t > q->t; });
  if (up || !j->begun) j->top = b, j->newer = fc::nowSec() + kAgain;
  if (!up) {
    j->more = false, j->end = !full;
    j->back = j->list.size() == before ? last - 1 : last + 0.001;  // others may be from the same moment
  }
  j->begun = true;
  show(*j);
  return true;
}

// ---- the histories in record.h ---------------------------------------------------------------------------

void Past::seen(KeptJob& j) {
  const double now = fc::nowSec();
  const bool idle = now - j.seen > kWanted;
  j.seen = now;
  if (idle) wake_.notify_all();
  if (kept_.size() <= 200) return;  // what nobody has looked at for longest goes
  const auto old = std::min_element(kept_.begin(), kept_.end(), [](const auto& a, const auto& b) { return a.second.seen < b.second.seen; });
  if (!old->second.flying && now - old->second.seen > 60) kept_.erase(old);
}
bool Past::askKept(std::unique_lock<std::mutex>& lk, double now) {
  auto next = kept_.end();
  for (auto it = kept_.begin(); it != kept_.end(); ++it) {
    const KeptJob& x = it->second;
    if (now - x.seen <= kWanted && x.due <= now && !x.flying && (next == kept_.end() || x.due < next->second.due)) next = it;
  }
  if (next == kept_.end()) return false;
  const std::string name = next->first;
  const std::shared_ptr<const Kept> old = next->second.shown;
  const auto ask = next->second.ask;
  next->second.flying++;
  lk.unlock();
  const std::shared_ptr<const Kept> got = ask(source_, *old);
  lk.lock();
  const auto it = kept_.find(name);
  if (stop_ || it == kept_.end()) return true;
  KeptJob& j = it->second;
  j.flying--, j.shown = got, j.fails = got->error.empty() ? 0 : j.fails + 1;
  j.due = fc::nowSec() + (j.fails ? later(j.fails) : got->more ? 0 : j.again);
  return true;
}

bool Past::askNames(std::unique_lock<std::mutex>& lk, double now) {
  if (named_ || now - namesWanted_ > kWanted || namesDue_ > now) return false;
  namesDue_ = now + 60;  // one thread at a time, and not again soon if it fails
  lk.unlock();
  std::unordered_map<int, std::string> cats, apps;
  bool ok = true;
  auto list = [&](const char* what, std::unordered_map<int, std::string>& into) {
    for (int from = 0; ok;) {
      fc::HttpReply r = source_.get(O + what + "?limit=200&offset=" + std::to_string(from), 12000);
      const fc::JsonDoc doc(std::move(r.body));
      const fc::Json page = doc.root()["data"];
      ok = r.ok() && doc.ok();
      for (fc::Json x : page) into[x["id"].i()] = x["name"].str();
      from += static_cast<int>(page.size());
      if (!page.size() || from >= doc.root()["totalCount"].i()) break;
    }
  };
  list("dpi/categories", cats), list("dpi/applications", apps);
  lk.lock();
  if (ok) named_ = true, cats_ = std::move(cats), apps_ = std::move(apps);
  return true;
}

}  // namespace net
