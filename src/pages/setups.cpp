// The boxes for the settings of a port, of a radio and of a Wi-Fi network.
#include <set>

#include "../air.h"
#include "forms.h"

namespace app {
using namespace forms;

namespace {
using net::Change;
using net::Port;
using net::Wlan;

// ---- a port --------------------------------------------------------------------------------------------------------
struct PortForm {
  std::string mac;
  int idx = 0;
  TextField name;
  bool on = true;
  std::string networkId, poe;
  Port::Tagged tagged = Port::All;
  List with = listOf({});          // the tagged networks, where only some are
  std::vector<std::string> known;  // those that were there to choose from
  int speed = 0;
};
std::vector<std::string> networkIds() {
  std::vector<std::string> v;
  for (const net::Network& w : N->networks) v.push_back(w.id);
  return v;
}
/** The networks that don't pass a port if only `with` are tagged there. As the console has it, if that means the same. */
std::vector<std::string> without(const std::vector<std::string>& with, const std::string& untagged, const net::PortSetup& was) {
  std::vector<std::string> v;
  for (const std::string& id : networkIds())
    if (id != untagged && !among(with, id)) v.push_back(id);
  std::vector<std::string> before = was.excluded;
  std::erase(before, untagged);
  for (const std::string& id : before)
    if (!N->network(id)) v.push_back(id);
  std::sort(v.begin(), v.end());
  return was.tagged == Port::Some && was.networkId == untagged && v == before ? was.excluded : v;
}
float portForm(const std::shared_ptr<PortForm>& s, const R& r, Change& c, std::string& wrong, bool draw) {
  Lines l{r, draw, 112};
  const net::Device* d = N->device(s->mac);
  const Port* p = d ? d->port(s->idx) : nullptr;
  if (!p) return l.end();
  const net::PortSetup& was = std::get<net::PortSetup>(*c.shown);
  net::PortSetup is = was;
  l.type("Name", s->name, "Port " + std::to_string(s->idx));
  is.name = net::portName(s->name.value(), was.name);
  // The console lets a network that is new pass every port. It does so here too, until somebody takes it out.
  for (const std::string& id : networkIds())
    if (!among(s->known, id)) {
      s->known.push_back(id);
      if (s->tagged != Port::NoneOf) s->with->push_back(id);
    }

  const std::string fixed = net::fixedPort(*N, *d, *p), profile = fixed.empty() ? net::profiled(*p) : "";
  const bool all = fixed.empty() && profile.empty();
  if (all) {
    if (const int hit = l.pick("Status", {"Enabled", "Disabled"}, !s->on); hit >= 0) {
      s->on = hit == 0, dirty(2);
      if (s->on && !was.on)  // the console keeps nothing for a port that is off, and it begins like a new one
        if (const net::Network* lan = N->untagged(); lan && s->networkId.empty()) s->networkId = lan->id, s->tagged = Port::All;
    }
    is.on = s->on;
  }
  if (all && s->on) {
    const net::Network* w = N->network(s->networkId);
    if (l.open("Native Network", s->networkId.empty() ? "None" : networkName(s->networkId), "", w ? net::subnetText(*w) : ""))
      choose(l.at, "Network", marked([](const std::string& typed) {
        std::vector<Choice> v = networkChoices(typed);
        if (has("None", typed)) v.push_back({"", "None", "Untagged traffic is dropped"});
        return v;
      }, s->networkId), [s](const std::string& id) { s->networkId = id; });
    if (const int hit = l.pick("Tagged VLANs", {"All", "None", "Custom"}, s->tagged == Port::All ? 0 : s->tagged == Port::NoneOf ? 1 : 2); hit >= 0) {
      if (hit == 2 && s->tagged == Port::All) *s->with = networkIds();
      s->tagged = hit == 0 ? Port::All : hit == 1 ? Port::NoneOf : Port::Some, dirty(2);
    }
    is.networkId = s->networkId, is.tagged = s->tagged, is.excluded.clear();
    if (s->tagged == Port::Some) {
      std::vector<std::string> with = *s->with;
      std::erase(with, s->networkId);
      if (l.open("Networks", shortly(named(with, networkName), r.w - l.names - 46), "Select"))
        several(l.at, "Network", s->with, [s](const std::string& typed) {
          std::vector<Choice> v = networkChoices(typed);
          std::erase_if(v, [&](const Choice& x) { return x.key == s->networkId; });
          return v;
        }, networkName);
      if (with.empty()) wrong = "Select the tagged networks.";
      is.excluded = without(with, s->networkId, was);
      if (is.excluded.empty()) is.tagged = Port::All;
    }
  }
  if (fixed.empty() && p->poe) {
    std::vector<std::string> modes = {"auto", "off"};
    if (!was.poe.empty() && !among(modes, was.poe)) modes.push_back(was.poe);
    const auto cur = std::find(modes.begin(), modes.end(), s->poe);
    if (const int hit = l.pick("PoE", named(modes, net::poeName), static_cast<int>(cur - modes.begin())); hit >= 0) s->poe = modes[hit], dirty(2);
    is.poe = s->poe;
  }
  if (all && (p->speeds.size() > 1 || s->speed)) {
    auto name = [](int mbps) { return mbps ? net::speedName(mbps) : std::string("Auto"); };
    if (l.open("Link Speed", name(s->speed), "", p->up && p->speed ? net::speedName(p->speed) + " now" : ""))
      choose(l.at, "Speed", marked([name, speeds = p->speeds](const std::string& typed) {
        std::vector<Choice> v;
        if (has(name(0), typed)) v.push_back({"0", name(0), "Both ends agree on a speed"});
        for (const int mbps : speeds)
          if (has(name(mbps), typed)) v.push_back({std::to_string(mbps), name(mbps), ""});
        return v;
      }, std::to_string(s->speed)), [s](const std::string& key) { s->speed = atoi(key.c_str()); });
    is.speed = s->speed;
  }
  if (!all) l.note(fixed.empty() ? profile : fixed);
  c.setup = std::make_shared<const net::Setup>(std::move(is));
  return l.end();
}

// ---- a radio -------------------------------------------------------------------------------------------------------
struct RadioForm {
  std::string mac, name;
  net::RadioSetup is;
  bool least = false;  // clients need a certain signal
  TextField dbm, floor;
};
/** The channels it can use with a width, and how much of each was taken when the access point last scanned. */
std::vector<Choice> channelChoices(const RadioForm& s, const std::string& typed) {
  std::vector<Choice> v;
  if (has("Auto", typed)) v.push_back({"0", "Auto", "The access point chooses"});
  const net::Device* d = N->device(s.mac);
  const net::Radio* r = nullptr;
  if (d)
    for (const net::Radio& x : d->radios)
      if (x.name == s.name) r = &x;
  if (!r) return v;
  std::vector<int> can = net::channelsFor(*N, *r, s.is.width);
  if (can.empty() && s.is.channel) can = {s.is.channel};
  for (const int c : can) {
    if (!has(std::to_string(c), typed)) continue;
    std::vector<std::string> about;
    const auto parts = net::channelsIn(r->band, c, s.is.width);
    if (r->band == net::Band::G5 && std::any_of(parts.begin(), parts.end(), [](int x) { return std::find(N->allowed.radar.begin(), N->allowed.radar.end(), x) != N->allowed.radar.end(); })) about.push_back("DFS");
    if (const int busy = net::usedAt(*N, s.mac, r->band, c, s.is.width); busy >= 0) about.push_back(fc::fmt("%d%% used", busy));
    v.push_back({std::to_string(c), std::to_string(c), fc::join(about, ", ")});
  }
  return v;
}
/** A signal in dBm, with or without its sign. 1 for what is none, and for 0, which would turn it off. */
int signalOf(const TextField& f) {
  std::string s = fc::trim(f.value());
  if (fc::startsWith(s, "\xE2\x88\x92")) s = s.substr(3);
  if (fc::startsWith(s, "-")) s = s.substr(1);
  const int dbm = s.empty() || s.size() > 3 || s.find_first_not_of("0123456789") != std::string::npos ? 0 : atoi(s.c_str());
  return dbm ? -dbm : 1;
}
float radioForm(const std::shared_ptr<RadioForm>& s, const R& r, Change& c, bool draw) {
  Lines l{r, draw, 112};
  const net::Device* d = N->device(s->mac);
  const net::Radio* radio = nullptr;
  if (d)
    for (const net::Radio& x : d->radios)
      if (x.name == s->name) radio = &x;
  if (!radio) return l.end();
  net::RadioSetup& is = s->is;
  if (l.open("Channel", is.channel ? std::to_string(is.channel) : "Auto", "", radio->channel && radio->channel != is.channel ? std::to_string(radio->channel) + " now" : ""))
    choose(l.at, "Channel", marked([s](const std::string& typed) { return channelChoices(*s, typed); }, std::to_string(is.channel)), [s](const std::string& key) { s->is.channel = atoi(key.c_str()); });

  std::vector<int> widths;
  for (const int w : {20, 40, 80, 160, 240, 320}) {
    const bool can = N->told("allowed") ? !net::channelsFor(*N, *radio, w).empty() : w != 240;
    if (w == is.width || (w <= radio->widest && can)) widths.push_back(w);
  }
  if (!is.width) widths.insert(widths.begin(), 0);
  const std::vector<std::string> names = [&] {
    std::vector<std::string> v;
    for (const int w : widths) v.push_back(w ? std::to_string(w) : "Auto");
    return v;
  }();
  const float y = l.y;
  if (names.size() == 1) {
    l.says("Channel Width", names[0] + " MHz");
  } else {
    if (const int hit = l.pick("Channel Width", names, static_cast<int>(std::find(widths.begin(), widths.end(), is.width) - widths.begin())); hit >= 0) is.width = widths[hit], dirty(2);
    if (draw) textC(r.x + l.names + segmentedW(names) + 10, y + 13, F_BODY, col(pal::dim), "MHz");
  }

  static const std::vector<std::string> powers = {"auto", "low", "medium", "high", "custom"};
  const auto cur = std::find(powers.begin(), powers.end(), is.power);
  if (const int hit = l.pick("Transmit Power", {"Auto", "Low", "Medium", "High", "Custom"}, static_cast<int>(cur - powers.begin())); hit >= 0) {
    is.power = powers[hit], dirty(2);
    if (is.power == "custom") begin(s->dbm), s->floor.focused = false;
  }
  if (is.power == "custom") l.type("", s->dbm, "20", 64, radio->most ? fc::fmt("dBm, from %d to %d", radio->least, radio->most) : "dBm");
  is.dbm = is.power == "custom" ? number(s->dbm, -1) : 0;

  if (const int hit = l.pick("Minimum RSSI", {"Off", "On"}, s->least); hit >= 0) {
    s->least = hit != 0, dirty(2);
    if (s->least) begin(s->floor), s->dbm.focused = false;
  }
  if (s->least) l.type("", s->floor, "-75", 64, "dBm, from \xE2\x88\x92" "90 to \xE2\x88\x92" "67");
  is.floor = s->least ? signalOf(s->floor) : 0;
  c.setup = std::make_shared<const net::Setup>(is);
  return l.end();
}

// ---- a Wi-Fi network -----------------------------------------------------------------------------------------------
struct WifiForm {
  std::string id;
  Wlan::Lock lock = Wlan::Wpa2;
  TextField password;
  std::shared_ptr<net::Secret> typed;  // what is in that field
  enum { Always, Custom, Same } when = Always;
  Times times;
  WifiForm() { password.password = true; }
  ~WifiForm() { password.clear(); }
};
float wifiForm(const std::shared_ptr<WifiForm>& s, const R& r, Change& c, std::string& wrong, bool draw) {
  Lines l{r, draw};
  const Wlan* w = N->wlan(s->id);
  if (!w) return l.end();
  const net::WifiSetup& was = std::get<net::WifiSetup>(*c.shown);
  net::WifiSetup is = was;
  if (const std::string fixed = net::fixedLock(*w); !fixed.empty()) {
    l.says("Security", w->security);
    l.note(fixed);
  } else {
    std::vector<Wlan::Lock> locks = {Wlan::Wpa2, Wlan::Wpa23, Wlan::Wpa3};
    if (was.lock == Wlan::Open) locks.insert(locks.begin(), Wlan::Open);
    std::vector<std::string> names;
    for (const Wlan::Lock x : locks) names.push_back(net::lockName(x));
    if (const int hit = l.pick("Security", names, static_cast<int>(std::find(locks.begin(), locks.end(), s->lock) - locks.begin())); hit >= 0) {
      s->lock = locks[hit], dirty(2);
      if (was.lock == Wlan::Open && hit) begin(s->password);
    }
    is.lock = s->lock;
    if (s->lock != Wlan::Open) {
      const float y = l.y;
      if (l.type("Password", s->password, was.lock == Wlan::Open ? "8 to 63 characters" : "Unchanged", r.w - l.names - 62)) {
        std::string text = s->password.value();
        s->typed = text.empty() ? nullptr : std::make_shared<net::Secret>(text);
      }
      if (draw && chip({r.r() - 54, y, 54, 26}, "Show", s->password.shown)) s->password.shown = !s->password.shown, dirty(2);
      is.password = s->typed;
    }
  }
  if (w->oddTimes) {
    l.says("Schedule", "Custom", "Set in UniFi");
  } else {
    std::vector<std::string> names = {"Always On", "Custom"};
    if (was.off.size() > 1) names.push_back("Unchanged");  // the lines below have room for one of them
    if (const int hit = l.pick("Schedule", names, s->when); hit >= 0) s->when = static_cast<decltype(s->when)>(hit), dirty(2);
    if (s->when == WifiForm::Custom) {
      l.note("The network is off at these times:");
      s->times.lines(l);
      is.off = {s->times.hours(wrong)};
    } else if (s->when == WifiForm::Always) {
      is.off.clear();
    } else {
      std::vector<std::string> v;
      for (const net::Hours& h : was.off) v.push_back(net::hoursText(h));
      l.note("The network is off at these times: " + fc::join(v, "; "));
    }
    if (net::sameTimes(is.off, was.off)) is.off = was.off;
  }
  c.setup = std::make_shared<const net::Setup>(std::move(is));
  return l.end();
}
}  // namespace

void editPort(const std::string& mac, int idx) {
  const net::Device* d = N->device(mac);
  const Port* p = d ? d->port(idx) : nullptr;
  if (!p) return;
  const Change c = net::setting(*N, *d, *p);
  const net::PortSetup& is = std::get<net::PortSetup>(*c.shown);
  auto s = std::make_shared<PortForm>();
  s->mac = mac, s->idx = idx, s->on = is.on, s->networkId = is.networkId, s->poe = is.poe, s->tagged = is.tagged, s->speed = is.speed;
  s->name.set(is.name), begin(s->name);
  s->known = networkIds();
  if (is.tagged == Port::Some)
    for (const std::string& id : s->known)
      if (!among(is.excluded, id)) s->with->push_back(id);
  ask(c, [s](const R& r, Change& x, std::string& wrong, bool draw) { return portForm(s, r, x, wrong, draw); }, true);
}
void editRadio(const std::string& mac, const std::string& name, int channel) {
  const net::Device* d = N->device(mac);
  if (!d) return;
  for (const net::Radio& r : d->radios) {
    if (r.name != name) continue;
    const Change c = net::setting(*d, r);
    auto s = std::make_shared<RadioForm>();
    s->mac = mac, s->name = name, s->is = std::get<net::RadioSetup>(*c.shown), s->least = s->is.floor != 0;
    s->dbm.set(std::to_string(s->is.dbm ? s->is.dbm : static_cast<int>(r.power > 0 ? std::lround(r.power) : r.most)));
    s->floor.set(std::to_string(s->is.floor ? s->is.floor : -75));
    if (channel) s->is.channel = channel;
    return ask(c, [s](const R& at, Change& x, std::string&, bool draw) { return radioForm(s, at, x, draw); }, true);
  }
}
void editWifi(const std::string& id) {
  const Wlan* w = N->wlan(id);
  if (!w) return;
  auto s = std::make_shared<WifiForm>();
  s->id = id, s->lock = w->lock;
  if (w->off.size() == 1) s->when = WifiForm::Custom, s->times = Times(w->off[0]);
  if (w->off.size() > 1) s->when = WifiForm::Same;
  ask(net::setting(*w), [s](const R& r, Change& x, std::string& wrong, bool draw) { return wifiForm(s, r, x, wrong, draw); }, true);
}

}  // namespace app
