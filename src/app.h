#pragma once
// What the pages share: which one is open, the data of this frame, and the pieces they are put together from.
// All of it belongs to the drawing thread.
#include "health.h"
#include "live.h"
#include "rules.h"
#include "ui.h"
#include "version.h"

#include <optional>
#include <set>

namespace app {
using namespace ui;

enum class Page : uint8_t { Overview, Device, Clients, History, Wifi, Ports, Networks, Firewall, Blocked, Logs, Flows, Traffic };
struct View {
  Page page = Page::Overview;
  std::string id;       // a device's or a client's MAC, a network's id
  uint64_t opened = 0;  // another number each time a page is opened. Going back to one finds the old number, and what was picked there
  bool operator==(const View&) const = default;
};
const View& view();
/** Opens a page from another; Esc comes back. */
void go(Page p, const std::string& id = {});
/** Picks something else on the page that is open. */
void pick(const std::string& id);
/** Opens a page from the sidebar, with nothing to go back to. */
void jump(Page p, const std::string& id = {});
bool canGoBack();
void goBack();

/** What Windows notifications are shown for. */
enum Tell : int { TELL_INTERNET = 1, TELL_DEVICES = 2, TELL_LINKS = 4, TELL_THREATS = 8, TELL_CLIENTS = 16 };
struct Settings {
  std::string host, cert, key, console;  // key: encrypted by Windows for this user
  int port = 443;
  int hdr = 2;
  int span = 60;  // seconds shown in the internet graph
  bool refused = false;  // the console no longer takes the key
  bool changes = false;  // changing things on the console is allowed; each change is confirmed all the same
  int tell = TELL_INTERNET | TELL_DEVICES | TELL_LINKS | TELL_THREATS;
  bool updates = true;   // look for a new version of the app by itself
  WINDOWPLACEMENT place{};
  bool placed = false;
};
extern Settings cfg;
void loadSettings();
void saveSettings();

extern std::unique_ptr<net::Live> live;
extern std::shared_ptr<const net::Net> N;                              // this frame's picture
extern std::shared_ptr<const std::vector<net::Happening>> Log;
extern uint64_t news, logNews;  // go up when there is another N or Log, for what is worked out from them and kept
extern net::Link link_;
extern std::string env;  // --env: read the address and key from this file instead of the settings
extern bool background;  // an automated run: stay behind other windows and keep no settings
/** Something on the page moves by itself: keep drawing. */
void moving();
/** Nothing has come from the console for a while: what is on screen is old, so nothing on it should look busy. */
bool silent();
void openConsole(const std::string& host, int port, const std::string& cert, const std::string& key);
/** The console with the certificate `was` shows another one now, and keeps its history. */
void sameConsole(const std::string& was, const std::string& is);
void openDemo();
void disconnect();
/** Started with --mask: names and addresses are stand-ins. */
bool masked();
/** The client this PC is, if it is on this network. */
const net::Client* thisPc();
/** Whether a client is this PC. With a cable and Wi-Fi in use at once it is two of them. */
bool isThisPc(const net::Client& c);

// ---- figures ----------------------------------------------------------------------------------
std::string rate(double bytesPerSecond);   // "12 Mbps", or nothing when next to nothing moves
std::string rate0(double bytesPerSecond);  // the same, with "0 Mbps"
std::string amount(double bytes);          // "18.4 GB"
std::string roughly(double n);             // "12.4 k"
std::string withCommas(int64_t n);         // "9,310"
/** One of the console's own words, such as "CONTENT_FILTERING" or "emerging-scan", as a label. */
std::string titled(std::string word);
float heat(double bytesPerSecond);         // 0 to 1, by magnitude
uint32_t speedColor(int mbps);
uint32_t bandColor(net::Band b);
uint32_t hueOf(const net::Network* w);
uint32_t signalColor(int dbm);
std::string dbm(int v);  // with a real minus sign; 0 is no reading
float signalPart(int dbm);  // for a bar, 0 to 1
uint32_t airColor(const std::string& mac);  // an access point's in every picture of the air
std::string portName(const net::Device& d, int idx);
/** What a hardware address belongs to, as it is called here: a client, however long ago it was here, or a device. */
std::string nameFor(const std::string& mac, std::string_view said = {});  // `said`: what to call it if nothing better than its maker is known
std::string deviceName(const std::string& mac);  // of an access point or switch, which may be gone
/** The page about it, if there is one. */
std::optional<View> viewFor(const std::string& mac);
std::string amounts(double down, double up);  // both, with their arrows
using net::countryName;
/** Keeps what a page shows, and has the page painted again when it is another one than last time. */
template <typename T>
void latest(std::shared_ptr<const T>& kept, std::shared_ptr<const T> is) {
  if (kept != is) kept = std::move(is), dirty(2);
}

// ---- pieces -----------------------------------------------------------------------------------
constexpr float kSide = 224, kGap = 10;
/** A titled panel. Returns the room inside, under the title. */
R panel(const R& r, std::string_view title, uint32_t color, std::string_view sub = {}, float keep = 0);  // `keep`: stays free at the right of that line
/** "↓ 412 Mbps  ↑ 38 Mbps", ending at x. */
void downUp(float right, float y, double down, double up, int font = F_MED);
/** A figure on a wash of colour that deepens with it. */
void rateCell(const R& cell, double bytesPerSecond, uint32_t color);
void dot(float cx, float cy, const Color& c, float rad = 3.5f);
/** A small coloured square and a name: a network. */
float networkTag(float x, float cy, const net::Network* w, float maxW, int font = F_BODY);
void bar(const R& r, float part, const Color& c);
/** A name and its value. */
struct Fact {
  std::string name, value;
  uint32_t color = pal::text;
  std::optional<View> open;           // a click opens this
  bool copies = false;                // a click copies the value
  float part = -1;                    // a bar beside it, 0 to 1
  const net::Network* net = nullptr;  // a coloured square before it
  bool head = false;                  // what follows belongs to it
  std::optional<net::Change> change;  // a switch that asks for this change, showing the opposite of what it would become
  const char* act = nullptr;          // a button with this label in place of the switch
  std::function<void()> run;          // what that button does instead
  std::string no;                     // why the switch or the button can't be used here
  std::optional<bool> on = {};        // a switch for something that stays on this PC: it calls `run`
  std::function<void()> pick = {};    // a click on the line, apart from its switch
};
/** Draws them under each other. Returns where the next would go. */
float facts(const R& r, const std::vector<Fact>& f, bool draw = true);
/** A small button at the right end of a panel's title. */
struct Tool {
  const char* label;  // or null for a cross that closes the panel
  std::function<void()> run;
  std::string no;  // why it can't be used
};
/** Draws them so that they end at `right`, and returns where they begin. */
float tools(float right, float y, const std::vector<Tool>& v, bool draw = true);
/** The same in a titled panel, as high as it has to be, with a note under them. Returns its lower edge; r.h is ignored. */
float factPanel(const R& r, std::string_view title, uint32_t color, std::string_view sub, const std::vector<Fact>& f, bool draw = true, std::string_view note = {}, const std::vector<Tool>& tools = {});
/** What can be done with something that can be switched, edited and deleted, and with a list of those. */
Fact itemSwitch(const net::Item& item, bool on);
std::vector<Tool> itemTools(const net::Item& item, std::function<void()> edit);
Tool addTool(const net::Item& blank, std::function<void()> edit);
/** The id of what was added to such a list just now, once: its page shows it then. */
std::string justAdded(const net::Item& blank);
/** One of a ranking. */
struct Top {
  std::string name, note;     // the note is shown in a hint
  double n = 0, blocked = 0;  // how much of the bar is red
  std::function<void()> act;  // on a click
};
/** The largest of something with a bar each. `none` stands in for an empty list; if that is empty too, the answer is still on its way. */
void topPanel(const R& r, const char* title, uint32_t color, std::string_view sub, const std::vector<Top>& v, const std::string& none, const char* unit = "flows");
/** A page's title, facts and tools. Returns what is left for the page. */
R header(const R& area, const std::string& title, const std::vector<std::string>& facts, const std::function<float(float right, float cy)>& tools = nullptr);
void empty(const R& r, std::string_view title, std::string_view text);
/** What can still be picked in the box that asks before a change. Draws its fields from the top of `r` and returns how high they are, which is all it does without `draw`.
    It rewrites the change to fit what is picked, and says in `wrong` what isn't right yet. */
using Form = std::function<float(const R& r, net::Change& c, std::string& wrong, bool draw)>;
/** Opens a box that says what a change will do, and sends it once that is confirmed. With `enter` the Enter key does that too, for a form to type into. */
void ask(const net::Change& c, Form form = {}, bool enter = false, float w = 460);
/** The field of a form that has the focus, for the box around it to keep it in sight. */
struct InFocus {
  const TextField* field = nullptr;
  R at;
};
extern InFocus inFocus;
/** The lines of a form, under each other: a name, and beside it something to type into, to open or to pick from. */
struct Lines {
  R r;
  bool draw;
  float names = 96;  // how wide the names are
  float y = r.y;
  R at{};                               // the last field that opens a list, for `choose`
  std::vector<TextField*> fields = {};  // the Tab key goes from one of them to the next
  void name(const char* s) const;
  /** Something that can't be changed here. */
  void says(const char* label, const std::string& value, std::string_view sub = {});
  /** A sentence about the line above it. */
  void note(std::string_view text);
  /** One of several that are all in sight. Returns the one that was clicked, or -1. `value` says under them what it is here. */
  int pick(const char* label, const std::vector<std::string>& items, int cur, std::string_view value = {});
  /** A field to type into, `w` wide or as wide as there is room, with a unit behind it. With `list` there is a button at its end that opens one. True when the text has changed. */
  bool type(const char* label, TextField& f, std::string_view placeholder, float w = 0, std::string_view unit = {}, bool* list = nullptr);
  /** The same with several lines to type into. */
  bool write(const char* label, TextField& f, std::string_view placeholder, int lines, size_t most);
  /** What was picked from a list, or `none`. True when it was clicked to open that list. */
  bool open(const char* label, const std::string& value, std::string_view none, std::string_view sub = {});
  /** Comes last. Returns how high they are. */
  float end();
};
/** A small button that stays pressed. */
bool chip(const R& b, std::string_view label, bool on);
/** The boxes in which something is set, added or edited. Null for a new one. */
void editLimit(const std::string& mac);
void editLock(const std::string& mac);
void editType(const std::string& mac);
void editLed(const std::string& mac);
void editForward(const net::Forward* f);
void editRecord(const net::DnsRecord* d);
void editRegions();
void editFilter(const net::ContentFilter* f);
/** A new one begins with these two zones. */
void editPolicy(const net::Policy* p, const std::string& from = {}, const std::string& to = {});
void movePolicy(const net::Policy& p);
/** The settings of a port, of a radio by its name, and of a Wi-Fi network. With `channel`, that one is picked already. */
void editPort(const std::string& mac, int idx);
void editRadio(const std::string& mac, const std::string& name, int channel = 0);
void editWifi(const std::string& id);
/** What can be done with a custom policy, for the panel about it. */
std::vector<Tool> policyTools(const net::Policy& p);
/** The id of the policy that was added or edited just now, once. */
std::string policyMade();
/** A button that opens it. Dimmed when it can't be done, with the reason in a hint. */
void changeButton(const R& r, const net::Change& c, std::string_view label, int style = B_PLAIN);
/** Says so in place of a list the console hasn't given, `what` being "policies" or the like. False if it has. */
bool untold(const R& r, const char* part, const char* what);
/** "3 networks" for a header, or nothing as long as the console hasn't listed them. */
std::string counted(const char* part, size_t n, const char* one, const char* many);

/** Where the sockets of a device are, as on its front. */
struct Faceplate {
  struct Cell {
    int idx;
    R r;
  };
  std::vector<Cell> cells;
  float w = 0, h = 0;
  const R* at(int idx) const {
    for (const Cell& c : cells)
      if (c.idx == idx) return &c.r;
    return nullptr;
  }
};
Faceplate faceplate(const net::Device& d, float copper, float fiber, float high, float gap, float rowGap, float groupGap);

/** What hangs off a port. */
struct Plugged {
  std::string name;    // nothing while the port is empty
  View open;           // its page
  std::string client;  // a client's MAC
  bool gear = false;   // one of the devices, or the line to the internet
  bool quiet = false;  // the port is lit but nobody is heard on it: who was there last, if anybody
  bool wan = false;    // the line to the internet, which carries none of the networks
};
Plugged plugged(const net::Device& d, int idx);
/** Speed before the port's link got slower, or 0 if it is as fast as it was. */
int speedBefore(const net::Device& d, int idx);
std::vector<TipLine> portTip(const net::Device& d, const net::Port& p);

/** The way from a client to the internet: what it goes through, and which sockets and cables that uses. */
struct Way {
  struct Hop {
    std::string name;
    int port = 0;        // where the way comes in
    View open;
    const char* ico = nullptr;
    int mbps = 0;        // of the link that leads here
    const net::Client* air = nullptr;  // that link is Wi-Fi
  };
  const net::Client* c = nullptr;
  std::vector<Hop> hops;
  std::set<std::pair<std::string, int>> sockets;
  std::set<std::string> cables;                            // by the device at their lower end; "internet" for the line
  std::vector<std::tuple<std::string, int, int>> through;  // a device, and the two sockets joined inside it
  int slowest = 0;
};
Way trace(const net::Net& n, const std::string& mac);

/** How busy a radio has been. `named` puts its access point's name on it. */
void radioCard(const R& r, const net::Device& d, const net::Radio& a, double span, bool named);
/** The meaning of its colours, ending at `right`. Returns where that begins. */
float airKeys(float right, float y);
/** Why a client couldn't connect. inside: in the middle of a sentence. */
std::string troubleText(const net::JoinTrouble& t, bool inside = false);

struct Curve {
  uint32_t color = pal::down;
  float width = 1.7f, fill = 0.28f, alpha = 1;
  bool steps = false;  // the figures are averages over the time since the last one
};
void gridLines(const R& r, double t0, double t1);
/** Draws samples as a line that moves with time. `at` gives time and value of the i-th. */
void curve(const R& r, double t0, double t1, float top, size_t n, const std::function<std::pair<double, float>(size_t)>& at, const Curve& c);
/** The next round figure above, in bytes per second, for the top of a graph. The finer steps are for one that doesn't move. */
double roundTop(double bytesPerSecond, bool fine = false);
std::string topName(double bytesPerSecond);  // "1 Gbps", for the top line

std::string timeOf(double t, bool seconds = true);  // "14:05:09" today, "3 Dec 14:05" before that

/** Marks when there was no connection to the internet. */
void outages(const R& r, double t0, double t1);
/** The pointer over a graph: a line at the sample nearest to it. Returns its number, or -1. */
int readAt(const R& r, double t0, double t1, size_t n, const std::function<double(size_t)>& at);
/** When the pointer is, for a tooltip: "14:05:09", or "3 Dec, 14:05" when the graph covers more than a day. */
std::string whenText(double t, double span);

/** Something is on its way: a small circle that turns, in the middle of where it will be. */
void turning(const R& r);
/** In place of a history that isn't there: that it is still coming, or why it won't. False if it is there. */
bool pending(const R& r, const net::Kept& k, std::string_view what);

// ---- averages and amounts over days and weeks --------------------------------------------------------
std::string shortDay(double t);       // "3 Dec"
double roundAmount(double bytes);     // the next round amount above, for the top of a graph
std::string roundName(double bytes);  // "50 GB"
/** Lines at round times and, under r, which times those are: hours within a day, days, or dates. */
void timeLines(const R& r, double t0, double t1);
enum class Measure : uint8_t { Percent, Signal, Bytes };
/** What a graph goes from and to, and the lines in between with what they stand for. */
struct Scale {
  Measure of = Measure::Percent;
  float low = 0, high = 100;
  std::vector<std::pair<float, std::string>> marks;
};
/** One with room for figures up to `most`. */
Scale scaleFor(Measure m, float most = 100);
std::string figure(Measure m, float v);  // "12%", "61 dBm" with its minus, "1.2 GB"
/** Its lines, with their names to the left of r. */
void scaleLines(const R& r, const Scale& s);
struct Trend {
  static constexpr float kNone = -1e9f;
  struct Point {
    double t = 0, span = 0;     // it stands for all of this time
    float v = kNone, part = 0;  // part: how much of it is of the second kind
    uint32_t color = 0;         // if not the trend's own
  };
  std::vector<Point> points;    // the oldest first
  Scale scale;
  uint32_t color = pal::cyan, other = pal::orange;
  bool bars = false;            // amounts, not averages
};
/** Draws one. Returns the point under the pointer, or -1. */
int trend(const R& r, double t0, double t1, const Trend& v);
std::string stretchText(double t, double span);  // "Yesterday, 14:00 to 15:00", "3 December"

// ---- files -------------------------------------------------------------------------------------------
using Rows = std::vector<std::vector<std::string>>;
/** A small button that writes a table to a CSV file, ending at `right`. `make` gives the headings and then the lines, and is only asked once it is clicked. Returns where the button begins.
    For a list that comes in bit by bit, `ready` asks for the rest and says how much of it is there, from 0 to 1. The file is written when all of it is. */
float exportButton(float right, float cy, const std::string& name, const std::function<Rows()>& make, const std::function<float()>& ready = nullptr);
bool exporting();  // from the click on one until its file is written
std::string stamp(double t);   // "2026-12-24 14:05:09" for a file; nothing for 0
std::string megabits(double bytesPerSecond);  // "12.34" for a file
/** What a file says about clients, and about ports. */
Rows clientRows(const std::vector<std::string>& macs);
struct PortAt {
  const net::Device* d;
  const net::Port* p;
};
Rows portRows(const std::vector<PortAt>& v);
std::string plain(double v);   // a number without a unit, for a file
/** For automated runs: the next table goes into this file without asking for a place. With a name, that button is pressed as well. */
void exportTo(const std::wstring& path, const std::string& name);
/** Says for a moment, at the bottom of the window, how something went. 0 fine, 1 worth a look, 2 failed. From any thread. */
void announce(const std::string& text, int mark = 0);

/** Has Windows show what happened lately, for what the settings say. The drawing thread calls this all the time, also while nobody can see the window. */
void notifications();
void notifyTest();       // shows one to see what they look like
int notificationsOff();  // 1: turned off in Windows for this app, 2: for all of them
void letNotify();        // an automated run shows none without this
constexpr UINT WM_APP_FRONT = WM_APP + 2;  // someone clicked one: the window should come to the front

// ---- new versions of the app ---------------------------------------------------------------------------
/** Makes ready to look for them, also `byItself` if the settings allow that. `standIn`: where instead of GitHub, for tests. `was`: the version this one has just replaced. */
void startUpdates(bool byItself, const std::string& standIn, const std::string& was);
void stopUpdates();
/** Starts the version that updates() has announced, at the very end of this one. */
void startNewVersion(int show);
/** The drawing thread calls this all the time, also while nobody can see the window. True: a new version is in place, and now is a good moment to start it. */
bool updates();
/** What there is to say about one, along the bottom of the window. It takes its room from the area. */
void updateBar(R& area);
float updateBarH();
/** The part of Settings about them. Returns its height. `close`: Settings is in the way of what was clicked. */
float updateSettings(float x, float y, float w, bool& close);

/** Places what a page is filtered by from left to right, in as many lines as it needs. */
struct Shelf {
  static constexpr float kH = 26, kApart = 8;
  R r;
  float keep = 0;  // stays free at the end of the first line
  float x = r.x, y = r.y;
  R place(float w) {
    if (x > r.x && x + w > r.r() - (y == r.y ? keep : 0)) x = r.x, y += kH + kApart;
    const R b{x, y, w, kH};
    x += w + kApart;
    return b;
  }
  float height() const { return y + kH - r.y; }
};
/** A field that opens a list. Clicked on its cross it goes back to any. Returns 1 to open the list, 2 to clear. */
int picker(const R& r, const char* label, const std::string& value);
/** The cross that closes a column of details. True when it was clicked. */
bool closed(float right, float y);

struct Column {
  const char* name;
  float share;
  int align = 0;
  bool big = false;  // the first click sorts from the largest
};
struct Table {
  int sort = 0;
  bool desc = false;
  Scroll scroll;
  std::vector<Column> cols;
  std::vector<float> xs;
  bool fixed = false;  // it has an order of its own
  /** Draws the headings; true when another order was picked. */
  bool head(const R& r);
  /** Draws the rows that are in sight. Returns the one that was clicked, or -1. */
  int rows(const R& r, int count, float rowH, int selected, const std::function<void(int, const R&, bool)>& draw);
  /** The arrow keys, Home, End and the page keys: which row to go to from `cur`, or -1. */
  int keys(const R& r, int count, float rowH, int cur);
  R cell(const R& row, int c) const { return {xs[c], row.y, xs[c + 1] - xs[c], row.h}; }
  void put(const R& row, int c, std::string_view s, const Color& color, int font = F_BODY) const;
};
int compareText(const std::string& a, const std::string& b);
/** Shortens `name` so that all of `tail` fits behind it: "Garden shed sw… 14". */
std::string fitBoth(int font, const std::string& name, const std::string& tail, float maxW);

// ---- what is worth knowing about ------------------------------------------------------------------
/** This second's checks, worked out once a second. */
const std::vector<net::Check>& checksNow();
/** Opens what a check is about. */
void goTo(const net::Check& c);
const char* happeningIcon(const net::Happening& h);
/** For 0 ordinary, 1 worth a look, 2 broke, 3 works again. */
Color weightColor(int weight);
View happeningView(const net::Happening& h);
void openHappening(const net::Happening& h);
/** What happened, newest first, under a heading for each day. `key` names what `keep` lets through; without a Scroll it shows what fits. */
void happenings(const R& r, Scroll* s, const std::string& key, const std::function<bool(const net::Happening&)>& keep, std::string_view none, std::string_view why);

// ---- the frame around the pages ---------------------------------------------------------------------
void sidebar(const R& r);
void banner(R& area);
/** While there is nothing to show yet: says so and returns true. */
bool waiting(const R& area);
/** A dot for fine, a triangle for worth a look, a diamond for broken. */
void mark(float cx, float cy, int level);
void findBox(const R& r);
void openFind();
void openSettings();
/** Something to pick from a list. */
struct Choice {
  std::string key, name, sub;
  const char* ico = nullptr;
  Color tint{};
  bool on = false;  // it is picked already
};
/** Opens a list under `anchor` with a box to type in. `make` fills it for what was typed; `took` gets the key of the one picked. The box that asks before a change stays open under it.
    To pick `several`, the list stays open until it is dismissed: each click calls `took`, which picks the one or lets go of it, and then `make` again. */
void choose(const R& anchor, std::string_view hint, std::function<std::vector<Choice>(const std::string&)> make, std::function<void(const std::string&)> took, bool several = false);
bool overlayOpen();
bool confirming();   // the box that asks before a change is open
bool telling();      // how a change went, or what became of a file, is still to be read at the bottom of the window
int overlayLayer();  // the one that gets the input: 0 the page, 1 a box over it, 2 a list over both
void overlays();
float headerTools(float right, float cy);
void connectPage(const R& r);
bool connecting();  // a key has been entered there: the console shows it only once

void overview(const R& r);
void devicePage(const R& r);
void clientsPage(const R& r);
/** Where one client has been, over a day up to three months. */
void historyPage(const R& r);
/** How long it was connected to each access point or switch in the last days. `more` adds a link to all of its history. Returns its lower edge. */
float placesPanel(const R& r, const std::string& mac, int days, bool more, bool draw = true);
void wifiPage(const R& r);
/** Every network the access points have heard, as a tab of the Wi-Fi page. */
void neighboursView(const R& r);
/** The last weeks of the Wi-Fi, as another. */
void airHistoryView(const R& r);
void networksPage(const R& r);
/** The addresses the gateway has given out, the names its DNS answers itself, and where it sends what, as tabs of the Networks page. */
void leasesView(const R& r);
void dnsView(const R& r);
void routesView(const R& r);
/** Picks a DNS record by its id, or the local DNS name of a client by its MAC address. */
void openRecord(const std::string& key);
void firewallPage(const R& r);
/** A policy in full, with its switches. */
std::vector<Fact> policyFacts(const net::Policy& p);
/** Where that can be seen what decided about a flow: a policy, a content filter or region blocking. */
std::optional<View> policyView(const net::Flow& f);
void blockedPage(const R& r);
/** What can be done about a flow, as a panel: let it through, block more of it, or have intrusion prevention leave it alone. Returns its lower edge. */
float actionPanel(const R& r, const std::shared_ptr<const net::Flow>& f, bool draw = true);
void logsPage(const R& r);
/** The app's own events, as a tab of the Logs page, and what to say about them beside its title. */
void eventsView(const R& r);
std::vector<std::string> eventsAbout();
/** Opens the console's log with this filter. */
void showLog(const net::LogFilter& f);
std::string said(const net::LogEntry& e);  // its message, with clients and devices called what they are called everywhere else
void portsPage(const R& r);
std::string plugText(const net::PortEvent& e);  // "Connected"
Color plugColor(const net::PortEvent& e);
/** For the page of a device: the addresses behind some of its ports, and what was plugged in and out there. Return their lower edge. */
float macPanel(const R& r, const net::Device& d, const std::vector<int>& ports, bool draw = true);
float plugPanel(const R& r, const net::Device& d, const std::vector<int>& ports, bool draw = true);
void flowsPage(const R& r);
/** Opens the list of flows with this filter. */
void showFlows(const net::FlowFilter& f);
/** The name of whoever is at one end of a flow: as it is called here, or a domain, or an address. */
std::string endName(const net::Flow::Side& s);
std::string appOf(const net::Flow& f);  // "Netflix"
/** What is known about one end. `act` is what the buttons say that filter by it, and `apply` gets how. */
std::vector<Fact> endFacts(const net::Flow& f, bool source, const char* act, const std::function<void(const std::function<void(net::FlowFilter&)>&)>& apply);
std::string wayName(net::Flow::Way w);  // "Outgoing"
std::vector<Choice> clientChoices(const std::string& typed);
void trafficPage(const R& r);
/** How much went over each internet connection by day and month, as a tab of the Traffic page. */
void dataUsageView(const R& r);
/** Usage over time as bars: downloaded below, uploaded on top of it. */
void usageBars(const R& r, const net::Usage& u);
/** One app and its part of the whole. `tall` has the bar under the name. */
void appRow(const R& row, const net::Usage& u, const net::Usage::App& a, bool tall);
void selectPort(const std::string& mac, int idx);
/** Opens the list of clients with these words in its filter. */
void findClients(const std::string& words);

extern const char *I_CHANGED, *I_FLOWS, *I_TRAFFIC, *I_OVERVIEW, *I_CLIENTS, *I_WIFI, *I_NETWORKS, *I_FIREWALL, *I_BLOCKED, *I_EVENTS, *I_GEAR, *I_SWITCH, *I_AP, *I_GATEWAY, *I_CABLE, *I_BACK, *I_GLOBE, *I_UPDATE, *I_NEW, *I_MOVE, *I_LEAVE, *I_SPEED, *I_PORTS, *I_EXPORT, *I_ADMIN;

}  // namespace app
