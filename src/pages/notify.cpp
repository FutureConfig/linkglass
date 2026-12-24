// Windows notifications about what happens on the network, for as long as the app runs.
#include "../app.h"

#include <roapi.h>
#include <windows.data.xml.dom.h>
#include <windows.ui.notifications.h>
#include <wrl/event.h>
#include <wrl/wrappers/corewrappers.h>

#include <deque>
#include <thread>

namespace app {

namespace {
namespace toasts = ABI::Windows::UI::Notifications;
namespace dom = ABI::Windows::Data::Xml::Dom;
using Microsoft::WRL::Wrappers::HStringReference;

constexpr wchar_t kId[] = L"FutureConfig." APP_WIDE(APP_NAME);  // what Windows knows them by
constexpr wchar_t kKey[] = L"Software\\Classes\\AppUserModelId\\FutureConfig." APP_WIDE(APP_NAME);

struct Toast {
  std::string title, text;
  std::string about;           // a later one about the same thing takes the place of this one
  bool loud = false;           // with a sound
  std::function<void()> open;  // on a click, on the drawing thread
};

std::mutex g_clickMu;
std::function<void()> g_clicked;
bool g_let = false;  // an automated run may show them
std::atomic<int> g_off{0};  // 1: Windows has them turned off for this app, 2: for all apps or by an administrator

std::wstring escaped(const std::string& s) {
  std::string out;
  for (char c : s) {
    if (c == '&') out += "&amp;";
    else if (c == '<') out += "&lt;";
    else if (c == '>') out += "&gt;";
    else if (c == '"') out += "&quot;";
    else if (c == '\n') out += "&#10;";
    else if (static_cast<unsigned char>(c) >= 32) out += c;
  }
  return fc::wide(out);
}

/** Shows them, on a thread of its own: Windows can take its time. */
class Sender {
 public:
  ~Sender() {
    {
      std::lock_guard<std::mutex> lk(mu_);
      stop_ = true;
    }
    ring_.notify_all();
    if (thread_.joinable()) thread_.join();
  }
  void show(Toast t) {
    std::lock_guard<std::mutex> lk(mu_);
    queue_.push_back(std::move(t));
    begin();
  }
  void look() {
    std::lock_guard<std::mutex> lk(mu_);
    look_ = true;
    begin();
  }

 private:
  void begin() {
    if (!thread_.joinable()) thread_ = std::thread([this] { work(); });
    ring_.notify_all();
  }
  void work() {
    fc::nameThread(L"notifications");
    if (FAILED(RoInitialize(RO_INIT_MULTITHREADED))) return;
    {
      std::deque<ComPtr<toasts::IToastNotification>> shown;  // they have to stay for a click on one to be heard
      std::unique_lock<std::mutex> lk(mu_);
      while (!stop_) {
        if (queue_.empty() && !look_) {
          ring_.wait(lk);
          continue;
        }
        const bool only = queue_.empty();
        look_ = false;
        Toast t;
        if (!only) t = std::move(queue_.front()), queue_.pop_front();
        lk.unlock();
        if (only) {
          setting(notifier().Get());
        } else {
          ComPtr<toasts::IToastNotification> made;
          if (const HRESULT hr = put(t, made); FAILED(hr)) fc::logLine(fc::fmt("notification: 0x%08lx", static_cast<unsigned long>(hr)));
          if (made) shown.push_back(std::move(made));
          if (shown.size() > 40) shown.pop_front();
        }
        lk.lock();
      }
    }
    RoUninitialize();
  }
  /** Windows takes them only from an app it knows, which here means a name and an icon in this user's registry. */
  static void introduce() {
    const std::wstring icon = fc::appDir() + L"\\icon.png";
    if (GetFileAttributesW(icon.c_str()) == INVALID_FILE_ATTRIBUTES)
      if (const HRSRC group = FindResourceW(nullptr, MAKEINTRESOURCEW(1), RT_GROUP_ICON))
        if (const HGLOBAL all = LoadResource(nullptr, group))
          if (const int id = LookupIconIdFromDirectoryEx(static_cast<BYTE*>(LockResource(all)), TRUE, 256, 256, LR_DEFAULTCOLOR))
            if (const HRSRC one = FindResourceW(nullptr, MAKEINTRESOURCEW(id), RT_ICON))
              if (const HGLOBAL data = LoadResource(nullptr, one)) {
                const std::string_view png(static_cast<const char*>(LockResource(data)), SizeofResource(nullptr, one));
                if (png.starts_with("\x89PNG")) fc::writeFileAtomic(icon, png);  // the largest one is stored as such
              }
    auto set = [](const wchar_t* name, const std::wstring& value) { RegSetKeyValueW(HKEY_CURRENT_USER, kKey, name, REG_SZ, value.c_str(), static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t))); };
    set(L"DisplayName", APP_WIDE(APP_NAME));
    set(L"IconUri", icon);
  }
  static ComPtr<toasts::IToastNotifier> notifier() {
    ComPtr<toasts::IToastNotificationManagerStatics> manager;
    ComPtr<toasts::IToastNotifier> n;
    if (SUCCEEDED(RoGetActivationFactory(HStringReference(RuntimeClass_Windows_UI_Notifications_ToastNotificationManager).Get(), IID_PPV_ARGS(&manager)))) manager->CreateToastNotifierWithId(HStringReference(kId).Get(), &n);
    return n;
  }
  static void setting(toasts::IToastNotifier* n) {
    toasts::NotificationSetting is;
    if (n && SUCCEEDED(n->get_Setting(&is))) g_off = is == toasts::NotificationSetting_Enabled ? 0 : is == toasts::NotificationSetting_DisabledForApplication ? 1 : 2;
  }
  static HRESULT put(const Toast& t, ComPtr<toasts::IToastNotification>& made) {
    static bool known = false;
    if (!known) introduce(), known = true;
    const std::wstring xml = L"<toast><visual><binding template=\"ToastGeneric\"><text>" + escaped(t.title) + L"</text><text>" + escaped(t.text) + L"</text></binding></visual>" + (t.loud ? L"" : L"<audio silent=\"true\"/>") + L"</toast>";
    ComPtr<IInspectable> blank;
    ComPtr<dom::IXmlDocument> doc;
    ComPtr<dom::IXmlDocumentIO> text;
    HRESULT hr = RoActivateInstance(HStringReference(RuntimeClass_Windows_Data_Xml_Dom_XmlDocument).Get(), &blank);
    if (SUCCEEDED(hr)) hr = blank.As(&doc);
    if (SUCCEEDED(hr)) hr = doc.As(&text);
    if (SUCCEEDED(hr)) hr = text->LoadXml(HStringReference(xml.c_str(), static_cast<unsigned>(xml.size())).Get());
    if (FAILED(hr)) return hr;
    ComPtr<toasts::IToastNotificationFactory> factory;
    ComPtr<toasts::IToastNotification> toast;
    hr = RoGetActivationFactory(HStringReference(RuntimeClass_Windows_UI_Notifications_ToastNotification).Get(), IID_PPV_ARGS(&factory));
    if (SUCCEEDED(hr)) hr = factory->CreateToastNotification(doc.Get(), &toast);
    if (FAILED(hr)) return hr;
    if (ComPtr<toasts::IToastNotification2> more; SUCCEEDED(toast.As(&more)) && !t.about.empty()) {
      const std::wstring tag = fc::wide(fc::fmt("%016zx", std::hash<std::string>()(t.about)));  // there is a limit to how long it can be
      more->put_Tag(HStringReference(tag.c_str(), static_cast<unsigned>(tag.size())).Get());
    }
    EventRegistrationToken token;
    using Handler = ABI::Windows::Foundation::ITypedEventHandler<toasts::ToastNotification*, IInspectable*>;
    toast->add_Activated(Microsoft::WRL::Callback<Handler>([open = t.open](toasts::IToastNotification*, IInspectable*) -> HRESULT {
      {
        std::lock_guard<std::mutex> lk(g_clickMu);
        g_clicked = open;
      }
      if (!IsIconic(G.hwnd)) SetForegroundWindow(G.hwnd);  // here at once: the click gives the right to it, and the next one takes it
      PostMessageW(G.hwnd, WM_APP_FRONT, 0, 0);
      poke();
      return S_OK;
    }).Get(), &token);
    const ComPtr<toasts::IToastNotifier> n = notifier();
    if (!n) return E_FAIL;
    hr = n->Show(toast.Get());
    setting(n.Get());
    if (SUCCEEDED(hr)) made = std::move(toast);
    return hr;
  }

  std::mutex mu_;
  std::condition_variable ring_;
  std::deque<Toast> queue_;
  bool stop_ = false, look_ = false;
  std::thread thread_;
};
Sender& sender() {
  static Sender s;
  return s;
}

/** How something that was noticed is announced, if it is worth that. */
std::optional<Toast> toastFor(const net::Happening& h) {
  using H = net::Happening;
  if (!h.weight) return std::nullopt;
  Toast t;
  t.text = h.text, t.about = h.mac, t.loud = h.weight != 3;
  int kind = 0;
  switch (h.kind) {
    case H::Line:
      kind = TELL_INTERNET;
      t.title = h.weight == 2 ? "Internet Connection Down" : h.weight == 3 ? "Internet Connection Restored" : "Internet Failover";
      t.about = "internet";
      for (const net::Wan& w : N->wans)
        if (h.weight > 1 && fc::startsWith(h.text, w.name)) t.about = "internet " + w.key;
      t.open = [] { jump(Page::Overview); };
      break;
    case H::Gear:
      kind = TELL_DEVICES;
      t.title = h.weight == 2 ? "Device Offline" : h.weight == 3 ? "Device Online" : "Device Restarted";
      t.open = [mac = h.mac] { jump(Page::Device, mac); };
      break;
    case H::Speed:
      kind = TELL_LINKS;
      t.title = h.weight == 3 ? "Link Speed Restored" : "Link Speed Dropped";
      t.about += " " + std::to_string(h.port);
      t.open = [mac = h.mac, port = h.port] { selectPort(mac, port), jump(Page::Device, mac); };
      break;
    case H::Fresh: {
      kind = TELL_CLIENTS;
      t.title = "New Client";
      if (const size_t colon = h.text.find(": "); fc::startsWith(h.text, "New client") && colon != std::string::npos) t.text = h.text.substr(colon + 2) + h.text.substr(10, colon - 10);
      t.loud = false;
      t.open = [mac = h.mac] { jump(Page::Clients, mac); };
      break;
    }
    default: return std::nullopt;
  }
  return cfg.tell & kind ? std::optional(std::move(t)) : std::nullopt;
}
/** What intrusion prevention had to do is in the console's own log only. */
void threats(std::vector<Toast>& to, bool first) {
  static std::set<std::string> known;
  static bool met = false;
  static double asked = -1e9;
  if (first) known.clear(), met = false, asked = -1e9;
  const double t = fc::nowSec();
  if (t - asked > 60) asked = t;
  if (t - asked > 2.5) return;  // by then it has answered
  const auto log = live->past->log({.category = "SECURITY", .severity = 2, .routing = true}, true, false);
  if (!log->at) return;
  for (const auto& e : log->list) {
    if (!known.insert(e->id).second || !met) continue;
    to.push_back({e->title, said(*e), e->id, true, [] { showLog({.category = "SECURITY", .severity = 2}); }});
  }
  met = true;
}
}  // namespace

void letNotify() { g_let = true; }
int notificationsOff() {
  static double asked = -1e9;
  if (HKEY k; now() - asked > 2 && RegOpenKeyExW(HKEY_CURRENT_USER, kKey, 0, KEY_READ, &k) == ERROR_SUCCESS) {  // before the first one there is nothing to turn off
    RegCloseKey(k);
    asked = now();
    sender().look();
  }
  return g_off;
}
void notifyTest() {
  if (!background || g_let) sender().show({"Notifications are on", APP_NAME " will notify you here.", "test", true, [] {}});
}

void notifications() {
  static double of = 0;  // which connection
  static std::vector<Toast> held;
  static double since = 0;
  static std::deque<double> before;  // when the last ones were shown
  std::function<void()> open;
  {
    std::lock_guard<std::mutex> lk(g_clickMu);
    open = std::exchange(g_clicked, {});
  }
  if (open && live) open(), dirty(2);
  if (!live) return;
  const bool first = of != live->began;
  if (first) of = live->began, held.clear();
  const std::vector<net::Happening> fresh = live->fresh();
  if (live->net()->demo || masked() || (background && !g_let)) return;
  const size_t had = held.size();
  for (const net::Happening& h : fresh)
    if (auto t = toastFor(h)) held.push_back(std::move(*t));
  if (cfg.tell & TELL_THREATS) threats(held, first);
  if (held.empty()) return;
  const double t = fc::nowSec();
  if (!had) since = t;
  while (!before.empty() && t - before.front() > 60) before.pop_front();
  // A switch takes others with it when it goes, and they turn up one after the other.
  if (t - since < (before.size() > 4 ? 30 : 2)) return;
  if (held.size() > 3) {
    std::string lines;
    for (size_t i = 0; i < held.size() && i < 3; i++) lines += (i ? "\n" : "") + held[i].text;
    if (held.size() > 3) lines += "\nand " + std::to_string(held.size() - 3) + " more";
    const bool loud = std::any_of(held.begin(), held.end(), [](const Toast& x) { return x.loud; });
    held = {{fc::plural(static_cast<long long>(held.size()), "event", "events"), lines, "", loud, [] { jump(Page::Logs, "events"); }}};
  }
  for (Toast& x : held) sender().show(std::move(x)), before.push_back(t);
  held.clear();
}

}  // namespace app
