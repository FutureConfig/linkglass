// The first page: finds the console, says which one it is, and takes the key.
#include "../app.h"

#include <future>

namespace app {

namespace {
struct Found {
  std::string host, name, model, error;
  int port = 443;
  fc::HttpReply seen;
  bool vouched = false;  // Windows trusts the certificate
};
struct Tried {
  int status = 0;
  std::string error, key;
};
std::future<Found> g_looking;
std::future<Tried> g_trying;
Found g_found;
std::string g_problem;
TextField g_host, g_key;
bool g_started = false, g_typed = false;  // typed: the address is entered by hand
bool g_saved = false;                     // there is a key from before that may still do

std::string modelName(const std::string& code) {
  static const std::pair<const char*, const char*> known[] = {{"UDMPRO", "UDM Pro"}, {"UDMPROSE", "UDM SE"}, {"UDMPROMAX", "UDM Pro Max"}, {"UDM", "Dream Machine"}, {"UDR", "Dream Router"}, {"UDW", "Dream Wall"}, {"UXG", "UXG"}, {"UCGMAX", "Cloud Gateway Max"}, {"UCG", "Cloud Gateway Ultra"}, {"UCK", "Cloud Key"}, {"UCKP", "Cloud Key Plus"}};
  for (auto& [c, name] : known)
    if (code == c) return name;
  return code;
}

Found look(std::string host, int port) {
  Found f;
  f.host = host, f.port = port;
  fc::HttpsReader r(host, port);
  f.seen = r.look("/api/system");
  if (!f.seen.status) f.error = f.seen.error + ".";
  else if (!f.seen.ok()) f.error = "The device at this address isn't a UniFi console.";
  if (!f.error.empty()) return f;
  fc::JsonDoc d(std::move(f.seen.body));
  f.name = d.root()["name"].str(), f.model = modelName(d.root()["hardware"]["shortname"].str());
  if (f.model.empty()) f.error = "The device at this address isn't a UniFi console.";
  else f.vouched = r.trusted("/api/system") == f.seen.cert;
  return f;
}
Tried tryKey(const std::string& host, int port, const std::string& cert, const std::string& key, bool saved) {
  fc::HttpsReader r(host, port);
  r.pin(cert);
  r.secret("X-API-KEY", key);
  const fc::HttpReply a = r.get("/proxy/network/api/s/default/stat/sysinfo", 8000);
  if (a.ok()) return {200, ""};
  if (a.status == 401 || a.status == 403) return {a.status, saved ? "The console no longer accepts the saved API key. Enter a new one." : "The console rejected this API key. Check that it was copied in full."};
  if (a.status == 404) return {404, "This console doesn't run UniFi Network."};
  if (a.status) return {a.status, fc::fmt("The console returned error %d. It may still be starting.", a.status)};
  return {0, a.error + "."};
}
template <typename T>
bool ready(std::future<T>& f) {
  return f.valid() && f.wait_for(std::chrono::seconds(0)) == std::future_status::ready;
}
void lookAt(const std::string& host, int port) {
  if (g_looking.valid()) return;
  g_problem.clear();
  g_found = {};
  g_looking = std::async(std::launch::async, [=] {
    Found f = look(host, port);
    poke();
    return f;
  });
}
/** "https://192.168.1.1:443/network" and the like, down to the host. */
void lookAtTyped() {
  std::string s = fc::trim(g_host.value());
  if (const size_t p = s.find("://"); p != std::string::npos) s = s.substr(p + 3);
  s = s.substr(0, s.find('/'));
  int port = 443;
  if (const size_t c = s.find(':'); c != std::string::npos) port = std::clamp(atoi(s.c_str() + c + 1), 1, 65535), s = s.substr(0, c);
  if (!s.empty()) lookAt(s, port);
}
std::string fingerprint(const std::string& hex) {
  std::string s;
  for (size_t i = 0; i < 16 && i + 1 < hex.size(); i += 2) s += (s.empty() ? "" : " ") + hex.substr(i, 2);
  for (char& c : s) c = static_cast<char>(toupper(static_cast<unsigned char>(c)));
  return s;
}
/** Whether this is the console the app was connected to before, going by its address. */
bool isKnown() { return !cfg.cert.empty() && cfg.host == g_found.host && cfg.port == g_found.port; }
}  // namespace

bool connecting() { return !live && (g_trying.valid() || !g_key.w.empty()); }

void connectPage(const R& r) {
  if (!g_started) {
    g_started = true;
    g_key.password = true;
    std::string old = fc::unprotect(cfg.key);
    g_saved = !old.empty() && !cfg.refused;
    fc::wipe(old);
    const std::string gate = background ? "" : fc::defaultGateway();
    if (!cfg.host.empty()) lookAt(cfg.host, cfg.port);  // the one that was used before
    else if (!gate.empty()) lookAt(gate, 443);
    else g_typed = true;
  }
  if (ready(g_looking)) {
    g_found = g_looking.get();
    if (!g_found.error.empty()) {
      g_problem = g_typed ? g_found.error : "No console found at this PC's gateway. Enter its address.";
      if (!g_typed) g_typed = true, g_host.focused = true;
    } else {
      g_key.focused = true;
    }
    dirty(2);
  }
  if (ready(g_trying)) {
    Tried t = g_trying.get();
    if (t.status == 200) {
      if (!isKnown() || (cfg.cert != g_found.seen.cert && !g_found.vouched)) cfg.changes = false;  // that was allowed for another one
      if (isKnown() && cfg.cert != g_found.seen.cert) sameConsole(cfg.cert, g_found.seen.cert);
      cfg.host = g_found.host, cfg.port = g_found.port, cfg.cert = g_found.seen.cert, cfg.console = g_found.name;
      cfg.key = fc::protect(t.key);
      saveSettings();
      openConsole(cfg.host, cfg.port, cfg.cert, t.key);
      fc::wipe(t.key);
      g_key.clear();
      g_started = false;
      return;
    }
    if (g_key.w.empty() && (t.status == 401 || t.status == 403)) g_saved = false;
    fc::wipe(t.key);
    g_problem = t.error;
    dirty(2);
  }
  const bool looking = g_looking.valid(), trying = g_trying.valid(), have = !g_found.host.empty() && g_found.error.empty();

  const bool known = have && isKnown(), saved = known && g_saved;
  const bool changed = known && cfg.cert != g_found.seen.cert && !g_found.vouched;

  const float w = 520, h = changed ? 466.f : 432.f;
  const R box{std::round((r.w - w) / 2), std::max(16.f, std::round((r.h - h) / 2 - 24)), w, h};
  card(box, 14, col(pal::panel), col(pal::border));
  const float x = box.x + 32, rw = box.w - 64;
  float y = box.y + 28;
  text(x, y, F_HEAD, col(pal::text), "Connect to a UniFi Console");
  y += 36;
  y += para({x, y, rw, 60}, F_BODY, col(pal::dim), "The app connects directly to the console over your local network.", 19) + 20;

  text(x, y, F_BOLD, col(pal::text2), "Console");
  y += 24;
  if (g_typed && !have) {
    const float bw = buttonW("Find");
    textField(g_host, {x, y, rw - bw - 8, 32}, "IP address or hostname, such as 192.168.1.1");
    const bool enter = g_host.focused && key(VK_RETURN);
    if (looking) {
      spinner(x + rw - bw / 2, y + 16, 8, acc(pal::cyan));
      moving();
    } else if (button({x + rw - bw, y, bw, 32}, "Find", B_PLAIN, !g_host.w.empty()) || enter) {
      lookAtTyped();
    }
  } else {
    const R b{x, y, rw, 44};
    card(b, 8, col(pal::card), col(have ? pal::borderHover : pal::border));
    if (looking) {
      spinner(b.x + 24, b.cy(), 8, acc(pal::cyan));
      moving();
      textC(b.x + 46, b.cy(), F_BODY, col(pal::dim), "Searching for a console on this network");
    } else {
      icon(I_GATEWAY, b.x + 15, b.cy() - 9, 18, acc(pal::cyan));
      const bool plain = g_found.name.empty() || masked();
      const float nw = textC(b.x + 46, b.cy(), F_BOLD, col(pal::text), fit(F_BOLD, plain ? g_found.model : g_found.name, 200));
      if (!masked()) textC(b.x + 46 + nw + 10, b.cy(), F_BODY, col(pal::dim), (plain ? "" : g_found.model + "  \xC2\xB7  ") + g_found.host + (g_found.port == 443 ? "" : ":" + std::to_string(g_found.port)));
      const std::string other = "Use Another Console";
      if (link(b.r() - 14 - textW(F_SMALL, other), b.cy() - lineH(F_SMALL) / 2, F_SMALL, other, acc(pal::cyan))) g_found = {}, g_typed = true, g_problem.clear(), g_host.focused = true;
    }
  }
  y += g_typed && !have ? 32 : 44;
  if (have) {
    y += 8;
    if (g_found.vouched) {
      text(x, y, F_SMALL, col(pal::soft), "Certificate trusted by Windows");
    } else if (changed) {
      mark(x + 6, y + 8, 1);
      y += para({x + 20, y, rw - 20, 60}, F_SMALL, col(pal::text2), "The certificate has changed. This is expected after a reset or an update. Otherwise, another device may be using this address.", 17);
      text(x + 20, y, F_SMALL, col(pal::soft), "New certificate: " + fingerprint(g_found.seen.cert));
    } else {
      text(x, y, F_SMALL, col(pal::soft), "Certificate fingerprint (pinned when you connect): " + fingerprint(g_found.seen.cert));
    }
    y += 16;
  }
  y += 22;

  text(x, y, F_BOLD, col(pal::text2), "API Key");
  y += 22;
  text(x, y, F_BODY, col(pal::dim), "In UniFi Network: Settings > Control Plane > Integrations > Create API Key");
  y += 26;
  textField(g_key, {x, y, rw, 32}, saved ? "Leave empty to use the saved key" : "Paste the API key");
  const bool enter = g_key.focused && key(VK_RETURN) && !changed;  // a changed certificate takes a look and a click
  y += 38;
  if (!g_problem.empty()) mark(x + 6, y + 9, 1), text(x + 20, y, F_BODY, col(pal::text), fit(F_BODY, g_problem, rw - 20));
  else text(x, y, F_SMALL, col(pal::soft), "Encrypted by Windows for your account on this PC. Only sent to this console.");

  const float by = box.b() - 32 - 28;
  if (link(x, by + 8, F_BODY, "Open the Demo Network", acc(pal::cyan))) return openDemo();
  const float cw = std::max(110.f, buttonW("Connect", B_GO));
  const R go{box.r() - 32 - cw, by, cw, 32};
  if (trying) {
    spinner(go.cx(), go.cy(), 9, acc(pal::cyan));
    moving();
  } else if (const bool can = have && (saved || !g_key.w.empty()); button(go, "Connect", B_GO, can) || (enter && can)) {
    g_problem.clear();
    const bool old = g_key.w.empty();
    std::string key = old ? fc::unprotect(cfg.key) : fc::trim(g_key.value());
    g_trying = std::async(std::launch::async, [host = g_found.host, port = g_found.port, cert = g_found.seen.cert, key, old]() mutable {
      Tried t = tryKey(host, port, cert, key, old);
      t.key = std::move(key);  // the one that was tried, whatever is in the box by now
      poke();
      return t;
    });
    fc::wipe(key);
  }
  if (key(VK_TAB)) std::swap(g_host.focused, g_key.focused);
}

}  // namespace app
