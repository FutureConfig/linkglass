// Tables as CSV files, to go on with in a spreadsheet: plain figures with their unit in the heading, not the rounded
// ones on screen.
#include "../app.h"

#include <shobjidl_core.h>

#include <thread>

namespace app {

namespace {
std::mutex g_mu;
std::wstring g_next;  // where the next one goes in an automated run
std::string g_press;  // and whose button is to be pressed for it
std::atomic<bool> g_saving = false;  // Windows asks where to, or the file is being written
std::string g_loading;               // the table with this name still has to be read to its end
double g_loadingAt = 0;              // when its page was last seen

bool pressed(const std::string& name) {
  std::lock_guard<std::mutex> lk(g_mu);
  if (g_press.empty() || !fc::startsWith(name, g_press)) return false;
  g_press.clear();
  return true;
}

void write(const std::wstring& path, const std::string& text) {
  const std::string name = fc::utf8(path.substr(path.find_last_of(L"\\/") + 1));
  if (fc::writeFileAtomic(path, text)) announce("Saved " + name);
  else announce("Couldn't save " + name + ". The file may be open in another program.", 2);
}
/** Asks where to. Windows' dialog runs on a thread of its own: this one goes on drawing, and the window's is needed for the dialog. */
void save(const std::string& name, std::string text) {
  if (std::unique_lock<std::mutex> lk(g_mu); !g_next.empty()) {
    const std::wstring to = std::exchange(g_next, {});
    lk.unlock();
    return write(to, text);
  }
  if (background || g_saving.exchange(true)) return;
  std::thread([owner = G.hwnd, name = fc::wide(name), text = std::move(text)] {
    const HRESULT com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    {
      ComPtr<IFileSaveDialog> d;
      ComPtr<IShellItem> to;
      PWSTR path = nullptr;
      const COMDLG_FILTERSPEC kinds[] = {{L"CSV file", L"*.csv"}};
      if (SUCCEEDED(CoCreateInstance(CLSID_FileSaveDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&d)))) {
        d->SetFileTypes(1, kinds), d->SetDefaultExtension(L"csv"), d->SetFileName(name.c_str());
        if (SUCCEEDED(d->Show(owner)) && SUCCEEDED(d->GetResult(&to)) && SUCCEEDED(to->GetDisplayName(SIGDN_FILESYSPATH, &path)) && path) write(path, text);
        CoTaskMemFree(path);
      } else {
        announce("Couldn't open the Save dialog", 2);
      }
    }
    if (SUCCEEDED(com)) CoUninitialize();
    g_saving = false;
  }).detach();
}
}  // namespace

bool exporting() { return g_saving || (!g_loading.empty() && now() - g_loadingAt <= 1); }
void exportTo(const std::wstring& path, const std::string& name) {
  std::lock_guard<std::mutex> lk(g_mu);
  g_next = path, g_press = name;
}
std::string stamp(double t) {
  if (t <= 0) return "";
  const fc::Wall w = fc::wallOf(t);
  return fc::fmt("%04d-%02d-%02d %02d:%02d:%02d", w.year, w.month, w.day, w.hour, w.minute, w.second);
}
std::string megabits(double bytesPerSecond) { return plain(std::round(bytesPerSecond * 8e-4) / 100); }
std::string plain(double v) { return fc::fmt(v == std::floor(v) ? "%.0f" : "%.2f", v); }
float exportButton(float right, float cy, const std::string& name, const std::function<Rows()>& make, const std::function<float()>& ready) {
  const R b{right - 26, cy - 12, 26, 24};
  const bool hov = hover(b), hit = clicked(b) || pressed(name);
  if (g_loading == name && now() - g_loadingAt > 1) g_loading.clear();  // its page was left
  const bool was = g_loading == name;
  if (hit) g_loading = was ? "" : name;
  const float part = g_loading == name && ready ? ready() : 1;
  if (hov) rfill(b, 6, col(pal::btnHover)), cursor(IDC_HAND);
  if (g_loading == name && part >= 1) {
    g_loading.clear();
    std::string file = fc::lower(name) + " " + stamp(fc::unixNow()).substr(0, 10) + ".csv";
    for (char& c : file)
      if (static_cast<unsigned char>(c) < 32 || strchr("\\/:*?\"<>|", c)) c = '-';  // a device can be called anything
    save(file, fc::csv(make()));
  }
  if (g_loading == name) {
    g_loadingAt = now();
    if (hov) tip({{"Loading all entries" + (part > 0 ? fc::fmt(", %.0f%%", part * 100) : std::string()), col(pal::text), F_SMALLB}, {"Click to cancel", col(pal::dim)}});
    Dyn turns;
    moving();
    spinner(b.cx(), b.cy(), 6.5f, acc(pal::cyan));
    return b.x;
  }
  if (hov) tip("Export CSV");
  icon(I_EXPORT, b.x + 6, b.y + 5, 14, col(hov ? pal::text : pal::soft), 1.4f);
  return b.x;
}

}  // namespace app
