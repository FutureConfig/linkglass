// The device, colour, shapes and text of ui.h.
#include "ui.h"

#include <DirectXPackedVector.h>
#include <dwmapi.h>
#include <wincodec.h>

#include "present_ps.h"  // both made from present.hlsl by the build
#include "present_vs.h"

namespace ui {

Gfx G;
Timing timing;

namespace {
ComPtr<ID3D11Device> g_d3d;
ComPtr<ID3D11DeviceContext> g_ctx;
ComPtr<IDXGISwapChain3> g_sc;
ComPtr<ID2D1Device> g_dev;
ComPtr<ID3D11Texture2D> g_sceneTex;
ComPtr<ID3D11ShaderResourceView> g_sceneSrv;
ComPtr<ID3D11RenderTargetView> g_rtv;
ComPtr<ID2D1Bitmap1> g_scene, g_layer;
ComPtr<ID3D11VertexShader> g_vs;
ComPtr<ID3D11PixelShader> g_ps;
ComPtr<ID3D11Buffer> g_params;
ComPtr<IDWriteTextFormat> g_fonts[F_COUNT];
float g_lineH[F_COUNT], g_base[F_COUNT];

bool g_ready = false;
double g_triedAt = -10, g_last = 0, g_now = 0, g_hz = 60;
float g_dt = 0;
std::atomic<uint64_t> g_size{0};
std::atomic<bool> g_checkHdr{true};
int g_pass = 1, g_dirty = 2;
bool g_dyn = false;
int g_level = 2;
float g_white = 1, g_boost = 1, g_wide = 0;
std::mutex g_capMu;
std::wstring g_capPath;
std::atomic<bool>* g_capDone = nullptr;
std::atomic<bool> g_still{false};  // "Animation effects" off

struct TextEntry {
  ComPtr<IDWriteTextLayout> layout;
  float w = 0, h = 0;
  uint32_t used = 0;
};
std::unordered_map<std::string, TextEntry> g_text, g_paras;
std::unordered_map<std::string, std::string> g_fits;
struct IconEntry {
  ComPtr<ID2D1PathGeometry> geo;
};
std::unordered_map<const char*, IconEntry> g_icons;
ComPtr<ID2D1LinearGradientBrush> g_grad;

bool emit() { return g_dyn == (g_pass == 1); }

float decode(float c) { return c <= 0.04045f ? c / 12.92f : powf((c + 0.055f) / 1.055f, 2.4f); }
float encode(float l) {
  float a = fabsf(l), v = a <= 0.0031308f ? a * 12.92f : 1.055f * powf(a, 1 / 2.4f) - 0.055f;
  return l < 0 ? -v : v;
}

float sdrWhiteNits(const wchar_t* gdiName) {
  UINT32 np = 0, nm = 0;
  if (GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &np, &nm) != ERROR_SUCCESS) return 80;
  std::vector<DISPLAYCONFIG_PATH_INFO> paths(np);
  std::vector<DISPLAYCONFIG_MODE_INFO> modes(nm);
  if (QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &np, paths.data(), &nm, modes.data(), nullptr) != ERROR_SUCCESS) return 80;
  for (UINT32 i = 0; i < np; i++) {
    DISPLAYCONFIG_SOURCE_DEVICE_NAME src{};
    src.header = {DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME, sizeof src, paths[i].sourceInfo.adapterId, paths[i].sourceInfo.id};
    if (DisplayConfigGetDeviceInfo(&src.header) != ERROR_SUCCESS || wcscmp(src.viewGdiDeviceName, gdiName) != 0) continue;
    DISPLAYCONFIG_SDR_WHITE_LEVEL wl{};
    wl.header = {DISPLAYCONFIG_DEVICE_INFO_GET_SDR_WHITE_LEVEL, sizeof wl, paths[i].targetInfo.adapterId, paths[i].targetInfo.id};
    if (DisplayConfigGetDeviceInfo(&wl.header) == ERROR_SUCCESS && wl.SDRWhiteLevel) return wl.SDRWhiteLevel / 1000.f * 80.f;
  }
  return 80;
}

void applyLevel() {
  if (G.hdr) {
    g_white = G.sdrNits / 80.f;
    float headroom = std::clamp((G.maxNits > 0 ? G.maxNits : 600) / G.sdrNits, 1.f, 8.f);
    g_boost = powf(headroom, g_level / 3.f);
    g_wide = g_level == 0 ? 0.f : 0.25f + 0.15f * g_level;
  } else {
    g_white = 1;
    g_boost = 1;
    g_wide = 0;
  }
  g_dirty = std::max(g_dirty, 2);
}

// Which monitor is the window on, is it in HDR mode, and how bright does it go?
void detectHdr() {
  RECT wr{};
  GetWindowRect(G.hwnd, &wr);
  bool hdr = false;
  float peak = 80, sdr = 80;
  double hz = 60;
  ComPtr<IDXGIFactory1> f;
  if (SUCCEEDED(CreateDXGIFactory1(IID_PPV_ARGS(&f)))) {
    long best = -1;
    ComPtr<IDXGIAdapter1> a;
    for (UINT ai = 0; f->EnumAdapters1(ai, &a) == S_OK; ai++, a.Reset()) {
      ComPtr<IDXGIOutput> o;
      for (UINT oi = 0; a->EnumOutputs(oi, &o) == S_OK; oi++, o.Reset()) {
        ComPtr<IDXGIOutput6> o6;
        DXGI_OUTPUT_DESC1 d{};
        if (FAILED(o.As(&o6)) || FAILED(o6->GetDesc1(&d))) continue;
        RECT x{};
        long area = IntersectRect(&x, &wr, &d.DesktopCoordinates) ? (x.right - x.left) * (x.bottom - x.top) : 0;
        if (area <= best) continue;
        best = area;
        hdr = d.ColorSpace == DXGI_COLOR_SPACE_RGB_FULL_G2084_NONE_P2020;
        peak = hdr || d.MaxLuminance > 0 ? d.MaxLuminance : 80;
        sdr = hdr ? sdrWhiteNits(d.DeviceName) : 80;
        DEVMODEW dm{};
        dm.dmSize = sizeof dm;
        if (EnumDisplaySettingsW(d.DeviceName, ENUM_CURRENT_SETTINGS, &dm) && dm.dmDisplayFrequency > 20) hz = dm.dmDisplayFrequency;
      }
    }
  }
  // FC_HDR=1000,300 pretends the monitor is an HDR one with that peak and white level, to look at frames saved without one.
  wchar_t v[32] = L"";
  float fp = 0, fw = 0;
  if (GetEnvironmentVariableW(L"FC_HDR", v, 32) && swscanf_s(v, L"%f,%f", &fp, &fw) >= 1 && fp >= 80) {
    hdr = true;
    peak = fp;
    sdr = fw >= 80 ? fw : 200;
  }
  BOOL anims = TRUE;
  SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, &anims, 0);
  g_still = !anims;
  g_hz = hz;
  if (hdr != G.hdr || peak != G.maxNits || sdr != G.sdrNits) {
    G.hdr = hdr;
    G.maxNits = peak;
    G.sdrNits = sdr;
    applyLevel();
  }
}

float dpiScale() {
  wchar_t v[16] = L"";  // FC_SCALE=1.5 pretends the monitor is at 150%
  float forced = GetEnvironmentVariableW(L"FC_SCALE", v, 16) ? static_cast<float>(_wtof(v)) : 0.f;
  return forced > 0.2f ? forced : GetDpiForWindow(G.hwnd) / 96.f;
}

bool createTargets() {
  ComPtr<ID3D11Texture2D> back;
  if (FAILED(g_sc->GetBuffer(0, IID_PPV_ARGS(&back))) || FAILED(g_d3d->CreateRenderTargetView(back.Get(), nullptr, &g_rtv))) return false;
  D3D11_TEXTURE2D_DESC td{};
  td.Width = G.pw;
  td.Height = G.ph;
  td.MipLevels = td.ArraySize = 1;
  td.Format = DXGI_FORMAT_R16G16B16A16_FLOAT;
  td.SampleDesc.Count = 1;
  td.BindFlags = D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE;
  if (FAILED(g_d3d->CreateTexture2D(&td, nullptr, &g_sceneTex)) || FAILED(g_d3d->CreateShaderResourceView(g_sceneTex.Get(), nullptr, &g_sceneSrv))) return false;
  ComPtr<IDXGISurface> surf;
  g_sceneTex.As(&surf);
  const float dpi = 96.f * G.scale;
  D2D1_BITMAP_PROPERTIES1 bp = D2D1::BitmapProperties1(D2D1_BITMAP_OPTIONS_TARGET, D2D1::PixelFormat(td.Format, D2D1_ALPHA_MODE_PREMULTIPLIED), dpi, dpi);
  if (FAILED(G.dc->CreateBitmapFromDxgiSurface(surf.Get(), &bp, &g_scene))) return false;
  if (FAILED(G.dc->CreateBitmap(D2D1::SizeU(G.pw, G.ph), nullptr, 0, &bp, &g_layer))) return false;
  G.dc->SetDpi(dpi, dpi);
  G.W = G.pw / G.scale;
  G.H = G.ph / G.scale;
  g_dirty = 2;
  return true;
}
void dropTargets() {
  if (G.dc) G.dc->SetTarget(nullptr);
  g_scene.Reset();
  g_layer.Reset();
  g_sceneSrv.Reset();
  g_sceneTex.Reset();
  g_rtv.Reset();
  if (g_ctx) {
    g_ctx->ClearState();
    g_ctx->Flush();
  }
}

bool createFonts() {
  ComPtr<IDWriteFontCollection> sys;
  G.dw->GetSystemFontCollection(&sys);
  auto have = [&](const wchar_t* f) {
    UINT32 i;
    BOOL ok = FALSE;
    return sys && SUCCEEDED(sys->FindFamilyName(f, &i, &ok)) && ok;
  };
  const wchar_t* text = L"Segoe UI";
  const wchar_t* mono = have(L"Cascadia Mono") ? L"Cascadia Mono" : L"Consolas";
  // Windows 11 has one Segoe UI with different drawings for small and large letters: DirectWrite picks the one that suits each size.
  ComPtr<IDWriteFactory6> dw6;
  ComPtr<IDWriteFontCollection2> families;
  UINT32 at = 0;
  BOOL variable = FALSE;
  if (SUCCEEDED(G.dw.As(&dw6)) && SUCCEEDED(dw6->GetSystemFontCollection(FALSE, DWRITE_FONT_FAMILY_MODEL_TYPOGRAPHIC, &families))) families->FindFamilyName(L"Segoe UI Variable", &at, &variable);
  struct Spec {
    const wchar_t* family;
    float size;
    DWRITE_FONT_WEIGHT weight;
  };
  const Spec specs[F_COUNT] = {{text, 10.5f, DWRITE_FONT_WEIGHT_NORMAL}, {text, 11.f, DWRITE_FONT_WEIGHT_NORMAL}, {text, 11.5f, DWRITE_FONT_WEIGHT_NORMAL},
                               {text, 12.f, DWRITE_FONT_WEIGHT_NORMAL}, {text, 12.f, DWRITE_FONT_WEIGHT_SEMI_BOLD}, {text, 13.f, DWRITE_FONT_WEIGHT_NORMAL},
                               {text, 13.f, DWRITE_FONT_WEIGHT_SEMI_BOLD}, {text, 11.5f, DWRITE_FONT_WEIGHT_BOLD}, {text, 11.5f, DWRITE_FONT_WEIGHT_BOLD},
                               {text, 17.f, DWRITE_FONT_WEIGHT_SEMI_BOLD}, {text, 22.f, DWRITE_FONT_WEIGHT_SEMI_BOLD}, {mono, 12.f, DWRITE_FONT_WEIGHT_NORMAL}};
  for (int i = 0; i < F_COUNT; i++) {
    const DWRITE_FONT_AXIS_VALUE weight{DWRITE_FONT_AXIS_TAG_WEIGHT, static_cast<float>(specs[i].weight)};
    ComPtr<IDWriteTextFormat3> sized;
    if (variable && specs[i].family == text && SUCCEEDED(dw6->CreateTextFormat(L"Segoe UI Variable", families.Get(), &weight, 1, specs[i].size, L"en-us", &sized)) &&
        SUCCEEDED(sized->SetAutomaticFontAxes(DWRITE_AUTOMATIC_FONT_AXES_OPTICAL_SIZE)))
      sized.As(&g_fonts[i]);
    if (!g_fonts[i] && FAILED(G.dw->CreateTextFormat(specs[i].family, nullptr, specs[i].weight, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, specs[i].size, L"en-us", &g_fonts[i])))
      return false;
    g_fonts[i]->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
    ComPtr<IDWriteTextLayout> l;
    if (FAILED(G.dw->CreateTextLayout(L"Ag", 2, g_fonts[i].Get(), 1000, 100, &l))) return false;
    DWRITE_LINE_METRICS lm{};
    UINT32 n = 0;
    l->GetLineMetrics(&lm, 1, &n);
    g_lineH[i] = lm.height;
    g_base[i] = lm.baseline;
  }
  return true;
}

void dropDevice() {
  dropTargets();
  g_text.clear();
  g_paras.clear();
  g_icons.clear();
  g_grad.Reset();
  g_vs.Reset();
  g_ps.Reset();
  g_params.Reset();
  G.brush.Reset();
  G.dc.Reset();
  g_dev.Reset();
  g_sc.Reset();
  g_ctx.Reset();
  g_d3d.Reset();
  g_ready = false;
  G.gen++;
}

bool createDevice() {
  D3D_FEATURE_LEVEL fl;
  const UINT flags = D3D11_CREATE_DEVICE_BGRA_SUPPORT;
  HRESULT hr = D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, flags, nullptr, 0, D3D11_SDK_VERSION, &g_d3d, &fl, &g_ctx);
  if (FAILED(hr)) hr = D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_WARP, nullptr, flags, nullptr, 0, D3D11_SDK_VERSION, &g_d3d, &fl, &g_ctx);
  if (FAILED(hr)) return false;
  ComPtr<IDXGIDevice1> dxgi;
  ComPtr<IDXGIAdapter> adapter;
  ComPtr<IDXGIFactory2> factory;
  if (FAILED(g_d3d.As(&dxgi)) || FAILED(dxgi->GetAdapter(&adapter)) || FAILED(adapter->GetParent(IID_PPV_ARGS(&factory)))) return false;
  dxgi->SetMaximumFrameLatency(1);
  RECT rc{};
  GetClientRect(G.hwnd, &rc);
  G.pw = std::max<LONG>(1, rc.right);
  G.ph = std::max<LONG>(1, rc.bottom);
  G.scale = dpiScale();
  DXGI_SWAP_CHAIN_DESC1 d{};
  d.Width = G.pw;
  d.Height = G.ph;
  d.Format = DXGI_FORMAT_R16G16B16A16_FLOAT;  // linear light, 1 = 80 nits, values may go past 1
  d.SampleDesc.Count = 1;
  d.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
  d.BufferCount = 2;
  d.Scaling = DXGI_SCALING_NONE;
  d.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
  d.AlphaMode = DXGI_ALPHA_MODE_IGNORE;
  ComPtr<IDXGISwapChain1> sc1;
  if (FAILED(factory->CreateSwapChainForHwnd(g_d3d.Get(), G.hwnd, &d, nullptr, nullptr, &sc1)) || FAILED(sc1.As(&g_sc))) return false;
  factory->MakeWindowAssociation(G.hwnd, DXGI_MWA_NO_ALT_ENTER);
  g_sc->SetColorSpace1(DXGI_COLOR_SPACE_RGB_FULL_G10_NONE_P709);

  if (FAILED(g_d3d->CreateVertexShader(kPresentVs, sizeof kPresentVs, nullptr, &g_vs)) || FAILED(g_d3d->CreatePixelShader(kPresentPs, sizeof kPresentPs, nullptr, &g_ps))) return false;
  D3D11_BUFFER_DESC bd{16, D3D11_USAGE_DEFAULT, D3D11_BIND_CONSTANT_BUFFER, 0, 0, 0};
  if (FAILED(g_d3d->CreateBuffer(&bd, nullptr, &g_params))) return false;

  if (!G.factory && FAILED(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, IID_PPV_ARGS(&G.factory)))) return false;
  if (FAILED(G.factory->CreateDevice(dxgi.Get(), &g_dev)) || FAILED(g_dev->CreateDeviceContext(D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &G.dc)) ||
      FAILED(G.dc->CreateSolidColorBrush(D2D1::ColorF(1, 1, 1, 1), &G.brush)))
    return false;
  if (!G.round)
    G.factory->CreateStrokeStyle(D2D1::StrokeStyleProperties(D2D1_CAP_STYLE_ROUND, D2D1_CAP_STYLE_ROUND, D2D1_CAP_STYLE_ROUND, D2D1_LINE_JOIN_ROUND), nullptr, 0, &G.round);
  if (!G.dw) {
    if (FAILED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory), reinterpret_cast<IUnknown**>(G.dw.GetAddressOf()))) || !createFonts()) return false;
  }
  // Smoothed without colour, which suits every panel, OLED ones too. Gamma 2.2 and no contrast is what leaves the letters'
  // coverage alone on a floating-point picture (measured: at 1 or the usual 1.8, light text comes out thin); letters() does the rest.
  ComPtr<IDWriteRenderingParams> plain;
  if (SUCCEEDED(G.dw->CreateCustomRenderingParams(2.2f, 0, 0, DWRITE_PIXEL_GEOMETRY_FLAT, DWRITE_RENDERING_MODE_NATURAL_SYMMETRIC, &plain))) G.dc->SetTextRenderingParams(plain.Get());
  G.dc->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE);
  G.dc->SetAntialiasMode(D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
  return createTargets();
}

bool savePng(const std::wstring& path) {
  D3D11_TEXTURE2D_DESC d{};
  g_sceneTex->GetDesc(&d);
  d.Usage = D3D11_USAGE_STAGING;
  d.BindFlags = 0;
  d.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
  ComPtr<ID3D11Texture2D> st;
  if (FAILED(g_d3d->CreateTexture2D(&d, nullptr, &st))) return false;
  g_ctx->CopyResource(st.Get(), g_sceneTex.Get());
  D3D11_MAPPED_SUBRESOURCE m{};
  if (FAILED(g_ctx->Map(st.Get(), 0, D3D11_MAP_READ, 0, &m))) return false;
  std::vector<uint8_t> px(size_t(d.Width) * d.Height * 3);
  std::vector<float> row(size_t(d.Width) * 4);
  for (UINT y = 0; y < d.Height; y++) {
    auto* src = reinterpret_cast<const DirectX::PackedVector::HALF*>(static_cast<const uint8_t*>(m.pData) + size_t(y) * m.RowPitch);
    DirectX::PackedVector::XMConvertHalfToFloatStream(row.data(), 4, src, 2, row.size());
    uint8_t* o = &px[size_t(y) * d.Width * 3];
    for (UINT x = 0; x < d.Width; x++)
      for (int c = 0; c < 3; c++) o[x * 3 + (2 - c)] = static_cast<uint8_t>(std::clamp(row[x * 4 + c], 0.f, 1.f) * 255.f + 0.5f);
  }
  g_ctx->Unmap(st.Get(), 0);
  fc::ComInit com;
  ComPtr<IWICImagingFactory> wic;
  ComPtr<IWICStream> s;
  ComPtr<IWICBitmapEncoder> enc;
  ComPtr<IWICBitmapFrameEncode> fr;
  WICPixelFormatGUID pf = GUID_WICPixelFormat24bppBGR;
  return SUCCEEDED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&wic))) && SUCCEEDED(wic->CreateStream(&s)) &&
         SUCCEEDED(s->InitializeFromFilename(path.c_str(), GENERIC_WRITE)) && SUCCEEDED(wic->CreateEncoder(GUID_ContainerFormatPng, nullptr, &enc)) &&
         SUCCEEDED(enc->Initialize(s.Get(), WICBitmapEncoderNoCache)) && SUCCEEDED(enc->CreateNewFrame(&fr, nullptr)) && SUCCEEDED(fr->Initialize(nullptr)) &&
         SUCCEEDED(fr->SetSize(d.Width, d.Height)) && SUCCEEDED(fr->SetPixelFormat(&pf)) &&
         SUCCEEDED(fr->WritePixels(d.Height, d.Width * 3, static_cast<UINT>(px.size()), px.data())) && SUCCEEDED(fr->Commit()) && SUCCEEDED(enc->Commit());
}
}  // namespace

// ---- colour ----------------------------------------------------------------------------------
Color col(uint32_t rgb, float a) { return {((rgb >> 16) & 255) / 255.f, ((rgb >> 8) & 255) / 255.f, (rgb & 255) / 255.f, a}; }
Color acc(uint32_t rgb, float a, float boost) {
  if (!G.hdr || g_level == 0) return col(rgb, a);
  Color e = col(rgb);
  float r = decode(e.r), g = decode(e.g), b = decode(e.b);
  // The same numbers read as Rec.2020 primaries are colours sRGB cannot reach. Go part of the way there, and
  // keep the brightest channel where it was, so that this never pushes past the monitor's peak.
  float wr = 1.6605f * r - 0.5876f * g - 0.0728f * b, wg = -0.1246f * r + 1.1329f * g - 0.0083f * b, wb = -0.0182f * r - 0.1006f * g + 1.1187f * b;
  float m0 = std::max({r, g, b});
  r += (wr - r) * g_wide;
  g += (wg - g) * g_wide;
  b += (wb - b) * g_wide;
  float m1 = std::max({r, g, b}), k = (m1 > m0 && m1 > 0 ? m0 / m1 : 1.f) * (1.f + (g_boost - 1.f) * boost);
  return {encode(r * k), encode(g * k), encode(b * k), a};
}
Color mix(const Color& a, const Color& b, float t) { return {a.r + (b.r - a.r) * t, a.g + (b.g - a.g) * t, a.b + (b.b - a.b) * t, a.a + (b.a - a.a) * t}; }
void setHdrLevel(int level) {
  g_level = std::clamp(level, 0, 3);
  applyLevel();
}
int hdrLevel() { return g_level; }
float glow() {
  static const float k[] = {0.f, 0.6f, 1.2f, 1.7f};
  return k[G.hdr ? g_level : 2];
}

// ---- frames ----------------------------------------------------------------------------------
bool init(HWND hwnd) {
  G.hwnd = hwnd;
  g_ready = createDevice();
  if (!g_ready) dropDevice();
  g_triedAt = fc::nowSec();
  g_last = g_now = g_triedAt;
  return g_ready;
}
void shutdown() {
  dropDevice();
  for (auto& f : g_fonts) f.Reset();
  G.round.Reset();
  G.dw.Reset();
  G.factory.Reset();
}
void requestResize(UINT w, UINT h) { g_size = uint64_t(1) << 63 | uint64_t(w) << 32 | h; }
void requestHdrCheck() { g_checkHdr = true; }
double refreshRate() { return g_hz; }
void dirty(int frames) { g_dirty = std::max(g_dirty, frames); }
bool settled() { return g_dirty == 0; }
bool painting() { return g_pass == 1; }
Dyn::Dyn() : prev(g_dyn) { g_dyn = true; }
Dyn::~Dyn() { g_dyn = prev; }
float dt() { return g_dt; }
double now() { return g_now; }
bool reducedMotion() { return g_still; }

bool begin() {
  if (!g_ready) {
    if (fc::nowSec() - g_triedAt < 1) return false;
    g_triedAt = fc::nowSec();
    if (!(g_ready = createDevice())) {
      dropDevice();
      return false;
    }
  }
  if (g_checkHdr.exchange(false)) detectHdr();
  uint64_t s = g_size.exchange(0);
  const float scale = dpiScale();
  if (s || scale != G.scale) {
    UINT w = s ? static_cast<UINT>(s >> 32 & 0x7FFFFFFF) : G.pw, h = s ? static_cast<UINT>(s) : G.ph;
    if (w && h && (w != G.pw || h != G.ph || scale != G.scale)) {
      dropTargets();
      G.pw = w;
      G.ph = h;
      G.scale = scale;
      if (FAILED(g_sc->ResizeBuffers(0, w, h, DXGI_FORMAT_UNKNOWN, 0)) || !createTargets()) {
        dropDevice();
        return false;
      }
    }
  }
  if (!g_scene) return false;
  double t = fc::nowSec();
  g_dt = static_cast<float>(std::clamp(t - g_last, 0.0, 0.1));
  g_last = g_now = t;
  G.frame++;
  G.dc->SetTarget(g_scene.Get());
  G.dc->BeginDraw();
  G.dc->SetTransform(D2D1::Matrix3x2F::Identity());
  if (G.frame % 600 == 0) {
    std::erase_if(g_text, [](auto& e) { return G.frame - e.second.used > 900; });
    std::erase_if(g_paras, [](auto& e) { return G.frame - e.second.used > 900; });
    if (g_fits.size() > 4000) g_fits.clear();
  }
  return true;
}

void frame(const std::function<void()>& content, const std::function<void()>& over) {
  double t0 = fc::nowSec();
  g_dyn = false;
  if (g_dirty > 0) {
    g_dirty--;
    g_pass = 0;
    G.dc->SetTarget(g_layer.Get());
    G.dc->Clear(col(pal::bg));
    content();
    G.dc->SetTarget(g_scene.Get());
    double t1 = fc::nowSec();
    timing.still += ((t1 - t0) * 1000 - timing.still) * 0.1;
    t0 = t1;
  }
  g_pass = 1;
  G.dc->DrawImage(g_layer.Get(), D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR, D2D1_COMPOSITE_MODE_SOURCE_COPY);
  content();
  {
    Dyn d;
    over();
  }
  timing.moving += ((fc::nowSec() - t0) * 1000 - timing.moving) * 0.05;
}

bool end(int sync) {
  HRESULT hr = G.dc->EndDraw();
  if (SUCCEEDED(hr)) {
    std::wstring cap;
    std::atomic<bool>* done = nullptr;
    {
      std::lock_guard<std::mutex> lk(g_capMu);
      std::swap(cap, g_capPath);
      std::swap(done, g_capDone);
    }
    if (!cap.empty()) {
      savePng(cap);
      if (done) *done = true;
    }
    const float p[4] = {g_white, 1.f / 255, 0, 0};
    g_ctx->UpdateSubresource(g_params.Get(), 0, nullptr, p, 0, 0);
    D3D11_VIEWPORT vp{0, 0, static_cast<float>(G.pw), static_cast<float>(G.ph), 0, 1};
    g_ctx->OMSetRenderTargets(1, g_rtv.GetAddressOf(), nullptr);
    g_ctx->RSSetViewports(1, &vp);
    g_ctx->IASetInputLayout(nullptr);
    g_ctx->IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
    g_ctx->VSSetShader(g_vs.Get(), nullptr, 0);
    g_ctx->PSSetShader(g_ps.Get(), nullptr, 0);
    g_ctx->PSSetConstantBuffers(0, 1, g_params.GetAddressOf());
    g_ctx->PSSetShaderResources(0, 1, g_sceneSrv.GetAddressOf());
    g_ctx->OMSetBlendState(nullptr, nullptr, ~0u);
    g_ctx->Draw(3, 0);
    ID3D11ShaderResourceView* none = nullptr;
    g_ctx->PSSetShaderResources(0, 1, &none);
    timing.total += ((fc::nowSec() - g_now) * 1000 - timing.total) * 0.05;
    hr = g_sc->Present(sync, 0);
  }
  static double fpsAt = 0;
  static int n = 0;
  n++;
  if (g_now - fpsAt > 0.5) {
    timing.fps = n / (g_now - fpsAt);
    fpsAt = g_now;
    n = 0;
  }
  if (hr == D2DERR_RECREATE_TARGET || hr == DXGI_ERROR_DEVICE_REMOVED || hr == DXGI_ERROR_DEVICE_RESET) {
    dropDevice();
    return true;
  }
  return hr != DXGI_STATUS_OCCLUDED;
}

void captureNextFrame(const std::wstring& path, std::atomic<bool>* done) {
  std::lock_guard<std::mutex> lk(g_capMu);
  g_capPath = path;
  g_capDone = done;
}

// ---- shapes ----------------------------------------------------------------------------------
namespace {
ID2D1SolidColorBrush* brush(const Color& c) {
  G.brush->SetColor(c);
  return G.brush.Get();
}
template <typename F>
ComPtr<ID2D1PathGeometry> path(D2D1_FIGURE_BEGIN kind, Pt at, D2D1_FIGURE_END end, F&& f) {
  ComPtr<ID2D1PathGeometry> g;
  ComPtr<ID2D1GeometrySink> s;
  if (FAILED(G.factory->CreatePathGeometry(&g)) || FAILED(g->Open(&s))) return nullptr;
  s->BeginFigure({at.x, at.y}, kind);
  f(s.Get());
  s->EndFigure(end);
  return SUCCEEDED(s->Close()) ? g : nullptr;
}
}  // namespace

void fill(const R& r, const Color& c) {
  if (emit()) G.dc->FillRectangle(r.d2d(), brush(c));
}
void rfill(const R& r, float rad, const Color& c) {
  if (emit()) G.dc->FillRoundedRectangle({r.d2d(), rad, rad}, brush(c));
}
void rstroke(const R& r, float rad, const Color& c, float w) {
  if (!emit()) return;
  // Inside the box, as CSS borders are.
  R i = r.inset(w / 2);
  G.dc->DrawRoundedRectangle({i.d2d(), std::max(0.f, rad - w / 2), std::max(0.f, rad - w / 2)}, brush(c), w);
}
void card(const R& r, float rad, const Color& bg, const Color& border) {
  rfill(r, rad, bg);
  rstroke(r, rad, border);
}
void line(float x1, float y1, float x2, float y2, const Color& c, float w) {
  if (emit()) G.dc->DrawLine({x1, y1}, {x2, y2}, brush(c), w, G.round.Get());
}
void circle(float cx, float cy, float rad, const Color& c) {
  if (emit()) G.dc->FillEllipse({{cx, cy}, rad, rad}, brush(c));
}
void ring(float cx, float cy, float rad, const Color& c, float w) {
  if (emit()) G.dc->DrawEllipse({{cx, cy}, rad, rad}, brush(c), w);
}
void arc(float cx, float cy, float rad, float from, float to, const Color& c, float w) {
  if (!emit() || to - from < 0.001f) return;
  if (to - from > 6.28f) return ring(cx, cy, rad, c, w);
  auto g = path(D2D1_FIGURE_BEGIN_HOLLOW, {cx + rad * cosf(from), cy + rad * sinf(from)}, D2D1_FIGURE_END_OPEN, [&](ID2D1GeometrySink* s) {
    s->AddArc({{cx + rad * cosf(to), cy + rad * sinf(to)}, {rad, rad}, 0, D2D1_SWEEP_DIRECTION_CLOCKWISE, to - from > 3.14159265f ? D2D1_ARC_SIZE_LARGE : D2D1_ARC_SIZE_SMALL});
  });
  if (g) G.dc->DrawGeometry(g.Get(), brush(c), w, G.round.Get());
}
void poly(const std::vector<Pt>& p, const Color& c, float w) {
  if (!emit() || p.size() < 2) return;
  auto g = path(D2D1_FIGURE_BEGIN_HOLLOW, p[0], D2D1_FIGURE_END_OPEN, [&](ID2D1GeometrySink* s) { s->AddLines(reinterpret_cast<const D2D1_POINT_2F*>(p.data() + 1), static_cast<UINT32>(p.size() - 1)); });
  if (g) G.dc->DrawGeometry(g.Get(), brush(c), w, G.round.Get());
}
void shape(const std::vector<Pt>& p, const Color& c) {
  if (!emit() || p.size() < 3) return;
  auto g = path(D2D1_FIGURE_BEGIN_FILLED, p[0], D2D1_FIGURE_END_CLOSED, [&](ID2D1GeometrySink* s) { s->AddLines(reinterpret_cast<const D2D1_POINT_2F*>(p.data() + 1), static_cast<UINT32>(p.size() - 1)); });
  if (g) G.dc->FillGeometry(g.Get(), brush(c));
}
namespace {
ID2D1LinearGradientBrush* gradient(float y0, float y1, const Color& top, const Color& bottom) {
  ComPtr<ID2D1GradientStopCollection> st;
  D2D1_GRADIENT_STOP s[2] = {{0, top}, {1, bottom}};
  g_grad.Reset();
  if (FAILED(G.dc->CreateGradientStopCollection(s, 2, D2D1_GAMMA_2_2, D2D1_EXTEND_MODE_CLAMP, &st))) return nullptr;
  G.dc->CreateLinearGradientBrush(D2D1::LinearGradientBrushProperties({0, y0}, {0, y1}), st.Get(), &g_grad);
  return g_grad.Get();
}
}  // namespace
void area(const std::vector<Pt>& p, float y0, float y1, const Color& top, const Color& bottom) {
  if (!emit() || p.size() < 2) return;
  auto g = path(D2D1_FIGURE_BEGIN_FILLED, {p[0].x, y1}, D2D1_FIGURE_END_CLOSED, [&](ID2D1GeometrySink* s) {
    s->AddLines(reinterpret_cast<const D2D1_POINT_2F*>(p.data()), static_cast<UINT32>(p.size()));
    s->AddLine({p.back().x, y1});
  });
  if (auto* b = gradient(y0, y1, top, bottom); g && b) G.dc->FillGeometry(g.Get(), b);
}
void vgrad(const R& r, const Color& top, const Color& bottom) {
  if (!emit()) return;
  if (auto* b = gradient(r.y, r.b(), top, bottom)) G.dc->FillRectangle(r.d2d(), b);
}
void bezier(Pt a, Pt b, Pt c, Pt d, const Color& co, float w) {
  if (!emit()) return;
  auto g = path(D2D1_FIGURE_BEGIN_HOLLOW, a, D2D1_FIGURE_END_OPEN, [&](ID2D1GeometrySink* s) { s->AddBezier({{b.x, b.y}, {c.x, c.y}, {d.x, d.y}}); });
  if (g) G.dc->DrawGeometry(g.Get(), brush(co), w, G.round.Get());
}
Pt bezierAt(Pt a, Pt b, Pt c, Pt d, float t) {
  float v = 1 - t, k0 = v * v * v, k1 = 3 * v * v * t, k2 = 3 * v * t * t, k3 = t * t * t;
  return {a.x * k0 + b.x * k1 + c.x * k2 + d.x * k3, a.y * k0 + b.y * k1 + c.y * k2 + d.y * k3};
}
void halo(const R& r, float rad, float size, const Color& c) {
  if (!emit() || size <= 0) return;
  const int n = 5;
  for (int i = n; i >= 1; i--) {
    float d = size * i / n, q = 1.f - static_cast<float>(i - 1) / n;
    rfill({r.x - d, r.y - d, r.w + 2 * d, r.h + 2 * d}, rad + d, fade(c, q * q * 0.34f));
  }
}
void shadow(const R& r, float rad, float spread, float strength) {
  if (!emit()) return;
  for (int i = 6; i >= 1; i--) {
    float t = i / 6.f, d = spread * t;
    rfill({r.x - d, r.y - d + spread * 0.35f, r.w + 2 * d, r.h + 2 * d}, rad + d, col(0, strength * (1 - t) * 0.5f));
  }
}
namespace {
D2D1::Matrix3x2F g_zoom = D2D1::Matrix3x2F::Identity();
}
Zoom::Zoom(float s, float dx, float dy) : prev(g_zoom) {
  g_zoom = D2D1::Matrix3x2F(s, 0, 0, s, dx, dy) * g_zoom;
  G.dc->SetTransform(g_zoom);
}
Zoom::~Zoom() {
  g_zoom = D2D1::Matrix3x2F(prev.m11, prev.m12, prev.m21, prev.m22, prev.dx, prev.dy);
  G.dc->SetTransform(g_zoom);
}
namespace {
std::vector<R> g_clips;  // in the window's units, each within the one before
}
void pushClip(const R& r) {
  G.dc->PushAxisAlignedClip(r.d2d(), D2D1_ANTIALIAS_MODE_ALIASED);
  R w{r.x * g_zoom._11 + g_zoom._31, r.y * g_zoom._22 + g_zoom._32, r.w * g_zoom._11, r.h * g_zoom._22};
  if (!g_clips.empty()) {
    const R& o = g_clips.back();
    const float x = std::max(w.x, o.x), y = std::max(w.y, o.y);
    w = {x, y, std::max(0.f, std::min(w.r(), o.r()) - x), std::max(0.f, std::min(w.b(), o.b()) - y)};
  }
  g_clips.push_back(w);
}
void popClip() {
  G.dc->PopAxisAlignedClip();
  g_clips.pop_back();
}
bool inClip(float x, float y) { return g_clips.empty() || g_clips.back().has(x, y); }

// An SVG path on a 16 x 16 grid: M L H V C S A Z, in either case.
void icon(const char* d, float x, float y, float size, const Color& c, float w) {
  if (!emit()) return;
  IconEntry& e = g_icons[d];
  if (!e.geo) {
    ComPtr<ID2D1GeometrySink> s;
    if (FAILED(G.factory->CreatePathGeometry(&e.geo)) || FAILED(e.geo->Open(&s))) return;
    const char* p = d;
    char cmd = 0;
    Pt at{0, 0}, start{0, 0}, ctl{0, 0};
    bool open = false;
    auto num = [&] {
      while (*p == ' ' || *p == ',') p++;
      char* q;
      // Two numbers may share a point's edge ("2.300-.9" or "1.5.5"): stop at a second dot.
      const char* k = p + (*p == '-' || *p == '+');
      bool dot = false;
      while ((*k >= '0' && *k <= '9') || (*k == '.' && !dot)) dot |= *k == '.', k++;
      std::string t(p, k);
      float v = strtof(t.c_str(), &q);
      p = k;
      return v;
    };
    auto flag = [&] {
      while (*p == ' ' || *p == ',') p++;
      return *p++ == '1';
    };
    auto more = [&] {
      while (*p == ' ' || *p == ',') p++;
      return *p == '-' || *p == '+' || *p == '.' || (*p >= '0' && *p <= '9');
    };
    auto begin = [&] {
      if (!open) s->BeginFigure({at.x, at.y}, D2D1_FIGURE_BEGIN_HOLLOW), open = true;
    };
    while (*p) {
      while (*p == ' ' || *p == ',') p++;
      if (!*p) break;
      if (!more()) cmd = *p++;
      const bool rel = cmd >= 'a';
      const float ox = rel ? at.x : 0, oy = rel ? at.y : 0;
      switch (cmd & ~32) {
        case 'M':
          if (open) s->EndFigure(D2D1_FIGURE_END_OPEN), open = false;
          at.x = ox + num();
          at.y = oy + num();
          start = at;
          cmd = rel ? 'l' : 'L';
          break;
        case 'L':
          begin();
          at.x = ox + num();
          at.y = oy + num();
          s->AddLine({at.x, at.y});
          break;
        case 'H':
          begin();
          at.x = ox + num();
          s->AddLine({at.x, at.y});
          break;
        case 'V':
          begin();
          at.y = oy + num();
          s->AddLine({at.x, at.y});
          break;
        case 'C':
        case 'S': {
          begin();
          Pt a = ctl;
          if ((cmd & ~32) == 'C') a.x = ox + num(), a.y = oy + num();
          else a = {2 * at.x - ctl.x, 2 * at.y - ctl.y};
          Pt b{ox + num(), 0};
          b.y = oy + num();
          at.x = ox + num();
          at.y = oy + num();
          s->AddBezier({{a.x, a.y}, {b.x, b.y}, {at.x, at.y}});
          ctl = b;
          continue;
        }
        case 'A': {
          begin();
          float rx = num(), ry = num(), rot = num();
          bool big = flag(), sweep = flag();
          at.x = ox + num();
          at.y = oy + num();
          s->AddArc({{at.x, at.y}, {rx, ry}, rot, sweep ? D2D1_SWEEP_DIRECTION_CLOCKWISE : D2D1_SWEEP_DIRECTION_COUNTER_CLOCKWISE, big ? D2D1_ARC_SIZE_LARGE : D2D1_ARC_SIZE_SMALL});
          break;
        }
        case 'Z':
          if (open) s->EndFigure(D2D1_FIGURE_END_CLOSED), open = false;
          at = start;
          break;
        default: return;
      }
      ctl = at;
    }
    if (open) s->EndFigure(D2D1_FIGURE_END_OPEN);
    if (FAILED(s->Close())) {
      e.geo.Reset();
      return;
    }
  }
  const float k = size / 16.f;
  G.dc->SetTransform(D2D1::Matrix3x2F(k, 0, 0, k, x, y) * g_zoom);
  G.dc->DrawGeometry(e.geo.Get(), brush(c), w, G.round.Get());
  G.dc->SetTransform(g_zoom);
}

// ---- text ------------------------------------------------------------------------------------
namespace {
TextEntry& layoutOf(int font, std::string_view s) {
  thread_local std::string key;
  key.assign(1, static_cast<char>(font + 1));
  key.append(s);
  auto it = g_text.find(key);
  if (it == g_text.end()) {
    if (g_text.size() > 8000) std::erase_if(g_text, [](auto& e) { return G.frame - e.second.used > 120; });
    TextEntry e;
    std::wstring w = fc::wide(s);
    if (SUCCEEDED(G.dw->CreateTextLayout(w.c_str(), static_cast<UINT32>(w.size()), g_fonts[font].Get(), 8192.f, 512.f, &e.layout))) {
      if (font == F_BRAND) {
        ComPtr<IDWriteTextLayout1> l1;
        if (SUCCEEDED(e.layout.As(&l1))) l1->SetCharacterSpacing(0, 4.f, 0, {0, static_cast<UINT32>(w.size())});
      }
      DWRITE_TEXT_METRICS m{};
      e.layout->GetMetrics(&m);
      e.w = m.widthIncludingTrailingWhitespace;
      e.h = m.height;
    }
    it = g_text.emplace(key, std::move(e)).first;
  }
  it->second.used = G.frame;
  return it->second;
}

/**
 * Light letters on a dark page. A pixel that a letter half covers should give half its light, which in the picture's
 * gamma-encoded colours is well over half way. Direct2D sees to that for 8-bit pictures but takes a floating-point one
 * for linear light, and then thin strokes look ragged, the more so the brighter they are. Drawing the letters again,
 * fainter, turns a coverage of a into a + kAgain * a * (1 - a), which is within a few hundredths of the right one.
 */
void letters(float x, float y, IDWriteTextLayout* l, const Color& c) {
  constexpr float kAgain = 0.75f;
  const float light = 0.2126f * c.r + 0.7152f * c.g + 0.0722f * c.b, k = kAgain * std::clamp((light - 0.12f) / 0.1f, 0.f, 1.f);  // dark ones, on a bright button, are fine as they are
  // How strong each of the two is, for `c.a` where the letter covers a pixel whole. See-through text can't have quite as much of it.
  const float s = c.a * (1 + k), d = s * s - 4 * c.a * k;
  const float first = d > 0 ? (s + sqrtf(d)) / 2 : 1 - sqrtf(std::max(0.f, 1 - c.a)), again = d > 0 ? s - first : first;
  G.dc->DrawTextLayout({x, y}, l, brush({c.r, c.g, c.b, first}), D2D1_DRAW_TEXT_OPTIONS_ENABLE_COLOR_FONT);
  if (again > 0.004f) G.dc->DrawTextLayout({x, y}, l, brush({c.r, c.g, c.b, again}), D2D1_DRAW_TEXT_OPTIONS_ENABLE_COLOR_FONT);
}
}  // namespace

float text(float x, float y, int font, const Color& c, std::string_view s, int align) {
  if (s.empty()) return 0;
  TextEntry& e = layoutOf(font, s);
  if (emit() && e.layout) {
    if (align == 1) x -= e.w * 0.5f;
    else if (align == 2) x -= e.w;
    letters(x, y, e.layout.Get(), c);
  }
  return e.w;
}
float textC(float x, float cy, int font, const Color& c, std::string_view s, int align) { return text(x, cy - g_lineH[font] * 0.5f, font, c, s, align); }
float textB(float x, float base, int font, const Color& c, std::string_view s, int align) { return text(x, base - g_base[font], font, c, s, align); }
float textW(int font, std::string_view s) { return s.empty() ? 0 : layoutOf(font, s).w; }
float lineH(int font) { return g_lineH[font]; }

std::string fit(int font, std::string_view s, float maxW) {
  if (textW(font, s) <= maxW) return std::string(s);
  std::string key(1, static_cast<char>(font + 1));
  key += fc::fmt("%d ", static_cast<int>(maxW));
  key.append(s);
  auto it = g_fits.find(key);
  if (it != g_fits.end()) return it->second;
  std::wstring w = fc::wide(s);
  size_t lo = 0, hi = w.size();
  while (lo < hi) {
    size_t mid = (lo + hi + 1) / 2;
    if (textW(font, fc::utf8(w.substr(0, mid)) + "\xE2\x80\xA6") <= maxW) lo = mid;
    else hi = mid - 1;
  }
  while (lo && w[lo - 1] == L' ') lo--;
  return g_fits.emplace(std::move(key), lo ? fc::utf8(w.substr(0, lo)) + "\xE2\x80\xA6" : std::string()).first->second;
}

static TextEntry& wrapped(float width, int font, std::string_view s, float leading, bool centred) {
  std::string key(1, static_cast<char>(font + 1));
  key += fc::fmt("%d,%d%c", static_cast<int>(width), static_cast<int>(leading * 4), centred ? '|' : ' ');
  key.append(s);
  auto it = g_paras.find(key);
  if (it == g_paras.end()) {
    TextEntry e;
    std::wstring w = fc::wide(s);
    if (SUCCEEDED(G.dw->CreateTextLayout(w.c_str(), static_cast<UINT32>(w.size()), g_fonts[font].Get(), std::max(1.f, width), 10000.f, &e.layout))) {
      e.layout->SetWordWrapping(DWRITE_WORD_WRAPPING_WRAP);
      if (centred) e.layout->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER);
      e.layout->SetLineSpacing(DWRITE_LINE_SPACING_METHOD_UNIFORM, leading, (leading - g_lineH[font]) * 0.5f + g_base[font]);
      DWRITE_TEXT_METRICS m{};
      e.layout->GetMetrics(&m);
      e.w = m.width;
      e.h = m.height;
    }
    it = g_paras.emplace(std::move(key), std::move(e)).first;
  }
  it->second.used = G.frame;
  return it->second;
}
float para(const R& r, int font, const Color& c, std::string_view s, float leading, bool draw, bool centred) {
  if (s.empty()) return 0;
  TextEntry& e = wrapped(r.w, font, s, leading, centred);
  if (draw && emit() && e.layout) letters(r.x, r.y, e.layout.Get(), c);
  return e.h;
}
size_t paraIndex(float w, int font, std::string_view s, float leading, float x, float y) {
  if (s.empty()) return 0;
  const TextEntry& e = wrapped(w, font, s, leading, false);
  BOOL after = FALSE, inside = FALSE;
  DWRITE_HIT_TEST_METRICS m{};
  if (!e.layout || FAILED(e.layout->HitTestPoint(x, y, &after, &inside, &m))) return 0;
  if (!after) return m.textPosition;
  // What comes after the last character of a line begins the next one. Whoever points at the end of this line means this line.
  const size_t next = m.textPosition + m.length;
  return paraPoint(w, font, s, leading, next).y > m.top + 1 ? m.textPosition : next;
}
Pt paraPoint(float w, int font, std::string_view s, float leading, size_t index) {
  if (s.empty()) return {0, 0};
  const TextEntry& e = wrapped(w, font, s, leading, false);
  Pt p{0, 0};
  DWRITE_HIT_TEST_METRICS m{};
  if (e.layout && SUCCEEDED(e.layout->HitTestTextPosition(static_cast<UINT32>(index), FALSE, &p.x, &p.y, &m))) p.y = m.top;
  return p;
}
std::vector<R> paraRange(float w, int font, std::string_view s, float leading, size_t from, size_t count) {
  std::vector<R> v;
  if (s.empty() || !count) return v;
  const TextEntry& e = wrapped(w, font, s, leading, false);
  UINT32 n = 0;
  if (!e.layout) return v;
  e.layout->HitTestTextRange(static_cast<UINT32>(from), static_cast<UINT32>(count), 0, 0, nullptr, 0, &n);
  std::vector<DWRITE_HIT_TEST_METRICS> m(n);
  if (!n || FAILED(e.layout->HitTestTextRange(static_cast<UINT32>(from), static_cast<UINT32>(count), 0, 0, m.data(), n, &n))) return v;
  for (const DWRITE_HIT_TEST_METRICS& x : m) v.push_back({x.left, x.top, x.width, x.height});
  return v;
}

}  // namespace ui
