#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>

#include <iphlpapi.h>

#include "http.h"

#include <wincrypt.h>

namespace fc {

namespace {
struct Call {
  HttpsReader* reader = nullptr;
  std::string pin;         // must match, when check is set
  bool check = false;
  std::string cert;
  bool shut = false;       // closed before anything was sent
  bool wrong = false;      // because it showed another certificate
};

std::string inWords(DWORD e) {
  switch (e) {
    case ERROR_WINHTTP_TIMEOUT: return "It did not answer in time";
    case ERROR_WINHTTP_NAME_NOT_RESOLVED: return "There is no device with that name on this network";
    case ERROR_WINHTTP_CANNOT_CONNECT: return "Nothing answered at that address";
    case ERROR_WINHTTP_CONNECTION_ERROR: return "The connection was cut off";
    case ERROR_WINHTTP_SECURE_FAILURE: return "No secure connection could be made";
    case ERROR_WINHTTP_INVALID_SERVER_RESPONSE: return "The answer made no sense";
    case ERROR_WINHTTP_OPERATION_CANCELLED: return "Given up";
    default: return fmt("Windows error %lu", e);
  }
}
}  // namespace

// WinHTTP tells us it is about to send, after the TLS handshake and before the first byte of the request.
// That is the moment to look at who is on the other end: closing the handle here cancels the request unsent.
void CALLBACK HttpsReader::onStatus(HINTERNET h, DWORD_PTR ctx, DWORD status, void*, DWORD) {
  if (status != WINHTTP_CALLBACK_STATUS_SENDING_REQUEST || !ctx) return;
  Call& c = *reinterpret_cast<Call*>(ctx);
  PCCERT_CONTEXT cert = nullptr;
  DWORD n = sizeof cert;
  if (WinHttpQueryOption(h, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &cert, &n) && cert) {
    c.cert = sha256Hex(cert->pbCertEncoded, cert->cbCertEncoded);
    CertFreeCertificateContext(cert);
  }
  if (c.check && (c.pin.empty() || c.cert != c.pin)) {
    c.shut = true;
    c.wrong = !c.cert.empty();  // without one there is no telling who it is, only that it gets nothing
    c.reader->close(h);
  }
}
/** Closes a request once, whoever gets to it first. */
void HttpsReader::close(HINTERNET request) {
  std::lock_guard<std::mutex> lk(mu_);
  const auto it = std::find(open_.begin(), open_.end(), request);
  if (it == open_.end()) return;
  open_.erase(it);
  WinHttpCloseHandle(request);
}
void HttpsReader::cancel() {
  std::lock_guard<std::mutex> lk(mu_);
  off_ = true;
  for (HINTERNET h : open_) WinHttpCloseHandle(h);
  open_.clear();
}

HttpsReader::HttpsReader(const std::string& host, int port) : host_(host), port_(port) {
  session_ = WinHttpOpen(L"FutureConfig", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
  if (!session_) return;
  DWORD tls = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
  if (!WinHttpSetOption(session_, WINHTTP_OPTION_SECURE_PROTOCOLS, &tls, sizeof tls)) {
    tls = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
    WinHttpSetOption(session_, WINHTTP_OPTION_SECURE_PROTOCOLS, &tls, sizeof tls);
  }
  connect_ = WinHttpConnect(session_, wide(host).c_str(), static_cast<INTERNET_PORT>(port), 0);
}
HttpsReader::~HttpsReader() {
  if (connect_) WinHttpCloseHandle(connect_);
  if (session_) WinHttpCloseHandle(session_);
  wipe(value_);
}
void HttpsReader::pin(const std::string& certSha256) {
  std::lock_guard<std::mutex> lk(mu_);
  pin_ = certSha256;
}
void HttpsReader::secret(const std::string& header, const std::string& value) {
  std::lock_guard<std::mutex> lk(mu_);
  header_ = header;
  wipe(value_);
  value_ = value;
}
HttpReply HttpsReader::get(const std::string& path, int timeoutMs) { return read(path, timeoutMs, Keyed); }
HttpReply HttpsReader::look(const std::string& path, int timeoutMs) { return read(path, timeoutMs, Look); }
std::string HttpsReader::trusted(const std::string& path, int timeoutMs) {
  // With a connection of its own: one that is open already was let through without being judged.
  HttpsReader fresh(host_, port_);
  const HttpReply r = fresh.read(path, timeoutMs, Strict);
  return r.status ? r.cert : std::string();
}

HttpReply HttpsReader::read(const std::string& path, int timeoutMs, Mode mode) {
  HttpReply out;
  const double t0 = nowSec();
  Call call;
  call.reader = this;
  std::wstring headers = L"Accept: application/json\r\n";
  if (mode == Keyed) {
    std::lock_guard<std::mutex> lk(mu_);
    call.pin = pin_;
    call.check = true;
    if (!pin_.empty() && !value_.empty()) headers += wide(header_) + L": " + wide(value_) + L"\r\n";
  }
  auto fail = [&](DWORD e) {
    out.status = 0;
    out.body.clear();
    out.code = e;
    out.wrongCert = call.wrong;
    out.error = call.wrong ? "It shows a different certificate from before" : inWords(e);
    out.cert = call.cert;
    out.ms = (nowSec() - t0) * 1000;
    SecureZeroMemory(headers.data(), headers.size() * sizeof(wchar_t));
    return out;
  };
  if (!connect_) return fail(GetLastError());
  // The one place a request is opened, and it says GET.
  HINTERNET r = WinHttpOpenRequest(connect_, L"GET", wide(path).c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
  if (!r) return fail(GetLastError());
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (!off_) open_.push_back(r);
    else WinHttpCloseHandle(r), r = nullptr;
  }
  if (!r) return fail(ERROR_WINHTTP_OPERATION_CANCELLED);
  if (mode != Strict) {
    DWORD ignore = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID |
                   SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
    WinHttpSetOption(r, WINHTTP_OPTION_SECURITY_FLAGS, &ignore, sizeof ignore);
  }
  DWORD off = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION;
  WinHttpSetOption(r, WINHTTP_OPTION_DISABLE_FEATURE, &off, sizeof off);
  WinHttpSetTimeouts(r, std::min(timeoutMs, 4000), std::min(timeoutMs, 4000), std::min(timeoutMs, 5000), timeoutMs);
  if (WinHttpSetStatusCallback(r, onStatus, WINHTTP_CALLBACK_FLAG_SEND_REQUEST, 0) == WINHTTP_INVALID_STATUS_CALLBACK) {
    DWORD e = GetLastError();
    close(r);
    return fail(e);
  }
  BOOL sent = WinHttpSendRequest(r, headers.c_str(), static_cast<DWORD>(headers.size()), WINHTTP_NO_REQUEST_DATA, 0, 0, reinterpret_cast<DWORD_PTR>(&call));
  DWORD e = sent ? 0 : GetLastError();
  if (call.shut) return fail(ERROR_WINHTTP_SECURE_FAILURE);  // the callback has closed the handle
  if (!sent || !WinHttpReceiveResponse(r, nullptr)) {
    if (!e) e = GetLastError();
    close(r);
    return fail(e);
  }
  DWORD status = 0, n = sizeof status;
  WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &status, &n, WINHTTP_NO_HEADER_INDEX);
  DWORD length = 0;
  n = sizeof length;
  if (WinHttpQueryHeaders(r, WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &length, &n, WINHTTP_NO_HEADER_INDEX))
    out.body.reserve(std::min<DWORD>(length, 32u << 20));
  char buf[32768];
  for (;;) {
    DWORD got = 0;
    if (!WinHttpReadData(r, buf, sizeof buf, &got)) {
      e = GetLastError();
      close(r);
      return fail(e);
    }
    if (!got) break;
    out.body.append(buf, got);
    if (out.body.size() > (64u << 20)) {  // nothing we ask for is anywhere near this
      close(r);
      return fail(ERROR_WINHTTP_INVALID_SERVER_RESPONSE);
    }
  }
  close(r);
  SecureZeroMemory(headers.data(), headers.size() * sizeof(wchar_t));
  out.status = static_cast<int>(status);
  out.cert = call.cert;
  out.ms = (nowSec() - t0) * 1000;
  return out;
}

std::string defaultGateway() {
  ULONG n = 32 * 1024;
  std::vector<uint8_t> buf(n);
  const ULONG flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
  ULONG e = GetAdaptersAddresses(AF_INET, flags, nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()), &n);
  if (e == ERROR_BUFFER_OVERFLOW) {
    buf.resize(n);
    e = GetAdaptersAddresses(AF_INET, flags, nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()), &n);
  }
  if (e != ERROR_SUCCESS) return {};
  std::string best;
  ULONG metric = ~0u;
  for (auto* a = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()); a; a = a->Next) {
    if (a->OperStatus != IfOperStatusUp || !a->FirstGatewayAddress || a->Ipv4Metric >= metric) continue;
    auto* sa = reinterpret_cast<sockaddr_in*>(a->FirstGatewayAddress->Address.lpSockaddr);
    if (sa->sin_family != AF_INET) continue;
    char s[INET_ADDRSTRLEN] = {};
    if (!inet_ntop(AF_INET, &sa->sin_addr, s, sizeof s)) continue;
    best = s;
    metric = a->Ipv4Metric;
  }
  return best;
}

}  // namespace fc
