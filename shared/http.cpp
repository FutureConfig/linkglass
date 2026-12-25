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
  bool through = false;    // let through: from here on it may have been sent
};

std::string inWords(DWORD e) {
  switch (e) {
    case ERROR_WINHTTP_TIMEOUT: return "The connection timed out";
    case ERROR_WINHTTP_NAME_NOT_RESOLVED: return "The hostname wasn't found";
    case ERROR_WINHTTP_CANNOT_CONNECT: return "No response from this address";
    case ERROR_WINHTTP_CONNECTION_ERROR: return "The connection was closed";
    case ERROR_WINHTTP_SECURE_FAILURE: return "A secure connection couldn't be established";
    case ERROR_WINHTTP_INVALID_SERVER_RESPONSE: return "Invalid response";
    case ERROR_WINHTTP_OPERATION_CANCELLED: return "Cancelled";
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
  } else {
    c.through = true;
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
HttpReply HttpsReader::get(const std::string& path, int timeoutMs) { return send(L"GET", path, {}, timeoutMs, Keyed); }
HttpReply HttpsReader::look(const std::string& path, int timeoutMs) { return send(L"GET", path, {}, timeoutMs, Look); }
void HttpsReader::questions(std::vector<std::string> paths) { questions_ = std::move(paths); }
HttpReply HttpsReader::ask(const std::string& path, const std::string& body, int timeoutMs) {
  if (std::find(questions_.begin(), questions_.end(), path) != questions_.end()) return send(L"POST", path, body, timeoutMs, Keyed);
  HttpReply no;
  no.error = "Not a read-only query";
  return no;
}
std::string HttpsReader::trusted(const std::string& path, int timeoutMs) {
  // With a connection of its own: one that is open already was let through without being judged.
  HttpsReader fresh(host_, port_);
  const HttpReply r = fresh.send(L"GET", path, {}, timeoutMs, Strict);
  return r.status ? r.cert : std::string();
}

HttpsWriter::~HttpsWriter() { wipe(value_); }
void HttpsWriter::pin(const std::string& certSha256) {
  std::lock_guard<std::mutex> lk(mu_);
  pin_ = certSha256;
}
void HttpsWriter::secret(const std::string& header, const std::string& value) {
  std::lock_guard<std::mutex> lk(mu_);
  header_ = header;
  wipe(value_);
  value_ = value;
}
HttpReply HttpsWriter::send(Method m, const std::string& path, const std::string& body, int timeoutMs) {
  static const wchar_t* const names[] = {L"POST", L"PUT", L"PATCH", L"DELETE"};
  // A connection left open from before may have been closed by the server, and then WinHTTP sends again on its own.
  // A new one leaves no doubt that a change goes out once.
  HttpsReader fresh(host_, port_);
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (off_) fresh.off_ = true;
    fresh.pin(pin_);
    fresh.secret(header_, value_);
    open_ = &fresh;
  }
  const HttpReply r = fresh.send(names[m], path, body, timeoutMs, HttpsReader::Keyed, true);
  std::lock_guard<std::mutex> lk(mu_);
  open_ = nullptr;
  return r;
}
void HttpsWriter::cancel() {
  std::lock_guard<std::mutex> lk(mu_);
  off_ = true;
  if (open_) open_->cancel();
}

/** Adds to an answer. It can hold a password, so where it moves to a bigger place, the old one is overwritten. */
static void add(std::string& s, const char* more, size_t n) {
  if (s.size() + n > s.capacity()) {
    std::string bigger;
    bigger.reserve(std::max(s.capacity() * 2, s.size() + n));
    bigger.append(s);
    s.swap(bigger);
    wipe(bigger);
  }
  s.append(more, n);
}
/** The addresses at both ends of the connection that a request has gone over. */
static void ends(HINTERNET request, HttpReply& r) {
  WINHTTP_CONNECTION_INFO info{sizeof info};
  DWORD n = sizeof info;
  if (!WinHttpQueryOption(request, WINHTTP_OPTION_CONNECTION_INFO, &info, &n)) return;
  auto text = [](const SOCKADDR_STORAGE& a) {
    const void* at = a.ss_family == AF_INET ? static_cast<const void*>(&reinterpret_cast<const sockaddr_in&>(a).sin_addr) : a.ss_family == AF_INET6 ? &reinterpret_cast<const sockaddr_in6&>(a).sin6_addr : nullptr;
    char s[INET6_ADDRSTRLEN] = {};
    const std::string ip = at && inet_ntop(a.ss_family, at, s, sizeof s) ? s : "";
    return startsWith(ip, "::ffff:") && ip.find('.') != std::string::npos ? ip.substr(7) : ip;  // IPv4 all the same
  };
  r.from = text(info.LocalAddress), r.to = text(info.RemoteAddress);
}
HttpReply HttpsReader::send(const wchar_t* method, const std::string& path, std::string_view body, int timeoutMs, Mode mode, bool once) {
  HttpReply out;
  const double t0 = nowSec();
  Call call;
  call.reader = this;
  std::wstring headers = L"Accept: application/json\r\n";
  if (!body.empty()) headers += L"Content-Type: application/json\r\n";
  if (mode == Keyed) {
    std::lock_guard<std::mutex> lk(mu_);
    call.pin = pin_;
    call.check = true;
    if (!pin_.empty() && !value_.empty()) headers += wide(header_) + L": " + wide(value_) + L"\r\n";
  }
  auto fail = [&](DWORD e) {
    out.status = 0;
    wipe(out.body);
    out.code = e;
    out.wrongCert = call.wrong;
    out.sent = call.through;
    out.error = call.wrong ? "The certificate has changed" : inWords(e);
    out.cert = call.cert;
    out.ms = (nowSec() - t0) * 1000;
    SecureZeroMemory(headers.data(), headers.size() * sizeof(wchar_t));
    return out;
  };
  if (!connect_) return fail(GetLastError());
  // The one place a request is opened. What may be sent with which method is decided by the functions above.
  HINTERNET r = WinHttpOpenRequest(connect_, method, wide(path).c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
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
  DWORD off = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION | (once ? WINHTTP_DISABLE_KEEP_ALIVE : 0);
  WinHttpSetOption(r, WINHTTP_OPTION_DISABLE_FEATURE, &off, sizeof off);
  WinHttpSetTimeouts(r, std::min(timeoutMs, 4000), std::min(timeoutMs, 4000), std::min(timeoutMs, 5000), timeoutMs);
  if (WinHttpSetStatusCallback(r, onStatus, WINHTTP_CALLBACK_FLAG_SEND_REQUEST, 0) == WINHTTP_INVALID_STATUS_CALLBACK) {
    DWORD e = GetLastError();
    close(r);
    return fail(e);
  }
  BOOL sent = WinHttpSendRequest(r, headers.c_str(), static_cast<DWORD>(headers.size()), body.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<char*>(body.data()), static_cast<DWORD>(body.size()), static_cast<DWORD>(body.size()),
                                 reinterpret_cast<DWORD_PTR>(&call));
  DWORD e = sent ? 0 : GetLastError();
  if (call.shut) return fail(ERROR_WINHTTP_SECURE_FAILURE);  // the callback has closed the handle
  if (!sent || !WinHttpReceiveResponse(r, nullptr)) {
    if (!e) e = GetLastError();
    close(r);
    return fail(e);
  }
  ends(r, out);
  DWORD status = 0, n = sizeof status;
  WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &status, &n, WINHTTP_NO_HEADER_INDEX);
  DWORD length = 0;
  n = sizeof length;
  if (WinHttpQueryHeaders(r, WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &length, &n, WINHTTP_NO_HEADER_INDEX))
    out.body.reserve(std::min<DWORD>(length, 32u << 20));
  char buf[32768];
  const std::unique_ptr<char, void (*)(char*)> after(buf, [](char* p) { SecureZeroMemory(p, sizeof buf); });
  for (;;) {
    DWORD got = 0;
    if (!WinHttpReadData(r, buf, sizeof buf, &got)) {
      e = GetLastError();
      close(r);
      return fail(e);
    }
    if (!got) break;
    add(out.body, buf, got);
    if (out.body.size() > (64u << 20)) {  // nothing we ask for is anywhere near this
      close(r);
      return fail(ERROR_WINHTTP_INVALID_SERVER_RESPONSE);
    }
  }
  close(r);
  SecureZeroMemory(headers.data(), headers.size() * sizeof(wchar_t));
  out.status = static_cast<int>(status);
  out.sent = true;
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
