#pragma once
// Reads from one HTTPS server on the local network. GET is the only request this can make: there is no
// method to choose, no body to attach, and no other function that opens a request.
//
// Consoles on a home network sign their own certificates, so Windows cannot vouch for them. Instead the
// certificate is remembered (pinned) when the person connects, and checked again on every request before
// anything is sent. A secret header is only ever sent to the server that shows the pinned certificate.
#include "util.h"

#include <winhttp.h>

namespace fc {

struct HttpReply {
  int status = 0;          // 0: no answer, see error
  std::string body;
  std::string error;       // what went wrong, in words
  DWORD code = 0;          // the Windows error behind it
  bool wrongCert = false;  // not the pinned certificate: nothing was sent
  std::string cert;        // SHA-256 of the certificate the server showed
  double ms = 0;
  bool ok() const { return status == 200; }
};

class HttpsReader {
 public:
  HttpsReader(const std::string& host, int port);
  ~HttpsReader();
  HttpsReader(const HttpsReader&) = delete;
  HttpsReader& operator=(const HttpsReader&) = delete;

  /** The certificate this server has to show, as SHA-256 in hex. Until this is set no secret is ever sent. */
  void pin(const std::string& certSha256);
  /** The header that proves who is asking. Sent only when the pinned certificate has been seen on that connection. */
  void secret(const std::string& header, const std::string& value);

  /** Safe to call from several threads at once. Connections stay open between calls. */
  HttpReply get(const std::string& path, int timeoutMs = 12000);
  /** A look at the server without the secret and whatever its certificate: for finding a console, and learning its certificate. */
  HttpReply look(const std::string& path, int timeoutMs = 4000);
  /** Ends every request that is under way, and all later ones, at once: for letting go of a server that does not answer. */
  void cancel();
  /** The certificate, if Windows itself trusts it for this host name (a console with a proper one), else nothing. */
  std::string trusted(const std::string& path, int timeoutMs = 4000);

  const std::string& host() const { return host_; }
  int port() const { return port_; }

 private:
  enum Mode { Keyed, Look, Strict };
  HttpReply read(const std::string& path, int timeoutMs, Mode mode);
  static void CALLBACK onStatus(HINTERNET h, DWORD_PTR ctx, DWORD status, void*, DWORD);
  void close(HINTERNET request);
  std::string host_, pin_, header_, value_;
  int port_;
  HINTERNET session_ = nullptr, connect_ = nullptr;
  std::vector<HINTERNET> open_;
  bool off_ = false;
  mutable std::mutex mu_;
};

/** The first IPv4 gateway of this PC, which on a UniFi network is the console. Empty if there is none. */
std::string defaultGateway();

}  // namespace fc
