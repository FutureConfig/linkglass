#pragma once
// Talks to one HTTPS server on the local network. HttpsReader only reads: it sends GET, and POST to the few paths
// it was told are questions (a search whose filter has to go in the body). HttpsWriter is the one thing that can
// change anything on the server, and does nothing else.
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
  bool sent = false;       // the request went out, whatever came of it
  std::string cert;        // SHA-256 of the certificate the server showed
  std::string from, to;    // the addresses at both ends of the connection: this PC's, and the server's
  double ms = 0;
  bool ok() const { return status == 200; }
  bool done() const { return status >= 200 && status < 300; }  // what a change is answered with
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
  /** The paths that only search, although they are asked with POST. */
  void questions(std::vector<std::string> paths);
  /** Asks one of them. Any other path is refused here, and nothing is sent. */
  HttpReply ask(const std::string& path, const std::string& body, int timeoutMs = 12000);
  /** A look at the server without the secret and whatever its certificate: for finding a console, and learning its certificate. */
  HttpReply look(const std::string& path, int timeoutMs = 4000);
  /** Ends every request that is under way, and all later ones, at once: for letting go of a server that does not answer. */
  void cancel();
  /** The certificate, if Windows itself trusts it for this host name (a console with a proper one), else nothing. */
  std::string trusted(const std::string& path, int timeoutMs = 4000);

  const std::string& host() const { return host_; }
  int port() const { return port_; }

 private:
  friend class HttpsWriter;
  enum Mode { Keyed, Look, Strict };
  HttpReply send(const wchar_t* method, const std::string& path, std::string_view body, int timeoutMs, Mode mode, bool once = false);
  static void CALLBACK onStatus(HINTERNET h, DWORD_PTR ctx, DWORD status, void*, DWORD);
  void close(HINTERNET request);
  std::string host_, pin_, header_, value_;
  std::vector<std::string> questions_;
  int port_;
  HINTERNET session_ = nullptr, connect_ = nullptr;
  std::vector<HINTERNET> open_;
  bool off_ = false;
  mutable std::mutex mu_;
};

/**
 * Changes something on the server. Every call opens a connection of its own, checks the certificate like the reader
 * does, and sends the request once: whether to try again after a failure is for the person to decide.
 */
class HttpsWriter {
 public:
  HttpsWriter(const std::string& host, int port) : host_(host), port_(port) {}
  ~HttpsWriter();
  HttpsWriter(const HttpsWriter&) = delete;
  HttpsWriter& operator=(const HttpsWriter&) = delete;
  void pin(const std::string& certSha256);
  void secret(const std::string& header, const std::string& value);
  enum Method { Post, Put, Patch, Delete };
  HttpReply send(Method m, const std::string& path, const std::string& body, int timeoutMs = 20000);
  void cancel();

 private:
  std::string host_, pin_, header_, value_;
  int port_;
  HttpsReader* open_ = nullptr;
  bool off_ = false;
  std::mutex mu_;
};

/** The first IPv4 gateway of this PC, which on a UniFi network is the console. Empty if there is none. */
std::string defaultGateway();

}  // namespace fc
