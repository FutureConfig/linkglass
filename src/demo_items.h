#pragma once
// The invented console's side of items.cpp. It keeps port forwards, policy-based routes, DNS records, content filters,
// region blocking and speed limits just as they were written to it, and refuses what a console is known to refuse, so
// that a wrong request fails here and not on somebody's network.
#include <map>

#include "http.h"
#include "model.h"

namespace net {

class Stored {
 public:
  struct Row {
    std::string id, text;  // the whole object, as JSON
  };
  using Rows = std::vector<Row>;
  /** By the path a list is at, such as "rest/portforward", or "dns/policies" in the official API. */
  Rows& operator[](const std::string& list) { return lists_[list]; }
  const Rows& rows(const std::string& list) const;
  /** Takes a change. `say` is the answer to it. Returns its status, or 0 if the path is none of these. */
  int take(fc::HttpsWriter::Method m, const std::string& path, fc::Json b, std::string& say);

 private:
  std::map<std::string, Rows> lists_;
  std::map<std::string, int> made_;  // how many were added to each, for their ids
};

/** An object with the values of another in place of its own. */
std::string merged(fc::Json was, fc::Json with);
/** The kinds of websites a content filter knows here. A console has about four times as many. */
extern const std::vector<std::string> kTopics;

}  // namespace net
