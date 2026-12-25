#pragma once
// What the boxes share in which something is set, added or edited.
#include "../app.h"

namespace app::forms {

/** Whether each of the words that were typed is somewhere in it. */
bool has(const std::string& s, const std::string& typed);
bool among(const std::vector<std::string>& v, const std::string& s);
/** As many of the names as there is room for: "Ads, Malware and 12 more". */
std::string shortly(const std::vector<std::string>& v, float room);
std::vector<std::string> named(const std::vector<std::string>& keys, const std::function<std::string(const std::string&)>& name);

using Make = std::function<std::vector<Choice>(const std::string&)>;
/** The same list, with a mark at the one that is picked. */
Make marked(Make make, const std::string& picked);
/** Keys that are picked from a list. The form and the list share them. */
using List = std::shared_ptr<std::vector<std::string>>;
List listOf(const std::vector<std::string>& v);
/** Opens a list to pick several from. Those that are picked when it opens come first. `name` is for one of them that isn't in the list. */
void several(const R& at, std::string_view hint, List picked, Make all, std::function<std::string(const std::string&)> name);
/** A client by its address, or an address that was typed. */
std::vector<Choice> addressChoices(const std::string& typed);
std::vector<Choice> networkChoices(const std::string& typed);
std::vector<Choice> countryChoices(const std::string& typed);
std::string networkName(const std::string& id);

/** Focuses a field, with what is in it selected. */
void begin(TextField& f);
/** A whole number, `none` for an empty field, or -1 for anything else. */
int number(const TextField& f, int none);
/** One in each line, or with commas or spaces between them. From an address of a website, its domain is taken. */
std::vector<std::string> domainsOf(const TextField& f);
/** Addresses, subnets and ranges, with commas or spaces between them. */
std::vector<std::string> addressesOf(const TextField& f);

/** Days of the week and a time of day. */
struct Times {
  uint8_t days = 127;
  bool whole = false;  // all day
  TextField from, until;
  Times() : Times(net::Hours{127, 21 * 60, 7 * 60}) {}
  explicit Times(const net::Hours& h);
  /** What is picked. If that is nothing, `wrong` says why. */
  net::Hours hours(std::string& wrong) const;
  /** Two lines of a form to pick them in. */
  void lines(Lines& l);
};

}  // namespace app::forms
