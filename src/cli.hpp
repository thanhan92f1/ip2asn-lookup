// SPDX-License-Identifier: MIT
#pragma once

#include <iosfwd>
#include <string>
#include <string_view>
#include <vector>

namespace ip2asn::cli {

/// Exit codes: 0 success, 1 some input was invalid or nothing matched,
/// 2 usage or I/O error.
int run(const std::vector<std::string>& args, std::istream& in, std::ostream& out, std::ostream& err);

/// JSON string literal (with quotes). Invalid UTF-8 is replaced by U+FFFD.
std::string json_string(std::string_view text);

}  // namespace ip2asn::cli
