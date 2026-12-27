// SPDX-License-Identifier: MIT
// Parsers for public IP-to-ASN / IP-to-country datasets.
#pragma once

#include <cstddef>
#include <cstdint>
#include <iosfwd>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "ip2asn/database.hpp"

namespace ip2asn {

enum class InputFormat : std::uint8_t {
    Auto,          ///< sniff from the first data line
    IptoasnTsv,    ///< iptoasn.com: start end asn country description (or start end country)
    CidrCsv,       ///< cidr,asn[,country[,name]]
    RirDelegated,  ///< RIR statistics exchange format (delegated / delegated-extended)
};

std::optional<InputFormat> parse_format_name(std::string_view name);
const char* format_name(InputFormat format);
/// Guesses the format of a data line ('|' -> RIR, tab -> TSV, ',' -> CSV).
std::optional<InputFormat> detect_format(std::string_view line);

struct LoadOptions {
    /// Throw ParseError on the first malformed line instead of skipping it.
    bool strict = false;
    /// Keep iptoasn "Not routed" rows and CSV rows with ASN 0.
    bool keep_unrouted = false;
    /// Keep RIR rows whose status is not allocated/assigned (available, reserved).
    bool include_unallocated = false;
};

struct LoadIssue {
    std::size_t line = 0;
    std::string message;
};

struct LoadStats {
    InputFormat format = InputFormat::Auto;  ///< format actually used
    std::size_t lines = 0;     ///< physical lines read
    std::size_t records = 0;   ///< ranges added to the builder
    std::size_t ignored = 0;   ///< comments, headers, summaries, ASN rows of RIR files
    std::size_t filtered = 0;  ///< valid rows dropped by options (unrouted, unallocated)
    std::size_t malformed = 0; ///< rows that failed to parse
    std::vector<LoadIssue> issues;  ///< first 100 malformed rows
};

class ParseError : public std::runtime_error {
public:
    ParseError(std::size_t line, const std::string& message);
    [[nodiscard]] std::size_t line() const { return line_; }

private:
    std::size_t line_;
};

/// Reads every line of `in` and adds the ranges to `builder`.
LoadStats load_stream(std::istream& in, InputFormat format, Builder& builder, const LoadOptions& options = {});

/// Opens `path` ("-" means standard input). Gzip-compressed files are
/// decompressed transparently when the library was built with zlib; otherwise
/// a gzip file raises std::runtime_error.
LoadStats load_file(const std::string& path, InputFormat format, Builder& builder, const LoadOptions& options = {});

/// True when gzip input is supported by this build.
bool zlib_available();

}  // namespace ip2asn
