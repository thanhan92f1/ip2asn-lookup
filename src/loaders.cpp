// SPDX-License-Identifier: MIT
#include "ip2asn/loaders.hpp"

#include <array>
#include <fstream>
#include <iostream>
#include <istream>
#include <optional>
#include <streambuf>
#include <utility>

#ifdef IP2ASN_HAVE_ZLIB
#include <zlib.h>
#endif

namespace ip2asn {

namespace {

constexpr std::size_t kMaxIssues = 100;

std::string_view trim(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r')) s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
        s.remove_suffix(1);
    }
    return s;
}

std::vector<std::string_view> split(std::string_view s, char sep) {
    std::vector<std::string_view> out;
    std::size_t start = 0;
    for (;;) {
        const std::size_t pos = s.find(sep, start);
        if (pos == std::string_view::npos) {
            out.push_back(s.substr(start));
            break;
        }
        out.push_back(s.substr(start, pos - start));
        start = pos + 1;
    }
    return out;
}

/// Minimal RFC 4180 field splitter: commas, double-quoted fields, "" escapes.
std::optional<std::vector<std::string>> split_csv(std::string_view s) {
    std::vector<std::string> out;
    std::string field;
    bool quoted = false;
    bool was_quoted = false;
    for (std::size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (quoted) {
            if (c == '"') {
                if (i + 1 < s.size() && s[i + 1] == '"') {
                    field.push_back('"');
                    ++i;
                } else {
                    quoted = false;
                }
            } else {
                field.push_back(c);
            }
        } else if (c == '"') {
            if (!trim(field).empty() || was_quoted) return std::nullopt;
            field.clear();
            quoted = true;
            was_quoted = true;
        } else if (c == ',') {
            out.push_back(was_quoted ? field : std::string(trim(field)));
            field.clear();
            was_quoted = false;
        } else {
            field.push_back(c);
        }
    }
    if (quoted) return std::nullopt;
    out.push_back(was_quoted ? field : std::string(trim(field)));
    return out;
}

bool all_digits(std::string_view s) {
    if (s.empty()) return false;
    for (const char c : s) {
        if (c < '0' || c > '9') return false;
    }
    return true;
}

std::optional<std::uint64_t> parse_u64(std::string_view s) {
    if (!all_digits(s) || s.size() > 19) return std::nullopt;
    std::uint64_t v = 0;
    for (const char c : s) v = v * 10U + static_cast<std::uint64_t>(c - '0');
    return v;
}

std::optional<std::uint32_t> parse_u32(std::string_view s) {
    const auto v = parse_u64(s);
    if (!v || *v > 0xFFFFFFFFULL) return std::nullopt;
    return static_cast<std::uint32_t>(*v);
}

/// "64496", "AS64496" or "as64496".
std::optional<std::uint32_t> parse_asn(std::string_view s) {
    if (s.size() > 2 && (s[0] == 'A' || s[0] == 'a') && (s[1] == 'S' || s[1] == 's')) s.remove_prefix(2);
    return parse_u32(s);
}

/// iptoasn range bounds: an IP address, or a decimal u32 in the "-u32" files.
std::optional<IpAddress> parse_bound(std::string_view s) {
    if (all_digits(s)) {
        if (const auto v = parse_u32(s)) return IpAddress{Family::V4, U128::from_u32(*v)};
        return std::nullopt;
    }
    return parse_ip(s);
}

std::string normalise_placeholder(std::string_view s) {
    if (s == "None" || s == "-" || s == "Not routed") return {};
    return std::string(s);
}

std::string to_lower(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return out;
}

enum class LineResult : std::uint8_t { Added, Ignored, Filtered };

struct LineError {
    std::string message;
};

using ParseOutcome = std::pair<LineResult, std::optional<LineError>>;

ParseOutcome ok(LineResult r) { return {r, std::nullopt}; }
ParseOutcome fail(std::string msg) { return {LineResult::Ignored, LineError{std::move(msg)}}; }

ParseOutcome parse_tsv_line(std::string_view line, Builder& builder, const LoadOptions& opt) {
    const auto cols = split(line, '\t');
    if (cols.size() != 3 && cols.size() < 5) return fail("expected 3 or 5 tab-separated columns");
    const auto first = parse_bound(trim(cols[0]));
    const auto last = parse_bound(trim(cols[1]));
    if (!first || !last) return fail("invalid range bound");
    if (first->family != last->family) return fail("range mixes IPv4 and IPv6");
    if (last->value < first->value) return fail("range end before range start");

    Record rec;
    if (cols.size() == 3) {
        rec.country = normalise_placeholder(trim(cols[2]));
    } else {
        const auto asn = parse_u32(trim(cols[2]));
        if (!asn) return fail("invalid AS number");
        rec.asn = *asn;
        rec.country = normalise_placeholder(trim(cols[3]));
        std::string name(trim(cols[4]));
        for (std::size_t i = 5; i < cols.size(); ++i) {
            name.push_back(' ');
            name.append(trim(cols[i]));
        }
        rec.name = normalise_placeholder(name);
        if (rec.asn == 0 && !opt.keep_unrouted) return ok(LineResult::Filtered);
    }
    builder.add(IpRange{first->family, first->value, last->value}, rec);
    return ok(LineResult::Added);
}

ParseOutcome parse_csv_line(std::string_view line, bool first_data_line, Builder& builder, const LoadOptions& opt) {
    const auto cols = split_csv(line);
    if (!cols) return fail("unbalanced quotes");
    if (cols->size() < 2 || cols->size() > 4) return fail("expected cidr,asn[,country[,name]]");
    const auto asn = parse_asn((*cols)[1]);
    const auto range = parse_cidr((*cols)[0]);
    if (first_data_line && !range && !asn) return ok(LineResult::Ignored);  // header row
    if (!range) return fail("invalid CIDR");
    if (!asn) return fail("invalid AS number");
    Record rec;
    rec.asn = *asn;
    if (cols->size() >= 3) rec.country = normalise_placeholder((*cols)[2]);
    if (cols->size() == 4) rec.name = (*cols)[3];
    if (rec.asn == 0 && !opt.keep_unrouted) return ok(LineResult::Filtered);
    builder.add(*range, rec);
    return ok(LineResult::Added);
}

bool looks_like_version(std::string_view s) {
    if (s.empty()) return false;
    for (const char c : s) {
        if ((c < '0' || c > '9') && c != '.') return false;
    }
    return true;
}

ParseOutcome parse_rir_line(std::string_view line, Builder& builder, const LoadOptions& opt) {
    const auto cols = split(line, '|');
    if (!cols.empty() && looks_like_version(trim(cols[0]))) return ok(LineResult::Ignored);  // version line
    if (cols.size() >= 6 && trim(cols[5]) == "summary") return ok(LineResult::Ignored);
    if (cols.size() < 7) return fail("expected registry|cc|type|start|value|date|status");

    const std::string type = to_lower(trim(cols[2]));
    if (type == "asn") return ok(LineResult::Ignored);
    if (type != "ipv4" && type != "ipv6") return fail("unknown record type");

    const std::string status = to_lower(trim(cols[6]));
    Record rec;
    rec.registry = to_lower(trim(cols[0]));
    const std::string_view cc = trim(cols[1]);
    rec.country = cc == "*" ? std::string() : std::string(cc);
    rec.status = status;

    const std::string_view start = trim(cols[3]);
    const std::string_view value = trim(cols[4]);
    IpRange range;
    if (type == "ipv4") {
        const auto first = parse_ipv4(start);
        const auto count = parse_u64(value);
        if (!first) return fail("invalid IPv4 start address");
        if (!count || *count == 0) return fail("invalid IPv4 address count");
        const std::uint64_t last = static_cast<std::uint64_t>(*first) + *count - 1U;
        if (last > 0xFFFFFFFFULL) return fail("IPv4 range runs past 255.255.255.255");
        range = IpRange{Family::V4, U128::from_u32(*first), U128::from_u32(static_cast<std::uint32_t>(last))};
    } else {
        const auto first = parse_ipv6(start);
        const auto prefix = parse_u32(value);
        if (!first) return fail("invalid IPv6 start address");
        if (!prefix || *prefix > 128) return fail("invalid IPv6 prefix length");
        const U128 mask = prefix_mask(*prefix, 128);
        if ((*first & ~mask) != U128{}) return fail("IPv6 start address has host bits set");
        range = IpRange{Family::V6, *first, *first | ~mask};
    }

    if (status != "allocated" && status != "assigned" && !opt.include_unallocated) {
        return ok(LineResult::Filtered);
    }
    builder.add(range, rec);
    return ok(LineResult::Added);
}

#ifdef IP2ASN_HAVE_ZLIB
class GzStreambuf final : public std::streambuf {
public:
    explicit GzStreambuf(const std::string& path) : file_(gzopen(path.c_str(), "rb")), buffer_(1U << 16U) {}
    GzStreambuf(const GzStreambuf&) = delete;
    GzStreambuf& operator=(const GzStreambuf&) = delete;
    GzStreambuf(GzStreambuf&&) = delete;
    GzStreambuf& operator=(GzStreambuf&&) = delete;
    ~GzStreambuf() override {
        if (file_ != nullptr) gzclose(file_);
    }
    [[nodiscard]] bool is_open() const { return file_ != nullptr; }
    [[nodiscard]] bool failed() const { return failed_; }

protected:
    int_type underflow() override {
        if (gptr() < egptr()) return traits_type::to_int_type(*gptr());
        if (file_ == nullptr) return traits_type::eof();
        const int n = gzread(file_, buffer_.data(), static_cast<unsigned>(buffer_.size()));
        if (n < 0) failed_ = true;
        if (n <= 0) return traits_type::eof();
        setg(buffer_.data(), buffer_.data(), buffer_.data() + n);
        return traits_type::to_int_type(*gptr());
    }

private:
    gzFile file_;
    std::vector<char> buffer_;
    bool failed_ = false;
};
#endif

bool has_gzip_magic(const std::string& path) {
    std::ifstream probe(path, std::ios::binary);
    std::array<char, 2> magic{};
    if (!probe.read(magic.data(), 2)) return false;
    return static_cast<unsigned char>(magic[0]) == 0x1FU && static_cast<unsigned char>(magic[1]) == 0x8BU;
}

}  // namespace

ParseError::ParseError(std::size_t line, const std::string& message)
    : std::runtime_error("line " + std::to_string(line) + ": " + message), line_(line) {}

std::optional<InputFormat> parse_format_name(std::string_view name) {
    if (name == "auto") return InputFormat::Auto;
    if (name == "tsv" || name == "iptoasn") return InputFormat::IptoasnTsv;
    if (name == "csv") return InputFormat::CidrCsv;
    if (name == "rir" || name == "delegated") return InputFormat::RirDelegated;
    return std::nullopt;
}

const char* format_name(InputFormat format) {
    switch (format) {
        case InputFormat::Auto: return "auto";
        case InputFormat::IptoasnTsv: return "tsv";
        case InputFormat::CidrCsv: return "csv";
        case InputFormat::RirDelegated: return "rir";
    }
    return "unknown";
}

std::optional<InputFormat> detect_format(std::string_view line) {
    if (line.find('|') != std::string_view::npos) return InputFormat::RirDelegated;
    if (line.find('\t') != std::string_view::npos) return InputFormat::IptoasnTsv;
    if (line.find(',') != std::string_view::npos) return InputFormat::CidrCsv;
    return std::nullopt;
}

LoadStats load_stream(std::istream& in, InputFormat format, Builder& builder, const LoadOptions& options) {
    LoadStats stats;
    stats.format = format;
    bool first_data_line = true;
    std::string raw;
    while (std::getline(in, raw)) {
        ++stats.lines;
        std::string_view line(raw);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        // Skip a UTF-8 byte order mark on the first line.
        if (stats.lines == 1 && line.size() >= 3 && line.substr(0, 3) == "\xEF\xBB\xBF") line.remove_prefix(3);
        if (trim(line).empty() || trim(line).front() == '#') {
            ++stats.ignored;
            continue;
        }

        if (stats.format == InputFormat::Auto) {
            const auto detected = detect_format(line);
            if (!detected) {
                throw ParseError(stats.lines, "cannot detect input format; use --format");
            }
            stats.format = *detected;
        }

        ParseOutcome outcome;
        switch (stats.format) {
            case InputFormat::IptoasnTsv: outcome = parse_tsv_line(line, builder, options); break;
            case InputFormat::CidrCsv: outcome = parse_csv_line(line, first_data_line, builder, options); break;
            case InputFormat::RirDelegated: outcome = parse_rir_line(line, builder, options); break;
            case InputFormat::Auto: break;
        }
        first_data_line = false;

        if (outcome.second) {
            if (options.strict) throw ParseError(stats.lines, outcome.second->message);
            ++stats.malformed;
            if (stats.issues.size() < kMaxIssues) stats.issues.push_back({stats.lines, outcome.second->message});
            continue;
        }
        switch (outcome.first) {
            case LineResult::Added: ++stats.records; break;
            case LineResult::Ignored: ++stats.ignored; break;
            case LineResult::Filtered: ++stats.filtered; break;
        }
    }
    if (in.bad()) throw std::runtime_error("read error");
    return stats;
}

bool zlib_available() {
#ifdef IP2ASN_HAVE_ZLIB
    return true;
#else
    return false;
#endif
}

LoadStats load_file(const std::string& path, InputFormat format, Builder& builder, const LoadOptions& options) {
    if (path == "-") return load_stream(std::cin, format, builder, options);

    if (has_gzip_magic(path)) {
#ifdef IP2ASN_HAVE_ZLIB
        GzStreambuf buf(path);
        if (!buf.is_open()) throw std::runtime_error("cannot open " + path);
        std::istream in(&buf);
        LoadStats stats = load_stream(in, format, builder, options);
        if (buf.failed()) throw std::runtime_error(path + ": corrupt gzip data");
        return stats;
#else
        throw std::runtime_error(path + " is gzip-compressed but this build has no zlib support; decompress it first");
#endif
    }

    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("cannot open " + path);
    return load_stream(in, format, builder, options);
}

}  // namespace ip2asn
