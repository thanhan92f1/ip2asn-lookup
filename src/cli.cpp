// SPDX-License-Identifier: MIT
#include "cli.hpp"

#include <cstdint>
#include <cstdio>
#include <istream>
#include <memory>
#include <optional>
#include <ostream>
#include <string>
#include <stdexcept>

#include "ip2asn/binary.hpp"
#include "ip2asn/database.hpp"
#include "ip2asn/ip.hpp"
#include "ip2asn/loaders.hpp"
#include "ip2asn/version.hpp"

namespace ip2asn::cli {

namespace {

constexpr int kOk = 0;
constexpr int kNoMatch = 1;
constexpr int kUsage = 2;

const char* const kUsageText =
    "ip2asn " IP2ASN_VERSION " - offline IP to ASN / prefix / country lookup\n"
    "\n"
    "Usage:\n"
    "  ip2asn build [-f FORMAT] [--strict] [--fail-on-overlap] [--keep-unrouted]\n"
    "               [--include-unallocated] -o DB INPUT...\n"
    "  ip2asn lookup (-d DB | -i INPUT...) [--json] [--extract] [--header] [IP... | -]\n"
    "  ip2asn asn (-d DB | -i INPUT...) [--json] [--cidr] ASN\n"
    "  ip2asn summary (-d DB | -i INPUT...) [--json] [--header]\n"
    "  ip2asn info -d DB\n"
    "  ip2asn version\n"
    "\n"
    "Input formats (-f): auto (default), tsv (iptoasn.com), csv (cidr,asn[,cc[,name]]),\n"
    "rir (RIR delegated / delegated-extended statistics). Gzip input is read\n"
    "transparently when built with zlib.\n"
    "\n"
    "lookup reads addresses from standard input when none are given or the only\n"
    "argument is '-'. With --extract the first IP address found on each input\n"
    "line is used, so web server or firewall logs can be piped in directly.\n"
    "\n"
    "Options:\n"
    "  -d, --db FILE        binary database written by 'build'\n"
    "  -i, --input FILE     query source files directly (repeatable)\n"
    "  -f, --format NAME    input format for -i / build\n"
    "  -o, --output FILE    output database for 'build'\n"
    "      --json           JSON output (JSON Lines for lookup)\n"
    "      --header         print a TSV header line\n"
    "      --no-verify      skip the checksum / ordering check when opening DB\n"
    "  -h, --help           show this help\n";

struct Options {
    std::string command;
    std::string db;
    std::vector<std::string> inputs;
    std::string output;
    InputFormat format = InputFormat::Auto;
    bool json = false;
    bool extract = false;
    bool header = false;
    bool cidr = false;
    bool strict = false;
    bool fail_on_overlap = false;
    bool keep_unrouted = false;
    bool include_unallocated = false;
    bool verify = true;
    bool help = false;
    std::vector<std::string> positional;
};

class UsageError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

Options parse_args(const std::vector<std::string>& args) {
    Options opt;
    bool options_done = false;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        auto value = [&]() -> const std::string& {
            if (i + 1 >= args.size()) throw UsageError("option " + a + " needs a value");
            return args[++i];
        };
        if (options_done || a == "-" || a.empty() || a[0] != '-') {
            if (opt.command.empty()) {
                opt.command = a;
            } else {
                opt.positional.push_back(a);
            }
            continue;
        }
        if (a == "--") {
            options_done = true;
        } else if (a == "-h" || a == "--help") {
            opt.help = true;
        } else if (a == "-d" || a == "--db") {
            opt.db = value();
        } else if (a == "-i" || a == "--input") {
            opt.inputs.push_back(value());
        } else if (a == "-o" || a == "--output") {
            opt.output = value();
        } else if (a == "-f" || a == "--format") {
            const std::string& name = value();
            const auto fmt = parse_format_name(name);
            if (!fmt) throw UsageError("unknown format '" + name + "' (use auto, tsv, csv or rir)");
            opt.format = *fmt;
        } else if (a == "--json") {
            opt.json = true;
        } else if (a == "--extract") {
            opt.extract = true;
        } else if (a == "--header") {
            opt.header = true;
        } else if (a == "--cidr") {
            opt.cidr = true;
        } else if (a == "--strict") {
            opt.strict = true;
        } else if (a == "--fail-on-overlap") {
            opt.fail_on_overlap = true;
        } else if (a == "--keep-unrouted") {
            opt.keep_unrouted = true;
        } else if (a == "--include-unallocated") {
            opt.include_unallocated = true;
        } else if (a == "--no-verify") {
            opt.verify = false;
        } else if (a == "-V" || a == "--version") {
            opt.command = "version";
        } else {
            throw UsageError("unknown option " + a);
        }
    }
    return opt;
}

std::string dash_if_empty(const std::string& s) { return s.empty() ? std::string("-") : s; }

/// Replaces tabs and newlines so a field cannot break the TSV layout.
std::string tsv_field(const std::string& s) {
    if (s.empty()) return "-";
    std::string out = s;
    for (char& c : out) {
        if (c == '\t' || c == '\n' || c == '\r') c = ' ';
    }
    return out;
}

std::string asn_text(std::uint32_t asn) { return asn == 0 ? std::string("-") : std::to_string(asn); }
std::string asn_json(std::uint32_t asn) { return asn == 0 ? std::string("null") : std::to_string(asn); }

LoadOptions load_options(const Options& opt) {
    LoadOptions lo;
    lo.strict = opt.strict;
    lo.keep_unrouted = opt.keep_unrouted;
    lo.include_unallocated = opt.include_unallocated;
    return lo;
}

Database build_from_inputs(const Options& opt, std::ostream& err, BuildReport& report) {
    Builder builder;
    const LoadOptions lo = load_options(opt);
    for (const auto& path : opt.inputs) {
        LoadStats stats;
        try {
            stats = load_file(path, opt.format, builder, lo);
        } catch (const ParseError& e) {
            throw std::runtime_error(path + ": " + e.what());
        }
        if (stats.malformed > 0) {
            err << "warning: " << path << ": skipped " << stats.malformed << " malformed line(s)";
            if (!stats.issues.empty()) {
                err << "; first at line " << stats.issues.front().line << ": " << stats.issues.front().message;
            }
            err << '\n';
        }
        if (stats.records == 0) err << "warning: " << path << ": no ranges loaded\n";
    }
    return builder.build(opt.fail_on_overlap ? OverlapPolicy::Error : OverlapPolicy::MostSpecific, &report);
}

std::unique_ptr<RangeSource> open_source(const Options& opt, std::ostream& err) {
    if (!opt.db.empty() && !opt.inputs.empty()) throw UsageError("use either -d or -i, not both");
    if (!opt.db.empty()) return std::make_unique<BinaryDatabase>(BinaryDatabase::open(opt.db, opt.verify));
    if (opt.inputs.empty()) throw UsageError("a database (-d) or input file (-i) is required");
    BuildReport report;
    return std::make_unique<Database>(build_from_inputs(opt, err, report));
}

void write_match(std::ostream& out, const Options& opt, const std::string& ip, const std::optional<Match>& m) {
    if (opt.json) {
        out << "{\"ip\":" << json_string(ip);
        if (!m) {
            out << ",\"found\":false}\n";
            return;
        }
        out << ",\"found\":true,\"asn\":" << asn_json(m->asn) << ",\"country\":" << json_string(m->country)
            << ",\"range_start\":" << json_string(format_ip(m->family, m->first))
            << ",\"range_end\":" << json_string(format_ip(m->family, m->last))
            << ",\"registry\":" << json_string(m->registry) << ",\"status\":" << json_string(m->status)
            << ",\"as_name\":" << json_string(m->name) << "}\n";
        return;
    }
    out << ip;
    if (!m) {
        out << "\t-\t-\t-\t-\t-\t-\t-\n";
        return;
    }
    out << '\t' << asn_text(m->asn) << '\t' << dash_if_empty(m->country) << '\t' << format_ip(m->family, m->first)
        << '\t' << format_ip(m->family, m->last) << '\t' << tsv_field(m->registry) << '\t' << tsv_field(m->status)
        << '\t' << tsv_field(m->name) << '\n';
}

std::string_view trim_line(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) s.remove_suffix(1);
    return s;
}

int cmd_lookup(const Options& opt, std::istream& in, std::ostream& out, std::ostream& err) {
    const auto source = open_source(opt, err);
    if (opt.header && !opt.json) out << "ip\tasn\tcountry\trange_start\trange_end\tregistry\tstatus\tas_name\n";
    int rc = kOk;

    auto handle = [&](std::string_view text) {
        const auto ip = parse_ip(text);
        if (!ip) {
            err << "error: not an IP address: " << text << '\n';
            rc = kNoMatch;
            return;
        }
        write_match(out, opt, format_ip(*ip), source->lookup(*ip));
    };

    const bool from_stdin = opt.positional.empty() || (opt.positional.size() == 1 && opt.positional[0] == "-");
    if (!from_stdin) {
        for (const auto& arg : opt.positional) {
            if (opt.extract) {
                const auto found = find_first_ip(arg);
                if (found) write_match(out, opt, format_ip(found->address), source->lookup(found->address));
            } else {
                handle(arg);
            }
        }
        return rc;
    }

    std::string line;
    while (std::getline(in, line)) {
        if (opt.extract) {
            const auto found = find_first_ip(line);
            if (found) write_match(out, opt, format_ip(found->address), source->lookup(found->address));
        } else {
            const std::string_view text = trim_line(line);
            if (text.empty() || text.front() == '#') continue;
            handle(text);
        }
        // Flush whenever no more input is buffered, so `tail -f | ip2asn`
        // shows results immediately while bulk input stays fast.
        if (in.rdbuf()->in_avail() <= 0) out.flush();
    }
    return rc;
}

int cmd_build(const Options& opt, std::ostream& err) {
    if (opt.output.empty()) throw UsageError("build needs -o OUTPUT");
    Options with_inputs = opt;
    for (const auto& p : opt.positional) with_inputs.inputs.push_back(p);
    if (with_inputs.inputs.empty()) throw UsageError("build needs at least one input file");
    if (!opt.db.empty()) throw UsageError("build does not take -d");

    BuildReport report;
    const Database db = build_from_inputs(with_inputs, err, report);
    write_database(db, opt.output);
    err << "built " << opt.output << ": " << db.v4().size() << " IPv4 and " << db.v6().size()
        << " IPv6 ranges from " << (report.input_v4 + report.input_v6) << " input ranges";
    if (report.overlaps > 0) {
        err << "; resolved " << report.overlaps << " overlap(s) (most specific wins), e.g. "
            << format_range(report.examples.front().a) << " and " << format_range(report.examples.front().b);
    }
    err << '\n';
    return kOk;
}

std::optional<std::uint32_t> parse_asn_arg(std::string_view s) {
    if (s.size() > 2 && (s[0] == 'A' || s[0] == 'a') && (s[1] == 'S' || s[1] == 's')) s.remove_prefix(2);
    if (s.empty() || s.size() > 10) return std::nullopt;
    std::uint64_t v = 0;
    for (const char c : s) {
        if (c < '0' || c > '9') return std::nullopt;
        v = v * 10U + static_cast<std::uint64_t>(c - '0');
    }
    if (v > 0xFFFFFFFFULL) return std::nullopt;
    return static_cast<std::uint32_t>(v);
}

int cmd_asn(const Options& opt, std::ostream& out, std::ostream& err) {
    if (opt.positional.size() != 1) throw UsageError("asn needs exactly one AS number");
    const auto asn = parse_asn_arg(opt.positional[0]);
    if (!asn || *asn == 0) throw UsageError("invalid AS number: " + opt.positional[0]);
    const auto source = open_source(opt, err);
    const auto ranges = source->ranges_for_asn(*asn);

    std::string name;
    for (const auto& m : ranges) {
        if (!m.name.empty()) {
            name = m.name;
            break;
        }
    }
    if (opt.json) {
        out << "{\"asn\":" << *asn << ",\"as_name\":" << json_string(name) << ",\"ranges\":[";
        bool first = true;
        for (const auto& m : ranges) {
            out << (first ? "" : ",") << "{\"range_start\":" << json_string(format_ip(m.family, m.first))
                << ",\"range_end\":" << json_string(format_ip(m.family, m.last))
                << ",\"country\":" << json_string(m.country) << ",\"cidrs\":[";
            const auto cidrs = range_to_cidrs(m.first, m.last, m.family == Family::V4 ? 32U : 128U);
            for (std::size_t k = 0; k < cidrs.size(); ++k) {
                out << (k == 0 ? "" : ",")
                    << json_string(format_ip(m.family, cidrs[k].network) + "/" + std::to_string(cidrs[k].prefix));
            }
            out << "]}";
            first = false;
        }
        out << "]}\n";
    } else {
        for (const auto& m : ranges) {
            if (opt.cidr) {
                for (const auto& c : range_to_cidrs(m.first, m.last, m.family == Family::V4 ? 32U : 128U)) {
                    out << format_ip(m.family, c.network) << '/' << c.prefix << '\t' << dash_if_empty(m.country)
                        << '\n';
                }
            } else {
                out << format_ip(m.family, m.first) << '\t' << format_ip(m.family, m.last) << '\t'
                    << dash_if_empty(m.country) << '\n';
            }
        }
    }
    if (ranges.empty()) {
        err << "no ranges found for AS" << *asn << '\n';
        return kNoMatch;
    }
    return kOk;
}

int cmd_summary(const Options& opt, std::ostream& out, std::ostream& err) {
    const auto source = open_source(opt, err);
    const auto rows = source->summary();
    if (opt.json) {
        out << '[';
        for (std::size_t i = 0; i < rows.size(); ++i) {
            const auto& r = rows[i];
            out << (i == 0 ? "" : ",") << "{\"country\":" << json_string(r.country)
                << ",\"ipv4_ranges\":" << r.v4_ranges << ",\"ipv4_addresses\":" << r.v4_addresses
                << ",\"ipv6_ranges\":" << r.v6_ranges << ",\"ipv6_slash48s\":" << r.v6_slash48s
                << ",\"asns\":" << r.distinct_asns << '}';
        }
        out << "]\n";
        return kOk;
    }
    if (opt.header) out << "country\tipv4_ranges\tipv4_addresses\tipv6_ranges\tipv6_slash48s\tasns\n";
    for (const auto& r : rows) {
        out << dash_if_empty(r.country) << '\t' << r.v4_ranges << '\t' << r.v4_addresses << '\t' << r.v6_ranges
            << '\t' << r.v6_slash48s << '\t' << r.distinct_asns << '\n';
    }
    return kOk;
}

int cmd_info(const Options& opt, std::ostream& out) {
    if (opt.db.empty()) throw UsageError("info needs -d DB");
    const BinaryDatabase db = BinaryDatabase::open(opt.db, opt.verify);
    const DatabaseInfo& info = db.info();
    char checksum[17];
    std::snprintf(checksum, sizeof(checksum), "%016llx", static_cast<unsigned long long>(info.checksum));
    out << "format:        " << info.format_major << '.' << info.format_minor << '\n'
        << "file size:     " << info.file_size << " bytes\n"
        << "ipv4 ranges:   " << info.v4_count << '\n'
        << "ipv6 ranges:   " << info.v6_count << '\n'
        << "string pool:   " << info.strings_size << " bytes\n"
        << "checksum:      " << checksum << (opt.verify ? " (verified)" : " (not verified)") << '\n';
    return kOk;
}

void append_utf8(std::string& out, std::uint32_t cp) {
    if (cp < 0x80) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800) {
        out.push_back(static_cast<char>(0xC0U | (cp >> 6U)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else {
        out.push_back(static_cast<char>(0xE0U | (cp >> 12U)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    }
}

/// Length of the valid UTF-8 sequence starting at s[i], or 0 if invalid.
std::size_t utf8_sequence_length(std::string_view s, std::size_t i) {
    const auto b0 = static_cast<unsigned char>(s[i]);
    std::size_t len = 0;
    std::uint32_t min = 0;
    if (b0 >= 0xC2 && b0 <= 0xDF) {
        len = 2;
        min = 0x80;
    } else if (b0 >= 0xE0 && b0 <= 0xEF) {
        len = 3;
        min = 0x800;
    } else if (b0 >= 0xF0 && b0 <= 0xF4) {
        len = 4;
        min = 0x10000;
    } else {
        return 0;
    }
    if (i + len > s.size()) return 0;
    std::uint32_t cp = b0 & (0xFFU >> (len + 1));
    for (std::size_t k = 1; k < len; ++k) {
        const auto b = static_cast<unsigned char>(s[i + k]);
        if ((b & 0xC0U) != 0x80U) return 0;
        cp = (cp << 6U) | (b & 0x3FU);
    }
    if (cp < min || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return 0;
    return len;
}

}  // namespace

std::string json_string(std::string_view text) {
    static const char* const hex = "0123456789abcdef";
    std::string out;
    out.reserve(text.size() + 2);
    out.push_back('"');
    for (std::size_t i = 0; i < text.size();) {
        const auto c = static_cast<unsigned char>(text[i]);
        if (c >= 0x80) {
            const std::size_t len = utf8_sequence_length(text, i);
            if (len == 0) {
                append_utf8(out, 0xFFFD);
                ++i;
            } else {
                out.append(text.substr(i, len));
                i += len;
            }
            continue;
        }
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    out += "\\u00";
                    out.push_back(hex[c >> 4U]);
                    out.push_back(hex[c & 0xFU]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
        ++i;
    }
    out.push_back('"');
    return out;
}

int run(const std::vector<std::string>& args, std::istream& in, std::ostream& out, std::ostream& err) {
    try {
        const Options opt = parse_args(args);
        if (opt.help || opt.command.empty() || opt.command == "help") {
            (opt.command.empty() && !opt.help ? err : out) << kUsageText;
            return opt.command.empty() && !opt.help ? kUsage : kOk;
        }
        if (opt.command == "version") {
            out << "ip2asn " << IP2ASN_VERSION << (zlib_available() ? " (zlib)" : " (no zlib)") << '\n';
            return kOk;
        }
        if (opt.command == "lookup") return cmd_lookup(opt, in, out, err);
        if (opt.command == "build") return cmd_build(opt, err);
        if (opt.command == "asn") return cmd_asn(opt, out, err);
        if (opt.command == "summary") return cmd_summary(opt, out, err);
        if (opt.command == "info") return cmd_info(opt, out);
        throw UsageError("unknown command '" + opt.command + "'");
    } catch (const UsageError& e) {
        err << "error: " << e.what() << "\nrun 'ip2asn --help' for usage\n";
        return kUsage;
    } catch (const std::exception& e) {
        err << "error: " << e.what() << '\n';
        return kUsage;
    }
}

}  // namespace ip2asn::cli
