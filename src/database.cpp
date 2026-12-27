// SPDX-License-Identifier: MIT
#include "ip2asn/database.hpp"

#include <algorithm>
#include <limits>
#include <map>
#include <queue>
#include <set>
#include <stdexcept>
#include <utility>

#include "bytes.hpp"

namespace ip2asn {

namespace {

bool is_alnum_ascii(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}

char to_upper_ascii(char c) { return (c >= 'a' && c <= 'z') ? static_cast<char>(c - 'a' + 'A') : c; }

// Overloads that let one resolver template work on both key types.
std::uint32_t next_key(std::uint32_t v) { return v + 1U; }
U128 next_key(const U128& v) { return v + U128{0, 1}; }
std::uint32_t prev_key(std::uint32_t v) { return v - 1U; }
U128 prev_key(const U128& v) { return v - U128{0, 1}; }
std::uint32_t max_key(std::uint32_t /*tag*/) { return std::numeric_limits<std::uint32_t>::max(); }
U128 max_key(const U128& /*tag*/) { return U128::max(); }
std::uint64_t span(std::uint32_t first, std::uint32_t last) { return static_cast<std::uint64_t>(last) - first; }
U128 span(const U128& first, const U128& last) { return last - first; }

IpRange to_ip_range(const Range4& r) { return {Family::V4, U128::from_u32(r.first), U128::from_u32(r.last)}; }
IpRange to_ip_range(const Range6& r) { return {Family::V6, r.first, r.last}; }

template <class Pending>
bool pending_less(const Pending& a, const Pending& b) {
    if (a.range.first != b.range.first) return a.range.first < b.range.first;
    if (a.range.last != b.range.last) return b.range.last < a.range.last;  // wider first
    return a.seq < b.seq;
}

template <class Pending, class Range>
std::vector<Range> resolve(std::vector<Pending>& in, OverlapPolicy policy, BuildReport& report) {
    std::sort(in.begin(), in.end(), pending_less<Pending>);

    // Overlap detection: a range overlaps if it starts at or before the
    // furthest end seen so far.
    std::size_t overlaps = 0;
    if (!in.empty()) {
        std::size_t holder = 0;
        for (std::size_t i = 1; i < in.size(); ++i) {
            if (in[i].range.first <= in[holder].range.last) {
                ++overlaps;
                if (report.examples.size() < 10) {
                    report.examples.push_back({to_ip_range(in[holder].range), to_ip_range(in[i].range)});
                }
            }
            if (in[holder].range.last < in[i].range.last) holder = i;
        }
    }
    report.overlaps += overlaps;

    std::vector<Range> out;
    if (overlaps == 0) {
        out.reserve(in.size());
        for (const auto& p : in) out.push_back(p.range);
        return out;
    }
    if (policy == OverlapPolicy::Error) return out;  // caller throws

    // Sweep: at every point the narrowest active range wins; ties go to the
    // range that was added first.
    auto narrower = [&in](std::size_t a, std::size_t b) {
        const auto wa = span(in[a].range.first, in[a].range.last);
        const auto wb = span(in[b].range.first, in[b].range.last);
        if (wa != wb) return wb < wa;  // priority_queue keeps the "largest" on top
        return in[b].seq < in[a].seq;
    };
    std::priority_queue<std::size_t, std::vector<std::size_t>, decltype(narrower)> active(narrower);

    using Key = decltype(in[0].range.first);
    const Key top_key = max_key(Key{});
    std::size_t idx = 0;
    Key cur{};
    std::size_t last_src = std::numeric_limits<std::size_t>::max();
    while (idx < in.size() || !active.empty()) {
        if (active.empty()) cur = in[idx].range.first;
        while (idx < in.size() && in[idx].range.first == cur) active.push(idx++);
        while (!active.empty() && in[active.top()].range.last < cur) active.pop();
        if (active.empty()) continue;

        const std::size_t t = active.top();
        Key end = in[t].range.last;
        if (idx < in.size() && prev_key(in[idx].range.first) < end) end = prev_key(in[idx].range.first);

        if (!out.empty() && last_src == t && next_key(out.back().last) == cur) {
            out.back().last = end;
        } else {
            Range piece = in[t].range;
            piece.first = cur;
            piece.last = end;
            out.push_back(piece);
            last_src = t;
        }
        if (end == top_key) break;
        cur = next_key(end);
    }
    return out;
}

std::string build_overlap_message(const BuildReport& report) {
    std::string msg = std::to_string(report.overlaps) + " overlapping range(s) in input";
    if (!report.examples.empty()) {
        msg += ", e.g. " + format_range(report.examples.front().a) + " and " +
               format_range(report.examples.front().b);
    }
    return msg;
}

}  // namespace

std::uint16_t pack_country(std::string_view code) {
    if (code.size() != 2 || !is_alnum_ascii(code[0]) || !is_alnum_ascii(code[1])) return 0;
    const auto a = static_cast<unsigned char>(to_upper_ascii(code[0]));
    const auto b = static_cast<unsigned char>(to_upper_ascii(code[1]));
    return static_cast<std::uint16_t>((static_cast<unsigned>(a) << 8U) | b);
}

std::string unpack_country(std::uint16_t packed) {
    if (packed == 0) return {};
    std::string out(2, ' ');
    out[0] = static_cast<char>((packed >> 8U) & 0xFFU);
    out[1] = static_cast<char>(packed & 0xFFU);
    return out;
}

std::string format_range(const IpRange& range) {
    return format_ip(range.family, range.first) + "-" + format_ip(range.family, range.last);
}

// ---------------------------------------------------------------------------
// RangeSource queries

Match RangeSource::to_match(const Range4& r) const {
    Match m;
    m.family = Family::V4;
    m.first = U128::from_u32(r.first);
    m.last = U128::from_u32(r.last);
    m.asn = r.asn;
    m.country = unpack_country(r.country);
    m.name = std::string(string_at(r.name));
    m.registry = std::string(string_at(r.registry));
    m.status = std::string(string_at(r.status));
    return m;
}

Match RangeSource::to_match(const Range6& r) const {
    Match m;
    m.family = Family::V6;
    m.first = r.first;
    m.last = r.last;
    m.asn = r.asn;
    m.country = unpack_country(r.country);
    m.name = std::string(string_at(r.name));
    m.registry = std::string(string_at(r.registry));
    m.status = std::string(string_at(r.status));
    return m;
}

std::optional<Match> RangeSource::lookup(const IpAddress& addr) const {
    if (addr.family == Family::V4 || addr.is_v4_mapped()) {
        const auto key = static_cast<std::uint32_t>(addr.value.lo & 0xFFFFFFFFU);
        std::size_t lo = 0;
        std::size_t hi = v4_size();
        while (lo < hi) {
            const std::size_t mid = lo + (hi - lo) / 2;
            if (v4_at(mid).first <= key) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if (lo == 0) return std::nullopt;
        const Range4 r = v4_at(lo - 1);
        if (key > r.last) return std::nullopt;
        return to_match(r);
    }
    const U128 key = addr.value;
    std::size_t lo = 0;
    std::size_t hi = v6_size();
    while (lo < hi) {
        const std::size_t mid = lo + (hi - lo) / 2;
        if (v6_at(mid).first <= key) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if (lo == 0) return std::nullopt;
    const Range6 r = v6_at(lo - 1);
    if (key > r.last) return std::nullopt;
    return to_match(r);
}

std::vector<Match> RangeSource::ranges_for_asn(std::uint32_t asn) const {
    std::vector<Match> out;
    for (std::size_t i = 0, n = v4_size(); i < n; ++i) {
        const Range4 r = v4_at(i);
        if (r.asn == asn) out.push_back(to_match(r));
    }
    for (std::size_t i = 0, n = v6_size(); i < n; ++i) {
        const Range6 r = v6_at(i);
        if (r.asn == asn) out.push_back(to_match(r));
    }
    return out;
}

std::vector<CountrySummary> RangeSource::summary() const {
    std::map<std::uint16_t, CountrySummary> totals;
    std::map<std::uint16_t, std::set<std::uint32_t>> asns;
    for (std::size_t i = 0, n = v4_size(); i < n; ++i) {
        const Range4 r = v4_at(i);
        auto& t = totals[r.country];
        ++t.v4_ranges;
        t.v4_addresses += static_cast<std::uint64_t>(r.last) - r.first + 1U;
        if (r.asn != 0) asns[r.country].insert(r.asn);
    }
    for (std::size_t i = 0, n = v6_size(); i < n; ++i) {
        const Range6 r = v6_at(i);
        auto& t = totals[r.country];
        ++t.v6_ranges;
        t.v6_slash48s += (r.last.shr(80) - r.first.shr(80)).lo + 1U;
        if (r.asn != 0) asns[r.country].insert(r.asn);
    }
    std::vector<CountrySummary> out;
    out.reserve(totals.size());
    for (auto& [code, t] : totals) {
        t.country = unpack_country(code);
        t.distinct_asns = asns[code].size();
        out.push_back(t);
    }
    std::sort(out.begin(), out.end(), [](const CountrySummary& a, const CountrySummary& b) {
        if (a.v4_addresses != b.v4_addresses) return a.v4_addresses > b.v4_addresses;
        return a.country < b.country;
    });
    return out;
}

std::string_view Database::string_at(std::uint32_t offset) const {
    return detail::pool_string(reinterpret_cast<const unsigned char*>(pool_.data()), pool_.size(), offset);
}

// ---------------------------------------------------------------------------
// Builder

OverlapError::OverlapError(BuildReport report)
    : report_(std::move(report)), message_(build_overlap_message(report_)) {}

Builder::Builder() { detail::put_u32(pool_, 0); }

std::uint32_t Builder::intern(std::string_view text) {
    if (text.empty()) return 0;
    std::string key(text);
    const auto it = interned_.find(key);
    if (it != interned_.end()) return it->second;
    if (pool_.size() + text.size() + 4 > std::numeric_limits<std::uint32_t>::max()) {
        throw std::length_error("string pool exceeds 4 GiB");
    }
    const auto offset = static_cast<std::uint32_t>(pool_.size());
    detail::put_u32(pool_, static_cast<std::uint32_t>(text.size()));
    pool_.append(text);
    interned_.emplace(std::move(key), offset);
    return offset;
}

void Builder::add_v4(std::uint32_t first, std::uint32_t last, const Record& record) {
    if (last < first) std::swap(first, last);
    Range4 r;
    r.first = first;
    r.last = last;
    r.asn = record.asn;
    r.country = pack_country(record.country);
    r.name = intern(record.name);
    r.registry = intern(record.registry);
    r.status = intern(record.status);
    v4_.push_back({r, seq_++});
}

void Builder::add_v6(const U128& first, const U128& last, const Record& record) {
    Range6 r;
    r.first = first < last ? first : last;
    r.last = first < last ? last : first;
    r.asn = record.asn;
    r.country = pack_country(record.country);
    r.name = intern(record.name);
    r.registry = intern(record.registry);
    r.status = intern(record.status);
    v6_.push_back({r, seq_++});
}

void Builder::add(const IpRange& range, const Record& record) {
    if (range.family == Family::V4) {
        add_v4(static_cast<std::uint32_t>(range.first.lo), static_cast<std::uint32_t>(range.last.lo), record);
    } else {
        add_v6(range.first, range.last, record);
    }
}

Database Builder::build(OverlapPolicy policy, BuildReport* report) {
    BuildReport local;
    local.input_v4 = v4_.size();
    local.input_v6 = v6_.size();

    Database db;
    db.v4_ = resolve<Pending4, Range4>(v4_, policy, local);
    db.v6_ = resolve<Pending6, Range6>(v6_, policy, local);

    v4_.clear();
    v6_.clear();
    interned_.clear();
    seq_ = 0;
    db.pool_ = std::move(pool_);
    pool_.clear();
    detail::put_u32(pool_, 0);

    if (policy == OverlapPolicy::Error && local.overlaps > 0) throw OverlapError(std::move(local));
    if (report != nullptr) *report = std::move(local);
    return db;
}

}  // namespace ip2asn
