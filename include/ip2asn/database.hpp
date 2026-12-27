// SPDX-License-Identifier: MIT
// In-memory range tables, the builder that resolves overlaps, and the query
// interface shared by in-memory and memory-mapped databases.
#pragma once

#include <cstddef>
#include <cstdint>
#include <exception>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "ip2asn/ip.hpp"

namespace ip2asn {

/// Packs a two-letter country code into 16 bits ("US" -> 'U' << 8 | 'S').
/// Returns 0 (no country) for anything that is not exactly two ASCII letters
/// or digits, e.g. the placeholders "None", "-" and "". Lowercase is folded.
std::uint16_t pack_country(std::string_view code);
std::string unpack_country(std::uint16_t packed);

/// Attributes attached to one range while building.
struct Record {
    std::uint32_t asn = 0;  ///< 0 means "unknown / not announced".
    std::string country;    ///< ISO 3166 alpha-2, may be empty.
    std::string name;       ///< AS description, may be empty.
    std::string registry;   ///< RIR name for delegated-stats input.
    std::string status;     ///< allocated / assigned for delegated-stats input.
};

/// Fixed-size row as stored in both table kinds. String fields are offsets
/// into the string pool (0 is always the empty string).
struct Range4 {
    std::uint32_t first = 0;
    std::uint32_t last = 0;
    std::uint32_t asn = 0;
    std::uint16_t country = 0;
    std::uint32_t name = 0;
    std::uint32_t registry = 0;
    std::uint32_t status = 0;
};

struct Range6 {
    U128 first;
    U128 last;
    std::uint32_t asn = 0;
    std::uint16_t country = 0;
    std::uint32_t name = 0;
    std::uint32_t registry = 0;
    std::uint32_t status = 0;
};

/// Result of a lookup or of an ASN listing.
struct Match {
    Family family = Family::V4;
    U128 first;
    U128 last;
    std::uint32_t asn = 0;
    std::string country;
    std::string name;
    std::string registry;
    std::string status;
};

struct CountrySummary {
    std::string country;               ///< empty for ranges without a country
    std::uint64_t v4_ranges = 0;
    std::uint64_t v4_addresses = 0;
    std::uint64_t v6_ranges = 0;
    std::uint64_t v6_slash48s = 0;     ///< number of /48 blocks touched
    std::uint64_t distinct_asns = 0;   ///< excluding ASN 0
};

/// Read-only query interface. Implementations expose sorted, non-overlapping
/// tables; all queries are implemented once on top of the accessors.
class RangeSource {
public:
    RangeSource() = default;
    RangeSource(const RangeSource&) = default;
    RangeSource& operator=(const RangeSource&) = default;
    RangeSource(RangeSource&&) = default;
    RangeSource& operator=(RangeSource&&) = default;
    virtual ~RangeSource() = default;

    [[nodiscard]] virtual std::size_t v4_size() const = 0;
    [[nodiscard]] virtual Range4 v4_at(std::size_t index) const = 0;
    [[nodiscard]] virtual std::size_t v6_size() const = 0;
    [[nodiscard]] virtual Range6 v6_at(std::size_t index) const = 0;
    /// Returns the pooled string with the given offset, or "" if out of range.
    [[nodiscard]] virtual std::string_view string_at(std::uint32_t offset) const = 0;

    /// Binary search. IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) are looked
    /// up in the IPv4 table.
    [[nodiscard]] std::optional<Match> lookup(const IpAddress& addr) const;
    /// All ranges announced by `asn`, IPv4 first, each in address order.
    [[nodiscard]] std::vector<Match> ranges_for_asn(std::uint32_t asn) const;
    /// Per-country totals, sorted by IPv4 address count (descending) then code.
    [[nodiscard]] std::vector<CountrySummary> summary() const;

    [[nodiscard]] Match to_match(const Range4& r) const;
    [[nodiscard]] Match to_match(const Range6& r) const;
};

/// A plain in-memory database produced by Builder.
class Database final : public RangeSource {
public:
    [[nodiscard]] std::size_t v4_size() const override { return v4_.size(); }
    [[nodiscard]] Range4 v4_at(std::size_t index) const override { return v4_[index]; }
    [[nodiscard]] std::size_t v6_size() const override { return v6_.size(); }
    [[nodiscard]] Range6 v6_at(std::size_t index) const override { return v6_[index]; }
    [[nodiscard]] std::string_view string_at(std::uint32_t offset) const override;

    [[nodiscard]] const std::vector<Range4>& v4() const { return v4_; }
    [[nodiscard]] const std::vector<Range6>& v6() const { return v6_; }
    /// Raw pool bytes: repeated [u32 little-endian length][bytes].
    [[nodiscard]] const std::string& pool() const { return pool_; }

private:
    friend class Builder;
    std::vector<Range4> v4_;
    std::vector<Range6> v6_;
    std::string pool_;
};

enum class OverlapPolicy : std::uint8_t {
    /// Overlapping input is split so that the narrowest covering range wins
    /// for every address; on equal width the range read first wins.
    MostSpecific,
    /// Any overlap makes build() throw OverlapError.
    Error,
};

struct OverlapExample {
    IpRange a;
    IpRange b;
};

struct BuildReport {
    std::size_t input_v4 = 0;
    std::size_t input_v6 = 0;
    std::size_t overlaps = 0;  ///< input ranges that start inside an earlier range
    std::vector<OverlapExample> examples;  ///< at most 10
};

class OverlapError : public std::exception {
public:
    explicit OverlapError(BuildReport report);
    [[nodiscard]] const char* what() const noexcept override { return message_.c_str(); }
    [[nodiscard]] const BuildReport& report() const { return report_; }

private:
    BuildReport report_;
    std::string message_;
};

/// Collects ranges from any number of loaders and produces a Database.
class Builder {
public:
    Builder();

    void add_v4(std::uint32_t first, std::uint32_t last, const Record& record);
    void add_v6(const U128& first, const U128& last, const Record& record);
    void add(const IpRange& range, const Record& record);

    [[nodiscard]] std::size_t size() const { return v4_.size() + v6_.size(); }

    /// Sorts, detects overlaps and resolves them according to `policy`.
    /// The builder is left empty afterwards.
    Database build(OverlapPolicy policy = OverlapPolicy::MostSpecific, BuildReport* report = nullptr);

private:
    std::uint32_t intern(std::string_view text);

    struct Pending4 {
        Range4 range;
        std::size_t seq = 0;
    };
    struct Pending6 {
        Range6 range;
        std::size_t seq = 0;
    };
    std::vector<Pending4> v4_;
    std::vector<Pending6> v6_;
    std::string pool_;
    std::unordered_map<std::string, std::uint32_t> interned_;
    std::size_t seq_ = 0;
};

/// Formats "first-last" for messages.
std::string format_range(const IpRange& range);

}  // namespace ip2asn
