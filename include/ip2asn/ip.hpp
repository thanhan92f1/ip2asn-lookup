// SPDX-License-Identifier: MIT
// IPv4 / IPv6 address parsing and formatting without inet_pton, so that the
// behaviour is identical on every platform.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ip2asn {

/// Unsigned 128-bit integer used for IPv6 addresses (big-endian bit order:
/// `hi` holds the first 64 bits of the address).
struct U128 {
    std::uint64_t hi = 0;
    std::uint64_t lo = 0;

    constexpr U128() = default;
    constexpr U128(std::uint64_t high, std::uint64_t low) : hi(high), lo(low) {}

    static constexpr U128 max() { return {~std::uint64_t{0}, ~std::uint64_t{0}}; }
    static constexpr U128 from_u32(std::uint32_t v) { return {0, v}; }

    friend constexpr bool operator==(const U128& a, const U128& b) { return a.hi == b.hi && a.lo == b.lo; }
    friend constexpr bool operator!=(const U128& a, const U128& b) { return !(a == b); }
    friend constexpr bool operator<(const U128& a, const U128& b) {
        return a.hi < b.hi || (a.hi == b.hi && a.lo < b.lo);
    }
    friend constexpr bool operator>(const U128& a, const U128& b) { return b < a; }
    friend constexpr bool operator<=(const U128& a, const U128& b) { return !(b < a); }
    friend constexpr bool operator>=(const U128& a, const U128& b) { return !(a < b); }

    friend constexpr U128 operator|(const U128& a, const U128& b) { return {a.hi | b.hi, a.lo | b.lo}; }
    friend constexpr U128 operator&(const U128& a, const U128& b) { return {a.hi & b.hi, a.lo & b.lo}; }
    friend constexpr U128 operator~(const U128& a) { return {~a.hi, ~a.lo}; }

    /// Wrapping addition / subtraction.
    friend constexpr U128 operator+(const U128& a, const U128& b) {
        const std::uint64_t lo = a.lo + b.lo;
        const std::uint64_t carry = lo < a.lo ? 1U : 0U;
        return {a.hi + b.hi + carry, lo};
    }
    friend constexpr U128 operator-(const U128& a, const U128& b) {
        const std::uint64_t borrow = a.lo < b.lo ? 1U : 0U;
        return {a.hi - b.hi - borrow, a.lo - b.lo};
    }

    [[nodiscard]] constexpr bool is_zero() const { return hi == 0 && lo == 0; }

    /// Logical right shift by 0..127 bits.
    [[nodiscard]] constexpr U128 shr(unsigned n) const {
        if (n == 0) return *this;
        if (n >= 128) return {};
        if (n >= 64) return {0, hi >> (n - 64)};
        return {hi >> n, (lo >> n) | (hi << (64 - n))};
    }
};

/// Mask with the lowest `bits` bits set (0..128).
U128 low_mask(unsigned bits);
/// Network mask for a prefix of `prefix` bits inside a `width`-bit address (32 or 128).
U128 prefix_mask(unsigned prefix, unsigned width);
/// Number of trailing zero bits (128 for zero).
unsigned count_trailing_zeros(const U128& v);

enum class Family : std::uint8_t { V4, V6 };

struct IpAddress {
    Family family = Family::V4;
    U128 value;  ///< IPv4 addresses live in the low 32 bits.

    [[nodiscard]] std::uint32_t v4() const { return static_cast<std::uint32_t>(value.lo); }
    [[nodiscard]] bool is_v4_mapped() const;
    friend bool operator==(const IpAddress& a, const IpAddress& b) {
        return a.family == b.family && a.value == b.value;
    }
};

/// Strict dotted-quad parser: exactly four decimal octets 0..255, no leading
/// zeros ("01" is rejected to avoid octal ambiguity), no whitespace.
std::optional<std::uint32_t> parse_ipv4(std::string_view text);

/// RFC 4291 text form: full, "::"-compressed and trailing dotted-quad forms.
/// Zone identifiers ("%eth0") and brackets are rejected.
std::optional<U128> parse_ipv6(std::string_view text);

/// Parses either family. IPv4 is tried first when the text contains no ':'.
std::optional<IpAddress> parse_ip(std::string_view text);

/// A contiguous inclusive range of addresses of one family.
struct IpRange {
    Family family = Family::V4;
    U128 first;
    U128 last;
};

/// Parses "address/prefix". Host bits below the prefix are cleared, so
/// "192.0.2.77/24" yields 192.0.2.0 - 192.0.2.255.
std::optional<IpRange> parse_cidr(std::string_view text);

std::string format_ipv4(std::uint32_t addr);
/// RFC 5952 canonical form (lowercase, longest zero run compressed,
/// IPv4-mapped addresses printed as ::ffff:a.b.c.d).
std::string format_ipv6(const U128& addr);
std::string format_ip(Family family, const U128& value);
std::string format_ip(const IpAddress& addr);

struct Cidr {
    U128 network;
    unsigned prefix = 0;
};

/// Splits an inclusive range into the minimal list of CIDR blocks.
/// `width` is 32 for IPv4 or 128 for IPv6.
std::vector<Cidr> range_to_cidrs(const U128& first, const U128& last, unsigned width);

/// Finds the first IPv4 or IPv6 address in free text such as a log line.
/// Handles "[2001:db8::1]:443", "192.0.2.1:8080", trailing punctuation and
/// "key=value" style fields. Returns the parsed address and the matched text.
struct FoundIp {
    IpAddress address;
    std::string_view text;
};
std::optional<FoundIp> find_first_ip(std::string_view line);

}  // namespace ip2asn
