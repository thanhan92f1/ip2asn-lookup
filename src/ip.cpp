// SPDX-License-Identifier: MIT
#include "ip2asn/ip.hpp"

#include <array>
#include <cstddef>

namespace ip2asn {

namespace {

int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool is_token_char(char c) { return hex_value(c) >= 0 || c == ':' || c == '.'; }

const char* const kHexDigits = "0123456789abcdef";

void append_hex16(std::string& out, unsigned v) {
    bool started = false;
    for (int shift = 12; shift >= 0; shift -= 4) {
        const unsigned nibble = (v >> static_cast<unsigned>(shift)) & 0xFU;
        if (nibble != 0 || started || shift == 0) {
            out.push_back(kHexDigits[nibble]);
            started = true;
        }
    }
}

}  // namespace

U128 low_mask(unsigned bits) {
    if (bits == 0) return {};
    if (bits >= 128) return U128::max();
    if (bits >= 64) {
        const unsigned rem = bits - 64;
        const std::uint64_t hi = rem == 0 ? 0 : (~std::uint64_t{0} >> (64 - rem));
        return {hi, ~std::uint64_t{0}};
    }
    return {0, ~std::uint64_t{0} >> (64 - bits)};
}

U128 prefix_mask(unsigned prefix, unsigned width) {
    if (prefix > width) prefix = width;
    // All ones in the address width, minus the host part.
    return low_mask(width) & ~low_mask(width - prefix);
}

unsigned count_trailing_zeros(const U128& v) {
    if (v.is_zero()) return 128;
    unsigned n = 0;
    std::uint64_t word = v.lo;
    if (word == 0) {
        n = 64;
        word = v.hi;
    }
    while ((word & 1U) == 0) {
        word >>= 1U;
        ++n;
    }
    return n;
}

bool IpAddress::is_v4_mapped() const {
    return family == Family::V6 && value.hi == 0 && (value.lo >> 32U) == 0xFFFFU;
}

std::optional<std::uint32_t> parse_ipv4(std::string_view text) {
    if (text.empty() || text.size() > 15) return std::nullopt;
    std::uint32_t result = 0;
    int octets = 0;
    std::size_t i = 0;
    while (i <= text.size()) {
        const std::size_t start = i;
        unsigned value = 0;
        while (i < text.size() && text[i] >= '0' && text[i] <= '9') {
            value = value * 10U + static_cast<unsigned>(text[i] - '0');
            if (value > 255U) return std::nullopt;
            ++i;
        }
        const std::size_t len = i - start;
        if (len == 0 || len > 3) return std::nullopt;
        if (len > 1 && text[start] == '0') return std::nullopt;
        result = (result << 8U) | value;
        ++octets;
        if (i == text.size()) break;
        if (text[i] != '.' || octets == 4) return std::nullopt;
        ++i;
    }
    if (octets != 4) return std::nullopt;
    return result;
}

std::optional<U128> parse_ipv6(std::string_view s) {
    if (s.size() < 2 || s.size() > 45) return std::nullopt;
    std::array<std::uint16_t, 8> groups{};
    int count = 0;
    int gap = -1;
    std::size_t i = 0;

    if (s[0] == ':') {
        if (s[1] != ':') return std::nullopt;
        gap = 0;
        i = 2;
        if (i == s.size()) return U128{};
    }

    while (i < s.size()) {
        std::size_t j = i;
        while (j < s.size() && s[j] != ':') ++j;
        const std::string_view piece = s.substr(i, j - i);
        if (piece.empty()) return std::nullopt;

        if (piece.find('.') != std::string_view::npos) {
            // Embedded IPv4 must be the final piece and takes two groups.
            if (j != s.size() || count > 6) return std::nullopt;
            const auto v4 = parse_ipv4(piece);
            if (!v4) return std::nullopt;
            groups[static_cast<std::size_t>(count++)] = static_cast<std::uint16_t>(*v4 >> 16U);
            groups[static_cast<std::size_t>(count++)] = static_cast<std::uint16_t>(*v4 & 0xFFFFU);
            i = j;
            break;
        }

        if (piece.size() > 4 || count == 8) return std::nullopt;
        unsigned value = 0;
        for (const char c : piece) {
            const int h = hex_value(c);
            if (h < 0) return std::nullopt;
            value = (value << 4U) | static_cast<unsigned>(h);
        }
        groups[static_cast<std::size_t>(count++)] = static_cast<std::uint16_t>(value);

        if (j == s.size()) {
            i = j;
            break;
        }
        // s[j] == ':'
        if (j + 1 < s.size() && s[j + 1] == ':') {
            if (gap >= 0) return std::nullopt;
            gap = count;
            i = j + 2;
            if (i == s.size()) break;
        } else {
            i = j + 1;
            if (i == s.size()) return std::nullopt;  // trailing single ':'
        }
    }

    if (gap < 0 && count != 8) return std::nullopt;
    if (gap >= 0 && count > 7) return std::nullopt;

    std::array<std::uint16_t, 8> full{};
    if (gap < 0) {
        full = groups;
    } else {
        const int tail = count - gap;
        for (int k = 0; k < gap; ++k) full[static_cast<std::size_t>(k)] = groups[static_cast<std::size_t>(k)];
        for (int k = 0; k < tail; ++k) {
            full[static_cast<std::size_t>(8 - tail + k)] = groups[static_cast<std::size_t>(gap + k)];
        }
    }

    U128 out;
    for (std::size_t k = 0; k < 4; ++k) out.hi = (out.hi << 16U) | full[k];
    for (std::size_t k = 4; k < 8; ++k) out.lo = (out.lo << 16U) | full[k];
    return out;
}

std::optional<IpAddress> parse_ip(std::string_view text) {
    if (text.find(':') == std::string_view::npos) {
        if (const auto v4 = parse_ipv4(text)) return IpAddress{Family::V4, U128::from_u32(*v4)};
        return std::nullopt;
    }
    if (const auto v6 = parse_ipv6(text)) return IpAddress{Family::V6, *v6};
    return std::nullopt;
}

std::optional<IpRange> parse_cidr(std::string_view text) {
    const auto slash = text.find('/');
    if (slash == std::string_view::npos) return std::nullopt;
    const auto addr = parse_ip(text.substr(0, slash));
    if (!addr) return std::nullopt;
    const std::string_view len_text = text.substr(slash + 1);
    if (len_text.empty() || len_text.size() > 3) return std::nullopt;
    if (len_text.size() > 1 && len_text[0] == '0') return std::nullopt;
    unsigned prefix = 0;
    for (const char c : len_text) {
        if (c < '0' || c > '9') return std::nullopt;
        prefix = prefix * 10U + static_cast<unsigned>(c - '0');
    }
    const unsigned width = addr->family == Family::V4 ? 32U : 128U;
    if (prefix > width) return std::nullopt;
    const U128 mask = prefix_mask(prefix, width);
    const U128 first = addr->value & mask;
    const U128 last = first | (low_mask(width) & ~mask);
    return IpRange{addr->family, first, last};
}

std::string format_ipv4(std::uint32_t addr) {
    std::string out;
    out.reserve(15);
    for (int shift = 24; shift >= 0; shift -= 8) {
        out += std::to_string((addr >> static_cast<unsigned>(shift)) & 0xFFU);
        if (shift != 0) out.push_back('.');
    }
    return out;
}

std::string format_ipv6(const U128& addr) {
    std::array<unsigned, 8> g{};
    for (std::size_t k = 0; k < 4; ++k) {
        g[k] = static_cast<unsigned>((addr.hi >> (48U - 16U * k)) & 0xFFFFU);
        g[k + 4] = static_cast<unsigned>((addr.lo >> (48U - 16U * k)) & 0xFFFFU);
    }

    if (addr.hi == 0 && (addr.lo >> 32U) == 0xFFFFU) {
        return "::ffff:" + format_ipv4(static_cast<std::uint32_t>(addr.lo & 0xFFFFFFFFU));
    }

    // Longest run of zero groups, length >= 2, first one wins on ties.
    int best_start = -1;
    int best_len = 0;
    for (int k = 0; k < 8;) {
        if (g[static_cast<std::size_t>(k)] != 0) {
            ++k;
            continue;
        }
        int end = k;
        while (end < 8 && g[static_cast<std::size_t>(end)] == 0) ++end;
        if (end - k > best_len) {
            best_len = end - k;
            best_start = k;
        }
        k = end;
    }
    if (best_len < 2) best_start = -1;

    std::string out;
    out.reserve(39);
    for (int k = 0; k < 8; ++k) {
        if (k == best_start) {
            out += "::";
            k += best_len - 1;
            continue;
        }
        if (!out.empty() && out.back() != ':') out.push_back(':');
        append_hex16(out, g[static_cast<std::size_t>(k)]);
    }
    return out;
}

std::string format_ip(Family family, const U128& value) {
    return family == Family::V4 ? format_ipv4(static_cast<std::uint32_t>(value.lo)) : format_ipv6(value);
}

std::string format_ip(const IpAddress& addr) { return format_ip(addr.family, addr.value); }

std::vector<Cidr> range_to_cidrs(const U128& first, const U128& last, unsigned width) {
    std::vector<Cidr> out;
    if (last < first) return out;
    const U128 top = low_mask(width);
    U128 cur = first;
    for (;;) {
        unsigned host_bits = count_trailing_zeros(cur);
        if (host_bits > width) host_bits = width;
        while (host_bits > 0 && (cur | low_mask(host_bits)) > last) --host_bits;
        const U128 end = cur | low_mask(host_bits);
        out.push_back(Cidr{cur, width - host_bits});
        if (end == last || end == top) break;
        cur = end + U128{0, 1};
    }
    return out;
}

std::optional<FoundIp> find_first_ip(std::string_view line) {
    std::size_t i = 0;
    while (i < line.size()) {
        if (!is_token_char(line[i])) {
            ++i;
            continue;
        }
        std::size_t j = i;
        bool has_digit = false;
        while (j < line.size() && is_token_char(line[j])) {
            if (hex_value(line[j]) >= 0) has_digit = true;
            ++j;
        }
        std::string_view token = line.substr(i, j - i);
        i = j;
        if (!has_digit) continue;

        if (const auto ip = parse_ip(token)) return FoundIp{*ip, token};

        // Strip trailing sentence punctuation: "from 192.0.2.1."
        std::string_view trimmed = token;
        while (!trimmed.empty() && trimmed.back() == '.') trimmed.remove_suffix(1);
        if (trimmed.size() != token.size()) {
            if (const auto ip = parse_ip(trimmed)) return FoundIp{*ip, trimmed};
        }
        // "2001:db8::1: message" -> drop one trailing ':'.
        if (!trimmed.empty() && trimmed.back() == ':') {
            const std::string_view shorter = trimmed.substr(0, trimmed.size() - 1);
            if (const auto ip = parse_ip(shorter)) return FoundIp{*ip, shorter};
        }
        // "192.0.2.1:8080" -> IPv4 followed by a port.
        const auto colon = trimmed.find(':');
        if (colon != std::string_view::npos && colon > 0) {
            const std::string_view head = trimmed.substr(0, colon);
            if (const auto v4 = parse_ipv4(head)) {
                return FoundIp{IpAddress{Family::V4, U128::from_u32(*v4)}, head};
            }
        }
    }
    return std::nullopt;
}

}  // namespace ip2asn
