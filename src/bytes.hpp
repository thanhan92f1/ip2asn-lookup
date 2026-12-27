// SPDX-License-Identifier: MIT
// Internal helpers: little-endian encoding and string-pool access.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace ip2asn::detail {

inline void put_u16(std::string& out, std::uint16_t v) {
    out.push_back(static_cast<char>(v & 0xFFU));
    out.push_back(static_cast<char>((v >> 8U) & 0xFFU));
}

inline void put_u32(std::string& out, std::uint32_t v) {
    for (unsigned i = 0; i < 4; ++i) out.push_back(static_cast<char>((v >> (8U * i)) & 0xFFU));
}

inline void put_u64(std::string& out, std::uint64_t v) {
    for (unsigned i = 0; i < 8; ++i) out.push_back(static_cast<char>((v >> (8U * i)) & 0xFFU));
}

inline std::uint16_t get_u16(const unsigned char* p) {
    return static_cast<std::uint16_t>(p[0] | (static_cast<unsigned>(p[1]) << 8U));
}

inline std::uint32_t get_u32(const unsigned char* p) {
    std::uint32_t v = 0;
    for (unsigned i = 0; i < 4; ++i) v |= static_cast<std::uint32_t>(p[i]) << (8U * i);
    return v;
}

inline std::uint64_t get_u64(const unsigned char* p) {
    std::uint64_t v = 0;
    for (unsigned i = 0; i < 8; ++i) v |= static_cast<std::uint64_t>(p[i]) << (8U * i);
    return v;
}

/// Reads entry `offset` of a pool made of [u32 LE length][bytes] records.
/// Returns an empty view if the entry does not fit inside the pool.
inline std::string_view pool_string(const unsigned char* data, std::size_t size, std::uint32_t offset) {
    const std::size_t off = offset;
    if (off > size || size - off < 4) return {};
    const std::size_t len = get_u32(data + off);
    if (len > size - off - 4) return {};
    return {reinterpret_cast<const char*>(data + off + 4), len};
}

/// True if `offset` names a complete entry of the pool.
inline bool pool_entry_valid(const unsigned char* data, std::size_t size, std::uint32_t offset) {
    const std::size_t off = offset;
    if (off > size || size - off < 4) return false;
    const std::size_t len = get_u32(data + off);
    return len <= size - off - 4;
}

}  // namespace ip2asn::detail
