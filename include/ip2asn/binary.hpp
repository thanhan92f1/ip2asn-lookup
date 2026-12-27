// SPDX-License-Identifier: MIT
// Versioned, checksummed binary database that can be memory-mapped and
// queried in place without parsing.
//
// Layout (all integers little-endian):
//   0  char[8] magic "IP2ASNDB"
//   8  u16     format major version (1)
//  10  u16     format minor version (0)
//  12  u32     header size (64)
//  16  u64     IPv4 record count
//  24  u64     IPv6 record count
//  32  u64     string pool size in bytes
//  40  u64     FNV-1a 64 checksum of every byte after the header
//  48  u32     IPv4 record size (28)
//  52  u32     IPv6 record size (52)
//  56  u64     reserved (0)
//  64  IPv4 records, then zero padding to a multiple of 8
//      IPv6 records, then zero padding to a multiple of 8
//      string pool: repeated [u32 length][bytes], offset 0 is ""
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "ip2asn/database.hpp"

namespace ip2asn {

constexpr std::uint16_t kFormatMajor = 1;
constexpr std::uint16_t kFormatMinor = 0;
constexpr std::size_t kHeaderSize = 64;
constexpr std::size_t kV4RecordSize = 28;
constexpr std::size_t kV6RecordSize = 52;

class FormatError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

struct DatabaseInfo {
    std::uint16_t format_major = 0;
    std::uint16_t format_minor = 0;
    std::uint64_t v4_count = 0;
    std::uint64_t v6_count = 0;
    std::uint64_t strings_size = 0;
    std::uint64_t checksum = 0;
    std::uint64_t file_size = 0;
};

std::uint64_t fnv1a64(const unsigned char* data, std::size_t size);

/// Encodes a database into the binary format.
std::vector<unsigned char> serialize(const Database& db);
/// Writes serialize(db) to `path`; throws std::runtime_error on I/O failure.
void write_database(const Database& db, const std::string& path);

/// Read-only view over a serialized database. Copies share the mapping.
class BinaryDatabase final : public RangeSource {
public:
    /// Memory-maps `path`. With `check` the checksum, ordering and string
    /// references are checked up front (O(n)); without it only the header
    /// and section sizes are validated. Throws FormatError or runtime_error.
    static BinaryDatabase open(const std::string& path, bool check = true);
    /// Same as open() but over bytes already in memory.
    static BinaryDatabase from_bytes(std::vector<unsigned char> bytes, bool check = true);

    [[nodiscard]] std::size_t v4_size() const override { return static_cast<std::size_t>(info_.v4_count); }
    [[nodiscard]] Range4 v4_at(std::size_t index) const override;
    [[nodiscard]] std::size_t v6_size() const override { return static_cast<std::size_t>(info_.v6_count); }
    [[nodiscard]] Range6 v6_at(std::size_t index) const override;
    [[nodiscard]] std::string_view string_at(std::uint32_t offset) const override;

    [[nodiscard]] const DatabaseInfo& info() const { return info_; }
    /// Full integrity check; throws FormatError describing the first problem.
    void verify() const;

    struct Storage;

private:
    BinaryDatabase(std::shared_ptr<Storage> storage, const unsigned char* data, std::size_t size, bool check);

    std::shared_ptr<Storage> storage_;
    const unsigned char* data_ = nullptr;
    std::size_t size_ = 0;
    DatabaseInfo info_;
    std::size_t v4_offset_ = 0;
    std::size_t v6_offset_ = 0;
    std::size_t strings_offset_ = 0;
};

}  // namespace ip2asn
