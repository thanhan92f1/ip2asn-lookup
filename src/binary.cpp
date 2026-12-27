// SPDX-License-Identifier: MIT
#include "ip2asn/binary.hpp"

#include <cstring>
#include <fstream>
#include <utility>

#include "bytes.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace ip2asn {

namespace {

constexpr char kMagic[8] = {'I', 'P', '2', 'A', 'S', 'N', 'D', 'B'};

std::uint64_t align8(std::uint64_t v) { return (v + 7U) & ~std::uint64_t{7}; }

void pad8(std::string& out) {
    while (out.size() % 8U != 0) out.push_back('\0');
}

}  // namespace

// ---------------------------------------------------------------------------
// Storage: either an owned buffer or a read-only file mapping.

struct BinaryDatabase::Storage {
    std::vector<unsigned char> owned;
#if defined(_WIN32)
    HANDLE file = INVALID_HANDLE_VALUE;
    HANDLE mapping = nullptr;
    const void* view = nullptr;
#else
    void* map = nullptr;
    std::size_t map_len = 0;
#endif

    Storage() = default;
    Storage(const Storage&) = delete;
    Storage& operator=(const Storage&) = delete;
    Storage(Storage&&) = delete;
    Storage& operator=(Storage&&) = delete;
    ~Storage() {
#if defined(_WIN32)
        if (view != nullptr) UnmapViewOfFile(view);
        if (mapping != nullptr) CloseHandle(mapping);
        if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
#else
        if (map != nullptr) munmap(map, map_len);
#endif
    }
};

std::uint64_t fnv1a64(const unsigned char* data, std::size_t size) {
    std::uint64_t h = 0xcbf29ce484222325ULL;
    for (std::size_t i = 0; i < size; ++i) {
        h ^= data[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

std::vector<unsigned char> serialize(const Database& db) {
    std::string body;
    body.reserve(db.v4().size() * kV4RecordSize + db.v6().size() * kV6RecordSize + db.pool().size() + 16);
    for (const Range4& r : db.v4()) {
        detail::put_u32(body, r.first);
        detail::put_u32(body, r.last);
        detail::put_u32(body, r.asn);
        detail::put_u16(body, r.country);
        detail::put_u16(body, 0);
        detail::put_u32(body, r.name);
        detail::put_u32(body, r.registry);
        detail::put_u32(body, r.status);
    }
    pad8(body);  // header is 64 bytes, so body alignment equals file alignment
    for (const Range6& r : db.v6()) {
        detail::put_u64(body, r.first.hi);
        detail::put_u64(body, r.first.lo);
        detail::put_u64(body, r.last.hi);
        detail::put_u64(body, r.last.lo);
        detail::put_u32(body, r.asn);
        detail::put_u16(body, r.country);
        detail::put_u16(body, 0);
        detail::put_u32(body, r.name);
        detail::put_u32(body, r.registry);
        detail::put_u32(body, r.status);
    }
    pad8(body);
    body.append(db.pool());

    std::string header;
    header.append(kMagic, sizeof(kMagic));
    detail::put_u16(header, kFormatMajor);
    detail::put_u16(header, kFormatMinor);
    detail::put_u32(header, static_cast<std::uint32_t>(kHeaderSize));
    detail::put_u64(header, db.v4().size());
    detail::put_u64(header, db.v6().size());
    detail::put_u64(header, db.pool().size());
    detail::put_u64(header, fnv1a64(reinterpret_cast<const unsigned char*>(body.data()), body.size()));
    detail::put_u32(header, static_cast<std::uint32_t>(kV4RecordSize));
    detail::put_u32(header, static_cast<std::uint32_t>(kV6RecordSize));
    detail::put_u64(header, 0);

    std::vector<unsigned char> out;
    out.reserve(header.size() + body.size());
    out.insert(out.end(), header.begin(), header.end());
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

void write_database(const Database& db, const std::string& path) {
    const auto bytes = serialize(db);
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) throw std::runtime_error("cannot create " + path);
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    out.close();
    if (!out) throw std::runtime_error("failed to write " + path);
}

// ---------------------------------------------------------------------------

BinaryDatabase::BinaryDatabase(std::shared_ptr<Storage> storage, const unsigned char* data, std::size_t size,
                               bool verify_now)
    : storage_(std::move(storage)), data_(data), size_(size) {
    if (size_ < kHeaderSize) throw FormatError("file too small to be an ip2asn database");
    if (std::memcmp(data_, kMagic, sizeof(kMagic)) != 0) throw FormatError("not an ip2asn database (bad magic)");
    info_.format_major = detail::get_u16(data_ + 8);
    info_.format_minor = detail::get_u16(data_ + 10);
    if (info_.format_major != kFormatMajor) {
        throw FormatError("unsupported database format version " + std::to_string(info_.format_major) + "." +
                          std::to_string(info_.format_minor));
    }
    if (detail::get_u32(data_ + 12) != kHeaderSize) throw FormatError("unexpected header size");
    info_.v4_count = detail::get_u64(data_ + 16);
    info_.v6_count = detail::get_u64(data_ + 24);
    info_.strings_size = detail::get_u64(data_ + 32);
    info_.checksum = detail::get_u64(data_ + 40);
    info_.file_size = size_;
    if (detail::get_u32(data_ + 48) != kV4RecordSize || detail::get_u32(data_ + 52) != kV6RecordSize) {
        throw FormatError("unexpected record size");
    }

    // Section sizes, guarding every multiplication against overflow.
    const std::uint64_t total = size_;
    if (info_.v4_count > total / kV4RecordSize || info_.v6_count > total / kV6RecordSize ||
        info_.strings_size > total) {
        throw FormatError("section sizes exceed file size");
    }
    const std::uint64_t v6_off = align8(kHeaderSize + info_.v4_count * kV4RecordSize);
    const std::uint64_t str_off = align8(v6_off + info_.v6_count * kV6RecordSize);
    if (str_off > total || total - str_off != info_.strings_size) {
        throw FormatError("file size does not match header (truncated or corrupt)");
    }
    if (info_.strings_size < 4 || detail::get_u32(data_ + str_off) != 0) {
        throw FormatError("string pool is missing its empty entry");
    }
    if (info_.strings_size > 0xFFFFFFFFULL) throw FormatError("string pool too large");
    v4_offset_ = kHeaderSize;
    v6_offset_ = static_cast<std::size_t>(v6_off);
    strings_offset_ = static_cast<std::size_t>(str_off);

    if (verify_now) verify();
}

Range4 BinaryDatabase::v4_at(std::size_t index) const {
    const unsigned char* p = data_ + v4_offset_ + index * kV4RecordSize;
    Range4 r;
    r.first = detail::get_u32(p);
    r.last = detail::get_u32(p + 4);
    r.asn = detail::get_u32(p + 8);
    r.country = detail::get_u16(p + 12);
    r.name = detail::get_u32(p + 16);
    r.registry = detail::get_u32(p + 20);
    r.status = detail::get_u32(p + 24);
    return r;
}

Range6 BinaryDatabase::v6_at(std::size_t index) const {
    const unsigned char* p = data_ + v6_offset_ + index * kV6RecordSize;
    Range6 r;
    r.first = U128{detail::get_u64(p), detail::get_u64(p + 8)};
    r.last = U128{detail::get_u64(p + 16), detail::get_u64(p + 24)};
    r.asn = detail::get_u32(p + 32);
    r.country = detail::get_u16(p + 36);
    r.name = detail::get_u32(p + 40);
    r.registry = detail::get_u32(p + 44);
    r.status = detail::get_u32(p + 48);
    return r;
}

std::string_view BinaryDatabase::string_at(std::uint32_t offset) const {
    return detail::pool_string(data_ + strings_offset_, static_cast<std::size_t>(info_.strings_size), offset);
}

void BinaryDatabase::verify() const {
    if (fnv1a64(data_ + kHeaderSize, size_ - kHeaderSize) != info_.checksum) {
        throw FormatError("checksum mismatch (file is corrupt)");
    }
    const unsigned char* pool = data_ + strings_offset_;
    const auto pool_size = static_cast<std::size_t>(info_.strings_size);
    auto strings_ok = [&](std::uint32_t a, std::uint32_t b, std::uint32_t c) {
        return detail::pool_entry_valid(pool, pool_size, a) && detail::pool_entry_valid(pool, pool_size, b) &&
               detail::pool_entry_valid(pool, pool_size, c);
    };
    for (std::size_t i = 0; i < v4_size(); ++i) {
        const Range4 r = v4_at(i);
        if (r.last < r.first) throw FormatError("IPv4 record " + std::to_string(i) + " has end before start");
        if (i > 0 && v4_at(i - 1).last >= r.first) {
            throw FormatError("IPv4 record " + std::to_string(i) + " is unsorted or overlapping");
        }
        if (!strings_ok(r.name, r.registry, r.status)) {
            throw FormatError("IPv4 record " + std::to_string(i) + " references an invalid string");
        }
    }
    for (std::size_t i = 0; i < v6_size(); ++i) {
        const Range6 r = v6_at(i);
        if (r.last < r.first) throw FormatError("IPv6 record " + std::to_string(i) + " has end before start");
        if (i > 0 && v6_at(i - 1).last >= r.first) {
            throw FormatError("IPv6 record " + std::to_string(i) + " is unsorted or overlapping");
        }
        if (!strings_ok(r.name, r.registry, r.status)) {
            throw FormatError("IPv6 record " + std::to_string(i) + " references an invalid string");
        }
    }
}

BinaryDatabase BinaryDatabase::from_bytes(std::vector<unsigned char> bytes, bool check) {
    auto storage = std::make_shared<Storage>();
    storage->owned = std::move(bytes);
    const unsigned char* data = storage->owned.data();
    const std::size_t size = storage->owned.size();
    return BinaryDatabase(std::move(storage), data, size, check);
}

BinaryDatabase BinaryDatabase::open(const std::string& path, bool check) {
    auto storage = std::make_shared<Storage>();
#if defined(_WIN32)
    storage->file = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                FILE_ATTRIBUTE_NORMAL, nullptr);
    if (storage->file == INVALID_HANDLE_VALUE) throw std::runtime_error("cannot open " + path);
    LARGE_INTEGER file_size{};
    if (GetFileSizeEx(storage->file, &file_size) == 0) throw std::runtime_error("cannot stat " + path);
    if (file_size.QuadPart < static_cast<LONGLONG>(kHeaderSize)) {
        throw FormatError("file too small to be an ip2asn database");
    }
    storage->mapping = CreateFileMappingA(storage->file, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (storage->mapping == nullptr) throw std::runtime_error("cannot map " + path);
    storage->view = MapViewOfFile(storage->mapping, FILE_MAP_READ, 0, 0, 0);
    if (storage->view == nullptr) throw std::runtime_error("cannot map " + path);
    const auto* data = static_cast<const unsigned char*>(storage->view);
    const auto size = static_cast<std::size_t>(file_size.QuadPart);
#else
    const int fd = ::open(path.c_str(), O_RDONLY);
    if (fd < 0) throw std::runtime_error("cannot open " + path);
    struct stat st {};
    if (fstat(fd, &st) != 0) {
        ::close(fd);
        throw std::runtime_error("cannot stat " + path);
    }
    if (st.st_size < static_cast<off_t>(kHeaderSize)) {
        ::close(fd);
        throw FormatError("file too small to be an ip2asn database");
    }
    const auto size = static_cast<std::size_t>(st.st_size);
    void* map = mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, 0);
    ::close(fd);
    if (map == MAP_FAILED) throw std::runtime_error("cannot map " + path);
    storage->map = map;
    storage->map_len = size;
    const auto* data = static_cast<const unsigned char*>(map);
#endif
    return BinaryDatabase(std::move(storage), data, size, check);
}

}  // namespace ip2asn
