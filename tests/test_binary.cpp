// SPDX-License-Identifier: MIT
#include <doctest.h>

#include <cstring>

#include "../src/bytes.hpp"
#include "helpers.hpp"
#include "ip2asn/binary.hpp"
#include "ip2asn/loaders.hpp"

using namespace ip2asn;

namespace {

Database sample_db() {
    Builder b;
    (void)load_file(test::data_path("iptoasn-combined.tsv"), InputFormat::Auto, b);
    (void)load_file(test::data_path("delegated-extended.txt"), InputFormat::Auto, b);
    return b.build();
}

void fix_checksum(std::vector<unsigned char>& bytes) {
    const std::uint64_t sum = fnv1a64(bytes.data() + kHeaderSize, bytes.size() - kHeaderSize);
    for (unsigned i = 0; i < 8; ++i) bytes[40 + i] = static_cast<unsigned char>((sum >> (8U * i)) & 0xFFU);
}

void check_same(const RangeSource& a, const RangeSource& b) {
    REQUIRE(a.v4_size() == b.v4_size());
    REQUIRE(a.v6_size() == b.v6_size());
    for (std::size_t i = 0; i < a.v4_size(); ++i) {
        const Match x = a.to_match(a.v4_at(i));
        const Match y = b.to_match(b.v4_at(i));
        CHECK(x.first == y.first);
        CHECK(x.last == y.last);
        CHECK(x.asn == y.asn);
        CHECK(x.country == y.country);
        CHECK(x.name == y.name);
        CHECK(x.registry == y.registry);
        CHECK(x.status == y.status);
    }
    for (std::size_t i = 0; i < a.v6_size(); ++i) {
        const Match x = a.to_match(a.v6_at(i));
        const Match y = b.to_match(b.v6_at(i));
        CHECK(x.first == y.first);
        CHECK(x.last == y.last);
        CHECK(x.asn == y.asn);
        CHECK(x.country == y.country);
        CHECK(x.name == y.name);
    }
}

}  // namespace

TEST_CASE("serialization round-trip in memory") {
    const Database db = sample_db();
    REQUIRE(db.v4_size() > 0);
    REQUIRE(db.v6_size() > 0);
    auto bytes = serialize(db);
    CHECK(bytes.size() % 8 == 0);
    const BinaryDatabase bin = BinaryDatabase::from_bytes(bytes);
    CHECK(bin.info().format_major == kFormatMajor);
    CHECK(bin.info().v4_count == db.v4_size());
    CHECK(bin.info().v6_count == db.v6_size());
    CHECK(bin.info().file_size == bytes.size());
    check_same(db, bin);
    for (const char* addr : {"192.0.2.0", "192.0.2.127", "192.0.2.128", "198.51.100.223", "198.51.100.224",
                             "203.0.113.64", "2001:db8::", "2001:db8:1::1", "2001:db8:ffff::1", "2001:db9::"}) {
        CAPTURE(addr);
        const auto x = db.lookup(test::ip(addr));
        const auto y = bin.lookup(test::ip(addr));
        REQUIRE(x.has_value() == y.has_value());
        if (x) {
            CHECK(x->asn == y->asn);
            CHECK(x->first == y->first);
            CHECK(x->name == y->name);
        }
    }
    CHECK(bin.ranges_for_asn(64496).size() == db.ranges_for_asn(64496).size());
}

TEST_CASE("serialization is deterministic") {
    CHECK(serialize(sample_db()) == serialize(sample_db()));
}

TEST_CASE("write and memory-map a database file") {
    test::TempDir dir;
    const std::string path = dir.file("db.bin");
    const Database db = sample_db();
    write_database(db, path);
    const BinaryDatabase bin = BinaryDatabase::open(path);
    check_same(db, bin);
    const BinaryDatabase copy = bin;  // copies share the mapping
    CHECK(copy.lookup(test::ip("198.51.100.1"))->asn == 64497);
    CHECK_THROWS_AS((void)BinaryDatabase::open(dir.file("missing.bin")), std::runtime_error);
}

TEST_CASE("empty database round-trip") {
    Builder b;
    const Database db = b.build();
    const BinaryDatabase bin = BinaryDatabase::from_bytes(serialize(db));
    CHECK(bin.v4_size() == 0);
    CHECK(bin.v6_size() == 0);
    CHECK_FALSE(bin.lookup(test::ip("192.0.2.1")).has_value());
    CHECK_FALSE(bin.lookup(test::ip("2001:db8::1")).has_value());
    CHECK(bin.summary().empty());
}

TEST_CASE("corrupt files are rejected") {
    const auto good = serialize(sample_db());

    SUBCASE("flipped payload byte fails the checksum") {
        auto bytes = good;
        bytes[kHeaderSize + 5] ^= 0x01U;
        CHECK_THROWS_WITH_AS((void)BinaryDatabase::from_bytes(bytes), "checksum mismatch (file is corrupt)",
                             FormatError);
        // Without verification the structure is still valid enough to open.
        CHECK_NOTHROW((void)BinaryDatabase::from_bytes(bytes, false));
    }
    SUBCASE("bad magic") {
        auto bytes = good;
        bytes[0] = 'X';
        CHECK_THROWS_AS((void)BinaryDatabase::from_bytes(bytes), FormatError);
    }
    SUBCASE("truncated file") {
        auto bytes = good;
        bytes.pop_back();
        CHECK_THROWS_AS((void)BinaryDatabase::from_bytes(bytes, false), FormatError);
        bytes.resize(10);
        CHECK_THROWS_AS((void)BinaryDatabase::from_bytes(bytes, false), FormatError);
        CHECK_THROWS_AS((void)BinaryDatabase::from_bytes({}, false), FormatError);
    }
    SUBCASE("future major version") {
        auto bytes = good;
        bytes[8] = 2;
        CHECK_THROWS_AS((void)BinaryDatabase::from_bytes(bytes, false), FormatError);
    }
    SUBCASE("record size mismatch") {
        auto bytes = good;
        bytes[48] = 27;
        CHECK_THROWS_AS((void)BinaryDatabase::from_bytes(bytes, false), FormatError);
    }
    SUBCASE("absurd record count") {
        auto bytes = good;
        for (unsigned i = 0; i < 8; ++i) bytes[16 + i] = 0xFF;
        CHECK_THROWS_AS((void)BinaryDatabase::from_bytes(bytes, false), FormatError);
    }
    SUBCASE("unsorted records are caught by verify") {
        auto bytes = good;
        REQUIRE(detail::get_u64(bytes.data() + 16) >= 2);
        unsigned char tmp[kV4RecordSize];
        unsigned char* r0 = bytes.data() + kHeaderSize;
        unsigned char* r1 = r0 + kV4RecordSize;
        std::memcpy(tmp, r0, kV4RecordSize);
        std::memcpy(r0, r1, kV4RecordSize);
        std::memcpy(r1, tmp, kV4RecordSize);
        fix_checksum(bytes);
        CHECK_THROWS_AS((void)BinaryDatabase::from_bytes(bytes), FormatError);
    }
    SUBCASE("dangling string offsets are caught and never read out of bounds") {
        auto bytes = good;
        unsigned char* name = bytes.data() + kHeaderSize + 16;  // name field of record 0
        name[0] = 0xF0;
        name[1] = 0xFF;
        name[2] = 0xFF;
        name[3] = 0x7F;
        fix_checksum(bytes);
        CHECK_THROWS_AS((void)BinaryDatabase::from_bytes(bytes), FormatError);
        const BinaryDatabase unchecked = BinaryDatabase::from_bytes(bytes, false);
        CHECK(unchecked.to_match(unchecked.v4_at(0)).name.empty());
    }
}

TEST_CASE("FNV-1a reference values") {
    CHECK(fnv1a64(nullptr, 0) == 0xcbf29ce484222325ULL);
    const unsigned char a[] = {'a'};
    CHECK(fnv1a64(a, 1) == 0xaf63dc4c8601ec8cULL);
}
