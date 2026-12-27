// SPDX-License-Identifier: MIT
#include <doctest.h>

#include "helpers.hpp"
#include "ip2asn/database.hpp"

using namespace ip2asn;

namespace {

Record rec(std::uint32_t asn, const char* country = "", const char* name = "") {
    Record r;
    r.asn = asn;
    r.country = country;
    r.name = name;
    return r;
}

std::uint32_t asn_at(const RangeSource& db, const char* address) {
    const auto m = db.lookup(test::ip(address));
    return m ? m->asn : 0xFFFFFFFFU;
}

}  // namespace

TEST_CASE("country codes are packed and normalised") {
    CHECK(unpack_country(pack_country("US")) == "US");
    CHECK(unpack_country(pack_country("de")) == "DE");
    CHECK(pack_country("None") == 0);
    CHECK(pack_country("") == 0);
    CHECK(pack_country("U") == 0);
    CHECK(pack_country("-") == 0);
    CHECK(pack_country("U$") == 0);
    CHECK(unpack_country(0).empty());
}

TEST_CASE("lookups hit range boundaries exactly") {
    Builder b;
    b.add_v4(test::v4("192.0.2.0"), test::v4("192.0.2.127"), rec(64496, "US", "EXAMPLE-A"));
    b.add_v4(test::v4("198.51.100.0"), test::v4("198.51.100.255"), rec(64497, "DE", "EXAMPLE-B"));
    b.add_v4(test::v4("203.0.113.0"), test::v4("203.0.113.0"), rec(64498, "JP"));
    const Database db = b.build();
    REQUIRE(db.v4_size() == 3);

    CHECK(asn_at(db, "192.0.2.0") == 64496);
    CHECK(asn_at(db, "192.0.2.127") == 64496);
    CHECK(asn_at(db, "192.0.2.128") == 0xFFFFFFFFU);
    CHECK(asn_at(db, "192.0.1.255") == 0xFFFFFFFFU);
    CHECK(asn_at(db, "198.51.99.255") == 0xFFFFFFFFU);
    CHECK(asn_at(db, "198.51.100.0") == 64497);
    CHECK(asn_at(db, "198.51.100.255") == 64497);
    CHECK(asn_at(db, "198.51.101.0") == 0xFFFFFFFFU);
    CHECK(asn_at(db, "203.0.113.0") == 64498);
    CHECK(asn_at(db, "203.0.113.1") == 0xFFFFFFFFU);
    CHECK(asn_at(db, "0.0.0.0") == 0xFFFFFFFFU);
    CHECK(asn_at(db, "255.255.255.255") == 0xFFFFFFFFU);

    const auto m = db.lookup(test::ip("198.51.100.42"));
    REQUIRE(m);
    CHECK(m->country == "DE");
    CHECK(m->name == "EXAMPLE-B");
    CHECK(format_ip(m->family, m->first) == "198.51.100.0");
    CHECK(format_ip(m->family, m->last) == "198.51.100.255");
}

TEST_CASE("lookups at the ends of the address space") {
    Builder b;
    b.add_v4(0, 0, rec(64496));
    b.add_v4(0xFFFFFFFFU, 0xFFFFFFFFU, rec(64497));
    b.add_v6(U128{}, U128{}, rec(64498));
    b.add_v6(U128::max(), U128::max(), rec(64499));
    const Database db = b.build();
    CHECK(asn_at(db, "0.0.0.0") == 64496);
    CHECK(asn_at(db, "0.0.0.1") == 0xFFFFFFFFU);
    CHECK(asn_at(db, "255.255.255.255") == 64497);
    CHECK(asn_at(db, "255.255.255.254") == 0xFFFFFFFFU);
    CHECK(asn_at(db, "::") == 64498);
    CHECK(asn_at(db, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff") == 64499);
    CHECK(asn_at(db, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe") == 0xFFFFFFFFU);
}

TEST_CASE("IPv6 lookups and IPv4-mapped addresses") {
    Builder b;
    b.add(*parse_cidr("2001:db8::/48"), rec(64499, "NL"));
    b.add(*parse_cidr("2001:db8:1::/48"), rec(64496, "US"));
    b.add(*parse_cidr("192.0.2.0/24"), rec(64497, "DE"));
    const Database db = b.build();
    CHECK(db.v6_size() == 2);
    CHECK(asn_at(db, "2001:db8::") == 64499);
    CHECK(asn_at(db, "2001:db8:0:ffff:ffff:ffff:ffff:ffff") == 64499);
    CHECK(asn_at(db, "2001:db8:1::") == 64496);
    CHECK(asn_at(db, "2001:db8:2::") == 0xFFFFFFFFU);
    CHECK(asn_at(db, "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff") == 0xFFFFFFFFU);
    CHECK(asn_at(db, "::ffff:192.0.2.9") == 64497);
    CHECK(asn_at(db, "::192.0.2.9") == 0xFFFFFFFFU);  // IPv4-compatible is not mapped
}

TEST_CASE("nested overlaps: the most specific range wins") {
    Builder b;
    b.add_v4(test::v4("192.0.2.0"), test::v4("192.0.2.255"), rec(64496, "US", "OUTER"));
    b.add_v4(test::v4("192.0.2.64"), test::v4("192.0.2.127"), rec(64497, "DE", "INNER"));
    BuildReport report;
    const Database db = b.build(OverlapPolicy::MostSpecific, &report);
    CHECK(report.overlaps == 1);
    REQUIRE(report.examples.size() == 1);
    CHECK(format_range(report.examples[0].a) == "192.0.2.0-192.0.2.255");
    CHECK(format_range(report.examples[0].b) == "192.0.2.64-192.0.2.127");
    REQUIRE(db.v4_size() == 3);
    CHECK(db.v4()[0].first == test::v4("192.0.2.0"));
    CHECK(db.v4()[0].last == test::v4("192.0.2.63"));
    CHECK(db.v4()[1].asn == 64497);
    CHECK(db.v4()[2].first == test::v4("192.0.2.128"));
    CHECK(db.v4()[2].last == test::v4("192.0.2.255"));
    CHECK(asn_at(db, "192.0.2.63") == 64496);
    CHECK(asn_at(db, "192.0.2.64") == 64497);
    CHECK(asn_at(db, "192.0.2.127") == 64497);
    CHECK(asn_at(db, "192.0.2.128") == 64496);
    CHECK(db.lookup(test::ip("192.0.2.200"))->name == "OUTER");
}

TEST_CASE("partial overlaps and duplicates") {
    Builder b;
    b.add_v4(test::v4("198.51.100.0"), test::v4("198.51.100.199"), rec(64496));
    b.add_v4(test::v4("198.51.100.100"), test::v4("198.51.100.255"), rec(64497));
    b.add_v4(test::v4("203.0.113.0"), test::v4("203.0.113.255"), rec(64498));
    b.add_v4(test::v4("203.0.113.0"), test::v4("203.0.113.255"), rec(64499));
    BuildReport report;
    const Database db = b.build(OverlapPolicy::MostSpecific, &report);
    CHECK(report.overlaps == 2);
    CHECK(asn_at(db, "198.51.100.99") == 64496);
    CHECK(asn_at(db, "198.51.100.100") == 64497);  // narrower of the two
    CHECK(asn_at(db, "198.51.100.255") == 64497);
    CHECK(asn_at(db, "203.0.113.7") == 64498);  // equal width: first added wins
    // Output is sorted and non-overlapping.
    for (std::size_t i = 1; i < db.v4().size(); ++i) CHECK(db.v4()[i - 1].last < db.v4()[i].first);
}

TEST_CASE("overlap resolution reaching the top of the address space") {
    Builder b;
    b.add_v4(test::v4("255.255.255.0"), 0xFFFFFFFFU, rec(64496));
    b.add_v4(0xFFFFFFFFU, 0xFFFFFFFFU, rec(64497));
    b.add_v6(test::v6("ffff::"), U128::max(), rec(64498));
    b.add_v6(test::v6("ffff:ffff::"), U128::max(), rec(64499));
    const Database db = b.build();
    CHECK(asn_at(db, "255.255.255.254") == 64496);
    CHECK(asn_at(db, "255.255.255.255") == 64497);
    CHECK(asn_at(db, "ffff:fffe::1") == 64498);
    CHECK(asn_at(db, "ffff:ffff::1") == 64499);
    CHECK(db.v4_size() == 2);
    CHECK(db.v6_size() == 2);
}

TEST_CASE("adjacent ranges are not overlaps") {
    Builder b;
    b.add_v4(test::v4("192.0.2.0"), test::v4("192.0.2.127"), rec(64496));
    b.add_v4(test::v4("192.0.2.128"), test::v4("192.0.2.255"), rec(64496));
    BuildReport report;
    const Database db = b.build(OverlapPolicy::Error, &report);
    CHECK(report.overlaps == 0);
    CHECK(db.v4_size() == 2);
}

TEST_CASE("OverlapPolicy::Error reports the conflict") {
    Builder b;
    b.add(*parse_cidr("2001:db8::/32"), rec(64496));
    b.add(*parse_cidr("2001:db8:1::/48"), rec(64497));
    try {
        (void)b.build(OverlapPolicy::Error);
        FAIL("expected OverlapError");
    } catch (const OverlapError& e) {
        CHECK(e.report().overlaps == 1);
        CHECK(std::string(e.what()).find("2001:db8::-2001:db8:ffff:ffff:ffff:ffff:ffff:ffff") != std::string::npos);
    }
}

TEST_CASE("reversed bounds are normalised and builder is reusable") {
    Builder b;
    b.add_v4(test::v4("192.0.2.255"), test::v4("192.0.2.0"), rec(64496));
    CHECK(b.size() == 1);
    const Database first = b.build();
    CHECK(first.v4_size() == 1);
    CHECK(first.v4()[0].first == test::v4("192.0.2.0"));
    CHECK(b.size() == 0);
    b.add_v4(test::v4("198.51.100.0"), test::v4("198.51.100.0"), rec(64497, "", "NEW"));
    const Database second = b.build();
    CHECK(second.v4_size() == 1);
    CHECK(second.lookup(test::ip("198.51.100.0"))->name == "NEW");
}

TEST_CASE("strings are interned") {
    Builder b;
    b.add_v4(1, 1, rec(64496, "US", "SAME"));
    b.add_v4(3, 3, rec(64496, "US", "SAME"));
    const Database db = b.build();
    CHECK(db.v4()[0].name == db.v4()[1].name);
    CHECK(db.string_at(db.v4()[0].name) == "SAME");
    CHECK(db.string_at(0).empty());
    CHECK(db.string_at(0xFFFFFFF0U).empty());
}

TEST_CASE("ranges_for_asn and summary") {
    Builder b;
    b.add(*parse_cidr("203.0.113.0/24"), rec(64496, "US"));
    b.add(*parse_cidr("192.0.2.0/25"), rec(64496, "US"));
    b.add(*parse_cidr("198.51.100.0/24"), rec(64497, "DE"));
    b.add(*parse_cidr("2001:db8::/47"), rec(64496, "US"));
    b.add(*parse_cidr("2001:db8:10::/48"), rec(0, ""));
    const Database db = b.build();

    const auto ranges = db.ranges_for_asn(64496);
    REQUIRE(ranges.size() == 3);
    CHECK(format_ip(ranges[0].family, ranges[0].first) == "192.0.2.0");
    CHECK(format_ip(ranges[1].family, ranges[1].first) == "203.0.113.0");
    CHECK(ranges[2].family == Family::V6);
    CHECK(db.ranges_for_asn(64511).empty());

    const auto rows = db.summary();
    REQUIRE(rows.size() == 3);
    CHECK(rows[0].country == "US");
    CHECK(rows[0].v4_ranges == 2);
    CHECK(rows[0].v4_addresses == 384);
    CHECK(rows[0].v6_ranges == 1);
    CHECK(rows[0].v6_slash48s == 2);
    CHECK(rows[0].distinct_asns == 1);
    CHECK(rows[1].country == "DE");
    CHECK(rows[1].v4_addresses == 256);
    CHECK(rows[2].country.empty());
    CHECK(rows[2].v6_slash48s == 1);
    CHECK(rows[2].distinct_asns == 0);
}
