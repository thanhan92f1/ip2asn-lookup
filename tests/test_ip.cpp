// SPDX-License-Identifier: MIT
#include <doctest.h>

#include "helpers.hpp"
#include "ip2asn/ip.hpp"

using namespace ip2asn;

TEST_CASE("IPv4 parser accepts canonical dotted quads") {
    CHECK(parse_ipv4("0.0.0.0") == 0U);
    CHECK(parse_ipv4("255.255.255.255") == 0xFFFFFFFFU);
    CHECK(parse_ipv4("192.0.2.1") == 0xC0000201U);
    CHECK(parse_ipv4("203.0.113.10") == 0xCB00710AU);
}

TEST_CASE("IPv4 parser rejects malformed input") {
    for (const char* bad : {"", "1.2.3", "1.2.3.4.5", "256.0.0.1", "192.0.2.256", "01.2.3.4", "192.0.2.01",
                            "1.2.3.4 ", " 1.2.3.4", "1..3.4", "1.2.3.", ".1.2.3", "a.b.c.d", "1.2.3.-4",
                            "1234.1.1.1", "192.0.2.1/24", "0x1.2.3.4", "1,2,3,4"}) {
        CAPTURE(bad);
        CHECK_FALSE(parse_ipv4(bad).has_value());
    }
}

TEST_CASE("IPv6 parser handles full and compressed forms") {
    CHECK(test::v6("::") == U128{0, 0});
    CHECK(test::v6("::1") == U128{0, 1});
    CHECK(test::v6("1::") == U128{0x0001000000000000ULL, 0});
    CHECK(test::v6("2001:db8::1") == U128{0x20010db800000000ULL, 1});
    CHECK(test::v6("2001:0db8:0000:0000:0000:0000:0000:0001") == test::v6("2001:db8::1"));
    CHECK(test::v6("2001:DB8::A") == U128{0x20010db800000000ULL, 0xA});
    CHECK(test::v6("1:2:3:4:5:6:7:8") == U128{0x0001000200030004ULL, 0x0005000600070008ULL});
    CHECK(test::v6("1:2:3:4:5:6::") == U128{0x0001000200030004ULL, 0x0005000600000000ULL});
    CHECK(test::v6("::2:3:4:5:6:7:8") == U128{0x0000000200030004ULL, 0x0005000600070008ULL});
    CHECK(test::v6("1:2:3:4:5:6:7::") == U128{0x0001000200030004ULL, 0x0005000600070000ULL});
    CHECK(test::v6("2001:db8:0:0:1::1") == U128{0x20010db800000000ULL, 0x0001000000000001ULL});
}

TEST_CASE("IPv6 parser handles embedded IPv4") {
    CHECK(test::v6("::ffff:192.0.2.1") == U128{0, 0x0000ffffc0000201ULL});
    CHECK(test::v6("2001:db8::192.0.2.1") == U128{0x20010db800000000ULL, 0xc0000201ULL});
    CHECK(test::v6("1:2:3:4:5:6:192.0.2.1") == U128{0x0001000200030004ULL, 0x00050006c0000201ULL});
    CHECK(test::v6("::192.0.2.1") == U128{0, 0xc0000201ULL});
}

TEST_CASE("IPv6 parser rejects malformed input") {
    for (const char* bad :
         {"", ":", ":::", "1:::2", "1::2::3", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7", "12345::", "g::1", ":1::",
          "1:", "::1:", "1::2:3:4:5:6:7:8", "::192.0.2.1.5", "1:2:3:4:5:6:7:192.0.2.1", "192.0.2.1::",
          "::192.0.2.1:1", "fe80::1%eth0", "[::1]", "::ffff:01.2.3.4", "2001:db8::-1", " ::1", "::1 "}) {
        CAPTURE(bad);
        CHECK_FALSE(parse_ipv6(bad).has_value());
    }
}

TEST_CASE("parse_ip picks the family") {
    const auto a = parse_ip("198.51.100.1");
    REQUIRE(a);
    CHECK(a->family == Family::V4);
    CHECK(a->v4() == 0xC6336401U);
    const auto b = parse_ip("2001:db8::1");
    REQUIRE(b);
    CHECK(b->family == Family::V6);
    CHECK_FALSE(b->is_v4_mapped());
    CHECK(test::ip("::ffff:198.51.100.1").is_v4_mapped());
    CHECK_FALSE(parse_ip("example.com").has_value());
    CHECK_FALSE(parse_ip("").has_value());
}

TEST_CASE("IPv6 formatting follows RFC 5952") {
    CHECK(format_ipv6(test::v6("2001:0db8::0001")) == "2001:db8::1");
    CHECK(format_ipv6(U128{}) == "::");
    CHECK(format_ipv6(U128{0, 1}) == "::1");
    CHECK(format_ipv6(test::v6("1::")) == "1::");
    CHECK(format_ipv6(test::v6("2001:db8:0:1:1:1:1:1")) == "2001:db8:0:1:1:1:1:1");
    CHECK(format_ipv6(test::v6("2001:0:0:1:0:0:0:1")) == "2001:0:0:1::1");
    CHECK(format_ipv6(test::v6("2001:db8:0:0:1:0:0:1")) == "2001:db8::1:0:0:1");
    CHECK(format_ipv6(test::v6("2001:DB8::ABCD")) == "2001:db8::abcd");
    CHECK(format_ipv6(test::v6("::ffff:192.0.2.1")) == "::ffff:192.0.2.1");
    CHECK(format_ipv6(U128::max()) == "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
    // A single zero group is never compressed.
    CHECK(format_ipv6(test::v6("::2:3:4:5:6:7:8")) == "0:2:3:4:5:6:7:8");
    CHECK(format_ipv6(test::v6("1:2:3:4:5:6:7::")) == "1:2:3:4:5:6:7:0");
    for (const char* text : {"2001:db8::", "2001:db8:1:2:3:4:5:6", "2001:db8::1:2", "::2:3:4:5:6:7"}) {
        CAPTURE(text);
        CHECK(format_ipv6(test::v6(text)) == text);
    }
}

TEST_CASE("IPv4 formatting") {
    CHECK(format_ipv4(0) == "0.0.0.0");
    CHECK(format_ipv4(0xC0000201U) == "192.0.2.1");
    CHECK(format_ipv4(0xFFFFFFFFU) == "255.255.255.255");
}

TEST_CASE("CIDR parsing clears host bits") {
    const auto a = parse_cidr("192.0.2.77/24");
    REQUIRE(a);
    CHECK(a->family == Family::V4);
    CHECK(a->first == U128::from_u32(test::v4("192.0.2.0")));
    CHECK(a->last == U128::from_u32(test::v4("192.0.2.255")));

    const auto all = parse_cidr("0.0.0.0/0");
    REQUIRE(all);
    CHECK(all->last == U128::from_u32(0xFFFFFFFFU));

    const auto host = parse_cidr("198.51.100.9/32");
    REQUIRE(host);
    CHECK(host->first == host->last);

    const auto net6 = parse_cidr("2001:db8::/32");
    REQUIRE(net6);
    CHECK(net6->family == Family::V6);
    CHECK(net6->first == test::v6("2001:db8::"));
    CHECK(net6->last == test::v6("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"));

    const auto all6 = parse_cidr("::/0");
    REQUIRE(all6);
    CHECK(all6->last == U128::max());

    for (const char* bad : {"192.0.2.1/33", "/24", "192.0.2.0/", "192.0.2.0/024", "192.0.2.0", "2001:db8::/129",
                            "192.0.2.0/2a", "192.0.2.0/-1"}) {
        CAPTURE(bad);
        CHECK_FALSE(parse_cidr(bad).has_value());
    }
}

TEST_CASE("mask helpers") {
    CHECK(low_mask(0) == U128{});
    CHECK(low_mask(1) == U128{0, 1});
    CHECK(low_mask(64) == U128{0, ~0ULL});
    CHECK(low_mask(65) == U128{1, ~0ULL});
    CHECK(low_mask(128) == U128::max());
    CHECK(prefix_mask(24, 32) == U128{0, 0xFFFFFF00ULL});
    CHECK(prefix_mask(0, 128) == U128{});
    CHECK(prefix_mask(64, 128) == U128{~0ULL, 0});
    CHECK(count_trailing_zeros(U128{}) == 128U);
    CHECK(count_trailing_zeros(U128{1, 0}) == 64U);
    CHECK(count_trailing_zeros(U128{0, 8}) == 3U);
    CHECK(U128{0, ~0ULL} + U128{0, 1} == U128{1, 0});
    CHECK(U128{1, 0} - U128{0, 1} == U128{0, ~0ULL});
    CHECK(U128{1, 0}.shr(64) == U128{0, 1});
    CHECK(U128{0x8000000000000000ULL, 0}.shr(127) == U128{0, 1});
}

namespace {
std::vector<std::string> cidr_strings(const char* first, const char* last) {
    const IpAddress a = test::ip(first);
    const IpAddress b = test::ip(last);
    const unsigned width = a.family == Family::V4 ? 32U : 128U;
    std::vector<std::string> out;
    for (const auto& c : range_to_cidrs(a.value, b.value, width)) {
        out.push_back(format_ip(a.family, c.network) + "/" + std::to_string(c.prefix));
    }
    return out;
}
}  // namespace

TEST_CASE("range_to_cidrs produces the minimal cover") {
    CHECK(cidr_strings("192.0.2.0", "192.0.2.255") == std::vector<std::string>{"192.0.2.0/24"});
    CHECK(cidr_strings("192.0.2.1", "192.0.2.6") ==
          std::vector<std::string>{"192.0.2.1/32", "192.0.2.2/31", "192.0.2.4/31", "192.0.2.6/32"});
    CHECK(cidr_strings("198.51.100.7", "198.51.100.7") == std::vector<std::string>{"198.51.100.7/32"});
    CHECK(cidr_strings("0.0.0.0", "255.255.255.255") == std::vector<std::string>{"0.0.0.0/0"});
    CHECK(cidr_strings("255.255.255.254", "255.255.255.255") == std::vector<std::string>{"255.255.255.254/31"});
    CHECK(cidr_strings("::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff") == std::vector<std::string>{"::/0"});
    CHECK(cidr_strings("2001:db8::", "2001:db8::2") == std::vector<std::string>{"2001:db8::/127", "2001:db8::2/128"});
    CHECK(cidr_strings("2001:db8::", "2001:db8:0:ffff:ffff:ffff:ffff:ffff") ==
          std::vector<std::string>{"2001:db8::/48"});
    CHECK(range_to_cidrs(U128{0, 5}, U128{0, 4}, 32).empty());
}

TEST_CASE("find_first_ip extracts addresses from log lines") {
    struct Case {
        const char* line;
        const char* expected;
    };
    const Case cases[] = {
        {"192.0.2.1 - - [27/Dec/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 512", "192.0.2.1"},
        {"client [2001:db8::5]:443 connected", "2001:db8::5"},
        {"src=198.51.100.7:51515 dst=203.0.113.9 proto=tcp", "198.51.100.7"},
        {"connection from 203.0.113.5.", "203.0.113.5"},
        {"Dec 27 10:00:00 host sshd[1]: Failed password for root from 2001:db8::dead port 22", "2001:db8::dead"},
        {"peer 2001:db8::1: reset", "2001:db8::1"},
        {"mapped ::ffff:192.0.2.44 seen", "::ffff:192.0.2.44"},
        {"203.0.113.1,198.51.100.1", "203.0.113.1"},
    };
    for (const auto& c : cases) {
        CAPTURE(c.line);
        const auto found = find_first_ip(c.line);
        REQUIRE(found);
        CHECK(format_ip(found->address) == c.expected);
    }
    for (const char* none : {"no address here", "time 12:34:56 ok", "deadbeef cafe", "", ":: ::", "1.2.3"}) {
        CAPTURE(none);
        CHECK_FALSE(find_first_ip(none).has_value());
    }
}
