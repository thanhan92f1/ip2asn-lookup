// SPDX-License-Identifier: MIT
#include <doctest.h>

#include <sstream>

#include "helpers.hpp"
#include "ip2asn/loaders.hpp"

#ifdef IP2ASN_HAVE_ZLIB
#include <zlib.h>
#endif

using namespace ip2asn;

namespace {

LoadStats load_text(const std::string& text, InputFormat format, Builder& b, const LoadOptions& opt = {}) {
    std::istringstream in(text);
    return load_stream(in, format, b, opt);
}

}  // namespace

TEST_CASE("format names and detection") {
    CHECK(parse_format_name("tsv") == InputFormat::IptoasnTsv);
    CHECK(parse_format_name("iptoasn") == InputFormat::IptoasnTsv);
    CHECK(parse_format_name("csv") == InputFormat::CidrCsv);
    CHECK(parse_format_name("rir") == InputFormat::RirDelegated);
    CHECK(parse_format_name("auto") == InputFormat::Auto);
    CHECK_FALSE(parse_format_name("xml").has_value());
    CHECK(std::string(format_name(InputFormat::CidrCsv)) == "csv");
    CHECK(detect_format("ripencc|NL|ipv4|192.0.2.0|256|20100101|allocated") == InputFormat::RirDelegated);
    CHECK(detect_format("192.0.2.0\t192.0.2.255\t64496\tUS\tX") == InputFormat::IptoasnTsv);
    CHECK(detect_format("192.0.2.0/24,64496") == InputFormat::CidrCsv);
    CHECK_FALSE(detect_format("192.0.2.0 192.0.2.255").has_value());
}

TEST_CASE("iptoasn TSV: ASN file") {
    Builder b;
    const LoadStats s = load_file(test::data_path("iptoasn-combined.tsv"), InputFormat::Auto, b);
    CHECK(s.format == InputFormat::IptoasnTsv);
    CHECK(s.lines == 8);
    CHECK(s.records == 6);
    CHECK(s.filtered == 2);  // "Not routed" rows
    CHECK(s.malformed == 0);
    const Database db = b.build();
    CHECK(db.v4_size() == 4);
    CHECK(db.v6_size() == 2);
    const auto m = db.lookup(test::ip("198.51.100.20"));
    REQUIRE(m);
    CHECK(m->asn == 64497);
    CHECK(m->country == "DE");
    CHECK(m->name == "EXAMPLE-NET-B Example GmbH");
    CHECK_FALSE(db.lookup(test::ip("192.0.2.200")).has_value());
    CHECK(db.lookup(test::ip("2001:db8:1::42"))->asn == 64496);
}

TEST_CASE("iptoasn TSV: keep unrouted rows on request") {
    Builder b;
    LoadOptions opt;
    opt.keep_unrouted = true;
    const LoadStats s = load_file(test::data_path("iptoasn-v4.tsv"), InputFormat::IptoasnTsv, b, opt);
    CHECK(s.records == 5);
    const Database db = b.build();
    const auto m = db.lookup(test::ip("192.0.2.200"));
    REQUIRE(m);
    CHECK(m->asn == 0);
    CHECK(m->country.empty());
    CHECK(m->name.empty());
}

TEST_CASE("iptoasn TSV: u32 bounds, country-only files and tabs in descriptions") {
    Builder b;
    const LoadStats s = load_text(
        "3221225984\t3221226239\t64496\tUS\tEXAMPLE\tWITH\tTABS\n"
        "198.51.100.0\t198.51.100.255\tDE\n",
        InputFormat::IptoasnTsv, b);
    CHECK(s.records == 2);
    const Database db = b.build();
    const auto a = db.lookup(test::ip("192.0.2.1"));
    REQUIRE(a);
    CHECK(a->asn == 64496);
    CHECK(a->name == "EXAMPLE WITH TABS");
    const auto c = db.lookup(test::ip("198.51.100.1"));
    REQUIRE(c);
    CHECK(c->asn == 0);
    CHECK(c->country == "DE");
}

TEST_CASE("iptoasn TSV: malformed lines are counted, strict mode throws") {
    const std::string text =
        "192.0.2.0\t192.0.2.255\t64496\tUS\tOK\n"
        "192.0.2.0\t192.0.2.255\n"
        "192.0.2.300\t192.0.2.255\t64496\tUS\tX\n"
        "192.0.2.9\t192.0.2.1\t64496\tUS\tX\n"
        "192.0.2.0\t2001:db8::1\t64496\tUS\tX\n"
        "192.0.2.0\t192.0.2.1\tAS1x\tUS\tX\n"
        "192.0.2.0\t192.0.2.1\t99999999999\tUS\tX\n";
    Builder b;
    const LoadStats s = load_text(text, InputFormat::IptoasnTsv, b);
    CHECK(s.records == 1);
    CHECK(s.malformed == 6);
    REQUIRE(s.issues.size() == 6);
    CHECK(s.issues[0].line == 2);
    CHECK(s.issues[2].message == "range end before range start");
    CHECK(s.issues[3].message == "range mixes IPv4 and IPv6");

    Builder strict_builder;
    LoadOptions strict;
    strict.strict = true;
    try {
        (void)load_text(text, InputFormat::IptoasnTsv, strict_builder, strict);
        FAIL("expected ParseError");
    } catch (const ParseError& e) {
        CHECK(e.line() == 2);
        CHECK(std::string(e.what()).rfind("line 2:", 0) == 0);
    }
}

TEST_CASE("CSV loader: header, quotes, AS prefix and IPv6") {
    Builder b;
    const LoadStats s = load_file(test::data_path("cidr-asn.csv"), InputFormat::Auto, b);
    CHECK(s.format == InputFormat::CidrCsv);
    CHECK(s.records == 4);
    CHECK(s.ignored == 1);  // header row
    const Database db = b.build();
    CHECK(db.lookup(test::ip("192.0.2.127"))->asn == 64496);
    CHECK_FALSE(db.lookup(test::ip("192.0.2.128")).has_value());
    const auto b2 = db.lookup(test::ip("198.51.100.1"));
    REQUIRE(b2);
    CHECK(b2->asn == 64497);
    CHECK(b2->name == "Example, GmbH");
    CHECK(db.lookup(test::ip("203.0.113.5"))->country.empty());
    CHECK(db.lookup(test::ip("2001:db8:0:1::1"))->asn == 64499);
}

TEST_CASE("CSV loader: two-column files and errors") {
    Builder b;
    const LoadStats s = load_text(
        "192.0.2.0/24,64496\n"
        "198.51.100.0/24,0\n"
        "203.0.113.0/33,64497\n"
        "203.0.113.0/24,notanumber\n"
        "\"203.0.113.0/24,64497\n"
        "203.0.113.0/24\n"
        "2001:db8::/32, AS64499 \n",
        InputFormat::CidrCsv, b);
    CHECK(s.records == 2);
    CHECK(s.filtered == 1);
    CHECK(s.malformed == 4);
    CHECK(s.issues[0].message == "invalid CIDR");
    CHECK(s.issues[1].message == "invalid AS number");
    CHECK(s.issues[2].message == "unbalanced quotes");
    const Database db = b.build();
    CHECK(db.lookup(test::ip("2001:db8::1"))->asn == 64499);
}

TEST_CASE("RIR delegated-extended loader") {
    Builder b;
    const LoadStats s = load_file(test::data_path("delegated-extended.txt"), InputFormat::Auto, b);
    CHECK(s.format == InputFormat::RirDelegated);
    CHECK(s.records == 4);
    CHECK(s.filtered == 1);  // available
    CHECK(s.malformed == 0);
    CHECK(s.ignored == 6);  // comment, version, 3 summaries, asn row
    const Database db = b.build();

    const auto nl = db.lookup(test::ip("192.0.2.255"));
    REQUIRE(nl);
    CHECK(nl->country == "NL");
    CHECK(nl->registry == "ripencc");
    CHECK(nl->status == "allocated");
    CHECK(nl->asn == 0);

    // 96 addresses: 198.51.100.128 - 198.51.100.223 (not a CIDR size).
    CHECK(db.lookup(test::ip("198.51.100.223"))->status == "assigned");
    CHECK_FALSE(db.lookup(test::ip("198.51.100.224")).has_value());
    CHECK_FALSE(db.lookup(test::ip("203.0.113.1")).has_value());
    CHECK(db.lookup(test::ip("2001:db8:ffff::1"))->country == "NL");
}

TEST_CASE("RIR loader: unallocated space and errors") {
    const std::string text =
        "arin|ZZ|ipv4|203.0.113.0|256||reserved|\n"
        "arin|US|ipv4|255.255.255.0|512|20200101|allocated|x\n"
        "arin|US|ipv4|192.0.2.0|0|20200101|allocated|x\n"
        "arin|US|ipv6|2001:db8::1|32|20200101|allocated|x\n"
        "arin|US|ipv6|2001:db8::|129|20200101|allocated|x\n"
        "arin|US|ipx|192.0.2.0|1|20200101|allocated|x\n"
        "arin|US|ipv4|192.0.2.0|1\n";
    Builder b;
    LoadOptions opt;
    opt.include_unallocated = true;
    const LoadStats s = load_text(text, InputFormat::RirDelegated, b, opt);
    CHECK(s.records == 1);
    CHECK(s.malformed == 6);
    CHECK(s.issues[0].message == "IPv4 range runs past 255.255.255.255");
    CHECK(s.issues[1].message == "invalid IPv4 address count");
    CHECK(s.issues[2].message == "IPv6 start address has host bits set");
    CHECK(s.issues[3].message == "invalid IPv6 prefix length");
    CHECK(s.issues[4].message == "unknown record type");
    const Database db = b.build();
    const auto r = db.lookup(test::ip("203.0.113.9"));
    REQUIRE(r);
    CHECK(r->status == "reserved");
    CHECK(r->country == "ZZ");
}

TEST_CASE("line endings, BOM, comments and blank lines") {
    Builder b;
    const LoadStats s = load_text(
        "\xEF\xBB\xBF# comment\r\n\r\n192.0.2.0/24,64496,US,CRLF\r\n   \n198.51.100.0/24,64497\r\n",
        InputFormat::Auto, b);
    CHECK(s.format == InputFormat::CidrCsv);
    CHECK(s.records == 2);
    CHECK(s.malformed == 0);
    const Database db = b.build();
    CHECK(db.lookup(test::ip("192.0.2.1"))->name == "CRLF");
}

TEST_CASE("undetectable input and missing files") {
    Builder b;
    CHECK_THROWS_AS((void)load_text("just some words\n", InputFormat::Auto, b), ParseError);
    CHECK_THROWS_AS((void)load_file("/nonexistent/ip2asn/input.tsv", InputFormat::Auto, b), std::runtime_error);
}

TEST_CASE("gzip input") {
    test::TempDir dir;
    const std::string path = dir.file("data.tsv.gz");
#ifdef IP2ASN_HAVE_ZLIB
    CHECK(zlib_available());
    gzFile gz = gzopen(path.c_str(), "wb");
    REQUIRE(gz != nullptr);
    const std::string text = "192.0.2.0\t192.0.2.255\t64496\tUS\tGZIPPED\n";
    REQUIRE(gzwrite(gz, text.data(), static_cast<unsigned>(text.size())) == static_cast<int>(text.size()));
    gzclose(gz);
    Builder b;
    const LoadStats s = load_file(path, InputFormat::Auto, b);
    CHECK(s.records == 1);
    CHECK(b.build().lookup(test::ip("192.0.2.9"))->name == "GZIPPED");
#else
    CHECK_FALSE(zlib_available());
    test::write_file(path, std::string("\x1f\x8b\x08\x00", 4));
    Builder b;
    CHECK_THROWS_AS((void)load_file(path, InputFormat::Auto, b), std::runtime_error);
#endif
}
