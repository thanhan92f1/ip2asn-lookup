// SPDX-License-Identifier: MIT
#include <doctest.h>

#include <sstream>

#include "cli.hpp"
#include "helpers.hpp"

namespace {

struct Result {
    int code = 0;
    std::string out;
    std::string err;
};

Result run(std::vector<std::string> args, const std::string& input = "") {
    std::istringstream in(input);
    std::ostringstream out;
    std::ostringstream err;
    Result r;
    r.code = ip2asn::cli::run(args, in, out, err);
    r.out = out.str();
    r.err = err.str();
    return r;
}

}  // namespace

TEST_CASE("cli: help, version and usage errors") {
    CHECK(run({"--help"}).code == 0);
    CHECK(run({"--help"}).out.find("Usage:") != std::string::npos);
    const Result none = run({});
    CHECK(none.code == 2);
    CHECK(none.err.find("Usage:") != std::string::npos);
    CHECK(run({"version"}).out.rfind("ip2asn ", 0) == 0);
    CHECK(run({"frobnicate"}).code == 2);
    CHECK(run({"lookup", "192.0.2.1"}).code == 2);  // no source
    CHECK(run({"lookup", "--bogus"}).code == 2);
    CHECK(run({"lookup", "-d"}).code == 2);
    CHECK(run({"build", "-f", "xml", "-o", "x", "y"}).code == 2);
    CHECK(run({"build", test::data_path("cidr-asn.csv")}).code == 2);  // no -o
}

TEST_CASE("cli: build then lookup from the binary database") {
    test::TempDir dir;
    const std::string db = dir.file("db.bin");
    const Result built = run({"build", "-o", db, test::data_path("iptoasn-combined.tsv")});
    REQUIRE(built.code == 0);
    CHECK(built.err.find("4 IPv4 and 2 IPv6 ranges") != std::string::npos);

    const Result r = run({"lookup", "-d", db, "192.0.2.1", "2001:db8::1", "192.0.2.200"});
    CHECK(r.code == 0);
    CHECK(r.out ==
          "192.0.2.1\t64496\tUS\t192.0.2.0\t192.0.2.127\t-\t-\tEXAMPLE-NET-A Example Networks\n"
          "2001:db8::1\t64499\tNL\t2001:db8::\t2001:db8:0:ffff:ffff:ffff:ffff:ffff\t-\t-\tEXAMPLE-V6-A\n"
          "192.0.2.200\t-\t-\t-\t-\t-\t-\t-\n");

    const Result header = run({"lookup", "--header", "-d", db, "198.51.100.1"});
    CHECK(header.out.rfind("ip\tasn\tcountry\t", 0) == 0);

    const Result info = run({"info", "-d", db});
    CHECK(info.code == 0);
    CHECK(info.out.find("ipv4 ranges:   4") != std::string::npos);
    CHECK(info.out.find("(verified)") != std::string::npos);
}

TEST_CASE("cli: JSON lookup output") {
    const Result r = run({"lookup", "--json", "-i", test::data_path("iptoasn-combined.tsv"), "198.51.100.7",
                          "203.0.113.200", "192.0.2.130"});
    CHECK(r.code == 0);
    CHECK(r.out ==
          "{\"ip\":\"198.51.100.7\",\"found\":true,\"asn\":64497,\"country\":\"DE\",\"range_start\":"
          "\"198.51.100.0\",\"range_end\":\"198.51.100.255\",\"registry\":\"\",\"status\":\"\",\"as_name\":"
          "\"EXAMPLE-NET-B Example GmbH\"}\n"
          "{\"ip\":\"203.0.113.200\",\"found\":true,\"asn\":64496,\"country\":\"US\",\"range_start\":"
          "\"203.0.113.64\",\"range_end\":\"203.0.113.255\",\"registry\":\"\",\"status\":\"\",\"as_name\":"
          "\"EXAMPLE-NET-A Example Networks\"}\n"
          "{\"ip\":\"192.0.2.130\",\"found\":false}\n");
}

TEST_CASE("cli: batch mode from stdin") {
    const std::string src = test::data_path("iptoasn-combined.tsv");
    const Result r = run({"lookup", "-i", src}, "# comment\n192.0.2.5\n\n  203.0.113.1  \nnot-an-ip\n2001:db8:1::9\r\n");
    CHECK(r.code == 1);  // one invalid line
    CHECK(r.err.find("not an IP address: not-an-ip") != std::string::npos);
    CHECK(r.out ==
          "192.0.2.5\t64496\tUS\t192.0.2.0\t192.0.2.127\t-\t-\tEXAMPLE-NET-A Example Networks\n"
          "203.0.113.1\t64498\tJP\t203.0.113.0\t203.0.113.63\t-\t-\tEXAMPLE-NET-C\n"
          "2001:db8:1::9\t64496\tUS\t2001:db8:1::\t2001:db8:1:ffff:ffff:ffff:ffff:ffff\t-\t-\t"
          "EXAMPLE-NET-A Example Networks\n");

    const Result dash = run({"lookup", "-i", src, "-"}, "198.51.100.1\n");
    CHECK(dash.code == 0);
    CHECK(dash.out.rfind("198.51.100.1\t64497", 0) == 0);
}

TEST_CASE("cli: --extract pulls the first address out of log lines") {
    const std::string log =
        "192.0.2.10 - - [27/Dec/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 512\n"
        "Dec 27 10:00:01 gw kernel: DROP SRC=198.51.100.23 DST=203.0.113.1\n"
        "line without an address\n"
        "client [2001:db8::42]:443 closed\n";
    const Result r = run({"lookup", "--extract", "--json", "-i", test::data_path("iptoasn-combined.tsv")}, log);
    CHECK(r.code == 0);
    std::istringstream lines(r.out);
    std::string line;
    std::vector<std::string> got;
    while (std::getline(lines, line)) got.push_back(line);
    REQUIRE(got.size() == 3);
    CHECK(got[0].rfind("{\"ip\":\"192.0.2.10\",\"found\":true,\"asn\":64496", 0) == 0);
    CHECK(got[1].rfind("{\"ip\":\"198.51.100.23\",\"found\":true,\"asn\":64497", 0) == 0);
    CHECK(got[2].rfind("{\"ip\":\"2001:db8::42\",\"found\":true,\"asn\":64499", 0) == 0);
}

TEST_CASE("cli: asn listing") {
    const std::string src = test::data_path("iptoasn-combined.tsv");
    const Result r = run({"asn", "-i", src, "AS64496"});
    CHECK(r.code == 0);
    CHECK(r.out ==
          "192.0.2.0\t192.0.2.127\tUS\n"
          "203.0.113.64\t203.0.113.255\tUS\n"
          "2001:db8:1::\t2001:db8:1:ffff:ffff:ffff:ffff:ffff\tUS\n");

    const Result cidr = run({"asn", "--cidr", "-i", src, "64496"});
    CHECK(cidr.out ==
          "192.0.2.0/25\tUS\n"
          "203.0.113.64/26\tUS\n"
          "203.0.113.128/25\tUS\n"
          "2001:db8:1::/48\tUS\n");

    const Result json = run({"asn", "--json", "-i", src, "64498"});
    CHECK(json.out ==
          "{\"asn\":64498,\"as_name\":\"EXAMPLE-NET-C\",\"ranges\":[{\"range_start\":\"203.0.113.0\","
          "\"range_end\":\"203.0.113.63\",\"country\":\"JP\",\"cidrs\":[\"203.0.113.0/26\"]}]}\n");

    const Result missing = run({"asn", "-i", src, "64511"});
    CHECK(missing.code == 1);
    CHECK(missing.out.empty());
    CHECK(run({"asn", "-i", src, "ASX"}).code == 2);
    CHECK(run({"asn", "-i", src}).code == 2);
}

TEST_CASE("cli: per-country summary") {
    const std::string src = test::data_path("delegated-extended.txt");
    const Result r = run({"summary", "--header", "-i", src});
    CHECK(r.code == 0);
    CHECK(r.out ==
          "country\tipv4_ranges\tipv4_addresses\tipv6_ranges\tipv6_slash48s\tasns\n"
          "NL\t1\t256\t1\t65536\t0\n"
          "DE\t2\t224\t0\t0\t0\n");
    const Result json = run({"summary", "--json", "-i", src});
    CHECK(json.out.rfind("[{\"country\":\"NL\",\"ipv4_ranges\":1,\"ipv4_addresses\":256", 0) == 0);
}

TEST_CASE("cli: build reports overlaps and honours --fail-on-overlap") {
    test::TempDir dir;
    const std::string a = dir.file("a.csv");
    test::write_file(a, "192.0.2.0/24,64496,US,OUTER\n192.0.2.128/25,64497,DE,INNER\n");
    const std::string db = dir.file("db.bin");
    const Result ok = run({"build", "-o", db, a});
    CHECK(ok.code == 0);
    CHECK(ok.err.find("resolved 1 overlap(s)") != std::string::npos);
    CHECK(run({"lookup", "-d", db, "192.0.2.200"}).out.find("\t64497\t") != std::string::npos);

    const Result strict = run({"build", "--fail-on-overlap", "-o", dir.file("x.bin"), a});
    CHECK(strict.code == 2);
    CHECK(strict.err.find("overlapping") != std::string::npos);
}

TEST_CASE("cli: malformed input warnings and strict mode") {
    test::TempDir dir;
    const std::string bad = dir.file("bad.csv");
    test::write_file(bad, "192.0.2.0/24,64496\n192.0.2.0/99,64496\n");
    const Result lenient = run({"lookup", "-i", bad, "192.0.2.1"});
    CHECK(lenient.code == 0);
    CHECK(lenient.err.find("skipped 1 malformed line(s); first at line 2: invalid CIDR") != std::string::npos);
    const Result strict = run({"build", "--strict", "-o", dir.file("db.bin"), bad});
    CHECK(strict.code == 2);
    CHECK(strict.err.find("line 2: invalid CIDR") != std::string::npos);
}

TEST_CASE("cli: corrupt database is reported") {
    test::TempDir dir;
    const std::string path = dir.file("junk.bin");
    test::write_file(path, std::string(100, 'x'));
    const Result r = run({"lookup", "-d", path, "192.0.2.1"});
    CHECK(r.code == 2);
    CHECK(r.err.find("bad magic") != std::string::npos);
}

TEST_CASE("json_string escapes and repairs text") {
    using ip2asn::cli::json_string;
    CHECK(json_string("plain") == "\"plain\"");
    CHECK(json_string("a\"b\\c") == "\"a\\\"b\\\\c\"");
    CHECK(json_string("tab\tnl\n") == "\"tab\\tnl\\n\"");
    CHECK(json_string(std::string("\x01", 1)) == "\"\\u0001\"");
    CHECK(json_string("caf\xC3\xA9") == "\"caf\xC3\xA9\"");
    CHECK(json_string("bad\xFF") == "\"bad\xEF\xBF\xBD\"");
    CHECK(json_string("\xC3") == "\"\xEF\xBF\xBD\"");
    CHECK(json_string("\xED\xA0\x80") == "\"\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD\"");  // surrogate
}
