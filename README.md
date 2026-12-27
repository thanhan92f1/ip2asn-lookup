# ip2asn-lookup

[![CI](https://github.com/thanhan92f1/ip2asn-lookup/actions/workflows/ci.yml/badge.svg)](https://github.com/thanhan92f1/ip2asn-lookup/actions/workflows/ci.yml)

Offline IP address to ASN, prefix, country and AS name lookup. It is a small
C++17 library with a command line tool, and it works from public datasets that
you download yourself.

ip2asn-lookup reads the data sources listed below and builds a compact, sorted
range table (one for IPv4, one for IPv6) that it searches with binary search.
You can query that table straight from the source files, or save it once as a
checksummed binary file. The binary file is memory-mapped and queried in place
without parsing, so a lookup starts in milliseconds even with a full table.

Use it to:

* tag web server, firewall or mail logs with the origin AS and country,
* check which networks an AS announces (`asn 64496`), as ranges or CIDRs,
* get a quick per-country breakdown of a dataset (`summary`),
* look up addresses without sending them to an online API.

## Features

* **Input formats**
  * [iptoasn.com](https://iptoasn.com/) TSV files (`ip2asn-v4.tsv`,
    `ip2asn-v6.tsv`, `ip2asn-combined.tsv`, the `-u32` variant and the
    `ip2country-*` files). Gzip input is read directly when zlib is available.
  * A simple CSV: `cidr,asn[,country[,name]]`. A header row and quoted fields
    are allowed, and the ASN may be written as `AS64496`.
  * RIR statistics exchange files (`delegated-*-extended-latest` and the older
    `delegated-*` files). These map ranges to country, registry and status.
    They have no ASN for IP rows.
* **Overlaps are detected.** By default, when ranges overlap, the most specific
  range wins for each address, so you can load an RIR file for countries and
  then an iptoasn file for ASNs on top of it. `--fail-on-overlap` makes the
  build fail instead.
* **Binary database** (`build -o db.bin`). It has a versioned header and an
  FNV-1a 64 checksum. The format is little-endian on every platform.
* **Its own IPv4/IPv6 parser.** It handles the compressed IPv6 forms, embedded
  IPv4 (`::ffff:192.0.2.1`) and RFC 5952 output. It does not use `inet_pton`,
  so Linux, macOS and Windows behave the same.
* **Batch mode.** It reads addresses from standard input, one per line. With
  `--extract` it takes the first IP address found on each log line. Output is
  TSV or JSON Lines.

## Install

Pre-built static binaries for Linux (amd64, arm64), macOS (amd64, arm64) and
Windows (amd64) are attached to each
[release](https://github.com/thanhan92f1/ip2asn-lookup/releases), together
with `SHA256SUMS`. The release binaries include gzip support.

To build from source you need CMake 3.16 or newer and a C++17 compiler (GCC 9+,
Clang 10+ or MSVC 2019+). zlib is optional.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build          # unit tests (doctest is fetched by CMake)
cmake --install build           # installs bin/ip2asn, the library and headers
```

CMake options:

| Option | Default | Meaning |
|---|---|---|
| `IP2ASN_WITH_ZLIB` | `ON` | Use zlib for `.gz` input if it is found |
| `IP2ASN_BUILD_TESTS` | `ON` when top-level | Build the doctest test suite |
| `IP2ASN_BUILD_CLI` | `ON` | Build the `ip2asn` executable |
| `IP2ASN_WERROR` | `OFF` | Treat warnings as errors |
| `IP2ASN_SANITIZE` | `OFF` | ASan + UBSan (GCC/Clang) |

## Usage

All examples use documentation addresses (RFC 5737, RFC 3849) and
documentation AS numbers (RFC 5398).

### Build a database

```sh
curl -LO https://iptoasn.com/data/ip2asn-combined.tsv.gz
ip2asn build -o asn.db ip2asn-combined.tsv.gz
# built asn.db: 512345 IPv4 and 98765 IPv6 ranges from 611110 input ranges
```

You can pass several inputs and mix formats. `-f` forces a format (`tsv`,
`csv`, `rir`). Without it, the format is detected from the first data line.

```sh
ip2asn build -o all.db delegated-ripencc-extended-latest ip2asn-combined.tsv.gz
```

### Look up addresses

```sh
$ ip2asn lookup -d asn.db 192.0.2.1 2001:db8::1 198.51.100.77
192.0.2.1	64496	US	192.0.2.0	192.0.2.127	-	-	EXAMPLE-NET-A Example Networks
2001:db8::1	64499	NL	2001:db8::	2001:db8:0:ffff:ffff:ffff:ffff:ffff	-	-	EXAMPLE-V6-A
198.51.100.77	-	-	-	-	-	-	-
```

The columns are `ip asn country range_start range_end registry status as_name`.
`--header` prints them as a first line. A `-` means the value is not known.
An address that is not in any range gets `-` in every column.

```sh
$ ip2asn lookup -d asn.db --json 192.0.2.1
{"ip":"192.0.2.1","found":true,"asn":64496,"country":"US","range_start":"192.0.2.0","range_end":"192.0.2.127","registry":"","status":"","as_name":"EXAMPLE-NET-A Example Networks"}
```

You can also query the source files directly, without building a database.
This is handy for one-off checks:

```sh
ip2asn lookup -i ip2asn-v4.tsv.gz 203.0.113.9
```

### Batch mode and logs

```sh
# one address per line ('#' comments and blank lines are skipped)
ip2asn lookup -d asn.db < addresses.txt

# first IP address on each log line; lines without one are skipped
tail -f /var/log/nginx/access.log | ip2asn lookup -d asn.db --extract --json
```

`--extract` understands `192.0.2.1:8080`, `[2001:db8::5]:443`,
`SRC=198.51.100.23` and an address followed by `.` or `:`.

### Ranges of an AS

```sh
$ ip2asn asn -d asn.db AS64496
192.0.2.0	192.0.2.127	US
203.0.113.64	203.0.113.255	US
2001:db8:1::	2001:db8:1:ffff:ffff:ffff:ffff:ffff	US

$ ip2asn asn -d asn.db --cidr 64496
192.0.2.0/25	US
203.0.113.64/26	US
203.0.113.128/25	US
2001:db8:1::/48	US
```

### Per-country summary

```sh
$ ip2asn summary -d all.db --header
country	ipv4_ranges	ipv4_addresses	ipv6_ranges	ipv6_slash48s	asns
NL	1	256	1	65536	0
DE	2	224	0	0	0
```

`ipv6_slash48s` counts the /48 blocks a country's ranges touch.

### Inspect a database

```sh
$ ip2asn info -d asn.db
format:        1.0
file size:     21474904 bytes
ipv4 ranges:   512345
ipv6 ranges:   98765
string pool:   2310044 bytes
checksum:      3f9c0a1b2c3d4e5f (verified)
```

When you open a database, the tool checks the checksum, the ordering and every
string reference. `--no-verify` skips this check to start faster on very large
files. Header and section sizes are still checked, and string reads are always
bounds-checked.

### Exit codes

`0` success. `1` some input was not a valid IP address, or `asn` found no
ranges. `2` usage, I/O or format error.

## Library

```cpp
#include <ip2asn/binary.hpp>
#include <ip2asn/loaders.hpp>

ip2asn::Builder builder;
ip2asn::load_file("ip2asn-combined.tsv.gz", ip2asn::InputFormat::Auto, builder);
ip2asn::Database db = builder.build();
ip2asn::write_database(db, "asn.db");

auto mapped = ip2asn::BinaryDatabase::open("asn.db");
if (auto m = mapped.lookup(*ip2asn::parse_ip("192.0.2.1"))) {
    // m->asn, m->country, m->name, m->first, m->last
}
```

Link against the `ip2asn::ip2asn` CMake target. `Database` (in memory) and
`BinaryDatabase` (memory-mapped) implement the same `RangeSource` query
interface.

## Data sources and licences

This repository does not include any real dataset, only small synthetic test
fixtures. You download the data yourself and are responsible for following its
terms. Check each source's current terms before you redistribute data or a
database built from it.

* **iptoasn.com.** The site says its data is "Licensed under Public Domain
  (PDDL v1.0)" (Open Data Commons Public Domain Dedication and License). The
  PDDL does not require attribution, but crediting the project is good
  practice. The data is regenerated often (the site says hourly). Downloads:
  `https://iptoasn.com/data/ip2asn-combined.tsv.gz` and the related files
  listed on the site.
* **RIR delegated statistics.** These are published by AFRINIC, APNIC, ARIN,
  LACNIC and RIPE NCC, usually as `delegated-<rir>-extended-latest` on each
  RIR's FTP or HTTPS statistics server (for example
  `https://ftp.ripe.net/pub/stats/ripencc/`). Each registry sets its own terms
  of use, so read them on the registry's site. The country in these files is
  the country of the organisation that holds the resource. It is not where the
  addresses are used.
* **CIDR CSV.** This is for your own data, or for any dataset you are allowed
  to use in this form. Its licence is whatever applies to that dataset.

## Limitations

* **Data freshness.** Results are only as current as the files you loaded.
  Routing changes daily. Rebuild the database regularly, for example from a
  cron job.
* **Not geolocation.** The country is the one in the dataset: the registry
  record for RIR files, and the AS's registration country for iptoasn. It does
  not tell you where a user or server is physically located.
* **iptoasn ranges reflect announcements seen by its collectors.** Ranges
  marked "Not routed" (ASN 0) are dropped by default. `--keep-unrouted` keeps
  them.
* **One record per address.** Records from different inputs are not merged.
  For each address only the most specific range is kept, so a country from an
  RIR file is not added to an ASN range from another file.
* RIR rows with status `available` or `reserved` are skipped unless you pass
  `--include-unallocated`.
* The binary format is versioned. Version 1 files can be read by every 0.x
  release. A future incompatible format will change the major version and be
  rejected with a clear error.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues as described in
[SECURITY.md](SECURITY.md).

## Licence

MIT. See [LICENSE](LICENSE).
