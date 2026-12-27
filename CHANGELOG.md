# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-28

### Added

- C++17 library (`ip2asn::ip2asn`) and `ip2asn` command line tool.
- Own IPv4/IPv6 parser (compressed IPv6, embedded IPv4, RFC 5952 output),
  CIDR parsing and range-to-CIDR conversion; no `inet_pton` dependency.
- Loaders for iptoasn.com TSV files (ASN and country variants, `-u32` bounds),
  `cidr,asn[,country[,name]]` CSV, and RIR delegated / delegated-extended
  statistics files, with format auto-detection.
- Optional gzip input through zlib (`IP2ASN_WITH_ZLIB`).
- Sorted IPv4 and 128-bit IPv6 range tables with binary search; overlap
  detection with "most specific wins" resolution or `--fail-on-overlap`.
- Versioned, checksummed, memory-mappable binary database (`build`, `info`).
- `lookup` with TSV or JSON Lines output, stdin batch mode and `--extract`
  for log lines; `asn` listing (ranges or CIDRs); per-country `summary`.
- CI on Linux (GCC, Clang, no-zlib, ASan+UBSan) and Windows (MSVC /W4 /WX),
  clang-tidy, gitleaks, and zig cross-compilation checks.
- Release workflow producing static binaries for linux amd64/arm64,
  darwin amd64/arm64 and windows amd64, a source tarball and SHA256SUMS.

[Unreleased]: https://github.com/thanhan92f1/ip2asn-lookup/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/ip2asn-lookup/releases/tag/v0.1.0
