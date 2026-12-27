# Contributing

Thanks for your interest in improving ip2asn-lookup.

## Development setup

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug -DIP2ASN_WERROR=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

Useful variants:

- `-DIP2ASN_SANITIZE=ON` builds with AddressSanitizer and UBSan (GCC/Clang).
- `-DIP2ASN_WITH_ZLIB=OFF` checks the build without gzip support.
- `clang-tidy -p build src/*.cpp` runs the same lint as CI (configure with
  Clang so `compile_commands.json` matches).
- `scripts/zig-build.sh <target> <dir>` cross-compiles the CLI with zig, as
  the release workflow does.

## Guidelines

- Keep the library free of platform-specific networking APIs; parsing must
  behave identically on every OS.
- Every bug fix or feature needs a unit test in `tests/`. Parser changes
  should include malformed-input cases.
- Code must build warning-free with GCC, Clang (`-Wall -Wextra -Wpedantic`)
  and MSVC (`/W4`).
- Test fixtures must be synthetic and use documentation address space only
  (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) and
  documentation AS numbers (64496-64511, 65536-65551). Never commit real
  datasets.
- Changes to the binary format must bump `kFormatMinor` (compatible) or
  `kFormatMajor` (incompatible) and be noted in `CHANGELOG.md`.
- Add a line under `## [Unreleased]` in `CHANGELOG.md` for user-visible
  changes.

## Pull requests

Open a pull request against `main`. CI must be green (Linux, Windows,
clang-tidy, cross-compilation and gitleaks) before it can be merged.
