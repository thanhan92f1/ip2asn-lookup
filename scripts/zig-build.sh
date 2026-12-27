#!/usr/bin/env bash
# Cross-compiles a self-contained ip2asn binary with `zig c++`.
# zlib is built from a checksum-pinned source tarball and linked statically.
#
# usage: scripts/zig-build.sh <zig-target> <output-dir>
#   e.g. scripts/zig-build.sh x86_64-linux-musl dist/linux-amd64
set -euo pipefail

target=${1:?zig target, e.g. x86_64-linux-musl}
out=${2:?output directory}

ZLIB_VERSION=1.3.1
ZLIB_SHA256=9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23

root=$(cd "$(dirname "$0")/.." && pwd)
work=${ZIG_WORK_DIR:-$root/.zig-work}
mkdir -p "$work" "$out"

zsrc=$work/zlib-$ZLIB_VERSION
if [ ! -f "$zsrc/zlib.h" ]; then
  curl -fsSL -o "$work/zlib.tar.gz" \
    "https://github.com/madler/zlib/releases/download/v$ZLIB_VERSION/zlib-$ZLIB_VERSION.tar.gz"
  echo "$ZLIB_SHA256  $work/zlib.tar.gz" | sha256sum -c -
  tar -xzf "$work/zlib.tar.gz" -C "$work"
fi

zflags=(-O2 -w)
ext=""
case "$target" in
  *windows*) ext=".exe" ;;
  *) zflags+=(-DZ_HAVE_UNISTD_H) ;;
esac

objdir=$work/obj-$target
rm -rf "$objdir"
mkdir -p "$objdir"
for f in adler32 compress crc32 deflate gzclose gzlib gzread gzwrite infback inffast inflate inftrees trees uncompr zutil; do
  zig cc -target "$target" "${zflags[@]}" -c "$zsrc/$f.c" -o "$objdir/$f.o"
done

zig c++ -target "$target" -std=c++17 -O2 -DNDEBUG -DIP2ASN_HAVE_ZLIB=1 \
  -I"$root/include" -I"$root/src" -I"$zsrc" \
  "$root"/src/ip.cpp "$root"/src/database.cpp "$root"/src/loaders.cpp "$root"/src/binary.cpp \
  "$root"/src/cli.cpp "$root"/src/main.cpp \
  "$objdir"/*.o -o "$out/ip2asn$ext"

echo "built $out/ip2asn$ext for $target"
