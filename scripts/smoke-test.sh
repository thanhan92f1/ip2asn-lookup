#!/usr/bin/env bash
# End-to-end check of a built ip2asn binary against the synthetic fixtures.
# usage: scripts/smoke-test.sh <path-to-ip2asn>
set -euo pipefail

bin=${1:?path to ip2asn binary}
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

"$bin" version
gzip -c "$root/tests/data/iptoasn-combined.tsv" > "$tmp/combined.tsv.gz"

"$bin" build -o "$tmp/db.bin" "$tmp/combined.tsv.gz" "$root/tests/data/delegated-extended.txt"
"$bin" info -d "$tmp/db.bin"

out=$("$bin" lookup -d "$tmp/db.bin" 192.0.2.1 2001:db8::1)
echo "$out"
echo "$out" | grep -q $'^192.0.2.1\t64496\tUS\t'
echo "$out" | grep -q $'^2001:db8::1\t64499\tNL\t'

printf '203.0.113.9 - - [27/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200\n' \
  | "$bin" lookup -d "$tmp/db.bin" --extract --json | grep -q '"asn":64498'

"$bin" asn -d "$tmp/db.bin" --cidr AS64496 | grep -q '^203.0.113.128/25'
"$bin" summary -d "$tmp/db.bin" --header | head -n 3
echo "smoke test passed"
