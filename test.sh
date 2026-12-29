#!/bin/sh
# All tests, then both checkers on a clean, a tampered and twelve forged records.
set -e
cd "$(dirname "$0")"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/forged"
(cd core && DDV_DUMP="$tmp/forged" cargo test --release)
bin/ddv run --out "$tmp/clean.json" >/dev/null
bin/ddv run --bad-app 1 --out "$tmp/bad.json" >/dev/null
for f in clean bad; do
  bin/ddv verify "$tmp/$f.json" | grep -E '^(ok|FAIL|-)' >"$tmp/rust"
  bin/ddcheck "$tmp/$f.json" | grep -E '^(ok|FAIL|-)' >"$tmp/go"
  cmp "$tmp/rust" "$tmp/go" && echo "$f: the Rust and Go checkers agree"
done
for f in "$tmp"/forged/*.json; do
  if bin/ddcheck "$f" >"$tmp/go"; then echo "$(basename "$f"): the Go checker missed it"; exit 1; fi
done
echo "The Go checker also rejects all $(ls "$tmp/forged" | wc -l | tr -d ' ') forged records"
