#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
root=$(pwd)
: "${XRAYR_COMPAT:?Set XRAYR_COMPAT to the extracted compat-source bundle directory containing compat and march}"
temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT
(cd "$XRAYR_COMPAT/compat"; CGO_ENABLED=0 go build -mod=readonly -o "$temp/client" "$root/interop/client.go")
cargo build --locked --release --example loopback
TEST_GET=1 TEST_LIMIT=0 "$temp/client" "$root/target/release/examples/loopback"
for limit in 0 1; do
 TEST_GET=0 TEST_LIMIT="$limit" "$temp/client" "$root/target/release/examples/loopback"
done
cargo build --locked --release
TEST_BINARY=1 TEST_GET=0 TEST_LIMIT=0 "$temp/client" "$root/target/release/xrayr-rs"
