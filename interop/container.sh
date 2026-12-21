#!/bin/sh
set -eu
test "$1" = --config
exec docker run --rm --network host -v "$2:/etc/XrayR/config.yml:ro" rust-node-test
