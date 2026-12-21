#!/bin/sh
set -eu
test "$1" = --config
exec docker run --rm --network host -v "$2:/etc/XrayR/config.yml:ro" ghcr.io/a8866051/xrayr-compat@sha256:a617ff1d81a695f63c707d486a789decc0a9926dcb82de1128b61eb4894a2c90
