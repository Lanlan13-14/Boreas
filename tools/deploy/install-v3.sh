#!/bin/sh
# Install the independently trusted framework, never an unsigned node candidate.
# Candidate admission/update uses stage-verified-release with independent pins.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
src=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
exec "$src/install-verified-unit.sh" --node-v3 "$@"
