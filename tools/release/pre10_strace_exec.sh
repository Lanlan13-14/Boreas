#!/bin/sh
set -eu
if [ "${1-}" = daemon ]; then
  exec strace -f -c -o "${BOREAS_PROFILE_OUT:?}/strace.$$.txt" "${BOREAS_PROFILE_BINARY:?}" "$@"
fi
exec "${BOREAS_PROFILE_BINARY:?}" "$@"
