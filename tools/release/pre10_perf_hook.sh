#!/usr/bin/env bash
# New hook only: never alters the existing smoke or production files.
set -euo pipefail
exec python3 "$(dirname "${BASH_SOURCE[0]}")/pre10_perf_hook.py" "$@"
