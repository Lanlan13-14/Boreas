#!/usr/bin/env bash
# CI-only focused build. No local Rust invocation and no production edits.
set -euo pipefail
SCRIPTS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="${BOREAS_PERFGATE_SOURCE_ROOT:-$(realpath "$SCRIPTS/../..")}"
cd "$ROOT"
OUT="${1:?usage: pre10_perf_build.sh OUTPUT_DIR}"
mkdir -p "$OUT"
OUT="$(realpath "$OUT")"
# Read the canonical dependency review, never introduce a second source pin.
readarray -t PIN < <(python3 -c 'import json; r=json.load(open("tools/dependencies/openssl-review.json")); x=r.get("fixed_commit"); print(x["sha"] if x else ""); print(x["archive_sha256"] if x else r["configuration_review"]["release_sha256"]); print(x["version"] if x else r["version"])')
export OPENSSL_COMMIT="${PIN[0]}" OPENSSL_SHA256="${PIN[1]}"
export OPENSSL_VERSION="${PIN[2]}" OPENSSL_VERSION_TRIPLE="${PIN[2]%-dev}"
export OPENSSL_PRERELEASE=""
if [[ $OPENSSL_VERSION == *-dev ]]; then export OPENSSL_PRERELEASE=dev; fi
export OPENSSL_PREFIX="$OUT/openssl" OPENSSL_CONF="$OUT/openssl/ssl/openssl.cnf"
export OPENSSL_DIR="$OPENSSL_PREFIX" OPENSSL_STATIC=1 OPENSSL_NO_VENDOR=1
bash tools/dependencies/fetch-openssl.sh "$OUT/openssl-src"
pushd "$OUT/openssl-src"
./Configure linux-x86_64 no-quic no-cms no-siv no-shared no-tests \
  --prefix="$OPENSSL_PREFIX" --openssldir="$OPENSSL_PREFIX/ssl"
make -j"$(nproc)"
make install_sw
popd
mkdir -p "$OPENSSL_PREFIX/ssl"
printf '%s\n' 'openssl_conf = openssl_init' '[openssl_init]' 'providers = provider_sect' \
  '[provider_sect]' 'default = default_sect' '[default_sect]' 'activate = 1' > "$OPENSSL_CONF"
bash tools/dependencies/verify-openssl-build.sh "$OUT/openssl-src" "$OPENSSL_PREFIX" \
  "$OUT/openssl-runtime.txt" "$OUT/openssl-build.txt"
cargo metadata --locked --format-version 1 --no-deps > "$OUT/cargo-metadata.json"
cargo build --locked --release -p boreas-cli --features openssl-inner-tls
cp target/release/boreas "$OUT/boreas"
# Confirm the claimed snapshot is linked statically into the application too.
if readelf -d "$OUT/boreas" | rg 'Shared library: \[lib(ssl|crypto)\.so'; then
  echo 'ERROR: application links unreviewed dynamic libssl/libcrypto' >&2
  exit 1
fi
python3 "$SCRIPTS/pre10_perf_manifest.py" "$OUT"
