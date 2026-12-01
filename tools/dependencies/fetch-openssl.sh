#!/usr/bin/env bash
# Fetch either an exact reviewed development commit or an official release.
# Both archive digest and VERSION.dat must match the caller's explicit pin.
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "usage: $0 DESTINATION" >&2
    exit 2
fi
destination=$1

: "${OPENSSL_SHA256:?OPENSSL_SHA256 must be the exact archive digest}"
: "${OPENSSL_VERSION_TRIPLE:?OPENSSL_VERSION_TRIPLE must be MAJOR.MINOR.PATCH}"
: "${OPENSSL_PRERELEASE?OPENSSL_PRERELEASE must be set (empty for release)}"

archive=openssl.tar.gz
if [[ -n ${OPENSSL_COMMIT:-} ]]; then
    [[ $OPENSSL_COMMIT =~ ^[0-9a-f]{40}$ ]] || exit 2
    url="https://github.com/openssl/openssl/archive/${OPENSSL_COMMIT}.tar.gz"
    expected_top="openssl-${OPENSSL_COMMIT}"
else
    : "${OPENSSL_VERSION:?OPENSSL_VERSION must name the official release}"
    [[ $OPENSSL_VERSION == "$OPENSSL_VERSION_TRIPLE" && -z $OPENSSL_PRERELEASE ]] || exit 2
    url="https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz"
    expected_top="openssl-${OPENSSL_VERSION}"
fi

curl --fail --location --retry 3 --max-time 180 "$url" -o "$archive"
echo "${OPENSSL_SHA256}  ${archive}" | sha256sum --check --strict

# Listing the whole archive through a pipe trips SIGPIPE once the first line is
# read, and pipefail turns that into a false failure. Read the listing fully.
tar -tzf "$archive" > "$archive.list"
top=$(head -n 1 "$archive.list" | cut -d/ -f1)
if [[ "$top" != "$expected_top" ]]; then
    echo "archive root is '${top}', expected ${expected_top}" >&2
    exit 1
fi

mkdir -p "$destination"
tar -xzf "$archive" --strip-components=1 -C "$destination"

# shellcheck disable=SC1091
source "${destination}/VERSION.dat"
if [[ "${MAJOR}.${MINOR}.${PATCH}" != "$OPENSSL_VERSION_TRIPLE" ]]; then
    echo "VERSION.dat is ${MAJOR}.${MINOR}.${PATCH}, expected ${OPENSSL_VERSION_TRIPLE}" >&2
    exit 1
fi
if [[ "${PRE_RELEASE_TAG}" != "$OPENSSL_PRERELEASE" ]]; then
    echo "VERSION.dat pre-release tag is '${PRE_RELEASE_TAG}', expected '${OPENSSL_PRERELEASE}'" >&2
    exit 1
fi

echo "Pinned OpenSSL ${OPENSSL_VERSION_TRIPLE}${OPENSSL_PRERELEASE:+-${OPENSSL_PRERELEASE}} from ${expected_top}"
