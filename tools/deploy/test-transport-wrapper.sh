#!/bin/sh
# Isolated wrapper tests with fake ip/stat/daemon; never touches real networking.
set -eu
HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
if [ -e /etc/boreas/boreas.env ] || [ -L /etc/boreas/boreas.env ]; then
  echo 'refusing: real boreas.env exists' >&2; exit 1
fi
T=$(mktemp -d "${TMPDIR:-/tmp}/boreas-transport-test.XXXXXXXX")
trap 'rm -rf "$T"' EXIT HUP INT TERM
P=$T/prefix
mkdir -p "$T/bin" "$P/releases/r/materials" "$P/state"
printf '%s\n' r > "$P/active"
: > "$P/releases/r/config.toml"
for f in policy.tbs policy.ed25519.sig policy.mldsa65.sig root.ed25519.der root.mldsa65.der; do
  : > "$P/state/r.$f"
done
# The temp path comes from mktemp, not external user input.
sed "s|@@PREFIX@@|$P|g" "$HERE/boreas-run" > "$T/run"
cat > "$T/bin/stat" <<'EOF'
#!/bin/sh
printf '%s\n' '0 600'
EOF
cat > "$T/bin/ip" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_IP_LOG"
if [ "$*" = 'link show btun0' ]; then
  if [ ! -e "$TEST_IP_SEEN" ]; then : > "$TEST_IP_SEEN"; exit 1; fi
  exit 0
fi
exit 0
EOF
cat > "$P/releases/r/boreas" <<'EOF'
#!/bin/sh
printf '%s\n' "$@" > "$TEST_DAEMON_LOG"
EOF
chmod 700 "$T/bin/stat" "$T/bin/ip" "$P/releases/r/boreas"
run() {
  rm -f "$T/seen" "$T/iplog" "$T/daemonlog"
  env -i PATH="$T/bin:$PATH" TEST_IP_SEEN="$T/seen" TEST_IP_LOG="$T/iplog" \
    TEST_DAEMON_LOG="$T/daemonlog" BOREAS_VIP=10.20.1.1 \
    BOREAS_PEER_VIP=10.20.1.2 "$@" sh "$T/run"
}
run BOREAS_ROLE=core BOREAS_LISTEN=0.0.0.0:8443
[ "$(rg -A1 -- "^--transport$" "$T/daemonlog")" = "$(printf '%s\n' --transport direct)" ]
run BOREAS_ROLE=core BOREAS_LISTEN=0.0.0.0:8443 BOREAS_TRANSPORT=direct
[ "$(rg -A1 -- "^--transport$" "$T/daemonlog")" = "$(printf '%s\n' --transport direct)" ]
run BOREAS_ROLE=edge BOREAS_CONNECT=192.0.2.1:8443 BOREAS_TLS_NAME=example.test BOREAS_WS_HOST=example.test:8443 BOREAS_TRANSPORT=cdn-wss
[ "$(rg -A1 -- "^--transport$" "$T/daemonlog")" = "$(printf '%s\n' --transport cdn-wss)" ]
run BOREAS_ROLE=edge BOREAS_CONNECT=192.0.2.1:8443 BOREAS_TRANSPORT=direct
[ "$(rg -A1 -- "^--transport$" "$T/daemonlog")" = "$(printf '%s\n' --transport direct)" ]
run BOREAS_ROLE=edge BOREAS_CONNECT=origin.example.test:8443 BOREAS_TRANSPORT=direct
[ "$(rg -A1 -- "^--connect$" "$T/daemonlog")" = "$(printf '%s\n' --connect origin.example.test:8443)" ]
run BOREAS_ROLE=edge BOREAS_CONNECT=origin.example.test:8443 BOREAS_TRANSPORT=cdn-wss BOREAS_TLS_NAME=origin.example.test BOREAS_WS_HOST=origin.example.test:8443
[ "$(rg -A1 -- "^--connect$" "$T/daemonlog")" = "$(printf '%s\n' --connect origin.example.test:8443)" ]
for value in '999.0.0.1:8443' '-bad.test:8443' 'bad-.test:8443' 'bad..test:8443' 'good.test:0' 'good.test:65536' 'good.test/path:8443'; do
  if run BOREAS_ROLE=edge BOREAS_CONNECT="$value" BOREAS_TRANSPORT=direct; then
    echo "invalid connect endpoint accepted: $value" >&2; exit 1
  fi
  [ ! -e "$T/daemonlog" ] && [ ! -e "$T/iplog" ]
done
run BOREAS_ROLE=edge BOREAS_CONNECT=origin.example.test:8443 BOREAS_TRANSPORT=direct BOREAS_TUN_TCPV4_GSO=1
rg -q -- '^--tun-tcpv4-gso$' "$T/daemonlog"
if run BOREAS_ROLE=edge BOREAS_CONNECT=origin.example.test:8443 BOREAS_TRANSPORT=direct BOREAS_TUN_TCPV4_GSO=yes; then
  echo 'invalid GSO flag accepted' >&2; exit 1
fi
[ ! -e "$T/daemonlog" ] && [ ! -e "$T/iplog" ]
if run BOREAS_ROLE=core BOREAS_LISTEN=0.0.0.0:8443 BOREAS_TRANSPORT=auto; then
  echo 'invalid mode accepted' >&2; exit 1
fi
[ ! -e "$T/daemonlog" ] && [ ! -e "$T/iplog" ]
run BOREAS_ROLE=core BOREAS_LISTEN=0.0.0.0:8443 BOREAS_WS_PATH='/custom/ws?x=1' BOREAS_WS_KEEPALIVE_SECONDS=30
[ "$(tail -n 4 "$T/daemonlog")" = "$(printf '%s\n' --ws-path '/custom/ws?x=1' --ws-keepalive-seconds 30)" ]
run BOREAS_ROLE=core BOREAS_LISTEN=0.0.0.0:8443 BOREAS_TRANSPORT=cdn-wss BOREAS_WSS_FALLBACK=1
[ "$(tail -n 1 "$T/daemonlog")" = '--wss-fallback' ]
for invalid in 'BOREAS_ROLE=core BOREAS_LISTEN=0.0.0.0:8443 BOREAS_TRANSPORT=direct BOREAS_WSS_FALLBACK=1' 'BOREAS_ROLE=edge BOREAS_CONNECT=192.0.2.1:8443 BOREAS_TRANSPORT=cdn-wss BOREAS_TLS_NAME=example.test BOREAS_WSS_FALLBACK=1' 'BOREAS_ROLE=core BOREAS_LISTEN=0.0.0.0:8443 BOREAS_TRANSPORT=cdn-wss BOREAS_WSS_FALLBACK=yes'; do
  if eval "run $invalid"; then
    echo 'invalid WSS fallback configuration accepted' >&2; exit 1
  fi
  [ ! -e "$T/daemonlog" ] && [ ! -e "$T/iplog" ]
done
for value in 0 86401 abc; do
  if run BOREAS_ROLE=core BOREAS_LISTEN=0.0.0.0:8443 BOREAS_WS_KEEPALIVE_SECONDS="$value"; then
    echo 'invalid interval accepted' >&2; exit 1
  fi
  [ ! -e "$T/daemonlog" ] && [ ! -e "$T/iplog" ]
done
for value in 'not/a/path' '/bad path' '/#fragment' '/back\slash'; do
  if run BOREAS_ROLE=core BOREAS_LISTEN=0.0.0.0:8443 BOREAS_WS_PATH="$value"; then
    echo 'invalid path accepted' >&2; exit 1
  fi
  [ ! -e "$T/daemonlog" ] && [ ! -e "$T/iplog" ]
done
if run BOREAS_ROLE=edge BOREAS_CONNECT=192.0.2.1:8443 BOREAS_TRANSPORT=cdn-wss; then
  echo 'CDN without TLS name accepted' >&2; exit 1
fi
if run BOREAS_ROLE=core BOREAS_LISTEN=0.0.0.0:8443 BOREAS_TRANSPORT=wss; then
  echo 'unclassified WSS accepted' >&2; exit 1
fi
printf '%s\n' 'wrapper transport routing tests passed (fake daemon and ip only)'
