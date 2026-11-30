#!/usr/bin/env bash
# The only privileged deterministic test: a fresh network+mount namespace.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true ]] || { echo 'CI only' >&2; exit 2; }
cargo test --locked -p boreas-cli --features openssl-inner-tls --bin boreas \
  --no-run --message-format=json > evidence/test-build.jsonl
binary=$(python3 -c 'import json; print(next(x["executable"] for x in map(json.loads,open("evidence/test-build.jsonl")) if x.get("reason")=="compiler-artifact" and x.get("target",{}).get("name")=="boreas" and x.get("profile",{}).get("test") and x.get("executable")))')
sudo --preserve-env=GITHUB_ACTIONS unshare --net --mount --fork sh -c \
  'mount --make-rprivate / && mount -t sysfs sysfs /sys && exec "$@"' sh \
  "$binary" --exact daemon::linux_daemon::watchdog_tests::tun_fairness_real_default_ring_old_fails_new_passes \
  --ignored --nocapture 2>&1 | tee evidence/real-tun-old-new.log
