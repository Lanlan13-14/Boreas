# Installer and `boreas.env` Reference

> **pre10 source contract:** Non-CDN connections use `direct` (the default), never outer TLS/WSS. The snippets below use Direct, so `BOREAS_TLS_NAME`, `BOREAS_WS_HOST`, `outer.pem`, `outer.key` and `outer-ca.pem` are not needed. Only an actual CDN ingress/origin leg may explicitly use `BOREAS_TRANSPORT=cdn-wss`, with a client TLS name and origin credentials. Bare `wss` is rejected. Older pre.9 binaries do not implement this new contract; use matching source/builds on both hosts.

[简体中文](ONE_CLICK.md) · [繁體中文](ONE_CLICK.zh-TW.md) · English

**For first-time setup, follow the [two-host guide](README.en.md) first.** This page explains what the installer script actually does when you want to adjust paths, upgrade, or troubleshoot.

## What "one-click install" actually does

`tools/deploy/one-click.sh` takes files you already downloaded, issued, and checked, then calls `install.sh` to:

- Verify SHA-256, static ELF linking, and CPU architecture;
- Check paths and permissions for config, node materials, signed network policy, and root pins;
- Install the binary, config, and materials under `/opt/boreas`;
- Optionally install the legacy root systemd template.

It **does not** download binaries, compile code, issue certificates, open firewall ports, or start the service. It is not a `curl | sh` installer and does not set up two hosts from a single command.

This page matches the source revision of the scripts. The main guide uses `v0.1.0-pre.9`; do not mix old `pre.3` commands. When you need signed release manifests, unprivileged execution, and readiness rollback, use the [offline dual-signed service](VERIFIED-SERVICE.md) instead, and do not mix both service types on one host.

## Input files

By default, place everything in a root-private `/root/boreas-stage`:

```text
/root/boreas-stage/
├── boreas                   # Static pq768 binary for this host's CPU architecture
├── node.toml                # Config for this host; Core and Edge differ
├── material/                # Issued node materials plus peer.signed
├── policy/                  # Exactly three files
│   ├── policy.tbs
│   ├── policy.ed25519.sig
│   └── policy.mldsa65.sig
└── pins/
    ├── root.ed25519.der
    └── root.mldsa65.der
```

Use `0700` for directories and `0600` for files. Do not place symlinks, subdirectories, backups, or `ca/` private keys inside. `pins/` holds independently provisioned network root public keys—never trust pins from an unverified bundle blindly.

`[paths]` in `node.toml` must use absolute paths. The installer rewrites `identity_key`, `roots`, and `state_dir` in the installed copy under `/opt/boreas` without modifying your source file. Validate edits beforehand:

```sh
boreas config-check /root/boreas-stage/node.toml
```

This checks syntax and required fields only; it does not prove certificates match, the peer is reachable, or traffic flows.

## Dry run and install

Run from the source directory of the **exact matching release**. Replace `NET_ID` and `RELEASE_ID`; `DIGEST` is computed from the local staged binary so the installer verifies what is staged.

```sh
STAGE=/root/boreas-stage
NET_ID=REPLACE_WITH_YOUR_32_HEX_NET_ID
DIGEST=$(sha256sum "$STAGE/boreas" | cut -d' ' -f1)
RELEASE_ID=pre9-first-install

install_boreas() {
  sudo sh tools/deploy/one-click.sh \
    --stage "$STAGE" --network-id "$NET_ID" --sha256 "$DIGEST" \
    --release "$RELEASE_ID" --service systemd --accept-legacy-service "$@"
}

install_boreas --dry-run
install_boreas --apply
```

- `--dry-run`: read-only checks; writes nothing and executes no candidate binary.
- `--apply`: installs files and runs the candidate binary for config and bundle checks, without starting the service.
- `--service systemd --accept-legacy-service`: explicitly selects the root development template. Evaluate the offline dual-signed path before production use.
- `--service none`: installs files only without creating a service; does not accept `--accept-legacy-service`.

Never reuse the same `RELEASE_ID` with modified inputs; pick a new ID instead. Switching `active` does not restart or replace a running process: review changes, restart the service, and re-verify connectivity.

Installed layout:

```text
/opt/boreas/
├── active                         # Current release ID
├── boreas-run                     # Wrapper that creates TUN, VIP, and /32 route
├── releases/<release-id>/
│   ├── boreas
│   ├── config.toml
│   └── materials/
└── state/
    ├── control.sock               # Created after daemon starts
    ├── status.state / policy.state
    └── <release-id>.*             # Policy inputs and root public key pins
```

`/usr/local/bin/boreas` points to the installed dispatcher entrypoint. `boreas-easy` is the console entrypoint, not a separate tunnel program.

## `boreas.env`: Separate file per host

The file path is `/etc/boreas/boreas.env`, owned by root with mode `0600`. Do not use quotes, inline comments, spaces, or CRLF line endings; it is parsed as strict `KEY=VALUE` lines, not a general shell script.

### Core

```ini
BOREAS_TRANSPORT=direct
BOREAS_ROLE=core
BOREAS_VIP=10.20.1.1
BOREAS_PEER_VIP=10.20.1.2
BOREAS_LISTEN=0.0.0.0:8443
BOREAS_TUN_NAME=btun0
BOREAS_MTU=1360
```

### Edge

```ini
BOREAS_TRANSPORT=direct
BOREAS_ROLE=edge
BOREAS_VIP=10.20.1.2
BOREAS_PEER_VIP=10.20.1.1
BOREAS_CONNECT=203.0.113.10:8443
BOREAS_WS_HOST=boreas.internal:8443
BOREAS_TUN_NAME=btun0
BOREAS_MTU=1360
```

Replace `203.0.113.10` with Core's public IP. Never put a tunnel IP in `BOREAS_CONNECT`.

| Variable | Required on | Meaning |
| --- | --- | --- |
| `BOREAS_ROLE` | Both | `core` listens; `edge` dials |
| `BOREAS_TRANSPORT` | Both | `direct` (default) or explicit CDN `cdn-wss`; both sides must match |
| `BOREAS_VIP` | Both | Local tunnel IPv4 without `/32` |
| `BOREAS_PEER_VIP` | Both | Peer tunnel IPv4 without `/32` |
| `BOREAS_LISTEN` | Core | Numeric IPv4 and listen port |
| `BOREAS_CONNECT` | Edge | Core's real underlay IPv4 and port, not its tunnel IP |
| `BOREAS_TLS_NAME` | Edge, CDN only | DNS SAN matching Core's `outer.pem`; no port |
| `BOREAS_WS_HOST` | Edge | WebSocket HTTP Host; defaults to `BOREAS_TLS_NAME` |
| `BOREAS_WS_PATH` | Optional, both | WSS request target; default `/tunnel`; both ends must match exactly, including query string; proxy must preserve it |
| `BOREAS_WSS_FALLBACK` | Optional, Core CDN only | `0` (default) or `1`; serve immutable compiled-in HTML to non-tunnel `GET`/`HEAD`. Only `core` + `cdn-wss`; Edge/Direct use is rejected |
| `BOREAS_TUN_NAME` | Optional | Defaults to `btun0`; do not pre-create the interface |
| `BOREAS_MTU` | Optional | Defaults to `1360`; wrapper accepts `1280..1400` |

`cdn-wss` requires `outer.pem` and matching `outer.key` in Core's `material/`. Edge uses `outer-ca.pem` for a private CA, or OpenSSL system trust roots for a public CA. `direct` omits outer TLS/WebSocket while keeping Boreas authentication and encryption, and cannot pass through a CDN.

Both `daemon serve` and `daemon connect` accept `--ws-path`. The idle WS Ping interval is the built-in default; the former public `--ws-keepalive-seconds` flag and `BOREAS_WS_KEEPALIVE_SECONDS` variable are removed, with no alias or shell fallback. Set the same path on both ends:

```ini
BOREAS_WS_PATH=/my-service/ws
```

Core now matches the complete request target exactly. A path is not a credential. Ping/Pong maintains only the outer transport and does not bypass certificate, identity, signed-status, policy-expiry or revocation checks. The legacy daemon cannot shorten the built-in default interval; relax the proxy idle timeout upstream when it is close to or below that default. The default cannot guarantee every CDN timeout.

To serve ordinary browsers on the same WSS endpoint, set `BOREAS_WSS_FALLBACK=1` only on the Core. No Nginx, extra listener/certificate, or external HTML file is required; the daemon equivalent is `--wss-fallback`. A valid `/tunnel` Upgrade still enters the original authenticated tunnel and can never fall back to a page. Ordinary `GET`/`HEAD` receives one static response within the existing absolute handshake deadline and admission budget, then closes without a hop/E2E or authenticated session.

The page has no external resources, backend API, dynamic files, request-body handling, or reverse proxy. No per-request disk reads, response assembly, or compression occur. Only `GET`/`HEAD` and strict identity negotiation are supported, with one immutable identity write. HTTP/2, conditional requests, Brotli/gzip and general proxying are deliberately not implemented; clients refusing identity receive `406`. Responses have strict CSP, `nosniff`, and framing denial. The CDN must pass both WebSocket Upgrade and ordinary HTTPS requests. This page does not replace firewall/rate limits or guarantee resistance to active fingerprinting.

Unauthenticated TLS, WS and hop handshake rejection drops only that socket. The single-lane Core has four ingress task slots and a budget of eight simultaneous deadline-limited handshakes, rate-limits rejection logs and retains resource admission. Excess TLS/new-connection floods need upstream CDN/firewall shedding. Local failures and authenticated protocol/authority errors remain fail-closed. This is not unlimited flood protection.

If a static OpenSSL build cannot locate system CA roots on a host where `/etc/ssl/certs/ca-certificates.crt` exists, add:

```ini
SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
```

This does not disable certificate checks, and that path varies by distribution.

## Start and confirm

Core first, then Edge:

```sh
sudo systemctl daemon-reload
sudo systemctl start boreas.service
sudo journalctl -u boreas.service -n 100 --no-pager
```

Query live daemon status on both hosts:

```sh
sudo boreas ctl status --socket /opt/boreas/state/control.sock
```

`systemctl` showing `active` only means the process has not exited. Verify `"daemon_connected":true`, `"status_fresh":true`, and two-way `ping`. See the [verification steps](README.en.md#verify-and-maintain).

Enable start-on-boot only after everything passes:

```sh
sudo systemctl enable boreas.service
```

The wrapper manages only the `btun0` interface, local `/32` VIP, and peer `/32` route it adds. If any of those already exist, it refuses to start rather than replacing them. It does not change default routes, firewalls, system DNS, or global IPv6.

## Common errors

| Error / symptom | What to do |
| --- | --- |
| `binary architecture ... does not match` | Use a build matching the host CPU. The main two-host pq768 release guide targets x86-64, not ARM64 |
| `SHA-256 mismatch` | Re-stage and independently check the binary source; never bypass checksums |
| Path, owner, or permission rejected | Use root-private directories, remove symlinks and extra files; never run `chmod 0777` |
| `--network-id does not match` | Config `[node].net_id` and `--network-id` must be the same 32-hex ID |
| `WSS requires both outer.pem and outer.key` | Provide Core's WSS cert and key, or switch both hosts explicitly to `direct` |
| `BOREAS_TLS_NAME` / SAN error | Use only the DNS hostname on the cert, without `https://`, port, or path |
| Exit code `78` | Wrapper rejected unsafe or pre-existing config/network state; inspect logs and fix conflicts instead of restarting in a loop |
| `active` switched but service failed | Install success is not runtime success; read `journalctl`, then check `ctl status` and connectivity |

## Stopping and upgrading

```sh
sudo systemctl stop boreas.service
sudo systemctl disable boreas.service   # when start-on-boot is no longer needed
```

On clean stop, the wrapper removes only the address and route it added. Do not treat `/opt/boreas/state` as cache or delete `status.state` / `policy.state` to bypass authorization or anti-rollback checks.

Back up before upgrading, install under a new `RELEASE_ID` with `--dry-run` then `--apply`, review, restart, and re-verify both hosts. See [Policy and State](POLICY-STATE.md) for full rollback rules.
