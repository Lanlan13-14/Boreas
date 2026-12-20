# WSS mode: two-host deployment

This tutorial configures a WebSocket Secure transport between one Core and one Edge. It covers DNS, TLS certificate material, both v4 configuration files, startup, verification and the optional browser page. Replace every `<...>` placeholder with values issued for your network.

## 1. DNS and TLS certificate

Point `vpn.example.com` at the Core's public IP with an A/AAAA record, or make it a CNAME alias to a DNS name that resolves to the Core. CNAME is configured at your DNS provider; Boreas has no CNAME field. The Edge uses the system resolver for A/AAAA lookup, then races up to 16 de-duplicated addresses in batches of four TCP connections; it selects the fastest successful TCP handshake (not lowest full TLS/HTTP latency) and does not retry another IP if TLS or WebSocket upgrade on the winner later fails. TLS checks the original hostname in the certificate SAN (an IP literal requires an IP SAN). Allow TCP 443 through the host firewall and cloud security group:

```sh
sudo install -d -m 0700 /etc/boreas/tls
sudo install -m 0644 fullchain.pem /etc/boreas/tls/fullchain.pem
sudo install -m 0600 privkey.pem /etc/boreas/tls/privkey.pem
```

The v4 TOML fields contain PEM content, not filenames. Read the files into your deployment secret/configuration mechanism; keep the private key readable only by the service account. Certificate renewal must reload/restart Core to replace the in-memory certificate. Certbot is one way to issue and renew it:

```sh
sudo certbot certonly --standalone -d vpn.example.com --agree-tos -m ops@example.com --non-interactive
```

This writes the certificate under `/etc/letsencrypt/live/vpn.example.com/`. If Boreas already uses TCP/80, use DNS-01 or an HTTP-01 webroot method rather than stopping the listener. Reload or restart Core after renewal so it reads the updated certificate.

## 2. Core listener

Configure the listener's public URL and local bind address separately. `address` is where Boreas listens; `advertise` is the URL the Edge can reach:

```toml
[[listen]]
transport = "wss"
address = "0.0.0.0:443"
advertise = "wss://vpn.example.com/tunnel"
fallback-page = true
certificate-chain = "<PEM full chain>"
private-key = "<PEM private key>"
```

Use the same `/tunnel` path in the Edge URL as in `advertise` — the path is decided by `advertise`/`endpoint` only. `random-path` is a known bool key on WSS listeners only: `false` is accepted, `true` is refused (`E_FEATURE_PENDING` — no random-path runtime); on Direct either boolean is refused (`E_LISTENER_FIELD_SCOPE`). The browser page is an ordinary HTTP GET/HEAD without an Upgrade header (any valid target, commonly `/`); the tunnel uses a WebSocket upgrade at `/tunnel`. The page does not authenticate a tunnel session and does not alter TLS, HELLO identity checks or network authorization. Set `fallback-page = false` or omit it to reject ordinary page requests.

## 3. Edge endpoint

Use the exact hostname and path in the Core advertisement:

```toml
version = 4
instance = "edge-a"
endpoint = "wss://vpn.example.com/tunnel"
address = "10.20.1.20/32"

[credential]
private = "<edge-private-credential>"

[trust]
network = "<network-id>"
root-pin = "<64 lowercase hex network root fingerprint>"
policy = "<base64 signed policy>"
```

Include the remaining signed hop/identity/address material in the format defined by the [configuration contract](../config-v4-contract.en.md). The values above show connection-relevant fields, not a complete issued credential pack.

## 4. Validate and start

On each host:

```sh
boreas config check /etc/boreas/node.toml
boreas config show /etc/boreas/node.toml --redacted
```

On Core, inspect certificate dates and SAN, confirm DNS resolution and open TCP 443. Then start Core and Edge:

```sh
sudo boreas /etc/boreas/core.toml
sudo boreas /etc/boreas/edge.toml
```

TLS-only reachability check:

```sh
openssl s_client -connect vpn.example.com:443 -servername vpn.example.com </dev/null
```

Browser check: open `https://vpn.example.com/`; with `fallback-page = true`, the built-in page should be returned. This proves TLS and the HTTP page response only. Check the Edge service log for the WebSocket upgrade, authenticated HELLO and session readiness, then test an overlay IP allowed by signed route policy.

## 5. Troubleshooting

- **DNS points to the wrong host:** compare `getent ahosts vpn.example.com` on the Edge with the Core's public IP.
- **Connection refused/timeout:** verify Core listen address, TCP 443 firewall/NAT and cloud rules.
- **Certificate name or chain error:** check SAN, full chain, validity dates and that the URL uses the certificate hostname.
- **TLS succeeds but WebSocket fails:** compare `advertise` and `endpoint` byte-for-byte; ensure no proxy rewrites or strips the upgrade headers. `random-path` cannot help here (WSS `false` only; `true` is refused).
- **Browser page works but Edge stays offline:** page GET is independent of tunnel authorization. Check signed node credentials, policy, address permit, HELLO identity and service logs.
- **Malformed configuration:** run `boreas config check` on each node and fix the reported key path before restarting.
