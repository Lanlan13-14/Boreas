<p align="center">
  <img src="docs/assets/boreas-logo.svg" alt="Boreas Logo" width="88" height="88">
</p>

<h1 align="center">Boreas</h1>

<p align="center">
  <a href="README.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.en.md">English</a>
</p>

Boreas connects two Linux hosts through an encrypted tunnel and gives them private IP addresses. Once connected, you can reach SSH, a web dashboard, or another service on the peer through its tunnel IP instead of exposing that service separately to the internet.

```text
Your computer / server (Edge)                    Public server (Core)
10.20.1.2 ───── encrypted tunnel ─────> public IP:8443 ───── 10.20.1.1
```

**New to Boreas? Start with [Connect two Linux hosts](docs/deployment/README.en.md).** The guide uses `v0.1.0-pre.9` and goes from downloading the program to a successful two-way `ping`.

## What you need

- Two **x86-64 Linux** hosts with `sudo` or root access;
- A Core with a public IP reachable by the Edge and one allowed TCP port (`8443` in the example);
- `/dev/net/tun` and correct system time on both hosts;
- **systemd** for the installation path; no domain purchase or Rust compilation required.

If you only want two hosts to communicate, that guide is enough. Multiple Cores, private DNS, and signed offline releases are optional, not prerequisites.

## After it is connected

```sh
# Reach the Core's SSH from the Edge; adjust the user and port as needed
ssh root@10.20.1.1

# Test the Edge from the Core
ping 10.20.1.2
```

By default, only the two hosts' tunnel IPs are connected. Boreas **does not take over your internet traffic**, replace the default route, or change system DNS. The Core's public tunnel port must still be reachable. Your application can listen only on the tunnel IP.

## Two transport choices

| Mode | When to use it | What it needs |
| --- | --- | --- |
| `wss` (default) | First deployment, or when using a CDN/reverse proxy that supports WebSocket | A TLS certificate on the Core; `outer-ca.pem` on the Edge for a private CA |
| `direct` | Direct TCP without an outer TLS/WebSocket layer | An allowed Core TCP port; CDN cannot be used |

Both modes use Boreas's own authentication and encryption. **It is not WireGuard, does not interoperate with WireGuard clients, and has not had an independent security audit.** This is a development preview. Test on rebuildable hosts while keeping out-of-band console access.

## Measured performance (`v0.1.0-pre.9`)

Below are real-world numbers measured on 2026-11-29 across two fresh **1 vCPU** Linode instances running `v0.1.0-pre.9` (`99e23b1`):

- **Testbed**: Core in Tokyo, Edge in Singapore; AMD EPYC 7713 (1 vCPU / 967 MiB RAM), Debian 13 (kernel `6.12.118+deb13-amd64`), MTU `1360`, `pq768` + `e2e-required`, with BBR + `fq` and 32 MiB TCP buffer tuning.
- **Method**: 4-packet `ping` in each direction; single-stream 5-second `iperf3` per direction (throughput below is receiver-side); CPU is average single-core utilization across the bidirectional test window.

| Path | Mean RTT (Core→Edge / Edge→Core) | Edge → Core throughput | Core → Edge throughput | Avg Boreas CPU (Core / Edge) |
| --- | --- | ---: | ---: | ---: |
| Public internet baseline (no tunnel) | 67.0 / 66.6 ms | 1060.8 Mbps | 1081.4 Mbps | — |
| **Direct WSS (`wss`)** | 67.8 / 67.8 ms | **178.3 Mbps** | **143.4 Mbps** | 21.8% / 38.1% |
| **Cloudflare CDN/WSS (`wss`)** | 77.9 / 78.5 ms | **296.9 Mbps** | **309.3 Mbps** | 27.8% / 68.0% |
| **Direct TCP (`direct`)** | 68.2 / 67.9 ms | **518.8 Mbps** | **486.0 Mbps** | 37.7% / 57.8% |

**What these numbers mean:**

- **Minimal latency overhead**: Direct WSS and `direct` add only ~1 ms over the public path; routing through Cloudflare CDN adds ~`11–12 ms` of relay RTT.
- **Most balanced throughput in `direct` mode**: `direct` (TCP without an outer TLS/WebSocket layer) reaches `518.8 / 486.0 Mbps` on one vCPU (about 45%–49% of the public baseline). The CDN/WSS path also sustains ~`297–309 Mbps` in both directions.
- **Idle CDN/WSS disconnects fixed**: `pre9` adds `--ws-keepalive-seconds` (default `BOREAS_WS_KEEPALIVE_SECONDS=125`). After an idle window of **175 seconds** on CDN/WSS (past the previous ~127 s proxy idle cutoff), both ends still reported `daemon_connected=true` with no `UnexpectedEof` in the logs, and bidirectional `ping` remained healthy.
- **Bottlenecks and caveats**: Encryption plus userspace TUN forwarding is CPU-bound; on one vCPU the Boreas process peaks near saturation under high throughput. In this 5-second window, direct WSS was slower than both `direct` and CDN/WSS, with a brief system-CPU spike on the Core (consistent with GSO path differences). Results depend on CPU speed, core count, network paths, CDN routing, and stream concurrency, and are not a bandwidth guarantee.

## Everyday commands

```sh
# Query actual runtime status; systemd saying active is not enough
sudo boreas ctl status --socket /opt/boreas/state/control.sock

# Read the logs
sudo journalctl -u boreas.service -n 100 --no-pager

# Restart / stop
sudo systemctl restart boreas.service
sudo systemctl stop boreas.service
```

`boreas doctor` lists features in the binary. `boreas config-check <file>` checks configuration syntax. Neither proves that the peer is connected; use the runtime status and a two-way `ping` for that.

## Read next

- [First deployment: connect two Linux hosts](docs/deployment/README.en.md)
- [Installer and `boreas.env` reference](docs/deployment/ONE_CLICK.en.md)
- [Multiple-Core topology](docs/deployment/linux-core-mesh-topology.en.md)
- [Configuration reference](docs/config/README.md)
- [Offline signed releases and an unprivileged service](docs/deployment/VERIFIED-SERVICE.md)

License: [GPL-3.0-only](LICENSE).
