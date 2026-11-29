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

**New to Boreas? Start with [Connect two Linux hosts](docs/deployment/README.en.md).** The guide uses `v0.1.0-pre.8` and goes from downloading the program to a successful two-way `ping`.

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

## Measured performance (`v0.1.0-pre.8`)

Below are real-world numbers measured on 2026-11-28 across two **1 vCPU** Linode instances running `v0.1.0-pre.8` (`e3404e4`):

- **Testbed**: Core in Tokyo, Edge in Singapore; AMD EPYC 7713 (1 vCPU / 967 MiB RAM), Debian 13 (kernel 6.12), MTU `1360`, `pq768` + `e2e-required`, with BBR + `fq` and 32 MiB TCP buffer tuning.
- **Method**: 4-packet `ping` in each direction; single-stream 5-second `iperf3` per direction (throughput below is receiver-side); CPU is average single-core utilization across the bidirectional test window.

| Path | Mean RTT (Core→Edge / Edge→Core) | Edge → Core throughput | Core → Edge throughput | Avg Boreas CPU (Core / Edge) |
| --- | --- | ---: | ---: | ---: |
| Public internet baseline (no tunnel) | 67.9 / 67.8 ms | 1068.8 Mbps | 1086.1 Mbps | — |
| **Direct WSS (`wss`)** | 67.6 / 67.6 ms | **370.5 Mbps** | **424.2 Mbps** | 52.3% / 66.5% |
| **Cloudflare CDN/WSS (`wss`)** | 78.5 / 77.3 ms | **402.0 Mbps** | **405.9 Mbps** | 42.6% / 65.0% |
| **Direct TCP (`direct`)** | 67.1 / 67.3 ms | **515.1 Mbps** | **164.2 Mbps** | 49.9% / 38.0% |

**What these numbers mean:**

- **Minimal latency overhead**: Direct WSS and `direct` add virtually no latency over the public path; routing through Cloudflare CDN adds ~`9–11 ms` of relay RTT.
- **~400 Mbps on a 1 vCPU VM**: Even with `pq768` post-quantum end-to-end encryption and WSS enabled, a 1 vCPU node sustains `370–424 Mbps` directly and `402–406 Mbps` via Cloudflare CDN.
- **Bottlenecks and caveats**: Encryption plus userspace TUN forwarding is CPU-bound—at 400+ Mbps, the Boreas process averages `43%–67%` of a single vCPU (peaking near saturation). In this 5-second run, `direct` showed asymmetric `Core → Edge` throughput (`164.2 Mbps`, with 16,499 TCP retransmits). Results depend on CPU speed, core count, network paths, and stream concurrency, and are not a bandwidth guarantee.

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
