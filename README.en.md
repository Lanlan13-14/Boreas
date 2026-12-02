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
| `direct` (pre10 source default) | Non-CDN direct TCP | An allowed Core TCP port; never outer TLS/WebSocket |
| `cdn-wss` (explicit) | CDN ingress/origin endpoints only | Origin TLS credentials; Edge hostname verification and optional private roots |

The pre10 source rejects ambiguous legacy `wss`. The pre9 performance table below is historical: its non-CDN “direct WSS” mode is no longer an allowed pre10 deployment. Do not apply new-source arguments to an old binary. See the [WS redirect and endpoint identity contract](docs/engineering/ws-redirects.md).

Both modes use Boreas's own authentication and encryption. **It is not WireGuard, does not interoperate with WireGuard clients, and has not had an independent security audit.** This is a development preview. Test on rebuildable hosts while keeping out-of-band console access.

## Measured performance (`v0.1.0-pre.11`)

Below are real-world numbers measured on 2026-12-02 across two fresh **1 vCPU** Linode instances (Tokyo Core / Singapore Edge) running `v0.1.0-pre.11` (`12934ff`). Under the `pre10+` source contract, bare non-CDN `wss` is rejected, so `direct` and `cdn-wss` (proxied through Cloudflare to Core port 443) were each measured once with **TUN TCPv4 GSO off** and once with it **on**:

- **Method**: 4-packet `ping` in each direction; single-stream 5-second `iperf3` per direction, **one run per configuration per direction** (throughput below is receiver-side); CPU is average single-core utilization across the bidirectional test window.
- **GSO**: `boreas daemon serve/connect --tun-tcpv4-gso` makes the TUN use `vnet_hdr` + TSO4 to cut TUN read syscalls. It is **off by default**, must be enabled on both ends, and needs a newly created real Linux TUN. In the table, `GSO off` is the default behavior and `GSO on` is explicit opt-in. **The official `boreas-run` service wrapper does not currently expose this switch**; for this test a one-line argument pass-through was temporarily added to `boreas-run` on both ends and restored afterward.

| Path | GSO | Mean RTT (Core→Edge / Edge→Core) | Edge → Core throughput | Core → Edge throughput | Avg Boreas CPU (Core / Edge) |
| --- | --- | --- | ---: | ---: | ---: |
| Public internet baseline (no tunnel) | — | 67.3 / 67.3 ms | 1067.9 Mbps | 1080.2 Mbps | — |
| **Direct TCP (`direct`)** | **off** | 67.4 / 67.4 ms | **394.6 Mbps** | **419.3 Mbps** | 29.0% / 52.5% |
| **Direct TCP (`direct`)** | **on** | 68.0 / 67.9 ms | **518.0 Mbps** | **335.1 Mbps** | 26.2% / 56.5% |
| **Cloudflare CDN/WSS (`cdn-wss`)\*** | **off** | 385.1 / 384.8 ms | **77.3 Mbps** | **84.3 Mbps** | 8.8% / 18.6% |
| **Cloudflare CDN/WSS (`cdn-wss`)\*** | **on** | 384.2 / 383.0 ms | **88.4 Mbps** | **81.8 Mbps** | 8.5% / 18.1% |

**What these numbers mean:**

- **Minimal latency overhead and `335–518 Mbps` on a 1 vCPU VM for `direct`**: `direct` adds `< 1 ms` over the public baseline (`~+0.1 ms` with GSO off); with `pq768` post-quantum end-to-end encryption throughout, receiver-side throughput lands at `31%–49%` of the same hosts' public baseline.
- **\*Cloudflare CDN backhaul detour incident**: During the formal benchmark window (13:29–13:35 UTC), Edge reached Cloudflare's local Singapore PoP (`colo=SIN`) in `~1.5 ms`, but Cloudflare's SIN-to-Tokyo origin backhaul experienced a routing detour that pushed tunnel RTT to `383–385 ms`, limiting single-stream BDP to `77–88 Mbps` (with `0` inner TCP retransmits). Earlier on the same hosts and config in a non-detour window (13:16 UTC, Core → Edge RTT `70.6 ms`), a single `cdn-wss` (GSO off) check measured **416 Mbps** (Edge → Core, `6,955` retransmits) and **325 Mbps** (Core → Edge, `0` retransmits) receiver-side.
- **GSO effect varies by direction and is not a universal speed-up**: with `direct`, `Edge → Core` improved (`394.6 → 518.0 Mbps`, inner retransmits `18,686 → 0`), while `Core → Edge` dropped (`419.3 → 335.1 Mbps`, `0` retransmits both ways); under the CDN detour window, `cdn-wss` off vs. on was within run variance (`77.3 → 88.4` / `84.3 → 81.8 Mbps`, `0` retransmits).
- **Caveats**: each configuration has a single 5-second single-stream sample per direction, run-to-run variance was not quantified, and single runs on similar hosts have varied by about `±20%`, so differences within `±15%` should not be treated as conclusions; runs were sequential, not interleaved. Encryption plus userspace TUN forwarding is CPU-bound (`direct` Edge averages `52%–57%` of a single vCPU, peaking at `80%–86%`). Results depend on CPU speed, core count, network paths, CDN routing, and stream concurrency, and are not a bandwidth guarantee.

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
