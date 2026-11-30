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

## Measured performance (`v0.1.0-pre.9`)

Below are real-world numbers measured on 2026-11-29 across two fresh **1 vCPU** Linode instances running `v0.1.0-pre.9` (`99e23b1`). Each transport mode was measured once with **TUN TCPv4 GSO off** and once with it **on**:

- **Method**: 4-packet `ping` in each direction; single-stream 5-second `iperf3` per direction, **one run per configuration per direction** (throughput below is receiver-side); CPU is average single-core utilization across the bidirectional test window.
- **GSO**: `boreas daemon serve/connect --tun-tcpv4-gso` makes the TUN use `vnet_hdr` + TSO4 to cut TUN read syscalls. It is **off by default**, must be enabled on both ends, and needs a newly created real Linux TUN. In the table, `GSO off` is the default behavior and `GSO on` is explicit opt-in. **The official `boreas-run` service wrapper does not currently expose this switch**; for this test a one-line argument pass-through was temporarily added to `boreas-run` on both ends.

| Path | GSO | Mean RTT (Core→Edge / Edge→Core) | Edge → Core throughput | Core → Edge throughput | Avg Boreas CPU (Core / Edge) |
| --- | --- | --- | ---: | ---: | ---: |
| Public internet baseline (no tunnel) | — | 67.9 / 67.9 ms | 1051.7 Mbps | 1082.3 Mbps | — |
| **Direct TCP (`direct`)** | **off** | 66.9 / 67.0 ms | **406.3 Mbps** | **343.9 Mbps** | 48.9% / 42.8% |
| **Direct TCP (`direct`)** | **on** | 67.1 / 67.1 ms | **477.4 Mbps** | **530.3 Mbps** | 44.8% / 49.8% |
| **Direct WSS (`wss`)** | **off** | 68.2 / 68.0 ms | **375.5 Mbps** | **443.2 Mbps** | 51.9% / 62.9% |
| **Direct WSS (`wss`)** | **on** | 66.8 / 66.8 ms | **372.1 Mbps** | **339.7 Mbps** | 59.3% / 56.7% |
| **Cloudflare CDN/WSS (`wss`)** | **off** | 78.1 / 78.9 ms | **366.5 Mbps** | **430.7 Mbps** | 50.7% / 66.6% |
| **Cloudflare CDN/WSS (`wss`)** | **on** | 77.4 / 78.2 ms | **409.2 Mbps** | **437.8 Mbps** | 52.4% / 60.6% |

**What these numbers mean:**

- **Minimal latency overhead**: Direct WSS and `direct` add virtually no RTT over the public path; routing through Cloudflare CDN adds ~`10–11 ms` of relay RTT.
- **`340–530 Mbps` on a 1 vCPU VM**: with `pq768` post-quantum end-to-end encryption throughout, all six configurations land at about `31%–49%` of the same hosts' public baseline (receiver-side).
- **GSO helps in some modes and is not a universal speed-up**: with `direct`, both directions improved clearly (`406.3 → 477.4`, `343.9 → 530.3 Mbps`); with direct WSS, `Core → Edge` got worse (`443.2 → 339.7 Mbps`); CDN/WSS was roughly flat (`+11.7%` / `+1.7%`). With GSO on, inner iperf TCP retransmits were 0 everywhere (off: `10,920–14,786` on `Core → Edge`), but fewer retransmits did not mean higher throughput.
- **Idle CDN/WSS disconnects fixed**: `pre9` adds `--ws-keepalive-seconds` (default `BOREAS_WS_KEEPALIVE_SECONDS=125`). After an idle window of **175 seconds** on CDN/WSS (past the previous ~127 s proxy idle cutoff), both ends still reported `daemon_connected=true` with no `UnexpectedEof` in the logs, and bidirectional `ping` remained healthy.
- **Caveats**: each configuration has a single 5-second single-stream sample per direction, run-to-run variance was not quantified, and single runs on similar hosts have varied by about `±20%`, so differences within `±15%` should not be treated as conclusions; the six runs were sequential, not interleaved. Encryption plus userspace TUN forwarding is CPU-bound—the Boreas process averages `43%–67%` of a single vCPU (peaking near saturation). Results depend on CPU speed, core count, network paths, CDN routing, and stream concurrency, and are not a bandwidth guarantee.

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
