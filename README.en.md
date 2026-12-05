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

**New to Boreas? Start with [Connect two Linux hosts](docs/deployment/README.en.md).** The guide uses `v0.1.0-pre.9` and goes from downloading the program to a successful two-way `ping`. For the separate unified Core/Thin Edge lifecycle, signed directory, and runtime recovery, see the [Node v3 guide](docs/deployment/NODE_V3.md) ([中文部署指南](docs/deployment/NODE_V3.zh-CN.md)).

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

## Measured performance (`v0.1.0-pre.13`)

On 2026-12-05, we tested `v0.1.0-pre.13` (`664af7405556`) on two **Linode 2C4G shared-CPU instances** in Singapore. Both hosts ran Debian 13.8, Linux 6.12, and iperf3 3.18, with `pq768` end-to-end encryption enabled. We measured TCP Direct, Cloudflare CDN/WSS, and a diagnostic WSS connection without a CDN, each with GSO off and on.

Each direction used one TCP stream for 5 seconds. The table shows receiver-side throughput and mean RTT in both directions. Boreas CPU is average process utilization: 100% means one fully occupied core.

| Connection | GSO | Mean RTT (Core→Edge / Edge→Core) | Edge → Core | Core → Edge | Avg Boreas CPU (Core / Edge) |
| --- | --- | --- | ---: | ---: | ---: |
| Public network (no tunnel) | — | 0.4 / 0.5 ms | 4828 Mbps | 3968 Mbps | — |
| **TCP Direct (`direct`)** | off | 0.7 / 0.9 ms | **700 Mbps** | **616 Mbps** | 58.4% / 67.2% |
| **TCP Direct (`direct`)** | on | 1.4 / 0.9 ms | **670 Mbps** | **546 Mbps** | 55.6% / 64.5% |
| WSS without a CDN¹ | off | 0.9 / 0.7 ms | 523 Mbps | 468 Mbps | 62.0% / 67.8% |
| WSS without a CDN¹ | on | 0.9 / 1.0 ms | 526 Mbps | 459 Mbps | 59.8% / 67.8% |
| **Cloudflare CDN/WSS (`cdn-wss`)** | off | 3.5 / 4.0 ms | **534 Mbps** | **467 Mbps** | 60.4% / 70.8% |
| **Cloudflare CDN/WSS (`cdn-wss`)** | on | 6.5 / 5.3 ms | **587 Mbps** | **420 Mbps** | 50.5% / 65.2% |

**What we saw:**

- **TCP Direct delivered about 546–700 Mbps with a single stream.** Public RTT between the two hosts was under 1 ms, and the tunnel stayed in roughly the same range.
- **Cloudflare CDN/WSS delivered about 420–587 Mbps.** The connection used `colo=SIN`, with a mean tunnel RTT of roughly 3.5–6.5 ms.
- **Every tunnel configuration passed both 4-packet ping tests, and none of the inner iperf3 connections retransmitted.** The public baseline had 127108 retransmits from Edge to Core and 21630 from Core to Edge.
- **GSO was not automatically faster.** Both Direct directions slowed down in this run. With CDN/WSS, Edge → Core improved while Core → Edge slowed down. One run per configuration is useful as a snapshot of these instances, not a definitive ranking.
- These are single-stream results from shared-CPU instances. Location, CPU, and network paths will affect throughput; concurrent streams and CDN routing add further variation.

¹ The WSS-without-CDN entry is a diagnostic connection used to inspect transport overhead. It used `cdn-wss` to connect directly to Core port 443 and verified the origin certificate with a private CA. Use `direct` for a normal non-CDN deployment; `wss` is not a standalone transport argument.

GSO can be enabled with `BOREAS_TUN_TCPV4_GSO=1`, provided both ends use the same setting. This test did not modify `boreas-run` or the systemd service template.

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
