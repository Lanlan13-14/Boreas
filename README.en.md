# Boreas

[简体中文](README.md) · [繁體中文](README.zh-TW.md) · [English](README.en.md)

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
