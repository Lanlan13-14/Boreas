# Install Boreas v4 on Linux

Boreas v4 starts with one configuration file. This guide covers the Linux binary, Core/Edge configuration, configuration checks and systemd.

## Install the binary

OpenSSL inner-TLS support is required at build time. Install a binary built for the host architecture; the release bundles are listed on the [Releases](https://github.com/Lanlan13-14/Boreas/releases) page.

```sh
boreas --version
```

## Place the configuration

```sh
sudo install -d -m 0700 /etc/boreas
sudo install -m 0600 core.toml /etc/boreas/core.toml
```

On an Edge host, install `edge.toml` instead. Each file starts with `version = 4` and describes one node. The network administrator supplies the node's private credential and signed network materials. A Core file also carries its listener addresses and Core control evidence.

## Check and start

```sh
boreas config check /etc/boreas/core.toml
boreas config show /etc/boreas/core.toml --redacted
boreas config digest /etc/boreas/core.toml
sudo boreas /etc/boreas/core.toml
```

Use the Edge configuration path on an Edge host. `check` verifies the configuration schema. `show --redacted` prints a sanitized view; `digest` prints the canonical digest. All three commands leave the file unchanged.

## systemd

Create `/etc/systemd/system/boreas.service`:

```ini
[Unit]
Description=Boreas
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/boreas /etc/boreas/config.toml
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
```

Set the configuration path to this host's Core or Edge file, then enable the service:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now boreas.service
sudo journalctl -u boreas.service -f
```

## Update the binary

Install the new binary and restart the service:

```sh
sudo systemctl stop boreas.service
sudo install -m 0755 boreas.new /usr/local/bin/boreas
sudo systemctl start boreas.service
sudo systemctl status boreas.service
```

Configuration and network credentials remain under `/etc/boreas` when the binary is replaced. Back up the configuration before editing it; use the [configuration contract](../config-v4-contract.en.md) to check its fields.

## Continue

- [Upgrade](../upgrade/README.en.md)
- [Core configuration example](../config/core.example.toml)
- [Edge configuration example](../config/edge.example.toml)
- [Identity materials](../enrollment/README.en.md)
