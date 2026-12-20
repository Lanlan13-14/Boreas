# Upgrading Boreas v4

## Update the binary

Boreas configuration and network materials live outside the executable. Replace the binary and restart the service:

```sh
sudo systemctl stop boreas.service
sudo install -m 0755 boreas.new /usr/local/bin/boreas
sudo systemctl start boreas.service
sudo systemctl status boreas.service
```

On OpenWrt devices managed by procd, restart the service through the device's init script.

## Update configuration

Back up the current configuration first:

```sh
sudo cp -a /etc/boreas/config.toml /etc/boreas/config.toml.bak
```

Run `boreas config check <file>` to validate it, `boreas config show <file> --redacted` to inspect its sanitized view, and `boreas config digest <file>` to record its canonical digest. After validation, point the service at the configuration and restart Boreas.

The network administrator manages the network ID, root pin, private credentials, signed policy and grants. See the [v4 configuration contract](../config-v4-contract.en.md).

## Signed release updates

Linux/systemd hosts can update from a signed release manifest:

```sh
boreas update verify MANIFEST ARTIFACT ED25519_SIG MLDSA65_SIG
boreas update apply --confirm-manifest-sha256 SHA256 MANIFEST ARTIFACT ED25519_SIG MLDSA65_SIG
```

Online updates verify the manifest and artifact with the installed release trust root. Review the manifest digest shown by the verification step and pass the exact digest to `apply`.

## Related guides

- [Installation](../deployment/INSTALL.en.md)
- [Configuration reference](../config/README.en.md)
- [Releases](../releases/README.en.md)
