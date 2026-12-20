# Boreas v4 releases

## Get a release

Release artifacts, SHA256 manifests and source archives are published on [GitHub Releases](https://github.com/Lanlan13-14/Boreas/releases). Choose a package for the operating system and CPU architecture, then verify the download:

```sh
sha256sum --check SHA256SUMS
```

Use the platform's native checksum tool on Windows and macOS. Linux dynamic packages contain `boreas` and `SHA256SUMS`.

## Release channels

The project publishes development prereleases and stable releases. Development tags use `vX.Y.Z-pre.N`; stable tags use `vX.Y.Z`. The release workflow builds, tests and packages Linux x86_64/aarch64, Windows x86_64, and macOS x86_64/aarch64, together with a release manifest and checksums.

Linux also has a pq768 build with `openssl-inner-tls`. OpenWrt packages target the listed device architectures.

## Maintainer release steps

1. Confirm the release commit and version on `main`.
2. In GitHub Actions, run **Release / Build, verify and publish** with a tag such as `v0.1.0-pre.19`.
3. Wait for every target build, compatibility check, package verification and publication job to complete.
4. On the Releases page, verify the tag, source commit, artifact names and `SHA256SUMS`.

Existing tags and releases are not replaced. Use a new tag for each release.

## Install and update

- [Installation](../deployment/INSTALL.en.md)
- [Upgrade](../upgrade/README.en.md)
- [Configuration contract](../config-v4-contract.en.md)
