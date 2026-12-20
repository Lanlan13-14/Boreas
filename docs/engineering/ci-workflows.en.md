# GitHub Actions

## Current workflow set

| File | Responsibility | Decision | Reason |
|---|---|---|---|
| `ci.yml` | Rust format, Clippy, tests and tooling | Keep: sole daily gate | One common check runs on PRs and `main` pushes. |
| `security.yml` | RustSec and dependency audit | Keep: security gate | Scans run for security-file changes, scheduled review or manual dispatch. |
| `linux-system.yml` | OpenSSL, Linux tunnel, real TUN and netns | Keep: manual | Expensive privileged networking tests run on demand. |
| `release.yml` | Platform packages, source, checksums and GitHub Release | Keep: tag or manual | Build matrix runs at release time; tag selects prerelease or stable. |
| `business-data.yml` | BUSINESS data-plane tests | Delete | Covered by workspace and Linux acceptance. |
| `core-mesh.yml` | Core mesh tests | Delete | Covered by Linux acceptance. |
| `reconnect-recovery.yml` | Reconnect recovery tests | Delete | Covered by workspace tests. |
| `revocation.yml` | Revocation tests | Delete | Covered by workspace tests. |
| `ws-redirect.yml` | WebSocket redirect | Delete | Bound to a retired branch. |
| `wss-fallback.yml` | WSS fallback | Delete | Duplicated existing tests. |
| `dependencies.yml` | RustSec and dependency audit | Merge into `security.yml` | Keep one security workflow. |
| `deploy.yml` | Deployment-script checks | Delete | Duplicated tooling and integration checks. |
| `interop.yml` | Protocol interoperability | Delete | Covered by workspace protocol tests. |
| `native-device.yml` | Windows/macOS TUN device matrix | Delete | Platform packages remain release-time work. |
| `openwrt.yml` | OpenWrt package | Delete | Release owns package production. |
| `perf-gate.yml` | Direct/WSS throughput benchmark | Delete | Benchmark is no longer push-triggered. |
| `performance.yml` | Route/MTU acceptance | Delete | Duplicated network acceptance. |
| `platforms.yml` | Five-platform development builds | Delete | Matrix runs for releases only. |
| `publish-prerelease.yml` | Release publication | Merge into `release.yml` | One entry point preserves prerelease and stable. |
| `refresh-lock.yml` | Lockfile maintenance | Delete | Main CI checks the committed lock. |
| `refresh-vectors.yml` | Protocol-vector generation | Delete | Fixture generation is maintenance, not CI. |
| `release-promotion-gate.yml` | Release-status report | Delete | No product artifacts or enforced gate. |
| `sandbox-diagnostics.yml` | Sandbox evidence report | Delete | No release consumer for the reports. |

The 22 original workflow files are now four. `ci.yml` is the sole PR/main-push build, lint and test gate. Security runs only for relevant changes, scheduled review or manual dispatch. Privileged network acceptance is manual. Platform builds run only for release tags or manual release publication.
