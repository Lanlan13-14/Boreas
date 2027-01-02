# Boreas v4 Configuration Reference

A v4 configuration starts with `version = 4` (a TOML integer). **The role is decided
by the document shape, not by a declaration**: a file with a top-level `endpoint`
and no `[node]` is an Edge; a file with `[node]` and no `endpoint` is a Core. Both
or neither is refused with `E_ROLE_AMBIGUOUS`. Each node stores only its own private
credential (Edge in `[credential]`, Core in `[node]`).

The validator (`crates/boreas-cli/src/config/v4/schema.rs`) strictly checks fields,
types, enums, ranges, address canonicality and role-forbidden sections through a
per-level allowlist: any unlisted key is rejected at every level, an unknown key is
reported as `*` under its parent path, and error output never echoes user input.

## Configuration commands and the trust boundary

```sh
boreas config check  /etc/boreas/node.toml
boreas config show   /etc/boreas/node.toml --redacted
boreas config digest /etc/boreas/node.toml
boreas /etc/boreas/node.toml
```

Run them in `check → show --redacted → digest → start` order.

- **`check` performs structure-only validation** (`cli.rs` / `load.rs` / `schema.rs`).
  It confirms the document's shape, types, ranges, address canonicality and
  role-forbidden sections, and emits JSON with `verified_signatures: false`,
  `runtime_started: false`, `ready: null`, and `not_verified` listing
  `credential-encoding`, `signature`, `grant-scope`, `policy-authorization`,
  `runtime`. A successful `check` JSON contains `config_hash` when a SHA-256 backend exists — that output is itself local-sensitive: do not upload it to public CI artifacts or logs; record only pass/fail plus error code and path. It does not validate the encoding completeness or signatures of `[hop]` material, nor the contents of credentials.
- **Material decoding and verification happen on the startup path**: `boreas <path>` first runs the same structural validation, then `Material::from_config` decodes and structurally validates `[hop]`; `provision(now_us)` verifies signatures, authorization, validity windows and the complete dynamic-address bundle when configured. A dynamic Edge can obtain its lease from a Core with a process-owned allocator; the Edge persists client state and renews/releases through ADDRESS. Static or dynamic addressing still requires complete role-bound signed material. `config check` does not prove runtime readiness.
- **`show` requires the explicit `--redacted` flag**; without it the command is
  refused (`E_CONFIG_USAGE`) before even reading the file. The redacted output has
  the fixed first line
  `# REDACTED v4: secret fields emptied; this file is not a loadable configuration`:
  private credentials, grants and TLS private keys become `""`; `root-pin`,
  `policy` and `certificate-chain` are treated as unparsed opaque blobs and also
  emptied (so a misplaced credential cannot leak through them); string/integer
  leaves of `[hop]` and structured fields (network id, locators, bind addresses,
  CIDRs, device ids, limits) are rendered verbatim; every leaf of `[core.control]`
  is redacted; omitted fields are expanded to defaults; key order is the contract
  canonical order. The output is valid TOML structure but **cannot be loaded**
  (emptied values are refused by the schema).
- **`digest` prints `sha256:<hex>`**: the SHA-256 of the contract-canonicalized
  complete document, including the real bytes of every secret. Without the
  `openssl-inner-tls` feature there is no hash backend (`E_HASH_UNAVAILABLE`;
  `check` then reports `config_hash: null, hash_backend: "unavailable"`).
  Comments, formatting, shard names and the single-file/directory layout do not
  affect the digest; `show` never prints it. The digest is an equality oracle for
  secrets: `config_hash_scope: "local-sensitive-do-not-publish"` — **never log,
  publish or exfiltrate it**; keep it local for change records and comparison.
- Reading directory-form configs has extra guardrails (`source.rs`): at most 32
  members; files must be exactly `0600` (directories `0700`), owned by root or the
  effective user, with no group/world write bits, and neither the path nor its
  ancestors may be a symlink; the file is reopened in a TOCTOU-safe way. **Edge
  requires a single file** (a directory is refused with
  `E_DIR_EDGE_SINGLE_FILE`); Core may use directory shards (merged, then checked
  against the same schema), and shard names/layout do not enter the digest.
  Size limits: one config document is at most 1 MiB (matching `[core.control]`'s
  `CORE_CONTROL_MAX`); one shard file is at most 256 KiB, with at most 32 shards.
- Other entry points: `check/show/digest` accept native v4 only;
  `legacy-review`/`legacy-candidate` are retired and refused without reading the
  path (`E_LEGACY_PARSER_UNAVAILABLE`); `legacy-verify` accepts only an
  independently reviewed v4 candidate and never parses legacy sources.

`check` refusals are emitted as JSON (`{"errors":[...]}`) without echoing user
input; `show`/`digest` refusals go to stderr. See the error index at the end.

## Capability index (read first: what you can use)

| What you want | Supported? | Where |
|---|---|---|
| Edge reaches Core by hostname (WSS) | Yes: `endpoint`/`advertise` accept DNS hostnames, resolved by the system resolver at dial time (A/AAAA) | Edge `endpoint`, Core `[[listen]].advertise` |
| Point a CNAME at Core | DNS-layer only: operators configure CNAME/A/AAAA in the DNS console; the system resolver follows the alias. No separate CNAME knob in TOML; resolution must reach the Core | DNS console (not TOML) |
| WSS HTTP redirects | 301/302/307/308 followed, max 5; wss→ws downgrade forbidden; loops refused; each follow re-dials + TLS + upgrade | automatic, no config |
| Hostname resolves to multiple IPs | System-resolver results are deduplicated and capped at 16; batches of up to 4 TCP handshakes race, and after the first success the fastest TCP connect seen within 25ms wins; max 500ms per batch (non-ICMP, non-end-to-end latency). TLS/upgrade run only on that winner; if they fail, the other IPs in the batch are not retried | automatic |
| Built-in browser page | `fallback-page = true`: GET/HEAD without Upgrade (any valid target, commonly `/`) returns the built-in page; never redirects | Core WSS `[[listen]].fallback-page` |
| Hostname on Direct | Yes: Edge `endpoint` and Core `[[listen]].advertise` accept `direct://<domain>:<port>`; dialled via the system resolver (A/AAAA/CNAME) with exactly the WSS multi-IP logic (max 16 deduplicated addresses, batches of up to 4 racing, non-blocking TCP race picks the fastest; no HTTP/TLS redirects). `provision-core --advertise direct://<domain>:<port>` works too (binds `0.0.0.0:<port>`) | Edge `endpoint`, Core `[[listen]].advertise`, `provision-core --advertise` |
| Hostname on Core bind | No: `listen.address` takes IP:port literals only | — |
| Random/rotating tunnel path | No: no `random-path` control; path comes from `advertise`/`endpoint` | — |
| Static or dynamic addresses | Static assignments and signed dynamic lease allocation are supported; dynamic Edges need complete verified dynamic `[hop]` material | Edge `address`, Core `[addressing]`, dynamic `[hop]` |
| BUSINESS IPv4 forwarding | Explicit `[business]` enables ACL-limited encrypted UDP/TCP forwarding over Linux TUN; on by default, `[business].enabled = false` turns it off | `[business]`, signed `RouteGrant`, TUN |

> Hostnames / DNS / redirects are **endpoint**-layer capabilities (the
> `advertise`/`endpoint` locators, for Direct as well as WSS); Edge
> `address = "10.20.1.20/32"` is always an overlay address.
>
> **Security boundary**: a hostname is only an addressing entry point. After
> connecting, the peer Core is still strictly authenticated by the
> root-signed `core-hop` public-key fingerprint (ML-DSA certificate SPKI
> check bound to `core-hop`), so DNS hijack/poisoning can only cause a
> connection failure (availability risk) — a forged Core cannot pass
> authentication.

## Minimal Edge sample (schema fixture)

The TOML below is byte-for-byte identical to the schema test's positive fixture:
it passes `config check` structure-only validation. Its credential, pin and policy are fixture labels, not real network material.

```toml
version = 4
endpoint = "direct://203.0.113.10:7443"

[credential]
private = "fixture-credential-not-a-real-key"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "fixture-root-pin"
policy = "fixture-policy"
```

The TOML shape is identical to the schema test's positive fixture. The `fixture-*` values above are test labels, not signed network material, so `check` passes structure validation but startup cannot use this sample as a real node.

- `endpoint` (required on Edge; forbidden on Core): `direct://IP-or-hostname:port` accepts an IP literal or a DNS hostname (resolved at dial time with the same multi-IP race as WSS; no HTTP/TLS redirects); `wss://host[:port][/path]` accepts a DNS hostname or IP literal (default port 443). The system resolver handles A/AAAA records; CNAME is configured at DNS, not TOML. TLS verifies against the original hostname; IP literals are checked against an IP SAN. Maximum locator length is 1024 ASCII bytes; query, fragment and userinfo are refused. Must exactly match a Core `advertise`.
- `address` (optional): a static overlay address, which must be a canonical `/32`
  host address (`E_ADDRESS_NOT_HOST32`). If omitted, the Edge selects the dynamic path:
  it must carry complete administrator-issued `[hop]` dynamic material bound to the
  same Core, network and device identity. The Core's process-owned allocator issues
  the lease; the Edge persists the client state and renews/releases it through the
  ADDRESS lane. A static `address` must match the same signed entry in Core's
  `[addressing].static` (see "Static addresses and device ids").
- `instance` (optional, default `"default"`): at most 32 characters; first character
  a lowercase letter or digit, the rest lowercase letters/digits/`-`
  (`E_CANONICAL_FORM`).
- `wss-ping-interval-seconds` / `direct-ping-interval-seconds` (optional): keepalive
  intervals, 1..=86400 seconds. An Edge picks one by endpoint transport: a wss
  field on a Direct endpoint is `E_WS_KEEPALIVE_SCOPE`; a direct field on a WSS
  endpoint is `E_DIRECT_KEEPALIVE_SCOPE`.
- `[credential].private` (required on Edge, secret byte cap): this node's private
  credential, read only by this node; the schema checks length/NUL/control characters only; encoding and ownership are checked later.
  `[credential].certificate` (optional, public blob): the identity-certificate PEM
  body.
- `[trust].network`: the 16-byte network id, exactly 32 lowercase hex characters.
- `[trust].root-pin`: a public blob, capped at 512 bytes; `Material::from_config`
  decodes it as 32-byte lowercase hex and checks it against the roots bundle
  network-root fingerprint (decoding/structure only, no signature verification);
  `provision(now_us)` uses it as the trust anchor. The structure layer only
  guarantees non-empty and control-character-free.
- `[trust].policy`: a public blob, capped at 32 KiB; `Material::from_config`
  base64-decodes the policy TBS within the cap (decoding/structure only, no
  signature verification); the structure layer does not parse it. Signature
  verification happens in `provision(now_us)`.
- `[routing]`: see "Routing".
- `[hop]`: public signed material (role-wise key allowlists); see "`[hop]` material".
- `[business]`: post-ATTACH encrypted UDP/TCP forwarding, port ACL, dynamic renewal timing and signed `RouteGrant` material; see "BUSINESS data plane and routing".

An Edge must not contain `[[listen]]`, `[addressing]`, `[enrollment]`, `[limits]` or
`[core]` (`E_ROLE_SECTION_FORBIDDEN`).

- `[business]` (optional, Core and Edge; default `enabled = true`): enables the post-ATTACH encrypted IPv4 UDP/TCP data plane over Linux TUN. See "BUSINESS data plane and routing" below.

## Minimal Core sample (schema fixture)

Likewise byte-for-byte identical to the schema positive fixture — structure-only
validation passes, but it is not runnable:

```toml
version = 4

[node]
role = "core"
private = "fixture-node-private"
root-grant = "fixture-root-grant"
revocation-grant = "fixture-revocation-grant"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "fixture-root-pin"
policy = "fixture-policy"

[[listen]]
transport = "direct"
address = "0.0.0.0:7443"
advertise = "direct://203.0.113.10:7443"
```

Field roles:

- `[node].role`: only the literal `"core"` is accepted (`E_ENUM`).
- `[node].private`: the Core private credential (secret byte cap).
- `[node].root-grant` / `[node].revocation-grant`: required public grant material, each capped at 16 KiB; they are not keys.
  `root-grant` is an identity-authorization source for this Core;
  `revocation-grant` authorizes it to use its signed Edge-revocation scope.
  The structure layer checks non-empty/control characters only; encoding is not
  guessed. Signing keys stay in `[node]`; nothing in `[core.control]` is private key material.
- `[node].enrollment-grant`: optional, and tightly coupled to `[enrollment]`
  (see "Enrollment" below for the exact rules); `E_UNUSED_SECRET` /
  `E_MISSING_FIELD` enforce the coupling.
- `[node].certificate`: identity
  certificate PEM body.
- `[[listen]]` (required; 1–2 entries): each entry picks exactly one of `direct`
  or `wss`; each transport may appear at most once and the two listeners must bind
  different sockets. `address` is the literal IPv4/IPv6 socket with a non-zero port
  (no port 0, no multicast/broadcast, no IPv6 scope id); `advertise` is the public
  locator the Edge dials, and its scheme must match the transport
  (`E_ENDPOINT_ADVERTISE_MISMATCH`). Two listeners sharing a port whose
  disjointness cannot be proven (wildcard on either side, including
  `::ffff:0.0.0.0`) are refused as `E_CORE_LISTENER_BIND_OVERLAP_UNPROVEN` —
  bind the two transports on different ports.
- `certificate-chain` / `private-key` (WSS listener only, PEM contents, not file paths): both or neither (`E_LISTENER_CREDENTIAL_PAIR`); TLS material on a Direct listener is `E_LISTENER_FIELD_SCOPE`.
- `fallback-page` (WSS listener only, default `false`): see "WSS fallback page".
- `random-path` (WSS listener only, default `false`): `false` is accepted only
  on WSS; `true` is `E_FEATURE_PENDING`; any value on Direct is
  `E_LISTENER_FIELD_SCOPE`. See "WSS fallback page".
- `[addressing]` (optional, defaults `dynamic = false`, empty pool/static): see
  "Static addresses and device ids".
- `[routing]` (optional): see "Routing".
- `[enrollment]` (optional, defaults `enabled = false`): see "Enrollment".
- `[limits]` (optional): `sessions` 1..=1024 (default 256),
  `streams-per-session` 1..=64 (default 64), `buffer-bytes`
  1 MiB..=256 MiB (default 32 MiB). Runtime mapping:
  `streams-per-session` becomes HELLO `max_streams` (Core ACKs are
  additionally clipped to the peer's advertisement). `sessions` is
  enforced on the BUSINESS-enabled multi-session Core: a slot is
  reserved before ATTACH starts, so at the limit further Edges are
  refused before ATTACH (live sessions keep running; the refused Edge
  reconnects with backoff). It does not change the business-disabled
  single-session path, which serves one session by construction.
  `buffer-bytes` is the per-session receive/buffering budget: it scales
  HELLO `conn_window`, `stream_window` and the BUSINESS/lane ceilings
  proportionally from the 32 MiB baseline (bit-identical at the default;
  1 MiB..=256 MiB all valid; `max_frame` unchanged). Core ACKs are
  clipped to the peer's advertisement, and the negotiated limits are
  exactly the session credit-ledger lane ceilings, so in-flight bytes
  above the configured budget are refused.
  (`provision-mesh --limits-sessions` /
  `--limits-streams-per-session` / `--limits-buffer-bytes` render the same
  table; the same runtime mapping applies.)
- `wss-ping-interval-seconds` / `direct-ping-interval-seconds` (optional): a Core
  may dial either transport, so both intervals are always effective on Core;
  omitted means that transport's default.

A Core must not contain a top-level `endpoint`, `address` or `[credential]`
(`E_ROLE_SECTION_FORBIDDEN`), and it must declare at least one listener
(`E_CORE_LISTENER_COUNT`).

## `[hop]` material (structure vs. verification)

The schema allows the `[hop]` table to be omitted, so the minimal positive fixtures above pass `check` without it. A real, complete node still needs the administrator-issued public material required for its role; the relevant `[hop]` material is decoded and verified at startup. Missing tables/keys, role-inappropriate keys and incomplete groups fail before a usable session can be built.

the schema enforces the role-wise key allowlist (Edge/Core lists differ), leaf
types (string/integer only), size and control characters — including/path/override
extensions nested under `[hop]` are therefore rejected by `check`. The real
decoding and cryptographic verification happen at startup, split as:
`Material::from_config` decodes and structurally validates only (strict padded
standard base64, exact-length lowercase hex signatures and root-pin, single
bounded PEM blocks, roots-bundle structure, root-pin equality, statement
shape) and performs **no cryptographic verification**; then `provision(now_us)`
performs the signature/authorization checks — network policy and policy digest,
roots bundle, identity CA anchor, initial access, both hop bindings, the
CoreOperational grant scope, the revocation scope and the static assignment —
with trusted time as a parameter. **`check` never verifies any of these.**

Key sets differ by role — the Edge table carries `roots`, `identity-ca`,
`policy-mldsa65`, `core-id`, `core-generation`, the three `core-hop-*`,
`access*`, `edge-device-id`, `edge-identity-generation`, `edge-hop*`,
`core-operational` with `operational-*`, and `static-assignment*`; the Core table
additionally carries `revocation-*`, `membership`, `local-identity` and
`identity-authority*` (all five `identity-authority` set fields must appear
together or not at all). The signed static-assignment TBS must cover the Edge's
own address on static Edges; dynamic Edges omit `static-assignment*` and carry the complete 21-key dynamic bundle instead:

- `directory`, `directory-mldsa65`: root-signed address directory TBS and its ML-DSA-65 signature.
- `fence`, `fence-mldsa65`: 121-byte allocator fence statement and its ML-DSA-65 signature.
- `device-identity`: signed device-identity envelope for this Edge.
- `issuer-authorization`, `issuer-mldsa65`: root authorization of the IdentityAuthority and its ML-DSA-65 signature.
- Non-zero integers `allocator-epoch`, `issuer-epoch`, and positive durations in seconds `ack-timeout-seconds`, `lease-ttl-seconds`, `hold-floor-seconds`, `hold-ceiling-seconds`, `release-hold-seconds`.
- Independently pinned anti-rollback heads `directory-head-sequence` / `directory-head-hash` (64 lowercase hex) and `fence-head-sequence` / `fence-head-digest` (64 lowercase hex).

The bundle is all-or-nothing (21 keys): static documents carry none of them. Dynamic Edges also require `device-mldsa65-private` in `[credential]` (PKCS#8 PEM private keys matching the public keys in `device-identity`) to sign lease ACK proofs of possession.

## Static addresses and device ids

- **Edge** declares its own static address with `address = "10.20.1.20/32"` (the
  `/32` suffix is required).
- **Core** reserves it in `[addressing].static` as a string composed of
  `<address>=<device>` — e.g. `static = ["10.20.1.20/32=edge-a"]`. (The docs once
  illustrated this field with `=1`; the device segment is an identifier, not a
  numeric id.)
- **Device id contract**: the device segment is a lowercase identifier: at most 64
  characters, the first character a lowercase letter or digit, the rest lowercase
  letters/digits/`.`/`_`/`-` (`Edge-A` is refused). At the document level, both
  the address and the device must be unique across `[addressing].static`
  (`E_STATIC_DUPLICATE`); this is a within-document check only. The numeric
  **device id** is a separate concept: the Edge's `[hop].edge-device-id` must be a
  non-zero `u16` and match the device id inside the signed edge-hop/identity proof
  at the material layer.
- The Edge's `address` must match the address in the Core's `[addressing].static`
  entry **textually** (both are canonical `/32` after parsing) — the Core-side
  reserve and the Edge-side declaration come from the same signed static-assignment
  evidence (network-admin issued); a self-signed textual match alone is not
  authorization.
- `[addressing].pool` holds canonical IPv4 CIDRs (host bits zero, prefix 8..=32,
  at most 16, pairwise disjoint, `E_POOL_*`); a pool is meaningful only with
  `dynamic = true` (`E_POOL_REQUIRES_DYNAMIC` / `E_MISSING_FIELD`), and a static
  entry must not fall inside the pool (`E_STATIC_IN_POOL`). Dynamic startup also
  requires the complete signed directory, fence, device-identity and issuer
  material in `[hop]`; the Core process-owned allocator then handles allocation,
  ACK, renewal, release and quarantine. A config-only pool never authorizes a lease.

**Multi-CDN domains and failover (WSS and Direct):** keep the preferred entry in `endpoint` (e.g. `wss://cn-cdn.example.com/tunnel`) and list alternative domains in `endpoints = ["wss://global-cdn.example.com/tunnel", ...]`. Every entry must share the `endpoint` scheme (no mixing WSS and Direct), be distinct, and total at most 8 including `endpoint`. On retryable path/transport failures (DNS failure, connect timeout, TLS outer failure, WS upgrade failure) Edge immediately tries the next domain in the same round; backoff applies only after all candidates fail, and the next round starts from the preferred `endpoint`. Identity/trust/admission refusals never rotate domains. Each candidate uses its own domain for TLS SNI and HTTP Host, and Core identity is still verified against the root-signed `core-hop` ML-DSA SPKI. Outer TLS verifies each candidate domain certificate (CDN edge cert or trusted SAN). Omitting `endpoints` preserves exact legacy behavior and `config_hash`. An Edge `endpoint` matches a Core public domain (`[[listen]].advertise` or one of that listener's `advertise-aliases`) with the same path.

## `advertise-aliases` — array of strings / listener only / default `[]`

Additional public domain aliases served by this exact same listener socket (for fronting one Core with different regional CDNs). Every alias must share the `advertise` scheme; WSS aliases must also share `advertise`'s port and path so one WSS ingress serves them all. Aliases must be distinct and total at most 8 including `advertise`. Core still binds only ONE local socket (`address`) — do not add duplicate `[[listen]]` entries. All locators are signed into `Endpoints`, and Edges issued by `issue-dynamic-edge` / `issue-static-edge` / `invite` automatically receive `endpoints` fallbacks. With `provision-core`, pass repeatable `--advertise-alias <wss-url>`.

## WSS fallback page

If a WSS listener sets `fallback-page = true` (the default is `false`), a browser
sending an ordinary HTTP **GET or HEAD** (any valid target, commonly `/`) gets an immutable static page
compiled into the program (the identity response is a precomputed byte slice).
Characteristics, all from the implementation (`http_fallback.rs`, `ws.rs`):

- **WSS listener only**: `fallback-page` on a Direct listener is
  `E_LISTENER_FIELD_SCOPE`.
- **Any valid GET/HEAD target without an `Upgrade` header gets the page**
  (checking `/` is the common case, but the page is not limited to root), no
  body, no other methods; everything else is rejected uniformly.
- The tunnel is unaffected: Edge connects to the **configured WebSocket path** and
  performs the normal upgrade. The page has no tunnel session, no external files,
  no scripts and no proxying — it is **not a tunnel and not an authentication
  success signal**; identity/named-inner-TLS checks and network authorization are
  unaffected.
- Security/debugging implications: when enabled the page is reachable by anyone who
  can reach the WSS port — that alone does not authenticate anything and does not
  replace identity authentication or network authorization. The response is
  unauthenticated and reveals no deployment configuration (it exposes no version
  information, cert paths or node info). With `fallback-page` off, such requests
  are rejected as `BadUpgrade` (legacy failure classification), not served a 200.
- **`random-path` is not an available path-control configuration** in the v4
  schema. On a WSS listener, `random-path = false` is the only accepted value
  (the model pins it to false); `random-path = true` is refused unconditionally
  (`E_FEATURE_PENDING` — "there is no entry-path management runtime yet"). On a
  Direct listener the key must not appear at all: `random-path = false` there
  is also refused (`E_LISTENER_FIELD_SCOPE`). So `random-path = false` is
  accepted **only on WSS**, never "in general". The tunnel path is not rotated
  or randomized by this field — an earlier docs sample using
  `random-path = "/tunnel"` is now invalid TOML for the schema.
- **WSS redirects (client-side, no config)**: on 301/302/307/308 with a nonempty `Location`, the dialer re-dials + TLS + upgrades, at most 5 hops; wss→ws downgrade and loops are refused. This is unrelated to `random-path`; the Core fallback page never redirects.
- Deployment steps (DNS, certificate, WSS listener, curl debugging) are in the
  [WSS tutorial](../deployment/wss.en.md).

## BUSINESS data plane and routing

### `[business]`

`[business]` enables the encrypted TUN data plane after ATTACH. It is on by default: Core and Edge establish a PQ E2E-encrypted BUSINESS session after lease/permit commit and TUN installation, and forward IPv4 UDP/TCP packets. Only an explicit `enabled = false` makes nodes complete their control/attachment session without forwarding business packets.

```toml
[business]
enabled = true
allowed-udp-ports = [51820]
allowed-tcp-ports = []
renew-before-seconds = 8
route-grant = "<base64 RouteGrant envelope>"
route-grant-authorization = "<base64 root authorization>"
route-grant-mldsa65 = "<lowercase hex signature>"
```

Field rules:

- `enabled`: bool, default `true`.
- `allowed-udp-ports` / `allowed-tcp-ports`: integer arrays, each port `1..=65535`, at most 64 entries per list (duplicates removed). **With both lists empty (the default), all non-fragmented IPv4 traffic between overlay members is allowed**; any listed port turns both lists into a strict service allow-list, so deployments that must restrict ports have to list them. The packet ACL matches exact session endpoints (local IP, remote IP and protocol) and treats each listed port `P` as a service port: either endpoint may connect to the peer's port `P` from any non-zero source port. Admitted requests are recorded in a bounded flow table (up to 4096 entries, FIFO eviction of the oldest on overflow) and only exact reverse five-tuples of admitted requests are allowed back. Spoofed `sport=P` packets to unrequested destination ports (such as `9999`), unlisted ports/protocols, non-IPv4 packets and IP fragments are all denied.
- `renew-before-seconds`: integer seconds, `1..=3600`, default `20`. A dynamic Edge starts lease renewal on the ADDRESS lane of the established session as lease expiry approaches; new durable client state is persisted before the session binding advances. Release or lease expiry triggers the corresponding cleanup.
- `route-grant`: optional base64 `RouteGrant` envelope. It forms an all-three-or-none group with `route-grant-authorization` (base64 root authorization candidate) and `route-grant-mldsa65` (lowercase hex root-authorization signatures). Write all four when supplying signed route authorization, or omit all four: then only the overlay route named by the root-signed network policy is installed, and any other prefix still needs a `RouteGrant`. Material is issued by the network's RouteAuthority.
- At runtime the root authorization signature and scope are re-verified, and `ManagementTrust` verifies the `RouteGrant` dual signatures, `RouteAuthority` issuer authority, validity window and canonical IPv4 prefix before deriving a route plan. Default routes (`0.0.0.0/0`) are never installed for forwarding.

### `[routing]`

`[routing]` expresses local route intent alongside signed route authorization:

- `accept-overlay` (bool, default `false`): accept overlay-covering route intent.
- `accept` / `advertise` (arrays of canonical IPv4 CIDRs, host bits zero, prefix `8..=32`, at most 64 each, no duplicates; default empty): prefixes the node wants to receive/accept or advertise. Installed routes are the **sub-prefix intersection** of local `accept` and the verified `RouteGrant` prefix (narrowing whichever side is wider, refusing disjoint sets), bound to the session's subject `device_id` for both static and dynamic Edges.
- `allow-default` must stay `false` (`true` is `E_DEFAULT_ROUTE_UNSUPPORTED`); `0.0.0.0/0` is refused by the prefix lower bound (`E_ROUTE_PREFIX`).

Installed addresses and routes are owned by a session-bound Linux guard (`LinuxNetGuard`) with transactional install, rollback and cleanup on exit. Every `<...>` value in production must come from material signed by the administrator for the same network, Core and Edge identity. `config check` validates structure only; signature verification runs during `boreas <config>` startup.

## Enrollment

The exact coupling between `[enrollment]` and `[node].enrollment-grant`
(`enrollment()` in `schema.rs` + `parse_core_document`):

- Requires `enabled = true` **and** `mode = "online"` **and** the presence of
  `[node].enrollment-grant`.
- `state` (a single relative journal filename, ≤64 bytes, no separators/parent
  directory/hidden names), `csr-pop` (the closed-set opt-in
  `"mldsa65-pkcs10"`; any other value is refused; the retired `csr-pop-oid`
  key is an unknown field with no alias)
  and `identity-ttl-seconds` (60..=86400) are all required when
  `enabled = true ∧ mode = "online"`.
- `enabled = false` with `state`/`csr-pop`/`identity-ttl-seconds` set →
  `E_UNUSED_SECRET`; `enabled = false` with `[node].enrollment-grant` →
  `E_UNUSED_SECRET`; `enabled = true` without `mode = "online"` (including an
  omitted `mode`) → `E_ENUM`; `enabled = true ∧ mode = "online"` without
  `[node].enrollment-grant` → `E_MISSING_FIELD`.
- **Availability disclaimer**: the current startup/material path refuses
  `enrollment.enabled = true` unless the online enrollment service is provisioned.
  Standard offline-provisioned deployments keep `enabled = false`; issuance and material layout are covered in the [identity and network materials](../enrollment/README.en.md).

## Common misconfigurations

| Symptom | Likely cause |
|---|---|
| `check` reports an unknown field | Typos/case, or a field in the wrong role/level |
| `check` reports a bad address/prefix | Missing `/32`, non-zero host bits, hostname as bind, port 0 |
| `check` passes but startup fails on material | `[hop]` decode failed (base64/hex/PEM, missing key, root-pin mismatch) |
| Startup fails on signature/authorization | Bad signature, expired, wrong grant scope, static assignment covers the wrong address |
| WSS connects but Edge cannot | `advertise` vs `endpoint` host/path mismatch; cert SAN does not cover the hostname; proxy rewrote Upgrade |
| Hostname resolves to nothing / wrong Core | DNS A/AAAA/CNAME does not point at a reachable Core; verify with system tools first |
| Browser page works but tunnel does not | The page is unrelated to the tunnel; check `[hop]` signatures, policy, address material, HELLO identity |
| Session connects but business traffic does not flow | Check `business.enabled = true` on both ends, allowed port lists and source/destination port matching, installed TUN addresses/routes, and RouteGrant validity |
| Dynamic allocation fails | Check Core `addressing.dynamic = true` and non-empty `pool`, all 21 dynamic `[hop]` keys on both sides from the same directory/fence/epoch, matching Edge device private keys, and accurate system clocks |

## References

- [v4 configuration contract](../config-v4-contract.en.md)
- [Core and Edge deployment](../deployment/README.en.md)
- [Identity and network materials](../enrollment/README.en.md)

## Notes

- Every fake value in the samples is a **fixture-only placeholder**: structurally
  valid, not runnable, and not a key, password or encoding claim.
- Every key named in this page has been verified against `schema.rs`,
  `material.rs`, `canonical.rs`, `cli.rs` and the `schema/tests.rs` fixtures at
  source commit `8bdfecf`. Status claims (e.g. "fallback-page is implemented",
  "dynamic addressing and `[business]` forwarding") were verified against the
  current implementation including PR #11, not the plan.
