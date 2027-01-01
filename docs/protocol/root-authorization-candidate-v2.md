# RootAuthorization candidate v2 — ML-DSA-65 only (not frozen)

**Status:** implementation candidate for the P01/P03 vertical slice; not a protocol freeze. The
master plan and runtime contract remain authoritative, and this document does not mark either
complete. `boreas-proto::objects` currently defines management objects such as NodeIdentity and
RouteGrant, but contains no `RootAuthorization` object, parser, encoder, or wire fixture. This
candidate is therefore separate from (and not a parallel redefinition of) an existing proto type.
It must be reconciled with the provisioning/genesis and chain schema before any freeze.

## Candidate authorization object

A canonical CBOR map using unsigned integer keys in ascending order, definite lengths only,
shortest integer encodings, no duplicate keys, and no trailing bytes. Schema version is 2 (ML-DSA-65 only; v1 dual Ed25519+ML-DSA candidates are rejected, never reinterpreted).
Candidate fields (keys 0–12, matching the unsigned-integer-key/shortest-head discipline in `management-objects-v1.md`; this independent provisioning object does not claim to be a `ManagementObject`):

| Key | Value |
|---|---|
| 0 | schema version `2` |
| 1 | `net_id`, exactly 16 bytes |
| 2 | issuer key ID, 1–64 bytes |
| 3 | issuer generation, positive unsigned integer |
| 4 | purpose: Identity=1, Route=2, Status=3, CoreOperational=4 |
| 5 | issuer ML-DSA parameter set, exactly `1` (ML-DSA-65); `2` (ML-DSA-87) and any other value reject |
| 6 | issuer ML-DSA SubjectPublicKeyInfo DER, at most 4096 bytes |
| 7 | scope encoded as a canonical CBOR byte string (purpose-specific shape below) |
| 8 | not-before Unix microseconds |
| 9 | expiry Unix microseconds; strictly greater than not-before |
| 10 | chain depth, exactly 1 in this candidate |
| 11 | may-delegate, CBOR simple boolean `false` (`0xf4`), exactly; integer `0` is not equivalent and is rejected |
| 12 | extensions, currently exactly an empty array (unknown critical extensions cannot be smuggled) |

The complete candidate is capped at 16 KiB. The bounded parser limits maps to 16 entries, arrays to
256 entries, and nesting to depth 8 (root depth 0); declared collection sizes are rejected before
allocation/iteration. Unknown fields, duplicate fields, malformed/noncanonical CBOR, duplicate scope
entries, invalid roles, invalid IDs, invalid prefixes, empty/oversized scopes,
and unknown critical extensions (if extensions are added by a future revision) reject. Purpose and
scope must agree. No chain traversal or delegated RootAuthorization issuance is accepted: chain
length is one direct NetworkRoot authorization, and transitive issuance is prohibited.

Scope shapes, themselves canonical CBOR:

* Identity: map `{0: [role...], 1: [home_core_id...]}`. Roles are Edge=1, Core=2,
  EnrollmentService=3; roles and core IDs are unique, nonempty, sorted ascending, and capped at 3 and 16.
* Route: array of at most 256 `[address_bytes, prefix_length]` pairs, strictly sorted by address bytes
  then prefix length; address is 4 or 16 bytes, prefix is in range, host bits zero, and a management consumer must enforce containment when
  authorizing a particular route.
* Status: empty map.
* CoreOperational: core ID integer in 1..=16.

## Signatures and trust input

The issuer authorization is signed by an independently provisioned, network-specific
`NetworkRootPin`, which contains only an ML-DSA-65 public key (no Ed25519 key). The distinct API type prevents
accidental in-process substitution of a `ReleaseRoot` value, but it cannot distinguish copied DER;
correct NetworkRoot provenance is an independent out-of-band provisioning responsibility. Signatures cover the exact complete
canonical candidate bytes, not a re-encoded replacement:

`b"BOREAS-ROOT-AUTHORIZATION-CANDIDATE-V2\0" || raw_candidate`

Only the root ML-DSA-65 signature (3309 bytes) is mandatory; there is no Ed25519 signature
and no ML-DSA-87 path. The root key must be parsed/type-checked as ML-DSA-65 by the
OpenSSL 3.5+ backend. Network ID, issuer ID/generation, delegated ML-DSA public key, purpose, scope,
and validity are bound by the signed raw bytes. Reject wrong network, not-yet-valid, expired,
key-type/parameter mismatch, or a failed signature. A v1 candidate (schema version 1, 14 keys
0..13 with an Ed25519 DER field at key 5) rejects at the field-count/version gates and is
never reinterpreted as v2. Verify network/purpose/scope/time policy
before invoking signature verification. No caller-provided boolean/verifier trait is trusted.

## Rust slice and limitations

With `boreas-pki/openssl-backend`, `root_authorization::verify(candidate, raw_candidate,
mldsa_signature, network_root_pin, expected_net_id, trusted_now_us)` yields a
private-field `VerifiedIssuerAuthorization`; the only export to `ManagementTrust` is the controlled
`issuer_record()` accessor. Without the feature the module is not compiled (and no success path is
available). The copied `IssuerRecord` does not carry validity, so this is not perpetual trust: a
consumer must retain/check `validity()` against trusted UTC at each admission and apply revocation /
current-generation state; never persist or treat the extracted record alone as permanently trusted.
Runtime must persist the root pin identity, verified candidate bytes/digest, issuer high-water
generation, revocation/watermark state, and replay evidence atomically before relying on it. The token
also does not implement root rotation, revocation, genesis
validation, a daemon, or durable storage. These are subsequent integration work.

The scoped code implements a bounded canonical candidate decoder/encoder and cryptographic
verification boundary, but this is not a frozen interoperability profile. Before protocol freeze,
clarify scope serialization and chain/root rotation semantics, and align the candidate package with
the provisioning contract. In particular, this direct-root-only slice rejects delegation and does
not implement sequence persistence, root rotation, revocation, or durable replay. A Rust test checks
the same fixed raw bytes as the independent structural RootAuthorization vectors in
`security-bindings-candidate-v2.json` (the fixture file itself is not yet loaded by Rust); its synthetic key byte strings are not DER and are decoded
for structure/re-encoding only, never accepted as cryptographic keys. The same fixture family checks
delegation `true` (CBOR `0xf5`) and integer-zero-instead-of-false rejection.
