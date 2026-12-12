# DeviceIdentity / signed ADDRESS candidate increment

## Scope and non-claims

This branch is a **development candidate, not production dynamic addressing and
not a frozen interoperability profile**. It adds independently testable pieces:
root-delegated DeviceIdentity, a self-describing dual-signed device lease ACK,
strict ADDRESS messages, and real durable allocator snapshots. It does not
install an interface address or route, enroll a device, or open the CLI startup
revocation gate.

`revocation_reconciled` remains fail-closed. A valid signature proves only the
signed object/key binding. It is not possession by itself, current access,
freshness, revocation reconciliation, an Attachment, an address claim or a
forwarding permit. No module accepts a peer-provided DeviceIdentity public key
as a substitute for NetworkRoot verification.

## Candidate wire encodings

The lifecycle registers identity framing but does not assign all numeric CBOR
keys or this ACK's wire schema. These choices require review and version freeze
before cross-implementation deployment.

* `boreas-proto::next_device_identity` uses deterministic CBOR. The outer map
  binds network, type/profile, IA key ID/generation, independently expected IA
  authorization epoch, Device subject, sequence, half-open validity, optional
  previous hash, body and empty extensions. The body binds device ID/generation,
  home Core, Edge role, raw Ed25519[32], raw ML-DSA-65[1952], policy epoch and
  opaque scope. TBS <= 4096 bytes; envelope <= 8192 bytes. Signature input is
  `BOREAS-NEXT-IDENTITY\0 || u16be(1) || 01 || u64be(tbs_len) || tbs`.
* `boreas-proto::next_device_lease_ack` is a separate candidate profile. Its
  canonical 210-byte, 13-entry CBOR map binds network, policy digest, subject,
  Attachment, allocator Core and generation, allocator epoch, lease ID/epoch,
  session, IPv4 address, correlation nonce and SHA-256 of the exact signed lease
  envelope. The signature input uses `BOREAS-V4-DEVICE-LEASE-ACK\0`, version 1,
  local object type 1 and `u64be(tbs_len)`. Both signatures cover the same bytes.
* ADDRESS `SignedAck` tag 7 carries the exact TBS as well as both signatures.
  Its outer routing fields must equal the signed TBS. `AckResult` tag 6 is only
  a same-authenticated-channel result after durable ACTIVE commit, not a signed
  standalone authorization object. Legacy unsigned `Ack` tag 3 remains decodable
  but is rejected by dispatch and cannot activate a lease.

Fixed byte vectors cover identity with and without a previous-object hash and
the complete ACK TBS. They are checked against `include_bytes!`, not generated
by the Rust implementation during the assertion. These are stability vectors,
not a claim of independent protocol standardization.

## Verification and persistence boundaries

* Identity issuance checks both IA private keys against the independently
  verified NetworkRoot grant and re-verifies the result. The caller must perform
  enrollment authentication, both-key PoP, scope/ACL checks, durable generation
  reservation and current signer checks. `provision_local` binds both locally
  generated private keys but performs no filesystem I/O.
* ACK verification reconstructs the expected body from the already persisted,
  dual-verified lease, current Attachment and directory. It compares exact TBS,
  checks identity/device generation, policy/root/session/attachment bindings,
  time and both real device signatures. Only then does it create the private
  `VerifiedDeviceAck` token accepted by `Allocator::acknowledge`; no public
  bare-`LeaseAck` production activation path exists.
* `dispatch_verified` still calls the request-bound `AddressAuthority` for every
  certificate read and ACK transition. That gate checks the exact request,
  current deny index, revocation-log local consistency, directory/fence and a
  caller-provided `CurrentState`. The test `CurrentState` is explicitly a test
  double. Production must supply an authenticated, reconciled, rollback-safe
  implementation and serialize its check through commit and actual publication.
* File-backed tests cover COMMITTED and ACTIVE exact certificate/ACK records,
  idempotent signed ACK, renewal's new epoch and new signed ACK, release to
  QUARANTINED, live-gate denial and store/checkpoint failures. Recovery decodes
  all facts but intentionally quarantines old sessions and drops their live ACK
  authority; it does not resurrect an old transport as ACTIVE. Persisted ACK
  labels cannot be silently replaced for the same live binding.

## Validation

No cargo/rustc is run on the Android working host. The registered `rust-tls`
workflow has an opt-in `identity_only` dispatch input. Its independent job pins
OpenSSL 4.1.1, checks out the exact dispatched SHA, runs protocol vector/codec
tests, all PKI tests with real Ed25519 and ML-DSA-65, strict PKI/proto Clippy,
and exactly one authenticated same-session ADDRESS stream test. The command
asserts `running 1 test` and `1 passed`, so zero-test filtering cannot pass.

The authoritative result and test counts are the GitHub Actions logs for the
final commit, not this design document. Earlier failed/cancelled runs are not
passing evidence. A green increment does not imply that unrelated pre-existing
workspace/WS redirect tests or full production acceptance passed.

## Remaining production work

1. Freeze/review the candidate wire assignments and provide genuinely
   independent cross-implementation cryptographic vectors/interoperability.
   The reused dynamic-lease certificate binds the verified Attachment digest,
   but is not yet the lifecycle's complete explicit AddressLease field profile
   (including its independent access/attach epoch fields); do not treat its
   fixed binary layout as that frozen object.
2. Implement secure key generation, enrollment/PoP, atomic provisioning and
   protected private-key storage. No CLI material/config identity loading is
   implemented in this tree. Group identities and group ACK are also absent.
3. Wire device-primary + Core-co-signed ATTACH. Existing Core-only Attachment
   verification does not satisfy the lifecycle's complete two-party condition.
4. Construct the real current-state adapter: authenticated rollback-resistant
   generation/epoch/policy state, signer status, trusted time, continuous
   revocation reconciliation and one linearizable revocation/attachment/queue/
   commit/send fence. Do not convert a local checkpoint or a valid signature
   into proof of remote freshness.
5. Connect a production ADDRESS owner to the authenticated stream and allocator;
   drive the full request/response state machine, durable client ACK-before-send,
   client restart/replay handling, ACK-result correlation, renewal and release.
   The byte-stream test alone is not an allocator listener or client runtime.
6. Install/remove actual addresses/routes and gate TUN/packet queues through
   current authority. Prove crash cleanup, old-generation isolation, multi-Core
   fencing and no stale queued I/O before advertising ADDRESS_READY/ACTIVE.
7. Keep `DynamicEdgeUnsupported` and startup failure closed until those pieces
   pass the full relevant CI and real-node acceptance. This branch neither
   merges main nor authorizes a release.
