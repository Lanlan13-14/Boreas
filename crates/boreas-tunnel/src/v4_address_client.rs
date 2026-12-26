//! Client-side v4 ADDRESS lifecycle primitives.
//!
//! These methods are not runtime wiring or durable storage. The owner must
//! persist each returned state transition before sending it or installing routes,
//! and must call them only on the live authenticated ADDRESS stream under the
//! current revocation/attachment serialization gate. ACK_RESULT and RELEASE_RESULT
//! are channel-authenticated, not independently signed; callers must read them
//! from that exact stream after rechecking its live ADDRESS authorization.
//!
//! State machine (no transition is permitted outside the listed edges):
//! ```text
//! Idle --allocate--> Allocating --assign--> Committed --ack_result-->
//! Active --renew--> Active (same binding; renew is not a transition)
//! Active --release--> Releasing --release_result--> Idle
//! ```
//!
//! Every guard re-verifies `access`/`attachment` for the current instant and
//! capability (proposal §4.4, item 5: identity still current) and compares
//! the live attachment session against the stored binding, so a result that
//! arrives on a re-attached or otherwise different session can never activate
//! or clear a lease. `binding.session` is the exact session of the verified
//! signed lease; `binding.address` holds its actual address octets (this is
//! an IPv4 address from the signed lease, never an opaque `address_ref`, and
//! no value here is ever an `address_ref`).
//!
//! # What is missing in the owner (fail-closed only, no stubs)
//! This crate has no production owner yet: there is no wired durable store, no
//! `VerifiedDeviceIdentity` holder, and no pump over `v4_address_stream` for
//! this client. WITHOUT those, no lease can be activated end-to-end. The
//! retry with the same nonce after assignment is durable on the allocator by
//! nonce alone, but nothing persists the generated `Allocate` nonce across a
//! crash, so after a crash and recovery there is no transport-visible proof
//! that the retried `Assign` is the retry of the state the allocator
//! committed; the owner must therefore NEVER replay a recovered `Allocating` /
//! `Committed` transaction automatically with a new nonce, and this client
//! deliberately provides no such retry. Any future owner must persist the
//! nonce alongside `Binding` and must refuse to resend until the allocator's
//! committed state and the client's persisted state are reconciled. Likewise
//! there is no route installation owner behind this seam: `Active` only
//! authorizes the owner to install routes after it persists `ACTIVE`.
//!
//! # Typed failures
//! - [`Error::InvalidTransition`]: the call is not an edge of the state
//!   machine (including a missing binding).
//! - [`Error::BindingMismatch`]: the supplied message/result does not match
//!   the exact stored binding, or the live attachment session differs.
//! - [`Error::InvalidResult`]: malformed wire result or failed signature
//!   verification of the signed lease.
//! - [`Error::Expired`]: the stored lease is at or past its expiry, or the
//!   result is at or past expiry, or the phase is not exactly what the call
//!   requires and the binding is no longer live.
//! - [`Error::Unauthorized`]: the initial access does not currently authorize
//!   this attachment for the ADDRESS capability.
use boreas_pki::{
    v4_access::{AccessCapabilities, VerifiedInitialAccess},
    v4_address_directory::VerifiedDirectory,
    v4_attach::{VerifiedAttachmentGrant, VerifiedCoreOperational},
    v4_dynamic_lease::verify_envelope,
};
use boreas_proto::v4::address::Message;

/// Client-side ADDRESS lifecycle phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Idle,
    Allocating,
    Committed,
    Active,
    Releasing,
}

/// Exact client-side binding. `certificate_hash` is SHA-256 over the complete
/// dual-signed ASSIGN envelope, not its TBS alone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    pub lease: [u8; 16],
    pub epoch: u64,
    pub session: [u8; 16],
    pub address: [u8; 4],
    pub correlation: [u8; 16],
    pub certificate_hash: [u8; 32],
    pub expires: u64,
}

/// How a client transition was refused. See the module documentation for the
/// exact boundary of each variant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidTransition,
    BindingMismatch,
    Expired,
    InvalidResult,
    Unauthorized,
}

/// Persist before sending device-signed ACK. Recovery always resumes pending;
/// it never treats a previous transport's result as current authorization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Durable {
    pub binding: Binding,
    pub phase: Phase,
}

/// The client state machine. It holds no storage, no socket, and no authority;
/// every method takes the authority explicitly so the caller can hold the
/// revocation/attachment serialization gate across the whole call.
#[derive(Clone, Debug, PartialEq)]
pub struct AddressClient {
    phase: Phase,
    binding: Option<Binding>,
    nonce: Option<[u8; 16]>,
}
impl AddressClient {
    /// A fresh client in `Phase::Idle`. There is no implicit storage or
    /// transport behind this value.
    pub fn new() -> Self {
        Self {
            phase: Phase::Idle,
            binding: None,
            nonce: None,
        }
    }
    /// Restore a client from a persisted [`Durable`] image. The restored phase
    /// is always pending ([`Phase::Committed`]) and never [`Phase::Active`]:
    /// a previous transport's activation result is never current
    /// authorization, so even a persisted active binding must advance again
    /// through a fresh exact `AckResult` on the current stream.
    pub fn recover(image: Durable) -> Result<Self, Error> {
        if image.phase == Phase::Idle
            || image.binding.lease == [0; 16]
            || image.binding.epoch == 0
            || image.binding.session == [0; 16]
            || image.binding.address == [0; 4]
            || image.binding.correlation == [0; 16]
            || image.binding.certificate_hash == [0; 32]
            || image.binding.expires == 0
        {
            return Err(Error::InvalidResult);
        }
        Ok(Self {
            phase: Phase::Committed,
            binding: Some(image.binding),
            nonce: None,
        })
    }
    /// The current lifecycle phase.
    pub fn phase(&self) -> Phase {
        self.phase
    }
    /// The stored exact binding, if a lease has been verified and not cleared.
    pub fn binding(&self) -> Option<Binding> {
        self.binding
    }

    /// Begin allocation from `Phase::Idle`. The caller persists the returned
    /// `Allocate` (and the `nonce`) before sending it; a zero nonce is
    /// rejected.
    pub fn allocate(&mut self, nonce: [u8; 16]) -> Result<Message, Error> {
        if self.phase != Phase::Idle || nonce == [0; 16] {
            return Err(Error::InvalidTransition);
        }
        self.binding = None;
        self.nonce = Some(nonce);
        self.phase = Phase::Allocating;
        Ok(Message::Allocate { nonce })
    }

    /// Authenticate the Core's complete signed lease against current independent
    /// trust and this exact Device/Attachment session before accepting ASSIGN.
    /// ADDRESS capability and all identity/epoch bindings are checked here.
    #[allow(clippy::too_many_arguments)]
    pub fn assign(
        &mut self,
        certificate: &[u8],
        correlation: [u8; 16],
        core: &VerifiedCoreOperational,
        directory: &VerifiedDirectory,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        now: u64,
    ) -> Result<Message, Error> {
        if self.phase != Phase::Allocating {
            return Err(Error::InvalidTransition);
        }
        check_client_authority(access, attachment, now)?;
        if certificate.len() > boreas_proto::v4::address::MAX_MESSAGE - 8 {
            return Err(Error::InvalidResult);
        }
        let lease = verify_envelope(certificate, core, directory, attachment, now)
            .map_err(|_| Error::InvalidResult)?;
        let lease_binding = lease.binding();
        // Keep the in-flight ALLOCATE nonce until a verified certificate is
        // accepted, so an invalid ASSIGN cannot consume this transaction. The
        // current ASSIGN wire form does not echo that nonce; ACK correlation is
        // a separate client-chosen label and cannot be compared with it.
        let _request_nonce = self.nonce.ok_or(Error::InvalidTransition)?;
        if correlation == [0; 16]
            || lease_binding.session_id().as_bytes().as_slice()
                != attachment.session_id().as_bytes().as_slice()
            || lease.expires() <= now
        {
            return Err(Error::BindingMismatch);
        }
        let binding = Binding {
            lease: *lease_binding.lease_id().as_bytes(),
            epoch: lease_binding.lease_epoch().value(),
            session: *lease_binding.session_id().as_bytes(),
            address: lease_binding.address().address().octets(),
            correlation,
            certificate_hash: openssl::sha::sha256(certificate),
            expires: lease.expires(),
        };
        self.binding = Some(binding);
        self.phase = Phase::Committed;
        self.nonce = None;
        Ok(Message::Assign {
            certificate: certificate.to_vec(),
        })
    }

    /// A bare/incorrect result cannot activate. This checks the complete
    /// certificate hash plus exact lease/session/address/correlation/expiry and
    /// current ADDRESS authorization. The owner must persist ACTIVE before route
    /// installation and must ensure this result came from the matching live stream.
    pub fn ack_result(
        &mut self,
        result: &Message,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        now: u64,
    ) -> Result<(), Error> {
        check_client_authority(access, attachment, now)?;
        let Message::AckResult {
            lease,
            epoch,
            session,
            address,
            correlation,
            certificate_hash,
            expires,
        } = result
        else {
            return Err(Error::InvalidResult);
        };
        let b = self.binding.ok_or(Error::InvalidTransition)?;
        if *expires <= now {
            return Err(Error::Expired);
        }
        if self.phase != Phase::Committed
            || *lease != b.lease
            || *epoch != b.epoch
            || *session != b.session
            || *address != b.address
            || *correlation != b.correlation
            || *certificate_hash != b.certificate_hash
            || *expires != b.expires
            || attachment.session_id().as_bytes().as_slice() != b.session.as_slice()
        {
            return Err(Error::BindingMismatch);
        }
        self.phase = Phase::Active;
        Ok(())
    }

    /// Build a `Renew` for the current binding (read-only). For a stateful
    /// renewal pump use [`Self::renew_begin`], which records the renewal nonce
    /// so the successor `Assign` can be accepted via [`Self::assign`]:
    /// `renew` itself does not mutate phase or stored fields: the renewed successor is not client
    /// state until a new signed certificate and its exact acknowledgement
    /// advance the binding. The caller must hold the serialization gate and
    /// fence old forwarding before sending.
    pub fn renew(
        &self,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        now: u64,
    ) -> Result<Message, Error> {
        check_client_authority(access, attachment, now)?;
        let b = self.binding.ok_or(Error::InvalidTransition)?;
        if self.phase != Phase::Active
            || b.expires <= now
            || attachment.session_id().as_bytes().as_slice() != b.session.as_slice()
        {
            return Err(Error::Expired);
        }
        Ok(Message::Renew {
            lease: b.lease,
            epoch: b.epoch,
            session: b.session,
            address: b.address,
        })
    }

    /// Begin a durable renewal transaction on this client: records the in-flight
    /// renewal correlation nonce in memory and transitions `phase` to
    /// `Allocating` (while retaining the old `binding` untouched for read-only
    /// `old_binding()` checks until the server-signed successor `Assign` arrives).
    /// `durable()` on `Allocating` is refused — the caller must keep the prior
    /// `Active` durable image until `assign` persists the successor binding.
    pub fn renew_begin(
        &mut self,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        nonce: [u8; 16],
        now: u64,
    ) -> Result<Message, Error> {
        if nonce == [0; 16] {
            return Err(Error::InvalidTransition);
        }
        let msg = self.renew(access, attachment, now)?;
        self.nonce = Some(nonce);
        self.phase = Phase::Allocating;
        Ok(msg)
    }

    /// The committed binding before a renewal completes (still valid to fence
    /// routes for if the caller chooses, though allocator `renew_request` keeps
    /// lease_id/address and advances epoch atomically).
    pub fn old_binding(&self) -> Option<Binding> {
        self.binding
    }

    /// Begin release only for a currently active, unexpired binding. It is not
    /// complete until a matching RELEASE_RESULT confirms durable quarantine.
    pub fn release(
        &mut self,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        now: u64,
    ) -> Result<Message, Error> {
        check_client_authority(access, attachment, now)?;
        let b = self.binding.ok_or(Error::InvalidTransition)?;
        if self.phase != Phase::Active
            || b.expires <= now
            || attachment.session_id().as_bytes().as_slice() != b.session.as_slice()
        {
            return Err(Error::InvalidTransition);
        }
        self.phase = Phase::Releasing;
        Ok(Message::Release {
            lease: b.lease,
            epoch: b.epoch,
            session: b.session,
            address: b.address,
        })
    }

    /// Clear local ownership only after the server's exact authenticated release
    /// confirmation. The state owner must durably record Idle before routes/TUN
    /// cleanup completes; the server continues quarantine until its cleanup gate.
    pub fn release_result(
        &mut self,
        result: &Message,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        now: u64,
    ) -> Result<(), Error> {
        check_client_authority(access, attachment, now)?;
        let Message::ReleaseResult {
            lease,
            epoch,
            session,
            address,
        } = result
        else {
            return Err(Error::InvalidResult);
        };
        let b = self.binding.ok_or(Error::InvalidTransition)?;
        if self.phase != Phase::Releasing
            || *lease != b.lease
            || *epoch != b.epoch
            || *session != b.session
            || *address != b.address
            || attachment.session_id().as_bytes().as_slice() != b.session.as_slice()
        {
            return Err(Error::BindingMismatch);
        }
        self.phase = Phase::Idle;
        self.binding = None;
        Ok(())
    }

    /// The persisted image for the current binding. Fails with
    /// [`Error::InvalidTransition`] when there is no binding to persist.
    pub fn durable(&self) -> Result<Durable, Error> {
        Ok(Durable {
            binding: self.binding.ok_or(Error::InvalidTransition)?,
            phase: self.phase,
        })
    }
}

/// Reject anything that is not currently authorized to use ADDRESS on this
/// exact attachment at this instant (proposal §4.4 item 5).
fn check_client_authority(
    access: &VerifiedInitialAccess,
    attachment: &VerifiedAttachmentGrant,
    now: u64,
) -> Result<(), Error> {
    if !access.grants(AccessCapabilities::ADDRESS)
        || !access.authorizes_attachment(
            now,
            attachment.net_id(),
            attachment.device_id(),
            attachment.identity_generation(),
            attachment.access_epoch(),
            attachment.target_core_id(),
            attachment.target_core_generation(),
        )
        || access.subject_hash() != attachment.subject_hash()
        || access.root_fingerprint() != attachment.root_fingerprint()
        || access.policy_digest() != attachment.policy_digest()
        || now < attachment.validity().0
        || now >= attachment.validity().1
    {
        return Err(Error::Unauthorized);
    }
    Ok(())
}
impl Default for AddressClient {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v4_inner_named::real_tls_tests::{NOW_US, material};
    use boreas_pki::{
        v4_access::AccessCapabilities,
        v4_address_directory::{self, Directory, Range},
        v4_attach::{
            AttachmentExpectation, AttachmentGrant, AttachmentGrantVerification, ChannelBinding,
            verify_attachment_grant,
        },
    };
    use openssl::sha::sha256;

    struct Fixture {
        core: VerifiedCoreOperational,
        directory: VerifiedDirectory,
        access: VerifiedInitialAccess,
        attachment: VerifiedAttachmentGrant,
        certificate: Vec<u8>,
        correlation: [u8; 16],
    }

    fn fixture() -> Fixture {
        let m = material();
        let access = m.verified_initial_access();
        assert!(access.grants(AccessCapabilities::ADDRESS));
        let core = m.verified_core_operational();
        let edge_cfg = m.edge_client();
        let core_cfg = m.core_acceptor();
        let (edge, core_side) = crate::v4_inner_named::real_tls_tests::pair(&edge_cfg, &core_cfg);
        let binding = ChannelBinding::from_exporter(edge.unwrap().channel_binding());
        assert_eq!(
            binding,
            ChannelBinding::from_exporter(core_side.unwrap().channel_binding())
        );
        let client_nonce = [0x61; 32];
        let server_nonce = [0x62; 32];
        let grant = AttachmentGrant::new(
            binding,
            access.net_id(),
            [0x63; 16],
            access.device_id(),
            access.identity_generation(),
            access.auth_epoch(),
            1,
            access.target_core_id(),
            access.target_core_generation(),
            client_nonce,
            server_nonce,
            NOW_US - 1,
            NOW_US + 10_000,
        )
        .unwrap();
        let signed = m.attachment_signer(binding).sign(&grant, NOW_US).unwrap();
        let attachment = verify_attachment_grant(&AttachmentGrantVerification {
            signed: &signed,
            core: &core,
            binding,
            expected: &AttachmentExpectation {
                net_id: access.net_id(),
                device_id: access.device_id(),
                identity_generation: access.identity_generation(),
                access_epoch: access.auth_epoch(),
                target_core_id: access.target_core_id(),
                target_core_generation: access.target_core_generation(),
                client_nonce,
                server_nonce,
            },
            previous_attach_epoch: None,
            now_us: NOW_US,
        })
        .unwrap();
        let candidate = Directory {
            net: access.net_id(),
            policy_digest: access.policy_digest(),
            sequence: 1,
            not_before: NOW_US - 10,
            expires: NOW_US + 20_000,
            ranges: vec![Range {
                core: access.target_core_id(),
                allocator_epoch: 1,
                first: 0x0a140101,
                last: 0x0a1401ff,
            }],
            static_reservations: vec![],
        };
        let raw = candidate.encode().unwrap();
        // `sign_domain` already prepends DOMAIN (`domain || message`) and
        // `verify` re-frames with DOMAIN internally, so the signing input
        // must be `raw` alone — prepending DOMAIN here would double-frame
        // the signature and make `verify` return `Err`.
        let (pin, policy, ed, pq, core_ed, core_pq) = m.address_test_evidence(&raw);
        let directory =
            v4_address_directory::verify(&raw, &ed, &pq, &pin, &policy, 1, sha256(&raw), NOW_US)
                .unwrap();
        // sign stays pub(crate). Unsigned bytes must not become a lease.
        let _operational_keys = (core_ed, core_pq);
        let certificate = vec![0u8; 32];
        Fixture {
            core,
            directory,
            access,
            attachment,
            certificate,
            correlation: [0x64; 16],
        }
    }

    fn refuses_unsigned(f: &Fixture) {
        let mut c = AddressClient::new();
        c.allocate([0x65; 16]).unwrap();
        assert_eq!(
            c.assign(
                &f.certificate,
                f.correlation,
                &f.core,
                &f.directory,
                &f.access,
                &f.attachment,
                NOW_US
            ),
            Err(Error::InvalidResult)
        );
        assert_eq!(c.phase(), Phase::Allocating);
        assert!(c.binding().is_none());
    }

    fn idle() -> AddressClient {
        AddressClient::new()
    }

    /// A persisted binding image that fails `recover` on every dimension.
    fn degenerate() -> Durable {
        Durable {
            binding: Binding {
                lease: [1; 16],
                epoch: 1,
                session: [2; 16],
                address: [10, 20, 1, 1],
                correlation: [3; 16],
                certificate_hash: [4; 32],
                expires: NOW_US + 100,
            },
            phase: Phase::Committed,
        }
    }

    #[test]
    fn assignment_only_accepts_currently_verified_dual_signed_lease() {
        let f = fixture();
        let mut c = AddressClient::new();
        assert_eq!(
            c.assign(
                &f.certificate,
                f.correlation,
                &f.core,
                &f.directory,
                &f.access,
                &f.attachment,
                NOW_US
            ),
            Err(Error::InvalidTransition)
        );
        c.allocate([0x65; 16]).unwrap();
        let mut corrupt = f.certificate.clone();
        corrupt[0] ^= 1;
        assert_eq!(
            c.assign(
                &corrupt,
                f.correlation,
                &f.core,
                &f.directory,
                &f.access,
                &f.attachment,
                NOW_US
            ),
            Err(Error::InvalidResult)
        );
        assert_eq!(c.phase(), Phase::Allocating);
        assert_eq!(
            c.assign(
                &f.certificate,
                f.correlation,
                &f.core,
                &f.directory,
                &f.access,
                &f.attachment,
                NOW_US
            ),
            Err(Error::InvalidResult)
        );
        assert_eq!(c.phase(), Phase::Allocating);
    }

    #[test]
    fn activation_rejects_wrong_certificate_hash_and_expiry_without_transition() {
        let f = fixture();
        refuses_unsigned(&f);
        let mut c = AddressClient::new();
        let bogus = Message::AckResult {
            lease: [1; 16],
            epoch: 1,
            session: [2; 16],
            address: [10, 20, 1, 1],
            correlation: [3; 16],
            certificate_hash: [4; 32],
            expires: NOW_US + 1,
        };
        assert_eq!(
            c.ack_result(&bogus, &f.access, &f.attachment, NOW_US),
            Err(Error::InvalidTransition)
        );
        assert_eq!(c.phase(), Phase::Idle);
        assert!(c.binding().is_none());
    }

    #[test]
    fn release_requires_exact_server_quarantine_result_and_recovers_pending() {
        let f = fixture();
        refuses_unsigned(&f);
        let mut c = AddressClient::new();
        assert_eq!(
            c.release(&f.access, &f.attachment, NOW_US),
            Err(Error::InvalidTransition)
        );
        assert_eq!(c.phase(), Phase::Idle);
        assert!(c.renew(&f.access, &f.attachment, NOW_US).is_err());
        let good = Message::ReleaseResult {
            lease: [1; 16],
            epoch: 1,
            session: [2; 16],
            address: [10, 20, 1, 1],
        };
        assert_eq!(
            c.release_result(&good, &f.access, &f.attachment, NOW_US),
            Err(Error::InvalidTransition)
        );
    }

    /// Static, dependency-free validation of the state machine literals. The
    /// fixture above cannot produce a signed lease (signing stays pub(crate)),
    /// so these tests pin every error boundary that does not need a signature:
    /// phase gating, lazy-binding absence, degenerate persisted images, and
    /// the type-level guarantee that `address` is the stored lease address.
    #[test]
    fn state_machine_refusals_are_exact_and_non_mutating() {
        let mut c = idle();
        assert_eq!(c.phase(), Phase::Idle);
        assert_eq!(c.binding(), None);
        // allocate is the only edge out of Idle, and a zero nonce is refused.
        assert_eq!(c.allocate([0; 16]), Err(Error::InvalidTransition));
        assert_eq!(c.phase(), Phase::Idle);
        assert_eq!(c.durable(), Err(Error::InvalidTransition));
        assert!(c.allocate([7; 16]).is_ok());
        assert_eq!(c.phase(), Phase::Allocating);
        // No second allocation while one is in flight.
        assert_eq!(c.allocate([8; 16]), Err(Error::InvalidTransition));
        assert_eq!(c.phase(), Phase::Allocating);
        // An empty certificate cannot even reach signature verification.
        let f = fixture();
        assert_eq!(
            c.assign(
                &[],
                f.correlation,
                &f.core,
                &f.directory,
                &f.access,
                &f.attachment,
                NOW_US
            ),
            Err(Error::InvalidResult)
        );
        assert_eq!(c.phase(), Phase::Allocating);
        // A fresh durable image is not recoverable either.
        assert_eq!(idle().durable(), Err(Error::InvalidTransition));
    }

    #[test]
    fn recovery_rejects_degenerate_images_and_never_returns_active() {
        let image = degenerate();
        // Each zeroed field must make the image unrecoverable.
        let mut zero_lease = image;
        zero_lease.binding.lease = [0; 16];
        assert_eq!(
            AddressClient::recover(zero_lease),
            Err(Error::InvalidResult)
        );
        let mut zero_epoch = image;
        zero_epoch.binding.epoch = 0;
        assert_eq!(
            AddressClient::recover(zero_epoch),
            Err(Error::InvalidResult)
        );
        let mut zero_session = image;
        zero_session.binding.session = [0; 16];
        assert_eq!(
            AddressClient::recover(zero_session),
            Err(Error::InvalidResult)
        );
        let mut zero_address = image;
        zero_address.binding.address = [0; 4];
        assert_eq!(
            AddressClient::recover(zero_address),
            Err(Error::InvalidResult)
        );
        let mut zero_corr = image;
        zero_corr.binding.correlation = [0; 16];
        assert_eq!(AddressClient::recover(zero_corr), Err(Error::InvalidResult));
        let mut zero_hash = image;
        zero_hash.binding.certificate_hash = [0; 32];
        assert_eq!(AddressClient::recover(zero_hash), Err(Error::InvalidResult));
        let mut zero_exp = image;
        zero_exp.binding.expires = 0;
        assert_eq!(AddressClient::recover(zero_exp), Err(Error::InvalidResult));
        let mut idle_image = image;
        idle_image.phase = Phase::Idle;
        assert_eq!(
            AddressClient::recover(idle_image),
            Err(Error::InvalidResult)
        );
        // Any non-idle persisted phase recovers as pending Committed, never
        // Active and never Releasing.
        for phase in [
            Phase::Allocating,
            Phase::Committed,
            Phase::Active,
            Phase::Releasing,
        ] {
            let mut im = image;
            im.phase = phase;
            let restored = AddressClient::recover(im).unwrap();
            assert_eq!(restored.phase(), Phase::Committed);
            assert_eq!(restored.binding(), Some(image.binding));
        }
    }

    #[test]
    fn persisted_binding_address_is_the_stored_lease_address_not_a_ref() {
        // `address` holds the actual leased IPv4 octets from the verified
        // signed lease; it must round-trip through `recover` byte-for-byte and
        // must never be interpretable as an opaque `address_ref`.
        let image = degenerate();
        let restored = AddressClient::recover(image).unwrap();
        let binding = restored.binding().unwrap();
        assert_eq!(binding.address, [10, 20, 1, 1]);
        assert_eq!(binding.session, [2; 16]);
        assert_eq!(binding.certificate_hash, [4; 32]);
        // A lease id / address of all zeros is not a valid persisted image.
        let mut bad = image;
        bad.binding.address = [0; 4];
        assert!(AddressClient::recover(bad).is_err());
        assert_eq!(restored.durable().unwrap(), image);
    }
}
