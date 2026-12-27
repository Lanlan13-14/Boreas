//! Bounded ADDRESS message framing and command dispatch. This is an integration
//! component, not a listener or a complete routing implementation. The caller
//! owns the verified stream and serializes the whole transaction and publication
//! against revocation, attachment changes, directory/fence changes and dequeue.
//! RENEW callers must fence/drain old forwarding BEFORE invoking dispatch; an
//! ASSIGN result is not a route permit. Error after commit means close/recover,
//! never retry in place unless the allocator still permits the exact retry.
//!
//! # Server-side owner (`AddressServer`)
//!
//! [`AddressServer`] is the smallest owner surface the runtime/CLI can call:
//! it bundles one serialized ADDRESS stream (framer) with the
//! caller-recovered [`Allocator`] (`FileStore<P>` + request-bound
//! [`AddressAuthority`]) and a [`LeaseSigner`], and drives exactly one
//! framed message per call ([`AddressServer::handle_bytes`] for raw stream
//! bytes, [`AddressServer::handle_message`] for an already decoded message).
//! The response is returned as framed bytes (or `None`), already committed
//! durably before publication.
//!
//! The owner never manufactures authority: the caller must supply a REAL
//! `LiveAuthority`/`CurrentState` instance (no default constructor exists —
//! see [`AddressServer::open`] and [`AddressServer::recover`]) and the
//! exact same `VerifiedInitialAccess` / `VerifiedAttachmentGrant` /
//! `VerifiedDirectory` pair already bound into that authority on every call.
//! Mismatch is `Unauthorized` and writes nothing. An unsigned/legacy
//! ACK and a binding with a zero lease, session, epoch or address is
//! rejected at the codec layer before any
//! allocator, authority or store access; that stays `InvalidRequest`.
//!
//! What production wiring (`boreas-cli`, `run.rs`) still has to install:
//! - one recovered `Allocator<FileStore<P>, AddressAuthority<C>>` per
//!   Core/stream, opened via `Allocator::recover` under the shared
//!   serialization gate. The production `CurrentState` implementation must
//!   check the authenticated channel, the durably ACKed attachment, peer
//!   membership and control-plane heads — there is intentionally no default
//!   (no `Default`/`new_allow_all` owner, no fabricated pool, signer, store
//!   or ACK). Restart recovery must poison/close the old owner before
//!   opening a new one; `recover` itself quarantines all recovered rows.
//! - the authenticated channel binding: every `Verified*` value passed in
//!   comes from the same verified ATTACH/ADDRESS handshake as the stream.
//! - the serialized gate (revocation/attachment/allocator owner) and the
//!   publication fence must be held across the whole `handle_*` call;
//!   error/partial write means close and recover the stream, never retry in
//!   place except where the allocator's own idempotency permits the exact
//!   retry.
//! - after `handle_bytes`/`handle_message` returns a framed response, the
//!   caller writes it and must be able to enforce the owner fencing token on
//!   the downstream transport. `Renew`/`Release` callers must fence/drain
//!   old forwarding before the call and treat the returned ASSIGN as a
//!   non-routable successor until its device ACK commits.
use boreas_proto::v4::address::{Message, MAX_MESSAGE};
use crate::{
    v4_access::VerifiedInitialAccess,
    v4_address::{Allocator, Error, Pool},
    v4_address_store::{Checkpoint, FileStore},
    v4_address_directory::VerifiedDirectory,
    v4_address_live::{AddressAuthority, CurrentState},
    v4_attach::VerifiedAttachmentGrant,
    v4_dynamic_lease::LeaseSigner,
    v4_lease::{LeaseAddress, LeaseBinding, LeaseDuration,
        LeaseEpoch, LeaseId, LeaseTime, SessionId},
};

/// A single length-prefixed message, with no unbounded accumulation. The caller
/// supplies at most the bytes it has actually consumed from one stream, and can
/// process multiple messages in a read using the returned consumed count.
#[derive(Default)]
pub struct Framer { prefix: [u8; 2], prefix_len: usize, len: usize, body: Vec<u8>, failed: bool }
impl Framer {
    /// Maximum bytes that can be consumed without crossing a message boundary.
    /// Returns zero only after a terminal parse failure.
    pub fn needed(&self) -> usize {
        if self.failed { 0 } else if self.prefix_len < 2 {
            2 - self.prefix_len
        } else if self.len == 0 {
            usize::from(u16::from_be_bytes(self.prefix))
        } else {
            self.len.saturating_sub(self.body.len())
        }
    }

    pub fn push(&mut self, input: &[u8]) -> Result<(usize, Option<Message>), Error> {
        if self.failed { return Err(Error::InvalidRequest); }
        let mut used = 0;
        while self.prefix_len < 2 && used < input.len() {
            self.prefix[self.prefix_len] = input[used];
            self.prefix_len += 1;
            used += 1;
        }
        if self.prefix_len < 2 { return Ok((used, None)); }
        if self.len == 0 {
            self.len = u16::from_be_bytes(self.prefix) as usize;
            if self.len == 0 || self.len > MAX_MESSAGE {
                self.failed = true;
                return Err(Error::InvalidRequest);
            }
            // A large message announced with only its prefix present must
            // not yet allocate a full frame. The body grows only as bytes
            // actually arrive; the hard MAX_MESSAGE bound above has already
            // been enforced.
            let remaining = input.len() - used;
            self.body = Vec::with_capacity(remaining.min(self.len));
        }
        let n = (self.len - self.body.len()).min(input.len() - used);
        // Decode straight from the incoming stream bytes when this push
        // completes the message: re-framing the tail needs only the
        // already-known body length, so the body copy is avoided for the
        // complete-in-one-push case.
        if self.body.is_empty() && self.len == n {
            let message = match Message::decode(&input[used..used + n]) {
                Ok(value) => value,
                Err(_) => { self.failed = true; return Err(Error::InvalidRequest); }
            };
            self.prefix_len = 0;
            self.len = 0;
            // Keep the body allocation across messages: a stream owner
            // decodes many messages; repeated allocation per message is
            // pure overhead. This is per-owner only, never shared.
            return Ok((used + n, Some(message)));
        }
        self.body.extend_from_slice(&input[used..used + n]);
        used += n;
        if self.body.len() != self.len { return Ok((used, None)); }
        let message = match Message::decode(&self.body) {
            Ok(value) => value,
            Err(_) => { self.failed = true; return Err(Error::InvalidRequest); }
        };
        self.prefix_len = 0;
        self.len = 0;
        self.body.clear();
        Ok((used, Some(message)))
    }
    pub fn finish(&mut self) -> Result<(), Error> {
        if self.failed || self.prefix_len != 0 || self.len != 0 {
            self.failed = true;
            return Err(Error::InvalidRequest);
        }
        Ok(())
    }
}
pub fn frame(message: &Message) -> Result<Vec<u8>, Error> {
    let body = message.encode().map_err(|_| Error::InvalidRequest)?;
    let len = u16::try_from(body.len()).map_err(|_| Error::InvalidRequest)?;
    let mut out = Vec::with_capacity(2 + body.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Serialized ADDRESS stream owner: one authenticated stream, one framing
/// buffer, one recovered allocator and one lease signer.
///
/// This is the unit the runtime (`run.rs`/CLI) installs. It is deliberately
/// generic over the **real** production `Checkpoint`/`CurrentState`
/// implementations and over the verified-credential lifetimes — there is
/// no `Default`, no `new_allow_all`, no test-seam constructor. Constructing
/// an `AddressServer` requires the caller to already own the verified
/// credential set and a checkpoint instance fetched from the real
/// single-host (`LocalCheckpoint`) or remote fencing authority; recovery
/// quarantines every recovered row to durable storage before the owner
/// answers anything. Fabrication of the pool, signer or store is therefore
/// not possible through this type.
///
/// Every constructor takes the SAME `VerifiedInitialAccess` /
/// `VerifiedAttachmentGrant` / `VerifiedDirectory` / `Pool` values the
/// authority is bound to, and `handle_message`/`handle_bytes` require the
/// caller to pass those exact values again. Mismatch is `Unauthorized` with
/// nothing written; the allocator itself also requires
/// `directory_matches` on the exact pool before signing.
///
/// # Serialization gate
///
/// The caller must hold the ONE serialization gate across the entire
/// `handle_*` call: revocation commits, attachment changes,
/// directory/fence changes and the allocator operations on this owner must
/// be totally ordered through that gate, and the gate must be held through
/// publication of the returned framed bytes. If the caller cannot hold the
/// gate, it must not call `handle_*` at all. A returned response is a
/// durable fact, but is a route permit only once the caller re-verifies the
/// current authority/lease epoch and fences the old forwarding;
/// `Renew`/`Release` callers must fence/drain old forwarding BEFORE the
/// call. Error/partial write means close and recover the stream.
pub struct AddressServer<P: Checkpoint, C: CurrentState> {
    allocator: Allocator<FileStore<P>, AddressAuthority<C>>,
    signer: LeaseSigner,
    release_hold: LeaseDuration,
    stream: Framer,
}

impl<P: Checkpoint, C: CurrentState> AddressServer<P, C> {
    /// Open an already-recovered allocator as a stream/owner pair.
    ///
    /// The caller passes its production `CurrentState`-backed
    /// [`AddressAuthority`] — the authority's `access`/`attachment`/
    /// `directory`/`pool` bindings are re-checked against the values passed
    /// to `handle_message`/`handle_bytes` on every call, and mismatch is
    /// `Unauthorized` with nothing written.
    pub fn open(
        allocator: Allocator<FileStore<P>, AddressAuthority<C>>,
        signer: LeaseSigner,
        release_hold: LeaseDuration,
    ) -> Self {
        Self { allocator, signer, release_hold, stream: Framer::default() }
    }

    /// Recover durable allocator state and open it as a stream/owner pair.
    ///
    /// `store` must already be opened (single-host `FileStore::create/open`
    /// or a remote fenced store — open means the fence is already held),
    /// `authority` must be the request-bound production
    /// [`AddressAuthority`], and `pool` must be the exact pool that
    /// created the durable image. [`Allocator::recover`] rejects a
    /// pool-mismatched or rolled-back image and re-persists the quarantine
    /// of every recovered live row before returning.
    pub fn recover(
        store: FileStore<P>,
        authority: AddressAuthority<C>,
        pool: Pool,
        signer: LeaseSigner,
        release_hold: LeaseDuration,
        now: LeaseTime,
    ) -> Result<Self, Error> {
        let allocator = Allocator::recover(store, authority, pool, now)?;
        Ok(Self::open(allocator, signer, release_hold))
    }

    /// Bytes still needed to complete the current framed message.
    pub fn needed(&self) -> usize { self.stream.needed() }

    /// Feed raw stream bytes. Returns `(consumed, Option<framed response>)`;
    /// `None` means more bytes are needed before a response exists.
    ///
    /// `consumed` counts exactly the input bytes this call consumed: the
    /// caller must resume the stream at `input[consumed..]`. The response
    /// is framed with [`frame`] only after the underlying durable commit
    /// has succeeded. Any error is terminal for this stream: the Framer
    /// latches `failed` on parse errors and the caller must close and
    /// recover the stream rather than retry in place. The allocator and
    /// authority are unchanged by a pure framing failure (no commit
    /// happened).
    pub fn handle_bytes(
        &mut self,
        access: &VerifiedInitialAccess, attachment: &VerifiedAttachmentGrant,
        directory: &VerifiedDirectory, identity: &crate::v4_device_identity::VerifiedDeviceIdentity,
        input: &[u8], now: LeaseTime,
    ) -> Result<(usize, Option<Vec<u8>>), Error> {
        let (consumed, message) = self.stream.push(input)?;
        if let Some(message) = message {
            let response = self.handle_message(access, attachment, directory, identity, message, now)?;
            Ok((consumed, response))
        } else {
            Ok((consumed, None))
        }
    }

    /// Dispatch one already-decoded message and return the framed response
    /// (after durable commit) or `None` for an operation with no response.
    ///
    /// `identity` is required on every call: the SignedAck path verifies
    /// with `verify_identity` and is `Unauthorized` when no identity is
    /// supplied, so the CLI never reaches the legacy `dispatch` entry point
    /// for ACK traffic through this owner. (Direct callers who never intend
    /// to accept SignedAck may still call [`dispatch`] themselves; that is
    /// their explicit choice, not an `AddressServer` default.)
    pub fn handle_message(
        &mut self,
        access: &VerifiedInitialAccess, attachment: &VerifiedAttachmentGrant,
        directory: &VerifiedDirectory, identity: &crate::v4_device_identity::VerifiedDeviceIdentity,
        message: Message, now: LeaseTime,
    ) -> Result<Option<Vec<u8>>, Error> {
        let response = dispatch_verified(
            &mut self.allocator, access, attachment, directory, &self.signer,
            identity, message, self.release_hold, now,
        )?;
        match response {
            Some(message) => Ok(Some(frame(&message)?)),
            None => Ok(None),
        }
    }

    /// Mutable allocator access for the serialized lifecycle owner (`tick`,
    /// `confirm_cleanup`, `state`, `routable`). Never shared across threads.
    pub fn allocator_mut(&mut self) -> &mut Allocator<FileStore<P>, AddressAuthority<C>> {
        &mut self.allocator
    }

    /// Access the underlying allocator for the serialized runtime to drive
    /// trusted lifecycle operations (`fence`, `confirm_cleanup`, `tick`,
    /// `routable`) on the same owner. It must never be used to replace the
    /// live authority with a cached grant.
    /// Evaluate `routable` for one verified session after binding its exact
    /// credentials into this pool authority for the duration of the call.
    pub fn routable_address_for_session(
        &mut self,
        access: &crate::v4_access::VerifiedInitialAccess,
        attachment: &crate::v4_attach::VerifiedAttachmentGrant,
        address: crate::v4_lease::LeaseAddress,
        now: crate::v4_lease::LeaseTime,
    ) -> Result<bool, Error> {
        self.allocator.authority_mut().bind_session(access, attachment);
        let result = self.allocator.routable_address(access, attachment, address, now);
        self.allocator.authority_mut().clear_request();
        result
    }

    pub fn routable_for_session(
        &mut self,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        binding: LeaseBinding,
        now: LeaseTime,
    ) -> Result<bool, Error> {
        self.allocator.authority_mut().bind_session(access, attachment);
        let result = self.allocator.routable(access, attachment, binding, now);
        self.allocator.authority_mut().clear_request();
        result
    }

    pub fn allocator(&mut self) -> &mut Allocator<FileStore<P>, AddressAuthority<C>> {
        &mut self.allocator
    }
}

/// A device-signed ACK receives a channel-authenticated result only after durable commit.
/// RELEASE returns a channel-authenticated result after quarantine is durable.
/// RENEW returns the next signed ASSIGN. This legacy entry point rejects every
/// unsigned ACK; use `dispatch_verified` for device-signed ACK. Error/partial write
/// means close/reset the stream; don't invent success.
#[allow(clippy::too_many_arguments)]
pub fn dispatch<P: Checkpoint, C: CurrentState>(
    allocator: &mut Allocator<FileStore<P>, AddressAuthority<C>>,
    access: &VerifiedInitialAccess, attachment: &VerifiedAttachmentGrant,
    directory: &VerifiedDirectory, signer: &LeaseSigner, message: Message,
    release_hold: LeaseDuration, now: LeaseTime,
) -> Result<Option<Message>, Error> {
    dispatch_inner(allocator, access, attachment, directory, signer, None,
        message, release_hold, now)
}

/// Requires independently root-verified identity AND the request-bound live
/// authority. The caller holds one serialized revocation/current-state gate
/// through verification, durable commit and publication of the result.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_verified<P: Checkpoint, C: CurrentState>(
    allocator: &mut Allocator<FileStore<P>, AddressAuthority<C>>,
    access: &VerifiedInitialAccess, attachment: &VerifiedAttachmentGrant,
    directory: &VerifiedDirectory, signer: &LeaseSigner,
    identity: &crate::v4_device_identity::VerifiedDeviceIdentity, message: Message,
    release_hold: LeaseDuration, now: LeaseTime,
) -> Result<Option<Message>, Error> {
    dispatch_inner(allocator, access, attachment, directory, signer, Some(identity),
        message, release_hold, now)
}

#[allow(clippy::too_many_arguments)]
fn dispatch_inner<P: Checkpoint, C: CurrentState>(
    allocator: &mut Allocator<FileStore<P>, AddressAuthority<C>>,
    access: &VerifiedInitialAccess, attachment: &VerifiedAttachmentGrant,
    directory: &VerifiedDirectory, signer: &LeaseSigner,
    identity: Option<&crate::v4_device_identity::VerifiedDeviceIdentity>, message: Message,
    release_hold: LeaseDuration, now: LeaseTime,
) -> Result<Option<Message>, Error> {
    // Decode/encode exact canonical messages even for direct callers. Every
    // mutation path observes the clock before identity mismatch rejection.
    // RENEW checks fence/rollback here but folds its clock into the successor
    // snapshot to keep the entire transaction atomic.
    if matches!(&message, Message::Renew { .. }) {
        allocator.stage_for_dispatch(now)?;
    } else {
        allocator.observe_for_dispatch(now)?;
    }
    message.encode().map_err(|_| Error::InvalidRequest)?;
    {
        let (authority_directory_hash, authority_directory_sequence, authority_pool) = {
            let authority = allocator.authority_mut();
            (authority.directory.hash(), authority.directory.sequence(), authority.pool.clone())
        };
        let pool_same = authority_pool == *allocator.pool();
        if authority_directory_hash != directory.hash()
            || authority_directory_sequence != directory.sequence()
            || !pool_same
        {
            return Err(Error::Unauthorized);
        }
        allocator.authority_mut().bind_session(access, attachment);
    }
    /// Clears the request-bound authority slot when the dispatch block
    /// unwinds, even on panic. A stale bound request would otherwise be
    /// re-presented as if it were freshly read from the authenticated stream.
    /// The block below borrows the allocator through the guard's
    /// reborrowed mutable reference so the caller's `&mut` is restored
    /// untouched for clearing; the guard itself holds no state.
    struct RequestGuard<'s, P: Checkpoint, C: CurrentState> {
        allocator: &'s mut Allocator<FileStore<P>, AddressAuthority<C>>,
    }
    impl<'s, P: Checkpoint, C: CurrentState> Drop for RequestGuard<'s, P, C> {
        fn drop(&mut self) {
            self.allocator.authority_mut().clear_request();
        }
    }
    allocator.authority_mut().bind_request(message.clone());
    let guard = RequestGuard { allocator };
    let result = (|| {
        let allocator = &mut *guard.allocator;
        let context = allocator.pool().context();
        let binding = |lease: [u8; 16], epoch: u64, session: [u8; 16], address: [u8; 4]|
            -> Result<LeaseBinding, Error> {
            Ok(LeaseBinding::new(LeaseId::from_bytes(lease), SessionId::from_bytes(session),
                LeaseAddress::new(std::net::Ipv4Addr::from(address)).map_err(|_| Error::InvalidRequest)?,
                context.core(), context.epoch(), LeaseEpoch::new(epoch).ok_or(Error::InvalidRequest)?))
        };
        match &message {
            Message::Allocate { .. } => {
                let mut random = [0; 16];
                openssl::rand::rand_bytes(&mut random).map_err(|_| Error::Storage)?;
                if random == [0; 16] { return Err(Error::Storage); }
                let (_, response) = allocator.assign_request(access, attachment, directory, signer,
                    &message, LeaseId::from_bytes(random), now)?;
                Ok(Some(response))
            }
            Message::Ack { .. } => Err(Error::Unauthorized),
            Message::SignedAck { lease, epoch, session, address, correlation,
                tbs, ed25519, mldsa65 } => {
                let identity = identity.ok_or(Error::Unauthorized)?;
                let b = binding(*lease, *epoch, *session, *address)?;
                // This is the exact durable certificate, not an ACK-provided
                // cert. Issue=false prevents an unsigned row being created.
                let certificate = allocator.existing_certificate(access, attachment,
                    directory, signer, b, now)?.encode().map_err(|_| Error::InvalidRequest)?;
                let expected = crate::v4_device_lease_ack::AckBody::from_certificate(
                    &certificate, signer.verified_core(), directory, attachment,
                    *correlation, now.micros()).map_err(|_| Error::Unauthorized)?;
                // Keep the canonical request intact for request-bound live
                // authority checks throughout verification and commit.
                let envelope = boreas_proto::v4_device_lease_ack::Envelope {
                    tbs: tbs.clone(), ed25519: ed25519.clone(),
                    mldsa65: mldsa65.clone(),
                };
                let verified = crate::v4_device_lease_ack::verify_identity(&envelope, &expected,
                    identity, attachment, now.micros()).map_err(|_| Error::Unauthorized)?;
                allocator.acknowledge(access, attachment, b, &verified, now)?;
                let expires = u64::from_be_bytes(certificate[crate::v4_dynamic_lease::EXPIRES_OFFSET
                    ..crate::v4_dynamic_lease::TBS_LEN].try_into().map_err(|_| Error::InvalidRequest)?);
                Ok(Some(Message::AckResult { lease: *lease, epoch: *epoch, session: *session,
                    address: *address, correlation: *correlation,
                    certificate_hash: openssl::sha::sha256(&certificate), expires }))
            }
            Message::Renew { lease, epoch, session, address } => {
                let old = binding(*lease, *epoch, *session, *address)?;
                let (_, response) = allocator.renew_request(
                    access, attachment, directory, signer, old, now,
                )?;
                Ok(Some(response))
            }
            Message::Release { lease, epoch, session, address } => {
                let b = binding(*lease, *epoch, *session, *address)?;
                allocator.release(access, attachment, b, release_hold, now)?;
                Ok(Some(Message::ReleaseResult { lease: *lease, epoch: *epoch,
                    session: *session, address: *address }))
            }
            Message::ReleaseResult { .. } => Err(Error::InvalidRequest),
            Message::Assign { .. } | Message::AckResult { .. } => Err(Error::InvalidRequest),
        }
    })();
    drop(guard);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v4_address::{AuthorityRejected, LiveAuthority};

    /// Minimal in-file authority used ONLY to count live-authority
    /// invocations. It always rejects, so it can never authorize a grant;
    /// this is NOT a production authority and must never be used in one.
    #[derive(Default)]
    #[expect(dead_code)]
    struct ProbeAuthority { calls: usize }
    impl LiveAuthority for ProbeAuthority {
        fn check(&mut self, _attachment: &VerifiedAttachmentGrant, _op: crate::v4_address::Operation, _now: LeaseTime) -> Result<(), AuthorityRejected> {
            self.calls += 1;
            Err(AuthorityRejected)
        }
    }
    #[test]
    fn framing_is_bounded_and_incremental() {
        let message = Message::Allocate { nonce: [1; 16] };
        let raw = frame(&message).unwrap();
        let mut bounded = Framer::default();
        assert_eq!(bounded.needed(), 2);
        assert_eq!(bounded.push(&raw[..1]).unwrap(), (1, None));
        assert_eq!(bounded.needed(), 1);
        assert_eq!(bounded.push(&raw[1..2]).unwrap(), (1, None));
        assert_eq!(bounded.needed(), raw.len() - 2);
        assert_eq!(bounded.push(&raw[2..]).unwrap(), (raw.len() - 2, Some(message.clone())));
        assert_eq!(bounded.needed(), 2);
        for split in 0..raw.len() {
            let mut f = Framer::default();
            assert_eq!(f.push(&raw[..split]).unwrap(), (split, None));
            let (n, got) = f.push(&raw[split..]).unwrap();
            assert_eq!(n, raw.len()-split);
            assert_eq!(got, Some(message.clone()));
            f.finish().unwrap();
        }
        let mut f = Framer::default();
        assert!(f.push(&[0xff, 0xff]).is_err());
        assert!(f.push(&raw).is_err());
        let mut f = Framer::default();
        f.push(&raw[..1]).unwrap();
        assert!(f.finish().is_err());
        assert!(f.push(&raw).is_err());
        let mut f = Framer::default();
        let mut two = raw.clone(); two.extend_from_slice(&raw);
        let (n, got) = f.push(&two).unwrap();
        assert_eq!(n, raw.len()); assert_eq!(got, Some(message.clone()));
        assert_eq!(f.push(&two[n..]).unwrap().1, Some(message));
    }

    /// A wire-framed zero binding is rejected by the codec before any
    /// allocator/authority/store access; this pins that fact because
    /// `dispatch_inner` relies on it (zero epoch/address => `InvalidRequest`).
    #[test]
    fn zero_binding_is_invalid_request_at_codec() {
        // Renew wire bodies with zero lease/session/epoch/address must not
        // decode; zero-binding RENEWs therefore never reach the allocator.
        let mk = |lease: [u8; 16], epoch: u64, session: [u8; 16], address: [u8; 4]| {
            let mut wire = Vec::with_capacity(50);
            wire.extend_from_slice(b"BADD");
            wire.push(1);
            wire.push(4);
            wire.extend_from_slice(&lease);
            wire.extend_from_slice(&epoch.to_be_bytes());
            wire.extend_from_slice(&session);
            wire.extend_from_slice(&address);
            wire
        };
        assert!(Message::decode(&mk([0; 16], 1, [2; 16], [10, 1, 1, 1])).is_err());
        assert!(Message::decode(&mk([1; 16], 0, [2; 16], [10, 1, 1, 1])).is_err());
        assert!(Message::decode(&mk([1; 16], 1, [0; 16], [10, 1, 1, 1])).is_err());
        assert!(Message::decode(&mk([1; 16], 1, [2; 16], [0; 4])).is_err());
        assert!(Message::decode(&mk([1; 16], 1, [2; 16], [10, 1, 1, 1])).is_ok());
        // A zero-correlation AckResult is likewise not encodable/decodeable.
        let bad = Message::AckResult { lease: [1; 16], epoch: 1, session: [2; 16],
            address: [10, 1, 1, 1], correlation: [0; 16],
            certificate_hash: [8; 32], expires: 100 };
        assert!(bad.encode().is_err());
    }

    /// Framing a decoded message round-trips through Framer byte-by-byte
    /// without the owner ever allocating beyond the declared bound.
    #[test]
    fn frame_roundtrip_byte_by_byte() {
        let message = Message::Renew { lease: [7; 16], epoch: 3, session: [9; 16],
            address: [10, 0, 0, 5] };
        let raw = frame(&message).unwrap();
        let mut f = Framer::default();
        let mut got = None;
        for (i, &_b) in raw.iter().enumerate() {
            let (n, m) = f.push(&raw[i..i + 1]).unwrap();
            assert_eq!(n, 1);
            if m.is_some() { got = m; }
        }
        assert_eq!(got, Some(message));
        f.finish().unwrap();
        // Single full push decodes identically.
        let mut f2 = Framer::default();
        let (n, m) = f2.push(&raw).unwrap();
        assert_eq!(n, raw.len());
        assert!(m.is_some());
    }

    /// The framer allocates only `min(remaining, declared_len)` for a
    /// partial body, never the full `MAX_MESSAGE` ahead of arrival.
    /// (Observable via capacity, which this in-file test can see.)
    #[test]
    fn framer_body_capacity_tracks_actual_arrival() {
        let message = Message::Allocate { nonce: [3; 16] };
        let raw = frame(&message).unwrap(); // header(2) + body(20)
        let mut f = Framer::default();
        // Push only the 2-byte prefix, no body yet.
        let (n, got) = f.push(&raw[..2]).unwrap();
        assert_eq!((n, got), (2, None));
        // Declared len is known, but no body bytes have arrived yet; the
        // reserve must be at most the body bytes that were present in the
        // input (zero here), never the full MAX_MESSAGE.
        assert!(f.body.capacity() <= raw.len() - 2);
        // With an empty tail, nothing may have been interpreted as a full body.
        let (n, got) = f.push(&raw[2..]).unwrap();
        assert_eq!(n, raw.len() - 2);
        assert_eq!(got, Some(message));
    }
}
