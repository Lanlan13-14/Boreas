//! Real bounded ATTACH exchange after named inner authentication and HELLO.
//!
//! This module owns the v4 attachment bootstrap on top of
//! [`crate::next_session_io::SessionIo`] and the verified PKI tokens. It does
//! not authenticate, read a system clock, open a socket, or invent a durable
//! store. The Edge and Core entry points take an already verified
//! [`VerifiedHelloExchange`] by value, so the same verified exporter and peer
//! facts that produced the session also bind the attachment.
//!
//! # Wire shape
//!
//! One `STREAM_OPEN(ATTACH)` followed by one `STREAM_DATA` request, then one
//! `STREAM_DATA` response. The request is a bounded 78-byte v1 body carrying a
//! fresh client nonce, the device/generation, target Core/generation, access
//! and requested attach epochs, and the requested expiry. It deliberately has
//! no `session_id`: the id is derived by the PKI layer from the verified channel
//! binding and both nonces.
//!
//! The response is a fixed-size container of the exact signed
//! `AttachmentGrant` and `StaticUsePermit` TBS/signature bytes plus the Core's
//! server nonce. It is not a new trust object; both signed objects are verified
//! end-to-end with [`verify_attachment_grant`] and
//! [`crate::next_static_permit::verify_static_use_permit`].
//!
//! # Required durable adapter
//!
//! The Core calls the caller's [`CoreAttachCommit`] adapter **after** both
//! signatures verify and the staged permit ledger has accepted the ownership,
//! but **before** any success response is queued. The Edge calls the caller's
//! [`EdgeAttachIngest`] adapter after both objects verify and **before**
//! installing the attachment/address into [`AdmissionGuard`]. There is no
//! in-memory fallback and no default adapter. [`AttachCommitted`] is an
//! ordering marker created only after adapter success; it is not a durability
//! receipt.
//!
//! # Deliberately absent
//!
//! AUTH frames, v3 objects, a runtime entry point, routing/TUN installation,
//! retry policy, wire error codes, timers, and a durable journal. `GOAWAY`,
//! `PING`/`PONG`, `CONN_CREDIT` and non-ATTACH streams are outside this
//! bootstrap. The caller maps [`AttachError`] to the session's RST/GOAWAY
//! policy.

#![cfg(feature = "openssl-inner-tls")]
#![forbid(unsafe_code)]

use std::{error::Error, fmt, time::Instant};

use boreas_crypto::NodeRole;
use boreas_pki::{
    next_access::{AccessCapabilities, VerifiedInitialAccess},
    next_attach::{
        AttachmentExpectation, AttachmentGrant, AttachmentGrantVerification, ChannelBinding,
        CoreAttachmentSigner, SignedAttachmentGrant, VerifiedAttachmentGrant,
        VerifiedCoreOperational, verify_attachment_grant,
    },
    next_static::{AttachmentFacts, PermitRequest, StaticPermitLedger, V4Address},
    next_static_permit::{
        CoreStaticPermitSigner, PermitPosition, SignedStaticUsePermit, StaticUsePermitVerification,
        VerifiedStaticUsePermit, verify_static_use_permit,
    },
    next_static_trust::VerifiedStaticAssignment,
};
use boreas_proto::next::{
    Frame, FrameHeader, FrameKind,
    open::{OpenError, StreamOpen, StreamOpenFields},
};

use crate::{
    csprng,
    next_admission::{
        AddressEpoch, AddressMode, AddressProof, AddressRef, AdmissionError, AdmissionGuard,
        AttachEpoch, AttachmentReceipt, AuthEpoch, CapabilitySet, MonoTime,
    },
    next_credit::Lane,
    next_hello_exchange::VerifiedHelloExchange,
    next_hello_policy::EndpointRole,
    next_inner_named::VerifiedNamedPeer,
    next_session_dispatch::{DispatchError, SessionDispatch},
    next_session_io::SessionIo,
    next_session_policy::LocalCoreTarget,
    next_stream::{FinOutcome, Refusal, ResetOutcome, Role, StreamError, StreamId, StreamLedger},
    ws::WsKeepaliveInterval,
};

/// Version of the bounded ATTACH request/response bodies.
pub const ATTACH_WIRE_VERSION: u8 = 1;

/// Exact request body length.
pub const ATTACH_REQUEST_LEN: usize = 78;

/// Exact Ed25519 signature length used by both signed objects.
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Exact ML-DSA-65 signature length used by both signed objects.
pub const MLDSA65_SIGNATURE_LEN: usize = 3309;

const RESPONSE_PREFIX_LEN: usize = 2 + 32;
const ATTACHMENT_TBS_LEN: usize = boreas_pki::next_attach::ATTACHMENT_TBS_LEN;
const PERMIT_TBS_LEN: usize = boreas_pki::next_static_permit::STATIC_USE_PERMIT_TBS_LEN;

/// Exact response body length; fixed, bounded, and below the 16 KiB frame cap.
pub const ATTACH_RESPONSE_LEN: usize = RESPONSE_PREFIX_LEN
    + ATTACHMENT_TBS_LEN
    + ED25519_SIGNATURE_LEN
    + MLDSA65_SIGNATURE_LEN
    + PERMIT_TBS_LEN
    + ED25519_SIGNATURE_LEN
    + MLDSA65_SIGNATURE_LEN;

/// A fresh bounded ATTACH request.
///
/// The request is an untrusted declaration. The Core cross-checks every field
/// against the authenticated peer, the verified initial access, the verified
/// assignment and local configuration before proposing anything.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AttachRequest {
    version: u8,
    flags: u8,
    device_id: u16,
    target_core: u16,
    identity_generation: u64,
    access_epoch: u64,
    requested_attach_epoch: u64,
    target_core_generation: u64,
    client_nonce: [u8; 32],
    requested_expires: u64,
}

/// Independently expected request bindings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AttachRequestExpectation {
    /// Authenticated device id.
    pub device_id: u16,
    /// Authenticated identity generation.
    pub identity_generation: u64,
    /// Current access epoch.
    pub access_epoch: u64,
    /// Verified local target Core node id.
    pub target_core: u16,
    /// Current target Core generation.
    pub target_core_generation: u64,
}

impl AttachRequest {
    /// Build a fresh request. `version` and `flags` are always canonical.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        device_id: u16,
        target_core: u16,
        identity_generation: u64,
        access_epoch: u64,
        requested_attach_epoch: u64,
        target_core_generation: u64,
        client_nonce: [u8; 32],
        requested_expires: u64,
    ) -> Result<Self, AttachError> {
        let request = Self {
            version: ATTACH_WIRE_VERSION,
            flags: 0,
            device_id,
            target_core,
            identity_generation,
            access_epoch,
            requested_attach_epoch,
            target_core_generation,
            client_nonce,
            requested_expires,
        };
        request.validate_shape()?;
        Ok(request)
    }

    /// Build a request from the verified initial access and the verified local
    /// target node id.
    pub fn from_initial_access(
        access: &VerifiedInitialAccess,
        target_core: u16,
        requested_attach_epoch: u64,
        client_nonce: [u8; 32],
        requested_expires: u64,
    ) -> Result<Self, AttachError> {
        Self::new(
            access.device_id(),
            target_core,
            access.identity_generation(),
            access.auth_epoch(),
            requested_attach_epoch,
            access.target_core_generation(),
            client_nonce,
            requested_expires,
        )
    }

    /// Verify a request against the authenticated/verified facts.
    pub fn validate_against(&self, expected: AttachRequestExpectation) -> Result<(), AttachError> {
        self.validate_shape()?;
        if self.device_id != expected.device_id
            || self.identity_generation != expected.identity_generation
        {
            return Err(AttachError::PeerMismatch);
        }
        if self.access_epoch != expected.access_epoch {
            return Err(AttachError::AccessMismatch);
        }
        if self.target_core != expected.target_core
            || self.target_core_generation != expected.target_core_generation
        {
            return Err(AttachError::TargetMismatch);
        }
        Ok(())
    }

    /// Check freshness and monotonic attach epoch.
    pub fn validate_freshness(
        &self,
        now_us: u64,
        previous_attach_epoch: Option<u64>,
    ) -> Result<(), AttachError> {
        if self.requested_expires <= now_us {
            return Err(AttachError::Expired);
        }
        if previous_attach_epoch.is_some_and(|previous| self.requested_attach_epoch <= previous) {
            return Err(AttachError::EpochReplay);
        }
        Ok(())
    }

    /// Exact wire bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; ATTACH_REQUEST_LEN] {
        let mut out = [0u8; ATTACH_REQUEST_LEN];
        out[0] = self.version;
        out[1] = self.flags;
        out[2..4].copy_from_slice(&self.device_id.to_be_bytes());
        out[4..6].copy_from_slice(&self.target_core.to_be_bytes());
        out[6..14].copy_from_slice(&self.identity_generation.to_be_bytes());
        out[14..22].copy_from_slice(&self.access_epoch.to_be_bytes());
        out[22..30].copy_from_slice(&self.requested_attach_epoch.to_be_bytes());
        out[30..38].copy_from_slice(&self.target_core_generation.to_be_bytes());
        out[38..70].copy_from_slice(&self.client_nonce);
        out[70..78].copy_from_slice(&self.requested_expires.to_be_bytes());
        out
    }

    /// Parse exactly [`ATTACH_REQUEST_LEN`] bytes.
    pub fn parse(payload: &[u8]) -> Result<Self, AttachError> {
        if payload.len() != ATTACH_REQUEST_LEN {
            return Err(AttachError::InvalidRequest);
        }
        let request = Self {
            version: payload[0],
            flags: payload[1],
            device_id: u16::from_be_bytes([payload[2], payload[3]]),
            target_core: u16::from_be_bytes([payload[4], payload[5]]),
            identity_generation: u64::from_be_bytes(
                payload[6..14]
                    .try_into()
                    .map_err(|_| AttachError::InvalidRequest)?,
            ),
            access_epoch: u64::from_be_bytes(
                payload[14..22]
                    .try_into()
                    .map_err(|_| AttachError::InvalidRequest)?,
            ),
            requested_attach_epoch: u64::from_be_bytes(
                payload[22..30]
                    .try_into()
                    .map_err(|_| AttachError::InvalidRequest)?,
            ),
            target_core_generation: u64::from_be_bytes(
                payload[30..38]
                    .try_into()
                    .map_err(|_| AttachError::InvalidRequest)?,
            ),
            client_nonce: payload[38..70]
                .try_into()
                .map_err(|_| AttachError::InvalidRequest)?,
            requested_expires: u64::from_be_bytes(
                payload[70..78]
                    .try_into()
                    .map_err(|_| AttachError::InvalidRequest)?,
            ),
        };
        request.validate_shape()?;
        Ok(request)
    }

    pub const fn device_id(self) -> u16 {
        self.device_id
    }

    pub const fn target_core(self) -> u16 {
        self.target_core
    }

    pub const fn identity_generation(self) -> u64 {
        self.identity_generation
    }

    pub const fn access_epoch(self) -> u64 {
        self.access_epoch
    }

    pub const fn requested_attach_epoch(self) -> u64 {
        self.requested_attach_epoch
    }

    pub const fn target_core_generation(self) -> u64 {
        self.target_core_generation
    }

    pub const fn client_nonce(self) -> [u8; 32] {
        self.client_nonce
    }

    pub const fn requested_expires(self) -> u64 {
        self.requested_expires
    }

    fn validate_shape(&self) -> Result<(), AttachError> {
        if self.version != ATTACH_WIRE_VERSION || self.flags != 0 {
            return Err(AttachError::InvalidRequest);
        }
        if self.device_id == 0
            || self.target_core == 0
            || self.identity_generation == 0
            || self.access_epoch == 0
            || self.requested_attach_epoch == 0
            || self.target_core_generation == 0
            || self.client_nonce == [0; 32]
            || self.requested_expires == 0
        {
            return Err(AttachError::InvalidRequest);
        }
        Ok(())
    }
}

/// The exact successful ATTACH response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttachResponse {
    server_nonce: [u8; 32],
    grant: SignedAttachmentGrant,
    permit: SignedStaticUsePermit,
}

impl AttachResponse {
    /// Wrap the exact signed objects and server nonce.
    #[must_use]
    pub fn new(
        server_nonce: [u8; 32],
        grant: SignedAttachmentGrant,
        permit: SignedStaticUsePermit,
    ) -> Self {
        Self {
            server_nonce,
            grant,
            permit,
        }
    }

    pub const fn server_nonce(&self) -> [u8; 32] {
        self.server_nonce
    }

    pub fn grant(&self) -> &SignedAttachmentGrant {
        &self.grant
    }

    pub fn permit(&self) -> &SignedStaticUsePermit {
        &self.permit
    }

    /// Encode the fixed response body.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ATTACH_RESPONSE_LEN);
        out.push(ATTACH_WIRE_VERSION);
        out.push(0);
        out.extend_from_slice(&self.server_nonce);
        out.extend_from_slice(self.grant.tbs());
        out.extend_from_slice(self.grant.ed25519_signature());
        out.extend_from_slice(self.grant.mldsa65_signature());
        out.extend_from_slice(self.permit.tbs());
        out.extend_from_slice(self.permit.ed25519_signature());
        out.extend_from_slice(self.permit.mldsa65_signature());
        out
    }

    /// Parse exactly [`ATTACH_RESPONSE_LEN`] bytes.
    pub fn parse(payload: &[u8]) -> Result<Self, AttachError> {
        if payload.len() != ATTACH_RESPONSE_LEN
            || payload[0] != ATTACH_WIRE_VERSION
            || payload[1] != 0
        {
            return Err(AttachError::InvalidResponse);
        }
        let server_nonce: [u8; 32] = payload[2..34]
            .try_into()
            .map_err(|_| AttachError::InvalidResponse)?;
        if server_nonce == [0; 32] {
            return Err(AttachError::InvalidResponse);
        }
        let mut offset = RESPONSE_PREFIX_LEN;
        let grant = split_grant(payload, &mut offset).ok_or(AttachError::InvalidResponse)?;
        let permit = split_permit(payload, &mut offset).ok_or(AttachError::InvalidResponse)?;
        if offset != payload.len() {
            return Err(AttachError::InvalidResponse);
        }
        Ok(Self {
            server_nonce,
            grant,
            permit,
        })
    }
}

fn split_grant(payload: &[u8], offset: &mut usize) -> Option<SignedAttachmentGrant> {
    let tbs = payload.get(*offset..*offset + ATTACHMENT_TBS_LEN)?.to_vec();
    *offset += ATTACHMENT_TBS_LEN;
    let ed = payload
        .get(*offset..*offset + ED25519_SIGNATURE_LEN)?
        .to_vec();
    *offset += ED25519_SIGNATURE_LEN;
    let pq = payload
        .get(*offset..*offset + MLDSA65_SIGNATURE_LEN)?
        .to_vec();
    *offset += MLDSA65_SIGNATURE_LEN;
    Some(SignedAttachmentGrant::from_parts(tbs, ed, pq))
}

fn split_permit(payload: &[u8], offset: &mut usize) -> Option<SignedStaticUsePermit> {
    let tbs = payload.get(*offset..*offset + PERMIT_TBS_LEN)?.to_vec();
    *offset += PERMIT_TBS_LEN;
    let ed = payload
        .get(*offset..*offset + ED25519_SIGNATURE_LEN)?
        .to_vec();
    *offset += ED25519_SIGNATURE_LEN;
    let pq = payload
        .get(*offset..*offset + MLDSA65_SIGNATURE_LEN)?
        .to_vec();
    *offset += MLDSA65_SIGNATURE_LEN;
    Some(SignedStaticUsePermit::from_parts(tbs, ed, pq))
}

/// A verified Edge result after durable ingest and guard installation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EdgeAttached {
    pub stream: StreamId,
    pub grant: VerifiedAttachmentGrant,
    pub permit: VerifiedStaticUsePermit,
    pub assignment: VerifiedStaticAssignment,
    pub receipt: AttachmentReceipt,
    pub address: AddressProof,
    pub committed: AttachCommitted,
}

/// A verified Core result after the durable commit succeeded.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoreAttached {
    pub stream: StreamId,
    pub grant: VerifiedAttachmentGrant,
    pub permit: VerifiedStaticUsePermit,
    pub signed_grant: SignedAttachmentGrant,
    pub signed_permit: SignedStaticUsePermit,
    pub position: PermitPosition,
    pub committed: AttachCommitted,
}

/// Ordering marker created only after the caller's durable adapter returned
/// success. It proves ordering, not durability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AttachCommitted {
    _private: (),
}

impl AttachCommitted {
    const fn new() -> Self {
        Self { _private: () }
    }
}

/// Why a durable adapter refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttachCommitError {
    /// The record could not be durably established.
    Rejected,
    /// The durable store is currently unavailable.
    Unavailable,
}

/// Inputs to a Core durable commit. All signed bytes are exact wire values.
#[derive(Debug)]
pub struct CoreAttachCommitRequest<'a> {
    pub request_id: u64,
    pub idempotency_key: [u8; 16],
    pub signed_grant: &'a SignedAttachmentGrant,
    pub signed_permit: &'a SignedStaticUsePermit,
    pub verified_grant: &'a VerifiedAttachmentGrant,
    pub verified_permit: &'a VerifiedStaticUsePermit,
    pub assignment: &'a VerifiedStaticAssignment,
    pub attachment_expires_us: u64,
    pub permit_expires_us: u64,
    pub now_us: u64,
}

/// Required Core-side durable commit adapter.
pub trait CoreAttachCommit {
    fn commit(&mut self, request: CoreAttachCommitRequest<'_>) -> Result<(), AttachCommitError>;
}

/// Inputs to an Edge durable ingest. The Edge must persist the exact signed
/// objects before installing admission state.
#[derive(Debug)]
pub struct EdgeAttachIngestRequest<'a> {
    pub signed_grant: &'a SignedAttachmentGrant,
    pub signed_permit: &'a SignedStaticUsePermit,
    pub verified_grant: &'a VerifiedAttachmentGrant,
    pub verified_permit: &'a VerifiedStaticUsePermit,
    pub assignment: &'a VerifiedStaticAssignment,
    pub now_us: u64,
}

/// Required Edge-side durable ingest adapter.
pub trait EdgeAttachIngest {
    fn ingest(&mut self, request: EdgeAttachIngestRequest<'_>) -> Result<(), AttachCommitError>;
}

/// Verified inputs for an Edge attachment.
pub struct EdgeAttachInput {
    pub initial_access: VerifiedInitialAccess,
    pub core: VerifiedCoreOperational,
    pub assignment: VerifiedStaticAssignment,
    pub admission: AdmissionGuard,
    pub local_target: LocalCoreTarget,
    pub previous_attach_epoch: Option<u64>,
    pub previous_permit: Option<PermitPosition>,
}

/// Verified inputs for a Core attachment.
pub struct CoreAttachInput {
    pub initial_access: VerifiedInitialAccess,
    pub assignment: VerifiedStaticAssignment,
    pub core: VerifiedCoreOperational,
    pub attachment_signer: CoreAttachmentSigner,
    pub permit_signer: CoreStaticPermitSigner,
    pub ledger: StaticPermitLedger,
    pub local_target: LocalCoreTarget,
    pub previous_attach_epoch: Option<u64>,
    pub previous_permit: Option<PermitPosition>,
}

/// Edge-side bounded ATTACH state.
#[derive(Debug)]
pub struct AttachClient {
    stream: StreamId,
    open: StreamOpen,
    request: AttachRequest,
    initial_access: VerifiedInitialAccess,
    core: VerifiedCoreOperational,
    binding: ChannelBinding,
    assignment: VerifiedStaticAssignment,
    previous_attach_epoch: Option<u64>,
    previous_permit: Option<PermitPosition>,
    sent: bool,
    attached: bool,
}

impl AttachClient {
    /// Open the local `ATTACH` stream and construct the client state.
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        dispatch: &mut SessionDispatch,
        initial_access: VerifiedInitialAccess,
        core: VerifiedCoreOperational,
        binding: ChannelBinding,
        assignment: VerifiedStaticAssignment,
        previous_attach_epoch: Option<u64>,
        previous_permit: Option<PermitPosition>,
        request: AttachRequest,
        request_id: u64,
        idempotency_key: [u8; 16],
        now_us: u64,
        now: MonoTime,
    ) -> Result<Self, AttachError> {
        check_edge_inputs(
            &initial_access,
            &core,
            &assignment,
            request.access_epoch(),
            now_us,
        )?;
        let target_core = dispatch.policy().local_target().node_id();
        let expectation = AttachRequestExpectation {
            device_id: initial_access.device_id(),
            identity_generation: initial_access.identity_generation(),
            access_epoch: initial_access.auth_epoch(),
            target_core,
            target_core_generation: initial_access.target_core_generation(),
        };
        request.validate_against(expectation)?;
        if request_id == 0 || idempotency_key == [0; 16] {
            return Err(AttachError::InvalidRequest);
        }
        let open = StreamOpen::new(StreamOpenFields {
            class: Lane::Attach.code(),
            request_id,
            auth_epoch: initial_access.auth_epoch(),
            target_core,
            capability: CapabilitySet::ATTACH.bits(),
            address_ref: [0; 16],
            idempotency_key,
        });
        let stream = dispatch
            .open_local(open, now)
            .map_err(AttachError::Dispatch)?;
        Ok(Self {
            stream,
            open,
            request,
            initial_access,
            core,
            binding,
            assignment,
            previous_attach_epoch,
            previous_permit,
            sent: false,
            attached: false,
        })
    }

    /// Identifier of the local ATTACH stream.
    #[must_use]
    pub const fn stream_id(&self) -> StreamId {
        self.stream
    }

    /// The exact signed-open body this client sent.
    #[must_use]
    pub const fn signed_open(&self) -> StreamOpen {
        self.open
    }

    /// Request frame header/body. The caller queues both with `SessionIo`.
    pub fn request_frame(&self) -> Result<(FrameHeader, Vec<u8>), AttachError> {
        let body = self.request.encode();
        let header = FrameHeader::new(
            FrameKind::StreamData,
            self.stream.raw(),
            u32::try_from(body.len()).map_err(|_| AttachError::InvalidRequest)?,
        )
        .map_err(|_| AttachError::InvalidRequest)?;
        Ok((header, body.to_vec()))
    }

    /// Mark that the request frame was queued.
    pub fn mark_sent(&mut self) {
        self.sent = true;
    }

    /// Verify the response and call the required durable ingest adapter.
    ///
    /// This does not install admission state; it returns the exact receipts
    /// that [`Self::accept_response`] installs after this call succeeds.
    pub fn verify_response(
        &mut self,
        frame: &Frame,
        ingest: &mut dyn EdgeAttachIngest,
        now: MonoTime,
        now_us: u64,
    ) -> Result<EdgeAttached, AttachError> {
        if !self.sent {
            return Err(AttachError::NotSent);
        }
        if self.attached {
            return Err(AttachError::AlreadyAttached);
        }
        if frame.header().kind() != FrameKind::StreamData
            || frame.header().stream_id() != self.stream.raw()
        {
            return Err(AttachError::WrongStream);
        }
        let response = AttachResponse::parse(frame.payload())?;
        let expectation = AttachmentExpectation {
            net_id: self.initial_access.net_id(),
            device_id: self.request.device_id(),
            identity_generation: self.request.identity_generation(),
            access_epoch: self.request.access_epoch(),
            target_core_id: self.core.core_id(),
            target_core_generation: self.core.identity_generation(),
            client_nonce: self.request.client_nonce(),
            server_nonce: response.server_nonce(),
        };
        let grant = verify_attachment_grant(&AttachmentGrantVerification {
            signed: response.grant(),
            core: &self.core,
            binding: self.binding,
            expected: &expectation,
            previous_attach_epoch: self.previous_attach_epoch,
            now_us,
        })
        .map_err(AttachError::Attachment)?;
        if grant.attach_epoch() != self.request.requested_attach_epoch() {
            return Err(AttachError::EpochMismatch);
        }
        if grant.net_id() != self.assignment.net_id()
            || grant.subject_hash() != self.assignment.subject_hash()
            || grant.target_core_id() != self.assignment.anchor().core_id
            || grant.target_core_generation() != self.assignment.anchor().generation
        {
            return Err(AttachError::TargetMismatch);
        }
        let permit = verify_static_use_permit(&StaticUsePermitVerification {
            signed: response.permit(),
            core: &self.core,
            assignment: &self.assignment,
            attachment: &grant,
            previous_permit: self.previous_permit,
            now_us,
        })
        .map_err(AttachError::Permit)?;
        if grant.target_core_id() != self.initial_access.target_core_id()
            || grant.target_core_generation() != self.initial_access.target_core_generation()
            || grant.policy_digest() != self.initial_access.policy_digest()
            || grant.root_fingerprint() != self.initial_access.root_fingerprint()
        {
            return Err(AttachError::TargetMismatch);
        }
        let auth = AuthEpoch::from_raw(grant.access_epoch()).ok_or(AttachError::AccessMismatch)?;
        let attach = AttachEpoch::from_raw(grant.attach_epoch()).ok_or(AttachError::EpochReplay)?;
        let address_epoch =
            AddressEpoch::from_raw(permit.permit_seq()).ok_or(AttachError::InvalidResponse)?;
        let address_ref =
            AddressRef::from_bytes(permit.assignment_id()).ok_or(AttachError::InvalidResponse)?;
        let receipt = AttachmentReceipt {
            auth_epoch: auth,
            attach_epoch: attach,
            valid_until: mono_deadline(now, now_us, grant.validity().1)?,
        };
        let address = AddressProof {
            mode: AddressMode::Static,
            auth_epoch: auth,
            attach_epoch: attach,
            epoch: address_epoch,
            address_ref,
            valid_until: mono_deadline(now, now_us, permit.validity().1)?,
        };
        ingest
            .ingest(EdgeAttachIngestRequest {
                signed_grant: response.grant(),
                signed_permit: response.permit(),
                verified_grant: &grant,
                verified_permit: &permit,
                assignment: &self.assignment,
                now_us,
            })
            .map_err(AttachError::Commit)?;
        self.attached = true;
        Ok(EdgeAttached {
            stream: self.stream,
            grant,
            permit,
            assignment: self.assignment.clone(),
            receipt,
            address,
            committed: AttachCommitted::new(),
        })
    }

    /// Verify, durably ingest, then install attachment and address admission.
    pub fn accept_response(
        &mut self,
        frame: &Frame,
        guard: &mut AdmissionGuard,
        ingest: &mut dyn EdgeAttachIngest,
        now: MonoTime,
        now_us: u64,
    ) -> Result<EdgeAttached, AttachError> {
        let attached = self.verify_response(frame, ingest, now, now_us)?;
        guard
            .install_attachment(attached.receipt, now)
            .map_err(AttachError::Admission)?;
        guard
            .install_address(attached.address, now)
            .map_err(AttachError::Admission)?;
        Ok(attached)
    }
}

/// Core-side bounded ATTACH state.
pub struct AttachServer {
    peer: VerifiedNamedPeer,
    initial_access: VerifiedInitialAccess,
    assignment: VerifiedStaticAssignment,
    core: VerifiedCoreOperational,
    binding: ChannelBinding,
    attachment_signer: CoreAttachmentSigner,
    permit_signer: CoreStaticPermitSigner,
    ledger: StaticPermitLedger,
    local_target: LocalCoreTarget,
    previous_attach_epoch: Option<u64>,
    previous_permit: Option<PermitPosition>,
    commit: Box<dyn CoreAttachCommit>,
    streams: StreamLedger,
    stream: Option<StreamId>,
    open: Option<StreamOpen>,
    state: ServerState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ServerState {
    AwaitingOpen,
    AwaitingRequest,
    Responded,
    Closed,
}

impl AttachServer {
    /// Build the Core state from verified peer/PKI inputs.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        peer: VerifiedNamedPeer,
        initial_access: VerifiedInitialAccess,
        assignment: VerifiedStaticAssignment,
        core: VerifiedCoreOperational,
        binding: ChannelBinding,
        attachment_signer: CoreAttachmentSigner,
        permit_signer: CoreStaticPermitSigner,
        mut ledger: StaticPermitLedger,
        local_target: LocalCoreTarget,
        previous_attach_epoch: Option<u64>,
        previous_permit: Option<PermitPosition>,
        commit: Box<dyn CoreAttachCommit>,
    ) -> Result<Self, AttachError> {
        if peer.role() != NodeRole::Edge {
            return Err(AttachError::PeerMismatch);
        }
        if peer.net_id() != initial_access.net_id()
            || peer.node_id() != initial_access.device_id()
            || peer.identity_generation() != initial_access.identity_generation()
        {
            return Err(AttachError::PeerMismatch);
        }
        if initial_access.target_core_id() != core.core_id()
            || initial_access.target_core_generation() != core.identity_generation()
            || initial_access.policy_digest() != core.policy_digest()
            || initial_access.root_fingerprint() != core.root_fingerprint()
        {
            return Err(AttachError::TargetMismatch);
        }
        let subject = assignment.subject();
        if assignment.net_id() != initial_access.net_id()
            || subject.device_id != initial_access.device_id()
            || subject.identity_generation != initial_access.identity_generation()
            || assignment.anchor().core_id != core.core_id()
            || assignment.anchor().generation != core.identity_generation()
            || assignment.network_policy_digest() != core.policy_digest()
            || assignment.root_fingerprint() != core.root_fingerprint()
        {
            return Err(AttachError::TargetMismatch);
        }
        if !initial_access.grants(AccessCapabilities::ATTACH) {
            return Err(AttachError::AccessMismatch);
        }
        ledger
            .register_assignment(&assignment.to_ledger_assignment())
            .map_err(AttachError::Static)?;
        let streams = StreamLedger::new(Role::Responder, 1).map_err(AttachError::Stream)?;
        Ok(Self {
            peer,
            initial_access,
            assignment,
            core,
            binding,
            attachment_signer,
            permit_signer,
            ledger,
            local_target,
            previous_attach_epoch,
            previous_permit,
            commit,
            streams,
            stream: None,
            open: None,
            state: ServerState::AwaitingOpen,
        })
    }

    /// Consume one post-auth frame.
    pub fn on_frame(
        &mut self,
        frame: Frame,
        now_us: u64,
    ) -> Result<AttachServerOutcome, AttachError> {
        match frame.header().kind() {
            FrameKind::StreamOpen => self.on_open(&frame, now_us),
            FrameKind::StreamData => self.on_data(&frame, now_us),
            FrameKind::StreamFin => self.on_fin(&frame),
            FrameKind::StreamRst => self.on_reset(&frame),
            _ => Err(AttachError::UnexpectedFrame),
        }
    }

    fn on_open(&mut self, frame: &Frame, now_us: u64) -> Result<AttachServerOutcome, AttachError> {
        if self.state != ServerState::AwaitingOpen {
            return Err(AttachError::WrongState);
        }
        let body = StreamOpen::parse_frame(frame).map_err(AttachError::Open)?;
        let id = StreamId::from_wire(frame.header().stream_id()).map_err(AttachError::Stream)?;
        let valid = body.class() == Lane::Attach.code()
            && body.target_core() == self.local_target.node_id()
            && body.auth_epoch() == self.initial_access.auth_epoch()
            && body.capability() == CapabilitySet::ATTACH.bits()
            && body.address_ref() == [0; 16]
            && body.request_id() != 0
            && body.idempotency_key() != [0; 16]
            && self.initial_access.is_valid_at(now_us)
            && self.initial_access.grants(AccessCapabilities::ATTACH);
        if !valid {
            self.streams
                .reject_peer_open(id)
                .map_err(AttachError::Stream)?;
            return Err(AttachError::OpenRejected { id });
        }
        match self
            .streams
            .on_peer_open(id, Lane::Attach)
            .map_err(AttachError::Stream)?
        {
            crate::next_stream::PeerOpen::Accepted { .. } => {
                self.stream = Some(id);
                self.open = Some(body);
                self.state = ServerState::AwaitingRequest;
                Ok(AttachServerOutcome::OpenAccepted { id })
            }
            crate::next_stream::PeerOpen::Refused { id, refusal } => {
                Err(AttachError::OpenRefused { id, refusal })
            }
        }
    }

    fn on_data(&mut self, frame: &Frame, now_us: u64) -> Result<AttachServerOutcome, AttachError> {
        if self.state != ServerState::AwaitingRequest {
            return Err(AttachError::WrongState);
        }
        let id = StreamId::from_wire(frame.header().stream_id()).map_err(AttachError::Stream)?;
        if self.stream != Some(id) {
            return Err(AttachError::WrongStream);
        }
        match self
            .streams
            .on_peer_data(id, frame.header().payload_len())
            .map_err(AttachError::Stream)?
        {
            crate::next_stream::DataOutcome::Deliver { .. } => {}
            crate::next_stream::DataOutcome::Drop { .. } => {
                return Err(AttachError::DataWithoutContext);
            }
        }
        let request = AttachRequest::parse(frame.payload())?;
        let expectation = AttachRequestExpectation {
            device_id: self.peer.node_id(),
            identity_generation: self.peer.identity_generation(),
            access_epoch: self.initial_access.auth_epoch(),
            target_core: self.local_target.node_id(),
            target_core_generation: self.core.identity_generation(),
        };
        request.validate_against(expectation)?;
        request.validate_freshness(now_us, self.previous_attach_epoch)?;
        let (response, attached) = self.propose(request, now_us)?;
        self.state = ServerState::Responded;
        let body = response.encode();
        let header = FrameHeader::new(
            FrameKind::StreamData,
            id.raw(),
            u32::try_from(body.len()).map_err(|_| AttachError::InvalidResponse)?,
        )
        .map_err(|_| AttachError::InvalidResponse)?;
        Ok(AttachServerOutcome::Response {
            id,
            header,
            body,
            attached: Box::new(attached),
        })
    }

    fn propose(
        &mut self,
        request: AttachRequest,
        now_us: u64,
    ) -> Result<(AttachResponse, CoreAttached), AttachError> {
        let open = self.open.ok_or(AttachError::WrongState)?;
        if request.access_epoch() != open.auth_epoch()
            || request.target_core() != open.target_core()
        {
            return Err(AttachError::AccessMismatch);
        }
        let expected = AttachRequestExpectation {
            device_id: self.initial_access.device_id(),
            identity_generation: self.initial_access.identity_generation(),
            access_epoch: self.initial_access.auth_epoch(),
            target_core: self.local_target.node_id(),
            target_core_generation: self.core.identity_generation(),
        };
        request.validate_against(expected)?;
        if !self.initial_access.authorizes_attachment(
            now_us,
            self.initial_access.net_id(),
            request.device_id(),
            request.identity_generation(),
            request.access_epoch(),
            self.core.core_id(),
            self.core.identity_generation(),
        ) {
            return Err(AttachError::AccessMismatch);
        }
        let max_expires = self
            .initial_access
            .expires()
            .min(self.core.authorization_validity().1)
            .min(self.core.hop_validity().1)
            .min(self.assignment.validity().1);
        let expires = request.requested_expires().min(max_expires);
        if expires <= now_us {
            return Err(AttachError::Expired);
        }
        let server_nonce = fresh_nonce(request.client_nonce())?;
        let attachment_id = fresh_id()?;
        let grant = AttachmentGrant::new(
            self.binding,
            self.initial_access.net_id(),
            attachment_id,
            request.device_id(),
            request.identity_generation(),
            request.access_epoch(),
            request.requested_attach_epoch(),
            self.core.core_id(),
            self.core.identity_generation(),
            request.client_nonce(),
            server_nonce,
            now_us,
            expires,
        )
        .map_err(AttachError::Attachment)?;
        let signed_grant = self
            .attachment_signer
            .sign(&grant, now_us)
            .map_err(AttachError::Attachment)?;
        let expectation = AttachmentExpectation {
            net_id: self.initial_access.net_id(),
            device_id: request.device_id(),
            identity_generation: request.identity_generation(),
            access_epoch: request.access_epoch(),
            target_core_id: self.core.core_id(),
            target_core_generation: self.core.identity_generation(),
            client_nonce: request.client_nonce(),
            server_nonce,
        };
        let verified_grant = verify_attachment_grant(&AttachmentGrantVerification {
            signed: &signed_grant,
            core: &self.core,
            binding: self.binding,
            expected: &expectation,
            previous_attach_epoch: self.previous_attach_epoch,
            now_us,
        })
        .map_err(AttachError::Attachment)?;
        let facts = AttachmentFacts {
            net_id: verified_grant.net_id(),
            session_id: verified_grant.session_id().as_bytes(),
            subject: verified_grant.subject_hash(),
            identity_generation: verified_grant.identity_generation(),
            access_epoch: verified_grant.access_epoch(),
            attach_epoch: verified_grant.attach_epoch(),
            target_core_id: verified_grant.target_core_id(),
            target_core_generation: verified_grant.target_core_generation(),
            instance_id: None,
        };
        let permit_seq = next_permit_seq(
            self.assignment.assignment_id(),
            self.assignment.assignment_epoch(),
            self.previous_permit,
        )?;
        // A new channel-bound ATTACH is a new session, not a renewal of the
        // old active permit. A restored ledger must already have ended and
        // cleared the old holder; the durable position still advances replay
        // protection and the signature verifier independently checks it.
        let permit_id = fresh_id()?;
        let request_permit = PermitRequest {
            address: V4Address::new(self.assignment.address().octets()),
            assignment_id: self.assignment.assignment_id(),
            assignment_epoch: self.assignment.assignment_epoch(),
            permit_id,
            permit_seq,
            identity_generation: verified_grant.identity_generation(),
            access_epoch: verified_grant.access_epoch(),
            attach_epoch: verified_grant.attach_epoch(),
            session_id: verified_grant.session_id().as_bytes(),
            instance_id: None,
            anchor_generation: self.assignment.anchor().generation,
            predecessor_permit_seq: None,
        };
        let mut staged = self.ledger.clone();
        let acquisition = staged
            .acquire(&facts, &request_permit)
            .map_err(AttachError::Static)?;
        let signed_permit = self
            .permit_signer
            .issue(
                &self.assignment,
                &verified_grant,
                &acquisition.permit(),
                now_us,
                expires,
                self.previous_permit,
                now_us,
            )
            .map_err(AttachError::Permit)?;
        let verified_permit = verify_static_use_permit(&StaticUsePermitVerification {
            signed: &signed_permit,
            core: &self.core,
            assignment: &self.assignment,
            attachment: &verified_grant,
            previous_permit: self.previous_permit,
            now_us,
        })
        .map_err(AttachError::Permit)?;
        let position = verified_permit.position();
        self.commit
            .commit(CoreAttachCommitRequest {
                request_id: open.request_id(),
                idempotency_key: open.idempotency_key(),
                signed_grant: &signed_grant,
                signed_permit: &signed_permit,
                verified_grant: &verified_grant,
                verified_permit: &verified_permit,
                assignment: &self.assignment,
                attachment_expires_us: verified_grant.validity().1,
                permit_expires_us: verified_permit.validity().1,
                now_us,
            })
            .map_err(AttachError::Commit)?;
        self.ledger = staged;
        self.previous_attach_epoch = Some(verified_grant.attach_epoch());
        self.previous_permit = Some(position);
        let stream = self.stream.ok_or(AttachError::WrongState)?;
        let response =
            AttachResponse::new(server_nonce, signed_grant.clone(), signed_permit.clone());
        Ok((
            response,
            CoreAttached {
                stream,
                grant: verified_grant,
                permit: verified_permit,
                signed_grant,
                signed_permit,
                position,
                committed: AttachCommitted::new(),
            },
        ))
    }

    fn on_fin(&mut self, frame: &Frame) -> Result<AttachServerOutcome, AttachError> {
        let id = StreamId::from_wire(frame.header().stream_id()).map_err(AttachError::Stream)?;
        let outcome = self.streams.on_peer_fin(id).map_err(AttachError::Stream)?;
        if outcome == FinOutcome::Closed {
            self.state = ServerState::Closed;
        }
        Ok(AttachServerOutcome::Fin { id, outcome })
    }

    fn on_reset(&mut self, frame: &Frame) -> Result<AttachServerOutcome, AttachError> {
        let id = StreamId::from_wire(frame.header().stream_id()).map_err(AttachError::Stream)?;
        let outcome = self
            .streams
            .on_peer_reset(id)
            .map_err(AttachError::Stream)?;
        self.state = ServerState::Closed;
        Ok(AttachServerOutcome::Reset { id, outcome })
    }
}

/// One Core-side result.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum AttachServerOutcome {
    OpenAccepted {
        id: StreamId,
    },
    Response {
        id: StreamId,
        header: FrameHeader,
        body: Vec<u8>,
        attached: Box<CoreAttached>,
    },
    Fin {
        id: StreamId,
        outcome: FinOutcome,
    },
    Reset {
        id: StreamId,
        outcome: ResetOutcome,
    },
}

fn check_attached_validity(
    grant: &VerifiedAttachmentGrant,
    permit: &VerifiedStaticUsePermit,
    now_us: u64,
) -> Result<(), AttachError> {
    let (grant_start, grant_end) = grant.validity();
    let (permit_start, permit_end) = permit.validity();
    if now_us < grant_start || now_us >= grant_end || now_us < permit_start || now_us >= permit_end {
        return Err(AttachError::Expired);
    }
    Ok(())
}

/// Edge-side bounded ATTACH driver. It owns the `SessionIo` and never exposes
/// its private type.
pub struct EdgeAttachSession {
    io: SessionIo,
    dispatch: SessionDispatch,
    client: AttachClient,
    ingest: Box<dyn EdgeAttachIngest>,
    attached: Option<EdgeAttached>,
    expired: bool,
    utc_floor: u64,
    mono_floor: MonoTime,
}

impl EdgeAttachSession {
    /// Poll one frame. `Attached` is emitted only after durable ingest and
    /// admission installation. After that, frames are returned unchanged.
    pub fn poll(&mut self, now_us: u64, now: MonoTime) -> Result<EdgeAttachEvent, AttachError> {
        if self.expired {
            return Err(AttachError::Expired);
        }
        if now_us < self.utc_floor || now < self.mono_floor {
            self.expired = true;
            return Err(AttachError::Expired);
        }
        self.utc_floor = now_us;
        self.mono_floor = now;
        if let Some(attached) = &self.attached
            && (check_attached_validity(&attached.grant, &attached.permit, now_us).is_err()
                || !self.client.initial_access.is_valid_at(now_us)
                || !self.client.core.is_valid_at(now_us)
                || !matches!(self.dispatch.policy().guard().attachment_state(now), crate::next_admission::State::Current(_))
                || !matches!(self.dispatch.policy().guard().address_state(now), crate::next_admission::State::Current(_)))
        {
            self.expired = true;
            return Err(AttachError::Expired);
        }
        let frame = self.io.poll_frame().map_err(|_| AttachError::Io)?;
        // STREAM_OPEN must be flushed before STREAM_DATA. A busy writer is
        // retried on later turns without duplicating either frame.
        if !self.client.sent {
            let (header, body) = self.client.request_frame()?;
            if self.io.queue_frame(header, &body).map_err(|_| AttachError::Io)? {
                self.client.mark_sent();
            }
        }
        let Some(frame) = frame else {
            return Ok(EdgeAttachEvent::Idle);
        };
        if self.attached.is_some() {
            return Ok(EdgeAttachEvent::Frame(frame));
        }
        let attached = self.client.accept_response(
            &frame,
            self.dispatch.guard_mut(),
            self.ingest.as_mut(),
            now,
            now_us,
        )?;
        self.attached = Some(attached.clone());
        Ok(EdgeAttachEvent::Attached(Box::new(attached)))
    }

    pub fn next_wake(&self, now: Instant) -> Option<Instant> {
        self.io.next_wake(now)
    }

    pub const fn stream_id(&self) -> StreamId {
        self.client.stream
    }

    pub fn attached(&self) -> Option<&EdgeAttached> {
        if self.expired { None } else { self.attached.as_ref() }
    }

    /// Read-only admission state after `Attached`.
    pub fn guard(&self) -> &AdmissionGuard {
        self.dispatch.policy().guard()
    }

    /// Called by the authenticated revocation/fencing owner after its durable
    /// decision commits. All subsequent polls fail closed; the caller must
    /// immediately drop the session and every associated data-plane resource.
    /// This method does not verify or persist a revocation event.
    pub fn terminate_authorization(&mut self, now: MonoTime) {
        self.dispatch.guard_mut().revoke(now);
        self.expired = true;
    }

    /// Finish the local ATTACH stream after `Attached`.
    pub fn finish_attach(&mut self) -> Option<crate::next_stream::LocalClose> {
        self.dispatch.fin_local(self.client.stream)
    }
}

/// One Edge-side event.
#[derive(Debug)]
#[non_exhaustive]
pub enum EdgeAttachEvent {
    Idle,
    Attached(Box<EdgeAttached>),
    Frame(Frame),
}

/// Core-side bounded ATTACH driver.
pub struct CoreAttachSession {
    io: SessionIo,
    server: AttachServer,
    pending: Option<(FrameHeader, Vec<u8>, CoreAttached)>,
    flushing: Option<CoreAttached>,
    committed: Option<CoreAttached>,
    expired: bool,
    utc_floor: u64,
}

impl CoreAttachSession {
    /// Poll one frame. The response is queued only after the durable commit;
    /// `Committed` is emitted only after the response has been flushed.
    pub fn poll(&mut self, now_us: u64) -> Result<CoreAttachEvent, AttachError> {
        if self.expired {
            return Err(AttachError::Expired);
        }
        if now_us < self.utc_floor {
            self.expired = true;
            return Err(AttachError::Expired);
        }
        self.utc_floor = now_us;
        if let Some(attached) = self.committed.as_ref()
            .or(self.flushing.as_ref())
            .or_else(|| self.pending.as_ref().map(|(_, _, attached)| attached))
            && (check_attached_validity(&attached.grant, &attached.permit, now_us).is_err()
                || !self.server.initial_access.is_valid_at(now_us)
                || !self.server.core.is_valid_at(now_us))
        {
            self.expired = true;
            return Err(AttachError::Expired);
        }
        if self.flushing.is_some() {
            if !self.io.flush_queued().map_err(|_| AttachError::Io)? {
                return Ok(CoreAttachEvent::Idle);
            }
            let attached = self.flushing.take().ok_or(AttachError::WrongState)?;
            self.committed = Some(attached.clone());
            return Ok(CoreAttachEvent::Committed(Box::new(attached)));
        }
        if let Some((header, body, attached)) = self.pending.take() {
            match self
                .io
                .queue_frame(header, &body)
                .map_err(|_| AttachError::Io)?
            {
                true => {
                    self.flushing = Some(attached);
                    return self.poll(now_us);
                }
                false => {
                    self.pending = Some((header, body, attached));
                    self.io.flush_queued().map_err(|_| AttachError::Io)?;
                    return Ok(CoreAttachEvent::Idle);
                }
            }
        }
        let Some(frame) = self.io.poll_frame().map_err(|_| AttachError::Io)? else {
            return Ok(CoreAttachEvent::Idle);
        };
        if self.committed.is_some() {
            return Ok(CoreAttachEvent::Frame(frame));
        }
        match self.server.on_frame(frame, now_us)? {
            AttachServerOutcome::OpenAccepted { id } => Ok(CoreAttachEvent::OpenAccepted { id }),
            AttachServerOutcome::Response {
                header,
                body,
                attached,
                ..
            } => {
                self.pending = Some((header, body, *attached));
                self.poll(now_us)
            }
            AttachServerOutcome::Fin { id, outcome } => Ok(CoreAttachEvent::Fin { id, outcome }),
            AttachServerOutcome::Reset { id, outcome } => {
                Ok(CoreAttachEvent::Reset { id, outcome })
            }
        }
    }

    pub fn next_wake(&self, now: Instant) -> Option<Instant> {
        self.io.next_wake(now)
    }

    pub fn committed(&self) -> Option<&CoreAttached> {
        if self.expired { None } else { self.committed.as_ref() }
    }

    /// Apply an independently verified, durable revocation/fence decision.
    /// The owner must immediately drop the session and its data-plane state;
    /// this method does not authenticate or persist the decision itself.
    pub fn terminate_authorization(&mut self) {
        self.expired = true;
    }
}

/// One Core-side event.
#[derive(Debug)]
#[non_exhaustive]
pub enum CoreAttachEvent {
    Idle,
    OpenAccepted { id: StreamId },
    Committed(Box<CoreAttached>),
    Frame(Frame),
    Fin { id: StreamId, outcome: FinOutcome },
    Reset { id: StreamId, outcome: ResetOutcome },
}

/// The current ATTACH exchange sends each signed object bundle in one frame.
/// Check both directions before opening or durably committing anything.
fn validate_attach_frame_limits(exchange: &VerifiedHelloExchange) -> Result<(), AttachError> {
    let class = Lane::Attach.code();
    let attach_mask = 1u16 << (class - 1);
    if exchange.hello().classes() & attach_mask == 0
        || exchange.ack().granted_classes() & attach_mask == 0
    {
        return Err(AttachError::FrameLimit);
    }
    validate_attach_frame_sizes(
        exchange.hello_limits().max_frame(),
        exchange.ack_limits().max_frame(),
        exchange.hello_limits().lanes().ceiling(class).unwrap_or(0),
        exchange.ack_limits().lanes().ceiling(class).unwrap_or(0),
    )
}

fn validate_attach_frame_sizes(hello_max: u32, ack_max: u32, hello_lane: u32, ack_lane: u32) -> Result<(), AttachError> {
    if (hello_max as usize) < ATTACH_RESPONSE_LEN || (ack_max as usize) < ATTACH_REQUEST_LEN
        || (hello_lane as usize) < ATTACH_RESPONSE_LEN || (ack_lane as usize) < ATTACH_REQUEST_LEN
    {
        return Err(AttachError::FrameLimit);
    }
    Ok(())
}

// An independently verified access token is not necessarily from the same
// authority as this channel. Bind it to the exact named-TLS policy and target
// before allowing either driver to touch the stream or durable store.
fn validate_exchange_authority(
    exchange: &VerifiedHelloExchange,
    role: EndpointRole,
    initial: &VerifiedInitialAccess,
    core: &VerifiedCoreOperational,
    target: LocalCoreTarget,
    now_us: u64,
) -> Result<(), AttachError> {
    if exchange.local_role() != role {
        return Err(AttachError::PeerMismatch);
    }
    let policy = exchange.policy();
    let target_core = exchange.target_core();
    let target_node = boreas_pki::node_id(target_core.core_id(), 1, boreas_pki::NodeRole::Core)
        .map_err(|_| AttachError::TargetMismatch)?;
    if target.node_id() != target_node
        || target_core.core_id() != core.core_id()
        || target_core.identity_generation() != core.identity_generation()
        || policy.net_id() != initial.net_id()
        || policy.policy_digest() != initial.policy_digest()
        || policy.root_key_fingerprint() != initial.root_fingerprint()
        || core.net_id() != initial.net_id()
        || core.policy_digest() != initial.policy_digest()
        || core.root_fingerprint() != initial.root_fingerprint()
        || core.core_id() != initial.target_core_id()
        || core.identity_generation() != initial.target_core_generation()
    {
        return Err(AttachError::TargetMismatch);
    }
    let peer = exchange.peer();
    let peer_matches = match role {
        EndpointRole::Edge => {
            peer.role() == NodeRole::Core
                && peer.node_id() == target_node
                && peer.identity_generation() == core.identity_generation()
        }
        EndpointRole::Core => {
            peer.role() == NodeRole::Edge
                && peer.node_id() == initial.device_id()
                && peer.identity_generation() == initial.identity_generation()
        }
    };
    if !peer_matches || peer.net_id() != initial.net_id() {
        return Err(AttachError::PeerMismatch);
    }
    let (policy_start, policy_end) = policy.validity();
    if now_us < policy_start
        || now_us >= policy_end
        || !initial.is_valid_at(now_us)
        || !core.is_valid_at(now_us)
    {
        return Err(AttachError::Expired);
    }
    Ok(())
}

fn validate_edge_guard(
    initial: &VerifiedInitialAccess,
    guard: &AdmissionGuard,
) -> Result<(), AttachError> {
    match guard.class() {
        crate::next_admission::Class::Device { node_id, generation }
            if node_id.get() == initial.device_id()
                && generation.get() == initial.identity_generation() => {}
        _ => return Err(AttachError::PeerMismatch),
    }
    if Some(guard.auth_epoch()) != AuthEpoch::from_raw(initial.auth_epoch())
        || guard.granted().bits() & !u32::from(initial.capabilities().bits()) != 0
        || guard.granted().bits() & CapabilitySet::ATTACH.bits() == 0
    {
        return Err(AttachError::AccessMismatch);
    }
    Ok(())
}

/// Edge entry: named inner + HELLO are already verified; this owns `SessionIo`.
#[allow(clippy::too_many_arguments)]
pub fn attach_edge(
    exchange: VerifiedHelloExchange,
    keepalive: WsKeepaliveInterval,
    input: EdgeAttachInput,
    request: AttachRequest,
    request_id: u64,
    idempotency_key: [u8; 16],
    now_us: u64,
    now: MonoTime,
    ingest: Box<dyn EdgeAttachIngest>,
) -> Result<EdgeAttachSession, AttachError> {
    validate_attach_frame_limits(&exchange)?;
    validate_exchange_authority(
        &exchange,
        EndpointRole::Edge,
        &input.initial_access,
        &input.core,
        input.local_target,
        now_us,
    )?;
    validate_edge_guard(&input.initial_access, &input.admission)?;
    let binding = ChannelBinding::from_exporter(exchange.channel_binding());
    let mut dispatch =
        SessionDispatch::new(Role::Initiator, 4, input.admission, input.local_target)
            .map_err(AttachError::Dispatch)?;
    let client = AttachClient::open(
        &mut dispatch,
        input.initial_access,
        input.core,
        binding,
        input.assignment,
        input.previous_attach_epoch,
        input.previous_permit,
        request,
        request_id,
        idempotency_key,
        now_us,
        now,
    )?;
    let mut io = SessionIo::new(exchange, keepalive).map_err(|_| AttachError::Io)?;
    let open = client.signed_open();
    let header = open.header(client.stream_id().raw()).map_err(|_| AttachError::InvalidRequest)?;
    if !io.queue_frame(header, &open.encode()).map_err(|_| AttachError::Io)? {
        return Err(AttachError::Busy);
    }
    Ok(EdgeAttachSession {
        io,
        dispatch,
        client,
        ingest,
        attached: None,
        expired: false,
        utc_floor: now_us,
        mono_floor: now,
    })
}

/// Core entry: named inner + HELLO are already verified; this owns `SessionIo`.
#[allow(clippy::too_many_arguments)]
pub fn attach_core(
    exchange: VerifiedHelloExchange,
    keepalive: WsKeepaliveInterval,
    input: CoreAttachInput,
    commit: Box<dyn CoreAttachCommit>,
    now_us: u64,
) -> Result<CoreAttachSession, AttachError> {
    validate_attach_frame_limits(&exchange)?;
    validate_exchange_authority(
        &exchange,
        EndpointRole::Core,
        &input.initial_access,
        &input.core,
        input.local_target,
        now_us,
    )?;
    let binding = ChannelBinding::from_exporter(exchange.channel_binding());
    let peer = exchange.peer();
    let io = SessionIo::new(exchange, keepalive).map_err(|_| AttachError::Io)?;
    let server = AttachServer::new(
        peer,
        input.initial_access,
        input.assignment,
        input.core,
        binding,
        input.attachment_signer,
        input.permit_signer,
        input.ledger,
        input.local_target,
        input.previous_attach_epoch,
        input.previous_permit,
        commit,
    )?;
    Ok(CoreAttachSession {
        io,
        server,
        pending: None,
        flushing: None,
        committed: None,
        expired: false,
        utc_floor: now_us,
    })
}

fn check_edge_inputs(
    initial_access: &VerifiedInitialAccess,
    core: &VerifiedCoreOperational,
    assignment: &VerifiedStaticAssignment,
    request_access_epoch: u64,
    now_us: u64,
) -> Result<(), AttachError> {
    if !initial_access.is_valid_at(now_us)
        || !initial_access.grants(AccessCapabilities::ATTACH)
        || request_access_epoch != initial_access.auth_epoch()
    {
        return Err(AttachError::AccessMismatch);
    }
    if core.net_id() != initial_access.net_id()
        || core.core_id() != initial_access.target_core_id()
        || core.identity_generation() != initial_access.target_core_generation()
        || core.policy_digest() != initial_access.policy_digest()
        || core.root_fingerprint() != initial_access.root_fingerprint()
    {
        return Err(AttachError::TargetMismatch);
    }
    let subject = assignment.subject();
    if assignment.net_id() != initial_access.net_id()
        || subject.device_id != initial_access.device_id()
        || subject.identity_generation != initial_access.identity_generation()
        || assignment.anchor().core_id != core.core_id()
        || assignment.anchor().generation != core.identity_generation()
        || assignment.network_policy_digest() != core.policy_digest()
        || assignment.root_fingerprint() != core.root_fingerprint()
    {
        return Err(AttachError::TargetMismatch);
    }
    Ok(())
}

fn fresh_nonce(client_nonce: [u8; 32]) -> Result<[u8; 32], AttachError> {
    for _ in 0..8 {
        let nonce = csprng::random_array::<32>().map_err(|_| AttachError::Entropy)?;
        if nonce != [0; 32] && nonce != client_nonce {
            return Ok(nonce);
        }
    }
    Err(AttachError::Entropy)
}

fn fresh_id() -> Result<[u8; 16], AttachError> {
    for _ in 0..8 {
        let id = csprng::random_array::<16>().map_err(|_| AttachError::Entropy)?;
        if id != [0; 16] {
            return Ok(id);
        }
    }
    Err(AttachError::Entropy)
}

fn next_permit_seq(
    assignment_id: [u8; 16],
    assignment_epoch: u64,
    previous: Option<PermitPosition>,
) -> Result<u64, AttachError> {
    let Some(previous) = previous else {
        return Ok(1);
    };
    if previous.assignment_id != assignment_id || previous.assignment_epoch != assignment_epoch {
        return Ok(1);
    }
    previous
        .permit_seq
        .checked_add(1)
        .ok_or(AttachError::EpochReplay)
}

fn mono_deadline(now: MonoTime, now_us: u64, expires_us: u64) -> Result<MonoTime, AttachError> {
    if expires_us <= now_us {
        return Err(AttachError::Expired);
    }
    let remaining_ms = (expires_us - now_us) / 1_000;
    if remaining_ms == 0 {
        return Err(AttachError::ExpiryTooSoon);
    }
    now.checked_add_millis(remaining_ms)
        .ok_or(AttachError::Overflow)
}

/// Failure classes are secret-free and choose no wire code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum AttachError {
    Io,
    Busy,
    NotSent,
    AlreadyAttached,
    WrongStream,
    WrongState,
    UnexpectedFrame,
    InvalidRequest,
    InvalidResponse,
    /// Negotiated frames cannot carry the signed ATTACH exchange.
    FrameLimit,
    Open(OpenError),
    PeerMismatch,
    AccessMismatch,
    TargetMismatch,
    EpochMismatch,
    EpochReplay,
    Expired,
    ExpiryTooSoon,
    Overflow,
    Entropy,
    DataWithoutContext,
    OpenRejected { id: StreamId },
    OpenRefused { id: StreamId, refusal: Refusal },
    Attachment(boreas_pki::next_attach::Error),
    Permit(boreas_pki::next_static_permit::Error),
    Static(boreas_pki::next_static::Error),
    Admission(AdmissionError),
    Stream(StreamError),
    Dispatch(DispatchError),
    Commit(AttachCommitError),
}

impl AttachError {
    #[must_use]
    pub const fn is_connection_error(self) -> bool {
        !matches!(
            self,
            Self::Busy | Self::NotSent | Self::OpenRejected { .. } | Self::OpenRefused { .. }
        )
    }

    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::Io => "attach transport failed",
            Self::Busy => "attach writer is busy",
            Self::NotSent => "attach request was not sent",
            Self::AlreadyAttached => "attach response was already accepted",
            Self::WrongStream => "attach frame is not on the attach stream",
            Self::WrongState => "attach frame is out of order",
            Self::UnexpectedFrame => "attach frame type is not supported",
            Self::InvalidRequest => "attach request is invalid",
            Self::InvalidResponse => "attach response is invalid",
            Self::FrameLimit => "negotiated frame limit cannot carry the attach exchange",
            Self::Open(error) => error.message(),
            Self::PeerMismatch => "attach peer/device does not match verified facts",
            Self::AccessMismatch => "attach access authorization does not match",
            Self::TargetMismatch => "attach target core does not match verified facts",
            Self::EpochMismatch => "attach epoch does not match the request",
            Self::EpochReplay => "attach epoch or permit sequence replayed",
            Self::Expired => "attach expiry is not current",
            Self::ExpiryTooSoon => "attach expiry is too close for monotonic admission",
            Self::Overflow => "attach deadline overflow",
            Self::Entropy => "attach entropy source failed",
            Self::DataWithoutContext => "attach data has no live stream context",
            Self::OpenRejected { .. } => "attach stream open was rejected",
            Self::OpenRefused { .. } => "attach stream open was refused",
            Self::Attachment(_) => "attachment grant verification failed",
            Self::Permit(_) => "static use permit verification failed",
            Self::Static(_) => "static permit ledger refused the attachment",
            Self::Admission(error) => error.message(),
            Self::Stream(error) => error.message(),
            Self::Dispatch(error) => error.message(),
            Self::Commit(error) => match error {
                AttachCommitError::Rejected => "durable attach commit was rejected",
                AttachCommitError::Unavailable => "durable attach store is unavailable",
            },
        }
    }
}

impl fmt::Display for AttachError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl Error for AttachError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Open(error) => Some(error),
            Self::Attachment(error) => Some(error),
            Self::Permit(error) => Some(error),
            Self::Static(error) => Some(error),
            Self::Admission(error) => Some(error),
            Self::Stream(error) => Some(error),
            Self::Dispatch(error) => Some(error),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests;
