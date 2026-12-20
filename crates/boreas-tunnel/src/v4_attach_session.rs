//! Real bounded ATTACH exchange after named inner authentication and HELLO.
//!
//! This module owns the v4 attachment bootstrap on top of
//! [`crate::v4_session_io::SessionIo`] and the verified PKI tokens. It does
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
//! [`crate::v4_static_permit::verify_static_use_permit`].
//!
//! The ATTACH wire exchange stays static-only: the statically authorized
//! attachment is established exactly as before, and a dynamic pooled address
//! is never spliced into it. The dynamic branch ([`DynamicAttachEvidence`],
//! [`AddressLeaseEvidence`]) instead seals an address that was authorized
//! by **this very attachment**: a Core-signed dynamic lease certificate
//! re-verified here with [`verify_envelope`] against the sealed grant, the
//! independently verified directory and the operational Core, turned into a
//! [`VerifiedDynamicUsePermit`] by [`verify_dynamic_use_permit`], tied to the
//! device's verified identity plus the Core's exact ACK result, a committed
//! allocator snapshot, current revocation state and the live fence. A dynamic
//! seal is a *replacement* of the standalone static seal — never a conversion
//! of a static permit into a lease, and never a relabeling of the ATTACH
//! wire. -------------------------------------------------------------------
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
//! non-ATTACH stream processing is outside this bootstrap. ATTACH payloads and
//! cumulative `CONN_CREDIT` are accounted by a private, single-owner ledger;
//! arbitrary post-ATTACH DATA is rejected, not misrepresented as accounted.
//! Edge can transfer the original transport, dispatch, credit ledger and
//! pending release watermark together to the business session after bilateral
//! ATTACH FIN and a quiet-state preflight. Core transfers the same objects.
//! The transfer carries a same-process [`AttachmentEvidenceSeal`] minted only
//! inside this module after the verified peer, the verified Core/Edge hop, the
//! exporter channel binding, the verified grant, the verified static use
//! permit, the verified assignment and the installed address proof all agree.
//! A dynamic seal ([`seal_dynamic_attachment_evidence`]) carries no static
//! permit or assignment: its seal holds only the verified dynamic use permit
//! and its [`AddressLeaseEvidence`], and it is minted only after the directory,
//! the lease certificate, the exact ACK result, the allocator commit, the
//! revocation/fence state and the guard's installed dynamic proof agree with
//! the same verified peer and exporter of the same ATTACH session.
//! A Core-to-Core relay is not an attached Edge and cannot mint that seal.
//! The lifecycle owner must continuously supply trusted time and revocations.
//! The caller maps [`AttachError`] to the session's RST/GOAWAY policy.
//! Dynamic ADDRESS allocation itself (ALLOCATE / ASSIGN / ACK / RENEW /
//! RELEASE on its own `Lane::Address` lane, including the durable client
//! state and the Core's allocator commit per
//! [`crate::v4_dynamic_address_owner::DynamicAddressOwner`]) is produced by
//! the ADDRESS owner, never by this module. This module only verifies the
//! *already committed* dynamic evidence and seals it as
//! [`DynamicAttachEvidence`]; until the runtime ADDRESS owner must drive that
//! flow (see the remaining blockers in the module docs of the dynamic seam),
//! the ATTACH entry points keep their static-only wire and refuse dynamic
//! input with [`AttachError::DynamicAddressNotAvailable`].

#![cfg(feature = "openssl-inner-tls")]
#![forbid(unsafe_code)]

use std::{error::Error, fmt, time::Instant};

use boreas_crypto::NodeRole;
use boreas_pki::{
    v4_access::{AccessCapabilities, VerifiedInitialAccess},
    v4_address_directory::VerifiedDirectory,
    v4_attach::{
        AttachmentExpectation, AttachmentGrant, AttachmentGrantVerification, ChannelBinding,
        CoreAttachmentSigner, SignedAttachmentGrant, VerifiedAttachmentGrant,
        VerifiedCoreOperational, verify_attachment_grant,
    },
    v4_core_trust::VerifiedCoreHopKey,
    v4_device_identity::VerifiedDeviceIdentity,
    v4_dynamic_lease::{
        VerifiedDynamicUsePermit, VerifiedLease, verify_dynamic_use_permit, verify_envelope,
    },
    v4_edge_trust::VerifiedNamedEdgeHop,
    v4_static::{AttachmentFacts, PermitRequest, StaticPermitLedger, V4Address},
    v4_static_permit::{
        CoreStaticPermitSigner, PermitPosition, SignedStaticUsePermit, StaticUsePermitVerification,
        VerifiedStaticUsePermit, verify_static_use_permit,
    },
    v4_static_trust::VerifiedStaticAssignment,
};
use boreas_proto::v4::{
    Frame, FrameHeader, FrameKind,
    lane_credit::{ConnCredit, LaneId},
    open::{OpenError, StreamOpen, StreamOpenFields},
};

use crate::{
    csprng,
    v4_admission::{
        AddressEpoch, AddressMode, AddressProof, AddressRef, AdmissionError, AdmissionGuard,
        AttachEpoch, AttachmentReceipt, AuthEpoch, CapabilitySet, MonoTime,
    },
    v4_business_session::BusinessSession,
    v4_credit::{LANE_COUNT, Lane},
    v4_hello_exchange::VerifiedHelloExchange,
    v4_hello_policy::EndpointRole,
    v4_inner_named::VerifiedNamedPeer,
    v4_io_credit::{InboundLease, IoCredit, OutboundReservation, OutboundWriteState},
    v4_mux_driver::{DataNotice, DriverEvent, MuxDriver},
    v4_mux_queue::{Budget, MuxQueue, QueueConfig},
    v4_session_bridge::{BridgeError, BridgeHandoff, SessionBridge, classify_session_io},
    v4_session_dispatch::{DispatchError, DispatchEvent, SessionDispatch},
    v4_session_io::SessionIo,
    v4_session_policy::LocalCoreTarget,
    v4_stream::{FinOutcome, Refusal, ResetOutcome, Role, StreamError, StreamId, StreamLedger},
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
const ATTACHMENT_TBS_LEN: usize = boreas_pki::v4_attach::ATTACHMENT_TBS_LEN;
const PERMIT_TBS_LEN: usize = boreas_pki::v4_static_permit::STATIC_USE_PERMIT_TBS_LEN;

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

/// The address authorization one ATTACH handoff may seal.
///
/// This is a closed type on purpose (architecture §6.1/§6.2/§11.1): a static
/// assignment and a dynamic ADDRESS lease are different evidence kinds, and
/// neither may stand in for the other. The `Static` branch is produced by the
/// ATTACH wire exchange (signed static-use permit). The `Dynamic` branch is
/// produced only by [`seal_dynamic_attachment_evidence`] from a Core-signed
/// lease certificate that this module re-verified against the independently
/// verified directory and the sealed attachment grant, plus the exact ACK
/// result, the committed allocator state, current revocation/fence state and
/// the guard's installed dynamic proof. There is no way to convert a static
/// permit into a lease, or a lease into a static assignment.
///
/// The IPv4 is always copied from the already verified object of the branch
/// (for `Static`, the signed static-use permit, itself cross-checked against
/// the verified static assignment; for `Dynamic`, the verified dynamic use
/// permit, whose address came from the signed lease certificate). It is
/// never derived from the opaque [`AddressRef`]: the reference is a handle
/// for the address ledger, not an address, and minting an IPv4 out of its
/// bytes would let a session claim an L3 address nobody signed for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressEvidence {
    /// A verified static assignment plus the current signed use permit that
    /// covers exactly [`Self::Static::proof`]'s IPv4 for this session.
    Static {
        /// Ticket of the static-use permit that authorized this address.
        permit_id: [u8; 16],
        /// Permit sequence; also this proof's address-side epoch.
        permit_seq: u64,
        /// The exact address proof the same session installed in its guard.
        proof: AddressProof,
    },
    /// A Core-signed dynamic lease for this session, verified against the
    /// directory and this attachment, plus the guard's installed dynamic
    /// proof for exactly that leased IPv4. Constructed only inside
    /// [`seal_dynamic_attachment_evidence`].
    Dynamic {
        /// Lease ticket of the verified dynamic use permit (the signed
        /// lease's id), not a static permit ticket.
        lease_id: [u8; 16],
        /// Address-side epoch of the dynamic proof.
        lease_epoch: u64,
        /// The exact address proof the same session installed in its guard.
        proof: AddressProof,
    },
}

impl AddressEvidence {
    /// Seal-grade static evidence from objects already verified end-to-end.
    ///
    /// Fails closed unless the proof is a static proof naming the permit's
    /// exact IPv4, the permit's assignment and the verified assignment agree,
    /// and the opaque reference names that assignment. A dynamic proof is
    /// refused rather than relabelled: there is no dynamic owner to verify it
    /// against here.
    fn from_static_proof(
        proof: AddressProof,
        permit: &VerifiedStaticUsePermit,
        assignment: &VerifiedStaticAssignment,
    ) -> Result<Self, AttachError> {
        if proof.mode != AddressMode::Static
            || proof.address != permit.address()
            || proof.address != assignment.address().octets()
            || permit.address() != assignment.address().octets()
            || permit.assignment_id() != assignment.assignment_id()
            || permit.assignment_epoch() != assignment.assignment_epoch()
            || AddressRef::from_bytes(permit.assignment_id()) != Some(proof.address_ref)
            || proof.address_ref.as_bytes() != assignment.assignment_id()
            || AddressEpoch::from_raw(permit.permit_seq()) != Some(proof.epoch)
        {
            return Err(AttachError::AccessMismatch);
        }
        Ok(Self::Static {
            permit_id: permit.permit_id(),
            permit_seq: permit.permit_seq(),
            proof,
        })
    }

    /// Seal-grade dynamic evidence from objects already verified end-to-end.
    ///
    /// Fails closed unless the proof is a dynamic proof naming the verified
    /// dynamic use permit's exact leased IPv4 at the permit's lease epoch.
    /// A static proof, a neighbouring IPv4 and a stale proof epoch are
    /// refused rather than relabelled: the lease was never signed for them.
    fn from_dynamic_proof(
        proof: AddressProof,
        permit: &VerifiedDynamicUsePermit,
    ) -> Result<Self, AttachError> {
        if proof.mode != AddressMode::Dynamic
            || proof.address != permit.address()
            || AddressEpoch::from_raw(permit.lease_epoch()) != Some(proof.epoch)
        {
            return Err(AttachError::AccessMismatch);
        }
        Ok(Self::Dynamic {
            lease_id: permit.lease_id(),
            lease_epoch: permit.lease_epoch(),
            proof,
        })
    }

    /// The address proof installed into the same session's admission guard.
    #[must_use]
    pub const fn proof(&self) -> AddressProof {
        match self {
            Self::Static { proof, .. } | Self::Dynamic { proof, .. } => *proof,
        }
    }

    /// Exact IPv4 the sealed evidence covers. This is the verified permit's
    /// IPv4 of the branch — never a value derived from the reference.
    #[must_use]
    pub const fn address(&self) -> [u8; 4] {
        self.proof().address
    }

    /// Whether this evidence came from a static assignment/permit branch.
    #[must_use]
    pub const fn is_static(&self) -> bool {
        matches!(self, Self::Static { .. })
    }

    /// Whether this evidence came from a Core-signed dynamic lease branch.
    #[must_use]
    pub const fn is_dynamic(&self) -> bool {
        matches!(self, Self::Dynamic { .. })
    }

    /// The static permit ticket that authorized this address, when any.
    #[must_use]
    pub const fn permit_ticket(&self) -> Option<([u8; 16], u64)> {
        match self {
            Self::Static {
                permit_id,
                permit_seq,
                ..
            } => Some((*permit_id, *permit_seq)),
            Self::Dynamic { .. } => None,
        }
    }

    /// The dynamic lease ticket that authorized this address, when any.
    /// This is the signed lease's id — deliberately never presented as a
    /// static permit ticket.
    #[must_use]
    pub const fn lease_ticket(&self) -> Option<([u8; 16], u64)> {
        match self {
            Self::Dynamic {
                lease_id,
                lease_epoch,
                ..
            } => Some((*lease_id, *lease_epoch)),
            Self::Static { .. } => None,
        }
    }
}

/// Explicit refusal for a dynamic ADDRESS input this module cannot verify.
///
/// Today the ATTACH wire carries only the signed static permit bundle, and
/// `EdgeAttachInput`/`CoreAttachInput` hold only static assignment evidence.
/// When a caller presents a dynamic address request regardless, the answer is
/// this error — never a silently downgraded static attachment, and never a
/// fabricated lease. It carries no bytes: a lease the module cannot verify
/// must not be echoed back as if it were evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DynamicAddressNotAvailable;

impl fmt::Display for DynamicAddressNotAvailable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("dynamic address evidence is not available on the ATTACH path")
    }
}

impl Error for DynamicAddressNotAvailable {}

/// Which verified hop proves the peer of an attached Edge session.
///
/// A Core-to-Core hop is deliberately not a variant: relaying between Cores is
/// not an Edge attachment and must not be sealed as one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VerifiedHopEvidence {
    /// The Edge verified the Core it attached to.
    Core(VerifiedCoreHopKey),
    /// The Core verified the Edge that attached to it.
    Edge(VerifiedNamedEdgeHop),
}

/// Same-process proof that one ATTACH owner validated every binding of one
/// Edge attachment against one verified session.
///
/// There is no public constructor and no byte encoding. Only
/// [`seal_attachment_evidence`] (static branch) — reachable solely from the
/// Edge and Core handoff paths in this module — and
/// [`seal_dynamic_attachment_evidence`] (dynamic branch) can mint a value,
/// and only after the peer, hop, exporter binding, grant, the branch's
/// verified authorization (static permit + assignment, or dynamic lease) and
/// the installed address proof agree. A dynamic seal holds no static permit
/// or assignment: it cannot be presented as static evidence. Equality
/// compares the public bindings; the exporter bytes are never part of
/// `Debug`, `Eq` or any log.
///
/// The captured windows are the UTC intervals of the objects sealed here.
/// [`Self::poll_authorized`] rechecks them against a caller-supplied trusted
/// UTC instant and never against the monotonic admission clock.
#[derive(Clone, Eq, PartialEq)]
pub struct AttachmentEvidenceSeal {
    peer: VerifiedNamedPeer,
    hop: VerifiedHopEvidence,
    binding: ChannelBinding,
    grant: VerifiedAttachmentGrant,
    /// Static branch only; `None` on a dynamic seal. Never fabricated for a
    /// dynamic attachment.
    permit: Option<VerifiedStaticUsePermit>,
    /// Static branch only; `None` on a dynamic seal.
    assignment: Option<VerifiedStaticAssignment>,
    address: AddressEvidence,
    /// Dynamic branch only; `None` on a static seal. This is the use permit
    /// derived from the verified lease; it is NOT a static permit.
    dynamic_permit: Option<VerifiedDynamicUsePermit>,
    /// `[not_before, expires)` of the initial access that covered the grant.
    access_validity: (u64, u64),
    /// Root-authorization window of the operational Core.
    core_authorization_validity: (u64, u64),
    /// Hop-binding window of that same operational Core.
    core_hop_validity: (u64, u64),
    /// Network-policy window the exchange was verified under.
    policy_validity: (u64, u64),
}

impl AttachmentEvidenceSeal {
    /// The verified named peer this attachment was sealed to.
    #[must_use]
    pub const fn peer(&self) -> VerifiedNamedPeer {
        self.peer
    }

    /// The verified Core or Edge hop token of that same peer.
    #[must_use]
    pub const fn hop(&self) -> &VerifiedHopEvidence {
        &self.hop
    }

    /// The exporter binding the grant's session id was derived from.
    ///
    /// The value must not be formatted or logged.
    #[must_use]
    pub const fn channel_binding(&self) -> ChannelBinding {
        self.binding
    }

    /// The verified attachment grant.
    #[must_use]
    pub const fn grant(&self) -> &VerifiedAttachmentGrant {
        &self.grant
    }

    /// The verified static use permit, on a static seal only.
    ///
    /// `None` on a dynamic seal: a dynamic attachment has no static permit,
    /// and this accessor never fabricates one. Callers that require static
    /// evidence must treat `None` as fail-closed.
    #[must_use]
    pub const fn permit(&self) -> Option<&VerifiedStaticUsePermit> {
        self.permit.as_ref()
    }

    /// The verified static assignment the permit was issued against, on a
    /// static seal only; `None` on a dynamic seal.
    #[must_use]
    pub const fn assignment(&self) -> Option<&VerifiedStaticAssignment> {
        self.assignment.as_ref()
    }

    /// The verified dynamic use permit derived from the sealed lease, on a
    /// dynamic seal only. This is not a static use permit and must never be
    /// presented as one; `None` on a static seal.
    #[must_use]
    pub const fn dynamic_permit(&self) -> Option<&VerifiedDynamicUsePermit> {
        self.dynamic_permit.as_ref()
    }

    /// Whether this seal authorizes a static-assigned address.
    #[must_use]
    pub const fn is_static_address(&self) -> bool {
        self.address.is_static()
    }

    /// Whether this seal authorizes a Core-signed dynamically leased address.
    #[must_use]
    pub const fn is_dynamic_address(&self) -> bool {
        self.address.is_dynamic()
    }

    /// The address evidence sealed with this attachment.
    ///
    /// [`Self::address`] is the installed proof of the same session; the
    /// evidence itself records which branch authorized it (a static
    /// assignment + use permit, or a verified dynamic lease — never an IPv4
    /// derived from the opaque reference).
    #[must_use]
    pub const fn address_evidence(&self) -> AddressEvidence {
        self.address
    }

    /// The address proof installed into the same session's admission guard.
    ///
    /// `address().address` is the exact IPv4 of the branch's verified
    /// authorization (static permit, checked against the static assignment;
    /// or the dynamic use permit derived from the signed lease). It is the
    /// only IPv4 a data-plane authority may use for this seal. Kept
    /// returning the plain guard proof for the existing data-plane checks;
    /// callers that need the evidence branch use [`Self::address_evidence`].
    #[must_use]
    pub const fn address(&self) -> AddressProof {
        self.address.proof()
    }

    /// UTC window of the initial access captured at sealing.
    #[must_use]
    pub const fn access_validity(&self) -> (u64, u64) {
        self.access_validity
    }

    /// UTC root-authorization window of the operational Core.
    #[must_use]
    pub const fn core_authorization_validity(&self) -> (u64, u64) {
        self.core_authorization_validity
    }

    /// UTC hop-binding window of the operational Core.
    #[must_use]
    pub const fn core_hop_validity(&self) -> (u64, u64) {
        self.core_hop_validity
    }

    /// UTC network-policy window captured from the verified exchange.
    #[must_use]
    pub const fn policy_validity(&self) -> (u64, u64) {
        self.policy_validity
    }

    /// Whether every sealed UTC window still contains `now_us`.
    ///
    /// `now_us` must be trusted UTC microseconds in the same domain as the
    /// signed objects. A monotonic deadline must not be passed here: the two
    /// clocks are never compared. A window that opens at zero is current at
    /// zero; only a `now_us` strictly before `not_before`, or at/after
    /// `expires`, fails.
    #[must_use]
    pub fn poll_authorized(&self, now_us: u64) -> bool {
        utc_window_current(self.grant.validity(), now_us)
            && self
                .permit
                .as_ref()
                .is_none_or(|permit| utc_window_current(permit.validity(), now_us))
            && self
                .assignment
                .as_ref()
                .is_none_or(|assignment| utc_window_current(assignment.validity(), now_us))
            && self
                .dynamic_permit
                .as_ref()
                .is_none_or(|permit| utc_window_current(permit.validity(), now_us))
            && utc_window_current(self.access_validity, now_us)
            && utc_window_current(self.core_authorization_validity, now_us)
            && utc_window_current(self.core_hop_validity, now_us)
            && utc_window_current(self.policy_validity, now_us)
            && match &self.hop {
                VerifiedHopEvidence::Core(hop) => utc_window_current(hop.validity(), now_us),
                VerifiedHopEvidence::Edge(hop) => utc_window_current(hop.validity(), now_us),
            }
    }
}

/// Half-open UTC containment. `not_before == 0` is a real signed start and is
/// current for every `now_us` below `expires`.
fn utc_window_current((not_before, expires): (u64, u64), now_us: u64) -> bool {
    now_us >= not_before && now_us < expires
}

impl fmt::Debug for AttachmentEvidenceSeal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AttachmentEvidenceSeal")
            .field("peer", &self.peer)
            .field("hop", &self.hop)
            .field("channel_binding", &"<redacted>")
            .field("grant", &self.grant)
            .field("permit", &self.permit)
            .field("assignment", &self.assignment)
            .field("dynamic_permit", &self.dynamic_permit)
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

/// Mint the handoff seal. Crate-private on purpose: a caller that merely holds
/// the individual tokens cannot assemble them into evidence of this session.
#[allow(clippy::too_many_arguments)]
fn seal_attachment_evidence(
    exchange_peer: VerifiedNamedPeer,
    exchange_binding: ChannelBinding,
    hop: VerifiedHopEvidence,
    grant: &VerifiedAttachmentGrant,
    permit: &VerifiedStaticUsePermit,
    assignment: &VerifiedStaticAssignment,
    address: AddressProof,
    guard: &AdmissionGuard,
    initial_access: &VerifiedInitialAccess,
    core: &VerifiedCoreOperational,
    policy_validity: (u64, u64),
    now_us: u64,
) -> Result<AttachmentEvidenceSeal, AttachError> {
    check_attached_validity(grant, permit, now_us)?;
    let peer_matches_hop = match &hop {
        VerifiedHopEvidence::Core(core_hop) => {
            exchange_peer.role() == NodeRole::Core
                && exchange_peer.core_id() == Some(core_hop.core_id())
                && exchange_peer.identity_generation() == core_hop.identity_generation()
                && exchange_peer.hop_spki_sha256() == core_hop.hop_spki_sha256()
                && exchange_peer.net_id() == core_hop.net_id()
                && core_hop.network_policy_digest() == grant.policy_digest()
                && core_hop.root_fingerprint() == grant.root_fingerprint()
                && now_us >= core_hop.validity().0
                && now_us < core_hop.validity().1
        }
        VerifiedHopEvidence::Edge(edge_hop) => {
            exchange_peer.role() == NodeRole::Edge
                && exchange_peer.node_id() == edge_hop.device_id()
                && exchange_peer.identity_generation() == edge_hop.identity_generation()
                && exchange_peer.hop_spki_sha256() == edge_hop.hop_spki_sha256()
                && exchange_peer.net_id() == edge_hop.net_id()
                && edge_hop.network_policy_digest() == grant.policy_digest()
                && edge_hop.root_fingerprint() == grant.root_fingerprint()
                && now_us >= edge_hop.validity().0
                && now_us < edge_hop.validity().1
        }
    };
    if !peer_matches_hop || exchange_peer.net_id() != grant.net_id() {
        return Err(AttachError::PeerMismatch);
    }
    let subject = assignment.subject();
    if grant.device_id() != subject.device_id
        || grant.identity_generation() != subject.identity_generation
        || grant.identity_generation() != permit.identity_generation()
        || grant.subject_hash() != assignment.subject_hash()
        || grant.subject_hash() != permit.subject_hash()
        || grant.net_id() != assignment.net_id()
        || grant.net_id() != permit.net_id()
        || grant.access_epoch() != permit.access_epoch()
        || grant.attach_epoch() != permit.attach_epoch()
        || grant.session_id().as_bytes() != permit.session_id()
        || grant.target_core_id() != assignment.anchor().core_id
        || grant.target_core_generation() != assignment.anchor().generation
        || grant.target_core_id() != permit.anchor_core()
        || grant.target_core_generation() != permit.anchor_generation()
        || grant.policy_digest() != assignment.network_policy_digest()
        || grant.root_fingerprint() != assignment.root_fingerprint()
        || permit.address() != assignment.address().octets()
        || permit.assignment_epoch() != assignment.assignment_epoch()
    {
        return Err(AttachError::TargetMismatch);
    }
    // Re-derive the session id over this session's exporter. A grant verified
    // against any other channel binding cannot survive this check.
    let derived = boreas_pki::v4_attach::AttachmentGrant::new(
        exchange_binding,
        grant.net_id(),
        grant.attachment_id(),
        grant.device_id(),
        grant.identity_generation(),
        grant.access_epoch(),
        grant.attach_epoch(),
        grant.target_core_id(),
        grant.target_core_generation(),
        grant.client_nonce(),
        grant.server_nonce(),
        grant.validity().0,
        grant.validity().1,
    )
    .map_err(|_| AttachError::PeerMismatch)?;
    if derived.session_id() != grant.session_id() {
        return Err(AttachError::PeerMismatch);
    }
    let auth = AuthEpoch::from_raw(grant.access_epoch()).ok_or(AttachError::AccessMismatch)?;
    let attach = AttachEpoch::from_raw(grant.attach_epoch()).ok_or(AttachError::EpochReplay)?;
    if address.mode != AddressMode::Static
        || address.auth_epoch != auth
        || address.attach_epoch != attach
        || address.epoch.raw() != permit.permit_seq()
        || permit.identity_generation() != grant.identity_generation()
        || permit.access_epoch() != grant.access_epoch()
        || permit.attach_epoch() != grant.attach_epoch()
        || permit.session_id() != grant.session_id().as_bytes()
        || permit.address() != assignment.address().octets()
        || permit.assignment_epoch() != assignment.assignment_epoch()
        || permit.validity().0 != 0 && now_us < permit.validity().0
        || permit.validity().1 <= now_us
        || assignment.validity().0 != 0 && now_us < assignment.validity().0
        || assignment.validity().1 <= now_us
        || AddressEpoch::from_raw(permit.permit_seq()) != Some(address.epoch)
        || AddressRef::from_bytes(permit.assignment_id()) != Some(address.address_ref)
        || address.address_ref.as_bytes() != assignment.assignment_id()
        // The installed proof must carry the exact IPv4 of the signed permit,
        // and that permit address must still be the assigned one. A proof that
        // merely matches on reference/epoch but names a different L3 address
        // would let a session claim packets it was never assigned.
        || address.address != permit.address()
        || address.address != assignment.address().octets()
        || address.valid_until <= MonoTime::from_millis(0)
    {
        return Err(AttachError::AccessMismatch);
    }
    // Static assignment evidence is a Device subject. Group attachment is a
    // different subject and has no sealed mode yet, so a group guard is
    // refused rather than described as this device session. The guard must
    // name exactly the initial-access device that the grant was issued to.
    match guard.class() {
        crate::v4_admission::Class::Device {
            node_id,
            generation,
        } if node_id.get() == initial_access.device_id()
            && node_id.get() == grant.device_id()
            && generation.get() == initial_access.identity_generation()
            && generation.get() == grant.identity_generation() => {}
        crate::v4_admission::Class::Group { .. } => return Err(AttachError::PeerMismatch),
        _ => return Err(AttachError::PeerMismatch),
    }
    if !initial_access.authorizes_attachment(
        now_us,
        grant.net_id(),
        grant.device_id(),
        grant.identity_generation(),
        grant.access_epoch(),
        grant.target_core_id(),
        grant.target_core_generation(),
    ) || !initial_access.grants(AccessCapabilities::BUSINESS)
        || initial_access.policy_digest() != grant.policy_digest()
        || initial_access.root_fingerprint() != grant.root_fingerprint()
        || !core.is_valid_at(now_us)
        || core.net_id() != grant.net_id()
        || core.core_id() != grant.target_core_id()
        || core.identity_generation() != grant.target_core_generation()
        || core.policy_digest() != grant.policy_digest()
        || core.root_fingerprint() != grant.root_fingerprint()
        || !utc_window_current(policy_validity, now_us)
    {
        return Err(AttachError::AccessMismatch);
    }
    Ok(AttachmentEvidenceSeal {
        peer: exchange_peer,
        hop,
        binding: exchange_binding,
        grant: grant.clone(),
        permit: Some(permit.clone()),
        assignment: Some(assignment.clone()),
        dynamic_permit: None,
        address: AddressEvidence::from_static_proof(address, permit, assignment)?,
        access_validity: initial_access.validity(),
        core_authorization_validity: core.authorization_validity(),
        core_hop_validity: core.hop_validity(),
        policy_validity,
    })
}

/// One closed dynamic-address authorization for an already attached session.
///
/// This is the sealed-form counterpart of the ADDRESS owner's committed
/// lease binding. Every field is the exact value a real `boreas-pki` object
/// or the real `AckResult` frame already produced; there is no way to build
/// one from raw bytes, from an [`AddressRef`], or from an unenveloped lease
/// certificate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AddressLeaseEvidence {
    /// Lease ticket of the verified dynamic use permit.
    pub lease_id: [u8; 16],
    /// Session the lease was issued for; must equal the sealed grant's.
    pub session_id: [u8; 16],
    /// Exact IPv4 of the signed lease certificate.
    pub address: [u8; 4],
    /// Address-side (lease) epoch, also the installed proof's epoch.
    pub lease_epoch: u64,
}

/// The authoritative, committed dynamic evidence one dynamic ATTACH seal is
/// minted from, and the proof it must match.
///
/// This type deliberately carries **no** static permit, no static assignment
/// and no issuer keys: a dynamic seal must be producible only from the real
/// lease chain (`VerifiedLease` <- `verify_envelope` over the Core-signed
/// certificate; `VerifiedDynamicUsePermit` <- `verify_dynamic_use_permit`)
/// plus the Core's exact `AckResult`, the committed allocator snapshot and
/// current revocation/fence state. A bare `AckResult` or a bare certificate
/// alone can never become this value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DynamicAttachEvidence {
    lease: VerifiedLease,
    permit: VerifiedDynamicUsePermit,
    lease_evidence: AddressLeaseEvidence,
    /// The guard's installed dynamic proof for exactly this lease.
    pub proof: AddressProof,
    ack: AddressLeaseAck,
    commit: CommittedLeaseBinding,
    revoked: bool,
    fenced: bool,
}

impl DynamicAttachEvidence {
    /// The verified lease in this evidence (the certificate it was checked
    /// against); same session/address/epochs as the seal's dynamic permit.
    #[must_use]
    pub const fn lease(&self) -> VerifiedLease {
        self.lease
    }

    /// The verified dynamic use permit derived from `lease` for this
    /// attachment.
    #[must_use]
    pub const fn permit(&self) -> &VerifiedDynamicUsePermit {
        &self.permit
    }

    #[must_use]
    pub fn lease_evidence(&self) -> AddressLeaseEvidence {
        self.lease_evidence.clone()
    }

    pub const fn proof(&self) -> AddressProof {
        self.proof
    }

    pub const fn ack(&self) -> AddressLeaseAck {
        self.ack
    }

    pub const fn commit(&self) -> CommittedLeaseBinding {
        self.commit
    }

    pub const fn revoked(&self) -> bool {
        self.revoked
    }

    pub const fn fenced(&self) -> bool {
        self.fenced
    }
}

/// The exact fields of a committed dynamic-lease binding, as the allocator
/// journal / Core commit produced them.
///
/// These are the exact values the Core's commit of the ASSIGN transaction
/// persisted (lease id, session, leased IPv4, lease/allocation epochs and
/// the commit's expiry). They must equal the signed lease's binding
/// byte-for-byte; a binding that merely resembles the certificate is
/// refused by [`seal_dynamic_attachment_evidence`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommittedLeaseBinding {
    /// Lease ticket; must equal the signed lease's id.
    pub lease_id: [u8; 16],
    /// Session the lease was committed for; must equal the grant's session.
    pub session_id: [u8; 16],
    /// Exact leased IPv4; must equal the signed lease's address.
    pub address: [u8; 4],
    /// Address-side (lease) epoch; must equal the signed lease's.
    pub lease_epoch: u64,
    /// Allocator epoch the lease was committed under.
    pub allocator_epoch: u64,
    /// Expiry (UTC microseconds) the commit recorded; must equal the signed
    /// lease's `expires`.
    pub expires_us: u64,
}

impl CommittedLeaseBinding {
    /// Build from a freshly verified lease and its equally-verified use
    /// permit. Copies the exact committed values; it never takes a raw
    /// address or a reference as the address.
    #[must_use]
    pub fn from_verified(lease: &VerifiedLease, permit: &VerifiedDynamicUsePermit) -> Self {
        Self {
            lease_id: *lease.binding().lease_id().as_bytes(),
            session_id: *lease.binding().session_id().as_bytes(),
            address: lease.binding().address().address().octets(),
            lease_epoch: permit.lease_epoch(),
            allocator_epoch: permit.allocator_epoch(),
            expires_us: lease.expires(),
        }
    }

    /// Exact equality with the signed lease and the use permit derived from
    /// it: commit, certificate and permit must name the same
    /// lease/session/address/epoch/expiry.
    #[must_use]
    pub fn matches_verified(
        &self,
        lease: &VerifiedLease,
        permit: &VerifiedDynamicUsePermit,
    ) -> bool {
        let binding = lease.binding();
        self.lease_id == *binding.lease_id().as_bytes()
            && self.session_id == *binding.session_id().as_bytes()
            && self.address == binding.address().address().octets()
            && self.lease_epoch == permit.lease_epoch()
            && self.allocator_epoch == permit.allocator_epoch()
            && self.expires_us == lease.expires()
    }
}

/// The exact acknowledgement the Core committed for this lease.
///
/// This is the `AckResult` the ADDRESS owner accepted on the live ADDRESS
/// lane for this exact lease (lease id, session, address, epoch, ACK
/// correlation and certificate hash, plus its expiry). It is authenticated
/// by the channel and checked here against the verified lease; it is never
/// treated as a signature, and a bare `AckResult` without the committed
/// binding, the use permit and the guard proof cannot seal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AddressLeaseAck {
    /// Lease ticket the ACK names.
    pub lease: [u8; 16],
    /// Lease epoch the ACK names.
    pub epoch: u64,
    /// Session the ACK names; must equal the sealed grant's session.
    pub session: [u8; 16],
    /// Address the ACK names; must equal the leased IPv4.
    pub address: [u8; 4],
    /// ACK correlation echoed by the Core.
    pub correlation: [u8; 16],
    /// SHA-256 over the exact signed ASSIGN envelope the ACK confirms.
    pub certificate_hash: [u8; 32],
    /// ACK expiry (UTC microseconds); must equal the signed lease's expiry.
    pub expires: u64,
}

impl AddressLeaseAck {
    /// Build from the exact `AckResult` of the committed lease exchange.
    ///
    /// The ACK must name the same lease, session, address, lease epoch and
    /// certificate hash as the verified lease, and the same expiry. Anything
    /// else is refused at construction, never normalized.
    pub fn from_ack_result(
        result: &boreas_proto::v4::address::Message,
        lease: &VerifiedLease,
        permit: &VerifiedDynamicUsePermit,
    ) -> Result<Self, AttachError> {
        let boreas_proto::v4::address::Message::AckResult {
            lease: ack_lease,
            epoch,
            session,
            address,
            correlation,
            certificate_hash,
            expires,
        } = result
        else {
            return Err(AttachError::InvalidResponse);
        };
        let binding = lease.binding();
        if *ack_lease != *binding.lease_id().as_bytes()
            || *epoch != permit.lease_epoch()
            || *session != *binding.session_id().as_bytes()
            || *address != binding.address().address().octets()
            || *correlation == [0; 16]
            || *certificate_hash == [0; 32]
            || *expires != lease.expires()
        {
            return Err(AttachError::PeerMismatch);
        }
        Ok(Self {
            lease: *ack_lease,
            epoch: *epoch,
            session: *session,
            address: *address,
            correlation: *correlation,
            certificate_hash: *certificate_hash,
            expires: *expires,
        })
    }

    /// Build from the binding of a client whose [`Phase::Active`](crate::v4_address_client::Phase::Active)
    /// state the `AckResult` check produced.
    ///
    /// This is the exact committed binding the in-memory ADDRESS client
    /// already authenticated: every field is one the `AckResult` it
    /// accepted named, so the ACK is the committed result of the live
    /// lane — never a fresh fabrication.
    pub fn from_client_binding(
        binding: crate::v4_address_client::Binding,
        lease: &VerifiedLease,
        permit: &VerifiedDynamicUsePermit,
    ) -> Result<Self, AttachError> {
        let lease_binding = lease.binding();
        if binding.lease != *lease_binding.lease_id().as_bytes()
            || binding.epoch != permit.lease_epoch()
            || binding.session != *lease_binding.session_id().as_bytes()
            || binding.address != lease_binding.address().address().octets()
            || binding.correlation == [0; 16]
            || binding.certificate_hash == [0; 32]
            || binding.expires != lease.expires()
        {
            return Err(AttachError::PeerMismatch);
        }
        Ok(Self {
            lease: binding.lease,
            epoch: binding.epoch,
            session: binding.session,
            address: binding.address,
            correlation: binding.correlation,
            certificate_hash: binding.certificate_hash,
            expires: binding.expires,
        })
    }

    /// Exact equality with the verified lease binding: the ACK names the
    /// same lease, session, address, lease epoch and expiry the certificate
    /// was signed for.
    #[must_use]
    pub fn matches_verified(
        &self,
        lease: &VerifiedLease,
        permit: &VerifiedDynamicUsePermit,
    ) -> bool {
        let binding = lease.binding();
        self.lease == *binding.lease_id().as_bytes()
            && self.epoch == permit.lease_epoch()
            && self.session == *binding.session_id().as_bytes()
            && self.address == binding.address().address().octets()
            && self.expires == lease.expires()
    }
}

/// Wire view of one verified dynamic-lease authorization: the exact signed
/// lease certificate plus the independently verified authority it is checked
/// against.
///
/// This is the dynamic counterpart of the static ATTACH response bundle (the
/// exact signed grant/permit bytes) **without** a new wire codec: the
/// certificate is the exact ASSIGN envelope the Core sent on the ADDRESS
/// lane, and the authority set is the same verified material the ATTACH
/// exchange already established. Verification happens in
/// [`verify_dynamic_attach_evidence`] — never at parsing time.
#[derive(Clone, Debug)]
pub struct SignedDynamicLeaseBundle<'a> {
    /// Exact bytes of the Core-signed ASSIGN envelope for this attachment.
    pub certificate: &'a [u8],
    /// Independently verified operational Core that signed the lease.
    pub core: &'a VerifiedCoreOperational,
    /// Independently verified, root-pinned directory owning the leased pool.
    pub directory: &'a VerifiedDirectory,
    /// The verified device identity the lease was issued for.
    pub identity: &'a VerifiedDeviceIdentity,
    /// The exact `AckResult` the Core committed on the ADDRESS lane.
    pub ack_result: &'a boreas_proto::v4::address::Message,
    /// The committed allocator binding for this lease.
    pub commit: CommittedLeaseBinding,
    /// Current revocation state of this attachment/lease.
    pub revoked: bool,
    /// Current fence state of this attachment/lease.
    pub fenced: bool,
    /// The guard's installed dynamic proof for exactly this lease.
    pub proof: AddressProof,
}

/// Re-verify the exact lease chain of one dynamic bundle against the sealed
/// attachment grant, and build the [`DynamicAttachEvidence`] the seal needs.
///
/// The chain, end to end and without any invented step:
///
/// 1. [`verify_envelope`] re-verifies the Core-signed lease certificate
///    (both operational signatures, the directory's ownership of the leased
///    address, the attachment/session binding and the validity window)
///    against the verified operational Core, the verified directory and the
///    **sealed grant itself**.
/// 2. [`verify_dynamic_use_permit`] derives the use permit from that
///    verified lease and this attachment, rechecking the lease/session/
///    allocator binding and intersecting the validity windows.
/// 3. The ACK is reconstructed from the exact `AckResult` and must name the
///    lease, session, address, lease epoch and certificate hash of (1) and
///    (2), at exactly the signed expiry.
/// 4. The commit must equal the verified lease binding byte-for-byte, and
///    neither the attachment nor the lease may be revoked or fenced.
/// 5. The guard must currently hold the dynamic `AddressProof` for exactly
///    the leased IPv4 at the lease epoch, and that IPv4 must be one
///    [`AddressMode::Dynamic`] may authorize.
fn verify_dynamic_attach_evidence(
    bundle: &SignedDynamicLeaseBundle<'_>,
    grant: &VerifiedAttachmentGrant,
    guard: &AdmissionGuard,
    now_us: u64,
    now: MonoTime,
) -> Result<DynamicAttachEvidence, AttachError> {
    let lease = verify_envelope(
        bundle.certificate,
        bundle.core,
        bundle.directory,
        grant,
        now_us,
    )
    .map_err(|_| AttachError::PermissionDenied)?;
    let permit = verify_dynamic_use_permit(&lease, grant, now_us)
        .map_err(|_| AttachError::PermissionDenied)?;
    let binding = lease.binding();
    let device = bundle.identity.statement();
    if bundle.identity.policy_digest() != grant.policy_digest()
        || bundle.identity.root_fingerprint() != grant.root_fingerprint()
        || device.net_id != grant.net_id()
        || device.device_id != grant.device_id()
        || device.identity_generation != grant.identity_generation()
        || permit.net_id() != grant.net_id()
        || permit.subject_hash() != grant.subject_hash()
        || permit.target_core_id() != grant.target_core_id()
        || permit.target_core_generation() != grant.target_core_generation()
        || permit.identity_generation() != grant.identity_generation()
        || permit.access_epoch() != grant.access_epoch()
        || permit.attach_epoch() != grant.attach_epoch()
        || permit.session_id() != grant.session_id().as_bytes()
        || AddressRef::from_bytes(permit.lease_id()) != Some(bundle.proof.address_ref)
        || bundle.proof.address != permit.address()
    {
        return Err(AttachError::TargetMismatch);
    }
    let ack = AddressLeaseAck::from_ack_result(bundle.ack_result, &lease, &permit)?;
    let commit = bundle.commit;
    let proof = bundle.proof;
    if bundle.revoked || bundle.fenced {
        return Err(AttachError::Revoked);
    }
    if !commit.matches_verified(&lease, &permit) || !ack.matches_verified(&lease, &permit) {
        return Err(AttachError::PeerMismatch);
    }
    if proof.mode != AddressMode::Dynamic
        || proof.address != permit.address()
        || AddressEpoch::from_raw(permit.lease_epoch()) != Some(proof.epoch)
        || !proof.mode.permits(proof.address)
        || proof.valid_until <= MonoTime::from_millis(0)
    {
        return Err(AttachError::AccessMismatch);
    }
    let auth = AuthEpoch::from_raw(grant.access_epoch()).ok_or(AttachError::AccessMismatch)?;
    let attach = AttachEpoch::from_raw(grant.attach_epoch()).ok_or(AttachError::EpochReplay)?;
    if proof.auth_epoch != auth || proof.attach_epoch != attach {
        return Err(AttachError::AccessMismatch);
    }
    if !matches!(
        guard.address_state(now),
        crate::v4_admission::State::Current(view)
            if view.mode == AddressMode::Dynamic
                && view.address_ref == proof.address_ref
                && view.address == proof.address
                && view.epoch == proof.epoch
    ) {
        return Err(AttachError::AccessMismatch);
    }
    Ok(DynamicAttachEvidence {
        lease,
        permit: permit.clone(),
        lease_evidence: AddressLeaseEvidence {
            lease_id: permit.lease_id(),
            session_id: *binding.session_id().as_bytes(),
            address: binding.address().address().octets(),
            lease_epoch: permit.lease_epoch(),
        },
        proof,
        ack,
        commit,
        revoked: bundle.revoked,
        fenced: bundle.fenced,
    })
}

/// Mint the dynamic-branch handoff seal: the dynamic counterpart of the
/// static seal, for an attachment whose address is a Core-signed pooled
/// lease instead of a static assignment.
///
/// The peer/hop/exporter/grant and the initial-access/Core/policy checks are
/// identical to the static seal's; what differs is the address evidence:
/// the lease certificate is re-verified by
/// [`verify_dynamic_attach_evidence`] and the seal carries the verified
/// dynamic use permit and the [`AddressEvidence::Dynamic`] branch. The seal
/// holds no static permit and no static assignment and can never be used as
/// static evidence; a dynamic seal never answers for a static attachment.
///
/// `now_us` must be a trusted UTC instant. The guard must currently hold the
/// dynamic proof (with the attachment installed); revocations and the fence
/// are supplied by the lifecycle owner through the bundle. All errors are
/// fail-closed [`AttachError`]s.
#[allow(clippy::too_many_arguments)]
pub fn seal_dynamic_attachment_evidence(
    exchange_peer: VerifiedNamedPeer,
    exchange_binding: ChannelBinding,
    hop: VerifiedHopEvidence,
    grant: &VerifiedAttachmentGrant,
    bundle: &SignedDynamicLeaseBundle<'_>,
    guard: &AdmissionGuard,
    initial_access: &VerifiedInitialAccess,
    core: &VerifiedCoreOperational,
    policy_validity: (u64, u64),
    now_us: u64,
    now: MonoTime,
) -> Result<AttachmentEvidenceSeal, AttachError> {
    check_attached_validity_dynamic(grant, bundle, now_us)?;
    let peer_matches_hop = match &hop {
        VerifiedHopEvidence::Core(core_hop) => {
            exchange_peer.role() == NodeRole::Core
                && exchange_peer.core_id() == Some(core_hop.core_id())
                && exchange_peer.identity_generation() == core_hop.identity_generation()
                && exchange_peer.hop_spki_sha256() == core_hop.hop_spki_sha256()
                && exchange_peer.net_id() == core_hop.net_id()
                && core_hop.network_policy_digest() == grant.policy_digest()
                && core_hop.root_fingerprint() == grant.root_fingerprint()
                && now_us >= core_hop.validity().0
                && now_us < core_hop.validity().1
        }
        VerifiedHopEvidence::Edge(edge_hop) => {
            exchange_peer.role() == NodeRole::Edge
                && exchange_peer.node_id() == edge_hop.device_id()
                && exchange_peer.identity_generation() == edge_hop.identity_generation()
                && exchange_peer.hop_spki_sha256() == edge_hop.hop_spki_sha256()
                && exchange_peer.net_id() == edge_hop.net_id()
                && edge_hop.network_policy_digest() == grant.policy_digest()
                && edge_hop.root_fingerprint() == grant.root_fingerprint()
                && now_us >= edge_hop.validity().0
                && now_us < edge_hop.validity().1
        }
    };
    if !peer_matches_hop || exchange_peer.net_id() != grant.net_id() {
        return Err(AttachError::PeerMismatch);
    }
    // Re-derive the session id over this session's exporter. A grant verified
    // against any other channel binding cannot survive this check.
    let derived = boreas_pki::v4_attach::AttachmentGrant::new(
        exchange_binding,
        grant.net_id(),
        grant.attachment_id(),
        grant.device_id(),
        grant.identity_generation(),
        grant.access_epoch(),
        grant.attach_epoch(),
        grant.target_core_id(),
        grant.target_core_generation(),
        grant.client_nonce(),
        grant.server_nonce(),
        grant.validity().0,
        grant.validity().1,
    )
    .map_err(|_| AttachError::PeerMismatch)?;
    if derived.session_id() != grant.session_id() {
        return Err(AttachError::PeerMismatch);
    }
    let evidence = verify_dynamic_attach_evidence(bundle, grant, guard, now_us, now)?;
    // The commit/ACK/session <-> grant checks above establish that this lease
    // and this access are for this attachment's device; the exact
    // device-identity equality is re-checked by verify_dynamic_attach_evidence
    // through the use permit (identity generation, subject hash, epochs and
    // session id), and the guard class is checked below.
    let proof = evidence.proof();
    let auth = AuthEpoch::from_raw(grant.access_epoch()).ok_or(AttachError::AccessMismatch)?;
    let attach = AttachEpoch::from_raw(grant.attach_epoch()).ok_or(AttachError::EpochReplay)?;
    if proof.auth_epoch != auth || proof.attach_epoch != attach {
        return Err(AttachError::AccessMismatch);
    }
    // Dynamic lease evidence is a Device subject. Group attachment is a
    // different subject and has no sealed mode yet, so a group guard is
    // refused rather than described as this device session. The guard must
    // name exactly the initial-access device that the grant was issued to.
    match guard.class() {
        crate::v4_admission::Class::Device {
            node_id,
            generation,
        } if node_id.get() == initial_access.device_id()
            && node_id.get() == grant.device_id()
            && generation.get() == initial_access.identity_generation()
            && generation.get() == grant.identity_generation() => {}
        crate::v4_admission::Class::Group { .. } => return Err(AttachError::PeerMismatch),
        _ => return Err(AttachError::PeerMismatch),
    }
    if !initial_access.authorizes_attachment(
        now_us,
        grant.net_id(),
        grant.device_id(),
        grant.identity_generation(),
        grant.access_epoch(),
        grant.target_core_id(),
        grant.target_core_generation(),
    ) || !initial_access.grants(AccessCapabilities::BUSINESS)
        || initial_access.policy_digest() != grant.policy_digest()
        || initial_access.root_fingerprint() != grant.root_fingerprint()
        || !core.is_valid_at(now_us)
        || core.net_id() != grant.net_id()
        || core.core_id() != grant.target_core_id()
        || core.identity_generation() != grant.target_core_generation()
        || core.policy_digest() != grant.policy_digest()
        || core.root_fingerprint() != grant.root_fingerprint()
        || !utc_window_current(policy_validity, now_us)
    {
        return Err(AttachError::AccessMismatch);
    }
    Ok(AttachmentEvidenceSeal {
        peer: exchange_peer,
        hop,
        binding: exchange_binding,
        grant: grant.clone(),
        permit: None,
        assignment: None,
        dynamic_permit: Some(evidence.permit().clone()),
        address: evidence.clone().into(),
        access_validity: initial_access.validity(),
        core_authorization_validity: core.authorization_validity(),
        core_hop_validity: core.hop_validity(),
        policy_validity,
    })
}

fn check_attached_validity_dynamic(
    grant: &VerifiedAttachmentGrant,
    bundle: &SignedDynamicLeaseBundle<'_>,
    now_us: u64,
) -> Result<(), AttachError> {
    let (grant_start, grant_end) = grant.validity();
    if now_us < grant_start || now_us >= grant_end {
        return Err(AttachError::Expired);
    }
    if bundle.commit.expires_us <= now_us {
        return Err(AttachError::Expired);
    }
    Ok(())
}

impl From<DynamicAttachEvidence> for AddressEvidence {
    fn from(evidence: DynamicAttachEvidence) -> Self {
        // verify_dynamic_attach_evidence already proved the proof names the
        // permit's address at its lease epoch under AddressMode::Dynamic;
        // from_dynamic_proof re-expresses the same fact as the closed type.
        Self::from_dynamic_proof(evidence.proof, evidence.permit())
            .expect("verified dynamic proof seals")
    }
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
///
/// Only static-assignment evidence can be supplied: the ATTACH wire carries
/// the signed static permit bundle and the ATTACH exchange itself carries no
/// dynamic lease input. A dynamic-address caller must fail closed at its own
/// seam (see [`DynamicAddressNotAvailable`]) instead of presenting a static
/// assignment it does not hold; the dynamic branch is sealed separately via
/// [`seal_dynamic_attachment_evidence`], never via these inputs.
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
///
/// Same static-only boundary as [`EdgeAttachInput`]: a Core must not answer a
/// dynamic ADDRESS request by reusing a static assignment/permit. The dynamic
/// branch needs its own owner (allocator + directory + ADDRESS commit); that
/// owner produces [`DynamicAttachEvidence`] and seals it via
/// [`seal_dynamic_attachment_evidence`], which this input does not contain.
pub struct CoreAttachInput {
    /// The verified peer's existing guard, constructed from independently
    /// verified channel/access evidence and a trusted monotonic deadline.
    /// It must not contain attachment or address state from another session.
    pub admission: AdmissionGuard,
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
            // The actual IPv4 comes from the verified permit only. It is never
            // read from the request, the assignment table or the peer socket.
            address: permit.address(),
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
        self.on_frame_ref(&frame, now_us)
    }

    fn on_frame_ref(
        &mut self,
        frame: &Frame,
        now_us: u64,
    ) -> Result<AttachServerOutcome, AttachError> {
        match frame.header().kind() {
            FrameKind::StreamOpen => self.on_open(frame, now_us),
            FrameKind::StreamData => self.on_data(frame, now_us),
            FrameKind::StreamFin => self.on_fin(frame),
            FrameKind::StreamRst => self.on_reset(frame),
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
            crate::v4_stream::PeerOpen::Accepted { .. } => {
                self.stream = Some(id);
                self.open = Some(body);
                self.state = ServerState::AwaitingRequest;
                Ok(AttachServerOutcome::OpenAccepted { id })
            }
            crate::v4_stream::PeerOpen::Refused { id, refusal } => {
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
            crate::v4_stream::DataOutcome::Deliver { .. } => {}
            crate::v4_stream::DataOutcome::Drop { .. } => {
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
        if self.stream != Some(id) {
            return Err(AttachError::WrongStream);
        }
        let outcome = self.streams.on_peer_fin(id).map_err(AttachError::Stream)?;
        if outcome == FinOutcome::Closed {
            self.state = ServerState::Closed;
        }
        Ok(AttachServerOutcome::Fin { id, outcome })
    }

    fn on_reset(&mut self, frame: &Frame) -> Result<AttachServerOutcome, AttachError> {
        let id = StreamId::from_wire(frame.header().stream_id()).map_err(AttachError::Stream)?;
        if self.stream != Some(id) {
            return Err(AttachError::WrongStream);
        }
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
    if now_us < grant_start || now_us >= grant_end || now_us < permit_start || now_us >= permit_end
    {
        return Err(AttachError::Expired);
    }
    Ok(())
}

// One ledger, taken once from SessionIo. The mirror mux only classifies the
// already-authorized ATTACH stream; it is not an authorization source and is
// never usable for other streams. All errors terminate this session owner.
struct AttachCredit {
    ledger: IoCredit,
    mux: MuxDriver,
    queue: MuxQueue<()>,
    outbound: Option<OutboundReservation>,
    release: Option<u64>,
}

impl AttachCredit {
    fn new(io: &mut SessionIo, role: Role) -> Result<Self, AttachError> {
        io.enable_credit().map_err(|_| AttachError::Io)?;
        let ledger = io.take_credit().map_err(|_| AttachError::Io)?;
        let mut lanes = [Budget::ZERO; 8];
        // Only one bounded ATTACH frame is ever queued at a time.
        let budget = Budget::new(16 + ATTACH_RESPONSE_LEN.max(ATTACH_REQUEST_LEN) as u64, 1);
        lanes[usize::from(Lane::Attach.code()) - 1] = budget;
        let config = QueueConfig::new(budget, Budget::ZERO, lanes, lanes, Budget::ZERO)
            .map_err(|_| AttachError::Io)?;
        Ok(Self {
            ledger,
            mux: MuxDriver::new(role, 1).map_err(|_| AttachError::Io)?,
            queue: MuxQueue::new(config),
            outbound: None,
            release: None,
        })
    }

    fn edge_open(&mut self, id: StreamId) -> Result<(), AttachError> {
        if self
            .mux
            .open_local(Lane::Attach)
            .map_err(|_| AttachError::Io)?
            != id
        {
            return Err(AttachError::WrongStream);
        }
        Ok(())
    }

    fn core_open(&mut self, frame: &Frame, id: StreamId) -> Result<(), AttachError> {
        match self.classify(frame)? {
            DriverEvent::Open(notice) if notice.id() == id => {}
            _ => return Err(AttachError::UnexpectedFrame),
        }
        match self
            .mux
            .admit_pending(id, Lane::Attach)
            .map_err(|_| AttachError::Io)?
        {
            crate::v4_stream::PeerOpen::Accepted { .. } => Ok(()),
            _ => Err(AttachError::WrongState),
        }
    }

    fn classify(&mut self, frame: &Frame) -> Result<DriverEvent, AttachError> {
        let mut wire = frame.header().encode().to_vec();
        wire.extend_from_slice(frame.payload());
        let step = self.mux.push(&wire).map_err(|_| AttachError::Io)?;
        if step.consumed() != wire.len() {
            return Err(AttachError::Io);
        }
        step.into_event().ok_or(AttachError::Io)
    }

    fn data(&mut self, frame: &Frame, id: StreamId) -> Result<DataNotice, AttachError> {
        if frame.header().stream_id() != id.raw() {
            return Err(AttachError::WrongStream);
        }
        match self.classify(frame)? {
            DriverEvent::Data(notice) if notice.id() == id && notice.class() == Lane::Attach => {
                Ok(notice)
            }
            _ => Err(AttachError::DataWithoutContext),
        }
    }

    fn apply(&mut self, frame: &Frame) -> Result<(), AttachError> {
        let credit = ConnCredit::parse_frame(frame).map_err(|_| AttachError::UnexpectedFrame)?;
        // This bootstrap has emitted only ATTACH data, not other lanes.
        if credit.lane().code() != Lane::Attach.code() {
            return Err(AttachError::UnexpectedFrame);
        }
        self.ledger
            .apply_conn_credit(credit)
            .map_err(|_| AttachError::Io)?;
        Ok(())
    }

    fn accept(&mut self, notice: &DataNotice) -> Result<InboundLease, AttachError> {
        self.ledger
            .accept_inbound(Lane::Attach, notice)
            .map_err(|_| AttachError::Io)
    }

    fn consume(&mut self, mut lease: InboundLease) -> Result<(), AttachError> {
        let amount = lease.remaining();
        let watermark = self
            .ledger
            .consume_inbound(&mut lease, amount)
            .map_err(|_| AttachError::Io)?;
        self.release = Some(watermark);
        Ok(())
    }

    // Drive any earlier write to completion before inspecting a peer watermark.
    // A failed/partial write is terminal and conservatively aborts its token.
    fn flush(&mut self, io: &mut SessionIo) -> Result<bool, AttachError> {
        let done = match io.flush_queued() {
            Ok(done) => done,
            Err(error) => {
                if let Some(token) = self.outbound.take() {
                    let _ = self
                        .ledger
                        .abort_outbound(token, OutboundWriteState::Started);
                }
                return Err(classify_attach_io(error));
            }
        };
        if !done {
            return Ok(false);
        }
        if let Some(token) = self.outbound.take() {
            self.ledger.mark_sent(token).map_err(|_| AttachError::Io)?;
        }
        if let Some(watermark) = self.release {
            let credit = ConnCredit::new(
                LaneId::new(Lane::Attach.code()).ok_or(AttachError::Io)?,
                watermark,
            );
            let header = credit.header().map_err(|_| AttachError::Io)?;
            if !io
                .queue_frame(header, &credit.encode())
                .map_err(classify_attach_io)?
            {
                return Ok(false);
            }
            self.release = None;
            return self.flush(io);
        }
        Ok(true)
    }

    fn send_data(
        &mut self,
        io: &mut SessionIo,
        header: FrameHeader,
        body: &[u8],
    ) -> Result<bool, AttachError> {
        if self.outbound.is_some() {
            return Err(AttachError::WrongState);
        }
        let token = self
            .ledger
            .enqueue_data(&mut self.queue, Lane::Attach, header.payload_len(), ())
            .map_err(|_| AttachError::Io)?;
        let queued = match io.queue_frame(header, body) {
            Ok(queued) => queued,
            Err(error) => {
                let _ = self
                    .ledger
                    .abort_outbound(token, OutboundWriteState::Started);
                return Err(classify_attach_io(error));
            }
        };
        let mut selected = self.queue.select_next().ok_or(AttachError::Io)?;
        if queued {
            selected.begin_write();
            selected.commit();
            self.outbound = Some(token);
        } else {
            selected.discard().map_err(|_| AttachError::Io)?;
            self.ledger
                .abort_outbound(token, OutboundWriteState::NotStarted)
                .map_err(|_| AttachError::Io)?;
        }
        Ok(queued)
    }
}

/// Progress of the local ATTACH FIN. `Sent` means the complete frame was
/// flushed through the outer transport; it is not a peer acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttachFinStatus {
    NotRequested,
    Pending,
    Queued,
    Sent,
    /// The peer reset the stream before its FIN could be queued.
    Reset,
}

struct AttachFin {
    status: AttachFinStatus,
    remote_fin: bool,
    reset: bool,
}

impl AttachFin {
    fn new() -> Self {
        Self {
            status: AttachFinStatus::NotRequested,
            remote_fin: false,
            reset: false,
        }
    }

    fn request(&mut self) -> Result<(), AttachError> {
        if self.reset {
            return Err(AttachError::WrongState);
        }
        if self.status == AttachFinStatus::NotRequested {
            self.status = AttachFinStatus::Pending;
        }
        Ok(())
    }

    fn flushed(&mut self) {
        if self.status == AttachFinStatus::Queued {
            self.status = AttachFinStatus::Sent;
        }
    }

    fn remote_fin(&mut self, outcome: FinOutcome) {
        if matches!(outcome, FinOutcome::HalfClosedRemote | FinOutcome::Closed) {
            self.remote_fin = true;
        }
    }

    fn remote_reset(&mut self, outcome: ResetOutcome) {
        if matches!(outcome, ResetOutcome::Applied { .. }) {
            self.reset = true;
            if matches!(
                self.status,
                AttachFinStatus::NotRequested | AttachFinStatus::Pending
            ) {
                self.status = AttachFinStatus::Reset;
            }
        }
    }

    fn complete(&self) -> bool {
        !self.reset && self.remote_fin && self.status == AttachFinStatus::Sent
    }
}

// Called only after earlier DATA and release credits have flushed. A busy
// writer leaves the request pending; no partial write or ledger is discarded.
fn queue_attach_fin(
    io: &mut SessionIo,
    credit: &mut AttachCredit,
    fin: &mut AttachFin,
    id: StreamId,
) -> Result<Option<crate::v4_stream::LocalClose>, AttachError> {
    if fin.status != AttachFinStatus::Pending {
        return Ok(None);
    }
    if !matches!(
        credit.mux.stream_state(id),
        Some(crate::v4_stream::StreamState::Open | crate::v4_stream::StreamState::HalfClosedRemote)
    ) {
        return Err(AttachError::WrongState);
    }
    let header =
        FrameHeader::new(FrameKind::StreamFin, id.raw(), 0).map_err(|_| AttachError::Io)?;
    if !io.queue_frame(header, &[]).map_err(classify_attach_io)? {
        return Ok(None);
    }
    fin.status = AttachFinStatus::Queued;
    let close = credit.mux.fin_local(id).ok_or(AttachError::WrongState)?;
    Ok(Some(close))
}

/// Edge-side bounded ATTACH driver. It owns the `SessionIo` and never exposes
/// its private type.
pub struct EdgeAttachSession {
    io: SessionIo,
    credit: AttachCredit,
    dispatch: SessionDispatch,
    client: AttachClient,
    ingest: Box<dyn EdgeAttachIngest>,
    // Peer and exporter binding captured before SessionIo consumes the exchange.
    exchange_peer: VerifiedNamedPeer,
    exchange_binding: ChannelBinding,
    verified_core_hop: VerifiedCoreHopKey,
    attached: Option<EdgeAttached>,
    installed_address: Option<AddressProof>,
    fin: AttachFin,
    // Passthrough frames have no way back into either dispatch or the bridge.
    // Once returned, this bootstrap cannot prove a lossless handoff.
    handoff_blocked: bool,
    expired: bool,
    /// Network-policy UTC window copied from the verified exchange.
    policy_validity: (u64, u64),
    utc_floor: u64,
    mono_floor: MonoTime,
}

impl EdgeAttachSession {
    /// Poll one frame. `Attached` is emitted only after durable ingest and
    /// admission installation. After that, frames are returned unchanged.
    pub fn poll(&mut self, now_us: u64, now: MonoTime) -> Result<EdgeAttachEvent, AttachError> {
        let result = self.poll_inner(now_us, now);
        if result.is_err() {
            self.expired = true;
        }
        result
    }

    fn poll_inner(&mut self, now_us: u64, now: MonoTime) -> Result<EdgeAttachEvent, AttachError> {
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
                || !matches!(
                    self.dispatch.policy().guard().attachment_state(now),
                    crate::v4_admission::State::Current(_)
                )
                || !matches!(
                    self.dispatch.policy().guard().address_state(now),
                    crate::v4_admission::State::Current(_)
                ))
        {
            self.expired = true;
            return Err(AttachError::Expired);
        }
        if !self.credit.flush(&mut self.io)? {
            return Ok(EdgeAttachEvent::Idle);
        }
        self.fin.flushed();
        if self.fin.status == AttachFinStatus::Pending {
            if let Some(close) = queue_attach_fin(
                &mut self.io,
                &mut self.credit,
                &mut self.fin,
                self.client.stream,
            )? && self.dispatch.fin_local(self.client.stream) != Some(close)
            {
                return Err(AttachError::WrongState);
            }
            return Ok(EdgeAttachEvent::Idle);
        }
        if !self.client.sent {
            // Preserve the original open authorization and recheck it before DATA.
            if self.dispatch.recheck_outbound(self.client.stream, now) != Ok(Lane::Attach) {
                return Err(AttachError::WrongState);
            }
            let (header, body) = self.client.request_frame()?;
            if self.credit.send_data(&mut self.io, header, &body)? {
                self.client.mark_sent();
            }
            return Ok(EdgeAttachEvent::Idle);
        }
        let Some(frame) = self.io.poll_frame().map_err(classify_attach_io)? else {
            return Ok(EdgeAttachEvent::Idle);
        };
        if frame.header().kind() == FrameKind::ConnCredit {
            self.credit.apply(&frame)?;
            return Ok(EdgeAttachEvent::Idle);
        }
        if frame.header().stream_id() == self.client.stream.raw()
            && matches!(
                frame.header().kind(),
                FrameKind::StreamFin | FrameKind::StreamRst
            )
        {
            // Compare both ledgers' actual outcomes; do not treat a reset as FIN.
            let mirror = self.credit.classify(&frame)?;
            let mut wire = frame.header().encode().to_vec();
            wire.extend_from_slice(frame.payload());
            let step = self
                .dispatch
                .push(&wire, now)
                .map_err(AttachError::Dispatch)?;
            if step.consumed() != wire.len() {
                return Err(AttachError::Io);
            }
            match (mirror, step.into_event()) {
                (
                    DriverEvent::Fin { id, outcome },
                    Some(DispatchEvent::Fin {
                        id: other,
                        outcome: other_outcome,
                    }),
                ) if id == other && outcome == other_outcome => {
                    // An ignored terminal FIN is returned but was not a
                    // part of the bilateral close represented to the bridge.
                    if matches!(outcome, FinOutcome::Ignored) {
                        self.handoff_blocked = true;
                    }
                    self.fin.remote_fin(outcome);
                }
                (
                    DriverEvent::Reset { id, outcome, .. },
                    Some(DispatchEvent::Reset {
                        id: other,
                        outcome: other_outcome,
                        ..
                    }),
                ) if id == other && outcome == other_outcome => {
                    if matches!(outcome, ResetOutcome::Ignored) {
                        self.handoff_blocked = true;
                    }
                    self.fin.remote_reset(outcome);
                    if matches!(outcome, ResetOutcome::Applied { .. }) && self.attached.is_none() {
                        self.expired = true;
                    }
                }
                _ => return Err(AttachError::WrongState),
            }
            return Ok(EdgeAttachEvent::Frame(frame));
        }
        if self.attached.is_some() {
            // This owner has no authorization/lease owner for arbitrary DATA.
            if frame.header().kind() == FrameKind::StreamData {
                return Err(AttachError::UnexpectedFrame);
            }
            // No corresponding state was installed in dispatch. The caller
            // receives the frame but cannot transfer its ownership back here.
            self.handoff_blocked = true;
            return Ok(EdgeAttachEvent::Frame(frame));
        }
        if self.dispatch.policy().recheck_data(self.client.stream, now) != Ok(Lane::Attach) {
            return Err(AttachError::WrongState);
        }
        let notice = self.credit.data(&frame, self.client.stream)?;
        let lease = self.credit.accept(&notice)?;
        let attached = self.client.accept_response(
            &frame,
            self.dispatch.guard_mut(),
            self.ingest.as_mut(),
            now,
            now_us,
        )?;
        self.credit.consume(lease)?;
        self.installed_address = Some(attached.address);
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
        if self.expired {
            None
        } else {
            self.attached.as_ref()
        }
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

    /// Request a FIN after successful ingest. The request is idempotent;
    /// `poll` queues it behind DATA and release credit, then flushes it.
    /// This is not evidence that the frame has been sent.
    pub fn finish_attach(&mut self) -> Result<(), AttachError> {
        if self.expired || self.attached.is_none() {
            return Err(AttachError::WrongState);
        }
        self.fin.request()
    }

    /// Local wire progress, distinct from the peer's FIN.
    pub fn fin_status(&self) -> AttachFinStatus {
        self.fin.status
    }

    /// Transfer the same authenticated session and admission state to the
    /// business owner. Both actual ATTACH FINs must have completed and every
    /// bootstrap-owned write, lease and classified frame must be accounted for.
    /// No peer credit acknowledgement is required: the sent totals stay in the
    /// moved ledger, and an unsent release watermark moves with it.
    ///
    /// Failure returns the *entire* original owner unchanged. `Busy` can be
    /// retried after polling both peers; `Protocol` means this bootstrap already
    /// returned a non-ATTACH frame which cannot be reinserted. The caller must
    /// supply current, nondecreasing UTC and monotonic times and continue to
    /// deliver revocations and refresh attachment/address evidence afterwards.
    /// This operation does not create any new authorization.
    pub fn into_business_session(
        self,
        now_us: u64,
        now: MonoTime,
        refusal_code: u16,
        reset_code: u16,
    ) -> Result<BusinessSession, (crate::v4_business_session::SessionError, Box<Self>)> {
        if self.expired {
            return Err((BridgeError::Closed, Box::new(self)));
        }
        if now_us < self.utc_floor || now < self.mono_floor {
            return Err((BridgeError::Authorization, Box::new(self)));
        }
        let Some(attached) = self.attached.as_ref() else {
            return Err((BridgeError::Busy, Box::new(self)));
        };
        if check_attached_validity(&attached.grant, &attached.permit, now_us).is_err()
            || !self.client.initial_access.is_valid_at(now_us)
            || !self.client.core.is_valid_at(now_us)
            || !matches!(
                self.dispatch.policy().guard().attachment_state(now),
                crate::v4_admission::State::Current(_)
            )
            || !matches!(
                self.dispatch.policy().guard().address_state(now),
                crate::v4_admission::State::Current(_)
            )
        {
            return Err((BridgeError::Authorization, Box::new(self)));
        }
        if self.handoff_blocked {
            return Err((BridgeError::Protocol, Box::new(self)));
        }
        if self.fin.reset || self.credit.mux.is_failed() || self.credit.queue.write_interrupted() {
            return Err((BridgeError::Closed, Box::new(self)));
        }
        if !self.fin.complete()
            || self.credit.outbound.is_some()
            || !self.credit.queue.is_empty()
            || self.credit.mux.active_streams() != 0
            || self.credit.mux.pending_id().is_some()
            || self.credit.mux.buffered_len() != 0
        {
            return Err((BridgeError::Busy, Box::new(self)));
        }
        let mut pending_credit = [None; LANE_COUNT];
        pending_credit[usize::from(Lane::Attach.code() - 1)] = self.credit.release;
        if let Err(error) = SessionBridge::handoff_ready(
            &self.io,
            &self.dispatch,
            &self.credit.ledger,
            &pending_credit,
        ) {
            return Err((error, Box::new(self)));
        }
        // Seal only after every handoff precondition held, from the peer,
        // hop and exporter of the exchange this owner was constructed with.
        let Some(installed) = self.installed_address else {
            return Err((BridgeError::Authorization, Box::new(self)));
        };
        let seal = match seal_attachment_evidence(
            self.exchange_peer,
            self.exchange_binding,
            VerifiedHopEvidence::Core(self.verified_core_hop.clone()),
            &attached.grant,
            &attached.permit,
            &attached.assignment,
            installed,
            self.dispatch.policy().guard(),
            &self.client.initial_access,
            &self.client.core,
            self.policy_validity,
            now_us,
        ) {
            Ok(seal) => seal,
            Err(error) => {
                return Err((
                    if matches!(error, AttachError::Expired) {
                        BridgeError::Authorization
                    } else {
                        BridgeError::Protocol
                    },
                    Box::new(self),
                ));
            }
        };

        let Self {
            io,
            credit,
            dispatch,
            client,
            ingest,
            exchange_peer,
            exchange_binding,
            verified_core_hop,
            attached,
            installed_address,
            fin,
            handoff_blocked,
            expired,
            policy_validity,
            utc_floor,
            mono_floor,
        } = self;
        let AttachCredit {
            ledger,
            mux,
            queue,
            outbound,
            release: _,
        } = credit;
        let handoff = BridgeHandoff {
            io,
            dispatch,
            credit: ledger,
            pending_credit,
        };
        match BusinessSession::from_handoff(handoff, seal, refusal_code, reset_code, now) {
            Ok(session) => Ok(session),
            Err((error, handoff, _seal)) => {
                let BridgeHandoff {
                    io,
                    dispatch,
                    credit: ledger,
                    pending_credit,
                } = *handoff;
                let release = pending_credit[usize::from(Lane::Attach.code() - 1)];
                Err((
                    error,
                    Box::new(Self {
                        io,
                        dispatch,
                        credit: AttachCredit {
                            ledger,
                            mux,
                            queue,
                            outbound,
                            release,
                        },
                        client,
                        ingest,
                        exchange_peer,
                        exchange_binding,
                        verified_core_hop,
                        attached,
                        installed_address,
                        fin,
                        handoff_blocked,
                        expired,
                        policy_validity,
                        utc_floor,
                        mono_floor,
                    }),
                ))
            }
        }
    }

    /// Both FINs have completed (and no reset or session failure occurred).
    pub fn attach_stream_closed(&self) -> bool {
        !self.expired && self.fin.complete()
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
    credit: AttachCredit,
    // The actual session mux and policy from the first peer OPEN onward.
    dispatch: SessionDispatch,
    // Peer and exporter binding captured before SessionIo consumes the exchange.
    exchange_peer: VerifiedNamedPeer,
    exchange_binding: ChannelBinding,
    // Present only for a verified Edge peer. A Core peer can never fill this.
    verified_edge_hop: Option<VerifiedNamedEdgeHop>,
    installed_address: Option<AddressProof>,
    handoff_blocked: bool,
    policy_expiry_us: u64,
    /// Network-policy UTC window copied from the verified exchange.
    policy_validity: (u64, u64),
    mono_floor: MonoTime,
    server: AttachServer,
    pending: Option<(FrameHeader, Vec<u8>, CoreAttached)>,
    flushing: Option<CoreAttached>,
    committed: Option<CoreAttached>,
    fin: AttachFin,
    expired: bool,
    utc_floor: u64,
}

impl CoreAttachSession {
    /// Read-only admission state after the remote attach response.
    pub fn guard(&self) -> &AdmissionGuard {
        self.dispatch.policy().guard()
    }

    /// Poll one frame. The response is queued only after the durable commit;
    /// `Committed` is emitted only after the response has been flushed.
    pub fn poll(&mut self, now_us: u64, now: MonoTime) -> Result<CoreAttachEvent, AttachError> {
        let result = self.poll_inner(now_us, now);
        if result.is_err() {
            self.expired = true;
        }
        result
    }

    fn poll_inner(&mut self, now_us: u64, now: MonoTime) -> Result<CoreAttachEvent, AttachError> {
        if self.expired {
            return Err(AttachError::Expired);
        }
        if now_us < self.utc_floor
            || now < self.mono_floor
            || now_us >= self.policy_expiry_us
            || !self.server.initial_access.is_valid_at(now_us)
            || !self.server.core.is_valid_at(now_us)
            || now >= self.dispatch.policy().guard().expires_at()
            || !matches!(
                self.dispatch.policy().guard().status(),
                crate::v4_admission::AdmissionStatus::Live
            )
        {
            self.expired = true;
            return Err(AttachError::Expired);
        }
        self.utc_floor = now_us;
        self.mono_floor = now;
        if let Some(attached) = self
            .committed
            .as_ref()
            .or(self.flushing.as_ref())
            .or_else(|| self.pending.as_ref().map(|(_, _, attached)| attached))
            && (check_attached_validity(&attached.grant, &attached.permit, now_us).is_err()
                || !self.server.initial_access.is_valid_at(now_us)
                || !self.server.core.is_valid_at(now_us))
        {
            self.expired = true;
            return Err(AttachError::Expired);
        }
        // DATA may already be queued/partially written: revocation or expiry
        // must terminate, not allow the response to finish under stale policy.
        if self.flushing.is_some() || self.pending.is_some() {
            let id = self.server.stream.ok_or(AttachError::WrongState)?;
            if self.dispatch.recheck_outbound(id, now) != Ok(Lane::Attach) {
                return Err(AttachError::AccessMismatch);
            }
        }
        if !self.credit.flush(&mut self.io)? {
            return Ok(CoreAttachEvent::Idle);
        }
        self.fin.flushed();
        if self.fin.status == AttachFinStatus::Pending {
            let id = self.server.stream.ok_or(AttachError::WrongState)?;
            if let Some(close) =
                queue_attach_fin(&mut self.io, &mut self.credit, &mut self.fin, id)?
            {
                if self.server.streams.fin_local(id) != Some(close)
                    || self.dispatch.fin_local(id) != Some(close)
                {
                    return Err(AttachError::WrongState);
                }
                if matches!(close, crate::v4_stream::LocalClose::Closed) {
                    self.server.state = ServerState::Closed;
                }
            }
            return Ok(CoreAttachEvent::Idle);
        }
        if let Some(attached) = self.flushing.take() {
            self.committed = Some(attached.clone());
            return Ok(CoreAttachEvent::Committed(Box::new(attached)));
        }
        if let Some((header, body, attached)) = self.pending.take() {
            if self.credit.send_data(&mut self.io, header, &body)? {
                self.flushing = Some(attached);
            } else {
                self.pending = Some((header, body, attached));
            }
            return Ok(CoreAttachEvent::Idle);
        }
        let Some(frame) = self.io.poll_frame().map_err(classify_attach_io)? else {
            return Ok(CoreAttachEvent::Idle);
        };
        if frame.header().kind() == FrameKind::ConnCredit {
            self.credit.apply(&frame)?;
            return Ok(CoreAttachEvent::Idle);
        }
        let is_attach = self
            .server
            .stream
            .is_some_and(|id| id.raw() == frame.header().stream_id());
        if self.committed.is_some() && !is_attach {
            if frame.header().kind() == FrameKind::StreamData {
                return Err(AttachError::UnexpectedFrame);
            }
            self.handoff_blocked = true;
            return Ok(CoreAttachEvent::Frame(frame));
        }
        // No frame may enter the private server without being classified by
        // the actual session dispatch first. It retains the spent peer IDs.
        let mut wire = frame.header().encode().to_vec();
        wire.extend_from_slice(frame.payload());
        let step = self
            .dispatch
            .push(&wire, now)
            .map_err(AttachError::Dispatch)?;
        if step.consumed() != wire.len() {
            return Err(AttachError::Io);
        }
        let event = step.into_event().ok_or(AttachError::UnexpectedFrame)?;
        let mut lease = None;
        let mut lifecycle = None;
        if frame.header().kind() == FrameKind::StreamData {
            let id = self.server.stream.ok_or(AttachError::WrongState)?;
            let notice = self.credit.data(&frame, id)?;
            match &event {
                DispatchEvent::Data(actual)
                    if actual.id() == id
                        && actual.class() == Lane::Attach
                        && actual.bytes() == notice.bytes() => {}
                _ => return Err(AttachError::DataWithoutContext),
            }
            lease = Some(self.credit.accept(&notice)?);
        } else if is_attach
            && matches!(
                frame.header().kind(),
                FrameKind::StreamFin | FrameKind::StreamRst
            )
        {
            lifecycle = Some(self.credit.classify(&frame)?);
        }
        // The original server remains the sole authorization and durable-commit owner.
        let outcome = self.server.on_frame_ref(&frame, now_us)?;
        if let Some(lease) = lease {
            self.credit.consume(lease)?;
        }
        match outcome {
            AttachServerOutcome::OpenAccepted { id } => {
                if !matches!(event, DispatchEvent::OpenAccepted { id: actual, lane: Lane::Attach } if actual == id)
                {
                    return Err(AttachError::WrongState);
                }
                self.credit.core_open(&frame, id)?;
                Ok(CoreAttachEvent::OpenAccepted { id })
            }
            AttachServerOutcome::Response {
                header,
                body,
                attached,
                ..
            } => {
                // The signed objects were verified and the durable adapter
                // committed before the server returned this outcome. Install
                // only those exact facts on this session's peer guard.
                let grant = &attached.grant;
                let permit = &attached.permit;
                let auth_epoch =
                    AuthEpoch::from_raw(grant.access_epoch()).ok_or(AttachError::AccessMismatch)?;
                let attach_epoch =
                    AttachEpoch::from_raw(grant.attach_epoch()).ok_or(AttachError::EpochReplay)?;
                let receipt = AttachmentReceipt {
                    auth_epoch,
                    attach_epoch,
                    valid_until: mono_deadline(now, now_us, grant.validity().1)?,
                };
                // The Core installs the same actual IPv4 the Edge installed:
                // it is taken from the verified permit of this exchange, so
                // both peers' guards cover one L3 address rather than an
                // opaque assignment reference.
                let address = AddressProof {
                    mode: AddressMode::Static,
                    auth_epoch,
                    attach_epoch,
                    epoch: AddressEpoch::from_raw(permit.permit_seq())
                        .ok_or(AttachError::InvalidResponse)?,
                    address_ref: AddressRef::from_bytes(permit.assignment_id())
                        .ok_or(AttachError::InvalidResponse)?,
                    valid_until: mono_deadline(now, now_us, permit.validity().1)?,
                    address: permit.address(),
                };
                self.dispatch
                    .guard_mut()
                    .install_attachment(receipt, now)
                    .map_err(AttachError::Admission)?;
                self.dispatch
                    .guard_mut()
                    .install_address(address, now)
                    .map_err(AttachError::Admission)?;
                self.installed_address = Some(address);
                self.pending = Some((header, body, *attached));
                Ok(CoreAttachEvent::Idle)
            }
            AttachServerOutcome::Fin { id, outcome } => {
                if !matches!(event, DispatchEvent::Fin { id: actual, outcome: actual_outcome } if id == actual && outcome == actual_outcome)
                    || !matches!(lifecycle, Some(DriverEvent::Fin { id: other, outcome: other_outcome }) if id == other && outcome == other_outcome)
                {
                    return Err(AttachError::WrongState);
                }
                self.fin.remote_fin(outcome);
                Ok(CoreAttachEvent::Fin { id, outcome })
            }
            AttachServerOutcome::Reset { id, outcome } => {
                if !matches!(event, DispatchEvent::Reset { id: actual, outcome: actual_outcome, .. } if id == actual && outcome == actual_outcome)
                    || !matches!(lifecycle, Some(DriverEvent::Reset { id: other, outcome: other_outcome, .. }) if id == other && outcome == other_outcome)
                {
                    return Err(AttachError::WrongState);
                }
                self.fin.remote_reset(outcome);
                if matches!(outcome, ResetOutcome::Applied { .. }) && self.committed.is_none() {
                    self.expired = true;
                }
                Ok(CoreAttachEvent::Reset { id, outcome })
            }
        }
    }

    pub fn next_wake(&self, now: Instant) -> Option<Instant> {
        self.io.next_wake(now)
    }

    /// Stream selected by the authenticated ATTACH exchange, if it has opened.
    pub fn stream_id(&self) -> Option<StreamId> {
        self.server.stream
    }

    pub fn committed(&self) -> Option<&CoreAttached> {
        if self.expired {
            None
        } else {
            self.committed.as_ref()
        }
    }

    /// Request a FIN after the committed response was completely flushed.
    /// Repeated requests are idempotent; `poll` performs the actual I/O.
    pub fn finish_attach(&mut self) -> Result<(), AttachError> {
        if self.expired || self.committed.is_none() {
            return Err(AttachError::WrongState);
        }
        self.fin.request()
    }

    /// Local wire progress, distinct from the peer's FIN.
    pub fn fin_status(&self) -> AttachFinStatus {
        self.fin.status
    }

    /// Both FINs have completed (and no reset or session failure occurred).
    pub fn attach_stream_closed(&self) -> bool {
        !self.expired && self.fin.complete()
    }

    /// Apply an independently verified, durable revocation/fence decision.
    /// The owner must immediately drop the session and its data-plane state;
    /// this method does not authenticate or persist the decision itself.
    pub fn terminate_authorization(&mut self, now: MonoTime) {
        self.dispatch.guard_mut().revoke(now);
        self.expired = true;
    }

    /// Transfer the original IO, dispatch (including peer stream-id history),
    /// and credit ledger. Returned frames cannot be reinserted: if any was
    /// exposed, transfer fails closed. Busy returns this owner unchanged.
    /// Trusted nondecreasing UTC/monotonic time and revocation/fence delivery
    /// remain the caller's responsibility after transfer. This grants no packet
    /// or E2E authority.
    pub fn into_business_session(
        self: Box<Self>,
        now_us: u64,
        now: MonoTime,
        refusal_code: u16,
        reset_code: u16,
    ) -> Result<BusinessSession, (crate::v4_business_session::SessionError, Box<Self>)> {
        let mut owner = self;
        if owner.expired {
            return Err((BridgeError::Closed, owner));
        }
        if now_us < owner.utc_floor || now < owner.mono_floor || now_us >= owner.policy_expiry_us {
            owner.expired = true;
            return Err((BridgeError::Authorization, owner));
        }
        owner.utc_floor = now_us;
        owner.mono_floor = now;
        let Some(attached) = owner.committed.as_ref() else {
            return Err((BridgeError::Busy, owner));
        };
        if check_attached_validity(&attached.grant, &attached.permit, now_us).is_err()
            || !owner.server.initial_access.is_valid_at(now_us)
            || !owner.server.core.is_valid_at(now_us)
            || !matches!(
                owner.dispatch.policy().guard().attachment_state(now),
                crate::v4_admission::State::Current(_)
            )
            || !matches!(
                owner.dispatch.policy().guard().address_state(now),
                crate::v4_admission::State::Current(_)
            )
        {
            owner.expired = true;
            return Err((BridgeError::Authorization, owner));
        }
        if owner.handoff_blocked {
            return Err((BridgeError::Protocol, owner));
        }
        if !owner.fin.complete()
            || owner.pending.is_some()
            || owner.flushing.is_some()
            || owner.server.state != ServerState::Closed
            || owner.credit.outbound.is_some()
            || !owner.credit.queue.is_empty()
            || owner.credit.queue.write_interrupted()
            || owner.credit.mux.is_failed()
            || owner.credit.mux.active_streams() != 0
            || owner.credit.mux.pending_id().is_some()
            || owner.credit.mux.buffered_len() != 0
        {
            return Err((BridgeError::Busy, owner));
        }
        let mut pending_credit = [None; LANE_COUNT];
        pending_credit[usize::from(Lane::Attach.code() - 1)] = owner.credit.release;
        if let Err(error) = SessionBridge::handoff_ready(
            &owner.io,
            &owner.dispatch,
            &owner.credit.ledger,
            &pending_credit,
        ) {
            return Err((error, owner));
        }
        // A Core peer has no verified Edge hop, so this fails closed instead
        // of representing a Core-to-Core relay as an attached Edge.
        let Some(edge_hop) = owner.verified_edge_hop.clone() else {
            return Err((BridgeError::Protocol, owner));
        };
        let Some(installed) = owner.installed_address else {
            return Err((BridgeError::Authorization, owner));
        };
        let seal = match seal_attachment_evidence(
            owner.exchange_peer,
            owner.exchange_binding,
            VerifiedHopEvidence::Edge(edge_hop),
            &attached.grant,
            &attached.permit,
            &owner.server.assignment,
            installed,
            owner.dispatch.policy().guard(),
            &owner.server.initial_access,
            &owner.server.core,
            owner.policy_validity,
            now_us,
        ) {
            Ok(seal) => seal,
            Err(_) => return Err((BridgeError::Protocol, owner)),
        };
        let Self {
            io,
            credit,
            dispatch,
            exchange_peer,
            exchange_binding,
            verified_edge_hop,
            installed_address,
            handoff_blocked,
            policy_expiry_us,
            policy_validity,
            mono_floor,
            server,
            pending,
            flushing,
            committed,
            fin,
            expired,
            utc_floor,
        } = *owner;
        let AttachCredit {
            ledger,
            mux,
            queue,
            outbound,
            release,
        } = credit;
        let handoff = BridgeHandoff {
            io,
            dispatch,
            credit: ledger,
            pending_credit,
        };
        match BusinessSession::from_handoff(handoff, seal, refusal_code, reset_code, now) {
            Ok(session) => Ok(session),
            Err((error, handoff, _seal)) => {
                let BridgeHandoff {
                    io,
                    dispatch,
                    credit: ledger,
                    pending_credit: _,
                } = *handoff;
                Err((
                    error,
                    Box::new(Self {
                        io,
                        dispatch,
                        exchange_peer,
                        exchange_binding,
                        verified_edge_hop,
                        installed_address,
                        credit: AttachCredit {
                            ledger,
                            mux,
                            queue,
                            outbound,
                            release,
                        },
                        handoff_blocked,
                        policy_expiry_us,
                        policy_validity,
                        mono_floor,
                        server,
                        pending,
                        flushing,
                        committed,
                        fin,
                        expired,
                        utc_floor,
                    }),
                ))
            }
        }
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

fn validate_attach_frame_sizes(
    hello_max: u32,
    ack_max: u32,
    hello_lane: u32,
    ack_lane: u32,
) -> Result<(), AttachError> {
    if (hello_max as usize) < ATTACH_RESPONSE_LEN
        || (ack_max as usize) < ATTACH_REQUEST_LEN
        || (hello_lane as usize) < ATTACH_RESPONSE_LEN
        || (ack_lane as usize) < ATTACH_REQUEST_LEN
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
        crate::v4_admission::Class::Device {
            node_id,
            generation,
        } if node_id.get() == initial.device_id()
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
    let bound_us = exchange
        .policy()
        .validity()
        .1
        .min(exchange.anchor_validity().1)
        .min(input.initial_access.expires())
        .min(input.core.authorization_validity().1)
        .min(input.core.hop_validity().1);
    let bound = mono_deadline(now, now_us, bound_us)?;
    if input.admission.expires_at() <= now
        || input.admission.expires_at() > bound
        || !matches!(
            input.admission.status(),
            crate::v4_admission::AdmissionStatus::Live
        )
        || !matches!(
            input.admission.attachment_state(now),
            crate::v4_admission::State::None
        )
        || !matches!(
            input.admission.address_state(now),
            crate::v4_admission::State::None
        )
    {
        return Err(AttachError::AccessMismatch);
    }
    let exchange_peer = exchange.peer();
    // Only an Edge attaching to a verified Core hop can be sealed later.
    let verified_core_hop = exchange
        .verified_core_hop()
        .cloned()
        .ok_or(AttachError::PeerMismatch)?;
    if exchange.verified_edge_hop().is_some() {
        return Err(AttachError::PeerMismatch);
    }
    let policy_validity = exchange.policy().validity();
    let exchange_binding = ChannelBinding::from_exporter(exchange.channel_binding());
    let binding = exchange_binding;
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
    let mut credit = AttachCredit::new(&mut io, Role::Initiator)?;
    credit.edge_open(client.stream_id())?;
    let open = client.signed_open();
    let header = open
        .header(client.stream_id().raw())
        .map_err(|_| AttachError::InvalidRequest)?;
    if !io
        .queue_frame(header, &open.encode())
        .map_err(classify_attach_io)?
    {
        return Err(AttachError::Busy);
    }
    Ok(EdgeAttachSession {
        io,
        credit,
        dispatch,
        client,
        ingest,
        exchange_peer,
        exchange_binding,
        verified_core_hop,
        attached: None,
        installed_address: None,
        fin: AttachFin::new(),
        handoff_blocked: false,
        expired: false,
        policy_validity,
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
    now: MonoTime,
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
    validate_edge_guard(&input.initial_access, &input.admission)?;
    let policy_expiry_us = exchange.policy().validity().1;
    // Never stretch caller-provided evidence: only accept a fresh peer guard
    // whose deadline is no later than all independently verified bounds.
    let edge_hop_expiry = exchange
        .verified_edge_hop()
        .ok_or(AttachError::PeerMismatch)?
        .validity()
        .1;
    let bound_us = policy_expiry_us
        .min(exchange.anchor_validity().1)
        .min(edge_hop_expiry)
        .min(input.initial_access.expires())
        .min(input.core.authorization_validity().1)
        .min(input.core.hop_validity().1);
    let bound = mono_deadline(now, now_us, bound_us)?;
    if input.admission.expires_at() <= now
        || input.admission.expires_at() > bound
        || !matches!(
            input.admission.status(),
            crate::v4_admission::AdmissionStatus::Live
        )
        || !matches!(
            input.admission.attachment_state(now),
            crate::v4_admission::State::None
        )
        || !matches!(
            input.admission.address_state(now),
            crate::v4_admission::State::None
        )
    {
        return Err(AttachError::AccessMismatch);
    }
    let cap = exchange
        .hello_limits()
        .max_streams()
        .min(exchange.ack_limits().max_streams())
        .min(64) as u8;
    let dispatch = SessionDispatch::new(Role::Responder, cap, input.admission, input.local_target)
        .map_err(AttachError::Dispatch)?;
    // A Core-to-Core relay has a verified Core hop and no Edge hop. It must be
    // refused here rather than later described as an attached Edge.
    if exchange.peer().role() != NodeRole::Edge || exchange.verified_core_hop().is_some() {
        return Err(AttachError::PeerMismatch);
    }
    let verified_edge_hop = exchange
        .verified_edge_hop()
        .cloned()
        .ok_or(AttachError::PeerMismatch)?;
    let policy_validity = exchange.policy().validity();
    let exchange_peer = exchange.peer();
    let exchange_binding = ChannelBinding::from_exporter(exchange.channel_binding());
    let binding = exchange_binding;
    let peer = exchange_peer;
    let mut io = SessionIo::new(exchange, keepalive).map_err(|_| AttachError::Io)?;
    let credit = AttachCredit::new(&mut io, Role::Responder)?;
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
        credit,
        dispatch,
        exchange_peer,
        exchange_binding,
        verified_edge_hop: Some(verified_edge_hop),
        installed_address: None,
        handoff_blocked: false,
        policy_expiry_us,
        policy_validity,
        mono_floor: now,
        server,
        pending: None,
        flushing: None,
        committed: None,
        fin: AttachFin::new(),
        expired: false,
        utc_floor: now_us,
    })
}

/// Whether an ATTACH input carries dynamic-address evidence.
///
/// The ATTACH wire and both attach inputs are static-only today, so the
/// answer is always no; the named predicate exists so a future dynamic input
/// cannot be added without confronting this check and the
/// [`DynamicAddressNotAvailable`] refusal next to it.
fn attach_input_is_dynamic() -> bool {
    false
}

fn check_edge_inputs(
    initial_access: &VerifiedInitialAccess,
    core: &VerifiedCoreOperational,
    assignment: &VerifiedStaticAssignment,
    request_access_epoch: u64,
    now_us: u64,
) -> Result<(), AttachError> {
    if attach_input_is_dynamic() {
        return Err(AttachError::DynamicAddressNotAvailable);
    }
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
    /// Transient transport loss, distinct from protocol and authority errors.
    TransportLost,
    HeartbeatTimeout,
    Protocol,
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
    OpenRejected {
        id: StreamId,
    },
    OpenRefused {
        id: StreamId,
        refusal: Refusal,
    },
    Attachment(boreas_pki::v4_attach::Error),
    Permit(boreas_pki::v4_static_permit::Error),
    Static(boreas_pki::v4_static::Error),
    /// The caller asked for dynamic address evidence the ATTACH path cannot
    /// verify: no verified lease, directory ownership or ADDRESS commit owner
    /// is wired here, so the request is refused instead of being answered
    /// with a static permit pass.
    DynamicAddressNotAvailable,
    /// The dynamic lease certificate or its use permit did not verify for
    /// this attachment (signature, directory ownership, session/epoch
    /// binding or validity window).
    PermissionDenied,
    /// The leased address was revoked or fenced since the commit.
    Revoked,
    Admission(AdmissionError),
    Stream(StreamError),
    Dispatch(DispatchError),
    Commit(AttachCommitError),
}

fn classify_attach_io(error: crate::v4_session_io::SessionIoError) -> AttachError {
    match classify_session_io(error) {
        BridgeError::TransportLost => AttachError::TransportLost,
        BridgeError::HeartbeatTimeout => AttachError::HeartbeatTimeout,
        BridgeError::Protocol => AttachError::Protocol,
        _ => AttachError::Io,
    }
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
            Self::TransportLost => "attach transport disconnected",
            Self::HeartbeatTimeout => "attach heartbeat timed out",
            Self::Protocol => "attach transport protocol failed",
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
            Self::DynamicAddressNotAvailable => {
                "dynamic address evidence is not available on the static attach path"
            }
            Self::PermissionDenied => "dynamic lease verification failed",
            Self::Revoked => "dynamic lease is revoked or fenced",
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
#[cfg(test)]
pub(crate) use tests::{RuntimeAttachFixture, runtime_attached_pair};
