//! Boreas Next **B5a**: post-channel admission state (pure policy, no I/O).
//!
//! This module answers one question for the session layer: *may this stream
//! class be opened, and may it still be dispatched, under the authorization the
//! inner channel already proved?* It performs no TLS, no cryptography, no
//! serialization, no socket work, and no clock reads.
//!
//! # Trusted input only
//!
//! `VerifiedChannel::from_verified_access` is public on purpose. Its
//! four inputs are outputs of the integration adapter **after** the inner
//! channel verifier: the authenticated subject, the session authorization
//! epoch, the granted capability bits, and the authorization deadline.
//! `HELLO.mode`, `HELLO.capabilities`, endpoint locators, `transport_id`, WSS
//! site certificates and every other peer claim never reach this type. A
//! `HELLO` field is a declaration; only the verifier's conclusion is accepted.
//! The attachment, address and relay install methods are the same trusted seam:
//! they accept only a committed ACK, permit/lease or relay grant produced by
//! the lifecycle adapter, never a wire claim or a self-asserted address.
//!
//! # Three independent facts
//!
//! Authentication, attachment and address ownership are separate and are never
//! derived from one another:
//!
//! 1. [`Class`] is what the inner channel proved. It cannot be promoted or
//!    re-authenticated on the same instance (contract sections 3.3 and 3.4).
//! 2. [`AttachmentReceipt`] is a committed attachment ACK. It has its own auth
//!    and attach epochs, and authentication alone installs nothing.
//! 3. [`AddressProof`] is a current static permit or dynamic lease. It is
//!    installed separately, binds to the current attach epoch, and is not an IP
//!    ownership claim derived from identity, attachment or a locator.
//!
//! # Fixed eligibility (a limit, not a negotiation)
//!
//! | class | lanes |
//! |---|---|
//! | device/group | `PUBLIC`, `EVENT`, `ATTACH`; `ADDRESS` after a current attachment; `BUSINESS` after a current attachment **and** a current address proof |
//! | core | `PUBLIC`, `EVENT`, `CONTROL`, `REVOKE`; `BUSINESS` as relay only under a separate relay grant |
//! | anonymous | `PUBLIC`, `EVENT` |
//! | enrollment-only | `PUBLIC`, `EVENT`, `ENROLL` |
//!
//! `CONTROL` and `REVOKE` each need their own effective capability. A core is
//! never eligible for `ATTACH` or `ADDRESS`, and its relay bit is distinct from
//! the edge `BUSINESS` bit. Static and dynamic proofs run exactly the same
//! authentication, attachment, epoch and expiry checks; only the mode differs.
//! A group stays a group: it has a `group_id`, never a device `node_id`.
//! A non-zero address reference is validated on `ADDRESS` and `BUSINESS` and is
//! explicitly refused on every other lane; it is never silently ignored.
//! A reference is a handle, not an address: the exact IPv4 a permit or lease
//! covers travels in [`AddressProof::address`], is exposed as
//! [`AddressView::address`], and is the only value a dataplane source check may
//! compare. A proof whose IPv4 its own mode cannot authorize (unspecified,
//! `0/8`, loopback, multicast/reserved/broadcast, or link-local under a dynamic
//! lease) is refused at install and never reported as current.
//!
//! # One-shot permission, checked again
//!
//! [`AdmissionGuard::admit_open`] decides **one** `STREAM_OPEN` enqueue. It is
//! not a durable guard and returns no reusable token. The session must call
//! [`AdmissionGuard::recheck`] again before every handler dispatch and data
//! batch; the same full policy runs each time, so an enqueue cannot outlive a
//! later revocation, epoch change or expiry.
//!
//! # Epochs, expiry, termination
//!
//! Epochs are non-zero newtypes with explicit constructors; there is no
//! `Default`, zero fallback or guessed epoch. Expiry is half-open
//! (`now < expires_at`), and `now` is caller-supplied fake monotonic time.
//! [`AdmissionGuard::revoke`] and [`AdmissionGuard::fence`] are terminal and
//! irreversible within the instance: they invalidate existing attachment,
//! address and relay state and every later sensitive operation, including late
//! commits. No API clears a terminal status or promotes a class.
//!
//! Deliberately not modelled: wire codes, credit/windows, concurrency budgets,
//! stream identifiers, queues, persistence, and any clock.

#![forbid(unsafe_code)]

use std::{fmt, num::NonZeroU64};

use crate::v4_credit::Lane;

/// Fake monotonic time in milliseconds. The caller owns the clock and must pass
/// non-decreasing readings; this module never reads one and never rewinds state
/// on its own.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct MonoTime(u64);

impl MonoTime {
    /// Build a reading from caller-supplied milliseconds.
    #[must_use]
    pub const fn from_millis(millis: u64) -> Self {
        Self(millis)
    }

    #[must_use]
    pub const fn millis(self) -> u64 {
        self.0
    }

    /// Advance this reading by a whole number of milliseconds, refusing to
    /// wrap instead of producing a deadline in the past.
    #[must_use]
    pub const fn checked_add_millis(self, millis: u64) -> Option<Self> {
        match self.0.checked_add(millis) {
            Some(sum) => Some(Self(sum)),
            None => None,
        }
    }
}

macro_rules! epoch {
    ($name:ident) => {
        /// A non-zero epoch with no default and no zero fallback.
        #[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
        pub struct $name(NonZeroU64);

        impl $name {
            /// Validate an epoch from a verified object; zero is refused.
            #[must_use]
            pub fn from_raw(raw: u64) -> Option<Self> {
                NonZeroU64::new(raw).map(Self)
            }

            /// The non-zero raw value. This does not invent an epoch.
            #[must_use]
            pub const fn raw(self) -> u64 {
                self.0.get()
            }
        }
    };
}

epoch!(AuthEpoch);
epoch!(AttachEpoch);
epoch!(AddressEpoch);

/// The closed set of post-channel classes.
///
/// There is no constructor from `HELLO.mode`, no setter and no conversion
/// between variants. Anonymous and enrollment-only can never become
/// authenticated in the same session; a group is never a device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Class {
    /// Authenticated edge device.
    Device {
        /// Verified node id.
        node_id: std::num::NonZeroU16,
        /// Verified identity generation.
        generation: NonZeroU64,
    },
    /// Authenticated edge group (a separate subject, not a device).
    Group {
        /// Verified group id.
        group_id: NonZeroU64,
        /// Verified group generation.
        generation: NonZeroU64,
    },
    /// Authenticated core.
    Core {
        /// Verified core id.
        core_id: std::num::NonZeroU8,
        /// Verified identity generation.
        generation: NonZeroU64,
    },
    /// Anonymous read-only peer.
    Anonymous,
    /// Enrollment-only peer; never a normal client.
    EnrollmentOnly,
}

impl Class {
    /// Whether this is an authenticated device or group.
    #[must_use]
    pub const fn is_edge(self) -> bool {
        matches!(self, Self::Device { .. } | Self::Group { .. })
    }

    /// Capability bits this class can ever hold.
    const fn allowed_capabilities(self) -> u32 {
        match self {
            Self::Anonymous => 0,
            Self::EnrollmentOnly => CapabilitySet::ENROLL.bits(),
            Self::Device { .. } | Self::Group { .. } => {
                CapabilitySet::ATTACH.bits()
                    | CapabilitySet::ADDRESS.bits()
                    | CapabilitySet::BUSINESS.bits()
            }
            Self::Core { .. } => {
                CapabilitySet::CONTROL.bits()
                    | CapabilitySet::REVOKE.bits()
                    | CapabilitySet::RELAY.bits()
            }
        }
    }

    /// Exact capability for `lane`, or `None` when the class is ineligible.
    /// `Some(NONE)` means the lane needs no bit and any bit is a mismatch.
    const fn capability_for(self, lane: Lane) -> Option<CapabilitySet> {
        match (self, lane) {
            (_, Lane::Public | Lane::Event) => Some(CapabilitySet::NONE),
            (Self::Device { .. } | Self::Group { .. }, Lane::Attach) => Some(CapabilitySet::ATTACH),
            (Self::Device { .. } | Self::Group { .. }, Lane::Address) => {
                Some(CapabilitySet::ADDRESS)
            }
            (Self::Device { .. } | Self::Group { .. }, Lane::Business) => {
                Some(CapabilitySet::BUSINESS)
            }
            (Self::Core { .. }, Lane::Control) => Some(CapabilitySet::CONTROL),
            (Self::Core { .. }, Lane::Revoke) => Some(CapabilitySet::REVOKE),
            (Self::Core { .. }, Lane::Business) => Some(CapabilitySet::RELAY),
            (Self::EnrollmentOnly, Lane::Enroll) => Some(CapabilitySet::ENROLL),
            _ => None,
        }
    }
}

/// A bounded capability bitmap. Unknown bits are rejected, never ignored.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapabilitySet(u32);

impl CapabilitySet {
    /// No bits.
    pub const NONE: Self = Self(0);
    /// Edge attach/renew.
    pub const ATTACH: Self = Self(1 << 0);
    /// Edge address transaction.
    pub const ADDRESS: Self = Self(1 << 1);
    /// Edge business.
    pub const BUSINESS: Self = Self(1 << 2);
    /// Core control.
    pub const CONTROL: Self = Self(1 << 3);
    /// Core revocation.
    pub const REVOKE: Self = Self(1 << 4);
    /// Core business relay (distinct from [`Self::BUSINESS`]).
    pub const RELAY: Self = Self(1 << 5);
    /// Enrollment-only transaction.
    pub const ENROLL: Self = Self(1 << 6);
    const KNOWN: u32 = 0b111_1111;

    /// Build a set from a verified bitmap, rejecting unknown bits.
    pub fn from_bits(bits: u32) -> Result<Self, AdmissionError> {
        if bits & !Self::KNOWN != 0 {
            return Err(AdmissionError::UnknownCapability);
        }
        Ok(Self(bits))
    }

    /// Raw bitmap.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Whether no bit is set outside `other`.
    #[must_use]
    pub const fn is_subset_of(self, other: Self) -> bool {
        self.0 & !other.0 == 0
    }
}

/// An opaque non-zero sixteen-byte address reference.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AddressRef([u8; 16]);

impl AddressRef {
    /// Build a reference; all-zero means "not applicable" and is refused.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 16]) -> Option<Self> {
        (bytes != [0; 16]).then_some(Self(bytes))
    }

    /// Raw bytes, for audit records that need the reference rather than equality.
    #[must_use]
    pub const fn as_bytes(self) -> [u8; 16] {
        self.0
    }
}

/// Static or dynamic address authorization. Both are checked identically.
///
/// The mode is what the address itself was authorized by, and it decides which
/// concrete IPv4 values may carry it: a static permit may name any usable
/// unicast address, a dynamic lease must name a usable unicast address that is
/// also outside the special-use ranges a pool never hands out.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressMode {
    /// Static assignment plus a current use permit.
    Static,
    /// Dynamic lease from a pool.
    Dynamic,
}

impl AddressMode {
    /// Whether `address` may be covered by a proof of this mode.
    ///
    /// Both modes refuse a value that is not a unicast host address: the
    /// unspecified address and the whole `0/8` "this network" block, `127/8`
    /// loopback, and everything from `224/4` upwards (multicast, reserved and
    /// the limited broadcast `255.255.255.255`). A dynamic lease additionally
    /// refuses `169.254/16`, the self-assigned link-local space a pool never
    /// allocates; an operator may still pin a static permit there.
    ///
    /// The check is on the exact IPv4 carried by the proof and never on
    /// [`AddressRef`], which is an opaque handle and not an address.
    #[must_use]
    pub const fn permits(self, address: [u8; 4]) -> bool {
        let first = address[0];
        if first == 0 || first == 127 || first >= 224 {
            return false;
        }
        match self {
            Self::Static => true,
            Self::Dynamic => !octets_between(address, [169, 254, 0, 0], [169, 254, 255, 255]),
        }
    }
}

/// Pack four octets into one word so a range test is a single comparison.
const fn octet_word(address: [u8; 4]) -> u32 {
    ((address[0] as u32) << 24)
        | ((address[1] as u32) << 16)
        | ((address[2] as u32) << 8)
        | (address[3] as u32)
}

/// Whether `address` lies inside the inclusive octet range `low..=high`.
const fn octets_between(address: [u8; 4], low: [u8; 4], high: [u8; 4]) -> bool {
    let word = octet_word(address);
    word >= octet_word(low) && word <= octet_word(high)
}

/// A current static permit or dynamic lease for one address reference.
///
/// Produced by the trusted lifecycle adapter. It carries the exact auth and
/// attach epochs it was issued for; admission refuses it unless both still
/// match and never stamps a current attachment onto an older proof. It also
/// carries the exact IPv4 the permit or lease covers: the opaque
/// [`AddressRef`] is a handle, never an address, so packet admission compares
/// [`Self::address`] and never reinterprets the reference bytes as an IPv4.
/// Both modes are checked identically apart from [`AddressMode::permits`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AddressProof {
    /// Static or dynamic.
    pub mode: AddressMode,
    /// Authorization epoch the proof was issued under.
    pub auth_epoch: AuthEpoch,
    /// Attachment epoch the proof was bound to.
    pub attach_epoch: AttachEpoch,
    /// Address-side epoch.
    pub epoch: AddressEpoch,
    /// Address covered.
    pub address_ref: AddressRef,
    /// Proof expiry.
    pub valid_until: MonoTime,
    /// Exact IPv4 covered by the signed static permit or dynamic lease.
    /// Kept next to the opaque reference so admission can compare actual L3
    /// packets rather than treating address_ref as an IP address.
    pub address: [u8; 4],
}

/// A committed attachment ACK from the trusted lifecycle adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AttachmentReceipt {
    /// Epoch the ACK names; must equal the channel's current epoch.
    pub auth_epoch: AuthEpoch,
    /// Must advance past the previous attach epoch.
    pub attach_epoch: AttachEpoch,
    /// Attachment expiry.
    pub valid_until: MonoTime,
}

/// A separate core business-relay authorization.
///
/// It is not an attachment, address, route or adjacency claim; it only gates
/// `BUSINESS` on a core session and names its own epochs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayGrant {
    /// Epoch the grant names.
    pub auth_epoch: AuthEpoch,
    /// Policy epoch the grant was issued under.
    pub policy_epoch: NonZeroU64,
    /// Grant expiry.
    pub valid_until: MonoTime,
}

/// The only accepted input from the inner-channel integration adapter.
///
/// Construction is crate-internal and must happen only after the verifier has
/// authenticated the peer and evaluated policy; never from `HELLO`, a locator,
/// endpoint, transport id or certificate presented outside the channel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedChannel {
    class: Class,
    auth_epoch: AuthEpoch,
    granted: CapabilitySet,
    expires_at: MonoTime,
}

impl VerifiedChannel {
    /// Assemble verified channel facts and enforce the class's fixed capability
    /// limit (a core can never hold `ATTACH`, anonymous never `ENROLL`).
    /// Assemble channel facts that the native verifier has already proved.
    /// This constructor never runs a handshake; callers supply the result of one.
    pub fn from_verified_access(
        class: Class,
        auth_epoch: AuthEpoch,
        granted: CapabilitySet,
        expires_at: MonoTime,
    ) -> Result<Self, AdmissionError> {
        if granted.bits() & !class.allowed_capabilities() != 0 {
            return Err(AdmissionError::CapabilityNotAllowed);
        }
        Ok(Self {
            class,
            auth_epoch,
            granted,
            expires_at,
        })
    }
}

/// One decoded `STREAM_OPEN` request. Unknown class bytes must be rejected by
/// the codec before a [`Lane`] exists; they never reach admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamRequest {
    /// Requested stream class.
    pub lane: Lane,
    /// Epoch named by the request.
    pub auth_epoch: AuthEpoch,
    /// Requested capability bits.
    pub capability: CapabilitySet,
    /// Address reference, or `None` when the wire field is all zero. Non-zero
    /// references are meaningful only on `ADDRESS` and `BUSINESS`; other lanes
    /// refuse them rather than ignoring them.
    pub address_ref: Option<AddressRef>,
}

/// Terminal status of one admission instance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionStatus {
    /// Authorization may still be exercised.
    Live,
    /// Revoked by the authority path.
    Revoked {
        /// When revocation was applied.
        at: MonoTime,
    },
    /// Fenced by a newer identity/epoch decision.
    Fenced {
        /// When the fence was applied.
        at: MonoTime,
    },
}

impl AdmissionStatus {
    /// Whether the instance has not been terminated.
    const fn is_live(self) -> bool {
        matches!(self, Self::Live)
    }
}

/// Current-or-stale view for mux callers, audits and tests.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State<T> {
    /// Nothing was installed.
    None,
    /// Currently valid; the payload is the clean view.
    Current(T),
    /// Present but expired, superseded, unbound or terminated.
    Stale,
}

/// Clean current attachment view.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AttachmentView {
    /// Committed attach epoch.
    pub epoch: AttachEpoch,
    /// Attachment expiry.
    pub expires_at: MonoTime,
}

/// Clean current address view.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AddressView {
    /// Static or dynamic.
    pub mode: AddressMode,
    /// Address reference.
    pub address_ref: AddressRef,
    /// Exact IPv4 the current proof covers. This is the field a dataplane
    /// check must compare against a packet source; `address_ref` is only a
    /// handle for the ledger and is never reinterpreted as an address.
    pub address: [u8; 4],
    /// Address-side epoch.
    pub epoch: AddressEpoch,
    /// Proof expiry.
    pub expires_at: MonoTime,
}

/// Why an admission operation was refused.
///
/// Fieldless: an error never echoes an identifier, address, epoch or other
/// caller input, and never chooses a numeric wire code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum AdmissionError {
    /// A capability bitmap had an unknown bit.
    UnknownCapability,
    /// A class was handed a capability it can never hold.
    CapabilityNotAllowed,
    /// The request asked for a bit that was not granted.
    CapabilityDenied,
    /// The request did not ask for exactly the bit the lane requires.
    CapabilityMismatch,
    /// The class is not eligible for this lane.
    LaneNotAllowed,
    /// The channel, receipt or proof is outside its validity window.
    Expired,
    /// The request or ACK named a different authorization epoch.
    EpochChanged,
    /// Revocation was applied earlier in this instance.
    Revoked,
    /// A fence was applied earlier in this instance.
    Fenced,
    /// A core cannot attach, and no class attaches without an edge identity.
    NotAttachable,
    /// `ADDRESS`/`BUSINESS` arrived before a current attachment.
    AttachmentRequired,
    /// The attachment epoch did not advance.
    StaleAttachment,
    /// `BUSINESS` arrived without a current address proof.
    AddressRequired,
    /// The request's address reference did not match the current proof.
    AddressMismatch,
    /// The proof names an IPv4 its mode cannot authorize (unspecified,
    /// loopback, multicast/reserved/broadcast, or link-local under a dynamic
    /// lease).
    AddressInvalid,
    /// The address reference is not applicable to this stream lane.
    AddressNotApplicable,
    /// The address proof names a retired attachment or an older proof epoch.
    StaleAddressProof,
    /// Core `BUSINESS` arrived without a current relay grant.
    RelayRequired,
}

impl AdmissionError {
    /// Static diagnostic text, with no input bytes and no numbers.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::UnknownCapability => "capability bitmap contains an unknown bit",
            Self::CapabilityNotAllowed => "class cannot hold the granted capability",
            Self::CapabilityDenied => "capability was not granted",
            Self::CapabilityMismatch => "capability does not match the lane requirement",
            Self::LaneNotAllowed => "class is not eligible for the stream lane",
            Self::Expired => "authorization has expired",
            Self::EpochChanged => "authorization epoch is not current",
            Self::Revoked => "authorization was revoked",
            Self::Fenced => "authorization was fenced",
            Self::NotAttachable => "class cannot install edge attachment or address state",
            Self::AttachmentRequired => "a current attachment is required",
            Self::StaleAttachment => "attachment epoch did not advance",
            Self::AddressRequired => "a current address proof is required",
            Self::AddressMismatch => "address reference does not match the current proof",
            Self::AddressInvalid => "address proof does not name a usable IPv4 for its mode",
            Self::AddressNotApplicable => "address reference is not applicable to this lane",
            Self::StaleAddressProof => "address proof is not current for this attachment",
            Self::RelayRequired => "a current core relay grant is required",
        }
    }
}

impl fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for AdmissionError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Attachment {
    epoch: AttachEpoch,
    valid_until: MonoTime,
}

/// Post-channel authorization state for one established session.
///
/// It never authenticates, reads a clock, allocates a socket or persists.
#[derive(Debug)]
pub struct AdmissionGuard {
    channel: VerifiedChannel,
    status: AdmissionStatus,
    attachment: Option<Attachment>,
    address: Option<AddressProof>,
    relay: Option<RelayGrant>,
}

impl AdmissionGuard {
    /// Start a live guard. No time is captured or guessed here.
    #[must_use]
    pub const fn new(channel: VerifiedChannel) -> Self {
        Self {
            channel,
            status: AdmissionStatus::Live,
            attachment: None,
            address: None,
            relay: None,
        }
    }

    /// Authenticated class.
    #[must_use]
    pub const fn class(&self) -> Class {
        self.channel.class
    }

    /// Current authorization epoch.
    #[must_use]
    pub const fn auth_epoch(&self) -> AuthEpoch {
        self.channel.auth_epoch
    }

    /// Granted capability bits.
    #[must_use]
    pub const fn granted(&self) -> CapabilitySet {
        self.channel.granted
    }

    /// Authorization expiry.
    #[must_use]
    pub const fn expires_at(&self) -> MonoTime {
        self.channel.expires_at
    }

    /// Terminal status. Expiry is time-dependent and is not folded in here;
    /// call [`Self::recheck`] or a state method with `now`.
    #[must_use]
    pub const fn status(&self) -> AdmissionStatus {
        self.status
    }

    /// Clean attachment state at `now`.
    #[must_use]
    pub fn attachment_state(&self, now: MonoTime) -> State<AttachmentView> {
        let Some(attachment) = self.attachment else {
            return State::None;
        };
        if self.current_attachment(now).is_some() {
            State::Current(AttachmentView {
                epoch: attachment.epoch,
                expires_at: attachment.valid_until,
            })
        } else {
            State::Stale
        }
    }

    /// Clean address state at `now`.
    #[must_use]
    pub fn address_state(&self, now: MonoTime) -> State<AddressView> {
        let Some(proof) = self.address else {
            return State::None;
        };
        if self.current_proof(now).is_some() {
            State::Current(AddressView {
                mode: proof.mode,
                address_ref: proof.address_ref,
                address: proof.address,
                epoch: proof.epoch,
                expires_at: proof.valid_until,
            })
        } else {
            State::Stale
        }
    }

    /// Exact IPv4 the current proof covers, or `None` when there is no current
    /// address at `now`. A dataplane source check uses this value; it must not
    /// derive an address from [`AddressRef`].
    #[must_use]
    pub fn address_source(&self, now: MonoTime) -> Option<[u8; 4]> {
        self.current_proof(now).map(|proof| proof.address)
    }

    /// Whether a core relay grant is current at `now`.
    #[must_use]
    pub fn has_current_relay(&self, now: MonoTime) -> bool {
        self.current_relay(now).is_some()
    }

    /// Decide one `STREAM_OPEN` enqueue. This is a one-shot permission, not a
    /// durable flag; [`Self::recheck`] is required before dispatch.
    pub fn admit_open(&self, request: &StreamRequest, now: MonoTime) -> Result<(), AdmissionError> {
        self.check(request, now)
    }

    /// Repeat the full policy before handler or data dispatch. Callers must not
    /// cache an earlier success.
    pub fn recheck(&self, request: &StreamRequest, now: MonoTime) -> Result<(), AdmissionError> {
        self.check(request, now)
    }

    /// Commit an attachment ACK. It must name the current auth epoch, be
    /// unexpired, and advance the attach epoch. A new attachment invalidates
    /// earlier address evidence. After revoke/fence this refuses the late commit.
    pub fn install_attachment(
        &mut self,
        receipt: AttachmentReceipt,
        now: MonoTime,
    ) -> Result<(), AdmissionError> {
        self.ensure_live(now)?;
        if !self.channel.class.is_edge() {
            return Err(AdmissionError::NotAttachable);
        }
        if !CapabilitySet::ATTACH.is_subset_of(self.channel.granted) {
            return Err(AdmissionError::CapabilityDenied);
        }
        if receipt.auth_epoch != self.channel.auth_epoch {
            return Err(AdmissionError::EpochChanged);
        }
        if now >= receipt.valid_until {
            return Err(AdmissionError::Expired);
        }
        if let Some(current) = self.attachment
            && receipt.attach_epoch <= current.epoch
        {
            return Err(AdmissionError::StaleAttachment);
        }
        self.attachment = Some(Attachment {
            epoch: receipt.attach_epoch,
            valid_until: receipt.valid_until,
        });
        Ok(())
    }

    /// Install a current static permit or dynamic lease. Both modes run the same
    /// class, liveness, attachment, auth/attach epoch and expiry checks; an
    /// address never creates an attachment. The proof must name the current
    /// attachment exactly, and its `address` must be one its `mode` may
    /// authorize, so an unspecified, loopback, multicast/reserved or (for a
    /// lease) link-local IPv4 is refused instead of installed. Within one
    /// attachment an identical reinstall is idempotent, but a non-advancing
    /// proof epoch is refused — and because the whole proof is compared, a
    /// proof that keeps the same reference and epoch while naming a different
    /// IPv4 is a stale replacement rather than the same authorization.
    pub fn install_address(
        &mut self,
        proof: AddressProof,
        now: MonoTime,
    ) -> Result<(), AdmissionError> {
        self.ensure_live(now)?;
        if !self.channel.class.is_edge() {
            return Err(AdmissionError::NotAttachable);
        }
        let attachment = self
            .current_attachment(now)
            .ok_or(AdmissionError::AttachmentRequired)?;
        if proof.auth_epoch != self.channel.auth_epoch {
            return Err(AdmissionError::EpochChanged);
        }
        if proof.attach_epoch != attachment.epoch {
            return Err(AdmissionError::StaleAddressProof);
        }
        if now >= proof.valid_until {
            return Err(AdmissionError::Expired);
        }
        if !proof.mode.permits(proof.address) {
            return Err(AdmissionError::AddressInvalid);
        }
        if let Some(current) = self.address
            && current.auth_epoch == proof.auth_epoch
            && current.attach_epoch == proof.attach_epoch
        {
            if current == proof {
                return Ok(());
            }
            // Numeric `epoch` is `permit_seq` for static proofs and
            // `lease_epoch` for dynamic proofs: the two sequences are issued by
            // independent ledgers, so comparing them across modes is invalid.
            // Within the same mode epochs must strictly advance; a mode change
            // is accepted only after `mode` differs (and all binding/expiry
            // checks above still hold). Same-mode stale proofs stay refused.
            if current.mode == proof.mode && proof.epoch <= current.epoch {
                return Err(AdmissionError::StaleAddressProof);
            }
        }
        self.address = Some(proof);
        Ok(())
    }

    /// Install a separate core business-relay grant. Only a core may do this;
    /// it is independent of edge attachment and address state.
    pub fn install_relay(
        &mut self,
        grant: RelayGrant,
        now: MonoTime,
    ) -> Result<(), AdmissionError> {
        self.ensure_live(now)?;
        if !matches!(self.channel.class, Class::Core { .. }) {
            return Err(AdmissionError::LaneNotAllowed);
        }
        if !CapabilitySet::RELAY.is_subset_of(self.channel.granted) {
            return Err(AdmissionError::CapabilityDenied);
        }
        if grant.auth_epoch != self.channel.auth_epoch {
            return Err(AdmissionError::EpochChanged);
        }
        if now >= grant.valid_until {
            return Err(AdmissionError::Expired);
        }
        self.relay = Some(grant);
        Ok(())
    }

    /// Terminate because authorization was revoked. Irreversible: a later
    /// revoke/fence keeps the first terminal cause and time.
    pub fn revoke(&mut self, now: MonoTime) {
        self.terminate(AdmissionStatus::Revoked { at: now });
    }

    /// Terminate because a newer identity/epoch decision fenced this instance.
    /// Irreversible exactly like [`Self::revoke`].
    pub fn fence(&mut self, now: MonoTime) {
        self.terminate(AdmissionStatus::Fenced { at: now });
    }

    fn check(&self, request: &StreamRequest, now: MonoTime) -> Result<(), AdmissionError> {
        self.ensure_live(now)?;
        if request.auth_epoch != self.channel.auth_epoch {
            return Err(AdmissionError::EpochChanged);
        }
        let required = self
            .channel
            .class
            .capability_for(request.lane)
            .ok_or(AdmissionError::LaneNotAllowed)?;
        if !request.capability.is_subset_of(self.channel.granted) {
            return Err(AdmissionError::CapabilityDenied);
        }
        if request.capability != required {
            return Err(AdmissionError::CapabilityMismatch);
        }
        match request.lane {
            Lane::Address => {
                self.current_attachment(now)
                    .ok_or(AdmissionError::AttachmentRequired)?;
                if let Some(address_ref) = request.address_ref {
                    let address = self
                        .current_proof(now)
                        .ok_or(AdmissionError::AddressRequired)?;
                    if address_ref != address.address_ref {
                        return Err(AdmissionError::AddressMismatch);
                    }
                }
            }
            Lane::Business if self.channel.class.is_edge() => {
                self.current_attachment(now)
                    .ok_or(AdmissionError::AttachmentRequired)?;
                let address = self
                    .current_proof(now)
                    .ok_or(AdmissionError::AddressRequired)?;
                match request.address_ref {
                    Some(address_ref) if address_ref == address.address_ref => {}
                    Some(_) => return Err(AdmissionError::AddressMismatch),
                    None => return Err(AdmissionError::AddressRequired),
                }
            }
            Lane::Business => {
                if request.address_ref.is_some() {
                    return Err(AdmissionError::AddressNotApplicable);
                }
                self.current_relay(now)
                    .ok_or(AdmissionError::RelayRequired)?;
            }
            _ => {
                if request.address_ref.is_some() {
                    return Err(AdmissionError::AddressNotApplicable);
                }
            }
        }
        Ok(())
    }

    fn ensure_live(&self, now: MonoTime) -> Result<(), AdmissionError> {
        match self.status {
            AdmissionStatus::Revoked { .. } => return Err(AdmissionError::Revoked),
            AdmissionStatus::Fenced { .. } => return Err(AdmissionError::Fenced),
            AdmissionStatus::Live => {}
        }
        if now >= self.channel.expires_at {
            return Err(AdmissionError::Expired);
        }
        Ok(())
    }

    fn current_attachment(&self, now: MonoTime) -> Option<&Attachment> {
        if !self.status.is_live() || now >= self.channel.expires_at {
            return None;
        }
        let attachment = self.attachment.as_ref()?;
        (now < attachment.valid_until).then_some(attachment)
    }

    /// The one place "current address" is defined, used by the view, the
    /// source lookup and every lane check. Expiry, epoch, attachment binding
    /// and mode-specific IPv4 validity are re-evaluated on every call, so an
    /// installed proof whose address its own mode cannot authorize is never
    /// reported as current, even if it reached the field some other way.
    fn current_proof(&self, now: MonoTime) -> Option<&AddressProof> {
        let attachment = self.current_attachment(now)?;
        let proof = self.address.as_ref()?;
        if proof.auth_epoch != self.channel.auth_epoch
            || proof.attach_epoch != attachment.epoch
            || now >= proof.valid_until
            || !proof.mode.permits(proof.address)
        {
            return None;
        }
        Some(proof)
    }

    fn current_relay(&self, now: MonoTime) -> Option<&RelayGrant> {
        if !self.status.is_live() || now >= self.channel.expires_at {
            return None;
        }
        let relay = self.relay.as_ref()?;
        if relay.auth_epoch != self.channel.auth_epoch || now >= relay.valid_until {
            return None;
        }
        Some(relay)
    }

    fn terminate(&mut self, next: AdmissionStatus) {
        if self.status.is_live() {
            self.status = next;
        }
    }
}

#[cfg(test)]
mod tests;
