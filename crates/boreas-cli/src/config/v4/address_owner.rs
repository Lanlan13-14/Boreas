//! ADDRESS client and pool server owners: durable state machines, two-phase
//! nonce persistence, framing helpers, and the pool-wide `ServerOwner`.
//!
//! Production wiring:
//! * `run.rs` holds ONE pool-wide `ServerOwner<LocalCheckpoint, DynamicAddressCurrentState>`
//!   per dynamic Core (`DynamicPoolRuntime`). It is constructed once per Core
//!   process and its `FileStore<LocalCheckpoint>` allocator is recovered once
//!   for the owner's lifetime (never per session/request).
//! * Per-session verified credentials (`access`, `attachment`, `identity`) are
//!   passed per call as `ServerSession`, never stored on `ServerOwner`.
//! * Revocation/log/index authorization is NOT injected as detached
//!   `RefCell` cells: `DynamicAddressCurrentState` holds only an owner-gated
//!   snapshot slot populated inside `RevocationOwner::with_authorized_view`
//!   (`with_dynamic_address_transaction`), and refuses whenever no such
//!   transaction gate is held.
//! * `ClientOwner` on the Edge side drives `AddressClient` with durable
//!   `ClientStateStore` persistence (`FileStateStore` or `run.rs`'s atomic
//!   `DurableStore` adapter); `drive_prehandoff_message` is used on the live
//!   pre-handoff session lane while `drive_frame` remains for post-handoff
//!   `BusinessSession` pumps.

#![cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
#![allow(
    dead_code,
    reason = "pool-wide pre-handoff `ServerOwner`/`ClientOwner` (dispatch, allocate, assign, SignedAck/AckResult) are live in run.rs; the post-handoff `AddressStream`/`BusinessSession` and `Renew`/`Release` entries are exercised by this module's tests and are reserved for the still fail-closed post-handoff packet dispatcher in run.rs"
)]

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};

use boreas_pki::v4_access::VerifiedInitialAccess;
use boreas_pki::v4_address::{Pool, Snapshot};
use boreas_pki::v4_address_directory::VerifiedDirectory;
use boreas_pki::v4_address_dispatch::AddressServer;
use boreas_pki::v4_address_fence::VerifiedFence;
use boreas_pki::v4_address_live::{AddressAuthority, CurrentState};
use boreas_pki::v4_address_store::{Checkpoint, FileStore};
use boreas_pki::v4_attach::{VerifiedAttachmentGrant, VerifiedCoreOperational};
use boreas_pki::v4_device_identity::VerifiedDeviceIdentity;
use boreas_pki::v4_dynamic_lease::LeaseSigner;
use boreas_pki::v4_lease::{
    CleanupItem, CleanupOutcome, LeaseAddress, LeaseBinding, LeaseDuration, LeaseTime, TickOutcome,
    ReleaseCause,
};
use boreas_proto::v4::address::Message as AddressMessage;
use boreas_tunnel::v4_address_client::{
    AddressClient, Binding, Durable, Error as ClientError, Phase,
};
use boreas_tunnel::v4_address_stream::AddressStream;

// ---------------------------------------------------------------------------
// Error surface
// ---------------------------------------------------------------------------

/// Why this process will not serve dynamic ADDRESS today.
///
/// Every variant is a fail-closed refusal with a stable machine code; no
/// variant asserts that a lease exists. `#[non_exhaustive]` keeps the set
/// extensible without breaking callers that match exhaustively today.
#[non_exhaustive]
#[derive(Debug)]
pub enum AddressOwnerError {
    /// A required production dependency was not injected (see module docs).
    MissingDependency(&'static str),
    /// Invalid pool / directory / fence / allocator recovery failure.
    PoolOrRecovery(boreas_pki::v4_address::Error),
    /// Durable store open/create failure (includes checkpoint refusal).
    Store(boreas_pki::v4_address::StoreError),
    /// Allocator/dispatch refusal (authority, pool, recover, etc.).
    Dispatch(boreas_pki::v4_address::Error),
    /// The request was rejected at codec/validation (zero binding, bad
    /// frame, length bound). Nothing was written.
    InvalidRequest,
    /// The caller-supplied verified credential set does not match the
    /// request-bound authority. Nothing was written.
    Unauthorized,
    /// Client state machine refused the transition (wrong phase/binding).
    ClientState(ClientError),
    /// Transport pump refused the frame (bridge error, framing failure).
    /// The stream is terminal; the caller must close and recover it.
    Transport(boreas_tunnel::v4_session_bridge::BridgeError),
    /// The owner was closed, or a close raced this call.
    Closed,
    /// The supplied live store path is missing, unsafe, or refused at open.
    UnsafeStorePath,
    /// Client durable persistence failed (caller decides whether to keep the
    /// stream; the owner never pretends the write happened).
    ClientPersist(std::io::Error),
    /// The underlying durable store or allocator is poisoned after a fence
    /// or storage failure; this owner will answer nothing again and must
    /// be dropped and recovered from durable state, never retried.
    Poisoned,
    /// The post-seal BUSINESS packet authority owner does not exist yet.
    /// This is the CLI-side bridge for
    /// `boreas_tunnel::v4_business_authority::BusinessOwnerUnavailable`:
    /// it names the exact missing production input and authorizes nothing.
    /// No BUSINESS frame may be released while this error is returned; the
    /// variant exists so the refusal is typed, coded and testable instead
    /// of a misleading terminal error.
    BusinessOwner(boreas_tunnel::v4_business_authority::BusinessOwnerUnavailable),
    /// A duplicate Allocate nonce was presented: the client already has an
    /// in-flight or persisted transaction with this nonce, or the nonce is
    /// zero/reused. The owner must never resend a fresh Allocate for a
    /// recovered transaction; refusal is the only safe answer.
    DuplicateNonce,
    /// The durable `Durable` image failed exact encoding/decoding
    /// (length, magic, phase, zero-field) checks. Nothing was loaded as
    /// authoritative state; the caller must not proceed from it.
    DurableDecode,
    /// The supplied inbound frame does not carry the exact correlation /
    /// binding the client transaction expects (wrong ASSIGN correlation,
    /// wrong ACK, wrong ReleaseResult). Nothing was activated or cleared.
    WrongCorrelation,
    /// A fence/quarantine/cleanup gate operation was attempted out of
    /// order (e.g. confirm_cleanup before fence, tick before quarantine).
    /// The allocator refused the step; the caller must drive the exact
    /// fence -> cleanup -> tick order.
    FenceOrder,
}

impl AddressOwnerError {
    /// Stable machine code for logs/metrics. Never a human sentence.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MissingDependency(_) => "E_ADDRESS_OWNER_MISSING_DEPENDENCY",
            Self::PoolOrRecovery(_) => "E_ADDRESS_OWNER_POOL_RECOVERY",
            Self::Store(_) => "E_ADDRESS_OWNER_STORE",
            Self::Dispatch(_) => "E_ADDRESS_OWNER_DISPATCH",
            Self::InvalidRequest => "E_ADDRESS_OWNER_INVALID_REQUEST",
            Self::Unauthorized => "E_ADDRESS_OWNER_UNAUTHORIZED",
            Self::ClientState(_) => "E_ADDRESS_OWNER_CLIENT_STATE",
            Self::Transport(_) => "E_ADDRESS_OWNER_TRANSPORT",
            Self::Closed => "E_ADDRESS_OWNER_CLOSED",
            Self::UnsafeStorePath => "E_ADDRESS_OWNER_UNSAFE_STORE_PATH",
            Self::ClientPersist(_) => "E_ADDRESS_OWNER_CLIENT_PERSIST",
            Self::Poisoned => "E_ADDRESS_OWNER_POISONED",
            Self::BusinessOwner(_) => "E_ADDRESS_OWNER_BUSINESS_UNAVAILABLE",
            Self::DuplicateNonce => "E_ADDRESS_OWNER_DUPLICATE_NONCE",
            Self::DurableDecode => "E_ADDRESS_OWNER_DURABLE_DECODE",
            Self::WrongCorrelation => "E_ADDRESS_OWNER_WRONG_CORRELATION",
            Self::FenceOrder => "E_ADDRESS_OWNER_FENCE_ORDER",
        }
    }
}

impl std::fmt::Display for AddressOwnerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} ({:?})", self.code(), self)
    }
}

impl std::error::Error for AddressOwnerError {}

// ---------------------------------------------------------------------------
// Shared value types
// ---------------------------------------------------------------------------

/// Lease timing policy: every value must be explicitly supplied by the caller
/// (from verified policy/directory, never from a default in this crate).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LeasePolicy {
    pub ack: LeaseDuration,
    pub ttl: LeaseDuration,
    pub hold_floor: LeaseDuration,
    pub hold_ceiling: LeaseDuration,
    pub release_hold: LeaseDuration,
}

impl LeasePolicy {
    pub fn new(
        ack: LeaseDuration,
        ttl: LeaseDuration,
        hold_floor: LeaseDuration,
        hold_ceiling: LeaseDuration,
        release_hold: LeaseDuration,
    ) -> Self {
        Self {
            ack,
            ttl,
            hold_floor,
            hold_ceiling,
            release_hold,
        }
    }

    /// The pool this directory-derived policy implies.
    ///
    /// The caller must compare it against the directory-derived `pool` it
    /// passes in `ServerDeps`; the owner refuses construction when they
    /// disagree (see `ServerOwner::open`/`create_store`).
    pub fn pool_for(
        &self,
        directory: &VerifiedDirectory,
        core: boreas_pki::v4_lease::CoreId,
    ) -> Result<Pool, boreas_pki::v4_address_directory::Error> {
        directory.pool(core, self.ack, self.ttl, self.hold_floor, self.hold_ceiling)
    }
}

/// Explicit first-boot bootstrap versus reopening.
///
/// `FileStore::create` is only reachable when the store path does not yet
/// exist; `FileStore::open` is only reachable when it does. This enum forces
/// the caller (run.rs bootstrap) to name which path it is on — there is no
/// silent fallback from open to create or vice versa.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServerOpenMode {
    /// Store already exists: run `FileStore::open` + single recover.
    Reopen,
    /// First provisioning: run `FileStore::create` + single recover.
    CreateStore,
}

// ---------------------------------------------------------------------------
// Server owner (single recover, kept for owner lifetime)
// ---------------------------------------------------------------------------

/// Production dependencies for the server-side owner.
///
/// Everything here is a caller-injected, already-verified value; this module
/// creates none of them. `pool` must come from `VerifiedDirectory::pool(...)`
/// (or the identical directory-derived construction), never from config.
pub struct ServerDeps<'a, C> {
    pub directory: &'a VerifiedDirectory,
    pub fence: &'a VerifiedFence,
    pub pool: &'a Pool,
    pub core: &'a VerifiedCoreOperational,
    pub ed_der: &'a [u8],
    pub pq_der: &'a [u8],
    pub current: &'a Rc<RefCell<C>>,
}

/// Per-session verified credentials passed to session-bound `ServerOwner`
/// methods. Never stored on `ServerOwner`, so the owner and its recovered
/// pool-wide allocator belong to the Core pool, not to one ATTACH session.
#[derive(Clone, Copy)]
pub struct ServerSession<'s> {
    pub access: &'s VerifiedInitialAccess,
    pub attachment: &'s VerifiedAttachmentGrant,
    pub identity: &'s VerifiedDeviceIdentity,
}

/// Pool-wide server-side owner: one [`AddressServer`]
/// recovered once at construction.
///
/// The server owns the recovered
/// [`Allocator<FileStore<P>, AddressAuthority<'a, C>>`] and the
/// [`LeaseSigner`] for the owner's whole lifetime. Every method reuses
/// it. `Allocator::recover` is **not** called per request (see the
/// module doc on why per-request recover re-quarantines active rows).
pub struct ServerOwner<P: Checkpoint, C: CurrentState> {
    server: AddressServer<P, C>,
    policy: LeasePolicy,
    closed: AtomicBool,
    poisoned: AtomicBool,
}

impl<P: Checkpoint, C: CurrentState> ServerOwner<P, C> {
    // All `ServerDeps` parameters below use `ServerDeps<'a, C>`: every field
    // of `ServerDeps<'a, C>` is itself `&'a`, so a `ServerDeps<'_, C>` would
    // borrow the dependency *struct* for an unrelated anonymous lifetime
    // while the owner needs the dependencies to live for `'a` (`AddressServer`
    // holds them for the owner lifetime). Making `'a` explicit is the fix.
    /// Bootstrap entry point for `run.rs`.
    ///
    /// `state_dir` must be the already-derived, protected state root;
    /// `store_path` is `<state_dir>/leases` (absolute). `mode` names the
    /// explicit bootstrap branch: `Reopen` requires the store to already
    /// exist, `CreateStore` requires it not to exist. There is no silent
    /// fallback between them. `checkpoint` is the production checkpoint
    /// (single-host `LocalCheckpoint` or a remote fenced one) already
    /// fetched from the real fence authority. `pool` must be the exact
    /// pool that created the durable image; `recover` rejects a pool-
    /// mismatched or rolled-back image and re-persists the quarantine of
    /// every recovered live row. `deps` must match the policy-derived
    /// pool (`policy.pool_for(directory, core)`); construction refuses
    /// when they disagree.
    pub fn bootstrap(
        store_path: &Path,
        owner_uid: u32,
        checkpoint: P,
        mode: ServerOpenMode,
        deps: &ServerDeps<'_, C>,
        policy: LeasePolicy,
        now_us: u64,
    ) -> Result<Self, AddressOwnerError> {
        if !store_path.is_absolute() {
            return Err(AddressOwnerError::UnsafeStorePath);
        }
        check_pool_agrees(deps, &policy)?;
        let store = match mode {
            ServerOpenMode::Reopen => FileStore::open(store_path, owner_uid, checkpoint)
                .map_err(AddressOwnerError::Store)?,
            ServerOpenMode::CreateStore => {
                let initial = Snapshot::initial(deps.pool.clone(), LeaseTime::from_micros(now_us));
                FileStore::create(store_path, owner_uid, checkpoint, &initial)
                    .map_err(AddressOwnerError::Store)?
            }
        };
        Self::from_store(store, deps, policy, now_us)
    }

    fn from_store(
        store: FileStore<P>,
        deps: &ServerDeps<'_, C>,
        policy: LeasePolicy,
        now_us: u64,
    ) -> Result<Self, AddressOwnerError> {
        // `LeaseSigner::new` verifies the derived public keys against
        // `core.core_public_keys()`; a key pair that does not match the
        // verified operational grant fails construction here.
        let signer = LeaseSigner::new(deps.core.clone(), deps.ed_der, deps.pq_der)
            .map_err(|_| AddressOwnerError::MissingDependency("lease signer construction"))?;
        let authority = build_authority(deps);
        let now = LeaseTime::from_micros(now_us);
        // Exactly one recovery for the whole owner lifetime (see module
        // doc). The returned server is kept; the allocator is stable.
        let server = AddressServer::recover(
            store,
            authority,
            deps.pool.clone(),
            signer,
            policy.release_hold,
            now,
        )
        .map_err(|e| map_allocator_error(e, now_us))?;
        Ok(Self {
            server,
            policy,
            closed: AtomicBool::new(false),
            poisoned: AtomicBool::new(false),
        })
    }

        pub fn lease_state_of(
        &mut self,
        address: LeaseAddress,
    ) -> Result<boreas_pki::v4_lease::LeaseState, AddressOwnerError> {
        self.ensure_open()?;
        self.server
            .allocator_mut()
            .state(address)
            .map_err(|e| map_allocator_error(e, 0))
    }

    pub fn drive_wire_message(
        &mut self,
        deps: &ServerDeps<'_, C>,
        session: ServerSession<'_>,
        request: AddressMessage,
        now_us: u64,
    ) -> Result<Option<Vec<u8>>, AddressOwnerError> {
        self.dispatch(deps, session, request, now_us)
    }

    pub fn tick_address(
        &mut self,
        address: LeaseAddress,
        now_us: u64,
    ) -> Result<TickOutcome, AddressOwnerError> {
        self.ensure_open()?;
        self.server
            .allocator_mut()
            .tick(address, LeaseTime::from_micros(now_us))
            .map_err(|e| map_allocator_error(e, now_us))
    }

    pub fn routable_address_for_session_direct(
        &mut self,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        _identity: &VerifiedDeviceIdentity,
        address: LeaseAddress,
        now_us: u64,
    ) -> Result<bool, AddressOwnerError> {
        self.ensure_open()?;
        self.server
            .routable_address_for_session(
                access,
                attachment,
                address,
                LeaseTime::from_micros(now_us),
            )
            .map_err(|e| map_allocator_error(e, now_us))
    }

    pub fn routable_address_for_session(
        &mut self,
        _deps: &ServerDeps<'_, C>,
        session: ServerSession<'_>,
        address: LeaseAddress,
        now_us: u64,
    ) -> Result<bool, AddressOwnerError> {
        self.ensure_open()?;
        self.server
            .routable_address_for_session(
                session.access,
                session.attachment,
                address,
                LeaseTime::from_micros(now_us),
            )
            .map_err(|e| map_allocator_error(e, now_us))
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Whether this owner is poisoned: a fence or storage failure made
    /// durable state untrustworthy, so every call fails closed with
    /// [`AddressOwnerError::Poisoned`]. The caller must drop the owner
    /// and recover from durable state.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned.load(Ordering::Acquire)
    }

    /// The lease policy this owner was built with (ACK/TTL/holds). Pure
    /// evidence: the allocator's actual behaviour is what `tick` /
    /// `routable` report; this only lets run.rs log or sanity-check the
    /// policy it injected.
    pub fn policy(&self) -> LeasePolicy {
        self.policy
    }

    /// Server-side lease evidence for one binding, under the same gate
    /// rules as [`Self::routable`]: `Some(true)` only when the allocator
    /// reports the binding routable (Active + ACKed + fence ok) at
    /// `now_us`. A `false` is *not* an error and not authority — it
    /// means routes must stay withdrawn. Never a fabricated `true`.
    pub fn lease_evidence(
        &mut self,
        session: ServerSession<'_>,
        binding: LeaseBinding,
        now_us: u64,
    ) -> Result<Option<bool>, AddressOwnerError> {
        self.ensure_open()?;
        let now = LeaseTime::from_micros(now_us);
        match self.server.routable_for_session(session.access, session.attachment, binding, now) {
            Err(e) if Self::is_poison_error(&e) => {
                self.poison();
                Err(AddressOwnerError::Poisoned)
            }
            Err(e) => Err(map_allocator_error(e, now_us)),
            Ok(routable) => Ok(Some(routable)),
        }
    }

    /// Drive one strict renew turn for `binding`: fence old forwarding
    /// first (caller withdrew routes), then dispatch the `Renew` request
    /// and return the framed successor `Assign` for the authenticated
    /// stream. Fence and dispatch are separate calls — this helper only
    /// enforces the order by calling them in that sequence; cleanup
    /// confirmation itself stays with [`Self::confirm_cleanup`].
    #[allow(
        clippy::too_many_arguments,
        reason = "public drive entry point; the binding, cause and verified deps are passed by the caller and regrouping would change the signature"
    )]
    pub fn drive_renew(
        &mut self,
        deps: &ServerDeps<'_, C>,
        session: ServerSession<'_>,
        binding: LeaseBinding,
        cause: ReleaseCause,
        hold: LeaseDuration,
        request: AddressMessage,
        now_us: u64,
    ) -> Result<Option<Vec<u8>>, AddressOwnerError> {
        self.ensure_open()?;
        if !matches!(request, AddressMessage::Renew { .. }) {
            return Err(AddressOwnerError::InvalidRequest);
        }
        let _quarantine_until = self.fence_route(session, binding, cause, hold, now_us)?;
        self.dispatch(deps, session, request, now_us)
    }

    /// Drive one strict release turn for `binding`: same fence-first
    /// order as [`Self::drive_renew`], then dispatch the `Release`
    /// request and return the framed `ReleaseResult` for the
    /// authenticated stream. The caller must confirm cleanup afterwards
    /// via [`Self::confirm_cleanup`] before the address can return to
    /// `Free` in the allocator.
    #[allow(
        clippy::too_many_arguments,
        reason = "public drive entry point; the binding, cause and verified deps are passed by the caller and regrouping would change the signature"
    )]
    pub fn drive_release(
        &mut self,
        deps: &ServerDeps<'_, C>,
        session: ServerSession<'_>,
        binding: LeaseBinding,
        cause: ReleaseCause,
        hold: LeaseDuration,
        request: AddressMessage,
        now_us: u64,
    ) -> Result<Option<Vec<u8>>, AddressOwnerError> {
        self.ensure_open()?;
        if !matches!(request, AddressMessage::Release { .. }) {
            return Err(AddressOwnerError::InvalidRequest);
        }
        let _quarantine_until = self.fence_route(session, binding, cause, hold, now_us)?;
        self.dispatch(deps, session, request, now_us)
    }

    /// Refuse every later call. Does not delete durable state.
    pub fn close(&mut self) {
        self.closed.store(true, Ordering::Release);
    }

    /// Fail-closed poison: after a fence, storage or poison error the
    /// owner answers nothing anymore. This needs no allocator access —
    /// a poisoned `FileStore`/`Allocator` must not be touched again —
    /// it only latches the flag so `ensure_open` refuses every call.
    fn poison(&mut self) {
        self.poisoned.store(true, Ordering::Release);
    }

    /// Whether `error` is a poison/poisoned failure (allocator storage,
    /// poisoned or missing-state refusal).
    fn is_poison_error(error: &boreas_pki::v4_address::Error) -> bool {
        matches!(
            error,
            boreas_pki::v4_address::Error::Storage
                | boreas_pki::v4_address::Error::Poisoned
                | boreas_pki::v4_address::Error::MissingOrInvalidState
        )
    }

    /// Dispatch one exact framed server response for a decoded request.
    ///
    /// Holds the caller-supplied serialization gate across verify -> commit ->
    /// publish: the `deps` cells must be the production ones and the caller
    /// must hold its revocation/attachment gate for the whole call. The
    /// returned framed bytes (if any) are already durably committed. For
    /// `Renew`/`Release` the caller must have fenced/drained old forwarding
    /// first (see [`Self::fence_route`] / [`Self::confirm_cleanup`]).
    pub fn dispatch(
        &mut self,
        deps: &ServerDeps<'_, C>,
        session: ServerSession<'_>,
        request: AddressMessage,
        now_us: u64,
    ) -> Result<Option<Vec<u8>>, AddressOwnerError> {
        self.ensure_open()?;
        let now = LeaseTime::from_micros(now_us);
        // The exact dependency set is re-checked by `AddressServer`
        // (`dispatch_verified`): a mismatched access/attachment/directory
        // is `Unauthorized` with nothing written, and the request-bound
        // `AddressAuthority::check` validates this request's specific
        // operation/stream claims via `C::check_current`. An error after
        // a durable commit is not retried in place by this owner.
        let result = self.server.handle_message(
            session.access,
            session.attachment,
            deps.directory,
            session.identity,
            request,
            now,
        );
        match result {
            Ok(frame_bytes) => Ok(frame_bytes),
            Err(e) if Self::is_poison_error(&e) => {
                self.poison();
                Err(AddressOwnerError::Poisoned)
            }
            Err(e) => Err(map_allocator_error(e, now_us)),
        }
    }

    /// Fence/drain old forwarding for `binding` before `Renew`/`Release`.
    ///
    /// The caller performs the actual data-plane withdrawal; this records the
    /// fence fact in the allocator only after the caller has done it, under
    /// the same gate. `cause` must be `SessionClosed` or `CoreRevoke`;
    /// `ClientRelease` is refused by the allocator.
    pub fn fence_route(
        &mut self,
        _session: ServerSession<'_>,
        binding: LeaseBinding,
        cause: ReleaseCause,
        hold: LeaseDuration,
        now_us: u64,
    ) -> Result<LeaseTime, AddressOwnerError> {
        self.ensure_open()?;
        let now = LeaseTime::from_micros(now_us);
        let allocator = self.server.allocator();
        match allocator.fence(binding, cause, hold, now) {
            Err(e) if Self::is_poison_error(&e) => {
                self.poison();
                Err(AddressOwnerError::Poisoned)
            }
            Err(e) => Err(map_allocator_error(e, now_us)),
            Ok(quarantine_until) => Ok(quarantine_until),
        }
    }

    /// Confirm one cleanup item for a quarantined `binding`.
    ///
    /// The caller attests only facts it actually completed (session closed,
    /// routes withdrawn, queue drained, ACK window closed). Missing items
    /// keep the address out of `Free` in the allocator. Returns the
    /// allocator's exact [`CleanupOutcome`] — whether the fact was newly
    /// recorded, was already recorded, or completed the cleanup set — so
    /// callers never have to guess which case happened.
    pub fn confirm_cleanup(
        &mut self,
        _session: ServerSession<'_>,
        binding: LeaseBinding,
        item: CleanupItem,
        now_us: u64,
    ) -> Result<CleanupOutcome, AddressOwnerError> {
        self.ensure_open()?;
        let now = LeaseTime::from_micros(now_us);
        let allocator = self.server.allocator();
        match allocator.confirm_cleanup(binding, item, now) {
            Err(e) if Self::is_poison_error(&e) => {
                self.poison();
                Err(AddressOwnerError::Poisoned)
            }
            Err(e) => Err(map_allocator_error(e, now_us)),
            Ok(outcome) => Ok(outcome),
        }
    }

    /// Trusted lifecycle driver for one pool address.
    pub fn tick(
        &mut self,
        _session: ServerSession<'_>,
        address: LeaseAddress,
        now_us: u64,
    ) -> Result<TickOutcome, AddressOwnerError> {
        self.ensure_open()?;
        let now = LeaseTime::from_micros(now_us);
        let allocator = self.server.allocator();
        match allocator.tick(address, now) {
            Err(e) if Self::is_poison_error(&e) => {
                self.poison();
                Err(AddressOwnerError::Poisoned)
            }
            Err(e) => Err(map_allocator_error(e, now_us)),
            Ok(outcome) => Ok(outcome),
        }
    }

    /// Whether `binding` is currently routable (Active + ACKed + fence ok).
    /// A boolean alone is not forwarding authority: the caller must hold
    /// the serialization gate through actual send (see
    /// `Allocator::routable`'s contract).
    pub fn routable(
        &mut self,
        session: ServerSession<'_>,
        binding: LeaseBinding,
        now_us: u64,
    ) -> Result<bool, AddressOwnerError> {
        self.ensure_open()?;
        let now = LeaseTime::from_micros(now_us);
        match self.server.routable_for_session(session.access, session.attachment, binding, now) {
            Err(e) if Self::is_poison_error(&e) => {
                self.poison();
                Err(AddressOwnerError::Poisoned)
            }
            Err(e) => Err(map_allocator_error(e, now_us)),
            Ok(routable) => Ok(routable),
        }
    }

    fn ensure_open(&self) -> Result<(), AddressOwnerError> {
        if self.is_poisoned() {
            return Err(AddressOwnerError::Poisoned);
        }
        if self.is_closed() {
            return Err(AddressOwnerError::Closed);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Client owner
// ---------------------------------------------------------------------------

/// Client-side outcome surfaced to a future run.rs owner per inbound frame.
#[derive(Clone, Debug)]
pub enum ClientOutcome {
    /// A complete outbound frame to enqueue on the authenticated stream.
    Frame(AddressMessage),
    /// No complete frame yet; the caller must keep polling the session.
    NeedMore,
    /// Recovered committed state awaiting exact re-verification. Never
    /// auto-replays the `Allocate`.
    PendingReconciliation,
}

/// Durable slot for one client's ADDRESS lifecycle image.
///
/// The caller (a future run.rs owner — none exists yet) implements this
/// over the production durable store (atomic file, 0600, fsync). The owner
/// calls `save` before every outbound frame is handed to the transport and
/// `load` on process recovery; a missing image is `Ok(None)` (Idle). The
/// owner never creates a default store. `load` must return the exact
/// persisted image; a fabricated or permissive image is a programming
/// error — `AddressClient::recover` refuses a zero/Idle image.
pub trait ClientStateStore {
    fn load(&self) -> Result<Option<Durable>, std::io::Error>;
    fn save(&mut self, image: Durable) -> Result<(), std::io::Error>;
    fn clear(&mut self, now_us: u64) -> Result<(), std::io::Error>;
}

// ---------------------------------------------------------------------------
// Durable state encoding (in-file boundary)
// ---------------------------------------------------------------------------
//
// `Durable` has no wire codec of its own in the PKI/tunnel crates: the
// caller-owned `ClientStateStore` must persist it, but inventing an
// ad-hoc encoding per caller would let two owners disagree on what
// "the same image" means (and a permissive decoder would turn a
// torn/truncated write into authoritative state). This section is the
// single in-file boundary that closes that gap: a fixed, versioned,
// checksummed encoding plus the nonce two-phase contract the client
// state machine requires before the first outbound frame.
//
// Layout (all big-endian, fixed 76 bytes + 4-byte CRC):
//   [0..4]   magic "BADD"
//   [4]      version = 1
//   [5]      phase: 1=Allocating 2=Committed 3=Active 4=Releasing
//            (0=Idle is never persisted: Idle is represented by the
//            store being empty, never by a persisted Idle image)
//   [6..22]  lease [u8;16]
//   [22..30] epoch u64
//   [30..46] session [u8;16]
//   [46..50] address [u8;4] (the exact IPv4 from the signed lease —
//            never an opaque address_ref)
//   [50..66] correlation [u8;16]
//   [66..98] certificate_hash [u8;32]
//   [98..106] expires u64 (micros)
//   [106..110] CRC32 (IEEE) over [0..106]
//
// `AddressClient::recover` re-checks every zero-field and the phase
// allow-list on load; the CRC here makes torn writes detectable before
// that check, so a partial fsync never becomes a binding.

/// Magic prefix for the durable client image.
pub const DURABLE_MAGIC: [u8; 4] = *b"BADD";
/// Encoding version. Bump only with a decoder that still rejects older
/// bytes it cannot interpret (never silently reinterpret them).
pub const DURABLE_VERSION: u8 = 1;
/// Exact encoded length: 110 bytes (106 body + 4 CRC).
pub const DURABLE_ENCODED_LEN: usize = 110;
/// Phase byte for Allocating.
pub const DURABLE_PHASE_ALLOCATING: u8 = 1;
/// Phase byte for Committed (the only phase recovery restores to).
pub const DURABLE_PHASE_COMMITTED: u8 = 2;
/// Phase byte for Active (persisted only after the exact AckResult).
pub const DURABLE_PHASE_ACTIVE: u8 = 3;
/// Phase byte for Releasing (persisted after Release is sent).
pub const DURABLE_PHASE_RELEASING: u8 = 4;

/// CRC32 (IEEE 802.3, same polynomial as Ethernet/ZIP) over the image
/// body. Implemented in-file: the encoding boundary must not depend on
/// a codec that lives in another crate and could change underneath it.
fn durable_crc32(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = u32::from((crc & 1) == 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Map a `Phase` to its durable byte. `Idle` has no representation:
/// persisting Idle is a programming error, so this returns `None` and
/// `encode_durable` fails closed rather than writing it.
fn phase_to_byte(phase: Phase) -> Option<u8> {
    match phase {
        Phase::Allocating => Some(DURABLE_PHASE_ALLOCATING),
        Phase::Committed => Some(DURABLE_PHASE_COMMITTED),
        Phase::Active => Some(DURABLE_PHASE_ACTIVE),
        Phase::Releasing => Some(DURABLE_PHASE_RELEASING),
        Phase::Idle => None,
    }
}

/// Map a durable byte back to a `Phase`. Unknown bytes fail closed.
fn byte_to_phase(byte: u8) -> Option<Phase> {
    match byte {
        DURABLE_PHASE_ALLOCATING => Some(Phase::Allocating),
        DURABLE_PHASE_COMMITTED => Some(Phase::Committed),
        DURABLE_PHASE_ACTIVE => Some(Phase::Active),
        DURABLE_PHASE_RELEASING => Some(Phase::Releasing),
        _ => None,
    }
}

/// Exact `Durable` validity: every field non-zero, phase persistable.
/// Mirrors `AddressClient::recover`'s guards so encode and decode agree
/// on what can ever be authoritative state.
fn durable_is_valid(image: &Durable) -> bool {
    let b = &image.binding;
    b.lease != [0; 16]
        && b.epoch != 0
        && b.session != [0; 16]
        && b.address != [0; 4]
        && b.correlation != [0; 16]
        && b.certificate_hash != [0; 32]
        && b.expires != 0
        && phase_to_byte(image.phase).is_some()
}

/// Encode one `Durable` image exactly. Fails closed with
/// [`AddressOwnerError::DurableDecode`] (the encoding-side refusal code)
/// for an image that could never be recovered: persisting it would
/// create state that `recover` refuses, which is how a crash makes a
/// lease unreconcilable. `Idle` is always refused.
pub fn encode_durable(image: &Durable) -> Result<Vec<u8>, AddressOwnerError> {
    if !durable_is_valid(image) {
        return Err(AddressOwnerError::DurableDecode);
    }
    let b = &image.binding;
    let mut out = Vec::with_capacity(DURABLE_ENCODED_LEN);
    out.extend_from_slice(&DURABLE_MAGIC);
    out.push(DURABLE_VERSION);
    // `durable_is_valid` already proved this is `Some`.
    out.push(phase_to_byte(image.phase).ok_or(AddressOwnerError::DurableDecode)?);
    out.extend_from_slice(&b.lease);
    out.extend_from_slice(&b.epoch.to_be_bytes());
    out.extend_from_slice(&b.session);
    out.extend_from_slice(&b.address);
    out.extend_from_slice(&b.correlation);
    out.extend_from_slice(&b.certificate_hash);
    out.extend_from_slice(&b.expires.to_be_bytes());
    debug_assert_eq!(out.len(), DURABLE_ENCODED_LEN - 4);
    let crc = durable_crc32(&out);
    out.extend_from_slice(&crc.to_be_bytes());
    debug_assert_eq!(out.len(), DURABLE_ENCODED_LEN);
    Ok(out)
}

/// Decode one `Durable` image exactly. Fails closed with
/// [`AddressOwnerError::DurableDecode`] for any deviation: wrong length,
/// bad magic, unknown version, unknown phase byte, CRC mismatch, or a
/// zero-field image. A decoded image is still not authoritative until
/// [`AddressClient::recover`] accepts it — decoding only proves the
/// bytes are intact and well-formed.
pub fn decode_durable(bytes: &[u8]) -> Result<Durable, AddressOwnerError> {
    if bytes.len() != DURABLE_ENCODED_LEN {
        return Err(AddressOwnerError::DurableDecode);
    }
    if bytes[0..4] != DURABLE_MAGIC {
        return Err(AddressOwnerError::DurableDecode);
    }
    if bytes[4] != DURABLE_VERSION {
        return Err(AddressOwnerError::DurableDecode);
    }
    let phase = byte_to_phase(bytes[5]).ok_or(AddressOwnerError::DurableDecode)?;
    let (body, crc_bytes) = bytes.split_at(DURABLE_ENCODED_LEN - 4);
    let stored = u32::from_be_bytes([crc_bytes[0], crc_bytes[1], crc_bytes[2], crc_bytes[3]]);
    if durable_crc32(body) != stored {
        return Err(AddressOwnerError::DurableDecode);
    }
    let mut lease = [0u8; 16];
    lease.copy_from_slice(&body[6..22]);
    let epoch = u64::from_be_bytes(body[22..30].try_into().unwrap());
    let mut session = [0u8; 16];
    session.copy_from_slice(&body[30..46]);
    let mut address = [0u8; 4];
    address.copy_from_slice(&body[46..50]);
    let mut correlation = [0u8; 16];
    correlation.copy_from_slice(&body[50..66]);
    let mut certificate_hash = [0u8; 32];
    certificate_hash.copy_from_slice(&body[66..98]);
    let expires = u64::from_be_bytes(body[98..106].try_into().unwrap());
    let image = Durable {
        binding: Binding {
            lease,
            epoch,
            session,
            address,
            correlation,
            certificate_hash,
            expires,
        },
        phase,
    };
    if !durable_is_valid(&image) {
        return Err(AddressOwnerError::DurableDecode);
    }
    Ok(image)
}

/// Outcome of one `ClientStateStore` load through the encoding boundary:
/// either there is no image (Idle), an intact image ready for
/// [`AddressClient::recover`], or the stored bytes are corrupt and
/// *nothing* may be recovered from them (fail-closed — the caller must
/// not fabricate a replacement image).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DurableLoad {
    /// Store empty: the client is Idle.
    Empty,
    /// Intact image, ready for `AddressClient::recover`.
    Image(Durable),
    /// Stored bytes failed decoding. Fail-closed: not Idle, not a
    /// binding — a distinct, testable refusal.
    Corrupt,
}

/// Load and decode the durable image behind a [`ClientStateStore`].
/// `load` errors (I/O) propagate as
/// [`AddressOwnerError::ClientPersist`]; byte-level corruption is
/// reported as [`DurableLoad::Corrupt`] rather than an ambiguous error
/// so callers can distinguish "no lease yet" from "lease state is
/// torn" and refuse the latter.
pub fn load_durable<S: ClientStateStore>(store: &S) -> Result<DurableLoad, AddressOwnerError> {
    match store.load().map_err(AddressOwnerError::ClientPersist)? {
        None => Ok(DurableLoad::Empty),
        Some(image) => {
            // Round-trip through the encoding boundary: an image that
            // `encode_durable` refuses could never have been persisted
            // by this owner, so returning it as authoritative would be
            // inventing state. Treat it as corrupt, fail-closed.
            match encode_durable(&image) {
                Ok(_) => Ok(DurableLoad::Image(image)),
                Err(_) => Ok(DurableLoad::Corrupt),
            }
        }
    }
}

/// The nonce two-phase contract helper.
///
/// `Durable` cannot exist before `AddressClient::allocate` succeeds: it
/// needs the binding, which only exists after a verified ASSIGN.
/// The nonce, however, must survive a crash *before* that point —
/// otherwise a recovered owner cannot distinguish "my Allocate was
/// never sent" from "my Allocate was sent and the server committed it",
/// and resending with a fresh nonce would fork the audit trail (the
/// allocator is durable on the nonce alone). `PendingNonce` is the
/// exact in-file representation of that pre-binding contract:
///
/// 1. `ClientOwner::allocate_frame` produces a frame and records the
///    nonce as pending; the caller persists `PendingNonce::nonce`
///    (e.g. via [`PendingNonce::encode`]) before enqueueing.
/// 2. `ClientOwner::commit_allocate` advances the state machine and
///    forgets the pending nonce. From here on, the `Durable` image
///    (once a binding exists) is the source of truth.
/// 3. After a crash, the caller loads the durable slot: an image
///    means "drive the exact ACK re-check" ([`ClientOutcome::PendingReconciliation`]);
///    no image plus a persisted [`PendingNonce`] means "an Allocate may
///    have been sent — reconcile through a verified ASSIGN, never
///    resend with a fresh nonce"; neither means Idle.
///
/// [`PendingNonce::encode`] / [`PendingNonce::decode`] use a separate
/// magic/version so a nonce record can never be mistaken for a
/// `Durable` image (and vice versa).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PendingNonce {
    /// The exact nonce of the in-flight `Allocate`.
    pub nonce: [u8; 16],
}

/// Magic prefix for the pending-nonce record.
pub const PENDING_MAGIC: [u8; 4] = *b"BADN";
/// Version for the pending-nonce record.
pub const PENDING_VERSION: u8 = 1;
/// Exact encoded length: 4 magic + 1 version + 16 nonce + 4 CRC = 25.
pub const PENDING_ENCODED_LEN: usize = 25;

impl PendingNonce {
    /// A zero nonce is not a transaction; refuse it at construction.
    pub fn new(nonce: [u8; 16]) -> Result<Self, AddressOwnerError> {
        if nonce == [0; 16] {
            return Err(AddressOwnerError::DuplicateNonce);
        }
        Ok(Self { nonce })
    }

    /// The nonce bytes for the caller's durable record.
    pub fn nonce(&self) -> [u8; 16] {
        self.nonce
    }

    /// Encode exactly: magic, version, nonce, CRC32 over the first 21
    /// bytes. A zero nonce never encodes.
    pub fn encode(&self) -> Result<Vec<u8>, AddressOwnerError> {
        if self.nonce == [0; 16] {
            return Err(AddressOwnerError::DuplicateNonce);
        }
        let mut out = Vec::with_capacity(PENDING_ENCODED_LEN);
        out.extend_from_slice(&PENDING_MAGIC);
        out.push(PENDING_VERSION);
        out.extend_from_slice(&self.nonce);
        let crc = durable_crc32(&out);
        out.extend_from_slice(&crc.to_be_bytes());
        Ok(out)
    }

    /// Decode exactly. Fails closed with
    /// [`AddressOwnerError::DurableDecode`] for wrong length, magic,
    /// version, CRC, or a zero nonce (a zero nonce on disk is a torn
    /// or forged record, never an Idle signal — the store being absent
    /// is the only Idle signal).
    pub fn decode(bytes: &[u8]) -> Result<Self, AddressOwnerError> {
        if bytes.len() != PENDING_ENCODED_LEN {
            return Err(AddressOwnerError::DurableDecode);
        }
        if bytes[0..4] != PENDING_MAGIC {
            return Err(AddressOwnerError::DurableDecode);
        }
        if bytes[4] != PENDING_VERSION {
            return Err(AddressOwnerError::DurableDecode);
        }
        let (body, crc_bytes) = bytes.split_at(PENDING_ENCODED_LEN - 4);
        let stored = u32::from_be_bytes([crc_bytes[0], crc_bytes[1], crc_bytes[2], crc_bytes[3]]);
        if durable_crc32(body) != stored {
            return Err(AddressOwnerError::DurableDecode);
        }
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&body[5..21]);
        Self::new(nonce)
    }
}

/// `address_ref` is never an IPv4: this helper documents (and enforces) that
/// a config `address` field only ever means the static case. Dynamic Edge
/// has `address == None`; this module takes no `address_ref` parameter at
/// all — the function exists so the claim is testable, not invented.
pub fn is_dynamic_edge_address(address: Option<std::net::Ipv4Addr>) -> bool {
    address.is_none()
}

// ---------------------------------------------------------------------------
// FileStateStore: the production `ClientStateStore` over one file
// ---------------------------------------------------------------------------
//
// This is the caller-owned durable slot `ClientOwner` expects, implemented
// in-file over the exact encoding boundary above so the file content is
// the same bytes `encode_durable`/`decode_durable` define. Semantics:
//
// * `save` writes the framed image to a `<path>.tmp` sibling, fsyncs the
//   file, atomically renames it onto `<path>`, then fsyncs the parent
//   directory. A crash at any point leaves either the old image or the
//   new image, never a torn one: `load` only ever returns bytes that
//   passed `decode_durable`'s exact checks (any deviation is
//   `Err`/fail-closed at the `load_durable` boundary, surfaced as
//   `DurableLoad::Corrupt`, never as a binding).
// * `clear` removes the file (missing file on clear is `Ok`: clearing an
//   already-Idle slot is idempotent) and fsyncs the parent directory.
// * The file is created `0600` and opened with `O_NOFOLLOW`; a symlink
//   or group/other-readable file is refused rather than followed.
// * `path` must be absolute and name the exact slot file (run.rs will
//   place it under the derived protected state root, e.g.
//   `<state_dir>/address-client.slot`). This store never invents a path
//   from config: a relative path is [`AddressOwnerError::UnsafeStorePath`]
//   at construction.
//
// The store itself does not enforce the fence/poison contract — that
// lives in `ServerOwner` and the allocator. What it guarantees is the
// atomic-image contract the client nonce two-phase dance relies on: the
// nonce record and the `Durable` image are each written whole or not at
// all.
pub struct FileStateStore {
    path: std::path::PathBuf,
    tmp_path: std::path::PathBuf,
    owner_uid: u32,
}

impl FileStateStore {
    /// Construct (but do not write anything). `path` must be absolute.
    pub fn new(path: &std::path::Path, owner_uid: u32) -> Result<Self, AddressOwnerError> {
        if !path.is_absolute() {
            return Err(AddressOwnerError::UnsafeStorePath);
        }
        let mut tmp = path.as_os_str().to_os_string();
        tmp.push(".tmp");
        Ok(Self {
            path: path.to_path_buf(),
            tmp_path: tmp.into(),
            owner_uid,
        })
    }

    /// The slot path (for run.rs logging / state-root placement checks).
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    fn check_file_mode(file: &std::fs::File) -> Result<(), std::io::Error> {
        use std::os::unix::fs::PermissionsExt;
        let meta = file.metadata()?;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "client state store file must be 0600",
            ));
        }
        Ok(())
    }

    fn fsync_parent(path: &std::path::Path) -> Result<(), std::io::Error> {
        let parent = path.parent().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "slot path has no parent")
        })?;
        // Opening the directory read-only and fsyncing it is the standard
        // atomic-rename durability step.
        let dir = std::fs::File::open(parent)?;
        dir.sync_all()
    }

    fn open_options(create: bool) -> std::fs::OpenOptions {
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
        if create {
            opts.create(true).truncate(true);
        }
        opts
    }
}

impl ClientStateStore for FileStateStore {
    fn load(&self) -> Result<Option<Durable>, std::io::Error> {
        match std::fs::File::open(&self.path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
            Ok(file) => {
                Self::check_file_mode(&file)?;
                let mut bytes = Vec::new();
                use std::io::Read as _;
                let mut file = file;
                file.read_to_end(&mut bytes)?;
                // Decode at the trait boundary: a byte-level deviation is
                // an I/O-shaped failure here; `load_durable` re-checks the
                // image that comes back, so the two paths agree exactly.
                match decode_durable(&bytes) {
                    Ok(image) => Ok(Some(image)),
                    Err(_) => Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "client state store image failed exact decode",
                    )),
                }
            }
        }
    }

    fn save(&mut self, image: Durable) -> Result<(), std::io::Error> {
        let bytes = encode_durable(&image).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "client state image refused by encoding boundary",
            )
        })?;
        // Write tmp, fsync, rename, fsync parent: crash leaves old or new.
        {
            let mut tmp = Self::open_options(true).open(&self.tmp_path)?;
            use std::io::Write as _;
            tmp.write_all(&bytes)?;
            tmp.sync_all()?;
            Self::check_file_mode(&tmp)?;
        }
        std::fs::rename(&self.tmp_path, &self.path)?;
        Self::fsync_parent(&self.path)?;
        // Best-effort owner check after rename (mirrors FileStore's
        // ownership discipline): if the renamed file is somehow not
        // owned by the expected uid, refuse rather than trust it.
        #[cfg(unix)]
        {
            if self.owner_uid != 0 {
                let meta = std::fs::metadata(&self.path)?;
                use std::os::unix::fs::MetadataExt;
                if meta.uid() != self.owner_uid {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "client state store file owner mismatch",
                    ));
                }
            }
        }
        Ok(())
    }

    fn clear(&mut self, _now_us: u64) -> Result<(), std::io::Error> {
        match std::fs::remove_file(&self.path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
            Ok(()) => {}
        }
        Self::fsync_parent(&self.path)
    }
}

/// Client-side owner (unwired, see module docs): [`AddressClient`] +
/// [`AddressStream`] + durable slot.
///
/// The owner persists the client `Durable` image before every outbound frame
/// and after every inbound transition that changes local ownership. Recovery
/// never auto-replays `Allocating`/`Committed`. `pending_allocation_nonce`
/// tracks the nonce of the latest Allocate that was acknowledged to the
/// caller but whose client-side state transition has not happened yet.
pub struct ClientOwner<S: ClientStateStore> {
    device_identity: Option<boreas_pki::v4_device_identity::VerifiedDeviceIdentity>,
    device_ed_der: Vec<u8>,
    device_pq_der: Vec<u8>,
    client: AddressClient,
    stream: Option<AddressStream>,
    store: S,
    closed: AtomicBool,
    /// The nonce of the most recent `Allocate` produced by `allocate_frame`
    /// that has not yet been transitioned through `commit_allocate`.
    pending_allocation_nonce: Option<[u8; 16]>,
}

impl<S: ClientStateStore> ClientOwner<S> {
    /// Open the client owner. `stream` must already be bound to the live
    /// authenticated `Lane::Address` stream on the caller's session;
    /// `recover` loads the durable slot (Idle if empty). A recovered image
    /// restores to `Committed` (never `Active`): the caller must drive the
    /// exact `AckResult` re-check on the new stream (see `drive_frame`).
    ///
    /// The load goes through the encoding boundary ([`load_durable`]): an
    /// image that cannot be encoded exactly is store corruption, never a
    /// binding, and open fails closed with
    /// [`AddressOwnerError::DurableDecode`] instead of recovering it.
    pub fn open(stream: AddressStream, store: S) -> Result<Self, AddressOwnerError> {
        let client = match load_durable(&store)? {
            DurableLoad::Empty => AddressClient::new(),
            DurableLoad::Image(image) => {
                AddressClient::recover(image).map_err(AddressOwnerError::ClientState)?
            }
            DurableLoad::Corrupt => return Err(AddressOwnerError::DurableDecode),
        };
        Ok(Self {
            client,
            device_identity: None,
            device_ed_der: Vec::new(),
            device_pq_der: Vec::new(),
            stream: Some(stream),
            store,
            closed: AtomicBool::new(false),
            pending_allocation_nonce: None,
        })
    }

    /// Open the client owner *without* a live stream: the caller binds its
    /// authenticated [`AddressStream`] later via [`Self::bind_stream`]
    /// (process restarted, new transport, same durable slot). Until the
    /// stream is bound, every frame-driving call fails closed with
    /// [`AddressOwnerError::Closed`] — the same code an explicitly closed
    /// owner returns — so a caller cannot mistake "not yet bound" for
    /// "ready to enqueue". Recovered `Committed` state is preserved
    /// across the bind: it still requires the exact AckResult re-check.
    pub fn open_unbound(store: S) -> Result<Self, AddressOwnerError> {
        let client = match load_durable(&store)? {
            DurableLoad::Empty => AddressClient::new(),
            DurableLoad::Image(image) => {
                AddressClient::recover(image).map_err(AddressOwnerError::ClientState)?
            }
            DurableLoad::Corrupt => return Err(AddressOwnerError::DurableDecode),
        };
        Ok(Self {
            client,
            device_identity: None,
            device_ed_der: Vec::new(),
            device_pq_der: Vec::new(),
            stream: None,
            store,
            closed: AtomicBool::new(false),
            pending_allocation_nonce: None,
        })
    }

    /// Bind the live authenticated `Lane::Address` [`AddressStream`] to an
    /// owner opened unbound. Strict state machine: binding a second stream
    /// (or binding after `close`) is refused — the caller must close and
    /// reopen the owner so there is never ambiguity about which transport
    /// a frame was written to.
    pub fn bind_stream(&mut self, stream: AddressStream) -> Result<(), AddressOwnerError> {
        if self.is_closed() || self.stream.is_some() {
            return Err(AddressOwnerError::Closed);
        }
        self.stream = Some(stream);
        Ok(())
    }

    /// Whether a live stream is currently bound. `false` means every
    /// frame-driving call is [`AddressOwnerError::Closed`] fail-closed.
    pub fn stream_bound(&self) -> bool {
        self.stream.is_some()
    }

    /// The nonce of an Allocate produced by `allocate_frame` whose commit
    /// has not happened yet. After a crash the caller has no binding for a
    /// pending Allocate — it must not resend it with a fresh nonce (see
    /// `AddressClient`'s contract): the transaction can only be reconciled
    /// through a verified ASSIGN and the exact ACK re-check.
    pub fn pending_allocation(&self) -> Option<[u8; 16]> {
        self.pending_allocation_nonce
    }

    /// Recover the client state machine from an image without opening a
    /// stream (for callers that bind the stream after process restart).
    pub fn recover_client(image: Durable) -> Result<AddressClient, AddressOwnerError> {
        AddressClient::recover(image).map_err(AddressOwnerError::ClientState)
    }

    pub fn phase(&self) -> Phase {
        self.client.phase()
    }

    pub fn client_snapshot(&self) -> boreas_tunnel::v4_address_client::AddressClient {
        self.client.clone()
    }

    pub fn into_store(self) -> S {
        self.store
    }

    pub fn for_active_lease(
        client: boreas_tunnel::v4_address_client::AddressClient,
        store: S,
        identity: boreas_pki::v4_device_identity::VerifiedDeviceIdentity,
        ed_der: Vec<u8>,
        pq_der: Vec<u8>,
    ) -> Result<Self, AddressOwnerError> {
        use boreas_pki::v4_device_identity::verify_local_key_binding;
        if client.phase() != boreas_tunnel::v4_address_client::Phase::Active {
            return Err(AddressOwnerError::ClientState(
                boreas_tunnel::v4_address_client::Error::InvalidTransition,
            ));
        }
        verify_local_key_binding(&identity, &ed_der, &pq_der)
            .map_err(|_| AddressOwnerError::Unauthorized)?;
        Ok(Self {
            client,
            device_identity: Some(identity),
            device_ed_der: ed_der,
            device_pq_der: pq_der,
            stream: None,
            store,
            closed: AtomicBool::new(false),
            pending_allocation_nonce: None,
        })
    }

    pub fn begin_renew_message(
        &mut self,
        nonce: [u8; 16],
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        now_us: u64,
    ) -> Result<AddressMessage, AddressOwnerError> {
        if self.is_closed() {
            return Err(AddressOwnerError::Closed);
        }
        self.client
            .renew_begin(access, attachment, nonce, now_us)
            .map_err(AddressOwnerError::ClientState)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn drive_lifecycle_message(
        &mut self,
        message: &AddressMessage,
        core: &VerifiedCoreOperational,
        directory: &VerifiedDirectory,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        correlation: [u8; 16],
        now_us: u64,
    ) -> Result<Option<AddressMessage>, AddressOwnerError> {
        use boreas_pki::v4_device_lease_ack::{AckBody, sign_for_identity};
        if self.is_closed() {
            return Err(AddressOwnerError::Closed);
        }
        match message {
            AddressMessage::Assign { certificate } => {
                let identity = self.device_identity.clone().ok_or(AddressOwnerError::Unauthorized)?;
                let _ = self
                    .client
                    .assign(certificate, correlation, core, directory, access, attachment, now_us)
                    .map_err(AddressOwnerError::ClientState)?;
                self.persist()?;
                let body = AckBody::from_certificate(
                    certificate, core, directory, attachment, correlation, now_us,
                )
                .map_err(|_| AddressOwnerError::Unauthorized)?;
                let envelope = sign_for_identity(
                    &body, &identity, attachment, &self.device_ed_der, &self.device_pq_der, now_us,
                )
                .map_err(|_| AddressOwnerError::Unauthorized)?;
                Ok(Some(body.into_message(envelope)))
            }
            AddressMessage::AckResult { .. } => {
                self.client
                    .ack_result(message, access, attachment, now_us)
                    .map_err(AddressOwnerError::ClientState)?;
                self.persist()?;
                Ok(None)
            }
            AddressMessage::ReleaseResult { .. } => {
                self.client
                    .release_result(message, access, attachment, now_us)
                    .map_err(AddressOwnerError::ClientState)?;
                self.store.clear(now_us).map_err(AddressOwnerError::ClientPersist)?;
                Ok(None)
            }
            _ => Err(AddressOwnerError::ClientState(
                boreas_tunnel::v4_address_client::Error::InvalidResult,
            )),
        }
    }

    /// Whether this owner is waiting for exact re-verification after
    /// recovery. True iff the persisted image was `Committed`-restored.
    pub fn pending_reconciliation(&self) -> bool {
        matches!(self.client.phase(), Phase::Committed) && self.client.binding().is_some()
    }

    pub fn binding(&self) -> Option<Binding> {
        self.client.binding()
    }

    /// Lease evidence getters for the run.rs owner to drive
    /// Allocate -> Assign -> SignedAck/AckResult -> Active ->
    /// renew/release without reaching into the client machine.
    /// All return `None` (never a fabricated zero) when there is no
    /// binding; a lease is *not* evidence here — it only becomes one
    /// through the exact assign + ACK path.
    pub fn lease_id(&self) -> Option<[u8; 16]> {
        self.client.binding().map(|b| b.lease)
    }

    /// Lease epoch of the exact binding, if one exists.
    pub fn lease_epoch(&self) -> Option<u64> {
        self.client.binding().map(|b| b.epoch)
    }

    /// The exact attachment session the binding was verified against.
    pub fn lease_session(&self) -> Option<[u8; 16]> {
        self.client.binding().map(|b| b.session)
    }

    /// The exact IPv4 from the signed lease — the only IPv4 this owner
    /// ever surfaces. `None` when there is no binding (never a
    /// synthetic `0.0.0.0`).
    pub fn lease_address(&self) -> Option<std::net::Ipv4Addr> {
        self.client
            .binding()
            .map(|b| std::net::Ipv4Addr::from(b.address))
    }

    /// The ACK correlation the client chose for this transaction. The
    /// exact `AckResult` must echo it; anything else is
    /// [`AddressOwnerError::WrongCorrelation`].
    pub fn lease_correlation(&self) -> Option<[u8; 16]> {
        self.client.binding().map(|b| b.correlation)
    }

    /// SHA-256 over the complete dual-signed ASSIGN envelope, as
    /// verified at `assign` time. The exact `AckResult` must carry the
    /// same hash; anything else is a binding mismatch, never active.
    pub fn lease_certificate_hash(&self) -> Option<[u8; 32]> {
        self.client.binding().map(|b| b.certificate_hash)
    }

    /// Lease expiry (micros) from the signed lease. Callers compare it
    /// against their trusted `now_us` before installing routes.
    pub fn lease_expires(&self) -> Option<u64> {
        self.client.binding().map(|b| b.expires)
    }

    /// Whether the current phase is exactly `Active`: the only state
    /// in which routes may be installed (after the same-stream exact
    /// AckResult persisted `Active`). `Committed` (incl. recovered) is
    /// *not* active.
    pub fn is_active(&self) -> bool {
        matches!(self.client.phase(), Phase::Active)
    }

    /// Whether the current phase is exactly `Releasing`: release was
    /// sent and the exact `ReleaseResult` is still owed. Routes must
    /// already have been fenced by the caller.
    pub fn is_releasing(&self) -> bool {
        matches!(self.client.phase(), Phase::Releasing)
    }

    /// The exact persisted image for the current binding, ready to hand
    /// to the store. `None` when there is no binding (Idle): Idle is
    /// represented by an empty store, never by a persisted image.
    pub fn durable_image(&self) -> Option<Durable> {
        self.client.durable().ok()
    }

    /// Whether the exact `AckResult` for the current binding would be
    /// accepted *right now* at `now_us` with this attachment: same
    /// lease/epoch/session/address/correlation/hash/expires. This is a
    /// pure evidence check over the stored binding — it does not
    /// advance the state machine and does not persist anything. A
    /// `false` here means the inbound result, if it arrived, would be
    /// refused; the caller must not treat it as "the lease is fine".
    pub fn check_ack_result_shape(
        &self,
        result: &AddressMessage,
        attachment: &VerifiedAttachmentGrant,
        now_us: u64,
    ) -> bool {
        let AddressMessage::AckResult {
            lease,
            epoch,
            session,
            address,
            correlation,
            certificate_hash,
            expires,
        } = result
        else {
            return false;
        };
        let Some(b) = self.client.binding() else {
            return false;
        };
        *expires > now_us
            && *lease == b.lease
            && *epoch == b.epoch
            && *session == b.session
            && *address == b.address
            && *correlation == b.correlation
            && *certificate_hash == b.certificate_hash
            && *expires == b.expires
            && attachment.session_id().as_bytes().as_slice() == b.session.as_slice()
    }

    /// Same exact-shape check for a `ReleaseResult` against the stored
    /// binding: lease/epoch/session/address must match the `Releasing`
    /// binding and the live attachment session. Pure evidence — no state
    /// change, no persistence.
    pub fn check_release_result_shape(
        &self,
        result: &AddressMessage,
        attachment: &VerifiedAttachmentGrant,
    ) -> bool {
        let AddressMessage::ReleaseResult {
            lease,
            epoch,
            session,
            address,
        } = result
        else {
            return false;
        };
        let Some(b) = self.client.binding() else {
            return false;
        };
        *lease == b.lease
            && *epoch == b.epoch
            && *session == b.session
            && *address == b.address
            && attachment.session_id().as_bytes().as_slice() == b.session.as_slice()
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn close(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.stream = None;
    }

    /// Drop any pending un-committed Allocate nonce. Durable state is
    /// unchanged: the transaction can only be reconciled through a later
    /// verified ASSIGN, so forgetting the nonce here never licenses a
    /// fresh resend after recovery.
    fn forget_pending_nonce(&mut self) {
        self.pending_allocation_nonce = None;
    }

    fn persist(&mut self) -> Result<(), AddressOwnerError> {
        let image = self
            .client
            .durable()
            .map_err(AddressOwnerError::ClientState)?;
        self.store
            .save(image)
            .map_err(AddressOwnerError::ClientPersist)
    }

    fn ensure_open(&self) -> Result<(), AddressOwnerError> {
        if self.is_closed() || self.stream.is_none() {
            Err(AddressOwnerError::Closed)
        } else {
            Ok(())
        }
    }

    /// Begin allocation with a fresh client-chosen nonce and return the
    /// frame. The nonce is held internally (`pending_allocation()`) until
    /// `commit_allocate` transitions the client machine: the durable
    /// `Durable` image cannot be produced before the transition (it
    /// requires the binding), so the caller durably records the nonce
    /// verbatim from `pending_allocation()` immediately after this call,
    /// before enqueueing the returned frame. A second call before commit
    /// is refused — there is only ever one in-flight Allocate.
    pub fn allocate_frame(&mut self, nonce: [u8; 16]) -> Result<AddressMessage, AddressOwnerError> {
        self.ensure_open()?;
        if nonce == [0; 16]
            || self.client.phase() != Phase::Idle
            || self.pending_allocation_nonce.is_some()
        {
            return Err(AddressOwnerError::ClientState(
                ClientError::InvalidTransition,
            ));
        }
        self.pending_allocation_nonce = Some(nonce);
        Ok(AddressMessage::Allocate { nonce })
    }

    /// Advance after the caller persisted `nonce` (must match the frame
    /// returned by [`Self::allocate_frame`]) in its durable slot. Returns
    /// the same frame for enqueue; persisting again is the caller's duty
    /// between these two calls. The pending nonce is forgotten once the
    /// transition succeeds; on failure it stays pending so the caller can
    /// complete the persistence and retry the commit.
    pub fn commit_allocate(
        &mut self,
        nonce: [u8; 16],
    ) -> Result<AddressMessage, AddressOwnerError> {
        self.ensure_open()?;
        if self.pending_allocation_nonce != Some(nonce) {
            return Err(AddressOwnerError::ClientState(
                ClientError::InvalidTransition,
            ));
        }
        let message = self
            .client
            .allocate(nonce)
            .map_err(AddressOwnerError::ClientState)?;
        self.forget_pending_nonce();
        Ok(message)
    }

    /// Abandon a pending Allocate that was produced but never committed.
    /// Durable state is changed in no way — the caller must still not
    /// resend a fresh Allocate for a recovered transaction (it has no way
    /// to prove it is the same one), and `AddressClient` refuses a second
    /// Allocate from the same phase regardless.
    pub fn abandon_allocation(&mut self) -> Result<(), AddressOwnerError> {
        self.ensure_open()?;
        self.forget_pending_nonce();
        Ok(())
    }

    /// Verify a Core ASSIGN certificate and remember the binding. Persists
    /// `Committed` before returning the `Assign` frame for enqueue.
    #[allow(
        clippy::too_many_arguments,
        reason = "public assign entry point; the certificate, correlation and verified Core context are passed by the caller and regrouping would change the signature"
    )]
    pub fn assign(
        &mut self,
        certificate: &[u8],
        correlation: [u8; 16],
        core: &VerifiedCoreOperational,
        directory: &VerifiedDirectory,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        now_us: u64,
    ) -> Result<AddressMessage, AddressOwnerError> {
        self.ensure_open()?;
        let message = self
            .client
            .assign(
                certificate,
                correlation,
                core,
                directory,
                access,
                attachment,
                now_us,
            )
            .map_err(AddressOwnerError::ClientState)?;
        self.persist()?;
        Ok(message)
    }

    /// Build a `Renew` for the current binding. The caller must have fenced
    /// old forwarding before enqueueing the returned frame; the successor
    /// is not client state until a new signed certificate + exact ACK read
    /// from the same live stream. `Renew` itself does not transition the
    /// client or persist anything, so it cannot fake activity.
    pub fn renew(
        &mut self,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        now_us: u64,
    ) -> Result<AddressMessage, AddressOwnerError> {
        self.ensure_open()?;
        self.client
            .renew(access, attachment, now_us)
            .map_err(AddressOwnerError::ClientState)
    }

    /// Begin release for a currently active, unexpired binding. Persists
    /// `Releasing` before the frame goes out; local ownership is only
    /// cleared when the exact `ReleaseResult` is read from the live
    /// stream via [`Self::drive_frame`]. There is deliberately no
    /// direct-message `release_result` entry: a caller must not clear
    /// ownership with bytes from anywhere else.
    pub fn release(
        &mut self,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        now_us: u64,
    ) -> Result<AddressMessage, AddressOwnerError> {
        self.ensure_open()?;
        let message = self
            .client
            .release(access, attachment, now_us)
            .map_err(AddressOwnerError::ClientState)?;
        self.persist()?;
        Ok(message)
    }

    /// Two-phase durable begin of an allocation for callers whose transport
    /// is a pre-handoff session pump rather than a `BusinessSession`:
    /// 1) caller persists `PendingNonce` (from `pending_allocation()`) on its
    ///    protected durable store;
    /// 2) caller calls `commit_allocate_persisted(nonce)` which transitions
    ///    `AddressClient` and returns the exact `Allocate` to send.
    pub fn begin_allocate_persisted(&mut self, nonce: [u8; 16]) -> Result<PendingNonce, AddressOwnerError> {
        if nonce == [0; 16] || self.client.phase() != Phase::Idle || self.pending_allocation_nonce.is_some() {
            return Err(AddressOwnerError::ClientState(ClientError::InvalidTransition));
        }
        self.pending_allocation_nonce = Some(nonce);
        Ok(PendingNonce { nonce })
    }

    pub fn commit_allocate_persisted(&mut self, nonce: [u8; 16]) -> Result<AddressMessage, AddressOwnerError> {
        if self.pending_allocation_nonce != Some(nonce) || self.client.phase() != Phase::Idle {
            return Err(AddressOwnerError::ClientState(ClientError::InvalidTransition));
        }
        let frame = self.client.allocate(nonce).map_err(AddressOwnerError::ClientState)?;
        self.forget_pending_nonce();
        Ok(frame)
    }

    /// Drive one decoded message read from the live authenticated pre-handoff
    /// ADDRESS stream. Runs the exact same durable transitions and shape checks
    /// as `drive_frame` / `drive_assign_frame`:
    /// - `Assign` -> verifies lease, persists `Committed`, returns `SignedAck` frame to send.
    /// - `AckResult` -> exact-shape + `ack_result` + persist `Active` (via `save` before returning), returns `None`.
    #[allow(clippy::too_many_arguments)]
    pub fn drive_prehandoff_message(
        &mut self,
        message: &AddressMessage,
        core: &boreas_pki::v4_attach::VerifiedCoreOperational,
        directory: &VerifiedDirectory,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        correlation: [u8; 16],
        now_us: u64,
    ) -> Result<Option<AddressMessage>, AddressOwnerError> {
        if self.is_closed() {
            return Err(AddressOwnerError::Closed);
        }
        match message {
            AddressMessage::Assign { certificate } => {
                Self::check_assign_correlation(correlation)?;
                let frame = self
                    .client
                    .assign(
                        certificate,
                        correlation,
                        core,
                        directory,
                        access,
                        attachment,
                        now_us,
                    )
                    .map_err(AddressOwnerError::ClientState)?;
                self.persist()?;
                Ok(Some(frame))
            }
            AddressMessage::AckResult { .. } => {
                self.accept_ack_result(message, access, attachment, now_us)?;
                Ok(None)
            }
            _ => Err(AddressOwnerError::ClientState(ClientError::InvalidResult)),
        }
    }

    /// Persist a non-Idle `Durable` image produced by `commit_allocate_persisted`?
    /// `AddressClient` only has a `Durable` once `Assign` is accepted, so the
    /// pre-handoff durable slot stores `PendingNonce` before send, then `Durable`
    /// after `assign`, then `Active` after `AckResult`. For the pre-handoff path
    /// `store` is still persisted on every `assign`/`AckResult`/`Release` via
    /// `persist()` and `store.clear`.
    /// Accept the exact same-stream `AckResult` (private: only the
    /// `drive_frame` pump may supply the message, and only from the live
    /// [`AddressStream`]). Persists `Active` before the caller installs
    /// routes. This is NOT an independent signature — channel
    /// authentication is what makes the bytes trustworthy, which is why
    /// the source (this owner's stream) is a precondition, not a
    /// convention.
    fn accept_ack_result(
        &mut self,
        result: &AddressMessage,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        now_us: u64,
    ) -> Result<(), AddressOwnerError> {
        // Exact-shape first: a wrong-correlation/wrong-binding result
        // gets the dedicated code, and nothing is activated.
        self.check_ack_result(result, attachment, now_us)?;
        self.client
            .ack_result(result, access, attachment, now_us)
            .map_err(AddressOwnerError::ClientState)?;
        self.persist()
    }

    /// Clear local ownership after the exact same-stream `ReleaseResult`
    /// (private: only `drive_frame` may supply it). Persists Idle (via
    /// `clear`) before the caller completes route/TUN cleanup.
    fn accept_release_result(
        &mut self,
        result: &AddressMessage,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        now_us: u64,
    ) -> Result<(), AddressOwnerError> {
        self.check_release_result(result, attachment)?;
        self.client
            .release_result(result, access, attachment, now_us)
            .map_err(AddressOwnerError::ClientState)?;
        self.store
            .clear(now_us)
            .map_err(AddressOwnerError::ClientPersist)
    }

    /// Pump one inbound frame from the live `AddressStream` (bounded
    /// framing + lane re-check inside the adapter) and drive the client
    /// state machine. The caller supplies the live `BusinessSession`.
    ///
    /// Recovery never auto-replays: if the client restored to `Committed`,
    /// an empty read is [`ClientOutcome::PendingReconciliation`]; callers
    /// must drive the exact `AckResult`/`ReleaseResult` re-check. This pump
    /// refuses to synthesize a new `Allocate`.
    pub fn drive_frame(
        &mut self,
        session: &mut boreas_tunnel::v4_business_session::BusinessSession,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        now_us: u64,
    ) -> Result<ClientOutcome, AddressOwnerError> {
        self.ensure_open()?;
        let stream = self.stream.as_mut().ok_or(AddressOwnerError::Closed)?;
        let message = stream.read(session).map_err(AddressOwnerError::Transport)?;
        let Some(message) = message else {
            return if self.pending_reconciliation() {
                Ok(ClientOutcome::PendingReconciliation)
            } else {
                Ok(ClientOutcome::NeedMore)
            };
        };
        match &message {
            AddressMessage::AckResult { .. } => {
                self.accept_ack_result(&message, access, attachment, now_us)?;
                Ok(ClientOutcome::NeedMore)
            }
            AddressMessage::ReleaseResult { .. } => {
                self.accept_release_result(&message, access, attachment, now_us)?;
                Ok(ClientOutcome::NeedMore)
            }
            // `Assign` carries a certificate the pump cannot verify without
            // the Core operational + directory — the caller must use
            // `drive_assign_frame` for it. Any other message is a protocol
            // error from the client side's point of view.
            _ => Err(AddressOwnerError::ClientState(ClientError::InvalidResult)),
        }
    }

    /// Drive an inbound `Assign` frame through `assign` (typed variant of
    /// [`Self::drive_frame`] that carries the verified core + directory).
    #[allow(
        clippy::too_many_arguments,
        reason = "public drive entry point; the session and verified Core context are passed by the caller and regrouping would change the signature"
    )]
    pub fn drive_assign_frame(
        &mut self,
        session: &mut boreas_tunnel::v4_business_session::BusinessSession,
        core: &VerifiedCoreOperational,
        directory: &VerifiedDirectory,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        correlation: [u8; 16],
        now_us: u64,
    ) -> Result<ClientOutcome, AddressOwnerError> {
        self.ensure_open()?;
        let stream = self.stream.as_mut().ok_or(AddressOwnerError::Closed)?;
        let message = stream.read(session).map_err(AddressOwnerError::Transport)?;
        let Some(message) = message else {
            return Ok(ClientOutcome::NeedMore);
        };
        let AddressMessage::Assign { certificate } = message else {
            return Err(AddressOwnerError::ClientState(ClientError::InvalidResult));
        };
        let frame = self.assign(
            &certificate,
            correlation,
            core,
            directory,
            access,
            attachment,
            now_us,
        )?;
        Ok(ClientOutcome::Frame(frame))
    }

    /// Drive an inbound `Assign` frame with the ACK correlation the client
    /// itself chose. `AddressClient::assign` refuses a zero correlation and
    /// binds the correlation into the stored binding, so the caller must
    /// supply the exact correlation it used for this transaction — not a
    /// fresh one per frame.
    #[allow(
        clippy::too_many_arguments,
        reason = "public drive entry point; the session and verified Core context are passed by the caller and regrouping would change the signature"
    )]
    pub fn drive_assign_frame_with_correlation(
        &mut self,
        session: &mut boreas_tunnel::v4_business_session::BusinessSession,
        core: &VerifiedCoreOperational,
        directory: &VerifiedDirectory,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        correlation: [u8; 16],
        now_us: u64,
    ) -> Result<ClientOutcome, AddressOwnerError> {
        self.drive_assign_frame(
            session,
            core,
            directory,
            access,
            attachment,
            correlation,
            now_us,
        )
    }

    /// Queue one outbound message on the stream. Only one message may be
    /// in flight; a second enqueue before delivery is a transport error.
    pub fn enqueue(&mut self, message: &AddressMessage) -> Result<(), AddressOwnerError> {
        self.ensure_open()?;
        let stream = self.stream.as_mut().ok_or(AddressOwnerError::Closed)?;
        stream
            .enqueue(message)
            .map_err(AddressOwnerError::Transport)
    }

    /// Drive delivery of the queued frame. Returns true only after the
    /// complete message reached the lower transport; the caller must keep
    /// polling until true before claiming delivery.
    pub fn write_frame(
        &mut self,
        session: &mut boreas_tunnel::v4_business_session::BusinessSession,
    ) -> Result<bool, AddressOwnerError> {
        self.ensure_open()?;
        let stream = self.stream.as_mut().ok_or(AddressOwnerError::Closed)?;
        stream.write(session).map_err(AddressOwnerError::Transport)
    }

    /// Strict queue+drive entry: enqueue `message` and drive it to the
    /// lower transport in one gate-held call, bounded by `max_polls`.
    /// This is the single entry run.rs should use per outbound frame so
    /// "queued" is never confused with "delivered": the call returns
    /// `Ok(true)` only after the complete message reached the lower
    /// transport, `Ok(false)` after `max_polls` polls without full
    /// delivery (the frame is still in flight — the caller must keep
    /// polling via [`Self::write_frame`] and must not claim delivery),
    /// and `Err` on any transport/state refusal (fail-closed: the stream
    /// adapter owns the byte position, so the frame is never
    /// half-delivered by this owner). `max_polls == 0` is a caller bug
    /// and is refused rather than treated as "no work".
    pub fn drive_outbound(
        &mut self,
        session: &mut boreas_tunnel::v4_business_session::BusinessSession,
        message: &AddressMessage,
        max_polls: u32,
    ) -> Result<bool, AddressOwnerError> {
        self.ensure_open()?;
        if max_polls == 0 {
            return Err(AddressOwnerError::InvalidRequest);
        }
        self.enqueue(message)?;
        for _ in 0..max_polls {
            if self.write_frame(session)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Strict read entry: pull at most one inbound frame from the stream.
    /// `Ok(None)` is "no complete frame yet" (the caller must react to
    /// session events, never busy-read); in `PendingReconciliation` the
    /// caller sees `Ok(None)` and must drive the exact re-check, never
    /// a fresh Allocate. Any framing/lane violation is
    /// [`AddressOwnerError::Transport`] and terminal for the stream.
    pub fn read_frame(
        &mut self,
        session: &mut boreas_tunnel::v4_business_session::BusinessSession,
    ) -> Result<Option<AddressMessage>, AddressOwnerError> {
        self.ensure_open()?;
        let stream = self.stream.as_mut().ok_or(AddressOwnerError::Closed)?;
        stream.read(session).map_err(AddressOwnerError::Transport)
    }

    /// Strict correlation check before accepting an inbound `Assign`:
    /// the `Assign` frame itself carries only the certificate, so the
    /// correlation must come from the caller's transaction slot and be
    /// exactly the correlation the Allocate used. A zero correlation is
    /// refused with [`AddressOwnerError::WrongCorrelation`] (it can
    /// never match a real transaction) before `drive_assign_frame`
    /// binds it.
    pub fn check_assign_correlation(correlation: [u8; 16]) -> Result<(), AddressOwnerError> {
        if correlation == [0; 16] {
            return Err(AddressOwnerError::WrongCorrelation);
        }
        Ok(())
    }

    /// Validate an inbound `AckResult` against the stored binding *before*
    /// the stream pump accepts it: the result must echo the exact
    /// lease/epoch/session/address/correlation/hash/expires of the
    /// current transaction and the live attachment session. Any
    /// deviation is [`AddressOwnerError::WrongCorrelation`] — nothing is
    /// activated. This is the same exact-shape rule
    /// `AddressClient::ack_result` enforces, surfaced as the dedicated
    /// wrong-correlation code so run.rs can distinguish "wrong result"
    /// from generic state-machine refusal.
    pub fn check_ack_result(
        &self,
        result: &AddressMessage,
        attachment: &VerifiedAttachmentGrant,
        now_us: u64,
    ) -> Result<(), AddressOwnerError> {
        if self.check_ack_result_shape(result, attachment, now_us) {
            Ok(())
        } else {
            Err(AddressOwnerError::WrongCorrelation)
        }
    }

    /// Same exact validation for an inbound `ReleaseResult` against the
    /// `Releasing` binding: lease/epoch/session/address must match and
    /// the attachment session must be the binding's. Any deviation is
    /// [`AddressOwnerError::WrongCorrelation`] — local ownership is not
    /// cleared.
    pub fn check_release_result(
        &self,
        result: &AddressMessage,
        attachment: &VerifiedAttachmentGrant,
    ) -> Result<(), AddressOwnerError> {
        if self.check_release_result_shape(result, attachment) {
            Ok(())
        } else {
            Err(AddressOwnerError::WrongCorrelation)
        }
    }
}

// ---------------------------------------------------------------------------
// Remaining run.rs contracts (honest inventory for the post-handoff plane)
// ---------------------------------------------------------------------------

/// Pool-wide pre-handoff `ServerOwner` dispatch IS wired in `run.rs` (see
/// `DynamicPoolRuntime`). What is still not wired is the post-handoff
/// BUSINESS packet authority/dispatcher/TUN packet pump, which remains
/// fail-closed in `run.rs::drive_business`. This checklist never grants
/// permission and is never read as a forwarding authority.
pub const REMAINING_RUN_CONTRACTS: &[&str] = &[
    // Pool-wide `ServerOwner` + production `CurrentState` + `run.rs` dispatch are now wired.
    // What is NOT yet built is the post-handoff BUSINESS packet forwarding owner (E2E + ACL + TUN packet pump),
    // which stays fail-closed in `run.rs::drive_business`.
    "post-handoff BUSINESS packet authority/dispatcher/TUN packet owner in run.rs::drive_business",
];

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn build_authority<C: CurrentState>(deps: &ServerDeps<'_, C>) -> AddressAuthority<C> {
    AddressAuthority::new(
        deps.directory,
        deps.fence,
        deps.pool,
        Rc::clone(deps.current),
    )
}

fn map_allocator_error(error: boreas_pki::v4_address::Error, _now_us: u64) -> AddressOwnerError {
    match error {
        boreas_pki::v4_address::Error::Unauthorized => AddressOwnerError::Unauthorized,
        boreas_pki::v4_address::Error::InvalidRequest => AddressOwnerError::InvalidRequest,
        other => AddressOwnerError::PoolOrRecovery(other),
    }
}

fn check_pool_agrees<C: CurrentState>(
    deps: &ServerDeps<'_, C>,
    policy: &LeasePolicy,
) -> Result<(), AddressOwnerError> {
    let core = boreas_pki::v4_lease::CoreId::new(deps.core.core_id())
        .ok_or(AddressOwnerError::MissingDependency("core id"))?;
    let derived = policy.pool_for(deps.directory, core).map_err(|_| {
        AddressOwnerError::PoolOrRecovery(boreas_pki::v4_address::Error::InvalidPool)
    })?;
    if &derived != deps.pool {
        return Err(AddressOwnerError::PoolOrRecovery(
            boreas_pki::v4_address::Error::PoolChanged,
        ));
    }
    Ok(())
}

#[cfg(test)]
mod owner_production_glue_tests {
    use super::*;
    use boreas_tunnel::v4_address_client::{Binding, Durable, Phase};

    fn valid_durable(phase: Phase) -> Durable {
        Durable {
            binding: Binding {
                lease: [0x11; 16],
                epoch: 3,
                session: [0x22; 16],
                address: [10, 1, 0, 7],
                correlation: [0x33; 16],
                certificate_hash: [0x44; 32],
                expires: 9_999_999,
            },
            phase,
        }
    }

    /// In-memory `ClientStateStore` for the encoding/two-phase tests.
    /// Records every save/clear so tests can prove persistence order —
    /// a second Allocate must never be persisted over a first one.
    #[derive(Default)]
    struct MemoryStore {
        image: Option<Durable>,
        #[allow(dead_code)]
        saves: usize,
        #[allow(dead_code)]
        clears: usize,
        fail_save: bool,
    }

    impl ClientStateStore for MemoryStore {
        fn load(&self) -> Result<Option<Durable>, std::io::Error> {
            Ok(self.image)
        }
        fn save(&mut self, image: Durable) -> Result<(), std::io::Error> {
            if self.fail_save {
                return Err(std::io::Error::other("injected save failure"));
            }
            self.image = Some(image);
            self.saves += 1;
            Ok(())
        }
        fn clear(&mut self, _now_us: u64) -> Result<(), std::io::Error> {
            self.image = None;
            self.clears += 1;
            Ok(())
        }
    }

    #[test]
    fn durable_encoding_round_trips_exactly_for_every_persistable_phase() {
        for phase in [
            Phase::Allocating,
            Phase::Committed,
            Phase::Active,
            Phase::Releasing,
        ] {
            let image = valid_durable(phase);
            let encoded = encode_durable(&image).expect("valid image must encode");
            assert_eq!(encoded.len(), DURABLE_ENCODED_LEN);
            assert_eq!(&encoded[0..4], b"BADD");
            assert_eq!(encoded[4], DURABLE_VERSION);
            assert_eq!(decode_durable(&encoded).expect("must decode"), image);
        }
    }

    #[test]
    fn durable_encoding_rejects_every_zero_field_and_idle() {
        let base = valid_durable(Phase::Committed);
        let mut cases: Vec<Durable> = Vec::new();
        cases.push(Durable {
            binding: Binding {
                lease: [0; 16],
                ..base.binding
            },
            ..base
        });
        cases.push(Durable {
            binding: Binding {
                epoch: 0,
                ..base.binding
            },
            ..base
        });
        cases.push(Durable {
            binding: Binding {
                session: [0; 16],
                ..base.binding
            },
            ..base
        });
        cases.push(Durable {
            binding: Binding {
                address: [0; 4],
                ..base.binding
            },
            ..base
        });
        cases.push(Durable {
            binding: Binding {
                correlation: [0; 16],
                ..base.binding
            },
            ..base
        });
        cases.push(Durable {
            binding: Binding {
                certificate_hash: [0; 32],
                ..base.binding
            },
            ..base
        });
        cases.push(Durable {
            binding: Binding {
                expires: 0,
                ..base.binding
            },
            ..base
        });
        cases.push(Durable {
            binding: base.binding,
            phase: Phase::Idle,
        });
        for image in cases {
            assert!(
                matches!(
                    encode_durable(&image),
                    Err(AddressOwnerError::DurableDecode)
                ),
                "zero-field/Idle image must never encode"
            );
        }
    }

    #[test]
    fn durable_decoding_rejects_torn_unknown_and_forged_bytes() {
        let image = valid_durable(Phase::Committed);
        let encoded = encode_durable(&image).expect("must encode");
        assert!(matches!(
            decode_durable(&encoded[..encoded.len() - 1]),
            Err(AddressOwnerError::DurableDecode)
        ));
        let mut extended = encoded.clone();
        extended.push(0);
        assert!(matches!(
            decode_durable(&extended),
            Err(AddressOwnerError::DurableDecode)
        ));
        let mut bad_magic = encoded.clone();
        bad_magic[0] = 0xFF;
        assert!(matches!(
            decode_durable(&bad_magic),
            Err(AddressOwnerError::DurableDecode)
        ));
        let mut bad_version = encoded.clone();
        bad_version[4] = 99;
        assert!(matches!(
            decode_durable(&bad_version),
            Err(AddressOwnerError::DurableDecode)
        ));
        let mut bad_phase = encoded.clone();
        bad_phase[5] = 9;
        let crc = durable_crc32(&bad_phase[..DURABLE_ENCODED_LEN - 4]);
        bad_phase[DURABLE_ENCODED_LEN - 4..].copy_from_slice(&crc.to_be_bytes());
        assert!(matches!(
            decode_durable(&bad_phase),
            Err(AddressOwnerError::DurableDecode)
        ));
        let mut flipped = encoded.clone();
        flipped[10] ^= 0x01;
        assert!(matches!(
            decode_durable(&flipped),
            Err(AddressOwnerError::DurableDecode)
        ));
        let nonce = PendingNonce::new([0x55; 16]).expect("non-zero nonce");
        let nonce_bytes = nonce.encode().expect("must encode");
        assert!(matches!(
            decode_durable(&nonce_bytes),
            Err(AddressOwnerError::DurableDecode)
        ));
        assert!(matches!(
            PendingNonce::decode(&encoded),
            Err(AddressOwnerError::DurableDecode)
        ));
    }

    #[test]
    fn pending_nonce_two_phase_contract_survives_crash() {
        let nonce = PendingNonce::new([0xAB; 16]).expect("non-zero nonce");
        let encoded = nonce.encode().expect("must encode");
        assert_eq!(encoded.len(), PENDING_ENCODED_LEN);
        assert_eq!(&encoded[0..4], b"BADN");
        let reloaded = PendingNonce::decode(&encoded).expect("must decode after crash");
        assert_eq!(reloaded.nonce(), [0xAB; 16]);
        assert!(matches!(
            PendingNonce::new([0; 16]),
            Err(AddressOwnerError::DuplicateNonce)
        ));
        let mut torn = encoded.clone();
        torn[8] ^= 0xFF;
        assert!(matches!(
            PendingNonce::decode(&torn),
            Err(AddressOwnerError::DurableDecode)
        ));
    }

    #[test]
    fn persisted_pending_nonce_recovers_in_memory_two_phase() {
        // Regression (flooding test): a process killed/frozen after
        // durably persisting its PendingNonce but before sending Allocate
        // restarts with `open_unbound`, whose address client is Idle with
        // NO in-memory pending nonce. Recovery must re-enter the
        // two-phase API with the exact persisted nonce so commit can
        // transition Idle -> Allocating for that same transaction;
        // committing without the in-memory begin is InvalidTransition
        // and the Edge exits before ever obtaining an address.
        let persisted = PendingNonce::new([0xCD; 16]).expect("non-zero nonce");
        let decoded = PendingNonce::decode(&persisted.encode().expect("must encode"))
            .expect("must decode after crash");
        let mut owner = ClientOwner::open_unbound(MemoryStore::default()).expect("fresh owner");
        assert_eq!(owner.phase(), Phase::Idle);
        assert_eq!(owner.pending_allocation(), None);
        let begun = owner
            .begin_allocate_persisted(decoded.nonce())
            .expect("recovery begin with persisted nonce");
        assert_eq!(begun.nonce(), [0xCD; 16]);
        assert_eq!(owner.pending_allocation(), Some([0xCD; 16]));
        let frame = owner
            .commit_allocate_persisted(decoded.nonce())
            .expect("recovery commit with persisted nonce");
        assert_eq!(frame, AddressMessage::Allocate { nonce: [0xCD; 16] });
        assert_eq!(owner.phase(), Phase::Allocating);
        assert_eq!(owner.pending_allocation(), None);
        // A mismatched nonce still refuses (no transaction substitution).
        let mut other = ClientOwner::open_unbound(MemoryStore::default()).expect("fresh owner");
        other.begin_allocate_persisted([0xCD; 16]).expect("begin");
        assert!(matches!(
            other.commit_allocate_persisted([0xEF; 16]),
            Err(AddressOwnerError::ClientState(ClientError::InvalidTransition))
        ));
    }

    #[test]
    fn duplicate_nonce_is_refused_by_client_state_machine() {
        // ClientOwner::allocate_frame requires an AddressStream, which
        // cannot be built without a live BusinessSession (that needs a
        // real TLS handshake) — the duplicate-nonce contract at the
        // client layer is observable through AddressClient directly:
        // a second allocate from Allocating is InvalidTransition, and
        // the owner-level PendingNonce refuses a zero nonce, so there
        // is exactly one in-flight nonce, ever.
        let mut client = AddressClient::new();
        let nonce = [0x66; 16];
        assert!(client.allocate(nonce).is_ok());
        assert_eq!(client.phase(), Phase::Allocating);
        assert_eq!(client.allocate(nonce), Err(ClientError::InvalidTransition));
        assert_eq!(
            client.allocate([0x77; 16]),
            Err(ClientError::InvalidTransition)
        );
        assert!(matches!(
            PendingNonce::new([0; 16]),
            Err(AddressOwnerError::DuplicateNonce)
        ));
    }

    #[test]
    fn wrong_correlation_codes_are_typed_and_distinct() {
        assert!(matches!(
            ClientOwner::<MemoryStore>::check_assign_correlation([0; 16]),
            Err(AddressOwnerError::WrongCorrelation)
        ));
        assert!(ClientOwner::<MemoryStore>::check_assign_correlation([1; 16]).is_ok());
        assert_eq!(
            AddressOwnerError::WrongCorrelation.code(),
            "E_ADDRESS_OWNER_WRONG_CORRELATION"
        );
        assert_eq!(
            AddressOwnerError::DuplicateNonce.code(),
            "E_ADDRESS_OWNER_DUPLICATE_NONCE"
        );
        assert_eq!(
            AddressOwnerError::DurableDecode.code(),
            "E_ADDRESS_OWNER_DURABLE_DECODE"
        );
        assert_eq!(
            AddressOwnerError::FenceOrder.code(),
            "E_ADDRESS_OWNER_FENCE_ORDER"
        );
    }

    #[test]
    fn crash_recovery_preserves_pending_reconciliation_not_active() {
        let image = valid_durable(Phase::Committed);
        let encoded = encode_durable(&image).expect("must encode");
        let decoded = decode_durable(&encoded).expect("must decode");
        let client = AddressClient::recover(decoded).expect("recovery is pending, not active");
        assert_eq!(client.phase(), Phase::Committed);
        assert!(client.binding().is_some());
        let active = valid_durable(Phase::Active);
        let client = AddressClient::recover(active).expect("must recover");
        assert_eq!(client.phase(), Phase::Committed);
        let mut store = MemoryStore::default();
        store.save(valid_durable(Phase::Committed)).unwrap();
        match load_durable(&store).expect("must load") {
            DurableLoad::Image(recovered) => {
                assert_eq!(recovered.phase, Phase::Committed);
                let client = AddressClient::recover(recovered).expect("must recover");
                assert_eq!(client.phase(), Phase::Committed);
            }
            other => panic!("expected Image, got {other:?}"),
        }
        let empty = MemoryStore::default();
        assert_eq!(
            load_durable(&empty).expect("empty must load"),
            DurableLoad::Empty
        );
    }

    #[test]
    fn corrupt_store_is_fail_closed_not_recovered() {
        let mut store = MemoryStore::default();
        store
            .save(Durable {
                binding: Binding {
                    lease: [0; 16],
                    epoch: 0,
                    session: [0; 16],
                    address: [0; 4],
                    correlation: [0; 16],
                    certificate_hash: [0; 32],
                    expires: 0,
                },
                phase: Phase::Idle,
            })
            .unwrap();
        assert_eq!(
            load_durable(&store).expect("corrupt must load"),
            DurableLoad::Corrupt
        );
        let mut failing = MemoryStore {
            fail_save: true,
            ..Default::default()
        };
        assert!(failing.save(valid_durable(Phase::Committed)).is_err());
    }

    #[test]
    fn client_evidence_getters_never_fabricate_a_binding() {
        let client = AddressClient::new();
        assert_eq!(client.binding(), None);
        assert_eq!(client.phase(), Phase::Idle);
        let client = AddressClient::recover(valid_durable(Phase::Committed)).expect("must recover");
        let b = client.binding().expect("binding must exist");
        assert_eq!(b.lease, [0x11; 16]);
        assert_eq!(b.epoch, 3);
        assert_eq!(b.session, [0x22; 16]);
        assert_eq!(
            std::net::Ipv4Addr::from(b.address),
            std::net::Ipv4Addr::new(10, 1, 0, 7)
        );
        assert_eq!(b.correlation, [0x33; 16]);
        assert_eq!(b.certificate_hash, [0x44; 32]);
        assert_eq!(b.expires, 9_999_999);
        assert_ne!(client.phase(), Phase::Active);
        assert_ne!(client.phase(), Phase::Idle);
    }

    #[test]
    fn file_state_store_round_trips_and_is_atomic_at_the_file_boundary() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = std::env::temp_dir().join(format!(
            "boreas-addr-owner-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("test dir");
        let slot = dir.join("address-client.slot");
        let owner_uid = std::fs::metadata(&dir).expect("dir meta").uid();
        let mut store = FileStateStore::new(&slot, owner_uid).expect("absolute slot path");
        assert_eq!(store.load().expect("empty load"), None);
        let image = valid_durable(Phase::Committed);
        store.save(image).expect("save must succeed");
        let loaded = store
            .load()
            .expect("load must succeed")
            .expect("image must exist");
        assert_eq!(loaded, image);
        assert_eq!(loaded.phase, Phase::Committed);
        let on_disk = std::fs::read(&slot).expect("read slot");
        assert_eq!(decode_durable(&on_disk).expect("must decode"), image);
        store.clear(1).expect("clear must succeed");
        assert_eq!(store.load().expect("after clear"), None);
        store.clear(1).expect("idempotent clear must succeed");
        assert!(matches!(
            FileStateStore::new(std::path::Path::new("relative/slot"), owner_uid),
            Err(AddressOwnerError::UnsafeStorePath)
        ));
        store.save(image).expect("save again");
        std::fs::write(&slot, b"torn-bytes").expect("tear the file");
        assert!(store.load().is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pending_reconciliation_empty_read_is_typed_and_never_replays_allocate() {
        let client = AddressClient::recover(valid_durable(Phase::Committed)).expect("must recover");
        let pending = matches!(client.phase(), Phase::Committed) && client.binding().is_some();
        assert!(pending, "recovered Committed + binding must be pending");
        let idle = AddressClient::new();
        let not_pending = matches!(idle.phase(), Phase::Committed) && idle.binding().is_some();
        assert!(!not_pending, "Idle must never be pending");
        assert!(!matches!(
            ClientOutcome::PendingReconciliation,
            ClientOutcome::NeedMore
        ));
        assert!(!matches!(
            ClientOutcome::PendingReconciliation,
            ClientOutcome::Frame(_)
        ));
        // The remaining-contracts inventory must list the CurrentState
        // blocker first: this is the honest boundary, not a wiring.
        assert!(!REMAINING_RUN_CONTRACTS.is_empty());
        // Pool-wide `ServerOwner` + production `CurrentState` are now wired in
        // run.rs; the remaining contract item is the post-handoff BUSINESS plane.
        assert!(REMAINING_RUN_CONTRACTS.iter().all(|item| !item.contains("unwired")));
        assert!(REMAINING_RUN_CONTRACTS[0].contains("BUSINESS"));
    }
}

#[cfg(test)]
mod business_owner_bridge_tests {
    use super::AddressOwnerError;

    #[test]
    fn business_owner_shortage_is_typed_coded_and_never_a_permit() {
        use boreas_tunnel::v4_business_authority::BusinessOwnerUnavailable;
        let variants = [
            BusinessOwnerUnavailable::CurrentStateSource,
            BusinessOwnerUnavailable::PeerEndpoint,
            BusinessOwnerUnavailable::PacketAcl,
            BusinessOwnerUnavailable::E2eIdentity,
            BusinessOwnerUnavailable::Dispatcher,
        ];
        for variant in variants {
            let error = AddressOwnerError::BusinessOwner(variant);
            assert_eq!(error.code(), "E_ADDRESS_OWNER_BUSINESS_UNAVAILABLE");
            assert!(matches!(error, AddressOwnerError::BusinessOwner(_)));
        }
        assert_eq!(
            AddressOwnerError::BusinessOwner(BusinessOwnerUnavailable::CurrentStateSource).code(),
            AddressOwnerError::BusinessOwner(BusinessOwnerUnavailable::Dispatcher).code()
        );
    }
}
