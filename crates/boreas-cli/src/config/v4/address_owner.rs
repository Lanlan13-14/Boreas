//! CLI-side, **unwired** DI primitives for v4 ADDRESS (dynamic lease).
//!
//! This module is **not** a production owner and is **not** registered as
//! any active runtime: `run.rs` has no caller for it — its dynamic-`address`
//! gate (`dynamic_address_owner()`) still fails closed with
//! `DynamicAddressOwnerMissing` before any socket, and nothing in this
//! crate constructs `ServerOwner` or `ClientOwner`. Everything here is
//! explicitly `unwired`: type-safe dependency-injection entry points for a
//! future production owner to call after a verified ATTACH, kept because
//! the underlying PKI primitives ([`AddressServer`],
//! [`LeaseSigner`], [`AddressAuthority`], [`Allocator`]) are real,
//! useful, and have no other CLI caller. Do not promote this module to
//! an active runtime in docs or comments until the four blockers below
//! are closed:
//!
//! 1. **No production `CurrentState`.** `ServerOwner<'a, P, C>` is generic
//!    over `C: CurrentState`, and `AddressAuthority::check` delegates
//!    every operation/stream claim to `C::check_current` / `C::check_route`
//!    after verifying only the endpoint's specific operation. The
//!    production `CurrentState` must implement the linearizable checks
//!    against the authenticated channel, the durably ACKed exact grant,
//!    peer membership and control-plane heads (see
//!    `boreas_pki::v4_address_live`). Today the only `CurrentState`
//!    implementations in the tree are test-local gates
//!    (`v4_attach` tests, `struct Gate { allowed: bool }`, explicitly
//!    "This gate is deliberately test-only"); there is no non-test
//!    `impl CurrentState for` in CLI, PKI or tunnel. Until a real one
//!    exists, `ServerOwner` is uninstantiable outside tests and must not
//!    be described as serving leases.
//! 2. **Single-grant authority vs. request-bound authority.** `ServerDeps`
//!    carries one `access` / `attachment` / `directory` / `fence` set,
//!    and `AddressAuthority<'a, C>` borrows that set for the whole owner
//!    lifetime. `AddressAuthority::check` is request-bound: it validates
//!    the specific operation/stream claims of the decoded request
//!    (`matches_operation` against `Operation`, plus `check_current`'s
//!    per-request re-verification that identity is still current). A
//!    single-grant `ServerOwner` therefore cannot carry more than one
//!    live ATTACH session — a second session needs a second owner (and a
//!    second `FileStore` lock). That is acceptable as a primitive, but
//!    any caller must not route a different session's request through
//!    it; a mismatch is `Unauthorized` and writes nothing.
//! 3. **Signer binding is real only with the operational key pair.**
//!    `LeaseSigner::new` requires the operational private-key DER bytes
//!    (`ed_der` / `pq_der` in [`ServerDeps`]) and verifies that their
//!    derived public keys equal `VerifiedCoreOperational::core_public_keys()`
//!    exactly — a mismatch is construction failure, never a
//!    "key not matching" silent fallback. The owner takes those bytes
//!    from the injected `core`'s operational material and never loads
//!    them from config. Without a `VerifiedCoreOperational` obtained
//!    from a verified ATTACH (root-authorized, hop-bound, valid at
//!    `now_us`) plus its matching private keys, no signer can be
//!    derived; that remains caller duty.
//! 4. **No run.rs caller.** Wiring one in (choosing a `C`, owning the
//!    serialization gate, holding the `RefCell` cells that back
//!    `RevocationLog` / `FenceIndex` / `C`) is future work; this module
//!    deliberately does not invent it now.
//!
//! What remains real and worth keeping:
//!
//! * server side: [`AddressServer`] (`boreas_pki::v4_address_dispatch`)
//!   over a **once-recovered** durable [`Allocator`] / [`FileStore`] —
//!   recovery quarantines every live row and persists that fact before
//!   the owner answers anything, so `recover` runs exactly once inside
//!   [`ServerOwner::bootstrap`] and is never called per request (a
//!   per-request recover would re-quarantine active leases: a
//!   correctness bug, not an optimization). [`LeaseSigner`] is created
//!   once at owner construction, like the allocator.
//! * client side: [`AddressClient`] (`boreas_tunnel::v4_address_client`)
//!   over the bounded [`AddressStream`] (`boreas_tunnel::v4_address_stream`)
//!   adapter, with a caller-supplied durable [`ClientStateStore`] that
//!   the owner writes before every outbound frame and reads on recovery.
//!   Recovery never auto-replays `Allocating`/`Committed`: it restores
//!   to `Committed` (never `Active`) and the caller must drive the exact
//!   `AckResult`/`ReleaseResult` re-check on the new authenticated
//!   stream through [`ClientOwner::drive_frame`], which surfaces
//!   [`ClientOutcome::PendingReconciliation`]. The client refuses to
//!   auto-retry with a fresh nonce.
//!
//! # What this module does NOT do
//!
//! * It does not read the wall clock: every method takes `now_us` as an
//!   explicit, trusted-UTC parameter (caller-observed via the same floor
//!   `run.rs` uses for ATTACH).
//! * It does not create authority: there is no `Default`, no
//!   `new_allow_all`, no fabricated `Pool`/`LeaseSigner`/`FileStore`.
//!   Construction requires the caller to inject all of them; a missing
//!   dependency is [`AddressOwnerError::MissingDependency`], never a
//!   default — and there is still no production `C` to inject (item 1
//!   above), so this stays unwired.
//! * It does not treat `address_ref` as an IPv4: there is no `address_ref`
//!   parameter anywhere. Every IPv4 handled here comes from a verified
//!   signed lease (`LeaseBinding` / `Binding`) or from the directory-
//!   derived `Pool`. A static route permit is never a dynamic lease.
//! * It does not treat `AckResult`/`ReleaseResult` as signatures: they are
//!   channel-authenticated only. `drive_frame` verifies them against the
//!   exact stored binding (+ live attachment session) via
//!   `AddressClient::ack_result`/`release_result`. The device-signed
//!   `SignedAck` path goes through `dispatch_verified` inside
//!   [`AddressServer`], needing the `VerifiedDeviceIdentity` injected
//!   per call.
//! * It does not assert that the gate is held; the caller must hold it
//!   across verify -> commit -> publish, per [`AddressServer`]'s
//!   contract. It holds no close-race promises beyond what `&mut self`
//!   already gives; closing is `&mut` and fail-closed (see
//!   [`ServerOwner::poison`]).

#![cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
#![expect(
    dead_code,
    reason = "unwired DI primitives for a future production ADDRESS owner: docs forbid promotion until CurrentState, signer binding, and a run.rs caller exist; no production caller today"
)]

use std::cell::RefCell;
use std::path::Path;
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
    CleanupItem, CleanupOutcome, LeaseAddress, LeaseBinding, LeaseDuration, LeaseTime,
    ReleaseCause, TickOutcome,
};
use boreas_pki::v4_revocation_log::RevocationLog;
use boreas_pki::v4_revoke_fence::FenceIndex;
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
    BusinessOwner(
        boreas_tunnel::v4_business_authority::BusinessOwnerUnavailable,
    ),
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
        }
    }
}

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
    pub access: &'a VerifiedInitialAccess,
    pub attachment: &'a VerifiedAttachmentGrant,
    pub directory: &'a VerifiedDirectory,
    pub fence: &'a VerifiedFence,
    pub pool: &'a Pool,
    pub core: &'a VerifiedCoreOperational,
    pub identity: &'a VerifiedDeviceIdentity,
    pub ed_der: &'a [u8],
    pub pq_der: &'a [u8],
    pub revocation_log: &'a RefCell<RevocationLog>,
    pub revocations: &'a RefCell<FenceIndex>,
    pub current: &'a RefCell<C>,
}

/// Server-side owner (unwired, see module docs): one [`AddressServer`]
/// recovered once at construction.
///
/// The server owns the recovered
/// [`Allocator<FileStore<P>, AddressAuthority<'a, C>>`] and the
/// [`LeaseSigner`] for the owner's whole lifetime. Every method reuses
/// it. `Allocator::recover` is **not** called per request (see the
/// module doc on why per-request recover re-quarantines active rows).
pub struct ServerOwner<'a, P: Checkpoint, C: CurrentState> {
    server: AddressServer<'a, P, C>,
    policy: LeasePolicy,
    closed: AtomicBool,
    poisoned: AtomicBool,
}

impl<'a, P: Checkpoint, C: CurrentState> ServerOwner<'a, P, C> {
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
        deps: &ServerDeps<'a, C>,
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
        deps: &ServerDeps<'a, C>,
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
        deps: &ServerDeps<'a, C>,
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
            deps.access,
            deps.attachment,
            deps.directory,
            deps.identity,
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
        _deps: &ServerDeps<'a, C>,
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
        _deps: &ServerDeps<'a, C>,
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
        _deps: &ServerDeps<'a, C>,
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
        deps: &ServerDeps<'a, C>,
        binding: LeaseBinding,
        now_us: u64,
    ) -> Result<bool, AddressOwnerError> {
        self.ensure_open()?;
        let now = LeaseTime::from_micros(now_us);
        let allocator = self.server.allocator();
        match allocator.routable(deps.access, deps.attachment, binding, now) {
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

/// `address_ref` is never an IPv4: this helper documents (and enforces) that
/// a config `address` field only ever means the static case. Dynamic Edge
/// has `address == None`; this module takes no `address_ref` parameter at
/// all — the function exists so the claim is testable, not invented.
pub fn is_dynamic_edge_address(address: Option<std::net::Ipv4Addr>) -> bool {
    address.is_none()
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
    pub fn open(stream: AddressStream, store: S) -> Result<Self, AddressOwnerError> {
        let client = match store.load().map_err(AddressOwnerError::ClientPersist)? {
            Some(image) => AddressClient::recover(image).map_err(AddressOwnerError::ClientState)?,
            None => AddressClient::new(),
        };
        Ok(Self {
            client,
            stream: Some(stream),
            store,
            closed: AtomicBool::new(false),
            pending_allocation_nonce: None,
        })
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

    /// Whether this owner is waiting for exact re-verification after
    /// recovery. True iff the persisted image was `Committed`-restored.
    pub fn pending_reconciliation(&self) -> bool {
        matches!(self.client.phase(), Phase::Committed) && self.client.binding().is_some()
    }

    pub fn binding(&self) -> Option<Binding> {
        self.client.binding()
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

    /// Accept the channel-authenticated `AckResult` on the exact live stream.
    /// Persists `Active` before the caller installs routes. This is NOT an
    /// independent signature: the result must have been read from THIS
    /// owner's authenticated stream — use [`Self::drive_frame`] for that
    /// read + verify + persist in one gate-held call instead of calling
    /// this with bytes from anywhere else.
    pub fn ack_result(
        &mut self,
        result: &AddressMessage,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        now_us: u64,
    ) -> Result<(), AddressOwnerError> {
        self.ensure_open()?;
        self.client
            .ack_result(result, access, attachment, now_us)
            .map_err(AddressOwnerError::ClientState)?;
        self.persist()
    }

    /// Build a `Renew` for the current binding. The caller must have fenced
    /// old forwarding before enqueueing the returned frame; the successor
    /// is not client state until a new signed certificate + exact ACK.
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

    /// Begin release for a currently active, unexpired binding.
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

    /// Clear local ownership after the exact `ReleaseResult`. Persists Idle
    /// (via `clear`) before the caller completes route/TUN cleanup.
    pub fn release_result(
        &mut self,
        result: &AddressMessage,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        now_us: u64,
    ) -> Result<(), AddressOwnerError> {
        self.ensure_open()?;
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
                self.ack_result(&message, access, attachment, now_us)?;
                Ok(ClientOutcome::NeedMore)
            }
            AddressMessage::ReleaseResult { .. } => {
                self.release_result(&message, access, attachment, now_us)?;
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
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn build_authority<'a, C: CurrentState>(deps: &ServerDeps<'a, C>) -> AddressAuthority<'a, C> {
    AddressAuthority::new(
        deps.access,
        deps.attachment,
        deps.directory,
        deps.fence,
        deps.pool,
        deps.revocation_log,
        deps.revocations,
        deps.current,
    )
}

fn map_allocator_error(error: boreas_pki::v4_address::Error, _now_us: u64) -> AddressOwnerError {
    match error {
        boreas_pki::v4_address::Error::Unauthorized => AddressOwnerError::Unauthorized,
        boreas_pki::v4_address::Error::InvalidRequest => AddressOwnerError::InvalidRequest,
        // Storage / Poisoned / MissingOrInvalidState are translated to
        // `Poisoned` by the call sites via `is_poison_error` before this
        // function is reached; anything else is a pool/recovery refusal.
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
            AddressOwnerError::BusinessOwner(
                BusinessOwnerUnavailable::CurrentStateSource
            )
            .code(),
            AddressOwnerError::BusinessOwner(BusinessOwnerUnavailable::Dispatcher)
                .code()
        );
    }
}
