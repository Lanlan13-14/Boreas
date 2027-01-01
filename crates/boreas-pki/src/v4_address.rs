//! Bounded dynamic-address orchestration, separate from wire and OS routing.
//!
//! The store and live-authority adapters are *security boundaries*, not mock
//! implementations. `DurableStore` must hold an exclusive allocator fence for
//! its whole lifetime and atomically commit the complete snapshot. Single-host
//! local storage assumes no whole-storage rollback or second host; multi-host
//! use needs an independent trusted remote fence and anti-rollback checkpoint.
//! Return an error on uncertainty; never use a volatile map in production. Likewise
//! `LiveAuthority` must consult the reconciled revocation/attachment ledger and
//! authenticate the exact transaction on the bound live channel. The static
//! path can use the same authorization check without enabling DHCP.
//!
//! File storage, local single-host checkpoint, signed directory/fence, lease
//! signatures and a bounded dispatcher are available. They are not wired to a
//! running service. Production still needs a real current-state adapter, trusted
//! reconciliation, data-plane/queue fencing and node propagation. Local storage
//! cannot establish cross-host exclusivity or survive whole-storage rollback.

#![forbid(unsafe_code)]

use crate::{
    v4_access::{AccessCapabilities, VerifiedInitialAccess},
    v4_attach::VerifiedAttachmentGrant,
    v4_lease::{
        AckOutcome, AddressLease, AllocationRequest, AllocatorContext, CleanupItem, CleanupOutcome,
        CommitOutcome, LeaseAck, LeaseAddress, LeaseBinding, LeaseDuration, LeaseEpoch, LeaseError,
        LeaseId, LeaseRecord, LeaseState, LeaseTime, ReleaseCause, RequestNonce, SessionId,
        TickOutcome,
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

/// Absolute cap, independent of remote requests.
pub const MAX_POOL_ADDRESSES: usize = 4096;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Pool {
    context: AllocatorContext,
    addresses: Vec<LeaseAddress>,
    static_reservations: Vec<LeaseAddress>,
}

impl Pool {
    /// Addresses and static reservations must be independently authorized and
    /// complete. Their exact sorted contents are bound into the durable image.
    /// This conservative version rejects all static/dynamic overlap, including
    /// an inactive static reservation; pool reconfiguration needs an explicit
    /// fenced migration, not a restart with a different list.
    pub fn new(
        context: AllocatorContext,
        mut addresses: Vec<LeaseAddress>,
        mut static_reservations: Vec<LeaseAddress>,
    ) -> Result<Self, Error> {
        if addresses.is_empty()
            || addresses.len() > MAX_POOL_ADDRESSES
            || static_reservations.len() > MAX_POOL_ADDRESSES
        {
            return Err(Error::InvalidPool);
        }
        addresses.sort_unstable();
        static_reservations.sort_unstable();
        if addresses.windows(2).any(|w| w[0] == w[1])
            || static_reservations.windows(2).any(|w| w[0] == w[1])
            || addresses
                .iter()
                .any(|a| static_reservations.binary_search(a).is_ok())
            || context.net().as_bytes() == &[0; 16]
        {
            return Err(Error::InvalidPool);
        }
        Ok(Self {
            context,
            addresses,
            static_reservations,
        })
    }
    pub fn context(&self) -> AllocatorContext {
        self.context
    }
    pub fn addresses(&self) -> &[LeaseAddress] {
        &self.addresses
    }
    pub fn static_reservations(&self) -> &[LeaseAddress] {
        &self.static_reservations
    }
}

/// Reuse of either identifier remains forbidden even after cleanup and restart.
/// At capacity the allocator fails closed; migration requires a new fenced epoch.
pub const MAX_REPLAY_ENTRIES: usize = 32768;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplayEntry {
    pub nonce: RequestNonce,
    pub lease_id: LeaseId,
    pub initial_epoch: LeaseEpoch,
}

/// The entire allocator image. Persist all fields, including free-row epoch
/// watermarks; a partial/missing image is not an empty pool.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub pool: Pool,
    /// Pool-wide trusted UTC watermark, including read-only authorization checks.
    pub clock_floor: LeaseTime,
    pub rows: Vec<LeaseRecord>,
    /// Exact signed envelope per live binding. Never reconstruct randomized PQ signatures.
    pub certificates: Vec<Option<Vec<u8>>>,
    pub replay: Vec<ReplayEntry>,
}

impl Snapshot {
    /// ONLY for a separately authorized first-time provisioning transaction.
    /// Its timestamp and every subsequent `now` must come from a trusted UTC
    /// clock with persistent anti-rollback. Never call this as a fallback for
    /// missing, corrupt or rolled-back state.
    pub fn initial(pool: Pool, now: LeaseTime) -> Self {
        let rows = pool
            .addresses
            .iter()
            .map(|a| AddressLease::new(pool.context, *a, now).record())
            .collect();
        let certificates = vec![None; pool.addresses.len()];
        Self {
            pool,
            clock_floor: now,
            rows,
            certificates,
            replay: Vec::new(),
        }
    }
}

/// Implementations must exclusively fence every possible writer, reject missing
/// or corrupt state and perform atomic durable replacement. For local-only
/// deployments whole-storage rollback and cross-host access must be excluded by
/// deployment; otherwise independent remote anti-rollback and fencing are needed.
/// An error may mean the replacement reached disk: the runtime
/// poisons itself and requires a fresh exclusive open and recovery.
pub trait DurableStore {
    /// Validate size before decoding or allocating. No absence-to-empty fallback.
    fn load(&mut self) -> Result<Snapshot, StoreError>;
    /// Non-zero token from an independent monotone, globally exclusive owner
    /// fence. A remote implementation must acquire it before open and reject
    /// every operation after a newer owner token is issued.
    fn owner_fencing_token(&mut self) -> Result<u64, StoreError>;
    /// Verify the distributed fence and the authenticated durable head now;
    /// even a repeated timestamp or read-only forwarding check must call this.
    fn verify_fence(&mut self) -> Result<(), StoreError>;
    /// An error includes indeterminate durability and must never be retried in-place.
    fn commit(&mut self, image: &Snapshot) -> Result<(), StoreError>;
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StoreError;

/// A check is required for every command and every ownership query, not just
/// once at session setup. Static operations need ATTACH, not ADDRESS;
/// both data-forwarding variants independently require BUSINESS.
#[derive(Clone, Copy, Debug)]
pub enum Operation {
    Static(crate::v4_static::PermitRequest),
    /// Static permit use still requires the separately verified current permit;
    /// the authority adapter must verify the complete request and live channel.
    StaticRoute(crate::v4_static::PermitRequest),
    Allocate {
        nonce: RequestNonce,
        lease_id: LeaseId,
    },
    Acknowledge {
        binding: LeaseBinding,
        ack: LeaseAck,
    },
    Renew(LeaseBinding),
    /// Sign only an exact committed lease after the live channel is checked.
    Issue(LeaseBinding),
    Release(LeaseBinding),
    Route(LeaseBinding),
}

/// Production implementation must ensure revocation reconciliation is complete,
/// the access/identity are not revoked, this exact attachment is durably ACKed
/// and current, the channel is still open and authenticated, and the exact
/// operation (including ACK/RELEASE) was authenticated on that channel.
/// The result is not cached. An adapter which merely returns `Ok(())` is not an
/// authority and must never be used in production.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorityRejected;

pub trait LiveAuthority {
    fn check(
        &mut self,
        attachment: &VerifiedAttachmentGrant,
        operation: Operation,
        now: LeaseTime,
    ) -> Result<(), AuthorityRejected>;

    /// Bind signing/revalidation inputs to the same verified pool authority
    /// that created this allocator. The default is deny: generic/test gates do
    /// not silently bless a caller-supplied directory.
    fn directory_matches(
        &self,
        _directory: &crate::v4_address_directory::VerifiedDirectory,
        _pool: &Pool,
        _now: LeaseTime,
    ) -> bool {
        false
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPool,
    PoolChanged,
    MissingOrInvalidState,
    Storage,
    Poisoned,
    Unauthorized,
    InvalidRequest,
    Exhausted,
    Duplicate,
    NotFound,
    Lease(LeaseError),
}
impl From<LeaseError> for Error {
    fn from(value: LeaseError) -> Self {
        Self::Lease(value)
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}

/// Shared authorization gate for static and dynamic address branches.
/// Initial device access is currently the only access token supported here;
/// group or reauthorization credentials must not be coerced into this type.
/// For static requests this gate is only one prerequisite: independently verify
/// the assignment and persist/recover the static permit ledger before issuance.
pub fn authorize<A: LiveAuthority>(
    authority: &mut A,
    access: &VerifiedInitialAccess,
    attachment: &VerifiedAttachmentGrant,
    op: Operation,
    now: LeaseTime,
) -> Result<(), Error> {
    let n = now.micros();
    if let Operation::Static(request) | Operation::StaticRoute(request) = op
        && (request.session_id != attachment.session_id().as_bytes()
            || request.identity_generation != attachment.identity_generation()
            || request.access_epoch != attachment.access_epoch()
            || request.attach_epoch != attachment.attach_epoch()
            || request.anchor_generation != attachment.target_core_generation()
            || request.instance_id.is_some())
    {
        return Err(Error::Unauthorized);
    }
    if !access.authorizes_attachment(
        n,
        attachment.net_id(),
        attachment.device_id(),
        attachment.identity_generation(),
        attachment.access_epoch(),
        attachment.target_core_id(),
        attachment.target_core_generation(),
    ) || !access.grants(AccessCapabilities::ATTACH)
        || (!matches!(op, Operation::Static(_) | Operation::StaticRoute(_))
            && !access.grants(AccessCapabilities::ADDRESS))
        || (matches!(op, Operation::Route(_) | Operation::StaticRoute(_))
            && !access.grants(AccessCapabilities::BUSINESS))
        || access.root_fingerprint() != attachment.root_fingerprint()
        || access.policy_digest() != attachment.policy_digest()
        || n < attachment.validity().0
        || n >= attachment.validity().1
    {
        return Err(Error::Unauthorized);
    }
    authority
        .check(attachment, op, now)
        .map_err(|_| Error::Unauthorized)
}

/// Single-writer allocator. No operation publishes a result before commit.
/// All times must be trusted UTC microseconds with persistent rollback detection;
/// callers must serialize revocation, authorization and data-plane fencing with
/// this allocator, and fail closed if the shared clock or ledger is unavailable.
pub struct Allocator<S: DurableStore, A: LiveAuthority> {
    store: S,
    authority: A,
    pool: Pool,
    rows: Vec<AddressLease>,
    certificates: Vec<Option<Vec<u8>>>,
    replay: Vec<ReplayEntry>,
    poisoned: bool,
    clock_floor: LeaseTime,
    owner_fencing_token: u64,
}

impl<S: DurableStore, A: LiveAuthority> Allocator<S, A> {
    /// Reopen an existing image only. Recovery quarantines all old live sessions
    /// and persists that fact before the allocator can answer any request.
    pub fn recover(
        mut store: S,
        authority: A,
        expected: Pool,
        now: LeaseTime,
    ) -> Result<Self, Error> {
        let image = store.load().map_err(|_| Error::Storage)?;
        let owner_fencing_token = store.owner_fencing_token().map_err(|_| Error::Storage)?;
        if owner_fencing_token == 0 { return Err(Error::MissingOrInvalidState); }
        if image.pool != expected {
            return Err(Error::PoolChanged);
        }
        if image.rows.len() != expected.addresses.len()
            || image.certificates.len() != image.rows.len()
            || now < image.clock_floor
            || image
                .rows
                .iter()
                .any(|row| row.observed > image.clock_floor)
        {
            return Err(Error::MissingOrInvalidState);
        }
        let mut replay_nonces = BTreeMap::new();
        let mut replay_ids = BTreeSet::new();
        if image.replay.len() > MAX_REPLAY_ENTRIES
            || image.replay.iter().any(|entry| {
                entry.nonce.as_bytes() == &[0; 16]
                    || entry.lease_id.as_bytes() == &[0; 16]
                    || replay_nonces
                        .insert(entry.nonce, (entry.lease_id, entry.initial_epoch))
                        .is_some()
                    || !replay_ids.insert(*entry.lease_id.as_bytes())
            })
            || image.rows.iter().filter_map(|r| r.live).any(|live| {
                !matches!(replay_nonces.get(&live.request), Some((id, epoch))
                    if *id == live.binding.lease_id() && *epoch <= live.binding.lease_epoch())
            })
        {
            return Err(Error::MissingOrInvalidState);
        }
        let mut rows = Vec::with_capacity(image.rows.len());
        let mut sessions = BTreeSet::new();
        let mut ids = BTreeSet::new();
        let mut nonces = BTreeSet::new();
        for (record, expected_address) in image.rows.iter().zip(&expected.addresses) {
            if record.address != *expected_address {
                return Err(Error::MissingOrInvalidState);
            }
            if let Some(live) = record.live
                && ((!matches!(
                    live.phase,
                    crate::v4_lease::LeasePhase::Quarantined { .. }
                ) && !sessions.insert(*live.binding.session_id().as_bytes()))
                    || !ids.insert(*live.binding.lease_id().as_bytes())
                    || !nonces.insert(*live.request.as_bytes())
                    || live.binding.session_id().as_bytes() == &[0; 16]
                    || live.binding.lease_id().as_bytes() == &[0; 16]
                    || live.request.as_bytes() == &[0; 16])
            {
                return Err(Error::MissingOrInvalidState);
            }
            rows.push(
                AddressLease::recover(*record, expected.context, now)
                    .map_err(|_| Error::MissingOrInvalidState)?,
            );
        }
        let recovered = Snapshot {
            pool: expected.clone(),
            clock_floor: now,
            rows: rows.iter().map(AddressLease::record).collect(),
            certificates: vec![None; rows.len()],
            replay: image.replay,
        };
        store.commit(&recovered).map_err(|_| Error::Storage)?;
        Ok(Self {
            store,
            authority,
            pool: expected,
            certificates: recovered.certificates,
            replay: recovered.replay,
            rows,
            poisoned: false,
            clock_floor: now,
            owner_fencing_token,
        })
    }

    /// Mutable access is for the serialized runtime to bind a decoded request.
    /// It must never be used to replace live authorization with a cached grant.
    pub(crate) fn authority_mut(&mut self) -> &mut A { &mut self.authority }

    pub fn pool(&self) -> &Pool { &self.pool }

    pub(crate) fn observe_for_dispatch(&mut self, now: LeaseTime) -> Result<(), Error> {
        self.observe_clock(now)
    }

    /// Check the owner fence and anti-rollback clock without writing a
    /// watermark. Atomic operations fold a newer clock into their own snapshot.
    pub(crate) fn stage_for_dispatch(&mut self, now: LeaseTime) -> Result<(), Error> {
        self.stage_clock(now)
    }

    /// Fence, anti-rollback, then durably advance the watermark when `now` is
    /// newer. An earlier time poisons. Callers that can still fail after
    /// authorization, such as renew, use [`Self::authorize_at`] instead and fold
    /// the watermark into their own snapshot so a refusal writes nothing.
    fn observe_clock(&mut self, now: LeaseTime) -> Result<(), Error> {
        self.stage_clock(now)?;
        if now > self.clock_floor {
            let image = Snapshot {
                pool: self.pool.clone(),
                clock_floor: now,
                rows: self.rows.iter().map(AddressLease::record).collect(),
                certificates: self.certificates.clone(),
                replay: self.replay.clone(),
            };
            self.persist_snapshot(image)?;
        }
        Ok(())
    }

    /// Validate the fence and monotonic clock without publishing `now`.
    fn stage_clock(&mut self, now: LeaseTime) -> Result<(), Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        let store_token = self.store.owner_fencing_token().map_err(|_| Error::Storage);
        if store_token.is_err()
            || self.owner_fencing_token == 0
            || store_token.map(|t| t != self.owner_fencing_token).unwrap_or(false)
            || self.store.verify_fence().is_err()
        {
            self.poisoned = true;
            return Err(Error::Storage);
        }
        if now < self.clock_floor {
            self.poisoned = true;
            return Err(Error::Lease(LeaseError::ClockWentBackwards));
        }
        Ok(())
    }

    /// Same authorization as [`Self::check`], but a newer clock watermark stays
    /// uncommitted until the caller persists one complete image.
    fn authorize_at(
        &mut self,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        op: Operation,
        now: LeaseTime,
    ) -> Result<SessionId, Error> {
        self.stage_clock(now)?;
        if attachment.net_id() != *self.pool.context.net().as_bytes()
            || attachment.target_core_id() != self.pool.context.core().id()
        {
            return Err(Error::Unauthorized);
        }
        authorize(&mut self.authority, access, attachment, op, now)?;
        Ok(SessionId::from_bytes(attachment.session_id().as_bytes()))
    }

    fn check(
        &mut self,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        op: Operation,
        now: LeaseTime,
    ) -> Result<SessionId, Error> {
        self.observe_clock(now)?;
        if attachment.net_id() != *self.pool.context.net().as_bytes()
            || attachment.target_core_id() != self.pool.context.core().id()
        {
            return Err(Error::Unauthorized);
        }
        authorize(&mut self.authority, access, attachment, op, now)?;
        Ok(SessionId::from_bytes(attachment.session_id().as_bytes()))
    }
    fn transact<T>(
        &mut self,
        index: usize,
        f: impl FnOnce(&mut AddressLease) -> Result<T, LeaseError>,
    ) -> Result<T, Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        let mut staged = self.rows[index].staged_copy();
        let result = f(&mut staged)?;
        let mut records: Vec<_> = self.rows.iter().map(AddressLease::record).collect();
        records[index] = staged.record();
        let mut certificates = self.certificates.clone();
        let mut replay = self.replay.clone();
        if self.rows[index].binding().is_none()
            && let Some(live) = records[index].live
        {
            if replay.len() >= MAX_REPLAY_ENTRIES
                || replay
                    .iter()
                    .any(|e| e.nonce == live.request || e.lease_id == live.binding.lease_id())
            {
                return Err(Error::Duplicate);
            }
            replay.push(ReplayEntry {
                nonce: live.request,
                lease_id: live.binding.lease_id(),
                initial_epoch: live.binding.lease_epoch(),
            });
        }
        if staged.binding() != self.rows[index].binding()
            || !matches!(
                staged.state(),
                LeaseState::Committed { .. } | LeaseState::Active { .. }
            )
        {
            certificates[index] = None;
        }
        self.persist_snapshot(Snapshot {
            pool: self.pool.clone(),
            clock_floor: self.clock_floor,
            rows: records,
            certificates,
            replay,
        })?;
        self.rows[index] = staged;
        Ok(result)
    }

    /// Atomically persist one complete canonical ledger image and verify the
    /// exclusive allocator fence before allowing its staged state to publish.
    /// Fence failure poisons and leaves the previous in-memory certificates
    /// unpublished. The store may already hold the image; recovery is required.
    fn persist_snapshot(&mut self, mut image: Snapshot) -> Result<(), Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        if self.store.commit(&image).is_err() || self.store.verify_fence().is_err() {
            self.poisoned = true;
            return Err(Error::Storage);
        }
        self.certificates = std::mem::take(&mut image.certificates);
        self.replay = std::mem::take(&mut image.replay);
        self.clock_floor = image.clock_floor;
        Ok(())
    }

    /// A directory that is not the pool's verified authority is refused before
    /// any lease bytes are signed or stored. The trait default is deny.
    fn reject_unbound_directory(
        &self,
        directory: &crate::v4_address_directory::VerifiedDirectory,
        now: LeaseTime,
    ) -> Result<(), Error> {
        if self.authority.directory_matches(directory, &self.pool, now) {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    }
    fn index(&self, address: LeaseAddress) -> Result<usize, Error> {
        self.pool
            .addresses
            .binary_search(&address)
            .map_err(|_| Error::NotFound)
    }
    fn exact(&self, session: SessionId, binding: LeaseBinding) -> Result<usize, Error> {
        let i = self.index(binding.address())?;
        if binding.session_id() != session || self.rows[i].binding() != Some(binding) {
            return Err(Error::Unauthorized);
        }
        Ok(i)
    }

    /// ADDRESS Allocate contains only a nonce. A newly generated random id is
    /// used only for a new request; retransmissions reuse the committed id.
    /// `fresh_id` must be generated by a CSPRNG and must never be zero.
    pub fn allocate_request(
        &mut self,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        nonce: RequestNonce,
        fresh_id: LeaseId,
        now: LeaseTime,
    ) -> Result<(LeaseBinding, CommitOutcome), Error> {
        let id = self
            .rows
            .iter()
            .filter_map(|row| row.record().live)
            .find(|live| live.request == nonce)
            .map_or(fresh_id, |live| live.binding.lease_id());
        self.allocate(access, attachment, nonce, id, now)
    }

    /// Caller supplies a globally unique, cryptographically random nonzero lease
    /// id. Exact retries return the existing decision; no second address may be
    /// consumed by the same live session or same nonce with different data.
    pub fn allocate(
        &mut self,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        nonce: RequestNonce,
        lease_id: LeaseId,
        now: LeaseTime,
    ) -> Result<(LeaseBinding, CommitOutcome), Error> {
        let session = self.check(
            access,
            attachment,
            Operation::Allocate { nonce, lease_id },
            now,
        )?;
        if nonce.as_bytes() == &[0; 16] || lease_id.as_bytes() == &[0; 16] {
            return Err(Error::InvalidRequest);
        }
        for i in 0..self.rows.len() {
            let r = self.rows[i].record();
            if let Some(live) = r.live {
                if live.binding.session_id() == session && now < r.observed {
                    return Err(Error::Lease(LeaseError::ClockWentBackwards));
                }
                if live.binding.session_id() == session {
                    if live.request != nonce
                        || live.binding.lease_id() != lease_id
                        || !self.replay.iter().any(|e| {
                            e.nonce == nonce
                                && e.lease_id == lease_id
                                && e.initial_epoch == live.binding.lease_epoch()
                        })
                    {
                        return Err(Error::Duplicate);
                    }
                    match self.rows[i].state() {
                        LeaseState::Committed { ack_deadline, .. } if now < ack_deadline => {}
                        LeaseState::Active {
                            expires,
                            acknowledged: true,
                            ..
                        } if now < expires => {}
                        _ => return Err(Error::InvalidRequest),
                    }
                    let request = AllocationRequest::new(live.binding, nonce);
                    let outcome = self.transact(i, |m| m.commit(request, now))?;
                    return Ok((live.binding, outcome));
                }
                if live.binding.lease_id() == lease_id || live.request == nonce {
                    return Err(Error::Duplicate);
                }
            }
        }
        if self
            .replay
            .iter()
            .any(|e| e.nonce == nonce || e.lease_id == lease_id)
        {
            return Err(Error::Duplicate);
        }
        if self.replay.len() >= MAX_REPLAY_ENTRIES {
            return Err(Error::Exhausted);
        }
        let i = self
            .rows
            .iter()
            .position(AddressLease::is_free)
            .ok_or(Error::Exhausted)?;
        let epoch = match self.rows[i].highest_allocated() {
            Some(e) => e.successor().ok_or(Error::InvalidRequest)?,
            None => LeaseEpoch::new(1).ok_or(Error::InvalidRequest)?,
        };
        let binding = LeaseBinding::new(
            lease_id,
            session,
            self.pool.addresses[i],
            self.pool.context.core(),
            self.pool.context.epoch(),
            epoch,
        );
        let outcome =
            self.transact(i, |m| m.commit(AllocationRequest::new(binding, nonce), now))?;
        Ok((binding, outcome))
    }

    /// Handle a decoded authenticated ALLOCATE and return a canonical ASSIGN.
    /// The committed address row, global replay history, and exact dual-signed
    /// certificate are one durable snapshot transaction. No response is built
    /// or exposed until that transaction and the final store-fence check pass.
    /// The caller still owns stream framing, current-authority serialization,
    /// and publication/transport fencing.
    #[allow(
        clippy::too_many_arguments,
        reason = "independent live identity, signer, directory and request"
    )]
    pub fn assign_request(
        &mut self,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        directory: &crate::v4_address_directory::VerifiedDirectory,
        signer: &crate::v4_dynamic_lease::LeaseSigner,
        request: &boreas_proto::v4::address::Message,
        fresh_id: LeaseId,
        now: LeaseTime,
    ) -> Result<(LeaseBinding, boreas_proto::v4::address::Message), Error> {
        use boreas_proto::v4::address::Message;

        let nonce = match request {
            Message::Allocate { nonce } => RequestNonce::from_bytes(*nonce),
            _ => return Err(Error::InvalidRequest),
        };
        request.encode().map_err(|_| Error::InvalidRequest)?;
        let session = self.check(
            access,
            attachment,
            Operation::Allocate { nonce, lease_id: fresh_id },
            now,
        )?;
        if nonce.as_bytes() == &[0; 16] || fresh_id.as_bytes() == &[0; 16] {
            return Err(Error::InvalidRequest);
        }
        if !self.authority.directory_matches(directory, &self.pool, now) {
            return Err(Error::Unauthorized);
        }

        // Stage, but do not publish, a new row. A retry of the same live
        // session/nonce reuses its committed binding and never consumes another
        // address, even though the caller generated a different fresh ID.
        let mut existing = None;
        for (index, row) in self.rows.iter().enumerate() {
            let Some(live) = row.record().live else { continue };
            if live.binding.session_id() == session {
                if live.request != nonce {
                    return Err(Error::Duplicate);
                }
                if !self.replay.iter().any(|entry| {
                    entry.nonce == nonce
                        && entry.lease_id == live.binding.lease_id()
                        && entry.initial_epoch == live.binding.lease_epoch()
                }) {
                    return Err(Error::Duplicate);
                }
                existing = Some((index, live.binding));
                break;
            }
            if live.binding.lease_id() == fresh_id || live.request == nonce {
                return Err(Error::Duplicate);
            }
        }

        let mut staged_row = None;
        let allocation = if let Some((index, binding)) = existing {
            (index, binding)
        } else {
            if self.replay.len() >= MAX_REPLAY_ENTRIES
                || self.replay.iter().any(|entry| {
                    entry.nonce == nonce || entry.lease_id == fresh_id
                })
            {
                return Err(Error::Duplicate);
            }
            let index = self.rows.iter().position(AddressLease::is_free).ok_or(Error::Exhausted)?;
            let epoch = match self.rows[index].highest_allocated() {
                Some(value) => value.successor().ok_or(Error::InvalidRequest)?,
                None => LeaseEpoch::new(1).ok_or(Error::InvalidRequest)?,
            };
            let binding = LeaseBinding::new(
                fresh_id,
                session,
                self.pool.addresses[index],
                self.pool.context.core(),
                self.pool.context.epoch(),
                epoch,
            );
            let mut row = self.rows[index].staged_copy();
            row.commit(AllocationRequest::new(binding, nonce), now)?;
            staged_row = Some(row);
            (index, binding)
        };
        let (index, binding) = allocation;

        let state = staged_row.as_ref().map_or_else(
            || self.rows[index].state(),
            AddressLease::state,
        );
        let lease_limit = match state {
            LeaseState::Committed { ack_deadline, .. } => {
                if now >= ack_deadline {
                    return Err(Error::InvalidRequest);
                }
                ack_deadline
                    .micros()
                    .checked_sub(self.pool.context.ack_timeout().micros())
                    .and_then(|committed| committed.checked_add(self.pool.context.lease_ttl().micros()))
                    .ok_or(Error::MissingOrInvalidState)?
            }
            LeaseState::Active { expires, acknowledged: true, .. }
                if self.certificates[index].is_some() => expires.micros(),
            _ => return Err(Error::InvalidRequest),
        };
        let expires = lease_limit
            .min(access.validity().1)
            .min(attachment.validity().1)
            .min(directory.validity().1)
            .min(signer.deadline());
        if now.micros() >= expires {
            return Err(Error::InvalidRequest);
        }

        // Re-authorize certificate issuance against this exact authenticated
        // ALLOCATE request before signing. AddressAuthority rejects a missing,
        // mismatched, stale, or unbound request and rechecks current state.
        if self.check(access, attachment, Operation::Issue(binding), now)? != session {
            return Err(Error::Unauthorized);
        }
        let certificate = if let Some(raw) = self.certificates[index].as_ref() {
            let signed = crate::v4_dynamic_lease::SignedLease::decode(raw)
                .map_err(|_| Error::MissingOrInvalidState)?;
            signer
                .verify_stored(&signed, directory, attachment, binding, now.micros(), expires)
                .map_err(|_| Error::Unauthorized)?;
            raw.clone()
        } else {
            signer
                .sign(
                    directory,
                    attachment,
                    binding,
                    signer.issue_start(directory, attachment, now.micros()),
                    expires,
                    now.micros(),
                )
                .map_err(|_| Error::Unauthorized)?
                .encode()
                .map_err(|_| Error::InvalidRequest)?
        };
        let response = Message::Assign { certificate: certificate.clone() };
        response.encode().map_err(|_| Error::InvalidRequest)?;

        let new_allocation = staged_row.is_some();
        let new_certificate = self.certificates[index].is_none();
        let result = if new_allocation || new_certificate {
            let mut rows: Vec<_> = self.rows.iter().map(AddressLease::record).collect();
            if let Some(row) = staged_row.as_ref() {
                rows[index] = row.record();
            }
            let mut certificates = self.certificates.clone();
            certificates[index] = Some(certificate.clone());
            let mut replay = self.replay.clone();
            if new_allocation {
                replay.push(ReplayEntry {
                    nonce,
                    lease_id: binding.lease_id(),
                    initial_epoch: binding.lease_epoch(),
                });
            }
            self.persist_snapshot(Snapshot {
                pool: self.pool.clone(),
                clock_floor: self.clock_floor,
                rows,
                certificates,
                replay,
            })?;
            if let Some(row) = staged_row {
                self.rows[index] = row;
            }
            Message::Assign { certificate }
        } else {
            if self.store.verify_fence().is_err() {
                self.poisoned = true;
                return Err(Error::Storage);
            }
            response
        };
        Ok((binding, result))
    }

    /// Commit a renewed lease, its exact signed ASSIGN envelope, and the trusted
    /// clock watermark in one snapshot. Unlike the lower-level `renew` +
    /// `issue_certificate` primitives, this transaction publishes neither a
    /// successor epoch nor its response until both the new lease row and
    /// signature are in that same durable image. Authorization checks the fence
    /// and monotonic clock first, but does not persist the watermark on its own:
    /// a refusal leaves the previous image byte-for-byte unchanged. A retry names
    /// the old binding and returns only the exact stored successor; it writes
    /// again only when `now` itself advances the watermark.
    #[allow(clippy::too_many_arguments)]
    pub fn renew_request(
        &mut self,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        directory: &crate::v4_address_directory::VerifiedDirectory,
        signer: &crate::v4_dynamic_lease::LeaseSigner,
        old: LeaseBinding,
        now: LeaseTime,
    ) -> Result<(LeaseBinding, boreas_proto::v4::address::Message), Error> {
        use boreas_proto::v4::address::Message;

        // Do not commit the clock watermark here. A later refusal (bad binding,
        // unbound signer, encode failure) must leave the durable image untouched,
        // and a success must advance the watermark in the same snapshot as the
        // successor row and its certificate.
        let session = self.authorize_at(access, attachment, Operation::Renew(old), now)?;
        if !self.authority.directory_matches(directory, &self.pool, now) {
            return Err(Error::Unauthorized);
        }
        if old.session_id() != session {
            return Err(Error::Unauthorized);
        }
        let index = self.index(old.address())?;
        let current = self.rows[index].state();
        let mut staged_row = None;
        let retrying_successor = match current {
            LeaseState::Active {
                binding,
                expires,
                acknowledged: false,
            } if old.lease_epoch().successor() == Some(binding.lease_epoch())
                && old.lease_id() == binding.lease_id()
                && old.session_id() == binding.session_id()
                && old.address() == binding.address()
                && old.allocator() == binding.allocator()
                && old.allocator_epoch() == binding.allocator_epoch()
                && now < expires =>
            {
                Some((binding, expires))
            }
            _ => None,
        };
        let (next, lease_expires) = if let Some(existing) = retrying_successor {
            existing
        } else {
            match current {
                LeaseState::Active {
                    expires,
                    acknowledged: true,
                    ..
                } if self.rows[index].binding() == Some(old)
                    && now < expires
                    && self.certificate_valid_at(index, now)? =>
                {
                    let next_epoch = old.lease_epoch().successor().ok_or(Error::InvalidRequest)?;
                    let next = LeaseBinding::new(
                        old.lease_id(),
                        session,
                        old.address(),
                        old.allocator(),
                        old.allocator_epoch(),
                        next_epoch,
                    );
                    let mut staged = self.rows[index].staged_copy();
                    let expires = staged.renew(next, now)?;
                    staged_row = Some(staged);
                    (next, expires)
                }
                _ => return Err(Error::InvalidRequest),
            }
        };
        let request_deadline = lease_expires
            .micros()
            .min(access.validity().1)
            .min(attachment.validity().1)
            .min(directory.validity().1)
            .min(signer.deadline());
        if now.micros() >= request_deadline {
            return Err(Error::InvalidRequest);
        }
        if self.authorize_at(access, attachment, Operation::Issue(next), now)? != session {
            return Err(Error::Unauthorized);
        }
        let certificate = if staged_row.is_none() {
            let raw = self.certificates[index]
                .as_ref()
                .ok_or(Error::MissingOrInvalidState)?;
            let signed = crate::v4_dynamic_lease::SignedLease::decode(raw)
                .map_err(|_| Error::MissingOrInvalidState)?;
            signer
                .verify_stored(
                    &signed,
                    directory,
                    attachment,
                    next,
                    now.micros(),
                    request_deadline,
                )
                .map_err(|_| Error::Unauthorized)?;
            raw.clone()
        } else {
            signer
                .sign(
                    directory,
                    attachment,
                    next,
                    signer.issue_start(directory, attachment, now.micros()),
                    request_deadline,
                    now.micros(),
                )
                .map_err(|_| Error::Unauthorized)?
                .encode()
                .map_err(|_| Error::InvalidRequest)?
        };
        let response = Message::Assign {
            certificate: certificate.clone(),
        };
        response.encode().map_err(|_| Error::InvalidRequest)?;

        let row_changed = staged_row.is_some();
        let certificate_changed = self.certificates[index].is_none();
        // Exact retries are read-only even when wall time has moved forward.
        // Persist a higher clock floor only alongside a real row/certificate
        // change; the next state-changing operation can advance it otherwise.
        if row_changed || certificate_changed {
            let mut rows: Vec<_> = self.rows.iter().map(AddressLease::record).collect();
            if let Some(row) = staged_row.as_ref() {
                rows[index] = row.record();
            }
            let mut certificates = self.certificates.clone();
            certificates[index] = Some(certificate);
            self.persist_snapshot(Snapshot {
                pool: self.pool.clone(),
                clock_floor: now.max(self.clock_floor),
                rows,
                certificates,
                replay: self.replay.clone(),
            })?;
            if let Some(row) = staged_row {
                self.rows[index] = row;
            }
        } else if self.store.verify_fence().is_err() {
            self.poisoned = true;
            return Err(Error::Storage);
        }
        Ok((next, response))
    }

    /// Issue a certificate only from the currently committed durable row. Its
    /// initial signed window is bounded by the durable commit time plus the
    /// configured lease TTL, independently of the shorter ACK deadline. It is
    /// never a routing permit. The exact double-signed envelope is persisted
    /// before return; retries return the same bytes or fail closed. Restart
    /// quarantines old sessions instead of replaying into a new live session.
    /// Post-ACK advertisement needs separate proof and live data-plane gating.
    /// The directory must already be current.
    #[allow(
        clippy::too_many_arguments,
        reason = "independent access, attachment, directory, signer and binding"
    )]
    pub fn issue_certificate(
        &mut self,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        directory: &crate::v4_address_directory::VerifiedDirectory,
        signer: &crate::v4_dynamic_lease::LeaseSigner,
        binding: LeaseBinding,
        now: LeaseTime,
    ) -> Result<crate::v4_dynamic_lease::SignedLease, Error> {
        self.certificate(access, attachment, directory, signer, binding, now, true)
    }

    /// Return only an existing committed certificate, with the same live
    /// authorization, clock, signatures and fence checks as issuance.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn existing_certificate(
        &mut self,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        directory: &crate::v4_address_directory::VerifiedDirectory,
        signer: &crate::v4_dynamic_lease::LeaseSigner,
        binding: LeaseBinding,
        now: LeaseTime,
    ) -> Result<crate::v4_dynamic_lease::SignedLease, Error> {
        self.certificate(access, attachment, directory, signer, binding, now, false)
    }

    #[allow(clippy::too_many_arguments)]
    fn certificate(
        &mut self,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        directory: &crate::v4_address_directory::VerifiedDirectory,
        signer: &crate::v4_dynamic_lease::LeaseSigner,
        binding: LeaseBinding,
        now: LeaseTime,
        issue_if_missing: bool,
    ) -> Result<crate::v4_dynamic_lease::SignedLease, Error> {
        let session = self.check(access, attachment, Operation::Issue(binding), now)?;
        let i = self.exact(session, binding)?;
        self.reject_unbound_directory(directory, now)?;
        if !issue_if_missing && self.certificates[i].is_none() {
            return Err(Error::NotFound);
        }
        let expires = match self.rows[i].state() {
            LeaseState::Committed { ack_deadline, .. } => {
                if now >= ack_deadline { return Err(Error::InvalidRequest); }
                ack_deadline.micros()
                    .checked_sub(self.pool.context.ack_timeout().micros())
                    .and_then(|committed| committed.checked_add(self.pool.context.lease_ttl().micros()))
                    .ok_or(Error::MissingOrInvalidState)?
            },
            LeaseState::Active { expires, acknowledged: false, .. } => expires.micros(),
            // Never issue a fresh certificate for an already confirmed row.
            LeaseState::Active { expires, acknowledged: true, .. }
                if self.certificates[i].is_some() => expires.micros(),
            _ => return Err(Error::InvalidRequest),
        };
        let expires = expires
            .min(access.validity().1)
            .min(attachment.validity().1)
            .min(directory.validity().1)
            .min(signer.deadline());
        if now.micros() >= expires {
            return Err(Error::InvalidRequest);
        }
        let mut published = None;
        let signed = if let Some(raw) = &self.certificates[i] {
            let signed = crate::v4_dynamic_lease::SignedLease::decode(raw)
                .map_err(|_| Error::MissingOrInvalidState)?;
            signer
                .verify_stored(
                    &signed,
                    directory,
                    attachment,
                    binding,
                    now.micros(),
                    expires,
                )
                .map_err(|_| Error::Unauthorized)?;
            signed
        } else {
            let signed = signer
                .sign(
                    directory,
                    attachment,
                    binding,
                    signer.issue_start(directory, attachment, now.micros()),
                    expires,
                    now.micros(),
                )
                .map_err(|_| Error::Unauthorized)?;
            let encoded = signed.encode().map_err(|_| Error::InvalidRequest)?;
            let image = Snapshot {
                pool: self.pool.clone(),
                clock_floor: self.clock_floor,
                rows: self.rows.iter().map(AddressLease::record).collect(),
                certificates: {
                    let mut certificates = self.certificates.clone();
                    certificates[i] = Some(encoded);
                    certificates
                },
                replay: self.replay.clone(),
            };
            // Commit, then fence. Either failure poisons and leaves the
            // previous in-memory certificates unpublished.
            if self.store.commit(&image).is_err() || self.store.verify_fence().is_err() {
                self.poisoned = true;
                return Err(Error::Storage);
            }
            published = Some(image.certificates);
            signed
        };
        // A stale owner must never publish even after a successful disk commit.
        if self.store.verify_fence().is_err() {
            self.poisoned = true;
            return Err(Error::Storage);
        }
        if let Some(certificates) = published {
            self.certificates = certificates;
        }
        Ok(signed)
    }

    fn certificate_valid_at(&self, i: usize, now: LeaseTime) -> Result<bool, Error> {
        let raw = self.certificates[i].as_ref().ok_or(Error::InvalidRequest)?;
        use crate::v4_dynamic_lease::{ENVELOPE_LEN, EXPIRES_OFFSET, ISSUED_OFFSET, TBS_LEN};
        if raw.len() != ENVELOPE_LEN {
            return Err(Error::MissingOrInvalidState);
        }
        // The issued/expires window sits inside the TBS prefix. Read it
        // straight from the stored bytes: `SignedLease::decode` would copy
        // the whole envelope (~3.5KiB) only to discard every field but the
        // same 16 bytes. The result and error classes are identical.
        let issued = u64::from_be_bytes(raw[ISSUED_OFFSET..EXPIRES_OFFSET]
            .try_into().map_err(|_| Error::MissingOrInvalidState)?);
        let expires = u64::from_be_bytes(raw[EXPIRES_OFFSET..TBS_LEN]
            .try_into().map_err(|_| Error::MissingOrInvalidState)?);
        Ok(issued <= now.micros() && now.micros() < expires)
    }

    /// Production activation requires the private token returned only after
    /// both device signatures and exact TBS are verified. No public method
    /// accepts a bare LeaseAck, so a valid binding alone cannot skip crypto.
    pub(crate) fn acknowledge(
        &mut self,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        binding: LeaseBinding,
        verified: &crate::v4_device_lease_ack::VerifiedDeviceAck,
        now: LeaseTime,
    ) -> Result<AckOutcome, Error> {
        self.acknowledge_inner(access, attachment, binding, verified.ack, now)
    }

    /// Test-only state-machine fixture. Never compiled into a release library.
    #[cfg(test)]
    pub(crate) fn acknowledge_for_test(
        &mut self,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        binding: LeaseBinding,
        ack: LeaseAck,
        now: LeaseTime,
    ) -> Result<AckOutcome, Error> {
        self.acknowledge_inner(access, attachment, binding, ack, now)
    }

    fn acknowledge_inner(
        &mut self,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        binding: LeaseBinding,
        ack: LeaseAck,
        now: LeaseTime,
    ) -> Result<AckOutcome, Error> {
        let session = self.check(
            access,
            attachment,
            Operation::Acknowledge { binding, ack },
            now,
        )?;
        let i = self.exact(session, binding)?;
        if ack.correlation().as_bytes() == &[0; 16] {
            return Err(Error::InvalidRequest);
        }
        if !self.certificate_valid_at(i, now)? {
            return Err(Error::InvalidRequest);
        }
        self.transact(i, |m| m.acknowledge(ack, now))
    }
    /// Renewal retains the lease id; its next epoch becomes non-routable until
    /// the new exact ACK. An exact old-epoch retry returns an unconfirmed successor
    /// without advancing again. After confirmation, old-epoch retries fail closed.
    /// The caller must fence old forwarding before renewal.
    pub fn renew(
        &mut self,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        old: LeaseBinding,
        now: LeaseTime,
    ) -> Result<(LeaseBinding, LeaseTime), Error> {
        let session = self.check(access, attachment, Operation::Renew(old), now)?;
        let i = self.index(old.address())?;
        if old.session_id() != session { return Err(Error::Unauthorized); }
        if let LeaseState::Active { binding, expires, acknowledged: false } = self.rows[i].state()
            && old.lease_epoch().successor() == Some(binding.lease_epoch())
            && old.lease_id() == binding.lease_id()
            && old.session_id() == binding.session_id()
            && old.address() == binding.address()
            && old.allocator() == binding.allocator()
            && old.allocator_epoch() == binding.allocator_epoch()
            && now < expires
        {
            if self.store.verify_fence().is_err() {
                self.poisoned = true;
                return Err(Error::Storage);
            }
            return Ok((binding, expires));
        }
        self.exact(session, old)?;
        if !self.rows[i].is_routable_at(now) || !self.certificate_valid_at(i, now)? {
            return Err(Error::InvalidRequest);
        }
        let next = old.lease_epoch().successor().ok_or(Error::InvalidRequest)?;
        let binding = LeaseBinding::new(
            old.lease_id(),
            session,
            old.address(),
            old.allocator(),
            old.allocator_epoch(),
            next,
        );
        let expires = self.transact(i, |m| m.renew(binding, now))?;
        Ok((binding, expires))
    }
    pub fn release(
        &mut self,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        binding: LeaseBinding,
        hold: LeaseDuration,
        now: LeaseTime,
    ) -> Result<LeaseTime, Error> {
        let session = self.check(access, attachment, Operation::Release(binding), now)?;
        let i = self.exact(session, binding)?;
        self.transact(i, |m| m.release(ReleaseCause::ClientRelease, hold, now))
    }
    /// Recheck immediately for each forwarding batch; an old cached result is
    /// not authority. The caller must serialize this check and the actual send
    /// with revocation and fencing; a boolean alone cannot prevent a race. For
    /// remote expiring fences, the transport must enforce the fencing token or
    /// hold a linearizable guard through send; this method cannot supply that.
    pub fn routable(
        &mut self,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        binding: LeaseBinding,
        now: LeaseTime,
    ) -> Result<bool, Error> {
        let session = self.check(access, attachment, Operation::Route(binding), now)?;
        let i = self.exact(session, binding)?;
        let routable = self.rows[i].is_routable_at(now) && self.certificate_valid_at(i, now)?;
        if self.store.verify_fence().is_err() {
            self.poisoned = true;
            return Err(Error::Storage);
        }
        Ok(routable)
    }
    /// Evaluate `routable` for whichever lease row currently occupies `address`
    /// in this allocator's durable state, using that row's exact current
    /// `LeaseBinding` (never a caller-supplied binding that may be stale).
    pub fn routable_address(
        &mut self,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        address: LeaseAddress,
        now: LeaseTime,
    ) -> Result<bool, Error> {
        let index = self.index(address)?;
        let binding = self.rows[index].binding().ok_or(Error::MissingOrInvalidState)?;
        self.routable(access, attachment, binding, now)
    }

    /// Trusted lifecycle driver only: revoke/close must fence data plane before
    /// acknowledging an event. Binding check prevents fencing a replacement.
    pub fn fence(
        &mut self,
        binding: LeaseBinding,
        cause: ReleaseCause,
        hold: LeaseDuration,
        now: LeaseTime,
    ) -> Result<LeaseTime, Error> {
        self.observe_clock(now)?;
        if cause == ReleaseCause::ClientRelease {
            return Err(Error::InvalidRequest);
        }
        let i = self.exact(binding.session_id(), binding)?;
        self.transact(i, |m| m.release(cause, hold, now))
    }
    /// Trusted cleanup driver must only attest facts it actually completed.
    pub fn confirm_cleanup(
        &mut self,
        binding: LeaseBinding,
        item: CleanupItem,
        now: LeaseTime,
    ) -> Result<CleanupOutcome, Error> {
        self.observe_clock(now)?;
        let i = self.exact(binding.session_id(), binding)?;
        self.transact(i, |m| m.confirm_cleanup(item, now))
    }
    pub fn tick(&mut self, address: LeaseAddress, now: LeaseTime) -> Result<TickOutcome, Error> {
        self.observe_clock(now)?;
        let i = self.index(address)?;
        self.transact(i, |m| m.tick(now))
    }
    /// Diagnostic only: never use this as forwarding authority. It still checks
    /// the live store fence; only `routable` checks access and attachment.
    pub fn state(&mut self, address: LeaseAddress) -> Result<LeaseState, Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        if self.store.verify_fence().is_err() {
            self.poisoned = true;
            return Err(Error::Storage);
        }
        Ok(self.rows[self.index(address)?].state())
    }
}

#[cfg(test)]
mod tests;
