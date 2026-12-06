//! Bounded dynamic-address orchestration, separate from wire and OS routing.
//!
//! The store and live-authority adapters are *security boundaries*, not mock
//! implementations. `DurableStore` must hold an exclusive allocator fence for
//! its whole lifetime, detect lost/rolled-back state, atomically durably commit
//! the complete snapshot (including directory metadata), and return an error on
//! uncertainty. Never implement it using a volatile map in production. Likewise
//! `LiveAuthority` must consult the reconciled revocation/attachment ledger and
//! authenticate the exact transaction on the bound live channel. The static
//! path can use the same authorization check without enabling DHCP.
//!
//! Candidate file storage, root-signed pool directory, lease signatures and
//! ADDRESS message codec exist separately. They are not wired to a running
//! DHCP service. In particular an independently durable distributed checkpoint,
//! live authority, route/queue fencing, protocol dispatch and node propagation
//! are still required. A caller must verify the configured disjoint Core-owned
//! pool against current NetworkRoot-authorized policy before constructing `Pool`.

#![forbid(unsafe_code)]

use crate::{
    next_access::{AccessCapabilities, VerifiedInitialAccess},
    next_attach::VerifiedAttachmentGrant,
    next_lease::{
        AckOutcome, AddressLease, AllocationRequest, AllocatorContext, CleanupItem, CleanupOutcome,
        CommitOutcome, LeaseAck, LeaseAddress, LeaseBinding, LeaseDuration, LeaseEpoch, LeaseError,
        LeaseId, LeaseRecord, LeaseState, LeaseTime, ReleaseCause, RequestNonce, SessionId,
        TickOutcome,
    },
};
use std::{collections::BTreeSet, fmt};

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

/// The entire allocator image. Persist all fields, including free-row epoch
/// watermarks; a partial/missing image is not an empty pool.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub pool: Pool,
    /// Pool-wide trusted UTC watermark, including read-only authorization checks.
    pub clock_floor: LeaseTime,
    pub rows: Vec<LeaseRecord>,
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
        Self {
            pool,
            clock_floor: now,
            rows,
        }
    }
}

/// Implementations must exclusively fence all processes and hosts for this
/// allocator, reject absence/rollback/corruption, and perform atomic durable
/// replacement. An error may mean the replacement reached disk: the runtime
/// poisons itself and requires a fresh exclusive open and recovery.
pub trait DurableStore {
    /// Validate size before decoding or allocating. No absence-to-empty fallback.
    fn load(&mut self) -> Result<Snapshot, StoreError>;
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
    Static(crate::next_static::PermitRequest),
    /// Static permit use still requires the separately verified current permit;
    /// the authority adapter must verify the complete request and live channel.
    StaticRoute(crate::next_static::PermitRequest),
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
    poisoned: bool,
    clock_floor: LeaseTime,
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
        if image.pool != expected {
            return Err(Error::PoolChanged);
        }
        if image.rows.len() != expected.addresses.len()
            || now < image.clock_floor
            || image
                .rows
                .iter()
                .any(|row| row.observed > image.clock_floor)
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
                    crate::next_lease::LeasePhase::Quarantined { .. }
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
        };
        store.commit(&recovered).map_err(|_| Error::Storage)?;
        Ok(Self {
            store,
            authority,
            pool: expected,
            rows,
            poisoned: false,
            clock_floor: now,
        })
    }

    fn observe_clock(&mut self, now: LeaseTime) -> Result<(), Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        if self.store.verify_fence().is_err() {
            self.poisoned = true;
            return Err(Error::Storage);
        }
        if now < self.clock_floor {
            self.poisoned = true;
            return Err(Error::Lease(LeaseError::ClockWentBackwards));
        }
        if now > self.clock_floor {
            let image = Snapshot {
                pool: self.pool.clone(),
                clock_floor: now,
                rows: self.rows.iter().map(AddressLease::record).collect(),
            };
            if self.store.commit(&image).is_err() {
                self.poisoned = true;
                return Err(Error::Storage);
            }
            self.clock_floor = now;
        }
        Ok(())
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
        if self
            .store
            .commit(&Snapshot {
                pool: self.pool.clone(),
                clock_floor: self.clock_floor,
                rows: records,
            })
            .is_err()
        {
            self.poisoned = true;
            return Err(Error::Storage);
        }
        self.rows[index] = staged;
        Ok(result)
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
                    if live.request != nonce || live.binding.lease_id() != lease_id {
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

    /// Issue a certificate only from the currently committed durable row. Its
    /// signed window ends at the ACK deadline for an initial assignment; it is
    /// never a routing permit. Post-ACK advertisement requires a separate proof
    /// and live data-plane gating. The directory must already be current.
    pub fn issue_certificate(
        &mut self,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        directory: &crate::next_address_directory::VerifiedDirectory,
        signer: &crate::next_dynamic_lease::LeaseSigner,
        binding: LeaseBinding,
        now: LeaseTime,
    ) -> Result<crate::next_dynamic_lease::SignedLease, Error> {
        let session = self.check(access, attachment, Operation::Issue(binding), now)?;
        let i = self.exact(session, binding)?;
        let expires = match self.rows[i].state() {
            LeaseState::Committed { ack_deadline, .. } => ack_deadline,
            LeaseState::Active { expires, .. } => expires,
            _ => return Err(Error::InvalidRequest),
        };
        let expires = expires
            .micros()
            .min(access.validity().1)
            .min(attachment.validity().1)
            .min(directory.validity().1)
            .min(signer.deadline());
        signer
            .sign(
                directory,
                attachment,
                binding,
                now.micros(),
                expires,
                now.micros(),
            )
            .map_err(|_| Error::Unauthorized)
    }

    pub fn acknowledge(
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
        self.transact(i, |m| m.acknowledge(ack, now))
    }
    /// Renewal retains the lease id; its next epoch becomes non-routable until
    /// the new exact ACK. Caller must stop old data forwarding before publishing.
    pub fn renew(
        &mut self,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        old: LeaseBinding,
        now: LeaseTime,
    ) -> Result<(LeaseBinding, LeaseTime), Error> {
        let session = self.check(access, attachment, Operation::Renew(old), now)?;
        let i = self.exact(session, old)?;
        if !self.rows[i].is_routable_at(now) {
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
    /// Recheck for each forwarding batch; an old cached result is not authority.
    pub fn routable(
        &mut self,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        binding: LeaseBinding,
        now: LeaseTime,
    ) -> Result<bool, Error> {
        let session = self.check(access, attachment, Operation::Route(binding), now)?;
        let i = self.exact(session, binding)?;
        Ok(self.rows[i].is_routable_at(now))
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
    pub fn state(&self, address: LeaseAddress) -> Result<LeaseState, Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        Ok(self.rows[self.index(address)?].state())
    }
}

#[cfg(test)]
mod tests;
