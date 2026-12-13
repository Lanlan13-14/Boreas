//! Live ADDRESS gate. All references must be held under the same owner gate
//! that serializes revocation commit, attachment changes, transport dequeue
//! and allocator operations through publication. This module never supplies that
//! synchronization or asserts that a remote control plane is available. The
//! RefCells make same-owner updates observable and reject overlapping borrows;
//! they are not a substitute for synchronization across processes or hosts. The
//! index must be populated exclusively from verified, durable log replay/commit.

use boreas_proto::v4::address::Message;
use std::cell::RefCell;
use crate::{
    v4_access::VerifiedInitialAccess,
    v4_address::{AuthorityRejected, LiveAuthority, Operation, Pool},
    v4_address_directory::VerifiedDirectory,
    v4_address_fence::VerifiedFence,
    v4_attach::VerifiedAttachmentGrant,
    v4_lease::{LeaseBinding, LeaseTime},
    v4_revocation_log::RevocationLog,
    v4_revoke_fence::{FenceIndex, Principal},
};

/// Security-critical integration boundary, not a permissive implementation.
/// The owner must perform linearizable checks against the authenticated channel,
/// durably ACKed exact grant, reconciled peer membership and current independent
/// control-plane heads. A cached success, local no-gap check or file lock alone
/// is insufficient. It must fail on uncertainty and while the owner gate is not
/// held. For distributed deployments the checkpoint and downstream transport
/// must enforce the same exclusive fencing token throughout publication/send.
pub trait CurrentState {
    fn check_current(&mut self, access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant, request: &Message,
        directory: &VerifiedDirectory, fence: &VerifiedFence, now: LeaseTime)
        -> Result<(), AuthorityRejected>;

    /// Recheck an exact route without manufacturing an ADDRESS request.
    /// The implementation must hold the shared gate through actual I/O.
    fn check_route(&mut self, _access: &VerifiedInitialAccess,
        _attachment: &VerifiedAttachmentGrant, _binding: LeaseBinding,
        _directory: &VerifiedDirectory, _fence: &VerifiedFence, _now: LeaseTime)
        -> Result<(), AuthorityRejected> {
        Err(AuthorityRejected)
    }
}

/// Concrete verification of signed bindings and current deny index, composed
/// with a real runtime's state gate. There is deliberately no default gate.
pub struct AddressAuthority<'a, C> {
    pub(crate) access: &'a VerifiedInitialAccess,
    pub(crate) attachment: &'a VerifiedAttachmentGrant,
    pub(crate) directory: &'a VerifiedDirectory,
    pub(crate) fence: &'a VerifiedFence,
    pub(crate) pool: &'a Pool,
    revocation_log: &'a RefCell<RevocationLog>,
    revocations: &'a RefCell<FenceIndex>,
    current: &'a RefCell<C>,
    /// Canonically decoded bytes read from this exact authenticated stream.
    request: Option<Message>,
}

impl<'a, C> AddressAuthority<'a, C> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(access: &'a VerifiedInitialAccess, attachment: &'a VerifiedAttachmentGrant,
        directory: &'a VerifiedDirectory, fence: &'a VerifiedFence, pool: &'a Pool,
        revocation_log: &'a RefCell<RevocationLog>, revocations: &'a RefCell<FenceIndex>, current: &'a RefCell<C>) -> Self {
        Self { access, attachment, directory, fence, pool, revocation_log, revocations, current, request: None }
    }
    /// The transport owner calls this only for a canonical message read from the
    /// authenticated ADDRESS stream, while holding the shared serialization gate.
    pub(crate) fn bind_request(&mut self, message: Message) { self.request = Some(message); }
    pub(crate) fn clear_request(&mut self) { self.request = None; }
}

fn exact(binding: LeaseBinding, lease: &[u8; 16], epoch: u64,
    session: &[u8; 16], address: &[u8; 4]) -> bool {
    binding.lease_id().as_bytes() == lease && binding.lease_epoch().value() == epoch
        && binding.session_id().as_bytes() == session
        && binding.address().address().octets() == *address
}
fn matches_operation(message: &Message, op: Operation) -> bool {
    match (message, op) {
        (Message::Allocate { nonce }, Operation::Allocate { nonce: n, .. }) => n.as_bytes() == nonce,
        (Message::Allocate { .. }, Operation::Issue(_)) => true,
        (Message::Ack { .. }, Operation::Acknowledge { .. }) => false,
        (Message::SignedAck { lease, epoch, session, address, correlation, .. },
         Operation::Acknowledge { binding, ack }) => exact(binding, lease, *epoch, session, address)
            && ack.lease_id() == binding.lease_id() && ack.lease_epoch() == binding.lease_epoch()
            && ack.session_id() == binding.session_id() && ack.address() == binding.address()
            && ack.correlation().as_bytes() == correlation,
        (Message::SignedAck { lease, epoch, session, address, correlation, .. },
         Operation::Issue(binding)) => exact(binding, lease, *epoch, session, address)
            && *correlation != [0; 16],
        (Message::Renew { lease, epoch, session, address }, Operation::Renew(binding)) =>
            exact(binding, lease, *epoch, session, address),
        (Message::Renew { lease, epoch, session, address }, Operation::Issue(binding)) =>
            binding.lease_id().as_bytes() == lease && binding.session_id().as_bytes() == session
            && binding.address().address().octets() == *address
            && epoch.checked_add(1) == Some(binding.lease_epoch().value()),
        (Message::Release { lease, epoch, session, address }, Operation::Release(binding)) =>
            exact(binding, lease, *epoch, session, address),
        _ => false,
    }
}
impl<C: CurrentState> LiveAuthority for AddressAuthority<'_, C> {
    fn directory_matches(
        &self,
        directory: &VerifiedDirectory,
        pool: &Pool,
        now: LeaseTime,
    ) -> bool {
        directory.hash() == self.directory.hash()
            && directory.sequence() == self.directory.sequence()
            && pool == self.pool
            && now.micros() >= directory.validity().0
            && now.micros() < directory.validity().1
            && self.fence.valid_at(now.micros())
    }

    fn check(&mut self, attachment: &VerifiedAttachmentGrant, op: Operation, now: LeaseTime)
        -> Result<(), AuthorityRejected> {
        let route = if let Operation::Route(binding) = op { Some(binding) } else { None };
        let request = if route.is_some() { None } else { Some(self.request.as_ref().ok_or(AuthorityRejected)?) };
        let log = self.revocation_log.try_borrow().map_err(|_| AuthorityRejected)?;
        let revocations = self.revocations.try_borrow().map_err(|_| AuthorityRejected)?;
        let a = self.attachment;
        let f = self.fence.statement();
        let c = self.pool.context();
        if attachment != a
            || attachment.session_id() != a.session_id()
            || attachment.subject_hash() != a.subject_hash()
            || attachment.attach_epoch() != a.attach_epoch()
            || attachment.root_fingerprint() != a.root_fingerprint()
            || attachment.policy_digest() != a.policy_digest()
            || attachment.target_core_generation() != a.target_core_generation()
            || self.access.subject_hash() != a.subject_hash()
            || !self.access.authorizes_attachment(now.micros(), a.net_id(), a.device_id(),
                a.identity_generation(), a.access_epoch(), a.target_core_id(), a.target_core_generation())
            || self.access.root_fingerprint() != a.root_fingerprint()
            || self.access.policy_digest() != a.policy_digest()
            || !self.access.grants(crate::v4_access::AccessCapabilities::ADDRESS)
            || now.micros() < a.validity().0 || now.micros() >= a.validity().1
            || self.directory.net_id() != a.net_id()
            || self.directory.policy_digest() != a.policy_digest()
            || self.directory.root_fingerprint() != a.root_fingerprint()
            || self.directory.hash() != f.directory_hash
            || self.directory.sequence() != f.directory_sequence
            || f.net != a.net_id() || f.core != a.target_core_id()
            || f.core_generation != a.target_core_generation()
            || f.core != c.core().id() || f.allocator_epoch != c.epoch().value()
            || c.net().as_bytes() != &f.net
            || !self.fence.valid_at(now.micros())
            || now.micros() < self.directory.validity().0
            || now.micros() >= self.directory.validity().1
            || self.pool.addresses().iter().any(|addr| !self.directory.owns(f.core, f.allocator_epoch, *addr))
            || log.local_gap_or_conflict()
            || request.is_some_and(|request| !matches_operation(request, op))
            || route.is_some_and(|binding| {
                *binding.session_id().as_bytes() != a.session_id().as_bytes()
                    || binding.allocator() != c.core()
                    || binding.allocator_epoch() != c.epoch()
                    || !self.pool.addresses().contains(&binding.address())
            })
        { return Err(AuthorityRejected); }
        let principal = Principal::Device { id: a.device_id(), generation: a.identity_generation() };
        revocations.check(&principal, a.session_id().as_bytes(), a.access_epoch(), &[])
            .map_err(|_| AuthorityRejected)?;
        drop(revocations);
        drop(log);
        let mut current = self.current.try_borrow_mut().map_err(|_| AuthorityRejected)?;
        match (route, request) {
            (Some(binding), None) => current.check_route(self.access, a, binding, self.directory, self.fence, now),
            (None, Some(request)) => current.check_current(self.access, a, request, self.directory, self.fence, now),
            _ => Err(AuthorityRejected),
        }
    }
}
