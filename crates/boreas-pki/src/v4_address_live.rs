//! Live ADDRESS gate. All references must be held under the same owner gate
//! that serializes revocation commit, attachment changes, transport dequeue
//! and allocator operations through publication. This module never supplies that
//! synchronization or asserts that a remote control plane is available. The
//! RefCells make same-owner updates observable and reject overlapping borrows;
//! they are not a substitute for synchronization across processes or hosts. The
//! index must be populated exclusively from verified, durable log replay/commit.

use crate::{
    v4_access::VerifiedInitialAccess,
    v4_address::{AuthorityRejected, LiveAuthority, Operation, Pool},
    v4_address_directory::VerifiedDirectory,
    v4_address_fence::VerifiedFence,
    v4_attach::VerifiedAttachmentGrant,
    v4_lease::{LeaseBinding, LeaseTime},
};
use boreas_proto::v4::address::Message;
use std::{cell::RefCell, rc::Rc};

/// Security-critical integration boundary, not a permissive implementation.
/// The owner must perform linearizable checks against the authenticated channel,
/// durably ACKed exact grant, reconciled peer membership and current independent
/// control-plane heads. A cached success, local no-gap check or file lock alone
/// is insufficient. It must fail on uncertainty and while the owner gate is not
/// held. For distributed deployments the checkpoint and downstream transport
/// must enforce the same exclusive fencing token throughout publication/send.
pub trait CurrentState {
    fn check_current(
        &mut self,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
        request: &Message,
        directory: &VerifiedDirectory,
        fence: &VerifiedFence,
        now: LeaseTime,
    ) -> Result<(), AuthorityRejected>;

    /// Recheck an exact route without manufacturing an ADDRESS request.
    /// The implementation must hold the shared gate through actual I/O.
    fn check_route(
        &mut self,
        _access: &VerifiedInitialAccess,
        _attachment: &VerifiedAttachmentGrant,
        _binding: LeaseBinding,
        _directory: &VerifiedDirectory,
        _fence: &VerifiedFence,
        _now: LeaseTime,
    ) -> Result<(), AuthorityRejected> {
        Err(AuthorityRejected)
    }
}

/// Per-session ADDRESS authority. Revocation/index and owner-lock checks run
/// inside `CurrentState` (`RevocationOwner::with_authorized_view`); there are
/// no detached `RefCell` copies of the revocation log or deny index here.
pub struct AddressAuthority<C> {
    pub(crate) directory: VerifiedDirectory,
    pub(crate) fence: VerifiedFence,
    pub(crate) pool: Pool,
    current: Rc<RefCell<C>>,
    pub(crate) access: Option<VerifiedInitialAccess>,
    pub(crate) attachment: Option<VerifiedAttachmentGrant>,
    request: Option<Message>,
}

impl<C> AddressAuthority<C> {
    pub fn new(
        directory: &VerifiedDirectory,
        fence: &VerifiedFence,
        pool: &Pool,
        current: Rc<RefCell<C>>,
    ) -> Self {
        Self {
            directory: directory.clone(),
            fence: fence.clone(),
            pool: pool.clone(),
            current,
            access: None,
            attachment: None,
            request: None,
        }
    }

    pub fn bind_session(
        &mut self,
        access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant,
    ) {
        self.access = Some(access.clone());
        self.attachment = Some(attachment.clone());
    }

    pub(crate) fn bind_request(&mut self, message: Message) {
        self.request = Some(message);
    }

    pub(crate) fn clear_request(&mut self) {
        self.request = None;
        self.access = None;
        self.attachment = None;
    }
}

fn exact(
    binding: LeaseBinding,
    lease: &[u8; 16],
    epoch: u64,
    session: &[u8; 16],
    address: &[u8; 4],
) -> bool {
    binding.lease_id().as_bytes() == lease
        && binding.lease_epoch().value() == epoch
        && binding.session_id().as_bytes() == session
        && binding.address().address().octets() == *address
}
fn matches_operation(message: &Message, op: Operation) -> bool {
    match (message, op) {
        (Message::Allocate { nonce }, Operation::Allocate { nonce: n, .. }) => {
            n.as_bytes() == nonce
        }
        (Message::Allocate { .. }, Operation::Issue(_)) => true,
        (Message::Ack { .. }, Operation::Acknowledge { .. }) => false,
        (
            Message::SignedAck {
                lease,
                epoch,
                session,
                address,
                correlation,
                ..
            },
            Operation::Acknowledge { binding, ack },
        ) => {
            exact(binding, lease, *epoch, session, address)
                && ack.lease_id() == binding.lease_id()
                && ack.lease_epoch() == binding.lease_epoch()
                && ack.session_id() == binding.session_id()
                && ack.address() == binding.address()
                && ack.correlation().as_bytes() == correlation
        }
        (
            Message::SignedAck {
                lease,
                epoch,
                session,
                address,
                correlation,
                ..
            },
            Operation::Issue(binding),
        ) => exact(binding, lease, *epoch, session, address) && *correlation != [0; 16],
        (
            Message::Renew {
                lease,
                epoch,
                session,
                address,
            },
            Operation::Renew(binding),
        ) => exact(binding, lease, *epoch, session, address),
        (
            Message::Renew {
                lease,
                epoch,
                session,
                address,
            },
            Operation::Issue(binding),
        ) => {
            binding.lease_id().as_bytes() == lease
                && binding.session_id().as_bytes() == session
                && binding.address().address().octets() == *address
                && epoch.checked_add(1) == Some(binding.lease_epoch().value())
        }
        (
            Message::Release {
                lease,
                epoch,
                session,
                address,
            },
            Operation::Release(binding),
        ) => exact(binding, lease, *epoch, session, address),
        _ => false,
    }
}
impl<C: CurrentState> LiveAuthority for AddressAuthority<C> {
    fn directory_matches(
        &self,
        directory: &VerifiedDirectory,
        pool: &Pool,
        now: LeaseTime,
    ) -> bool {
        directory.hash() == self.directory.hash()
            && directory.sequence() == self.directory.sequence()
            && *pool == self.pool
            && now.micros() >= directory.validity().0
            && now.micros() < directory.validity().1
            && self.fence.valid_at(now.micros())
    }

    fn check(
        &mut self,
        attachment: &VerifiedAttachmentGrant,
        op: Operation,
        now: LeaseTime,
    ) -> Result<(), AuthorityRejected> {
        let route = if let Operation::Route(binding) = op {
            Some(binding)
        } else {
            None
        };
        let request = if route.is_some() {
            None
        } else {
            Some(self.request.as_ref().ok_or(AuthorityRejected)?)
        };
        let (Some(access), Some(a)) = (self.access.as_ref(), self.attachment.as_ref()) else {
            return Err(AuthorityRejected);
        };
        let f = self.fence.statement();
        let c = self.pool.context();
        if attachment != a
            || attachment.session_id() != a.session_id()
            || attachment.subject_hash() != a.subject_hash()
            || attachment.attach_epoch() != a.attach_epoch()
            || attachment.root_fingerprint() != a.root_fingerprint()
            || attachment.policy_digest() != a.policy_digest()
            || attachment.target_core_generation() != a.target_core_generation()
            || access.subject_hash() != a.subject_hash()
            || !access.authorizes_attachment(
                now.micros(),
                a.net_id(),
                a.device_id(),
                a.identity_generation(),
                a.access_epoch(),
                a.target_core_id(),
                a.target_core_generation(),
            )
            || access.root_fingerprint() != a.root_fingerprint()
            || access.policy_digest() != a.policy_digest()
            || !access.grants(crate::v4_access::AccessCapabilities::ADDRESS)
            || now.micros() < a.validity().0
            || now.micros() >= a.validity().1
            || self.directory.net_id() != a.net_id()
            || self.directory.policy_digest() != a.policy_digest()
            || self.directory.root_fingerprint() != a.root_fingerprint()
            || self.directory.hash() != f.directory_hash
            || self.directory.sequence() != f.directory_sequence
            || f.net != a.net_id()
            || f.core != a.target_core_id()
            || f.core_generation != a.target_core_generation()
            || f.core != c.core().id()
            || f.allocator_epoch != c.epoch().value()
            || c.net().as_bytes() != &f.net
            || !self.fence.valid_at(now.micros())
            || now.micros() < self.directory.validity().0
            || now.micros() >= self.directory.validity().1
            || self
                .pool
                .addresses()
                .iter()
                .any(|addr| !self.directory.owns(f.core, f.allocator_epoch, *addr))
            || request.is_some_and(|request| !matches_operation(request, op))
            || route.is_some_and(|binding| {
                *binding.session_id().as_bytes() != a.session_id().as_bytes()
                    || binding.allocator() != c.core()
                    || binding.allocator_epoch() != c.epoch()
                    || !self.pool.addresses().contains(&binding.address())
            })
        {
            return Err(AuthorityRejected);
        }
        let mut current = self
            .current
            .try_borrow_mut()
            .map_err(|_| AuthorityRejected)?;
        match (route, request) {
            (Some(binding), None) => {
                current.check_route(access, a, binding, &self.directory, &self.fence, now)
            }
            (None, Some(request)) => {
                current.check_current(access, a, request, &self.directory, &self.fence, now)
            }
            _ => Err(AuthorityRejected),
        }
    }
}
