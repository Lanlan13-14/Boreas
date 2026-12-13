//! Durable signed-lease persistence and distribution seam.
//!
//! The allocator snapshot, including the exact dual-signed envelope, is already
//! committed by [`crate::next_address::Allocator`] through
//! [`crate::next_address::DurableStore`] (`FileStore` plus a `Checkpoint`).
//! This module does not add a second store, ledger, or authority. It only
//! names request, renew, release and current-lease operations over that image.
//! Each operation still requires a real [`LiveAuthority`] bound to the exact
//! authenticated request. In particular, the production `AddressAuthority`
//! is request-bound by `next_address_dispatch`; these generic helpers do not
//! bind its private request context and are not a substitute for dispatch.
//!
//! A returned certificate is the durable distribution artifact. It is not a
//! route permit, an ACK, or evidence that forwarding may start. The caller
//! still owns stream framing, publication fencing, revocation serialization
//! and the live data-plane gate. On `Error::Storage` or `Error::Poisoned`,
//! close the allocator and recover; do not retry the same instance.

use crate::{
    next_access::VerifiedInitialAccess,
    next_address::{Allocator, DurableStore, Error, LiveAuthority},
    next_address_directory::VerifiedDirectory,
    next_address_store::{Checkpoint, FileStore},
    next_attach::VerifiedAttachmentGrant,
    next_dynamic_lease::{LeaseSigner, SignedLease},
    next_lease::{LeaseBinding, LeaseDuration, LeaseTime},
};

/// The signed envelope committed with the current lease row.
#[derive(Clone, Debug)]
pub struct CurrentLease {
    pub binding: LeaseBinding,
    pub certificate: SignedLease,
}

/// Request a dynamic address and return the certificate only after it is in
/// the durable snapshot. An exact retransmission returns the stored envelope.
/// Reservation and signing are separate commits: a failed signing step can
/// leave a committed unsigned row. Retry only the exact request if still
/// permitted; after a crash, recovery quarantines the old session.
#[allow(
    clippy::too_many_arguments,
    reason = "verified access, attachment, directory and signer stay independent"
)]
pub fn request<S, A>(
    allocator: &mut Allocator<S, A>,
    access: &VerifiedInitialAccess,
    attachment: &VerifiedAttachmentGrant,
    directory: &VerifiedDirectory,
    signer: &LeaseSigner,
    nonce: [u8; 16],
    now: LeaseTime,
) -> Result<CurrentLease, Error>
where
    S: DurableStore,
    A: LiveAuthority,
{
    if nonce == [0; 16] {
        return Err(Error::InvalidRequest);
    }
    let mut fresh_id = [0u8; 16];
    openssl::rand::rand_bytes(&mut fresh_id).map_err(|_| Error::Storage)?;
    if fresh_id == [0; 16] {
        return Err(Error::Storage);
    }
    let request = boreas_proto::next::address::Message::Allocate { nonce };
    let (binding, response) = allocator.assign_request(
        access,
        attachment,
        directory,
        signer,
        &request,
        crate::next_lease::LeaseId::from_bytes(fresh_id),
        now,
    )?;
    let certificate = match response {
        boreas_proto::next::address::Message::Assign { certificate } => certificate,
        _ => return Err(Error::MissingOrInvalidState),
    };
    Ok(CurrentLease {
        binding,
        certificate: SignedLease::decode(&certificate).map_err(|_| Error::MissingOrInvalidState)?,
    })
}

/// Renew one exact lease. The successor certificate is committed before return.
/// The caller must fence old forwarding before invoking this. Renewal and signing
/// are separate durable commits: on a signing/authorization error the successor
/// may already be committed but unsigned. Only an exact old-epoch retry, while
/// still permitted by the allocator and live gate, may complete it; after a
/// crash, recovery quarantines the session. A storage error requires recovery.
#[allow(
    clippy::too_many_arguments,
    reason = "verified access, attachment, directory and signer stay independent"
)]
pub fn renew<S, A>(
    allocator: &mut Allocator<S, A>,
    access: &VerifiedInitialAccess,
    attachment: &VerifiedAttachmentGrant,
    directory: &VerifiedDirectory,
    signer: &LeaseSigner,
    old: LeaseBinding,
    now: LeaseTime,
) -> Result<CurrentLease, Error>
where
    S: DurableStore,
    A: LiveAuthority,
{
    let (next, _) = allocator.renew(access, attachment, old, now)?;
    let certificate =
        allocator.issue_certificate(access, attachment, directory, signer, next, now)?;
    Ok(CurrentLease {
        binding: next,
        certificate,
    })
}

/// Release one exact lease and quarantine it for `hold`. No certificate remains.
pub fn release<S, A>(
    allocator: &mut Allocator<S, A>,
    access: &VerifiedInitialAccess,
    attachment: &VerifiedAttachmentGrant,
    binding: LeaseBinding,
    hold: LeaseDuration,
    now: LeaseTime,
) -> Result<LeaseTime, Error>
where
    S: DurableStore,
    A: LiveAuthority,
{
    allocator.release(access, attachment, binding, hold, now)
}

/// Revalidate and return the exact certificate committed for this binding.
/// Like issuance, this requires a currently authorized, request-bound channel,
/// a current directory and signer, trusted time, and a live store fence. The
/// envelope is checked against the binding, current authorities, signed expiry
/// and both signatures; its mere presence on disk is not sufficient. An unsigned
/// row returns `Error::NotFound` without signing. This is not a forwarding permit.
/// Hold the runtime's publication gate
/// through actual distribution, not merely through this call.
#[allow(
    clippy::too_many_arguments,
    reason = "verified access, attachment, directory and signer stay independent"
)]
pub fn current_lease<S, A>(
    allocator: &mut Allocator<S, A>,
    access: &VerifiedInitialAccess,
    attachment: &VerifiedAttachmentGrant,
    directory: &VerifiedDirectory,
    signer: &LeaseSigner,
    binding: LeaseBinding,
    now: LeaseTime,
) -> Result<CurrentLease, Error>
where
    S: DurableStore,
    A: LiveAuthority,
{
    let certificate =
        allocator.existing_certificate(access, attachment, directory, signer, binding, now)?;
    Ok(CurrentLease {
        binding,
        certificate,
    })
}

/// Production store: the existing Linux snapshot file and its checkpoint.
pub type LeaseStore<C> = FileStore<C>;

/// Open that store only. Missing, partial, or rolled-back images stay closed.
pub fn open_store<C: Checkpoint>(
    path: &std::path::Path,
    owner: u32,
    checkpoint: C,
) -> Result<LeaseStore<C>, crate::next_address::StoreError> {
    FileStore::open(path, owner, checkpoint)
}

/// Open the allocator snapshot against the shared cross-host fence.
///
/// `fence_socket` is the absolute Unix socket of the single
/// [`crate::next_address_store::fence_server::FenceServer`] every host uses.
/// The returned checkpoint acquires one owner token (`> 1`) on the first fence
/// check and refuses a later token, so this store cannot keep writing after
/// another process has taken the authority. `LocalCheckpoint` is not accepted
/// here: its token is always 1 and does not exclude another host.
pub fn open_fenced_store(
    path: &std::path::Path,
    owner: u32,
    fence_socket: &std::path::Path,
) -> Result<
    LeaseStore<crate::next_address_store::UnixSocketCheckpoint>,
    crate::next_address::StoreError,
> {
    let checkpoint = crate::next_address_store::UnixSocketCheckpoint::open(fence_socket)?;
    FileStore::open(path, owner, checkpoint)
}

/// Provision the snapshot once, through the same shared fence. The fence must
/// already have no head. A failed call leaves both files for an operator; it
/// does not reset the fencing token or re-provision an empty pool.
pub fn create_fenced_store(
    path: &std::path::Path,
    owner: u32,
    fence_socket: &std::path::Path,
    initial: &crate::next_address::Snapshot,
) -> Result<
    LeaseStore<crate::next_address_store::UnixSocketCheckpoint>,
    crate::next_address::StoreError,
> {
    let checkpoint = crate::next_address_store::UnixSocketCheckpoint::open(fence_socket)?;
    FileStore::create(path, owner, checkpoint, initial)
}
