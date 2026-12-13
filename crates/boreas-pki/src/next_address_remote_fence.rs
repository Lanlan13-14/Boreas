//! Cross-host address checkpoint client.
//!
//! `LocalCheckpoint` is a single-host inode lock and always reports fencing
//! token 1. Two hosts using it do not exclude each other. This type refuses
//! that token. The caller supplies the read and compare-and-swap operations
//! of one shared linearizable service; this module does not pretend a local
//! file is that service.

use crate::next_address_store::{Checkpoint, Head, StoreError};

/// Checkpoint whose token and CAS both come from a remote authority.
pub struct RemoteFenceCheckpoint<C, A> {
    token: u64,
    current_head: C,
    advance: A,
}

impl<C, A> RemoteFenceCheckpoint<C, A>
where
    C: FnMut() -> Result<Option<Head>, StoreError>,
    A: FnMut(u64, Option<Head>, Head) -> Result<(), StoreError>,
{
    /// `token` must be the value just obtained from the shared authority and
    /// must be greater than the single-host token.
    pub fn new(token: u64, current_head: C, advance: A) -> Result<Self, StoreError> {
        if token <= 1 {
            return Err(StoreError);
        }
        Ok(Self {
            token,
            current_head,
            advance,
        })
    }
}

impl<C, A> Checkpoint for RemoteFenceCheckpoint<C, A>
where
    C: FnMut() -> Result<Option<Head>, StoreError>,
    A: FnMut(u64, Option<Head>, Head) -> Result<(), StoreError>,
{
    fn owner_fencing_token(&mut self) -> Result<u64, StoreError> {
        Ok(self.token)
    }

    fn current(&mut self) -> Result<Option<Head>, StoreError> {
        (self.current_head)()
    }

    fn compare_advance(&mut self, old: Option<Head>, new: Head) -> Result<(), StoreError> {
        self.compare_advance_fenced(self.token, old, new)
    }

    fn compare_advance_fenced(
        &mut self,
        fencing_token: u64,
        old: Option<Head>,
        new: Head,
    ) -> Result<(), StoreError> {
        if fencing_token != self.token || fencing_token <= 1 {
            return Err(StoreError);
        }
        (self.advance)(fencing_token, old, new)
    }
}
