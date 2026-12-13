//! Live revocation provider backed by a caller-supplied owner check.
//!
//! `RevocationOwner` is generic over checkpoint and cleanup stores. Holding
//! that owner here would drag those parameters into every CLI call site, so
//! this adapter stores only the already-bound check. The caller closes over
//! `owner.synchronized(...)` (UTC, monotonic instant, local peer, peers, and
//! grants) and hands the closure in. One line at the call site is enough.
//!
//! The owner reports `Ok(true)` only after membership, the checkpoint fence,
//! and both session directions have passed. Every other outcome is `Err`,
//! which poisons the owner. `Ok(false)` is not a result this adapter may
//! invent, and an owner error is never rewritten into success.

use std::{io, sync::Arc};

use super::revocation_fence::{Action, LiveRevocationProvider};

/// Provider that forwards every fenced action to one live owner check.
pub struct LiveOwnerProvider {
    check: Arc<dyn Fn() -> io::Result<bool> + Send + Sync>,
}

impl LiveOwnerProvider {
    /// Bind a check the caller has already closed over a revocation owner.
    pub fn new(check: impl Fn() -> io::Result<bool> + Send + Sync + 'static) -> Self {
        Self {
            check: Arc::new(check),
        }
    }
}

impl LiveRevocationProvider for LiveOwnerProvider {
    fn synchronized(&self, action: Action) -> io::Result<bool> {
        // Startup, and the test-only Attach/Business/Address variants, share
        // one live check. The owner returns `Ok(true)` or `Err`; pass `Err`
        // through unchanged and never turn it into `Ok(true)`.
        match action {
            Action::Startup | Action::Attach | Action::Business | Action::Address => {
                (self.check)()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ready_check_authorizes_startup() {
        let provider = LiveOwnerProvider::new(|| Ok(true));
        assert!(matches!(
            provider.synchronized(Action::Startup),
            Ok(true)
        ));
    }

    #[test]
    fn owner_error_is_returned_unchanged() {
        let provider = LiveOwnerProvider::new(|| {
            Err(io::Error::other("checkpoint fence refused: stale epoch"))
        });
        let error = provider.synchronized(Action::Startup).unwrap_err();
        let rendered = error.to_string();
        assert!(rendered.contains("checkpoint fence refused: stale epoch"));
        assert!(rendered.contains("stale epoch"));
    }

    #[test]
    fn attach_uses_the_same_live_check() {
        let provider = LiveOwnerProvider::new(|| Ok(true));
        assert!(matches!(provider.synchronized(Action::Attach), Ok(true)));
        let provider = LiveOwnerProvider::new(|| Err(io::Error::other("session not bilateral")));
        let error = provider.synchronized(Action::Attach).unwrap_err();
        assert!(error.to_string().contains("session not bilateral"));
    }
}
