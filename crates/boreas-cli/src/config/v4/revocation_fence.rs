//! Conservative startup gate for CLI v4 revocation authority.
//!
//! No transport or state mutation is authorized by a local signed object.
//! Until an authenticated live multi-Core reconciliation provider is installed,
//! every operation returns unavailable. This adapter intentionally has no
//! permissive default and does not initialize AuthorityStore or checkpoints.

use std::io;

/// Actions sharing one authorization fence in the v4 lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Startup,
    #[cfg(test)]
    Attach,
    #[cfg(test)]
    Business,
    #[cfg(test)]
    Address,
}

/// Evidence supplied only by a trusted, live authority/reconciliation service.
/// The provider must authenticate current authority, revocation epoch, Core
/// membership and report synchronization from every required Core on each call.
pub trait LiveRevocationProvider: Send + Sync {
    fn synchronized(&self, action: Action) -> io::Result<bool>;
}

/// Fail-closed common fence. An absent provider is always a denial.
pub struct RevocationFence {
    provider: Option<Box<dyn LiveRevocationProvider>>,
}
impl RevocationFence {
    pub fn unavailable() -> Self {
        Self { provider: None }
    }
    #[cfg(test)]
    pub fn with_provider(provider: Box<dyn LiveRevocationProvider>) -> Self {
        Self {
            provider: Some(provider),
        }
    }
    pub fn check(&self, action: Action) -> io::Result<()> {
        match &self.provider {
            Some(p) if p.synchronized(action)? => Ok(()),
            _ => Err(io::Error::other(
                "live multi-Core revocation reconciliation unavailable",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Status(bool);
    impl LiveRevocationProvider for Status {
        fn synchronized(&self, _: Action) -> io::Result<bool> {
            Ok(self.0)
        }
    }
    #[test]
    fn unavailable_and_unsynchronized_are_denied() {
        for action in [
            Action::Startup,
            Action::Attach,
            Action::Business,
            Action::Address,
        ] {
            assert!(RevocationFence::unavailable().check(action).is_err());
            assert!(
                RevocationFence::with_provider(Box::new(Status(false)))
                    .check(action)
                    .is_err()
            );
        }
    }
    #[test]
    fn synchronized_provider_allows_every_fenced_action() {
        let fence = RevocationFence::with_provider(Box::new(Status(true)));
        for action in [
            Action::Startup,
            Action::Attach,
            Action::Business,
            Action::Address,
        ] {
            assert!(fence.check(action).is_ok());
        }
    }
}
