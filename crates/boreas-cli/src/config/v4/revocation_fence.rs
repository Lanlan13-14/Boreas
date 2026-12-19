//! Conservative startup gate for CLI v4 revocation authority.
//!
//! No transport or state mutation is authorized by a local signed object.
//! Until an authenticated live multi-Core reconciliation provider is installed,
//! every operation returns unavailable. This adapter intentionally has no
//! permissive default and does not initialize AuthorityStore or checkpoints.

use std::{error::Error, fmt, io};

/// Actions sharing one authorization fence in the v4 lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Startup,
    #[allow(
        dead_code,
        reason = "test-only action: only tests construct Attach; production StartupProvider uses Startup"
    )]
    Attach,
    #[allow(dead_code, reason = "test-only action: only tests construct Business")]
    Business,
    #[allow(dead_code, reason = "test-only action: only tests construct Address")]
    Address,
}

/// Evidence supplied only by a trusted, live authority/reconciliation service.
/// A provider may report synchronized only after authenticated live Core
/// reconciliation, durable anti-rollback validation, and atomic resource
/// fencing are all in place for the requested action. A local signed object,
/// cached READY result, or successful signature check alone is insufficient.
pub trait LiveRevocationProvider: Send + Sync {
    fn synchronized(&self, action: Action) -> io::Result<bool>;
}

/// Why the startup fence did not authorize an operation.
#[derive(Debug)]
pub enum FenceError {
    /// No production reconciliation provider is installed.
    ProviderUnavailable,
    /// The provider is installed but could not establish complete readiness.
    Unsynchronized,
    /// The provider failed while consulting its authoritative live state.
    Provider(io::Error),
}

impl fmt::Display for FenceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProviderUnavailable => formatter.write_str(
                "authenticated live Core reconciliation provider is not installed; durable anti-rollback and atomic resource fencing are unavailable",
            ),
            Self::Unsynchronized => formatter.write_str(
                "authenticated live Core reconciliation did not establish readiness; startup remains fenced",
            ),
            Self::Provider(error) => write!(
                formatter,
                "live Core revocation reconciliation provider failed; startup remains fenced: {error}",
            ),
        }
    }
}

impl Error for FenceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Provider(error) => Some(error),
            Self::ProviderUnavailable | Self::Unsynchronized => None,
        }
    }
}

/// Fail-closed common fence. An absent provider is always a denial.
#[allow(
    dead_code,
    reason = "orphan adapter: production startup uses StartupProvider directly; RevocationFence is exercised only by tests until a live provider is installed"
)]
pub struct RevocationFence {
    provider: Option<Box<dyn LiveRevocationProvider>>,
}
#[allow(
    dead_code,
    reason = "orphan adapter methods: exercised only by tests; no production caller"
)]
impl RevocationFence {
    pub fn unavailable() -> Self {
        Self { provider: None }
    }
    pub fn with_provider(provider: Box<dyn LiveRevocationProvider>) -> Self {
        Self {
            provider: Some(provider),
        }
    }
    pub fn check(&self, action: Action) -> Result<(), FenceError> {
        let provider = self
            .provider
            .as_ref()
            .ok_or(FenceError::ProviderUnavailable)?;
        match provider.synchronized(action) {
            Ok(true) => Ok(()),
            Ok(false) => Err(FenceError::Unsynchronized),
            Err(error) => Err(FenceError::Provider(error)),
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
    struct Failed;
    impl LiveRevocationProvider for Failed {
        fn synchronized(&self, _: Action) -> io::Result<bool> {
            Err(io::Error::other("test provider failure"))
        }
    }

    #[test]
    fn unavailable_and_unsynchronized_are_distinct_denials() {
        for action in [
            Action::Startup,
            Action::Attach,
            Action::Business,
            Action::Address,
        ] {
            assert!(matches!(
                RevocationFence::unavailable().check(action),
                Err(FenceError::ProviderUnavailable)
            ));
            assert!(matches!(
                RevocationFence::with_provider(Box::new(Status(false))).check(action),
                Err(FenceError::Unsynchronized)
            ));
        }
    }

    #[test]
    fn provider_errors_are_preserved_as_fail_closed() {
        let error = RevocationFence::with_provider(Box::new(Failed))
            .check(Action::Startup)
            .unwrap_err();
        assert!(matches!(&error, FenceError::Provider(_)));
        assert!(error.to_string().contains("test provider failure"));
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
