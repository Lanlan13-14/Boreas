//! Synchronous owner for a single outbound Next link. This module executes the
//! retry state machine; it does not establish authorization on its own.
//!
//! `authenticate` MUST run a fresh named handshake, HELLO, revocation reconciliation,
//! ATTACH and address authorization on every invocation. `run` MUST continue
//! checking authorization, E2E, per-packet ACL and address ownership. Never
//! return an unauthenticated object as a session. Implementations own the TUN,
//! routes, heartbeat and connection inside the session so dropping it removes
//! the entire old generation *before* any retry. No inbound/acceptor logic is
//! implemented here. Cancellation is cooperative and calls must be bounded.

use crate::next_link_retry::{
    AttemptFailure, Decision, JitterSample, LinkConfig, LinkLifecycle, LinkRole, ReconnectPolicy,
    SessionLoss, StopReason, Termination,
};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

/// Session must own every generation-scoped resource, including the heartbeat.
/// A return value must classify security/authorization failures as terminal.
pub trait LinkSession {
    fn run(&mut self, cancelled: &AtomicBool) -> SessionLoss;
}

/// Implementor performs fresh authentication and durable address admission on
/// every authentication call. A transient transport failure may retry; all security, target,
/// revocation, stale-epoch and isolation failures must be terminal.
pub trait LinkConnector {
    type Candidate;
    type Session: LinkSession;
    /// Open the original configured transport only; no target/class fallback.
    fn dial(&mut self, cancelled: &AtomicBool) -> Result<Self::Candidate, AttemptFailure>;
    /// Consumes the candidate and builds an entirely new authenticated session.
    fn authenticate(
        &mut self,
        candidate: Self::Candidate,
        cancelled: &AtomicBool,
    ) -> Result<Self::Session, AttemptFailure>;
    /// Cryptographically random sample in 0..=1000; entropy failure is fatal.
    fn jitter(&mut self) -> Option<JitterSample>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwnerExit {
    Cancelled,
    Stopped(StopReason),
    EntropyUnavailable,
    Invariant,
}

/// Run until cancellation or a terminal security/configuration failure. A
/// failed session is dropped before sampling jitter or waiting; no stale
/// heartbeat, authorization or TUN handle is retained between attempts.
pub fn run_outbound<C: LinkConnector>(
    connector: &mut C,
    config: LinkConfig,
    policy: ReconnectPolicy,
    cancelled: &AtomicBool,
) -> OwnerExit {
    if config.role() != LinkRole::Dialer {
        return OwnerExit::Invariant;
    }
    let mut lifecycle = LinkLifecycle::new(LinkRole::Dialer, policy);
    let mut decision = lifecycle.start(&config);
    loop {
        if cancelled.load(Ordering::Acquire) {
            let _ = lifecycle.shutdown(Termination::Shutdown);
            return OwnerExit::Cancelled;
        }
        decision = match decision {
            Decision::Dial { generation } => {
                let candidate = match connector.dial(cancelled) {
                    Ok(candidate) => candidate,
                    Err(failure) => {
                        if cancelled.load(Ordering::Acquire) {
                            let _ = lifecycle.shutdown(Termination::Shutdown);
                            return OwnerExit::Cancelled;
                        }
                        let jitter = if failure.is_retryable() {
                            match connector.jitter() {
                                Some(value) => value,
                                None => return OwnerExit::EntropyUnavailable,
                            }
                        } else {
                            JitterSample::ZERO
                        };
                        decision = lifecycle.on_attempt_failed(
                            generation,
                            failure,
                            &config,
                            Instant::now(),
                            jitter,
                        );
                        continue;
                    }
                };
                if cancelled.load(Ordering::Acquire) {
                    drop(candidate);
                    let _ = lifecycle.shutdown(Termination::Shutdown);
                    return OwnerExit::Cancelled;
                }
                if !matches!(
                    lifecycle.on_outbound_connected(generation),
                    Decision::Authenticate { .. }
                ) {
                    drop(candidate);
                    return OwnerExit::Invariant;
                }
                match connector.authenticate(candidate, cancelled) {
                    Ok(mut session) => {
                        if cancelled.load(Ordering::Acquire) {
                            drop(session);
                            let _ = lifecycle.shutdown(Termination::Shutdown);
                            return OwnerExit::Cancelled;
                        }
                        if !matches!(
                            lifecycle.on_authenticated(generation, &config, Instant::now()),
                            Decision::Established { .. }
                        ) {
                            drop(session);
                            return OwnerExit::Invariant;
                        }
                        let loss = session.run(cancelled);
                        // Drop before even considering another attempt. This
                        // must include closing all queues and owned routes.
                        drop(session);
                        if cancelled.load(Ordering::Acquire) {
                            let _ = lifecycle.shutdown(Termination::Shutdown);
                            return OwnerExit::Cancelled;
                        }
                        let jitter = if loss.is_retryable() {
                            match connector.jitter() {
                                Some(value) => value,
                                None => return OwnerExit::EntropyUnavailable,
                            }
                        } else {
                            JitterSample::ZERO
                        };
                        lifecycle.on_session_lost(generation, loss, &config, Instant::now(), jitter)
                    }
                    Err(failure) => {
                        if cancelled.load(Ordering::Acquire) {
                            let _ = lifecycle.shutdown(Termination::Shutdown);
                            return OwnerExit::Cancelled;
                        }
                        let jitter = if failure.is_retryable() {
                            match connector.jitter() {
                                Some(value) => value,
                                None => return OwnerExit::EntropyUnavailable,
                            }
                        } else {
                            JitterSample::ZERO
                        };
                        lifecycle.on_attempt_failed(
                            generation,
                            failure,
                            &config,
                            Instant::now(),
                            jitter,
                        )
                    }
                }
            }
            Decision::Reconnecting { retry_at, .. } => {
                while !cancelled.load(Ordering::Acquire) {
                    let remaining = retry_at.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    thread::sleep(remaining.min(Duration::from_millis(50)));
                }
                if cancelled.load(Ordering::Acquire) {
                    let _ = lifecycle.shutdown(Termination::Shutdown);
                    return OwnerExit::Cancelled;
                }
                lifecycle.on_timer(&config, Instant::now())
            }
            Decision::Stopped { reason, .. } => return OwnerExit::Stopped(reason),
            _ => return OwnerExit::Invariant,
        };
    }
}

#[cfg(test)]
mod tests;
