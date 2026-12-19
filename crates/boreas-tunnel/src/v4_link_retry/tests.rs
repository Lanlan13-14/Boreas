use super::*;
use std::time::{Duration, Instant};

const SEC: Duration = Duration::from_secs(1);

fn ms(value: u64) -> Duration {
    Duration::from_millis(value)
}

fn config(role: LinkRole, ping_ms: Option<u64>) -> LinkConfig {
    LinkConfig::new(role, ping_ms.map(Duration::from_millis)).expect("valid test config")
}

fn policy(base_ms: u64, max_ms: u64) -> ReconnectPolicy {
    ReconnectPolicy::new(ms(base_ms), ms(max_ms)).expect("valid test policy")
}

fn start_dialer(link: &mut LinkLifecycle, current: &LinkConfig) -> Generation {
    match link.start(current) {
        Decision::Dial { generation } => generation,
        other => panic!("expected Dial, got {other:?}"),
    }
}

fn connect(link: &mut LinkLifecycle, generation: Generation) -> Generation {
    match link.on_outbound_connected(generation) {
        Decision::Authenticate { generation } => generation,
        other => panic!("expected Authenticate, got {other:?}"),
    }
}

fn authenticated(
    link: &mut LinkLifecycle,
    current: &LinkConfig,
    generation: Generation,
    now: Instant,
) -> Generation {
    match link.on_authenticated(generation, current, now) {
        Decision::Established { generation, .. } => generation,
        other => panic!("expected Established, got {other:?}"),
    }
}

#[test]
fn startup_authenticates_then_drops_and_reconnects() {
    let t0 = Instant::now();
    let current = config(LinkRole::Dialer, Some(30_000));
    let bounds = policy(1_000, 30_000);
    let mut link = LinkLifecycle::new(LinkRole::Dialer, bounds);
    assert_eq!(link.role(), LinkRole::Dialer);
    assert_eq!(link.policy(), bounds);

    let first = start_dialer(&mut link, &current);
    assert_eq!(link.state(), LinkState::Dialing { generation: first });
    assert_eq!(link.next_wake(), None);
    assert_eq!(link.retry_round(), 0);
    // A session cannot be reported before the socket exists.
    assert_eq!(
        link.on_authenticated(first, &current, t0),
        Decision::Ignored(Ignored::WrongPhase)
    );

    let first = connect(&mut link, first);
    assert_eq!(
        link.state(),
        LinkState::Authenticating {
            generation: first,
            inbound: false
        }
    );
    // No heartbeat or retry timer may be armed before authentication.
    assert_eq!(link.next_wake(), None);

    let up = t0 + SEC;
    let Decision::Established {
        generation,
        ping_interval,
        since,
    } = link.on_authenticated(first, &current, up)
    else {
        panic!("expected Established");
    };
    assert_eq!(generation, first);
    assert_eq!(ping_interval, Some(ms(30_000)));
    assert_eq!(since, up);
    assert_eq!(
        link.state(),
        LinkState::Active {
            generation: first,
            ping_interval: Some(ms(30_000)),
            since: up,
        }
    );
    assert_eq!(link.next_wake(), None);
    assert_eq!(link.retry_round(), 0);

    let lost = up + ms(30_000);
    let Decision::Reconnecting {
        dropped,
        retry_at,
        retry_round,
    } = link.on_session_lost(
        first,
        SessionLoss::HeartbeatTimeout,
        &current,
        lost,
        JitterSample::ZERO,
    )
    else {
        panic!("expected Reconnecting");
    };
    assert_eq!(dropped, first);
    assert_eq!(retry_round, 0);
    assert_eq!(retry_at, lost + ms(500));
    let LinkState::Backoff {
        until,
        retry_round: state_round,
    } = link.state()
    else {
        panic!("expected Backoff");
    };
    assert_eq!(until, retry_at);
    assert_eq!(state_round, 0);
    assert_eq!(link.next_wake(), Some(retry_at));
    assert_eq!(link.retry_round(), 1);

    // The old session is gone: its results cannot revive or re-drop it.
    assert_eq!(
        link.on_session_lost(
            first,
            SessionLoss::Transport,
            &current,
            lost,
            JitterSample::ZERO
        ),
        Decision::Ignored(Ignored::StaleGeneration)
    );
    assert_eq!(
        link.on_authenticated(first, &current, lost),
        Decision::Ignored(Ignored::StaleGeneration)
    );

    assert_eq!(
        link.on_timer(&current, retry_at - ms(1)),
        Decision::Ignored(Ignored::NotDue)
    );
    let Decision::Dial { generation: second } = link.on_timer(&current, retry_at) else {
        panic!("expected Dial after the backoff deadline");
    };
    assert!(second > first);
    assert!(second.get() > first.get());
    assert_eq!(link.state(), LinkState::Dialing { generation: second });
    assert_eq!(link.next_wake(), None);
    assert_eq!(
        link.on_timer(&current, retry_at),
        Decision::Ignored(Ignored::Concurrent)
    );
}

#[test]
fn acceptor_never_dials_and_reauthenticates_with_current_interval() {
    let t0 = Instant::now();
    let current = config(LinkRole::Acceptor, None);
    let mut link = LinkLifecycle::new(LinkRole::Acceptor, policy(1_000, 30_000));

    assert_eq!(
        link.start(&current),
        Decision::AwaitInbound { dropped: None }
    );
    assert_eq!(link.next_wake(), None);
    assert_eq!(
        link.on_timer(&current, t0),
        Decision::Ignored(Ignored::WrongPhase)
    );

    let Decision::Authenticate { generation: first } = link.on_inbound(&current) else {
        panic!("expected Authenticate");
    };
    assert_eq!(
        link.on_inbound(&current),
        Decision::Ignored(Ignored::Concurrent)
    );

    let up = t0 + SEC;
    let Decision::Established {
        generation,
        ping_interval,
        ..
    } = link.on_authenticated(first, &current, up)
    else {
        panic!("expected Established");
    };
    assert_eq!(generation, first);
    assert_eq!(
        ping_interval, None,
        "response-only ingress arms no local probe"
    );
    assert_eq!(
        link.on_inbound(&current),
        Decision::Ignored(Ignored::Concurrent)
    );

    let lost = up + SEC;
    let Decision::AwaitInbound {
        dropped: Some(dropped),
    } = link.on_session_lost(
        first,
        SessionLoss::PeerClosed,
        &current,
        lost,
        JitterSample::FULL,
    )
    else {
        panic!("expected AwaitInbound");
    };
    assert_eq!(dropped, first);
    assert_eq!(link.next_wake(), None, "an acceptor never schedules a dial");
    assert_eq!(
        link.on_timer(&current, lost + SEC),
        Decision::Ignored(Ignored::WrongPhase)
    );

    let Decision::Authenticate { generation: second } = link.on_inbound(&current) else {
        panic!("expected Authenticate");
    };
    assert!(second > first);

    // A configuration reload is observed at the next authentication, not
    // inherited from the earlier session.
    let changed = config(LinkRole::Acceptor, Some(45_000));
    let Decision::Established {
        ping_interval: Some(interval),
        since,
        ..
    } = link.on_authenticated(second, &changed, lost + SEC)
    else {
        panic!("expected Established");
    };
    assert_eq!(interval, ms(45_000));
    assert_eq!(since, lost + SEC);

    let Decision::Stopped {
        reason: StopReason::Security(SecurityFailure::Revoked),
        dropped: Some(revoked),
    } = link.on_session_lost(
        second,
        SessionLoss::Security(SecurityFailure::Revoked),
        &changed,
        lost + SEC + SEC,
        JitterSample::ZERO,
    )
    else {
        panic!("expected terminal revocation");
    };
    assert_eq!(revoked, second);
    assert_eq!(link.next_wake(), None);
    assert_eq!(
        link.on_timer(&changed, lost + SEC + SEC + SEC),
        Decision::Ignored(Ignored::WrongPhase)
    );
}

#[test]
fn acceptor_pre_auth_transport_failure_waits_without_a_retry_timer() {
    let t0 = Instant::now();
    let current = config(LinkRole::Acceptor, Some(20_000));
    let mut link = LinkLifecycle::new(LinkRole::Acceptor, policy(1_000, 30_000));

    assert_eq!(
        link.start(&current),
        Decision::AwaitInbound { dropped: None }
    );
    let Decision::Authenticate { generation } = link.on_inbound(&current) else {
        panic!("expected Authenticate");
    };
    assert_eq!(
        link.on_attempt_failed(
            generation,
            AttemptFailure::Transport,
            &current,
            t0 + SEC,
            JitterSample::FULL,
        ),
        Decision::AwaitInbound {
            dropped: Some(generation),
        }
    );
    assert_eq!(link.next_wake(), None, "an acceptor never schedules a dial");
    assert_eq!(link.retry_round(), 0);
    assert_eq!(
        link.on_timer(&current, t0 + SEC),
        Decision::Ignored(Ignored::WrongPhase)
    );

    let Decision::Authenticate { generation: next } = link.on_inbound(&current) else {
        panic!("expected Authenticate");
    };
    assert!(next > generation);
}

#[test]
fn backoff_is_bounded_and_traffic_cannot_reset_it() {
    let current = config(LinkRole::Dialer, Some(30_000));
    let mut link = LinkLifecycle::new(LinkRole::Dialer, policy(1_000, 5_000));
    let mut now = Instant::now();
    let mut generation = start_dialer(&mut link, &current);

    for round in 0..8u32 {
        let Decision::Reconnecting {
            dropped,
            retry_at,
            retry_round,
        } = link.on_attempt_failed(
            generation,
            AttemptFailure::Transport,
            &current,
            now,
            JitterSample::FULL,
        )
        else {
            panic!("expected Reconnecting");
        };
        assert_eq!(dropped, generation);
        assert_eq!(retry_round, round);
        let window = (ms(1_000) * (1u32 << round.min(3))).min(ms(5_000));
        assert_eq!(retry_at, now + window, "round {round} must be capped");
        assert_eq!(link.retry_round(), round + 1);
        assert_eq!(link.next_wake(), Some(retry_at));

        // Neither a Pong nor arbitrary traffic may move the deadline or reset
        // the round.
        let frozen = link.state();
        for _ in 0..4 {
            assert_eq!(link.on_activity(), Decision::Unchanged);
        }
        assert_eq!(link.state(), frozen);
        assert_eq!(link.retry_round(), round + 1);
        assert_eq!(link.next_wake(), Some(retry_at));

        now = retry_at;
        let Decision::Dial { generation: next } = link.on_timer(&current, now) else {
            panic!("expected Dial at the retry deadline");
        };
        assert!(next > generation);
        generation = next;
    }

    let generation = connect(&mut link, generation);
    let up = now + SEC;
    let Decision::Established {
        generation: live,
        ping_interval,
        ..
    } = link.on_authenticated(generation, &current, up)
    else {
        panic!("expected Established");
    };
    assert_eq!(live, generation);
    assert_eq!(ping_interval, Some(ms(30_000)));
    // Only a newly authenticated session resets the retry round.
    assert_eq!(link.retry_round(), 0);
    let lost = up + SEC;
    let Decision::Reconnecting {
        retry_at,
        retry_round: 0,
        ..
    } = link.on_session_lost(
        live,
        SessionLoss::Transport,
        &current,
        lost,
        JitterSample::FULL,
    )
    else {
        panic!("expected Reconnecting");
    };
    assert_eq!(retry_at, lost + ms(1_000));
}

#[test]
fn configuration_and_policy_validation_is_bounded() {
    assert_eq!(
        LinkConfig::new(LinkRole::Dialer, Some(Duration::ZERO)),
        Err(LinkConfigError::ZeroPingInterval)
    );
    assert!(LinkConfig::new(LinkRole::Dialer, None).is_ok());
    assert_eq!(
        ReconnectPolicy::new(Duration::ZERO, ms(1)),
        Err(ReconnectPolicyError::ZeroBase)
    );
    assert_eq!(
        ReconnectPolicy::new(ms(2), ms(1)),
        Err(ReconnectPolicyError::MaxBelowBase)
    );
    assert_eq!(
        ReconnectPolicy::new(ms(1), MAX_RECONNECT_DELAY + SEC),
        Err(ReconnectPolicyError::MaxAboveCeiling)
    );
    assert_eq!(JitterSample::new(1_001), None);
    assert_eq!(JitterSample::new(0).map(JitterSample::permille), Some(0));
    let snapshot = config(LinkRole::Dialer, Some(1_500));
    assert_eq!(snapshot.role(), LinkRole::Dialer);
    assert_eq!(snapshot.ping_interval(), Some(ms(1_500)));
    assert_eq!(ReconnectPolicy::DEFAULT.base(), DEFAULT_RECONNECT_BASE);
    assert_eq!(ReconnectPolicy::DEFAULT.max(), DEFAULT_RECONNECT_MAX);
    assert!(AttemptFailure::Transport.is_retryable());
    assert!(!AttemptFailure::Security(SecurityFailure::Authentication).is_retryable());
    assert!(SessionLoss::HeartbeatTimeout.is_retryable());
    assert!(!SessionLoss::NonRetryable.is_retryable());

    let policy = policy(1_000, 30_000);
    assert_eq!(policy.delay(0, JitterSample::ZERO), ms(500));
    assert_eq!(policy.delay(0, JitterSample::FULL), ms(1_000));
    assert_eq!(policy.delay(20, JitterSample::FULL), ms(30_000));
    for round in 0..40u32 {
        let window = (ms(1_000) * (1u32 << round.min(5))).min(ms(30_000));
        let low = policy.delay(round, JitterSample::ZERO);
        let high = policy.delay(round, JitterSample::FULL);
        assert_eq!(low, window / 2, "lower bound for round {round}");
        assert_eq!(high, window, "upper bound for round {round}");
    }
}

#[test]
fn concurrent_attempts_and_duplicate_completions_are_refused() {
    let t0 = Instant::now();
    let current = config(LinkRole::Dialer, Some(30_000));
    let mut link = LinkLifecycle::new(LinkRole::Dialer, policy(1_000, 30_000));
    let first = start_dialer(&mut link, &current);

    assert_eq!(link.start(&current), Decision::Ignored(Ignored::WrongPhase));
    assert_eq!(
        link.on_timer(&current, t0),
        Decision::Ignored(Ignored::Concurrent)
    );
    assert_eq!(
        link.on_inbound(&current),
        Decision::Ignored(Ignored::UnexpectedInbound)
    );

    let first = connect(&mut link, first);
    assert_eq!(
        link.on_outbound_connected(first),
        Decision::Ignored(Ignored::WrongPhase)
    );
    assert_eq!(
        link.on_timer(&current, t0),
        Decision::Ignored(Ignored::Concurrent)
    );
    let up = t0 + SEC;
    let _ = authenticated(&mut link, &current, first, up);
    assert_eq!(
        link.on_inbound(&current),
        Decision::Ignored(Ignored::UnexpectedInbound)
    );
    assert_eq!(
        link.on_timer(&current, up),
        Decision::Ignored(Ignored::WrongPhase)
    );
    assert_eq!(link.start(&current), Decision::Ignored(Ignored::WrongPhase));
    assert_eq!(
        link.on_authenticated(first, &current, up),
        Decision::Ignored(Ignored::WrongPhase)
    );

    let acceptor_config = config(LinkRole::Acceptor, None);
    let mut acceptor = LinkLifecycle::new(LinkRole::Acceptor, policy(1_000, 30_000));
    assert_eq!(
        acceptor.start(&acceptor_config),
        Decision::AwaitInbound { dropped: None }
    );
    assert_eq!(
        acceptor.on_timer(&acceptor_config, t0),
        Decision::Ignored(Ignored::WrongPhase)
    );
    let Decision::Authenticate {
        generation: inbound,
    } = acceptor.on_inbound(&acceptor_config)
    else {
        panic!("expected Authenticate");
    };
    assert_eq!(
        acceptor.on_inbound(&acceptor_config),
        Decision::Ignored(Ignored::Concurrent)
    );
    assert_eq!(
        acceptor.on_outbound_connected(inbound),
        Decision::Ignored(Ignored::WrongPhase)
    );
    let _ = authenticated(&mut acceptor, &acceptor_config, inbound, t0 + SEC);
    assert_eq!(
        acceptor.on_inbound(&acceptor_config),
        Decision::Ignored(Ignored::Concurrent)
    );
}

#[test]
fn security_failures_are_terminal_without_a_fallback() {
    let t0 = Instant::now();
    let current = config(LinkRole::Dialer, Some(30_000));
    for security in [
        SecurityFailure::Authentication,
        SecurityFailure::NotAuthorized,
        SecurityFailure::Revoked,
        SecurityFailure::Fenced,
        SecurityFailure::TargetMismatch,
    ] {
        let mut link = LinkLifecycle::new(LinkRole::Dialer, policy(1_000, 30_000));
        let first = start_dialer(&mut link, &current);
        let first = connect(&mut link, first);
        assert_eq!(
            link.on_attempt_failed(
                first,
                AttemptFailure::Security(security),
                &current,
                t0 + SEC,
                JitterSample::ZERO,
            ),
            Decision::Stopped {
                reason: StopReason::Security(security),
                dropped: Some(first),
            },
            "{security:?} must not schedule a retry or another target"
        );
        assert_eq!(link.next_wake(), None);
        assert_eq!(link.retry_round(), 0);
        assert_eq!(
            link.on_timer(&current, t0 + SEC + SEC),
            Decision::Ignored(Ignored::WrongPhase)
        );
        assert_eq!(
            link.on_authenticated(first, &current, t0 + SEC),
            Decision::Ignored(Ignored::StaleGeneration)
        );
        assert_eq!(link.on_activity(), Decision::Unchanged);
    }

    let mut link = LinkLifecycle::new(LinkRole::Dialer, policy(1_000, 30_000));
    let first = start_dialer(&mut link, &current);
    let first = connect(&mut link, first);
    let live = authenticated(&mut link, &current, first, t0 + SEC);
    let Decision::Stopped {
        reason: StopReason::Security(SecurityFailure::Revoked),
        dropped: Some(dropped),
    } = link.on_session_lost(
        live,
        SessionLoss::Security(SecurityFailure::Revoked),
        &current,
        t0 + SEC + SEC,
        JitterSample::ZERO,
    )
    else {
        panic!("expected terminal revocation");
    };
    assert_eq!(dropped, live);
    assert_eq!(link.next_wake(), None);
}

#[test]
fn non_retryable_failures_and_proactive_termination_stay_stopped() {
    let t0 = Instant::now();
    let current = config(LinkRole::Dialer, Some(30_000));

    let mut failed = LinkLifecycle::new(LinkRole::Dialer, policy(1_000, 30_000));
    let first = start_dialer(&mut failed, &current);
    assert_eq!(
        failed.on_attempt_failed(
            first,
            AttemptFailure::NonRetryable,
            &current,
            t0,
            JitterSample::ZERO,
        ),
        Decision::Stopped {
            reason: StopReason::NonRetryable,
            dropped: Some(first),
        }
    );
    assert_eq!(failed.next_wake(), None);
    assert_eq!(
        failed.shutdown(Termination::Operator),
        Decision::Ignored(Ignored::WrongPhase)
    );

    let mut session_failed = LinkLifecycle::new(LinkRole::Dialer, policy(1_000, 30_000));
    let first = start_dialer(&mut session_failed, &current);
    let first = connect(&mut session_failed, first);
    let live = authenticated(&mut session_failed, &current, first, t0 + SEC);
    let Decision::Stopped {
        reason: StopReason::NonRetryable,
        dropped: Some(dropped),
    } = session_failed.on_session_lost(
        live,
        SessionLoss::NonRetryable,
        &current,
        t0 + SEC + SEC,
        JitterSample::ZERO,
    )
    else {
        panic!("expected a terminal non-retryable loss");
    };
    assert_eq!(dropped, live);
    assert_eq!(session_failed.next_wake(), None);

    let mut reconfigured = LinkLifecycle::new(LinkRole::Dialer, policy(1_000, 30_000));
    assert!(matches!(
        reconfigured.shutdown(Termination::Reconfigured),
        Decision::Stopped {
            reason: StopReason::Proactive(Termination::Reconfigured),
            dropped: None,
        }
    ));

    let mut active = LinkLifecycle::new(LinkRole::Dialer, policy(1_000, 30_000));
    let first = start_dialer(&mut active, &current);
    let first = connect(&mut active, first);
    let live = authenticated(&mut active, &current, first, t0 + SEC);
    let Decision::Stopped {
        reason: StopReason::Proactive(Termination::Operator),
        dropped: Some(dropped),
    } = active.shutdown(Termination::Operator)
    else {
        panic!("expected proactive termination");
    };
    assert_eq!(dropped, live);
    assert_eq!(active.next_wake(), None);
    assert_eq!(
        active.on_timer(&current, t0 + SEC + SEC),
        Decision::Ignored(Ignored::WrongPhase)
    );
    assert_eq!(
        active.on_authenticated(live, &current, t0 + SEC + SEC),
        Decision::Ignored(Ignored::StaleGeneration)
    );
    assert_eq!(
        active.on_session_lost(
            live,
            SessionLoss::Transport,
            &current,
            t0 + SEC + SEC,
            JitterSample::ZERO
        ),
        Decision::Ignored(Ignored::StaleGeneration)
    );
    assert_eq!(
        active.shutdown(Termination::Shutdown),
        Decision::Ignored(Ignored::WrongPhase)
    );
}

#[test]
fn stale_generations_are_ignored_and_cannot_be_revived() {
    let t0 = Instant::now();
    let current = config(LinkRole::Dialer, Some(30_000));
    let mut link = LinkLifecycle::new(LinkRole::Dialer, policy(1_000, 30_000));

    let first = start_dialer(&mut link, &current);
    let first = connect(&mut link, first);
    let failed_at = t0 + SEC;
    let Decision::Reconnecting { retry_at, .. } = link.on_attempt_failed(
        first,
        AttemptFailure::Transport,
        &current,
        failed_at,
        JitterSample::ZERO,
    ) else {
        panic!("expected Reconnecting");
    };
    assert_eq!(
        link.on_outbound_connected(first),
        Decision::Ignored(Ignored::StaleGeneration)
    );
    assert_eq!(
        link.on_authenticated(first, &current, failed_at),
        Decision::Ignored(Ignored::StaleGeneration)
    );
    assert_eq!(
        link.on_attempt_failed(
            first,
            AttemptFailure::Transport,
            &current,
            failed_at,
            JitterSample::ZERO
        ),
        Decision::Ignored(Ignored::StaleGeneration)
    );
    assert_eq!(
        link.on_session_lost(
            first,
            SessionLoss::Transport,
            &current,
            failed_at,
            JitterSample::ZERO
        ),
        Decision::Ignored(Ignored::StaleGeneration)
    );

    let Decision::Dial { generation: second } = link.on_timer(&current, retry_at) else {
        panic!("expected Dial");
    };
    assert!(second > first);
    assert_eq!(link.state(), LinkState::Dialing { generation: second });
    assert_eq!(
        link.on_outbound_connected(first),
        Decision::Ignored(Ignored::StaleGeneration)
    );
    assert_eq!(
        link.on_authenticated(first, &current, failed_at),
        Decision::Ignored(Ignored::StaleGeneration)
    );
    assert_eq!(
        link.on_attempt_failed(
            first,
            AttemptFailure::Transport,
            &current,
            failed_at,
            JitterSample::ZERO
        ),
        Decision::Ignored(Ignored::StaleGeneration)
    );
    assert_eq!(
        link.on_session_lost(
            first,
            SessionLoss::Transport,
            &current,
            failed_at,
            JitterSample::ZERO
        ),
        Decision::Ignored(Ignored::StaleGeneration)
    );

    let second = connect(&mut link, second);
    let up = retry_at + SEC;
    let live = authenticated(&mut link, &current, second, up);
    let lost = up + SEC;
    assert!(matches!(
        link.on_session_lost(
            live,
            SessionLoss::Transport,
            &current,
            lost,
            JitterSample::ZERO
        ),
        Decision::Reconnecting { .. }
    ));
    // The superseded session's late results stay stale even while the new
    // attempt is in backoff.
    assert_eq!(
        link.on_session_lost(
            first,
            SessionLoss::Transport,
            &current,
            lost,
            JitterSample::ZERO
        ),
        Decision::Ignored(Ignored::StaleGeneration)
    );
    assert_eq!(
        link.on_authenticated(first, &current, lost),
        Decision::Ignored(Ignored::StaleGeneration)
    );
    assert_eq!(link.retry_round(), 1);
}

#[test]
fn role_change_is_fatal_and_interval_is_read_only_after_authentication() {
    let t0 = Instant::now();
    let dial = config(LinkRole::Dialer, Some(30_000));
    let mut link = LinkLifecycle::new(LinkRole::Dialer, policy(1_000, 30_000));
    let first = start_dialer(&mut link, &dial);
    let first = connect(&mut link, first);
    let up = t0 + SEC;
    let live = authenticated(&mut link, &dial, first, up);

    // A reload that would turn the original dialer into an acceptor is not a
    // direction switch: it fails closed and drops the live session.
    let changed = config(LinkRole::Acceptor, Some(10_000));
    assert_eq!(
        link.on_session_lost(
            live,
            SessionLoss::Transport,
            &changed,
            up + SEC,
            JitterSample::ZERO
        ),
        Decision::Stopped {
            reason: StopReason::Configuration,
            dropped: Some(live),
        }
    );
    assert_eq!(link.next_wake(), None);
    assert_eq!(
        link.on_timer(&dial, up + SEC + SEC),
        Decision::Ignored(Ignored::WrongPhase)
    );

    let mut fresh = LinkLifecycle::new(LinkRole::Dialer, policy(1_000, 30_000));
    assert_eq!(
        fresh.start(&changed),
        Decision::Stopped {
            reason: StopReason::Configuration,
            dropped: None,
        }
    );
    assert_eq!(fresh.next_wake(), None);

    let mut candidate = LinkLifecycle::new(LinkRole::Dialer, policy(1_000, 30_000));
    let first = start_dialer(&mut candidate, &dial);
    let first = connect(&mut candidate, first);
    assert_eq!(
        candidate.on_authenticated(first, &changed, up),
        Decision::Stopped {
            reason: StopReason::Configuration,
            dropped: Some(first),
        }
    );
    assert_eq!(candidate.next_wake(), None);

    let mut other = LinkLifecycle::new(LinkRole::Dialer, policy(1_000, 30_000));
    let first = start_dialer(&mut other, &dial);
    let first = connect(&mut other, first);
    let live = authenticated(&mut other, &dial, first, up);
    let reloaded = config(LinkRole::Dialer, Some(10_000));
    let lost = up + SEC;
    let Decision::Reconnecting { retry_at, .. } = other.on_session_lost(
        live,
        SessionLoss::Transport,
        &reloaded,
        lost,
        JitterSample::ZERO,
    ) else {
        panic!("expected Reconnecting");
    };
    let Decision::Dial { generation: next } = other.on_timer(&reloaded, retry_at) else {
        panic!("expected Dial");
    };
    // Nothing has armed the next session's timer yet.
    assert_eq!(other.next_wake(), None);
    let next = connect(&mut other, next);
    let Decision::Established { ping_interval, .. } =
        other.on_authenticated(next, &reloaded, retry_at + SEC)
    else {
        panic!("expected Established");
    };
    // The current interval is used, not the value cached from the old session.
    assert_eq!(ping_interval, Some(ms(10_000)));
}

#[test]
fn exhausted_generations_stop_instead_of_reusing_the_last_identifier() {
    let dial = config(LinkRole::Dialer, None);
    let mut owner = LinkLifecycle::new(LinkRole::Dialer, policy(1_000, 30_000));
    owner.generation = u64::MAX - 1;
    let last = start_dialer(&mut owner, &dial);
    assert_eq!(last.get(), u64::MAX);
    let now = Instant::now();
    let Decision::Reconnecting { retry_at, .. } = owner.on_attempt_failed(
        last, AttemptFailure::Transport, &dial, now, JitterSample::ZERO,
    ) else { panic!("expected backoff") };
    assert_eq!(owner.on_timer(&dial, retry_at), Decision::Stopped {
        reason: StopReason::GenerationExhausted, dropped: None,
    });
    assert_eq!(owner.on_timer(&dial, retry_at), Decision::Ignored(Ignored::WrongPhase));

    let accept = config(LinkRole::Acceptor, None);
    let mut inbound = LinkLifecycle::new(LinkRole::Acceptor, policy(1_000, 30_000));
    inbound.generation = u64::MAX;
    assert!(matches!(inbound.start(&accept), Decision::AwaitInbound { .. }));
    assert_eq!(inbound.on_inbound(&accept), Decision::Stopped {
        reason: StopReason::GenerationExhausted, dropped: None,
    });
}
