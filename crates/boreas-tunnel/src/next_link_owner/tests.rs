use super::*;
use crate::next_link_retry::SecurityFailure;
use std::{cell::Cell, rc::Rc};

struct Session {
    live: Rc<Cell<bool>>,
    loss: SessionLoss,
}
impl Drop for Session {
    fn drop(&mut self) {
        self.live.set(false);
    }
}
impl LinkSession for Session {
    fn run(&mut self, _: &AtomicBool) -> SessionLoss {
        self.loss
    }
    fn retire(&mut self) -> Result<(), RetirementError> {
        self.live.set(false);
        Ok(())
    }
}
struct Connector {
    calls: usize,
    live: Rc<Cell<bool>>,
}
impl LinkConnector for Connector {
    type Candidate = ();
    type Session = Session;
    fn dial(&mut self, _: &AtomicBool) -> Result<(), AttemptFailure> {
        assert!(
            !self.live.get(),
            "old resources must be dropped before reconnect"
        );
        self.calls += 1;
        if self.calls == 1 {
            return Err(AttemptFailure::Transport);
        }
        Ok(())
    }
    fn authenticate(&mut self, _: (), _: &AtomicBool) -> Result<Session, AttemptFailure> {
        self.live.set(true);
        Ok(Session {
            live: self.live.clone(),
            loss: if self.calls == 2 {
                SessionLoss::HeartbeatTimeout
            } else {
                SessionLoss::Security(SecurityFailure::Revoked)
            },
        })
    }
    fn jitter(&mut self) -> Option<JitterSample> {
        Some(JitterSample::ZERO)
    }
}
#[test]
fn reconnect_drops_resources_and_revocation_stops() {
    let live = Rc::new(Cell::new(false));
    let mut connector = Connector {
        calls: 0,
        live: live.clone(),
    };
    let config = LinkConfig::new(LinkRole::Dialer, Some(Duration::from_secs(1))).unwrap();
    let policy = ReconnectPolicy::new(Duration::from_millis(2), Duration::from_millis(4)).unwrap();
    assert_eq!(
        run_outbound(&mut connector, config, policy, &AtomicBool::new(false)),
        OwnerExit::Stopped(StopReason::Security(SecurityFailure::Revoked))
    );
    assert_eq!(connector.calls, 3);
    assert!(!live.get());
}
#[test]
fn already_cancelled_never_dials() {
    let mut connector = Connector {
        calls: 0,
        live: Rc::new(Cell::new(false)),
    };
    let config = LinkConfig::new(LinkRole::Dialer, None).unwrap();
    assert_eq!(
        run_outbound(
            &mut connector,
            config,
            ReconnectPolicy::DEFAULT,
            &AtomicBool::new(true)
        ),
        OwnerExit::Cancelled
    );
    assert_eq!(connector.calls, 0);
}

#[test]
fn failed_retirement_never_reconnects() {
    struct BadSession;
    impl LinkSession for BadSession {
        fn run(&mut self, _: &AtomicBool) -> SessionLoss { SessionLoss::Transport }
        fn retire(&mut self) -> Result<(), RetirementError> { Err(RetirementError) }
    }
    struct BadConnector { attempts: usize }
    impl LinkConnector for BadConnector {
        type Candidate = ();
        type Session = BadSession;
        fn dial(&mut self, _: &AtomicBool) -> Result<(), AttemptFailure> { self.attempts += 1; Ok(()) }
        fn authenticate(&mut self, _: (), _: &AtomicBool) -> Result<BadSession, AttemptFailure> { Ok(BadSession) }
        fn jitter(&mut self) -> Option<JitterSample> { panic!("must not retry") }
    }
    let mut connector = BadConnector { attempts: 0 };
    let config = LinkConfig::new(LinkRole::Dialer, None).unwrap();
    assert_eq!(run_outbound(&mut connector, config, ReconnectPolicy::DEFAULT, &AtomicBool::new(false)), OwnerExit::RetirementFailed);
    assert_eq!(connector.attempts, 1);
}
