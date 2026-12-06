use std::{cell::Cell, rc::Rc};

use crate::next_credit::{LANE_COUNT, Lane};

use super::{Budget, CLASS_COUNT, Class, MuxQueue, QueueConfig, QueueError};

fn budget(bytes: u64, frames: u64) -> Budget {
    Budget::new(bytes, frames)
}

fn no_lanes() -> [Budget; LANE_COUNT] {
    [Budget::ZERO; LANE_COUNT]
}

fn set_lane(mut lanes: [Budget; LANE_COUNT], lane: Lane, value: Budget) -> [Budget; LANE_COUNT] {
    lanes[(lane.code() as usize) - 1] = value;
    lanes
}

fn lane(lane: Lane) -> Class {
    Class::Lane(lane)
}

#[test]
fn classes_are_stable_and_priority_is_explicit() {
    assert_eq!(Class::ALL.len(), CLASS_COUNT);
    for (index, class) in Class::ALL.iter().copied().enumerate() {
        assert_eq!(class.index(), index);
    }
    assert!(Class::Transport.is_transport());
    assert_eq!(Class::Transport.lane(), None);
    assert_eq!(lane(Lane::Business).lane(), Some(Lane::Business));
    assert!(Class::Transport.is_priority());
    assert!(lane(Lane::Revoke).is_priority());
    assert!(!lane(Lane::Business).is_priority());
}

#[test]
fn config_reserves_transport_and_rejects_impossible_limits() {
    let session = budget(100, 10);
    let transport = budget(20, 2);
    let lanes = set_lane(
        set_lane(no_lanes(), Lane::Business, budget(40, 4)),
        Lane::Control,
        budget(10, 1),
    );
    let rounds = set_lane(
        set_lane(no_lanes(), Lane::Business, budget(5, 4)),
        Lane::Control,
        budget(10, 1),
    );
    let config = QueueConfig::new(session, transport, lanes, rounds, budget(20, 2)).unwrap();
    assert_eq!(config.session(), session);
    assert_eq!(config.transport(), transport);
    assert_eq!(config.application(), budget(80, 8));
    assert_eq!(config.limits(Class::Transport), transport);
    assert_eq!(config.limits(lane(Lane::Business)), budget(40, 4));
    assert_eq!(config.round_limits(lane(Lane::Business)), budget(5, 4));
    // Business may exceed its round byte quota by one frame, so its worst case
    // is the 40-byte lane cap, not the 5-byte round quota.
    assert_eq!(config.max_round(), budget(20 + 40 + 10, 2 + 4 + 1));

    let oversized_lane_sum = set_lane(
        set_lane(no_lanes(), Lane::Business, budget(80, 8)),
        Lane::Control,
        budget(1, 1),
    );
    assert_eq!(
        QueueConfig::new(
            budget(100, 10),
            budget(20, 2),
            oversized_lane_sum,
            oversized_lane_sum,
            budget(20, 2)
        )
        .err(),
        Some(QueueError::InvalidLimits)
    );

    assert_eq!(
        QueueConfig::new(budget(10, 1), budget(11, 1), lanes, rounds, budget(1, 1)).err(),
        Some(QueueError::InvalidLimits)
    );
    assert_eq!(
        QueueConfig::new(
            budget(10, 0),
            Budget::ZERO,
            no_lanes(),
            no_lanes(),
            Budget::ZERO
        )
        .err(),
        Some(QueueError::InvalidLimits)
    );

    let enabled_lane = set_lane(no_lanes(), Lane::Business, budget(10, 1));
    assert_eq!(
        QueueConfig::new(
            budget(100, 10),
            Budget::ZERO,
            enabled_lane,
            no_lanes(),
            Budget::ZERO
        )
        .err(),
        Some(QueueError::InvalidLimits)
    );

    let ignored_lane_round = set_lane(
        set_lane(no_lanes(), Lane::Control, budget(10, 1)),
        Lane::Business,
        budget(1, 1),
    );
    let ignored = QueueConfig::new(
        budget(100, 10),
        Budget::ZERO,
        set_lane(no_lanes(), Lane::Control, budget(10, 1)),
        ignored_lane_round,
        Budget::ZERO,
    )
    .unwrap();
    // A disabled class has zero queue caps, so its round quota is ignored.
    assert_eq!(ignored.max_round(), budget(10, 1));

    assert_eq!(
        QueueConfig::new(
            budget(100, 10),
            Budget::ZERO,
            no_lanes(),
            no_lanes(),
            Budget::ZERO
        )
        .err(),
        Some(QueueError::InvalidLimits)
    );
    let ignored_transport_round = QueueConfig::new(
        budget(100, 10),
        Budget::ZERO,
        set_lane(no_lanes(), Lane::Control, budget(10, 1)),
        set_lane(no_lanes(), Lane::Control, budget(10, 1)),
        budget(0, 1),
    )
    .unwrap();
    assert_eq!(ignored_transport_round.max_round(), budget(10, 1));

    let overflow_lanes = set_lane(
        set_lane(no_lanes(), Lane::Business, budget(u64::MAX, 1)),
        Lane::Control,
        budget(1, 1),
    );
    let overflow_rounds = set_lane(
        set_lane(no_lanes(), Lane::Business, budget(u64::MAX, 1)),
        Lane::Control,
        budget(1, 1),
    );
    assert_eq!(
        QueueConfig::new(
            budget(u64::MAX, 10),
            Budget::ZERO,
            overflow_lanes,
            overflow_rounds,
            Budget::ZERO
        )
        .err(),
        Some(QueueError::Overflow)
    );
}

#[test]
fn rejected_enqueue_returns_the_item_and_mutates_nothing() {
    let lanes = set_lane(no_lanes(), Lane::Business, budget(10, 2));
    let rounds = set_lane(no_lanes(), Lane::Business, budget(10, 2));
    let config =
        QueueConfig::new(budget(100, 10), budget(20, 2), lanes, rounds, budget(20, 2)).unwrap();
    let mut queue = MuxQueue::new(config);

    let error = queue
        .enqueue(lane(Lane::Business), 11, "too-big")
        .unwrap_err();
    assert_eq!(error.kind(), QueueError::ItemTooLarge);
    assert_eq!(error.into_item(), "too-big");
    assert_eq!(queue.bytes_used(), 0);
    assert_eq!(queue.frames_used(), 0);

    let error = queue
        .enqueue(lane(Lane::Enroll), 0, "disabled")
        .unwrap_err();
    assert_eq!(error.kind(), QueueError::DisabledClass);
    assert_eq!(error.into_item(), "disabled");

    queue.enqueue(lane(Lane::Business), 10, "ten").unwrap();
    assert_eq!(queue.bytes_used(), 10);
    assert_eq!(queue.frames_used(), 1);

    let error = queue.enqueue(lane(Lane::Business), 1, "one").unwrap_err();
    assert_eq!(error.kind(), QueueError::ClassBytesFull);
    assert_eq!(error.into_item(), "one");
    assert_eq!(queue.bytes_used(), 10);
    assert_eq!(queue.frames_used(), 1);

    queue.enqueue(lane(Lane::Business), 0, "empty").unwrap();
    assert_eq!(queue.bytes_used(), 10);
    assert_eq!(queue.frames_used(), 2);

    let error = queue.enqueue(lane(Lane::Business), 0, "third").unwrap_err();
    assert_eq!(error.kind(), QueueError::ClassFramesFull);
    assert_eq!(queue.bytes_used(), 10);
    assert_eq!(queue.frames_used(), 2);
}

#[test]
fn full_business_does_not_block_revoke_or_transport_admission() {
    let lanes = set_lane(
        set_lane(no_lanes(), Lane::Business, budget(80, 8)),
        Lane::Revoke,
        budget(20, 2),
    );
    let rounds = lanes;
    let config =
        QueueConfig::new(budget(120, 12), budget(20, 2), lanes, rounds, budget(20, 2)).unwrap();
    assert_eq!(config.application(), budget(100, 10));
    let mut queue = MuxQueue::new(config);

    for _ in 0..8 {
        queue.enqueue(lane(Lane::Business), 10, "business").unwrap();
    }
    assert_eq!(queue.bytes_used(), 80);
    assert_eq!(queue.frames_used(), 8);

    // Business is full, but REVOKE and transport have their own admission
    // room because the lane caps partition the application pool.
    queue.enqueue(lane(Lane::Revoke), 10, "revoke-1").unwrap();
    queue.enqueue(lane(Lane::Revoke), 10, "revoke-2").unwrap();
    queue.enqueue(Class::Transport, 10, "rst").unwrap();
    queue.enqueue(Class::Transport, 10, "ping").unwrap();
    assert_eq!(queue.bytes_used(), 120);
    assert_eq!(queue.frames_used(), 12);

    let error = queue
        .enqueue(lane(Lane::Business), 1, "late-business")
        .unwrap_err();
    assert_eq!(error.kind(), QueueError::ClassBytesFull);
    let error = queue
        .enqueue(lane(Lane::Revoke), 1, "late-revoke")
        .unwrap_err();
    assert_eq!(error.kind(), QueueError::ClassBytesFull);
    let error = queue
        .enqueue(Class::Transport, 1, "late-control")
        .unwrap_err();
    assert_eq!(error.kind(), QueueError::ClassBytesFull);
    assert_eq!(queue.bytes_used(), 120);
    assert_eq!(queue.frames_used(), 12);
}

#[test]
fn byte_and_frame_caps_include_control_and_are_session_bounded() {
    let lanes = set_lane(
        set_lane(no_lanes(), Lane::Control, budget(15, 3)),
        Lane::Event,
        budget(5, 1),
    );
    let rounds = lanes;
    let config =
        QueueConfig::new(budget(30, 6), budget(10, 2), lanes, rounds, budget(10, 2)).unwrap();
    assert_eq!(config.application(), budget(20, 4));
    let mut queue = MuxQueue::new(config);

    for _ in 0..3 {
        queue.enqueue(lane(Lane::Control), 5, "control").unwrap();
    }
    queue.enqueue(lane(Lane::Event), 5, "event").unwrap();
    queue.enqueue(Class::Transport, 5, "rst").unwrap();
    queue.enqueue(Class::Transport, 5, "ping").unwrap();
    assert_eq!(queue.bytes_used(), 30);
    assert_eq!(queue.frames_used(), 6);

    let error = queue
        .enqueue(lane(Lane::Control), 0, "control-extra")
        .unwrap_err();
    assert_eq!(error.kind(), QueueError::ClassFramesFull);
    let error = queue
        .enqueue(lane(Lane::Event), 0, "event-extra")
        .unwrap_err();
    assert_eq!(error.kind(), QueueError::ClassFramesFull);
    let error = queue
        .enqueue(Class::Transport, 0, "control-extra")
        .unwrap_err();
    assert_eq!(error.kind(), QueueError::ClassFramesFull);
    assert_eq!(queue.bytes_used(), 30);
    assert_eq!(queue.frames_used(), 6);
}

#[test]
fn transport_then_revoke_then_round_robin_normal_lanes() {
    let lanes = set_lane(
        set_lane(
            set_lane(
                set_lane(no_lanes(), Lane::Public, budget(100, 2)),
                Lane::Control,
                budget(100, 2),
            ),
            Lane::Business,
            budget(100, 2),
        ),
        Lane::Event,
        budget(100, 2),
    );
    let lanes = set_lane(lanes, Lane::Revoke, budget(100, 2));
    let rounds = lanes;
    let config = QueueConfig::new(
        budget(1000, 100),
        budget(100, 2),
        lanes,
        rounds,
        budget(100, 2),
    )
    .unwrap();
    let mut queue = MuxQueue::new(config);

    for class in [
        Class::Transport,
        lane(Lane::Revoke),
        lane(Lane::Public),
        lane(Lane::Control),
        lane(Lane::Business),
        lane(Lane::Event),
    ] {
        queue.enqueue(class, 10, class).unwrap();
        queue.enqueue(class, 10, class).unwrap();
    }

    queue.begin_round();
    let mut order = Vec::new();
    while let Some(selected) = queue.select_next() {
        order.push(selected.class());
        assert_eq!(*selected.item(), selected.class());
        let _ = selected.commit();
    }

    let expected = vec![
        Class::Transport,
        Class::Transport,
        lane(Lane::Revoke),
        lane(Lane::Revoke),
        lane(Lane::Public),
        lane(Lane::Control),
        lane(Lane::Business),
        lane(Lane::Event),
        lane(Lane::Public),
        lane(Lane::Control),
        lane(Lane::Business),
        lane(Lane::Event),
    ];
    assert_eq!(order, expected);
    assert_eq!(queue.round_work(), budget(120, 12));
    assert!(queue.round_work().bytes() <= queue.config().max_round().bytes());
    assert!(queue.round_work().frames() <= queue.config().max_round().frames());
    assert!(!queue.round_active());
    assert!(queue.is_empty());
}

#[test]
fn stable_cursor_rotates_normal_lanes_between_rounds() {
    let lanes = set_lane(
        set_lane(no_lanes(), Lane::Public, budget(10, 2)),
        Lane::Business,
        budget(10, 1),
    );
    let rounds = lanes;
    let config =
        QueueConfig::new(budget(100, 10), Budget::ZERO, lanes, rounds, Budget::ZERO).unwrap();
    let mut queue = MuxQueue::new(config);

    queue.enqueue(lane(Lane::Public), 1, "p1").unwrap();
    queue.enqueue(lane(Lane::Public), 1, "p2").unwrap();
    queue.enqueue(lane(Lane::Business), 1, "b1").unwrap();
    queue.begin_round();
    let mut first_round = Vec::new();
    while let Some(selected) = queue.select_next() {
        first_round.push(selected.class());
        let _ = selected.commit();
    }
    assert_eq!(
        first_round,
        vec![lane(Lane::Public), lane(Lane::Business), lane(Lane::Public)]
    );

    queue.enqueue(lane(Lane::Public), 1, "p3").unwrap();
    queue.enqueue(lane(Lane::Business), 1, "b2").unwrap();
    queue.begin_round();
    let first = queue.select_next().unwrap();
    assert_eq!(first.class(), lane(Lane::Business));
    assert_eq!(first.commit(), "b2");
    let second = queue.select_next().unwrap();
    assert_eq!(second.class(), lane(Lane::Public));
    assert_eq!(second.commit(), "p3");
    assert!(queue.select_next().is_none());
}

#[test]
fn aborting_an_unready_item_does_not_block_other_lanes() {
    let lanes = set_lane(
        set_lane(no_lanes(), Lane::Public, budget(10, 1)),
        Lane::Business,
        budget(10, 1),
    );
    let rounds = lanes;
    let config =
        QueueConfig::new(budget(100, 10), Budget::ZERO, lanes, rounds, Budget::ZERO).unwrap();
    let mut queue = MuxQueue::new(config);
    queue.enqueue(lane(Lane::Business), 5, "business").unwrap();
    queue.enqueue(lane(Lane::Public), 5, "public").unwrap();

    queue.begin_round();
    let selected = queue.select_next().unwrap();
    assert_eq!(selected.class(), lane(Lane::Public));
    assert!(selected.abort().is_ok());
    assert_eq!(queue.round_used(lane(Lane::Public)), Budget::ZERO);
    assert!(!queue.write_interrupted());

    let selected = queue.select_next().unwrap();
    assert_eq!(selected.class(), lane(Lane::Business));
    assert_eq!(selected.commit(), "business");

    // Public is blocked for the rest of this round, so it cannot spin.
    assert!(queue.select_next().is_none());

    queue.begin_round();
    let selected = queue.select_next().unwrap();
    assert_eq!(selected.class(), lane(Lane::Public));
    assert_eq!(selected.commit(), "public");
    assert!(queue.select_next().is_none());
}

#[test]
fn blocked_priority_items_yield_to_normal_lanes_within_the_round() {
    let lanes = set_lane(
        set_lane(
            set_lane(no_lanes(), Lane::Public, budget(10, 2)),
            Lane::Business,
            budget(10, 2),
        ),
        Lane::Revoke,
        budget(10, 2),
    );
    let rounds = lanes;
    let config =
        QueueConfig::new(budget(100, 20), budget(10, 2), lanes, rounds, budget(10, 2)).unwrap();
    let mut queue = MuxQueue::new(config);
    queue.enqueue(Class::Transport, 5, "transport").unwrap();
    queue.enqueue(lane(Lane::Revoke), 5, "revoke").unwrap();
    queue.enqueue(lane(Lane::Public), 5, "public").unwrap();
    queue.enqueue(lane(Lane::Business), 5, "business").unwrap();

    queue.begin_round();
    let selected = queue.select_next().unwrap();
    assert_eq!(selected.class(), Class::Transport);
    assert!(selected.abort().is_ok());
    assert_eq!(queue.round_used(Class::Transport), Budget::ZERO);

    let selected = queue.select_next().unwrap();
    assert_eq!(selected.class(), lane(Lane::Revoke));
    assert!(selected.abort().is_ok());
    assert_eq!(queue.round_used(lane(Lane::Revoke)), Budget::ZERO);

    // Both priority classes are blocked for this round; normal lanes run.
    let selected = queue.select_next().unwrap();
    assert_eq!(selected.class(), lane(Lane::Public));
    assert_eq!(selected.commit(), "public");
    let selected = queue.select_next().unwrap();
    assert_eq!(selected.class(), lane(Lane::Business));
    assert_eq!(selected.commit(), "business");
    assert!(queue.select_next().is_none());

    // A new round clears the blocked marks and retries transport first.
    queue.begin_round();
    let selected = queue.select_next().unwrap();
    assert_eq!(selected.class(), Class::Transport);
    assert_eq!(selected.commit(), "transport");
}

#[test]
fn selection_is_one_whole_item_and_discard_is_explicit() {
    let lanes = set_lane(no_lanes(), Lane::Business, budget(20, 2));
    let rounds = set_lane(no_lanes(), Lane::Business, budget(20, 2));
    let config =
        QueueConfig::new(budget(100, 10), Budget::ZERO, lanes, rounds, Budget::ZERO).unwrap();
    let mut queue = MuxQueue::new(config);
    queue.enqueue(lane(Lane::Business), 10, "one").unwrap();
    queue.enqueue(lane(Lane::Business), 5, "two").unwrap();

    {
        let selected = queue.select_next().unwrap();
        assert_eq!(selected.class(), lane(Lane::Business));
        assert_eq!(selected.bytes(), 10);
        assert_eq!(selected.frames(), 1);
        assert_eq!(*selected.item(), "one");
        // Dropping without a decision aborts: the item stays queued.
    }
    assert_eq!(queue.class_len(lane(Lane::Business)), 2);
    assert_eq!(queue.bytes_used(), 15);
    assert_eq!(queue.round_used(lane(Lane::Business)), Budget::ZERO);
    assert!(!queue.write_interrupted());
    // Dropping the guard blocked the class for the rest of the round.
    assert!(queue.select_next().is_none());

    queue.begin_round();
    let selected = queue.select_next().unwrap();
    assert_eq!(*selected.item(), "one");
    assert_eq!(selected.commit(), "one");
    assert_eq!(queue.bytes_used(), 5);
    assert_eq!(queue.class_len(lane(Lane::Business)), 1);

    let selected = queue.select_next().unwrap();
    assert_eq!(*selected.item(), "two");
    let discarded = match selected.discard() {
        Ok(item) => item,
        Err(_) => panic!("discard before write must succeed"),
    };
    assert_eq!(discarded, "two");
    assert_eq!(queue.bytes_used(), 0);
    assert_eq!(queue.class_len(lane(Lane::Business)), 0);
    assert_eq!(queue.round_used(lane(Lane::Business)), budget(15, 2));
    assert!(!queue.write_interrupted());
    assert!(queue.select_next().is_none());
}

#[test]
fn partial_write_rejects_abort_and_discard_until_commit_or_teardown() {
    let lanes = set_lane(no_lanes(), Lane::Business, budget(20, 2));
    let rounds = set_lane(no_lanes(), Lane::Business, budget(20, 2));
    let config =
        QueueConfig::new(budget(100, 10), Budget::ZERO, lanes, rounds, Budget::ZERO).unwrap();
    let mut queue = MuxQueue::new(config);
    queue
        .enqueue(lane(Lane::Business), 5, "abort-test")
        .unwrap();

    let mut selected = queue.select_next().unwrap();
    selected.begin_write();
    assert!(selected.write_started());
    let selected = match selected.abort() {
        Ok(()) => panic!("abort after write started must fail"),
        Err(selected) => selected,
    };
    assert!(selected.write_started());
    assert_eq!(selected.bytes(), 5);
    assert_eq!(selected.commit(), "abort-test");
    assert!(queue.is_empty());
    assert!(!queue.write_interrupted());

    queue
        .enqueue(lane(Lane::Business), 5, "discard-test")
        .unwrap();
    let mut selected = queue.select_next().unwrap();
    selected.begin_write();
    let selected = match selected.discard() {
        Ok(_) => panic!("discard after write started must fail"),
        Err(selected) => selected,
    };
    assert!(selected.write_started());
    assert_eq!(selected.bytes(), 5);
    assert_eq!(selected.commit(), "discard-test");
    assert!(queue.is_empty());
    assert!(!queue.write_interrupted());
}

#[test]
fn dropping_after_begin_write_latches_terminal_and_reset_does_not_clear() {
    let lanes = set_lane(no_lanes(), Lane::Business, budget(20, 2));
    let rounds = set_lane(no_lanes(), Lane::Business, budget(20, 2));
    let config =
        QueueConfig::new(budget(100, 10), Budget::ZERO, lanes, rounds, Budget::ZERO).unwrap();
    let mut queue = MuxQueue::new(config);
    queue.enqueue(lane(Lane::Business), 5, "partial").unwrap();

    {
        let mut selected = queue.select_next().unwrap();
        selected.begin_write();
        // Simulate a partial write followed by teardown.
    }
    assert!(queue.write_interrupted());
    assert!(queue.select_next().is_none());

    queue.begin_round();
    assert!(queue.write_interrupted());
    assert!(queue.select_next().is_none());

    let error = queue.enqueue(lane(Lane::Business), 1, "late").unwrap_err();
    assert_eq!(error.kind(), QueueError::WriteInterrupted);
    assert_eq!(error.into_item(), "late");
    assert_eq!(queue.bytes_used(), 5);

    let removed = queue.reset();
    assert_eq!(removed, budget(5, 1));
    assert!(queue.write_interrupted());
    assert!(queue.select_next().is_none());
    queue.begin_round();
    assert!(queue.select_next().is_none());

    let fresh: MuxQueue<&str> = MuxQueue::new(queue.config());
    assert!(!fresh.write_interrupted());
}

#[test]
fn oversized_first_frame_is_admitted_once_then_waits_for_the_next_round() {
    let lanes = set_lane(no_lanes(), Lane::Business, budget(10, 2));
    let rounds = set_lane(no_lanes(), Lane::Business, budget(1, 2));
    let config =
        QueueConfig::new(budget(100, 10), Budget::ZERO, lanes, rounds, Budget::ZERO).unwrap();
    assert_eq!(config.max_round(), budget(10, 2));
    let mut queue = MuxQueue::new(config);
    queue.enqueue(lane(Lane::Business), 10, "big").unwrap();
    queue.enqueue(lane(Lane::Business), 0, "small").unwrap();

    queue.begin_round();
    let selected = queue.select_next().unwrap();
    assert_eq!(selected.commit(), "big");
    assert_eq!(queue.round_used(lane(Lane::Business)), budget(10, 1));
    // The byte quota is already exceeded by the first frame, so the second
    // item waits even though its frame count would fit.
    assert!(queue.select_next().is_none());

    queue.begin_round();
    let selected = queue.select_next().unwrap();
    assert_eq!(selected.commit(), "small");
    assert!(queue.is_empty());
}

#[test]
fn stale_discard_drops_exactly_once_and_charges_work() {
    struct Tracked {
        stream: u32,
        drops: Rc<Cell<usize>>,
    }

    impl Drop for Tracked {
        fn drop(&mut self) {
            self.drops.set(self.drops.get() + 1);
        }
    }

    let drops = Rc::new(Cell::new(0));
    let lanes = set_lane(no_lanes(), Lane::Business, budget(20, 3));
    let rounds = set_lane(no_lanes(), Lane::Business, budget(20, 3));
    let config =
        QueueConfig::new(budget(100, 10), Budget::ZERO, lanes, rounds, Budget::ZERO).unwrap();
    let mut queue = MuxQueue::new(config);
    queue
        .enqueue(
            lane(Lane::Business),
            5,
            Tracked {
                stream: 1,
                drops: drops.clone(),
            },
        )
        .ok()
        .unwrap();
    queue
        .enqueue(
            lane(Lane::Business),
            5,
            Tracked {
                stream: 2,
                drops: drops.clone(),
            },
        )
        .ok()
        .unwrap();
    queue
        .enqueue(
            lane(Lane::Business),
            5,
            Tracked {
                stream: 1,
                drops: drops.clone(),
            },
        )
        .ok()
        .unwrap();

    let selected = queue.select_next().unwrap();
    let stale = match selected.discard() {
        Ok(item) => item,
        Err(_) => panic!("discard before write must succeed"),
    };
    assert_eq!(drops.get(), 0);
    drop(stale);
    assert_eq!(drops.get(), 1);
    assert_eq!(queue.bytes_used(), 10);
    assert_eq!(queue.frames_used(), 2);
    assert_eq!(queue.round_used(lane(Lane::Business)), budget(5, 1));

    let removed = queue.discard_where(lane(Lane::Business), |item| item.stream == 1);
    assert_eq!(removed, budget(5, 1));
    assert_eq!(drops.get(), 2);
    assert_eq!(queue.bytes_used(), 5);
    assert_eq!(queue.frames_used(), 1);

    let removed = queue.clear_class(lane(Lane::Business));
    assert_eq!(removed, budget(5, 1));
    assert_eq!(drops.get(), 3);
    assert_eq!(queue.bytes_used(), 0);
    assert_eq!(queue.frames_used(), 0);
    assert_eq!(queue.round_used(lane(Lane::Business)), budget(5, 1));

    assert_eq!(queue.clear_class(lane(Lane::Business)), Budget::ZERO);
    assert_eq!(drops.get(), 3);
    assert!(!queue.write_interrupted());
}

#[test]
fn stale_drops_are_bounded_by_the_round_work_quota() {
    let lanes = set_lane(no_lanes(), Lane::Business, budget(10, 10));
    let rounds = set_lane(no_lanes(), Lane::Business, budget(2, 2));
    let config =
        QueueConfig::new(budget(100, 10), Budget::ZERO, lanes, rounds, Budget::ZERO).unwrap();
    let mut queue = MuxQueue::new(config);
    for _ in 0..6 {
        queue.enqueue(lane(Lane::Business), 1, "stale").unwrap();
    }

    let mut total = 0;
    for _ in 0..3 {
        queue.begin_round();
        let mut dropped = 0;
        while let Some(selected) = queue.select_next() {
            let item = match selected.discard() {
                Ok(item) => item,
                Err(_) => panic!("discard before write must succeed"),
            };
            assert_eq!(item, "stale");
            dropped += 1;
        }
        assert_eq!(dropped, 2);
        assert_eq!(queue.round_work(), budget(2, 2));
        total += dropped;
    }
    assert_eq!(total, 6);
    assert!(queue.is_empty());
}

#[test]
fn reset_returns_all_accounting_once_and_clears_round_state() {
    let lanes = set_lane(
        set_lane(no_lanes(), Lane::Business, budget(20, 2)),
        Lane::Control,
        budget(20, 2),
    );
    let rounds = lanes;
    let config =
        QueueConfig::new(budget(100, 10), budget(10, 1), lanes, rounds, budget(10, 1)).unwrap();
    let mut queue = MuxQueue::new(config);
    queue.enqueue(lane(Lane::Business), 5, "business").unwrap();
    queue.enqueue(lane(Lane::Control), 5, "control").unwrap();
    queue.enqueue(Class::Transport, 5, "transport").unwrap();

    queue.begin_round();
    let selected = queue.select_next().unwrap();
    assert_eq!(selected.class(), Class::Transport);
    assert_eq!(selected.commit(), "transport");
    assert_eq!(queue.round_work(), budget(5, 1));

    let report = queue.reset();
    assert_eq!(report, budget(10, 2));
    assert_eq!(queue.bytes_used(), 0);
    assert_eq!(queue.frames_used(), 0);
    assert!(!queue.round_active());
    assert_eq!(queue.round_work(), Budget::ZERO);
    assert!(!queue.write_interrupted());
    assert_eq!(queue.reset(), Budget::ZERO);
}

#[test]
fn each_round_is_bounded_by_explicit_byte_and_frame_quotas() {
    let lanes = set_lane(
        set_lane(no_lanes(), Lane::Control, budget(4, 4)),
        Lane::Business,
        budget(4, 4),
    );
    let rounds = set_lane(
        set_lane(no_lanes(), Lane::Control, budget(2, 2)),
        Lane::Business,
        budget(2, 2),
    );
    let config =
        QueueConfig::new(budget(100, 100), budget(2, 2), lanes, rounds, budget(2, 2)).unwrap();
    assert_eq!(config.max_round(), budget(2 + 4 + 4, 2 + 2 + 2));

    let mut queue = MuxQueue::new(config);
    for _ in 0..4 {
        queue.enqueue(lane(Lane::Control), 1, "control").unwrap();
    }
    for _ in 0..4 {
        queue.enqueue(lane(Lane::Business), 1, "business").unwrap();
    }
    for _ in 0..2 {
        queue.enqueue(Class::Transport, 1, "transport").unwrap();
    }
    assert_eq!(queue.bytes_used(), 10);
    assert_eq!(queue.frames_used(), 10);

    let mut sent = 0;
    for _ in 0..2 {
        queue.begin_round();
        let mut round_frames = 0;
        while let Some(selected) = queue.select_next() {
            round_frames += 1;
            let _ = selected.commit();
        }
        assert!(round_frames <= 6);
        assert!(queue.round_work().bytes() <= config.max_round().bytes());
        assert!(queue.round_work().frames() <= config.max_round().frames());
        sent += round_frames;
    }
    assert_eq!(sent, 10);
    assert!(queue.is_empty());
    assert!(queue.select_next().is_none());
}

#[test]
fn checked_arithmetic_rejects_overflow_without_mutation() {
    let lanes = set_lane(no_lanes(), Lane::Business, budget(u64::MAX, 2));
    let rounds = set_lane(no_lanes(), Lane::Business, budget(u64::MAX, 2));
    let config = QueueConfig::new(
        budget(u64::MAX, 10),
        Budget::ZERO,
        lanes,
        rounds,
        Budget::ZERO,
    )
    .unwrap();
    let mut queue = MuxQueue::new(config);

    queue
        .enqueue(lane(Lane::Business), u64::MAX, "all-bytes")
        .unwrap();
    assert_eq!(queue.bytes_used(), u64::MAX);
    assert_eq!(queue.frames_used(), 1);

    let error = queue
        .enqueue(lane(Lane::Business), 1, "overflow")
        .unwrap_err();
    assert_eq!(error.kind(), QueueError::Overflow);
    assert_eq!(error.into_item(), "overflow");
    assert_eq!(queue.bytes_used(), u64::MAX);
    assert_eq!(queue.frames_used(), 1);
}
