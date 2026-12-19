use super::*;

const ALL_LANES: [Lane; LANE_COUNT] = Lane::ALL;

fn limits(capacities: [u32; LANE_COUNT]) -> LaneLimits {
    LaneLimits::new(capacities)
}

/// Public 16, Enroll disabled, Control 16, Attach 8, Address 4, Business 100,
/// Event 4, Revoke 8. Numbers are test fixtures, not protocol defaults.
fn sample() -> LaneLimits {
    limits([16, 0, 16, 8, 4, 100, 4, 8])
}

#[test]
fn lane_codes_are_total_and_unknown_codes_are_rejected() {
    let mut codes = Vec::new();
    for lane in ALL_LANES {
        let code = lane.code();
        assert_eq!(Lane::from_code(code), Some(lane));
        assert_eq!(lane.index(), usize::from(code) - 1);
        codes.push(code);
    }
    assert_eq!(codes, (1..=8).collect::<Vec<u8>>());
    for unknown in [0u8, 9, 42, 255] {
        assert_eq!(Lane::from_code(unknown), None);
    }
}

#[test]
fn limits_reject_empty_plan_and_over_budget_plan() {
    assert_eq!(
        limits([0; LANE_COUNT]).validate(0).err(),
        Some(CreditError::NoCapacity)
    );
    assert_eq!(
        limits([0; LANE_COUNT]).validate(u64::MAX).err(),
        Some(CreditError::NoCapacity)
    );

    let plan = sample();
    let total = plan.total();
    assert_eq!(total, 16 + 16 + 8 + 4 + 100 + 4 + 8);
    assert_eq!(plan.validate(total), Ok(plan));
    assert_eq!(
        plan.validate(total - 1).err(),
        Some(CreditError::BudgetExceeded)
    );
    assert_eq!(plan.validate(0).err(), Some(CreditError::BudgetExceeded));

    // Eight u32 maxima accumulate in u64 without wrapping.
    let wide = limits([u32::MAX; LANE_COUNT]);
    assert_eq!(wide.total(), 8 * u64::from(u32::MAX));
    assert_eq!(
        wide.validate(u64::from(u32::MAX)).err(),
        Some(CreditError::BudgetExceeded)
    );
    assert_eq!(wide.validate(u64::MAX), Ok(wide));
    assert_eq!(
        wide.validate(wide.total() - 1).err(),
        Some(CreditError::BudgetExceeded)
    );
}

#[test]
fn sender_charges_only_within_capacity_and_never_oversends() {
    let mut sender = SenderCredit::new(sample(), sample().total()).unwrap();
    assert_eq!(sender.available(Lane::Business), Ok(100));
    assert_eq!(sender.in_flight(Lane::Business), 0);
    assert_eq!(sender.total_budget(), sample().total());

    assert_eq!(sender.charge(Lane::Business, 60), Ok(60));
    assert_eq!(sender.available(Lane::Business), Ok(40));
    assert_eq!(sender.in_flight(Lane::Business), 60);
    assert_eq!(sender.sent(Lane::Business), 60);

    assert_eq!(sender.charge(Lane::Business, 40), Ok(100));
    assert_eq!(sender.available(Lane::Business), Ok(0));

    assert_eq!(
        sender.charge(Lane::Business, 1),
        Err(CreditError::CapacityExceeded)
    );
    assert_eq!(sender.sent(Lane::Business), 100);
    assert_eq!(sender.available(Lane::Business), Ok(0));
    assert_eq!(
        sender.charge(Lane::Business, 0),
        Err(CreditError::ZeroAmount)
    );
}

#[test]
fn sender_acknowledge_is_idempotent_stale_and_fail_closed_beyond_sent() {
    let mut sender = SenderCredit::new(sample(), sample().total()).unwrap();
    assert_eq!(sender.charge(Lane::Business, 100), Ok(100));

    assert_eq!(sender.acknowledge(Lane::Business, 30), Ok(30));
    assert_eq!(sender.released_seen(Lane::Business), 30);
    assert_eq!(sender.available(Lane::Business), Ok(30));

    // Duplicate watermark: no movement, no error.
    assert_eq!(sender.acknowledge(Lane::Business, 30), Ok(30));
    assert_eq!(sender.released_seen(Lane::Business), 30);
    assert_eq!(sender.available(Lane::Business), Ok(30));

    // Stale watermark: ignored, never lower the ledger.
    assert_eq!(sender.acknowledge(Lane::Business, 29), Ok(30));
    assert_eq!(sender.released_seen(Lane::Business), 30);
    assert_eq!(sender.available(Lane::Business), Ok(30));

    // Ahead of everything sent: fail closed with no mutation.
    assert_eq!(
        sender.acknowledge(Lane::Business, 101),
        Err(CreditError::AckBeyondSent)
    );
    assert_eq!(sender.released_seen(Lane::Business), 30);
    assert_eq!(sender.sent(Lane::Business), 100);
    assert_eq!(sender.available(Lane::Business), Ok(30));

    assert_eq!(sender.acknowledge(Lane::Business, 100), Ok(100));
    assert_eq!(sender.in_flight(Lane::Business), 0);
    assert_eq!(sender.available(Lane::Business), Ok(100));
}

#[test]
fn receiver_accounts_within_capacity_and_releases_exactly_once() {
    let mut receiver = ReceiverCredit::new(sample(), sample().total()).unwrap();
    assert_eq!(receiver.remaining(Lane::Business), Ok(100));
    assert_eq!(receiver.occupancy(Lane::Business), 0);

    assert_eq!(receiver.account(Lane::Business, 60), Ok(60));
    assert_eq!(receiver.remaining(Lane::Business), Ok(40));
    assert_eq!(
        receiver.account(Lane::Business, 41),
        Err(CreditError::CapacityExceeded)
    );
    assert_eq!(receiver.received(Lane::Business), 60);
    assert_eq!(receiver.remaining(Lane::Business), Ok(40));

    assert_eq!(receiver.account(Lane::Business, 40), Ok(100));
    assert_eq!(receiver.remaining(Lane::Business), Ok(0));
    assert_eq!(
        receiver.account(Lane::Business, 1),
        Err(CreditError::CapacityExceeded)
    );

    assert_eq!(receiver.release(Lane::Business, 30), Ok(30));
    assert_eq!(receiver.occupancy(Lane::Business), 70);
    assert_eq!(receiver.remaining(Lane::Business), Ok(30));
    assert_eq!(
        receiver.release(Lane::Business, 71),
        Err(CreditError::ReleaseExceedsHeld)
    );
    assert_eq!(receiver.released(Lane::Business), 30);

    assert_eq!(receiver.release(Lane::Business, 70), Ok(100));
    assert_eq!(receiver.occupancy(Lane::Business), 0);
    assert_eq!(receiver.remaining(Lane::Business), Ok(100));
    // Nothing is held, so the same bytes cannot be released again.
    assert_eq!(
        receiver.release(Lane::Business, 1),
        Err(CreditError::ReleaseExceedsHeld)
    );
    assert_eq!(
        receiver.release(Lane::Business, 0),
        Err(CreditError::ZeroAmount)
    );
    assert_eq!(
        receiver.account(Lane::Business, 0),
        Err(CreditError::ZeroAmount)
    );
}

#[test]
fn interleaved_lanes_keep_their_own_credit() {
    // The recorded counterexample: 8 KiB REVOKE first, then 8 KiB BUSINESS, and
    // BUSINESS is consumed first. Lane identity, not arrival order, decides.
    let plan = limits([0, 0, 0, 0, 0, 8_192, 0, 8_192]);
    let total = plan.total();
    let mut sender = SenderCredit::new(plan, total).unwrap();
    let mut receiver = ReceiverCredit::new(plan, total).unwrap();

    assert_eq!(sender.charge(Lane::Revoke, 8_192), Ok(8_192));
    assert_eq!(receiver.account(Lane::Revoke, 8_192), Ok(8_192));
    assert_eq!(sender.charge(Lane::Business, 8_192), Ok(8_192));
    assert_eq!(receiver.account(Lane::Business, 8_192), Ok(8_192));
    assert_eq!(sender.available(Lane::Revoke), Ok(0));
    assert_eq!(sender.available(Lane::Business), Ok(0));

    // BUSINESS is released first and alone.
    assert_eq!(receiver.release(Lane::Business, 8_192), Ok(8_192));
    assert_eq!(sender.acknowledge(Lane::Business, 8_192), Ok(8_192));
    assert_eq!(sender.available(Lane::Business), Ok(8_192));
    assert_eq!(sender.available(Lane::Revoke), Ok(0));
    assert_eq!(receiver.remaining(Lane::Business), Ok(8_192));
    assert_eq!(receiver.remaining(Lane::Revoke), Ok(0));
    assert_eq!(receiver.occupancy(Lane::Revoke), 8_192);

    // The other lane still needs its own release.
    assert_eq!(receiver.release(Lane::Revoke, 8_192), Ok(8_192));
    assert_eq!(sender.acknowledge(Lane::Revoke, 8_192), Ok(8_192));
    assert_eq!(sender.available(Lane::Revoke), Ok(8_192));
}

#[test]
fn two_directions_are_independent_ledgers() {
    let plan = sample();
    let total = plan.total();
    let mut a_out = SenderCredit::new(plan, total).unwrap();
    let mut b_in = ReceiverCredit::new(plan, total).unwrap();
    let mut b_out = SenderCredit::new(plan, total).unwrap();
    let mut a_in = ReceiverCredit::new(plan, total).unwrap();

    // A -> B business, interleaved with B -> A control.
    assert_eq!(a_out.charge(Lane::Business, 40), Ok(40));
    assert_eq!(b_in.account(Lane::Business, 40), Ok(40));
    assert_eq!(b_out.charge(Lane::Control, 10), Ok(10));
    assert_eq!(a_in.account(Lane::Control, 10), Ok(10));

    assert_eq!(a_out.available(Lane::Business), Ok(60));
    assert_eq!(b_out.available(Lane::Control), Ok(6));
    // Direction B -> A traffic must not move any A -> B balance.
    assert_eq!(b_in.remaining(Lane::Business), Ok(60));
    assert_eq!(a_in.remaining(Lane::Control), Ok(6));

    // Releasing in one direction only restores that direction.
    assert_eq!(b_in.release(Lane::Business, 40), Ok(40));
    assert_eq!(a_out.acknowledge(Lane::Business, 40), Ok(40));
    assert_eq!(a_out.available(Lane::Business), Ok(100));
    assert_eq!(b_out.available(Lane::Control), Ok(6));
    assert_eq!(a_in.remaining(Lane::Control), Ok(6));
    assert_eq!(b_out.released_seen(Lane::Control), 0);

    // Finish the reverse direction, again without touching A -> B.
    assert_eq!(a_in.release(Lane::Control, 10), Ok(10));
    assert_eq!(b_out.acknowledge(Lane::Control, 10), Ok(10));
    assert_eq!(b_out.available(Lane::Control), Ok(16));
    assert_eq!(a_out.sent(Lane::Business), 40);
    assert_eq!(a_out.released_seen(Lane::Business), 40);
}

#[test]
fn disabled_lane_fails_closed_without_moving_any_counter() {
    let plan = sample();
    assert!(!plan.is_enabled(Lane::Enroll));
    let mut sender = SenderCredit::new(plan, plan.total()).unwrap();
    let mut receiver = ReceiverCredit::new(plan, plan.total()).unwrap();

    assert_eq!(
        sender.available(Lane::Enroll),
        Err(CreditError::DisabledLane)
    );
    assert_eq!(
        sender.charge(Lane::Enroll, 1),
        Err(CreditError::DisabledLane)
    );
    assert_eq!(sender.sent(Lane::Enroll), 0);
    assert_eq!(
        sender.acknowledge(Lane::Enroll, 0),
        Err(CreditError::DisabledLane)
    );

    assert_eq!(
        receiver.remaining(Lane::Enroll),
        Err(CreditError::DisabledLane)
    );
    assert_eq!(
        receiver.account(Lane::Enroll, 1),
        Err(CreditError::DisabledLane)
    );
    assert_eq!(
        receiver.release(Lane::Enroll, 1),
        Err(CreditError::DisabledLane)
    );
    assert_eq!(receiver.received(Lane::Enroll), 0);
    assert_eq!(receiver.released(Lane::Enroll), 0);
}

#[test]
fn extremes_saturate_the_lane_and_never_wrap() {
    let plan = limits([u32::MAX, 0, 0, 0, 0, u32::MAX, 0, 0]);
    let mut sender = SenderCredit::new(plan, u64::MAX).unwrap();
    let mut receiver = ReceiverCredit::new(plan, u64::MAX).unwrap();

    assert_eq!(sender.available(Lane::Public), Ok(u32::MAX));
    assert_eq!(
        sender.charge(Lane::Public, u32::MAX),
        Ok(u64::from(u32::MAX))
    );
    assert_eq!(sender.available(Lane::Public), Ok(0));
    assert_eq!(
        sender.charge(Lane::Public, 1),
        Err(CreditError::CapacityExceeded)
    );
    assert_eq!(
        sender.acknowledge(Lane::Public, u64::MAX),
        Err(CreditError::AckBeyondSent)
    );
    assert_eq!(
        sender.acknowledge(Lane::Public, u64::from(u32::MAX)),
        Ok(u64::from(u32::MAX))
    );

    assert_eq!(
        receiver.account(Lane::Business, u32::MAX),
        Ok(u64::from(u32::MAX))
    );
    assert_eq!(receiver.remaining(Lane::Business), Ok(0));
    assert_eq!(
        receiver.account(Lane::Business, 1),
        Err(CreditError::CapacityExceeded)
    );
    assert_eq!(
        receiver.release(Lane::Business, u32::MAX),
        Ok(u64::from(u32::MAX))
    );
    assert_eq!(receiver.remaining(Lane::Business), Ok(u32::MAX));
    assert_eq!(receiver.occupancy(Lane::Business), 0);
}

#[test]
fn release_returns_the_running_watermark() {
    let plan = limits([0, 0, 0, 0, 0, 1_000, 0, 0]);
    let mut receiver = ReceiverCredit::new(plan, plan.total()).unwrap();
    assert_eq!(receiver.account(Lane::Business, 1_000), Ok(1_000));
    assert_eq!(receiver.release(Lane::Business, 400), Ok(400));
    assert_eq!(receiver.release(Lane::Business, 600), Ok(1_000));
    assert_eq!(receiver.released(Lane::Business), 1_000);
    assert_eq!(
        receiver.release(Lane::Business, 1),
        Err(CreditError::ReleaseExceedsHeld)
    );
    assert_eq!(receiver.released(Lane::Business), 1_000);
}

#[test]
fn release_is_not_receipt() {
    // Accepting bytes must not restore credit on its own.
    let plan = limits([0, 0, 0, 0, 0, 10, 0, 0]);
    let mut receiver = ReceiverCredit::new(plan, plan.total()).unwrap();
    assert_eq!(receiver.account(Lane::Business, 10), Ok(10));
    assert_eq!(receiver.remaining(Lane::Business), Ok(0));
    assert_eq!(receiver.occupancy(Lane::Business), 10);
    // Only an explicit release frees capacity.
    assert_eq!(receiver.release(Lane::Business, 10), Ok(10));
    assert_eq!(receiver.remaining(Lane::Business), Ok(10));
}

#[test]
fn errors_are_static_and_echo_no_input() {
    let all = [
        CreditError::NoCapacity,
        CreditError::BudgetExceeded,
        CreditError::DisabledLane,
        CreditError::ZeroAmount,
        CreditError::CapacityExceeded,
        CreditError::AckBeyondSent,
        CreditError::ReleaseExceedsHeld,
        CreditError::Overflow,
    ];
    for error in all {
        let text = error.message();
        assert!(!text.is_empty());
        assert!(!text.chars().any(|c| c.is_ascii_digit()), "{text}");
        assert_eq!(format!("{error}"), text);
        let debug = format!("{error:?}");
        assert!(debug.chars().all(|c| c.is_ascii_alphabetic()), "{debug}");
    }
}

#[test]
fn budget_is_validated_on_both_sides_at_construction() {
    let plan = sample();
    let total = plan.total();
    assert!(SenderCredit::new(plan, total).is_ok());
    assert!(ReceiverCredit::new(plan, total).is_ok());
    assert_eq!(
        SenderCredit::new(plan, total - 1).err(),
        Some(CreditError::BudgetExceeded)
    );
    assert_eq!(
        ReceiverCredit::new(plan, total - 1).err(),
        Some(CreditError::BudgetExceeded)
    );
    assert_eq!(
        SenderCredit::new(limits([0; LANE_COUNT]), 0).err(),
        Some(CreditError::NoCapacity)
    );
    assert_eq!(
        ReceiverCredit::new(limits([0; LANE_COUNT]), u64::MAX).err(),
        Some(CreditError::NoCapacity)
    );
}

#[test]
fn pseudo_random_interleavings_keep_both_ledgers_reconciled() {
    let plan = limits([40, 0, 40, 0, 0, 100, 0, 20]);
    let total = plan.total();
    let enabled = [Lane::Public, Lane::Control, Lane::Business, Lane::Revoke];
    let mut sender = SenderCredit::new(plan, total).unwrap();
    let mut receiver = ReceiverCredit::new(plan, total).unwrap();

    let mut state = 0x5eed_1234_9abc_def0u64;

    for _ in 0..2_000 {
        let lane = enabled[(next_u32(&mut state) as usize) % enabled.len()];
        match next_u32(&mut state) % 3 {
            0 => {
                let amount = 1 + next_u32(&mut state) % 60;
                let charged = sender.charge(lane, amount);
                let accounted = receiver.account(lane, amount);
                assert_eq!(charged.is_ok(), accounted.is_ok());
            }
            1 => {
                let held = receiver.occupancy(lane);
                if held > 0 {
                    let amount = 1 + next_u32(&mut state) % (held.min(u64::from(u32::MAX)) as u32);
                    let released = receiver.release(lane, amount).unwrap();
                    assert_eq!(sender.acknowledge(lane, released), Ok(released));
                }
            }
            _ => {
                // Duplicate/stale watermark must never move the sender.
                let seen = sender.released_seen(lane);
                assert_eq!(sender.acknowledge(lane, seen.saturating_sub(1)), Ok(seen));
                assert_eq!(sender.acknowledge(lane, seen), Ok(seen));
            }
        }

        for probe in ALL_LANES {
            if !plan.is_enabled(probe) {
                continue;
            }
            let capacity = u64::from(plan.capacity(probe));
            assert_eq!(
                u64::from(sender.available(probe).unwrap()) + sender.in_flight(probe),
                capacity
            );
            assert_eq!(
                u64::from(receiver.remaining(probe).unwrap()) + receiver.occupancy(probe),
                capacity
            );
            assert!(sender.sent(probe) >= sender.released_seen(probe));
            assert!(receiver.received(probe) >= receiver.released(probe));
            // Both sides see the same free credit because every charge is
            // accounted before the next step.
            assert_eq!(
                sender.available(probe).unwrap(),
                receiver.remaining(probe).unwrap()
            );
        }
    }
}

/// Lock the field-level arithmetic the hot paths rely on, independently of
/// the higher-level scenarios: `available`/`remaining` must always agree
/// with `capacity − in_flight`/`capacity − occupancy`, and a release must
/// never let the released watermark pass `received`.
#[test]
fn available_and_remaining_never_wrap_on_partial_fill() {
    let plan = limits([10, 0, 0, 0, 0, 25, 0, 0]);
    let total = plan.total();
    let mut sender = SenderCredit::new(plan, total).unwrap();
    let mut receiver = ReceiverCredit::new(plan, total).unwrap();

    for (lane, capacity) in [(Lane::Public, 10u32), (Lane::Business, 25u32)] {
        assert_eq!(sender.available(lane), Ok(capacity));
        assert_eq!(receiver.remaining(lane), Ok(capacity));
        assert_eq!(sender.in_flight(lane), 0);
        assert_eq!(receiver.occupancy(lane), 0);
    }

    assert_eq!(sender.charge(Lane::Public, 7), Ok(7));
    assert_eq!(receiver.account(Lane::Public, 7), Ok(7));
    assert_eq!(sender.available(Lane::Public), Ok(3));
    assert_eq!(receiver.remaining(Lane::Public), Ok(3));
    assert_eq!(
        u64::from(sender.available(Lane::Public).unwrap()) + sender.in_flight(Lane::Public),
        10
    );

    // Partial release restores exactly the released amount.
    assert_eq!(receiver.release(Lane::Public, 4), Ok(4));
    assert_eq!(sender.acknowledge(Lane::Public, 4), Ok(4));
    assert_eq!(sender.available(Lane::Public), Ok(7));
    assert_eq!(receiver.remaining(Lane::Public), Ok(7));
    assert_eq!(sender.in_flight(Lane::Public), 3);
    assert_eq!(receiver.occupancy(Lane::Public), 3);

    // Fill to the cap on both sides; one byte more must be refused with the
    // same error variant as before, and state must not move.
    assert_eq!(sender.charge(Lane::Public, 7), Ok(14));
    assert_eq!(receiver.account(Lane::Public, 7), Ok(14));
    assert_eq!(sender.available(Lane::Public), Ok(0));
    assert_eq!(receiver.remaining(Lane::Public), Ok(0));
    assert_eq!(
        sender.charge(Lane::Public, 1),
        Err(CreditError::CapacityExceeded)
    );
    assert_eq!(
        receiver.account(Lane::Public, 1),
        Err(CreditError::CapacityExceeded)
    );
    assert_eq!(sender.sent(Lane::Public), 14);
    assert_eq!(receiver.received(Lane::Public), 14);

    // Releasing everything exactly empties both ledgers.
    assert_eq!(receiver.release(Lane::Public, 10), Ok(14));
    assert_eq!(sender.acknowledge(Lane::Public, 14), Ok(14));
    assert_eq!(sender.in_flight(Lane::Public), 0);
    assert_eq!(receiver.occupancy(Lane::Public), 0);
    assert_eq!(sender.available(Lane::Public), Ok(10));
    assert_eq!(receiver.remaining(Lane::Public), Ok(10));
}

/// `release` returning the cumulative watermark is what a future
/// `CONN_CREDIT` candidate advertises; pin that it grows strictly with
/// each accepted release and stops exactly at `received`.
#[test]
fn repeated_release_returns_strictly_growing_watermark_up_to_received() {
    let plan = limits([0, 0, 0, 0, 0, 64, 0, 0]);
    let mut receiver = ReceiverCredit::new(plan, plan.total()).unwrap();
    assert_eq!(receiver.account(Lane::Business, 64), Ok(64));

    let mut previous = receiver.released(Lane::Business);
    assert_eq!(previous, 0);
    for amount in [1u32, 2, 4, 8, 16, 33] {
        let next = receiver.release(Lane::Business, amount).unwrap();
        assert!(next > previous, "watermark must grow: {next} > {previous}");
        assert_eq!(next, receiver.released(Lane::Business));
        assert!(next <= receiver.received(Lane::Business));
        assert_eq!(receiver.occupancy(Lane::Business), 64 - next);
        previous = next;
    }
    assert_eq!(previous, 64);
    assert_eq!(receiver.occupancy(Lane::Business), 0);
    assert_eq!(receiver.remaining(Lane::Business), Ok(64));
}

/// Deterministic 64-bit LCG; the tests only need repeatable interleavings.
fn next_u32(state: &mut u64) -> u32 {
    *state = state
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    (*state >> 33) as u32
}
