use super::*;

fn limits(namespaces: u32, per_namespace: u32, total: u32, evidence: u32) -> Limits {
    Limits::new(namespaces, per_namespace, total, evidence).unwrap()
}

fn index() -> RevokeIndex {
    RevokeIndex::new(Limits::conservative()).unwrap()
}

fn index_with(limits: Limits) -> RevokeIndex {
    RevokeIndex::new(limits).unwrap()
}

fn namespace(net_byte: u8, core_id: u8, generation: u64, epoch: u64) -> NamespaceKey {
    NamespaceKey::new(
        NetworkId([net_byte; 16]),
        IssuerCore(core_id),
        IssuerKeyId([net_byte.wrapping_add(0x40); 16]),
        generation,
        epoch,
    )
}

fn seq(raw: u64) -> Seq {
    Seq::from_raw(raw).unwrap()
}

fn digest(fill: u8) -> EventDigest {
    EventDigest::from_bytes([fill; 32]).unwrap()
}

fn candidate(key: NamespaceKey, raw: u64, fill: u8) -> Candidate {
    Candidate::new(key, seq(raw), digest(fill))
}

struct Fixture {
    index: RevokeIndex,
    key: NamespaceKey,
    handle: NamespaceHandle,
}

impl Fixture {
    fn new(limits: Limits, key: NamespaceKey) -> Self {
        let mut index = RevokeIndex::new(limits).unwrap();
        let handle = index.open_namespace(key).unwrap();
        Self { index, key, handle }
    }

    fn record(&mut self, raw: u64, fill: u8) -> RecordOutcome {
        self.record_result(raw, fill).unwrap()
    }

    fn record_result(&mut self, raw: u64, fill: u8) -> Result<RecordOutcome, Refusal> {
        let handle = self.handle;
        let key = self.key;
        self.index.record(handle, candidate(key, raw, fill))
    }

    fn check(&self, raw: u64, fill: u8) -> Result<Admission, Refusal> {
        self.index
            .check(self.handle, candidate(self.key, raw, fill))
    }

    fn summary(&self) -> NamespaceSummary {
        self.index.summary(self.handle).unwrap()
    }

    fn gaps(&self) -> Vec<SeqRange> {
        self.index.gaps(self.handle).unwrap()
    }

    fn applied(&self, raw: u64) -> Option<AppliedEntry> {
        self.index.applied(self.handle, seq(raw)).unwrap()
    }
}

#[test]
fn issuer_sequence_and_digest_reject_their_zero_value() {
    assert_eq!(Seq::from_raw(0), Err(Refusal::ZeroSeq));
    assert_eq!(Seq::FIRST.raw(), 1);
    assert_eq!(Seq::FIRST.next(), Some(seq(2)));
    assert_eq!(Seq::from_raw(u64::MAX).unwrap().next(), None);

    assert_eq!(EventDigest::from_bytes([0; 32]), Err(Refusal::ZeroDigest));
    assert_eq!(digest(7).as_bytes(), &[7; 32]);
}

#[test]
fn handles_are_opaque_and_refused_by_any_other_index() {
    let key = namespace(1, 1, 4, 7);
    let mut first = index();
    let mut second = index();

    let handle = first.open_namespace(key).unwrap();
    let other_handle = second.open_namespace(key).unwrap();
    assert_ne!(handle, other_handle);
    assert_eq!(first.namespace_count(), 1);
    assert_eq!(first.handle_for(key), Some(handle));

    // Reopening is idempotent and returns the same token, not a second slot.
    assert_eq!(first.open_namespace(key).unwrap(), handle);
    assert_eq!(first.namespace_count(), 1);

    // A handle from the other index is refused, never reinterpreted by slot.
    assert_eq!(
        first.check(other_handle, candidate(key, 1, 1)),
        Err(Refusal::ForeignIndex)
    );
    assert!(matches!(
        first.check(handle, candidate(key, 1, 1)),
        Ok(Admission::New(_))
    ));
    assert_eq!(second.namespace_count(), 1);
}

#[test]
fn namespace_capacity_refuses_new_namespaces_without_touching_open_ones() {
    let mut index = index_with(limits(1, 4, 4, 1));
    let open_key = namespace(1, 1, 1, 1);
    let refused_key = namespace(2, 1, 1, 1);

    let handle = index.open_namespace(open_key).unwrap();
    assert_eq!(index.handle_for(refused_key), None);
    assert_eq!(
        index.open_namespace(refused_key),
        Err(Refusal::Capacity(Capacity::Namespaces))
    );
    assert_eq!(index.namespace_count(), 1);
    assert_eq!(index.handle_for(refused_key), None);
    assert!(matches!(
        index.check(handle, candidate(open_key, 1, 1)),
        Ok(Admission::New(_))
    ));
}

#[test]
fn identical_replay_is_idempotent_and_keeps_the_first_apply_order() {
    let key = namespace(1, 1, 1, 1);
    let mut fixture = Fixture::new(Limits::conservative(), key);

    let RecordOutcome::Applied(first) = fixture.record(1, 9) else {
        panic!("first delivery must be applied");
    };
    assert_eq!(first.apply_order, 1);

    let RecordOutcome::Replay(second) = fixture.record(1, 9) else {
        panic!("an exact replay must be reported as a replay");
    };
    assert_eq!(second, first);
    assert_eq!(fixture.index.totals().replays_answered, 1);

    let summary = fixture.summary();
    assert_eq!(summary.events, 1);
    assert_eq!(summary.contiguous, Some(seq(1)));
    assert_eq!(summary.replays_answered, 1);
    assert_eq!(fixture.applied(1), Some(first));
}

#[test]
fn same_seq_with_a_different_digest_is_a_conflict_and_latches_only_when_recorded() {
    let key = namespace(1, 1, 1, 1);
    let mut fixture = Fixture::new(limits(1, 8, 8, 4), key);
    fixture.record(1, 0xaa);

    match fixture.check(1, 0xbb) {
        Ok(Admission::Conflict(equivocation)) => {
            assert_eq!(equivocation.seq, seq(1));
            assert_eq!(equivocation.stored, digest(0xaa));
            assert_eq!(equivocation.presented, digest(0xbb));
        }
        other => panic!("expected a conflict, got {other:?}"),
    }
    // `check` classifies; it must not latch or record evidence.
    assert!(!fixture.summary().conflicted);
    assert_eq!(fixture.summary().conflict_evidence, 0);

    let handle = fixture.handle;
    let key = fixture.key;
    let equivocation = fixture
        .index
        .note_equivocation(handle, candidate(key, 1, 0xbb))
        .unwrap();
    assert_eq!(equivocation.stored, digest(0xaa));
    assert_eq!(equivocation.presented, digest(0xbb));

    let summary = fixture.summary();
    assert!(summary.conflicted);
    assert_eq!(summary.conflict_evidence, 1);
    assert_eq!(summary.events, 1);
    // Latching is a state change, so a ticket minted before it is stale.
    assert_eq!(summary.revision, 2);

    // The contradiction is retained and never resolved by the index.
    assert_eq!(fixture.applied(1).unwrap().digest, digest(0xaa));

    // New events are refused while latched, but a retransmit can still reuse its
    // own ACK through the replay answer.
    assert_eq!(fixture.check(2, 0xcc), Err(Refusal::ConflictedNamespace));
    assert_eq!(
        fixture.record_result(2, 0xcc),
        Err(Refusal::ConflictedNamespace)
    );
    assert!(matches!(
        fixture.check(1, 0xaa),
        Ok(Admission::Replay(entry)) if entry == fixture.applied(1).unwrap()
    ));
    assert_eq!(fixture.summary().events, 1);

    // A second delivery of the losing digest stays a conflict, not a new event.
    assert!(matches!(
        fixture.record_result(1, 0xbb),
        Ok(RecordOutcome::Conflict(_))
    ));
    assert_eq!(fixture.summary().events, 1);
}

#[test]
fn different_issuer_cores_may_use_the_same_seq() {
    let alpha = namespace(1, 1, 1, 1);
    let beta = namespace(1, 2, 1, 1);
    let mut index = index_with(limits(2, 4, 4, 1));
    let alpha_handle = index.open_namespace(alpha).unwrap();
    let beta_handle = index.open_namespace(beta).unwrap();

    assert!(matches!(
        index.record(alpha_handle, candidate(alpha, 1, 0xa1)),
        Ok(RecordOutcome::Applied(_))
    ));
    assert!(matches!(
        index.record(beta_handle, candidate(beta, 1, 0xb1)),
        Ok(RecordOutcome::Applied(_))
    ));
    assert_eq!(index.totals().equivocations, 0);
    assert_eq!(
        index.summary(alpha_handle).unwrap().contiguous,
        Some(seq(1))
    );
    assert_eq!(index.summary(beta_handle).unwrap().contiguous, Some(seq(1)));
}

#[test]
fn lower_unseen_seq_is_accepted_after_a_higher_one() {
    let key = namespace(1, 1, 1, 1);
    let mut fixture = Fixture::new(limits(1, 8, 8, 2), key);

    assert!(matches!(fixture.record(5, 0x55), RecordOutcome::Applied(_)));
    assert_eq!(fixture.summary().contiguous, None);
    assert_eq!(fixture.summary().max_seen, Some(seq(5)));
    assert_eq!(fixture.summary().missing, 4);
    assert_eq!(
        fixture.gaps(),
        vec![SeqRange {
            start: seq(1),
            end: seq(4),
        }]
    );

    // Seq 3 is lower than the maximum but unseen, so it must be executed: it may
    // target another subject, and dropping it would lose a revocation.
    assert!(matches!(fixture.record(3, 0x33), RecordOutcome::Applied(_)));
    assert_eq!(fixture.summary().missing, 3);
    assert_eq!(
        fixture.gaps(),
        vec![
            SeqRange {
                start: seq(1),
                end: seq(2),
            },
            SeqRange {
                start: seq(4),
                end: seq(4),
            },
        ]
    );

    fixture.record(1, 0x11);
    fixture.record(4, 0x44);
    assert_eq!(fixture.summary().contiguous, Some(seq(1)));
    assert_eq!(
        fixture.gaps(),
        vec![SeqRange {
            start: seq(2),
            end: seq(2),
        }]
    );

    fixture.record(2, 0x22);
    let summary = fixture.summary();
    assert_eq!(summary.contiguous, Some(seq(5)));
    assert_eq!(summary.missing, 0);
    assert!(fixture.gaps().is_empty());

    // An exact replay after the hole closed still reports the original ordinal.
    let first = fixture.applied(1).unwrap();
    assert_eq!(fixture.record(1, 0x11), RecordOutcome::Replay(first));
}

#[test]
fn gap_accounting_is_exact_at_the_sequence_ceiling() {
    let key = namespace(1, 1, 1, 1);
    let mut fixture = Fixture::new(limits(1, 4, 4, 1), key);
    let ceiling = seq(u64::MAX);
    fixture.record(u64::MAX, 0xff);

    let summary = fixture.summary();
    assert_eq!(summary.max_seen, Some(ceiling));
    assert_eq!(summary.contiguous, None);
    assert_eq!(summary.missing, u128::from(u64::MAX) - 1);
    assert_eq!(
        fixture.gaps(),
        vec![SeqRange {
            start: seq(1),
            end: seq(u64::MAX - 1),
        }]
    );
    assert_eq!(fixture.gaps()[0].count(), u128::from(u64::MAX) - 1);
    assert_eq!(ceiling.next(), None);

    fixture.record(1, 0x01);
    assert_eq!(fixture.summary().contiguous, Some(seq(1)));
    assert_eq!(fixture.summary().missing, u128::from(u64::MAX) - 2);
    assert_eq!(
        fixture.gaps(),
        vec![SeqRange {
            start: seq(2),
            end: seq(u64::MAX - 1),
        }]
    );
}

#[test]
fn full_table_refuses_even_a_gap_filling_event_and_evicts_nothing() {
    let key = namespace(1, 1, 1, 1);
    let mut fixture = Fixture::new(limits(1, 2, 2, 1), key);
    fixture.record(1, 0x01);
    fixture.record(3, 0x03);
    assert_eq!(fixture.summary().events, 2);

    // Filling the hole needs a new entry, so a full table refuses instead of
    // pruning or overwriting. There is no automatic truncation.
    assert_eq!(
        fixture.check(2, 0x02),
        Err(Refusal::Capacity(Capacity::EventsPerNamespace))
    );
    assert_eq!(
        fixture.record_result(2, 0x02),
        Err(Refusal::Capacity(Capacity::EventsPerNamespace))
    );
    assert_eq!(
        fixture.record_result(4, 0x04),
        Err(Refusal::Capacity(Capacity::EventsPerNamespace))
    );

    // Nothing was evicted: the stored entries and the recorded gap are intact.
    assert!(matches!(fixture.record(1, 0x01), RecordOutcome::Replay(_)));
    assert_eq!(fixture.summary().events, 2);
    assert_eq!(fixture.summary().missing, 1);
    assert_eq!(
        fixture.gaps(),
        vec![SeqRange {
            start: seq(2),
            end: seq(2),
        }]
    );
}

#[test]
fn aggregate_and_per_namespace_bounds_are_independent() {
    let alpha = namespace(1, 1, 1, 1);
    let beta = namespace(1, 2, 1, 1);
    let mut index = index_with(limits(2, 4, 4, 1));
    let alpha_handle = index.open_namespace(alpha).unwrap();
    let beta_handle = index.open_namespace(beta).unwrap();

    for raw in 1..=3 {
        assert!(matches!(
            index.record(alpha_handle, candidate(alpha, raw, 0x10)),
            Ok(RecordOutcome::Applied(_))
        ));
    }
    assert!(matches!(
        index.record(beta_handle, candidate(beta, 1, 0x20)),
        Ok(RecordOutcome::Applied(_))
    ));
    assert_eq!(index.totals().events, 4);
    assert_eq!(
        index.record(beta_handle, candidate(beta, 2, 0x21)),
        Err(Refusal::Capacity(Capacity::EventsTotal))
    );
    assert_eq!(index.summary(beta_handle).unwrap().events, 1);

    // A replay is still answered when the aggregate bound is reached.
    assert!(matches!(
        index.record(alpha_handle, candidate(alpha, 1, 0x10)),
        Ok(RecordOutcome::Replay(_))
    ));
}

#[test]
fn check_is_a_non_mutating_classification() {
    let key = namespace(1, 1, 1, 1);
    let mut fixture = Fixture::new(limits(1, 4, 4, 2), key);
    fixture.record(1, 0x01);
    fixture.record(3, 0x03);

    let summary_before = fixture.summary();
    let totals_before = fixture.index.totals();
    let gaps_before = fixture.gaps();

    assert!(matches!(fixture.check(2, 0x02), Ok(Admission::New(_))));
    assert!(matches!(fixture.check(1, 0x01), Ok(Admission::Replay(_))));
    assert!(matches!(fixture.check(1, 0x02), Ok(Admission::Conflict(_))));
    assert!(matches!(fixture.check(4, 0x04), Ok(Admission::New(_))));
    // The same classification comes back twice: `check` keeps no "seen" state.
    assert_eq!(fixture.check(1, 0x01), fixture.check(1, 0x01));

    assert_eq!(fixture.summary(), summary_before);
    assert_eq!(fixture.index.totals(), totals_before);
    assert_eq!(fixture.gaps(), gaps_before);
}

#[test]
fn a_ticket_is_invalidated_by_any_change_in_its_namespace() {
    let key = namespace(1, 1, 1, 1);
    let mut fixture = Fixture::new(limits(1, 8, 8, 2), key);
    fixture.record(1, 0x01);

    let Ok(Admission::New(second)) = fixture.check(2, 0x02) else {
        panic!("seq 2 must be admissible");
    };
    let Ok(Admission::New(fourth)) = fixture.check(4, 0x04) else {
        panic!("seq 4 must be admissible");
    };

    let applied = fixture.index.apply(&fourth).unwrap();
    assert_eq!(applied.seq, seq(4));
    assert_eq!(fixture.index.apply(&second), Err(ApplyError::StateChanged));

    // Re-checking yields a fresh ticket; the lower unseen seq is still admitted.
    let Ok(Admission::New(second)) = fixture.check(2, 0x02) else {
        panic!("seq 2 must still be admissible");
    };
    fixture.index.apply(&second).unwrap();
    assert_eq!(fixture.summary().contiguous, Some(seq(2)));
    assert_eq!(
        fixture.gaps(),
        vec![SeqRange {
            start: seq(3),
            end: seq(3),
        }]
    );
    fixture.record(3, 0x03);
    assert_eq!(fixture.summary().contiguous, Some(seq(4)));

    // A ticket minted by another index is refused before any slot is consulted.
    let mut other = index();
    let other_handle = other.open_namespace(key).unwrap();
    let Ok(Admission::New(other_ticket)) = other.check(other_handle, candidate(key, 7, 0x07))
    else {
        panic!("the other index must admit its own event");
    };
    assert_eq!(
        fixture.index.apply(&other_ticket),
        Err(ApplyError::ForeignIndex)
    );
}

#[test]
fn apply_rechecks_aggregate_capacity_even_if_its_namespace_is_unchanged() {
    let alpha = namespace(1, 1, 1, 1);
    let beta = namespace(1, 2, 1, 1);
    let mut index = index_with(limits(2, 4, 2, 1));
    let alpha_handle = index.open_namespace(alpha).unwrap();
    let beta_handle = index.open_namespace(beta).unwrap();

    index
        .record(alpha_handle, candidate(alpha, 1, 0x01))
        .unwrap();
    let Ok(Admission::New(ticket)) = index.check(alpha_handle, candidate(alpha, 2, 0x02)) else {
        panic!("alpha must be admissible while one slot remains");
    };

    // Another namespace consumes the last aggregate slot; alpha itself did not
    // change, so the ticket is not stale, but the insert must still be refused.
    index.record(beta_handle, candidate(beta, 1, 0x11)).unwrap();
    assert_eq!(
        index.apply(&ticket),
        Err(ApplyError::Refused(Refusal::Capacity(
            Capacity::EventsTotal
        )))
    );
    assert_eq!(index.summary(alpha_handle).unwrap().events, 1);
    assert_eq!(index.summary(beta_handle).unwrap().events, 1);
}

#[test]
fn equivocation_evidence_is_bounded_and_latching_is_idempotent() {
    let key = namespace(1, 1, 1, 1);
    let mut fixture = Fixture::new(limits(1, 8, 8, 2), key);
    fixture.record(1, 0x01);
    fixture.record(2, 0x02);
    fixture.record(3, 0x03);

    let handle = fixture.handle;
    fixture
        .index
        .note_equivocation(handle, candidate(key, 1, 0xb1))
        .unwrap();
    fixture
        .index
        .note_equivocation(handle, candidate(key, 2, 0xb2))
        .unwrap();
    assert_eq!(fixture.summary().conflict_evidence, 2);
    assert!(fixture.summary().conflicted);

    // The third distinct sequence number exceeds the evidence bound: the evidence
    // is not stored, but the namespace stays latched and fails closed.
    assert_eq!(
        fixture
            .index
            .note_equivocation(handle, candidate(key, 3, 0xb3)),
        Err(Refusal::Capacity(Capacity::ConflictEvidence))
    );
    let summary = fixture.summary();
    assert!(summary.conflicted);
    assert_eq!(summary.conflict_evidence, 2);
    assert_eq!(fixture.check(4, 0x04), Err(Refusal::ConflictedNamespace));

    // Re-presenting evidence already retained is a no-op, not a second slot.
    fixture
        .index
        .note_equivocation(handle, candidate(key, 1, 0xb1))
        .unwrap();
    fixture
        .index
        .note_equivocation(handle, candidate(key, 1, 0xb4))
        .unwrap();
    assert_eq!(fixture.summary().conflict_evidence, 2);

    // Only an already stored event can be contradicted; an unknown seq is an
    // invariant failure, not an equivocation.
    assert_eq!(
        fixture
            .index
            .note_equivocation(handle, candidate(key, 7, 0xb7)),
        Err(Refusal::IndexInvariant)
    );
}

#[test]
fn limits_reject_zero_and_values_above_the_hard_caps() {
    assert_eq!(
        Limits::new(0, 1, 1, 1),
        Err(ConfigError::ZeroLimit {
            field: Limit::Namespaces,
        })
    );
    assert_eq!(
        Limits::new(1, 0, 1, 1),
        Err(ConfigError::ZeroLimit {
            field: Limit::EventsPerNamespace,
        })
    );
    assert_eq!(
        Limits::new(1, 1, 0, 1),
        Err(ConfigError::ZeroLimit {
            field: Limit::EventsTotal,
        })
    );
    assert_eq!(
        Limits::new(1, 1, 1, 0),
        Err(ConfigError::ZeroLimit {
            field: Limit::ConflictEvidence,
        })
    );

    assert_eq!(
        Limits::new(HARD_MAX_NAMESPACES + 1, 1, 1, 1),
        Err(ConfigError::AboveHardCap {
            field: Limit::Namespaces,
            requested: HARD_MAX_NAMESPACES + 1,
            hard: HARD_MAX_NAMESPACES,
        })
    );
    assert_eq!(
        Limits::new(1, HARD_MAX_EVENTS_PER_NAMESPACE + 1, 1, 1),
        Err(ConfigError::AboveHardCap {
            field: Limit::EventsPerNamespace,
            requested: HARD_MAX_EVENTS_PER_NAMESPACE + 1,
            hard: HARD_MAX_EVENTS_PER_NAMESPACE,
        })
    );
    assert_eq!(
        Limits::new(1, 1, HARD_MAX_EVENTS_TOTAL + 1, 1),
        Err(ConfigError::AboveHardCap {
            field: Limit::EventsTotal,
            requested: HARD_MAX_EVENTS_TOTAL + 1,
            hard: HARD_MAX_EVENTS_TOTAL,
        })
    );
    assert_eq!(
        Limits::new(1, 1, 1, HARD_MAX_CONFLICT_EVIDENCE + 1),
        Err(ConfigError::AboveHardCap {
            field: Limit::ConflictEvidence,
            requested: HARD_MAX_CONFLICT_EVIDENCE + 1,
            hard: HARD_MAX_CONFLICT_EVIDENCE,
        })
    );

    let conservative = Limits::conservative();
    assert_eq!(conservative, Limits::default());
    assert_eq!(conservative, DEFAULT_LIMITS);
    assert!(conservative.max_namespaces() <= HARD_MAX_NAMESPACES);
    assert!(conservative.max_events_per_namespace() <= HARD_MAX_EVENTS_PER_NAMESPACE);
    assert!(conservative.max_events_total() <= HARD_MAX_EVENTS_TOTAL);
    assert!(conservative.max_conflict_evidence_per_namespace() <= HARD_MAX_CONFLICT_EVIDENCE);
    assert!(
        Limits::new(
            HARD_MAX_NAMESPACES,
            HARD_MAX_EVENTS_PER_NAMESPACE,
            HARD_MAX_EVENTS_TOTAL,
            HARD_MAX_CONFLICT_EVIDENCE
        )
        .is_ok()
    );
}

#[test]
fn empty_namespace_reports_no_gap_and_no_completeness_claim() {
    let key = namespace(1, 1, 1, 1);
    let fixture = Fixture::new(Limits::conservative(), key);
    let summary = fixture.summary();
    assert_eq!(summary.contiguous, None);
    assert_eq!(summary.max_seen, None);
    assert_eq!(summary.events, 0);
    assert_eq!(summary.missing, 0);
    assert_eq!(summary.conflict_evidence, 0);
    assert!(!summary.conflicted);
    assert_eq!(summary.replays_answered, 0);
    assert!(fixture.gaps().is_empty());
    assert_eq!(fixture.applied(1), None);

    // A namespace opened but never given an event is not "complete" for the
    // caller: no local record can prove that an issuer never sends anything.
    assert_eq!(fixture.index.totals().events, 0);
    assert_eq!(fixture.index.totals().namespaces, 1);
}

#[test]
fn apply_order_and_replay_counters_are_local_diagnostics() {
    let key = namespace(1, 1, 1, 1);
    let mut fixture = Fixture::new(Limits::conservative(), key);

    let RecordOutcome::Applied(first) = fixture.record(1, 0xa1) else {
        panic!("first event must be applied");
    };
    let RecordOutcome::Applied(second) = fixture.record(3, 0xa3) else {
        panic!("second event must be applied");
    };
    assert_eq!(first.apply_order, 1);
    assert_eq!(second.apply_order, 2);

    fixture.record(1, 0xa1);
    fixture.record(1, 0xa1);
    assert_eq!(fixture.index.totals().replays_answered, 2);
    assert_eq!(fixture.applied(1), Some(first));
    assert_eq!(fixture.summary().events, 2);
    assert_eq!(fixture.summary().contiguous, Some(seq(1)));
    assert_eq!(fixture.summary().revision, 2);
}

#[test]
fn two_relays_of_one_event_apply_once_and_the_loser_is_stale() {
    let key = namespace(1, 1, 1, 1);
    let mut fixture = Fixture::new(limits(1, 4, 4, 1), key);
    fixture.record(1, 0x01);

    // Two relay paths classify the same event before either applies it. The
    // namespaces are identical, so both tickets carry the same revision.
    let Ok(Admission::New(from_replay_path)) = fixture.check(2, 0x02) else {
        panic!("seq 2 must be admissible");
    };
    let Ok(Admission::New(from_gap_pull)) = fixture.check(2, 0x02) else {
        panic!("seq 2 must still be admissible");
    };
    assert_eq!(from_replay_path, from_gap_pull);

    fixture.index.apply(&from_replay_path).unwrap();
    assert_eq!(
        fixture.index.apply(&from_gap_pull),
        Err(ApplyError::StateChanged)
    );

    // The losing path is not left without an answer: the event is already
    // applied, and the exact replay gives it the ordinal for its stored ACK.
    assert_eq!(
        fixture.record(2, 0x02),
        RecordOutcome::Replay(fixture.applied(2).unwrap())
    );
    assert_eq!(fixture.summary().events, 2);
    assert_eq!(fixture.summary().revision, 2);
}

#[test]
fn instance_ids_are_unique_and_saturate_without_wrapping() {
    use std::sync::atomic::{AtomicU64, Ordering};

    // A local counter keeps this fixture away from the process-wide identity
    // static: the near-overflow case is exercised without moving the global
    // counter that other tests and the index factory share.
    let counter = AtomicU64::new(1);
    assert_eq!(allocate_index_id(&counter), Some(IndexId(1)));
    assert_eq!(allocate_index_id(&counter), Some(IndexId(2)));
    assert_eq!(counter.load(Ordering::Relaxed), 3);

    let near_max = AtomicU64::new(u64::MAX - 1);
    assert_eq!(allocate_index_id(&near_max), Some(IndexId(u64::MAX - 1)));
    assert_eq!(allocate_index_id(&near_max), None);
    // Refused, not wrapped: the last id issued stays the last one, and a failed
    // allocation hands out nothing rather than reusing it.
    assert_eq!(near_max.load(Ordering::Relaxed), u64::MAX);
}
