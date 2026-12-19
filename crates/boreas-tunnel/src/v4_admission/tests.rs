use std::num::{NonZeroU8, NonZeroU16, NonZeroU64};

use super::*;

fn t(millis: u64) -> MonoTime {
    MonoTime::from_millis(millis)
}

fn auth(raw: u64) -> AuthEpoch {
    AuthEpoch::from_raw(raw).unwrap()
}

fn attach_epoch(raw: u64) -> AttachEpoch {
    AttachEpoch::from_raw(raw).unwrap()
}

fn address_epoch(raw: u64) -> AddressEpoch {
    AddressEpoch::from_raw(raw).unwrap()
}

fn nz(raw: u64) -> NonZeroU64 {
    NonZeroU64::new(raw).unwrap()
}

fn caps(bits: u32) -> CapabilitySet {
    CapabilitySet::from_bits(bits).unwrap()
}

fn edge_caps() -> CapabilitySet {
    caps(
        CapabilitySet::ATTACH.bits()
            | CapabilitySet::ADDRESS.bits()
            | CapabilitySet::BUSINESS.bits(),
    )
}

fn core_caps() -> CapabilitySet {
    caps(CapabilitySet::CONTROL.bits() | CapabilitySet::REVOKE.bits() | CapabilitySet::RELAY.bits())
}

fn reference(tag: u8) -> AddressRef {
    let mut bytes = [0u8; 16];
    bytes[15] = tag;
    AddressRef::from_bytes(bytes).unwrap()
}

fn device_class() -> Class {
    Class::Device {
        node_id: NonZeroU16::new(7).unwrap(),
        generation: nz(3),
    }
}

fn group_class() -> Class {
    Class::Group {
        group_id: nz(11),
        generation: nz(4),
    }
}

fn core_class() -> Class {
    Class::Core {
        core_id: NonZeroU8::new(2).unwrap(),
        generation: nz(5),
    }
}

fn channel(class: Class, granted: CapabilitySet) -> VerifiedChannel {
    VerifiedChannel::from_verified_access(class, auth(1), granted, t(10_000)).unwrap()
}

fn expiring_channel(class: Class, granted: CapabilitySet, expires: u64) -> VerifiedChannel {
    VerifiedChannel::from_verified_access(class, auth(1), granted, t(expires)).unwrap()
}

fn guard(class: Class, granted: CapabilitySet) -> AdmissionGuard {
    AdmissionGuard::new(channel(class, granted))
}

fn request(
    lane: Lane,
    capability: CapabilitySet,
    address_ref: Option<AddressRef>,
) -> StreamRequest {
    StreamRequest {
        lane,
        auth_epoch: auth(1),
        capability,
        address_ref,
    }
}

fn receipt(epoch: u64, until: u64) -> AttachmentReceipt {
    AttachmentReceipt {
        auth_epoch: auth(1),
        attach_epoch: attach_epoch(epoch),
        valid_until: t(until),
    }
}

fn proof(
    mode: AddressMode,
    auth_raw: u64,
    attach_raw: u64,
    proof_epoch: u64,
    address_ref: AddressRef,
    address: [u8; 4],
    until: u64,
) -> AddressProof {
    AddressProof {
        mode,
        auth_epoch: auth(auth_raw),
        attach_epoch: attach_epoch(attach_raw),
        epoch: address_epoch(proof_epoch),
        address_ref,
        valid_until: t(until),
        address,
    }
}

/// The default IPv4 every helper proof covers. It is deliberately unrelated to
/// the reference tag: `address_ref` is an opaque handle, so the two values must
/// be able to move independently.
const ADDRESS: [u8; 4] = [10, 40, 0, 7];

fn static_proof(attach_raw: u64, address_ref: AddressRef, until: u64) -> AddressProof {
    proof(
        AddressMode::Static,
        1,
        attach_raw,
        1,
        address_ref,
        ADDRESS,
        until,
    )
}

fn dynamic_proof(attach_raw: u64, address_ref: AddressRef, until: u64) -> AddressProof {
    proof(
        AddressMode::Dynamic,
        1,
        attach_raw,
        2,
        address_ref,
        ADDRESS,
        until,
    )
}

fn relay(until: u64) -> RelayGrant {
    RelayGrant {
        auth_epoch: auth(1),
        policy_epoch: nz(9),
        valid_until: t(until),
    }
}

#[test]
fn unknown_lane_codes_are_codec_business_and_wrong_role_is_admission_business() {
    for lane in Lane::ALL {
        assert_eq!(Lane::from_code(lane.code()), Some(lane));
    }
    for unknown in [0u8, 9, 42, 255] {
        assert_eq!(Lane::from_code(unknown), None);
    }

    // An unknown code has no `Lane`, so no `StreamRequest` can name it. A known
    // lane that the role may not use is a policy verdict, not a decode error.
    let core = guard(core_class(), core_caps());
    assert_eq!(
        core.admit_open(&request(Lane::Attach, CapabilitySet::ATTACH, None), t(10)),
        Err(AdmissionError::LaneNotAllowed)
    );
}

#[test]
fn classes_have_fixed_capability_limits_and_zero_epochs_are_refused() {
    assert_eq!(AuthEpoch::from_raw(0), None);
    assert_eq!(AttachEpoch::from_raw(0), None);
    assert_eq!(AddressEpoch::from_raw(0), None);
    assert_eq!(AuthEpoch::from_raw(1), Some(auth(1)));
    assert_eq!(AddressRef::from_bytes([0; 16]), None);
    assert!(AddressRef::from_bytes([1; 16]).is_some());
    assert_eq!(reference(9).as_bytes()[15], 9);

    assert_eq!(
        CapabilitySet::from_bits(0b1000_0000),
        Err(AdmissionError::UnknownCapability)
    );
    assert_eq!(
        CapabilitySet::from_bits(u32::MAX),
        Err(AdmissionError::UnknownCapability)
    );
    assert!(CapabilitySet::from_bits(0b111_1111).is_ok());
    assert!(CapabilitySet::from_bits(0).is_ok());

    let accepted = guard(device_class(), CapabilitySet::ATTACH);
    assert_eq!(accepted.auth_epoch(), auth(1));
    assert_eq!(accepted.granted(), CapabilitySet::ATTACH);
    assert_eq!(accepted.expires_at(), t(10_000));

    for (class, granted) in [
        (Class::Anonymous, CapabilitySet::ATTACH),
        (Class::EnrollmentOnly, CapabilitySet::ATTACH),
        (device_class(), CapabilitySet::CONTROL),
        (group_class(), CapabilitySet::RELAY),
        (core_class(), CapabilitySet::BUSINESS),
        (core_class(), CapabilitySet::ATTACH),
    ] {
        assert_eq!(
            VerifiedChannel::from_verified_access(class, auth(1), granted, t(100)),
            Err(AdmissionError::CapabilityNotAllowed)
        );
    }

    assert!(
        VerifiedChannel::from_verified_access(
            Class::Anonymous,
            auth(1),
            CapabilitySet::NONE,
            t(100)
        )
        .is_ok()
    );
    assert!(
        VerifiedChannel::from_verified_access(
            Class::EnrollmentOnly,
            auth(1),
            CapabilitySet::ENROLL,
            t(100)
        )
        .is_ok()
    );
    assert!(
        VerifiedChannel::from_verified_access(device_class(), auth(1), edge_caps(), t(100)).is_ok()
    );
    assert!(
        VerifiedChannel::from_verified_access(core_class(), auth(1), core_caps(), t(100)).is_ok()
    );
}

#[test]
fn fixed_lane_eligibility_separates_anonymous_enrollment_edge_and_core() {
    let anonymous = guard(Class::Anonymous, CapabilitySet::NONE);
    assert_eq!(
        anonymous.admit_open(&request(Lane::Public, CapabilitySet::NONE, None), t(10)),
        Ok(())
    );
    assert_eq!(
        anonymous.admit_open(&request(Lane::Event, CapabilitySet::NONE, None), t(10)),
        Ok(())
    );
    for lane in [
        Lane::Enroll,
        Lane::Attach,
        Lane::Address,
        Lane::Business,
        Lane::Control,
        Lane::Revoke,
    ] {
        assert_eq!(
            anonymous.admit_open(&request(lane, CapabilitySet::NONE, None), t(10)),
            Err(AdmissionError::LaneNotAllowed),
            "anonymous lane {lane:?}"
        );
    }

    let enrollment = guard(Class::EnrollmentOnly, CapabilitySet::ENROLL);
    assert_eq!(
        enrollment.admit_open(&request(Lane::Public, CapabilitySet::NONE, None), t(10)),
        Ok(())
    );
    assert_eq!(
        enrollment.admit_open(&request(Lane::Event, CapabilitySet::NONE, None), t(10)),
        Ok(())
    );
    assert_eq!(
        enrollment.admit_open(&request(Lane::Enroll, CapabilitySet::ENROLL, None), t(10)),
        Ok(())
    );
    for (lane, capability) in [
        (Lane::Attach, CapabilitySet::ATTACH),
        (Lane::Address, CapabilitySet::ADDRESS),
        (Lane::Business, CapabilitySet::BUSINESS),
        (Lane::Control, CapabilitySet::CONTROL),
        (Lane::Revoke, CapabilitySet::REVOKE),
    ] {
        assert_eq!(
            enrollment.admit_open(&request(lane, capability, None), t(10)),
            Err(AdmissionError::LaneNotAllowed),
            "enrollment lane {lane:?}"
        );
    }

    let edge = guard(device_class(), edge_caps());
    assert_eq!(
        edge.admit_open(&request(Lane::Public, CapabilitySet::NONE, None), t(10)),
        Ok(())
    );
    assert_eq!(
        edge.admit_open(&request(Lane::Event, CapabilitySet::NONE, None), t(10)),
        Ok(())
    );
    // ATTACH is available before any attachment exists.
    assert_eq!(
        edge.admit_open(&request(Lane::Attach, CapabilitySet::ATTACH, None), t(10)),
        Ok(())
    );
    assert_eq!(
        edge.admit_open(&request(Lane::Address, CapabilitySet::ADDRESS, None), t(10)),
        Err(AdmissionError::AttachmentRequired)
    );
    assert_eq!(
        edge.admit_open(
            &request(Lane::Business, CapabilitySet::BUSINESS, Some(reference(7))),
            t(10)
        ),
        Err(AdmissionError::AttachmentRequired)
    );
    for (lane, capability) in [
        (Lane::Control, CapabilitySet::CONTROL),
        (Lane::Revoke, CapabilitySet::REVOKE),
        (Lane::Enroll, CapabilitySet::ENROLL),
    ] {
        assert_eq!(
            edge.admit_open(&request(lane, capability, None), t(10)),
            Err(AdmissionError::LaneNotAllowed),
            "edge lane {lane:?}"
        );
    }

    let core = guard(core_class(), core_caps());
    assert_eq!(
        core.admit_open(&request(Lane::Public, CapabilitySet::NONE, None), t(10)),
        Ok(())
    );
    assert_eq!(
        core.admit_open(&request(Lane::Control, CapabilitySet::CONTROL, None), t(10)),
        Ok(())
    );
    assert_eq!(
        core.admit_open(&request(Lane::Revoke, CapabilitySet::REVOKE, None), t(10)),
        Ok(())
    );
    assert_eq!(
        core.admit_open(&request(Lane::Business, CapabilitySet::RELAY, None), t(10)),
        Err(AdmissionError::RelayRequired)
    );
    for (lane, capability) in [
        (Lane::Attach, CapabilitySet::ATTACH),
        (Lane::Address, CapabilitySet::ADDRESS),
        (Lane::Enroll, CapabilitySet::ENROLL),
    ] {
        assert_eq!(
            core.admit_open(&request(lane, capability, None), t(10)),
            Err(AdmissionError::LaneNotAllowed),
            "core lane {lane:?}"
        );
    }
}

#[test]
fn expiry_is_half_open_for_channel_attachment_and_address() {
    let expired_channel = AdmissionGuard::new(expiring_channel(device_class(), edge_caps(), 1_000));
    assert_eq!(
        expired_channel.admit_open(&request(Lane::Public, CapabilitySet::NONE, None), t(999)),
        Ok(())
    );
    assert_eq!(
        expired_channel.admit_open(&request(Lane::Public, CapabilitySet::NONE, None), t(1_000)),
        Err(AdmissionError::Expired)
    );

    let mut edge = guard(device_class(), edge_caps());
    edge.install_attachment(receipt(1, 2_000), t(10)).unwrap();
    let address_open = request(Lane::Address, CapabilitySet::ADDRESS, None);
    assert_eq!(edge.admit_open(&address_open, t(1_999)), Ok(()));
    assert_eq!(
        edge.admit_open(&address_open, t(2_000)),
        Err(AdmissionError::AttachmentRequired)
    );
    assert_eq!(edge.attachment_state(t(2_000)), State::Stale);

    edge.install_attachment(receipt(2, 5_000), t(2_000))
        .unwrap();
    edge.install_address(static_proof(2, reference(7), 3_000), t(2_001))
        .unwrap();
    let business = request(Lane::Business, CapabilitySet::BUSINESS, Some(reference(7)));
    assert_eq!(edge.admit_open(&business, t(2_999)), Ok(()));
    assert_eq!(
        edge.admit_open(&business, t(3_000)),
        Err(AdmissionError::AddressRequired)
    );
    assert_eq!(edge.address_state(t(3_000)), State::Stale);
}

#[test]
fn epochs_are_explicit_and_stale_acks_fail_closed() {
    let mut edge = guard(device_class(), edge_caps());
    let mut stale_epoch = request(Lane::Public, CapabilitySet::NONE, None);
    stale_epoch.auth_epoch = auth(2);
    assert_eq!(
        edge.admit_open(&stale_epoch, t(10)),
        Err(AdmissionError::EpochChanged)
    );
    assert_eq!(
        edge.install_attachment(
            AttachmentReceipt {
                auth_epoch: auth(2),
                attach_epoch: attach_epoch(1),
                valid_until: t(5_000),
            },
            t(10)
        ),
        Err(AdmissionError::EpochChanged)
    );

    assert!(edge.install_attachment(receipt(1, 5_000), t(10)).is_ok());
    assert_eq!(
        edge.install_attachment(receipt(1, 6_000), t(20)),
        Err(AdmissionError::StaleAttachment)
    );
    assert!(edge.install_attachment(receipt(2, 6_000), t(20)).is_ok());
    assert_eq!(
        edge.install_attachment(receipt(1, 7_000), t(30)),
        Err(AdmissionError::StaleAttachment)
    );
    assert_eq!(
        edge.install_attachment(receipt(3, 40), t(40)),
        Err(AdmissionError::Expired)
    );
}

#[test]
fn revocation_stales_state_blocks_late_commits_and_is_irreversible() {
    let mut edge = guard(device_class(), edge_caps());
    edge.install_attachment(receipt(1, 5_000), t(10)).unwrap();
    edge.install_address(static_proof(1, reference(7), 5_000), t(11))
        .unwrap();
    assert!(matches!(edge.attachment_state(t(12)), State::Current(_)));
    assert!(matches!(edge.address_state(t(12)), State::Current(_)));

    edge.revoke(t(20));
    assert_eq!(edge.status(), AdmissionStatus::Revoked { at: t(20) });
    assert!(!matches!(edge.status(), AdmissionStatus::Live));
    assert_eq!(
        edge.admit_open(&request(Lane::Public, CapabilitySet::NONE, None), t(20)),
        Err(AdmissionError::Revoked)
    );
    assert_eq!(
        edge.admit_open(&request(Lane::Public, CapabilitySet::NONE, None), t(20_000)),
        Err(AdmissionError::Revoked)
    );
    assert_eq!(
        edge.admit_open(&request(Lane::Attach, CapabilitySet::ATTACH, None), t(21)),
        Err(AdmissionError::Revoked)
    );
    assert_eq!(edge.attachment_state(t(21)), State::Stale);
    assert_eq!(edge.address_state(t(21)), State::Stale);
    assert_eq!(
        edge.install_attachment(receipt(2, 9_000), t(21)),
        Err(AdmissionError::Revoked)
    );
    assert_eq!(
        edge.install_address(dynamic_proof(1, reference(8), 9_000), t(21)),
        Err(AdmissionError::Revoked)
    );

    // The first terminal cause wins; neither call promotes or clears state.
    edge.fence(t(30));
    edge.revoke(t(40));
    assert_eq!(edge.status(), AdmissionStatus::Revoked { at: t(20) });

    let mut fenced = guard(device_class(), edge_caps());
    fenced.fence(t(10));
    fenced.revoke(t(20));
    assert_eq!(fenced.status(), AdmissionStatus::Fenced { at: t(10) });
    assert_eq!(
        fenced.install_attachment(receipt(1, 5_000), t(21)),
        Err(AdmissionError::Fenced)
    );
}

#[test]
fn identity_attachment_address_and_capability_are_orthogonal() {
    let mut edge = guard(device_class(), edge_caps());
    let business = request(Lane::Business, CapabilitySet::BUSINESS, Some(reference(7)));

    // Identity plus business capability is not enough.
    assert_eq!(
        edge.admit_open(&business, t(10)),
        Err(AdmissionError::AttachmentRequired)
    );
    // An address alone cannot create an attachment.
    assert_eq!(
        edge.install_address(static_proof(1, reference(7), 5_000), t(10)),
        Err(AdmissionError::AttachmentRequired)
    );
    assert_eq!(edge.attachment_state(t(10)), State::None);
    assert_eq!(edge.address_state(t(10)), State::None);

    edge.install_attachment(receipt(1, 5_000), t(11)).unwrap();
    assert_eq!(
        edge.attachment_state(t(11)),
        State::Current(AttachmentView {
            epoch: attach_epoch(1),
            expires_at: t(5_000),
        })
    );
    // An attachment alone is not an address.
    assert_eq!(edge.address_state(t(11)), State::None);
    assert_eq!(
        edge.admit_open(&business, t(12)),
        Err(AdmissionError::AddressRequired)
    );
    assert_eq!(
        edge.admit_open(&request(Lane::Address, CapabilitySet::ADDRESS, None), t(12)),
        Ok(())
    );

    edge.install_address(static_proof(1, reference(7), 5_000), t(13))
        .unwrap();
    assert_eq!(
        edge.address_state(t(13)),
        State::Current(AddressView {
            mode: AddressMode::Static,
            address_ref: reference(7),
            address: ADDRESS,
            epoch: address_epoch(1),
            expires_at: t(5_000),
        })
    );
    assert_eq!(
        edge.admit_open(
            &request(Lane::Business, CapabilitySet::BUSINESS, Some(reference(8))),
            t(14)
        ),
        Err(AdmissionError::AddressMismatch)
    );
    assert_eq!(
        edge.admit_open(
            &request(Lane::Business, CapabilitySet::BUSINESS, None),
            t(14)
        ),
        Err(AdmissionError::AddressRequired)
    );
    assert_eq!(edge.admit_open(&business, t(14)), Ok(()));

    // A new attachment invalidates the old address binding.
    edge.install_attachment(receipt(2, 6_000), t(15)).unwrap();
    assert_eq!(edge.address_state(t(15)), State::Stale);
    assert_eq!(
        edge.admit_open(&business, t(15)),
        Err(AdmissionError::AddressRequired)
    );

    // A current attachment and address still do not imply the business bit.
    let mut no_business = guard(
        device_class(),
        caps(CapabilitySet::ATTACH.bits() | CapabilitySet::ADDRESS.bits()),
    );
    no_business
        .install_attachment(receipt(1, 5_000), t(20))
        .unwrap();
    no_business
        .install_address(static_proof(1, reference(7), 5_000), t(21))
        .unwrap();
    assert_eq!(
        no_business.admit_open(&business, t(22)),
        Err(AdmissionError::CapabilityDenied)
    );
}

#[test]
fn address_proofs_name_their_attachment_and_cannot_be_late_or_stale() {
    let mut edge = guard(device_class(), edge_caps());
    edge.install_attachment(receipt(1, 5_000), t(10)).unwrap();

    let first = static_proof(1, reference(7), 5_000);
    assert_eq!(edge.install_address(first, t(11)), Ok(()));
    // Identical reinstalls are idempotent only because every field is exact.
    assert_eq!(edge.install_address(first, t(12)), Ok(()));

    // Same attachment and epoch but a different ref is a stale replacement.
    let same_epoch = static_proof(1, reference(8), 5_000);
    assert_eq!(
        edge.install_address(same_epoch, t(13)),
        Err(AdmissionError::StaleAddressProof)
    );

    // The proof's auth epoch must still be current.
    let wrong_auth = proof(AddressMode::Static, 2, 1, 3, reference(7), ADDRESS, 5_000);
    assert_eq!(
        edge.install_address(wrong_auth, t(14)),
        Err(AdmissionError::EpochChanged)
    );

    // A higher proof epoch within the same attachment replaces the old one.
    let second = proof(AddressMode::Static, 1, 1, 2, reference(8), ADDRESS, 5_000);
    assert_eq!(edge.install_address(second, t(15)), Ok(()));
    let back = proof(AddressMode::Static, 1, 1, 1, reference(9), ADDRESS, 5_000);
    assert_eq!(
        edge.install_address(back, t(16)),
        Err(AdmissionError::StaleAddressProof)
    );

    // A proof issued for attachment 1 must not become current after attachment 2.
    edge.install_attachment(receipt(2, 6_000), t(17)).unwrap();
    let delayed = static_proof(1, reference(7), 6_000);
    assert_eq!(
        edge.install_address(delayed, t(18)),
        Err(AdmissionError::StaleAddressProof)
    );
    assert_eq!(edge.address_state(t(18)), State::Stale);
    let current = static_proof(2, reference(7), 6_000);
    assert_eq!(edge.install_address(current, t(19)), Ok(()));
}

#[test]
fn same_reference_with_a_different_ipv4_is_not_an_equivalent_proof() {
    let mut edge = guard(device_class(), edge_caps());
    edge.install_attachment(receipt(1, 5_000), t(10)).unwrap();

    let first = static_proof(1, reference(7), 5_000);
    assert_eq!(edge.install_address(first, t(11)), Ok(()));
    assert_eq!(edge.address_source(t(11)), Some(ADDRESS));

    // Byte-identical reinstall is the only idempotent case.
    assert_eq!(edge.install_address(first, t(12)), Ok(()));

    // Same reference, same epochs, same expiry, different IPv4: the reference
    // alone is not the authorization, so this is a replacement, and a
    // non-advancing proof epoch cannot replace anything.
    let mut moved = static_proof(1, reference(7), 5_000);
    moved.address = [10, 40, 0, 8];
    assert_eq!(
        edge.install_address(moved, t(13)),
        Err(AdmissionError::StaleAddressProof)
    );
    // The refused proof installed nothing: the view still reports the first IP.
    assert_eq!(
        edge.address_state(t(13)),
        State::Current(AddressView {
            mode: AddressMode::Static,
            address_ref: reference(7),
            address: ADDRESS,
            epoch: address_epoch(1),
            expires_at: t(5_000),
        })
    );
    assert_eq!(edge.address_source(t(13)), Some(ADDRESS));

    // The same holds for a dynamic lease: same reference and epoch, different
    // IPv4, is not an idempotent reinstall.
    let mut leased = guard(device_class(), edge_caps());
    leased.install_attachment(receipt(1, 5_000), t(10)).unwrap();
    let lease = dynamic_proof(1, reference(7), 5_000);
    assert_eq!(leased.install_address(lease, t(11)), Ok(()));
    let mut moved_lease = lease;
    moved_lease.address = [10, 40, 0, 9];
    assert_eq!(
        leased.install_address(moved_lease, t(12)),
        Err(AdmissionError::StaleAddressProof)
    );
    assert_eq!(leased.address_source(t(12)), Some(ADDRESS));

    // A forward-moving proof epoch may move the IP under the same reference.
    let renewed = proof(
        AddressMode::Static,
        1,
        1,
        2,
        reference(7),
        [10, 40, 0, 8],
        5_000,
    );
    assert_eq!(edge.install_address(renewed, t(14)), Ok(()));
    assert_eq!(edge.address_source(t(14)), Some([10, 40, 0, 8]));

    // Rolling the IP back under an older epoch is stale, not "the same ref".
    let mut rolled_back = proof(AddressMode::Static, 1, 1, 3, reference(7), ADDRESS, 5_000);
    assert_eq!(edge.install_address(rolled_back, t(15)), Ok(()));
    rolled_back.epoch = address_epoch(2);
    rolled_back.address = [10, 40, 0, 9];
    assert_eq!(
        edge.install_address(rolled_back, t(16)),
        Err(AdmissionError::StaleAddressProof)
    );
    assert_eq!(edge.address_source(t(16)), Some(ADDRESS));

    // Lanes still compare the reference, which never became an IPv4.
    let next = proof(
        AddressMode::Static,
        1,
        1,
        4,
        reference(7),
        [10, 40, 0, 8],
        5_000,
    );
    assert_eq!(edge.install_address(next, t(17)), Ok(()));
    assert_eq!(
        edge.admit_open(
            &request(Lane::Business, CapabilitySet::BUSINESS, Some(reference(7))),
            t(18)
        ),
        Ok(())
    );
    assert_eq!(edge.address_source(t(18)), Some([10, 40, 0, 8]));
}

#[test]
fn address_view_carries_the_ipv4_and_never_derives_it_from_the_reference() {
    // The proof's IPv4 is independent of the reference bytes; the guard must
    // report the proof field, not a reinterpretation of `address_ref`.
    let mut edge = guard(device_class(), edge_caps());
    edge.install_attachment(receipt(1, 5_000), t(10)).unwrap();
    assert_eq!(edge.address_source(t(10)), None);
    assert_eq!(edge.address_state(t(10)), State::None);

    let installed = static_proof(1, reference(7), 5_000);
    // The reference carries its tag in the last byte and knows nothing about
    // the IPv4, so an implementation that reused reference bytes as an address
    // would report `0.0.0.0` rather than the permitted address.
    assert_eq!(installed.address_ref.as_bytes()[15], 7);
    assert_eq!(installed.address_ref.as_bytes()[..4], [0, 0, 0, 0]);
    assert_eq!(edge.install_address(installed, t(11)), Ok(()));

    let current = edge.address_state(t(11));
    let State::Current(view) = current else {
        panic!("a current address must expose a view");
    };
    assert_eq!(view.address, [10, 40, 0, 7]);
    assert_eq!(view.address, installed.address);
    assert_eq!(edge.address_source(t(11)), Some(view.address));

    // Expiry, a new attachment and revocation each withdraw the address.
    assert_eq!(edge.address_source(t(5_000)), None);
    edge.install_attachment(receipt(2, 6_000), t(20)).unwrap();
    assert_eq!(edge.address_source(t(20)), None);
    assert_eq!(edge.address_state(t(20)), State::Stale);
    edge.install_address(static_proof(2, reference(7), 6_000), t(21))
        .unwrap();
    assert_eq!(edge.address_source(t(21)), Some(ADDRESS));
    edge.revoke(t(22));
    assert_eq!(edge.address_source(t(22)), None);
}

#[test]
fn proof_ipv4_must_be_usable_for_its_address_mode() {
    // Static permits may pin private and even link-local space.
    for allowed in [[10, 40, 0, 7], [192, 168, 1, 1], [172, 16, 0, 1], [
        169, 254, 1, 1,
    ]] {
        assert!(AddressMode::Static.permits(allowed), "static {allowed:?}");
    }
    // Dynamic leases must be unicast host addresses a pool would hand out.
    for allowed in [[10, 40, 0, 7], [100, 64, 0, 1], [203, 0, 113, 9]] {
        assert!(AddressMode::Dynamic.permits(allowed), "dynamic {allowed:?}");
    }
    assert!(!AddressMode::Dynamic.permits([169, 254, 1, 1]));

    // Neither mode accepts a non-host address.
    for refused in [
        [0, 0, 0, 0],
        [0, 1, 2, 3],
        [127, 0, 0, 1],
        [127, 255, 255, 255],
        [224, 0, 0, 1],
        [239, 1, 1, 1],
        [240, 0, 0, 1],
        [255, 255, 255, 255],
    ] {
        assert!(!AddressMode::Static.permits(refused), "static {refused:?}");
        assert!(
            !AddressMode::Dynamic.permits(refused),
            "dynamic {refused:?}"
        );
    }

    // An unauthorized IPv4 is refused at install and installs nothing.
    let mut edge = guard(device_class(), edge_caps());
    edge.install_attachment(receipt(1, 5_000), t(10)).unwrap();
    for invalid in [[0, 0, 0, 0], [127, 0, 0, 1], [255, 255, 255, 255]] {
        let mut bad = static_proof(1, reference(7), 5_000);
        bad.address = invalid;
        assert_eq!(
            edge.install_address(bad, t(11)),
            Err(AdmissionError::AddressInvalid),
            "{invalid:?}"
        );
    }
    let mut link_local = dynamic_proof(1, reference(7), 5_000);
    link_local.address = [169, 254, 9, 9];
    assert_eq!(
        edge.install_address(link_local, t(11)),
        Err(AdmissionError::AddressInvalid)
    );
    assert_eq!(edge.address_state(t(11)), State::None);
    assert_eq!(edge.address_source(t(11)), None);

    // A dynamic lease is held to the same host-address rule at install: every
    // non-host class is refused for both modes, not only for static permits.
    let mut leased = guard(device_class(), edge_caps());
    leased.install_attachment(receipt(1, 5_000), t(10)).unwrap();
    for invalid in [
        [0, 0, 0, 0],
        [0, 1, 2, 3],
        [127, 0, 0, 1],
        [224, 0, 0, 1],
        [240, 0, 0, 1],
        [255, 255, 255, 255],
    ] {
        let mut bad = dynamic_proof(1, reference(7), 5_000);
        bad.address = invalid;
        assert_eq!(
            leased.install_address(bad, t(11)),
            Err(AdmissionError::AddressInvalid),
            "dynamic {invalid:?}"
        );
    }
    assert_eq!(leased.address_state(t(11)), State::None);
    assert_eq!(leased.address_source(t(11)), None);

    // A static permit may pin link-local, and that exact signed address is what
    // the view and the source lookup expose.
    let mut pinned = guard(device_class(), edge_caps());
    pinned.install_attachment(receipt(1, 5_000), t(10)).unwrap();
    let mut link_local_static = static_proof(1, reference(7), 5_000);
    link_local_static.address = [169, 254, 9, 9];
    assert_eq!(pinned.install_address(link_local_static, t(11)), Ok(()));
    assert_eq!(pinned.address_source(t(11)), Some([169, 254, 9, 9]));

    // No proof means no `BUSINESS` authorization, even though the attachment
    // is current.
    assert_eq!(
        edge.admit_open(
            &request(Lane::Business, CapabilitySet::BUSINESS, Some(reference(7))),
            t(12)
        ),
        Err(AdmissionError::AddressRequired)
    );

    // A valid proof for the same reference then installs and rechecks.
    assert_eq!(
        edge.install_address(static_proof(1, reference(7), 5_000), t(13)),
        Ok(())
    );
    let business = request(Lane::Business, CapabilitySet::BUSINESS, Some(reference(7)));
    assert_eq!(edge.recheck(&business, t(14)), Ok(()));
    assert!(AddressMode::Static.permits(edge.address_source(t(14)).unwrap()));
}

#[test]
fn non_applicable_and_address_lane_refs_are_not_silently_ignored() {
    let mut edge = guard(device_class(), edge_caps());
    for (lane, capability) in [
        (Lane::Public, CapabilitySet::NONE),
        (Lane::Event, CapabilitySet::NONE),
        (Lane::Attach, CapabilitySet::ATTACH),
    ] {
        assert_eq!(
            edge.admit_open(&request(lane, capability, Some(reference(7))), t(10)),
            Err(AdmissionError::AddressNotApplicable),
            "lane {lane:?}"
        );
    }

    edge.install_attachment(receipt(1, 5_000), t(11)).unwrap();
    assert_eq!(
        edge.admit_open(
            &request(Lane::Address, CapabilitySet::ADDRESS, Some(reference(7))),
            t(12)
        ),
        Err(AdmissionError::AddressRequired)
    );

    edge.install_address(static_proof(1, reference(7), 5_000), t(13))
        .unwrap();
    assert_eq!(
        edge.admit_open(
            &request(Lane::Address, CapabilitySet::ADDRESS, Some(reference(7))),
            t(14)
        ),
        Ok(())
    );
    assert_eq!(
        edge.admit_open(
            &request(Lane::Address, CapabilitySet::ADDRESS, Some(reference(8))),
            t(14)
        ),
        Err(AdmissionError::AddressMismatch)
    );
    assert_eq!(
        edge.admit_open(&request(Lane::Address, CapabilitySet::ADDRESS, None), t(14)),
        Ok(())
    );

    let core = guard(core_class(), core_caps());
    for (lane, capability) in [
        (Lane::Control, CapabilitySet::CONTROL),
        (Lane::Revoke, CapabilitySet::REVOKE),
        (Lane::Business, CapabilitySet::RELAY),
    ] {
        assert_eq!(
            core.admit_open(&request(lane, capability, Some(reference(7))), t(10)),
            Err(AdmissionError::AddressNotApplicable),
            "core lane {lane:?}"
        );
    }
}

fn edge_script(class: Class, proof: AddressProof) -> Vec<Result<(), AdmissionError>> {
    let mut edge = guard(class, edge_caps());
    let address_open = request(Lane::Address, CapabilitySet::ADDRESS, None);
    let business = request(
        Lane::Business,
        CapabilitySet::BUSINESS,
        Some(proof.address_ref),
    );
    vec![
        edge.admit_open(&request(Lane::Public, CapabilitySet::NONE, None), t(10)),
        edge.admit_open(&address_open, t(10)),
        edge.install_attachment(receipt(1, 5_000), t(10)),
        edge.admit_open(&address_open, t(11)),
        edge.install_address(proof, t(12)),
        edge.admit_open(&business, t(13)),
    ]
}

#[test]
fn static_and_dynamic_are_checked_identically_and_a_group_is_not_a_device() {
    assert_eq!(
        edge_script(device_class(), static_proof(1, reference(7), 5_000)),
        edge_script(device_class(), dynamic_proof(1, reference(7), 5_000))
    );
    assert_eq!(
        edge_script(group_class(), static_proof(1, reference(7), 5_000)),
        edge_script(device_class(), static_proof(1, reference(7), 5_000))
    );
    assert!(matches!(group_class(), Class::Group { .. }));
    assert!(!matches!(group_class(), Class::Device { .. }));
}

#[test]
fn anonymous_and_enrollment_never_promote_in_the_same_session() {
    let mut anonymous = guard(Class::Anonymous, CapabilitySet::NONE);
    assert_eq!(
        anonymous.install_attachment(receipt(1, 5_000), t(10)),
        Err(AdmissionError::NotAttachable)
    );
    assert_eq!(
        anonymous.admit_open(&request(Lane::Enroll, CapabilitySet::ENROLL, None), t(10)),
        Err(AdmissionError::LaneNotAllowed)
    );
    assert_eq!(
        anonymous.admit_open(&request(Lane::Attach, CapabilitySet::ATTACH, None), t(10)),
        Err(AdmissionError::LaneNotAllowed)
    );

    let mut enrollment = guard(Class::EnrollmentOnly, CapabilitySet::ENROLL);
    assert_eq!(
        enrollment.admit_open(&request(Lane::Enroll, CapabilitySet::ENROLL, None), t(10)),
        Ok(())
    );
    assert_eq!(
        enrollment.install_attachment(receipt(1, 5_000), t(10)),
        Err(AdmissionError::NotAttachable)
    );
    assert_eq!(
        enrollment.install_address(static_proof(1, reference(7), 5_000), t(10)),
        Err(AdmissionError::NotAttachable)
    );
    assert_eq!(
        enrollment.admit_open(&request(Lane::Attach, CapabilitySet::ATTACH, None), t(10)),
        Err(AdmissionError::LaneNotAllowed)
    );
    assert!(matches!(enrollment.class(), Class::EnrollmentOnly));

    // The adapter cannot hand anonymous a promotion-enabling capability.
    assert_eq!(
        VerifiedChannel::from_verified_access(
            Class::Anonymous,
            auth(1),
            CapabilitySet::ENROLL,
            t(100)
        ),
        Err(AdmissionError::CapabilityNotAllowed)
    );
}

#[test]
fn core_control_revoke_and_relay_are_separately_gated() {
    let mut core = guard(core_class(), core_caps());
    assert_eq!(
        core.admit_open(&request(Lane::Control, CapabilitySet::CONTROL, None), t(10)),
        Ok(())
    );
    assert_eq!(
        core.admit_open(&request(Lane::Control, CapabilitySet::NONE, None), t(10)),
        Err(AdmissionError::CapabilityMismatch)
    );
    assert_eq!(
        core.admit_open(&request(Lane::Revoke, CapabilitySet::CONTROL, None), t(10)),
        Err(AdmissionError::CapabilityMismatch)
    );
    assert_eq!(
        core.admit_open(&request(Lane::Revoke, CapabilitySet::REVOKE, None), t(10)),
        Ok(())
    );

    assert_eq!(
        core.install_attachment(receipt(1, 5_000), t(10)),
        Err(AdmissionError::NotAttachable)
    );
    assert_eq!(
        core.install_address(static_proof(1, reference(7), 5_000), t(10)),
        Err(AdmissionError::NotAttachable)
    );

    let business = request(Lane::Business, CapabilitySet::RELAY, None);
    assert_eq!(
        core.admit_open(&business, t(10)),
        Err(AdmissionError::RelayRequired)
    );
    assert!(core.install_relay(relay(5_000), t(10)).is_ok());
    assert!(core.has_current_relay(t(10)));
    assert_eq!(core.admit_open(&business, t(10)), Ok(()));
    // A core relay never names an edge address reference.
    assert_eq!(
        core.admit_open(
            &request(Lane::Business, CapabilitySet::RELAY, Some(reference(7))),
            t(10)
        ),
        Err(AdmissionError::AddressNotApplicable)
    );
    assert_eq!(
        core.admit_open(&business, t(5_000)),
        Err(AdmissionError::RelayRequired)
    );

    core.revoke(t(20));
    assert_eq!(
        core.admit_open(&business, t(21)),
        Err(AdmissionError::Revoked)
    );
    assert_eq!(
        core.install_relay(relay(9_000), t(21)),
        Err(AdmissionError::Revoked)
    );

    // Separate bits: control does not imply revoke.
    let mut limited = guard(core_class(), caps(CapabilitySet::CONTROL.bits()));
    assert_eq!(
        limited.admit_open(&request(Lane::Revoke, CapabilitySet::REVOKE, None), t(10)),
        Err(AdmissionError::CapabilityDenied)
    );
    assert_eq!(
        limited.admit_open(&request(Lane::Control, CapabilitySet::CONTROL, None), t(10)),
        Ok(())
    );
    assert_eq!(
        limited.install_relay(relay(5_000), t(10)),
        Err(AdmissionError::CapabilityDenied)
    );

    // Only a core may install a relay grant.
    let mut edge = guard(device_class(), edge_caps());
    assert_eq!(
        edge.install_relay(relay(5_000), t(10)),
        Err(AdmissionError::LaneNotAllowed)
    );

    // An edge cannot commit an attachment without the ATTACH capability.
    let mut no_attach = guard(device_class(), caps(CapabilitySet::ADDRESS.bits()));
    assert_eq!(
        no_attach.install_attachment(receipt(1, 5_000), t(10)),
        Err(AdmissionError::CapabilityDenied)
    );
}

#[test]
fn enqueue_permission_is_not_durable_and_recheck_sees_late_changes() {
    let mut edge = guard(device_class(), edge_caps());
    let public = request(Lane::Public, CapabilitySet::NONE, None);
    assert_eq!(edge.admit_open(&public, t(10)), Ok(()));
    edge.revoke(t(11));
    assert_eq!(edge.recheck(&public, t(11)), Err(AdmissionError::Revoked));

    let expiring = AdmissionGuard::new(expiring_channel(device_class(), edge_caps(), 100));
    assert_eq!(expiring.admit_open(&public, t(99)), Ok(()));
    assert_eq!(
        expiring.recheck(&public, t(100)),
        Err(AdmissionError::Expired)
    );

    let mut attached = guard(device_class(), edge_caps());
    let address_open = request(Lane::Address, CapabilitySet::ADDRESS, None);
    attached
        .install_attachment(receipt(1, 5_000), t(20))
        .unwrap();
    assert_eq!(attached.admit_open(&address_open, t(21)), Ok(()));
    assert_eq!(
        attached.recheck(&address_open, t(5_000)),
        Err(AdmissionError::AttachmentRequired)
    );
}
