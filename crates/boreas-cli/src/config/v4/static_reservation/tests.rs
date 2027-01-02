use super::*;

fn sample(device_id: u16, address: Ipv4Addr) -> Reservation {
    Reservation {
        device_id,
        identity_generation: 1,
        address,
        core_id: 1,
        core_generation: 1,
        assignment_epoch: 1,
        policy_digest: [7; 32],
        not_before: 100,
        expires: 200,
    }
}

#[test]
fn round_trip_and_fixed_point() {
    let mut store = ReservationStore::default();
    store
        .upsert(sample(0x31, Ipv4Addr::new(10, 20, 3, 20)))
        .unwrap();
    store
        .upsert(sample(0x32, Ipv4Addr::new(10, 20, 3, 21)))
        .unwrap();
    let text = store.encode();
    assert_eq!(ReservationStore::parse(&text), Some(store.clone()));
    // Hand-edited text is not a fixed point and must not parse.
    let edited = text.replacen("10.20.3.20/32", "10.20.3.20", 1);
    assert_eq!(ReservationStore::parse(&edited), None);
    let edited = format!("{text}extra = 1\n");
    assert_eq!(ReservationStore::parse(&edited), None);
}

#[test]
fn address_and_device_uniqueness() {
    let mut store = ReservationStore::default();
    store
        .upsert(sample(0x31, Ipv4Addr::new(10, 20, 3, 20)))
        .unwrap();
    assert!(
        store
            .upsert(sample(0x32, Ipv4Addr::new(10, 20, 3, 20)))
            .unwrap_err()
            .contains("TAKEN")
    );
    // Same device replacing itself is fine.
    store
        .upsert(sample(0x31, Ipv4Addr::new(10, 20, 3, 22)))
        .unwrap();
    assert_eq!(store.get_address(Ipv4Addr::new(10, 20, 3, 20)), None);
    assert!(store.get_device(0x31).is_some());
    // Duplicate device rows in one file are rejected by parse.
    let mut dup = sample(0x31, Ipv4Addr::new(10, 20, 3, 30));
    dup.identity_generation = 1;
    let text = format!("{}{}", store.encode(), {
        let mut one = ReservationStore::default();
        one.upsert(dup).unwrap();
        one.encode().splitn(3, '\n').nth(2).unwrap_or("").to_owned()
    });
    assert_eq!(ReservationStore::parse(&text), None);
}
