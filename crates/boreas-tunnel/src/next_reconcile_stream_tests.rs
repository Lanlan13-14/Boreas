use super::*;

fn namespace() -> Namespace {
    Namespace { net: [1; 16], core: 2, key: [3; 16], generation: 4, epoch: 5 }
}

fn feed(f: &mut Framer, mut bytes: &[u8], step: usize) -> io::Result<Vec<(u8, Vec<u8>)>> {
    let mut output = Vec::new();
    while !bytes.is_empty() {
        let count = bytes.len().min(step).min(f.need());
        if let Some(msg) = f.push(&bytes[..count])? { output.push(msg); }
        bytes = &bytes[count..];
    }
    Ok(output)
}

#[test]
fn fragmented_and_coalesced_messages_never_cross_boundaries() {
    let a = packet(REQUEST, &[9; 97]).unwrap();
    let b = packet(EVENT, &[4; 32]).unwrap();
    let data = [a, b].concat();
    for chunk in [1, 2, 4, 5, 13, 4096] {
        let mut f = Framer::new();
        let out = feed(&mut f, &data, chunk).unwrap();
        assert_eq!(out, vec![(REQUEST, vec![9;97]), (EVENT, vec![4;32])]);
        assert_eq!(f.need(), HEADER);
    }
}

#[test]
fn invalid_header_fails_before_body_allocation() {
    for h in [[0,0,0,0,1], [REQUEST,0,0,0,0], [DONE,0,0,0,2], [EVENT,0xff,0xff,0xff,0xff]] {
        let mut f = Framer::new();
        assert!(f.push(&h).is_err());
        assert_eq!(f.body.capacity(), 0);
    }
    assert!(packet(REQUEST, &[]).is_err());
    assert!(packet(EVENT, &vec![0; next_revocation::MAX_ENVELOPE + 1]).is_err());
    assert!(packet(DONE, &[1,2]).is_err());
}

#[test]
fn pull_canonical_and_bounded() {
    let n = namespace();
    let bytes = pull_encode(n, u64::MAX).unwrap();
    assert_eq!(bytes.len(), PULL_LEN);
    assert_eq!(pull_decode(&bytes).unwrap(), (n, u64::MAX));
    for len in 0..PULL_LEN { assert!(pull_decode(&bytes[..len]).is_err()); }
    let mut wrong = bytes.clone(); wrong[64] = 1;
    assert!(pull_decode(&wrong).is_err());
    let mut wrong = bytes.clone(); wrong[16] = 0;
    assert!(pull_decode(&wrong).is_err());
    assert!(pull_encode(n, 0).is_err());
    let mut extended = bytes; extended.push(0);
    assert!(pull_decode(&extended).is_err());
}

#[test]
fn frame_reader_will_not_read_past_one_message_part() {
    let mut f = Framer::new();
    assert!(f.push(&[REQUEST, 0, 0, 0, 1, 99]).is_err());
    assert!(f.push(&[]).is_err());
    assert!(f.push(&[REQUEST, 0, 0, 0, 1]).unwrap().is_none());
    assert_eq!(f.need(), 1);
    assert_eq!(f.push(&[42]).unwrap(), Some((REQUEST, vec![42])));
}

#[test]
fn signed_authority_windows_are_half_open() {
    assert!(!valid_at((100, 200), 99));
    assert!(valid_at((100, 200), 100));
    assert!(valid_at((100, 200), 199));
    assert!(!valid_at((100, 200), 200));
    assert!(!valid_at((100, 100), 100));
}
