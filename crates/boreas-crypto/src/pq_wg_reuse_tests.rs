// Included in pq_wg::tests so the reference (one-shot Crypter) and production
// reusable CipherCtx paths can be compared without exporting crypto internals.
use foreign_types_shared::ForeignType;

#[test]
fn reused_gcm_matches_fresh_crypter_across_records_and_rekeys() {
    let mut key = [0x37; AEAD_KEY_LEN];
    let mut epoch = 0;
    let mut send = None;
    let mut recv = None;
    let mut send_ptr = None;
    let mut recv_ptr = None;
    for round in 0..3 {
        for (index, len) in [0, 1, 15, 16, 17, 127, 128, 255, MAX_RECORD_PAYLOAD]
            .into_iter().enumerate()
        {
            let counter = (round * 100 + index + 1) as u64;
            let aad = [RECORD_DATA, round as u8, index as u8, 0xa5, 0x5a];
            let plain: Vec<_> = (0..len).map(|i| (i ^ index) as u8).collect();
            let mut reference = vec![0; len + AEAD_TAG_LEN];
            let mut reused = vec![0; len + AEAD_TAG_LEN];
            aead_seal_into(&key, counter, &aad, &plain, &mut reference).unwrap();
            assert_eq!(seal_record_into(&mut send, &key, counter, &aad, &plain, &mut reused).unwrap(), reference.len());
            assert_eq!(reused, reference, "round={round}, len={len}");
            let mut out = vec![0x55; len + 16];
            assert_eq!(open_record_into(&mut recv, &key, counter, &aad, &reference, &mut out).unwrap(), len);
            assert_eq!(&out[..len], plain);
            let s = send.as_ref().unwrap().as_ptr();
            let r = recv.as_ref().unwrap().as_ptr();
            assert_ne!(s, r, "directions must not share EVP state");
            if let Some(old) = send_ptr { assert_eq!(s, old); }
            if let Some(old) = recv_ptr { assert_eq!(r, old); }
            send_ptr = Some(s);
            recv_ptr = Some(r);
        }
        advance_key(&mut key, 0, &mut epoch).unwrap();
        rekey_record_context(&mut send, &key, true).unwrap();
        rekey_record_context(&mut recv, &key, false).unwrap();
    }
    zeroize(&mut key);
}

#[test]
fn reused_gcm_known_answer_and_every_error_wipes_plaintext() {
    let key = [0; AEAD_KEY_LEN];
    let mut send = None;
    let mut wire = [0; 32];
    seal_record_into(&mut send, &key, 0, &[], &[0; 16], &mut wire).unwrap();
    assert_eq!(wire, [
        0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e,
        0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3, 0x9d, 0x18,
        0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0,
        0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a, 0xb9, 0x19,
    ]);
    for case in 0..7 {
        let mut recv = None;
        let mut out = [0; 32];
        open_record_into(&mut recv, &key, 0, &[], &wire, &mut out).unwrap();
        assert!(recv.is_some());
        let mut candidate = wire;
        let counter = u64::from(case == 0);
        let aad: &[u8] = if case == 1 { b"wrong AAD" } else { b"" };
        if case == 2 { candidate[0] ^= 1; }
        if case == 3 { candidate[31] ^= 1; }
        let ct: &[u8] = if case == 4 { &candidate[..15] } else { &candidate };
        out.fill(0x55);
        if case == 5 {
            assert!(open_record_into(&mut recv, &key, counter, aad, ct, &mut out[..16]).is_err());
            assert_eq!(&out[..16], &[0; 16]);
        } else if case == 6 {
            rekey_record_context(&mut recv, &[1; 32], false).unwrap();
            assert!(open_record_into(&mut recv, &key, counter, aad, ct, &mut out).is_err());
            assert_eq!(out, [0; 32]);
        } else {
            assert!(open_record_into(&mut recv, &key, counter, aad, ct, &mut out).is_err());
            assert_eq!(out, [0; 32]);
        }
        assert!(recv.is_none(), "failed EVP state must be destroyed");
    }
    let mut short = [0x55; 15];
    assert!(seal_record_into(&mut send, &key, 1, &[], &[], &mut short).is_err());
    assert!(send.is_none());
    assert_eq!(short, [0; 15]);
}

#[test]
fn bad_update_does_not_ratchet_and_destroys_both_direction_keys() {
    let key = [0x71; 32];
    let limits = KeyLimits { records: 2, bytes: 100, blocks: 100 };
    let mut sender = test_stream(MemoryWire::default(), key, [3; 32]);
    sender.limits = limits;
    sender.write_all(b"a").unwrap();
    sender.write_all(b"b").unwrap();
    let data_len = RECORD_HEADER_LEN + 1 + AEAD_TAG_LEN;
    let update_len = RECORD_HEADER_LEN + AEAD_TAG_LEN;
    let mut wire = sender.get_ref().output.clone();
    assert_eq!(wire[data_len], RECORD_UPDATE);
    wire[data_len + update_len - 1] ^= 1;
    let mut reader = reader_for(wire, key);
    reader.limits = limits;
    // Initialize the independent send context too; a failed stream must release
    // both schedules, including an otherwise healthy opposite direction.
    reader.write_all(b"reply").unwrap();
    let mut out = [0x55; 1];
    reader.read_exact(&mut out).unwrap();
    out.fill(0x55);
    assert_eq!(reader.read(&mut out).unwrap_err().kind(), io::ErrorKind::InvalidData);
    assert_eq!(out, [0x55], "unauthenticated output never reaches caller");
    assert_eq!(reader.recv_epoch, 0, "bad UPDATE must not advance key epoch");
    assert!(reader.failed);
    assert!(reader.send_ctx.is_none() && reader.recv_ctx.is_none());
    assert_eq!(reader.send_key, [0; 32]);
    assert_eq!(reader.recv_key, [0; 32]);
    assert!(reader.rx_plain.iter().all(|&byte| byte == 0));
    assert_eq!(reader.write(b"late").unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(reader.read(&mut out).unwrap_err().kind(), io::ErrorKind::BrokenPipe);
}

#[test]
fn full_duplex_contexts_survive_independent_authenticated_updates() {
    let key = [0x49; 32];
    let limits = KeyLimits { records: 2, bytes: 100, blocks: 100 };
    let mut peer = reader_for(Vec::new(), key);
    peer.send_key = key;
    peer.limits = limits;
    peer.write_all(b"peer0").unwrap();
    peer.write_all(b"peer1").unwrap();
    peer.close_notify().unwrap();
    let mut stream = test_stream(MemoryWire {
        input: std::io::Cursor::new(peer.get_ref().output.clone()),
        output: Vec::new(),
    }, key, key);
    stream.limits = limits;
    stream.write_all(b"local0").unwrap();
    let send_ptr = stream.send_ctx.as_ref().unwrap().as_ptr();
    let mut first = [0; 5];
    stream.read_exact(&mut first).unwrap();
    assert_eq!(&first, b"peer0");
    let recv_ptr = stream.recv_ctx.as_ref().unwrap().as_ptr();
    assert_ne!(send_ptr, recv_ptr);
    stream.write_all(b"local1").unwrap();
    assert_eq!((stream.send_epoch, stream.recv_epoch), (1, 0));
    let mut second = [0; 5];
    stream.read_exact(&mut second).unwrap();
    assert_eq!(&second, b"peer1");
    assert_eq!((stream.send_epoch, stream.recv_epoch), (1, 1));
    assert_eq!(stream.send_ctx.as_ref().unwrap().as_ptr(), send_ptr);
    assert_eq!(stream.recv_ctx.as_ref().unwrap().as_ptr(), recv_ptr);
    stream.close_notify().unwrap();
    assert_eq!(stream.read(&mut first).unwrap(), 0);
    let mut peer_reader = reader_for(stream.get_ref().output.clone(), key);
    peer_reader.limits = limits;
    let mut out = Vec::new();
    peer_reader.read_to_end(&mut out).unwrap();
    assert_eq!(out, b"local0local1");
}
