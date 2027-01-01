use super::*;
use crate::config::v4::schema::parse_document;

fn full() -> Table {
    format!(
        "version = 4\nendpoint = \"direct://203.0.113.10:7443\"\naddress = \"10.20.1.20/32\"\n\
         [credential]\nprivate = \"-----BEGIN PRIVATE KEY-----\\nAAAA\\n-----END PRIVATE KEY-----\\n\"\n\
         device-mldsa65-private = \"device-secret\"\n\
         [trust]\nnetwork = \"00112233445566778899aabbccddeeff\"\nroot-pin = \"pin\"\npolicy = \"policy\"\n\
         [hop]\nroots = \"AAECAwQFBgc=\"\npolicy-mldsa65 = \"00ff10\"\ncore-id = 1\naccess = \"not/base64!\"\n\
         [business]\nenabled = true\nallowed-udp-ports = [53]\nallowed-tcp-ports = []\n\
         route-grant = \"AAEC\"\nroute-grant-authorization = \"AAED\"\nroute-grant-mldsa65 = \"{}\"\n",
        "cd".repeat(3309),
    )
    .parse()
    .unwrap()
}

fn with_private(document: &Table, private: &str) -> Table {
    let mut out = document.clone();
    out["credential"]["private"] = private.into();
    out
}

#[test]
fn minimal_document_hides_material_and_expands_to_the_same_configuration() {
    let full = full();
    let text = minimize(&full).unwrap();
    for hidden in ["[hop]", "route-grant", "device-mldsa65-private", "device-secret", "PRIVATE KEY", "enabled"] {
        assert!(!text.contains(hidden), "{hidden} must not be visible");
    }
    // The operator's own choices stay readable; static differs by one line.
    assert!(text.contains("allowed-udp-ports = [53]"));
    assert!(text.contains("address = \"10.20.1.20/32\""));
    let mut dynamic = full.clone();
    dynamic.remove("address");
    let dynamic = minimize(&dynamic).unwrap();
    let extra: Vec<_> = text.lines().filter(|line| !dynamic.lines().any(|l| l == *line)).collect();
    assert_eq!(extra, ["address = \"10.20.1.20/32\""]);

    let minimal: Table = text.parse().unwrap();
    assert!(parse_document(&minimal).unwrap().hop.is_none());
    let expanded = expand(&minimal).unwrap().unwrap();
    assert_eq!(parse_document(&expanded).unwrap(), parse_document(&full).unwrap());
    // Hex and base64 are stored as bytes, not as text.
    assert!(text.len() < 3309 * 2);
    assert_eq!(expand(&full).unwrap(), None, "a full document is left alone");
    assert_eq!(minimize(&minimal), Err(BundleError::Ambiguous), "never nested");
}

#[test]
fn a_bundle_never_mixes_with_spelled_out_material() {
    let minimal: Table = minimize(&full()).unwrap().parse().unwrap();
    for addition in [
        "[hop]\ncore-id = 2\n",
        "[business]\nroute-grant = \"AAEC\"\n",
    ] {
        let extra: Table = addition.parse().unwrap();
        let mut mixed = minimal.clone();
        for (section, value) in extra {
            let target = mixed.entry(section).or_insert_with(|| Value::Table(Table::new()));
            target.as_table_mut().unwrap().extend(value.as_table().unwrap().clone());
        }
        assert_eq!(expand(&mixed), Err(BundleError::Ambiguous), "{addition}");
    }
    let mut mixed = minimal.clone();
    mixed["credential"].as_table_mut().unwrap().insert("certificate".into(), "x".into());
    assert_eq!(expand(&mixed), Err(BundleError::Ambiguous));
}

#[test]
fn damaged_bundles_are_errors_and_never_panic() {
    let minimal: Table = minimize(&full()).unwrap().parse().unwrap();
    let good = minimal["credential"]["private"].as_str().unwrap().to_owned();
    let raw = unbase64(good.strip_prefix(PREFIX).unwrap()).unwrap();
    let attempt = |raw: &[u8]| {
        expand(&with_private(&minimal, &format!("{PREFIX}{}", openssl::base64::encode_block(raw))))
    };
    assert!(attempt(&raw).is_ok());
    let legacy_magic = [b"BVC1".as_slice(), &raw[4..]].concat();
    assert_eq!(attempt(&legacy_magic), Err(BundleError::Malformed));
    let old_text = format!("bvc1:{}", openssl::base64::encode_block(&legacy_magic));
    assert_eq!(expand(&with_private(&minimal, &old_text)), Err(BundleError::Malformed));
    assert!(parse_document(&with_private(&minimal, &old_text)).is_err());
    for length in 0..raw.len().min(400) {
        assert!(attempt(&raw[..length]).is_err(), "truncated at {length}");
    }
    assert!(attempt(&[&raw[..], &[0]].concat()).is_err(), "trailing byte");
    for at in 0..raw.len().min(400) {
        let mut bad = raw.clone();
        bad[at] ^= 0x55;
        let _ = attempt(&bad); // Any verdict, but no panic.
    }
    for text in ["bvc2:", "bvc2:****", "bvc2:QlZD", "bvc2:QlZDMgAA"] {
        assert_eq!(expand(&with_private(&minimal, text)), Err(BundleError::Malformed), "{text}");
    }
    let entry = |key: &str, kind: u8, value: &[u8]| {
        let mut out = vec![key.len() as u8];
        out.extend_from_slice(key.as_bytes());
        out.push(kind);
        out.extend_from_slice(&(value.len() as u32).to_be_bytes());
        out.extend_from_slice(value);
        out
    };
    let bundle = |entries: &[Vec<u8>]| {
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&(entries.len() as u16).to_be_bytes());
        out.extend(entries.concat());
        out
    };
    let ok = entry("hop.roots", TEXT, b"some text");
    assert!(attempt(&bundle(std::slice::from_ref(&ok))).is_ok());
    assert!(attempt(&bundle(&[ok.clone(), ok])).is_err(), "duplicate key");
    // Only material sections; never trust anchors, endpoints or policy knobs.
    for key in ["trust.root-pin", "endpoint", "hop", "business.enabled", "business.allowed-udp-ports", "HOP.roots"] {
        assert!(attempt(&bundle(&[entry(key, TEXT, b"some text")])).is_err(), "{key}");
    }
    assert!(attempt(&bundle(&[entry("hop.roots", 9, b"x")])).is_err(), "unknown kind");
    assert!(attempt(&bundle(&[entry("hop.roots", TEXT, b"00ff")])).is_err(), "second encoding of hex");
    assert!(attempt(&bundle(&[entry("credential.private", TEXT, b"bvc2:QlZDMg")])).is_err(), "nested");
}

#[test]
fn oversized_bundles_are_refused_both_ways() {
    let mut document = full();
    document["hop"]["roots"] = "z ".repeat(MAX_RAW / 2 + 1).into();
    assert_eq!(minimize(&document), Err(BundleError::TooLarge));
    let huge = format!("{PREFIX}{}", "A".repeat(MAX_TEXT));
    assert_eq!(decode(&huge), Err(BundleError::TooLarge));
}
