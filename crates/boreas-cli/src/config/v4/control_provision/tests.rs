use super::*;
use crate::config::v4::{
    load, material, material::ProvisionedMaterial, merge, revocation_runtime, source,
};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

fn now_utc_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_micros() as u64
}

#[test]
fn offline_provisioned_dynamic_core_material_provisions_and_opens_core() {
    if PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[3; 32]).is_err() {
        return;
    }
    let now_us = now_utc_us();
    let root_pq = gen_mldsa65();

    let tmp = std::env::temp_dir().join(format!(
        "boreas-offline-dyn-core-{}-{}",
        std::process::id(),
        now_us
    ));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let core_id = 4u8;
    let core_gen = 3u64;
    let port = 19461u16;
    let static_ip = [10, 20, 3, 7];
    let spec = SingleCoreSpec {
        net_id: [0x41; 16],
        overlay_base: [10, 20, 0, 0],
        core_id,
        core_generation: core_gen,
        advertise: Entrance::loopback(port).advertise,
        state_dir: tmp.join("core-state"),
        now_us,
        validity_us: 3600 * 1_000_000,
    };
    let pc = provision_single_member(&spec, root_pq.clone()).expect("provision core");
    let ia_pq = PKey::private_key_from_pem(pc.ia_pq_key_pem.as_bytes()).unwrap();
    let ia_x509 = X509::from_der(&pc.ia_cert_der).unwrap();

    let mut slot = issue_edge_bootstrap_slot(
        &root_pq,
        &ia_pq,
        &ia_x509,
        &pc.root_pin,
        &pc.policy,
        spec.net_id,
        core_id,
        core_gen,
        &pc.core_spki_der,
        0x0307,
        1,
        static_ip,
        now_us - 120_000_000,
        now_us + 3600 * 1_000_000,
    );

    let lease_policy = DynamicLeasePolicy {
        ack_timeout_seconds: 5,
        lease_ttl_seconds: 300,
        hold_floor_seconds: 10,
        hold_ceiling_seconds: 30,
        release_hold_seconds: 10,
    };
    let dyn_bundle = DynamicBundleSet::generate_with_lease_policy(
        &root_pq,
        &pc.root_pin,
        &pc.policy,
        core_id,
        core_gen,
        [10, 20, 50, 10],
        [10, 20, 50, 40],
        now_us - 120_000_000,
        now_us + 3600 * 1_000_000,
        now_us,
        lease_policy,
    )
    .expect("generate dynamic bundle");
    assert_eq!(dyn_bundle.pool.addresses().len(), 31);

    let dev_keys = dynamic_edge_device_identity(&pc, &slot, now_us - 60_000_000, now_us + 3600 * 1_000_000);
    slot.device_identity = Some(dev_keys.clone());

    let static_entry = format!("{}/32=edge1", ipv4(static_ip));
    let pool_cidr = dyn_bundle.pool_cidr();
    assert_eq!(pool_cidr, "10.20.50.0/26");

    let core_text = render_core_toml(
        &pc,
        &slot,
        Some((&dyn_bundle, lease_policy, &dev_keys.0)),
        &static_entry,
        &Entrance::loopback(port),
        &pool_cidr,
    );
    assert!(core_text.len() <= merge::MAX_SINGLE_FILE_BYTES);
    let dyn_edge_text = render_edge_toml(
        &pc,
        &slot,
        Some(dev_keys.clone()),
        Some(&dyn_bundle),
        true,
        &Entrance::loopback(port),
    );

    // (a) Both parse through `load::validate(Shape::SingleFile, ...)` and `merge` + `schema::parse_document`.
    let core_cfg = load::validate(
        source::Shape::SingleFile,
        &[merge::Part::new(0, "<single>", &core_text)],
    )
    .expect("dynamic core load::validate");
    let edge_cfg = load::validate(
        source::Shape::SingleFile,
        &[merge::Part::new(0, "<single>", &dyn_edge_text)],
    )
    .expect("dynamic edge load::validate");
    let core_table = merge::merge(&[merge::Part::new(0, "<single>", &core_text)]).expect("core merge");
    let core_cfg2 = crate::config::v4::schema::parse_document(&core_table).expect("core schema parse");
    assert_eq!(core_cfg, core_cfg2);

    // (b) Core material provisions with dynamic context and opens Core from the pre-pinned manifest checkpoint.
    let core_mat = material::Material::from_config(&core_cfg)
        .expect("Core Material::from_config")
        .provision(now_us)
        .expect("Core Material::provision");
    let ProvisionedMaterial::Core(ref core_prov) = core_mat else {
        panic!("expected ProvisionedMaterial::Core");
    };
    assert!(core_prov.dynamic_context().is_some());
    core_prov.core_acceptor().expect("core_acceptor construction");

    let manifest_cp = LocalCheckpoint::open(
        &spec.state_dir.join("manifest.checkpoint"),
        unsafe { libc::geteuid() },
    )
    .expect("open pre-pinned manifest.checkpoint");
    let startup = revocation_runtime::open_core(
        &core_cfg,
        &spec.state_dir,
        unsafe { libc::geteuid() },
        manifest_cp,
        move |_stmt, _impact, _ts| Ok(boreas_pki::v4_revocation_log::FenceState::Fenced),
        now_us,
    )
    .expect("open_core cold start with pre-pinned checkpoint");
    let ok = startup
        .synchronized(now_us + 1_000_000, Instant::now())
        .expect("synchronized call");
    assert!(ok, "dynamic single-member Core must report synchronized=true");
    drop(startup);

    // Restarting on the same state must work: the persisted status snapshot is
    // then a duplicate, which used to leave the Core unable to start again.
    let manifest_cp = LocalCheckpoint::open(
        &spec.state_dir.join("manifest.checkpoint"),
        unsafe { libc::geteuid() },
    )
    .expect("reopen manifest.checkpoint");
    let restarted = revocation_runtime::open_core(
        &core_cfg,
        &spec.state_dir,
        unsafe { libc::geteuid() },
        manifest_cp,
        move |_stmt, _impact, _ts| Ok(boreas_pki::v4_revocation_log::FenceState::Fenced),
        now_us + 2_000_000,
    )
    .expect("open_core restart on existing state");
    assert!(
        restarted
            .synchronized(now_us + 3_000_000, Instant::now())
            .expect("synchronized call after restart"),
        "a restarted Core must become synchronized again"
    );
    drop(restarted);

    // (c) Dynamic Edge material provisions with dynamic context and builds NamedEdgeClient.
    let edge_mat = material::Material::from_config(&edge_cfg)
        .expect("dynamic Edge Material::from_config")
        .provision(now_us)
        .expect("dynamic Edge Material::provision");
    let ProvisionedMaterial::Edge(ref edge_prov) = edge_mat else {
        panic!("expected ProvisionedMaterial::Edge");
    };
    assert!(edge_prov.dynamic_context().is_some());
    assert!(edge_prov.static_assignment().is_none());
    edge_prov.edge_client().expect("dynamic edge_client construction");

    // Static Edge on the same Core/slot also provisions and builds a NamedEdgeClient.
    let static_edge_text = render_edge_toml(&pc, &slot, None, None, false, &Entrance::loopback(port));
    let static_edge_cfg = load::validate(
        source::Shape::SingleFile,
        &[merge::Part::new(0, "<single>", &static_edge_text)],
    )
    .expect("static edge load::validate");
    let static_edge_mat = material::Material::from_config(&static_edge_cfg)
        .expect("static Edge Material::from_config")
        .provision(now_us)
        .expect("static Edge Material::provision");
    let ProvisionedMaterial::Edge(ref static_edge_prov) = static_edge_mat else {
        panic!("expected static ProvisionedMaterial::Edge");
    };
    assert!(static_edge_prov.dynamic_context().is_none());
    assert!(static_edge_prov.static_assignment().is_some());
    static_edge_prov.edge_client().expect("static edge_client construction");

    // Purely static Core (`dynamic = None`) still renders a valid static Core TOML.
    let static_core_text = render_core_toml(&pc, &slot, None, &static_entry, &Entrance::loopback(port), "");
    let static_core_cfg = load::validate(
        source::Shape::SingleFile,
        &[merge::Part::new(0, "<single>", &static_core_text)],
    )
    .expect("static core load::validate");
    let static_core_mat = material::Material::from_config(&static_core_cfg)
        .expect("static Core Material::from_config")
        .provision(now_us)
        .expect("static Core Material::provision");
    let ProvisionedMaterial::Core(ref static_core_prov) = static_core_mat else {
        panic!("expected static ProvisionedMaterial::Core");
    };
    assert!(static_core_prov.dynamic_context().is_none());
    static_core_prov.core_acceptor().expect("static core_acceptor");

    let _ = fs::remove_dir_all(&tmp);
}



/// Split a rendered document at table-header boundaries into <=64KiB
/// directory shards. TOML semantics need splits ONLY at `[...]`/`[[...]]`
/// headers: each chunk is valid TOML on its own (a `[core.control]` chunk
/// repeats its header; arrays-of-tables append). Kept for boundary tests.
/// The 3-Core joint path itself now loads as ONE single file (see the
/// joint test): compact `base64:` ML-DSA-65 signatures keep the whole
/// document inside the 256KiB budget, so no sharding is needed - and
/// sharding never raised the total cap anyway.
fn load_joint_core_cfg(core_text: &str) -> Result<crate::config::v4::model::Config, String> {
    let mut chunks: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut cur_header = String::new();
    for line in core_text.lines() {
        if cur.len() + line.len() > 60 * 1024 && cur.len() > 1024 {
            chunks.push(std::mem::take(&mut cur));
            if !cur_header.is_empty() { cur.push_str(&cur_header); cur.push('\n'); }
        }
        let is_header = line.starts_with("[[") || (line.starts_with('[') && line.ends_with(']'));
        if is_header && cur.len() > 4096 {
            chunks.push(std::mem::take(&mut cur));
            cur_header = line.to_owned();
            cur.push_str(line); cur.push('\n');
        } else {
            if is_header { cur_header = line.to_owned(); }
            cur.push_str(line); cur.push('\n');
        }
        if cur.len() > 40 * 1024 {
            chunks.push(std::mem::take(&mut cur));
            // Re-open current section so the continuation shard is valid.
            if !cur_header.is_empty() { cur.push_str(&cur_header); cur.push('\n'); }
        }
    }
    if !cur.trim().is_empty() { chunks.push(cur); }
    for c in &chunks { assert!(c.len() <= 64 * 1024, "shard {} too big", c.len()); }
    let owned: Vec<String> = chunks;
    const NAMES: [&str; 32] = ["s00.toml","s01.toml","s02.toml","s03.toml","s04.toml","s05.toml","s06.toml","s07.toml","s08.toml","s09.toml","s10.toml","s11.toml","s12.toml","s13.toml","s14.toml","s15.toml","s16.toml","s17.toml","s18.toml","s19.toml","s20.toml","s21.toml","s22.toml","s23.toml","s24.toml","s25.toml","s26.toml","s27.toml","s28.toml","s29.toml","s30.toml","s31.toml"];
    let mut parts: Vec<merge::Part<'_>> = Vec::new();
    for (i, c) in owned.iter().enumerate() {
        parts.push(merge::Part::new(i as u8, NAMES[i], c.as_str()));
    }
    load::validate(source::Shape::Directory, &parts).map_err(|e| format!("{e:?}"))
}

#[test]
fn three_core_joint_provision_prepares_all_cores_with_relay() {
    PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[3; 32]).expect("ML-DSA-65 keygen must work on this backend");
    let now_us = now_utc_us();
    // Real source loading requires a trusted ancestor chain.
    let tmp = std::path::PathBuf::from(std::env::var_os("HOME").expect("HOME for config source fixture"))
        .join(format!(".boreas-3core-joint-{}-{}", std::process::id(), now_us));
    fs::create_dir(&tmp).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let u32ip = |a: u8, b: u8, c: u8, d: u8| u32::from_be_bytes([a, b, c, d]);
    let root_pq = gen_mldsa65();
    let spec = MultiCoreSpec {
        net_id: [0x33; 16],
        overlay_base: [10, 20, 0, 0],
        cores: vec![(1, 1, 19501), (2, 1, 19502), (3, 1, 19503)],
        now_us,
        validity_us: 3600 * 1_000_000,
        ranges: vec![
            (1u8, 1u64, u32ip(10, 20, 1, 128), u32ip(10, 20, 1, 254)),
            (2u8, 1u64, u32ip(10, 20, 2, 128), u32ip(10, 20, 2, 254)),
            (3u8, 1u64, u32ip(10, 20, 3, 128), u32ip(10, 20, 3, 254)),
        ],
        relay_pairs: vec![(1, 3), (3, 1)],
        state_dirs: vec![tmp.join("s1"), tmp.join("s2"), tmp.join("s3")],
        core_hosts: vec![std::net::Ipv4Addr::new(10, 210, 0, 1), std::net::Ipv4Addr::new(10, 210, 0, 2), std::net::Ipv4Addr::new(10, 210, 0, 3)],
        root_keys: Some(root_pq.clone()),
        // Host octet; full device_id derived per home core.
        edge_slots: vec![(7u8, 1, [10, 20, 1, 7])],
    };
    let provisioned = provision_multi_core(&spec).expect("provision 3 cores");
    assert_eq!(provisioned.len(), 3);
    assert_eq!(provisioned[0].joint_manifest_raw, provisioned[2].joint_manifest_raw);
    assert_eq!(provisioned[0].joint_membership_raw, provisioned[1].joint_membership_raw);
    assert_eq!(provisioned[0].relay_entries.len(), 1);
    assert!(provisioned[1].relay_entries.is_empty());
    assert_eq!(provisioned[2].relay_entries.len(), 1);
    for member in &provisioned {
        assert_eq!(member.slots.len(), 1);
        assert!(member.control.control_toml.contains("relay-grants") || member.relay_entries.is_empty());
    }
    // Full production gates per Core: rendered Core doc -> Material::provision
    // -> start_reconciliation (prepare_material) with peer_count=2 and relay set.
    for (index, member) in provisioned.iter().enumerate() {
        let pc = &member.control;
        let (core_id, generation, port) = spec.cores[index];
        let slot = &member.slots[0];
        let mut slot = slot.clone();
        // dynamic device identity for the slot's named Edge (per-core IA).
        let dev_keys = dynamic_edge_device_identity(pc, &slot, now_us - 60_000_000, now_us + 3600 * 1_000_000);
        slot.device_identity = Some(dev_keys.clone());
        let lease_policy = member.bundle.lease_policy;
        let static_entry = format!("{}/32=edge1", ipv4(slot.static_ipv4));
        let pool_cidr = member.bundle.pool_cidr();
        let core_text = render_core_toml(pc, &slot, Some((&member.bundle, lease_policy, &dev_keys.0)), &static_entry, &Entrance::loopback(port), &pool_cidr);
        eprintln!("MEASURE core={core_id} total_bytes={} control_bytes={}", core_text.len(), pc.control_toml.len());
        // Compact `base64:` ML-DSA-65 signature spelling keeps the whole
        // 3-Core joint document inside the existing 256KiB single-file
        // budget - no budget was widened and no evidence dropped. Prove
        // it through the REAL on-disk `source::read` + `load` entry
        // (single file `core.toml`, 0600), not a bypass parse.
        assert!(
            core_text.len() <= source::MAX_DOCUMENT_BYTES,
            "core {core_id} rendered {}B exceeds MAX_DOCUMENT_BYTES {}B",
            core_text.len(),
            source::MAX_DOCUMENT_BYTES
        );
        // NOTE: the `[core.control]` block alone (124968B measured) still
        // exceeds the 64KiB per-shard cap, which is exactly why the
        // document is authored as ONE single file `core.toml`: the
        // 256KiB total cap is the binding budget and it is met.
        let core_path = tmp.join(format!("core{core_id}.toml"));
        fs::write(&core_path, &core_text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&core_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let loaded = load::load(&core_path)
            .unwrap_or_else(|e| panic!("core {core_id} real source::load: {e:?}"));
        assert_eq!(loaded.shape, source::Shape::SingleFile);
        assert_eq!(loaded.shards, 1);
        let core_cfg = loaded.config;
        let core_mat = material::Material::from_config(&core_cfg).expect("Material::from_config").provision(now_us).unwrap_or_else(|e| panic!("core {core_id} provision: {e:?}"));
        let ProvisionedMaterial::Core(core_prov) = &core_mat else { panic!("expected Core material") };
        assert!(core_prov.dynamic_context().is_some(), "core {core_id} dynamic ctx");
        let prepared = revocation_runtime::start_reconciliation(&core_cfg, now_us).unwrap_or_else(|e| panic!("core {core_id} prepare: {e:?}"));
        assert_eq!(prepared.remote_peer_count(), 2, "core {core_id} peer count");
        assert_eq!(prepared.membership().body().members.len(), 3);
        // Relay expectations: C1<->C3 authorized, C2 none.
        let relay_peers: Vec<u8> = prepared.relay_grants().iter().map(|g| g.body().peer_core).collect();
        match core_id {
            1 => assert_eq!(relay_peers, vec![3]),
            2 => assert!(relay_peers.is_empty()),
            3 => assert_eq!(relay_peers, vec![1]),
            _ => unreachable!(),
        }
        let _ = generation;
        // Regression for the real-netns startup failure: prepare alone is
        // not enough — `open_core` arms status and `bind_reconciliation_ingress`
        // rebuilds every remote `CorePeer` through the armed trust. That
        // path failed when (a) remote identities were never authorized in
        // the peer trust and (b) each Core had its own IdentityAuthority
        // under one shared `issuer_key_id`, so peer signatures did not
        // verify. Exercise the armed path at provision time and +3s.
        let mut armed = revocation_runtime::start_reconciliation(&core_cfg, now_us)
            .unwrap_or_else(|e| panic!("core {core_id} re-prepare for arm: {e:?}"));
        let state_dir = &spec.state_dirs[index];
        revocation_runtime::arm_local_status(
            &mut armed,
            state_dir,
            unsafe { libc::geteuid() },
            now_us,
            Instant::now(),
        )
        .unwrap_or_else(|e| panic!("core {core_id} arm_local_status: {e:?}"));
        let status = armed.status().unwrap();
        for probe in [now_us, now_us + 3_000_000] {
            let remotes = revocation_runtime::remote_core_peers(&armed, &status, probe, Instant::now())
                .unwrap_or_else(|e| panic!("core {core_id} remote_core_peers@{probe}: {e:?}"));
            assert_eq!(remotes.len(), 2, "core {core_id} remote peers@{probe}");
            let local = revocation_runtime::local_core_peer(&armed, &status, probe, Instant::now())
                .unwrap_or_else(|e| panic!("core {core_id} local_core_peer@{probe}: {e:?}"));
            assert_eq!(local.core_id(), core_id, "core {core_id} local id@{probe}");
        }
    }
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn an_advertised_address_is_signed_and_handed_to_edges() {
    use crate::config::v4::model::Body;
    use crate::config::v4::revocation_runtime::{directory_locator, start_reconciliation};

    let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("/root"), PathBuf::from);
    let root = home.join(format!("boreas-test-advertise-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let key = gen_mldsa65();
    let far = u64::from(u32::MAX) * 1_000_000;
    let chain = X509::from_der(&build_self_signed_ca(&key, "cdn.test", far).unwrap()).unwrap();
    let pem = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap();
    let chain = pem(chain.to_pem().unwrap());
    let tls = Some((chain.clone(), pem(key.private_key_to_pem_pkcs8().unwrap())));
    let other = Some((chain, pem(gen_mldsa65().private_key_to_pem_pkcs8().unwrap())));

    let wss: V4Endpoint = "wss://cdn.test/tunnel".parse().unwrap();
    let direct: V4Endpoint = "direct://192.0.2.7:7443".parse().unwrap();
    assert!(Entrance::public(&wss, None, None).is_err());
    assert!(Entrance::public(&wss, None, other).is_err());
    assert!(Entrance::public(&direct, None, tls.clone()).is_err());

    let cases = [
        (&wss, None, tls.clone(), "0.0.0.0:443"),
        (&wss, Some(8443), tls, "0.0.0.0:8443"),
        (&direct, None, None, "0.0.0.0:7443"),
        (&"direct://[2001:db8::1]:7443".parse().unwrap(), None, None, "[::]:7443"),
    ];
    for (index, (endpoint, port, tls, bind)) in cases.into_iter().enumerate() {
        let (out, state) = (root.join(format!("out-{index}")), root.join(format!("state-{index}")));
        ensure_0700_chain(&root).unwrap();
        let entrance = Entrance::public(endpoint, port, tls).unwrap();
        let options = ProvisionOptions { entrance, ..Default::default() };
        let (core, edge) = provision_to_dir_opts(&out, &state, &options).unwrap();

        let config = load::load(&core).unwrap().config;
        let prepared = start_reconciliation(&config, now_utc_us()).unwrap();
        let signed = directory_locator(prepared.local_endpoints().unwrap()).unwrap();
        assert_eq!(&signed, endpoint);
        let Body::Core(body) = &config.body else { panic!("not a Core") };
        assert_eq!(body.listeners[0].advertise.as_str(), endpoint.to_string());
        assert_eq!(body.listeners[0].bind.socket().to_string(), bind);
        let Body::Edge(body) = load::load(&edge).unwrap().config.body else { panic!("not an Edge") };
        assert_eq!(body.endpoint.as_str(), endpoint.to_string());
    }
    let _ = fs::remove_dir_all(&root);
}
