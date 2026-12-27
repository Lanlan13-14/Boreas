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
    let root_ed = PKey::generate_ed25519().unwrap();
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
        listen_port: port,
        state_dir: tmp.join("core-state"),
        now_us,
        validity_us: 3600 * 1_000_000,
    };
    let pc = provision_single_member(&spec, root_ed.clone(), root_pq.clone()).expect("provision core");
    let ia_pq = PKey::private_key_from_pem(pc.ia_pq_key_pem.as_bytes()).unwrap();
    let ia_x509 = X509::from_der(&pc.ia_cert_der).unwrap();

    let mut slot = issue_edge_bootstrap_slot(
        &root_ed,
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
        &root_ed,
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
        port,
        &pool_cidr,
    );
    assert!(core_text.len() <= merge::MAX_SINGLE_FILE_BYTES);
    let dyn_edge_text = render_edge_toml(
        &pc,
        &slot,
        Some(dev_keys.clone()),
        Some(&dyn_bundle),
        true,
        port,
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
    let static_edge_text = render_edge_toml(&pc, &slot, None, None, false, port);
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
    let static_core_text = render_core_toml(&pc, &slot, None, &static_entry, port, "");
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
