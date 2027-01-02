// Three real Core processes in independent net+mount namespaces forwarding
// dynamic-lease Edge UDP over kernel TUNs through the production
// Core<->Core encrypted BUSINESS relay leg (`three_core_business_relay_over_kernel_tun`).
//
// Topology (every interface lives inside the outer test namespace; the host
// sees none of this and its default state is never touched):
//
// ```text
//   E1 ns --10.210.1.2/24-- 10.210.1.1-- C1 ns
//                                        \ 10.210.0.1
//   C2 ns ---------------- 10.210.0.2 -- br0 (single bridge, outer ns)
//                                        / 10.210.0.3
//   C3 ns --10.210.3.1/24-- 10.210.3.2/24-- E3 ns
// ```
//
// The Cores' signed `Endpoints` locators point at the bridge addresses via
// `MultiCoreSpec::core_hosts` (Task C signs them; peer dialing uses only
// those signed locators). One veth per Core on one bridge keeps ARP/route
// selection unambiguous.
//
// All three Cores are provisioned by ONE `control_provision::provision_multi_core`
// fixture (single root, shared policy/joint membership/joint directory); only
// C1<->C3 carry root-signed relay grants. C2 joins the control ring with real
// processes but holds no grant, so traffic for its range and traffic it might
// relay toward C3 must get no reply. Edges attach dynamically (real ATTACH,
// lease IP from their home Core's range) and UDP echo payloads are checked
// byte-exact in both directions. Killing C3 must stop E1->E3 replies.
//
// Gated by `BOREAS_FULL_NETNS_TEST=1` (shared `netns_test_body`): without it
// the test returns immediately and has NOT exercised anything. The harness
// re-executes this binary inside an outer unshare and runs Core/Edge roles
// in child processes via `nsenter` (same pattern as `NetLab` in
// `dynamic_live_owner_tests.rs`, whose helpers are reused through
// `super::dynamic_live`), under a 180 s test-side deadline, with
// `ChildGuard` cleanup of every namespace keeper and process on drop.
//
// Dependencies (merged by the integrator, see /var/minis/workspace/xcore-e2e-interface.md):
// Task A `boreas_pki::v4_core_relay`, Task C `provision_multi_core` fixture,
// Task B production Core<->Core relay wiring in the Core multiplexer.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::fs::OpenOptions;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use super::dynamic_live::{netns_test_body, ns_exec_out, ChildGuard, Shortfalls};

const TEST: &str =
    "config::v4::run::native::tests::core_relay_netns::three_core_business_relay_over_kernel_tun";
const TEST_SECS: u64 = 180;
const ECHO_PORT: u16 = 51820;

fn u32ip(a: u8, b: u8, c: u8, d: u8) -> u32 {
    u32::from_be_bytes([a, b, c, d])
}

fn private_dir(base: &Path, name: &str) -> PathBuf {
    let dir = base.join(name);
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn free_port() -> u16 {
    std::net::TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Redirect a child's stdout+stderr to a fresh private (0600) log file
/// under `base/logs`, keeping the FULL output for debugging instead of
/// discarding it via `Stdio::null()`. Returns the log path; the file
/// lives inside the 0700 test base, so no config/PEM content is ever
/// printed to the test log -- failures surface only the log PATH plus
/// exit status / route diagnostics (see `collect_logs`).
fn open_child_log(base: &Path, name: &str) -> PathBuf {
    let dir = base.join("logs");
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.join(format!("{name}.log"));
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    path
}

fn child_log_stdio(base: &Path, name: &str) -> (Stdio, Stdio) {
    let path = open_child_log(base, name);
    let out = OpenOptions::new().write(true).open(&path).unwrap();
    let err = out.try_clone().unwrap();
    (Stdio::from(out), Stdio::from(err))
}

/// Split at scalar/opaque-array leaf boundaries, exactly matching merge.rs.
/// Tables may recur across shards, but a leaf is emitted exactly once.
/// Production source/merge budgets and credential verification are unchanged.
fn write_core_shards(dir: &Path, core_text: &str) {
    fn leaves(table: toml::Table, prefix: Vec<String>, out: &mut Vec<(Vec<String>, toml::Value)>) {
        for (key, value) in table {
            let mut path = prefix.clone();
            path.push(key);
            match value {
                toml::Value::Table(t) if !t.is_empty() => leaves(t, path, out),
                leaf => out.push((path, leaf)),
            }
        }
    }
    fn insert(table: &mut toml::Table, path: &[String], value: toml::Value) {
        if path.len() == 1 {
            assert!(table.insert(path[0].clone(), value).is_none());
        } else {
            let child = table.entry(path[0].clone())
                .or_insert_with(|| toml::Value::Table(toml::Table::new()));
            insert(child.as_table_mut().expect("table path"), &path[1..], value);
        }
    }
    let mut entries = Vec::new();
    leaves(core_text.parse::<toml::Table>().unwrap(), Vec::new(), &mut entries);
    let mut chunks = Vec::new();
    let mut current = toml::Table::new();
    for (path, value) in entries {
        let mut next = current.clone();
        insert(&mut next, &path, value.clone());
        if toml::to_string(&next).unwrap().len() > crate::config::v4::source::MAX_MEMBER_BYTES && !current.is_empty() {
            chunks.push(toml::to_string(&current).unwrap());
            current = toml::Table::new();
            insert(&mut current, &path, value);
        } else {
            current = next;
        }
        assert!(toml::to_string(&current).unwrap().len() <= crate::config::v4::source::MAX_MEMBER_BYTES,
            "one opaque configuration leaf exceeds source member budget");
    }
    if !current.is_empty() { chunks.push(toml::to_string(&current).unwrap()); }
    assert!(chunks.len() <= 32);
    assert!(chunks.iter().map(String::len).sum::<usize>() <= crate::config::v4::source::MAX_DOCUMENT_BYTES,
        "rendered directory exceeds production total byte budget");
    fs::create_dir_all(dir).unwrap();
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    for (i, chunk) in chunks.iter().enumerate() {
        let path = dir.join(format!("shard{i:02}.toml"));
        fs::write(&path, chunk).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn rewrite(text: &str, listen_addr: &str, advertise: &str, endpoint: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        if line.starts_with("address = \"") && !listen_addr.is_empty() {
            out.push_str(&format!("address = \"{listen_addr}\""));
        } else if line.starts_with("advertise = \"") && !advertise.is_empty() {
            out.push_str(&format!("advertise = \"{advertise}\""));
        } else if line.starts_with("endpoint = ") && !endpoint.is_empty() {
            out.push_str(&format!("endpoint = \"{endpoint}\""));
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    out
}

/// Best-effort redacted diagnostics: addresses, routes and process status
/// only. Config documents (private keys/secrets) are never dumped.
fn collect_logs(lab_pids: &[u32]) -> String {
    let mut log = String::new();
    for (pid, name) in lab_pids.iter().zip(["C1", "C2", "C3", "E1", "E3"].iter()) {
        log.push_str(&format!(
            "\n--- {name} ns {pid} ---\n{}\n{}",
            ns_exec_out(*pid, "ip -4 -o address show scope global"),
            ns_exec_out(*pid, "ip -4 route show table all")
        ));
    }
    log
}

#[test]
fn three_core_business_relay_over_kernel_tun() {
    use crate::config::v4::control_provision::{
        provision_multi_core, render_core_toml,
        render_edge_toml, Entrance, MultiCoreSpec,
    };
    use openssl::pkey::{KeyType, PKey};

    if !netns_test_body(TEST) {
        return;
    }
    let deadline = Instant::now() + Duration::from_secs(TEST_SECS);
    let mut bad = Shortfalls::default();

    // ML-DSA-65 is mandatory for every signature in this fixture.
    if PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[3; 32]).is_err() {
        panic!("ML-DSA-65 unavailable; cannot run three-Core fixture");
    }

    // Private test base (0700, removed on success at the end). Created
    // before any spawn so every child can redirect stdout/stderr to a
    // 0600 log file under `base/logs` instead of Stdio::null().
    let base = super::dynamic_live::safe_test_base_dir("nn-xcore3");
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();

    // ---- namespace keepers: C1, C2, C3, E1, E3 (net+mount, own sysfs) ----
    let children = ChildGuard(std::sync::Mutex::new(Vec::new()));
    let mut keeper_seq = 0u32;
    let mut keeper = |children: &ChildGuard| {
        keeper_seq += 1;
        let (out, err) = child_log_stdio(&base, &format!("keeper{keeper_seq}"));
        children.keep(
            Command::new("unshare")
                .args([
                    "--net",
                    "--mount",
                    "--fork",
                    "sh",
                    "-c",
                    "mount --make-rprivate / && mount -t sysfs sysfs /sys && exec sleep 300",
                ])
                .stdout(out)
                .stderr(err)
                .spawn()
                .unwrap(),
        )
    };
    let c1_ns = keeper(&children);
    let c2_ns = keeper(&children);
    let c3_ns = keeper(&children);
    let e1_ns = keeper(&children);
    let e3_ns = keeper(&children);
    let all_ns = [c1_ns, c2_ns, c3_ns, e1_ns, e3_ns];
    thread::sleep(Duration::from_millis(300));

    let ns_ok = |pid: u32, cmd: &str| {
        let out = Command::new("nsenter")
            .args(["--target", &pid.to_string(), "--net", "--mount", "--", "sh", "-c", cmd])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "nsenter({pid}) failed: {cmd}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    for pid in all_ns {
        ns_ok(pid, "ip link set lo up");
    }
    // Control ring: ONE bridge in the outer namespace with a single veth
    // per Core (10.210.0.1/2/3), so ARP/route selection is unambiguous —
    // no multiple same-subnet interfaces competing inside one namespace.
    let veth = |a: &str, b: &str, pa: u32, pb: u32, ca: &str, cb: &str| {
        let out = Command::new("sh")
            .arg("-c")
            .arg(format!(
                "ip link add {a} type veth peer name {b} && ip link set {a} netns {pa} && ip link set {b} netns {pb}"
            ))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "veth {a}<->{b}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        ns_ok(pa, &format!("ip addr add {ca} dev {a} && ip link set {a} up"));
        ns_ok(pb, &format!("ip addr add {cb} dev {b} && ip link set {b} up"));
    };
    ns_ok(c1_ns, "ip link add br0 type bridge && ip link set br0 up");
    for (core_iface, ns, ip) in [
        ("c1br", c1_ns, "10.210.0.1/24"),
        ("c2br", c2_ns, "10.210.0.2/24"),
        ("c3br", c3_ns, "10.210.0.3/24"),
    ] {
        let peer = format!("{core_iface}p");
        let out = Command::new("sh")
            .arg("-c")
            .arg(format!(
                "ip link add {core_iface} type veth peer name {peer} && ip link set {core_iface} netns {ns} && ip link set {peer} netns {c1_ns}"
            ))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "bridge veth {core_iface}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        ns_ok(c1_ns, &format!("ip link set {peer} master br0 && ip link set {peer} up"));
        ns_ok(ns, &format!("ip addr add {ip} dev {core_iface} && ip link set {core_iface} up"));
    }
    veth("c1e1", "e1c1", c1_ns, e1_ns, "10.210.1.1/24", "10.210.1.2/24"); // C1<->E1 edge leg
    veth("c3e3", "e3c3", c3_ns, e3_ns, "10.210.3.1/24", "10.210.3.2/24"); // C3<->E3 edge leg

    ns_ok(e1_ns, "ip route add 10.210.0.0/24 via 10.210.1.1");
    ns_ok(e3_ns, "ip route add 10.210.0.0/24 via 10.210.3.1");

    // ---- ONE shared-root fixture for all three Cores ----
    let cfg_dir = private_dir(&base, "cfg");

    // State dirs MUST be exactly the paths the runtime derives from
    // BOREAS_TEST_STATE_BASE (<base>/v4/<nethex>/core/default), because
    // provision_multi_core pre-creates manifest/relay checkpoints there
    // and the running Core refuses to start over missing checkpoints.
    let net_id: [u8; 16] = [0x77; 16];
    let net_hex: String = net_id.iter().map(|b| format!("{b:02x}")).collect();
    let run_bases: Vec<PathBuf> = ["run-c1", "run-c2", "run-c3"]
        .iter()
        .map(|n| private_dir(&base, n))
        .collect();
    let state_dirs: Vec<PathBuf> = run_bases
        .iter()
        .map(|b| b.join("v4").join(&net_hex).join("core").join("default"))
        .collect();
    for dir in &state_dirs {
        fs::create_dir_all(dir).unwrap();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    let ports = [free_port(), free_port(), free_port()];
    let now_us = super::super::trusted_now_us().unwrap_or_default();
    let spec = MultiCoreSpec {
        net_id,
        overlay_base: [10, 20, 0, 0],
        cores: vec![(1, 1, ports[0]), (2, 1, ports[1]), (3, 1, ports[2])],
        now_us,
        validity_us: 3600 * 1_000_000,
        ranges: vec![
            (1u8, 1u64, u32ip(10, 20, 1, 128), u32ip(10, 20, 1, 254)),
            (2u8, 1u64, u32ip(10, 20, 2, 128), u32ip(10, 20, 2, 254)),
            (3u8, 1u64, u32ip(10, 20, 3, 128), u32ip(10, 20, 3, 254)),
        ],
        relay_pairs: vec![(1, 3), (3, 1)],
        state_dirs: state_dirs.clone(),
        root_keys: Some(crate::config::v4::control_provision::gen_mldsa65()),
        // Host octet 7; full device_id is derived per home Core by Task C.
        edge_slots: vec![(7u8, 1, [10, 20, 1, 7])],
        // Signed Endpoints hosts (Task C re-signs each Core's Endpoints
        // with direct://<host>:<port>): the only authorized peer-dial
        // source. Real bridge underlay addresses, signed at provisioning
        // time — unsigned advertise text is never trusted instead.
        core_hosts: vec![
            std::net::Ipv4Addr::new(10, 210, 0, 1),
            std::net::Ipv4Addr::new(10, 210, 0, 2),
            std::net::Ipv4Addr::new(10, 210, 0, 3),
        ],
    };
    let provisioned = provision_multi_core(&spec).expect("provision_multi_core (Task C fixture)");

    // Per-slot dynamic Edge identity: generated EXACTLY ONCE per slot and
    // shared by that slot's home Core config and Edge config. Generating
    // separately for Core and Edge (the old fixture bug) produced two
    // different keypairs for the same device_id+generation, so the Core
    // verified the SignedAck against the first public key while the Edge
    // signed with the second. The tuple is (envelope, pq_pem) in the
    // ML-DSA-only layout.
    let mut slot_identities: Vec<(Vec<u8>, String)> = Vec::new();
    for member in provisioned.iter() {
        let pc = &member.control;
        let slot = &member.slots[0];
        slot_identities.push(
            crate::config::v4::control_provision::dynamic_edge_device_identity(
                pc,
                slot,
                now_us.saturating_sub(60_000_000),
                now_us + 3600 * 1_000_000,
            ),
        );
    }

    // Per-Core documents: joint_control_toml already embeds this Core's
    // relay entries (C1/C3 yes, C2 none) — do NOT append them again.
    let listen = ["10.210.0.1", "10.210.0.2", "10.210.0.3"];
    let mut core_cfgs: Vec<PathBuf> = Vec::new();
    for (index, member) in provisioned.iter().enumerate() {
        let pc = &member.control;
        let mut slot = member.slots[0].clone();
        let dev = slot_identities[index].clone();
        slot.device_identity = Some(dev.clone());
        let static_entry = format!("{}/32=edge1", {
            let ip = member.slots[0].static_ipv4;
            format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
        });
        let pool_cidr = member.bundle.pool_cidr();
        let text = render_core_toml(
            pc,
            &slot,
            Some((&member.bundle, member.bundle.lease_policy, &dev.0)),
            &static_entry,
            &Entrance::loopback(ports[index]),
            &pool_cidr,
        );
        // listen binds the bridge address; advertise MUST equal the signed
        // locator (direct://<core_hosts[i]>:<port>) so the document never
        // claims an address the signed Endpoints do not authorize.
        let text = rewrite(
            &text,
            &format!("{}:{}", listen[index], ports[index]),
            &format!("direct://{}:{}", listen[index], ports[index]),
            "",
        );
        // Exercise the directory-shard form: write directory shards and prove the REAL load entry
        // (load::load over the directory) accepts them before spawning.
        let dir = cfg_dir.join(format!("core{}", index + 1));
        write_core_shards(&dir, &text);
        crate::config::v4::load::load(&dir)
            .unwrap_or_else(|e| panic!("core{} directory load failed: {e:?}", index + 1));
        core_cfgs.push(dir);
    }
    assert!(
        provisioned[1].relay_entries.is_empty(),
        "C2 must hold no relay grant in this fixture"
    );

    // Edge documents on C1 (E1) and C3 (E3): reuse the per-slot identity
    // generated once above (same envelope + same private keys the home
    // Core verifies against). Never regenerate per config.
    let edge_for = |core_index: usize, ns_ip: &str, name: &str| -> PathBuf {
        let member = &provisioned[core_index];
        let pc = &member.control;
        let mut slot = member.slots[0].clone();
        let dev = slot_identities[core_index].clone();
        slot.device_identity = Some(dev.clone());
        // Fixture invariant: the Edge bundle identity envelope must be
        // byte-identical to the one rendered into the home Core config.
        assert_eq!(
            slot.device_identity.as_ref().map(|d| &d.0),
            Some(&slot_identities[core_index].0),
            "Edge/Core DeviceIdentity envelope mismatch for slot {core_index}"
        );
        let text = render_edge_toml(pc, &slot, Some(dev), Some(&member.bundle), true, &Entrance::loopback(ports[core_index]));
        let text = rewrite(&text, "", "", &format!("direct://{}:{}", listen[core_index], ports[core_index]));
        let _ = ns_ip;
        let path = cfg_dir.join(name);
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    };
    let e1_cfg = edge_for(0, "10.210.1.1", "edge1.toml");
    let e3_cfg = edge_for(2, "10.210.3.1", "edge3.toml");

    // ---- process spawn helpers (ChildGuard keeps every child) ----
    let exe = std::env::current_exe().unwrap();
    let spawn_role = |ns: u32, var: &str, cfg: &Path, state: &Path, log_name: &str| -> u32 {
        fs::create_dir_all(state).unwrap();
        fs::set_permissions(state, fs::Permissions::from_mode(0o700)).unwrap();
        let (out, err) = child_log_stdio(&base, log_name);
        children.keep(
            Command::new("nsenter")
                .args(["--target", &ns.to_string(), "--net", "--mount", "--", "env"])
                .arg(format!("{var}={}", cfg.display()))
                .arg(format!("BOREAS_TEST_STATE_BASE={}", state.display()))
                .arg("BOREAS_BUSINESS_TEST_DURATION_SECS=150")
                .arg(exe.to_str().unwrap())
                .args(["--exact", TEST, "--nocapture"])
                .stdout(out)
                .stderr(err)
                .spawn()
                .unwrap(),
        )
    };
    let alive = |pid: u32| children.exited(pid).is_none();

    // Cores first (C2 included: real control participant, no relay grant).
    // BOREAS_TEST_STATE_BASE = run_bases[i], whose derived
    // v4/<net>/core/default == state_dirs[i] pre-created by the fixture.
    let c1 = spawn_role(c1_ns, "BOREAS_NN_CHILD_CORE", &core_cfgs[0], &run_bases[0], "core1");
    let c2 = spawn_role(c2_ns, "BOREAS_NN_CHILD_CORE", &core_cfgs[1], &run_bases[1], "core2");
    let c3 = spawn_role(c3_ns, "BOREAS_NN_CHILD_CORE", &core_cfgs[2], &run_bases[2], "core3");
    thread::sleep(Duration::from_secs(2));
    if !(alive(c1) && alive(c2) && alive(c3)) {
        panic!(
            "a Core process exited at startup (c1={:?} c2={:?} c3={:?}) logs={} route:\n{}",
            children.exited(c1),
            children.exited(c2),
            children.exited(c3),
            base.join("logs").display(),
            collect_logs(&all_ns)
        );
    }
    let e1 = spawn_role(e1_ns, "BOREAS_NN_CHILD_EDGE", &e1_cfg, &base.join("run-e1"), "edge1");
    let e3 = spawn_role(e3_ns, "BOREAS_NN_CHILD_EDGE", &e3_cfg, &base.join("run-e3"), "edge3");

    // Wait for dynamic leases: boreas%d TUN carrying the lease IP plus the
    // overlay route, inside each Edge namespace.
    let lease_of = |ns: u32| -> Option<String> {
        let out = ns_exec_out(ns, "ip -4 -o address show scope global");
        let line = out.lines().find(|l| l.contains(": boreas"))?;
        let ip = line.split_whitespace().nth(3)?.split('/').next()?.to_owned();
        let routes = ns_exec_out(ns, "ip -4 -o route show 10.20.0.0/16");
        (!routes.trim().is_empty()).then_some(ip)
    };
    let wait_lease = |ns: u32, child: u32, who: &str| -> String {
        while Instant::now() < deadline {
            if let Some(ip) = lease_of(ns) {
                return ip;
            }
            assert!(
                alive(child),
                "Edge {who} exited before ATTACH/lease\n{}",
                collect_logs(&all_ns)
            );
            thread::sleep(Duration::from_millis(200));
        }
        panic!("Edge {who} got no TUN lease before deadline\n{}", collect_logs(&all_ns));
    };
    let e1_ip = wait_lease(e1_ns, e1, "E1");
    let e3_ip = wait_lease(e3_ns, e3, "E3");
    bad.check("E1 lease in C1 range", e1_ip.starts_with("10.20.1."));
    bad.check("E3 lease in C3 range", e3_ip.starts_with("10.20.3."));

    // UDP echo servers bound to the lease IPs inside each Edge namespace.
    let echo_in = |ns: u32, ip: &str, log_name: &str| {
        let script = format!(
            "import socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\ns.bind(('{ip}',{ECHO_PORT}))\ns.settimeout(120)\ntry:\n    while True:\n        d,a=s.recvfrom(4096)\n        s.sendto(b'ECHO:'+d,a)\nexcept Exception:\n    pass\n"
        );
        let (out, err) = child_log_stdio(&base, log_name);
        children.keep(
            Command::new("nsenter")
                .args(["--target", &ns.to_string(), "--net", "--mount", "--", "python3", "-c", &script])
                .stdout(out)
                .stderr(err)
                .spawn()
                .unwrap(),
        );
        thread::sleep(Duration::from_millis(300));
    };
    echo_in(e1_ns, &e1_ip, "echo-e1");
    echo_in(e3_ns, &e3_ip, "echo-e3");

    // Exact-payload ping: returns the count of datagrams whose reply equals
    // the expected payload byte-for-byte.
    let ping = |ns: u32, src: &str, dst: &str, count: u32, tag: &str| -> u32 {
        let script = format!(
            "import socket,sys\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\ns.bind(('{src}',0))\ns.settimeout(3)\nok=0\nfor i in range({count}):\n    p=(('{tag}-'+str(i)).encode())\n    try:\n        s.sendto(p,('{dst}',{ECHO_PORT}))\n        d,_=s.recvfrom(4096)\n        ok+= d==b'ECHO:'+p\n    except Exception:\n        pass\nprint(ok)\n"
        );
        let out = Command::new("nsenter")
            .args(["--target", &ns.to_string(), "--net", "--mount", "--", "python3", "-c", &script])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().parse().unwrap_or(0)
    };

    // Warm-up (first packets may be lost while relay sessions establish),
    // then the asserted exact-payload runs: >=5 each direction.
    let _ = ping(e1_ns, &e1_ip, &e3_ip, 3, "warm-a");
    let _ = ping(e3_ns, &e3_ip, &e1_ip, 3, "warm-b");
    bad.at_least(
        "E1->E3 via C1<->C3 relay",
        ping(e1_ns, &e1_ip, &e3_ip, 8, "xcore-a"),
        5,
    );
    bad.at_least(
        "E3->E1 via C3<->C1 relay",
        ping(e3_ns, &e3_ip, &e1_ip, 8, "xcore-b"),
        5,
    );

    // Weak negative (NOT a full grant-rejection proof: C2 has no Edge
    // attached, so this only shows nothing answers inside C2's range).
    // A strong no-grant proof needs an Edge homed on C2; tracked as
    // follow-up — do not claim full rejection acceptance from this check.
    bad.check(
        "no reply into ungranted C2 range (weak negative)",
        ping(e1_ns, &e1_ip, "10.20.2.77", 3, "neg-c2") == 0,
    );

    // Negative: killing C3 stops cross-Core traffic (fail closed, no TUN
    // injection and no host plaintext forwarding as a fallback).
    children.kill(c3);
    thread::sleep(Duration::from_millis(800));
    bad.check(
        "E1->E3 stops after C3 closes",
        ping(e1_ns, &e1_ip, &e3_ip, 3, "neg-stop") == 0,
    );
    bad.check(
        "C1/C2/E1/E3 survive C3 close",
        alive(c1) && alive(c2) && alive(e1) && alive(e3),
    );

    if !bad.0.is_empty() {
        panic!(
            "three-Core relay E2E shortfalls: {:?} logs={} route:\n{}",
            bad.0,
            base.join("logs").display(),
            collect_logs(&all_ns)
        );
    }
    drop(children); // kills keepers + processes; veths die with their netns
    let _ = fs::remove_dir_all(&base);
}
