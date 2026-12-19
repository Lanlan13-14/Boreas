//! V3 long-lived node. No diagnostic mesh loop, synthetic Uplink, or online
//! root/IA key is used. Signed originals and durable owners are shared by the
//! independent control thread and exactly one TUN owner.
use crate::config::{
    self,
    v3::{ListenerKind, NodeConfig, NodeDocument, Transport},
};
use boreas_crypto::pq_wg::PqWgIdentity;
use boreas_pki::{
    VerifiedNetworkContext, management::ManagementTrust, network_policy_store::NetworkPolicyStore,
    provisioning::RootsBundle, status_store::StatusStore, verify_network_policy,
};
use boreas_proto::{
    messages::{PathRole, SignedObject},
    objects::{self, ObjectBody},
};
use boreas_tunnel::{
    LinkServer, PqWgInnerAcceptor, PqWgInnerConnector,
    node_runtime::{
        authority::AuthorityService,
        control_owner::ControlOwner,
        control_service,
        control_wire::{ObjectKind, RawObject},
        directory_sync::{DirectorySync, InnerFactory, OuterFactory},
        ingress::{IngressOwner, ListenerConfig},
        node::NodeOwner,
        owner::RuntimeOwner,
        recovery::sync::RecoverySync,
    },
    resource::{Admission, Limits},
};
use std::{
    fs,
    net::TcpListener,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
pub const SYNTAX: &str = "node run --config <node-v3.toml>";
static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::Release);
}
fn utc() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| d.as_micros().try_into().ok())
        .ok_or("trusted UTC unavailable".into())
}
fn read(dir: &Path, name: &str, max: usize) -> Result<Vec<u8>, String> {
    use std::{
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
        path::Component,
    };
    let uid = unsafe { libc::geteuid() };
    let mut current = std::path::PathBuf::new();
    if !dir.is_absolute() || name.contains('/') || matches!(name, "." | "..") {
        return Err("unsafe material path".into());
    }
    for component in dir.components() {
        if !matches!(component, Component::RootDir | Component::Normal(_)) {
            return Err("unsafe material path".into());
        }
        current.push(component);
        let meta = fs::symlink_metadata(&current).map_err(fail)?;
        let sticky_temp = matches!(current.to_str(), Some("/tmp" | "/var/tmp"))
            && meta.uid() == 0
            && meta.mode() & libc::S_ISVTX != 0;
        if !meta.is_dir()
            || meta.file_type().is_symlink()
            || (!sticky_temp
                && ((meta.uid() != 0 && meta.uid() != uid) || meta.mode() & 0o022 != 0))
        {
            return Err("unsafe material parent".into());
        }
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(dir.join(name))
        .map_err(fail)?;
    let meta = file.metadata().map_err(fail)?;
    let secret = name.ends_with(".key");
    if !meta.is_file()
        || meta.nlink() != 1
        || (meta.uid() != 0 && meta.uid() != uid)
        || meta.mode() & 0o022 != 0
        || (secret && meta.mode() & 0o077 != 0)
        || meta.len() == 0
        || meta.len() > max as u64
    {
        return Err("unsafe or unbounded node material".into());
    }
    let mut bytes = Vec::new();
    file.take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(fail)?;
    if bytes.is_empty() || bytes.len() > max {
        return Err("unbounded node material".into());
    }
    Ok(bytes)
}
fn fail<T: std::fmt::Debug>(e: T) -> String {
    format!("node v3 rejected: {e:?}")
}
pub fn run(args: &[String]) -> (u8, String, String) {
    if args.len() != 2 || args[0] != "--config" {
        return (2, String::new(), SYNTAX.into());
    }
    let result = (|| {
        let doc =
            config::v3::load_runtime_config(Path::new(&args[1]), crate::runtime_capabilities())?;
        let NodeDocument::V3(config) = doc else {
            return Err("node run requires a v3 document".into());
        };
        start(config)
    })();
    match result {
        Ok(()) => (0, String::new(), String::new()),
        Err(e) => (1, String::new(), format!("{e}\n")),
    }
}
fn policy(
    config: &NodeConfig,
    roots: &RootsBundle,
    net: [u8; 16],
    owner: u32,
    now: u64,
) -> Result<VerifiedNetworkContext, String> {
    let root_ed = read(&config.materials, "root-ed25519.der", 4096)?;
    let root_pq = read(&config.materials, "root-mldsa65.der", 4096)?;
    if roots.root_ed25519_pub_der != root_ed || roots.root_mldsa65_pub_der != root_pq {
        return Err("roots.cbor differs from independently installed root pin".into());
    }
    let pin = boreas_pki::NetworkRootPin::provisioned(
        net,
        root_ed,
        boreas_proto::objects::MldsaParameterSet::Mldsa65,
        root_pq,
    )
    .map_err(fail)?;
    let raw = read(&config.materials, "network-policy.tbs", 16384)?;
    let ed = read(&config.materials, "network-policy.ed25519.sig", 128)?;
    let pq = read(&config.materials, "network-policy.mldsa65.sig", 8192)?;
    let token = verify_network_policy(&raw, &ed, &pq, &pin, net, now).map_err(fail)?;
    let mut store = NetworkPolicyStore::open(
        config.state_dir.join("policy.state"),
        net,
        pin.fingerprint().map_err(fail)?,
        owner,
    )
    .map_err(fail)?;
    store.commit(&token, &raw).map_err(fail)?;
    token.require_default_runtime().map_err(fail)
}
fn trust(
    roots: &RootsBundle,
    config: &NodeConfig,
    policy: &VerifiedNetworkContext,
    owner: u32,
    local: u8,
    now: u64,
) -> Result<ManagementTrust, String> {
    let (mut trust, _) = boreas_tunnel::mesh_probe::mesh_trust(roots, policy, now).map_err(fail)?;
    trust
        .open_core_lsa_ledger(
            &config.state_dir.join("lsa.state"),
            owner,
            policy.root_key_fingerprint(),
            local,
            now,
        )
        .map_err(fail)?;
    Ok(trust)
}
fn start(config: NodeConfig) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let state = fs::symlink_metadata(&config.state_dir).map_err(fail)?;
    if state.file_type().is_symlink()
        || !state.is_dir()
        || state.mode() & 0o077 != 0
        || state.uid() != unsafe { libc::geteuid() }
    {
        return Err("state directory must be private, owner-bound and not symlinked".into());
    }
    let owner = state.uid();
    let now = utc()?;
    let local_raw = read(&config.materials, "local.signed", 16384)?;
    let envelope = SignedObject::decode(&local_raw).map_err(fail)?;
    let candidate = objects::decode_tbs(&envelope.raw_tbs).map_err(fail)?;
    let ObjectBody::NodeIdentity(node) = candidate.body else {
        return Err("local.signed must be a NodeIdentity".into());
    };
    let roots =
        RootsBundle::decode(&read(&config.materials, "roots.cbor", 1024 * 1024)?).map_err(fail)?;
    let context = policy(&config, &roots, candidate.net_id, owner, now)?;
    let (status_trust, revocations) =
        boreas_tunnel::mesh_probe::mesh_trust(&roots, &context, now).map_err(fail)?;
    // The independent status verifier never opens or modifies the LSA ledger.
    let mut status = StatusStore::open_with_identity_revocations(
        config.state_dir.join("status.state"),
        context.net_id(),
        owner,
        status_trust,
        context.root_key_fingerprint(),
        revocations,
    )
    .map_err(fail)?;
    status.observe_trusted_utc(now).map_err(fail)?;
    let mut management = trust(&roots, &config, &context, owner, node.home_core_id, now)?;
    let verified = management
        .verify_and_authorize(&local_raw, now)
        .map_err(fail)?;
    let local = boreas_tunnel::VerifiedNodeIdentity::from_verified_object(&verified, &context)
        .map_err(fail)?;
    let mut authority = AuthorityService::open(
        context,
        management,
        status,
        &config.state_dir.join("catalog.state"),
        owner,
        now,
        Instant::now(),
    )
    .map_err(fail)?;
    let pin = boreas_pki::NetworkRootPin::provisioned(
        context.net_id(),
        roots.root_ed25519_pub_der.clone(),
        boreas_proto::objects::MldsaParameterSet::Mldsa65,
        roots.root_mldsa65_pub_der.clone(),
    )
    .map_err(fail)?;
    let (_, grants) = roots.verify_all(context.net_id(), now).map_err(fail)?;
    authority = authority
        .with_signed_directory(
            boreas_tunnel::node_runtime::signed_directory::DirectoryTrust { pin, grants },
            &config.state_dir.join("signed-directory.state"),
            owner,
            now,
        )
        .map_err(fail)?;
    if super::material_present(&config.materials.join("status.signed"))? {
        let raw = read(&config.materials, "status.signed", 16384)?;
        let mut verifier = boreas_tunnel::mesh_probe::mesh_trust(&roots, &context, now)
            .map_err(fail)?
            .0;
        let candidate = SignedObject::decode(&raw).map_err(fail)?;
        let decoded = objects::decode_tbs(&candidate.raw_tbs).map_err(fail)?;
        if decoded.expires > now {
            verifier.verify_and_authorize(&raw, now).map_err(fail)?;
            if authority
                .status()
                .sequence()
                .is_none_or(|seq| decoded.seq >= seq)
            {
                authority
                    .ingest(
                        &[RawObject {
                            kind: ObjectKind::Status,
                            bytes: raw,
                        }],
                        now,
                        Instant::now(),
                    )
                    .map_err(fail)?;
            }
        }
        // An expired local seed conveys no authority. Durable status remains in
        // force and public recovery/its exclusive signer may install a newer head.
    }
    if super::material_present(&config.materials.join("membership.signed"))? {
        authority
            .ingest(
                &[RawObject {
                    kind: ObjectKind::Membership,
                    bytes: read(&config.materials, "membership.signed", 16384)?,
                }],
                now,
                Instant::now(),
            )
            .map_err(fail)?;
    }
    authority
        .ingest(
            &[RawObject {
                kind: ObjectKind::Identity,
                bytes: local_raw,
            }],
            now,
            Instant::now(),
        )
        .map_err(fail)?;
    for peer in &config.neighbors {
        let parent = peer.identity.parent().ok_or("invalid peer path")?;
        let name = peer
            .identity
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or("invalid peer path")?;
        authority
            .ingest(
                &[RawObject {
                    kind: ObjectKind::Identity,
                    bytes: read(parent, name, 16384)?,
                }],
                now,
                Instant::now(),
            )
            .map_err(fail)?;
    }
    // Local key/role binding is independently verified above. Missing fresh
    // status leaves ingress recovery-only; it must not prevent public recovery.
    config.validate_role(match local.role() {
        boreas_crypto::NodeRole::Core => config::NodeRole::Core,
        boreas_crypto::NodeRole::Edge => config::NodeRole::Edge,
        _ => return Err("unsupported signed node role".into()),
    })?;
    let key = read(&config.materials, "identity.key", 32768)?;
    let identity = PqWgIdentity::from_private_key_pem(&key).map_err(fail)?;
    let key_spki = identity.public_spki();
    let public = openssl::pkey::PKey::public_key_from_der(key_spki)
        .map_err(fail)?
        .raw_public_key()
        .map_err(fail)?;
    if public != node.identity_pub_mldsa {
        return Err("identity.key differs from the verified NodeIdentity".into());
    }
    let identities = authority.identities();
    let authority = Arc::new(Mutex::new(authority));
    let limits = Limits {
        handshakes_global: config.limits.connections,
        authenticated_global: config.limits.connections,
        authenticated_per_peer: 8,
        bytes_global: config.limits.buffer_bytes,
    };
    let admission = Admission::new(limits);
    let inner_id = identity.clone();
    let inner_live = identities.clone();
    let inner: Arc<InnerFactory> = Arc::new(move || {
        Ok(Box::new(PqWgInnerConnector::new(
            inner_id.clone(),
            boreas_crypto::Policy::production_default(),
            Arc::new(inner_live.clone()),
        )?))
    });
    // Startup reads optional outer-ca.pem once. Directory, business and
    // attachment dials clone that SslConnector; connect() still builds a fresh
    // Ssl. OuterTlsContext::reload is the only re-read, and it is not invoked
    // from a dial. A poisoned context fails closed.
    let outer_tls = Arc::new(std::sync::Mutex::new(super::OuterTlsContext::load(
        &config.materials,
    )?));
    let outer: Arc<OuterFactory> = Arc::new(move || {
        let guard = outer_tls
            .lock()
            .map_err(|_| boreas_tunnel::TunnelError::Poisoned)?;
        Ok(Box::new(guard.connector()) as Box<dyn boreas_tunnel::OuterTlsConnector>)
    });
    let mut bootstrap_sync = boreas_tunnel::node_runtime::bootstrap::BootstrapSync::new(
        authority.clone(),
        admission.clone(),
        outer.clone(),
    );
    for locator in &config.bootstrap {
        bootstrap_sync.add(locator).map_err(fail)?;
    }
    let sync = DirectorySync::new(
        authority.clone(),
        local.peer_identity(),
        admission.clone(),
        inner.clone(),
        outer.clone(),
    )
    .map_err(fail)?;
    let (_, grants) = roots.verify_all(context.net_id(), now).map_err(fail)?;
    let attachment_signer = if local.role() == boreas_crypto::NodeRole::Core {
        let ed_name = "core.ed25519.key";
        let pq_name = "core.mldsa65.key";
        if super::material_present(&config.materials.join(ed_name))?
            && super::material_present(&config.materials.join(pq_name))?
        {
            let ed =
                openssl::pkey::PKey::private_key_from_der(&read(&config.materials, ed_name, 8192)?)
                    .map_err(fail)?;
            let pq = openssl::pkey::PKey::private_key_from_der(&read(
                &config.materials,
                pq_name,
                32768,
            )?)
            .map_err(fail)?;
            let grant = grants
                .iter()
                .find(|g| {
                    g.issuer_record().authority
                        == (boreas_pki::Authority::CoreOperationalKey {
                            core_id: ((local.node_id() >> 8) + 1) as u8,
                        })
                        && ed
                            .public_key_to_der()
                            .is_ok_and(|k| k == g.issuer_record().ed25519_public_key_der)
                        && pq
                            .public_key_to_der()
                            .is_ok_and(|k| k == g.issuer_record().mldsa_public_key_der)
                })
                .ok_or("attachment signer lacks exact scoped root grant")?
                .clone();
            Some(Arc::new(Mutex::new(
                boreas_pki::attachment_signer::CoreAttachmentSigner::open(
                    grant,
                    ed,
                    pq,
                    &config.state_dir,
                    owner,
                    context,
                )
                .map_err(fail)?,
            )))
        } else {
            None
        }
    } else {
        None
    };
    let attachment = if local.role() == boreas_crypto::NodeRole::Edge {
        let original = authority
            .lock()
            .map_err(fail)?
            .directory()
            .verifier()
            .trust()
            .revalidate_node_identity(
                &read(&config.materials, "local.signed", 16384)?,
                &context,
                now,
            )
            .map_err(fail)?;
        let ed = openssl::pkey::PKey::private_key_from_pem(&read(
            &config.materials,
            "identity.ed25519.key",
            8192,
        )?)
        .map_err(fail)?;
        let pq = openssl::pkey::PKey::private_key_from_pem(&key).map_err(fail)?;
        let signer = boreas_pki::attachment_signer::EdgeAttachmentSigner::open(
            &original,
            ed,
            pq,
            &config.state_dir.join("edge-attachment"),
            owner,
            context,
        )
        .map_err(fail)?;
        Some(
            boreas_tunnel::node_runtime::attachment::AttachmentRuntime::new(
                authority.clone(),
                signer,
                local.peer_identity(),
                admission.clone(),
                inner.clone(),
                outer.clone(),
            )
            .with_discovery(grants),
        )
    } else {
        None
    };
    let mut preludes = Vec::new();
    let mut business_listeners = Vec::new();
    let mut ingress = IngressOwner::new(identities, admission.clone(), config.limits.connections)
        .map_err(fail)?;
    let mut recovery_server = None;
    let mut bootstrap_servers = Vec::new();
    let e2e_identity = identity.clone();
    let e2e_live = authority.lock().map_err(fail)?.identities();
    let e2e: Arc<boreas_tunnel::node_runtime::business::E2eFactory> = Arc::new(move || {
        Ok(Box::new(boreas_tunnel::PqWgE2eBackend::new(
            e2e_identity.clone(),
            boreas_crypto::Policy::production_default(),
            Arc::new(e2e_live.clone()),
        )?))
    });
    let server = Arc::new(LinkServer::new(Box::new(
        PqWgInnerAcceptor::new(
            identity,
            boreas_crypto::Policy::production_default(),
            Arc::new(authority.lock().map_err(fail)?.identities()),
        )
        .map_err(fail)?,
    )));
    for listener in &config.listen {
        if listener.kind == ListenerKind::Recovery {
            if recovery_server.is_some() {
                return Err("only one public recovery listener per node is supported".into());
            }
            recovery_server = Some(
                boreas_tunnel::node_runtime::recovery::server::RecoveryOwner::new(
                    TcpListener::bind(listener.address).map_err(fail)?,
                    admission.clone(),
                    config.limits.connections.min(16),
                )
                .map_err(fail)?,
            );
            continue;
        }
        if listener.kind == ListenerKind::Bootstrap {
            use boreas_tunnel::node_runtime::bootstrap::{BootstrapOwner, BootstrapTransport};
            let transport = if listener.transport == Transport::Direct {
                BootstrapTransport::Direct
            } else {
                let acceptor =
                    crate::outer_transport::outer_acceptor(&config.materials, crate::outer_transport::OuterTransport::Wss)?
                        .ok_or("bootstrap CDN TLS acceptor missing")?;
                let url = listener
                    .advertise
                    .first()
                    .ok_or("CDN bootstrap needs explicit advertised URL")?;
                let parsed = boreas_tunnel::ws_endpoint::WsUrl::parse(url).map_err(fail)?;
                BootstrapTransport::Wss {
                    outer: Arc::new(acceptor),
                    path: parsed.request_target(),
                }
            };
            bootstrap_servers.push(
                BootstrapOwner::new(
                    TcpListener::bind(listener.address).map_err(fail)?,
                    transport,
                    admission.clone(),
                    config.limits.connections.min(16),
                )
                .map_err(fail)?,
            );
            continue;
        }
        if listener.kind == ListenerKind::IdentityPrelude {
            use boreas_tunnel::node_runtime::attachment::prelude::{
                IdentityPreludeOwner, PreludeTransport,
            };
            if local.role() != boreas_crypto::NodeRole::Core {
                return Err("Edge cannot serve public identity prelude".into());
            }
            let transport = if listener.transport == Transport::Direct {
                PreludeTransport::Direct
            } else {
                let tls = crate::outer_transport::outer_acceptor(&config.materials, crate::outer_transport::OuterTransport::Wss)?
                    .ok_or("prelude CDN TLS acceptor missing")?;
                let url = listener
                    .advertise
                    .first()
                    .ok_or("prelude CDN requires advertised URL")?;
                let parsed = boreas_tunnel::ws_endpoint::WsUrl::parse(url).map_err(fail)?;
                PreludeTransport::Wss {
                    outer: Arc::new(tls),
                    path: parsed.request_target(),
                }
            };
            preludes.push(
                IdentityPreludeOwner::new(
                    TcpListener::bind(listener.address).map_err(fail)?,
                    transport,
                    authority.clone(),
                    admission.clone(),
                    config.limits.connections.min(16),
                )
                .map_err(fail)?,
            );
            continue;
        }
        let mode = if listener.transport == Transport::Direct {
            crate::outer_transport::OuterTransport::Direct
        } else {
            crate::outer_transport::OuterTransport::Wss
        };
        let tls = crate::outer_transport::outer_acceptor(&config.materials, mode)?
            .map(|a| Arc::new(a) as Arc<dyn boreas_tunnel::OuterTlsAcceptor>);
        let listener_server = if listener.transport == Transport::CdnWss {
            let url = listener
                .advertise
                .first()
                .ok_or("CDN listener requires advertised URL")?;
            let parsed = boreas_tunnel::ws_endpoint::WsUrl::parse(url).map_err(fail)?;
            Arc::new(
                LinkServer::new(Box::new(
                    PqWgInnerAcceptor::new(
                        PqWgIdentity::from_private_key_pem(&key).map_err(fail)?,
                        boreas_crypto::Policy::production_default(),
                        Arc::new(authority.lock().map_err(fail)?.identities()),
                    )
                    .map_err(fail)?,
                ))
                .with_ws_path(&parsed.request_target())
                .map_err(fail)?
                .with_wss_fallback(listener.wss_fallback),
            )
        } else {
            server.clone()
        };
        if listener.kind == ListenerKind::Business {
            business_listeners.push((
                TcpListener::bind(listener.address).map_err(fail)?,
                listener_server,
                tls,
            ));
            continue;
        }
        let handle = if listener.kind == ListenerKind::Attachment {
            let signer = attachment_signer
                .clone()
                .ok_or("attachment ingress requires exact scoped CoreOperational keys")?;
            boreas_tunnel::node_runtime::attachment::core_handler(
                authority.clone(),
                signer,
                local.peer_identity(),
            )
        } else {
            control_service::directory_handler(authority.clone())
        };
        ingress
            .add(
                TcpListener::bind(listener.address).map_err(fail)?,
                ListenerConfig {
                    server: listener_server,
                    outer: tls,
                    local: local.peer_identity(),
                    path_role: if listener.kind == ListenerKind::Attachment {
                        PathRole::Cdn
                    } else {
                        PathRole::Dir
                    },
                    mtu: config.tun.mtu,
                    handle,
                },
            )
            .map_err(fail)?;
    }
    let mut recovery = RecoverySync::new(authority.clone(), admission.clone());
    for locator in &config.recovery {
        let address = locator
            .strip_prefix("direct://")
            .ok_or("invalid recovery locator")?
            .parse()
            .map_err(fail)?;
        recovery.add(address).map_err(fail)?;
    }
    let public = vec![];
    let publication = publication(
        &config,
        &roots,
        context,
        &local,
        owner,
        authority.clone(),
        now,
    )?;
    let control = ControlOwner::new(authority.clone(), ingress, sync, recovery_server, public)
        .map_err(fail)?
        .with_recovery_sync(recovery)
        .with_publication(publication)
        .with_attachment(attachment, preludes)
        .map_err(fail)?
        .with_bootstrap(local.node_id(), bootstrap_servers, bootstrap_sync)
        .map_err(fail)?;
    let (_device, tun) = boreas_tun::linux::LinuxTunDevice::open_provisioned(
        &config.tun.name,
        config.tun.mtu as usize,
    )
    .map_err(fail)?;
    let data = RuntimeOwner::new(tun, local.vip().into(), admission.clone()).map_err(fail)?;
    let mut business = boreas_tunnel::node_runtime::business::BusinessOwner::new(
        boreas_tunnel::node_runtime::business::BusinessConfig {
            authority: authority.clone(),
            runtime: data.handle(),
            local: local.peer_identity(),
            admission,
            inner,
            outer,
            e2e,
            mtu: config.tun.mtu,
            maximum: config.limits.connections,
        },
    )
    .map_err(fail)?;
    for (tcp, server, outer) in business_listeners {
        business.add_listener(tcp, server, outer).map_err(fail)?;
    }
    let mut node = NodeOwner::new(data, control.spawn().map_err(fail)?)
        .map_err(fail)?
        .with_business(business.spawn().map_err(fail)?)
        .map_err(fail)?;
    STOP.store(false, Ordering::Release);
    let previous_int =
        unsafe { libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t) };
    let previous_term =
        unsafe { libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t) };
    use crate::config::state::{NodeState, Phase, Role, StateServer};
    let mut state_server = StateServer::start(&config.state_dir, NodeState::default())?;
    let local_role = match local.peer_identity().role {
        boreas_crypto::NodeRole::Core => Role::Core,
        boreas_crypto::NodeRole::Edge => Role::Edge,
        _ => return Err("unsupported node role".into()),
    };
    let listeners = config.listen.len() as u32;
    let result = (|| -> Result<(), String> {
        let mut next_state = Instant::now();
        let mut ready_reported = false;
        while !STOP.load(Ordering::Acquire) {
            let progress = node.tick().map_err(fail)?;
            if Instant::now() >= next_state {
                let fresh = authority
                    .lock()
                    .map_err(|_| "authority poisoned")?
                    .identities()
                    .capture(local.peer_identity())
                    .is_some();
                let workers = node.worker_count() as u32;
                let circuits = node.route_count() as u32;
                let phase = if !fresh {
                    Phase::Recovering
                } else if workers != 0 && circuits != 0 {
                    Phase::Running
                } else {
                    Phase::WaitingRoute
                };
                if phase == Phase::Running && !ready_reported {
                    use boreas_supervisor::ready_client::{
                        NODE_STATE_SCHEMA, SOCKET_ENV, TunStatus, report_ready,
                    };
                    if let Some(socket) = std::env::var_os(SOCKET_ENV) {
                        node.verify_tun().map_err(fail)?;
                        report_ready(
                            Path::new(&socket),
                            NODE_STATE_SCHEMA,
                            workers,
                            TunStatus::Ready,
                        )
                        .map_err(fail)?;
                    }
                    ready_reported = true;
                }
                if std::env::var_os("BOREAS_RUNTIME_DIAGNOSTICS").is_some() {
                    eprintln!(
                        "node-state {}",
                        NodeState {
                            role: local_role,
                            phase,
                            workers,
                            listeners,
                            circuits,
                            tun_real: true
                        }
                        .to_json()?
                    );
                }
                state_server.publish(NodeState {
                    role: local_role,
                    phase,
                    workers,
                    listeners,
                    circuits,
                    tun_real: true,
                })?;
                next_state = Instant::now() + Duration::from_millis(200);
            }
            if !progress {
                node.wait(Duration::from_millis(10)).map_err(fail)?;
            }
        }
        Ok(())
    })();
    let stopping = state_server.publish(NodeState {
        role: local_role,
        phase: Phase::Stopping,
        workers: node.worker_count() as u32,
        listeners,
        circuits: node.route_count() as u32,
        tun_real: true,
    });
    let shutdown = node.shutdown().map_err(fail);
    let state_stop = state_server.shutdown();
    unsafe {
        libc::signal(libc::SIGINT, previous_int);
        libc::signal(libc::SIGTERM, previous_term);
    }
    result?;
    stopping?;
    shutdown?;
    state_stop
}

type SigningKeyPair = (
    openssl::pkey::PKey<openssl::pkey::Private>,
    openssl::pkey::PKey<openssl::pkey::Private>,
);
fn publication(
    config: &NodeConfig,
    roots: &RootsBundle,
    policy: VerifiedNetworkContext,
    local: &boreas_tunnel::VerifiedNodeIdentity,
    owner: u32,
    authority: Arc<Mutex<AuthorityService>>,
    now: u64,
) -> Result<boreas_tunnel::node_runtime::publication::PublicationOwner, String> {
    use boreas_pki::{
        Authority,
        runtime_publisher::{OnlineCore, OnlineStatus},
    };
    let (_, grants) = roots.verify_all(policy.net_id(), now).map_err(fail)?;
    let mut output = boreas_tunnel::node_runtime::publication::PublicationOwner::new(authority);
    let pair = |prefix: &str| -> Result<Option<SigningKeyPair>, String> {
        let ed = format!("{prefix}.ed25519.key");
        let pq = format!("{prefix}.mldsa65.key");
        let a = super::material_present(&config.materials.join(&ed))?;
        let b = super::material_present(&config.materials.join(&pq))?;
        if !a && !b {
            return Ok(None);
        }
        if a != b {
            return Err("incomplete restricted online signing pair".into());
        }
        Ok(Some((
            openssl::pkey::PKey::private_key_from_der(&read(&config.materials, &ed, 8192)?)
                .map_err(fail)?,
            openssl::pkey::PKey::private_key_from_der(&read(&config.materials, &pq, 32768)?)
                .map_err(fail)?,
        )))
    };
    for name in [
        "root.ed25519.key",
        "root.mldsa65.key",
        "ia.ed25519.key",
        "ia.mldsa65.key",
    ] {
        if super::material_present(&config.materials.join(name))? {
            return Err("offline root/IA key must not be installed in node materials".into());
        }
    }
    if let Some((ed, pq)) = pair("core")? {
        if local.role() != boreas_crypto::NodeRole::Core {
            return Err("Edge cannot hold CoreOperational keys".into());
        }
        let core = ((local.node_id() >> 8) + 1) as u8;
        let grant = grants
            .iter()
            .find(|a| {
                a.issuer_record().authority == (Authority::CoreOperationalKey { core_id: core })
                    && ed
                        .public_key_to_der()
                        .is_ok_and(|k| k == a.issuer_record().ed25519_public_key_der)
                    && pq
                        .public_key_to_der()
                        .is_ok_and(|k| k == a.issuer_record().mldsa_public_key_der)
            })
            .ok_or("CoreOperational keys lack exact root grant")?
            .clone();
        let mut signer = OnlineCore::open(
            grant,
            ed,
            pq,
            &config.state_dir.join("core-publisher.state"),
            owner,
            policy,
            local.identity_generation(),
        )
        .map_err(fail)?;
        if super::material_present(&config.materials.join("lsa.signed"))? {
            signer
                .import_lsa(&read(&config.materials, "lsa.signed", 16384)?, now)
                .map_err(fail)?;
        }
        let mut locators: Vec<_> = config
            .listen
            .iter()
            .filter_map(|l| {
                let service = match l.kind {
                    ListenerKind::Control => boreas_proto::node_directory::Service::Directory,
                    ListenerKind::Business => boreas_proto::node_directory::Service::Business,
                    ListenerKind::Attachment => boreas_proto::node_directory::Service::Attachment,
                    ListenerKind::IdentityPrelude => {
                        boreas_proto::node_directory::Service::IdentityPrelude
                    }
                    _ => return None,
                };
                Some((l, service))
            })
            .flat_map(|(l, service)| {
                l.advertise
                    .iter()
                    .map(move |url| boreas_proto::node_directory::Locator {
                        service,
                        url: url.clone(),
                        region: String::new(),
                        weight: 1,
                        capacity: config.limits.connections as u32,
                    })
            })
            .collect();
        locators.sort_by(|a, b| (a.service, &a.url).cmp(&(b.service, &b.url)));
        locators.dedup_by(|a, b| a.service == b.service && a.url == b.url);
        output = output.with_core(signer, locators).map_err(fail)?;
    }
    if let Some((ed, pq)) = pair("status")? {
        if local.role() != boreas_crypto::NodeRole::Core {
            return Err("Edge cannot own the network StatusSigner".into());
        }
        let grant = grants
            .iter()
            .find(|a| {
                a.issuer_record().authority == Authority::StatusSigner
                    && ed
                        .public_key_to_der()
                        .is_ok_and(|k| k == a.issuer_record().ed25519_public_key_der)
                    && pq
                        .public_key_to_der()
                        .is_ok_and(|k| k == a.issuer_record().mldsa_public_key_der)
            })
            .ok_or("StatusSigner keys lack exact root grant")?
            .clone();
        let mut signer = OnlineStatus::open(
            grant,
            ed,
            pq,
            &config.state_dir.join("status-publisher.state"),
            owner,
            policy,
        )
        .map_err(fail)?;
        if super::material_present(&config.materials.join("status.signed"))? {
            signer
                .import_snapshot(&read(&config.materials, "status.signed", 16384)?, now)
                .map_err(fail)?;
        }
        output = output.with_status(signer);
    }
    Ok(output)
}

#[cfg(test)]
mod material_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    struct Temp(std::path::PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn temp() -> Temp {
        let path = std::env::temp_dir().join(format!(
            "boreas-v3-material-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Temp(path)
    }
    #[test]
    fn material_opens_are_bounded_private_single_link_and_no_follow() {
        let base = temp();
        let key = base.0.join("identity.key");
        fs::write(&key, b"private-test-bytes").unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            read(&base.0, "identity.key", 100).unwrap(),
            b"private-test-bytes"
        );
        assert!(read(&base.0, "identity.key", 2).is_err());
        fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read(&base.0, "identity.key", 100).is_err());
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        let alias = base.0.join("alias.key");
        std::os::unix::fs::symlink(&key, &alias).unwrap();
        assert!(read(&base.0, "alias.key", 100).is_err());
        fs::remove_file(&alias).unwrap();
        fs::hard_link(&key, &alias).unwrap();
        assert!(read(&base.0, "identity.key", 100).is_err());
        fs::remove_file(&alias).unwrap();
        let public = base.0.join("self.signed");
        fs::write(&public, b"public-original").unwrap();
        fs::set_permissions(&public, fs::Permissions::from_mode(0o644)).unwrap();
        read(&base.0, "self.signed", 100).unwrap();
        assert!(read(&base.0, "../self.signed", 100).is_err());
        let real = base.0.join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(real.join("self.signed"), b"test").unwrap();
        std::os::unix::fs::symlink(&real, base.0.join("redirect")).unwrap();
        assert!(read(&base.0.join("redirect"), "self.signed", 100).is_err());
        fs::set_permissions(&base.0, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(read(&base.0, "self.signed", 100).is_err());
        fs::set_permissions(&base.0, fs::Permissions::from_mode(0o700)).unwrap();
    }
}
