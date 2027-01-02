#![cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]

// Production Core<->Core relay controller (Task B).
//
// One dedicated thread per peer Core owns a `BusinessRuntime` over a
// `RelayLeg` queue endpoint (the proven Edge-session pump: PQ handshake
// worker, per-packet PacketAuthority, batch seal/open). The CoreRouter
// (data-plane threads) talks to this controller only through bounded mpsc
// channels + Wake:
//
//   router --(plaintext packet)--> controller --seal(PQ)--> peer Core
//   peer Core --open(PQ)--> controller --(plaintext)--> router --> exact Edge
//
// Per-packet gate (`RelayPacketAuthority`): signed grant ranges/validity,
// live directory owner + directory validity at now, revocation fence
// (`RelayGate`), freshness. The REVOKE session path is untouched: relay
// exchanges are classified by granted classes (BUSINESS granted, REVOKE
// not) and admitted only with a verified grant.
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use boreas_tunnel::v4_admission::{
    AdmissionGuard, AuthEpoch, CapabilitySet, Class, MonoTime, RelayGrant, VerifiedChannel,
};
use boreas_tunnel::v4_business_crypto::BusinessCrypto;
use boreas_tunnel::v4_business_runtime::BusinessRuntime;
use boreas_tunnel::v4_business_session::BusinessSession;
use boreas_tunnel::v4_hello_exchange::VerifiedHelloExchange;
use boreas_tunnel::v4_relay_leg::RelayLeg;
use boreas_tunnel::v4_session_policy::LocalCoreTarget;
use boreas_tunnel::ws::WsKeepaliveInterval;
use std::num::{NonZeroU8, NonZeroU64};

use super::business_live::{BusinessFreshnessGate, LiveFence, Wake};
use super::core_relay_runtime::{CoreRelayRuntime, RelayPacketAuthority};

pub const RELAY_CHANNEL_CAP: usize = 1024;
pub const RELAY_MTU: usize = super::linux_net::MAX_LINUX_TUN_MTU;

/// Shared live gate for relay packets: revocation fence + freshness.
/// `revoke()` is called by the revocation owner / directory applier;
/// packets then fail closed inside the authority.
#[derive(Clone)]
pub struct RelayGate {
    pub live: Arc<AtomicBool>,
}
impl RelayGate {
    pub fn new() -> Self {
        Self {
            live: Arc::new(AtomicBool::new(false)),
        }
    }
    pub fn revoke(&self) {
        self.live.store(false, Ordering::SeqCst);
    }
    pub fn restore(&self) {
        self.live.store(true, Ordering::SeqCst);
    }
    pub fn is_live(&self) -> bool {
        self.live.load(Ordering::SeqCst)
    }
}

/// Admission guard for a Core relay session. All authority facts
/// (peer core/generation, auth epoch, policy epoch) come from the
/// validated grant + the exchange peer, never from bare integers.
pub fn relay_guard(
    grant: &boreas_pki::v4_core_relay::VerifiedCoreRelayGrant,
    peer_generation: u64,
    guard_valid_until_mono_ms: u64,
) -> Result<AdmissionGuard, String> {
    // Mono ms domain; caller converts (grant.expires_us - now_us)/1000.
    let b = grant.body();
    let epoch = AuthEpoch::from_raw(b.auth_epoch).ok_or("bad relay auth epoch")?;
    let peer_core = NonZeroU8::new(b.peer_core).ok_or("bad peer core")?;
    let policy_epoch = NonZeroU64::new(b.policy_epoch).ok_or("bad grant policy epoch")?;
    if NonZeroU64::new(peer_generation).is_none() {
        return Err("bad peer generation".into());
    }
    let until = MonoTime::from_millis(guard_valid_until_mono_ms.max(1));
    let channel = VerifiedChannel::from_verified_access(
        Class::Core {
            core_id: peer_core,
            generation: NonZeroU64::new(peer_generation).unwrap(),
        },
        epoch,
        CapabilitySet::from_bits(CapabilitySet::RELAY.bits() | CapabilitySet::CONTROL.bits())
            .map_err(|_| "bad relay capabilities")?,
        until,
    )
    .map_err(|_| "relay channel refused")?;
    let mut guard = AdmissionGuard::new(channel);
    guard
        .install_relay(
            RelayGrant {
                auth_epoch: epoch,
                policy_epoch,
                valid_until: until,
            },
            MonoTime::from_millis(0),
        )
        .map_err(|_| "relay grant install refused")?;
    Ok(guard)
}

/// Controller handle held by the control plane.
pub struct RelayController {
    out_tx: mpsc::SyncSender<Vec<u8>>,
    in_rx: mpsc::Receiver<Vec<u8>>,
    pub wake: Arc<Wake>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl RelayController {
    /// Adopt an authenticated relay exchange (accept or dial path).
    /// `initiator_open` is Some when this side must open the BUSINESS
    /// stream; on the responder side the runtime adopts it from the Open
    /// event automatically.
    ///
    /// Initialization contract (avoids the startup race): the control-plane
    /// owner MUST, after its own real re-verification (synchronized +
    /// directory + grant expiry + revocation fence), call
    /// `set_peer_alive(peer, true)` and `gate.restore()` BEFORE invoking
    /// this — because `BusinessRuntime::new` synchronously checks
    /// `authority.current`, which requires both. On adoption failure the
    /// owner rolls both back (`set_peer_alive(peer,false)`, and clears the
    /// controllers map entry). This function itself never restores the gate.
    ///
    #[allow(clippy::too_many_arguments)]
    pub fn adopt_exchange(
        peer_core: u8,
        peer_generation: u64,
        exchange: VerifiedHelloExchange,
        crypto: Arc<BusinessCrypto>,
        runtime: Arc<std::sync::Mutex<CoreRelayRuntime>>,
        gate: RelayGate,
        wake: Arc<Wake>,
        grant: &boreas_pki::v4_core_relay::VerifiedCoreRelayGrant,
        overlay: boreas_pki::OverlayPrefix,
        guard_valid_until_mono_ms: u64,
        epoch: Instant,
        initiator_open: Option<boreas_proto::v4::open::StreamOpen>,
        target_node: u16,
    ) -> Result<Self, String> {
        let guard = relay_guard(grant, peer_generation, guard_valid_until_mono_ms)?;
        let target = LocalCoreTarget::from_verified(target_node).ok_or("bad relay target")?;
        let session = BusinessSession::new(
            exchange,
            guard,
            target,
            WsKeepaliveInterval::new(30).map_err(|_| "keepalive")?,
            1,
            2,
        )
        .map_err(|e| format!("relay session: {e:?}"))?;

        // The gate is NOT forced live here: the control-plane owner calls
        // `restore()` only after re-verifying synchronized + directory +
        // grant freshness for this exact peer (never on adoption alone, so
        // a stale restore can never resurrect a revoked leg). The pump's
        // per-packet authority re-checks all of it anyway.
        let (out_tx, out_rx) = mpsc::sync_channel::<Vec<u8>>(RELAY_CHANNEL_CAP);
        let (in_tx, in_rx) = mpsc::sync_channel::<Vec<u8>>(RELAY_CHANNEL_CAP);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_t = stop.clone();
        let gate_t = gate.clone();
        let wake_t = wake.clone();
        let thread = std::thread::Builder::new()
            .name(format!("boreas-relay-{peer_core}"))
            .spawn(move || {
                RelayPump {
                    peer_core,
                    overlay,
                    session,
                    crypto,
                    runtime,
                    gate: gate_t,
                    out_rx,
                    in_tx,
                    wake: wake_t,
                    stop: stop_t,
                    epoch,
                    initiator_open,
                }
                .run();
            })
            .map_err(|_| "spawn relay pump".to_owned())?;
        Ok(Self {
            out_tx,
            in_rx,
            wake,
            stop,
            thread: Some(thread),
        })
    }

    /// Router side: queue one plaintext packet for this peer (bounded).
    pub fn send_to_peer(&self, packet: Vec<u8>) -> Result<(), String> {
        self.out_tx
            .try_send(packet)
            .map_err(|e| format!("relay queue: {e}"))?;
        self.wake.notify();
        Ok(())
    }

    /// Router side: drain decrypted packets for exact Edge delivery.
    pub fn take_from_peer(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while let Ok(p) = self.in_rx.try_recv() {
            out.push(p);
        }
        out
    }

    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.wake.notify();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }

    /// True once the pump thread has exited (gate revoked upstream or a
    /// transport/authorization failure). The owner reaps such controllers
    /// and may retry the dial; a live controller never reports stopped.
    pub fn pump_finished(&self) -> bool {
        self.thread.as_ref().is_none_or(|t| t.is_finished())
    }
}

impl Drop for RelayController {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.wake.notify();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

struct RelayPump {
    peer_core: u8,
    overlay: boreas_pki::OverlayPrefix,
    session: BusinessSession,
    crypto: Arc<BusinessCrypto>,
    runtime: Arc<std::sync::Mutex<CoreRelayRuntime>>,
    gate: RelayGate,
    out_rx: mpsc::Receiver<Vec<u8>>,
    in_tx: mpsc::SyncSender<Vec<u8>>,
    wake: Arc<Wake>,
    stop: Arc<AtomicBool>,
    epoch: Instant,
    initiator_open: Option<boreas_proto::v4::open::StreamOpen>,
}

impl RelayPump {
    fn run(self) {
        let Self {
            peer_core,
            overlay,
            session,
            crypto,
            runtime,
            gate,
            out_rx,
            in_tx,
            wake,
            stop,
            epoch,
            initiator_open,
        } = self;
        let leg = RelayLeg::new();
        let destination = boreas_pki::expected_vip_in(overlay, peer_core, 1, boreas_pki::NodeRole::Core)
            .map(std::net::Ipv4Addr::from)
            .unwrap_or(std::net::Ipv4Addr::UNSPECIFIED);
        let authority = RelayPacketAuthority::new(runtime.clone(), peer_core, gate.clone());
        struct GateAdapter {
            live: Arc<AtomicBool>,
        }
        impl BusinessFreshnessGate for GateAdapter {
            fn is_current(&self) -> bool {
                self.live.load(Ordering::SeqCst)
            }
        }
        let fence = LiveFence::new(Arc::new(GateAdapter {
            live: gate.live.clone(),
        }));
        // NOTE: the control-plane owner sets `peer_alive=true` and restores the
        // gate BEFORE spawning this pump (it re-verified synchronized +
        // directory + grant + fence), so `BusinessRuntime::new`'s synchronous
        // authority check sees a live leg deterministically. A failure here is
        // THIS peer's failure only: it must never revoke the shared gate and
        // kill every other peer's pump.
        let mut rt = match BusinessRuntime::new(
            session,
            leg.clone(),
            authority,
            fence,
            crypto,
            destination,
            RELAY_MTU,
        ) {
            Ok(rt) => rt,
            Err(_) => {
                if let Ok(mut g) = runtime.lock() {
                    g.set_peer_alive(peer_core, false);
                }
                leg.close();
                wake.notify();
                return;
            }
        };
        rt.route_all_destinations();
        let mono =
            || MonoTime::from_millis(epoch.elapsed().as_millis().min(u128::from(u64::MAX)) as u64);
        if let Some(open) = initiator_open
            && rt
                .initiate(open, mono(), Instant::now() + Duration::from_secs(15))
                .is_err()
        {
            if let Ok(mut g) = runtime.lock() {
                g.set_peer_alive(peer_core, false);
            }
            rt.shutdown();
            leg.close();
            wake.notify();
            return;
        }
        let mut last_drain = Instant::now();
        while !stop.load(Ordering::SeqCst) && gate.is_live() {
            // Router -> leg.
            while let Ok(pkt) = out_rx.try_recv() {
                if leg.push_to_peer(pkt).is_err() {
                    break;
                }
            }
            match rt.tick(mono(), Instant::now() + Duration::from_secs(15)) {
                Ok(_) => {}
                Err(_) => break,
            }
            // Leg -> router (throttle channel fills).
            if last_drain.elapsed() >= Duration::from_millis(1) {
                last_drain = Instant::now();
                for pkt in leg.take_from_peer(RELAY_CHANNEL_CAP) {
                    if in_tx.try_send(pkt).is_ok() {
                        wake.notify();
                    }
                }
            }
            std::thread::sleep(Duration::from_micros(200));
        }
        // This peer's leg is down. Mark ONLY this peer dead (never the shared
        // gate), then wake the owner to reap and retry.
        if let Ok(mut g) = runtime.lock() {
            g.set_peer_alive(peer_core, false);
        }
        rt.shutdown();
        leg.close();
        wake.notify();
    }
}
