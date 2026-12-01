//! Self-only public bootstrap, separate from status-only RecoveryControl.
//! Retrieval yields untrusted original evidence, never a PeerIdentity/session.
//! Receiver must durably ingest under its local pin/policy, then acquire a
//! current CorePeer before starting an authenticated directory exchange.
use super::control_wire::{ObjectKind, RawObject, MAX_OBJECT_BYTES};
use crate::{TunnelError, resource::{Admission, ByteCredit}, runtime::PublicTransportClient,
    tls::OuterTlsConnector, ws_endpoint::WsEndpointResolver};
use std::{io, net::TcpStream, time::Instant};
pub mod server;
pub mod sync;
pub use sync::{BootstrapSync, BootstrapCounters};
pub use server::{BootstrapOwner, BootstrapTransport};
const MAGIC: &[u8; 16] = b"BOREASBOOTSTRAP\x01";
pub const MAX_RESPONSE_BYTES: usize = 4 * MAX_OBJECT_BYTES + 16 + 4 * 5;
pub const BUFFER_BUDGET: usize = 2 * MAX_RESPONSE_BYTES + crate::runtime::CONNECTION_BUFFER_BUDGET;
const KINDS: [ObjectKind; 4] = [ObjectKind::Identity, ObjectKind::Membership, ObjectKind::Endpoint, ObjectKind::Status];
fn invalid() -> io::Error { io::Error::new(io::ErrorKind::InvalidData, "invalid self bootstrap bundle") }
/// Exactly one Core identity and its root membership/endpoint plus public
/// status. Fields are private to prevent bypassing bounded self-only checks.
/// This type is deliberately NOT a verified authorization token.
pub struct BootstrapBundle {
    objects: Vec<RawObject>,
    core: u8,
    node: u16,
    _credit: Option<ByteCredit>,
}
impl BootstrapBundle {
    pub fn new(mut objects: Vec<RawObject>) -> io::Result<Self> {
        if objects.len() != KINDS.len() { return Err(invalid()); }
        objects.sort_by_key(|object| object.kind as u8);
        // Deterministic wire order is identity, membership, endpoint, status.
        let mut sorted = Vec::with_capacity(4);
        for kind in KINDS {
            let index = objects.iter().position(|o| o.kind == kind).ok_or_else(invalid)?;
            let object = objects.remove(index);
            if object.bytes.is_empty() || object.bytes.len() > MAX_OBJECT_BYTES { return Err(invalid()); }
            sorted.push(object);
        }
        use boreas_proto::{messages::SignedObject, objects::{self, ObjectBody, NodeRole}, node_directory::{Envelope, Membership, Endpoints, MEMBERSHIP_TYPE, ENDPOINT_TYPE}};
        let identity = SignedObject::decode(&sorted[0].bytes).map_err(|_| invalid())?;
        let identity = objects::decode_tbs(&identity.raw_tbs).map_err(|_| invalid())?;
        let ObjectBody::NodeIdentity(node) = &identity.body else { return Err(invalid()); };
        if node.role != NodeRole::Core || !(1..=16).contains(&node.home_core_id)
            || node.node_id != (((u16::from(node.home_core_id) - 1) << 8) | 1) { return Err(invalid()); }
        let envelope = Envelope::decode(&sorted[1].bytes).map_err(|_| invalid())?;
        if envelope.kind != MEMBERSHIP_TYPE { return Err(invalid()); }
        let membership = Membership::decode(&envelope.tbs).map_err(|_| invalid())?;
        let envelope = Envelope::decode(&sorted[2].bytes).map_err(|_| invalid())?;
        if envelope.kind != ENDPOINT_TYPE { return Err(invalid()); }
        let endpoint = Endpoints::decode(&envelope.tbs).map_err(|_| invalid())?;
        let original = SignedObject::decode(&sorted[0].bytes).map_err(|_| invalid())?;
        let hash = openssl::sha::sha256(&original.raw_tbs);
        if endpoint.net != identity.net_id || membership.net != identity.net_id
            || endpoint.policy != membership.policy || endpoint.core != node.home_core_id
            || endpoint.identity_generation != node.identity_generation || endpoint.identity_hash != hash
            || !membership.members.iter().any(|member| member.core == endpoint.core
                && member.identity_generation == node.identity_generation && member.identity_hash == hash) {
            return Err(invalid());
        }
        let status = SignedObject::decode(&sorted[3].bytes).map_err(|_| invalid())?;
        let status = objects::decode_tbs(&status.raw_tbs).map_err(|_| invalid())?;
        if status.net_id != identity.net_id || !matches!(status.body, ObjectBody::StatusSnapshot(_)) { return Err(invalid()); }
        let (core, node) = (node.home_core_id, node.node_id);
        Ok(Self { objects: sorted, core, node, _credit: None })
    }
    pub fn from_authority(
        authority: &super::authority::AuthorityService,
        local_node_id: u16,
        utc: u64,
        mono: Instant,
    ) -> Result<Self, TunnelError> {
        use crate::directory::{DirectoryKey, DirectoryObjectKind};
        let epoch = authority.identities().snapshot().into_iter()
            .find(|epoch| epoch.identity().node_id() == local_node_id)
            .ok_or(TunnelError::Poisoned)?;
        let record = authority.directory().directory().get(DirectoryKey {
            kind: DirectoryObjectKind::NodeIdentity, subject: local_node_id,
        }).ok_or(TunnelError::Poisoned)?;
        let membership = authority.membership(utc)?;
        let endpoint = authority.current_endpoints(&epoch, utc, mono)?;
        let proof = boreas_pki::node_directory::verify_core_peer(
            &record.payload, authority.directory().verifier().trust(), membership,
            endpoint, &authority.policy(), authority.status(), utc, mono,
        ).map_err(|_| TunnelError::Poisoned)?;
        proof.check_current(utc, mono).map_err(|_| TunnelError::Poisoned)?;
        let status = authority.status().relayable_snapshot_original().ok_or(TunnelError::Poisoned)?;
        Ok(Self::new(vec![
            RawObject { kind: ObjectKind::Identity, bytes: record.payload.clone() },
            RawObject { kind: ObjectKind::Membership, bytes: membership.raw().to_vec() },
            RawObject { kind: ObjectKind::Endpoint, bytes: endpoint.raw().to_vec() },
            RawObject { kind: ObjectKind::Status, bytes: status.to_vec() },
        ])?)
    }
    pub fn objects(&self) -> &[RawObject] { &self.objects }
    /// Untrusted hint until pinned durable verification succeeds.
    pub fn core_id(&self) -> u8 { self.core }
    pub fn node_id(&self) -> u16 { self.node }
    pub(crate) fn encoded_len(&self) -> usize { 16 + self.objects.iter().map(|o| 5 + o.bytes.len()).sum::<usize>() }
    fn write(&self, io: &mut dyn crate::stream::Duplex) -> io::Result<()> {
        io.write_all(MAGIC)?;
        for object in &self.objects {
            io.write_all(&[object.kind as u8])?;
            io.write_all(&(object.bytes.len() as u32).to_be_bytes())?;
            io.write_all(&object.bytes)?;
        }
        io.flush()
    }
    fn read(io: &mut dyn crate::stream::Duplex) -> io::Result<Self> {
        let mut magic = [0; 16]; io.read_exact(&mut magic)?;
        if &magic != MAGIC { return Err(invalid()); }
        let mut objects = Vec::with_capacity(4);
        for expected in KINDS {
            let mut header = [0; 5]; io.read_exact(&mut header)?;
            if header[0] != expected as u8 { return Err(invalid()); }
            let n = u32::from_be_bytes(header[1..].try_into().map_err(|_| invalid())?) as usize;
            if n == 0 || n > MAX_OBJECT_BYTES { return Err(invalid()); }
            let mut bytes = vec![0; n]; io.read_exact(&mut bytes)?;
            objects.push(RawObject { kind: expected, bytes });
        }
        Self::new(objects)
    }
}
/// Dedicated public retrieval; never needs an expected Core or a PQ SPKI.
/// WSS authenticates only its HTTPS origin; signed originals authenticate Core.
pub struct BootstrapClient { transport: PublicTransportClient }
impl BootstrapClient {
    pub fn direct() -> Self { Self { transport: PublicTransportClient::new(None) } }
    pub fn wss(outer: Box<dyn OuterTlsConnector>) -> Self { Self { transport: PublicTransportClient::new(Some(outer)) } }
    pub fn with_endpoint_resolver(mut self, resolver: Box<dyn WsEndpointResolver>) -> Self { self.transport.resolver(resolver); self }
    pub fn with_socket_observer(mut self, observer: impl Fn(&TcpStream) -> io::Result<()> + Send + Sync + 'static) -> Self { self.transport.observer(observer); self }
    pub fn fetch(&self, url: &str, deadline: Instant, admission: &Admission) -> Result<BootstrapBundle, TunnelError> {
        let _handshake = admission.reserve_handshake()?;
        let credit = admission.reserve_bytes(BUFFER_BUDGET)?;
        let mut bundle = self.transport.transaction(url, deadline, |io| {
            io.write_all(MAGIC)?; io.flush()?;
            Ok(BootstrapBundle::read(io)?)
        })?;
        bundle._credit = Some(credit);
        Ok(bundle)
    }
}
fn serve(io: &mut dyn crate::stream::Duplex, bundle: &BootstrapBundle) -> Result<(), TunnelError> {
    let mut magic = [0; 16]; io.read_exact(&mut magic)?;
    if &magic != MAGIC { return Err(invalid().into()); }
    bundle.write(io)?; Ok(())
}
#[cfg(test)] mod tests;
