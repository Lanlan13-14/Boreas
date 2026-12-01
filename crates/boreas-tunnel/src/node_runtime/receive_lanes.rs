//! Edge-initiated receive lanes: Core never needs to dial an Edge behind NAT.
//! A lane is one dedicated authenticated hop. Taking it consumes it; an
//! attachment change closes old idle lanes instead of migrating their state.
use crate::{
    directory::{DirectoryIngest, VersionKey, pki_verifier::PkiObjectVerifier},
    session::EstablishedSession,
};
use boreas_crypto::NodeRole;
use boreas_pki::status_store::{AuthenticatedPeer, StatusStore};
use std::{
    collections::{BTreeMap, VecDeque},
    net::{Shutdown, TcpStream},
    time::{Duration, Instant},
};

pub const MAX_RECEIVE_LANES: usize = 64;
pub const MAX_RECEIVE_LANES_PER_EDGE: usize = 2;
/// Lanes are replaced before the CDN idle boundary; no indefinite idle claim.
pub const RECEIVE_LANE_LIFETIME: Duration = Duration::from_secs(60);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LaneError {
    Authorization,
    Limit,
    Io,
    Expired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AttachmentEpoch {
    net_id: [u8; 16],
    node: u16,
    identity_generation: u64,
    core: u16,
    core_identity_generation: u64,
    attachment_generation: u64,
    hash: [u8; 32],
}
impl AttachmentEpoch {
    /// The session supplies real authenticated identity facts, never a wire
    /// NodeID or a caller-supplied TOML role. Lease signatures, identity expiry,
    /// conflict and current durable status are all joined before admission.
    pub fn capture(
        session: &EstablishedSession,
        directory: &DirectoryIngest<PkiObjectVerifier>,
        status: &StatusStore,
        utc: u64,
        mono: Instant,
    ) -> Result<Self, LaneError> {
        let edge = session.peer();
        let core = session.local();
        if edge.role != NodeRole::Edge || core.role != NodeRole::Core || edge.net_id != core.net_id
        {
            return Err(LaneError::Authorization);
        }
        let subject = AuthenticatedPeer::new(edge.net_id, edge.node_id, edge.identity_generation)
            .ok_or(LaneError::Authorization)?;
        let target = AuthenticatedPeer::new(core.net_id, core.node_id, core.identity_generation)
            .ok_or(LaneError::Authorization)?;
        let lease = directory
            .usable_attachment_lease(status, &subject, &target, utc, mono)
            .map_err(|_| LaneError::Authorization)?
            .ok_or(LaneError::Authorization)?;
        if lease.target_core_id.map(u16::from) != Some((core.node_id >> 8) + 1) {
            return Err(LaneError::Authorization);
        }
        let VersionKey::AttachmentLease {
            identity_generation,
            attach_generation,
        } = lease.version
        else {
            return Err(LaneError::Authorization);
        };
        if identity_generation != edge.identity_generation {
            return Err(LaneError::Authorization);
        }
        let envelope=boreas_proto::messages::SignedObject::decode(&lease.payload).map_err(|_|LaneError::Authorization)?;
        let object=boreas_proto::objects::decode_tbs(&envelope.raw_tbs).map_err(|_|LaneError::Authorization)?;
        let(epoch,started)=boreas_proto::objects::attachment_circuit_epoch(&object).map_err(|_|LaneError::Authorization)?;
        if epoch>attach_generation{return Err(LaneError::Authorization);}
        let mut binding=epoch.to_be_bytes().to_vec();binding.extend_from_slice(&started.to_be_bytes());binding.extend_from_slice(&identity_generation.to_be_bytes());binding.extend_from_slice(&core.node_id.to_be_bytes());
        Ok(Self {
            net_id: edge.net_id,
            node: edge.node_id,
            identity_generation,
            core: core.node_id,
            core_identity_generation: core.identity_generation,
            attachment_generation: epoch,
            hash: openssl::sha::sha256(&binding),
        })
    }
    pub fn node_id(&self) -> u16 {
        self.node
    }
}

pub struct ReceiveLane {
    session: Option<EstablishedSession>,
    socket: TcpStream,
    epoch: AttachmentEpoch,
    expires: Instant,
    credits: Option<(crate::resource::ConnectionCredit, crate::resource::ByteCredit)>,
}
impl ReceiveLane {
    pub fn epoch(&self) -> AttachmentEpoch {
        self.epoch
    }
    pub fn into_accepted(mut self) -> Result<(crate::AcceptedSession, TcpStream), LaneError> {
        let socket = self.socket.try_clone().map_err(|_| LaneError::Io)?;
        let (credit, buffer_credit) = self.credits.take().ok_or(LaneError::Authorization)?;
        let session = self.session.take().ok_or(LaneError::Expired)?;
        Ok((crate::AcceptedSession { session, credit, buffer_credit }, socket))
    }
    pub fn into_parts(mut self) -> Result<(EstablishedSession, TcpStream), LaneError> {
        // Clone before transferring session ownership: descriptor exhaustion
        // fails closed and Drop still cancels the unclaimed original lane.
        let socket = self.socket.try_clone().map_err(|_| LaneError::Io)?;
        let session = self.session.take().ok_or(LaneError::Expired)?;
        Ok((session, socket))
    }
}
impl Drop for ReceiveLane {
    fn drop(&mut self) {
        if self.session.is_some() {
            let _ = self.socket.shutdown(Shutdown::Both);
        }
    }
}

#[derive(Default)]
pub struct ReceiveLanes {
    lanes: BTreeMap<u16, VecDeque<ReceiveLane>>,
}
impl ReceiveLanes {
    pub fn len(&self) -> usize {
        self.lanes.values().map(VecDeque::len).sum()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn register(
        &mut self,
        session: EstablishedSession,
        socket: TcpStream,
        directory: &DirectoryIngest<PkiObjectVerifier>,
        status: &StatusStore,
        utc: u64,
        now: Instant,
    ) -> Result<AttachmentEpoch, LaneError> {
        let result = (|| {
            let epoch = AttachmentEpoch::capture(&session, directory, status, utc, now)?;
            if self.len() >= MAX_RECEIVE_LANES
                || self
                    .lanes
                    .get(&epoch.node)
                    .is_some_and(|q| q.len() >= MAX_RECEIVE_LANES_PER_EDGE)
            {
                return Err(LaneError::Limit);
            }
            Ok(epoch)
        })();
        let epoch = match result {
            Ok(epoch) => epoch,
            Err(error) => {
                let _ = socket.shutdown(Shutdown::Both);
                return Err(error);
            }
        };
        self.lanes
            .entry(epoch.node)
            .or_default()
            .push_back(ReceiveLane {
                session: Some(session),
                socket,
                epoch,
                expires: now + RECEIVE_LANE_LIFETIME,
                credits: None,
            });
        Ok(epoch)
    }
    /// Production admission retains both quotas through idle and claimed life.
    pub fn register_accepted(&mut self, accepted: crate::AcceptedSession, socket: TcpStream, directory: &DirectoryIngest<PkiObjectVerifier>, status: &StatusStore, utc: u64, now: Instant) -> Result<AttachmentEpoch, LaneError> {
        let crate::AcceptedSession { session, credit, buffer_credit } = accepted;
        let epoch = self.register(session, socket, directory, status, utc, now)?;
        self.lanes.get_mut(&epoch.node).and_then(|lanes| lanes.back_mut()).ok_or(LaneError::Expired)?.credits = Some((credit, buffer_credit));
        Ok(epoch)
    }
    /// Full revalidation on every owner turn and immediately before claim.
    pub fn refresh(
        &mut self,
        directory: &DirectoryIngest<PkiObjectVerifier>,
        status: &StatusStore,
        utc: u64,
        now: Instant,
    ) {
        self.lanes.retain(|_, lanes| {
            lanes.retain(|lane| {
                now < lane.expires
                    && lane.session.as_ref().is_some_and(|session| {
                        AttachmentEpoch::capture(session, directory, status, utc, now).ok()
                            == Some(lane.epoch)
                    })
            });
            !lanes.is_empty()
        });
    }
    pub fn take(
        &mut self,
        node: u16,
        directory: &DirectoryIngest<PkiObjectVerifier>,
        status: &StatusStore,
        utc: u64,
        now: Instant,
    ) -> Option<ReceiveLane> {
        self.refresh(directory, status, utc, now);
        let lane = self.lanes.get_mut(&node)?.pop_front();
        if self.lanes.get(&node).is_some_and(VecDeque::is_empty) {
            self.lanes.remove(&node);
        }
        lane
    }
    pub fn clear(&mut self) {
        self.lanes.clear();
    }
}
