//! Current signed Core graph and endpoint attachment route permits.
//! Locators and TOML neighbor lists are never membership or path authority.
use crate::{
    VerifiedNodeIdentity,
    directory::{
        DirectoryIngest, DirectoryKey, DirectoryObjectKind, VersionKey,
        pki_verifier::PkiObjectVerifier,
    },
};
use boreas_crypto::NodeRole;
use boreas_pki::{
    VerifiedNetworkContext,
    status_store::{AuthenticatedPeer, FreshStatus, PeerRevocation, StatusStore},
};
use boreas_proto::objects::{CoreLsa, ObjectBody};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

const MAX_CORES: usize = 16;
const MAX_ROUTE_CORES: usize = 4;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteError {
    Identity,
    Status,
    Pending,
    Conflict,
    NoRoute,
    Limit,
}

struct Core {
    identity: VerifiedNodeIdentity,
    identity_hash: [u8; 32],
    lsa_hash: [u8; 32],
    lsa: CoreLsa,
}
/// A point-in-time view constructed only by real signature verification. It
/// does not survive directory/status updates: use `RoutePermit::revalidate`.
pub struct CurrentGraph {
    policy: VerifiedNetworkContext,
    cores: BTreeMap<u8, Core>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
struct EndpointEpoch {
    identity: VerifiedNodeIdentity,
    identity_hash: [u8; 32],
    attachment: Option<VersionKey>,
}
/// No unchecked constructor. Exact identity and attachment epochs are captured
/// before any circuit is installed; a changed epoch requires a fresh circuit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoutePermit {
    source: EndpointEpoch,
    destination: EndpointEpoch,
    cores: Vec<(u8, [u8; 32], [u8; 32])>,
    hops: u8,
}

fn slot(identity: &VerifiedNodeIdentity) -> Result<AuthenticatedPeer, RouteError> {
    AuthenticatedPeer::new(
        identity.net_id(),
        identity.node_id(),
        identity.identity_generation(),
    )
    .ok_or(RouteError::Identity)
}
fn check_identity(
    identity: &VerifiedNodeIdentity,
    policy: &VerifiedNetworkContext,
    fresh: &FreshStatus<'_>,
    utc: u64,
) -> Result<(), RouteError> {
    if identity.net_id() != policy.net_id()
        || utc < identity.not_before()
        || utc >= identity.expires()
        || utc < policy.validity().0
        || utc >= policy.validity().1
    {
        return Err(RouteError::Identity);
    }
    let peer = slot(identity)?;
    if fresh
        .identity_revoked(&peer)
        .map_err(|_| RouteError::Status)?
        || fresh.core_revoked(&peer).map_err(|_| RouteError::Status)?
    {
        return Err(RouteError::Identity);
    }
    match fresh.peer_revocation(&peer) {
        PeerRevocation::Verified(state) if !state.sessions_revoked() => Ok(()),
        _ => Err(RouteError::Status),
    }
}
fn verified_identity(
    directory: &mut DirectoryIngest<PkiObjectVerifier>,
    node: u16,
    policy: &VerifiedNetworkContext,
    utc: u64,
) -> Result<(VerifiedNodeIdentity, [u8; 32]), RouteError> {
    let record = directory
        .directory()
        .get(DirectoryKey {
            kind: DirectoryObjectKind::NodeIdentity,
            subject: node,
        })
        .ok_or(RouteError::Pending)?;
    let raw = record.payload.clone();
    let expected = record.content_hash;
    let verified = directory
        .verifier_mut()
        .trust_mut()
        .verify_and_authorize(&raw, utc)
        .map_err(|_| RouteError::Identity)?;
    if verified.object_id() != expected {
        return Err(RouteError::Conflict);
    }
    let identity = VerifiedNodeIdentity::from_verified_object(&verified, policy)
        .map_err(|_| RouteError::Identity)?;
    if identity.node_id() != node {
        return Err(RouteError::Identity);
    }
    Ok((identity, expected))
}

impl CurrentGraph {
    /// `allowed` must come from the verified offline membership manifest, not a
    /// remote advertisement. Unknown/stale vertices remain pending rather than
    /// killing the independent control owner or admitting business.
    pub fn load(
        directory: &mut DirectoryIngest<PkiObjectVerifier>,
        status: &mut StatusStore,
        policy: VerifiedNetworkContext,
        allowed: &[VerifiedNodeIdentity],
        utc: u64,
        mono: Instant,
    ) -> Result<Self, RouteError> {
        if allowed.len() > MAX_CORES {
            return Err(RouteError::Limit);
        }
        let utc = status
            .observe_trusted_utc(utc)
            .map_err(|_| RouteError::Status)?;
        let fresh = status
            .current_fresh(utc, mono)
            .map_err(|_| RouteError::Status)?;
        let mut seen = BTreeSet::new();
        let mut cores = BTreeMap::new();
        for member in allowed {
            if member.role() != NodeRole::Core {
                return Err(RouteError::Identity);
            }
            let id = u8::try_from((member.node_id() >> 8) + 1).map_err(|_| RouteError::Identity)?;
            if !(1..=16).contains(&id) || !seen.insert(id) {
                return Err(RouteError::Identity);
            }
            let (identity, identity_hash) =
                match verified_identity(directory, member.node_id(), &policy, utc) {
                    Ok(value) => value,
                    Err(RouteError::Pending | RouteError::Identity) => continue,
                    Err(error) => return Err(error),
                };
            if identity != *member || check_identity(&identity, &policy, &fresh, utc).is_err() {
                continue;
            }
            let Some(record) = directory.directory().get(DirectoryKey {
                kind: DirectoryObjectKind::CoreLsa,
                subject: u16::from(id),
            }) else {
                continue;
            };
            let (raw, hash) = (record.payload.clone(), record.content_hash);
            let verified = match directory
                .verifier_mut()
                .trust_mut()
                .verify_core_lsa(&raw, id, utc)
            {
                Ok(value) => value,
                Err(_) => continue,
            };
            if verified.object_id() != hash {
                return Err(RouteError::Conflict);
            }
            let ObjectBody::CoreLsa(lsa) = &verified.object().body else {
                return Err(RouteError::Identity);
            };
            if lsa.core_generation != identity.identity_generation() {
                continue;
            }
            cores.insert(
                id,
                Core {
                    identity,
                    identity_hash,
                    lsa_hash: hash,
                    lsa: lsa.clone(),
                },
            );
        }
        Ok(Self { policy, cores })
    }

    fn edge(&self, a: u8, b: u8) -> Option<(u64, u64)> {
        let lookup = |from, to| {
            self.cores
                .get(&from)?
                .lsa
                .neighbors
                .iter()
                .find(|n| n.peer_core_id == to && n.loss_ppm < 1_000_000)
                .map(|n| (u64::from(n.loss_ppm), u64::from(n.rtt_p50_ms)))
        };
        let (al, ar) = lookup(a, b)?;
        let (bl, br) = lookup(b, a)?;
        Some((al.max(bl), ar.max(br)))
    }
    fn paths(&self, source: u8, target: u8) -> Vec<Vec<u8>> {
        fn visit(graph: &CurrentGraph, target: u8, path: &mut Vec<u8>, out: &mut Vec<Vec<u8>>) {
            let from = *path.last().expect("nonempty bounded graph walk");
            if from == target {
                out.push(path.clone());
                return;
            }
            if path.len() >= MAX_ROUTE_CORES {
                return;
            }
            for next in graph.cores.keys().copied() {
                if !path.contains(&next) && graph.edge(from, next).is_some() {
                    path.push(next);
                    visit(graph, target, path, out);
                    path.pop();
                }
            }
        }
        if !self.cores.contains_key(&source) || !self.cores.contains_key(&target) {
            return Vec::new();
        }
        let mut out = Vec::new();
        visit(self, target, &mut vec![source], &mut out);
        out.sort_by_key(|path| {
            let (mut loss, mut rtt) = (0, 0);
            for pair in path.windows(2) {
                let (l, r) = self
                    .edge(pair[0], pair[1])
                    .expect("verified reciprocal path");
                loss += l;
                rtt += r;
            }
            (loss, rtt, path.len(), path.clone())
        });
        out
    }
}

impl CurrentGraph {
    fn endpoint(
        &self,
        directory: &mut DirectoryIngest<PkiObjectVerifier>,
        status: &StatusStore,
        node: u16,
        utc: u64,
        mono: Instant,
    ) -> Result<(EndpointEpoch, u8), RouteError> {
        let (identity, identity_hash) = verified_identity(directory, node, &self.policy, utc)?;
        status
            .check_active_snapshot(utc, mono)
            .map_err(|_| RouteError::Status)?;
        if utc < identity.not_before() || utc >= identity.expires() {
            return Err(RouteError::Identity);
        }
        match status.peer_revocation(&slot(&identity)?) {
            PeerRevocation::Verified(state) if !state.sessions_revoked() => (),
            _ => return Err(RouteError::Status),
        }
        if identity.role() == NodeRole::Core {
            let id = ((node >> 8) + 1) as u8;
            if self
                .cores
                .get(&id)
                .is_none_or(|core| core.identity != identity)
            {
                return Err(RouteError::NoRoute);
            }
            return Ok((
                EndpointEpoch {
                    identity,
                    identity_hash,
                    attachment: None,
                },
                id,
            ));
        }
        if identity.role() != NodeRole::Edge {
            return Err(RouteError::Identity);
        }
        let subject = slot(&identity)?;
        let lease = directory
            .directory()
            .get(DirectoryKey {
                kind: DirectoryObjectKind::AttachmentLease,
                subject: node,
            })
            .ok_or(RouteError::Pending)?;
        let core = lease.target_core_id.ok_or(RouteError::Identity)?;
        let target = &self.cores.get(&core).ok_or(RouteError::NoRoute)?.identity;
        let record = directory
            .usable_attachment_lease(status, &subject, &slot(target)?, utc, mono)
            .map_err(|_| RouteError::Status)?
            .ok_or(RouteError::Pending)?;
        let signed=boreas_proto::messages::SignedObject::decode(&record.payload).map_err(|_|RouteError::Identity)?;
        let lease=boreas_proto::objects::decode_tbs(&signed.raw_tbs).map_err(|_|RouteError::Identity)?;
        let(circuit_epoch,_)=boreas_proto::objects::attachment_circuit_epoch(&lease).map_err(|_|RouteError::Identity)?;
        Ok((
            EndpointEpoch {
                identity,
                identity_hash,
                attachment: Some(VersionKey::AttachmentLease{identity_generation:subject.identity_generation(),attach_generation:circuit_epoch}),
            },
            core,
        ))
    }
    /// Plan the best current reciprocal signed Core path. Edge home Core and
    /// permanent VIP never substitute for the current co-signed attachment.
    pub fn plan(
        &self,
        directory: &mut DirectoryIngest<PkiObjectVerifier>,
        status: &mut StatusStore,
        source: u16,
        destination: u16,
        utc: u64,
        mono: Instant,
    ) -> Result<RoutePermit, RouteError> {
        if source == destination {
            return Err(RouteError::NoRoute);
        }
        let utc = status
            .observe_trusted_utc(utc)
            .map_err(|_| RouteError::Status)?;
        {
            let fresh = status
                .current_fresh(utc, mono)
                .map_err(|_| RouteError::Status)?;
            fresh.check(utc, mono).map_err(|_| RouteError::Status)?;
        }
        let (source, first) = self.endpoint(directory, status, source, utc, mono)?;
        let (destination, last) = self.endpoint(directory, status, destination, utc, mono)?;
        {
            let fresh = status
                .current_fresh(utc, mono)
                .map_err(|_| RouteError::Status)?;
            check_identity(&source.identity, &self.policy, &fresh, utc)?;
            check_identity(&destination.identity, &self.policy, &fresh, utc)?;
        }
        let path = self
            .paths(first, last)
            .into_iter()
            .next()
            .ok_or(RouteError::NoRoute)?;
        self.permit(source, destination, path)
    }
    fn permit(
        &self,
        source: EndpointEpoch,
        destination: EndpointEpoch,
        path: Vec<u8>,
    ) -> Result<RoutePermit, RouteError> {
        let extra = usize::from(source.identity.role() == NodeRole::Edge)
            + usize::from(destination.identity.role() == NodeRole::Edge);
        let hops = u8::try_from(path.len() - 1 + extra).map_err(|_| RouteError::Limit)?;
        if !(1..=crate::relay::MAX_RELAY_HOPS).contains(&hops) {
            return Err(RouteError::Limit);
        }
        let cores = path
            .into_iter()
            .map(|id| {
                let c = &self.cores[&id];
                (id, c.identity_hash, c.lsa_hash)
            })
            .collect();
        Ok(RoutePermit {
            source,
            destination,
            cores,
            hops,
        })
    }
}
impl RoutePermit {
    pub fn source(&self) -> &VerifiedNodeIdentity {
        &self.source.identity
    }
    pub fn destination(&self) -> &VerifiedNodeIdentity {
        &self.destination.identity
    }
    pub fn hops(&self) -> u8 {
        self.hops
    }
    /// Exact endpoint/attachment/path binding carried inside authenticated
    /// business opens. This digest is not authority; every receiver recreates
    /// and revalidates the permit locally before accepting it.
    pub fn business_digest(&self) -> [u8; 32] {
        let mut bytes = b"BOREAS-V3-BUSINESS-PATH\0".to_vec();
        for epoch in [&self.source, &self.destination] {
            bytes.extend_from_slice(&epoch.identity.node_id().to_be_bytes());
            bytes.extend_from_slice(&epoch.identity.identity_generation().to_be_bytes());
            bytes.extend_from_slice(&epoch.identity_hash);
            match epoch.attachment {
                Some(VersionKey::AttachmentLease { identity_generation, attach_generation }) => {
                    bytes.push(1); bytes.extend_from_slice(&identity_generation.to_be_bytes()); bytes.extend_from_slice(&attach_generation.to_be_bytes());
                }
                _ => bytes.push(0),
            }
        }
        for (core, identity, _) in &self.cores { bytes.push(*core); bytes.extend_from_slice(identity); }
        openssl::sha::sha256(&bytes)
    }
    pub fn path_nodes(&self) -> Vec<u16> {
        let mut nodes = vec![self.source().node_id()];
        for core in self.cores() { let node = u16::from(core - 1) * 256 + 1; if nodes.last() != Some(&node) { nodes.push(node); } }
        if nodes.last() != Some(&self.destination().node_id()) { nodes.push(self.destination().node_id()); }
        nodes
    }
    pub fn cores(&self) -> impl Iterator<Item = u8> + '_ {
        self.cores.iter().map(|c| c.0)
    }
    /// A current permit is recreated over the exact same path and epochs. A
    /// newer unrelated alternate route does not tear down a healthy circuit;
    /// a new source/destination attachment or selected signed LSA does.
    pub fn revalidate(
        &self,
        graph: &CurrentGraph,
        directory: &mut DirectoryIngest<PkiObjectVerifier>,
        status: &mut StatusStore,
        utc: u64,
        mono: Instant,
    ) -> Result<(), RouteError> {
        let utc = status
            .observe_trusted_utc(utc)
            .map_err(|_| RouteError::Status)?;
        {
            let fresh = status
                .current_fresh(utc, mono)
                .map_err(|_| RouteError::Status)?;
            fresh.check(utc, mono).map_err(|_| RouteError::Status)?;
        }
        let (source, first) =
            graph.endpoint(directory, status, self.source.identity.node_id(), utc, mono)?;
        let (destination, last) = graph.endpoint(
            directory,
            status,
            self.destination.identity.node_id(),
            utc,
            mono,
        )?;
        {
            let fresh = status
                .current_fresh(utc, mono)
                .map_err(|_| RouteError::Status)?;
            check_identity(&source.identity, &graph.policy, &fresh, utc)?;
            check_identity(&destination.identity, &graph.policy, &fresh, utc)?;
        }
        let path: Vec<_> = self.cores().collect();
        if path.first() != Some(&first)
            || path.last() != Some(&last)
            || path
                .windows(2)
                .any(|pair| graph.edge(pair[0], pair[1]).is_none())
        {
            return Err(RouteError::NoRoute);
        }
        let permit = graph.permit(source, destination, path)?;
        if permit.business_digest() != self.business_digest() {
            return Err(RouteError::Conflict);
        }
        Ok(())
    }
}
