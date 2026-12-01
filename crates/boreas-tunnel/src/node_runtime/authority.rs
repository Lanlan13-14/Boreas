//! Runtime authority owner joining original-byte verification, durable stores,
//! directory convergence and current hop identity publication. Remote envelopes
//! never supply trust anchors or signing keys. Membership/path authority is
//! deliberately separate from this service's hop admission capability.
use super::{
    catalog::Catalog,
    control_wire::{self, ObjectKind, Operation, RawObject},
    identity::{IdentityError, LiveIdentities},
};
use crate::{
    TunnelError,
    directory::{
        ApplyOutcome, DirectoryIngest, DirectoryObjectKind, IngestOutcome,
        pki_verifier::PkiObjectVerifier,
    },
};
use boreas_pki::{VerifiedNetworkContext, management::ManagementTrust, status_store::StatusStore};
use boreas_proto::{
    authority_revocation::RevocationClass,
    messages::SignedObject,
    objects::{self, ObjectBody},
};
use std::{io, path::Path, time::Instant};
#[derive(Debug)]
pub enum AuthorityError {
    Io(io::Error),
    State,
    Object,
    Conflict,
    Capacity,
    Status,
    Identity(IdentityError),
    Route(super::routing::RouteError),
}
impl From<io::Error> for AuthorityError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<AuthorityError> for TunnelError {
    fn from(_: AuthorityError) -> Self {
        TunnelError::Poisoned
    }
}
/// Own on a dedicated control thread or behind a control-only mutex, never
/// lock it from per-packet data-plane work. Persistent writes precede expose.
pub struct AuthorityService {
    policy: VerifiedNetworkContext,
    directory: DirectoryIngest<PkiObjectVerifier>,
    status: StatusStore,
    catalog: Catalog,
    identities: LiveIdentities,
    failed: bool,
    cursor: usize,
    signed: Option<super::signed_directory::SignedDirectory>,
    revision: std::sync::Arc<std::sync::atomic::AtomicU64>,
}
fn typed(object: &RawObject) -> Result<(), AuthorityError> {
    match object.kind {
        ObjectKind::Identity | ObjectKind::Lsa | ObjectKind::Attachment | ObjectKind::Status => {
            let signed = SignedObject::decode(&object.bytes).map_err(|_| AuthorityError::Object)?;
            let body = objects::decode_tbs(&signed.raw_tbs)
                .map_err(|_| AuthorityError::Object)?
                .body;
            if !matches!(
                (object.kind, body),
                (ObjectKind::Identity, ObjectBody::NodeIdentity(_))
                    | (ObjectKind::Lsa, ObjectBody::CoreLsa(_))
                    | (ObjectKind::Attachment, ObjectBody::AttachmentLease(_))
                    | (ObjectKind::Status, ObjectBody::StatusSnapshot(_))
            ) {
                return Err(AuthorityError::Object);
            }
            Ok(())
        }
        ObjectKind::IdentityRevocation | ObjectKind::CoreRevocation => Ok(()),
        ObjectKind::Membership | ObjectKind::Endpoint => {
            let envelope = boreas_proto::node_directory::Envelope::decode(&object.bytes).map_err(|_| AuthorityError::Object)?;
            let kind = if object.kind == ObjectKind::Membership { boreas_proto::node_directory::MEMBERSHIP_TYPE } else { boreas_proto::node_directory::ENDPOINT_TYPE };
            if envelope.kind != kind { return Err(AuthorityError::Object); } Ok(())
        }
        // Roots/policy updates require the independently pinned, durable
        // bootstrap path; Membership/Endpoint have their separate verifier.
        _ => Err(AuthorityError::Object),
    }
}
impl AuthorityService {
    pub fn open(
        policy: VerifiedNetworkContext,
        trust: ManagementTrust,
        mut status: StatusStore,
        path: &Path,
        owner: u32,
        utc: u64,
        mono: Instant,
    ) -> Result<Self, AuthorityError> {
        if trust.net_id() != policy.net_id() || !status.has_same_authorities(&trust) {
            return Err(AuthorityError::State);
        }
        let utc = status
            .observe_trusted_utc(utc)
            .map_err(|_| AuthorityError::Status)?;
        let (catalog, history) =
            Catalog::open(path, owner, policy.net_id(), policy.root_key_fingerprint())?;
        let mut directory = DirectoryIngest::new(PkiObjectVerifier::new(trust));
        for record in history {
            if record.accepted_utc > utc {
                return Err(AuthorityError::State);
            }
            typed(&record.object)?;
            let result = directory.verify_and_apply(&record.object.bytes, record.accepted_utc);
            if !matches!(
                result,
                IngestOutcome::Verified(
                    ApplyOutcome::Applied | ApplyOutcome::Duplicate | ApplyOutcome::Stale
                )
            ) {
                return Err(AuthorityError::Conflict);
            }
        }
        let identities = LiveIdentities::default();
        // No fresh status is a valid recovery-only startup state, not permission
        // to synthesize authorization and not a reason to lose the listener.
        let _ = identities.publish(&mut directory, &mut status, policy, utc, mono);
        Ok(Self {
            policy,
            directory,
            status,
            catalog,
            identities,
            failed: false,
            cursor: 0,
            signed: None,
            revision:std::sync::Arc::new(std::sync::atomic::AtomicU64::new(1)),
        })
    }
    pub fn with_signed_directory(mut self, trust: super::signed_directory::DirectoryTrust, path: &Path, owner: u32, utc: u64) -> Result<Self, AuthorityError> {
        let utc = self.status.observe_trusted_utc(utc).map_err(|_| AuthorityError::Status)?;
        self.signed = Some(super::signed_directory::SignedDirectory::open(self.policy, trust, path, owner, utc)?);
        Ok(self)
    }
    pub fn current_endpoints(&self, epoch: &super::identity::IdentityEpoch, utc: u64, mono: Instant) -> Result<&boreas_pki::node_directory::VerifiedEndpoints, AuthorityError> {
        self.signed.as_ref().ok_or(AuthorityError::Object)?.current(epoch, &self.status, utc.max(self.status.last_trusted_utc()), mono)
    }
    pub fn membership(&self, utc:u64) -> Result<&boreas_pki::node_directory::VerifiedMembership,AuthorityError> {
        if self.failed { return Err(AuthorityError::State); }
        self.signed.as_ref().ok_or(AuthorityError::Object)?.membership(utc.max(self.status.last_trusted_utc()))
    }
    /// Current identities joined to offline membership for Core vertices. An
    /// Edge needs fresh identity/status; its attachment is checked by planning.
    pub fn business_peers(&self, utc:u64, mono:Instant) -> Vec<crate::VerifiedNodeIdentity> {
        let utc=utc.max(self.status.last_trusted_utc());
        if self.failed || self.status.check_active_snapshot(utc,mono).is_err() { return Vec::new(); }
        self.identities.snapshot().into_iter().filter(|epoch| {
            let id=epoch.identity();
            if !epoch.is_current() || utc<id.not_before() || utc>=id.expires() { return false; }
            if id.role()==boreas_crypto::NodeRole::Edge { return self.membership(utc).is_ok(); }
            id.role()==boreas_crypto::NodeRole::Core && self.membership(utc).is_ok_and(|m|
                u8::try_from((id.node_id()>>8)+1).is_ok_and(|core|m.permits(core,id.identity_generation(),id.object_hash())))
        }).map(|epoch|epoch.identity().clone()).collect()
    }
    pub fn business_route(&mut self, source:u16, destination:u16, utc:u64, mono:Instant) -> Result<super::routing::RoutePermit,AuthorityError> {
        self.current_count(utc,mono)?;
        let allowed:Vec<_>=self.business_peers(utc,mono).into_iter().filter(|id|id.role()==boreas_crypto::NodeRole::Core).collect();
        let graph=super::routing::CurrentGraph::load(&mut self.directory,&mut self.status,self.policy,&allowed,utc,mono).map_err(AuthorityError::Route)?;
        graph.plan(&mut self.directory,&mut self.status,source,destination,utc,mono).map_err(AuthorityError::Route)
    }
    pub fn business_revalidate(&mut self, permit:&super::routing::RoutePermit, utc:u64, mono:Instant) -> Result<(),AuthorityError> {
        self.current_count(utc,mono)?;
        let allowed:Vec<_>=self.business_peers(utc,mono).into_iter().filter(|id|id.role()==boreas_crypto::NodeRole::Core).collect();
        let graph=super::routing::CurrentGraph::load(&mut self.directory,&mut self.status,self.policy,&allowed,utc,mono).map_err(AuthorityError::Route)?;
        permit.revalidate(&graph,&mut self.directory,&mut self.status,utc,mono).map_err(AuthorityError::Route)
    }
    pub fn business_deadline(&mut self,p:&super::routing::RoutePermit,utc:u64,mono:Instant)->Result<Instant,AuthorityError>{
        let mut until=self.policy.validity().1.min(self.membership(utc)?.body().expires);
        for node in p.path_nodes(){
            let key=crate::directory::DirectoryKey{kind:DirectoryObjectKind::NodeIdentity,subject:node};
            let raw=self.directory.directory().get(key).ok_or(AuthorityError::Object)?.payload.clone();
            until=until.min(self.directory.verifier().trust().revalidate_node_identity(&raw,&self.policy,utc).map_err(|_|AuthorityError::Object)?.valid_until());
            if node&255==1{
                let core=((node>>8)+1)as u8;
                let raw=self.directory.directory().get(crate::directory::DirectoryKey{kind:DirectoryObjectKind::CoreLsa,subject:u16::from(core)}).ok_or(AuthorityError::Object)?.payload.clone();
                until=until.min(self.directory.verifier_mut().trust_mut().verify_core_lsa(&raw,core,utc).map_err(|_|AuthorityError::Object)?.valid_until());
            }else{
                let lease=self.directory.directory().get(crate::directory::DirectoryKey{kind:DirectoryObjectKind::AttachmentLease,subject:node}).ok_or(AuthorityError::Object)?.payload.clone();
                until=until.min(self.directory.verifier().trust().revalidate_attachment_lease(&lease,&raw,utc).map_err(|_|AuthorityError::Object)?.valid_until());
            }
        }
        self.status.chain_deadline(until,utc,mono).map_err(|_|AuthorityError::Status)
    }
    pub fn sync_target_current(&self,peer:crate::PeerIdentity,endpoint:&crate::Endpoint,utc:u64,mono:Instant)->bool{
        let Some(epoch)=self.identities.capture(peer) else{return false;};
        let Ok(signed)=self.current_endpoints(&epoch,utc,mono) else{return false;};
        signed.body().locators.iter().filter(|locator|locator.service==boreas_proto::node_directory::Service::Directory).any(|locator|{
            match endpoint.transport(){
                crate::EndpointTransport::Direct=>locator.url==format!("direct://{}",endpoint.target().address),
                crate::EndpointTransport::CdnWss=>crate::ws_endpoint::WsUrl::parse(&locator.url).is_ok_and(|url|
                    url.scheme()==crate::ws_endpoint::WsScheme::Wss&&url.host()==endpoint.target().tls_server_name
                    &&url.authority()==endpoint.target().ws_host&&url.request_target()==endpoint.target().path),
            }
        })
    }
    pub fn revision(&self)->std::sync::Arc<std::sync::atomic::AtomicU64>{self.revision.clone()}
    fn changed(&self){self.revision.fetch_add(1,std::sync::atomic::Ordering::AcqRel);}
    pub fn identities(&self) -> LiveIdentities {
        self.identities.clone()
    }
    pub fn policy(&self) -> VerifiedNetworkContext {
        self.policy
    }
    pub fn directory(&self) -> &DirectoryIngest<PkiObjectVerifier> {
        &self.directory
    }
    pub fn status(&self) -> &StatusStore {
        &self.status
    }
    pub fn current_count(&mut self, utc: u64, mono: Instant) -> Result<usize, AuthorityError> {
        if self.failed {
            return Err(AuthorityError::State);
        }
        self.identities
            .publish(
                &mut self.directory,
                &mut self.status,
                self.policy,
                utc,
                mono,
            )
            .map_err(AuthorityError::Identity)
    }
    /// Objects may be partial progress across independent slots, but each
    /// accepted original is durable before a resulting view becomes visible.
    /// Failure never responds as success, and no remote retry replays business.
    pub fn ingest(
        &mut self,
        objects: &[RawObject],
        utc: u64,
        mono: Instant,
    ) -> Result<usize, AuthorityError> {
        self.changed();
        if self.failed {
            return Err(AuthorityError::State);
        }
        control_wire::write_objects(&mut io::sink(), Operation::Directory, objects)?;
        for object in objects {
            typed(object)?;
        }
        let utc = match self.status.observe_trusted_utc(utc) {
            Ok(utc) => utc,
            Err(_) => {
                self.identities.clear();
                return Err(AuthorityError::Status);
            }
        };
        let mut accepted = 0;
        let result = (|| {
            // Independently signed denials/status are committed before any
            // renewed identities can be exposed, regardless of wire order.
            for object in objects {
                match object.kind {
                    ObjectKind::IdentityRevocation => self
                        .status
                        .accept_identity_revocation(&object.bytes, utc)
                        .map_err(|_| AuthorityError::Status)?,
                    ObjectKind::CoreRevocation => self
                        .status
                        .accept_scoped_revocation(RevocationClass::Core, &object.bytes, utc)
                        .map_err(|_| AuthorityError::Status)?,
                    ObjectKind::Status => {
                        match self.status.accept_signed_snapshot(&object.bytes, utc, mono){
                            Ok(_)=>{},
                            Err(boreas_pki::status_store::Error::Policy(boreas_pki::PolicyError::SequenceNotIncreasing))=>{},
                            Err(_)=>return Err(AuthorityError::Status),
                        }
                    }
                    _ => continue,
                }
                accepted += 1;
            }
            // Prerequisites first even if a peer sends a bounded page reversed.
            for kind in [
                ObjectKind::Identity,
                ObjectKind::Lsa,
                ObjectKind::Attachment,
            ] {
                for object in objects.iter().filter(|o| o.kind == kind) {
                    let outcome = self.directory.verify_and_apply(&object.bytes, utc);
                    match outcome {
                        IngestOutcome::Verified(ApplyOutcome::Stale|ApplyOutcome::Duplicate)=>{accepted+=1;continue;}
                        IngestOutcome::Verified(
                            ApplyOutcome::Applied,
                        ) => {
                            if let Err(error) = self.catalog.record_verified(object, utc) {
                                self.failed = true;
                                self.identities.clear();
                                let _ = self.catalog.block();
                                return Err(AuthorityError::Io(error));
                            }
                            accepted += 1;
                        }
                        IngestOutcome::Equivocated
                        | IngestOutcome::Verified(
                            ApplyOutcome::Equivocated | ApplyOutcome::Poisoned,
                        ) => {
                            self.failed = true;
                            self.identities.clear();
                            // Preserve conflicting authenticated originals;
                            // restart sees the same fork and remains closed.
                            if let Err(error) = self.catalog.record_verified(object, utc) {
                                let _ = self.catalog.block();
                                return Err(AuthorityError::Io(error));
                            }
                            return Err(AuthorityError::Conflict);
                        }
                        IngestOutcome::Refused(_) => {
                            self.failed = true;
                            self.identities.clear();
                            self.catalog.block()?;
                            return Err(AuthorityError::Capacity);
                        }
                        _ => return Err(AuthorityError::Object),
                    }
                }
            }
            for kind in [ObjectKind::Membership, ObjectKind::Endpoint] {
                for object in objects.iter().filter(|o| o.kind == kind) {
                    self.signed.as_mut().ok_or(AuthorityError::Object)?.ingest(object, utc)?;
                    accepted += 1;
                }
            }
            Ok(accepted)
        })();
        if !self.failed {
            let _ = self.identities.publish(
                &mut self.directory,
                &mut self.status,
                self.policy,
                utc,
                mono,
            );
        }
        if result.is_err() && std::env::var_os("BOREAS_RUNTIME_DIAGNOSTICS").is_some(){eprintln!("authority ingest kinds={:?} result={result:?}",objects.iter().map(|o|o.kind).collect::<Vec<_>>());}
        result
    }
    /// Bounded anti-entropy rotation, not a whole-directory dump. A peer needs
    /// multiple independent transactions for a large directory. Every original
    /// is rechecked by the recipient; this is only an evidence export.
    pub fn next_page(&mut self, utc: u64) -> Result<Vec<RawObject>, AuthorityError> {
        if self.failed {
            return Err(AuthorityError::State);
        }
        let mut candidates = self
            .status
            .relayable_snapshot_original()
            .map(|raw| {
                vec![RawObject {
                    kind: ObjectKind::Status,
                    bytes: raw.to_vec(),
                }]
            })
            .unwrap_or_default();
        for (kind, class) in [
            (ObjectKind::IdentityRevocation, RevocationClass::Identity),
            (ObjectKind::CoreRevocation, RevocationClass::Core),
        ] {
            let records = if class == RevocationClass::Identity {
                self.status.relayable_identity_revocations(utc)
            } else {
                self.status.relayable_scoped_revocations(class, utc)
            };
            let records = records.map_err(|_| {
                self.identities.clear();
                AuthorityError::Status
            })?;
            candidates.extend(records.into_iter().map(|raw| RawObject {
                kind,
                bytes: raw.to_vec(),
            }));
        }
        if let Some(signed) = &self.signed { candidates.extend(signed.originals()); }
        for record in self.directory.snapshot().active {
            let kind = match record.kind {
                DirectoryObjectKind::NodeIdentity => ObjectKind::Identity,
                DirectoryObjectKind::CoreLsa => ObjectKind::Lsa,
                DirectoryObjectKind::AttachmentLease => ObjectKind::Attachment,
            };
            candidates.push(RawObject {
                kind,
                bytes: record.payload,
            });
        }
        if candidates.is_empty() {
            self.cursor = 0;
            return Ok(Vec::new());
        }
        self.cursor %= candidates.len();
        let mut out = Vec::new();
        let mut total = 0;
        for index in 0..candidates.len().min(control_wire::MAX_OBJECTS_PER_EXCHANGE) {
            let object = &candidates[(self.cursor + index) % candidates.len()];
            if total + object.bytes.len() > control_wire::MAX_EXCHANGE_BYTES {
                break;
            }
            total += object.bytes.len();
            out.push(object.clone());
        }
        if out.is_empty() {
            return Err(AuthorityError::Capacity);
        }
        self.cursor = (self.cursor + out.len()) % candidates.len();
        Ok(out)
    }
}

impl Drop for AuthorityService {
    fn drop(&mut self) {
        self.changed();
        self.identities.clear();
    }
}
