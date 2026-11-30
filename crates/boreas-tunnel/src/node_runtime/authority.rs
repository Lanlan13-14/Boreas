//! Runtime authority owner joining original-byte verification, durable stores,
//! directory convergence and current hop identity publication. Remote envelopes
//! never supply trust anchors or signing keys. Membership/path authority is
//! deliberately separate from this service's hop admission capability.
use std::{io, path::Path, time::Instant};
use boreas_pki::{VerifiedNetworkContext, management::ManagementTrust, status_store::StatusStore};
use boreas_proto::{authority_revocation::RevocationClass, messages::SignedObject, objects::{self, ObjectBody}};
use crate::{TunnelError, directory::{DirectoryIngest, DirectoryObjectKind, IngestOutcome, ApplyOutcome, pki_verifier::PkiObjectVerifier}};
use super::{catalog::Catalog, control_wire::{self, Operation, ObjectKind, RawObject}, identity::{IdentityError, LiveIdentities}};
#[derive(Debug)]
pub enum AuthorityError { Io(io::Error), State, Object, Conflict, Capacity, Status, Identity(IdentityError) }
impl From<io::Error> for AuthorityError {fn from(e:io::Error)->Self{Self::Io(e)}}
impl From<AuthorityError> for TunnelError {fn from(_:AuthorityError)->Self{TunnelError::Poisoned}}
/// Own on a dedicated control thread or behind a control-only mutex, never
/// lock it from per-packet data-plane work. Persistent writes precede expose.
pub struct AuthorityService {
    policy:VerifiedNetworkContext,
    directory:DirectoryIngest<PkiObjectVerifier>,
    status:StatusStore,
    catalog:Catalog,
    identities:LiveIdentities,
    failed:bool,
    cursor:usize,
}
fn typed(object:&RawObject)->Result<(),AuthorityError>{
    match object.kind {
        ObjectKind::Identity|ObjectKind::Lsa|ObjectKind::Attachment|ObjectKind::Status=>{
            let signed=SignedObject::decode(&object.bytes).map_err(|_|AuthorityError::Object)?;
            let body=objects::decode_tbs(&signed.raw_tbs).map_err(|_|AuthorityError::Object)?.body;
            if !matches!((object.kind,body),(ObjectKind::Identity,ObjectBody::NodeIdentity(_))|
                (ObjectKind::Lsa,ObjectBody::CoreLsa(_))|(ObjectKind::Attachment,ObjectBody::AttachmentLease(_))|
                (ObjectKind::Status,ObjectBody::StatusSnapshot(_))){return Err(AuthorityError::Object);}Ok(())
        }
        ObjectKind::IdentityRevocation|ObjectKind::CoreRevocation=>Ok(()),
        // Roots/policy updates require the independently pinned, durable
        // bootstrap path; Membership/Endpoint have their separate verifier.
        _=>Err(AuthorityError::Object),
    }
}
impl AuthorityService {
    pub fn open(policy:VerifiedNetworkContext, trust:ManagementTrust, mut status:StatusStore,
        path:&Path,owner:u32,utc:u64,mono:Instant)->Result<Self,AuthorityError>{
        if trust.net_id()!=policy.net_id() || !status.has_same_authorities(&trust){return Err(AuthorityError::State);}
        let utc=status.observe_trusted_utc(utc).map_err(|_|AuthorityError::Status)?;
        let (catalog,history)=Catalog::open(path,owner,policy.net_id(),policy.root_key_fingerprint())?;
        let mut directory=DirectoryIngest::new(PkiObjectVerifier::new(trust));
        for record in history {
            if record.accepted_utc>utc{return Err(AuthorityError::State);}
            typed(&record.object)?;
            let result=directory.verify_and_apply(&record.object.bytes,record.accepted_utc);
            if !matches!(result,IngestOutcome::Verified(ApplyOutcome::Applied|ApplyOutcome::Duplicate|ApplyOutcome::Stale)){
                return Err(AuthorityError::Conflict);
            }
        }
        let identities=LiveIdentities::default();
        // No fresh status is a valid recovery-only startup state, not permission
        // to synthesize authorization and not a reason to lose the listener.
        let _=identities.publish(&mut directory,&mut status,policy,utc,mono);
        Ok(Self{policy,directory,status,catalog,identities,failed:false,cursor:0})
    }
    pub fn identities(&self)->LiveIdentities {self.identities.clone()}
    pub fn policy(&self)->VerifiedNetworkContext {self.policy}
    pub fn directory(&self)->&DirectoryIngest<PkiObjectVerifier>{&self.directory}
    pub fn status(&self)->&StatusStore{&self.status}
    pub fn current_count(&mut self,utc:u64,mono:Instant)->Result<usize,AuthorityError>{
        if self.failed {return Err(AuthorityError::State);}
        self.identities.publish(&mut self.directory,&mut self.status,self.policy,utc,mono).map_err(AuthorityError::Identity)
    }
    /// Objects may be partial progress across independent slots, but each
    /// accepted original is durable before a resulting view becomes visible.
    /// Failure never responds as success, and no remote retry replays business.
    pub fn ingest(&mut self,objects:&[RawObject],utc:u64,mono:Instant)->Result<usize,AuthorityError>{
        if self.failed{return Err(AuthorityError::State);}
        control_wire::write_objects(&mut io::sink(),Operation::Directory,objects)?;
        for object in objects {typed(object)?;}
        let utc=self.status.observe_trusted_utc(utc).map_err(|_|AuthorityError::Status)?;
        let mut accepted=0;
        let result=(||{
            // Independently signed denials/status are committed before any
            // renewed identities can be exposed, regardless of wire order.
            for object in objects {
                match object.kind {
                    ObjectKind::IdentityRevocation=>self.status.accept_identity_revocation(&object.bytes,utc).map_err(|_|AuthorityError::Status)?,
                    ObjectKind::CoreRevocation=>self.status.accept_scoped_revocation(RevocationClass::Core,&object.bytes,utc).map_err(|_|AuthorityError::Status)?,
                    ObjectKind::Status=>{self.status.accept_signed_snapshot(&object.bytes,utc,mono).map_err(|_|AuthorityError::Status)?;},
                    _=>continue,
                }
                accepted+=1;
            }
            // Prerequisites first even if a peer sends a bounded page reversed.
            for kind in [ObjectKind::Identity,ObjectKind::Lsa,ObjectKind::Attachment] {
                for object in objects.iter().filter(|o|o.kind==kind){
                    let outcome=self.directory.verify_and_apply(&object.bytes,utc);
                    match outcome {
                        IngestOutcome::Verified(ApplyOutcome::Applied|ApplyOutcome::Duplicate|ApplyOutcome::Stale)=>{
                            if let Err(error)=self.catalog.record_verified(object,utc){self.failed=true;self.identities.clear();return Err(AuthorityError::Io(error));}
                            accepted+=1;
                        }
                        IngestOutcome::Equivocated|IngestOutcome::Verified(ApplyOutcome::Equivocated|ApplyOutcome::Poisoned)=>{
                            self.failed=true;self.identities.clear();
                            // Preserve conflicting authenticated originals;
                            // restart sees the same fork and remains closed.
                            self.catalog.record_verified(object,utc)?;
                            return Err(AuthorityError::Conflict);
                        }
                        _=>return Err(AuthorityError::Object),
                    }
                }
            }
            Ok(accepted)
        })();
        if !self.failed {
            let _=self.identities.publish(&mut self.directory,&mut self.status,self.policy,utc,mono);
        }
        result
    }
    /// Bounded anti-entropy rotation, not a whole-directory dump. A peer needs
    /// multiple independent transactions for a large directory. Every original
    /// is rechecked by the recipient; this is only an evidence export.
    pub fn next_page(&mut self)->Result<Vec<RawObject>,AuthorityError>{
        if self.failed{return Err(AuthorityError::State);}
        let snapshot=self.directory.snapshot();
        let mut out=self.status.relayable_snapshot_original().map(|raw|vec![RawObject{kind:ObjectKind::Status,bytes:raw.to_vec()}]).unwrap_or_default();
        let mut total=out.iter().map(|o|o.bytes.len()).sum::<usize>();
        if snapshot.active.is_empty(){self.cursor=0;return Ok(out);}
        self.cursor%=snapshot.active.len();let mut exported=0;
        for index in 0..snapshot.active.len().min(control_wire::MAX_OBJECTS_PER_EXCHANGE-out.len()){
            let record=&snapshot.active[(self.cursor+index)%snapshot.active.len()];
            if total+record.payload.len()>control_wire::MAX_EXCHANGE_BYTES{break;}
            total+=record.payload.len();let kind=match record.kind{
                DirectoryObjectKind::NodeIdentity=>ObjectKind::Identity,DirectoryObjectKind::CoreLsa=>ObjectKind::Lsa,DirectoryObjectKind::AttachmentLease=>ObjectKind::Attachment,
            };out.push(RawObject{kind,bytes:record.payload.clone()});exported+=1;
        }
        if exported==0{return Err(AuthorityError::Capacity);}
        self.cursor=(self.cursor+exported)%snapshot.active.len();Ok(out)
    }
}
