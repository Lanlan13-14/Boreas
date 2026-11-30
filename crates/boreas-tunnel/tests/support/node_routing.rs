use super::*;
use boreas_tunnel::{VerifiedNodeIdentity, directory::{DirectoryIngest, pki_verifier::PkiObjectVerifier}, node_runtime::routing::{CurrentGraph,RouteError}};
fn directory(f:&Fixture, now:u64)->DirectoryIngest<PkiObjectVerifier>{
    let (trust,_)=mesh_trust(&f.roots,&f.policy,now).unwrap();
    let mut directory=DirectoryIngest::new(PkiObjectVerifier::new(trust));
    for n in &f.nodes { directory.verify_and_apply(&n.identity,now); }
    for n in &f.nodes { directory.verify_and_apply(&n.lsa,now); }
    directory
}
fn members(f:&Fixture, directory:&mut DirectoryIngest<PkiObjectVerifier>, now:u64)->Vec<VerifiedNodeIdentity>{
    f.nodes.iter().map(|node|{
        let object=directory.verifier_mut().trust_mut().verify_and_authorize(&node.identity,now).unwrap();
        VerifiedNodeIdentity::from_verified_object(&object,&f.policy).unwrap()
    }).collect()
}
#[test]
fn signed_dynamic_graph_derives_best_path_without_manual_source_destination_mode(){
    let f=Fixture::new(); let now=utc_now().unwrap(); let mono=Instant::now();
    let mut directory=directory(&f,now);let members=members(&f,&mut directory,now);let mut status=f.status(1);
    let graph=CurrentGraph::load(&mut directory,&mut status,f.policy,&members,now,mono).unwrap();
    let permit=graph.plan(&mut directory,&mut status,members[0].node_id(),members[2].node_id(),now,mono).unwrap();
    // Signed RTT 1->2->3 is 2+3 versus the signed direct 1->3 cost 20.
    assert_eq!(permit.cores().collect::<Vec<_>>(),[1,2,3]);
    assert_eq!(permit.hops(),2);
    assert_eq!(permit.source(),&members[0]);assert_eq!(permit.destination(),&members[2]);
    permit.revalidate(&graph,&mut directory,&mut status,now,mono).unwrap();
    let reverse=graph.plan(&mut directory,&mut status,members[2].node_id(),members[0].node_id(),now,mono).unwrap();
    assert_eq!(reverse.cores().collect::<Vec<_>>(),[3,2,1]);
    // Wrong configured identity isn't a Core membership token.
    assert!(matches!(graph.plan(&mut directory,&mut status,members[0].node_id(),0x0204,now,mono),Err(RouteError::Pending)));
    // Omit intermediate authorization: no route may silently retain it.
    let limited=CurrentGraph::load(&mut directory,&mut status,f.policy,&[members[0].clone(),members[2].clone()],now,mono).unwrap();
    assert_eq!(limited.plan(&mut directory,&mut status,members[0].node_id(),members[2].node_id(),now,mono).unwrap().cores().collect::<Vec<_>>(),[1,3]);
    assert!(permit.revalidate(&limited,&mut directory,&mut status,now,mono).is_err());
}
#[test]
fn signed_dynamic_graph_stale_status_closes_business_without_erasing_directory(){
    let f=Fixture::new();let now=utc_now().unwrap();let mono=Instant::now();
    let mut directory=directory(&f,now);let members=members(&f,&mut directory,now);let mut status=f.status(1);
    let graph=CurrentGraph::load(&mut directory,&mut status,f.policy,&members,now,mono).unwrap();
    let permit=graph.plan(&mut directory,&mut status,members[0].node_id(),members[1].node_id(),now,mono).unwrap();
    let later=now+121_000_000;let later_mono=mono+Duration::from_secs(121);
    assert!(permit.revalidate(&graph,&mut directory,&mut status,later,later_mono).is_err());
    assert!(!directory.snapshot().records.is_empty());
    assert!(CurrentGraph::load(&mut directory,&mut status,f.policy,&members,later,later_mono).is_err());
}
