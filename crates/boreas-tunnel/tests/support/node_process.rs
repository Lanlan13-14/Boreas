//! Real OS processes, persistent TUNs and thin-Edge bootstrap. CI only.
use super::*;
use boreas_proto::node_directory::{Member,Membership};
use std::{process::{Child,Command,Stdio},os::unix::fs::{DirBuilderExt,PermissionsExt}};
struct Processes{children:Vec<Child>,names:Vec<String>,bridge:String,logs:Vec<PathBuf>}
impl Drop for Processes{fn drop(&mut self){if std::thread::panicking(){for path in &self.logs{let text=fs::read_to_string(path).unwrap_or_default();let lines=text.lines().collect::<Vec<_>>();eprintln!("{}: {}",path.display(),lines[lines.len().saturating_sub(100)..].join("\n"));}}for c in &mut self.children{let _=Command::new("kill").args(["-TERM",&c.id().to_string()]).status();}for c in &mut self.children{let _=c.wait();}for n in &self.names{let _=Command::new("ip").args(["netns","del",n]).status();}let _=Command::new("ip").args(["link","del",&self.bridge]).status();}}
fn ip(args:&[&str]){assert!(Command::new("ip").args(args).status().unwrap().success(),"ip {args:?}");}
fn put(dir:&Path,name:&str,bytes:&[u8]){fs::write(dir.join(name),bytes).unwrap();fs::set_permissions(dir.join(name),fs::Permissions::from_mode(0o600)).unwrap();}
#[test]
#[ignore="Actions root: real node processes and isolated namespaces"]
fn node_v3_process_thin_edge_lifecycle_and_perf_gate(){
 assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(),Ok("true"));assert_eq!(unsafe{libc::geteuid()},0);
 let binary=std::env::var("BOREAS_NODE_BINARY").expect("built CLI path");let binary=fs::canonicalize(binary).unwrap();
 let f=Fixture::new();let deploy=std::path::PathBuf::from(format!("/tmp/boreas-node-process-{}",std::process::id()));fs::DirBuilder::new().mode(0o755).create(&deploy).unwrap();let _deploy_cleanup=Temp(deploy.clone());let deployed_binary=deploy.join("boreas");fs::copy(&binary,&deployed_binary).unwrap();fs::set_permissions(&deployed_binary,fs::Permissions::from_mode(0o755)).unwrap();let uid="65534";let gid="65534";let now=utc_now().unwrap();let ca=f._temp.0.join("ca");let mut trust=mesh_trust(&f.roots,&f.policy,now).unwrap().0;
 let core_ids=f.nodes.iter().map(|n|boreas_tunnel::VerifiedNodeIdentity::from_verified_object(&trust.verify_and_authorize(&n.identity,now).unwrap(),&f.policy).unwrap()).collect::<Vec<_>>();
 let member=Membership{net:NET,root:f.policy.root_key_fingerprint(),policy:f.policy.policy_digest(),seq:1,issued:now,expires:now+300_000_000,members:core_ids.iter().enumerate().map(|(i,n)|Member{core:i as u8+1,identity_generation:n.identity_generation(),identity_hash:n.object_hash()}).collect()};
 let signed=boreas_pki::node_directory::signing::sign_membership_offline(&member,&f.roots.network_root_pin().unwrap(),&f.policy,&read(&ca,"root.ed25519.key"),&read(&ca,"root.mldsa65.key"),now).unwrap();
 let edge=f._temp.0.join("thin-edge");issue_node_dir(&ca,&edge,&NodeIssueParams{role:NodeRole::Edge,home_core_id:1,vip_octet:2,identity_generation:1,now_us:now,validity_hours:1,outer_san_dns:None,outer_ca_issued:true}).unwrap();
 let suffix=std::process::id()%10000;let bridge=format!("bv{suffix}");let mut running=Processes{children:Vec::new(),names:Vec::new(),bridge:bridge.clone(),logs:Vec::new()};ip(&["link","add",&bridge,"type","bridge"]);ip(&["link","set",&bridge,"up"]);
 let mut configs=Vec::new();let mut logs=Vec::new();
 for index in 0..4{
  let ns=format!("bv{suffix}-{index}");let host=format!("bh{suffix}-{index}");running.names.push(ns.clone());ip(&["netns","add",&ns]);ip(&["link","add",&host,"type","veth","peer","name","eth0","netns",&ns]);ip(&["link","set",&host,"master",&bridge]);ip(&["link","set",&host,"up"]);ip(&["-n",&ns,"link","set","lo","up"]);ip(&["-n",&ns,"link","set","eth0","up"]);ip(&["-n",&ns,"addr","add",&format!("192.0.2.{}/24",index+1),"dev","eth0"]);
  ip(&["netns","exec",&ns,"sysctl","-qw","net.ipv4.conf.all.rp_filter=0","net.ipv4.conf.default.rp_filter=0"]);
  ip(&["-n",&ns,"tuntap","add","dev","boreas0","mode","tun","user",uid]);ip(&["-n",&ns,"link","set","boreas0","mtu","1360","up"]);
  let vip=if index<3{format!("10.{}.{}.1",20,index+1)}else{"10.20.1.2".into()};ip(&["-n",&ns,"addr","add",&format!("{vip}/32"),"dev","boreas0"]);ip(&["-n",&ns,"route","add","10.20.0.0/16","dev","boreas0"]);
  let dir=deploy.join(format!("process-{index}"));fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();let materials=dir.join("materials");let state=dir.join("state");fs::DirBuilder::new().mode(0o700).create(&materials).unwrap();fs::DirBuilder::new().mode(0o700).create(&state).unwrap();let source=if index<3{&f.node(index+1).path}else{&edge};
  for name in ["local.signed","identity.key","identity.ed25519.key"]{put(&materials,name,&read(source,name));}
  put(&materials,"roots.cbor",&f.roots.encode().unwrap());put(&materials,"root-ed25519.der",&f.roots.root_ed25519_pub_der);put(&materials,"root-mldsa65.der",&f.roots.root_mldsa65_pub_der);put(&materials,"status.signed",&f.status);
  let policy=f._temp.0.join("policy");for(dst,src)in [("network-policy.tbs","tbs.cbor"),("network-policy.ed25519.sig","ed25519.sig"),("network-policy.mldsa65.sig","mldsa65.sig")]{put(&materials,dst,&read(&policy,src));}
  if index<3{put(&materials,"membership.signed",&signed);put(&materials,"core.ed25519.key",&f.node(index+1).lsa_ed.private_key_to_der().unwrap());put(&materials,"core.mldsa65.key",&f.node(index+1).lsa_ml.private_key_to_der().unwrap());}
  let bootstrap=if index==3{vec!["direct://192.0.2.1:7400".to_string(),"direct://192.0.2.2:7400".into()]}else{(0..3).filter(|other|*other!=index).map(|i|format!("direct://192.0.2.{}:7400",i+1)).collect()};
  let mut config=format!("version = 3\nmaterials = {:?}\nstate-dir = {:?}\nbootstrap = {:?}\n[tun]\nname = 'boreas0'\nmtu = 1360\n",materials.to_str().unwrap(),state.to_str().unwrap(),bootstrap);
  if index<3{for(kind,port)in [("bootstrap",7400),("control",7401),("business",7402),("attachment",7403),("identity-prelude",7404)]{config.push_str(&format!("\n[[listen]]\nkind = '{kind}'\naddress = '0.0.0.0:{port}'\ntransport = 'direct'\nadvertise = ['direct://192.0.2.{}:{port}']\n",index+1));}}
  let config_path=dir.join("node.toml");put(&dir,"node.toml",config.as_bytes());assert!(Command::new("chown").args(["-R",&format!("{uid}:{gid}")]).arg(&dir).status().unwrap().success());configs.push(config_path);logs.push(dir.join("node.log"));
 }
 running.logs=logs.clone();
 for index in 0..4{let log=fs::File::create(&logs[index]).unwrap();let child=Command::new("ip").env("BOREAS_RUNTIME_DIAGNOSTICS","1").args(["netns","exec",&running.names[index],"setpriv","--reuid",uid,"--regid",gid,"--clear-groups","--bounding-set=-all","--no-new-privs"]).arg(&deployed_binary).args(["node","run","--config"]).arg(&configs[index]).stdout(Stdio::from(log.try_clone().unwrap())).stderr(log).spawn().unwrap();running.children.push(child);}
 let deadline=Instant::now()+Duration::from_secs(65);
 loop{let mut ready=true;for(i,child)in running.children.iter_mut().enumerate(){if let Some(exit)=child.try_wait().unwrap(){panic!("node {i} {exit}: {}",fs::read_to_string(&logs[i]).unwrap());}let socket=configs[i].parent().unwrap().join("state/node.sock");let out=Command::new("setpriv").args(["--reuid",uid,"--regid",gid,"--clear-groups","--bounding-set=-all","--no-new-privs"]).arg(&deployed_binary).args(["node","state","--socket"]).arg(socket).output().unwrap();ready&=out.status.success()&&String::from_utf8_lossy(&out.stdout).contains("\"phase\":\"running\"");}
 if ready{break;}if Instant::now()>=deadline{for log in &logs{eprintln!("{}: {}",log.display(),fs::read_to_string(log).unwrap());}panic!("real node convergence timed out");}thread::sleep(Duration::from_millis(200));}
 for vip in ["10.20.1.1","10.20.2.1","10.20.3.1"]{assert!(Command::new("ip").args(["netns","exec",&running.names[3],"ping","-c","3","-W","2",vip]).status().unwrap().success(),"thin Edge -> {vip}");}
 assert!(Command::new("ip").args(["netns","exec",&running.names[0],"ping","-c","3","-W","2","10.20.1.2"]).status().unwrap().success(),"Core -> NAT Edge");
}
