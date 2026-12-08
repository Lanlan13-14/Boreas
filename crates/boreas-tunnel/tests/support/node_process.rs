//! Real OS processes, persistent TUNs and thin-Edge bootstrap. CI only.
use super::*;
use boreas_proto::node_directory::{Member,Membership};
use std::{process::{Child,Command,Stdio},os::unix::fs::{DirBuilderExt,PermissionsExt}};
#[path="node_verified.rs"]
mod node_verified;
#[path="node_screen.rs"]
mod node_screen;
use node_verified::VerifiedProcess;
struct Processes{children:Vec<Child>,names:Vec<String>,bridge:String,logs:Vec<PathBuf>}
impl Drop for Processes{fn drop(&mut self){if std::thread::panicking(){for path in &self.logs{let text=fs::read_to_string(path).unwrap_or_default();let lines=text.lines().collect::<Vec<_>>();eprintln!("{}: {}",path.display(),lines[lines.len().saturating_sub(100)..].join("\n"));}}for c in &mut self.children{let _=Command::new("kill").args(["-TERM",&c.id().to_string()]).status();}for c in &mut self.children{let _=c.wait();}for n in &self.names{let _=Command::new("ip").args(["netns","del",n]).status();let _=fs::remove_dir_all(PathBuf::from("/etc/netns").join(n));}let _=Command::new("ip").args(["link","del",&self.bridge]).status();}}
fn ip(args:&[&str]){assert!(Command::new("ip").args(args).status().unwrap().success(),"ip {args:?}");}
fn put(dir:&Path,name:&str,bytes:&[u8]){fs::write(dir.join(name),bytes).unwrap();fs::set_permissions(dir.join(name),fs::Permissions::from_mode(0o600)).unwrap();}
#[test]
#[ignore="Actions root: real node processes and isolated namespaces"]
fn node_v3_process_thin_edge_lifecycle_and_perf_gate(){
 let cdn=std::env::var_os("BOREAS_NODE_CDN").is_some();
 assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(),Ok("true"));assert_eq!(unsafe{libc::geteuid()},0);
 let binary=std::env::var("BOREAS_NODE_BINARY").expect("built CLI path");let binary=fs::canonicalize(binary).unwrap();
 let f=Fixture::with_operational_lifetime(900_000_000);let deploy=std::path::PathBuf::from(format!("/tmp/boreas-node-process-{}",std::process::id()));fs::DirBuilder::new().mode(0o755).create(&deploy).unwrap();let _deploy_cleanup=Temp(deploy.clone());let deployed_binary=deploy.join("boreas");fs::copy(&binary,&deployed_binary).unwrap();fs::set_permissions(&deployed_binary,fs::Permissions::from_mode(0o755)).unwrap();let uid="65534";let gid="65534";let now=utc_now().unwrap();let ca=f._temp.0.join("ca");let mut trust=mesh_trust(&f.roots,&f.policy,now).unwrap().0;
 let core_ids=f.nodes.iter().map(|n|boreas_tunnel::VerifiedNodeIdentity::from_verified_object(&trust.verify_and_authorize(&n.identity,now).unwrap(),&f.policy).unwrap()).collect::<Vec<_>>();
 let member=Membership{net:NET,root:f.policy.root_key_fingerprint(),policy:f.policy.policy_digest(),seq:1,issued:now,expires:f.policy.validity().1.min(now+500_000_000),members:core_ids.iter().enumerate().map(|(i,n)|Member{core:i as u8+1,identity_generation:n.identity_generation(),identity_hash:n.object_hash()}).collect()};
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
  if cdn{put(&materials,"outer-ca.pem",&read(&ca,"outer-ca.pem"));if index<3{for name in ["outer.pem","outer.key"]{put(&materials,name,&read(source,name));}}}
  if index==0{for name in ["status.ed25519.key","status.mldsa65.key"]{put(&materials,name,&read(&ca,name));}}
  if index<3{put(&materials,"membership.signed",&signed);put(&materials,"core.ed25519.key",&f.node(index+1).lsa_ed.private_key_to_der().unwrap());put(&materials,"core.mldsa65.key",&f.node(index+1).lsa_ml.private_key_to_der().unwrap());}
  let bootstrap=if index==3{vec!["direct://192.0.2.1:7400".to_string(),"direct://192.0.2.2:7400".into()]}else{(0..3).filter(|other|*other!=index).map(|i|format!("direct://192.0.2.{}:7400",i+1)).collect()};
  let mut config=format!("version = 3\nmaterials = {:?}\nstate-dir = {:?}\nbootstrap = {:?}\n[tun]\nname = 'boreas0'\nmtu = 1360\n",materials.to_str().unwrap(),state.to_str().unwrap(),bootstrap);
  if index<3{for(kind,port)in [("bootstrap",7400),("control",7401),("business",7402),("attachment",7403),("identity-prelude",7404)]{config.push_str(&format!("\n[[listen]]\nkind = '{kind}'\naddress = '0.0.0.0:{port}'\ntransport = 'direct'\nadvertise = ['direct://192.0.2.{}:{port}']\n",index+1));}if cdn{config.push_str(&format!("\n[[listen]]\nkind='business'\naddress='0.0.0.0:7442'\ntransport='cdn-wss'\nwss-fallback=true\nadvertise=['wss://adhoc.boreas.test:{}/tunnel']\n",8443+index));}}
  let config_path=dir.join("node.toml");put(&dir,"node.toml",config.as_bytes());assert!(Command::new("chown").args(["-R",&format!("{uid}:{gid}")]).arg(&dir).status().unwrap().success());configs.push(config_path);logs.push(dir.join("node.log"));
 }
 if cdn{let etc=PathBuf::from(format!("/etc/netns/{}",running.names[3]));fs::create_dir_all(&etc).unwrap();fs::write(etc.join("hosts"),"127.0.0.1 localhost\n192.0.2.1 adhoc.boreas.test\n").unwrap();}
 let verified=std::env::var_os("BOREAS_NODE_SUPERVISOR").map(|path|{let source=fs::canonicalize(path).unwrap();let target=deploy.join("boreas-supervisor");fs::copy(source,&target).unwrap();fs::set_permissions(&target,fs::Permissions::from_mode(0o755)).unwrap();VerifiedProcess::prepare(&f,configs[3].parent().unwrap(),&deployed_binary,&target,&configs[3],uid,gid)});
 running.logs=logs.clone();
 for index in 0..4{let log=fs::File::create(&logs[index]).unwrap();let mut command=Command::new("ip");command.env("BOREAS_RUNTIME_DIAGNOSTICS","1").args(["netns","exec",&running.names[index],"setpriv","--reuid",uid,"--regid",gid,"--clear-groups","--bounding-set=-all","--no-new-privs"]);if index==3&& let Some(v)=verified.as_ref(){v.configure(&mut command);}else{command.arg(&deployed_binary).args(["node","run","--config"]).arg(&configs[index]);}let child=command.stdout(Stdio::from(log.try_clone().unwrap())).stderr(log).spawn().unwrap();running.children.push(child);}
 if cdn{let cert=deploy.join("process-0/materials");let conf=deploy.join("nginx.conf");let mut servers=String::new();for core in 0..3{servers.push_str(&format!("server {{ listen 192.0.2.1:{} ssl; server_name adhoc.boreas.test; ssl_protocols TLSv1.3; ssl_certificate {}/outer.pem; ssl_certificate_key {}/outer.key; location /tunnel {{ proxy_pass https://192.0.2.{}:7442; proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection upgrade; proxy_ssl_verify on; proxy_ssl_server_name on; proxy_ssl_name adhoc.boreas.test; proxy_ssl_trusted_certificate {}/outer-ca.pem; proxy_buffering off; proxy_request_buffering off; proxy_read_timeout 180s; }} }}",8443+core,cert.display(),cert.display(),core+1,cert.display()));}fs::write(&conf,format!("daemon off; master_process off; worker_processes 1; pid {}/nginx.pid; error_log stderr notice; events {{ worker_connections 128; }} http {{ access_log {}/nginx-access.log; {servers} }}",deploy.display(),deploy.display())).unwrap();let log=fs::File::create(deploy.join("nginx.log")).unwrap();running.logs.push(deploy.join("nginx.log"));running.children.push(Command::new("ip").args(["netns","exec",&running.names[0],"nginx","-p"]).arg(&deploy).arg("-c").arg(&conf).stdout(Stdio::from(log.try_clone().unwrap())).stderr(log).spawn().unwrap());}
 let deadline=Instant::now()+Duration::from_secs(65);
 loop{let mut ready=true;for(i,child)in running.children[..4].iter_mut().enumerate(){if let Some(exit)=child.try_wait().unwrap(){panic!("node {i} {exit}: {}",fs::read_to_string(&logs[i]).unwrap());}let socket=configs[i].parent().unwrap().join("state/node.sock");let out=Command::new("setpriv").args(["--reuid",uid,"--regid",gid,"--clear-groups","--bounding-set=-all","--no-new-privs"]).arg(&deployed_binary).args(["node","state","--socket"]).arg(socket).output().unwrap();ready&=out.status.success()&&String::from_utf8_lossy(&out.stdout).contains("\"phase\":\"running\"");}
 if ready{break;}
 if Instant::now()>=deadline{for log in &logs{eprintln!("{}: {}",log.display(),fs::read_to_string(log).unwrap());}panic!("real node convergence timed out");}thread::sleep(Duration::from_millis(200));}
 if cdn {
  // Exercise the actual v3 BusinessOwner and origin TLS before validating TUN
  // traffic. All three Core listeners must survive page and scanner requests.
  let root=Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
  for core in 0..3 {
   let out=Command::new("ip").args(["netns","exec",&running.names[3],"python3"])
    .arg(root.join("tools/release/netns_wss_fallback_probe.py"))
    .arg("--ca").arg(deploy.join("process-3/materials/outer-ca.pem"))
    .arg("--asset").arg(root.join("crates/boreas-tunnel/assets/wss-fallback.html"))
    .args(["--address",&format!("192.0.2.{}",core+1),"--port","7442","--tls-name","adhoc.boreas.test"])
    .output().unwrap();
   assert!(out.status.success(),"v3 fallback core={} stdout={} stderr={}",core+1,String::from_utf8_lossy(&out.stdout),String::from_utf8_lossy(&out.stderr));
   eprintln!("NODE_V3_WSS_FALLBACK core={} {}",core+1,String::from_utf8_lossy(&out.stdout));
  }
 }
 for vip in ["10.20.1.1","10.20.2.1","10.20.3.1"]{let deadline=Instant::now()+Duration::from_secs(45);loop{let result=Command::new("ip").args(["netns","exec",&running.names[3],"ping","-c","3","-W","2",vip]).status().unwrap();if result.success(){break;}for child in &mut running.children[..4]{assert!(child.try_wait().unwrap().is_none(),"node exited during data-plane convergence");}assert!(Instant::now()<deadline,"thin Edge -> {vip}");thread::sleep(Duration::from_millis(200));}}
 if let Some(v)=&verified{assert!(v.confirmed(),"actual node readiness must confirm sealed candidate");v.reject_bad_signatures();let original=v.active();assert!(Command::new("kill").args(["-TERM",&running.children[3].id().to_string()]).status().unwrap().success());assert!(running.children[3].wait().unwrap().success());v.stage_failure();let restart=|running:&mut Processes|{let log=fs::OpenOptions::new().append(true).open(&logs[3]).unwrap();let mut c=Command::new("ip");c.args(["netns","exec",&running.names[3],"setpriv","--reuid",uid,"--regid",gid,"--clear-groups","--bounding-set=-all","--no-new-privs"]);v.configure(&mut c);running.children[3]=c.stdout(Stdio::from(log.try_clone().unwrap())).stderr(log).spawn().unwrap();};restart(&mut running);let deadline=Instant::now()+Duration::from_secs(65);loop{assert!(running.children[3].try_wait().unwrap().is_none(),"verified rollback supervisor exited");let ok=Command::new("ip").args(["netns","exec",&running.names[3],"ping","-c","1","-W","1","10.20.1.1"]).stdout(Stdio::null()).status().unwrap().success();if v.active()==original&&ok{break;}assert!(Instant::now()<deadline,"failed signed candidate must restore real node");thread::sleep(Duration::from_millis(200));}assert!(fs::read_to_string(&logs[3]).unwrap().contains("restarting retained verified release"));assert!(Command::new("kill").args(["-TERM",&running.children[3].id().to_string()]).status().unwrap().success());assert!(running.children[3].wait().unwrap().success());v.stage_upgrade();restart(&mut running);let deadline=Instant::now()+Duration::from_secs(65);loop{assert!(running.children[3].try_wait().unwrap().is_none());if v.confirmed()&&v.active().starts_with("release-3-"){break;}assert!(Instant::now()<deadline,"new authentic release failed readiness");thread::sleep(Duration::from_millis(200));}eprintln!("VERIFIED_NODE_LIFECYCLE sealed_ready dual_signature_rejection retained_rollback newer_release_confirmed");return;}
 if std::env::var_os("BOREAS_NODE_SCREEN").is_some() {
  node_screen::run(&running.names, &running.children, &deploy);
  return;
 }
 if std::env::var_os("BOREAS_NODE_PERFGATE").is_some(){
  eprintln!("CPU {}",String::from_utf8_lossy(&Command::new("lscpu").output().unwrap().stdout));
  for core in 0..3{for reverse in [false,true]{let mut samples=Vec::new();for repetition in 0..3{
   let address=format!("10.20.{}.1",core+1);let server=Command::new("ip").args(["netns","exec",&running.names[core],"iperf3","-s","-1","-p","7520","-B",&address]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();running.children.push(server);thread::sleep(Duration::from_millis(100));
   let mut command=Command::new("ip");command.args(["netns","exec",&running.names[3],"iperf3","-c",&address,"-p","7520","-t","4","-O","1","-P","1","-J"]);if reverse{command.arg("-R");}let out=command.output().unwrap();assert!(out.status.success(),"iperf {}",String::from_utf8_lossy(&out.stdout));
   let mut parse=Command::new("python3").args(["-c","import json,sys; print(json.load(sys.stdin)['end']['sum_received']['bits_per_second']/1e6)"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();std::io::Write::write_all(parse.stdin.as_mut().unwrap(),&out.stdout).unwrap();let parsed=parse.wait_with_output().unwrap();assert!(parsed.status.success());let mbps:String=String::from_utf8(parsed.stdout).unwrap();let mbps:f64=mbps.trim().parse().unwrap();eprintln!("NODE_PERF mode={} core={} reverse={reverse} repetition={repetition} Mbps={mbps}",if cdn{"isolated-cdn-wss"}else{"direct"},core+1);samples.push(mbps);
  }samples.sort_by(f64::total_cmp);assert!(samples[1]>=500.0,"node run per-direction median {} below 500 Mbps core={} reverse={reverse}",samples[1],core+1);}}
 }
 assert!(Command::new("ip").args(["netns","exec",&running.names[0],"ping","-c","3","-W","2","10.20.1.2"]).status().unwrap().success(),"Core -> NAT Edge");
 let health=Instant::now()+Duration::from_secs(145);while Instant::now()<health{for child in &mut running.children[..4]{assert!(child.try_wait().unwrap().is_none(),"node stopped before independent status/lease renewal");}thread::sleep(Duration::from_secs(1));}
 for vip in ["10.20.1.1","10.20.2.1","10.20.3.1"]{assert!(Command::new("ip").args(["netns","exec",&running.names[3],"ping","-c","2","-W","2",vip]).status().unwrap().success(),"post-renewal thin Edge -> {vip}");}
 let core=running.children[0].id().to_string();assert!(Command::new("kill").args(["-TERM",&core]).status().unwrap().success());assert!(running.children[0].wait().unwrap().success(),"Core clean cancellation");
 let migration=Instant::now()+Duration::from_secs(45);loop{let result=Command::new("ip").args(["netns","exec",&running.names[2],"ping","-c","1","-W","1","10.20.1.2"]).stdout(Stdio::null()).stderr(Stdio::null()).status().unwrap();if result.success(){break;}assert!(Instant::now()<migration,"failed to reattach NAT Edge after Core loss");thread::sleep(Duration::from_secs(1));}
 assert!(Command::new("ip").args(["netns","exec",&running.names[3],"ping","-c","3","-W","2","10.20.3.1"]).status().unwrap().success(),"post-migration Edge -> remaining Core");
 if cdn{for child in &mut running.children[1..4]{assert!(Command::new("kill").args(["-TERM",&child.id().to_string()]).status().unwrap().success());assert!(child.wait().unwrap().success(),"CDN node clean cancellation");}let deadline=Instant::now()+Duration::from_secs(5);loop{let access=fs::read_to_string(deploy.join("nginx-access.log")).unwrap_or_default();if access.contains(" 101 "){eprintln!("CDN_UPGRADE_EVIDENCE {access}");break;}assert!(Instant::now()<deadline,"CDN fixture must prove real WebSocket upgrades");thread::sleep(Duration::from_millis(100));}}
}
