//! Real dual-signed static release admission and sealed node execution, CI only.
use super::*;

pub(super) struct VerifiedProcess {
    pub supervisor: PathBuf,
    pub store: PathBuf,
    pub state: PathBuf,
    pub config: PathBuf,
    pub spool: PathBuf,
    pub artifact: PathBuf,
    pub uid: String,
    pub gid: String,
    pub ed: PKey<Private>,
    pub ml: PKey<Private>,
}
impl VerifiedProcess {
    pub fn prepare(f: &Fixture, dir: &Path, artifact: &Path, supervisor: &Path, config: &Path, uid: &str, gid: &str) -> Self {
        let store=dir.join("releases");let spool=dir.join("release-inputs");
        for path in [&store,&spool]{fs::DirBuilder::new().mode(0o700).create(path).unwrap();}
        let ca=f._temp.0.join("ca");
        let result=Self{supervisor:supervisor.into(),store,state:dir.join("state"),config:config.into(),spool,artifact:artifact.into(),uid:uid.into(),gid:gid.into(),ed:PKey::private_key_from_der(&read(&ca,"root.ed25519.key")).unwrap(),ml:PKey::private_key_from_der(&read(&ca,"root.mldsa65.key")).unwrap()};
        result.emit(1,artifact);
        assert!(result.stage(false).status.success(),"initial verified staging");result
    }
    fn emit(&self,seq:u64,artifact:&Path){
        let output=Command::new("python3").args(["-c", "import datetime,hashlib,json,pathlib,sys; p=pathlib.Path(sys.argv[1]); t=datetime.datetime.now(datetime.timezone.utc); stamp=lambda n:(t+datetime.timedelta(seconds=n)).strftime('%Y-%m-%dT%H:%M:%SZ'); print(json.dumps(dict(product='boreas',manifest_version=1,sequence=int(sys.argv[2]),published_at=stamp(-120),issued_at=stamp(-90),expires=stamp(3600),min_compatible_state='boreas-node-state-v3',signing_key_id='ci-release',assets=[dict(name='node-static',arch='x86_64-unknown-linux-musl',size=p.stat().st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest(),url='https://example.invalid/node-static')])))",artifact.to_str().unwrap(),&seq.to_string()]).output().unwrap();assert!(output.status.success());
        put(&self.spool,"manifest.json",&output.stdout);put(&self.spool,"ed.sig",&sign(&self.ed,&output.stdout));put(&self.spool,"ml.sig",&sign(&self.ml,&output.stdout));put(&self.spool,"ed.der",&self.ed.public_key_to_der().unwrap());put(&self.spool,"ml.der",&self.ml.public_key_to_der().unwrap());
        fs::copy(artifact,self.spool.join("artifact")).unwrap();fs::set_permissions(self.spool.join("artifact"),fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Command::new("chown").args(["-R",&format!("{}:{}",self.uid,self.gid)]).arg(&self.spool).arg(&self.store).status().unwrap().success());
    }
    fn command(&self)->Command{let mut c=Command::new("setpriv");c.args(["--reuid",&self.uid,"--regid",&self.gid,"--clear-groups","--bounding-set=-all","--no-new-privs"]).arg(&self.supervisor);c}
    fn stage(&self,verify:bool)->std::process::Output{
        let mut c=self.command();c.arg(if verify{"verify-stage"}else{"stage"}).arg("--store").arg(&self.store);
        for(flag,file)in [("--manifest","manifest.json"),("--artifact","artifact"),("--root-ed25519-der","ed.der"),("--root-mldsa65-der","ml.der"),("--ed25519-signature","ed.sig"),("--mldsa65-signature","ml.sig")]{c.arg(flag).arg(self.spool.join(file));}
        let out=c.args(["--root-key-id","ci-release","--min-sequence","1"]).output().unwrap();eprintln!("verified stage: {}{}",String::from_utf8_lossy(&out.stdout),String::from_utf8_lossy(&out.stderr));out
    }
    pub fn configure(&self,c:&mut Command){c.arg(&self.supervisor).arg("supervise").arg("--store").arg(&self.store).arg("--writable-state").arg(&self.state).args(["--require-verified","--min-run-sequence","1","--ready-timeout-ms","60000","--ready-expected-schema","boreas-node-state-v3","--ready-require-tun","yes","--","{version}/boreas","node","run","--config"]).arg(&self.config);}
    pub fn confirmed(&self)->bool{let out=self.command().arg("status").arg("--store").arg(&self.store).arg("--json").output().unwrap();out.status.success()&&String::from_utf8_lossy(&out.stdout).contains("\"phase\":\"Confirmed\"")}
    pub fn reject_bad_signatures(&self){
        let before=fs::read(self.store.join("verified-release.state")).unwrap();
        for file in ["ed.sig","ml.sig"]{let original=fs::read(self.spool.join(file)).unwrap();put(&self.spool,file,&vec![0;original.len()]);assert!(Command::new("chown").arg(format!("{}:{}",self.uid,self.gid)).arg(self.spool.join(file)).status().unwrap().success());assert!(!self.stage(false).status.success(),"dual signatures are AND");put(&self.spool,file,&original);assert!(Command::new("chown").arg(format!("{}:{}",self.uid,self.gid)).arg(self.spool.join(file)).status().unwrap().success());assert_eq!(fs::read(self.store.join("verified-release.state")).unwrap(),before);}
    }
    pub fn stage_failure(&self){let fail=std::env::var("BOREAS_NODE_FAILURE_BINARY").unwrap();self.emit(2,Path::new(&fail));assert!(self.stage(false).status.success());}
    pub fn stage_upgrade(&self){self.emit(3,&self.artifact);assert!(self.stage(false).status.success());}
    pub fn active(&self)->String{fs::read_to_string(self.store.join("active.version")).unwrap()}
}
