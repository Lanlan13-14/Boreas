//! Owner-only, bounded operational state for the unified node lifecycle.
//! State is supplied by the real owner, never inferred from TOML or endpoints.
use std::path::Path;

pub const STATE_SCHEMA: &str = "boreas-node-state-v3";
#[cfg(target_os = "linux")]
const MAX_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Role {
    Core,
    Edge,
    #[default]
    Unknown,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Phase {
    #[default]
    Starting,
    Recovering,
    WaitingRoute,
    Running,
    Stopping,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NodeState {
    pub role: Role,
    pub phase: Phase,
    pub workers: u32,
    pub listeners: u32,
    pub circuits: u32,
    pub tun_real: bool,
}
impl NodeState {
    pub fn validate(&self) -> Result<(), String> {
        if self.workers > 4096
            || self.listeners > 8
            || self.circuits > 4096
            || (self.role == Role::Edge && self.listeners != 0)
            || (self.role == Role::Unknown && self.phase != Phase::Starting)
            || (self.phase == Phase::Running
                && (!self.tun_real || self.workers == 0 || self.circuits == 0))
        {
            return Err("inconsistent node lifecycle state".into());
        }
        Ok(())
    }
    pub fn to_json(self) -> Result<String, String> {
        self.validate()?;
        let role = match self.role {
            Role::Core => "core",
            Role::Edge => "edge",
            Role::Unknown => "unknown",
        };
        let phase = match self.phase {
            Phase::Starting => "starting",
            Phase::Recovering => "recovering",
            Phase::WaitingRoute => "waiting-route",
            Phase::Running => "running",
            Phase::Stopping => "stopping",
        };
        Ok(format!(
            "{{\"command\":\"node.state\",\"schema\":\"{STATE_SCHEMA}\",\"role\":\"{role}\",\"phase\":\"{phase}\",\"workers\":{},\"listeners\":{},\"circuits\":{},\"tun_real\":{}}}",
            self.workers, self.listeners, self.circuits, self.tun_real
        ))
    }
    #[cfg(target_os = "linux")]
    fn parse(input: &[u8]) -> Result<Self, String> {
        use crate::update::json::{self, Value};
        let invalid = || "invalid node state response".to_string();
        let value = json::parse(input).map_err(|_| invalid())?;
        let Value::Object(fields) = &value else {
            return Err(invalid());
        };
        if fields.len() != 8 {
            return Err(invalid());
        }
        let field = |key| value.get(key).map_err(|_| invalid());
        if field("command")?.string() != Some("node.state")
            || field("schema")?.string() != Some(STATE_SCHEMA)
        {
            return Err(invalid());
        }
        let role = match field("role")?.string() {
            Some("core") => Role::Core,
            Some("edge") => Role::Edge,
            Some("unknown") => Role::Unknown,
            _ => return Err(invalid()),
        };
        let phase = match field("phase")?.string() {
            Some("starting") => Phase::Starting,
            Some("recovering") => Phase::Recovering,
            Some("waiting-route") => Phase::WaitingRoute,
            Some("running") => Phase::Running,
            Some("stopping") => Phase::Stopping,
            _ => return Err(invalid()),
        };
        let count = |key| -> Result<u32, String> {
            field(key)?
                .unsigned()
                .and_then(|v| v.try_into().ok())
                .ok_or_else(invalid)
        };
        let state = Self {
            role,
            phase,
            workers: count("workers")?,
            listeners: count("listeners")?,
            circuits: count("circuits")?,
            tun_real: field("tun_real")?.boolean().ok_or_else(invalid)?,
        };
        state.validate()?;
        Ok(state)
    }
}

pub fn run_cli(args: &[String]) -> (u8, String, String) {
    let [flag, socket] = args else {
        return (
            2,
            String::new(),
            "node state --socket <absolute-state-dir/node.sock>".into(),
        );
    };
    if flag != "--socket" {
        return (2, String::new(), "node state requires --socket".into());
    }
    match query(Path::new(socket)).and_then(|state| state.to_json()) {
        Ok(json) => (0, json, String::new()),
        Err(e) => (
            2,
            String::new(),
            format!("error: node state unavailable: {e}"),
        ),
    }
}

#[cfg(not(target_os = "linux"))]
pub fn query(_socket: &Path) -> Result<NodeState, String> {
    Err("node state requires Linux peer credentials".into())
}
#[cfg(target_os = "linux")]
#[allow(
    unused_imports,
    reason = "StateServer is consumed by the feature-gated unified Linux owner"
)]
pub use linux::{StateServer, query};

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{
        fs::{self, File, OpenOptions},
        io::{self, Read, Write},
        os::{
            fd::AsRawFd,
            unix::{
                fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
                net::{UnixListener, UnixStream},
            },
        },
        path::PathBuf,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
        thread::{self, JoinHandle},
        time::{Duration, Instant},
    };
    const TIMEOUT: Duration = Duration::from_secs(1);
    fn error(_: impl std::fmt::Display) -> String {
        "node state I/O rejected".into()
    }
    fn peer(stream: &UnixStream) -> Result<(), String> {
        let mut cred = libc::ucred {
            pid: 0,
            uid: u32::MAX,
            gid: u32::MAX,
        };
        let mut length = size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: all pointers reference live output values of the declared length.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut length,
            )
        };
        if rc != 0
            || length as usize != size_of::<libc::ucred>()
            || cred.uid != unsafe { libc::geteuid() }
        {
            return Err("node state peer UID rejected".into());
        }
        Ok(())
    }
    // Linux AF_UNIX connect is immediate or reports backlog pressure. Use
    // SOCK_NONBLOCK from creation so a saturated same-UID endpoint cannot
    // trap the query or restart probe before its exchange deadline starts.
    pub(super) fn connect(socket: &Path) -> io::Result<UnixStream> {
        use std::os::{fd::FromRawFd, unix::ffi::OsStrExt};
        let name = socket.as_os_str().as_bytes();
        let mut address = libc::sockaddr_un {
            sun_family: libc::AF_UNIX as libc::sa_family_t,
            sun_path: [0; 108],
        };
        if name.is_empty() || name.len() >= address.sun_path.len() || name.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Unix socket path",
            ));
        }
        for (output, input) in address.sun_path.iter_mut().zip(name) {
            *output = *input as libc::c_char;
        }
        // SAFETY: socket returns a new owned descriptor, wrapped immediately.
        let fd = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let stream = unsafe { UnixStream::from_raw_fd(fd) };
        let length =
            (std::mem::offset_of!(libc::sockaddr_un, sun_path) + name.len() + 1) as libc::socklen_t;
        // SAFETY: address and length describe the initialized sockaddr_un.
        if unsafe {
            libc::connect(
                stream.as_raw_fd(),
                (&address as *const libc::sockaddr_un).cast(),
                length,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(stream)
    }
    fn transfer(
        stream: &mut UnixStream,
        stop: &AtomicBool,
        request: bool,
        output: &[u8],
    ) -> Result<Vec<u8>, String> {
        stream.set_nonblocking(true).map_err(error)?;
        let deadline = Instant::now() + TIMEOUT;
        let mut sent = 0;
        let mut input = Vec::new();
        loop {
            if stop.load(Ordering::Acquire) || Instant::now() >= deadline {
                return Err("node state exchange cancelled or timed out".into());
            }
            if sent < output.len() {
                match stream.write(&output[sent..]) {
                    Ok(0) => return Err("node state peer closed".into()),
                    Ok(n) => sent += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(error(e)),
                }
            }
            if request && !output.is_empty() && sent == output.len() {
                return Ok(input);
            }
            let mut bytes = [0u8; 256];
            match stream.read(&mut bytes) {
                Ok(0) => return Err("unterminated node state response".into()),
                Ok(n) => {
                    input.extend_from_slice(&bytes[..n]);
                    let limit = if request { 6 } else { MAX_BYTES };
                    if input.len() > limit {
                        return Err("node state message too large".into());
                    }
                    if input.last() == Some(&b'\n') {
                        return Ok(input);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(error(e)),
            }
            thread::park_timeout(Duration::from_millis(2));
        }
    }
    pub fn query(socket: &Path) -> Result<NodeState, String> {
        if !socket.is_absolute() {
            return Err("node state socket must be absolute".into());
        }
        let meta = fs::symlink_metadata(socket).map_err(error)?;
        if !meta.file_type().is_socket()
            || meta.uid() != unsafe { libc::geteuid() }
            || meta.mode() & 0o777 != 0o600
        {
            return Err("node state path is not a private owned socket".into());
        }
        // The path is operational data, not authority. Peer credentials are
        // checked after connect; exchange deadline does not attest runtime facts.
        let mut stream = connect(socket).map_err(error)?;
        peer(&stream)?;
        let bytes = transfer(&mut stream, &AtomicBool::new(false), false, b"STATE\n")?;
        NodeState::parse(&bytes)
    }
    pub struct StateServer {
        state: Arc<Mutex<NodeState>>,
        stop: Arc<AtomicBool>,
        worker: Option<JoinHandle<()>>,
        directory: File,
        _lock: File,
        socket: PathBuf,
        inode: (u64, u64),
    }
    impl StateServer {
        pub fn start(state_dir: &Path, initial: NodeState) -> Result<Self, String> {
            initial.validate()?;
            if !state_dir.is_absolute() {
                return Err("node state directory must be absolute".into());
            }
            let directory = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(state_dir)
                .map_err(error)?;
            let meta = directory.metadata().map_err(error)?;
            if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
                return Err("node state directory must be private and user-owned".into());
            }
            // Anchor creation/cleanup to the opened directory, not a mutable
            // ancestor pathname. Keep this descriptor alive until shutdown.
            let anchor = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
            let lock = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(anchor.join(".node-query.lock"))
                .map_err(error)?;
            let m = lock.metadata().map_err(error)?;
            if !m.is_file() || m.uid() != meta.uid() || m.nlink() != 1 || m.mode() & 0o077 != 0 {
                return Err("unsafe node state lock".into());
            }
            // SAFETY: flock references a live owned regular file.
            if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                return Err("node state owner already active".into());
            }
            let socket = anchor.join("node.sock");
            match fs::symlink_metadata(&socket) {
                Ok(m)
                    if m.file_type().is_socket()
                        && m.uid() == meta.uid()
                        && m.mode() & 0o777 == 0o600 =>
                {
                    match connect(&socket) {
                        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                            fs::remove_file(&socket).map_err(error)?
                        }
                        _ => return Err("node state socket already active".into()),
                    }
                }
                Ok(_) => return Err("unsafe existing node state path".into()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(error(e)),
            }
            let listener = UnixListener::bind(&socket).map_err(error)?;
            let setup = (|| {
                fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).map_err(error)?;
                listener.set_nonblocking(true).map_err(error)
            })();
            if let Err(e) = setup {
                let _ = fs::remove_file(&socket);
                return Err(e);
            }
            let m = fs::symlink_metadata(&socket).map_err(error)?;
            let inode = (m.dev(), m.ino());
            let state = Arc::new(Mutex::new(initial));
            let stop = Arc::new(AtomicBool::new(false));
            let live_state = state.clone();
            let cancelled = stop.clone();
            let worker = thread::Builder::new()
                .name("boreas-state".into())
                .spawn(move || {
                    while !cancelled.load(Ordering::Acquire) {
                        match listener.accept() {
                            Ok((mut stream, _)) => {
                                if peer(&stream).is_err() {
                                    continue;
                                }
                                if transfer(&mut stream, &cancelled, true, &[]).ok().as_deref()
                                    != Some(b"STATE\n")
                                {
                                    continue;
                                }
                                let response =
                                    live_state.lock().ok().and_then(|s| s.to_json().ok());
                                if let Some(mut response) = response {
                                    response.push('\n');
                                    let _ = transfer(
                                        &mut stream,
                                        &cancelled,
                                        true,
                                        response.as_bytes(),
                                    );
                                }
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                thread::park_timeout(Duration::from_millis(5))
                            }
                            Err(_) => break,
                        }
                    }
                });
            let worker = match worker {
                Ok(worker) => worker,
                Err(e) => {
                    let _ = fs::remove_file(&socket);
                    return Err(error(e));
                }
            };
            Ok(Self {
                state,
                stop,
                worker: Some(worker),
                directory,
                _lock: lock,
                socket,
                inode,
            })
        }
        pub fn publish(&self, state: NodeState) -> Result<(), String> {
            state.validate()?;
            if self.stop.load(Ordering::Acquire)
                || self.worker.as_ref().is_none_or(JoinHandle::is_finished)
            {
                return Err("node state server stopped".into());
            }
            *self.state.lock().map_err(error)? = state;
            Ok(())
        }
        pub fn shutdown(&mut self) -> Result<(), String> {
            self.stop.store(true, Ordering::Release);
            let joined = self
                .worker
                .take()
                .map(|worker| {
                    worker.thread().unpark();
                    worker.join()
                })
                .transpose();
            // Never delete a replacement path owned by a newer process.
            if let Ok(m) = fs::symlink_metadata(&self.socket)
                && (m.dev(), m.ino()) == self.inode
            {
                fs::remove_file(&self.socket).map_err(error)?;
                self.directory.sync_all().map_err(error)?;
            }
            joined.map_err(|_| "node state worker panicked".to_string())?;
            Ok(())
        }
    }
    impl Drop for StateServer {
        fn drop(&mut self) {
            let _ = self.shutdown();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_route_is_not_business_ready_and_defaults_are_honest() {
        let state = NodeState::default();
        let output = state.to_json().unwrap();
        assert!(output.contains("\"phase\":\"starting\""));
        assert!(output.contains("\"tun_real\":false"));
        let mut state = NodeState {
            role: Role::Edge,
            phase: Phase::WaitingRoute,
            tun_real: true,
            workers: 1,
            ..NodeState::default()
        };
        state.validate().unwrap();
        state.phase = Phase::Running;
        assert!(state.validate().is_err());
        state.circuits = 1;
        state.validate().unwrap();
        state.listeners = 1;
        assert!(state.validate().is_err());
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn state_json_strict_and_no_legacy_or_unknown_schema() {
        let good = NodeState::default().to_json().unwrap();
        assert_eq!(
            NodeState::parse(good.as_bytes()).unwrap(),
            NodeState::default()
        );
        for bad in [
            good.replace(STATE_SCHEMA, "boreas-node-state-v1"),
            good.replace("\"workers\":0", "\"workers\":-1"),
            good.replace("\"starting\"", "\"running\""),
            good.replace("\"workers\":0", "\"workers\":99999999"),
            good.replace("\"workers\":0", "\"workers\":0,\"unexpected\":1"),
            good.replace("\"workers\":0", "\"workers\":0,\"workers\":1"),
        ] {
            assert!(NodeState::parse(bad.as_bytes()).is_err());
        }
    }
    #[cfg(target_os = "linux")]
    fn directory() -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "bns-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn owner_query_publish_shutdown_and_restart_are_real() {
        let dir = directory();
        let mut server = StateServer::start(&dir, NodeState::default()).unwrap();
        assert_eq!(query(&dir.join("node.sock")).unwrap(), NodeState::default());
        assert!(StateServer::start(&dir, NodeState::default()).is_err());
        let state = NodeState {
            role: Role::Core,
            phase: Phase::WaitingRoute,
            workers: 2,
            listeners: 1,
            tun_real: true,
            ..NodeState::default()
        };
        server.publish(state).unwrap();
        assert_eq!(query(&dir.join("node.sock")).unwrap(), state);
        server.shutdown().unwrap();
        assert!(!dir.join("node.sock").exists());
        assert!(query(&dir.join("node.sock")).is_err());
        drop(server);
        let mut restarted = StateServer::start(&dir, NodeState::default()).unwrap();
        assert_eq!(query(&dir.join("node.sock")).unwrap(), NodeState::default());
        restarted.shutdown().unwrap();
        drop(restarted);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn no_unlink_of_replaced_socket_and_no_symlink_or_world_readable_socket() {
        use std::os::unix::{fs::PermissionsExt, net::UnixListener};
        let dir = directory();
        let socket = dir.join("node.sock");
        let mut server = StateServer::start(&dir, NodeState::default()).unwrap();
        let alias = dir.join("alias");
        std::os::unix::fs::symlink(&socket, &alias).unwrap();
        assert!(query(&alias).is_err());
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(query(&socket).is_err());
        std::fs::remove_file(&socket).unwrap();
        let replacement = UnixListener::bind(&socket).unwrap();
        server.shutdown().unwrap();
        assert!(socket.exists());
        drop(server);
        drop(replacement);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn stalled_client_cannot_block_shutdown_and_stale_socket_recovers() {
        use std::os::unix::net::{UnixListener, UnixStream};
        let dir = directory();
        let socket = dir.join("node.sock");
        let mut server = StateServer::start(&dir, NodeState::default()).unwrap();
        let _stalled = UnixStream::connect(&socket).unwrap();
        let start = std::time::Instant::now();
        server.shutdown().unwrap();
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
        drop(server);
        let stale = UnixListener::bind(&socket).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        drop(stale);
        let mut restarted = StateServer::start(&dir, NodeState::default()).unwrap();
        query(&socket).unwrap();
        restarted.shutdown().unwrap();
        drop(restarted);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn refuses_unsafe_directory_and_regular_or_symlink_existing_path() {
        use std::os::unix::fs::PermissionsExt;
        let dir = directory();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(StateServer::start(&dir, NodeState::default()).is_err());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(dir.join("node.sock"), "not a socket").unwrap();
        assert!(StateServer::start(&dir, NodeState::default()).is_err());
        std::fs::remove_file(dir.join("node.sock")).unwrap();
        std::os::unix::fs::symlink("missing", dir.join("node.sock")).unwrap();
        assert!(StateServer::start(&dir, NodeState::default()).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(all(test, target_os = "linux"))]
mod bounded_queries {
    use super::*;
    use std::{
        fs,
        io::{BufRead, BufReader, Write},
        os::unix::{fs::PermissionsExt, net::UnixListener},
        thread,
        time::{Duration, Instant},
    };
    fn root() -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "bnq-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }
    #[test]
    fn query_rejects_incomplete_oversized_and_malformed_responses() {
        for response in [
            "{}".to_owned(),
            format!("{}\n", " ".repeat(1025)),
            "{}\n".to_owned(),
        ] {
            let directory = root();
            let path = directory.join("node.sock");
            let listener = UnixListener::bind(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut request = String::new();
                BufReader::new(&mut stream).read_line(&mut request).unwrap();
                assert_eq!(request, "STATE\n");
                let _ = stream.write_all(response.as_bytes());
            });
            assert!(query(&path).is_err());
            server.join().unwrap();
            fs::remove_dir_all(directory).unwrap();
        }
    }
    #[test]
    fn query_saturated_backlog_does_not_block_connect() {
        let directory = root();
        let path = directory.join("node.sock");
        let listener = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        // Clamp the kernel backlog: std may use SOMAXCONN (>256), in
        // which case filling 256 slots tests exchange timeout, not connect.
        use std::os::fd::AsRawFd;
        assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 1) }, 0);
        let mut filled = Vec::new();
        for _ in 0..256 {
            match super::linux::connect(&path) {
                Ok(stream) => filled.push(stream),
                Err(_) => break,
            }
        }
        assert!(!filled.is_empty());
        let start = Instant::now();
        assert!(query(&path).is_err());
        assert!(start.elapsed() < Duration::from_secs(1));
        drop(filled);
        drop(listener);
        fs::remove_dir_all(directory).unwrap();
    }
}
