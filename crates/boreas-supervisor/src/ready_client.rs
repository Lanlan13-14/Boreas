//! Bounded client for the supervisor's trial-readiness challenge.
//!
//! This reports caller-supplied runtime facts to the supervisor; it does not
//! attest artifact identity or independently prove those facts. In verified
//! mode, the supervisor separately binds the peer PID to the sealed ELF.

/// Set by the supervisor only for a readiness-gated child.
pub const SOCKET_ENV: &str = "BOREAS_READY_SOCKET";
/// Verified service opens an existing TUN without administrative capabilities.
pub const PROVISIONED_TUN_ENV: &str = "BOREAS_PROVISIONED_TUN";
/// Durable policy and status schema supported by the Linux daemon.
pub const DAEMON_STATE_SCHEMA: &str = "boreas-node-state-v1";
/// Unified node v3 durable authority/attachment state. Not interchangeable with
/// the legacy daemon schema or a v3 config document's syntactic version.
pub const NODE_STATE_SCHEMA: &str = "boreas-node-state-v3";

pub fn supported_state_schema(schema: &str) -> bool {
    matches!(schema, DAEMON_STATE_SCHEMA | NODE_STATE_SCHEMA)
}

use std::fmt;
use std::io;
#[cfg(target_os = "linux")]
use std::io::{Read, Write};
use std::path::Path;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use crate::readiness_protocol::{
    CHALLENGE_MAGIC, MAX_LINE_BYTES, MAX_SCHEMA_BYTES, MAX_WORKERS, RESPONSE_MAGIC,
};

#[cfg(target_os = "linux")]
const IO_TIMEOUT: Duration = Duration::from_secs(2);

#[cfg(target_os = "linux")]
use std::os::unix::net::UnixStream;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TunStatus {
    Ready,
    Absent,
}

#[derive(Debug)]
pub enum ReadyClientError {
    Io(io::Error),
    Protocol(&'static str),
    Unsupported(&'static str),
}

impl fmt::Display for ReadyClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "readiness client I/O error: {e}"),
            Self::Protocol(reason) => write!(f, "readiness client protocol error: {reason}"),
            Self::Unsupported(reason) => write!(f, "readiness client unsupported: {reason}"),
        }
    }
}
impl std::error::Error for ReadyClientError {}
impl From<io::Error> for ReadyClientError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Connect to `socket_path`, verify the supervisor peer, answer one challenge,
/// and return only after the bounded response has been written.
///
/// `schema`, `workers`, and `tun` are assertions supplied by the caller, not
/// cryptographically attested readiness evidence. The supervisor validates
/// the response and the image the peer is executing.
#[cfg(target_os = "linux")]
pub fn report_ready(
    socket_path: &Path,
    schema: &str,
    workers: u32,
    tun: TunStatus,
) -> Result<(), ReadyClientError> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    validate_report(schema, workers)?;
    let meta = std::fs::symlink_metadata(socket_path)?;
    if !meta.file_type().is_socket() || meta.mode() & 0o777 != 0o600 {
        return Err(ReadyClientError::Protocol(
            "readiness path is not a mode-0600 socket",
        ));
    }
    let uid = unsafe { libc::geteuid() };
    if meta.uid() != uid {
        return Err(ReadyClientError::Protocol(
            "readiness socket owner UID mismatch",
        ));
    }

    let deadline = Instant::now() + IO_TIMEOUT;
    // Establish the AF_UNIX connection with a nonblocking descriptor and poll
    // against the same deadline as the challenge exchange. A saturated
    // readiness backlog must fail closed, not strand the node process in a
    // blocking connect while shutdown is waiting.
    let mut stream = connect_deadline(socket_path, deadline)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut cred_len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: getsockopt fills the live credential value for this owned stream.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut cred_len,
        )
    };
    if rc != 0 || cred_len as usize != std::mem::size_of::<libc::ucred>() || cred.uid != uid {
        return Err(ReadyClientError::Protocol(
            "readiness server credentials rejected",
        ));
    }

    let line = read_bounded_line(&mut stream, deadline)?;
    let fields: Vec<_> = line.split(' ').collect();
    if fields.len() != 2 || fields[0] != CHALLENGE_MAGIC || !valid_nonce(fields[1]) {
        return Err(ReadyClientError::Protocol("invalid readiness challenge"));
    }
    let tun = match tun {
        TunStatus::Ready => "ready",
        TunStatus::Absent => "absent",
    };
    let response = format!("{RESPONSE_MAGIC} {} {schema} {workers} {tun}\n", fields[1]);
    if response.len() > MAX_LINE_BYTES {
        return Err(ReadyClientError::Protocol(
            "readiness response exceeds line limit",
        ));
    }
    if Instant::now() >= deadline {
        return Err(ReadyClientError::Protocol("readiness exchange timed out"));
    }
    write_deadline(&mut stream, response.as_bytes(), deadline)?;
    stream.flush()?;
    Ok(())
}

/// AF_UNIX readiness client peer credentials are only implemented on Linux.
#[cfg(not(target_os = "linux"))]
pub fn report_ready(
    _socket_path: &Path,
    _schema: &str,
    _workers: u32,
    _tun: TunStatus,
) -> Result<(), ReadyClientError> {
    Err(ReadyClientError::Unsupported(
        "server peer credential verification is implemented only on Linux",
    ))
}

#[cfg(target_os = "linux")]
fn connect_deadline(path: &Path, deadline: Instant) -> io::Result<UnixStream> {
    use std::os::{fd::{AsRawFd, FromRawFd}, unix::ffi::OsStrExt};
    let name = path.as_os_str().as_bytes();
    let mut address = libc::sockaddr_un {
        sun_family: libc::AF_UNIX as libc::sa_family_t,
        sun_path: [0; 108],
    };
    if name.is_empty() || name.len() >= address.sun_path.len() || name.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid readiness socket path"));
    }
    for (output, input) in address.sun_path.iter_mut().zip(name) {
        *output = *input as libc::c_char;
    }
    // SAFETY: a fresh descriptor is wrapped immediately and is never aliased.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 { return Err(io::Error::last_os_error()); }
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    let length = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + name.len() + 1) as libc::socklen_t;
    // SAFETY: address is initialized and length includes its terminating NUL.
    if unsafe { libc::connect(fd, (&address as *const libc::sockaddr_un).cast(), length) } != 0 {
        let error = io::Error::last_os_error();
        // Linux AF_UNIX backlog pressure is EAGAIN, not an asynchronous dial.
        // Fail immediately rather than poll an unconnected socket as writable.
        if error.raw_os_error() != Some(libc::EINPROGRESS) { return Err(error); }
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() { return Err(io::Error::new(io::ErrorKind::TimedOut, "readiness connect timed out")); }
            let mut poll = libc::pollfd { fd: stream.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
            let millis = remaining.as_millis().max(1).min(i32::MAX as u128) as i32;
            // SAFETY: poll points to one live initialized pollfd.
            let result = unsafe { libc::poll(&mut poll, 1, millis) };
            if result < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted { continue; }
                return Err(error);
            }
            if result == 0 { continue; }
            let mut error: libc::c_int = 0;
            let mut length = std::mem::size_of_val(&error) as libc::socklen_t;
            // SAFETY: output pointers describe the live integer value.
            if unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_ERROR, (&mut error as *mut libc::c_int).cast(), &mut length) } != 0 {
                return Err(io::Error::last_os_error());
            }
            if error != 0 { return Err(io::Error::from_raw_os_error(error)); }
            break;
        }
    }
    if Instant::now() >= deadline { return Err(io::Error::new(io::ErrorKind::TimedOut, "readiness connect timed out")); }
    // Exchange operations use remaining-deadline SO_RCVTIMEO/SO_SNDTIMEO.
    stream.set_nonblocking(false)?;
    Ok(stream)
}

#[cfg(target_os = "linux")]
fn validate_report(schema: &str, workers: u32) -> Result<(), ReadyClientError> {
    if schema.is_empty()
        || schema.len() > MAX_SCHEMA_BYTES
        || schema.starts_with('.')
        || !schema
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
    {
        return Err(ReadyClientError::Protocol(
            "invalid state schema identifier",
        ));
    }
    if workers == 0 || workers > MAX_WORKERS {
        return Err(ReadyClientError::Protocol("worker count out of range"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn read_bounded_line(
    stream: &mut std::os::unix::net::UnixStream,
    deadline: Instant,
) -> Result<String, ReadyClientError> {
    let mut bytes = Vec::with_capacity(96);
    loop {
        if Instant::now() >= deadline {
            return Err(ReadyClientError::Protocol("readiness exchange timed out"));
        }
        stream.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
        let mut byte = [0u8; 1];
        match stream.read(&mut byte) {
            Ok(0) => return Err(ReadyClientError::Protocol("server closed before challenge")),
            Ok(_) if byte[0] == b'\n' => {
                if bytes.last() == Some(&b'\r') {
                    bytes.pop();
                }
                return String::from_utf8(bytes)
                    .map_err(|_| ReadyClientError::Protocol("challenge is not UTF-8"));
            }
            Ok(_) => {
                if bytes.len() >= MAX_LINE_BYTES {
                    return Err(ReadyClientError::Protocol("challenge exceeds line limit"));
                }
                bytes.push(byte[0]);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(ReadyClientError::Protocol("readiness challenge timed out"));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
}

#[cfg(target_os = "linux")]
fn write_deadline(
    stream: &mut std::os::unix::net::UnixStream,
    mut bytes: &[u8],
    deadline: Instant,
) -> Result<(), ReadyClientError> {
    while !bytes.is_empty() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ReadyClientError::Protocol("readiness exchange timed out"));
        }
        stream.set_write_timeout(Some(remaining))?;
        match stream.write(bytes) {
            Ok(0) => return Err(ReadyClientError::Protocol("server closed during response")),
            Ok(n) => bytes = &bytes[n..],
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(ReadyClientError::Protocol("readiness response timed out"));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::{fd::AsRawFd, unix::{fs::PermissionsExt, net::UnixListener}};

    #[test]
    fn only_explicit_durable_schema_contracts_are_supported() {
        assert!(supported_state_schema(DAEMON_STATE_SCHEMA));
        assert!(supported_state_schema(NODE_STATE_SCHEMA));
        for schema in ["3", "boreas-node-state-v2", "boreas-node-state-v4", ""] {
            assert!(!supported_state_schema(schema));
        }
    }

    #[test]
    fn missing_and_oversized_socket_paths_fail_without_waiting() {
        let missing = std::env::temp_dir().join(format!("boreas-ready-missing-{}", std::process::id())).join("socket");
        let start = Instant::now();
        assert!(connect_deadline(&missing, start + IO_TIMEOUT).is_err());
        let long = std::path::PathBuf::from(format!("/{}", "x".repeat(108)));
        assert_eq!(connect_deadline(&long, start + IO_TIMEOUT).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn saturated_backlog_does_not_block_readiness_connect() {
        let root = std::env::temp_dir().join(format!("boreas-ready-backlog-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir(&root).unwrap();
        let socket = root.join("ready.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        // The std default backlog can exceed 256; explicitly clamp it so this
        // proves connection pressure rather than only a challenge timeout.
        assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 1) }, 0);
        let mut filled = Vec::new();
        let mut saturated = false;
        for _ in 0..16 {
            match connect_deadline(&socket, Instant::now() + Duration::from_millis(100)) {
                Ok(stream) => filled.push(stream),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => { saturated = true; break; },
                Err(error) => panic!("unexpected backlog fill error: {error}"),
            }
        }
        assert!(saturated && !filled.is_empty(), "kernel backlog must actually be full");
        let start = Instant::now();
        assert!(report_ready(&socket, NODE_STATE_SCHEMA, 1, TunStatus::Ready).is_err());
        assert!(start.elapsed() < Duration::from_millis(500), "full backlog blocked readiness connect");
        drop(filled);
        drop(listener);
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(target_os = "linux")]
fn valid_nonce(nonce: &str) -> bool {
    nonce.len() == 64
        && nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
