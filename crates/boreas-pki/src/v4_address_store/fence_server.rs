//! One linearizable address-fence authority, reached by `UnixSocketCheckpoint`.
//!
//! Every allocator process that may own the same pool connects here. This
//! process is the only writer of the fencing token and of the checkpoint head.
//! The image is one file, replaced by same-directory rename after `fsync`:
//!
//! ```text
//! BAFS | version 1 | token u64be | present u8 | sequence u64be | digest [u8;32]
//! ```
//!
//! `token` starts at 2 (1 is reserved for `LocalCheckpoint` and is never a
//! cross-host owner). `acquire` persists `token + 1` before the reply, so a
//! lost reply still retires the previous owner. `compare_advance` accepts only
//! the current token and a strictly newer sequence, then persists the new head
//! before acknowledging it. A file whose token or sequence moves backwards is
//! rejected on open and never rewritten. Crash leftovers (`*.staging`) fail
//! closed; the operator deletes them only after deciding which image is real.

use super::{Head, StoreError};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

const IMAGE_MAGIC: &[u8; 4] = b"BAFS";
const IMAGE_VERSION: u8 = 1;
const IMAGE_LEN: usize = 4 + 1 + 8 + 1 + 8 + 32;

const PROTO_MAGIC: &[u8; 4] = b"BAFX";
const PROTO_VERSION: u8 = 1;
const OP_TOKEN: u8 = 1;
const OP_CURRENT: u8 = 2;
const OP_CAS: u8 = 3;
const OP_ACQUIRE: u8 = 4;
const REQUEST_LEN: usize = 95;
const RESPONSE_LEN: usize = 54;

/// First token this authority will hand out. Greater than the single-host token.
const INITIAL_TOKEN: u64 = 2;

struct Image {
    token: u64,
    head: Option<Head>,
}

fn encode_image(image: &Image) -> [u8; IMAGE_LEN] {
    let mut out = [0u8; IMAGE_LEN];
    out[..4].copy_from_slice(IMAGE_MAGIC);
    out[4] = IMAGE_VERSION;
    out[5..13].copy_from_slice(&image.token.to_be_bytes());
    if let Some(head) = image.head {
        out[13] = 1;
        out[14..22].copy_from_slice(&head.sequence.to_be_bytes());
        out[22..54].copy_from_slice(&head.digest);
    }
    out
}

fn decode_image(bytes: &[u8]) -> Result<Image, StoreError> {
    if bytes.len() != IMAGE_LEN || &bytes[..4] != IMAGE_MAGIC || bytes[4] != IMAGE_VERSION {
        return Err(StoreError);
    }
    let token = u64::from_be_bytes(bytes[5..13].try_into().map_err(|_| StoreError)?);
    if token <= 1 {
        return Err(StoreError);
    }
    let head = match bytes[13] {
        0 => None,
        1 => {
            let sequence = u64::from_be_bytes(bytes[14..22].try_into().map_err(|_| StoreError)?);
            if sequence == 0 {
                return Err(StoreError);
            }
            Some(Head {
                sequence,
                digest: bytes[22..54].try_into().map_err(|_| StoreError)?,
            })
        }
        _ => return Err(StoreError),
    };
    Ok(Image { token, head })
}

fn options(create: bool) -> OpenOptions {
    let mut opened = OpenOptions::new();
    opened
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    if create {
        opened.create_new(true);
    }
    opened
}

fn sync_parent(path: &Path) -> Result<(), StoreError> {
    File::open(path.parent().ok_or(StoreError)?)
        .and_then(|dir| dir.sync_all())
        .map_err(|_| StoreError)
}

fn side(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

fn check_private(path: &Path, owner: u32) -> Result<(), StoreError> {
    let meta = fs::symlink_metadata(path).map_err(|_| StoreError)?;
    if meta.file_type().is_symlink()
        || meta.uid() != owner
        || meta.mode() & 0o077 != 0
        || meta.nlink() != 1
    {
        return Err(StoreError);
    }
    Ok(())
}

fn read_image(path: &Path, owner: u32) -> Result<Image, StoreError> {
    check_private(path, owner)?;
    let mut file = options(false).open(path).map_err(|_| StoreError)?;
    let meta = file.metadata().map_err(|_| StoreError)?;
    if !meta.is_file() || meta.len() != IMAGE_LEN as u64 {
        return Err(StoreError);
    }
    let mut buf = [0u8; IMAGE_LEN];
    file.read_exact(&mut buf).map_err(|_| StoreError)?;
    decode_image(&buf)
}

fn write_image(path: &Path, owner: u32, image: &Image) -> Result<(), StoreError> {
    let staging = side(path, ".staging");
    if fs::symlink_metadata(&staging).is_ok() {
        return Err(StoreError);
    }
    {
        let mut file = options(true).open(&staging).map_err(|_| StoreError)?;
        check_private(&staging, owner)?;
        file.write_all(&encode_image(image))
            .map_err(|_| StoreError)?;
        file.sync_all().map_err(|_| StoreError)?;
    }
    sync_parent(path)?;
    fs::rename(&staging, path).map_err(|_| StoreError)?;
    sync_parent(path)?;
    let written = read_image(path, owner)?;
    if written.token != image.token || written.head != image.head {
        return Err(StoreError);
    }
    Ok(())
}

/// Durable authority state. Not `Sync`: one thread owns every mutation.
pub struct FenceState {
    path: PathBuf,
    owner: u32,
    image: Image,
}

impl FenceState {
    /// Create the authority file at token 2 with no head. Refuses an existing
    /// image or a leftover stage; never resets a token that was already issued.
    pub fn create(path: &Path, owner: u32) -> Result<Self, StoreError> {
        if !path.is_absolute() {
            return Err(StoreError);
        }
        if fs::symlink_metadata(path).is_ok()
            || fs::symlink_metadata(side(path, ".staging")).is_ok()
        {
            return Err(StoreError);
        }
        let image = Image {
            token: INITIAL_TOKEN,
            head: None,
        };
        write_image(path, owner, &image)?;
        Ok(Self {
            path: path.to_path_buf(),
            owner,
            image,
        })
    }

    /// Reopen an existing image. A staging file, a token of 0 or 1, or a
    /// zero sequence is a hard failure. Nothing is initialized on absence.
    pub fn open(path: &Path, owner: u32) -> Result<Self, StoreError> {
        if !path.is_absolute() {
            return Err(StoreError);
        }
        if fs::symlink_metadata(side(path, ".staging")).is_ok() {
            return Err(StoreError);
        }
        let image = read_image(path, owner)?;
        Ok(Self {
            path: path.to_path_buf(),
            owner,
            image,
        })
    }

    pub fn token(&self) -> u64 {
        self.image.token
    }

    pub fn head(&self) -> Option<Head> {
        self.image.head
    }

    /// Persist the next token before returning it. The previous token can no
    /// longer pass `cas`, including when the caller never sees this reply.
    pub fn acquire(&mut self) -> Result<u64, StoreError> {
        let next = self.image.token.checked_add(1).ok_or(StoreError)?;
        let updated = Image {
            token: next,
            head: self.image.head,
        };
        write_image(&self.path, self.owner, &updated)?;
        self.image = updated;
        Ok(next)
    }

    /// Linearizable compare-and-swap of the head under the current token.
    /// Sequence must strictly increase. A stale token cannot read as success
    /// and cannot move the head backwards.
    pub fn cas(&mut self, token: u64, old: Option<Head>, new: Head) -> Result<(), StoreError> {
        if token != self.image.token
            || token <= 1
            || old != self.image.head
            || new.sequence == 0
            || old.is_some_and(|prior| new.sequence <= prior.sequence)
        {
            return Err(StoreError);
        }
        let updated = Image {
            token: self.image.token,
            head: Some(new),
        };
        write_image(&self.path, self.owner, &updated)?;
        self.image = updated;
        Ok(())
    }
}

fn put_reply(status: u8, token: u64, head: Option<Head>) -> [u8; RESPONSE_LEN] {
    let mut buf = [0u8; RESPONSE_LEN];
    buf[..4].copy_from_slice(PROTO_MAGIC);
    buf[4] = status;
    buf[5..13].copy_from_slice(&token.to_be_bytes());
    if let Some(head) = head {
        buf[13] = 1;
        buf[14..22].copy_from_slice(&head.sequence.to_be_bytes());
        buf[22..54].copy_from_slice(&head.digest);
    }
    buf
}

fn reply_err(stream: &mut UnixStream, token: u64, head: Option<Head>) {
    let _ = stream.write_all(&put_reply(1, token, head));
}

fn handle(stream: &mut UnixStream, state: &mut FenceState) {
    if stream.set_read_timeout(Some(REQUEST_DEADLINE)).is_err()
        || stream.set_write_timeout(Some(REQUEST_DEADLINE)).is_err()
    {
        return;
    }
    let token = state.token();
    let head = state.head();
    let mut frame = [0u8; REQUEST_LEN];
    if stream.read_exact(&mut frame).is_err() {
        reply_err(stream, token, head);
        return;
    }
    let mut extra = [0u8; 1];
    match stream.read(&mut extra) {
        Ok(0) => {}
        _ => {
            reply_err(stream, token, head);
            return;
        }
    }
    if &frame[..4] != PROTO_MAGIC || frame[4] != PROTO_VERSION {
        reply_err(stream, state.token(), state.head());
        return;
    }
    let request_token = match frame[6..14].try_into() {
        Ok(bytes) => u64::from_be_bytes(bytes),
        Err(_) => {
            reply_err(stream, state.token(), state.head());
            return;
        }
    };
    let old = match frame[14] {
        0 => None,
        1 => {
            let sequence = match frame[15..23].try_into() {
                Ok(bytes) => u64::from_be_bytes(bytes),
                Err(_) => {
                    reply_err(stream, state.token(), state.head());
                    return;
                }
            };
            let digest = match frame[23..55].try_into() {
                Ok(bytes) => bytes,
                Err(_) => {
                    reply_err(stream, state.token(), state.head());
                    return;
                }
            };
            Some(Head { sequence, digest })
        }
        _ => {
            reply_err(stream, state.token(), state.head());
            return;
        }
    };
    let new = {
        let sequence = match frame[55..63].try_into() {
            Ok(bytes) => u64::from_be_bytes(bytes),
            Err(_) => {
                reply_err(stream, state.token(), state.head());
                return;
            }
        };
        let digest = match frame[63..95].try_into() {
            Ok(bytes) => bytes,
            Err(_) => {
                reply_err(stream, state.token(), state.head());
                return;
            }
        };
        Head { sequence, digest }
    };
    let empty_head = old.is_none()
        && frame[15..55].iter().all(|byte| *byte == 0)
        && new.sequence == 0
        && new.digest == [0; 32];
    let response = match frame[5] {
        OP_TOKEN => {
            if request_token != state.token() || !empty_head {
                put_reply(1, state.token(), None)
            } else {
                put_reply(0, state.token(), None)
            }
        }
        OP_ACQUIRE => {
            if request_token != 0 || !empty_head {
                put_reply(1, state.token(), state.head())
            } else {
                match state.acquire() {
                    Ok(issued) => put_reply(0, issued, None),
                    Err(_) => put_reply(1, state.token(), state.head()),
                }
            }
        }
        OP_CURRENT => {
            if request_token != state.token() || !empty_head {
                put_reply(1, state.token(), state.head())
            } else {
                put_reply(0, state.token(), state.head())
            }
        }
        OP_CAS => match state.cas(request_token, old, new) {
            Ok(()) => put_reply(0, state.token(), state.head()),
            Err(_) => put_reply(1, state.token(), state.head()),
        },
        _ => put_reply(1, state.token(), state.head()),
    };
    let _ = stream.write_all(&response);
}

struct BoundSocket {
    listener: UnixListener,
    device: u64,
    inode: u64,
}

fn socket_inode(path: &Path) -> Option<(u64, u64)> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        return None;
    }
    Some((meta.dev(), meta.ino()))
}

fn unlink_if_same_inode(path: &Path, device: u64, inode: u64) {
    if socket_inode(path) == Some((device, inode)) {
        let _ = fs::remove_file(path);
    }
}

fn bind_socket(path: &Path, owner: u32) -> Result<BoundSocket, StoreError> {
    if !path.is_absolute() {
        return Err(StoreError);
    }
    if fs::symlink_metadata(path).is_ok() {
        return Err(StoreError);
    }
    let listener = UnixListener::bind(path).map_err(|_| StoreError)?;
    let bound = match fs::metadata(path) {
        Ok(meta) => meta,
        Err(_) => {
            let _ = fs::remove_file(path);
            return Err(StoreError);
        }
    };
    // `local_addr` is the path passed to bind, not a followed symlink. Path
    // metadata taken immediately after bind must be that socket inode.
    let listened = match listener.local_addr() {
        Ok(address) => address,
        Err(_) => {
            unlink_if_same_inode(path, bound.dev(), bound.ino());
            return Err(StoreError);
        }
    };
    let reject = listened.as_pathname() != Some(path)
        || bound.uid() != owner
        || !bound.file_type().is_socket();
    if reject {
        unlink_if_same_inode(path, bound.dev(), bound.ino());
        return Err(StoreError);
    }
    let mut perms = bound.permissions();
    perms.set_mode(0o600);
    if fs::set_permissions(path, perms).is_err() {
        unlink_if_same_inode(path, bound.dev(), bound.ino());
        return Err(StoreError);
    }
    let mode = match fs::metadata(path) {
        Ok(meta) => meta,
        Err(_) => {
            unlink_if_same_inode(path, bound.dev(), bound.ino());
            return Err(StoreError);
        }
    };
    if mode.dev() != bound.dev()
        || mode.ino() != bound.ino()
        || mode.mode() & 0o777 != 0o600
        || mode.uid() != owner
        || mode.nlink() != 1
        || !mode.file_type().is_socket()
    {
        unlink_if_same_inode(path, bound.dev(), bound.ino());
        return Err(StoreError);
    }
    Ok(BoundSocket {
        listener,
        device: bound.dev(),
        inode: bound.ino(),
    })
}

/// One client exchange. A peer that stalls cannot hold the authority thread
/// past this deadline, so `Drop` can join.
const REQUEST_DEADLINE: Duration = Duration::from_secs(2);
/// Idle `accept` is non-blocking. Stop is observed on this bound even when the
/// socket path was replaced and a wake connect would hit the wrong inode.
const ACCEPT_POLL: Duration = Duration::from_millis(20);

/// Listening fence authority. `serve` handles one connection at a time so the
/// token and head stay linearizable without a second lock. Drop sets the stop
/// flag, connects only when the path is still the bound inode, unlinks that
/// inode, and joins. Accept polls, so a replaced path cannot stall shutdown.
pub struct FenceServer {
    path: PathBuf,
    device: u64,
    inode: u64,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl FenceServer {
    /// Bind `socket` (mode 0600, owned by `owner`) and serve `state` until drop.
    /// `state` must already be `create`d or `open`ed. The socket path must not
    /// exist. One connection is served at a time; a slow client blocks the next
    /// one, which is the linearization order.
    pub fn spawn(socket: &Path, owner: u32, mut state: FenceState) -> Result<Self, StoreError> {
        let bound = bind_socket(socket, owner)?;
        let path = socket.to_path_buf();
        let device = bound.device;
        let inode = bound.inode;
        let listener = bound.listener;
        if listener.set_nonblocking(true).is_err() {
            unlink_if_same_inode(&path, device, inode);
            return Err(StoreError);
        }
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let join = std::thread::spawn(move || {
            loop {
                if flag.load(Ordering::Acquire) {
                    break;
                }
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        if flag.load(Ordering::Acquire) {
                            break;
                        }
                        handle(&mut stream, &mut state);
                    }
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            || error.kind() == std::io::ErrorKind::Interrupted =>
                    {
                        std::thread::sleep(ACCEPT_POLL);
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            path,
            device,
            inode,
            stop,
            join: Some(join),
        })
    }

    pub fn socket(&self) -> &Path {
        &self.path
    }
}

impl Drop for FenceServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        // Wake only the inode we bound. A replaced path is not connected, and
        // the accept loop still observes `stop` within `ACCEPT_POLL`.
        if socket_inode(&self.path) == Some((self.device, self.inode)) {
            let _ = UnixStream::connect(&self.path);
        }
        unlink_if_same_inode(&self.path, self.device, self.inode);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v4_address_store::{Checkpoint, UnixSocketCheckpoint};
    use std::os::unix::fs::MetadataExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static ID: AtomicU64 = AtomicU64::new(0);

    fn dir() -> (PathBuf, u32) {
        let path = std::env::temp_dir().join(format!(
            "boreas-fence-server-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        let owner = fs::metadata(&path).unwrap().uid();
        (path, owner)
    }

    #[test]
    fn two_clients_share_one_authority_and_a_stale_token_cannot_roll_back() {
        let (dir, owner) = dir();
        let image = dir.join("authority");
        let socket = dir.join("fence.sock");
        let state = FenceState::create(&image, owner).unwrap();
        assert!(FenceState::create(&image, owner).is_err());
        let server = FenceServer::spawn(&socket, owner, state).unwrap();

        let mut first = UnixSocketCheckpoint::open(&socket).unwrap();
        let mut second = UnixSocketCheckpoint::open(&socket).unwrap();
        let token_a = first.owner_fencing_token().unwrap();
        // Create stores token 2 and never hands it out. The first acquire
        // persists 3. Taking the second token retires 3 before any CAS, so
        // the first owner can no longer move the head.
        assert_eq!(token_a, 3);
        let token_b = second.owner_fencing_token().unwrap();
        assert!(token_b > token_a);
        assert!(first.owner_fencing_token().is_err());

        let head = Head {
            sequence: 1,
            digest: [4; 32],
        };
        let next = Head {
            sequence: 2,
            digest: [5; 32],
        };
        let rolled = Head {
            sequence: 1,
            digest: [9; 32],
        };
        assert!(first.compare_advance_fenced(token_a, None, head).is_err());
        second.compare_advance_fenced(token_b, None, head).unwrap();
        assert_eq!(second.current().unwrap(), Some(head));
        assert!(
            first
                .compare_advance_fenced(token_a, Some(head), next)
                .is_err()
        );
        assert!(
            second
                .compare_advance_fenced(token_b, Some(head), rolled)
                .is_err()
        );
        second
            .compare_advance_fenced(token_b, Some(head), next)
            .unwrap();
        // A retired token cannot read as current: the fence contract is
        // that a stale token can neither read as current nor advance the
        // journal. Only the owner holding `token_b` sees the head.
        assert!(first.current().is_err());
        assert_eq!(second.current().unwrap(), Some(next));
        drop(first);
        drop(second);
        drop(server);

        let reopened = FenceState::open(&image, owner).unwrap();
        assert_eq!(reopened.token(), token_b);
        assert_eq!(reopened.head(), Some(next));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cas_refuses_a_fork_and_a_token_from_before_acquire() {
        let (dir, owner) = dir();
        let image = dir.join("authority");
        let mut state = FenceState::create(&image, owner).unwrap();
        let first = state.acquire().unwrap();
        let head = Head {
            sequence: 4,
            digest: [6; 32],
        };
        state.cas(first, None, head).unwrap();
        let second = state.acquire().unwrap();
        assert!(
            state
                .cas(first, Some(head), Head {
                    sequence: 5,
                    digest: [7; 32]
                })
                .is_err()
        );
        assert!(
            state
                .cas(second, Some(head), Head {
                    sequence: 3,
                    digest: [8; 32]
                })
                .is_err()
        );
        assert!(
            state
                .cas(second, None, Head {
                    sequence: 5,
                    digest: [8; 32]
                })
                .is_err()
        );
        assert_eq!(state.head(), Some(head));
        assert_eq!(state.token(), second);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reopen_refuses_a_regressed_token_or_a_leftover_stage() {
        let (dir, owner) = dir();
        let image = dir.join("authority");
        let mut state = FenceState::create(&image, owner).unwrap();
        let issued = state.acquire().unwrap();
        assert_eq!(issued, 3);
        drop(state);
        let bytes = fs::read(&image).unwrap();
        let mut regressed = bytes.clone();
        regressed[5..13].copy_from_slice(&1u64.to_be_bytes());
        fs::write(&image, &regressed).unwrap();
        assert!(FenceState::open(&image, owner).is_err());
        fs::write(&image, &bytes).unwrap();
        fs::write(side(&image, ".staging"), &bytes).unwrap();
        assert!(FenceState::open(&image, owner).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cas_is_durable_before_the_reply_and_restart_keeps_it() {
        let (dir, owner) = dir();
        let image = dir.join("authority");
        let socket = dir.join("fence.sock");
        let server =
            FenceServer::spawn(&socket, owner, FenceState::create(&image, owner).unwrap()).unwrap();
        let mut client = UnixSocketCheckpoint::open(&socket).unwrap();
        let token = client.owner_fencing_token().unwrap();
        let head = Head {
            sequence: 7,
            digest: [3; 32],
        };
        client.compare_advance_fenced(token, None, head).unwrap();
        drop(client);
        drop(server);
        let again =
            FenceServer::spawn(&socket, owner, FenceState::open(&image, owner).unwrap()).unwrap();
        let mut client = UnixSocketCheckpoint::open(&socket).unwrap();
        assert_eq!(client.current().unwrap(), Some(head));
        assert!(
            client
                .compare_advance_fenced(token, Some(head), Head {
                    sequence: 8,
                    digest: [1; 32]
                })
                .is_err()
        );
        let fresh = client.owner_fencing_token().unwrap();
        assert!(fresh > token);
        drop(client);
        drop(again);
        fs::remove_dir_all(dir).unwrap();
    }
}
