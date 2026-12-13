//! Minimal deployment entry for the cross-host address fence.
//!
//! One process is the linearizable authority. Allocator hosts do not run this;
//! they open `UnixSocketCheckpoint` on the socket it binds. The state file is
//! the only copy of the fencing token and the checkpoint head. Do not restore
//! it from a backup: a restored older token would be rejected on open, and a
//! restored older head would let a retired owner publish a stale snapshot.
//!
//! ```text
//! address-fence --state /var/lib/boreas/address-fence --socket /run/boreas/address-fence.sock
//! address-fence --state ... --socket ... --create
//! ```
//!
//! `--create` provisions token 2 and an empty head. It refuses an existing
//! state file. Without `--create` the process opens the existing file and
//! serves until stdin closes or the process is signalled.

use boreas_pki::next_address_store::fence_server::{FenceServer, FenceState};
use std::env;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("address-fence: {error}");
            ExitCode::from(1)
        }
    }
}

fn run() -> Result<(), String> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    let mut state_path: Option<PathBuf> = None;
    let mut socket_path: Option<PathBuf> = None;
    let mut create = false;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--create" => create = true,
            "--state" | "--socket" => {
                let flag = args[index].clone();
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| format!("missing value for {flag}"))?;
                let path = PathBuf::from(value);
                if !path.is_absolute() {
                    return Err(format!("{flag} must be an absolute path"));
                }
                if flag == "--state" {
                    state_path = Some(path);
                } else {
                    socket_path = Some(path);
                }
                index += 1;
            }
            "--help" | "-h" => {
                println!(
                    "usage: address-fence --state PATH --socket PATH [--create]\n\
                     one process owns the fencing token; do not run a second copy"
                );
                return Ok(());
            }
            other => return Err(format!("unknown argument {other}")),
        }
        index += 1;
    }
    let state_path = state_path.ok_or("missing --state")?;
    let socket_path = socket_path.ok_or("missing --socket")?;
    let owner = unsafe { libc::geteuid() };
    let state = if create {
        FenceState::create(&state_path, owner)
            .map_err(|_| "refusing to create: state exists or is not private")?
    } else {
        FenceState::open(&state_path, owner)
            .map_err(|_| "refusing to open: missing, staged, or rolled-back state")?
    };
    let token = state.token();
    let _server = FenceServer::spawn(&socket_path, owner, state)
        .map_err(|_| "refusing to bind socket: path exists or is not a private socket")?;
    eprintln!(
        "address-fence: serving token {token} on {}",
        socket_path.display()
    );
    let _ = io::stdin().read(&mut [0u8; 1]);
    Ok(())
}
