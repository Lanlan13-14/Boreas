use super::*;
use crate::config::v4::{
    control_provision::{ProvisionOptions, provision_to_dir_opts},
    revocation_runtime::{
        CoreStartup, StartupError, arm_local_status, local_core_peer, open_core, startup_gate,
    },
};
use boreas_pki::{
    v4_address_store::LocalCheckpoint,
    v4_revocation_log::FenceState,
    v4_revoke_fence::Impact,
};
use boreas_proto::v4_revocation::Statement;
use std::{
    fs::DirBuilder,
    os::unix::fs::{DirBuilderExt as _, PermissionsExt as _},
    time::{Duration, Instant},
};

const HOUR_US: u64 = 3600 * 1_000_000;

struct Lab {
    root: PathBuf,
    config: Config,
    start: Instant,
    now_us: u64,
}

type Cleanup = fn(&Statement, &Impact, u64) -> io::Result<FenceState>;

impl Lab {
    fn new(tag: &str) -> Self {
        // Never /tmp: the loader requires a private ancestor chain.
        let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("/root"), PathBuf::from);
        let root = home.join(format!("boreas-test-status-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for dir in [&root, &root.join("lab"), &root.join("state")] {
            DirBuilder::new().mode(0o700).create(dir).unwrap();
        }
        let options = ProvisionOptions { validity_hours: 72, ..Default::default() };
        let (core, _) =
            provision_to_dir_opts(&root.join("lab"), &root.join("state"), &options).unwrap();
        let config = load(&core).unwrap().config;
        let now_us = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_micros() as u64;
        Self { root, config, start: Instant::now(), now_us }
    }

    fn state(&self) -> PathBuf {
        self.root.join("state")
    }

    fn at(&self, hours: u64) -> (u64, Instant) {
        (self.now_us + hours * HOUR_US, self.start + Duration::from_secs(hours * 3600))
    }

    fn renew(&self, hours: u64) -> Result<(PathBuf, u64), String> {
        renew(&self.config, &self.state(), &self.root.join("lab"), self.at(hours).0)
    }

    /// What a Core started `hours` after provisioning makes of its status.
    fn start_core(&self, hours: u64) -> Result<(), StartupError> {
        let (utc, mono) = self.at(hours);
        let mut prepared = start_reconciliation(&self.config, utc)?;
        // SAFETY: `geteuid` is a pure getter with no arguments or preconditions.
        arm_local_status(&mut prepared, &self.state(), unsafe { libc::geteuid() }, utc, mono)?;
        local_core_peer(&prepared, &prepared.status()?, utc, mono).map(|_| ())
    }

    fn running_core(&self) -> CoreStartup<LocalCheckpoint, Cleanup> {
        // SAFETY: `geteuid` is a pure getter with no arguments or preconditions.
        let uid = unsafe { libc::geteuid() };
        let pin = LocalCheckpoint::open(&self.state().join("manifest.checkpoint"), uid).unwrap();
        let cleanup: Cleanup = |_, _, _| Ok(FenceState::Fenced);
        open_core(&self.config, &self.state(), uid, pin, cleanup, self.now_us).unwrap()
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn a_stopped_core_starts_again_only_with_a_renewed_status() {
    let lab = Lab::new("stopped");
    assert_eq!(lab.start_core(23), Ok(()));
    assert_eq!(lab.start_core(25), Err(StartupError::StatusExpired));

    let (path, until) = lab.renew(26).unwrap();
    assert_eq!(until, lab.at(50).0);
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(lab.start_core(49), Ok(()));
    assert_eq!(lab.start_core(50), Err(StartupError::StatusExpired));

    // No snapshot outlives the authorization of its signer.
    assert!(lab.renew(60).unwrap().1 <= lab.at(72).0);
    // The store keeps the accepted snapshot even if the file gets lost.
    assert_eq!(lab.start_core(61), Ok(()));
    fs::remove_file(&path).unwrap();
    assert_eq!(lab.start_core(62), Ok(()));
    // A renewal without the lost file still ranks above it.
    lab.renew(63).unwrap();
    assert_eq!(lab.start_core(64), Ok(()));
}

#[test]
fn a_running_core_takes_over_a_renewal_even_after_expiry() {
    let lab = Lab::new("running");
    let core = lab.running_core();
    let gate = |hours| {
        let (utc, mono) = lab.at(hours);
        startup_gate(&core, utc, mono)
    };
    let take_over = |hours| {
        let (utc, mono) = lab.at(hours);
        core.renew_status(utc, mono)
    };
    assert_eq!(gate(0), Ok(()));
    assert_eq!(take_over(1), Ok(false));

    lab.renew(20).unwrap();
    assert_eq!(take_over(20), Ok(true));
    assert_eq!(take_over(20), Ok(false));
    assert_eq!(core.status_remaining(lab.at(20).0), Ok(Duration::from_secs(24 * 3600)));
    assert_eq!(gate(43), Ok(()));
    assert_eq!(gate(44), Err(StartupError::StatusExpired));
    assert_eq!(core.status_remaining(lab.at(44).0), Ok(Duration::ZERO));

    // Expiry only closes the gate; the next renewal opens it again.
    lab.renew(45).unwrap();
    assert_eq!(take_over(45), Ok(true));
    assert_eq!(gate(45), Ok(()));
}

#[test]
fn an_unusable_renewal_is_refused_and_leaves_the_current_status() {
    let lab = Lab::new("damaged");
    let core = lab.running_core();
    let (path, _) = lab.renew(1).unwrap();
    let good = fs::read_to_string(&path).unwrap();
    let forged = {
        let mut status = SignedStatus::parse(&good).unwrap();
        status.mldsa65[7] ^= 1;
        status.encode()
    };
    let (utc, mono) = lab.at(1);
    for text in ["", "version = 1\n", &good.replace(KIND, "other"), &forged] {
        write_private(&path, text).unwrap();
        assert_eq!(core.renew_status(utc, mono), Err(StartupError::StatusInvalid), "{text:.40}");
        assert_eq!(startup_gate(&core, utc, mono), Ok(()));
    }
    drop(core);
    assert_eq!(lab.start_core(1), Err(StartupError::StatusInvalid));
    write_private(&path, &good).unwrap();
    assert_eq!(lab.start_core(1), Ok(()));
}

#[test]
fn only_the_authorized_signer_can_renew() {
    let (lab, other) = (Lab::new("signer"), Lab::new("other"));
    let refused = renew(&lab.config, &lab.state(), &other.root.join("lab"), lab.now_us);
    assert!(refused.unwrap_err().starts_with("E_STATUS_KEY_MISMATCH"));
    let missing = renew(&lab.config, &lab.state(), &lab.state(), lab.now_us);
    assert!(missing.unwrap_err().starts_with("E_STATUS_KEY:"));
    assert!(installed(&lab.state()).unwrap().is_none());
    // A directory that holds just the key works as well.
    let flat = lab.root.join("lab").join(KEY_DIRECTORY);
    renew(&lab.config, &lab.state(), &flat, lab.now_us).unwrap();
}
