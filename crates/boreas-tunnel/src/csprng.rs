//! Operating-system CSPRNG access.
//!
//! Every helper fails closed: callers must never substitute timestamps,
//! counters, `NodeID`s, or other predictable values when entropy is
//! unavailable. On Unix the source is `/dev/urandom`; on Windows it is
//! `BCryptGenRandom` with the system-preferred RNG. Other targets report
//! [`EntropyError::Unavailable`] instead of falling back to a weaker source.
//!
//! Production entropy FFI is confined to the Windows declaration below. Linux
//! fork-safety tests also use test-only process-control FFI; production mask
//! caching and the rest of this module use safe Rust.

use std::cell::RefCell;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntropyError {
    /// The OS random source could not be opened, read, or called.
    Unavailable,
}

/// Fill `dst` with cryptographically secure random bytes.
pub fn fill(dst: &mut [u8]) -> Result<(), EntropyError> {
    if dst.is_empty() {
        return Ok(());
    }
    #[cfg(test)]
    if FORCE_ENTROPY_FAILURE.with(|fail| fail.get()) {
        return Err(EntropyError::Unavailable);
    }
    fill_os(dst)
}

#[cfg(test)]
thread_local! {
    static FORCE_ENTROPY_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Return a fresh random array. Used for WebSocket masking keys (4 bytes),
/// `connection_instance` / `circuit_id` (16 bytes) and keys (16/32 bytes).
pub fn random_array<const N: usize>() -> Result<[u8; N], EntropyError> {
    let mut out = [0u8; N];
    fill(&mut out)?;
    Ok(out)
}

// A bounded cache dedicated to public WebSocket masks, never keys, circuit IDs,
// handshake randomness or the generic CSPRNG API. No deterministic PRNG is used.
const MASK_BATCH_BYTES: usize = 1024;

struct MaskBatch {
    bytes: [u8; MASK_BATCH_BYTES],
    next: usize,
    pid: u32,
}

impl MaskBatch {
    const fn new() -> Self {
        Self { bytes: [0; MASK_BATCH_BYTES], next: MASK_BATCH_BYTES, pid: 0 }
    }

    fn discard(&mut self) {
        self.bytes.fill(0);
        self.next = MASK_BATCH_BYTES;
    }

    fn take_with(
        &mut self,
        pid: u32,
        refill: impl FnOnce(&mut [u8]) -> Result<(), EntropyError>,
    ) -> Result<[u8; 4], EntropyError> {
        // thread_local state is copied by fork. Never expose any inherited
        // unused masks in the child, even if the parent is still consuming them.
        if self.pid != pid {
            self.discard();
            self.pid = pid;
        }
        if self.next == MASK_BATCH_BYTES {
            if refill(&mut self.bytes).is_err() {
                // A failed read may have partially overwritten the destination.
                // Neither partial new bytes nor leftover old bytes are usable.
                self.discard();
                return Err(EntropyError::Unavailable);
            }
            self.next = 0;
        }
        let mut mask = [0; 4];
        mask.copy_from_slice(&self.bytes[self.next..self.next + 4]);
        self.bytes[self.next..self.next + 4].fill(0);
        self.next += 4;
        Ok(mask)
    }
}

impl Drop for MaskBatch {
    fn drop(&mut self) {
        self.discard();
    }
}

thread_local! {
    // No shared mutex: concurrent frame encoders consume independent OS batches,
    // and a fork child cannot inherit a lock held by a vanished parent thread.
    static MASKS: RefCell<MaskBatch> = const { RefCell::new(MaskBatch::new()) };
}

/// Return four fresh OS-random bytes for exactly one WebSocket frame.
///
/// Samples are taken without replacement from a thread-local OS-random batch.
/// A numerical 32-bit collision remains legal; bytes are never deliberately
/// reused. Entropy, reentrancy and TLS-access failures are hard errors. A PID
/// change discards every inherited byte before returning a mask. This cache is
/// deliberately NOT used by [`fill`] or [`random_array`].
pub fn random_mask32() -> Result<[u8; 4], EntropyError> {
    MASKS.try_with(|cache| {
        let mut cache = cache.try_borrow_mut().map_err(|_| EntropyError::Unavailable)?;
        cache.take_with(std::process::id(), fill_mask_batch)
    }).map_err(|_| EntropyError::Unavailable)?
}

#[cfg(unix)]
fn fill_mask_batch(dst: &mut [u8]) -> Result<(), EntropyError> {
    use std::io::Read as _;
    // Do not use fill_os's process-global File mutex here: a child of a
    // multithreaded fork may inherit it locked. One open/read per batch is
    // amortized across 256 masks and requires no inherited userspace lock.
    std::fs::File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(dst))
        .map_err(|_| EntropyError::Unavailable)
}

#[cfg(not(unix))]
fn fill_mask_batch(dst: &mut [u8]) -> Result<(), EntropyError> {
    fill_os(dst)
}

#[cfg(windows)]
#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptGenRandom(
        algorithm: *mut core::ffi::c_void,
        buffer: *mut u8,
        length: u32,
        flags: u32,
    ) -> i32;
}

#[cfg(windows)]
const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

#[cfg(windows)]
fn fill_os(dst: &mut [u8]) -> Result<(), EntropyError> {
    let length = u32::try_from(dst.len()).map_err(|_| EntropyError::Unavailable)?;
    // SAFETY: `dst` is a live writable buffer of exactly `length` bytes. A null
    // algorithm handle combined with `BCRYPT_USE_SYSTEM_PREFERRED_RNG` is the
    // documented way to ask for the system-preferred RNG. The call writes only
    // inside that buffer and returns a status code.
    let status = unsafe {
        BCryptGenRandom(
            core::ptr::null_mut(),
            dst.as_mut_ptr(),
            length,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(EntropyError::Unavailable)
    }
}

#[cfg(unix)]
fn fill_os(dst: &mut [u8]) -> Result<(), EntropyError> {
    use std::fs::File;
    use std::io::Read as _;
    use std::sync::{Mutex, OnceLock};

    // One handle per process; the kernel device never needs reopening. A
    // poisoned mutex fails closed rather than reusing a partially read state.
    static SOURCE: OnceLock<Option<Mutex<File>>> = OnceLock::new();
    let source = SOURCE.get_or_init(|| File::open("/dev/urandom").ok().map(Mutex::new));
    let Some(source) = source else {
        return Err(EntropyError::Unavailable);
    };
    let mut file = source.lock().map_err(|_| EntropyError::Unavailable)?;
    file.read_exact(dst).map_err(|_| EntropyError::Unavailable)
}

#[cfg(not(any(unix, windows)))]
fn fill_os(_dst: &mut [u8]) -> Result<(), EntropyError> {
    Err(EntropyError::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    include!("csprng_mask_tests.rs");

    #[test]
    fn os_entropy_is_available_and_varies() {
        let first: [u8; 32] = random_array().expect("OS CSPRNG");
        let second: [u8; 32] = random_array().expect("OS CSPRNG");
        assert_ne!(first, second);
        assert!(first.iter().any(|byte| *byte != 0));
        fill(&mut []).expect("empty request is a no-op");
    }

    #[test]
    fn four_byte_mask_request_succeeds() {
        // A fresh mask is sampled per frame. Do **not** assert that two 32-bit
        // samples differ: a collision is legal with probability 2^-32, and the
        // assertion would be flaky across large CI runs.
        let mut mask = [0u8; 4];
        fill(&mut mask).expect("OS CSPRNG");
    }
}
