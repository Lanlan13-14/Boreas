//! Test-only exporter seam for the future Boreas Next hop channel.
//!
//! This module does not authenticate a Boreas root, a target Core, or a
//! session.  It only derives one fixed-length exporter value from an
//! [`EstablishedStream`] that the reviewed backend already produced after
//! `finish_established` performed the TLS 1.3, certificate-chain,
//! `CertificateVerify`, and `Policy::validate_negotiated` checks.
//!
//! The value is deliberately not `Debug`/`Display`/`Clone`, and the only
//! public read path names itself `expose_for_comparison` so a caller cannot
//! accidentally render it in a log.
//!
//! TLS 1.3 is 1-RTT: a client's local handshake can finish before the server
//! has verified the client certificate.  Exporter success therefore is not
//! proof that the server accepted the client, and this module never treats it
//! as a Boreas authorization result.

use std::fmt;
use std::io::{Read, Write};

use openssl::ssl::SslVersion;
use openssl::x509::X509VerifyResult;

use super::EstablishedStream;
use crate::TlsVersion;

/// The one label this profile may use.
///
/// A second purpose must get a new reviewed label, not a caller-controlled
/// string.
pub const EXPORTER_LABEL: &str = "EXPORTER-Boreas-Next-Channel-v1";

/// Exporter output length.  The caller receives exactly this many bytes.
pub const EXPORTER_LEN: usize = 32;

/// Version byte at the start of the fixed exporter context.
pub const EXPORTER_CONTEXT_VERSION: u8 = 1;

/// Fixed context layout: version(1) || net_id(16) || target_core(2) ||
/// target_generation(8).
///
/// There is no variable-length key/name concatenation and no caller-provided
/// opaque context.  The fields are declarations used for domain separation;
/// this module does not verify that they describe the actual peer.
pub const EXPORTER_CONTEXT_LEN: usize = 1 + 16 + 2 + 8;

/// A fixed-structure exporter context.
///
/// The values are not an authorization result.  A caller must separately
/// verify the NetworkRoot, target Core, and session identity before treating
/// them as meaningful.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExporterContext {
    bytes: [u8; EXPORTER_CONTEXT_LEN],
}

impl ExporterContext {
    pub fn new(net_id: [u8; 16], target_core: u16, target_generation: u64) -> Self {
        let mut bytes = [0u8; EXPORTER_CONTEXT_LEN];
        bytes[0] = EXPORTER_CONTEXT_VERSION;
        bytes[1..17].copy_from_slice(&net_id);
        bytes[17..19].copy_from_slice(&target_core.to_be_bytes());
        bytes[19..27].copy_from_slice(&target_generation.to_be_bytes());
        Self { bytes }
    }

    /// The exact fixed bytes passed to OpenSSL.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Exporter output from one completed inner TLS session.
///
/// Intentionally no `Debug`, `Display`, `Clone`, or `Eq`: callers that need to
/// compare two values must use [`Self::expose_for_comparison`] and must not
/// log the bytes.
pub struct ExporterSecret([u8; EXPORTER_LEN]);

impl ExporterSecret {
    /// Read the bytes for an equality check or a later binding step.
    ///
    /// The name is intentionally awkward: this value must not be formatted or
    /// written to a log.
    pub fn expose_for_comparison(&self) -> &[u8; EXPORTER_LEN] {
        &self.0
    }
}

impl Drop for ExporterSecret {
    fn drop(&mut self) {
        // Best-effort wipe of this owner; Rust/OpenSSL may have made internal copies.
        zeroize(&mut self.0);
    }
}

/// Coarse exporter failure.  No OpenSSL diagnostic stack or key material is
/// copied into the error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExporterError {
    /// The stream is not a completed, verified TLS 1.3 session.
    NotEstablished,
    /// The backend's negotiated facts are outside the reviewed profile.
    Policy,
    /// OpenSSL rejected the exporter call.
    Backend,
}

impl fmt::Display for ExporterError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotEstablished => write!(formatter, "NotEstablished"),
            Self::Policy => write!(formatter, "Policy"),
            Self::Backend => write!(formatter, "Backend"),
        }
    }
}

impl std::error::Error for ExporterError {}

/// Derive one exporter value from a completed [`EstablishedStream`].
///
/// This is a test/prototype seam, not a runtime authorization path.  The
/// `EstablishedStream` type is only constructed by the reviewed backend after
/// `finish_established`; this function re-checks the native TLS version,
/// `verify_result`, 0-RTT state, and the backend's negotiated facts before
/// calling OpenSSL.
///
/// It does **not** prove that the peer certificate maps to a Boreas
/// NetworkRoot or target Core.  That mapping remains a separate admission
/// layer.  It also does not prove that the server accepted the client's
/// certificate; application confirmation/authorization is still required.
pub fn export_next_channel<S: Read + Write>(
    established: &EstablishedStream<S>,
    context: ExporterContext,
) -> Result<ExporterSecret, ExporterError> {
    let ssl = established.stream.ssl();

    if !ssl.is_init_finished()
        || ssl.verify_result() != X509VerifyResult::OK
        || ssl.version2() != Some(SslVersion::TLS1_3)
        || ssl.max_early_data() != 0
    {
        return Err(ExporterError::NotEstablished);
    }

    let negotiated = established.negotiated();
    crate::Policy::production_default()
        .validate_negotiated(negotiated)
        .map_err(|_| ExporterError::Policy)?;
    if negotiated.version != TlsVersion::Tls13 || negotiated.resumed || negotiated.zero_rtt {
        return Err(ExporterError::Policy);
    }
    if !matches!(
        ssl.current_cipher().map(|cipher| cipher.name()),
        Some("TLS_AES_256_GCM_SHA384") | Some("TLS_CHACHA20_POLY1305_SHA256")
    ) {
        return Err(ExporterError::Policy);
    }

    let mut out = [0u8; EXPORTER_LEN];
    match ssl.export_keying_material(&mut out, EXPORTER_LABEL, Some(context.as_bytes())) {
        Ok(()) => Ok(ExporterSecret(out)),
        Err(_) => {
            zeroize(&mut out);
            Err(ExporterError::Backend)
        }
    }
}

fn zeroize(buf: &mut [u8]) {
    for byte in buf {
        *byte = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_is_fixed_length_and_versioned() {
        let context = ExporterContext::new([0x42; 16], 0x0102, 7);
        assert_eq!(context.as_bytes().len(), EXPORTER_CONTEXT_LEN);
        assert_eq!(context.as_bytes()[0], EXPORTER_CONTEXT_VERSION);
        assert_eq!(&context.as_bytes()[1..17], &[0x42; 16][..]);
        assert_eq!(&context.as_bytes()[17..19], &0x0102u16.to_be_bytes()[..]);
        assert_eq!(&context.as_bytes()[19..27], &7u64.to_be_bytes()[..]);
    }
}
