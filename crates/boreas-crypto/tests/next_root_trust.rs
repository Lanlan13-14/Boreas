//! Staged BID-1 verifiable spike: an isolated, test-only trust fixture for the
//! **existing** strict `openssl-backend` (no production backend change, no
//! runtime wiring, no feature/config/CI edit).
//!
//! Fixture PKI, generated per test by the OpenSSL CLI and removed on drop:
//!
//! ```text
//! isolated root CA (ML-DSA-65, pathlen:1)        <- independent trust anchor
//!   `-- constrained IA key (ML-DSA-65, pathlen:0, nameConstraints .boreas.invalid)
//!         |  root-signed copy  "ia.pem"          <- authorization path (path B shape)
//!         |  self-signed copy  "ia-anchor.pem"   <- local TLS anchor (path A shape)
//!         |-- core-7, generation 3               <- the locally expected target
//!         `-- core-9, generation 1               <- same IA, different key
//! rogue root (ML-DSA-65) `-- rogue core-7 leaf  <- untrusted chain
//! ```
//!
//! Two deliberately separated verification assumptions (review §2.4):
//!
//! 1. Out-of-band material verification. `openssl verify` builds
//!    root -> IA -> leaf; the leaf DER/SPKI and the IA SPKI are sealed into
//!    byte-equal expectations taken from the PKI, never from a handshake.
//!    The fixture then requires the TLS trust anchor's SPKI to be byte-equal
//!    to the root-authorized IA SPKI. That anchor-SPKI binding is the check
//!    the production code lacks (review §1.4); here it is emulated locally
//!    instead of via a root-signed `RootsBundle`.
//! 2. In-band TLS verification. The unmodified backend must verify the peer
//!    leaf up to that pinned IA, enforce ML-DSA-65 over the verified chain,
//!    TLS 1.3 only, X25519MLKEM768, mldsa65, no resumption/0-RTT, and return
//!    the verified leaf. The test then binds it to the sealed target SPKI and
//!    to the exact `net_id`/`node_id`/`generation`/role through the crate's
//!    own [`Policy::validate_peer`] gate.
//!
//! Proven negatives: a rogue root -> rogue leaf chain is rejected by the chain
//! verifier and by the strict handshake; a client pinned to the rogue root
//! rejects a correctly chained good server; a leaf signed by the *same* IA
//! with a different key completes the strict handshake but fails the target
//! binding (TLS authenticates "a member of this network", not "the Core I
//! asked for"); the IA name constraint rejects a foreign-domain leaf; the
//! acceptor writes no resumption ticket and never reports `resumed`, so 0-RTT
//! cannot even be offered.
//!
//! Honest limits (do not over-claim):
//!
//! * This is **not** the production entitlement chain. There is no published
//!   root X.509, no root-signed `RootsBundle` authorization, no IA-signed
//!   `NodeIdentity`, no revocation/generation history and no signed
//!   `CoreEndpointSet`. [`SealedPin`] stands in for a verified `NodeIdentity`;
//!   its `net_id`/`node_id`/`generation` are **not** cryptographically attested
//!   by this fixture, because the current leaf certificate carries no such
//!   claims. It does not solve root-signed production entitlement and does not
//!   authorize a handoff.
//! * The client is pre-provisioned with a self-signed IA certificate ("path
//!   A") whose SPKI the fixture pinned to the root-signed copy. Using the root
//!   certificate as the TLS anchor ("path B") is impossible without sending
//!   the IA as an intermediate certificate, which the unmodified backend does
//!   not do (`set_certificate` only). That is gap G3.
//! * No anonymous/clientless role: the acceptor hard-codes
//!   `PEER | FAIL_IF_NO_PEER_CERT`, so a certificate-less client cannot
//!   complete the handshake (gaps G1/G2). Demonstrating it would need a
//!   backend change, which this spike may not make.
//! * `resumed == false` is the backend's `SSL_session_reused` readout; the
//!   ticket evidence is the CLI's `-sess_out` file, not a second TLS stack.
//!   Because no ticket is issued, an actual resumption attempt cannot be
//!   exercised; if a CLI ever writes one, the test does attempt `-sess_in` and
//!   still requires no resumption.
//!
//! Material discipline: keys/certs live in a unique `TMPDIR` subdirectory
//! (0700 on Unix) removed on drop; no private-key bytes are printed and
//! subprocess diagnostics are sanitized. A missing capable OpenSSL CLI skips
//! loudly, except under `BOREAS_REQUIRE_TLS_TESTS=1`, where it is a hard
//! failure. Tests use only temporary files, loopback TCP or `UnixStream`, and
//! explicit deadlines.

#![cfg(all(unix, feature = "openssl-backend"))]

use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use boreas_crypto::backend::{
    BackendError, EstablishedStream, OpenSslAcceptor, OpenSslConnector, PemIdentity,
};
use boreas_crypto::{
    Aead, ExpectedPeer, HybridGroup, IdentitySignature, NegotiatedParameters, NodeRole, Policy,
    PolicyError, PresentedPeer, TlsVersion,
};
use openssl::x509::X509;

/// Minimal provider config (built-in default provider only), copied from the
/// reviewed CLI PoC; `install_sw` does not ship `ssl/openssl.cnf`.
const MINIMAL_CNF: &str = "openssl_conf = openssl_init\n\n[openssl_init]\nproviders = provider_sect\n\n[provider_sect]\ndefault = default_sect\n\n[default_sect]\nactivate = 1\n";

const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(20);
const CLI_TIMEOUT: Duration = Duration::from_secs(45);

/// Local expectation for the test network and target Core identity.
const NET_ID: [u8; 16] = *b"boreas-test-net1";
const CORE_NODE_ID: u16 = 7;
const CORE_GENERATION: u64 = 3;
const CLI_PAYLOAD: &[u8] = b"BOREAS_ROOT_TRUST_FIXTURE_OK\n";

// ---------------------------------------------------------------------------
// Ephemeral temp directory (removed on drop, including on test panic).
// ---------------------------------------------------------------------------

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "boreas-root-trust-{tag}-{}-{unique}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create ephemeral test directory");
        use std::os::unix::fs::PermissionsExt;
        // Private keys live here briefly; keep the directory owner-only.
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn arg(&self, name: &str) -> String {
        let path = self.path(name);
        let text = path
            .to_str()
            .expect("ephemeral test paths must be UTF-8")
            .to_owned();
        // [`cli`] tokenizes command lines on whitespace; keep that unambiguous.
        assert!(
            !text.contains(char::is_whitespace),
            "ephemeral test path must not contain whitespace: {text:?}"
        );
        text
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ---------------------------------------------------------------------------
// OpenSSL CLI plumbing (child-scoped OPENSSL_CONF; sanitized diagnostics).
// ---------------------------------------------------------------------------

/// Tokenize a fixed CLI command line. Every path comes from [`TempDir::arg`],
/// which proves it is whitespace-free, and no subject value used here contains
/// whitespace, so this is unambiguous without a shell.
fn cli(command: &str) -> Vec<String> {
    command.split_whitespace().map(str::to_owned).collect()
}

fn sanitize(bytes: &[u8]) -> String {
    let mut out = String::new();
    for line in String::from_utf8_lossy(bytes).lines().take(60) {
        let lower = line.to_ascii_lowercase();
        if lower.contains("private") || lower.contains("secret") || lower.contains("-----begin") {
            out.push_str("<redacted-line>\n");
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn run_cli(bin: &Path, cnf: &Path, args: &[String]) -> io::Result<Output> {
    Command::new(bin)
        .env("OPENSSL_CONF", cnf)
        .args(args)
        .output()
}

fn run_ok(bin: &Path, cnf: &Path, args: &[String], what: &str) -> Output {
    let out =
        run_cli(bin, cnf, args).unwrap_or_else(|e| panic!("failed to spawn openssl ({what}): {e}"));
    assert!(
        out.status.success(),
        "openssl {what} failed (status {:?}): {}",
        out.status.code(),
        sanitize(&out.stderr)
    );
    out
}

/// Does this binary know X25519MLKEM768 and ML-DSA-65?
fn capable(bin: &Path, cnf: &Path) -> bool {
    let (groups, sigalgs) = (
        run_cli(bin, cnf, &cli("list -tls-groups")),
        run_cli(bin, cnf, &cli("list -signature-algorithms")),
    );
    let (Ok(groups), Ok(sigalgs)) = (groups, sigalgs) else {
        return false;
    };
    groups.status.success()
        && sigalgs.status.success()
        && String::from_utf8_lossy(&groups.stdout).contains("X25519MLKEM768")
        && String::from_utf8_lossy(&sigalgs.stdout)
            .to_ascii_lowercase()
            .contains("ml-dsa-65")
}

/// Resolve the OpenSSL CLI. `None` means "skip loudly"; an explicitly set but
/// unusable `BOREAS_OPENSSL_BIN` is a hard failure by design.
fn resolve_openssl_bin(cnf: &Path) -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os("BOREAS_OPENSSL_BIN") {
        let bin = PathBuf::from(explicit);
        assert!(
            capable(&bin, cnf),
            "BOREAS_OPENSSL_BIN={} is set but is not a runnable \
             X25519MLKEM768/ML-DSA-65-capable openssl; refusing to skip",
            bin.display()
        );
        return Some(bin);
    }
    ["/tmp/ossl/install/bin/openssl", "openssl"]
        .into_iter()
        .map(PathBuf::from)
        .find(|bin| capable(bin, cnf))
}

fn tls_tests_required() -> bool {
    std::env::var("BOREAS_REQUIRE_TLS_TESTS").is_ok_and(|value| value == "1")
}

// ---------------------------------------------------------------------------
// Isolated test PKI: root -> constrained IA -> leaves.
// ---------------------------------------------------------------------------

struct Pki {
    dir: TempDir,
    bin: PathBuf,
}

impl Pki {
    /// Returns `None` (test skips) when no capable openssl CLI exists.
    fn create(tag: &str) -> Option<Self> {
        let dir = TempDir::new(tag);
        std::fs::write(dir.path("openssl.cnf"), MINIMAL_CNF).expect("write minimal openssl.cnf");
        let cnf = dir.path("openssl.cnf");
        let Some(bin) = resolve_openssl_bin(&cnf) else {
            assert!(
                !tls_tests_required(),
                "BOREAS_REQUIRE_TLS_TESTS=1 but no openssl CLI with X25519MLKEM768 + \
                 ML-DSA-65 support was found; refusing to skip the root-trust suite"
            );
            eprintln!(
                "SKIP ({tag}): no X25519MLKEM768/ML-DSA-65-capable openssl CLI found; \
                 set BOREAS_OPENSSL_BIN to run these tests"
            );
            return None;
        };
        let pki = Self { dir, bin };
        eprintln!(
            "openssl runtime ({tag}): {}",
            sanitize(&pki.run(&cli("version"), "version").stdout).trim()
        );
        pki.make_root("root", "Boreas-Test-Isolated-Root");
        pki.make_ia("ia", "Boreas-Test-Constrained-IA", "root");
        pki.make_leaf("core7", "core-7.boreas.invalid", 0x1007, "ia");
        pki.make_leaf("core9", "core-9.boreas.invalid", 0x1009, "ia");
        pki.make_leaf("foreign", "core-7.evil.invalid", 0x100a, "ia");
        pki.make_root("rogue-root", "Rogue-Isolated-Root");
        pki.make_leaf("rogue-core7", "core-7.boreas.invalid", 0x2007, "rogue-root");
        pki.assert_material();
        Some(pki)
    }

    fn cnf(&self) -> PathBuf {
        self.dir.path("openssl.cnf")
    }

    fn arg(&self, name: &str) -> String {
        self.dir.arg(name)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path(name)
    }

    fn run(&self, args: &[String], what: &str) -> Output {
        run_ok(&self.bin, &self.cnf(), args, what)
    }

    fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.dir.path(name)).expect("read generated file")
    }

    fn make_root(&self, name: &str, cn: &str) {
        let (key, cert) = (
            self.arg(&format!("{name}.key")),
            self.arg(&format!("{name}.pem")),
        );
        self.run(
            &cli(&format!("genpkey -algorithm ML-DSA-65 -out {key}")),
            &format!("genpkey {name}"),
        );
        self.run(
            &cli(&format!(
                "req -new -x509 -key {key} -out {cert} -days 365 -subj /CN={cn} \
                 -addext basicConstraints=critical,CA:TRUE,pathlen:1 \
                 -addext keyUsage=critical,keyCertSign,cRLSign"
            )),
            &format!("req -x509 {name}"),
        );
    }

    /// One constrained IA key with two CA certificates: the root-signed copy
    /// (the root's authorization of this key, verified by `openssl verify`)
    /// and a self-signed copy used as the local TLS anchor, mirroring the
    /// reviewed "path A": the client already holds the IA certificate.
    fn make_ia(&self, name: &str, cn: &str, root: &str) {
        let (key, csr, ext, cert) = (
            self.arg(&format!("{name}.key")),
            self.arg(&format!("{name}.csr")),
            self.arg(&format!("{name}.ext")),
            self.arg(&format!("{name}.pem")),
        );
        let anchor = self.arg(&format!("{name}-anchor.pem"));
        self.run(
            &cli(&format!("genpkey -algorithm ML-DSA-65 -out {key}")),
            &format!("genpkey {name}"),
        );
        // The client already holds this self-signed IA copy (path A); its SPKI
        // must equal the root-signed copy's SPKI, which the fixture asserts.
        self.run(
            &cli(&format!(
                "req -new -x509 -key {key} -out {anchor} -days 365 -subj /CN={cn} \
                 -addext basicConstraints=critical,CA:TRUE,pathlen:0 \
                 -addext keyUsage=critical,keyCertSign,cRLSign \
                 -addext nameConstraints=critical,permitted;DNS:.boreas.invalid"
            )),
            &format!("req -x509 {name} (self-signed anchor)"),
        );
        self.run(
            &cli(&format!("req -new -key {key} -out {csr} -subj /CN={cn}")),
            &format!("req {name}"),
        );
        std::fs::write(
            &ext,
            "basicConstraints=critical,CA:TRUE,pathlen:0\n\
             keyUsage=critical,keyCertSign,cRLSign\n\
             nameConstraints=critical,permitted;DNS:.boreas.invalid\n",
        )
        .expect("write IA extensions");
        self.run(
            &cli(&format!(
                "x509 -req -in {csr} -CA {}.pem -CAkey {}.key -set_serial 100 \
                 -days 365 -extfile {ext} -out {cert}",
                self.arg(root),
                self.arg(root)
            )),
            &format!("x509 -req {name} (root-signed)"),
        );
    }

    fn make_leaf(&self, name: &str, san: &str, serial: u32, issuer: &str) {
        let (key, csr, ext, cert) = (
            self.arg(&format!("{name}.key")),
            self.arg(&format!("{name}.csr")),
            self.arg(&format!("{name}.ext")),
            self.arg(&format!("{name}.pem")),
        );
        self.run(
            &cli(&format!("genpkey -algorithm ML-DSA-65 -out {key}")),
            &format!("genpkey {name}"),
        );
        self.run(
            &cli(&format!("req -new -key {key} -out {csr} -subj /CN={san}")),
            &format!("req {name}"),
        );
        std::fs::write(
            &ext,
            format!(
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n\
                 extendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:{san}\n"
            ),
        )
        .expect("write leaf extensions");
        self.run(
            &cli(&format!(
                "x509 -req -in {csr} -CA {}.pem -CAkey {}.key -set_serial {serial} \
                 -days 30 -extfile {ext} -out {cert}",
                self.arg(issuer),
                self.arg(issuer)
            )),
            &format!("x509 -req {name}"),
        );
    }

    fn verify_cli(&self, leaf: &str, anchor: &str, untrusted: Option<&str>) -> io::Result<Output> {
        let chain = untrusted.map_or_else(String::new, |ia| {
            format!("-untrusted {}.pem ", self.arg(ia))
        });
        let command = format!(
            "verify -CAfile {}.pem {chain}{}.pem",
            self.arg(anchor),
            self.arg(leaf)
        );
        run_cli(&self.bin, &self.cnf(), &cli(&command))
    }

    fn verify_ok(&self, leaf: &str, anchor: &str, untrusted: Option<&str>) -> Output {
        let out = self
            .verify_cli(leaf, anchor, untrusted)
            .expect("spawn openssl verify");
        assert!(
            out.status.success(),
            "openssl verify {anchor} -> {leaf} failed: {}",
            sanitize(&out.stderr)
        );
        out
    }

    /// Verify the full chain once, then seal the resulting identity pin.
    fn seal(&self, leaf: &str, role: NodeRole, node_id: u16, generation: u64) -> SealedPin {
        self.verify_ok(leaf, "root", Some("ia"));
        let certificate_der = self.cert_der(leaf);
        let spki_der = self.spki_der(leaf);
        assert_eq!(
            X509::from_der(&certificate_der)
                .expect("re-parse sealed certificate")
                .public_key()
                .expect("sealed certificate public key")
                .public_key_to_der()
                .expect("sealed certificate SPKI"),
            spki_der,
            "CLI-extracted SPKI must equal the certificate's SPKI"
        );
        SealedPin {
            net_id: NET_ID,
            node_id,
            identity_generation: generation,
            role,
            certificate_der,
            spki_der,
        }
    }

    fn cert_der(&self, name: &str) -> Vec<u8> {
        X509::from_pem(&self.read(&format!("{name}.pem")))
            .expect("parse generated certificate")
            .to_der()
            .expect("DER-encode generated certificate")
    }

    fn spki_of(&self, certificate_pem: &[u8]) -> Vec<u8> {
        X509::from_pem(certificate_pem)
            .expect("parse PEM certificate")
            .public_key()
            .expect("certificate public key")
            .public_key_to_der()
            .expect("certificate SPKI")
    }

    /// The sealed expected SPKI bytes, extracted by the OpenSSL CLI from the
    /// certificate file (not from any handshake).
    fn spki_der(&self, name: &str) -> Vec<u8> {
        let (cert, pem, der) = (
            self.arg(&format!("{name}.pem")),
            self.arg(&format!("{name}.spki.pem")),
            self.arg(&format!("{name}.spki.der")),
        );
        self.run(
            &cli(&format!("x509 -in {cert} -pubkey -noout -out {pem}")),
            &format!("x509 -pubkey {name}"),
        );
        self.run(
            &cli(&format!("pkey -pubin -in {pem} -outform DER -out {der}")),
            &format!("pkey {name}"),
        );
        std::fs::read(der).expect("read sealed SPKI DER")
    }

    fn identity(&self, cert: &str, anchor: &str) -> PemIdentity {
        PemIdentity {
            certificate_pem: self.read(&format!("{cert}.pem")),
            private_key_pem: self.read(&format!("{cert}.key")),
            trust_anchor_pem: self.read(&format!("{anchor}.pem")),
        }
    }

    /// Every generated certificate is really ML-DSA-65 (signature algorithm
    /// and SPKI), the good tree verifies, the rogue tree is internally
    /// consistent (so the negative cases fail for the intended reason), and
    /// the IA name constraint rejects the foreign-domain leaf.
    fn assert_material(&self) {
        for name in [
            "root",
            "ia",
            "ia-anchor",
            "core7",
            "core9",
            "foreign",
            "rogue-root",
            "rogue-core7",
        ] {
            let cert = self.arg(&format!("{name}.pem"));
            let out = self.run(
                &cli(&format!("x509 -in {cert} -noout -text")),
                &format!("x509 -text {name}"),
            );
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(
                text.matches("ML-DSA-65").count() >= 2,
                "{name}.pem must carry ML-DSA-65 as signature algorithm and SPKI"
            );
        }
        self.verify_ok("core7", "root", Some("ia"));
        self.verify_ok("core9", "root", Some("ia"));
        self.verify_ok("rogue-core7", "rogue-root", None);
        assert_eq!(
            self.spki_der("ia"),
            self.spki_der("ia-anchor"),
            "fixture bug: the root-signed IA and the local anchor must share one key"
        );
        let rogue = self
            .verify_cli("rogue-core7", "root", Some("ia"))
            .expect("spawn openssl verify");
        assert!(
            !rogue.status.success() && sanitize(&rogue.stderr).contains("issuer certificate"),
            "rogue leaf must fail as an untrusted chain, got: {}",
            sanitize(&rogue.stderr)
        );
        let foreign = self
            .verify_cli("foreign", "root", Some("ia"))
            .expect("spawn openssl verify");
        assert!(
            !foreign.status.success()
                && sanitize(&foreign.stderr).contains("permitted subtree violation"),
            "the IA name constraint must reject a foreign-domain leaf, got: {}",
            sanitize(&foreign.stderr)
        );
    }
}

/// A locally sealed expected peer: the DER/SPKI that an independent,
/// out-of-band verification already produced, plus the exact target identity
/// expectation it is bound to. The target tuple is a test stand-in for a
/// verified `NodeIdentity`; it is not signed by this fixture.
#[derive(Clone)]
struct SealedPin {
    net_id: [u8; 16],
    node_id: u16,
    identity_generation: u64,
    role: NodeRole,
    certificate_der: Vec<u8>,
    spki_der: Vec<u8>,
}

impl SealedPin {
    fn expected(&self) -> ExpectedPeer {
        ExpectedPeer {
            net_id: self.net_id,
            node_id: self.node_id,
            identity_generation: self.identity_generation,
            role: self.role,
        }
    }

    fn presented(&self) -> PresentedPeer {
        PresentedPeer {
            net_id: self.net_id,
            node_id: self.node_id,
            identity_generation: self.identity_generation,
            role: self.role,
        }
    }
}

// ---------------------------------------------------------------------------
// Strict handshake harness (peer-to-peer, explicit deadline).
// ---------------------------------------------------------------------------

type Side = Result<EstablishedStream<UnixStream>, BackendError>;

fn handshake(client: &PemIdentity, server: &PemIdentity) -> (Side, Side) {
    let policy = Policy::production_default();
    let connector =
        OpenSslConnector::from_pem_identity(client, policy).expect("connector construction");
    let acceptor =
        OpenSslAcceptor::from_pem_identity(server, policy).expect("acceptor construction");
    let (client_transport, server_transport) = UnixStream::pair().expect("UnixStream::pair");
    for stream in [&client_transport, &server_transport] {
        stream
            .set_read_timeout(Some(HANDSHAKE_DEADLINE))
            .expect("set read timeout");
        stream
            .set_write_timeout(Some(HANDSHAKE_DEADLINE))
            .expect("set write timeout");
    }
    std::thread::scope(|scope| {
        let started = Instant::now();
        let server_side = scope.spawn(|| acceptor.accept(server_transport));
        let client_result = connector.connect(client_transport);
        let server_result = server_side.join().expect("acceptor thread panicked");
        assert!(
            started.elapsed() < HANDSHAKE_DEADLINE,
            "handshake exceeded its deadline ({:?})",
            started.elapsed()
        );
        (client_result, server_result)
    })
}

fn assert_strict(negotiated: NegotiatedParameters, end: &str) {
    Policy::production_default()
        .validate_negotiated(negotiated)
        .unwrap_or_else(|error| panic!("{end}: negotiated parameters violate policy: {error}"));
    assert_eq!(negotiated.version, TlsVersion::Tls13, "{end}: TLS version");
    assert_eq!(
        negotiated.group,
        HybridGroup::X25519MlKem768,
        "{end}: hybrid group"
    );
    assert_eq!(
        negotiated.peer_signature,
        IdentitySignature::MlDsa65,
        "{end}: peer signature"
    );
    assert!(
        matches!(
            negotiated.aead,
            Aead::Aes256GcmSha384 | Aead::ChaCha20Poly1305Sha256
        ),
        "{end}: AEAD {:?} is outside the two allowed suites",
        negotiated.aead
    );
    assert!(!negotiated.resumed, "{end}: resumption must stay off");
    assert!(!negotiated.zero_rtt, "{end}: 0-RTT must stay off");
}

fn assert_peer_is(stream: &EstablishedStream<UnixStream>, pin: &SealedPin, end: &str) {
    let peer = stream.peer_certificate();
    assert_eq!(
        peer.to_der().expect("peer certificate DER"),
        pin.certificate_der,
        "{end}: verified peer leaf must equal the sealed pin"
    );
    assert_eq!(
        peer.public_key()
            .expect("peer certificate public key")
            .public_key_to_der()
            .expect("peer SPKI"),
        pin.spki_der,
        "{end}: verified peer SPKI must equal the sealed expected bytes"
    );
}

fn assert_rejected(case: &str, client: &PemIdentity, server: &PemIdentity) {
    let (client_result, server_result) = handshake(client, server);
    for (end, result) in [("connector", client_result), ("acceptor", server_result)] {
        match result {
            Ok(_) => panic!("{case}: {end} unexpectedly completed the handshake"),
            Err(error) => assert!(
                matches!(
                    error,
                    BackendError::Handshake
                        | BackendError::PeerCertificateVerification
                        | BackendError::WrongPeerKeyType
                        | BackendError::WrongChainSignatureAlgorithm
                ),
                "{case}: {end} failed with unexpected error {error:?}"
            ),
        }
    }
}

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

/// Positive path: pinned root -> IA -> Core leaf. The IA is the TLS anchor
/// only after the fixture has independently verified that the root signed it;
/// the backend then has to chain the peer leaf to that anchor, and the
/// application-side exact target binding has to match the sealed SPKI.
#[test]
fn pinned_root_ia_chain_authenticates_and_binds_the_expected_core() {
    let Some(pki) = Pki::create("pinned-root-chain") else {
        return;
    };
    let ia_spki = pki.spki_der("ia");
    let core = pki.seal("core7", NodeRole::Core, CORE_NODE_ID, CORE_GENERATION);
    let (client, server) = (
        pki.identity("core7", "ia-anchor"),
        pki.identity("core7", "ia-anchor"),
    );

    // Assumption 1: the anchor SPKI is byte-exactly the root-authorized IA SPKI.
    for end in [&client, &server] {
        assert_eq!(
            pki.spki_of(&end.trust_anchor_pem),
            ia_spki,
            "TLS anchor SPKI must be the root-authorized IA SPKI"
        );
    }

    // Assumption 2: the unmodified backend only has to chain to that anchor.
    let (client_result, server_result) = handshake(&client, &server);
    let client_stream = client_result.expect("connector must accept the pinned root chain");
    let server_stream = server_result.expect("acceptor must accept the pinned root chain");
    assert_strict(client_stream.negotiated(), "connector");
    assert_strict(server_stream.negotiated(), "acceptor");
    assert_peer_is(&client_stream, &core, "connector");
    assert_peer_is(&server_stream, &core, "acceptor");

    // Locally expected target, network, generation and role are exact.
    let policy = Policy::production_default();
    assert_eq!(
        policy.validate_peer(core.expected(), core.presented()),
        Ok(())
    );
    for wrong in [
        ExpectedPeer {
            net_id: [0xAA; 16],
            ..core.expected()
        },
        ExpectedPeer {
            node_id: CORE_NODE_ID + 1,
            ..core.expected()
        },
        ExpectedPeer {
            identity_generation: CORE_GENERATION + 1,
            ..core.expected()
        },
        ExpectedPeer {
            identity_generation: 0,
            ..core.expected()
        },
        ExpectedPeer {
            role: NodeRole::Edge,
            ..core.expected()
        },
    ] {
        assert_eq!(
            policy.validate_peer(wrong, core.presented()),
            Err(PolicyError::PeerMismatch),
            "a wrong target field must fail closed"
        );
    }
    eprintln!(
        "pinned root->IA->Core7: strict TLS 1.3 handshake, sealed SPKI and exact \
         network/target/generation binding ok"
    );
}

/// Wrong root, both directions: an untrusted server chain is rejected even
/// when both sides pin the good IA, and a client pinned to the rogue root
/// rejects a correctly chained good server.
#[test]
fn rogue_root_and_untrusted_anchor_fail_closed() {
    let Some(pki) = Pki::create("rogue-root") else {
        return;
    };
    let (good_client, good_server) = (
        pki.identity("core7", "ia-anchor"),
        pki.identity("core7", "ia-anchor"),
    );
    let rogue_server = pki.identity("rogue-core7", "ia-anchor");
    assert_rejected(
        "rogue server chain under the pinned good IA",
        &good_client,
        &rogue_server,
    );
    let mispinned_client = pki.identity("core7", "rogue-root");
    assert_rejected(
        "client pinned to the rogue root vs a good server",
        &mispinned_client,
        &good_server,
    );
    eprintln!("wrong root/IA anchor: both handshake directions rejected");
}

/// The honest gap: a second Core leaf signed by the *same* IA with a different
/// key is a legitimate member of the TLS trust domain. The strict handshake
/// completes, so TLS alone authenticates "a member of this network"; only the
/// separate sealed-SPKI plus exact target binding rejects it.
#[test]
fn same_ia_different_key_completes_tls_but_fails_the_target_binding() {
    let Some(pki) = Pki::create("same-ia-wrong-key") else {
        return;
    };
    let expected = pki.seal("core7", NodeRole::Core, CORE_NODE_ID, CORE_GENERATION);
    let other = pki.seal("core9", NodeRole::Core, 9, 1);
    let (client, server) = (
        pki.identity("core7", "ia-anchor"),
        pki.identity("core9", "ia-anchor"),
    );

    let (client_result, server_result) = handshake(&client, &server);
    let client_stream = client_result.expect("same-IA leaf must pass the strict TLS handshake");
    let server_stream = server_result.expect("same-IA leaf must pass the strict TLS handshake");
    assert_strict(client_stream.negotiated(), "connector");
    assert_strict(server_stream.negotiated(), "acceptor");
    assert_peer_is(&client_stream, &other, "connector");
    assert_ne!(
        other.spki_der, expected.spki_der,
        "fixture bug: the two leaves must have different keys"
    );
    assert_ne!(
        other.certificate_der, expected.certificate_der,
        "fixture bug: the two leaves must be different certificates"
    );

    // Chain trust and handshake are fine; the target binding is what fails.
    assert_eq!(
        Policy::production_default().validate_peer(expected.expected(), other.presented()),
        Err(PolicyError::PeerMismatch),
        "a same-IA non-target Core must fail the exact target binding"
    );
    eprintln!(
        "same IA / different key: strict handshake accepted, sealed-SPKI target \
         binding rejected (expected; TLS alone is not target authorization)"
    );
}

/// The acceptor must not create a resumable session: with tickets disabled the
/// CLI's `-sess_out` stays empty, and no handshake may report `resumed`. If a
/// ticket were ever written, an explicit `-sess_in` attempt must still not
/// resume. 0-RTT cannot be offered without a ticket; the negotiated report
/// also asserts `zero_rtt == false`.
#[test]
fn acceptor_issues_no_session_ticket_and_never_reports_resumption() {
    let Some(pki) = Pki::create("no-tickets") else {
        return;
    };
    let acceptor = OpenSslAcceptor::from_pem_identity(
        &pki.identity("core7", "ia-anchor"),
        Policy::production_default(),
    )
    .expect("acceptor construction");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let port = listener.local_addr().expect("listener address").port();
    let session_arg = pki.dir.arg("session.pem");

    let first = std::thread::scope(|scope| {
        let accepting = scope.spawn(|| accept_one(&listener, &acceptor));
        let args = s_client_args(&pki, port, &["-sess_out".to_owned(), session_arg.clone()]);
        let out = run_s_client(&pki.bin, &pki.cnf(), &args, CLI_PAYLOAD);
        let negotiated = accepting.join().expect("acceptor thread panicked");
        assert!(
            out.status.success(),
            "the pinned s_client client must complete: {}",
            transcript_of(&out)
        );
        assert_protocol_lines(&transcript_of(&out));
        negotiated
    });
    assert_strict(first, "acceptor (CLI peer)");

    let ticket = std::fs::read(pki.path("session.pem")).unwrap_or_default();
    if ticket.is_empty() {
        eprintln!(
            "no session ticket was written to -sess_out: NO_TICKET/set_num_tickets(0) \
             closed the resumption surface"
        );
        return;
    }
    // A ticket did appear, so exercise the resumption attempt explicitly.
    let second = std::thread::scope(|scope| {
        let accepting = scope.spawn(|| accept_one(&listener, &acceptor));
        let args = s_client_args(&pki, port, &["-sess_in".to_owned(), session_arg.clone()]);
        let out = run_s_client(&pki.bin, &pki.cnf(), &args, CLI_PAYLOAD);
        let negotiated = accepting.join().expect("acceptor thread panicked");
        assert!(
            out.status.success(),
            "a resumption attempt must fall back to a full handshake: {}",
            transcript_of(&out)
        );
        negotiated
    });
    assert!(!second.resumed, "a resumed session must never be accepted");
    assert_strict(second, "acceptor (resumption attempt)");
    eprintln!("a ticket was issued; the explicit resumption attempt still did not resume");
}

// ---------------------------------------------------------------------------
// s_client helpers (loopback only, explicit deadline).
// ---------------------------------------------------------------------------

fn s_client_args(pki: &Pki, port: u16, extra: &[String]) -> Vec<String> {
    let mut args = cli(&format!(
        "s_client -connect 127.0.0.1:{port} -verify_return_error \
         -CAfile {} -cert {} -key {} -tls1_3 -curves X25519MLKEM768 \
         -ciphersuites TLS_AES_256_GCM_SHA384 -ign_eof -brief -state",
        pki.arg("ia-anchor.pem"),
        pki.arg("core7.pem"),
        pki.arg("core7.key")
    ));
    args.extend(extra.iter().cloned());
    args
}

/// Accept one loopback CLI connection through the strict acceptor, require the
/// exact payload, and return the verified negotiated facts.
fn accept_one(listener: &TcpListener, acceptor: &OpenSslAcceptor) -> NegotiatedParameters {
    let (stream, _) = listener.accept().expect("accept s_client TCP connection");
    stream
        .set_read_timeout(Some(HANDSHAKE_DEADLINE))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(HANDSHAKE_DEADLINE))
        .expect("set write timeout");
    let mut established = acceptor
        .accept(stream)
        .expect("acceptor rejected the pinned CLI client");
    let mut payload = [0u8; CLI_PAYLOAD.len()];
    established
        .read_exact(&mut payload)
        .expect("read CLI plaintext");
    assert_eq!(
        &payload[..],
        CLI_PAYLOAD,
        "CLI plaintext must arrive intact"
    );
    let negotiated = established.negotiated();
    // Best-effort clean shutdown so s_client exits on a real close_notify.
    let _ = established.close_notify();
    negotiated
}

/// Run `s_client`, feed stdin, and enforce an overall deadline by polling.
/// A timeout is a harness failure, never a TLS result.
fn run_s_client(bin: &Path, cnf: &Path, args: &[String], stdin_bytes: &[u8]) -> Output {
    let mut child = Command::new(bin)
        .env("OPENSSL_CONF", cnf)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn openssl s_client");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(stdin_bytes);
    }
    let deadline = Instant::now() + CLI_TIMEOUT;
    loop {
        match child.try_wait().expect("poll s_client") {
            Some(_) => return child.wait_with_output().expect("collect s_client output"),
            None if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            None => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("openssl s_client did not finish within {CLI_TIMEOUT:?}");
            }
        }
    }
}

fn transcript_of(out: &Output) -> String {
    let mut all = out.stdout.clone();
    all.push(b'\n');
    all.extend_from_slice(&out.stderr);
    sanitize(&all)
}

/// The CLI (not rust-openssl) reads the negotiated values here: TLS 1.3, the
/// fixed cipher suite, the hybrid group name and the ML-DSA-65 signature type.
fn assert_protocol_lines(transcript: &str) {
    for needle in [
        "Protocol version: TLSv1.3",
        "Ciphersuite: TLS_AES_256_GCM_SHA384",
    ] {
        assert!(
            transcript.lines().any(|line| line.trim() == needle),
            "missing {needle:?} in s_client transcript:\n{transcript}"
        );
    }
    assert!(
        transcript
            .lines()
            .any(|line| line.trim().to_ascii_lowercase() == "signature type: mldsa65"),
        "missing mldsa65 signature type in s_client transcript:\n{transcript}"
    );
    assert!(
        transcript.contains("X25519MLKEM768"),
        "missing negotiated hybrid group in s_client transcript:\n{transcript}"
    );
}
