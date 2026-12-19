#![cfg(all(feature = "openssl-inner-tls", not(windows)))]
//! Outer TLS ALPN contract over real loopback TCP.
//!
//! The acceptor selects `http/1.1` for a client that offers it, and completes
//! with no ALPN selected for a client that offers other protocols only or sends
//! no ALPN. The connector offers only `http/1.1` and completes against a server
//! that sends no ALPN.

use boreas_tunnel::{
    Duplex, OpenSslOuterTlsAcceptor, OpenSslOuterTlsConnector, OuterTlsAcceptor,
    OuterTlsConnector, TunnelError,
};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    ssl::{SslAcceptor, SslConnector, SslMethod, SslStream, SslVersion},
    x509::{
        X509, X509NameBuilder,
        extension::{BasicConstraints, KeyUsage, SubjectAlternativeName},
    },
};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    thread::{self, JoinHandle},
    time::Duration,
};

const TIMEOUT: Duration = Duration::from_secs(5);
const BROWSER_OFFER: &[u8] = b"\x02h2\x08http/1.1";
const H2_ONLY_OFFER: &[u8] = b"\x02h2";

struct Material {
    ca: X509,
    ca_pem: Vec<u8>,
    leaf: X509,
    leaf_key: PKey<Private>,
    chain_pem: Vec<u8>,
    key_pem: Vec<u8>,
}

fn key() -> PKey<Private> {
    PKey::from_ec_key(
        EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
    )
    .unwrap()
}

fn certificate(name: &str, leaf_key: &PKey<Private>, ca: Option<(&X509, &PKey<Private>)>) -> X509 {
    let mut subject = X509NameBuilder::new().unwrap();
    subject.append_entry_by_text("CN", name).unwrap();
    let subject = subject.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_serial_number(
        &BigNum::from_u32(if ca.is_some() { 2 } else { 1 })
            .unwrap()
            .to_asn1_integer()
            .unwrap(),
    )
    .unwrap();
    cert.set_subject_name(&subject).unwrap();
    cert.set_issuer_name(ca.map_or(subject.as_ref(), |(ca, _)| ca.subject_name()))
        .unwrap();
    cert.set_pubkey(leaf_key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    if let Some((issuer, _)) = ca {
        cert.append_extension(BasicConstraints::new().critical().build().unwrap())
            .unwrap();
        cert.append_extension(KeyUsage::new().digital_signature().build().unwrap())
            .unwrap();
        let san = SubjectAlternativeName::new()
            .dns(name)
            .build(&cert.x509v3_context(Some(issuer), None))
            .unwrap();
        cert.append_extension(san).unwrap();
    } else {
        cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        cert.append_extension(KeyUsage::new().key_cert_sign().crl_sign().build().unwrap())
            .unwrap();
    }
    cert.sign(ca.map_or(leaf_key, |(_, key)| key), MessageDigest::sha256())
        .unwrap();
    cert.build()
}

/// A test CA and a `localhost` leaf signed by it. The chain is leaf-first.
fn material() -> Material {
    let ca_key = key();
    let ca = certificate("outer alpn test root", &ca_key, None);
    let leaf_key = key();
    let leaf = certificate("localhost", &leaf_key, Some((&ca, &ca_key)));
    let ca_pem = ca.to_pem().expect("serialize test CA");
    let mut chain_pem = leaf.to_pem().expect("serialize leaf certificate");
    chain_pem.extend_from_slice(&ca_pem);
    let key_pem = leaf_key
        .private_key_to_pem_pkcs8()
        .expect("serialize leaf private key");
    Material {
        ca,
        ca_pem,
        leaf,
        leaf_key,
        chain_pem,
        key_pem,
    }
}

fn loopback() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let addr = listener.local_addr().expect("loopback listener address");
    (listener, addr)
}

fn timed(tcp: TcpStream) -> TcpStream {
    tcp.set_read_timeout(Some(TIMEOUT))
        .expect("set read timeout");
    tcp.set_write_timeout(Some(TIMEOUT))
        .expect("set write timeout");
    tcp
}

/// Raw client that trusts only `ca`. `alpn` is the wire-format offer, or `None`
/// to send no ALPN extension.
fn tls_client(ca: &X509, alpn: Option<&[u8]>) -> SslConnector {
    let mut builder = SslConnector::builder(SslMethod::tls_client()).expect("client context");
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .expect("client min TLS 1.3");
    builder
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .expect("client max TLS 1.3");
    builder
        .cert_store_mut()
        .add_cert(ca.clone())
        .expect("trust test CA");
    if let Some(protos) = alpn {
        builder.set_alpn_protos(protos).expect("client ALPN offer");
    }
    builder.build()
}

fn client_connect(
    connector: SslConnector,
    tcp: TcpStream,
) -> Result<SslStream<TcpStream>, &'static str> {
    connector
        .connect("localhost", tcp)
        .map_err(|_| "client handshake failed")
}

/// Runs the real outer acceptor on a thread. The thread returns the accepted
/// stream or the accept error, and the caller joins it.
fn serve_outer(
    acceptor: OpenSslOuterTlsAcceptor,
    listener: TcpListener,
) -> JoinHandle<Result<Box<dyn Duplex>, TunnelError>> {
    thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept loopback client");
        acceptor.accept(timed(tcp))
    })
}

#[test]
fn acceptor_selects_http11_for_browser_style_offer() {
    let m = material();
    let acceptor = OpenSslOuterTlsAcceptor::from_pem(&m.chain_pem, &m.key_pem)
        .expect("acceptor_selects_http11_for_browser_style_offer: server PEM must load");
    let (listener, addr) = loopback();
    let server = serve_outer(acceptor, listener);
    let tcp = timed(TcpStream::connect(addr).expect("connect loopback"));
    let stream = client_connect(tls_client(&m.ca, Some(BROWSER_OFFER)), tcp)
        .expect("acceptor_selects_http11_for_browser_style_offer: client handshake must succeed");
    assert_eq!(
        stream.ssl().selected_alpn_protocol(),
        Some(&b"http/1.1"[..]),
        "acceptor_selects_http11_for_browser_style_offer: http/1.1 must be selected"
    );
    let accepted = server
        .join()
        .expect("acceptor_selects_http11_for_browser_style_offer: server thread must not panic");
    assert!(
        accepted.is_ok(),
        "acceptor_selects_http11_for_browser_style_offer: server accept must return Ok: {:?}",
        accepted.as_ref().err()
    );
}

#[test]
fn acceptor_completes_without_alpn_when_only_h2_is_offered() {
    let m = material();
    let acceptor = OpenSslOuterTlsAcceptor::from_pem(&m.chain_pem, &m.key_pem).expect(
        "acceptor_completes_without_alpn_when_only_h2_is_offered: server PEM must load",
    );
    let (listener, addr) = loopback();
    let server = serve_outer(acceptor, listener);
    let tcp = timed(TcpStream::connect(addr).expect("connect loopback"));
    let stream = client_connect(tls_client(&m.ca, Some(H2_ONLY_OFFER)), tcp).expect(
        "acceptor_completes_without_alpn_when_only_h2_is_offered: client handshake must succeed",
    );
    assert!(
        stream.ssl().selected_alpn_protocol().is_none(),
        "acceptor_completes_without_alpn_when_only_h2_is_offered: no ALPN must be selected"
    );
    let accepted = server
        .join()
        .expect("acceptor_completes_without_alpn_when_only_h2_is_offered: server thread must not panic");
    assert!(
        accepted.is_ok(),
        "acceptor_completes_without_alpn_when_only_h2_is_offered: server accept must return Ok: {:?}",
        accepted.as_ref().err()
    );
}

#[test]
fn acceptor_accepts_client_without_alpn() {
    let m = material();
    let acceptor = OpenSslOuterTlsAcceptor::from_pem(&m.chain_pem, &m.key_pem)
        .expect("acceptor_accepts_client_without_alpn: server PEM must load");
    let (listener, addr) = loopback();
    let server = serve_outer(acceptor, listener);
    let tcp = timed(TcpStream::connect(addr).expect("connect loopback"));
    let stream = client_connect(tls_client(&m.ca, None), tcp)
        .expect("acceptor_accepts_client_without_alpn: client handshake must succeed");
    assert!(
        stream.ssl().selected_alpn_protocol().is_none(),
        "acceptor_accepts_client_without_alpn: no ALPN must be selected"
    );
    let accepted = server
        .join()
        .expect("acceptor_accepts_client_without_alpn: server thread must not panic");
    assert!(
        accepted.is_ok(),
        "acceptor_accepts_client_without_alpn: server accept must return Ok: {:?}",
        accepted.as_ref().err()
    );
}

#[test]
fn connector_completes_against_server_without_alpn() {
    let m = material();
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())
        .expect("connector_completes_against_server_without_alpn: raw server context");
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .expect("raw server min TLS 1.3");
    builder
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .expect("raw server max TLS 1.3");
    builder
        .set_certificate(&m.leaf)
        .expect("raw server certificate");
    builder
        .set_private_key(&m.leaf_key)
        .expect("raw server private key");
    let raw = builder.build();
    let (listener, addr) = loopback();
    let server = thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept loopback client");
        raw.accept(timed(tcp))
            .map(|_| ())
            .map_err(|_| "raw server handshake failed")
    });
    let connector = OpenSslOuterTlsConnector::with_root_certificates(&m.ca_pem)
        .expect("connector_completes_against_server_without_alpn: trust root must load");
    let tcp = timed(TcpStream::connect(addr).expect("connect loopback"));
    let outer = connector.connect(tcp, "localhost");
    assert!(
        outer.is_ok(),
        "connector_completes_against_server_without_alpn: connector must complete: {:?}",
        outer.as_ref().err()
    );
    let server_result = server
        .join()
        .expect("connector_completes_against_server_without_alpn: server thread must not panic");
    assert!(
        server_result.is_ok(),
        "connector_completes_against_server_without_alpn: raw server must complete: {:?}",
        server_result.as_ref().err()
    );
}

#[test]
fn connector_and_acceptor_exchange_bytes() {
    let m = material();
    let acceptor = OpenSslOuterTlsAcceptor::from_pem(&m.chain_pem, &m.key_pem)
        .expect("connector_and_acceptor_exchange_bytes: server PEM must load");
    let connector = OpenSslOuterTlsConnector::with_root_certificates(&m.ca_pem)
        .expect("connector_and_acceptor_exchange_bytes: trust root must load");
    let (listener, addr) = loopback();
    let server = thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept loopback client");
        let mut stream = acceptor
            .accept(timed(tcp))
            .expect("connector_and_acceptor_exchange_bytes: server outer TLS accept");
        let mut received = [0u8; 4];
        stream
            .read_exact(&mut received)
            .expect("connector_and_acceptor_exchange_bytes: server reads exactly 4 bytes");
        received
    });
    let tcp = timed(TcpStream::connect(addr).expect("connect loopback"));
    let mut outer = connector
        .connect(tcp, "localhost")
        .expect("connector_and_acceptor_exchange_bytes: outer handshake must succeed");
    outer
        .write_all(b"ping")
        .expect("connector_and_acceptor_exchange_bytes: client write");
    outer
        .flush()
        .expect("connector_and_acceptor_exchange_bytes: client flush");
    let received = server
        .join()
        .expect("connector_and_acceptor_exchange_bytes: server thread must not panic");
    assert_eq!(
        &received,
        b"ping",
        "connector_and_acceptor_exchange_bytes: server must read exactly b\"ping\""
    );
}
