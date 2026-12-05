#![cfg(all(feature = "openssl-inner-tls", target_os = "linux"))]
//! TLS fallback stress benchmark, explicitly enabled on an isolated CI runner.
//! The throwaway CA and server key are deleted by Temp and never uploaded.
use boreas_tunnel::{Duplex, OpenSslOuterTlsAcceptor, TunnelError};
use openssl::ssl::{SslConnector, SslMethod, SslVersion};
use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("boreas-fallback-stress-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        assert!(!path.exists());
        fs::create_dir(&path).unwrap();
        let output = Command::new(std::env::var_os("BOREAS_OPENSSL_BIN").unwrap_or_else(|| "openssl".into()))
            .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=wss.boreas.test", "-addext", "subjectAltName=DNS:wss.boreas.test",
                "-keyout"]).arg(path.join("outer.key")).arg("-out").arg(path.join("outer.pem"))
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status().unwrap();
        assert!(output.success(), "disposable test certificate generation failed");
        Self(path)
    }
    fn path(&self, name: &str) -> PathBuf { self.0.join(name) }
}
impl Drop for Temp { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }

fn connector(t: &Temp) -> SslConnector {
    let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
    builder.set_ca_file(t.path("outer.pem")).unwrap();
    builder.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    builder.build()
}

fn request(connector: &SslConnector, address: SocketAddr, bytes: &[u8], expected: bool) {
    let tcp = TcpStream::connect_timeout(&address, Duration::from_secs(20)).unwrap();
    tcp.set_nodelay(true).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut tls = connector.connect("wss.boreas.test", tcp).unwrap();
    tls.write_all(bytes).unwrap();
    tls.flush().unwrap();
    let mut output = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        match tls.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => { output.extend_from_slice(&buffer[..n]); assert!(output.len() <= 65536); }
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(error) => panic!("response read: {error}"),
        }
    }
    assert_eq!(output.is_empty(), !expected);
    if expected {
        let end = output.windows(4).position(|window| window == b"\r\n\r\n").expect("HTTP head");
        let head = std::str::from_utf8(&output[..end]).unwrap();
        assert!(head.starts_with("HTTP/1.1 200 ") || head.starts_with("HTTP/1.1 400 ") || head.starts_with("HTTP/1.1 406 "), "{head}");
        assert!(!head.to_ascii_lowercase().contains("server:"));
    }
}

fn options() -> (usize, usize, usize) {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str, default: usize| -> usize {
        args.iter().position(|arg| arg == name).and_then(|i| args.get(i + 1))
            .and_then(|value| value.parse().ok()).unwrap_or(default)
    };
    (flag("--concurrency", 32), flag("--requests", 256), flag("--seconds", 15))
}

fn serve_one(listener: &TcpListener, certificate: &Path, key: &Path) -> thread::JoinHandle<Result<(), TunnelError>> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let tcp = loop {
        match listener.accept() {
            Ok((tcp, _)) => break tcp,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "accept deadline");
                thread::sleep(Duration::from_millis(1));
            }
            Err(error) => panic!("accept: {error}"),
        }
    };
    tcp.set_nonblocking(false).unwrap();
    let outer = OpenSslOuterTlsAcceptor::from_pem_files(certificate, key).unwrap();
    thread::spawn(move || {
        boreas_tunnel::runtime::public_server_operation_with_fallback(
            tcp, Some(&outer), "/tunnel", true, Instant::now() + Duration::from_secs(20),
            |_io: &mut dyn Duplex| -> Result<(), TunnelError> { Ok(()) },
        )
    })
}

#[test]
#[ignore = "isolated runner performance/stress; explicitly invoked by workflow"]
fn fallback_mixed_scanners_and_tls_throughput_benchmark() {
    let t = Temp::new();
    let (concurrency, count, seconds) = options();
    assert!((1..=256).contains(&concurrency));
    assert!((concurrency..=100_000).contains(&count));
    assert!((1..=60).contains(&seconds));
    let connector = connector(&t);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let started = Instant::now();
    let mut clients = Vec::new();
    for index in 0..concurrency {
        let connector = connector.clone();
        let n = count / concurrency + usize::from(index < count % concurrency);
        clients.push(thread::spawn(move || {
            for sequence in 0..n {
                let (request, response) = match sequence % 8 {
                    0..=4 => (b"GET / HTTP/1.1\r\nHost: wss.boreas.test\r\nAccept-Encoding: br\r\nConnection: close\r\n\r\n".as_slice(), true),
                    5 => (b"HEAD / HTTP/1.1\r\nHost: h\r\nAccept-Encoding: gzip\r\n\r\n".as_slice(), true),
                    6 => (b"GET / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(), true),
                    _ => (b"GET / HTTP/1.1\nHost: h\n\n".as_slice(), false),
                };
                request(&connector, address, request, response);
            }
        }));
    }
    let (mut completed, mut rejected) = (0usize, 0usize);
    let mut pending = Vec::new();
    while completed + rejected < count {
        if pending.len() < concurrency {
            pending.push(serve_one(&listener, &t.path("outer.pem"), &t.path("outer.key")));
        } else {
            match pending.remove(0).join().expect("server scanner panic") {
                Ok(()) => completed += 1,
                Err(_) => rejected += 1,
            }
        }
    }
    for worker in pending { match worker.join().unwrap() { Ok(()) => completed += 1, Err(_) => rejected += 1 } }
    for client in clients { client.join().expect("client scanner panic"); }
    assert_eq!(completed + rejected, count);
    println!("MIXED_STRESS concurrency={concurrency} requests={count} elapsed_s={:.6} completed={completed} rejected={rejected}", started.elapsed().as_secs_f64());

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let total = Arc::new(AtomicU64::new(0));
    let server = {
        let stop = stop.clone();
        let total = total.clone();
        let certificate = t.path("outer.pem");
        let key = t.path("outer.key");
        thread::spawn(move || {
            let mut pending = Vec::new();
            let mut completed = 0u64;
            while !stop.load(Ordering::Relaxed) || !pending.is_empty() {
                while pending.len() < concurrency && !stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((tcp, _)) => {
                            tcp.set_nonblocking(false).unwrap();
                            let outer = OpenSslOuterTlsAcceptor::from_pem_files(&certificate, &key).unwrap();
                            pending.push(thread::spawn(move || {
                                boreas_tunnel::runtime::public_server_operation_with_fallback(
                                    tcp, Some(&outer), "/tunnel", true, Instant::now() + Duration::from_secs(20),
                                    |_io: &mut dyn Duplex| -> Result<(), TunnelError> { Ok(()) },
                                )
                            }));
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(error) => panic!("accept: {error}"),
                    }
                }
                if pending.is_empty() { thread::sleep(Duration::from_millis(1)); continue; }
                match pending.remove(0).join().expect("server benchmark panic") {
                    Ok(()) => { completed += 1; total.fetch_add(1, Ordering::Relaxed); }
                    Err(_) => panic!("successful benchmark request failed"),
                }
            }
            completed
        })
    };
    let started = Instant::now();
    let mut clients = Vec::new();
    for _ in 0..concurrency {
        let connector = connector.clone();
        clients.push(thread::spawn(move || {
            while started.elapsed() < Duration::from_secs(seconds as u64) {
                request(&connector, address, b"GET / HTTP/1.1\r\nHost: wss.boreas.test\r\nAccept-Encoding: br\r\nConnection: close\r\n\r\n", true);
            }
        }));
    }
    for client in clients { client.join().expect("benchmark client panic"); }
    let elapsed = started.elapsed();
    stop.store(true, Ordering::Relaxed);
    let completed = server.join().unwrap();
    assert_eq!(completed, total.load(Ordering::Relaxed));
    assert!(completed > 0);
    println!("TLS_BENCH seconds={:.6} concurrency={concurrency} requests={completed} rps={:.3} response_brotli_bytes={}", elapsed.as_secs_f64(), completed as f64 / elapsed.as_secs_f64(), include_bytes!("../assets/wss-fallback.html.br").len());
}
