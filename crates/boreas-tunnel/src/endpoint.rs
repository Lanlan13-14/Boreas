//! WebSocket URL identity, dial routing and HTTP/TLS names are separate concerns.
//!
//! No DNS, sockets, TLS policy, or application replay lives in the URL parser.
//! Redirects retain routing/name overrides only while the URL origin is unchanged.

use std::net::{IpAddr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;
use std::{fmt, io};

/// Maximum HTTP redirects per connection attempt (six upgrade requests total).
pub const MAX_WS_REDIRECTS: usize = 5;
const MAX_URL_BYTES: usize = 2048;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum WsScheme {
    Ws,
    Wss,
}

impl WsScheme {
    pub fn default_port(self) -> u16 {
        match self {
            Self::Ws => 80,
            Self::Wss => 443,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ws => "ws",
            Self::Wss => "wss",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointError {
    InvalidUrl,
    UnsupportedScheme,
    InsecureRedirect,
    RedirectLoop,
    TooManyRedirects,
}
impl fmt::Display for EndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for EndpointError {}

/// Canonical ASCII URL. HTTP(S) Location schemes are aliases for WS(S).
/// Userinfo, fragments, invalid escapes and ambiguous authorities are rejected.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct WsUrl {
    scheme: WsScheme,
    host: String,
    port: u16,
    path: String,
    query: Option<String>,
}

impl WsUrl {
    pub fn parse(input: &str) -> Result<Self, EndpointError> {
        let (scheme, rest) = absolute_parts(input)?;
        Self::absolute(scheme, rest, "/", None)
    }
    pub fn scheme(&self) -> WsScheme {
        self.scheme
    }
    /// Unbracketed DNS name or IP literal; suitable for resolution/TLS identity.
    pub fn host(&self) -> &str {
        &self.host
    }
    pub fn port(&self) -> u16 {
        self.port
    }
    pub fn path(&self) -> &str {
        &self.path
    }
    pub fn query(&self) -> Option<&str> {
        self.query.as_deref()
    }
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == self.scheme.default_port() {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
    pub fn request_target(&self) -> String {
        match &self.query {
            Some(q) => format!("{}?{q}", self.path),
            None => self.path.clone(),
        }
    }
    pub fn same_origin(&self, other: &Self) -> bool {
        self.scheme == other.scheme && self.host == other.host && self.port == other.port
    }
    /// RFC 3986 relative references, with an intentional endpoint convention:
    /// an authority-only redirect inherits the current path (and absent query).
    /// An explicit `/` replaces it. Fragments are not valid WebSocket targets.
    pub fn redirect(&self, location: &str) -> Result<Self, EndpointError> {
        validate_reference(location)?;
        let next = if let Some(rest) = location.strip_prefix("//") {
            Self::absolute(self.scheme, rest, &self.path, self.query.as_deref())?
        } else if location
            .split(['/', '?'])
            .next()
            .is_some_and(|s| s.contains(':'))
        {
            let (scheme, rest) = absolute_parts(location)?;
            Self::absolute(scheme, rest, &self.path, self.query.as_deref())?
        } else {
            let (path, query) = split_query(location);
            let new_path = if path.is_empty() {
                self.path.clone()
            } else if path.starts_with('/') {
                normalize_path(path)
            } else {
                let directory = &self.path[..self.path.rfind('/').unwrap_or(0) + 1];
                normalize_path(&format!("{directory}{path}"))
            };
            let query = if path.is_empty() && query.is_none() {
                self.query.clone()
            } else {
                query.map(str::to_owned)
            };
            Self::checked(self.scheme, self.host.clone(), self.port, new_path, query)?
        };
        if self.scheme == WsScheme::Wss && next.scheme != WsScheme::Wss {
            return Err(EndpointError::InsecureRedirect);
        }
        Ok(next)
    }
    fn absolute(
        scheme: WsScheme,
        rest: &str,
        inherited_path: &str,
        inherited_query: Option<&str>,
    ) -> Result<Self, EndpointError> {
        validate_reference(rest)?;
        let boundary = rest.find(['/', '?']).unwrap_or(rest.len());
        let (host, port) = parse_authority(&rest[..boundary], scheme.default_port())?;
        let (path, query) = split_query(&rest[boundary..]);
        let inherited = path.is_empty();
        let path = if inherited {
            inherited_path.to_owned()
        } else {
            normalize_path(path)
        };
        let query = query
            .or(if inherited { inherited_query } else { None })
            .map(str::to_owned);
        Self::checked(scheme, host, port, path, query)
    }
    fn checked(
        scheme: WsScheme,
        host: String,
        port: u16,
        path: String,
        query: Option<String>,
    ) -> Result<Self, EndpointError> {
        let url = Self {
            scheme,
            host,
            port,
            path,
            query,
        };
        crate::ws::validate_path(&url.request_target()).map_err(|_| EndpointError::InvalidUrl)?;
        Ok(url)
    }
}
impl fmt::Display for WsUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}://{}{}",
            self.scheme.as_str(),
            self.authority(),
            self.request_target()
        )
    }
}

fn absolute_parts(input: &str) -> Result<(WsScheme, &str), EndpointError> {
    validate_reference(input)?;
    let (scheme, rest) = input.split_once("://").ok_or(EndpointError::InvalidUrl)?;
    let scheme = match scheme.to_ascii_lowercase().as_str() {
        "ws" | "http" => WsScheme::Ws,
        "wss" | "https" => WsScheme::Wss,
        _ => return Err(EndpointError::UnsupportedScheme),
    };
    Ok((scheme, rest))
}
fn validate_reference(value: &str) -> Result<(), EndpointError> {
    if value.is_empty()
        || value.len() > MAX_URL_BYTES
        || value.contains(['#', '\\'])
        || !value.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~:/?[]@!$&'()*+,;=%".contains(&b))
    {
        return Err(EndpointError::InvalidUrl);
    }
    let bytes = value.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'%'
            && (i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit())
        {
            return Err(EndpointError::InvalidUrl);
        }
    }
    Ok(())
}
fn parse_authority(authority: &str, default: u16) -> Result<(String, u16), EndpointError> {
    if authority.is_empty() || authority.len() > 255 || authority.contains('@') {
        return Err(EndpointError::InvalidUrl);
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').ok_or(EndpointError::InvalidUrl)?;
        let ip: Ipv6Addr = host.parse().map_err(|_| EndpointError::InvalidUrl)?;
        let port = if tail.is_empty() {
            default
        } else {
            parse_port(tail.strip_prefix(':').ok_or(EndpointError::InvalidUrl)?)?
        };
        return Ok((ip.to_string(), port));
    } else if let Some((host, port)) = authority.split_once(':') {
        (host, parse_port(port)?)
    } else {
        (authority, default)
    };
    let host = canonical_host(host)?;
    Ok((host, port))
}
fn parse_port(port: &str) -> Result<u16, EndpointError> {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(EndpointError::InvalidUrl);
    }
    port.parse::<u16>()
        .ok()
        .filter(|p| *p != 0)
        .ok_or(EndpointError::InvalidUrl)
}
fn canonical_host(host: &str) -> Result<String, EndpointError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    if host.is_empty() || host.len() > 253 {
        return Err(EndpointError::InvalidUrl);
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.split('.').any(|part| {
        part.is_empty()
            || part.len() > 63
            || part.starts_with('-')
            || part.ends_with('-')
            || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return Err(EndpointError::InvalidUrl);
    }
    Ok(host.to_ascii_lowercase())
}
fn split_query(reference: &str) -> (&str, Option<&str>) {
    match reference.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (reference, None),
    }
}
// RFC 3986 section 5.2.4, preserving repeated slashes and escaped delimiters.
fn normalize_path(path: &str) -> String {
    let mut input = path.to_owned();
    let mut output = String::new();
    while !input.is_empty() {
        if input.starts_with("../") {
            input.drain(..3);
        } else if input.starts_with("./") || input.starts_with("/./") {
            input.drain(..2);
        } else if input == "/." {
            input = "/".into();
        } else if input.starts_with("/../") || input == "/.." {
            input = if input == "/.." {
                "/".into()
            } else {
                input[3..].to_owned()
            };
            output.truncate(output.rfind('/').unwrap_or(0));
        } else if input == "." || input == ".." {
            input.clear();
        } else {
            let end = input[usize::from(input.starts_with('/'))..]
                .find('/')
                .map(|i| i + usize::from(input.starts_with('/')))
                .unwrap_or(input.len());
            output.push_str(&input[..end]);
            input.drain(..end);
        }
    }
    if output.is_empty() {
        "/".into()
    } else {
        output
    }
}

/// URL plus optional *initial-origin* overrides. These never cross an origin
/// boundary, even if a later redirect returns to the first origin.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Endpoint {
    url: WsUrl,
    dial_address: Option<SocketAddr>,
    ws_host: Option<String>,
    tls_name: Option<String>,
}
impl Endpoint {
    pub fn new(url: WsUrl) -> Self {
        Self {
            url,
            dial_address: None,
            ws_host: None,
            tls_name: None,
        }
    }
    pub fn parse(url: &str) -> Result<Self, EndpointError> {
        Ok(Self::new(WsUrl::parse(url)?))
    }
    /// Configure an initial dial route and independent HTTP/TLS names. An IP
    /// TLS name is verified as an IP SAN; it is not sent as a DNS SNI value.
    pub fn with_overrides(
        mut self,
        address: Option<SocketAddr>,
        ws_host: Option<&str>,
        tls_name: Option<&str>,
    ) -> Result<Self, EndpointError> {
        if let Some(host) = ws_host {
            parse_authority(host, self.url.scheme.default_port())?;
        }
        if let Some(name) = tls_name {
            canonical_host(name)?;
        }
        self.dial_address = address;
        self.ws_host = ws_host.map(str::to_owned);
        self.tls_name = tls_name.map(str::to_owned);
        Ok(self)
    }
    pub fn url(&self) -> &WsUrl {
        &self.url
    }
    pub fn dial_address(&self) -> Option<SocketAddr> {
        self.dial_address
    }
    pub fn ws_host(&self) -> String {
        self.ws_host.clone().unwrap_or_else(|| self.url.authority())
    }
    pub fn tls_name(&self) -> &str {
        self.tls_name.as_deref().unwrap_or(self.url.host())
    }
    pub fn redirected(&self, location: &str) -> Result<Self, EndpointError> {
        let url = self.url.redirect(location)?;
        if self.url.same_origin(&url) {
            Ok(Self {
                url,
                ..self.clone()
            })
        } else {
            Ok(Self::new(url))
        }
    }
}

/// Redirect state belongs to one HTTP-upgrade attempt, never a live session.
/// Canonical URLs catch common cycles; the independent hop cap bounds all
/// other spelling aliases and ever-changing query/path attacks.
pub struct RedirectChain {
    visited: Vec<WsUrl>,
}
impl RedirectChain {
    pub fn new(initial: &Endpoint) -> Self {
        Self {
            visited: vec![initial.url.clone()],
        }
    }
    pub fn follow(
        &mut self,
        current: &Endpoint,
        location: &str,
    ) -> Result<Endpoint, EndpointError> {
        let next = current.redirected(location)?;
        if self.visited.contains(&next.url) {
            return Err(EndpointError::RedirectLoop);
        }
        if self.visited.len() > MAX_WS_REDIRECTS {
            return Err(EndpointError::TooManyRedirects);
        }
        self.visited.push(next.url.clone());
        Ok(next)
    }
}

/// Resolvers must respect the supplied absolute deadline. A resolver only
/// supplies dial addresses: it cannot change URL, Host or certificate identity.
pub trait EndpointResolver: Send + Sync {
    fn resolve(&self, host: &str, port: u16, deadline: Instant) -> io::Result<Vec<SocketAddr>>;
}

/// System DNS behind a deadline-aware bounded worker pool. libc resolution
/// cannot be cancelled portably: at most eight unfinished workers may exist;
/// the ninth lookup fails closed rather than spawning unbounded threads.
pub struct SystemEndpointResolver;
static DNS_WORKERS: AtomicUsize = AtomicUsize::new(0);
struct DnsWorker;
impl Drop for DnsWorker {
    fn drop(&mut self) {
        DNS_WORKERS.fetch_sub(1, Ordering::AcqRel);
    }
}
impl EndpointResolver for SystemEndpointResolver {
    fn resolve(&self, host: &str, port: u16, deadline: Instant) -> io::Result<Vec<SocketAddr>> {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "endpoint resolution deadline")
            })?;
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        DNS_WORKERS
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < 8).then_some(n + 1)
            })
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "endpoint resolver capacity"))?;
        let worker = DnsWorker;
        let host = host.to_owned();
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("boreas-endpoint-dns".into())
            .spawn(move || {
                let _worker = worker;
                // A hostile resolver response cannot cause an unbounded dial list.
                let result = (host.as_str(), port)
                    .to_socket_addrs()
                    .map(|a| a.take(16).collect());
                let _ = sender.send(result);
            })?;
        let budget = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "endpoint resolution deadline"))?;
        receiver
            .recv_timeout(budget)
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "endpoint resolution deadline"))?
    }
}

#[cfg(test)]
mod tests;
