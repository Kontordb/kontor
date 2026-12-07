//! HTTP/1.1, for witnesses that others run or use (C2SP tlog-witness, D-249).
//!
//! A witness takes `POST /add-checkpoint` over plain HTTP; whoever runs it can
//! put TLS in front. A client posts to a witness over HTTP or HTTPS, and checks
//! an HTTPS server against Mozilla's roots. Neither has to trust the other end
//! of the connection: cosignatures are signed, so TLS only hides which logs
//! ask, and a connection that lies can only fail to answer.
//!
//! One request per connection: each side says `Connection: close`.
//!
//! Every answer allows any origin (CORS), so that a page can read it: what a
//! witness or a log serves is public and signed, and no request carries
//! credentials. The requests a browser sends, a `GET` or a `POST` of bytes
//! with no `Content-Type`, are simple requests that need no preflight.

use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::net::SocketAddr;
use core::time::Duration;
use std::io::{self, Read, Write};
use std::net::ToSocketAddrs;
use std::sync::Mutex;
use std::sync::mpsc::{SyncSender, sync_channel};

use rustls::crypto::aws_lc_rs;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::tls::{Links, Request, Slot, Tcp, TcpListener, Timed};

/// The longest request or status line and headers.
const MAX_HEAD: usize = 16 << 10;

/// The longest body. A witness request is a checkpoint and up to 63 hashes.
const MAX_BODY: usize = 64 << 10;

/// The longest answer a client reads: a tiled log's bundle of entries.
const MAX_ANSWER: usize = 1 << 20;

/// What a listener takes.
pub(crate) struct Route {
    /// The path it takes `POST` at.
    pub(crate) post: String,
    /// Whether it takes `GET` of any other path.
    pub(crate) get: bool,
}

/// How long one exchange may take, from connecting to the last byte.
const EXCHANGE: Duration = Duration::from_secs(10);

/// Listens on `address` for `POST` to `path`, and hands each body over as a
/// [`Request`] without a peer.
#[expect(
    clippy::disallowed_methods,
    reason = "this module implements the witness's HTTP endpoint (D-66)"
)]
pub(crate) fn listen(
    address: impl ToSocketAddrs,
    route: Route,
    to: SyncSender<Request>,
) -> io::Result<SocketAddr> {
    let listener = TcpListener::bind(address)?;
    let address = listener.local_addr()?;
    let links = Arc::new(Mutex::new(Links::default()));
    let path = Arc::new(route);
    std::thread::Builder::new().spawn(move || {
        for tcp in listener.incoming() {
            let Ok(tcp) = tcp else {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            };
            let from = tcp.peer_addr().map(|a| a.ip());
            let slot = from.ok().and_then(|from| Slot::take(&links, from));
            let (path, to) = (Arc::clone(&path), to.clone());
            if let Some(slot) = slot {
                let _ = std::thread::Builder::new().spawn(move || {
                    let _ = exchange(tcp, &path, &to);
                    drop(slot);
                });
            }
        }
    })?;
    Ok(address)
}

/// Serves one request.
fn exchange(tcp: Tcp, route: &Route, to: &SyncSender<Request>) -> io::Result<()> {
    let mut tcp = Timed::within(tcp, EXCHANGE)?;
    let mut binary = false;
    let (status, body) = match read_request(&mut tcp, route)? {
        Ok((method, path, message)) => {
            binary = path.starts_with("tile/");
            let (answer, answered) = sync_channel(1);
            let request = Request {
                peer: None,
                message,
                http: Some((method, path)),
                answer,
            };
            to.send(request).map_err(io::Error::other)?;
            let answer = answered.recv().map_err(io::Error::other)?;
            match answer.split_first_chunk() {
                Some((status, body)) => (u16::from_be_bytes(*status), body.to_vec()),
                None => (500, Vec::new()),
            }
        }
        Err(status) => (status, Vec::new()),
    };
    let kind = if status == 409 {
        "text/x.tlog.size"
    } else if binary {
        "application/octet-stream"
    } else {
        "text/plain; charset=utf-8"
    };
    let head = alloc::format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\
         Access-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n",
        reason(status),
        body.len()
    );
    tcp.write_all(head.as_bytes())?;
    tcp.write_all(&body)?;
    tcp.flush()
}

const fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Content Too Large",
        422 => "Unprocessable Content",
        501 => "Not Implemented",
        _ => "Error",
    }
}

/// A request's head and the bytes read after it.
struct Head {
    lines: Vec<String>,
    rest: Vec<u8>,
}

/// Reads up to the end of the head, after `buf`, which was read already.
fn read_head(r: &mut impl Read, mut buf: Vec<u8>) -> io::Result<Option<Head>> {
    let mut chunk = [0; 4096];
    loop {
        if let Some(end) = find(&buf, b"\r\n\r\n") {
            let (head, rest) = buf.split_at(end);
            let rest = rest.get(4..).unwrap_or_default().to_vec();
            let Ok(head) = str::from_utf8(head) else {
                return Ok(None);
            };
            let lines = head.split("\r\n").map(ToString::to_string).collect();
            return Ok(Some(Head { lines, rest }));
        }
        if buf.len() > MAX_HEAD {
            return Ok(None);
        }
        let n = r.read(&mut chunk)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        buf.extend(chunk.get(..n).unwrap_or_default());
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// The value of header `name`, if there is one.
fn header<'a>(lines: &'a [String], name: &str) -> Option<&'a str> {
    lines.iter().skip(1).find_map(|l| {
        let (n, v) = l.split_once(':')?;
        n.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

/// A request's method, path without its first `/`, and body.
type Taken = (&'static str, String, Vec<u8>);

/// A request that `route` takes, or the status that refuses it.
fn read_request<T: Read + Write>(r: &mut T, route: &Route) -> io::Result<Result<Taken, u16>> {
    let Some(head) = read_head(r, Vec::new())? else {
        return Ok(Err(400));
    };
    let first = head.lines.first().map(String::as_str).unwrap_or_default();
    let mut words = first.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return Ok(Err(400));
    };
    if !version.starts_with("HTTP/1.") {
        return Ok(Err(400));
    }
    let Some(path) = target.strip_prefix('/') else {
        return Ok(Err(404));
    };
    if method == "GET" && route.get && target != route.post {
        let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-');
        if !path.chars().all(plain) || path.contains("..") {
            return Ok(Err(404));
        }
        return Ok(Ok(("GET", path.into(), Vec::new())));
    }
    if target != route.post {
        return Ok(Err(404));
    }
    if method != "POST" {
        return Ok(Err(405));
    }
    if header(&head.lines, "transfer-encoding").is_some() {
        return Ok(Err(501));
    }
    let Some(length) = header(&head.lines, "content-length") else {
        return Ok(Err(411));
    };
    let Ok(length) = length.parse::<usize>() else {
        return Ok(Err(400));
    };
    if length > MAX_BODY {
        return Ok(Err(413));
    }
    if header(&head.lines, "expect").is_some_and(|e| e.eq_ignore_ascii_case("100-continue")) {
        r.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
    }
    let mut body = head.rest;
    let more = u64::try_from(length.saturating_sub(body.len())).map_err(io::Error::other)?;
    r.take(more).read_to_end(&mut body)?;
    if body.len() != length {
        return Ok(Err(400));
    }
    Ok(Ok(("POST", path.into(), body)))
}

/// A witness that someone else runs, reached over HTTP or HTTPS.
pub struct HttpWitness {
    server: Server,
}

impl HttpWitness {
    /// The witness at `url`: `http://` or `https://`, a host, a port if it is
    /// not the usual one, and a path, to which `/add-checkpoint` is added.
    /// HTTPS servers are checked against Mozilla's roots.
    pub fn new(url: &str) -> io::Result<Self> {
        Ok(Self {
            server: Server::new(url, mozilla())?,
        })
    }

    /// As [`new`](Self::new), with other roots.
    pub fn with_roots(url: &str, roots: RootCertStore) -> io::Result<Self> {
        Ok(Self {
            server: Server::new(url, roots)?,
        })
    }

    /// Posts `body`, and returns the status and body of the answer.
    pub fn post(&self, body: &[u8]) -> io::Result<(u16, Vec<u8>)> {
        self.server.send("POST", "add-checkpoint", body)
    }
}

/// A tiled transparency log that someone else runs, reached over HTTP or
/// HTTPS: it serves its checkpoint and tiles, and takes entries at `add`.
pub struct HttpLog {
    server: Server,
}

impl HttpLog {
    /// The log at `url`, as for [`HttpWitness::new`]; paths are added to it.
    pub fn new(url: &str) -> io::Result<Self> {
        Ok(Self {
            server: Server::new(url, mozilla())?,
        })
    }

    /// As [`new`](Self::new), with other roots.
    pub fn with_roots(url: &str, roots: RootCertStore) -> io::Result<Self> {
        Ok(Self {
            server: Server::new(url, roots)?,
        })
    }

    /// What it serves at `path`, which must answer 200.
    pub fn get(&self, path: &str) -> io::Result<Vec<u8>> {
        match self.server.send("GET", path, &[])? {
            (200, body) => Ok(body),
            (404, _) => Err(io::ErrorKind::NotFound.into()),
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }

    /// Adds an entry, and returns its index.
    pub fn add(&self, entry: &[u8]) -> io::Result<u64> {
        match self.server.send("POST", "add", entry)? {
            (200, body) => str::from_utf8(&body)
                .ok()
                .and_then(|b| b.trim_end().parse().ok())
                .ok_or_else(|| io::ErrorKind::InvalidData.into()),
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

fn mozilla() -> RootCertStore {
    RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    }
}

/// A server reached over HTTP or HTTPS.
struct Server {
    tls: Option<Arc<ClientConfig>>,
    host: String,
    port: u16,
    path: String,
}

impl Server {
    fn new(url: &str, roots: RootCertStore) -> io::Result<Self> {
        let bad = || io::Error::new(io::ErrorKind::InvalidInput, "not an http or https URL");
        let (tls, rest, port) = if let Some(rest) = url.strip_prefix("https://") {
            (true, rest, 443)
        } else if let Some(rest) = url.strip_prefix("http://") {
            (false, rest, 80)
        } else {
            return Err(bad());
        };
        let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        if authority.is_empty() || authority.contains(['@', '?', '#']) || path.contains(['?', '#'])
        {
            return Err(bad());
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, p)) if !p.contains(']') => (host, p.parse().map_err(|_| bad())?),
            _ => (authority, port),
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let tls = if tls {
            let provider = Arc::new(aws_lc_rs::default_provider());
            let config = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(io::Error::other)?
                .with_root_certificates(roots)
                .with_no_client_auth();
            Some(Arc::new(config))
        } else {
            None
        };
        Ok(Self {
            tls,
            host: host.into(),
            port,
            path: path.trim_end_matches('/').into(),
        })
    }

    /// Sends a request for `path` under the server's, and returns the status
    /// and body of the answer.
    fn send(&self, method: &str, path: &str, body: &[u8]) -> io::Result<(u16, Vec<u8>)> {
        let mut tried = io::Error::from(io::ErrorKind::NotFound);
        let mut reached = None;
        for address in (self.host.as_str(), self.port).to_socket_addrs()? {
            match Tcp::connect_timeout(&address, EXCHANGE) {
                Ok(tcp) => {
                    reached = Some(tcp);
                    break;
                }
                Err(e) => tried = e,
            }
        }
        let tcp = Timed::within(reached.ok_or(tried)?, EXCHANGE)?;
        let host = if self.host.contains(':') {
            alloc::format!("[{}]:{}", self.host, self.port)
        } else {
            alloc::format!("{}:{}", self.host, self.port)
        };
        let head = alloc::format!(
            "{method} {}/{path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\n\
             Content-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n",
            self.path,
            body.len()
        );
        let request = [head.as_bytes(), body].concat();
        match &self.tls {
            Some(config) => {
                let name = ServerName::try_from(self.host.clone()).map_err(io::Error::other)?;
                let tls = ClientConnection::new(Arc::clone(config), name);
                let mut stream = StreamOwned::new(tls.map_err(io::Error::other)?, tcp);
                exchange_as_client(&mut stream, &request)
            }
            None => {
                let mut tcp = tcp;
                exchange_as_client(&mut tcp, &request)
            }
        }
    }
}

fn exchange_as_client<T: Read + Write>(s: &mut T, request: &[u8]) -> io::Result<(u16, Vec<u8>)> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    s.write_all(request)?;
    s.flush()?;
    // An interim answer, such as 100 Continue, comes before the real one.
    let mut early = Vec::new();
    let (status, head) = loop {
        let head = read_head(s, early)?.ok_or_else(invalid)?;
        let first = head.lines.first().ok_or_else(invalid)?;
        let mut words = first.split(' ');
        let version = words.next().ok_or_else(invalid)?;
        let status: u16 = words
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(invalid)?;
        if !version.starts_with("HTTP/1.") {
            return Err(invalid());
        }
        if !(100..200).contains(&status) {
            break (status, head);
        }
        early = head.rest;
    };
    let chunked =
        header(&head.lines, "transfer-encoding").is_some_and(|t| t.eq_ignore_ascii_case("chunked"));
    let length = header(&head.lines, "content-length");
    let mut body = head.rest;
    let limit = u64::try_from(MAX_ANSWER).map_err(io::Error::other)?;
    if chunked {
        let mut raw = body;
        loop {
            if let Some(decoded) = dechunk(&raw)? {
                return Ok((status, decoded));
            }
            if raw.len() > MAX_ANSWER {
                return Err(invalid());
            }
            let mut chunk = [0; 4096];
            let n = s.read(&mut chunk)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            raw.extend(chunk.get(..n).unwrap_or_default());
        }
    }
    if let Some(length) = length {
        let length: usize = length.parse().map_err(|_| invalid())?;
        if length > MAX_ANSWER {
            return Err(invalid());
        }
        let more = u64::try_from(length.saturating_sub(body.len())).map_err(io::Error::other)?;
        s.take(more).read_to_end(&mut body)?;
        body.truncate(length);
        return if body.len() == length {
            Ok((status, body))
        } else {
            Err(io::ErrorKind::UnexpectedEof.into())
        };
    }
    // Neither: the body ends where the connection does.
    match s.take(limit).read_to_end(&mut body) {
        Ok(_) => Ok((status, body)),
        // A TLS server that closes without saying so.
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok((status, body)),
        Err(e) => Err(e),
    }
}

/// The body that chunks make up, or `None` if more has to come.
fn dechunk(mut raw: &[u8]) -> io::Result<Option<Vec<u8>>> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    let mut body = Vec::new();
    loop {
        let Some(end) = find(raw, b"\r\n") else {
            return Ok(None);
        };
        let line = str::from_utf8(raw.get(..end).ok_or_else(invalid)?).map_err(|_| invalid())?;
        let size = line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size, 16).map_err(|_| invalid())?;
        let rest = raw.get(end.saturating_add(2)..).ok_or_else(invalid)?;
        if size == 0 {
            // No trailers are expected; the last line ends the body.
            return Ok(find(rest, b"\r\n").map(|_| body));
        }
        let Some(data) = rest.get(..size) else {
            return Ok(None);
        };
        if body.len().saturating_add(size) > MAX_ANSWER {
            return Err(invalid());
        }
        body.extend(data);
        let Some(after) = rest.get(size..) else {
            return Ok(None);
        };
        match after.get(..2) {
            Some(b"\r\n") => raw = after.get(2..).unwrap_or_default(),
            Some(_) => return Err(invalid()),
            None => return Ok(None),
        }
    }
}

#[cfg(test)]
mod tests;
