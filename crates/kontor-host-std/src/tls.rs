//! Links over TLS 1.3 (D-197).
//!
//! The key exchange is X25519MLKEM768 and nothing else. Each end proves it
//! holds an Ed25519 key (raw public keys, RFC 7250). A client accepts only the
//! node it dials. A node accepts only the clients it was given, or everyone if
//! it checks passes instead (D-229). There are no certificates and no session
//! resumption.
//!
//! Messages are a 4-byte length and that many bytes.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use core::net::{IpAddr, SocketAddr};
use core::time::Duration;
use std::io::{self, Read, Write};
use std::net::ToSocketAddrs;
use std::sync::Mutex;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};

use kontor_caps::{Dialer, IoError, MonoDuration, MonoInstant, MonotonicClock as _};
use kontor_caps::{PeerIdentity, PeerLink};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs, verify_tls13_signature_with_raw_key};
use rustls::pki_types::{
    CertificateDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::CertifiedKey;
use rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, DistinguishedName,
    Error, ServerConfig, ServerConnection, SignatureScheme, StreamOwned,
};

use crate::SystemMonotonicClock;

/// The longest message accepted.
const MAX_MESSAGE: u32 = 256 << 20;

/// How long connecting and the handshake may take.
const CONNECT: Duration = Duration::from_secs(3);

/// How long one read or write may take once connected. Clients reconnect
/// when they need to.
const IDLE: Duration = Duration::from_secs(600);

/// Connections a node keeps at once, including those still connecting.
const MAX_LINKS: usize = 1024;

/// How many of them may come from one address, so that one machine cannot
/// take them all.
const MAX_LINKS_FROM: usize = 64;

/// What precedes an Ed25519 key in PKCS #8 and in SubjectPublicKeyInfo
/// (RFC 8410).
const PKCS8: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
const SPKI: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

#[expect(
    clippy::disallowed_types,
    reason = "this module implements the PeerLink capability (D-66)"
)]
pub(crate) type Tcp = std::net::TcpStream;

#[expect(
    clippy::disallowed_types,
    reason = "this module implements the PeerLink capability (D-66)"
)]
pub(crate) type TcpListener = std::net::TcpListener;

/// The key this machine identifies itself with to its peers.
pub struct TransportKey {
    key: Arc<CertifiedKey>,
    identity: PeerIdentity,
}

impl TransportKey {
    /// The key derived from `seed`, which must be secret and random.
    pub fn from_seed(seed: &[u8; 32]) -> io::Result<Self> {
        let mut der = zeroize::Zeroizing::new([0u8; 48]);
        for (to, from) in der.iter_mut().zip(PKCS8.iter().chain(seed)) {
            *to = *from;
        }
        let key = aws_lc_rs::sign::any_eddsa_type(&PrivatePkcs8KeyDer::from(&der[..]))
            .map_err(io::Error::other)?;
        let spki = key.public_key().ok_or(io::ErrorKind::InvalidData)?;
        let identity = identity(&spki).ok_or(io::ErrorKind::InvalidData)?;
        let cert = CertificateDer::from(spki.to_vec());
        Ok(Self {
            key: Arc::new(CertifiedKey::new(vec![cert], key)),
            identity,
        })
    }

    /// How peers know this machine.
    pub const fn identity(&self) -> PeerIdentity {
        self.identity
    }
}

/// The identity in a raw public key, if it is one that only the holder of
/// its private key can sign for.
fn identity(spki: &[u8]) -> Option<PeerIdentity> {
    let key = spki.strip_prefix(&SPKI)?;
    let id = PeerIdentity::from_bytes(key.try_into().ok()?);
    usable(&id).then_some(id)
}

/// Whether `id` is an Ed25519 key that only the holder of its private key
/// can sign for. The 8 keys of small order are not: a signature that verifies
/// for every message can be made without one (D-243), and AWS-LC, which
/// checks handshake signatures, accepts it.
pub fn usable(id: &PeerIdentity) -> bool {
    ed25519_dalek::VerifyingKey::from_bytes(&id.to_bytes()).is_ok_and(|k| !k.is_weak())
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
        ..aws_lc_rs::default_provider()
    })
}

/// Accepts peers on a list, whichever end they are at, or any peer.
#[derive(Debug)]
struct Known {
    peers: Option<BTreeSet<PeerIdentity>>,
    provider: Arc<CryptoProvider>,
}

impl Known {
    fn check(&self, cert: &CertificateDer<'_>) -> Result<(), Error> {
        identity(cert)
            .filter(|i| self.peers.as_ref().is_none_or(|p| p.contains(i)))
            .map(|_| ())
            .ok_or(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
    }

    fn signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
}

/// Only TLS 1.3 is enabled, so this is never asked.
fn tls12() -> Result<HandshakeSignatureValid, Error> {
    Err(Error::General("TLS 1.2 is not supported".into()))
}

impl ServerCertVerifier for Known {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.check(end_entity)
            .map(|()| ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        tls12()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

impl ClientCertVerifier for Known {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.check(end_entity)
            .map(|()| ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        tls12()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// A socket whose reads and writes end by a deadline while connecting, so a
/// peer cannot hold a connection open by sending a byte at a time.
pub(crate) struct Timed {
    tcp: Tcp,
    clock: SystemMonotonicClock,
    until: Option<MonoInstant>,
}

/// What a link is carried on: a socket, or a WebSocket on one.
pub(crate) trait Wire: Read + Write {
    /// Ends the deadline for connecting: the handshake is done.
    fn connected(&mut self) -> io::Result<()>;
}

impl Wire for Timed {
    fn connected(&mut self) -> io::Result<()> {
        Self::connected(self)
    }
}

impl Timed {
    pub(crate) fn new(tcp: Tcp) -> io::Result<Self> {
        Self::within(tcp, CONNECT)
    }

    /// A socket whose reads and writes end `wait` from now.
    pub(crate) fn within(tcp: Tcp, wait: Duration) -> io::Result<Self> {
        tcp.set_nodelay(true)?;
        let clock = SystemMonotonicClock::new();
        let wait = u64::try_from(wait.as_nanos()).map_err(io::Error::other)?;
        let until = clock.now().checked_add(MonoDuration::from_nanos(wait)).ok();
        Ok(Self { tcp, clock, until })
    }

    /// Ends the deadline: the handshake is done.
    fn connected(&mut self) -> io::Result<()> {
        self.until = None;
        self.tcp.set_read_timeout(Some(IDLE))?;
        self.tcp.set_write_timeout(Some(IDLE))
    }

    fn arm(&self) -> io::Result<()> {
        let Some(until) = self.until else {
            return Ok(());
        };
        let left = until.saturating_since(self.clock.now()).to_nanos();
        if left == 0 {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let left = Some(Duration::from_nanos(left));
        self.tcp.set_read_timeout(left)?;
        self.tcp.set_write_timeout(left)
    }
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.arm()?;
        self.tcp.read(buf)
    }
}

impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.arm()?;
        self.tcp.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

fn write_message(w: &mut impl Write, message: &[u8]) -> io::Result<()> {
    let len = u32::try_from(message.len()).map_err(io::Error::other)?;
    if len > MAX_MESSAGE {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    w.write_all(&len.to_be_bytes())?;
    w.write_all(message)?;
    w.flush()
}

fn read_message(r: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut len = [0; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len);
    if len > MAX_MESSAGE {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // Memory is taken as the bytes arrive, not as the length promises.
    let mut message = Vec::new();
    r.take(u64::from(len)).read_to_end(&mut message)?;
    if u32::try_from(message.len()).ok() != Some(len) {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(message)
}

/// Connects to the nodes it was given addresses for.
pub struct TlsDialer {
    key: TransportKey,
    addresses: BTreeMap<PeerIdentity, SocketAddr>,
}

impl TlsDialer {
    /// The authority to connect to `addresses`, as the holder of `key`.
    pub const fn new(key: TransportKey, addresses: BTreeMap<PeerIdentity, SocketAddr>) -> Self {
        Self { key, addresses }
    }

    fn connect(&self, peer: PeerIdentity) -> io::Result<TlsLink> {
        let address = self.addresses.get(&peer).ok_or(io::ErrorKind::NotFound)?;
        let provider = provider();
        let known = Known {
            peers: Some(BTreeSet::from([peer])),
            provider: Arc::clone(&provider),
        };
        let resolver =
            rustls::client::AlwaysResolvesClientRawPublicKeys::new(Arc::clone(&self.key.key));
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(io::Error::other)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(known))
            .with_client_cert_resolver(Arc::new(resolver));
        config.enable_sni = false;
        config.resumption = rustls::client::Resumption::disabled();
        config.alpn_protocols = kontor_caps::PROTOCOLS.map(<[u8]>::to_vec).to_vec();
        let name = ServerName::try_from("kontor").map_err(io::Error::other)?;
        let mut tls = ClientConnection::new(Arc::new(config), name).map_err(io::Error::other)?;
        let mut tcp = Timed::new(reach(address)?)?;
        while tls.is_handshaking() {
            tls.complete_io(&mut tcp)?;
        }
        if !kontor_caps::speaks(tls.alpn_protocol()) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the peer speaks no version of Kontor's protocol that this build does",
            ));
        }
        tcp.connected()?;
        Ok(TlsLink {
            peer,
            stream: StreamOwned::new(tls, tcp),
        })
    }
}

/// Connects, waiting a little for a node that is restarting.
fn reach(address: &SocketAddr) -> io::Result<Tcp> {
    let clock = SystemMonotonicClock::new();
    loop {
        match Tcp::connect_timeout(address, CONNECT) {
            Err(e)
                if e.kind() == io::ErrorKind::ConnectionRefused
                    && u128::from(clock.now().to_nanos()) < CONNECT.as_nanos() =>
            {
                std::thread::sleep(Duration::from_millis(50));
            }
            r => return r,
        }
    }
}

impl Dialer for TlsDialer {
    type Link = TlsLink;

    async fn dial(&self, peer: PeerIdentity) -> Result<TlsLink, IoError> {
        self.connect(peer).map_err(|_| IoError::Device)
    }
}

/// A connection to a node.
pub struct TlsLink {
    peer: PeerIdentity,
    stream: StreamOwned<ClientConnection, Timed>,
}

impl PeerLink for TlsLink {
    fn peer(&self) -> PeerIdentity {
        self.peer
    }

    async fn send(&mut self, message: &[u8]) -> Result<(), IoError> {
        write_message(&mut self.stream, message).map_err(|_| IoError::Device)
    }

    async fn recv(&mut self) -> Result<Vec<u8>, IoError> {
        read_message(&mut self.stream).map_err(|_| IoError::Device)
    }
}

/// A request from a client.
pub struct Request {
    /// Who sent it, or `None` if it came over HTTP.
    pub peer: Option<PeerIdentity>,
    /// What it says: over HTTP, the body.
    pub message: Vec<u8>,
    /// Over HTTP, `GET` or `POST`, and the path without its first `/`.
    pub http: Option<(&'static str, String)>,
    pub(crate) answer: SyncSender<Vec<u8>>,
}

impl Request {
    /// Answers the request. The client may be gone by now.
    pub fn answer(self, answer: Vec<u8>) {
        let _ = self.answer.send(answer);
    }

    /// Answers a request that came over HTTP.
    pub fn answer_http(self, status: u16, body: &[u8]) {
        self.answer([&status.to_be_bytes()[..], body].concat());
    }
}

/// Accepts connections from the clients it was given, and hands over their
/// requests one at a time. Each connection has a thread that does its
/// encryption, so a slow client holds up no one else.
pub struct TlsServer {
    requests: Receiver<Request>,
    to_node: SyncSender<Request>,
    address: SocketAddr,
    config: Arc<ServerConfig>,
    links: Arc<Mutex<Links>>,
}

impl TlsServer {
    /// Listens on `address`, as the holder of `key`, for `clients`, or for
    /// anyone.
    #[expect(
        clippy::disallowed_methods,
        reason = "this module implements the PeerLink capability (D-66)"
    )]
    pub fn listen(
        address: impl ToSocketAddrs,
        key: &TransportKey,
        clients: Option<BTreeSet<PeerIdentity>>,
    ) -> io::Result<Self> {
        let provider = provider();
        let known = Known {
            peers: clients,
            provider: Arc::clone(&provider),
        };
        let resolver = rustls::server::AlwaysResolvesServerRawPublicKeys::new(Arc::clone(&key.key));
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(io::Error::other)?
            .with_client_cert_verifier(Arc::new(known))
            .with_cert_resolver(Arc::new(resolver));
        config.send_tls13_tickets = 0;
        config.alpn_protocols = kontor_caps::PROTOCOLS.map(<[u8]>::to_vec).to_vec();
        let config = Arc::new(config);

        let listener = TcpListener::bind(address)?;
        let address = listener.local_addr()?;
        let (to_node, requests) = sync_channel(0);
        let links = Arc::new(Mutex::new(Links::default()));
        let mine = (to_node.clone(), Arc::clone(&config), Arc::clone(&links));
        std::thread::Builder::new().spawn(move || {
            for tcp in listener.incoming() {
                let Ok(tcp) = tcp else {
                    // Out of file descriptors, most likely: let some close.
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                };
                let from = tcp.peer_addr().map(|a| a.ip());
                let slot = from.ok().and_then(|from| Slot::take(&links, from));
                let (config, to_node) = (Arc::clone(&config), to_node.clone());
                if let Some(slot) = slot {
                    // No thread, no connection: it is closed.
                    let _ = std::thread::Builder::new().spawn(move || {
                        let _ = Timed::new(tcp).and_then(|t| attend(t, config, &to_node));
                        drop(slot);
                    });
                }
            }
        })?;
        Ok(Self {
            requests,
            to_node: mine.0,
            address,
            config: mine.1,
            links: mine.2,
        })
    }

    /// Also takes links carried in WebSockets on `address`, for browsers
    /// (P-57): the same TLS, the same clients. Connections count toward the
    /// same limits. Returns where it listens.
    pub fn serve_websocket(&self, address: impl ToSocketAddrs) -> io::Result<SocketAddr> {
        crate::websocket::listen(
            address,
            Arc::clone(&self.config),
            Arc::clone(&self.links),
            self.to_node.clone(),
        )
    }

    /// The address it listens on.
    pub const fn address(&self) -> SocketAddr {
        self.address
    }

    /// Also takes requests over HTTP, as `POST` to `path`, on `address`.
    /// Returns where it listens for them.
    pub fn serve_http(&self, address: impl ToSocketAddrs, path: &str) -> io::Result<SocketAddr> {
        let route = crate::http::Route {
            post: path.into(),
            get: false,
        };
        crate::http::listen(address, route, self.to_node.clone())
    }

    /// Also takes requests over HTTP on `address`, as a tiled log does:
    /// `GET` of any path, and `POST` to `post`. Returns where it listens.
    pub fn serve_log(&self, address: impl ToSocketAddrs, post: &str) -> io::Result<SocketAddr> {
        let route = crate::http::Route {
            post: post.into(),
            get: true,
        };
        crate::http::listen(address, route, self.to_node.clone())
    }

    /// Waits for the next request. `None` means it no longer listens.
    pub fn next(&self) -> Option<Request> {
        self.requests.recv().ok()
    }

    /// Waits for the next request, but no longer than `quiet`: then
    /// `Some(None)`. `None` means it no longer listens.
    pub fn next_within(&self, quiet: Duration) -> Option<Option<Request>> {
        match self.requests.recv_timeout(quiet) {
            Ok(r) => Some(Some(r)),
            Err(RecvTimeoutError::Timeout) => Some(None),
            Err(RecvTimeoutError::Disconnected) => None,
        }
    }
}

/// The connections open, in all and from each address.
#[derive(Default)]
pub(crate) struct Links {
    all: usize,
    from: BTreeMap<IpAddr, usize>,
}

/// One of the connections a node may have.
pub(crate) struct Slot {
    links: Arc<Mutex<Links>>,
    from: IpAddr,
}

impl Slot {
    /// A slot for a connection from `from`, unless there are too many.
    pub(crate) fn take(links: &Arc<Mutex<Links>>, from: IpAddr) -> Option<Self> {
        let mut l = links.lock().ok()?;
        let mine = l.from.get(&from).copied().unwrap_or(0);
        if l.all >= MAX_LINKS || mine >= MAX_LINKS_FROM {
            return None;
        }
        l.all = l.all.checked_add(1)?;
        l.from.insert(from, mine.checked_add(1)?);
        Some(Self {
            links: Arc::clone(links),
            from,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let Ok(mut l) = self.links.lock() else { return };
        l.all = l.all.saturating_sub(1);
        match l.from.get(&self.from).copied() {
            Some(n) if n > 1 => {
                l.from.insert(self.from, n.saturating_sub(1));
            }
            _ => {
                l.from.remove(&self.from);
            }
        }
    }
}

/// Serves one connection until it breaks.
pub(crate) fn attend(
    mut tcp: impl Wire,
    config: Arc<ServerConfig>,
    to_node: &SyncSender<Request>,
) -> io::Result<()> {
    let mut tls = ServerConnection::new(config).map_err(io::Error::other)?;
    while tls.is_handshaking() {
        tls.complete_io(&mut tcp)?;
    }
    // A client that offers no version this build speaks is refused in the
    // handshake; one that offers none at all, here.
    if !kontor_caps::speaks(tls.alpn_protocol()) {
        return Err(io::ErrorKind::Unsupported.into());
    }
    tcp.connected()?;
    let peer = tls
        .peer_certificates()
        .and_then(|c| identity(c.first()?))
        .ok_or(io::ErrorKind::PermissionDenied)?;
    let mut stream = StreamOwned::new(tls, tcp);
    loop {
        let message = read_message(&mut stream)?;
        let (answer, answered) = sync_channel(1);
        let request = Request {
            peer: Some(peer),
            message,
            http: None,
            answer,
        };
        to_node.send(request).map_err(io::Error::other)?;
        let answer = answered.recv().map_err(io::Error::other)?;
        write_message(&mut stream, &answer)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Dependency review (D-243): a peer could use a key of small order
    /// without holding any private key. Now such keys are no identity.
    #[test]
    fn keys_of_small_order_are_no_identity() {
        let mut point = [0u8; 32];
        point[0] = 1;
        let weak = [&SPKI[..], &point].concat();
        assert_eq!(identity(&weak), None);
        let key = TransportKey::from_seed(&[7; 32]).unwrap();
        let real = [&SPKI[..], &key.identity().to_bytes()].concat();
        assert_eq!(identity(&real), Some(key.identity()));
    }

    /// Red-team claim 4 (D-243): connections from one machine filled every
    /// slot. Now one address gets no more than its share.
    #[test]
    fn one_address_cannot_take_every_slot() {
        let links = Arc::new(Mutex::new(Links::default()));
        let a = IpAddr::from([10, 0, 0, 1]);
        let b = IpAddr::from([10, 0, 0, 2]);
        let mine: Vec<Slot> = (0..MAX_LINKS_FROM)
            .map_while(|_| Slot::take(&links, a))
            .collect();
        assert_eq!(mine.len(), MAX_LINKS_FROM);
        assert!(Slot::take(&links, a).is_none());
        let theirs = Slot::take(&links, b);
        assert!(theirs.is_some());
        drop(mine);
        assert!(Slot::take(&links, a).is_some());
    }
}
