//! Handshakes with the node's own TLS (AWS-LC), over TCP.

#![expect(
    clippy::disallowed_types,
    clippy::disallowed_methods,
    reason = "the tests carry the bytes over TCP to a node in this process"
)]

use alloc::collections::BTreeSet;
use core::net::SocketAddr;
use std::io::{Read, Write};
use std::net::TcpStream;

use kontor_host_std::{TlsServer, TransportKey};

use super::{LinkError, PeerIdentity, Session, provider};

const NODE: [u8; 32] = [7; 32];
const CLIENT: [u8; 32] = [9; 32];

/// A node that answers every message with it reversed, for `clients`.
fn node(clients: Option<BTreeSet<PeerIdentity>>) -> SocketAddr {
    node_with(clients).0
}

/// The same, with where it takes WebSockets too.
fn node_with(clients: Option<BTreeSet<PeerIdentity>>) -> (SocketAddr, SocketAddr) {
    let server = TlsServer::listen(
        "127.0.0.1:0",
        &TransportKey::from_seed(&NODE).unwrap(),
        clients,
    )
    .unwrap();
    let at = server.address();
    let ws = server.serve_websocket("127.0.0.1:0").unwrap();
    std::thread::spawn(move || {
        while let Some(r) = server.next() {
            let mut answer = r.message.clone();
            answer.reverse();
            r.answer(answer);
        }
    });
    (at, ws)
}

/// A browser's end of a WebSocket: binary frames, masked.
struct Browser {
    tcp: TcpStream,
    /// What is left of the frame being read.
    left: usize,
}

impl Browser {
    fn open(at: SocketAddr, request: &str) -> std::io::Result<Self> {
        let mut tcp = TcpStream::connect(at)?;
        tcp.set_read_timeout(Some(core::time::Duration::from_secs(5)))?;
        tcp.write_all(request.as_bytes())?;
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            tcp.read_exact(&mut b)?;
            head.extend_from_slice(&b);
        }
        let head = String::from_utf8(head).unwrap();
        if !head.starts_with("HTTP/1.1 101 ") {
            return Err(std::io::Error::other(head));
        }
        assert!(head.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"));
        Ok(Self { tcp, left: 0 })
    }
}

const UPGRADE: &str = "GET /kontor HTTP/1.1\r\nHost: node\r\nUpgrade: websocket\r\n\
    Connection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
    Origin: https://app.example\r\nSec-WebSocket-Version: 13\r\n\r\n";

impl Read for Browser {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.left == 0 {
            let mut head = [0u8; 2];
            self.tcp.read_exact(&mut head)?;
            assert_eq!(head[0], 0x82, "a binary frame, whole");
            self.left = match head[1] {
                126 => {
                    let mut n = [0u8; 2];
                    self.tcp.read_exact(&mut n)?;
                    usize::from(u16::from_be_bytes(n))
                }
                127 => {
                    let mut n = [0u8; 8];
                    self.tcp.read_exact(&mut n)?;
                    usize::try_from(u64::from_be_bytes(n)).unwrap()
                }
                n => usize::from(n),
            };
        }
        let most = self.left.min(buf.len());
        let n = self.tcp.read(buf.get_mut(..most).unwrap())?;
        self.left = self.left.checked_sub(n).unwrap();
        Ok(n)
    }
}

impl Write for Browser {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mask = [0x37, 0xfa, 0x21, 0x3d];
        let mut f = vec![0x82, 0x80 | 127];
        f.extend_from_slice(&u64::try_from(buf.len()).unwrap().to_be_bytes());
        f.extend_from_slice(&mask);
        f.extend(buf.iter().zip(mask.iter().cycle()).map(|(b, m)| b ^ m));
        self.tcp.write_all(&f)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn speaks_through_a_websocket() {
    let client = Session::identity(&CLIENT);
    let (_, ws) = node_with(Some(BTreeSet::from([client])));
    let node_id = TransportKey::from_seed(&NODE).unwrap().identity();
    let mut b = Browser::open(ws, UPGRADE).unwrap();
    let mut s = Session::new(&CLIENT, node_id).unwrap();
    s.send(b"hello").unwrap();
    assert_eq!(exchange(&mut s, &mut b).unwrap(), b"olleh");
    let big: Vec<u8> = (0..100_000u32).map(|i| i.to_le_bytes()[0]).collect();
    s.send(&big).unwrap();
    let mut back = exchange(&mut s, &mut b).unwrap();
    back.reverse();
    assert_eq!(back, big);

    // The node's clients are the same through a WebSocket.
    let mut b = Browser::open(ws, UPGRADE).unwrap();
    let mut s = Session::new(&[3; 32], node_id).unwrap();
    s.send(b"hello").unwrap();
    assert!(exchange(&mut s, &mut b).is_err());
}

#[test]
fn the_websocket_takes_only_websockets() {
    let (_, ws) = node_with(None);
    for request in [
        UPGRADE.replace("GET", "POST"),
        UPGRADE.replace("Upgrade: websocket\r\n", ""),
        UPGRADE.replace("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n", ""),
        UPGRADE.replace("Version: 13", "Version: 8"),
    ] {
        let e = Browser::open(ws, &request).err().unwrap().to_string();
        assert!(e.starts_with("HTTP/1.1 4"), "{e}");
    }
    // TLS straight to it is no request.
    let node_id = TransportKey::from_seed(&NODE).unwrap().identity();
    let (mut s, mut tcp) = connect(ws, &CLIENT, node_id);
    s.send(b"hello").unwrap();
    assert!(exchange(&mut s, &mut tcp).is_err());
}

/// As [`exchange`], straight through rustls: whatever the node sends, with
/// none of the session's checks.
fn unchecked(s: &mut Session, tcp: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; 1 << 16];
    let mut got = Vec::new();
    loop {
        while s.tls.wants_write() {
            s.tls.write_tls(tcp)?;
        }
        let n = tcp.read(&mut buf)?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        s.tls.read_tls(&mut buf.get(..n).unwrap_or_default())?;
        s.tls.process_new_packets().map_err(std::io::Error::other)?;
        match s.tls.reader().read_to_end(&mut got) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
        if !got.is_empty() {
            return Ok(got);
        }
    }
}

/// Carries bytes both ways until a message comes back, or the link fails.
fn exchange(s: &mut Session, tcp: &mut (impl Read + Write)) -> Result<Vec<u8>, LinkError> {
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let out = s.outgoing()?;
        tcp.write_all(&out)?;
        if let Some(m) = s.message() {
            return Ok(m);
        }
        let n = tcp.read(&mut buf)?;
        if n == 0 {
            return Err(LinkError("the node hung up".into()));
        }
        s.receive(buf.get(..n).unwrap_or_default())?;
    }
}

fn connect(at: SocketAddr, seed: &[u8; 32], node: PeerIdentity) -> (Session, TcpStream) {
    let tcp = TcpStream::connect(at).unwrap();
    tcp.set_read_timeout(Some(core::time::Duration::from_secs(5)))
        .unwrap();
    (Session::new(seed, node).unwrap(), tcp)
}

#[test]
fn speaks_with_the_node() {
    let client = Session::identity(&CLIENT);
    let at = node(Some(BTreeSet::from([client])));
    let node_id = TransportKey::from_seed(&NODE).unwrap().identity();
    let (mut s, mut tcp) = connect(at, &CLIENT, node_id);
    assert!(s.is_handshaking());
    s.send(b"hello").unwrap();
    assert_eq!(exchange(&mut s, &mut tcp).unwrap(), b"olleh");
    assert!(!s.is_handshaking());
    // A message larger than one TLS record, and one empty.
    let big: Vec<u8> = (0..100_000u32).map(|i| i.to_le_bytes()[0]).collect();
    s.send(&big).unwrap();
    let mut back = exchange(&mut s, &mut tcp).unwrap();
    back.reverse();
    assert_eq!(back, big);
    s.send(b"").unwrap();
    assert_eq!(exchange(&mut s, &mut tcp).unwrap(), b"");
}

#[test]
fn every_suite_works() {
    let all = provider().cipher_suites;
    assert_eq!(all.len(), 2);
    for suite in all {
        let at = node(None);
        let node_id = TransportKey::from_seed(&NODE).unwrap().identity();
        let tcp = TcpStream::connect(at).unwrap();
        let mut tcp = tcp;
        tcp.set_read_timeout(Some(core::time::Duration::from_secs(5)))
            .unwrap();
        let only = rustls::crypto::CryptoProvider {
            cipher_suites: vec![suite],
            ..provider()
        };
        let mut s = Session::with(&CLIENT, node_id, only, &kontor_caps::PROTOCOLS).unwrap();
        s.send(b"ab").unwrap();
        assert_eq!(exchange(&mut s, &mut tcp).unwrap(), b"ba");
        assert_eq!(s.tls.negotiated_cipher_suite(), Some(suite));
        assert_eq!(
            s.tls.negotiated_key_exchange_group().map(|g| g.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
    }
}

#[test]
fn refuses_another_node() {
    let at = node(None);
    let other = Session::identity(&[1; 32]);
    let (mut s, mut tcp) = connect(at, &CLIENT, other);
    s.send(b"hello").unwrap();
    let e = exchange(&mut s, &mut tcp).unwrap_err();
    assert!(e.to_string().contains("certificate"), "{e}");
}

#[test]
fn the_node_refuses_strangers() {
    let at = node(Some(BTreeSet::from([Session::identity(&[2; 32])])));
    let node_id = TransportKey::from_seed(&NODE).unwrap().identity();
    let (mut s, mut tcp) = connect(at, &CLIENT, node_id);
    s.send(b"hello").unwrap();
    assert!(exchange(&mut s, &mut tcp).is_err());
}

#[test]
fn the_node_and_the_client_agree_on_a_version() {
    let node_id = TransportKey::from_seed(&NODE).unwrap().identity();
    let at = node(None);
    let (mut s, mut tcp) = connect(at, &CLIENT, node_id);
    s.send(b"ab").unwrap();
    exchange(&mut s, &mut tcp).unwrap();
    assert_eq!(s.tls.alpn_protocol(), Some(&b"kontor/1"[..]));

    // A client that offers only versions the node does not speak, or none,
    // is refused by the node: these exchanges skip the client's own check.
    for offer in [&[&b"kontor/0"[..], b"h2"][..], &[]] {
        let tcp = TcpStream::connect(at).unwrap();
        let mut tcp = tcp;
        tcp.set_read_timeout(Some(core::time::Duration::from_secs(5)))
            .unwrap();
        let mut s = Session::with(&CLIENT, node_id, provider(), offer).unwrap();
        s.send(b"ab").unwrap();
        assert!(unchecked(&mut s, &mut tcp).is_err(), "{offer:?}");
    }

    // A later client that offers a newer version too gets this one.
    let tcp = TcpStream::connect(at).unwrap();
    let mut tcp = tcp;
    tcp.set_read_timeout(Some(core::time::Duration::from_secs(5)))
        .unwrap();
    let offer = [&b"kontor/2"[..], b"kontor/1"];
    let mut s = Session::with(&CLIENT, node_id, provider(), &offer).unwrap();
    s.send(b"ab").unwrap();
    assert_eq!(exchange(&mut s, &mut tcp).unwrap(), b"ba");
    assert_eq!(s.tls.alpn_protocol(), Some(&b"kontor/1"[..]));
}

#[test]
fn identities_match_the_nodes() {
    assert_eq!(
        Session::identity(&CLIENT),
        TransportKey::from_seed(&CLIENT).unwrap().identity()
    );
}
