//! Handshakes with the node's own TLS (AWS-LC), over TCP.

#![expect(
    clippy::disallowed_types,
    clippy::disallowed_methods,
    reason = "the tests carry the bytes over TCP to a node in this process"
)]

use alloc::collections::BTreeSet;
use core::net::SocketAddr;
use std::io::{Read as _, Write as _};
use std::net::TcpStream;

use kontor_host_std::{TlsServer, TransportKey};

use super::{LinkError, PeerIdentity, Session, provider};

const NODE: [u8; 32] = [7; 32];
const CLIENT: [u8; 32] = [9; 32];

/// A node that answers every message with it reversed, for `clients`.
fn node(clients: Option<BTreeSet<PeerIdentity>>) -> SocketAddr {
    let server = TlsServer::listen(
        "127.0.0.1:0",
        &TransportKey::from_seed(&NODE).unwrap(),
        clients,
    )
    .unwrap();
    let at = server.address();
    std::thread::spawn(move || {
        while let Some(r) = server.next() {
            let mut answer = r.message.clone();
            answer.reverse();
            r.answer(answer);
        }
    });
    at
}

/// Carries bytes both ways until a message comes back, or the link fails.
fn exchange(s: &mut Session, tcp: &mut TcpStream) -> Result<Vec<u8>, LinkError> {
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
        let mut s = Session::with(&CLIENT, node_id, only).unwrap();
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
fn identities_match_the_nodes() {
    assert_eq!(
        Session::identity(&CLIENT),
        TransportKey::from_seed(&CLIENT).unwrap().identity()
    );
}
