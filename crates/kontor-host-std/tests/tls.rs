//! Links between machines: both ends must know each other.

#![expect(
    clippy::unwrap_used,
    reason = "test-only crate: a panic is a test failure (D-76)"
)]

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use core::future::Future;

use kontor_caps::{Dialer, IoError, PeerIdentity, PeerLink};
use kontor_exec::{Executor, Fifo};
use kontor_host_std::{TlsDialer, TlsServer, TransportKey};

fn key(n: u8) -> TransportKey {
    TransportKey::from_seed(&[n; 32]).unwrap()
}

fn run<T: 'static>(f: impl Future<Output = T> + 'static) -> T {
    Executor::new(Fifo).run(f).unwrap().unwrap()
}

/// A node with key 1 that answers client 2 with its own messages, backwards.
fn server() -> TlsServer {
    TlsServer::listen(
        "127.0.0.1:0",
        &key(1),
        Some(BTreeSet::from([key(2).identity()])),
    )
    .unwrap()
}

#[expect(clippy::disallowed_methods, reason = "a test's other machine")]
fn serve(server: TlsServer) {
    std::thread::spawn(move || {
        while let Some(r) = server.next() {
            assert_eq!(r.peer, Some(key(2).identity()));
            let answer = r.message.iter().rev().copied().collect();
            r.answer(answer);
        }
    });
}

async fn ask(dialer: TlsDialer, node: PeerIdentity, sent: Vec<u8>) -> Result<Vec<u8>, IoError> {
    let mut link = dialer.dial(node).await?;
    link.send(&sent).await?;
    link.recv().await
}

#[test]
fn messages_cross_whole_and_only_between_known_peers() {
    let server = server();
    let address = server.address();
    serve(server);
    let node = key(1).identity();
    let at = |id| BTreeMap::from([(id, address)]);

    // Longer than a TLS record and than a socket buffer.
    let long: Vec<u8> = (0..3_000_000u32).map(|i| i.to_le_bytes()[0]).collect();
    for sent in [vec![], vec![1, 2, 3], long] {
        let want: Vec<u8> = sent.iter().rev().copied().collect();
        assert!(run(ask(TlsDialer::new(key(2), at(node)), node, sent)) == Ok(want));
    }

    // A client the node does not know.
    let stranger = TlsDialer::new(key(3), at(node));
    assert_eq!(run(ask(stranger, node, vec![1])), Err(IoError::Device));
    // A node that is not the one dialled.
    let other = key(4).identity();
    let misled = TlsDialer::new(key(2), at(other));
    assert_eq!(run(ask(misled, other, vec![1])), Err(IoError::Device));
    // A node this dialer has no authority to reach.
    let dialer = TlsDialer::new(key(2), at(node));
    assert_eq!(run(ask(dialer, other, vec![1])), Err(IoError::Device));
}
