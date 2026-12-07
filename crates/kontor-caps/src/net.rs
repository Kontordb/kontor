//! Links to other machines (spec doc 11 §2.4).

use alloc::vec::Vec;

use crate::IoError;

/// The versions of Kontor's protocol this build speaks on a link, newest
/// first, as TLS application protocols (ALPN). A client offers them all; a
/// node takes the first of its own that the client offers, and the two
/// speak that version or nothing (spec doc 17 W15). Every later build must
/// keep speaking `kontor/1` with builds that offer only it, or say in its
/// release notes that it no longer does.
pub const PROTOCOLS: [&[u8]; 1] = [b"kontor/1"];

/// Whether a link's agreed protocol is one this build speaks.
pub fn speaks(agreed: Option<&[u8]>) -> bool {
    agreed.is_some_and(|a| PROTOCOLS.contains(&a))
}

/// Who a peer is: the public key it proved to hold when connecting.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct PeerIdentity([u8; 32]);

impl PeerIdentity {
    /// The peer holding the private key to this Ed25519 public key.
    pub const fn from_bytes(key: [u8; 32]) -> Self {
        Self(key)
    }

    /// The public key.
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

/// A connection to one authenticated peer. It delivers whole messages in
/// order until it breaks; after an error it is of no further use.
pub trait PeerLink {
    /// The peer at the other end.
    fn peer(&self) -> PeerIdentity;

    /// Sends a message.
    async fn send(&mut self, message: &[u8]) -> Result<(), IoError>;

    /// Waits for the next message.
    async fn recv(&mut self) -> Result<Vec<u8>, IoError>;
}

/// The authority to connect to peers.
pub trait Dialer {
    /// The connections it makes.
    type Link: PeerLink;

    /// Connects to `peer`, and to no one else.
    async fn dial(&self, peer: PeerIdentity) -> Result<Self::Link, IoError>;
}
