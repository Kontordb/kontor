//! Kontor's link, TLS 1.3 as `kontor-host-std` speaks it (D-197), in pure
//! Rust: for the browser, where AWS-LC does not build, inside a WebSocket
//! (spec doc 17 P-57).
//!
//! The same handshake: X25519MLKEM768 and nothing else, Ed25519 raw public
//! keys at both ends (RFC 7250), the client accepting only the node it
//! dials, no certificates, no resumption. The cipher suites are
//! ChaCha20-Poly1305 and AES-128-GCM, with SHA-256. The primitives are those
//! the engine already uses: libcrux's ML-KEM, the dalek curves, RustCrypto's
//! AEADs and hashes.
//!
//! [`Session`] holds no socket: whoever carries the bytes gives it what
//! arrived ([`Session::receive`]) and sends what it has to send
//! ([`Session::outgoing`]). Messages are framed as on the node's links: a
//! 4-byte length and that many bytes.

extern crate alloc;

mod provider;

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use std::io::{Read as _, Write as _};

use kontor_caps::PeerIdentity;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::sign::CertifiedKey;
use rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, Error, SignatureScheme,
};

pub use provider::provider;

/// The longest message accepted, as on the node's links.
const MAX_MESSAGE: usize = 256 << 20;

/// Why the link failed.
#[derive(Debug)]
pub struct LinkError(String);

impl core::fmt::Display for LinkError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

impl core::error::Error for LinkError {}

impl From<Error> for LinkError {
    fn from(e: Error) -> Self {
        Self(e.to_string())
    }
}

impl From<std::io::Error> for LinkError {
    fn from(e: std::io::Error) -> Self {
        Self(e.to_string())
    }
}

/// Accepts only the node that was dialed, by its Ed25519 key.
#[derive(Debug)]
struct Node(PeerIdentity);

impl ServerCertVerifier for Node {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        provider::identity(end_entity)
            .filter(|id| *id == self.0)
            .map(|_| ServerCertVerified::assertion())
            .ok_or(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.2 is not supported".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // rustls has already refused any scheme but those below; `verify`
        // reads the signature as Ed25519 whatever the scheme says.
        let key = provider::identity(cert).ok_or(Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure,
        ))?;
        provider::verify(&key, message, dss.signature())
            .map(|()| HandshakeSignatureValid::assertion())
            .map_err(|()| Error::InvalidCertificate(CertificateError::BadSignature))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// A link to a node, whose bytes someone else carries.
pub struct Session {
    tls: ClientConnection,
    /// Plaintext received and not yet framed into messages.
    pending: Vec<u8>,
    messages: VecDeque<Vec<u8>>,
}

impl Session {
    /// Starts the handshake with the node whose key is `node`, as the
    /// holder of the Ed25519 key whose seed is `seed`.
    ///
    /// # Errors
    ///
    /// If the key is not usable, or rustls refuses the configuration.
    pub fn new(seed: &[u8; 32], node: PeerIdentity) -> Result<Self, LinkError> {
        Self::with(seed, node, provider(), &kontor_caps::PROTOCOLS)
    }

    /// As [`Session::new`], with these primitives, offering these versions
    /// of the protocol.
    fn with(
        seed: &[u8; 32],
        node: PeerIdentity,
        provider: rustls::crypto::CryptoProvider,
        protocols: &[&[u8]],
    ) -> Result<Self, LinkError> {
        let key = provider::signing_key(seed);
        let me = Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(provider::spki(&key))],
            key,
        ));
        let config =
            ClientConfig::builder_with_details(Arc::new(provider), Arc::new(provider::NoClock))
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(Node(node)))
                .with_client_cert_resolver(Arc::new(
                    rustls::client::AlwaysResolvesClientRawPublicKeys::new(me),
                ));
        let mut config = config;
        config.resumption = rustls::client::Resumption::disabled();
        config.enable_sni = false;
        config.alpn_protocols = protocols.iter().map(|p| p.to_vec()).collect();
        let name = ServerName::try_from("kontor.invalid")
            .map_err(|e| LinkError(e.to_string()))?
            .to_owned();
        let mut tls = ClientConnection::new(Arc::new(config), name)?;
        // A message is sent whole: whoever carries the bytes takes them all
        // from `outgoing`, so rustls need not hold any back.
        tls.set_buffer_limit(None);
        Ok(Self {
            tls,
            pending: Vec::new(),
            messages: VecDeque::new(),
        })
    }

    /// The identity the key with this seed gives.
    pub fn identity(seed: &[u8; 32]) -> PeerIdentity {
        provider::public(seed)
    }

    /// Whether the handshake is still going on.
    pub fn is_handshaking(&self) -> bool {
        self.tls.is_handshaking()
    }

    /// Takes bytes that arrived from the node.
    ///
    /// # Errors
    ///
    /// If they break the protocol, or the node is not the one dialed.
    pub fn receive(&mut self, mut bytes: &[u8]) -> Result<(), LinkError> {
        while !bytes.is_empty() {
            self.tls.read_tls(&mut bytes)?;
            self.tls.process_new_packets()?;
            if !self.tls.is_handshaking() && !kontor_caps::speaks(self.tls.alpn_protocol()) {
                return Err(LinkError(
                    "the node speaks no version of Kontor's protocol that this build does".into(),
                ));
            }
            // Take the plaintext as it comes, so rustls's buffer for it
            // never fills.
            match self.tls.reader().read_to_end(&mut self.pending) {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
        }
        self.frame()
    }

    /// Splits whole messages off what arrived.
    fn frame(&mut self) -> Result<(), LinkError> {
        loop {
            let Some((len, rest)) = self.pending.split_first_chunk::<4>() else {
                return Ok(());
            };
            let len =
                usize::try_from(u32::from_be_bytes(*len)).map_err(|e| LinkError(e.to_string()))?;
            if len > MAX_MESSAGE {
                return Err(LinkError("the node sent a message too long".into()));
            }
            let Some(message) = rest.get(..len) else {
                return Ok(());
            };
            self.messages.push_back(message.to_vec());
            let used = len.checked_add(4).ok_or(LinkError("overflow".into()))?;
            self.pending.drain(..used);
        }
    }

    /// The next whole message from the node, if one arrived.
    pub fn message(&mut self) -> Option<Vec<u8>> {
        self.messages.pop_front()
    }

    /// Queues a message for the node; [`Session::outgoing`] then has it.
    ///
    /// # Errors
    ///
    /// If it is too long.
    pub fn send(&mut self, message: &[u8]) -> Result<(), LinkError> {
        let len = u32::try_from(message.len())
            .ok()
            .filter(|n| usize::try_from(*n).is_ok_and(|n| n <= MAX_MESSAGE))
            .ok_or(LinkError("the message is too long".into()))?;
        let mut w = self.tls.writer();
        w.write_all(&len.to_be_bytes())?;
        w.write_all(message)?;
        Ok(())
    }

    /// The bytes to send to the node now.
    ///
    /// # Errors
    ///
    /// Never, in practice: writing into memory does not fail.
    pub fn outgoing(&mut self) -> Result<Vec<u8>, LinkError> {
        let mut out = Vec::new();
        while self.tls.wants_write() {
            self.tls.write_tls(&mut out)?;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests;
