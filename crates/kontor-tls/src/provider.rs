//! The cryptography rustls needs, from the crates the engine already uses.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::time::Duration;

use ::hmac::{Hmac as HmacOf, Mac as _};
use aes_gcm::Aes128Gcm;
use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{self as rc, AeadInOut, KeyInit};
use ed25519_dalek::{Signer as _, SigningKey as Ed25519Key, VerifyingKey};
use kontor_caps::PeerIdentity;
use libcrux_ml_kem::mlkem768;
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter, MessageEncrypter,
    Nonce, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload, Tls13AeadAlgorithm,
    UnsupportedOperationError, make_tls13_aad,
};
use rustls::crypto::hash::{self, HashAlgorithm};
use rustls::crypto::tls13::HkdfUsingHmac;
use rustls::crypto::{
    self, ActiveKeyExchange, CipherSuiteCommon, CryptoProvider, GetRandomFailed, KeyProvider,
    SecureRandom, SharedSecret, SupportedKxGroup, WebPkiSupportedAlgorithms, hmac,
};
use rustls::pki_types::alg_id::{self, AlgorithmIdentifier};
use rustls::pki_types::{
    CertificateDer, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm,
    SubjectPublicKeyInfoDer, UnixTime,
};
use rustls::sign::{Signer, SigningKey};
use rustls::time_provider::TimeProvider;
use rustls::{
    CipherSuite, ConnectionTrafficSecrets, ContentType, Error, NamedGroup, ProtocolVersion,
    SignatureAlgorithm, SignatureScheme, SupportedCipherSuite, Tls13CipherSuite,
};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

/// What precedes an Ed25519 key in SubjectPublicKeyInfo (RFC 8410).
const SPKI: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Sizes in X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem): the client sends
/// an ML-KEM-768 encapsulation key and then an X25519 key; the node, a
/// ciphertext and then its X25519 key.
const MLKEM_KEY: usize = 1184;
const MLKEM_CIPHERTEXT: usize = 1088;
const X25519: usize = 32;

/// AEAD tags are 16 bytes in both suites.
const TAG: usize = 16;

/// The provider: X25519MLKEM768 only; ChaCha20-Poly1305 and AES-128-GCM
/// with SHA-256; Ed25519 signatures.
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![CHACHA20, AES128],
        kx_groups: vec![&Hybrid],
        signature_verification_algorithms: ALGORITHMS,
        secure_random: &Random,
        key_provider: &NoKeys,
    }
}

static CHACHA20: SupportedCipherSuite = SupportedCipherSuite::Tls13(&Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        hash_provider: &Sha256Hash,
        confidentiality_limit: u64::MAX,
    },
    hkdf_provider: &HkdfUsingHmac(&HmacSha256),
    aead_alg: &Aead::<ChaCha20Poly1305>::NEW,
    quic: None,
});

static AES128: SupportedCipherSuite = SupportedCipherSuite::Tls13(&Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
        hash_provider: &Sha256Hash,
        confidentiality_limit: 1 << 24,
    },
    hkdf_provider: &HkdfUsingHmac(&HmacSha256),
    aead_alg: &Aead::<Aes128Gcm>::NEW,
    quic: None,
});

static ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[&Ed25519],
    mapping: &[(SignatureScheme::ED25519, &[&Ed25519])],
};

/// Randomness from the system: `crypto.getRandomValues` in a browser.
#[derive(Debug)]
struct Random;

impl SecureRandom for Random {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        getrandom::fill(buf).map_err(|_| GetRandomFailed)
    }
}

/// Keys are given as seeds, never loaded from DER.
#[derive(Debug)]
struct NoKeys;

impl KeyProvider for NoKeys {
    fn load_private_key(
        &self,
        _: PrivateKeyDer<'static>,
    ) -> Result<alloc::sync::Arc<dyn SigningKey>, Error> {
        Err(Error::General("keys are given as seeds".into()))
    }
}

/// No certificates are checked, so the time does not matter: rustls asks
/// for it anyway. Browsers have no `SystemTime`.
#[derive(Debug)]
pub(crate) struct NoClock;

impl TimeProvider for NoClock {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::ZERO))
    }
}

// SHA-256 and HMAC-SHA256.

#[derive(Debug)]
struct Sha256Hash;

impl hash::Hash for Sha256Hash {
    fn start(&self) -> Box<dyn hash::Context> {
        Box::new(Sha256Context(Sha256::new()))
    }

    fn hash(&self, data: &[u8]) -> hash::Output {
        hash::Output::new(&Sha256::digest(data))
    }

    fn output_len(&self) -> usize {
        32
    }

    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA256
    }
}

struct Sha256Context(Sha256);

impl hash::Context for Sha256Context {
    fn fork_finish(&self) -> hash::Output {
        hash::Output::new(&self.0.clone().finalize())
    }

    fn fork(&self) -> Box<dyn hash::Context> {
        Box::new(Self(self.0.clone()))
    }

    fn finish(self: Box<Self>) -> hash::Output {
        hash::Output::new(&self.0.finalize())
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

struct HmacSha256;

impl hmac::Hmac for HmacSha256 {
    fn with_key(&self, key: &[u8]) -> Box<dyn hmac::Key> {
        // HMAC takes keys of any length.
        let mac = <HmacOf<Sha256> as KeyInit>::new_from_slice(key)
            .unwrap_or_else(|_| <HmacOf<Sha256> as KeyInit>::new(&Default::default()));
        Box::new(HmacKey(mac))
    }

    fn hash_output_len(&self) -> usize {
        32
    }
}

struct HmacKey(HmacOf<Sha256>);

impl hmac::Key for HmacKey {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> hmac::Tag {
        let mut mac = self.0.clone();
        mac.update(first);
        for m in middle {
            mac.update(m);
        }
        mac.update(last);
        hmac::Tag::new(&mac.finalize().into_bytes())
    }

    fn tag_len(&self) -> usize {
        32
    }
}

// The AEADs.

/// A TLS 1.3 AEAD over RustCrypto's `A`.
struct Aead<A>(core::marker::PhantomData<fn() -> A>);

impl<A> Aead<A> {
    const NEW: Self = Self(core::marker::PhantomData);
}

/// Which suite an AEAD is, for `extract_keys`.
trait Named: AeadInOut + KeyInit + Send + Sync + 'static {
    fn secrets(key: AeadKey, iv: Iv) -> ConnectionTrafficSecrets;
}

impl Named for ChaCha20Poly1305 {
    fn secrets(key: AeadKey, iv: Iv) -> ConnectionTrafficSecrets {
        ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv }
    }
}

impl Named for Aes128Gcm {
    fn secrets(key: AeadKey, iv: Iv) -> ConnectionTrafficSecrets {
        ConnectionTrafficSecrets::Aes128Gcm { key, iv }
    }
}

impl<A: Named> Tls13AeadAlgorithm for Aead<A> {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(Cipher::<A>::new(&key, iv))
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(Cipher::<A>::new(&key, iv))
    }

    fn key_len(&self) -> usize {
        A::key_size()
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(A::secrets(key, iv))
    }
}

/// One direction's key, or none if rustls gave a key of the wrong length,
/// which it does not: every record then fails.
struct Cipher<A> {
    aead: Option<A>,
    iv: Iv,
}

impl<A: Named> Cipher<A> {
    fn new(key: &AeadKey, iv: Iv) -> Self {
        Self {
            aead: A::new_from_slice(key.as_ref()).ok(),
            iv,
        }
    }

    fn aead(&self) -> Result<&A, Error> {
        self.aead
            .as_ref()
            .ok_or(Error::General("an AEAD key of the wrong length".into()))
    }
}

impl<A: Named> MessageEncrypter for Cipher<A> {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let len = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(len);
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&msg.typ.to_array());
        let nonce = Nonce::new(&self.iv, seq);
        let aad = make_tls13_aad(len);
        let tag = self
            .aead()?
            .encrypt_inout_detached(&nonce_of::<A>(&nonce)?, &aad, payload.as_mut().into())
            .map_err(|_| Error::EncryptError)?;
        payload.extend_from_slice(&tag);
        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        // The content type, then the tag.
        payload_len.saturating_add(1).saturating_add(TAG)
    }
}

impl<A: Named> MessageDecrypter for Cipher<A> {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let payload = &mut msg.payload;
        let total = payload.len();
        let Some(len) = total.checked_sub(TAG) else {
            return Err(Error::DecryptError);
        };
        let nonce = Nonce::new(&self.iv, seq);
        let aad = make_tls13_aad(total);
        let (text, tag) = payload.split_at_mut(len);
        let tag = rc::Tag::<A>::try_from(&*tag).map_err(|_| Error::DecryptError)?;
        self.aead()?
            .decrypt_inout_detached(&nonce_of::<A>(&nonce)?, &aad, text.into(), &tag)
            .map_err(|_| Error::DecryptError)?;
        payload.truncate(len);
        msg.into_tls13_unpadded_message()
    }
}

/// A TLS nonce as `A` takes it: both AEADs take 12 bytes.
fn nonce_of<A: Named>(nonce: &Nonce) -> Result<rc::Nonce<A>, Error> {
    rc::Nonce::<A>::try_from(nonce.0.as_slice())
        .map_err(|_| Error::General("an AEAD whose nonce is not 12 bytes".into()))
}

// X25519MLKEM768.

#[derive(Debug)]
struct Hybrid;

impl SupportedKxGroup for Hybrid {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut seed = Zeroizing::new([0u8; 64]);
        let mut x = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut_slice()).map_err(|_| crypto::GetRandomFailed)?;
        getrandom::fill(x.as_mut_slice()).map_err(|_| crypto::GetRandomFailed)?;
        let (mlkem, public) = mlkem768::generate_key_pair(*seed).into_parts();
        let x_public = curve25519_dalek::MontgomeryPoint::mul_base_clamped(*x);
        let mut share = Vec::with_capacity(MLKEM_KEY.saturating_add(X25519));
        share.extend_from_slice(public.as_slice());
        share.extend_from_slice(x_public.as_bytes());
        Ok(Box::new(Exchange { mlkem, x, share }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

struct Exchange {
    mlkem: mlkem768::MlKem768PrivateKey,
    x: Zeroizing<[u8; 32]>,
    share: Vec<u8>,
}

impl ActiveKeyExchange for Exchange {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let bad = || Error::from(rustls::PeerMisbehaved::InvalidKeyShare);
        let (ct, x_peer) = peer.split_at_checked(MLKEM_CIPHERTEXT).ok_or_else(bad)?;
        let ct: [u8; MLKEM_CIPHERTEXT] = ct.try_into().map_err(|_| bad())?;
        let x_peer: [u8; X25519] = x_peer.try_into().map_err(|_| bad())?;
        let k = Zeroizing::new(mlkem768::decapsulate(
            &self.mlkem,
            &mlkem768::MlKem768Ciphertext::from(ct),
        ));
        let x = Zeroizing::new(
            curve25519_dalek::MontgomeryPoint(x_peer)
                .mul_clamped(*self.x)
                .to_bytes(),
        );
        // An all-zero X25519 secret means the node sent a point of small
        // order (RFC 7748 §6.1).
        if x.iter().all(|b| *b == 0) {
            return Err(bad());
        }
        let mut secret = Zeroizing::new(Vec::with_capacity(64));
        secret.extend_from_slice(k.as_slice());
        secret.extend_from_slice(x.as_slice());
        Ok(SharedSecret::from(secret.as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

// Ed25519.

/// The signing key with this seed.
pub(crate) fn signing_key(seed: &[u8; 32]) -> alloc::sync::Arc<dyn SigningKey> {
    alloc::sync::Arc::new(Ed25519Signer(Ed25519Key::from_bytes(seed)))
}

/// The identity the key with this seed gives.
pub(crate) fn public(seed: &[u8; 32]) -> PeerIdentity {
    PeerIdentity::from_bytes(Ed25519Key::from_bytes(seed).verifying_key().to_bytes())
}

/// A key as a raw public key: its SubjectPublicKeyInfo.
pub(crate) fn spki(key: &alloc::sync::Arc<dyn SigningKey>) -> Vec<u8> {
    key.public_key()
        .map(|k| k.as_ref().to_vec())
        .unwrap_or_default()
}

fn spki_of(public: &[u8; 32]) -> Vec<u8> {
    let mut v = Vec::with_capacity(44);
    v.extend_from_slice(&SPKI);
    v.extend_from_slice(public);
    v
}

/// The identity in a raw public key, if it is one that only the holder of
/// its private key can sign for (as in `kontor-host-std`, D-243).
pub(crate) fn identity(cert: &CertificateDer<'_>) -> Option<PeerIdentity> {
    let key: [u8; 32] = cert.as_ref().strip_prefix(&SPKI)?.try_into().ok()?;
    VerifyingKey::from_bytes(&key)
        .ok()
        .filter(|k| !k.is_weak())
        .map(|_| PeerIdentity::from_bytes(key))
}

/// Whether `signature` is `key`'s over `message`, checked strictly.
pub(crate) fn verify(key: &PeerIdentity, message: &[u8], signature: &[u8]) -> Result<(), ()> {
    let key = VerifyingKey::from_bytes(&key.to_bytes()).map_err(|_| ())?;
    if key.is_weak() {
        return Err(());
    }
    let signature = ed25519_dalek::Signature::from_slice(signature).map_err(|_| ())?;
    key.verify_strict(message, &signature).map_err(|_| ())
}

#[derive(Debug)]
struct Ed25519Signer(Ed25519Key);

impl SigningKey for Ed25519Signer {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ED25519)
            .then(|| -> Box<dyn Signer> { Box::new(Ed25519Signer(self.0.clone())) })
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(spki_of(
            &self.0.verifying_key().to_bytes(),
        )))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

impl Signer for Ed25519Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.0.sign(message).to_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

#[derive(Debug)]
struct Ed25519;

impl SignatureVerificationAlgorithm for Ed25519 {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let key: [u8; 32] = public_key.try_into().map_err(|_| InvalidSignature)?;
        verify(&PeerIdentity::from_bytes(key), message, signature).map_err(|()| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_exchange_refuses_bad_shares() {
        let start = || Hybrid.start().unwrap();
        assert_eq!(start().pub_key().len(), MLKEM_KEY + X25519);
        // Too short, too long, and an X25519 key of small order (zero).
        assert!(start().complete(&[1; MLKEM_CIPHERTEXT]).is_err());
        assert!(
            start()
                .complete(&[1; MLKEM_CIPHERTEXT + X25519 + 1])
                .is_err()
        );
        assert!(start().complete(&[1; MLKEM_CIPHERTEXT + X25519]).is_ok());
        let mut zero = [1; MLKEM_CIPHERTEXT + X25519];
        zero.get_mut(MLKEM_CIPHERTEXT..).unwrap().fill(0);
        assert!(start().complete(&zero).is_err());
    }

    #[test]
    fn the_exchange_agrees_with_an_encapsulation() {
        let a = Hybrid.start().unwrap();
        let share = a.pub_key().to_vec();
        let public: [u8; MLKEM_KEY] = share.get(..MLKEM_KEY).unwrap().try_into().unwrap();
        let (ct, k) = mlkem768::encapsulate(&mlkem768::MlKem768PublicKey::from(public), [3; 32]);
        let x_peer: [u8; 32] = share.get(MLKEM_KEY..).unwrap().try_into().unwrap();
        let x = curve25519_dalek::MontgomeryPoint(x_peer).mul_clamped([5; 32]);
        let mut reply = ct.as_slice().to_vec();
        reply.extend_from_slice(
            curve25519_dalek::MontgomeryPoint::mul_base_clamped([5; 32]).as_bytes(),
        );
        let secret = a.complete(&reply).unwrap();
        assert_eq!(secret.secret_bytes(), [&k[..], x.as_bytes()].concat());
    }

    #[test]
    fn signatures_are_checked() {
        let key = signing_key(&[4; 32]);
        let signer = key.choose_scheme(&[SignatureScheme::ED25519]).unwrap();
        assert!(
            key.choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
                .is_none()
        );
        let mut sig = signer.sign(b"hello").unwrap();
        let me = public(&[4; 32]);
        assert_eq!(verify(&me, b"hello", &sig), Ok(()));
        assert!(verify(&me, b"hellp", &sig).is_err());
        assert!(verify(&public(&[5; 32]), b"hello", &sig).is_err());
        *sig.first_mut().unwrap() ^= 1;
        assert!(verify(&me, b"hello", &sig).is_err());
        let cert = CertificateDer::from(spki(&key));
        assert_eq!(identity(&cert), Some(me));
        // The identity point has small order: no identity.
        let mut weak = [0u8; 32];
        weak[0] = 1;
        assert_eq!(identity(&CertificateDer::from(spki_of(&weak))), None);
        assert!(verify(&PeerIdentity::from_bytes(weak), b"", &[0; 64]).is_err());
    }

    #[test]
    fn records_are_sealed() {
        let alg = Aead::<ChaCha20Poly1305>::NEW;
        let mut seal = alg.encrypter(AeadKey::from([6; 32]), Iv::from([8; 12]));
        let mut open = alg.decrypter(AeadKey::from([6; 32]), Iv::from([8; 12]));
        let chunks: &[&[u8]] = &[b"secret"];
        let plain = OutboundPlainMessage {
            typ: ContentType::ApplicationData,
            version: ProtocolVersion::TLSv1_2,
            payload: rustls::crypto::cipher::OutboundChunks::new(chunks),
        };
        let sealed = seal.encrypt(plain, 0).unwrap().encode();
        let body = sealed.get(5..).unwrap().to_vec();
        assert_eq!(body.len(), seal.encrypted_payload_len(6));
        let mut opened = |mut b: Vec<u8>, seq| {
            open.decrypt(
                InboundOpaqueMessage::new(
                    ContentType::ApplicationData,
                    ProtocolVersion::TLSv1_2,
                    &mut b,
                ),
                seq,
            )
            .map(|m| m.payload.to_vec())
        };
        let mut open2 = alg.decrypter(AeadKey::from([6; 32]), Iv::from([8; 12]));
        let mut tampered = body.clone();
        *tampered.first_mut().unwrap() ^= 1;
        assert!(
            open2
                .decrypt(
                    InboundOpaqueMessage::new(
                        ContentType::ApplicationData,
                        ProtocolVersion::TLSv1_2,
                        &mut tampered
                    ),
                    0
                )
                .is_err()
        );
        let mut open3 = alg.decrypter(AeadKey::from([6; 32]), Iv::from([8; 12]));
        let mut b = body.clone();
        assert!(
            open3
                .decrypt(
                    InboundOpaqueMessage::new(
                        ContentType::ApplicationData,
                        ProtocolVersion::TLSv1_2,
                        &mut b
                    ),
                    1
                )
                .is_err()
        );
        assert_eq!(opened(body, 0).unwrap(), b"secret");
    }
}
