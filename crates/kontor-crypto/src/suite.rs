//! Cipher suites (spec doc 09 §1–§2, D-93 to D-96).

use alloc::vec::Vec;
use core::fmt;

use crate::encode::encode;
use crate::{CryptoError, Label};
use sealed::Internal;

/// Shorthand for the crate-private token.
pub(crate) const IN: Internal = Internal(());

/// A registered cipher suite identifier (D-93): a big-endian `u16` at the
/// start of every serialized cryptographic structure.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct SuiteId(u16);

/// A suite identifier was rejected.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SuiteIdError {
    /// `0x0000` is reserved and always rejected.
    Reserved,
    /// `0xFF00`–`0xFFFF` are experimental. This build defines none, so
    /// they are always rejected.
    Experimental,
    /// Not a suite this build implements.
    Unknown,
}

impl fmt::Display for SuiteIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Reserved => "reserved suite ID",
            Self::Experimental => "experimental suite ID",
            Self::Unknown => "unknown suite ID",
        })
    }
}

impl core::error::Error for SuiteIdError {}

impl SuiteId {
    /// `0x0001` V1-CHACHA.
    pub const V1_CHACHA: Self = Self(0x0001);
    /// `0x0002` V1-AES.
    pub const V1_AES: Self = Self(0x0002);
    /// `0x0003` V1-FIPS.
    pub const V1_FIPS: Self = Self(0x0003);

    /// Parses a suite ID read from storage or the wire.
    pub const fn parse(value: u16) -> Result<Self, SuiteIdError> {
        match value {
            0x0000 => Err(SuiteIdError::Reserved),
            0xff00..=0xffff => Err(SuiteIdError::Experimental),
            0x0001..=0x0003 => Ok(Self(value)),
            _ => Err(SuiteIdError::Unknown),
        }
    }

    /// The numeric value.
    pub const fn to_u16(self) -> u16 {
        self.0
    }

    /// Big-endian encoding.
    pub const fn to_be_bytes(self) -> [u8; 2] {
        self.0.to_be_bytes()
    }
}

/// Hash output: 32 bytes (BLAKE3) or 48 bytes (SHA-384).
pub trait DigestBytes: Copy + Eq + Ord + fmt::Debug + AsRef<[u8]> + sealed::Sealed {
    /// Length in bytes.
    const LEN: usize;
    /// The all-zero value, used where a format needs "none".
    const ZERO: Self;
    /// Reads a digest of exactly [`Self::LEN`] bytes.
    fn from_slice(bytes: &[u8]) -> Option<Self>;
}

impl DigestBytes for [u8; 32] {
    const LEN: usize = 32;
    const ZERO: Self = [0; 32];
    fn from_slice(bytes: &[u8]) -> Option<Self> {
        Self::try_from(bytes).ok()
    }
}

impl DigestBytes for [u8; 48] {
    const LEN: usize = 48;
    const ZERO: Self = [0; 48];
    fn from_slice(bytes: &[u8]) -> Option<Self> {
        Self::try_from(bytes).ok()
    }
}

/// A whole cipher suite (D-33): every algorithm is fixed by the suite and
/// never mixed with another's. Keys and ciphertexts are typed by their
/// suite, so mixing suites does not compile (doc 09 §7).
///
/// The primitives behind each suite are reachable only through this
/// crate's typed operations.
pub trait CipherSuite: Primitives + 'static {
    /// Registry identifier.
    const ID: SuiteId;
    /// Registry name.
    const NAME: &'static str;
}

/// The primitive operations a suite provides. Public only so it can bound
/// [`CipherSuite`]; it lives in a private module, so code outside this crate
/// cannot call it.
pub trait Primitives: sealed::Sealed {
    /// Hash output.
    type Digest: DigestBytes;
    /// AEAD nonce length in bytes.
    const NONCE_LEN: usize;

    /// Hash of a labelled input.
    fn hash(_: Internal, label: Label, parts: &[&[u8]]) -> Self::Digest;
    /// Keyed PRF of a labelled input, 32 bytes.
    fn prf(_: Internal, key: &[u8; 32], label: Label, parts: &[&[u8]]) -> [u8; 32];
    /// KDF: fills `out` from fixed-size key material and a labelled input.
    fn kdf(_: Internal, keys: &[&[u8; 32]], label: Label, parts: &[&[u8]], out: &mut [u8]);
    /// AEAD encryption; returns ciphertext followed by the 16-byte tag.
    fn seal(
        _: Internal,
        key: &[u8; 32],
        nonce: &[u8],
        ad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError>;
    /// AEAD decryption of ciphertext followed by its tag.
    fn open(
        _: Internal,
        key: &[u8; 32],
        nonce: &[u8],
        ad: &[u8],
        sealed: &[u8],
    ) -> Result<Vec<u8>, CryptoError>;
}

pub(crate) mod sealed {
    /// Proof of being inside this crate: only this crate can construct
    /// one, so only it can call [`Primitives`](super::Primitives) methods.
    #[derive(Clone, Copy, Debug)]
    pub struct Internal(pub(crate) ());

    pub trait Sealed {}
    impl Sealed for [u8; 32] {}
    impl Sealed for [u8; 48] {}
}

/// Key material as one KDF input: the count, then each 32-byte key.
fn key_material(keys: &[&[u8; 32]], sink: &mut dyn FnMut(&[u8])) {
    let count = u64::try_from(keys.len()).unwrap_or(u64::MAX);
    sink(&count.to_be_bytes());
    for key in keys {
        sink(key.as_slice());
    }
}

mod blake3_prims {
    use super::{Label, encode, key_material};

    pub(super) fn hash(label: Label, parts: &[&[u8]]) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        encode(label.as_str().as_bytes(), parts, &mut |b| {
            h.update(b);
        });
        *h.finalize().as_bytes()
    }

    pub(super) fn prf(key: &[u8; 32], label: Label, parts: &[&[u8]]) -> [u8; 32] {
        let mut h = blake3::Hasher::new_keyed(key);
        encode(label.as_str().as_bytes(), parts, &mut |b| {
            h.update(b);
        });
        *h.finalize().as_bytes()
    }

    /// BLAKE3 `derive_key` with the label as context string.
    pub(super) fn kdf(keys: &[&[u8; 32]], label: Label, parts: &[&[u8]], out: &mut [u8]) {
        let mut h = blake3::Hasher::new_derive_key(label.as_str());
        key_material(keys, &mut |b| {
            h.update(b);
        });
        encode(b"", parts, &mut |b| {
            h.update(b);
        });
        h.finalize_xof().fill(out);
    }
}

mod sha384_prims {
    use super::{Label, encode, key_material};
    use alloc::vec::Vec;
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::{Digest, Sha384};
    use zeroize::Zeroize;

    pub(super) fn hash(label: Label, parts: &[&[u8]]) -> [u8; 48] {
        let mut h = Sha384::new();
        encode(label.as_str().as_bytes(), parts, &mut |b| h.update(b));
        h.finalize().into()
    }

    /// HMAC-SHA-384, truncated to 32 bytes.
    pub(super) fn prf(key: &[u8; 32], label: Label, parts: &[&[u8]]) -> [u8; 32] {
        let full = hmac(key, label, parts);
        let mut out = [0u8; 32];
        if let Some(head) = full.get(..32) {
            out.copy_from_slice(head);
        }
        out
    }

    fn hmac(key: &[u8], label: Label, parts: &[&[u8]]) -> [u8; 48] {
        let mut mac = match <Hmac<Sha384> as KeyInit>::new_from_slice(key) {
            Ok(mac) => mac,
            // HMAC accepts keys of any length.
            Err(_) => return [0u8; 48],
        };
        encode(label.as_str().as_bytes(), parts, &mut |b| mac.update(b));
        mac.finalize().into_bytes().into()
    }

    /// HKDF-SHA-384: extract with no salt over the key material, expand
    /// with the encoded label and parts as info.
    pub(super) fn kdf(keys: &[&[u8; 32]], label: Label, parts: &[&[u8]], out: &mut [u8]) {
        let mut ikm = Vec::new();
        key_material(keys, &mut |b| ikm.extend_from_slice(b));
        let mut info = Vec::new();
        encode(label.as_str().as_bytes(), parts, &mut |b| {
            info.extend_from_slice(b)
        });
        let hk = hkdf::Hkdf::<Sha384>::new(None, &ikm);
        if hk.expand(&info, out).is_err() {
            // Only for outputs over 255 × 48 bytes, which no caller asks for.
            out.fill(0);
        }
        ikm.zeroize();
    }
}

/// AEAD helpers over the RustCrypto `aead` interface.
mod aead_prims {
    use crate::CryptoError;
    use alloc::vec::Vec;
    use chacha20poly1305::aead::{self, Aead, KeyInit, Payload};

    pub(super) fn seal<A: Aead + KeyInit>(
        key: &[u8; 32],
        nonce: &[u8],
        ad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let cipher = A::new_from_slice(key).map_err(|_| CryptoError::Malformed)?;
        let nonce = aead::Nonce::<A>::try_from(nonce).map_err(|_| CryptoError::Malformed)?;
        cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: ad,
                },
            )
            .map_err(|_| CryptoError::Malformed)
    }

    pub(super) fn open<A: Aead + KeyInit>(
        key: &[u8; 32],
        nonce: &[u8],
        ad: &[u8],
        sealed: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let cipher = A::new_from_slice(key).map_err(|_| CryptoError::Malformed)?;
        let nonce = aead::Nonce::<A>::try_from(nonce).map_err(|_| CryptoError::Malformed)?;
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: sealed,
                    aad: ad,
                },
            )
            .map_err(|_| CryptoError::Decrypt)
    }
}

/// Raw HMAC-SHA-384, for known-answer tests.
#[cfg(test)]
pub(crate) fn raw_hmac_sha384(key: &[u8], msg: &[u8]) -> [u8; 48] {
    use hmac::{Hmac, KeyInit, Mac};
    let mut mac = <Hmac<sha2::Sha384> as KeyInit>::new_from_slice(key)
        .expect("HMAC accepts keys of any length");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

/// Raw HKDF-SHA-384, for known-answer tests; `None` if `out` is too long.
#[cfg(test)]
pub(crate) fn raw_hkdf_sha384(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) -> Option<()> {
    let salt = if salt.is_empty() { None } else { Some(salt) };
    hkdf::Hkdf::<sha2::Sha384>::new(salt, ikm)
        .expand(info, out)
        .ok()
}

/// Suite `0x0001` V1-CHACHA: XChaCha20-Poly1305 and BLAKE3. The default
/// without AES hardware.
#[derive(Debug)]
pub enum V1Chacha {}

/// Suite `0x0002` V1-AES: AES-256-GCM-SIV and BLAKE3. The default with AES
/// hardware.
#[derive(Debug)]
pub enum V1Aes {}

/// Suite `0x0003` V1-FIPS: AES-256-GCM, SHA-384, HMAC, and HKDF (D-96).
///
/// This implementation is **FIPS-aligned, not validated**: the algorithms
/// are NIST-approved, but the module is not CMVP-certified, and the
/// synthetic-IV construction awaits a laboratory's position (D-100, D-181).
#[derive(Debug)]
pub enum V1Fips {}

impl sealed::Sealed for V1Chacha {}
impl sealed::Sealed for V1Aes {}
impl sealed::Sealed for V1Fips {}

impl CipherSuite for V1Chacha {
    const ID: SuiteId = SuiteId::V1_CHACHA;
    const NAME: &'static str = "V1-CHACHA";
}

impl CipherSuite for V1Aes {
    const ID: SuiteId = SuiteId::V1_AES;
    const NAME: &'static str = "V1-AES";
}

impl CipherSuite for V1Fips {
    const ID: SuiteId = SuiteId::V1_FIPS;
    const NAME: &'static str = "V1-FIPS";
}

impl Primitives for V1Chacha {
    type Digest = [u8; 32];
    const NONCE_LEN: usize = 24;

    fn hash(_: Internal, label: Label, parts: &[&[u8]]) -> [u8; 32] {
        blake3_prims::hash(label, parts)
    }
    fn prf(_: Internal, key: &[u8; 32], label: Label, parts: &[&[u8]]) -> [u8; 32] {
        blake3_prims::prf(key, label, parts)
    }
    fn kdf(_: Internal, keys: &[&[u8; 32]], label: Label, parts: &[&[u8]], out: &mut [u8]) {
        blake3_prims::kdf(keys, label, parts, out);
    }
    fn seal(
        _: Internal,
        key: &[u8; 32],
        nonce: &[u8],
        ad: &[u8],
        pt: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        aead_prims::seal::<chacha20poly1305::XChaCha20Poly1305>(key, nonce, ad, pt)
    }
    fn open(
        _: Internal,
        key: &[u8; 32],
        nonce: &[u8],
        ad: &[u8],
        ct: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        aead_prims::open::<chacha20poly1305::XChaCha20Poly1305>(key, nonce, ad, ct)
    }
}

impl Primitives for V1Aes {
    type Digest = [u8; 32];
    const NONCE_LEN: usize = 12;

    fn hash(_: Internal, label: Label, parts: &[&[u8]]) -> [u8; 32] {
        blake3_prims::hash(label, parts)
    }
    fn prf(_: Internal, key: &[u8; 32], label: Label, parts: &[&[u8]]) -> [u8; 32] {
        blake3_prims::prf(key, label, parts)
    }
    fn kdf(_: Internal, keys: &[&[u8; 32]], label: Label, parts: &[&[u8]], out: &mut [u8]) {
        blake3_prims::kdf(keys, label, parts, out);
    }
    fn seal(
        _: Internal,
        key: &[u8; 32],
        nonce: &[u8],
        ad: &[u8],
        pt: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        aead_prims::seal::<aes_gcm_siv::Aes256GcmSiv>(key, nonce, ad, pt)
    }
    fn open(
        _: Internal,
        key: &[u8; 32],
        nonce: &[u8],
        ad: &[u8],
        ct: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        aead_prims::open::<aes_gcm_siv::Aes256GcmSiv>(key, nonce, ad, ct)
    }
}

impl Primitives for V1Fips {
    type Digest = [u8; 48];
    const NONCE_LEN: usize = 12;

    fn hash(_: Internal, label: Label, parts: &[&[u8]]) -> [u8; 48] {
        sha384_prims::hash(label, parts)
    }
    fn prf(_: Internal, key: &[u8; 32], label: Label, parts: &[&[u8]]) -> [u8; 32] {
        sha384_prims::prf(key, label, parts)
    }
    fn kdf(_: Internal, keys: &[&[u8; 32]], label: Label, parts: &[&[u8]], out: &mut [u8]) {
        sha384_prims::kdf(keys, label, parts, out);
    }
    fn seal(
        _: Internal,
        key: &[u8; 32],
        nonce: &[u8],
        ad: &[u8],
        pt: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        aead_prims::seal::<aes_gcm::Aes256Gcm>(key, nonce, ad, pt)
    }
    fn open(
        _: Internal,
        key: &[u8; 32],
        nonce: &[u8],
        ad: &[u8],
        ct: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        aead_prims::open::<aes_gcm::Aes256Gcm>(key, nonce, ad, ct)
    }
}

/// Hash of a labelled input under suite `S`, for Merkle trees and
/// commitments.
pub fn hash<S: CipherSuite>(label: Label, parts: &[&[u8]]) -> S::Digest {
    S::hash(IN, label, parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suite_ids_parse_per_registry() {
        assert_eq!(SuiteId::parse(0), Err(SuiteIdError::Reserved));
        assert_eq!(SuiteId::parse(0xff00), Err(SuiteIdError::Experimental));
        assert_eq!(SuiteId::parse(0xffff), Err(SuiteIdError::Experimental));
        assert_eq!(SuiteId::parse(0x0004), Err(SuiteIdError::Unknown));
        assert_eq!(SuiteId::parse(2), Ok(V1Aes::ID));
        assert_eq!(V1Fips::ID.to_be_bytes(), [0, 3]);
    }
}
