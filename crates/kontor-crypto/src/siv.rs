//! Synthetic-IV encryption for tree pages and entries (spec doc 14 §3,
//! D-164).
//!
//! ```text
//! siv    = PRF(k, "kontor/v1/siv" || ad || plaintext)       -- 32 B, stored
//! key    = KDF(k, "kontor/v1/key" || ad || siv)
//! iv     = KDF(k, "kontor/v1/iv"  || ad || siv)  truncated to the nonce size
//! cipher = AEAD(key, iv, ad, plaintext)
//! ```
//!
//! Each message gets its own derived key, so a repeated nonce can never
//! reuse a key, and identical inputs give identical ciphertexts, which
//! keeps rebuilds byte-identical (D-179).
//!
//! Keys are typed by suite, so a key cannot be used under another suite:
//!
//! ```compile_fail,E0277
//! use kontor_crypto::{EntryKey, Secret32, V1Aes, V1Chacha, siv};
//!
//! let key = EntryKey::<V1Chacha>::from_secret(Secret32::from_bytes([1; 32]));
//! let _ = siv::seal::<V1Aes, _>(&key, b"ad", b"pt"); // wrong suite
//! ```

use alloc::vec::Vec;
use core::marker::PhantomData;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::keys::SivKey;
use crate::suite::IN;
use crate::{CipherSuite, CryptoError, Label};

/// Largest AEAD nonce of any suite (XChaCha20-Poly1305).
const MAX_NONCE: usize = 24;

/// Length of the stored synthetic IV.
pub const SIV_LEN: usize = 32;

/// An encrypted message: its synthetic IV and the AEAD ciphertext with tag.
pub struct SivCiphertext<S> {
    siv: [u8; SIV_LEN],
    ciphertext: Vec<u8>,
    suite: PhantomData<fn() -> S>,
}

impl<S: CipherSuite> SivCiphertext<S> {
    /// Reassembles a stored ciphertext.
    pub const fn from_parts(siv: [u8; SIV_LEN], ciphertext: Vec<u8>) -> Self {
        Self {
            siv,
            ciphertext,
            suite: PhantomData,
        }
    }

    /// The synthetic IV, stored alongside the ciphertext.
    pub const fn siv(&self) -> &[u8; SIV_LEN] {
        &self.siv
    }

    /// The AEAD ciphertext followed by its 16-byte tag.
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }
}

impl<S> Clone for SivCiphertext<S> {
    fn clone(&self) -> Self {
        Self {
            siv: self.siv,
            ciphertext: self.ciphertext.clone(),
            suite: PhantomData,
        }
    }
}

impl<S> PartialEq for SivCiphertext<S> {
    fn eq(&self, other: &Self) -> bool {
        self.siv == other.siv && self.ciphertext == other.ciphertext
    }
}

impl<S> Eq for SivCiphertext<S> {}

impl<S> core::fmt::Debug for SivCiphertext<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SivCiphertext")
            .field("len", &self.ciphertext.len())
            .finish_non_exhaustive()
    }
}

/// Per-message key and nonce derived from the synthetic IV.
struct MessageKey {
    key: [u8; 32],
    nonce: [u8; MAX_NONCE],
}

impl MessageKey {
    fn derive<S: CipherSuite>(k: &[u8; 32], ad: &[u8], siv: &[u8; SIV_LEN]) -> Self {
        let mut key = [0u8; 32];
        S::kdf(IN, &[k], Label::SivKey, &[ad, siv], &mut key);
        let mut nonce = [0u8; MAX_NONCE];
        if let Some(n) = nonce.get_mut(..S::NONCE_LEN) {
            S::kdf(IN, &[k], Label::SivIv, &[ad, siv], n);
        }
        Self { key, nonce }
    }

    fn nonce<S: CipherSuite>(&self) -> &[u8] {
        self.nonce.get(..S::NONCE_LEN).unwrap_or(&[])
    }
}

impl Drop for MessageKey {
    fn drop(&mut self) {
        self.key.zeroize();
        self.nonce.zeroize();
    }
}

/// Encrypts `plaintext` under `key`, authenticating `ad`.
pub fn seal<S: CipherSuite, K: SivKey<S>>(
    key: &K,
    ad: &[u8],
    plaintext: &[u8],
) -> Result<SivCiphertext<S>, CryptoError> {
    let k = key.siv_secret().expose();
    let siv = S::prf(IN, k, Label::Siv, &[ad, plaintext]);
    let msg = MessageKey::derive::<S>(k, ad, &siv);
    let ciphertext = S::seal(IN, &msg.key, msg.nonce::<S>(), ad, plaintext)?;
    Ok(SivCiphertext::from_parts(siv, ciphertext))
}

/// Decrypts and checks a message: the AEAD tag must verify and the
/// recomputed synthetic IV must match the stored one (constant time).
pub fn open<S: CipherSuite, K: SivKey<S>>(
    key: &K,
    ad: &[u8],
    sealed: &SivCiphertext<S>,
) -> Result<Vec<u8>, CryptoError> {
    let k = key.siv_secret().expose();
    let msg = MessageKey::derive::<S>(k, ad, &sealed.siv);
    let mut plaintext = S::open(IN, &msg.key, msg.nonce::<S>(), ad, &sealed.ciphertext)?;
    let expected = S::prf(IN, k, Label::Siv, &[ad, &plaintext]);
    if bool::from(expected.ct_eq(&sealed.siv)) {
        Ok(plaintext)
    } else {
        plaintext.zeroize();
        Err(CryptoError::Decrypt)
    }
}
