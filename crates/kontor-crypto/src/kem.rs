//! ML-KEM-1024 key encapsulation (D-31, D-94), via libcrux with randomness
//! from the `Entropy` capability (D-99).

use libcrux_ml_kem::mlkem1024::{
    self, MlKem1024Ciphertext, MlKem1024PrivateKey, MlKem1024PublicKey,
};
use zeroize::{Zeroize, Zeroizing};

use kontor_caps::Entropy;

use crate::{CryptoError, Secret32};

/// Encapsulation key length.
pub const ENCAPS_KEY_LEN: usize = 1568;
/// Ciphertext length.
pub const KEM_CIPHERTEXT_LEN: usize = 1568;

/// An ML-KEM-1024 decapsulation (private) key. Zeroized on drop.
pub struct DecapsKey {
    sk: MlKem1024PrivateKey,
}

/// An ML-KEM-1024 encapsulation (public) key, validated on import.
#[derive(Clone)]
pub struct EncapsKey {
    pk: MlKem1024PublicKey,
}

/// An ML-KEM-1024 ciphertext.
#[derive(Clone)]
pub struct KemCiphertext {
    ct: MlKem1024Ciphertext,
}

/// A fresh key pair.
pub fn generate<E: Entropy>(entropy: &mut E) -> Result<(DecapsKey, EncapsKey), CryptoError> {
    let mut seed = Zeroizing::new([0u8; 64]);
    entropy
        .fill(seed.as_mut_slice())
        .map_err(CryptoError::Entropy)?;
    Ok(generate_from_seed(*seed))
}

/// The key pair a secret 64-byte seed `d || z` makes (FIPS 203): for a key
/// kept as its seed.
pub fn from_seed(seed: &[u8; 64]) -> (DecapsKey, EncapsKey) {
    generate_from_seed(*seed)
}

/// Key generation from the 64-byte seed `d || z` (FIPS 203). For known-answer
/// tests.
pub(crate) fn generate_from_seed(seed: [u8; 64]) -> (DecapsKey, EncapsKey) {
    let (sk, pk) = mlkem1024::generate_key_pair(seed).into_parts();
    (DecapsKey { sk }, EncapsKey { pk })
}

impl Drop for DecapsKey {
    fn drop(&mut self) {
        let mut bytes: [u8; 3168] = core::mem::take(&mut self.sk).into();
        bytes.zeroize();
    }
}

impl DecapsKey {
    /// The encoded key, for known-answer tests.
    #[cfg(test)]
    pub(crate) fn to_bytes_for_test(&self) -> &[u8] {
        self.sk.as_slice()
    }

    /// A key from its encoding, for known-answer tests.
    #[cfg(test)]
    pub(crate) fn from_bytes_for_test(bytes: &[u8; 3168]) -> Self {
        Self {
            sk: MlKem1024PrivateKey::from(bytes),
        }
    }

    /// Recovers the shared secret from `ciphertext`. A tampered ciphertext
    /// yields an unrelated secret (implicit rejection), which then fails
    /// whatever authenticated decryption uses it.
    pub fn decapsulate(&self, ciphertext: &KemCiphertext) -> Secret32 {
        Secret32::from_bytes(mlkem1024::decapsulate(&self.sk, &ciphertext.ct))
    }
}

impl EncapsKey {
    /// Whether these bytes pass the FIPS 203 encapsulation-key check.
    #[cfg(test)]
    pub(crate) fn check_for_test(bytes: &[u8; ENCAPS_KEY_LEN]) -> bool {
        mlkem1024::validate_public_key(&MlKem1024PublicKey::from(bytes))
    }

    /// Parses and validates an encapsulation key (FIPS 203 input check).
    pub fn from_bytes(bytes: &[u8; ENCAPS_KEY_LEN]) -> Result<Self, CryptoError> {
        let pk = MlKem1024PublicKey::from(bytes);
        if mlkem1024::validate_public_key(&pk) {
            Ok(Self { pk })
        } else {
            Err(CryptoError::Malformed)
        }
    }

    /// The encoded key.
    pub fn to_bytes(&self) -> [u8; ENCAPS_KEY_LEN] {
        *self.pk.as_slice()
    }

    /// A fresh shared secret and the ciphertext that carries it.
    pub fn encapsulate<E: Entropy>(
        &self,
        entropy: &mut E,
    ) -> Result<(KemCiphertext, Secret32), CryptoError> {
        let mut m = Zeroizing::new([0u8; 32]);
        entropy
            .fill(m.as_mut_slice())
            .map_err(CryptoError::Entropy)?;
        Ok(self.encapsulate_with(*m))
    }

    /// Encapsulation with explicit randomness `m`. For known-answer tests.
    pub(crate) fn encapsulate_with(&self, m: [u8; 32]) -> (KemCiphertext, Secret32) {
        let (ct, ss) = mlkem1024::encapsulate(&self.pk, m);
        (KemCiphertext { ct }, Secret32::from_bytes(ss))
    }
}

impl KemCiphertext {
    /// Parses a ciphertext.
    pub fn from_bytes(bytes: &[u8; KEM_CIPHERTEXT_LEN]) -> Self {
        Self {
            ct: MlKem1024Ciphertext::from(bytes),
        }
    }

    /// The encoded ciphertext.
    pub fn to_bytes(&self) -> [u8; KEM_CIPHERTEXT_LEN] {
        *self.ct.as_slice()
    }
}
