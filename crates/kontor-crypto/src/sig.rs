//! Hybrid Ed25519 + ML-DSA-65 signatures (spec doc 09 §3, D-32, D-97).
//!
//! ```text
//! signed_bytes = "kontor/v1/sig" || suite_id || context_label || message
//! signature    = suite_id || ed25519(signed_bytes) || ml_dsa_65(signed_bytes)
//! ```
//!
//! Both components sign the same bytes, and a signature is valid only if
//! both verify. The suite ID is inside the signed bytes, so a signature
//! cannot be stripped to one component or replayed under another suite.

use alloc::vec::Vec;
use core::marker::PhantomData;

use ed25519_dalek::Signer as _;
use libcrux_ml_dsa::ml_dsa_65::{
    self, MLDSA65Signature, MLDSA65SigningKey, MLDSA65VerificationKey,
};
use zeroize::{Zeroize, Zeroizing};

use kontor_caps::Entropy;

use crate::encode::encode;
use crate::{CipherSuite, CryptoError, Label, SigContext};

const ED_SIG: usize = 64;
const ED_PK: usize = 32;
const ML_SIG: usize = 3309;
const ML_PK: usize = 1952;

/// Encoded hybrid signature: suite ID, Ed25519, then ML-DSA-65.
pub const SIGNATURE_LEN: usize = 2 + ED_SIG + ML_SIG;
/// Encoded verifying key: Ed25519 then ML-DSA-65.
pub const VERIFYING_KEY_LEN: usize = ED_PK + ML_PK;

/// A hybrid signing key. Zeroized on drop; not `Clone` or `Debug`.
pub struct SigningKey<S> {
    ed: ed25519_dalek::SigningKey,
    ml: MLDSA65SigningKey,
    verifying: VerifyingKey<S>,
}

/// A hybrid verifying key.
pub struct VerifyingKey<S> {
    ed: ed25519_dalek::VerifyingKey,
    ml: MLDSA65VerificationKey,
    suite: PhantomData<fn() -> S>,
}

/// A hybrid signature under suite `S`.
pub struct Signature<S> {
    bytes: [u8; SIGNATURE_LEN],
    suite: PhantomData<fn() -> S>,
}

impl<S> Clone for VerifyingKey<S> {
    fn clone(&self) -> Self {
        Self {
            ed: self.ed,
            ml: self.ml.clone(),
            suite: PhantomData,
        }
    }
}

impl<S> core::fmt::Debug for VerifyingKey<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VerifyingKey")
            .field("ed25519", self.ed.as_bytes())
            .finish_non_exhaustive()
    }
}

impl<S> Clone for Signature<S> {
    fn clone(&self) -> Self {
        Self {
            bytes: self.bytes,
            suite: PhantomData,
        }
    }
}

impl<S> PartialEq for Signature<S> {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl<S> Eq for Signature<S> {}

impl<S> core::fmt::Debug for Signature<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Signature").finish_non_exhaustive()
    }
}

impl<S> Drop for SigningKey<S> {
    fn drop(&mut self) {
        // The Ed25519 key zeroizes itself.
        self.ml.as_ref_mut().zeroize();
    }
}

/// A fresh key pair.
pub fn generate<S: CipherSuite, E: Entropy>(entropy: &mut E) -> Result<SigningKey<S>, CryptoError> {
    let mut ed_seed = Zeroizing::new([0u8; 32]);
    let mut ml_seed = Zeroizing::new([0u8; 32]);
    entropy
        .fill(ed_seed.as_mut_slice())
        .map_err(CryptoError::Entropy)?;
    entropy
        .fill(ml_seed.as_mut_slice())
        .map_err(CryptoError::Entropy)?;
    Ok(generate_from_seeds(&ed_seed, *ml_seed))
}

pub(crate) fn generate_from_seeds<S: CipherSuite>(
    ed_seed: &[u8; 32],
    ml_seed: [u8; 32],
) -> SigningKey<S> {
    let ed = ed25519_dalek::SigningKey::from_bytes(ed_seed);
    let pair = ml_dsa_65::generate_key_pair(ml_seed);
    let verifying = VerifyingKey {
        ed: ed.verifying_key(),
        ml: pair.verification_key,
        suite: PhantomData,
    };
    SigningKey {
        ed,
        ml: pair.signing_key,
        verifying,
    }
}

/// The bytes both components sign.
fn signed_bytes<S: CipherSuite>(context: SigContext, message: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let suite = S::ID.to_be_bytes();
    encode(
        Label::Sig.as_str().as_bytes(),
        &[&suite, context.as_str().as_bytes(), message],
        &mut |b| out.extend_from_slice(b),
    );
    out
}

impl<S: CipherSuite> SigningKey<S> {
    /// The matching verifying key.
    pub fn verifying_key(&self) -> VerifyingKey<S> {
        self.verifying.clone()
    }

    /// Signs `message` for `context`. ML-DSA runs in hedged mode with fresh
    /// randomness (doc 09 §3).
    pub fn sign<E: Entropy>(
        &self,
        entropy: &mut E,
        context: SigContext,
        message: &[u8],
    ) -> Result<Signature<S>, CryptoError> {
        let input = signed_bytes::<S>(context, message);
        let mut rnd = Zeroizing::new([0u8; 32]);
        entropy
            .fill(rnd.as_mut_slice())
            .map_err(CryptoError::Entropy)?;
        let ml = ml_dsa_65::sign(&self.ml, &input, b"", *rnd).map_err(|_| CryptoError::Signing)?;
        let ed = self.ed.sign(&input);

        let mut bytes = [0u8; SIGNATURE_LEN];
        let (suite, rest) = bytes.split_at_mut(2);
        let (ed_part, ml_part) = rest.split_at_mut(ED_SIG);
        suite.copy_from_slice(&S::ID.to_be_bytes());
        ed_part.copy_from_slice(&ed.to_bytes());
        ml_part.copy_from_slice(ml.as_slice());
        Ok(Signature {
            bytes,
            suite: PhantomData,
        })
    }
}

impl<S: CipherSuite> VerifyingKey<S> {
    /// Parses a verifying key. Rejects malformed and weak Ed25519 keys.
    pub fn from_bytes(bytes: &[u8; VERIFYING_KEY_LEN]) -> Result<Self, CryptoError> {
        let (ed_bytes, ml_bytes) = bytes.split_at(ED_PK);
        let ed_bytes: &[u8; ED_PK] = ed_bytes.try_into().map_err(|_| CryptoError::Malformed)?;
        let ml_bytes: [u8; ML_PK] = ml_bytes.try_into().map_err(|_| CryptoError::Malformed)?;
        let ed = ed25519_dalek::VerifyingKey::from_bytes(ed_bytes)
            .map_err(|_| CryptoError::Malformed)?;
        if ed.is_weak() {
            return Err(CryptoError::Malformed);
        }
        Ok(Self {
            ed,
            ml: MLDSA65VerificationKey::new(ml_bytes),
            suite: PhantomData,
        })
    }

    /// The key ID that names this key's principal:
    /// `H("kontor/v1/key-id" || key)`, truncated to 16 bytes.
    pub fn key_id(&self) -> [u8; 16] {
        let h = crate::hash::<S>(crate::Label::KeyId, &[&self.to_bytes()]);
        let mut id = [0u8; 16];
        for (o, b) in id.iter_mut().zip(h.as_ref()) {
            *o = *b;
        }
        id
    }

    /// The encoding: Ed25519 public key, then ML-DSA-65 public key.
    pub fn to_bytes(&self) -> [u8; VERIFYING_KEY_LEN] {
        let mut out = [0u8; VERIFYING_KEY_LEN];
        let (ed, ml) = out.split_at_mut(ED_PK);
        ed.copy_from_slice(self.ed.as_bytes());
        ml.copy_from_slice(self.ml.as_slice());
        out
    }

    /// Verifies `signature` over `message` for `context`. Both components
    /// must verify; Ed25519 uses strict verification.
    pub fn verify(
        &self,
        context: SigContext,
        message: &[u8],
        signature: &Signature<S>,
    ) -> Result<(), CryptoError> {
        let (suite, rest) = signature.bytes.split_at(2);
        let (ed_bytes, ml_bytes) = rest.split_at(ED_SIG);
        if suite != S::ID.to_be_bytes() {
            return Err(CryptoError::WrongSuite);
        }
        let input = signed_bytes::<S>(context, message);
        let ed_sig = ed25519_dalek::Signature::from_slice(ed_bytes)
            .map_err(|_| CryptoError::BadSignature)?;
        let ml_sig: [u8; ML_SIG] = ml_bytes.try_into().map_err(|_| CryptoError::BadSignature)?;
        let ed_ok = self.ed.verify_strict(&input, &ed_sig).is_ok();
        let ml_ok =
            ml_dsa_65::verify(&self.ml, &input, b"", &MLDSA65Signature::new(ml_sig)).is_ok();
        if ed_ok && ml_ok {
            Ok(())
        } else {
            Err(CryptoError::BadSignature)
        }
    }
}

impl<S: CipherSuite> Signature<S> {
    /// Parses a signature; fails if it names another suite.
    pub fn from_bytes(bytes: &[u8; SIGNATURE_LEN]) -> Result<Self, CryptoError> {
        if bytes.get(..2) != Some(S::ID.to_be_bytes().as_slice()) {
            return Err(CryptoError::WrongSuite);
        }
        Ok(Self {
            bytes: *bytes,
            suite: PhantomData,
        })
    }

    /// The encoded signature.
    pub const fn to_bytes(&self) -> [u8; SIGNATURE_LEN] {
        self.bytes
    }
}

/// Raw ML-DSA-65 verification with a FIPS 204 context, for known-answer
/// tests of the library wiring.
#[cfg(test)]
pub(crate) fn ml_dsa_verify_raw(
    pk: &[u8; ML_PK],
    message: &[u8],
    context: &[u8],
    sig: &[u8; ML_SIG],
) -> bool {
    ml_dsa_65::verify(
        &MLDSA65VerificationKey::new(*pk),
        message,
        context,
        &MLDSA65Signature::new(*sig),
    )
    .is_ok()
}

/// Raw ML-DSA-65 key generation from a seed, for known-answer tests.
#[cfg(test)]
pub(crate) fn ml_dsa_keygen_raw(seed: [u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let pair = ml_dsa_65::generate_key_pair(seed);
    (
        pair.verification_key.as_slice().to_vec(),
        pair.signing_key.as_slice().to_vec(),
    )
}

/// Raw Ed25519 strict verification, for known-answer tests.
#[cfg(test)]
pub(crate) fn ed25519_verify_raw(pk: &[u8], message: &[u8], sig: &[u8]) -> bool {
    let Ok(pk) = <&[u8; ED_PK]>::try_from(pk) else {
        return false;
    };
    let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(pk) else {
        return false;
    };
    let Ok(sig) = ed25519_dalek::Signature::from_slice(sig) else {
        return false;
    };
    key.verify_strict(message, &sig).is_ok()
}
