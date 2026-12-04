//! The cryptography OpenMLS asks for, for one suite:
//! `MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87`.

use std::sync::{Mutex, PoisonError};

use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac as _};
use libcrux_ml_dsa::ml_dsa_87::{
    self, MLDSA87Signature, MLDSA87SigningKey, MLDSA87VerificationKey,
};
use libcrux_ml_kem::mlkem1024::{self, MlKem1024Ciphertext, MlKem1024PublicKey};
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::random::OpenMlsRand;
use openmls_traits::types::{
    AeadType, Ciphersuite, CryptoError, ExporterSecret, HashType, HpkeAeadType, HpkeCiphertext,
    HpkeConfig, HpkeKdfType, HpkeKemType, HpkeKeyPair, KemOutput, SignatureScheme,
};
use sha2::{Digest as _, Sha384};
use tls_codec::SecretVLBytes;
use zeroize::Zeroizing;

use kontor_caps::Entropy;

/// The one suite Kontor's groups use.
pub(crate) const SUITE: Ciphersuite = Ciphersuite::MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87;

/// `"HPKE" || kem_id || kdf_id || aead_id` (RFC 9180 §5.1): ML-KEM-1024,
/// HKDF-SHA384, AES-256-GCM.
const HPKE_SUITE: &[u8] = b"HPKE\x00\x42\x00\x02\x00\x02";

/// SHA-384's output length.
const HASH_LEN: usize = 48;

/// Kontor's cryptography, with randomness from a capability (D-99).
pub(crate) struct Crypto<E>(Mutex<E>);

/// The randomness source failed.
#[derive(Debug)]
pub struct NoEntropy;

impl core::fmt::Display for NoEntropy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("no entropy")
    }
}

impl core::error::Error for NoEntropy {}

impl<E: Entropy> Crypto<E> {
    pub(crate) const fn new(entropy: E) -> Self {
        Self(Mutex::new(entropy))
    }

    pub(crate) fn random<const N: usize>(&self) -> Result<Zeroizing<[u8; N]>, NoEntropy> {
        let mut out = Zeroizing::new([0u8; N]);
        let mut e = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        e.fill(out.as_mut_slice()).map_err(|_| NoEntropy)?;
        Ok(out)
    }
}

impl<E: Entropy + Send> OpenMlsRand for Crypto<E> {
    type Error = NoEntropy;

    fn random_array<const N: usize>(&self) -> Result<[u8; N], NoEntropy> {
        Ok(*self.random()?)
    }

    fn random_vec(&self, len: usize) -> Result<Vec<u8>, NoEntropy> {
        let mut out = vec![0u8; len];
        let mut e = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        e.fill(&mut out).map_err(|_| NoEntropy)?;
        Ok(out)
    }
}

const fn sha384(h: HashType) -> Result<(), CryptoError> {
    match h {
        HashType::Sha2_384 => Ok(()),
        _ => Err(CryptoError::UnsupportedHashAlgorithm),
    }
}

const fn suite(c: &HpkeConfig) -> Result<(), CryptoError> {
    match c {
        HpkeConfig(HpkeKemType::MlKem1024, HpkeKdfType::HkdfSha384, HpkeAeadType::AesGcm256) => {
            Ok(())
        }
        _ => Err(CryptoError::UnsupportedCiphersuite),
    }
}

const fn ml_dsa(s: SignatureScheme) -> Result<(), CryptoError> {
    match s {
        SignatureScheme::MLDSA87 => Ok(()),
        _ => Err(CryptoError::UnsupportedSignatureScheme),
    }
}

fn extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(Hkdf::<Sha384>::extract(Some(salt), ikm).0.to_vec())
}

fn expand(prk: &[u8], info: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut out = Zeroizing::new(vec![0u8; len]);
    Hkdf::<Sha384>::from_prk(prk)
        .map_err(|_| CryptoError::InvalidLength)?
        .expand(info, &mut out)
        .map_err(|_| CryptoError::HkdfOutputLengthInvalid)?;
    Ok(out)
}

fn aead(
    key: &[u8],
    nonce: &[u8],
) -> Result<(Aes256Gcm, Nonce<aes_gcm::aead::consts::U12>), CryptoError> {
    let key = Key::<Aes256Gcm>::try_from(key).map_err(|_| CryptoError::InvalidLength)?;
    let nonce = Nonce::try_from(nonce).map_err(|_| CryptoError::InvalidLength)?;
    Ok((Aes256Gcm::new(&key), nonce))
}

fn seal(key: &[u8], nonce: &[u8], aad: &[u8], msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let (k, n) = aead(key, nonce)?;
    k.encrypt(&n, Payload { msg, aad })
        .map_err(|_| CryptoError::CryptoLibraryError)
}

fn open(key: &[u8], nonce: &[u8], aad: &[u8], msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let (k, n) = aead(key, nonce)?;
    k.decrypt(&n, Payload { msg, aad })
        .map_err(|_| CryptoError::AeadDecryptionError)
}

/// What an HPKE exchange in base mode leads to (RFC 9180 §5.1).
struct Context {
    key: Zeroizing<Vec<u8>>,
    nonce: Zeroizing<Vec<u8>>,
    exporter: Zeroizing<Vec<u8>>,
}

impl Context {
    fn new(shared: &[u8], info: &[u8]) -> Result<Self, CryptoError> {
        let labeled = |salt: &[u8], label: &[u8], ikm: &[u8]| {
            let ikm = Zeroizing::new([&b"HPKE-v1"[..], HPKE_SUITE, label, ikm].concat());
            extract(salt, &ikm)
        };
        let psk_id = labeled(&[], b"psk_id_hash", &[]);
        let info = labeled(&[], b"info_hash", info);
        let context = [&[0u8][..], &psk_id, &info].concat();
        let secret = labeled(shared, b"secret", &[]);
        Ok(Self {
            key: labeled_expand(&secret, b"key", &context, 32)?,
            nonce: labeled_expand(&secret, b"base_nonce", &context, 12)?,
            exporter: labeled_expand(&secret, b"exp", &context, HASH_LEN)?,
        })
    }

    fn export(&self, context: &[u8], len: usize) -> Result<ExporterSecret, CryptoError> {
        Ok(labeled_expand(&self.exporter, b"sec", context, len)?
            .to_vec()
            .into())
    }
}

fn labeled_expand(
    prk: &[u8],
    label: &[u8],
    info: &[u8],
    len: usize,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let n = u16::try_from(len).map_err(|_| CryptoError::HkdfOutputLengthInvalid)?;
    let info = [&n.to_be_bytes()[..], b"HPKE-v1", HPKE_SUITE, label, info].concat();
    expand(prk, &info, len)
}

fn encapsulate(pk: &[u8], m: [u8; 32]) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), CryptoError> {
    let pk = <[u8; 1568]>::try_from(pk).map_err(|_| CryptoError::InvalidPublicKey)?;
    let pk = MlKem1024PublicKey::from(pk);
    if !mlkem1024::validate_public_key(&pk) {
        return Err(CryptoError::InvalidPublicKey);
    }
    let (ct, shared) = mlkem1024::encapsulate(&pk, m);
    Ok((ct.as_slice().to_vec(), Zeroizing::new(shared)))
}

/// Private keys are kept as the 64-byte seed they come from.
fn decapsulate(ct: &[u8], seed: &[u8]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let seed = <[u8; 64]>::try_from(seed).map_err(|_| CryptoError::InvalidLength)?;
    let ct = <[u8; 1568]>::try_from(ct).map_err(|_| CryptoError::HpkeDecryptionError)?;
    let pair = mlkem1024::generate_key_pair(seed);
    let ct = MlKem1024Ciphertext::from(ct);
    Ok(Zeroizing::new(mlkem1024::decapsulate(
        pair.private_key(),
        &ct,
    )))
}

impl<E: Entropy + Send> OpenMlsCrypto for Crypto<E> {
    fn supports(&self, c: Ciphersuite) -> Result<(), CryptoError> {
        if c == SUITE {
            Ok(())
        } else {
            Err(CryptoError::UnsupportedCiphersuite)
        }
    }

    fn supported_ciphersuites(&self) -> Vec<Ciphersuite> {
        vec![SUITE]
    }

    fn hkdf_extract(
        &self,
        h: HashType,
        salt: &[u8],
        ikm: &[u8],
    ) -> Result<SecretVLBytes, CryptoError> {
        sha384(h)?;
        Ok(extract(salt, ikm).to_vec().into())
    }

    fn hmac(&self, h: HashType, key: &[u8], message: &[u8]) -> Result<SecretVLBytes, CryptoError> {
        sha384(h)?;
        let mut m = Hmac::<Sha384>::new_from_slice(key).map_err(|_| CryptoError::InvalidLength)?;
        m.update(message);
        Ok(m.finalize().into_bytes().to_vec().into())
    }

    fn hkdf_expand(
        &self,
        h: HashType,
        prk: &[u8],
        info: &[u8],
        len: usize,
    ) -> Result<SecretVLBytes, CryptoError> {
        sha384(h)?;
        Ok(expand(prk, info, len)?.to_vec().into())
    }

    fn hash(&self, h: HashType, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        sha384(h)?;
        Ok(Sha384::digest(data).to_vec())
    }

    fn aead_encrypt(
        &self,
        alg: AeadType,
        key: &[u8],
        data: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        match alg {
            AeadType::Aes256Gcm => seal(key, nonce, aad, data),
            _ => Err(CryptoError::UnsupportedAeadAlgorithm),
        }
    }

    fn aead_decrypt(
        &self,
        alg: AeadType,
        key: &[u8],
        ct: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        match alg {
            AeadType::Aes256Gcm => open(key, nonce, aad, ct),
            _ => Err(CryptoError::UnsupportedAeadAlgorithm),
        }
    }

    fn signature_key_gen(&self, alg: SignatureScheme) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        ml_dsa(alg)?;
        let seed = self
            .random()
            .map_err(|_| CryptoError::InsufficientRandomness)?;
        let pair = ml_dsa_87::generate_key_pair(*seed);
        Ok((
            pair.signing_key.as_slice().to_vec(),
            pair.verification_key.as_slice().to_vec(),
        ))
    }

    fn verify_signature(
        &self,
        alg: SignatureScheme,
        data: &[u8],
        pk: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        ml_dsa(alg)?;
        let pk = pk.try_into().map_err(|_| CryptoError::InvalidPublicKey)?;
        let sig = signature
            .try_into()
            .map_err(|_| CryptoError::InvalidSignature)?;
        ml_dsa_87::verify(
            &MLDSA87VerificationKey::new(pk),
            data,
            b"",
            &MLDSA87Signature::new(sig),
        )
        .map_err(|_| CryptoError::InvalidSignature)
    }

    fn sign(&self, alg: SignatureScheme, data: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        ml_dsa(alg)?;
        let key = key.try_into().map_err(|_| CryptoError::InvalidLength)?;
        let hedge = self
            .random()
            .map_err(|_| CryptoError::InsufficientRandomness)?;
        ml_dsa_87::sign(&MLDSA87SigningKey::new(key), data, b"", *hedge)
            .map(|s| s.as_slice().to_vec())
            .map_err(|_| CryptoError::SigningError)
    }

    fn hpke_seal(
        &self,
        config: HpkeConfig,
        pk: &[u8],
        info: &[u8],
        aad: &[u8],
        text: &[u8],
    ) -> Result<HpkeCiphertext, CryptoError> {
        suite(&config)?;
        let m = self
            .random()
            .map_err(|_| CryptoError::InsufficientRandomness)?;
        let (enc, shared) = encapsulate(pk, *m)?;
        let c = Context::new(shared.as_slice(), info)?;
        Ok(HpkeCiphertext {
            kem_output: enc.into(),
            ciphertext: seal(&c.key, &c.nonce, aad, text)?.into(),
        })
    }

    fn hpke_open(
        &self,
        config: HpkeConfig,
        input: &HpkeCiphertext,
        sk: &[u8],
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        suite(&config)?;
        let shared = decapsulate(input.kem_output.as_slice(), sk)?;
        let c = Context::new(shared.as_slice(), info)?;
        open(&c.key, &c.nonce, aad, input.ciphertext.as_slice())
            .map_err(|_| CryptoError::HpkeDecryptionError)
    }

    fn hpke_setup_sender_and_export(
        &self,
        config: HpkeConfig,
        pk: &[u8],
        info: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<(KemOutput, ExporterSecret), CryptoError> {
        suite(&config)?;
        let m = self
            .random()
            .map_err(|_| CryptoError::InsufficientRandomness)?;
        let (enc, shared) = encapsulate(pk, *m)?;
        let c = Context::new(shared.as_slice(), info)?;
        Ok((enc, c.export(context, len)?))
    }

    fn hpke_setup_receiver_and_export(
        &self,
        config: HpkeConfig,
        enc: &[u8],
        sk: &[u8],
        info: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<ExporterSecret, CryptoError> {
        suite(&config)?;
        let shared = decapsulate(enc, sk)?;
        Context::new(shared.as_slice(), info)?.export(context, len)
    }

    fn derive_hpke_keypair(
        &self,
        config: HpkeConfig,
        ikm: &[u8],
    ) -> Result<HpkeKeyPair, CryptoError> {
        suite(&config)?;
        let seed = Zeroizing::new(libcrux_sha3::shake256::<64>(ikm));
        let pair = mlkem1024::generate_key_pair(*seed);
        Ok(HpkeKeyPair {
            private: seed.to_vec().into(),
            public: pair.public_key().as_slice().to_vec(),
        })
    }
}
