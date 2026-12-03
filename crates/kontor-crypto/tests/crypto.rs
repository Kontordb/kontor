//! Behaviour of the public API across all three suites.

#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test-only crate: a panic is a test failure (D-76); indices are fixed"
)]

use kontor_crypto::{
    CipherSuite, CryptoError, EpochKey, SigContext, SubjectSecret, V1Aes, V1Chacha, V1Fips,
    commitment, kem, sig, siv,
};
use kontor_sim::{SimEntropy, SimRng};
use kontor_types::PartitionId;

fn entropy(seed: u64) -> SimEntropy {
    SimEntropy::new(SimRng::from_seed(seed))
}

const P1: PartitionId = PartitionId::from_bytes([1; 16]);
const P2: PartitionId = PartitionId::from_bytes([2; 16]);

fn siv_behaviour<S: CipherSuite>() {
    let mut e = entropy(1);
    let epoch = EpochKey::<S>::generate(&mut e).unwrap();
    let key = epoch.entry_key(P1);

    let a = siv::seal(&key, b"ad", b"value").unwrap();
    assert_eq!(siv::open(&key, b"ad", &a).unwrap(), b"value");
    // Deterministic: identical inputs give identical ciphertexts (D-179).
    assert_eq!(siv::seal(&key, b"ad", b"value").unwrap(), a);
    assert_ne!(siv::seal(&key, b"ad", b"other").unwrap().siv(), a.siv());

    assert_eq!(siv::open(&key, b"other ad", &a), Err(CryptoError::Decrypt));
    assert_eq!(
        siv::open(&epoch.entry_key(P2), b"ad", &a),
        Err(CryptoError::Decrypt)
    );

    let mut ct = a.ciphertext().to_vec();
    ct[0] ^= 1;
    let tampered = siv::SivCiphertext::<S>::from_parts(*a.siv(), ct);
    assert_eq!(siv::open(&key, b"ad", &tampered), Err(CryptoError::Decrypt));

    let mut stored_siv = *a.siv();
    stored_siv[0] ^= 1;
    let tampered = siv::SivCiphertext::<S>::from_parts(stored_siv, a.ciphertext().to_vec());
    assert_eq!(siv::open(&key, b"ad", &tampered), Err(CryptoError::Decrypt));

    // Structure and entry keys differ, and a subject key differs from both.
    let structure = epoch.structure_key(P1);
    assert_eq!(siv::open(&structure, b"ad", &a), Err(CryptoError::Decrypt));
    let subject = SubjectSecret::<S>::generate(&mut e).unwrap();
    let subject_key = key.for_subject(&subject);
    assert!(!subject_key.ct_eq(&key));
    let b = siv::seal(&subject_key, b"ad", b"value").unwrap();
    assert_eq!(siv::open(&key, b"ad", &b), Err(CryptoError::Decrypt));
    assert_eq!(siv::open(&subject_key, b"ad", &b).unwrap(), b"value");
}

#[test]
fn siv_chacha() {
    siv_behaviour::<V1Chacha>();
}

#[test]
fn siv_aes() {
    siv_behaviour::<V1Aes>();
}

#[test]
fn siv_fips() {
    siv_behaviour::<V1Fips>();
}

fn sig_behaviour<S: CipherSuite>() {
    let mut e = entropy(2);
    let key = sig::generate::<S, _>(&mut e).unwrap();
    let vk = key.verifying_key();
    let s = key.sign(&mut e, SigContext::Txn, b"msg").unwrap();
    vk.verify(SigContext::Txn, b"msg", &s).unwrap();

    assert_eq!(
        vk.verify(SigContext::Grant, b"msg", &s),
        Err(CryptoError::BadSignature)
    );
    assert_eq!(
        vk.verify(SigContext::Txn, b"msh", &s),
        Err(CryptoError::BadSignature)
    );

    // Either component failing fails the whole signature.
    for at in [10, 2 + 64 + 100] {
        let mut bytes = s.to_bytes();
        bytes[at] ^= 1;
        let bad = sig::Signature::<S>::from_bytes(&bytes).unwrap();
        assert_eq!(
            vk.verify(SigContext::Txn, b"msg", &bad),
            Err(CryptoError::BadSignature)
        );
    }

    let other = sig::generate::<S, _>(&mut e).unwrap().verifying_key();
    assert_eq!(
        other.verify(SigContext::Txn, b"msg", &s),
        Err(CryptoError::BadSignature)
    );

    let parsed = sig::VerifyingKey::<S>::from_bytes(&vk.to_bytes()).unwrap();
    parsed.verify(SigContext::Txn, b"msg", &s).unwrap();
}

#[test]
fn sig_chacha() {
    sig_behaviour::<V1Chacha>();
}

#[test]
fn sig_aes() {
    sig_behaviour::<V1Aes>();
}

#[test]
fn sig_fips() {
    sig_behaviour::<V1Fips>();
}

#[test]
fn signature_is_bound_to_its_suite() {
    let mut e = entropy(3);
    let key = sig::generate::<V1Chacha, _>(&mut e).unwrap();
    let s = key.sign(&mut e, SigContext::Root, b"m").unwrap();
    // Relabelled as another suite: rejected on parse.
    assert!(matches!(
        sig::Signature::<V1Aes>::from_bytes(&s.to_bytes()),
        Err(CryptoError::WrongSuite)
    ));
    // Same keys under another suite: the suite ID is signed, so it fails.
    let vk_bytes = key.verifying_key().to_bytes();
    let vk_aes = sig::VerifyingKey::<V1Aes>::from_bytes(&vk_bytes).unwrap();
    let mut bytes = s.to_bytes();
    bytes[1] = 2;
    let relabelled = sig::Signature::<V1Aes>::from_bytes(&bytes).unwrap();
    assert_eq!(
        vk_aes.verify(SigContext::Root, b"m", &relabelled),
        Err(CryptoError::BadSignature)
    );
}

#[test]
fn weak_ed25519_key_is_rejected() {
    let mut bytes = [0u8; sig::VERIFYING_KEY_LEN];
    bytes[0] = 1; // the identity point: small order
    assert!(matches!(
        sig::VerifyingKey::<V1Chacha>::from_bytes(&bytes),
        Err(CryptoError::Malformed)
    ));
}

#[test]
fn kem_round_trip_and_implicit_rejection() {
    let mut e = entropy(4);
    let (dk, ek) = kem::generate(&mut e).unwrap();
    let ek = kem::EncapsKey::from_bytes(&ek.to_bytes()).unwrap();
    let (ct, ss) = ek.encapsulate(&mut e).unwrap();
    assert!(dk.decapsulate(&ct).ct_eq(&ss));
    let mut bytes = ct.to_bytes();
    bytes[0] ^= 1;
    assert!(
        !dk.decapsulate(&kem::KemCiphertext::from_bytes(&bytes))
            .ct_eq(&ss)
    );
    assert!(matches!(
        kem::EncapsKey::from_bytes(&[0xff; kem::ENCAPS_KEY_LEN]),
        Err(CryptoError::Malformed)
    ));
}

#[test]
fn commitments_hide_and_bind() {
    let a = commitment::<V1Chacha>(b"row", &[1; 32]);
    assert_eq!(a, commitment::<V1Chacha>(b"row", &[1; 32]));
    assert_ne!(a, commitment::<V1Chacha>(b"row", &[2; 32]));
    assert_ne!(a, commitment::<V1Chacha>(b"rox", &[1; 32]));
    assert_eq!(commitment::<V1Fips>(b"row", &[1; 32]).len(), 48);
}
