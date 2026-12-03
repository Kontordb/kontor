//! Known-answer tests (spec doc 13 §3 item 6).
//!
//! Wycheproof and NIST ACVP vectors check that each primitive is wired to
//! the right algorithm and parameters; independent golden values check
//! Kontor's own encodings. Vector provenance: `tests/vectors/README.md`.

use alloc::string::String;
use alloc::vec::Vec;
use serde_json::Value;
use std::format;

use crate::suite::{IN, Primitives, raw_hkdf_sha384, raw_hmac_sha384};
use crate::{Label, V1Aes, V1Chacha, V1Fips};

macro_rules! vectors {
    ($file:literal) => {
        serde_json::from_str::<Value>(include_str!(concat!("../tests/vectors/", $file))).unwrap()
    };
}

fn hex(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i.saturating_add(2)).unwrap(), 16).unwrap())
        .collect()
}

fn hex_str(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn tests(doc: &Value) -> Vec<(&Value, &Value)> {
    let all: Vec<_> = doc["testGroups"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|g| g["tests"].as_array().unwrap().iter().map(move |t| (g, t)))
        .collect();
    assert!(all.len() >= 5, "vector file has only {} cases", all.len());
    all
}

/// Wycheproof AEAD vectors through a suite's AEAD.
fn wycheproof_aead<S: Primitives>(doc: &Value) -> usize {
    let mut checked: usize = 0;
    for (_, t) in tests(doc) {
        let id = &t["tcId"];
        let key: [u8; 32] = hex(&t["key"]).try_into().unwrap();
        let (iv, aad, msg) = (hex(&t["iv"]), hex(&t["aad"]), hex(&t["msg"]));
        let mut sealed = hex(&t["ct"]);
        sealed.extend(hex(&t["tag"]));
        let opened = S::open(IN, &key, &iv, &aad, &sealed);
        match t["result"].as_str().unwrap() {
            "valid" => {
                assert_eq!(
                    S::seal(IN, &key, &iv, &aad, &msg).unwrap(),
                    sealed,
                    "tc {id}"
                );
                assert_eq!(opened.unwrap(), msg, "tc {id}");
            }
            "invalid" => assert!(opened.is_err(), "tc {id} accepted"),
            _ => {}
        }
        checked = checked.saturating_add(1);
    }
    checked
}

#[test]
fn xchacha20_poly1305_wycheproof() {
    assert!(wycheproof_aead::<V1Chacha>(&vectors!("xchacha20_poly1305_test.json")) > 100);
}

#[test]
fn aes_256_gcm_siv_wycheproof() {
    assert!(wycheproof_aead::<V1Aes>(&vectors!("aes_gcm_siv_test.json")) > 50);
}

#[test]
fn aes_256_gcm_wycheproof() {
    assert!(wycheproof_aead::<V1Fips>(&vectors!("aes_gcm_test.json")) > 50);
}

#[test]
fn hmac_sha384_wycheproof() {
    let doc = vectors!("hmac_sha384_test.json");
    for (g, t) in tests(&doc) {
        let tag_bytes =
            usize::try_from(g["tagSize"].as_u64().unwrap().checked_div(8).unwrap()).unwrap();
        let full = raw_hmac_sha384(&hex(&t["key"]), &hex(&t["msg"]));
        let matches = full.get(..tag_bytes) == Some(hex(&t["tag"]).as_slice());
        match t["result"].as_str().unwrap() {
            "valid" => assert!(matches, "tc {}", t["tcId"]),
            "invalid" => assert!(!matches, "tc {}", t["tcId"]),
            _ => {}
        }
    }
}

#[test]
fn hkdf_sha384_wycheproof() {
    let doc = vectors!("hkdf_sha384_test.json");
    for (_, t) in tests(&doc) {
        let size = usize::try_from(t["size"].as_u64().unwrap()).unwrap();
        let mut out = alloc::vec![0u8; size];
        let ok = raw_hkdf_sha384(
            &hex(&t["ikm"]),
            &hex(&t["salt"]),
            &hex(&t["info"]),
            &mut out,
        );
        match t["result"].as_str().unwrap() {
            "valid" => assert_eq!((ok, out), (Some(()), hex(&t["okm"])), "tc {}", t["tcId"]),
            "invalid" => assert!(ok.is_none(), "tc {}", t["tcId"]),
            _ => {}
        }
    }
}

#[test]
fn ed25519_wycheproof_strict() {
    let doc = vectors!("ed25519_test.json");
    for (g, t) in tests(&doc) {
        let ok = crate::sig::ed25519_verify_raw(
            &hex(g.get("publicKey").and_then(|k| k.get("pk")).unwrap()),
            &hex(&t["msg"]),
            &hex(&t["sig"]),
        );
        match t["result"].as_str().unwrap() {
            "valid" => assert!(ok, "tc {}", t["tcId"]),
            "invalid" => assert!(!ok, "tc {}", t["tcId"]),
            _ => {}
        }
    }
}

#[test]
fn blake3_official_vectors() {
    let doc = vectors!("blake3_test_vectors.json");
    let key: [u8; 32] = doc
        .get("key")
        .unwrap()
        .as_str()
        .unwrap()
        .as_bytes()
        .try_into()
        .unwrap();
    let context = doc.get("context_string").unwrap().as_str().unwrap();
    for case in doc.get("cases").unwrap().as_array().unwrap() {
        let len = usize::try_from(case["input_len"].as_u64().unwrap()).unwrap();
        let input: Vec<u8> = (0..len)
            .map(|i| u8::try_from(i.checked_rem(251).unwrap()).unwrap())
            .collect();
        let first32 = |v: &Value| hex(v).get(..32).unwrap().to_vec();
        assert_eq!(
            blake3::hash(&input).as_bytes().to_vec(),
            first32(&case["hash"])
        );
        assert_eq!(
            blake3::keyed_hash(&key, &input).as_bytes().to_vec(),
            first32(&case["keyed_hash"])
        );
        assert_eq!(
            blake3::derive_key(context, &input).to_vec(),
            first32(&case["derive_key"])
        );
    }
}

#[test]
fn ml_kem_1024_acvp_keygen() {
    let doc = vectors!("acvp_ml_kem_1024_keygen.json");
    for (_, t) in tests(&doc) {
        let mut seed = hex(&t["d"]);
        seed.extend(hex(&t["z"]));
        let (dk, ek) = crate::kem::generate_from_seed(seed.try_into().unwrap());
        assert_eq!(ek.to_bytes().to_vec(), hex(&t["ek"]), "tc {}", t["tcId"]);
        assert_eq!(
            dk.to_bytes_for_test(),
            hex(&t["dk"]).as_slice(),
            "tc {}",
            t["tcId"]
        );
    }
}

#[test]
fn ml_kem_1024_acvp_encap_decap() {
    use crate::kem::{DecapsKey, EncapsKey, KemCiphertext};
    let doc = vectors!("acvp_ml_kem_1024_encap_decap.json");
    let (mut encaps, mut decaps, mut checks) = (0usize, 0usize, 0usize);
    for (g, t) in tests(&doc) {
        match g["function"].as_str().unwrap() {
            "encapsulation" => {
                let ek = EncapsKey::from_bytes(&hex(&t["ek"]).try_into().unwrap()).unwrap();
                let (c, k) = ek.encapsulate_with(hex(&t["m"]).try_into().unwrap());
                assert_eq!(c.to_bytes().to_vec(), hex(&t["c"]));
                assert_eq!(k.expose().to_vec(), hex(&t["k"]));
                encaps = encaps.saturating_add(1);
            }
            "decapsulation" => {
                let dk = DecapsKey::from_bytes_for_test(&hex(&t["dk"]).try_into().unwrap());
                let c = KemCiphertext::from_bytes(&hex(&t["c"]).try_into().unwrap());
                let k = dk.decapsulate(&c);
                assert_eq!(k.expose().to_vec(), hex(&t["k"]), "tc {}", t["tcId"]);
                decaps = decaps.saturating_add(1);
            }
            "encapsulationKeyCheck" => {
                let ek = hex(&t["ek"]);
                let ok = <[u8; 1568]>::try_from(ek.as_slice())
                    .is_ok_and(|ek| EncapsKey::check_for_test(&ek));
                assert_eq!(ok, t["testPassed"].as_bool().unwrap(), "tc {}", t["tcId"]);
                checks = checks.saturating_add(1);
            }
            other => panic!("unexpected function {other}"),
        }
    }
    assert!(encaps > 0 && decaps > 0 && checks > 0);
}

#[test]
fn ml_dsa_65_acvp_keygen() {
    let doc = vectors!("acvp_ml_dsa_65_keygen.json");
    for (_, t) in tests(&doc) {
        let (pk, sk) = crate::sig::ml_dsa_keygen_raw(hex(&t["seed"]).try_into().unwrap());
        assert_eq!(pk, hex(&t["pk"]), "tc {}", t["tcId"]);
        assert_eq!(sk, hex(&t["sk"]), "tc {}", t["tcId"]);
    }
}

#[test]
fn ml_dsa_65_acvp_sigver() {
    let doc = vectors!("acvp_ml_dsa_65_sigver.json");
    for (_, t) in tests(&doc) {
        let pk = hex(&t["pk"]).try_into().unwrap();
        let ok = <[u8; 3309]>::try_from(hex(&t["signature"]).as_slice()).is_ok_and(|sig| {
            crate::sig::ml_dsa_verify_raw(&pk, &hex(&t["message"]), &hex(&t["context"]), &sig)
        });
        assert_eq!(ok, t["testPassed"].as_bool().unwrap(), "tc {}", t["tcId"]);
    }
}

/// Kontor's encodings under the FIPS suite, against values computed
/// independently with Python's `hashlib` and `hmac`.
#[test]
fn fips_suite_encodings_match_independent_values() {
    let blind = [0x11u8; 32];
    assert_eq!(
        hex_str(&V1Fips::hash(IN, Label::Commit, &[b"record", &blind])),
        "42e58f5283f1aeade4c9c0ab2fd3fbe7823295a7415df0c97aacbbd65393e99b\
         dfe093afe3e737eb5c9cf4242dc471c3"
    );
    assert_eq!(
        hex_str(&V1Fips::prf(IN, &[0x22; 32], Label::Siv, &[b"ad", b"pt"])),
        "cdf625b83af2468ea782c3bfb232a4159495e7798afc057306f4ffc521deed8a"
    );
    let mut out = [0u8; 32];
    V1Fips::kdf(
        IN,
        &[&[0x33; 32]],
        Label::Structure,
        &[&[7u8; 16]],
        &mut out,
    );
    assert_eq!(
        hex_str(&out),
        "e8affb8bacd8cc3a6176aa66aa88dd30f634e8f1f35079a196ec271f67b836ac"
    );
    V1Fips::kdf(
        IN,
        &[&[0x33; 32], &[0x44; 32]],
        Label::EntrySubject,
        &[],
        &mut out,
    );
    assert_eq!(
        hex_str(&out),
        "0fdc490607b9304cd09bca37adbde447ba5515cbb5fada8c0eb9ddcdae197608"
    );
    let mut iv = [0u8; 12];
    V1Fips::kdf(
        IN,
        &[&[0x33; 32]],
        Label::SivIv,
        &[b"ad", &[0x55; 32]],
        &mut iv,
    );
    assert_eq!(hex_str(&iv), "510a28e0c9c0341635b41bcc");
}

/// Kontor's encodings under the BLAKE3 suites, built by hand against the
/// (separately vector-tested) BLAKE3 crate.
#[test]
fn blake3_suite_encodings_match_layout() {
    let len = |n: u64| n.to_be_bytes();
    let mut expected = Vec::new();
    expected.extend(len(16));
    expected.extend(b"kontor/v1/commit");
    expected.extend(len(6));
    expected.extend(b"record");
    expected.extend(len(32));
    expected.extend([0x11u8; 32]);
    assert_eq!(
        V1Chacha::hash(IN, Label::Commit, &[b"record", &[0x11; 32]]),
        *blake3::hash(&expected).as_bytes()
    );
    assert_eq!(
        V1Aes::prf(IN, &[0x22; 32], Label::Commit, &[b"record", &[0x11; 32]]),
        *blake3::keyed_hash(&[0x22; 32], &expected).as_bytes()
    );

    let mut material = Vec::new();
    material.extend(len(1));
    material.extend([0x33u8; 32]);
    material.extend(len(0));
    material.extend(len(16));
    material.extend([7u8; 16]);
    let mut out = [0u8; 32];
    V1Chacha::kdf(
        IN,
        &[&[0x33; 32]],
        Label::Structure,
        &[&[7u8; 16]],
        &mut out,
    );
    assert_eq!(out, blake3::derive_key("kontor/v1/structure", &material));
}
