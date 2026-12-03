# Test vectors

Known-answer vectors for the primitives behind Kontor's cipher suites
(spec doc 13 §3 item 6), trimmed to the parameter sets Kontor uses.

| File | Source | Kept |
|------|--------|------|
| `xchacha20_poly1305_test.json` | Wycheproof | all |
| `aes_gcm_siv_test.json` | Wycheproof | 256-bit keys |
| `aes_gcm_test.json` | Wycheproof | 256-bit keys, 96-bit IVs |
| `hmac_sha384_test.json` | Wycheproof | all |
| `hkdf_sha384_test.json` | Wycheproof | all |
| `ed25519_test.json` | Wycheproof | all (key encodings other than raw dropped) |
| `blake3_test_vectors.json` | BLAKE3 reference | all |
| `acvp_ml_kem_1024_keygen.json` | NIST ACVP `ML-KEM-keyGen-FIPS203` | ML-KEM-1024, first 10 |
| `acvp_ml_kem_1024_encap_decap.json` | NIST ACVP `ML-KEM-encapDecap-FIPS203` | ML-KEM-1024 encapsulation, decapsulation, and encapsulation-key checks, first 10 each |
| `acvp_ml_dsa_65_keygen.json` | NIST ACVP `ML-DSA-keyGen-FIPS204` | ML-DSA-65, first 10 |
| `acvp_ml_dsa_65_sigver.json` | NIST ACVP `ML-DSA-sigVer-FIPS204` | ML-DSA-65, external interface, pure |

Sources, fetched 2026-12-02:

- Wycheproof: <https://github.com/C2SP/wycheproof>, `testvectors_v1/`,
  commit `c0cfeee06548`.
- ACVP: <https://github.com/usnistgov/ACVP-Server>,
  `gen-val/json-files/*/internalProjection.json`, commit `c719d09ba78c`.
- BLAKE3: <https://github.com/BLAKE3-team/BLAKE3>,
  `test_vectors/test_vectors.json`, commit `3d2992d47ca4`.

Licenses: Wycheproof vectors are Apache-2.0; ACVP vectors are NIST works
not subject to copyright in the US; BLAKE3 vectors are CC0-1.0 or
Apache-2.0.
