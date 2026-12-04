# Constant-time review checklist

All cryptographic and key-handling code is constant-time (D-43). This
checklist records, for every operation in `kontor-crypto` that touches
secret data, why its timing does not depend on secrets. Review it whenever
this crate or a pinned primitive changes, and before each external review
(spec doc 07).

## Kontor's own code

| Operation | Secret inputs | Constant-time because |
|-----------|---------------|-----------------------|
| `Secret32::ct_eq`, key `ct_eq` | both keys | `subtle::ConstantTimeEq` over the full 32 bytes |
| `siv::open` synthetic-IV check | recomputed IV | `subtle::ConstantTimeEq`; the only branch is on its result, after the full comparison |
| `siv::open` AEAD failure | key, plaintext | The branch is on the AEAD's accept/reject result, which is public: the attacker supplied the ciphertext |
| Input encoding (`encode`) | key material, plaintext | Branches and loops depend only on lengths and part counts, which are public |
| Key derivations (`EpochKey::structure_key`, `entry_key`, `EntryKey::for_subject`) | keys | Straight-line KDF calls; no branches on key bytes |
| Hybrid signature verification | none (public keys and signatures) | Not secret-dependent. Both components are always evaluated before the result is combined |
| Signing | signing keys, hedging randomness | Delegated to the primitives below |
| KEM decapsulation | decapsulation key | Delegated; implicit rejection means no secret-dependent error path in Kontor code |
| Splitting and combining recovery keys (`WrapKey::split`, `combine`) | key, shares | GF(256) multiplication by shifts and masks; which shares take part is public |
| Recovery codes (`HolderKey::generate`, `from_code`) | the secret behind the code | Each digit is compared with all 32 by `subtle`. Whether a code is valid is public, and so is where it has dashes |
| `WrapKey::reveal` | a key-tree root | Copies it, for the device's secure storage only |

Kontor code never indexes a table by a secret value, never branches on a
secret byte, and never returns early from a comparison of secrets.

## Primitives (delegated)

| Primitive | Crate | Constant-time claim to verify |
|-----------|-------|-------------------------------|
| ML-KEM-1024 | `libcrux-ml-kem` 0.0.12, portable | Secret independence is part of libcrux's hax/F* verification scope and its `check-secret-independence` feature; confirm the scope covers the portable backend (spec doc 09 §8 notes the disputed parts) |
| ML-DSA-65 | `libcrux-ml-dsa` 0.0.12, portable | As for ML-KEM; the signing loop's iteration count varies by design, and FIPS 204 treats it as non-secret |
| Ed25519 | `ed25519-dalek` 3.0 / `curve25519-dalek` 5.1 | Constant-time scalar multiplication; `fiat-crypto` field arithmetic |
| XChaCha20-Poly1305 | `chacha20poly1305` 0.11 | ARX cipher; constant-time tag comparison |
| AES-256-GCM-SIV, AES-256-GCM | `aes-gcm-siv` 0.12, `aes-gcm` 0.11, `aes` 0.9 | AES-NI or the fixsliced software AES, both constant-time; constant-time tag comparison |
| BLAKE3 | `blake3` 1.8, `pure` | No secret-dependent branches or table lookups |
| SHA-384, HMAC, HKDF | `sha2` 0.11, `hmac` 0.13, `hkdf` 0.13 | No secret-dependent branches or table lookups |

## Open items

- [ ] Run the libcrux `check-secret-independence` build in CI (nightly).
- [ ] Add a dudect-style timing test for `siv::open` and decapsulation.
- [ ] Confirm the software AES fallback is the fixsliced implementation on
      every target without AES instructions (`thumbv7em`, `wasm32`).
