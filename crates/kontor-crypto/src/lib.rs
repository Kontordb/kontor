//! Kontor's cipher suites (spec docs 09 and 14).
//!
//! | | [`V1Chacha`] `0x0001` | [`V1Aes`] `0x0002` | [`V1Fips`] `0x0003` |
//! |---|---|---|---|
//! | KEM | ML-KEM-1024 | ML-KEM-1024 | ML-KEM-1024 |
//! | Signature | Ed25519 + ML-DSA-65 | Ed25519 + ML-DSA-65 | Ed25519 + ML-DSA-65 |
//! | AEAD | XChaCha20-Poly1305 | AES-256-GCM-SIV | AES-256-GCM |
//! | Hash | BLAKE3 | BLAKE3 | SHA-384 |
//! | KDF | BLAKE3 `derive_key` | BLAKE3 `derive_key` | HKDF-SHA-384 |
//! | PRF | BLAKE3 keyed | BLAKE3 keyed | HMAC-SHA-384, truncated |
//!
//! Keys and ciphertexts carry their suite in their type, so suites cannot
//! be mixed (D-72). Secrets are never `Clone` or `Debug`, are zeroized on
//! drop, and are compared in constant time (D-43, spec doc 08 §5.4). All
//! randomness comes from the [`Entropy`](kontor_caps::Entropy) capability
//! (D-66, D-99). See `CONSTANT_TIME.md` for the constant-time review.
//!
//! ```
//! use kontor_crypto::{EpochKey, SigContext, V1Chacha, siv, sig};
//! use kontor_types::PartitionId;
//! # use kontor_caps::{Entropy, EntropyError};
//! # struct Counter(u8);
//! # impl Entropy for Counter {
//! #     fn fill(&mut self, buf: &mut [u8]) -> Result<(), EntropyError> {
//! #         for b in buf { self.0 = self.0.wrapping_add(1); *b = self.0; }
//! #         Ok(())
//! #     }
//! # }
//! # let mut entropy = Counter(0);
//!
//! let epoch = EpochKey::<V1Chacha>::generate(&mut entropy)?;
//! let entries = epoch.entry_key(PartitionId::from_bytes([7; 16]));
//! let sealed = siv::seal(&entries, b"associated data", b"row value")?;
//! assert_eq!(siv::open(&entries, b"associated data", &sealed)?, b"row value");
//!
//! let author = sig::generate::<V1Chacha, _>(&mut entropy)?;
//! let signature = author.sign(&mut entropy, SigContext::Txn, b"statement")?;
//! author.verifying_key().verify(SigContext::Txn, b"statement", &signature)?;
//! # Ok::<(), kontor_crypto::CryptoError>(())
//! ```

#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod encode;
mod error;
pub mod kem;
mod keys;
mod label;
pub mod merkle;
mod pass;
mod recovery;
mod secret;
pub mod sig;
pub mod siv;
mod suite;

#[cfg(test)]
mod kat;

pub use error::CryptoError;
pub use keys::{
    Blind, BlindingKey, EntryKey, EpochKey, RekeySecret, SivKey, StructureKey, SubjectSecret,
    WrapKey, Wrappable, commitment,
};
pub use label::{Label, SigContext};
pub use pass::Pass;
pub use recovery::HolderKey;
pub use secret::Secret32;
pub use suite::{CipherSuite, DigestBytes, SuiteId, SuiteIdError, V1Aes, V1Chacha, V1Fips, hash};
