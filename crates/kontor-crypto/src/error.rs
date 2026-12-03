//! Errors.

use core::fmt;
use kontor_caps::EntropyError;

/// A cryptographic operation failed. Variants say what failed, never why in
/// terms of secret data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// Randomness could not be drawn.
    Entropy(EntropyError),
    /// Decryption failed: wrong key, wrong associated data, or tampering.
    Decrypt,
    /// A signature did not verify.
    BadSignature,
    /// Data was produced under a different cipher suite.
    WrongSuite,
    /// A key or ciphertext encoding is invalid.
    Malformed,
    /// Signing failed; retry with fresh randomness.
    Signing,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Entropy(e) => write!(f, "entropy: {e}"),
            Self::Decrypt => f.write_str("decryption failed"),
            Self::BadSignature => f.write_str("signature did not verify"),
            Self::WrongSuite => f.write_str("wrong cipher suite"),
            Self::Malformed => f.write_str("malformed key or ciphertext"),
            Self::Signing => f.write_str("signing failed"),
        }
    }
}

impl core::error::Error for CryptoError {}
