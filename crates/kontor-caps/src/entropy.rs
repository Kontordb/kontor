//! Randomness (spec doc 11 §2.2).

use core::fmt;

/// Randomness could not be produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntropyError {
    /// The source failed.
    Unavailable,
    /// The capability was revoked (D-112).
    Revoked,
}

impl fmt::Display for EntropyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unavailable => "entropy source unavailable",
            Self::Revoked => "entropy capability revoked",
        })
    }
}

impl core::error::Error for EntropyError {}

/// A source of random bytes.
///
/// The host seeds a CSPRNG from the OS once, at the composition root; the
/// simulator seeds one from the run's seed. All key generation, salts, and
/// signature hedging draw from here (D-99).
///
/// ```
/// use kontor_caps::{Entropy, EntropyError};
///
/// fn nonce<E: Entropy>(entropy: &mut E) -> Result<[u8; 24], EntropyError> {
///     let mut out = [0u8; 24];
///     entropy.fill(&mut out)?;
///     Ok(out)
/// }
/// ```
pub trait Entropy {
    /// Fills `buf` with random bytes.
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), EntropyError>;
}
