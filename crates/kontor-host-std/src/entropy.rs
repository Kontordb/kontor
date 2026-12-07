//! The operating system's random source.

#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io::Read as _;

use kontor_caps::{Entropy, EntropyError};

/// Randomness from `/dev/urandom`: Linux does not wait for its pool to be
/// seeded before answering; it is seeded early in boot. On Windows,
/// `ProcessPrng`, through `getrandom`.
pub struct OsEntropy {
    #[cfg(unix)]
    source: File,
}

#[cfg(windows)]
impl OsEntropy {
    /// Opens the OS random source.
    pub fn open() -> Result<Self, EntropyError> {
        Ok(Self {})
    }
}

#[cfg(windows)]
impl Entropy for OsEntropy {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), EntropyError> {
        getrandom::fill(buf).map_err(|_| EntropyError::Unavailable)
    }
}

#[cfg(unix)]
impl OsEntropy {
    /// Opens the OS random source.
    #[expect(
        clippy::disallowed_methods,
        reason = "this module implements the Entropy capability (D-66)"
    )]
    pub fn open() -> Result<Self, EntropyError> {
        File::open("/dev/urandom")
            .map(|source| Self { source })
            .map_err(|_| EntropyError::Unavailable)
    }
}

#[cfg(unix)]
impl Entropy for OsEntropy {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), EntropyError> {
        self.source
            .read_exact(buf)
            .map_err(|_| EntropyError::Unavailable)
    }
}
