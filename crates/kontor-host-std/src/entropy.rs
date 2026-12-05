//! The operating system's random source.

use std::fs::File;
use std::io::Read as _;

use kontor_caps::{Entropy, EntropyError};

/// Randomness from `/dev/urandom`. Linux does not wait for its pool to be
/// seeded before answering; it is seeded early in boot.
pub struct OsEntropy {
    source: File,
}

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

impl Entropy for OsEntropy {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), EntropyError> {
        self.source
            .read_exact(buf)
            .map_err(|_| EntropyError::Unavailable)
    }
}
