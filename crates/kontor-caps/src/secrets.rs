//! Secrets that outlast the program.

use alloc::vec::Vec;

use crate::IoError;

/// Keeps a device's secrets between runs: a keychain, a secure element, or a
/// file that only its user can read. What was replaced should be beyond
/// recovery, as far as the device allows.
pub trait SecretStore {
    /// What was stored last. Empty at first.
    fn load(&mut self) -> Result<Vec<u8>, IoError>;

    /// Replaces what is stored, as a whole and durably.
    fn replace(&mut self, secrets: &[u8]) -> Result<(), IoError>;
}
