//! Passes to read without saying who one is (D-229).

use kontor_caps::Entropy;

use crate::{CipherSuite, CryptoError, Label, Secret32, hash};

/// Lets whoever has it read for a while.
pub struct Pass(Secret32);

impl Pass {
    /// A pass that does nothing until an admin issues it.
    pub fn generate<E: Entropy>(entropy: &mut E) -> Result<Self, CryptoError> {
        Ok(Self(Secret32::generate(entropy)?))
    }

    /// A pass as it was kept or sent.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Secret32::from_bytes(bytes))
    }

    /// The pass, to keep or to send. It is secret.
    pub const fn to_bytes(&self) -> &[u8; 32] {
        self.0.expose()
    }

    /// What the log says of it.
    pub fn id<S: CipherSuite>(&self) -> S::Digest {
        hash::<S>(Label::Pass, &[self.0.expose()])
    }
}
