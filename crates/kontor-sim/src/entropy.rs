//! Deterministic entropy.

use kontor_caps::{Entropy, EntropyError};

use crate::SimRng;

/// Entropy drawn from the run's seed, so key generation replays exactly.
/// Not secret: simulated keys are for testing only.
#[derive(Debug)]
pub struct SimEntropy {
    rng: SimRng,
}

impl SimEntropy {
    /// Entropy drawing from `rng`.
    pub const fn new(rng: SimRng) -> Self {
        Self { rng }
    }
}

impl Entropy for SimEntropy {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), EntropyError> {
        self.rng.fill(buf);
        Ok(())
    }
}
