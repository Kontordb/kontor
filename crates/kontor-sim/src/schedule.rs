//! Seeded task scheduling.

use kontor_caps::TaskId;
use kontor_exec::Schedule;

use crate::SimRng;

/// Picks a uniformly random ready task, so each seed explores a different
/// interleaving and replays it exactly.
#[derive(Debug)]
pub struct SeededSchedule {
    rng: SimRng,
}

impl SeededSchedule {
    /// A schedule drawing from `rng`.
    pub const fn new(rng: SimRng) -> Self {
        Self { rng }
    }
}

impl Schedule for SeededSchedule {
    fn pick(&mut self, ready: &[TaskId]) -> usize {
        self.rng.index(ready.len())
    }
}
