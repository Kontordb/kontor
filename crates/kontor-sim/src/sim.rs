//! The simulation world.

use alloc::rc::Rc;
use alloc::string::String;
use core::cell::Cell;
use core::future::Future;
use core::ops::Range;

use kontor_caps::{Share, SpawnError, Spawner, TaskId};
use kontor_exec::{ExecSpawner, Executor, Step};
use kontor_types::PageSize;

use crate::{
    DiskFaults, NetFaults, SeededSchedule, SimClock, SimDisk, SimEntropy, SimLink, SimRng,
};

/// How a simulated run ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome<T> {
    /// The main task finished with this output.
    Completed(T),
    /// Every task was blocked and no timer was pending: a deadlock or a
    /// lost wakeup.
    Stuck,
    /// The step limit ran out first: a livelock or a very long run.
    StepLimit,
}

impl<T> Outcome<T> {
    /// The main task's output, if it finished.
    pub fn completed(self) -> Option<T> {
        match self {
            Self::Completed(v) => Some(v),
            Self::Stuck | Self::StepLimit => None,
        }
    }
}

/// One seeded simulation: executor, schedule, clock, and the random
/// streams its capabilities draw from.
pub struct Sim {
    seed: u64,
    rng: SimRng,
    exec: Executor<SeededSchedule>,
    clock: SimClock,
    trace: u64,
    step_limit: u64,
}

/// FNV-1a offset basis and prime.
const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

impl Sim {
    /// A simulation determined entirely by `seed`.
    pub fn new(seed: u64) -> Self {
        let mut rng = SimRng::from_seed(seed);
        let schedule = SeededSchedule::new(rng.fork());
        Self {
            seed,
            rng,
            exec: Executor::new(schedule),
            clock: SimClock::new(),
            trace: FNV_OFFSET,
            step_limit: 10_000_000,
        }
    }

    /// The seed this run replays from.
    pub const fn seed(&self) -> u64 {
        self.seed
    }

    /// Stops [`run`](Self::run) after this many task polls.
    pub const fn set_step_limit(&mut self, steps: u64) {
        self.step_limit = steps;
    }

    /// The capability to spawn tasks.
    pub fn spawner(&self) -> ExecSpawner {
        self.exec.spawner()
    }

    /// The virtual clock, as a capability.
    pub fn clock(&self) -> SimClock {
        self.clock.share()
    }

    /// A seeded entropy capability with its own stream.
    pub fn entropy(&mut self) -> SimEntropy {
        SimEntropy::new(self.rng.fork())
    }

    /// A new network link with its own fault stream.
    pub fn link(&mut self, faults: NetFaults) -> SimLink {
        SimLink::new(self.clock(), faults, self.rng.fork())
    }

    /// A new disk with its own fault stream.
    pub fn disk(
        &mut self,
        page_size: PageSize,
        slots_per_segment: u64,
        faults: DiskFaults,
    ) -> SimDisk {
        SimDisk::new(page_size, slots_per_segment, faults, self.rng.fork())
    }

    /// A digest of everything scheduled so far: which task ran at each
    /// step and when virtual time advanced. Equal seeds give equal digests.
    pub const fn trace_digest(&self) -> u64 {
        self.trace
    }

    /// Runs `main` alongside every spawned task until it finishes, all
    /// tasks are blocked with no timer pending, or the step limit is hit.
    /// When every task is blocked, virtual time jumps to the next timer.
    pub fn run<F>(&mut self, main: F) -> Result<Outcome<F::Output>, SpawnError>
    where
        F: Future + 'static,
        F::Output: 'static,
    {
        let slot = Rc::new(Cell::new(None));
        let out = Rc::clone(&slot);
        self.exec.spawner().spawn(async move {
            out.set(Some(main.await));
        })?;
        let mut steps: u64 = 0;
        loop {
            match self.exec.step() {
                Step::Pending(id) | Step::Completed(id) => {
                    self.record_task(id);
                    if let Some(value) = slot.take() {
                        return Ok(Outcome::Completed(value));
                    }
                    steps = steps.saturating_add(1);
                    if steps >= self.step_limit {
                        return Ok(Outcome::StepLimit);
                    }
                }
                Step::Stalled => {
                    if !self.clock.advance_to_next_timer() {
                        return Ok(Outcome::Stuck);
                    }
                    self.record_tick();
                }
            }
        }
    }

    fn record_task(&mut self, id: TaskId) {
        self.mix(&id.to_u64().to_le_bytes());
    }

    fn record_tick(&mut self) {
        use kontor_caps::MonotonicClock as _;
        self.mix(&[0xff]);
        self.mix(&self.clock.now().to_nanos().to_le_bytes());
    }

    fn mix(&mut self, bytes: &[u8]) {
        for b in bytes {
            self.trace = (self.trace ^ u64::from(*b)).wrapping_mul(FNV_PRIME);
        }
    }
}

/// A scenario failed under this seed; rerun with it to replay.
#[derive(Debug, PartialEq, Eq)]
pub struct SeedFailure {
    /// The failing seed.
    pub seed: u64,
    /// What the scenario reported.
    pub message: String,
}

/// Runs `scenario` once per seed in `seeds`, stopping at the first failure.
/// This is the smoke-run harness CI uses (spec doc 13 §3 item 7).
pub fn check_seeds(
    seeds: Range<u64>,
    mut scenario: impl FnMut(&mut Sim) -> Result<(), String>,
) -> Result<(), SeedFailure> {
    for seed in seeds {
        let mut sim = Sim::new(seed);
        scenario(&mut sim).map_err(|message| SeedFailure { seed, message })?;
    }
    Ok(())
}
