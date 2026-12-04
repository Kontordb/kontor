//! A network link that takes time and breaks.

use alloc::rc::Rc;
use core::cell::Cell;

use kontor_caps::{IoError, MonoDuration, MonotonicClock as _, Share};

use crate::{PerMillion, SimClock, SimRng};

/// How a link misbehaves. A connection delivers bytes in order until it
/// breaks, as TLS over TCP does, so these are its only faults.
#[derive(Clone, Copy, Debug)]
pub struct NetFaults {
    /// The longest a trip takes.
    pub max_delay_ms: u64,
    /// The chance that a trip breaks the connection instead of arriving.
    pub breaks: PerMillion,
}

impl NetFaults {
    /// Instant and unbroken.
    pub const NONE: Self = Self {
        max_delay_ms: 0,
        breaks: PerMillion::NEVER,
    };
}

/// A link between two simulated hosts, for either direction.
pub struct SimLink {
    clock: SimClock,
    faults: NetFaults,
    rng: Rc<Cell<Option<SimRng>>>,
    broken: Rc<Cell<u64>>,
}

impl SimLink {
    /// A link with `faults`, drawing from `rng`.
    pub fn new(clock: SimClock, faults: NetFaults, rng: SimRng) -> Self {
        Self {
            clock,
            faults,
            rng: Rc::new(Cell::new(Some(rng))),
            broken: Rc::default(),
        }
    }

    /// Takes a message across. An error means the connection broke and the
    /// message is lost. The sender cannot tell that from a lost answer.
    pub async fn trip(&self) -> Result<(), IoError> {
        let Some(mut rng) = self.rng.take() else {
            return Err(IoError::Device);
        };
        let delay = rng.below(self.faults.max_delay_ms.saturating_add(1));
        let breaks = rng.chance(self.faults.breaks);
        self.rng.set(Some(rng));
        if delay > 0 {
            let wait = MonoDuration::from_millis(delay).map_err(|_| IoError::Device)?;
            let at = self.clock.now().checked_add(wait);
            self.clock
                .sleep_until(at.map_err(|_| IoError::Device)?)
                .await;
        }
        if breaks {
            self.broken.set(self.broken.get().saturating_add(1));
            return Err(IoError::Device);
        }
        Ok(())
    }

    /// Messages lost so far.
    pub fn broken(&self) -> u64 {
        self.broken.get()
    }
}

impl Share for SimLink {
    fn share(&self) -> Self {
        Self {
            clock: self.clock.share(),
            faults: self.faults,
            rng: Rc::clone(&self.rng),
            broken: Rc::clone(&self.broken),
        }
    }
}
