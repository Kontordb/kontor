//! Simulated wall clocks with skew faults (spec doc 12 §1, doc 13 §4 W3).

use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::Cell;

use kontor_caps::{ClockError, MonotonicClock, Share, UnixTime, WallClock};

use crate::{PerMillion, SimClock, SimRng};

/// How a simulated wall clock misbehaves.
#[derive(Clone, Copy, Debug)]
pub struct ClockFaults {
    /// Initial offset from true time, drawn uniformly from this many
    /// milliseconds either way.
    pub max_offset_ms: u64,
    /// Rate error, drawn uniformly from this many parts per million either
    /// way.
    pub max_drift_ppm: u64,
    /// Per reading: the clock jumps by up to `max_jump_ms` either way.
    pub jump: PerMillion,
    /// Largest jump, in milliseconds.
    pub max_jump_ms: u64,
    /// Per reading: the clock cannot be read.
    pub unavailable: PerMillion,
}

impl ClockFaults {
    /// A perfect clock.
    pub const NONE: Self = Self {
        max_offset_ms: 0,
        max_drift_ppm: 0,
        jump: PerMillion::NEVER,
        max_jump_ms: 0,
        unavailable: PerMillion::NEVER,
    };
}

/// A fault a wall clock injected.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ClockEvent {
    /// The clock jumped by this many milliseconds.
    Jump(i64),
    /// A reading failed.
    Unavailable,
}

struct WallState {
    offset_ms: i64,
    drift_ppm: i64,
    rng: SimRng,
    events: Vec<ClockEvent>,
}

/// A wall clock driven by the simulator's virtual time: true time is
/// `epoch_ms` plus elapsed virtual time; the clock adds its offset, drift,
/// and jumps.
pub struct SimWallClock {
    clock: SimClock,
    epoch_ms: u64,
    faults: ClockFaults,
    state: Rc<Cell<Option<WallState>>>,
}

fn signed_uniform(rng: &mut SimRng, max: u64) -> i64 {
    let span = max.saturating_mul(2).saturating_add(1);
    let v = i64::try_from(rng.below(span)).unwrap_or(0);
    v.saturating_sub(i64::try_from(max).unwrap_or(0))
}

impl SimWallClock {
    /// A wall clock over `clock`, where virtual time zero is `epoch_ms`.
    pub fn new(clock: SimClock, epoch_ms: u64, faults: ClockFaults, mut rng: SimRng) -> Self {
        let offset_ms = signed_uniform(&mut rng, faults.max_offset_ms);
        let drift_ppm = signed_uniform(&mut rng, faults.max_drift_ppm);
        Self {
            clock,
            epoch_ms,
            faults,
            state: Rc::new(Cell::new(Some(WallState {
                offset_ms,
                drift_ppm,
                rng,
                events: Vec::new(),
            }))),
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut WallState) -> R) -> Option<R> {
        let mut s = self.state.take()?;
        let out = f(&mut s);
        self.state.set(Some(s));
        Some(out)
    }

    /// True time now, for checking how far log time strays.
    pub fn true_time(&self) -> UnixTime {
        let elapsed = self
            .clock
            .now()
            .to_nanos()
            .checked_div(1_000_000)
            .unwrap_or(0);
        UnixTime::from_millis(self.epoch_ms.saturating_add(elapsed))
    }

    /// Faults injected so far.
    pub fn events(&self) -> Vec<ClockEvent> {
        self.with(|s| s.events.clone()).unwrap_or_default()
    }
}

impl Share for SimWallClock {
    fn share(&self) -> Self {
        Self {
            clock: self.clock.share(),
            epoch_ms: self.epoch_ms,
            faults: self.faults,
            state: Rc::clone(&self.state),
        }
    }
}

impl WallClock for SimWallClock {
    fn now(&self) -> Result<UnixTime, ClockError> {
        let truth = self.true_time().to_millis();
        let elapsed = truth.saturating_sub(self.epoch_ms);
        let faults = self.faults;
        self.with(|s| {
            if s.rng.chance(faults.unavailable) {
                s.events.push(ClockEvent::Unavailable);
                return Err(ClockError);
            }
            if s.rng.chance(faults.jump) {
                let j = signed_uniform(&mut s.rng, faults.max_jump_ms);
                s.offset_ms = s.offset_ms.saturating_add(j);
                s.events.push(ClockEvent::Jump(j));
            }
            let drift = i64::try_from(elapsed)
                .unwrap_or(i64::MAX)
                .saturating_mul(s.drift_ppm)
                .checked_div(1_000_000)
                .unwrap_or(0);
            let reading = i64::try_from(truth)
                .unwrap_or(i64::MAX)
                .saturating_add(s.offset_ms)
                .saturating_add(drift);
            Ok(UnixTime::from_millis(u64::try_from(reading).unwrap_or(0)))
        })
        .unwrap_or(Err(ClockError))
    }
}
