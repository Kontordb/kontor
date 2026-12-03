//! Time (spec doc 11 §2.1): local monotonic time, untrusted wall-clock
//! time, and trusted log time.

use core::fmt;

use kontor_types::{LogTime, Overflow};

/// A reading of a monotonic clock, in nanoseconds from an arbitrary
/// per-clock origin. Readings from different clocks are not comparable, and
/// none of them is trusted time (D-131).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct MonoInstant(u64);

impl MonoInstant {
    /// The clock's origin.
    pub const ORIGIN: Self = Self(0);

    /// The instant this many nanoseconds after the origin.
    pub const fn from_nanos(nanos: u64) -> Self {
        Self(nanos)
    }

    /// Nanoseconds since the origin.
    pub const fn to_nanos(self) -> u64 {
        self.0
    }

    /// The instant `duration` later.
    pub const fn checked_add(self, duration: MonoDuration) -> Result<Self, Overflow> {
        match self.0.checked_add(duration.0) {
            Some(v) => Ok(Self(v)),
            None => Err(Overflow),
        }
    }

    /// Time elapsed since `earlier`, or zero if `earlier` is later.
    pub const fn saturating_since(self, earlier: Self) -> MonoDuration {
        MonoDuration(self.0.saturating_sub(earlier.0))
    }
}

/// A span of monotonic time, in nanoseconds.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct MonoDuration(u64);

impl MonoDuration {
    /// No time.
    pub const ZERO: Self = Self(0);

    /// This many nanoseconds.
    pub const fn from_nanos(nanos: u64) -> Self {
        Self(nanos)
    }

    /// This many milliseconds.
    pub const fn from_millis(millis: u64) -> Result<Self, Overflow> {
        match millis.checked_mul(1_000_000) {
            Some(v) => Ok(Self(v)),
            None => Err(Overflow),
        }
    }

    /// This many seconds.
    pub const fn from_secs(secs: u64) -> Result<Self, Overflow> {
        match secs.checked_mul(1_000_000_000) {
            Some(v) => Ok(Self(v)),
            None => Err(Overflow),
        }
    }

    /// The span in nanoseconds.
    pub const fn to_nanos(self) -> u64 {
        self.0
    }
}

/// A local monotonic clock.
///
/// Used for timeouts and scheduling, never for expiries, windows, or other
/// security decisions, which use trusted log time (D-131, D-155).
///
/// ```
/// use kontor_caps::{MonoDuration, MonotonicClock};
///
/// /// Waits one second of this clock's time.
/// async fn pause<C: MonotonicClock>(clock: &C) -> Result<(), kontor_types::Overflow> {
///     let deadline = clock.now().checked_add(MonoDuration::from_secs(1)?)?;
///     clock.sleep_until(deadline).await;
///     Ok(())
/// }
/// ```
pub trait MonotonicClock {
    /// The current reading.
    fn now(&self) -> MonoInstant;

    /// Completes once [`now`](Self::now) has reached `deadline`.
    async fn sleep_until(&self, deadline: MonoInstant);
}

/// A wall-clock reading: milliseconds since the Unix epoch, UTC. Untrusted
/// (D-131): a separate type from [`LogTime`], so a local reading cannot be
/// used where trusted time is required.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct UnixTime(u64);

impl UnixTime {
    /// The time this many milliseconds after the Unix epoch.
    pub const fn from_millis(millis: u64) -> Self {
        Self(millis)
    }

    /// Milliseconds since the Unix epoch.
    pub const fn to_millis(self) -> u64 {
        self.0
    }
}

/// A wall clock could not be read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ClockError;

impl fmt::Display for ClockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("wall clock unavailable")
    }
}

impl core::error::Error for ClockError {}

/// Wall-clock time. Untrusted: used for display, audit timestamps, and as
/// one input to log time, never alone for ordering or security decisions.
pub trait WallClock {
    /// The current reading.
    fn now(&self) -> Result<UnixTime, ClockError>;
}

/// Trusted time: log time from the control log (D-131), monotonic and
/// robust to lying clocks. The only time used for expiries, windows, and
/// rotations (D-155).
pub trait TrustedTime {
    /// The current log time.
    fn log_time(&self) -> LogTime;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instant_arithmetic_is_checked() {
        let t = MonoInstant::from_nanos(5);
        assert_eq!(
            t.checked_add(MonoDuration::from_nanos(3)),
            Ok(MonoInstant::from_nanos(8))
        );
        assert_eq!(
            MonoInstant::from_nanos(u64::MAX).checked_add(MonoDuration::from_nanos(1)),
            Err(Overflow)
        );
        assert_eq!(MonoInstant::ORIGIN.saturating_since(t), MonoDuration::ZERO);
        assert_eq!(MonoDuration::from_secs(u64::MAX), Err(Overflow));
        assert_eq!(
            MonoDuration::from_millis(2).map(MonoDuration::to_nanos),
            Ok(2_000_000)
        );
    }
}
