//! The system clocks.

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use core::time::Duration;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use kontor_caps::{ClockError, MonoInstant, MonotonicClock, Share, UnixTime, WallClock};

/// The system's real-time clock. Untrusted (D-131).
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemWallClock;

impl Share for SystemWallClock {
    fn share(&self) -> Self {
        *self
    }
}

impl WallClock for SystemWallClock {
    #[expect(
        clippy::disallowed_methods,
        reason = "this module implements the WallClock capability (D-66)"
    )]
    fn now(&self) -> Result<UnixTime, ClockError> {
        let d = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ClockError)?;
        let ms = u64::try_from(d.as_millis()).map_err(|_| ClockError)?;
        Ok(UnixTime::from_millis(ms))
    }
}

/// The system's monotonic clock, as time since the clock was created.
#[derive(Clone, Copy, Debug)]
pub struct SystemMonotonicClock {
    origin: Instant,
}

impl SystemMonotonicClock {
    /// A clock reading zero now.
    #[expect(
        clippy::disallowed_methods,
        reason = "this module implements the MonotonicClock capability (D-66)"
    )]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }

    fn instant(&self, at: MonoInstant) -> Instant {
        self.origin
            .checked_add(Duration::from_nanos(at.to_nanos()))
            .unwrap_or(self.origin)
    }
}

impl Default for SystemMonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Share for SystemMonotonicClock {
    fn share(&self) -> Self {
        *self
    }
}

impl MonotonicClock for SystemMonotonicClock {
    #[expect(
        clippy::disallowed_methods,
        reason = "this module implements the MonotonicClock capability (D-66)"
    )]
    fn now(&self) -> MonoInstant {
        let nanos = Instant::now()
            .saturating_duration_since(self.origin)
            .as_nanos();
        MonoInstant::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
    }

    async fn sleep_until(&self, deadline: MonoInstant) {
        Sleep {
            until: self.instant(deadline),
        }
        .await;
    }
}

/// Completes at `until`. Until then each poll blocks the thread until the
/// deadline: the M0 host runs one task at a time, so there is nothing else
/// the thread could do (a reactor comes with networking in M1).
struct Sleep {
    until: Instant,
}

impl Future for Sleep {
    type Output = ();

    #[expect(
        clippy::disallowed_methods,
        reason = "this module implements the MonotonicClock capability (D-66)"
    )]
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        let now = Instant::now();
        if now < self.until {
            std::thread::sleep(self.until.saturating_duration_since(now));
        }
        Poll::Ready(())
    }
}
