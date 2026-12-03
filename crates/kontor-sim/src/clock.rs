//! Virtual time.

use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use core::cell::Cell;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};

use kontor_caps::{MonoInstant, MonotonicClock, Share};

/// Timer key: deadline, then registration order, so equal deadlines fire
/// in a fixed order.
type TimerKey = (MonoInstant, u64);

#[derive(Default)]
struct TimeState {
    now: Option<MonoInstant>,
    next_seq: u64,
    timers: BTreeMap<TimerKey, Waker>,
}

/// Shared virtual time. Every `Cell` access takes the state out and puts it
/// back without awaiting in between, so there are no borrow panics.
#[derive(Default)]
struct Time(Cell<TimeState>);

impl Time {
    fn with<R>(&self, f: impl FnOnce(&mut TimeState) -> R) -> R {
        let mut state = self.0.take();
        let out = f(&mut state);
        self.0.set(state);
        out
    }

    fn now(&self) -> MonoInstant {
        self.with(|s| s.now.unwrap_or(MonoInstant::ORIGIN))
    }
}

/// The simulator's clock: time moves only when every task is blocked and
/// the simulator advances it to the next timer, so runs take no real time.
pub struct SimClock {
    time: Rc<Time>,
}

impl SimClock {
    /// A clock at the origin with no timers.
    pub fn new() -> Self {
        Self {
            time: Rc::new(Time::default()),
        }
    }

    /// Advances to the earliest pending timer and wakes every timer due by
    /// then. Returns `false` if no timer is pending.
    pub fn advance_to_next_timer(&self) -> bool {
        let due = self.time.with(|s| {
            let (deadline, _) = *s.timers.first_key_value()?.0;
            if s.now.is_none_or(|now| now < deadline) {
                s.now = Some(deadline);
            }
            let later = s.timers.split_off(&(deadline, u64::MAX));
            Some(core::mem::replace(&mut s.timers, later))
        });
        match due {
            Some(due) => {
                due.into_values().for_each(Waker::wake);
                true
            }
            None => false,
        }
    }

    /// Number of pending timers.
    pub fn pending_timers(&self) -> usize {
        self.time.with(|s| s.timers.len())
    }
}

impl Default for SimClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Share for SimClock {
    fn share(&self) -> Self {
        Self {
            time: Rc::clone(&self.time),
        }
    }
}

impl MonotonicClock for SimClock {
    fn now(&self) -> MonoInstant {
        self.time.now()
    }

    async fn sleep_until(&self, deadline: MonoInstant) {
        Sleep {
            time: &self.time,
            deadline,
            key: None,
        }
        .await;
    }
}

struct Sleep<'a> {
    time: &'a Time,
    deadline: MonoInstant,
    key: Option<TimerKey>,
}

impl Future for Sleep<'_> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let deadline = self.deadline;
        let old_key = self.key.take();
        let key = self.time.with(|s| {
            if let Some(old) = old_key {
                s.timers.remove(&old);
            }
            if s.now.unwrap_or(MonoInstant::ORIGIN) >= deadline {
                return None;
            }
            let key = (deadline, s.next_seq);
            s.next_seq = s.next_seq.saturating_add(1);
            s.timers.insert(key, cx.waker().clone());
            Some(key)
        });
        match key {
            None => Poll::Ready(()),
            Some(key) => {
                self.key = Some(key);
                Poll::Pending
            }
        }
    }
}

impl Drop for Sleep<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            self.time.with(|s| s.timers.remove(&key));
        }
    }
}
