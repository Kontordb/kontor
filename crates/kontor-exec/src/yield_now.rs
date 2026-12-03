//! Cooperative yield points.

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};

/// Yields once to the executor, letting the [`Schedule`](crate::Schedule)
/// run another ready task before this one continues.
///
/// Simulated capabilities await this at every I/O point, so the simulator
/// can interleave tasks there.
pub fn yield_now() -> YieldNow {
    YieldNow { yielded: false }
}

/// Future returned by [`yield_now`].
#[derive(Debug)]
#[must_use = "futures do nothing unless awaited"]
pub struct YieldNow {
    yielded: bool,
}

impl Future for YieldNow {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}
