//! The executor.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::sync::Arc;
use alloc::task::Wake;
use alloc::vec::Vec;
use core::cell::Cell;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Context, Poll, Waker};

use kontor_caps::{Share, SpawnError, Spawner, TaskId};

type BoxedTask = Pin<Box<dyn Future<Output = ()>>>;

/// Chooses which ready task runs next.
pub trait Schedule {
    /// Returns an index into `ready`, which is non-empty and sorted by
    /// [`TaskId`]. An out-of-range index selects the first task.
    fn pick(&mut self, ready: &[TaskId]) -> usize;
}

/// Runs the ready task with the lowest ID: tasks run in spawn order.
#[derive(Debug, Default)]
pub struct Fifo;

impl Schedule for Fifo {
    fn pick(&mut self, _ready: &[TaskId]) -> usize {
        0
    }
}

/// What one [`Executor::step`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Polled this task; it is still pending.
    Pending(TaskId),
    /// Polled this task to completion.
    Completed(TaskId),
    /// No task is ready. Tasks may still be waiting on timers or I/O.
    Stalled,
}

/// Set when a task's waker fires. Only this flag crosses the `Waker`
/// boundary, which requires `Send + Sync`.
struct WakeFlag(AtomicBool);

impl Wake for WakeFlag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

struct Task {
    future: BoxedTask,
    flag: Arc<WakeFlag>,
    waker: Waker,
}

/// State shared between the executor and its spawners.
struct Shared {
    next_id: Cell<u64>,
    incoming: Cell<Vec<(TaskId, BoxedTask)>>,
    shut_down: Cell<bool>,
}

/// A single-threaded deterministic executor for one core.
pub struct Executor<S: Schedule> {
    shared: Rc<Shared>,
    tasks: BTreeMap<TaskId, Task>,
    schedule: S,
}

impl<S: Schedule> Executor<S> {
    /// An executor with no tasks that picks tasks with `schedule`.
    pub fn new(schedule: S) -> Self {
        let shared = Shared {
            next_id: Cell::new(0),
            incoming: Cell::new(Vec::new()),
            shut_down: Cell::new(false),
        };
        Self {
            shared: Rc::new(shared),
            tasks: BTreeMap::new(),
            schedule,
        }
    }

    /// The capability to spawn tasks onto this executor.
    pub fn spawner(&self) -> ExecSpawner {
        ExecSpawner {
            shared: Rc::clone(&self.shared),
        }
    }

    /// Number of tasks spawned and not yet complete.
    pub fn live_tasks(&self) -> usize {
        let incoming = self.shared.incoming.take();
        let count = incoming.len();
        self.shared.incoming.set(incoming);
        self.tasks.len().saturating_add(count)
    }

    /// Polls one ready task, chosen by the schedule.
    pub fn step(&mut self) -> Step {
        self.admit();
        let ready: Vec<TaskId> = self
            .tasks
            .iter()
            .filter(|(_, task)| task.flag.0.load(Ordering::Relaxed))
            .map(|(id, _)| *id)
            .collect();
        let Some(first) = ready.first() else {
            return Step::Stalled;
        };
        let id = ready.get(self.schedule.pick(&ready)).unwrap_or(first);
        let id = *id;
        let Some(task) = self.tasks.get_mut(&id) else {
            return Step::Stalled;
        };
        // Clear before polling, so a wake during the poll is not lost.
        task.flag.0.store(false, Ordering::Relaxed);
        let mut cx = Context::from_waker(&task.waker);
        match task.future.as_mut().poll(&mut cx) {
            Poll::Pending => Step::Pending(id),
            Poll::Ready(()) => {
                self.tasks.remove(&id);
                Step::Completed(id)
            }
        }
    }

    /// Steps until no task is ready; returns how many polls ran.
    pub fn run_until_stalled(&mut self) -> u64 {
        let mut polls: u64 = 0;
        while self.step() != Step::Stalled {
            polls = polls.saturating_add(1);
        }
        polls
    }

    /// Spawns `future`, runs until stalled, and returns its output, or
    /// `None` if it was still waiting (on a timer, I/O, or a deadlock) when
    /// nothing else could run.
    pub fn run<F>(&mut self, future: F) -> Result<Option<F::Output>, SpawnError>
    where
        F: Future + 'static,
        F::Output: 'static,
    {
        let slot = Rc::new(Cell::new(None));
        let out = Rc::clone(&slot);
        self.spawner().spawn(async move {
            out.set(Some(future.await));
        })?;
        self.run_until_stalled();
        Ok(slot.take())
    }

    /// Moves newly spawned tasks into the task set, ready to run.
    fn admit(&mut self) {
        for (id, future) in self.shared.incoming.take() {
            let flag = Arc::new(WakeFlag(AtomicBool::new(true)));
            let waker = Waker::from(Arc::clone(&flag));
            self.tasks.insert(
                id,
                Task {
                    future,
                    flag,
                    waker,
                },
            );
        }
    }
}

impl<S: Schedule> Drop for Executor<S> {
    fn drop(&mut self) {
        self.shared.shut_down.set(true);
        drop(self.shared.incoming.take());
    }
}

/// Spawns onto one [`Executor`]. Not `Clone`: use [`Share`] (D-113).
pub struct ExecSpawner {
    shared: Rc<Shared>,
}

impl Spawner for ExecSpawner {
    fn spawn<F: Future<Output = ()> + 'static>(&self, task: F) -> Result<TaskId, SpawnError> {
        if self.shared.shut_down.get() {
            return Err(SpawnError::Shutdown);
        }
        let raw = self.shared.next_id.get();
        let next = raw.checked_add(1).ok_or(SpawnError::Exhausted)?;
        self.shared.next_id.set(next);
        let id = TaskId::from_u64(raw);
        let mut incoming = self.shared.incoming.take();
        incoming.push((id, Box::pin(task)));
        self.shared.incoming.set(incoming);
        Ok(id)
    }
}

impl Share for ExecSpawner {
    fn share(&self) -> Self {
        Self {
            shared: Rc::clone(&self.shared),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::yield_now;
    use alloc::vec;
    use core::cell::RefCell;

    /// Runs the ready task with the highest ID.
    struct Lifo;
    impl Schedule for Lifo {
        fn pick(&mut self, ready: &[TaskId]) -> usize {
            ready.len().saturating_sub(1)
        }
    }

    /// Spawns three tasks that each record their name, yield, and record
    /// again; returns the interleaving.
    fn interleaving<S: Schedule>(schedule: S) -> Vec<(u8, u8)> {
        let trace = Rc::new(RefCell::new(Vec::new()));
        let mut exec = Executor::new(schedule);
        let spawner = exec.spawner();
        for name in 0..3u8 {
            let trace = Rc::clone(&trace);
            spawner
                .spawn(async move {
                    trace.borrow_mut().push((name, 0));
                    yield_now().await;
                    trace.borrow_mut().push((name, 1));
                })
                .unwrap();
        }
        exec.run_until_stalled();
        assert_eq!(exec.live_tasks(), 0);
        trace.take()
    }

    #[test]
    fn same_schedule_same_interleaving() {
        assert_eq!(interleaving(Fifo), interleaving(Fifo));
        assert_eq!(interleaving(Lifo), interleaving(Lifo));
    }

    #[test]
    fn fifo_runs_in_spawn_order() {
        assert_eq!(
            interleaving(Fifo),
            vec![(0, 0), (0, 1), (1, 0), (1, 1), (2, 0), (2, 1)]
        );
    }

    #[test]
    fn schedule_controls_interleaving() {
        assert_eq!(
            interleaving(Lifo),
            vec![(2, 0), (2, 1), (1, 0), (1, 1), (0, 0), (0, 1)]
        );
    }

    #[test]
    fn tasks_spawned_by_tasks_run() {
        let mut exec = Executor::new(Fifo);
        let spawner = exec.spawner();
        let hits = Rc::new(Cell::new(0u32));
        let inner_hits = Rc::clone(&hits);
        let inner_spawner = spawner.share();
        spawner
            .spawn(async move {
                inner_spawner
                    .spawn(async move { inner_hits.set(inner_hits.get() + 1) })
                    .unwrap();
            })
            .unwrap();
        exec.run_until_stalled();
        assert_eq!(hits.get(), 1);
    }

    #[test]
    fn run_returns_output_or_none_when_stuck() {
        let mut exec = Executor::new(Fifo);
        assert_eq!(exec.run(async { 7 }).unwrap(), Some(7));
        let never = exec.run(core::future::pending::<u8>()).unwrap();
        assert_eq!(never, None);
        assert_eq!(exec.live_tasks(), 1);
    }

    #[test]
    fn stalled_when_empty() {
        let mut exec = Executor::new(Fifo);
        assert_eq!(exec.step(), Step::Stalled);
    }

    #[test]
    fn spawning_after_drop_fails() {
        let exec = Executor::new(Fifo);
        let spawner = exec.spawner();
        drop(exec);
        assert_eq!(spawner.spawn(async {}), Err(SpawnError::Shutdown));
    }

    #[test]
    fn wake_from_outside_reschedules() {
        // A future that waits until a shared waker is fired externally.
        struct Gate(Rc<RefCell<(bool, Option<Waker>)>>);
        impl Future for Gate {
            type Output = ();
            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                let mut state = self.0.borrow_mut();
                if state.0 {
                    Poll::Ready(())
                } else {
                    state.1 = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        }
        let state = Rc::new(RefCell::new((false, None::<Waker>)));
        let mut exec = Executor::new(Fifo);
        exec.spawner().spawn(Gate(Rc::clone(&state))).unwrap();
        exec.run_until_stalled();
        assert_eq!(exec.live_tasks(), 1);
        let waker = {
            let mut s = state.borrow_mut();
            s.0 = true;
            s.1.take().unwrap()
        };
        waker.wake();
        exec.run_until_stalled();
        assert_eq!(exec.live_tasks(), 0);
    }
}
