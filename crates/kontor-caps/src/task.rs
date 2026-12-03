//! Spawning tasks (spec doc 11 §2.5).

use core::fmt;
use core::future::Future;

/// A task on a deterministic executor. IDs are assigned in spawn order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct TaskId(u64);

impl TaskId {
    /// The task with this number.
    pub const fn from_u64(id: u64) -> Self {
        Self(id)
    }

    /// The task's number.
    pub const fn to_u64(self) -> u64 {
        self.0
    }
}

/// A task could not be spawned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpawnError {
    /// The executor has no task IDs left.
    Exhausted,
    /// The executor has shut down.
    Shutdown,
    /// The capability was revoked (D-112).
    Revoked,
}

impl fmt::Display for SpawnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Exhausted => "task IDs exhausted",
            Self::Shutdown => "executor shut down",
            Self::Revoked => "spawner capability revoked",
        })
    }
}

impl core::error::Error for SpawnError {}

/// Spawns tasks onto this core's deterministic executor (D-38, D-114).
///
/// Futures need not be `Send`: every task stays on the core that spawned
/// it.
///
/// ```
/// use kontor_caps::{SpawnError, Spawner, TaskId};
///
/// fn start_scrubber<S: Spawner>(spawner: &S) -> Result<TaskId, SpawnError> {
///     spawner.spawn(async { /* scrub pages */ })
/// }
/// ```
pub trait Spawner {
    /// Queues `task` to run.
    fn spawn<F: Future<Output = ()> + 'static>(&self, task: F) -> Result<TaskId, SpawnError>;
}
