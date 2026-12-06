//! A minimal async executor, deterministic by construction (D-38).
//!
//! One executor runs per core (D-114). It is single-threaded, futures need
//! not be `Send`, and the same executor runs in production and in
//! simulation, so the tested runtime is the shipped runtime.
//!
//! **Determinism.** Each step polls one ready task. Which one is decided by
//! a [`Schedule`] from the ready tasks in [`TaskId`](kontor_caps::TaskId) order, never from wake
//! order, timing, or addresses. Production uses [`Fifo`]; the simulator
//! passes a seeded schedule so it can explore interleavings and replay any
//! of them exactly.
//!
//! ```
//! use kontor_caps::Spawner;
//! use kontor_exec::{Executor, Fifo};
//!
//! let mut exec = Executor::new(Fifo);
//! let spawner = exec.spawner();
//! spawner.spawn(async { /* background work */ }).unwrap();
//! let answer = exec.run(async { 6 * 7 }).unwrap();
//! assert_eq!(answer, Some(42));
//! ```

#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod executor;
mod yield_now;

pub use executor::{ExecSpawner, Executor, Fifo, Schedule, Step};
pub use yield_now::yield_now;
