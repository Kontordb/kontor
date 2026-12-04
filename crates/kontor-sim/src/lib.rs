//! Deterministic simulation (spec doc 06 §3, D-36).
//!
//! The simulator runs Kontor code on the real executor (D-38) with
//! simulated capabilities: a seeded schedule, virtual time, seeded entropy,
//! and fault-injecting disks. Everything that varies between runs comes
//! from one seed, so any failure replays exactly from its seed.
//!
//! ```
//! use kontor_caps::{BlockReader, BlockStore, PageBuf};
//! use kontor_sim::{DiskFaults, Sim};
//! use kontor_types::PageSize;
//!
//! let mut sim = Sim::new(42);
//! let disk = sim.disk(PageSize::MIN, 64, DiskFaults::NONE);
//! let store = disk.store();
//! let outcome = sim.run(async move {
//!     let mut page = PageBuf::zeroed(PageSize::MIN)?;
//!     page.as_bytes_mut().fill(7);
//!     let pos = store.append(&page).await?;
//!     let synced = store.sync().await?;
//!     assert!(synced.covers(pos));
//!     let mut back = PageBuf::zeroed(PageSize::MIN)?;
//!     store.read(pos, &mut back).await?;
//!     Ok::<_, kontor_caps::IoError>(back.as_bytes() == page.as_bytes())
//! });
//! assert_eq!(outcome.unwrap().completed(), Some(Ok(true)));
//! ```

extern crate alloc;

mod clock;
mod disk;
mod entropy;
mod net;
mod rng;
mod schedule;
mod sim;
mod wall;

pub use clock::SimClock;
pub use disk::{DiskFaults, FaultEvent, SimBlockStore, SimDisk};
pub use entropy::SimEntropy;
pub use net::{NetFaults, SimLink};
pub use rng::{PerMillion, SimRng};
pub use schedule::SeededSchedule;
pub use sim::{Outcome, SeedFailure, Sim, check_seeds};
pub use wall::{ClockEvent, ClockFaults, SimWallClock};
