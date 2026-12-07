//! Capability traits (spec doc 11): the only way Kontor code gets authority
//! over time, randomness, storage, tasks, memory, and telemetry (Defended
//! Rust, D-66).
//!
//! - **Async methods in traits (D-109).** I/O capabilities use `async fn`
//!   and run on the deterministic executor; the simulator controls every
//!   await point.
//! - **Narrow (D-110) and generic (D-111).** Each component takes exactly
//!   the capabilities it needs, as separate generic parameters, so its full
//!   authority is visible in its type:
//!
//!   ```
//!   use kontor_caps::{BlockStore, MonotonicClock};
//!
//!   /// Can read and write pages and read the clock, and nothing else.
//!   pub struct Pager<B: BlockStore, C: MonotonicClock> {
//!       store: B,
//!       clock: C,
//!   }
//!   ```
//! - **Revocable when handed outward (D-112):** see [`revocable`].
//! - **Duplication is explicit (D-113).** Capabilities do not implement
//!   `Clone`; those that may be shared implement [`Share`].
//! - **No `Send` bounds (D-114).** Each core runs its own single-threaded
//!   executor, so futures and capabilities stay on one thread.
//!
//! `Listener` (spec doc 11 §2.4) waits for a component that accepts links;
//! so far only the composition root does.

#![no_std]
#![expect(
    async_fn_in_trait,
    reason = "D-114: thread-per-core, so capability futures are never Send"
)]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod entropy;
mod memory;
mod net;
mod revoke;
mod secrets;
mod share;
mod storage;
mod task;
mod telemetry;
mod time;

pub use entropy::{Entropy, EntropyError};
pub use memory::{FixedBudget, MemoryBudget, OutOfBudget, Reservation};
pub use net::{Dialer, PROTOCOLS, PeerIdentity, PeerLink, speaks};
pub use revoke::{Revocable, Revoker, revocable};
pub use secrets::SecretStore;
pub use share::Share;
pub use storage::{BlockReader, BlockStore, IoError, PageBuf, ReadOnly, SegmentPos, Synced};
pub use task::{SpawnError, Spawner, TaskId};
pub use telemetry::{Discard, Event, Field, Telemetry, Value};
pub use time::{
    ClockError, MonoDuration, MonoInstant, MonotonicClock, TrustedTime, UnixTime, WallClock,
};
