//! Kontor's single-process engine (spec doc 13 §4, W6): an encrypted,
//! verified key-value store over untrusted block storage.
//!
//! - Transactions commit encrypted logical records to an authoritative,
//!   hash-chained committed log (D-115, D-149); the resolver detects
//!   conflicts over blinded identifiers only (doc 04 §2).
//! - Tree pages are a derived cache: rebuilds fold the log into new page
//!   versions deterministically, and a root is accepted only when two
//!   rebuilders produce the same manifest (D-116).
//! - Every read goes `RawPage → Page<Verified> → Page<Opened> →
//!   Entry<Sealed> → Entry<Opened> → Entry<Verified>`, through the latest
//!   accepted tree and the verified log tail (doc 14 §6, §9).
//! - All of doc 14 in single-process form (D-196): subject keys and
//!   generations, shreds with deletion epochs and a key-deletion tree,
//!   write-set checks with recorded verdicts (D-185, D-195), merged
//!   counters, offline and relayed writes, and re-keying with threshold
//!   re-certification.
//! - Crash-only: any storage error poisons the engine, and
//!   [`Engine::open`] recovers by re-verifying everything on disk (doc 03
//!   §3). A checkpoint from outside detects rollback (D-125).

#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod engine;
mod keys;
pub mod keytree;
mod lru;
mod rebuild;
mod rekey;
mod replay;
mod tree;

pub use engine::{Ack, Engine, Mirrors, Op, Prepared, Recovery, Signer, Txn, Value};
pub use kontor_log::log::Rebuilt;
pub use kontor_log::state::{Checkpoint, Flag, ShredStatus};
pub use kontor_log::{KvError, control};
