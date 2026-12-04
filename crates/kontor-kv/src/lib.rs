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

mod check;
mod codec;
pub mod control;
mod engine;
mod keys;
pub mod keytree;
mod log;
mod lru;
mod node;
mod rebuild;
mod rekey;
mod replay;
mod resolver;
mod state;
mod store;
mod tree;

use core::fmt;

use kontor_caps::IoError;
use kontor_crypto::CryptoError;
use kontor_page::FormatError;

pub use engine::{Ack, Engine, Mirrors, Op, Prepared, Recovery, Signer, Txn, Value};
pub use log::Rebuilt;
pub use state::{Checkpoint, Flag, ShredStatus};

/// Why an engine operation failed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KvError {
    /// A storage operation failed. Writes poison the engine.
    Io(IoError),
    /// A page, entry, or manifest was rejected.
    Format(FormatError),
    /// A cryptographic operation failed.
    Crypto(CryptoError),
    /// Invalid configuration.
    Config,
    /// A size or count beyond a limit.
    TooLarge,
    /// Stored metadata is malformed or inconsistent.
    Corrupt,
    /// Every copy of a needed page failed its hash or is gone.
    DataLoss,
    /// Something referenced does not exist.
    Missing,
    /// Something created already exists.
    Exists,
    /// A key needed is not held, or the key tree cannot be unwrapped.
    KeyCustody,
    /// Storage holds less than a checkpoint proves was committed (D-125).
    Rollback,
    /// The principal may not do this.
    Unauthorized,
    /// The transaction was encrypted under a retired epoch (D-126).
    RetiredEpoch,
    /// The `(author, seq)` was already used (D-191).
    Duplicate,
    /// A serializable transaction's reads were overwritten (doc 04 §2).
    Conflict,
    /// Two rebuilds disagree, so neither is accepted (D-116).
    Mismatch,
    /// A storage error happened earlier; reopen to recover.
    Poisoned,
}

impl From<IoError> for KvError {
    fn from(e: IoError) -> Self {
        Self::Io(e)
    }
}

impl From<FormatError> for KvError {
    fn from(e: FormatError) -> Self {
        Self::Format(e)
    }
}

impl From<CryptoError> for KvError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl From<kontor_types::Overflow> for KvError {
    fn from(_: kontor_types::Overflow) -> Self {
        Self::TooLarge
    }
}

impl fmt::Display for KvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl core::error::Error for KvError {}
