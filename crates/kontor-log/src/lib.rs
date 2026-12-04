//! What a storage node and its clients share (spec doc 15 §9): the state the
//! verified logs lead to, the frames that hold them, mirrored storage, and
//! the checks that need no keys. Nothing here holds a key.

#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod audit;
pub mod check;
pub mod codec;
pub mod control;
pub mod domain;
pub mod log;
pub mod recovery;
pub mod resolver;
pub mod state;
pub mod store;
pub mod verify;

use core::fmt;

use kontor_caps::IoError;
use kontor_crypto::CryptoError;
use kontor_page::FormatError;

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
    /// Storage holds less than a checkpoint or a witness proves was committed
    /// (D-125).
    Rollback,
    /// The storage node showed this client another history than a witness
    /// has seen (D-125).
    Fork,
    /// No partition can be created before lost keys can be recovered, unless
    /// the domain's policy does without (D-26).
    Unrecoverable,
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
