//! Kontor's page format (spec docs 10 and 14 §9).
//!
//! - [`header`]: the 140-byte plaintext header shared by log and tree
//!   pages.
//! - [`tree`]: tree page bodies (leaves and internal nodes) and child
//!   references.
//! - [`entry`]: encrypted records and merged values, and the entry
//!   typestate `Entry<Sealed> → Entry<Opened> → Entry<Verified>`.
//! - [`log`]: the author content statement, envelopes, and the layout of a
//!   transaction over log pages.
//! - [`manifest`]: log manifests with submitter statements, the log hash
//!   chain, rebuild manifests and their cross-check, re-certification.
//! - [`page`]: whole pages and the page typestate `RawPage →
//!   Page<Verified> → Page<Opened>`.
//! - [`txn`]: building a transaction's pages and manifest.
//!
//! Every decoder rejects anything that is not in canonical form: wrong
//! lengths, unsorted keys or sets, non-zero padding, or trailing bytes. So
//! one logical value has exactly one encoding, which byte-identical
//! rebuilds rely on (D-179). See `FORMAT.md` for the byte layouts.

#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod codec;
pub mod entry;
#[doc(hidden)]
pub mod fuzz;
pub mod header;
pub mod log;
pub mod manifest;
pub mod page;
pub mod tree;
pub mod txn;

use core::fmt;

use kontor_crypto::CryptoError;

/// Why a page, entry, or manifest was rejected.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FormatError {
    /// Shorter than its fields require.
    Truncated,
    /// Not a Kontor page.
    BadMagic,
    /// A format version this build does not read.
    BadVersion,
    /// A suite other than the reader's.
    WrongSuite,
    /// An unknown kind, type, or operation code.
    BadKind,
    /// Valid fields, but not the one canonical encoding.
    NonCanonical,
    /// A length, count, or value beyond its limit.
    TooLarge,
    /// The page's hash does not match the trusted reference.
    HashMismatch,
    /// The page is not the one the reference names.
    WrongPage,
    /// A record does not match its signed statement, or a manifest does not
    /// match its transaction.
    Provenance,
    /// A subject row's payload needs the subject key first.
    NeedsSubjectKey,
    /// A cryptographic check failed.
    Crypto(CryptoError),
}

impl From<CryptoError> for FormatError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated"),
            Self::BadMagic => f.write_str("bad magic"),
            Self::BadVersion => f.write_str("unsupported format version"),
            Self::WrongSuite => f.write_str("wrong cipher suite"),
            Self::BadKind => f.write_str("unknown kind"),
            Self::NonCanonical => f.write_str("non-canonical encoding"),
            Self::TooLarge => f.write_str("too large"),
            Self::HashMismatch => f.write_str("page hash mismatch"),
            Self::WrongPage => f.write_str("not the referenced page"),
            Self::Provenance => f.write_str("provenance check failed"),
            Self::NeedsSubjectKey => f.write_str("subject key required"),
            Self::Crypto(e) => write!(f, "crypto: {e:?}"),
        }
    }
}

impl core::error::Error for FormatError {}
