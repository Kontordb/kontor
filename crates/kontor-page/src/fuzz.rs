//! Decoder properties shared by the stable fuzz smoke tests and the
//! `cargo fuzz` targets (spec doc 13 §4, W5).
//!
//! For every decoder: arbitrary input never panics, and any input that
//! decodes re-encodes to exactly the same bytes, so every value has one
//! encoding.

use kontor_crypto::CipherSuite;

use crate::entry::{Limits, Record};
use crate::header::Header;
use crate::log::{SignedStatement, unpack};
use crate::manifest::{LogLink, RebuildManifest, SignedLogManifest};
use crate::tree::Node;

/// A decoder under test.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Target {
    /// [`Header::decode`].
    Header,
    /// [`Node::decode`].
    Node,
    /// A one-page transaction through [`unpack`].
    LogBody,
    /// [`SignedStatement::decode`].
    Envelope,
    /// [`SignedLogManifest::decode`].
    LogManifest,
    /// [`RebuildManifest::decode`].
    RebuildManifest,
    /// [`LogLink::decode`].
    LogLink,
    /// [`Record::decode`].
    Record,
}

impl Target {
    /// Every target.
    pub const ALL: [Self; 8] = [
        Self::Header,
        Self::Node,
        Self::LogBody,
        Self::Envelope,
        Self::LogManifest,
        Self::RebuildManifest,
        Self::LogLink,
        Self::Record,
    ];
}

fn same(ok: bool) -> Result<(), &'static str> {
    if ok {
        Ok(())
    } else {
        Err("decoded value re-encodes differently")
    }
}

/// Runs `target`'s decoder on `data` for suite `S` and checks the
/// round-trip property.
pub fn check<S: CipherSuite>(
    target: Target,
    data: &[u8],
    limits: &Limits,
) -> Result<(), &'static str> {
    match target {
        Target::Header => match Header::decode::<S>(data) {
            Ok(h) => same(h.encode().as_slice() == data),
            Err(_) => Ok(()),
        },
        Target::Node => match Node::<S::Digest>::decode(data) {
            Ok(n) => same(n.encode(data.len()).is_ok_and(|e| e == data)),
            Err(_) => Ok(()),
        },
        Target::LogBody => {
            let _ = unpack(&[data], limits);
            Ok(())
        }
        Target::Envelope => match SignedStatement::<S>::decode(data) {
            Ok(s) => same(s.encode().is_ok_and(|e| e == data)),
            Err(_) => Ok(()),
        },
        Target::LogManifest => match SignedLogManifest::<S>::decode(data) {
            Ok(m) => same(m.encode().is_ok_and(|e| e == data)),
            Err(_) => Ok(()),
        },
        Target::RebuildManifest => match RebuildManifest::<S::Digest>::decode(data) {
            Ok(m) => same(m.encode().is_ok_and(|e| e == data)),
            Err(_) => Ok(()),
        },
        Target::LogLink => match LogLink::<S::Digest>::decode(data) {
            Ok(l) => same(l.encode() == data),
            Err(_) => Ok(()),
        },
        Target::Record => match Record::decode(data) {
            Ok(r) => same(r.encode().is_ok_and(|e| e == data)),
            Err(_) => Ok(()),
        },
    }
}
