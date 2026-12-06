//! Tree page bodies: leaves and internal nodes of the Merkle-ized B-tree
//! (spec doc 10 §2.2, §3; doc 14 §4–§6).

use alloc::vec::Vec;

use kontor_crypto::DigestBytes;
use kontor_types::{AuthorId, Epoch, PageIndex, PageNo, RecordIndex, Seq, Version};

use crate::FormatError;
use crate::codec::{Reader, Writer};
use crate::entry::{Ciphertext, SubjectRef};

/// Longest key, in bytes, so internal pages keep a useful fan-out.
pub const MAX_KEY_LEN: usize = 512;

const LEAF: u8 = 1;
const INTERNAL: u8 = 2;
const RECORD: u8 = 1;
const MERGED: u8 = 2;

/// A reference from a parent to a child page: `page_no || version ||
/// hash`, where the hash covers the child's ciphertext (doc 10 §3).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ChildRef<D> {
    /// The child's page number.
    pub page_no: PageNo,
    /// The child's version.
    pub version: Version,
    /// The child's page hash.
    pub hash: D,
}

impl<D: DigestBytes> ChildRef<D> {
    pub(crate) fn write(&self, w: &mut Writer) {
        w.put(&self.page_no.to_be_bytes())
            .put(&self.version.to_be_bytes())
            .put(self.hash.as_ref());
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self, FormatError> {
        Ok(Self {
            page_no: PageNo::from_be_bytes(r.array()?),
            version: Version::from_be_bytes(r.array()?),
            hash: r.digest()?,
        })
    }
}

/// Where a log record lives: the fields of an entry's associated data
/// other than the partition (doc 14 §3, D-178, D-190).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub struct RecordAddr {
    /// The epoch the transaction was submitted in.
    pub epoch: Epoch,
    /// The delegation window it was submitted in (doc 14 §12).
    pub window: u64,
    /// The transaction's author.
    pub author: AuthorId,
    /// The author's sequence number.
    pub seq: Seq,
    /// The log page holding the record.
    pub page_index: PageIndex,
    /// The record's index in its transaction.
    pub record_index: RecordIndex,
}

/// A leaf entry's value.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum LeafValue {
    /// A record copied verbatim from the log (doc 14 §4).
    Record {
        /// Where the record lives in the log.
        addr: RecordAddr,
        /// The log position of the row's last write, as of the rebuild
        /// (doc 14 §6), which is the position of this record.
        position: Version,
        /// The entry ciphertext, as in the log.
        sealed: Ciphertext,
    },
    /// A CRDT merged value computed by the rebuild (doc 14 §4, D-179).
    Merged {
        /// The epoch of the rebuild's end position.
        epoch: Epoch,
        /// The rebuild's end position.
        position: Version,
        /// The row's blinded identifier, part of the associated data.
        row_id: [u8; 32],
        /// The subject key generation, for subject rows.
        subject: Option<SubjectRef>,
        /// The merged value, under the entry (or subject) key.
        sealed: Ciphertext,
    },
}

/// One row in a leaf.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LeafEntry {
    /// The row key, in the structure layer (doc 14 §10).
    pub key: Vec<u8>,
    /// The row's value.
    pub value: LeafValue,
}

/// A tree page body.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Node<D> {
    /// A leaf: rows in strictly increasing key order.
    Leaf(Vec<LeafEntry>),
    /// An internal node at `level` (1 or more). Each child has a separator,
    /// its lowest key; the first separator is empty.
    Internal {
        /// Height above the leaves.
        level: u8,
        /// Separators and child references.
        children: Vec<(Vec<u8>, ChildRef<D>)>,
    },
}

fn write_sealed(w: &mut Writer, s: &Ciphertext) -> Result<(), FormatError> {
    w.put(&s.siv).bytes32(&s.ciphertext)?;
    Ok(())
}

fn read_sealed(r: &mut Reader<'_>) -> Result<Ciphertext, FormatError> {
    Ok(Ciphertext {
        siv: r.array()?,
        ciphertext: r.bytes32()?.to_vec(),
    })
}

fn read_key(r: &mut Reader<'_>) -> Result<Vec<u8>, FormatError> {
    let k = r.bytes16()?;
    if k.len() > MAX_KEY_LEN {
        return Err(FormatError::TooLarge);
    }
    Ok(k.to_vec())
}

impl LeafEntry {
    pub(crate) fn write(&self, w: &mut Writer) -> Result<(), FormatError> {
        if self.key.len() > MAX_KEY_LEN {
            return Err(FormatError::TooLarge);
        }
        w.bytes16(&self.key)?;
        match &self.value {
            LeafValue::Record {
                addr,
                position,
                sealed,
            } => {
                w.u8(RECORD)
                    .put(&addr.epoch.to_be_bytes())
                    .put(&addr.window.to_be_bytes())
                    .put(&addr.author.to_bytes())
                    .put(&addr.seq.to_be_bytes())
                    .u32(addr.page_index.to_u32())
                    .u16(addr.record_index.to_u16())
                    .put(&position.to_be_bytes());
                write_sealed(w, sealed)
            }
            LeafValue::Merged {
                epoch,
                position,
                row_id,
                subject,
                sealed,
            } => {
                w.u8(MERGED)
                    .put(&epoch.to_be_bytes())
                    .put(&position.to_be_bytes())
                    .put(row_id);
                SubjectRef::write_opt(subject.as_ref(), w);
                write_sealed(w, sealed)
            }
        }
    }

    /// Encoded length in bytes.
    pub fn encoded_len(&self) -> Result<usize, FormatError> {
        let mut w = Writer::new();
        self.write(&mut w)?;
        Ok(w.len())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, FormatError> {
        let key = read_key(r)?;
        let value = match r.u8()? {
            RECORD => {
                let addr = RecordAddr {
                    epoch: Epoch::from_be_bytes(r.array()?),
                    window: u64::from_be_bytes(r.array()?),
                    author: AuthorId::from_bytes(r.array()?),
                    seq: Seq::from_be_bytes(r.array()?),
                    page_index: PageIndex::from_u32(r.u32()?),
                    record_index: RecordIndex::from_u16(r.u16()?),
                };
                if addr.author == AuthorId::ZERO {
                    return Err(FormatError::NonCanonical);
                }
                let position = Version::from_be_bytes(r.array()?);
                LeafValue::Record {
                    addr,
                    position,
                    sealed: read_sealed(r)?,
                }
            }
            MERGED => LeafValue::Merged {
                epoch: Epoch::from_be_bytes(r.array()?),
                position: Version::from_be_bytes(r.array()?),
                row_id: r.array()?,
                subject: SubjectRef::read_opt(r)?,
                sealed: read_sealed(r)?,
            },
            _ => return Err(FormatError::BadKind),
        };
        Ok(Self { key, value })
    }
}

/// Encoded length of an internal child entry with this separator.
pub fn child_len<D: DigestBytes>(separator: &[u8]) -> usize {
    separator.len().saturating_add(18).saturating_add(D::LEN)
}

/// Bytes of a node body taken by its own header (type, level, count).
pub const NODE_HEADER_LEN: usize = 4;

impl<D: DigestBytes> Node<D> {
    /// Encodes the node, padded with zeros to exactly `body_len` bytes.
    pub fn encode(&self, body_len: usize) -> Result<Vec<u8>, FormatError> {
        let mut w = Writer::with_capacity(body_len);
        match self {
            Self::Leaf(entries) => {
                check_order(entries.iter().map(|e| e.key.as_slice()), false)?;
                w.u8(LEAF).u8(0).len16(entries.len())?;
                for e in entries {
                    e.write(&mut w)?;
                }
            }
            Self::Internal { level, children } => {
                if *level == 0 || children.is_empty() {
                    return Err(FormatError::NonCanonical);
                }
                check_order(children.iter().map(|(k, _)| k.as_slice()), true)?;
                w.u8(INTERNAL).u8(*level).len16(children.len())?;
                for (k, c) in children {
                    if k.len() > MAX_KEY_LEN {
                        return Err(FormatError::TooLarge);
                    }
                    w.bytes16(k)?;
                    c.write(&mut w);
                }
            }
        }
        w.pad_to(body_len)?;
        Ok(w.finish())
    }

    /// Decodes a node body, rejecting anything not in canonical form.
    pub fn decode(body: &[u8]) -> Result<Self, FormatError> {
        let mut r = Reader::new(body);
        let node_type = r.u8()?;
        let level = r.u8()?;
        let count = r.u16()?;
        let node = match (node_type, level) {
            (LEAF, 0) => {
                let mut entries = Vec::new();
                for _ in 0..count {
                    entries.push(LeafEntry::read(&mut r)?);
                }
                check_order(entries.iter().map(|e| e.key.as_slice()), false)?;
                Self::Leaf(entries)
            }
            (INTERNAL, 1..) => {
                if count == 0 {
                    return Err(FormatError::NonCanonical);
                }
                let mut children = Vec::new();
                for _ in 0..count {
                    let k = read_key(&mut r)?;
                    children.push((k, ChildRef::read(&mut r)?));
                }
                check_order(children.iter().map(|(k, _)| k.as_slice()), true)?;
                Self::Internal { level, children }
            }
            _ => return Err(FormatError::BadKind),
        };
        r.zeros()?;
        Ok(node)
    }
}

/// Keys must be strictly increasing; for internal nodes the first is empty.
fn check_order<'a>(
    mut keys: impl Iterator<Item = &'a [u8]>,
    first_empty: bool,
) -> Result<(), FormatError> {
    let mut prev = match keys.next() {
        None => return Ok(()),
        Some(k) if first_empty && !k.is_empty() => return Err(FormatError::NonCanonical),
        Some(k) => k,
    };
    for k in keys {
        if k <= prev {
            return Err(FormatError::NonCanonical);
        }
        prev = k;
    }
    Ok(())
}
