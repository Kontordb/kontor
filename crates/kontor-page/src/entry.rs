//! Entries: encrypted log records and merged values, and their
//! verification typestate `Entry<Sealed> → Entry<Opened> → Entry<Verified>`
//! (spec doc 14 §3–§5, §9).
//!
//! A record entry has two layers. The outer layer, under the entry key
//! `N_e`, holds the subject reference (if any), the record's Merkle path,
//! and the payload. For a subject row the payload is itself encrypted under
//! the subject entry key `N_e,s`, so destroying the subject secret makes the
//! record, its key, and its blind unreadable (D-151), while members can
//! still see which subject generation an entry belongs to. The outer
//! plaintext is padded to a size class (D-183).

use alloc::vec::Vec;
use core::marker::PhantomData;

use kontor_crypto::{CipherSuite, DigestBytes, EntryKey, commitment, merkle, siv};
use kontor_types::{PartitionId, Version};

use crate::FormatError;
use crate::codec::{Reader, Writer, add, sub};
use crate::header::HEADER_LEN;
use crate::log::{StatementRecords, VerifiedStatement};
use crate::manifest::AcceptedRoot;
use crate::tree::{MAX_KEY_LEN, NODE_HEADER_LEN, RecordAddr};
use kontor_types::PageSize;

/// AEAD tag length, the same in every suite.
pub const TAG_LEN: usize = 16;

/// A synthetic-IV ciphertext as stored: the IV and the AEAD output.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Ciphertext {
    /// The stored synthetic IV.
    pub siv: [u8; 32],
    /// Ciphertext and tag.
    pub ciphertext: Vec<u8>,
}

impl Ciphertext {
    fn from_siv<S: CipherSuite>(c: &siv::SivCiphertext<S>) -> Self {
        Self {
            siv: *c.siv(),
            ciphertext: c.ciphertext().to_vec(),
        }
    }

    fn to_siv<S: CipherSuite>(&self) -> siv::SivCiphertext<S> {
        siv::SivCiphertext::from_parts(self.siv, self.ciphertext.clone())
    }

    /// Encoded length: IV plus ciphertext.
    pub fn len(&self) -> usize {
        self.ciphertext.len().saturating_add(32)
    }

    /// Whether the ciphertext is empty (never true for a valid entry).
    pub fn is_empty(&self) -> bool {
        self.ciphertext.is_empty()
    }
}

/// A subject key generation, named by a blinded subject tag (D-192).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub struct SubjectRef {
    /// `PRF(B, "kontor/v1/blind-subject" || subject_id)`, truncated.
    pub tag: [u8; 16],
    /// The subject's key generation.
    pub generation: u32,
}

impl SubjectRef {
    pub(crate) fn write_opt(s: Option<&Self>, w: &mut Writer) {
        match s {
            None => {
                w.u8(0);
            }
            Some(s) => {
                w.u8(1).put(&s.tag).u32(s.generation);
            }
        }
    }

    pub(crate) fn read_opt(r: &mut Reader<'_>) -> Result<Option<Self>, FormatError> {
        match r.u8()? {
            0 => Ok(None),
            1 => Ok(Some(Self {
                tag: r.array()?,
                generation: r.u32()?,
            })),
            _ => Err(FormatError::NonCanonical),
        }
    }
}

/// What a record does to its row.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    /// Sets the row's value.
    Put,
    /// Removes the row.
    Delete,
    /// Adds a signed 64-bit delta to a counter row (a CRDT, mergeable
    /// keyspaces only).
    CounterAdd,
    /// Shreds a subject key generation (D-182): the key is the subject tag,
    /// the value the generation.
    Shred,
}

/// A logical write record `r_i` (doc 14 §5).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Record {
    /// The operation.
    pub op: Op,
    /// The row key (for a shred, the 16-byte subject tag).
    pub key: Vec<u8>,
    /// The value (empty for a delete; 8 bytes for a counter delta; the
    /// 4-byte generation for a shred).
    pub value: Vec<u8>,
}

impl Record {
    /// Canonical encoding: `op || key || value`, length-prefixed.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        self.check()?;
        let op = match self.op {
            Op::Put => 1,
            Op::Delete => 2,
            Op::CounterAdd => 3,
            Op::Shred => 4,
        };
        let mut w = Writer::new();
        w.u8(op).bytes16(&self.key)?.bytes32(&self.value)?;
        Ok(w.finish())
    }

    /// Decodes a canonical encoding.
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        let mut r = Reader::new(bytes);
        let op = match r.u8()? {
            1 => Op::Put,
            2 => Op::Delete,
            3 => Op::CounterAdd,
            4 => Op::Shred,
            _ => return Err(FormatError::BadKind),
        };
        let key = r.bytes16()?.to_vec();
        let value = r.bytes32()?.to_vec();
        r.finish()?;
        let rec = Self { op, key, value };
        rec.check()?;
        Ok(rec)
    }

    fn check(&self) -> Result<(), FormatError> {
        if self.key.len() > MAX_KEY_LEN {
            return Err(FormatError::TooLarge);
        }
        let ok = match self.op {
            Op::Put => true,
            Op::Delete => self.value.is_empty(),
            Op::CounterAdd => self.value.len() == 8,
            Op::Shred => self.key.len() == 16 && self.value.len() == 4,
        };
        if ok {
            Ok(())
        } else {
            Err(FormatError::NonCanonical)
        }
    }

    /// The counter delta of a [`Op::CounterAdd`] record.
    pub fn delta(&self) -> Option<i64> {
        match self.op {
            Op::CounterAdd => <[u8; 8]>::try_from(self.value.as_slice())
                .ok()
                .map(i64::from_be_bytes),
            _ => None,
        }
    }

    /// The subject generation a [`Op::Shred`] record retires.
    pub fn shred_target(&self) -> Option<SubjectRef> {
        match self.op {
            Op::Shred => Some(SubjectRef {
                tag: <[u8; 16]>::try_from(self.key.as_slice()).ok()?,
                generation: u32::from_be_bytes(<[u8; 4]>::try_from(self.value.as_slice()).ok()?),
            }),
            _ => None,
        }
    }
}

/// Size limits that follow from the page size.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Limits {
    /// Bytes of a log page after the header.
    pub log_body: usize,
    /// Bytes of a tree page's plaintext body.
    pub tree_body: usize,
    /// Largest padded outer plaintext of a record entry: small enough that
    /// a leaf holds it with a maximum-length key.
    pub max_outer: usize,
}

/// Fixed bytes of a record leaf entry besides the key and ciphertext:
/// key length 2, kind 1, address 38, position 8, IV 32, length 4.
const LEAF_RECORD_FIXED: usize = 85;

impl Limits {
    /// Limits for this page size.
    pub fn new(page_size: PageSize) -> Result<Self, FormatError> {
        let page = page_size.to_usize().map_err(|_| FormatError::TooLarge)?;
        let log_body = sub(page, HEADER_LEN)?;
        let tree_body = sub(log_body, TAG_LEN)?;
        let leaf_room = sub(tree_body, NODE_HEADER_LEN)?;
        let max_outer = sub(
            sub(sub(leaf_room, LEAF_RECORD_FIXED)?, MAX_KEY_LEN)?,
            TAG_LEN,
        )?;
        Ok(Self {
            log_body,
            tree_body,
            max_outer,
        })
    }

    /// The padded size for an outer plaintext of `len` bytes: the smallest
    /// power of two from 128 up that holds it, or `max_outer` (D-183).
    pub fn size_class(&self, len: usize) -> Result<usize, FormatError> {
        let mut class = 128usize;
        while class < len && class < self.max_outer {
            class = class.checked_mul(2).ok_or(FormatError::TooLarge)?;
        }
        let class = class.min(self.max_outer);
        if len > class {
            Err(FormatError::TooLarge)
        } else {
            Ok(class)
        }
    }
}

/// Associated data of a record entry: `partition || epoch || window ||
/// author || seq || page_index || record_index` (doc 14 §3, §12), after a
/// kind byte.
pub fn record_ad(partition: PartitionId, addr: &RecordAddr) -> Vec<u8> {
    let mut w = Writer::with_capacity(63);
    w.u8(1)
        .put(&partition.to_bytes())
        .put(&addr.epoch.to_be_bytes())
        .put(&addr.window.to_be_bytes())
        .put(&addr.author.to_bytes())
        .put(&addr.seq.to_be_bytes())
        .u32(addr.page_index.to_u32())
        .u16(addr.record_index.to_u16());
    w.finish()
}

/// Associated data of a merged value: `partition || row_id ||
/// end_position` (D-188), after a kind byte.
pub fn merged_ad(partition: PartitionId, row_id: &[u8; 32], end: Version) -> Vec<u8> {
    let mut w = Writer::with_capacity(57);
    w.u8(2)
        .put(&partition.to_bytes())
        .put(row_id)
        .put(&end.to_be_bytes());
    w.finish()
}

/// What the writer of a record entry supplies.
pub struct RecordInput<'a, S: CipherSuite> {
    /// The record.
    pub record: &'a Record,
    /// Its random 32-byte blind (doc 14 §5).
    pub blind: &'a [u8; 32],
    /// The number of records in the transaction.
    pub record_count: u16,
    /// The record's Merkle path in the transaction's commitment tree.
    pub path: &'a [S::Digest],
    /// For a subject row: its generation and the key `N_e,s`.
    pub subject: Option<(SubjectRef, &'a EntryKey<S>)>,
}

fn record_plain(blind: &[u8; 32], record: &[u8]) -> Result<Vec<u8>, FormatError> {
    let mut w = Writer::new();
    w.put(blind).bytes32(record)?;
    Ok(w.finish())
}

/// The ciphertext length (without IV) of a record entry, known before
/// sealing so the writer can lay out pages first (the page index is part
/// of the associated data).
pub fn record_ct_len<S: CipherSuite>(
    input: &RecordInput<'_, S>,
    limits: &Limits,
) -> Result<usize, FormatError> {
    let plain = add(36, input.record.encode()?.len())?;
    let payload = if input.subject.is_some() {
        add(add(plain, 32)?, TAG_LEN)?
    } else {
        plain
    };
    let path = input
        .path
        .len()
        .checked_mul(<S::Digest as DigestBytes>::LEN)
        .ok_or(FormatError::TooLarge)?;
    let subject = if input.subject.is_some() { 21 } else { 1 };
    let outer = add(add(add(subject, 7)?, path)?, payload)?;
    add(limits.size_class(outer)?, TAG_LEN)
}

/// Encrypts a record entry under `N_e` (and `N_e,s` for a subject row).
pub fn seal_record<S: CipherSuite>(
    key: &EntryKey<S>,
    partition: PartitionId,
    addr: &RecordAddr,
    input: &RecordInput<'_, S>,
    limits: &Limits,
) -> Result<Ciphertext, FormatError> {
    let ad = record_ad(partition, addr);
    let plain = record_plain(input.blind, &input.record.encode()?)?;
    let payload = match &input.subject {
        None => plain,
        Some((_, subject_key)) => {
            let inner = siv::seal(*subject_key, &ad, &plain)?;
            let mut w = Writer::new();
            w.put(inner.siv()).put(inner.ciphertext());
            w.finish()
        }
    };
    let mut w = Writer::new();
    SubjectRef::write_opt(input.subject.as_ref().map(|(s, _)| s), &mut w);
    w.u16(input.record_count);
    let path_len = u8::try_from(input.path.len()).map_err(|_| FormatError::TooLarge)?;
    w.u8(path_len);
    for p in input.path {
        w.put(p.as_ref());
    }
    w.bytes32(&payload)?;
    let class = limits.size_class(w.len())?;
    w.pad_to(class)?;
    let outer = siv::seal(key, &ad, &w.finish())?;
    Ok(Ciphertext::from_siv(&outer))
}

/// Encrypts a CRDT merged value (doc 14 §4, D-179, D-188).
pub fn seal_merged<S: CipherSuite>(
    key: &EntryKey<S>,
    partition: PartitionId,
    row_id: &[u8; 32],
    end: Version,
    value: &[u8],
) -> Result<Ciphertext, FormatError> {
    let ad = merged_ad(partition, row_id, end);
    let mut w = Writer::new();
    w.put(&key.merge_blind(row_id, end)).bytes32(value)?;
    Ok(Ciphertext::from_siv(&siv::seal(key, &ad, &w.finish())?))
}

/// What a sealed entry's integrity was checked against.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Anchor<D> {
    /// A log page listed in the submitter-signed manifest with this hash.
    Log {
        /// The manifest hash.
        manifest: D,
    },
    /// A tree page reached from the root with this hash.
    Tree {
        /// The root page hash.
        root: D,
    },
}

/// Where a sealed entry came from.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Origin {
    /// A record in a log page.
    Log(RecordAddr),
    /// A record copied into a leaf.
    LeafRecord {
        /// The leaf key.
        key: Vec<u8>,
        /// Where the record lives in the log.
        addr: RecordAddr,
        /// The row's last-write position.
        position: Version,
    },
    /// A merged value in a leaf.
    LeafMerged {
        /// The leaf key.
        key: Vec<u8>,
        /// The rebuild's end epoch.
        epoch: kontor_types::Epoch,
        /// The rebuild's end position.
        position: Version,
        /// The row's blinded identifier.
        row_id: [u8; 32],
        /// The subject generation, for subject rows.
        subject: Option<SubjectRef>,
    },
}

/// An entry whose page was verified, not yet decrypted.
pub struct Sealed<S: CipherSuite> {
    pub(crate) partition: PartitionId,
    pub(crate) origin: Origin,
    pub(crate) anchor: Anchor<S::Digest>,
    pub(crate) ct: Ciphertext,
}

/// The payload of an opened record entry.
enum Payload {
    Plain { blind: [u8; 32], record: Vec<u8> },
    SubjectSealed(Ciphertext),
}

/// An opened entry: decrypted and authenticated by its key, but not yet
/// checked against its transaction's signed statement.
pub struct Opened<S: CipherSuite> {
    partition: PartitionId,
    origin: Origin,
    anchor: Anchor<S::Digest>,
    subject: Option<SubjectRef>,
    record_count: u16,
    path: Vec<S::Digest>,
    payload: Payload,
    merged: Option<Vec<u8>>,
}

/// A verified entry: the only form that reaches query execution (doc 13
/// §6).
pub struct Verified<S: CipherSuite> {
    partition: PartitionId,
    origin: Origin,
    subject: Option<SubjectRef>,
    content: Content,
    suite: PhantomData<fn() -> S>,
}

/// A verified entry's content.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Content {
    /// A record, checked against its author's signed statement.
    Record(Record),
    /// A merged value from a cross-checked tree.
    Merged(Vec<u8>),
}

/// An entry in one of the typestate stages.
pub struct Entry<St> {
    st: St,
}

impl<S: CipherSuite> Entry<Sealed<S>> {
    pub(crate) const fn new(st: Sealed<S>) -> Self {
        Self { st }
    }

    /// Where the entry came from.
    pub const fn origin(&self) -> &Origin {
        &self.st.origin
    }

    /// The stored ciphertext, as a rebuild copies it verbatim (doc 14 §4).
    pub const fn ciphertext(&self) -> &Ciphertext {
        &self.st.ct
    }

    /// The subject generation of a merged value, readable without keys of
    /// the entry layer.
    pub const fn merged_subject(&self) -> Option<SubjectRef> {
        match &self.st.origin {
            Origin::LeafMerged { subject, .. } => *subject,
            _ => None,
        }
    }

    /// Re-encrypts a record entry for re-keying (doc 14 §7): opens the
    /// outer layer with `old`, re-seals a subject payload from `subject.0`
    /// to `subject.1` if given (otherwise a subject payload is carried over
    /// unchanged, as for a shredded generation), and seals the outer layer
    /// under `new`. Associated data, padding, Merkle path, and blind are
    /// unchanged, so commitments and the author statement still verify and
    /// the ciphertext length stays the same.
    pub fn reseal(
        &self,
        old: &EntryKey<S>,
        new: &EntryKey<S>,
        subject: Option<(&EntryKey<S>, &EntryKey<S>)>,
    ) -> Result<Ciphertext, FormatError> {
        let addr = match &self.st.origin {
            Origin::Log(a) | Origin::LeafRecord { addr: a, .. } => *a,
            Origin::LeafMerged { .. } => return Err(FormatError::BadKind),
        };
        let ad = record_ad(self.st.partition, &addr);
        let mut outer = siv::open(old, &ad, &self.st.ct.to_siv::<S>())?;
        let mut r = Reader::new(&outer);
        let has_subject = SubjectRef::read_opt(&mut r)?.is_some();
        let _count = r.u16()?;
        let path_len = r.u8()?;
        for _ in 0..path_len {
            r.digest::<S::Digest>()?;
        }
        let before = sub(outer.len(), r.remaining())?;
        let payload = r.bytes32()?.to_vec();
        if let (true, Some((old_s, new_s))) = (has_subject, subject) {
            let mut p = Reader::new(&payload);
            let siv_bytes = p.array()?;
            let n = p.remaining();
            let inner = siv::SivCiphertext::<S>::from_parts(siv_bytes, p.take(n)?.to_vec());
            let plain = siv::open(old_s, &ad, &inner)?;
            let resealed = siv::seal(new_s, &ad, &plain)?;
            let mut w = Writer::new();
            w.put(resealed.siv()).put(resealed.ciphertext());
            let new_payload = w.finish();
            if new_payload.len() != payload.len() {
                return Err(FormatError::NonCanonical);
            }
            let start = add(before, 4)?;
            let end = add(start, payload.len())?;
            let dst = outer.get_mut(start..end).ok_or(FormatError::Truncated)?;
            dst.copy_from_slice(&new_payload);
        }
        Ok(Ciphertext::from_siv(&siv::seal(new, &ad, &outer)?))
    }

    /// Decrypts the entry with `N_e` for its epoch. A merged value of a
    /// subject row needs `N_e,s` instead.
    pub fn open(self, key: &EntryKey<S>) -> Result<Entry<Opened<S>>, FormatError> {
        let st = self.st;
        match &st.origin {
            Origin::Log(addr) | Origin::LeafRecord { addr, .. } => {
                let ad = record_ad(st.partition, addr);
                let outer = siv::open(key, &ad, &st.ct.to_siv::<S>())?;
                let mut r = Reader::new(&outer);
                let subject = SubjectRef::read_opt(&mut r)?;
                let record_count = r.u16()?;
                let path_len = r.u8()?;
                let mut path = Vec::new();
                for _ in 0..path_len {
                    path.push(r.digest::<S::Digest>()?);
                }
                let payload = r.bytes32()?;
                let payload = if subject.is_some() {
                    let mut p = Reader::new(payload);
                    let siv_bytes = p.array()?;
                    let n = p.remaining();
                    Payload::SubjectSealed(Ciphertext {
                        siv: siv_bytes,
                        ciphertext: p.take(n)?.to_vec(),
                    })
                } else {
                    let mut p = Reader::new(payload);
                    let blind = p.array()?;
                    let record = p.bytes32()?.to_vec();
                    p.finish()?;
                    Payload::Plain { blind, record }
                };
                r.zeros()?;
                Ok(Entry {
                    st: Opened {
                        partition: st.partition,
                        origin: st.origin,
                        anchor: st.anchor,
                        subject,
                        record_count,
                        path,
                        payload,
                        merged: None,
                    },
                })
            }
            Origin::LeafMerged {
                row_id,
                position,
                subject,
                ..
            } => {
                let ad = merged_ad(st.partition, row_id, *position);
                let plain = siv::open(key, &ad, &st.ct.to_siv::<S>())?;
                let mut r = Reader::new(&plain);
                let blind: [u8; 32] = r.array()?;
                if blind != key.merge_blind(row_id, *position) {
                    return Err(FormatError::NonCanonical);
                }
                let value = r.bytes32()?.to_vec();
                r.finish()?;
                let subject = *subject;
                Ok(Entry {
                    st: Opened {
                        partition: st.partition,
                        origin: st.origin,
                        anchor: st.anchor,
                        subject,
                        record_count: 0,
                        path: Vec::new(),
                        payload: Payload::Plain {
                            blind,
                            record: Vec::new(),
                        },
                        merged: Some(value),
                    },
                })
            }
        }
    }
}

impl<S: CipherSuite> Entry<Opened<S>> {
    /// The subject generation, for a subject row.
    pub const fn subject(&self) -> Option<SubjectRef> {
        self.st.subject
    }

    /// Whether the record payload still needs the subject key.
    pub const fn needs_subject_key(&self) -> bool {
        matches!(self.st.payload, Payload::SubjectSealed(_))
    }

    /// Decrypts a subject row's payload with `N_e,s`.
    pub fn open_subject(self, key: &EntryKey<S>) -> Result<Self, FormatError> {
        let mut st = self.st;
        let addr = match &st.origin {
            Origin::Log(a) | Origin::LeafRecord { addr: a, .. } => *a,
            Origin::LeafMerged { .. } => return Err(FormatError::BadKind),
        };
        let Payload::SubjectSealed(ct) = &st.payload else {
            return Err(FormatError::BadKind);
        };
        let ad = record_ad(st.partition, &addr);
        let plain = siv::open(key, &ad, &ct.to_siv::<S>())?;
        let mut p = Reader::new(&plain);
        let blind = p.array()?;
        let record = p.bytes32()?.to_vec();
        p.finish()?;
        st.payload = Payload::Plain { blind, record };
        Ok(Self { st })
    }

    /// Checks a record against its transaction's verified statement: the
    /// commitment `c_i = H(r_i || blind_i)` must be leaf `record_index` of
    /// the signed root `R` (doc 14 §5). A record from a leaf must also carry
    /// the leaf's key, so a rebuilder cannot move a row.
    pub fn verify(
        self,
        statement: &VerifiedStatement<S>,
    ) -> Result<Entry<Verified<S>>, FormatError> {
        self.verify_records(&statement.records())
    }

    /// [`Entry::verify`] against what a verified statement vouches for.
    pub fn verify_records(
        self,
        s: &StatementRecords<S::Digest>,
    ) -> Result<Entry<Verified<S>>, FormatError> {
        let st = self.st;
        let addr = match &st.origin {
            Origin::Log(a) | Origin::LeafRecord { addr: a, .. } => *a,
            Origin::LeafMerged { .. } => return Err(FormatError::BadKind),
        };
        let Payload::Plain { blind, record } = &st.payload else {
            return Err(FormatError::NeedsSubjectKey);
        };
        if s.partition != st.partition
            || s.author != addr.author
            || s.seq != addr.seq
            || s.record_count != st.record_count
        {
            return Err(FormatError::Provenance);
        }
        let c = commitment::<S>(record, blind);
        let index = u64::from(addr.record_index.to_u16());
        if !merkle::verify::<S>(&c, index, u64::from(st.record_count), &st.path, &s.root) {
            return Err(FormatError::Provenance);
        }
        let record = Record::decode(record)?;
        if let Origin::LeafRecord { key, .. } = &st.origin
            && (key != &record.key || record.op != Op::Put)
        {
            return Err(FormatError::Provenance);
        }
        Ok(Entry {
            st: Verified {
                partition: st.partition,
                origin: st.origin,
                subject: st.subject,
                content: Content::Record(record),
                suite: PhantomData,
            },
        })
    }

    /// Accepts a merged value whose page chains to a cross-checked root
    /// (D-167: merged values are authenticated by the rebuild cross-check).
    pub fn verify_merged(
        self,
        accepted: &AcceptedRoot<S>,
    ) -> Result<Entry<Verified<S>>, FormatError> {
        let st = self.st;
        let Anchor::Tree { root } = st.anchor else {
            return Err(FormatError::Provenance);
        };
        let Some(value) = st.merged else {
            return Err(FormatError::BadKind);
        };
        if root != accepted.root_hash() || st.partition != accepted.partition() {
            return Err(FormatError::Provenance);
        }
        Ok(Entry {
            st: Verified {
                partition: st.partition,
                origin: st.origin,
                subject: st.subject,
                content: Content::Merged(value),
                suite: PhantomData,
            },
        })
    }
}

impl<S: CipherSuite> Entry<Verified<S>> {
    /// The entry's partition.
    pub const fn partition(&self) -> PartitionId {
        self.st.partition
    }

    /// Where the entry came from.
    pub const fn origin(&self) -> &Origin {
        &self.st.origin
    }

    /// The subject generation, for a subject row.
    pub const fn subject(&self) -> Option<SubjectRef> {
        self.st.subject
    }

    /// The verified content.
    pub const fn content(&self) -> &Content {
        &self.st.content
    }

    /// The content, consuming the entry.
    pub fn into_content(self) -> Content {
        self.st.content
    }
}

/// Bytes a record entry occupies in a log page slot: length, IV,
/// ciphertext.
pub fn slot_len(ct: &Ciphertext) -> Result<usize, FormatError> {
    add(4, ct.len())
}
