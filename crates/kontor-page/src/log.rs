//! Log pages: the transaction envelope, the author content statement, and
//! how a transaction is laid out over unwrapped log pages (spec doc 14 §2,
//! §5, §9; D-190).
//!
//! A transaction's log pages hold its envelope first, continuing over as
//! many pages as it needs, then its entries in record order. An entry never
//! straddles pages: one that does not fit the rest of a page starts the next.
//! Each page body is `env_len u32 || envelope fragment || count u16 ||
//! entries || zeros`, and each entry is `len u32 || siv || ciphertext`.

use alloc::vec::Vec;

use kontor_caps::Entropy;
use kontor_crypto::{CipherSuite, DigestBytes, Label, SigContext, hash, sig};
use kontor_types::{AuthorId, PageIndex, PartitionId, RecordIndex, Seq, Version};

use crate::FormatError;
use crate::codec::{Reader, Writer, add, sub};
use crate::entry::{Ciphertext, Limits, TAG_LEN};
use crate::manifest::VerifiedLogManifest;

/// Kinds of transaction (doc 04 §4, D-182).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TxKind {
    /// A strictly serializable transaction.
    Serializable,
    /// A mergeable (CRDT) transaction.
    Mergeable,
    /// A shred: one record retiring a subject key generation.
    Shred,
}

impl TxKind {
    const fn code(self) -> u8 {
        match self {
            Self::Serializable => 1,
            Self::Mergeable => 2,
            Self::Shred => 3,
        }
    }

    const fn from_code(c: u8) -> Option<Self> {
        match c {
            1 => Some(Self::Serializable),
            2 => Some(Self::Mergeable),
            3 => Some(Self::Shred),
            _ => None,
        }
    }
}

/// A blinded identifier in a read or write set.
pub type BlindId = [u8; 32];

/// The author content statement (doc 14 §5): independent of any
/// ciphertext, so it survives re-encryption.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Statement<D> {
    /// The blinded partition.
    pub partition: PartitionId,
    /// The author.
    pub author: AuthorId,
    /// The author's sequence number.
    pub seq: Seq,
    /// The transaction kind.
    pub kind: TxKind,
    /// The read version `V`.
    pub read_version: Version,
    /// The number of records.
    pub record_count: u16,
    /// The commitment tree root `R`.
    pub root: D,
    /// Blinded read set: row and leaf identifiers, sorted, unique.
    pub read_set: Vec<BlindId>,
    /// Blinded write set: row and leaf identifiers (or a shred's
    /// tombstone), sorted, unique.
    pub write_set: Vec<BlindId>,
}

fn write_set(w: &mut Writer, set: &[BlindId]) -> Result<(), FormatError> {
    if set.windows(2).any(|p| matches!(p, [a, b] if a >= b)) {
        return Err(FormatError::NonCanonical);
    }
    w.len32(set.len())?;
    for id in set {
        w.put(id);
    }
    Ok(())
}

fn read_set(r: &mut Reader<'_>) -> Result<Vec<BlindId>, FormatError> {
    let n = r.len32()?;
    if r.remaining().checked_div(32).is_none_or(|most| n > most) {
        return Err(FormatError::Truncated);
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(r.array()?);
    }
    if out.windows(2).any(|p| matches!(p, [a, b] if a >= b)) {
        return Err(FormatError::NonCanonical);
    }
    Ok(out)
}

impl<D: DigestBytes> Statement<D> {
    fn write(&self, w: &mut Writer) -> Result<(), FormatError> {
        if self.record_count == 0 {
            return Err(FormatError::NonCanonical);
        }
        w.put(&self.partition.to_bytes())
            .put(&self.author.to_bytes())
            .put(&self.seq.to_be_bytes())
            .u8(self.kind.code())
            .put(&self.read_version.to_be_bytes())
            .u16(self.record_count)
            .put(self.root.as_ref());
        write_set(w, &self.read_set)?;
        write_set(w, &self.write_set)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, FormatError> {
        let s = Self {
            partition: PartitionId::from_bytes(r.array()?),
            author: AuthorId::from_bytes(r.array()?),
            seq: Seq::from_be_bytes(r.array()?),
            kind: TxKind::from_code(r.u8()?).ok_or(FormatError::BadKind)?,
            read_version: Version::from_be_bytes(r.array()?),
            record_count: r.u16()?,
            root: r.digest()?,
            read_set: read_set(r)?,
            write_set: read_set(r)?,
        };
        if s.record_count == 0 || s.author == AuthorId::ZERO {
            return Err(FormatError::NonCanonical);
        }
        Ok(s)
    }

    /// The signed message: the canonical encoding of every field.
    pub fn message(&self) -> Result<Vec<u8>, FormatError> {
        let mut w = Writer::new();
        self.write(&mut w)?;
        Ok(w.finish())
    }
}

/// The transaction envelope: a statement with its author's signature, or,
/// for a transaction its author submits itself, the statement alone (D-226):
/// the author's submitter statement over the manifest then covers it, and
/// one signature serves as both.
pub struct SignedStatement<S: CipherSuite> {
    statement: Statement<S::Digest>,
    /// `None`: self-submitted.
    signature: Option<sig::Signature<S>>,
}

/// A statement whose author signature verified.
pub struct VerifiedStatement<S: CipherSuite> {
    signed: SignedStatement<S>,
}

/// Envelope versions: 1 signed by the author, 2 self-submitted.
const ENVELOPE_SIGNED: u8 = 1;
const ENVELOPE_SELF: u8 = 2;

impl<S: CipherSuite> SignedStatement<S> {
    /// Signs `statement` as its author.
    pub fn sign<E: Entropy>(
        statement: Statement<S::Digest>,
        key: &sig::SigningKey<S>,
        entropy: &mut E,
    ) -> Result<Self, FormatError> {
        let signature = key.sign(entropy, SigContext::Txn, &statement.message()?)?;
        Ok(Self {
            statement,
            signature: Some(signature),
        })
    }

    /// A statement its author will submit itself, so that the author's
    /// submitter statement is its only signature (D-226). Only that author
    /// can submit it: [`crate::txn::assemble`] refuses anyone else.
    pub const fn self_submitted(statement: Statement<S::Digest>) -> Self {
        Self {
            statement,
            signature: None,
        }
    }

    /// Whether this envelope has no signature of its own.
    pub const fn is_self_submitted(&self) -> bool {
        self.signature.is_none()
    }

    /// The unverified statement.
    pub const fn statement(&self) -> &Statement<S::Digest> {
        &self.statement
    }

    /// Checks the author's signature, for an envelope that carries one.
    /// A self-submitted envelope needs its manifest:
    /// [`SignedStatement::verify_with`].
    pub fn verify(
        self,
        author: &sig::VerifyingKey<S>,
    ) -> Result<VerifiedStatement<S>, FormatError> {
        let Some(signature) = &self.signature else {
            return Err(FormatError::Provenance);
        };
        author.verify(SigContext::Txn, &self.statement.message()?, signature)?;
        Ok(VerifiedStatement { signed: self })
    }

    /// Checks that the author made this statement, given the verified
    /// manifest it arrived with and the author's key. A signed envelope is
    /// checked as [`SignedStatement::verify`] does. A self-submitted one
    /// must be covered by `manifest`, and then either `manifest` was
    /// submitted by the author (its verified signature is the author's), or
    /// it carries the author's original submitter statement from before a
    /// re-encryption ([`AuthorProof`](crate::manifest::AuthorProof)), which is checked here.
    pub fn verify_with(
        self,
        author: &sig::VerifyingKey<S>,
        manifest: &VerifiedLogManifest<S>,
    ) -> Result<VerifiedStatement<S>, FormatError> {
        if self.signature.is_some() {
            return self.verify(author);
        }
        if !manifest.covers(&self)? {
            return Err(FormatError::Provenance);
        }
        match manifest.signed().author_proof() {
            None if manifest.signed().submitter() == self.statement.author => {}
            None => return Err(FormatError::Provenance),
            Some(proof) => proof.check(author, &self.hash()?)?,
        }
        Ok(VerifiedStatement { signed: self })
    }

    /// The envelope encoding stored at the start of the log pages.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        let mut w = Writer::new();
        match &self.signature {
            Some(s) => {
                w.u8(ENVELOPE_SIGNED);
                self.statement.write(&mut w)?;
                w.put(&s.to_bytes());
            }
            None => {
                w.u8(ENVELOPE_SELF);
                self.statement.write(&mut w)?;
            }
        }
        Ok(w.finish())
    }

    /// Decodes an envelope.
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        let mut r = Reader::new(bytes);
        let version = r.u8()?;
        let statement = Statement::read(&mut r)?;
        let signature = match version {
            ENVELOPE_SIGNED => Some(sig::Signature::from_bytes(&r.array()?)?),
            ENVELOPE_SELF => None,
            _ => return Err(FormatError::BadVersion),
        };
        r.finish()?;
        Ok(Self {
            statement,
            signature,
        })
    }

    /// `H("kontor/v1/statement" || message || signature)`, or
    /// `H("kontor/v1/statement" || message)` when self-submitted: what the
    /// submitter statement covers (doc 14 §5). Parts are length-framed, so
    /// the two forms cannot collide.
    pub fn hash(&self) -> Result<S::Digest, FormatError> {
        let message = self.statement.message()?;
        Ok(match &self.signature {
            Some(s) => hash::<S>(Label::Statement, &[&message, &s.to_bytes()]),
            None => hash::<S>(Label::Statement, &[&message]),
        })
    }
}

impl<S: CipherSuite> VerifiedStatement<S> {
    /// The verified statement.
    pub const fn statement(&self) -> &Statement<S::Digest> {
        &self.signed.statement
    }

    /// What this statement vouches for about its records, without the
    /// signature or the read and write sets.
    pub fn records(&self) -> StatementRecords<S::Digest> {
        let s = &self.signed.statement;
        StatementRecords {
            partition: s.partition,
            author: s.author,
            seq: s.seq,
            record_count: s.record_count,
            root: s.root,
        }
    }

    /// The signed envelope.
    pub const fn signed(&self) -> &SignedStatement<S> {
        &self.signed
    }
}

/// What a verified statement vouches for about its records: enough to
/// check one against it ([`crate::entry::Entry::verify`]), at a fraction of
/// the size of the signed statement. Only made from a [`VerifiedStatement`],
/// so holding one means the signature was checked; a reader can keep many
/// of them where it cannot keep whole statements.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StatementRecords<D> {
    pub(crate) partition: PartitionId,
    pub(crate) author: AuthorId,
    pub(crate) seq: Seq,
    pub(crate) record_count: u16,
    pub(crate) root: D,
}

impl<S: CipherSuite> Clone for SignedStatement<S> {
    fn clone(&self) -> Self {
        Self {
            statement: self.statement.clone(),
            signature: self.signature.clone(),
        }
    }
}

impl<S: CipherSuite> Clone for VerifiedStatement<S> {
    fn clone(&self) -> Self {
        Self {
            signed: self.signed.clone(),
        }
    }
}

/// Bytes of a page body before the envelope fragment and the entries:
/// `env_len u32` and `count u16`.
const BODY_FIXED: usize = 6;

/// The length of an entry's ciphertext, given its padded outer plaintext.
pub fn ciphertext_len(class: usize) -> Result<usize, FormatError> {
    add(class, TAG_LEN)
}

/// Where each part of a transaction goes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Layout {
    /// Envelope bytes per page, for the pages that hold any.
    pub envelope: Vec<usize>,
    /// The page of each entry, in record order.
    pub entries: Vec<PageIndex>,
    /// Total pages.
    pub pages: u32,
}

/// Plans the layout of a transaction with an envelope of `env_len` bytes
/// and entries whose ciphertexts (without IV) have these lengths.
pub fn plan(
    env_len: usize,
    entry_ct_lens: &[usize],
    limits: &Limits,
) -> Result<Layout, FormatError> {
    let room = sub(limits.log_body, BODY_FIXED)?;
    let mut envelope = Vec::new();
    let mut left = env_len;
    let mut page: u32 = 0;
    let mut used;
    loop {
        let frag = left.min(room);
        envelope.push(frag);
        used = frag;
        left = sub(left, frag)?;
        if left == 0 {
            break;
        }
        page = page.checked_add(1).ok_or(FormatError::TooLarge)?;
    }
    let mut entries = Vec::with_capacity(entry_ct_lens.len());
    for &ct in entry_ct_lens {
        let slot = add(add(4, 32)?, ct)?;
        if slot > room {
            return Err(FormatError::TooLarge);
        }
        if add(used, slot)? > room {
            page = page.checked_add(1).ok_or(FormatError::TooLarge)?;
            used = 0;
        }
        used = add(used, slot)?;
        entries.push(PageIndex::from_u32(page));
    }
    let pages = page.checked_add(1).ok_or(FormatError::TooLarge)?;
    Ok(Layout {
        envelope,
        entries,
        pages,
    })
}

/// Builds the page bodies (without headers) of a transaction. `entries`
/// must have been sealed with the page indices from [`plan`].
pub fn pack(
    envelope: &[u8],
    entries: &[Ciphertext],
    limits: &Limits,
) -> Result<Vec<Vec<u8>>, FormatError> {
    let lens: Vec<usize> = entries.iter().map(|e| e.ciphertext.len()).collect();
    let layout = plan(envelope.len(), &lens, limits)?;
    let mut bodies = Vec::new();
    let mut env = envelope;
    let mut it = entries.iter().zip(layout.entries.iter()).peekable();
    for p in 0..layout.pages {
        let mut w = Writer::with_capacity(limits.log_body);
        let frag_len = usize::try_from(p)
            .ok()
            .and_then(|i| layout.envelope.get(i))
            .copied()
            .unwrap_or(0);
        let (frag, rest) = env
            .split_at_checked(frag_len)
            .ok_or(FormatError::Truncated)?;
        env = rest;
        w.bytes32(frag)?;
        let mut here = Vec::new();
        while let Some((e, _)) = it.next_if(|(_, idx)| idx.to_u32() == p) {
            here.push(e);
        }
        w.len16(here.len())?;
        for e in here {
            w.len32(e.ciphertext.len())?.put(&e.siv).put(&e.ciphertext);
        }
        w.pad_to(limits.log_body)?;
        bodies.push(w.finish());
    }
    Ok(bodies)
}

/// A decoded log page body.
pub struct LogBody {
    /// This page's envelope fragment.
    pub envelope: Vec<u8>,
    /// This page's entries.
    pub entries: Vec<Ciphertext>,
}

/// Decodes one log page body.
pub fn unpack_body(body: &[u8]) -> Result<LogBody, FormatError> {
    let mut r = Reader::new(body);
    let envelope = r.bytes32()?.to_vec();
    let n = r.u16()?;
    let mut entries = Vec::new();
    for _ in 0..n {
        let len = r.len32()?;
        let siv = r.array()?;
        let ciphertext = r.take(len)?.to_vec();
        if ciphertext.len() < TAG_LEN {
            return Err(FormatError::Truncated);
        }
        entries.push(Ciphertext { siv, ciphertext });
    }
    r.zeros()?;
    Ok(LogBody { envelope, entries })
}

/// A whole transaction read back from its pages.
pub struct Transaction {
    /// The envelope bytes.
    pub envelope: Vec<u8>,
    /// Each entry with its page and record index.
    pub entries: Vec<(PageIndex, RecordIndex, Ciphertext)>,
}

/// Reassembles a transaction from its page bodies in page order, and checks
/// that the layout is the canonical one [`pack`] produces.
pub fn unpack(bodies: &[&[u8]], limits: &Limits) -> Result<Transaction, FormatError> {
    let mut envelope = Vec::new();
    let mut entries = Vec::new();
    let mut flat = Vec::new();
    let mut record: u16 = 0;
    for (p, body) in bodies.iter().enumerate() {
        let page = PageIndex::from_u32(u32::try_from(p).map_err(|_| FormatError::TooLarge)?);
        let b = unpack_body(body)?;
        envelope.extend_from_slice(&b.envelope);
        for e in b.entries {
            entries.push((page, RecordIndex::from_u16(record), e.clone()));
            flat.push(e);
            record = record.checked_add(1).ok_or(FormatError::TooLarge)?;
        }
    }
    let canonical = pack(&envelope, &flat, limits)?;
    if canonical.len() != bodies.len()
        || canonical
            .iter()
            .zip(bodies)
            .any(|(a, b)| a.as_slice() != *b)
    {
        return Err(FormatError::NonCanonical);
    }
    Ok(Transaction { envelope, entries })
}
