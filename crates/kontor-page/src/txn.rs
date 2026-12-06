//! Building a transaction: commitments, the signed statement, entries laid
//! out over log pages, and the submitter-signed manifest (spec doc 14 §5,
//! §8, §9).

use alloc::vec::Vec;

use kontor_caps::Entropy;
use kontor_crypto::{CipherSuite, EntryKey, commitment, merkle, sig};
use kontor_types::{AuthorId, Epoch, PageIndex, RecordIndex, Seq, Version};

use crate::FormatError;
use crate::entry::{
    Ciphertext, Limits, Record, RecordInput, SubjectRef, record_ct_len, seal_record,
};
use crate::header::{Header, Location, LogPageId, PageKind};
use crate::log::{BlindId, SignedStatement, Statement, TxKind, pack, plan};
use crate::manifest::{AuthorProof, LogManifest, SignedLogManifest};
use crate::page::{HashedPage, build_log_pages};
use crate::tree::RecordAddr;

/// One record to write, with its subject key generation for a subject row.
pub struct RecordSpec<'a, S: CipherSuite> {
    /// The record.
    pub record: Record,
    /// For a subject row: the generation and `N_e,s`.
    pub subject: Option<(SubjectRef, &'a EntryKey<S>)>,
}

/// A record with the blind it was committed with. Authors keep these for
/// queued offline writes, so they can re-encrypt later (doc 14 §8).
pub struct Committed<'a, S: CipherSuite> {
    /// The record and subject.
    pub spec: RecordSpec<'a, S>,
    /// Its blind.
    pub blind: [u8; 32],
}

/// What a transaction is about, besides its records.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TxMeta {
    /// Where it belongs.
    pub location: Location,
    /// The author.
    pub author: AuthorId,
    /// The author's sequence number.
    pub seq: Seq,
    /// The kind.
    pub kind: TxKind,
    /// The read version `V`.
    pub read_version: Version,
    /// Blinded read set, sorted and unique.
    pub read_set: Vec<BlindId>,
    /// Blinded write set, sorted and unique.
    pub write_set: Vec<BlindId>,
}

/// A transaction ready to submit.
pub struct BuiltTx<S: CipherSuite> {
    /// The envelope.
    pub envelope: SignedStatement<S>,
    /// Each log page and its hash, in page order.
    pub pages: Vec<HashedPage<S::Digest>>,
    /// The submitter-signed manifest.
    pub manifest: SignedLogManifest<S>,
}

/// Commits to records with fresh blinds and signs the author content
/// statement, so anyone with the right capability can submit it (a relay,
/// or the author after reconnecting).
pub fn commit_and_sign<'a, S: CipherSuite, E: Entropy>(
    meta: &TxMeta,
    records: Vec<RecordSpec<'a, S>>,
    author_key: &sig::SigningKey<S>,
    entropy: &mut E,
) -> Result<(SignedStatement<S>, Vec<Committed<'a, S>>), FormatError> {
    let (statement, committed) = commit(meta, records, entropy)?;
    Ok((
        SignedStatement::sign(statement, author_key, entropy)?,
        committed,
    ))
}

/// Commits to records with fresh blinds for a transaction its author will
/// submit itself: the statement is not signed on its own, since the
/// author's submitter statement will cover it (D-226). Saves a signature
/// and its verification per transaction.
pub fn commit_own<'a, S: CipherSuite, E: Entropy>(
    meta: &TxMeta,
    records: Vec<RecordSpec<'a, S>>,
    entropy: &mut E,
) -> Result<(SignedStatement<S>, Vec<Committed<'a, S>>), FormatError> {
    let (statement, committed) = commit(meta, records, entropy)?;
    Ok((SignedStatement::self_submitted(statement), committed))
}

/// A statement before any signature, and the committed records.
type Committing<'a, S, D> = (Statement<D>, Vec<Committed<'a, S>>);

fn commit<'a, S: CipherSuite, E: Entropy>(
    meta: &TxMeta,
    records: Vec<RecordSpec<'a, S>>,
    entropy: &mut E,
) -> Result<Committing<'a, S, S::Digest>, FormatError> {
    let mut committed = Vec::with_capacity(records.len());
    for spec in records {
        let mut blind = [0u8; 32];
        entropy
            .fill(&mut blind)
            .map_err(kontor_crypto::CryptoError::Entropy)?;
        committed.push(Committed { spec, blind });
    }
    let leaves = commitments(&committed)?;
    let root = merkle::root::<S>(&leaves).ok_or(FormatError::NonCanonical)?;
    let statement = Statement {
        partition: meta.location.partition,
        author: meta.author,
        seq: meta.seq,
        kind: meta.kind,
        read_version: meta.read_version,
        record_count: u16::try_from(committed.len()).map_err(|_| FormatError::TooLarge)?,
        root,
        read_set: meta.read_set.clone(),
        write_set: meta.write_set.clone(),
    };
    Ok((statement, committed))
}

fn commitments<S: CipherSuite>(
    records: &[Committed<'_, S>],
) -> Result<Vec<S::Digest>, FormatError> {
    records
        .iter()
        .map(|c| Ok(commitment::<S>(&c.spec.record.encode()?, &c.blind)))
        .collect()
}

/// Seals the entries of a signed transaction under `entry_key`, which is
/// `N_e,w` for `epoch` and `window` (subject records use the subject keys
/// derived from it), lays out its pages, and has `submitter` sign the
/// manifest. Used for fresh
/// writes and for re-encrypting a queued or relayed transaction under the
/// current epoch, keeping the author's statement (doc 14 §8).
#[expect(
    clippy::too_many_arguments,
    reason = "every input is a distinct part of the transaction"
)]
pub fn assemble<S: CipherSuite, E: Entropy>(
    envelope: SignedStatement<S>,
    records: &[Committed<'_, S>],
    location: Location,
    (epoch, window): (Epoch, u64),
    entry_key: &EntryKey<S>,
    submitter: (AuthorId, &sig::SigningKey<S>),
    limits: &Limits,
    entropy: &mut E,
) -> Result<BuiltTx<S>, FormatError> {
    let s = envelope.statement();
    let leaves = commitments(records)?;
    if merkle::root::<S>(&leaves) != Some(s.root) || usize::from(s.record_count) != records.len() {
        return Err(FormatError::Provenance);
    }
    let mut paths = Vec::with_capacity(records.len());
    let mut lens = Vec::with_capacity(records.len());
    for (i, c) in records.iter().enumerate() {
        let path = merkle::path::<S>(&leaves, i).ok_or(FormatError::NonCanonical)?;
        let input = RecordInput {
            record: &c.spec.record,
            blind: &c.blind,
            record_count: s.record_count,
            path: &path,
            subject: c.spec.subject,
        };
        lens.push(record_ct_len(&input, limits)?);
        paths.push(path);
    }
    let env = envelope.encode()?;
    let layout = plan(env.len(), &lens, limits)?;
    let mut entries = Vec::with_capacity(records.len());
    for (i, ((c, path), page_index)) in records.iter().zip(&paths).zip(&layout.entries).enumerate()
    {
        let addr = RecordAddr {
            epoch,
            window,
            author: s.author,
            seq: s.seq,
            page_index: *page_index,
            record_index: RecordIndex::from_u16(
                u16::try_from(i).map_err(|_| FormatError::TooLarge)?,
            ),
        };
        let input = RecordInput {
            record: &c.spec.record,
            blind: &c.blind,
            record_count: s.record_count,
            path,
            subject: c.spec.subject,
        };
        entries.push(seal_record(
            entry_key,
            location.partition,
            &addr,
            &input,
            limits,
        )?);
    }
    let bodies = pack(&env, &entries, limits)?;
    let header = Header {
        suite: S::ID,
        location,
        epoch,
        kind: PageKind::Log(LogPageId {
            author: s.author,
            seq: s.seq,
            page_index: PageIndex::ZERO,
        }),
    };
    let pages = build_log_pages::<S>(&header, bodies)?;
    let manifest = LogManifest {
        location,
        author: s.author,
        seq: s.seq,
        epoch,
        window,
        pages: pages.iter().map(|(_, h)| *h).collect(),
    };
    let manifest =
        SignedLogManifest::sign(manifest, &envelope, submitter.0, submitter.1, None, entropy)?;
    Ok(BuiltTx {
        envelope,
        pages,
        manifest,
    })
}

/// Lays out already-sealed entries of a transaction again and has
/// `submitter` sign the new manifest: used by re-keying (doc 14 §7), whose
/// re-sealed entries keep their lengths, so every entry keeps its page and
/// record address. `carried` is what the replaced manifest carries for
/// its envelope ([`SignedLogManifest::carry`]): a self-submitted envelope
/// keeps its author's submitter statement (D-226).
#[expect(
    clippy::too_many_arguments,
    reason = "every input is a distinct part of the transaction"
)]
pub fn repack<S: CipherSuite, E: Entropy>(
    envelope: SignedStatement<S>,
    entries: &[Ciphertext],
    location: Location,
    (epoch, window): (Epoch, u64),
    submitter: (AuthorId, &sig::SigningKey<S>),
    carried: Option<AuthorProof<S>>,
    limits: &Limits,
    entropy: &mut E,
) -> Result<BuiltTx<S>, FormatError> {
    let s = envelope.statement();
    if usize::from(s.record_count) != entries.len() {
        return Err(FormatError::Provenance);
    }
    let bodies = pack(&envelope.encode()?, entries, limits)?;
    let header = Header {
        suite: S::ID,
        location,
        epoch,
        kind: PageKind::Log(LogPageId {
            author: s.author,
            seq: s.seq,
            page_index: PageIndex::ZERO,
        }),
    };
    let pages = build_log_pages::<S>(&header, bodies)?;
    let manifest = LogManifest {
        location,
        author: s.author,
        seq: s.seq,
        epoch,
        window,
        pages: pages.iter().map(|(_, h)| *h).collect(),
    };
    let proof = if envelope.is_self_submitted() {
        Some(carried.ok_or(FormatError::Provenance)?)
    } else {
        None
    };
    let manifest = SignedLogManifest::sign(
        manifest,
        &envelope,
        submitter.0,
        submitter.1,
        proof,
        entropy,
    )?;
    Ok(BuiltTx {
        envelope,
        pages,
        manifest,
    })
}
