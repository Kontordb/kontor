//! What the verified logs say: the control log and, per partition, the
//! transaction log, conflict resolver, accepted roots, shreds and rebuild
//! progress. It is a function of the entries applied, in order, and needs
//! no keys, so a storage node and a client that apply the same entries
//! hold the same state (spec doc 15 §9.1).

use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::vec::Vec;

use kontor_crypto::{CipherSuite, DigestBytes};
use kontor_page::entry::Limits;
use kontor_page::header::Location;
use kontor_page::log::{TxKind, VerifiedStatement};
use kontor_page::manifest::{
    AcceptedRoot, LogLink, RebuildManifest, RebuildSignature, Verdict, VerifiedLogManifest,
};
use kontor_types::{AuthorId, ControlPos, Epoch, LogTime, PartitionId, Seq, Version};

use crate::KvError;
use crate::codec::{Reader, Writer};
use crate::control::{Body, Control, Entry as ControlEntry, Mode};
use crate::log::Rekeyed;
use crate::resolver::Resolver;

/// What a client remembers to detect rollback (D-125): control and
/// partition log heads it has seen.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Checkpoint<D> {
    /// Control-log entries seen and the chain hash after the last.
    pub control: (ControlPos, D),
    /// Each partition's log position and chain hash.
    pub logs: Vec<(PartitionId, Version, D)>,
}

impl<D: DigestBytes> Checkpoint<D> {
    /// The stored form.
    pub fn encode(&self) -> Result<Vec<u8>, KvError> {
        let mut w = Writer::new();
        w.put(&self.control.0.to_u64().to_be_bytes())
            .put(self.control.1.as_ref())
            .len32(self.logs.len())?;
        for (p, v, chain) in &self.logs {
            w.put(&p.to_bytes())
                .put(&v.to_u64().to_be_bytes())
                .put(chain.as_ref());
        }
        Ok(w.finish())
    }

    /// Reads the stored form.
    pub fn decode(bytes: &[u8]) -> Result<Self, KvError> {
        let mut r = Reader::new(bytes);
        let digest = |r: &mut Reader<'_>| D::from_slice(r.take(D::LEN)?).ok_or(KvError::Corrupt);
        let control = (
            ControlPos::from_u64(u64::from_be_bytes(r.array()?)),
            digest(&mut r)?,
        );
        let n = r.len32()?;
        let mut logs = Vec::new();
        for _ in 0..n {
            let p = PartitionId::from_bytes(r.array()?);
            let v = Version::from_u64(u64::from_be_bytes(r.array()?));
            logs.push((p, v, digest(&mut r)?));
        }
        r.finish()?;
        Ok(Self { control, logs })
    }
}

/// A shred's deletion-epoch status (D-118, D-182).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ShredStatus {
    /// Rows are unreadable to honest readers once rebuilt; the secret
    /// still exists.
    Pending,
    /// The subject generation's secret is destroyed.
    Complete,
}

/// A transaction applied as a no-op because its write set did not match
/// its records (D-185), attributed to its author.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Flag {
    /// Where.
    pub position: Version,
    /// Who.
    pub author: AuthorId,
}

/// One committed transaction.
pub struct Commit<S: CipherSuite> {
    /// Its place in the hash chain.
    pub link: LogLink<S::Digest>,
    /// Shared between the node's and the client's log state while both run
    /// in one process: it holds a signature of several KiB.
    pub manifest: Rc<VerifiedLogManifest<S>>,
}

impl<S: CipherSuite> Clone for Commit<S> {
    fn clone(&self) -> Self {
        Self {
            link: self.link,
            manifest: Rc::clone(&self.manifest),
        }
    }
}

/// A shred and how far it has got.
pub struct ShredRec {
    /// Where it was ordered.
    pub position: Version,
    /// Its deletion-epoch status.
    pub status: ShredStatus,
}

/// One partition's state.
pub struct Part<S: CipherSuite> {
    /// Which partition of which keyspace and domain this is.
    pub location: Location,
    /// Size limits for its transactions.
    pub limits: Limits,
    /// Whether it is serializable or mergeable.
    pub mode: Mode,
    /// Its transactions, in order.
    pub commits: Vec<Commit<S>>,
    /// The position of each `(author, seq)`.
    pub by_tx: BTreeMap<(AuthorId, Seq), Version>,
    /// Conflict detection over blinded identifiers.
    pub resolver: Resolver,
    /// The trees accepted so far, oldest first.
    pub accepted: Vec<Rc<AcceptedRoot<S>>>,
    /// The shreds ordered so far.
    pub shreds: Vec<ShredRec>,
    /// How far each rebuilder has rebuilt.
    pub progress: BTreeMap<AuthorId, Version>,
    /// Transactions applied as no-ops.
    pub flags: Vec<Flag>,
    /// Re-keys applied (doc 14 §7).
    pub rekeys: u32,
    /// The chain hash at each position before each re-key, which rewrote
    /// the chain: a checkpoint from before one still names them.
    pub former: Vec<Vec<S::Digest>>,
}

impl<S: CipherSuite> Part<S> {
    /// The position of the newest transaction.
    pub fn head(&self) -> Version {
        Version::from_u64(u64::try_from(self.commits.len()).unwrap_or(u64::MAX))
    }

    /// The chain hash at `v`; zero at the start of the log.
    pub fn chain_at(&self, v: Version) -> S::Digest {
        self.commit(v)
            .map_or(S::Digest::ZERO, |c| c.link.chain::<S>())
    }

    /// The transaction at `v`.
    pub fn commit(&self, v: Version) -> Option<&Commit<S>> {
        let i = usize::try_from(v.to_u64()).ok()?.checked_sub(1)?;
        self.commits.get(i)
    }

    /// The epoch of the transaction at `v`.
    pub fn epoch_at(&self, v: Version) -> Epoch {
        self.commit(v)
            .map_or(Epoch::ZERO, |c| c.manifest.manifest().epoch)
    }

    /// The latest accepted tree ending at or before `v`.
    pub fn accepted_at(&self, v: Version) -> Option<&AcceptedRoot<S>> {
        self.accepted
            .iter()
            .rev()
            .map(Rc::as_ref)
            .find(|a| a.manifest().end <= v)
    }

    /// The recorded verdict on position `v`, from the accepted rebuild
    /// covering it (D-195).
    pub fn recorded(&self, v: Version) -> Option<Verdict> {
        self.accepted
            .iter()
            .find(|a| a.manifest().start < v && v <= a.manifest().end)
            .and_then(|a| {
                a.manifest()
                    .verdicts
                    .iter()
                    .find(|(p, _)| *p == v)
                    .map(|(_, d)| *d)
            })
    }
}

/// The state the verified logs lead to.
pub struct LogState<S: CipherSuite> {
    /// The control log.
    pub control: Control<S>,
    /// The control chain hash after each entry.
    pub control_heads: Vec<S::Digest>,
    /// Each partition.
    pub parts: BTreeMap<PartitionId, Part<S>>,
}

impl<S: CipherSuite> Default for LogState<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: CipherSuite> LogState<S> {
    /// The state before any entry.
    pub fn new() -> Self {
        Self {
            control: Control::new(),
            control_heads: Vec::new(),
            parts: BTreeMap::new(),
        }
    }

    /// A partition.
    pub fn part(&self, p: &PartitionId) -> Result<&Part<S>, KvError> {
        self.parts.get(p).ok_or(KvError::Missing)
    }

    /// A partition, to change.
    pub fn part_mut(&mut self, p: &PartitionId) -> Result<&mut Part<S>, KvError> {
        self.parts.get_mut(p).ok_or(KvError::Missing)
    }

    /// The ordering checks, for a transaction ordered at `log_time`.
    /// `fresh` is false during recovery, when the epoch may since have
    /// rotated.
    pub fn admit(
        &self,
        p: PartitionId,
        manifest: &VerifiedLogManifest<S>,
        statement: &VerifiedStatement<S>,
        (position, log_time): (Version, LogTime),
        fresh: bool,
    ) -> Result<(), KvError> {
        let part = self.part(&p)?;
        let config = self.control.partition(&p).ok_or(KvError::Missing)?;
        let m = manifest.manifest();
        let s = statement.statement();
        if m.location != part.location {
            return Err(KvError::Unauthorized);
        }
        // A retired partition's epochs are all over (D-81).
        if fresh && (m.epoch != config.epoch || config.retired) {
            return Err(KvError::RetiredEpoch);
        }
        // Entries belong to the window they are ordered in, so that a
        // delegate for other windows cannot read them (doc 17 §9.10).
        if m.window != log_time.window() {
            return Err(KvError::RetiredEpoch);
        }
        // A delegate writes only in the windows of its delegation, and
        // authors only what it submits itself (D-7).
        let submitter = manifest.signed().submitter();
        if self.control.writer(&submitter).is_err() {
            self.control.delegated_writer(&submitter, &p, m.window)?;
        }
        if self.control.writer(&s.author).is_err() {
            self.control.delegated_writer(&s.author, &p, m.window)?;
            if s.author != submitter {
                return Err(KvError::Unauthorized);
            }
        }
        // Only admins with a shred grant shred; the author of anything else
        // was checked above.
        if s.kind == TxKind::Shred {
            self.control.shredder(&s.author)?;
        }
        // Only a member relays another's write, and only a mergeable one
        // (doc 14 §8): not a delegate, whose submissions are its own.
        if submitter != s.author
            && (s.kind != TxKind::Mergeable || self.control.writer(&submitter).is_err())
        {
            return Err(KvError::Unauthorized);
        }
        match (part.mode, s.kind) {
            (Mode::Serializable, TxKind::Serializable | TxKind::Shred)
            | (Mode::Mergeable, TxKind::Mergeable | TxKind::Shred) => {}
            _ => return Err(KvError::Unauthorized),
        }
        if part.resolver.is_used(s.author, s.seq) {
            return Err(KvError::Duplicate);
        }
        if s.read_version >= position {
            return Err(KvError::Corrupt);
        }
        if s.kind == TxKind::Serializable {
            part.resolver.check(&s.read_set, s.read_version)?;
            // A shred deletes rows without naming them: a transaction that
            // read before it may have read them, and conflicts.
            if part.shreds.iter().any(|x| x.position > s.read_version) {
                return Err(KvError::Conflict);
            }
        }
        Ok(())
    }

    /// Refuses a log that does not contain what `cp` has seen.
    pub fn check_checkpoint(&self, cp: &Checkpoint<S::Digest>) -> Result<(), KvError> {
        let (pos, head) = cp.control;
        if pos != ControlPos::ZERO {
            let i = usize::try_from(pos.to_u64())
                .map_err(|_| KvError::Rollback)?
                .checked_sub(1)
                .ok_or(KvError::Rollback)?;
            if self.control_heads.get(i) != Some(&head) {
                return Err(KvError::Rollback);
            }
        }
        for (p, v, chain) in &cp.logs {
            let part = self.parts.get(p).ok_or(KvError::Rollback)?;
            let i = usize::try_from(v.to_u64()).map_err(|_| KvError::Rollback)?;
            let before_rekey = || {
                i.checked_sub(1)
                    .is_some_and(|i| part.former.iter().any(|f| f.get(i) == Some(chain)))
            };
            if *v > part.head() || (part.chain_at(*v) != *chain && !before_rekey()) {
                return Err(KvError::Rollback);
            }
        }
        Ok(())
    }

    /// Appends a checked transaction to partition `p`'s log state.
    pub fn apply_commit(
        &mut self,
        p: PartitionId,
        commit: Commit<S>,
        statement: &VerifiedStatement<S>,
    ) -> Result<(), KvError> {
        let link = commit.link;
        let s = statement.statement();
        let part = self.part_mut(&p)?;
        if link.position != part.head().next()? || link.prev != part.chain_at(part.head()) {
            return Err(KvError::Corrupt);
        }
        part.resolver
            .record(s.author, s.seq, &s.write_set, link.position);
        part.by_tx.insert((s.author, s.seq), link.position);
        if s.kind == TxKind::Shred {
            part.shreds.push(ShredRec {
                position: link.position,
                status: ShredStatus::Pending,
            });
        }
        part.commits.push(commit);
        Ok(())
    }

    /// Applies a verified control entry.
    pub fn apply_control(&mut self, e: &ControlEntry<S>) -> Result<(), KvError> {
        self.control.apply(e)?;
        self.control_heads.push(*self.control.head());
        match &e.body {
            Body::Partition {
                keyspace,
                partition,
                mode,
                page_size,
            } => {
                let domain = self.control.domain().ok_or(KvError::Corrupt)?;
                let location = Location {
                    domain,
                    keyspace: *keyspace,
                    partition: *partition,
                };
                self.parts.insert(
                    *partition,
                    Part {
                        location,
                        limits: Limits::new(*page_size)?,
                        mode: *mode,
                        commits: Vec::new(),
                        by_tx: BTreeMap::new(),
                        resolver: Resolver::default(),
                        accepted: Vec::new(),
                        shreds: Vec::new(),
                        progress: BTreeMap::new(),
                        flags: Vec::new(),
                        rekeys: 0,
                        former: Vec::new(),
                    },
                );
            }
            Body::ShredComplete {
                partition,
                position,
            } => {
                let part = self.part_mut(partition)?;
                for s in part.shreds.iter_mut().filter(|s| s.position == *position) {
                    s.status = ShredStatus::Complete;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Checks a rebuild's two signatures, and that it extends the accepted trees.
    pub fn verify_accept(
        &self,
        p: PartitionId,
        manifest: RebuildManifest<S::Digest>,
        a: &RebuildSignature<S>,
        b: &RebuildSignature<S>,
    ) -> Result<AcceptedRoot<S>, KvError> {
        let ka = self.control.rebuilder(&a.rebuilder)?;
        let kb = self.control.rebuilder(&b.rebuilder)?;
        let acc = AcceptedRoot::accept(manifest, [(a, ka), (b, kb)])?;
        let part = self.part(&p)?;
        let m = acc.manifest();
        let (prev, prev_end) = part
            .accepted
            .last()
            .map_or((S::Digest::ZERO, Version::ZERO), |x| {
                (*x.hash(), x.manifest().end)
            });
        let mut want = Vec::new();
        let mut v = m.start;
        while v < m.end {
            v = v.next()?;
            want.push(v);
        }
        let got: Vec<Version> = m.verdicts.iter().map(|(v, _)| *v).collect();
        if m.location != part.location
            || m.prev != prev
            || m.start != prev_end
            || m.end > part.head()
            || m.chain != part.chain_at(m.end)
            || m.epoch != part.epoch_at(m.end)
            || m.root.is_none()
            || got != want
        {
            return Err(KvError::Corrupt);
        }
        Ok(acc)
    }

    /// Applies an accepted tree; returns the position it ends at.
    pub fn apply_accept(
        &mut self,
        p: PartitionId,
        acc: Rc<AcceptedRoot<S>>,
        rebuilders: [AuthorId; 2],
    ) -> Result<Version, KvError> {
        let part = self.part_mut(&p)?;
        let m = acc.manifest();
        part.resolver.split(&m.lineage);
        for (v, d) in &m.verdicts {
            if *d == Verdict::Mismatch {
                let author = part
                    .commit(*v)
                    .ok_or(KvError::Corrupt)?
                    .manifest
                    .manifest()
                    .author;
                part.flags.push(Flag {
                    position: *v,
                    author,
                });
            }
        }
        for r in rebuilders {
            part.progress.insert(r, m.end);
        }
        let end = m.end;
        part.accepted.push(acc);
        Ok(end)
    }

    /// Replaces partition `p`'s log and tree with their re-keyed copies
    /// (doc 14 §7), already verified against the old ones.
    pub fn apply_rekey(&mut self, r: Rekeyed<S>) -> Result<(), KvError> {
        let part = self.part_mut(&r.partition)?;
        let head = part.head();
        let old = part.commits.iter().map(|c| c.link.chain::<S>()).collect();
        part.former.push(old);
        part.commits = r.commits;
        part.resolver.split(&r.root.manifest().lineage);
        for id in r.by {
            part.progress.insert(id, head);
        }
        part.accepted = alloc::vec![r.root];
        part.rekeys = part.rekeys.checked_add(1).ok_or(KvError::TooLarge)?;
        Ok(())
    }
}
