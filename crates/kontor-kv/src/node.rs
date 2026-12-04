//! The storage node's side of the engine (spec doc 15 §9): state and
//! checks that need no keys. In M1 W1 it runs in the same process as the
//! client; W2 puts a network between them.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use kontor_caps::{BlockStore, WallClock};
use kontor_crypto::{CipherSuite, DigestBytes};
use kontor_page::entry::Limits;
use kontor_page::header::Location;
use kontor_page::log::{TxKind, VerifiedStatement};
use kontor_page::manifest::{
    AcceptedRoot, LogLink, RebuildManifest, RebuildSignature, Verdict, VerifiedLogManifest,
};
use kontor_page::page::RawPage;
use kontor_page::txn::BuiltTx;
use kontor_types::{AuthorId, ControlPos, LogTime, PageIndex, PageSize, PartitionId, Version};

use crate::KvError;
use crate::codec::{Reader, Writer};
use crate::control::{Body, Control, Entry as ControlEntry, Mode};
use crate::engine::{
    Ack, Checkpoint, Commit, CommitFrame, F_ACCEPT, F_COMMIT, F_CONTROL, Flag, Part, ShredRec,
    ShredStatus, trimmed,
};
use crate::rebuild::Rebuilt;
use crate::replay::Checked;
use crate::resolver::Resolver;
use crate::store::Store;

/// Clocks may disagree by this much before it is counted (D-131).
const CLOCK_BOUND_MS: u64 = 5_000;

/// The storage node's state: the mirrors, the control log, each
/// partition's log, resolver and accepted roots, and log time.
pub(crate) struct Node<S: CipherSuite, B, W> {
    pub(crate) store: Store<S, B>,
    pub(crate) clocks: Vec<W>,
    pub(crate) control: Control<S>,
    pub(crate) control_heads: Vec<S::Digest>,
    pub(crate) parts: BTreeMap<PartitionId, Part<S>>,
    pub(crate) last_time: LogTime,
    pub(crate) clock_disagreements: u64,
    pub(crate) poisoned: bool,
}

impl<S: CipherSuite, B, W> Node<S, B, W> {
    pub(crate) fn new(store: Store<S, B>, clocks: Vec<W>) -> Self {
        Self {
            store,
            clocks,
            control: Control::new(),
            control_heads: Vec::new(),
            parts: BTreeMap::new(),
            last_time: LogTime::ZERO,
            clock_disagreements: 0,
            poisoned: false,
        }
    }
}

impl<S, B, W> Node<S, B, W>
where
    S: CipherSuite,
    B: BlockStore,
    W: WallClock,
{
    pub(crate) fn live(&self) -> Result<(), KvError> {
        if self.poisoned {
            Err(KvError::Poisoned)
        } else {
            Ok(())
        }
    }

    /// Runs a storage write; any failure poisons the engine (crash-only:
    /// no retry after a failed write or sync without re-verifying, doc 03
    /// §3).
    pub(crate) fn poison<T>(&mut self, r: Result<T, KvError>) -> Result<T, KvError> {
        if let Err(KvError::Io(_)) = &r {
            self.poisoned = true;
        }
        r
    }

    /// Log time now: the median of the readable clocks (the node's own and
    /// any witnesses), never below the last log time (D-131).
    pub(crate) fn log_time(&mut self) -> LogTime {
        let readings: Vec<u64> = self
            .clocks
            .iter()
            .filter_map(|c| c.now().ok())
            .map(|t| t.to_millis())
            .collect();
        if let (Some(lo), Some(hi)) = (readings.iter().min(), readings.iter().max())
            && hi.saturating_sub(*lo) > CLOCK_BOUND_MS
        {
            self.clock_disagreements = self.clock_disagreements.saturating_add(1);
        }
        let floor = self.last_time.max(self.control.log_time());
        let t = median(readings).map_or(floor, |m| LogTime::from_u64(m).max(floor));
        self.last_time = t;
        t
    }

    pub(crate) fn part(&self, p: &PartitionId) -> Result<&Part<S>, KvError> {
        self.parts.get(p).ok_or(KvError::Missing)
    }

    pub(crate) fn part_mut(&mut self, p: &PartitionId) -> Result<&mut Part<S>, KvError> {
        self.parts.get_mut(p).ok_or(KvError::Missing)
    }

    pub(crate) async fn write_frame(&mut self, kind: u8, payload: &[u8]) -> Result<(), KvError> {
        let r = async {
            self.store.put_frame(kind, payload).await?;
            self.store.sync().await
        }
        .await;
        self.poison(r)
    }

    /// The ordering checks. `fresh` is false during recovery, when the
    /// epoch may since have rotated.
    pub(crate) fn admit(
        &self,
        p: PartitionId,
        manifest: &VerifiedLogManifest<S>,
        statement: &VerifiedStatement<S>,
        position: Version,
        fresh: bool,
    ) -> Result<(), KvError> {
        let part = self.part(&p)?;
        let config = self.control.partition(&p).ok_or(KvError::Missing)?;
        let m = manifest.manifest();
        let s = statement.statement();
        if m.location != part.location {
            return Err(KvError::Unauthorized);
        }
        if fresh && m.epoch != config.epoch {
            return Err(KvError::RetiredEpoch);
        }
        self.control.writer(&manifest.signed().submitter())?;
        match s.kind {
            TxKind::Shred => {
                self.control.shredder(&s.author)?;
            }
            _ => {
                self.control.writer(&s.author)?;
            }
        }
        if manifest.signed().submitter() != s.author && s.kind != TxKind::Mergeable {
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
        }
        Ok(())
    }

    pub(crate) fn check_checkpoint(&self, cp: &Checkpoint<S::Digest>) -> Result<(), KvError> {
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
            if *v > part.head() || part.chain_at(*v) != *chain {
                return Err(KvError::Rollback);
            }
        }
        Ok(())
    }

    /// Appends a checked transaction to partition `p`'s log state.
    pub(crate) fn apply_commit(
        &mut self,
        p: PartitionId,
        link: LogLink<S::Digest>,
        manifest: VerifiedLogManifest<S>,
        statement: &VerifiedStatement<S>,
    ) -> Result<(), KvError> {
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
                target: None,
                status: ShredStatus::Pending,
            });
        }
        part.commits.push(Commit { link, manifest });
        Ok(())
    }

    /// Orders a built transaction: the checks a storage node makes, then
    /// the durable append. Returns the acknowledgement and the verified
    /// statement, for the client's cache.
    pub(crate) async fn order(
        &mut self,
        built: BuiltTx<S>,
    ) -> Result<(Ack<S::Digest>, VerifiedStatement<S>), KvError> {
        self.live()?;
        let submitter = built.manifest.submitter();
        let key = self.control.writer(&submitter)?;
        let manifest = built.manifest.verify(key)?;
        let p = manifest.manifest().location.partition;
        let pages: Vec<Vec<u8>> = built.pages.into_iter().map(|(b, _)| b).collect();
        let checked = {
            let part = self.part(&p)?;
            check_tx(
                &manifest,
                pages.clone(),
                self.store.page_size(),
                &self.control,
                &part.limits,
            )?
        };
        let position = self.part(&p)?.head().next()?;
        self.admit(p, &manifest, &checked.statement, position, true)?;
        let link = LogLink {
            position,
            log_time: self.log_time(),
            control: self.control.next(),
            manifest: *manifest.hash(),
            prev: self.part(&p)?.chain_at(self.part(&p)?.head()),
        };
        let mut frame = Writer::new();
        frame
            .put(&p.to_bytes())
            .bytes32(&link.encode())?
            .bytes32(&manifest.signed().encode()?)?
            .len16(pages.len())?;
        for page in &pages {
            frame.bytes32(trimmed(page))?;
        }
        let frame = frame.finish();
        let embedded: Vec<(S::Digest, usize, usize)> = manifest
            .manifest()
            .pages
            .iter()
            .copied()
            .zip(CommitFrame::<S>::decode(&frame)?.pages)
            .map(|(h, (offset, len))| (h, offset, len))
            .collect();
        let r = async {
            self.store
                .put_frame_with_pages(F_COMMIT, &frame, &embedded)
                .await?;
            self.store.sync().await
        }
        .await;
        self.poison(r)?;
        self.apply_commit(p, link, manifest, &checked.statement)?;
        let chain = self.part(&p)?.chain_at(position);
        Ok((
            Ack {
                partition: p,
                position,
                chain,
            },
            checked.statement,
        ))
    }

    /// Appends a control entry durably, then applies it.
    pub(crate) async fn append_control(&mut self, entry: &ControlEntry<S>) -> Result<(), KvError> {
        let bytes = entry.encode()?;
        self.write_frame(F_CONTROL, &bytes).await?;
        self.apply_control(entry)
    }

    /// Applies a verified control entry to the node's state.
    pub(crate) fn apply_control(&mut self, e: &ControlEntry<S>) -> Result<(), KvError> {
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
                        generations: BTreeMap::new(),
                        shreds: Vec::new(),
                        progress: BTreeMap::new(),
                        flags: Vec::new(),
                        rekeys: 0,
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

    /// Checks two rebuilds of the same range by different members and
    /// accepts the manifest if they are identical (D-116).
    /// Returns the end of the accepted range.
    pub(crate) async fn accept(
        &mut self,
        p: PartitionId,
        a: Rebuilt<S>,
        b: Rebuilt<S>,
    ) -> Result<Version, KvError> {
        self.live()?;
        if a.manifest != b.manifest {
            return Err(KvError::Mismatch);
        }
        for ((n, bytes, h), (m, mh)) in a.pages.iter().zip(&a.manifest.pages) {
            if n != m || h != mh || kontor_page::page::page_hash::<S>(bytes) != *h {
                return Err(KvError::Corrupt);
            }
        }
        let accepted = self.verify_accept(p, a.manifest.clone(), &a.signature, &b.signature)?;
        let mut w = Writer::new();
        w.put(&p.to_bytes())
            .bytes32(&a.manifest.encode()?)?
            .bytes32(&a.signature.encode())?
            .bytes32(&b.signature.encode())?;
        let frame = w.finish();
        let r = async {
            for (_, bytes, _) in &a.pages {
                self.store.put_page(bytes).await?;
            }
            self.store.put_frame(F_ACCEPT, &frame).await?;
            self.store.sync().await
        }
        .await;
        self.poison(r)?;
        self.apply_accept(p, accepted, [a.signature.rebuilder, b.signature.rebuilder])
    }

    fn verify_accept(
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

    fn apply_accept(
        &mut self,
        p: PartitionId,
        acc: AcceptedRoot<S>,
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

    /// Replays an accept frame; returns the partition and the end of the
    /// accepted range.
    pub(crate) fn replay_accept(
        &mut self,
        payload: &[u8],
    ) -> Result<(PartitionId, Version), KvError> {
        let mut r = Reader::new(payload);
        let p = PartitionId::from_bytes(r.array()?);
        let manifest = RebuildManifest::decode(r.bytes32()?)?;
        let a = RebuildSignature::decode(r.bytes32()?)?;
        let b = RebuildSignature::decode(r.bytes32()?)?;
        r.finish()?;
        if !manifest.pages.iter().all(|(_, h)| self.store.has_page(h)) {
            return Err(KvError::DataLoss);
        }
        let acc = self.verify_accept(p, manifest, &a, &b)?;
        let end = self.apply_accept(p, acc, [a.rebuilder, b.rebuilder])?;
        Ok((p, end))
    }
}

fn median(mut v: Vec<u64>) -> Option<u64> {
    v.sort_unstable();
    v.get(v.len().checked_div(2)?).copied()
}

/// Checks a transaction from its page bytes, without storage or keys:
/// what a storage node does before ordering.
pub(crate) fn check_tx<S: CipherSuite>(
    manifest: &VerifiedLogManifest<S>,
    pages: Vec<Vec<u8>>,
    page_size: PageSize,
    control: &Control<S>,
    limits: &Limits,
) -> Result<Checked<S>, KvError> {
    let mut verified = Vec::with_capacity(pages.len());
    for (i, bytes) in pages.into_iter().enumerate() {
        let index = PageIndex::from_u32(u32::try_from(i).map_err(|_| KvError::TooLarge)?);
        verified.push(RawPage::new(bytes, page_size)?.verify_log(manifest, index)?);
    }
    let tx = kontor_page::page::read_transaction(manifest, &verified, limits)?;
    let author = tx.envelope.statement().author;
    let key = &control.principal(&author).ok_or(KvError::Unauthorized)?.key;
    let statement = tx.envelope.verify_with(key, manifest)?;
    Ok(Checked {
        statement,
        entries: tx.entries,
    })
}
