//! The storage node's side of the engine (spec doc 15 §9): state and
//! checks that need no keys. In M1 W1 it runs in the same process as the
//! client; W2 puts a network between them.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::rc::Rc;
use alloc::vec::Vec;

use kontor_caps::{BlockStore, WallClock};
use kontor_crypto::{CipherSuite, DigestBytes};
use kontor_page::entry::Limits;
use kontor_page::log::VerifiedStatement;
use kontor_page::manifest::{
    AcceptedRoot, LogLink, RebuildManifest, RebuildSignature, SignedLogManifest, SignedRecert,
    VerifiedLogManifest,
};
use kontor_page::page::RawPage;
use kontor_page::txn::BuiltTx;
use kontor_types::{AuthorId, LogTime, PageIndex, PageSize, PartitionId, Version};

use crate::KvError;
use crate::codec::{Reader, Writer};
use crate::control::{Control, Entry as ControlEntry};
use crate::engine::{Commit, CommitFrame, trimmed};
use crate::rebuild::Rebuilt;
use crate::rekey::REASON_REKEY;
use crate::replay::{Checked, check_pages};
use crate::state::LogState;
use crate::store::{
    F_ACCEPT, F_COMMIT, F_CONTROL, F_RECERT, F_REWRITE, F_TOMBSTONE, F_VOID, Store,
};

/// Clocks may disagree by this much before it is counted (D-131).
const CLOCK_BOUND_MS: u64 = 5_000;

/// A rewritten transaction: partition, position, new link, new manifest.
type Rewrite<D> = (PartitionId, Version, LogLink<D>, Vec<u8>);

/// An entry the node appended, live or read back during recovery, for a
/// client to follow in order.
pub(crate) enum Appended<S: CipherSuite> {
    Control(Box<ControlEntry<S>>),
    Commit {
        partition: PartitionId,
        commit: Commit<S>,
        statement: Box<VerifiedStatement<S>>,
    },
    Accept(Acceptance<S>),
    Rekey(Rekeyed<S>),
}

/// A re-keyed partition: its log and tree under new keys (doc 14 §7).
pub(crate) struct Rekeyed<S: CipherSuite> {
    pub(crate) partition: PartitionId,
    pub(crate) commits: Vec<Commit<S>>,
    pub(crate) root: Rc<AcceptedRoot<S>>,
    pub(crate) by: [AuthorId; 2],
}

impl<S: CipherSuite> Clone for Rekeyed<S> {
    fn clone(&self) -> Self {
        Self {
            partition: self.partition,
            commits: self.commits.clone(),
            root: Rc::clone(&self.root),
            by: self.by,
        }
    }
}

/// Where pages come from, by hash. The caller verifies what it gets: a
/// storage node is not trusted to return the right bytes.
pub(crate) trait PageSource<S: CipherSuite> {
    /// The bytes of the page with hash `h`.
    async fn page(&mut self, h: &S::Digest) -> Result<Vec<u8>, KvError>;

    /// The size of every page.
    fn page_size(&self) -> PageSize;
}

impl<S: CipherSuite, B: BlockStore> PageSource<S> for Store<S, B> {
    async fn page(&mut self, h: &S::Digest) -> Result<Vec<u8>, KvError> {
        self.get_page(h).await
    }

    fn page_size(&self) -> PageSize {
        Self::page_size(self)
    }
}

impl<S: CipherSuite, B: BlockStore, W> PageSource<S> for Node<S, B, W> {
    async fn page(&mut self, h: &S::Digest) -> Result<Vec<u8>, KvError> {
        self.store.get_page(h).await
    }

    fn page_size(&self) -> PageSize {
        self.store.page_size()
    }
}

/// A rebuild the node accepted, and the two members who made it.
pub(crate) struct Acceptance<S: CipherSuite> {
    pub(crate) partition: PartitionId,
    pub(crate) root: Rc<AcceptedRoot<S>>,
    pub(crate) by: [AuthorId; 2],
}

/// The storage node: the mirrors, the state of the logs on them, and log
/// time.
pub(crate) struct Node<S: CipherSuite, B, W> {
    pub(crate) store: Store<S, B>,
    pub(crate) clocks: Vec<W>,
    pub(crate) state: LogState<S>,
    /// Rewrites waiting for their re-certification record (doc 14 §7).
    pub(crate) rewrites: Vec<Rewrite<S::Digest>>,
    pub(crate) last_time: LogTime,
    pub(crate) clock_disagreements: u64,
    pub(crate) poisoned: bool,
}

impl<S: CipherSuite, B, W> Node<S, B, W> {
    pub(crate) fn new(store: Store<S, B>, clocks: Vec<W>) -> Self {
        Self {
            store,
            clocks,
            state: LogState::new(),
            rewrites: Vec::new(),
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
        let floor = self.last_time.max(self.state.control.log_time());
        let t = median(readings).map_or(floor, |m| LogTime::from_u64(m).max(floor));
        self.last_time = t;
        t
    }

    pub(crate) async fn write_frame(&mut self, kind: u8, payload: &[u8]) -> Result<(), KvError> {
        let r = async {
            self.store.put_frame(kind, payload).await?;
            self.store.sync().await
        }
        .await;
        self.poison(r)
    }

    /// Orders a built transaction: the checks a storage node makes, then
    /// the durable append. Returns what it appended, for the client to
    /// follow.
    pub(crate) async fn order(&mut self, built: BuiltTx<S>) -> Result<Appended<S>, KvError> {
        self.live()?;
        let submitter = built.manifest.submitter();
        let key = self.state.control.writer(&submitter)?;
        let manifest = built.manifest.verify(key)?;
        let p = manifest.manifest().location.partition;
        let pages: Vec<Vec<u8>> = built.pages.into_iter().map(|(b, _)| b).collect();
        let checked = {
            let part = self.state.part(&p)?;
            check_tx(
                &manifest,
                pages.clone(),
                self.store.page_size(),
                &self.state.control,
                &part.limits,
            )?
        };
        let position = self.state.part(&p)?.head().next()?;
        self.state
            .admit(p, &manifest, &checked.statement, position, true)?;
        let link = LogLink {
            position,
            log_time: self.log_time(),
            control: self.state.control.next(),
            manifest: *manifest.hash(),
            prev: self.state.part(&p)?.chain_at(self.state.part(&p)?.head()),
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
        let commit = Commit {
            link,
            manifest: Rc::new(manifest),
        };
        self.state
            .apply_commit(p, commit.clone(), &checked.statement)?;
        Ok(Appended::Commit {
            partition: p,
            commit,
            statement: Box::new(checked.statement),
        })
    }

    /// Appends a control entry durably, then applies it.
    pub(crate) async fn append_control(
        &mut self,
        entry: ControlEntry<S>,
    ) -> Result<Appended<S>, KvError> {
        let bytes = entry.encode()?;
        self.write_frame(F_CONTROL, &bytes).await?;
        self.state.apply_control(&entry)?;
        Ok(Appended::Control(Box::new(entry)))
    }

    /// Checks two rebuilds of the same range by different members and
    /// accepts the manifest if they are identical (D-116).
    /// Returns what it accepted, for the client to follow.
    pub(crate) async fn accept(
        &mut self,
        p: PartitionId,
        a: Rebuilt<S>,
        b: Rebuilt<S>,
    ) -> Result<Appended<S>, KvError> {
        self.live()?;
        if a.manifest != b.manifest {
            return Err(KvError::Mismatch);
        }
        for ((n, bytes, h), (m, mh)) in a.pages.iter().zip(&a.manifest.pages) {
            if n != m || h != mh || kontor_page::page::page_hash::<S>(bytes) != *h {
                return Err(KvError::Corrupt);
            }
        }
        let accepted =
            self.state
                .verify_accept(p, a.manifest.clone(), &a.signature, &b.signature)?;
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
        let accepted = Rc::new(accepted);
        let by = [a.signature.rebuilder, b.signature.rebuilder];
        self.state.apply_accept(p, Rc::clone(&accepted), by)?;
        Ok(Appended::Accept(Acceptance {
            partition: p,
            root: accepted,
            by,
        }))
    }

    /// Replays an accept frame; returns what it accepted, and from whom.
    async fn replay_accept(&mut self, payload: &[u8], last: bool) -> Result<Appended<S>, KvError> {
        let mut r = Reader::new(payload);
        let p = PartitionId::from_bytes(r.array()?);
        let manifest = RebuildManifest::decode(r.bytes32()?)?;
        let a = RebuildSignature::decode(r.bytes32()?)?;
        let b = RebuildSignature::decode(r.bytes32()?)?;
        r.finish()?;
        if !manifest.pages.iter().all(|(_, h)| self.store.has_page(h)) {
            return Err(KvError::DataLoss);
        }
        if last {
            // A crash while the tree was being saved can leave a page on one
            // mirror only. It must be on all of them before anything relies
            // on it: were that copy to rot first, every read would fail. The
            // tree is a cache of the log, so one with a lost page is dropped
            // instead, and nothing acknowledged goes with it.
            for (_, h) in &manifest.pages {
                self.store.replicate(h).await?;
            }
        }
        let acc = Rc::new(self.state.verify_accept(p, manifest, &a, &b)?);
        let by = [a.rebuilder, b.rebuilder];
        self.state.apply_accept(p, Rc::clone(&acc), by)?;
        Ok(Appended::Accept(Acceptance {
            partition: p,
            root: acc,
            by,
        }))
    }

    /// Stores a re-key's new pages and rewrite frames durably. They take
    /// effect only with the re-certification that follows.
    pub(crate) async fn put_rewrites<'a>(
        &mut self,
        pages: impl Iterator<Item = &'a Vec<u8>>,
        frames: &[Vec<u8>],
    ) -> Result<(), KvError> {
        let r = async {
            for bytes in pages {
                self.store.put_page(bytes).await?;
            }
            for f in frames {
                self.store.put_frame(F_REWRITE, f).await?;
            }
            self.store.sync().await
        }
        .await;
        self.poison(r)?;
        for f in frames {
            self.replay_rewrite(f)?;
        }
        Ok(())
    }

    fn replay_tombstone(&mut self, payload: &[u8]) -> Result<(), KvError> {
        let len = <S::Digest as DigestBytes>::LEN;
        if len == 0 || payload.len().checked_rem(len) != Some(0) {
            return Err(KvError::Corrupt);
        }
        for c in payload.chunks(len) {
            let h = S::Digest::from_slice(c).ok_or(KvError::Corrupt)?;
            self.store.forget(&h);
        }
        Ok(())
    }

    /// Replays a commit frame read back from storage; returns what it
    /// appended, for the client to follow.
    async fn replay_commit(&mut self, id: u64, payload: &[u8]) -> Result<Appended<S>, KvError> {
        let CommitFrame {
            partition: p,
            link,
            signed,
            pages,
        } = CommitFrame::<S>::decode(payload)?;
        let control = &self.state.control;
        let key = &control
            .principal(&signed.submitter())
            .ok_or(KvError::Unauthorized)?
            .key;
        let manifest = signed.verify(key)?;
        if link.manifest != *manifest.hash() {
            return Err(KvError::Corrupt);
        }
        let limits = &self.state.part(&p)?.limits;
        let checked = if pages.is_empty() {
            check_pages(&mut self.store, &manifest, control, limits).await?
        } else {
            let page_size = self.store.page_size();
            let len = page_size.to_usize().map_err(|_| KvError::Config)?;
            let bytes = pages
                .iter()
                .map(|(offset, n)| {
                    let mut b = payload
                        .get(*offset..offset.saturating_add(*n))
                        .ok_or(KvError::Corrupt)?
                        .to_vec();
                    if b.len() > len {
                        return Err(KvError::Corrupt);
                    }
                    b.resize(len, 0);
                    Ok(b)
                })
                .collect::<Result<Vec<_>, KvError>>()?;
            check_tx(&manifest, bytes, page_size, control, limits)?
        };
        self.state
            .admit(p, &manifest, &checked.statement, link.position, false)?;
        if link.control > self.state.control.next() {
            return Err(KvError::Corrupt);
        }
        let hashes = manifest.manifest().pages.clone();
        let commit = Commit {
            link,
            manifest: Rc::new(manifest),
        };
        self.state
            .apply_commit(p, commit.clone(), &checked.statement)?;
        for (h, (offset, n)) in hashes.into_iter().zip(pages) {
            self.store.embed(h, id, offset, n);
        }
        Ok(Appended::Commit {
            partition: p,
            commit,
            statement: Box::new(checked.statement),
        })
    }

    /// Switches a partition to the keys and pages of its staged rewrites.
    pub(crate) async fn recertify(&mut self, frame: &[u8]) -> Result<Appended<S>, KvError> {
        self.write_frame(F_RECERT, frame).await?;
        self.replay_recert(frame).await
    }

    /// Reclaims pages nothing refers to any more (D-121).
    pub(crate) async fn reclaim(&mut self, dead: &[S::Digest]) -> Result<(), KvError> {
        let mut frame = Vec::new();
        for h in dead {
            frame.extend_from_slice(h.as_ref());
        }
        self.write_frame(F_TOMBSTONE, &frame).await?;
        self.replay_tombstone(&frame)
    }

    /// Applies a frame read back from storage; returns what a client has to
    /// follow, if anything. `last` is whether it is the newest frame, which
    /// a crash may have interrupted.
    pub(crate) async fn replay(
        &mut self,
        id: u64,
        kind: u8,
        payload: &[u8],
        last: bool,
    ) -> Result<Option<Appended<S>>, KvError> {
        match kind {
            F_CONTROL => {
                let entry = ControlEntry::decode(payload)?;
                self.state.apply_control(&entry)?;
                Ok(Some(Appended::Control(Box::new(entry))))
            }
            F_COMMIT => self.replay_commit(id, payload).await.map(Some),
            F_ACCEPT => self.replay_accept(payload, last).await.map(Some),
            F_REWRITE => self.replay_rewrite(payload).map(|()| None),
            F_RECERT => self.replay_recert(payload).await.map(Some),
            F_TOMBSTONE => self.replay_tombstone(payload).map(|()| None),
            F_VOID => Ok(None),
            _ => Err(KvError::Corrupt),
        }
    }

    /// Ends recovery, once the client has checked what was recovered against
    /// its checkpoint: frame ids from `first`, the first unusable one, are
    /// voided, and every page the recovered state refers to gets a copy on
    /// each mirror.
    pub(crate) async fn finish_recovery(
        &mut self,
        first: u64,
        max_id: Option<u64>,
    ) -> Result<(), KvError> {
        if let Some(max) = max_id.filter(|m| *m >= first) {
            let r = self.store.void(first, max).await;
            self.poison(r)?;
        }
        let referenced: BTreeSet<S::Digest> = self
            .state
            .parts
            .values()
            .flat_map(|part| {
                let log = part
                    .commits
                    .iter()
                    .flat_map(|c| c.manifest.manifest().pages.iter().copied());
                let tree = part
                    .accepted
                    .iter()
                    .flat_map(|a| a.manifest().pages.iter().map(|(_, h)| *h));
                log.chain(tree).collect::<Vec<_>>()
            })
            .collect();
        for h in &referenced {
            match self.store.replicate(h).await {
                Ok(()) | Err(KvError::DataLoss | KvError::Missing) => {}
                Err(err) => return Err(err),
            }
        }
        // Scrub copies count only once durable.
        let r = self.store.sync_repairs().await;
        self.poison(r)?;
        self.last_time = self
            .state
            .parts
            .values()
            .filter_map(|p| p.commits.last())
            .map(|c| c.link.log_time)
            .max()
            .unwrap_or(LogTime::ZERO);
        Ok(())
    }

    fn replay_rewrite(&mut self, payload: &[u8]) -> Result<(), KvError> {
        let mut r = Reader::new(payload);
        let p = PartitionId::from_bytes(r.array()?);
        let link = LogLink::decode(r.bytes32()?)?;
        let m = r.bytes32()?.to_vec();
        r.finish()?;
        self.state.part(&p)?;
        self.rewrites.push((p, link.position, link, m));
        Ok(())
    }

    /// Applies a re-certification: checks the threshold signatures, every
    /// rewritten transaction against the one it replaces, the new chain,
    /// and the new tree's cross-check, then switches the partition over.
    async fn replay_recert(&mut self, payload: &[u8]) -> Result<Appended<S>, KvError> {
        let mut r = Reader::new(payload);
        let p = PartitionId::from_bytes(r.array()?);
        let signed = SignedRecert::<S>::decode(r.bytes32()?)?;
        let manifest = RebuildManifest::decode(r.bytes32()?)?;
        let sa = RebuildSignature::<S>::decode(r.bytes32()?)?;
        let sb = RebuildSignature::<S>::decode(r.bytes32()?)?;
        r.finish()?;
        signed.verify(
            &self.state.control.admins(),
            usize::from(self.state.control.threshold()),
        )?;
        let rec = &signed.recert;
        let mut rewrites: BTreeMap<Version, (LogLink<S::Digest>, Vec<u8>)> = BTreeMap::new();
        let mut rest = Vec::new();
        for (q, v, link, m) in core::mem::take(&mut self.rewrites) {
            if q == p {
                rewrites.insert(v, (link, m));
            } else {
                rest.push((q, v, link, m));
            }
        }
        self.rewrites = rest;
        let part = self.state.part(&p)?;
        let head = part.head();
        let limits = part.limits;
        if rec.location != part.location
            || rec.reason != REASON_REKEY
            || u64::try_from(rewrites.len()).ok() != Some(head.to_u64())
            || rec.log.len() != rewrites.len()
        {
            return Err(KvError::Corrupt);
        }
        let mut prev = S::Digest::ZERO;
        let mut commits = Vec::with_capacity(rewrites.len());
        for ((v, (link, m)), mapped) in rewrites.into_iter().zip(&rec.log) {
            let signed_m = SignedLogManifest::<S>::decode(&m)?;
            let key = self.state.control.writer(&signed_m.submitter())?;
            let vm = signed_m.verify(key)?;
            let LogState { parts, control, .. } = &self.state;
            let part = parts.get(&p).ok_or(KvError::Missing)?;
            let old = part.commit(v).ok_or(KvError::Corrupt)?;
            let (om, nm) = (old.manifest.manifest(), vm.manifest());
            if link.position != v
                || link.prev != prev
                || link.manifest != *vm.hash()
                || link.log_time != old.link.log_time
                || link.control != old.link.control
                || *mapped != (v, *old.manifest.hash(), *vm.hash())
                || (nm.location, nm.author, nm.seq, nm.epoch)
                    != (om.location, om.author, om.seq, om.epoch)
                || vm.signed().statement_hash() != old.manifest.signed().statement_hash()
            {
                return Err(KvError::Corrupt);
            }
            check_pages(&mut self.store, &vm, control, &limits).await?;
            prev = link.chain::<S>();
            commits.push(Commit {
                link,
                manifest: Rc::new(vm),
            });
        }
        let ka = self.state.control.rebuilder(&sa.rebuilder)?;
        let kb = self.state.control.rebuilder(&sb.rebuilder)?;
        let acc = AcceptedRoot::accept(manifest, [(&sa, ka), (&sb, kb)])?;
        let part = self.state.part(&p)?;
        let m = acc.manifest();
        let old_root = part
            .accepted
            .last()
            .map(|a| *a.hash())
            .ok_or(KvError::Corrupt)?;
        let positions: Vec<Version> = m.verdicts.iter().map(|(v, _)| *v).collect();
        let want: Vec<Version> = commits.iter().map(|c| c.link.position).collect();
        if m.location != part.location
            || m.prev != S::Digest::ZERO
            || m.start != Version::ZERO
            || m.end != head
            || m.chain != prev
            || m.epoch != part.epoch_at(head)
            || m.root.is_none()
            || positions != want
            || rec.roots != [(old_root, *acc.hash())]
            || !m.pages.iter().all(|(_, h)| self.store.has_page(h))
        {
            return Err(KvError::Corrupt);
        }
        let rekeyed = Rekeyed {
            partition: p,
            commits,
            root: Rc::new(acc),
            by: [sa.rebuilder, sb.rebuilder],
        };
        self.state.apply_rekey(rekeyed.clone())?;
        Ok(Appended::Rekey(rekeyed))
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
