//! The storage node's side of the engine (spec doc 15 §9): state and
//! checks that need no keys. In M1 W1 it runs in the same process as the
//! client; W2 puts a network between them.

#![no_std]

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use alloc::rc::Rc;
use alloc::vec::Vec;

use kontor_caps::{BlockStore, PeerIdentity, WallClock};
use kontor_crypto::{CipherSuite, Pass};
use kontor_page::manifest::{LogLink, SignedLogManifest};
use kontor_types::{LogTime, PageSize, PartitionId};

use kontor_log::KvError;
use kontor_log::audit::{Audited, Reader, Receipts};
use kontor_log::check::{PageSource, check_tx};
use kontor_log::codec::Writer;
use kontor_log::control::{Body, Entry as ControlEntry};
use kontor_log::log::{
    Acceptance, Appended, CommitFrame, NodeApi, Rebuilt, Reclaim, Rekeyed, Reply,
};
use kontor_log::state::{Commit, LogState};
use kontor_log::store::{
    F_ACCEPT, F_COMMIT, F_CONTROL, F_RECEIPTS, F_RECERT, F_REWRITE, F_TOMBSTONE, F_VOID, Frame,
    Scan, Store,
};
use kontor_log::verify::{AcceptFrame, Rewrites, verify_commit};

/// Clocks may disagree by this much before it is counted (D-131).
const CLOCK_BOUND_MS: u64 = 5_000;

impl<S: CipherSuite, B: BlockStore, W> PageSource<S> for Node<S, B, W> {
    async fn page(&mut self, h: &S::Digest) -> Result<Vec<u8>, KvError> {
        self.store.get_page(h).await
    }

    fn page_size(&self) -> PageSize {
        self.store.page_size()
    }
}

/// What recovery found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Recovery {
    /// Frames discarded as never durable (after a gap or a missing page).
    pub discarded: usize,
    /// Why replay stopped early, if it did.
    pub stopped: Option<KvError>,
}

/// The storage node: the mirrors, the state of the logs on them, and log
/// time.
pub struct Node<S: CipherSuite, B, W> {
    store: Store<S, B>,
    clocks: Vec<W>,
    state: LogState<S>,
    /// Rewrites waiting for their re-certification record (doc 14 §7).
    rewrites: Rewrites<S>,
    last_time: LogTime,
    clock_disagreements: u64,
    poisoned: bool,
    /// What was served since the last receipts were logged, how many pages of
    /// it, and when it began.
    receipts: Receipts<S>,
    served: u32,
    since: LogTime,
}

/// Receipts are logged after this many pages, or this many milliseconds. A
/// crash loses those that are not.
const RECEIPT_PAGES: u32 = 1024;
const RECEIPT_AGE: u64 = 60_000;

impl<S: CipherSuite, B, W> Node<S, B, W> {
    /// A node over `store`, whose frames are replayed next.
    pub fn new(store: Store<S, B>, clocks: Vec<W>) -> Self {
        Self {
            store,
            clocks,
            state: LogState::new(),
            rewrites: Rewrites::new(),
            last_time: LogTime::ZERO,
            clock_disagreements: 0,
            poisoned: false,
            receipts: Receipts::default(),
            served: 0,
            since: LogTime::ZERO,
        }
    }
}

impl<S, B, W> Node<S, B, W>
where
    S: CipherSuite,
    B: BlockStore,
    W: WallClock,
{
    /// Opens a node from storage, re-verifying every frame, page, signature
    /// and chain. No client takes part, so nothing can tell that the newest
    /// commits are missing if every copy of them was damaged. Clients that
    /// saw them notice.
    pub async fn open(store: Store<S, B>, clocks: Vec<W>) -> Result<(Self, Recovery), KvError> {
        let mut node = Self::new(store, clocks);
        let scan = node.scan().await?;
        let total = scan.frames.len();
        let mut applied = 0usize;
        let mut first = scan.end;
        let mut stopped = None;
        for f in scan.frames {
            let last = applied.saturating_add(1) == total;
            match node.replay(f.id, f.kind, &f.payload, last).await {
                Ok(_) => applied = applied.saturating_add(1),
                Err(err @ KvError::Io(_)) => return Err(err),
                Err(err) => {
                    first = f.id;
                    stopped = Some(err);
                    break;
                }
            }
        }
        node.finish_recovery(first, scan.max_id).await?;
        let discarded = total.saturating_sub(applied).saturating_add(scan.discarded);
        Ok((node, Recovery { discarded, stopped }))
    }

    /// Whether a storage error stopped this node.
    pub const fn poisoned(&self) -> bool {
        self.poisoned
    }

    /// How often the clocks disagreed by more than the bound.
    pub const fn clock_disagreements(&self) -> u64 {
        self.clock_disagreements
    }

    /// Page and frame copies repaired since the node opened.
    pub const fn repairs(&self) -> u64 {
        self.store.repairs()
    }

    /// Reads every frame back from storage, to replay in order.
    pub async fn scan(&mut self) -> Result<Scan, KvError> {
        self.store.scan().await
    }

    /// Runs a storage write; any failure poisons the engine (crash-only:
    /// no retry after a failed write or sync without re-verifying, doc 03
    /// §3).
    fn poison<T>(&mut self, r: Result<T, KvError>) -> Result<T, KvError> {
        if let Err(KvError::Io(_)) = &r {
            self.poisoned = true;
        }
        r
    }

    /// Log time now: the median of the readable clocks (the node's own and
    /// any witnesses), never below the last log time (D-131).
    fn log_time(&mut self) -> LogTime {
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

    /// Hands back what the newest frame appended.
    const fn reply(&self, a: Appended<S>) -> Reply<S> {
        Reply::Appended(a, self.store.newest_frame())
    }

    async fn write_frame(&mut self, kind: u8, payload: &[u8]) -> Result<(), KvError> {
        let r = async {
            self.store.put_frame(kind, payload).await?;
            self.store.sync().await
        }
        .await;
        self.poison(r)
    }

    /// Replays an accept frame; returns what it accepted, and from whom.
    async fn replay_accept(&mut self, payload: &[u8], last: bool) -> Result<Appended<S>, KvError> {
        let frame = AcceptFrame::<S>::decode(payload)?;
        if last {
            // A crash while the tree was being saved can leave a page on one
            // mirror only. It must be on all of them before anything relies
            // on it: were that copy to rot first, every read would fail. The
            // tree is a cache of the log, so one with a lost page is dropped
            // instead, and nothing acknowledged goes with it.
            //
            // Trees before the last frame were saved in full. Nobody repairs
            // the pages of old ones, and the log goes on without them (found
            // by the simulation, seed 1002391).
            for (_, h) in &frame.manifest.pages {
                self.store.replicate(h).await?;
            }
        }
        let a = frame.verify(&self.state)?;
        self.state
            .apply_accept(a.partition, Rc::clone(&a.root), a.by)?;
        Ok(Appended::Accept(a))
    }

    /// Replays a commit frame read back from storage; returns what it
    /// appended, for the client to follow.
    async fn replay_commit(&mut self, id: u64, payload: &[u8]) -> Result<Appended<S>, KvError> {
        let frame = CommitFrame::<S>::decode(payload)?;
        let pages = frame.pages.clone();
        let (partition, commit, statement) =
            verify_commit(&self.state, &mut self.store, payload, frame).await?;
        let hashes = commit.manifest.manifest().pages.clone();
        self.state
            .apply_commit(partition, commit.clone(), &statement)?;
        for (h, (offset, n)) in hashes.into_iter().zip(pages) {
            self.store.embed(h, id, offset, n);
        }
        Ok(Appended::Commit {
            partition,
            commit,
            statement: Box::new(statement),
        })
    }

    /// Checks a re-certification against the stored rewrites, and, if it is
    /// the newest frame, that every page of the new tree is here.
    fn check_recert(&self, payload: &[u8], newest: bool) -> Result<Rekeyed<S>, KvError> {
        let r = self.rewrites.verify(&self.state, payload)?;
        let mut pages = r.root.manifest().pages.iter();
        // As with accepted trees, nobody repairs the pages of old ones, which
        // later trees replaced (found by the simulation, seed 1000237).
        if !newest || pages.all(|(_, h)| self.store.has_page(h)) {
            Ok(r)
        } else {
            Err(KvError::Corrupt)
        }
    }

    /// Switches a partition to its rewrites.
    fn apply_recert(&mut self, r: Rekeyed<S>) -> Result<Appended<S>, KvError> {
        self.state.apply_rekey(r.clone())?;
        self.rewrites.clear(&r.partition);
        Ok(Appended::Rekey(r))
    }

    /// Logs receipts that have waited long enough, though nothing more was
    /// served. To be called when the node has nothing else to do.
    pub async fn tend_receipts(&mut self) -> Result<(), KvError> {
        if self.receipts.served.is_empty() {
            return Ok(());
        }
        let age = self.log_time().to_u64().saturating_sub(self.since.to_u64());
        if age >= RECEIPT_AGE {
            self.log_receipts().await?;
        }
        Ok(())
    }

    /// Logs what was served since the last time. To be called before the
    /// node stops.
    pub async fn log_receipts(&mut self) -> Result<(), KvError> {
        let receipts = core::mem::take(&mut self.receipts);
        self.served = 0;
        if receipts.served.is_empty() {
            return Ok(());
        }
        self.write_frame(F_RECEIPTS, &receipts.encode()?).await
    }

    async fn keep_receipt(&mut self) -> Result<(), KvError> {
        let now = self.log_time();
        if self.receipts.until == LogTime::ZERO {
            self.since = now;
        }
        self.receipts.until = now;
        let age = now.to_u64().saturating_sub(self.since.to_u64());
        if self.served >= RECEIPT_PAGES || age >= RECEIPT_AGE {
            self.log_receipts().await?;
        }
        Ok(())
    }

    /// Every page the current logs and trees refer to.
    fn referenced(&self) -> BTreeSet<S::Digest> {
        let mut pages = BTreeSet::new();
        let slot = self.state.control.recovery().and_then(|r| r.slot.as_ref());
        pages.extend(slot.iter().flat_map(|s| s.pages.iter().copied()));
        for part in self.state.parts.values() {
            for c in &part.commits {
                pages.extend(c.manifest.manifest().pages.iter().copied());
            }
            for a in &part.accepted {
                pages.extend(a.manifest().pages.iter().map(|(_, h)| *h));
            }
        }
        // Those of rewrites waiting for their re-certification.
        pages.extend(self.rewrites.pages());
        pages
    }

    fn replay_tombstone(&mut self, payload: &[u8]) -> Result<(), KvError> {
        for h in Reclaim::<S>::decode(payload)?.dead {
            self.store.forget(&h);
        }
        Ok(())
    }

    /// Applies a frame read back from storage; returns what a client has to
    /// follow, if anything. `last` is whether it is the newest frame, which
    /// a crash may have interrupted.
    pub async fn replay(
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
            F_REWRITE => {
                self.rewrites
                    .stage(&self.state, payload, self.store.page_size())?;
                for (h, offset, n) in CommitFrame::<S>::decode(payload)?.embedded() {
                    self.store.embed(h, id, offset, n);
                }
                Ok(None)
            }
            F_RECERT => {
                let r = self.check_recert(payload, last)?;
                self.apply_recert(r).map(Some)
            }
            F_TOMBSTONE => self.replay_tombstone(payload).map(|()| None),
            F_VOID | F_RECEIPTS => Ok(None),
            _ => Err(KvError::Corrupt),
        }
    }

    /// Ends recovery, once the client has checked what was recovered against
    /// its checkpoint: frame ids from `first`, the first unusable one, are
    /// voided, and every page the recovered state refers to gets a copy on
    /// each mirror.
    pub async fn finish_recovery(
        &mut self,
        first: u64,
        max_id: Option<u64>,
    ) -> Result<(), KvError> {
        if let Some(max) = max_id.filter(|m| *m >= first) {
            let r = self.store.void(first, max).await;
            self.poison(r)?;
        }
        for h in &self.referenced() {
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
}

impl<S, B, W> NodeApi<S> for Node<S, B, W>
where
    S: CipherSuite,
    B: BlockStore,
    W: WallClock,
{
    fn live(&self) -> Result<(), KvError> {
        if self.poisoned {
            Err(KvError::Poisoned)
        } else {
            Ok(())
        }
    }

    async fn time(&mut self) -> Result<LogTime, KvError> {
        Ok(self.log_time())
    }

    /// Appends a control entry durably, then applies it.
    async fn append_control(&mut self, entry: ControlEntry<S>) -> Result<Reply<S>, KvError> {
        self.live()?;
        // Clients sign the time they were given. One that dates an entry ahead
        // could skip the delay of a recovery plan (D-128).
        if entry.log_time > self.log_time() {
            return Err(KvError::Conflict);
        }
        self.state.control.check(&entry)?;
        if let Body::Slot { pages, .. } = &entry.body
            && !pages.iter().all(|h| self.store.has_page(h))
        {
            return Err(KvError::Missing);
        }
        let bytes = entry.encode()?;
        self.write_frame(F_CONTROL, &bytes).await?;
        self.state.apply_control(&entry)?;
        Ok(self.reply(Appended::Control(Box::new(entry))))
    }

    /// Orders a built transaction: the checks a storage node makes, then
    /// the durable append. Returns what it appended, for the client to
    /// follow.
    async fn order(
        &mut self,
        signed: SignedLogManifest<S>,
        pages: Vec<Vec<u8>>,
    ) -> Result<Reply<S>, KvError> {
        self.live()?;
        let submitter = signed.submitter();
        // A delegate's scope is checked when the transaction is admitted.
        let key = self.state.control.submitter(&submitter)?;
        let manifest = signed.verify(key)?;
        let p = manifest.manifest().location.partition;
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
        let now = self.log_time();
        self.state
            .admit(p, &manifest, &checked.statement, (position, now), true)?;
        let link = LogLink {
            position,
            log_time: now,
            control: self.state.control.next(),
            manifest: *manifest.hash(),
            prev: self.state.part(&p)?.chain_at(self.state.part(&p)?.head()),
        };
        let refs: Vec<&[u8]> = pages.iter().map(Vec::as_slice).collect();
        let frame = CommitFrame::<S>::encode(p, &link, &manifest.signed().encode()?, &refs)?;
        let embedded = CommitFrame::<S>::decode(&frame)?.embedded();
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
        Ok(self.reply(Appended::Commit {
            partition: p,
            commit,
            statement: Box::new(checked.statement),
        }))
    }

    /// Checks two rebuilds of the same range by different members and
    /// accepts the manifest if they are identical (D-116).
    /// Returns what it accepted, for the client to follow.
    async fn accept(
        &mut self,
        p: PartitionId,
        a: Rebuilt<S>,
        b: Rebuilt<S>,
    ) -> Result<Reply<S>, KvError> {
        self.live()?;
        if a.manifest != b.manifest {
            return Err(KvError::Mismatch);
        }
        if a.pages.len() != a.manifest.pages.len() {
            return Err(KvError::Corrupt);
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
        Ok(self.reply(Appended::Accept(Acceptance {
            partition: p,
            root: accepted,
            by,
        })))
    }

    /// Stores a re-key's new pages and rewrite frames durably. They take
    /// effect only with the re-certification that follows.
    async fn put_rewrites(&mut self, pages: &[&[u8]], frames: &[Vec<u8>]) -> Result<(), KvError> {
        self.live()?;
        let mut checked = Rewrites::new();
        for f in frames {
            checked.stage(&self.state, f, self.store.page_size())?;
        }
        let r = async {
            for bytes in pages {
                self.store.put_page(bytes).await?;
            }
            for f in frames {
                let pages = CommitFrame::<S>::decode(f)?.embedded();
                self.store
                    .put_frame_with_pages(F_REWRITE, f, &pages)
                    .await?;
            }
            self.store.sync().await
        }
        .await;
        self.poison(r)?;
        self.rewrites.append(checked);
        Ok(())
    }

    /// Switches a partition to the keys and pages of its staged rewrites.
    async fn recertify(&mut self, frame: &[u8]) -> Result<Reply<S>, KvError> {
        self.live()?;
        let r = self.check_recert(frame, true)?;
        self.write_frame(F_RECERT, frame).await?;
        self.apply_recert(r).map(|a| self.reply(a))
    }

    /// Reclaims pages nothing refers to any more, as an admin asks (D-121).
    /// The tombstone says who did.
    async fn reclaim(&mut self, r: &Reclaim<S>) -> Result<(), KvError> {
        self.live()?;
        let c = &self.state.control;
        let domain = c.domain().ok_or(KvError::Missing)?;
        let admins = c.admins();
        let key = admins.iter().find(|(id, _)| *id == r.by);
        r.verify(domain, key.ok_or(KvError::Unauthorized)?.1)?;
        let used = self.referenced();
        if r.dead.is_empty() || r.dead.iter().any(|h| used.contains(h)) {
            return Err(KvError::Unauthorized);
        }
        let frame = r.encode()?;
        self.write_frame(F_TOMBSTONE, &frame).await?;
        self.replay_tombstone(&frame)
    }

    async fn frame(&mut self, from: u64) -> Result<Option<Frame>, KvError> {
        // After a failed write or sync the newest frame may not be durable. A
        // client that read it would take a lost commit for a done one.
        self.live()?;
        self.store.frame(from).await
    }
}

impl<S, B, W> Audited<S> for Node<S, B, W>
where
    S: CipherSuite,
    B: BlockStore,
    W: WallClock,
{
    fn admit(
        &mut self,
        device: Option<PeerIdentity>,
        pass: Option<&Pass>,
    ) -> Result<Reader<S::Digest>, KvError> {
        let Some(pass) = pass else {
            let device = device.ok_or(KvError::Unauthorized)?;
            return Ok(Reader::Device(device.to_bytes()));
        };
        let id = pass.id::<S>();
        let now = self.log_time();
        if self.state.control.passes(&id, now) {
            Ok(Reader::Pass(id))
        } else {
            Err(KvError::Unauthorized)
        }
    }

    async fn served_page(&mut self, r: Reader<S::Digest>, page: S::Digest) -> Result<(), KvError> {
        self.receipts.page(r, page);
        self.served = self.served.saturating_add(1);
        self.keep_receipt().await
    }

    async fn served_frame(&mut self, r: Reader<S::Digest>, id: u64) -> Result<(), KvError> {
        self.receipts.frame(r, id);
        self.keep_receipt().await
    }
}

fn median(mut v: Vec<u64>) -> Option<u64> {
    v.sort_unstable();
    v.get(v.len().checked_div(2)?).copied()
}
