//! Deterministic rebuilds, write-set verdicts, the cross-check, and shred
//! completion (spec doc 10 §4, doc 14 §4; D-116, D-156, D-182, D-185,
//! D-195).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::rc::Rc;
use alloc::vec::Vec;

use kontor_caps::{BlockStore, Entropy, WallClock};
use kontor_crypto::{Blind, BlindingKey, CipherSuite, DigestBytes, EntryKey, StructureKey};
use kontor_page::entry::{Ciphertext, Op as RecOp, Origin, SubjectRef, seal_merged};
use kontor_page::log::{BlindId, TxKind};
use kontor_page::manifest::{AcceptedRoot, RebuildManifest, RebuildSignature, Verdict};
use kontor_page::tree::{LeafValue, RecordAddr};
use kontor_types::{AuthorId, Epoch, PageNo, PartitionId, Version};

use crate::KvError;
use crate::codec::{Reader, Writer};
use crate::engine::{
    Client, Engine, F_ACCEPT, Flag, Node, Row, ShredStatus, Signer, TxView, Value,
};
use crate::keys::{KeyRef, Keys};
use crate::keytree::LeafLabel;
use crate::replay::RecordContent;
use crate::tree::{Change, FoldCtx, Pages, Tree, fold, leaf_id};

/// One rebuilder's result: a signed rebuild manifest and its pages.
pub struct Rebuilt<S: CipherSuite> {
    pub(crate) manifest: RebuildManifest<S::Digest>,
    pub(crate) signature: RebuildSignature<S>,
    pub(crate) pages: Vec<(PageNo, Vec<u8>, S::Digest)>,
}

impl<S: CipherSuite> Rebuilt<S> {
    /// The manifest.
    pub const fn manifest(&self) -> &RebuildManifest<S::Digest> {
        &self.manifest
    }

    /// Who rebuilt it.
    pub const fn rebuilder(&self) -> AuthorId {
        self.signature.rebuilder
    }
}

/// The keys a rebuild seals under.
pub(crate) enum KeySrc<'a, S: CipherSuite> {
    /// The member's current keys.
    Current,
    /// Fresh keys from a re-key (doc 14 §7).
    Fresh(&'a [(Epoch, EntryKey<S>, StructureKey<S>)]),
}

/// A rebuild's inputs.
pub(crate) struct Plan<'a, S: CipherSuite> {
    /// Index of the base tree in the partition's accepted roots.
    pub(crate) base: Option<usize>,
    pub(crate) start: Version,
    pub(crate) end: Version,
    pub(crate) prev: S::Digest,
    pub(crate) chain: S::Digest,
    pub(crate) next_page: PageNo,
    pub(crate) txs: Vec<Rc<TxView<S>>>,
    pub(crate) src: KeySrc<'a, S>,
    /// Verdicts given in advance (trusted from earlier rebuilds, D-195).
    pub(crate) verdicts: BTreeMap<Version, Verdict>,
    /// For a rebuild from scratch: leaves of the tree it replaces, each
    /// mapped to every new leaf.
    pub(crate) replaced: Option<Vec<BlindId>>,
}

/// A row's pending change during a rebuild.
enum State {
    Record {
        addr: RecordAddr,
        position: Version,
        ct: Ciphertext,
    },
    Deleted,
    Counter {
        from_tree: bool,
        sum: i64,
        subject: Option<SubjectRef>,
    },
}

/// A shred's tombstone: the only write-set entry of a shred transaction
/// (D-182).
pub(crate) fn tombstone_id<S: CipherSuite>(b: &BlindingKey<S>, t: SubjectRef) -> BlindId {
    let mut d = [0u8; 20];
    for (x, y) in d
        .iter_mut()
        .zip(t.tag.iter().chain(t.generation.to_be_bytes().iter()))
    {
        *x = *y;
    }
    b.blind(Blind::Tombstone, &d)
}

fn subject_of(
    s: &State,
    subjects: &BTreeMap<Vec<u8>, Option<SubjectRef>>,
    key: &[u8],
) -> Option<SubjectRef> {
    match s {
        State::Counter { subject, .. } => *subject,
        State::Record { .. } => subjects.get(key).copied().flatten(),
        State::Deleted => None,
    }
}

impl<S, B, W, E> Engine<S, B, W, E>
where
    S: CipherSuite,
    B: BlockStore,
    W: WallClock,
    E: Entropy,
{
    /// Rebuilds the partition's tree from the latest accepted tree through
    /// the log head, as `rebuilder`. The result is accepted only with a
    /// matching rebuild by another member ([`Engine::accept`]).
    pub async fn rebuild(
        &mut self,
        p: PartitionId,
        rebuilder: &Signer<S>,
    ) -> Result<Rebuilt<S>, KvError> {
        self.live()?;
        self.node.control.rebuilder(&rebuilder.id())?;
        let part = self.part(&p)?;
        let head = part.head();
        let chain = part.chain_at(head);
        let (base, start, prev, next_page) = match part.accepted.len().checked_sub(1) {
            Some(i) => {
                let a = part.accepted.get(i).ok_or(KvError::Corrupt)?;
                (Some(i), a.manifest().end, *a.hash(), a.manifest().next_page)
            }
            None => (None, Version::ZERO, S::Digest::ZERO, PageNo::ZERO),
        };
        let mut txs = Vec::new();
        let mut v = start;
        while v < head {
            v = v.next()?;
            txs.push(self.view(p, v).await?);
        }
        let plan = Plan {
            base,
            start,
            end: head,
            prev,
            chain,
            next_page,
            txs,
            src: KeySrc::Current,
            verdicts: BTreeMap::new(),
            replaced: None,
        };
        self.build(p, rebuilder, plan).await
    }

    fn base_tree_ref(
        &self,
        p: PartitionId,
        base: Option<usize>,
    ) -> Result<Option<&AcceptedRoot<S>>, KvError> {
        match base {
            None => Ok(None),
            Some(i) => self
                .part(&p)?
                .accepted
                .get(i)
                .map(Some)
                .ok_or(KvError::Corrupt),
        }
    }

    async fn open_base(&mut self, p: PartitionId, base: Option<usize>) -> Result<Tree<S>, KvError> {
        let Node { store, parts, .. } = &mut self.node;
        let Client { keys, opened, .. } = &mut self.client;
        let mut src = Pages { store, opened };
        let part = parts.get(&p).ok_or(KvError::Missing)?;
        match base {
            None => Ok(Tree::empty()),
            Some(i) => {
                let acc = part.accepted.get(i).ok_or(KvError::Corrupt)?;
                Tree::open(&mut src, &Keys::new(keys), acc).await
            }
        }
    }

    async fn leaf_of(&mut self, tree: &mut Tree<S>, key: &[u8]) -> Result<Option<PageNo>, KvError> {
        let Node { store, .. } = &mut self.node;
        let Client { keys, opened, .. } = &mut self.client;
        let mut src = Pages { store, opened };
        tree.leaf_for(&mut src, &Keys::new(keys), key).await
    }

    /// The verdict on one transaction against `tree` (D-185): row IDs
    /// declared exactly, every declared leaf ID mapping forward to the
    /// leaf of one of its keys, and every key's leaf covered. A shred's
    /// write set is exactly its tombstone. Unreadable records, and writes
    /// under a retired subject generation, make a mismatch.
    pub(crate) async fn compute_verdict(
        &mut self,
        p: PartitionId,
        tree: &mut Tree<S>,
        tx: &TxView<S>,
    ) -> Result<Verdict, KvError> {
        let s = tx.statement.statement().clone();
        let mut keys_list = Vec::new();
        let mut shred = None;
        for r in &tx.records {
            let RecordContent::Known { record, subject } = &r.content else {
                return Ok(Verdict::Mismatch);
            };
            if let Some(sub) = subject
                && self.part(&p)?.retired_before(*sub, tx.position)
            {
                return Ok(Verdict::Mismatch);
            }
            match (record.op, s.kind) {
                (RecOp::Shred, TxKind::Shred) => shred = record.shred_target(),
                (RecOp::Shred, _) | (_, TxKind::Shred) => return Ok(Verdict::Mismatch),
                _ => keys_list.push(record.key.clone()),
            }
        }
        let b = Keys::new(&self.client.keys)
            .blinding(p)
            .ok_or(KvError::KeyCustody)?;
        if s.kind == TxKind::Shred {
            let ok =
                tx.records.len() == 1 && shred.is_some_and(|t| s.write_set == [tombstone_id(b, t)]);
            return Ok(if ok {
                Verdict::Applied
            } else {
                Verdict::Mismatch
            });
        }
        let rows: BTreeSet<BlindId> = keys_list.iter().map(|k| b.blind(Blind::Row, k)).collect();
        if !rows.iter().all(|r| s.write_set.contains(r)) {
            return Ok(Verdict::Mismatch);
        }
        let others: Vec<BlindId> = s
            .write_set
            .iter()
            .filter(|x| !rows.contains(*x))
            .copied()
            .collect();
        let mut base_leaves = BTreeSet::new();
        for k in &keys_list {
            if let Some(l) = self.leaf_of(tree, k).await? {
                let b = Keys::new(&self.client.keys)
                    .blinding(p)
                    .ok_or(KvError::KeyCustody)?;
                base_leaves.insert(leaf_id(b, l));
            }
        }
        let part = self.part(&p)?;
        let mut covered = BTreeSet::new();
        for o in &others {
            let f = part.resolver.forward(o);
            let hit: Vec<BlindId> = base_leaves.intersection(&f).copied().collect();
            if hit.is_empty() {
                return Ok(Verdict::Mismatch);
            }
            covered.extend(hit);
        }
        Ok(if covered == base_leaves {
            Verdict::Applied
        } else {
            Verdict::Mismatch
        })
    }

    /// The verdict on a log-tail transaction for a read as of `at`.
    pub(crate) async fn verdict(
        &mut self,
        p: PartitionId,
        at: Version,
        tx: &TxView<S>,
    ) -> Result<Verdict, KvError> {
        let part = self.part(&p)?;
        let cached = self
            .client
            .caches
            .get(&p)
            .and_then(|c| c.verdicts.get(&tx.position).copied());
        if let Some(d) = part.recorded(tx.position).or(cached) {
            return Ok(d);
        }
        let base = part.accepted.iter().rposition(|a| a.manifest().end <= at);
        let mut tree = self.open_base(p, base).await?;
        let d = self.compute_verdict(p, &mut tree, tx).await?;
        self.client.cache(p).verdicts.insert(tx.position, d);
        Ok(d)
    }

    /// Every row's subject in a tree, for applying a shred to it.
    async fn subjects_in(
        &mut self,
        p: PartitionId,
        tree: &mut Tree<S>,
    ) -> Result<BTreeMap<Vec<u8>, Option<SubjectRef>>, KvError> {
        let Node { store, .. } = &mut self.node;
        let Client { keys, opened, .. } = &mut self.client;
        let mut src = Pages { store, opened };
        let k = Keys::new(keys);
        let mut out = BTreeMap::new();
        for (_, entries) in tree.leaves(&mut src, &k, &[], None).await? {
            for e in entries {
                match e.origin().clone() {
                    Origin::LeafRecord { key, addr, .. } => {
                        let n = k.entry(p, addr.epoch).ok_or(KvError::KeyCustody)?;
                        out.insert(key, e.open(n.get())?.subject());
                    }
                    Origin::LeafMerged { key, subject, .. } => {
                        out.insert(key, subject);
                    }
                    Origin::Log(_) => return Err(KvError::Corrupt),
                }
            }
        }
        Ok(out)
    }

    async fn tree_counter(
        &mut self,
        p: PartitionId,
        tree: &mut Tree<S>,
        end: Version,
        key: &[u8],
    ) -> Result<i64, KvError> {
        let entry = {
            let Node { store, .. } = &mut self.node;
            let Client { keys, opened, .. } = &mut self.client;
            let mut src = Pages { store, opened };
            tree.get(&mut src, &Keys::new(keys), key).await?
        };
        let Some(entry) = entry else { return Ok(0) };
        match self.verify_leaf_entry(p, end, entry).await? {
            (
                _,
                Some(Row {
                    value: Some(Value::Counter(n)),
                    ..
                }),
            ) => Ok(n),
            _ => Ok(0),
        }
    }

    /// Seals a merged counter under `N_e` (or `N_e,s`) from `src`.
    #[expect(
        clippy::too_many_arguments,
        reason = "every input is part of the sealed value's binding"
    )]
    fn seal_counter(
        &self,
        src: &KeySrc<'_, S>,
        p: PartitionId,
        e: Epoch,
        subject: Option<SubjectRef>,
        row_id: &[u8; 32],
        end: Version,
        total: i64,
    ) -> Result<Ciphertext, KvError> {
        let k = Keys::new(&self.client.keys);
        let n: KeyRef<'_, EntryKey<S>> = match src {
            KeySrc::Current => k.entry(p, e).ok_or(KvError::KeyCustody)?,
            KeySrc::Fresh(f) => KeyRef::Held(
                f.iter()
                    .find(|(x, _, _)| *x == e)
                    .map(|(_, n, _)| n)
                    .ok_or(KvError::KeyCustody)?,
            ),
        };
        let v = total.to_be_bytes();
        Ok(match subject {
            None => seal_merged(n.get(), p, row_id, end, &v)?,
            Some(s) => {
                let ks = n
                    .get()
                    .for_subject(k.subject(p, s).ok_or(KvError::KeyCustody)?);
                seal_merged(&ks, p, row_id, end, &v)?
            }
        })
    }

    /// Builds a rebuild from a plan: verdicts, the rows changed by applied
    /// transactions, merged counters, then the fold.
    pub(crate) async fn build(
        &mut self,
        p: PartitionId,
        rebuilder: &Signer<S>,
        plan: Plan<'_, S>,
    ) -> Result<Rebuilt<S>, KvError> {
        let part = self.part(&p)?;
        let location = part.location;
        let limits = part.limits;
        let epoch = part.epoch_at(plan.end);
        let base_end = self
            .base_tree_ref(p, plan.base)?
            .map_or(Version::ZERO, |a| a.manifest().end);
        let mut tree = self.open_base(p, plan.base).await?;
        let mut verdicts = Vec::with_capacity(plan.txs.len());
        let mut state: BTreeMap<Vec<u8>, State> = BTreeMap::new();
        let mut subjects: BTreeMap<Vec<u8>, Option<SubjectRef>> = BTreeMap::new();
        let mut base_subjects: Option<BTreeMap<Vec<u8>, Option<SubjectRef>>> = None;
        for tx in &plan.txs {
            let v = tx.position;
            let given = plan
                .verdicts
                .get(&v)
                .copied()
                .or_else(|| self.part(&p).ok().and_then(|x| x.recorded(v)));
            let verdict = match given {
                Some(d) => d,
                None => self.compute_verdict(p, &mut tree, tx).await?,
            };
            verdicts.push((v, verdict));
            if verdict != Verdict::Applied {
                continue;
            }
            for r in &tx.records {
                let RecordContent::Known { record, subject } = &r.content else {
                    continue;
                };
                let key = record.key.clone();
                match record.op {
                    RecOp::Put => {
                        subjects.insert(key.clone(), *subject);
                        state.insert(
                            key,
                            State::Record {
                                addr: r.addr,
                                position: v,
                                ct: r.ct.clone(),
                            },
                        );
                    }
                    RecOp::Delete => {
                        state.insert(key, State::Deleted);
                    }
                    RecOp::CounterAdd => {
                        let d = record.delta().unwrap_or(0);
                        let next = match state.remove(&key) {
                            None => State::Counter {
                                from_tree: true,
                                sum: d,
                                subject: *subject,
                            },
                            Some(State::Counter { from_tree, sum, .. }) => State::Counter {
                                from_tree,
                                sum: sum.wrapping_add(d),
                                subject: *subject,
                            },
                            Some(State::Deleted | State::Record { .. }) => State::Counter {
                                from_tree: false,
                                sum: d,
                                subject: *subject,
                            },
                        };
                        state.insert(key, next);
                    }
                    RecOp::Shred => {
                        let Some(t) = record.shred_target() else {
                            continue;
                        };
                        for (k, s) in &mut state {
                            if subject_of(s, &subjects, k) == Some(t) {
                                *s = State::Deleted;
                            }
                        }
                        if base_subjects.is_none() {
                            base_subjects = Some(self.subjects_in(p, &mut tree).await?);
                        }
                        for (k, s) in base_subjects.iter().flatten() {
                            if *s == Some(t) && !state.contains_key(k) {
                                state.insert(k.clone(), State::Deleted);
                            }
                        }
                    }
                }
            }
        }
        let mut changes: Vec<(Vec<u8>, Change)> = Vec::with_capacity(state.len());
        for (key, s) in state {
            let c = match s {
                State::Record { addr, position, ct } => Some(LeafValue::Record {
                    addr,
                    position,
                    sealed: ct,
                }),
                State::Deleted => None,
                State::Counter {
                    from_tree,
                    sum,
                    subject,
                } => {
                    let base = if from_tree {
                        self.tree_counter(p, &mut tree, base_end, &key).await?
                    } else {
                        0
                    };
                    let total = base.wrapping_add(sum);
                    let b = Keys::new(&self.client.keys)
                        .blinding(p)
                        .ok_or(KvError::KeyCustody)?;
                    let row_id = b.blind(Blind::Row, &key);
                    let sealed =
                        self.seal_counter(&plan.src, p, epoch, subject, &row_id, plan.end, total)?;
                    Some(LeafValue::Merged {
                        epoch,
                        position: plan.end,
                        row_id,
                        subject,
                        sealed,
                    })
                }
            };
            changes.push((key, c));
        }
        for (k, _) in &changes {
            self.leaf_of(&mut tree, k).await?;
        }
        let folded = {
            let keys = Keys::new(&self.client.keys);
            let blinding = keys.blinding(p).ok_or(KvError::KeyCustody)?;
            let skey: KeyRef<'_, StructureKey<S>> = match &plan.src {
                KeySrc::Current => keys.structure(p, epoch).ok_or(KvError::KeyCustody)?,
                KeySrc::Fresh(f) => KeyRef::Held(
                    f.iter()
                        .find(|(x, _, _)| *x == epoch)
                        .map(|(_, _, s)| s)
                        .ok_or(KvError::KeyCustody)?,
                ),
            };
            let ctx = FoldCtx {
                location,
                end: plan.end,
                epoch,
                key: skey.get(),
                blinding,
                limits,
            };
            let mut f = fold(&ctx, &tree, plan.next_page, &changes)?;
            if let Some(old) = &plan.replaced {
                let new: Vec<BlindId> = f.leaves.iter().map(|l| leaf_id(blinding, *l)).collect();
                for o in old {
                    f.lineage.push((*o, new.clone()));
                }
            }
            f
        };
        let manifest = RebuildManifest {
            location,
            prev: plan.prev,
            start: plan.start,
            end: plan.end,
            epoch,
            chain: plan.chain,
            root: Some(folded.root),
            next_page: folded.next_page,
            pages: folded.pages.iter().map(|(n, _, h)| (*n, *h)).collect(),
            lineage: folded.lineage,
            verdicts,
        };
        let signature = RebuildSignature::sign(
            &manifest,
            rebuilder.id(),
            rebuilder.key(),
            &mut self.client.entropy,
        )?;
        Ok(Rebuilt {
            manifest,
            signature,
            pages: folded.pages,
        })
    }

    /// Checks two rebuilds of the same range by different members and
    /// accepts the manifest if they are identical (D-116).
    pub async fn accept(
        &mut self,
        p: PartitionId,
        a: Rebuilt<S>,
        b: Rebuilt<S>,
    ) -> Result<(), KvError> {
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
                self.node.store.put_page(bytes).await?;
            }
            self.node.store.put_frame(F_ACCEPT, &frame).await?;
            self.node.store.sync().await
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
        let ka = self.node.control.rebuilder(&a.rebuilder)?;
        let kb = self.node.control.rebuilder(&b.rebuilder)?;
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

    pub(crate) fn apply_accept(
        &mut self,
        p: PartitionId,
        acc: AcceptedRoot<S>,
        rebuilders: [AuthorId; 2],
    ) -> Result<(), KvError> {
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
        self.client.cache(p).verdicts.retain(|v, _| *v > end);
        Ok(())
    }

    pub(crate) fn replay_accept(&mut self, payload: &[u8]) -> Result<(), KvError> {
        let mut r = Reader::new(payload);
        let p = PartitionId::from_bytes(r.array()?);
        let manifest = RebuildManifest::decode(r.bytes32()?)?;
        let a = RebuildSignature::decode(r.bytes32()?)?;
        let b = RebuildSignature::decode(r.bytes32()?)?;
        r.finish()?;
        if !manifest
            .pages
            .iter()
            .all(|(_, h)| self.node.store.has_page(h))
        {
            return Err(KvError::DataLoss);
        }
        let acc = self.verify_accept(p, manifest, &a, &b)?;
        self.apply_accept(p, acc, [a.rebuilder, b.rebuilder])
    }

    /// Appends a shred of `subject`'s current key generation (D-182), as an
    /// admin holding a shred grant. Later writes for the subject use the
    /// next generation.
    pub async fn shred(
        &mut self,
        admin: &Signer<S>,
        p: PartitionId,
        subject: &[u8],
    ) -> Result<crate::Ack<S::Digest>, KvError> {
        self.live()?;
        let tag = self.subject_tag(p, subject)?;
        let part = self.part(&p)?;
        let generation = part.generations.get(&tag).copied().unwrap_or(0);
        let target = SubjectRef { tag, generation };
        let location = part.location;
        let head = part.head();
        let b = Keys::new(&self.client.keys)
            .blinding(p)
            .ok_or(KvError::KeyCustody)?;
        let write_set = alloc::vec![tombstone_id(b, target)];
        let record = kontor_page::entry::Record {
            op: RecOp::Shred,
            key: tag.to_vec(),
            value: generation.to_be_bytes().to_vec(),
        };
        let seq = self.next_seq(admin.id(), p);
        let meta = kontor_page::txn::TxMeta {
            location,
            author: admin.id(),
            seq,
            kind: TxKind::Shred,
            read_version: head,
            read_set: Vec::new(),
            write_set,
        };
        let prepared = self.prepare_records(admin, meta, alloc::vec![(record, None)], true)?;
        self.submit(&prepared, admin).await
    }

    /// Each shred's position and status.
    pub fn shreds(&self, p: PartitionId) -> Result<Vec<(Version, ShredStatus)>, KvError> {
        Ok(self
            .part(&p)?
            .shreds
            .iter()
            .map(|s| (s.position, s.status))
            .collect())
    }

    /// Completes every shred whose deletion epoch is over (D-118, D-182):
    /// the accepted tree no longer holds the rows, and every rebuilder has
    /// rebuilt past the shred. The subject generation's secret is deleted
    /// from the key tree, then the completion is logged. Returns how many
    /// completed.
    pub async fn complete_shreds(
        &mut self,
        admin: &Signer<S>,
        p: PartitionId,
    ) -> Result<usize, KvError> {
        self.live()?;
        let part = self.part(&p)?;
        let accepted_end = part
            .accepted
            .last()
            .map_or(Version::ZERO, |a| a.manifest().end);
        let ready: Vec<(Version, SubjectRef)> = part
            .shreds
            .iter()
            .filter(|s| s.status == ShredStatus::Pending && s.position <= accepted_end)
            .filter(|s| {
                part.progress
                    .iter()
                    .filter(|(id, _)| {
                        self.node
                            .control
                            .principal(id)
                            .is_some_and(|x| x.revoked.is_none())
                    })
                    .all(|(_, v)| *v >= s.position)
            })
            .filter_map(|s| s.target.map(|t| (s.position, t)))
            .collect();
        for (position, t) in &ready {
            let label = LeafLabel::Subject(p, t.tag, t.generation);
            if self.client.keys.get(&label).is_some() {
                self.client.keys.delete(&label, &mut self.client.entropy)?;
                self.persist_keys().await?;
                self.client.forget_views(p);
                self.client.opened.clear();
            }
            let t = self.log_time();
            let entry = self.node.control.sign(
                crate::control::Body::ShredComplete {
                    partition: p,
                    position: *position,
                },
                t,
                admin.key(),
                &mut self.client.entropy,
            )?;
            self.append_control(entry).await?;
        }
        Ok(ready.len())
    }
}

impl<S: CipherSuite> TxView<S> {
    /// Rebuild inputs from a view with every record's ciphertext replaced.
    pub(crate) fn with_ciphertexts(&self, cts: Vec<Ciphertext>) -> Self {
        let records = self
            .records
            .iter()
            .zip(cts)
            .map(|(r, ct)| crate::replay::TxRecord {
                addr: r.addr,
                ct,
                content: r.content.clone(),
            })
            .collect();
        Self {
            position: self.position,
            statement: self.statement.clone(),
            records,
        }
    }
}
