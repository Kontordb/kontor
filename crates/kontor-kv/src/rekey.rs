//! Re-keying a partition (spec doc 14 §7, D-120, D-143, D-187): after a
//! member is removed, every entry is re-sealed under fresh keys, the log is
//! rewritten under new manifests and a new chain, the tree is rebuilt from
//! scratch and cross-checked, and a threshold of admins re-certifies the
//! mapping from old to new. Then the old keys are destroyed.
//!
//! Crash safety: rewritten pages and manifests are durable before the new
//! keys are staged in the key tree, and the new keys are durable before
//! the re-certification frame that switches to them. Recovery discards
//! staged keys of a re-key that never committed, and destroys the
//! superseded keys of one that did.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::rc::Rc;
use alloc::vec::Vec;

use kontor_caps::{BlockStore, Entropy, WallClock};
use kontor_crypto::{CipherSuite, DigestBytes, RekeySecret};
use kontor_page::entry::Origin;
use kontor_page::manifest::{
    AcceptedRoot, LogLink, RebuildManifest, RebuildSignature, Recert, SignedLogManifest,
    SignedRecert, Verdict,
};
use kontor_page::txn::repack;
use kontor_types::{Epoch, PartitionId, Version};

use crate::KvError;
use crate::codec::{Reader, Writer};
use crate::engine::{Client, Commit, Engine, F_RECERT, F_REWRITE, F_TOMBSTONE, Signer};
use crate::keys::Keys;
use crate::keytree::{LeafKey, LeafLabel};
use crate::node::Node;
use crate::rebuild::{KeySrc, Plan};
use crate::replay::{RecordContent, check_pages};
use crate::state::LogState;
use crate::tree::{Pages, Tree, leaf_id};

/// Re-certification reason: re-key.
const REASON_REKEY: u8 = 1;

impl<S, B, W, E> Engine<S, B, W, E>
where
    S: CipherSuite,
    B: BlockStore,
    W: WallClock,
    E: Entropy,
{
    /// Re-keys a partition. `rekeyer` signs the new log manifests,
    /// `rebuilders` cross-check the new tree, and `admins` re-certify; at
    /// least the control log's threshold of them must sign.
    pub async fn rekey(
        &mut self,
        p: PartitionId,
        rekeyer: &Signer<S>,
        rebuilders: [&Signer<S>; 2],
        admins: &[&Signer<S>],
    ) -> Result<(), KvError> {
        self.live()?;
        self.client.log.control.writer(&rekeyer.id())?;
        let [r1, r2] = rebuilders;
        // Every verdict must be recorded, so the rebuild from scratch can
        // trust them (D-195).
        let head = self.part(&p)?.head();
        if self.part(&p)?.accepted.last().map(|a| a.manifest().end) != Some(head) {
            let a = self.rebuild(p, r1).await?;
            let b = self.rebuild(p, r2).await?;
            self.accept(p, a, b).await?;
        }
        let current = self.epoch(p)?;
        let mut epochs = Vec::new();
        let mut e = Epoch::ZERO;
        loop {
            epochs.push(e);
            if e >= current {
                break;
            }
            e = e.next()?;
        }
        let part = self.part(&p)?;
        let location = part.location;
        let limits = part.limits;
        let n = part.rekeys.checked_add(1).ok_or(KvError::TooLarge)?;
        let old_root = part.accepted.last().ok_or(KvError::Corrupt)?;
        let old_root_hash = *old_root.hash();
        let next_page = old_root.manifest().next_page;
        let verdicts: BTreeMap<Version, Verdict> = part
            .accepted
            .iter()
            .flat_map(|a| a.manifest().verdicts.iter().copied())
            .collect();
        let mut old_pages: BTreeSet<S::Digest> = part
            .accepted
            .iter()
            .flat_map(|a| a.manifest().pages.iter().map(|(_, h)| *h))
            .collect();
        let base = part.accepted.len().checked_sub(1);
        let old_leaves = {
            let Node { store, .. } = &mut self.node;
            let Client {
                keys,
                opened,
                log: LogState { parts, .. },
                ..
            } = &mut self.client;
            let mut src = Pages { store, opened };
            let part = parts.get(&p).ok_or(KvError::Missing)?;
            let k = Keys::new(keys);
            let mut tree = match base.and_then(|i| part.accepted.get(i)) {
                Some(a) => Tree::open(&mut src, &k, a).await?,
                None => Tree::empty(),
            };
            let b = k.blinding(p).ok_or(KvError::KeyCustody)?;
            tree.leaves(&mut src, &k, &[], None)
                .await?
                .into_iter()
                .map(|(l, _)| leaf_id(b, l))
                .collect::<Vec<_>>()
        };
        let fresh = RekeySecret::<S>::generate(&mut self.client.entropy)?.derive(p, &epochs);

        // Re-seal every transaction and chain the new manifests.
        let mut new_views = Vec::new();
        let mut rewrites = Vec::new();
        let mut log_map = Vec::new();
        let mut new_pages: BTreeSet<S::Digest> = BTreeSet::new();
        let mut prev = S::Digest::ZERO;
        let mut v = Version::ZERO;
        while v < head {
            v = v.next()?;
            let view = self.view(p, v).await?;
            let (checked, old_link, old_hash, m_epoch, prior) = {
                let Node { store, .. } = &mut self.node;
                let Client {
                    log: LogState { parts, control, .. },
                    ..
                } = &mut self.client;
                let part = parts.get(&p).ok_or(KvError::Missing)?;
                let c = part.commit(v).ok_or(KvError::Corrupt)?;
                old_pages.extend(c.manifest.manifest().pages.iter().copied());
                let checked = check_pages(store, &c.manifest, control, &limits).await?;
                (
                    checked,
                    c.link,
                    *c.manifest.hash(),
                    c.manifest.manifest().epoch,
                    c.manifest.signed().carry()?,
                )
            };
            let mut cts = Vec::with_capacity(checked.entries.len());
            let k = Keys::new(&self.client.keys);
            for (entry, rec) in checked.entries.iter().zip(&view.records) {
                let Origin::Log(addr) = *entry.origin() else {
                    return Err(KvError::Corrupt);
                };
                let old = k.entry(p, addr.epoch).ok_or(KvError::KeyCustody)?;
                let new = fresh
                    .iter()
                    .find(|(x, _, _)| *x == addr.epoch)
                    .map(|(_, n, _)| n)
                    .ok_or(KvError::KeyCustody)?;
                let pair = match &rec.content {
                    RecordContent::Known {
                        subject: Some(s), ..
                    } => k
                        .subject(p, *s)
                        .map(|sec| (old.get().for_subject(sec), new.for_subject(sec))),
                    _ => None,
                };
                cts.push(entry.reseal(old.get(), new, pair.as_ref().map(|(a, b)| (a, b)))?);
            }
            let envelope = checked.statement.signed().clone();
            let built = repack(
                envelope,
                &cts,
                location,
                m_epoch,
                (rekeyer.id(), rekeyer.key()),
                prior,
                &limits,
                &mut self.client.entropy,
            )?;
            let encoded = built.manifest.encode()?;
            let vm = built.manifest.verify(&rekeyer.verifying_key())?;
            let link = LogLink {
                position: v,
                log_time: old_link.log_time,
                control: old_link.control,
                manifest: *vm.hash(),
                prev,
            };
            prev = link.chain::<S>();
            log_map.push((v, old_hash, *vm.hash()));
            new_pages.extend(built.pages.iter().map(|(_, h)| *h));
            new_views.push(Rc::new(view.with_ciphertexts(cts)));
            rewrites.push((link, encoded, built.pages));
        }

        // Rebuild from scratch under the new keys, twice, and cross-check.
        let mut results = Vec::with_capacity(2);
        for r in [r1, r2] {
            let plan = Plan {
                base: None,
                start: Version::ZERO,
                end: head,
                prev: S::Digest::ZERO,
                chain: prev,
                next_page,
                txs: new_views.clone(),
                src: KeySrc::Fresh(&fresh),
                verdicts: verdicts.clone(),
                replaced: Some(old_leaves.clone()),
            };
            results.push(self.build(p, r, plan).await?);
        }
        let (Some(b), Some(a)) = (results.pop(), results.pop()) else {
            return Err(KvError::Corrupt);
        };
        if a.manifest != b.manifest {
            return Err(KvError::Mismatch);
        }
        new_pages.extend(a.pages.iter().map(|(_, _, h)| *h));

        // Re-certification by a threshold of admins (D-143).
        let recert = Recert {
            location,
            reason: REASON_REKEY,
            roots: alloc::vec![(old_root_hash, a.manifest.hash::<S>()?)],
            log: log_map,
        };
        let mut signed = SignedRecert {
            recert,
            signatures: Vec::new(),
        };
        for admin in admins {
            signed.sign(admin.id(), admin.key(), &mut self.client.entropy)?;
        }
        signed.verify(
            &self.client.log.control.admins(),
            usize::from(self.client.log.control.threshold()),
        )?;

        // Durable: new pages and rewrite frames.
        let mut frames = Vec::with_capacity(rewrites.len());
        for (link, m, _) in &rewrites {
            let mut w = Writer::new();
            w.put(&p.to_bytes()).bytes32(&link.encode())?.bytes32(m)?;
            frames.push(w.finish());
        }
        let r = async {
            for (_, _, pages) in &rewrites {
                for (bytes, _) in pages {
                    self.node.store.put_page(bytes).await?;
                }
            }
            for (_, bytes, _) in &a.pages {
                self.node.store.put_page(bytes).await?;
            }
            for f in &frames {
                self.node.store.put_frame(F_REWRITE, f).await?;
            }
            self.node.store.sync().await
        }
        .await;
        self.poison(r)?;
        for f in &frames {
            self.replay_rewrite(f)?;
        }

        // Stage the new keys under a fresh root (D-187).
        self.client.keys.rotate_root(&mut self.client.entropy)?;
        for (e, nk, sk) in fresh {
            self.client.keys.insert(
                LeafLabel::RekeyedEntry(p, e, n),
                LeafKey::Entry(nk),
                &mut self.client.entropy,
            )?;
            self.client.keys.insert(
                LeafLabel::RekeyedStructure(p, e, n),
                LeafKey::Structure(sk),
                &mut self.client.entropy,
            )?;
        }
        self.persist_keys().await?;

        // Switch over.
        let mut w = Writer::new();
        w.put(&p.to_bytes())
            .bytes32(&signed.encode()?)?
            .bytes32(&a.manifest.encode()?)?
            .bytes32(&a.signature.encode())?
            .bytes32(&b.signature.encode())?;
        let frame = w.finish();
        self.write_frame(F_RECERT, &frame).await?;
        self.replay_recert(&frame).await?;

        // Reclaim the old pages (D-121) and destroy the old keys.
        let dead: Vec<S::Digest> = old_pages.difference(&new_pages).copied().collect();
        if !dead.is_empty() {
            let mut w = Writer::new();
            for h in &dead {
                w.put(h.as_ref());
            }
            let frame = w.finish();
            self.write_frame(F_TOMBSTONE, &frame).await?;
            self.replay_tombstone(&frame)?;
        }
        self.clean_keys().await
    }

    pub(crate) fn replay_rewrite(&mut self, payload: &[u8]) -> Result<(), KvError> {
        let mut r = Reader::new(payload);
        let p = PartitionId::from_bytes(r.array()?);
        let link = LogLink::decode(r.bytes32()?)?;
        let m = r.bytes32()?.to_vec();
        r.finish()?;
        self.part(&p)?;
        self.client
            .pending
            .rewrites
            .push((p, link.position, link, m));
        Ok(())
    }

    pub(crate) fn replay_tombstone(&mut self, payload: &[u8]) -> Result<(), KvError> {
        let len = <S::Digest as DigestBytes>::LEN;
        if len == 0 || payload.len().checked_rem(len) != Some(0) {
            return Err(KvError::Corrupt);
        }
        for c in payload.chunks(len) {
            let h = S::Digest::from_slice(c).ok_or(KvError::Corrupt)?;
            self.node.store.forget(&h);
        }
        Ok(())
    }

    /// Applies a re-certification: checks the threshold signatures, every
    /// rewritten transaction against the one it replaces, the new chain,
    /// and the new tree's cross-check, then switches the partition over.
    pub(crate) async fn replay_recert(&mut self, payload: &[u8]) -> Result<(), KvError> {
        let mut r = Reader::new(payload);
        let p = PartitionId::from_bytes(r.array()?);
        let signed = SignedRecert::<S>::decode(r.bytes32()?)?;
        let manifest = RebuildManifest::decode(r.bytes32()?)?;
        let sa = RebuildSignature::<S>::decode(r.bytes32()?)?;
        let sb = RebuildSignature::<S>::decode(r.bytes32()?)?;
        r.finish()?;
        signed.verify(
            &self.client.log.control.admins(),
            usize::from(self.client.log.control.threshold()),
        )?;
        let rec = &signed.recert;
        let mut rewrites: BTreeMap<Version, (LogLink<S::Digest>, Vec<u8>)> = BTreeMap::new();
        let mut rest = Vec::new();
        for (q, v, link, m) in core::mem::take(&mut self.client.pending.rewrites) {
            if q == p {
                rewrites.insert(v, (link, m));
            } else {
                rest.push((q, v, link, m));
            }
        }
        self.client.pending.rewrites = rest;
        let part = self.part(&p)?;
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
            let key = self.client.log.control.writer(&signed_m.submitter())?;
            let vm = signed_m.verify(key)?;
            let Node { store, .. } = &mut self.node;
            let Client {
                log: LogState { parts, control, .. },
                ..
            } = &mut self.client;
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
            check_pages(store, &vm, control, &limits).await?;
            prev = link.chain::<S>();
            commits.push(Commit {
                link,
                manifest: Rc::new(vm),
            });
        }
        let ka = self.client.log.control.rebuilder(&sa.rebuilder)?;
        let kb = self.client.log.control.rebuilder(&sb.rebuilder)?;
        let acc = AcceptedRoot::accept(manifest, [(&sa, ka), (&sb, kb)])?;
        let part = self.part(&p)?;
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
            || !m.pages.iter().all(|(_, h)| self.node.store.has_page(h))
        {
            return Err(KvError::Corrupt);
        }
        let acc = Rc::new(acc);
        let by = [sa.rebuilder, sb.rebuilder];
        self.node
            .state
            .apply_rekey(p, commits.clone(), Rc::clone(&acc), by)?;
        self.client.log.apply_rekey(p, commits, acc, by)?;
        self.client.caches.remove(&p);
        // Pages opened under the old keys go with them.
        self.client.opened.clear();
        Ok(())
    }

    /// Destroys keys no partition needs: re-keyed keys from an
    /// uncommitted or superseded re-key, and epoch keys replaced by a
    /// committed one.
    pub(crate) async fn clean_keys(&mut self) -> Result<(), KvError> {
        let rekeys = |p: &PartitionId| self.client.log.parts.get(p).map_or(0, |x| x.rekeys);
        let mut doomed = Vec::new();
        for (l, _) in self.client.keys.iter() {
            match l {
                LeafLabel::RekeyedEntry(p, _, m) | LeafLabel::RekeyedStructure(p, _, m)
                    if *m != rekeys(p) =>
                {
                    doomed.push(*l)
                }
                LeafLabel::Epoch(p, e) => {
                    let n = rekeys(p);
                    if n > 0
                        && self
                            .client
                            .keys
                            .get(&LeafLabel::RekeyedEntry(*p, *e, n))
                            .is_some()
                    {
                        doomed.push(*l);
                    }
                }
                _ => {}
            }
        }
        if doomed.is_empty() {
            return Ok(());
        }
        for l in &doomed {
            self.client.keys.delete(l, &mut self.client.entropy)?;
        }
        self.persist_keys().await
    }
}
