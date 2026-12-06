//! Re-keying a partition (spec doc 14 §7, D-120, D-143, D-187): after a
//! member is removed, every entry is re-sealed under fresh keys, the log is
//! rewritten under new manifests and a new chain, the tree is rebuilt from
//! scratch and cross-checked, and a threshold of admins re-certifies the
//! mapping from old to new. Then the old keys are destroyed.
//!
//! Crash safety: rewritten pages and manifests are durable before the new
//! keys are staged in the key tree, and the new keys are durable before
//! the re-certification frame that switches to them. Recovery destroys the
//! superseded keys of a re-key that committed. Staged keys of one that did
//! not are kept until the next re-key, since a node could be hiding it.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::rc::Rc;
use alloc::vec::Vec;

use kontor_caps::{BlockStore, Entropy};
use kontor_crypto::{CipherSuite, DigestBytes, RekeySecret};
use kontor_page::entry::{Origin, SubjectRef};
use kontor_page::manifest::{LogLink, Recert, SignedRecert, Verdict};
use kontor_page::txn::repack;
use kontor_types::{Epoch, PartitionId, Version};

use crate::client::{Client, Local, Signer, confirm};
use crate::keys::Keys;
use crate::keytree::{LeafKey, LeafLabel};
use crate::rebuild::{KeySrc, Plan};
use crate::replay::RecordContent;
use crate::tree::{Pages, Tree, leaf_id};
use kontor_log::KvError;
use kontor_log::check::check_pages;
use kontor_log::codec::Writer;
use kontor_log::log::{CommitFrame, NodeApi, REASON_REKEY};
use kontor_log::state::{LogState, ShredStatus};

impl<S, N, B, E> Client<S, N, B, E>
where
    S: CipherSuite,
    N: NodeApi<S>,
    B: BlockStore,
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
        self.local.log.control.writer(&rekeyer.id())?;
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
            let node = &mut self.node;
            let Local {
                keys,
                opened,
                log: LogState { parts, .. },
                ..
            } = &mut self.local;
            let mut src = Pages { node, opened };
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
        let fresh = RekeySecret::<S>::generate(&mut self.local.entropy)?.derive(p, &epochs);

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
                let node = &mut self.node;
                let Local {
                    log: LogState { parts, control, .. },
                    ..
                } = &mut self.local;
                let part = parts.get(&p).ok_or(KvError::Missing)?;
                let c = part.commit(v).ok_or(KvError::Corrupt)?;
                old_pages.extend(c.manifest.manifest().pages.iter().copied());
                let checked = check_pages(node, &c.manifest, control, &limits).await?;
                (
                    checked,
                    c.link,
                    *c.manifest.hash(),
                    (c.manifest.manifest().epoch, c.manifest.manifest().window),
                    c.manifest.signed().carry()?,
                )
            };
            let mut cts = Vec::with_capacity(checked.entries.len());
            let k = Keys::new(&self.local.keys);
            for (entry, rec) in checked.entries.iter().zip(&view.records) {
                let Origin::Log(addr) = *entry.origin() else {
                    return Err(KvError::Corrupt);
                };
                // Each window keeps its own key, so delegates keep their
                // scope (D-184).
                let old = k.window(p, addr.epoch, addr.window);
                let old = old.ok_or(KvError::KeyCustody)?;
                let new = fresh
                    .iter()
                    .find(|(x, _, _)| *x == addr.epoch)
                    .map(|(_, n, _)| n.window(addr.window))
                    .ok_or(KvError::KeyCustody)?;
                let pair = match &rec.content {
                    RecordContent::Known {
                        subject: Some(s), ..
                    } => k
                        .subject(p, *s)
                        .map(|sec| (old.get().for_subject(sec), new.for_subject(sec))),
                    _ => None,
                };
                cts.push(entry.reseal(old.get(), &new, pair.as_ref().map(|(a, b)| (a, b)))?);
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
                &mut self.local.entropy,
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
            signed.sign(admin.id(), admin.key(), &mut self.local.entropy)?;
        }
        signed.verify(
            &self.local.log.control.admins(),
            usize::from(self.local.log.control.threshold()),
        )?;

        // Durable: new pages and rewrite frames.
        let mut frames = Vec::with_capacity(rewrites.len());
        for (link, m, pages) in &rewrites {
            let pages: Vec<&[u8]> = pages.iter().map(|(bytes, _)| bytes.as_slice()).collect();
            frames.push(CommitFrame::<S>::encode(p, link, m, &pages)?);
        }
        let pages: Vec<&[u8]> = a.pages.iter().map(|(_, b, _)| b.as_slice()).collect();
        self.node.put_rewrites(&pages, &frames).await?;

        // Stage the new keys under a fresh root (D-187).
        self.local.keys.rotate_root(&mut self.local.entropy)?;
        for l in self.local.keys.labels() {
            match l {
                LeafLabel::RekeyedEntry(q, _, m) | LeafLabel::RekeyedStructure(q, _, m)
                    if q == p && m >= n =>
                {
                    self.local.keys.delete(&l, &mut self.local.entropy)?;
                }
                _ => {}
            }
        }
        for (e, nk, sk) in fresh {
            let labels = (
                LeafLabel::RekeyedEntry(p, e, n),
                LeafLabel::RekeyedStructure(p, e, n),
            );
            self.local.create_key(labels.0, LeafKey::Entry(nk))?;
            self.local.create_key(labels.1, LeafKey::Structure(sk))?;
        }
        self.persist_keys().await?;
        self.publish_rekey(r1, p).await?;

        // Switch over.
        let mut w = Writer::new();
        w.put(&p.to_bytes())
            .bytes32(&signed.encode()?)?
            .bytes32(&a.manifest.encode()?)?
            .bytes32(&a.signature.encode())?
            .bytes32(&b.signature.encode())?;
        let frame = w.finish();
        let appended = Box::pin(self.node.recertify(&frame)).await?;
        if let Some(missing) = self.settle(appended).await? {
            confirm(self.part(&p)?.rekeys == n, missing)?;
        }

        // Reclaim the old pages (D-121) and destroy the old keys.
        let dead: Vec<S::Digest> = old_pages.difference(&new_pages).copied().collect();
        if let (false, Some(admin)) = (dead.is_empty(), admins.first()) {
            self.reclaim(admin, dead).await?;
        }
        self.clean_keys().await?;
        match admins.first() {
            Some(admin) => self.forget_recoverable(admin).await,
            None => Ok(()),
        }
    }

    /// Refuses a log older than the keys this client holds: one that does
    /// not record a re-key whose old keys are already destroyed. Nothing in
    /// it could be read.
    pub(crate) fn check_keys(&self) -> Result<(), KvError> {
        let keys = &self.local.keys;
        let lookups = Keys::new(keys);
        for (l, _) in keys.iter() {
            if let LeafLabel::RekeyedEntry(p, e, n) = *l
                && n > keys.rekey(&p)
                && lookups.entry(p, e).is_none()
            {
                return Err(KvError::Rollback);
            }
        }
        Ok(())
    }

    /// Whether a completed shred retired this subject key generation.
    fn destroyed(&self, p: &PartitionId, tag: [u8; 16], generation: u32) -> bool {
        let s = SubjectRef { tag, generation };
        let Some(subjects) = self.local.subjects.get(p) else {
            return false;
        };
        let shreds = self.local.log.parts.get(p).map(|x| x.shreds.iter());
        shreds.into_iter().flatten().any(|r| {
            r.status == ShredStatus::Complete && subjects.targets.get(&r.position) == Some(&s)
        })
    }

    /// Destroys keys no partition needs: those a re-key replaced. Keys of a
    /// later re-key than the log records stay. Either that re-key never took
    /// effect and they protect nothing, or the node is hiding it and they
    /// are the ones that matter; the next re-key replaces them.
    /// Retires a partition whose rows are elsewhere now (D-81), as an
    /// admin: nothing is written there any more, and its keys are
    /// destroyed, here and by each member that follows the log, and taken
    /// out of what the domain can be recovered from.
    pub async fn retire(&mut self, admin: &Signer<S>, p: PartitionId) -> Result<(), KvError> {
        self.live()?;
        if self.retired(p) {
            return Ok(());
        }
        self.sign_control(admin, kontor_log::control::Body::Retire(p))
            .await?;
        self.clean_keys().await?;
        self.forget_recoverable(admin).await
    }

    /// Whether a partition was retired.
    pub fn retired(&self, p: PartitionId) -> bool {
        let c = self.local.log.control.partition(&p);
        c.is_some_and(|c| c.retired)
    }

    pub(crate) async fn clean_keys(&mut self) -> Result<(), KvError> {
        let rekeys = |p: &PartitionId| self.local.log.parts.get(p).map_or(0, |x| x.rekeys);
        let mut doomed = Vec::new();
        for (l, _) in self.local.keys.iter() {
            match l {
                // Nothing there is to be read any more.
                l if self.retired(l.partition()) => doomed.push(*l),
                LeafLabel::RekeyedEntry(p, _, m)
                | LeafLabel::RekeyedStructure(p, _, m)
                | LeafLabel::Window(p, _, _, m)
                | LeafLabel::DelegatedStructure(p, _, m)
                    if *m < rekeys(p) =>
                {
                    doomed.push(*l)
                }
                LeafLabel::Epoch(p, e) => {
                    let n = rekeys(p);
                    if n > 0
                        && self
                            .local
                            .keys
                            .get(&LeafLabel::RekeyedEntry(*p, *e, n))
                            .is_some()
                    {
                        doomed.push(*l);
                    }
                }
                // Another client completed the shred.
                LeafLabel::Subject(p, tag, n) if self.destroyed(p, *tag, *n) => doomed.push(*l),
                _ => {}
            }
        }
        if doomed.is_empty() {
            return Ok(());
        }
        for l in &doomed {
            self.local.keys.delete(l, &mut self.local.entropy)?;
        }
        self.persist_keys().await
    }
}
