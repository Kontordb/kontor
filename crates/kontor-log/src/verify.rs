//! Verifying log frames without keys: a storage node reading its own back
//! during recovery, and a client sent them by a node it does not trust.

use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::vec::Vec;

use kontor_crypto::{CipherSuite, DigestBytes};
use kontor_page::log::VerifiedStatement;
use kontor_page::manifest::{AcceptedRoot, RebuildManifest, RebuildSignature, SignedRecert};
use kontor_types::{PageSize, PartitionId, Version};

use crate::KvError;
use crate::check::{PageSource, check_pages, check_tx};
use crate::codec::Reader;
use crate::log::{Acceptance, CommitFrame, REASON_REKEY, Rekeyed};
use crate::state::{Commit, LogState};

/// Checks a commit frame against the log so far: signatures, pages, roles,
/// conflicts and the hash chain. Pages not in the frame come from `pages_of`.
pub async fn verify_commit<S: CipherSuite, N: PageSource<S>>(
    state: &LogState<S>,
    pages_of: &mut N,
    payload: &[u8],
    frame: CommitFrame<S>,
) -> Result<(PartitionId, Commit<S>, VerifiedStatement<S>), KvError> {
    let (p, link) = (frame.partition, frame.link);
    let control = &state.control;
    let key = &control
        .principal(&frame.signed.submitter())
        .ok_or(KvError::Unauthorized)?
        .key;
    let pages = frame.page_bytes(payload, pages_of.page_size())?;
    let manifest = frame.signed.verify(key)?;
    if link.manifest != *manifest.hash() {
        return Err(KvError::Corrupt);
    }
    let limits = &state.part(&p)?.limits;
    let checked = if pages.is_empty() {
        check_pages(pages_of, &manifest, control, limits).await?
    } else {
        check_tx(&manifest, pages, pages_of.page_size(), control, limits)?
    };
    let at = (link.position, link.log_time);
    state.admit(p, &manifest, &checked.statement, at, true)?;
    if link.control > state.control.next() {
        return Err(KvError::Corrupt);
    }
    let commit = Commit {
        link,
        manifest: Rc::new(manifest),
    };
    Ok((p, commit, checked.statement))
}

/// An accept frame's payload: a tree two members rebuilt alike.
pub struct AcceptFrame<S: CipherSuite> {
    /// The partition.
    pub partition: PartitionId,
    /// What the rebuild produced.
    pub manifest: RebuildManifest<S::Digest>,
    /// Both rebuilders' signatures over it.
    pub signatures: [RebuildSignature<S>; 2],
}

impl<S: CipherSuite> AcceptFrame<S> {
    /// Reads a frame payload.
    pub fn decode(payload: &[u8]) -> Result<Self, KvError> {
        let mut r = Reader::new(payload);
        let partition = PartitionId::from_bytes(r.array()?);
        let manifest = RebuildManifest::decode(r.bytes32()?)?;
        let a = RebuildSignature::decode(r.bytes32()?)?;
        let b = RebuildSignature::decode(r.bytes32()?)?;
        r.finish()?;
        Ok(Self {
            partition,
            manifest,
            signatures: [a, b],
        })
    }

    /// Checks both signatures, and that the tree extends the accepted ones.
    pub fn verify(self, state: &LogState<S>) -> Result<Acceptance<S>, KvError> {
        let [a, b] = &self.signatures;
        let root = state.verify_accept(self.partition, self.manifest, a, b)?;
        Ok(Acceptance {
            partition: self.partition,
            root: Rc::new(root),
            by: [a.rebuilder, b.rebuilder],
        })
    }
}

/// A rewritten transaction, verified on its own.
struct Rewrite<S: CipherSuite> {
    partition: PartitionId,
    commit: Commit<S>,
}

/// Rewrites waiting for their re-certification (doc 14 §7).
pub struct Rewrites<S: CipherSuite> {
    staged: Vec<Rewrite<S>>,
}

impl<S: CipherSuite> Default for Rewrites<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: CipherSuite> Rewrites<S> {
    /// The pages of the staged rewrites.
    pub fn pages(&self) -> impl Iterator<Item = S::Digest> + '_ {
        self.staged
            .iter()
            .flat_map(|r| r.commit.manifest.manifest().pages.iter().copied())
    }

    /// None yet.
    pub const fn new() -> Self {
        Self { staged: Vec::new() }
    }

    /// Checks a rewrite frame's transaction and adds it. Its pages are in
    /// the frame, so the log can be verified after they are reclaimed.
    pub fn stage(
        &mut self,
        state: &LogState<S>,
        payload: &[u8],
        page_size: PageSize,
    ) -> Result<(), KvError> {
        let frame = CommitFrame::<S>::decode(payload)?;
        let pages = frame.page_bytes(payload, page_size)?;
        let (partition, link) = (frame.partition, frame.link);
        let limits = &state.part(&partition)?.limits;
        let key = state.control.writer(&frame.signed.submitter())?;
        let manifest = frame.signed.verify(key)?;
        check_tx(&manifest, pages, page_size, &state.control, limits)?;
        let commit = Commit {
            link,
            manifest: Rc::new(manifest),
        };
        self.staged.push(Rewrite { partition, commit });
        Ok(())
    }

    /// Adds everything in `other`.
    pub fn append(&mut self, mut other: Self) {
        self.staged.append(&mut other.staged);
    }

    /// Drops a partition's rewrites, once its re-certification is applied.
    pub fn clear(&mut self, p: &PartitionId) {
        self.staged.retain(|r| r.partition != *p);
    }

    /// Checks a re-certification frame: the threshold signatures, every
    /// rewritten transaction against the one it replaces, the new chain, and
    /// the new tree's cross-check.
    pub fn verify(&self, state: &LogState<S>, payload: &[u8]) -> Result<Rekeyed<S>, KvError> {
        let mut r = Reader::new(payload);
        let p = PartitionId::from_bytes(r.array()?);
        let signed = SignedRecert::<S>::decode(r.bytes32()?)?;
        let manifest = RebuildManifest::decode(r.bytes32()?)?;
        let sa = RebuildSignature::<S>::decode(r.bytes32()?)?;
        let sb = RebuildSignature::<S>::decode(r.bytes32()?)?;
        r.finish()?;
        signed.verify(
            &state.control.admins(),
            usize::from(state.control.threshold()),
        )?;
        let rec = &signed.recert;
        let rewrites: BTreeMap<Version, Commit<S>> = self
            .staged
            .iter()
            .filter(|r| r.partition == p)
            .map(|r| (r.commit.link.position, r.commit.clone()))
            .collect();
        let part = state.part(&p)?;
        let head = part.head();
        if rec.location != part.location
            || rec.reason != REASON_REKEY
            || u64::try_from(rewrites.len()).ok() != Some(head.to_u64())
            || rec.log.len() != rewrites.len()
        {
            return Err(KvError::Corrupt);
        }
        let mut prev = S::Digest::ZERO;
        let mut commits = Vec::with_capacity(rewrites.len());
        for ((v, commit), mapped) in rewrites.into_iter().zip(&rec.log) {
            let (link, vm) = (commit.link, &commit.manifest);
            let old = part.commit(v).ok_or(KvError::Corrupt)?;
            let (om, nm) = (old.manifest.manifest(), vm.manifest());
            if link.position != v
                || link.prev != prev
                || link.manifest != *vm.hash()
                || link.log_time != old.link.log_time
                || link.control != old.link.control
                || *mapped != (v, *old.manifest.hash(), *vm.hash())
                || (nm.location, nm.author, nm.seq, nm.epoch, nm.window)
                    != (om.location, om.author, om.seq, om.epoch, om.window)
                || vm.signed().statement_hash() != old.manifest.signed().statement_hash()
            {
                return Err(KvError::Corrupt);
            }
            prev = link.chain::<S>();
            commits.push(commit);
        }
        let ka = state.control.rebuilder(&sa.rebuilder)?;
        let kb = state.control.rebuilder(&sb.rebuilder)?;
        let announced = state.control.partition(&p).and_then(|c| c.rekeyer);
        if announced.is_some_and(|id| id != sa.rebuilder) {
            return Err(KvError::Conflict);
        }
        let acc = AcceptedRoot::accept(manifest, [(&sa, ka), (&sb, kb)])?;
        let part = state.part(&p)?;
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
        {
            return Err(KvError::Corrupt);
        }
        Ok(Rekeyed {
            partition: p,
            commits,
            root: Rc::new(acc),
            by: [sa.rebuilder, sb.rebuilder],
        })
    }
}
