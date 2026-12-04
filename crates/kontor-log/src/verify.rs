//! Verifying log frames without keys: a storage node reading its own back
//! during recovery, and a client sent them by a node it does not trust.

use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::vec::Vec;

use kontor_crypto::{CipherSuite, DigestBytes};
use kontor_page::log::VerifiedStatement;
use kontor_page::manifest::{
    AcceptedRoot, LogLink, RebuildManifest, RebuildSignature, SignedLogManifest, SignedRecert,
};
use kontor_types::{PartitionId, Version};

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
    let CommitFrame {
        partition: p,
        link,
        signed,
        pages,
    } = frame;
    let control = &state.control;
    let key = &control
        .principal(&signed.submitter())
        .ok_or(KvError::Unauthorized)?
        .key;
    let manifest = signed.verify(key)?;
    if link.manifest != *manifest.hash() {
        return Err(KvError::Corrupt);
    }
    let limits = &state.part(&p)?.limits;
    let checked = if pages.is_empty() {
        check_pages(pages_of, &manifest, control, limits).await?
    } else {
        let page_size = pages_of.page_size();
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
    state.admit(p, &manifest, &checked.statement, link.position, false)?;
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

/// A rewritten transaction: partition, position, new link, new manifest.
type Rewrite<D> = (PartitionId, Version, LogLink<D>, Vec<u8>);

/// Rewrites waiting for their re-certification (doc 14 §7).
pub struct Rewrites<S: CipherSuite> {
    staged: Vec<Rewrite<S::Digest>>,
}

impl<S: CipherSuite> Default for Rewrites<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: CipherSuite> Rewrites<S> {
    /// None yet.
    pub const fn new() -> Self {
        Self { staged: Vec::new() }
    }

    /// Adds a rewrite frame.
    pub fn stage(&mut self, state: &LogState<S>, payload: &[u8]) -> Result<(), KvError> {
        let mut r = Reader::new(payload);
        let p = PartitionId::from_bytes(r.array()?);
        let link = LogLink::decode(r.bytes32()?)?;
        let m = r.bytes32()?.to_vec();
        r.finish()?;
        state.part(&p)?;
        self.staged.push((p, link.position, link, m));
        Ok(())
    }

    /// Checks a re-certification frame: the threshold signatures, every
    /// rewritten transaction against the one it replaces, the new chain, and
    /// the new tree's cross-check.
    pub async fn verify<N: PageSource<S>>(
        &mut self,
        state: &LogState<S>,
        pages: &mut N,
        payload: &[u8],
    ) -> Result<Rekeyed<S>, KvError> {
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
        let mut rewrites: BTreeMap<Version, (LogLink<S::Digest>, Vec<u8>)> = BTreeMap::new();
        let mut rest = Vec::new();
        for (q, v, link, m) in core::mem::take(&mut self.staged) {
            if q == p {
                rewrites.insert(v, (link, m));
            } else {
                rest.push((q, v, link, m));
            }
        }
        self.staged = rest;
        let part = state.part(&p)?;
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
            let key = state.control.writer(&signed_m.submitter())?;
            let vm = signed_m.verify(key)?;
            let LogState { parts, control, .. } = state;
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
            check_pages(pages, &vm, control, &limits).await?;
            prev = link.chain::<S>();
            commits.push(Commit {
                link,
                manifest: Rc::new(vm),
            });
        }
        let ka = state.control.rebuilder(&sa.rebuilder)?;
        let kb = state.control.rebuilder(&sb.rebuilder)?;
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
