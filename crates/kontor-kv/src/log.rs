//! What the node appends to the logs and a client follows, and how the
//! frames that hold it are laid out (ENGINE.md).

use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::vec::Vec;

use kontor_crypto::CipherSuite;
use kontor_page::log::VerifiedStatement;
use kontor_page::manifest::{
    AcceptedRoot, LogLink, RebuildManifest, RebuildSignature, SignedLogManifest,
};
use kontor_types::{AuthorId, PageNo, PartitionId};

use crate::KvError;
use crate::codec::Reader;
use crate::control::Entry as ControlEntry;
use crate::state::Commit;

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

/// A rebuild the node accepted, and the two members who made it.
pub(crate) struct Acceptance<S: CipherSuite> {
    pub(crate) partition: PartitionId,
    pub(crate) root: Rc<AcceptedRoot<S>>,
    pub(crate) by: [AuthorId; 2],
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

/// Re-certification reason: re-key.
pub(crate) const REASON_REKEY: u8 = 1;

/// A commit frame's payload: partition, log link, signed log manifest,
/// then the transaction's log pages, trimmed (ENGINE.md).
pub(crate) struct CommitFrame<S: CipherSuite> {
    pub(crate) partition: PartitionId,
    pub(crate) link: LogLink<S::Digest>,
    pub(crate) signed: SignedLogManifest<S>,
    /// Each embedded page's offset and length in the payload, in page
    /// order. Empty: the pages are stored on their own.
    pub(crate) pages: Vec<(usize, usize)>,
}

impl<S: CipherSuite> CommitFrame<S> {
    pub(crate) fn decode(payload: &[u8]) -> Result<Self, KvError> {
        let mut r = Reader::new(payload);
        let partition = PartitionId::from_bytes(r.array()?);
        let link = LogLink::decode(r.bytes32()?)?;
        let signed = SignedLogManifest::<S>::decode(r.bytes32()?)?;
        let n = r.u16()?;
        let mut pages = Vec::with_capacity(usize::from(n));
        for _ in 0..n {
            let len = r.len32()?;
            let offset = payload
                .len()
                .checked_sub(r.remaining())
                .ok_or(KvError::Corrupt)?;
            r.take(len)?;
            pages.push((offset, len));
        }
        r.finish()?;
        if !pages.is_empty() && pages.len() != signed.manifest().pages.len() {
            return Err(KvError::Corrupt);
        }
        Ok(Self {
            partition,
            link,
            signed,
            pages,
        })
    }
}

/// A page with its trailing zero bytes dropped: how a commit frame embeds
/// its log pages, whose bodies end in zero padding (P-39). Reading pads
/// them back to the page size, and the page hash is checked as usual.
pub(crate) fn trimmed(page: &[u8]) -> &[u8] {
    let n = page
        .iter()
        .rposition(|b| *b != 0)
        .map_or(0, |i| i.saturating_add(1));
    page.get(..n).unwrap_or(page)
}
