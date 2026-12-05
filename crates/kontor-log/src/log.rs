//! What the node appends to the logs and a client follows, and how the
//! frames that hold it are laid out (ENGINE.md).

use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::vec::Vec;

use kontor_caps::Entropy;
use kontor_crypto::{CipherSuite, DigestBytes, SigContext, sig};
use kontor_page::log::VerifiedStatement;
use kontor_page::manifest::{
    AcceptedRoot, LogLink, RebuildManifest, RebuildSignature, SignedLogManifest,
};
use kontor_types::{AuthorId, DomainId, LogTime, PageNo, PageSize, PartitionId};

use crate::KvError;
use crate::check::PageSource;
use crate::codec::{Reader, Writer};
use crate::control::Entry as ControlEntry;
use crate::state::Commit;
use crate::store::Frame;

/// What a client asks of a storage node (spec doc 15 §9.2).
///
/// Requests that append answer with a [`Reply`]. Sending one again is safe:
/// what is already in the log is refused.
pub trait NodeApi<S: CipherSuite>: PageSource<S> {
    /// Fails if this node can no longer be used.
    fn live(&self) -> Result<(), KvError>;

    /// Log time now.
    fn time(&mut self) -> impl Future<Output = Result<LogTime, KvError>>;

    /// Appends a signed control entry.
    fn append_control(
        &mut self,
        entry: ControlEntry<S>,
    ) -> impl Future<Output = Result<Reply<S>, KvError>>;

    /// Orders a transaction.
    fn order(
        &mut self,
        manifest: SignedLogManifest<S>,
        pages: Vec<Vec<u8>>,
    ) -> impl Future<Output = Result<Reply<S>, KvError>>;

    /// Accepts a tree two members rebuilt alike (D-116).
    fn accept(
        &mut self,
        p: PartitionId,
        a: Rebuilt<S>,
        b: Rebuilt<S>,
    ) -> impl Future<Output = Result<Reply<S>, KvError>>;

    /// Stores a re-key's new pages and rewrite frames. They take effect only
    /// with the re-certification that follows.
    fn put_rewrites(
        &mut self,
        pages: &[&[u8]],
        frames: &[Vec<u8>],
    ) -> impl Future<Output = Result<(), KvError>>;

    /// Switches a partition to its stored rewrites.
    fn recertify(&mut self, frame: &[u8]) -> impl Future<Output = Result<Reply<S>, KvError>>;

    /// Reclaims pages nothing refers to any more, as an admin asks (D-121).
    fn reclaim(&mut self, r: &Reclaim<S>) -> impl Future<Output = Result<(), KvError>>;

    /// The first log frame at or after `from`.
    fn frame(&mut self, from: u64) -> impl Future<Output = Result<Option<Frame>, KvError>>;
}

/// What became of something a client asked a node to append.
pub enum Reply<S: CipherSuite> {
    /// Appended, by a node in the same process: here it is, checked, and the
    /// frame it is in.
    Appended(Appended<S>, u64),
    /// Appended, according to a remote node. The client reads the entry from
    /// the log and checks it, along with any others it has not seen.
    Logged,
    /// The connection broke, so an earlier attempt may have succeeded. If the
    /// entry is not in the log, this is the error.
    Unsure(KvError),
}

/// An entry the node appended, live or read back during recovery, for a
/// client to follow in order.
pub enum Appended<S: CipherSuite> {
    /// A control-log entry.
    Control(Box<ControlEntry<S>>),
    /// A transaction.
    Commit {
        /// The partition it was committed to.
        partition: PartitionId,
        /// Its place in the log.
        commit: Commit<S>,
        /// Its author's statement, verified.
        statement: Box<VerifiedStatement<S>>,
    },
    /// An accepted tree.
    Accept(Acceptance<S>),
    /// A re-keyed partition.
    Rekey(Rekeyed<S>),
}

/// An admin's request that the node reclaim pages (D-121).
pub struct Reclaim<S: CipherSuite> {
    /// The admin.
    pub by: AuthorId,
    /// The admin's signature over [`Reclaim::message`].
    pub signature: sig::Signature<S>,
    /// The pages.
    pub dead: Vec<S::Digest>,
}

impl<S: CipherSuite> Reclaim<S> {
    /// An admin's request to reclaim `dead` in `domain`.
    pub fn sign<E: Entropy>(
        domain: DomainId,
        by: AuthorId,
        key: &sig::SigningKey<S>,
        dead: Vec<S::Digest>,
        entropy: &mut E,
    ) -> Result<Self, KvError> {
        let signature = key.sign(entropy, SigContext::Reclaim, &Self::message(domain, &dead))?;
        Ok(Self {
            by,
            signature,
            dead,
        })
    }

    /// What the admin signs.
    pub fn message(domain: DomainId, dead: &[S::Digest]) -> Vec<u8> {
        let mut m = domain.to_bytes().to_vec();
        for h in dead {
            m.extend_from_slice(h.as_ref());
        }
        m
    }

    /// Checks the signature against `key`, the admin's key in `domain`.
    pub fn verify(&self, domain: DomainId, key: &sig::VerifyingKey<S>) -> Result<(), KvError> {
        let m = Self::message(domain, &self.dead);
        Ok(key.verify(SigContext::Reclaim, &m, &self.signature)?)
    }

    /// The bytes of a tombstone frame, which say who reclaimed what.
    pub fn encode(&self) -> Result<Vec<u8>, KvError> {
        let mut w = Writer::new();
        w.put(&self.by.to_bytes()).put(&self.signature.to_bytes());
        w.len32(self.dead.len())?;
        for h in &self.dead {
            w.put(h.as_ref());
        }
        Ok(w.finish())
    }

    /// Reads what [`Reclaim::encode`] wrote.
    pub fn decode(bytes: &[u8]) -> Result<Self, KvError> {
        let mut r = Reader::new(bytes);
        let by = AuthorId::from_bytes(r.array()?);
        let signature = sig::Signature::from_bytes(&r.array()?)?;
        let n = r.len32()?;
        let len = <S::Digest as DigestBytes>::LEN;
        let mut dead = Vec::new();
        for _ in 0..n {
            dead.push(S::Digest::from_slice(r.take(len)?).ok_or(KvError::Corrupt)?);
        }
        r.finish()?;
        Ok(Self {
            by,
            signature,
            dead,
        })
    }
}

/// A rebuild the node accepted, and the two members who made it.
pub struct Acceptance<S: CipherSuite> {
    /// The partition.
    pub partition: PartitionId,
    /// The accepted tree.
    pub root: Rc<AcceptedRoot<S>>,
    /// Who rebuilt it.
    pub by: [AuthorId; 2],
}

/// A re-keyed partition: its log and tree under new keys (doc 14 §7).
pub struct Rekeyed<S: CipherSuite> {
    /// The partition.
    pub partition: PartitionId,
    /// Its whole log, under the new keys.
    pub commits: Vec<Commit<S>>,
    /// Its tree, under the new keys.
    pub root: Rc<AcceptedRoot<S>>,
    /// Who rebuilt it.
    pub by: [AuthorId; 2],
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
    /// What the rebuild produced.
    pub manifest: RebuildManifest<S::Digest>,
    /// The rebuilder's signature over it.
    pub signature: Box<RebuildSignature<S>>,
    /// Its new pages: number, bytes and hash.
    pub pages: Vec<(PageNo, Vec<u8>, S::Digest)>,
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
pub const REASON_REKEY: u8 = 1;

/// A commit frame's payload: partition, log link, signed log manifest,
/// then the transaction's log pages, trimmed (ENGINE.md).
pub struct CommitFrame<S: CipherSuite> {
    /// The partition.
    pub partition: PartitionId,
    /// Its place in the log.
    pub link: LogLink<S::Digest>,
    /// The signed log manifest.
    pub signed: SignedLogManifest<S>,
    /// Each embedded page's offset and length in the payload, in page
    /// order. Empty: the pages are stored on their own.
    pub pages: Vec<(usize, usize)>,
}

impl<S: CipherSuite> CommitFrame<S> {
    /// The payload for a transaction and its pages.
    pub fn encode(
        partition: PartitionId,
        link: &LogLink<S::Digest>,
        signed: &[u8],
        pages: &[&[u8]],
    ) -> Result<Vec<u8>, KvError> {
        let mut w = Writer::new();
        w.put(&partition.to_bytes())
            .bytes32(&link.encode())?
            .bytes32(signed)?
            .len16(pages.len())?;
        for page in pages {
            w.bytes32(trimmed(page))?;
        }
        Ok(w.finish())
    }

    /// Each embedded page's hash, offset and length.
    pub fn embedded(&self) -> Vec<(S::Digest, usize, usize)> {
        let hashes = self.signed.manifest().pages.iter();
        hashes
            .zip(&self.pages)
            .map(|(h, (offset, len))| (*h, *offset, *len))
            .collect()
    }

    /// The embedded pages of a frame with this `payload`, whole.
    pub fn page_bytes(&self, payload: &[u8], size: PageSize) -> Result<Vec<Vec<u8>>, KvError> {
        let one = |(offset, n): &(usize, usize)| {
            let end = offset.checked_add(*n).ok_or(KvError::Corrupt)?;
            padded(payload.get(*offset..end).ok_or(KvError::Corrupt)?, size)
        };
        self.pages.iter().map(one).collect()
    }

    /// Reads a frame payload.
    pub fn decode(payload: &[u8]) -> Result<Self, KvError> {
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
/// its log pages, whose bodies end in zero padding (D-226). Reading pads
/// them back to the page size, and the page hash is checked as usual.
pub fn trimmed(page: &[u8]) -> &[u8] {
    let n = page
        .iter()
        .rposition(|b| *b != 0)
        .map_or(0, |i| i.saturating_add(1));
    page.get(..n).unwrap_or(page)
}

/// A page whose trailing zeros were trimmed, whole again.
pub fn padded(bytes: &[u8], size: PageSize) -> Result<Vec<u8>, KvError> {
    let len = size.to_usize().map_err(|_| KvError::Config)?;
    if bytes.len() > len {
        return Err(KvError::Corrupt);
    }
    let mut page = bytes.to_vec();
    page.resize(len, 0);
    Ok(page)
}
