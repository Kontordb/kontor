//! Manifests and chains: the submitter-signed log manifest, the partition
//! log hash chain, rebuild manifests and their cross-check, and
//! re-certification records (spec doc 14 §5, §9; D-116, D-120, D-143,
//! D-149, D-156, D-173, D-195).

use alloc::vec::Vec;

use kontor_caps::Entropy;
use kontor_crypto::{CipherSuite, DigestBytes, Label, SigContext, hash, sig};
use kontor_types::{AuthorId, ControlPos, Epoch, LogTime, PageNo, Seq, Version};

use crate::FormatError;
use crate::codec::{Reader, Writer};
use crate::header::Location;
use crate::log::{BlindId, SignedStatement};
use crate::tree::ChildRef;

fn write_location(w: &mut Writer, l: &Location) {
    w.put(&l.domain.to_bytes())
        .put(&l.keyspace.to_bytes())
        .put(&l.partition.to_bytes());
}

fn read_location(r: &mut Reader<'_>) -> Result<Location, FormatError> {
    Ok(Location {
        domain: kontor_types::DomainId::from_bytes(r.array()?),
        keyspace: kontor_types::KeyspaceId::from_bytes(r.array()?),
        partition: kontor_types::PartitionId::from_bytes(r.array()?),
    })
}

fn bounded<T>(r: &Reader<'_>, n: usize, min_each: usize) -> Result<Vec<T>, FormatError> {
    if r.remaining()
        .checked_div(min_each)
        .is_none_or(|most| n > most)
    {
        return Err(FormatError::Truncated);
    }
    Ok(Vec::with_capacity(n))
}

/// A log manifest: every page of one transaction and its hash (D-178).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LogManifest<D> {
    /// Where the transaction belongs.
    pub location: Location,
    /// The author.
    pub author: AuthorId,
    /// The author's sequence number.
    pub seq: Seq,
    /// The submission epoch.
    pub epoch: Epoch,
    /// The delegation window it was submitted in: the hour of the log time
    /// the node orders it at (doc 14 §12). Its entries are sealed under
    /// that window's key.
    pub window: u64,
    /// Page hashes in page-index order.
    pub pages: Vec<D>,
}

impl<D: DigestBytes> LogManifest<D> {
    fn write(&self, w: &mut Writer) -> Result<(), FormatError> {
        write_location(w, &self.location);
        w.put(&self.author.to_bytes())
            .put(&self.seq.to_be_bytes())
            .put(&self.epoch.to_be_bytes())
            .put(&self.window.to_be_bytes());
        w.len32(self.pages.len())?;
        for p in &self.pages {
            w.put(p.as_ref());
        }
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, FormatError> {
        let location = read_location(r)?;
        let author = AuthorId::from_bytes(r.array()?);
        let seq = Seq::from_be_bytes(r.array()?);
        let epoch = Epoch::from_be_bytes(r.array()?);
        let window = u64::from_be_bytes(r.array()?);
        let n = r.len32()?;
        let mut pages = bounded(r, n, D::LEN)?;
        for _ in 0..n {
            pages.push(r.digest()?);
        }
        if pages.is_empty() {
            return Err(FormatError::NonCanonical);
        }
        Ok(Self {
            location,
            author,
            seq,
            epoch,
            window,
            pages,
        })
    }
}

/// A log manifest with its submitter statement (doc 14 §5):
/// `sign(submitter, "submit", H(content statement) || H(manifest))`.
pub struct SignedLogManifest<S: CipherSuite> {
    manifest: LogManifest<S::Digest>,
    submitter: AuthorId,
    statement: S::Digest,
    signature: sig::Signature<S>,
    /// For a self-submitted statement whose pages were re-encrypted and
    /// resubmitted by someone else: the author's original submitter
    /// statement (D-226).
    author_proof: Option<AuthorProof<S>>,
}

/// The author's submitter statement for a self-submitted transaction,
/// kept when its pages are re-encrypted (re-keying, doc 14 §7) and the new
/// manifest is signed by someone else (D-226). It still proves authorship:
/// the author signed `H(statement) || m` with `m` the original manifest's
/// hash, and the statement is unchanged.
pub struct AuthorProof<S: CipherSuite> {
    manifest: S::Digest,
    signature: sig::Signature<S>,
}

impl<S: CipherSuite> AuthorProof<S> {
    /// Checks that `author` signed the self-submitted statement with hash
    /// `statement`.
    pub(crate) fn check(
        &self,
        author: &sig::VerifyingKey<S>,
        statement: &S::Digest,
    ) -> Result<(), FormatError> {
        let mut w = Writer::new();
        w.put(statement.as_ref()).put(self.manifest.as_ref());
        author.verify(SigContext::Submit, &w.finish(), &self.signature)?;
        Ok(())
    }
}

impl<S: CipherSuite> Clone for AuthorProof<S> {
    fn clone(&self) -> Self {
        Self {
            manifest: self.manifest,
            signature: self.signature.clone(),
        }
    }
}

/// A log manifest whose submitter statement verified.
pub struct VerifiedLogManifest<S: CipherSuite> {
    signed: SignedLogManifest<S>,
    hash: S::Digest,
}

impl<S: CipherSuite> SignedLogManifest<S> {
    fn body(manifest: &LogManifest<S::Digest>) -> Result<Vec<u8>, FormatError> {
        let mut w = Writer::new();
        manifest.write(&mut w)?;
        Ok(w.finish())
    }

    fn body_hash(manifest: &LogManifest<S::Digest>) -> Result<S::Digest, FormatError> {
        Ok(hash::<S>(
            Label::Manifest,
            &[b"log", &Self::body(manifest)?],
        ))
    }

    fn message(
        manifest: &LogManifest<S::Digest>,
        statement: &S::Digest,
    ) -> Result<Vec<u8>, FormatError> {
        let m = Self::body_hash(manifest)?;
        let mut w = Writer::new();
        w.put(statement.as_ref()).put(m.as_ref());
        Ok(w.finish())
    }

    /// Signs a manifest for the transaction with this envelope. A
    /// self-submitted envelope needs its author as submitter, or the
    /// author's original submitter statement in `author_proof`.
    pub fn sign<E: Entropy>(
        manifest: LogManifest<S::Digest>,
        envelope: &SignedStatement<S>,
        submitter: AuthorId,
        key: &sig::SigningKey<S>,
        author_proof: Option<AuthorProof<S>>,
        entropy: &mut E,
    ) -> Result<Self, FormatError> {
        let own = submitter == envelope.statement().author;
        match (envelope.is_self_submitted(), &author_proof) {
            (true, None) if !own => return Err(FormatError::Provenance),
            (false, Some(_)) => return Err(FormatError::NonCanonical),
            _ => {}
        }
        let statement = envelope.hash()?;
        let signature = key.sign(
            entropy,
            SigContext::Submit,
            &Self::message(&manifest, &statement)?,
        )?;
        Ok(Self {
            manifest,
            submitter,
            statement,
            signature,
            author_proof,
        })
    }

    /// What a re-encryption must keep for the self-submitted envelope this
    /// manifest covers (D-226): the author proof it already carries, or, if
    /// the author submitted it, the author's own submitter statement.
    pub fn carry(&self) -> Result<Option<AuthorProof<S>>, FormatError> {
        if let Some(p) = &self.author_proof {
            return Ok(Some(p.clone()));
        }
        if self.submitter == self.manifest.author {
            return Ok(Some(AuthorProof {
                manifest: Self::body_hash(&self.manifest)?,
                signature: self.signature.clone(),
            }));
        }
        Ok(None)
    }

    /// The author proof, if this manifest carries one.
    pub const fn author_proof(&self) -> Option<&AuthorProof<S>> {
        self.author_proof.as_ref()
    }

    /// The unverified manifest.
    pub const fn manifest(&self) -> &LogManifest<S::Digest> {
        &self.manifest
    }

    /// The submitter.
    pub const fn submitter(&self) -> AuthorId {
        self.submitter
    }

    /// The statement hash it covers.
    pub const fn statement_hash(&self) -> &S::Digest {
        &self.statement
    }

    /// Checks the submitter statement.
    pub fn verify(
        self,
        submitter: &sig::VerifyingKey<S>,
    ) -> Result<VerifiedLogManifest<S>, FormatError> {
        submitter.verify(
            SigContext::Submit,
            &Self::message(&self.manifest, &self.statement)?,
            &self.signature,
        )?;
        let hash = hash::<S>(Label::Manifest, &[b"signed-log", &self.encode()?]);
        Ok(VerifiedLogManifest { signed: self, hash })
    }

    /// The node-visible encoding.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        let mut w = Writer::new();
        self.manifest.write(&mut w)?;
        w.put(&self.submitter.to_bytes())
            .put(self.statement.as_ref())
            .put(&self.signature.to_bytes());
        match &self.author_proof {
            None => {
                w.u8(0);
            }
            Some(p) => {
                w.u8(1)
                    .put(p.manifest.as_ref())
                    .put(&p.signature.to_bytes());
            }
        }
        Ok(w.finish())
    }

    /// Decodes a signed manifest.
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        let mut r = Reader::new(bytes);
        let manifest = LogManifest::read(&mut r)?;
        let submitter = AuthorId::from_bytes(r.array()?);
        let statement = r.digest()?;
        let signature = sig::Signature::from_bytes(&r.array()?)?;
        let author_proof = match r.u8()? {
            0 => None,
            1 => Some(AuthorProof {
                manifest: r.digest()?,
                signature: sig::Signature::from_bytes(&r.array()?)?,
            }),
            _ => return Err(FormatError::NonCanonical),
        };
        r.finish()?;
        Ok(Self {
            manifest,
            submitter,
            statement,
            signature,
            author_proof,
        })
    }
}

impl<S: CipherSuite> VerifiedLogManifest<S> {
    /// The manifest.
    pub const fn manifest(&self) -> &LogManifest<S::Digest> {
        &self.signed.manifest
    }

    /// The signed form.
    pub const fn signed(&self) -> &SignedLogManifest<S> {
        &self.signed
    }

    /// `H("kontor/v1/manifest" || "signed-log" || encoding)`: what the log
    /// chain commits to.
    pub const fn hash(&self) -> &S::Digest {
        &self.hash
    }

    /// Whether `envelope` is the one the submitter statement covers.
    pub fn covers(&self, envelope: &SignedStatement<S>) -> Result<bool, FormatError> {
        Ok(envelope.hash()? == self.signed.statement)
    }
}

/// One link of a partition's committed log (D-149, D-173): the position,
/// log time, and control-log position at which a transaction was ordered,
/// its manifest hash, and the previous link's hash.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LogLink<D> {
    /// The commit position.
    pub position: Version,
    /// Log time at ordering.
    pub log_time: LogTime,
    /// Control-log position at ordering.
    pub control: ControlPos,
    /// The signed log manifest's hash.
    pub manifest: D,
    /// The previous link's chain hash (zero for the first).
    pub prev: D,
}

impl<D: DigestBytes> LogLink<D> {
    /// Encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.put(&self.position.to_be_bytes())
            .put(&self.log_time.to_be_bytes())
            .put(&self.control.to_be_bytes())
            .put(self.manifest.as_ref())
            .put(self.prev.as_ref());
        w.finish()
    }

    /// Decoding.
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        let mut r = Reader::new(bytes);
        let l = Self {
            position: Version::from_be_bytes(r.array()?),
            log_time: LogTime::from_be_bytes(r.array()?),
            control: ControlPos::from_be_bytes(r.array()?),
            manifest: r.digest()?,
            prev: r.digest()?,
        };
        r.finish()?;
        Ok(l)
    }

    /// The chain hash: `H("kontor/v1/log-chain" || link)`.
    pub fn chain<S: CipherSuite<Digest = D>>(&self) -> D {
        hash::<S>(Label::LogChain, &[&self.encode()])
    }
}

/// A rebuild's verdict on one transaction's write set (D-185, D-195).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    /// Write set matched; records applied.
    Applied,
    /// Write set did not match the records: applied as a no-op and
    /// attributed to the author.
    Mismatch,
}

/// A rebuild manifest (D-148, D-156, D-168, D-195).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RebuildManifest<D> {
    /// Where the tree belongs.
    pub location: Location,
    /// The previous accepted rebuild manifest's hash (zero for the first).
    pub prev: D,
    /// The log position the previous tree ended at.
    pub start: Version,
    /// The log position this rebuild ends at: every new page's version.
    pub end: Version,
    /// The epoch of the end position: every new page's key epoch.
    pub epoch: Epoch,
    /// The log chain hash at `end`.
    pub chain: D,
    /// The new root, or `None` for an empty tree.
    pub root: Option<ChildRef<D>>,
    /// The next free page number.
    pub next_page: PageNo,
    /// Every page written, with its hash.
    pub pages: Vec<(PageNo, D)>,
    /// Leaf lineage: each changed old leaf ID and the new leaf IDs covering
    /// its key range (D-156).
    pub lineage: Vec<(BlindId, Vec<BlindId>)>,
    /// The verdict on every transaction in `(start, end]`.
    pub verdicts: Vec<(Version, Verdict)>,
}

impl<D: DigestBytes> RebuildManifest<D> {
    /// Canonical encoding.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        let mut w = Writer::new();
        write_location(&mut w, &self.location);
        w.put(self.prev.as_ref())
            .put(&self.start.to_be_bytes())
            .put(&self.end.to_be_bytes())
            .put(&self.epoch.to_be_bytes())
            .put(self.chain.as_ref());
        match &self.root {
            None => {
                w.u8(0);
            }
            Some(c) => {
                w.u8(1);
                c.write(&mut w);
            }
        }
        w.put(&self.next_page.to_be_bytes());
        w.len32(self.pages.len())?;
        for (p, h) in &self.pages {
            w.put(&p.to_be_bytes()).put(h.as_ref());
        }
        w.len32(self.lineage.len())?;
        for (old, new) in &self.lineage {
            w.put(old).len16(new.len())?;
            for n in new {
                w.put(n);
            }
        }
        w.len32(self.verdicts.len())?;
        for (v, d) in &self.verdicts {
            w.put(&v.to_be_bytes()).u8(match d {
                Verdict::Applied => 1,
                Verdict::Mismatch => 2,
            });
        }
        Ok(w.finish())
    }

    /// Decodes a canonical encoding.
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        let mut r = Reader::new(bytes);
        let location = read_location(&mut r)?;
        let prev = r.digest()?;
        let start = Version::from_be_bytes(r.array()?);
        let end = Version::from_be_bytes(r.array()?);
        let epoch = Epoch::from_be_bytes(r.array()?);
        let chain = r.digest()?;
        let root = match r.u8()? {
            0 => None,
            1 => Some(ChildRef::read(&mut r)?),
            _ => return Err(FormatError::NonCanonical),
        };
        let next_page = PageNo::from_be_bytes(r.array()?);
        let n = r.len32()?;
        let mut pages = bounded(&r, n, 8)?;
        for _ in 0..n {
            pages.push((PageNo::from_be_bytes(r.array()?), r.digest()?));
        }
        let n = r.len32()?;
        let mut lineage = bounded(&r, n, 34)?;
        for _ in 0..n {
            let old = r.array()?;
            let k = r.u16()?;
            let mut new = bounded(&r, usize::from(k), 32)?;
            for _ in 0..k {
                new.push(r.array()?);
            }
            lineage.push((old, new));
        }
        let n = r.len32()?;
        let mut verdicts = bounded(&r, n, 9)?;
        for _ in 0..n {
            let v = Version::from_be_bytes(r.array()?);
            let d = match r.u8()? {
                1 => Verdict::Applied,
                2 => Verdict::Mismatch,
                _ => return Err(FormatError::BadKind),
            };
            verdicts.push((v, d));
        }
        r.finish()?;
        if end < start {
            return Err(FormatError::NonCanonical);
        }
        Ok(Self {
            location,
            prev,
            start,
            end,
            epoch,
            chain,
            root,
            next_page,
            pages,
            lineage,
            verdicts,
        })
    }

    /// `H("kontor/v1/manifest" || "rebuild" || encoding)`.
    pub fn hash<S: CipherSuite<Digest = D>>(&self) -> Result<D, FormatError> {
        Ok(hash::<S>(Label::Manifest, &[b"rebuild", &self.encode()?]))
    }
}

/// One rebuilder's signature on a rebuild manifest.
pub struct RebuildSignature<S: CipherSuite> {
    /// The rebuilder, a member holding a rebuild capability (D-145).
    pub rebuilder: AuthorId,
    /// The signature over the manifest hash.
    pub signature: sig::Signature<S>,
}

impl<S: CipherSuite> RebuildSignature<S> {
    /// Encoding: rebuilder ID then signature.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.put(&self.rebuilder.to_bytes())
            .put(&self.signature.to_bytes());
        w.finish()
    }

    /// Decodes [`Self::encode`].
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        let mut r = Reader::new(bytes);
        let rebuilder = AuthorId::from_bytes(r.array()?);
        let signature = sig::Signature::from_bytes(&r.array()?)?;
        r.finish()?;
        Ok(Self {
            rebuilder,
            signature,
        })
    }

    /// Signs a manifest.
    pub fn sign<E: Entropy>(
        manifest: &RebuildManifest<S::Digest>,
        rebuilder: AuthorId,
        key: &sig::SigningKey<S>,
        entropy: &mut E,
    ) -> Result<Self, FormatError> {
        let h = manifest.hash::<S>()?;
        Ok(Self {
            rebuilder,
            signature: key.sign(entropy, SigContext::Rebuild, h.as_ref())?,
        })
    }
}

/// A rebuild manifest accepted by the cross-check: two distinct rebuilders
/// signed the same manifest (D-116). Only this type can anchor a tree.
pub struct AcceptedRoot<S: CipherSuite> {
    manifest: RebuildManifest<S::Digest>,
    hash: S::Digest,
}

impl<S: CipherSuite> AcceptedRoot<S> {
    /// Accepts `manifest` if both signatures verify under the given
    /// rebuilders' keys and the rebuilders differ.
    pub fn accept(
        manifest: RebuildManifest<S::Digest>,
        signatures: [(&RebuildSignature<S>, &sig::VerifyingKey<S>); 2],
    ) -> Result<Self, FormatError> {
        let [(a, ka), (b, kb)] = signatures;
        if a.rebuilder == b.rebuilder {
            return Err(FormatError::Provenance);
        }
        let h = manifest.hash::<S>()?;
        ka.verify(SigContext::Rebuild, h.as_ref(), &a.signature)?;
        kb.verify(SigContext::Rebuild, h.as_ref(), &b.signature)?;
        Ok(Self { manifest, hash: h })
    }

    /// The manifest.
    pub const fn manifest(&self) -> &RebuildManifest<S::Digest> {
        &self.manifest
    }

    /// The manifest hash.
    pub const fn hash(&self) -> &S::Digest {
        &self.hash
    }

    /// The root page hash, or zero for an empty tree.
    pub fn root_hash(&self) -> S::Digest {
        self.manifest.root.map_or(S::Digest::ZERO, |c| c.hash)
    }

    /// The partition.
    pub const fn partition(&self) -> kontor_types::PartitionId {
        self.manifest.location.partition
    }
}

/// A re-certification record (D-120, D-143): history was rewritten, and
/// this maps the old accepted rebuild manifest to the new one.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Recert<D> {
    /// Where the rewrite happened.
    pub location: Location,
    /// Why: 1 re-key (doc 14 §7), 2 reseal, 3 suite migration.
    pub reason: u8,
    /// Old to new accepted rebuild manifest hashes.
    pub roots: Vec<(D, D)>,
    /// Old to new log manifest hashes, per position.
    pub log: Vec<(Version, D, D)>,
}

impl<D: DigestBytes> Recert<D> {
    /// Canonical encoding, what admins sign.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        let mut w = Writer::new();
        write_location(&mut w, &self.location);
        w.u8(self.reason).len32(self.roots.len())?;
        for (a, b) in &self.roots {
            w.put(a.as_ref()).put(b.as_ref());
        }
        w.len32(self.log.len())?;
        for (v, a, b) in &self.log {
            w.put(&v.to_be_bytes()).put(a.as_ref()).put(b.as_ref());
        }
        Ok(w.finish())
    }

    /// Decodes [`Self::encode`].
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        let mut r = Reader::new(bytes);
        let location = read_location(&mut r)?;
        let reason = r.u8()?;
        let n = r.len32()?;
        let mut roots = bounded(&r, n, 2)?;
        for _ in 0..n {
            roots.push((r.digest()?, r.digest()?));
        }
        let n = r.len32()?;
        let mut log = bounded(&r, n, 10)?;
        for _ in 0..n {
            log.push((Version::from_be_bytes(r.array()?), r.digest()?, r.digest()?));
        }
        r.finish()?;
        Ok(Self {
            location,
            reason,
            roots,
            log,
        })
    }
}

/// A re-certification record signed by a threshold of admins.
pub struct SignedRecert<S: CipherSuite> {
    /// The record.
    pub recert: Recert<S::Digest>,
    /// Admin signatures.
    pub signatures: Vec<(AuthorId, sig::Signature<S>)>,
}

impl<S: CipherSuite> SignedRecert<S> {
    /// Encoding: the record, then each admin and signature.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        let mut w = Writer::new();
        w.bytes32(&self.recert.encode()?)?
            .len16(self.signatures.len())?;
        for (a, s) in &self.signatures {
            w.put(&a.to_bytes()).put(&s.to_bytes());
        }
        Ok(w.finish())
    }

    /// Decodes [`Self::encode`].
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        let mut r = Reader::new(bytes);
        let recert = Recert::decode(r.bytes32()?)?;
        let n = r.u16()?;
        let mut signatures = bounded(&r, usize::from(n), 16)?;
        for _ in 0..n {
            let a = AuthorId::from_bytes(r.array()?);
            signatures.push((a, sig::Signature::from_bytes(&r.array()?)?));
        }
        r.finish()?;
        Ok(Self { recert, signatures })
    }

    /// Adds an admin's signature.
    pub fn sign<E: Entropy>(
        &mut self,
        admin: AuthorId,
        key: &sig::SigningKey<S>,
        entropy: &mut E,
    ) -> Result<(), FormatError> {
        let m = self.recert.encode()?;
        self.signatures
            .push((admin, key.sign(entropy, SigContext::Recert, &m)?));
        Ok(())
    }

    /// Checks that at least `threshold` distinct admins from `admins`
    /// signed (D-143, default 2-of-3).
    pub fn verify(
        &self,
        admins: &[(AuthorId, &sig::VerifyingKey<S>)],
        threshold: usize,
    ) -> Result<(), FormatError> {
        let m = self.recert.encode()?;
        let mut seen: Vec<AuthorId> = Vec::new();
        for (who, s) in &self.signatures {
            if seen.contains(who) {
                continue;
            }
            if let Some((_, k)) = admins.iter().find(|(a, _)| a == who)
                && k.verify(SigContext::Recert, &m, s).is_ok()
            {
                seen.push(*who);
            }
        }
        if seen.len() >= threshold && threshold > 0 {
            Ok(())
        } else {
            Err(FormatError::Provenance)
        }
    }
}
