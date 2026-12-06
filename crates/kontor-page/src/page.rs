//! Whole pages and the page typestate `RawPage → Page<Verified> →
//! Page<Opened>` (spec doc 14 §9, D-72).
//!
//! A page is verified by hash before anything else reads it: against the
//! submitter-signed manifest for a log page, against an accepted rebuild
//! manifest for a root, or against its parent's child reference. Only a
//! verified tree page can be decrypted, and only an opened page yields
//! entries.

use alloc::vec::Vec;
use core::marker::PhantomData;

use kontor_crypto::{CipherSuite, DigestBytes, Label, StructureKey, hash, siv};
use kontor_types::{PageIndex, PageSize};

use crate::FormatError;
use crate::entry::{Anchor, Ciphertext, Entry, Limits, Origin, Sealed};
use crate::header::{HEADER_LEN, Header, LogPageId, PageKind, TreePageId};
use crate::log::{SignedStatement, Transaction, unpack};
use crate::manifest::{AcceptedRoot, VerifiedLogManifest};
use crate::tree::{ChildRef, LeafEntry, LeafValue, Node};

/// `H("kontor/v1/page-hash" || page)`: covers header, ciphertext, and tag,
/// so storage nodes can check it without keys (doc 10 §3).
pub fn page_hash<S: CipherSuite>(page: &[u8]) -> S::Digest {
    hash::<S>(Label::PageHash, &[page])
}

/// Bytes from storage, not yet checked.
pub struct RawPage {
    bytes: Vec<u8>,
}

/// A page whose hash matched a trusted reference.
pub struct Verified<S: CipherSuite> {
    header: Header,
    bytes: Vec<u8>,
    anchor: Anchor<S::Digest>,
    level: Option<u8>,
}

/// A decrypted tree page.
pub struct Opened<S: CipherSuite> {
    header: Header,
    node: Node<S::Digest>,
    anchor: Anchor<S::Digest>,
    suite: PhantomData<fn() -> S>,
}

/// A page in one of the typestate stages.
pub struct Page<St> {
    st: St,
}

impl RawPage {
    /// Wraps bytes read from storage; the length must be the page size.
    pub fn new(bytes: Vec<u8>, page_size: PageSize) -> Result<Self, FormatError> {
        if Ok(bytes.len()) == page_size.to_usize() {
            Ok(Self { bytes })
        } else {
            Err(FormatError::Truncated)
        }
    }

    fn check<S: CipherSuite>(self, expected: &S::Digest) -> Result<(Header, Vec<u8>), FormatError> {
        if page_hash::<S>(&self.bytes) != *expected {
            return Err(FormatError::HashMismatch);
        }
        let header =
            Header::decode::<S>(self.bytes.get(..HEADER_LEN).ok_or(FormatError::Truncated)?)?;
        Ok((header, self.bytes))
    }

    /// Verifies log page `index` of the transaction `manifest` describes.
    pub fn verify_log<S: CipherSuite>(
        self,
        manifest: &VerifiedLogManifest<S>,
        index: PageIndex,
    ) -> Result<Page<Verified<S>>, FormatError> {
        let m = manifest.manifest();
        let i = usize::try_from(index.to_u32()).map_err(|_| FormatError::WrongPage)?;
        let expected = m.pages.get(i).ok_or(FormatError::WrongPage)?;
        let (header, bytes) = self.check::<S>(expected)?;
        let want = PageKind::Log(LogPageId {
            author: m.author,
            seq: m.seq,
            page_index: index,
        });
        if header.kind != want || header.location != m.location || header.epoch != m.epoch {
            return Err(FormatError::WrongPage);
        }
        Ok(Page {
            st: Verified {
                header,
                bytes,
                anchor: Anchor::Log {
                    manifest: *manifest.hash(),
                },
                level: None,
            },
        })
    }

    /// Verifies the root page of an accepted tree.
    pub fn verify_root<S: CipherSuite>(
        self,
        accepted: &AcceptedRoot<S>,
    ) -> Result<Page<Verified<S>>, FormatError> {
        let m = accepted.manifest();
        let root = m.root.ok_or(FormatError::WrongPage)?;
        let (header, bytes) = self.check::<S>(&root.hash)?;
        if !matches!(header.kind, PageKind::Tree(id, _) if id == TreePageId { page_no: root.page_no, version: root.version })
            || header.location != m.location
        {
            return Err(FormatError::WrongPage);
        }
        Ok(Page {
            st: Verified {
                header,
                bytes,
                anchor: Anchor::Tree { root: root.hash },
                level: None,
            },
        })
    }

    /// Verifies a child of an opened internal page.
    pub fn verify_child<S: CipherSuite>(
        self,
        parent: &Page<Opened<S>>,
        child: &ChildRef<S::Digest>,
    ) -> Result<Page<Verified<S>>, FormatError> {
        let Node::Internal { level, children } = &parent.st.node else {
            return Err(FormatError::WrongPage);
        };
        if !children.iter().any(|(_, c)| c == child) {
            return Err(FormatError::WrongPage);
        }
        let (header, bytes) = self.check::<S>(&child.hash)?;
        if !matches!(header.kind, PageKind::Tree(id, _) if id == TreePageId { page_no: child.page_no, version: child.version })
            || header.location != parent.st.header.location
        {
            return Err(FormatError::WrongPage);
        }
        Ok(Page {
            st: Verified {
                header,
                bytes,
                anchor: parent.st.anchor,
                level: level.checked_sub(1),
            },
        })
    }
}

impl<S: CipherSuite> Page<Verified<S>> {
    /// The verified header.
    pub const fn header(&self) -> &Header {
        &self.st.header
    }

    /// The page bytes, for storing or forwarding.
    pub fn bytes(&self) -> &[u8] {
        &self.st.bytes
    }

    /// Decrypts a tree page with the structure key for its epoch.
    pub fn open(self, key: &StructureKey<S>) -> Result<Page<Opened<S>>, FormatError> {
        let st = self.st;
        let PageKind::Tree(_, siv_bytes) = st.header.kind else {
            return Err(FormatError::BadKind);
        };
        let ad = st.header.associated_data();
        let ct = st.bytes.get(HEADER_LEN..).ok_or(FormatError::Truncated)?;
        let sealed = siv::SivCiphertext::<S>::from_parts(siv_bytes, ct.to_vec());
        let body = siv::open(key, &ad, &sealed)?;
        let node = Node::decode(&body)?;
        let level = match &node {
            Node::Leaf(_) => 0,
            Node::Internal { level, .. } => *level,
        };
        if st.level.is_some_and(|want| want != level) {
            return Err(FormatError::NonCanonical);
        }
        Ok(Page {
            st: Opened {
                header: st.header,
                node,
                anchor: st.anchor,
                suite: PhantomData,
            },
        })
    }
}

impl<S: CipherSuite> Page<Opened<S>> {
    /// The verified header.
    pub const fn header(&self) -> &Header {
        &self.st.header
    }

    /// The decrypted node.
    pub const fn node(&self) -> &Node<S::Digest> {
        &self.st.node
    }

    /// The node's level: 0 for a leaf.
    fn level(&self) -> u8 {
        match &self.st.node {
            Node::Leaf(_) => 0,
            Node::Internal { level, .. } => *level,
        }
    }

    /// Whether this page, verified and opened earlier, is what
    /// [`RawPage::verify_root`] and [`Page::open`] would produce now for
    /// `accepted`. Repeats their checks except hashing and decryption.
    ///
    /// For a cache of opened pages: sound only if the caller found this
    /// page under the key `(root hash, root hash)`, that is, it was opened
    /// from bytes hashing to the root's hash. The anchor check ties it to
    /// that root.
    pub fn is_root_of(&self, accepted: &AcceptedRoot<S>) -> bool {
        let m = accepted.manifest();
        let Some(root) = m.root else {
            return false;
        };
        self.st.anchor == (Anchor::Tree { root: root.hash })
            && matches!(self.st.header.kind, PageKind::Tree(id, _) if id == TreePageId { page_no: root.page_no, version: root.version })
            && self.st.header.location == m.location
    }

    /// Whether this page, verified and opened earlier, is what
    /// [`RawPage::verify_child`] and [`Page::open`] would produce now for
    /// `child` of `parent`. Repeats their checks except hashing and
    /// decryption.
    ///
    /// For a cache of opened pages: sound only if the caller found this
    /// page under the key `(root hash, child.hash)`, that is, it was opened
    /// from bytes hashing to `child.hash` under the same root as `parent`.
    pub fn is_child_of(&self, parent: &Page<Opened<S>>, child: &ChildRef<S::Digest>) -> bool {
        let Node::Internal { level, children } = &parent.st.node else {
            return false;
        };
        children.iter().any(|(_, c)| c == child)
            && self.st.anchor == parent.st.anchor
            && matches!(self.st.header.kind, PageKind::Tree(id, _) if id == TreePageId { page_no: child.page_no, version: child.version })
            && self.st.header.location == parent.st.header.location
            && level.checked_sub(1) == Some(self.level())
    }

    /// The leaf's entries, sealed, in key order.
    pub fn entries(&self) -> Vec<Entry<Sealed<S>>> {
        let Node::Leaf(entries) = &self.st.node else {
            return Vec::new();
        };
        entries.iter().map(|e| self.sealed(e)).collect()
    }

    /// The leaf's entry for `key`, sealed, if there is one.
    pub fn entry(&self, key: &[u8]) -> Option<Entry<Sealed<S>>> {
        let Node::Leaf(entries) = &self.st.node else {
            return None;
        };
        let i = entries
            .binary_search_by(|e| e.key.as_slice().cmp(key))
            .ok()?;
        entries.get(i).map(|e| self.sealed(e))
    }

    fn sealed(&self, e: &LeafEntry) -> Entry<Sealed<S>> {
        let (origin, ct) = match &e.value {
            LeafValue::Record {
                addr,
                position,
                sealed,
            } => (
                Origin::LeafRecord {
                    key: e.key.clone(),
                    addr: *addr,
                    position: *position,
                },
                sealed.clone(),
            ),
            LeafValue::Merged {
                epoch,
                position,
                row_id,
                subject,
                sealed,
            } => (
                Origin::LeafMerged {
                    key: e.key.clone(),
                    epoch: *epoch,
                    position: *position,
                    row_id: *row_id,
                    subject: *subject,
                },
                sealed.clone(),
            ),
        };
        Entry::new(Sealed {
            partition: self.st.header.location.partition,
            origin,
            anchor: self.st.anchor,
            ct,
        })
    }
}

/// A transaction read from verified log pages.
pub struct LogTransaction<S: CipherSuite> {
    /// The envelope, not yet verified.
    pub envelope: SignedStatement<S>,
    /// The entries, sealed, in record order.
    pub entries: Vec<Entry<Sealed<S>>>,
}

/// Reads a whole transaction from its verified log pages, in page order.
/// Checks that there is one page per manifest entry, that the layout is
/// canonical, and that the envelope is the one the manifest covers.
pub fn read_transaction<S: CipherSuite>(
    manifest: &VerifiedLogManifest<S>,
    pages: &[Page<Verified<S>>],
    limits: &Limits,
) -> Result<LogTransaction<S>, FormatError> {
    if pages.len() != manifest.manifest().pages.len() {
        return Err(FormatError::WrongPage);
    }
    let mut bodies = Vec::with_capacity(pages.len());
    for (i, p) in pages.iter().enumerate() {
        let PageKind::Log(id) = p.st.header.kind else {
            return Err(FormatError::BadKind);
        };
        if usize::try_from(id.page_index.to_u32()) != Ok(i)
            || p.st.anchor
                != (Anchor::Log {
                    manifest: *manifest.hash(),
                })
        {
            return Err(FormatError::WrongPage);
        }
        bodies.push(p.st.bytes.get(HEADER_LEN..).ok_or(FormatError::Truncated)?);
    }
    let Transaction { envelope, entries } = unpack(&bodies, limits)?;
    let envelope = SignedStatement::<S>::decode(&envelope)?;
    if !manifest.covers(&envelope)? {
        return Err(FormatError::Provenance);
    }
    let m = manifest.manifest();
    let s = envelope.statement();
    if s.author != m.author || s.seq != m.seq || s.partition != m.location.partition {
        return Err(FormatError::Provenance);
    }
    if usize::from(s.record_count) != entries.len() {
        return Err(FormatError::Provenance);
    }
    let entries = entries
        .into_iter()
        .map(|(page_index, record_index, ct)| {
            Entry::new(Sealed {
                partition: m.location.partition,
                origin: Origin::Log(crate::tree::RecordAddr {
                    epoch: m.epoch,
                    window: m.window,
                    author: m.author,
                    seq: m.seq,
                    page_index,
                    record_index,
                }),
                anchor: Anchor::Log {
                    manifest: *manifest.hash(),
                },
                ct,
            })
        })
        .collect();
    Ok(LogTransaction { envelope, entries })
}

/// Encrypts a tree node into a whole page under `S_e` for the header's
/// epoch, returning the page bytes and their hash. The header's `siv` is
/// filled in.
pub fn seal_tree_page<S: CipherSuite>(
    key: &StructureKey<S>,
    header: &Header,
    node: &Node<S::Digest>,
    limits: &Limits,
) -> Result<(Vec<u8>, S::Digest), FormatError> {
    let PageKind::Tree(id, _) = header.kind else {
        return Err(FormatError::BadKind);
    };
    let body = node.encode(limits.tree_body)?;
    let ad = header.associated_data();
    let sealed = siv::seal(key, &ad, &body)?;
    let full = Header {
        kind: PageKind::Tree(id, *sealed.siv()),
        ..*header
    };
    let mut page = Vec::with_capacity(HEADER_LEN.saturating_add(sealed.ciphertext().len()));
    page.extend_from_slice(&full.encode());
    page.extend_from_slice(sealed.ciphertext());
    let h = page_hash::<S>(&page);
    Ok((page, h))
}

/// A page's bytes and its hash.
pub type HashedPage<D> = (Vec<u8>, D);

/// Builds the log pages of a transaction: each header plus body, and their
/// hashes for the manifest.
pub fn build_log_pages<S: CipherSuite>(
    header: &Header,
    bodies: Vec<Vec<u8>>,
) -> Result<Vec<HashedPage<S::Digest>>, FormatError> {
    let PageKind::Log(id) = header.kind else {
        return Err(FormatError::BadKind);
    };
    bodies
        .into_iter()
        .enumerate()
        .map(|(i, body)| {
            let page_index =
                PageIndex::from_u32(u32::try_from(i).map_err(|_| FormatError::TooLarge)?);
            let h = Header {
                kind: PageKind::Log(LogPageId { page_index, ..id }),
                ..*header
            };
            let mut page = Vec::with_capacity(HEADER_LEN.saturating_add(body.len()));
            page.extend_from_slice(&h.encode());
            page.extend_from_slice(&body);
            let d = page_hash::<S>(&page);
            Ok((page, d))
        })
        .collect()
}

/// The digest length of suite `S`, for size calculations.
pub const fn digest_len<S: CipherSuite>() -> usize {
    <S::Digest as DigestBytes>::LEN
}

/// The ciphertext of an entry, for a rebuild copying it into a leaf.
pub fn copy_ciphertext<S: CipherSuite>(entry: &Entry<Sealed<S>>) -> Ciphertext {
    entry.ciphertext().clone()
}
