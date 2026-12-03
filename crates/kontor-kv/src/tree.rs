//! The Merkle-ized B-tree: verified reads from an accepted root, and the
//! deterministic fold of changes into new page versions by path copying
//! (spec doc 10 §3–§4, doc 14 §4; D-103, D-105, D-115, D-156, D-179).
//!
//! Every page is reached from an [`AcceptedRoot`] through
//! [`Page<Verified>`](kontor_page::page::Page) and opened under the
//! structure key of its own epoch. A fold rewrites only the leaves that
//! change and their paths to the root, at the rebuild's end version and
//! epoch; untouched subtrees keep their references. Leaves split when they
//! overflow and are kept, possibly empty, rather than merged, so a leaf's
//! key range only ever shrinks and leaf lineage is a list of splits.

use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::vec::Vec;

use kontor_caps::BlockStore;
use kontor_crypto::{Blind, BlindingKey, CipherSuite, StructureKey};
use kontor_page::entry::{Entry, Limits, Sealed};
use kontor_page::header::{Header, Location, PageKind, TreePageId};
use kontor_page::log::BlindId;
use kontor_page::manifest::AcceptedRoot;
use kontor_page::page::{Opened, Page, RawPage, seal_tree_page};
use kontor_page::tree::{ChildRef, LeafEntry, LeafValue, NODE_HEADER_LEN, Node, child_len};
use kontor_types::{Epoch, PageNo, Version};

use crate::KvError;
use crate::keys::Keys;
use crate::store::Store;

/// A tree being read: the pages opened so far, from one accepted root.
pub struct Tree<S: CipherSuite> {
    root: Option<(PageNo, ChildRef<S::Digest>)>,
    pages: BTreeMap<PageNo, Rc<Page<Opened<S>>>>,
}

/// Tree pages already verified and opened, so a read need not fetch, hash
/// and decrypt every page on its path again (bench/baseline: that was most
/// of a point read). Keyed by the accepted root's hash and the page's hash,
/// as [`Page::is_root_of`] and [`Page::is_child_of`] require; a hit is
/// still checked against where it is used. Least recently used pages are
/// dropped beyond the capacity.
pub(crate) struct OpenedPages<S: CipherSuite> {
    cap: usize,
    tick: u64,
    /// Each page, and the tick it was last used.
    map: BTreeMap<CacheKey<S::Digest>, (Shared<S>, u64)>,
    order: BTreeMap<u64, CacheKey<S::Digest>>,
}

/// An opened page's root hash and own hash.
type CacheKey<D> = (D, D);

/// An opened page shared between the cache and the trees reading it.
type Shared<S> = Rc<Page<Opened<S>>>;

impl<S: CipherSuite> OpenedPages<S> {
    /// A cache holding at most `cap` pages.
    pub(crate) const fn new(cap: usize) -> Self {
        Self {
            cap,
            tick: 0,
            map: BTreeMap::new(),
            order: BTreeMap::new(),
        }
    }

    fn get(&mut self, root: &S::Digest, page: &S::Digest) -> Option<Rc<Page<Opened<S>>>> {
        let key = (*root, *page);
        let tick = self.tick.wrapping_add(1);
        let (p, used) = self.map.get_mut(&key)?;
        self.order.remove(used);
        *used = tick;
        self.order.insert(tick, key);
        self.tick = tick;
        Some(Rc::clone(p))
    }

    fn put(&mut self, root: &S::Digest, page: &S::Digest, opened: Rc<Page<Opened<S>>>) {
        if self.cap == 0 {
            return;
        }
        let key = (*root, *page);
        self.tick = self.tick.wrapping_add(1);
        if let Some((_, used)) = self.map.insert(key, (opened, self.tick)) {
            self.order.remove(&used);
        }
        self.order.insert(self.tick, key);
        while self.map.len() > self.cap {
            let Some((_, old)) = self.order.pop_first() else {
                break;
            };
            self.map.remove(&old);
        }
    }

    /// Drops every page: after keys are erased (re-keying, completed
    /// shreds), no plaintext structure should outlive them in memory.
    pub(crate) fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }
}

/// Index of the child whose range holds `key`.
fn route<D>(children: &[(Vec<u8>, ChildRef<D>)], key: &[u8]) -> usize {
    children
        .iter()
        .rposition(|(sep, _)| sep.as_slice() <= key)
        .unwrap_or(0)
}

async fn open_page<S: CipherSuite, B: BlockStore>(
    store: &mut Store<S, B>,
    keys: &Keys<'_, S>,
    location: &Location,
    raw: RawPage,
    verify: impl FnOnce(
        RawPage,
    ) -> Result<
        kontor_page::page::Page<kontor_page::page::Verified<S>>,
        kontor_page::FormatError,
    >,
) -> Result<Page<Opened<S>>, KvError> {
    let _ = store;
    let verified = verify(raw)?;
    let epoch = verified.header().epoch;
    let key = keys
        .structure(location.partition, epoch)
        .ok_or(KvError::KeyCustody)?;
    Ok(verified.open(key.get())?)
}

impl<S: CipherSuite> Tree<S> {
    /// No tree: before the genesis rebuild, or for a rebuild from scratch.
    pub const fn empty() -> Self {
        Self {
            root: None,
            pages: BTreeMap::new(),
        }
    }

    /// Opens the root of `accepted`.
    pub async fn open<B: BlockStore>(
        store: &mut Store<S, B>,
        keys: &Keys<'_, S>,
        accepted: &AcceptedRoot<S>,
    ) -> Result<Self, KvError> {
        let mut pages = BTreeMap::new();
        let location = accepted.manifest().location;
        let root = match accepted.manifest().root {
            None => None,
            Some(r) => {
                let page = match store.opened.get(&r.hash, &r.hash) {
                    Some(p) if p.is_root_of(accepted) => p,
                    _ => {
                        let bytes = store.get_page(&r.hash).await?;
                        let raw = RawPage::new(bytes, store.page_size())?;
                        let p = Rc::new(
                            open_page(store, keys, &location, raw, |raw| raw.verify_root(accepted))
                                .await?,
                        );
                        store.opened.put(&r.hash, &r.hash, Rc::clone(&p));
                        p
                    }
                };
                pages.insert(r.page_no, page);
                Some((r.page_no, r))
            }
        };
        Ok(Self { root, pages })
    }

    fn node(&self, p: PageNo) -> Result<&Node<S::Digest>, KvError> {
        self.pages.get(&p).map(|p| p.node()).ok_or(KvError::Corrupt)
    }

    async fn load_child<B: BlockStore>(
        &mut self,
        store: &mut Store<S, B>,
        keys: &Keys<'_, S>,
        parent: PageNo,
        child: ChildRef<S::Digest>,
    ) -> Result<(), KvError> {
        if self.pages.contains_key(&child.page_no) {
            return Ok(());
        }
        let root = self.root.map(|(_, r)| r.hash).ok_or(KvError::Corrupt)?;
        let p = self.pages.get(&parent).ok_or(KvError::Corrupt)?;
        if let Some(page) = store.opened.get(&root, &child.hash)
            && page.is_child_of(p, &child)
        {
            self.pages.insert(child.page_no, page);
            return Ok(());
        }
        let bytes = store.get_page(&child.hash).await?;
        let raw = RawPage::new(bytes, store.page_size())?;
        let location = p.header().location;
        let page = Rc::new(
            open_page(store, keys, &location, raw, |raw| {
                raw.verify_child(p, &child)
            })
            .await?,
        );
        store.opened.put(&root, &child.hash, Rc::clone(&page));
        self.pages.insert(child.page_no, page);
        Ok(())
    }

    /// Loads the path to the leaf holding `key` and returns the leaf's page
    /// number.
    pub async fn leaf_for<B: BlockStore>(
        &mut self,
        store: &mut Store<S, B>,
        keys: &Keys<'_, S>,
        key: &[u8],
    ) -> Result<Option<PageNo>, KvError> {
        let Some((mut at, _)) = self.root else {
            return Ok(None);
        };
        loop {
            let next = match self.node(at)? {
                Node::Leaf(_) => return Ok(Some(at)),
                Node::Internal { children, .. } => children
                    .get(route(children, key))
                    .map(|(_, c)| *c)
                    .ok_or(KvError::Corrupt)?,
            };
            self.load_child(store, keys, at, next).await?;
            at = next.page_no;
        }
    }

    /// The sealed entry for `key`, if the tree holds one.
    pub async fn get<B: BlockStore>(
        &mut self,
        store: &mut Store<S, B>,
        keys: &Keys<'_, S>,
        key: &[u8],
    ) -> Result<Option<Entry<Sealed<S>>>, KvError> {
        let Some(leaf) = self.leaf_for(store, keys, key).await? else {
            return Ok(None);
        };
        let page = self.pages.get(&leaf).ok_or(KvError::Corrupt)?;
        if !matches!(page.node(), Node::Leaf(_)) {
            return Err(KvError::Corrupt);
        }
        Ok(page.entry(key))
    }

    /// Every leaf whose range meets `[lo, hi)` (`hi = None`: unbounded),
    /// in key order, with its sealed entries.
    pub async fn leaves<B: BlockStore>(
        &mut self,
        store: &mut Store<S, B>,
        keys: &Keys<'_, S>,
        lo: &[u8],
        hi: Option<&[u8]>,
    ) -> Result<Vec<(PageNo, Vec<Entry<Sealed<S>>>)>, KvError> {
        let mut out = Vec::new();
        let Some((root, _)) = self.root else {
            return Ok(out);
        };
        let mut stack = alloc::vec![root];
        while let Some(at) = stack.pop() {
            let children: Vec<ChildRef<S::Digest>> = match self.node(at)? {
                Node::Leaf(_) => {
                    let page = self.pages.get(&at).ok_or(KvError::Corrupt)?;
                    out.push((at, page.entries()));
                    continue;
                }
                Node::Internal { children, .. } => children
                    .iter()
                    .enumerate()
                    .filter(|(i, (sep, _))| {
                        let next = children.get(i.saturating_add(1)).map(|(s, _)| s.as_slice());
                        let below_hi = hi.is_none_or(|h| sep.as_slice() < h);
                        let above_lo = next.is_none_or(|n| n > lo);
                        below_hi && above_lo
                    })
                    .map(|(_, (_, c))| *c)
                    .collect(),
            };
            for c in children.iter().rev() {
                self.load_child(store, keys, at, *c).await?;
                stack.push(c.page_no);
            }
        }
        Ok(out)
    }
}

/// The new value of a key in a fold: `None` removes it.
pub type Change = Option<LeafValue>;

/// What a fold produced.
pub struct Folded<D> {
    /// New pages: number, bytes, hash.
    pub pages: Vec<(PageNo, Vec<u8>, D)>,
    /// The new root.
    pub root: ChildRef<D>,
    /// Leaf splits.
    pub lineage: Vec<(BlindId, Vec<BlindId>)>,
    /// The next free page number.
    pub next_page: PageNo,
    /// The leaf pages written.
    pub leaves: Vec<PageNo>,
}

/// Inputs fixed for one fold.
pub struct FoldCtx<'a, S: CipherSuite> {
    /// Where the tree belongs.
    pub location: Location,
    /// The rebuild's end position: every new page's version.
    pub end: Version,
    /// The end position's epoch.
    pub epoch: Epoch,
    /// `S_e` for that epoch.
    pub key: &'a StructureKey<S>,
    /// The partition's blinding key, for leaf IDs.
    pub blinding: &'a BlindingKey<S>,
    /// Page size limits.
    pub limits: Limits,
}

/// A leaf's blinded identifier (D-156).
pub fn leaf_id<S: CipherSuite>(b: &BlindingKey<S>, p: PageNo) -> BlindId {
    b.blind(Blind::Leaf, &p.to_be_bytes())
}

struct Folder<'a, 't, S: CipherSuite> {
    ctx: &'a FoldCtx<'a, S>,
    tree: &'t Tree<S>,
    next: PageNo,
    pages: Vec<(PageNo, Vec<u8>, S::Digest)>,
    lineage: Vec<(BlindId, Vec<BlindId>)>,
    leaves: Vec<PageNo>,
}

type Children<D> = Vec<(Vec<u8>, ChildRef<D>)>;

/// Splits items into chunks: one chunk if everything fits a page, else
/// greedily up to three quarters of a page each, so later inserts do not
/// split again at once.
fn chunks<T>(
    items: Vec<T>,
    size: impl Fn(&T) -> usize,
    cap: usize,
) -> Result<Vec<Vec<T>>, KvError> {
    let total = items.iter().map(&size).fold(0usize, usize::saturating_add);
    if total <= cap {
        return Ok(alloc::vec![items]);
    }
    let target = cap.saturating_mul(3).checked_div(4).unwrap_or(cap);
    let mut out: Vec<Vec<T>> = Vec::new();
    let mut cur: Vec<T> = Vec::new();
    let mut used = 0usize;
    for item in items {
        let s = size(&item);
        if s > cap {
            return Err(KvError::TooLarge);
        }
        if !cur.is_empty() && used.saturating_add(s) > target {
            out.push(core::mem::take(&mut cur));
            used = 0;
        }
        used = used.saturating_add(s);
        cur.push(item);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    Ok(out)
}

impl<S: CipherSuite> Folder<'_, '_, S> {
    fn alloc(&mut self) -> Result<PageNo, KvError> {
        let p = self.next;
        self.next = self.next.next()?;
        Ok(p)
    }

    fn write(
        &mut self,
        page_no: PageNo,
        node: &Node<S::Digest>,
    ) -> Result<ChildRef<S::Digest>, KvError> {
        let header = Header {
            suite: S::ID,
            location: self.ctx.location,
            epoch: self.ctx.epoch,
            kind: PageKind::Tree(
                TreePageId {
                    page_no,
                    version: self.ctx.end,
                },
                [0; 32],
            ),
        };
        let (bytes, hash) = seal_tree_page(self.ctx.key, &header, node, &self.ctx.limits)?;
        if let Node::Leaf(_) = node {
            self.leaves.push(page_no);
        }
        self.pages.push((page_no, bytes, hash));
        Ok(ChildRef {
            page_no,
            version: self.ctx.end,
            hash,
        })
    }

    fn cap(&self) -> usize {
        self.ctx.limits.tree_body.saturating_sub(NODE_HEADER_LEN)
    }

    /// Writes `items` as one or more internal pages at `level`; the first
    /// reuses `first` if given. Returns each page's separator and reference.
    fn pack_internal(
        &mut self,
        first: Option<PageNo>,
        level: u8,
        items: Children<S::Digest>,
    ) -> Result<Children<S::Digest>, KvError> {
        let cap = self.cap();
        let groups = chunks(items, |(k, _)| child_len::<S::Digest>(k), cap)?;
        let mut out = Vec::new();
        for (i, mut g) in groups.into_iter().enumerate() {
            let page_no = match (i, first) {
                (0, Some(p)) => p,
                _ => self.alloc()?,
            };
            let sep = g.first().map(|(k, _)| k.clone()).unwrap_or_default();
            if let Some((k, _)) = g.first_mut() {
                k.clear();
            }
            let r = self.write(page_no, &Node::Internal { level, children: g })?;
            out.push((sep, r));
        }
        Ok(out)
    }

    fn fold(
        &mut self,
        at: ChildRef<S::Digest>,
        lo: &[u8],
        changes: &[(Vec<u8>, Change)],
    ) -> Result<(u8, Children<S::Digest>), KvError> {
        if changes.is_empty() {
            // Untouched subtree: keep the reference; its level is not
            // needed by the parent.
            return Ok((0, alloc::vec![(lo.to_vec(), at)]));
        }
        let node = self.tree.node(at.page_no)?;
        match node {
            Node::Leaf(entries) => {
                let mut rows: BTreeMap<Vec<u8>, LeafValue> = entries
                    .iter()
                    .map(|e| (e.key.clone(), e.value.clone()))
                    .collect();
                for (k, c) in changes {
                    match c {
                        Some(v) => {
                            rows.insert(k.clone(), v.clone());
                        }
                        None => {
                            rows.remove(k);
                        }
                    }
                }
                let items: Vec<LeafEntry> = rows
                    .into_iter()
                    .map(|(key, value)| LeafEntry { key, value })
                    .collect();
                let groups = chunks(items, |e| e.encoded_len().unwrap_or(usize::MAX), self.cap())?;
                let mut out = Vec::new();
                for (i, g) in groups.into_iter().enumerate() {
                    let page_no = if i == 0 { at.page_no } else { self.alloc()? };
                    let sep = if i == 0 {
                        lo.to_vec()
                    } else {
                        g.first().map(|e| e.key.clone()).unwrap_or_default()
                    };
                    out.push((sep, self.write(page_no, &Node::Leaf(g))?));
                }
                if out.len() > 1 {
                    let b = self.ctx.blinding;
                    let ids = out.iter().map(|(_, r)| leaf_id(b, r.page_no)).collect();
                    self.lineage.push((leaf_id(b, at.page_no), ids));
                }
                Ok((0, out))
            }
            Node::Internal { level, children } => {
                let children = children.clone();
                let level = *level;
                let mut new_children = Vec::new();
                let mut rest = changes;
                for (i, (sep, child)) in children.iter().enumerate() {
                    let next = children.get(i.saturating_add(1)).map(|(s, _)| s.as_slice());
                    let n = rest
                        .iter()
                        .take_while(|(k, _)| next.is_none_or(|nx| k.as_slice() < nx))
                        .count();
                    let (mine, later) = rest.split_at(n);
                    rest = later;
                    let sep = if i == 0 { lo } else { sep.as_slice() };
                    let (_, mut list) = self.fold(*child, sep, mine)?;
                    new_children.append(&mut list);
                }
                let out = self.pack_internal(Some(at.page_no), level, new_children)?;
                Ok((level, out))
            }
        }
    }
}

/// Folds `changes` (sorted by key) into `tree`, whose paths to every
/// changed key must be loaded. An empty tree starts as one empty leaf,
/// page 1.
pub fn fold<S: CipherSuite>(
    ctx: &FoldCtx<'_, S>,
    tree: &Tree<S>,
    next_page: PageNo,
    changes: &[(Vec<u8>, Change)],
) -> Result<Folded<S::Digest>, KvError> {
    let mut f = Folder {
        ctx,
        tree,
        next: next_page,
        pages: Vec::new(),
        lineage: Vec::new(),
        leaves: Vec::new(),
    };
    let (mut level, mut list) = match tree.root {
        Some((_, r)) => f.fold(r, &[], changes)?,
        None => {
            // Page number zero is never used.
            if f.next == PageNo::ZERO {
                f.alloc()?;
            }
            let page_no = f.alloc()?;
            let rows: Vec<LeafEntry> = changes
                .iter()
                .filter_map(|(k, c)| {
                    c.clone().map(|value| LeafEntry {
                        key: k.clone(),
                        value,
                    })
                })
                .collect();
            let cap = f.cap();
            let groups = chunks(rows, |e| e.encoded_len().unwrap_or(usize::MAX), cap)?;
            let mut out = Vec::new();
            for (i, g) in groups.into_iter().enumerate() {
                let p = if i == 0 { page_no } else { f.alloc()? };
                let sep = if i == 0 {
                    Vec::new()
                } else {
                    g.first().map(|e| e.key.clone()).unwrap_or_default()
                };
                out.push((sep, f.write(p, &Node::Leaf(g))?));
            }
            (0, out)
        }
    };
    while list.len() > 1 {
        level = level.checked_add(1).ok_or(KvError::TooLarge)?;
        list = f.pack_internal(None, level, list)?;
    }
    let (_, root) = list.into_iter().next().ok_or(KvError::Corrupt)?;
    Ok(Folded {
        pages: f.pages,
        root,
        lineage: f.lineage,
        next_page: f.next,
        leaves: f.leaves,
    })
}
