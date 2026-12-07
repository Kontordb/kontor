//! The key-deletion tree (D-53, D-118, D-186): every retained key is a leaf,
//! each node's key wraps its children, and the root key lives only in
//! [`Custody`], never on disk. Deleting a leaf replaces every key on its
//! path to the root, so wrapped copies of the old tree in history or
//! backups become undecryptable once the old root is gone.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::Cell;

use kontor_caps::{Entropy, SecretStore, Share};
use kontor_crypto::{
    BlindingKey, CipherSuite, EntryKey, EpochKey, Secret32, StructureKey, SubjectSecret, WrapKey,
    Wrappable, siv,
};
use kontor_types::{Epoch, PartitionId};
use zeroize::Zeroizing;

use kontor_log::KvError;
use kontor_log::codec::{Reader, Writer};

/// Depth of the tree: up to 2^20 leaves.
const DEPTH: u32 = 20;

/// What a leaf holds.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum LeafLabel {
    /// A partition's blinding key.
    Blinding(PartitionId),
    /// A partition's epoch key.
    Epoch(PartitionId, Epoch),
    /// A re-keyed entry key `N'_e` (doc 14 §7), from the partition's
    /// `n`-th re-key.
    RekeyedEntry(PartitionId, Epoch, u32),
    /// A re-keyed structure key `S'_e`, likewise.
    RekeyedStructure(PartitionId, Epoch, u32),
    /// A subject key generation (D-192).
    Subject(PartitionId, [u8; 16], u32),
    /// A delegated window's entry key `N_e,w` (D-126), given while the
    /// partition had been re-keyed `n` times.
    Window(PartitionId, Epoch, u64, u32),
    /// A delegated structure key `S_e`, likewise.
    DelegatedStructure(PartitionId, Epoch, u32),
}

impl LeafLabel {
    /// The partition the key is for.
    pub const fn partition(&self) -> PartitionId {
        match self {
            Self::Blinding(p)
            | Self::Epoch(p, _)
            | Self::RekeyedEntry(p, ..)
            | Self::RekeyedStructure(p, ..)
            | Self::Subject(p, ..)
            | Self::Window(p, ..)
            | Self::DelegatedStructure(p, ..) => *p,
        }
    }

    pub(crate) fn write(&self, w: &mut Writer) {
        match self {
            Self::Blinding(p) => {
                w.u8(1).put(&p.to_bytes());
            }
            Self::Epoch(p, e) => {
                w.u8(2).put(&p.to_bytes()).put(&e.to_be_bytes());
            }
            Self::RekeyedEntry(p, e, n) => {
                w.u8(3).put(&p.to_bytes()).put(&e.to_be_bytes()).u32(*n);
            }
            Self::RekeyedStructure(p, e, n) => {
                w.u8(4).put(&p.to_bytes()).put(&e.to_be_bytes()).u32(*n);
            }
            Self::Subject(p, tag, g) => {
                w.u8(5).put(&p.to_bytes()).put(tag).u32(*g);
            }
            Self::Window(p, e, window, n) => {
                w.u8(6)
                    .put(&p.to_bytes())
                    .put(&e.to_be_bytes())
                    .put(&window.to_be_bytes())
                    .u32(*n);
            }
            Self::DelegatedStructure(p, e, n) => {
                w.u8(7).put(&p.to_bytes()).put(&e.to_be_bytes()).u32(*n);
            }
        }
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self, KvError> {
        let p = |r: &mut Reader<'_>| r.array().map(PartitionId::from_bytes);
        let e = |r: &mut Reader<'_>| r.array().map(Epoch::from_be_bytes);
        Ok(match r.u8()? {
            1 => Self::Blinding(p(r)?),
            2 => Self::Epoch(p(r)?, e(r)?),
            3 => Self::RekeyedEntry(p(r)?, e(r)?, r.u32()?),
            4 => Self::RekeyedStructure(p(r)?, e(r)?, r.u32()?),
            5 => Self::Subject(p(r)?, r.array()?, r.u32()?),
            6 => Self::Window(p(r)?, e(r)?, u64::from_be_bytes(r.array()?), r.u32()?),
            7 => Self::DelegatedStructure(p(r)?, e(r)?, r.u32()?),
            _ => return Err(KvError::Corrupt),
        })
    }
}

/// A key held in a leaf.
pub enum LeafKey<S: CipherSuite> {
    /// Blinding key.
    Blinding(BlindingKey<S>),
    /// Epoch key.
    Epoch(EpochKey<S>),
    /// Re-keyed entry key.
    Entry(EntryKey<S>),
    /// Re-keyed structure key.
    Structure(StructureKey<S>),
    /// Subject secret.
    Subject(SubjectSecret<S>),
}

/// Roots of the key-deletion tree by version. They are never in the client's
/// block storage (D-118), only in memory and in the device's
/// [`SecretStore`]. Old roots are dropped as soon as the newer tree is durable.
pub struct Custody<S: CipherSuite> {
    held: Rc<Cell<Option<Held<S>>>>,
}

struct Held<S: CipherSuite> {
    roots: BTreeMap<u64, WrapKey<S>>,
    store: Option<Box<dyn SecretStore>>,
}

impl<S: CipherSuite> Held<S> {
    fn save(&mut self) -> Result<(), KvError> {
        let Some(store) = &mut self.store else {
            return Ok(());
        };
        let mut bytes = Zeroizing::new(Vec::with_capacity(self.roots.len().saturating_mul(ROOT)));
        for (v, root) in &self.roots {
            bytes.extend_from_slice(&v.to_be_bytes());
            bytes.extend_from_slice(root.reveal().as_slice());
        }
        store.replace(&bytes).map_err(KvError::Io)
    }
}

/// Length of a stored root: its version and the key.
const ROOT: usize = 40;

impl<S: CipherSuite> Share for Custody<S> {
    fn share(&self) -> Self {
        Self {
            held: Rc::clone(&self.held),
        }
    }
}

impl<S: CipherSuite> Default for Custody<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: CipherSuite> Custody<S> {
    fn with_roots(roots: BTreeMap<u64, WrapKey<S>>, store: Option<Box<dyn SecretStore>>) -> Self {
        Self {
            held: Rc::new(Cell::new(Some(Held { roots, store }))),
        }
    }

    /// Custody that ends with the program. The keys are lost then.
    pub fn new() -> Self {
        Self::with_roots(BTreeMap::new(), None)
    }

    /// Custody that continues from what `store` holds.
    pub fn stored(mut store: Box<dyn SecretStore>) -> Result<Self, KvError> {
        let bytes = Zeroizing::new(store.load().map_err(KvError::Io)?);
        let mut r = Reader::new(&bytes);
        let mut roots = BTreeMap::new();
        while r.remaining() > 0 {
            let version = u64::from_be_bytes(r.array()?);
            let root = WrapKey::from_secret(Secret32::from_bytes(r.array()?));
            roots.insert(version, root);
        }
        Ok(Self::with_roots(roots, Some(store)))
    }

    fn with<R>(&self, f: impl FnOnce(&mut Held<S>) -> R) -> Option<R> {
        let mut m = self.held.take()?;
        let out = f(&mut m);
        self.held.set(Some(m));
        Some(out)
    }

    /// Versions held.
    pub fn versions(&self) -> Vec<u64> {
        self.with(|m| m.roots.keys().copied().collect())
            .unwrap_or_default()
    }

    fn insert(&self, version: u64, root: WrapKey<S>) -> Result<(), KvError> {
        self.with(|m| {
            m.roots.insert(version, root);
            m.save()
        })
        .unwrap_or(Err(KvError::KeyCustody))
    }

    /// Keeps only `version`, destroying older roots.
    pub(crate) fn keep_only(&self, version: u64) -> Result<(), KvError> {
        self.with(|m| {
            let before = m.roots.len();
            m.roots.retain(|v, _| *v == version);
            if m.roots.len() == before {
                return Ok(());
            }
            m.save()
        })
        .unwrap_or(Err(KvError::KeyCustody))
    }

    /// A copy of the root for `version`. Custody keeps its own: recovery can
    /// fail at any point after this, and the root may be the only one that
    /// opens the stored tree.
    pub(crate) fn copy(
        &self,
        version: u64,
        entropy: &mut impl Entropy,
    ) -> Result<Option<WrapKey<S>>, KvError> {
        // Keys are never cloned: wrap and unwrap under a throwaway key.
        let t = WrapKey::<S>::generate(entropy)?;
        let wrapped = self
            .with(|m| m.roots.get(&version).map(|root| t.wrap(b"custody", root)))
            .flatten()
            .transpose()?;
        Ok(match wrapped {
            Some(w) => Some(t.unwrap(b"custody", &w)?),
            None => None,
        })
    }
}

/// Wraps leaves under a key agreed with their recipient.
pub(crate) fn pack<'a, S: CipherSuite>(
    k: &WrapKey<S>,
    leaves: impl Iterator<Item = (&'a LeafLabel, &'a LeafKey<S>)>,
) -> Result<Vec<u8>, KvError> {
    let mut w = Writer::new();
    for (label, key) in leaves {
        let mut ad = Writer::new();
        label.write(&mut ad);
        let ad = ad.finish();
        w.put(&ad);
        write_ct(&mut w, &wrap_leaf(k, &ad, key)?)?;
    }
    Ok(w.finish())
}

/// The leaves in what [`pack`] made.
pub(crate) fn unpack<S: CipherSuite>(
    k: &WrapKey<S>,
    bytes: &[u8],
) -> Result<Vec<(LeafLabel, LeafKey<S>)>, KvError> {
    let mut r = Reader::new(bytes);
    let mut leaves = Vec::new();
    while r.remaining() > 0 {
        let label = LeafLabel::read(&mut r)?;
        let mut ad = Writer::new();
        label.write(&mut ad);
        let key = unwrap_leaf(k, &ad.finish(), &label, &read_ct(&mut r)?)?;
        leaves.push((label, key));
    }
    Ok(leaves)
}

/// The tree with every key unwrapped, in memory.
pub struct KeyTree<S: CipherSuite> {
    version: u64,
    root: WrapKey<S>,
    nodes: BTreeMap<u32, WrapKey<S>>,
    leaves: BTreeMap<u32, (LeafLabel, LeafKey<S>)>,
    /// The re-key in effect for each partition, per the log. Not stored: the
    /// tree may hold keys of a re-key the log does not record.
    rekeys: BTreeMap<PartitionId, u32>,
    /// Other secrets stored under the root.
    vault: Vec<u8>,
    /// The key each queued write is sealed under on the device, by its
    /// number: dropped when it settles, so that what it wrote cannot be read
    /// back once the root it was stored under is destroyed.
    queue: BTreeMap<u64, WrapKey<S>>,
}

const fn leaf_node(slot: u32) -> u32 {
    (1u32 << DEPTH) | slot
}

fn wrap_leaf<S: CipherSuite>(
    k: &WrapKey<S>,
    ad: &[u8],
    key: &LeafKey<S>,
) -> Result<siv::SivCiphertext<S>, KvError> {
    Ok(match key {
        LeafKey::Blinding(x) => k.wrap(ad, x)?,
        LeafKey::Epoch(x) => k.wrap(ad, x)?,
        LeafKey::Entry(x) => k.wrap(ad, x)?,
        LeafKey::Structure(x) => k.wrap(ad, x)?,
        LeafKey::Subject(x) => k.wrap(ad, x)?,
    })
}

fn unwrap_leaf<S: CipherSuite>(
    k: &WrapKey<S>,
    ad: &[u8],
    label: &LeafLabel,
    c: &siv::SivCiphertext<S>,
) -> Result<LeafKey<S>, KvError> {
    fn u<S: CipherSuite, K: Wrappable<S>>(
        k: &WrapKey<S>,
        ad: &[u8],
        c: &siv::SivCiphertext<S>,
    ) -> Result<K, KvError> {
        k.unwrap(ad, c).map_err(|_| KvError::KeyCustody)
    }
    Ok(match label {
        LeafLabel::Blinding(_) => LeafKey::Blinding(u(k, ad, c)?),
        LeafLabel::Epoch(..) => LeafKey::Epoch(u(k, ad, c)?),
        LeafLabel::RekeyedEntry(..) | LeafLabel::Window(..) => LeafKey::Entry(u(k, ad, c)?),
        LeafLabel::RekeyedStructure(..) | LeafLabel::DelegatedStructure(..) => {
            LeafKey::Structure(u(k, ad, c)?)
        }
        LeafLabel::Subject(..) => LeafKey::Subject(u(k, ad, c)?),
    })
}

fn node_ad(index: u32) -> Vec<u8> {
    let mut w = Writer::new();
    w.put(b"node").u32(index);
    w.finish()
}

fn leaf_ad(slot: u32, label: &LeafLabel) -> Vec<u8> {
    let mut w = Writer::new();
    w.put(b"leaf").u32(slot);
    label.write(&mut w);
    w.finish()
}

pub(crate) fn write_ct<S: CipherSuite>(
    w: &mut Writer,
    c: &siv::SivCiphertext<S>,
) -> Result<(), KvError> {
    w.put(c.siv()).bytes32(c.ciphertext())?;
    Ok(())
}

pub(crate) fn read_ct<S: CipherSuite>(
    r: &mut Reader<'_>,
) -> Result<siv::SivCiphertext<S>, KvError> {
    let siv = r.array()?;
    Ok(siv::SivCiphertext::from_parts(siv, r.bytes32()?.to_vec()))
}

impl<S: CipherSuite> KeyTree<S> {
    /// An empty tree with a fresh root, version 0.
    pub fn new<E: Entropy>(entropy: &mut E) -> Result<Self, KvError> {
        Ok(Self {
            version: 0,
            root: WrapKey::generate(entropy)?,
            nodes: BTreeMap::new(),
            leaves: BTreeMap::new(),
            rekeys: BTreeMap::new(),
            vault: Vec::new(),
            queue: BTreeMap::new(),
        })
    }

    /// Other secrets stored with the tree.
    pub(crate) fn vault(&self) -> &[u8] {
        &self.vault
    }

    /// Replaces them. Earlier ones cannot be read once the old root is gone.
    pub(crate) fn set_vault(
        &mut self,
        secrets: Vec<u8>,
        entropy: &mut impl Entropy,
    ) -> Result<(), KvError> {
        self.vault = secrets;
        self.rotate_root(entropy)
    }

    /// The key queued write `id` is sealed under, if it has one.
    pub(crate) fn queue_key(&self, id: u64) -> Option<&WrapKey<S>> {
        self.queue.get(&id)
    }

    /// The numbers of the queued writes that have keys.
    pub(crate) fn queue_keys(&self) -> impl Iterator<Item = u64> + '_ {
        self.queue.keys().copied()
    }

    /// A new key for queued write `id`.
    pub(crate) fn add_queue_key(
        &mut self,
        id: u64,
        entropy: &mut impl Entropy,
    ) -> Result<(), KvError> {
        self.queue.insert(id, WrapKey::generate(entropy)?);
        self.rotate_root(entropy)
    }

    /// Drops the keys of queued writes `ids`. They cannot be read once the
    /// tree is stored and older roots are destroyed.
    pub(crate) fn drop_queue_keys(
        &mut self,
        ids: &[u64],
        entropy: &mut impl Entropy,
    ) -> Result<(), KvError> {
        for id in ids {
            self.queue.remove(id);
        }
        self.rotate_root(entropy)
    }

    /// The current version.
    pub const fn version(&self) -> u64 {
        self.version
    }

    fn bump(&mut self) -> Result<(), KvError> {
        self.version = self.version.checked_add(1).ok_or(KvError::TooLarge)?;
        Ok(())
    }

    /// Hands the current root to `custody`, for the version about to be
    /// written. The root itself stays in memory too.
    pub fn deposit(&self, custody: &Custody<S>, entropy: &mut impl Entropy) -> Result<(), KvError> {
        // Custody gets its own copy by wrapping and unwrapping under a
        // throwaway key, since keys are never cloned.
        let t = WrapKey::<S>::generate(entropy)?;
        let w = t.wrap(b"custody", &self.root)?;
        custody.insert(self.version, t.unwrap(b"custody", &w)?)
    }

    /// The leaf with this label.
    pub fn get(&self, label: &LeafLabel) -> Option<&LeafKey<S>> {
        self.leaves
            .values()
            .find(|(l, _)| l == label)
            .map(|(_, k)| k)
    }

    /// Follows the log to re-key `n` of a partition.
    pub(crate) fn set_rekey(&mut self, p: PartitionId, n: u32) {
        self.rekeys.insert(p, n);
    }

    /// The re-key in effect for a partition; 0 if it was never re-keyed.
    pub(crate) fn rekey(&self, p: &PartitionId) -> u32 {
        self.rekeys.get(p).copied().unwrap_or(0)
    }

    /// Every label held.
    pub fn labels(&self) -> Vec<LeafLabel> {
        self.leaves.values().map(|(l, _)| *l).collect()
    }

    /// Every leaf.
    pub fn iter(&self) -> impl Iterator<Item = (&LeafLabel, &LeafKey<S>)> {
        self.leaves.values().map(|(l, k)| (l, k))
    }

    /// Adds a leaf. Adding never needs a new root.
    pub fn insert<E: Entropy>(
        &mut self,
        label: LeafLabel,
        key: LeafKey<S>,
        entropy: &mut E,
    ) -> Result<(), KvError> {
        if self.get(&label).is_some() {
            return Err(KvError::Exists);
        }
        let mut slot = 0u32;
        while self.leaves.contains_key(&slot) {
            slot = slot
                .checked_add(1)
                .filter(|s| *s < (1u32 << DEPTH))
                .ok_or(KvError::TooLarge)?;
        }
        let mut n = leaf_node(slot) >> 1;
        while n > 1 {
            if let alloc::collections::btree_map::Entry::Vacant(e) = self.nodes.entry(n) {
                e.insert(WrapKey::generate(entropy)?);
            }
            n >>= 1;
        }
        self.leaves.insert(slot, (label, key));
        self.bump()
    }

    /// Deletes a leaf: every key on its path to the root is replaced, and
    /// interior nodes left without descendants are dropped (D-53).
    pub fn delete<E: Entropy>(
        &mut self,
        label: &LeafLabel,
        entropy: &mut E,
    ) -> Result<(), KvError> {
        let slot = self
            .leaves
            .iter()
            .find(|(_, (l, _))| l == label)
            .map(|(s, _)| *s)
            .ok_or(KvError::Missing)?;
        self.leaves.remove(&slot);
        let mut n = leaf_node(slot) >> 1;
        while n > 1 {
            let has_children = self.has_descendant(n);
            if has_children {
                self.nodes.insert(n, WrapKey::generate(entropy)?);
            } else {
                self.nodes.remove(&n);
            }
            n >>= 1;
        }
        self.root = WrapKey::generate(entropy)?;
        self.bump()
    }

    fn has_descendant(&self, node: u32) -> bool {
        let depth = 31u32.saturating_sub(node.leading_zeros());
        let shift = DEPTH.saturating_sub(depth);
        let lo = node.checked_shl(shift).unwrap_or(0) & !(1u32 << DEPTH);
        let hi = lo.saturating_add(1u32.checked_shl(shift).unwrap_or(0));
        self.leaves.range(lo..hi).next().is_some()
    }

    /// Replaces only the root key (D-187: before inserting leaves after a
    /// member removal).
    pub fn rotate_root<E: Entropy>(&mut self, entropy: &mut E) -> Result<(), KvError> {
        self.root = WrapKey::generate(entropy)?;
        self.bump()
    }

    fn parent_key(&self, node: u32) -> Option<&WrapKey<S>> {
        let p = node >> 1;
        if p == 1 {
            Some(&self.root)
        } else {
            self.nodes.get(&p)
        }
    }

    /// The wrapped tree, as stored.
    pub fn snapshot(&self) -> Result<Vec<u8>, KvError> {
        let mut w = Writer::new();
        w.put(&self.version.to_be_bytes()).len32(self.nodes.len())?;
        for (i, k) in &self.nodes {
            let parent = self.parent_key(*i).ok_or(KvError::Corrupt)?;
            w.u32(*i);
            write_ct(&mut w, &parent.wrap(&node_ad(*i), k)?)?;
        }
        w.len32(self.leaves.len())?;
        for (slot, (label, key)) in &self.leaves {
            let parent = self.parent_key(leaf_node(*slot)).ok_or(KvError::Corrupt)?;
            w.u32(*slot);
            label.write(&mut w);
            write_ct(&mut w, &wrap_leaf(parent, &leaf_ad(*slot, label), key)?)?;
        }
        write_ct(&mut w, &siv::seal(&self.root, b"vault", &self.vault)?)?;
        // Only with queued writes: a tree without is stored as before.
        if !self.queue.is_empty() {
            let mut keys = Zeroizing::new(Vec::with_capacity(self.queue.len().saturating_mul(40)));
            for (id, k) in &self.queue {
                keys.extend_from_slice(&id.to_be_bytes());
                keys.extend_from_slice(k.reveal().as_slice());
            }
            write_ct(&mut w, &siv::seal(&self.root, b"queue", &keys)?)?;
        }
        Ok(w.finish())
    }

    /// Unwraps a stored tree with its root from custody.
    pub fn open(snapshot: &[u8], root: WrapKey<S>) -> Result<Self, KvError> {
        let mut r = Reader::new(snapshot);
        let version = u64::from_be_bytes(r.array()?);
        let mut wrapped_nodes = BTreeMap::new();
        for _ in 0..r.len32()? {
            let i = r.u32()?;
            wrapped_nodes.insert(i, read_ct::<S>(&mut r)?);
        }
        let mut wrapped_leaves = Vec::new();
        for _ in 0..r.len32()? {
            let slot = r.u32()?;
            let label = LeafLabel::read(&mut r)?;
            wrapped_leaves.push((slot, label, read_ct::<S>(&mut r)?));
        }
        let vault = read_ct::<S>(&mut r)?;
        let queued = (r.remaining() > 0)
            .then(|| read_ct::<S>(&mut r))
            .transpose()?;
        r.finish()?;
        let vault = siv::open(&root, b"vault", &vault).map_err(|_| KvError::KeyCustody)?;
        let mut queue = BTreeMap::new();
        if let Some(q) = queued {
            let keys =
                Zeroizing::new(siv::open(&root, b"queue", &q).map_err(|_| KvError::KeyCustody)?);
            let mut r = Reader::new(&keys);
            while r.remaining() > 0 {
                let id = u64::from_be_bytes(r.array()?);
                queue.insert(id, WrapKey::from_secret(Secret32::from_bytes(r.array()?)));
            }
        }
        let mut t = Self {
            version,
            root,
            nodes: BTreeMap::new(),
            leaves: BTreeMap::new(),
            rekeys: BTreeMap::new(),
            vault,
            queue,
        };
        // Parents have smaller indices, so ascending order unwraps
        // top-down.
        for (i, c) in wrapped_nodes {
            let k: WrapKey<S> = {
                let parent = t.parent_key(i).ok_or(KvError::Corrupt)?;
                parent
                    .unwrap(&node_ad(i), &c)
                    .map_err(|_| KvError::KeyCustody)?
            };
            t.nodes.insert(i, k);
        }
        for (slot, label, c) in wrapped_leaves {
            let parent = t.parent_key(leaf_node(slot)).ok_or(KvError::Corrupt)?;
            let k = unwrap_leaf(parent, &leaf_ad(slot, &label), &label, &c)?;
            t.leaves.insert(slot, (label, k));
        }
        Ok(t)
    }
}
