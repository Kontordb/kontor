//! A member's keys for one domain, all held as leaves of the key-deletion
//! tree (doc 14 §2, §7; D-186).

use kontor_crypto::{BlindingKey, CipherSuite, EntryKey, StructureKey, SubjectSecret};
use kontor_page::entry::SubjectRef;
use kontor_types::{Epoch, PartitionId};

use crate::keytree::{KeyTree, LeafKey, LeafLabel};

/// A key that is either held or derived on demand.
pub enum KeyRef<'a, K> {
    /// Held in the key tree.
    Held(&'a K),
    /// Derived.
    Derived(K),
}

impl<K> KeyRef<'_, K> {
    /// The key.
    pub const fn get(&self) -> &K {
        match self {
            Self::Held(k) => k,
            Self::Derived(k) => k,
        }
    }
}

/// Key lookups over a key tree. Re-keyed keys from the latest re-key win
/// over keys derived from the epoch key.
pub struct Keys<'a, S: CipherSuite> {
    tree: &'a KeyTree<S>,
}

impl<'a, S: CipherSuite> Keys<'a, S> {
    /// Lookups over `tree`.
    pub const fn new(tree: &'a KeyTree<S>) -> Self {
        Self { tree }
    }

    /// The partition's blinding key.
    pub fn blinding(&self, p: PartitionId) -> Option<&'a BlindingKey<S>> {
        match self.tree.get(&LeafLabel::Blinding(p)) {
            Some(LeafKey::Blinding(k)) => Some(k),
            _ => None,
        }
    }

    /// `S_e`: the re-keyed key if the epoch was re-keyed, else derived from
    /// the epoch key.
    pub fn structure(&self, p: PartitionId, e: Epoch) -> Option<KeyRef<'a, StructureKey<S>>> {
        let rekeyed = self
            .tree
            .iter()
            .filter_map(|(l, k)| match (l, k) {
                (LeafLabel::RekeyedStructure(lp, le, n), LeafKey::Structure(k))
                    if *lp == p && *le == e =>
                {
                    Some((*n, k))
                }
                _ => None,
            })
            .max_by_key(|(n, _)| *n);
        if let Some((_, k)) = rekeyed {
            return Some(KeyRef::Held(k));
        }
        match self.tree.get(&LeafLabel::Epoch(p, e)) {
            Some(LeafKey::Epoch(k)) => Some(KeyRef::Derived(k.structure_key(p))),
            _ => None,
        }
    }

    /// `N_e`, likewise.
    pub fn entry(&self, p: PartitionId, e: Epoch) -> Option<KeyRef<'a, EntryKey<S>>> {
        let rekeyed = self
            .tree
            .iter()
            .filter_map(|(l, k)| match (l, k) {
                (LeafLabel::RekeyedEntry(lp, le, n), LeafKey::Entry(k)) if *lp == p && *le == e => {
                    Some((*n, k))
                }
                _ => None,
            })
            .max_by_key(|(n, _)| *n);
        if let Some((_, k)) = rekeyed {
            return Some(KeyRef::Held(k));
        }
        match self.tree.get(&LeafLabel::Epoch(p, e)) {
            Some(LeafKey::Epoch(k)) => Some(KeyRef::Derived(k.entry_key(p))),
            _ => None,
        }
    }

    /// A subject generation's secret, unless it was destroyed.
    pub fn subject(&self, p: PartitionId, s: SubjectRef) -> Option<&'a SubjectSecret<S>> {
        match self.tree.get(&LeafLabel::Subject(p, s.tag, s.generation)) {
            Some(LeafKey::Subject(k)) => Some(k),
            _ => None,
        }
    }

    /// `N_e,s` for a subject generation in epoch `e`.
    pub fn subject_entry(&self, p: PartitionId, e: Epoch, s: SubjectRef) -> Option<EntryKey<S>> {
        let n = self.entry(p, e)?;
        Some(n.get().for_subject(self.subject(p, s)?))
    }
}
