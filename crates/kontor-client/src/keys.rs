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

/// Key lookups over a key tree. Keys of the re-key in effect win over keys
/// derived from the epoch key.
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
        let n = self.tree.rekey(&p);
        if let Some(LeafKey::Structure(k)) = self.tree.get(&LeafLabel::RekeyedStructure(p, e, n)) {
            return Some(KeyRef::Held(k));
        }
        match self.tree.get(&LeafLabel::Epoch(p, e)) {
            Some(LeafKey::Epoch(k)) => Some(KeyRef::Derived(k.structure_key(p))),
            _ => match self.tree.get(&LeafLabel::DelegatedStructure(p, e, n)) {
                Some(LeafKey::Structure(k)) => Some(KeyRef::Held(k)),
                _ => None,
            },
        }
    }

    /// `N_e`, likewise.
    pub fn entry(&self, p: PartitionId, e: Epoch) -> Option<KeyRef<'a, EntryKey<S>>> {
        let n = self.tree.rekey(&p);
        if let Some(LeafKey::Entry(k)) = self.tree.get(&LeafLabel::RekeyedEntry(p, e, n)) {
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

    /// `N_e,w`: the entry key of a record submitted in epoch `e` and
    /// delegation window `w` (doc 14 §12).
    pub fn window(&self, p: PartitionId, e: Epoch, w: u64) -> Option<KeyRef<'a, EntryKey<S>>> {
        if let Some(n) = self.entry(p, e) {
            return Some(KeyRef::Derived(n.get().window(w)));
        }
        // A delegate holds only its windows' keys.
        let n = self.tree.rekey(&p);
        match self.tree.get(&LeafLabel::Window(p, e, w, n)) {
            Some(LeafKey::Entry(k)) => Some(KeyRef::Held(k)),
            _ => None,
        }
    }

    /// Whether this client is a delegate of partition `p`: it holds window
    /// keys there, and no epoch key. What lies outside its windows is out
    /// of its scope, not missing.
    pub fn delegated(&self, p: PartitionId) -> bool {
        let mut window = false;
        for (l, _) in self.tree.iter() {
            match l {
                LeafLabel::Epoch(q, _) | LeafLabel::RekeyedEntry(q, ..) if *q == p => return false,
                LeafLabel::Window(q, ..) if *q == p => window = true,
                _ => {}
            }
        }
        window
    }

    /// The key of a subject's records in that window.
    pub fn subject_window(
        &self,
        p: PartitionId,
        e: Epoch,
        w: u64,
        s: SubjectRef,
    ) -> Option<EntryKey<S>> {
        Some(self.window(p, e, w)?.get().for_subject(self.subject(p, s)?))
    }
}
