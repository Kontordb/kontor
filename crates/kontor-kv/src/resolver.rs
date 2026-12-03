//! Conflict resolution over blinded identifiers (spec doc 04 §2, D-156,
//! D-175, D-185, D-191).
//!
//! The resolver sees only blinded row and leaf identifiers. It aborts a
//! serializable transaction if anything in its read set was written after
//! its read version. Leaf identifiers are mapped forward through the leaf
//! lineage of accepted rebuilds, on both the read and the write side, so a
//! split after a reader's snapshot cannot hide a conflict.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use kontor_page::log::BlindId;
use kontor_types::{AuthorId, Seq, Version};

use crate::KvError;

/// Conflict and dedup state of one partition.
#[derive(Default)]
pub struct Resolver {
    last_write: BTreeMap<BlindId, Version>,
    lineage: BTreeMap<BlindId, Vec<BlindId>>,
    used: BTreeSet<(AuthorId, Seq)>,
}

impl Resolver {
    /// The identifier and everything it maps forward to.
    pub fn forward(&self, id: &BlindId) -> BTreeSet<BlindId> {
        let mut out = BTreeSet::new();
        let mut todo = alloc::vec![*id];
        while let Some(x) = todo.pop() {
            if out.insert(x)
                && let Some(next) = self.lineage.get(&x)
            {
                todo.extend(next.iter().copied());
            }
        }
        out
    }

    /// Whether `(author, seq)` was already used (D-191).
    pub fn is_used(&self, author: AuthorId, seq: Seq) -> bool {
        self.used.contains(&(author, seq))
    }

    /// Checks a serializable transaction's read set against writes after
    /// its read version.
    pub fn check(&self, read_set: &[BlindId], read_version: Version) -> Result<(), KvError> {
        for id in read_set {
            for f in self.forward(id) {
                if self.last_write.get(&f).is_some_and(|w| *w > read_version) {
                    return Err(KvError::Conflict);
                }
            }
        }
        Ok(())
    }

    /// Records an ordered transaction: its sequence number is used and its
    /// write set was written at `position`.
    pub fn record(&mut self, author: AuthorId, seq: Seq, write_set: &[BlindId], position: Version) {
        self.used.insert((author, seq));
        for id in write_set {
            for f in self.forward(id) {
                self.last_write.insert(f, position);
            }
        }
    }

    /// Applies an accepted rebuild's leaf lineage: new leaves inherit the
    /// last write of the leaf they split from.
    pub fn split(&mut self, lineage: &[(BlindId, Vec<BlindId>)]) {
        for (old, new) in lineage {
            let w = self.last_write.get(old).copied();
            for n in new {
                if n == old {
                    continue;
                }
                if let Some(w) = w {
                    let e = self.last_write.entry(*n).or_insert(w);
                    *e = (*e).max(w);
                }
                let l = self.lineage.entry(*old).or_default();
                if !l.contains(n) {
                    l.push(*n);
                }
            }
        }
    }
}
