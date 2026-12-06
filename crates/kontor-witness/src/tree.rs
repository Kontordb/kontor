//! The Merkle tree over a log (RFC 6962 §2.1).

use alloc::vec::Vec;

use sha2::{Digest, Sha256};

/// A node's hash.
pub type Hash = [u8; 32];

fn sha256(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// The hash of a leaf holding `parts`, one after the other.
pub fn leaf(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    h.update([0]);
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub(crate) fn node(left: &Hash, right: &Hash) -> Hash {
    sha256(&[&[1], left, right])
}

/// The root of the tree with no leaves.
pub fn empty() -> Hash {
    sha256(&[])
}

/// A tree that grows, and proves that it only does.
#[derive(Default)]
pub struct Tree {
    size: u64,
    /// The roots of complete subtrees, by height and position.
    rows: Vec<Vec<Hash>>,
}

impl Tree {
    /// A tree with no leaves.
    pub const fn new() -> Self {
        Self {
            size: 0,
            rows: Vec::new(),
        }
    }

    /// The number of leaves.
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// Adds a leaf.
    pub fn push(&mut self, leaf: Hash) {
        self.size = self.size.saturating_add(1);
        let mut h = leaf;
        for row in &mut self.rows {
            row.push(h);
            match row.as_slice() {
                [.., l, r] if row.len().is_multiple_of(2) => h = node(l, r),
                _ => return,
            }
        }
        self.rows.push(alloc::vec![h]);
    }

    /// The root.
    pub fn root(&self) -> Hash {
        self.subtree(0, self.size).unwrap_or_else(empty)
    }

    /// The root when the tree had `size` leaves, if it ever did.
    pub fn root_at(&self, size: u64) -> Option<Hash> {
        match size {
            0 => Some(empty()),
            n if n <= self.size => self.subtree(0, n),
            _ => None,
        }
    }

    /// The root over leaves `from..to`. `from` must be where a subtree of
    /// that size starts.
    fn subtree(&self, from: u64, to: u64) -> Option<Hash> {
        let n = to.checked_sub(from)?;
        if n.is_power_of_two() {
            let height = n.trailing_zeros();
            let row = self.rows.get(usize::try_from(height).ok()?)?;
            return row
                .get(usize::try_from(from.checked_shr(height)?).ok()?)
                .copied();
        }
        let mid = from.checked_add(split(n)?)?;
        Some(node(&self.subtree(from, mid)?, &self.subtree(mid, to)?))
    }

    /// The hashes of `width` complete subtrees of height `height` from the
    /// `index`th, one after the other: what a tile holds.
    pub fn hashes(&self, height: u32, index: u64, width: u64) -> Option<Vec<u8>> {
        let row = self.rows.get(usize::try_from(height).ok()?)?;
        let from = usize::try_from(index).ok()?;
        let to = from.checked_add(usize::try_from(width).ok()?)?;
        Some(row.get(from..to)?.concat())
    }

    /// Proves that this tree extends the one with its first `old` leaves.
    /// `None` if it has fewer.
    pub fn proof(&self, old: u64) -> Option<Vec<Hash>> {
        let mut out = Vec::new();
        if old > self.size {
            return None;
        }
        if old == 0 {
            return Some(out);
        }
        // RFC 6962 §2.1.2, from the root down.
        let (mut from, mut to, mut old, mut whole) = (0u64, self.size, old, true);
        while old < to.checked_sub(from)? {
            let k = split(to.checked_sub(from)?)?;
            let mid = from.checked_add(k)?;
            if old <= k {
                out.push(self.subtree(mid, to)?);
                to = mid;
            } else {
                out.push(self.subtree(from, mid)?);
                from = mid;
                old = old.checked_sub(k)?;
                whole = false;
            }
        }
        if !whole {
            out.push(self.subtree(from, to)?);
        }
        out.reverse();
        Some(out)
    }
}

/// The largest power of two below `n`.
pub(crate) fn split(n: u64) -> Option<u64> {
    n.checked_sub(1)?.checked_ilog2().map(|b| 1u64 << b)
}

/// Whether `proof` shows that the tree of `size` leaves with root `root`
/// extends the one of `old` leaves with root `old_root` (RFC 9162 §2.1.4.2).
pub fn extends(old: u64, old_root: &Hash, size: u64, root: &Hash, proof: &[Hash]) -> bool {
    if old == 0 || old == size {
        return proof.is_empty() && (old != size || old_root == root);
    }
    let Some((mut f, mut s)) = old.checked_sub(1).zip(size.checked_sub(1)) else {
        return false;
    };
    if f > s {
        return false;
    }
    let up = f.trailing_ones();
    f = f.checked_shr(up).unwrap_or(0);
    s = s.checked_shr(up).unwrap_or(0);
    let (first, rest) = if old.is_power_of_two() {
        (old_root, proof)
    } else {
        match proof.split_first() {
            Some(x) => x,
            None => return false,
        }
    };
    let (mut was, mut is) = (*first, *first);
    for h in rest {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            was = node(h, &was);
            is = node(h, &is);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            is = node(&is, h);
        }
        f >>= 1;
        s >>= 1;
    }
    s == 0 && was == *old_root && is == *root
}
