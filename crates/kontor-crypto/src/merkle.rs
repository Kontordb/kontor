//! The per-transaction commitment Merkle tree (spec doc 14 §5).
//!
//! The tree shape and inclusion proofs follow RFC 9162 §2.1: a tree of `n`
//! leaves splits at the largest power of two below `n`. Leaves are the
//! commitments `c_i`, which are already domain-separated by the
//! `kontor/v1/commit` label; interior nodes are
//! `H("kontor/v1/merkle-node" || left || right)`.

use alloc::vec::Vec;

use crate::suite::IN;
use crate::{CipherSuite, Label};

fn node<S: CipherSuite>(left: &S::Digest, right: &S::Digest) -> S::Digest {
    S::hash(IN, Label::MerkleNode, &[left.as_ref(), right.as_ref()])
}

/// The largest power of two strictly below `n`, for `n >= 2`.
fn split(n: usize) -> usize {
    let mut k = 1usize;
    while let Some(next) = k.checked_mul(2) {
        if next >= n {
            break;
        }
        k = next;
    }
    k
}

/// The root over `leaves`, or `None` for an empty tree.
pub fn root<S: CipherSuite>(leaves: &[S::Digest]) -> Option<S::Digest> {
    match leaves {
        [] => None,
        [one] => Some(*one),
        _ => {
            let (left, right) = leaves.split_at(split(leaves.len()));
            Some(node::<S>(&root::<S>(left)?, &root::<S>(right)?))
        }
    }
}

/// The inclusion proof for leaf `index`, from the leaf upward, or `None` if
/// `index` is out of range.
pub fn path<S: CipherSuite>(leaves: &[S::Digest], index: usize) -> Option<Vec<S::Digest>> {
    if index >= leaves.len() {
        return None;
    }
    let mut out = Vec::new();
    path_into::<S>(leaves, index, &mut out)?;
    Some(out)
}

fn path_into<S: CipherSuite>(
    leaves: &[S::Digest],
    index: usize,
    out: &mut Vec<S::Digest>,
) -> Option<()> {
    if leaves.len() <= 1 {
        return Some(());
    }
    let k = split(leaves.len());
    let (left, right) = leaves.split_at(k);
    if index < k {
        path_into::<S>(left, index, out)?;
        out.push(root::<S>(right)?);
    } else {
        path_into::<S>(right, index.checked_sub(k)?, out)?;
        out.push(root::<S>(left)?);
    }
    Some(())
}

/// Checks that `leaf` is leaf `index` of a tree of `count` leaves with this
/// `root` (RFC 9162 §2.1.3.2).
pub fn verify<S: CipherSuite>(
    leaf: &S::Digest,
    index: u64,
    count: u64,
    path: &[S::Digest],
    root: &S::Digest,
) -> bool {
    if index >= count {
        return false;
    }
    let mut f = index;
    let Some(mut s) = count.checked_sub(1) else {
        return false;
    };
    let mut r = *leaf;
    for p in path {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            r = node::<S>(p, &r);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            r = node::<S>(&r, p);
        }
        f >>= 1;
        s >>= 1;
    }
    s == 0 && r == *root
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    clippy::as_conversions,
    reason = "tests: fixed indices and small counts; a panic is a test failure (D-76)"
)]
mod tests {
    use super::*;
    use crate::{V1Chacha, V1Fips, hash};

    fn leaves<S: CipherSuite>(n: u8) -> Vec<S::Digest> {
        (0..n).map(|i| hash::<S>(Label::Commit, &[&[i]])).collect()
    }

    fn all_paths<S: CipherSuite>() {
        assert_eq!(root::<S>(&[]), None);
        for n in 1..=17u8 {
            let l = leaves::<S>(n);
            let r = root::<S>(&l).unwrap();
            for (i, leaf) in l.iter().enumerate() {
                let p = path::<S>(&l, i).unwrap();
                let (i, n) = (i as u64, u64::from(n));
                assert!(verify::<S>(leaf, i, n, &p, &r), "n={n} i={i}");
                if (i ^ 1) < n {
                    assert!(!verify::<S>(leaf, i ^ 1, n, &p, &r));
                }
                let other = hash::<S>(Label::Commit, &[b"other"]);
                assert!(!verify::<S>(&other, i, n, &p, &r));
            }
            assert!(path::<S>(&l, usize::from(n)).is_none());
        }
    }

    #[test]
    fn rfc9162_shape() {
        // Three leaves: root = node(node(a, b), c).
        let l = leaves::<V1Chacha>(3);
        let ab = node::<V1Chacha>(&l[0], &l[1]);
        assert_eq!(root::<V1Chacha>(&l), Some(node::<V1Chacha>(&ab, &l[2])));
        assert_eq!(path::<V1Chacha>(&l, 2).unwrap(), [ab]);
    }

    #[test]
    fn paths_verify() {
        all_paths::<V1Chacha>();
        all_paths::<V1Fips>();
    }
}
