//! Indexes of near vectors: hierarchical navigable small world graphs
//! (Malkov and Yashunin), as pgvector's `hnsw` indexes are, stored as the
//! partition's other entries are, encrypted.
//!
//! Each indexed row is a node, at the key of the index's number, 1 and the
//! row's key after its table's number. A node holds its vector and, for each
//! of its levels, the keys of the nodes it links to. The node every search
//! starts from is at the index's number and 0. A row's level comes from a
//! hash of its key, so the same rows make the same graph wherever they are
//! added in the same order.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;

use kontor_caps::{BlockStore, Entropy};
use kontor_crypto::CipherSuite;
use kontor_ir::{Op as IrOp, Value};
use kontor_log::KvError;
use kontor_log::log::NodeApi;
use kontor_query::{Place, Row, TableInfo, VectorIndex, measure};

use super::{Database, DbError};
use crate::Op;

/// The highest level a node can have.
const TOP: u8 = 15;

/// A distance that sorts, NaN as the farthest.
#[derive(Clone, Copy, PartialEq, Debug)]
struct Distance(f64);

impl Eq for Distance {}

impl PartialOrd for Distance {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Distance {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.total_cmp(&other.0)
    }
}

/// A row's place in the graph.
#[derive(Clone, Debug)]
struct Node {
    level: u8,
    vector: Vec<f32>,
    /// For each level from the lowest, the nodes it links to.
    links: Vec<Vec<Vec<u8>>>,
}

impl Node {
    fn encode(&self) -> Vec<u8> {
        let mut out = vec![self.level];
        let n = u32::try_from(self.vector.len()).unwrap_or(u32::MAX);
        out.extend(n.to_be_bytes());
        for x in &self.vector {
            out.extend(x.to_bits().to_be_bytes());
        }
        for level in &self.links {
            let n = u16::try_from(level.len()).unwrap_or(u16::MAX);
            out.extend(n.to_be_bytes());
            for k in level {
                let n = u16::try_from(k.len()).unwrap_or(u16::MAX);
                out.extend(n.to_be_bytes());
                out.extend(k);
            }
        }
        out
    }

    fn decode(mut b: &[u8]) -> Option<Self> {
        fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
            let (head, rest) = b.split_at_checked(n)?;
            *b = rest;
            Some(head)
        }
        fn u16_of(b: &mut &[u8]) -> Option<usize> {
            Some(usize::from(u16::from_be_bytes(
                take(b, 2)?.try_into().ok()?,
            )))
        }
        let level = *take(&mut b, 1)?.first()?;
        if level > TOP {
            return None;
        }
        let n = u32::from_be_bytes(take(&mut b, 4)?.try_into().ok()?);
        let n = usize::try_from(n).ok()?;
        if n > kontor_ir::value::MAX_DIMS {
            return None;
        }
        let mut vector = Vec::with_capacity(n);
        for _ in 0..n {
            let bits = u32::from_be_bytes(take(&mut b, 4)?.try_into().ok()?);
            vector.push(f32::from_bits(bits));
        }
        let mut links = Vec::new();
        for _ in 0..=level {
            let count = u16_of(&mut b)?;
            let mut level = Vec::with_capacity(count);
            for _ in 0..count {
                let len = u16_of(&mut b)?;
                level.push(take(&mut b, len)?.to_vec());
            }
            links.push(level);
        }
        b.is_empty().then_some(Self {
            level,
            vector,
            links,
        })
    }
}

/// Where the node to start from is.
fn entry_key(index: u32) -> Vec<u8> {
    let mut k = index.to_be_bytes().to_vec();
    k.push(0);
    k
}

/// Where a row's node is: `row` is its key after the table's number.
fn node_key(index: u32, row: &[u8]) -> Vec<u8> {
    let mut k = index.to_be_bytes().to_vec();
    k.push(1);
    k.extend(row);
    k
}

/// A row's level: each level up is one chance in `m`, from a hash of its
/// key.
fn level_of(row: &[u8], m: u16) -> u8 {
    // FNV-1a, then SplitMix64 for each next chance.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in row {
        h = (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    let m = u64::from(m.max(2));
    let mut level = 0;
    while level < TOP {
        h = h.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = h;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        if !z.is_multiple_of(m) {
            break;
        }
        level = level.saturating_add(1);
    }
    level
}

/// What one statement reads and changes of a graph in one partition.
pub(super) struct Graph {
    index: u32,
    place: Place,
    op: IrOp,
    m: u16,
    ef_construction: u16,
    /// Whether to read what is stored now, not in the transaction.
    reads: bool,
    nodes: BTreeMap<Vec<u8>, Option<Node>>,
    entry: Option<Option<(u8, Vec<u8>)>>,
    changed: BTreeSet<Vec<u8>>,
    entry_changed: bool,
}

impl Graph {
    pub(super) fn new(v: &VectorIndex, place: Place, reads: bool) -> Self {
        Self {
            index: v.id,
            place,
            op: v.hnsw.metric.op(),
            m: v.hnsw.m,
            ef_construction: v.hnsw.ef_construction,
            reads,
            nodes: BTreeMap::new(),
            entry: None,
            changed: BTreeSet::new(),
            entry_changed: false,
        }
    }

    fn distance(&self, a: &[f32], b: &[f32]) -> Distance {
        match measure(self.op, a, b) {
            Some(d) if !d.is_nan() => Distance(d),
            _ => Distance(f64::INFINITY),
        }
    }

    /// How many links a node keeps on a level.
    fn cap(&self, level: usize) -> usize {
        let m = usize::from(self.m);
        if level == 0 { m.saturating_mul(2) } else { m }
    }

    fn set(&mut self, row: &[u8], node: Option<Node>) {
        self.nodes.insert(row.to_vec(), node);
        self.changed.insert(row.to_vec());
    }
}

/// The row's key after its table's number, and its vector if the index has
/// it: pgvector leaves out nulls, and zero vectors from cosine indexes.
pub(super) fn indexed(t: &TableInfo, v: &VectorIndex, row: &Row) -> Option<(Vec<u8>, Vec<f32>)> {
    let Some(Value::Vector(x)) = row.get(v.column) else {
        return None;
    };
    let x = x.get();
    if v.hnsw.metric == kontor_ir::Metric::Cosine && x.iter().all(|e| *e == 0.0) {
        return None;
    }
    let key = kontor_query::write_row(t, row).0;
    let rest = key.get(4..)?.to_vec();
    Some((rest, x.to_vec()))
}

impl<S, N, B, E> Database<S, N, B, E>
where
    S: CipherSuite,
    N: NodeApi<S>,
    B: BlockStore,
    E: Entropy,
{
    async fn node(&mut self, g: &mut Graph, row: &[u8]) -> Result<Option<Node>, DbError> {
        if let Some(n) = g.nodes.get(row) {
            return Ok(n.clone());
        }
        let key = node_key(g.index, row);
        let found = self.raw(g.place, &key, None, g.reads).await?;
        let n = match found.get(&key) {
            Some(v) => Some(Node::decode(v).ok_or(KvError::Corrupt)?),
            None => None,
        };
        g.nodes.insert(row.to_vec(), n.clone());
        Ok(n)
    }

    async fn entry(&mut self, g: &mut Graph) -> Result<Option<(u8, Vec<u8>)>, DbError> {
        if let Some(e) = &g.entry {
            return Ok(e.clone());
        }
        let key = entry_key(g.index);
        let found = self.raw(g.place, &key, None, g.reads).await?;
        let e = match found.get(&key).map(|v| v.split_first()) {
            Some(Some((level, row))) if *level <= TOP => Some((*level, row.to_vec())),
            Some(_) => return Err(KvError::Corrupt.into()),
            None => None,
        };
        g.entry = Some(e.clone());
        Ok(e)
    }

    /// The `ef` nodes nearest `q` on `level` that a walk from `from` finds,
    /// nearest first.
    async fn walk(
        &mut self,
        g: &mut Graph,
        q: &[f32],
        from: Vec<(Distance, Vec<u8>)>,
        ef: usize,
        level: usize,
    ) -> Result<Vec<(Distance, Vec<u8>)>, DbError> {
        let mut seen: BTreeSet<Vec<u8>> = from.iter().map(|(_, k)| k.clone()).collect();
        let mut next: BTreeSet<(Distance, Vec<u8>)> = from.iter().cloned().collect();
        let mut found = next.clone();
        while let Some((d, at)) = next.pop_first() {
            if found.len() >= ef && found.last().is_some_and(|(worst, _)| d > *worst) {
                break;
            }
            let Some(node) = self.node(g, &at).await? else {
                continue;
            };
            for k in node.links.get(level).into_iter().flatten() {
                if !seen.insert(k.clone()) {
                    continue;
                }
                let Some(n) = self.node(g, k).await? else {
                    continue;
                };
                let d = g.distance(q, &n.vector);
                let closer = found.last().is_none_or(|(worst, _)| d < *worst);
                if found.len() < ef || closer {
                    next.insert((d, k.clone()));
                    found.insert((d, k.clone()));
                    if found.len() > ef {
                        found.pop_last();
                    }
                }
            }
        }
        Ok(found.into_iter().collect())
    }

    /// The nodes to start from on `level`, walking down from the top.
    async fn descend(
        &mut self,
        g: &mut Graph,
        q: &[f32],
        level: usize,
    ) -> Result<Option<Vec<(Distance, Vec<u8>)>>, DbError> {
        let Some((top, start)) = self.entry(g).await? else {
            return Ok(None);
        };
        let Some(n) = self.node(g, &start).await? else {
            return Ok(None);
        };
        let mut near = vec![(g.distance(q, &n.vector), start)];
        let mut l = usize::from(top);
        while l > level {
            near = self.walk(g, q, near, 1, l).await?;
            l = l.saturating_sub(1);
        }
        Ok(Some(near))
    }

    /// Keeps the `cap` links of `of` nearest it.
    async fn prune(
        &mut self,
        g: &mut Graph,
        of: &[f32],
        links: Vec<Vec<u8>>,
        cap: usize,
    ) -> Result<Vec<Vec<u8>>, DbError> {
        if links.len() <= cap {
            return Ok(links);
        }
        let mut scored = Vec::new();
        for k in links {
            if let Some(n) = self.node(g, &k).await? {
                scored.push((g.distance(of, &n.vector), k));
            }
        }
        scored.sort();
        scored.truncate(cap);
        Ok(scored.into_iter().map(|(_, k)| k).collect())
    }

    /// Adds a row's vector.
    pub(super) async fn add_vector(
        &mut self,
        g: &mut Graph,
        row: &[u8],
        vector: Vec<f32>,
    ) -> Result<(), DbError> {
        // A writer added it while an index was being filled.
        if self.node(g, row).await?.is_some() {
            return Ok(());
        }
        let level = level_of(row, g.m);
        let mut me = Node {
            level,
            vector,
            links: vec![Vec::new(); usize::from(level).saturating_add(1)],
        };
        let top = self.entry(g).await?.map(|(top, _)| top);
        let start = match top {
            Some(top) => {
                let from = usize::from(level.min(top));
                self.descend(g, &me.vector, from).await?
            }
            None => None,
        };
        // A graph whose start is gone starts again from this node.
        let fresh = start.is_none();
        if let Some(mut near) = start {
            let mut l = usize::from(level.min(top.unwrap_or(0)));
            loop {
                let ef = usize::from(g.ef_construction);
                let found = self.walk(g, &me.vector, near, ef, l).await?;
                let cap = g.cap(l);
                let chosen: Vec<Vec<u8>> = found
                    .iter()
                    .filter(|(_, k)| k.as_slice() != row)
                    .take(cap)
                    .map(|(_, k)| k.clone())
                    .collect();
                // Not yet stored, so pruning sees it.
                g.set(row, Some(me.clone()));
                for k in &chosen {
                    let Some(mut n) = self.node(g, k).await? else {
                        continue;
                    };
                    let Some(links) = n.links.get(l) else {
                        continue;
                    };
                    let mut links = links.clone();
                    if !links.iter().any(|x| x.as_slice() == row) {
                        links.push(row.to_vec());
                    }
                    let links = self.prune(g, &n.vector.clone(), links, cap).await?;
                    if let Some(at) = n.links.get_mut(l) {
                        *at = links;
                    }
                    g.set(k, Some(n));
                }
                if let Some(at) = me.links.get_mut(l) {
                    *at = chosen;
                }
                near = found;
                if l == 0 {
                    break;
                }
                l = l.saturating_sub(1);
            }
        }
        g.set(row, Some(me));
        if fresh || top.is_some_and(|top| level > top) {
            g.entry = Some(Some((level, row.to_vec())));
            g.entry_changed = true;
        }
        Ok(())
    }

    /// Takes a row's vector out, linking its neighbours to each other.
    pub(super) async fn remove_vector(&mut self, g: &mut Graph, row: &[u8]) -> Result<(), DbError> {
        let Some(me) = self.node(g, row).await? else {
            return Ok(());
        };
        g.set(row, None);
        for (l, links) in me.links.iter().enumerate() {
            let cap = g.cap(l);
            for k in links {
                let Some(mut n) = self.node(g, k).await? else {
                    continue;
                };
                let Some(theirs) = n.links.get(l) else {
                    continue;
                };
                let mut theirs: Vec<Vec<u8>> = theirs
                    .iter()
                    .filter(|x| x.as_slice() != row)
                    .cloned()
                    .collect();
                for c in links {
                    if c != k && !theirs.contains(c) {
                        theirs.push(c.clone());
                    }
                }
                let theirs = self.prune(g, &n.vector.clone(), theirs, cap).await?;
                if let Some(at) = n.links.get_mut(l) {
                    *at = theirs;
                }
                g.set(k, Some(n));
            }
        }
        if self.entry(g).await?.is_some_and(|(_, e)| e == row) {
            // Start from the highest of its neighbours, or any node.
            let mut best: Option<(u8, Vec<u8>)> = None;
            for k in me.links.iter().rev().flatten() {
                if let Some(n) = self.node(g, k).await?
                    && best.as_ref().is_none_or(|(l, _)| n.level > *l)
                {
                    best = Some((n.level, k.clone()));
                }
            }
            if best.is_none() {
                let lo = node_key(g.index, &[]);
                let hi: Vec<u8> = node_key(g.index, &[]).into_iter().chain([0xff]).collect();
                for k in self
                    .raw(g.place, &lo, Some(&hi), g.reads)
                    .await?
                    .into_keys()
                {
                    let Some(rest) = k.get(lo.len()..) else {
                        continue;
                    };
                    if let Some(n) = self.node(g, rest).await? {
                        best = Some((n.level, rest.to_vec()));
                        break;
                    }
                }
            }
            g.entry = Some(best);
            g.entry_changed = true;
        }
        Ok(())
    }

    /// The rows whose vectors the graph finds nearest `q`: `count` at most,
    /// nearest first.
    pub(super) async fn nearest(
        &mut self,
        g: &mut Graph,
        q: &[f32],
        count: usize,
    ) -> Result<Vec<Vec<u8>>, DbError> {
        let Some(near) = self.descend(g, q, 0).await? else {
            return Ok(Vec::new());
        };
        let found = self.walk(g, q, near, count, 0).await?;
        Ok(found.into_iter().map(|(_, k)| k).collect())
    }

    /// Writes what changed in the transaction.
    pub(super) fn store_graph(&mut self, g: Graph) -> Result<(), DbError> {
        let (_, txn) = self.enter(g.place)?;
        for k in &g.changed {
            let key = node_key(g.index, k);
            match g.nodes.get(k) {
                Some(Some(n)) => txn.write(Op::Put {
                    key,
                    value: n.encode(),
                    subject: None,
                }),
                _ => txn.write(Op::Delete { key, subject: None }),
            }
        }
        if g.entry_changed {
            let key = entry_key(g.index);
            match g.entry.flatten() {
                Some((level, row)) => {
                    let mut value = vec![level];
                    value.extend(row);
                    txn.write(Op::Put {
                        key,
                        value,
                        subject: None,
                    });
                }
                None => txn.write(Op::Delete { key, subject: None }),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn nodes_read_back() {
        let n = Node {
            level: 2,
            vector: vec![1.0, -0.5, 3.25],
            links: vec![vec![vec![1, 2], vec![]], vec![vec![9; 300]], vec![]],
        };
        let back = Node::decode(&n.encode()).unwrap();
        assert_eq!(back.level, 2);
        assert_eq!(back.vector, n.vector);
        assert_eq!(back.links, n.links);
        let mut longer = n.encode();
        longer.push(0);
        assert!(Node::decode(&longer).is_none());
    }

    #[test]
    fn levels_thin_out() {
        let mut at = [0usize; 4];
        for i in 0u32..16_000 {
            let l = usize::from(level_of(&i.to_be_bytes(), 16)).min(3);
            if let Some(n) = at.get_mut(l) {
                *n = n.saturating_add(1);
            }
        }
        // About 1 in 16 rises a level.
        assert!((800..1200).contains(&at[1]), "{at:?}");
        assert!(at[2] < 150, "{at:?}");
    }
}
