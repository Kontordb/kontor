//! Tiled transparency logs ([C2SP tlog-tiles][t]), and proofs read from
//! their tiles.
//!
//! A tile holds the hashes of up to 256 complete subtrees of one height: on
//! level `l`, of height `8 l`. Entries come in bundles of up to 256. A
//! client reads what it needs from the tiles, and trusts nothing it read
//! until the hashes it computed from them give the root of a checkpoint it
//! checked.
//!
//! [t]: https://c2sp.org/tlog-tiles

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use kontor_caps::IoError;

use crate::note::Checkpoint;
use crate::tree::{Hash, Tree, leaf, node, split};

/// Hashes in a full tile, and entries in a full bundle.
pub const WIDTH: u64 = 256;

/// How much higher each level of tiles is.
const HEIGHT: u32 = 8;

/// The path of something a tiled log serves.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Path {
    /// `checkpoint`.
    Checkpoint,
    /// `tile/<level>/<index>[.p/<width>]`.
    Tile {
        /// Its level.
        level: u8,
        /// Which tile of the level.
        index: u64,
        /// How many hashes it holds.
        width: u64,
    },
    /// `tile/entries/<index>[.p/<width>]`.
    Entries {
        /// Which bundle.
        index: u64,
        /// How many entries it holds.
        width: u64,
    },
}

/// `index` in groups of three digits, all but the last after an `x`.
fn number(index: u64) -> String {
    let mut groups = Vec::new();
    let mut n = index;
    loop {
        groups.push(n % 1000);
        n /= 1000;
        if n == 0 {
            break;
        }
    }
    let last = groups.len().saturating_sub(1);
    let parts: Vec<String> = groups
        .iter()
        .rev()
        .enumerate()
        .map(|(i, g)| {
            if i == last {
                format!("{g:03}")
            } else {
                format!("x{g:03}")
            }
        })
        .collect();
    parts.join("/")
}

impl Path {
    /// How it is written.
    pub fn text(&self) -> String {
        let partial = |width: u64| {
            if width == WIDTH {
                String::new()
            } else {
                format!(".p/{width}")
            }
        };
        match *self {
            Self::Checkpoint => "checkpoint".into(),
            Self::Tile {
                level,
                index,
                width,
            } => format!("tile/{level}/{}{}", number(index), partial(width)),
            Self::Entries { index, width } => {
                format!("tile/entries/{}{}", number(index), partial(width))
            }
        }
    }

    /// Reads a path, which must be written as [`text`](Self::text) writes it.
    pub fn parse(text: &str) -> Option<Self> {
        if text == "checkpoint" {
            return Some(Self::Checkpoint);
        }
        let rest = text.strip_prefix("tile/")?;
        let (level, rest) = rest.split_once('/')?;
        let (index, width) = match rest.split_once(".p/") {
            Some((index, width)) => (index, width.parse().ok()?),
            None => (rest, WIDTH),
        };
        let mut n: u64 = 0;
        for group in index.split('/') {
            let digits = group.strip_prefix('x').unwrap_or(group);
            n = n.checked_mul(1000)?.checked_add(digits.parse().ok()?)?;
        }
        let path = if level == "entries" {
            Self::Entries { index: n, width }
        } else {
            Self::Tile {
                level: level.parse().ok()?,
                index: n,
                width,
            }
        };
        let fits = (1..=WIDTH).contains(&width);
        (fits && path.text() == text).then_some(path)
    }
}

/// How many hashes a tile on `level` holds, in a tree of `size` leaves: zero
/// past the end.
fn tile_width(level: u8, index: u64, size: u64) -> u64 {
    let on_level = size
        .checked_shr(HEIGHT.saturating_mul(level.into()))
        .unwrap_or(0);
    on_level
        .saturating_sub(index.saturating_mul(WIDTH))
        .min(WIDTH)
}

/// A tile of `tree`, if it has the hashes.
pub fn tile(tree: &Tree, level: u8, index: u64, width: u64) -> Option<Vec<u8>> {
    if width == 0 || width > tile_width(level, index, tree.size()) {
        return None;
    }
    let height = HEIGHT.checked_mul(level.into())?;
    tree.hashes(height, index.checked_mul(WIDTH)?, width)
}

/// Entries one after the other, each after its length in two bytes.
pub fn bundle(entries: &[Vec<u8>]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for e in entries {
        out.extend(u16::try_from(e.len()).ok()?.to_be_bytes());
        out.extend(e);
    }
    Some(out)
}

/// The entries of a bundle.
pub fn unbundle(mut b: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let (n, rest) = b.split_at_checked(2)?;
        let n = usize::from(u16::from_be_bytes(n.try_into().ok()?));
        let (e, rest) = rest.split_at_checked(n)?;
        out.push(e.to_vec());
        b = rest;
    }
    Some(out)
}

/// Fetches what a tiled log serves.
pub trait Tiles {
    /// The bytes at `path`, written as [`Path::text`] writes it.
    async fn fetch(&mut self, path: &str) -> Result<Vec<u8>, IoError>;
}

/// The subtree hashes a proof needs, as ranges of leaves, nearest the leaf
/// first (RFC 9162 §2.1.3.1).
fn path_ranges(index: u64, size: u64) -> Vec<(u64, u64)> {
    let (mut lo, mut hi) = (0u64, size);
    let mut out = Vec::new();
    while hi.saturating_sub(lo) > 1 {
        let Some(k) = split(hi.saturating_sub(lo)) else {
            break;
        };
        let mid = lo.saturating_add(k);
        if index < mid {
            out.push((mid, hi));
            hi = mid;
        } else {
            out.push((lo, mid));
            lo = mid;
        }
    }
    out.reverse();
    out
}

/// The ranges of a proof that a tree of `size` leaves extends the one of
/// its first `old` (RFC 6962 §2.1.2), as [`Tree::proof`] orders them.
fn consistency_ranges(old: u64, size: u64) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    if old == 0 || old >= size {
        return out;
    }
    let (mut from, mut to, mut left, mut whole) = (0u64, size, old, true);
    while left < to.saturating_sub(from) {
        let Some(k) = split(to.saturating_sub(from)) else {
            break;
        };
        let mid = from.saturating_add(k);
        if left <= k {
            out.push((mid, to));
            to = mid;
        } else {
            out.push((from, mid));
            from = mid;
            left = left.saturating_sub(k);
            whole = false;
        }
    }
    if !whole {
        out.push((from, to));
    }
    out.reverse();
    out
}

/// Whether `proof` shows that the leaf with hash `hash` is the `index`th of
/// the tree of `size` leaves with root `root` (RFC 9162 §2.1.3.2).
pub fn includes(index: u64, size: u64, hash: &Hash, proof: &[Hash], root: &Hash) -> bool {
    if index >= size {
        return false;
    }
    let (mut f, mut s) = (index, size.saturating_sub(1));
    let mut r = *hash;
    for p in proof {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            r = node(p, &r);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            r = node(&r, p);
        }
        f >>= 1;
        s >>= 1;
    }
    s == 0 && r == *root
}

/// Reads proofs from a tiled log's tiles, keeping the tiles it read.
pub struct Reader<T> {
    tiles: T,
    cache: BTreeMap<String, Vec<u8>>,
}

impl<T: Tiles> Reader<T> {
    /// Reads from `tiles`.
    pub const fn new(tiles: T) -> Self {
        Self {
            tiles,
            cache: BTreeMap::new(),
        }
    }

    /// What it reads from.
    pub const fn tiles(&mut self) -> &mut T {
        &mut self.tiles
    }

    async fn get(&mut self, path: Path) -> Result<Vec<u8>, IoError> {
        let text = path.text();
        if let Some(b) = self.cache.get(&text) {
            return Ok(b.clone());
        }
        let b = self.tiles.fetch(&text).await?;
        self.cache.insert(text, b.clone());
        Ok(b)
    }

    /// The root of the complete subtree of `2^height` leaves from
    /// `index << height`, in a tree of `size`; none if a tile is malformed.
    async fn perfect(
        &mut self,
        size: u64,
        height: u32,
        index: u64,
    ) -> Result<Option<Hash>, IoError> {
        let level = height / HEIGHT;
        let up = height % HEIGHT;
        let Ok(level) = u8::try_from(level) else {
            return Ok(None);
        };
        let first = index.checked_shl(up).unwrap_or(u64::MAX);
        let tile_index = first / WIDTH;
        let width = tile_width(level, tile_index, size);
        let count = 1u64.checked_shl(up).unwrap_or(0);
        let at = first % WIDTH;
        if at.saturating_add(count) > width {
            return Ok(None);
        }
        let path = Path::Tile {
            level,
            index: tile_index,
            width,
        };
        let tile = self.get(path).await?;
        if u64::try_from(tile.len()).ok() != width.checked_mul(32) {
            return Ok(None);
        }
        let mut hashes: Vec<Hash> = tile
            .as_chunks::<32>()
            .0
            .iter()
            .skip(usize::try_from(at).unwrap_or(usize::MAX))
            .take(usize::try_from(count).unwrap_or(0))
            .copied()
            .collect();
        while hashes.len() > 1 {
            hashes = hashes
                .chunks(2)
                .map(|p| match p {
                    [l, r] => node(l, r),
                    [l] => *l,
                    _ => [0; 32],
                })
                .collect();
        }
        Ok(hashes.first().copied())
    }

    /// The root over leaves `lo..hi` of a tree of `size`, made of complete
    /// subtrees from the left as RFC 6962 splits it.
    async fn range(&mut self, size: u64, lo: u64, hi: u64) -> Result<Option<Hash>, IoError> {
        let mut parts = Vec::new();
        let mut from = lo;
        while from < hi {
            let n = hi.saturating_sub(from);
            let k = if n.is_power_of_two() {
                n
            } else {
                split(n).unwrap_or(1)
            };
            let height = k.trailing_zeros();
            if !from.is_multiple_of(k) {
                return Ok(None);
            }
            match self.perfect(size, height, from >> height).await? {
                Some(h) => parts.push(h),
                None => return Ok(None),
            }
            from = from.saturating_add(k);
        }
        let mut parts = parts.into_iter().rev();
        let Some(mut h) = parts.next() else {
            return Ok(None);
        };
        for p in parts {
            h = node(&p, &h);
        }
        Ok(Some(h))
    }

    async fn ranges(
        &mut self,
        size: u64,
        ranges: &[(u64, u64)],
    ) -> Result<Option<Vec<Hash>>, IoError> {
        let mut out = Vec::new();
        for (lo, hi) in ranges {
            match self.range(size, *lo, *hi).await? {
                Some(h) => out.push(h),
                None => return Ok(None),
            }
        }
        Ok(Some(out))
    }

    /// Whether `entry` is the `index`th of the log as of `checkpoint`, which
    /// the caller has checked is signed.
    pub async fn included(
        &mut self,
        checkpoint: &Checkpoint,
        index: u64,
        entry: &[u8],
    ) -> Result<bool, IoError> {
        let size = checkpoint.size;
        if index >= size {
            return Ok(false);
        }
        let Some(proof) = self.ranges(size, &path_ranges(index, size)).await? else {
            return Ok(false);
        };
        Ok(includes(
            index,
            size,
            &leaf(&[entry]),
            &proof,
            &checkpoint.root,
        ))
    }

    /// Whether the log as of `new` extends it as of `old`. The caller has
    /// checked that both are signed.
    pub async fn extends(&mut self, old: &Checkpoint, new: &Checkpoint) -> Result<bool, IoError> {
        if old.origin != new.origin || old.size > new.size {
            return Ok(false);
        }
        let ranges = consistency_ranges(old.size, new.size);
        let Some(proof) = self.ranges(new.size, &ranges).await? else {
            return Ok(false);
        };
        Ok(crate::tree::extends(
            old.size, &old.root, new.size, &new.root, &proof,
        ))
    }

    /// The `index`th entry of the log of `size` entries, as its bundle has
    /// it: check it with [`included`](Self::included).
    pub async fn entry(&mut self, size: u64, index: u64) -> Result<Option<Vec<u8>>, IoError> {
        if index >= size {
            return Ok(None);
        }
        let bundle = index / WIDTH;
        let width = size.saturating_sub(bundle.saturating_mul(WIDTH)).min(WIDTH);
        let b = self
            .get(Path::Entries {
                index: bundle,
                width,
            })
            .await?;
        let entries = unbundle(&b).filter(|e| u64::try_from(e.len()).ok() == Some(width));
        let at = usize::try_from(index % WIDTH).unwrap_or(usize::MAX);
        Ok(entries.and_then(|e| e.get(at).cloned()))
    }
}
