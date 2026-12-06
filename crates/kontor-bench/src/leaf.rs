//! Leaf encoding experiments for Q-10.1 (spec doc 10 §7): key prefix
//! compression and the value inlining threshold.
//!
//! Sizes come from the real encoders: kontor-page's `Limits`,
//! `record_ct_len` and `LeafEntry::encoded_len`, with the engine's packing
//! rule (split pages filled to three quarters, D-219). The alternatives are
//! modelled on top of them:
//!
//! - **Prefix compression** stores each key (and each internal separator)
//!   as the length it shares with the previous one in the page, a `u16`,
//!   followed by the rest. The first key of a page is stored whole.
//! - **Out-of-line values** move an entry's ciphertext out of the leaf and
//!   leave a reference: the first chunk's page number, version and hash.
//!   Two layouts: each value in chunk pages of its own, or values packed
//!   into shared value pages (a value larger than a page spans several).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use kontor_caps::MonotonicClock;
use kontor_crypto::{DigestBytes, V1Chacha};
use kontor_host_std::SystemMonotonicClock;
use kontor_page::entry::{Ciphertext, Limits, Op, Record, RecordInput, TAG_LEN, record_ct_len};
use kontor_page::header::HEADER_LEN;
use kontor_page::tree::{LeafEntry, LeafValue, NODE_HEADER_LEN, Node, RecordAddr, child_len};
use kontor_sim::SimRng;
use kontor_types::{AuthorId, Epoch, PageIndex, PageSize, RecordIndex, Seq, Version};

use crate::{BenchError, ratio, write_table};

type S = V1Chacha;
/// The suite's digest (32 bytes).
type Digest = [u8; 32];

/// Rows per experiment.
const ROWS: usize = 100_000;

/// Leaf entry bytes besides key and ciphertext (kontor-page's
/// `LEAF_RECORD_FIXED`): key length 2, kind 1, address 38, position 8,
/// IV 32, ciphertext length 4. Checked against `encoded_len`.
const INLINE_FIXED: usize = 85;

/// The same entry with its ciphertext out of line: the IV and length stay,
/// and a chunk reference (page number 8, version 8, hash) replaces the
/// ciphertext.
const OUT_OF_LINE_FIXED: usize = INLINE_FIXED + 8 + 8 + 32;

/// Bytes added by prefix compression to each key: the shared length.
const PREFIX_LEN: usize = 2;

/// Key sets, sorted and unique.
#[derive(Clone, Copy)]
enum Keys {
    /// `user/` and a 12-digit counter (17 bytes).
    Counter,
    /// 16 random bytes, such as hashed identifiers.
    Hashed,
    /// `t` + 5-digit tenant + `/orders/` + 32 hex digits (46 bytes).
    Tenant,
    /// A path of four levels (44 bytes).
    Path,
}

impl Keys {
    const ALL: [Self; 4] = [Self::Counter, Self::Hashed, Self::Tenant, Self::Path];

    const fn name(self) -> &'static str {
        match self {
            Self::Counter => "counter (17 B)",
            Self::Hashed => "hashed (16 B)",
            Self::Tenant => "tenant/uuid (46 B)",
            Self::Path => "path (44 B)",
        }
    }

    fn generate(self, n: usize, rng: &mut SimRng) -> Result<Vec<Vec<u8>>, BenchError> {
        let mut keys = Vec::with_capacity(n);
        for i in 0..n {
            let k = match self {
                Self::Counter => alloc::format!("user/{i:012}").into_bytes(),
                Self::Hashed => {
                    let mut k = vec![0; 16];
                    rng.fill(&mut k);
                    k
                }
                Self::Tenant => {
                    let mut id = [0u8; 16];
                    rng.fill(&mut id);
                    let mut s = alloc::format!("t{:05}/orders/", i.checked_div(1000).unwrap_or(0));
                    for b in id {
                        write!(s, "{b:02x}").map_err(|_| BenchError::Format)?;
                    }
                    s.into_bytes()
                }
                Self::Path => {
                    let (o, p, d, r) = (
                        i.checked_div(20_000).unwrap_or(0),
                        i.checked_div(400).unwrap_or(0).checked_rem(50).unwrap_or(0),
                        i.checked_div(8).unwrap_or(0).checked_rem(50).unwrap_or(0),
                        i.checked_rem(8).unwrap_or(0),
                    );
                    alloc::format!("/org/{o:03}/proj/{p:04}/doc/{d:06}/rev/{r:04}").into_bytes()
                }
            };
            keys.push(k);
        }
        keys.sort();
        keys.dedup();
        Ok(keys)
    }
}

/// One row: its key and the length of its sealed entry (ciphertext and
/// tag, without the IV).
struct Row {
    key: Vec<u8>,
    ct: usize,
}

/// The sealed length of a record entry. Size classes are powers of two
/// capped at `max_outer` (D-183, D-211); a larger record, which today
/// cannot be stored, is padded to the next power of two. Equal to
/// `record_ct_len` where that accepts the record, which [`rows`] checks.
fn ct_len(key: usize, value: usize, path: usize, max_outer: usize) -> usize {
    // Record: op 1, key length 2, key, value length 4, value. Payload:
    // blind 32 and the record's length 4. Outer: subject flag 1, record
    // count and index 7, Merkle path.
    let record = 7usize.saturating_add(key).saturating_add(value);
    let outer = 1usize
        .saturating_add(7)
        .saturating_add(path.saturating_mul(Digest::LEN))
        .saturating_add(36)
        .saturating_add(record);
    let class = outer
        .max(128)
        .checked_next_power_of_two()
        .unwrap_or(usize::MAX);
    let class = if outer <= max_outer {
        class.min(max_outer)
    } else {
        class
    };
    class.saturating_add(TAG_LEN)
}

fn rows(
    keys: &[Vec<u8>],
    values: &dyn Fn(usize) -> usize,
    path: usize,
    limits: &Limits,
) -> Result<Vec<Row>, BenchError> {
    let path_digests = vec![Digest::ZERO; path];
    let blind = [0u8; 32];
    let mut out = Vec::with_capacity(keys.len());
    for (i, key) in keys.iter().enumerate() {
        let value = values(i);
        let model = ct_len(key.len(), value, path, limits.max_outer);
        let record = Record {
            op: Op::Put,
            key: key.clone(),
            value: vec![0; value],
        };
        let input = RecordInput::<S> {
            record: &record,
            blind: &blind,
            record_count: 1u16
                .checked_shl(u32::try_from(path).map_err(|_| BenchError::Model)?)
                .unwrap_or(u16::MAX),
            path: &path_digests,
            subject: None,
        };
        let ct = match record_ct_len(&input, limits) {
            Ok(real) if real == model => real,
            // Larger than a leaf can hold inline (D-211): only out of line.
            Err(_) if model > limits.max_outer.saturating_add(TAG_LEN) => model,
            _ => return Err(BenchError::Model),
        };
        out.push(Row {
            key: key.clone(),
            ct,
        });
    }
    Ok(out)
}

/// Checks [`INLINE_FIXED`] against the real encoder.
fn check_fixed(row: &Row) -> Result<(), BenchError> {
    let e = entry(row);
    let len = e.encoded_len().map_err(|_| BenchError::Model)?;
    if len
        == INLINE_FIXED
            .saturating_add(row.key.len())
            .saturating_add(row.ct)
    {
        Ok(())
    } else {
        Err(BenchError::Model)
    }
}

fn entry(row: &Row) -> LeafEntry {
    LeafEntry {
        key: row.key.clone(),
        value: LeafValue::Record {
            addr: RecordAddr {
                epoch: Epoch::ZERO,
                window: 0,
                author: AuthorId::from_bytes([1; 16]),
                seq: Seq::from_u64(1),
                page_index: PageIndex::from_u32(0),
                record_index: RecordIndex::from_u16(0),
            },
            position: Version::from_u64(1),
            sealed: Ciphertext {
                siv: [0; 32],
                ciphertext: vec![0; row.ct],
            },
        },
    }
}

fn shared(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b).take_while(|(x, y)| x == y).count()
}

/// Greedy packing as the engine does (one page if everything fits, else
/// three quarters per page), where an item's size may depend on the item
/// before it in the same page. Returns the first item of each page.
fn pack(n: usize, size: impl Fn(usize, bool) -> usize, cap: usize) -> Vec<usize> {
    let total = (0..n).fold(0usize, |t, i| t.saturating_add(size(i, i == 0)));
    if total <= cap {
        return vec![0];
    }
    let target = cap.saturating_mul(3).checked_div(4).unwrap_or(cap);
    let mut starts = vec![0];
    let mut used = 0usize;
    for i in 0..n {
        let first = starts.last() == Some(&i);
        let s = size(i, first);
        if !first && used.saturating_add(s) > target {
            starts.push(i);
            used = size(i, true);
        } else {
            used = used.saturating_add(s);
        }
    }
    starts
}

/// A tree's shape under one encoding.
#[derive(Default)]
struct Shape {
    leaves: usize,
    internal: usize,
    height: usize,
    /// Chunk pages, each value in pages of its own.
    chunks: usize,
    /// Value pages, values packed.
    packed: usize,
    /// Chunk pages read by a lookup of each row, summed.
    lookup_chunks: usize,
}

impl Shape {
    fn tree(&self) -> usize {
        self.leaves.saturating_add(self.internal)
    }
}

fn shape(rows: &[Row], limits: &Limits, prefix: bool, inline_max: usize) -> Shape {
    let cap = limits.tree_body.saturating_sub(NODE_HEADER_LEN);
    let chunk_cap = cap;
    let mut s = Shape::default();
    let leaf_len = |i: usize, first: bool| -> usize {
        let Some(r) = rows.get(i) else { return 0 };
        let base = if r.ct > inline_max {
            OUT_OF_LINE_FIXED.saturating_add(r.key.len())
        } else {
            INLINE_FIXED
                .saturating_add(r.key.len())
                .saturating_add(r.ct)
        };
        if !prefix {
            return base;
        }
        let saved = match (first, i.checked_sub(1).and_then(|j| rows.get(j))) {
            (false, Some(prev)) => shared(&prev.key, &r.key),
            _ => 0,
        };
        base.saturating_sub(saved).saturating_add(PREFIX_LEN)
    };
    let mut starts = pack(rows.len(), leaf_len, cap);
    s.leaves = starts.len();
    s.height = 1;
    let mut packed_bytes = 0usize;
    for r in rows {
        if r.ct > inline_max {
            let n = r.ct.div_ceil(chunk_cap);
            s.chunks = s.chunks.saturating_add(n);
            s.lookup_chunks = s.lookup_chunks.saturating_add(n);
            packed_bytes = packed_bytes.saturating_add(r.ct);
        }
    }
    s.packed = packed_bytes.div_ceil(chunk_cap);
    // Separators: each child's lowest key; the first is empty.
    let mut seps: Vec<Vec<u8>> = starts
        .iter()
        .enumerate()
        .map(|(c, &i)| {
            if c == 0 {
                Vec::new()
            } else {
                rows.get(i).map(|r| r.key.clone()).unwrap_or_default()
            }
        })
        .collect();
    while seps.len() > 1 {
        let sep_len = |i: usize, first: bool| -> usize {
            let Some(k) = seps.get(i) else { return 0 };
            let base = child_len::<Digest>(k);
            if !prefix {
                return base;
            }
            let saved = match (first, i.checked_sub(1).and_then(|j| seps.get(j))) {
                (false, Some(prev)) => shared(prev, k),
                _ => 0,
            };
            base.saturating_sub(saved).saturating_add(PREFIX_LEN)
        };
        starts = pack(seps.len(), sep_len, cap);
        s.internal = s.internal.saturating_add(starts.len());
        s.height = s.height.saturating_add(1);
        seps = starts
            .iter()
            .enumerate()
            .map(|(c, &i)| {
                if c == 0 {
                    Vec::new()
                } else {
                    seps.get(i).cloned().unwrap_or_default()
                }
            })
            .collect();
    }
    s
}

/// Logical bytes of the rows: keys and values as the application sees them.
fn logical(keys: &[Vec<u8>], values: &dyn Fn(usize) -> usize) -> usize {
    keys.iter().enumerate().fold(0usize, |t, (i, k)| {
        t.saturating_add(k.len()).saturating_add(values(i))
    })
}

const PAGE_SIZES: [PageSize; 3] = [PageSize::MIN, PageSize::DEFAULT, PageSize::MAX];

fn kib(p: PageSize) -> u32 {
    u32::try_from(p.to_bytes().to_u64().checked_div(1024).unwrap_or(0)).unwrap_or(0)
}

/// Experiment 1: key prefix compression, all values inline.
fn prefix_table(out: &mut String) -> Result<(), BenchError> {
    let mut rng = SimRng::from_seed(10);
    let mut table = vec![vec![
        "page".into(),
        "keys".into(),
        "value".into(),
        "records/txn".into(),
        "leaf B/row".into(),
        "leaves".into(),
        "leaves, prefix".into(),
        "saved".into(),
        "height".into(),
    ]];
    for keys in Keys::ALL {
        let ks = keys.generate(ROWS, &mut rng)?;
        for page in PAGE_SIZES {
            let limits = Limits::new(page).map_err(|_| BenchError::Model)?;
            for value in [16usize, 128, 1024] {
                for path in [0usize, 4] {
                    let rs = rows(&ks, &|_| value, path, &limits)?;
                    if let Some(r) = rs.first() {
                        check_fixed(r)?;
                    }
                    let plain = shape(&rs, &limits, false, usize::MAX);
                    let pre = shape(&rs, &limits, true, usize::MAX);
                    let per_row = rs.first().map_or(0, |r| {
                        INLINE_FIXED
                            .saturating_add(r.key.len())
                            .saturating_add(r.ct)
                    });
                    table.push(vec![
                        alloc::format!("{} KiB", kib(page)),
                        keys.name().into(),
                        alloc::format!("{value} B"),
                        alloc::format!(
                            "{}",
                            1u32.checked_shl(u32::try_from(path).unwrap_or(0))
                                .unwrap_or(0)
                        ),
                        alloc::format!("{per_row}"),
                        alloc::format!("{}", plain.leaves),
                        alloc::format!("{}", pre.leaves),
                        if pre.leaves > plain.leaves {
                            alloc::format!(
                                "-{}",
                                ratio(pre.leaves.saturating_sub(plain.leaves), plain.leaves)
                            )
                        } else {
                            ratio(plain.leaves.saturating_sub(pre.leaves), plain.leaves)
                        },
                        alloc::format!("{} / {}", plain.height, pre.height),
                    ]);
                }
            }
        }
    }
    writeln!(out, "## Key prefix compression\n").map_err(|_| BenchError::Format)?;
    writeln!(
        out,
        "{} rows per key set. Leaves are packed as the engine packs split \
         leaves. Height is without / with prefix compression.\n",
        ROWS
    )
    .map_err(|_| BenchError::Format)?;
    write_table(out, &table)
}

/// Value size mixes for the inlining experiment.
/// A named value size for each row index.
type Mix = (&'static str, fn(usize) -> usize);

fn mixes() -> [Mix; 4] {
    [
        ("256 B", |_| 256),
        ("2 KiB", |_| 2048),
        ("8 KiB", |_| 8192),
        ("mixed", |i| match i.checked_rem(100).unwrap_or(0) {
            0 => 12_000,
            1..=9 => 2000,
            _ => 100,
        }),
    ]
}

/// Experiment 2: the value inlining threshold.
fn inline_table(out: &mut String) -> Result<(), BenchError> {
    let mut rng = SimRng::from_seed(11);
    let ks = Keys::Tenant.generate(ROWS, &mut rng)?;
    let mut table = vec![vec![
        "page".into(),
        "values".into(),
        "out of line".into(),
        "pages".into(),
        "space".into(),
        "pages, packed".into(),
        "space, packed".into(),
        "pages per lookup".into(),
    ]];
    for page in PAGE_SIZES {
        let limits = Limits::new(page).map_err(|_| BenchError::Model)?;
        let page_bytes =
            usize::try_from(page.to_bytes().to_u64()).map_err(|_| BenchError::Model)?;
        for (name, values) in mixes() {
            let rs = rows(&ks, &values, 0, &limits)?;
            let logical = logical(&ks, &values);
            let space = |pages: usize| {
                let x100 = pages
                    .saturating_mul(page_bytes)
                    .saturating_mul(100)
                    .checked_div(logical)
                    .unwrap_or(0);
                alloc::format!(
                    "{}.{:02}x",
                    x100.checked_div(100).unwrap_or(0),
                    x100.checked_rem(100).unwrap_or(0)
                )
            };
            for (label, t) in [
                (
                    "only above the leaf limit",
                    limits.max_outer.saturating_add(TAG_LEN),
                ),
                ("above 4 KiB class", 4112),
                ("above 1 KiB class", 1040),
                ("above 256 B class", 272),
            ] {
                let s = shape(&rs, &limits, false, t);
                // A lookup reads the path to a leaf and the row's chunks.
                let lookup_x100 = s.height.saturating_mul(100).saturating_add(
                    s.lookup_chunks
                        .saturating_mul(100)
                        .checked_div(rs.len())
                        .unwrap_or(0),
                );
                let own = s.tree().saturating_add(s.chunks);
                let packed = s.tree().saturating_add(s.packed);
                table.push(vec![
                    alloc::format!("{} KiB", kib(page)),
                    name.into(),
                    label.into(),
                    alloc::format!("{own}"),
                    space(own),
                    alloc::format!("{packed}"),
                    space(packed),
                    alloc::format!(
                        "{}.{:02}",
                        lookup_x100.checked_div(100).unwrap_or(0),
                        lookup_x100.checked_rem(100).unwrap_or(0)
                    ),
                ]);
            }
        }
    }
    writeln!(out, "## Value inlining threshold\n").map_err(|_| BenchError::Format)?;
    writeln!(
        out,
        "{ROWS} rows, tenant/uuid keys, one record per transaction. A row \
         whose sealed entry is in a larger size class than the threshold keeps \
         its key, address and IV in the leaf and its ciphertext out of line, \
         either in chunk pages of its own or packed into shared value pages. \
         \"Only above the leaf limit\" is the current rule (D-211) plus chunk \
         pages (D-51) for what a leaf cannot hold. Space counts whole pages ({} B header \
         and tag included) against keys plus values. Mixed values: 90% \
         100 B, 9% 2000 B, 1% 12000 B.\n",
        HEADER_LEN.saturating_add(TAG_LEN)
    )
    .map_err(|_| BenchError::Format)?;
    write_table(out, &table)
}

/// Experiment 3: decode cost of a full leaf, and the extra work prefix
/// compression adds (rebuilding each key from the previous one).
fn decode_table(out: &mut String) -> Result<(), BenchError> {
    let clock = SystemMonotonicClock::new();
    let mut rng = SimRng::from_seed(12);
    let ks = Keys::Tenant.generate(ROWS, &mut rng)?;
    let mut table = vec![vec![
        "page".into(),
        "rows per leaf".into(),
        "decode".into(),
        "prefix rebuild".into(),
    ]];
    for page in PAGE_SIZES {
        let limits = Limits::new(page).map_err(|_| BenchError::Model)?;
        let rs = rows(&ks, &|_| 128, 0, &limits)?;
        let cap = limits.tree_body.saturating_sub(NODE_HEADER_LEN);
        let mut entries = Vec::new();
        let mut used = 0usize;
        for r in &rs {
            let len = INLINE_FIXED
                .saturating_add(r.key.len())
                .saturating_add(r.ct);
            if used.saturating_add(len) > cap {
                break;
            }
            used = used.saturating_add(len);
            entries.push(entry(r));
        }
        let n = entries.len();
        let keys: Vec<Vec<u8>> = entries.iter().map(|e| e.key.clone()).collect();
        let body = Node::<Digest>::Leaf(entries)
            .encode(limits.tree_body)
            .map_err(|_| BenchError::Model)?;
        let iters = 2000u32;
        let start = clock.now();
        let mut check = 0usize;
        for _ in 0..iters {
            let node = Node::<Digest>::decode(core::hint::black_box(&body))
                .map_err(|_| BenchError::Model)?;
            if let Node::Leaf(e) = node {
                check = check.wrapping_add(e.len());
            }
        }
        let decode = clock
            .now()
            .saturating_since(start)
            .to_nanos()
            .checked_div(u64::from(iters))
            .unwrap_or(0);
        // Prefix form of the same keys, and the work of restoring them.
        let coded: Vec<(usize, &[u8])> = keys
            .iter()
            .enumerate()
            .map(|(i, k)| {
                let s = i
                    .checked_sub(1)
                    .and_then(|j| keys.get(j))
                    .map_or(0, |p| shared(p, k));
                (s, k.get(s..).unwrap_or_default())
            })
            .collect();
        let start = clock.now();
        for _ in 0..iters {
            let mut prev: Vec<u8> = Vec::new();
            for (s, rest) in core::hint::black_box(&coded) {
                let mut k = Vec::with_capacity(s.saturating_add(rest.len()));
                k.extend_from_slice(prev.get(..*s).unwrap_or_default());
                k.extend_from_slice(rest);
                prev = k;
            }
            check = check.wrapping_add(prev.len());
        }
        let rebuild = clock
            .now()
            .saturating_since(start)
            .to_nanos()
            .checked_div(u64::from(iters))
            .unwrap_or(0);
        core::hint::black_box(check);
        table.push(vec![
            alloc::format!("{} KiB", kib(page)),
            alloc::format!("{n}"),
            alloc::format!("{:.1} us", micros(decode)),
            alloc::format!("{:.1} us", micros(rebuild)),
        ]);
    }
    writeln!(out, "## Decode cost\n").map_err(|_| BenchError::Format)?;
    writeln!(
        out,
        "A full leaf of tenant/uuid keys and 128-byte values: time to decode \
         the decrypted body, and the extra time prefix compression would add \
         to restore its keys.\n"
    )
    .map_err(|_| BenchError::Format)?;
    write_table(out, &table)
}

fn micros(nanos: u64) -> f64 {
    let whole = u32::try_from(nanos.checked_div(1000).unwrap_or(0)).unwrap_or(u32::MAX);
    let frac = u32::try_from(nanos.checked_rem(1000).unwrap_or(0)).unwrap_or(0);
    f64::from(whole) + f64::from(frac) / 1000.0
}

/// Runs the three experiments.
pub(crate) fn run() -> Result<String, BenchError> {
    let mut out = String::new();
    prefix_table(&mut out)?;
    inline_table(&mut out)?;
    decode_table(&mut out)?;
    Ok(out)
}
