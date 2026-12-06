//! Compressed column pages of a time series' chunks.
//!
//! A page holds rows of one chunk, as their stored keys and values, by
//! column: times and integers as deltas of deltas, floats by XOR with the
//! one before (as Gorilla does), texts and bytes in a dictionary when they
//! repeat, booleans as bits, and nulls in a bitmap. Other values keep their
//! stored form. A page is made only if it reads back to the same bytes.
//!
//! A page's key is that of its chunk's start, then 0xFE, which no row's key
//! has there, then its number. It sorts among the rows of its chunk.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use kontor_ir::{Float, Type, Value};

use crate::catalog::TableInfo;
use crate::row::{key, read, write};

/// The byte after a chunk's start that says a key is a page's.
const PAGE: u8 = 0xFE;

/// The first version of the format.
const VERSION: u8 = 1;

/// The most rows a page holds.
pub const PAGE_ROWS: usize = 1024;

/// A row as it is stored: key and value.
pub type Stored = (Vec<u8>, Vec<u8>);

/// The value of a chunk's start in the time column, if it is a time series.
fn start(t: &TableInfo, chunk: i64) -> Option<Value> {
    let c = t.chunks?;
    let at = chunk.checked_mul(c.every)?;
    match t.schema.columns.get(c.column)?.ty {
        Type::Date => {
            let day = kontor_ir::value::DAY;
            (at.rem_euclid(day) == 0)
                .then(|| i32::try_from(at.div_euclid(day)).ok().map(Value::Date))?
        }
        Type::Timestamp => Some(Value::Timestamp(at)),
        Type::TimestampTz => Some(Value::TimestampTz(at)),
        _ => Some(Value::Int(at)),
    }
}

/// The first bytes of the keys of a chunk's pages.
pub fn pages(t: &TableInfo, chunk: i64) -> Option<Vec<u8>> {
    let mut k = key(t, [&start(t, chunk)?]);
    k.push(PAGE);
    Some(k)
}

/// The key of a chunk's page `n`.
pub fn page_key(t: &TableInfo, chunk: i64, n: u16) -> Option<Vec<u8>> {
    let mut k = pages(t, chunk)?;
    k.extend(n.to_be_bytes());
    Some(k)
}

/// The chunk of a key of the table's, a row's or a page's, and whether it
/// is a page's. None for a key that does not reach its time.
pub fn chunk_of(t: &TableInfo, k: &[u8]) -> Option<(i64, bool)> {
    let c = t.chunks?;
    let mut rest = k.strip_prefix(&t.id.to_be_bytes()[..])?;
    let v = read(&mut rest)?;
    Some((c.of(&v)?, rest.first() == Some(&PAGE)))
}

/// The page number of a page's key.
pub fn page_number(k: &[u8]) -> Option<u16> {
    let n = k.len().checked_sub(2)?;
    Some(u16::from_be_bytes(k.get(n..)?.try_into().ok()?))
}

/// Packs rows of one chunk into a page, if they read back the same.
pub fn pack(t: &TableInfo, rows: &[Stored]) -> Option<Vec<u8>> {
    let prefix = t.id.to_be_bytes();
    let mut keys: Vec<Vec<Value>> = Vec::with_capacity(rows.len());
    let mut values: Vec<Vec<Value>> = Vec::with_capacity(rows.len());
    for (k, v) in rows {
        keys.push(values_of(k.strip_prefix(&prefix[..])?)?);
        values.push(values_of(v)?);
    }
    let width = keys.first().map_or(0, Vec::len);
    if keys.iter().any(|k| k.len() != width) {
        return None;
    }
    let mut out = vec![VERSION];
    varint(&mut out, u64::try_from(rows.len()).ok()?);
    varint(&mut out, u64::try_from(width).ok()?);
    let lengths: Vec<Value> = values
        .iter()
        .map(|v| i64::try_from(v.len()).ok().map(Value::Int))
        .collect::<Option<_>>()?;
    column(&mut out, &lengths.iter().collect::<Vec<_>>());
    let most = values.iter().map(Vec::len).max().unwrap_or(0);
    for j in 0..width {
        let col: Vec<&Value> = keys.iter().filter_map(|k| k.get(j)).collect();
        column(&mut out, &col);
    }
    for j in 0..most {
        let col: Vec<&Value> = values.iter().filter_map(|v| v.get(j)).collect();
        column(&mut out, &col);
    }
    (unpack(t, &out).ok()?.as_slice() == rows).then_some(out)
}

/// The rows of a page.
pub fn unpack(t: &TableInfo, page: &[u8]) -> Result<Vec<Stored>, crate::QueryError> {
    let bad = crate::QueryError::Corrupt;
    let mut r = page;
    let [VERSION, rest @ ..] = r else {
        return Err(bad);
    };
    r = rest;
    let n = usize::try_from(read_varint(&mut r).ok_or(bad.clone())?).map_err(|_| bad.clone())?;
    let width =
        usize::try_from(read_varint(&mut r).ok_or(bad.clone())?).map_err(|_| bad.clone())?;
    if n > PAGE_ROWS || width > 64 {
        return Err(bad);
    }
    let lengths = read_column(&mut r, n).ok_or(bad.clone())?;
    let lengths: Vec<usize> = lengths
        .iter()
        .map(|v| match v {
            Value::Int(l) => usize::try_from(*l).ok().filter(|l| *l <= 4096),
            _ => None,
        })
        .collect::<Option<_>>()
        .ok_or(bad.clone())?;
    let mut keys: Vec<Vec<u8>> = (0..n).map(|_| t.id.to_be_bytes().to_vec()).collect();
    for _ in 0..width {
        let col = read_column(&mut r, n).ok_or(bad.clone())?;
        for (k, v) in keys.iter_mut().zip(&col) {
            write(k, v);
        }
    }
    let mut values: Vec<Vec<u8>> = (0..n).map(|_| Vec::new()).collect();
    let most = lengths.iter().copied().max().unwrap_or(0);
    for j in 0..most {
        let rows: Vec<usize> = (0..n)
            .filter(|i| lengths.get(*i).is_some_and(|l| *l > j))
            .collect();
        let col = read_column(&mut r, rows.len()).ok_or(bad.clone())?;
        for (i, v) in rows.iter().zip(&col) {
            write(values.get_mut(*i).ok_or(bad.clone())?, v);
        }
    }
    if !r.is_empty() {
        return Err(bad);
    }
    Ok(keys.into_iter().zip(values).collect())
}

/// The values of a stored key's or value's bytes.
fn values_of(mut b: &[u8]) -> Option<Vec<Value>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        out.push(read(&mut b)?);
    }
    Some(out)
}

fn varint(out: &mut Vec<u8>, mut n: u64) {
    loop {
        let low = u8::try_from(n & 0x7f).unwrap_or(0);
        n = n.checked_shr(7).unwrap_or(0);
        if n == 0 {
            out.push(low);
            return;
        }
        out.push(low | 0x80);
    }
}

fn wide_varint(out: &mut Vec<u8>, mut n: u128) {
    loop {
        let low = u8::try_from(n & 0x7f).unwrap_or(0);
        n = n.checked_shr(7).unwrap_or(0);
        if n == 0 {
            out.push(low);
            return;
        }
        out.push(low | 0x80);
    }
}

fn read_wide_varint(r: &mut &[u8]) -> Option<u128> {
    let mut n = 0u128;
    for shift in (0..128).step_by(7) {
        let (&b, rest) = r.split_first()?;
        *r = rest;
        n |= u128::from(b & 0x7f).checked_shl(shift)?;
        if b & 0x80 == 0 {
            return Some(n);
        }
    }
    None
}

fn read_varint(r: &mut &[u8]) -> Option<u64> {
    let mut n = 0u64;
    for shift in (0..64).step_by(7) {
        let (&b, rest) = r.split_first()?;
        *r = rest;
        n |= u64::from(b & 0x7f).checked_shl(shift)?;
        if b & 0x80 == 0 {
            return Some(n);
        }
    }
    None
}

const fn zigzag(n: i64) -> u64 {
    n.wrapping_shl(1).cast_unsigned() ^ n.wrapping_shr(63).cast_unsigned()
}

const fn unzigzag(n: u64) -> i64 {
    n.wrapping_shr(1).cast_signed() ^ (n & 1).cast_signed().wrapping_neg()
}

/// How a column is kept.
mod form {
    /// Every value has this tag, kept as the tag's own encoding.
    pub const SAME: u8 = 0;
    /// Nulls, in a bitmap, and values with one tag.
    pub const NULLS: u8 = 1;
    /// Each value as it is stored.
    pub const PLAIN: u8 = 2;
}

/// The tag of a stored value.
fn tag(v: &Value) -> u8 {
    let mut b = Vec::new();
    write(&mut b, v);
    b.first().copied().unwrap_or(0)
}

fn column(out: &mut Vec<u8>, col: &[&Value]) {
    let tags: Vec<u8> = col.iter().map(|v| tag(v)).collect();
    let some: Vec<&Value> = col.iter().copied().filter(|v| **v != Value::Null).collect();
    let first = some.first().map_or(0, |v| tag(v));
    let one = some.iter().all(|v| tag(v) == first);
    if one && some.len() == col.len() && encodable(first) {
        out.extend([form::SAME, first]);
        values(out, first, &some);
    } else if one && encodable(first) {
        out.extend([form::NULLS, first]);
        let bits: Vec<bool> = tags.iter().map(|t| *t == 0).collect();
        bitmap(out, &bits);
        values(out, first, &some);
    } else {
        out.push(form::PLAIN);
        for v in col {
            write(out, v);
        }
    }
}

fn read_column(r: &mut &[u8], n: usize) -> Option<Vec<Value>> {
    let (&form, rest) = r.split_first()?;
    *r = rest;
    match form {
        form::SAME => {
            let (&t, rest) = r.split_first()?;
            *r = rest;
            read_values(r, t, n)
        }
        form::NULLS => {
            let (&t, rest) = r.split_first()?;
            *r = rest;
            let nulls = read_bitmap(r, n)?;
            let count = nulls.iter().filter(|b| !**b).count();
            let mut some = read_values(r, t, count)?.into_iter();
            nulls
                .iter()
                .map(|null| {
                    if *null {
                        Some(Value::Null)
                    } else {
                        some.next()
                    }
                })
                .collect()
        }
        form::PLAIN => (0..n).map(|_| read(r)).collect(),
        _ => None,
    }
}

/// Whether values of a tag have an encoding of their own.
const fn encodable(t: u8) -> bool {
    matches!(t, 1..=10)
}

/// The number of an integer or a time.
fn number(v: &Value) -> i64 {
    match v {
        Value::Int(n) | Value::Time(n) | Value::Timestamp(n) | Value::TimestampTz(n) => *n,
        Value::Date(d) => i64::from(*d),
        _ => 0,
    }
}

fn of_number(t: u8, n: i64) -> Option<Value> {
    Some(match t {
        2 => Value::Int(n),
        7 => Value::Date(i32::try_from(n).ok()?),
        8 => Value::Time(n),
        9 => Value::Timestamp(n),
        10 => Value::TimestampTz(n),
        _ => return None,
    })
}

fn values(out: &mut Vec<u8>, t: u8, vs: &[&Value]) {
    match t {
        1 => {
            let bits: Vec<bool> = vs.iter().map(|v| **v == Value::Bool(true)).collect();
            bitmap(out, &bits);
        }
        3 | 4 => {
            let bytes = |v: &Value| match v {
                Value::Text(s) => s.as_bytes().to_vec(),
                Value::Bytes(b) => b.clone(),
                _ => Vec::new(),
            };
            let all: Vec<Vec<u8>> = vs.iter().map(|v| bytes(v)).collect();
            let mut dict: BTreeMap<&[u8], u64> = BTreeMap::new();
            for b in &all {
                let next = u64::try_from(dict.len()).unwrap_or(u64::MAX);
                dict.entry(b.as_slice()).or_insert(next);
            }
            if dict.len().saturating_mul(2) <= all.len() {
                out.push(1);
                let mut words: Vec<(&[u8], u64)> = dict.iter().map(|(b, i)| (*b, *i)).collect();
                words.sort_by_key(|(_, i)| *i);
                varint(out, u64::try_from(words.len()).unwrap_or(0));
                for (w, _) in &words {
                    varint(out, u64::try_from(w.len()).unwrap_or(0));
                    out.extend_from_slice(w);
                }
                for b in &all {
                    varint(out, dict.get(b.as_slice()).copied().unwrap_or(0));
                }
            } else {
                out.push(0);
                for b in &all {
                    varint(out, u64::try_from(b.len()).unwrap_or(0));
                    out.extend_from_slice(b);
                }
            }
        }
        5 => {
            // Scales, then the numbers as deltas.
            let mut last = 0i128;
            for v in vs {
                let Value::Decimal(d) = v else { continue };
                out.push(d.scale());
                let m = d.mantissa();
                let delta = m.wrapping_sub(last);
                let z =
                    delta.wrapping_shl(1).cast_unsigned() ^ delta.wrapping_shr(127).cast_unsigned();
                wide_varint(out, z);
                last = m;
            }
        }
        6 => {
            let bits: Vec<u64> = vs
                .iter()
                .map(|v| match v {
                    Value::Float(x) => x.key(),
                    _ => 0,
                })
                .collect();
            xor(out, &bits);
        }
        _ => {
            // Deltas of deltas.
            let (mut last, mut delta) = (0i64, 0i64);
            for v in vs {
                let n = number(v);
                let d = n.wrapping_sub(last);
                varint(out, zigzag(d.wrapping_sub(delta)));
                (last, delta) = (n, d);
            }
        }
    }
}

fn read_values(r: &mut &[u8], t: u8, n: usize) -> Option<Vec<Value>> {
    match t {
        1 => Some(read_bitmap(r, n)?.into_iter().map(Value::Bool).collect()),
        3 | 4 => {
            let (&kind, rest) = r.split_first()?;
            *r = rest;
            let word = |r: &mut &[u8]| -> Option<Vec<u8>> {
                let len = usize::try_from(read_varint(r)?).ok()?;
                let (w, rest) = r.split_at_checked(len)?;
                *r = rest;
                Some(w.to_vec())
            };
            let all: Vec<Vec<u8>> = match kind {
                0 => (0..n).map(|_| word(r)).collect::<Option<_>>()?,
                1 => {
                    let size = usize::try_from(read_varint(r)?).ok()?;
                    if size > n {
                        return None;
                    }
                    let dict: Vec<Vec<u8>> = (0..size).map(|_| word(r)).collect::<Option<_>>()?;
                    (0..n)
                        .map(|_| {
                            let i = usize::try_from(read_varint(r)?).ok()?;
                            dict.get(i).cloned()
                        })
                        .collect::<Option<_>>()?
                }
                _ => return None,
            };
            all.into_iter()
                .map(|b| {
                    if t == 3 {
                        alloc::string::String::from_utf8(b).ok().map(Value::Text)
                    } else {
                        Some(Value::Bytes(b))
                    }
                })
                .collect()
        }
        5 => {
            let mut last = 0i128;
            (0..n)
                .map(|_| {
                    let (&scale, rest) = r.split_first()?;
                    *r = rest;
                    let z = read_wide_varint(r)?;
                    let delta =
                        z.wrapping_shr(1).cast_signed() ^ (z & 1).cast_signed().wrapping_neg();
                    last = last.wrapping_add(delta);
                    kontor_ir::Decimal::new(last, scale).map(Value::Decimal)
                })
                .collect()
        }
        6 => Some(
            read_xor(r, n)?
                .into_iter()
                .map(|k| Value::Float(Float::from_key(k)))
                .collect(),
        ),
        _ => {
            let (mut last, mut delta) = (0i64, 0i64);
            (0..n)
                .map(|_| {
                    delta = delta.wrapping_add(unzigzag(read_varint(r)?));
                    last = last.wrapping_add(delta);
                    of_number(t, last)
                })
                .collect()
        }
    }
}

fn bitmap(out: &mut Vec<u8>, bits: &[bool]) {
    for byte in bits.chunks(8) {
        let mut b = 0u8;
        for (i, bit) in byte.iter().enumerate() {
            if *bit {
                b |= 1u8.checked_shl(u32::try_from(i).unwrap_or(0)).unwrap_or(0);
            }
        }
        out.push(b);
    }
}

fn read_bitmap(r: &mut &[u8], n: usize) -> Option<Vec<bool>> {
    let bytes = n.div_ceil(8);
    let (b, rest) = r.split_at_checked(bytes)?;
    *r = rest;
    let bits = b
        .iter()
        .flat_map(|b| (0..8).map(move |i| (b.checked_shr(i).unwrap_or(0) & 1) == 1));
    Some(bits.take(n).collect())
}

/// Bits, written from the highest.
struct Bits {
    out: Vec<u8>,
    used: u32,
}

impl Bits {
    fn put(&mut self, value: u64, n: u32) {
        for i in (0..n).rev() {
            if self.used.is_multiple_of(8) {
                self.out.push(0);
            }
            let bit = value.checked_shr(i).unwrap_or(0) & 1;
            if let Some(last) = self.out.last_mut() {
                let at = 7u32.saturating_sub(self.used % 8);
                *last |= u8::try_from(bit).unwrap_or(0).checked_shl(at).unwrap_or(0);
            }
            self.used = self.used.wrapping_add(1);
        }
    }
}

struct BitReader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl BitReader<'_> {
    fn get(&mut self, n: u32) -> Option<u64> {
        let mut v = 0u64;
        for _ in 0..n {
            let byte = self.bytes.get(self.at.checked_div(8)?)?;
            let shift = 7u32.saturating_sub(u32::try_from(self.at % 8).ok()?);
            let bit = byte.checked_shr(shift)? & 1;
            v = v.checked_shl(1)? | u64::from(bit);
            self.at = self.at.checked_add(1)?;
        }
        Some(v)
    }
}

/// Floats as Gorilla keeps them: each XOR the one before, as zero, or by
/// the window of its meaningful bits, the last one's if it fits.
fn xor(out: &mut Vec<u8>, keys: &[u64]) {
    let mut bits = Bits {
        out: Vec::new(),
        used: 0,
    };
    let mut last = 0u64;
    let mut window: Option<(u32, u32)> = None;
    for (i, k) in keys.iter().enumerate() {
        if i == 0 {
            bits.put(*k, 64);
            last = *k;
            continue;
        }
        let x = *k ^ last;
        last = *k;
        if x == 0 {
            bits.put(0, 1);
            continue;
        }
        let (lead, trail) = (x.leading_zeros().min(31), x.trailing_zeros());
        match window {
            Some((l, t)) if lead >= l && trail >= t => {
                bits.put(0b10, 2);
                let len = 64u32.saturating_sub(l).saturating_sub(t);
                bits.put(x.checked_shr(t).unwrap_or(0), len);
            }
            _ => {
                let len = 64u32.saturating_sub(lead).saturating_sub(trail);
                bits.put(0b11, 2);
                bits.put(u64::from(lead), 5);
                // 1 to 64, as 0 to 63.
                bits.put(u64::from(len.saturating_sub(1)), 6);
                bits.put(x.checked_shr(trail).unwrap_or(0), len);
                window = Some((lead, trail));
            }
        }
    }
    varint(out, u64::try_from(bits.out.len()).unwrap_or(0));
    out.extend(bits.out);
}

fn read_xor(r: &mut &[u8], n: usize) -> Option<Vec<u64>> {
    let len = usize::try_from(read_varint(r)?).ok()?;
    let (bytes, rest) = r.split_at_checked(len)?;
    *r = rest;
    let mut bits = BitReader { bytes, at: 0 };
    let mut out = Vec::with_capacity(n);
    let mut last = 0u64;
    let mut window = (0u32, 0u32);
    for i in 0..n {
        if i == 0 {
            last = bits.get(64)?;
            out.push(last);
            continue;
        }
        if bits.get(1)? == 0 {
            out.push(last);
            continue;
        }
        if bits.get(1)? == 1 {
            let lead = u32::try_from(bits.get(5)?).ok()?;
            let len = u32::try_from(bits.get(6)?).ok()?.checked_add(1)?;
            let trail = 64u32.checked_sub(lead)?.checked_sub(len)?;
            window = (lead, trail);
        }
        let (l, t) = window;
        let len = 64u32.checked_sub(l)?.checked_sub(t)?;
        let x = bits.get(len)?.checked_shl(t).unwrap_or(0);
        last ^= x;
        out.push(last);
    }
    // Only the last byte's unused bits are left.
    (bits.at.div_ceil(8) == bytes.len()).then_some(out)
}
