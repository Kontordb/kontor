//! How rows are stored. Keys sort like their values.

use alloc::string::{String, ToString as _};
use alloc::vec::Vec;

use kontor_ir::value;
use kontor_ir::{Decimal, Float, Interval, Type, Value};

use crate::catalog::IndexKey;
use crate::plan::row_value;
use crate::{Catalog, IndexInfo, QueryError, Row, TableInfo};

/// What `v` becomes in a column of type `ty`, if it can go there.
pub(crate) fn fit(ty: &Type, v: Value) -> Result<Value, QueryError> {
    value::fit(v, ty).map_err(QueryError::from)
}

/// Whether a column of type `ty` holds `v` as it is.
pub(crate) fn fits(ty: &Type, v: &Value) -> bool {
    *v != Value::Null && value::fit(v.clone(), ty).as_ref() == Ok(v)
}

fn bytes(out: &mut Vec<u8>, b: &[u8]) {
    for b in b {
        out.push(*b);
        if *b == 0 {
            out.push(0xff);
        }
    }
    out.extend([0, 0]);
}

/// A number that sorts like its value: negative ones first.
fn signed(out: &mut Vec<u8>, n: i64) {
    out.extend((n ^ i64::MIN).to_be_bytes());
}

/// Writes a value so that the bytes sort as the values do.
pub(crate) fn write(out: &mut Vec<u8>, v: &Value) {
    match v {
        Value::Null => out.push(0),
        Value::Bool(b) => out.extend([1, u8::from(*b)]),
        Value::Int(n) => {
            out.push(2);
            signed(out, *n);
        }
        Value::Text(s) => {
            out.push(3);
            bytes(out, s.as_bytes());
        }
        Value::Bytes(b) => {
            out.push(4);
            bytes(out, b);
        }
        Value::Decimal(d) => {
            out.push(5);
            decimal(out, *d);
        }
        Value::Float(x) => {
            out.push(6);
            out.extend(x.key().to_be_bytes());
        }
        Value::Date(d) => {
            out.push(7);
            out.extend((d ^ i32::MIN).to_be_bytes());
        }
        Value::Time(t) => {
            out.push(8);
            signed(out, *t);
        }
        Value::Timestamp(t) => {
            out.push(9);
            signed(out, *t);
        }
        Value::TimestampTz(t) => {
            out.push(10);
            signed(out, *t);
        }
        Value::Interval(i) => {
            out.push(11);
            out.extend((i.length() ^ i128::MIN).to_be_bytes());
            out.extend((i.months ^ i32::MIN).to_be_bytes());
            out.extend((i.days ^ i32::MIN).to_be_bytes());
            signed(out, i.micros);
        }
        Value::Array(items) => {
            out.push(12);
            for v in items {
                out.push(1);
                write(out, v);
            }
            out.push(0);
        }
        // Never in a key either: its length and its floats' bits.
        Value::Vector(v) => {
            out.push(14);
            let n = u32::try_from(v.get().len()).unwrap_or(u32::MAX);
            out.extend(n.to_be_bytes());
            for x in v.get() {
                out.extend(x.to_bits().to_be_bytes());
            }
        }
        // Its text: JSON is never in a key, so its bytes need not sort.
        Value::Json(j) => {
            out.push(13);
            bytes(out, j.to_string().as_bytes());
        }
    }
}

/// A decimal: its sign, where the point is, its digits in pairs, and its
/// scale. Negative numbers have every byte but the scale inverted.
fn decimal(out: &mut Vec<u8>, d: Decimal) {
    let Some((neg, digits, exponent)) = d.digits() else {
        out.extend([2, d.scale()]);
        return;
    };
    let start = out.len();
    let exponent = i16::try_from(exponent).unwrap_or(0);
    out.extend((exponent ^ i16::MIN).to_be_bytes());
    for pair in digits.chunks(2) {
        let (a, b) = match pair {
            [a, b] => (*a, *b),
            [a] => (*a, 0),
            _ => (0, 0),
        };
        // 1 to 100, so that 0 can end them.
        out.push(a.saturating_mul(10).saturating_add(b).saturating_add(1));
    }
    out.push(0);
    if neg {
        for b in out.iter_mut().skip(start) {
            *b = !*b;
        }
        out.insert(start, 1);
    } else {
        out.insert(start, 3);
    }
    out.push(d.scale());
}

fn take<'a>(r: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (a, rest) = r.split_at_checked(n)?;
    *r = rest;
    Some(a)
}

fn chunk<const N: usize>(r: &mut &[u8]) -> Option<[u8; N]> {
    take(r, N)?.try_into().ok()
}

fn read_signed(r: &mut &[u8]) -> Option<i64> {
    Some(i64::from_be_bytes(chunk(r)?) ^ i64::MIN)
}

fn read_decimal(r: &mut &[u8]) -> Option<Decimal> {
    let start = *r;
    let [sign] = chunk(r)?;
    let d = match sign {
        2 => {
            let [scale] = chunk(r)?;
            Decimal::new(0, scale)?
        }
        1 | 3 => {
            let flip = |b: u8| if sign == 1 { !b } else { b };
            let e = chunk::<2>(r)?.map(flip);
            let exponent = i32::from(i16::from_be_bytes(e) ^ i16::MIN);
            let mut digits = Vec::new();
            loop {
                let [b] = chunk(r)?;
                match flip(b) {
                    0 => break,
                    b @ 1..=100 => {
                        let pair = b.saturating_sub(1);
                        digits.extend([pair / 10, pair % 10]);
                    }
                    _ => return None,
                }
            }
            while digits.last() == Some(&0) {
                digits.pop();
            }
            let [scale] = chunk(r)?;
            Decimal::from_digits(sign == 1, &digits, exponent, scale)?
        }
        _ => return None,
    };
    // One form for each number.
    let mut again = Vec::new();
    decimal(&mut again, d);
    let used = start.len().checked_sub(r.len())?;
    (start.get(..used) == Some(again.as_slice())).then_some(d)
}

pub(crate) fn read(r: &mut &[u8]) -> Option<Value> {
    let [tag] = chunk(r)?;
    let mut bytes = || {
        let mut out = Vec::new();
        loop {
            match *r {
                [0, 0, rest @ ..] => {
                    *r = rest;
                    return Some(out);
                }
                [0, 0xff, rest @ ..] => {
                    out.push(0);
                    *r = rest;
                }
                [b, rest @ ..] if *b != 0 => {
                    out.push(*b);
                    *r = rest;
                }
                _ => return None,
            }
        }
    };
    Some(match tag {
        0 => Value::Null,
        1 => {
            let [b] = chunk(r)?;
            Value::Bool(b != 0)
        }
        2 => Value::Int(read_signed(r)?),
        3 => Value::Text(String::from_utf8(bytes()?).ok()?),
        4 => Value::Bytes(bytes()?),
        5 => Value::Decimal(read_decimal(r)?),
        6 => Value::Float(Float::from_key(u64::from_be_bytes(chunk(r)?))),
        7 => Value::Date(i32::from_be_bytes(chunk(r)?) ^ i32::MIN),
        8 => Value::Time(read_signed(r)?),
        9 => Value::Timestamp(read_signed(r)?),
        10 => Value::TimestampTz(read_signed(r)?),
        11 => {
            let length: [u8; 16] = chunk(r)?;
            let months = i32::from_be_bytes(chunk(r)?) ^ i32::MIN;
            let days = i32::from_be_bytes(chunk(r)?) ^ i32::MIN;
            let micros = read_signed(r)?;
            let i = Interval {
                months,
                days,
                micros,
            };
            ((i.length() ^ i128::MIN).to_be_bytes() == length).then_some(Value::Interval(i))?
        }
        12 => {
            let mut items = Vec::new();
            loop {
                match chunk(r)? {
                    [0] => break,
                    [1] => items.push(read(r)?),
                    _ => return None,
                }
            }
            Value::Array(items)
        }
        13 => {
            let text = String::from_utf8(bytes()?).ok()?;
            let j = kontor_ir::Json::parse(&text).ok()?;
            // One form for each value.
            (j.to_string() == text).then_some(Value::Json(j))?
        }
        14 => {
            let n = usize::try_from(u32::from_be_bytes(chunk(r)?)).ok()?;
            if n > kontor_ir::value::MAX_DIMS {
                return None;
            }
            let x = (0..n).map(|_| Some(f32::from_bits(u32::from_be_bytes(chunk(r)?))));
            Value::Vector(kontor_ir::Vector::new(x.collect::<Option<_>>()?)?)
        }
        _ => return None,
    })
}

/// Where a table's rows with these first key values are stored.
pub fn key<'a>(t: &TableInfo, values: impl IntoIterator<Item = &'a Value>) -> Vec<u8> {
    let mut out = t.id.to_be_bytes().to_vec();
    for v in values {
        write(&mut out, v);
    }
    out
}

/// A row as it is stored: key and value. The value has the columns that
/// are not in the key, in the order they were added; a dropped column's
/// place keeps a null.
pub fn write_row(t: &TableInfo, row: &[Value]) -> (Vec<u8>, Vec<u8>) {
    let mut value = Vec::new();
    for slot in &t.slots {
        let v = slot.and_then(|i| row.get(i)).unwrap_or(&Value::Null);
        write(&mut value, v);
    }
    (key(t, t.key.iter().filter_map(|i| row.get(*i))), value)
}

/// Reads a row back. A row written before columns were added ends early:
/// those columns have the values they were added with.
pub fn read_row(t: &TableInfo, key: &[u8], value: &[u8]) -> Result<Row, QueryError> {
    let mut k = key
        .strip_prefix(&t.id.to_be_bytes())
        .ok_or(QueryError::Corrupt)?;
    let mut v = value;
    let mut row: Row = t.missing.clone();
    if row.len() != t.schema.columns.len() {
        return Err(QueryError::Corrupt);
    }
    for i in &t.key {
        let cell = row.get_mut(*i).ok_or(QueryError::Corrupt)?;
        *cell = read(&mut k).ok_or(QueryError::Corrupt)?;
    }
    for slot in &t.slots {
        if v.is_empty() {
            break;
        }
        let value = read(&mut v).ok_or(QueryError::Corrupt)?;
        if let Some(i) = slot {
            *row.get_mut(*i).ok_or(QueryError::Corrupt)? = value;
        }
    }
    if k.is_empty() && v.is_empty() {
        Ok(row)
    } else {
        Err(QueryError::Corrupt)
    }
}

/// The entry for a row in an index: its key and value. The key has the
/// indexed values and then the primary key, so that rows with the same
/// values have entries of their own. In a unique index, where none of the
/// values is null, the key has only the values, so that a second row with
/// them collides with the first, and the value has the row's key.
///
/// An index that computes values fails where computing them does.
pub fn index_entry(
    catalog: &Catalog,
    t: &TableInfo,
    ix: &IndexInfo,
    row: &[Value],
) -> Result<(Vec<u8>, Vec<u8>), QueryError> {
    let values = index_values(catalog, t, ix, row)?;
    let mut out = index_key(ix, &values);
    let pk = t.key.iter().filter_map(|i| row.get(*i));
    if ix.unique && !values.contains(&Value::Null) {
        return Ok((out, key(t, pk)));
    }
    for v in pk {
        write(&mut out, v);
    }
    Ok((out, Vec::new()))
}

/// The values a row has in an index, in order. `catalog` has the functions
/// it computes values with.
pub fn index_values(
    catalog: &Catalog,
    t: &TableInfo,
    ix: &IndexInfo,
    row: &[Value],
) -> Result<Row, QueryError> {
    ix.keys
        .iter()
        .map(|k| match k {
            IndexKey::Column(i) => row.get(*i).cloned().ok_or(QueryError::Corrupt),
            IndexKey::Expr(e, ty) => fit(ty, row_value(catalog, t, e, row)?),
        })
        .collect()
}

/// Where entries with these values in an index begin; for a unique index's
/// values without nulls, the entry's whole key.
pub fn index_key(ix: &IndexInfo, values: &[Value]) -> Vec<u8> {
    let mut out = ix.id.to_be_bytes().to_vec();
    for v in values {
        write(&mut out, v);
    }
    out
}

/// Where the row is that an index entry is for.
pub fn index_target(
    t: &TableInfo,
    ix: &IndexInfo,
    entry: &[u8],
    value: &[u8],
) -> Result<Vec<u8>, QueryError> {
    let mut r = entry
        .strip_prefix(&ix.id.to_be_bytes())
        .ok_or(QueryError::Corrupt)?;
    let mut null = false;
    for _ in &ix.keys {
        null |= read(&mut r).ok_or(QueryError::Corrupt)? == Value::Null;
    }
    if ix.unique && !null {
        // The row's key is the value.
        let mut k = value
            .strip_prefix(&t.id.to_be_bytes())
            .ok_or(QueryError::Corrupt)?;
        for _ in &t.key {
            read(&mut k).ok_or(QueryError::Corrupt)?;
        }
        return if r.is_empty() && k.is_empty() {
            Ok(value.to_vec())
        } else {
            Err(QueryError::Corrupt)
        };
    }
    let mut values = Vec::new();
    for _ in &t.key {
        values.push(read(&mut r).ok_or(QueryError::Corrupt)?);
    }
    if r.is_empty() && value.is_empty() {
        Ok(key(t, &values))
    } else {
        Err(QueryError::Corrupt)
    }
}
