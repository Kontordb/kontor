//! How rows are stored. Keys sort like their values.

use alloc::string::String;
use alloc::vec::Vec;

use kontor_ir::{Type, Value};

use crate::{IndexInfo, QueryError, Row, TableInfo};

/// Whether a column of type `ty` can hold `v`, which is not null.
pub(crate) const fn fits(ty: Type, v: &Value) -> bool {
    match (ty, v) {
        (Type::Bool, Value::Bool(_))
        | (Type::Int, Value::Int(_))
        | (Type::Text, Value::Text(_))
        | (Type::Bytes, Value::Bytes(_)) => true,
        (Type::Uuid, Value::Bytes(b)) => b.len() == 16,
        _ => false,
    }
}

pub(crate) fn write(out: &mut Vec<u8>, v: &Value) {
    let bytes = |out: &mut Vec<u8>, b: &[u8]| {
        for b in b {
            out.push(*b);
            if *b == 0 {
                out.push(0xff);
            }
        }
        out.extend([0, 0]);
    };
    match v {
        Value::Null => out.push(0),
        Value::Bool(b) => out.extend([1, u8::from(*b)]),
        Value::Int(n) => {
            out.push(2);
            // Negative numbers come first.
            out.extend((*n ^ i64::MIN).to_be_bytes());
        }
        Value::Text(s) => {
            out.push(3);
            bytes(out, s.as_bytes());
        }
        Value::Bytes(b) => {
            out.push(4);
            bytes(out, b);
        }
    }
}

fn read(r: &mut &[u8]) -> Option<Value> {
    let (tag, rest) = r.split_first()?;
    *r = rest;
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
            let (b, rest) = r.split_first()?;
            *r = rest;
            Value::Bool(*b != 0)
        }
        2 => {
            let (n, rest) = r.split_first_chunk()?;
            *r = rest;
            Value::Int(i64::from_be_bytes(*n) ^ i64::MIN)
        }
        3 => Value::Text(String::from_utf8(bytes()?).ok()?),
        4 => Value::Bytes(bytes()?),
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

/// A row as it is stored: key and value.
pub fn write_row(t: &TableInfo, row: &[Value]) -> (Vec<u8>, Vec<u8>) {
    let mut value = Vec::new();
    for (i, v) in row.iter().enumerate() {
        if !t.key.contains(&i) {
            write(&mut value, v);
        }
    }
    (key(t, t.key.iter().filter_map(|i| row.get(*i))), value)
}

/// Reads a row back.
pub fn read_row(t: &TableInfo, key: &[u8], value: &[u8]) -> Result<Row, QueryError> {
    let mut k = key
        .strip_prefix(&t.id.to_be_bytes())
        .ok_or(QueryError::Corrupt)?;
    let mut v = value;
    let mut row: Row = t.schema.columns.iter().map(|_| Value::Null).collect();
    for i in &t.key {
        let cell = row.get_mut(*i).ok_or(QueryError::Corrupt)?;
        *cell = read(&mut k).ok_or(QueryError::Corrupt)?;
    }
    for (i, cell) in row.iter_mut().enumerate() {
        if !t.key.contains(&i) {
            *cell = read(&mut v).ok_or(QueryError::Corrupt)?;
        }
    }
    if k.is_empty() && v.is_empty() {
        Ok(row)
    } else {
        Err(QueryError::Corrupt)
    }
}

/// The entry for a row in an index: the indexed values and then the primary
/// key, so that rows with the same values have entries of their own.
pub fn index_entry(t: &TableInfo, ix: &IndexInfo, row: &[Value]) -> Vec<u8> {
    let mut out = ix.id.to_be_bytes().to_vec();
    for i in ix.columns.iter().chain(&t.key) {
        if let Some(v) = row.get(*i) {
            write(&mut out, v);
        }
    }
    out
}

/// Where the row is that an index entry is for.
pub fn index_target(t: &TableInfo, ix: &IndexInfo, entry: &[u8]) -> Result<Vec<u8>, QueryError> {
    let mut r = entry
        .strip_prefix(&ix.id.to_be_bytes())
        .ok_or(QueryError::Corrupt)?;
    for _ in &ix.columns {
        read(&mut r).ok_or(QueryError::Corrupt)?;
    }
    let mut values = Vec::new();
    for _ in &t.key {
        values.push(read(&mut r).ok_or(QueryError::Corrupt)?);
    }
    if r.is_empty() {
        Ok(key(t, &values))
    } else {
        Err(QueryError::Corrupt)
    }
}
