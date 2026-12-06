//! Scalar functions: text, numbers, dates and times, arrays and bytes.

use alloc::borrow::ToOwned as _;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::f64::consts::PI;

use kontor_ir::value::{self, DAY, Decimal, Float, SECOND};
use kontor_ir::{Op, Value};

use crate::QueryError;
use crate::eval::{self, compare};
use core::mem;

/// The longest text or array a function makes, in characters or elements,
/// so that a query cannot ask for all of memory.
const LONGEST: usize = 1 << 26;

fn text(v: &Value) -> Result<&str, QueryError> {
    match v {
        Value::Text(s) => Ok(s),
        _ => Err(QueryError::Type),
    }
}

fn int(v: &Value) -> Result<i64, QueryError> {
    match v {
        Value::Int(n) => Ok(*n),
        _ => Err(QueryError::Type),
    }
}

fn float(v: &Value) -> Result<f64, QueryError> {
    Ok(match v {
        Value::Int(n) => value::int_to_f64(*n),
        Value::Decimal(d) => d.to_f64(),
        Value::Float(x) => x.get(),
        _ => return Err(QueryError::Type),
    })
}

fn place(n: i64) -> usize {
    usize::try_from(n).unwrap_or(if n < 0 { 0 } else { usize::MAX })
}

fn count(n: usize) -> Result<Value, QueryError> {
    i64::try_from(n)
        .map(Value::Int)
        .map_err(|_| QueryError::Range)
}

fn chars(s: &str) -> Vec<char> {
    s.chars().collect()
}

fn string(c: &[char]) -> Value {
    Value::Text(c.iter().collect())
}

/// Whether two values are the same, where null is a value.
fn same(a: &Value, b: &Value) -> Result<bool, QueryError> {
    Ok(match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Null, _) | (_, Value::Null) => false,
        _ => compare(a, b)?.is_some_and(Ordering::is_eq),
    })
}

/// Checks that `v` can be an element of `items`, which have one type.
fn fits(items: &[Value], v: &Value) -> Result<(), QueryError> {
    if *v != Value::Null
        && let Some(first) = items.iter().find(|i| **i != Value::Null)
    {
        compare(first, v)?;
    }
    Ok(())
}

fn array(items: Vec<Value>) -> Result<Value, QueryError> {
    if items.len() > LONGEST {
        return Err(QueryError::Range);
    }
    Ok(Value::Array(items))
}

/// The functions that take nulls as values. `None` for the others, which are
/// null when an argument is.
pub(crate) fn with_nulls(op: Op, args: &[Value]) -> Option<Result<Value, QueryError>> {
    if let Some(r) = crate::json::with_nulls(op, args) {
        return Some(r);
    }
    Some(match (op, args) {
        (Op::ConcatArgs, args) => concat(args, ""),
        (Op::ConcatWs, [Value::Null, ..]) => Ok(Value::Null),
        (Op::ConcatWs, [sep, args @ ..]) => text(sep).and_then(|sep| concat(args, sep)),
        (Op::Greatest | Op::Least, args) => extreme(op == Op::Greatest, args),
        (Op::NullIf, [Value::Null, _]) => Ok(Value::Null),
        (Op::NullIf, [a, Value::Null]) => Ok(a.clone()),
        (Op::NullIf, [a, b]) => compare(a, b).map(|o| {
            if o.is_some_and(Ordering::is_eq) {
                Value::Null
            } else {
                a.clone()
            }
        }),
        (Op::ArrayAppend | Op::ArrayPrepend, [a, b]) => {
            let (arr, v) = if op == Op::ArrayAppend {
                (a, b)
            } else {
                (b, a)
            };
            let mut items = match arr {
                Value::Null => Vec::new(),
                Value::Array(items) => items.clone(),
                _ => return Some(Err(QueryError::Type)),
            };
            if let Err(e) = fits(&items, v) {
                return Some(Err(e));
            }
            if op == Op::ArrayAppend {
                items.push(v.clone());
            } else {
                items.insert(0, v.clone());
            }
            array(items)
        }
        (Op::ArrayCat, [Value::Null, b]) => Ok(b.clone()),
        (Op::ArrayCat, [a, Value::Null]) => Ok(a.clone()),
        (Op::ArrayCat, [Value::Array(a), Value::Array(b)]) => {
            let mut items = a.clone();
            for v in b {
                if let Err(e) = fits(&items, v) {
                    return Some(Err(e));
                }
                items.push(v.clone());
            }
            array(items)
        }
        (Op::ArrayPosition | Op::ArrayRemove, [Value::Null, _]) => Ok(Value::Null),
        (Op::ArrayPosition, [Value::Array(items), v]) => {
            for (i, item) in items.iter().enumerate() {
                match same(item, v) {
                    Ok(true) => return Some(count(i.saturating_add(1))),
                    Ok(false) => {}
                    Err(e) => return Some(Err(e)),
                }
            }
            Ok(Value::Null)
        }
        (Op::ArrayRemove, [Value::Array(items), v]) => {
            let mut kept = Vec::new();
            for item in items {
                match same(item, v) {
                    Ok(true) => {}
                    Ok(false) => kept.push(item.clone()),
                    Err(e) => return Some(Err(e)),
                }
            }
            Ok(Value::Array(kept))
        }
        (Op::ArrayToString, [Value::Null, ..] | [_, Value::Null, ..]) => Ok(Value::Null),
        (Op::ArrayToString, [Value::Array(items), sep, rest @ ..]) => {
            let shown = match rest {
                [] | [Value::Null] => None,
                [v] => match text(v) {
                    Ok(s) => Some(s),
                    Err(e) => return Some(Err(e)),
                },
                _ => return Some(Err(QueryError::Type)),
            };
            let sep = match text(sep) {
                Ok(s) => s,
                Err(e) => return Some(Err(e)),
            };
            let mut parts = Vec::new();
            for v in items {
                match (value::to_text(v), shown) {
                    (Some(t), _) => parts.push(t),
                    (None, Some(s)) => parts.push(s.to_owned()),
                    (None, None) => {}
                }
            }
            Ok(Value::Text(parts.join(sep)))
        }
        (
            Op::ConcatWs
            | Op::NullIf
            | Op::ArrayAppend
            | Op::ArrayPrepend
            | Op::ArrayCat
            | Op::ArrayPosition
            | Op::ArrayRemove
            | Op::ArrayToString,
            _,
        ) => Err(QueryError::Type),
        _ => return None,
    })
}

fn concat(args: &[Value], sep: &str) -> Result<Value, QueryError> {
    let parts: Vec<String> = args.iter().filter_map(value::to_text).collect();
    let s = parts.join(sep);
    if s.len() > LONGEST {
        return Err(QueryError::Range);
    }
    Ok(Value::Text(s))
}

fn extreme(greatest: bool, args: &[Value]) -> Result<Value, QueryError> {
    let mut best: Option<&Value> = None;
    for v in args.iter().filter(|v| **v != Value::Null) {
        best = Some(match best {
            None => v,
            Some(b) => {
                let o = compare(v, b)?.ok_or(QueryError::Type)?;
                if (greatest && o.is_gt()) || (!greatest && o.is_lt()) {
                    v
                } else {
                    b
                }
            }
        });
    }
    // As PostgreSQL, the result has the widest numeric type of the
    // arguments: an integer among decimals is a decimal.
    let wide = |kind: fn(&Value) -> bool| args.iter().any(kind);
    Ok(match best {
        None => Value::Null,
        Some(Value::Int(n)) if wide(|v| matches!(v, Value::Float(_))) => {
            Value::Float(Float::new(value::int_to_f64(*n)))
        }
        Some(Value::Decimal(d)) if wide(|v| matches!(v, Value::Float(_))) => {
            Value::Float(Float::new(d.to_f64()))
        }
        Some(Value::Int(n)) if wide(|v| matches!(v, Value::Decimal(_))) => {
            Value::Decimal(Decimal::from_int(*n))
        }
        Some(v) => v.clone(),
    })
}

/// The other functions, whose arguments are not null.
pub(crate) fn call(op: Op, args: &[Value]) -> Result<Value, QueryError> {
    if let Some(r) = crate::json::call(op, args) {
        return r;
    }
    match (op, args) {
        (Op::Substring, [s, start, rest @ ..]) => substring(s, int(start)?, rest),
        (Op::Position, [s, sub]) => {
            let (s, sub) = (text(s)?, text(sub)?);
            match s.find(sub) {
                Some(at) => count(
                    s.get(..at)
                        .map_or(0, |p| p.chars().count())
                        .saturating_add(1),
                ),
                None => Ok(Value::Int(0)),
            }
        }
        (Op::Btrim | Op::Ltrim | Op::Rtrim, [s, rest @ ..]) => {
            let set: Vec<char> = match rest {
                [] => vec![' '],
                [c] => chars(text(c)?),
                _ => return Err(QueryError::Type),
            };
            let s = text(s)?;
            let strip = |c: char| set.contains(&c);
            Ok(Value::Text(
                match op {
                    Op::Ltrim => s.trim_start_matches(strip),
                    Op::Rtrim => s.trim_end_matches(strip),
                    _ => s.trim_matches(strip),
                }
                .to_owned(),
            ))
        }
        (Op::Replace, [s, from, to]) => {
            let (s, from, to) = (text(s)?, text(from)?, text(to)?);
            if from.is_empty() {
                return Ok(Value::Text(s.to_owned()));
            }
            let n = s.matches(from).count();
            let len = s.len().saturating_add(n.saturating_mul(to.len()));
            if len > LONGEST.saturating_mul(4) {
                return Err(QueryError::Range);
            }
            Ok(Value::Text(s.replace(from, to)))
        }
        (Op::Left | Op::Right, [s, n]) => {
            let c = chars(text(s)?);
            let n = int(n)?;
            let len = c.len();
            let keep = if n >= 0 {
                place(n).min(len)
            } else {
                len.saturating_sub(place(n.saturating_neg()))
            };
            let part = if op == Op::Left {
                c.get(..keep)
            } else {
                c.get(len.saturating_sub(keep)..)
            };
            Ok(string(part.unwrap_or_default()))
        }
        (Op::Lpad | Op::Rpad, [s, n, rest @ ..]) => {
            let fill = match rest {
                [] => vec![' '],
                [f] => chars(text(f)?),
                _ => return Err(QueryError::Type),
            };
            let c = chars(text(s)?);
            let n = place(int(n)?);
            if n > LONGEST {
                return Err(QueryError::Range);
            }
            if c.len() >= n || fill.is_empty() {
                return Ok(string(c.get(..n.min(c.len())).unwrap_or_default()));
            }
            let pad = fill.iter().cycle().take(n.saturating_sub(c.len()));
            let out: String = if op == Op::Lpad {
                pad.chain(&c).collect()
            } else {
                c.iter().chain(pad).collect()
            };
            Ok(Value::Text(out))
        }
        (Op::Repeat, [s, n]) => {
            let s = text(s)?;
            let n = place(int(n)?);
            if s.chars().count().saturating_mul(n) > LONGEST {
                return Err(QueryError::Range);
            }
            Ok(Value::Text(s.repeat(n)))
        }
        (Op::Reverse, [s]) => Ok(Value::Text(text(s)?.chars().rev().collect())),
        (Op::SplitPart, [s, delim, n]) => {
            let (s, delim, n) = (text(s)?, text(delim)?, int(n)?);
            if n == 0 {
                return Err(QueryError::Range);
            }
            let fields: Vec<&str> = if delim.is_empty() {
                vec![s]
            } else {
                s.split(delim).collect()
            };
            let at = if n > 0 {
                place(n).checked_sub(1)
            } else {
                fields.len().checked_sub(place(n.saturating_neg()))
            };
            Ok(Value::Text(
                at.and_then(|i| fields.get(i))
                    .copied()
                    .unwrap_or("")
                    .to_owned(),
            ))
        }
        (Op::StartsWith, [s, p]) => Ok(Value::Bool(text(s)?.starts_with(text(p)?))),
        (Op::OctetLength, [Value::Bytes(b)]) => count(b.len()),
        (Op::OctetLength, [s]) => count(text(s)?.len()),
        (Op::Chr, [n]) => {
            let n = u32::try_from(int(n)?).map_err(|_| QueryError::Range)?;
            let c = char::from_u32(n)
                .filter(|c| *c != '\0')
                .ok_or(QueryError::Range)?;
            Ok(Value::Text(c.into()))
        }
        (Op::Ascii, [s]) => Ok(Value::Int(
            text(s)?
                .chars()
                .next()
                .map_or(0, |c| i64::from(u32::from(c))),
        )),
        (Op::Initcap, [s]) => {
            let mut out = String::new();
            let mut start = true;
            for c in text(s)?.chars() {
                out.push(if start {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                });
                start = !c.is_ascii_alphanumeric();
            }
            Ok(Value::Text(out))
        }
        (Op::Round | Op::Trunc, [x, rest @ ..]) => round(op == Op::Trunc, x, rest),
        (Op::Ceil | Op::Floor, [x]) => {
            let up = op == Op::Ceil;
            Ok(match x {
                Value::Int(_) => x.clone(),
                Value::Decimal(d) => Value::Decimal(d.whole(up).ok_or(QueryError::Range)?),
                Value::Float(f) => {
                    let f = f.get();
                    Value::Float(Float::new(if up { libm::ceil(f) } else { libm::floor(f) }))
                }
                _ => return Err(QueryError::Type),
            })
        }
        (Op::Sign, [x]) => Ok(match x {
            // As PostgreSQL, whose sign of an integer is a float.
            Value::Int(n) => Value::Float(Float::new(value::int_to_f64(n.signum()))),
            Value::Decimal(d) => {
                let sign = i64::try_from(d.mantissa().signum()).unwrap_or(0);
                Value::Decimal(Decimal::from_int(sign))
            }
            Value::Float(f) => {
                let f = f.get();
                Value::Float(Float::new(if f > 0.0 {
                    1.0
                } else if f < 0.0 {
                    -1.0
                } else {
                    f
                }))
            }
            _ => return Err(QueryError::Type),
        }),
        // As PostgreSQL's, whose div is of decimals only.
        (Op::IntDiv, [a, b]) => match (a, b) {
            (Value::Int(a), Value::Int(b)) => a
                .checked_div(*b)
                .map(|q| Value::Decimal(Decimal::from_int(q)))
                .ok_or(QueryError::Range),
            _ => {
                let q = crate::eval::arith(Op::Div, a, b)?;
                match q {
                    Value::Decimal(d) => Ok(Value::Decimal(
                        d.round_to(0, true).ok_or(QueryError::Range)?,
                    )),
                    Value::Float(f) => Ok(Value::Float(Float::new(value::trunc(f.get())))),
                    _ => Err(QueryError::Type),
                }
            }
        },
        (Op::Power, [a, b]) => {
            let (a, b) = (float(a)?, float(b)?);
            if (a == 0.0 && b < 0.0) || (a < 0.0 && value::trunc(b) != b) {
                return Err(QueryError::Range);
            }
            finite(libm::pow(a, b))
        }
        (Op::Sqrt, [x]) => {
            let x = float(x)?;
            if x < 0.0 {
                return Err(QueryError::Range);
            }
            finite(libm::sqrt(x))
        }
        (Op::Cbrt, [x]) => finite(libm::cbrt(float(x)?)),
        (Op::Exp, [x]) => finite(libm::exp(float(x)?)),
        (Op::Ln, [x]) => finite(log(float(x)?)?),
        (Op::Log, [x]) => {
            let x = float(x)?;
            if x <= 0.0 {
                return Err(QueryError::Range);
            }
            finite(libm::log10(x))
        }
        (Op::Log, [b, x]) => {
            let (b, x) = (log(float(b)?)?, log(float(x)?)?);
            if b == 0.0 {
                return Err(QueryError::Range);
            }
            finite(x / b)
        }
        (Op::Pi, []) => Ok(Value::Float(Float::new(PI))),
        (Op::Degrees, [x]) => finite(float(x)? * (180.0 / PI)),
        (Op::Radians, [x]) => finite(float(x)? * (PI / 180.0)),
        (Op::Sin, [x]) => finite(libm::sin(float(x)?)),
        (Op::Cos, [x]) => finite(libm::cos(float(x)?)),
        (Op::Tan, [x]) => finite(libm::tan(float(x)?)),
        (Op::Asin | Op::Acos, [x]) => {
            let x = float(x)?;
            if !(-1.0..=1.0).contains(&x) {
                return Err(QueryError::Range);
            }
            finite(if op == Op::Asin {
                libm::asin(x)
            } else {
                libm::acos(x)
            })
        }
        (Op::Atan, [x]) => finite(libm::atan(float(x)?)),
        (Op::Atan2, [y, x]) => finite(libm::atan2(float(y)?, float(x)?)),
        (Op::Extract | Op::DatePart, [field, x]) => {
            let (scaled, scale) = extract(&text(field)?.to_ascii_lowercase(), x)?;
            let d = Decimal::new(scaled, scale).ok_or(QueryError::Range)?;
            Ok(if op == Op::Extract {
                Value::Decimal(d)
            } else {
                Value::Float(Float::new(d.to_f64()))
            })
        }
        (Op::DateTrunc, [field, x]) => date_trunc(&text(field)?.to_ascii_lowercase(), x),
        (Op::DateBin, [stride, x, origin]) => date_bin(stride, x, origin),
        (
            Op::L2Distance
            | Op::CosineDistance
            | Op::NegativeInnerProduct
            | Op::InnerProduct
            | Op::L1Distance,
            [a, b],
        ) => distance(op, &vector(a)?, &vector(b)?),
        (Op::VectorDims, [v]) => count(vector(v)?.len()),
        (Op::VectorNorm, [v]) => Ok(Value::Float(Float::new(norm(&vector(v)?)))),
        (Op::L2Normalize, [v]) => {
            let v = vector(v)?;
            let n = norm(&v);
            let x = v.iter().map(|x| {
                if n > 0.0 {
                    value::to_f32(f64::from(*x) / n)
                } else {
                    *x
                }
            });
            vector_of(x.collect())
        }
        (Op::TimeBucket, [width, x]) => time_bucket(width, x, None),
        (Op::TimeBucket, [width, x, origin]) => time_bucket(width, x, Some(origin)),
        (Op::MakeDate, [y, m, d]) => {
            let y = i32::try_from(int(y)?).map_err(|_| QueryError::Range)?;
            let (m, d) = (u32::try_from(int(m)?), u32::try_from(int(d)?));
            let (m, d) = (
                m.map_err(|_| QueryError::Range)?,
                d.map_err(|_| QueryError::Range)?,
            );
            date(y, m, d).map(Value::Date)
        }
        (Op::MakeTime, [h, m, s]) => clock(h, m, s).map(Value::Time),
        (Op::MakeTimestamp, [y, mo, d, h, mi, s]) => {
            let y = i32::try_from(int(y)?).map_err(|_| QueryError::Range)?;
            let mo = u32::try_from(int(mo)?).map_err(|_| QueryError::Range)?;
            let d = u32::try_from(int(d)?).map_err(|_| QueryError::Range)?;
            let day = i64::from(date(y, mo, d)?);
            let t = day
                .checked_mul(DAY)
                .and_then(|t| t.checked_add(clock(h, mi, s).ok()?))
                .filter(|t| value::in_range(*t))
                .ok_or(QueryError::Range)?;
            Ok(Value::Timestamp(t))
        }
        (Op::ArrayLength, [Value::Array(items), dim]) => {
            if int(dim)? != 1 || items.is_empty() {
                return Ok(Value::Null);
            }
            count(items.len())
        }
        (Op::Cardinality, [Value::Array(items)]) => count(items.len()),
        (Op::Encode, [Value::Bytes(b), format]) => match text(format)? {
            "hex" => Ok(Value::Text(b.iter().fold(String::new(), |mut s, b| {
                s.push(hex_digit(b >> 4));
                s.push(hex_digit(b & 15));
                s
            }))),
            "base64" => Ok(Value::Text(base64(b))),
            _ => Err(QueryError::Format),
        },
        (Op::Decode, [s, format]) => {
            let s = text(s)?;
            match text(format)? {
                "hex" => unhex(s).map(Value::Bytes),
                "base64" => unbase64(s).map(Value::Bytes),
                _ => Err(QueryError::Format),
            }
        }
        _ => Err(QueryError::Type),
    }
}

/// A float result, which overflow makes an error, as in PostgreSQL.
fn finite(x: f64) -> Result<Value, QueryError> {
    if !x.is_finite() {
        return Err(QueryError::Range);
    }
    Ok(Value::Float(Float::new(x)))
}

fn log(x: f64) -> Result<f64, QueryError> {
    if x <= 0.0 {
        return Err(QueryError::Range);
    }
    Ok(libm::log(x))
}

fn substring(s: &Value, start: i64, rest: &[Value]) -> Result<Value, QueryError> {
    let end = match rest {
        [] => i64::MAX,
        [len] => {
            let len = int(len)?;
            if len < 0 {
                return Err(QueryError::Range);
            }
            start.saturating_add(len)
        }
        _ => return Err(QueryError::Type),
    };
    // Places counted from 1; the part from `start` up to before `end`.
    let from = place(start.max(1).saturating_sub(1));
    let to = place(end.saturating_sub(1));
    match s {
        Value::Bytes(b) => {
            let to = to.min(b.len());
            Ok(Value::Bytes(
                b.get(from.min(to)..to).unwrap_or_default().to_vec(),
            ))
        }
        s => {
            let c = chars(text(s)?);
            let to = to.min(c.len());
            Ok(string(c.get(from.min(to)..to).unwrap_or_default()))
        }
    }
}

fn round(cut: bool, x: &Value, rest: &[Value]) -> Result<Value, QueryError> {
    let places = match rest {
        [] => None,
        [n] => Some(i32::try_from(int(n)?).map_err(|_| QueryError::Range)?),
        _ => return Err(QueryError::Type),
    };
    match (x, places) {
        (Value::Int(_), None) => Ok(x.clone()),
        (Value::Int(n), Some(p)) => Decimal::from_int(*n)
            .round_to(p, cut)
            .map(Value::Decimal)
            .ok_or(QueryError::Range),
        (Value::Decimal(d), p) => d
            .round_to(p.unwrap_or(0), cut)
            .map(Value::Decimal)
            .ok_or(QueryError::Range),
        (Value::Float(f), None) => {
            let f = f.get();
            Ok(Value::Float(Float::new(if cut {
                value::trunc(f)
            } else {
                value::round_even(f)
            })))
        }
        _ => Err(QueryError::Type),
    }
}

fn date(y: i32, m: u32, d: u32) -> Result<i32, QueryError> {
    value::days_from_civil(y, m, d)
        .filter(|n| (value::MIN_DATE..=value::MAX_DATE).contains(n))
        .filter(|n| value::civil_from_days(*n) == (y, m, d))
        .ok_or(QueryError::Range)
}

/// Microseconds since midnight of an hour, minute and second.
fn clock(h: &Value, m: &Value, s: &Value) -> Result<i64, QueryError> {
    let (h, m) = (int(h)?, int(m)?);
    let s = match s {
        Value::Int(n) => Decimal::from_int(*n),
        Value::Decimal(d) => *d,
        Value::Float(f) => value::f64_to_decimal(f.get()).ok_or(QueryError::Range)?,
        _ => return Err(QueryError::Type),
    };
    let micros = s
        .checked_mul(Decimal::from_int(SECOND))
        .and_then(|d| d.round())
        .ok_or(QueryError::Range)?;
    if !(0..=23).contains(&h) || !(0..=59).contains(&m) || !(0..=60 * SECOND).contains(&micros) {
        return Err(QueryError::Range);
    }
    let t = h
        .checked_mul(3600 * SECOND)
        .and_then(|t| t.checked_add(m.checked_mul(60 * SECOND)?))
        .and_then(|t| t.checked_add(micros))
        .ok_or(QueryError::Range)?;
    if t > DAY {
        return Err(QueryError::Range);
    }
    Ok(t)
}

/// The parts of a time of day: hours, minutes, and microseconds of the
/// minute.
fn parts(micros: i64) -> (i64, i64, i64) {
    let minute = 60 * SECOND;
    (
        micros.div_euclid(3600 * SECOND),
        micros.rem_euclid(3600 * SECOND).div_euclid(minute),
        micros.rem_euclid(minute),
    )
}

/// A field of a value, as a whole number of units of 10^-scale.
fn extract(field: &str, x: &Value) -> Result<(i128, u8), QueryError> {
    let whole = |n: i64| Ok((i128::from(n), 0));
    let seconds = |us: i64, field: &str| -> Result<(i128, u8), QueryError> {
        Ok(match field {
            "second" | "seconds" => (i128::from(us), 6),
            "milliseconds" | "millisecond" => (i128::from(us), 3),
            "microseconds" | "microsecond" => (i128::from(us), 0),
            _ => return Err(QueryError::Format),
        })
    };
    match x {
        Value::Date(d) => date_field(field, *d, None),
        Value::Timestamp(t) | Value::TimestampTz(t) => {
            let day = i32::try_from(t.div_euclid(DAY)).map_err(|_| QueryError::Range)?;
            let tz = matches!(x, Value::TimestampTz(_));
            match field {
                "epoch" => Ok((i128::from(*t), 6)),
                "timezone" | "timezone_hour" | "timezone_minute" if tz => whole(0),
                _ => date_field(field, day, Some(t.rem_euclid(DAY))),
            }
        }
        Value::Time(t) => {
            let (h, m, us) = parts(*t);
            match field {
                "hour" | "hours" => whole(h),
                "minute" | "minutes" => whole(m),
                "epoch" => Ok((i128::from(*t), 6)),
                f => seconds(us, f),
            }
        }
        Value::Interval(i) => {
            // Divisions and remainders by constants that are not zero, of
            // numbers that are not the least: none can overflow. They round
            // towards zero, as PostgreSQL's do.
            let months = i32::wrapping_rem(i.months, 12);
            let years = i32::wrapping_div(i.months, 12);
            let us = i64::wrapping_rem(i.micros, 60 * SECOND);
            let minutes = i64::wrapping_div(i.micros, 60 * SECOND);
            match field {
                "millennium" | "millennia" => whole(i64::from(i32::wrapping_div(years, 1000))),
                "century" | "centuries" => whole(i64::from(i32::wrapping_div(years, 100))),
                "decade" | "decades" => whole(i64::from(i32::wrapping_div(years, 10))),
                "year" | "years" => whole(i64::from(years)),
                "quarter" => whole(i64::from(i32::wrapping_div(months, 3).wrapping_add(1))),
                "month" | "months" => whole(i64::from(months)),
                "day" | "days" => whole(i64::from(i.days)),
                "hour" | "hours" => whole(i64::wrapping_div(minutes, 60)),
                "minute" | "minutes" => whole(i64::wrapping_rem(minutes, 60)),
                "epoch" => {
                    // A year is 365.25 days, a month 30: in seconds, these
                    // fit in an i128 with room.
                    let seconds = i128::from(years)
                        .saturating_mul(31_557_600)
                        .saturating_add(i128::from(months).saturating_mul(30 * 86_400))
                        .saturating_add(i128::from(i.days).saturating_mul(86_400));
                    let micros = seconds
                        .saturating_mul(1_000_000)
                        .saturating_add(i128::from(i.micros));
                    Ok((micros, 6))
                }
                f => seconds(us, f),
            }
        }
        _ => Err(QueryError::Type),
    }
}

/// A field of a date, with a time of day for timestamps.
fn date_field(field: &str, day: i32, time: Option<i64>) -> Result<(i128, u8), QueryError> {
    // Dates are within the years 1 to 9999, so none of this overflows.
    let whole = |n: i64| Ok((i128::from(n), 0));
    let (y, m, d) = value::civil_from_days(day);
    let (y, m, d) = (i64::from(y), i64::from(m), i64::from(d));
    let day = i64::from(day);
    let dow = day.wrapping_add(4).rem_euclid(7);
    let iso_dow = if dow == 0 { 7 } else { dow };
    let iso = || -> Result<(i64, i64), QueryError> {
        // The ISO year is the one of the week's Thursday.
        let thursday = day.wrapping_sub(iso_dow).wrapping_add(4);
        let (iy, _, _) =
            value::civil_from_days(i32::try_from(thursday).map_err(|_| QueryError::Range)?);
        let first = value::days_from_civil(iy, 1, 1).ok_or(QueryError::Range)?;
        let week = thursday.wrapping_sub(i64::from(first)).wrapping_div(7);
        Ok((i64::from(iy), week.wrapping_add(1)))
    };
    let from_one = |n: i64, unit: i64| {
        n.wrapping_sub(1)
            .checked_div(unit)
            .unwrap_or(0)
            .wrapping_add(1)
    };
    match (field, time) {
        ("millennium" | "millennia", _) => whole(from_one(y, 1000)),
        ("century" | "centuries", _) => whole(from_one(y, 100)),
        ("decade" | "decades", _) => whole(y.wrapping_div(10)),
        ("year" | "years", _) => whole(y),
        ("isoyear", _) => whole(iso()?.0),
        ("quarter", _) => whole(from_one(m, 3)),
        ("month" | "months", _) => whole(m),
        ("week", _) => whole(iso()?.1),
        ("day" | "days", _) => whole(d),
        ("dow", _) => whole(dow),
        ("isodow", _) => whole(iso_dow),
        ("doy", _) => {
            let y = i32::try_from(y).map_err(|_| QueryError::Range)?;
            let first = value::days_from_civil(y, 1, 1).ok_or(QueryError::Range)?;
            whole(day.wrapping_sub(i64::from(first)).wrapping_add(1))
        }
        ("epoch", None) => whole(day.wrapping_mul(86_400)),
        ("hour" | "hours", Some(t)) => whole(parts(t).0),
        ("minute" | "minutes", Some(t)) => whole(parts(t).1),
        ("second" | "seconds", Some(t)) => Ok((i128::from(parts(t).2), 6)),
        ("milliseconds" | "millisecond", Some(t)) => Ok((i128::from(parts(t).2), 3)),
        ("microseconds" | "microsecond", Some(t)) => whole(parts(t).2),
        _ => Err(QueryError::Format),
    }
}

/// A vector's elements; text is read as a vector, as PostgreSQL reads a
/// literal of no type.
fn vector(v: &Value) -> Result<alloc::borrow::Cow<'_, [f32]>, QueryError> {
    match v {
        Value::Vector(v) => Ok(alloc::borrow::Cow::Borrowed(v.get())),
        Value::Text(s) => {
            let v = kontor_ir::Vector::parse(s).ok_or(QueryError::Format)?;
            Ok(alloc::borrow::Cow::Owned(v.get().to_vec()))
        }
        _ => Err(QueryError::Type),
    }
}

/// A vector of these elements, which must be finite.
pub(crate) fn vector_of(x: Vec<f32>) -> Result<Value, QueryError> {
    kontor_ir::Vector::new(x)
        .map(Value::Vector)
        .ok_or(QueryError::Range)
}

/// A vector's Euclidean length, summed in doubles as pgvector does.
fn norm(v: &[f32]) -> f64 {
    let sum: f64 = v.iter().map(|x| f64::from(*x) * f64::from(*x)).sum();
    libm::sqrt(sum)
}

/// A distance between vectors of the same length.
fn distance(op: Op, a: &[f32], b: &[f32]) -> Result<Value, QueryError> {
    let d = measure(op, a, b).ok_or(QueryError::Range)?;
    Ok(Value::Float(Float::new(d)))
}

/// What the distance operator `op` gives for two vectors of the same
/// length, summed in single precision in order, as pgvector does; none for
/// vectors of different lengths.
pub fn measure(op: Op, a: &[f32], b: &[f32]) -> Option<f64> {
    if a.len() != b.len() {
        return None;
    }
    let pairs = a.iter().zip(b);
    let d = match op {
        Op::L2Distance => {
            let mut sum = 0.0f32;
            for (x, y) in pairs {
                let diff = x - y;
                sum += diff * diff;
            }
            libm::sqrt(f64::from(sum))
        }
        Op::InnerProduct | Op::NegativeInnerProduct => {
            let mut sum = 0.0f32;
            for (x, y) in pairs {
                sum += x * y;
            }
            let sum = f64::from(sum);
            if op == Op::InnerProduct { sum } else { -sum }
        }
        Op::L1Distance => {
            let mut sum = 0.0f32;
            for (x, y) in pairs {
                sum += (x - y).abs();
            }
            f64::from(sum)
        }
        _ => {
            let (mut dot, mut na, mut nb) = (0.0f32, 0.0f32, 0.0f32);
            for (x, y) in pairs {
                dot += x * y;
                na += x * x;
                nb += y * y;
            }
            let similarity = f64::from(dot) / libm::sqrt(f64::from(na) * f64::from(nb));
            if similarity.is_nan() {
                f64::NAN
            } else {
                1.0 - similarity.clamp(-1.0, 1.0)
            }
        }
    };
    Some(d)
}

/// A stride without months, in microseconds, which must be positive.
fn stride(v: &Value) -> Result<i64, QueryError> {
    let Value::Interval(i) = v else {
        return Err(QueryError::Type);
    };
    if i.months != 0 {
        return Err(QueryError::Range);
    }
    let us = i64::from(i.days)
        .checked_mul(DAY)
        .and_then(|d| d.checked_add(i.micros))
        .ok_or(QueryError::Range)?;
    if us <= 0 {
        return Err(QueryError::Range);
    }
    Ok(us)
}

/// The start of the bin of `stride` microseconds, counted from `origin`,
/// that `t` is in.
fn bin(t: i64, origin: i64, stride: i64) -> Result<i64, QueryError> {
    let diff = t.checked_sub(origin).ok_or(QueryError::Range)?;
    let start = diff
        .checked_sub(diff.rem_euclid(stride))
        .and_then(|d| origin.checked_add(d))
        .filter(|t| value::in_range(*t))
        .ok_or(QueryError::Range)?;
    Ok(start)
}

/// A time as microseconds, and whether it has a zone; a date is a
/// timestamp at midnight.
fn instant(v: &Value) -> Result<(i64, bool), QueryError> {
    match v {
        Value::Timestamp(t) => Ok((*t, false)),
        Value::TimestampTz(t) => Ok((*t, true)),
        Value::Date(d) => Ok((i64::from(*d).wrapping_mul(DAY), false)),
        _ => Err(QueryError::Type),
    }
}

/// PostgreSQL's `date_bin`. With a zone on either side, both have one.
fn date_bin(stride_v: &Value, x: &Value, origin: &Value) -> Result<Value, QueryError> {
    let us = stride(stride_v)?;
    let ((t, a), (o, b)) = (instant(x)?, instant(origin)?);
    let start = bin(t, o, us)?;
    Ok(if a || b {
        Value::TimestampTz(start)
    } else {
        Value::Timestamp(start)
    })
}

/// TimescaleDB's `time_bucket`, of times and of integers.
fn time_bucket(width: &Value, x: &Value, origin: Option<&Value>) -> Result<Value, QueryError> {
    if let (Value::Int(w), Value::Int(t)) = (width, x) {
        if *w <= 0 {
            return Err(QueryError::Range);
        }
        let offset = match origin {
            Some(Value::Int(o)) => *o,
            Some(_) => return Err(QueryError::Type),
            None => 0,
        };
        let diff = t.checked_sub(offset).ok_or(QueryError::Range)?;
        let start = diff
            .checked_sub(diff.rem_euclid(*w))
            .and_then(|d| d.checked_add(offset))
            .ok_or(QueryError::Range)?;
        return Ok(Value::Int(start));
    }
    let Value::Interval(i) = width else {
        return Err(QueryError::Type);
    };
    let (t, zoned) = instant(x)?;
    let origin = origin.map(instant).transpose()?.map(|(o, _)| o);
    let start = if i.months == 0 {
        // 2000-01-03, a Monday, so that weeks start on Mondays.
        let monday = i64::from(value::days_from_civil(2000, 1, 3).ok_or(QueryError::Range)?);
        bin(
            t,
            origin.unwrap_or(monday.wrapping_mul(DAY)),
            stride(width)?,
        )?
    } else {
        if i.days != 0 || i.micros != 0 || i.months < 0 {
            return Err(QueryError::Range);
        }
        let first = i64::from(value::days_from_civil(2000, 1, 1).ok_or(QueryError::Range)?);
        let o = origin.unwrap_or(first.wrapping_mul(DAY));
        // Months from the origin's month, and the bucket they are in.
        let month = |t: i64| -> Result<i64, QueryError> {
            let days = i32::try_from(t.div_euclid(DAY)).map_err(|_| QueryError::Range)?;
            let (y, m, _) = value::civil_from_days(days);
            Ok(i64::from(y).wrapping_mul(12).wrapping_add(i64::from(m)))
        };
        let n = month(t)?.wrapping_sub(month(o)?);
        let k = i64::from(i.months);
        let mut at = n.wrapping_sub(n.rem_euclid(k));
        let shift = |at: i64| -> Result<i64, QueryError> {
            let months = i32::try_from(at).map_err(|_| QueryError::Range)?;
            let iv = value::Interval {
                months,
                days: 0,
                micros: 0,
            };
            value::add_interval(o, iv).ok_or(QueryError::Range)
        };
        // A time before the origin's day and time in its month is in the
        // bucket before.
        if shift(at)? > t {
            at = at.wrapping_sub(k);
        }
        let start = shift(at)?;
        if !value::in_range(start) {
            return Err(QueryError::Range);
        }
        start
    };
    Ok(match x {
        Value::Date(_) => {
            Value::Date(i32::try_from(start.div_euclid(DAY)).map_err(|_| QueryError::Range)?)
        }
        _ if zoned => Value::TimestampTz(start),
        _ => Value::Timestamp(start),
    })
}

/// The buckets of `width`, from the one `start` is in to the last that
/// starts before `finish`, at most `most` of them.
pub(crate) fn buckets(
    width: &Value,
    start: &Value,
    finish: &Value,
    most: usize,
) -> Result<Vec<Value>, QueryError> {
    let mut at = time_bucket(width, start, None)?;
    let mut out = Vec::new();
    while eval::compare(&at, finish)?.ok_or(QueryError::Type)?.is_lt() {
        if out.len() >= most {
            return Err(QueryError::Range);
        }
        let next = match (&at, width) {
            (Value::Int(a), Value::Int(w)) => {
                Value::Int(a.checked_add(*w).ok_or(QueryError::Range)?)
            }
            (Value::Date(d), _) => {
                // Dates step as midnights, and stay dates.
                let t = i64::from(*d).checked_mul(DAY).ok_or(QueryError::Range)?;
                let t = eval::arith(Op::Add, &Value::Timestamp(t), width)?;
                match time_bucket(width, &t, None)? {
                    Value::Timestamp(t) => Value::Date(
                        i32::try_from(t.div_euclid(DAY)).map_err(|_| QueryError::Range)?,
                    ),
                    _ => return Err(QueryError::Corrupt),
                }
            }
            _ => time_bucket(width, &eval::arith(Op::Add, &at, width)?, None)?,
        };
        out.push(mem::replace(&mut at, next));
    }
    Ok(out)
}

/// A date or time cut down to the start of a field.
fn date_trunc(field: &str, x: &Value) -> Result<Value, QueryError> {
    // Times are within the years 1 to 9999, so none of this overflows, and
    // a time cut down is not before the year 1.
    let cut = |t: i64| -> Result<i64, QueryError> {
        let days = t.div_euclid(DAY);
        let (y, m, _) = value::civil_from_days(i32::try_from(days).map_err(|_| QueryError::Range)?);
        let start = |y: i32, m: u32| -> Result<i64, QueryError> {
            Ok(i64::from(date(y, m, 1)?).wrapping_mul(DAY))
        };
        let at = |unit: i64| t.wrapping_sub(t.rem_euclid(unit));
        // The first year of the period of `n` years, counted from 1.
        let first = |n: i32| {
            y.wrapping_sub(1)
                .checked_div(n)
                .unwrap_or(0)
                .wrapping_mul(n)
                .wrapping_add(1)
        };
        Ok(match field {
            "microseconds" => t,
            "milliseconds" => at(1000),
            "second" => at(SECOND),
            "minute" => at(60 * SECOND),
            "hour" => at(3600 * SECOND),
            "day" => at(DAY),
            "week" => {
                // Weeks start on Monday; day 0, 1970-01-01, is a Thursday.
                let monday = days.wrapping_sub(days.wrapping_add(3).rem_euclid(7));
                monday.wrapping_mul(DAY)
            }
            "month" => start(y, m)?,
            "quarter" => start(
                y,
                m.wrapping_sub(1)
                    .wrapping_div(3)
                    .wrapping_mul(3)
                    .wrapping_add(1),
            )?,
            "year" => start(y, 1)?,
            "decade" => start(y.wrapping_sub(y.rem_euclid(10)), 1)?,
            "century" => start(first(100), 1)?,
            "millennium" => start(first(1000), 1)?,
            _ => return Err(QueryError::Format),
        })
    };
    match x {
        Value::Timestamp(t) => cut(*t).map(Value::Timestamp),
        Value::TimestampTz(t) => cut(*t).map(Value::TimestampTz),
        // As PostgreSQL, a date is truncated as a time with a zone.
        Value::Date(d) => cut(i64::from(*d).wrapping_mul(DAY)).map(Value::TimestampTz),
        Value::Interval(i) => {
            let mut i = *i;
            let unit = |u: i64, i: &mut value::Interval| {
                i.micros = i.micros.wrapping_sub(i.micros.checked_rem(u).unwrap_or(0));
            };
            match field {
                "microseconds" => {}
                "milliseconds" => unit(1000, &mut i),
                "second" => unit(SECOND, &mut i),
                "minute" => unit(60 * SECOND, &mut i),
                "hour" => unit(3600 * SECOND, &mut i),
                "day" => i.micros = 0,
                "month" => (i.days, i.micros) = (0, 0),
                "quarter" | "year" | "decade" | "century" | "millennium" => {
                    let months = match field {
                        "quarter" => 3,
                        "year" => 12,
                        "decade" => 120,
                        "century" => 1200,
                        _ => 12000,
                    };
                    i = value::Interval {
                        months: i
                            .months
                            .wrapping_sub(i.months.checked_rem(months).unwrap_or(0)),
                        days: 0,
                        micros: 0,
                    };
                }
                _ => return Err(QueryError::Format),
            }
            Ok(Value::Interval(i))
        }
        _ => Err(QueryError::Type),
    }
}

fn hex_digit(n: u8) -> char {
    char::from_digit(u32::from(n), 16).unwrap_or('0')
}

fn unhex(s: &str) -> Result<Vec<u8>, QueryError> {
    let digits: Vec<u32> = s
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| c.to_digit(16).ok_or(QueryError::Format))
        .collect::<Result<_, _>>()?;
    if !digits.len().is_multiple_of(2) {
        return Err(QueryError::Format);
    }
    digits
        .chunks(2)
        .map(|p| match p {
            [a, b] => {
                u8::try_from(a.wrapping_mul(16).wrapping_add(*b)).map_err(|_| QueryError::Format)
            }
            _ => Err(QueryError::Format),
        })
        .collect()
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Base64 as PostgreSQL writes it: a line break after every 76 characters.
fn base64(b: &[u8]) -> String {
    let mut out = String::new();
    let mut line = 0u8;
    for chunk in b.chunks(3) {
        let mut n = 0u32;
        for (i, b) in chunk.iter().enumerate() {
            let shift = [16, 8, 0].get(i).copied().unwrap_or(0);
            n |= u32::from(*b) << shift;
        }
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if line == 76 {
                out.push('\n');
                line = 0;
            }
            let c = if i <= chunk.len() {
                let six = usize::try_from((n >> shift) & 63).unwrap_or(0);
                BASE64.get(six).copied().map_or('=', char::from)
            } else {
                '='
            };
            out.push(c);
            line = line.wrapping_add(1);
        }
    }
    out
}

fn unbase64(s: &str) -> Result<Vec<u8>, QueryError> {
    let mut out = Vec::new();
    let mut n = 0u32;
    let mut bits = 0u32;
    let mut ended = false;
    for c in s.bytes().filter(|c| !c.is_ascii_whitespace()) {
        if c == b'=' {
            ended = true;
            continue;
        }
        if ended {
            return Err(QueryError::Format);
        }
        let six = BASE64
            .iter()
            .position(|b| *b == c)
            .ok_or(QueryError::Format)?;
        // At most 13 bits are kept: shifting out the rest loses nothing.
        n = ((n << 6) & 0x7ffff) | u32::try_from(six).map_err(|_| QueryError::Format)?;
        bits = bits.wrapping_add(6);
        if bits >= 8 {
            bits = bits.wrapping_sub(8);
            out.push(u8::try_from((n >> bits) & 255).map_err(|_| QueryError::Format)?);
        }
    }
    Ok(out)
}
