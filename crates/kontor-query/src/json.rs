//! JSON functions (SQL:2023): constructors, `IS JSON`, and PostgreSQL's
//! `->` and `->>`.

use alloc::string::{String, ToString as _};
use alloc::vec::Vec;

use kontor_ir::json::Json;
use kontor_ir::value::{self, Decimal};
use kontor_ir::{Op, Value};

use crate::QueryError;

/// A SQL value as JSON, as PostgreSQL's `to_jsonb` makes it: numbers stay
/// numbers, JSON stays itself, arrays become arrays, and other values
/// become strings of their text, dates and times in ISO 8601.
pub(crate) fn to_json(v: &Value) -> Result<Json, QueryError> {
    Ok(match v {
        Value::Null => Json::Null,
        Value::Bool(b) => Json::Bool(*b),
        Value::Int(n) => Json::Number(Decimal::from_int(*n)),
        Value::Decimal(d) => Json::Number(*d),
        Value::Float(x) => {
            let text = x.to_string();
            // NaN and the infinities are not JSON numbers.
            if text.bytes().any(|b| b.is_ascii_alphabetic() && b != b'e') {
                Json::String(text)
            } else {
                Json::Number(Decimal::parse(&text).ok_or(QueryError::Range)?)
            }
        }
        Value::Json(j) => j.clone(),
        Value::Array(items) => Json::Array(items.iter().map(to_json).collect::<Result<_, _>>()?),
        Value::Timestamp(t) => Json::String(iso(*t)),
        Value::TimestampTz(t) => Json::String(alloc::format!("{}+00:00", iso(*t))),
        v => Json::String(value::to_text(v).unwrap_or_default()),
    })
}

/// A timestamp as ISO 8601 writes it, with a `T`.
fn iso(t: i64) -> String {
    value::format_timestamp(t).replacen(' ', "T", 1)
}

fn flag(v: &Value) -> Result<bool, QueryError> {
    match v {
        Value::Bool(b) => Ok(*b),
        _ => Err(QueryError::Type),
    }
}

fn json(v: &Value) -> Result<&Json, QueryError> {
    match v {
        Value::Json(j) => Ok(j),
        _ => Err(QueryError::Type),
    }
}

/// An object's key: text, never null.
fn key(v: &Value) -> Result<String, QueryError> {
    match v {
        Value::Text(s) => Ok(s.clone()),
        Value::Null => Err(QueryError::Null("key".into())),
        v => value::to_text(v).ok_or(QueryError::Type),
    }
}

/// An object of members, which must have different keys if `unique`.
pub(crate) fn object(members: Vec<(String, Json)>, unique: bool) -> Result<Json, QueryError> {
    let n = members.len();
    let o = Json::object(members);
    match &o {
        Json::Object(m) if unique && m.len() != n => Err(QueryError::Format),
        _ => Ok(o),
    }
}

/// The functions that see their null arguments.
pub(crate) fn with_nulls(op: Op, args: &[Value]) -> Option<Result<Value, QueryError>> {
    Some(match (op, args) {
        (Op::JsonObject, [absent, unique, pairs @ ..]) => (|| {
            let (absent, unique) = (flag(absent)?, flag(unique)?);
            let mut members = Vec::new();
            for pair in pairs.chunks(2) {
                let [k, v] = pair else {
                    return Err(QueryError::Shape);
                };
                // As in PostgreSQL, a JSON null is left out too.
                if absent && matches!(v, Value::Null | Value::Json(Json::Null)) {
                    continue;
                }
                members.push((key(k)?, to_json(v)?));
            }
            object(members, unique).map(Value::Json)
        })(),
        (Op::JsonArray, [absent, items @ ..]) => (|| {
            let absent = flag(absent)?;
            let items = items.iter().filter(|v| !absent || **v != Value::Null);
            let items = items.map(to_json).collect::<Result<_, _>>()?;
            Ok(Value::Json(Json::Array(items)))
        })(),
        _ => return None,
    })
}

/// The others, whose arguments are not null.
pub(crate) fn call(op: Op, args: &[Value]) -> Option<Result<Value, QueryError>> {
    Some(match (op, args) {
        (Op::IsJson, [v, kind, unique]) => is_json(v, kind, unique),
        (Op::JsonParse, [Value::Text(s), unique]) => (|| {
            let (j, once) = Json::parse_checked(s)?;
            if flag(unique)? && !once {
                return Err(QueryError::Format);
            }
            Ok(Value::Json(j))
        })(),
        (Op::JsonParse, [Value::Json(j), _]) => Ok(Value::Json(j.clone())),
        (Op::JsonScalar, [v]) => match v {
            Value::Array(_) | Value::Json(_) => Err(QueryError::Type),
            v => to_json(v).map(Value::Json),
        },
        (Op::JsonSerialize, [Value::Text(s)]) => Json::parse(s)
            .map(|j| Value::Text(j.to_string()))
            .map_err(QueryError::from),
        (Op::JsonSerialize, [v]) => json(v).map(|j| Value::Text(j.to_string())),
        (Op::JsonField | Op::JsonFieldText, [j, at]) => (|| {
            let found = match (json(j)?, at) {
                (Json::Object(_), Value::Text(k)) => json(j)?.get(k),
                (Json::Array(items), Value::Int(i)) => {
                    let len = i64::try_from(items.len()).map_err(|_| QueryError::Range)?;
                    let i = if *i < 0 { len.saturating_add(*i) } else { *i };
                    usize::try_from(i).ok().and_then(|i| items.get(i))
                }
                // PostgreSQL keeps a scalar as an array of one.
                (s, Value::Int(0 | -1)) if s.is_scalar() => Some(s),
                (_, Value::Text(_) | Value::Int(_)) => None,
                _ => return Err(QueryError::Type),
            };
            Ok(match (found, op) {
                (None, _) | (Some(Json::Null), Op::JsonFieldText) => Value::Null,
                (Some(Json::String(s)), Op::JsonFieldText) => Value::Text(s.clone()),
                (Some(j), Op::JsonFieldText) => Value::Text(j.to_string()),
                (Some(j), _) => Value::Json(j.clone()),
            })
        })(),
        _ => return None,
    })
}

/// `v IS JSON kind [WITH UNIQUE KEYS]`: whether text is JSON of a kind.
fn is_json(v: &Value, kind: &Value, unique: &Value) -> Result<Value, QueryError> {
    let (j, once) = match v {
        Value::Text(s) => match Json::parse_checked(s) {
            Ok(found) => found,
            Err(_) => return Ok(Value::Bool(false)),
        },
        Value::Json(j) => (j.clone(), true),
        Value::Bytes(b) => match core::str::from_utf8(b).ok().map(Json::parse_checked) {
            Some(Ok(found)) => found,
            _ => return Ok(Value::Bool(false)),
        },
        _ => return Err(QueryError::Type),
    };
    let Value::Text(kind) = kind else {
        return Err(QueryError::Type);
    };
    let fits = match kind.as_str() {
        "value" => true,
        "scalar" => j.is_scalar(),
        "array" => matches!(j, Json::Array(_)),
        "object" => matches!(j, Json::Object(_)),
        _ => return Err(QueryError::Shape),
    };
    Ok(Value::Bool(fits && (once || !flag(unique)?)))
}
