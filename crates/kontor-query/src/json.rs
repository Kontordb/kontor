//! JSON functions (SQL:2023): constructors, `IS JSON`, and PostgreSQL's
//! `->` and `->>`.

use alloc::string::{String, ToString as _};
use alloc::vec;
use alloc::vec::Vec;

use kontor_ir::json::Json;
use kontor_ir::path::{Datetime, Item, PathError};
use kontor_ir::value::{self, Decimal};
use kontor_ir::{JsonKind, Op, Type, Value, Wrapper};

use crate::QueryError;
use crate::Row;
use crate::eval::{Env, Expr, Fail, JsonCall, Spec, Table, TableColumn, eval};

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

impl From<PathError> for QueryError {
    fn from(e: PathError) -> Self {
        match e {
            PathError::Variable(name) => Self::Unknown(name),
            PathError::Structural => Self::Shape,
            PathError::Type => Self::Type,
            PathError::Range => Self::Range,
            PathError::Format => Self::Format,
        }
    }
}

/// What a path found, before `ON EMPTY` and `ON ERROR` are applied.
enum Found {
    Value(Value),
    Nothing,
}

/// `JSON_EXISTS`, `JSON_VALUE` or `JSON_QUERY`.
pub(crate) fn query(q: &JsonCall, env: &Env<'_>) -> Result<Value, QueryError> {
    let Some((doc, vars)) = input(&q.of, &q.passing, env)? else {
        return Ok(Value::Null);
    };
    apply(&q.spec, &doc, &vars, env)
}

/// The values of a path's variables, by name.
type Vars = Vec<(String, Item)>;

/// The JSON a function or `JSON_TABLE` reads, and its variables; none for
/// null.
fn input(
    of: &Expr,
    passing: &[(String, Expr)],
    env: &Env<'_>,
) -> Result<Option<(Item, Vars)>, QueryError> {
    // Text that is not JSON is an error whatever `ON ERROR` says, as in
    // PostgreSQL.
    let doc = match eval(of, env)? {
        Value::Null => return Ok(None),
        Value::Json(j) => j,
        Value::Text(s) => Json::parse(&s)?,
        _ => return Err(QueryError::Type),
    };
    let mut vars = Vec::new();
    for (name, e) in passing {
        // Dates and times are a path's dates and times.
        let item = match eval(e, env)? {
            Value::Date(d) => Item::Datetime(Datetime::Date(d)),
            Value::Time(t) => Item::Datetime(Datetime::Time(t)),
            Value::Timestamp(t) => Item::Datetime(Datetime::Timestamp(t)),
            Value::TimestampTz(t) => Item::Datetime(Datetime::TimestampTz(t, 0)),
            v => Item::Json(to_json(&v)?),
        };
        vars.push((name.clone(), item));
    }
    Ok(Some((Item::Json(doc), vars)))
}

/// What `q` finds in `doc`, with `ON EMPTY` and `ON ERROR` applied.
fn apply(
    q: &Spec,
    doc: &Item,
    vars: &[(String, Item)],
    env: &Env<'_>,
) -> Result<Value, QueryError> {
    let found = (|| {
        if q.kind == JsonKind::Exists {
            let found = q.path.exists(doc, vars)?;
            return Ok(Found::Value(match q.returning {
                Type::Bool => Value::Bool(found),
                Type::Json => Value::Json(Json::Bool(found)),
                ref ty => value::cast(Value::Bool(found), ty, true)?,
            }));
        }
        let items = q.path.eval(doc, vars)?;
        Ok(match q.kind {
            _ if items.is_empty() => Found::Nothing,
            JsonKind::Value | JsonKind::Exists => match items.as_slice() {
                [j] => Found::Value(scalar(j, &q.returning)?),
                _ => return Err(QueryError::Shape),
            },
            JsonKind::Query {
                wrapper,
                omit_quotes,
            } => {
                let wrap = match wrapper {
                    Wrapper::Without => false,
                    Wrapper::Conditional => items.len() > 1,
                    Wrapper::Unconditional => true,
                };
                let j = if wrap {
                    Json::Array(items.into_iter().map(Item::into_json).collect())
                } else {
                    let [j] = <[Item; 1]>::try_from(items).map_err(|_| QueryError::Shape)?;
                    j.into_json()
                };
                Found::Value(as_type(j, omit_quotes, &q.returning)?)
            }
        })
    })();
    match found {
        Ok(Found::Value(v)) => Ok(v),
        Ok(Found::Nothing) => fail(q, &q.empty, QueryError::Shape, env),
        Err(e) => fail(q, &q.error, e, env),
    }
}

/// The rows `JSON_TABLE` makes for one row: its columns only.
pub(crate) fn table(t: &Table, env: &Env<'_>) -> Result<Vec<Row>, QueryError> {
    let Some((doc, vars)) = input(&t.of, &t.passing, env)? else {
        return Ok(Vec::new());
    };
    let items = match t.path.eval(&doc, &vars) {
        Ok(items) => items,
        Err(e) if t.error => return Err(e.into()),
        Err(_) => return Ok(Vec::new()),
    };
    let mut rows = Vec::new();
    for (i, item) in items.iter().enumerate() {
        rows.extend(level(t, &t.columns, item, &vars, i, env)?);
    }
    Ok(rows)
}

/// The rows of one level of columns for an item, the `i`th its path found:
/// one row, or one for each row of each nested level.
fn level(
    t: &Table,
    columns: &[TableColumn],
    item: &Item,
    vars: &[(String, Item)],
    i: usize,
    env: &Env<'_>,
) -> Result<Vec<Row>, QueryError> {
    let mut row = vec![Value::Null; t.width];
    for c in columns {
        let (at, v) = match c {
            TableColumn::Ordinality(at) => {
                let n = i64::try_from(i).ok().and_then(|i| i.checked_add(1));
                (*at, Value::Int(n.ok_or(QueryError::Range)?))
            }
            TableColumn::Column(at, spec) => (*at, apply(spec, item, vars, env)?),
            TableColumn::Nested(..) => continue,
        };
        *row.get_mut(at).ok_or(QueryError::Corrupt)? = v;
    }
    let mut out = Vec::new();
    for c in columns {
        let TableColumn::Nested(path, inner, places) = c else {
            continue;
        };
        let items = match path.eval(item, vars) {
            Ok(items) => items,
            Err(e) if t.error => return Err(e.into()),
            Err(_) => Vec::new(),
        };
        for (k, x) in items.iter().enumerate() {
            for made in level(t, inner, x, vars, k, env)? {
                let mut r = row.clone();
                for &p in places {
                    let v = made.get(p).ok_or(QueryError::Corrupt)?.clone();
                    *r.get_mut(p).ok_or(QueryError::Corrupt)? = v;
                }
                out.push(r);
            }
        }
    }
    if out.is_empty() {
        out.push(row);
    }
    Ok(out)
}

fn fail(q: &Spec, f: &Fail, error: QueryError, env: &Env<'_>) -> Result<Value, QueryError> {
    match f {
        Fail::Error => Err(error),
        Fail::Null => Ok(Value::Null),
        Fail::True => Ok(Value::Bool(true)),
        Fail::False => Ok(Value::Bool(false)),
        Fail::Default(e) => match eval(e, env)? {
            Value::Null => Ok(Value::Null),
            v => value::cast(v, &q.returning, true).map_err(QueryError::from),
        },
        Fail::EmptyArray => as_type(Json::Array(Vec::new()), false, &q.returning),
        Fail::EmptyObject => as_type(Json::Object(Vec::new()), false, &q.returning),
    }
}

/// The scalar `JSON_VALUE` finds, as its type: JSON null is null, and
/// other types read the scalar's text, as PostgreSQL's do. A date or time
/// is cast.
fn scalar(item: &Item, ty: &Type) -> Result<Value, QueryError> {
    let j = match item {
        Item::Datetime(d) if *ty == Type::Json => {
            return Ok(Value::Json(Json::String(d.to_string())));
        }
        Item::Datetime(d) => return value::cast(d.value(ty), ty, true).map_err(QueryError::from),
        Item::Json(j) => j,
    };
    let text = match j {
        Json::Null => return Ok(Value::Null),
        Json::Array(_) | Json::Object(_) => return Err(QueryError::Shape),
        _ if *ty == Type::Json => return Ok(Value::Json(j.clone())),
        Json::String(s) => s.clone(),
        Json::Number(n) => n.to_string(),
        // PostgreSQL gives `t` and `f`, as `boolean` prints them.
        Json::Bool(b) => (if *b { "t" } else { "f" }).into(),
    };
    value::cast(Value::Text(text), ty, true).map_err(QueryError::from)
}

/// The JSON `JSON_QUERY` finds, as its type: other types than JSON read
/// its text, or with `OMIT QUOTES` a string's text without its quotes.
fn as_type(j: Json, omit_quotes: bool, ty: &Type) -> Result<Value, QueryError> {
    let text = match j {
        Json::String(s) if omit_quotes => s,
        j if *ty == Type::Json => return Ok(Value::Json(j)),
        j => j.to_string(),
    };
    if *ty == Type::Json {
        return Ok(Value::Json(Json::parse(&text)?));
    }
    value::cast(Value::Text(text), ty, true).map_err(QueryError::from)
}
