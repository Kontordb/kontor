//! Computes values and rows. Null means unknown, as in SQL.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::{OnceCell, RefCell};
use core::cmp::Ordering;
use core::mem;

use kontor_ir::path::Path;
use kontor_ir::value::{self, DAY, Decimal, Float, Interval};
use kontor_ir::{JsonKind, Op, Type, Value};

use crate::fold::{self, Agg, Win};
use crate::{QueryError, Row};

/// An expression whose names are resolved.
#[derive(Debug)]
pub(crate) enum Expr {
    Value(Value),
    /// How many queries further out, and which column.
    Cell(usize, usize),
    Call(Op, Vec<Self>),
    Scalar(Sub),
    Exists(Sub),
    Within(Box<Self>, Sub),
    Cast(Box<Self>, Type),
    Json(Box<JsonCall>),
    /// A function that an extension computes.
    Udf(Rc<Udf>, Vec<Self>),
}

/// A function that an extension computes, as a plan calls it.
#[derive(Debug)]
pub(crate) struct Udf {
    pub(crate) name: String,
    pub(crate) params: Vec<Type>,
    pub(crate) returns: Type,
    pub(crate) bound: Option<crate::Bound>,
}

impl Expr {
    /// Whether two expressions are the same, where neither has a query in
    /// it: a query is never the same.
    pub(crate) fn same(&self, other: &Self) -> bool {
        let all =
            |a: &[Self], b: &[Self]| a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.same(y));
        match (self, other) {
            (Self::Value(a), Self::Value(b)) => a == b,
            (Self::Cell(a, b), Self::Cell(c, d)) => a == c && b == d,
            (Self::Call(o, a), Self::Call(p, b)) => o == p && all(a, b),
            (Self::Cast(a, t), Self::Cast(b, u)) => t == u && a.same(b),
            (Self::Udf(f, a), Self::Udf(g, b)) => f.name == g.name && all(a, b),
            (Self::Json(a), Self::Json(b)) => {
                a.of.same(&b.of)
                    && a.passing.len() == b.passing.len()
                    && a.passing
                        .iter()
                        .zip(&b.passing)
                        .all(|((m, x), (n, y))| m == n && x.same(y))
                    && a.spec.same(&b.spec)
            }
            _ => false,
        }
    }
}

impl Spec {
    fn same(&self, other: &Self) -> bool {
        let fail = |a: &Fail, b: &Fail| match (a, b) {
            (Fail::Default(x), Fail::Default(y)) => x.same(y),
            (Fail::Default(_), _) | (_, Fail::Default(_)) => false,
            _ => core::mem::discriminant(a) == core::mem::discriminant(b),
        };
        self.kind == other.kind
            && self.path == other.path
            && self.returning == other.returning
            && fail(&self.empty, &other.empty)
            && fail(&self.error, &other.error)
    }
}

/// `JSON_EXISTS`, `JSON_VALUE` or `JSON_QUERY`, with names resolved.
#[derive(Debug)]
pub(crate) struct JsonCall {
    pub(crate) of: Expr,
    pub(crate) passing: Vec<(String, Expr)>,
    pub(crate) spec: Spec,
}

/// What a SQL/JSON query function or a column of `JSON_TABLE` finds.
#[derive(Debug)]
pub(crate) struct Spec {
    pub(crate) kind: JsonKind,
    pub(crate) path: Path,
    pub(crate) returning: Type,
    pub(crate) empty: Fail,
    pub(crate) error: Fail,
}

/// `JSON_TABLE`, with names resolved and its columns placed.
#[derive(Debug)]
pub(crate) struct Table {
    pub(crate) of: Expr,
    pub(crate) path: Path,
    pub(crate) passing: Vec<(String, Expr)>,
    pub(crate) error: bool,
    pub(crate) columns: Vec<TableColumn>,
    /// How many columns it makes.
    pub(crate) width: usize,
}

/// A column of `JSON_TABLE`, and where it goes in the row.
#[derive(Debug)]
pub(crate) enum TableColumn {
    Ordinality(usize),
    Column(usize, Spec),
    /// The places of all its columns, too.
    Nested(Path, Vec<Self>, Vec<usize>),
}

/// What a SQL/JSON query function gives when its path finds nothing or
/// fails.
#[derive(Debug)]
pub(crate) enum Fail {
    Error,
    Null,
    Default(Expr),
    EmptyArray,
    EmptyObject,
    True,
    False,
}

/// Values in SQL's order, for grouping and `DISTINCT`: numbers of different
/// kinds that are equal are one key.
#[derive(Clone, Debug)]
pub(crate) struct Key(pub(crate) Row);

impl PartialEq for Key {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for Key {}

impl PartialOrd for Key {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Key {
    fn cmp(&self, other: &Self) -> Ordering {
        rows(&self.0, &other.0)
    }
}

fn rows(a: &[Value], b: &[Value]) -> Ordering {
    for (x, y) in a.iter().zip(b) {
        match value::total(x, y) {
            Ordering::Equal => {}
            o => return o,
        }
    }
    a.len().cmp(&b.len())
}

/// A query inside an expression.
#[derive(Debug)]
pub(crate) struct Sub {
    pub(crate) steps: Vec<Step>,
    /// Its rows, if they are the same for every outer row.
    pub(crate) same: Option<OnceCell<Rc<Vec<Row>>>>,
}

#[derive(Debug)]
pub(crate) enum Step {
    /// The rows loaded for a scan.
    Scan(usize),
    Values(Vec<Vec<Expr>>),
    From(Vec<Self>),
    Join {
        /// Whether to keep left rows without a match.
        left: bool,
        /// Whether to keep right rows without a match.
        right: bool,
        /// The left rows' columns.
        before: usize,
        other: Vec<Self>,
        /// The other rows' columns.
        width: usize,
        /// Pairs of columns that have to be equal.
        equal: Vec<(usize, usize)>,
        on: Expr,
    },
    Filter(Expr),
    Group(Vec<Expr>, Vec<Agg>),
    Window(Vec<Win>),
    GapFill(Box<fold::Fill>),
    Project(Vec<Expr>),
    Distinct,
    Sort(Vec<Sorted>),
    Limit(usize, usize),
    Union(Vec<Self>),
    /// Rows also in the other query's, as a multiset when `all`.
    Intersect(Vec<Self>, bool),
    /// Rows not in the other query's, as a multiset when `all`.
    Except(Vec<Self>, bool),
    /// Each row, followed by each row `JSON_TABLE` makes from it; when
    /// `left`, rows it makes none from are kept, followed by nulls.
    JsonTable {
        table: Box<Table>,
        left: bool,
    },
    Recursive {
        base: Vec<Self>,
        step: Vec<Self>,
        all: bool,
        /// The last round's rows, which the step reads.
        work: Work,
    },
    /// The rows of the last round of a recursive query.
    Work(Work),
}

/// Where a recursive query keeps its last round's rows.
pub(crate) type Work = Rc<RefCell<Vec<Row>>>;

/// The most rows a recursive query can find, so that one that never ends
/// fails instead.
const RECURSIVE_ROWS: usize = 1_000_000;

/// How rows are sorted by one value.
#[derive(Debug)]
pub(crate) struct Sorted {
    pub(crate) by: Expr,
    pub(crate) descending: bool,
    pub(crate) nulls_first: bool,
}

/// The rows that an expression can use.
#[derive(Clone, Copy)]
pub(crate) struct Env<'a> {
    pub(crate) row: &'a [Value],
    pub(crate) outer: Option<&'a Self>,
    pub(crate) loaded: &'a [Vec<Row>],
}

impl Env<'_> {
    fn cell(&self, up: usize, i: usize) -> Result<Value, QueryError> {
        let mut e = self;
        for _ in 0..up {
            e = e.outer.ok_or(QueryError::Corrupt)?;
        }
        e.row.get(i).cloned().ok_or(QueryError::Corrupt)
    }
}

/// Whether a condition holds. Unknown is not enough.
pub(crate) fn holds(e: &Expr, env: &Env<'_>) -> Result<bool, QueryError> {
    Ok(truth(&eval(e, env)?)? == Some(true))
}

pub(crate) const fn truth(v: &Value) -> Result<Option<bool>, QueryError> {
    match v {
        Value::Null => Ok(None),
        Value::Bool(b) => Ok(Some(*b)),
        _ => Err(QueryError::Type),
    }
}

fn text(v: &Value) -> Result<&str, QueryError> {
    match v {
        Value::Text(s) => Ok(s),
        _ => Err(QueryError::Type),
    }
}

/// Compares two values, unless one is null.
pub(crate) fn compare(a: &Value, b: &Value) -> Result<Option<Ordering>, QueryError> {
    value::compare(a, b).map_err(QueryError::from)
}

fn decimal(v: &Value) -> Option<Decimal> {
    match v {
        Value::Int(n) => Some(Decimal::from_int(*n)),
        Value::Decimal(d) => Some(*d),
        _ => None,
    }
}

fn float(v: &Value) -> Option<f64> {
    match v {
        Value::Int(n) => Some(value::int_to_f64(*n)),
        Value::Decimal(d) => Some(d.to_f64()),
        Value::Float(x) => Some(x.get()),
        _ => None,
    }
}

/// A float result. Overflow and division by zero are errors, as in
/// PostgreSQL; NaN in gives NaN out.
fn floats(op: Op, a: f64, b: f64) -> Result<Value, QueryError> {
    let x = match op {
        Op::Add => a + b,
        Op::Sub => a - b,
        Op::Mul => a * b,
        Op::Div if b == 0.0 => return Err(QueryError::Range),
        Op::Div => a / b,
        _ => return Err(QueryError::Type),
    };
    if x.is_infinite() && a.is_finite() && b.is_finite() {
        return Err(QueryError::Range);
    }
    Ok(Value::Float(Float::new(x)))
}

fn timestamp(v: Option<i64>) -> Result<i64, QueryError> {
    v.filter(|t| value::in_range(*t)).ok_or(QueryError::Range)
}

/// Arithmetic on two values that are not null.
pub(crate) fn arith(op: Op, a: &Value, b: &Value) -> Result<Value, QueryError> {
    use Value::{Date, Int, Interval as Iv, Time, Timestamp, TimestampTz};
    let range = QueryError::Range;
    let int = |n: Option<i64>| n.map(Value::Int).ok_or(range.clone());
    let numeric = |v: &Value| matches!(v, Int(_) | Value::Decimal(_) | Value::Float(_));
    let same = |t: &Value, n: i64| match t {
        TimestampTz(_) => TimestampTz(n),
        _ => Timestamp(n),
    };
    let midnight = |d: &i32| i64::from(*d).checked_mul(DAY).ok_or(range.clone());
    Ok(match (op, a, b) {
        (Op::Add | Op::Sub | Op::Mul, Value::Vector(_), Value::Vector(_) | Value::Text(_))
        | (Op::Add | Op::Sub | Op::Mul, Value::Text(_), Value::Vector(_)) => {
            let as_vector = |v: &Value| match v {
                Value::Vector(v) => Ok(v.clone()),
                Value::Text(s) => kontor_ir::Vector::parse(s).ok_or(QueryError::Format),
                _ => Err(QueryError::Type),
            };
            let (x, y) = (as_vector(a)?, as_vector(b)?);
            let (x, y) = (x.get(), y.get());
            if x.len() != y.len() {
                return Err(range);
            }
            let each = x.iter().zip(y).map(|(x, y)| match op {
                Op::Add => x + y,
                Op::Sub => x - y,
                _ => x * y,
            });
            crate::func::vector_of(each.collect())?
        }
        (Op::Add, Int(x), Int(y)) => int(x.checked_add(*y))?,
        (Op::Sub, Int(x), Int(y)) => int(x.checked_sub(*y))?,
        (Op::Mul, Int(x), Int(y)) => int(x.checked_mul(*y))?,
        (Op::Div, Int(x), Int(y)) => int(x.checked_div(*y))?,
        (Op::Rem, Int(x), Int(y)) => int(x.checked_rem(*y))?,
        (_, Value::Float(_), _) | (_, _, Value::Float(_)) if numeric(a) && numeric(b) => floats(
            op,
            float(a).ok_or(QueryError::Type)?,
            float(b).ok_or(QueryError::Type)?,
        )?,
        (_, _, _) if numeric(a) && numeric(b) => {
            let (x, y) = (
                decimal(a).ok_or(QueryError::Type)?,
                decimal(b).ok_or(QueryError::Type)?,
            );
            let d = match op {
                Op::Add => x.checked_add(y),
                Op::Sub => x.checked_sub(y),
                Op::Mul => x.checked_mul(y),
                Op::Div => x.checked_div(y),
                Op::Rem => x.checked_rem(y),
                _ => return Err(QueryError::Type),
            };
            Value::Decimal(d.ok_or(range)?)
        }
        (Op::Add, Date(d), Int(n)) | (Op::Add, Int(n), Date(d)) => {
            let d = i64::from(*d).checked_add(*n);
            let d = d.and_then(|d| i32::try_from(d).ok());
            Date(
                d.filter(|d| (value::MIN_DATE..=value::MAX_DATE).contains(d))
                    .ok_or(range)?,
            )
        }
        (Op::Sub, Date(d), Int(n)) => {
            let d = i64::from(*d).checked_sub(*n);
            let d = d.and_then(|d| i32::try_from(d).ok());
            Date(
                d.filter(|d| (value::MIN_DATE..=value::MAX_DATE).contains(d))
                    .ok_or(range)?,
            )
        }
        (Op::Sub, Date(x), Date(y)) => Int(i64::from(*x).saturating_sub(i64::from(*y))),
        (Op::Add, Date(d), Iv(i)) | (Op::Add, Iv(i), Date(d)) => {
            Timestamp(timestamp(value::add_interval(midnight(d)?, *i))?)
        }
        (Op::Sub, Date(d), Iv(i)) => {
            let i = i.checked_neg().ok_or(range.clone())?;
            Timestamp(timestamp(value::add_interval(midnight(d)?, i))?)
        }
        (Op::Add, Date(d), Time(t)) | (Op::Add, Time(t), Date(d)) => {
            Timestamp(timestamp(midnight(d)?.checked_add(*t))?)
        }
        (Op::Add, t @ (Timestamp(x) | TimestampTz(x)), Iv(i))
        | (Op::Add, Iv(i), t @ (Timestamp(x) | TimestampTz(x))) => {
            same(t, timestamp(value::add_interval(*x, *i))?)
        }
        (Op::Sub, t @ (Timestamp(x) | TimestampTz(x)), Iv(i)) => {
            let i = i.checked_neg().ok_or(range.clone())?;
            same(t, timestamp(value::add_interval(*x, i))?)
        }
        (Op::Sub, Timestamp(x), Timestamp(y)) | (Op::Sub, TimestampTz(x), TimestampTz(y)) => {
            Iv(value::between(*x, *y).ok_or(range)?)
        }
        (Op::Add, Time(t), Iv(i)) | (Op::Add, Iv(i), Time(t)) => {
            Time(t.checked_add(i.micros).ok_or(range)?.rem_euclid(DAY))
        }
        (Op::Sub, Time(t), Iv(i)) => Time(t.checked_sub(i.micros).ok_or(range)?.rem_euclid(DAY)),
        (Op::Sub, Time(x), Time(y)) => Iv(Interval {
            micros: x.checked_sub(*y).ok_or(range)?,
            ..Interval::default()
        }),
        (Op::Add, Iv(x), Iv(y)) => Iv(x.checked_add(*y).ok_or(range)?),
        (Op::Sub, Iv(x), Iv(y)) => Iv(x
            .checked_add(y.checked_neg().ok_or(range.clone())?)
            .ok_or(range)?),
        (Op::Mul, Iv(i), n) | (Op::Mul, n, Iv(i)) if numeric(n) => Iv(i
            .checked_mul(float(n).ok_or(QueryError::Type)?)
            .ok_or(range)?),
        (Op::Div, Iv(i), n) if numeric(n) => {
            let n = float(n).ok_or(QueryError::Type)?;
            if n == 0.0 {
                return Err(range);
            }
            Iv(i.checked_mul(1.0 / n).ok_or(range)?)
        }
        _ => return Err(QueryError::Type),
    })
}

/// A value negated.
fn negate(v: &Value) -> Result<Value, QueryError> {
    let range = QueryError::Range;
    Ok(match v {
        Value::Int(n) => Value::Int(n.checked_neg().ok_or(range)?),
        Value::Decimal(d) => Value::Decimal(d.checked_neg().ok_or(range)?),
        Value::Float(x) => Value::Float(Float::new(-x.get())),
        Value::Interval(i) => Value::Interval(i.checked_neg().ok_or(range)?),
        _ => return Err(QueryError::Type),
    })
}

/// Whether `v` is one of `others`, if that is known.
fn within<'a>(
    v: &Value,
    others: impl Iterator<Item = Result<&'a Value, QueryError>>,
) -> Result<Value, QueryError> {
    let mut unknown = false;
    for o in others {
        match compare(v, o?)? {
            Some(o) if o.is_eq() => return Ok(Value::Bool(true)),
            Some(_) => {}
            None => unknown = true,
        }
    }
    Ok(if unknown {
        Value::Null
    } else {
        Value::Bool(false)
    })
}

pub(crate) fn eval(e: &Expr, env: &Env<'_>) -> Result<Value, QueryError> {
    match e {
        Expr::Value(v) => Ok(v.clone()),
        Expr::Cell(up, i) => env.cell(*up, *i),
        Expr::Call(op, args) => call(*op, args, env),
        Expr::Scalar(q) => match sub_rows(q, env)?.as_slice() {
            [] => Ok(Value::Null),
            [row] => row.first().cloned().ok_or(QueryError::Shape),
            _ => Err(QueryError::Shape),
        },
        Expr::Exists(q) => Ok(Value::Bool(!sub_rows(q, env)?.is_empty())),
        Expr::Within(e, q) => {
            let v = eval(e, env)?;
            let rows = sub_rows(q, env)?;
            within(&v, rows.iter().map(|r| r.first().ok_or(QueryError::Shape)))
        }
        Expr::Cast(e, ty) => value::cast(eval(e, env)?, ty, true).map_err(QueryError::from),
        Expr::Json(q) => crate::json::query(q, env),
        Expr::Udf(f, args) => {
            let mut values = Vec::new();
            for (a, ty) in args.iter().zip(&f.params) {
                values.push(value::cast(eval(a, env)?, ty, true)?);
            }
            let Some(bound) = &f.bound else {
                return Err(QueryError::Extension(format!("{} cannot run", f.name)));
            };
            let out = bound.0.call(&values).map_err(QueryError::Extension)?;
            Ok(value::cast(out, &f.returns, true)?)
        }
    }
}

fn sub_rows(q: &Sub, env: &Env<'_>) -> Result<Rc<Vec<Row>>, QueryError> {
    let done = q.same.as_ref().and_then(OnceCell::get);
    if let Some(rows) = done {
        return Ok(Rc::clone(rows));
    }
    let rows = Rc::new(run(&q.steps, Some(env), env.loaded)?);
    if let Some(same) = &q.same {
        let _ = same.set(Rc::clone(&rows));
    }
    Ok(rows)
}

fn call(op: Op, args: &[Expr], env: &Env<'_>) -> Result<Value, QueryError> {
    // These do not always need all of their arguments.
    match op {
        Op::And | Op::Or => {
            let decides = op == Op::Or;
            let mut unknown = false;
            for a in args {
                match truth(&eval(a, env)?)? {
                    Some(b) if b == decides => return Ok(Value::Bool(b)),
                    Some(_) => {}
                    None => unknown = true,
                }
            }
            return Ok(if unknown {
                Value::Null
            } else {
                Value::Bool(!decides)
            });
        }
        Op::Coalesce => {
            for a in args {
                let v = eval(a, env)?;
                if v != Value::Null {
                    return Ok(v);
                }
            }
            return Ok(Value::Null);
        }
        Op::Case => {
            let mut args = args;
            loop {
                match args {
                    [when, then, rest @ ..] => {
                        if holds(when, env)? {
                            return eval(then, env);
                        }
                        args = rest;
                    }
                    [other] => return eval(other, env),
                    [] => return Ok(Value::Null),
                }
            }
        }
        _ => {}
    }
    let args: Vec<Value> = args
        .iter()
        .map(|a| eval(a, env))
        .collect::<Result<_, _>>()?;
    match (op, args.as_slice()) {
        (Op::IsNull, [v]) => return Ok(Value::Bool(*v == Value::Null)),
        (Op::Distinct, [a, b]) => {
            return Ok(Value::Bool(match (a, b) {
                (Value::Null, Value::Null) => false,
                (Value::Null, _) | (_, Value::Null) => true,
                _ => compare(a, b)?.is_none_or(Ordering::is_ne),
            }));
        }
        (Op::In, [v, others @ ..]) => return within(v, others.iter().map(Ok)),
        (Op::MakeArray, items) => {
            // Of one kind, as an array's elements are.
            let mut known = items.iter().filter(|v| **v != Value::Null);
            if let Some(first) = known.next() {
                for v in known {
                    compare(first, v)?;
                }
            }
            return Ok(Value::Array(args));
        }
        _ => {}
    }
    if let Some(v) = crate::func::with_nulls(op, &args) {
        return v;
    }
    if args.contains(&Value::Null) {
        return Ok(Value::Null);
    }
    let int = |n: Option<i64>| n.map(Value::Int).ok_or(QueryError::Range);
    let len = |n: usize| int(i64::try_from(n).ok());
    let range = || QueryError::Range;
    let is = |f: fn(core::cmp::Ordering) -> bool, a, b| {
        Ok(compare(a, b)?.map_or(Value::Null, |o| Value::Bool(f(o))))
    };
    match (op, args.as_slice()) {
        (Op::Eq, [a, b]) => is(core::cmp::Ordering::is_eq, a, b),
        (Op::Ne, [a, b]) => is(core::cmp::Ordering::is_ne, a, b),
        (Op::Lt, [a, b]) => is(core::cmp::Ordering::is_lt, a, b),
        (Op::Le, [a, b]) => is(core::cmp::Ordering::is_le, a, b),
        (Op::Gt, [a, b]) => is(core::cmp::Ordering::is_gt, a, b),
        (Op::Ge, [a, b]) => is(core::cmp::Ordering::is_ge, a, b),
        (Op::Add | Op::Sub | Op::Mul | Op::Div | Op::Rem, [a, b]) => arith(op, a, b),
        (Op::Sub, [a]) => negate(a),
        (Op::Plus, [a]) => match a {
            Value::Int(_) | Value::Decimal(_) | Value::Float(_) | Value::Interval(_) => {
                Ok(a.clone())
            }
            _ => Err(QueryError::Type),
        },
        (Op::Element, [Value::Array(items), Value::Int(i)]) => {
            let at = usize::try_from(*i).ok().and_then(|i| i.checked_sub(1));
            Ok(at
                .and_then(|i| items.get(i))
                .cloned()
                .unwrap_or(Value::Null))
        }
        (Op::Abs, [Value::Int(n)]) => int(n.checked_abs()),
        (Op::Abs, [Value::Decimal(d)]) => {
            let d = if d.mantissa() < 0 {
                d.checked_neg().ok_or_else(range)?
            } else {
                *d
            };
            Ok(Value::Decimal(d))
        }
        (Op::Abs, [Value::Float(x)]) => Ok(Value::Float(Float::new(x.get().abs()))),
        (Op::Not, [a]) => Ok(truth(a)?.map_or(Value::Null, |b| Value::Bool(!b))),
        (Op::Concat, [a, b]) => {
            let mut s = String::from(text(a)?);
            s.push_str(text(b)?);
            Ok(Value::Text(s))
        }
        (Op::Lower, [a]) => Ok(Value::Text(text(a)?.to_ascii_lowercase())),
        (Op::Upper, [a]) => Ok(Value::Text(text(a)?.to_ascii_uppercase())),
        (Op::Length, [Value::Bytes(b)]) => len(b.len()),
        (Op::Length, [a]) => len(text(a)?.chars().count()),
        (Op::Like | Op::ILike, [a, pattern, rest @ ..]) => {
            let escape = match rest {
                [] => Some('\\'),
                [e] => {
                    let mut c = text(e)?.chars();
                    match (c.next(), c.next()) {
                        (None, _) => None,
                        (Some(c), None) => Some(c),
                        _ => return Err(QueryError::Format),
                    }
                }
                _ => return Err(QueryError::Type),
            };
            let (a, pattern) = (text(a)?, text(pattern)?);
            let fold = |s: &str| -> Vec<char> {
                if op == Op::ILike {
                    s.chars().flat_map(char::to_lowercase).collect()
                } else {
                    s.chars().collect()
                }
            };
            let p = pattern_of(&fold(pattern), escape)?;
            Ok(Value::Bool(like(&fold(a), &p)))
        }
        _ => crate::func::call(op, &args),
    }
}

/// One part of a `LIKE` pattern.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pat {
    Any,
    One,
    Char(char),
}

/// A pattern's parts, where `escape` makes the next character plain.
fn pattern_of(p: &[char], escape: Option<char>) -> Result<Vec<Pat>, QueryError> {
    let mut out = Vec::new();
    let mut p = p.iter();
    while let Some(c) = p.next() {
        out.push(match *c {
            c if Some(c) == escape => Pat::Char(*p.next().ok_or(QueryError::Format)?),
            '%' => Pat::Any,
            '_' => Pat::One,
            c => Pat::Char(c),
        });
    }
    Ok(out)
}

/// Whether `s` matches, where `%` stands for anything and `_` for one
/// character.
fn like(s: &[char], p: &[Pat]) -> bool {
    let (mut i, mut j) = (0usize, 0usize);
    // Where to go on after the last `%` if what follows does not match.
    let mut retry: Option<(usize, usize)> = None;
    loop {
        let matched = match (p.get(j), s.get(i)) {
            (None, None) => return true,
            (Some(Pat::Any), _) => {
                j = j.saturating_add(1);
                retry = Some((i, j));
                continue;
            }
            (Some(Pat::One), Some(_)) => true,
            (Some(Pat::Char(a)), Some(b)) => a == b,
            _ => false,
        };
        if matched {
            i = i.saturating_add(1);
            j = j.saturating_add(1);
        } else {
            let Some((from, after)) = &mut retry else {
                return false;
            };
            if *from >= s.len() {
                return false;
            }
            *from = from.saturating_add(1);
            (i, j) = (*from, *after);
        }
    }
}

/// How rows with these sort keys are ordered.
pub(crate) fn order_rows(a: &[Value], b: &[Value], by: &[Sorted]) -> Ordering {
    for ((x, y), o) in a.iter().zip(b).zip(by) {
        let o = match (x, y) {
            (Value::Null, Value::Null) => Ordering::Equal,
            (Value::Null, _) if o.nulls_first => Ordering::Less,
            (Value::Null, _) => Ordering::Greater,
            (_, Value::Null) if o.nulls_first => Ordering::Greater,
            (_, Value::Null) => Ordering::Less,
            _ if o.descending => value::total(x, y).reverse(),
            _ => value::total(x, y),
        };
        if o.is_ne() {
            return o;
        }
    }
    Ordering::Equal
}

/// Runs a query's steps.
pub(crate) fn run(
    steps: &[Step],
    outer: Option<&Env<'_>>,
    loaded: &[Vec<Row>],
) -> Result<Vec<Row>, QueryError> {
    fn env<'a>(row: &'a [Value], outer: Option<&'a Env<'a>>, loaded: &'a [Vec<Row>]) -> Env<'a> {
        Env { row, outer, loaded }
    }
    let all = |es: &[Expr], row: &[Value]| -> Result<Row, QueryError> {
        es.iter()
            .map(|e| eval(e, &env(row, outer, loaded)))
            .collect()
    };
    let place = fold::Place { outer, loaded };
    let mut rows: Vec<Row> = Vec::new();
    for step in steps {
        match step {
            Step::Scan(i) => rows = loaded.get(*i).cloned().ok_or(QueryError::Corrupt)?,
            Step::Values(v) => rows = v.iter().map(|r| all(r, &[])).collect::<Result<_, _>>()?,
            Step::From(q) => rows = run(q, outer, loaded)?,
            Step::Filter(e) => {
                let mut kept = Vec::new();
                for row in rows {
                    if holds(e, &env(&row, outer, loaded))? {
                        kept.push(row);
                    }
                }
                rows = kept;
            }
            Step::JsonTable { table, left } => {
                let mut out = Vec::new();
                for row in rows {
                    let made = crate::json::table(table, &env(&row, outer, loaded))?;
                    if made.is_empty() && *left {
                        let mut r = row.clone();
                        r.resize(row.len().saturating_add(table.width), Value::Null);
                        out.push(r);
                    }
                    for m in made {
                        let mut r = row.clone();
                        r.extend(m);
                        out.push(r);
                    }
                }
                rows = out;
            }
            Step::Join {
                left,
                right,
                before,
                other,
                width,
                equal,
                on,
            } => {
                let other = run(other, outer, loaded)?;
                let mut index: BTreeMap<Key, Vec<usize>> = BTreeMap::new();
                // Text compares with dates and times by reading it as one, which
                // the index does not, so such rows look at every other row.
                let mut kinds = [false; 2];
                for (i, r) in other.iter().enumerate() {
                    let k: Row = equal
                        .iter()
                        .filter_map(|(_, b)| r.get(*b))
                        .cloned()
                        .collect();
                    mixes(&k, &mut kinds);
                    index.entry(Key(k)).or_default().push(i);
                }
                let mut out = Vec::new();
                // Which right rows matched, by where they are.
                let mut matched = BTreeSet::new();
                for row in &rows {
                    let k: Row = equal
                        .iter()
                        .filter_map(|(a, _)| row.get(*a))
                        .cloned()
                        .collect();
                    let mut mine = [false; 2];
                    mixes(&k, &mut mine);
                    let mixed = (mine[0] && kinds[1]) || (mine[1] && kinds[0]);
                    let candidates: Vec<usize> = if mixed {
                        (0..other.len()).collect()
                    } else {
                        index.get(&Key(k)).cloned().unwrap_or_default()
                    };
                    let start = out.len();
                    for i in candidates {
                        let r = other.get(i).ok_or(QueryError::Corrupt)?;
                        let pair: Row = row.iter().chain(r).cloned().collect();
                        if holds(on, &env(&pair, outer, loaded))? {
                            out.push(pair);
                            if *right {
                                matched.insert(i);
                            }
                        }
                    }
                    if *left && out.len() == start {
                        let nulls = core::iter::repeat_n(Value::Null, *width);
                        out.push(row.iter().cloned().chain(nulls).collect());
                    }
                }
                if *right {
                    for (i, r) in other.iter().enumerate() {
                        if !matched.contains(&i) {
                            let nulls = core::iter::repeat_n(Value::Null, *before);
                            out.push(nulls.chain(r.iter().cloned()).collect());
                        }
                    }
                }
                rows = out;
            }
            Step::Group(keys, aggs) => rows = fold::group(&rows, keys, aggs, place)?,
            Step::Window(wins) => fold::windows(&mut rows, wins, place)?,
            Step::GapFill(f) => rows = fold::gap_fill(rows, f, place)?,
            Step::Project(es) => {
                for row in &mut rows {
                    *row = all(es, row)?;
                }
            }
            Step::Distinct => {
                let mut seen = BTreeSet::new();
                rows.retain(|r| seen.insert(Key(r.clone())));
            }
            Step::Sort(by) => {
                let mut keyed = Vec::new();
                for row in rows {
                    let k: Row = by
                        .iter()
                        .map(|o| eval(&o.by, &env(&row, outer, loaded)))
                        .collect::<Result<_, _>>()?;
                    keyed.push((k, row));
                }
                // Stable, so equal rows keep their order.
                keyed.sort_by(|(a, _), (b, _)| order_rows(a, b, by));
                rows = keyed.into_iter().map(|(_, r)| r).collect();
            }
            Step::Limit(n, skip) => {
                rows = rows.into_iter().skip(*skip).take(*n).collect();
            }
            Step::Union(q) => rows.extend(run(q, outer, loaded)?),
            Step::Intersect(q, all) | Step::Except(q, all) => {
                let keep = matches!(step, Step::Intersect(..));
                let mut there: BTreeMap<Key, usize> = BTreeMap::new();
                for r in run(q, outer, loaded)? {
                    let n = there.entry(Key(r)).or_default();
                    *n = n.saturating_add(1);
                }
                let mut seen = BTreeSet::new();
                let mut out = Vec::new();
                for r in rows {
                    let k = Key(r);
                    if !*all && !seen.insert(k.clone()) {
                        continue;
                    }
                    let n = there.get_mut(&k);
                    let found = match n {
                        Some(n) if *n > 0 => {
                            if *all {
                                *n = n.saturating_sub(1);
                            }
                            true
                        }
                        _ => false,
                    };
                    if found == keep {
                        out.push(k.0);
                    }
                }
                rows = out;
            }
            Step::Recursive {
                base,
                step,
                all,
                work,
            } => {
                let mut found = run(base, outer, loaded)?;
                let mut seen = BTreeSet::new();
                if !*all {
                    found.retain(|r| seen.insert(Key(r.clone())));
                }
                let mut last = found.clone();
                while !last.is_empty() {
                    *work.borrow_mut() = mem::take(&mut last);
                    let mut new = run(step, outer, loaded)?;
                    if !*all {
                        new.retain(|r| seen.insert(Key(r.clone())));
                    }
                    found.extend(new.iter().cloned());
                    if found.len() > RECURSIVE_ROWS {
                        return Err(QueryError::Range);
                    }
                    last = new;
                }
                work.borrow_mut().clear();
                rows = found;
            }
            Step::Work(work) => rows = work.borrow().clone(),
        }
    }
    Ok(rows)
}

/// Notes whether keys have text, and whether they have dates or times.
fn mixes(k: &[Value], kinds: &mut [bool; 2]) {
    for v in k {
        match v {
            Value::Text(_) => kinds[0] = true,
            Value::Date(_)
            | Value::Time(_)
            | Value::Timestamp(_)
            | Value::TimestampTz(_)
            | Value::Interval(_) => kinds[1] = true,
            _ => {}
        }
    }
}

/// Parts that all have to hold.
pub(crate) fn parts(e: &Expr) -> Vec<&Expr> {
    match e {
        Expr::Call(Op::And, args) => args.iter().flat_map(parts).collect(),
        e => vec![e],
    }
}
