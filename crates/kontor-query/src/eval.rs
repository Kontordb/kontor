//! Computes values and rows. Null means unknown, as in SQL.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::OnceCell;
use core::cmp::Reverse;

use kontor_ir::{Fold, Op, Value};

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
        other: Vec<Self>,
        /// The other rows' columns.
        width: usize,
        /// Pairs of columns that have to be equal.
        equal: Vec<(usize, usize)>,
        on: Expr,
    },
    Filter(Expr),
    Group(Vec<Expr>, Vec<(Fold, Option<Expr>)>),
    Project(Vec<Expr>),
    Distinct,
    Sort(Vec<(Expr, bool)>),
    Limit(usize, usize),
    Union(Vec<Self>),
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

fn number(v: &Value) -> Result<i64, QueryError> {
    match v {
        Value::Int(n) => Ok(*n),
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
fn compare(a: &Value, b: &Value) -> Result<Option<core::cmp::Ordering>, QueryError> {
    match (a, b) {
        (Value::Null, _) | (_, Value::Null) => Ok(None),
        _ if core::mem::discriminant(a) == core::mem::discriminant(b) => Ok(Some(a.cmp(b))),
        _ => Err(QueryError::Type),
    }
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
        Expr::Scalar(q) => match rows(q, env)?.as_slice() {
            [] => Ok(Value::Null),
            [row] => row.first().cloned().ok_or(QueryError::Shape),
            _ => Err(QueryError::Shape),
        },
        Expr::Exists(q) => Ok(Value::Bool(!rows(q, env)?.is_empty())),
        Expr::Within(e, q) => {
            let v = eval(e, env)?;
            let rows = rows(q, env)?;
            within(&v, rows.iter().map(|r| r.first().ok_or(QueryError::Shape)))
        }
    }
}

fn rows(q: &Sub, env: &Env<'_>) -> Result<Rc<Vec<Row>>, QueryError> {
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
        (Op::In, [v, others @ ..]) => return within(v, others.iter().map(Ok)),
        _ if args.contains(&Value::Null) => return Ok(Value::Null),
        _ => {}
    }
    let int = |n: Option<i64>| n.map(Value::Int).ok_or(QueryError::Range);
    let len = |n: usize| int(i64::try_from(n).ok());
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
        (Op::Add, [a, b]) => int(number(a)?.checked_add(number(b)?)),
        (Op::Sub, [a]) => int(number(a)?.checked_neg()),
        (Op::Sub, [a, b]) => int(number(a)?.checked_sub(number(b)?)),
        (Op::Mul, [a, b]) => int(number(a)?.checked_mul(number(b)?)),
        (Op::Div, [a, b]) => int(number(a)?.checked_div(number(b)?)),
        (Op::Rem, [a, b]) => int(number(a)?.checked_rem(number(b)?)),
        (Op::Abs, [a]) => int(number(a)?.checked_abs()),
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
        (Op::Like, [a, pattern]) => Ok(Value::Bool(like(text(a)?, text(pattern)?))),
        _ => Err(QueryError::Type),
    }
}

/// Whether `s` matches, where `%` stands for anything and `_` for one
/// character.
fn like(s: &str, pattern: &str) -> bool {
    let (mut s, mut p) = (s.chars(), pattern.chars());
    // Where to go on after the last `%` if what follows does not match.
    let mut retry: Option<(core::str::Chars<'_>, core::str::Chars<'_>)> = None;
    loop {
        let before = s.clone();
        let matched = match (p.next(), s.next()) {
            (None, None) => return true,
            (Some('%'), _) => {
                s = before.clone();
                retry = Some((before, p.clone()));
                true
            }
            (Some('_'), Some(_)) => true,
            (Some(a), Some(b)) => a == b,
            _ => false,
        };
        if !matched {
            let Some((from, after)) = &mut retry else {
                return false;
            };
            if from.next().is_none() {
                return false;
            }
            (s, p) = (from.clone(), after.clone());
        }
    }
}

/// A group's result so far.
fn fold(f: Fold, so_far: &mut Value, v: Value) -> Result<(), QueryError> {
    if v == Value::Null {
        return Ok(());
    }
    *so_far = match (f, &*so_far) {
        (Fold::Count, n) => Value::Int(number(n)?.checked_add(1).ok_or(QueryError::Range)?),
        (Fold::Sum, Value::Null) => Value::Int(number(&v)?),
        (Fold::Sum, n) => {
            let sum = number(n)?.checked_add(number(&v)?);
            Value::Int(sum.ok_or(QueryError::Range)?)
        }
        (Fold::Min | Fold::Max, Value::Null) => v,
        (Fold::Min | Fold::Max, old) => {
            let less = compare(&v, old)?.is_some_and(core::cmp::Ordering::is_lt);
            if less == (f == Fold::Min) {
                v
            } else {
                return Ok(());
            }
        }
    };
    Ok(())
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
            Step::Join {
                left,
                other,
                width,
                equal,
                on,
            } => {
                let other = run(other, outer, loaded)?;
                let mut index: BTreeMap<Vec<&Value>, Vec<&Row>> = BTreeMap::new();
                for r in &other {
                    let k = equal.iter().filter_map(|(_, b)| r.get(*b)).collect();
                    index.entry(k).or_default().push(r);
                }
                let mut out = Vec::new();
                for row in &rows {
                    let k: Vec<&Value> = equal.iter().filter_map(|(a, _)| row.get(*a)).collect();
                    let before = out.len();
                    for r in index.get(&k).into_iter().flatten() {
                        let pair: Row = row.iter().chain(*r).cloned().collect();
                        if holds(on, &env(&pair, outer, loaded))? {
                            out.push(pair);
                        }
                    }
                    if *left && out.len() == before {
                        let nulls = core::iter::repeat_n(Value::Null, *width);
                        out.push(row.iter().cloned().chain(nulls).collect());
                    }
                }
                rows = out;
            }
            Step::Group(keys, folds) => {
                let start = || -> Row {
                    let count = |f: &Fold| *f == Fold::Count;
                    let first =
                        |(f, _): &(Fold, _)| if count(f) { Value::Int(0) } else { Value::Null };
                    folds.iter().map(first).collect()
                };
                let mut groups: BTreeMap<Row, Row> = BTreeMap::new();
                if keys.is_empty() {
                    groups.insert(Row::new(), start());
                }
                for row in &rows {
                    let group = groups.entry(all(keys, row)?).or_insert_with(start);
                    for ((f, e), so_far) in folds.iter().zip(group) {
                        let v = match e {
                            Some(e) => eval(e, &env(row, outer, loaded))?,
                            None => Value::Bool(true),
                        };
                        fold(*f, so_far, v)?;
                    }
                }
                let joined = |(mut k, f): (Row, Row)| {
                    k.extend(f);
                    k
                };
                rows = groups.into_iter().map(joined).collect();
            }
            Step::Project(es) => {
                for row in &mut rows {
                    *row = all(es, row)?;
                }
            }
            Step::Distinct => {
                let mut seen = BTreeSet::new();
                rows.retain(|r| seen.insert(r.clone()));
            }
            Step::Sort(by) => {
                let mut keyed = Vec::new();
                for row in rows {
                    let mut k = Vec::new();
                    for (e, descending) in by {
                        let v = eval(e, &env(&row, outer, loaded))?;
                        k.push(if *descending {
                            (None, Some(Reverse(v)))
                        } else {
                            (Some(v), None)
                        });
                    }
                    keyed.push((k, row));
                }
                keyed.sort_by(|a, b| a.0.cmp(&b.0));
                rows = keyed.into_iter().map(|(_, r)| r).collect();
            }
            Step::Limit(n, skip) => {
                rows = rows.into_iter().skip(*skip).take(*n).collect();
            }
            Step::Union(q) => rows.extend(run(q, outer, loaded)?),
        }
    }
    Ok(rows)
}

/// Parts that all have to hold.
pub(crate) fn parts(e: &Expr) -> Vec<&Expr> {
    match e {
        Expr::Call(Op::And, args) => args.iter().flat_map(parts).collect(),
        e => vec![e],
    }
}
