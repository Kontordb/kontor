//! Aggregates over groups of rows, and window functions over partitions.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;

use kontor_ir::value::{self, Decimal, Float};
use kontor_ir::{Fold, Json, Op, Unit, Value};

use crate::eval::{Env, Expr, Key, Sorted, arith, compare, eval, holds, order_rows, truth};
use crate::json::{object, to_json};
use crate::{QueryError, Row, func};

/// An aggregate, planned.
#[derive(Debug)]
pub(crate) struct Agg {
    pub(crate) fold: Fold,
    pub(crate) args: Vec<Expr>,
    pub(crate) distinct: bool,
    pub(crate) filter: Option<Expr>,
    pub(crate) order: Vec<Sorted>,
}

/// A window function, planned.
#[derive(Debug)]
pub(crate) struct Win {
    pub(crate) agg: Agg,
    pub(crate) partition: Vec<Expr>,
    pub(crate) order: Vec<Sorted>,
    pub(crate) unit: Unit,
    pub(crate) start: Edge,
    pub(crate) end: Edge,
}

/// One end of a frame, planned. Offsets use no columns.
#[derive(Debug)]
pub(crate) enum Edge {
    UnboundedPreceding,
    Preceding(Expr),
    Current,
    Following(Expr),
    UnboundedFollowing,
}

/// Where a query's rows are evaluated.
#[derive(Clone, Copy)]
pub(crate) struct Place<'a> {
    pub(crate) outer: Option<&'a Env<'a>>,
    pub(crate) loaded: &'a [Vec<Row>],
}

impl Place<'_> {
    fn eval(&self, e: &Expr, row: &[Value]) -> Result<Value, QueryError> {
        eval(
            e,
            &Env {
                row,
                outer: self.outer,
                loaded: self.loaded,
            },
        )
    }

    fn holds(&self, e: &Expr, row: &[Value]) -> Result<bool, QueryError> {
        holds(
            e,
            &Env {
                row,
                outer: self.outer,
                loaded: self.loaded,
            },
        )
    }

    fn all(&self, es: &[Expr], row: &[Value]) -> Result<Row, QueryError> {
        es.iter().map(|e| self.eval(e, row)).collect()
    }
}

/// What an aggregate has seen so far.
#[derive(Clone)]
enum State {
    Count(i64),
    /// A sum, and for `avg` how many.
    Sum(Value, i64),
    Least(Value),
    Most(Value),
    Bool(Option<bool>),
    Text(Option<String>),
    Array(Option<Vec<Value>>),
    /// JSON items, or members by key, and whether keys must differ.
    Json(Option<Vec<(String, Json)>>, bool),
    /// How many, their mean, and the sum of squared distances from it
    /// (Welford's method); and while every value is exact, their sum and
    /// the sum of their squares.
    Moments(u64, f64, f64, Option<(Decimal, Decimal)>),
}

/// An aggregate over some rows, fed one row at a time.
#[derive(Clone)]
pub(crate) struct Acc {
    fold: Fold,
    state: State,
    /// Rows kept to sort or to drop duplicates first: their order keys and
    /// arguments.
    kept: Option<Vec<(Row, Row)>>,
}

impl Acc {
    pub(crate) fn new(a: &Agg) -> Self {
        let state = match a.fold {
            Fold::Count => State::Count(0),
            Fold::Sum | Fold::Avg => State::Sum(Value::Null, 0),
            Fold::Min => State::Least(Value::Null),
            Fold::Max => State::Most(Value::Null),
            Fold::BoolAnd | Fold::BoolOr => State::Bool(None),
            Fold::StringAgg => State::Text(None),
            Fold::ArrayAgg => State::Array(None),
            Fold::JsonArrayAgg | Fold::JsonObjectAgg => State::Json(None, false),
            _ => State::Moments(
                0,
                0.0,
                0.0,
                Some((Decimal::from_int(0), Decimal::from_int(0))),
            ),
        };
        let kept = (a.distinct || !a.order.is_empty()).then(Vec::new);
        Self {
            fold: a.fold,
            state,
            kept,
        }
    }

    /// Takes a row into account, if the filter lets it.
    pub(crate) fn row(&mut self, a: &Agg, row: &[Value], at: Place<'_>) -> Result<(), QueryError> {
        if let Some(f) = &a.filter
            && !at.holds(f, row)?
        {
            return Ok(());
        }
        let args = at.all(&a.args, row)?;
        match &mut self.kept {
            Some(kept) => {
                let order = a.order.iter().map(|o| at.eval(&o.by, row));
                kept.push((order.collect::<Result<_, _>>()?, args));
                Ok(())
            }
            None => self.add(&args),
        }
    }

    fn add(&mut self, args: &[Value]) -> Result<(), QueryError> {
        let v = args.first().cloned().unwrap_or(Value::Bool(true));
        if let State::Json(items, once) = &mut self.state {
            let items = items.get_or_insert_with(Vec::new);
            let (k, v, absent) = match (self.fold, args) {
                (Fold::JsonArrayAgg, [v, absent]) => (String::new(), v, absent),
                (_, [k, v, absent, unique]) => match k {
                    _ if *unique == Value::Bool(true) && !*once => {
                        *once = true;
                        return self.add(args);
                    }
                    Value::Null => return Err(QueryError::Null("key".into())),
                    k => (value::to_text(k).unwrap_or_default(), v, absent),
                },
                _ => return Err(QueryError::Shape),
            };
            // Objects leave out JSON nulls too, as PostgreSQL's do.
            let object = self.fold == Fold::JsonObjectAgg;
            let null = matches!(v, Value::Null) || (object && matches!(v, Value::Json(Json::Null)));
            if null && *absent == Value::Bool(true) {
                return Ok(());
            }
            items.push((k, to_json(v)?));
            return Ok(());
        }
        if v == Value::Null && self.fold != Fold::ArrayAgg {
            return Ok(());
        }
        let range = || QueryError::Range;
        let least = self.fold == Fold::Min;
        let fold = self.fold;
        match &mut self.state {
            State::Count(n) => *n = n.checked_add(1).ok_or_else(range)?,
            State::Sum(sum, n) => {
                *sum = match &*sum {
                    Value::Null => match v {
                        Value::Int(_)
                        | Value::Decimal(_)
                        | Value::Float(_)
                        | Value::Interval(_) => v,
                        _ => return Err(QueryError::Type),
                    },
                    s => plus(s, &v)?,
                };
                *n = n.checked_add(1).ok_or_else(range)?;
            }
            State::Least(m) | State::Most(m) => {
                if *m == Value::Null {
                    *m = v;
                } else {
                    let o = compare(&v, m)?.ok_or(QueryError::Type)?;
                    if (least && o.is_lt()) || (!least && o.is_gt()) {
                        *m = v;
                    }
                }
            }
            State::Bool(b) => {
                let x = truth(&v)?.ok_or(QueryError::Corrupt)?;
                *b = Some(match (*b, fold) {
                    (None, _) => x,
                    (Some(y), Fold::BoolAnd) => x && y,
                    (Some(y), _) => x || y,
                });
            }
            State::Text(t) => {
                let Value::Text(s) = &v else {
                    return Err(QueryError::Type);
                };
                match t {
                    None => *t = Some(s.clone()),
                    Some(t) => {
                        match args.get(1) {
                            Some(Value::Text(sep)) => t.push_str(sep),
                            Some(Value::Null) | None => {}
                            Some(_) => return Err(QueryError::Type),
                        }
                        t.push_str(s);
                    }
                }
            }
            State::Array(items) => items.get_or_insert_with(Vec::new).push(v),
            State::Json(..) => return Err(QueryError::Corrupt),
            State::Moments(n, mean, m2, exact) => {
                let x = float(&v)?;
                let d = match &v {
                    Value::Int(i) => Some(Decimal::from_int(*i)),
                    Value::Decimal(d) => Some(*d),
                    _ => None,
                };
                *exact = exact.zip(d).and_then(|((s, sq), d)| {
                    Some((s.checked_add(d)?, sq.checked_add(d.checked_mul(d)?)?))
                });
                *n = n.checked_add(1).ok_or_else(range)?;
                let count = value::int_to_f64(i64::try_from(*n).map_err(|_| range())?);
                let delta = x - *mean;
                *mean += delta / count;
                *m2 += delta * (x - *mean);
            }
        }
        Ok(())
    }

    /// The result for the rows so far.
    pub(crate) fn result(&self, a: &Agg) -> Result<Value, QueryError> {
        if let Some(kept) = &self.kept {
            let mut kept: Vec<&(Row, Row)> = kept.iter().collect();
            kept.sort_by(|(x, _), (y, _)| order_rows(x, y, &a.order));
            let mut seen = BTreeSet::new();
            let mut plain = Self {
                kept: None,
                ..self.clone()
            };
            for (_, args) in kept {
                if a.distinct && !seen.insert(Key(args.clone())) {
                    continue;
                }
                plain.add(args)?;
            }
            return plain.result(a);
        }
        let range = || QueryError::Range;
        Ok(match &self.state {
            State::Count(n) => Value::Int(*n),
            State::Sum(sum, n) if self.fold == Fold::Avg => match sum {
                Value::Null => Value::Null,
                Value::Int(s) => {
                    let s = Value::Decimal(Decimal::from_int(*s));
                    arith(Op::Div, &s, &Value::Int(*n))?
                }
                s => arith(Op::Div, s, &Value::Int(*n))?,
            },
            State::Sum(sum, _) | State::Least(sum) | State::Most(sum) => sum.clone(),
            State::Bool(b) => b.map_or(Value::Null, Value::Bool),
            State::Text(t) => t.clone().map_or(Value::Null, Value::Text),
            State::Array(items) => items.clone().map_or(Value::Null, Value::Array),
            State::Json(None, _) => Value::Null,
            State::Json(Some(items), _) if self.fold == Fold::JsonArrayAgg => {
                Value::Json(Json::Array(items.iter().map(|(_, j)| j.clone()).collect()))
            }
            State::Json(Some(members), unique) => Value::Json(object(members.clone(), *unique)?),
            State::Moments(n, _, m2, exact) => {
                let sample = matches!(self.fold, Fold::VarSamp | Fold::StddevSamp);
                let least = if sample { 2 } else { 1 };
                if *n < least {
                    return Ok(Value::Null);
                }
                let n = i64::try_from(*n).map_err(|_| range())?;
                let less = if sample { n.saturating_sub(1) } else { n };
                let var = exact
                    .and_then(|(s, sq)| exact_variance(n, less, s, sq))
                    .unwrap_or_else(|| (*m2 / value::int_to_f64(less)).max(0.0));
                let x = if matches!(self.fold, Fold::StddevSamp | Fold::StddevPop) {
                    value::sqrt(var)
                } else {
                    var
                };
                Value::Float(Float::new(x))
            }
        })
    }
}

/// The variance of `n` exact numbers from their sum and the sum of their
/// squares: (n Σx² - (Σx)²) / (n m), where m is n or n - 1.
fn exact_variance(n: i64, m: i64, s: Decimal, sq: Decimal) -> Option<f64> {
    let n = Decimal::from_int(n);
    let num = n.checked_mul(sq)?.checked_sub(s.checked_mul(s)?)?;
    let den = n.checked_mul(Decimal::from_int(m))?;
    // As many digits as fit, so that the quotient has them too.
    let wide = (num.scale()..=38)
        .rev()
        .find_map(|scale| num.rescale(scale))?;
    Some(wide.checked_div(den)?.to_f64().max(0.0))
}

/// A sum, which becomes a decimal when integers overflow.
fn plus(a: &Value, b: &Value) -> Result<Value, QueryError> {
    if let (Value::Int(x), Value::Int(y)) = (a, b)
        && x.checked_add(*y).is_none()
    {
        let d = |n: i64| Value::Decimal(Decimal::from_int(n));
        return arith(Op::Add, &d(*x), &d(*y));
    }
    arith(Op::Add, a, b)
}

fn float(v: &Value) -> Result<f64, QueryError> {
    Ok(match v {
        Value::Int(n) => value::int_to_f64(*n),
        Value::Decimal(d) => d.to_f64(),
        Value::Float(x) => x.get(),
        _ => return Err(QueryError::Type),
    })
}

/// One row per group: the keys, then the aggregates.
pub(crate) fn group(
    rows: &[Row],
    keys: &[Expr],
    aggs: &[Agg],
    at: Place<'_>,
) -> Result<Vec<Row>, QueryError> {
    let start = || -> Vec<Acc> { aggs.iter().map(Acc::new).collect() };
    let mut groups: BTreeMap<Key, Vec<Acc>> = BTreeMap::new();
    if keys.is_empty() {
        groups.insert(Key(Row::new()), start());
    }
    for row in rows {
        let group = groups.entry(Key(at.all(keys, row)?)).or_insert_with(start);
        for (a, acc) in aggs.iter().zip(group) {
            acc.row(a, row, at)?;
        }
    }
    let mut out = Vec::new();
    for (Key(mut k), accs) in groups {
        for (a, acc) in aggs.iter().zip(&accs) {
            k.push(acc.result(a)?);
        }
        out.push(k);
    }
    Ok(out)
}

/// Adds the results of window functions to each row.
pub(crate) fn windows(rows: &mut [Row], wins: &[Win], at: Place<'_>) -> Result<(), QueryError> {
    let mut results: Vec<Vec<Value>> = Vec::new();
    for w in wins {
        results.push(window(rows, w, at)?);
    }
    for (i, row) in rows.iter_mut().enumerate() {
        for r in &results {
            row.push(r.get(i).cloned().ok_or(QueryError::Corrupt)?);
        }
    }
    Ok(())
}

/// What gap filling fills: see `kontor_ir::GapFill`.
#[derive(Debug)]
pub(crate) struct Fill {
    /// The column of the buckets.
    pub(crate) bucket: usize,
    /// The columns of the partitions.
    pub(crate) partition: Vec<usize>,
    /// How many columns the rows have.
    pub(crate) columns: usize,
    pub(crate) width: Expr,
    pub(crate) start: Expr,
    pub(crate) finish: Expr,
}

/// The most buckets gap filling makes in a partition.
const MAX_BUCKETS: usize = 1_000_000;

/// Adds the buckets that each partition lacks, and the column that says
/// which rows were added; the rows come out in order of partition and then
/// bucket.
pub(crate) fn gap_fill(rows: Vec<Row>, f: &Fill, at: Place<'_>) -> Result<Vec<Row>, QueryError> {
    let width = at.eval(&f.width, &[])?;
    let start = at.eval(&f.start, &[])?;
    let finish = at.eval(&f.finish, &[])?;
    if [&width, &start, &finish]
        .iter()
        .any(|v| matches!(v, Value::Null))
    {
        return Err(QueryError::Range);
    }
    let buckets = func::buckets(&width, &start, &finish, MAX_BUCKETS)?;
    let mut parts: BTreeMap<Key, BTreeMap<Key, Vec<Row>>> = BTreeMap::new();
    for mut row in rows {
        let part = f
            .partition
            .iter()
            .map(|i| row.get(*i).cloned().ok_or(QueryError::Corrupt));
        let part = Key(part.collect::<Result<_, _>>()?);
        let bucket = row.get(f.bucket).cloned().ok_or(QueryError::Corrupt)?;
        row.push(Value::Bool(false));
        parts
            .entry(part)
            .or_default()
            .entry(Key(vec![bucket]))
            .or_default()
            .push(row);
    }
    if parts.is_empty() && f.partition.is_empty() {
        parts.insert(Key(Vec::new()), BTreeMap::new());
    }
    let mut out = Vec::new();
    for (Key(part), mut have) in parts {
        for b in &buckets {
            let k = Key(vec![b.clone()]);
            if have.contains_key(&k) {
                continue;
            }
            let mut row = vec_of(f.columns);
            for (i, v) in f.partition.iter().zip(&part) {
                *row.get_mut(*i).ok_or(QueryError::Corrupt)? = v.clone();
            }
            *row.get_mut(f.bucket).ok_or(QueryError::Corrupt)? = b.clone();
            row.push(Value::Bool(true));
            have.insert(k, vec![row]);
        }
        out.extend(have.into_values().flatten());
    }
    Ok(out)
}

/// For each place of a partition, the nearest place before it and after it
/// that gap filling did not add, if any.
/// The places of a partition's nearest rows before and after a place.
type Around = (Option<usize>, Option<usize>);

fn neighbours(part: &Part<'_>, w: &Win, at: Place<'_>) -> Result<Vec<Around>, QueryError> {
    let gap = w.agg.args.get(1).ok_or(QueryError::Corrupt)?;
    let mut real = Vec::with_capacity(part.len());
    for p in 0..part.len() {
        real.push(at.eval(gap, part.row(p)?)? != Value::Bool(true));
    }
    let mut out = vec![(None, None); part.len()];
    let mut last = None;
    for (p, r) in real.iter().enumerate() {
        if let Some(slot) = out.get_mut(p) {
            slot.0 = last;
        }
        if *r {
            last = Some(p);
        }
    }
    let mut next = None;
    for (p, r) in real.iter().enumerate().rev() {
        if let Some(slot) = out.get_mut(p) {
            slot.1 = next;
        }
        if *r {
            next = Some(p);
        }
    }
    Ok(out)
}

/// A bucket as a number, to measure the distance between two.
fn position(v: &Value) -> Result<i64, QueryError> {
    match v {
        Value::Int(n) | Value::Timestamp(n) | Value::TimestampTz(n) => Ok(*n),
        Value::Date(d) => Ok(i64::from(*d)),
        _ => Err(QueryError::Type),
    }
}

/// The value at bucket `t` on the line from `(t0, y0)` to `(t1, y1)`, as
/// TimescaleDB computes it: `(y0 (t1 - t) + y1 (t - t0)) / (t1 - t0)`,
/// exactly and rounded to the nearest for integers, halves away from zero.
fn interpolate(y0: &Value, y1: &Value, t0: i64, t1: i64, t: i64) -> Result<Value, QueryError> {
    if matches!(y0, Value::Null) || matches!(y1, Value::Null) {
        return Ok(Value::Null);
    }
    let span = t1
        .checked_sub(t0)
        .filter(|s| *s > 0)
        .ok_or(QueryError::Corrupt)?;
    let (left, gone) = (
        t1.checked_sub(t).ok_or(QueryError::Range)?,
        t.checked_sub(t0).ok_or(QueryError::Range)?,
    );
    match (y0, y1) {
        (Value::Int(a), Value::Int(b)) => {
            let num = i128::from(*a)
                .checked_mul(i128::from(left))
                .zip(i128::from(*b).checked_mul(i128::from(gone)))
                .and_then(|(x, y)| x.checked_add(y))
                .ok_or(QueryError::Range)?;
            let span = i128::from(span);
            let q = num.checked_div(span).ok_or(QueryError::Range)?;
            let r = num.checked_rem(span).ok_or(QueryError::Range)?;
            let twice = r.checked_mul(2).ok_or(QueryError::Range)?.abs();
            let q = if twice >= span {
                q.checked_add(r.signum()).ok_or(QueryError::Range)?
            } else {
                q
            };
            Ok(Value::Int(i64::try_from(q).map_err(|_| QueryError::Range)?))
        }
        (Value::Float(a), Value::Float(b)) => {
            let (a, b) = (a.get(), b.get());
            if a.to_bits() == b.to_bits() {
                return Ok(Value::Float(Float::new(a)));
            }
            let f = |n: i64| value::int_to_f64(n);
            Ok(Value::Float(Float::new(
                (a * f(left) + b * f(gone)) / f(span),
            )))
        }
        _ => {
            let x = arith(Op::Mul, y0, &Value::Int(left))?;
            let y = arith(Op::Mul, y1, &Value::Int(gone))?;
            arith(Op::Div, &arith(Op::Add, &x, &y)?, &Value::Int(span))
        }
    }
}

/// A partition's rows in order, with where each one's peers start and end.
struct Part<'a> {
    /// Indexes of rows, in order.
    at: Vec<usize>,
    /// Their order keys.
    keys: Vec<Row>,
    /// For each place, the first place of its peers and the place after the
    /// last.
    peers: Vec<(usize, usize)>,
    /// For each place, the number of its peer group, from 0.
    group: Vec<usize>,
    /// Where each peer group starts, and then the end.
    starts: Vec<usize>,
    rows: &'a [Row],
}

impl Part<'_> {
    fn len(&self) -> usize {
        self.at.len()
    }

    fn row(&self, p: usize) -> Result<&[Value], QueryError> {
        let i = self.at.get(p).ok_or(QueryError::Corrupt)?;
        self.rows
            .get(*i)
            .map(Vec::as_slice)
            .ok_or(QueryError::Corrupt)
    }
}

fn window(rows: &[Row], w: &Win, at: Place<'_>) -> Result<Vec<Value>, QueryError> {
    let mut parts: BTreeMap<Key, Vec<(usize, Row)>> = BTreeMap::new();
    for (i, row) in rows.iter().enumerate() {
        let k = Key(at.all(&w.partition, row)?);
        let order = w.order.iter().map(|o| at.eval(&o.by, row));
        let order: Row = order.collect::<Result<_, _>>()?;
        parts.entry(k).or_default().push((i, order));
    }
    let mut out = vec_of(rows.len());
    for (_, mut members) in parts {
        // Stable, so rows equal in order keep theirs.
        members.sort_by(|(_, a), (_, b)| order_rows(a, b, &w.order));
        let (at_rows, keys): (Vec<usize>, Vec<Row>) = members.into_iter().unzip();
        let n = at_rows.len();
        let mut peers = Vec::with_capacity(n);
        let mut group = Vec::with_capacity(n);
        let mut starts = Vec::new();
        let mut p = 0;
        while p < n {
            let mut q = p.saturating_add(1);
            while q < n
                && keys
                    .get(q)
                    .zip(keys.get(p))
                    .is_some_and(|(a, b)| order_rows(a, b, &w.order).is_eq())
            {
                q = q.saturating_add(1);
            }
            starts.push(p);
            for _ in p..q {
                peers.push((p, q));
                group.push(starts.len().saturating_sub(1));
            }
            p = q;
        }
        starts.push(n);
        let part = Part {
            at: at_rows,
            keys,
            peers,
            group,
            starts,
            rows,
        };
        fill(&part, w, at, &mut out)?;
    }
    Ok(out)
}

fn vec_of(n: usize) -> Vec<Value> {
    core::iter::repeat_n(Value::Null, n).collect()
}

/// Computes a window function for each row of a partition.
fn fill(part: &Part<'_>, w: &Win, at: Place<'_>, out: &mut [Value]) -> Result<(), QueryError> {
    let n = part.len();
    let count = |k: usize| i64::try_from(k).map_err(|_| QueryError::Range);
    let share = |a: usize, b: usize| -> Result<Value, QueryError> {
        let (a, b) = (value::int_to_f64(count(a)?), value::int_to_f64(count(b)?));
        Ok(Value::Float(Float::new(a / b)))
    };
    let arg = |i: usize, row: &[Value]| -> Result<Value, QueryError> {
        match w.agg.args.get(i) {
            Some(e) => at.eval(e, row),
            None => Ok(Value::Null),
        }
    };
    // Incremental when every frame starts at the partition's start.
    let mut running: Option<(Acc, usize, Value)> = None;
    let around = if matches!(w.agg.fold, Fold::Locf | Fold::Interpolate) {
        neighbours(part, w, at)?
    } else {
        Vec::new()
    };
    for p in 0..n {
        let row = part.row(p)?;
        let (peer_start, peer_end) = part.peers.get(p).copied().ok_or(QueryError::Corrupt)?;
        let v = match w.agg.fold {
            Fold::RowNumber => Value::Int(count(p.saturating_add(1))?),
            Fold::Rank => Value::Int(count(peer_start.saturating_add(1))?),
            Fold::DenseRank => {
                let g = part.group.get(p).ok_or(QueryError::Corrupt)?;
                Value::Int(count(g.saturating_add(1))?)
            }
            Fold::PercentRank if n > 1 => share(peer_start, n.saturating_sub(1))?,
            Fold::PercentRank => Value::Float(Float::new(0.0)),
            Fold::CumeDist => share(peer_end, n)?,
            Fold::Ntile => match arg(0, row)? {
                Value::Null => Value::Null,
                Value::Int(k) if k > 0 => {
                    let k = usize::try_from(k).unwrap_or(usize::MAX);
                    Value::Int(count(bucket(p, n, k))?)
                }
                Value::Int(_) => return Err(QueryError::Range),
                _ => return Err(QueryError::Type),
            },
            Fold::Lag | Fold::Lead => {
                let off = if w.agg.args.len() > 1 {
                    arg(1, row)?
                } else {
                    Value::Int(1)
                };
                let off = match off {
                    Value::Null => {
                        if let Some(slot) = part.at.get(p).and_then(|i| out.get_mut(*i)) {
                            *slot = Value::Null;
                        }
                        continue;
                    }
                    Value::Int(off) => off,
                    _ => return Err(QueryError::Type),
                };
                let off = if w.agg.fold == Fold::Lag {
                    off.checked_neg().ok_or(QueryError::Range)?
                } else {
                    off
                };
                let target = i64::try_from(p)
                    .ok()
                    .and_then(|p| p.checked_add(off))
                    .and_then(|t| usize::try_from(t).ok())
                    .filter(|t| *t < n);
                match target {
                    Some(t) => arg(0, part.row(t)?)?,
                    None => arg(2, row)?,
                }
            }
            Fold::Locf | Fold::Interpolate => {
                let (before, after) = around.get(p).copied().ok_or(QueryError::Corrupt)?;
                let real = at.eval(w.agg.args.get(1).ok_or(QueryError::Corrupt)?, row)?;
                if real != Value::Bool(true) {
                    arg(0, row)?
                } else if w.agg.fold == Fold::Locf {
                    match before {
                        Some(q) => arg(0, part.row(q)?)?,
                        None => Value::Null,
                    }
                } else {
                    match (before, after) {
                        (Some(a), Some(b)) => {
                            let (ra, rb) = (part.row(a)?, part.row(b)?);
                            let t =
                                |r: &[Value]| -> Result<i64, QueryError> { position(&arg(2, r)?) };
                            interpolate(&arg(0, ra)?, &arg(0, rb)?, t(ra)?, t(rb)?, t(row)?)?
                        }
                        _ => Value::Null,
                    }
                }
            }
            Fold::FirstValue | Fold::LastValue | Fold::NthValue => {
                let (lo, hi) = frame(part, w, p, at)?;
                let pick = match w.agg.fold {
                    Fold::FirstValue => (lo < hi).then_some(lo),
                    Fold::LastValue => (lo < hi).then(|| hi.saturating_sub(1)),
                    _ => match arg(1, row)? {
                        Value::Null => None,
                        Value::Int(k) if k > 0 => usize::try_from(k)
                            .ok()
                            .and_then(|k| lo.checked_add(k.saturating_sub(1)))
                            .filter(|t| *t < hi),
                        Value::Int(_) => return Err(QueryError::Range),
                        _ => return Err(QueryError::Type),
                    },
                };
                match pick {
                    Some(t) => arg(0, part.row(t)?)?,
                    None => Value::Null,
                }
            }
            _ => {
                let (lo, hi) = frame(part, w, p, at)?;
                if matches!(w.start, Edge::UnboundedPreceding) {
                    let (acc, upto, last) =
                        running.get_or_insert_with(|| (Acc::new(&w.agg), 0, Value::Null));
                    if p == 0 || *upto != hi {
                        for q in *upto..hi {
                            acc.row(&w.agg, part.row(q)?, at)?;
                        }
                        *upto = hi.max(*upto);
                        *last = acc.result(&w.agg)?;
                    }
                    last.clone()
                } else {
                    let mut acc = Acc::new(&w.agg);
                    for q in lo..hi {
                        acc.row(&w.agg, part.row(q)?, at)?;
                    }
                    acc.result(&w.agg)?
                }
            }
        };
        let i = part.at.get(p).ok_or(QueryError::Corrupt)?;
        *out.get_mut(*i).ok_or(QueryError::Corrupt)? = v;
    }
    Ok(())
}

/// Which of `k` buckets place `p` of `n` is in, from 1: the first `n % k`
/// buckets have one row more than the others.
fn bucket(p: usize, n: usize, k: usize) -> usize {
    let size = n.checked_div(k).unwrap_or(0);
    let bigger = n.checked_rem(k).unwrap_or(0);
    let big = size.saturating_add(1);
    let in_big = bigger.saturating_mul(big);
    if p < in_big {
        p.checked_div(big).unwrap_or(0).saturating_add(1)
    } else {
        let rest = p.saturating_sub(in_big).checked_div(size).unwrap_or(0);
        bigger.saturating_add(rest).saturating_add(1)
    }
}

/// The places of the frame of place `p`: from the first, up to before the
/// second.
fn frame(part: &Part<'_>, w: &Win, p: usize, at: Place<'_>) -> Result<(usize, usize), QueryError> {
    let n = part.len();
    let (peer_start, peer_end) = part.peers.get(p).copied().ok_or(QueryError::Corrupt)?;
    let offset = |e: &Expr| -> Result<Value, QueryError> {
        match at.eval(e, &[])? {
            Value::Null => Err(QueryError::Range),
            v => Ok(v),
        }
    };
    let rows = |e: &Expr| -> Result<usize, QueryError> {
        match offset(e)? {
            Value::Int(k) => usize::try_from(k).map_err(|_| QueryError::Range),
            _ => Err(QueryError::Type),
        }
    };
    let g = part.group.get(p).copied().ok_or(QueryError::Corrupt)?;
    let groups = part.starts.len().saturating_sub(1);
    let group_start = |g: usize| part.starts.get(g.min(groups)).copied().unwrap_or(n);
    let edge = |e: &Edge, end: bool| -> Result<usize, QueryError> {
        Ok(match (e, w.unit) {
            (Edge::UnboundedPreceding, _) => 0,
            (Edge::UnboundedFollowing, _) => n,
            (Edge::Current, Unit::Rows) => {
                if end {
                    p.saturating_add(1)
                } else {
                    p
                }
            }
            (Edge::Current, _) => {
                if end {
                    peer_end
                } else {
                    peer_start
                }
            }
            (Edge::Preceding(k), Unit::Rows) => {
                let q = p.checked_sub(rows(k)?);
                match (q, end) {
                    (Some(q), true) => q.saturating_add(1),
                    (Some(q), false) => q,
                    (None, _) => 0,
                }
            }
            (Edge::Following(k), Unit::Rows) => {
                let q = p.saturating_add(rows(k)?);
                if end { q.saturating_add(1) } else { q }.min(n)
            }
            (Edge::Preceding(k), Unit::Groups) => match g.checked_sub(rows(k)?) {
                Some(h) if end => group_start(h.saturating_add(1)),
                Some(h) => group_start(h),
                None => 0,
            },
            (Edge::Following(k), Unit::Groups) => {
                let h = g.saturating_add(rows(k)?);
                if end {
                    group_start(h.saturating_add(1))
                } else {
                    group_start(h)
                }
            }
            (Edge::Preceding(k) | Edge::Following(k), Unit::Range) => {
                let back = matches!(e, Edge::Preceding(_));
                range_edge(part, w, p, offset(k)?, back, end, (peer_start, peer_end))?
            }
        })
    };
    let lo = edge(&w.start, false)?;
    let hi = edge(&w.end, true)?;
    Ok((lo.min(n), hi.min(n).max(lo.min(n))))
}

/// A `RANGE` edge at `off` from place `p`'s order key: back is towards the
/// start of the order.
fn range_edge(
    part: &Part<'_>,
    w: &Win,
    p: usize,
    off: Value,
    back: bool,
    end: bool,
    peers: (usize, usize),
) -> Result<usize, QueryError> {
    let o = w.order.first().ok_or(QueryError::Shape)?;
    let key = |q: usize| part.keys.get(q).and_then(|k| k.first());
    let v = key(p).ok_or(QueryError::Corrupt)?;
    if *v == Value::Null {
        // Nulls are only near each other.
        return Ok(if end { peers.1 } else { peers.0 });
    }
    let negative = match &off {
        Value::Interval(i) => i.length() < 0,
        off => compare(off, &Value::Int(0))?
            .ok_or(QueryError::Type)?
            .is_lt(),
    };
    if negative {
        return Err(QueryError::Range);
    }
    // Towards the start of the order is down when ascending.
    let down = back != o.descending;
    let bound = arith(if down { Op::Sub } else { Op::Add }, v, &off)?;
    // Where a key is relative to the bound, in the order of the window.
    let place = |k: &Value| -> Result<Ordering, QueryError> {
        let c = compare(k, &bound)?.ok_or(QueryError::Type)?;
        Ok(if o.descending { c.reverse() } else { c })
    };
    let n = part.len();
    // Nulls are at one end, and the rest is sorted.
    let (lo, hi) = if o.nulls_first {
        let first = (0..n).find(|q| key(*q) != Some(&Value::Null)).unwrap_or(n);
        (first, n)
    } else {
        let last = (0..n).find(|q| key(*q) == Some(&Value::Null)).unwrap_or(n);
        (0, last)
    };
    // The first place past the bound: at or after it to start, after it to
    // end.
    let (mut a, mut b) = (lo, hi);
    while a < b {
        let mid = a.saturating_add(b.saturating_sub(a) / 2);
        let k = key(mid).ok_or(QueryError::Corrupt)?;
        let past = match place(k)? {
            Ordering::Less => false,
            Ordering::Equal => !end,
            Ordering::Greater => true,
        };
        if past {
            b = mid;
        } else {
            a = mid.saturating_add(1);
        }
    }
    Ok(a)
}
