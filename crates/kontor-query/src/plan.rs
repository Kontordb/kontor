//! Turns statements into steps whose names are resolved, with the policies of
//! their tables, and finds which rows they need.

use alloc::borrow::ToOwned as _;
use alloc::boxed::Box;
use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::{OnceCell, RefCell};
use core::mem;

use kontor_ir::{
    Action, Aggregate, Bound, Expr as Ir, Frame, Join, JsonSpec, JsonTable as IrTable, OnFail, Op,
    Order, Query, Statement, Step as IrStep, Table, TableColumn as IrColumn, Type, Unit, Value,
    Window,
};

use crate::catalog::IndexKey;
use crate::eval::{
    Env, Expr, Fail, JsonCall, Sorted, Spec, Step, Sub, Table as JsonRows, TableColumn, Udf, Work,
    eval, holds, parts, run, truth,
};
use crate::fold::{Agg, Edge, Win};
use crate::row::{fit, key, write};
use crate::{Catalog, QueryError, Row, TableInfo};

/// Queries and expressions nest at most this deep, with their policies.
const DEPTH: u32 = 100;

/// Rows that a plan needs. It can be given more.
#[derive(Debug)]
pub struct Scan {
    /// The table.
    pub table: Table,
    /// What the sealed columns have to be, where that is known.
    pub sealed: Vec<Option<Value>>,
    /// Where they start.
    pub lo: Vec<u8>,
    /// Where they end, or `None` for the one row at the start.
    pub hi: Option<Vec<u8>>,
    /// The index that `lo` and `hi` are in, if not the table.
    pub via: Option<u32>,
    /// Columns, and values indexes compute, that are compared with values:
    /// by their slots.
    bounds: Vec<(usize, Op, Value)>,
    /// When the query wants only the rows nearest a vector, the index that
    /// finds candidates for them, in place of `lo` and `hi`.
    pub near: Option<Near>,
}

/// Rows whose vectors an index finds near another: candidates, which the
/// query then sorts by their exact distances.
#[derive(Clone, PartialEq, Debug)]
pub struct Near {
    /// The vector index.
    pub index: u32,
    /// The vector they are near.
    pub to: kontor_ir::Vector,
    /// How many candidates to look at in each partition.
    pub count: usize,
}

/// How many candidates a search for near vectors looks at, at least:
/// pgvector's `hnsw.ef_search`.
pub const EF_SEARCH: usize = 40;

/// A changed row.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Change {
    /// The row before, unless it is new.
    pub old: Option<Row>,
    /// The row after, unless it is removed.
    pub new: Option<Row>,
}

/// A statement that is ready to run.
#[derive(Debug)]
pub struct Plan {
    /// The names of the results.
    pub columns: Vec<String>,
    /// The rows it needs.
    pub scans: Vec<Scan>,
    /// For each scan the query plans, which of `scans` it reads: a query
    /// that reads the same range twice, as each join of `GRAPH_TABLE` does,
    /// loads it once. Empty when each reads its own.
    shared: Vec<usize>,
    steps: Vec<Step>,
    write: Option<Write>,
}

/// How rows are written.
#[derive(Debug)]
struct Write {
    table: Table,
    kind: Kind,
    columns: Vec<(String, kontor_ir::Type, bool)>,
    checks: Vec<Expr>,
    allowed: Option<Expr>,
    /// What each changed row gives back, of the row after or for a delete
    /// before.
    returning: Option<Vec<Expr>>,
    /// What an insert does with a row that is there.
    conflict: Option<Resolve>,
}

#[derive(Debug)]
enum Kind {
    /// Where each value goes, and the defaults of the other columns.
    Insert(Vec<usize>, Vec<(usize, Expr)>),
    /// Which columns get which values.
    Update(Vec<(usize, Expr)>),
    Delete,
}

/// Which rows an insert's row can conflict with.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Target {
    /// Rows with its primary key or the values of any unique index.
    Any,
    /// Rows with its primary key.
    Key,
    /// Rows with its values in this unique index.
    Index(u32),
}

/// `ON CONFLICT`.
#[derive(Debug)]
struct Resolve {
    target: Target,
    /// The changes and when to make them, over the row that is there and
    /// then the new one; none to do nothing.
    update: Option<(Vec<(usize, Expr)>, Expr)>,
    /// Which rows that are there the policies let it update.
    allowed: Option<Expr>,
}

impl Plan {
    /// Plans a statement for `principal`.
    pub fn new(
        catalog: &Catalog,
        s: &Statement,
        params: &[Value],
        principal: &[u8],
    ) -> Result<Self, QueryError> {
        let mut p = Planner {
            catalog,
            params,
            principal,
            scans: Vec::new(),
            depth: DEPTH,
            reach: usize::MAX,
            work: Vec::new(),
        };
        let (steps, columns, write) = match s {
            Statement::Select(q) => {
                let out = p.query(q, None)?;
                let names = out.columns.iter().map(|c| last(c).to_owned()).collect();
                (out.steps, names, None)
            }
            Statement::Returning(s, items) => {
                let (steps, mut w) = p.change(s)?;
                let t = catalog.table(&w.table)?;
                let names = columns(t, &t.schema.table.name);
                let scope = Scope::new(&names, None);
                let (names, exprs): (Vec<String>, Vec<Expr>) = if items.is_empty() {
                    let all = t.schema.columns.iter().enumerate();
                    all.map(|(i, c)| (c.name.clone(), Expr::Cell(0, i))).unzip()
                } else {
                    let mut out = (Vec::new(), Vec::new());
                    for (name, e) in items {
                        out.0.push(name.clone());
                        out.1.push(p.expr(e, &scope)?);
                    }
                    out
                };
                w.returning = Some(exprs);
                (steps, names, Some(w))
            }
            s => {
                let (steps, w) = p.change(s)?;
                (steps, Vec::new(), Some(w))
            }
        };
        let mut scans = p.scans;
        for s in &mut scans {
            s.narrow(catalog.table(&s.table)?);
        }
        // Reads of one range, once.
        let mut shared = Vec::new();
        if write.is_none() {
            let mut unique: Vec<Scan> = Vec::new();
            for s in scans {
                let same = |u: &Scan| {
                    u.table == s.table
                        && u.sealed == s.sealed
                        && u.lo == s.lo
                        && u.hi == s.hi
                        && u.via == s.via
                        && u.near == s.near
                };
                if let Some(i) = unique.iter().position(same) {
                    shared.push(i);
                } else {
                    shared.push(unique.len());
                    unique.push(s);
                }
            }
            if shared.iter().enumerate().all(|(i, j)| i == *j) {
                shared.clear();
            }
            scans = unique;
        }
        Ok(Self {
            columns,
            scans,
            shared,
            steps,
            write,
        })
    }

    /// The table it writes to.
    pub fn table(&self) -> Option<&Table> {
        self.write.as_ref().map(|w| &w.table)
    }

    /// Whether a write gives rows back.
    pub fn returns(&self) -> bool {
        self.write.as_ref().is_some_and(|w| w.returning.is_some())
    }

    /// What a write gives back of a row it changed.
    pub fn returned(&self, change: &Change, loaded: &[Vec<Row>]) -> Result<Row, QueryError> {
        let w = self.write.as_ref().ok_or(QueryError::Shape)?;
        let exprs = w.returning.as_ref().ok_or(QueryError::Shape)?;
        let row = change.new.as_ref().or(change.old.as_ref());
        let row = row.ok_or(QueryError::Corrupt)?;
        let env = Env {
            row,
            outer: None,
            loaded,
        };
        exprs.iter().map(|e| eval(e, &env)).collect()
    }

    /// Which rows an insert's rows may conflict with, if it says what to do
    /// then. Without, a conflict is an error.
    pub fn conflict(&self) -> Option<Target> {
        let w = self.write.as_ref()?;
        w.conflict.as_ref().map(|c| c.target)
    }

    /// What to do with a row that is there, `old`, when an insert brings
    /// `new`: nothing, or a change of `old`.
    pub fn resolve(
        &self,
        old: &Row,
        new: &Row,
        loaded: &[Vec<Row>],
    ) -> Result<Option<Change>, QueryError> {
        let w = self.write.as_ref().ok_or(QueryError::Shape)?;
        let c = w.conflict.as_ref().ok_or(QueryError::Shape)?;
        let Some((set, when)) = &c.update else {
            return Ok(None);
        };
        let both: Row = old.iter().chain(new).cloned().collect();
        const fn env<'a>(row: &'a [Value], loaded: &'a [Vec<Row>]) -> Env<'a> {
            Env {
                row,
                outer: None,
                loaded,
            }
        }
        if !holds(when, &env(&both, loaded))? {
            return Ok(None);
        }
        if let Some(a) = &c.allowed
            && !holds(a, &env(old, loaded))?
        {
            return Err(QueryError::Forbidden);
        }
        let mut row = old.clone();
        for (i, e) in set {
            *row.get_mut(*i).ok_or(QueryError::Corrupt)? = eval(e, &env(&both, loaded))?;
        }
        w.fit(&mut row)?;
        w.check(&env(&row, loaded))?;
        Ok(Some(Change {
            old: Some(old.clone()),
            new: Some(row),
        }))
    }

    /// The resulting rows, or for a write the rows it is about. `loaded` has the
    /// rows for each scan.
    pub fn rows(&self, loaded: &[Vec<Row>]) -> Result<Vec<Row>, QueryError> {
        if self.shared.is_empty() {
            return run(&self.steps, None, loaded);
        }
        let each = self.shared.iter().map(|i| loaded.get(*i).cloned());
        let each: Option<Vec<Vec<Row>>> = each.collect();
        run(&self.steps, None, &each.ok_or(QueryError::Corrupt)?)
    }

    /// What a write changes. `loaded` has the rows for each scan.
    pub fn changes(&self, loaded: &[Vec<Row>]) -> Result<Vec<Change>, QueryError> {
        const fn env<'a>(row: &'a [Value], loaded: &'a [Vec<Row>]) -> Env<'a> {
            Env {
                row,
                outer: None,
                loaded,
            }
        }
        let w = self.write.as_ref().ok_or(QueryError::Shape)?;
        let mut out = Vec::new();
        for row in self.rows(loaded)? {
            let change = match &w.kind {
                Kind::Delete => Change {
                    old: Some(row),
                    new: None,
                },
                Kind::Insert(to, defaults) => {
                    let mut new: Row = w.columns.iter().map(|_| Value::Null).collect();
                    for (i, e) in defaults {
                        *new.get_mut(*i).ok_or(QueryError::Corrupt)? = eval(e, &env(&[], loaded))?;
                    }
                    for (i, v) in to.iter().zip(row) {
                        *new.get_mut(*i).ok_or(QueryError::Corrupt)? = v;
                    }
                    Change {
                        old: None,
                        new: Some(new),
                    }
                }
                Kind::Update(set) => {
                    let mut new = row.clone();
                    for (i, e) in set {
                        let v = eval(e, &env(&row, loaded))?;
                        *new.get_mut(*i).ok_or(QueryError::Corrupt)? = v;
                    }
                    Change {
                        old: Some(row),
                        new: Some(new),
                    }
                }
            };
            let mut change = change;
            if let Some(new) = &mut change.new {
                w.fit(new)?;
                w.check(&env(new, loaded))?;
            }
            out.push(change);
        }
        Ok(out)
    }
}

impl Write {
    /// Converts each value to its column's type.
    fn fit(&self, row: &mut [Value]) -> Result<(), QueryError> {
        for ((name, ty, nullable), v) in self.columns.iter().zip(row) {
            if *v == Value::Null {
                if !nullable {
                    return Err(QueryError::Null(name.clone()));
                }
            } else {
                *v = fit(ty, mem::replace(v, Value::Null))?;
            }
        }
        Ok(())
    }

    fn check(&self, env: &Env<'_>) -> Result<(), QueryError> {
        for c in &self.checks {
            if truth(&eval(c, env)?)? == Some(false) {
                return Err(QueryError::Check);
            }
        }
        match &self.allowed {
            Some(a) if !holds(a, env)? => Err(QueryError::Forbidden),
            _ => Ok(()),
        }
    }
}

/// Where a scan notes bounds on the keys of each of a table's indexes: a
/// column's place, or past the columns for a value an index computes.
fn slots(t: &TableInfo) -> Vec<Vec<usize>> {
    let mut next = t.schema.columns.len();
    let mut out = Vec::new();
    for ix in &t.indexes {
        let mut one = Vec::new();
        for k in &ix.keys {
            one.push(match k {
                IndexKey::Column(i) => *i,
                IndexKey::Expr(..) => {
                    let slot = next;
                    next = next.saturating_add(1);
                    slot
                }
            });
        }
        out.push(one);
    }
    out
}

impl Scan {
    /// Finds where the rows are: by primary key, or through the index that
    /// narrows them down most.
    fn narrow(&mut self, t: &TableInfo) {
        self.sealed = t.sealed.iter().map(|i| self.is(*i, &[Op::Eq])).collect();
        let (mut best, lo, hi) = self.range(&t.key, key(t, []), true);
        (self.lo, self.hi, self.via) = (lo, hi, None);
        for (ix, slots) in t.indexes.iter().zip(slots(t)) {
            let (score, lo, hi) = self.range(&slots, ix.id.to_be_bytes().to_vec(), false);
            if score > best {
                best = score;
                (self.lo, self.hi, self.via) = (lo, hi, Some(ix.id));
            }
        }
    }

    /// The value a column is compared with in one of these ways.
    fn is(&self, i: usize, ops: &[Op]) -> Option<Value> {
        let mut bounds = self.bounds.iter();
        let found = bounds.find(|(j, op, _)| *j == i && ops.contains(op));
        found.map(|(.., v)| v.clone())
    }

    /// Where keys that begin with `prefix` and then the values of `columns`
    /// are, and how well that narrows them down. With `whole`, a key that has
    /// a value for each column is one row.
    fn range(
        &self,
        columns: &[usize],
        mut lo: Vec<u8>,
        whole: bool,
    ) -> (usize, Vec<u8>, Option<Vec<u8>>) {
        let mut score = 0usize;
        let mut rest = columns.iter();
        let next = loop {
            let Some(i) = rest.next() else { break None };
            match self.is(*i, &[Op::Eq]) {
                Some(v) => {
                    write(&mut lo, &v);
                    score = score.saturating_add(2);
                }
                None => break Some(*i),
            }
        };
        let Some(i) = next else {
            let hi = (!whole).then(|| after(lo.clone()));
            return (score, lo, hi);
        };
        let mut hi = lo.clone();
        if let Some(v) = self.is(i, &[Op::Gt, Op::Ge]) {
            write(&mut lo, &v);
            score = score.saturating_add(1);
        }
        if let Some(v) = self.is(i, &[Op::Lt, Op::Le]) {
            write(&mut hi, &v);
            score = score.saturating_add(1);
        }
        (score, lo, Some(after(hi)))
    }
}

/// Where keys end that start with this.
fn after(mut prefix: Vec<u8>) -> Vec<u8> {
    while let Some(b) = prefix.pop() {
        if let Some(b) = b.checked_add(1) {
            prefix.push(b);
            break;
        }
    }
    prefix
}

/// Whether `e` makes sense for a table's rows.
pub(crate) fn check_row_expr(catalog: &Catalog, t: &TableInfo, e: &Ir) -> Result<(), QueryError> {
    let mut p = Planner {
        catalog,
        params: &[],
        principal: &[],
        scans: Vec::new(),
        depth: DEPTH,
        reach: usize::MAX,
        work: Vec::new(),
    };
    let columns = columns(t, &t.schema.table.name);
    p.expr(e, &Scope::new(&columns, None)).map(drop)
}

/// What `e`, which reads only the row, is for a row of `t`.
pub(crate) fn row_value(
    catalog: &Catalog,
    t: &TableInfo,
    e: &Ir,
    row: &[Value],
) -> Result<Value, QueryError> {
    let mut p = Planner {
        catalog,
        params: &[],
        principal: &[],
        scans: Vec::new(),
        depth: DEPTH,
        reach: usize::MAX,
        work: Vec::new(),
    };
    let columns = columns(t, &t.schema.table.name);
    let e = p.expr(e, &Scope::new(&columns, None))?;
    eval(
        &e,
        &Env {
            row,
            outer: None,
            loaded: &[],
        },
    )
}

/// The columns that names can refer to, from the inside out.
struct Scope<'a> {
    columns: &'a [String],
    outer: Option<&'a Self>,
    level: usize,
}

impl<'a> Scope<'a> {
    const fn new(columns: &'a [String], outer: Option<&'a Self>) -> Self {
        let level = match outer {
            Some(o) => o.level.saturating_add(1),
            None => 0,
        };
        Self {
            columns,
            outer,
            level,
        }
    }
}

struct Planner<'a> {
    catalog: &'a Catalog,
    params: &'a [Value],
    principal: &'a [u8],
    scans: Vec<Scan>,
    depth: u32,
    /// The outermost level that the current query uses.
    reach: usize,
    /// The recursive queries being planned, with their columns.
    work: Vec<(String, Vec<String>, Work)>,
}

/// A planned query.
struct Planned {
    steps: Vec<Step>,
    columns: Vec<String>,
    /// Scans whose rows are still whole, and where their columns start.
    open: Vec<(usize, usize)>,
}

fn last(column: &str) -> &str {
    column.rsplit_once('.').map_or(column, |(_, c)| c)
}

fn columns(t: &TableInfo, name: &str) -> Vec<String> {
    let all = t.schema.columns.iter();
    all.map(|c| format!("{name}.{}", c.name)).collect()
}

impl Planner<'_> {
    fn deeper<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, QueryError>,
    ) -> Result<T, QueryError> {
        let outer = self.depth;
        self.depth = outer.checked_sub(1).ok_or(QueryError::Depth)?;
        let out = f(self);
        self.depth = outer;
        out
    }

    /// Plans an insert, update or delete.
    fn change(&mut self, s: &Statement) -> Result<(Vec<Step>, Write), QueryError> {
        let catalog = self.catalog;
        Ok(match s {
            Statement::Insert(table, columns, q, conflict) => {
                let t = catalog.table(table)?;
                let out = self.query(q, None)?;
                let mut to = Vec::new();
                for c in columns {
                    let i = t.column(c)?;
                    if to.contains(&i) {
                        return Err(QueryError::Ambiguous(c.clone()));
                    }
                    to.push(i);
                }
                // Without columns, rows with values fill them all in order.
                if columns.is_empty() && !out.columns.is_empty() {
                    to = (0..t.schema.columns.len()).collect();
                }
                if out.columns.len() != to.len() {
                    return Err(QueryError::Shape);
                }
                let scope = Scope::new(&[], None);
                let mut defaults = Vec::new();
                for (i, c) in t.schema.columns.iter().enumerate() {
                    if let (Some(e), false) = (&c.default, to.contains(&i)) {
                        defaults.push((i, self.expr(e, &scope)?));
                    }
                }
                let mut w = self.write(t, Kind::Insert(to, defaults), Action::Insert)?;
                if let Some(c) = conflict {
                    w.conflict = Some(self.on_conflict(t, c)?);
                }
                (out.steps, w)
            }
            Statement::Update(table, set, filter) => {
                let t = catalog.table(table)?;
                let out = self.matching(t, filter, Action::Update)?;
                let scope = Scope::new(&out.columns, None);
                let to = self.assign(t, set, &scope)?;
                let w = self.write(t, Kind::Update(to), Action::Update)?;
                (out.steps, w)
            }
            Statement::Delete(table, filter) => {
                let t = catalog.table(table)?;
                let out = self.matching(t, filter, Action::Delete)?;
                let w = self.write(t, Kind::Delete, Action::Delete)?;
                (out.steps, w)
            }
            _ => return Err(QueryError::Shape),
        })
    }

    /// The columns of `SET` and their values.
    fn assign(
        &mut self,
        t: &TableInfo,
        set: &[kontor_ir::Named],
        scope: &Scope<'_>,
    ) -> Result<Vec<(usize, Expr)>, QueryError> {
        let mut to: Vec<(usize, Expr)> = Vec::new();
        for (c, e) in set {
            let i = t.column(c)?;
            if to.iter().any(|(j, _)| *j == i) {
                return Err(QueryError::Ambiguous(c.clone()));
            }
            to.push((i, self.expr(e, scope)?));
        }
        Ok(to)
    }

    /// Plans `ON CONFLICT`.
    fn on_conflict(
        &mut self,
        t: &TableInfo,
        c: &kontor_ir::Conflict,
    ) -> Result<Resolve, QueryError> {
        let target = if c.target.is_empty() {
            Target::Any
        } else {
            let at: Vec<usize> = c
                .target
                .iter()
                .map(|n| t.column(n))
                .collect::<Result<_, _>>()?;
            let same = |a: &[usize]| a.len() == at.len() && a.iter().all(|i| at.contains(i));
            if same(&t.key) {
                Target::Key
            } else {
                let ix = t
                    .indexes
                    .iter()
                    .find(|ix| ix.unique && ix.columns().is_some_and(|c| same(&c)));
                let ix = ix.ok_or_else(|| QueryError::Unknown(c.target.join(", ")))?;
                Target::Index(ix.id)
            }
        };
        let Some((set, when)) = &c.update else {
            return Ok(Resolve {
                target,
                update: None,
                allowed: None,
            });
        };
        let name = &t.schema.table.name;
        let mut names = columns(t, name);
        names.extend(columns(t, "excluded"));
        let scope = Scope::new(&names, None);
        let set = self.assign(t, set, &scope)?;
        let when = self.expr(when, &scope)?;
        let own = columns(t, name);
        let allowed = match t.allowed(Action::Update) {
            Some(e) => Some(self.expr(&e, &Scope::new(&own, None))?),
            None => None,
        };
        Ok(Resolve {
            target,
            update: Some((set, when)),
            allowed,
        })
    }

    /// How to write rows of `t`.
    fn write(&mut self, t: &TableInfo, kind: Kind, action: Action) -> Result<Write, QueryError> {
        let names = columns(t, &t.schema.table.name);
        let scope = Scope::new(&names, None);
        let checks = t.schema.checks.iter();
        let checks = checks.map(|c| self.expr(c, &scope));
        Ok(Write {
            table: t.schema.table.clone(),
            kind,
            columns: t
                .schema
                .columns
                .iter()
                .map(|c| (c.name.clone(), c.ty.clone(), c.nullable))
                .collect(),
            checks: checks.collect::<Result<_, _>>()?,
            allowed: match t.allowed(action) {
                Some(e) => Some(self.expr(&e, &scope)?),
                None => None,
            },
            returning: None,
            conflict: None,
        })
    }

    /// The rows of `t` that a write is about.
    fn matching(
        &mut self,
        t: &TableInfo,
        filter: &Ir,
        action: Action,
    ) -> Result<Planned, QueryError> {
        let mut out = self.scan(&t.schema.table, &t.schema.table.name)?;
        for e in t.allowed(action).iter().chain([filter]) {
            self.filter(&mut out, e, None)?;
        }
        Ok(out)
    }

    fn scan(&mut self, table: &Table, name: &str) -> Result<Planned, QueryError> {
        let t = self.catalog.table(table)?;
        let i = self.scans.len();
        self.scans.push(Scan {
            table: table.clone(),
            sealed: Vec::new(),
            lo: Vec::new(),
            hi: None,
            via: None,
            bounds: Vec::new(),
            near: None,
        });
        let mut out = Planned {
            steps: vec![Step::Scan(i)],
            columns: columns(t, &table.name),
            open: vec![(i, 0)],
        };
        if let Some(e) = t.allowed(Action::Select) {
            // A policy means the table itself, whatever the query calls it.
            let reach = self.reach;
            self.deeper(|p| p.filter(&mut out, &e, None))?;
            self.reach = reach;
        }
        out.columns = columns(t, name);
        Ok(out)
    }

    fn filter(
        &mut self,
        out: &mut Planned,
        e: &Ir,
        outer: Option<&Scope<'_>>,
    ) -> Result<(), QueryError> {
        let e = self.expr(e, &Scope::new(&out.columns, outer))?;
        self.narrow(&e, &out.open);
        out.steps.push(Step::Filter(e));
        Ok(())
    }

    /// Notes which rows `e` can be true for. It is never true for nulls, so this
    /// works for the right side of a left join too.
    fn narrow(&mut self, e: &Expr, open: &[(usize, usize)]) {
        // Columns of one type that the conjunction says are equal: what
        // narrows one narrows the others.
        let mut equal: Vec<(usize, usize)> = Vec::new();
        for part in parts(e) {
            if let Expr::Call(Op::Eq, args) = part
                && let [Expr::Cell(0, a), Expr::Cell(0, b)] = args.as_slice()
                && a != b
                && let (Some(ta), Some(tb)) = (self.cell_type(*a, open), self.cell_type(*b, open))
                && ta == tb
            {
                equal.push((*a, *b));
            }
        }
        for part in parts(e) {
            let Expr::Call(op, args) = part else { continue };
            let (op, side, v) = match args.as_slice() {
                [side, Expr::Value(v)] => (*op, side, v),
                [Expr::Value(v), side] => {
                    let op = match op {
                        Op::Lt => Op::Gt,
                        Op::Le => Op::Ge,
                        Op::Gt => Op::Lt,
                        Op::Ge => Op::Le,
                        op => *op,
                    };
                    (op, side, v)
                }
                _ => continue,
            };
            let known = matches!(op, Op::Eq | Op::Lt | Op::Le | Op::Gt | Op::Ge);
            let Expr::Cell(0, cell) = side else {
                if known {
                    self.narrow_keys(side, op, v, open);
                }
                continue;
            };
            if !known {
                continue;
            }
            // The cell and those equal to it.
            let mut cells = vec![*cell];
            let mut at = 0;
            while let Some(c) = cells.get(at).copied() {
                for (a, b) in &equal {
                    for (x, y) in [(a, b), (b, a)] {
                        if *x == c && !cells.contains(y) {
                            cells.push(*y);
                        }
                    }
                }
                at = at.saturating_add(1);
            }
            for cell in cells {
                self.narrow_cell(cell, op, v, open);
            }
        }
    }

    /// The scan and column a cell is, among the open scans.
    fn column_of(&self, cell: usize, open: &[(usize, usize)]) -> Option<(usize, usize)> {
        let from = open.iter().filter(|(_, start)| *start <= cell);
        let (scan, start) = from.max_by_key(|(_, start)| *start)?;
        Some((*scan, cell.saturating_sub(*start)))
    }

    /// The type of the column a cell is, if it is one of an open scan.
    fn cell_type(&self, cell: usize, open: &[(usize, usize)]) -> Option<Type> {
        let (scan, i) = self.column_of(cell, open)?;
        let t = self.catalog.table(&self.scans.get(scan)?.table).ok()?;
        t.schema.columns.get(i).map(|c| c.ty.clone())
    }

    /// Notes that a cell is compared with a value.
    fn narrow_cell(&mut self, cell: usize, op: Op, v: &Value, open: &[(usize, usize)]) {
        let Some((scan, i)) = self.column_of(cell, open) else {
            return;
        };
        let Some(scan) = self.scans.get_mut(scan) else {
            return;
        };
        let t = self.catalog.table(&scan.table).ok();
        let column = t.and_then(|t| t.schema.columns.get(i));
        // As the column stores it. Rounding keeps the range wide enough,
        // and the filter still runs. Intervals and arrays are stored in an
        // order that is not SQL's.
        let stored = column
            .filter(|c| !matches!(c.ty, Type::Interval | Type::Array(_) | Type::Json))
            .and_then(|c| fit(&c.ty, v.clone()).ok())
            .filter(|v| *v != Value::Null);
        if let Some(v) = stored {
            scan.bounds.push((i, op, v));
        }
    }

    /// Notes, for each index that computes `side` from a scan's row, that
    /// it is compared with `v`.
    fn narrow_keys(&mut self, side: &Expr, op: Op, v: &Value, open: &[(usize, usize)]) {
        for &(scan, start) in open {
            let Some(table) = self.scans.get(scan).map(|s| s.table.clone()) else {
                continue;
            };
            let Ok(t) = self.catalog.table(&table) else {
                continue;
            };
            // The names the scan's columns have where `side` was planned.
            let mut names = vec![String::new(); start];
            names.extend(t.schema.columns.iter().map(|c| c.name.clone()));
            let mut found = Vec::new();
            for (ix, slots) in t.indexes.iter().zip(slots(t)) {
                for (k, slot) in ix.keys.iter().zip(slots) {
                    let IndexKey::Expr(e, ty) = k else { continue };
                    // Planning it says nothing of what the query reads.
                    let reach = self.reach;
                    let same = self
                        .expr(e, &Scope::new(&names, None))
                        .is_ok_and(|e| e.same(side));
                    self.reach = reach;
                    // As the index stores it, as for columns.
                    let stored = fit(ty, v.clone()).ok().filter(|v| *v != Value::Null);
                    if let (true, false, Some(v)) =
                        (same, matches!(ty, Type::Interval | Type::Array(_)), stored)
                    {
                        found.push((slot, op, v));
                    }
                }
            }
            if let Some(scan) = self.scans.get_mut(scan) {
                scan.bounds.extend(found);
            }
        }
    }

    fn query(&mut self, q: &Query, outer: Option<&Scope<'_>>) -> Result<Planned, QueryError> {
        self.deeper(|p| {
            let (first, rest) = q.0.split_first().ok_or(QueryError::Shape)?;
            let mut out = p.first(first, outer)?;
            for step in rest {
                p.step(step, &mut out, outer)?;
            }
            p.nearest(&out.steps)?;
            Ok(out)
        })
    }

    /// Lets an index of vectors find the candidates for a query of one table
    /// that wants the rows nearest a vector: `ORDER BY v <-> '[...]' LIMIT
    /// k`, where `<->` is what the index measures.
    fn nearest(&mut self, steps: &[Step]) -> Result<(), QueryError> {
        let Some((Step::Scan(i), rest)) = steps.split_first() else {
            return Ok(());
        };
        let mut sort = None;
        let mut limit = None;
        let mut filtered = false;
        for s in rest {
            match s {
                Step::Filter(_) => filtered = true,
                Step::Sort(by) if sort.is_none() && limit.is_none() => sort = by.first(),
                Step::Project(_) => {}
                Step::Limit(n, skip) if sort.is_some() && limit.is_none() && *n < usize::MAX => {
                    limit = n.checked_add(*skip);
                }
                _ => return Ok(()),
            }
        }
        let (Some(by), Some(limit)) = (sort, limit) else {
            return Ok(());
        };
        let Expr::Call(op, args) = &by.by else {
            return Ok(());
        };
        let (column, to) = match args.as_slice() {
            [Expr::Cell(0, c), Expr::Value(v)] | [Expr::Value(v), Expr::Cell(0, c)] => (*c, v),
            _ => return Ok(()),
        };
        let to = match to {
            Value::Vector(v) => v.clone(),
            Value::Text(t) => match kontor_ir::Vector::parse(t) {
                Some(v) => v,
                None => return Ok(()),
            },
            _ => return Ok(()),
        };
        if by.descending {
            return Ok(());
        }
        let Some(scan) = self.scans.get_mut(*i) else {
            return Ok(());
        };
        let t = self.catalog.table(&scan.table)?;
        let found = t
            .vectors
            .iter()
            .find(|v| v.column == column && v.hnsw.metric.op() == *op);
        let Some(index) = found else {
            return Ok(());
        };
        // Rows without a vector are not in the graph: they must sort last.
        let nullable = t.schema.columns.get(column).is_none_or(|c| c.nullable);
        if by.nulls_first && nullable {
            return Ok(());
        }
        // Some candidates may not pass the filter.
        let want = if filtered {
            limit.saturating_mul(4)
        } else {
            limit
        };
        scan.near = Some(Near {
            index: index.id,
            to,
            count: want.max(EF_SEARCH),
        });
        Ok(())
    }

    fn first(&mut self, s: &IrStep, outer: Option<&Scope<'_>>) -> Result<Planned, QueryError> {
        match s {
            IrStep::Scan(t, name) => match self.catalog.view(t) {
                // A view is its query, which sees no outer query.
                Some(v) => {
                    let q = self.query(&v.query, None)?;
                    let names: Vec<&str> = if v.columns.is_empty() {
                        q.columns.iter().map(|c| last(c)).collect()
                    } else {
                        v.columns.iter().map(String::as_str).collect()
                    };
                    Ok(Planned {
                        columns: names.iter().map(|c| format!("{name}.{c}")).collect(),
                        steps: vec![Step::From(q.steps)],
                        open: Vec::new(),
                    })
                }
                None => self.scan(t, name),
            },
            IrStep::Values(names, rows) => {
                if rows.iter().any(|r| r.len() != names.len()) {
                    return Err(QueryError::Shape);
                }
                let scope = Scope::new(&[], outer);
                let rows = rows.iter().map(|r| self.exprs(r, &scope));
                Ok(Planned {
                    steps: vec![Step::Values(rows.collect::<Result<_, _>>()?)],
                    columns: names.clone(),
                    open: Vec::new(),
                })
            }
            IrStep::From(q, name) => {
                let q = self.query(q, outer)?;
                let named = |c: &String| format!("{name}.{}", last(c));
                Ok(Planned {
                    columns: q.columns.iter().map(named).collect(),
                    steps: vec![Step::From(q.steps)],
                    open: Vec::new(),
                })
            }
            IrStep::Graph(t, name) => {
                // A graph's pattern sees no outer query.
                let q = crate::graph::lower(self.catalog, t)?;
                let q = self.query(&q, None)?;
                let named = |c: &String| format!("{name}.{}", last(c));
                Ok(Planned {
                    columns: q.columns.iter().map(named).collect(),
                    steps: vec![Step::From(q.steps)],
                    open: Vec::new(),
                })
            }
            IrStep::JsonTable(t, name, _) => {
                let (table, names) = self.table(t, &Scope::new(&[], outer))?;
                Ok(Planned {
                    steps: vec![
                        Step::Values(vec![Vec::new()]),
                        Step::JsonTable {
                            table: Box::new(table),
                            left: false,
                        },
                    ],
                    columns: names.iter().map(|c| format!("{name}.{c}")).collect(),
                    open: Vec::new(),
                })
            }
            IrStep::Recursive(r, name) => {
                let base = self.query(&r.base, outer)?;
                let columns: Vec<String> = if r.columns.is_empty() {
                    base.columns.iter().map(|c| last(c).to_owned()).collect()
                } else if r.columns.len() == base.columns.len() {
                    r.columns.clone()
                } else {
                    return Err(QueryError::Shape);
                };
                let work: Work = Rc::new(RefCell::new(Vec::new()));
                self.work
                    .push((r.name.clone(), columns.clone(), Rc::clone(&work)));
                let step = self.query(&r.step, outer);
                self.work.pop();
                let step = step?;
                if step.columns.len() != columns.len() {
                    return Err(QueryError::Shape);
                }
                Ok(Planned {
                    steps: vec![Step::Recursive {
                        base: base.steps,
                        step: step.steps,
                        all: r.all,
                        work,
                    }],
                    columns: columns.iter().map(|c| format!("{name}.{c}")).collect(),
                    open: Vec::new(),
                })
            }
            IrStep::Work(of, name) => {
                let found = self.work.iter().rev().find(|(n, ..)| n == of);
                let (_, columns, work) = found.ok_or_else(|| QueryError::Unknown(of.clone()))?;
                let columns = columns.iter().map(|c| format!("{name}.{c}")).collect();
                let steps = vec![Step::Work(Rc::clone(work))];
                // Its rows change from round to round.
                self.reach = 0;
                Ok(Planned {
                    steps,
                    columns,
                    open: Vec::new(),
                })
            }
            _ => Err(QueryError::Shape),
        }
    }

    /// The pairs of columns that `USING` or `NATURAL` joins on, as places in
    /// each side.
    fn using(
        left: &[String],
        right: &[String],
        names: Option<&[String]>,
    ) -> Result<Vec<(String, usize, usize)>, QueryError> {
        let find = |side: &[String], name: &str| {
            let mut at = side.iter().enumerate().filter(|(_, c)| last(c) == name);
            match (at.next(), at.next()) {
                (Some((i, _)), None) => Ok(i),
                (None, _) => Err(QueryError::Unknown(name.into())),
                (Some(_), Some(_)) => Err(QueryError::Ambiguous(name.into())),
            }
        };
        let names: Vec<String> = match names {
            Some(names) => names.to_vec(),
            None => {
                let mut shared = Vec::new();
                for c in left {
                    let c = last(c);
                    if right.iter().any(|r| last(r) == c) && !shared.iter().any(|s| s == c) {
                        shared.push(c.to_owned());
                    }
                }
                shared
            }
        };
        let mut out: Vec<(String, usize, usize)> = Vec::new();
        for n in names {
            if out.iter().any(|(m, ..)| *m == n) {
                return Err(QueryError::Ambiguous(n));
            }
            let (a, b) = (find(left, &n)?, find(right, &n)?);
            out.push((n, a, b));
        }
        Ok(out)
    }

    fn step(
        &mut self,
        s: &IrStep,
        out: &mut Planned,
        outer: Option<&Scope<'_>>,
    ) -> Result<(), QueryError> {
        let names =
            |l: &[(String, Ir)]| -> Vec<String> { l.iter().map(|(n, _)| n.clone()).collect() };
        let before = mem::take(&mut out.columns);
        let scope = Scope::new(&before, outer);
        let mut open = Vec::new();
        let step = match s {
            IrStep::Scan(..) | IrStep::Values(..) | IrStep::From(..) | IrStep::Graph(..) => {
                return Err(QueryError::Shape);
            }
            IrStep::Filter(e) => {
                let e = self.expr(e, &scope)?;
                open = mem::take(&mut out.open);
                self.narrow(&e, &open);
                Step::Filter(e)
            }
            IrStep::Join(kind, q, on) => {
                let other = self.query(q, outer)?;
                let mut both = before.clone();
                both.extend(other.columns.iter().cloned());
                let on = self.expr(on, &Scope::new(&both, outer))?;
                let step = self.join(*kind, other, &before, on, out);
                out.columns = both;
                open = mem::take(&mut out.open);
                step
            }
            IrStep::JoinUsing(kind, q, _) | IrStep::JoinNatural(kind, q) => {
                let other = self.query(q, outer)?;
                let names = match s {
                    IrStep::JoinUsing(_, _, names) => Some(names.as_slice()),
                    _ => None,
                };
                let pairs = Self::using(&before, &other.columns, names)?;
                let start = before.len();
                let width = other.columns.len();
                let cell = |i: usize| Expr::Cell(0, i);
                let at = |b: usize| start.saturating_add(b);
                let equal = pairs
                    .iter()
                    .map(|(_, a, b)| Expr::Call(Op::Eq, vec![cell(*a), cell(at(*b))]));
                let on = match equal.collect::<Vec<_>>() {
                    e if e.is_empty() => Expr::Value(Value::Bool(true)),
                    e => Expr::Call(Op::And, e),
                };
                let right_columns = other.columns.clone();
                let join = self.join(*kind, other, &before, on, out);
                out.steps.push(join);
                out.open.clear();
                // The shared columns once, first; then the others.
                let mut items = Vec::new();
                for (name, a, b) in &pairs {
                    out.columns.push(name.clone());
                    items.push(match kind {
                        Join::Inner | Join::Left => cell(*a),
                        Join::Right => cell(at(*b)),
                        Join::Full => Expr::Call(Op::Coalesce, vec![cell(*a), cell(at(*b))]),
                    });
                }
                for (i, c) in before.iter().enumerate() {
                    if !pairs.iter().any(|(_, a, _)| *a == i) {
                        out.columns.push(c.clone());
                        items.push(cell(i));
                    }
                }
                for (i, c) in right_columns.iter().enumerate().take(width) {
                    if !pairs.iter().any(|(_, _, b)| *b == i) {
                        out.columns.push(c.clone());
                        items.push(cell(at(i)));
                    }
                }
                Step::Project(items)
            }
            IrStep::JsonTable(t, name, left) => {
                let (table, names) = self.table(t, &scope)?;
                out.columns.clone_from(&before);
                out.columns
                    .extend(names.iter().map(|c| format!("{name}.{c}")));
                open = mem::take(&mut out.open);
                Step::JsonTable {
                    table: Box::new(table),
                    left: *left,
                }
            }
            IrStep::Rename(names) => {
                if names.len() > before.len() {
                    return Err(QueryError::Shape);
                }
                out.columns = names.clone();
                out.columns.extend(before.iter().skip(names.len()).cloned());
                open = mem::take(&mut out.open);
                Step::Project((0..before.len()).map(|i| Expr::Cell(0, i)).collect())
            }
            IrStep::Intersect(q, all) | IrStep::Except(q, all) => {
                let other = self.query(q, outer)?;
                if other.columns.len() != before.len() {
                    return Err(QueryError::Shape);
                }
                if matches!(s, IrStep::Intersect(..)) {
                    Step::Intersect(other.steps, *all)
                } else {
                    Step::Except(other.steps, *all)
                }
            }
            IrStep::Recursive(..) | IrStep::Work(..) => return Err(QueryError::Shape),
            IrStep::Group(keys, folds) => {
                for (name, e) in keys {
                    // A column can still be called by its table.
                    let full = match e {
                        Ir::Column(c) if c == name => match self.resolve(c, &scope)? {
                            (0, i) => before.get(i),
                            _ => None,
                        },
                        _ => None,
                    };
                    out.columns.push(full.unwrap_or(name).clone());
                }
                let keys = keys.iter().map(|(_, e)| self.expr(e, &scope));
                let keys = keys.collect::<Result<_, _>>()?;
                let mut of = Vec::new();
                for (name, a) in folds {
                    if a.fold.window_only() {
                        return Err(QueryError::Shape);
                    }
                    out.columns.push(name.clone());
                    of.push(self.agg(a, &scope)?);
                }
                Step::Group(keys, of)
            }
            IrStep::GapFill(f) => {
                let mut at = |name: &str| -> Result<usize, QueryError> {
                    match self.resolve(name, &scope)? {
                        (0, i) => Ok(i),
                        _ => Err(QueryError::Shape),
                    }
                };
                let bucket = at(&f.bucket)?;
                let partition = f
                    .partition
                    .iter()
                    .map(|n| at(n))
                    .collect::<Result<_, _>>()?;
                // The range is the same for every row.
                let none = Scope::new(&[], outer);
                let fill = crate::fold::Fill {
                    bucket,
                    partition,
                    columns: before.len(),
                    width: self.expr(&f.width, &none)?,
                    start: self.expr(&f.start, &none)?,
                    finish: self.expr(&f.finish, &none)?,
                };
                out.columns.clone_from(&before);
                out.columns.push("$gap".into());
                Step::GapFill(Box::new(fill))
            }
            IrStep::Window(ws) => {
                out.columns.clone_from(&before);
                let mut wins = Vec::new();
                for (name, w) in ws {
                    out.columns.push(name.clone());
                    wins.push(self.win(w, &scope, outer)?);
                }
                Step::Window(wins)
            }
            IrStep::Project(items) => {
                out.columns = names(items);
                let items = items.iter().map(|(_, e)| self.expr(e, &scope));
                Step::Project(items.collect::<Result<_, _>>()?)
            }
            IrStep::Sort(by) => Step::Sort(self.sorted(by, &scope)?),
            IrStep::Distinct => Step::Distinct,
            IrStep::Limit(n, skip) => {
                let size = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
                Step::Limit(n.map_or(usize::MAX, size), size(*skip))
            }
            IrStep::Union(q) => {
                let other = self.query(q, outer)?;
                if other.columns.len() != before.len() {
                    return Err(QueryError::Shape);
                }
                Step::Union(other.steps)
            }
        };
        out.open = open;
        if out.columns.is_empty() && !matches!(s, IrStep::Project(_) | IrStep::Group(..)) {
            out.columns = before;
        }
        out.steps.push(step);
        Ok(())
    }

    fn sorted(&mut self, by: &[Order], scope: &Scope<'_>) -> Result<Vec<Sorted>, QueryError> {
        by.iter()
            .map(|o| {
                Ok(Sorted {
                    by: self.expr(&o.by, scope)?,
                    descending: o.descending,
                    nulls_first: o.nulls_first,
                })
            })
            .collect()
    }

    fn agg(&mut self, a: &Aggregate, scope: &Scope<'_>) -> Result<Agg, QueryError> {
        let (least, most) = a.fold.arity();
        if a.args.len() < least || a.args.len() > most {
            return Err(QueryError::Type);
        }
        Ok(Agg {
            fold: a.fold,
            args: self.exprs(&a.args, scope)?,
            distinct: a.distinct,
            filter: a.filter.as_ref().map(|f| self.expr(f, scope)).transpose()?,
            order: self.sorted(&a.order, scope)?,
        })
    }

    fn win(
        &mut self,
        w: &Window,
        scope: &Scope<'_>,
        outer: Option<&Scope<'_>>,
    ) -> Result<Win, QueryError> {
        if w.call.distinct || !w.call.order.is_empty() {
            return Err(QueryError::Shape);
        }
        let frame = w.frame.clone().unwrap_or(Frame {
            unit: Unit::Range,
            start: Bound::UnboundedPreceding,
            end: Bound::Current,
        });
        if !frame.valid() {
            return Err(QueryError::Shape);
        }
        let offset = |b: &Bound| matches!(b, Bound::Preceding(_) | Bound::Following(_));
        let offsets = offset(&frame.start) || offset(&frame.end);
        if offsets && frame.unit == Unit::Range && w.order.len() != 1 {
            return Err(QueryError::Shape);
        }
        if frame.unit == Unit::Groups && w.order.is_empty() {
            return Err(QueryError::Shape);
        }
        // Offsets use no columns.
        let none = Scope::new(&[], outer);
        let mut edge = |b: &Bound| -> Result<Edge, QueryError> {
            Ok(match b {
                Bound::UnboundedPreceding => Edge::UnboundedPreceding,
                Bound::Preceding(e) => Edge::Preceding(self.expr(e, &none)?),
                Bound::Current => Edge::Current,
                Bound::Following(e) => Edge::Following(self.expr(e, &none)?),
                Bound::UnboundedFollowing => Edge::UnboundedFollowing,
            })
        };
        let (start, end) = (edge(&frame.start)?, edge(&frame.end)?);
        Ok(Win {
            agg: self.agg(&w.call, scope)?,
            partition: self.exprs(&w.partition, scope)?,
            order: self.sorted(&w.order, scope)?,
            unit: frame.unit,
            start,
            end,
        })
    }

    /// A join of `out`, whose columns were `before`, with `other`.
    fn join(
        &mut self,
        kind: Join,
        other: Planned,
        before: &[String],
        on: Expr,
        out: &mut Planned,
    ) -> Step {
        let start = before.len();
        let shifted = |(scan, at): &(usize, usize)| (*scan, at.saturating_add(start));
        let right: Vec<_> = other.open.iter().map(shifted).collect();
        // ON narrows only the sides whose rows are not kept without a match.
        let (left, keeps_right) = match kind {
            Join::Inner => (false, false),
            Join::Left => (true, false),
            Join::Right => (false, true),
            Join::Full => (true, true),
        };
        let mut can = if left { Vec::new() } else { out.open.clone() };
        if !keeps_right {
            can.extend(right.iter().copied());
        }
        self.narrow(&on, &can);
        let equal = parts(&on).into_iter().filter_map(|e| match e {
            Expr::Call(Op::Eq, args) => match args.as_slice() {
                [Expr::Cell(0, a), Expr::Cell(0, b)] => {
                    let (a, b) = (*a.min(b), *a.max(b));
                    let b = b.checked_sub(start)?;
                    (a < start).then_some((a, b))
                }
                _ => None,
            },
            _ => None,
        });
        let equal = equal.collect();
        out.open.extend(right);
        Step::Join {
            left,
            right: keeps_right,
            before: start,
            width: other.columns.len(),
            other: other.steps,
            equal,
            on,
        }
    }

    fn resolve(&mut self, name: &str, scope: &Scope<'_>) -> Result<(usize, usize), QueryError> {
        let mut at = Some(scope);
        let mut up = 0usize;
        while let Some(s) = at {
            let is = |c: &&String| {
                c.as_str() == name
                    || c.strip_suffix(name)
                        .is_some_and(|table| table.ends_with('.'))
            };
            let mut found = s.columns.iter().enumerate().filter(|(_, c)| is(c));
            if let Some((i, _)) = found.next() {
                if found.next().is_some() {
                    return Err(QueryError::Ambiguous(name.into()));
                }
                self.reach = self.reach.min(s.level);
                return Ok((up, i));
            }
            up = up.saturating_add(1);
            at = s.outer;
        }
        Err(QueryError::Unknown(name.into()))
    }

    fn exprs(&mut self, es: &[Ir], scope: &Scope<'_>) -> Result<Vec<Expr>, QueryError> {
        es.iter().map(|e| self.expr(e, scope)).collect()
    }

    fn expr(&mut self, e: &Ir, scope: &Scope<'_>) -> Result<Expr, QueryError> {
        self.deeper(|p| {
            Ok(match e {
                Ir::Value(v) => Expr::Value(v.clone()),
                Ir::Param(n) => {
                    let i = usize::try_from(*n).ok().and_then(|n| n.checked_sub(1));
                    let v = i.and_then(|i| p.params.get(i));
                    Expr::Value(v.ok_or(QueryError::Param(*n))?.clone())
                }
                Ir::Column(c) => {
                    let (up, i) = p.resolve(c, scope)?;
                    Expr::Cell(up, i)
                }
                Ir::Call(Op::Principal, args) if args.is_empty() => {
                    Expr::Value(Value::Bytes(p.principal.to_vec()))
                }
                Ir::Call(op, args) => {
                    let (least, most) = op.arity();
                    let right = (least..=most).contains(&args.len());
                    if !right {
                        return Err(QueryError::Type);
                    }
                    Expr::Call(*op, p.exprs(args, scope)?)
                }
                Ir::Scalar(q) => Expr::Scalar(p.sub(q, scope, Some(1))?),
                Ir::Exists(q) => Expr::Exists(p.sub(q, scope, None)?),
                Ir::Within(e, q) => {
                    let e = Box::new(p.expr(e, scope)?);
                    Expr::Within(e, p.sub(q, scope, Some(1))?)
                }
                Ir::Cast(e, ty) => Expr::Cast(Box::new(p.expr(e, scope)?), ty.clone()),
                Ir::Function(name, args) => {
                    let f = p.catalog.function(name);
                    let f = f.ok_or_else(|| QueryError::Unknown(name.name.clone()))?;
                    if f.def.params.len() != args.len() {
                        return Err(QueryError::Type);
                    }
                    let udf = Udf {
                        name: format!("{}.{}", name.keyspace, name.name),
                        params: f.def.params.clone(),
                        returns: f.def.returns.clone(),
                        bound: f.bound.clone(),
                    };
                    Expr::Udf(Rc::new(udf), p.exprs(args, scope)?)
                }
                Ir::Json(j) => {
                    let passing = p.passing(&j.passing, scope)?;
                    Expr::Json(Box::new(JsonCall {
                        of: p.expr(&j.of, scope)?,
                        passing,
                        spec: p.spec(&j.spec, scope)?,
                    }))
                }
            })
        })
    }

    fn passing(
        &mut self,
        passing: &[(String, Ir)],
        scope: &Scope<'_>,
    ) -> Result<Vec<(String, Expr)>, QueryError> {
        passing
            .iter()
            .map(|(n, e)| Ok((n.clone(), self.expr(e, scope)?)))
            .collect()
    }

    fn spec(&mut self, s: &JsonSpec, scope: &Scope<'_>) -> Result<Spec, QueryError> {
        let mut fail = |f: &OnFail| -> Result<Fail, QueryError> {
            Ok(match f {
                OnFail::Error => Fail::Error,
                OnFail::Null | OnFail::Unknown => Fail::Null,
                OnFail::Default(e) => Fail::Default(self.expr(e, scope)?),
                OnFail::EmptyArray => Fail::EmptyArray,
                OnFail::EmptyObject => Fail::EmptyObject,
                OnFail::True => Fail::True,
                OnFail::False => Fail::False,
            })
        };
        let (empty, error) = (fail(&s.empty)?, fail(&s.error)?);
        Ok(Spec {
            kind: s.kind,
            path: s.path.clone(),
            returning: s.returning.clone(),
            empty,
            error,
        })
    }

    /// `JSON_TABLE`, its expressions seeing `scope`, and the names of its
    /// columns.
    fn table(
        &mut self,
        t: &IrTable,
        scope: &Scope<'_>,
    ) -> Result<(JsonRows, Vec<String>), QueryError> {
        let mut names = Vec::new();
        let columns = self.table_columns(&t.columns, scope, &mut names)?;
        let table = JsonRows {
            of: self.expr(&t.of, scope)?,
            path: t.path.clone(),
            passing: self.passing(&t.passing, scope)?,
            error: t.error,
            columns,
            width: names.len(),
        };
        Ok((table, names))
    }

    fn table_columns(
        &mut self,
        columns: &[IrColumn],
        scope: &Scope<'_>,
        names: &mut Vec<String>,
    ) -> Result<Vec<TableColumn>, QueryError> {
        let mut out = Vec::new();
        for c in columns {
            out.push(match c {
                IrColumn::Ordinality(n) => {
                    names.push(n.clone());
                    TableColumn::Ordinality(names.len().saturating_sub(1))
                }
                IrColumn::Column(n, spec) => {
                    names.push(n.clone());
                    let spec = self.spec(spec, scope)?;
                    TableColumn::Column(names.len().saturating_sub(1), spec)
                }
                IrColumn::Nested(path, inner) => {
                    let start = names.len();
                    let inner = self.table_columns(inner, scope, names)?;
                    TableColumn::Nested(path.clone(), inner, (start..names.len()).collect())
                }
            });
        }
        Ok(out)
    }

    fn sub(
        &mut self,
        q: &Query,
        scope: &Scope<'_>,
        width: Option<usize>,
    ) -> Result<Sub, QueryError> {
        let outer = mem::replace(&mut self.reach, usize::MAX);
        let q = self.query(q, Some(scope))?;
        let same = self.reach > scope.level;
        self.reach = self.reach.min(outer);
        if width.is_some_and(|w| w != q.columns.len()) {
            return Err(QueryError::Shape);
        }
        Ok(Sub {
            steps: q.steps,
            same: same.then(OnceCell::new),
        })
    }
}
