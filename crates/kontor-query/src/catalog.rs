//! What tables there are: the result of every schema statement so far.

use alloc::borrow::ToOwned as _;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use kontor_ir::{
    Action, Alter, Column, Expr, Extension, Function, Graph, OnFail, Op, Policy, Query, RefAction,
    Schema, Seal, Statement, Step, Table, Trigger, Type, Value, View,
};
use kontor_types::{DomainId, PartitionId};

use crate::graph;
use crate::plan::{Plan, check_row_expr};
use crate::row::{fit, fits};
use crate::{QueryError, Row, Udf};

/// The largest module an extension can have.
pub const MODULE: usize = 4 << 20;

/// A function's implementation, as a client binds it.
#[derive(Clone)]
pub struct Bound(pub Rc<dyn Udf>);

impl core::fmt::Debug for Bound {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Bound")
    }
}

/// A function that an extension computes.
#[derive(Clone, Debug)]
pub struct FunctionInfo {
    /// Its definition.
    pub def: Function,
    /// What computes it, once the client has checked its extension.
    pub bound: Option<Bound>,
}

/// Where rows are kept. Who can read them depends on the domain (D-46).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Place {
    /// The domain whose members have the keys.
    pub domain: DomainId,
    /// The partition there.
    pub partition: PartitionId,
}

/// A table.
#[derive(Clone, Debug)]
pub struct TableInfo {
    /// Its number, never used again.
    pub id: u32,
    /// Its definition, as it is now.
    pub schema: Schema,
    /// Where its key columns are.
    pub key: Vec<usize>,
    /// Where the columns are whose values have partitions.
    pub sealed: Vec<usize>,
    /// Where the column is that names the data subject.
    pub subject: Option<usize>,
    /// What kind of subject it names: the schema's, or the table's name.
    pub subject_kind: String,
    /// Its policies.
    pub policies: Vec<Policy>,
    /// Its indexes, those of its unique constraints among them.
    pub indexes: Vec<IndexInfo>,
    /// Its foreign keys.
    pub references: Vec<RefInfo>,
    /// Its partitions, by the values of the sealed columns.
    pub places: BTreeMap<Row, Place>,
    /// The values that a stored row has after its key, in order: the column
    /// each is, or none for a column that was dropped.
    pub slots: Vec<Option<usize>>,
    /// Each column's value in rows stored before it was added.
    pub missing: Row,
    /// How it is being resealed, if it is (D-81).
    pub next: Option<Sealing>,
    /// Partitions it was in before it was resealed, and how it was sealed
    /// there, which are to be retired once nothing is left to do there.
    pub former: Vec<(Place, Sealing)>,
    /// Its chunks of time, if it is a time series.
    pub chunks: Option<Chunks>,
    /// Its indexes of near vectors, which are graphs, not orders.
    pub vectors: Vec<VectorIndex>,
    /// Its triggers.
    pub triggers: Vec<Trigger>,
}

/// An index of a vector column for finding the rows nearest a vector.
#[derive(Clone, Debug)]
pub struct VectorIndex {
    /// Its name, unique in its keyspace.
    pub name: String,
    /// Its number, never used again, from the same series as tables'.
    pub id: u32,
    /// Where the column is.
    pub column: usize,
    /// How its graph is made.
    pub hnsw: kontor_ir::Hnsw,
}

/// How a time series is in chunks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Chunks {
    /// Where the column of the time is: the first of the key.
    pub column: usize,
    /// How long a chunk is, in microseconds or in the integers of the column.
    pub every: i64,
    /// How long rows are kept, in microseconds, if not forever.
    pub keep: Option<i64>,
}

/// A time as microseconds, or an integer as it is.
pub fn instant(v: &Value) -> Option<i64> {
    match v {
        Value::Int(n) | Value::Timestamp(n) | Value::TimestampTz(n) => Some(*n),
        Value::Date(d) => i64::from(*d).checked_mul(kontor_ir::value::DAY),
        _ => None,
    }
}

impl Chunks {
    /// The chunk that a time is in.
    pub fn of(&self, v: &Value) -> Option<i64> {
        Some(instant(v)?.div_euclid(self.every))
    }
}

/// A positive length of time without months, in microseconds.
fn length(v: &Value) -> Result<i64, QueryError> {
    let Value::Interval(i) = v else {
        return Err(QueryError::Type);
    };
    let us = i64::from(i.days)
        .checked_mul(kontor_ir::value::DAY)
        .and_then(|d| d.checked_add(i.micros))
        .filter(|us| i.months == 0 && *us > 0);
    us.ok_or(QueryError::Range)
}

/// How a table's time series is in chunks: by its first key column, of a
/// type with an order of time; and kept by time only if it is.
fn chunks(s: &Schema, key: &[usize]) -> Result<Option<Chunks>, QueryError> {
    let Some(ts) = &s.time else {
        return Ok(None);
    };
    let column = position(s, &ts.column)?;
    if key.first() != Some(&column) {
        return Err(QueryError::InUse(ts.column.clone()));
    }
    let ty = s
        .columns
        .get(column)
        .map(|c| &c.ty)
        .ok_or(QueryError::Corrupt)?;
    let every = match (ty, &ts.every) {
        (Type::SmallInt | Type::Int, Value::Int(n)) if *n > 0 => *n,
        (Type::SmallInt | Type::Int, Value::Int(_)) => return Err(QueryError::Range),
        // A date's chunks are whole days.
        (Type::Date, v) => Some(length(v)?)
            .filter(|n| n.checked_rem(kontor_ir::value::DAY) == Some(0))
            .ok_or(QueryError::Range)?,
        (Type::Timestamp | Type::TimestampTz, v) => length(v)?,
        _ => return Err(QueryError::Type),
    };
    let keep = match &ts.keep {
        None => None,
        Some(_) if matches!(ty, Type::SmallInt | Type::Int) => {
            return Err(QueryError::Type);
        }
        // Rows are sealed for their chunk, and for nothing else.
        Some(_) if s.subject.is_some() || s.retention.is_some() => {
            return Err(QueryError::Shape);
        }
        Some(v) => Some(length(v)?),
    };
    Ok(Some(Chunks {
        column,
        every,
        keep,
    }))
}

/// How a table is sealed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Sealing {
    /// Where the columns are whose values have partitions.
    pub sealed: Vec<usize>,
    /// Where the column is that names the data subject.
    pub subject: Option<usize>,
    /// What kind of subject it names.
    pub subject_kind: String,
    /// Its partitions, by the values of the sealed columns.
    pub places: BTreeMap<Row, Place>,
}

/// An index.
#[derive(Clone, Debug)]
pub struct IndexInfo {
    /// Its name, unique in its keyspace.
    pub name: String,
    /// Its number, never used again, from the same series as tables'.
    pub id: u32,
    /// What it sorts by, in order.
    pub keys: Vec<IndexKey>,
    /// Whether no two rows have the same values there, but for nulls.
    pub unique: bool,
}

/// What an index sorts by.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IndexKey {
    /// A column, by where it is in the table's rows.
    Column(usize),
    /// A value computed from the row's columns, which names them, and its
    /// type.
    Expr(Expr, Type),
}

impl IndexInfo {
    /// Where its columns are, if it has only columns.
    pub fn columns(&self) -> Option<Vec<usize>> {
        self.keys
            .iter()
            .map(|k| match k {
                IndexKey::Column(i) => Some(*i),
                IndexKey::Expr(..) => None,
            })
            .collect()
    }
}

/// Whether an index can compute `e` for each row: it reads the row and
/// nothing else.
fn pure(e: &Expr) -> bool {
    match e {
        Expr::Value(_) | Expr::Column(_) => true,
        Expr::Param(_) | Expr::Scalar(_) | Expr::Exists(_) | Expr::Within(..) => false,
        Expr::Call(_, args) | Expr::Function(_, args) => args.iter().all(pure),
        Expr::Cast(e, _) => pure(e),
        Expr::Json(j) => {
            let fails = [&j.spec.empty, &j.spec.error];
            pure(&j.of)
                && j.passing.iter().all(|(_, e)| pure(e))
                && fails.iter().all(|f| match f {
                    OnFail::Default(e) => pure(e),
                    _ => true,
                })
        }
    }
}

/// The type of what an index computes, where the expression says it.
fn key_type(e: &Expr) -> Option<Type> {
    match e {
        Expr::Cast(_, ty) => Some(ty.clone()),
        Expr::Json(j) => Some(j.spec.returning.clone()),
        Expr::Call(Op::JsonFieldText, _) => Some(Type::Text),
        _ => None,
    }
}

/// A foreign key.
#[derive(Clone, Debug)]
pub struct RefInfo {
    /// Where the columns that refer are.
    pub columns: Vec<usize>,
    /// The table referred to.
    pub table: Table,
    /// Where the columns are there.
    pub to: Vec<usize>,
    /// The unique index of those columns there, or `None` for its primary
    /// key.
    pub via: Option<u32>,
    /// What deleting a row referred to does.
    pub on_delete: RefAction,
    /// What changing its key does.
    pub on_update: RefAction,
}

impl TableInfo {
    /// Where a column is.
    pub(crate) fn column(&self, name: &str) -> Result<usize, QueryError> {
        position(&self.schema, name)
    }

    /// How it is sealed now.
    pub fn sealing(&self) -> Sealing {
        Sealing {
            sealed: self.sealed.clone(),
            subject: self.subject,
            subject_kind: self.subject_kind.clone(),
            places: self.places.clone(),
        }
    }

    /// The place for a row.
    pub fn place(&self, row: &[Value]) -> Option<Place> {
        let values: Row = self
            .sealed
            .iter()
            .filter_map(|i| row.get(*i))
            .cloned()
            .collect();
        self.places.get(&values).copied()
    }

    /// Refuses what would change its rows while it is resealed.
    pub fn writable(&self) -> Result<(), QueryError> {
        match self.next {
            Some(_) => Err(QueryError::Resealing(self.schema.table.name.clone())),
            None => Ok(()),
        }
    }

    /// Which rows policies allow for `action`. With any policy, what no policy
    /// allows is forbidden.
    pub(crate) fn allowed(&self, action: Action) -> Option<Expr> {
        if self.policies.is_empty() {
            return None;
        }
        let of = |p: &&Policy| p.action == action || p.action == Action::All;
        let rules = self.policies.iter().filter(of).map(|p| p.using.clone());
        Some(Expr::Call(Op::Or, rules.collect()))
    }

    /// Positions moved down by one past a column that is dropped.
    fn shift(&mut self, gone: usize) {
        let down = |i: &mut usize| {
            if *i > gone {
                *i = i.saturating_sub(1);
            }
        };
        self.key.iter_mut().for_each(down);
        self.sealed.iter_mut().for_each(down);
        self.subject.iter_mut().for_each(down);
        self.chunks.iter_mut().for_each(|c| down(&mut c.column));
        self.vectors.iter_mut().for_each(|v| down(&mut v.column));
        for ix in &mut self.indexes {
            for k in &mut ix.keys {
                if let IndexKey::Column(i) = k {
                    down(i);
                }
            }
        }
        for r in &mut self.references {
            r.columns.iter_mut().for_each(down);
        }
        for slot in &mut self.slots {
            match slot {
                Some(i) if *i == gone => *slot = None,
                Some(i) => down(i),
                None => {}
            }
        }
    }
}

/// All keyspaces and tables.
#[derive(Clone, Debug, Default)]
pub struct Catalog {
    /// The partition for a keyspace's tables that are not sealed.
    keyspaces: BTreeMap<String, Place>,
    tables: BTreeMap<Table, TableInfo>,
    views: BTreeMap<Table, View>,
    graphs: BTreeMap<Table, Graph>,
    extensions: BTreeMap<Table, Extension>,
    /// Extensions dropped, but for their signatures: none comes back, so
    /// that an older version admins once approved cannot be brought back by
    /// one admin over a newer one.
    retired: Vec<Extension>,
    functions: BTreeMap<Table, FunctionInfo>,
    next: u32,
}

fn position(s: &Schema, name: &str) -> Result<usize, QueryError> {
    let found = s.columns.iter().position(|c| c.name == name);
    found.ok_or_else(|| QueryError::Unknown(name.into()))
}

/// A name that a user can give.
fn plain(name: &str) -> Result<(), QueryError> {
    if name.contains(['.', '$']) {
        return Err(QueryError::Ambiguous(name.into()));
    }
    Ok(())
}

/// Whether values of a type can be in a key: JSON cannot, since equal JSON
/// values can be written in more than one way.
fn keyable(ty: &Type) -> bool {
    match ty {
        Type::Json | Type::Vector(_) => false,
        Type::Array(of) => keyable(of),
        _ => true,
    }
}

/// A type as foreign keys compare them: integers are integers, and text is
/// text.
pub(crate) fn family(ty: &Type) -> Type {
    match ty {
        Type::SmallInt => Type::Int,
        Type::Varchar(_) | Type::Char(_) => Type::Text,
        Type::Decimal(_) => Type::Decimal(None),
        ty => ty.clone(),
    }
}

impl Catalog {
    /// All tables.
    pub fn tables(&self) -> impl Iterator<Item = &TableInfo> {
        self.tables.values()
    }

    /// A table.
    pub fn table(&self, t: &Table) -> Result<&TableInfo, QueryError> {
        let unknown = || QueryError::Unknown(t.name.clone());
        self.tables.get(t).ok_or_else(unknown)
    }

    /// A view.
    pub fn view(&self, t: &Table) -> Option<&View> {
        self.views.get(t)
    }

    /// A property graph, with every key, end and property said.
    pub fn graph(&self, t: &Table) -> Option<&Graph> {
        self.graphs.get(t)
    }

    /// The next table's number.
    pub const fn next(&self) -> u32 {
        self.next
    }

    /// Whether a statement changes anything: `false` for one under
    /// `IF [NOT] EXISTS` that need not run.
    pub fn needed(&self, s: &Statement) -> bool {
        if let Statement::Seal(t, seal) = s
            && let Ok(info) = self.table(t)
            && info.next.is_none()
        {
            return self.sealing(info, seal).is_ok_and(|n| n != info.sealing());
        }
        let Statement::Quietly(s) = s else {
            return true;
        };
        match &**s {
            Statement::CreateKeyspace(n) => !self.keyspaces.contains_key(n),
            Statement::CreateTable(s) => !self.taken(&s.table),
            Statement::CreateView(v) => !self.taken(&v.table),
            Statement::CreateIndex(ix) => self.index(&ix.table.keyspace, &ix.name).is_none(),
            Statement::DropTable(t) => self.tables.contains_key(t),
            Statement::DropView(t) => self.views.contains_key(t),
            Statement::CreateGraph(g) => !self.taken(&g.name),
            Statement::DropGraph(t) => self.graphs.contains_key(t),
            Statement::DropKeyspace(n) => self.keyspaces.contains_key(n),
            Statement::DropIndex(t) => self.index(&t.keyspace, &t.name).is_some(),
            Statement::DropPolicy(n, t) => self
                .tables
                .get(t)
                .is_some_and(|t| t.policies.iter().any(|p| p.name == *n)),
            Statement::CreateFunction(f) => !self.functions.contains_key(&f.name),
            Statement::CreateTrigger(t) => !self.trigger_exists(&t.name, &t.table),
            Statement::DropExtension(t) => self.extensions.contains_key(t),
            Statement::DropFunction(t) => self.functions.contains_key(t),
            Statement::DropTrigger(n, t) => self.trigger_exists(n, t),
            _ => true,
        }
    }

    /// Whether something new can be named `name`: its keyspace exists, and
    /// the name is one a user can give.
    fn named(&self, name: &Table) -> Result<(), QueryError> {
        if !self.keyspaces.contains_key(&name.keyspace) {
            return Err(QueryError::Unknown(name.keyspace.clone()));
        }
        plain(&name.name)
    }

    fn trigger_exists(&self, name: &str, table: &Table) -> bool {
        let info = self.tables.get(table);
        info.is_some_and(|t| t.triggers.iter().any(|g| g.name == name))
    }

    /// The extensions.
    pub fn extensions(&self) -> impl Iterator<Item = &Extension> {
        self.extensions.values()
    }

    /// An extension.
    pub fn extension(&self, name: &Table) -> Option<&Extension> {
        self.extensions.get(name)
    }

    /// The functions that extensions compute.
    pub fn functions(&self) -> impl Iterator<Item = &FunctionInfo> {
        self.functions.values()
    }

    /// A function that an extension computes.
    pub fn function(&self, name: &Table) -> Option<&FunctionInfo> {
        self.functions.get(name)
    }

    /// Has `f` compute a function, or nothing. Until it is bound, the
    /// function fails.
    pub fn bind(&mut self, name: &Table, f: Option<Rc<dyn Udf>>) {
        if let Some(info) = self.functions.get_mut(name) {
            info.bound = f.map(Bound);
        }
    }

    /// Whether a place is a keyspace's, which its unsealed tables share.
    pub fn shared(&self, place: &Place) -> bool {
        self.keyspaces.values().any(|p| p == place)
    }

    /// Whether a table or a view has this name.
    fn taken(&self, t: &Table) -> bool {
        self.tables.contains_key(t) || self.views.contains_key(t) || self.graphs.contains_key(t)
    }

    /// The table and the number of the index with this name in a keyspace.
    fn index(&self, keyspace: &str, name: &str) -> Option<(&Table, u32)> {
        self.tables
            .iter()
            .filter(|(t, _)| t.keyspace == keyspace)
            .find_map(|(t, info)| {
                let ix = info.indexes.iter().find(|i| i.name == name).map(|i| i.id);
                let v = info.vectors.iter().find(|i| i.name == name).map(|i| i.id);
                Some((t, ix.or(v)?))
            })
    }

    /// Adds the result of a schema statement. New keyspaces and partitions
    /// need a place. What fails changes nothing.
    pub fn apply(&mut self, s: &Statement, place: Option<Place>) -> Result<(), QueryError> {
        if !self.needed(s) {
            return Ok(());
        }
        let s = match s {
            Statement::Quietly(s) => s,
            s => s,
        };
        let mut next = self.clone();
        next.change(s, place)?;
        // The last number is kept for rosters of periods (kontor-client).
        if next.next == u32::MAX {
            return Err(QueryError::Range);
        }
        if matches!(
            s,
            Statement::DropTable(_)
                | Statement::DropView(_)
                | Statement::DropIndex(_)
                | Statement::AlterTable(..)
                | Statement::DropFunction(_)
        ) {
            next.validate()?;
        }
        *self = next;
        Ok(())
    }

    /// A number for a new table or index.
    fn number(&mut self) -> Result<u32, QueryError> {
        let id = self.next;
        self.next = id.checked_add(1).ok_or(QueryError::Range)?;
        Ok(id)
    }

    fn change(&mut self, s: &Statement, place: Option<Place>) -> Result<(), QueryError> {
        match s {
            Statement::CreateKeyspace(name) => {
                if self.keyspaces.contains_key(name) {
                    return Err(QueryError::Exists(name.clone()));
                }
                plain(name)?;
                let place = place.ok_or(QueryError::Corrupt)?;
                self.keyspaces.insert(name.clone(), place);
                self.number()?;
            }
            Statement::CreateTable(s) => {
                if self.taken(&s.table) {
                    return Err(QueryError::Exists(s.table.name.clone()));
                }
                let t = self.define(s)?;
                self.tables.insert(s.table.clone(), t);
                for c in &s.checks {
                    check_row_expr(self, self.table(&s.table)?, c)?;
                }
                for c in &s.columns {
                    self.default(c, false)?;
                }
                for (i, u) in s.unique.iter().enumerate() {
                    // Two constraints on the same columns are one.
                    if s.unique.iter().take(i).any(|v| v == u) {
                        continue;
                    }
                    let name = format!("{}_{}_key", s.table.name, u.join("_"));
                    let keys: Vec<Expr> = u.iter().map(|c| Expr::Column(c.clone())).collect();
                    self.add_index(&s.table, &name, &keys, true)?;
                }
                for r in &s.references {
                    self.add_reference(&s.table, r)?;
                }
            }
            Statement::DropTable(t) => {
                self.table(t)?;
                let refers = self.tables.iter().find(|(other, info)| {
                    *other != t && info.references.iter().any(|r| r.table == *t)
                });
                if let Some((other, _)) = refers {
                    return Err(QueryError::InUse(other.name.clone()));
                }
                self.tables.remove(t);
                self.number()?;
            }
            Statement::CreatePartition(table, values, _) => {
                let t = self.table(table)?;
                // While a table is resealed by other columns, new partitions
                // are for those.
                let s = match &t.next {
                    Some(n) if n.sealed != t.sealed => n.clone(),
                    _ => t.sealing(),
                };
                let types = s.sealed.iter().filter_map(|i| t.schema.columns.get(*i));
                let fit = types.zip(values).all(|(c, v)| fits(&c.ty, v));
                if s.sealed.is_empty() || s.sealed.len() != values.len() || !fit {
                    return Err(QueryError::Type);
                }
                let place = place.ok_or(QueryError::Corrupt)?;
                if s.places.contains_key(values) {
                    return Err(QueryError::Exists(table.name.clone()));
                }
                if let Some(t) = self.tables.get_mut(table) {
                    let places = match &mut t.next {
                        Some(n) if n.sealed != t.sealed => &mut n.places,
                        _ => &mut t.places,
                    };
                    places.insert(values.clone(), place);
                }
                self.number()?;
            }
            Statement::CreatePolicy(p) => {
                let t = self.table(&p.table)?;
                if t.policies.iter().any(|q| q.name == p.name) {
                    return Err(QueryError::Exists(p.name.clone()));
                }
                check_row_expr(self, t, &p.using)?;
                if let Some(t) = self.tables.get_mut(&p.table) {
                    t.policies.push(p.clone());
                }
                self.number()?;
            }
            Statement::CreateIndex(ix) => {
                self.table(&ix.table)?.writable()?;
                match ix.using {
                    Some(h) => self.add_vector_index(ix, h)?,
                    None => self.add_index(&ix.table, &ix.name, &ix.keys, ix.unique)?,
                }
            }
            Statement::CreateView(v) => {
                if self.taken(&v.table) {
                    return Err(QueryError::Exists(v.table.name.clone()));
                }
                if !self.keyspaces.contains_key(&v.table.keyspace) {
                    return Err(QueryError::Unknown(v.table.keyspace.clone()));
                }
                plain(&v.table.name)?;
                for c in &v.columns {
                    plain(c)?;
                }
                let plan = Plan::new(self, &Statement::Select(v.query.clone()), &[], &[])?;
                if !v.columns.is_empty() && v.columns.len() != plan.columns.len() {
                    return Err(QueryError::Shape);
                }
                self.views.insert(v.table.clone(), v.clone());
                self.number()?;
            }
            Statement::DropView(t) => {
                if self.views.remove(t).is_none() {
                    return Err(QueryError::Unknown(t.name.clone()));
                }
                self.number()?;
            }
            Statement::CreateGraph(g) => {
                if self.taken(&g.name) {
                    return Err(QueryError::Exists(g.name.name.clone()));
                }
                if !self.keyspaces.contains_key(&g.name.keyspace) {
                    return Err(QueryError::Unknown(g.name.keyspace.clone()));
                }
                let g = graph::define(self, g)?;
                self.graphs.insert(g.name.clone(), g);
                self.number()?;
            }
            Statement::DropGraph(t) => {
                if self.graphs.remove(t).is_none() {
                    return Err(QueryError::Unknown(t.name.clone()));
                }
                self.number()?;
            }
            Statement::DropKeyspace(name) => {
                if !self.keyspaces.contains_key(name) {
                    return Err(QueryError::Unknown(name.clone()));
                }
                let used = self.tables.keys().chain(self.views.keys());
                let used = used.chain(self.graphs.keys());
                if let Some(t) = used.into_iter().find(|t| t.keyspace == *name) {
                    return Err(QueryError::InUse(t.name.clone()));
                }
                self.keyspaces.remove(name);
                self.number()?;
            }
            Statement::DropIndex(name) => {
                let (table, ix) = self
                    .index(&name.keyspace, &name.name)
                    .ok_or_else(|| QueryError::Unknown(name.name.clone()))?;
                let (table, id) = (table.clone(), ix);
                let needs = self.tables.iter().find(|(_, info)| {
                    info.references
                        .iter()
                        .any(|r| r.table == table && r.via == Some(id))
                });
                if let Some((other, _)) = needs {
                    return Err(QueryError::InUse(other.name.clone()));
                }
                if let Some(t) = self.tables.get_mut(&table) {
                    t.indexes.retain(|i| i.id != id);
                    t.vectors.retain(|i| i.id != id);
                }
                self.number()?;
            }
            Statement::DropPolicy(name, table) => {
                let t = self
                    .tables
                    .get_mut(table)
                    .ok_or_else(|| QueryError::Unknown(table.name.clone()))?;
                let before = t.policies.len();
                t.policies.retain(|p| p.name != *name);
                if t.policies.len() == before {
                    return Err(QueryError::Unknown(name.clone()));
                }
                self.number()?;
            }
            Statement::AlterTable(t, a) => {
                self.table(t)?.writable()?;
                self.alter(t, a)?;
                self.number()?;
            }
            Statement::Seal(table, seal) => {
                let t = self.table(table)?;
                // A graph of vectors is not moved from partition to partition.
                if let Some(v) = t.vectors.first() {
                    return Err(QueryError::InUse(v.name.clone()));
                }
                let next = self.sealing(t, seal)?;
                let info = self.tables.get_mut(table).ok_or(QueryError::Corrupt)?;
                match info.next.take() {
                    // Sealing it as it is calls off what was under way: the
                    // partitions made for it are not needed.
                    Some(n) if next == info.sealing() => {
                        let unused = n
                            .places
                            .values()
                            .filter(|p| !info.places.values().any(|q| q == *p));
                        let unused: Vec<Place> = unused.copied().collect();
                        info.former
                            .extend(unused.into_iter().map(|p| (p, n.clone())));
                    }
                    Some(_) => return Err(QueryError::Resealing(table.name.clone())),
                    None if next == info.sealing() => {}
                    None => info.next = Some(next),
                }
                self.number()?;
            }
            Statement::Resealed(table) => {
                let info = self.tables.get_mut(table);
                let info = info.ok_or_else(|| QueryError::Unknown(table.name.clone()))?;
                let next = info.next.take().ok_or(QueryError::Shape)?;
                let old = info.sealing();
                info.former
                    .extend(old.places.values().map(|p| (*p, old.clone())));
                info.former
                    .retain(|(p, _)| !next.places.values().any(|q| q == p));
                let name = |i: &usize| info.schema.columns.get(*i).map(|c| c.name.clone());
                info.schema.sealed = next.sealed.iter().filter_map(name).collect();
                info.schema.subject = next.subject.as_ref().and_then(name);
                let own = format!("{}.{}", table.keyspace, table.name);
                info.schema.subject_kind = (next.subject.is_some() && next.subject_kind != own)
                    .then(|| next.subject_kind.clone());
                info.sealed = next.sealed;
                info.subject = next.subject;
                info.subject_kind = next.subject_kind;
                info.places = next.places;
                self.number()?;
            }
            Statement::CreateExtension(e) => {
                if self.extensions.contains_key(&e.name) {
                    return Err(QueryError::Exists(e.name.name.clone()));
                }
                let same = |r: &Extension| {
                    (&r.name, &r.module, &r.author, &r.may)
                        == (&e.name, &e.module, &e.author, &e.may)
                };
                if self.retired.iter().any(same) {
                    return Err(QueryError::Exists(e.name.name.clone()));
                }
                self.named(&e.name)?;
                if e.module.is_empty() || e.module.len() > MODULE {
                    return Err(QueryError::Range);
                }
                self.extensions.insert(e.name.clone(), e.clone());
                self.number()?;
            }
            Statement::DropExtension(name) => {
                if !self.extensions.contains_key(name) {
                    return Err(QueryError::Unknown(name.name.clone()));
                }
                let f = self
                    .functions
                    .values()
                    .map(|f| (&f.def.extension, &f.def.name));
                let t = self.tables.values().flat_map(|t| &t.triggers);
                let mut users = f.chain(t.map(|t| (&t.extension, &t.table)));
                if let Some((_, user)) = users.find(|(e, _)| *e == name) {
                    return Err(QueryError::InUse(user.name.clone()));
                }
                if let Some(e) = self.extensions.remove(name) {
                    self.retired.push(e);
                }
                self.number()?;
            }
            Statement::CreateFunction(f) => {
                if self.functions.contains_key(&f.name) {
                    return Err(QueryError::Exists(f.name.name.clone()));
                }
                self.named(&f.name)?;
                if !self.extensions.contains_key(&f.extension) {
                    return Err(QueryError::Unknown(f.extension.name.clone()));
                }
                if f.export.is_empty() {
                    return Err(QueryError::Shape);
                }
                let info = FunctionInfo {
                    def: f.clone(),
                    bound: None,
                };
                self.functions.insert(f.name.clone(), info);
                self.number()?;
            }
            Statement::DropFunction(name) => {
                if self.functions.remove(name).is_none() {
                    return Err(QueryError::Unknown(name.name.clone()));
                }
                self.number()?;
            }
            Statement::CreateTrigger(g) => {
                self.table(&g.table)?.writable()?;
                plain(&g.name)?;
                // Its extension is of the table's keyspace: approval names
                // the keyspace, and a trigger sees its table's rows.
                if g.extension.keyspace != g.table.keyspace {
                    return Err(QueryError::Unknown(g.extension.name.clone()));
                }
                if !self.extensions.contains_key(&g.extension) {
                    return Err(QueryError::Unknown(g.extension.name.clone()));
                }
                if g.export.is_empty() {
                    return Err(QueryError::Shape);
                }
                if self.trigger_exists(&g.name, &g.table) {
                    return Err(QueryError::Exists(g.name.clone()));
                }
                if let Some(t) = self.tables.get_mut(&g.table) {
                    t.triggers.push(g.clone());
                }
                self.number()?;
            }
            Statement::DropTrigger(name, table) => {
                if !self.trigger_exists(name, table) {
                    return Err(QueryError::Unknown(name.clone()));
                }
                if let Some(t) = self.tables.get_mut(table) {
                    t.triggers.retain(|g| g.name != *name);
                }
                self.number()?;
            }
            Statement::Quietly(s) => self.change(s, place)?,
            Statement::Select(_)
            | Statement::Insert(..)
            | Statement::Update(..)
            | Statement::Delete(..)
            | Statement::Returning(..) => return Err(QueryError::Shape),
        }
        Ok(())
    }

    /// How `seal` would have a table sealed.
    fn sealing(&self, t: &TableInfo, seal: &Seal) -> Result<Sealing, QueryError> {
        let column = |name: &String| {
            let i = t.column(name)?;
            match t.schema.columns.get(i) {
                Some(c) if !keyable(&c.ty) => Err(QueryError::Type),
                Some(c) if !c.nullable => Ok(i),
                _ => Err(QueryError::Null(name.clone())),
            }
        };
        let mut next = t.sealing();
        if matches!(seal, Seal::Subject(Some(_))) && t.chunks.is_some_and(|c| c.keep.is_some()) {
            return Err(QueryError::Shape);
        }
        match seal {
            Seal::By(columns) => {
                let sealed = columns.iter().map(column).collect::<Result<Vec<_>, _>>()?;
                if sealed
                    .iter()
                    .enumerate()
                    .any(|(i, c)| sealed.iter().take(i).any(|d| d == c))
                {
                    return Err(QueryError::Shape);
                }
                if sealed == t.sealed {
                    return Ok(next);
                }
                next.places = BTreeMap::new();
                if sealed.is_empty() {
                    let home = self.keyspaces.get(&t.schema.table.keyspace);
                    next.places
                        .insert(Row::new(), *home.ok_or(QueryError::Corrupt)?);
                }
                // As for a new table: each partition has its own rows, and a
                // transaction is in one.
                let ix = t.indexes.iter().filter(|i| i.unique);
                if let Some(ix) = ix.into_iter().find(|i| {
                    !sealed
                        .iter()
                        .all(|s| i.keys.contains(&IndexKey::Column(*s)))
                }) {
                    return Err(QueryError::Partitioned(ix.name.clone()));
                }
                let refers = !t.references.is_empty()
                    || self
                        .tables
                        .values()
                        .any(|o| o.references.iter().any(|r| r.table == t.schema.table));
                if refers && !sealed.is_empty() {
                    return Err(QueryError::Partitioned(t.schema.table.name.clone()));
                }
                next.sealed = sealed;
            }
            Seal::Subject(s) => {
                next.subject = s.as_ref().map(|(c, _)| column(c)).transpose()?;
                let kind = s.as_ref().and_then(|(_, k)| k.clone());
                let table = &t.schema.table;
                next.subject_kind =
                    kind.unwrap_or_else(|| format!("{}.{}", table.keyspace, table.name));
            }
        }
        Ok(next)
    }

    fn add_index(
        &mut self,
        table: &Table,
        name: &str,
        keys: &[Expr],
        unique: bool,
    ) -> Result<(), QueryError> {
        plain(name)?;
        if self.index(&table.keyspace, name).is_some() {
            return Err(QueryError::Exists(name.to_owned()));
        }
        let t = self.table(table)?;
        let mut at = Vec::new();
        for k in keys {
            let key = match k {
                Expr::Column(c) if t.column(c).is_ok() => {
                    let i = t.column(c)?;
                    if !t.schema.columns.get(i).is_some_and(|c| keyable(&c.ty)) {
                        return Err(QueryError::Type);
                    }
                    IndexKey::Column(i)
                }
                // A value the row's columns give, of a type the expression
                // says.
                e => {
                    check_row_expr(self, t, e)?;
                    if !pure(e) {
                        return Err(QueryError::Shape);
                    }
                    let returns = match e {
                        Expr::Function(f, _) => {
                            self.functions.get(f).map(|f| f.def.returns.clone())
                        }
                        e => key_type(e),
                    };
                    match returns {
                        Some(ty) if keyable(&ty) => IndexKey::Expr(e.clone(), ty),
                        _ => return Err(QueryError::Type),
                    }
                }
            };
            if at.contains(&key) {
                return Err(QueryError::Ambiguous(name.to_owned()));
            }
            at.push(key);
        }
        if at.is_empty() {
            return Err(QueryError::Shape);
        }
        // Each partition has its own rows, so only values that include the
        // sealed columns are unique in all of them.
        if unique && !t.sealed.iter().all(|s| at.contains(&IndexKey::Column(*s))) {
            return Err(QueryError::Partitioned(name.to_owned()));
        }
        let id = self.number()?;
        if let Some(t) = self.tables.get_mut(table) {
            t.indexes.push(IndexInfo {
                name: name.to_owned(),
                id,
                keys: at,
                unique,
            });
        }
        Ok(())
    }

    fn add_vector_index(
        &mut self,
        ix: &kontor_ir::Index,
        h: kontor_ir::Hnsw,
    ) -> Result<(), QueryError> {
        plain(&ix.name)?;
        if self.index(&ix.table.keyspace, &ix.name).is_some() {
            return Err(QueryError::Exists(ix.name.clone()));
        }
        let t = self.table(&ix.table)?;
        let [Expr::Column(c)] = ix.keys.as_slice() else {
            return Err(QueryError::Shape);
        };
        let column = t.column(c)?;
        if !h.valid() || ix.unique {
            return Err(QueryError::Shape);
        }
        // pgvector's graphs need the number of dimensions.
        if !matches!(
            t.schema.columns.get(column).map(|c| &c.ty),
            Some(Type::Vector(Some(_)))
        ) {
            return Err(QueryError::Type);
        }
        // Its nodes hold the vectors, sealed for nothing, so no table whose
        // rows are forgotten has one.
        if t.subject.is_some() || t.schema.retention.is_some() || t.chunks.is_some() {
            return Err(QueryError::Shape);
        }
        let id = self.number()?;
        if let Some(t) = self.tables.get_mut(&ix.table) {
            t.vectors.push(VectorIndex {
                name: ix.name.clone(),
                id,
                column,
                hnsw: h,
            });
        }
        Ok(())
    }

    fn add_reference(&mut self, table: &Table, r: &kontor_ir::Reference) -> Result<(), QueryError> {
        let child = self.table(table)?;
        let parent = self.table(&r.table)?;
        // Forgetting old chunks deletes rows without asking who refers to them.
        if parent.chunks.is_some_and(|c| c.keep.is_some()) {
            return Err(QueryError::InUse(r.table.name.clone()));
        }
        // A transaction writes one partition, which has to hold both rows.
        let same = child.places.values().next() == parent.places.values().next();
        if !child.sealed.is_empty() || !parent.sealed.is_empty() || !same {
            return Err(QueryError::Partitioned(r.table.name.clone()));
        }
        let columns: Vec<usize> = r
            .columns
            .iter()
            .map(|c| child.column(c))
            .collect::<Result<_, _>>()?;
        let to: Vec<usize> = if r.to.is_empty() {
            parent.key.clone()
        } else {
            r.to.iter()
                .map(|c| parent.column(c))
                .collect::<Result<_, _>>()?
        };
        if columns.len() != to.len() || columns.is_empty() {
            return Err(QueryError::Shape);
        }
        let via = if to == parent.key {
            None
        } else {
            let ix = parent
                .indexes
                .iter()
                .find(|i| i.unique && i.columns().as_ref() == Some(&to));
            Some(
                ix.ok_or_else(|| QueryError::Unknown(r.table.name.clone()))?
                    .id,
            )
        };
        for (a, b) in columns.iter().zip(&to) {
            let (a, b) = (child.schema.columns.get(*a), parent.schema.columns.get(*b));
            let (Some(a), Some(b)) = (a, b) else {
                return Err(QueryError::Corrupt);
            };
            if family(&a.ty) != family(&b.ty) {
                return Err(QueryError::Type);
            }
        }
        for action in [r.on_delete, r.on_update] {
            if action == RefAction::SetNull {
                let column = |i: &usize| child.schema.columns.get(*i);
                if let Some(c) = columns.iter().filter_map(column).find(|c| !c.nullable) {
                    return Err(QueryError::Null(c.name.clone()));
                }
            }
        }
        let info = RefInfo {
            columns,
            table: r.table.clone(),
            to,
            via,
            on_delete: r.on_delete,
            on_update: r.on_update,
        };
        if let Some(t) = self.tables.get_mut(table) {
            t.references.push(info);
        }
        Ok(())
    }

    /// A column's default, checked: its value with no principal, or with
    /// `fixed` an error unless that is the same for every principal.
    fn default(&self, c: &Column, fixed: bool) -> Result<Value, QueryError> {
        let Some(e) = &c.default else {
            return Ok(Value::Null);
        };
        let value = |principal: &[u8]| -> Result<Value, QueryError> {
            let q = Query(vec![
                Step::Values(Vec::new(), vec![Vec::new()]),
                Step::Project(vec![(c.name.clone(), e.clone())]),
            ]);
            let plan = Plan::new(self, &Statement::Select(q), &[], principal)?;
            // Of no table.
            if !plan.scans.is_empty() {
                return Err(QueryError::Shape);
            }
            let rows = plan.rows(&[])?;
            let v = rows.into_iter().next().and_then(|r| r.into_iter().next());
            let v = v.ok_or(QueryError::Shape)?;
            if v == Value::Null {
                return Ok(v);
            }
            fit(&c.ty, v)
        };
        let v = value(&[])?;
        if fixed && value(&[1])? != v {
            return Err(QueryError::Shape);
        }
        Ok(v)
    }

    fn alter(&mut self, table: &Table, a: &Alter) -> Result<(), QueryError> {
        if self.views.contains_key(table) {
            return Err(QueryError::Shape);
        }
        let t = self.table(table)?;
        match a {
            Alter::AddColumn(c) => {
                plain(&c.name)?;
                if t.column(&c.name).is_ok() {
                    return Err(QueryError::Exists(c.name.clone()));
                }
                // Rows there are get the default, which must be one value.
                let missing = self.default(c, true)?;
                if missing == Value::Null && !c.nullable {
                    return Err(QueryError::Null(c.name.clone()));
                }
                let t = self.tables.get_mut(table).ok_or(QueryError::Corrupt)?;
                t.slots.push(Some(t.schema.columns.len()));
                t.schema.columns.push(c.clone());
                t.missing.push(missing);
            }
            Alter::DropColumn(name) => {
                let i = t.column(name)?;
                let in_use = t.key.contains(&i)
                    || t.sealed.contains(&i)
                    || t.subject == Some(i)
                    || t.indexes
                        .iter()
                        .any(|ix| ix.keys.contains(&IndexKey::Column(i)))
                    || t.vectors.iter().any(|v| v.column == i)
                    || t.references.iter().any(|r| r.columns.contains(&i))
                    || self.tables.values().any(|other| {
                        other
                            .references
                            .iter()
                            .any(|r| r.table == *table && r.to.contains(&i))
                    });
                if in_use {
                    return Err(QueryError::InUse(name.clone()));
                }
                let t = self.tables.get_mut(table).ok_or(QueryError::Corrupt)?;
                t.schema.columns.remove(i);
                t.missing.remove(i);
                t.shift(i);
                // Other tables' foreign keys to this one.
                for other in self.tables.values_mut() {
                    for r in other.references.iter_mut().filter(|r| r.table == *table) {
                        for j in &mut r.to {
                            if *j > i {
                                *j = j.saturating_sub(1);
                            }
                        }
                    }
                }
            }
            Alter::RenameColumn(from, to) => {
                plain(to)?;
                let i = t.column(from)?;
                if t.column(to).is_ok() {
                    return Err(QueryError::Exists(to.clone()));
                }
                let t = self.tables.get_mut(table).ok_or(QueryError::Corrupt)?;
                let rename = |n: &mut String| {
                    if n == from {
                        n.clone_from(to);
                    }
                };
                let s = &mut t.schema;
                if let Some(c) = s.columns.get_mut(i) {
                    c.name.clone_from(to);
                }
                s.key.iter_mut().for_each(rename);
                s.sealed.iter_mut().for_each(rename);
                s.subject.iter_mut().for_each(rename);
                s.time.iter_mut().for_each(|ts| rename(&mut ts.column));
            }
            Alter::RenameTo(name) => {
                plain(name)?;
                let new = Table {
                    keyspace: table.keyspace.clone(),
                    name: name.clone(),
                };
                if self.taken(&new) {
                    return Err(QueryError::Exists(name.clone()));
                }
                let mut t = self.tables.remove(table).ok_or(QueryError::Corrupt)?;
                t.schema.table = new.clone();
                for p in &mut t.policies {
                    p.table = new.clone();
                }
                self.tables.insert(new.clone(), t);
                for other in self.tables.values_mut() {
                    for r in &mut other.references {
                        if r.table == *table {
                            r.table = new.clone();
                        }
                    }
                }
            }
            Alter::SetDefault(name, e) => {
                let i = t.column(name)?;
                let mut c = t.schema.columns.get(i).ok_or(QueryError::Corrupt)?.clone();
                c.default.clone_from(e);
                self.default(&c, false)?;
                let t = self.tables.get_mut(table).ok_or(QueryError::Corrupt)?;
                *t.schema.columns.get_mut(i).ok_or(QueryError::Corrupt)? = c;
            }
            Alter::DropNotNull(name) => {
                let i = t.column(name)?;
                if t.key.contains(&i) || t.sealed.contains(&i) || t.subject == Some(i) {
                    return Err(QueryError::InUse(name.clone()));
                }
                let t = self.tables.get_mut(table).ok_or(QueryError::Corrupt)?;
                if let Some(c) = t.schema.columns.get_mut(i) {
                    c.nullable = true;
                }
            }
        }
        Ok(())
    }

    /// Checks that every check, policy, default and view still makes sense.
    fn validate(&self) -> Result<(), QueryError> {
        for t in self.tables.values() {
            let name = |e: QueryError| match e {
                QueryError::Unknown(_) | QueryError::Ambiguous(_) => {
                    QueryError::InUse(t.schema.table.name.clone())
                }
                e => e,
            };
            for c in &t.schema.checks {
                check_row_expr(self, t, c).map_err(name)?;
            }
            for p in &t.policies {
                check_row_expr(self, t, &p.using).map_err(name)?;
            }
            // An index's expressions name the columns they read.
            for ix in &t.indexes {
                for k in &ix.keys {
                    if let IndexKey::Expr(e, _) = k {
                        check_row_expr(self, t, e).map_err(name)?;
                    }
                }
            }
            for c in &t.schema.columns {
                self.default(c, false).map_err(name)?;
            }
        }
        // A graph's tables, keys, ends and properties are still there.
        for g in self.graphs.values() {
            graph::define(self, g).map_err(|_| QueryError::InUse(g.name.name.clone()))?;
        }
        for v in self.views.values() {
            let plan = Plan::new(self, &Statement::Select(v.query.clone()), &[], &[]);
            let plan = plan.map_err(|_| QueryError::InUse(v.table.name.clone()))?;
            if !v.columns.is_empty() && v.columns.len() != plan.columns.len() {
                return Err(QueryError::InUse(v.table.name.clone()));
            }
        }
        Ok(())
    }

    fn define(&mut self, s: &Schema) -> Result<TableInfo, QueryError> {
        plain(&s.table.name)?;
        for (i, c) in s.columns.iter().enumerate() {
            plain(&c.name)?;
            if position(s, &c.name)? != i {
                return Err(QueryError::Ambiguous(c.name.clone()));
            }
        }
        // These decide where a row is, so they need a value.
        let place = |name: &String| {
            let i = position(s, name)?;
            match s.columns.get(i) {
                Some(c) if !keyable(&c.ty) => Err(QueryError::Type),
                Some(c) if !c.nullable => Ok(i),
                _ => Err(QueryError::Null(name.clone())),
            }
        };
        let all = |names: &[String]| names.iter().map(place).collect::<Result<Vec<_>, _>>();
        let key = all(&s.key)?;
        if key.is_empty() {
            return Err(QueryError::Shape);
        }
        let sealed = all(&s.sealed)?;
        let chunks = chunks(s, &key)?;
        let keyspace = &s.table.keyspace;
        let home = self.keyspaces.get(keyspace);
        let home = *home.ok_or_else(|| QueryError::Unknown(keyspace.clone()))?;
        let unsealed = sealed.is_empty().then(|| (Row::new(), home));
        let slots = (0..s.columns.len())
            .filter(|i| !key.contains(i))
            .map(Some)
            .collect();
        // The schema as it is kept: its constraints are kept apart.
        let mut schema = s.clone();
        schema.unique.clear();
        schema.references.clear();
        Ok(TableInfo {
            id: self.number()?,
            key,
            sealed,
            subject: s.subject.as_ref().map(place).transpose()?,
            subject_kind: s
                .subject_kind
                .clone()
                .unwrap_or_else(|| format!("{}.{}", s.table.keyspace, s.table.name)),
            policies: Vec::new(),
            indexes: Vec::new(),
            references: Vec::new(),
            places: unsealed.into_iter().collect(),
            slots,
            missing: vec![Value::Null; s.columns.len()],
            next: None,
            former: Vec::new(),
            chunks,
            vectors: Vec::new(),
            triggers: Vec::new(),
            schema,
        })
    }
}
