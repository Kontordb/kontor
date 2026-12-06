//! What tables there are: the result of every schema statement so far.

use alloc::borrow::ToOwned as _;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use kontor_ir::{
    Action, Alter, Column, Expr, Op, Policy, Query, RefAction, Schema, Statement, Step, Table,
    Type, Value, View,
};
use kontor_types::{DomainId, PartitionId};

use crate::plan::{Plan, check_row_expr};
use crate::row::{fit, fits};
use crate::{QueryError, Row};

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
}

/// An index.
#[derive(Clone, Debug)]
pub struct IndexInfo {
    /// Its name, unique in its keyspace.
    pub name: String,
    /// Its number, never used again, from the same series as tables'.
    pub id: u32,
    /// Where its columns are in the table's rows.
    pub columns: Vec<usize>,
    /// Whether no two rows have the same values there, but for nulls.
    pub unique: bool,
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
        for ix in &mut self.indexes {
            ix.columns.iter_mut().for_each(down);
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

/// A type as foreign keys compare them: integers are integers, and text is
/// text.
fn family(ty: &Type) -> Type {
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

    /// The next table's number.
    pub const fn next(&self) -> u32 {
        self.next
    }

    /// Whether a statement changes anything: `false` for one under
    /// `IF [NOT] EXISTS` that need not run.
    pub fn needed(&self, s: &Statement) -> bool {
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
            Statement::DropKeyspace(n) => self.keyspaces.contains_key(n),
            Statement::DropIndex(t) => self.index(&t.keyspace, &t.name).is_some(),
            Statement::DropPolicy(n, t) => self
                .tables
                .get(t)
                .is_some_and(|t| t.policies.iter().any(|p| p.name == *n)),
            _ => true,
        }
    }

    /// Whether a table or a view has this name.
    fn taken(&self, t: &Table) -> bool {
        self.tables.contains_key(t) || self.views.contains_key(t)
    }

    /// The table and index with this name in a keyspace.
    fn index(&self, keyspace: &str, name: &str) -> Option<(&Table, &IndexInfo)> {
        self.tables
            .iter()
            .filter(|(t, _)| t.keyspace == keyspace)
            .find_map(|(t, info)| Some((t, info.indexes.iter().find(|i| i.name == name)?)))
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
                    self.add_index(&s.table, &name, u, true)?;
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
                let types = t.sealed.iter().filter_map(|i| t.schema.columns.get(*i));
                let fit = types.zip(values).all(|(c, v)| fits(&c.ty, v));
                if t.sealed.is_empty() || t.sealed.len() != values.len() || !fit {
                    return Err(QueryError::Type);
                }
                let place = place.ok_or(QueryError::Corrupt)?;
                if t.places.contains_key(values) {
                    return Err(QueryError::Exists(table.name.clone()));
                }
                if let Some(t) = self.tables.get_mut(table) {
                    t.places.insert(values.clone(), place);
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
                self.add_index(&ix.table, &ix.name, &ix.columns, ix.unique)?;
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
            Statement::DropKeyspace(name) => {
                if !self.keyspaces.contains_key(name) {
                    return Err(QueryError::Unknown(name.clone()));
                }
                let used = self.tables.keys().chain(self.views.keys());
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
                let (table, id) = (table.clone(), ix.id);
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
                self.alter(t, a)?;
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

    fn add_index(
        &mut self,
        table: &Table,
        name: &str,
        columns: &[String],
        unique: bool,
    ) -> Result<(), QueryError> {
        plain(name)?;
        if self.index(&table.keyspace, name).is_some() {
            return Err(QueryError::Exists(name.to_owned()));
        }
        let t = self.table(table)?;
        let mut at = Vec::new();
        for c in columns {
            let i = t.column(c)?;
            if at.contains(&i) {
                return Err(QueryError::Ambiguous(c.clone()));
            }
            at.push(i);
        }
        if at.is_empty() {
            return Err(QueryError::Shape);
        }
        // Each partition has its own rows, so only values that include the
        // sealed columns are unique in all of them.
        if unique && !t.sealed.iter().all(|s| at.contains(s)) {
            return Err(QueryError::Partitioned(name.to_owned()));
        }
        let id = self.number()?;
        if let Some(t) = self.tables.get_mut(table) {
            t.indexes.push(IndexInfo {
                name: name.to_owned(),
                id,
                columns: at,
                unique,
            });
        }
        Ok(())
    }

    fn add_reference(&mut self, table: &Table, r: &kontor_ir::Reference) -> Result<(), QueryError> {
        let child = self.table(table)?;
        let parent = self.table(&r.table)?;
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
            let ix = parent.indexes.iter().find(|i| i.unique && i.columns == to);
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
                    || t.indexes.iter().any(|ix| ix.columns.contains(&i))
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
            for c in &t.schema.columns {
                self.default(c, false).map_err(name)?;
            }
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
            schema,
        })
    }
}
