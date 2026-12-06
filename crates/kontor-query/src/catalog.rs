//! What tables there are: the result of every schema statement so far.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use kontor_ir::{Action, Expr, Op, Policy, Schema, Statement, Table, Value};
use kontor_types::{DomainId, PartitionId};

use crate::plan::check_row_expr;
use crate::row::fits;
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
#[derive(Debug)]
pub struct TableInfo {
    /// Its number, never used again.
    pub id: u32,
    /// Its definition.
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
    /// Its indexes.
    pub indexes: Vec<IndexInfo>,
    /// Its partitions, by the values of the sealed columns.
    pub places: BTreeMap<Row, Place>,
}

/// An index.
#[derive(Debug)]
pub struct IndexInfo {
    /// Its name.
    pub name: String,
    /// Its number, never used again, from the same series as tables'.
    pub id: u32,
    /// Where its columns are in the table's rows.
    pub columns: Vec<usize>,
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
}

/// All keyspaces and tables.
#[derive(Debug, Default)]
pub struct Catalog {
    /// The partition for a keyspace's tables that are not sealed.
    keyspaces: BTreeMap<String, Place>,
    tables: BTreeMap<Table, TableInfo>,
    next: u32,
}

fn position(s: &Schema, name: &str) -> Result<usize, QueryError> {
    let found = s.columns.iter().position(|c| c.name == name);
    found.ok_or_else(|| QueryError::Unknown(name.into()))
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

    /// The next table's number.
    pub const fn next(&self) -> u32 {
        self.next
    }

    /// Adds the result of a schema statement. New keyspaces and partitions
    /// need a place.
    pub fn apply(&mut self, s: &Statement, place: Option<Place>) -> Result<(), QueryError> {
        let next = self.next.checked_add(1).ok_or(QueryError::Range)?;
        // The last number is kept for rosters of periods (kontor-client).
        if next == u32::MAX {
            return Err(QueryError::Range);
        }
        match s {
            Statement::CreateKeyspace(name) => {
                if self.keyspaces.contains_key(name) {
                    return Err(QueryError::Exists(name.clone()));
                }
                let place = place.ok_or(QueryError::Corrupt)?;
                self.keyspaces.insert(name.clone(), place);
            }
            Statement::CreateTable(s) => {
                if self.tables.contains_key(&s.table) {
                    return Err(QueryError::Exists(s.table.name.clone()));
                }
                let t = self.define(s)?;
                for c in &s.checks {
                    check_row_expr(self, &t, c)?;
                }
                self.tables.insert(s.table.clone(), t);
            }
            Statement::DropTable(t) => {
                self.table(t)?;
                self.tables.remove(t);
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
            }
            Statement::CreateIndex(ix) => {
                let id = self.next;
                let t = self.tables.get_mut(&ix.table);
                let t = t.ok_or_else(|| QueryError::Unknown(ix.table.name.clone()))?;
                if t.indexes.iter().any(|i| i.name == ix.name) {
                    return Err(QueryError::Exists(ix.name.clone()));
                }
                let mut columns = Vec::new();
                for c in &ix.columns {
                    let i = t.column(c)?;
                    if columns.contains(&i) {
                        return Err(QueryError::Ambiguous(c.clone()));
                    }
                    columns.push(i);
                }
                if columns.is_empty() {
                    return Err(QueryError::Shape);
                }
                t.indexes.push(IndexInfo {
                    name: ix.name.clone(),
                    id,
                    columns,
                });
            }
            Statement::Select(_)
            | Statement::Insert(..)
            | Statement::Update(..)
            | Statement::Delete(..) => return Err(QueryError::Shape),
        }
        self.next = next;
        Ok(())
    }

    fn define(&self, s: &Schema) -> Result<TableInfo, QueryError> {
        for (i, c) in s.columns.iter().enumerate() {
            if c.name.contains(['.', '$']) || position(s, &c.name)? != i {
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
        let home = home.ok_or_else(|| QueryError::Unknown(keyspace.clone()))?;
        let unsealed = sealed.is_empty().then(|| (Row::new(), *home));
        Ok(TableInfo {
            id: self.next,
            schema: s.clone(),
            key,
            sealed,
            subject: s.subject.as_ref().map(place).transpose()?,
            subject_kind: s
                .subject_kind
                .clone()
                .unwrap_or_else(|| format!("{}.{}", s.table.keyspace, s.table.name)),
            policies: Vec::new(),
            indexes: Vec::new(),
            places: unsealed.into_iter().collect(),
        })
    }
}
