//! The grammar, by recursive descent.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use alloc::{borrow::ToOwned as _, vec};
use core::mem;

use kontor_ir::path::Path;
use kontor_ir::value::{self, Decimal, Float};
use kontor_ir::{
    Action, Aggregate, Alter, Bound, Capabilities, Column, Conflict, Direction, ElementPattern,
    ElementTable, End, Enforced, Expr, Extension, Fold, Frame, Function, GapFill, Graph,
    GraphTable, Hnsw, Index, Ir as _, Join, JsonKind, JsonQuery, JsonSpec, JsonTable, Label,
    LabelExpr, MAX_REPEAT, Metric, Named, Node, OnFail, Op, Order, PathMode, PathPattern, Policy,
    Query, Recursive, RefAction, Reference, Schema, Seal, Statement, Step, Table, TableColumn,
    TimeSeries, Trigger, Type, Unit, Value, View, Window, Wrapper,
};

use crate::SqlError;
use crate::token::{Token, tokens, unhex};

/// Expressions and queries nest at most this deep.
const DEPTH: u32 = 32;

/// Words that cannot be names without quotes.
const RESERVED: &[&str] = &[
    "all",
    "and",
    "array",
    "as",
    "asc",
    "between",
    "by",
    "case",
    "cast",
    "check",
    "constraint",
    "cross",
    "default",
    "delete",
    "desc",
    "distinct",
    "else",
    "end",
    "except",
    "exists",
    "false",
    "fetch",
    "foreign",
    "from",
    "full",
    "group",
    "having",
    "ilike",
    "in",
    "inner",
    "insert",
    "intersect",
    "into",
    "is",
    "join",
    "left",
    "like",
    "limit",
    "natural",
    "not",
    "null",
    "offset",
    "on",
    "or",
    "order",
    "outer",
    "primary",
    "references",
    "returning",
    "right",
    "select",
    "set",
    "table",
    "then",
    "true",
    "union",
    "unique",
    "update",
    "using",
    "values",
    "when",
    "where",
    "with",
];

type Folded = (String, Aggregate);

pub(crate) struct Parser {
    tokens: Vec<(Token, usize)>,
    next: usize,
    depth: u32,
    /// The current query's aggregates.
    folds: Vec<Folded>,
    /// Whether it can have aggregates here.
    folding: bool,
    /// The window functions of the current query.
    windows: Vec<(String, Window)>,
    /// Whether it can have window functions here.
    windowing: bool,
    /// The current query's `time_bucket_gapfill`: its bucket, width,
    /// start and finish.
    gapfill: Option<[Expr; 4]>,
    /// The common table expressions in scope, innermost last.
    ctes: Vec<(String, Cte)>,
}

/// What a name from `WITH` stands for.
#[derive(Clone)]
enum Cte {
    Plain(Query),
    Recursive(Box<Recursive>),
    /// A recursive one, inside itself.
    Working,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SetOp {
    Union,
    Intersect,
    Except,
}

/// One `SELECT`, before its aggregates and its order are known.
struct Core {
    steps: Vec<Step>,
    /// None for `*`.
    items: Option<Vec<Named>>,
    distinct: bool,
    keys: Vec<Expr>,
    having: Option<Expr>,
    /// Whether it is `VALUES`, which is done already.
    done: bool,
}

impl Parser {
    pub(crate) fn new(sql: &str) -> Result<Self, SqlError> {
        Ok(Self {
            tokens: tokens(sql)?,
            next: 0,
            depth: DEPTH,
            folds: Vec::new(),
            folding: false,
            windows: Vec::new(),
            windowing: false,
            gapfill: None,
            ctes: Vec::new(),
        })
    }

    fn peek(&self) -> &Token {
        self.ahead(0)
    }

    fn ahead(&self, n: usize) -> &Token {
        let t = self.tokens.get(self.next.saturating_add(n));
        t.map_or(&Token::End, |(t, _)| t)
    }

    fn error(&self, expected: &'static str) -> SqlError {
        let at = self.tokens.get(self.next).or(self.tokens.last());
        SqlError {
            at: at.map_or(0, |(_, at)| *at),
            expected,
        }
    }

    const fn skip(&mut self) {
        self.next = self.next.saturating_add(1);
    }

    fn is(&self, word: &str) -> bool {
        matches!(self.peek(), Token::Word(w) if w == word)
    }

    fn word(&mut self, word: &str) -> bool {
        let found = self.is(word);
        if found {
            self.skip();
        }
        found
    }

    fn need(&mut self, word: &'static str) -> Result<(), SqlError> {
        if self.word(word) {
            Ok(())
        } else {
            Err(self.error(word))
        }
    }

    fn symbol(&mut self, symbol: &str) -> bool {
        let found = matches!(self.peek(), Token::Symbol(s) if *s == symbol);
        if found {
            self.skip();
        }
        found
    }

    fn expect(&mut self, symbol: &'static str) -> Result<(), SqlError> {
        if self.symbol(symbol) {
            Ok(())
        } else {
            Err(self.error(symbol))
        }
    }

    pub(crate) fn end(&mut self) -> Result<(), SqlError> {
        self.symbol(";");
        match self.peek() {
            Token::End => Ok(()),
            _ => Err(self.error("the end")),
        }
    }

    fn maybe_name(&mut self) -> Option<String> {
        let name = match self.peek() {
            Token::Word(w) if !RESERVED.contains(&w.as_str()) => w.clone(),
            Token::Quoted(w) => w.clone(),
            _ => return None,
        };
        self.skip();
        Some(name)
    }

    fn name(&mut self) -> Result<String, SqlError> {
        self.maybe_name().ok_or(self.error("a name"))
    }

    fn table(&mut self) -> Result<Table, SqlError> {
        let keyspace = self.name()?;
        self.expect(".")?;
        let name = self.name()?;
        Ok(Table { keyspace, name })
    }

    /// One or more, separated by commas.
    fn list<T>(
        &mut self,
        mut f: impl FnMut(&mut Self) -> Result<T, SqlError>,
    ) -> Result<Vec<T>, SqlError> {
        let mut out = vec![f(self)?];
        while self.symbol(",") {
            out.push(f(self)?);
        }
        Ok(out)
    }

    fn parens<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, SqlError>,
    ) -> Result<T, SqlError> {
        self.expect("(")?;
        let out = f(self)?;
        self.expect(")")?;
        Ok(out)
    }

    fn names(&mut self) -> Result<Vec<String>, SqlError> {
        self.parens(|p| p.list(Self::name))
    }

    fn deeper<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, SqlError>,
    ) -> Result<T, SqlError> {
        let outer = self.depth;
        self.depth = outer
            .checked_sub(1)
            .ok_or(self.error("a statement that nests less"))?;
        let out = f(self);
        self.depth = outer;
        out
    }

    pub(crate) fn statement(&mut self) -> Result<Statement, SqlError> {
        if self.is("select")
            || self.is("values")
            || self.is("with")
            || matches!(self.peek(), Token::Symbol("("))
        {
            return self.query().map(Statement::Select);
        }
        if self.is("insert") || self.is("update") || self.is("delete") {
            let s = self.change()?;
            if !self.word("returning") {
                return Ok(s);
            }
            let items = if self.symbol("*") {
                Vec::new()
            } else {
                let mut n = 0u32;
                self.list(|p| {
                    n = n.saturating_add(1);
                    let e = p.row_expr()?;
                    let name = p.alias()?.unwrap_or_else(|| match &e {
                        Expr::Column(c) => last(c).to_owned(),
                        _ => format!("column{n}"),
                    });
                    Ok((name, e))
                })?
            };
            return Ok(Statement::Returning(Box::new(s), items));
        }
        if self.word("drop") {
            return self.drop();
        }
        if self.word("alter") {
            self.need("table")?;
            let table = self.table()?;
            return Ok(Statement::AlterTable(table, self.alter()?));
        }
        if self.word("seal") {
            return self.seal();
        }
        if !self.word("create") {
            return Err(self.error("a statement"));
        }
        let unique = self.word("unique");
        if unique && !self.is("index") {
            return Err(self.error("index"));
        }
        if self.word("index") {
            let quietly = self.if_not_exists()?;
            let name = self.name()?;
            self.need("on")?;
            let table = self.table()?;
            let graph = if self.word("using") {
                match self.name()?.as_str() {
                    "btree" => false,
                    "hnsw" if !unique => true,
                    _ => return Err(self.error("btree or hnsw")),
                }
            } else {
                false
            };
            // Columns, or expressions, which PostgreSQL has in parentheses
            // unless they are calls.
            self.expect("(")?;
            let (keys, using) = if graph {
                // One vector column and how it is measured.
                let column = Expr::Column(self.name()?);
                let class = self.name()?;
                let metric =
                    Metric::named(&class).ok_or_else(|| self.error("an operator class"))?;
                self.expect(")")?;
                let mut h = Hnsw::new(metric);
                if self.word("with") {
                    self.expect("(")?;
                    self.list(|p| {
                        let option = p.name()?;
                        p.expect("=")?;
                        let n = u16::try_from(p.count()?).map_err(|_| p.error("a size"))?;
                        match option.as_str() {
                            "m" => h.m = n,
                            "ef_construction" => h.ef_construction = n,
                            _ => return Err(p.error("m or ef_construction")),
                        }
                        Ok(())
                    })?;
                    self.expect(")")?;
                }
                if !h.valid() {
                    return Err(self.error(
                        "m from 2 to 100, ef_construction from 4 to 1000 and at least twice m",
                    ));
                }
                (vec![column], Some(h))
            } else {
                let keys = self.list(|p| p.expr(0))?;
                self.expect(")")?;
                (keys, None)
            };
            let s = Statement::CreateIndex(Index {
                name,
                table,
                keys,
                unique,
                using,
            });
            return Ok(quiet(quietly, s));
        }
        if self.word("extension") {
            return self.extension().map(Statement::CreateExtension);
        }
        if self.word("function") {
            let quietly = self.if_not_exists()?;
            let s = self.function().map(Statement::CreateFunction)?;
            return Ok(quiet(quietly, s));
        }
        if self.word("trigger") {
            let quietly = self.if_not_exists()?;
            let s = self.trigger().map(Statement::CreateTrigger)?;
            return Ok(quiet(quietly, s));
        }
        if self.word("view") {
            let quietly = self.if_not_exists()?;
            let table = self.table()?;
            let columns = if matches!(self.peek(), Token::Symbol("(")) {
                self.names()?
            } else {
                Vec::new()
            };
            self.need("as")?;
            let query = self.query()?;
            return Ok(quiet(
                quietly,
                Statement::CreateView(View {
                    table,
                    columns,
                    query,
                }),
            ));
        }
        if self.word("property") {
            self.need("graph")?;
            let quietly = self.if_not_exists()?;
            let s = self.graph().map(Statement::CreateGraph)?;
            return Ok(quiet(quietly, s));
        }
        if self.word("keyspace") {
            let quietly = self.if_not_exists()?;
            let name = self.name()?;
            // Only the defaults, so far.
            if self.word("mode") {
                self.need("serializable")?;
            }
            if self.word("retention") {
                self.need("forever")?;
            }
            return Ok(quiet(quietly, Statement::CreateKeyspace(name)));
        }
        if self.word("table") {
            let quietly = self.if_not_exists()?;
            let s = self.schema().map(Statement::CreateTable)?;
            return Ok(quiet(quietly, s));
        }
        if self.word("partition") {
            self.need("of")?;
            let table = self.table()?;
            self.need("for")?;
            let values = self.parens(|p| p.list(Self::value))?;
            let domain = if self.word("in") {
                self.need("domain")?;
                let e = self.error("16 bytes");
                let Value::Bytes(id) = self.value()? else {
                    return Err(e);
                };
                Some(id.try_into().map_err(|_| e)?)
            } else {
                None
            };
            return Ok(Statement::CreatePartition(table, values, domain));
        }
        if self.word("policy") {
            return self.policy().map(Statement::CreatePolicy);
        }
        Err(self.error("keyspace, table, view, property graph, partition, policy or index"))
    }

    /// `INSERT`, `UPDATE` or `DELETE`, before any `RETURNING`.
    fn change(&mut self) -> Result<Statement, SqlError> {
        if self.word("insert") {
            self.need("into")?;
            let table = self.table()?;
            let query_next = |p: &Self| matches!(p.ahead(1), Token::Word(w) if w == "select" || w == "values" || w == "with");
            let columns = if matches!(self.peek(), Token::Symbol("(")) && !query_next(self) {
                self.names()?
            } else {
                Vec::new()
            };
            let rows = if self.word("default") {
                self.need("values")?;
                if !columns.is_empty() {
                    return Err(self.error("no columns with default values"));
                }
                Query(vec![Step::Values(Vec::new(), vec![Vec::new()])])
            } else {
                self.query()?
            };
            let conflict = if self.word("on") {
                self.need("conflict")?;
                Some(self.conflict()?)
            } else {
                None
            };
            return Ok(Statement::Insert(table, columns, rows, conflict));
        }
        if self.word("update") {
            let table = self.table()?;
            self.need("set")?;
            let set = self.set()?;
            return Ok(Statement::Update(table, set, self.filter()?));
        }
        self.need("delete")?;
        self.need("from")?;
        let table = self.table()?;
        Ok(Statement::Delete(table, self.filter()?))
    }

    /// The assignments of `SET`.
    fn set(&mut self) -> Result<Vec<Named>, SqlError> {
        self.list(|p| {
            let name = p.name()?;
            p.expect("=")?;
            Ok((name, p.row_expr()?))
        })
    }

    /// What follows `ON CONFLICT`.
    fn conflict(&mut self) -> Result<Conflict, SqlError> {
        let target = if matches!(self.peek(), Token::Symbol("(")) {
            self.names()?
        } else {
            Vec::new()
        };
        self.need("do")?;
        let update = if self.word("nothing") {
            None
        } else {
            self.need("update")?;
            self.need("set")?;
            let set = self.set()?;
            Some((set, self.filter()?))
        };
        if update.is_some() && target.is_empty() {
            return Err(self.error("the conflicting columns, in parentheses"));
        }
        Ok(Conflict { target, update })
    }

    /// `IF NOT EXISTS`, or nothing.
    fn if_not_exists(&mut self) -> Result<bool, SqlError> {
        if self.word("if") {
            self.need("not")?;
            self.need("exists")?;
            return Ok(true);
        }
        Ok(false)
    }

    /// What follows `DROP`.
    fn drop(&mut self) -> Result<Statement, SqlError> {
        let what = self.error(
            "table, view, property graph, keyspace, index, policy, extension, function or trigger",
        );
        let Token::Word(kind) = self.peek().clone() else {
            return Err(what);
        };
        self.skip();
        if kind == "property" {
            self.need("graph")?;
        }
        let quietly = if self.word("if") {
            self.need("exists")?;
            true
        } else {
            false
        };
        let s = match kind.as_str() {
            "table" => Statement::DropTable(self.table()?),
            "view" => Statement::DropView(self.table()?),
            "property" => Statement::DropGraph(self.table()?),
            "keyspace" => Statement::DropKeyspace(self.name()?),
            "index" => Statement::DropIndex(self.table()?),
            "policy" => {
                let name = self.name()?;
                self.need("on")?;
                Statement::DropPolicy(name, self.table()?)
            }
            "extension" => Statement::DropExtension(self.table()?),
            "function" => Statement::DropFunction(self.table()?),
            "trigger" => {
                let name = self.name()?;
                self.need("on")?;
                Statement::DropTrigger(name, self.table()?)
            }
            _ => return Err(what),
        };
        // Only RESTRICT, which is the default.
        self.word("restrict");
        Ok(quiet(quietly, s))
    }

    /// What follows `ALTER TABLE name`.
    fn alter(&mut self) -> Result<Alter, SqlError> {
        if self.word("add") {
            self.word("column");
            let mut s = Schema {
                table: Table {
                    keyspace: String::new(),
                    name: String::new(),
                },
                columns: Vec::new(),
                key: Vec::new(),
                checks: Vec::new(),
                sealed: Vec::new(),
                subject: None,
                subject_kind: None,
                retention: None,
                time: None,
                unique: Vec::new(),
                references: Vec::new(),
            };
            let at = self.error("a column without constraints other than NOT NULL and DEFAULT");
            self.part(&mut s)?;
            return match (
                s.columns.pop(),
                s.key.is_empty()
                    && s.checks.is_empty()
                    && s.unique.is_empty()
                    && s.references.is_empty(),
            ) {
                (Some(c), true) if s.columns.is_empty() => Ok(Alter::AddColumn(c)),
                _ => Err(at),
            };
        }
        if self.word("drop") {
            self.word("column");
            let name = self.name()?;
            self.word("restrict");
            return Ok(Alter::DropColumn(name));
        }
        if self.word("rename") {
            if self.word("to") {
                return Ok(Alter::RenameTo(self.name()?));
            }
            self.word("column");
            let from = self.name()?;
            self.need("to")?;
            return Ok(Alter::RenameColumn(from, self.name()?));
        }
        self.need("alter")?;
        self.word("column");
        let name = self.name()?;
        if self.word("set") {
            self.need("default")?;
            return Ok(Alter::SetDefault(name, Some(self.row_expr()?)));
        }
        self.need("drop")?;
        if self.word("default") {
            return Ok(Alter::SetDefault(name, None));
        }
        self.need("not")?;
        self.need("null")?;
        Ok(Alter::DropNotNull(name))
    }

    /// An optional `WHERE`.
    fn filter(&mut self) -> Result<Expr, SqlError> {
        if self.word("where") {
            self.row_expr()
        } else {
            Ok(Expr::Value(Value::Bool(true)))
        }
    }

    fn value(&mut self) -> Result<Value, SqlError> {
        let e = self.error("a value");
        match self.expr(0)? {
            Expr::Value(v) => Ok(v),
            _ => Err(e),
        }
    }

    fn policy(&mut self) -> Result<Policy, SqlError> {
        let name = self.name()?;
        self.need("on")?;
        let table = self.table()?;
        let mut action = Action::All;
        if self.word("for") {
            let mut actions = Action::ALL.iter().copied();
            action = actions
                .find(|a| self.is(a.name()))
                .ok_or(self.error("all, select, insert, update or delete"))?;
            self.skip();
        }
        self.need("using")?;
        let using = self.parens(Self::row_expr)?;
        // Nobody should take it for more than it is (D-79).
        let enforced = if self.word("advisory") {
            Enforced::Advisory
        } else if self.word("delegated") {
            Enforced::Delegated
        } else {
            return Err(self.error("advisory or delegated"));
        };
        Ok(Policy {
            name,
            table,
            action,
            using,
            enforced,
        })
    }

    fn schema(&mut self) -> Result<Schema, SqlError> {
        let table = self.table()?;
        let mut s = Schema {
            table,
            columns: Vec::new(),
            key: Vec::new(),
            checks: Vec::new(),
            sealed: Vec::new(),
            subject: None,
            subject_kind: None,
            retention: None,
            time: None,
            unique: Vec::new(),
            references: Vec::new(),
        };
        self.parens(|p| p.list(|p| p.part(&mut s)))?;
        if s.key.is_empty() {
            return Err(self.error("a primary key"));
        }
        for c in &mut s.columns {
            c.nullable &= !s.key.contains(&c.name);
        }
        loop {
            if self.word("time") {
                self.need("series")?;
                if s.time.is_some() {
                    return Err(self.error("one time series"));
                }
                let column = self.parens(Self::name)?;
                self.need("every")?;
                let every = self.value()?;
                let keep = if self.word("keep") {
                    Some(self.value()?)
                } else {
                    None
                };
                s.time = Some(TimeSeries {
                    column,
                    every,
                    keep,
                });
                continue;
            }
            if self.word("noncritical") {
                self.need("retention")?;
                let e = self.error("a number of days");
                let days = u32::try_from(self.count()?).ok().filter(|n| *n > 0);
                s.retention = Some(days.ok_or(e)?);
                if !self.word("day") {
                    self.need("days")?;
                }
                continue;
            }
            if !self.word("sealed") {
                break;
            }
            self.need("by")?;
            if self.word("subject") {
                if s.subject.is_some() {
                    return Err(self.error("one subject"));
                }
                s.subject = Some(self.parens(Self::name)?);
                if self.word("as") {
                    s.subject_kind = Some(self.name()?);
                }
            } else if s.sealed.is_empty() {
                s.sealed = self.names()?;
            } else {
                return Err(self.error("one list of columns"));
            }
        }
        Ok(s)
    }

    /// `SEAL table BY [SUBJECT] (columns)`, after `SEAL` (D-81).
    fn seal(&mut self) -> Result<Statement, SqlError> {
        let table = self.table()?;
        self.need("by")?;
        let subject = self.word("subject");
        self.expect("(")?;
        let names = if self.symbol(")") {
            Vec::new()
        } else {
            let names = self.list(Self::name)?;
            self.expect(")")?;
            names
        };
        if !subject {
            return Ok(Statement::Seal(table, Seal::By(names)));
        }
        let mut names = names.into_iter();
        let column = names.next();
        if names.next().is_some() {
            return Err(self.error("one column"));
        }
        let kind = match column {
            Some(_) if self.word("as") => Some(self.name()?),
            _ => None,
        };
        Ok(Statement::Seal(
            table,
            Seal::Subject(column.map(|c| (c, kind))),
        ))
    }

    /// A column or a constraint.
    fn part(&mut self, s: &mut Schema) -> Result<(), SqlError> {
        // Constraints' names are not kept.
        if self.word("constraint") {
            self.name()?;
        }
        if self.word("check") {
            s.checks.push(self.parens(Self::row_expr)?);
            return Ok(());
        }
        if self.word("primary") {
            self.need("key")?;
            let key = self.names()?;
            return self.key(s, key);
        }
        if self.word("unique") {
            s.unique.push(self.names()?);
            return Ok(());
        }
        if self.word("foreign") {
            self.need("key")?;
            let columns = self.names()?;
            self.need("references")?;
            let r = self.reference(columns)?;
            s.references.push(r);
            return Ok(());
        }
        let name = self.name()?;
        let ty = self.ty()?;
        let mut nullable = true;
        let mut default = None;
        loop {
            if self.word("constraint") {
                self.name()?;
            } else if self.word("not") {
                self.need("null")?;
                nullable = false;
            } else if self.word("null") {
            } else if self.word("default") {
                if default.is_some() {
                    return Err(self.error("one default"));
                }
                default = Some(self.expr(5)?);
            } else if self.word("primary") {
                self.need("key")?;
                self.key(s, vec![name.clone()])?;
            } else if self.word("unique") {
                s.unique.push(vec![name.clone()]);
            } else if self.word("references") {
                let r = self.reference(vec![name.clone()])?;
                s.references.push(r);
            } else if self.word("check") {
                s.checks.push(self.parens(Self::row_expr)?);
            } else {
                break;
            }
        }
        s.columns.push(Column {
            name,
            ty,
            nullable,
            default,
        });
        Ok(())
    }

    /// What follows `REFERENCES`.
    fn reference(&mut self, columns: Vec<String>) -> Result<Reference, SqlError> {
        let table = self.table()?;
        let to = if matches!(self.peek(), Token::Symbol("(")) {
            self.names()?
        } else {
            Vec::new()
        };
        let mut r = Reference {
            columns,
            table,
            to,
            on_delete: RefAction::NoAction,
            on_update: RefAction::NoAction,
        };
        while self.is("on")
            && matches!(self.ahead(1), Token::Word(w) if w == "delete" || w == "update")
        {
            self.skip();
            let delete = self.word("delete");
            if !delete {
                self.need("update")?;
            }
            let action = if self.word("cascade") {
                RefAction::Cascade
            } else if self.word("set") {
                self.need("null")?;
                RefAction::SetNull
            } else if self.word("restrict") {
                RefAction::NoAction
            } else {
                self.need("no")?;
                self.need("action")?;
                RefAction::NoAction
            };
            if delete {
                r.on_delete = action;
            } else {
                r.on_update = action;
            }
        }
        Ok(r)
    }

    /// A number in parentheses, within limits.
    fn size(&mut self, range: core::ops::RangeInclusive<u32>) -> Result<u32, SqlError> {
        let e = self.error("a size");
        let n = u32::try_from(self.count()?)
            .ok()
            .filter(|n| range.contains(n));
        n.ok_or(e)
    }

    /// `(n)` for text, or `default` without it.
    fn length(&mut self, default: Option<u32>) -> Result<Option<u32>, SqlError> {
        if self.symbol("(") {
            let n = self.size(1..=10_485_760)?;
            self.expect(")")?;
            Ok(Some(n))
        } else {
            Ok(default)
        }
    }

    /// A type: the scalar ones, then `[]` or `ARRAY` for arrays of them.
    fn ty(&mut self) -> Result<Type, SqlError> {
        let e = self.error("a type");
        let Token::Word(w) = self.peek().clone() else {
            return Err(e);
        };
        self.skip();
        let mut t = match w.as_str() {
            "bool" | "boolean" => Type::Bool,
            "smallint" | "int2" => Type::SmallInt,
            "int" | "integer" | "bigint" | "int4" | "int8" => Type::Int,
            "decimal" | "numeric" => {
                if self.symbol("(") {
                    let p = self.size(1..=u32::from(value::PRECISION))?;
                    let s = if self.symbol(",") {
                        self.size(0..=p)?
                    } else {
                        0
                    };
                    self.expect(")")?;
                    let small = |n: u32| u8::try_from(n).map_err(|_| e);
                    Type::Decimal(Some((small(p)?, small(s)?)))
                } else {
                    Type::Decimal(None)
                }
            }
            "real" | "float4" | "float8" => Type::Float,
            "float" => {
                if self.symbol("(") {
                    self.size(1..=53)?;
                    self.expect(")")?;
                }
                Type::Float
            }
            "double" => {
                self.need("precision")?;
                Type::Float
            }
            "text" => Type::Text,
            "varchar" => self.length(None)?.map_or(Type::Text, Type::Varchar),
            "character" if self.word("varying") => {
                self.length(None)?.map_or(Type::Text, Type::Varchar)
            }
            "char" | "character" => Type::Char(self.length(Some(1))?.unwrap_or(1)),
            "bytes" | "bytea" | "blob" => Type::Bytes,
            "uuid" => Type::Uuid,
            "date" => Type::Date,
            "time" => {
                if self.word("without") {
                    self.need("time")?;
                    self.need("zone")?;
                }
                Type::Time
            }
            "timestamp" => {
                if self.word("with") {
                    self.need("time")?;
                    self.need("zone")?;
                    Type::TimestampTz
                } else {
                    if self.word("without") {
                        self.need("time")?;
                        self.need("zone")?;
                    }
                    Type::Timestamp
                }
            }
            "timestamptz" => Type::TimestampTz,
            "interval" => Type::Interval,
            "json" | "jsonb" => Type::Json,
            "vector" => {
                if self.symbol("(") {
                    let max = u32::try_from(kontor_ir::value::MAX_DIMS).unwrap_or(u32::MAX);
                    let n = self.size(1..=max)?;
                    self.expect(")")?;
                    Type::Vector(Some(n))
                } else {
                    Type::Vector(None)
                }
            }
            _ => return Err(e),
        };
        if self.symbol("[") {
            self.expect("]")?;
            t = Type::Array(Box::new(t));
        } else if self.word("array") {
            t = Type::Array(Box::new(t));
        }
        if self.is("array") || matches!(self.peek(), Token::Symbol("[")) {
            return Err(self.error("arrays of one dimension"));
        }
        Ok(t)
    }

    fn key(&self, s: &mut Schema, key: Vec<String>) -> Result<(), SqlError> {
        if !s.key.is_empty() {
            return Err(self.error("one primary key"));
        }
        s.key = key;
        Ok(())
    }

    /// An expression for one row, without aggregates.
    fn row_expr(&mut self) -> Result<Expr, SqlError> {
        let outer = mem::replace(&mut self.folding, false);
        let e = self.plain_expr();
        self.folding = outer;
        e
    }

    /// An expression without window functions.
    fn plain_expr(&mut self) -> Result<Expr, SqlError> {
        let outer = mem::replace(&mut self.windowing, false);
        let e = self.expr(0);
        self.windowing = outer;
        e
    }

    fn query(&mut self) -> Result<Query, SqlError> {
        let outer = mem::take(&mut self.folds);
        let windows = mem::take(&mut self.windows);
        let gapfill = self.gapfill.take();
        let folding = mem::replace(&mut self.folding, true);
        let windowing = mem::replace(&mut self.windowing, true);
        let q = self.deeper(Self::ordered);
        self.folds = outer;
        self.windows = windows;
        self.gapfill = gapfill;
        self.folding = folding;
        self.windowing = windowing;
        q
    }

    fn ordered(&mut self) -> Result<Query, SqlError> {
        if !self.word("with") {
            return self.set_query();
        }
        let recursive = self.word("recursive");
        let outer = self.ctes.len();
        loop {
            let name = self.name()?;
            let columns = if matches!(self.peek(), Token::Symbol("(")) {
                self.names()?
            } else {
                Vec::new()
            };
            self.need("as")?;
            if recursive {
                self.ctes.push((name.clone(), Cte::Working));
            }
            let at = self.error("a recursive query of the form base UNION [ALL] step");
            let body = self.parens(Self::query);
            if recursive {
                self.ctes.pop();
            }
            let cte = cte(&name, columns, body?).ok_or(at)?;
            self.ctes.push((name, cte));
            if !self.symbol(",") {
                break;
            }
        }
        let q = self.set_query();
        self.ctes.truncate(outer);
        q
    }

    /// Selects joined by `UNION`, `INTERSECT` and `EXCEPT`, then their order
    /// and limit.
    fn set_query(&mut self) -> Result<Query, SqlError> {
        let mut core = self.core()?;
        let mut steps = None;
        loop {
            let op = if self.word("union") {
                SetOp::Union
            } else if self.word("except") {
                SetOp::Except
            } else if self.word("intersect") {
                SetOp::Intersect
            } else {
                break;
            };
            let all = self.all();
            let mut s = match steps.take() {
                Some(s) => s,
                None => self.finish(&mut core, Vec::new())?,
            };
            let mut other = self.core()?;
            let mut other = self.finish(&mut other, Vec::new())?;
            // INTERSECT binds more tightly.
            while op != SetOp::Intersect && self.word("intersect") {
                let all = self.all();
                let mut next = self.core()?;
                let next = self.finish(&mut next, Vec::new())?;
                other.push(Step::Intersect(Box::new(Query(next)), all));
            }
            let other = Box::new(Query(other));
            match op {
                SetOp::Union => {
                    s.push(Step::Union(other));
                    if !all {
                        s.push(Step::Distinct);
                    }
                }
                SetOp::Intersect => s.push(Step::Intersect(other, all)),
                SetOp::Except => s.push(Step::Except(other, all)),
            }
            steps = Some(s);
        }
        let mut order = Vec::new();
        if self.word("order") {
            self.need("by")?;
            order = self.list(Self::order_item)?;
        }
        // The order can name results, by their place too.
        // With DISTINCT too: it keeps the first of equal rows, so their order.
        let direct = steps.is_none() && !core.done;
        for o in &mut order {
            let e = &mut o.by;
            let Some(items) = &core.items else {
                if matches!(e, Expr::Value(_)) {
                    return Err(self.error("a column's name"));
                }
                continue;
            };
            let item = match e {
                Expr::Value(Value::Int(n)) => {
                    let n = usize::try_from(*n).ok().and_then(|n| n.checked_sub(1));
                    Some(n.and_then(|n| items.get(n)).ok_or(self.error("a column"))?)
                }
                Expr::Column(c) if items.iter().any(|(name, _)| name == c) => {
                    items.iter().find(|(name, _)| name == c)
                }
                _ => items.iter().find(|(_, of)| of == e),
            };
            if let Some((name, of)) = item {
                *e = if direct {
                    of.clone()
                } else {
                    Expr::Column(name.clone())
                };
            }
        }
        let grouped = !self.folds.is_empty() || !core.keys.is_empty() || core.having.is_some();
        let star = !core.done && core.items.is_none();
        let mut steps = match steps {
            None if direct => self.finish(&mut core, mem::take(&mut order))?,
            None => self.finish(&mut core, Vec::new())?,
            Some(s) => s,
        };
        if grouped && star {
            return Err(self.error("columns instead of *"));
        }
        if !self.folds.is_empty() || !self.windows.is_empty() {
            return Err(self.error("no aggregates or window functions in this order"));
        }
        if !order.is_empty() {
            steps.push(Step::Sort(order));
        }
        let (limit, skip) = self.limit()?;
        if limit.is_some() || skip > 0 {
            steps.push(Step::Limit(limit, skip));
        }
        Ok(Query(steps))
    }

    /// `expression [ASC | DESC] [NULLS {FIRST | LAST}]`.
    fn order_item(&mut self) -> Result<Order, SqlError> {
        let by = self.expr(0)?;
        let descending = self.word("desc");
        if !descending {
            self.word("asc");
        }
        let mut nulls_first = !descending;
        if self.word("nulls") {
            nulls_first = if self.word("first") {
                true
            } else {
                self.need("last")?;
                false
            };
        }
        Ok(Order {
            by,
            descending,
            nulls_first,
        })
    }

    /// `ALL`, or `DISTINCT` or nothing.
    fn all(&mut self) -> bool {
        let all = self.word("all");
        if !all {
            self.word("distinct");
        }
        all
    }

    /// `LIMIT n | ALL`, `OFFSET n [ROWS]` and `FETCH {FIRST | NEXT} [n] {ROW |
    /// ROWS} ONLY`, in any order.
    fn limit(&mut self) -> Result<(Option<u64>, u64), SqlError> {
        let (mut limit, mut skip, mut seen) = (None, 0, [false; 2]);
        loop {
            if !seen[0] && self.word("limit") {
                seen[0] = true;
                if !self.word("all") {
                    limit = Some(self.count()?);
                }
            } else if !seen[0] && self.word("fetch") {
                seen[0] = true;
                if !self.word("first") {
                    self.need("next")?;
                }
                limit = Some(if matches!(self.peek(), Token::Int(_)) {
                    self.count()?
                } else {
                    1
                });
                if !self.word("rows") {
                    self.need("row")?;
                }
                self.need("only")?;
            } else if !seen[1] && self.word("offset") {
                seen[1] = true;
                skip = self.count()?;
                if !self.word("rows") {
                    self.word("row");
                }
            } else {
                return Ok((limit, skip));
            }
        }
    }

    fn count(&mut self) -> Result<u64, SqlError> {
        match *self.peek() {
            Token::Int(n) if i64::try_from(n).is_ok() => {
                self.skip();
                Ok(n)
            }
            _ => Err(self.error("a number")),
        }
    }

    fn core(&mut self) -> Result<Core, SqlError> {
        let mut core = Core {
            steps: Vec::new(),
            items: None,
            distinct: false,
            keys: Vec::new(),
            having: None,
            done: true,
        };
        if self.symbol("(") {
            core.steps = self.query()?.0;
            self.expect(")")?;
            return Ok(core);
        }
        if self.word("values") {
            let rows = self.list(|p| p.parens(|p| p.list(Self::row_expr)))?;
            let width = rows.first().map_or(0, Vec::len);
            if rows.iter().any(|r| r.len() != width) {
                return Err(self.error("rows of one length"));
            }
            let names = (1..=width).map(|i| format!("column{i}")).collect();
            core.steps.push(Step::Values(names, rows));
            return Ok(core);
        }
        self.need("select")?;
        core.done = false;
        core.distinct = self.word("distinct");
        if !core.distinct {
            self.word("all");
        }
        if !self.symbol("*") {
            let mut n = 0u32;
            core.items = Some(self.list(|p| {
                n = n.saturating_add(1);
                let e = p.expr(0)?;
                let name = if p.word("as") {
                    Some(p.name()?)
                } else {
                    p.maybe_name()
                };
                let name = name.unwrap_or_else(|| match &e {
                    Expr::Column(c) if !c.starts_with('$') => last(c).to_owned(),
                    _ => format!("column{n}"),
                });
                Ok((name, e))
            })?);
        }
        if self.word("from") {
            core.steps = self.from()?;
        } else {
            core.steps.push(Step::Values(Vec::new(), vec![Vec::new()]));
        }
        if self.word("where") {
            core.steps.push(Step::Filter(self.row_expr()?));
        }
        if self.word("group") {
            self.need("by")?;
            core.keys = self.list(Self::row_expr)?;
        }
        if self.word("having") {
            core.having = Some(self.plain_expr()?);
        }
        Ok(core)
    }

    fn from(&mut self) -> Result<Vec<Step>, SqlError> {
        let mut steps = vec![self.source()?];
        loop {
            let cross = self.word("cross");
            if cross {
                self.need("join")?;
            }
            if cross || self.symbol(",") {
                // `JSON_TABLE` sees the rows before it.
                steps.push(match self.source()? {
                    s @ Step::JsonTable(..) => s,
                    s => Step::Join(
                        Join::Inner,
                        Box::new(Query(vec![s])),
                        Expr::Value(Value::Bool(true)),
                    ),
                });
                continue;
            }
            let natural = self.word("natural");
            let kind = if self.word("left") {
                Join::Left
            } else if self.word("right") {
                Join::Right
            } else if self.word("full") {
                Join::Full
            } else {
                self.word("inner");
                Join::Inner
            };
            if kind != Join::Inner {
                self.word("outer");
            }
            if !self.word("join") {
                if natural || kind != Join::Inner {
                    return Err(self.error("join"));
                }
                return Ok(steps);
            }
            let at = self.error("a table, or JSON_TABLE in an inner or left join");
            let source = self.source()?;
            if let Step::JsonTable(t, name, _) = source {
                if natural || matches!(kind, Join::Right | Join::Full) {
                    return Err(at);
                }
                self.need("on")?;
                let at = self.error("ON TRUE");
                let on = self.row_expr()?;
                let left = kind == Join::Left;
                if left && on != Expr::Value(Value::Bool(true)) {
                    return Err(at);
                }
                steps.push(Step::JsonTable(t, name, left));
                if !left {
                    steps.push(Step::Filter(on));
                }
                continue;
            }
            let other = Box::new(Query(vec![source]));
            steps.push(if natural {
                Step::JoinNatural(kind, other)
            } else if self.word("using") {
                Step::JoinUsing(kind, other, self.names()?)
            } else {
                self.need("on")?;
                Step::Join(kind, other, self.row_expr()?)
            });
        }
    }

    /// What follows `CREATE PROPERTY GRAPH [IF NOT EXISTS]`.
    fn graph(&mut self) -> Result<Graph, SqlError> {
        let name = self.table()?;
        if !(self.word("vertex") || self.word("node")) {
            return Err(self.error("vertex tables"));
        }
        self.need("tables")?;
        let vertices = self.parens(|p| p.list(|p| p.element_table(false)))?;
        let edges = if self.word("edge") || self.word("relationship") {
            self.need("tables")?;
            self.parens(|p| p.list(|p| p.element_table(true)))?
        } else {
            Vec::new()
        };
        Ok(Graph {
            name,
            vertices,
            edges,
        })
    }

    /// A vertex or edge table of `CREATE PROPERTY GRAPH`.
    fn element_table(&mut self, edge: bool) -> Result<ElementTable, SqlError> {
        let table = self.table()?;
        let clause = |p: &Self| {
            ["key", "source", "label", "properties", "no"]
                .iter()
                .any(|w| p.is(w))
                || p.is("default")
        };
        let alias = if self.word("as") {
            self.name()?
        } else if clause(self) {
            table.name.clone()
        } else {
            self.maybe_name().unwrap_or_else(|| table.name.clone())
        };
        let key = if self.word("key") {
            self.names()?
        } else {
            Vec::new()
        };
        let ends = if edge {
            self.need("source")?;
            let from = self.edge_end()?;
            self.need("destination")?;
            Some((from, self.edge_end()?))
        } else {
            None
        };
        let mut labels = Vec::new();
        loop {
            let name = if self.word("label") {
                self.name()?
            } else if self.word("default") {
                self.need("label")?;
                alias.clone()
            } else if labels.is_empty() && (self.is("properties") || self.is("no")) {
                alias.clone()
            } else {
                break;
            };
            labels.push(Label {
                name,
                properties: self.properties()?,
            });
        }
        if labels.is_empty() {
            labels.push(Label {
                name: alias.clone(),
                properties: None,
            });
        }
        Ok(ElementTable {
            table,
            alias,
            key,
            labels,
            ends,
        })
    }

    /// `[KEY (columns) REFERENCES] vertex [(columns)]`: with no columns, the
    /// foreign key to the vertex table or its key says them.
    fn edge_end(&mut self) -> Result<End, SqlError> {
        let columns = if self.word("key") {
            let c = self.names()?;
            self.need("references")?;
            c
        } else {
            Vec::new()
        };
        let vertex = self.name()?;
        let references = if matches!(self.peek(), Token::Symbol("(")) {
            self.names()?
        } else {
            Vec::new()
        };
        Ok(End {
            columns,
            vertex,
            references,
        })
    }

    /// A label's properties: `None` for all of the table's columns.
    fn properties(&mut self) -> Result<Option<Vec<Named>>, SqlError> {
        if self.word("no") {
            self.need("properties")?;
            return Ok(Some(Vec::new()));
        }
        if !self.word("properties") {
            return Ok(None);
        }
        self.word("are");
        if self.word("all") {
            self.need("columns")?;
            return Ok(None);
        }
        self.parens(|p| {
            p.list(|p| {
                let at = p.error("AS and a name");
                let e = p.plain_expr()?;
                match (p.alias()?, &e) {
                    (Some(name), _) => Ok((name, e)),
                    (None, Expr::Column(c)) => Ok((last(c).to_owned(), e)),
                    (None, _) => Err(at),
                }
            })
        })
        .map(Some)
    }

    /// `GRAPH_TABLE (graph MATCH ... [WHERE ...] COLUMNS (...))`, after
    /// `GRAPH_TABLE`.
    fn graph_table(&mut self) -> Result<GraphTable, SqlError> {
        self.parens(|p| {
            let graph = p.table()?;
            p.need("match")?;
            let mut names = Vec::new();
            let paths = p.list(|p| p.path_pattern(&mut names))?;
            let filter = p.filter()?;
            p.need("columns")?;
            let mut n = 0u32;
            let columns = p.parens(|p| {
                p.list(|p| {
                    n = n.saturating_add(1);
                    let e = p.plain_expr()?;
                    let name = p.alias()?.unwrap_or_else(|| match &e {
                        Expr::Column(c) => last(c).to_owned(),
                        _ => format!("column{n}"),
                    });
                    Ok((name, e))
                })
            })?;
            Ok(GraphTable {
                graph,
                paths,
                filter,
                columns,
            })
        })
    }

    /// A path pattern of `MATCH`. `names` has the names of the quantified
    /// edges, which name each edge they match, and so cannot be used again.
    fn path_pattern(&mut self, names: &mut Vec<String>) -> Result<PathPattern, SqlError> {
        let mode = [
            ("walk", PathMode::Walk),
            ("trail", PathMode::Trail),
            ("acyclic", PathMode::Acyclic),
            ("simple", PathMode::Simple),
        ]
        .into_iter()
        .find(|(w, _)| self.word(w));
        if mode.is_some() && !self.word("path") {
            self.word("paths");
        }
        let mode = mode.map_or(PathMode::Walk, |(_, m)| m);
        let mut elements = vec![self.element(None, names)?];
        loop {
            let direction = if self.symbol("->") {
                Some((Direction::Right, false))
            } else if self.symbol("<") {
                if self.symbol("->") {
                    Some((Direction::Any, false))
                } else {
                    self.expect("-")?;
                    Some((Direction::Left, true))
                }
            } else if self.symbol("-") {
                Some((Direction::Any, true))
            } else {
                None
            };
            let Some((d, open)) = direction else { break };
            let mut edge = if open && matches!(self.peek(), Token::Symbol("[")) {
                let left = d == Direction::Left;
                self.skip();
                let e = self.element(Some(d), names)?;
                self.expect("]")?;
                let d = if self.symbol("->") {
                    if left {
                        Direction::Any
                    } else {
                        Direction::Right
                    }
                } else {
                    self.expect("-")?;
                    d
                };
                ElementPattern {
                    edge: Some((d, 1, 1)),
                    ..e
                }
            } else {
                ElementPattern {
                    name: None,
                    label: LabelExpr::Any,
                    filter: Expr::Value(Value::Bool(true)),
                    edge: Some((d, 1, 1)),
                }
            };
            if let Some((lo, hi)) = self.quantifier()? {
                if let Some(name) = &edge.name {
                    if names.contains(name) {
                        return Err(self.error("a name used only once"));
                    }
                    names.push(name.clone());
                }
                edge.edge = edge.edge.map(|(d, _, _)| (d, lo, hi));
            }
            elements.push(edge);
            elements.push(self.element(None, names)?);
        }
        Ok(PathPattern { mode, elements })
    }

    /// `{m,n}`, `{n}`, `{,n}` or `?`: at least and at most how many times.
    fn quantifier(&mut self) -> Result<Option<(u32, u32)>, SqlError> {
        if self.symbol("?") {
            return Ok(Some((0, 1)));
        }
        if !self.symbol("{") {
            return Ok(None);
        }
        let at = self.error("a bound, at most 16");
        let small = |p: &mut Self| -> Result<u32, SqlError> {
            u32::try_from(p.count()?)
                .ok()
                .filter(|n| *n <= MAX_REPEAT)
                .ok_or(at)
        };
        let lo = if matches!(self.peek(), Token::Symbol(",")) {
            0
        } else {
            small(self)?
        };
        let hi = if self.symbol(",") { small(self)? } else { lo };
        self.expect("}")?;
        if lo > hi || hi == 0 {
            return Err(at);
        }
        Ok(Some((lo, hi)))
    }

    /// A vertex pattern in parentheses, or what is in the brackets of an
    /// edge pattern.
    fn element(
        &mut self,
        edge: Option<Direction>,
        names: &[String],
    ) -> Result<ElementPattern, SqlError> {
        if edge.is_none() {
            self.expect("(")?;
        }
        let at = self.error("a name not used for a quantified edge");
        let name = self.maybe_name();
        if name.as_ref().is_some_and(|n| names.contains(n)) {
            return Err(at);
        }
        let label = if self.word("is") || self.symbol(":") {
            self.label_or()?
        } else {
            LabelExpr::Any
        };
        let filter = self.filter()?;
        if edge.is_none() {
            self.expect(")")?;
        }
        Ok(ElementPattern {
            name,
            label,
            filter,
            edge: edge.map(|d| (d, 1, 1)),
        })
    }

    fn label_or(&mut self) -> Result<LabelExpr, SqlError> {
        let mut e = self.label_and()?;
        while self.symbol("|") {
            e = LabelExpr::Or(Box::new(e), Box::new(self.label_and()?));
        }
        Ok(e)
    }

    fn label_and(&mut self) -> Result<LabelExpr, SqlError> {
        let mut e = self.label_not()?;
        while self.symbol("&") {
            e = LabelExpr::And(Box::new(e), Box::new(self.label_not()?));
        }
        Ok(e)
    }

    fn label_not(&mut self) -> Result<LabelExpr, SqlError> {
        self.deeper(|p| {
            if p.symbol("!") {
                return Ok(LabelExpr::Not(Box::new(p.label_not()?)));
            }
            if p.symbol("%") {
                return Ok(LabelExpr::Any);
            }
            if matches!(p.peek(), Token::Symbol("(")) {
                return p.parens(Self::label_or);
            }
            p.name().map(LabelExpr::Label)
        })
    }

    fn source(&mut self) -> Result<Step, SqlError> {
        if self.is("graph_table") && matches!(self.ahead(1), Token::Symbol("(")) {
            self.skip();
            let t = self.graph_table()?;
            let name = self.alias()?.unwrap_or_else(|| "graph_table".to_owned());
            return Ok(Step::Graph(Box::new(t), name));
        }
        if self.is("json_table") && matches!(self.ahead(1), Token::Symbol("(")) {
            self.skip();
            let mut t = self.json_table()?;
            let name = self.alias()?.unwrap_or_else(|| "json_table".to_owned());
            if matches!(self.peek(), Token::Symbol("(")) {
                let at = self.error("at most as many names as columns");
                let mut names = self.names()?.into_iter();
                rename(&mut t.columns, &mut names);
                if names.next().is_some() {
                    return Err(at);
                }
            }
            return Ok(Step::JsonTable(Box::new(t), name, false));
        }
        let (step, name) = if self.symbol("(") {
            let q = self.query()?;
            self.expect(")")?;
            self.word("as");
            let name = self.name()?;
            (Step::From(Box::new(q), name.clone()), name)
        } else if let Some(cte) = self.cte() {
            let (of, cte) = cte;
            let name = self.alias()?.unwrap_or_else(|| of.clone());
            let step = match cte {
                Cte::Plain(q) => Step::From(Box::new(q), name.clone()),
                Cte::Recursive(r) => Step::Recursive(r, name.clone()),
                Cte::Working => Step::Work(of, name.clone()),
            };
            (step, name)
        } else {
            let table = self.table()?;
            let name = self.alias()?.unwrap_or_else(|| table.name.clone());
            (Step::Scan(table, name.clone()), name)
        };
        // Names for its columns.
        if matches!(self.peek(), Token::Symbol("(")) {
            let columns = self.names()?;
            let q = Query(vec![step, Step::Rename(columns)]);
            return Ok(Step::From(Box::new(q), name));
        }
        Ok(step)
    }

    fn alias(&mut self) -> Result<Option<String>, SqlError> {
        if self.word("as") {
            return self.name().map(Some);
        }
        Ok(self.maybe_name())
    }

    /// A name from `WITH`, if the next word is one and not a keyspace.
    fn cte(&mut self) -> Option<(String, Cte)> {
        if matches!(self.ahead(1), Token::Symbol(".")) {
            return None;
        }
        let name = match self.peek() {
            Token::Word(w) | Token::Quoted(w) => w.clone(),
            _ => return None,
        };
        let found = self.ctes.iter().rev().find(|(n, _)| *n == name)?.clone();
        self.skip();
        Some(found)
    }

    /// The steps of one `SELECT`, now that all its aggregates are known.
    fn finish(&mut self, core: &mut Core, mut order: Vec<Order>) -> Result<Vec<Step>, SqlError> {
        let mut steps = mem::take(&mut core.steps);
        if core.done {
            return Ok(steps);
        }
        let folds = mem::take(&mut self.folds);
        let filling = self.gapfill.is_some();
        let mut fill = None;
        if let Some([bucket, width, start, finish]) = self.gapfill.take() {
            // GROUP BY can name the bucket by its result's name.
            let named = core.items.iter().flatten().find(|(_, e)| *e == bucket);
            if let Some((name, _)) = named {
                for k in &mut core.keys {
                    if matches!(k, Expr::Column(c) if c == name) {
                        *k = bucket.clone();
                    }
                }
            }
            // The partitions are the other keys, in which the rows are in
            // order of their buckets.
            let partition: Vec<Expr> = core
                .keys
                .iter()
                .filter(|k| **k != bucket)
                .cloned()
                .collect();
            for (_, w) in &mut self.windows {
                if matches!(w.call.fold, Fold::Locf | Fold::Interpolate) {
                    w.partition.clone_from(&partition);
                    w.order = vec![Order {
                        by: bucket.clone(),
                        descending: false,
                        nulls_first: true,
                    }];
                    if let Some(at) = w.call.args.get_mut(2) {
                        *at = bucket.clone();
                    }
                }
            }
            fill = Some((bucket, width, start, finish));
        }
        if !folds.is_empty() || !core.keys.is_empty() || core.having.is_some() {
            let named = |(i, e): (usize, &Expr)| match e {
                Expr::Column(c) => (c.clone(), e.clone()),
                _ => (format!("$key{i}"), e.clone()),
            };
            let keys: Vec<Named> = core.keys.iter().enumerate().map(named).collect();
            let items = core.items.iter_mut().flatten().map(|(_, e)| e);
            let order = order.iter_mut().map(|o| &mut o.by);
            let windows = self.windows.iter_mut().flat_map(|(_, w)| {
                let call = w.call.args.iter_mut().chain(&mut w.call.filter);
                let order = w.order.iter_mut().map(|o| &mut o.by);
                call.chain(&mut w.partition).chain(order)
            });
            for e in items.chain(order).chain(&mut core.having).chain(windows) {
                replace(e, &keys);
            }
            match fill.take() {
                Some((bucket, width, start, finish)) => {
                    let at = self.error("time_bucket_gapfill among the GROUP BY keys");
                    let bucket = keys
                        .iter()
                        .find(|(_, k)| *k == bucket)
                        .map(|(n, _)| n.clone());
                    let bucket = bucket.ok_or(at)?;
                    let partition = keys
                        .iter()
                        .filter(|(n, _)| *n != bucket)
                        .map(|(n, _)| n.clone())
                        .collect();
                    steps.push(Step::Group(keys, folds));
                    steps.extend(core.having.take().map(Step::Filter));
                    steps.push(Step::GapFill(Box::new(GapFill {
                        bucket,
                        partition,
                        width,
                        start,
                        finish,
                    })));
                }
                None => steps.push(Step::Group(keys, folds)),
            }
        }
        if fill.is_some() {
            return Err(self.error("time_bucket_gapfill among the GROUP BY keys"));
        }
        steps.extend(core.having.take().map(Step::Filter));
        let windows = mem::take(&mut self.windows);
        let gaps =
            |(_, w): &(String, Window)| matches!(w.call.fold, Fold::Locf | Fold::Interpolate);
        if !filling && windows.iter().any(gaps) {
            return Err(self.error("locf and interpolate with time_bucket_gapfill"));
        }
        if !windows.is_empty() {
            steps.push(Step::Window(windows));
        }
        if !order.is_empty() {
            steps.push(Step::Sort(order));
        }
        steps.extend(core.items.clone().map(Step::Project));
        if core.distinct {
            steps.push(Step::Distinct);
        }
        Ok(steps)
    }

    /// An expression of operators that bind at least this tightly.
    fn expr(&mut self, min: u8) -> Result<Expr, SqlError> {
        self.deeper(|p| {
            let mut left = p.prefix()?;
            while let Some(next) = p.infix(&mut left, min)? {
                left = next;
            }
            Ok(left)
        })
    }

    fn prefix(&mut self) -> Result<Expr, SqlError> {
        if self.word("not") {
            return Ok(Expr::Call(Op::Not, vec![self.expr(3)?]));
        }
        if self.symbol("-") {
            // The least number has no positive counterpart.
            if let Token::Int(n) = *self.peek()
                && let Ok(n) = i64::try_from(i128::from(n).saturating_neg())
            {
                self.skip();
                return self.postfix(Expr::Value(Value::Int(n)));
            }
            if let Token::Number(n) = self.peek().clone() {
                let v = self.number(&format!("-{n}"))?;
                self.skip();
                return self.postfix(Expr::Value(v));
            }
            return Ok(Expr::Call(Op::Sub, vec![self.expr(8)?]));
        }
        if self.symbol("+") {
            return Ok(Expr::Call(Op::Plus, vec![self.expr(8)?]));
        }
        let e = self.primary()?;
        self.postfix(e)
    }

    /// `::type` and `[index]` after an expression.
    fn postfix(&mut self, mut e: Expr) -> Result<Expr, SqlError> {
        loop {
            if self.symbol("::") {
                e = Expr::Cast(Box::new(e), self.ty()?);
            } else if self.symbol("[") {
                let i = self.expr(0)?;
                self.expect("]")?;
                e = Expr::Call(Op::Element, vec![e, i]);
            } else {
                return Ok(e);
            }
        }
    }

    /// A number with a point is a decimal; one with an exponent is a float.
    fn number(&self, n: &str) -> Result<Value, SqlError> {
        if n.contains(['e', 'E']) {
            Float::parse(n)
                .filter(|x| x.get().is_finite())
                .map(Value::Float)
        } else {
            Decimal::parse(n).map(Value::Decimal)
        }
        .ok_or(self.error("a number that fits"))
    }

    /// `DATE '2024-01-02'` and the like.
    fn typed(&mut self) -> Result<Expr, SqlError> {
        let ty = self.ty()?;
        let e = self.error("a value of that type");
        let Token::Text(s) = self.peek().clone() else {
            return Err(e);
        };
        self.skip();
        let mut s = s;
        if ty == Type::Interval {
            const UNITS: &[&str] = &["year", "month", "day", "hour", "minute", "second"];
            if let Token::Word(u) = self.peek()
                && UNITS.contains(&u.as_str())
            {
                s = format!("{s} {u}");
                self.skip();
            }
        }
        value::parse(&s, &ty).map(Expr::Value).map_err(|_| e)
    }

    /// What follows `left`, if it binds tightly enough.
    fn infix(&mut self, left: &mut Expr, min: u8) -> Result<Option<Expr>, SqlError> {
        let take = |e: &mut Expr| mem::replace(e, Expr::Value(Value::Null));
        let binary = match self.peek() {
            Token::Word(w) => match w.as_str() {
                "or" => Some((Op::Or, 1)),
                "and" => Some((Op::And, 2)),
                _ => None,
            },
            Token::Symbol(s) => match *s {
                "=" => Some((Op::Eq, 4)),
                "<>" | "!=" => Some((Op::Ne, 4)),
                "<" => Some((Op::Lt, 4)),
                "<=" => Some((Op::Le, 4)),
                ">" => Some((Op::Gt, 4)),
                ">=" => Some((Op::Ge, 4)),
                "||" => Some((Op::Concat, 5)),
                "<->" => Some((Op::L2Distance, 5)),
                "<=>" => Some((Op::CosineDistance, 5)),
                "<#>" => Some((Op::NegativeInnerProduct, 5)),
                "<+>" => Some((Op::L1Distance, 5)),
                "->" => Some((Op::JsonField, 5)),
                "->>" => Some((Op::JsonFieldText, 5)),
                "+" => Some((Op::Add, 6)),
                "-" => Some((Op::Sub, 6)),
                "*" => Some((Op::Mul, 7)),
                "/" => Some((Op::Div, 7)),
                "%" => Some((Op::Rem, 7)),
                _ => None,
            },
            _ => None,
        };
        if let Some((op, binds)) = binary {
            if binds < min {
                return Ok(None);
            }
            self.skip();
            let right = self.expr(binds.saturating_add(1))?;
            return Ok(Some(match take(left) {
                Expr::Call(o, mut args) if o == op && matches!(op, Op::And | Op::Or) => {
                    args.push(right);
                    Expr::Call(op, args)
                }
                left => Expr::Call(op, vec![left, right]),
            }));
        }
        if min > 4 {
            return Ok(None);
        }
        if self.word("is") {
            let not = self.word("not");
            let differs = |left: Expr, right: Expr| Expr::Call(Op::Distinct, vec![left, right]);
            let e = if self.word("null") || self.word("unknown") {
                negate(not, Expr::Call(Op::IsNull, vec![take(left)]))
            } else if self.word("distinct") {
                self.need("from")?;
                negate(not, differs(take(left), self.expr(5)?))
            } else if self.word("true") {
                negate(!not, differs(take(left), Expr::Value(Value::Bool(true))))
            } else if self.word("false") {
                negate(!not, differs(take(left), Expr::Value(Value::Bool(false))))
            } else if self.word("json") {
                let kind = ["value", "scalar", "array", "object"]
                    .into_iter()
                    .find(|k| self.word(k))
                    .unwrap_or("value");
                let unique = self.unique_keys()?;
                let args = vec![
                    take(left),
                    Expr::Value(Value::Text(kind.into())),
                    Expr::Value(Value::Bool(unique)),
                ];
                negate(not, Expr::Call(Op::IsJson, args))
            } else {
                return Err(self.error("null, true, false, unknown, json or distinct from"));
            };
            return Ok(Some(e));
        }
        let not = self.is("not")
            && matches!(self.ahead(1), Token::Word(w) if ["in", "like", "ilike", "between"].contains(&w.as_str()));
        if not {
            self.skip();
        }
        let e = if self.word("in") {
            self.parens(|p| {
                if p.is("select") || p.is("values") || p.is("with") {
                    let q = Box::new(p.query()?);
                    return Ok(Expr::Within(Box::new(take(left)), q));
                }
                let mut args = vec![take(left)];
                args.extend(p.list(|p| p.expr(0))?);
                Ok(Expr::Call(Op::In, args))
            })?
        } else if self.is("like") || self.is("ilike") {
            let op = if self.word("like") {
                Op::Like
            } else {
                self.skip();
                Op::ILike
            };
            let mut args = vec![take(left), self.expr(5)?];
            if self.word("escape") {
                args.push(self.expr(5)?);
            }
            Expr::Call(op, args)
        } else if self.word("between") {
            let low = self.expr(5)?;
            self.need("and")?;
            let high = self.expr(5)?;
            let low = Expr::Call(Op::Ge, vec![left.clone(), low]);
            let high = Expr::Call(Op::Le, vec![take(left), high]);
            Expr::Call(Op::And, vec![low, high])
        } else {
            return Ok(None);
        };
        Ok(Some(negate(not, e)))
    }

    fn primary(&mut self) -> Result<Expr, SqlError> {
        let unexpected = self.error("an expression");
        let value = match self.peek() {
            Token::Int(n) => Value::Int(i64::try_from(*n).map_err(|_| unexpected)?),
            Token::Number(n) => self.number(n)?,
            Token::Text(s) => Value::Text(s.clone()),
            Token::Bytes(b) => Value::Bytes(b.clone()),
            Token::Param(n) => {
                let n = *n;
                self.skip();
                return Ok(Expr::Param(n));
            }
            Token::Word(w) => match (w.as_str(), self.ahead(1)) {
                ("null", _) => Value::Null,
                ("true", _) => Value::Bool(true),
                ("false", _) => Value::Bool(false),
                ("uuid", Token::Text(s)) => {
                    let id = unhex(&s.replace('-', "")).filter(|b| b.len() == 16);
                    let id = id.ok_or(self.error("a UUID"))?;
                    self.skip();
                    Value::Bytes(id)
                }
                ("case", _) => return self.case(),
                (
                    "date" | "time" | "timestamp" | "timestamptz" | "interval" | "json" | "jsonb",
                    Token::Text(_),
                ) => {
                    return self.typed();
                }
                ("timestamp", Token::Word(with)) if with == "with" => return self.typed(),
                ("cast", Token::Symbol("(")) => {
                    self.skip();
                    return self.parens(|p| {
                        let e = p.expr(0)?;
                        p.need("as")?;
                        Ok(Expr::Cast(Box::new(e), p.ty()?))
                    });
                }
                ("array", Token::Symbol("[")) => {
                    self.skip();
                    self.skip();
                    let mut items = Vec::new();
                    if !self.symbol("]") {
                        items = self.list(|p| p.expr(0))?;
                        self.expect("]")?;
                    }
                    return Ok(Expr::Call(Op::MakeArray, items));
                }
                ("exists", _) => {
                    self.skip();
                    return self.parens(|p| Ok(Expr::Exists(Box::new(p.query()?))));
                }
                (_, Token::Symbol("(")) => return self.call(),
                (
                    "current_date" | "current_time" | "current_timestamp" | "localtimestamp"
                    | "now",
                    _,
                ) => {
                    return Err(self.error("no clock: pass the time as a parameter"));
                }
                _ => return self.column(),
            },
            Token::Quoted(_) => return self.column(),
            Token::Symbol("(") => {
                return self.parens(|p| {
                    if p.is("select") || p.is("values") || p.is("with") {
                        Ok(Expr::Scalar(Box::new(p.query()?)))
                    } else {
                        p.expr(0)
                    }
                });
            }
            Token::Symbol(_) | Token::End => return Err(unexpected),
        };
        self.skip();
        Ok(Expr::Value(value))
    }

    fn column(&mut self) -> Result<Expr, SqlError> {
        let mut name = self.name()?;
        if self.symbol(".") {
            let second = self.name()?;
            // `keyspace.function(...)`: a function an extension computes.
            if self.symbol("(") {
                let mut args = Vec::new();
                if !self.symbol(")") {
                    args = self.list(|p| p.expr(0))?;
                    self.expect(")")?;
                }
                let f = Table {
                    keyspace: name,
                    name: second,
                };
                return Ok(Expr::Function(f, args));
            }
            name.push('.');
            name.push_str(&second);
        }
        Ok(Expr::Column(name))
    }

    /// What follows `CREATE EXTENSION`.
    fn extension(&mut self) -> Result<Extension, SqlError> {
        let name = self.table()?;
        let bytes = |p: &mut Self, word: &'static str| -> Result<Vec<u8>, SqlError> {
            p.need(word)?;
            let e = p.error("bytes");
            match p.value()? {
                Value::Bytes(b) => Ok(b),
                _ => Err(e),
            }
        };
        let module = bytes(self, "from")?;
        let author = bytes(self, "author")?;
        let signature = bytes(self, "signature")?;
        let mut may = Capabilities::default();
        loop {
            let grant = if self.word("read") {
                &mut may.read
            } else if self.word("write") {
                &mut may.write
            } else if self.word("net") {
                &mut may.net
            } else {
                break;
            };
            let more = self.parens(|p| {
                p.list(|p| match p.peek().clone() {
                    Token::Text(s) => {
                        p.skip();
                        Ok(s)
                    }
                    _ => p.name(),
                })
            })?;
            grant.extend(more);
        }
        Ok(Extension {
            name,
            module,
            author,
            signature,
            may,
        })
    }

    /// The extension and export that a function or a trigger names:
    /// `keyspace.extension ['export']`, by default the export `default`.
    fn export(&mut self, default: &str) -> Result<(Table, String), SqlError> {
        let extension = self.table()?;
        let export = match self.peek().clone() {
            Token::Text(s) => {
                self.skip();
                s
            }
            _ => default.into(),
        };
        Ok((extension, export))
    }

    /// What follows `CREATE FUNCTION`.
    fn function(&mut self) -> Result<Function, SqlError> {
        let name = self.table()?;
        self.expect("(")?;
        let mut params = Vec::new();
        if !self.symbol(")") {
            params = self.list(Self::ty)?;
            self.expect(")")?;
        }
        self.need("returns")?;
        let returns = self.ty()?;
        self.need("language")?;
        self.need("wasm")?;
        self.need("as")?;
        let (extension, export) = self.export(&name.name.clone())?;
        Ok(Function {
            name,
            params,
            returns,
            extension,
            export,
        })
    }

    /// What follows `CREATE TRIGGER`.
    fn trigger(&mut self) -> Result<Trigger, SqlError> {
        let name = self.name()?;
        self.need("after")?;
        let event = |p: &mut Self| {
            let e = p.error("INSERT, UPDATE or DELETE");
            if p.word("insert") {
                Ok(Action::Insert)
            } else if p.word("update") {
                Ok(Action::Update)
            } else if p.word("delete") {
                Ok(Action::Delete)
            } else {
                Err(e)
            }
        };
        let mut on = vec![event(self)?];
        while self.word("or") {
            on.push(event(self)?);
        }
        self.need("on")?;
        let table = self.table()?;
        if self.word("for") {
            self.need("each")?;
            self.need("row")?;
        }
        self.need("execute")?;
        self.need("extension")?;
        let (extension, export) = self.export(&name)?;
        Ok(Trigger {
            name,
            table,
            on,
            extension,
            export,
        })
    }

    fn case(&mut self) -> Result<Expr, SqlError> {
        self.need("case")?;
        let of = if self.is("when") {
            None
        } else {
            Some(self.expr(0)?)
        };
        let mut args = Vec::new();
        while self.word("when") {
            let when = self.expr(0)?;
            args.push(match &of {
                Some(of) => Expr::Call(Op::Eq, vec![of.clone(), when]),
                None => when,
            });
            self.need("then")?;
            args.push(self.expr(0)?);
        }
        if args.is_empty() {
            return Err(self.error("when"));
        }
        args.push(if self.word("else") {
            self.expr(0)?
        } else {
            Expr::Value(Value::Null)
        });
        self.need("end")?;
        Ok(Expr::Call(Op::Case, args))
    }

    /// An aggregate or a window function, after its opening parenthesis.
    fn aggregate(&mut self, fold: Fold) -> Result<Expr, SqlError> {
        let at = self.error("an aggregate here");
        let mut a = Aggregate::plain(fold, Vec::new());
        // Its arguments are about rows, unless it is over a window: we know
        // that only at the end, so look for aggregates and check later.
        let folds = self.folds.len();
        let windowing = mem::replace(&mut self.windowing, false);
        let args = self.aggregate_args(&mut a);
        self.windowing = windowing;
        args?;
        if self.word("filter") {
            self.expect("(")?;
            self.need("where")?;
            a.filter = Some(self.row_expr()?);
            self.expect(")")?;
        }
        if self.word("over") {
            if fold.window_only() && a.filter.is_some() {
                return Err(self.error("FILTER only for aggregates"));
            }
            if !self.windowing {
                return Err(self.error("no window functions here"));
            }
            if a.distinct || !a.order.is_empty() {
                return Err(self.error("a window function without DISTINCT or ORDER BY"));
            }
            let windowing = mem::replace(&mut self.windowing, false);
            let w = self.parens(|p| p.window(a));
            self.windowing = windowing;
            let name = format!("$w{}", self.windows.len());
            self.windows.push((name.clone(), w?));
            return Ok(Expr::Column(name));
        }
        if fold.window_only() {
            return Err(self.error("over"));
        }
        if !self.folding || self.folds.len() != folds {
            return Err(at);
        }
        let same = self.folds.iter().find(|(_, b)| *b == a);
        let name = if let Some((name, _)) = same {
            name.clone()
        } else {
            let name = format!("${}", self.folds.len());
            self.folds.push((name.clone(), a));
            name
        };
        Ok(Expr::Column(name))
    }

    /// `[DISTINCT | ALL] arguments [ORDER BY ...])`, or `*)`.
    fn aggregate_args(&mut self, a: &mut Aggregate) -> Result<(), SqlError> {
        if a.fold == Fold::JsonArrayAgg {
            let v = self.plain_expr()?;
            if self.word("order") {
                self.need("by")?;
                a.order = self.list(Self::order_item)?;
            }
            let (absent, _) = self.json_clauses(true, false)?;
            a.args = vec![v, Expr::Value(Value::Bool(absent))];
            return self.expect(")");
        }
        if a.fold == Fold::JsonObjectAgg {
            let k = self.plain_expr()?;
            if !self.symbol(":") {
                self.need("value")?;
            }
            let v = self.plain_expr()?;
            let (absent, unique) = self.json_clauses(false, true)?;
            a.args = vec![
                k,
                v,
                Expr::Value(Value::Bool(absent)),
                Expr::Value(Value::Bool(unique)),
            ];
            return self.expect(")");
        }
        if a.fold == Fold::Count && self.symbol("*") {
            return self.expect(")");
        }
        if !self.symbol(")") {
            a.distinct = self.word("distinct");
            if !a.distinct {
                self.word("all");
            }
            a.args = self.list(Self::plain_expr)?;
            if self.word("order") {
                self.need("by")?;
                a.order = self.list(Self::order_item)?;
            }
            self.expect(")")?;
        }
        let (least, most) = a.fold.arity();
        if a.args.len() < least
            || a.args.len() > most
            || (a.fold == Fold::Count && a.args.is_empty())
        {
            return Err(self.error("another number of arguments"));
        }
        Ok(())
    }

    /// `[PARTITION BY ...] [ORDER BY ...] [frame]`.
    fn window(&mut self, call: Aggregate) -> Result<Window, SqlError> {
        let mut w = Window {
            call,
            partition: Vec::new(),
            order: Vec::new(),
            frame: None,
        };
        if self.word("partition") {
            self.need("by")?;
            w.partition = self.list(Self::expr0)?;
        }
        if self.word("order") {
            self.need("by")?;
            w.order = self.list(Self::order_item)?;
        }
        let unit = if self.word("rows") {
            Some(Unit::Rows)
        } else if self.word("range") {
            Some(Unit::Range)
        } else if self.word("groups") {
            Some(Unit::Groups)
        } else {
            None
        };
        if let Some(unit) = unit {
            let at = self.error("a frame that starts before it ends");
            let (start, end) = if self.word("between") {
                let start = self.bound()?;
                self.need("and")?;
                (start, self.bound()?)
            } else {
                (self.bound()?, Bound::Current)
            };
            let f = Frame { unit, start, end };
            if !f.valid() {
                return Err(at);
            }
            let offset = |b: &Bound| matches!(b, Bound::Preceding(_) | Bound::Following(_));
            if unit == Unit::Range && (offset(&f.start) || offset(&f.end)) && w.order.len() != 1 {
                return Err(self.error("one ORDER BY expression for a RANGE offset"));
            }
            if unit == Unit::Groups && w.order.is_empty() {
                return Err(self.error("ORDER BY for GROUPS"));
            }
            w.frame = Some(f);
        }
        Ok(w)
    }

    fn expr0(&mut self) -> Result<Expr, SqlError> {
        self.expr(0)
    }

    fn bound(&mut self) -> Result<Bound, SqlError> {
        if self.word("unbounded") {
            if self.word("preceding") {
                return Ok(Bound::UnboundedPreceding);
            }
            self.need("following")?;
            return Ok(Bound::UnboundedFollowing);
        }
        if self.word("current") {
            self.need("row")?;
            return Ok(Bound::Current);
        }
        let folding = mem::replace(&mut self.folding, false);
        let e = self.expr(0);
        self.folding = folding;
        let e = e?;
        if self.word("preceding") {
            return Ok(Bound::Preceding(e));
        }
        self.need("following")?;
        Ok(Bound::Following(e))
    }

    /// A function or an aggregate.
    fn call(&mut self) -> Result<Expr, SqlError> {
        let unknown = self.error("a known function");
        // `left` and `right` are reserved, but are functions too.
        let name = match self.peek() {
            Token::Word(w) if w == "left" || w == "right" => {
                let w = w.clone();
                self.skip();
                w
            }
            _ => self.name()?,
        };
        self.expect("(")?;
        if let Some(fold) = fold_named(&name) {
            return self.aggregate(fold);
        }
        if let Some(e) = self.special(&name)? {
            return Ok(e);
        }
        let op = function_named(&name).ok_or(unknown)?;
        let mut given = Vec::new();
        if !self.symbol(")") {
            given = self.list(|p| p.expr(0))?;
            self.expect(")")?;
        }
        let (least, most) = op.arity();
        if !(least..=most).contains(&given.len()) {
            return Err(self.error("another number of arguments"));
        }
        Ok(Expr::Call(op, given))
    }

    /// The functions with SQL's own syntax, after their opening parenthesis.
    fn special(&mut self, name: &str) -> Result<Option<Expr>, SqlError> {
        let call = |op, args| Ok(Some(Expr::Call(op, args)));
        match name {
            "time_bucket_gapfill" => {
                let at = self.error("one time_bucket_gapfill in a query");
                let args = self.list(|p| p.expr(0))?;
                self.expect(")")?;
                let [width, ts, start, finish]: [Expr; 4] =
                    args.try_into().map_err(|_| self.error("four arguments"))?;
                let bucket = Expr::Call(Op::TimeBucket, vec![width.clone(), ts]);
                match &self.gapfill {
                    Some([b, w, s, f]) if (b, w, s, f) != (&bucket, &width, &start, &finish) => {
                        return Err(at);
                    }
                    _ => {}
                }
                self.gapfill = Some([bucket.clone(), width, start, finish]);
                Ok(Some(bucket))
            }
            "locf" | "interpolate" => {
                if !self.windowing {
                    return Err(self.error("locf and interpolate among the results"));
                }
                let x = self.expr(0)?;
                self.expect(")")?;
                let fold = if name == "locf" {
                    Fold::Locf
                } else {
                    Fold::Interpolate
                };
                // The partitions, order and bucket come with the keys.
                let args = vec![x, Expr::Column("$gap".into()), Expr::Value(Value::Null)];
                let w = Window {
                    call: Aggregate::plain(fold, args),
                    partition: Vec::new(),
                    order: Vec::new(),
                    frame: None,
                };
                let name = format!("$w{}", self.windows.len());
                self.windows.push((name.clone(), w));
                Ok(Some(Expr::Column(name)))
            }
            "extract" => {
                let field = self.field()?;
                self.need("from")?;
                let x = self.expr(0)?;
                self.expect(")")?;
                call(Op::Extract, vec![field, x])
            }
            "position" => {
                let sub = self.expr(5)?;
                self.need("in")?;
                let s = self.expr(0)?;
                self.expect(")")?;
                call(Op::Position, vec![s, sub])
            }
            "substring" => {
                let s = self.expr(0)?;
                let mut args = vec![s];
                if self.symbol(",") {
                    args.extend(self.list(|p| p.expr(0))?);
                } else {
                    let from = if self.word("from") {
                        self.expr(0)?
                    } else {
                        Expr::Value(Value::Int(1))
                    };
                    args.push(from);
                    if self.word("for") {
                        args.push(self.expr(0)?);
                    }
                }
                self.expect(")")?;
                if !(2..=3).contains(&args.len()) {
                    return Err(self.error("another number of arguments"));
                }
                call(Op::Substring, args)
            }
            "trim" => {
                let op = if self.word("leading") {
                    Op::Ltrim
                } else if self.word("trailing") {
                    Op::Rtrim
                } else {
                    let _ = self.word("both");
                    Op::Btrim
                };
                // TRIM([where] [chars] FROM s), or TRIM(s).
                let first = if self.is("from") {
                    None
                } else {
                    Some(self.expr(0)?)
                };
                let args = if self.word("from") {
                    let s = self.expr(0)?;
                    let mut args = vec![s];
                    args.extend(first);
                    args
                } else {
                    let mut args: Vec<Expr> = first.into_iter().collect();
                    if self.symbol(",") {
                        args.push(self.expr(0)?);
                    }
                    args
                };
                self.expect(")")?;
                if args.is_empty() {
                    return Err(self.error("text to trim"));
                }
                call(op, args)
            }
            "json" => {
                let e = self.expr(0)?;
                let unique = self.unique_keys()?;
                self.expect(")")?;
                call(Op::JsonParse, vec![e, Expr::Value(Value::Bool(unique))])
            }
            "json_scalar" => {
                let e = self.expr(0)?;
                self.expect(")")?;
                call(Op::JsonScalar, vec![e])
            }
            "json_serialize" => {
                let e = self.expr(0)?;
                if self.word("returning") {
                    let at = self.error("text");
                    if !matches!(self.ty()?, Type::Text | Type::Varchar(_)) {
                        return Err(at);
                    }
                }
                self.expect(")")?;
                call(Op::JsonSerialize, vec![e])
            }
            "json_object" => {
                let mut pairs = Vec::new();
                if !matches!(self.peek(), Token::Symbol(")")) && !self.is("returning") {
                    for (k, v) in self.list(Self::json_member)? {
                        pairs.extend([k, v]);
                    }
                }
                let (absent, unique) = self.json_clauses(false, true)?;
                self.expect(")")?;
                let mut args = vec![
                    Expr::Value(Value::Bool(absent)),
                    Expr::Value(Value::Bool(unique)),
                ];
                args.extend(pairs);
                call(Op::JsonObject, args)
            }
            "json_array" => {
                if self.is("select") || self.is("values") || self.is("with") {
                    return Err(self.error("values, not a query"));
                }
                let mut items = Vec::new();
                if !matches!(self.peek(), Token::Symbol(")"))
                    && !self.is("returning")
                    && !self.is("absent")
                {
                    items = self.list(Self::expr0)?;
                }
                let (absent, _) = self.json_clauses(true, false)?;
                self.expect(")")?;
                let mut args = vec![Expr::Value(Value::Bool(absent))];
                args.extend(items);
                call(Op::JsonArray, args)
            }
            "json_exists" => self.json_query(JsonKind::Exists).map(Some),
            "json_value" => self.json_query(JsonKind::Value).map(Some),
            "json_query" => {
                let kind = JsonKind::Query {
                    wrapper: Wrapper::Without,
                    omit_quotes: false,
                };
                self.json_query(kind).map(Some)
            }
            _ => Ok(None),
        }
    }

    /// The rest of `JSON_EXISTS`, `JSON_VALUE` or `JSON_QUERY`: the JSON, a
    /// path in quotes, `PASSING` values for its variables, and the clauses
    /// that say what the result is.
    fn json_query(&mut self, kind: JsonKind) -> Result<Expr, SqlError> {
        let of = self.expr(0)?;
        self.expect(",")?;
        let path = self.json_path()?;
        let passing = self.passing()?;
        let mut returning = match kind {
            JsonKind::Exists => Type::Bool,
            JsonKind::Value => Type::Text,
            JsonKind::Query { .. } => Type::Json,
        };
        if kind != JsonKind::Exists && self.word("returning") {
            returning = self.ty()?;
        }
        let spec = self.json_clauses_of(kind, path, returning)?;
        self.expect(")")?;
        Ok(Expr::Json(Box::new(JsonQuery { of, passing, spec })))
    }

    /// A SQL/JSON path in quotes.
    fn json_path(&mut self) -> Result<Path, SqlError> {
        let e = self.error("a JSON path");
        let Token::Text(text) = self.peek().clone() else {
            return Err(e);
        };
        let path = Path::parse(&text).map_err(|_| e)?;
        self.skip();
        Ok(path)
    }

    /// `PASSING value AS name, ...`, if there.
    fn passing(&mut self) -> Result<Vec<Named>, SqlError> {
        if !self.word("passing") {
            return Ok(Vec::new());
        }
        self.list(|p| {
            let v = p.expr(0)?;
            p.need("as")?;
            Ok((p.name()?, v))
        })
    }

    /// The clauses after `RETURNING`: the wrapper and quotes of
    /// `JSON_QUERY`, then `ON EMPTY` and `ON ERROR`.
    fn json_clauses_of(
        &mut self,
        kind: JsonKind,
        path: Path,
        returning: Type,
    ) -> Result<JsonSpec, SqlError> {
        let mut kind = kind;
        if let JsonKind::Query {
            wrapper,
            omit_quotes,
        } = &mut kind
        {
            if self.wrapper_next() && self.word("without") {
                let _ = self.word("array");
                self.need("wrapper")?;
            } else if self.wrapper_next() {
                self.need("with")?;
                *wrapper = if self.word("conditional") {
                    Wrapper::Conditional
                } else {
                    let _ = self.word("unconditional");
                    Wrapper::Unconditional
                };
                let _ = self.word("array");
                self.need("wrapper")?;
            }
            if self.is("keep") || self.is("omit") {
                if *wrapper != Wrapper::Without {
                    return Err(self.error("no QUOTES with a wrapper"));
                }
                *omit_quotes = self.word("omit");
                let _ = self.word("keep");
                self.need("quotes")?;
                if self.word("on") {
                    self.need("scalar")?;
                    self.need("string")?;
                }
            }
        }
        let mut empty = None;
        let mut error = None;
        const WORDS: &[&str] = &[
            "error", "null", "default", "empty", "true", "false", "unknown",
        ];
        while let Token::Word(w) = self.peek()
            && WORDS.contains(&w.as_str())
        {
            let e = self.error("ERROR, NULL or DEFAULT");
            let fail = if self.word("error") {
                OnFail::Error
            } else if kind != JsonKind::Exists && self.word("null") {
                OnFail::Null
            } else if kind != JsonKind::Exists && self.word("default") {
                OnFail::Default(self.expr(0)?)
            } else if matches!(kind, JsonKind::Query { .. }) && self.word("empty") {
                if self.word("object") {
                    OnFail::EmptyObject
                } else {
                    let _ = self.word("array");
                    OnFail::EmptyArray
                }
            } else if kind == JsonKind::Exists && self.word("true") {
                OnFail::True
            } else if kind == JsonKind::Exists && self.word("false") {
                OnFail::False
            } else if kind == JsonKind::Exists && self.word("unknown") {
                OnFail::Unknown
            } else {
                return Err(e);
            };
            self.need("on")?;
            if kind != JsonKind::Exists && empty.is_none() && error.is_none() && self.word("empty")
            {
                empty = Some(fail);
            } else if error.is_none() {
                self.need("error")?;
                error = Some(fail);
            } else {
                return Err(self.error(")"));
            }
        }
        let error = error.unwrap_or(if kind == JsonKind::Exists {
            OnFail::False
        } else {
            OnFail::Null
        });
        Ok(JsonSpec {
            kind,
            path,
            returning,
            empty: empty.unwrap_or(OnFail::Null),
            error,
        })
    }

    /// Whether a `WITH ... WRAPPER` or `WITHOUT ... WRAPPER` clause is next.
    fn wrapper_next(&self) -> bool {
        const NEXT: &[&str] = &["array", "wrapper", "conditional", "unconditional"];
        (self.is("with") || self.is("without"))
            && matches!(self.ahead(1), Token::Word(w) if NEXT.contains(&w.as_str()))
    }

    /// `JSON_TABLE(json, path [AS name] [PASSING ...] COLUMNS (...)
    /// [{ERROR | EMPTY [ARRAY]} ON ERROR])`, after its name.
    fn json_table(&mut self) -> Result<JsonTable, SqlError> {
        self.expect("(")?;
        let of = self.expr(0)?;
        self.expect(",")?;
        let path = self.json_path()?;
        // The names of columns and of paths have to differ.
        let mut seen = Vec::new();
        if self.word("as") {
            self.unseen(&mut seen)?;
        }
        let passing = self.passing()?;
        let columns = self.table_columns(&mut seen)?;
        let mut error = false;
        if self.is("error") || self.is("empty") {
            error = self.word("error");
            if !error {
                self.need("empty")?;
                let _ = self.word("array");
            }
            self.need("on")?;
            self.need("error")?;
        }
        self.expect(")")?;
        Ok(JsonTable {
            of,
            path,
            passing,
            error,
            columns,
        })
    }

    /// A name in `JSON_TABLE` that is not one of `seen`, which it joins.
    fn unseen(&mut self, seen: &mut Vec<String>) -> Result<String, SqlError> {
        let at = self.error("a name not used before in JSON_TABLE");
        let name = self.name()?;
        if seen.contains(&name) {
            return Err(at);
        }
        seen.push(name.clone());
        Ok(name)
    }

    /// `COLUMNS (column, ...)` of `JSON_TABLE`.
    fn table_columns(&mut self, seen: &mut Vec<String>) -> Result<Vec<TableColumn>, SqlError> {
        self.need("columns")?;
        self.expect("(")?;
        let at = self.error("one FOR ORDINALITY column");
        let columns = self.list(|p| p.table_column(seen))?;
        self.expect(")")?;
        let numbers = columns
            .iter()
            .filter(|c| matches!(c, TableColumn::Ordinality(_)));
        if numbers.count() > 1 {
            return Err(at);
        }
        Ok(columns)
    }

    fn table_column(&mut self, seen: &mut Vec<String>) -> Result<TableColumn, SqlError> {
        if self.word("nested") {
            let _ = self.word("path");
            let path = self.json_path()?;
            if self.word("as") {
                self.unseen(seen)?;
            }
            return Ok(TableColumn::Nested(path, self.table_columns(seen)?));
        }
        let name = self.unseen(seen)?;
        if self.word("for") {
            self.need("ordinality")?;
            return Ok(TableColumn::Ordinality(name));
        }
        let returning = self.ty()?;
        let mut format = false;
        if self.word("format") {
            self.need("json")?;
            format = true;
        }
        let exists = self.word("exists");
        let path = if self.word("path") {
            self.json_path()?
        } else {
            let mut text = String::from("$.");
            let _ = kontor_ir::json::quote(&mut text, &name);
            Path::parse(&text).map_err(|_| self.error("a name"))?
        };
        let query = returning == Type::Json
            || format
            || self.wrapper_next()
            || self.is("keep")
            || self.is("omit");
        let kind = if exists {
            JsonKind::Exists
        } else if query {
            JsonKind::Query {
                wrapper: Wrapper::Without,
                omit_quotes: false,
            }
        } else {
            JsonKind::Value
        };
        let spec = self.json_clauses_of(kind, path, returning)?;
        Ok(TableColumn::Column(name, spec))
    }

    /// `WITH UNIQUE [KEYS]` or `WITHOUT UNIQUE [KEYS]`, if there: whether
    /// keys must differ.
    fn unique_keys(&mut self) -> Result<bool, SqlError> {
        let with = self.is("with") && matches!(self.ahead(1), Token::Word(w) if w == "unique");
        if !with && !self.is("without") {
            return Ok(false);
        }
        self.skip();
        self.need("unique")?;
        let _ = self.word("keys");
        Ok(with)
    }

    /// What follows the values of a JSON constructor: `{NULL | ABSENT} ON
    /// NULL`, then for objects `WITH[OUT] UNIQUE [KEYS]`, then `RETURNING`
    /// a JSON type. Whether nulls are left out, and whether keys must differ.
    fn json_clauses(&mut self, absent: bool, object: bool) -> Result<(bool, bool), SqlError> {
        let mut absent = absent;
        if self.is("null") || self.is("absent") {
            absent = self.word("absent");
            let _ = self.word("null");
            self.need("on")?;
            self.need("null")?;
        }
        let unique = if object { self.unique_keys()? } else { false };
        if self.word("returning") {
            let e = self.error("a JSON type");
            if self.ty()? != Type::Json {
                return Err(e);
            }
        }
        Ok((absent, unique))
    }

    /// `key VALUE value` or `key : value`.
    fn json_member(&mut self) -> Result<(Expr, Expr), SqlError> {
        let k = self.expr(0)?;
        if !self.symbol(":") {
            self.need("value")?;
        }
        Ok((k, self.expr(0)?))
    }

    /// A field name for `extract`: a word, or text.
    fn field(&mut self) -> Result<Expr, SqlError> {
        let e = self.error("a field such as year");
        let field = match self.peek() {
            Token::Word(w) | Token::Text(w) | Token::Quoted(w) => w.to_ascii_lowercase(),
            _ => return Err(e),
        };
        self.skip();
        Ok(Expr::Value(Value::Text(field)))
    }
}

/// The function that a name stands for.
fn function_named(name: &str) -> Option<Op> {
    Some(match name {
        "lower" => Op::Lower,
        "upper" => Op::Upper,
        "length" | "char_length" | "character_length" => Op::Length,
        "abs" => Op::Abs,
        "coalesce" => Op::Coalesce,
        "current_principal" => Op::Principal,
        "strpos" => Op::Position,
        "btrim" => Op::Btrim,
        "ltrim" => Op::Ltrim,
        "rtrim" => Op::Rtrim,
        "replace" => Op::Replace,
        "left" => Op::Left,
        "right" => Op::Right,
        "lpad" => Op::Lpad,
        "rpad" => Op::Rpad,
        "repeat" => Op::Repeat,
        "reverse" => Op::Reverse,
        "concat" => Op::ConcatArgs,
        "concat_ws" => Op::ConcatWs,
        "split_part" => Op::SplitPart,
        "starts_with" => Op::StartsWith,
        "octet_length" => Op::OctetLength,
        "chr" => Op::Chr,
        "ascii" => Op::Ascii,
        "initcap" => Op::Initcap,
        "round" => Op::Round,
        "trunc" => Op::Trunc,
        "ceil" | "ceiling" => Op::Ceil,
        "floor" => Op::Floor,
        "sign" => Op::Sign,
        "div" => Op::IntDiv,
        "mod" => Op::Rem,
        "power" | "pow" => Op::Power,
        "sqrt" => Op::Sqrt,
        "cbrt" => Op::Cbrt,
        "exp" => Op::Exp,
        "ln" => Op::Ln,
        "log" | "log10" => Op::Log,
        "pi" => Op::Pi,
        "degrees" => Op::Degrees,
        "radians" => Op::Radians,
        "sin" => Op::Sin,
        "cos" => Op::Cos,
        "tan" => Op::Tan,
        "asin" => Op::Asin,
        "acos" => Op::Acos,
        "atan" => Op::Atan,
        "atan2" => Op::Atan2,
        "nullif" => Op::NullIf,
        "greatest" => Op::Greatest,
        "least" => Op::Least,
        "date_part" => Op::DatePart,
        "date_trunc" => Op::DateTrunc,
        "date_bin" => Op::DateBin,
        "l2_distance" => Op::L2Distance,
        "cosine_distance" => Op::CosineDistance,
        "inner_product" => Op::InnerProduct,
        "l1_distance" => Op::L1Distance,
        "vector_dims" => Op::VectorDims,
        "vector_norm" | "l2_norm" => Op::VectorNorm,
        "l2_normalize" => Op::L2Normalize,
        "time_bucket" => Op::TimeBucket,
        "make_date" => Op::MakeDate,
        "make_time" => Op::MakeTime,
        "make_timestamp" => Op::MakeTimestamp,
        "array_length" => Op::ArrayLength,
        "cardinality" => Op::Cardinality,
        "array_append" => Op::ArrayAppend,
        "array_prepend" => Op::ArrayPrepend,
        "array_cat" => Op::ArrayCat,
        "array_position" => Op::ArrayPosition,
        "array_remove" => Op::ArrayRemove,
        "array_to_string" => Op::ArrayToString,
        "encode" => Op::Encode,
        "decode" => Op::Decode,
        _ => return None,
    })
}

/// `s`, or with `IF [NOT] EXISTS` what does nothing when it need not.
fn quiet(quietly: bool, s: Statement) -> Statement {
    if quietly {
        Statement::Quietly(Box::new(s))
    } else {
        s
    }
}

/// The fold that an aggregate or window function's name stands for.
fn fold_named(name: &str) -> Option<Fold> {
    Some(match name {
        "count" => Fold::Count,
        "sum" => Fold::Sum,
        "min" => Fold::Min,
        "max" => Fold::Max,
        "avg" => Fold::Avg,
        "bool_and" | "every" => Fold::BoolAnd,
        "bool_or" => Fold::BoolOr,
        "string_agg" => Fold::StringAgg,
        "array_agg" => Fold::ArrayAgg,
        "json_arrayagg" => Fold::JsonArrayAgg,
        "json_objectagg" => Fold::JsonObjectAgg,
        "var_samp" | "variance" => Fold::VarSamp,
        "var_pop" => Fold::VarPop,
        "stddev_samp" | "stddev" => Fold::StddevSamp,
        "stddev_pop" => Fold::StddevPop,
        "row_number" => Fold::RowNumber,
        "rank" => Fold::Rank,
        "dense_rank" => Fold::DenseRank,
        "percent_rank" => Fold::PercentRank,
        "cume_dist" => Fold::CumeDist,
        "ntile" => Fold::Ntile,
        "lag" => Fold::Lag,
        "lead" => Fold::Lead,
        "first_value" => Fold::FirstValue,
        "last_value" => Fold::LastValue,
        "nth_value" => Fold::NthValue,
        _ => return None,
    })
}

/// What a `WITH` query stands for. A recursive one must be `base UNION
/// [ALL] step`, where only the step names it.
fn cte(name: &str, columns: Vec<String>, body: Query) -> Option<Cte> {
    let renamed = |mut q: Query| {
        if !columns.is_empty() {
            q.0.push(Step::Rename(columns.clone()));
        }
        q
    };
    if !mentions(&body.node(), name) {
        return Some(Cte::Plain(renamed(body)));
    }
    let mut steps = body.0;
    let all = !matches!(steps.last(), Some(Step::Distinct));
    if !all {
        steps.pop();
    }
    let Some(Step::Union(step)) = steps.pop() else {
        return None;
    };
    let base = Query(steps);
    if mentions(&base.node(), name) {
        return None;
    }
    Some(Cte::Recursive(Box::new(Recursive {
        name: name.into(),
        columns,
        base,
        step: *step,
        all,
    })))
}

/// Whether a query uses the rows of the recursive query `name`.
fn mentions(n: &Node, name: &str) -> bool {
    match n {
        Node::List(l) => match l.as_slice() {
            [Node::Name(h), Node::Name(of), _] if h == "work" && of == name => true,
            l => l.iter().any(|n| mentions(n, name)),
        },
        _ => false,
    }
}

fn last(column: &str) -> &str {
    column.rsplit_once('.').map_or(column, |(_, c)| c)
}

fn negate(not: bool, e: Expr) -> Expr {
    if not { Expr::Call(Op::Not, vec![e]) } else { e }
}

/// Makes `e` use the results of grouping by `keys`.
/// Gives the columns of `JSON_TABLE`, in order, the next of `names`.
fn rename(columns: &mut [TableColumn], names: &mut impl Iterator<Item = String>) {
    for c in columns {
        match c {
            TableColumn::Ordinality(n) | TableColumn::Column(n, _) => {
                if let Some(m) = names.next() {
                    *n = m;
                }
            }
            TableColumn::Nested(_, inner) => rename(inner, names),
        }
    }
}

fn replace(e: &mut Expr, keys: &[Named]) {
    if let Some((name, _)) = keys.iter().find(|(_, k)| k == e) {
        *e = Expr::Column(name.clone());
        return;
    }
    match e {
        Expr::Call(_, args) | Expr::Function(_, args) => {
            args.iter_mut().for_each(|e| replace(e, keys));
        }
        Expr::Within(e, _) | Expr::Cast(e, _) => replace(e, keys),
        Expr::Json(j) => {
            replace(&mut j.of, keys);
            j.passing.iter_mut().for_each(|(_, e)| replace(e, keys));
            for fail in [&mut j.spec.empty, &mut j.spec.error] {
                if let OnFail::Default(e) = fail {
                    replace(e, keys);
                }
            }
        }
        Expr::Value(_) | Expr::Param(_) | Expr::Column(_) | Expr::Scalar(_) | Expr::Exists(_) => {}
    }
}
