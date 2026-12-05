//! Queries as Kontor's front-ends produce them and its clients run them (spec
//! doc 05 §2, D-60). This is a draft: it has no compatibility guarantees yet.
//!
//! A query is a tree, written in lists headed by a name. `ir.cddl` in this
//! crate describes them.
//!
//! ```text
//! (select
//!   (scan billing.orders orders)
//!   (filter (> amount 100))
//!   (project (id id) (amount amount)))
//! ```

#![no_std]

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

mod tree;
pub use tree::Node;

/// Why something is not a query.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IrError {
    /// The binary form is malformed, or not the only one for its tree.
    Binary,
    /// The text form is malformed.
    Text,
    /// The tree does not describe a query.
    Shape,
}

impl fmt::Display for IrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl core::error::Error for IrError {}

/// A value.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Value {
    /// None, or unknown.
    Null,
    /// A truth value.
    Bool(bool),
    /// A number.
    Int(i64),
    /// Text.
    Text(String),
    /// Bytes, or a UUID.
    Bytes(Vec<u8>),
}

/// Defines an enum whose variants have names in queries.
macro_rules! named {
    ($(#[$doc:meta])* $t:ident { $($(#[$d:meta])* $v:ident = $s:literal,)* }) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub enum $t { $($(#[$d])* $v,)* }

        impl $t {
            /// Every one.
            pub const ALL: &[Self] = &[$(Self::$v),*];

            /// Its name in queries.
            pub const fn name(self) -> &'static str {
                match self { $(Self::$v => $s),* }
            }

            fn named(s: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|x| x.name() == s)
            }
        }
    };
}

named! {
    /// A column's type.
    Type {
        /// True or false.
        Bool = "bool",
        /// A 64-bit signed number.
        Int = "int",
        /// Text.
        Text = "text",
        /// Bytes.
        Bytes = "bytes",
        /// A UUID: 16 bytes.
        Uuid = "uuid",
    }
}

named! {
    /// A function or an operator.
    Op {
        /// Equal.
        Eq = "=",
        /// Not equal.
        Ne = "<>",
        /// Less.
        Lt = "<",
        /// Less or equal.
        Le = "<=",
        /// Greater.
        Gt = ">",
        /// Greater or equal.
        Ge = ">=",
        /// Sum of two numbers.
        Add = "+",
        /// Difference, or a number negated.
        Sub = "-",
        /// Product.
        Mul = "*",
        /// Quotient, towards zero.
        Div = "/",
        /// Remainder, with the sign of the first number.
        Rem = "%",
        /// Both, or all.
        And = "and",
        /// Either, or any.
        Or = "or",
        /// The opposite.
        Not = "not",
        /// Whether a value is null.
        IsNull = "is-null",
        /// Whether a value is one of the others.
        In = "in",
        /// Joined text.
        Concat = "concat",
        /// Whether text matches a pattern with `%` and `_`.
        Like = "like",
        /// Lower case, for ASCII.
        Lower = "lower",
        /// Upper case, for ASCII.
        Upper = "upper",
        /// Characters in text, or bytes.
        Length = "length",
        /// A number without its sign.
        Abs = "abs",
        /// The first value that is not null.
        Coalesce = "coalesce",
        /// Pairs of a condition and a result, then the result otherwise.
        Case = "case",
        /// Who runs the query, as bytes.
        Principal = "current-principal",
    }
}

named! {
    /// What a group of rows has in common.
    Fold {
        /// Rows, or values that are not null.
        Count = "count",
        /// The sum.
        Sum = "sum",
        /// The least.
        Min = "min",
        /// The greatest.
        Max = "max",
    }
}

named! {
    /// How tables are joined.
    Join {
        /// Pairs that match.
        Inner = "inner",
        /// Those, and the left rows without one.
        Left = "left",
    }
}

named! {
    /// What a policy is for.
    Action {
        /// Everything.
        All = "all",
        /// Reading.
        Select = "select",
        /// Adding rows.
        Insert = "insert",
        /// Changing rows.
        Update = "update",
        /// Removing rows.
        Delete = "delete",
    }
}

named! {
    /// Who enforces a policy (D-79).
    Enforced {
        /// Clients, if they are honest.
        Advisory = "advisory",
        /// A delegate.
        Delegated = "delegated",
    }
}

/// Something that gives a value for each row.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Expr {
    /// A value.
    Value(Value),
    /// A parameter, from 1.
    Param(u32),
    /// A column, as `name` or `table.name`.
    Column(String),
    /// A function of others.
    Call(Op, Vec<Self>),
    /// The only value of a query's only row, or null without one.
    Scalar(Box<Query>),
    /// Whether a query has rows.
    Exists(Box<Query>),
    /// Whether a value is in a query's only column.
    Within(Box<Self>, Box<Query>),
}

/// An expression and the name of its result.
pub type Named = (String, Expr);

/// A step of a query. Each works on the rows of the one before.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Step {
    /// A table's rows, under a name. Only first.
    Scan(Table, String),
    /// Rows of values, with the columns' names. Only first.
    Values(Vec<String>, Vec<Vec<Expr>>),
    /// Another query's rows, under a name. Only first.
    From(Box<Query>, String),
    /// Pairs with another query's rows.
    Join(Join, Box<Query>, Expr),
    /// Rows for which this is true.
    Filter(Expr),
    /// One row for each group with equal keys: the keys, then the folds. A
    /// fold of nothing counts rows. Without keys there is always one group.
    Group(Vec<Named>, Vec<(String, Fold, Option<Expr>)>),
    /// One row of these values for each row.
    Project(Vec<Named>),
    /// Every different row once.
    Distinct,
    /// In order of these, each descending or not. Nulls are least.
    Sort(Vec<(Expr, bool)>),
    /// At most so many rows, after skipping some.
    Limit(Option<u64>, u64),
    /// Followed by another query's rows.
    Union(Box<Query>),
}

/// A query: its steps, in order.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Query(pub Vec<Step>);

/// A table's name.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Table {
    /// The keyspace it is in (D-77).
    pub keyspace: String,
    /// Its name there.
    pub name: String,
}

/// A column of a table.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Column {
    /// Its name.
    pub name: String,
    /// Its type.
    pub ty: Type,
    /// Whether it can be null.
    pub nullable: bool,
}

/// A new table.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Schema {
    /// Its name.
    pub table: Table,
    /// Its columns.
    pub columns: Vec<Column>,
    /// The columns that identify a row.
    pub key: Vec<String>,
    /// What is true of every row, or unknown.
    pub checks: Vec<Expr>,
    /// Columns whose values each have their own partition (D-46).
    pub sealed: Vec<String>,
    /// The column that names the data subject, whose rows can be erased (D-18).
    pub subject: Option<String>,
    /// What kind of subject it names. Tables that name the same kind share
    /// subjects; without one, the table has a kind of its own (D-247).
    pub subject_kind: Option<String>,
    /// Days that its history is kept, if not forever (D-82).
    pub retention: Option<u32>,
}

/// A rule about rows that keys do not enforce (D-79).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Policy {
    /// Its name.
    pub name: String,
    /// The table it is about.
    pub table: Table,
    /// What it is for.
    pub action: Action,
    /// Which rows it allows. Those that no policy allows are left out.
    pub using: Expr,
    /// Who enforces it.
    pub enforced: Enforced,
}

/// An index over columns of a table, for finding its rows by their values.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Index {
    /// Its name.
    pub name: String,
    /// The table.
    pub table: Table,
    /// The columns, in the order the index sorts by.
    pub columns: Vec<String>,
}

/// Something to run.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Statement {
    /// Reads rows.
    Select(Query),
    /// Adds rows: the columns, and a query for their values.
    Insert(Table, Vec<String>, Query),
    /// Changes columns of the rows for which the last part is true.
    Update(Table, Vec<Named>, Expr),
    /// Removes the rows for which this is true.
    Delete(Table, Expr),
    /// Creates a keyspace.
    CreateKeyspace(String),
    /// Creates a table.
    CreateTable(Schema),
    /// Removes a table and its rows.
    DropTable(Table),
    /// Creates a partition for rows whose sealed columns have these values. Its
    /// keys belong to the last part, a domain, or to the table's domain.
    CreatePartition(Table, Vec<Value>, Option<[u8; 16]>),
    /// Creates a policy.
    CreatePolicy(Policy),
    /// Creates an index.
    CreateIndex(Index),
}

impl Statement {
    /// The binary form.
    pub fn encode(&self) -> Vec<u8> {
        self.node().encode()
    }

    /// Reads the binary form.
    pub fn decode(bytes: &[u8]) -> Result<Self, IrError> {
        Self::read(&Node::decode(bytes)?)
    }

    /// Reads the text form.
    pub fn parse(text: &str) -> Result<Self, IrError> {
        Self::read(&Node::parse(text)?)
    }
}

/// The text form.
impl fmt::Display for Statement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.node(), f)
    }
}

/// Converts to a tree and back. There is one tree for each value.
pub trait Ir: Sized {
    /// As a tree.
    fn node(&self) -> Node;
    /// From a tree.
    fn read(n: &Node) -> Result<Self, IrError>;
}

fn call(head: &str, args: impl IntoIterator<Item = Node>) -> Node {
    Node::List(core::iter::once(Node::name(head)).chain(args).collect())
}

fn list(items: impl IntoIterator<Item = Node>) -> Node {
    Node::List(items.into_iter().collect())
}

fn items(n: &Node) -> Result<&[Node], IrError> {
    match n {
        Node::List(l) => Ok(l),
        _ => Err(IrError::Shape),
    }
}

fn head(n: &Node) -> Result<(&str, &[Node]), IrError> {
    match items(n)? {
        [Node::Name(h), args @ ..] => Ok((h, args)),
        _ => Err(IrError::Shape),
    }
}

fn all<T: Ir>(l: &[Node]) -> Result<Vec<T>, IrError> {
    l.iter().map(T::read).collect()
}

fn nodes<T: Ir>(l: &[T]) -> Vec<Node> {
    l.iter().map(T::node).collect()
}

fn one_of<T>(n: &Node, f: impl Fn(&str) -> Option<T>) -> Result<T, IrError> {
    match n {
        Node::Name(s) => f(s).ok_or(IrError::Shape),
        _ => Err(IrError::Shape),
    }
}

impl Ir for String {
    fn node(&self) -> Node {
        Node::Name(self.clone())
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        one_of(n, |s| Some(s.into()))
    }
}

impl Ir for Table {
    fn node(&self) -> Node {
        let mut s = self.keyspace.clone();
        s.push('.');
        s.push_str(&self.name);
        Node::Name(s)
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        one_of(n, |s| {
            let (keyspace, name) = s.split_once('.')?;
            (!keyspace.is_empty() && !name.is_empty() && !name.contains('.')).then(|| Self {
                keyspace: keyspace.into(),
                name: name.into(),
            })
        })
    }
}

impl Ir for Value {
    fn node(&self) -> Node {
        match self {
            Self::Null => Node::Null,
            Self::Bool(b) => Node::Bool(*b),
            Self::Int(n) => Node::Int(*n),
            Self::Text(s) => Node::Text(s.clone()),
            Self::Bytes(b) => Node::Bytes(b.clone()),
        }
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        Ok(match n {
            Node::Null => Self::Null,
            Node::Bool(b) => Self::Bool(*b),
            Node::Int(n) => Self::Int(*n),
            Node::Text(s) => Self::Text(s.clone()),
            Node::Bytes(b) => Self::Bytes(b.clone()),
            Node::Name(_) | Node::List(_) => return Err(IrError::Shape),
        })
    }
}

impl Ir for Expr {
    fn node(&self) -> Node {
        match self {
            Self::Value(v) => v.node(),
            Self::Param(n) => call("param", [Node::Int(i64::from(*n))]),
            Self::Column(s) => s.node(),
            Self::Call(op, args) => call(op.name(), nodes(args)),
            Self::Scalar(q) => call("scalar", [q.node()]),
            Self::Exists(q) => call("exists", [q.node()]),
            Self::Within(e, q) => call("within", [e.node(), q.node()]),
        }
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        match n {
            Node::Name(s) => return Ok(Self::Column(s.clone())),
            Node::List(_) => {}
            _ => return Value::read(n).map(Self::Value),
        }
        Ok(match head(n)? {
            ("param", [Node::Int(n)]) => {
                Self::Param(u32::try_from(*n).map_err(|_| IrError::Shape)?)
            }
            ("scalar", [q]) => Self::Scalar(Box::new(Query::read(q)?)),
            ("exists", [q]) => Self::Exists(Box::new(Query::read(q)?)),
            ("within", [e, q]) => Self::Within(Box::new(Self::read(e)?), Box::new(Query::read(q)?)),
            (op, args) => Self::Call(Op::named(op).ok_or(IrError::Shape)?, all(args)?),
        })
    }
}

impl Ir for Named {
    fn node(&self) -> Node {
        list([self.0.node(), self.1.node()])
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        match items(n)? {
            [name, e] => Ok((String::read(name)?, Expr::read(e)?)),
            _ => Err(IrError::Shape),
        }
    }
}

impl Ir for Query {
    fn node(&self) -> Node {
        call("select", nodes(&self.0))
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        match head(n)? {
            ("select", steps) => Ok(Self(all(steps)?)),
            _ => Err(IrError::Shape),
        }
    }
}

impl Ir for Step {
    fn node(&self) -> Node {
        let int = |n: u64| Node::Int(i64::try_from(n).unwrap_or(i64::MAX));
        match self {
            Self::Scan(t, name) => call("scan", [t.node(), name.node()]),
            Self::Values(names, rows) => {
                let rows = rows.iter().map(|r| list(nodes(r)));
                call("values", core::iter::once(list(nodes(names))).chain(rows))
            }
            Self::From(q, name) => call("from", [q.node(), name.node()]),
            Self::Join(kind, q, on) => call("join", [Node::name(kind.name()), q.node(), on.node()]),
            Self::Filter(e) => call("filter", [e.node()]),
            Self::Group(keys, folds) => {
                let folds = folds.iter().map(|(name, f, e)| {
                    let of = e.iter().map(Ir::node);
                    list([name.node(), Node::name(f.name())].into_iter().chain(of))
                });
                call("group", core::iter::once(list(nodes(keys))).chain(folds))
            }
            Self::Project(items) => call("project", nodes(items)),
            Self::Distinct => call("distinct", []),
            Self::Sort(by) => {
                let by = by.iter().map(|(e, desc)| {
                    let order = if *desc { "desc" } else { "asc" };
                    list([e.node(), Node::name(order)])
                });
                call("sort", by)
            }
            Self::Limit(n, skip) => call("limit", [n.map_or(Node::Null, int), int(*skip)]),
            Self::Union(q) => call("union", [q.node()]),
        }
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        let query = |q: &Node| Query::read(q).map(Box::new);
        let int = |n: &Node| match n {
            Node::Int(n) => u64::try_from(*n).map_err(|_| IrError::Shape),
            _ => Err(IrError::Shape),
        };
        Ok(match head(n)? {
            ("scan", [t, name]) => Self::Scan(Table::read(t)?, String::read(name)?),
            ("values", [names, rows @ ..]) => {
                let rows = rows.iter().map(|r| all(items(r)?));
                Self::Values(all(items(names)?)?, rows.collect::<Result<_, _>>()?)
            }
            ("from", [q, name]) => Self::From(query(q)?, String::read(name)?),
            ("join", [kind, q, on]) => {
                Self::Join(one_of(kind, Join::named)?, query(q)?, Expr::read(on)?)
            }
            ("filter", [e]) => Self::Filter(Expr::read(e)?),
            ("group", [keys, folds @ ..]) => {
                let folds = folds.iter().map(|f| match items(f)? {
                    [name, f] => Ok((String::read(name)?, one_of(f, Fold::named)?, None)),
                    [name, f, e] => Ok((
                        String::read(name)?,
                        one_of(f, Fold::named)?,
                        Some(Expr::read(e)?),
                    )),
                    _ => Err(IrError::Shape),
                });
                Self::Group(all(items(keys)?)?, folds.collect::<Result<_, _>>()?)
            }
            ("project", list) => Self::Project(all(list)?),
            ("distinct", []) => Self::Distinct,
            ("sort", by) => {
                let by = by.iter().map(|b| match items(b)? {
                    [e, order] => Ok((
                        Expr::read(e)?,
                        one_of(order, |s| match s {
                            "asc" => Some(false),
                            "desc" => Some(true),
                            _ => None,
                        })?,
                    )),
                    _ => Err(IrError::Shape),
                });
                Self::Sort(by.collect::<Result<_, _>>()?)
            }
            ("limit", [Node::Null, skip]) => Self::Limit(None, int(skip)?),
            ("limit", [n, skip]) => Self::Limit(Some(int(n)?), int(skip)?),
            ("union", [q]) => Self::Union(query(q)?),
            _ => return Err(IrError::Shape),
        })
    }
}

impl Ir for Column {
    fn node(&self) -> Node {
        let null = self.nullable.then(|| Node::name("nullable"));
        let ty = Node::name(self.ty.name());
        list([self.name.node(), ty].into_iter().chain(null))
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        let (name, ty, nullable) = match items(n)? {
            [name, ty] => (name, ty, false),
            [name, ty, Node::Name(s)] if s == "nullable" => (name, ty, true),
            _ => return Err(IrError::Shape),
        };
        Ok(Self {
            name: String::read(name)?,
            ty: one_of(ty, Type::named)?,
            nullable,
        })
    }
}

impl Ir for Schema {
    fn node(&self) -> Node {
        let retention = self.retention.map(|n| Node::Int(n.into()));
        let parts = [
            self.table.node(),
            list(nodes(&self.columns)),
            call("key", nodes(&self.key)),
            call("check", nodes(&self.checks)),
            call("sealed", nodes(&self.sealed)),
            call(
                "subject",
                self.subject.iter().chain(&self.subject_kind).map(Ir::node),
            ),
        ];
        let retention = retention.map(|n| call("retention", [n]));
        call("create-table", parts.into_iter().chain(retention))
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        let ("create-table", [table, columns, key, checks, sealed, subject, rest @ ..]) = head(n)?
        else {
            return Err(IrError::Shape);
        };
        let part = |name: &str, n| match head(n)? {
            (h, args) if h == name => Ok(args),
            _ => Err(IrError::Shape),
        };
        Ok(Self {
            table: Table::read(table)?,
            columns: all(items(columns)?)?,
            key: all(part("key", key)?)?,
            checks: all(part("check", checks)?)?,
            sealed: all(part("sealed", sealed)?)?,
            subject: match part("subject", subject)? {
                [] => None,
                [s, ..] => Some(String::read(s)?),
            },
            subject_kind: match part("subject", subject)? {
                [] | [_] => None,
                [_, k] => Some(String::read(k)?),
                _ => return Err(IrError::Shape),
            },
            retention: match rest {
                [] => None,
                [n] => match part("retention", n)? {
                    [Node::Int(n)] if *n > 0 => {
                        Some(u32::try_from(*n).map_err(|_| IrError::Shape)?)
                    }
                    _ => return Err(IrError::Shape),
                },
                _ => return Err(IrError::Shape),
            },
        })
    }
}

impl Ir for Policy {
    fn node(&self) -> Node {
        let parts = [
            self.name.node(),
            self.table.node(),
            Node::name(self.action.name()),
            self.using.node(),
            Node::name(self.enforced.name()),
        ];
        call("create-policy", parts)
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        let ("create-policy", [name, table, action, using, enforced]) = head(n)? else {
            return Err(IrError::Shape);
        };
        Ok(Self {
            name: String::read(name)?,
            table: Table::read(table)?,
            action: one_of(action, Action::named)?,
            using: Expr::read(using)?,
            enforced: one_of(enforced, Enforced::named)?,
        })
    }
}

impl Ir for Statement {
    fn node(&self) -> Node {
        match self {
            Self::Select(q) => q.node(),
            Self::Insert(t, columns, rows) => {
                call("insert", [t.node(), list(nodes(columns)), rows.node()])
            }
            Self::Update(t, set, filter) => {
                call("update", [t.node(), list(nodes(set)), filter.node()])
            }
            Self::Delete(t, filter) => call("delete", [t.node(), filter.node()]),
            Self::CreateKeyspace(name) => call("create-keyspace", [name.node()]),
            Self::CreateTable(s) => s.node(),
            Self::DropTable(t) => call("drop-table", [t.node()]),
            Self::CreatePartition(t, values, domain) => {
                let domain = domain.map(|d| Node::Bytes(d.to_vec()));
                let parts = [t.node(), list(nodes(values))];
                call("create-partition", parts.into_iter().chain(domain))
            }
            Self::CreatePolicy(p) => p.node(),
            Self::CreateIndex(i) => call(
                "create-index",
                [i.name.node(), i.table.node(), list(nodes(&i.columns))],
            ),
        }
    }

    fn read(n: &Node) -> Result<Self, IrError> {
        Ok(match head(n)? {
            ("select", _) => Self::Select(Query::read(n)?),
            ("insert", [t, columns, rows]) => {
                Self::Insert(Table::read(t)?, all(items(columns)?)?, Query::read(rows)?)
            }
            ("update", [t, set, filter]) => {
                Self::Update(Table::read(t)?, all(items(set)?)?, Expr::read(filter)?)
            }
            ("delete", [t, filter]) => Self::Delete(Table::read(t)?, Expr::read(filter)?),
            ("create-keyspace", [name]) => Self::CreateKeyspace(String::read(name)?),
            ("create-table", _) => Self::CreateTable(Schema::read(n)?),
            ("drop-table", [t]) => Self::DropTable(Table::read(t)?),
            ("create-partition", [t, values]) => {
                Self::CreatePartition(Table::read(t)?, all(items(values)?)?, None)
            }
            ("create-partition", [t, values, Node::Bytes(domain)]) => {
                let domain = domain.as_slice().try_into().map_err(|_| IrError::Shape)?;
                Self::CreatePartition(Table::read(t)?, all(items(values)?)?, Some(domain))
            }
            ("create-policy", _) => Self::CreatePolicy(Policy::read(n)?),
            ("create-index", [name, t, columns]) => Self::CreateIndex(Index {
                name: String::read(name)?,
                table: Table::read(t)?,
                columns: all(items(columns)?)?,
            }),
            _ => return Err(IrError::Shape),
        })
    }
}
