//! Typed builders: statements made in Rust, which its types check, as the
//! same trees that the SQL front end makes.
//!
//! ```
//! use kontor_ir::build::{col, val};
//! use kontor_ir::{Query, Statement, Table};
//!
//! let orders = Table::new("billing", "orders");
//! let q = Query::scan(orders, "o")
//!     .filter(col("amount").greater(val(100)))
//!     .project([("id", col("id"))])
//!     .order_by(col("id"), false)
//!     .limit(10);
//! let s = Statement::Select(q);
//! assert_eq!(
//!     s.to_string(),
//!     "(select (scan billing.orders o) (filter (> amount 100)) \
//!      (project (id id)) (sort (id asc)) (limit 10 0))",
//! );
//! ```

use alloc::boxed::Box;
use alloc::string::{String, ToString as _};
use alloc::vec;
use alloc::vec::Vec;
use core::ops;

use crate::{Aggregate, Expr, Fold, Join, Op, Order, Query, Statement, Step, Table, Type, Value};

/// A column, as `name` or `table.name`.
pub fn col(name: &str) -> Expr {
    Expr::Column(name.into())
}

/// A value.
pub fn val(v: impl Into<Value>) -> Expr {
    Expr::Value(v.into())
}

/// Parameter `n`, from 1.
pub const fn param(n: u32) -> Expr {
    Expr::Param(n)
}

/// A function of these.
pub fn call(op: Op, args: impl IntoIterator<Item = Expr>) -> Expr {
    Expr::Call(op, args.into_iter().collect())
}

/// An aggregate of these.
pub fn fold(fold: Fold, args: impl IntoIterator<Item = Expr>) -> Aggregate {
    Aggregate {
        fold,
        args: args.into_iter().collect(),
        distinct: false,
        filter: None,
        order: Vec::new(),
    }
}

impl From<bool> for Value {
    fn from(b: bool) -> Self {
        Self::Bool(b)
    }
}

impl From<i64> for Value {
    fn from(n: i64) -> Self {
        Self::Int(n)
    }
}

impl From<i32> for Value {
    fn from(n: i32) -> Self {
        Self::Int(n.into())
    }
}

impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Self::Text(s.into())
    }
}

impl From<String> for Value {
    fn from(s: String) -> Self {
        Self::Text(s)
    }
}

impl From<Vec<u8>> for Value {
    fn from(b: Vec<u8>) -> Self {
        Self::Bytes(b)
    }
}

impl<T: Into<Self>> From<Option<T>> for Value {
    fn from(v: Option<T>) -> Self {
        v.map_or(Self::Null, Into::into)
    }
}

impl Expr {
    fn with(self, op: Op, other: Self) -> Self {
        Self::Call(op, vec![self, other])
    }

    /// Whether it equals `other`.
    #[must_use]
    pub fn equals(self, other: Self) -> Self {
        self.with(Op::Eq, other)
    }

    /// Whether it differs from `other`.
    #[must_use]
    pub fn differs(self, other: Self) -> Self {
        self.with(Op::Ne, other)
    }

    /// Whether it is less than `other`.
    #[must_use]
    pub fn less(self, other: Self) -> Self {
        self.with(Op::Lt, other)
    }

    /// Whether it is at most `other`.
    #[must_use]
    pub fn at_most(self, other: Self) -> Self {
        self.with(Op::Le, other)
    }

    /// Whether it is greater than `other`.
    #[must_use]
    pub fn greater(self, other: Self) -> Self {
        self.with(Op::Gt, other)
    }

    /// Whether it is at least `other`.
    #[must_use]
    pub fn at_least(self, other: Self) -> Self {
        self.with(Op::Ge, other)
    }

    /// Both.
    #[must_use]
    pub fn and(self, other: Self) -> Self {
        self.with(Op::And, other)
    }

    /// Either.
    #[must_use]
    pub fn or(self, other: Self) -> Self {
        self.with(Op::Or, other)
    }

    /// Whether it is null.
    #[must_use]
    pub fn is_null(self) -> Self {
        Self::Call(Op::IsNull, vec![self])
    }

    /// Whether it is one of `values`.
    #[must_use]
    pub fn within(self, values: impl IntoIterator<Item = Self>) -> Self {
        Self::Call(Op::In, core::iter::once(self).chain(values).collect())
    }

    /// Whether it matches a `LIKE` pattern.
    #[must_use]
    pub fn like(self, pattern: Self) -> Self {
        self.with(Op::Like, pattern)
    }

    /// Converted to `ty`.
    #[must_use]
    pub fn cast(self, ty: Type) -> Self {
        Self::Cast(Box::new(self), ty)
    }
}

macro_rules! arithmetic {
    ($($trait:ident $method:ident $op:ident,)*) => {$(
        impl ops::$trait for Expr {
            type Output = Self;
            fn $method(self, other: Self) -> Self {
                self.with(Op::$op, other)
            }
        }
    )*};
}

arithmetic! {
    Add add Add,
    Sub sub Sub,
    Mul mul Mul,
    Div div Div,
    Rem rem Rem,
}

impl ops::Not for Expr {
    type Output = Self;
    fn not(self) -> Self {
        Self::Call(Op::Not, vec![self])
    }
}

impl ops::Neg for Expr {
    type Output = Self;
    fn neg(self) -> Self {
        Self::Call(Op::Sub, vec![self])
    }
}

impl Table {
    /// Table `name` in `keyspace`.
    pub fn new(keyspace: &str, name: &str) -> Self {
        Self {
            keyspace: keyspace.into(),
            name: name.into(),
        }
    }
}

impl Query {
    /// A table's rows, under a name.
    pub fn scan(table: Table, alias: &str) -> Self {
        Self(vec![Step::Scan(table, alias.into())])
    }

    /// Rows of these values, with the columns' names.
    pub fn values<'a>(
        columns: impl IntoIterator<Item = &'a str>,
        rows: impl IntoIterator<Item = Vec<Expr>>,
    ) -> Self {
        let columns = columns.into_iter().map(str::to_string).collect();
        Self(vec![Step::Values(columns, rows.into_iter().collect())])
    }

    fn then(mut self, step: Step) -> Self {
        self.0.push(step);
        self
    }

    /// The rows for which `condition` is true.
    #[must_use]
    pub fn filter(self, condition: Expr) -> Self {
        self.then(Step::Filter(condition))
    }

    /// Pairs with another query's rows where `on` is true.
    #[must_use]
    pub fn join(self, how: Join, other: Self, on: Expr) -> Self {
        self.then(Step::Join(how, Box::new(other), on))
    }

    /// One row of these named values for each row.
    #[must_use]
    pub fn project<'a>(self, columns: impl IntoIterator<Item = (&'a str, Expr)>) -> Self {
        let columns = columns.into_iter().map(|(n, e)| (n.to_string(), e));
        self.then(Step::Project(columns.collect()))
    }

    /// One row for each group with equal keys: the keys, then the
    /// aggregates.
    #[must_use]
    pub fn group<'a, 'b>(
        self,
        keys: impl IntoIterator<Item = (&'a str, Expr)>,
        aggregates: impl IntoIterator<Item = (&'b str, Aggregate)>,
    ) -> Self {
        let keys = keys.into_iter().map(|(n, e)| (n.to_string(), e));
        let aggregates = aggregates.into_iter().map(|(n, a)| (n.to_string(), a));
        self.then(Step::Group(keys.collect(), aggregates.collect()))
    }

    /// Every different row once.
    #[must_use]
    pub fn distinct(self) -> Self {
        self.then(Step::Distinct)
    }

    /// In order of `by`, largest first if `descending`; nulls come first
    /// when ascending and last when descending.
    #[must_use]
    pub fn order_by(mut self, by: Expr, descending: bool) -> Self {
        let order = Order {
            by,
            descending,
            // Null is the least value.
            nulls_first: !descending,
        };
        match self.0.last_mut() {
            Some(Step::Sort(keys)) => keys.push(order),
            _ => self.0.push(Step::Sort(vec![order])),
        }
        self
    }

    /// At most `n` rows.
    #[must_use]
    pub fn limit(self, n: u64) -> Self {
        self.then(Step::Limit(Some(n), 0))
    }

    /// The rows after the first `n`.
    #[must_use]
    pub fn offset(mut self, n: u64) -> Self {
        match self.0.last_mut() {
            Some(Step::Limit(_, skip)) => *skip = n,
            _ => self.0.push(Step::Limit(None, n)),
        }
        self
    }

    /// Followed by another query's rows.
    #[must_use]
    pub fn union(self, other: Self) -> Self {
        self.then(Step::Union(Box::new(other)))
    }
}

impl Statement {
    /// Adds rows of values to the named columns of `table`.
    pub fn insert<'a>(
        table: Table,
        columns: impl IntoIterator<Item = &'a str>,
        rows: impl IntoIterator<Item = Vec<Expr>>,
    ) -> Self {
        let columns: Vec<String> = columns.into_iter().map(str::to_string).collect();
        // As SQL names the columns of VALUES.
        let names: Vec<String> = (1..=columns.len())
            .map(|i| alloc::format!("column{i}"))
            .collect();
        let values = Query::values(names.iter().map(String::as_str), rows);
        Self::Insert(table, columns, values, None)
    }

    /// Sets columns of the rows of `table` for which `condition` is true.
    pub fn update<'a>(
        table: Table,
        set: impl IntoIterator<Item = (&'a str, Expr)>,
        condition: Expr,
    ) -> Self {
        let set = set.into_iter().map(|(n, e)| (n.to_string(), e));
        Self::Update(table, set.collect(), condition)
    }

    /// Removes the rows of `table` for which `condition` is true.
    pub const fn delete(table: Table, condition: Expr) -> Self {
        Self::Delete(table, condition)
    }
}
