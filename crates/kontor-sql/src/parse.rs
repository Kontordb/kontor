//! The grammar, by recursive descent.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use alloc::{borrow::ToOwned as _, vec};
use core::mem;

use kontor_ir::value::{self, Decimal, Float};
use kontor_ir::{
    Action, Column, Enforced, Expr, Fold, Index, Join, Named, Op, Policy, Query, Schema, Statement,
    Step, Table, Type, Value,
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
    "cross",
    "delete",
    "desc",
    "distinct",
    "else",
    "end",
    "except",
    "exists",
    "false",
    "from",
    "full",
    "group",
    "having",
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
    "right",
    "select",
    "set",
    "table",
    "then",
    "true",
    "union",
    "update",
    "using",
    "values",
    "when",
    "where",
    "with",
];

type Folded = (String, Fold, Option<Expr>);

pub(crate) struct Parser {
    tokens: Vec<(Token, usize)>,
    next: usize,
    depth: u32,
    /// The current query's aggregates.
    folds: Vec<Folded>,
    /// Whether it can have aggregates here.
    folding: bool,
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
        if self.is("select") || self.is("values") || matches!(self.peek(), Token::Symbol("(")) {
            return self.query().map(Statement::Select);
        }
        if self.word("insert") {
            self.need("into")?;
            let table = self.table()?;
            let columns = self.names()?;
            return Ok(Statement::Insert(table, columns, self.query()?));
        }
        if self.word("update") {
            let table = self.table()?;
            self.need("set")?;
            let set = self.list(|p| {
                let name = p.name()?;
                p.expect("=")?;
                Ok((name, p.row_expr()?))
            })?;
            return Ok(Statement::Update(table, set, self.filter()?));
        }
        if self.word("delete") {
            self.need("from")?;
            let table = self.table()?;
            return Ok(Statement::Delete(table, self.filter()?));
        }
        if self.word("drop") {
            self.need("table")?;
            return self.table().map(Statement::DropTable);
        }
        if !self.word("create") {
            return Err(self.error("a statement"));
        }
        if self.word("keyspace") {
            let name = self.name()?;
            // Only the defaults, so far.
            if self.word("mode") {
                self.need("serializable")?;
            }
            if self.word("retention") {
                self.need("forever")?;
            }
            return Ok(Statement::CreateKeyspace(name));
        }
        if self.word("table") {
            return self.schema().map(Statement::CreateTable);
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
        if self.word("index") {
            let name = self.name()?;
            self.need("on")?;
            let table = self.table()?;
            let columns = self.names()?;
            return Ok(Statement::CreateIndex(Index {
                name,
                table,
                columns,
            }));
        }
        Err(self.error("keyspace, table, partition, policy or index"))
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
        };
        self.parens(|p| p.list(|p| p.part(&mut s)))?;
        if s.key.is_empty() {
            return Err(self.error("a primary key"));
        }
        for c in &mut s.columns {
            c.nullable &= !s.key.contains(&c.name);
        }
        loop {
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

    /// A column or a constraint.
    fn part(&mut self, s: &mut Schema) -> Result<(), SqlError> {
        if self.word("check") {
            s.checks.push(self.parens(Self::row_expr)?);
            return Ok(());
        }
        if self.word("primary") {
            self.need("key")?;
            let key = self.names()?;
            return self.key(s, key);
        }
        let name = self.name()?;
        let ty = self.ty()?;
        let mut nullable = true;
        loop {
            if self.word("not") {
                self.need("null")?;
                nullable = false;
            } else if self.word("primary") {
                self.need("key")?;
                self.key(s, vec![name.clone()])?;
            } else if self.word("check") {
                s.checks.push(self.parens(Self::row_expr)?);
            } else {
                break;
            }
        }
        s.columns.push(Column { name, ty, nullable });
        Ok(())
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
        let e = self.expr(0);
        self.folding = outer;
        e
    }

    fn query(&mut self) -> Result<Query, SqlError> {
        let outer = mem::take(&mut self.folds);
        let folding = mem::replace(&mut self.folding, true);
        let q = self.deeper(Self::ordered);
        self.folds = outer;
        self.folding = folding;
        q
    }

    fn ordered(&mut self) -> Result<Query, SqlError> {
        let mut core = self.core()?;
        let mut steps = None;
        while self.word("union") {
            let all = self.word("all");
            let mut s = match steps.take() {
                Some(s) => s,
                None => self.finish(&mut core, Vec::new()),
            };
            let mut other = self.core()?;
            s.push(Step::Union(Box::new(Query(
                self.finish(&mut other, Vec::new()),
            ))));
            if !all {
                s.push(Step::Distinct);
            }
            steps = Some(s);
        }
        let mut order = Vec::new();
        if self.word("order") {
            self.need("by")?;
            order = self.list(|p| {
                let e = p.expr(0)?;
                let descending = p.word("desc");
                if !descending {
                    p.word("asc");
                }
                Ok((e, descending))
            })?;
        }
        // The order can name results, by their place too.
        let direct = steps.is_none() && !core.distinct && !core.done;
        for (e, _) in &mut order {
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
            None if direct => self.finish(&mut core, mem::take(&mut order)),
            None => self.finish(&mut core, Vec::new()),
            Some(s) => s,
        };
        if grouped && star {
            return Err(self.error("columns instead of *"));
        }
        if !self.folds.is_empty() {
            return Err(self.error("no aggregates in this order"));
        }
        if !order.is_empty() {
            steps.push(Step::Sort(order));
        }
        let limit = if self.word("limit") {
            Some(self.count()?)
        } else {
            None
        };
        let skip = if self.word("offset") {
            self.count()?
        } else {
            0
        };
        if limit.is_some() || skip > 0 {
            steps.push(Step::Limit(limit, skip));
        }
        Ok(Query(steps))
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
            core.having = Some(self.expr(0)?);
        }
        Ok(core)
    }

    fn from(&mut self) -> Result<Vec<Step>, SqlError> {
        let mut steps = vec![self.source()?];
        loop {
            let kind = if self.symbol(",") {
                None
            } else if self.word("cross") {
                self.need("join")?;
                None
            } else if self.word("left") {
                self.word("outer");
                self.need("join")?;
                Some(Join::Left)
            } else if self.word("inner") {
                self.need("join")?;
                Some(Join::Inner)
            } else if self.word("join") {
                Some(Join::Inner)
            } else {
                return Ok(steps);
            };
            let other = Box::new(Query(vec![self.source()?]));
            let (kind, on) = match kind {
                None => (Join::Inner, Expr::Value(Value::Bool(true))),
                Some(kind) => {
                    self.need("on")?;
                    (kind, self.row_expr()?)
                }
            };
            steps.push(Step::Join(kind, other, on));
        }
    }

    fn source(&mut self) -> Result<Step, SqlError> {
        if self.symbol("(") {
            let q = self.query()?;
            self.expect(")")?;
            self.word("as");
            return Ok(Step::From(Box::new(q), self.name()?));
        }
        let table = self.table()?;
        let name = if self.word("as") {
            Some(self.name()?)
        } else {
            self.maybe_name()
        };
        let name = name.unwrap_or_else(|| table.name.clone());
        Ok(Step::Scan(table, name))
    }

    /// The steps of one `SELECT`, now that all its aggregates are known.
    fn finish(&mut self, core: &mut Core, mut order: Vec<(Expr, bool)>) -> Vec<Step> {
        let mut steps = mem::take(&mut core.steps);
        if core.done {
            return steps;
        }
        let folds = mem::take(&mut self.folds);
        if !folds.is_empty() || !core.keys.is_empty() || core.having.is_some() {
            let named = |(i, e): (usize, &Expr)| match e {
                Expr::Column(c) => (c.clone(), e.clone()),
                _ => (format!("$key{i}"), e.clone()),
            };
            let keys: Vec<Named> = core.keys.iter().enumerate().map(named).collect();
            let items = core.items.iter_mut().flatten().map(|(_, e)| e);
            let order = order.iter_mut().map(|(e, _)| e);
            for e in items.chain(order).chain(&mut core.having) {
                replace(e, &keys);
            }
            steps.push(Step::Group(keys, folds));
        }
        steps.extend(core.having.take().map(Step::Filter));
        if !order.is_empty() {
            steps.push(Step::Sort(order));
        }
        steps.extend(core.items.clone().map(Step::Project));
        if core.distinct {
            steps.push(Step::Distinct);
        }
        steps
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
            self.need("null")?;
            let e = Expr::Call(Op::IsNull, vec![take(left)]);
            return Ok(Some(negate(not, e)));
        }
        let not = self.is("not")
            && matches!(self.ahead(1), Token::Word(w) if ["in", "like", "between"].contains(&w.as_str()));
        if not {
            self.skip();
        }
        let e = if self.word("in") {
            self.parens(|p| {
                if p.is("select") || p.is("values") {
                    let q = Box::new(p.query()?);
                    return Ok(Expr::Within(Box::new(take(left)), q));
                }
                let mut args = vec![take(left)];
                args.extend(p.list(|p| p.expr(0))?);
                Ok(Expr::Call(Op::In, args))
            })?
        } else if self.word("like") {
            Expr::Call(Op::Like, vec![take(left), self.expr(5)?])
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
                ("date" | "time" | "timestamp" | "timestamptz" | "interval", Token::Text(_)) => {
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
                _ => return self.column(),
            },
            Token::Quoted(_) => return self.column(),
            Token::Symbol("(") => {
                return self.parens(|p| {
                    if p.is("select") || p.is("values") {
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
            name.push('.');
            name.push_str(&self.name()?);
        }
        Ok(Expr::Column(name))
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

    /// A function or an aggregate.
    fn call(&mut self) -> Result<Expr, SqlError> {
        let unknown = self.error("a known function");
        let name = self.name()?;
        self.expect("(")?;
        let fold = Fold::ALL.iter().copied().find(|f| f.name() == name);
        if let Some(fold) = fold {
            if !self.folding {
                return Err(self.error("no aggregates here"));
            }
            let of = if fold == Fold::Count && self.symbol("*") {
                None
            } else {
                Some(self.row_expr()?)
            };
            self.expect(")")?;
            let same = self.folds.iter().find(|(_, f, e)| *f == fold && *e == of);
            let name = if let Some((name, ..)) = same {
                name.clone()
            } else {
                let name = format!("${}", self.folds.len());
                self.folds.push((name.clone(), fold, of));
                name
            };
            return Ok(Expr::Column(name));
        }
        let (op, args) = match name.as_str() {
            "lower" => (Op::Lower, 1..=1),
            "upper" => (Op::Upper, 1..=1),
            "length" => (Op::Length, 1..=1),
            "abs" => (Op::Abs, 1..=1),
            "coalesce" => (Op::Coalesce, 1..=usize::MAX),
            "current_principal" => (Op::Principal, 0..=0),
            _ => return Err(unknown),
        };
        let mut given = Vec::new();
        if !self.symbol(")") {
            given = self.list(|p| p.expr(0))?;
            self.expect(")")?;
        }
        if !args.contains(&given.len()) {
            return Err(self.error("another number of arguments"));
        }
        Ok(Expr::Call(op, given))
    }
}

fn last(column: &str) -> &str {
    column.rsplit_once('.').map_or(column, |(_, c)| c)
}

fn negate(not: bool, e: Expr) -> Expr {
    if not { Expr::Call(Op::Not, vec![e]) } else { e }
}

/// Makes `e` use the results of grouping by `keys`.
fn replace(e: &mut Expr, keys: &[Named]) {
    if let Some((name, _)) = keys.iter().find(|(_, k)| k == e) {
        *e = Expr::Column(name.clone());
        return;
    }
    match e {
        Expr::Call(_, args) => args.iter_mut().for_each(|e| replace(e, keys)),
        Expr::Within(e, _) | Expr::Cast(e, _) => replace(e, keys),
        Expr::Value(_) | Expr::Param(_) | Expr::Column(_) | Expr::Scalar(_) | Expr::Exists(_) => {}
    }
}
