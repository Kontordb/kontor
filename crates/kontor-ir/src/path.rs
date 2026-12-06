//! The SQL/JSON path language (SQL:2023), as PostgreSQL 17 reads and runs
//! it: `lax` and `strict` modes, member and element accessors, filters,
//! arithmetic, comparisons and item methods. Paths print as PostgreSQL's
//! `jsonpath` prints them.

use alloc::boxed::Box;
use alloc::string::{String, ToString as _};
use alloc::vec;
use alloc::vec::Vec;
use core::cell::Cell;
use core::cmp::Ordering;
use core::fmt::{self, Write as _};

use crate::json::{self, Json};
use crate::value::{self, Decimal, Float};

/// A path: its mode and its expression.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Path {
    strict: bool,
    expr: Expr,
}

/// A part of a path. Predicates are parts too, but only some places take
/// them, which reading checks.
#[derive(Clone, PartialEq, Eq, Debug)]
enum Expr {
    /// `$`.
    Root,
    /// `@`, the item a filter tests.
    Current,
    /// `last`, the last index of the array being subscripted.
    Last,
    /// `$name`, a value passed in.
    Var(String),
    /// A number, string, truth value or null.
    Lit(Json),
    /// `.key`.
    Key(Box<Self>, String),
    /// `.*`.
    AnyKey(Box<Self>),
    /// `[*]`.
    AnyItem(Box<Self>),
    /// `[i, j to k]`.
    Items(Box<Self>, Vec<(Self, Option<Self>)>),
    /// `? (predicate)`.
    Filter(Box<Self>, Box<Self>),
    /// `.method()`.
    Method(Box<Self>, Method),
    /// `-x`, or `+x` when false.
    Unary(bool, Box<Self>),
    /// `x op y`.
    Binary(Bin, Box<Self>, Box<Self>),
    /// `!(predicate)`.
    Not(Box<Self>),
    /// `(predicate) is unknown`.
    IsUnknown(Box<Self>),
    /// `exists (x)`.
    Exists(Box<Self>),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Bin {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    StartsWith,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Method {
    Type,
    Size,
    Double,
    Ceiling,
    Floor,
    Abs,
    KeyValue,
    String,
    Boolean,
    BigInt,
    Integer,
    Number,
    /// `.decimal([precision[, scale]])`.
    Decimal(Option<(i32, i32)>),
}

/// Why a path could not be followed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum PathError {
    /// No value was passed for this variable.
    Variable(String),
    /// In strict mode: a member or element that is not there, or an accessor
    /// applied to the wrong kind of item.
    Structural,
    /// An operation on the wrong kind of item.
    Type,
    /// A number out of range, or a division by zero.
    Range,
    /// Text that a method cannot read.
    Format,
}

impl Bin {
    const fn text(self) -> &'static str {
        match self {
            Self::Add => "+",
            Self::Sub => "-",
            Self::Mul => "*",
            Self::Div => "/",
            Self::Rem => "%",
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
            Self::And => "&&",
            Self::Or => "||",
            Self::StartsWith => "starts with",
        }
    }

    const fn priority(self) -> u8 {
        match self {
            Self::Or => 0,
            Self::And => 1,
            Self::Eq | Self::Ne | Self::Lt | Self::Le | Self::Gt | Self::Ge | Self::StartsWith => 2,
            Self::Add | Self::Sub => 3,
            Self::Mul | Self::Div | Self::Rem => 4,
        }
    }

    const fn is_pred(self) -> bool {
        self.priority() <= 2
    }
}

impl Method {
    const fn name(self) -> &'static str {
        match self {
            Self::Type => "type",
            Self::Size => "size",
            Self::Double => "double",
            Self::Ceiling => "ceiling",
            Self::Floor => "floor",
            Self::Abs => "abs",
            Self::KeyValue => "keyvalue",
            Self::String => "string",
            Self::Boolean => "boolean",
            Self::BigInt => "bigint",
            Self::Integer => "integer",
            Self::Number => "number",
            Self::Decimal(_) => "decimal",
        }
    }

    fn named(name: &str) -> Option<Self> {
        [
            Self::Type,
            Self::Size,
            Self::Double,
            Self::Ceiling,
            Self::Floor,
            Self::Abs,
            Self::KeyValue,
            Self::String,
            Self::Boolean,
            Self::BigInt,
            Self::Integer,
            Self::Number,
            Self::Decimal(None),
        ]
        .into_iter()
        .find(|m| m.name().eq_ignore_ascii_case(name))
    }
}

impl Expr {
    const fn is_pred(&self) -> bool {
        match self {
            Self::Binary(b, _, _) => b.is_pred(),
            Self::Not(_) | Self::IsUnknown(_) | Self::Exists(_) => true,
            _ => false,
        }
    }

    const fn priority(&self) -> u8 {
        match self {
            Self::Binary(b, _, _) => b.priority(),
            Self::Unary(..) => 5,
            _ => 6,
        }
    }
}

// Reading.

/// The characters that end a name.
const SPECIAL: &str = "?%$.[]{}()|&!=<>@#,*:-+/\\\" \t\n\r\x0c";

fn name_char(c: char) -> bool {
    !SPECIAL.contains(c)
}

/// How deep a path nests, at most.
const DEPTH: u32 = 256;

struct Reader<'a> {
    s: &'a str,
    at: usize,
    /// How many filters and subscripts enclose the reader.
    filters: u32,
    subscripts: u32,
    depth: u32,
}

type Read<T> = Result<T, usize>;

impl Path {
    /// Reads a path, or gives the byte where reading stopped.
    pub fn parse(s: &str) -> Result<Self, usize> {
        let mut r = Reader {
            s,
            at: 0,
            filters: 0,
            subscripts: 0,
            depth: DEPTH,
        };
        r.space();
        let strict = if r.keyword("strict") {
            true
        } else {
            r.keyword("lax");
            false
        };
        let expr = r.or()?;
        r.space();
        if r.at != s.len() {
            return Err(r.at);
        }
        Ok(Self { strict, expr })
    }

    /// Whether the path is in strict mode.
    pub const fn strict(&self) -> bool {
        self.strict
    }
}

impl Reader<'_> {
    fn rest(&self) -> &str {
        self.s.get(self.at..).unwrap_or_default()
    }

    fn space(&mut self) {
        let rest = self.rest();
        let trimmed = rest.trim_start_matches([' ', '\t', '\n', '\r', '\x0c']);
        self.at = self
            .at
            .saturating_add(rest.len().saturating_sub(trimmed.len()));
    }

    /// Takes `t` after spaces, if it is next.
    fn eat(&mut self, t: &str) -> bool {
        self.space();
        if self.rest().starts_with(t) {
            self.at = self.at.saturating_add(t.len());
            true
        } else {
            false
        }
    }

    /// The name that comes next, without taking it.
    fn name(&self) -> &str {
        let rest = self.rest();
        let end = rest.find(|c| !name_char(c)).unwrap_or(rest.len());
        rest.get(..end).unwrap_or_default()
    }

    /// Takes the keyword `k`, in any case, if it is the next name.
    fn keyword(&mut self, k: &str) -> bool {
        self.space();
        let hit = self.name().eq_ignore_ascii_case(k);
        if hit {
            self.at = self.at.saturating_add(k.len());
        }
        hit
    }

    fn deeper(&mut self) -> Read<()> {
        self.depth = self.depth.checked_sub(1).ok_or(self.at)?;
        Ok(())
    }

    fn pred(&self, e: Expr, at: usize) -> Read<Expr> {
        if e.is_pred() { Ok(e) } else { Err(at) }
    }

    fn value(&self, e: Expr, at: usize) -> Read<Expr> {
        if e.is_pred() { Err(at) } else { Ok(e) }
    }

    fn or(&mut self) -> Read<Expr> {
        self.deeper()?;
        let at = self.at;
        let mut e = self.and()?;
        while self.eat("||") {
            let left = self.pred(e, at)?;
            let at = self.at;
            let right = self.and()?;
            e = Expr::Binary(Bin::Or, Box::new(left), Box::new(self.pred(right, at)?));
        }
        self.depth = self.depth.saturating_add(1);
        Ok(e)
    }

    fn and(&mut self) -> Read<Expr> {
        let at = self.at;
        let mut e = self.not()?;
        while self.eat("&&") {
            let left = self.pred(e, at)?;
            let at = self.at;
            let right = self.not()?;
            e = Expr::Binary(Bin::And, Box::new(left), Box::new(self.pred(right, at)?));
        }
        Ok(e)
    }

    fn not(&mut self) -> Read<Expr> {
        self.space();
        if self.rest().starts_with('!') && !self.rest().starts_with("!=") {
            self.at = self.at.saturating_add(1);
            self.space();
            let at = self.at;
            // Only a predicate in parentheses, or `exists`, may follow.
            if !(self.rest().starts_with('(') || self.name().eq_ignore_ascii_case("exists")) {
                return Err(at);
            }
            let e = self.primary()?;
            return Ok(Expr::Not(Box::new(self.pred(e, at)?)));
        }
        self.comparison()
    }

    fn comparison(&mut self) -> Read<Expr> {
        let at = self.at;
        let left = self.additive()?;
        self.space();
        let op = [
            ("==", Bin::Eq),
            ("!=", Bin::Ne),
            ("<>", Bin::Ne),
            ("<=", Bin::Le),
            (">=", Bin::Ge),
            ("<", Bin::Lt),
            (">", Bin::Gt),
        ]
        .into_iter()
        .find(|(t, _)| self.rest().starts_with(t));
        if let Some((t, op)) = op {
            let left = self.value(left, at)?;
            self.at = self.at.saturating_add(t.len());
            let at = self.at;
            let right = self.additive()?;
            return Ok(Expr::Binary(
                op,
                Box::new(left),
                Box::new(self.value(right, at)?),
            ));
        }
        if self.name().eq_ignore_ascii_case("starts") {
            let left = self.value(left, at)?;
            self.keyword("starts");
            if !self.keyword("with") {
                return Err(self.at);
            }
            self.space();
            let at = self.at;
            let right = self.primary()?;
            if !matches!(right, Expr::Lit(Json::String(_)) | Expr::Var(_)) {
                return Err(at);
            }
            return Ok(Expr::Binary(
                Bin::StartsWith,
                Box::new(left),
                Box::new(right),
            ));
        }
        // Kontor has no regular expressions.
        if self.name().eq_ignore_ascii_case("like_regex") {
            return Err(self.at);
        }
        Ok(left)
    }

    fn additive(&mut self) -> Read<Expr> {
        let at = self.at;
        let mut e = self.multiplicative()?;
        loop {
            let op = if self.eat("+") {
                Bin::Add
            } else if self.eat("-") {
                Bin::Sub
            } else {
                return Ok(e);
            };
            let left = self.value(e, at)?;
            let at = self.at;
            let right = self.multiplicative()?;
            e = Expr::Binary(op, Box::new(left), Box::new(self.value(right, at)?));
        }
    }

    fn multiplicative(&mut self) -> Read<Expr> {
        let at = self.at;
        let mut e = self.unary()?;
        loop {
            let op = if self.eat("*") {
                Bin::Mul
            } else if self.eat("/") {
                Bin::Div
            } else if self.eat("%") {
                Bin::Rem
            } else {
                return Ok(e);
            };
            let left = self.value(e, at)?;
            let at = self.at;
            let right = self.unary()?;
            e = Expr::Binary(op, Box::new(left), Box::new(self.value(right, at)?));
        }
    }

    fn unary(&mut self) -> Read<Expr> {
        let neg = if self.eat("-") {
            true
        } else if self.eat("+") {
            false
        } else {
            return self.postfix();
        };
        self.deeper()?;
        let at = self.at;
        let e = self.unary()?;
        self.depth = self.depth.saturating_add(1);
        // A sign on a number is part of it.
        Ok(match self.value(e, at)? {
            Expr::Lit(Json::Number(n)) if neg => {
                Expr::Lit(Json::Number(n.checked_neg().ok_or(at)?))
            }
            Expr::Lit(Json::Number(n)) => Expr::Lit(Json::Number(n)),
            e => Expr::Unary(neg, Box::new(e)),
        })
    }

    fn postfix(&mut self) -> Read<Expr> {
        self.space();
        let at = self.at;
        let mut e = self.primary()?;
        loop {
            self.space();
            let here = self.at;
            if self.rest().starts_with("**") {
                return Err(here);
            }
            if self.eat(".") {
                e = self.value(e, at)?;
                self.space();
                let rest = self.rest();
                if rest.starts_with('*') {
                    self.at = self.at.saturating_add(1);
                    e = Expr::AnyKey(Box::new(e));
                } else if rest.starts_with('"') {
                    let k = self.string()?;
                    e = Expr::Key(Box::new(e), k);
                } else {
                    let name = String::from(self.name());
                    if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
                        return Err(self.at);
                    }
                    self.at = self.at.saturating_add(name.len());
                    if self.eat("(") {
                        let m = Method::named(&name).ok_or(here)?;
                        e = Expr::Method(Box::new(e), self.arguments(m)?);
                    } else {
                        e = Expr::Key(Box::new(e), name);
                    }
                }
            } else if self.eat("[") {
                e = self.value(e, at)?;
                if self.eat("*") {
                    if !self.eat("]") {
                        return Err(self.at);
                    }
                    e = Expr::AnyItem(Box::new(e));
                    continue;
                }
                self.subscripts = self.subscripts.saturating_add(1);
                let mut items = Vec::new();
                loop {
                    let from = self.subscript()?;
                    let to = if self.keyword("to") {
                        Some(self.subscript()?)
                    } else {
                        None
                    };
                    items.push((from, to));
                    if self.eat("]") {
                        break;
                    }
                    if !self.eat(",") {
                        return Err(self.at);
                    }
                }
                self.subscripts = self.subscripts.saturating_sub(1);
                e = Expr::Items(Box::new(e), items);
            } else if self.eat("?") {
                e = self.value(e, at)?;
                if !self.eat("(") {
                    return Err(self.at);
                }
                self.filters = self.filters.saturating_add(1);
                let at = self.at;
                let p = self.or()?;
                let p = self.pred(p, at)?;
                self.filters = self.filters.saturating_sub(1);
                if !self.eat(")") {
                    return Err(self.at);
                }
                e = Expr::Filter(Box::new(e), Box::new(p));
            } else {
                return Ok(e);
            }
        }
    }

    fn subscript(&mut self) -> Read<Expr> {
        self.space();
        let at = self.at;
        let e = self.additive()?;
        self.value(e, at)
    }

    fn arguments(&mut self, m: Method) -> Read<Method> {
        if self.eat(")") {
            return Ok(m);
        }
        if m != Method::Decimal(None) {
            return Err(self.at);
        }
        let precision = self.integer()?;
        let scale = if self.eat(",") { self.integer()? } else { 0 };
        if !self.eat(")") || !(1..=1000).contains(&precision) || !(-1000..=1000).contains(&scale) {
            return Err(self.at);
        }
        Ok(Method::Decimal(Some((precision, scale))))
    }

    /// A whole number, with a sign.
    fn integer(&mut self) -> Read<i32> {
        self.space();
        let at = self.at;
        let neg = if self.eat("-") {
            true
        } else {
            self.eat("+");
            false
        };
        self.space();
        let rest = self.rest();
        let end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        let n: i32 = rest
            .get(..end)
            .unwrap_or_default()
            .parse()
            .map_err(|_| at)?;
        self.at = self.at.saturating_add(end);
        if neg {
            n.checked_neg().ok_or(at)
        } else {
            Ok(n)
        }
    }

    fn primary(&mut self) -> Read<Expr> {
        self.space();
        let at = self.at;
        let rest = self.rest();
        let c = rest.chars().next().ok_or(at)?;
        if c == '$' {
            self.at = self.at.saturating_add(1);
            if self.rest().starts_with('"') {
                return self.string().map(Expr::Var);
            }
            let name = String::from(self.name());
            self.at = self.at.saturating_add(name.len());
            return Ok(if name.is_empty() {
                Expr::Root
            } else {
                Expr::Var(name)
            });
        }
        if c == '@' {
            if self.filters == 0 {
                return Err(at);
            }
            self.at = self.at.saturating_add(1);
            return Ok(Expr::Current);
        }
        if c == '(' {
            self.at = self.at.saturating_add(1);
            let e = self.or()?;
            if !self.eat(")") {
                return Err(self.at);
            }
            if e.is_pred() {
                let here = self.at;
                if self.keyword("is") {
                    if !self.keyword("unknown") {
                        return Err(here);
                    }
                    return Ok(Expr::IsUnknown(Box::new(e)));
                }
            }
            return Ok(e);
        }
        if c == '"' {
            return self.string().map(|s| Expr::Lit(Json::String(s)));
        }
        if c.is_ascii_digit()
            || (c == '.'
                && rest
                    .get(1..)
                    .is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit())))
        {
            return self.number();
        }
        let name = self.name();
        match name {
            "true" | "false" | "null" => {
                let lit = match name {
                    "true" => Json::Bool(true),
                    "false" => Json::Bool(false),
                    _ => Json::Null,
                };
                self.at = self.at.saturating_add(name.len());
                return Ok(Expr::Lit(lit));
            }
            _ => {}
        }
        if self.keyword("last") {
            if self.subscripts == 0 {
                return Err(at);
            }
            return Ok(Expr::Last);
        }
        if self.keyword("exists") {
            if !self.eat("(") {
                return Err(self.at);
            }
            let at = self.at;
            let e = self.or()?;
            let e = self.value(e, at)?;
            if !self.eat(")") {
                return Err(self.at);
            }
            return Ok(Expr::Exists(Box::new(e)));
        }
        Err(at)
    }

    fn number(&mut self) -> Read<Expr> {
        let at = self.at;
        let rest = self.rest();
        let digits = |s: &str| s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
        let mut end = digits(rest);
        if rest.get(end..).is_some_and(|r| r.starts_with('.')) {
            let after = rest.get(end.saturating_add(1)..).unwrap_or_default();
            end = end.saturating_add(1).saturating_add(digits(after));
        }
        if rest.get(end..).is_some_and(|r| r.starts_with(['e', 'E'])) {
            let after = rest.get(end.saturating_add(1)..).unwrap_or_default();
            let sign = usize::from(after.starts_with(['+', '-']));
            let n = digits(after.get(sign..).unwrap_or_default());
            if n == 0 {
                return Err(at);
            }
            end = end.saturating_add(1).saturating_add(sign).saturating_add(n);
        }
        let text = rest.get(..end).ok_or(at)?;
        // A name or a point straight after a number is not allowed.
        let next = rest.get(end..).and_then(|r| r.chars().next());
        if next.is_some_and(|c| c == '.' || name_char(c)) {
            return Err(at);
        }
        let n = Decimal::parse(text).ok_or(at)?;
        self.at = self.at.saturating_add(end);
        Ok(Expr::Lit(Json::Number(n)))
    }

    /// A string in double quotes, with JSON's escapes and `\v`, `\xNN` and
    /// `\u{N...}`; any other escaped character stands for itself.
    fn string(&mut self) -> Read<String> {
        let at = self.at;
        let mut chars = self.rest().char_indices().skip(1);
        let mut out = String::new();
        loop {
            let (i, c) = chars.next().ok_or(at)?;
            match c {
                '"' => {
                    self.at = self.at.saturating_add(i).saturating_add(1);
                    return Ok(out);
                }
                '\\' => {
                    let (_, e) = chars.next().ok_or(at)?;
                    let hex = |chars: &mut dyn Iterator<Item = (usize, char)>, n: usize| {
                        let mut v: u32 = 0;
                        for _ in 0..n {
                            let d = chars.next().and_then(|(_, c)| c.to_digit(16)).ok_or(at)?;
                            v = v.checked_mul(16).and_then(|v| v.checked_add(d)).ok_or(at)?;
                        }
                        Ok::<u32, usize>(v)
                    };
                    let code = match e {
                        'b' => 8,
                        'f' => 12,
                        'n' => 10,
                        'r' => 13,
                        't' => 9,
                        'v' => 11,
                        'x' => hex(&mut chars, 2)?,
                        'u' => {
                            let mut peek = chars.clone();
                            if peek.next().is_some_and(|(_, c)| c == '{') {
                                chars.next();
                                let mut v: u32 = 0;
                                let mut n = 0u32;
                                loop {
                                    let (_, c) = chars.next().ok_or(at)?;
                                    if c == '}' {
                                        break;
                                    }
                                    let d = c.to_digit(16).ok_or(at)?;
                                    n = n.saturating_add(1);
                                    v = v
                                        .checked_mul(16)
                                        .and_then(|v| v.checked_add(d))
                                        .ok_or(at)?;
                                }
                                if !(1..=6).contains(&n) {
                                    return Err(at);
                                }
                                v
                            } else {
                                let hi = hex(&mut chars, 4)?;
                                if (0xd800..0xdc00).contains(&hi) {
                                    let mut tail = || -> Option<u32> {
                                        (chars.next()?.1 == '\\' && chars.next()?.1 == 'u')
                                            .then_some(())?;
                                        hex(&mut chars, 4).ok()
                                    };
                                    let lo = tail()
                                        .filter(|lo| (0xdc00..0xe000).contains(lo))
                                        .ok_or(at)?;
                                    hi.checked_sub(0xd800)
                                        .and_then(|h| h.checked_mul(0x400))
                                        .and_then(|h| h.checked_add(lo.checked_sub(0xdc00)?))
                                        .and_then(|h| h.checked_add(0x10000))
                                        .ok_or(at)?
                                } else {
                                    hi
                                }
                            }
                        }
                        other => u32::from(other),
                    };
                    if code == 0 {
                        return Err(at);
                    }
                    out.push(char::from_u32(code).ok_or(at)?);
                }
                c => out.push(c),
            }
        }
    }
}

// Printing, as PostgreSQL prints `jsonpath`.

impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.strict {
            f.write_str("strict ")?;
        }
        print(f, &self.expr, true)
    }
}

fn print(f: &mut fmt::Formatter<'_>, e: &Expr, brackets: bool) -> fmt::Result {
    match e {
        Expr::Root => f.write_char('$'),
        Expr::Current => f.write_char('@'),
        Expr::Last => f.write_str("last"),
        Expr::Var(name) => {
            f.write_char('$')?;
            json::quote(f, name)
        }
        Expr::Lit(j) => write!(f, "{j}"),
        Expr::Key(base, k) => {
            accessed(f, base)?;
            f.write_char('.')?;
            json::quote(f, k)
        }
        Expr::AnyKey(base) => {
            accessed(f, base)?;
            f.write_str(".*")
        }
        Expr::AnyItem(base) => {
            accessed(f, base)?;
            f.write_str("[*]")
        }
        Expr::Items(base, items) => {
            accessed(f, base)?;
            f.write_char('[')?;
            for (i, (from, to)) in items.iter().enumerate() {
                if i > 0 {
                    f.write_char(',')?;
                }
                print(f, from, false)?;
                if let Some(to) = to {
                    f.write_str(" to ")?;
                    print(f, to, false)?;
                }
            }
            f.write_char(']')
        }
        Expr::Filter(base, p) => {
            accessed(f, base)?;
            f.write_str("?(")?;
            print(f, p, false)?;
            f.write_char(')')
        }
        Expr::Method(base, m) => {
            accessed(f, base)?;
            write!(f, ".{}(", m.name())?;
            if let Method::Decimal(Some((p, s))) = m {
                write!(f, "{p}")?;
                if *s != 0 {
                    write!(f, ",{s}")?;
                }
            }
            f.write_char(')')
        }
        Expr::Unary(neg, arg) => {
            if brackets {
                f.write_char('(')?;
            }
            f.write_char(if *neg { '-' } else { '+' })?;
            print(f, arg, arg.priority() <= 5)?;
            if brackets {
                f.write_char(')')?;
            }
            Ok(())
        }
        Expr::Binary(op, l, r) => {
            if brackets {
                f.write_char('(')?;
            }
            print(f, l, l.priority() <= op.priority())?;
            write!(f, " {} ", op.text())?;
            print(f, r, r.priority() <= op.priority())?;
            if brackets {
                f.write_char(')')?;
            }
            Ok(())
        }
        Expr::Not(p) => {
            f.write_str("!(")?;
            print(f, p, false)?;
            f.write_char(')')
        }
        Expr::IsUnknown(p) => {
            f.write_char('(')?;
            print(f, p, false)?;
            f.write_str(") is unknown")
        }
        Expr::Exists(e) => {
            f.write_str("exists (")?;
            print(f, e, false)?;
            f.write_char(')')
        }
    }
}

/// What an accessor applies to: in parentheses unless it is a path or a
/// literal other than a number.
fn accessed(f: &mut fmt::Formatter<'_>, base: &Expr) -> fmt::Result {
    let bare =
        base.priority() == 6 && !base.is_pred() && !matches!(base, Expr::Lit(Json::Number(_)));
    if bare {
        print(f, base, false)
    } else {
        f.write_char('(')?;
        print(f, base, false)?;
        f.write_char(')')
    }
}

// Running.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Truth {
    True,
    False,
    Unknown,
}

struct Run<'a> {
    strict: bool,
    root: &'a Json,
    vars: &'a [(String, Json)],
    /// The id `.keyvalue()` gives the next object.
    ids: Cell<i64>,
}

#[derive(Clone, Copy)]
struct Frame<'a> {
    at: Option<&'a Json>,
    last: Option<i64>,
}

type Items = Vec<Json>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Flow {
    Go,
    Stop,
}

type Sink<'s> = dyn FnMut(Json) -> Result<Flow, PathError> + 's;

impl Path {
    /// The items the path finds in `root`, given the values of its
    /// variables.
    pub fn eval(&self, root: &Json, vars: &[(String, Json)]) -> Result<Vec<Json>, PathError> {
        self.run(root, vars, false).map(|(items, _)| items)
    }

    /// Whether the path finds anything in `root`. As in PostgreSQL, lax
    /// mode stops at the first item, so errors after it do not count.
    pub fn exists(&self, root: &Json, vars: &[(String, Json)]) -> Result<bool, PathError> {
        self.run(root, vars, true).map(|(_, found)| found)
    }

    fn run(
        &self,
        root: &Json,
        vars: &[(String, Json)],
        only: bool,
    ) -> Result<(Vec<Json>, bool), PathError> {
        let run = Run {
            strict: self.strict,
            root,
            vars,
            ids: Cell::new(0),
        };
        let frame = Frame {
            at: None,
            last: None,
        };
        if self.expr.is_pred() {
            let truth = match run.truth(&self.expr, frame) {
                Truth::True => Json::Bool(true),
                Truth::False => Json::Bool(false),
                Truth::Unknown => Json::Null,
            };
            return Ok((vec![truth], true));
        }
        if only {
            return Ok((Vec::new(), run.exists(&self.expr, frame)?));
        }
        let items = run.items(&self.expr, frame)?;
        let found = !items.is_empty();
        Ok((items, found))
    }
}

impl Run<'_> {
    /// An item, or with lax mode and `unwrap`, the elements of an array.
    fn targets(&self, x: Json, unwrap: bool) -> Items {
        match x {
            Json::Array(items) if unwrap && !self.strict => items,
            x => vec![x],
        }
    }

    /// The items, with arrays among them unwrapped in lax mode.
    fn unwrapped(&self, e: &Expr, frame: Frame<'_>) -> Result<Items, PathError> {
        let items = self.items(e, frame)?;
        if self.strict {
            return Ok(items);
        }
        Ok(items
            .into_iter()
            .flat_map(|x| self.targets(x, true))
            .collect())
    }

    /// The one number an operand gives.
    fn operand(&self, e: &Expr, frame: Frame<'_>) -> Result<Decimal, PathError> {
        match self.unwrapped(e, frame)?.as_slice() {
            [Json::Number(n)] => Ok(*n),
            _ => Err(PathError::Type),
        }
    }

    fn items(&self, e: &Expr, frame: Frame<'_>) -> Result<Items, PathError> {
        let mut out = Vec::new();
        self.each(e, frame, false, &mut |x| {
            out.push(x);
            Ok(Flow::Go)
        })?;
        Ok(out)
    }

    /// Whether there are items, found as PostgreSQL finds them in lax mode:
    /// it stops at the first, so errors after it do not count.
    fn exists(&self, e: &Expr, frame: Frame<'_>) -> Result<bool, PathError> {
        if self.strict {
            return Ok(!self.items(e, frame)?.is_empty());
        }
        let mut found = false;
        self.each(e, frame, true, &mut |_| {
            found = true;
            Ok(Flow::Stop)
        })?;
        Ok(found)
    }

    /// Gives `sink` the items in turn, until it says to stop. With `only`,
    /// all that is asked is whether there are items, and `e` is the end of
    /// its path.
    fn each(
        &self,
        e: &Expr,
        frame: Frame<'_>,
        only: bool,
        sink: &mut Sink<'_>,
    ) -> Result<Flow, PathError> {
        let strict = self.strict;
        let give = |items: Items, sink: &mut Sink<'_>| {
            for x in items {
                if sink(x)? == Flow::Stop {
                    return Ok(Flow::Stop);
                }
            }
            Ok(Flow::Go)
        };
        match e {
            Expr::Root => sink(self.root.clone()),
            Expr::Current => sink(frame.at.ok_or(PathError::Type)?.clone()),
            Expr::Last => sink(Json::Number(Decimal::from_int(
                frame.last.ok_or(PathError::Type)?,
            ))),
            Expr::Var(name) => {
                let v = self.vars.iter().find(|(n, _)| n == name);
                sink(
                    v.ok_or_else(|| PathError::Variable(name.clone()))?
                        .1
                        .clone(),
                )
            }
            Expr::Lit(j) => sink(j.clone()),
            Expr::Key(base, k) => self.each(base, frame, false, &mut |x| {
                for t in self.targets(x, true) {
                    match t.get(k) {
                        Some(v) if matches!(t, Json::Object(_)) => {
                            if sink(v.clone())? == Flow::Stop {
                                return Ok(Flow::Stop);
                            }
                        }
                        _ if strict => return Err(PathError::Structural),
                        _ => {}
                    }
                }
                Ok(Flow::Go)
            }),
            Expr::AnyKey(base) => self.each(base, frame, false, &mut |x| {
                for t in self.targets(x, true) {
                    match t {
                        Json::Object(members) => {
                            if give(members.into_iter().map(|(_, v)| v).collect(), sink)?
                                == Flow::Stop
                            {
                                return Ok(Flow::Stop);
                            }
                        }
                        _ if strict => return Err(PathError::Structural),
                        _ => {}
                    }
                }
                Ok(Flow::Go)
            }),
            Expr::AnyItem(base) => self.each(base, frame, false, &mut |x| match x {
                Json::Array(items) => give(items, sink),
                x if !strict => sink(x),
                _ => Err(PathError::Structural),
            }),
            Expr::Items(base, subs) => self.each(base, frame, false, &mut |x| {
                let items = match x {
                    Json::Array(items) => items,
                    x if !strict => vec![x],
                    _ => return Err(PathError::Structural),
                };
                let size = i64::try_from(items.len()).map_err(|_| PathError::Range)?;
                let inner = Frame {
                    at: frame.at,
                    last: Some(size.saturating_sub(1)),
                };
                for (from, to) in subs {
                    let from = self.index(from, inner)?;
                    let to = match to {
                        Some(to) => self.index(to, inner)?,
                        None => from,
                    };
                    if strict && (from < 0 || from > to || to >= size) {
                        return Err(PathError::Structural);
                    }
                    let from = usize::try_from(from.max(0)).map_err(|_| PathError::Range)?;
                    let Ok(to) = usize::try_from(to.min(size.saturating_sub(1))) else {
                        continue;
                    };
                    let picked = items.get(from..=to).unwrap_or_default().to_vec();
                    if give(picked, sink)? == Flow::Stop {
                        return Ok(Flow::Stop);
                    }
                }
                Ok(Flow::Go)
            }),
            Expr::Filter(base, p) => self.each(base, frame, false, &mut |x| {
                for t in self.targets(x, true) {
                    let inner = Frame {
                        at: Some(&t),
                        last: frame.last,
                    };
                    if self.truth(p, inner) == Truth::True && sink(t.clone())? == Flow::Stop {
                        return Ok(Flow::Stop);
                    }
                }
                Ok(Flow::Go)
            }),
            Expr::Method(base, m) => {
                let unwrap = !matches!(m, Method::Type | Method::Size);
                self.each(base, frame, false, &mut |x| {
                    for t in self.targets(x, unwrap) {
                        let mut out = Vec::new();
                        self.method(*m, t, &mut out)?;
                        if give(out, sink)? == Flow::Stop {
                            return Ok(Flow::Stop);
                        }
                    }
                    Ok(Flow::Go)
                })
            }
            Expr::Unary(neg, arg) => {
                for x in self.unwrapped(arg, frame)? {
                    let n = match x {
                        Json::Number(n) => n,
                        // When only asked whether there are numbers,
                        // PostgreSQL passes over the rest.
                        _ if only => continue,
                        _ => return Err(PathError::Type),
                    };
                    let n = if *neg {
                        n.checked_neg().ok_or(PathError::Range)?
                    } else {
                        n
                    };
                    if sink(Json::Number(n))? == Flow::Stop {
                        return Ok(Flow::Stop);
                    }
                }
                Ok(Flow::Go)
            }
            Expr::Binary(op, l, r) if !op.is_pred() => {
                let (a, b) = (self.operand(l, frame)?, self.operand(r, frame)?);
                let n = match op {
                    Bin::Add => a.checked_add(b),
                    Bin::Sub => a.checked_sub(b),
                    Bin::Mul => a.checked_mul(b),
                    Bin::Div => a.checked_div(b),
                    _ => a.checked_rem(b),
                };
                sink(Json::Number(n.ok_or(PathError::Range)?))
            }
            // Predicates are only read where they belong.
            _ => Err(PathError::Type),
        }
    }

    /// A subscript: one number, cut to a whole one.
    fn index(&self, e: &Expr, frame: Frame<'_>) -> Result<i64, PathError> {
        let n = self
            .operand(e, frame)?
            .round_to(0, true)
            .ok_or(PathError::Range)?;
        let n = n.round().ok_or(PathError::Range)?;
        // PostgreSQL takes subscripts as 32-bit numbers.
        i32::try_from(n)
            .map(i64::from)
            .map_err(|_| PathError::Range)
    }

    fn method(&self, m: Method, x: Json, out: &mut Items) -> Result<(), PathError> {
        let number = |n: Decimal| Json::Number(n);
        out.push(match (m, x) {
            (Method::Type, x) => Json::String(x.kind().into()),
            (Method::Size, Json::Array(items)) => number(Decimal::from_int(
                i64::try_from(items.len()).map_err(|_| PathError::Range)?,
            )),
            (Method::Size, _) if !self.strict => number(Decimal::from_int(1)),
            (Method::Size, _) => return Err(PathError::Structural),
            (Method::Double, Json::Number(n)) => number(n),
            (Method::Double, Json::String(s)) => {
                let x = Float::parse(&s).ok_or(PathError::Format)?.get();
                number(value::f64_to_decimal(x).ok_or(PathError::Format)?)
            }
            (Method::Ceiling | Method::Floor, Json::Number(n)) => {
                number(n.whole(m == Method::Ceiling).ok_or(PathError::Range)?)
            }
            (Method::Abs, Json::Number(n)) if n.cmp_value(Decimal::from_int(0)).is_lt() => {
                number(n.checked_neg().ok_or(PathError::Range)?)
            }
            (Method::Abs, Json::Number(n)) => number(n),
            (Method::KeyValue, Json::Object(members)) => {
                let id = self.ids.get();
                self.ids.set(id.saturating_add(1));
                for (k, v) in members {
                    out.push(Json::object(vec![
                        ("id".into(), number(Decimal::from_int(id))),
                        ("key".into(), Json::String(k)),
                        ("value".into(), v),
                    ]));
                }
                return Ok(());
            }
            (Method::String, Json::Number(n)) => Json::String(n.to_string()),
            (Method::String, Json::String(s)) => Json::String(s),
            (Method::String, Json::Bool(b)) => {
                Json::String(if b { "true" } else { "false" }.into())
            }
            (Method::Boolean, Json::Bool(b)) => Json::Bool(b),
            (Method::Boolean, Json::Number(n)) => {
                let whole = n.round_to(0, true).ok_or(PathError::Range)?;
                if whole.cmp_value(n).is_ne() {
                    return Err(PathError::Format);
                }
                Json::Bool(n.cmp_value(Decimal::from_int(0)).is_ne())
            }
            (Method::Boolean, Json::String(s)) => {
                Json::Bool(truth_text(&s).ok_or(PathError::Format)?)
            }
            (Method::BigInt | Method::Integer, x) => {
                let n = match x {
                    Json::Number(n) => n.round().ok_or(PathError::Format)?,
                    Json::String(s) => s.trim().parse::<i64>().map_err(|_| PathError::Format)?,
                    _ => return Err(PathError::Type),
                };
                if m == Method::Integer && i32::try_from(n).is_err() {
                    return Err(PathError::Format);
                }
                number(Decimal::from_int(n))
            }
            (Method::Number | Method::Decimal(_), x) => {
                let n = match x {
                    Json::Number(n) => n,
                    Json::String(s) => Decimal::parse(&s).ok_or(PathError::Format)?,
                    _ => return Err(PathError::Type),
                };
                match m {
                    Method::Decimal(Some((p, s))) => number(fit(n, p, s).ok_or(PathError::Format)?),
                    _ => number(n),
                }
            }
            _ => return Err(PathError::Type),
        });
        Ok(())
    }

    fn truth(&self, e: &Expr, frame: Frame<'_>) -> Truth {
        match e {
            Expr::Binary(Bin::And, l, r) => match self.truth(l, frame) {
                Truth::False => Truth::False,
                a => match self.truth(r, frame) {
                    Truth::True => a,
                    b => b,
                },
            },
            Expr::Binary(Bin::Or, l, r) => match self.truth(l, frame) {
                Truth::True => Truth::True,
                a => match self.truth(r, frame) {
                    Truth::False => a,
                    b => b,
                },
            },
            Expr::Binary(op, l, r) => {
                let Ok(left) = self.unwrapped(l, frame) else {
                    return Truth::Unknown;
                };
                let right = if *op == Bin::StartsWith {
                    match self.items(r, frame).as_deref() {
                        Ok([Json::String(s)]) => vec![Json::String(s.clone())],
                        _ => return Truth::Unknown,
                    }
                } else {
                    match self.unwrapped(r, frame) {
                        Ok(items) => items,
                        Err(_) => return Truth::Unknown,
                    }
                };
                let (mut found, mut error) = (false, false);
                for a in &left {
                    for b in &right {
                        match compare(*op, a, b) {
                            Truth::Unknown if self.strict => return Truth::Unknown,
                            Truth::Unknown => error = true,
                            Truth::True if !self.strict => return Truth::True,
                            Truth::True => found = true,
                            Truth::False => {}
                        }
                    }
                }
                if found {
                    Truth::True
                } else if error {
                    Truth::Unknown
                } else {
                    Truth::False
                }
            }
            Expr::Not(p) => match self.truth(p, frame) {
                Truth::True => Truth::False,
                Truth::False => Truth::True,
                Truth::Unknown => Truth::Unknown,
            },
            Expr::IsUnknown(p) => {
                if self.truth(p, frame) == Truth::Unknown {
                    Truth::True
                } else {
                    Truth::False
                }
            }
            Expr::Exists(e) => match self.exists(e, frame) {
                Ok(false) => Truth::False,
                Ok(true) => Truth::True,
                Err(_) => Truth::Unknown,
            },
            _ => Truth::Unknown,
        }
    }
}

/// Compares two items as a path does: null equals only null; items of other
/// different kinds, and arrays and objects, do not compare.
fn compare(op: Bin, a: &Json, b: &Json) -> Truth {
    let truth = |b: bool| if b { Truth::True } else { Truth::False };
    if op == Bin::StartsWith {
        return match (a, b) {
            (Json::String(a), Json::String(b)) => truth(a.starts_with(b.as_str())),
            _ => Truth::Unknown,
        };
    }
    let o = match (a, b) {
        (Json::Null, Json::Null) => Ordering::Equal,
        (Json::Null, _) | (_, Json::Null) => return truth(op == Bin::Ne),
        (Json::Bool(a), Json::Bool(b)) => a.cmp(b),
        (Json::Number(a), Json::Number(b)) => a.cmp_value(*b),
        (Json::String(a), Json::String(b)) => a.cmp(b),
        _ => return Truth::Unknown,
    };
    truth(match op {
        Bin::Eq => o.is_eq(),
        Bin::Ne => o.is_ne(),
        Bin::Lt => o.is_lt(),
        Bin::Le => o.is_le(),
        Bin::Gt => o.is_gt(),
        _ => o.is_ge(),
    })
}

/// Text as PostgreSQL's `boolean` reads it, without spaces: a prefix of
/// `true`, `false`, `yes`, `no`, `on` or `off` that says which, or `1`
/// or `0`, in any case.
fn truth_text(s: &str) -> Option<bool> {
    let l = s.to_ascii_lowercase();
    let prefix = |w: &str, min: usize| l.len() >= min && w.starts_with(l.as_str());
    if prefix("true", 1) || prefix("yes", 1) || prefix("on", 2) || l == "1" {
        Some(true)
    } else if prefix("false", 1) || prefix("no", 1) || prefix("off", 2) || l == "0" {
        Some(false)
    } else {
        None
    }
}

/// A number rounded to `scale` digits after the point, if it then has at
/// most `precision` digits: PostgreSQL's `numeric(precision, scale)`.
fn fit(n: Decimal, precision: i32, scale: i32) -> Option<Decimal> {
    let r = n.round_to(scale, false)?;
    let whole = precision.checked_sub(scale)?;
    let limit = u8::try_from(whole).ok().filter(|w| *w < value::PRECISION);
    let fits = match limit {
        // Every decimal has fewer than 38 digits before the point.
        None if whole > 0 => true,
        None => r.cmp_value(Decimal::from_int(0)).is_eq(),
        Some(w) => {
            let bound = Decimal::parse(&alloc::format!("1e{w}"))?;
            r.checked_neg()
                .map_or(r, |neg| if neg.cmp_value(r).is_gt() { neg } else { r })
                .cmp_value(bound)
                .is_lt()
        }
    };
    fits.then_some(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(doc: &str, path: &str) -> String {
        let p = Path::parse(path).unwrap_or_else(|at| panic!("{path}: at {at}"));
        let j = Json::parse(doc).unwrap();
        match p.eval(&j, &[("x".into(), Json::Number(Decimal::from_int(2)))]) {
            Ok(items) => Json::Array(items).to_string(),
            Err(e) => alloc::format!("{e:?}"),
        }
    }

    #[test]
    fn finds_what_postgresql_finds() {
        // Each answer is PostgreSQL 17's.
        for (doc, path, want) in [
            (r#"{"a":[1,2,{"b":3}]}"#, "lax $.a.b", "[3]"),
            (r#"{"a":[1,2,{"b":3}]}"#, "$.a[*].b", "[3]"),
            (r#"{"a":[1,2]}"#, "strict $.a.b", "Structural"),
            (r#"{"a":1}"#, "$.A", "[]"),
            (r#"{"a":1}"#, "LAX $.a", "[1]"),
            ("[1,2,3]", "$[last, 0 to 1, 5]", "[3, 1, 2]"),
            ("[1,2,3]", "$[1.7]", "[2]"),
            ("[1,2,3]", "$[-1]", "[]"),
            ("[1,2,3]", "strict $[5]", "Structural"),
            ("[1,2,3]", "$[2 to 1]", "[]"),
            ("3", "$[0]", "[3]"),
            ("3", "$[*]", "[3]"),
            ("3", "$[last]", "[3]"),
            (r#"{"a":1}"#, "$[0]", r#"[{"a": 1}]"#),
            (r#"[1,"a",null,true]"#, "$[*] ? (@ > 1)", "[]"),
            (r#"[1,"a",null,true]"#, "$ ? (@[*] > 0)", "[1]"),
            ("[[1,2],[3]]", "$[*] ? (@ > 2)", "[3]"),
            ("[1,2]", "$ + 1", "Type"),
            ("[1]", "$ + 1", "[2]"),
            (r#"{"a":[2]}"#, "$.a * $.a", "[4]"),
            ("[1,2]", "-$[*]", "[-1, -2]"),
            ("[1,2]", "-$", "[-1, -2]"),
            ("[1,2]", "strict -$", "Type"),
            ("1", "$ / 0", "Range"),
            ("7", "$ / 3", "[2.3333333333333333]"),
            ("7.5", "$ % 2", "[1.5]"),
            ("-7", "$ % 3", "[-1]"),
            ("1", "$ / 3 * 3", "[0.99999999999999999999]"),
            (
                r#"[1,"a",null,true,[1],{}]"#,
                "$[*].type()",
                r#"["number", "string", "null", "boolean", "array", "object"]"#,
            ),
            ("[1,[1,2],{}]", "$[*].size()", "[1, 2, 1]"),
            ("[1,[1,2],{}]", "strict $[*].size()", "Structural"),
            (r#"["x",[1,2]]"#, "$.size()", "[2]"),
            (
                r#"{"type":1,"last":2,"lax":3}"#,
                "$.type + $.last + $.lax",
                "[6]",
            ),
            (r#"{"a b":1}"#, r#"$."a b""#, "[1]"),
            (r#"[{"a":1},{"b":2}]"#, "$.*", "[1, 2]"),
            (
                r#"["abc","b",1,null]"#,
                r#"$[*] ? (@ starts with "a")"#,
                r#"["abc"]"#,
            ),
            (
                r#"[1,null,"a",true,false,[1],{}]"#,
                "$[*] ? (@ == null)",
                "[null]",
            ),
            (
                r#"[1,null,"a",true,false]"#,
                "$[*] ? (@ != null)",
                r#"[1, "a", true, false]"#,
            ),
            ("[true,false]", "$[*] ? (@ > false)", "[true]"),
            (
                r#"["a","B","b","é","ab"]"#,
                r#"$[*] ? (@ > "a")"#,
                r#"["b", "é", "ab"]"#,
            ),
            (
                r#"[{"a":1},{"b":2},{}]"#,
                "$[*] ? (exists(@.a))",
                r#"[{"a": 1}]"#,
            ),
            (r#"[1,"a",3]"#, "$[*] ? ((@ > 1) is unknown)", r#"["a"]"#),
            (r#"[1,"a",3]"#, "$[*] ? (!(@ > 1))", "[1]"),
            (r#"[1,"a",3]"#, "strict $[*] ? (@.x > 1)", "[]"),
            (r#"[1,"a",3]"#, "strict $ ? (@[*] > 1)", "[]"),
            ("[1,3]", "strict $ ? (@[*] > 1)", "[[1, 3]]"),
            ("[1,2]", "$ > 1", "[true]"),
            (r#"[1,"a"]"#, "$[*] > 1", "[null]"),
            (r#"[1,"a"]"#, "strict $[*] > 1", "[null]"),
            ("{}", "exists($.a)", "[false]"),
            ("{}", "$.a == 1", "[false]"),
            ("[1,2]", "$[*] ? (@ == $x)", "[2]"),
            ("[1,2]", "$[*] ? (@ == $y)", "[]"),
            ("[1,2]", "$y", "Variable(\"y\")"),
            (r#""a""#, "$ + 1", "Type"),
            ("[]", "$[last]", "[]"),
            ("[1,2]", "$[last - 1]", "[1]"),
            ("[1,2]", "$[$.size() - 1]", "[2]"),
            ("[[1,2],[3]]", "$[*][last]", "[2, 3]"),
            ("[]", "strict $[last]", "Structural"),
            (r#"{"a":1}"#, r#"$.a ? (@ > 0) . type()"#, r#"["number"]"#),
            ("[1,2]", "($[*] ? (@ > 1)).type()", r#"["number"]"#),
            ("[1,2]", "$[*].a", "[]"),
            (r#"{"a":[[1]]}"#, "$.a.a", "[]"),
            ("[1,2]", "$[0,1 to last,1]", "[1, 2, 2]"),
            ("[1,2]", "$[1 to 0, 0]", "[1]"),
            ("{}", "$.a + 1", "Type"),
            (r#"{"b":1,"a":[2]}"#, "$.keyvalue().key", r#"["a", "b"]"#),
            (
                r#"[1.5,"1.5","1e3",-2.5]"#,
                "$[*].double()",
                "[1.5, 1.5, 1000, -2.5]",
            ),
            (r#"["nan"]"#, "$[*].double()", "Format"),
            ("[1.5,-2.5,2,-0.5]", "$[*].ceiling()", "[2, -2, 2, 0]"),
            ("[1.5,-2.5,2,-0.5]", "$[*].floor()", "[1, -3, 2, -1]"),
            ("[1.5,-2.5,2,-0.0]", "$[*].abs()", "[1.5, 2.5, 2, 0.0]"),
            (
                r#"[1.5,"x",true]"#,
                "$[*].string()",
                r#"["1.5", "x", "true"]"#,
            ),
            (
                r#"[1,0,"true","f","yes",true,2,-1,"tr","ON","Y","of"]"#,
                "$[*].boolean()",
                "[true, false, true, false, true, true, true, true, true, true, true, false]",
            ),
            (r#"[" yes "]"#, "$[*].boolean()", "Format"),
            ("[1.5]", "$[*].boolean()", "Format"),
            (
                r#"[1.5,"12",-2.5,1e2," 12 ","-0"]"#,
                "$[*].bigint()",
                "[2, 12, -3, 100, 12, 0]",
            ),
            (r#"["1.5"]"#, "$[*].bigint()", "Format"),
            (
                r#"[1.5,"12",2.4999,2.5]"#,
                "$[*].integer()",
                "[2, 12, 2, 3]",
            ),
            (r#"["3000000000"]"#, "$[*].integer()", "Format"),
            (
                r#"[1.555,"12.5",3]"#,
                "$[*].decimal(4,2)",
                "[1.56, 12.50, 3.00]",
            ),
            (
                r#"[1.555,"12.50",3,"1e3"," 1e2 ","-0.0"]"#,
                "$[*].number()",
                "[1.555, 12.50, 3, 1000, 100, 0.0]",
            ),
            ("[1.555]", "$[*].decimal(3)", "[2]"),
            ("[1.5, 2]", "$[*].decimal(1,1)", "Format"),
            ("[12.345]", "$[*].decimal(5,-1)", "[10]"),
            ("[12.345]", "$[*].decimal(40, 2)", "[12.35]"),
            (r#"["x"]"#, "$[*] ? (@.number() > 1)", "[]"),
            (
                "[1e2, 100, 1.0e2]",
                "$[*].string()",
                r#"["100", "100", "100"]"#,
            ),
            ("[1.50]", "$[*].ceiling()", "[2]"),
            ("[0.5,-0.5,1.5]", "$[*].bigint()", "[1, -1, 2]"),
            ("[1]", "$[*] ? (@ == 1.0)", "[1]"),
            (r#"["\u00e9"]"#, r#"$[*] ? (@ == "\u00e9")"#, r#"["é"]"#),
            ("[1]", "$.a ? (exists(@))", "[]"),
            (
                r#"[1,"a",3]"#,
                r#"$[*] ? (@ > 1 || @ == "a")"#,
                r#"["a", 3]"#,
            ),
            ("[1,2]", "1 + 2", "[3]"),
            ("[1]", ".5", "[0.5]"),
        ] {
            assert_eq!(run(doc, path), want, "{doc} {path}");
        }
    }

    #[test]
    fn exists_as_postgresql_finds() {
        // PostgreSQL 17's JSON_EXISTS, with UNKNOWN ON ERROR: null is an
        // error.
        let docs = [
            r#"{"a": 1, "b": "x"}"#,
            r#"[1, "a", [true]]"#,
            r#""x""#,
            "3",
            "null",
            "[]",
            "{}",
            r#"[{"a": 2}, null, -1.5]"#,
            r#"["a", 1]"#,
            r#"[1, "a"]"#,
        ];
        for (path, want) in [
            ("lax -$", "ftftffftt t"),
            ("strict -$", "eeeteeeeee"),
            ("$.keyvalue()", "teeeefftee"),
            ("$.keyvalue().value", "teeeefftee"),
            ("$.double()", "etetefeeet"),
            ("$[*].double().type()", "etetefeeet"),
            ("$ + 1", "eeeteeeeee"),
        ] {
            let want: String = want.chars().filter(|c| *c != ' ').collect();
            let got: String = docs
                .iter()
                .map(|d| {
                    let p = Path::parse(path).unwrap();
                    match p.exists(&Json::parse(d).unwrap(), &[]) {
                        Ok(true) => 't',
                        Ok(false) => 'f',
                        Err(_) => 'e',
                    }
                })
                .collect();
            assert_eq!(got, want, "{path}");
        }
    }

    #[test]
    fn prints_as_postgresql_prints() {
        for (path, want) in [
            (
                r#"$.a ? (@ > 1 && @.b.c[*] == "x").keyvalue()"#,
                r#"$."a"?(@ > 1 && @."b"."c"[*] == "x").keyvalue()"#,
            ),
            ("strict $[1 to last, 2]", "strict $[1 to last,2]"),
            (
                r#"$a + -1 * (2 - $."x y")"#,
                r#"($"a" + -1 * (2 - $."x y"))"#,
            ),
            ("-$.a", r#"(-$."a")"#),
            ("((($ > 1))) is unknown", "($ > 1) is unknown"),
            ("!($ > 1)", "!($ > 1)"),
            ("1.5e3", "1500"),
            (".5", "0.5"),
            ("$.decimal(4, 2)", "$.decimal(4,2)"),
            ("$ starts with $x", r#"($ starts with $"x")"#),
            ("(1 + 2).type()", "(1 + 2).type()"),
            ("1 - 2 - 3", "((1 - 2) - 3)"),
            ("1 - (2 - 3)", "(1 - (2 - 3))"),
            ("-(1 + 2)", "(-(1 + 2))"),
            ("-(-1)", "1"),
            ("- -$", "(-(-$))"),
            ("+$", "(+$)"),
            ("(-1).type()", "(-1).type()"),
            (r#""a\\b\n".size()"#, r#""a\\b\n".size()"#),
            ("$[0 to 1]", "$[0 to 1]"),
            ("$.*", "$.*"),
            ("$[*].*", "$[*].*"),
            ("$ ? (!exists(@.a))", r#"$?(!(exists (@."a")))"#),
            (
                "$ ? ((@ > 1) is unknown || @ < 2 && @ > 3)",
                "$?((@ > 1) is unknown || @ < 2 && @ > 3)",
            ),
            (
                "$ ? ((@ > 1 || @ < 2) && @ > 3)",
                "$?((@ > 1 || @ < 2) && @ > 3)",
            ),
            ("$ == 1 || $ == 2", "($ == 1 || $ == 2)"),
            ("$ ? (@ <> 1)", "$?(@ != 1)"),
            ("$.a[last - 1]", r#"$."a"[last - 1]"#),
            ("$.a_b.é", r#"$."a_b"."é""#),
            ("$var_1", r#"$"var_1""#),
            ("0.10", "0.10"),
            ("$[1,2][3]", "$[1,2][3]"),
            (
                "($[1]).a ? (@ > 1) ? (@ < 2)",
                r#"$[1]."a"?(@ > 1)?(@ < 2)"#,
            ),
            ("$ ? (@ == null).a", r#"$?(@ == null)."a""#),
            ("$.type", r#"$."type""#),
            ("$.type().size()", "$.type().size()"),
            ("$.last", r#"$."last""#),
            (" $ . a [ 0 ] . type ( )", r#"$."a"[0].type()"#),
            ("$.decimal(+4, -2)", "$.decimal(4,-2)"),
            ("$.Size()", "$.size()"),
        ] {
            let p = Path::parse(path).unwrap_or_else(|at| panic!("{path}: at {at}"));
            assert_eq!(p.to_string(), want, "{path}");
            assert_eq!(Path::parse(&p.to_string()), Ok(p), "{path}");
        }
    }

    #[test]
    fn refuses_what_postgresql_refuses() {
        for path in [
            "$ ? (TRUE)",
            "$ ? (@ > 1 || @ == \"a\" && true)",
            "$ ? (@ > 1 is unknown)",
            "@",
            "last",
            "$.\"type\"()",
            "$.a.b()",
            "$ ? (@ starts with @)",
            "$.a-b",
            "$.1a",
            "-1.type()",
            "$.**",
            "$ ? (@ like_regex \"a\")",
            "$ ? (@ > 1) is unknown",
            "1 +",
            "$[",
            "\"\\u0000\"",
            "$.decimal(0)",
            "$.size(1)",
            "$ + ($ > 1)",
            "!$",
            "",
        ] {
            assert!(Path::parse(path).is_err(), "{path}");
        }
    }
}
