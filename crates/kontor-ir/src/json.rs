//! JSON values (SQL:2023), kept as PostgreSQL's `jsonb` keeps them: an
//! object's keys are sorted, shorter first, and the last of equal keys
//! counts; numbers are exact decimals that keep their scale. Text is read as
//! RFC 8259 has it.

use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt::{self, Write as _};

use crate::value::{Decimal, ValueError};

/// A JSON value.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Json {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A number: at most 38 digits, as a decimal has.
    Number(Decimal),
    /// A string.
    String(String),
    /// An array.
    Array(Vec<Self>),
    /// An object: its members, by key, shorter keys first.
    Object(Vec<(String, Self)>),
}

/// How deep arrays and objects nest, at most.
pub const DEPTH: u32 = 256;

/// The order in which an object keeps its keys: shorter ones first.
pub fn key_order(a: &str, b: &str) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

impl Json {
    /// Reads JSON text.
    pub fn parse(s: &str) -> Result<Self, ValueError> {
        Self::parse_checked(s).map(|(j, _)| j)
    }

    /// Reads JSON text, and says whether every object in it had each key
    /// once.
    pub fn parse_checked(s: &str) -> Result<(Self, bool), ValueError> {
        let mut r = Reader {
            s: s.as_bytes(),
            at: 0,
            unique: true,
        };
        r.space();
        let v = r.value(DEPTH)?;
        r.space();
        if r.at != r.s.len() {
            return Err(ValueError::Format);
        }
        Ok((v, r.unique))
    }

    /// An object from members in any order: the last of equal keys counts.
    pub fn object(members: Vec<(String, Self)>) -> Self {
        let mut members: Vec<(usize, (String, Self))> = members.into_iter().enumerate().collect();
        members.sort_by(|(i, (a, _)), (j, (b, _))| key_order(a, b).then(j.cmp(i)));
        members.dedup_by(|(_, (a, _)), (_, (b, _))| a == b);
        Self::Object(members.into_iter().map(|(_, m)| m).collect())
    }

    /// Its member `key`, if it is an object that has one.
    pub fn get(&self, key: &str) -> Option<&Self> {
        match self {
            Self::Object(m) => m
                .binary_search_by(|(k, _)| key_order(k, key))
                .ok()
                .and_then(|i| m.get(i))
                .map(|(_, v)| v),
            _ => None,
        }
    }

    /// Its type, as `.type()` in a path and `json_typeof` name it.
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "boolean",
            Self::Number(_) => "number",
            Self::String(_) => "string",
            Self::Array(_) => "array",
            Self::Object(_) => "object",
        }
    }

    /// Whether it is neither an array nor an object.
    pub const fn is_scalar(&self) -> bool {
        !matches!(self, Self::Array(_) | Self::Object(_))
    }

    /// Its rank among kinds, inside arrays and objects.
    const fn rank(&self) -> u8 {
        match self {
            Self::Null => 0,
            Self::String(_) => 1,
            Self::Number(_) => 2,
            Self::Bool(_) => 3,
            Self::Array(_) => 4,
            Self::Object(_) => 5,
        }
    }
}

/// Compares two JSON values as PostgreSQL orders `jsonb`: objects, then
/// arrays, then truth values, numbers, strings and null; more members or
/// items first count, then each in turn. At the top an empty array comes
/// before everything else, as it does there.
pub fn compare(a: &Json, b: &Json) -> Ordering {
    let top = |j: &Json| match j {
        Json::Array(items) if items.is_empty() => 0,
        j if j.is_scalar() => 1,
        Json::Array(_) => 2,
        _ => 3,
    };
    match (a, b) {
        (Json::Array(x), Json::Array(y)) if x.is_empty() || y.is_empty() => x.len().cmp(&y.len()),
        _ if a.is_scalar() != b.is_scalar() => top(a).cmp(&top(b)),
        _ => inner(a, b),
    }
}

fn inner(a: &Json, b: &Json) -> Ordering {
    match (a, b) {
        (Json::Null, Json::Null) => Ordering::Equal,
        (Json::Bool(x), Json::Bool(y)) => x.cmp(y),
        (Json::Number(x), Json::Number(y)) => x.cmp_value(*y),
        (Json::String(x), Json::String(y)) => x.cmp(y),
        (Json::Array(x), Json::Array(y)) => x
            .len()
            .cmp(&y.len())
            .then_with(|| each(x.iter().zip(y), |(x, y)| inner(x, y))),
        (Json::Object(x), Json::Object(y)) => x.len().cmp(&y.len()).then_with(|| {
            each(x.iter().zip(y), |((k, v), (l, w))| {
                k.cmp(l).then_with(|| inner(v, w))
            })
        }),
        _ => a.rank().cmp(&b.rank()),
    }
}

fn each<T>(items: impl Iterator<Item = T>, f: impl Fn(T) -> Ordering) -> Ordering {
    for i in items {
        match f(i) {
            Ordering::Equal => {}
            o => return o,
        }
    }
    Ordering::Equal
}

impl fmt::Display for Json {
    /// As PostgreSQL prints `jsonb`: `{"a": 1, "b": [true, null]}`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("null"),
            Self::Bool(b) => f.write_str(if *b { "true" } else { "false" }),
            Self::Number(d) => write!(f, "{d}"),
            Self::String(s) => quote(f, s),
            Self::Array(items) => {
                f.write_char('[')?;
                for (i, v) in items.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{v}")?;
                }
                f.write_char(']')
            }
            Self::Object(members) => {
                f.write_char('{')?;
                for (i, (k, v)) in members.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    quote(f, k)?;
                    write!(f, ": {v}")?;
                }
                f.write_char('}')
            }
        }
    }
}

/// A JSON string, with the escapes PostgreSQL writes.
pub fn quote(f: &mut impl fmt::Write, s: &str) -> fmt::Result {
    f.write_char('"')?;
    for c in s.chars() {
        match c {
            '"' => f.write_str("\\\"")?,
            '\\' => f.write_str("\\\\")?,
            '\u{8}' => f.write_str("\\b")?,
            '\u{c}' => f.write_str("\\f")?,
            '\n' => f.write_str("\\n")?,
            '\r' => f.write_str("\\r")?,
            '\t' => f.write_str("\\t")?,
            c if u32::from(c) < 0x20 => write!(f, "\\u{:04x}", u32::from(c))?,
            c => f.write_char(c)?,
        }
    }
    f.write_char('"')
}

struct Reader<'a> {
    s: &'a [u8],
    at: usize,
    unique: bool,
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.at).copied()
    }

    fn bump(&mut self) {
        self.at = self.at.saturating_add(1);
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.bump();
        }
    }

    fn eat(&mut self, b: u8) -> bool {
        let hit = self.peek() == Some(b);
        if hit {
            self.bump();
        }
        hit
    }

    fn word(&mut self, w: &str) -> Result<(), ValueError> {
        let end = self.at.saturating_add(w.len());
        if self.s.get(self.at..end) != Some(w.as_bytes()) {
            return Err(ValueError::Format);
        }
        self.at = end;
        Ok(())
    }

    fn value(&mut self, depth: u32) -> Result<Json, ValueError> {
        let f = ValueError::Format;
        Ok(match self.peek().ok_or(f)? {
            b'n' => self.word("null").map(|()| Json::Null)?,
            b't' => self.word("true").map(|()| Json::Bool(true))?,
            b'f' => self.word("false").map(|()| Json::Bool(false))?,
            b'"' => Json::String(self.string()?),
            b'[' => {
                let depth = depth.checked_sub(1).ok_or(ValueError::Range)?;
                self.bump();
                self.space();
                let mut items = Vec::new();
                if !self.eat(b']') {
                    loop {
                        self.space();
                        items.push(self.value(depth)?);
                        self.space();
                        if self.eat(b']') {
                            break;
                        }
                        if !self.eat(b',') {
                            return Err(f);
                        }
                    }
                }
                Json::Array(items)
            }
            b'{' => {
                let depth = depth.checked_sub(1).ok_or(ValueError::Range)?;
                self.bump();
                self.space();
                let mut members = Vec::new();
                if !self.eat(b'}') {
                    loop {
                        self.space();
                        if self.peek() != Some(b'"') {
                            return Err(f);
                        }
                        let k = self.string()?;
                        self.space();
                        if !self.eat(b':') {
                            return Err(f);
                        }
                        self.space();
                        members.push((k, self.value(depth)?));
                        self.space();
                        if self.eat(b'}') {
                            break;
                        }
                        if !self.eat(b',') {
                            return Err(f);
                        }
                    }
                }
                let n = members.len();
                let o = Json::object(members);
                if matches!(&o, Json::Object(m) if m.len() != n) {
                    self.unique = false;
                }
                o
            }
            b'-' | b'0'..=b'9' => Json::Number(self.number()?),
            _ => return Err(f),
        })
    }

    /// A number as RFC 8259 writes it.
    fn number(&mut self) -> Result<Decimal, ValueError> {
        let f = ValueError::Format;
        let start = self.at;
        self.eat(b'-');
        let digits = |r: &mut Self| {
            let from = r.at;
            while matches!(r.peek(), Some(b'0'..=b'9')) {
                r.bump();
            }
            r.at > from
        };
        if self.eat(b'0') {
            if matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(f);
            }
        } else if !digits(self) {
            return Err(f);
        }
        if self.eat(b'.') && !digits(self) {
            return Err(f);
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.bump();
            if !self.eat(b'+') {
                self.eat(b'-');
            }
            if !digits(self) {
                return Err(f);
            }
        }
        let text = self.s.get(start..self.at).ok_or(f)?;
        let text = core::str::from_utf8(text).map_err(|_| f)?;
        Decimal::parse(text).ok_or(ValueError::Range)
    }

    fn hex4(&mut self) -> Result<u32, ValueError> {
        let end = self.at.saturating_add(4);
        let h = self.s.get(self.at..end).ok_or(ValueError::Format)?;
        let h = core::str::from_utf8(h).map_err(|_| ValueError::Format)?;
        if !h.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ValueError::Format);
        }
        self.at = end;
        u32::from_str_radix(h, 16).map_err(|_| ValueError::Format)
    }

    fn string(&mut self) -> Result<String, ValueError> {
        let f = ValueError::Format;
        self.bump();
        let mut out = String::new();
        loop {
            let start = self.at;
            while matches!(self.peek(), Some(b) if b != b'"' && b != b'\\' && b >= 0x20) {
                self.bump();
            }
            let run = self.s.get(start..self.at).ok_or(f)?;
            out.push_str(core::str::from_utf8(run).map_err(|_| f)?);
            match self.peek().ok_or(f)? {
                b'"' => {
                    self.bump();
                    return Ok(out);
                }
                b'\\' => {
                    self.bump();
                    let e = self.peek().ok_or(f)?;
                    self.bump();
                    let c = match e {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let hi = self.hex4()?;
                            let code = if (0xd800..0xdc00).contains(&hi) {
                                self.word("\\u")?;
                                let lo = self.hex4()?;
                                if !(0xdc00..0xe000).contains(&lo) {
                                    return Err(f);
                                }
                                let hi = hi.saturating_sub(0xd800) << 10;
                                0x10000u32
                                    .saturating_add(hi)
                                    .saturating_add(lo.saturating_sub(0xdc00))
                            } else {
                                hi
                            };
                            // As in PostgreSQL, text cannot hold a zero.
                            if code == 0 {
                                return Err(ValueError::Range);
                            }
                            char::from_u32(code).ok_or(f)?
                        }
                        _ => return Err(f),
                    };
                    out.push(c);
                }
                _ => return Err(f),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString as _;

    fn j(s: &str) -> Json {
        Json::parse(s).unwrap()
    }

    #[test]
    fn reads_and_prints_as_jsonb() {
        for (s, out) in [
            ("null", "null"),
            // As PostgreSQL 17 prints them.
            (
                " [1, 2.50 ,-0.5e1,1E2, 1.0e1, 0.000, -0, 1e-3, 1.50e-1] ",
                "[1, 2.50, -5, 100, 10, 0.000, 0, 0.001, 0.150]",
            ),
            (
                r#"{"bb": 1, "a": {"c": [], "b": {}}, "bb": 2}"#,
                r#"{"a": {"b": {}, "c": []}, "bb": 2}"#,
            ),
            (
                r#""a\u00e9\ud83d\ude00\n\"\/""#,
                "\"a\u{e9}\u{1f600}\\n\\\"/\"",
            ),
            (r#""\u001f""#, r#""\u001f""#),
        ] {
            assert_eq!(j(s).to_string(), out, "{s}");
        }
        for bad in [
            "",
            "nul",
            "[1,]",
            "{\"a\" 1}",
            "01",
            "1.",
            "-",
            "\"\\x\"",
            "[1] 2",
            "{1: 2}",
            "\"a\nb\"",
            "'a'",
            "\"\\ud800\"",
        ] {
            assert!(Json::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(Json::parse("\"\\u0000\""), Err(ValueError::Range));
        let deep = "[".repeat(300) + &"]".repeat(300);
        assert_eq!(Json::parse(&deep), Err(ValueError::Range));
        assert!(!Json::parse_checked(r#"{"a": 1, "a": 2}"#).unwrap().1);
        assert!(Json::parse_checked(r#"{"a": {"b": 1}}"#).unwrap().1);
    }

    #[test]
    fn orders_as_jsonb() {
        // From least to greatest, as PostgreSQL 17 sorts them.
        let sorted = [
            "[]",
            "null",
            "\"\"",
            "\"a\"",
            "\"b\"",
            "-1",
            "1.0",
            "2",
            "false",
            "true",
            "[null]",
            "[\"a\"]",
            "[0]",
            "[1]",
            "[true]",
            "[[]]",
            "[{}]",
            "[1, 2]",
            "{}",
            "{\"b\": 1}",
            "{\"a\": 1, \"b\": 1}",
            "{\"a\": 2, \"b\": 1}",
        ];
        for (i, a) in sorted.iter().enumerate() {
            for (k, b) in sorted.iter().enumerate() {
                let (x, y) = (j(a), j(b));
                assert_eq!(compare(&x, &y), i.cmp(&k), "{a} {b}");
            }
        }
        assert_eq!(compare(&j("1.50"), &j("1.5")), Ordering::Equal);
        assert_eq!(j("{\"a\": 1}").get("a"), Some(&j("1")));
    }
}
