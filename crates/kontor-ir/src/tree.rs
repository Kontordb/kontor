//! The trees that queries are written as, in both forms: deterministic CBOR
//! (D-84) and text (D-87). Each tree has exactly one binary form.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::IrError;

/// Trees nest at most this deep.
const DEPTH: u32 = 100;

/// CBOR's tag for identifiers.
const NAME: u64 = 39;

/// A query as a tree, before it is checked.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Node {
    /// No value.
    Null,
    /// A truth value.
    Bool(bool),
    /// A number.
    Int(i64),
    /// Text.
    Text(String),
    /// Bytes.
    Bytes(Vec<u8>),
    /// What something is called.
    Name(String),
    /// A list, usually headed by a name.
    List(Vec<Self>),
}

impl Node {
    /// A name.
    pub fn name(s: &str) -> Self {
        Self::Name(s.into())
    }

    /// The binary form.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut Vec<u8>) {
        let len = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
        match self {
            Self::Null => out.push(0xf6),
            Self::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
            Self::Int(n) => match u64::try_from(*n) {
                Ok(n) => head(out, 0, n),
                // -1 - n, which is !n in two's complement.
                Err(_) => head(out, 1, (!*n).unsigned_abs()),
            },
            Self::Bytes(b) => {
                head(out, 2, len(b.len()));
                out.extend_from_slice(b);
            }
            Self::Text(s) => {
                head(out, 3, len(s.len()));
                out.extend_from_slice(s.as_bytes());
            }
            Self::Name(s) => {
                head(out, 6, NAME);
                head(out, 3, len(s.len()));
                out.extend_from_slice(s.as_bytes());
            }
            Self::List(l) => {
                head(out, 4, len(l.len()));
                for n in l {
                    n.write(out);
                }
            }
        }
    }

    /// Reads the binary form. Any other way to write the same tree is refused.
    pub fn decode(bytes: &[u8]) -> Result<Self, IrError> {
        let mut r = Cbor(bytes);
        let n = r.node(DEPTH)?;
        if r.0.is_empty() {
            Ok(n)
        } else {
            Err(IrError::Binary)
        }
    }

    /// Reads the text form.
    pub fn parse(text: &str) -> Result<Self, IrError> {
        let mut r = Text(text);
        let n = r.node(DEPTH)?;
        r.skip();
        if r.0.is_empty() {
            Ok(n)
        } else {
            Err(IrError::Text)
        }
    }
}

/// The shortest head for a major type and its number.
fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let major = major << 5;
    if let Ok(b) = u8::try_from(n) {
        if b < 24 {
            out.push(major | b);
        } else {
            out.extend([major | 24, b]);
        }
    } else if let Ok(n) = u16::try_from(n) {
        out.push(major | 25);
        out.extend(n.to_be_bytes());
    } else if let Ok(n) = u32::try_from(n) {
        out.push(major | 26);
        out.extend(n.to_be_bytes());
    } else {
        out.push(major | 27);
        out.extend(n.to_be_bytes());
    }
}

struct Cbor<'a>(&'a [u8]);

impl<'a> Cbor<'a> {
    fn take(&mut self, n: u64) -> Result<&'a [u8], IrError> {
        let n = usize::try_from(n).map_err(|_| IrError::Binary)?;
        let (a, rest) = self.0.split_at_checked(n).ok_or(IrError::Binary)?;
        self.0 = rest;
        Ok(a)
    }

    fn head(&mut self) -> Result<(u8, u64), IrError> {
        let start = self.0;
        let [first] = *self.take(1)? else {
            return Err(IrError::Binary);
        };
        let (major, small) = (first >> 5, first & 31);
        let n = match small {
            0..24 => u64::from(small),
            24..28 => {
                let more = 1u64 << (small & 3);
                let bytes = self.take(more)?.iter();
                bytes.fold(0, |n, b| n << 8 | u64::from(*b))
            }
            _ => return Err(IrError::Binary),
        };
        let mut shortest = Vec::new();
        head(&mut shortest, major, n);
        // Simple values are not numbers, and have one form each.
        if major != 7 && !start.starts_with(&shortest) {
            return Err(IrError::Binary);
        }
        Ok((major, n))
    }

    fn text(&mut self, n: u64) -> Result<String, IrError> {
        let s = str::from_utf8(self.take(n)?).map_err(|_| IrError::Binary)?;
        Ok(s.into())
    }

    fn node(&mut self, depth: u32) -> Result<Node, IrError> {
        let depth = depth.checked_sub(1).ok_or(IrError::Binary)?;
        let first = self.0.first().copied();
        let (major, n) = self.head()?;
        let int = || i64::try_from(n).map_err(|_| IrError::Binary);
        Ok(match major {
            0 => Node::Int(int()?),
            1 => Node::Int(!int()?),
            2 => Node::Bytes(self.take(n)?.to_vec()),
            3 => Node::Text(self.text(n)?),
            4 => {
                let mut l = Vec::new();
                for _ in 0..n {
                    l.push(self.node(depth)?);
                }
                Node::List(l)
            }
            6 if n == NAME => match self.head()? {
                (3, n) => Node::Name(self.text(n)?),
                _ => return Err(IrError::Binary),
            },
            _ => match first {
                Some(0xf4) => Node::Bool(false),
                Some(0xf5) => Node::Bool(true),
                Some(0xf6) => Node::Null,
                _ => return Err(IrError::Binary),
            },
        })
    }
}

/// Whether `c` can be in a name without quotes.
const fn plain(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            '_' | '.' | '+' | '-' | '*' | '/' | '%' | '<' | '>' | '=' | '$'
        )
}

/// Whether a run of such characters is a name, and not a number or a value.
fn is_name(s: &str) -> bool {
    let digits = s.strip_prefix('-').unwrap_or(s);
    !matches!(s, "" | "null" | "true" | "false")
        && !digits.starts_with(|c: char| c.is_ascii_digit())
        && s.chars().all(plain)
}

fn quoted(f: &mut fmt::Formatter<'_>, quote: char, s: &str) -> fmt::Result {
    write!(f, "{quote}")?;
    for c in s.chars() {
        if c == quote || c == '\\' {
            write!(f, "\\{c}")?;
        } else if c.is_control() {
            write!(f, "\\u{{{:x}}}", u32::from(c))?;
        } else {
            write!(f, "{c}")?;
        }
    }
    write!(f, "{quote}")
}

impl fmt::Display for Node {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("null"),
            Self::Bool(b) => write!(f, "{b}"),
            Self::Int(n) => write!(f, "{n}"),
            Self::Text(s) => quoted(f, '"', s),
            Self::Bytes(b) => {
                f.write_str("#")?;
                b.iter().try_for_each(|b| write!(f, "{b:02x}"))
            }
            Self::Name(s) if is_name(s) => f.write_str(s),
            Self::Name(s) => quoted(f, '|', s),
            Self::List(l) => {
                f.write_str("(")?;
                for (i, n) in l.iter().enumerate() {
                    if i > 0 {
                        f.write_str(" ")?;
                    }
                    write!(f, "{n}")?;
                }
                f.write_str(")")
            }
        }
    }
}

struct Text<'a>(&'a str);

impl Text<'_> {
    fn skip(&mut self) {
        self.0 = self.0.trim_start();
    }

    fn eat(&mut self, c: char) -> bool {
        let rest = self.0.strip_prefix(c);
        self.0 = rest.unwrap_or(self.0);
        rest.is_some()
    }

    fn next(&mut self) -> Result<char, IrError> {
        let mut chars = self.0.chars();
        let c = chars.next().ok_or(IrError::Text)?;
        self.0 = chars.as_str();
        Ok(c)
    }

    fn while_(&mut self, f: impl Fn(char) -> bool) -> &str {
        let rest = self.0.trim_start_matches(f);
        let run = self.0.strip_suffix(rest).unwrap_or("");
        self.0 = rest;
        run
    }

    fn until(&mut self, quote: char) -> Result<String, IrError> {
        let mut out = String::new();
        loop {
            match self.next()? {
                c if c == quote => return Ok(out),
                '\\' => match self.next()? {
                    'u' => {
                        if !self.eat('{') {
                            return Err(IrError::Text);
                        }
                        let n = u32::from_str_radix(self.while_(|c| c.is_ascii_hexdigit()), 16);
                        let c = n.ok().and_then(char::from_u32).ok_or(IrError::Text)?;
                        if !self.eat('}') {
                            return Err(IrError::Text);
                        }
                        out.push(c);
                    }
                    c => out.push(c),
                },
                c => out.push(c),
            }
        }
    }

    fn node(&mut self, depth: u32) -> Result<Node, IrError> {
        let depth = depth.checked_sub(1).ok_or(IrError::Text)?;
        self.skip();
        if self.eat('(') {
            let mut l = Vec::new();
            loop {
                self.skip();
                if self.eat(')') {
                    return Ok(Node::List(l));
                }
                l.push(self.node(depth)?);
            }
        }
        if self.eat('"') {
            return self.until('"').map(Node::Text);
        }
        if self.eat('|') {
            return self.until('|').map(Node::Name);
        }
        if self.eat('#') {
            let hex = self.while_(|c| c.is_ascii_hexdigit()).as_bytes();
            let byte = |b: &[u8]| {
                let s = str::from_utf8(b).ok().filter(|s| s.len() == 2)?;
                u8::from_str_radix(s, 16).ok()
            };
            let bytes: Option<Vec<u8>> = hex.chunks(2).map(byte).collect();
            return bytes.map(Node::Bytes).ok_or(IrError::Text);
        }
        match self.while_(plain) {
            "null" => Ok(Node::Null),
            "true" => Ok(Node::Bool(true)),
            "false" => Ok(Node::Bool(false)),
            s if is_name(s) => Ok(Node::Name(s.into())),
            s => s.parse().map(Node::Int).map_err(|_| IrError::Text),
        }
    }
}
