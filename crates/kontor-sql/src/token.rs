//! What SQL text is made of.

use alloc::string::String;
use alloc::vec::Vec;

use crate::SqlError;

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Token {
    /// A keyword or a name, in lower case.
    Word(String),
    /// A name in quotes.
    Quoted(String),
    /// A number, without a sign.
    Int(u64),
    Text(String),
    Bytes(Vec<u8>),
    /// `$1`.
    Param(u32),
    Symbol(&'static str),
    End,
}

/// Longer ones first.
const SYMBOLS: &[&str] = &[
    "<>", "!=", "<=", ">=", "||", "(", ")", ",", ".", ";", "+", "-", "*", "/", "%", "<", ">", "=",
];

/// The tokens and where each starts.
pub(crate) fn tokens(sql: &str) -> Result<Vec<(Token, usize)>, SqlError> {
    let mut l = Lexer { sql, rest: sql };
    let mut out = Vec::new();
    loop {
        l.space()?;
        let at = l.at();
        let token = l.token()?;
        let end = token == Token::End;
        out.push((token, at));
        if end {
            return Ok(out);
        }
    }
}

struct Lexer<'a> {
    sql: &'a str,
    rest: &'a str,
}

impl<'a> Lexer<'a> {
    const fn at(&self) -> usize {
        self.sql.len().saturating_sub(self.rest.len())
    }

    const fn error(&self, expected: &'static str) -> SqlError {
        SqlError {
            at: self.at(),
            expected,
        }
    }

    fn space(&mut self) -> Result<(), SqlError> {
        loop {
            self.rest = self.rest.trim_start();
            if self.rest.starts_with("--") {
                self.rest = self.rest.split_once('\n').map_or("", |(_, r)| r);
            } else if let Some(r) = self.rest.strip_prefix("/*") {
                let (_, r) = r.split_once("*/").ok_or(self.error("*/"))?;
                self.rest = r;
            } else {
                return Ok(());
            }
        }
    }

    fn run(&mut self, f: impl Fn(char) -> bool) -> &'a str {
        let rest = self.rest.trim_start_matches(f);
        let run = self.rest.strip_suffix(rest).unwrap_or("");
        self.rest = rest;
        run
    }

    /// Text up to a quote. Two quotes stand for one.
    fn quoted(&mut self, quote: char) -> Result<String, SqlError> {
        let mut out = String::new();
        loop {
            let (text, rest) = self
                .rest
                .split_once(quote)
                .ok_or(self.error("a closing quote"))?;
            out.push_str(text);
            self.rest = rest;
            match rest.strip_prefix(quote) {
                Some(r) => {
                    out.push(quote);
                    self.rest = r;
                }
                None => return Ok(out),
            }
        }
    }

    fn number<T: core::str::FromStr>(&mut self) -> Result<T, SqlError> {
        let e = self.error("a 64-bit number");
        let digits = self.run(|c| c.is_ascii_alphanumeric() || c == '_');
        digits.parse().map_err(|_| e)
    }

    fn token(&mut self) -> Result<Token, SqlError> {
        let Some(first) = self.rest.chars().next() else {
            return Ok(Token::End);
        };
        let hex = self.rest.strip_prefix(['x', 'X']);
        if let Some(r) = hex.and_then(|r| r.strip_prefix('\'')) {
            let e = self.error("pairs of hex digits");
            self.rest = r;
            return unhex(&self.quoted('\'')?).map(Token::Bytes).ok_or(e);
        }
        if first.is_ascii_digit() {
            return self.number().map(Token::Int);
        }
        if first.is_alphabetic() || first == '_' {
            let word = self.run(|c| c.is_alphanumeric() || c == '_');
            return Ok(Token::Word(word.to_lowercase()));
        }
        if let Some(r) = self.rest.strip_prefix('\'') {
            self.rest = r;
            return self.quoted('\'').map(Token::Text);
        }
        if let Some(r) = self.rest.strip_prefix('"') {
            let e = self.error("a name without '.' or '$'");
            self.rest = r;
            let name = self.quoted('"')?;
            let bad = name.is_empty() || name.contains(['.', '$']);
            return if bad { Err(e) } else { Ok(Token::Quoted(name)) };
        }
        if let Some(r) = self.rest.strip_prefix('$') {
            self.rest = r;
            return self.number().map(Token::Param);
        }
        for s in SYMBOLS {
            if let Some(r) = self.rest.strip_prefix(s) {
                self.rest = r;
                return Ok(Token::Symbol(s));
            }
        }
        Err(self.error("SQL"))
    }
}

pub(crate) fn unhex(s: &str) -> Option<Vec<u8>> {
    let byte = |b: &[u8]| {
        let s = str::from_utf8(b).ok()?;
        let hex = s.len() == 2 && s.bytes().all(|b| b.is_ascii_hexdigit());
        u8::from_str_radix(s, 16).ok().filter(|_| hex)
    };
    s.as_bytes().chunks(2).map(byte).collect()
}
