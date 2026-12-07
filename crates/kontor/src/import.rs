//! What `kontor import` reads: CSV, and values written as text.
//!
//! CSV follows RFC 4180, as PostgreSQL's `COPY ... CSV` and most tools write
//! it. A field that is empty and not quoted is null, as is `\N`, which MySQL
//! writes for null. A quoted empty field is empty text.

use std::io::BufRead;

use kontor_ir::{Type, Value};

/// A field: `None` is null.
pub type Field = Option<String>;

/// Why a file cannot be imported.
#[derive(Debug)]
pub enum ImportError {
    /// The file could not be read.
    Io(std::io::Error),
    /// The record that starts on this line is not CSV.
    Csv(u64, &'static str),
}

impl core::fmt::Display for ImportError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Csv(line, why) => write!(f, "line {line}: {why}"),
        }
    }
}

impl core::error::Error for ImportError {}

impl From<std::io::Error> for ImportError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Reads CSV records, one at a time.
pub struct Csv<R> {
    input: R,
    /// The lines read so far.
    line: u64,
}

impl<R: BufRead> Csv<R> {
    /// Reads from `input`.
    pub const fn new(input: R) -> Self {
        Self { input, line: 0 }
    }

    /// The line on which the last record ended.
    pub const fn line(&self) -> u64 {
        self.line
    }

    /// Reads a line into `buf`; false at the end.
    fn read(&mut self, buf: &mut String) -> Result<bool, ImportError> {
        buf.clear();
        let more = self.input.read_line(buf)? > 0;
        if more {
            self.line = self.line.saturating_add(1);
        }
        Ok(more)
    }

    /// The next record, skipping blank lines; `None` at the end.
    pub fn record(&mut self) -> Result<Option<Vec<Field>>, ImportError> {
        let mut line = String::new();
        loop {
            if !self.read(&mut line)? {
                return Ok(None);
            }
            if !line.trim_end_matches(['\r', '\n']).is_empty() {
                break;
            }
        }
        if self.line == 1 {
            line = line.trim_start_matches('\u{feff}').to_owned();
        }
        let start = self.line;
        let (mut fields, mut field) = (Vec::new(), String::new());
        // Whether the field began with a quote, and whether one is open.
        let (mut quoted, mut inside) = (false, false);
        loop {
            let mut chars = line.chars().peekable();
            while let Some(c) = chars.next() {
                if inside {
                    if c != '"' {
                        field.push(c);
                    } else if chars.next_if_eq(&'"').is_some() {
                        field.push('"');
                    } else {
                        inside = false;
                    }
                    continue;
                }
                match c {
                    ',' => {
                        fields.push(finish(&mut field, quoted));
                        quoted = false;
                    }
                    '\n' => {}
                    '\r' if chars.peek() == Some(&'\n') => {}
                    '"' if field.is_empty() && !quoted => (quoted, inside) = (true, true),
                    '"' => return Err(ImportError::Csv(start, "a quote inside a field")),
                    _ if quoted => {
                        return Err(ImportError::Csv(start, "text after a closing quote"));
                    }
                    c => field.push(c),
                }
            }
            if !inside {
                break;
            }
            if !self.read(&mut line)? {
                return Err(ImportError::Csv(start, "a quote that is never closed"));
            }
        }
        fields.push(finish(&mut field, quoted));
        Ok(Some(fields))
    }
}

fn finish(field: &mut String, quoted: bool) -> Field {
    let s = core::mem::take(field);
    (quoted || !(s.is_empty() || s == "\\N")).then_some(s)
}

/// A field's value in a column of type `ty`.
///
/// Integers are decimal. Truth values are `true`, `t`, `yes`, `y` or `1`, and
/// their opposites. Bytes are hexadecimal digits, after `\x` (PostgreSQL) or
/// `0x` if there is one. UUIDs are 32 hexadecimal digits, with or without
/// hyphens. Other types take what `CAST` from text takes.
pub fn value(field: Option<&str>, ty: &Type) -> Result<Value, String> {
    let Some(s) = field else {
        return Ok(Value::Null);
    };
    let bad = || format!("not {ty}: {s}");
    Ok(match ty {
        Type::Text => Value::Text(s.to_owned()),
        Type::Int => Value::Int(s.trim().parse().map_err(|_| bad())?),
        Type::Bool => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "t" | "yes" | "y" | "1" => Value::Bool(true),
            "false" | "f" | "no" | "n" | "0" => Value::Bool(false),
            _ => return Err(bad()),
        },
        Type::Bytes => {
            let s = s.trim();
            let digits = s.strip_prefix("\\x").or_else(|| s.strip_prefix("0x"));
            Value::Bytes(unhex(digits.unwrap_or(s)).ok_or_else(bad)?)
        }
        Type::Uuid => {
            let digits: String = s.trim().chars().filter(|&c| c != '-').collect();
            let bytes = unhex(&digits).filter(|b| b.len() == 16);
            Value::Bytes(bytes.ok_or_else(bad)?)
        }
        _ => kontor_ir::value::parse(s, ty).map_err(|_| bad())?,
    })
}

/// A value as SQLite's `quote()` writes it, in a column of type `ty`.
///
/// SQLite does not hold its columns to their types, so text is read as
/// [`value`] reads a field, and an integer can be a truth value or text.
pub fn sqlite(literal: &str, ty: &Type) -> Result<Value, String> {
    if literal == "NULL" {
        return Ok(Value::Null);
    }
    if let Some(text) = literal
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        return value(Some(&text.replace("''", "'")), ty);
    }
    let blob = literal
        .strip_prefix("X'")
        .and_then(|s| s.strip_suffix('\''));
    if let Some(digits) = blob {
        let bytes = unhex(digits).ok_or_else(|| format!("not a blob: {literal}"))?;
        return match ty {
            Type::Bytes => Ok(Value::Bytes(bytes)),
            Type::Uuid if bytes.len() == 16 => Ok(Value::Bytes(bytes)),
            _ => Err(format!("a blob is not {ty}")),
        };
    }
    value(Some(literal), ty)
}

/// Hexadecimal digits as bytes.
pub(crate) fn unhex(s: &str) -> Option<Vec<u8>> {
    let digits: Vec<u8> = s
        .chars()
        .map(|c| c.to_digit(16).and_then(|d| u8::try_from(d).ok()))
        .collect::<Option<_>>()?;
    let (pairs, rest) = digits.as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|&[hi, lo]| hi.checked_mul(16)?.checked_add(lo))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(text: &str) -> Result<Vec<Vec<Field>>, String> {
        let mut csv = Csv::new(text.as_bytes());
        let mut out = Vec::new();
        while let Some(r) = csv.record().map_err(|e| e.to_string())? {
            out.push(r);
        }
        Ok(out)
    }

    fn some(s: &str) -> Field {
        Some(s.to_owned())
    }

    #[test]
    fn csv_is_read() {
        let text = "\u{feff}id,note\r\n1,\"a, \"\"b\"\"\"\r\n\n2,\"two\nlines\"\n3,\n4,\"\"\n5,\\N";
        assert_eq!(
            all(text).unwrap(),
            [
                vec![some("id"), some("note")],
                vec![some("1"), some("a, \"b\"")],
                vec![some("2"), some("two\nlines")],
                vec![some("3"), None],
                vec![some("4"), some("")],
                vec![some("5"), None],
            ]
        );
    }

    #[test]
    fn broken_csv_is_refused_with_its_line() {
        assert_eq!(
            all("a\n\"b\n").unwrap_err(),
            "line 2: a quote that is never closed"
        );
        assert_eq!(all("a\"b\n").unwrap_err(), "line 1: a quote inside a field");
        assert_eq!(
            all("\"a\"b\n").unwrap_err(),
            "line 1: text after a closing quote"
        );
    }

    #[test]
    fn fields_are_read_by_type() {
        let ok = [
            (Some(" 42 "), Type::Int, Value::Int(42)),
            (Some("T"), Type::Bool, Value::Bool(true)),
            (Some("0"), Type::Bool, Value::Bool(false)),
            (Some("\\x00fF"), Type::Bytes, Value::Bytes(vec![0, 255])),
            (Some(""), Type::Bytes, Value::Bytes(vec![])),
            (None, Type::Int, Value::Null),
            (Some(" x "), Type::Text, Value::Text(" x ".into())),
        ];
        for (field, ty, want) in ok {
            assert_eq!(value(field, &ty), Ok(want), "{field:?}");
        }
        let uuid = value(Some("00010203-0405-0607-0809-0a0b0c0d0e0f"), &Type::Uuid);
        assert_eq!(uuid, Ok(Value::Bytes((0..16).collect())));
        for (field, ty) in [
            ("1.5", Type::Int),
            ("maybe", Type::Bool),
            ("abc", Type::Bytes),
            ("0011", Type::Uuid),
        ] {
            assert!(value(Some(field), &ty).is_err(), "{field}");
        }
    }

    #[test]
    fn sqlite_literals_are_read() {
        let ok = [
            ("NULL", Type::Text, Value::Null),
            ("'it''s'", Type::Text, Value::Text("it's".into())),
            ("'7'", Type::Int, Value::Int(7)),
            ("7", Type::Text, Value::Text("7".into())),
            ("1", Type::Bool, Value::Bool(true)),
            ("X'0aFF'", Type::Bytes, Value::Bytes(vec![10, 255])),
            (
                "X'000102030405060708090A0B0C0D0E0F'",
                Type::Uuid,
                Value::Bytes((0..16).collect()),
            ),
        ];
        for (literal, ty, want) in ok {
            assert_eq!(sqlite(literal, &ty), Ok(want), "{literal}");
        }
        assert!(sqlite("1.5", &Type::Int).is_err());
        assert!(sqlite("X'00'", &Type::Text).is_err());
    }
}
