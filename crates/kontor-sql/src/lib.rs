//! Kontor's SQL: a strict subset of SQL:2023 for key-value and relational use
//! (spec doc 05, D-59, D-199), compiled to the query representation.
//!
//! What it does not support is refused, never ignored.

#![no_std]

extern crate alloc;

use core::fmt;

use kontor_ir::Statement;

mod parse;
mod token;

/// Why text is not a statement.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SqlError {
    /// Where, in bytes from the start.
    pub at: usize,
    /// What could have been there.
    pub expected: &'static str,
}

impl fmt::Display for SqlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "expected {} at byte {}", self.expected, self.at)
    }
}

impl core::error::Error for SqlError {}

/// Compiles one statement.
pub fn parse(sql: &str) -> Result<Statement, SqlError> {
    let mut p = parse::Parser::new(sql)?;
    let s = p.statement()?;
    p.end()?;
    // Long chains of operators nest too, so this is the only reliable limit.
    Statement::decode(&s.encode()).map_err(|_| SqlError {
        at: 0,
        expected: "a statement that nests less",
    })
}
