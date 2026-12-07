//! Kontor for other languages (spec doc 17 W12, D-20, D-61).
//!
//! Python, Swift and Kotlin reach Kontor through the UniFFI interface here:
//! [`Domain`], [`Cell`], [`Answer`] and [`KontorError`]. Go reaches it
//! through the C ABI in [`c`], declared in `include/kontor.h`.
//!
//! Both hold a [`kontor::Shared`] domain: it runs on a thread of its own,
//! and any thread may send it statements. Values cross as [`Cell`]s:
//! nulls, booleans, integers, floats, text and bytes. Values of other SQL
//! types come out as their text, and go in as text that SQL casts, as in
//! `CAST($1 AS DATE)`.

#![cfg(any(unix, windows))]

extern crate alloc;

pub mod c;

use alloc::sync::Arc;

use kontor::{Shared, Value};

uniffi::setup_scaffolding!();

/// A value, as it crosses to another language.
#[derive(Clone, PartialEq, Debug, uniffi::Enum)]
pub enum Cell {
    /// SQL `NULL`.
    Null,
    /// A boolean.
    Bool {
        /// The value.
        value: bool,
    },
    /// A 64-bit integer.
    Int {
        /// The value.
        value: i64,
    },
    /// A double-precision float.
    Float {
        /// The value.
        value: f64,
    },
    /// Text, and every value of a type with no cell of its own.
    Text {
        /// The value.
        value: String,
    },
    /// Bytes.
    Bytes {
        /// The value.
        value: Vec<u8>,
    },
}

impl From<Cell> for Value {
    fn from(c: Cell) -> Self {
        match c {
            Cell::Null => Self::Null,
            Cell::Bool { value } => Self::Bool(value),
            Cell::Int { value } => Self::Int(value),
            Cell::Float { value } => Self::Float(kontor_ir::value::Float::new(value)),
            Cell::Text { value } => Self::Text(value),
            Cell::Bytes { value } => Self::Bytes(value),
        }
    }
}

impl From<Value> for Cell {
    fn from(v: Value) -> Self {
        match v {
            Value::Null => Self::Null,
            Value::Bool(value) => Self::Bool { value },
            Value::Int(value) => Self::Int { value },
            Value::Float(f) => Self::Float { value: f.get() },
            Value::Text(value) => Self::Text { value },
            Value::Bytes(value) => Self::Bytes { value },
            v => Self::Text {
                value: kontor_ir::value::to_text(&v).unwrap_or_default(),
            },
        }
    }
}

/// What a statement did.
#[derive(Clone, PartialEq, Debug, uniffi::Record)]
pub struct Answer {
    /// The columns' names.
    pub columns: Vec<String>,
    /// The rows, each with a cell for each column.
    pub rows: Vec<Vec<Cell>>,
    /// How many rows it changed.
    pub changed: u64,
}

impl From<kontor::Answer> for Answer {
    fn from(a: kontor::Answer) -> Self {
        Self {
            columns: a.columns,
            rows: a
                .rows
                .into_iter()
                .map(|r| r.into_iter().map(Cell::from).collect())
                .collect(),
            changed: u64::try_from(a.changed).unwrap_or(u64::MAX),
        }
    }
}

/// Why something failed.
#[derive(Clone, PartialEq, Eq, Debug, uniffi::Error)]
pub enum KontorError {
    /// It failed, for the reason given.
    Failed {
        /// What went wrong, in words. (Not `message`, which Kotlin's
        /// exceptions have already.)
        reason: String,
    },
}

impl core::fmt::Display for KontorError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Failed { reason } => f.write_str(reason),
        }
    }
}

impl core::error::Error for KontorError {}

impl From<kontor::Error> for KontorError {
    fn from(e: kontor::Error) -> Self {
        Self::Failed {
            reason: e.message().to_owned(),
        }
    }
}

/// A device's domain, open on a thread of its own.
#[derive(uniffi::Object)]
pub struct Domain(Shared);

#[uniffi::export]
impl Domain {
    /// Opens the domain of the device in `dir`, which the `kontor` program
    /// set up, as `kontor::Kontor::open` does.
    ///
    /// # Errors
    ///
    /// If there is no device there, or the node or the witness cannot be
    /// trusted.
    #[uniffi::constructor]
    pub fn open(dir: String) -> Result<Arc<Self>, KontorError> {
        Ok(Arc::new(Self(Shared::open(dir)?)))
    }

    /// Runs one statement, with values for its parameters (`$1`, `$2` and
    /// so on).
    ///
    /// # Errors
    ///
    /// Why the statement did nothing.
    pub fn run(&self, sql: String, params: Vec<Cell>) -> Result<Answer, KontorError> {
        let params = params.into_iter().map(Value::from).collect();
        Ok(self.0.run(&sql, params)?.into())
    }

    /// Whether the node could be reached when the domain was opened. If
    /// not, writes wait on the device until it can be.
    ///
    /// # Errors
    ///
    /// If the domain's thread stopped.
    pub fn online(&self) -> Result<bool, KontorError> {
        Ok(self.0.online()?)
    }
}
