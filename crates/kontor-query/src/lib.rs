//! Runs queries on a client (spec doc 05, D-20).
//!
//! A query is planned against the [`Catalog`], which adds the tables' policies
//! (D-79). The plan says which rows to load, and then runs without further
//! reads.

#![no_std]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use kontor_ir::{IrError, Value};

mod catalog;
mod eval;
mod fold;
mod func;
mod graph;
mod json;
pub mod page;
mod plan;
mod row;

pub use catalog::{
    Bound, Catalog, Chunks, FunctionInfo, IndexInfo, IndexKey, Place, RefInfo, Sealing, TableInfo,
    VectorIndex, instant,
};
pub use func::measure;
pub use plan::{Change, Near, Plan, Scan, Target};
pub use row::{index_entry, index_key, index_target, index_values, key, read_row, write_row};

/// A row's values.
pub type Row = Vec<Value>;

/// Why a statement cannot run.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum QueryError {
    /// Nothing has this name.
    Unknown(String),
    /// Several things have this name.
    Ambiguous(String),
    /// Something with this name exists already.
    Exists(String),
    /// A value has the wrong type, or a function the wrong arguments.
    Type,
    /// A number is out of range.
    Range,
    /// There is no value for this parameter.
    Param(u32),
    /// A column that needs a value has none.
    Null(String),
    /// A check failed.
    Check,
    /// A policy forbids it.
    Forbidden,
    /// A query has more than one row or column where one value is needed, or
    /// rows that do not match.
    Shape,
    /// It nests too deeply.
    Depth,
    /// The stored form of something is malformed.
    Corrupt,
    /// Text is not in the form a type needs.
    Format,
    /// Something else needs this: a view, a foreign key or an index.
    InUse(String),
    /// The table is being resealed, so its rows and their layout cannot
    /// change until that is done (D-81).
    Resealing(String),
    /// A constraint would span partitions, which no transaction can check.
    Partitioned(String),
    /// A foreign key has no row to refer to, or a row that is referred to
    /// would go: the constraint's table.
    Foreign(String),
    /// A conflict that `ON CONFLICT` cannot resolve: it would change a row
    /// twice, or another constraint conflicts.
    Conflict,
    /// An extension's function failed, or cannot run: why (D-34).
    Extension(String),
}

/// A function that an extension computes, as a client runs it (D-34).
pub trait Udf {
    /// Its value for these arguments, or why there is none.
    ///
    /// # Errors
    ///
    /// Why the extension gave no value.
    fn call(&self, args: &[Value]) -> Result<Value, String>;
}

impl fmt::Display for QueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl core::error::Error for QueryError {}

impl From<kontor_ir::value::ValueError> for QueryError {
    fn from(e: kontor_ir::value::ValueError) -> Self {
        match e {
            kontor_ir::value::ValueError::Type => Self::Type,
            kontor_ir::value::ValueError::Range => Self::Range,
            kontor_ir::value::ValueError::Format => Self::Format,
        }
    }
}

impl From<IrError> for QueryError {
    fn from(_: IrError) -> Self {
        Self::Corrupt
    }
}
