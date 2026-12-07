//! The C ABI (D-20), for Go through cgo, declared in `include/kontor.h`.
//!
//! It follows SQLite's shape. `kontor_open` gives a handle, which any
//! thread may use and `kontor_close` frees. Parameters are bound into a
//! `kontor_params`, one after another, and `kontor_run` gives a
//! `kontor_answer`, read cell by cell, that `kontor_answer_free` frees. A
//! failing call returns null, or a negative number, and stores its reason
//! in `*error` if `error` is not null; `kontor_string_free` frees it.
//!
//! Text crosses as UTF-8 with a length, and comes out with a terminating
//! NUL too. Every pointer that a call returns stays valid until the object
//! it came from is freed.

#![expect(
    unsafe_code,
    reason = "the C ABI takes raw pointers from C (UNSAFE.md)"
)]

use alloc::ffi::CString;
use core::ffi::{CStr, c_char, c_int};
use core::ptr;

use kontor::{Shared, Value};

use crate::Cell;

/// An open domain.
pub struct Kontor(Shared);

/// Values for a statement's parameters.
#[derive(Default)]
pub struct Params(Vec<Value>);

/// A cell of an answer, as C reads it.
enum Out {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    /// With a NUL after it, which the length leaves out.
    Text(Vec<u8>),
    Bytes(Vec<u8>),
}

/// What a statement did, as C reads it.
pub struct Answer {
    columns: Vec<CString>,
    rows: Vec<Vec<Out>>,
    changed: u64,
}

/// `kontor_answer_type`: no such cell.
pub const KONTOR_NONE: c_int = -1;
/// `kontor_answer_type`: SQL `NULL`.
pub const KONTOR_NULL: c_int = 0;
/// `kontor_answer_type`: a boolean.
pub const KONTOR_BOOL: c_int = 1;
/// `kontor_answer_type`: an integer.
pub const KONTOR_INT: c_int = 2;
/// `kontor_answer_type`: a float.
pub const KONTOR_FLOAT: c_int = 3;
/// `kontor_answer_type`: text, or a value of a type with no cell of its own.
pub const KONTOR_TEXT: c_int = 4;
/// `kontor_answer_type`: bytes.
pub const KONTOR_BYTES: c_int = 5;

impl From<kontor::Answer> for Answer {
    fn from(a: kontor::Answer) -> Self {
        let out = |v: Value| match Cell::from(v) {
            Cell::Null => Out::Null,
            Cell::Bool { value } => Out::Bool(value),
            Cell::Int { value } => Out::Int(value),
            Cell::Float { value } => Out::Float(value),
            Cell::Text { value } => {
                let mut b = value.into_bytes();
                b.push(0);
                Out::Text(b)
            }
            Cell::Bytes { value } => Out::Bytes(value),
        };
        Self {
            columns: a.columns.into_iter().map(c_string).collect(),
            rows: a
                .rows
                .into_iter()
                .map(|r| r.into_iter().map(out).collect())
                .collect(),
            changed: u64::try_from(a.changed).unwrap_or(u64::MAX),
        }
    }
}

impl Answer {
    fn cell(&self, row: usize, column: usize) -> Option<&Out> {
        self.rows.get(row)?.get(column)
    }
}

/// `s` for C: a NUL inside it ends it. Only column names and reasons are
/// passed so; cells carry their length.
fn c_string(s: String) -> CString {
    let mut b = s.into_bytes();
    if let Some(at) = b.iter().position(|&c| c == 0) {
        b.truncate(at);
    }
    CString::new(b).unwrap_or_default()
}

/// Stores why a call failed in `*error`, if `error` is not null.
///
/// # Safety
///
/// `error` is null or valid for a write of a pointer.
unsafe fn fail(error: *mut *mut c_char, why: &str) {
    if !error.is_null() {
        // SAFETY: the caller guarantees that a non-null `error` is writable.
        unsafe { error.write(c_string(why.to_owned()).into_raw()) };
    }
}

/// The text at `s`, if it is UTF-8.
///
/// # Safety
///
/// `s` is null or points to a NUL-terminated string that outlives `'a`.
unsafe fn text<'a>(s: *const c_char) -> Option<&'a str> {
    if s.is_null() {
        return None;
    }
    // SAFETY: the caller guarantees a NUL-terminated string.
    unsafe { CStr::from_ptr(s) }.to_str().ok()
}

/// The `len` bytes at `at`.
///
/// # Safety
///
/// `at` is null only if `len` is 0; otherwise it points to `len` readable
/// bytes.
unsafe fn bytes<'a>(at: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if at.is_null() {
        return None;
    }
    // SAFETY: the caller guarantees `len` readable bytes at `at`.
    Some(unsafe { core::slice::from_raw_parts(at, len) })
}

/// Opens the domain of the device in the directory `dir`. Returns null if
/// it cannot.
///
/// # Safety
///
/// `dir` is a NUL-terminated string, and `error` is null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kontor_open(dir: *const c_char, error: *mut *mut c_char) -> *mut Kontor {
    // SAFETY: the caller's guarantees.
    let Some(dir) = (unsafe { text(dir) }) else {
        // SAFETY: as above.
        unsafe { fail(error, "the directory is not UTF-8") };
        return ptr::null_mut();
    };
    match Shared::open(dir) {
        Ok(k) => Box::into_raw(Box::new(Kontor(k))),
        Err(e) => {
            // SAFETY: as above.
            unsafe { fail(error, e.message()) };
            ptr::null_mut()
        }
    }
}

/// Closes a domain that `kontor_open` opened. Null does nothing.
///
/// # Safety
///
/// `k` is null or came from `kontor_open` and was not closed, and no other
/// call is using it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kontor_close(k: *mut Kontor) {
    if !k.is_null() {
        // SAFETY: the caller guarantees it came from `Box::into_raw`, once.
        drop(unsafe { Box::from_raw(k) });
    }
}

/// 1 if the node could be reached when the domain was opened, 0 if not,
/// and -1 if the domain's thread stopped.
///
/// # Safety
///
/// `k` came from `kontor_open` and was not closed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kontor_online(k: *const Kontor) -> c_int {
    // SAFETY: the caller guarantees a live handle; `Shared` may be used from
    // any thread.
    let Some(k) = (unsafe { k.as_ref() }) else {
        return -1;
    };
    match k.0.online() {
        Ok(true) => 1,
        Ok(false) => 0,
        Err(_) => -1,
    }
}

/// Runs one statement, with the values in `params` (which may be null) for
/// its parameters. Returns null if it failed.
///
/// # Safety
///
/// `k` came from `kontor_open` and was not closed; `sql` is a
/// NUL-terminated string; `params` is null or came from
/// `kontor_params_new` and was not freed, and no other call is using it;
/// `error` is null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kontor_run(
    k: *const Kontor,
    sql: *const c_char,
    params: *const Params,
    error: *mut *mut c_char,
) -> *mut Answer {
    // SAFETY: the caller's guarantees.
    let (k, sql) = unsafe { (k.as_ref(), text(sql)) };
    let (Some(k), Some(sql)) = (k, sql) else {
        // SAFETY: as above.
        unsafe { fail(error, "no domain, or the statement is not UTF-8") };
        return ptr::null_mut();
    };
    // SAFETY: as above.
    let params = unsafe { params.as_ref() }.map(|p| p.0.clone());
    match k.0.run(sql, params.unwrap_or_default()) {
        Ok(a) => Box::into_raw(Box::new(Answer::from(a))),
        Err(e) => {
            // SAFETY: as above.
            unsafe { fail(error, e.message()) };
            ptr::null_mut()
        }
    }
}

/// Frees a string that a call stored in `*error`. Null does nothing.
///
/// # Safety
///
/// `s` is null or came from a call here, and was not freed, and no other
/// call is using it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kontor_string_free(s: *mut c_char) {
    if !s.is_null() {
        // SAFETY: the caller guarantees it came from `CString::into_raw`.
        drop(unsafe { CString::from_raw(s) });
    }
}

/// No values yet.
#[unsafe(no_mangle)]
pub extern "C" fn kontor_params_new() -> *mut Params {
    Box::into_raw(Box::default())
}

/// Frees what `kontor_params_new` made. Null does nothing.
///
/// # Safety
///
/// `p` is null or came from `kontor_params_new` and was not freed, and no
/// other call is using it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kontor_params_free(p: *mut Params) {
    if !p.is_null() {
        // SAFETY: the caller guarantees it came from `Box::into_raw`, once.
        drop(unsafe { Box::from_raw(p) });
    }
}

/// Adds `v` as the next value; 0 if it was added, -1 if not.
///
/// # Safety
///
/// `p` is null or came from `kontor_params_new` and was not freed, and no
/// other call is using it.
unsafe fn bind(p: *mut Params, v: Option<Value>) -> c_int {
    // SAFETY: the caller's guarantees.
    match (unsafe { p.as_mut() }, v) {
        (Some(p), Some(v)) => {
            p.0.push(v);
            0
        }
        _ => -1,
    }
}

/// Adds `NULL`.
///
/// # Safety
///
/// As `kontor_params_free`, and no other call is using `p`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kontor_params_null(p: *mut Params) -> c_int {
    // SAFETY: the caller's guarantees.
    unsafe { bind(p, Some(Value::Null)) }
}

/// Adds a boolean: false if `v` is 0, true otherwise.
///
/// # Safety
///
/// As `kontor_params_null`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kontor_params_bool(p: *mut Params, v: c_int) -> c_int {
    // SAFETY: the caller's guarantees.
    unsafe { bind(p, Some(Value::Bool(v != 0))) }
}

/// Adds an integer.
///
/// # Safety
///
/// As `kontor_params_null`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kontor_params_int(p: *mut Params, v: i64) -> c_int {
    // SAFETY: the caller's guarantees.
    unsafe { bind(p, Some(Value::Int(v))) }
}

/// Adds a float.
///
/// # Safety
///
/// As `kontor_params_null`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kontor_params_float(p: *mut Params, v: f64) -> c_int {
    let v = Cell::Float { value: v }.into();
    // SAFETY: the caller's guarantees.
    unsafe { bind(p, Some(v)) }
}

/// Adds the `len` bytes at `at` as text; -1 if they are not UTF-8.
///
/// # Safety
///
/// As `kontor_params_null`, and `at` points to `len` readable bytes (or is
/// null, with `len` 0).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kontor_params_text(p: *mut Params, at: *const u8, len: usize) -> c_int {
    // SAFETY: the caller's guarantees.
    let b = unsafe { bytes(at, len) };
    let v = b
        .and_then(|b| str::from_utf8(b).ok())
        .map(|s| Value::Text(s.to_owned()));
    // SAFETY: as above.
    unsafe { bind(p, v) }
}

/// Adds the `len` bytes at `at` as bytes.
///
/// # Safety
///
/// As `kontor_params_text`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kontor_params_bytes(p: *mut Params, at: *const u8, len: usize) -> c_int {
    // SAFETY: the caller's guarantees.
    let v = unsafe { bytes(at, len) }.map(|b| Value::Bytes(b.to_vec()));
    // SAFETY: as above.
    unsafe { bind(p, v) }
}

/// Frees an answer. Null does nothing.
///
/// # Safety
///
/// `a` is null or came from `kontor_run` and was not freed, and no other
/// call is using it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kontor_answer_free(a: *mut Answer) {
    if !a.is_null() {
        // SAFETY: the caller guarantees it came from `Box::into_raw`, once.
        drop(unsafe { Box::from_raw(a) });
    }
}

/// How many columns the answer has.
///
/// # Safety
///
/// `a` came from `kontor_run` and was not freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kontor_answer_columns(a: *const Answer) -> usize {
    // SAFETY: the caller's guarantees.
    unsafe { a.as_ref() }.map_or(0, |a| a.columns.len())
}

/// The name of column `i`, or null if there is none.
///
/// # Safety
///
/// As `kontor_answer_columns`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kontor_answer_column(a: *const Answer, i: usize) -> *const c_char {
    // SAFETY: the caller's guarantees.
    let name = unsafe { a.as_ref() }.and_then(|a| a.columns.get(i));
    name.map_or(ptr::null(), |n| n.as_ptr())
}

/// How many rows the answer has.
///
/// # Safety
///
/// As `kontor_answer_columns`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kontor_answer_rows(a: *const Answer) -> usize {
    // SAFETY: the caller's guarantees.
    unsafe { a.as_ref() }.map_or(0, |a| a.rows.len())
}

/// How many rows the statement changed.
///
/// # Safety
///
/// As `kontor_answer_columns`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kontor_answer_changed(a: *const Answer) -> u64 {
    // SAFETY: the caller's guarantees.
    unsafe { a.as_ref() }.map_or(0, |a| a.changed)
}

/// The cell at `row` and `column`, if there is one.
///
/// # Safety
///
/// As `kontor_answer_columns`, for as long as `'a`.
unsafe fn cell<'a>(a: *const Answer, row: usize, column: usize) -> Option<&'a Out> {
    // SAFETY: the caller's guarantees.
    unsafe { a.as_ref() }?.cell(row, column)
}

/// The type of a cell: `KONTOR_NULL`, `KONTOR_BOOL`, `KONTOR_INT`,
/// `KONTOR_FLOAT`, `KONTOR_TEXT` or `KONTOR_BYTES`, or `KONTOR_NONE` if
/// there is no such cell.
///
/// # Safety
///
/// As `kontor_answer_columns`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kontor_answer_type(a: *const Answer, row: usize, column: usize) -> c_int {
    // SAFETY: the caller's guarantees.
    match unsafe { cell(a, row, column) } {
        None => KONTOR_NONE,
        Some(Out::Null) => KONTOR_NULL,
        Some(Out::Bool(_)) => KONTOR_BOOL,
        Some(Out::Int(_)) => KONTOR_INT,
        Some(Out::Float(_)) => KONTOR_FLOAT,
        Some(Out::Text(_)) => KONTOR_TEXT,
        Some(Out::Bytes(_)) => KONTOR_BYTES,
    }
}

/// A boolean cell as 1 or 0; any other cell is 0.
///
/// # Safety
///
/// As `kontor_answer_columns`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kontor_answer_bool(a: *const Answer, row: usize, column: usize) -> c_int {
    // SAFETY: the caller's guarantees.
    match unsafe { cell(a, row, column) } {
        Some(Out::Bool(true)) => 1,
        _ => 0,
    }
}

/// An integer cell; any other cell is 0.
///
/// # Safety
///
/// As `kontor_answer_columns`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kontor_answer_int(a: *const Answer, row: usize, column: usize) -> i64 {
    // SAFETY: the caller's guarantees.
    match unsafe { cell(a, row, column) } {
        Some(Out::Int(n)) => *n,
        _ => 0,
    }
}

/// A float cell; any other cell is 0.
///
/// # Safety
///
/// As `kontor_answer_columns`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kontor_answer_float(a: *const Answer, row: usize, column: usize) -> f64 {
    // SAFETY: the caller's guarantees.
    match unsafe { cell(a, row, column) } {
        Some(Out::Float(x)) => *x,
        _ => 0.0,
    }
}

/// A text or bytes cell: where its bytes are, with their number in `*len`
/// if `len` is not null. Text ends with a NUL, which `*len` leaves out.
/// Empty bytes give a pointer that is not null but must not be read, and
/// 0. Any other cell gives null and 0.
///
/// # Safety
///
/// As `kontor_answer_columns`, and `len` is null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kontor_answer_bytes(
    a: *const Answer,
    row: usize,
    column: usize,
    len: *mut usize,
) -> *const u8 {
    // SAFETY: the caller's guarantees.
    let (at, n) = match unsafe { cell(a, row, column) } {
        Some(Out::Text(b)) => (b.as_ptr(), b.len().saturating_sub(1)),
        Some(Out::Bytes(b)) => (b.as_ptr(), b.len()),
        _ => (ptr::null(), 0),
    };
    if !len.is_null() {
        // SAFETY: the caller guarantees that a non-null `len` is writable.
        unsafe { len.write(n) };
    }
    at
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_are_read_cell_by_cell() {
        let a = kontor::Answer {
            columns: vec!["a".into(), "b\0c".into()],
            rows: vec![
                vec![Value::Int(-7), Value::Text("hé".into())],
                vec![Value::Null, Value::Bytes(vec![0, 1, 2])],
                vec![Value::Bool(true), Cell::Float { value: 1.5 }.into()],
                vec![Value::Date(0), Value::Text(String::new())],
            ],
            changed: 3,
        };
        let a = Box::into_raw(Box::new(Answer::from(a)));
        let mut len = 99;
        // SAFETY: `a` is live until it is freed at the end.
        unsafe {
            assert_eq!(kontor_answer_columns(a), 2);
            assert_eq!(CStr::from_ptr(kontor_answer_column(a, 1)), c"b");
            assert!(kontor_answer_column(a, 2).is_null());
            assert_eq!(kontor_answer_rows(a), 4);
            assert_eq!(kontor_answer_changed(a), 3);
            assert_eq!(kontor_answer_type(a, 0, 0), KONTOR_INT);
            assert_eq!(kontor_answer_int(a, 0, 0), -7);
            assert_eq!(kontor_answer_int(a, 0, 1), 0);
            assert_eq!(kontor_answer_type(a, 0, 1), KONTOR_TEXT);
            let t = kontor_answer_bytes(a, 0, 1, &raw mut len);
            assert_eq!(len, 3);
            assert_eq!(CStr::from_ptr(t.cast()).to_str(), Ok("hé"));
            assert_eq!(kontor_answer_type(a, 1, 0), KONTOR_NULL);
            assert_eq!(kontor_answer_type(a, 1, 1), KONTOR_BYTES);
            let b = kontor_answer_bytes(a, 1, 1, &raw mut len);
            assert_eq!(core::slice::from_raw_parts(b, len), [0, 1, 2]);
            assert_eq!(kontor_answer_bool(a, 2, 0), 1);
            assert_eq!(kontor_answer_float(a, 2, 1).to_bits(), 1.5f64.to_bits());
            assert_eq!(kontor_answer_type(a, 3, 0), KONTOR_TEXT);
            let d = kontor_answer_bytes(a, 3, 0, ptr::null_mut());
            assert_eq!(CStr::from_ptr(d.cast()).to_str(), Ok("1970-01-01"));
            let e = kontor_answer_bytes(a, 3, 1, &raw mut len);
            assert_eq!((len, *e), (0, 0));
            assert_eq!(kontor_answer_type(a, 4, 0), KONTOR_NONE);
            assert!(kontor_answer_bytes(a, 0, 0, &raw mut len).is_null());
            assert_eq!(len, 0);
            kontor_answer_free(a);
            kontor_answer_free(ptr::null_mut());
            assert_eq!(kontor_answer_rows(ptr::null()), 0);
        }
    }

    #[test]
    fn parameters_are_bound_in_order() {
        let p = kontor_params_new();
        // SAFETY: `p` is live until it is freed at the end.
        unsafe {
            assert_eq!(kontor_params_null(p), 0);
            assert_eq!(kontor_params_bool(p, 2), 0);
            assert_eq!(kontor_params_int(p, i64::MIN), 0);
            assert_eq!(kontor_params_float(p, -0.5), 0);
            assert_eq!(kontor_params_text(p, "ü".as_ptr(), 2), 0);
            assert_eq!(kontor_params_text(p, [0xff].as_ptr(), 1), -1);
            assert_eq!(kontor_params_text(p, ptr::null(), 0), 0);
            assert_eq!(kontor_params_bytes(p, [9, 0].as_ptr(), 2), 0);
            assert_eq!(kontor_params_bytes(p, ptr::null(), 1), -1);
            assert_eq!(kontor_params_int(ptr::null_mut(), 1), -1);
            let want = [
                Value::Null,
                Value::Bool(true),
                Value::Int(i64::MIN),
                Cell::Float { value: -0.5 }.into(),
                Value::Text("ü".into()),
                Value::Text(String::new()),
                Value::Bytes(vec![9, 0]),
            ];
            assert_eq!((*p).0, want);
            kontor_params_free(p);
        }
    }

    /// The functions named `kontor_...` that `source` declares or defines:
    /// each word that a parenthesis follows.
    fn functions(source: &str) -> Vec<&str> {
        let mut found: Vec<&str> = source
            .split('(')
            .filter_map(|before| before.rsplit([' ', '*', '\n']).next())
            .filter(|name| name.starts_with("kontor_"))
            .collect();
        found.sort_unstable();
        found.dedup();
        found
    }

    #[test]
    fn the_header_declares_what_is_exported() {
        let header = include_str!("../include/kontor.h");
        let source = include_str!("c.rs");
        let exported: Vec<&str> = source
            .split("extern \"C\" fn ")
            .skip(1)
            .filter_map(|rest| rest.split('(').next())
            .collect();
        let mut sorted = exported.clone();
        sorted.sort_unstable();
        assert_eq!(functions(header), sorted);
        assert_eq!(exported.len(), 23);
        for (name, value) in [
            ("KONTOR_NONE", KONTOR_NONE),
            ("KONTOR_NULL", KONTOR_NULL),
            ("KONTOR_BOOL", KONTOR_BOOL),
            ("KONTOR_INT", KONTOR_INT),
            ("KONTOR_FLOAT", KONTOR_FLOAT),
            ("KONTOR_TEXT", KONTOR_TEXT),
            ("KONTOR_BYTES", KONTOR_BYTES),
        ] {
            assert!(header.contains(&format!("{name} = {value},")), "{name}");
        }
    }

    #[test]
    fn failures_say_why() {
        let mut error: *mut c_char = ptr::null_mut();
        let dir = c"/nonexistent/kontor-ffi";
        // SAFETY: the arguments are valid C strings and a writable pointer.
        unsafe {
            assert!(kontor_open(dir.as_ptr(), &raw mut error).is_null());
            assert!(!CStr::from_ptr(error).is_empty());
            kontor_string_free(error);
            assert!(kontor_open([0xffu8, 0].as_ptr().cast(), ptr::null_mut()).is_null());
            assert!(
                kontor_run(
                    ptr::null(),
                    c"SELECT 1".as_ptr(),
                    ptr::null(),
                    &raw mut error
                )
                .is_null()
            );
            assert_eq!(
                CStr::from_ptr(error).to_str(),
                Ok("no domain, or the statement is not UTF-8")
            );
            kontor_string_free(error);
            assert_eq!(kontor_online(ptr::null()), -1);
            kontor_close(ptr::null_mut());
        }
    }

    /// Cells come out as the header says: empty bytes with a pointer and 0,
    /// any other cell that is no text or bytes with null and 0, and a NUL
    /// in a column's name ends it.
    #[test]
    fn cells_come_out_as_the_header_says() {
        let a = Answer {
            columns: vec![c_string("a\0b".into())],
            rows: vec![vec![
                Out::Bytes(Vec::new()),
                Out::Int(1),
                Out::Text(vec![0]),
            ]],
            changed: 0,
        };
        let mut len = 7;
        // SAFETY: `a` lives through the calls, and `len` is writable.
        unsafe {
            assert!(!kontor_answer_bytes(&raw const a, 0, 0, &raw mut len).is_null());
            assert_eq!(len, 0);
            len = 7;
            assert!(kontor_answer_bytes(&raw const a, 0, 1, &raw mut len).is_null());
            assert_eq!(len, 0);
            len = 7;
            assert!(!kontor_answer_bytes(&raw const a, 0, 2, &raw mut len).is_null());
            assert_eq!(len, 0);
            let name = CStr::from_ptr(kontor_answer_column(&raw const a, 0));
            assert_eq!(name.to_bytes(), b"a");
        }
    }
}
