//! Kontor for applications (spec doc 17 W12): a device's domain, opened
//! from the directory the `kontor` program keeps it in, and SQL on it.
//!
//! The `kontor` program is [`native`] on an operating system. The same
//! device runs on any [`Host`]: in a browser, `kontor-web`'s. This crate is
//! also what other languages reach, through the C ABI and UniFFI.

extern crate alloc;

mod cli;
mod domain;
pub mod host;
pub mod import;
#[cfg(any(unix, windows))]
pub mod native;
#[cfg(any(unix, windows))]
mod session;

pub use domain::{Domain, command as run_command};
pub use host::{Failure, Host, Keystore};
pub use kontor_client::database::Answer;
pub use kontor_ir::Value;
#[cfg(any(unix, windows))]
pub use native::{Files, Native};
#[cfg(any(unix, windows))]
pub use session::{Error, Kontor, Said, Shared, command};

use core::fmt::Write as _;

/// Bytes as hexadecimal digits.
pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::new();
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// A public key as 64 hexadecimal digits.
pub fn key_bytes(hex: &str) -> Option<[u8; 32]> {
    let mut key = [0u8; 32];
    if hex.len() != 64 || !hex.is_ascii() {
        return None;
    }
    for (i, b) in key.iter_mut().enumerate() {
        let at = i.checked_mul(2)?;
        *b = u8::from_str_radix(hex.get(at..at.checked_add(2)?)?, 16).ok()?;
    }
    Some(key)
}
