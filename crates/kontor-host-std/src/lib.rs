//! Kontor's capabilities on a `std` host (spec doc 11 §2, doc 13 §4).
//!
//! The composition root creates these and hands them to the engine; no
//! other crate touches the file system, the network, the OS random source,
//! or the system clocks (D-66). Each use of an ambient-authority API here carries
//! a reasoned `#[expect]`.
//!
//! - [`FileBlockStore`]: append-only pages in segment files in one
//!   directory, made durable by `fsync`.
//! - [`FileSecrets`]: a device's root keys, in a file only its user can read.
//! - [`OsEntropy`]: the operating system's random source.
//! - [`TlsDialer`] and [`TlsServer`]: links to other machines.
//! - [`HttpWitness`]: a witness that others run, over HTTP or HTTPS.
//! - [`HttpLog`]: a tiled transparency log that others run, likewise.
//! - [`SystemWallClock`] and [`SystemMonotonicClock`]: the system clocks.

#![cfg(any(unix, windows))]

extern crate alloc;

mod clock;
mod entropy;
mod file_store;
mod http;
mod secrets;
mod sys;
mod tls;
mod websocket;

pub use clock::{SystemMonotonicClock, SystemWallClock};
pub use entropy::OsEntropy;
pub use file_store::FileBlockStore;
pub use http::{HttpLog, HttpWitness};
pub use secrets::FileSecrets;
pub use sys::sync_dir;
pub use tls::{Request, TlsDialer, TlsLink, TlsServer, TransportKey, usable};
