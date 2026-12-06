//! Witnesses (D-54, D-125; spec doc 03 §2.2).
//!
//! An untrusted storage node could show one client an old history, or two
//! clients different ones. A witness remembers the newest head it has seen of
//! each log and signs only heads that extend it. Clients, not the node, sign
//! the heads they submit: each has checked the history itself.
//!
//! The formats are those of the C2SP [witness protocol][w], [checkpoints][c]
//! and [signed notes][n], with Ed25519 keys. How a request travels is up to
//! the [`Cosigner`].
//!
//! [w]: https://c2sp.org/tlog-witness
//! [c]: https://c2sp.org/tlog-checkpoint
//! [n]: https://c2sp.org/signed-note

#![no_std]
#![expect(
    async_fn_in_trait,
    reason = "D-114: thread-per-core, so capability futures are never Send"
)]

extern crate alloc;

pub mod anchor;
mod base64;
pub mod note;
#[cfg(test)]
mod tests;
pub mod tiles;
pub mod tree;
mod witness;

pub use witness::{Cosigner, Heads, Response, Witness, request};
