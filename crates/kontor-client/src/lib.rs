//! A Kontor client (spec doc 15 §9): the keys of one domain's members, and
//! everything that needs them. It encrypts and signs transactions, rebuilds
//! and reads trees, and re-keys, against a storage node it does not trust:
//! it verifies all it gets, and refuses a log older than it has seen.

#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod audit;
mod client;
pub mod database;
pub mod delegation;
mod domains;
pub mod extension;
pub mod group;
mod keys;
pub mod keytree;
mod lru;
pub mod offline;
mod rebuild;
mod recovery;
mod rekey;
mod replay;
mod retention;
mod signed;
mod tree;

pub use client::{Ack, Client, Op, Opening, Prepared, Signer, Txn, Value};
pub use signed::{For, Refused, SignedIr};
