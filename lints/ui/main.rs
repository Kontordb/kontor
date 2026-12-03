#![allow(dead_code, static_mut_refs)]

use std::cell::Cell;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};

// Allowed: immutable statics and consts.
static FINE: u32 = 1;
static TABLE: [&str; 2] = ["a", "b"];
const LIMIT: u32 = 3;

// Rejected.
static COUNTER: AtomicU32 = AtomicU32::new(0);
static LOCK: Mutex<u32> = Mutex::new(0);
static ONCE: OnceLock<u32> = OnceLock::new();
static mut RAW: u32 = 0;

thread_local! {
    static LOCAL: Cell<u32> = const { Cell::new(0) };
}

fn main() {
    let _ = (FINE, TABLE, LIMIT);
    COUNTER.fetch_add(1, Ordering::Relaxed);
    drop(LOCK.lock());
    let _ = ONCE.get();
    LOCAL.with(|c| c.set(1));
}
