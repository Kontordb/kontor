//! Kontor in the browser (spec doc 06 §7, D-88 to D-92; spec doc 17 W14).
//!
//! The same device as the `kontor` program's, on a host made of what a
//! browser offers: pages in the Origin Private File System, through
//! synchronous access handles in a worker, or in IndexedDB elsewhere
//! (D-88); keys sealed under a passkey's WebAuthn PRF output (D-91), or
//! held for the session only without one (D-92); the node reached through
//! a WebSocket that carries the node's own TLS (P-57), run here by
//! `kontor-tls`; witnesses and logs over `fetch`. Writes made offline stay
//! tentative until a node takes them (D-89), and the engine asks for
//! persistent storage and says whether it was granted (D-90).
//!
//! What the JavaScript API offers is in `api`, built for wasm32 only. The
//! parts that do not need a browser are tested on any machine.

extern crate alloc;

pub mod files;
pub mod keys;
pub mod pages;

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod api;
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod browser;
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod host;
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod link;
#[cfg(all(test, target_arch = "wasm32", target_os = "unknown"))]
mod tests;
