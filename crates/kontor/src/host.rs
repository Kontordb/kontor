//! What a device needs from where it runs (D-66): an operating system
//! (`native`) or a browser (`kontor-web`). The device's commands are the
//! same on each.

use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use std::io::BufRead;

use kontor_caps::{BlockStore, Dialer, Entropy, PeerIdentity, SecretStore, WallClock};
use kontor_ir::Column;
use kontor_types::PageSize;
use kontor_witness::Cosigner;
use kontor_witness::anchor::Anchors;

/// Why a command failed.
pub type Failure = Box<dyn core::error::Error>;

/// Where a device keeps its secrets, by name: `device` (its own keys),
/// `roots` (the domain's root keys) and `delegation` (the keys a delegate
/// was given). By default they are files in the device's directory; on a
/// phone, the platform's keystore; in a browser, wrapped under a passkey
/// (spec doc 17 W14).
pub trait Keystore {
    /// The secrets of that name.
    fn open(&self, name: &str) -> Box<dyn SecretStore>;
}

/// A request to a delegate, and where its answer goes.
pub trait Asked {
    /// What was asked.
    fn message(&self) -> &[u8];
    /// Answers it.
    fn answer(self: Box<Self>, answer: Vec<u8>);
}

/// Requests to a delegate as they arrive.
pub trait Requests {
    /// Where it listens.
    fn address(&self) -> String;
    /// The next request: `Some(None)` if none came for a while, `None` if
    /// it no longer listens.
    fn next(&mut self) -> Option<Option<Box<dyn Asked>>>;
}

/// A program that runs beside the device, such as `sqlite3`.
pub trait Child {
    /// Stops it.
    fn kill(&mut self);
    /// Waits for it to end: whether it succeeded.
    ///
    /// # Errors
    ///
    /// If it cannot be waited for.
    fn wait(&mut self) -> Result<bool, Failure>;
}

/// Rows to read, and the program that writes them.
pub type Rows = (Box<dyn BufRead>, Box<dyn Child>);

/// The capabilities of the machine a device runs on.
pub trait Host: 'static {
    /// Where the device keeps pages.
    type Store: BlockStore;
    /// Where randomness comes from.
    type Entropy: Entropy + Send + Sync + 'static;
    /// How it reaches nodes, witnesses and delegates.
    type Dialer: Dialer;
    /// A C2SP witness at a URL (D-249).
    type Witness: Cosigner;
    /// A C2SP tiled log at a URL (D-16, D-54).
    type Log: Anchors;

    /// Randomness.
    ///
    /// # Errors
    ///
    /// If the machine has none.
    fn entropy(&self) -> Result<Self::Entropy, Failure>;

    /// The time of day.
    fn clock(&self) -> Rc<dyn WallClock>;

    /// The store of that name (`log`, the copy of the node's log; `data`,
    /// the device's own), with pages of `size`.
    ///
    /// # Errors
    ///
    /// If it cannot be opened.
    fn store(&self, name: &str, size: PageSize) -> Result<Self::Store, Failure>;

    /// A way to reach `to` at `address`, as the holder of the transport key
    /// whose seed is `seed`.
    ///
    /// # Errors
    ///
    /// If the address is not one this machine can reach.
    fn dialer(
        &self,
        seed: &[u8; 32],
        to: PeerIdentity,
        address: &str,
    ) -> Result<Self::Dialer, Failure>;

    /// The witness at `url`.
    ///
    /// # Errors
    ///
    /// If the URL is not one this machine can reach.
    fn witness(&self, url: &str) -> Result<Self::Witness, Failure>;

    /// The tiled log at `url`.
    ///
    /// # Errors
    ///
    /// If the URL is not one this machine can reach.
    fn log(&self, url: &str) -> Result<Self::Log, Failure>;

    /// Makes the place the device keeps its settings in.
    ///
    /// # Errors
    ///
    /// If it cannot.
    fn create(&self) -> Result<(), Failure>;

    /// The small file of that name (`settings`, `anchored`), if there is one.
    ///
    /// # Errors
    ///
    /// If it cannot be read.
    fn read(&self, name: &str) -> Result<Option<Vec<u8>>, Failure>;

    /// Replaces the small file of that name.
    ///
    /// # Errors
    ///
    /// If it cannot be written.
    fn write(&self, name: &str, bytes: &[u8]) -> Result<(), Failure>;

    /// Adds a line to the file of that name, durably (`audit`, D-86).
    ///
    /// # Errors
    ///
    /// If it cannot be written.
    fn append(&self, name: &str, line: &[u8]) -> Result<(), Failure>;

    /// The file at `path`, which the person named: an extension's module.
    ///
    /// # Errors
    ///
    /// If it cannot be read, or this machine has no files.
    fn file(&self, path: &str) -> Result<Vec<u8>, Failure>;

    /// The `columns` of `table` in the SQLite file `file`, as SQL literals
    /// in CSV, and the program that reads them.
    ///
    /// # Errors
    ///
    /// If `sqlite3` cannot be run here.
    fn sqlite(&self, file: &str, table: &str, columns: &[Column]) -> Result<Rows, Failure>;

    /// Listens on `address` for requests to a delegate, as the holder of the
    /// transport key whose seed is `seed`.
    ///
    /// # Errors
    ///
    /// If it cannot listen there, or this machine cannot listen.
    fn listen(&self, address: &str, seed: &[u8; 32]) -> Result<Box<dyn Requests>, Failure>;
}
