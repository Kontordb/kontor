//! The `kontor` program: a domain of one's own, on a storage node that is not trusted.
//!
//! ```text
#![doc = include_str!("usage/kontor.txt")]
//! ```
//!
//! `key` makes the device's keys and prints what the node and the witness have
//! to be started with. `init` creates the domain and prints its recovery code:
//! whoever has the code can read everything. `recover` asks for it on standard
//! input, on a new device that used `key` with the same log name.
//!
//! `sql` reads statements from standard input unless it is given one. Each ends
//! with a semicolon at the end of a line. `forget` makes a person's rows
//! unreadable, which `tend` completes: those of every table that seals by a
//! subject of that kind (`SEALED BY SUBJECT (column) AS kind`; without `AS`,
//! the kind is the table's name, as `keyspace.table`). Run `tend` daily.
//!
//! `import` loads rows into a table that exists: CSV on standard input, with a
//! header that names the columns, or a table of an SQLite file, which it reads
//! with the `sqlite3` program. Rows commit in batches, so a mistake halfway
//! leaves the rows before it; it says how many.
//!
//! Another device, or another person's, sends an application. Once an admin has
//! added it, it can use `sql`. Make sure who sent it: it can read everything.
//! `remove` takes the members as `add` named them, and keeps new data from them.
//!
//! The witness shows whether the node hides anything (D-125). To do without one
//! has to be asked for. Any witness that speaks the C2SP protocol over HTTP or
//! HTTPS will do, if it knows the log (D-249): give its verifier key, as it
//! publishes it, and its URL.
//!
//! With `--anchor`, `tend` also publishes the head of the domain's log in a
//! C2SP tiled transparency log (D-16, D-54), given by its verifier key and
//! URL, and checks that the log's checkpoint holds it and extends the one
//! kept from the time before. With `--anchor-witness`, that witness must
//! have cosigned the checkpoint.
//!
//! This module is the program's host: a device in a directory of an
//! operating system, with its files, sockets and processes (D-66).

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::string::{String, ToString as _};
use alloc::vec::Vec;
use core::net::SocketAddr;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use kontor_caps::{IoError, PeerIdentity, SecretStore, WallClock};
use kontor_exec::{Executor, Fifo};
use kontor_host_std::{
    FileBlockStore, FileSecrets, HttpLog, HttpWitness, OsEntropy, Request, SystemWallClock,
    TlsDialer, TlsServer, TransportKey,
};
use kontor_ir::Column;
use kontor_types::PageSize;
use kontor_witness::anchor::Anchors;
use kontor_witness::tiles::Tiles;
use kontor_witness::{Cosigner, Response};

use crate::cli::{self, Io, Options};
use crate::host::{Asked, Child, Failure, Host, Keystore, Requests, Rows};

const USAGE: &str = include_str!("usage/kontor.txt");

/// Pages per segment file.
const SLOTS: u64 = 4096;

/// A device in a directory of an operating system.
pub struct Native {
    dir: PathBuf,
}

impl Native {
    /// The device in `dir`.
    pub const fn new(dir: PathBuf) -> Self {
        Self { dir }
    }
}

/// Secrets in files in a directory, that only their user can read.
pub struct Files(pub PathBuf);

impl Keystore for Files {
    fn open(&self, name: &str) -> Box<dyn SecretStore> {
        Box::new(FileSecrets::new(self.0.join(name)))
    }
}

/// A C2SP witness, over HTTP or HTTPS.
pub struct HttpCosigner(HttpWitness);

impl Cosigner for HttpCosigner {
    async fn add_checkpoint(&mut self, request: &str) -> Result<Response, IoError> {
        let (status, body) = self
            .0
            .post(request.as_bytes())
            .map_err(|_| IoError::Device)?;
        let body = String::from_utf8(body).map_err(|_| IoError::Device)?;
        Ok(Response { status, body })
    }
}

/// A tiled log that others run, over HTTP or HTTPS.
pub struct Published(HttpLog);

impl Tiles for Published {
    async fn fetch(&mut self, path: &str) -> Result<Vec<u8>, IoError> {
        self.0.get(path).map_err(|_| IoError::Device)
    }
}

impl Anchors for Published {
    async fn add(&mut self, entry: &[u8]) -> Result<u64, IoError> {
        self.0.add(entry).map_err(|_| IoError::Device)
    }
}

impl Child for std::process::Child {
    fn kill(&mut self) {
        let _ = Self::kill(self);
    }

    fn wait(&mut self) -> Result<bool, Failure> {
        Ok(Self::wait(self)?.success())
    }
}

struct Delegated(Request);

impl Asked for Delegated {
    fn message(&self) -> &[u8] {
        &self.0.message
    }

    fn answer(self: Box<Self>, answer: Vec<u8>) {
        self.0.answer(answer);
    }
}

struct Listening(TlsServer);

impl Requests for Listening {
    fn address(&self) -> String {
        self.0.address().to_string()
    }

    fn next(&mut self) -> Option<Option<Box<dyn Asked>>> {
        let next = self.0.next_within(core::time::Duration::from_secs(10))?;
        Some(next.map(|r| -> Box<dyn Asked> { Box::new(Delegated(r)) }))
    }
}

impl Host for Native {
    type Store = FileBlockStore;
    type Entropy = OsEntropy;
    type Dialer = TlsDialer;
    type Witness = HttpCosigner;
    type Log = Published;

    fn entropy(&self) -> Result<OsEntropy, Failure> {
        Ok(OsEntropy::open()?)
    }

    fn clock(&self) -> Rc<dyn WallClock> {
        Rc::new(SystemWallClock)
    }

    fn store(&self, name: &str, size: PageSize) -> Result<FileBlockStore, Failure> {
        Ok(FileBlockStore::open(&self.dir.join(name), size, SLOTS)?)
    }

    fn dialer(
        &self,
        seed: &[u8; 32],
        to: PeerIdentity,
        address: &str,
    ) -> Result<TlsDialer, Failure> {
        let address: SocketAddr = address
            .parse()
            .map_err(|_| format!("cannot reach {address}: use <host>:<port>"))?;
        let key = TransportKey::from_seed(seed)?;
        Ok(TlsDialer::new(key, BTreeMap::from([(to, address)])))
    }

    fn witness(&self, url: &str) -> Result<HttpCosigner, Failure> {
        Ok(HttpCosigner(HttpWitness::new(url)?))
    }

    fn log(&self, url: &str) -> Result<Published, Failure> {
        Ok(Published(HttpLog::new(url)?))
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "the composition root keeps its own settings (D-66)"
    )]
    fn create(&self) -> Result<(), Failure> {
        Ok(std::fs::create_dir_all(&self.dir)?)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "the composition root keeps its own settings (D-66)"
    )]
    fn read(&self, name: &str) -> Result<Option<Vec<u8>>, Failure> {
        match std::fs::read(self.dir.join(name)) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "the composition root keeps its own settings (D-66)"
    )]
    fn write(&self, name: &str, bytes: &[u8]) -> Result<(), Failure> {
        Ok(std::fs::write(self.dir.join(name), bytes)?)
    }

    #[expect(
        clippy::disallowed_types,
        reason = "the composition root keeps its audit trail (D-66)"
    )]
    fn append(&self, name: &str, line: &[u8]) -> Result<(), Failure> {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(self.dir.join(name))?;
        f.write_all(line)?;
        Ok(f.sync_data()?)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "the person named the file to the composition root"
    )]
    fn file(&self, path: &str) -> Result<Vec<u8>, Failure> {
        Ok(std::fs::read(path)?)
    }

    #[expect(
        clippy::disallowed_types,
        reason = "the composition root runs sqlite3, so that no SQLite library is linked in"
    )]
    fn sqlite(&self, file: &str, table: &str, columns: &[Column]) -> Result<Rows, Failure> {
        let quote = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
        let fields: Vec<String> = columns
            .iter()
            .map(|c| format!("quote({})", quote(&c.name)))
            .collect();
        let query = format!("SELECT {} FROM {}", fields.join(", "), quote(table));
        // A file whose name starts with a hyphen is not an option.
        let file = if file.starts_with('-') {
            format!("./{file}")
        } else {
            file.to_owned()
        };
        let mut child = std::process::Command::new("sqlite3")
            .args([
                "-readonly",
                "-batch",
                "-bail",
                "-csv",
                "-noheader",
                &file,
                &query,
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("cannot run sqlite3: {e}"))?;
        let out = child.stdout.take().ok_or("sqlite3 has no output")?;
        Ok((Box::new(std::io::BufReader::new(out)), Box::new(child)))
    }

    fn listen(&self, address: &str, seed: &[u8; 32]) -> Result<Box<dyn Requests>, Failure> {
        let at: SocketAddr = address.parse().map_err(|_| "--listen: not an address")?;
        let key = TransportKey::from_seed(seed)?;
        // Members say who they are by what they sign.
        Ok(Box::new(Listening(TlsServer::listen(at, &key, None)?)))
    }
}

impl Io {
    /// Standard input, output and error.
    pub(crate) fn std() -> Self {
        Self {
            input: Box::new(std::io::BufReader::new(std::io::stdin())),
            out: Box::new(std::io::stdout()),
            err: Box::new(std::io::stderr()),
        }
    }
}

/// The options, with `--dir` taken out, or `None` when help was asked for.
/// A command's options, and the lock on its device's directory.
type Command = (Options<Native>, Option<std::fs::File>);

fn options(
    args: impl Iterator<Item = String>,
    keys: Option<Rc<dyn Keystore>>,
    io: Io,
) -> Result<Option<Command>, Failure> {
    let mut words: Vec<String> = args.skip(1).collect();
    if words.iter().any(|a| a == "--help" || a == "-h") {
        return Ok(None);
    }
    let at = words.iter().position(|a| a == "--dir");
    let at = at.ok_or("--dir is required")?;
    let dir: PathBuf = words
        .get(at.saturating_add(1))
        .ok_or("--dir needs a value")?
        .into();
    words.drain(at..at.saturating_add(2));
    // A device being made has no directory yet; one that has is locked
    // while the command runs, as while a domain is open.
    let lock = dir
        .is_dir()
        .then(|| crate::session::lock(&dir))
        .transpose()?;
    let keys = keys.unwrap_or_else(|| Rc::new(Files(dir.clone())));
    Ok(Some((
        Options::new(Native::new(dir), keys, io, words)?,
        lock,
    )))
}

/// Runs one of the program's commands in this thread, as `kontor <args>
/// --dir <dir>` would, with `input` for its standard input and the device's
/// secrets in `keys`. Gives what it wrote, and its warnings.
pub(crate) fn command(
    dir: PathBuf,
    args: &[String],
    input: Vec<u8>,
    keys: Option<Rc<dyn Keystore>>,
) -> Result<(Vec<u8>, String), Failure> {
    // A device being made has no directory yet; one that has is locked.
    let _lock = dir
        .is_dir()
        .then(|| crate::session::lock(&dir))
        .transpose()?;
    let keys = keys.unwrap_or_else(|| Rc::new(Files(dir.clone())));
    let run = crate::domain::command(Native::new(dir), keys, args.to_vec(), input);
    let r = Executor::new(Fifo).run(run);
    r.ok().flatten().unwrap_or(Err("stalled".into()))
}

#[expect(
    clippy::disallowed_methods,
    clippy::print_stderr,
    reason = "the composition root reads its arguments and reports why it stops"
)]
/// Runs the `kontor` program.
pub fn main() -> ExitCode {
    let r = options(std::env::args(), None, Io::std())
        .map_err(|e| Failure::from(format!("{e} (see --help)")))
        .and_then(|o| {
            let Some((o, _lock)) = o else {
                return Ok(std::io::stdout().write_all(USAGE.as_bytes())?);
            };
            let r = Executor::new(Fifo).run(cli::run(o));
            r.ok().flatten().unwrap_or(Err("stalled".into()))
        });
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("kontor: {e}");
            ExitCode::FAILURE
        }
    }
}
