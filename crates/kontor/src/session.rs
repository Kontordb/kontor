//! The facade (D-20): a device's domain, opened from the directory the
//! `kontor` program keeps it in, and statements run on it.
//!
//! [`Kontor`] runs on the thread that opened it, as the engine's
//! thread-per-core model has it (D-114). [`Shared`] gives it a thread of
//! its own, which other threads send statements to: it is what the C ABI
//! and the UniFFI interface hold.

use alloc::rc::Rc;
use core::fmt;
use std::path::PathBuf;
use std::sync::mpsc;

use kontor_client::database::Database;
use kontor_exec::{Executor, Fifo};
use kontor_log::KvError;
use kontor_types::DomainId;

use alloc::sync::Arc;

use crate::cli::{self, Db, Device, Failure, Keystore, Options, Ran, now};

pub use kontor_client::database::Answer;
pub use kontor_ir::Value;

/// Why something failed, in words.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Error(String);

impl Error {
    /// What went wrong.
    pub fn message(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl core::error::Error for Error {}

impl From<Failure> for Error {
    fn from(e: Failure) -> Self {
        Self(e.to_string())
    }
}

impl From<&str> for Error {
    fn from(e: &str) -> Self {
        Self(e.into())
    }
}

fn closed() -> Error {
    "the domain is closed".into()
}

/// A device's domain, open. Its work runs on the thread that calls it,
/// which needs a large stack: several megabytes, more in debug builds.
/// [`Shared`] runs it on a thread of its own with one.
pub struct Kontor {
    device: Rc<Device>,
    db: Option<Db>,
    domain: DomainId,
    exec: Executor<Fifo>,
}

impl Kontor {
    /// Opens the domain of the device in `dir`, which `kontor key` and
    /// `kontor init` (or `apply` and `add`) set up. It checks the node's
    /// history with the witness, and sends writes queued while the node
    /// could not be reached. If it still cannot be, the domain opens
    /// offline: queries read what the device kept, and writes are queued.
    ///
    /// # Errors
    ///
    /// If there is no device there, or the node or the witness cannot be
    /// trusted.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, Error> {
        Self::open_with(dir, None)
    }

    /// Opens the domain as [`Kontor::open`] does, with the device's secrets
    /// in `keys`: a phone's keystore, for one.
    ///
    /// # Errors
    ///
    /// As [`Kontor::open`].
    pub fn open_with(
        dir: impl Into<PathBuf>,
        keys: Option<Rc<dyn Keystore>>,
    ) -> Result<Self, Error> {
        let device = Rc::new(Device::load(&Options::at(dir.into(), keys))?);
        let mut exec = Executor::new(Fifo);
        let d = Rc::clone(&device);
        let out = exec.run(async move {
            let c = Box::pin(d.open()).await?;
            let domain = c.control().domain().ok_or(KvError::Missing)?;
            let mut db = Database::new(c)?;
            if !d.online() {
                db.work_offline(Some(now()?));
            }
            Ok::<_, Failure>((db, domain))
        });
        let (db, domain) = out
            .map_err(|_| Error::from("the executor refused it"))?
            .ok_or_else(|| Error::from("stalled"))??;
        Ok(Self {
            device,
            db: Some(db),
            domain,
            exec,
        })
    }

    /// Runs one statement, with values for its parameters (`$1`, `$2` and
    /// so on). Queries give their rows; writes say how many rows they
    /// changed, and commit unless a transaction is open: `BEGIN`, `COMMIT`
    /// and `ROLLBACK` are statements too. Schema statements take no
    /// parameters, and only admins can run them.
    ///
    /// # Errors
    ///
    /// Why the statement did nothing.
    pub fn run(&mut self, sql: &str, params: &[Value]) -> Result<Answer, Error> {
        let mut db = self.db.take().ok_or_else(closed)?;
        let d = Rc::clone(&self.device);
        let (sql, params) = (sql.to_owned(), params.to_vec());
        let out = self.exec.run(async move {
            let r = d.statement(&mut db, &sql, &params).await;
            (db, r)
        });
        let (db, r) = out
            .map_err(|_| Error::from("the executor refused it"))?
            .ok_or_else(|| Error::from("stalled"))?;
        self.db = Some(db);
        Ok(match r? {
            Ran::Read(a) | Ran::Wrote(a) => a,
            Ran::Done => Answer::default(),
        })
    }

    /// Whether the node could be reached when the domain was opened. If
    /// not, writes are queued on the device.
    pub fn online(&self) -> bool {
        self.device.online()
    }

    /// Closes the domain, and checks the node's history with the witness
    /// once more.
    ///
    /// # Errors
    ///
    /// If the witness does not confirm what the node showed.
    pub fn close(mut self) -> Result<(), Error> {
        let mut db = self.db.take().ok_or_else(closed)?;
        let (d, domain) = (Rc::clone(&self.device), self.domain);
        let out = self.exec.run(async move {
            let c = db.client(domain)?;
            Box::pin(d.attest(c)).await
        });
        out.map_err(|_| Error::from("the executor refused it"))?
            .ok_or_else(|| Error::from("stalled"))??;
        Ok(())
    }
}

/// What a command wrote.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Said {
    /// Its output, as the program writes it to standard output.
    pub out: Vec<u8>,
    /// Its warnings, as the program writes them to standard error.
    pub warnings: String,
}

/// Runs a command of the `kontor` program on the device in `dir`, in this
/// thread: `["key", "--log", "example.com/alice"]`, `["init", "--node",
/// ...]`, `["apply"]`, `["add", "member"]` with the application as `input`,
/// and the others its help lists. `input` is what it would read from
/// standard input. This is how a device is set up where there is no
/// program to run, as on a phone, with its secrets in `keys`.
///
/// # Errors
///
/// What the program would have said before it stopped.
pub fn command(
    dir: impl Into<PathBuf>,
    args: &[String],
    input: Vec<u8>,
    keys: Option<Arc<dyn Keystore + Send + Sync>>,
) -> Result<Said, Error> {
    let (dir, args) = (dir.into(), args.to_vec());
    let said = on_own_thread(move || {
        let keys = keys.map(|k| -> Rc<dyn Keystore> { Rc::new(Sent(k)) });
        cli::command(dir, &args, input, keys).map_err(Error::from)
    })?;
    let (out, warnings) = said?;
    Ok(Said { out, warnings })
}

/// The stack of the engine's own threads. A transaction's futures nest
/// deep, more so in debug builds, and the threads that applications start
/// on phones have small stacks.
const STACK: usize = 32 << 20;

/// Runs `f` on a thread of its own, with a stack of [`STACK`] bytes, and
/// gives its result.
fn on_own_thread<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, Error> {
    #[expect(
        clippy::disallowed_methods,
        reason = "D-114: the engine owns a thread, and the application's threads send it work"
    )]
    let t = std::thread::Builder::new()
        .name("kontor".into())
        .stack_size(STACK)
        .spawn(f);
    t.map_err(|e| Error(e.to_string()))?
        .join()
        .map_err(|_| Error::from("the engine's thread panicked"))
}

/// A keystore that other threads can share.
struct Sent(Arc<dyn Keystore + Send + Sync>);

impl Keystore for Sent {
    fn open(&self, name: &str) -> Box<dyn kontor_caps::SecretStore> {
        self.0.open(name)
    }
}

/// Work for the engine's thread.
type Job = Box<dyn FnOnce(&mut Kontor) + Send>;

/// A domain open on a thread of its own, which any thread can send
/// statements to. Dropping it closes the domain.
pub struct Shared {
    jobs: mpsc::Sender<Job>,
}

impl Shared {
    /// Opens the domain of the device in `dir`, as [`Kontor::open`] does, on
    /// a new thread.
    ///
    /// # Errors
    ///
    /// As [`Kontor::open`], or if no thread can be started.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, Error> {
        Self::open_with(dir, None)
    }

    /// Opens the domain as [`Kontor::open_with`] does, on a new thread.
    ///
    /// # Errors
    ///
    /// As [`Kontor::open`], or if no thread can be started.
    pub fn open_with(
        dir: impl Into<PathBuf>,
        keys: Option<Arc<dyn Keystore + Send + Sync>>,
    ) -> Result<Self, Error> {
        let dir = dir.into();
        let (jobs, todo) = mpsc::channel::<Job>();
        let (ready, opened) = mpsc::channel();
        #[expect(
            clippy::disallowed_methods,
            reason = "D-114: the engine owns a thread, and the application's threads send it work"
        )]
        let started = std::thread::Builder::new()
            .name("kontor".into())
            .stack_size(STACK)
            .spawn(move || {
                let keys = keys.map(|k| -> Rc<dyn Keystore> { Rc::new(Sent(k)) });
                let mut k = match Kontor::open_with(dir, keys) {
                    Ok(k) => k,
                    Err(e) => {
                        let _ = ready.send(Err(e));
                        return;
                    }
                };
                let _ = ready.send(Ok(()));
                while let Ok(job) = todo.recv() {
                    job(&mut k);
                }
                let _ = k.close();
            });
        started.map_err(|e| Error(e.to_string()))?;
        opened.recv().map_err(|_| closed())??;
        Ok(Self { jobs })
    }

    /// Runs one statement, as [`Kontor::run`] does.
    ///
    /// # Errors
    ///
    /// As [`Kontor::run`], or if the domain's thread stopped.
    pub fn run(&self, sql: &str, params: Vec<Value>) -> Result<Answer, Error> {
        let (answer, answered) = mpsc::channel();
        let sql = sql.to_owned();
        let job: Job = Box::new(move |k| {
            let _ = answer.send(k.run(&sql, &params));
        });
        self.jobs.send(job).map_err(|_| closed())?;
        answered.recv().map_err(|_| closed())?
    }

    /// Whether the node could be reached when the domain was opened.
    ///
    /// # Errors
    ///
    /// If the domain's thread stopped.
    pub fn online(&self) -> Result<bool, Error> {
        let (answer, answered) = mpsc::channel();
        let job: Job = Box::new(move |k| {
            let _ = answer.send(k.online());
        });
        self.jobs.send(job).map_err(|_| closed())?;
        answered.recv().map_err(|_| closed())
    }
}
