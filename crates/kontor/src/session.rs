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

use kontor_exec::{Executor, Fifo};

use alloc::sync::Arc;

use crate::domain::Domain;
use crate::host::{Failure, Keystore};
use crate::native::{self, Files, Native};

use crate::{Answer, Value};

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
    domain: Option<Domain<Native>>,
    online: bool,
    exec: Executor<Fifo>,
    /// The device's directory, locked while the domain is open: one engine
    /// at a time writes its pages.
    _lock: std::fs::File,
}

/// Locks the device's directory, or says another holds it.
#[expect(
    clippy::disallowed_types,
    reason = "the composition root keeps its own settings (D-66)"
)]
pub(crate) fn lock(dir: &std::path::Path) -> Result<std::fs::File, Error> {
    if !dir.is_dir() {
        return Err(Error::from("there is no device in that directory"));
    }
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("lock"))
        .map_err(|e| Error(e.to_string()))?;
    // A process another thread starts holds every open file until it has
    // started its program, the lock's too: a lock just let go may be held
    // a little longer, so it is tried for a while.
    for _ in 0..LOCK_TRIES {
        match f.try_lock() {
            Ok(()) => return Ok(f),
            Err(std::fs::TryLockError::WouldBlock) => std::thread::sleep(LOCK_WAIT),
            Err(std::fs::TryLockError::Error(e)) => return Err(Error(e.to_string())),
        }
    }
    Err(Error::from(
        "the device is in use: its domain is open elsewhere",
    ))
}

/// How often, and how far apart, a held lock is tried.
const LOCK_TRIES: u32 = 50;
const LOCK_WAIT: core::time::Duration = core::time::Duration::from_millis(40);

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
        let dir = dir.into();
        let lock = lock(&dir)?;
        let keys = keys.unwrap_or_else(|| Rc::new(Files(dir.clone())));
        let mut exec = Executor::new(Fifo);
        let out = exec.run(Domain::open(Native::new(dir), keys));
        let domain = out
            .map_err(|_| Error::from("the executor refused it"))?
            .ok_or_else(|| Error::from("stalled"))??;
        Ok(Self {
            online: domain.online(),
            domain: Some(domain),
            exec,
            _lock: lock,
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
        let mut domain = self.domain.take().ok_or_else(closed)?;
        let (sql, params) = (sql.to_owned(), params.to_vec());
        let out = self.exec.run(async move {
            let r = domain.run(&sql, &params).await;
            (domain, r)
        });
        let (domain, r) = out
            .map_err(|_| Error::from("the executor refused it"))?
            .ok_or_else(|| Error::from("stalled"))?;
        self.domain = Some(domain);
        Ok(r?)
    }

    /// Whether the node could be reached when the domain was opened. If
    /// not, writes are queued on the device.
    pub fn online(&self) -> bool {
        self.online
    }

    /// Closes the domain, and checks the node's history with the witness
    /// once more.
    ///
    /// # Errors
    ///
    /// If the witness does not confirm what the node showed.
    pub fn close(mut self) -> Result<(), Error> {
        let domain = self.domain.take().ok_or_else(closed)?;
        let out = self.exec.run(domain.close());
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
        native::command(dir, &args, input, keys).map_err(Error::from)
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
/// statements to. Dropping it closes the domain, and waits until it is.
pub struct Shared {
    jobs: Option<mpsc::Sender<Job>>,
    thread: Option<std::thread::JoinHandle<Result<(), Error>>>,
}

impl Shared {
    /// Closes the domain, as [`Kontor::close`] does, and waits until it is.
    ///
    /// # Errors
    ///
    /// As [`Kontor::close`], or if the domain's thread stopped.
    pub fn close(mut self) -> Result<(), Error> {
        self.stop()
    }

    fn stop(&mut self) -> Result<(), Error> {
        drop(self.jobs.take());
        match self.thread.take() {
            Some(t) => t.join().map_err(|_| closed())?,
            None => Ok(()),
        }
    }

    fn jobs(&self) -> Result<&mpsc::Sender<Job>, Error> {
        self.jobs.as_ref().ok_or_else(closed)
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        let _ = self.stop();
    }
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
                        return Ok(());
                    }
                };
                let _ = ready.send(Ok(()));
                while let Ok(job) = todo.recv() {
                    job(&mut k);
                }
                k.close()
            });
        let thread = started.map_err(|e| Error(e.to_string()))?;
        opened.recv().map_err(|_| closed())??;
        Ok(Self {
            jobs: Some(jobs),
            thread: Some(thread),
        })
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
        self.jobs()?.send(job).map_err(|_| closed())?;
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
        self.jobs()?.send(job).map_err(|_| closed())?;
        answered.recv().map_err(|_| closed())
    }
}
