//! A device's domain, open, on any host: what the facades over it share
//! (the native [`crate::Kontor`], the browser's engine).

use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

use kontor_client::database::{Answer, Database};
use kontor_ir::Value;
use kontor_log::KvError;
use kontor_types::DomainId;

use crate::cli::{self, Db, Device, Io, Options, Ran};
use crate::host::{Failure, Host, Keystore};

/// A device's domain, open, on the host `H`.
pub struct Domain<H: Host> {
    device: Rc<Device<H>>,
    db: Db<H>,
    domain: DomainId,
}

impl<H: Host> Domain<H> {
    /// Opens the domain of the device on `host`, with its secrets in
    /// `keys`. It checks the node's history with the witness, and sends
    /// writes queued while the node could not be reached. If it still
    /// cannot be, the domain opens offline: queries read what the device
    /// kept, and writes are queued.
    ///
    /// # Errors
    ///
    /// If there is no device there, or the node or the witness cannot be
    /// trusted.
    pub async fn open(host: H, keys: Rc<dyn Keystore>) -> Result<Self, Failure> {
        let o = Options::of(host, keys, Io::none());
        let device = Rc::new(Device::load(&o)?);
        let c = Box::pin(device.open()).await?;
        let domain = c.control().domain().ok_or(KvError::Missing)?;
        let mut db = Database::new(c)?;
        if !device.online() {
            db.work_offline(Some(device.now()?));
        }
        Ok(Self { device, db, domain })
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
    pub async fn run(&mut self, sql: &str, params: &[Value]) -> Result<Answer, Failure> {
        Ok(
            match self.device.statement(&mut self.db, sql, params).await? {
                Ran::Read(a) | Ran::Wrote(a) => a,
                Ran::Done => Answer::default(),
            },
        )
    }

    /// Whether the node could be reached when the domain was opened. If
    /// not, writes are queued on the device, tentative until the node takes
    /// them (D-89).
    pub fn online(&self) -> bool {
        self.device.online()
    }

    /// Closes the domain, and checks the node's history with the witness
    /// once more.
    ///
    /// # Errors
    ///
    /// If the witness does not confirm what the node showed.
    pub async fn close(mut self) -> Result<(), Failure> {
        let c = self.db.client(self.domain)?;
        Box::pin(self.device.attest(c)).await
    }
}

/// Bytes written, kept for whoever asked.
#[derive(Clone, Default)]
pub(crate) struct Written(pub(crate) Rc<RefCell<Vec<u8>>>);

impl std::io::Write for Written {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Runs a command of the `kontor` program on the device on `host`, with its
/// secrets in `keys`: `args` are its words and options, as after `kontor`,
/// and `input` what it would read. Gives what it wrote, and its warnings.
///
/// # Errors
///
/// What the program would have said before it stopped.
pub async fn command<H: Host>(
    host: H,
    keys: Rc<dyn Keystore>,
    args: impl IntoIterator<Item = String>,
    input: Vec<u8>,
) -> Result<(Vec<u8>, String), Failure> {
    let (out, err) = (Written::default(), Written::default());
    let io = Io {
        input: Box::new(std::io::Cursor::new(input)),
        out: Box::new(out.clone()),
        err: Box::new(err.clone()),
    };
    cli::run(Options::new(host, keys, io, args)?).await?;
    let warnings = String::from_utf8_lossy(&err.0.borrow()).into_owned();
    Ok((out.0.take(), warnings))
}
