//! The device's host in a browser: what `kontor::Host` asks for, from what
//! [`crate::browser`] offers.

use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::vec::Vec;

use kontor::host::{Requests, Rows};
use kontor::{Failure, Host};
use kontor_caps::{
    BlockReader, BlockStore, IoError, PageBuf, PeerIdentity, SegmentPos, Synced, WallClock,
};
use kontor_ir::Column;
use kontor_types::PageSize;

use crate::browser::{Clock, Database, FetchLog, FetchWitness, IdbPages, Opfs, OpfsPages, Random};
use crate::files::Files;
use crate::link::WsDialer;
use crate::pages::{PageStore, Pages};

/// Where pages are kept: OPFS in a worker that can, IndexedDB elsewhere
/// (D-88).
pub enum Backend {
    /// A file in the Origin Private File System.
    Opfs(OpfsPages),
    /// An IndexedDB object store.
    Idb(IdbPages),
}

impl Pages for Backend {
    async fn count(&self) -> Result<u64, IoError> {
        match self {
            Self::Opfs(p) => p.count().await,
            Self::Idb(p) => p.count().await,
        }
    }

    async fn load(&self, index: u64, buf: &mut [u8]) -> Result<(), IoError> {
        match self {
            Self::Opfs(p) => p.load(index, buf).await,
            Self::Idb(p) => p.load(index, buf).await,
        }
    }

    async fn save(&self, index: u64, pages: &[Vec<u8>]) -> Result<(), IoError> {
        match self {
            Self::Opfs(p) => p.save(index, pages).await,
            Self::Idb(p) => p.save(index, pages).await,
        }
    }
}

/// A device's store of pages in the browser.
pub struct Store(PageStore<Backend>, Browser);

impl BlockReader for Store {
    async fn read(&self, at: SegmentPos, buf: &mut PageBuf) -> Result<(), IoError> {
        self.0.read(at, buf).await
    }
}

impl BlockStore for Store {
    async fn append(&self, page: &PageBuf) -> Result<SegmentPos, IoError> {
        self.0.append(page).await
    }

    /// Saves the small files that changed first: the sealed keys a page
    /// refers to (a key tree's root, deposited just before) must be durable
    /// before the page is, as on a file system (D-91).
    async fn sync(&self) -> Result<Synced, IoError> {
        self.1.save().await?;
        self.0.sync().await
    }
}

/// Where the device's pages and files are.
#[derive(Clone)]
pub enum Kept {
    /// In OPFS, with the small files in IndexedDB.
    Opfs(Opfs, Database),
    /// In IndexedDB.
    Idb(Database),
}

/// A device in a browser.
#[derive(Clone)]
pub struct Browser {
    kept: Kept,
    files: Files,
}

impl Browser {
    /// The device kept in `kept`, with its small files `files`.
    pub const fn new(kept: Kept, files: Files) -> Self {
        Self { kept, files }
    }

    /// Lets go of its OPFS files, so that another worker may open them.
    pub fn release(&self) {
        if let Kept::Opfs(files, _) = &self.kept {
            files.close();
        }
    }

    /// Where its pages are kept, in words.
    pub const fn storage(&self) -> &'static str {
        match self.kept {
            Kept::Opfs(..) => "opfs",
            Kept::Idb(_) => "indexeddb",
        }
    }

    /// Writes the small files that changed, and returns once they are
    /// durable.
    ///
    /// # Errors
    ///
    /// If they cannot be written.
    pub async fn save(&self) -> Result<(), IoError> {
        let changed = self.files.changed();
        let db = match &self.kept {
            Kept::Opfs(_, db) | Kept::Idb(db) => db,
        };
        if let Err(e) = db.save_files(&changed).await {
            // They stay to be saved.
            for (name, bytes) in changed {
                self.files.put(&name, bytes);
            }
            return Err(e);
        }
        Ok(())
    }
}

fn not_here(what: &str) -> Failure {
    format!("{what} is not possible in a browser: use the kontor program").into()
}

impl Host for Browser {
    type Store = Store;
    type Entropy = Random;
    type Dialer = WsDialer;
    type Witness = FetchWitness;
    type Log = FetchLog;

    fn entropy(&self) -> Result<Random, Failure> {
        Ok(Random)
    }

    fn clock(&self) -> Rc<dyn WallClock> {
        Rc::new(Clock)
    }

    fn store(&self, name: &str, size: PageSize) -> Result<Store, Failure> {
        let backend = match &self.kept {
            Kept::Opfs(files, _) => {
                let bytes = u64::try_from(size.to_usize()?)?;
                Backend::Opfs(OpfsPages::new(files.clone(), name, bytes))
            }
            Kept::Idb(db) => Backend::Idb(IdbPages::new(db.clone(), name)),
        };
        Ok(Store(PageStore::new(backend, size), self.clone()))
    }

    fn dialer(
        &self,
        seed: &[u8; 32],
        to: PeerIdentity,
        address: &str,
    ) -> Result<WsDialer, Failure> {
        Ok(WsDialer::new(seed, to, address)?)
    }

    fn witness(&self, url: &str) -> Result<FetchWitness, Failure> {
        Ok(FetchWitness(url.into()))
    }

    fn log(&self, url: &str) -> Result<FetchLog, Failure> {
        Ok(FetchLog(url.into()))
    }

    fn create(&self) -> Result<(), Failure> {
        Ok(())
    }

    fn read(&self, name: &str) -> Result<Option<Vec<u8>>, Failure> {
        Ok(self.files.get(name))
    }

    fn write(&self, name: &str, bytes: &[u8]) -> Result<(), Failure> {
        self.files.put(name, bytes.to_vec());
        Ok(())
    }

    fn append(&self, _: &str, _: &[u8]) -> Result<(), Failure> {
        Err(not_here("serving as a delegate"))
    }

    fn file(&self, _: &str) -> Result<Vec<u8>, Failure> {
        Err(not_here("reading a file by name"))
    }

    fn sqlite(&self, _: &str, _: &str, _: &[Column]) -> Result<Rows, Failure> {
        Err(not_here("importing from SQLite"))
    }

    fn listen(&self, _: &str, _: &[u8; 32]) -> Result<Box<dyn Requests>, Failure> {
        Err(not_here("serving as a delegate"))
    }
}
