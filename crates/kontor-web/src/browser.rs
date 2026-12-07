//! What the browser offers, as the engine uses it: IndexedDB, the Origin
//! Private File System, `fetch`, persistent storage, randomness and the
//! time. Each works in a page and in a worker.

use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

use js_sys::{Array, Function, Object, Promise, Reflect, Uint8Array};
use kontor_caps::{Entropy, EntropyError, IoError, UnixTime, WallClock};
use kontor_witness::anchor::Anchors;
use kontor_witness::tiles::Tiles;
use kontor_witness::{Cosigner, Response as Answered};
use wasm_bindgen::JsValue;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    FileSystemDirectoryHandle, FileSystemFileHandle, FileSystemGetFileOptions,
    FileSystemReadWriteOptions, FileSystemSyncAccessHandle, IdbDatabase, IdbFactory, IdbRequest,
    IdbTransaction, IdbTransactionMode, Request, RequestInit, Response, StorageManager, Window,
    WorkerGlobalScope,
};

use crate::pages::Pages;

/// Why the browser refused, in words.
pub fn reason(e: &JsValue) -> String {
    if let Some(e) = e.dyn_ref::<js_sys::Error>() {
        return String::from(e.message());
    }
    e.as_string()
        .unwrap_or_else(|| "the browser refused".into())
}

/// The page or the worker this runs in.
enum Scope {
    Page(Window),
    Worker(WorkerGlobalScope),
}

fn scope() -> Result<Scope, String> {
    let global = js_sys::global();
    if let Some(w) = global.dyn_ref::<Window>() {
        return Ok(Scope::Page(w.clone()));
    }
    global
        .dyn_into::<WorkerGlobalScope>()
        .map(Scope::Worker)
        .map_err(|_| "neither a page nor a worker".into())
}

fn indexed_db() -> Result<IdbFactory, String> {
    let f = match scope()? {
        Scope::Page(w) => w.indexed_db(),
        Scope::Worker(w) => w.indexed_db(),
    };
    f.map_err(|e| reason(&e))?
        .ok_or_else(|| "this browser has no IndexedDB".into())
}

fn storage() -> Result<StorageManager, String> {
    Ok(match scope()? {
        Scope::Page(w) => w.navigator().storage(),
        Scope::Worker(w) => w.navigator().storage(),
    })
}

/// Whether this is a worker that can use OPFS's synchronous access handles
/// (D-88).
pub fn has_opfs() -> bool {
    matches!(scope(), Ok(Scope::Worker(_)))
        && Reflect::has(&js_sys::global(), &"FileSystemSyncAccessHandle".into()).unwrap_or(false)
}

/// Asks the browser to keep this origin's storage until the person clears
/// it (D-90): whether it agreed.
///
/// # Errors
///
/// If the browser cannot be asked.
pub async fn persist() -> Result<bool, String> {
    let asked = storage()?.persist().map_err(|e| reason(&e))?;
    let granted = JsFuture::from(asked).await.map_err(|e| reason(&e))?;
    Ok(granted.as_bool().unwrap_or(false))
}

/// A promise that settles when `request` does, with its result.
async fn settled(request: &IdbRequest) -> Result<JsValue, IoError> {
    let r = request.clone();
    let p = Promise::new(&mut |resolve: Function, reject: Function| {
        let (ok, req) = (resolve, r.clone());
        let on_ok = Closure::once_into_js(move || {
            let _ = ok.call1(&JsValue::NULL, &req.result().unwrap_or(JsValue::UNDEFINED));
        });
        let on_err = Closure::once_into_js(move || {
            let _ = reject.call0(&JsValue::NULL);
        });
        r.set_onsuccess(Some(on_ok.unchecked_ref()));
        r.set_onerror(Some(on_err.unchecked_ref()));
    });
    JsFuture::from(p).await.map_err(|_| IoError::Device)
}

/// A promise that settles when `tx` commits, or fails.
async fn committed(tx: &IdbTransaction) -> Result<(), IoError> {
    let t = tx.clone();
    let p = Promise::new(&mut |resolve: Function, reject: Function| {
        let on_ok = Closure::once_into_js(move || {
            let _ = resolve.call0(&JsValue::NULL);
        });
        let reject = Rc::new(reject);
        let r2 = Rc::clone(&reject);
        let on_err = Closure::once_into_js(move || {
            let _ = reject.call0(&JsValue::NULL);
        });
        let on_abort = Closure::once_into_js(move || {
            let _ = r2.call0(&JsValue::NULL);
        });
        t.set_oncomplete(Some(on_ok.unchecked_ref()));
        t.set_onerror(Some(on_err.unchecked_ref()));
        t.set_onabort(Some(on_abort.unchecked_ref()));
    });
    JsFuture::from(p)
        .await
        .map(|_| ())
        .map_err(|_| IoError::Device)
}

/// The object stores of a device's database.
const STORES: [&str; 3] = ["files", "pages/log", "pages/data"];

/// The device's IndexedDB database, named for it.
#[derive(Clone)]
pub struct Database(Rc<IdbDatabase>);

impl Database {
    /// Opens the database of the device named `name`, made the first time.
    ///
    /// # Errors
    ///
    /// If the browser refuses.
    pub async fn open(name: &str) -> Result<Self, String> {
        let request = indexed_db()?
            .open_with_u32(&["kontor/", name].concat(), 1)
            .map_err(|e| reason(&e))?;
        let r = request.clone();
        let upgrade = Closure::<dyn FnMut()>::new(move || {
            if let Ok(db) = r.result().and_then(JsCast::dyn_into::<IdbDatabase>) {
                for s in STORES {
                    if !db.object_store_names().contains(s) {
                        let _ = db.create_object_store(s);
                    }
                }
            }
        });
        request.set_onupgradeneeded(Some(upgrade.as_ref().unchecked_ref()));
        let db = settled(&request).await;
        request.set_onupgradeneeded(None);
        drop(upgrade);
        let db = db.map_err(|_| "IndexedDB refused to open the device's database")?;
        let db = db
            .dyn_into::<IdbDatabase>()
            .map_err(|_| "IndexedDB gave something else")?;
        Ok(Self(Rc::new(db)))
    }

    fn tx(&self, store: &str, write: bool) -> Result<IdbTransaction, IoError> {
        let mode = if write {
            IdbTransactionMode::Readwrite
        } else {
            IdbTransactionMode::Readonly
        };
        if !write {
            return self
                .0
                .transaction_with_str_and_mode(store, mode)
                .map_err(|_| IoError::Device);
        }
        // A write is durable when it commits: ask for that explicitly,
        // where browsers would otherwise relax it.
        let options = Object::new();
        let _ = Reflect::set(&options, &"durability".into(), &"strict".into());
        let transaction = Reflect::get(&self.0, &"transaction".into())
            .ok()
            .and_then(|f| f.dyn_into::<Function>().ok())
            .ok_or(IoError::Device)?;
        let tx = transaction
            .call3(&self.0, &store.into(), &"readwrite".into(), &options)
            .map_err(|_| IoError::Device)?;
        tx.dyn_into::<IdbTransaction>().map_err(|_| IoError::Device)
    }

    /// Every small file.
    ///
    /// # Errors
    ///
    /// If they cannot be read.
    pub async fn files(&self) -> Result<BTreeMap<String, Vec<u8>>, IoError> {
        let tx = self.tx("files", false)?;
        let store = tx.object_store("files").map_err(|_| IoError::Device)?;
        let keys = settled(&store.get_all_keys().map_err(|_| IoError::Device)?).await?;
        let values = settled(&store.get_all().map_err(|_| IoError::Device)?).await?;
        let (keys, values) = (Array::from(&keys), Array::from(&values));
        let mut files = BTreeMap::new();
        for (k, v) in keys.iter().zip(values.iter()) {
            let name = k.as_string().ok_or(IoError::Device)?;
            files.insert(name, Uint8Array::new(&v).to_vec());
        }
        Ok(files)
    }

    /// Writes `files` in one transaction, and returns once it committed.
    ///
    /// # Errors
    ///
    /// If they cannot be written.
    pub async fn save_files(&self, files: &[(String, Vec<u8>)]) -> Result<(), IoError> {
        if files.is_empty() {
            return Ok(());
        }
        let tx = self.tx("files", true)?;
        let store = tx.object_store("files").map_err(|_| IoError::Device)?;
        for (name, bytes) in files {
            let value = Uint8Array::from(bytes.as_slice());
            store
                .put_with_key(&value, &name.into())
                .map_err(|_| IoError::Device)?;
        }
        committed(&tx).await
    }
}

/// Pages in an IndexedDB object store, one record each, keyed by index.
pub struct IdbPages {
    db: Database,
    store: String,
}

impl IdbPages {
    /// The pages of the store named `name` (`log` or `data`).
    pub fn new(db: Database, name: &str) -> Self {
        Self {
            db,
            store: ["pages/", name].concat(),
        }
    }
}

fn key(index: u64) -> Result<JsValue, IoError> {
    // Indexes stay far below 2^53, where numbers are exact.
    let n = u32::try_from(index).map_err(|_| IoError::Full)?;
    Ok(JsValue::from(n))
}

impl Pages for IdbPages {
    async fn count(&self) -> Result<u64, IoError> {
        let tx = self.db.tx(&self.store, false)?;
        let store = tx.object_store(&self.store).map_err(|_| IoError::Device)?;
        let n = settled(&store.count().map_err(|_| IoError::Device)?).await?;
        let n = n.as_f64().ok_or(IoError::Device)?;
        // A count is a whole number below 2^53.
        let n = format!("{n:.0}")
            .parse::<u64>()
            .map_err(|_| IoError::Device)?;
        Ok(n)
    }

    async fn load(&self, index: u64, buf: &mut [u8]) -> Result<(), IoError> {
        let tx = self.db.tx(&self.store, false)?;
        let store = tx.object_store(&self.store).map_err(|_| IoError::Device)?;
        let page = settled(&store.get(&key(index)?).map_err(|_| IoError::Device)?).await?;
        if page.is_undefined() {
            return Err(IoError::OutOfRange);
        }
        let page = Uint8Array::new(&page);
        if usize::try_from(page.length()).ok() != Some(buf.len()) {
            return Err(IoError::SizeMismatch);
        }
        page.copy_to(buf);
        Ok(())
    }

    async fn save(&self, index: u64, pages: &[Vec<u8>]) -> Result<(), IoError> {
        let tx = self.db.tx(&self.store, true)?;
        let store = tx.object_store(&self.store).map_err(|_| IoError::Device)?;
        let mut at = index;
        for p in pages {
            let value = Uint8Array::from(p.as_slice());
            store
                .put_with_key(&value, &key(at)?)
                .map_err(|_| IoError::Device)?;
            at = at.checked_add(1).ok_or(IoError::Full)?;
        }
        committed(&tx).await
    }
}

/// Open OPFS files of the device, by name, shared by the stores that use
/// them: a file has one synchronous access handle at a time.
#[derive(Clone, Default)]
pub struct Opfs {
    dir: String,
    handles: Rc<RefCell<BTreeMap<String, FileSystemSyncAccessHandle>>>,
}

impl Opfs {
    /// The files of the device named `name`, in a directory of its own.
    pub fn new(name: &str) -> Self {
        Self {
            dir: ["kontor-", name].concat(),
            handles: Rc::default(),
        }
    }

    async fn handle(&self, file: &str) -> Result<FileSystemSyncAccessHandle, IoError> {
        if let Some(h) = self.handles.borrow().get(file) {
            return Ok(h.clone());
        }
        let root = storage().map_err(|_| IoError::Device)?.get_directory();
        let root: FileSystemDirectoryHandle = JsFuture::from(root)
            .await
            .map_err(|_| IoError::Device)?
            .unchecked_into();
        let make = web_sys::FileSystemGetDirectoryOptions::new();
        make.set_create(true);
        let dir = JsFuture::from(root.get_directory_handle_with_options(&self.dir, &make))
            .await
            .map_err(|_| IoError::Device)?;
        let dir: FileSystemDirectoryHandle = dir.unchecked_into();
        let create = FileSystemGetFileOptions::new();
        create.set_create(true);
        let f: FileSystemFileHandle =
            JsFuture::from(dir.get_file_handle_with_options(file, &create))
                .await
                .map_err(|_| IoError::Device)?
                .unchecked_into();
        let h: FileSystemSyncAccessHandle = JsFuture::from(f.create_sync_access_handle())
            .await
            .map_err(|_| IoError::Device)?
            .unchecked_into();
        // Another call may have opened it meanwhile: keep the first.
        let mut handles = self.handles.borrow_mut();
        if let Some(first) = handles.get(file) {
            h.close();
            return Ok(first.clone());
        }
        handles.insert(file.into(), h.clone());
        Ok(h)
    }

    /// Closes the files, so that another worker may open them.
    pub fn close(&self) {
        for (_, h) in core::mem::take(&mut *self.handles.borrow_mut()) {
            h.close();
        }
    }
}

/// Pages in an OPFS file, page `i` at `i` times the page size, written and
/// flushed through a synchronous access handle (D-88).
pub struct OpfsPages {
    files: Opfs,
    file: String,
    size: u64,
}

impl OpfsPages {
    /// The pages of the store named `name`, of `size` bytes each.
    pub fn new(files: Opfs, name: &str, size: u64) -> Self {
        Self {
            files,
            file: [name, ".pages"].concat(),
            size,
        }
    }

    fn at(&self, index: u64) -> Result<FileSystemReadWriteOptions, IoError> {
        let offset = index.checked_mul(self.size).ok_or(IoError::Full)?;
        let offset = u32::try_from(offset)
            .map(f64::from)
            .or_else(|_| format!("{offset}").parse::<f64>())
            .map_err(|_| IoError::Full)?;
        let o = FileSystemReadWriteOptions::new();
        o.set_at(offset);
        Ok(o)
    }
}

/// A whole number of bytes, as the browser gives it.
fn bytes(n: f64) -> Result<u64, IoError> {
    format!("{n:.0}")
        .parse::<u64>()
        .map_err(|_| IoError::Device)
}

impl Pages for OpfsPages {
    async fn count(&self) -> Result<u64, IoError> {
        let h = self.files.handle(&self.file).await?;
        let len = bytes(h.get_size().map_err(|_| IoError::Device)?)?;
        // A page torn by a crash is not one.
        len.checked_div(self.size).ok_or(IoError::Device)
    }

    async fn load(&self, index: u64, buf: &mut [u8]) -> Result<(), IoError> {
        let h = self.files.handle(&self.file).await?;
        let n = h
            .read_with_u8_array_and_options(buf, &self.at(index)?)
            .map_err(|_| IoError::Device)?;
        if usize::try_from(bytes(n)?).ok() != Some(buf.len()) {
            return Err(IoError::OutOfRange);
        }
        Ok(())
    }

    async fn save(&self, index: u64, pages: &[Vec<u8>]) -> Result<(), IoError> {
        let h = self.files.handle(&self.file).await?;
        let mut at = index;
        for p in pages {
            let n = h
                .write_with_u8_array_and_options(p, &self.at(at)?)
                .map_err(|_| IoError::Full)?;
            if usize::try_from(bytes(n)?).ok() != Some(p.len()) {
                return Err(IoError::Full);
            }
            at = at.checked_add(1).ok_or(IoError::Full)?;
        }
        h.flush().map_err(|_| IoError::Device)
    }
}

/// Randomness: `crypto.getRandomValues`.
pub struct Random;

impl Entropy for Random {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), EntropyError> {
        getrandom::fill(buf).map_err(|_| EntropyError::Unavailable)
    }
}

/// The time of day: `Date.now()`.
pub struct Clock;

impl WallClock for Clock {
    fn now(&self) -> Result<UnixTime, kontor_caps::ClockError> {
        let ms = js_sys::Date::now();
        let ms = format!("{ms:.0}")
            .parse::<u64>()
            .map_err(|_| kontor_caps::ClockError)?;
        Ok(UnixTime::from_millis(ms))
    }
}

/// `fetch`: the status and body of the answer.
async fn fetch(method: &str, url: &str, body: Option<&[u8]>) -> Result<(u16, Vec<u8>), IoError> {
    let init = RequestInit::new();
    init.set_method(method);
    if let Some(b) = body {
        init.set_body(&Uint8Array::from(b).into());
    }
    let request = Request::new_with_str_and_init(url, &init).map_err(|_| IoError::Device)?;
    let answer = match scope().map_err(|_| IoError::Device)? {
        Scope::Page(w) => w.fetch_with_request(&request),
        Scope::Worker(w) => w.fetch_with_request(&request),
    };
    let answer: Response = JsFuture::from(answer)
        .await
        .map_err(|_| IoError::Device)?
        .unchecked_into();
    let status = answer.status();
    let body = JsFuture::from(answer.array_buffer().map_err(|_| IoError::Device)?)
        .await
        .map_err(|_| IoError::Device)?;
    Ok((status, Uint8Array::new(&body).to_vec()))
}

/// The URL `base` with `path` added, as the native client adds it.
fn join(base: &str, path: &str) -> String {
    [base.trim_end_matches('/'), "/", path].concat()
}

/// A C2SP witness, over `fetch` (D-249). The witness must allow this
/// page's origin (CORS).
pub struct FetchWitness(pub String);

impl Cosigner for FetchWitness {
    async fn add_checkpoint(&mut self, request: &str) -> Result<Answered, IoError> {
        let url = join(&self.0, "add-checkpoint");
        let (status, body) = fetch("POST", &url, Some(request.as_bytes())).await?;
        let body = String::from_utf8(body).map_err(|_| IoError::Device)?;
        Ok(Answered { status, body })
    }
}

/// A C2SP tiled log, over `fetch`.
pub struct FetchLog(pub String);

impl Tiles for FetchLog {
    async fn fetch(&mut self, path: &str) -> Result<Vec<u8>, IoError> {
        match fetch("GET", &join(&self.0, path), None).await? {
            (200, body) => Ok(body),
            (404, _) => Err(IoError::OutOfRange),
            _ => Err(IoError::Device),
        }
    }
}

impl Anchors for FetchLog {
    async fn add(&mut self, entry: &[u8]) -> Result<u64, IoError> {
        match fetch("POST", &join(&self.0, "add"), Some(entry)).await? {
            (200, body) => str::from_utf8(&body)
                .ok()
                .and_then(|b| b.trim_end().parse().ok())
                .ok_or(IoError::Device),
            _ => Err(IoError::Device),
        }
    }
}
