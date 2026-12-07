//! The JavaScript API.
//!
//! ```js
//! import init, { Device, persist } from "./kontor_web.js";
//! await init();
//! const granted = await persist();            // D-90: warn if false
//! const device = await Device.load("alice", prf); // prf: a passkey's PRF output, or undefined
//! await device.command(["key", "--log", "example.com/alice"]);
//! const application = (await device.command(["apply", "--node", "<id>@wss://node.example/kontor",
//!                                            "--no-witness"])).out;
//! // ... an admin runs `kontor add member` with it ...
//! const db = await device.open();
//! const a = await db.run("SELECT * FROM shop.orders WHERE total > $1", [100]);
//! ```
//!
//! Values cross as JavaScript has them: `null`, booleans, numbers (whole
//! ones within 2^53 are integers), `BigInt`s, strings and `Uint8Array`s.
//! Integers beyond 2^53 come back as `BigInt`s; values of other types come
//! back as text.

use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;

use js_sys::{Array, BigInt, Object, Reflect, Uint8Array};
use kontor::{Answer, Value};
use kontor_ir::value::Float;
use wasm_bindgen::JsCast as _;
use wasm_bindgen::prelude::*;

use crate::browser::{self, Database, Opfs};
use crate::files::Files;
use crate::host::{Browser, Kept};
use crate::keys::Keys;

/// The largest integer a JavaScript number holds exactly.
const SAFE: i64 = (1 << 53) - 1;

fn fail(e: impl core::fmt::Display) -> JsError {
    JsError::new(&e.to_string())
}

/// Asks the browser to keep this origin's storage until the person clears
/// it (D-90). If it says no, the application should tell the person: the
/// browser may evict the device's data, and writes not yet taken by a node
/// would be lost with it. Ask from a page: a worker cannot.
///
/// # Errors
///
/// If the browser cannot be asked, as in a worker.
#[wasm_bindgen]
pub async fn persist() -> Result<bool, JsError> {
    browser::persist().await.map_err(fail)
}

/// A device in this browser.
#[wasm_bindgen]
pub struct Device {
    host: Browser,
    keys: Keys,
}

/// What a command wrote.
#[wasm_bindgen(getter_with_clone)]
pub struct Said {
    /// Its output.
    pub out: Vec<u8>,
    /// Its warnings.
    pub warnings: String,
}

/// The small file that says where a device's pages are kept.
const STORAGE: &str = "storage";

#[wasm_bindgen]
impl Device {
    /// The device named `name` in this browser, made by the first command.
    /// `prf` is the 32-byte output of a passkey's WebAuthn PRF extension:
    /// with it, the device's keys are kept, sealed under it (D-91);
    /// without, they are held for this session only (D-92). Made in a
    /// worker, its pages are kept in the Origin Private File System, and it
    /// loads only in a worker after; made elsewhere, in IndexedDB (D-88).
    ///
    /// # Errors
    ///
    /// If `prf` is not 32 bytes, or is missing for a device whose keys are
    /// sealed under a passkey, or the browser's storage cannot be opened.
    pub async fn load(name: String, prf: Option<Vec<u8>>) -> Result<Self, JsError> {
        let prf = match prf {
            Some(p) => Some(
                <[u8; 32]>::try_from(p.as_slice())
                    .map_err(|_| fail("a passkey's PRF output is 32 bytes"))?,
            ),
            None => None,
        };
        let db = Database::open(&name).await.map_err(fail)?;
        let files = Files::loaded(db.files().await.map_err(fail)?);
        // Where its pages are is chosen once, when it is made, and kept: a
        // device loaded where it was not made would otherwise find no pages.
        let opfs = match files.get(STORAGE).as_deref() {
            Some(b"opfs") if !browser::has_opfs() => {
                return Err(fail(
                    "this device keeps its pages in OPFS: load it in a dedicated worker",
                ));
            }
            Some(b"opfs") => true,
            Some(b"indexeddb") => false,
            Some(_) => return Err(fail("this device's storage is not one this build knows")),
            None => {
                let opfs = browser::has_opfs();
                let chosen: &[u8] = if opfs { b"opfs" } else { b"indexeddb" };
                files.put(STORAGE, chosen.to_vec());
                db.save_files(&files.changed()).await.map_err(fail)?;
                opfs
            }
        };
        let kept = if opfs {
            Kept::Opfs(Opfs::new(&name), db)
        } else {
            Kept::Idb(db)
        };
        let keys = Keys::new(prf, &name, files.clone());
        if !keys.kept() && keys.sealed() {
            return Err(fail(
                "this device's keys are sealed under a passkey: load it with the passkey's PRF output",
            ));
        }
        Ok(Self {
            host: Browser::new(kept, files),
            keys,
        })
    }

    /// Runs a command of the `kontor` program on this device: `args` as
    /// after `kontor`, such as `["key", "--log", "example.com/alice"]`, with
    /// `input` as what it would read. The device's settings and sealed keys
    /// are saved before it returns.
    ///
    /// # Errors
    ///
    /// What the program would have said before it stopped.
    pub async fn command(
        &self,
        args: Vec<String>,
        input: Option<Vec<u8>>,
    ) -> Result<Said, JsError> {
        let keys: Rc<dyn kontor::Keystore> = Rc::new(self.keys.clone());
        let ran =
            kontor::run_command(self.host.clone(), keys, args, input.unwrap_or_default()).await;
        self.host.save().await.map_err(fail)?;
        let (out, warnings) = ran.map_err(fail)?;
        Ok(Said { out, warnings })
    }

    /// Opens the device's domain. It checks the node's history with the
    /// witness, and sends writes queued while offline; if the node cannot
    /// be reached, it opens offline.
    ///
    /// # Errors
    ///
    /// If the device was not set up, or the node or the witness cannot be
    /// trusted.
    pub async fn open(&self) -> Result<Domain, JsError> {
        let keys: Rc<dyn kontor::Keystore> = Rc::new(self.keys.clone());
        let opened = kontor::Domain::open(self.host.clone(), keys).await;
        self.host.save().await.map_err(fail)?;
        Ok(Domain {
            inner: Some(opened.map_err(fail)?),
            host: self.host.clone(),
        })
    }

    /// Whether the device's keys outlive this session: it was loaded with
    /// a passkey's PRF output (D-91, D-92).
    #[wasm_bindgen(getter)]
    pub fn kept(&self) -> bool {
        self.keys.kept()
    }

    /// Lets go of the device's files, so that another worker may load it.
    /// Commands and domains opened from it must not be used after.
    pub fn release(&self) {
        self.host.release();
    }

    /// Where its pages are: `"opfs"` or `"indexeddb"`.
    #[wasm_bindgen(getter)]
    pub fn storage(&self) -> String {
        self.host.storage().into()
    }
}

/// A device's domain, open.
#[wasm_bindgen]
pub struct Domain {
    inner: Option<kontor::Domain<Browser>>,
    host: Browser,
}

#[wasm_bindgen]
impl Domain {
    /// Runs one statement with values for its parameters (`$1`, `$2`...),
    /// and gives `{ columns, rows, changed }`. Writes commit unless a
    /// transaction is open; offline, they are queued, tentative until a
    /// node takes them (D-89).
    ///
    /// # Errors
    ///
    /// Why the statement did nothing.
    pub async fn run(&mut self, sql: String, params: Option<Array>) -> Result<JsValue, JsError> {
        let params = params
            .map(|a| a.iter().map(value).collect::<Result<Vec<_>, _>>())
            .transpose()?
            .unwrap_or_default();
        let d = self
            .inner
            .as_mut()
            .ok_or_else(|| fail("the domain is closed"))?;
        let ran = d.run(&sql, &params).await;
        self.host.save().await.map_err(fail)?;
        answer(ran.map_err(fail)?)
    }

    /// Whether the node could be reached when the domain was opened.
    #[wasm_bindgen(getter)]
    pub fn online(&self) -> bool {
        self.inner.as_ref().is_some_and(kontor::Domain::online)
    }

    /// Closes the domain, and checks the node's history with the witness
    /// once more.
    ///
    /// # Errors
    ///
    /// If the witness does not confirm what the node showed.
    pub async fn close(&mut self) -> Result<(), JsError> {
        let d = self
            .inner
            .take()
            .ok_or_else(|| fail("the domain is closed"))?;
        let closed = d.close().await;
        self.host.save().await.map_err(fail)?;
        closed.map_err(fail)
    }
}

/// A JavaScript value as a parameter.
fn value(v: JsValue) -> Result<Value, JsError> {
    if v.is_null() || v.is_undefined() {
        return Ok(Value::Null);
    }
    if let Some(b) = v.as_bool() {
        return Ok(Value::Bool(b));
    }
    if let Some(s) = v.as_string() {
        return Ok(Value::Text(s));
    }
    if let Some(n) = v.as_f64() {
        let whole = n.fract() == 0.0 && n.abs() <= 9_007_199_254_740_991.0;
        if whole && let Ok(i) = format!("{n:.0}").parse::<i64>() {
            return Ok(Value::Int(i));
        }
        return Ok(Value::Float(Float::new(n)));
    }
    if let Ok(b) = v.clone().dyn_into::<BigInt>() {
        let i = i64::try_from(b).map_err(|_| fail("an integer beyond 64 bits"))?;
        return Ok(Value::Int(i));
    }
    if let Ok(b) = v.dyn_into::<Uint8Array>() {
        return Ok(Value::Bytes(b.to_vec()));
    }
    Err(fail(
        "a parameter is null, a boolean, a number, a BigInt, a string or a Uint8Array",
    ))
}

/// A value as JavaScript has it.
fn cell(v: Value) -> JsValue {
    match v {
        Value::Null => JsValue::NULL,
        Value::Bool(b) => b.into(),
        Value::Int(i) if (-SAFE..=SAFE).contains(&i) => {
            // Exact: within 2^53.
            JsValue::from_f64(format!("{i}").parse::<f64>().unwrap_or(f64::NAN))
        }
        Value::Int(i) => BigInt::from(i).into(),
        Value::Float(f) => JsValue::from_f64(f.get()),
        Value::Text(s) => s.into(),
        Value::Bytes(b) => Uint8Array::from(b.as_slice()).into(),
        v => kontor_ir::value::to_text(&v).unwrap_or_default().into(),
    }
}

fn answer(a: Answer) -> Result<JsValue, JsError> {
    let o = Object::new();
    let columns: Array = a.columns.into_iter().map(JsValue::from).collect();
    let rows: Array = a
        .rows
        .into_iter()
        .map(|r| -> JsValue { r.into_iter().map(cell).collect::<Array>().into() })
        .collect();
    let changed = u32::try_from(a.changed).map_or(f64::MAX, f64::from);
    let set = |k: &str, v: &JsValue| Reflect::set(&o, &k.into(), v).map(|_| ());
    set("columns", &columns)
        .and_then(|()| set("rows", &rows))
        .and_then(|()| set("changed", &JsValue::from_f64(changed)))
        .map_err(|_| fail("the answer could not be made"))?;
    Ok(o.into())
}
