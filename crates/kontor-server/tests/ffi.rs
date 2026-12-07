//! Kontor from other languages: through the UniFFI interface, and through
//! the C ABI as a C program calls it, against a node in another process.

#![cfg(any(unix, windows))]
#![expect(unsafe_code, reason = "it calls the C ABI as C does (UNSAFE.md)")]
#![expect(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "test-only crate: a panic is a test failure (D-76); it starts and kills the node"
)]

extern crate alloc;

mod common;

use alloc::ffi::CString;
use core::ffi::{CStr, c_char};
use core::ptr;
use std::path::{Path, PathBuf};

use kontor_ffi::c::{
    KONTOR_BYTES, KONTOR_INT, KONTOR_NULL, KONTOR_TEXT, kontor_answer_bytes, kontor_answer_changed,
    kontor_answer_column, kontor_answer_columns, kontor_answer_free, kontor_answer_int,
    kontor_answer_rows, kontor_answer_type, kontor_close, kontor_online, kontor_open,
    kontor_params_bytes, kontor_params_free, kontor_params_int, kontor_params_new,
    kontor_params_null, kontor_params_text, kontor_run, kontor_string_free,
};
use kontor_ffi::{Answer, Cell, Domain, KontorError};

use common::{at, kontor, new_device, node};

fn domain(name: &str) -> (PathBuf, common::Server) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let device = dir.join("device");
    let (id, _) = new_device(&device);
    let server = node(&dir, "127.0.0.1:0", &[id]);
    let init = ["init", "--node", &at(&server), "--no-witness"];
    kontor(&device, &init, "").unwrap();
    (device, server)
}

#[test]
fn uniffi_runs_statements() {
    let (device, _server) = domain("kontor-uniffi");
    let d = Domain::open(device.to_str().unwrap().into()).unwrap();
    assert!(d.online().unwrap());
    let run = |sql: &str, params: Vec<Cell>| d.run(sql.into(), params);
    run("CREATE KEYSPACE app", Vec::new()).unwrap();
    let create = "CREATE TABLE app.t (id INT PRIMARY KEY, name TEXT, blob BYTEA, at DATE)";
    run(create, Vec::new()).unwrap();
    let insert = "INSERT INTO app.t VALUES ($1, $2, $3, CAST($4 AS DATE))";
    let a = run(
        insert,
        vec![
            Cell::Int { value: 1 },
            Cell::Text {
                value: "one".into(),
            },
            Cell::Bytes {
                value: vec![0, 255],
            },
            Cell::Text {
                value: "2026-12-06".into(),
            },
        ],
    )
    .unwrap();
    assert_eq!(a.changed, 1);
    let a = run("SELECT id, name, blob, at FROM app.t", Vec::new()).unwrap();
    let want = Answer {
        columns: vec!["id".into(), "name".into(), "blob".into(), "at".into()],
        rows: vec![vec![
            Cell::Int { value: 1 },
            Cell::Text {
                value: "one".into(),
            },
            Cell::Bytes {
                value: vec![0, 255],
            },
            Cell::Text {
                value: "2026-12-06".into(),
            },
        ]],
        changed: 0,
    };
    assert_eq!(a, want);
    let Err(KontorError::Failed { reason }) = run("SELEC", Vec::new()) else {
        panic!("a statement that does not parse ran");
    };
    assert!(!reason.is_empty());
    assert!(Domain::open(device.join("none").to_str().unwrap().into()).is_err());
}

/// Runs `sql` through the C ABI, and gives the answer or the error.
///
/// # Safety
///
/// `k` came from `kontor_open` and is open.
unsafe fn run(
    k: *const kontor_ffi::c::Kontor,
    sql: &str,
    bind: impl FnOnce(*mut kontor_ffi::c::Params),
) -> Result<*mut kontor_ffi::c::Answer, String> {
    let sql = CString::new(sql).unwrap();
    let p = kontor_params_new();
    bind(p);
    let mut error: *mut c_char = ptr::null_mut();
    // SAFETY: `k` is open, `sql` is a C string, `p` is live and `error`
    // writable.
    unsafe {
        let a = kontor_run(k, sql.as_ptr(), p, &raw mut error);
        kontor_params_free(p);
        if a.is_null() {
            let e = CStr::from_ptr(error).to_str().unwrap().to_owned();
            kontor_string_free(error);
            return Err(e);
        }
        Ok(a)
    }
}

fn c_dir(p: &Path) -> CString {
    CString::new(p.to_str().unwrap()).unwrap()
}

#[test]
fn c_runs_statements() {
    let (device, _server) = domain("kontor-c");
    let dir = c_dir(&device);
    let mut error: *mut c_char = ptr::null_mut();
    // SAFETY: each pointer is what the C ABI asks for, and each object is
    // freed once, after its last use.
    unsafe {
        let k = kontor_open(dir.as_ptr(), &raw mut error);
        assert!(!k.is_null());
        assert_eq!(kontor_online(k), 1);
        kontor_answer_free(run(k, "CREATE KEYSPACE app", |_| {}).unwrap());
        let create = "CREATE TABLE app.t (id INT PRIMARY KEY, name TEXT, blob BYTEA)";
        kontor_answer_free(run(k, create, |_| {}).unwrap());
        let insert = "INSERT INTO app.t VALUES ($1, $2, $3)";
        for (id, name) in [(1, "eins"), (2, "zwei")] {
            let a = run(k, insert, |p| {
                kontor_params_int(p, id);
                kontor_params_text(p, name.as_ptr(), name.len());
                if id == 1 {
                    kontor_params_bytes(p, [7, 0, 7].as_ptr(), 3);
                } else {
                    kontor_params_null(p);
                }
            })
            .unwrap();
            assert_eq!(kontor_answer_changed(a), 1);
            kontor_answer_free(a);
        }
        let a = run(k, "SELECT id, name, blob FROM app.t ORDER BY id", |_| {}).unwrap();
        assert_eq!(kontor_answer_columns(a), 3);
        assert_eq!(CStr::from_ptr(kontor_answer_column(a, 2)), c"blob");
        assert_eq!(kontor_answer_rows(a), 2);
        assert_eq!(kontor_answer_type(a, 1, 0), KONTOR_INT);
        assert_eq!(kontor_answer_int(a, 1, 0), 2);
        assert_eq!(kontor_answer_type(a, 1, 1), KONTOR_TEXT);
        let mut len = 0;
        let name = kontor_answer_bytes(a, 1, 1, &raw mut len);
        assert_eq!(core::slice::from_raw_parts(name, len), b"zwei");
        assert_eq!(kontor_answer_type(a, 0, 2), KONTOR_BYTES);
        let blob = kontor_answer_bytes(a, 0, 2, &raw mut len);
        assert_eq!(core::slice::from_raw_parts(blob, len), [7, 0, 7]);
        assert_eq!(kontor_answer_type(a, 1, 2), KONTOR_NULL);
        kontor_answer_free(a);
        let e = run(k, "INSERT INTO app.t VALUES ($1, 'x', NULL)", |p| {
            kontor_params_int(p, 1);
        });
        assert_eq!(e.unwrap_err(), "Duplicate");
        kontor_close(k);

        let none = c_dir(&device.join("none"));
        assert!(kontor_open(none.as_ptr(), &raw mut error).is_null());
        assert!(!CStr::from_ptr(error).is_empty());
        kontor_string_free(error);
    }
}

/// Secrets in memory, as an application's keystore would hold them.
#[derive(Default)]
struct Memory(std::sync::Mutex<alloc::collections::BTreeMap<String, Vec<u8>>>);

impl kontor_ffi::Keystore for Memory {
    fn load(&self, name: String) -> Result<Vec<u8>, KontorError> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .get(&name)
            .cloned()
            .unwrap_or_default())
    }

    fn replace(&self, name: String, secrets: Vec<u8>) -> Result<(), KontorError> {
        self.0.lock().unwrap().insert(name, secrets);
        Ok(())
    }
}

#[test]
fn uniffi_sets_a_device_up() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("kontor-uniffi-setup");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let device = dir.join("phone").to_str().unwrap().to_owned();
    let keys: alloc::sync::Arc<dyn kontor_ffi::Keystore> = alloc::sync::Arc::new(Memory::default());
    let words = |w: &[&str]| -> Vec<String> { w.iter().map(|s| (*s).to_owned()).collect() };
    let command = |w: &[&str]| {
        kontor_ffi::command(
            device.clone(),
            words(w),
            Vec::new(),
            Some(alloc::sync::Arc::clone(&keys)),
        )
    };
    let said = command(&["key", "--log", "kontor.test/phone"]).unwrap();
    let said = String::from_utf8(said.out).unwrap();
    let client = said
        .lines()
        .find_map(|l| l.strip_prefix("--client "))
        .unwrap();
    let id = kontor_caps::PeerIdentity::from_bytes(kontor_server::key_bytes(client).unwrap());
    let server = node(&dir, "127.0.0.1:0", &[id]);
    command(&["init", "--node", &at(&server), "--no-witness"]).unwrap();
    assert!(!Path::new(&device).join("device").exists());
    let d = Domain::open_with(device.clone(), alloc::sync::Arc::clone(&keys)).unwrap();
    d.run("CREATE KEYSPACE app".into(), Vec::new()).unwrap();
    let a = d
        .run("SELECT 1 + $1".into(), vec![Cell::Int { value: 1 }])
        .unwrap();
    assert_eq!(a.rows, [[Cell::Int { value: 2 }]]);
    assert!(Domain::open(device.clone()).is_err());
    // While the domain is open, nothing else writes the device's directory.
    let Err(KontorError::Failed { reason }) = command(&["members"]) else {
        panic!("a command ran while the domain was open");
    };
    assert!(reason.contains("in use"), "{reason}");
    drop(d);
    let Err(KontorError::Failed { reason }) = command(&["nonsense"]) else {
        panic!("a command that does not exist ran");
    };
    assert!(reason.starts_with("use: "), "{reason}");
}
