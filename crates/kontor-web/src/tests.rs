//! Tests that run in a browser, in a dedicated worker, where both OPFS and
//! IndexedDB are offered: `wasm-pack`-free, through `wasm-bindgen-test`
//! (CI's `browser` job). The node to reach over a WebSocket is named at
//! build time by `KONTOR_TEST_NODE` (`<identity in hex>@ws://<address>`),
//! started with the client whose seed is [`CLIENT`] allowed.

#![expect(
    clippy::unwrap_used,
    reason = "a test fails where it unwraps; clippy sees only #[test] functions as tests"
)]

use alloc::string::String;
use alloc::vec::Vec;

use kontor_caps::{
    BlockReader as _, BlockStore as _, Dialer as _, PageBuf, PeerIdentity, PeerLink as _,
    SegmentPos,
};
use kontor_types::PageSize;
use wasm_bindgen::JsValue;
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

use crate::api::Device;
use crate::browser::{Database, IdbPages, Opfs, OpfsPages};
use crate::files::Files;
use crate::host::{Browser, Kept};
use crate::keys::Keys;
use crate::link::WsDialer;
use crate::pages::{PageStore, Pages};

wasm_bindgen_test_configure!(run_in_dedicated_worker);

/// The seed of the client the test node lets in.
pub const CLIENT: [u8; 32] = [7; 32];

/// A name no earlier run used.
fn fresh(what: &str) -> String {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).unwrap();
    format!("{what}-{}", u64::from_le_bytes(b))
}

fn page(size: PageSize, b: u8) -> PageBuf {
    let mut p = PageBuf::zeroed(size).unwrap();
    p.as_bytes_mut().fill(b);
    p
}

fn message(e: impl Into<JsValue>) -> String {
    let v: JsValue = e.into();
    crate::browser::reason(&v)
}

/// Pages appended and synced are there for a store opened later; pages
/// appended after the last sync are not.
async fn pages_last<P: Pages>(make: impl Fn() -> P) {
    let size = PageSize::MIN;
    let store = PageStore::new(make(), size);
    let a = store.append(&page(size, 1)).await.unwrap();
    let b = store.append(&page(size, 2)).await.unwrap();
    assert!(store.sync().await.unwrap().covers(b));
    let _ = store.append(&page(size, 3)).await.unwrap();
    drop(store);

    let again = PageStore::new(make(), size);
    let mut buf = PageBuf::zeroed(size).unwrap();
    again.read(a, &mut buf).await.unwrap();
    assert!(buf.as_bytes().iter().all(|x| *x == 1));
    again.read(b, &mut buf).await.unwrap();
    assert!(buf.as_bytes().iter().all(|x| *x == 2));
    let e = again.read(SegmentPos::new(0, 2), &mut buf).await;
    assert_eq!(e, Err(kontor_caps::IoError::OutOfRange));
    assert_eq!(
        again.append(&page(size, 4)).await.unwrap(),
        SegmentPos::new(0, 2)
    );
}

#[wasm_bindgen_test]
async fn indexeddb_keeps_synced_pages() {
    let db = Database::open(&fresh("idb")).await.unwrap();
    pages_last(|| IdbPages::new(db.clone(), "log")).await;
}

#[wasm_bindgen_test]
async fn opfs_keeps_synced_pages() {
    assert!(crate::browser::has_opfs());
    let files = Opfs::new(&fresh("opfs"));
    let size = u64::try_from(PageSize::MIN.to_usize().unwrap()).unwrap();
    pages_last(|| OpfsPages::new(files.clone(), "log", size)).await;
    files.close();
}

#[wasm_bindgen_test]
async fn small_files_are_kept() {
    let name = fresh("files");
    let db = Database::open(&name).await.unwrap();
    let files = [
        ("settings".into(), b"a b\n".to_vec()),
        ("x".into(), Vec::new()),
    ];
    db.save_files(&files).await.unwrap();
    let again = Database::open(&name).await.unwrap();
    let kept = again.files().await.unwrap();
    assert_eq!(kept.get("settings").map(Vec::as_slice), Some(&b"a b\n"[..]));
    assert_eq!(kept.get("x").map(Vec::len), Some(0));
    assert_eq!(kept.len(), 2);
}

#[wasm_bindgen_test]
async fn a_device_keeps_its_keys_under_its_passkey() {
    let name = fresh("device");
    let prf = Some(alloc::vec![9; 32]);
    let device = Device::load(name.clone(), prf.clone()).await.unwrap();
    assert!(device.kept());
    assert_eq!(device.storage(), "opfs");
    let args = |a: &[&str]| a.iter().map(|s| String::from(*s)).collect::<Vec<_>>();
    let said = device
        .command(args(&["key", "--log", "example.com/alice"]), None)
        .await
        .unwrap();
    let out = String::from_utf8(said.out).unwrap();
    assert!(out.starts_with("--client "), "{out}");
    device.release();

    // Loaded again with the same passkey, the keys are there.
    let again = Device::load(name.clone(), prf).await.unwrap();
    let e = again.command(args(&["key"]), None).await.err().unwrap();
    assert_eq!(message(e), "there is a device already");
    again.release();

    // With another passkey, they cannot be opened.
    let other = Device::load(name.clone(), Some(alloc::vec![8; 32]))
        .await
        .unwrap();
    let e = message(other.command(args(&["key"]), None).await.err().unwrap());
    assert_ne!(e, "there is a device already");
    other.release();

    // Without one, the device does not load: it would look like one with
    // no keys, whose next `key` would replace them.
    let e = Device::load(name, None).await.err().unwrap();
    assert!(message(e).contains("sealed under a passkey"));

    // A device made without one keeps nothing.
    let session = Device::load(fresh("session"), None).await.unwrap();
    assert!(!session.kept());
    session.release();

    // A passkey's PRF output is 32 bytes.
    let e = Device::load(fresh("short"), Some(alloc::vec![1; 31])).await;
    assert!(e.is_err());
}

/// A secret replaced before a page sync is durable once the sync is: a
/// key tree's frame never outlives the root it is wrapped under.
#[wasm_bindgen_test]
async fn secrets_are_saved_before_the_pages_after_them() {
    use kontor::{Host as _, Keystore as _};
    let name = fresh("roots");
    let db = Database::open(&name).await.unwrap();
    let files = Files::loaded(db.files().await.unwrap());
    let host = Browser::new(Kept::Idb(db), files.clone());
    let keys = Keys::new(Some([5; 32]), &name, files);
    keys.open("roots").replace(b"new").unwrap();
    let store = host.store("data", PageSize::MIN).unwrap();
    store.append(&page(PageSize::MIN, 1)).await.unwrap();
    let _ = store.sync().await.unwrap();
    // The tab closes here, before the command saves anything.
    drop((store, host, keys));
    let db = Database::open(&name).await.unwrap();
    let files = Files::loaded(db.files().await.unwrap());
    let keys = Keys::new(Some([5; 32]), &name, files);
    assert_eq!(keys.open("roots").load().unwrap(), b"new");
}

/// Where a device's pages are is kept when it is made, and it loads from
/// there after.
#[wasm_bindgen_test]
async fn a_device_loads_its_pages_from_where_it_kept_them() {
    let name = fresh("where");
    let db = Database::open(&name).await.unwrap();
    db.save_files(&[("storage".into(), b"indexeddb".to_vec())])
        .await
        .unwrap();
    let d = Device::load(name, None).await.unwrap();
    assert_eq!(d.storage(), "indexeddb");
    d.release();
    let name = fresh("where");
    let d = Device::load(name.clone(), None).await.unwrap();
    assert_eq!(d.storage(), "opfs");
    d.release();
    let kept = Database::open(&name).await.unwrap().files().await.unwrap();
    assert_eq!(kept.get("storage").map(Vec::as_slice), Some(&b"opfs"[..]));
}

/// The identity CI's node lets in (`.github/workflows/ci.yml`).
const CLIENT_IDENTITY: &str = "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";

#[wasm_bindgen_test]
fn the_test_client_is_the_one_the_node_lets_in() {
    let id = kontor_tls::Session::identity(&CLIENT).to_bytes();
    let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, CLIENT_IDENTITY);
}

fn node() -> Option<(PeerIdentity, &'static str)> {
    let (id, url) = option_env!("KONTOR_TEST_NODE")?.split_once('@')?;
    let bytes: Vec<u8> = id
        .as_bytes()
        .chunks(2)
        .map(|h| u8::from_str_radix(str::from_utf8(h).unwrap(), 16).unwrap())
        .collect();
    let bytes: [u8; 32] = bytes.try_into().unwrap();
    Some((PeerIdentity::from_bytes(bytes), url))
}

#[wasm_bindgen_test]
async fn the_node_answers_over_a_websocket() {
    let Some((node, url)) = node() else {
        return;
    };
    // A node's first request, `hello` without a pass (crates/kontor-wire).
    const HELLO: &[u8] = &[1, 0];
    let dialer = WsDialer::new(&CLIENT, node, url).unwrap();
    let mut link = dialer.dial(node).await.unwrap();
    link.send(HELLO).await.unwrap();
    assert!(link.recv().await.is_ok(), "the node did not answer");

    // A stranger is refused, and so is a node with another identity.
    // The node learns who a client is from the handshake's last message,
    // which the client sends without waiting: a stranger may finish its
    // handshake, and is refused at its first exchange.
    let stranger = WsDialer::new(&[5; 32], node, url).unwrap();
    let refused = match stranger.dial(node).await {
        Err(_) => true,
        Ok(mut link) => {
            let sent = link.send(HELLO).await;
            sent.is_err() || link.recv().await.is_err()
        }
    };
    assert!(refused, "a stranger was let in");
    let other = kontor_tls::Session::identity(&[6; 32]);
    let wrong = WsDialer::new(&CLIENT, other, url).unwrap();
    assert!(wrong.dial(other).await.is_err());

    // Only WebSocket URLs.
    assert!(WsDialer::new(&CLIENT, node, "https://example.com").is_err());
}
