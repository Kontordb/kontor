//! `kontor-server`: a storage node, or a witness.
//!
//! ```text
#![doc = include_str!("usage/kontor-server.txt")]
//! ```
//!
//! Each `--data` directory of a node is a mirror; give two or more, on
//! different disks. The key file is created if it does not exist. Once it
//! answers, it prints `<identity> <address>`: what clients need to reach it.
//!
//! With `--websocket`, it also takes links from browsers there: the same TLS,
//! carried in a WebSocket (P-57). It prints that address after the others.
//! Put HTTPS in front of it for pages served over HTTPS; the link inside is
//! encrypted and authenticated either way.
//!
//! With `--passes`, devices that are not named with `--client` can connect too.
//! They need a pass from the domain for every request (D-229), and the node
//! cannot tell who they are.
//!
//! With `--witness`, it keeps an eye on storage nodes instead (D-125): run it
//! where they have no power over it. `--log` names a log and the public key
//! its clients sign with. A witness signs with the key it identifies itself
//! with. With `--http`, it also takes C2SP `POST /add-checkpoint` requests
//! over HTTP there (D-249), and prints that address and its C2SP verifier key
//! after the others: `kontor` and other logs' clients can then use it. It
//! speaks plain HTTP; put TLS in front of it if the logs it serves are not
//! to be seen.
//!
//! With `--anchor`, it is a tiled transparency log instead (D-16, D-54),
//! named as `--anchor` says, in which domains publish their heads: it serves
//! C2SP `checkpoint` and `tile/...` paths and takes entries as `POST /add`
//! over HTTP at `--http`, and asks each `--cosigner` witness to cosign its
//! checkpoints. It prints its C2SP verifier key after the addresses.
//!
//! The node holds no keys to the data. After a storage error it exits, and
//! recovers when started again (crash-only, D-217).

#![cfg(any(unix, windows))]

extern crate alloc;

mod anchors;
mod heads;

use alloc::collections::BTreeSet;
use core::net::SocketAddr;
use core::time::Duration;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use kontor_caps::{Entropy as _, PeerIdentity, WallClock as _};
use kontor_crypto::{CipherSuite, V1Aes, V1Chacha, V1Fips};
use kontor_exec::{Executor, Fifo};
use kontor_host_std::{FileBlockStore, OsEntropy, SystemWallClock, TlsServer, TransportKey};
use kontor_log::store::Store;
use kontor_node::Node;
use kontor_server::{hex, key_bytes};
use kontor_types::PageSize;
use kontor_witness::Witness;
use kontor_witness::note::{NoteKey, Verifier};

use heads::FileHeads;

/// Pages per segment file.
const SLOTS: u64 = 4096;

const USAGE: &str = include_str!("usage/kontor-server.txt");

struct Options {
    listen: SocketAddr,
    key: PathBuf,
    data: Vec<PathBuf>,
    clients: BTreeSet<PeerIdentity>,
    suite: String,
    page_size: PageSize,
    witness: Option<String>,
    anchor: Option<String>,
    cosigners: Vec<String>,
    http: Option<SocketAddr>,
    websocket: Option<SocketAddr>,
    logs: Vec<Verifier>,
    passes: bool,
}

/// The options, or `None` when help was asked for.
fn options(args: impl Iterator<Item = String>) -> Result<Option<Options>, String> {
    let (mut listen, mut key, mut data) = (None, None, Vec::new());
    let mut clients = BTreeSet::new();
    let (mut witness, mut logs, mut http) = (None, Vec::new(), None);
    let (mut anchor, mut cosigners) = (None, Vec::new());
    let (mut suite, mut page_size) = ("aes".to_owned(), PageSize::DEFAULT);
    let mut args = args.skip(1);
    let mut passes = false;
    let mut websocket = None;
    while let Some(name) = args.next() {
        if name == "--help" || name == "-h" {
            return Ok(None);
        }
        if name == "--passes" {
            passes = true;
            continue;
        }
        let value = args.next().ok_or(format!("{name} needs a value"))?;
        let bad = || format!("{name}: cannot use {value}");
        match name.as_str() {
            "--listen" => listen = Some(value.parse().map_err(|_| bad())?),
            "--key" => key = Some(value.into()),
            "--data" => data.push(value.into()),
            "--client" => {
                let key = key_bytes(&value).ok_or_else(bad)?;
                let id = PeerIdentity::from_bytes(key);
                if !kontor_host_std::usable(&id) {
                    return Err(bad());
                }
                clients.insert(id);
            }
            "--witness" => witness = Some(value),
            "--anchor" => anchor = Some(value),
            "--cosigner" => cosigners.push(value),
            "--http" => http = Some(value.parse().map_err(|_| bad())?),
            "--websocket" => websocket = Some(value.parse().map_err(|_| bad())?),
            "--log" => {
                let log = value
                    .split_once('=')
                    .and_then(|(origin, key)| Verifier::log(origin, &key_bytes(key)?));
                logs.push(log.ok_or_else(bad)?);
            }
            "--suite" => suite = value,
            "--page-size" => {
                let n = value.parse().ok().and_then(PageSize::from_bytes);
                page_size = n.ok_or_else(bad)?;
            }
            _ => return Err(format!("unknown option {name}")),
        }
    }
    if data.is_empty() {
        return Err("--data is required".into());
    }
    if http.is_some() && witness.is_none() && anchor.is_none() {
        return Err("only a witness or a log serves HTTP".into());
    }
    if anchor.is_some() && (witness.is_some() || http.is_none()) {
        return Err("a log is not a witness, and serves HTTP".into());
    }
    if websocket.is_some() && (witness.is_some() || anchor.is_some()) {
        return Err("only a node takes links from browsers".into());
    }
    if !cosigners.is_empty() && anchor.is_none() {
        return Err("only a log has cosigners".into());
    }
    Ok(Some(Options {
        listen: listen.ok_or("--listen is required")?,
        key: key.ok_or("--key is required")?,
        data,
        clients,
        suite,
        page_size,
        witness,
        anchor,
        cosigners,
        http,
        websocket,
        logs,
        passes,
    }))
}

/// Reads the key file, or creates it, readable only by its owner.
#[expect(
    clippy::disallowed_types,
    clippy::disallowed_methods,
    reason = "the composition root reads its own key (D-66)"
)]
fn secret(path: &Path) -> Result<[u8; 32], String> {
    let mut seed = [0u8; 32];
    let fail = |e| format!("{}: {e}", path.display());
    if path.exists() {
        std::fs::File::open(path)
            .and_then(|mut f| f.read_exact(&mut seed))
            .map_err(fail)?;
    } else {
        OsEntropy::open()
            .and_then(|mut e| e.fill(&mut seed))
            .map_err(|_| "no randomness")?;
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        // On Windows, the file takes its directory's access list.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        o.open(path)
            .and_then(|mut f| f.write_all(&seed).and_then(|()| f.sync_all()))
            .map_err(fail)?;
    }
    Ok(seed)
}

#[expect(
    clippy::print_stdout,
    reason = "how a supervisor learns that it is ready, and where"
)]
fn listen(o: &Options, seed: &[u8; 32], http: Option<&str>) -> Result<TlsServer, String> {
    let key = TransportKey::from_seed(seed).map_err(|e| e.to_string())?;
    let anyone = o.passes && o.witness.is_none() && o.anchor.is_none();
    let clients = (!anyone).then(|| o.clients.clone());
    let server = TlsServer::listen(o.listen, &key, clients).map_err(|e| e.to_string())?;
    let mut ready = format!("{} {}", hex(&key.identity().to_bytes()), server.address());
    if let (Some(at), Some(vkey)) = (o.http, http) {
        let at = if o.anchor.is_some() {
            server.serve_log(at, "/add")
        } else {
            server.serve_http(at, "/add-checkpoint")
        };
        let at = at.map_err(|e| format!("--http: {e}"))?;
        ready = format!("{ready} {at} {vkey}");
    }
    if let Some(at) = o.websocket {
        let at = server
            .serve_websocket(at)
            .map_err(|e| format!("--websocket: {e}"))?;
        ready = format!("{ready} {at}");
    }
    println!("{ready}");
    Ok(server)
}

/// How long a node waits for a request before it tends to its receipts.
const QUIET: Duration = Duration::from_secs(10);

async fn node<S: CipherSuite>(o: Options) -> Result<(), String> {
    let seed = secret(&o.key)?;
    let mut mirrors = Vec::new();
    for d in &o.data {
        let m = FileBlockStore::open(d, o.page_size, SLOTS);
        mirrors.push(m.map_err(|e| format!("{}: {e:?}", d.display()))?);
    }
    let store = Store::new(mirrors, o.page_size).map_err(|e| format!("{e:?}"))?;
    let (mut node, _) = Node::<S, _, _>::open(store, vec![SystemWallClock])
        .await
        .map_err(|e| format!("recovery: {e:?}"))?;
    let server = listen(&o, &seed, None)?;
    while let Some(next) = server.next_within(QUIET) {
        let Some(request) = next else {
            // Receipts wait no longer than a minute, and then a little.
            let r = node.tend_receipts().await;
            if r.is_err() || node.poisoned() {
                return Err("storage failed".into());
            }
            continue;
        };
        let device = request.peer.filter(|p| o.clients.contains(p));
        let answer = kontor_wire::serve::<S, _>(&mut node, device, &request.message).await;
        request.answer(answer);
        if node.poisoned() {
            return Err("storage failed".into());
        }
    }
    Err("no longer listening".into())
}

async fn witness(o: Options, name: String) -> Result<(), String> {
    let seed = secret(&o.key)?;
    let key = NoteKey::witness(&name, &seed).ok_or("--witness: not a usable name")?;
    let [dir] = o.data.as_slice() else {
        return Err("a witness has one --data directory".into());
    };
    let heads = FileHeads::open(dir.clone()).map_err(|e| e.to_string())?;
    let vkey = key.verifier().to_vkey();
    let mut witness = Witness::new(key, o.logs.clone(), heads);
    let server = listen(&o, &seed, Some(&vkey))?;
    while let Some(request) = server.next() {
        let now = SystemWallClock.now().map_err(|_| "no clock")?;
        let seconds = now.to_millis().checked_div(1000).unwrap_or(0);
        let text = str::from_utf8(&request.message).unwrap_or("");
        let answer = witness.add_checkpoint(text, seconds).await;
        if request.peer.is_some() {
            request.answer(kontor_wire::encode_response(&answer));
        } else {
            request.answer_http(answer.status, answer.body.as_bytes());
        }
    }
    Err("no longer listening".into())
}

async fn anchor(o: Options, name: String) -> Result<(), String> {
    let seed = secret(&o.key)?;
    let key = NoteKey::log(&name, &seed).ok_or("--anchor: not a usable name")?;
    let [dir] = o.data.as_slice() else {
        return Err("a log has one --data directory".into());
    };
    let mut witnesses = Vec::new();
    for url in &o.cosigners {
        witnesses.push(kontor_host_std::HttpWitness::new(url).map_err(|e| format!("{url}: {e}"))?);
    }
    let vkey = key.verifier().to_vkey();
    let mut log = anchors::Anchors::open(dir, key, witnesses).map_err(|e| e.to_string())?;
    let server = listen(&o, &seed, Some(&vkey))?;
    while let Some(request) = server.next() {
        let (status, body) = match request.http.as_ref() {
            Some(("GET", path)) => match log.serve(path) {
                Some(b) => (200, b),
                None => (404, Vec::new()),
            },
            Some(("POST", _)) => match log.add(&request.message) {
                Ok(index) => (200, format!("{index}\n").into_bytes()),
                Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => (400, Vec::new()),
                // The entry may not be durable: stop, as a node does.
                Err(e) => return Err(format!("storage failed: {e}")),
            },
            _ => (404, Vec::new()),
        };
        request.answer_http(status, &body);
    }
    Err("no longer listening".into())
}

#[expect(
    clippy::disallowed_methods,
    clippy::print_stderr,
    reason = "the composition root reads its arguments and reports why it stops"
)]
fn main() -> ExitCode {
    let r = options(std::env::args())
        .map_err(|e| format!("{e} (see --help)"))
        .and_then(|o| {
            let Some(o) = o else {
                return std::io::stdout()
                    .write_all(USAGE.as_bytes())
                    .map_err(|e| e.to_string());
            };
            let mut exec = Executor::new(Fifo);
            let r = match (o.witness.clone(), o.suite.as_str()) {
                _ if o.anchor.is_some() => {
                    let name = o.anchor.clone().unwrap_or_default();
                    exec.run(anchor(o, name))
                }
                (Some(name), _) => exec.run(witness(o, name)),
                (None, "aes") => exec.run(node::<V1Aes>(o)),
                (None, "chacha") => exec.run(node::<V1Chacha>(o)),
                (None, "fips") => exec.run(node::<V1Fips>(o)),
                (None, other) => return Err(format!("unknown suite {other}")),
            };
            r.ok().flatten().unwrap_or(Err("stalled".into()))
        });
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("kontor-server: {e}");
            ExitCode::FAILURE
        }
    }
}
