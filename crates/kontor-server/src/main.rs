//! `kontor-server`: a storage node, or a witness.
//!
//! ```text
//! kontor-server --listen <address> --key <file> --data <directory>...
//!               --client <identity>... [--suite aes|chacha|fips]
//!               [--page-size <bytes>] [--passes]
//! kontor-server --listen <address> --key <file> --data <directory>
//!               --client <identity>... --witness <name>
//!               --log <origin>=<key>...
//! ```
//!
//! Each `--data` directory of a node is a mirror; give two or more, on
//! different disks. The key file is created if it does not exist. Once it
//! answers, it prints `<identity> <address>`: what clients need to reach it.
//!
//! With `--passes`, devices that are not named with `--client` can connect too.
//! They need a pass from the domain for every request (D-229), and the node
//! cannot tell who they are.
//!
//! With `--witness`, it keeps an eye on storage nodes instead (D-125): run it
//! where they have no power over it. `--log` names a log and the public key
//! its clients sign with. A witness signs with the key it identifies itself
//! with.
//!
//! The node holds no keys to the data. After a storage error it exits, and
//! recovers when started again (crash-only, D-217).

#![cfg(unix)]

extern crate alloc;

mod heads;

use alloc::collections::BTreeSet;
use core::fmt::Write as _;
use core::net::SocketAddr;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use kontor_caps::{Entropy as _, PeerIdentity, WallClock as _};
use kontor_crypto::{CipherSuite, V1Aes, V1Chacha, V1Fips};
use kontor_exec::{Executor, Fifo};
use kontor_host_std::{FileBlockStore, OsEntropy, SystemWallClock, TlsServer, TransportKey};
use kontor_log::store::Store;
use kontor_node::Node;
use kontor_types::PageSize;
use kontor_witness::Witness;
use kontor_witness::note::{NoteKey, Verifier};

use heads::FileHeads;

/// Pages per segment file.
const SLOTS: u64 = 4096;

struct Options {
    listen: SocketAddr,
    key: PathBuf,
    data: Vec<PathBuf>,
    clients: BTreeSet<PeerIdentity>,
    suite: String,
    page_size: PageSize,
    witness: Option<String>,
    logs: Vec<Verifier>,
    passes: bool,
}

fn options(args: impl Iterator<Item = String>) -> Result<Options, String> {
    let (mut listen, mut key, mut data) = (None, None, Vec::new());
    let mut clients = BTreeSet::new();
    let (mut witness, mut logs) = (None, Vec::new());
    let (mut suite, mut page_size) = ("aes".to_owned(), PageSize::DEFAULT);
    let mut args = args.skip(1);
    let mut passes = false;
    while let Some(name) = args.next() {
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
                clients.insert(PeerIdentity::from_bytes(key));
            }
            "--witness" => witness = Some(value),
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
    Ok(Options {
        listen: listen.ok_or("--listen is required")?,
        key: key.ok_or("--key is required")?,
        data,
        clients,
        suite,
        page_size,
        witness,
        logs,
        passes,
    })
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::new();
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// A public key as 64 hexadecimal digits.
fn key_bytes(hex: &str) -> Option<[u8; 32]> {
    let mut key = [0u8; 32];
    if hex.len() != 64 || !hex.is_ascii() {
        return None;
    }
    for (i, b) in key.iter_mut().enumerate() {
        let at = i.checked_mul(2)?;
        *b = u8::from_str_radix(hex.get(at..at.checked_add(2)?)?, 16).ok()?;
    }
    Some(key)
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
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .and_then(|mut f| f.write_all(&seed).and_then(|()| f.sync_all()))
            .map_err(fail)?;
    }
    Ok(seed)
}

#[expect(
    clippy::print_stdout,
    reason = "how a supervisor learns that it is ready, and where"
)]
fn listen(o: &Options, seed: &[u8; 32]) -> Result<TlsServer, String> {
    let key = TransportKey::from_seed(seed).map_err(|e| e.to_string())?;
    let anyone = o.passes && o.witness.is_none();
    let clients = (!anyone).then(|| o.clients.clone());
    let server = TlsServer::listen(o.listen, &key, clients).map_err(|e| e.to_string())?;
    println!("{} {}", hex(&key.identity().to_bytes()), server.address());
    Ok(server)
}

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
    let server = listen(&o, &seed)?;
    while let Some(request) = server.next() {
        let device = Some(request.peer).filter(|p| o.clients.contains(p));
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
    let mut witness = Witness::new(key, o.logs.clone(), heads);
    let server = listen(&o, &seed)?;
    while let Some(request) = server.next() {
        let now = SystemWallClock.now().map_err(|_| "no clock")?;
        let seconds = now.to_millis().checked_div(1000).unwrap_or(0);
        let text = str::from_utf8(&request.message).unwrap_or("");
        let answer = witness.add_checkpoint(text, seconds).await;
        request.answer(kontor_wire::encode_response(&answer));
    }
    Err("no longer listening".into())
}

#[expect(
    clippy::disallowed_methods,
    clippy::print_stderr,
    reason = "the composition root reads its arguments and reports why it stops"
)]
fn main() -> ExitCode {
    let r = options(std::env::args()).and_then(|o| {
        let mut exec = Executor::new(Fifo);
        let r = match (o.witness.clone(), o.suite.as_str()) {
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
