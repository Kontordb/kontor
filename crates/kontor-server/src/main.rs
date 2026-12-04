//! `kontor-server`: a storage node.
//!
//! ```text
//! kontor-server --listen <address> --key <file> --data <directory>...
//!               --client <identity>... [--suite aes|chacha|fips]
//!               [--page-size <bytes>]
//! ```
//!
//! Each `--data` directory is a mirror; give two or more, on different disks.
//! The key file is created if it does not exist. Once the node answers, it
//! prints `<identity> <address>`: what clients need to reach it.
//!
//! The node holds no keys to the data. After a storage error it exits, and
//! recovers when started again (crash-only, D-217).

#![cfg(unix)]

extern crate alloc;

use alloc::collections::BTreeSet;
use core::fmt::Write as _;
use core::net::SocketAddr;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use kontor_caps::{Entropy as _, PeerIdentity};
use kontor_crypto::{CipherSuite, V1Aes, V1Chacha, V1Fips};
use kontor_exec::{Executor, Fifo};
use kontor_host_std::{FileBlockStore, OsEntropy, SystemWallClock, TlsServer, TransportKey};
use kontor_log::store::Store;
use kontor_node::Node;
use kontor_types::PageSize;

/// Pages per segment file.
const SLOTS: u64 = 4096;

struct Options {
    listen: SocketAddr,
    key: PathBuf,
    data: Vec<PathBuf>,
    clients: BTreeSet<PeerIdentity>,
    suite: String,
    page_size: PageSize,
}

fn options(args: impl Iterator<Item = String>) -> Result<Options, String> {
    let (mut listen, mut key, mut data) = (None, None, Vec::new());
    let mut clients = BTreeSet::new();
    let (mut suite, mut page_size) = ("aes".to_owned(), PageSize::DEFAULT);
    let mut args = args.skip(1);
    while let Some(name) = args.next() {
        let value = args.next().ok_or(format!("{name} needs a value"))?;
        let bad = || format!("{name}: cannot use {value}");
        match name.as_str() {
            "--listen" => listen = Some(value.parse().map_err(|_| bad())?),
            "--key" => key = Some(value.into()),
            "--data" => data.push(value.into()),
            "--client" => {
                clients.insert(identity(&value).ok_or_else(bad)?);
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
    })
}

/// An identity as 64 hexadecimal digits.
fn identity(hex: &str) -> Option<PeerIdentity> {
    let mut key = [0u8; 32];
    if hex.len() != 64 || !hex.is_ascii() {
        return None;
    }
    for (i, b) in key.iter_mut().enumerate() {
        let at = i.checked_mul(2)?;
        *b = u8::from_str_radix(hex.get(at..at.checked_add(2)?)?, 16).ok()?;
    }
    Some(PeerIdentity::from_bytes(key))
}

/// Reads the key file, or creates it, readable only by its owner.
#[expect(
    clippy::disallowed_types,
    clippy::disallowed_methods,
    reason = "the composition root reads its own key (D-66)"
)]
fn transport_key(path: &Path) -> Result<TransportKey, String> {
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
    TransportKey::from_seed(&seed).map_err(|e| e.to_string())
}

#[expect(
    clippy::print_stdout,
    reason = "how a supervisor learns that the node is ready, and where"
)]
async fn run<S: CipherSuite>(o: Options) -> Result<(), String> {
    let key = transport_key(&o.key)?;
    let mut mirrors = Vec::new();
    for d in &o.data {
        let m = FileBlockStore::open(d, o.page_size, SLOTS);
        mirrors.push(m.map_err(|e| format!("{}: {e:?}", d.display()))?);
    }
    let store = Store::new(mirrors, o.page_size).map_err(|e| format!("{e:?}"))?;
    let (mut node, _) = Node::<S, _, _>::open(store, vec![SystemWallClock])
        .await
        .map_err(|e| format!("recovery: {e:?}"))?;
    let server = TlsServer::listen(o.listen, &key, o.clients).map_err(|e| e.to_string())?;
    let mut name = String::new();
    for b in key.identity().to_bytes() {
        let _ = write!(name, "{b:02x}");
    }
    println!("{name} {}", server.address());
    while let Some(request) = server.next() {
        let answer = kontor_wire::serve::<S, _>(&mut node, &request.message).await;
        request.answer(answer);
        if node.poisoned() {
            return Err("storage failed".into());
        }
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
        let r = match o.suite.as_str() {
            "aes" => exec.run(run::<V1Aes>(o)),
            "chacha" => exec.run(run::<V1Chacha>(o)),
            "fips" => exec.run(run::<V1Fips>(o)),
            other => return Err(format!("unknown suite {other}")),
        };
        r.ok().flatten().unwrap_or(Err("the node stalled".into()))
    });
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("kontor-server: {e}");
            ExitCode::FAILURE
        }
    }
}
