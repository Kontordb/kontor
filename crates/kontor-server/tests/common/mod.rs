//! What the tests that start programs share: nodes, witnesses and logs in
//! processes of their own, and the `kontor` program.

#![allow(
    dead_code,
    unreachable_pub,
    reason = "each test crate uses some of these"
)]

use core::net::SocketAddr;
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::Path;
use std::process::{Child, Command, Stdio};

use kontor_caps::PeerIdentity;

/// The node's process, killed without warning when dropped.
pub struct Server {
    pub process: Child,
    pub identity: PeerIdentity,
    pub address: SocketAddr,
    /// Where a witness takes HTTP, and its verifier key.
    pub http: Option<(SocketAddr, String)>,
    /// Where a node takes WebSockets.
    pub websocket: Option<SocketAddr>,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

pub fn hex(id: PeerIdentity) -> String {
    id.to_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

pub fn read_identity(id: &str) -> PeerIdentity {
    PeerIdentity::from_bytes(kontor_server::key_bytes(id).unwrap())
}

pub fn node(dir: &Path, listen: &str, clients: &[PeerIdentity]) -> Server {
    let (a, b) = (dir.join("a"), dir.join("b"));
    let mirrors = ["--data", a.to_str().unwrap(), "--data", b.to_str().unwrap()];
    let more = [&["--page-size", "4096", "--passes"], &mirrors[..]].concat();
    start(&dir.join("node.key"), listen, clients, &more)
}

pub fn witness(dir: &Path, listen: &str, clients: &[PeerIdentity], logs: &[&str]) -> Server {
    let data = dir.join("heads");
    let data = ["--data", data.to_str().unwrap()];
    let mut more = vec!["--witness", "witness.test"];
    more.extend(data);
    more.extend(logs.iter().flat_map(|l| ["--log", l]));
    start(&dir.join("witness.key"), listen, clients, &more)
}

pub fn witness_over_http(dir: &Path, logs: &[&str]) -> Server {
    let data = dir.join("heads");
    let mut more = vec!["--witness", "witness.test", "--http", "127.0.0.1:0"];
    more.extend(["--data", data.to_str().unwrap()]);
    more.extend(logs.iter().flat_map(|l| ["--log", l]));
    start(&dir.join("witness.key"), "127.0.0.1:0", &[], &more)
}

pub fn start(key: &Path, listen: &str, clients: &[PeerIdentity], more: &[&str]) -> Server {
    let mut process = Command::new(env!("CARGO_BIN_EXE_kontor-server"))
        .args(["--listen", listen])
        .args(clients.iter().flat_map(|c| ["--client".into(), hex(*c)]))
        .arg("--key")
        .arg(key)
        .args(more)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(process.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let words: Vec<&str> = line.split_whitespace().collect();
    let http = match words.as_slice() {
        [_, _, at, vkey] => Some((at.parse().unwrap(), (*vkey).to_owned())),
        _ => None,
    };
    let websocket = match words.as_slice() {
        [_, _, at] => Some(at.parse().unwrap()),
        _ => None,
    };
    Server {
        process,
        identity: read_identity(words.first().unwrap()),
        address: words.get(1).unwrap().parse().unwrap(),
        http,
        websocket,
    }
}

pub fn kontor(dir: &Path, args: &[&str], input: &str) -> Result<String, String> {
    raw(dir, args, input.as_bytes()).map(|out| String::from_utf8(out).unwrap())
}

pub fn raw(dir: &Path, args: &[&str], input: &[u8]) -> Result<Vec<u8>, String> {
    let mut p = Command::new(env!("CARGO_BIN_EXE_kontor"))
        .args(args)
        .arg("--dir")
        .arg(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // It may not want any.
    let _ = p.stdin.take().unwrap().write_all(input);
    let out = p.wait_with_output().unwrap();
    if out.status.success() {
        Ok(out.stdout)
    } else {
        Err(String::from_utf8(out.stderr).unwrap())
    }
}

/// What `kontor key` says a node and a witness need to know.
pub fn new_device(dir: &Path) -> (PeerIdentity, String) {
    let said = kontor(dir, &["key", "--log", "kontor.test/home"], "").unwrap();
    let find = |name| said.lines().find_map(|l| l.strip_prefix(name)).unwrap();
    (read_identity(find("--client ")), find("--log ").to_owned())
}

pub fn at(s: &Server) -> String {
    format!("{}@{}", hex(s.identity), s.address)
}

pub fn anchor_log(dir: &Path, cosigner: Option<&str>) -> Server {
    let data = dir.join("anchors");
    let mut more = vec!["--anchor", "anchors.test", "--http", "127.0.0.1:0"];
    more.extend(["--data", data.to_str().unwrap()]);
    more.extend(cosigner.iter().flat_map(|c| ["--cosigner", c]));
    start(&dir.join("anchors.key"), "127.0.0.1:0", &[], &more)
}
