//! A client in this process and a storage node in another.

#![cfg(unix)]
#![expect(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "test-only crate: a panic is a test failure (D-76); it starts and kills the node"
)]

extern crate alloc;

use alloc::collections::BTreeMap;
use core::net::SocketAddr;
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use kontor_caps::PeerIdentity;
use kontor_client::keytree::Custody;
use kontor_client::{Client, Opening, Signer, Value};
use kontor_crypto::{HolderKey, V1Aes, sig};
use kontor_exec::{Executor, Fifo};
use kontor_host_std::{FileBlockStore, FileSecrets, OsEntropy, TlsDialer, TransportKey};
use kontor_log::KvError;
use kontor_log::control::{Mode, Role};
use kontor_log::log::NodeApi as _;
use kontor_types::{DomainId, KeyspaceId, LogTime, PageSize};
use kontor_wire::{Dialed, Passed, Remote, RemoteWitness};
use kontor_witness::note::{NoteKey, Verifier};

type S = V1Aes;

const SIZE: PageSize = PageSize::MIN;

/// The node's process, killed without warning when dropped.
struct Server {
    process: Child,
    identity: PeerIdentity,
    address: SocketAddr,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn hex(id: PeerIdentity) -> String {
    id.to_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

fn read_identity(id: &str) -> PeerIdentity {
    PeerIdentity::from_bytes(kontor_server::key_bytes(id).unwrap())
}

fn node(dir: &Path, listen: &str, client: PeerIdentity) -> Server {
    let (a, b) = (dir.join("a"), dir.join("b"));
    let mirrors = ["--data", a.to_str().unwrap(), "--data", b.to_str().unwrap()];
    let more = [&["--page-size", "4096", "--passes"], &mirrors[..]].concat();
    start(&dir.join("node.key"), listen, client, &more)
}

fn witness(dir: &Path, listen: &str, client: PeerIdentity, log: &str) -> Server {
    let data = dir.join("heads");
    let more = [
        "--witness",
        "witness.test",
        "--log",
        log,
        "--data",
        data.to_str().unwrap(),
    ];
    start(&dir.join("witness.key"), listen, client, &more)
}

fn start(key: &Path, listen: &str, client: PeerIdentity, more: &[&str]) -> Server {
    let mut process = Command::new(env!("CARGO_BIN_EXE_kontor-server"))
        .args(["--listen", listen, "--client", &hex(client)])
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
    let (id, address) = line.trim().split_once(' ').unwrap();
    Server {
        process,
        identity: read_identity(id),
        address: address.parse().unwrap(),
    }
}

#[test]
fn a_client_outlives_its_node() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("kontor-server");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let me = || TransportKey::from_seed(&[7; 32]).unwrap();

    Executor::new(Fifo)
        .run(async move {
            let mut server = node(&dir, "127.0.0.1:0", me().identity());
            let (node_id, address) = (server.identity, server.address);
            let connect = || {
                let dialer = TlsDialer::new(me(), BTreeMap::from([(node_id, address)]));
                Remote::<S, _>::connect(Dialed::new(dialer, node_id))
            };
            let home = || vec![FileBlockStore::open(&dir.join("client"), SIZE, 64).unwrap()];
            let mut e = OsEntropy::open().unwrap();
            let [alice, bob] = [0; 2].map(|_| Signer::new(sig::generate::<S, _>(&mut e).unwrap()));
            // Nothing but files outlasts the client.
            let custody = || {
                let file = FileSecrets::new(dir.join("client.roots"));
                Custody::stored(Box::new(file)).unwrap()
            };
            let mut c = Client::create(
                connect().await.unwrap(),
                home(),
                e,
                custody(),
                DomainId::from_bytes([1; 16]),
                &[&alice],
                1,
            )
            .await
            .unwrap();
            c.add_principal(&alice, bob.verifying_key(), Role::Member)
                .await
                .unwrap();
            let none = kontor_log::domain::Policy::default();
            c.set_policy(&alice, none).await.unwrap();
            let ks = KeyspaceId::from_bytes([2; 16]);
            let p = c
                .create_partition(&alice, ks, Mode::Serializable, [&alice, &bob])
                .await
                .unwrap();

            let log = NoteKey::log("kontor.test/log", &[3; 32]).unwrap();
            let public = PeerIdentity::from_bytes(log.to_bytes());
            let public = format!("{}={}", log.verifier().name(), hex(public));
            let mut notary = witness(&dir, "127.0.0.1:0", me().identity(), &public);
            let (known, at) = (notary.identity, notary.address);
            let key = Verifier::witness("witness.test", &known.to_bytes()).unwrap();
            let ask = || {
                let dialer = TlsDialer::new(me(), BTreeMap::from([(known, at)]));
                RemoteWitness(Dialed::new(dialer, known))
            };
            assert!(c.attest(&mut ask(), &key, &log).await.is_ok());

            // The node dies between commits, and so does the witness. The
            // client reconnects.
            for i in 0..4u8 {
                let mut t = c.begin(p).unwrap();
                t.put(&[i], &[i; 100]);
                c.commit(t, &bob).await.unwrap();
                drop(server);
                server = node(&dir, &address.to_string(), me().identity());
                assert_eq!(server.identity, node_id);
                drop(notary);
                notary = witness(&dir, &at.to_string(), me().identity(), &public);
                assert!(c.attest(&mut ask(), &key, &log).await.is_ok());
            }
            drop(c);

            let e = OsEntropy::open().unwrap();
            let mut o = Opening::new(connect().await.unwrap(), home(), e, custody())
                .await
                .unwrap();
            o.catch_up().await.unwrap();
            o.check(None).unwrap();
            assert!(o.attest(&mut ask(), &key, &log).await.is_ok());
            let mut c = o.finish().await.unwrap();
            for i in 0..4u8 {
                let want = Some(Value::Bytes(vec![i; 100]));
                assert_eq!(c.get(p, &[i], None).await, Ok(want));
            }

            // A device that the node does not know needs a pass.
            let unknown = || {
                let key = TransportKey::from_seed(&[8; 32]).unwrap();
                let dialer = TlsDialer::new(key, BTreeMap::from([(node_id, address)]));
                Dialed::new(dialer, node_id)
            };
            let r = Remote::<S, _>::connect(unknown()).await;
            assert_eq!(r.err(), Some(KvError::Unauthorized));
            let mut e = OsEntropy::open().unwrap();
            let (auditor, _) = HolderKey::<S>::generate(&mut e).unwrap();
            c.set_auditor(&alice, &auditor.seal).await.unwrap();
            let pass = c.request_passes(&bob).await.unwrap().pop().unwrap();
            let until = LogTime::from_u64(u64::MAX);
            c.issue_passes(&alice, &auditor, until).await.unwrap();
            let transport = unknown();
            let mut r = Remote::<S, _>::connect(Passed { transport, pass })
                .await
                .unwrap();
            assert!(r.frame(0).await.unwrap().is_some());
            drop((server, notary));
        })
        .unwrap()
        .unwrap();
}

/// Runs `kontor`, and returns what it says.
fn kontor(dir: &Path, args: &[&str], input: &str) -> Result<String, String> {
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
    let _ = p.stdin.take().unwrap().write_all(input.as_bytes());
    let out = p.wait_with_output().unwrap();
    let text = |b| String::from_utf8(b).unwrap();
    if out.status.success() {
        Ok(text(out.stdout))
    } else {
        Err(text(out.stderr))
    }
}

/// What `kontor key` says a node and a witness need to know.
fn new_device(dir: &Path) -> (PeerIdentity, String) {
    let said = kontor(dir, &["key", "--log", "kontor.test/home"], "").unwrap();
    let find = |name| said.lines().find_map(|l| l.strip_prefix(name)).unwrap();
    (read_identity(find("--client ")), find("--log ").to_owned())
}

fn at(s: &Server) -> String {
    format!("{}@{}", hex(s.identity), s.address)
}

#[test]
fn a_person_uses_the_programs() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("kontor");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (laptop, phone) = (dir.join("laptop"), dir.join("phone"));
    let (id, log) = new_device(&laptop);
    let mut server = node(&dir, "127.0.0.1:0", id);
    let mut notary = witness(&dir, "127.0.0.1:0", id, &log);
    let (n, w) = (at(&server), format!("witness.test={}", at(&notary)));
    let init = |command| [command, "--node", &n, "--witness", &w];
    assert!(kontor(&laptop, &["init", "--node", &n], "").is_err());
    let said = kontor(&laptop, &init("init"), "").unwrap();
    let code = said.trim().strip_prefix("recovery code: ").unwrap();

    let sql = "CREATE KEYSPACE app;
        CREATE TABLE app.notes (id INT PRIMARY KEY, owner TEXT NOT NULL, note TEXT)
            SEALED BY SUBJECT (owner);
        INSERT INTO app.notes (id, owner, note) VALUES (1, 'erin', 'a; b'), (2, 'frank', 'c');
        BEGIN;
        DELETE FROM app.notes;
        ROLLBACK;";
    assert_eq!(
        kontor(&laptop, &["sql"], sql).unwrap(),
        "2 changed\n2 changed\n"
    );
    let all = ["sql", "SELECT id, note FROM app.notes ORDER BY id"];
    assert_eq!(
        kontor(&laptop, &all, "").unwrap(),
        "id\tnote\n1\ta; b\n2\tc\n"
    );
    kontor(&laptop, &["forget", "erin"], "").unwrap();
    kontor(&laptop, &["tend"], "").unwrap();
    assert_eq!(kontor(&laptop, &all, "").unwrap(), "id\tnote\n2\tc\n");

    // The laptop is lost. The operators let the phone in.
    let (id, log) = new_device(&phone);
    let (node_at, witness_at) = (server.address.to_string(), notary.address.to_string());
    drop((server, notary));
    server = node(&dir, &node_at, id);
    notary = witness(&dir, &witness_at, id, &log);
    assert!(kontor(&phone, &init("recover"), "wrong").is_err());
    kontor(&phone, &init("recover"), code).unwrap();
    assert_eq!(kontor(&phone, &all, "").unwrap(), "id\tnote\n2\tc\n");
    kontor(&phone, &["tend"], "").unwrap();
    assert_eq!(kontor(&phone, &all, "").unwrap(), "id\tnote\n2\tc\n");
    drop((server, notary));
}
