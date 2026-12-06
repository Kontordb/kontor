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
    /// Where a witness takes HTTP, and its verifier key.
    http: Option<(SocketAddr, String)>,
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

fn node(dir: &Path, listen: &str, clients: &[PeerIdentity]) -> Server {
    let (a, b) = (dir.join("a"), dir.join("b"));
    let mirrors = ["--data", a.to_str().unwrap(), "--data", b.to_str().unwrap()];
    let more = [&["--page-size", "4096", "--passes"], &mirrors[..]].concat();
    start(&dir.join("node.key"), listen, clients, &more)
}

fn witness(dir: &Path, listen: &str, clients: &[PeerIdentity], logs: &[&str]) -> Server {
    let data = dir.join("heads");
    let data = ["--data", data.to_str().unwrap()];
    let mut more = vec!["--witness", "witness.test"];
    more.extend(data);
    more.extend(logs.iter().flat_map(|l| ["--log", l]));
    start(&dir.join("witness.key"), listen, clients, &more)
}

fn witness_over_http(dir: &Path, logs: &[&str]) -> Server {
    let data = dir.join("heads");
    let mut more = vec!["--witness", "witness.test", "--http", "127.0.0.1:0"];
    more.extend(["--data", data.to_str().unwrap()]);
    more.extend(logs.iter().flat_map(|l| ["--log", l]));
    start(&dir.join("witness.key"), "127.0.0.1:0", &[], &more)
}

fn start(key: &Path, listen: &str, clients: &[PeerIdentity], more: &[&str]) -> Server {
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
    Server {
        process,
        identity: read_identity(words.first().unwrap()),
        address: words.get(1).unwrap().parse().unwrap(),
        http,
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
            let mut server = node(&dir, "127.0.0.1:0", &[me().identity()]);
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
            let mut notary = witness(&dir, "127.0.0.1:0", &[me().identity()], &[&public]);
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
                server = node(&dir, &address.to_string(), &[me().identity()]);
                assert_eq!(server.identity, node_id);
                drop(notary);
                notary = witness(&dir, &at.to_string(), &[me().identity()], &[&public]);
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
    raw(dir, args, input.as_bytes()).map(|out| String::from_utf8(out).unwrap())
}

fn raw(dir: &Path, args: &[&str], input: &[u8]) -> Result<Vec<u8>, String> {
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
    let [laptop, tablet, phone] = ["laptop", "tablet", "phone"].map(|d| dir.join(d));
    let (id, log) = new_device(&laptop);
    let (guest, guests) = new_device(&tablet);
    let mut server = node(&dir, "127.0.0.1:0", &[id, guest]);
    let mut notary = witness(&dir, "127.0.0.1:0", &[id, guest], &[&log, &guests]);
    let (n, w) = (at(&server), format!("witness.test={}", at(&notary)));
    let init = |command| [command, "--node", &n, "--witness", &w];
    assert!(kontor(&laptop, &["init", "--node", &n], "").is_err());
    let said = kontor(&laptop, &init("init"), "").unwrap();
    let code = said.trim().strip_prefix("recovery code: ").unwrap();

    let sql = "CREATE KEYSPACE app;
        CREATE TABLE app.notes (id INT PRIMARY KEY, owner TEXT NOT NULL, note TEXT)
            SEALED BY SUBJECT (owner) AS person;
        CREATE TABLE app.seen (id INT PRIMARY KEY) NONCRITICAL RETENTION 30 DAYS;
        INSERT INTO app.seen (id) VALUES (1);
        INSERT INTO app.notes (id, owner, note) VALUES (1, 'erin', 'a; b'), (2, 'frank', 'c');
        BEGIN;
        DELETE FROM app.notes;
        ROLLBACK;";
    assert_eq!(
        kontor(&laptop, &["sql"], sql).unwrap(),
        "1 changed\n2 changed\n2 changed\n"
    );
    let all = ["sql", "SELECT id, note FROM app.notes ORDER BY id"];
    assert_eq!(
        kontor(&laptop, &all, "").unwrap(),
        "id\tnote\n1\ta; b\n2\tc\n"
    );
    kontor(&laptop, &["forget", "person", "erin"], "").unwrap();
    kontor(&laptop, &["tend"], "").unwrap();
    assert_eq!(kontor(&laptop, &all, "").unwrap(), "id\tnote\n2\tc\n");

    // Another device joins, writes, and is removed.
    let application = raw(&tablet, &init("apply"), b"").unwrap();
    assert!(kontor(&tablet, &all, "").is_err());
    let said = raw(&laptop, &["add", "member"], &application).unwrap();
    let said = String::from_utf8(said).unwrap();
    let ids: Vec<&str> = said.split_whitespace().skip(1).collect();
    let insert = "INSERT INTO app.notes (id, owner, note) VALUES (3, 'grace', 'd')";
    assert_eq!(
        kontor(&tablet, &["sql", insert], "").unwrap(),
        "1 changed\n"
    );
    let three = "id\tnote\n2\tc\n3\td\n";
    assert_eq!(kontor(&laptop, &all, "").unwrap(), three);
    assert_eq!(
        kontor(&laptop, &["members"], "").unwrap().lines().count(),
        4
    );
    kontor(&laptop, &[&["remove"], &ids[..]].concat(), "").unwrap();
    assert_eq!(
        kontor(&laptop, &["members"], "").unwrap().lines().count(),
        2
    );
    let insert = "INSERT INTO app.notes (id, owner, note) VALUES (4, 'grace', 'e')";
    assert!(kontor(&tablet, &["sql", insert], "").is_err());
    let delete = "DELETE FROM app.notes WHERE id = 3";
    assert_eq!(
        kontor(&laptop, &["sql", delete], "").unwrap(),
        "1 changed\n"
    );

    // The laptop is lost. The operators let the phone in.
    let (id, log) = new_device(&phone);
    let (node_at, witness_at) = (server.address.to_string(), notary.address.to_string());
    drop((server, notary));
    server = node(&dir, &node_at, &[id]);
    notary = witness(&dir, &witness_at, &[id], &[&log]);
    assert!(kontor(&phone, &init("recover"), "wrong").is_err());
    kontor(&phone, &init("recover"), code).unwrap();
    assert_eq!(kontor(&phone, &all, "").unwrap(), "id\tnote\n2\tc\n");
    kontor(&phone, &["tend"], "").unwrap();
    assert_eq!(kontor(&phone, &all, "").unwrap(), "id\tnote\n2\tc\n");
    drop((server, notary));
}

/// A witness can be reached over HTTP, as public ones are (D-249).
#[test]
fn a_witness_can_be_reached_over_http() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("kontor-http");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let device = dir.join("device");
    let (id, log) = new_device(&device);
    let server = node(&dir, "127.0.0.1:0", &[id]);
    let notary = witness_over_http(&dir, &[&log]);
    let (address, vkey) = notary.http.clone().unwrap();
    let w = format!("{vkey}@http://{address}/");
    kontor(
        &device,
        &["init", "--node", &at(&server), "--witness", &w],
        "",
    )
    .unwrap();
    let sql = "CREATE KEYSPACE app;
        CREATE TABLE app.t (id INT PRIMARY KEY);
        INSERT INTO app.t (id) VALUES (1);";
    kontor(&device, &["sql"], sql).unwrap();
    // The witness keeps the head of the log.
    assert_eq!(std::fs::read_dir(dir.join("heads")).unwrap().count(), 1);
    let all = ["sql", "SELECT id FROM app.t"];
    assert_eq!(kontor(&device, &all, "").unwrap(), "id\n1\n");

    // Another key does not vouch for this log.
    let other = NoteKey::witness("witness.test", &[9; 32]).unwrap();
    let w = format!("{}@http://{address}/", other.verifier().to_vkey());
    let said = kontor(&device, &[&all[..], &["--witness", &w]].concat(), "");
    assert!(said.unwrap_err().contains("witness"));
}

#[test]
fn the_programs_show_how_to_use_them() {
    for (program, first) in [
        (env!("CARGO_BIN_EXE_kontor"), "kontor key "),
        (
            env!("CARGO_BIN_EXE_kontor-server"),
            "kontor-server --listen ",
        ),
    ] {
        for help in ["--help", "-h"] {
            let out = Command::new(program).arg(help).output().unwrap();
            assert!(out.status.success());
            assert!(String::from_utf8(out.stdout).unwrap().starts_with(first));
        }
        let out = Command::new(program).arg("--bogus").output().unwrap();
        assert!(!out.status.success());
        assert!(
            String::from_utf8(out.stderr)
                .unwrap()
                .contains("(see --help)")
        );
    }
}

#[test]
fn rows_are_imported() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("import");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let me = dir.join("me");
    let (id, log) = new_device(&me);
    let server = node(&dir, "127.0.0.1:0", &[id]);
    let notary = witness(&dir, "127.0.0.1:0", &[id], &[&log]);
    let w = format!("witness.test={}", at(&notary));
    kontor(&me, &["init", "--node", &at(&server), "--witness", &w], "").unwrap();
    let sql = "CREATE KEYSPACE app;
        CREATE TABLE app.people (id INT PRIMARY KEY, name TEXT NOT NULL, active BOOL,
            tag BYTES, ref UUID, region TEXT NOT NULL) SEALED BY (region);
        CREATE PARTITION OF app.people FOR ('eu');
        CREATE PARTITION OF app.people FOR ('us');";
    kontor(&me, &["sql"], sql).unwrap();

    // As PostgreSQL's COPY writes it, with the columns in another order.
    let csv = "region,id,name,active,tag,ref\r\n\
        eu,1,\"Ada, \"\"the first\"\"\",t,\\x00ff,00010203-0405-0607-0809-0a0b0c0d0e0f\r\n\
        us,2,\"two\nlines\",f,,\r\n\
        eu,3,\"\",,\\x,\r\n";
    let import = ["import", "app.people"];
    assert_eq!(kontor(&me, &import, csv).unwrap(), "3 rows\n");
    let all = [
        "sql",
        "SELECT id, name, active, tag, ref, region FROM app.people ORDER BY id",
    ];
    let want = "id\tname\tactive\ttag\tref\tregion\n\
        1\tAda, \"the first\"\ttrue\t00ff\t000102030405060708090a0b0c0d0e0f\teu\n\
        2\ttwo\nlines\tfalse\tNULL\tNULL\tus\n\
        3\t\tNULL\t\tNULL\teu\n";
    assert_eq!(kontor(&me, &all, "").unwrap(), want);

    // A mistake names its line, and what was imported before it.
    let bad = "id,name,region\n4,d,eu\n5,e,eu,extra\n";
    let e = kontor(&me, &import, bad).unwrap_err();
    assert!(e.contains("line 3: 4 fields, not 3"), "{e}");
    assert!(
        kontor(&me, &import, "id,nope\n")
            .unwrap_err()
            .contains("no column nope")
    );

    // From a table of an SQLite file, through the sqlite3 program.
    let file = dir.join("old.db");
    let made = Command::new("sqlite3")
        .arg(&file)
        .arg(
            "CREATE TABLE people (id INTEGER, name TEXT, active INTEGER, tag BLOB, ref BLOB, region TEXT);
             INSERT INTO people VALUES (10, 'it''s', 1, X'0aff', NULL, 'us'), (11, 'k', NULL, NULL, NULL, 'eu');",
        )
        .status()
        .unwrap();
    assert!(made.success());
    let from = [
        "import",
        "app.people",
        "--sqlite",
        file.to_str().unwrap(),
        "--from",
        "people",
    ];
    assert_eq!(kontor(&me, &from, "").unwrap(), "2 rows\n");
    let missing = [
        "import",
        "app.people",
        "--sqlite",
        file.to_str().unwrap(),
        "--from",
        "nope",
    ];
    assert!(
        kontor(&me, &missing, "")
            .unwrap_err()
            .contains("no such table")
    );
    // One that does not fit fails, and sqlite3 is not left waiting.
    let wrong = Command::new("sqlite3")
        .arg(&file)
        .arg(
            "CREATE TABLE many (id, name, active, tag, ref, region);
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100000)
             INSERT INTO many SELECT 'x' || i, 'n', NULL, NULL, NULL, 'eu' FROM n;",
        )
        .status()
        .unwrap();
    assert!(wrong.success());
    let many = [
        "import",
        "app.people",
        "--sqlite",
        file.to_str().unwrap(),
        "--from",
        "many",
    ];
    assert!(kontor(&me, &many, "").unwrap_err().contains("not int: x1"));

    // A subject named by a UUID can be forgotten too.
    let sql = "CREATE TABLE app.contacts (id UUID PRIMARY KEY, email TEXT)
            SEALED BY SUBJECT (id) AS contact;
        INSERT INTO app.contacts (id, email) VALUES
            (uuid '00000000-0000-0000-0000-000000000001', 'a'),
            (uuid '00000000-0000-0000-0000-000000000002', 'b');";
    kontor(&me, &["sql"], sql).unwrap();
    let who = "00000000-0000-0000-0000-000000000001";
    assert_eq!(kontor(&me, &["forget", "contact", who], "").unwrap(), "");
    kontor(&me, &["tend"], "").unwrap();
    let left = ["sql", "SELECT email FROM app.contacts"];
    assert_eq!(kontor(&me, &left, "").unwrap(), "email\nb\n");
    let some = [
        "sql",
        "SELECT id, name, active, tag FROM app.people WHERE id >= 10 ORDER BY id",
    ];
    assert_eq!(
        kontor(&me, &some, "").unwrap(),
        "id\tname\tactive\ttag\n10\tit's\ttrue\t0aff\n11\tk\tNULL\tNULL\n"
    );
    drop((server, notary));
}

/// A tiled log of anchored heads, whose checkpoints `cosigner` cosigns.
fn anchor_log(dir: &Path, cosigner: Option<&str>) -> Server {
    let data = dir.join("anchors");
    let mut more = vec!["--anchor", "anchors.test", "--http", "127.0.0.1:0"];
    more.extend(["--data", data.to_str().unwrap()]);
    more.extend(cosigner.iter().flat_map(|c| ["--cosigner", c]));
    start(&dir.join("anchors.key"), "127.0.0.1:0", &[], &more)
}

#[test]
fn heads_are_anchored_in_a_tiled_log() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("kontor-anchor");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let device = dir.join("device");
    let (id, log) = new_device(&device);
    let server = node(&dir, "127.0.0.1:0", &[id]);
    // The witness has to know the log's key, and the log the witness's URL.
    let first = anchor_log(&dir, None);
    let anchors = format!("anchors.test={}", hex(first.identity));
    drop(first);
    let notary = witness_over_http(&dir, &[&log, &anchors]);
    let (witness_at, witness_vkey) = notary.http.clone().unwrap();
    let witness_url = format!("http://{witness_at}/");
    let published = anchor_log(&dir, Some(&witness_url));
    let (log_at, log_vkey) = published.http.clone().unwrap();
    let w = format!("{witness_vkey}@{witness_url}");
    let a = format!("{log_vkey}@http://{log_at}/");
    let init = [
        "init",
        "--node",
        &at(&server),
        "--witness",
        &w,
        "--anchor",
        &a,
        "--anchor-witness",
        &witness_vkey,
    ];
    kontor(&device, &init, "").unwrap();
    kontor(&device, &["sql"], "CREATE KEYSPACE app;").unwrap();
    let said = kontor(&device, &["tend"], "").unwrap();
    assert!(
        said.contains("anchored as entry 0 of anchors.test"),
        "{said}"
    );
    kontor(
        &device,
        &["sql"],
        "CREATE TABLE app.t (id INT PRIMARY KEY);",
    )
    .unwrap();
    let said = kontor(&device, &["tend"], "").unwrap();
    assert!(
        said.contains("anchored as entry 1 of anchors.test"),
        "{said}"
    );

    // The log restarts from what it synced.
    drop(published);
    let published = anchor_log(&dir, Some(&witness_url));
    let (log_at, _) = published.http.clone().unwrap();
    let a = format!("{log_vkey}@http://{log_at}/");
    let said = kontor(&device, &["tend", "--anchor", &a], "").unwrap();
    assert!(
        said.contains("anchored as entry 2 of anchors.test"),
        "{said}"
    );

    // A log that lost its history shows one that does not extend what was
    // kept, and its witness will not cosign it either.
    drop(published);
    std::fs::remove_dir_all(dir.join("anchors")).unwrap();
    let published = anchor_log(&dir, None);
    let (log_at, _) = published.http.clone().unwrap();
    let a = format!("{log_vkey}@http://{log_at}/");
    let said = kontor(&device, &["tend", "--anchor", &a], "").unwrap_err();
    assert!(said.contains("Unauthorized"), "{said}");
    // Without a witness to need, the device still sees the fork.
    let settings = std::fs::read_to_string(device.join("settings")).unwrap();
    let kept: String = settings
        .lines()
        .filter(|l| !l.starts_with("anchor-witness "))
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(device.join("settings"), kept).unwrap();
    let anchored = std::fs::read_to_string(device.join("anchored")).unwrap();
    let unwitnessed = anchored
        .lines()
        .take(5)
        .map(|l| format!("{l}\n"))
        .collect::<String>();
    std::fs::write(device.join("anchored"), unwitnessed).unwrap();
    let said = kontor(&device, &["tend", "--anchor", &a], "").unwrap_err();
    assert!(said.contains("forked"), "{said}");
}

#[test]
fn writes_are_queued_while_the_node_is_away() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("kontor-offline");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let device = dir.join("device");
    let (id, _) = new_device(&device);
    let server = node(&dir, "127.0.0.1:0", &[id]);
    let address = server.address.to_string();
    kontor(
        &device,
        &["init", "--node", &at(&server), "--no-witness"],
        "",
    )
    .unwrap();
    let sql = "CREATE KEYSPACE app;
        CREATE TABLE app.t (id INT PRIMARY KEY, name TEXT UNIQUE);
        INSERT INTO app.t VALUES (1, 'a');";
    kontor(&device, &["sql"], sql).unwrap();

    drop(server);
    let all = ["sql", "SELECT id, name FROM app.t ORDER BY id"];
    assert_eq!(kontor(&device, &all, "").unwrap(), "id\tname\n1\ta\n");
    let said = kontor(&device, &["sql", "INSERT INTO app.t VALUES (2, 'b')"], "");
    assert_eq!(said.unwrap(), "1 changed\n");
    kontor(&device, &["sql", "INSERT INTO app.t VALUES (3, 'c')"], "").unwrap();
    let queued = kontor(&device, &["queued"], "").unwrap();
    assert_eq!(queued.lines().count(), 3, "{queued}");
    kontor(&device, &["resolve", "1", "discard"], "").unwrap();
    let said = kontor(
        &device,
        &["sql", "CREATE TABLE app.u (id INT PRIMARY KEY)"],
        "",
    );
    assert!(said.is_err());

    // The node comes back where it was.
    let server = node(&dir, &address, &[id]);
    assert_eq!(server.address.to_string(), address);
    let said = kontor(&device, &all, "").unwrap();
    assert_eq!(said, "id\tname\n1\ta\n2\tb\n");
    assert_eq!(
        kontor(&device, &["queued"], "").unwrap(),
        "id\tage\twrites\n"
    );
}

/// A member has a delegate run a statement for it: the delegate holds only
/// the keys of the hours it was given, and keeps what it ran (D-7, D-86).
#[test]
fn a_delegate_answers_for_members() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("delegate");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let [laptop, helper] = ["laptop", "helper"].map(|d| dir.join(d));
    let (id, _) = new_device(&laptop);
    let (helper_id, _) = new_device(&helper);
    let server = node(&dir, "127.0.0.1:0", &[id, helper_id]);
    let n = at(&server);
    let init = ["init", "--node", &n, "--no-witness"];
    kontor(&laptop, &init, "").unwrap();
    let sql = "CREATE KEYSPACE app;
        CREATE TABLE app.notes (id INT PRIMARY KEY, note TEXT);
        INSERT INTO app.notes (id, note) VALUES (1, 'a'), (2, 'b');";
    kontor(&laptop, &["sql"], sql).unwrap();

    // The helper offers itself; an admin adds it and delegates the table.
    let offer = raw(&helper, &["offer", "--node", &n, "--no-witness"], b"").unwrap();
    let said = raw(&laptop, &["add", "delegate"], &offer).unwrap();
    assert!(String::from_utf8(said).unwrap().starts_with("added "));
    let keys = raw(&laptop, &["delegate", "app.notes", "1", "1"], &offer).unwrap();
    assert!(raw(&helper, &["accept"], b"not keys").is_err());
    raw(&helper, &["accept"], &keys).unwrap();

    let mut serving = Command::new(env!("CARGO_BIN_EXE_kontor"))
        .args(["serve", "--listen", "127.0.0.1:0", "--dir"])
        .arg(&helper)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(serving.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let (identity, address) = line.trim().split_once(' ').unwrap();
    let delegate = format!("{identity}@{address}");
    let select = "SELECT id, note FROM app.notes ORDER BY id";
    let asked = kontor(&laptop, &["sql", "--delegate", &delegate, select], "");
    let wrong = kontor(
        &laptop,
        &["sql", "--delegate", &delegate, "SELECT x FROM app.notes"],
        "",
    );
    let _ = serving.kill();
    let _ = serving.wait();
    assert_eq!(asked.unwrap(), "id\tnote\n1\ta\n2\tb\n");
    assert!(wrong.is_err());
    let audit = std::fs::read_to_string(helper.join("audit")).unwrap();
    assert_eq!(audit.lines().count(), 2);
    drop(server);
}

/// `(module (func (export "double") (param i64) (result i64)
///   local.get 0 local.get 0 i64.add))`
const DOUBLE: &[u8] = b"\0asm\x01\0\0\0\
    \x01\x06\x01\x60\x01\x7e\x01\x7e\
    \x03\x02\x01\x00\
    \x07\x0a\x01\x06double\x00\x00\
    \x0a\x09\x01\x07\x00\x20\x00\x20\x00\x7c\x0b";

#[test]
fn extensions_are_added_and_approved() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("kontor-extension");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let device = dir.join("device");
    let (id, _) = new_device(&device);
    let server = node(&dir, "127.0.0.1:0", &[id]);
    let init = ["init", "--node", &at(&server), "--no-witness"];
    kontor(&device, &init, "").unwrap();
    kontor(&device, &["sql", "CREATE KEYSPACE app"], "").unwrap();
    let module = dir.join("double.wasm");
    std::fs::write(&module, DOUBLE).unwrap();
    let module = module.to_str().unwrap();
    let add = ["extension", "app.maths", module];
    assert_eq!(
        kontor(&device, &add, "").unwrap(),
        "added app.maths, and approved it\n"
    );
    let f = "CREATE FUNCTION app.double(INT) RETURNS INT LANGUAGE WASM AS app.maths";
    kontor(&device, &["sql", f], "").unwrap();
    let q = ["sql", "SELECT app.double(21) AS n"];
    assert_eq!(kontor(&device, &q, "").unwrap(), "n\n42\n");
    // Approving twice is refused.
    assert!(kontor(&device, &["approve", "app.maths"], "").is_err());
    assert!(kontor(&device, &["approve", "app.none"], "").is_err());
    let bad = ["extension", "app.other", module, "read"];
    assert!(kontor(&device, &bad, "").is_err());
}
