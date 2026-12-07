//! Golden files (spec doc 17 W15): a whole domain as `1.0.0-rc.1` wrote it,
//! the node's pages, the witness's heads and a device's directory, which
//! every later build must open and answer from as that build did.
//!
//! `tests/golden/<version>/` holds what `write_golden` made, once, at that
//! version: never write over it. `reads_what_earlier_versions_wrote` starts
//! a node and a witness on copies, points the device at them, runs each
//! query in `queries` and compares the answer with the one recorded beside
//! it, then writes and reads once more.

#![cfg(any(unix, windows))]
#![expect(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "test-only crate: a panic is a test failure (D-76); it starts and kills the node, and reads its files"
)]

extern crate alloc;

mod common;

use std::path::{Path, PathBuf};

use common::{at, kontor, new_device, raw, start};

/// The versions whose files are here, oldest first.
const VERSIONS: [&str; 1] = ["1.0.0-rc.1"];

fn golden(version: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(version)
}

/// How the node is started, then and now.
fn node_args(data: &Path) -> Vec<String> {
    [
        "--data",
        data.to_str().unwrap(),
        "--page-size",
        "4096",
        "--passes",
    ]
    .map(String::from)
    .to_vec()
}

fn witness_args(data: &Path, log: &str) -> Vec<String> {
    let data = data.to_str().unwrap();
    ["--witness", "witness.test", "--data", data, "--log", log]
        .map(String::from)
        .to_vec()
}

const SCHEMA: &str = "
CREATE KEYSPACE app;
CREATE TABLE app.kinds (
  id INT PRIMARY KEY, s SMALLINT, d DECIMAL(10, 2), r REAL, f DOUBLE PRECISION,
  v VARCHAR(8), c CHAR(3), t TEXT, b BYTES, u UUID, dt DATE, tm TIME,
  ts TIMESTAMP, tz TIMESTAMP WITH TIME ZONE, iv INTERVAL, a INT[], j JSON,
  ok BOOLEAN
);
INSERT INTO app.kinds VALUES
  (1, 7, 12.50, 1.5, 2.25, 'short', 'abc', 'text; with ''quotes''', X'00ff10',
   UUID 'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11', DATE '2024-02-29', TIME '13:45:01.5',
   TIMESTAMP '2024-03-01 04:05:06.789', TIMESTAMP WITH TIME ZONE '2024-03-01 04:05:06+02',
   INTERVAL '1 year 2 months 3 days 04:05:06', ARRAY[1, 2, NULL],
   '{\"kind\": \"sale\", \"items\": [{\"sku\": \"a1\", \"n\": 2}], \"price\": 1.50}', TRUE),
  (2, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
   NULL, NULL, NULL, NULL, NULL),
  (3, -32768, -99999999.99, -0.0, 1e300, '', 'x', 'é', X'', NULL,
   DATE '1970-01-01', TIME '00:00:00', TIMESTAMP '2000-01-01 00:00:00', NULL,
   INTERVAL '-1 day', ARRAY[]::INT[], '[1, \"two\", null, true]', FALSE);
CREATE INDEX kinds_by_t ON app.kinds (t, id);
CREATE UNIQUE INDEX kinds_by_v ON app.kinds (v);

CREATE TABLE app.people (id INT PRIMARY KEY, name TEXT NOT NULL, age INT);
CREATE TABLE app.knows (
  a INT REFERENCES app.people, b INT REFERENCES app.people, since INT,
  PRIMARY KEY (a, b)
);
INSERT INTO app.people VALUES (1, 'Ann', 40), (2, 'Bo', 31), (3, 'Cy', 17), (4, 'Di', 52);
INSERT INTO app.knows VALUES (1, 2, 2001), (2, 3, 2010), (2, 4, 2015), (4, 1, 1999);
CREATE PROPERTY GRAPH app.g
  VERTEX TABLES (app.people AS person)
  EDGE TABLES (
    app.knows SOURCE KEY (a) REFERENCES person (id)
      DESTINATION KEY (b) REFERENCES person (id) LABEL knows PROPERTIES (since)
  );
CREATE VIEW app.adults (name, age) AS SELECT name, age FROM app.people WHERE age >= 18;
ALTER TABLE app.people ADD COLUMN city TEXT DEFAULT 'Lübeck';
UPDATE app.people SET city = 'Riga' WHERE id = 2;
DELETE FROM app.knows WHERE a = 4;

CREATE TABLE app.items (id INT PRIMARY KEY, e VECTOR(3));
CREATE INDEX items_e ON app.items USING hnsw (e vector_l2_ops)
  WITH (m = 4, ef_construction = 8);
INSERT INTO app.items VALUES
  (1, '[0, 0, 1]'), (2, '[0, 1, 0]'), (3, '[1, 0, 0]'), (4, '[1, 1, 1]'),
  (5, '[0.5, 0.25, -2]'), (6, NULL);

CREATE TABLE app.readings (
  t INT, sensor TEXT, temp DOUBLE PRECISION, PRIMARY KEY (t, sensor)
) TIME SERIES (t) EVERY 10;
INSERT INTO app.readings VALUES
  (1, 'east', 1.5), (1, 'west', 1.5),
  (2, 'east', 3.0), (2, 'west', 3.0),
  (3, 'east', 4.5), (3, 'west', 4.5),
  (4, 'east', 6.0), (4, 'west', 6.0),
  (5, 'east', 7.5), (5, 'west', 7.5),
  (6, 'east', 9.0), (6, 'west', 9.0),
  (7, 'east', 10.5), (7, 'west', 10.5),
  (8, 'east', 12.0), (8, 'west', 12.0),
  (9, 'east', 13.5), (9, 'west', 13.5),
  (10, 'east', 15.0), (10, 'west', 15.0),
  (11, 'east', 16.5), (11, 'west', 16.5),
  (12, 'east', 18.0), (12, 'west', 18.0),
  (13, 'east', 19.5), (13, 'west', 19.5),
  (14, 'east', 21.0), (14, 'west', 21.0),
  (15, 'east', 22.5), (15, 'west', 22.5),
  (16, 'east', 24.0), (16, 'west', 24.0),
  (17, 'east', 25.5), (17, 'west', 25.5),
  (18, 'east', 27.0), (18, 'west', 27.0),
  (19, 'east', 28.5), (19, 'west', 28.5),
  (20, 'east', 30.0), (20, 'west', 30.0),
  (21, 'east', 31.5), (21, 'west', 31.5),
  (22, 'east', 33.0), (22, 'west', 33.0),
  (23, 'east', 34.5), (23, 'west', 34.5),
  (24, 'east', 36.0), (24, 'west', 36.0),
  (25, 'east', 37.5), (25, 'west', 37.5);

CREATE TABLE app.notes (id INT PRIMARY KEY, owner TEXT NOT NULL, note TEXT)
  SEALED BY SUBJECT (owner) AS person;
INSERT INTO app.notes VALUES (1, 'erin', 'a'), (2, 'frank', 'b'), (3, 'erin', 'c');

CREATE TABLE app.regional (id INT PRIMARY KEY, region TEXT NOT NULL, total INT)
  SEALED BY (region);
CREATE PARTITION OF app.regional FOR ('eu');
CREATE PARTITION OF app.regional FOR ('us');
INSERT INTO app.regional VALUES (1, 'eu', 10), (2, 'eu', 30);
INSERT INTO app.regional VALUES (1, 'us', 20);

BEGIN;
DELETE FROM app.items;
ROLLBACK;

CREATE TABLE app.later (id INT PRIMARY KEY, note TEXT);
";

/// What the files must answer: each query and, in `write_golden`, what it
/// answered.
const QUERIES: [&str; 13] = [
    "SELECT * FROM app.kinds ORDER BY id",
    "SELECT id, t FROM app.kinds WHERE t > 'a' ORDER BY t",
    "SELECT j -> 'items' -> 0 ->> 'sku', j ->> 'price' FROM app.kinds WHERE id = 1",
    "SELECT * FROM app.people ORDER BY id",
    "SELECT * FROM app.adults ORDER BY name",
    "SELECT * FROM GRAPH_TABLE (app.g MATCH (x IS person WHERE x.name = 'Ann')-[IS knows]->{1,2}(y IS person) COLUMNS (y.name AS name)) AS f ORDER BY name",
    "SELECT * FROM GRAPH_TABLE (app.g MATCH (x IS person)-[k IS knows]->(y IS person) COLUMNS (x.name AS a, y.name AS b, k.since AS since)) AS f ORDER BY since",
    "SELECT id FROM app.items ORDER BY e <-> '[0.8, 0.3, 0.6]' NULLS LAST LIMIT 3",
    "SELECT id, e FROM app.items ORDER BY id",
    "SELECT t, sensor, temp FROM app.readings WHERE t BETWEEN 8 AND 12 ORDER BY t, sensor",
    "SELECT count(*), sum(temp) FROM app.readings",
    "SELECT id, owner, note FROM app.notes ORDER BY id",
    "SELECT region, id, total FROM app.regional ORDER BY region, id",
];

/// Makes the files of this version. Run it once, when a version freezes:
/// `KONTOR_WRITE_GOLDEN=1 cargo test -p kontor-server --test golden -- --ignored`.
#[test]
#[ignore = "writes the golden files of a new version"]
fn write_golden() {
    let Some(version) = std::env::var("KONTOR_WRITE_GOLDEN")
        .ok()
        .filter(|v| !v.is_empty())
    else {
        return;
    };
    let version = if version == "1" {
        String::from(env!("CARGO_PKG_VERSION"))
    } else {
        version
    };
    let dir = golden(&version);
    assert!(
        !dir.exists(),
        "{} is there already: never write over it",
        dir.display()
    );
    std::fs::create_dir_all(&dir).unwrap();
    let device = dir.join("device");
    let (id, log) = new_device(&device);
    let tablet = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("golden-tablet");
    let _ = std::fs::remove_dir_all(&tablet);
    let (guest, _) = new_device(&tablet);
    let clients = [id, guest];
    let node = start(
        &dir.join("node.key"),
        "127.0.0.1:0",
        &clients,
        &strs(&node_args(&dir.join("node"))),
    );
    let witness = start(
        &dir.join("witness.key"),
        "127.0.0.1:0",
        &clients,
        &strs(&witness_args(&dir.join("witness"), &log)),
    );
    let w = format!("witness.test={}", at(&witness));
    kontor(
        &device,
        &["init", "--node", &at(&node), "--witness", &w],
        "",
    )
    .unwrap();
    kontor(&device, &["sql"], SCHEMA).unwrap();

    // A second member, whose writes are in the log too.
    let application = raw(
        &tablet,
        &["apply", "--node", &at(&node), "--no-witness"],
        b"",
    )
    .unwrap();
    raw(&device, &["add", "member"], &application).unwrap();
    kontor(
        &tablet,
        &[
            "sql",
            "INSERT INTO app.people (id, name, age) VALUES (5, 'Ed', 23)",
        ],
        "",
    )
    .unwrap();

    // Forgetting, and packing the time series's closed chunks.
    kontor(&device, &["forget", "person", "frank"], "").unwrap();
    kontor(&device, &["tend"], "").unwrap();

    let mut recorded = String::new();
    for q in QUERIES {
        let answer = kontor(&device, &["sql", q], "").unwrap();
        recorded.push_str(&format!("{q}\n{answer}\n"));
    }
    std::fs::write(dir.join("answers"), recorded).unwrap();
    std::fs::write(dir.join("clients"), format!("{}\n{log}\n", common::hex(id))).unwrap();

    // A write queued while the node was away, sealed on the device.
    drop(node);
    let later = "INSERT INTO app.later VALUES (1, 'queued')";
    assert_eq!(kontor(&device, &["sql", later], "").unwrap(), "1 changed\n");
    let queued = kontor(&device, &["queued"], "").unwrap();
    assert_eq!(queued.lines().count(), 2, "{queued}");
    drop(witness);
}

fn strs(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

fn copy(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let target = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy(&e.path(), &target);
        } else {
            std::fs::copy(e.path(), &target).unwrap();
        }
    }
}

/// The answers recorded: each query, then its answer up to a blank line.
fn answers(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut lines = text.lines();
    while let Some(q) = lines.next() {
        let mut answer = String::new();
        for l in lines.by_ref() {
            if l.is_empty() {
                break;
            }
            answer.push_str(l);
            answer.push('\n');
        }
        out.push((q.to_owned(), answer));
    }
    out
}

#[test]
fn reads_what_earlier_versions_wrote() {
    for version in VERSIONS {
        let from = golden(version);
        assert!(
            from.join("answers").exists(),
            "no golden files for {version}"
        );
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join("golden")
            .join(version);
        let _ = std::fs::remove_dir_all(&dir);
        copy(&from, &dir);
        let clients = std::fs::read_to_string(dir.join("clients")).unwrap();
        let (id, log) = clients.trim().split_once('\n').unwrap();
        let id = common::read_identity(id);
        let node = start(
            &dir.join("node.key"),
            "127.0.0.1:0",
            &[id],
            &strs(&node_args(&dir.join("node"))),
        );
        let witness = start(
            &dir.join("witness.key"),
            "127.0.0.1:0",
            &[id],
            &strs(&witness_args(&dir.join("witness"), log)),
        );

        // The device finds them where they are now.
        let device = dir.join("device");
        let settings = std::fs::read_to_string(device.join("settings")).unwrap();
        let settings: String = settings
            .lines()
            .map(|l| match l.split_once(' ') {
                Some(("node", _)) => format!("node {}\n", at(&node)),
                Some(("witness", w)) => {
                    let (name, _) = w.split_once('=').unwrap();
                    format!("witness {name}={}\n", at(&witness))
                }
                _ => format!("{l}\n"),
            })
            .collect();
        std::fs::write(device.join("settings"), settings).unwrap();

        let recorded = answers(&std::fs::read_to_string(dir.join("answers")).unwrap());
        assert_eq!(recorded.len(), QUERIES.len(), "{version}");
        for (q, answer) in &recorded {
            let now = kontor(&device, &["sql", q], "").unwrap();
            assert_eq!(&now, answer, "{version}: {q}");
        }

        // The write it queued is sent: by now on its own if it is young
        // enough, or when its owner says so.
        let queued = kontor(&device, &["queued"], "").unwrap();
        for l in queued.lines().skip(1) {
            let id = l.split('\t').next().unwrap();
            kontor(&device, &["resolve", id, "submit"], "").unwrap();
        }
        assert_eq!(
            kontor(&device, &["sql", "SELECT * FROM app.later"], "").unwrap(),
            "id\tnote\n1\tqueued\n",
            "{version}"
        );

        // It takes writes, and the members are who they were.
        let insert = "INSERT INTO app.people (id, name, age) VALUES (6, 'Flo', 60)";
        assert_eq!(
            kontor(&device, &["sql", insert], "").unwrap(),
            "1 changed\n"
        );
        let six = "SELECT name, city FROM app.people WHERE id = 6";
        assert_eq!(
            kontor(&device, &["sql", six], "").unwrap(),
            "name\tcity\nFlo\tLübeck\n"
        );
        assert_eq!(
            kontor(&device, &["members"], "").unwrap().lines().count(),
            4
        );
        kontor(&device, &["tend"], "").unwrap();
        drop((node, witness));
    }
}
