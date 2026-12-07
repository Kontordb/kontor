//! Golden files (spec doc 17 W15): statements as `1.0.0-rc.1` compiled
//! them, in the IR's binary form with its version, which every later build
//! must read as the same statement, for as long as it reads that version
//! (its own and the two before it, D-85), and refuse as older after.

#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "a test fails where it unwraps or panics"
)]

use kontor_ir::IrError;
use kontor_ir::version::{READS, Versioned};

/// Statements of every kind the IR has, as SQL.
const SQL: &[&str] = &[
    "CREATE KEYSPACE app",
    "CREATE TABLE app.kinds (id INT PRIMARY KEY, s SMALLINT, d DECIMAL(10, 2), r REAL, f DOUBLE PRECISION, v VARCHAR(8), c CHAR(3), t TEXT, b BYTES, u UUID, dt DATE, tm TIME, ts TIMESTAMP, tz TIMESTAMP WITH TIME ZONE, iv INTERVAL, a INT[], j JSON, ok BOOLEAN NOT NULL DEFAULT TRUE, CHECK (s > 0))",
    "CREATE TABLE app.orders (id INT PRIMARY KEY, customer INT NOT NULL REFERENCES app.people ON DELETE CASCADE, amount INT, UNIQUE (customer, amount)) SEALED BY (customer) SEALED BY SUBJECT (customer) AS person",
    "CREATE TABLE app.seen (id INT PRIMARY KEY) NONCRITICAL RETENTION 30 DAYS",
    "CREATE TABLE app.readings (t TIMESTAMP, sensor TEXT, temp DOUBLE PRECISION, PRIMARY KEY (t, sensor)) TIME SERIES (t) EVERY INTERVAL '1 day' KEEP INTERVAL '90 days'",
    "CREATE TABLE app.items (id INT PRIMARY KEY, e VECTOR(3))",
    "CREATE INDEX by_t ON app.kinds (t, id)",
    "CREATE UNIQUE INDEX by_ref ON app.events ((CAST(body ->> 'ref' AS INT)))",
    "CREATE INDEX items_e ON app.items USING hnsw (e vector_cosine_ops) WITH (m = 16, ef_construction = 64)",
    "CREATE PARTITION OF app.orders FOR (7)",
    "CREATE POLICY own ON app.notes USING (owner = current_principal()) ADVISORY",
    "CREATE VIEW app.adults (name) AS SELECT name FROM app.people WHERE age >= 18",
    "CREATE PROPERTY GRAPH app.g VERTEX TABLES (app.people AS person) EDGE TABLES (app.knows SOURCE KEY (a) REFERENCES person (id) DESTINATION KEY (b) REFERENCES person (id) LABEL knows PROPERTIES (since))",
    "ALTER TABLE app.people ADD COLUMN city TEXT DEFAULT 'x'",
    "ALTER TABLE app.people RENAME COLUMN city TO town",
    "SEAL app.orders BY ()",
    "DROP TABLE app.seen",
    "INSERT INTO app.people (id, name) VALUES (1, 'Ann'), ($1, $2)",
    "INSERT INTO app.copy SELECT * FROM app.people WHERE id > 3",
    "UPDATE app.people SET age = age + 1, name = upper(name) WHERE id IN (SELECT a FROM app.knows)",
    "DELETE FROM app.people WHERE name LIKE 'A%' OR age IS NULL",
    "SELECT p.name, count(*), sum(o.amount) FROM app.people p JOIN app.orders o ON o.customer = p.id LEFT JOIN app.knows k ON k.a = p.id WHERE o.amount BETWEEN 1 AND 100 GROUP BY p.name HAVING count(*) > 1 ORDER BY 2 DESC, 1 LIMIT 10 OFFSET 2",
    "SELECT DISTINCT name FROM app.people UNION SELECT name FROM app.old EXCEPT SELECT name FROM app.gone",
    "SELECT CASE WHEN age < 18 THEN 'minor' ELSE 'adult' END, COALESCE(town, '?'), CAST(age AS TEXT) || '!' FROM app.people",
    "SELECT j -> 'items' -> 0 ->> 'sku', JSON_OBJECT('a' : 1, 'b' VALUE j), JSON_ARRAYAGG(id ORDER BY id) FROM app.events GROUP BY j",
    "SELECT * FROM GRAPH_TABLE (app.g MATCH (x IS person WHERE x.name = 'Ann')-[IS knows]->{1,2}(y IS person) COLUMNS (y.name AS name)) AS f",
    "SELECT id FROM app.items ORDER BY e <=> '[0.1, 0.2, 0.3]' NULLS LAST LIMIT 5",
    "SELECT time_bucket(INTERVAL '1 hour', t) AS h, avg(temp) FROM app.readings WHERE t >= TIMESTAMP '2024-01-01' GROUP BY h",
    "SELECT EXISTS (SELECT 1 FROM app.knows WHERE a = 1), DATE '2024-02-29' + INTERVAL '1 day', X'00ff', UUID 'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'",
];

/// Each statement's text form and its binary form in hex, a line each.
const GOLDEN: &str = include_str!("golden/ir-1.0.0-rc.1");

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks(2)
        .map(|h| u8::from_str_radix(core::str::from_utf8(h).unwrap(), 16).unwrap())
        .collect()
}

fn compiled() -> String {
    let mut out = String::new();
    for sql in SQL {
        let statement = kontor_sql::parse(sql).unwrap_or_else(|e| panic!("{sql}: {e:?}"));
        let v = Versioned::new(statement);
        out.push_str(&format!("{v}\t{}\n", hex(&v.encode())));
    }
    out
}

#[test]
fn statements_read_as_earlier_versions_wrote_them() {
    let lines: Vec<&str> = GOLDEN.lines().collect();
    assert_eq!(lines.len(), SQL.len());
    for line in lines {
        let (text, bytes) = line.split_once('\t').unwrap();
        let bytes = unhex(bytes);
        let version: u32 = text
            .strip_prefix("(kontor-ir ")
            .and_then(|t| t.split(' ').next())
            .and_then(|v| v.parse().ok())
            .unwrap();
        if READS.contains(&version) {
            let read = Versioned::decode(&bytes).unwrap_or_else(|e| panic!("{text}: {e:?}"));
            assert_eq!(read.to_string(), text);
            assert_eq!(Versioned::parse(text).unwrap(), read, "{text}");
            assert_eq!(read.encode(), bytes, "{text}");
        } else {
            assert_eq!(Versioned::decode(&bytes), Err(IrError::Older), "{text}");
        }
    }
}

#[test]
#[ignore = "writes the golden file of the IR for a new version"]
#[expect(clippy::disallowed_methods, reason = "it writes the golden file, once")]
fn write_ir_golden() {
    let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/ir-1.0.0-rc.1");
    assert!(
        std::fs::metadata(&file).map_or(true, |m| m.len() == 0),
        "never write over a golden file"
    );
    std::fs::write(file, compiled()).unwrap();
}

#[test]
fn this_build_compiles_them_as_the_golden_file_has_them() {
    // Not a promise for later builds, which may compile SQL differently;
    // a reminder, while a version is current, that its file is up to date.
    if env!("CARGO_PKG_VERSION") == "1.0.0-rc.1" {
        assert_eq!(compiled(), GOLDEN);
    }
}
