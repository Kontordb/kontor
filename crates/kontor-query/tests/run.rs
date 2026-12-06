//! Queries over rows in memory.

#![expect(
    clippy::unwrap_used,
    reason = "test-only crate: a panic is a test failure (D-76)"
)]

extern crate alloc;

use alloc::collections::BTreeMap;

use kontor_ir::Value::{Bool, Bytes, Int, Null, Text};
use kontor_ir::{Statement, Table, Value};
use kontor_query::{Catalog, Place, Plan, QueryError, Row, key, read_row, write_row};
use kontor_types::{DomainId, PartitionId};

const ME: &[u8] = b"me";

#[derive(Default)]
struct Db {
    catalog: Catalog,
    rows: BTreeMap<Vec<u8>, Vec<u8>>,
    /// How many rows the last statement loaded.
    loaded: usize,
}

fn text(s: &str) -> Value {
    Text(s.into())
}

impl Db {
    fn new(schema: &[&str]) -> Self {
        let mut db = Self::default();
        for s in schema {
            db.run(s, &[]).unwrap();
        }
        db
    }

    fn run(&mut self, sql: &str, params: &[Value]) -> Result<Vec<Row>, QueryError> {
        let s = kontor_sql::parse(sql).unwrap();
        let ddl = matches!(
            s,
            Statement::CreateKeyspace(_)
                | Statement::CreateTable(_)
                | Statement::DropTable(_)
                | Statement::CreatePartition(..)
                | Statement::CreatePolicy(_)
                | Statement::CreateIndex(_)
                | Statement::AlterTable(..)
                | Statement::CreateGraph(_)
                | Statement::DropGraph(_)
        );
        if ddl {
            let place = Place {
                domain: DomainId::from_bytes([0; 16]),
                partition: PartitionId::from_bytes([0; 16]),
            };
            return self.catalog.apply(&s, Some(place)).map(|()| Vec::new());
        }
        let plan = Plan::new(&self.catalog, &s, params, ME)?;
        let mut loaded = Vec::new();
        for s in &plan.scans {
            let t = self.catalog.table(&s.table)?;
            let hi = s.hi.clone().unwrap_or_else(|| [&s.lo[..], &[0]].concat());
            let rows = self.rows.range(s.lo.clone()..hi);
            let rows: Result<Vec<Row>, _> = rows.map(|(k, v)| read_row(t, k, v)).collect();
            loaded.push(rows?);
        }
        self.loaded = loaded.iter().map(Vec::len).sum();
        let Some(table) = plan.table() else {
            return plan.rows(&loaded);
        };
        let t = self.catalog.table(table)?;
        let changes = plan.changes(&loaded)?;
        for old in changes.iter().filter_map(|c| c.old.as_ref()) {
            self.rows.remove(&write_row(t, old).0);
        }
        for new in changes.iter().filter_map(|c| c.new.as_ref()) {
            let (k, v) = write_row(t, new);
            assert_eq!(read_row(t, &k, &v).as_ref(), Ok(new));
            self.rows.insert(k, v);
        }
        Ok(Vec::new())
    }

    fn check(&mut self, sql: &str, want: &[&[Value]]) {
        let got = self.run(sql, &[]);
        let want: Vec<Row> = want.iter().map(|r| r.to_vec()).collect();
        assert_eq!(got, Ok(want), "{sql}");
    }
}

fn shop() -> Db {
    Db::new(&[
        "CREATE KEYSPACE s",
        "CREATE TABLE s.people (id INT PRIMARY KEY, name TEXT NOT NULL, age INT)",
        "CREATE TABLE s.orders (person INT, n INT, amount INT CHECK (amount > 0), PRIMARY KEY (person, n))",
        "INSERT INTO s.people (id, name, age) VALUES (1, 'Ann', 30), (2, 'Bo', NULL), (3, 'Cy', 20)",
        "INSERT INTO s.orders (person, n, amount) VALUES (1, 1, 10), (1, 2, 20), (3, 1, 5), (-4, 1, 7)",
    ])
}

#[test]
fn answers() {
    let mut db = shop();
    db.check(
        "SELECT name FROM s.people WHERE age > 20",
        &[&[text("Ann")]],
    );
    db.check(
        "SELECT id FROM s.people WHERE NOT age > 20 OR age IS NULL",
        &[&[Int(2)], &[Int(3)]],
    );
    db.check(
        "SELECT name, sum(amount) total, count(*) FROM s.people p JOIN s.orders o ON o.person = p.id GROUP BY name ORDER BY total DESC",
        &[&[text("Ann"), Int(30), Int(2)], &[text("Cy"), Int(5), Int(1)]],
    );
    db.check(
        "SELECT p.id, o.amount FROM s.people p LEFT JOIN s.orders o ON o.person = p.id AND o.n = 1",
        &[&[Int(1), Int(10)], &[Int(2), Null], &[Int(3), Int(5)]],
    );
    // Conditions on the left side do not remove rows from a left join.
    db.check(
        "SELECT p.id, o.n FROM s.people p LEFT JOIN s.orders o ON o.person = p.id AND p.id = 3",
        &[&[Int(1), Null], &[Int(2), Null], &[Int(3), Int(1)]],
    );
    db.check(
        "SELECT p.id FROM s.people p LEFT JOIN s.orders o ON o.person = p.id WHERE o.person = 3",
        &[&[Int(3)]],
    );
    db.check(
        "SELECT name FROM s.people p WHERE EXISTS (SELECT * FROM s.orders WHERE person = p.id AND amount >= 20)",
        &[&[text("Ann")]],
    );
    db.check(
        "SELECT (SELECT max(amount) FROM s.orders WHERE person = p.id) m FROM s.people p ORDER BY m, id",
        &[&[Null], &[Int(5)], &[Int(20)]],
    );
    db.check(
        "SELECT id FROM s.people WHERE id IN (SELECT person FROM s.orders)",
        &[&[Int(1)], &[Int(3)]],
    );
    // A null among the values makes it unknown whether others are in there.
    db.check(
        "SELECT id FROM s.people WHERE 7 NOT IN (SELECT age FROM s.people)",
        &[],
    );
    db.check(
        "SELECT id FROM s.people WHERE age NOT IN (30)",
        &[&[Int(3)]],
    );
    db.check(
        "SELECT count(*), count(age), sum(age), min(name), max(age) FROM s.people",
        &[&[Int(3), Int(2), Int(50), text("Ann"), Int(30)]],
    );
    db.check(
        "SELECT count(*), sum(age) FROM s.people WHERE id > 9",
        &[&[Int(0), Null]],
    );
    db.check("SELECT age FROM s.people WHERE id > 9 GROUP BY age", &[]);
    db.check(
        "SELECT p.name FROM s.people p GROUP BY name HAVING min(age) > 25",
        &[&[text("Ann")]],
    );
    db.check(
        "SELECT id FROM s.people UNION SELECT person FROM s.orders ORDER BY id DESC LIMIT 2 OFFSET 1",
        &[&[Int(2)], &[Int(1)]],
    );
    db.check(
        "SELECT q.n FROM (SELECT count(*) n FROM s.people) q WHERE n = 3",
        &[&[Int(3)]],
    );
    db.check(
        "SELECT 7 / -2, 7 % -2, -7 % 2, 'a' || 'b'",
        &[&[Int(-3), Int(1), Int(-1), text("ab")]],
    );
    db.check(
        "SELECT CASE WHEN NULL THEN 1 WHEN true THEN 2 END, coalesce(NULL, 3)",
        &[&[Int(2), Int(3)]],
    );
    for (s, p, want) in [
        ("", "", true),
        ("", "%", true),
        ("", "_", false),
        ("abc", "a%", true),
        ("abc", "%b%", true),
        ("abc", "%b", false),
        ("aXbXc", "a%X_", true),
        ("aab", "%ab", true),
        ("abc", "abc%%", true),
        ("aé", "a_", true),
    ] {
        let got = db.run("SELECT $1 LIKE $2", &[text(s), text(p)]);
        assert_eq!(got, Ok(vec![vec![Bool(want)]]), "{s} {p}");
    }
}

#[test]
fn loads_only_what_it_needs() {
    let mut db = shop();
    for (sql, want) in [
        ("SELECT * FROM s.orders", 4),
        ("SELECT * FROM s.orders WHERE person = 1", 2),
        ("SELECT * FROM s.orders WHERE 1 = person AND n = 2", 1),
        ("SELECT * FROM s.orders WHERE person < 0", 1),
        ("SELECT * FROM s.orders WHERE person > 1", 3),
        ("SELECT * FROM s.orders WHERE person > 1 AND person <= 2", 2),
        ("SELECT * FROM s.orders WHERE person = 1 OR n = 2", 4),
        (
            "SELECT * FROM s.people p JOIN s.orders o ON p.id = o.person WHERE p.id = 1 AND o.person = 1",
            3,
        ),
        (
            "UPDATE s.orders SET amount = 9 WHERE person = 1 AND n = 1",
            1,
        ),
        (
            "SELECT * FROM (SELECT * FROM s.people LIMIT 1) p WHERE id = 3",
            3,
        ),
        // One range, read twice, is loaded once.
        ("SELECT * FROM s.people a JOIN s.people b ON a.id = b.id", 3),
        // What narrows one side of an equality narrows the other.
        (
            "SELECT * FROM s.people a, s.people b WHERE a.id = b.id AND a.id = 1",
            1,
        ),
        (
            "SELECT * FROM s.people a, s.orders o WHERE a.id = o.person AND a.id > 2",
            3,
        ),
    ] {
        db.run(sql, &[]).unwrap();
        assert_eq!(db.loaded, want, "{sql}");
    }
}

#[test]
fn writes() {
    let mut db = shop();
    db.run(
        "UPDATE s.people SET id = id + 1, age = id WHERE id > 1",
        &[],
    )
    .unwrap();
    db.check(
        "SELECT id, age FROM s.people",
        &[&[Int(1), Int(30)], &[Int(3), Int(2)], &[Int(4), Int(3)]],
    );
    db.run("DELETE FROM s.people WHERE age < 10", &[]).unwrap();
    db.run("INSERT INTO s.people (name, id) SELECT 'n', person FROM s.orders WHERE n = 2 AND person = $1", &[Int(1)]).unwrap();
    db.check("SELECT * FROM s.people", &[&[Int(1), text("n"), Null]]);
    for (sql, want) in [
        (
            "INSERT INTO s.people (id) VALUES (5)",
            QueryError::Null("name".into()),
        ),
        (
            "INSERT INTO s.people (id, name) VALUES ('x', 'y')",
            QueryError::Type,
        ),
        (
            "INSERT INTO s.people (id, name) VALUES (1)",
            QueryError::Shape,
        ),
        (
            "INSERT INTO s.people (id, id) VALUES (1, 2)",
            QueryError::Ambiguous("id".into()),
        ),
        ("UPDATE s.orders SET amount = 0", QueryError::Check),
        (
            "UPDATE s.orders SET amount = amount + 9223372036854775807",
            QueryError::Range,
        ),
        ("SELECT 1 / 0", QueryError::Range),
        ("SELECT 1 = 'a'", QueryError::Type),
        (
            "SELECT nope FROM s.people",
            QueryError::Unknown("nope".into()),
        ),
        (
            "SELECT id FROM s.people a, s.people b",
            QueryError::Ambiguous("id".into()),
        ),
        (
            "SELECT (SELECT id FROM s.people UNION SELECT 9)",
            QueryError::Shape,
        ),
        ("SELECT $1", QueryError::Param(1)),
        (
            "CREATE TABLE s.people (id INT PRIMARY KEY)",
            QueryError::Exists("people".into()),
        ),
        (
            "CREATE TABLE t.people (id INT PRIMARY KEY)",
            QueryError::Unknown("t".into()),
        ),
        (
            "CREATE TABLE s.x (id INT PRIMARY KEY, id INT)",
            QueryError::Ambiguous("id".into()),
        ),
        (
            "CREATE TABLE s.x (id INT PRIMARY KEY, r TEXT) SEALED BY (r)",
            QueryError::Null("r".into()),
        ),
        (
            "CREATE TABLE s.x (id INT PRIMARY KEY, CHECK (z > 1))",
            QueryError::Unknown("z".into()),
        ),
    ] {
        assert_eq!(db.run(sql, &[]), Err(want), "{sql}");
    }
}

/// No query gets around a policy (D-79).
#[test]
fn policies_apply_everywhere() {
    let mut db = Db::new(&[
        "CREATE KEYSPACE s",
        "CREATE TABLE s.notes (id INT PRIMARY KEY, owner BYTES NOT NULL)",
        "INSERT INTO s.notes (id, owner) VALUES (1, X'6d65'), (2, X'00'), (3, X'6d65')",
        "CREATE POLICY own ON s.notes USING (owner = current_principal()) ADVISORY",
    ]);
    let mine: &[&[Value]] = &[&[Int(1)], &[Int(3)]];
    db.check("SELECT id FROM s.notes", mine);
    db.check("SELECT id FROM s.notes WHERE id = 2 OR true", mine);
    db.check("SELECT x.id FROM (SELECT * FROM s.notes) x", mine);
    db.check("SELECT count(*) FROM s.notes a, s.notes b", &[&[Int(4)]]);
    db.check("SELECT (SELECT count(*) FROM s.notes)", &[&[Int(2)]]);
    db.check(
        "SELECT EXISTS (SELECT * FROM s.notes WHERE id = 2)",
        &[&[Bool(false)]],
    );
    db.check(
        "SELECT 0 UNION ALL SELECT id FROM s.notes WHERE id < 3",
        &[&[Int(0)], &[Int(1)]],
    );
    // Nor does a graph over it.
    db.run(
        "CREATE PROPERTY GRAPH s.g VERTEX TABLES (s.notes) EDGE TABLES (s.notes AS self SOURCE KEY (id) REFERENCES notes DESTINATION KEY (id) REFERENCES notes)",
        &[],
    )
    .unwrap();
    db.check(
        "SELECT * FROM GRAPH_TABLE (s.g MATCH (n)-[e IS self]->(m) COLUMNS (n.id))",
        mine,
    );
    // The name that a query gives the table changes nothing.
    db.check(
        "SELECT notes.id FROM (VALUES (X'6d65')) v JOIN s.notes ON true",
        mine,
    );
    db.check(
        "SELECT (SELECT count(*) FROM s.notes n) FROM (SELECT X'00' AS owner) o",
        &[&[Int(2)]],
    );
    db.run("DELETE FROM s.notes WHERE id < 3", &[]).unwrap();
    db.run("UPDATE s.notes SET id = 9", &[]).unwrap();
    assert_eq!(db.rows.len(), 2);
    for sql in [
        "INSERT INTO s.notes (id, owner) VALUES (4, X'00')",
        "UPDATE s.notes SET owner = X'00'",
    ] {
        assert_eq!(db.run(sql, &[]), Err(QueryError::Forbidden));
    }
    // With any policy, what none allows is forbidden.
    db.run("CREATE TABLE s.log (id INT PRIMARY KEY)", &[])
        .unwrap();
    db.run(
        "CREATE POLICY add ON s.log FOR INSERT USING (id > 0) DELEGATED",
        &[],
    )
    .unwrap();
    db.run("INSERT INTO s.log (id) VALUES (1)", &[]).unwrap();
    db.check("SELECT * FROM s.log", &[]);
    // Policies that need themselves do not go on forever.
    db.run(
        "CREATE POLICY p ON s.log USING (EXISTS (SELECT * FROM s.log)) ADVISORY",
        &[],
    )
    .unwrap();
    assert_eq!(db.run("SELECT * FROM s.log", &[]), Err(QueryError::Depth));
}

#[test]
fn keys_sort_like_values() {
    let mut db = Db::new(&[
        "CREATE KEYSPACE s",
        "CREATE TABLE s.i (a INT, b INT, PRIMARY KEY (a, b))",
        "CREATE TABLE s.b (a BYTES, b INT, PRIMARY KEY (a, b))",
    ]);
    let bytes = [
        &[][..],
        &[0],
        &[0, 0],
        &[0, 1],
        &[0, 0xff],
        &[1],
        &[0xff],
        &[0xff, 0],
    ];
    let ints = [i64::MIN, -256, -1, 0, 1, 255, 256, i64::MAX];
    for (table, values) in [
        ("i", ints.map(Int).to_vec()),
        ("b", bytes.map(|b| Bytes(b.to_vec())).to_vec()),
    ] {
        let name = Table {
            keyspace: "s".into(),
            name: table.into(),
        };
        let t = db.catalog.table(&name).unwrap();
        let all: Vec<Row> = values
            .iter()
            .flat_map(|a| ints.map(|b| vec![a.clone(), Int(b)]))
            .collect();
        let mut sorted = all.clone();
        sorted.sort();
        let keys: Vec<Vec<u8>> = sorted.iter().map(|r| key(t, r)).collect();
        assert!(keys.is_sorted_by(|a, b| a < b));
        for r in &all {
            let (k, v) = write_row(t, r);
            assert_eq!(read_row(t, &k, &v).as_ref(), Ok(r));
            db.rows.insert(k, v);
        }
        for v in &values {
            let sql = format!("SELECT * FROM s.{table} WHERE a <= $1");
            let got = db.run(&sql, core::slice::from_ref(v)).unwrap();
            let want = sorted.iter().filter(|r| r.first() <= Some(v));
            assert!(got.iter().eq(want));
            assert_eq!(db.loaded, got.len());
        }
    }
}

impl Db {
    /// The rows as text, each value as `CAST(v AS TEXT)` gives it.
    fn show(&mut self, sql: &str) -> Vec<String> {
        let rows = self.run(sql, &[]).unwrap();
        let cell = |v: &Value| kontor_ir::value::to_text(v).unwrap_or_else(|| "NULL".into());
        rows.iter()
            .map(|r| r.iter().map(cell).collect::<Vec<_>>().join("|"))
            .collect()
    }

    fn fails(&mut self, sql: &str) -> QueryError {
        self.run(sql, &[]).unwrap_err()
    }
}

#[test]
fn numbers_of_every_kind() {
    let mut db = Db::new(&[
        "CREATE KEYSPACE s",
        "CREATE TABLE s.m (id INT PRIMARY KEY, price DECIMAL(8, 2), qty SMALLINT, ratio DOUBLE PRECISION)",
        "INSERT INTO s.m (id, price, qty, ratio) VALUES (1, 9.5, 3, 0.25), (2, 10, 1, 1e3), (3, 0.125, 2, -1.5)",
    ]);
    // Decimals round to the column's scale and keep it.
    db.check("SELECT count(*) FROM s.m", &[&[Int(3)]]);
    assert_eq!(
        db.show("SELECT price FROM s.m ORDER BY id"),
        ["9.50", "10.00", "0.13"]
    );
    assert_eq!(
        db.show("SELECT price * qty, price / 3, price + ratio FROM s.m WHERE id = 1"),
        ["28.50|3.1666666666666667|9.75"]
    );
    assert_eq!(
        db.show("SELECT sum(price), max(ratio), min(price) FROM s.m"),
        ["19.63|1000|0.13"]
    );
    // Numbers of different kinds compare and group by value.
    assert_eq!(
        db.show("SELECT id FROM s.m WHERE price = 10 AND ratio > 999"),
        ["2"]
    );
    assert_eq!(
        db.show("SELECT DISTINCT column1 FROM (VALUES (1), (1.0), (1e0)) v")
            .len(),
        1
    );
    assert_eq!(
        db.show("SELECT 7 / 2, 7.0 / 2, 7 % 3, -2.5e0 * 2, 1.0 / 3"),
        ["3|3.5000000000000000|1|-5|0.33333333333333333333"]
    );
    assert_eq!(
        db.fails("INSERT INTO s.m (id, price) VALUES (4, 1000000)"),
        QueryError::Range
    );
    assert_eq!(
        db.fails("INSERT INTO s.m (id, qty) VALUES (4, 40000)"),
        QueryError::Range
    );
    assert_eq!(
        db.fails("INSERT INTO s.m (id, qty) VALUES (4, 'x')"),
        QueryError::Type
    );
    assert_eq!(db.fails("SELECT 1e300 * 1e300"), QueryError::Range);
    assert_eq!(db.fails("SELECT 1.5 / 0"), QueryError::Range);
    // Floats and decimals round to integers as PostgreSQL does.
    assert_eq!(
        db.show("SELECT CAST(2.5 AS INT), CAST(2.5e0 AS INT), CAST(-0.5 AS INT)"),
        ["3|2|-1"]
    );
}

#[test]
fn dates_times_and_intervals() {
    let mut db = Db::new(&[
        "CREATE KEYSPACE s",
        "CREATE TABLE s.e (day DATE, at TIMESTAMP, PRIMARY KEY (day, at))",
        "INSERT INTO s.e (day, at) VALUES ('2024-01-31', '2024-01-31 23:30'), (DATE '2024-02-29', TIMESTAMP '2024-03-01 00:00:01.5')",
    ]);
    assert_eq!(
        db.show(
            "SELECT day + 1, day - DATE '2024-01-01', at + INTERVAL '1 month' FROM s.e ORDER BY day"
        ),
        [
            "2024-02-01|30|2024-02-29 23:30:00",
            "2024-03-01|59|2024-04-01 00:00:01.5",
        ]
    );
    assert_eq!(
        db.show("SELECT max(at) - min(at), max(day) FROM s.e"),
        ["29 days 00:30:01.5|2024-02-29"]
    );
    // Text in a date's place is read as one.
    assert_eq!(
        db.show("SELECT day FROM s.e WHERE day > '2024-02-01'"),
        ["2024-02-29"]
    );
    assert_eq!(
        db.show("SELECT at::date, at::time FROM s.e WHERE day = '2024-01-31'"),
        ["2024-01-31|23:30:00"]
    );
    assert_eq!(
        db.show("SELECT TIMESTAMP WITH TIME ZONE '2024-01-01 12:00+05:30', INTERVAL '1 day' * 1.5, INTERVAL '1 mon' = INTERVAL '30 days'"),
        ["2024-01-01 06:30:00+00|1 day 12:00:00|true"]
    );
    assert_eq!(
        db.fails("INSERT INTO s.e (day, at) VALUES ('2024-02-30', '2024-01-01')"),
        QueryError::Format
    );
    assert_eq!(db.fails("SELECT DATE '9999-12-31' + 1"), QueryError::Range);
}

#[test]
fn text_arrays_and_casts() {
    let mut db = Db::new(&[
        "CREATE KEYSPACE s",
        "CREATE TABLE s.t (code CHAR(3) PRIMARY KEY, name VARCHAR(5), tags TEXT[])",
        "INSERT INTO s.t (code, name, tags) VALUES ('a', 'Ann', ARRAY['x', 'y z']), ('bc', NULL, '{}')",
    ]);
    assert_eq!(
        db.show("SELECT code, tags, tags[2], tags[3] FROM s.t ORDER BY code"),
        ["a  |{x,\"y z\"}|y z|NULL", "bc |{}|NULL|NULL",]
    );
    assert_eq!(
        db.fails("INSERT INTO s.t (code, name) VALUES ('d', 'toolong')"),
        QueryError::Range
    );
    assert_eq!(
        db.show("SELECT CAST('toolong' AS VARCHAR(3)), CAST(12.5 AS TEXT), '42'::int + 1"),
        ["too|12.5|43"]
    );
    assert_eq!(db.fails("SELECT ARRAY[1, 'a']"), QueryError::Type);
    assert_eq!(db.fails("SELECT 'x'::int"), QueryError::Format);
}

#[test]
fn new_types_are_keys_in_order() {
    let mut db = Db::new(&[
        "CREATE KEYSPACE s",
        "CREATE TABLE s.d (k DECIMAL PRIMARY KEY)",
        "CREATE TABLE s.f (k FLOAT PRIMARY KEY)",
        "CREATE TABLE s.t (k TIMESTAMPTZ PRIMARY KEY)",
    ]);
    let decimals = [
        "-1000", "-1.5", "-1.25", "-0.001", "0", "0.001", "0.5", "1", "1.25", "10", "99.99", "1e20",
    ];
    for d in decimals.iter().rev() {
        db.run(&format!("INSERT INTO s.d (k) VALUES ({d})"), &[])
            .unwrap();
    }
    // 1.0 is the key 1, which is there already.
    assert!(db.run("INSERT INTO s.d (k) VALUES (1.0)", &[]).is_ok());
    let keys: Vec<Vec<u8>> = db.rows.keys().cloned().collect();
    let shown = db.show("SELECT k FROM s.d");
    let want: Vec<String> = decimals
        .iter()
        .map(|d| {
            kontor_ir::value::to_text(&Value::Decimal(
                kontor_ir::Decimal::parse(d).unwrap().trim(),
            ))
            .unwrap()
        })
        .collect();
    assert_eq!(shown, want, "stored order");
    assert!(keys.is_sorted());
    assert_eq!(
        db.show("SELECT k FROM s.d WHERE k > 0.5 AND k <= 10"),
        ["1", "1.25", "10"]
    );
    // From 0.5, which the filter leaves out.
    assert_eq!(db.loaded, 4);
    for x in [
        "'NaN'::float",
        "1e308",
        "-1e308",
        "'-Infinity'::float",
        "0",
        "-0.0e0",
        "2.5e-300",
    ] {
        db.run(&format!("INSERT INTO s.f (k) VALUES ({x})"), &[])
            .unwrap_or_default();
    }
    assert_eq!(
        db.show("SELECT k FROM s.f"),
        ["-Infinity", "-1e+308", "0", "2.5e-300", "1e+308", "NaN"]
    );
    for t in [
        "2024-01-01 00:00+01",
        "1969-12-31 23:59:59.999999Z",
        "0001-01-01",
        "9999-12-31 23:59:59",
    ] {
        db.run(&format!("INSERT INTO s.t (k) VALUES ('{t}')"), &[])
            .unwrap();
    }
    assert_eq!(
        db.show("SELECT k FROM s.t"),
        [
            "0001-01-01 00:00:00+00",
            "1969-12-31 23:59:59.999999+00",
            "2023-12-31 23:00:00+00",
            "9999-12-31 23:59:59+00",
        ]
    );
}

#[test]
fn with_and_recursive_queries() {
    let mut db = Db::new(&[
        "CREATE KEYSPACE s",
        "CREATE TABLE s.e (id INT PRIMARY KEY, boss INT)",
        "INSERT INTO s.e (id, boss) VALUES (1, NULL), (2, 1), (3, 1), (4, 2), (5, 4), (6, 9)",
    ]);
    assert_eq!(
        db.show("WITH t AS (SELECT id FROM s.e WHERE boss = 1) SELECT * FROM t ORDER BY id"),
        ["2", "3"]
    );
    // Everyone under 1, with how far down.
    assert_eq!(
        db.show(
            "WITH RECURSIVE under (id, depth) AS (
                SELECT id, 1 FROM s.e WHERE boss = 1
                UNION ALL
                SELECT e.id, u.depth + 1 FROM s.e e JOIN under u ON e.boss = u.id
            ) SELECT id, depth FROM under ORDER BY id"
        ),
        ["2|1", "3|1", "4|2", "5|3"]
    );
    assert_eq!(
        db.show(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100) \
             SELECT count(*), sum(i) FROM n"
        ),
        ["100|5050"]
    );
    // UNION drops rows found before, so a cycle ends.
    assert_eq!(
        db.show(
            "WITH RECURSIVE c(x) AS (SELECT 0 UNION SELECT (x + 1) % 3 FROM c) \
             SELECT x FROM c ORDER BY x"
        ),
        ["0", "1", "2"]
    );
    // With UNION ALL it does not end, and fails instead.
    assert_eq!(
        db.fails(
            "WITH RECURSIVE c(x) AS (SELECT 0 UNION ALL SELECT (x + 1) % 3 FROM c) SELECT x FROM c"
        ),
        QueryError::Range
    );
    // Later ones can use earlier ones, and inner ones hide outer ones.
    assert_eq!(
        db.show(
            "WITH a AS (SELECT 1 AS x), b AS (SELECT x + 1 AS x FROM a) \
             SELECT x, (WITH a AS (SELECT 10 AS x) SELECT x FROM a) FROM b"
        ),
        ["2|10"]
    );
    assert_eq!(
        db.show("SELECT p + q FROM (VALUES (1, 2), (3, 4)) AS v (p, q) ORDER BY 1"),
        ["3", "7"]
    );
    assert_eq!(db.show("SELECT b FROM s.e AS t (i, b) WHERE i = 4"), ["2"]);
}

#[test]
fn every_kind_of_join() {
    let mut db = Db::new(&[
        "CREATE KEYSPACE s",
        "CREATE TABLE s.a (k INT PRIMARY KEY, x TEXT)",
        "CREATE TABLE s.b (k INT PRIMARY KEY, y TEXT)",
        "INSERT INTO s.a (k, x) VALUES (1, 'a1'), (2, 'a2'), (3, 'a3')",
        "INSERT INTO s.b (k, y) VALUES (2, 'b2'), (3, 'b3'), (4, 'b4')",
    ]);
    let order = " ORDER BY a.k NULLS LAST, b.k NULLS LAST";
    assert_eq!(
        db.show(&format!(
            "SELECT a.k, b.k FROM s.a RIGHT JOIN s.b ON a.k = b.k{order}"
        )),
        ["2|2", "3|3", "NULL|4"]
    );
    assert_eq!(
        db.show(&format!(
            "SELECT a.k, b.k FROM s.a FULL JOIN s.b ON a.k = b.k{order}"
        )),
        ["1|NULL", "2|2", "3|3", "NULL|4"]
    );
    // ON narrows only the side that has to match.
    assert_eq!(
        db.show(&format!(
            "SELECT a.k, b.k FROM s.a RIGHT JOIN s.b ON a.k = b.k AND b.k < 3 AND a.k > 1{order}"
        )),
        ["2|2", "NULL|3", "NULL|4"]
    );
    assert_eq!(
        db.show(&format!(
            "SELECT a.k, b.k FROM s.a FULL JOIN s.b ON a.k = b.k AND a.k = 3{order}"
        )),
        ["1|NULL", "2|NULL", "3|3", "NULL|2", "NULL|4"]
    );
    // USING and NATURAL give the shared column once, first.
    assert_eq!(
        db.show("SELECT * FROM s.a JOIN s.b USING (k)"),
        ["2|a2|b2", "3|a3|b3"]
    );
    assert_eq!(
        db.show("SELECT k, x, y FROM s.a NATURAL FULL JOIN s.b ORDER BY k"),
        ["1|a1|NULL", "2|a2|b2", "3|a3|b3", "4|NULL|b4"]
    );
    assert_eq!(
        db.show("SELECT k, y FROM s.a NATURAL RIGHT JOIN s.b ORDER BY k"),
        ["2|b2", "3|b3", "4|b4"]
    );
    assert_eq!(db.show("SELECT count(*) FROM s.a CROSS JOIN s.b"), ["9"]);
    assert!(matches!(
        db.fails("SELECT * FROM s.a JOIN s.b USING (x)"),
        QueryError::Unknown(_)
    ));
}

#[test]
fn set_operations() {
    let mut db = Db::new(&[]);
    let v = |rows: &str| format!("SELECT x FROM (VALUES {rows}) AS t (x)");
    let (a, b) = (
        v("(1), (1), (1), (2), (3), (NULL)"),
        v("(1), (1), (3), (4), (NULL)"),
    );
    let q = |op: &str| format!("{a} {op} {b} ORDER BY 1");
    assert_eq!(db.show(&q("INTERSECT")), ["NULL", "1", "3"]);
    assert_eq!(db.show(&q("INTERSECT ALL")), ["NULL", "1", "1", "3"]);
    assert_eq!(db.show(&q("EXCEPT")), ["2"]);
    assert_eq!(db.show(&q("EXCEPT ALL")), ["1", "2"]);
    assert_eq!(db.show(&q("UNION")), ["NULL", "1", "2", "3", "4"]);
    // INTERSECT binds more tightly than UNION and EXCEPT.
    assert_eq!(
        db.show(&format!(
            "{} EXCEPT {} INTERSECT {} ORDER BY 1",
            v("(1), (2)"),
            v("(2)"),
            v("(1)")
        )),
        ["1", "2"]
    );
}

#[test]
fn predicates_and_order() {
    let mut db = Db::new(&[]);
    let t = "(VALUES (1, 'Ab%c'), (NULL, 'aB_C'), (3, NULL), (2, 'xyz')) AS t (n, s)";
    assert_eq!(
        db.show(&format!("SELECT n FROM {t} ORDER BY n NULLS LAST")),
        ["1", "2", "3", "NULL"]
    );
    assert_eq!(
        db.show(&format!("SELECT n FROM {t} ORDER BY n DESC")),
        ["3", "2", "1", "NULL"]
    );
    assert_eq!(
        db.show(&format!(
            "SELECT n FROM {t} ORDER BY n DESC NULLS FIRST OFFSET 1 ROW FETCH FIRST 2 ROWS ONLY"
        )),
        ["3", "2"]
    );
    assert_eq!(
        db.show(&format!(
            "SELECT n IS DISTINCT FROM 1, n IS NOT DISTINCT FROM NULL, n = 1 IS TRUE, n > 1 IS NOT FALSE FROM {t} ORDER BY s"
        )),
        [
            "true|false|false|true",
            "false|false|true|false",
            "true|true|false|true",
            "true|false|false|true"
        ]
    );
    assert_eq!(
        db.show(&format!(
            "SELECT s FROM {t} WHERE s ILIKE 'ab_c' ORDER BY s"
        )),
        ["Ab%c", "aB_C"]
    );
    assert_eq!(
        db.show(&format!("SELECT s FROM {t} WHERE s LIKE '%\\%%'")),
        ["Ab%c"]
    );
    assert_eq!(
        db.show(&format!(
            "SELECT s FROM {t} WHERE s ILIKE '%!_%' ESCAPE '!'"
        )),
        ["aB_C"]
    );
    assert_eq!(
        db.fails("SELECT 'a' LIKE 'a!' ESCAPE '!'"),
        QueryError::Format
    );
}

/// Answers checked against PostgreSQL 17.
#[test]
fn aggregates_and_windows() {
    let mut db = Db::new(&[
        "CREATE KEYSPACE w",
        "CREATE TABLE w.t (id INT PRIMARY KEY, d DATE, x DECIMAL(6, 2), g TEXT)",
        "INSERT INTO w.t (id, d, x, g) VALUES (1, '2024-01-01', 1.50, 'a'), (2, '2024-01-03', 2.00, 'a'), \
         (3, '2024-01-04', NULL, 'b'), (4, '2024-01-10', 3.25, 'b'), (5, NULL, 0.75, 'a'), (6, '2024-01-05', 2.00, 'b')",
    ]);
    assert_eq!(
        db.show(
            "SELECT id, count(*) OVER (ORDER BY d NULLS LAST RANGE BETWEEN INTERVAL '2 days' PRECEDING AND CURRENT ROW) \
             FROM w.t ORDER BY id"
        ),
        ["1|1", "2|2", "3|2", "4|1", "5|1", "6|3"]
    );
    assert_eq!(
        db.show(
            "SELECT id, sum(x) OVER (ORDER BY x DESC NULLS FIRST RANGE BETWEEN 0.5 PRECEDING AND 0.25 FOLLOWING) \
             FROM w.t ORDER BY id"
        ),
        ["1|5.50", "2|4.00", "3|NULL", "4|3.25", "5|0.75", "6|4.00"]
    );
    assert_eq!(
        db.show(
            "SELECT id, ntile(4) OVER (ORDER BY id), \
             nth_value(id, 3) OVER (ORDER BY id ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING), \
             lag(x, 1, 0) OVER (PARTITION BY g ORDER BY id) FROM w.t ORDER BY id"
        ),
        ["1|1|3|0", "2|1|3|1.50", "3|2|3|0", "4|2|3|NULL", "5|3|3|2.00", "6|4|3|3.25"]
    );
    // PostgreSQL gives the deviations of decimals as decimals.
    assert_eq!(
        db.show(
            "SELECT g, avg(x), stddev(x), var_pop(x), string_agg(DISTINCT g, '-'), \
             array_agg(x ORDER BY x DESC NULLS LAST), bool_or(x > 2), every(x > 1) \
             FROM w.t GROUP BY g ORDER BY g"
        ),
        [
            "a|1.4166666666666667|0.6291528696058958|0.2638888888888889|a|{2.00,1.50,0.75}|false|false",
            "b|2.6250000000000000|0.8838834764831844|0.390625|b|{3.25,2.00,NULL}|true|true"
        ]
    );
    assert_eq!(
        db.show(
            "SELECT id, percent_rank() OVER (ORDER BY x NULLS LAST), cume_dist() OVER (ORDER BY x NULLS LAST) \
             FROM w.t ORDER BY id"
        ),
        [
            "1|0.2|0.3333333333333333",
            "2|0.4|0.6666666666666666",
            "3|1|1",
            "4|0.8|0.8333333333333334",
            "5|0|0.16666666666666666",
            "6|0.4|0.6666666666666666"
        ]
    );
    assert_eq!(
        db.show("SELECT sum(x) FILTER (WHERE id > 2), count(DISTINCT x), avg(id) FROM w.t"),
        ["6.00|4|3.5000000000000000"]
    );
    // Window functions see the groups.
    assert_eq!(
        db.show(
            "SELECT g, count(*), sum(count(*)) OVER (ORDER BY g) FROM w.t GROUP BY g ORDER BY g"
        ),
        ["a|3|3", "b|3|6"]
    );
    assert_eq!(
        db.fails("SELECT ntile(0) OVER () FROM w.t"),
        QueryError::Range
    );
    assert_eq!(
        db.fails("SELECT sum(x) OVER (ORDER BY x ROWS -1 PRECEDING) FROM w.t"),
        QueryError::Range
    );
}

/// Expected values from PostgreSQL 17, but for power(2.0, 0.5) and
/// log(2, 8), which PostgreSQL computes in decimals (1.4142135623730950 and
/// 3.0000000000000000), and exp(1), whose last digit differs from glibc's.
#[test]
fn scalar_functions() {
    let mut db = Db::new(&[
        "CREATE KEYSPACE f",
        "CREATE TABLE f.one (id INT PRIMARY KEY)",
        "INSERT INTO f.one (id) VALUES (1)",
    ]);
    assert_eq!(
        db.show(
            "SELECT extract(year FROM TIMESTAMP '2024-02-29 13:45:30.25'), extract(second FROM TIMESTAMP '2024-02-29 13:45:30.25'), extract(epoch FROM TIMESTAMP '2024-02-29 13:45:30.25'), extract(week FROM DATE '2021-01-03'), extract(isoyear FROM DATE '2021-01-03'), extract(century FROM DATE '2000-12-31'), extract(millennium FROM DATE '2001-01-01') FROM f.one"
        ),
        ["2024|30.250000|1709214330.250000|53|2020|20|3"]
    );
    assert_eq!(
        db.show(
            "SELECT extract(epoch FROM INTERVAL '1 year 2 mons 3 days 04:05:06.5'), extract(month FROM INTERVAL '14 mons'), extract(minute FROM TIME '10:11:12'), date_part('dow', DATE '2024-03-03'), extract(milliseconds FROM TIME '10:11:12.345') FROM f.one"
        ),
        ["37015506.500000|2|11|0|12345.000"]
    );
    assert_eq!(
        db.show(
            "SELECT date_trunc('quarter', TIMESTAMP '2024-08-15 10:00'), date_trunc('week', TIMESTAMP '2024-08-15 10:00'), date_trunc('hour', INTERVAL '1 day 03:04:05'), date_trunc('year', INTERVAL '2 years 5 mons 3 days'), date_trunc('century', TIMESTAMP '2000-06-01'), date_trunc('decade', TIMESTAMP '1999-06-01') FROM f.one"
        ),
        ["2024-07-01 00:00:00|2024-08-12 00:00:00|1 day 03:00:00|2 years|1901-01-01 00:00:00|1990-01-01 00:00:00"]
    );
    assert_eq!(
        db.show(
            "SELECT make_date(2024, 2, 29), make_time(13, 45, 30.5), make_timestamp(2024, 1, 2, 3, 4, 5.25) FROM f.one"
        ),
        ["2024-02-29|13:45:30.5|2024-01-02 03:04:05.25"]
    );
    assert_eq!(
        db.show(
            "SELECT encode(CAST('\\x00ff10' AS BYTEA), 'hex'), encode(CAST('hello world!' AS BYTEA), 'base64'), decode('aGk=', 'base64'), decode('00ff', 'hex') FROM f.one"
        ),
        ["00ff10|aGVsbG8gd29ybGQh|\\x6869|\\x00ff"]
    );
    assert_eq!(
        db.show(
            "SELECT array_length(ARRAY[1,2,3], 1), array_length(CAST(ARRAY[] AS INT[]), 1), array_append(ARRAY[1,2], 3), array_prepend(0, ARRAY[1,2]), array_cat(ARRAY[1], ARRAY[2,NULL]), array_position(ARRAY['a','b',NULL], 'b'), array_position(ARRAY['a',NULL], NULL), array_remove(ARRAY[1,2,1,NULL], 1), array_to_string(ARRAY[1,NULL,3], ',', '*'), array_to_string(ARRAY[1,NULL,3], ',') FROM f.one"
        ),
        ["3|NULL|{1,2,3}|{0,1,2}|{1,2,NULL}|2|2|{2,NULL}|1,*,3|1,3"]
    );
    assert_eq!(
        db.show(
            "SELECT power(2, 10), power(2.0, 0.5), sqrt(2), cbrt(27), exp(1), ln(10), log(100), log(2, 8), pi(), degrees(pi()), radians(180), atan2(1, -1), round(CAST(2.5 AS DOUBLE PRECISION)), round(-2.5), round(1234.5678, -2), trunc(-1234.5678, 1), ceil(-1.5), floor(-1.5), sign(-2.5), div(7.5, 2) FROM f.one"
        ),
        ["1024|1.4142135623730951|1.4142135623730951|3|2.7182818284590455|2.302585092994046|2|3|3.141592653589793|180|3.141592653589793|2.356194490192345|2|-3|1200|-1234.5|-1|-2|-1|3"]
    );
    assert_eq!(
        db.show(
            "SELECT lpad('ab', 5, 'xy'), rpad('abcdef', 3), split_part('a,b,c', ',', -1), split_part('a,b,c', ',', 5), chr(9731), ascii('é'), initcap('hello wORLD foo-bar'), left('abcde', -2), right('abcde', -2), substring('hello' FROM 2 FOR 3), substring('hello' FROM -1 FOR 3), position('lo' IN 'hello'), trim(BOTH 'xy' FROM 'xyhixyx'), concat_ws('-', 'a', NULL, 2), concat('a', NULL, 1.50), nullif(1, 1), greatest(1, NULL, 3), least('b', 'a') FROM f.one"
        ),
        ["xyxab|abc|c||☃|233|Hello World Foo-Bar|abc|cde|ell|h|4|hi|a-2|a1.50|NULL|3|a"]
    );
    for (sql, error) in [
        ("SELECT sqrt(-1) FROM f.one", QueryError::Range),
        ("SELECT ln(0) FROM f.one", QueryError::Range),
        ("SELECT exp(1000) FROM f.one", QueryError::Range),
        ("SELECT power(0, -1) FROM f.one", QueryError::Range),
        (
            "SELECT split_part('a', ',', 0) FROM f.one",
            QueryError::Range,
        ),
        ("SELECT chr(0) FROM f.one", QueryError::Range),
        (
            "SELECT repeat('ab', 100000000) FROM f.one",
            QueryError::Range,
        ),
        ("SELECT decode('abc', 'hex') FROM f.one", QueryError::Format),
        (
            "SELECT extract(fortnight FROM DATE '2024-01-01') FROM f.one",
            QueryError::Format,
        ),
        (
            "SELECT make_date(2023, 2, 29) FROM f.one",
            QueryError::Range,
        ),
        ("SELECT upper(1) FROM f.one", QueryError::Type),
        (
            "SELECT array_append(ARRAY[1], 'a') FROM f.one",
            QueryError::Type,
        ),
    ] {
        assert_eq!(db.fails(sql), error, "{sql}");
    }
}

/// JSON, with the answers of PostgreSQL 17 for `jsonb`.
#[test]
fn json_paths() {
    // Each answer is PostgreSQL 17's.
    let mut db = Db::new(&[
        "CREATE KEYSPACE f",
        "CREATE TABLE f.one (id INT PRIMARY KEY)",
        "INSERT INTO f.one (id) VALUES (1)",
        "CREATE TABLE f.docs (id INT PRIMARY KEY, doc JSON, k TEXT)",
        r#"INSERT INTO f.docs VALUES (1, '{"a": 1, "b": [1, 2]}', 'a'), (2, '[3, {"x": null}]', 'b'), (3, NULL, 'n'), (4, '{"a": 1.0, "b": [1, 2]}', 'c')"#,
    ]);
    for (sql, want) in [
        (
            "SELECT JSON_VALUE('{\"a\":[1,2]}', '$.a[*]'), JSON_VALUE('{\"a\":[1]}', '$.a'), JSON_VALUE('{\"a\":\"x\"}', '$.a'), JSON_VALUE('{\"a\":null}', '$.a'), JSON_VALUE('{\"a\":1}', '$.b' DEFAULT 'd' ON EMPTY) FROM f.one",
            "NULL|NULL|x|NULL|d",
        ),
        (
            "SELECT JSON_VALUE('{\"a\":\"x\"}', '$.a' RETURNING int DEFAULT 7 ON ERROR), JSON_VALUE('{\"a\":\"12\"}', '$.a' RETURNING int), JSON_VALUE('{\"a\":1.5}', '$.a' RETURNING int), JSON_VALUE('{\"a\":true}', '$.a' RETURNING bool), JSON_VALUE('{\"a\":\"2024-01-02\"}', '$.a' RETURNING date) FROM f.one",
            "7|12|NULL|true|2024-01-02",
        ),
        (
            "SELECT JSON_VALUE(jsonb '{\"a\":1.50}', '$.a'), JSON_VALUE(jsonb '{\"a\":1.50}', '$.a' RETURNING jsonb), JSON_VALUE(jsonb '{\"a\":\"x\"}', '$.a' RETURNING jsonb) FROM f.one",
            "1.50|1.50|\"x\"",
        ),
        (
            "SELECT JSON_VALUE(jsonb '{\"a\":1}', 'strict $.b' DEFAULT 'm' ON EMPTY DEFAULT 'e' ON ERROR), JSON_VALUE(jsonb '{\"a\":1}', 'lax $.b' DEFAULT 'm' ON EMPTY DEFAULT 'e' ON ERROR), JSON_VALUE(jsonb '{\"a\":1}', '$.a ? (@ > $x)' PASSING 0 AS x), JSON_VALUE(jsonb '[1]', '$[$i]' PASSING 0 AS i), JSON_VALUE(jsonb '1', '$ + $x' PASSING '2' AS x DEFAULT 'err' ON ERROR), JSON_VALUE(jsonb '1', '$ + $x' PASSING 2.5 AS x) FROM f.one",
            "e|m|1|1|err|3.5",
        ),
        (
            "SELECT JSON_QUERY(jsonb '{\"a\":[1,2]}', '$.a'), JSON_QUERY(jsonb '{\"a\":[1,2]}', '$.a[*]'), JSON_QUERY(jsonb '{\"a\":[1,2]}', '$.a[*]' WITH WRAPPER), JSON_QUERY(jsonb '{\"a\":[1,2]}', '$.a' WITH CONDITIONAL WRAPPER), JSON_QUERY(jsonb '{\"a\":[1,2]}', '$.a[0]' WITH CONDITIONAL WRAPPER), JSON_QUERY(jsonb '{\"a\":[1,2]}', '$.b' WITH WRAPPER), JSON_QUERY(jsonb '{\"a\":[1,2]}', '$.b') FROM f.one",
            "[1, 2]|NULL|[1, 2]|[1, 2]|1|NULL|NULL",
        ),
        (
            "SELECT JSON_QUERY(jsonb '{\"a\":\"x\"}', '$.a'), JSON_QUERY(jsonb '{\"a\":\"x\"}', '$.a' OMIT QUOTES), JSON_QUERY(jsonb '{\"a\":\"[1, 2]\"}', '$.a' OMIT QUOTES), JSON_QUERY(jsonb '{\"a\":\"x\"}', '$.a' RETURNING text), JSON_QUERY(jsonb '{\"a\":\"x\"}', '$.a' RETURNING text OMIT QUOTES ON SCALAR STRING), JSON_QUERY(jsonb '{\"a\":\"12\"}', '$.a' RETURNING int OMIT QUOTES) FROM f.one",
            "\"x\"|NULL|[1, 2]|\"x\"|x|12",
        ),
        (
            "SELECT JSON_QUERY(jsonb '{\"a\":1}', '$.b' EMPTY ARRAY ON EMPTY), JSON_QUERY(jsonb '{\"a\":1}', '$.b' EMPTY OBJECT ON EMPTY), JSON_QUERY(jsonb '{\"a\":1}', 'strict $.b' EMPTY ON ERROR), JSON_QUERY(jsonb '{\"a\":1}', '$.a' RETURNING int), JSON_QUERY(jsonb '{\"a\":\"12\"}', '$.a' RETURNING int) FROM f.one",
            "[]|{}|[]|1|NULL",
        ),
        (
            "SELECT JSON_QUERY(jsonb '{\"a\":1}', '$.b' DEFAULT '[9]' ON EMPTY), JSON_QUERY(jsonb '{\"a\":1}', '$.a' WITH UNCONDITIONAL ARRAY WRAPPER), JSON_QUERY(jsonb '{\"a\":null}', '$.a'), JSON_QUERY(jsonb '[1,2]', '$[*] ? (@ > 5)' WITH WRAPPER) FROM f.one",
            "[9]|[1]|null|NULL",
        ),
        (
            "SELECT JSON_EXISTS(jsonb '{\"a\":1}', '$.a'), JSON_EXISTS(jsonb '{\"a\":1}', '$.b'), JSON_EXISTS(jsonb '{\"a\":1}', 'strict $.b'), JSON_EXISTS(jsonb '{\"a\":1}', 'strict $.b' TRUE ON ERROR), JSON_EXISTS(jsonb '{\"a\":1}', 'strict $.b' UNKNOWN ON ERROR), JSON_EXISTS(jsonb '{\"a\":1}', '$.a == 2'), JSON_EXISTS(NULL::jsonb, '$') FROM f.one",
            "true|false|false|true|NULL|true|NULL",
        ),
        (
            "SELECT id, JSON_VALUE(doc, '$.a' RETURNING int), JSON_QUERY(doc, '$.b[*] ? (@ > $m)' PASSING k AS m WITH WRAPPER), JSON_EXISTS(doc, 'strict $[1].x') FROM f.docs ORDER BY id",
            "1|1|NULL|false\n2|NULL|NULL|true\n3|NULL|NULL|NULL\n4|NULL|NULL|false",
        ),
        (
            "SELECT id FROM f.docs WHERE JSON_EXISTS(doc, '$ ? (@.a == 1)') ORDER BY id",
            "1\n4",
        ),
        (
            r#"SELECT JSON_VALUE(jsonb '"2024-01-02 03:04:05.5"', '$.datetime()'), JSON_VALUE(jsonb '"2024-01-02 03:04:05+02"', '$.datetime()'), JSON_VALUE(jsonb '"03:04:05+05:30"', '$.datetime()'), JSON_VALUE(jsonb '"2024-01-02"', '$.datetime()' RETURNING jsonb) FROM f.one"#,
            r#"2024-01-02 03:04:05.5|2024-01-02 01:04:05+00|03:04:05+05:30|"2024-01-02""#,
        ),
        (
            r#"SELECT JSON_VALUE(jsonb '"2024-01-02"', '$.datetime()' RETURNING int), JSON_VALUE(jsonb '"2024-01-02"', '$.datetime()' RETURNING int DEFAULT -1 ON ERROR), JSON_VALUE(jsonb '"03:04:05"', '$.datetime()' RETURNING timestamp), JSON_VALUE(jsonb '"03:04:05"', '$.datetime()' RETURNING date), JSON_VALUE(jsonb '"2024-01-02"', '$.datetime()' RETURNING time), JSON_VALUE(jsonb '"2024-01-02 03:04:05"', '$.datetime()' RETURNING time) FROM f.one"#,
            "NULL|-1|NULL|NULL|NULL|03:04:05",
        ),
        (
            r#"SELECT JSON_VALUE(jsonb '"2024-01-02 03:04:05"', '$.datetime()' RETURNING date), JSON_VALUE(jsonb '"2024-01-02"', '$.datetime()' RETURNING timestamp), JSON_VALUE(jsonb '"2024-01-02 03:04:05+02"', '$.datetime()' RETURNING timestamp), JSON_VALUE(jsonb '"2024-01-02 03:04:05+02"', '$.datetime()' RETURNING timestamptz), JSON_QUERY(jsonb '"2024-01-02 03:04:05"', '$.datetime()') FROM f.one"#,
            r#"2024-01-02|2024-01-02 00:00:00|2024-01-02 01:04:05|2024-01-02 01:04:05+00|"2024-01-02T03:04:05""#,
        ),
        (
            r#"SELECT JSON_VALUE(jsonb '"2024-01-02 03:04:05+02"', '$.time_tz()'), JSON_VALUE(jsonb '"03:04:05+02"', '$.time_tz()' RETURNING time), JSON_QUERY(jsonb '"2024-01-02 03:04:05+02"', '$.time()') FROM f.one"#,
            r#"01:04:05+00|03:04:05|"01:04:05""#,
        ),
        (
            r#"SELECT JSON_EXISTS(jsonb '"2024-01-02"', '$.datetime() == $d' PASSING DATE '2024-01-02' AS d), JSON_EXISTS(jsonb '"2024-01-02 03:00:00+02"', '$ ? (@.datetime() == $t)' PASSING TIMESTAMPTZ '2024-01-02 01:00:00+00' AS t), JSON_QUERY(jsonb '1', '$d' PASSING DATE '2024-01-02' AS d), JSON_VALUE(jsonb '1', '$t.type()' PASSING TIMESTAMP '2024-01-02 03:04:05' AS t), JSON_QUERY(jsonb '1', '$t' PASSING TIMESTAMPTZ '2024-01-02 03:04:05+02' AS t), JSON_EXISTS(jsonb '["2024-01-02 03:04:05+02"]', '$[*] ? (@.datetime() < "2024-01-03".datetime())') FROM f.one"#,
            r#"true|true|"2024-01-02"|timestamp without time zone|"2024-01-02T01:04:05+00:00"|true"#,
        ),
    ] {
        assert_eq!(db.show(sql).join("\n"), want, "{sql}");
    }
    for (sql, err) in [
        (
            "SELECT JSON_VALUE('{\"a\":[1,2]}', '$.a[*]' ERROR ON ERROR) FROM f.one",
            QueryError::Shape,
        ),
        (
            "SELECT JSON_VALUE('{\"a\":1}', '$.b' ERROR ON EMPTY NULL ON ERROR) FROM f.one",
            QueryError::Shape,
        ),
        (
            "SELECT JSON_VALUE('{\"a\":1.5}', '$.a' RETURNING int ERROR ON ERROR) FROM f.one",
            QueryError::Format,
        ),
        (
            "SELECT JSON_EXISTS(jsonb '{\"a\":1}', 'strict $.b' ERROR ON ERROR) FROM f.one",
            QueryError::Shape,
        ),
        (
            "SELECT JSON_VALUE('not json', '$.a') FROM f.one",
            QueryError::Format,
        ),
    ] {
        assert_eq!(db.fails(sql), err, "{sql}");
    }
}

#[test]
fn json_tables() {
    // Each answer is PostgreSQL 17's.
    let mut db = Db::new(&[
        "CREATE KEYSPACE f",
        "CREATE TABLE f.docs (id INT PRIMARY KEY, doc JSON)",
        r#"INSERT INTO f.docs VALUES (1, '[1, 2]'), (2, '[]'), (3, NULL)"#,
    ]);
    for (sql, want) in [
        (
            r#"SELECT * FROM JSON_TABLE(jsonb '[{"a":1,"b":[1,2]},{"a":"x","b":[]},{"c":3}, 5]', '$[*]' COLUMNS (n FOR ORDINALITY, a int PATH '$.a', a2 text PATH '$.a', b jsonb PATH '$.b', bw jsonb PATH '$.b[*]' WITH WRAPPER, c int, e bool EXISTS PATH '$.c', ei int EXISTS PATH '$.b'))"#,
            "1|1|1|[1, 2]|[1, 2]|NULL|false|1\n2|NULL|x|[]|NULL|NULL|false|1\n3|NULL|NULL|NULL|NULL|3|true|0\n4|NULL|NULL|NULL|NULL|NULL|false|0",
        ),
        (
            r#"SELECT * FROM JSON_TABLE(jsonb '[{"a":1,"b":[10,20],"c":["x"]},{"a":2,"b":[],"c":[]},{"a":3,"b":[30],"c":["y","z"]}]', '$[*]' COLUMNS (n FOR ORDINALITY, a int, NESTED PATH '$.b[*]' COLUMNS (bn FOR ORDINALITY, b int PATH '$'), NESTED '$.c[*]' AS cp COLUMNS (c text PATH '$', NESTED PATH '$' COLUMNS (cc text PATH '$'))))"#,
            "1|1|1|10|NULL|NULL\n1|1|2|20|NULL|NULL\n1|1|NULL|NULL|x|x\n2|2|NULL|NULL|NULL|NULL\n3|3|1|30|NULL|NULL\n3|3|NULL|NULL|y|y\n3|3|NULL|NULL|z|z",
        ),
        (
            "SELECT d.id, jt.v FROM f.docs d, JSON_TABLE(d.doc, '$[*]' COLUMNS (v int PATH '$')) jt ORDER BY d.id, jt.v",
            "1|1\n1|2",
        ),
        (
            "SELECT d.id, jt.v FROM f.docs d CROSS JOIN JSON_TABLE(d.doc, '$[*]' COLUMNS (v int PATH '$')) AS jt ORDER BY d.id, jt.v",
            "1|1\n1|2",
        ),
        (
            "SELECT d.id, jt.v FROM f.docs d LEFT JOIN JSON_TABLE(d.doc, '$[*]' COLUMNS (v int PATH '$')) jt ON true ORDER BY d.id, jt.v",
            "1|1\n1|2\n2|NULL\n3|NULL",
        ),
        (
            "SELECT d.id, jt.v FROM f.docs d JOIN JSON_TABLE(d.doc, '$[*]' COLUMNS (v int PATH '$')) jt ON jt.v > 1",
            "1|2",
        ),
        (
            r#"SELECT * FROM JSON_TABLE(jsonb '[{"a":"[1]"}]', '$[*]' COLUMNS (a text FORMAT JSON PATH '$.a', b jsonb PATH '$.a' OMIT QUOTES, c text PATH '$.a' KEEP QUOTES, d jsonb PATH '$', e text PATH '$'))"#,
            r#""[1]"|[1]|"[1]"|{"a": "[1]"}|NULL"#,
        ),
        (
            "SELECT * FROM JSON_TABLE(jsonb '[1]', '$[*] ? (@ > $x)' PASSING 0 AS x COLUMNS (v int PATH '$ + $x'))",
            "1",
        ),
        (
            r#"SELECT * FROM JSON_TABLE(jsonb '[1]', '$[*]' AS p COLUMNS (v int PATH '$', ex text EXISTS PATH '$.a', ej jsonb EXISTS PATH '$'))"#,
            "1|false|true",
        ),
        (
            r#"SELECT * FROM JSON_TABLE(jsonb '{"A":1,"b":2}', '$' COLUMNS ("A" int, B int))"#,
            "1|2",
        ),
        (
            r#"SELECT * FROM JSON_TABLE(jsonb '{"a":1}', 'strict $.b[*]' COLUMNS (a int PATH '$.a'))"#,
            "",
        ),
        (
            r#"SELECT * FROM JSON_TABLE(jsonb '[{"a":"x"}]', '$[*]' COLUMNS (a int PATH '$.a') ERROR ON ERROR)"#,
            "NULL",
        ),
        (
            r#"SELECT * FROM JSON_TABLE(jsonb '[{"a":1}]', '$[*]' COLUMNS (a int PATH 'strict $.b'))"#,
            "NULL",
        ),
        (
            // The table's ERROR ON ERROR is not its columns'.
            r#"SELECT * FROM JSON_TABLE(jsonb '[{"a":1}]', '$[*]' COLUMNS (a int PATH 'strict $.b') ERROR ON ERROR)"#,
            "NULL",
        ),
        (
            "SELECT count(*) FROM JSON_TABLE(NULL::jsonb, '$[*]' COLUMNS (a int PATH '$.b'))",
            "0",
        ),
        (
            "SELECT * FROM JSON_TABLE(jsonb '[{\"a\":[1,2]}]', '$[*]' COLUMNS (NESTED PATH '$.a[*]' COLUMNS (x int PATH '$')))",
            "1\n2",
        ),
        (
            r#"SELECT * FROM JSON_TABLE(jsonb '[{"b":1}]', '$[*]' COLUMNS (NESTED PATH 'strict $.c[*]' COLUMNS (x int PATH '$')))"#,
            "NULL",
        ),
        (
            "SELECT * FROM JSON_TABLE('[1,2]', '$[*]' COLUMNS (x int PATH '$'))",
            "1\n2",
        ),
        (
            "SELECT (SELECT count(*) FROM JSON_TABLE(d.doc, '$[*]' COLUMNS (x int PATH '$'))) FROM f.docs d ORDER BY d.id",
            "2\n0\n0",
        ),
        (
            r#"SELECT * FROM JSON_TABLE(jsonb '{"b":5}', '$' COLUMNS (NESTED PATH '$.b[*]' COLUMNS (x int PATH '$'), NESTED PATH '$.b' COLUMNS (y int PATH '$')))"#,
            "5|NULL\nNULL|5",
        ),
        (
            "SELECT * FROM JSON_TABLE(jsonb '[[1,2],[3]]', '$[*]' COLUMNS (o FOR ORDINALITY, NESTED PATH '$[*]' COLUMNS (i FOR ORDINALITY, v int PATH '$')))",
            "1|1|1\n1|2|2\n2|1|3",
        ),
        (
            "SELECT jt.a FROM JSON_TABLE(jsonb '[1]', '$[*]' COLUMNS (x int PATH '$')) jt(a)",
            "1",
        ),
        (
            "SELECT * FROM JSON_TABLE(jsonb '[1]', '$[*]' COLUMNS (x int PATH '$' DEFAULT 5 ON EMPTY, y numeric PATH '$.z' DEFAULT 5 ON EMPTY))",
            "1|5",
        ),
    ] {
        assert_eq!(db.show(sql).join("\n"), want, "{sql}");
    }
    for (sql, err) in [
        (
            r#"SELECT * FROM JSON_TABLE(jsonb '[{"a":"x"}]', '$[*]' COLUMNS (a int PATH '$.a' ERROR ON ERROR))"#,
            QueryError::Format,
        ),
        (
            r#"SELECT * FROM JSON_TABLE(jsonb '{"a":1}', 'strict $.b[*]' COLUMNS (a int PATH '$.a') ERROR ON ERROR)"#,
            QueryError::Shape,
        ),
        (
            r#"SELECT * FROM JSON_TABLE(jsonb '[{"a":1}]', '$[*]' COLUMNS (a int PATH '$.b' ERROR ON EMPTY))"#,
            QueryError::Shape,
        ),
        (
            r#"SELECT * FROM JSON_TABLE(jsonb '[{"b":1}]', '$[*]' COLUMNS (NESTED PATH 'strict $.c[*]' COLUMNS (x int PATH '$')) ERROR ON ERROR)"#,
            QueryError::Shape,
        ),
        (
            "SELECT * FROM JSON_TABLE('[1,2', '$[*]' COLUMNS (x int PATH '$'))",
            QueryError::Format,
        ),
    ] {
        assert_eq!(db.fails(sql), err, "{sql}");
    }
}

#[test]
fn json_values() {
    let mut db = Db::new(&[
        "CREATE KEYSPACE f",
        "CREATE TABLE f.one (id INT PRIMARY KEY)",
        "INSERT INTO f.one (id) VALUES (1)",
        "CREATE TABLE f.docs (id INT PRIMARY KEY, doc JSON, k TEXT)",
        r#"INSERT INTO f.docs VALUES (1, '{"a": 1, "b": [1, 2]}', 'a'), (2, '[3, {"x": null}]', 'b'), (3, NULL, 'n'), (4, '{"a": 1.0, "b": [1, 2]}', 'c')"#,
    ]);
    for (sql, want) in [
        (
            r#"SELECT '{"b": 1, "a": [1, 2.50, null]}'::jsonb FROM f.one"#,
            r#"{"a": [1, 2.50, null], "b": 1}"#,
        ),
        (
            r#"SELECT '{"a":1}' IS JSON, '[1' IS JSON, '[1]' IS JSON ARRAY, '{"a":1,"a":2}' IS JSON WITH UNIQUE KEYS, 'x' IS NOT JSON FROM f.one"#,
            "true|false|true|false|true",
        ),
        (
            "SELECT JSON_OBJECT('a': 1, 'b' VALUE 'x', 'c': NULL ABSENT ON NULL RETURNING jsonb), JSON_ARRAY(1, NULL, 'a'), JSON_ARRAY(1, NULL NULL ON NULL) FROM f.one",
            r#"{"a": 1, "b": "x"}|[1, "a"]|[1, null]"#,
        ),
        (
            r#"SELECT JSON_SCALAR(DATE '2024-01-02'), JSON_SCALAR(1.5), JSON('{"b":1,"a":2}'), JSON_SERIALIZE('[1,  2]') FROM f.one"#,
            r#""2024-01-02"|1.5|{"a": 2, "b": 1}|[1, 2]"#,
        ),
        (
            r#"SELECT '{"a": {"b": [10, 20]}}'::jsonb -> 'a' -> 'b' ->> -1, '{"a": "x"}'::jsonb ->> 'a', '[1]'::jsonb -> 5 FROM f.one"#,
            "20|x|NULL",
        ),
        (
            r#"SELECT JSON_OBJECT('a': '{"x": 1}'::jsonb, 'd': TIMESTAMP '2024-01-02 03:04:05') FROM f.one"#,
            r#"{"a": {"x": 1}, "d": "2024-01-02T03:04:05"}"#,
        ),
        (
            "SELECT JSON_ARRAYAGG(id ORDER BY id DESC), JSON_OBJECTAGG(k : doc), JSON_ARRAYAGG(doc ORDER BY id DESC NULL ON NULL) FROM f.docs",
            r#"[4, 3, 2, 1]|{"a": {"a": 1, "b": [1, 2]}, "b": [3, {"x": null}], "c": {"a": 1.0, "b": [1, 2]}, "n": null}|[{"a": 1.0, "b": [1, 2]}, null, [3, {"x": null}], {"a": 1, "b": [1, 2]}]"#,
        ),
        (
            "SELECT count(DISTINCT doc), count(*) FILTER (WHERE doc = '[3, {\"x\": null}]') FROM f.docs",
            "2|1",
        ),
        (
            "SELECT id FROM f.docs WHERE doc -> 'b' ->> 0 = '1' ORDER BY id",
            "1\n4",
        ),
    ] {
        assert_eq!(db.show(sql).join("\n"), want, "{sql}");
    }
    for (sql, error) in [
        (
            r#"SELECT JSON('{"a":1,"a":2}' WITH UNIQUE KEYS) FROM f.one"#,
            QueryError::Format,
        ),
        (
            "SELECT JSON_OBJECT(NULL: 1) FROM f.one",
            QueryError::Null("key".into()),
        ),
        ("SELECT '[1,]'::jsonb FROM f.one", QueryError::Format),
        (
            "SELECT CAST('[1]'::jsonb AS INT) FROM f.one",
            QueryError::Type,
        ),
        // Equal JSON can be written in more than one way.
        ("CREATE TABLE f.bad (j JSON PRIMARY KEY)", QueryError::Type),
        ("CREATE INDEX by_doc ON f.docs (k, doc)", QueryError::Type),
        // An index's values say their type, and come from the row alone.
        ("CREATE INDEX i ON f.docs ((doc -> 'a'))", QueryError::Type),
        ("CREATE INDEX i ON f.docs ((k || 'x'))", QueryError::Type),
        (
            "CREATE INDEX i ON f.docs (JSON_QUERY(doc, '$.a'))",
            QueryError::Type,
        ),
        (
            "CREATE INDEX i ON f.docs ((CAST((SELECT 1) AS INT)))",
            QueryError::Shape,
        ),
        (
            "CREATE INDEX i ON f.docs (JSON_VALUE(body, '$.a'))",
            QueryError::Unknown("body".into()),
        ),
        (
            "CREATE INDEX i ON f.docs (JSON_VALUE(doc, '$.a'), JSON_VALUE(doc, '$.a'))",
            QueryError::Ambiguous("i".into()),
        ),
    ] {
        assert_eq!(db.fails(sql), error, "{sql}");
    }
    db.run(
        "CREATE INDEX by_a ON f.docs (JSON_VALUE(doc, '$.a' RETURNING INT))",
        &[],
    )
    .unwrap();
    for sql in [
        "ALTER TABLE f.docs RENAME COLUMN doc TO body",
        "ALTER TABLE f.docs DROP COLUMN doc",
    ] {
        assert_eq!(db.fails(sql), QueryError::InUse("docs".into()), "{sql}");
    }
    db.run("ALTER TABLE f.docs DROP COLUMN k", &[]).unwrap();
}

fn social() -> Db {
    Db::new(&[
        "CREATE KEYSPACE g",
        "CREATE TABLE g.person (id INT PRIMARY KEY, name TEXT NOT NULL, age INT)",
        "CREATE TABLE g.city (id INT PRIMARY KEY, name TEXT)",
        "CREATE TABLE g.knows (a INT REFERENCES g.person, b INT REFERENCES g.person, since INT, PRIMARY KEY (a, b))",
        "CREATE TABLE g.lives (p INT PRIMARY KEY REFERENCES g.person, c INT REFERENCES g.city)",
        "INSERT INTO g.person VALUES (1, 'Ann', 30), (2, 'Bo', 25), (3, 'Cy', NULL), (4, 'Di', 40)",
        "INSERT INTO g.city VALUES (10, 'Oslo'), (20, 'Rome')",
        "INSERT INTO g.knows VALUES (1, 2, 2020), (2, 3, 2021), (3, 1, 2022), (1, 4, 2019), (4, 4, 2023)",
        "INSERT INTO g.lives VALUES (1, 10), (2, 20), (3, 10)",
        "CREATE PROPERTY GRAPH g.social \
         VERTEX TABLES (g.person, g.city LABEL place DEFAULT LABEL) \
         EDGE TABLES ( \
           g.knows KEY (a, b) SOURCE KEY (a) REFERENCES person (id) DESTINATION KEY (b) REFERENCES person (id), \
           g.lives AS lives SOURCE person DESTINATION city NO PROPERTIES)",
    ])
}

#[test]
fn graph_tables() {
    let mut db = social();
    let q = |m: &str, c: &str| {
        format!("SELECT * FROM GRAPH_TABLE (g.social MATCH {m} COLUMNS ({c})) t")
    };
    for (sql, want) in [
        (
            q("(a IS person)-[k IS knows]->(b IS person)", "a.name AS a, b.name AS b, k.since"),
            "Ann|Bo|2020\nAnn|Di|2019\nBo|Cy|2021\nCy|Ann|2022\nDi|Di|2023",
        ),
        (
            q("(a)<-[k]-(b WHERE b.name = 'Ann')", "a.name, a.id"),
            "Bo|2\nDi|4\nOslo|10",
        ),
        (
            q("(a IS person WHERE a.id = 4)-[k IS knows]-(b)", "b.name, k.since"),
            "Ann|2019\nDi|2023",
        ),
        (
            q("(a IS person WHERE a.id = 4)-(b)", "b.name, b.id"),
            "Ann|1\nDi|4",
        ),
        (
            q("(a IS person WHERE a.id = 1)-[IS knows]->{1,3}(b)", "b.name, a.id"),
            "Ann|1\nBo|1\nCy|1\nDi|1\nDi|1\nDi|1",
        ),
        (
            q("TRAIL (a IS person WHERE a.id = 1)-[IS knows]->{1,3}(b)", "b.name, a.id"),
            "Ann|1\nBo|1\nCy|1\nDi|1\nDi|1",
        ),
        (
            q("ACYCLIC PATH (a IS person WHERE a.id = 1)-[IS knows]->{1,3}(b)", "b.name, a.id"),
            "Bo|1\nCy|1\nDi|1",
        ),
        (
            q("SIMPLE (a IS person WHERE a.id = 1)-[IS knows]->{1,3}(b)", "b.name, a.id"),
            "Ann|1\nBo|1\nCy|1\nDi|1",
        ),
        (
            q("(a IS person WHERE a.id = 2)-[IS knows]->{0,1}(b)", "b.name, a.id"),
            "Bo|2\nCy|2",
        ),
        (
            q("(a IS person WHERE a.id = 2)-[k IS knows WHERE k.since > 2020]->{,2}(b)", "b.name, a.id"),
            "Ann|2\nBo|2\nCy|2",
        ),
        (
            q("(a IS person)-[IS knows]->(b IS person), (b)-[IS lives]->(c IS place)", "a.name AS who, c.name AS city, b.name"),
            "Ann|Rome|Bo\nBo|Oslo|Cy\nCy|Oslo|Ann",
        ),
        (
            q("(x IS person|city)", "x.name, x.age"),
            "Ann|30\nBo|25\nCy|NULL\nDi|40\nOslo|NULL\nRome|NULL",
        ),
        (q("(x IS !person)", "x.name, x.id"), "Oslo|10\nRome|20"),
        (q("(x IS place & !city)", "x.name, x.id"), ""),
        (
            q("(x IS %)", "x.name, x.id"),
            "Ann|1\nBo|2\nCy|3\nDi|4\nOslo|10\nRome|20",
        ),
        (q("(a)-[IS knows]->(b)-[IS knows]->(a)", "a.name, b.name AS b"), "Di|Di"),
        (
            q("(a)-[IS knows]->(b)-[IS knows]->(c)-[IS knows]->(a)", "a.name, b.name AS b, c.name AS c"),
            "Ann|Bo|Cy\nBo|Cy|Ann\nCy|Ann|Bo\nDi|Di|Di",
        ),
        (
            "SELECT t.n, p.age FROM GRAPH_TABLE (g.social MATCH (a IS person)-[k IS knows]->(b) WHERE k.since > 2020 COLUMNS (b.name AS n, b.id AS id)) t JOIN g.person p ON p.id = t.id ORDER BY 1".to_owned(),
            "Ann|30\nCy|NULL\nDi|40",
        ),
        (
            "SELECT count(*) FROM GRAPH_TABLE (g.social MATCH (a IS city)-[e]->(b) COLUMNS (a.id))".to_owned(),
            "0",
        ),
    ] {
        let mut rows = db.show(&sql);
        rows.sort();
        assert_eq!(rows.join("\n"), want, "{sql}");
    }
    // The pattern fixes the start, and so the edges' key range.
    db.show("SELECT * FROM GRAPH_TABLE (g.social MATCH (a IS person WHERE a.id = 1)-[k IS knows]->(b IS person) COLUMNS (b.name))");
    assert_eq!(db.loaded, 1 + 2 + 4);
    for (sql, want) in [
        ("DROP TABLE g.knows", QueryError::InUse("social".into())),
        (
            "ALTER TABLE g.person DROP COLUMN age",
            QueryError::InUse("social".into()),
        ),
        (
            "ALTER TABLE g.knows RENAME COLUMN a TO x",
            QueryError::InUse("social".into()),
        ),
        (
            "SELECT * FROM GRAPH_TABLE (g.social MATCH (a)-[k]->{1,2}(b) COLUMNS (k.since))",
            QueryError::Shape,
        ),
        (
            "SELECT * FROM GRAPH_TABLE (g.social MATCH (a) COLUMNS (a.nope))",
            QueryError::Unknown("nope".into()),
        ),
        (
            "SELECT * FROM GRAPH_TABLE (g.social MATCH (a) COLUMNS (b.name))",
            QueryError::Unknown("b".into()),
        ),
        (
            "SELECT * FROM GRAPH_TABLE (g.social MATCH (a)-[a]->(b) COLUMNS (b.name))",
            QueryError::Ambiguous("a".into()),
        ),
        (
            "SELECT * FROM GRAPH_TABLE (g.nope MATCH (a) COLUMNS (a.name))",
            QueryError::Unknown("nope".into()),
        ),
        (
            "CREATE PROPERTY GRAPH g.bad VERTEX TABLES (g.person) EDGE TABLES (g.knows SOURCE person DESTINATION person)",
            QueryError::Ambiguous("person".into()),
        ),
        (
            "CREATE PROPERTY GRAPH g.bad VERTEX TABLES (g.person) EDGE TABLES (g.lives SOURCE person DESTINATION city)",
            QueryError::Unknown("city".into()),
        ),
        (
            "CREATE PROPERTY GRAPH g.social VERTEX TABLES (g.person)",
            QueryError::Exists("social".into()),
        ),
        (
            "CREATE PROPERTY GRAPH g.bad VERTEX TABLES (g.person LABEL x PROPERTIES (name AS n), g.city LABEL x PROPERTIES (id AS n))",
            QueryError::Type,
        ),
        (
            "CREATE PROPERTY GRAPH g.bad VERTEX TABLES (g.person LABEL x PROPERTIES (name), g.city LABEL x PROPERTIES (id))",
            QueryError::Shape,
        ),
    ] {
        assert_eq!(db.fails(sql), want, "{sql}");
    }
    db.run("DROP PROPERTY GRAPH g.social", &[]).unwrap();
    db.run("DROP TABLE g.lives", &[]).unwrap();
    assert_eq!(
        db.fails("SELECT * FROM GRAPH_TABLE (g.social MATCH (a) COLUMNS (a.name))"),
        QueryError::Unknown("social".into())
    );
}

#[test]
fn time_buckets() {
    let mut db = Db::new(&[
        "CREATE KEYSPACE t",
        "CREATE TABLE t.one (id INT PRIMARY KEY)",
        "INSERT INTO t.one VALUES (1)",
    ]);
    for (sql, want) in [
        (
            "SELECT time_bucket(INTERVAL '3 months', TIMESTAMP '2024-05-15 10:00:00'), time_bucket(INTERVAL '1 month', DATE '2024-02-29'), time_bucket(INTERVAL '1 year', TIMESTAMP '1999-06-01 00:00:00') FROM t.one",
            "2024-04-01 00:00:00|2024-02-01|1999-01-01 00:00:00",
        ),
        (
            "SELECT time_bucket(INTERVAL '1 month', TIMESTAMP '2024-03-10 00:00:00', TIMESTAMP '2000-01-15 00:00:00'), time_bucket(INTERVAL '1 month', TIMESTAMP '2024-03-15 00:00:00', TIMESTAMP '2000-01-15 00:00:00') FROM t.one",
            "2024-02-15 00:00:00|2024-03-15 00:00:00",
        ),
        (
            "SELECT time_bucket(INTERVAL '1 week', TIMESTAMP '2024-03-06 12:00:00'), time_bucket(INTERVAL '1 day', TIMESTAMPTZ '2024-03-06 23:00:00+00'), time_bucket(INTERVAL '7 days', DATE '2024-03-06') FROM t.one",
            "2024-03-04 00:00:00|2024-03-06 00:00:00+00|2024-03-04",
        ),
        (
            "SELECT time_bucket(10, -3), time_bucket(10, 13, 5), time_bucket(INTERVAL '1 hour', NULL::timestamp), date_bin(INTERVAL '15 minutes', TIMESTAMP '1999-02-11 15:44:17', TIMESTAMP '2001-01-01 00:00:00') FROM t.one",
            "-10|5|NULL|1999-02-11 15:30:00",
        ),
    ] {
        assert_eq!(db.show(sql).join("\n"), want, "{sql}");
    }
    for sql in [
        "SELECT time_bucket(INTERVAL '1 month 1 day', TIMESTAMP '2024-03-06 12:00:00') FROM t.one",
        "SELECT time_bucket(INTERVAL '-1 month', TIMESTAMP '2024-03-06 12:00:00') FROM t.one",
        "SELECT time_bucket(INTERVAL '0 seconds', TIMESTAMP '2024-03-06 12:00:00') FROM t.one",
        "SELECT time_bucket(0, 5) FROM t.one",
        "SELECT date_bin(INTERVAL '1 month', TIMESTAMP '2024-03-06 12:00:00', TIMESTAMP '2001-01-01 00:00:00') FROM t.one",
    ] {
        assert_eq!(db.fails(sql), QueryError::Range, "{sql}");
    }
}

#[test]
fn gap_filling() {
    let mut db = Db::new(&[
        "CREATE KEYSPACE t",
        "CREATE TABLE t.m (id INT PRIMARY KEY, dev TEXT, at TIMESTAMP, v INT, f DOUBLE PRECISION)",
        "INSERT INTO t.m VALUES (1, 'a', TIMESTAMP '2024-01-01 00:10:00', 10, 1.0), (2, 'a', TIMESTAMP '2024-01-01 03:20:00', 40, 4.0), (3, 'b', TIMESTAMP '2024-01-01 01:00:00', 7, NULL), (4, 'a', TIMESTAMP '2024-01-01 00:50:00', 20, 2.0)",
    ]);
    for (sql, want) in [
        (
            "SELECT time_bucket_gapfill(INTERVAL '1 hour', at, TIMESTAMP '2024-01-01 00:00:00', TIMESTAMP '2024-01-01 05:00:00') AS h, sum(v), locf(sum(v)), interpolate(sum(v)) FROM t.m WHERE dev = 'a' GROUP BY h ORDER BY h",
            "2024-01-01 00:00:00|30|30|30\n2024-01-01 01:00:00|NULL|30|33\n2024-01-01 02:00:00|NULL|30|37\n2024-01-01 03:00:00|40|40|40\n2024-01-01 04:00:00|NULL|40|NULL",
        ),
        (
            "SELECT dev, time_bucket_gapfill(INTERVAL '1 hour', at, TIMESTAMP '2024-01-01 00:00:00', TIMESTAMP '2024-01-01 02:00:00') AS h, count(*), locf(max(f)) FROM t.m GROUP BY dev, h ORDER BY dev, h",
            "a|2024-01-01 00:00:00|2|2\na|2024-01-01 01:00:00|NULL|2\na|2024-01-01 03:00:00|1|4\nb|2024-01-01 00:00:00|NULL|NULL\nb|2024-01-01 01:00:00|1|NULL",
        ),
        (
            "SELECT time_bucket_gapfill(2, v, 0, 12) AS b, count(*) FROM t.m WHERE v < 30 GROUP BY b ORDER BY b",
            "0|NULL\n2|NULL\n4|NULL\n6|1\n8|NULL\n10|1\n20|1",
        ),
        (
            "SELECT time_bucket_gapfill(INTERVAL '1 hour', at, TIMESTAMP '2024-01-01 00:00:00', TIMESTAMP '2024-01-01 02:00:00') AS h, count(*) FROM t.m WHERE dev = 'z' GROUP BY h",
            "2024-01-01 00:00:00|NULL\n2024-01-01 01:00:00|NULL",
        ),
        (
            "SELECT time_bucket_gapfill(INTERVAL '1 day', CAST(at AS DATE), DATE '2023-12-30', DATE '2024-01-02') AS d, count(*) FROM t.m GROUP BY d",
            "2023-12-30|NULL\n2023-12-31|NULL\n2024-01-01|4",
        ),
        (
            "SELECT time_bucket_gapfill(INTERVAL '1 month', at, TIMESTAMP '2023-11-15 00:00:00', TIMESTAMP '2024-02-01 00:00:00') AS d, count(*) FROM t.m GROUP BY d",
            "2023-11-01 00:00:00|NULL\n2023-12-01 00:00:00|NULL\n2024-01-01 00:00:00|4",
        ),
    ] {
        assert_eq!(db.show(sql).join("\n"), want, "{sql}");
    }
    for sql in [
        "SELECT time_bucket_gapfill(INTERVAL '1 second', at, TIMESTAMP '2024-01-01 00:00:00', TIMESTAMP '2024-02-01 00:00:00') AS h, count(*) FROM t.m GROUP BY h",
        "SELECT time_bucket_gapfill(INTERVAL '1 hour', at, NULL, TIMESTAMP '2024-02-01 00:00:00') AS h, count(*) FROM t.m GROUP BY h",
    ] {
        assert_eq!(db.fails(sql), QueryError::Range, "{sql}");
    }
}
