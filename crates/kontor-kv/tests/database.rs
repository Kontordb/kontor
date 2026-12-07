//! SQL over encrypted partitions (spec doc 05).

#![expect(
    clippy::unwrap_used,
    reason = "test-only crate: a panic is a test failure (D-76)"
)]

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};

use kontor_caps::{MonoDuration, MonotonicClock as _};
use kontor_client::database::{Answer, Database, DbError, subject};
use kontor_client::keytree::Custody;
use kontor_client::{Client, Signer};
use kontor_crypto::{V1Chacha, sig};
use kontor_ir::Value::{Int, Null, Text};
use kontor_ir::{Table, Value};
use kontor_kv::KvError;
use kontor_kv::control::Role;
use kontor_kv::domain::Policy;
use kontor_log::store::Store;
use kontor_node::Node;
use kontor_query::{Plan, QueryError};
use kontor_sim::{
    ClockFaults, DiskFaults, Sim, SimBlockStore, SimClock, SimEntropy, SimRng, SimWallClock,
};
use kontor_types::{DomainId, PageSize};

type S = V1Chacha;
type Member = Client<S, Node<S, SimBlockStore, SimWallClock>, SimBlockStore, SimEntropy>;

const SIZE: PageSize = PageSize::MIN;
const HOME: DomainId = DomainId::from_bytes([1; 16]);
const CHILD: DomainId = DomainId::from_bytes([2; 16]);

struct World {
    parts: Vec<(SimBlockStore, SimWallClock, SimBlockStore, SimEntropy)>,
    alice: Signer<S>,
    bob: Signer<S>,
    dave: Signer<S>,
    time: SimClock,
}

fn run<Fut: Future<Output = ()> + 'static>(seed: u64, f: impl FnOnce(World) -> Fut) {
    let mut sim = Sim::new(seed);
    let mut e = sim.entropy();
    let mut signer = || Signer::new(sig::generate::<S, _>(&mut e).unwrap());
    let (alice, bob, dave) = (signer(), signer(), signer());
    let parts = (1..3).map(|i| {
        let start = 1_800_000_000_000;
        let rng = SimRng::from_seed(i);
        (
            sim.disk(SIZE, 64, DiskFaults::NONE).store(),
            SimWallClock::new(sim.clock(), start, ClockFaults::NONE, rng),
            sim.disk(SIZE, 64, DiskFaults::NONE).store(),
            sim.entropy(),
        )
    });
    let world = World {
        parts: parts.collect(),
        alice,
        bob,
        dave,
        time: sim.clock(),
    };
    sim.run(Box::pin(f(world))).unwrap().completed().unwrap();
}

impl World {
    async fn domain(&mut self, id: DomainId) -> Member {
        let (disk, clock, home, entropy) = self.parts.pop().unwrap();
        let store = Store::new(vec![disk], SIZE).unwrap();
        let mut c = Client::create(
            Node::new(store, vec![clock]),
            vec![home],
            entropy,
            Custody::new(),
            id,
            &[&self.alice, &self.bob],
            2,
        )
        .await
        .unwrap();
        c.add_principal(&self.alice, self.dave.verifying_key(), Role::Member)
            .await
            .unwrap();
        // These tests do without recovery.
        c.set_policy(&self.alice, Policy::default()).await.unwrap();
        c
    }
}

struct Db {
    db: Database<S, Node<S, SimBlockStore, SimWallClock>, SimBlockStore, SimEntropy>,
    w: World,
}

impl Db {
    async fn new(mut w: World) -> Self {
        let home = Box::pin(w.domain(HOME)).await;
        let db = Database::new(home).unwrap();
        Self { db, w }
    }

    async fn define(&mut self, sql: &str) -> Result<(), DbError> {
        let s = kontor_sql::parse(sql).unwrap();
        let both = [&self.w.alice, &self.w.bob];
        Box::pin(self.db.define(&self.w.alice, both, &s)).await
    }

    async fn run(&mut self, sql: &str) -> Result<Answer, DbError> {
        let s = kontor_sql::parse(sql).unwrap();
        Box::pin(self.db.run(&self.w.dave, &s, &[])).await
    }

    async fn reseal(&mut self, name: &str) -> Result<(), DbError> {
        let t = Table {
            keyspace: "s".into(),
            name: name.into(),
        };
        let both = [&self.w.alice, &self.w.bob];
        Box::pin(self.db.reseal(&self.w.alice, both, &t)).await
    }

    async fn rows(&mut self, sql: &str) -> Vec<Vec<Value>> {
        self.run(sql).await.unwrap().rows
    }
}

#[test]
fn statements_work_on_encrypted_rows() {
    run(1, |w| async move {
        let mut db = Db::new(w).await;
        db.define("CREATE KEYSPACE s").await.unwrap();
        // Longer than a page.
        let checks = "CHECK (n <> 1234567890123), ".repeat(300);
        let sql = format!("CREATE TABLE s.t ({checks} id INT PRIMARY KEY, n INT)");
        db.define(&sql).await.unwrap();
        let r = db.run("INSERT INTO s.t (id, n) VALUES (1, 10), (2, 20), (3, NULL)");
        assert_eq!(r.await.unwrap().changed, 3);
        let r = db
            .run("SELECT id AS x, n FROM s.t WHERE id > 1")
            .await
            .unwrap();
        assert_eq!(r.columns, ["x", "n"]);
        assert_eq!(r.rows, [[Int(2), Int(20)], [Int(3), Null]]);
        // Rows can take each other's places.
        db.run("UPDATE s.t SET id = id + 1").await.unwrap();
        let all = [[Int(2), Int(10)], [Int(3), Int(20)], [Int(4), Null]];
        assert_eq!(db.rows("SELECT * FROM s.t").await, all);
        for sql in [
            "INSERT INTO s.t (id) VALUES (4)",
            "INSERT INTO s.t (id) VALUES (5), (5)",
            "UPDATE s.t SET id = 2 WHERE id = 3",
            "UPDATE s.t SET id = 9",
        ] {
            assert_eq!(db.run(sql).await, Err(DbError::Duplicate), "{sql}");
        }
        db.run("DELETE FROM s.t WHERE n = 10").await.unwrap();
        db.run("INSERT INTO s.t (id, n) SELECT id + 10, n FROM s.t")
            .await
            .unwrap();
        let rows = db.rows("SELECT id FROM s.t").await;
        assert_eq!(rows, [[Int(3)], [Int(4)], [Int(13)], [Int(14)]]);
        db.define("DROP TABLE s.t").await.unwrap();
        db.define("CREATE TABLE s.t (id INT PRIMARY KEY)")
            .await
            .unwrap();
        assert!(db.rows("SELECT * FROM s.t").await.is_empty());
    });
}

#[test]
fn transactions_are_serializable() {
    run(2, |w| async move {
        let mut db = Db::new(w).await;
        for sql in [
            "CREATE KEYSPACE s",
            "CREATE KEYSPACE r",
            "CREATE TABLE s.t (id INT PRIMARY KEY, n INT)",
            "CREATE TABLE s.u (id INT PRIMARY KEY)",
            "CREATE TABLE r.t (id INT PRIMARY KEY)",
        ] {
            db.define(sql).await.unwrap();
        }
        // It sees what it wrote, and nobody else does until it ends.
        db.db.begin().await.unwrap();
        assert_eq!(db.db.begin().await, Err(DbError::Transaction));
        db.run("INSERT INTO s.t (id, n) VALUES (1, 1), (2, 2)")
            .await
            .unwrap();
        db.run("INSERT INTO s.u (id) SELECT id FROM s.t")
            .await
            .unwrap();
        // A statement that fails changes nothing.
        let r = db
            .run("INSERT INTO s.t (id, n) VALUES (3, 3), (1, 1)")
            .await;
        assert_eq!(r, Err(DbError::Duplicate));
        db.run("DELETE FROM s.t WHERE id = 1").await.unwrap();
        assert_eq!(db.rows("SELECT id FROM s.t").await, [[Int(2)]]);
        assert_eq!(db.run("SELECT * FROM r.t").await, Err(DbError::Spans));
        db.db.commit(&db.w.dave).await.unwrap();
        assert_eq!(db.db.commit(&db.w.dave).await, Err(DbError::Transaction));
        assert_eq!(db.rows("SELECT id FROM s.t").await, [[Int(2)]]);
        assert_eq!(db.rows("SELECT id FROM s.u").await, [[Int(1)], [Int(2)]]);
        // Reads outside of a transaction can use everything.
        let r = db.rows("SELECT count(*) FROM s.u, (SELECT count(*) FROM r.t) x");
        assert_eq!(r.await, [[Int(2)]]);

        db.db.begin().await.unwrap();
        db.run("DELETE FROM s.t").await.unwrap();
        db.db.roll_back();
        assert_eq!(db.rows("SELECT id FROM s.t").await, [[Int(2)]]);

        // Someone adds a row to what a transaction has read.
        let table = Table {
            keyspace: "s".into(),
            name: "t".into(),
        };
        db.db.begin().await.unwrap();
        assert_eq!(db.rows("SELECT sum(n) FROM s.t").await, [[Int(2)]]);
        let place = db.db.catalog().table(&table).unwrap().place(&[]).unwrap();
        let info = db.db.catalog().table(&table).unwrap();
        let (k, v) = kontor_query::write_row(info, &[Int(7), Int(7)]);
        let bob = &db.w.bob;
        let c = db.db.client(HOME).unwrap();
        let mut t = c.begin(place.partition).unwrap();
        t.put(&k, &v);
        c.commit(t, bob).await.unwrap();
        db.run("INSERT INTO s.t (id, n) VALUES (8, 2)")
            .await
            .unwrap();
        let r = db.db.commit(&db.w.dave).await;
        assert_eq!(r, Err(DbError::Kv(KvError::Conflict)));
        assert_eq!(db.rows("SELECT id FROM s.t").await, [[Int(2)], [Int(7)]]);
    });
}

/// Whoever has no keys for a partition does not see its rows (D-46).
#[test]
fn sealed_rows_are_for_some_only() {
    run(3, |mut w| async move {
        let child = Box::pin(w.domain(CHILD)).await;
        let mut db = Db::new(w).await;
        db.define("CREATE KEYSPACE s").await.unwrap();
        db.define("CREATE TABLE s.t (id INT PRIMARY KEY, region TEXT NOT NULL) SEALED BY (region)")
            .await
            .unwrap();
        db.define("CREATE PARTITION OF s.t FOR ('us')")
            .await
            .unwrap();
        let eu = "CREATE PARTITION OF s.t FOR ('eu') IN DOMAIN X'02020202020202020202020202020202'";
        assert_eq!(db.define(eu).await, Err(DbError::Kv(KvError::Missing)));
        db.db.attach(child).unwrap();
        db.define(eu).await.unwrap();
        let r = db.define("CREATE PARTITION OF s.t FOR ('eu')").await;
        assert_eq!(r, Err(DbError::Query(QueryError::Exists("t".into()))));
        db.run("INSERT INTO s.t (id, region) VALUES (1, 'us')")
            .await
            .unwrap();
        db.run("INSERT INTO s.t (id, region) VALUES (2, 'eu')")
            .await
            .unwrap();
        for (sql, want) in [
            (
                "INSERT INTO s.t (id, region) VALUES (3, 'eu'), (4, 'us')",
                DbError::Spans,
            ),
            (
                "INSERT INTO s.t (id, region) VALUES (3, 'asia')",
                DbError::NoPlace,
            ),
            (
                "UPDATE s.t SET region = 'us' WHERE region = 'eu'",
                DbError::Spans,
            ),
            ("DELETE FROM s.t WHERE id = 1", DbError::Spans),
        ] {
            assert_eq!(db.run(sql).await, Err(want), "{sql}");
        }
        db.run("UPDATE s.t SET id = 5 WHERE region = 'eu'")
            .await
            .unwrap();
        let all = "SELECT id FROM s.t ORDER BY id";
        assert_eq!(db.rows(all).await, [[Int(1)], [Int(5)]]);
        db.db.detach(CHILD).unwrap();
        assert_eq!(db.rows(all).await, [[Int(1)]]);
        let r = db
            .run("INSERT INTO s.t (id, region) VALUES (9, 'eu')")
            .await;
        assert_eq!(r, Err(DbError::NoPlace));
    });
}

/// Members can write to the partition with the table definitions. It does not
/// change the tables.
#[test]
fn only_admins_change_tables() {
    run(4, |w| async move {
        let mut db = Db::new(w).await;
        db.define("CREATE KEYSPACE s").await.unwrap();
        db.define("CREATE TABLE s.t (id INT PRIMARY KEY)")
            .await
            .unwrap();
        db.run("INSERT INTO s.t (id) VALUES (1)").await.unwrap();
        let dave = &db.w.dave;
        let c = db.db.client(HOME).unwrap();
        let p = c.control().schema().unwrap().partition;
        let rows = c.scan(p, &[], None, None).await.unwrap();
        let mut t = c.begin(p).unwrap();
        for (k, _) in &rows {
            t.put(k, b"nonsense");
        }
        t.put(b"more", b"of it");
        c.commit(t, dave).await.unwrap();
        // A client that has not read them yet.
        let home = db.db.detach(HOME).unwrap();
        db.db = Database::new(home).unwrap();
        assert_eq!(db.rows("SELECT * FROM s.t").await, [[Int(1)]]);
        let s = kontor_sql::parse("DROP TABLE s.t").unwrap();
        let both = [&db.w.alice, &db.w.bob];
        let r = Box::pin(db.db.define(&db.w.dave, both, &s)).await;
        assert_eq!(r, Err(DbError::Kv(KvError::Unauthorized)));
        assert_eq!(db.rows("SELECT * FROM s.t").await, [[Int(1)]]);
        db.define("CREATE TABLE s.u (id INT PRIMARY KEY)")
            .await
            .unwrap();
        assert_eq!(db.rows("SELECT * FROM s.t").await, [[Int(1)]]);
        assert!(db.rows("SELECT * FROM s.u").await.is_empty());
    });
}

/// A person's rows can be destroyed (D-18).
#[test]
fn subjects_can_be_shredded() {
    run(5, |w| async move {
        let mut db = Db::new(w).await;
        db.define("CREATE KEYSPACE s").await.unwrap();
        db.define(
            "CREATE TABLE s.t (id INT PRIMARY KEY, who TEXT NOT NULL) SEALED BY SUBJECT (who)",
        )
        .await
        .unwrap();
        db.run("INSERT INTO s.t (id, who) VALUES (1, 'ann'), (2, 'bo'), (3, 'ann')")
            .await
            .unwrap();
        let table = Table {
            keyspace: "s".into(),
            name: "t".into(),
        };
        let place = db.db.catalog().table(&table).unwrap().place(&[]).unwrap();
        let alice = &db.w.alice;
        let c = db.db.client(HOME).unwrap();
        c.grant_shred(alice, alice.id()).await.unwrap();
        c.shred(alice, place.partition, &subject("s.t", &Text("ann".into())))
            .await
            .unwrap();
        assert_eq!(db.rows("SELECT id FROM s.t").await, [[Int(2)]]);
    });
}

/// A table can forget what its rows were (D-82).
#[test]
fn history_can_be_forgotten() {
    run(9, |w| async move {
        let mut db = Db::new(w).await;
        db.define("CREATE KEYSPACE s").await.unwrap();
        for (t, more) in [("t", "NONCRITICAL RETENTION 30 DAYS"), ("u", "")] {
            db.define(&format!(
                "CREATE TABLE s.{t} (id INT PRIMARY KEY, n INT) {more}"
            ))
            .await
            .unwrap();
            db.run(&format!("INSERT INTO s.{t} (id, n) VALUES (1, 1), (2, 2)"))
                .await
                .unwrap();
            db.run(&format!("UPDATE s.{t} SET n = 3 WHERE id = 1"))
                .await
                .unwrap();
        }
        let table = |name: &str| Table {
            keyspace: "s".into(),
            name: name.into(),
        };
        let t = db.db.catalog().table(&table("t")).unwrap();
        let p = t.place(&[]).unwrap().partition;
        let both = [&db.w.alice, &db.w.bob];
        let alice = &db.w.alice;
        let c = db.db.client(HOME).unwrap();
        c.grant_shred(alice, alice.id()).await.unwrap();
        let then = c.head(p).unwrap();
        // Rows of either table in a past version.
        let mut counts = Vec::new();
        for days in [0, 29, 31] {
            let d = MonoDuration::from_millis(days * 86_400_000).unwrap();
            let until = db.w.time.now().checked_add(d).unwrap();
            db.w.time.sleep_until(until).await;
            Box::pin(db.db.forget_history(alice)).await.unwrap();
            let c = db.db.client(HOME).unwrap();
            c.rebuild_all(both, 0).await.unwrap();
            c.complete_shreds(alice, p).await.unwrap();
            counts.push(c.scan(p, &[], None, Some(then)).await.unwrap().len());
        }
        assert_eq!(counts, [4, 4, 2]);
        for t in ["t", "u"] {
            let rows = db.rows(&format!("SELECT * FROM s.{t} ORDER BY id")).await;
            assert_eq!(rows, [[Int(1), Int(3)], [Int(2), Int(2)]]);
        }
    });
}

/// A table with both data subjects and a retention forgets each subject's
/// old history when the period ends, and a subject wholly when asked (D-247).
#[test]
fn subjects_with_history_can_be_forgotten() {
    run(11, |w| async move {
        let mut db = Db::new(w).await;
        db.define("CREATE KEYSPACE s").await.unwrap();
        db.define(
            "CREATE TABLE s.t (id INT PRIMARY KEY, who TEXT NOT NULL, n INT) \
             SEALED BY SUBJECT (who) AS person NONCRITICAL RETENTION 1 DAYS",
        )
        .await
        .unwrap();
        db.run("INSERT INTO s.t (id, who, n) VALUES (1, 'ann', 1), (2, 'bo', 1), (3, 'cy', 1)")
            .await
            .unwrap();
        db.run("UPDATE s.t SET n = 2 WHERE id = 1").await.unwrap();
        // Cy has history only.
        db.run("DELETE FROM s.t WHERE id = 3").await.unwrap();
        let table = Table {
            keyspace: "s".into(),
            name: "t".into(),
        };
        let p = db.db.catalog().table(&table).unwrap().place(&[]).unwrap();
        let p = p.partition;
        let both = [&db.w.alice, &db.w.bob];
        let alice = &db.w.alice;
        let c = db.db.client(HOME).unwrap();
        c.grant_shred(alice, alice.id()).await.unwrap();
        let then = c.head(p).unwrap();
        let mut seen = Vec::new();
        for days in [0, 3] {
            let d = MonoDuration::from_millis(days * 86_400_000).unwrap();
            let until = db.w.time.now().checked_add(d).unwrap();
            db.w.time.sleep_until(until).await;
            Box::pin(db.db.forget_history(alice)).await.unwrap();
            let c = db.db.client(HOME).unwrap();
            c.rebuild_all(both, 0).await.unwrap();
            c.complete_shreds(alice, p).await.unwrap();
            seen.push(c.scan(p, &[], None, Some(then)).await.unwrap().len());
        }
        // Rows and roster at first; then nothing of that period.
        assert!(seen.first() > Some(&0), "{seen:?}");
        assert_eq!(seen.get(1), Some(&0));
        let all = "SELECT id, who, n FROM s.t ORDER BY id";
        let ann = [Int(1), Text("ann".into()), Int(2)];
        let bo = [Int(2), Text("bo".into()), Int(1)];
        assert_eq!(db.rows(all).await, [ann, bo.clone()]);

        // Ann is forgotten, in every period she wrote in.
        db.run("UPDATE s.t SET n = 3 WHERE id = 1").await.unwrap();
        let ann = Text("ann".into());
        assert_eq!(db.db.forget(&db.w.alice, "staff", &ann).await, Ok(0));
        assert_eq!(db.db.forget(&db.w.alice, "person", &ann).await, Ok(1));
        assert_eq!(db.db.forget(&db.w.alice, "person", &ann).await, Ok(0));
        assert_eq!(db.rows(all).await, [bo]);
    });
}

/// Indexes find rows by other columns, and follow the rows.
#[test]
fn indexes_find_rows() {
    run(10, |w| async move {
        let mut db = Db::new(w).await;
        db.define("CREATE KEYSPACE s").await.unwrap();
        db.define(
            "CREATE TABLE s.t (id INT PRIMARY KEY, who TEXT NOT NULL, n INT) SEALED BY SUBJECT (who)",
        )
        .await
        .unwrap();
        for (i, who) in (0..40).zip(["ann", "bo", "cy"].into_iter().cycle()) {
            db.run(&format!(
                "INSERT INTO s.t (id, who, n) VALUES ({i}, '{who}', {})",
                i % 7
            ))
            .await
            .unwrap();
        }
        let bo = "SELECT id FROM s.t WHERE who = 'bo' AND n >= 3 ORDER BY id";
        let before = db.rows(bo).await;
        db.define("CREATE INDEX by_who ON s.t (who, n)")
            .await
            .unwrap();
        let plan = |db: &Db, sql: &str| {
            let s = kontor_sql::parse(sql).unwrap();
            let p = Plan::new(db.db.catalog(), &s, &[], &[]).unwrap();
            p.scans.first().unwrap().via.is_some()
        };
        assert!(plan(&db, bo));
        assert!(!plan(&db, "SELECT id FROM s.t WHERE id = 3"));
        assert_eq!(db.rows(bo).await, before);
        assert_eq!(before.len(), 7);

        db.run("UPDATE s.t SET who = 'bo' WHERE id = 0")
            .await
            .unwrap();
        db.run("UPDATE s.t SET n = 0 WHERE id = 4").await.unwrap();
        db.run("DELETE FROM s.t WHERE id = 10").await.unwrap();
        db.run("INSERT INTO s.t (id, who, n) VALUES (100, 'bo', 5)")
            .await
            .unwrap();
        let ids: Vec<Vec<Value>> = [13, 19, 25, 31, 34, 100]
            .into_iter()
            .map(|i| vec![Int(i)])
            .collect();
        let found = db.rows(bo).await;
        let scan = db
            .rows("SELECT id FROM s.t WHERE n + 0 >= 3 AND who || '' = 'bo' ORDER BY id")
            .await;
        assert_eq!(found, scan);
        assert_eq!(found, ids);

        // Entries are sealed for the row's subject, and go with it.
        let table = Table {
            keyspace: "s".into(),
            name: "t".into(),
        };
        let place = db.db.catalog().table(&table).unwrap().place(&[]).unwrap();
        let alice = &db.w.alice;
        let c = db.db.client(HOME).unwrap();
        c.grant_shred(alice, alice.id()).await.unwrap();
        c.shred(alice, place.partition, &subject("s.t", &Text("bo".into())))
            .await
            .unwrap();
        let all = c.scan(place.partition, &[], None, None).await.unwrap();
        assert!(db.rows(bo).await.is_empty());
        let left = db.rows("SELECT count(*) FROM s.t").await;
        assert_eq!(left, [[Int(26)]]);
        assert!(all.len() < 2 * 26 + 10);
    });
}

/// A property graph is kept in the schema log, and its edges are found by
/// the keys of the vertices the pattern fixes.
#[test]
fn graphs_are_kept() {
    run(15, |w| async move {
        let mut db = Db::new(w).await;
        db.define("CREATE KEYSPACE s").await.unwrap();
        db.define("CREATE TABLE s.p (id INT PRIMARY KEY, name TEXT)")
            .await
            .unwrap();
        db.define(
            "CREATE TABLE s.k (a INT REFERENCES s.p, b INT REFERENCES s.p, PRIMARY KEY (a, b))",
        )
        .await
        .unwrap();
        for i in 0..20 {
            db.run(&format!("INSERT INTO s.p VALUES ({i}, 'p{i}')"))
                .await
                .unwrap();
        }
        for i in 0..20 {
            let j = (i + 1) % 20;
            let k = (i * 7) % 20;
            db.run(&format!(
                "INSERT INTO s.k VALUES ({i}, {j}), ({i}, {k}) ON CONFLICT DO NOTHING"
            ))
            .await
            .unwrap();
        }
        db.define(
            "CREATE PROPERTY GRAPH s.g VERTEX TABLES (s.p) \
             EDGE TABLES (s.k SOURCE KEY (a) REFERENCES p DESTINATION KEY (b) REFERENCES p)",
        )
        .await
        .unwrap();
        let sql = "SELECT t.name FROM GRAPH_TABLE (s.g MATCH (x WHERE x.id = 3)->(y)->(z) COLUMNS (z.name)) t ORDER BY 1";
        // 3 goes to 4 and 1; 4 to 5 and 8; 1 to 2 and 7.
        let want: Vec<Vec<Value>> = ["p2", "p5", "p7", "p8"]
            .iter()
            .map(|n| vec![Value::Text((*n).into())])
            .collect();
        assert_eq!(db.rows(sql).await, want);
        // Only the edges from 3 are read of s.k at the first step.
        let s = kontor_sql::parse(sql).unwrap();
        let p = Plan::new(db.db.catalog(), &s, &[], &[]).unwrap();
        assert!(
            p.scans
                .iter()
                .any(|s| s.table.name == "k" && s.hi.is_some())
        );
        assert!(db.define("DROP TABLE s.k").await.is_err());
        db.define("DROP PROPERTY GRAPH s.g").await.unwrap();
        db.define("DROP TABLE s.k").await.unwrap();
    });
}

#[test]
fn json_paths_are_indexed() {
    run(14, |w| async move {
        let mut db = Db::new(w).await;
        db.define("CREATE KEYSPACE s").await.unwrap();
        db.define("CREATE TABLE s.d (id INT PRIMARY KEY, x INT, doc JSON)")
            .await
            .unwrap();
        for i in 0..30 {
            let doc = match i % 6 {
                0 => "NULL".to_owned(),
                1 => "'{\"n\": 1}'".to_owned(),
                _ => format!("'{{\"sku\": \"a{}\", \"n\": {i}}}'", i % 4),
            };
            db.run(&format!("INSERT INTO s.d VALUES ({i}, {i}, {doc})"))
                .await
                .unwrap();
        }
        let plan = |db: &Db, sql: &str| {
            let s = kontor_sql::parse(sql).unwrap();
            let p = Plan::new(db.db.catalog(), &s, &[], &[]).unwrap();
            p.scans.first().unwrap().via.is_some()
        };
        let sku = "SELECT id FROM s.d WHERE JSON_VALUE(doc, '$.sku') = 'a2' ORDER BY id";
        let n = "SELECT id FROM s.d d WHERE CAST(d.doc ->> 'n' AS INT) >= 20 ORDER BY id";
        let (sku_before, n_before) = (db.rows(sku).await, db.rows(n).await);
        assert_eq!(sku_before.len(), 5);
        db.define("CREATE INDEX by_sku ON s.d (JSON_VALUE(doc, '$.sku'))")
            .await
            .unwrap();
        db.define("CREATE INDEX by_n ON s.d ((CAST(doc ->> 'n' AS INT)), id)")
            .await
            .unwrap();
        assert!(plan(&db, sku));
        assert!(plan(&db, n));
        // Not the same path, nor the same expression.
        assert!(!plan(
            &db,
            "SELECT id FROM s.d WHERE JSON_VALUE(doc, '$.n') = '2'"
        ));
        assert!(!plan(
            &db,
            "SELECT id FROM s.d WHERE CAST(doc ->> 'x' AS INT) = 2"
        ));
        assert_eq!(db.rows(sku).await, sku_before);
        assert_eq!(db.rows(n).await, n_before);

        // Entries change with their rows' JSON.
        db.run("UPDATE s.d SET doc = '{\"sku\": \"a2\", \"n\": 99}' WHERE id = 0")
            .await
            .unwrap();
        db.run("UPDATE s.d SET doc = NULL WHERE id = 26")
            .await
            .unwrap();
        db.run("DELETE FROM s.d WHERE id = 10").await.unwrap();
        let scanned = |q: &str| {
            q.replace("WHERE ", "WHERE id + 0 >= 0 AND (")
                .replace(" ORDER", ") ORDER")
        };
        for q in [sku, n] {
            assert_eq!(db.rows(q).await, db.rows(&scanned(q)).await, "{q}");
        }
        assert_eq!(
            db.rows(sku).await,
            [[Int(0)], [Int(2)], [Int(14)], [Int(22)]]
        );
        // An index's expressions name the columns, which can move.
        db.define("ALTER TABLE s.d DROP COLUMN x").await.unwrap();
        db.run("INSERT INTO s.d VALUES (30, '{\"sku\": \"a2\", \"n\": 30}')")
            .await
            .unwrap();
        db.run("UPDATE s.d SET doc = '{\"n\": 31}' WHERE id = 2")
            .await
            .unwrap();
        for q in [sku, n] {
            assert!(plan(&db, q));
            assert_eq!(db.rows(q).await, db.rows(&scanned(q)).await, "{q}");
        }
        assert_eq!(
            db.rows(sku).await,
            [[Int(0)], [Int(14)], [Int(22)], [Int(30)]]
        );
        // Bounds of other types, and ranges, find what a scan finds.
        for q in [
            "SELECT id FROM s.d d WHERE CAST(d.doc ->> 'n' AS INT) > 19.5 ORDER BY id",
            "SELECT id FROM s.d d WHERE CAST(d.doc ->> 'n' AS INT) <= 20.5 ORDER BY id",
            "SELECT id FROM s.d d WHERE CAST(d.doc ->> 'n' AS INT) = 21.0 ORDER BY id",
            "SELECT id FROM s.d d WHERE 22 < CAST(d.doc ->> 'n' AS INT) ORDER BY id",
            "SELECT id FROM s.d WHERE JSON_VALUE(doc, '$.sku') > 'a1' AND JSON_VALUE(doc, '$.sku') <= 'a2' ORDER BY id",
            "SELECT id FROM s.d WHERE JSON_VALUE(doc, '$.sku') = 'a' ORDER BY id",
        ] {
            assert!(plan(&db, q), "{q}");
            assert_eq!(db.rows(q).await, db.rows(&scanned(q)).await, "{q}");
            assert!(!db.rows(q).await.is_empty() || q.contains("= 'a'"), "{q}");
        }
        let r = db.define("ALTER TABLE s.d RENAME COLUMN doc TO body").await;
        assert_eq!(r, Err(DbError::Query(QueryError::InUse("d".into()))));

        // A value an index cannot compute fails the statement.
        let r = db
            .run("INSERT INTO s.d VALUES (40, '{\"n\": \"x\"}')")
            .await;
        assert_eq!(r, Err(DbError::Query(QueryError::Format)));
        // As it fails an index over rows there are, which is not made.
        let r = db
            .define("CREATE INDEX bad ON s.d ((CAST(doc ->> 'sku' AS INT)))")
            .await;
        assert_eq!(r, Err(DbError::Query(QueryError::Format)));
        db.run("INSERT INTO s.d VALUES (41, '{\"sku\": \"b\"}')")
            .await
            .unwrap();

        // Unique values computed from JSON.
        db.define("CREATE UNIQUE INDEX by_code ON s.d (JSON_VALUE(doc, '$.code'))")
            .await
            .unwrap();
        db.run("INSERT INTO s.d VALUES (50, '{\"code\": \"x\"}')")
            .await
            .unwrap();
        let r = db
            .run("INSERT INTO s.d VALUES (51, '{\"code\": \"x\"}')")
            .await;
        assert_eq!(r, Err(DbError::Duplicate));
        db.run("INSERT INTO s.d VALUES (51, '{\"code\": \"x\"}') ON CONFLICT DO NOTHING")
            .await
            .unwrap();
        let r = db
            .define("CREATE UNIQUE INDEX by_sku2 ON s.d (JSON_VALUE(doc, '$.sku'))")
            .await;
        assert_eq!(r, Err(DbError::Duplicate));
        assert_eq!(
            db.rows("SELECT id FROM s.d WHERE JSON_VALUE(doc, '$.code') = 'x'")
                .await,
            [[Int(50)]]
        );
    });
}

#[test]
fn defaults_returning_and_conflicts() {
    run(11, |w| async move {
        let mut db = Db::new(w).await;
        db.define("CREATE KEYSPACE s").await.unwrap();
        db.define(
            "CREATE TABLE s.t (id INT PRIMARY KEY, code TEXT UNIQUE, n INT NOT NULL DEFAULT 7, \
             note TEXT DEFAULT 'none')",
        )
        .await
        .unwrap();
        let r = db
            .run("INSERT INTO s.t (id, code) VALUES (1, 'a'), (2, 'b') RETURNING id, n * 2 AS twice, note")
            .await
            .unwrap();
        assert_eq!(r.columns, ["id", "twice", "note"]);
        assert_eq!(
            r.rows,
            [
                [Int(1), Int(14), Text("none".into())],
                [Int(2), Int(14), Text("none".into())]
            ]
        );
        // All columns in order, and a row of defaults.
        db.run("INSERT INTO s.t VALUES (3, NULL, 1, 'x')")
            .await
            .unwrap();
        let r = db.run("INSERT INTO s.t DEFAULT VALUES").await;
        assert_eq!(r, Err(DbError::Query(QueryError::Null("id".into()))));
        // Unique values, but for nulls.
        let r = db.run("INSERT INTO s.t (id, code) VALUES (4, 'a')").await;
        assert_eq!(r, Err(DbError::Duplicate));
        db.run("INSERT INTO s.t (id) VALUES (4), (5)")
            .await
            .unwrap();
        let r = db.run("UPDATE s.t SET code = 'b' WHERE id = 1").await;
        assert_eq!(r, Err(DbError::Duplicate));
        // Values can swap within one statement.
        db.run("UPDATE s.t SET code = CASE code WHEN 'a' THEN 'b' ELSE 'a' END WHERE id < 3")
            .await
            .unwrap();
        assert_eq!(
            db.rows("SELECT code FROM s.t WHERE id < 3").await,
            [[Text("b".into())], [Text("a".into())]]
        );
        // ON CONFLICT, on the key or on a unique column.
        let r = db
            .run(
                "INSERT INTO s.t (id, code, n) VALUES (1, 'z', 100), (6, 'f', 6) \
                 ON CONFLICT (id) DO UPDATE SET n = t.n + excluded.n RETURNING id, n",
            )
            .await
            .unwrap();
        assert_eq!(r.rows, [[Int(1), Int(107)], [Int(6), Int(6)]]);
        assert_eq!(r.changed, 2);
        let r = db
            .run("INSERT INTO s.t (id, code) VALUES (7, 'f'), (8, 'g') ON CONFLICT DO NOTHING RETURNING id")
            .await
            .unwrap();
        assert_eq!(r.rows, [[Int(8)]]);
        let r = db
            .run("INSERT INTO s.t (id, code) VALUES (9, 'g') ON CONFLICT (code) DO UPDATE SET note = 'again' WHERE t.n > 100")
            .await
            .unwrap();
        assert_eq!(r.changed, 0);
        // A statement cannot change a row twice.
        let r = db
            .run("INSERT INTO s.t (id) VALUES (10), (10) ON CONFLICT (id) DO UPDATE SET n = 1")
            .await;
        assert_eq!(r, Err(DbError::Query(QueryError::Conflict)));
        assert_eq!(db.rows("SELECT id FROM s.t WHERE id = 10").await.len(), 0);
        let r = db
            .run("DELETE FROM s.t WHERE id > 5 RETURNING *")
            .await
            .unwrap();
        assert_eq!(r.columns, ["id", "code", "n", "note"]);
        assert_eq!(r.rows.len(), 2);
        // A unique index over rows there are: refused when they collide.
        db.run("INSERT INTO s.t (id, code, n) VALUES (20, 'p', 1), (21, 'q', 1)")
            .await
            .unwrap();
        let r = db.define("CREATE UNIQUE INDEX by_n ON s.t (n)").await;
        assert_eq!(r, Err(DbError::Duplicate));
        db.define("CREATE UNIQUE INDEX IF NOT EXISTS by_note ON s.t (note, id)")
            .await
            .unwrap();
        db.define("CREATE UNIQUE INDEX IF NOT EXISTS by_note ON s.t (note, id)")
            .await
            .unwrap();
        db.define("CREATE UNIQUE INDEX by_n ON s.t (n, id)")
            .await
            .unwrap();
        assert_eq!(
            db.rows("SELECT id FROM s.t WHERE n = 1 AND id > 20").await,
            [[Int(21)]]
        );
    });
}

#[test]
fn foreign_keys_hold() {
    run(12, |w| async move {
        let mut db = Db::new(w).await;
        db.define("CREATE KEYSPACE s").await.unwrap();
        db.define("CREATE TABLE s.p (id INT PRIMARY KEY, code TEXT UNIQUE)")
            .await
            .unwrap();
        db.define(
            "CREATE TABLE s.c (id INT PRIMARY KEY, p INT REFERENCES s.p ON DELETE CASCADE, \
             code TEXT, FOREIGN KEY (code) REFERENCES s.p (code) ON DELETE SET NULL ON UPDATE CASCADE)",
        )
        .await
        .unwrap();
        db.define("CREATE TABLE s.g (id INT PRIMARY KEY, c INT REFERENCES s.c (id))")
            .await
            .unwrap();
        db.run("INSERT INTO s.p VALUES (1, 'a'), (2, 'b')")
            .await
            .unwrap();
        db.run("INSERT INTO s.c VALUES (10, 1, 'a'), (11, 1, 'b'), (12, NULL, NULL)")
            .await
            .unwrap();
        let r = db.run("INSERT INTO s.c VALUES (13, 3, NULL)").await;
        assert_eq!(r, Err(DbError::Query(QueryError::Foreign("c".into()))));
        db.run("INSERT INTO s.g VALUES (100, 11)").await.unwrap();
        // Cascades, which a grandchild stops.
        let r = db.run("DELETE FROM s.p WHERE id = 1").await;
        assert_eq!(r, Err(DbError::Query(QueryError::Foreign("g".into()))));
        db.run("DELETE FROM s.g").await.unwrap();
        db.run("UPDATE s.p SET code = 'bb' WHERE id = 2")
            .await
            .unwrap();
        assert_eq!(
            db.rows("SELECT id, code FROM s.c").await,
            [
                [Int(10), Text("a".into())],
                [Int(11), Text("bb".into())],
                [Int(12), Null]
            ]
        );
        db.run("DELETE FROM s.p WHERE id = 1").await.unwrap();
        assert_eq!(db.rows("SELECT id, code FROM s.c").await, [[Int(12), Null]]);
        db.run("INSERT INTO s.c VALUES (14, 2, 'bb')")
            .await
            .unwrap();
        db.run("DELETE FROM s.p WHERE code = 'bb'").await.unwrap();
        assert_eq!(db.rows("SELECT id FROM s.c").await, [[Int(12)]]);
        // A parent and its child in one statement, in either order.
        db.define("CREATE TABLE s.tree (id INT PRIMARY KEY, up INT REFERENCES s.tree)")
            .await
            .unwrap();
        db.run("INSERT INTO s.tree VALUES (2, 1), (1, NULL)")
            .await
            .unwrap();
        let r = db.run("DELETE FROM s.tree WHERE id = 1").await;
        assert_eq!(r, Err(DbError::Query(QueryError::Foreign("tree".into()))));
        db.run("DELETE FROM s.tree").await.unwrap();
        // Tables that are referred to stay.
        let r = db.define("DROP TABLE s.p").await;
        assert_eq!(r, Err(DbError::Query(QueryError::InUse("c".into()))));
        // Sealed tables keep rows apart, which no transaction can check.
        db.define("CREATE TABLE s.sealed (id INT PRIMARY KEY, r TEXT NOT NULL, p INT REFERENCES s.p) SEALED BY (r)")
            .await
            .map(drop)
            .unwrap_err();
    });
}

#[test]
fn tables_change() {
    run(13, |w| async move {
        let mut db = Db::new(w).await;
        db.define("CREATE KEYSPACE IF NOT EXISTS s").await.unwrap();
        db.define("CREATE KEYSPACE IF NOT EXISTS s").await.unwrap();
        db.define("CREATE TABLE s.t (id INT PRIMARY KEY, a INT, b TEXT, CHECK (a > 0))")
            .await
            .unwrap();
        db.run("INSERT INTO s.t VALUES (1, 1, 'x'), (2, 2, 'y')")
            .await
            .unwrap();
        db.define("ALTER TABLE s.t ADD COLUMN c INT NOT NULL DEFAULT 5")
            .await
            .unwrap();
        db.run("INSERT INTO s.t (id, a, b, c) VALUES (3, 3, 'z', 6)")
            .await
            .unwrap();
        assert_eq!(
            db.rows("SELECT id, c FROM s.t").await,
            [[Int(1), Int(5)], [Int(2), Int(5)], [Int(3), Int(6)]]
        );
        let r = db.define("ALTER TABLE s.t ADD COLUMN d INT NOT NULL").await;
        assert_eq!(r, Err(DbError::Query(QueryError::Null("d".into()))));
        // A check uses a; nothing uses b.
        let r = db.define("ALTER TABLE s.t DROP COLUMN a").await;
        assert_eq!(r, Err(DbError::Query(QueryError::InUse("t".into()))));
        db.define("ALTER TABLE s.t DROP COLUMN b").await.unwrap();
        assert_eq!(
            db.rows("SELECT * FROM s.t WHERE id = 1").await,
            [[Int(1), Int(1), Int(5)]]
        );
        db.run("INSERT INTO s.t VALUES (4, 4, 7)").await.unwrap();
        db.define("ALTER TABLE s.t RENAME COLUMN c TO cc")
            .await
            .unwrap();
        db.define("ALTER TABLE s.t ALTER COLUMN cc SET DEFAULT 9")
            .await
            .unwrap();
        db.run("INSERT INTO s.t (id, a) VALUES (5, 5)")
            .await
            .unwrap();
        assert_eq!(
            db.rows("SELECT id, cc FROM s.t WHERE id > 3").await,
            [[Int(4), Int(7)], [Int(5), Int(9)]]
        );
        // Views, which keep what they need.
        db.define("CREATE VIEW s.big (k, v) AS SELECT id, cc FROM s.t WHERE cc > 6")
            .await
            .unwrap();
        assert_eq!(
            db.rows("SELECT k FROM s.big ORDER BY k").await,
            [[Int(4)], [Int(5)]]
        );
        let r = db.define("ALTER TABLE s.t RENAME COLUMN cc TO c").await;
        assert_eq!(r, Err(DbError::Query(QueryError::InUse("big".into()))));
        let r = db.define("ALTER TABLE s.t RENAME TO u").await;
        assert_eq!(r, Err(DbError::Query(QueryError::InUse("big".into()))));
        let r = db.define("DROP KEYSPACE s").await;
        assert_eq!(r, Err(DbError::Query(QueryError::InUse("t".into()))));
        db.define("DROP VIEW s.big").await.unwrap();
        db.define("DROP VIEW IF EXISTS s.big").await.unwrap();
        db.define("ALTER TABLE s.t RENAME TO u").await.unwrap();
        assert_eq!(db.rows("SELECT count(*) FROM s.u").await, [[Int(5)]]);
        db.define("CREATE INDEX by_a ON s.u (a)").await.unwrap();
        db.define("DROP INDEX s.by_a").await.unwrap();
        db.define("DROP INDEX IF EXISTS s.by_a").await.unwrap();
        db.define("CREATE POLICY mine ON s.u USING (a > 1) ADVISORY")
            .await
            .unwrap();
        assert_eq!(db.rows("SELECT count(*) FROM s.u").await, [[Int(4)]]);
        db.define("DROP POLICY mine ON s.u").await.unwrap();
        db.define("DROP TABLE s.u").await.unwrap();
        db.define("DROP TABLE IF EXISTS s.u").await.unwrap();
        db.define("DROP KEYSPACE s").await.unwrap();
    });
}

/// A table with rows can be sealed another way (D-81): its rows move to new
/// partitions, and the old ones are retired.
#[test]
fn tables_are_resealed() {
    run(14, |w| async move {
        let mut db = Db::new(w).await;
        let table = |name: &str| Table {
            keyspace: "s".into(),
            name: name.into(),
        };
        db.define("CREATE KEYSPACE s").await.unwrap();
        db.define(
            "CREATE TABLE s.t (id INT PRIMARY KEY, region TEXT NOT NULL, tier TEXT NOT NULL, \
             v INT) SEALED BY (region)",
        )
        .await
        .unwrap();
        db.define("CREATE INDEX by_v ON s.t (v)").await.unwrap();
        for r in ["eu", "us"] {
            let sql = format!("CREATE PARTITION OF s.t FOR ('{r}')");
            db.define(&sql).await.unwrap();
        }
        db.run("INSERT INTO s.t VALUES (1, 'eu', 'a', 10), (3, 'eu', 'b', 30)")
            .await
            .unwrap();
        db.run("INSERT INTO s.t VALUES (2, 'us', 'b', 20)")
            .await
            .unwrap();
        let old: Vec<_> = db
            .db
            .catalog()
            .table(&table("t"))
            .unwrap()
            .places
            .values()
            .copied()
            .collect();
        // As it is already: nothing to do.
        db.define("SEAL s.t BY (region)").await.unwrap();
        assert!(db.db.catalog().table(&table("t")).unwrap().next.is_none());
        db.define("SEAL s.t BY (tier)").await.unwrap();
        let r = db.run("INSERT INTO s.t VALUES (4, 'eu', 'a', 40)").await;
        assert_eq!(r, Err(DbError::Query(QueryError::Resealing("t".into()))));
        let r = db.define("ALTER TABLE s.t ADD COLUMN w INT").await;
        assert_eq!(r, Err(DbError::Query(QueryError::Resealing("t".into()))));
        let r = db.define("SEAL s.t BY ()").await;
        assert_eq!(r, Err(DbError::Query(QueryError::Resealing("t".into()))));
        let all = "SELECT id FROM s.t ORDER BY id";
        assert_eq!(db.rows(all).await, [[Int(1)], [Int(2)], [Int(3)]]);
        // Rows need partitions to go to.
        let r = db.reseal("t").await;
        assert_eq!(r, Err(DbError::NoPlace));
        for tier in ["a", "b"] {
            let sql = format!("CREATE PARTITION OF s.t FOR ('{tier}')");
            db.define(&sql).await.unwrap();
        }
        // Only the reseal says that the rows were moved.
        let s = kontor_ir::Statement::Resealed(table("t"));
        let both = [&db.w.alice, &db.w.bob];
        let r = Box::pin(db.db.define(&db.w.alice, both, &s)).await;
        assert_eq!(r, Err(DbError::Query(QueryError::Shape)));
        db.reseal("t").await.unwrap();
        let t = db.db.catalog().table(&table("t")).unwrap();
        assert!(t.next.is_none());
        assert_eq!(t.schema.sealed, ["tier"]);
        assert_eq!(db.rows(all).await, [[Int(1)], [Int(2)], [Int(3)]]);
        assert_eq!(db.rows("SELECT id FROM s.t WHERE v = 20").await, [[Int(2)]]);
        db.run("INSERT INTO s.t VALUES (4, 'eu', 'a', 40)")
            .await
            .unwrap();
        let r = db.run("INSERT INTO s.t VALUES (5, 'eu', 'c', 50)").await;
        assert_eq!(r, Err(DbError::NoPlace));
        // The old partitions are retired, and their keys are gone.
        let dave = &db.w.dave;
        let c = db.db.client(HOME).unwrap();
        for p in &old {
            assert!(c.retired(p.partition));
            let r = c.scan(p.partition, &[], None, None).await;
            assert_eq!(r.err(), Some(KvError::KeyCustody));
            let mut txn = c.begin(p.partition).unwrap();
            txn.put(b"k", b"v");
            let r = c.commit(txn, dave).await;
            assert_eq!(r.err(), Some(KvError::KeyCustody));
        }
        // Rows that would have one key in one partition stay where they are.
        db.define("CREATE TABLE s.d (id INT PRIMARY KEY, r TEXT NOT NULL) SEALED BY (r)")
            .await
            .unwrap();
        for r in ["x", "y"] {
            let sql = format!("CREATE PARTITION OF s.d FOR ('{r}')");
            db.define(&sql).await.unwrap();
            let sql = format!("INSERT INTO s.d VALUES (1, '{r}')");
            db.run(&sql).await.unwrap();
        }
        db.define("SEAL s.d BY ()").await.unwrap();
        let r = db.reseal("d").await;
        assert_eq!(r, Err(DbError::Duplicate));
        // Sealing it as it is calls the reseal off.
        db.define("SEAL s.d BY (r)").await.unwrap();
        db.run("INSERT INTO s.d VALUES (2, 'x')").await.unwrap();
        let both = [&db.w.alice, &db.w.bob];
        let failed = Box::pin(db.db.reseal_all(&db.w.alice, both)).await.unwrap();
        assert!(failed.is_empty());
        assert_eq!(
            db.rows("SELECT id, r FROM s.d ORDER BY r, id").await,
            [
                [Int(1), Text("x".into())],
                [Int(2), Text("x".into())],
                [Int(1), Text("y".into())]
            ]
        );
        // Back to one partition, the keyspace's.
        db.define("SEAL s.t BY ()").await.unwrap();
        db.reseal("t").await.unwrap();
        assert_eq!(db.rows(all).await, [[Int(1)], [Int(2)], [Int(3)], [Int(4)]]);
        db.run("INSERT INTO s.t VALUES (5, 'eu', 'c', 50)")
            .await
            .unwrap();
        // By a data subject, in the place it is.
        db.define("SEAL s.t BY SUBJECT (tier)").await.unwrap();
        db.reseal("t").await.unwrap();
        let alice = &db.w.alice;
        let c = db.db.client(HOME).unwrap();
        c.grant_shred(alice, alice.id()).await.unwrap();
        let n = Box::pin(db.db.forget(alice, "s.t", &Text("a".into())))
            .await
            .unwrap();
        assert_eq!(n, 1);
        assert_eq!(db.rows(all).await, [[Int(2)], [Int(3)], [Int(5)]]);
    });
}

/// A time series that keeps its rows for a while forgets the chunks that
/// are wholly older, with their index entries, and shreds them.
#[test]
fn time_series_forget_old_chunks() {
    run(17, |w| async move {
        let mut db = Db::new(w).await;
        db.define("CREATE KEYSPACE s").await.unwrap();
        for bad in [
            // The time is the first column of the key.
            "CREATE TABLE s.x (dev TEXT, at TIMESTAMP, PRIMARY KEY (dev, at)) TIME SERIES (at) EVERY INTERVAL '1 day'",
            "CREATE TABLE s.x (at TIMESTAMP PRIMARY KEY) TIME SERIES (at) EVERY INTERVAL '1 month'",
            "CREATE TABLE s.x (at TIMESTAMP PRIMARY KEY) TIME SERIES (at) EVERY 5",
            "CREATE TABLE s.x (at INT PRIMARY KEY) TIME SERIES (at) EVERY 5 KEEP INTERVAL '1 day'",
            "CREATE TABLE s.x (at TIMESTAMP PRIMARY KEY, who TEXT NOT NULL) SEALED BY SUBJECT (who) TIME SERIES (at) EVERY INTERVAL '1 day' KEEP INTERVAL '2 days'",
        ] {
            assert!(db.define(bad).await.is_err(), "{bad}");
        }
        db.define(
            "CREATE TABLE s.m (at TIMESTAMP, dev TEXT, v INT, PRIMARY KEY (at, dev)) \
             TIME SERIES (at) EVERY INTERVAL '1 day' KEEP INTERVAL '2 days'",
        )
        .await
        .unwrap();
        db.define("CREATE INDEX m_dev ON s.m (dev)").await.unwrap();
        // Nothing may refer to rows that go by themselves.
        let refers = "CREATE TABLE s.r (id INT PRIMARY KEY, at TIMESTAMP, dev TEXT, \
                      FOREIGN KEY (at, dev) REFERENCES s.m)";
        assert!(db.define(refers).await.is_err());
        // The nodes' clocks start 8 hours into a day, and the test takes
        // far less than the hours between its rows and the chunks' ends.
        let now: i64 = 1_800_000_000_000 * 1000;
        const HOUR: i64 = 3_600_000_000;
        let hours = [-110, -86, -60, -40, -12, 10];
        let insert = kontor_sql::parse("INSERT INTO s.m VALUES ($1, $2, $3)").unwrap();
        for (i, h) in hours.iter().enumerate() {
            let at = Value::Timestamp(now + h * HOUR);
            let dev = Text(if i % 2 == 0 { "a" } else { "b" }.into());
            let params = [at, dev, Int(i64::try_from(i).unwrap())];
            Box::pin(db.db.run(&db.w.dave, &insert, &params))
                .await
                .unwrap();
        }
        let table = Table {
            keyspace: "s".into(),
            name: "m".into(),
        };
        let p = db
            .db
            .catalog()
            .table(&table)
            .unwrap()
            .place(&[])
            .unwrap()
            .partition;
        let (then, before, after) = {
            let both = [&db.w.alice, &db.w.bob];
            let alice = &db.w.alice;
            let c = db.db.client(HOME).unwrap();
            c.grant_shred(alice, alice.id()).await.unwrap();
            let then = c.head(p).unwrap();
            let before = c.scan(p, &[], None, Some(then)).await.unwrap().len();
            // Old chunks in pages are forgotten as well.
            Box::pin(db.db.compress(alice)).await.unwrap();
            let info = db.db.catalog().table(&table).unwrap().clone();
            let c = db.db.client(HOME).unwrap();
            let pages = c.scan(p, &[], None, None).await.unwrap();
            let pages = pages.iter().filter(|(k, _)| {
                kontor_query::page::chunk_of(&info, k).is_some_and(|(_, page)| page)
            });
            // Each closed chunk's row is in a page.
            assert_eq!(pages.count(), 5);
            Box::pin(db.db.forget_history(alice)).await.unwrap();
            let c = db.db.client(HOME).unwrap();
            c.rebuild_all(both, 0).await.unwrap();
            c.complete_shreds(alice, p).await.unwrap();
            let after = c.scan(p, &[], None, Some(then)).await.unwrap().len();
            (then, before, after)
        };
        let _ = then;
        // Kept: what is in a chunk that ends after two days ago.
        const DAY: i64 = 24 * HOUR;
        let until = (now - 2 * DAY).div_euclid(DAY) * DAY;
        let kept: Vec<i64> = hours
            .iter()
            .enumerate()
            .filter(|(_, h)| now + *h * HOUR >= until)
            .map(|(i, _)| i64::try_from(i).unwrap())
            .collect();
        assert!(kept.len() < hours.len() && !kept.is_empty(), "{kept:?}");
        let rows = db.rows("SELECT v FROM s.m ORDER BY v").await;
        let want: Vec<Vec<Value>> = kept.iter().map(|v| vec![Int(*v)]).collect();
        assert_eq!(rows, want);
        // The index forgot them too.
        let a = db
            .rows("SELECT v FROM s.m WHERE dev = 'a' ORDER BY v")
            .await;
        let want: Vec<Vec<Value>> = kept
            .iter()
            .filter(|v| *v % 2 == 0)
            .map(|v| vec![Int(*v)])
            .collect();
        assert_eq!(a, want);
        // What the old version had is shredded: rows and index entries.
        let gone = 2 * (hours.len() - kept.len());
        assert_eq!(after, before - gone, "{before} {after}");
        // Forgetting again changes nothing.
        Box::pin(db.db.forget_history(&db.w.alice)).await.unwrap();
        assert_eq!(
            db.rows("SELECT v FROM s.m ORDER BY v").await.len(),
            kept.len()
        );
    });
}

/// Closed chunks of a time series pack into compressed column pages, which
/// reads, indexes, keys and writes see through.
#[test]
fn time_series_chunks_compress() {
    run(19, |w| async move {
        let mut db = Db::new(w).await;
        db.define("CREATE KEYSPACE s").await.unwrap();
        db.define(
            "CREATE TABLE s.m (at TIMESTAMP, dev TEXT, v INT, f DOUBLE PRECISION, PRIMARY KEY (at, dev)) \
             TIME SERIES (at) EVERY INTERVAL '1 hour'",
        )
        .await
        .unwrap();
        db.define("CREATE INDEX m_v ON s.m (v)").await.unwrap();
        // The nodes' clocks start 8 hours into a day.
        let now: i64 = 1_800_000_000_000 * 1000;
        const MINUTE: i64 = 60_000_000;
        let insert = kontor_sql::parse("INSERT INTO s.m VALUES ($1, $2, $3, $4)").unwrap();
        let mut want = Vec::new();
        // Five hours before now, one row a minute for each of two devices,
        // and a few in the open chunk.
        for m in (-300..0).chain(0..3) {
            for (d, dev) in ["a", "b"].iter().enumerate() {
                let at = now + m * MINUTE;
                let v = m * 2 + i64::try_from(d).unwrap();
                let f = 20.0 + f64::from(i32::try_from(m % 7).unwrap()) / 4.0;
                let params = [
                    Value::Timestamp(at),
                    Text((*dev).into()),
                    Int(v),
                    Value::Float(kontor_ir::Float::new(f)),
                ];
                Box::pin(db.db.run(&db.w.dave, &insert, &params))
                    .await
                    .unwrap();
                want.push(vec![Int(v)]);
            }
        }
        let table = Table {
            keyspace: "s".into(),
            name: "m".into(),
        };
        let p = db
            .db
            .catalog()
            .table(&table)
            .unwrap()
            .place(&[])
            .unwrap()
            .partition;
        let size = |rows: &[(Vec<u8>, kontor_client::Value)]| -> usize {
            rows.iter()
                .map(|(k, v)| {
                    k.len()
                        + match v {
                            kontor_client::Value::Bytes(b) => b.len(),
                            kontor_client::Value::Counter(_) => 8,
                        }
                })
                .sum()
        };
        let c = db.db.client(HOME).unwrap();
        let before = c.scan(p, &[], None, None).await.unwrap();
        Box::pin(db.db.compress(&db.w.alice)).await.unwrap();
        let c = db.db.client(HOME).unwrap();
        let after = c.scan(p, &[], None, None).await.unwrap();
        // Index entries stay; 600 rows become a few pages.
        assert!(
            after.len() < before.len() - 590,
            "{} {}",
            before.len(),
            after.len()
        );
        assert!(
            size(&after) * 10 < size(&before) * 7,
            "{} {}",
            size(&before),
            size(&after)
        );
        // Compressing again changes nothing.
        Box::pin(db.db.compress(&db.w.alice)).await.unwrap();
        let c = db.db.client(HOME).unwrap();
        assert_eq!(c.scan(p, &[], None, None).await.unwrap().len(), after.len());

        want.sort();
        let all = db.rows("SELECT v FROM s.m ORDER BY v").await;
        assert_eq!(all, want);
        let t = |m: i64| Value::Timestamp(now + m * MINUTE);
        let select =
            kontor_sql::parse("SELECT v FROM s.m WHERE at >= $1 AND at < $2 ORDER BY v").unwrap();
        // A range inside a chunk, across chunks, and from a chunk's start.
        for (lo, hi) in [
            (-250, -245),
            (-185, -170),
            (-240, -239),
            (-60, 2),
            (-301, -299),
        ] {
            let got = Box::pin(db.db.run(&db.w.dave, &select, &[t(lo), t(hi)]))
                .await
                .unwrap()
                .rows;
            let want: Vec<Vec<Value>> = (lo.max(-300)..hi.min(3))
                .flat_map(|m| [vec![Int(m * 2)], vec![Int(m * 2 + 1)]])
                .collect();
            assert_eq!(got, want, "{lo} {hi}");
        }
        // A key, and an index.
        let point = kontor_sql::parse("SELECT v FROM s.m WHERE at = $1 AND dev = 'b'").unwrap();
        let got = Box::pin(db.db.run(&db.w.dave, &point, &[t(-200)]))
            .await
            .unwrap()
            .rows;
        assert_eq!(got, [[Int(-399)]]);
        assert_eq!(
            db.rows("SELECT dev FROM s.m WHERE v = -500").await,
            [[Text("a".into())]]
        );
        // A key that is in a page is taken.
        let dup = Box::pin(db.db.run(
            &db.w.dave,
            &insert,
            &[t(-200), Text("b".into()), Int(0), Null],
        ))
        .await;
        assert_eq!(dup.map(|_| ()), Err(DbError::Duplicate));
        // Changes to rows in pages.
        db.run("UPDATE s.m SET v = v + 10000 WHERE v < -580")
            .await
            .unwrap();
        db.run("DELETE FROM s.m WHERE v >= -100 AND v < -90")
            .await
            .unwrap();
        let ins = Box::pin(db.db.run(
            &db.w.dave,
            &insert,
            &[
                Value::Timestamp(now - 299 * MINUTE + 1),
                Text("c".into()),
                Int(7777),
                Null,
            ],
        ))
        .await;
        ins.unwrap();
        let mut want: Vec<Vec<Value>> = want
            .into_iter()
            .filter_map(|r| match r.first().cloned().unwrap() {
                Int(v) if v < -580 => Some(vec![Int(v + 10000)]),
                Int(v) if (-100..-90).contains(&v) => None,
                _ => Some(r),
            })
            .collect();
        want.push(vec![Int(7777)]);
        want.sort();
        assert_eq!(db.rows("SELECT v FROM s.m ORDER BY v").await, want);
        assert_eq!(db.rows("SELECT v FROM s.m WHERE v = -95").await.len(), 0);
        assert_eq!(
            db.rows("SELECT v FROM s.m WHERE v = 9401").await,
            [[Int(9401)]]
        );
        // Packing again keeps them.
        Box::pin(db.db.compress(&db.w.alice)).await.unwrap();
        assert_eq!(db.rows("SELECT v FROM s.m ORDER BY v").await, want);
        let n = db.rows("SELECT count(*) FROM s.m WHERE v > 9000").await;
        assert_eq!(n, [[Int(20)]]);
    });
}

fn table_named(name: &str) -> Table {
    Table {
        keyspace: "s".into(),
        name: name.into(),
    }
}

/// A time series of 60 rows, its closed chunks in pages.
async fn compressed(db: &mut Db) {
    db.define("CREATE KEYSPACE s").await.unwrap();
    db.define(
        "CREATE TABLE s.m (at INT, dev TEXT NOT NULL, v INT, PRIMARY KEY (at, dev)) \
         TIME SERIES (at) EVERY 10",
    )
    .await
    .unwrap();
    for at in 0..30 {
        for dev in ["a", "b"] {
            db.run(&format!("INSERT INTO s.m VALUES ({at}, '{dev}', {at})"))
                .await
                .unwrap();
        }
    }
    Box::pin(db.db.compress(&db.w.alice)).await.unwrap();
    let info = db.db.catalog().table(&table_named("m")).unwrap().clone();
    let p = info.place(&[]).unwrap().partition;
    let c = db.db.client(HOME).unwrap();
    let all = c.scan(p, &[], None, None).await.unwrap();
    let pages = all
        .iter()
        .filter(|(k, _)| kontor_query::page::chunk_of(&info, k).is_some_and(|(_, p)| p))
        .count();
    assert!(pages >= 2, "pages {pages}");
}

/// Resealing a compressed time series to partitions of its own clears its
/// pages from the partition it shared, with their rows' index entries.
#[test]
fn compressed_series_reseals_elsewhere() {
    run(31, |w| async move {
        let mut db = Db::new(w).await;
        compressed(&mut db).await;
        db.define("CREATE INDEX m_v ON s.m (v)").await.unwrap();
        let info = db.db.catalog().table(&table_named("m")).unwrap().clone();
        let before = info.place(&[]).unwrap().partition;
        db.define("SEAL s.m BY (dev)").await.unwrap();
        for d in ["a", "b"] {
            db.define(&format!("CREATE PARTITION OF s.m FOR ('{d}')"))
                .await
                .unwrap();
        }
        assert_eq!(db.reseal("m").await, Ok(()));
        assert_eq!(db.rows("SELECT count(*) FROM s.m").await, [[Int(60)]]);
        assert_eq!(
            db.rows("SELECT count(*) FROM s.m WHERE v = 3").await,
            [[Int(2)]]
        );
        // Nothing of the table is left where it was.
        let mut prefixes = vec![kontor_query::key(&info, [])];
        prefixes.extend(info.indexes.iter().map(|ix| ix.id.to_be_bytes().to_vec()));
        assert_eq!(prefixes.len(), 2);
        let c = db.db.client(HOME).unwrap();
        let left = c.scan(before, &[], None, None).await.unwrap();
        let left = left
            .iter()
            .filter(|(k, _)| prefixes.iter().any(|p| k.starts_with(p)));
        assert_eq!(left.count(), 0);
    });
}

/// Resealing a compressed time series by subject in place seals its rows
/// for their subjects, pages and all, so forgetting one forgets them all.
#[test]
fn forgotten_subject_stays_gone_after_compress() {
    run(32, |w| async move {
        let mut db = Db::new(w).await;
        compressed(&mut db).await;
        db.define("SEAL s.m BY SUBJECT (dev)").await.unwrap();
        db.reseal("m").await.unwrap();
        let alice = &db.w.alice;
        let c = db.db.client(HOME).unwrap();
        c.grant_shred(alice, alice.id()).await.unwrap();
        let n = Box::pin(db.db.forget(alice, "s.m", &Text("a".into())))
            .await
            .unwrap();
        assert_eq!(n, 1);
        let left = db.rows("SELECT count(*) FROM s.m WHERE dev = 'a'").await;
        assert_eq!(left, [[Int(0)]]);
        let left = db.rows("SELECT count(*) FROM s.m WHERE dev = 'b'").await;
        assert_eq!(left, [[Int(30)]]);
    });
}

/// A DATE time series is in chunks of whole days.
#[test]
fn date_chunks_are_whole_days() {
    run(33, |w| async move {
        let mut db = Db::new(w).await;
        db.define("CREATE KEYSPACE s").await.unwrap();
        let r = db
            .define(
                "CREATE TABLE s.d (at DATE, dev TEXT, v INT, PRIMARY KEY (at, dev)) \
                 TIME SERIES (at) EVERY INTERVAL '36 hours' KEEP INTERVAL '2 days'",
            )
            .await;
        assert!(r.is_err(), "{r:?}");
        db.define(
            "CREATE TABLE s.d (at DATE, dev TEXT, v INT, PRIMARY KEY (at, dev)) \
             TIME SERIES (at) EVERY INTERVAL '2 days' KEEP INTERVAL '2 days'",
        )
        .await
        .unwrap();
    });
}

type Holds = fn(i64, i64) -> bool;
type DevHolds = fn(&str) -> bool;

/// Ranges over compressed chunks of several widths, with negative times,
/// read what they would without pages.
#[test]
fn compressed_ranges_match() {
    run(34, |w| async move {
        let mut db = Db::new(w).await;
        db.define("CREATE KEYSPACE s").await.unwrap();
        for (name, every) in [("p", 10), ("p1", 1), ("p7", 7)] {
            db.define(&format!(
                "CREATE TABLE s.{name} (at SMALLINT, dev TEXT NOT NULL, v INT, \
                 PRIMARY KEY (at, dev)) TIME SERIES (at) EVERY {every}"
            ))
            .await
            .unwrap();
            for at in -25..25 {
                for dev in ["a", "b", "c"] {
                    db.run(&format!(
                        "INSERT INTO s.{name} VALUES ({at}, '{dev}', {at})"
                    ))
                    .await
                    .unwrap();
                }
            }
        }
        Box::pin(db.db.compress(&db.w.alice)).await.unwrap();
        let mut bad = Vec::new();
        let ops: [(&str, Holds); 5] = [
            ("=", |a, x| a == x),
            ("<", |a, x| a < x),
            ("<=", |a, x| a <= x),
            (">", |a, x| a > x),
            (">=", |a, x| a >= x),
        ];
        let devs: [(&str, DevHolds); 3] = [
            ("", |_| true),
            (" AND dev = 'b'", |d| d == "b"),
            (" AND dev > 'a'", |d| d > "a"),
        ];
        for name in ["p", "p1", "p7"] {
            for x in [-25i64, -21, -20, -19, -10, -9, -1, 0, 1, 9, 10, 11, 20, 24] {
                for (op, holds) in &ops {
                    for (extra, dev_holds) in &devs {
                        let sql = format!(
                            "SELECT at, dev FROM s.{name} WHERE at {op} {x}{extra} ORDER BY at, dev"
                        );
                        let got = db.rows(&sql).await;
                        let mut want = Vec::new();
                        for at in -25i64..25 {
                            for dev in ["a", "b", "c"] {
                                if holds(at, x) && dev_holds(dev) {
                                    want.push(vec![Int(at), Text(dev.into())]);
                                }
                            }
                        }
                        if got != want {
                            bad.push(sql);
                        }
                    }
                }
            }
        }
        assert!(bad.is_empty(), "{bad:?}");
    });
}

/// A vector of `n` numbers from -1 to 1, from a seed.
fn vector_of(seed: u64, n: usize) -> Vec<f32> {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15).wrapping_add(1);
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let unit = u16::try_from(x >> 48).unwrap();
            f32::from(unit) / 32768.0 - 1.0
        })
        .collect()
}

fn vector_text(v: &[f32]) -> String {
    let items: Vec<String> = v.iter().map(ToString::to_string).collect();
    format!("[{}]", items.join(","))
}

/// The plan's scan finds candidates through a vector index.
fn finds_near(db: &Db, sql: &str) -> bool {
    let s = kontor_sql::parse(sql).unwrap();
    let plan = Plan::new(db.db.catalog(), &s, &[], &[]).unwrap();
    plan.scans.iter().any(|s| s.near.is_some())
}

/// An HNSW index finds nearly all of the nearest rows, as an exact search
/// does, as rows come, change and go, for each metric.
#[test]
fn vector_index_recall() {
    run(35, |w| async move {
        let mut db = Db::new(w).await;
        db.define("CREATE KEYSPACE s").await.unwrap();
        let metrics = [
            ("vector_l2_ops", "<->", kontor_ir::Op::L2Distance),
            ("vector_cosine_ops", "<=>", kontor_ir::Op::CosineDistance),
            ("vector_ip_ops", "<#>", kontor_ir::Op::NegativeInnerProduct),
            ("vector_l1_ops", "<+>", kontor_ir::Op::L1Distance),
        ];
        let dims = 8;
        for (i, (class, op, measure)) in metrics.iter().enumerate() {
            let name = format!("e{i}");
            db.define(&format!(
                "CREATE TABLE s.{name} (id INT PRIMARY KEY, v VECTOR({dims}) NOT NULL, w VECTOR({dims}))"
            ))
            .await
            .unwrap();
            let insert =
                kontor_sql::parse(&format!("INSERT INTO s.{name} VALUES ($1, $2, $2)")).unwrap();
            let mut rows: BTreeMap<i64, Vec<f32>> = BTreeMap::new();
            let add = async |db: &mut Db, id: i64, v: Vec<f32>| {
                let params = [Int(id), Text(vector_text(&v))];
                Box::pin(db.db.run(&db.w.dave, &insert, &params))
                    .await
                    .unwrap();
                v
            };
            // Half before the index, which fills it, and half after.
            for id in 0..80 {
                let v = vector_of(u64::try_from(id).unwrap(), dims);
                rows.insert(id, add(&mut db, id, v).await);
            }
            db.define(&format!(
                "CREATE INDEX {name}_v ON s.{name} USING hnsw (v {class}) WITH (m = 8, ef_construction = 32)"
            ))
            .await
            .unwrap();
            for id in 80..160 {
                let v = vector_of(u64::try_from(id).unwrap(), dims);
                rows.insert(id, add(&mut db, id, v).await);
            }
            db.run(&format!("DELETE FROM s.{name} WHERE id % 7 = 3"))
                .await
                .unwrap();
            rows.retain(|id, _| id % 7 != 3);
            for id in (0..160).filter(|id| id % 11 == 5 && id % 7 != 3) {
                let v = vector_of(u64::try_from(id).unwrap() + 1000, dims);
                let params = [Text(vector_text(&v)), Int(id)];
                let update =
                    kontor_sql::parse(&format!("UPDATE s.{name} SET v = $1 WHERE id = $2"))
                        .unwrap();
                Box::pin(db.db.run(&db.w.dave, &update, &params))
                    .await
                    .unwrap();
                rows.insert(id, v);
            }
            let (mut hits, mut wanted) = (0usize, 0usize);
            for q in 0..20u64 {
                let q = vector_of(q + 5000, dims);
                let sql = format!(
                    "SELECT id FROM s.{name} ORDER BY v {op} '{}' LIMIT 10",
                    vector_text(&q)
                );
                assert!(finds_near(&db, &sql), "{sql}");
                let got: BTreeSet<i64> = db
                    .rows(&sql)
                    .await
                    .into_iter()
                    .map(|r| match r.first() {
                        Some(Int(id)) => *id,
                        other => panic!("{other:?}"),
                    })
                    .collect();
                let mut exact: Vec<(f64, i64)> = rows
                    .iter()
                    .map(|(id, v)| (kontor_query::measure(*measure, &q, v).unwrap(), *id))
                    .collect();
                exact.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
                let best: Vec<i64> = exact.iter().take(10).map(|(_, id)| *id).collect();
                hits += best.iter().filter(|id| got.contains(id)).count();
                wanted += best.len();
            }
            let recall =
                f64::from(u32::try_from(hits).unwrap()) / f64::from(u32::try_from(wanted).unwrap());
            assert!(recall >= 0.9, "{class}: recall {recall}");
            // Nulls come first unless they cannot be there, so an index of
            // a nullable column needs NULLS LAST; and only its own metric.
            let q = vector_text(&vector_of(1, dims));
            assert!(!finds_near(
                &db,
                &format!("SELECT id FROM s.{name} ORDER BY w {op} '{q}' LIMIT 3")
            ));
            let other = if *op == "<->" { "<+>" } else { "<->" };
            assert!(!finds_near(
                &db,
                &format!("SELECT id FROM s.{name} ORDER BY v {other} '{q}' LIMIT 3")
            ));
            assert!(!finds_near(
                &db,
                &format!("SELECT id FROM s.{name} ORDER BY v {op} '{q}'")
            ));
        }
    });
}

/// What vector indexes refuse.
#[test]
fn vector_index_limits() {
    run(36, |w| async move {
        let mut db = Db::new(w).await;
        db.define("CREATE KEYSPACE s").await.unwrap();
        db.define("CREATE TABLE s.a (id INT PRIMARY KEY, v VECTOR(3), u VECTOR, d TEXT NOT NULL)")
            .await
            .unwrap();
        db.define("CREATE TABLE s.p (id INT PRIMARY KEY, who TEXT NOT NULL, v VECTOR(3)) SEALED BY SUBJECT (who)")
            .await
            .unwrap();
        for bad in [
            // No dimensions, not a vector, a subject's table.
            "CREATE INDEX x ON s.a USING hnsw (u vector_l2_ops)",
            "CREATE INDEX x ON s.a USING hnsw (d vector_l2_ops)",
            "CREATE INDEX x ON s.p USING hnsw (v vector_l2_ops)",
        ] {
            assert!(db.define(bad).await.is_err(), "{bad}");
        }
        for bad in [
            "CREATE INDEX x ON s.a USING hnsw (v vector_l2_ops) WITH (m = 1)",
            "CREATE INDEX x ON s.a USING hnsw (v vector_l2_ops) WITH (m = 40, ef_construction = 64)",
            "CREATE INDEX x ON s.a USING hnsw (v text_ops)",
            "CREATE UNIQUE INDEX x ON s.a USING hnsw (v vector_l2_ops)",
        ] {
            assert!(kontor_sql::parse(bad).is_err(), "{bad}");
        }
        db.define("CREATE INDEX a_v ON s.a USING hnsw (v vector_cosine_ops)")
            .await
            .unwrap();
        assert!(db.define("ALTER TABLE s.a DROP COLUMN v").await.is_err());
        assert!(db.define("SEAL s.a BY (d)").await.is_err());
        db.define("DROP INDEX s.a_v").await.unwrap();
        db.define("ALTER TABLE s.a DROP COLUMN v").await.unwrap();
    });
}

/// A graph keeps finding rows as each goes, its start among them, and
/// starts again when it is empty.
#[test]
fn vector_index_survives_deletes() {
    run(37, |w| async move {
        let mut db = Db::new(w).await;
        db.define("CREATE KEYSPACE s").await.unwrap();
        db.define("CREATE TABLE s.g (id INT PRIMARY KEY, v VECTOR(4) NOT NULL)")
            .await
            .unwrap();
        db.define("CREATE INDEX g_v ON s.g USING hnsw (v vector_l2_ops) WITH (m = 2, ef_construction = 4)")
            .await
            .unwrap();
        let insert = kontor_sql::parse("INSERT INTO s.g VALUES ($1, $2)").unwrap();
        for round in 0..2 {
            for id in 0..30 {
                let params = [
                    Int(id),
                    Text(vector_text(&vector_of(u64::try_from(id).unwrap(), 4))),
                ];
                Box::pin(db.db.run(&db.w.dave, &insert, &params))
                    .await
                    .unwrap();
            }
            let q = vector_text(&vector_of(99, 4));
            let sql = format!("SELECT id FROM s.g ORDER BY v <-> '{q}' LIMIT 5");
            for id in 0..30 {
                db.run(&format!("DELETE FROM s.g WHERE id = {id}"))
                    .await
                    .unwrap();
                let left = 29 - id;
                let found = db.rows(&sql).await.len();
                assert_eq!(
                    found,
                    usize::try_from(left.min(5)).unwrap(),
                    "round {round}, after {id}"
                );
            }
        }
    });
}

/// A tiled log in memory, which a witness cosigns after each entry.
struct AnchorLog {
    log: kontor_witness::anchor::TiledLog,
    witness: kontor_witness::Witness<OneHead>,
    seen: u64,
}

#[derive(Default)]
struct OneHead(Option<(u64, kontor_witness::tree::Hash)>);

impl kontor_witness::Heads for OneHead {
    async fn get(
        &self,
        _: &str,
    ) -> Result<Option<(u64, kontor_witness::tree::Hash)>, kontor_caps::IoError> {
        Ok(self.0)
    }

    async fn put(
        &mut self,
        _: &str,
        size: u64,
        root: kontor_witness::tree::Hash,
    ) -> Result<(), kontor_caps::IoError> {
        self.0 = Some((size, root));
        Ok(())
    }
}

impl kontor_witness::tiles::Tiles for AnchorLog {
    async fn fetch(&mut self, path: &str) -> Result<Vec<u8>, kontor_caps::IoError> {
        self.log.serve(path).ok_or(kontor_caps::IoError::OutOfRange)
    }
}

impl kontor_witness::anchor::Anchors for AnchorLog {
    async fn add(&mut self, entry: &[u8]) -> Result<u64, kontor_caps::IoError> {
        let index = self.log.add(entry).ok_or(kontor_caps::IoError::Full)?;
        let request = self.log.request(self.seen).unwrap();
        let answer = self.witness.add_checkpoint(&request, 1_800_000_000).await;
        assert_eq!(answer.status, 200);
        self.seen = self.log.checkpoint().size;
        self.log.cosign(self.seen, &answer.body);
        Ok(index)
    }
}

/// A domain anchors its head in a tiled log; another member checks it
/// against its own log, and a head of another history is caught.
#[test]
fn heads_are_anchored() {
    use kontor_witness::anchor::Signers;
    use kontor_witness::note::{Checkpoint, NoteKey};
    use kontor_witness::tiles::Reader;
    run(38, |w| async move {
        let mut db = Db::new(w).await;
        db.define("CREATE KEYSPACE s").await.unwrap();
        db.define("CREATE TABLE s.t (id INT PRIMARY KEY)")
            .await
            .unwrap();
        db.run("INSERT INTO s.t VALUES (1)").await.unwrap();
        let heads = NoteKey::log("kontor.test/domain", &[3; 32]).unwrap();
        let log_key = NoteKey::log("anchors.test/log", &[4; 32]).unwrap();
        let witness_key = NoteKey::witness("witness.test/w", &[5; 32]).unwrap();
        let (lv, wv) = (log_key.verifier().clone(), witness_key.verifier().clone());
        let log = AnchorLog {
            log: kontor_witness::anchor::TiledLog::new(log_key),
            witness: kontor_witness::Witness::new(
                witness_key,
                vec![lv.clone()],
                OneHead::default(),
            ),
            seen: 0,
        };
        let mut log = Reader::new(log);
        let witnesses = [wv];
        let signers = Signers {
            log: &lv,
            witnesses: &witnesses,
            quorum: 1,
        };
        let c = db.db.client(HOME).unwrap();
        let first = Box::pin(c.anchor(&mut log, &signers, &heads, None))
            .await
            .unwrap();
        db.run("INSERT INTO s.t VALUES (2)").await.unwrap();
        let c = db.db.client(HOME).unwrap();
        let second = Box::pin(c.anchor(&mut log, &signers, &heads, Some(&first.checkpoint)))
            .await
            .unwrap();
        assert_eq!(second.index, 1);
        // The first head, checked against the log as it is now.
        let c = db.db.client(HOME).unwrap();
        let again =
            Box::pin(c.check_anchor(&mut log, &signers, 0, &heads, Some(&second.checkpoint)))
                .await
                .unwrap();
        assert_eq!(again.checkpoint.size, 2);
        // An insider signs a head of another history.
        let forged = Checkpoint {
            origin: "kontor.test/domain".into(),
            size: 1,
            root: [9; 32],
        };
        let index = log.tiles().log.add(forged.sign(&heads).as_bytes()).unwrap();
        let request = log.tiles().log.request(2).unwrap();
        let answer = log
            .tiles()
            .witness
            .add_checkpoint(&request, 1_800_000_000)
            .await;
        log.tiles().log.cosign(3, &answer.body);
        log.tiles().seen = 3;
        let c = db.db.client(HOME).unwrap();
        let r = Box::pin(c.check_anchor(&mut log, &signers, index, &heads, None)).await;
        assert_eq!(r.unwrap_err(), KvError::Fork);
        // The next time this client anchors, it finds that head among those
        // the log took since, though it never asked for it.
        let c = db.db.client(HOME).unwrap();
        let r = Box::pin(c.anchor(&mut log, &signers, &heads, Some(&second.checkpoint))).await;
        assert_eq!(r.unwrap_err(), KvError::Fork);
        // A checkpoint no witness cosigned is not enough.
        let strict = Signers {
            log: &lv,
            witnesses: &[],
            quorum: 1,
        };
        let c = db.db.client(HOME).unwrap();
        let r = Box::pin(c.check_anchor(&mut log, &strict, 0, &heads, None)).await;
        assert_eq!(r.unwrap_err(), KvError::Unauthorized);
    });
}

/// Offline, a statement's writes are queued as one tentative write, with
/// the index entries that go with them; back online, they commit unless
/// what they read changed meanwhile.
#[test]
fn statements_are_queued_offline() {
    use kontor_kv::offline::{Outcome, WINDOW};
    run(39, |w| async move {
        const NOW: u64 = 1_800_000_000_000;
        let mut db = Db::new(w).await;
        db.define("CREATE KEYSPACE s").await.unwrap();
        db.define("CREATE TABLE s.t (id INT PRIMARY KEY, name TEXT UNIQUE)")
            .await
            .unwrap();
        db.run("INSERT INTO s.t VALUES (1, 'a')").await.unwrap();
        db.db.work_offline(Some(NOW));
        db.run("INSERT INTO s.t VALUES (2, 'b'), (3, 'c')")
            .await
            .unwrap();
        db.run("INSERT INTO s.t VALUES (4, 'd')").await.unwrap();
        // A tentative write is not read until it commits.
        assert_eq!(db.rows("SELECT id FROM s.t").await.len(), 1);
        // A unique name is checked against what the device saw.
        let r = db.run("INSERT INTO s.t VALUES (5, 'a')").await;
        assert!(r.is_err());
        assert_eq!(db.db.client(HOME).unwrap().tentative().count(), 2);

        // Meanwhile another device takes the name 'd'.
        db.db.work_offline(None);
        db.run("INSERT INTO s.t VALUES (9, 'd')").await.unwrap();
        let dave = &db.w.dave;
        let c = db.db.client(HOME).unwrap();
        let report = Box::pin(c.submit_tentative(dave, NOW, WINDOW)).await;
        assert!(report.stopped.is_none());
        assert!(matches!(
            report.settled.as_slice(),
            [
                (_, Outcome::Committed(_)),
                (_, Outcome::Aborted(KvError::Conflict))
            ]
        ));
        let ids: Vec<Vec<Value>> = db.rows("SELECT id FROM s.t ORDER BY id").await;
        let ids: Vec<i64> = ids
            .iter()
            .map(|r| match r[..] {
                [Value::Int(n)] => n,
                _ => panic!("{r:?}"),
            })
            .collect();
        assert_eq!(ids, [1, 2, 3, 9]);
        let r = db.rows("SELECT id FROM s.t WHERE name = 'd'").await;
        assert_eq!(r, [[Value::Int(9)]]);
    });
}
