//! SQL over encrypted partitions (spec doc 05).

#![expect(
    clippy::unwrap_used,
    reason = "test-only crate: a panic is a test failure (D-76)"
)]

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
