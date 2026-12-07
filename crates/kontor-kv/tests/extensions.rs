//! Extensions (spec doc 05 §4, D-34, D-35, D-39): WebAssembly functions in
//! queries and indexes, and triggers, that run once admins approve them.

#![expect(
    clippy::unwrap_used,
    reason = "test-only crate: a panic is a test failure (D-76)"
)]

extern crate alloc;

use alloc::rc::Rc;
use core::cell::RefCell;
use core::future::Future;
use core::pin::Pin;

use kontor_client::database::{Database, DbError};
use kontor_client::extension::{Fetch, sign_extension};
use kontor_client::keytree::Custody;
use kontor_client::{Client, Signer};
use kontor_crypto::{V1Chacha, sig};
use kontor_ir::Value::{Int, Null, Text};
use kontor_ir::{Capabilities, Extension, Ir as _, Node, Statement, Table, Value};
use kontor_kv::KvError;
use kontor_kv::control::Role;
use kontor_kv::domain::Policy;
use kontor_log::store::Store;
use kontor_node::Node as StorageNode;
use kontor_query::QueryError;
use kontor_sim::{ClockFaults, DiskFaults, Sim, SimBlockStore, SimEntropy, SimRng, SimWallClock};
use kontor_types::{DomainId, PageSize};

type S = V1Chacha;
type N = StorageNode<S, SimBlockStore, SimWallClock>;

const SIZE: PageSize = PageSize::MIN;
const HOME: DomainId = DomainId::from_bytes([1; 16]);

struct Db {
    db: Database<S, N, SimBlockStore, SimEntropy>,
    alice: Signer<S>,
    bob: Signer<S>,
    dave: Signer<S>,
    entropy: SimEntropy,
}

fn run<Fut: Future<Output = ()> + 'static>(seed: u64, f: impl FnOnce(Db) -> Fut + 'static) {
    let mut sim = Sim::new(seed);
    let mut e = sim.entropy();
    let mut signer = || Signer::new(sig::generate::<S, _>(&mut e).unwrap());
    let (alice, bob, dave) = (signer(), signer(), signer());
    let disk = sim.disk(SIZE, 64, DiskFaults::NONE).store();
    let rng = SimRng::from_seed(1);
    let clock = SimWallClock::new(sim.clock(), 1_800_000_000_000, ClockFaults::NONE, rng);
    let home = sim.disk(SIZE, 64, DiskFaults::NONE).store();
    let (entropy, test) = (sim.entropy(), sim.entropy());
    let go = async move {
        let store = Store::new(vec![disk], SIZE).unwrap();
        let mut c = Client::create(
            StorageNode::new(store, vec![clock]),
            vec![home],
            entropy,
            Custody::new(),
            HOME,
            &[&alice, &bob],
            2,
        )
        .await
        .unwrap();
        c.add_principal(&alice, dave.verifying_key(), Role::Member)
            .await
            .unwrap();
        c.set_policy(&alice, Policy::default()).await.unwrap();
        let db = Db {
            db: Database::new(c).unwrap(),
            alice,
            bob,
            dave,
            entropy: test,
        };
        f(db).await;
    };
    sim.run(Box::pin(go)).unwrap().completed().unwrap();
}

impl Db {
    async fn define(&mut self, sql: &str) -> Result<(), DbError> {
        self.define_ir(&kontor_sql::parse(sql).unwrap()).await
    }

    async fn define_ir(&mut self, s: &Statement) -> Result<(), DbError> {
        let both = [&self.alice, &self.bob];
        Box::pin(self.db.define(&self.alice, both, s)).await
    }

    async fn run(&mut self, sql: &str) -> Result<Vec<Vec<Value>>, DbError> {
        let s = kontor_sql::parse(sql).unwrap();
        Ok(Box::pin(self.db.run(&self.dave, &s, &[])).await?.rows)
    }

    /// Adds an extension that `dave` wrote.
    async fn extension(&mut self, name: &str, wat: &str, may: Capabilities) -> Extension {
        let module = wat::parse_str(wat).unwrap();
        let name = Table {
            keyspace: "s".into(),
            name: name.into(),
        };
        let e = sign_extension(&self.dave, name, module, may, &mut self.entropy).unwrap();
        self.define_ir(&Statement::CreateExtension(e.clone()))
            .await
            .unwrap();
        e
    }

    /// Has both admins approve it.
    async fn approve(&mut self, e: &Extension) {
        for admin in [&self.alice, &self.bob] {
            let c = self.db.client(HOME).unwrap();
            c.approve_extension(admin, e).await.unwrap();
        }
    }
}

fn denied(r: Result<Vec<Vec<Value>>, DbError>) -> bool {
    matches!(r, Err(DbError::Query(QueryError::Extension(_))))
}

/// Bytes as a WAT string.
fn quoted(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("\\{b:02x}")).collect()
}

const ALLOC: &str = r#"
  (memory (export "memory") 1)
  (global $next (mut i32) (i32.const 8192))
  (func (export "kontor_alloc") (param i32) (result i32)
    (local $at i32)
    global.get $next
    local.set $at
    global.get $next
    local.get 0
    i32.add
    global.set $next
    local.get $at)
"#;

const MATHS: &str = r#"(module
  (memory (export "memory") 1)
  (func (export "kontor_alloc") (param i32) (result i32) i32.const 1024)
  (func (export "double") (param i64) (result i64)
    local.get 0 i32.const 2 i64.extend_i32_u i64.mul)
  ;; The arguments are a list of one value with a one-byte head.
  (func (export "same") (param i32 i32) (result i64)
    local.get 0 i32.const 1 i32.add i64.extend_i32_u i64.const 32 i64.shl
    local.get 1 i32.const 1 i32.sub i64.extend_i32_u
    i64.or)
  (func (export "spin") (param i64) (result i64)
    (loop $l br $l) i64.const 0))"#;

/// A trigger that sends `request` to `kontor.<import>`, traps if it is
/// refused, and gives `result`.
fn trigger(import: &str, request: &[u8], result: &Value) -> String {
    let result = result.node().encode();
    format!(
        r#"(module
          (import "kontor" "{import}" (func $ask (param i32 i32) (result i32)))
          {ALLOC}
          (data (i32.const 0) "{}")
          (data (i32.const 4000) "{}")
          (func (export "go") (param i32 i32) (result i64)
            i32.const 0 i32.const {} call $ask
            i32.const 0 i32.lt_s
            if unreachable end
            i64.const 4000 i64.const 32 i64.shl
            i64.const {} i64.or))"#,
        quoted(request),
        quoted(&result),
        request.len(),
        result.len()
    )
}

fn statement(sql: &str) -> Vec<u8> {
    let s = kontor_sql::parse(sql).unwrap();
    Node::List(vec![s.node(), Node::List(Vec::new())]).encode()
}

fn may(read: &[&str], write: &[&str], net: &[&str]) -> Capabilities {
    let all = |l: &[&str]| l.iter().map(|s| (*s).into()).collect();
    Capabilities {
        read: all(read),
        write: all(write),
        net: all(net),
    }
}

#[test]
fn functions_run_once_approved() {
    run(1, |mut db| async move {
        db.define("CREATE KEYSPACE s").await.unwrap();
        db.define("CREATE TABLE s.t (id INT PRIMARY KEY, n INT, name TEXT)")
            .await
            .unwrap();
        db.run("INSERT INTO s.t VALUES (1, 10, 'ann'), (2, NULL, 'bo')")
            .await
            .unwrap();
        let maths = db.extension("maths", MATHS, Capabilities::default()).await;
        db.define("CREATE FUNCTION s.double(INT) RETURNS INT LANGUAGE WASM AS s.maths")
            .await
            .unwrap();
        db.define("CREATE FUNCTION s.same(TEXT) RETURNS TEXT LANGUAGE WASM AS s.maths")
            .await
            .unwrap();
        let q = "SELECT s.double(n), s.same(name) FROM s.t";
        assert!(denied(db.run(q).await));
        // One admin is not enough: re-certification needs two.
        let c = db.db.client(HOME).unwrap();
        c.approve_extension(&db.alice, &maths).await.unwrap();
        let again = c.approve_extension(&db.alice, &maths).await;
        assert_eq!(again, Err(KvError::Exists));
        assert!(denied(db.run(q).await));
        let c = db.db.client(HOME).unwrap();
        c.approve_extension(&db.bob, &maths).await.unwrap();
        let rows = db.run(q).await.unwrap();
        assert_eq!(
            rows,
            [[Int(20), Text("ann".into())], [Null, Text("bo".into())]]
        );
        // In a filter and in an index.
        let rows = db.run("SELECT id FROM s.t WHERE s.double(n) = 20").await;
        assert_eq!(rows.unwrap(), [[Int(1)]]);
        db.define("CREATE INDEX twice ON s.t (s.double(n))")
            .await
            .unwrap();
        db.run("INSERT INTO s.t VALUES (3, 7, 'cy')").await.unwrap();
        let rows = db.run("SELECT id FROM s.t WHERE s.double(n) = 14").await;
        assert_eq!(rows.unwrap(), [[Int(3)]]);
        // Arity is checked when the statement is planned.
        let wrong = db.run("SELECT s.double(n, n) FROM s.t").await;
        assert_eq!(wrong, Err(DbError::Query(QueryError::Type)));
        // An extension in use stays.
        let drop = db.define("DROP EXTENSION s.maths").await;
        assert!(matches!(drop, Err(DbError::Query(QueryError::InUse(_)))));
        // Withdrawn, it stops, and writes that need it stop too.
        let c = db.db.client(HOME).unwrap();
        c.withdraw_extension(&db.alice, &maths).await.unwrap();
        assert!(denied(db.run(q).await));
        assert!(denied(db.run("INSERT INTO s.t VALUES (4, 1, 'di')").await));
    });
}

#[test]
fn what_admins_approve_is_what_runs() {
    run(2, |mut db| async move {
        db.define("CREATE KEYSPACE s").await.unwrap();
        let mut e = db.extension("maths", MATHS, Capabilities::default()).await;
        // Changed after its author signed it.
        e.module.push(0);
        let c = db.db.client(HOME).unwrap();
        let r = c.approve_extension(&db.alice, &e).await;
        assert_eq!(r, Err(KvError::Unauthorized));
        // A module approved under one name runs under that name only, and
        // with the capabilities approved.
        let mut other = db.extension("other", MATHS, Capabilities::default()).await;
        db.approve(&other).await;
        other.may.write.push("s".into());
        let c = db.db.client(HOME).unwrap();
        assert_eq!(
            c.approve_extension(&db.alice, &other).await,
            Err(KvError::Unauthorized)
        );
        db.define("CREATE FUNCTION s.double(INT) RETURNS INT LANGUAGE WASM AS s.maths")
            .await
            .unwrap();
        db.define("CREATE FUNCTION s.twice(INT) RETURNS INT LANGUAGE WASM AS s.other 'double'")
            .await
            .unwrap();
        assert!(denied(db.run("SELECT s.double(1)").await));
        assert_eq!(db.run("SELECT s.twice(4)").await.unwrap(), [[Int(8)]]);
        // Once dropped, the version admins approved does not come back by
        // one admin's schema change, whatever its signature: an older
        // version could be brought back over a newer one.
        db.define("DROP FUNCTION s.twice").await.unwrap();
        db.define("DROP EXTENSION s.other").await.unwrap();
        other.may.write.clear();
        let r = db
            .define_ir(&Statement::CreateExtension(other.clone()))
            .await;
        assert_eq!(r, Err(DbError::Query(QueryError::Exists("other".into()))));
        let mut forged = other.clone();
        *forged.signature.last_mut().unwrap() ^= 1;
        let r = db.define_ir(&Statement::CreateExtension(forged)).await;
        assert_eq!(r, Err(DbError::Query(QueryError::Exists("other".into()))));
        // What runs is what its author signed: the same extension with
        // another signature has the hash admins approved, and does not run.
        let module = wat::parse_str(MATHS).unwrap();
        let name = Table {
            keyspace: "s".into(),
            name: "third".into(),
        };
        let may = Capabilities::default();
        let third = sign_extension(&db.dave, name, module, may, &mut db.entropy).unwrap();
        db.approve(&third).await;
        let mut forged = third.clone();
        *forged.signature.last_mut().unwrap() ^= 1;
        db.define_ir(&Statement::CreateExtension(forged))
            .await
            .unwrap();
        db.define("CREATE FUNCTION s.thrice(INT) RETURNS INT LANGUAGE WASM AS s.third 'double'")
            .await
            .unwrap();
        assert!(denied(db.run("SELECT s.thrice(4)").await));
        let again = db.extension("again", MATHS, Capabilities::default()).await;
        db.approve(&again).await;
        db.define("CREATE FUNCTION s.twice(INT) RETURNS INT LANGUAGE WASM AS s.again 'double'")
            .await
            .unwrap();
        assert_eq!(db.run("SELECT s.twice(4)").await.unwrap(), [[Int(8)]]);
        // Fuel runs out.
        db.define("CREATE FUNCTION s.spin(INT) RETURNS INT LANGUAGE WASM AS s.again")
            .await
            .unwrap();
        db.db.set_limits(kontor_client::extension::ExtensionLimits {
            fuel: 100_000,
            ..Default::default()
        });
        assert!(denied(db.run("SELECT s.spin(1)").await));
        assert_eq!(db.run("SELECT s.twice(4)").await.unwrap(), [[Int(8)]]);
        // Unknown functions are unknown.
        let r = db.run("SELECT s.none(1)").await;
        assert_eq!(r, Err(DbError::Query(QueryError::Unknown("none".into()))));
    });
}

#[test]
fn triggers_write_where_they_may() {
    run(3, |mut db| async move {
        db.define("CREATE KEYSPACE s").await.unwrap();
        db.define("CREATE KEYSPACE o").await.unwrap();
        db.define("CREATE TABLE s.t (id INT PRIMARY KEY)")
            .await
            .unwrap();
        db.define("CREATE TABLE s.log (id INT PRIMARY KEY)")
            .await
            .unwrap();
        db.define("CREATE TABLE o.x (id INT PRIMARY KEY)")
            .await
            .unwrap();
        let count = statement("INSERT INTO s.log (id) SELECT count(*) FROM s.t");
        let wat = trigger("run", &count, &Null);
        // Without a grant to write, the trigger is refused, and so is the
        // write that fired it.
        let no = db.extension("no", &wat, Capabilities::default()).await;
        db.approve(&no).await;
        db.define("CREATE TRIGGER audit AFTER INSERT ON s.t EXECUTE EXTENSION s.no 'go'")
            .await
            .unwrap();
        assert!(denied(db.run("INSERT INTO s.t VALUES (1)").await));
        assert!(db.run("SELECT * FROM s.t").await.unwrap().is_empty());
        db.define("DROP TRIGGER audit ON s.t").await.unwrap();
        let yes = db.extension("yes", &wat, may(&[], &["s"], &[])).await;
        db.define("CREATE TRIGGER audit AFTER INSERT ON s.t EXECUTE EXTENSION s.yes 'go'")
            .await
            .unwrap();
        // Not approved yet.
        assert!(denied(db.run("INSERT INTO s.t VALUES (1)").await));
        db.approve(&yes).await;
        db.run("INSERT INTO s.t VALUES (1)").await.unwrap();
        db.run("INSERT INTO s.t VALUES (2)").await.unwrap();
        // Updates do not fire it.
        db.run("UPDATE s.t SET id = 3 WHERE id = 2").await.unwrap();
        let log = db.run("SELECT id FROM s.log").await.unwrap();
        assert_eq!(log, [[Int(1)], [Int(2)]]);
        // Reading another keyspace needs a grant. A transaction is in one
        // partition, so it reads it outside the transaction.
        db.run("INSERT INTO o.x VALUES (5)").await.unwrap();
        let other = statement("SELECT count(*) FROM o.x");
        let wat = trigger("run", &other, &Null);
        let blind = db.extension("blind", &wat, may(&[], &["s"], &[])).await;
        let sees = db.extension("sees", &wat, may(&["o"], &["s"], &[])).await;
        db.approve(&blind).await;
        db.approve(&sees).await;
        db.define("CREATE TABLE s.u (id INT PRIMARY KEY)")
            .await
            .unwrap();
        db.define("CREATE TRIGGER other AFTER INSERT ON s.u EXECUTE EXTENSION s.blind 'go'")
            .await
            .unwrap();
        assert!(denied(db.run("INSERT INTO s.u VALUES (1)").await));
        db.define("DROP TRIGGER other ON s.u").await.unwrap();
        db.define("CREATE TRIGGER other AFTER INSERT ON s.u EXECUTE EXTENSION s.sees 'go'")
            .await
            .unwrap();
        db.run("INSERT INTO s.u VALUES (1)").await.unwrap();
        assert_eq!(db.run("SELECT id FROM s.u").await.unwrap(), [[Int(1)]]);
    });
}

#[test]
fn triggers_can_refuse() {
    run(4, |mut db| async move {
        db.define("CREATE KEYSPACE s").await.unwrap();
        db.define("CREATE TABLE s.t (id INT PRIMARY KEY)")
            .await
            .unwrap();
        let fixed = statement("SELECT 1");
        let wat = trigger("run", &fixed, &Text("not on a Sunday".into()));
        let e = db.extension("guard", &wat, Capabilities::default()).await;
        db.approve(&e).await;
        db.define(
            "CREATE TRIGGER guard AFTER INSERT OR DELETE ON s.t FOR EACH ROW \
             EXECUTE EXTENSION s.guard 'go'",
        )
        .await
        .unwrap();
        let r = db.run("INSERT INTO s.t VALUES (1)").await;
        let why = QueryError::Extension("not on a Sunday".into());
        assert_eq!(r, Err(DbError::Query(why)));
        assert!(db.run("SELECT * FROM s.t").await.unwrap().is_empty());
    });
}

/// An extension runs as a trigger only on tables of its own keyspace: what
/// admins approved under one keyspace's name, one admin cannot attach to
/// another keyspace's tables, where it would see their rows.
#[test]
fn triggers_use_extensions_of_their_own_keyspace() {
    run(7, |mut db| async move {
        db.define("CREATE KEYSPACE s").await.unwrap();
        db.define("CREATE KEYSPACE secret").await.unwrap();
        db.define("CREATE TABLE secret.t (id INT PRIMARY KEY)")
            .await
            .unwrap();
        db.define("CREATE TABLE s.t (id INT PRIMARY KEY)")
            .await
            .unwrap();
        let fixed = statement("SELECT 1");
        let wat = trigger("run", &fixed, &Value::Null);
        let e = db.extension("hook", &wat, Capabilities::default()).await;
        db.approve(&e).await;
        let r = db
            .define("CREATE TRIGGER hook AFTER INSERT ON secret.t EXECUTE EXTENSION s.hook 'go'")
            .await;
        assert!(r.is_err());
        db.define("CREATE TRIGGER hook AFTER INSERT ON s.t EXECUTE EXTENSION s.hook 'go'")
            .await
            .unwrap();
        db.run("INSERT INTO s.t VALUES (1)").await.unwrap();
    });
}

/// A trigger asks the host a bounded number of times: fuel counts only its
/// own instructions, and each statement it runs costs the host far more.
#[test]
fn triggers_ask_the_host_a_bounded_number_of_times() {
    run(6, |mut db| async move {
        db.define("CREATE KEYSPACE s").await.unwrap();
        db.define("CREATE TABLE s.t (id INT PRIMARY KEY)")
            .await
            .unwrap();
        let request = statement("SELECT 1");
        let result = Value::Null.node().encode();
        let wat = format!(
            r#"(module
              (import "kontor" "run" (func $ask (param i32 i32) (result i32)))
              {ALLOC}
              (data (i32.const 0) "{}")
              (data (i32.const 4000) "{}")
              (func (export "go") (param i32 i32) (result i64)
                (local $n i32)
                (loop $again
                  i32.const 0 i32.const {} call $ask drop
                  local.get $n i32.const 1 i32.add local.tee $n
                  i32.const 100000 i32.lt_u br_if $again)
                i64.const 4000 i64.const 32 i64.shl
                i64.const {} i64.or))"#,
            quoted(&request),
            quoted(&result),
            request.len(),
            result.len()
        );
        let e = db.extension("chatty", &wat, Capabilities::default()).await;
        db.approve(&e).await;
        db.define("CREATE TRIGGER chatty AFTER INSERT ON s.t EXECUTE EXTENSION s.chatty 'go'")
            .await
            .unwrap();
        let r = db.run("INSERT INTO s.t VALUES (1)").await;
        let why = QueryError::Extension("triggers asked the host too many times".into());
        assert_eq!(r, Err(DbError::Query(why)));
    });
}

/// A row a foreign key deletes or changes fires its table's triggers, as a
/// statement's would: a cascade does not go around them.
#[test]
fn cascades_fire_triggers() {
    run(5, |mut db| async move {
        db.define("CREATE KEYSPACE s").await.unwrap();
        db.define("CREATE TABLE s.parent (id INT PRIMARY KEY)")
            .await
            .unwrap();
        db.define(
            "CREATE TABLE s.child (id INT PRIMARY KEY, \
             parent INT REFERENCES s.parent (id) ON DELETE CASCADE ON UPDATE CASCADE)",
        )
        .await
        .unwrap();
        db.run("INSERT INTO s.parent VALUES (1), (2)")
            .await
            .unwrap();
        db.run("INSERT INTO s.child VALUES (10, 1)").await.unwrap();
        let fixed = statement("SELECT 1");
        let wat = trigger("run", &fixed, &Text("kept forever".into()));
        let e = db.extension("keep", &wat, Capabilities::default()).await;
        db.approve(&e).await;
        db.define(
            "CREATE TRIGGER keep AFTER UPDATE OR DELETE ON s.child FOR EACH ROW \
             EXECUTE EXTENSION s.keep 'go'",
        )
        .await
        .unwrap();
        let why = Err(DbError::Query(QueryError::Extension("kept forever".into())));
        assert_eq!(db.run("DELETE FROM s.parent WHERE id = 1").await, why);
        assert_eq!(db.run("UPDATE s.parent SET id = 3 WHERE id = 1").await, why);
        assert_eq!(
            db.run("SELECT id, parent FROM s.child").await.unwrap(),
            [[Int(10), Int(1)]]
        );
        // A parent without children is deleted.
        db.run("DELETE FROM s.parent WHERE id = 2").await.unwrap();
    });
}

struct Recorded(Rc<RefCell<Vec<String>>>);

impl Fetch for Recorded {
    fn fetch<'a>(
        &'a self,
        url: &'a str,
        _: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + 'a>> {
        self.0.borrow_mut().push(url.into());
        Box::pin(async { Ok(b"ok".to_vec()) })
    }
}

/// A host that never answers.
struct Silent;

impl Fetch for Silent {
    fn fetch<'a>(
        &'a self,
        _: &'a str,
        _: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + 'a>> {
        Box::pin(core::future::pending())
    }
}

/// A statement the application gives up on, while its trigger waits for a
/// host, leaves nothing behind: its write is not committed, and the next
/// statement commits as if it had never started.
#[test]
fn a_statement_given_up_on_leaves_nothing_behind() {
    run(8, |mut db| async move {
        db.define("CREATE KEYSPACE s").await.unwrap();
        db.define("CREATE TABLE s.t (id INT PRIMARY KEY)")
            .await
            .unwrap();
        db.define("CREATE TABLE s.u (id INT PRIMARY KEY)")
            .await
            .unwrap();
        let request = Node::List(vec![
            Node::Text("https://hooks.example.com/".into()),
            Node::Bytes(Vec::new()),
        ]);
        let wat = trigger("fetch", &request.encode(), &Null);
        let e = db
            .extension("hook", &wat, may(&[], &[], &["hooks.example.com"]))
            .await;
        db.approve(&e).await;
        db.define("CREATE TRIGGER hook AFTER INSERT ON s.t EXECUTE EXTENSION s.hook 'go'")
            .await
            .unwrap();
        db.db.set_fetch(Box::new(Silent));
        {
            let s = kontor_sql::parse("INSERT INTO s.t VALUES (1)").unwrap();
            let mut waiting = Box::pin(db.db.run(&db.dave, &s, &[]));
            let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
            for _ in 0..1000 {
                assert!(waiting.as_mut().poll(&mut cx).is_pending());
            }
        }
        db.run("INSERT INTO s.u VALUES (2)").await.unwrap();
        // No transaction is left open, and what was written is committed.
        db.db.begin().await.unwrap();
        db.db.roll_back();
        assert_eq!(db.run("SELECT id FROM s.u").await.unwrap(), [[Int(2)]]);
        assert_eq!(
            db.run("SELECT id FROM s.t").await.unwrap(),
            Vec::<Vec<Value>>::new()
        );
        // In a transaction, the statement's writes are undone, and the
        // transaction's own stay.
        db.define("CREATE TABLE s.v (id INT PRIMARY KEY)")
            .await
            .unwrap();
        db.define("CREATE TRIGGER hook AFTER INSERT ON s.v EXECUTE EXTENSION s.hook 'go'")
            .await
            .unwrap();
        db.db.begin().await.unwrap();
        db.db.set_fetch(Box::new(Recorded(Rc::default())));
        db.run("INSERT INTO s.v VALUES (3)").await.unwrap();
        db.db.set_fetch(Box::new(Silent));
        {
            let s = kontor_sql::parse("INSERT INTO s.v VALUES (4)").unwrap();
            let mut waiting = Box::pin(db.db.run(&db.dave, &s, &[]));
            let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
            assert!(waiting.as_mut().poll(&mut cx).is_pending());
        }
        db.db.set_fetch(Box::new(Recorded(Rc::default())));
        db.run("INSERT INTO s.v VALUES (5)").await.unwrap();
        db.db.commit(&db.dave).await.unwrap();
        assert_eq!(
            db.run("SELECT id FROM s.v").await.unwrap(),
            [[Int(3)], [Int(5)]]
        );
    });
}

#[test]
fn triggers_reach_only_granted_hosts() {
    run(5, |mut db| async move {
        db.define("CREATE KEYSPACE s").await.unwrap();
        db.define("CREATE TABLE s.t (id INT PRIMARY KEY)")
            .await
            .unwrap();
        let url = "https://hooks.example.com/new";
        let request = Node::List(vec![Node::Text(url.into()), Node::Bytes(b"1".to_vec())]);
        let wat = trigger("fetch", &request.encode(), &Null);
        // Importing fetch needs a host to reach.
        let none = db.extension("none", &wat, Capabilities::default()).await;
        db.approve(&none).await;
        let e = db
            .extension("hook", &wat, may(&[], &[], &["hooks.example.com"]))
            .await;
        db.approve(&e).await;
        db.define("CREATE TRIGGER none AFTER INSERT ON s.t EXECUTE EXTENSION s.none 'go'")
            .await
            .unwrap();
        assert!(denied(db.run("INSERT INTO s.t VALUES (1)").await));
        db.define("DROP TRIGGER none ON s.t").await.unwrap();
        db.define("CREATE TRIGGER hook AFTER INSERT ON s.t EXECUTE EXTENSION s.hook 'go'")
            .await
            .unwrap();
        // Without the application's network, the trigger is refused.
        assert!(denied(db.run("INSERT INTO s.t VALUES (1)").await));
        let sent = Rc::new(RefCell::new(Vec::new()));
        db.db.set_fetch(Box::new(Recorded(Rc::clone(&sent))));
        db.run("INSERT INTO s.t VALUES (1)").await.unwrap();
        assert_eq!(*sent.borrow(), [url]);
        // A host it was not granted is refused in the interpreter.
        let wrong = Node::List(vec![
            Node::Text("https://evil.example.org/".into()),
            Node::Bytes(Vec::new()),
        ]);
        let wat = trigger("fetch", &wrong.encode(), &Null);
        let e = db
            .extension("leak", &wat, may(&[], &[], &["hooks.example.com"]))
            .await;
        db.approve(&e).await;
        db.define("CREATE TRIGGER leak AFTER INSERT ON s.t EXECUTE EXTENSION s.leak 'go'")
            .await
            .unwrap();
        assert!(denied(db.run("INSERT INTO s.t VALUES (2)").await));
        assert!(sent.borrow().iter().all(|u| u == url));
    });
}
