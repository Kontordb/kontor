//! Red-team checks of erasing data subjects (spec doc 16 §6, D-243). Each
//! test reproduced its claim before the fix, and now shows that it fails.

#![expect(
    clippy::unwrap_used,
    reason = "test-only crate: a panic is a test failure (D-76)"
)]

extern crate alloc;

use alloc::rc::Rc;
use core::cell::Cell;

use kontor_caps::{PeerIdentity, Share as _};
use kontor_client::database::{Answer, Database, DbError, subject};
use kontor_client::group::sign_application;
use kontor_client::keytree::Custody;
use kontor_client::{Client, Op, Opening, Signer, Value as Stored};
use kontor_crypto::{V1Chacha, sig};
use kontor_ir::Value::{Bytes, Int, Text};
use kontor_ir::{Table, Value};
use kontor_kv::KvError;
use kontor_kv::control::{Mode, Role};
use kontor_kv::domain::Policy;
use kontor_log::store::Store;
use kontor_mls::MlsMember;
use kontor_node::Node;
use kontor_sim::{
    ClockFaults, DiskFaults, NetFaults, Sim, SimBlockStore, SimDisk, SimEntropy, SimLink, SimRng,
    SimWallClock,
};
use kontor_types::{DomainId, KeyspaceId, PageSize, PartitionId};
use kontor_wire::{Remote, Transport, serve};

type S = V1Chacha;
const SIZE: PageSize = PageSize::MIN;

// ----- One client over a node in this process (from tests/database.rs) -----

type Member = Client<S, Node<S, SimBlockStore, SimWallClock>, SimBlockStore, SimEntropy>;
const HOME: DomainId = DomainId::from_bytes([1; 16]);

struct World {
    parts: Vec<(SimBlockStore, SimWallClock, SimBlockStore, SimEntropy)>,
    alice: Signer<S>,
    bob: Signer<S>,
    dave: Signer<S>,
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

    async fn define(&mut self, sql: &str) {
        let s = kontor_sql::parse(sql).unwrap();
        let both = [&self.w.alice, &self.w.bob];
        Box::pin(self.db.define(&self.w.alice, both, &s))
            .await
            .unwrap();
    }

    async fn run(&mut self, sql: &str) -> Result<Answer, DbError> {
        let s = kontor_sql::parse(sql).unwrap();
        Box::pin(self.db.run(&self.w.dave, &s, &[])).await
    }

    async fn rows(&mut self, sql: &str) -> Vec<Vec<Value>> {
        self.run(sql).await.unwrap().rows
    }

    fn partition(&self, name: &str) -> PartitionId {
        let table = Table {
            keyspace: "s".into(),
            name: name.into(),
        };
        let t = self.db.catalog().table(&table).unwrap();
        t.place(&[]).unwrap().partition
    }

    async fn shred(&mut self, p: PartitionId, kind: &str, who: &Value) {
        let alice = &self.w.alice;
        let c = self.db.client(HOME).unwrap();
        c.shred(alice, p, &subject(kind, who)).await.unwrap();
    }

    /// Rebuilds past every shred and completes them.
    async fn complete(&mut self, p: PartitionId) -> usize {
        let both = [&self.w.alice, &self.w.bob];
        let alice = &self.w.alice;
        let c = self.db.client(HOME).unwrap();
        c.rebuild_all(both, 0).await.unwrap();
        c.complete_shreds(alice, p).await.unwrap()
    }
}

/// Fixed. Claim 2: a transaction that read a subject's row before the shred
/// wrote it back afterwards without a conflict, and the row outlived the
/// shred. Now a shred conflicts with every transaction that read before it.
#[test]
fn claim2_a_row_read_before_a_shred_is_not_written_back() {
    run(5, |w| async move {
        let mut db = Db::new(w).await;
        db.define("CREATE KEYSPACE s").await;
        db.define(
            "CREATE TABLE s.t (id INT PRIMARY KEY, who TEXT NOT NULL) SEALED BY SUBJECT (who)",
        )
        .await;
        db.run("INSERT INTO s.t (id, who) VALUES (1, 'ann'), (2, 'bo')")
            .await
            .unwrap();
        let p = db.partition("t");
        let alice = &db.w.alice;
        let c = db.db.client(HOME).unwrap();
        c.grant_shred(alice, alice.id()).await.unwrap();

        db.db.begin().await.unwrap();
        db.run("UPDATE s.t SET who = who WHERE id = 1")
            .await
            .unwrap();
        db.shred(p, "s.t", &Text("ann".into())).await;
        let r = db.db.commit(&db.w.dave).await;
        assert_eq!(r, Err(DbError::Kv(KvError::Conflict)));
        assert_eq!(db.complete(p).await, 1);

        let all = db.rows("SELECT id, who FROM s.t ORDER BY id").await;
        assert_eq!(all, [[Int(2), Text("bo".into())]]);
    });
}

/// Fixed. Claim 4: subjects of different tables in one partition shared a
/// name. Now a subject has a kind, the table's own unless it names one, and
/// a type (D-247).
#[test]
fn claim4_subjects_of_different_kinds_and_types_differ() {
    run(6, |w| async move {
        let mut db = Db::new(w).await;
        db.define("CREATE KEYSPACE s").await;
        for t in ["patients", "staff"] {
            db.define(&format!(
                "CREATE TABLE s.{t} (id INT PRIMARY KEY, who INT NOT NULL) SEALED BY SUBJECT (who)"
            ))
            .await;
            db.run(&format!(
                "INSERT INTO s.{t} (id, who) VALUES (1, 42), (2, 7)"
            ))
            .await
            .unwrap();
        }
        db.define(
            "CREATE TABLE s.names (id INT PRIMARY KEY, who TEXT NOT NULL) SEALED BY SUBJECT (who)",
        )
        .await;
        db.define(
            "CREATE TABLE s.blobs (id INT PRIMARY KEY, who BYTES NOT NULL) SEALED BY SUBJECT (who)",
        )
        .await;
        db.run("INSERT INTO s.names (id, who) VALUES (1, 'ann')")
            .await
            .unwrap();
        db.run("INSERT INTO s.blobs (id, who) VALUES (1, X'616e6e')")
            .await
            .unwrap();
        let p = db.partition("patients");
        for t in ["staff", "names", "blobs"] {
            assert_eq!(db.partition(t), p, "{t}");
        }
        assert_ne!(
            subject("s.names", &Text("ann".into())),
            subject("s.names", &Bytes(b"ann".to_vec()))
        );
        let alice = &db.w.alice;
        let c = db.db.client(HOME).unwrap();
        c.grant_shred(alice, alice.id()).await.unwrap();

        // Patient 42 is erased, staff member 42 is not.
        db.shred(p, "s.patients", &Int(42)).await;
        assert_eq!(db.rows("SELECT id FROM s.patients").await, [[Int(2)]]);
        let both = [[Int(1)], [Int(2)]];
        assert_eq!(db.rows("SELECT id FROM s.staff ORDER BY id").await, both);
        // Text 'ann' is erased, the blob X'616e6e' is not.
        db.shred(p, "s.names", &Text("ann".into())).await;
        assert!(db.rows("SELECT id FROM s.names").await.is_empty());
        assert_eq!(db.rows("SELECT id FROM s.blobs").await, [[Int(1)]]);
    });
}

// ----- Two devices of one domain over a wire (from tests/messages.rs) -----

type Server = Node<S, SimBlockStore, SimWallClock>;
type Remotely = Client<S, Remote<S, Wire>, SimBlockStore, SimEntropy>;
const DEVICE: PeerIdentity = PeerIdentity::from_bytes([5; 32]);
const DOMAIN: DomainId = DomainId::from_bytes([7; 16]);
const KS: KeyspaceId = KeyspaceId::from_bytes([9; 16]);

/// Hands each request to the node in this process, as bytes.
struct Wire {
    node: Rc<Cell<Option<Server>>>,
    link: SimLink,
}

impl Wire {
    fn share(&self) -> Self {
        Self {
            node: Rc::clone(&self.node),
            link: self.link.share(),
        }
    }
}

impl Transport for Wire {
    async fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, KvError> {
        self.link.trip().await.map_err(KvError::Io)?;
        let mut node = self.node.take().unwrap();
        let answer = serve::<S, _>(&mut node, Some(DEVICE), request).await;
        self.node.set(Some(node));
        self.link.trip().await.map_err(KvError::Io)?;
        Ok(answer)
    }
}

struct Net {
    wire: Wire,
    home: SimDisk,
    custody: Custody<S>,
    entropy: Vec<SimEntropy>,
    alice: Signer<S>,
    bob: Signer<S>,
    dave: Signer<S>,
}

impl Net {
    fn new(sim: &mut Sim) -> Self {
        let disk = sim.disk(SIZE, 64, DiskFaults::NONE);
        let clock = SimWallClock::new(
            sim.clock(),
            1_800_000_000_000,
            ClockFaults::NONE,
            SimRng::from_seed(1),
        );
        let store = Store::new(vec![disk.store()], SIZE).unwrap();
        let mut e = sim.entropy();
        let mut signer = || Signer::new(sig::generate::<S, _>(&mut e).unwrap());
        Self {
            wire: Wire {
                node: Rc::new(Cell::new(Some(Node::new(store, vec![clock.share()])))),
                link: sim.link(NetFaults::NONE),
            },
            home: sim.disk(SIZE, 64, DiskFaults::NONE),
            custody: Custody::new(),
            alice: signer(),
            bob: signer(),
            dave: signer(),
            entropy: (0..4).map(|_| sim.entropy()).collect(),
        }
    }

    async fn create(&mut self) -> Remotely {
        let mut c = Client::create(
            Remote::connect(self.wire.share()).await.unwrap(),
            vec![self.home.store()],
            self.entropy.pop().unwrap(),
            self.custody.share(),
            DOMAIN,
            &[&self.alice, &self.bob],
            2,
        )
        .await
        .unwrap();
        c.add_principal(&self.alice, self.dave.verifying_key(), Role::Member)
            .await
            .unwrap();
        c.set_policy(&self.alice, Policy::default()).await.unwrap();
        c
    }
}

fn run_net<Fut: Future<Output = ()> + 'static>(seed: u64, f: impl FnOnce(Net) -> Fut) {
    let mut sim = Sim::new(seed);
    let net = Net::new(&mut sim);
    sim.run(Box::pin(f(net))).unwrap().completed().unwrap();
}

/// A device with its own keys.
struct Device {
    home: SimDisk,
    custody: Custody<S>,
    signer: Signer<S>,
    rng: SimRng,
}

impl Device {
    fn new(seed: u64) -> Self {
        let mut rng = SimRng::from_seed(seed);
        let key = sig::generate(&mut SimEntropy::new(rng.fork())).unwrap();
        let mut rng = SimRng::from_seed(seed);
        let _ = rng.fork();
        Self {
            home: SimDisk::new(SIZE, 64, DiskFaults::NONE, rng.fork()),
            custody: Custody::new(),
            signer: Signer::new(key),
            rng,
        }
    }

    fn entropy(&mut self) -> SimEntropy {
        SimEntropy::new(self.rng.fork())
    }

    /// Opens a client that applies to join the domain's group.
    async fn apply(&mut self, n: &Net) -> (Remotely, Vec<u8>) {
        let e = self.entropy();
        let (m, package) = MlsMember::apply(DOMAIN, self.signer.id(), e).unwrap();
        let mut e = self.entropy();
        let application = sign_application(&self.signer, DOMAIN, &package, &mut e).unwrap();
        let remote = Remote::connect(n.wire.share()).await.unwrap();
        let (home, e) = (vec![self.home.store()], self.entropy());
        let mut o = Opening::guest(remote, home, e, self.custody.share())
            .await
            .unwrap();
        o.join(Box::new(m)).unwrap();
        o.catch_up().await.unwrap();
        (o.finish().await.unwrap(), application)
    }
}

async fn put_for(c: &mut Remotely, p: PartitionId, by: &Signer<S>, k: &[u8], subject: &[u8]) {
    let mut t = c.begin(p).unwrap();
    t.write(Op::Put {
        key: k.to_vec(),
        value: k.to_vec(),
        subject: Some(subject.to_vec()),
    });
    c.commit(t, by).await.unwrap();
}

fn has(k: &[u8]) -> Result<Option<Stored>, KvError> {
    Ok(Some(Stored::Bytes(k.to_vec())))
}

/// Device `a` founds the group and a partition with erin's row "a"; device
/// `b` is an admin in the same group and reads it.
async fn pair(n: &mut Net) -> (Remotely, Device, Remotely, PartitionId) {
    let mut a = Box::pin(n.create()).await;
    let me = MlsMember::found(DOMAIN, n.alice.id(), n.entropy.pop().unwrap()).unwrap();
    a.found_group(Box::new(me)).await.unwrap();
    let both = [&n.alice, &n.bob];
    let p = Box::pin(a.create_partition(&n.alice, KS, Mode::Serializable, both)).await;
    let p = p.unwrap();
    put_for(&mut a, p, &n.alice, b"a", b"erin").await;
    let mut d = Device::new(1);
    let (mut b, application) = Box::pin(d.apply(n)).await;
    let key = d.signer.verifying_key();
    Box::pin(a.add_member(&n.alice, key, Role::Admin, &application))
        .await
        .unwrap();
    b.catch_up().await.unwrap();
    assert_eq!(b.get(p, b"a", None).await, has(b"a"));
    (a, d, b, p)
}

/// Fixed. Claim 1a: a device that followed a shred but did not resolve it
/// sealed new rows under the retired generation. The commit was
/// acknowledged, but the whole transaction counted as not applied, other
/// subjects' rows too. Now a client resolves shreds as it follows them, and
/// again before it seals.
#[test]
fn claim1_a_write_after_a_followed_shred_counts() {
    run_net(18, |mut n| async move {
        let (mut a, d, mut b, p) = Box::pin(pair(&mut n)).await;
        a.grant_shred(&n.alice, n.alice.id()).await.unwrap();
        a.shred(&n.alice, p, b"erin").await.unwrap();
        b.catch_up().await.unwrap();

        // One transaction: a row of erin and a row of frank.
        let mut t = b.begin(p).unwrap();
        for (k, who) in [(b"x", b"erin".as_slice()), (b"y", b"frank")] {
            t.write(Op::Put {
                key: k.to_vec(),
                value: k.to_vec(),
                subject: Some(who.to_vec()),
            });
        }
        let ack = b.commit(t, &d.signer).await;
        assert!(ack.is_ok(), "{ack:?}");

        // Both rows are there, for either device.
        a.catch_up().await.unwrap();
        assert_eq!(a.get(p, b"y", None).await, has(b"y"));
        assert_eq!(a.get(p, b"x", None).await, has(b"x"));
        assert_eq!(b.get(p, b"y", None).await, has(b"y"));
        // A later write of frank's is fine.
        put_for(&mut a, p, &n.alice, b"z", b"frank").await;
        assert_eq!(a.get(p, b"z", None).await, has(b"z"));
    });
}

/// Fixed. Claim 1b: an admin device that followed a shred but did not
/// resolve it shredded the retired generation again, and the subject's newer
/// rows survived. Now it shreds the current one.
#[test]
fn claim1_a_second_shred_takes_newer_rows() {
    run_net(19, |mut n| async move {
        let (mut a, d, mut b, p) = Box::pin(pair(&mut n)).await;
        a.grant_shred(&n.alice, n.alice.id()).await.unwrap();
        a.grant_shred(&n.alice, d.signer.id()).await.unwrap();
        a.shred(&n.alice, p, b"erin").await.unwrap();
        // Erin's next row, under the next generation.
        put_for(&mut a, p, &n.alice, b"z", b"erin").await;
        assert_eq!(a.get(p, b"z", None).await, has(b"z"));

        b.catch_up().await.unwrap();
        b.shred(&d.signer, p, b"erin").await.unwrap();
        a.catch_up().await.unwrap();
        assert_eq!(a.shreds(p).unwrap().len(), 2);
        // Erin was shredded again, and her newer row is gone.
        assert_eq!(a.get(p, b"z", None).await, Ok(None));
        let both = [&n.alice, &n.bob];
        let x = a.rebuild(p, both[0]).await.unwrap();
        let y = a.rebuild(p, both[1]).await.unwrap();
        a.accept(p, x, y).await.unwrap();
        assert_eq!(a.complete_shreds(&n.alice, p).await, Ok(2));
        assert_eq!(a.get(p, b"z", None).await, Ok(None));
        b.catch_up().await.unwrap();
        assert_eq!(b.get(p, b"z", None).await, Ok(None));
    });
}
