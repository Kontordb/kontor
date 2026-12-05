//! Red-team checks: what a storage node that lies can make honest clients
//! accept. Each test reproduced its claim before the fix, and now shows that
//! the attack fails.

#![expect(
    clippy::unwrap_used,
    reason = "test-only crate: a panic is a test failure (D-76)"
)]

extern crate alloc;

use alloc::rc::Rc;
use core::cell::{Cell, RefCell};

use kontor_caps::{
    BlockReader as _, BlockStore as _, IoError, PageBuf, PeerIdentity, SegmentPos, Share as _,
};
use kontor_client::database::Database;
use kontor_client::keytree::Custody;
use kontor_client::{Client, Opening, Signer, Value};
use kontor_crypto::{V1Chacha, sig};
use kontor_ir::Table;
use kontor_ir::Value::Int;
use kontor_kv::KvError;
use kontor_log::codec::Reader;
use kontor_log::control::{Mode, Role};
use kontor_log::domain::Policy;
use kontor_log::log::{CommitFrame, NodeApi as _};
use kontor_log::store::{F_COMMIT, F_VOID, Store};
use kontor_node::Node;
use kontor_sim::{
    ClockFaults, DiskFaults, NetFaults, Sim, SimBlockStore, SimDisk, SimEntropy, SimLink, SimRng,
    SimWallClock,
};
use kontor_types::{DomainId, KeyspaceId, LogTime, PageSize, PartitionId};
use kontor_wire::{Kept, Remote, Transport, serve};

type S = V1Chacha;
const DEVICE: PeerIdentity = PeerIdentity::from_bytes([5; 32]);
type Server = Node<S, SimBlockStore, SimWallClock>;
type Remotely = Client<S, Remote<S, Wire>, SimBlockStore, SimEntropy>;
type Copied = Remote<S, Kept<S, Wire, SimBlockStore>>;

const SIZE: PageSize = PageSize::MIN;
const KS: KeyspaceId = KeyspaceId::from_bytes([9; 16]);
const HOME: DomainId = DomainId::from_bytes([7; 16]);
const PAGE: u8 = 2;
const TIME: u8 = 3;
const FRAME: u8 = 10;
const DAY: u64 = 86_400_000;

type Forge = Box<dyn FnMut(&[u8], &mut Vec<u8>)>;

/// Hands each request to the node in this process, as bytes. The node lies
/// through `forge`, and drops page requests while `drop_pages` is above 0.
struct Wire {
    node: Rc<Cell<Option<Server>>>,
    link: SimLink,
    forge: Rc<RefCell<Option<Forge>>>,
    drop_pages: Rc<Cell<u32>>,
    sent: Rc<RefCell<Vec<Vec<u8>>>>,
}

impl Wire {
    fn share(&self) -> Self {
        Self {
            node: Rc::clone(&self.node),
            link: self.link.share(),
            forge: Rc::clone(&self.forge),
            drop_pages: Rc::clone(&self.drop_pages),
            sent: Rc::clone(&self.sent),
        }
    }
}

impl Transport for Wire {
    async fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, KvError> {
        self.sent.borrow_mut().push(request.to_vec());
        let left = self.drop_pages.get();
        if request.first() == Some(&PAGE) && left > 0 {
            self.drop_pages.set(left.saturating_sub(1));
            return Err(KvError::Io(IoError::Device));
        }
        self.link.trip().await.map_err(KvError::Io)?;
        let mut node = self.node.take().unwrap();
        let mut answer = serve::<S, _>(&mut node, Some(DEVICE), request).await;
        self.node.set(Some(node));
        if let Some(f) = self.forge.borrow_mut().as_mut() {
            f(request, &mut answer);
        }
        self.link.trip().await.map_err(KvError::Io)?;
        Ok(answer)
    }
}

struct World {
    wire: Wire,
    disk: SimDisk,
    clock: SimWallClock,
    home: SimDisk,
    custody: Custody<S>,
    entropy: Vec<SimEntropy>,
    alice: Signer<S>,
    bob: Signer<S>,
    dave: Signer<S>,
}

impl World {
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
                forge: Rc::default(),
                drop_pages: Rc::default(),
                sent: Rc::default(),
            },
            disk,
            clock,
            home: sim.disk(SIZE, 64, DiskFaults::NONE),
            custody: Custody::new(),
            alice: signer(),
            bob: signer(),
            dave: signer(),
            entropy: (0..8).map(|_| sim.entropy()).collect(),
        }
    }

    async fn create(&mut self) -> Remotely {
        let mut c = Client::create(
            Remote::connect(self.wire.share()).await.unwrap(),
            vec![self.home.store()],
            self.entropy.pop().unwrap(),
            self.custody.share(),
            HOME,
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

    /// The same device opening again, reading the log through its copy.
    async fn opening(
        &mut self,
        copy: &SimDisk,
    ) -> Result<Opening<S, Copied, SimBlockStore, SimEntropy>, KvError> {
        let kept = Kept::<S, _, _>::open(self.wire.share(), vec![copy.store()], SIZE).await?;
        Opening::new(
            Remote::connect(kept).await?,
            vec![self.home.store()],
            self.entropy.pop().unwrap(),
            self.custody.share(),
        )
        .await
    }

    /// A client opening without a copy of the log.
    async fn open_plain(&mut self) -> Remotely {
        let mut o = Opening::new(
            Remote::connect(self.wire.share()).await.unwrap(),
            vec![self.home.store()],
            self.entropy.pop().unwrap(),
            self.custody.share(),
        )
        .await
        .unwrap();
        o.catch_up().await.unwrap();
        o.check(None).unwrap();
        o.finish().await.unwrap()
    }
}

/// A node recovered from a copy of `disk`, and that copy.
async fn copy(disk: &SimDisk, clock: &SimWallClock) -> (Server, SimDisk) {
    let copy = SimDisk::new(SIZE, 64, DiskFaults::NONE, SimRng::from_seed(5));
    let (from, to) = (disk.store(), copy.store());
    for i in 0..u64::try_from(disk.len()).unwrap() {
        let mut page = PageBuf::zeroed(SIZE).unwrap();
        let at = SegmentPos::new(i.checked_div(64).unwrap(), i.checked_rem(64).unwrap());
        from.read(at, &mut page).await.unwrap();
        to.append(&page).await.unwrap();
    }
    let store = Store::new(vec![to], SIZE).unwrap();
    let node = Node::open(store, vec![clock.share()]).await.unwrap().0;
    (node, copy)
}

fn run<Fut: Future<Output = ()> + 'static>(seed: u64, f: impl FnOnce(World) -> Fut) {
    let mut sim = Sim::new(seed);
    let world = World::new(&mut sim);
    sim.run(Box::pin(f(world))).unwrap().completed().unwrap();
}

async fn put(c: &mut Remotely, p: PartitionId, author: &Signer<S>, k: &[u8], v: &[u8]) {
    let mut t = c.begin(p).unwrap();
    t.put(k, v);
    c.commit(t, author).await.unwrap();
}

type Frames = Vec<(u64, u8, Vec<u8>)>;

/// The frames of a FRAME answer.
fn frames(answer: &[u8]) -> Frames {
    let (&0, rest) = answer.split_first().unwrap() else {
        return Vec::new();
    };
    let mut r = Reader::new(rest);
    let mut out = Vec::new();
    while r.remaining() > 0 {
        let id = u64::from_be_bytes(r.array().unwrap());
        let kind = r.u8().unwrap();
        out.push((id, kind, r.bytes32().unwrap().to_vec()));
    }
    out
}

/// A FRAME answer made of `fs`.
fn answer_of(fs: &Frames) -> Vec<u8> {
    let mut out = vec![0];
    for (id, kind, payload) in fs {
        out.extend_from_slice(&id.to_be_bytes());
        out.push(*kind);
        let len = u32::try_from(payload.len()).unwrap();
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(payload);
    }
    out
}

/// Which frames of `fs` are commits to `p`.
fn commits_to(fs: &Frames, p: PartitionId) -> Vec<usize> {
    let of_p = |(_, (_, kind, payload)): &(usize, &(u64, u8, Vec<u8>))| {
        *kind == F_COMMIT && CommitFrame::<S>::decode(payload).unwrap().partition == p
    };
    fs.iter().enumerate().filter(of_p).map(|(i, _)| i).collect()
}

fn is_read_from_start(request: &[u8]) -> bool {
    request.first() == Some(&FRAME) && request.get(1..9) == Some(&[0; 8][..])
}

fn a(v: &[u8]) -> Result<Option<Value>, KvError> {
    Ok(Some(Value::Bytes(v.to_vec())))
}

/// Fixed. Claim 2, silent rollback: the node strips the pages from one commit of the
/// first batch and puts F_VOID in place of a later commit, then the page
/// requests that the stripped commit causes fail until the client gives up. The client retries, checks
/// the honest frames, and its copy keeps the forged batch. The next time the
/// device opens, the node is honest again; the copy still serves the forged
/// batch, and the device reads the domain without the voided commit.
#[test]
fn a_copy_keeps_frames_never_checked_and_rolls_back() {
    run(41, |mut w| async move {
        let mut c = w.create().await;
        let both = [&w.alice, &w.bob];
        let p = c
            .create_partition(&w.alice, KS, Mode::Serializable, both)
            .await
            .unwrap();
        let q = c
            .create_partition(
                &w.alice,
                KeyspaceId::from_bytes([8; 16]),
                Mode::Serializable,
                both,
            )
            .await
            .unwrap();
        put(&mut c, p, &w.dave, b"a", b"1").await;
        put(&mut c, p, &w.dave, b"a", b"2").await;
        // Something after the last commit to p, so the batch's last frame is
        // the honest one.
        put(&mut c, q, &w.dave, b"b", b"1").await;
        drop(c);

        let copy = SimDisk::new(SIZE, 64, DiskFaults::NONE, SimRng::from_seed(7));
        let armed = Rc::new(Cell::new(true));
        let (on, pages) = (Rc::clone(&armed), Rc::clone(&w.wire.drop_pages));
        w.wire.forge.replace(Some(Box::new(move |request, answer| {
            if !on.get() || !is_read_from_start(request) {
                return;
            }
            on.set(false);
            let mut fs = frames(answer);
            let ours = commits_to(&fs, p);
            let (first, last) = (*ours.first().unwrap(), *ours.last().unwrap());
            assert!(first < last && last.checked_add(1).unwrap() < fs.len());
            let f = &mut fs.get_mut(first).unwrap().2;
            let c = CommitFrame::<S>::decode(f).unwrap();
            assert!(!c.pages.is_empty());
            let signed = c.signed.encode().unwrap();
            *f = CommitFrame::<S>::encode(c.partition, &c.link, &signed, &[]).unwrap();
            fs.get_mut(last).unwrap().1 = F_VOID;
            *answer = answer_of(&fs);
            // The connection fails until the client gives up.
            pages.set(1000);
        })));

        // The device opens: the page request fails partway through the batch.
        let mut o = w.opening(&copy).await.unwrap();
        assert_eq!(o.catch_up().await, Err(KvError::Io(IoError::Device)));
        w.wire.drop_pages.set(0);
        assert!(!armed.get(), "the forged batch was sent");
        // It tries again and reads the honest frames from the failed one on.
        o.catch_up().await.unwrap();
        o.check(None).unwrap();
        let mut d = o.finish().await.unwrap();
        assert_eq!(d.get(p, b"a", None).await, a(b"2"));
        drop(d);

        // From now on the node is honest. Without the copy, a=2.
        w.wire.forge.replace(None);
        let mut plain = w.open_plain().await;
        assert_eq!(plain.get(p, b"a", None).await, a(b"2"));
        drop(plain);

        // The device opens again through its copy, which kept the forged
        // batch: the open-time check passes, and a=2 is gone.
        let mut o = w.opening(&copy).await.unwrap();
        o.catch_up().await.unwrap();
        o.check(None).unwrap();
        let mut d = o.finish().await.unwrap();
        assert_eq!(d.get(p, b"a", None).await, a(b"2"));
    });
}

/// Fixed. Claim 2, lockout: the first batch carries a frame of an unknown kind. The
/// client fails at it, retries, and the copy keeps the batch. Every later
/// opening through the copy fails, though the node is honest by then; only a
/// retry within the same opening reads past it.
#[test]
fn a_copy_keeps_a_bad_batch() {
    run(42, |mut w| async move {
        let mut c = w.create().await;
        let both = [&w.alice, &w.bob];
        let p = c
            .create_partition(&w.alice, KS, Mode::Serializable, both)
            .await
            .unwrap();
        put(&mut c, p, &w.dave, b"a", b"1").await;
        put(&mut c, p, &w.dave, b"a", b"2").await;
        drop(c);

        let copy = SimDisk::new(SIZE, 64, DiskFaults::NONE, SimRng::from_seed(7));
        let armed = Rc::new(Cell::new(true));
        let on = Rc::clone(&armed);
        w.wire.forge.replace(Some(Box::new(move |request, answer| {
            if !on.get() || !is_read_from_start(request) {
                return;
            }
            on.set(false);
            let mut fs = frames(answer);
            let first = *commits_to(&fs, p).first().unwrap();
            fs.get_mut(first).unwrap().1 = 0xEE;
            *answer = answer_of(&fs);
        })));
        let mut o = w.opening(&copy).await.unwrap();
        assert_eq!(o.catch_up().await, Err(KvError::Corrupt));
        o.catch_up().await.unwrap();
        o.check(None).unwrap();
        drop(o.finish().await.unwrap());
        w.wire.forge.replace(None);

        // The copy kept nothing from the bad batch.
        for _ in 0..3 {
            let mut o = w.opening(&copy).await.unwrap();
            o.catch_up().await.unwrap();
        }
    });
}

/// Fixed. Claim 1: a commit sealed under an epoch that was rotated out before
/// the node ordered it. An honest node refuses it (D-126), and so does
/// anyone who follows the log, a restarted node included.
#[test]
fn a_retired_epoch_commit_is_followed() {
    run(43, |mut w| async move {
        let mut c = w.create().await;
        let both = [&w.alice, &w.bob];
        let p = c
            .create_partition(&w.alice, KS, Mode::Serializable, both)
            .await
            .unwrap();
        put(&mut c, p, &w.dave, b"a", b"1").await;
        let old = c.epoch(p).unwrap();
        let mut t = c.begin(p).unwrap();
        t.put(b"a", b"old epoch");
        let prepared = c.prepare(&w.dave, &t).await.unwrap();
        let built = c.assemble(&prepared, &w.dave).unwrap();
        let again = c.assemble(&prepared, &w.dave).unwrap();
        // A copy of the node from before the rotation orders it, so that the
        // frame has the link the live node would have given it.
        let (mut before, _) = copy(&w.disk, &w.clock).await;

        let new = c.rotate_epoch(&w.alice, p).await.unwrap();
        assert_ne!(old, new);
        let pages = |b: kontor_page::txn::BuiltTx<S>| {
            let p: Vec<Vec<u8>> = b.pages.into_iter().map(|(b, _)| b).collect();
            (b.manifest, p)
        };
        let (m, ps) = pages(again);
        let mut honest = Remote::<S, _>::connect(w.wire.share()).await.unwrap();
        assert_eq!(honest.order(m, ps).await.err(), Some(KvError::RetiredEpoch));

        let (m, ps) = pages(built);
        assert!(before.order(m, ps).await.is_ok());
        let (mut next, mut frame) = (0, None);
        while let Some(f) = before.frame(next).await.unwrap() {
            next = f.id.checked_add(1).unwrap();
            if f.kind == F_COMMIT {
                frame = Some(f.payload);
            }
        }
        let frame = frame.unwrap();

        // The live node appends it to its log directly.
        drop(w.wire.node.take());
        let (n, disk) = copy(&w.disk, &w.clock).await;
        drop(n);
        let mut store = Store::<S, _>::new(vec![disk.store()], SIZE).unwrap();
        store.scan().await.unwrap();
        let embedded = CommitFrame::<S>::decode(&frame).unwrap().embedded();
        store
            .put_frame_with_pages(F_COMMIT, &frame, &embedded)
            .await
            .unwrap();
        store.sync().await.unwrap();
        let node = Node::open(store, vec![w.clock.share()]).await.unwrap().0;
        w.wire.node.set(Some(node));

        // Replaying its log, the node checks the epoch as clients do, and
        // drops the commit.
        c.catch_up().await.unwrap();
        assert_eq!(c.epoch(p).unwrap(), new);
        assert_eq!(c.get(p, b"a", None).await, a(b"1"));
        drop(c);
        let mut d = w.open_plain().await;
        assert_eq!(d.get(p, b"a", None).await, a(b"1"));
    });
}

/// Fixed. Claim 3: the node says it is 400 days later while an admin's daily upkeep
/// runs. The history of a table kept for 30 days is shredded on its first day.
#[test]
fn a_node_clock_ahead_forgets_history() {
    run(44, |mut w| async move {
        let c = w.create().await;
        let mut db = Database::new(c).unwrap();
        let both = [&w.alice, &w.bob];
        let define = |sql: &str| kontor_sql::parse(sql).unwrap();
        db.define(&w.alice, both, &define("CREATE KEYSPACE s"))
            .await
            .unwrap();
        let sql = "CREATE TABLE s.t (id INT PRIMARY KEY, n INT) NONCRITICAL RETENTION 30 DAYS";
        db.define(&w.alice, both, &define(sql)).await.unwrap();
        for sql in [
            "INSERT INTO s.t (id, n) VALUES (1, 1), (2, 2)",
            "UPDATE s.t SET n = 3 WHERE id = 1",
        ] {
            Box::pin(db.run(&w.dave, &define(sql), &[])).await.unwrap();
        }
        let table = Table {
            keyspace: "s".into(),
            name: "t".into(),
        };
        let p = db
            .catalog()
            .table(&table)
            .unwrap()
            .place(&[])
            .unwrap()
            .partition;
        let alice = &w.alice;
        let c = db.client(HOME).unwrap();
        c.set_clock(Rc::new(w.clock.share()));
        c.grant_shred(alice, alice.id()).await.unwrap();
        let then = c.head(p).unwrap();
        // Upkeep on the first day with the right time keeps everything.
        Box::pin(db.forget_history(alice)).await.unwrap();
        let c = db.client(HOME).unwrap();
        c.rebuild_all(both, 0).await.unwrap();
        c.complete_shreds(alice, p).await.unwrap();
        let before = c.scan(p, &[], None, Some(then)).await.unwrap().len();

        w.wire.forge.replace(Some(Box::new(|request, answer| {
            if request.first() == Some(&TIME) {
                let now = u64::from_be_bytes(answer.get(1..9).unwrap().try_into().unwrap());
                let ahead =
                    LogTime::from_u64(now.checked_add(DAY.checked_mul(400).unwrap()).unwrap());
                *answer = [&[0][..], &ahead.to_be_bytes()].concat();
            }
        })));
        Box::pin(db.forget_history(alice)).await.unwrap();
        w.wire.forge.replace(None);
        let c = db.client(HOME).unwrap();
        c.rebuild_all(both, 0).await.unwrap();
        c.complete_shreds(alice, p).await.unwrap();
        let after = c.scan(p, &[], None, Some(then)).await.unwrap().len();
        // Table t's rows as they were at `then` are kept: the device's clock
        // says it is still day 0.
        assert_eq!((before, after), (2, 2));
        // What is current stays.
        let sql = define("SELECT * FROM s.t ORDER BY id");
        let rows = Box::pin(db.run(&w.dave, &sql, &[])).await.unwrap().rows;
        assert_eq!(rows, [[Int(1), Int(3)], [Int(2), Int(2)]]);
    });
}
