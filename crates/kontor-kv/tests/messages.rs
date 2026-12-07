//! A client and a storage node that exchange only bytes (spec doc 15 §9):
//! the client follows the log by reading and checking every frame, and
//! refuses a node that does not keep its word.

#![expect(
    clippy::unwrap_used,
    reason = "test-only crate: a panic is a test failure (D-76)"
)]

extern crate alloc;

#[path = "messages/byzantine.rs"]
mod byzantine;
#[path = "messages/delegates.rs"]
mod delegates;
#[path = "messages/offline.rs"]
mod offline;

use alloc::rc::Rc;
use core::cell::{Cell, RefCell};

use kontor_caps::{
    BlockReader as _, BlockStore as _, IoError, MonoDuration, MonotonicClock as _, PageBuf,
    PeerIdentity, SegmentPos, Share as _,
};
use kontor_client::audit::{Event, What, Who};
use kontor_client::group::sign_application;
use kontor_client::keytree::Custody;
use kontor_client::{Client, Op, Opening, Signer, Value};
use kontor_crypto::{HolderKey, Pass, V1Chacha, kem, sig};
use kontor_kv::{Engine, KvError, Mirrors};
use kontor_log::check::PageSource as _;
use kontor_log::codec::Reader;
use kontor_log::control::{Body, Entry, Mode, Role};
use kontor_log::domain::{Policy, Terms};
use kontor_log::log::{CommitFrame, NodeApi as _};
use kontor_log::recovery::{Approval, Holder, Kind, Plan, Rule};
use kontor_log::store::{
    F_ACCEPT, F_COMMIT, F_CONTROL, F_RECEIPTS, F_RECERT, F_REWRITE, Frame, Store,
};
use kontor_mls::MlsMember;
use kontor_node::Node;
use kontor_page::page::page_hash;
use kontor_sim::{
    ClockFaults, DiskFaults, NetFaults, PerMillion, Sim, SimBlockStore, SimClock, SimDisk,
    SimEntropy, SimLink, SimRng, SimWallClock,
};
use kontor_types::{DomainId, KeyspaceId, LogTime, PageSize, PartitionId};
use kontor_wire::{Kept, Passed, Remote, Transport, serve};
use kontor_witness::note::{NoteKey, Verifier};
use kontor_witness::tree::Hash;
use kontor_witness::{Cosigner, Heads, Response, Witness};

type S = V1Chacha;
const DEVICE: PeerIdentity = PeerIdentity::from_bytes([5; 32]);
type Server = Node<S, SimBlockStore, SimWallClock>;
type Remotely = Client<S, Remote<S, Wire>, SimBlockStore, SimEntropy>;

const SIZE: PageSize = PageSize::MIN;
const KS: KeyspaceId = KeyspaceId::from_bytes([9; 16]);

/// No request is 0. Requests 4 to 9 write.
const HONEST: (u8, u8) = (0, 0);

/// Hands each request to the node in this process, as bytes.
struct Wire {
    node: Rc<Cell<Option<Server>>>,
    /// Acknowledge requests with these numbers, but do not pass them on.
    lying: Rc<Cell<(u8, u8)>>,
    link: SimLink,
    /// Whom the node takes the client for.
    device: Rc<Cell<Option<PeerIdentity>>>,
    /// Every request sent.
    sent: Rc<RefCell<Vec<Vec<u8>>>>,
    /// Damages this many answers in a million.
    mangle: Rc<Cell<u64>>,
    rng: Rc<RefCell<SimRng>>,
    /// Changes answers, given the request.
    forge: Rc<RefCell<Option<Forge>>>,
    /// Loses the answer to a transaction (request 5) that the node ordered,
    /// and the node with it, into `parked`.
    lose_writes: Rc<Cell<bool>>,
    parked: Rc<Cell<Option<Server>>>,
    /// Holds back the next request for a transaction (request 5), as a
    /// network that delivers it late, and the node with it, into `parked`.
    hold: Rc<Cell<bool>>,
    held: Rc<RefCell<Vec<Vec<u8>>>>,
    /// Loses the answer to the next request for a transaction, whatever
    /// it is, and the node with it, into `parked`.
    lose_next: Rc<Cell<bool>>,
    /// Every request for a transaction that reached the wire, with the
    /// first byte of the node's answer (`None`: held back) and whether
    /// the answer reached the client.
    orders: Rc<RefCell<Vec<Order>>>,
}

type Forge = Box<dyn FnMut(&[u8], &mut Vec<u8>)>;

/// The first log frame of this kind in the answer to request 10. Each is an
/// id, a kind, a length and a payload.
fn frame_of<'a>(request: &[u8], answer: &'a mut [u8], kind: u8) -> Option<&'a mut [u8]> {
    if request.first() != Some(&10) {
        return None;
    }
    let mut rest = answer.get_mut(1..)?;
    loop {
        let len = rest.get(9..13)?.try_into().unwrap();
        let len = usize::try_from(u32::from_be_bytes(len)).unwrap();
        let (frame, more) = rest.split_at_mut_checked(len.checked_add(13)?)?;
        if frame.get(8) == Some(&kind) {
            return Some(frame);
        }
        rest = more;
    }
}

/// Flips a bit, cuts the end off, or adds to it.
fn mangle(rng: &mut SimRng, b: &mut Vec<u8>) {
    match rng.below(4) {
        0 => b.truncate(rng.index(b.len().max(1))),
        1 => b.push(rng.below(256).try_into().unwrap()),
        _ if b.is_empty() => {}
        _ => {
            // Half the time near the start, where the structure is.
            let end = if rng.below(2) == 0 { 64 } else { b.len() };
            let i = rng.index(b.len().min(end));
            *b.get_mut(i).unwrap() ^= 1 << rng.below(8);
        }
    }
}

impl Wire {
    fn share(&self) -> Self {
        Self {
            node: Rc::clone(&self.node),
            lying: Rc::clone(&self.lying),
            link: self.link.share(),
            sent: Rc::clone(&self.sent),
            mangle: Rc::clone(&self.mangle),
            rng: Rc::clone(&self.rng),
            device: Rc::clone(&self.device),
            forge: Rc::clone(&self.forge),
            lose_writes: Rc::clone(&self.lose_writes),
            parked: Rc::clone(&self.parked),
            hold: Rc::clone(&self.hold),
            held: Rc::clone(&self.held),
            lose_next: Rc::clone(&self.lose_next),
            orders: Rc::clone(&self.orders),
        }
    }
}

/// A request for a transaction, as the wire saw it.
struct Order {
    request: Vec<u8>,
    said: Option<u8>,
    heard: bool,
}

impl Wire {
    fn damage(&self, answer: &mut Vec<u8>) {
        let mut rng = self.rng.borrow_mut();
        if rng.below(1_000_000) < self.mangle.get() {
            mangle(&mut rng, answer);
        }
    }
}

impl Transport for Wire {
    async fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, KvError> {
        self.sent.borrow_mut().push(request.to_vec());
        let (first, last) = self.lying.get();
        if (first..=last).contains(request.first().unwrap()) {
            return Ok(vec![0]);
        }
        self.link.trip().await.map_err(KvError::Io)?;
        // No node: it cannot be reached.
        let mut node = self.node.take().ok_or(KvError::Io(IoError::Device))?;
        let order = request.first() == Some(&5);
        if order && self.hold.replace(false) {
            self.held.borrow_mut().push(request.to_vec());
            self.orders.borrow_mut().push(Order {
                request: request.to_vec(),
                said: None,
                heard: false,
            });
            self.parked.set(Some(node));
            return Err(KvError::Io(IoError::Device));
        }
        let mut answer = serve::<S, _>(&mut node, self.device.get(), request).await;
        let lost = order
            && (self.lose_next.replace(false)
                || (self.lose_writes.get() && answer.first() == Some(&0)));
        if order {
            self.orders.borrow_mut().push(Order {
                request: request.to_vec(),
                said: answer.first().copied(),
                heard: !lost,
            });
        }
        if lost {
            // The node acted; then the answer is lost, and the node cannot
            // be reached until the test brings it back.
            self.parked.set(Some(node));
            return Err(KvError::Io(IoError::Device));
        }
        self.node.set(Some(node));
        self.damage(&mut answer);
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
    time: SimClock,
    home: SimDisk,
    custody: Custody<S>,
    entropy: Vec<SimEntropy>,
    alice: Signer<S>,
    bob: Signer<S>,
    dave: Signer<S>,
}

impl World {
    fn new(sim: &mut Sim, net: NetFaults) -> Self {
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
                lying: Rc::new(Cell::new(HONEST)),
                link: sim.link(net),
                device: Rc::new(Cell::new(Some(DEVICE))),
                sent: Rc::default(),
                mangle: Rc::default(),
                rng: Rc::new(RefCell::new(SimRng::from_seed(sim.seed()))),
                forge: Rc::default(),
                lose_writes: Rc::default(),
                parked: Rc::default(),
                hold: Rc::default(),
                held: Rc::default(),
                lose_next: Rc::default(),
                orders: Rc::default(),
            },
            disk,
            clock,
            time: sim.clock(),
            home: sim.disk(SIZE, 64, DiskFaults::NONE),
            custody: Custody::new(),
            alice: signer(),
            bob: signer(),
            dave: signer(),
            entropy: (0..4).map(|_| sim.entropy()).collect(),
        }
    }

    async fn sleep(&self, hours: u64) {
        let d = MonoDuration::from_millis(hours.saturating_mul(3_600_000)).unwrap();
        let until = self.time.now().checked_add(d).unwrap();
        self.time.sleep_until(until).await;
    }

    async fn create(&mut self) -> Remotely {
        let mut c = Client::create(
            Remote::connect(self.wire.share()).await.unwrap(),
            vec![self.home.store()],
            self.entropy.pop().unwrap(),
            self.custody.share(),
            DomainId::from_bytes([7; 16]),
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

    /// A node recovered from a copy of this one's disk.
    async fn restarted(&self) -> Server {
        self.restarted_without(&[]).await
    }

    /// The same, after these pages were lost.
    async fn restarted_without(&self, lost: &[[u8; 32]]) -> Server {
        copy(&self.disk, &self.clock, lost).await.0
    }

    /// A client that knows only the keys, as after losing its device.
    async fn newcomer(
        &mut self,
        wire: Wire,
    ) -> Result<Opening<S, Remote<S, Wire>, SimBlockStore, SimEntropy>, KvError> {
        let mut o = Opening::new(
            Remote::connect(wire).await?,
            vec![self.home.store()],
            self.entropy.pop().unwrap(),
            self.custody.share(),
        )
        .await?;
        o.catch_up().await?;
        Ok(o)
    }

    async fn open(&mut self) -> Result<Remotely, KvError> {
        let mut o = Opening::new(
            Remote::connect(self.wire.share()).await?,
            vec![self.home.store()],
            self.entropy.pop().unwrap(),
            self.custody.share(),
        )
        .await?;
        o.catch_up().await?;
        o.check(None)?;
        o.finish().await
    }
}

/// A node recovered from a copy of `disk`, after these pages were lost.
async fn copy(disk: &SimDisk, clock: &SimWallClock, lost: &[[u8; 32]]) -> (Server, SimDisk) {
    let copy = SimDisk::new(SIZE, 64, DiskFaults::NONE, SimRng::from_seed(5));
    let (from, to) = (disk.store(), copy.store());
    for i in 0..u64::try_from(disk.len()).unwrap() {
        let mut page = PageBuf::zeroed(SIZE).unwrap();
        let at = SegmentPos::new(i / 64, i % 64);
        from.read(at, &mut page).await.unwrap();
        if lost.contains(&page_hash::<S>(page.as_bytes())) {
            page = PageBuf::zeroed(SIZE).unwrap();
        }
        to.append(&page).await.unwrap();
    }
    let store = Store::new(vec![to], SIZE).unwrap();
    let node = Node::open(store, vec![clock.share()]).await.unwrap().0;
    (node, copy)
}

fn run<Fut: Future<Output = ()> + 'static>(seed: u64, f: impl FnOnce(World) -> Fut) {
    run_over(NetFaults::NONE, seed, f);
}

fn run_over<Fut: Future<Output = ()> + 'static>(
    net: NetFaults,
    seed: u64,
    f: impl FnOnce(World) -> Fut,
) {
    let mut sim = Sim::new(seed);
    let world = World::new(&mut sim, net);
    sim.run(Box::pin(f(world))).unwrap().completed().unwrap();
}

#[test]
fn a_client_works_over_messages() {
    run(1, |mut w| async move {
        let mut c = w.create().await;
        let p = c
            .create_partition(&w.alice, KS, Mode::Serializable, [&w.alice, &w.bob])
            .await
            .unwrap();
        let mut t = c.begin(p).unwrap();
        t.put(b"a", b"1");
        t.write(Op::Put {
            key: b"s".to_vec(),
            value: b"2".to_vec(),
            subject: Some(b"erin".to_vec()),
        });
        c.commit(t, &w.dave).await.unwrap();

        // Errors arrive as the node raised them.
        let mut stale = c.begin(p).unwrap();
        c.txn_get(&mut stale, b"a").await.unwrap();
        let mut t = c.begin(p).unwrap();
        t.put(b"a", b"3");
        c.commit(t, &w.dave).await.unwrap();
        stale.put(b"b", b"4");
        assert_eq!(
            c.commit(stale, &w.dave).await.unwrap_err(),
            KvError::Conflict
        );

        c.rekey(p, &w.alice, [&w.alice, &w.bob], &[&w.alice, &w.bob])
            .await
            .unwrap();
        let read = |v: &[u8]| Ok(Some(Value::Bytes(v.to_vec())));
        assert_eq!(c.get(p, b"a", None).await, read(b"3"));
        assert_eq!(c.get(p, b"s", None).await, read(b"2"));

        c.rekey(p, &w.alice, [&w.alice, &w.bob], &[&w.alice, &w.bob])
            .await
            .unwrap();

        // A client that opens again follows the whole log.
        drop(c);
        let mut c = w.open().await.unwrap();
        assert_eq!(c.get(p, b"a", None).await, read(b"3"));
        let mut t = c.begin(p).unwrap();
        t.put(b"a", b"5");
        c.commit(t, &w.dave).await.unwrap();
        assert_eq!(c.get(p, b"a", None).await, read(b"5"));
    });
}

#[test]
fn an_acknowledged_write_must_be_in_the_log() {
    run(2, |mut w| async move {
        let mut c = w.create().await;
        let p = c
            .create_partition(&w.alice, KS, Mode::Serializable, [&w.alice, &w.bob])
            .await
            .unwrap();
        w.wire.lying.set((4, 9));
        let mut t = c.begin(p).unwrap();
        t.put(b"a", b"1");
        assert_eq!(c.commit(t, &w.dave).await.unwrap_err(), KvError::Corrupt);
        assert_eq!(c.heartbeat(&w.alice).await, Err(KvError::Corrupt));
    });
}

/// Whatever a client sends, the log stays readable: the node checks a request
/// completely before it writes anything.
#[test]
fn a_hostile_client_cannot_damage_the_log() {
    run(3, |mut w| async move {
        let mut c = w.create().await;
        let p = c
            .create_partition(&w.alice, KS, Mode::Serializable, [&w.alice, &w.bob])
            .await
            .unwrap();
        let mut t = c.begin(p).unwrap();
        t.put(b"a", b"1");
        c.commit(t, &w.dave).await.unwrap();

        let mut r: Remote<S, Wire> = Remote::connect(w.wire.share()).await.unwrap();
        let mut frames = Vec::new();
        while let Some(f) = r
            .frame(frames.last().map_or(0, |f: &Frame| f.id + 1))
            .await
            .unwrap()
        {
            frames.push(f);
        }
        let of = |kind| frames.iter().rfind(|f| f.kind == kind).unwrap();

        // A control entry that was already applied.
        let entry = Entry::decode(&of(F_CONTROL).payload).unwrap();
        assert!(r.append_control(entry).await.is_err());
        // Rewrites and a re-certification that mean nothing.
        let junk = vec![0; 40];
        assert!(
            r.put_rewrites(&[], core::slice::from_ref(&junk))
                .await
                .is_err()
        );
        assert!(r.recertify(&junk).await.is_err());
        // Pages in use.
        let live = CommitFrame::<S>::decode(&of(F_COMMIT).payload).unwrap();
        let pages = live.signed.manifest().pages.clone();
        assert!(c.reclaim(&w.alice, pages).await.is_err());
        // A correct tree without its pages.
        let mut a = c.rebuild(p, &w.alice).await.unwrap();
        let b = c.rebuild(p, &w.bob).await.unwrap();
        a.pages.clear();
        assert!(r.accept(p, a, b).await.is_err());

        let mut t = c.begin(p).unwrap();
        t.put(b"b", b"2");
        c.commit(t, &w.dave).await.unwrap();

        // The node restarts from its disk and has all of it.
        drop((c, r, w.wire.node.take()));
        let mirrors = Mirrors {
            node: vec![w.disk.store()],
            client: vec![w.home.store()],
        };
        let (clock, e) = (w.clock.share(), w.entropy.pop().unwrap());
        let (mut kv, found) =
            Engine::<S, _, _, _>::open(mirrors, SIZE, vec![clock], e, w.custody.share(), None)
                .await
                .unwrap();
        assert_eq!((found.discarded, found.stopped), (0, None));
        for (k, v) in [(b"a", b"1"), (b"b", b"2")] {
            let want = Some(Value::Bytes(v.to_vec()));
            assert_eq!(kv.get(p, k, None).await, Ok(want));
        }
    });
}

/// A node that restarts without its newest commit must not go on as if it had
/// never acknowledged it: a client that saw the commit notices.
#[test]
fn a_connected_client_notices_a_lost_commit() {
    run(4, |mut w| async move {
        let mut c = w.create().await;
        let p = c
            .create_partition(&w.alice, KS, Mode::Serializable, [&w.alice, &w.bob])
            .await
            .unwrap();
        // The node as it was before the last commit.
        let before = w.restarted().await;
        let mut t = c.begin(p).unwrap();
        t.put(b"a", b"1");
        c.commit(t, &w.dave).await.unwrap();
        w.wire.node.set(Some(before));

        let mut t = c.begin(p).unwrap();
        t.put(b"b", b"2");
        let r = c.commit(t, &w.dave).await;
        assert!(r.is_err(), "{r:?}");
    });
}

/// Requests and answers get lost. Each commit still happens exactly once,
/// since the client finds out from the log whether a lost one did.
#[test]
fn a_breaking_network_loses_and_repeats_nothing() {
    let net = NetFaults {
        max_delay_ms: 50,
        breaks: PerMillion::new(50_000).unwrap(),
    };
    for seed in 0..40 {
        run_over(net, seed, |mut w| async move {
            let mut c = w.create().await;
            let both = [&w.alice, &w.bob];
            let p = c
                .create_partition(&w.alice, KS, Mode::Mergeable, both)
                .await
                .unwrap();
            for round in 1..=3 {
                for _ in 0..5 {
                    let mut t = c.begin(p).unwrap();
                    t.write(Op::Add {
                        key: b"n".to_vec(),
                        delta: 1,
                        subject: None,
                    });
                    c.commit(t, &w.dave).await.unwrap();
                }
                let want = Ok(Some(Value::Counter(round * 5)));
                assert_eq!(c.get(p, b"n", None).await, want);
                c.rekey(p, &w.alice, both, &both).await.unwrap();
                assert_eq!(c.get(p, b"n", None).await, want);
            }
            assert!(w.wire.link.broken() > 0);
            drop(c);
            let mut c = w.open().await.unwrap();
            let want = Ok(Some(Value::Counter(15)));
            assert_eq!(c.get(p, b"n", None).await, want);
        });
    }
}

/// Requests and answers damaged at random: neither side panics, the node's
/// log stays whole, and the client never reads a wrong value.
#[test]
fn damaged_messages_do_no_harm() {
    for seed in 0..12 {
        run(seed, |mut w| async move {
            let mut c = w.create().await;
            let both = [&w.alice, &w.bob];
            let p = c
                .create_partition(&w.alice, KS, Mode::Serializable, both)
                .await
                .unwrap();
            for v in [b"1", b"2"] {
                let mut t = c.begin(p).unwrap();
                t.put(b"a", v);
                c.commit(t, &w.dave).await.unwrap();
                c.rekey(p, &w.alice, both, &both).await.unwrap();
            }
            let want = Ok(Some(Value::Bytes(b"2".to_vec())));

            let sent = w.wire.sent.take();
            let mut node = w.wire.node.take().unwrap();
            for r in &sent {
                for _ in 0..4 {
                    let mut r = r.clone();
                    mangle(&mut w.wire.rng.borrow_mut(), &mut r);
                    serve::<S, _>(&mut node, Some(DEVICE), &r).await;
                }
            }
            w.wire.node.set(Some(node));
            assert_eq!(c.get(p, b"a", None).await, want);

            w.wire.mangle.set(100_000);
            for _ in 0..20 {
                if let Ok(mut c) = w.open().await {
                    let got = c.get(p, b"a", None).await;
                    assert!(got.is_err() || got == want, "{got:?}");
                }
                w.entropy
                    .push(SimEntropy::new(w.wire.rng.borrow_mut().fork()));
            }
            w.wire.mangle.set(0);
            w.wire.node.set(Some(w.restarted().await));
            let mut c = w.open().await.unwrap();
            assert_eq!(c.get(p, b"a", None).await, want);
        });
    }
}

/// Two clients with the same keys, each its own author, use the node at once.
/// Each sees the other's
/// commits, and a transaction that read what the other has since changed is
/// refused.
#[test]
fn clients_share_a_node() {
    run(6, |mut w| async move {
        let mut a = w.create().await;
        let both = [&w.alice, &w.bob];
        let p = a
            .create_partition(&w.alice, KS, Mode::Serializable, both)
            .await
            .unwrap();
        let mut b = w.open().await.unwrap();
        for i in 0..6u8 {
            let (c, author) = if i % 2 == 0 {
                (&mut a, &w.dave)
            } else {
                (&mut b, &w.bob)
            };
            let mut t = c.begin(p).unwrap();
            t.put(&[i], &[i]);
            c.commit(t, author).await.unwrap();
        }
        a.catch_up().await.unwrap();
        for c in [&mut a, &mut b] {
            for i in 0..6u8 {
                let want = Some(Value::Bytes(vec![i]));
                assert_eq!(c.get(p, &[i], None).await, Ok(want));
            }
        }

        let mut slow = a.begin(p).unwrap();
        a.txn_get(&mut slow, &[0]).await.unwrap();
        let mut t = b.begin(p).unwrap();
        t.put(&[0], b"new");
        b.commit(t, &w.bob).await.unwrap();
        slow.put(&[1], b"late");
        let r = a.commit(slow, &w.dave).await;
        assert_eq!(r.unwrap_err(), KvError::Conflict);

        // Following the log is all it takes to go on.
        a.catch_up().await.unwrap();
        let mut again = a.begin(p).unwrap();
        let got = a.txn_get(&mut again, &[0]).await;
        assert_eq!(got, Ok(Some(Value::Bytes(b"new".to_vec()))));
        again.put(&[1], b"late");
        a.commit(again, &w.dave).await.unwrap();

        // One rebuilds and re-keys while the other looks away.
        let (x, y) = (
            a.rebuild(p, &w.alice).await.unwrap(),
            a.rebuild(p, &w.bob).await.unwrap(),
        );
        a.accept(p, x, y).await.unwrap();
        let mut t = b.begin(p).unwrap();
        t.put(&[2], b"after");
        b.commit(t, &w.bob).await.unwrap();
        a.catch_up().await.unwrap();
        for c in [&mut a, &mut b] {
            for (k, v) in [(0u8, &b"new"[..]), (1, b"late"), (2, b"after")] {
                let want = Some(Value::Bytes(v.to_vec()));
                assert_eq!(c.get(p, &[k], None).await, Ok(want));
            }
        }
    });
}

/// A witness in this process.
struct Notary {
    witness: Rc<Cell<Option<Witness<Memory>>>>,
    known: Verifier,
    log: NoteKey,
}

#[derive(Default)]
struct Memory(Option<(u64, Hash)>);

impl Heads for Memory {
    async fn get(&self, _: &str) -> Result<Option<(u64, Hash)>, IoError> {
        Ok(self.0)
    }

    async fn put(&mut self, _: &str, size: u64, root: Hash) -> Result<(), IoError> {
        self.0 = Some((size, root));
        Ok(())
    }
}

impl Notary {
    fn new() -> Self {
        let key = NoteKey::witness("witness.test", &[1; 32]).unwrap();
        let log = NoteKey::log("kontor.test/log", &[2; 32]).unwrap();
        let known = key.verifier().clone();
        let logs = vec![log.verifier().clone()];
        let witness = Witness::new(key, logs, Memory::default());
        Self {
            witness: Rc::new(Cell::new(Some(witness))),
            known,
            log,
        }
    }

    fn post(&self) -> Post {
        Post(Rc::clone(&self.witness))
    }
}

struct Post(Rc<Cell<Option<Witness<Memory>>>>);

impl Cosigner for Post {
    async fn add_checkpoint(&mut self, request: &str) -> Result<Response, IoError> {
        let mut w = self.0.take().unwrap();
        let r = w.add_checkpoint(request, 1_800_000_000).await;
        self.0.set(Some(w));
        Ok(r)
    }
}

async fn put(c: &mut Remotely, p: PartitionId, author: &Signer<S>, k: &[u8], v: &[u8]) {
    let mut t = c.begin(p).unwrap();
    t.put(k, v);
    c.commit(t, author).await.unwrap();
}

/// Forging: whatever the node changes in a page or a log entry, the client
/// refuses it.
#[test]
fn a_forging_node_is_caught() {
    run(10, |mut w| async move {
        let mut c = w.create().await;
        let both = [&w.alice, &w.bob];
        let p = c
            .create_partition(&w.alice, KS, Mode::Serializable, both)
            .await
            .unwrap();
        put(&mut c, p, &w.dave, b"a", b"1").await;
        c.rekey(p, &w.alice, both, &both).await.unwrap();
        put(&mut c, p, &w.dave, b"a", b"2").await;
        drop(c);

        // Request 10 reads frames; request 2 reads a page.
        let kinds = [F_CONTROL, F_COMMIT, F_REWRITE, F_RECERT, F_ACCEPT];
        for kind in kinds.into_iter().map(Some).chain([None]) {
            for part in [2, 3, 5] {
                let seen = Rc::new(Cell::new(0));
                let count = Rc::clone(&seen);
                *w.wire.forge.borrow_mut() = Some(Box::new(move |request, answer| {
                    let hit = match kind {
                        Some(k) => frame_of(request, answer, k),
                        None => (request.first() == Some(&2)).then_some(&mut answer[..]),
                    };
                    if let Some(bytes) = hit {
                        count.set(count.get() + 1);
                        let at = bytes.len() / part;
                        *bytes.get_mut(at).unwrap() ^= 4;
                    }
                }));
                let r = match w.newcomer(w.wire.share()).await {
                    Ok(o) => match o.finish().await {
                        Ok(mut c) => c.get(p, b"a", None).await.map(|_| ()),
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(e),
                };
                assert!(seen.get() == 0 || r.is_err(), "kind {kind:?}, part {part}");
                assert!(seen.get() > 0 || kind == Some(F_ACCEPT), "kind {kind:?}");
                w.entropy
                    .push(SimEntropy::new(w.wire.rng.borrow_mut().fork()));
            }
        }
        *w.wire.forge.borrow_mut() = None;
    });
}

/// Reading the log does not take a round trip for each entry.
#[test]
fn a_log_is_read_in_batches() {
    run(19, |mut w| async move {
        let mut c = w.create().await;
        let both = [&w.alice, &w.bob];
        let p = c
            .create_partition(&w.alice, KS, Mode::Serializable, both)
            .await
            .unwrap();
        for _ in 0..50 {
            put(&mut c, p, &w.dave, b"a", b"1").await;
        }
        drop(c);
        w.wire.sent.borrow_mut().clear();
        let o = w.newcomer(w.wire.share()).await.unwrap();
        o.finish().await.unwrap();
        let sent = w.wire.sent.borrow();
        assert!(sent.iter().filter(|r| r.first() == Some(&10)).count() < 10);
    });
}

async fn whole_log<T: Transport>(t: T) -> Vec<(u64, Vec<u8>)> {
    let mut node = Remote::<S, T>::connect(t).await.unwrap();
    let (mut log, mut next) = (Vec::new(), 0);
    while let Some(f) = node.frame(next).await.unwrap() {
        next = f.id.checked_add(1).unwrap();
        log.push((f.id, f.payload));
    }
    log
}

/// A client with a copy of the log reads only what is new, and notices if the
/// node's log is another one.
#[test]
fn a_log_is_read_once() {
    run(20, |mut w| async move {
        let copy = SimDisk::new(SIZE, 64, DiskFaults::NONE, SimRng::from_seed(7));
        let mut c = w.create().await;
        let both = [&w.alice, &w.bob];
        let p = c
            .create_partition(&w.alice, KS, Mode::Serializable, both)
            .await
            .unwrap();
        for _ in 0..20 {
            put(&mut c, p, &w.dave, b"a", b"1").await;
        }
        let earlier = w.restarted().await;
        let bytes = Rc::new(Cell::new(0));
        let sum = Rc::clone(&bytes);
        w.wire.forge.replace(Some(Box::new(move |request, answer| {
            if request.first() == Some(&10) {
                sum.set(sum.get() + answer.len());
            }
        })));
        let mut read = Vec::new();
        for round in 0..4 {
            if round > 1 {
                put(&mut c, p, &w.dave, b"a", b"2").await;
            }
            let all = whole_log(w.wire.share()).await;
            bytes.set(0);
            let kept = Kept::<S, _, _>::open(w.wire.share(), vec![copy.store()], SIZE);
            assert_eq!(whole_log(kept.await.unwrap()).await, all);
            read.push(bytes.get());
        }
        let (whole, more) = read.split_first().unwrap();
        assert!(more.iter().all(|n| n * 4 < *whole), "{read:?}");

        // The node goes back, and then other entries follow.
        w.wire.node.set(Some(earlier));
        for _ in 0..3 {
            let kept = Kept::<S, _, _>::open(w.wire.share(), vec![copy.store()], SIZE);
            assert_eq!(kept.await.err(), Some(KvError::Rollback));
            let mut node = w.wire.node.take().unwrap();
            node.log_receipts().await.unwrap();
            w.wire.node.set(Some(node));
        }
    });
}

/// Replaying: an old log entry or another page in place of the one asked for.
#[test]
fn a_replaying_node_is_caught() {
    run(11, |mut w| async move {
        let mut c = w.create().await;
        let both = [&w.alice, &w.bob];
        let p = c
            .create_partition(&w.alice, KS, Mode::Serializable, both)
            .await
            .unwrap();
        for v in [b"1", b"2", b"3"] {
            put(&mut c, p, &w.dave, b"a", v).await;
        }
        // Every answer to a request of this kind is the first one given.
        for tag in [2, 10] {
            let mut first: Option<Vec<u8>> = None;
            *w.wire.forge.borrow_mut() = Some(Box::new(move |request, answer| {
                if request.first() == Some(&tag) {
                    answer.clone_from(first.get_or_insert_with(|| answer.clone()));
                }
            }));
            let r = match w.newcomer(w.wire.share()).await {
                Ok(o) => match o.finish().await {
                    Ok(mut c) => c.get(p, b"a", None).await.map(|_| ()),
                    Err(e) => Err(e),
                },
                Err(e) => Err(e),
            };
            assert!(r.is_err(), "request {tag}");
        }
        *w.wire.forge.borrow_mut() = None;
    });
}

/// Withholding and rolling back: a client that knows nothing but its keys
/// learns from the witness that there is more than the node shows. The commits
/// it would otherwise have missed are the newest, which no checkpoint of its
/// own covers.
#[test]
fn a_withholding_node_is_caught() {
    run(12, |mut w| async move {
        let mut c = w.create().await;
        let both = [&w.alice, &w.bob];
        let p = c
            .create_partition(&w.alice, KS, Mode::Serializable, both)
            .await
            .unwrap();
        put(&mut c, p, &w.dave, b"a", b"1").await;
        let before = w.restarted().await;
        put(&mut c, p, &w.dave, b"a", b"2").await;
        let n = Notary::new();
        let time = c.attest(&mut n.post(), &n.known, &n.log).await;
        assert_eq!(time, Ok(1_800_000_000));
        drop(c);

        let now = w.wire.node.replace(Some(before));
        let mut o = w.newcomer(w.wire.share()).await.unwrap();
        // Nothing the client holds shows it. The witness does, and so would
        // another client.
        assert_eq!(o.check(None), Ok(()));
        let r = o.attest(&mut n.post(), &n.known, &n.log).await;
        assert_eq!(r, Err(KvError::Rollback));
        drop(o);

        w.wire.node.set(now);
        let mut o = w.newcomer(w.wire.share()).await.unwrap();
        let r = o.attest(&mut n.post(), &n.known, &n.log).await;
        assert_eq!(r, Ok(1_800_000_000));

        // A page it will not hand over: the read fails, and finds no older
        // value instead.
        let mut c = o.finish().await.unwrap();
        let (x, y) = (
            c.rebuild(p, &w.alice).await.unwrap(),
            c.rebuild(p, &w.bob).await.unwrap(),
        );
        c.accept(p, x, y).await.unwrap();
        drop(c);
        let mut c = w.open().await.unwrap();
        *w.wire.forge.borrow_mut() = Some(Box::new(|request, answer| {
            if request.first() == Some(&2) {
                // The code for `Missing`.
                *answer = vec![5];
            }
        }));
        assert_eq!(c.get(p, b"a", None).await, Err(KvError::Missing));
    });
}

/// Forking: the node keeps two histories and shows each client one.
#[test]
fn a_forking_node_is_caught() {
    run(13, |mut w| async move {
        let mut a = w.create().await;
        let both = [&w.alice, &w.bob];
        let p = a
            .create_partition(&w.alice, KS, Mode::Serializable, both)
            .await
            .unwrap();
        let mut other = w.wire.share();
        other.node = Rc::new(Cell::new(Some(w.restarted().await)));
        let o = w.newcomer(other).await.unwrap();
        let mut b = o.finish().await.unwrap();

        let n = Notary::new();
        put(&mut a, p, &w.dave, b"a", b"1").await;
        put(&mut b, p, &w.bob, b"a", b"2").await;
        assert!(a.attest(&mut n.post(), &n.known, &n.log).await.is_ok());
        // The two clients need no witness to find out, if they talk.
        let (said_a, said_b) = (
            a.gossip(&n.log).await.unwrap(),
            b.gossip(&n.log).await.unwrap(),
        );
        assert_eq!(a.compare(&said_a, &n.log).await, Ok(()));
        assert_eq!(a.compare(&said_b, &n.log).await, Err(KvError::Fork));
        assert_eq!(b.compare(&said_a, &n.log).await, Err(KvError::Fork));
        let forged = said_a.replace("log\n", "log2\n");
        let r = a.compare(&forged, &n.log).await;
        assert_eq!(r, Err(KvError::Unauthorized));
        // As long, and longer.
        for _ in 0..2 {
            let r = b.attest(&mut n.post(), &n.known, &n.log).await;
            assert_eq!(r, Err(KvError::Fork));
            put(&mut b, p, &w.bob, b"b", b"3").await;
        }
        assert!(a.attest(&mut n.post(), &n.known, &n.log).await.is_ok());
    });
}

/// Witnesses also cover an engine whose node is in the same process.
#[test]
fn an_engine_is_witnessed_alike() {
    run(14, |mut w| async move {
        let mut c = w.create().await;
        let both = [&w.alice, &w.bob];
        let p = c
            .create_partition(&w.alice, KS, Mode::Serializable, both)
            .await
            .unwrap();
        put(&mut c, p, &w.dave, b"a", b"1").await;
        let n = Notary::new();
        assert!(c.attest(&mut n.post(), &n.known, &n.log).await.is_ok());
        c.rekey(p, &w.alice, both, &both).await.unwrap();
        drop((c, w.wire.node.take()));

        let mirrors = Mirrors {
            node: vec![w.disk.store()],
            client: vec![w.home.store()],
        };
        let (clock, e) = (w.clock.share(), w.entropy.pop().unwrap());
        let (mut kv, _) =
            Engine::<S, _, _, _>::open(mirrors, SIZE, vec![clock], e, w.custody.share(), None)
                .await
                .unwrap();
        for i in 0..3u8 {
            let mut t = kv.begin(p).unwrap();
            t.put(&[i], b"2");
            kv.commit(t, &w.dave).await.unwrap();
            assert!(kv.attest(&mut n.post(), &n.known, &n.log).await.is_ok());
            kv.rekey(p, &w.alice, both, &both).await.unwrap();
        }
        assert!(kv.attest(&mut n.post(), &n.known, &n.log).await.is_ok());
    });
}

/// Another domain reads a partition only with the keys it was given (D-22).
#[test]
fn another_domain_reads_only_what_it_was_given() {
    run(15, |mut w| async move {
        let to = DomainId::from_bytes([8; 16]);
        let mut e = w.entropy.pop().unwrap();
        let (secret, public) = kem::generate(&mut e).unwrap();
        let (wrong, _) = kem::generate(&mut e).unwrap();
        let mut c = w.create().await;
        let both = [&w.alice, &w.bob];
        let mode = Mode::Serializable;
        let p = c.create_partition(&w.alice, KS, mode, both).await.unwrap();
        let private = c.create_partition(&w.alice, KS, mode, both).await.unwrap();
        put(&mut c, p, &w.dave, b"a", b"1").await;
        put(&mut c, private, &w.dave, b"a", b"1").await;
        let secretly = |key: &[u8], subject: &[u8]| Op::Put {
            key: key.to_vec(),
            value: b"2".to_vec(),
            subject: Some(subject.to_vec()),
        };
        c.grant_shred(&w.alice, w.alice.id()).await.unwrap();
        for s in [b"erin", b"gone"] {
            let mut t = c.begin(p).unwrap();
            t.write(secretly(s, s));
            c.commit(t, &w.dave).await.unwrap();
        }
        c.rekey(p, &w.alice, both, &both).await.unwrap();
        put(&mut c, p, &w.dave, b"b", b"3").await;

        // Only an admin shares, and the keys are sealed.
        let r = c.share_partition(&w.dave, p, to, &public).await;
        assert_eq!(r.unwrap_err(), KvError::Unauthorized);
        let share = c.share_partition(&w.alice, p, to, &public).await.unwrap();

        // A guest: it has its own storage and no keys.
        let home = SimDisk::new(SIZE, 64, DiskFaults::NONE, SimRng::from_seed(6));
        let remote = Remote::connect(w.wire.share()).await.unwrap();
        let mut o = Opening::<S, _, _, _>::guest(remote, vec![home.store()], e, Custody::new())
            .await
            .unwrap();
        o.catch_up().await.unwrap();
        let mut g = o.finish().await.unwrap();
        assert_eq!(g.get(p, b"a", None).await, Err(KvError::KeyCustody));
        let r = g.receive_share(&share, to, &wrong).await;
        assert_eq!(r, Err(KvError::KeyCustody));
        let other = DomainId::from_bytes([9; 16]);
        let r = g.receive_share(&share, other, &secret).await;
        assert_eq!(r, Err(KvError::Unauthorized));
        let mut forged = share.clone();
        *forged.last_mut().unwrap() ^= 1;
        let r = g.receive_share(&forged, to, &secret).await;
        assert_eq!(r, Err(KvError::Unauthorized));

        assert_eq!(g.receive_share(&share, to, &secret).await, Ok(p));
        let is = |v: &[u8]| Ok(Some(Value::Bytes(v.to_vec())));
        assert_eq!(g.get(p, b"a", None).await, is(b"1"));
        assert_eq!(g.get(p, b"b", None).await, is(b"3"));
        assert_eq!(g.get(p, b"erin", None).await, is(b"2"));
        assert_eq!(g.get(private, b"a", None).await, Err(KvError::KeyCustody));
        // It is not a member, whatever keys it has.
        let eve = Signer::new(sig::generate::<S, _>(&mut w.entropy.pop().unwrap()).unwrap());
        let mut t = g.begin(p).unwrap();
        t.put(b"a", b"9");
        assert_eq!(g.commit(t, &eve).await.unwrap_err(), KvError::Unauthorized);

        // A shred reaches the guest. So does a subject it has no key for,
        // which it must not take for a missing row.
        c.shred(&w.alice, p, b"gone").await.unwrap();
        let x = c.rebuild(p, &w.alice).await.unwrap();
        let y = c.rebuild(p, &w.bob).await.unwrap();
        c.accept(p, x, y).await.unwrap();
        assert_eq!(c.complete_shreds(&w.alice, p).await, Ok(1));
        g.catch_up().await.unwrap();
        assert_eq!(g.get(p, b"gone", None).await, Ok(None));
        let mut t = c.begin(p).unwrap();
        t.write(secretly(b"new", b"frank"));
        c.commit(t, &w.dave).await.unwrap();
        g.catch_up().await.unwrap();
        assert_eq!(g.get(p, b"new", None).await, Err(KvError::KeyCustody));

        // Access ends with the epoch, and starts again with another share.
        c.rotate_epoch(&w.alice, p).await.unwrap();
        put(&mut c, p, &w.dave, b"c", b"4").await;
        g.catch_up().await.unwrap();
        assert_eq!(g.get(p, b"c", None).await, Err(KvError::KeyCustody));
        let share = c.share_partition(&w.alice, p, to, &public).await.unwrap();
        g.catch_up().await.unwrap();
        assert_eq!(g.receive_share(&share, to, &secret).await, Ok(p));
        assert_eq!(g.get(p, b"c", None).await, is(b"4"));
        assert_eq!(g.get(p, b"new", None).await, is(b"2"));
    });
}

/// A delegate reads the rows written in its windows and nothing else, and
/// writes only where and while it may (D-7, D-126).
#[test]
fn a_delegate_reads_only_its_windows() {
    use kontor_client::delegation::{Attested, Grant, enclave_binding};
    /// A report the host checked: it binds these bytes.
    struct Report(Vec<u8>);
    impl Attested for Report {
        fn measurement(&self) -> &[u8] {
            b"code"
        }
        fn report_data(&self) -> &[u8] {
            &self.0
        }
    }
    run(16, |mut w| async move {
        let mut e = w.entropy.pop().unwrap();
        let (secret, public) = kem::generate(&mut e).unwrap();
        let (wrong, _) = kem::generate(&mut e).unwrap();
        let erin = Signer::new(sig::generate::<S, _>(&mut e).unwrap());
        let mut c = w.create().await;
        c.add_principal(&w.alice, erin.verifying_key(), Role::Delegate)
            .await
            .unwrap();
        let both = [&w.alice, &w.bob];
        let p = c
            .create_partition(&w.alice, KS, Mode::Serializable, both)
            .await
            .unwrap();
        // Hour 0: a and b. Hour 1: a again, and c. Hour 2: d.
        let hour = LogTime::from_u64(1_800_000_000_000).window();
        put(&mut c, p, &w.dave, b"a", b"0").await;
        put(&mut c, p, &w.dave, b"b", b"0").await;
        w.sleep(1).await;
        put(&mut c, p, &w.dave, b"a", b"1").await;
        put(&mut c, p, &w.dave, b"c", b"1").await;
        w.sleep(1).await;
        put(&mut c, p, &w.dave, b"d", b"2").await;
        let grant = |windows, write| Grant {
            delegate: erin.id(),
            partition: p,
            windows,
            write,
            to: &public,
            enclave: None,
        };

        // Only admins delegate, and only to delegates.
        let r = c.delegate(&w.dave, grant(hour + 1..=hour + 1, false)).await;
        assert_eq!(r.unwrap_err(), KvError::Unauthorized);
        let mut to_dave = grant(hour + 1..=hour + 1, false);
        to_dave.delegate = w.dave.id();
        assert_eq!(
            c.delegate(&w.alice, to_dave).await.unwrap_err(),
            KvError::Unauthorized
        );
        let r = c.delegate(&w.alice, grant(hour..=hour + 1000, false)).await;
        assert_eq!(r.unwrap_err(), KvError::TooLarge);
        // Bound to attested code, the report must bind the delegate's key.
        let elsewhere = Report(vec![0; 64]);
        let mut bound = grant(hour + 1..=hour + 1, false);
        bound.enclave = Some(&elsewhere);
        assert_eq!(
            c.delegate(&w.alice, bound).await.unwrap_err(),
            KvError::Unauthorized
        );
        let report = Report(enclave_binding::<S>(&public).to_vec());
        let mut bound = grant(hour + 1..=hour + 1, false);
        bound.enclave = Some(&report);
        c.delegate(&w.alice, bound).await.unwrap();
        let d = c.control().delegation(&erin.id(), &p).unwrap();
        assert!(d.enclave.is_some());
        let keys = c
            .delegate(&w.alice, grant(hour + 1..=hour + 1, false))
            .await
            .unwrap();
        assert!(
            c.control()
                .delegation(&erin.id(), &p)
                .unwrap()
                .enclave
                .is_none()
        );

        // The delegate: its own storage, and only the keys it was given.
        let home = SimDisk::new(SIZE, 64, DiskFaults::NONE, SimRng::from_seed(6));
        let remote = Remote::connect(w.wire.share()).await.unwrap();
        let mut o = Opening::<S, _, _, _>::guest(remote, vec![home.store()], e, Custody::new())
            .await
            .unwrap();
        o.catch_up().await.unwrap();
        let mut g = o.finish().await.unwrap();
        assert_eq!(g.get(p, b"a", None).await, Err(KvError::KeyCustody));
        let r = g.receive_delegation(&keys, erin.id(), &wrong).await;
        assert_eq!(r, Err(KvError::KeyCustody));
        let r = g.receive_delegation(&keys, w.dave.id(), &secret).await;
        assert_eq!(r, Err(KvError::Unauthorized));
        let mut forged = keys.clone();
        *forged.last_mut().unwrap() ^= 1;
        let r = g.receive_delegation(&forged, erin.id(), &secret).await;
        assert_eq!(r, Err(KvError::Unauthorized));
        assert_eq!(g.receive_delegation(&keys, erin.id(), &secret).await, Ok(p));

        // Rows written in hour 1 only: b and d read as absent, and a as
        // written in hour 1, not as its older value.
        let is = |v: &[u8]| Ok(Some(Value::Bytes(v.to_vec())));
        assert_eq!(g.get(p, b"a", None).await, is(b"1"));
        assert_eq!(g.get(p, b"c", None).await, is(b"1"));
        assert_eq!(g.get(p, b"b", None).await, Ok(None));
        assert_eq!(g.get(p, b"d", None).await, Ok(None));
        assert_eq!(seen(&mut g, p).await, [b"a".to_vec(), b"c".to_vec()]);
        // Rewritten outside its windows, a reads as absent, not as before.
        put(&mut c, p, &w.dave, b"a", b"2").await;
        g.catch_up().await.unwrap();
        assert_eq!(g.get(p, b"a", None).await, Ok(None));
        // The same from a tree.
        let x = c.rebuild(p, &w.alice).await.unwrap();
        let y = c.rebuild(p, &w.bob).await.unwrap();
        c.accept(p, x, y).await.unwrap();
        g.catch_up().await.unwrap();
        assert_eq!(g.get(p, b"a", None).await, Ok(None));
        assert_eq!(g.get(p, b"c", None).await, is(b"1"));
        assert_eq!(seen(&mut g, p).await, [b"c".to_vec()]);
        // It never rebuilds.
        assert!(g.rebuild(p, &erin).await.is_err());

        // It writes only when its delegation allows, in its windows. It has
        // no key for this hour yet.
        assert_eq!(
            try_put(&mut g, p, &erin, b"e", b"x").await.unwrap_err(),
            KvError::KeyCustody
        );
        // With the keys but no right to write, the node refuses.
        let keys = c
            .delegate(&w.alice, grant(hour + 1..=hour + 3, false))
            .await
            .unwrap();
        g.catch_up().await.unwrap();
        assert_eq!(g.receive_delegation(&keys, erin.id(), &secret).await, Ok(p));
        assert_eq!(
            try_put(&mut g, p, &erin, b"e", b"x").await.unwrap_err(),
            KvError::Unauthorized
        );
        let keys = c
            .delegate(&w.alice, grant(hour + 1..=hour + 3, true))
            .await
            .unwrap();
        g.catch_up().await.unwrap();
        assert_eq!(g.receive_delegation(&keys, erin.id(), &secret).await, Ok(p));
        try_put(&mut g, p, &erin, b"e", b"x").await.unwrap();
        c.catch_up().await.unwrap();
        assert_eq!(c.get(p, b"e", None).await, is(b"x"));
        assert_eq!(g.get(p, b"e", None).await, is(b"x"));
        // Past its last window, it has no key.
        w.sleep(2).await;
        assert_eq!(
            try_put(&mut g, p, &erin, b"e", b"y").await.unwrap_err(),
            KvError::KeyCustody
        );
        let keys = c
            .delegate(&w.alice, grant(hour + 4..=hour + 5, true))
            .await
            .unwrap();
        g.catch_up().await.unwrap();
        g.receive_delegation(&keys, erin.id(), &secret)
            .await
            .unwrap();
        try_put(&mut g, p, &erin, b"e", b"y").await.unwrap();
        // Narrowed to earlier hours, the node refuses this one, though the
        // delegate still has its key (a client that keeps the epoch).
        c.delegate_keeping_epoch(&w.alice, grant(hour + 1..=hour + 3, true))
            .await
            .unwrap();
        g.catch_up().await.unwrap();
        assert_eq!(
            try_put(&mut g, p, &erin, b"e", b"z").await.unwrap_err(),
            KvError::Unauthorized
        );
        // Narrowed as the client does it, the key opens nothing new.
        c.delegate(&w.alice, grant(hour + 4..=hour + 5, true))
            .await
            .unwrap();
        c.delegate(&w.alice, grant(hour + 1..=hour + 3, true))
            .await
            .unwrap();
        g.catch_up().await.unwrap();
        assert_eq!(
            try_put(&mut g, p, &erin, b"e", b"z").await.unwrap_err(),
            KvError::KeyCustody
        );

        // Ended early, it is gone from the log, and reads nothing written
        // after, as the epoch rotated.
        c.end_delegation(&w.alice, erin.id(), p).await.unwrap();
        assert!(c.control().delegation(&erin.id(), &p).is_none());
        g.catch_up().await.unwrap();
        assert!(try_put(&mut g, p, &erin, b"e", b"w").await.is_err());
        put(&mut c, p, &w.dave, b"f", b"4").await;
        g.catch_up().await.unwrap();
        assert_eq!(g.get(p, b"e", None).await, is(b"y"));
        assert_eq!(g.get(p, b"f", None).await, Ok(None));
    });
}

/// Writes one row.
async fn try_put(
    c: &mut Remotely,
    p: PartitionId,
    author: &Signer<S>,
    k: &[u8],
    v: &[u8],
) -> Result<(), KvError> {
    let mut t = c.begin(p)?;
    t.put(k, v);
    c.commit(t, author).await.map(|_| ())
}

/// A writer whose clock is far from the node's does not take the node's
/// word for the hour it writes in: a node could otherwise have every write
/// of the day sealed for the one hour a delegate holds (D-244).
#[test]
fn a_writer_refuses_a_node_whose_clock_is_far_from_its_own() {
    use kontor_caps::{ClockError, UnixTime, WallClock};
    struct Ahead(SimWallClock, u64);
    impl WallClock for Ahead {
        fn now(&self) -> Result<UnixTime, ClockError> {
            Ok(UnixTime::from_millis(self.0.now()?.to_millis() + self.1))
        }
    }
    run(19, |mut w| async move {
        let mut c = w.create().await;
        let both = [&w.alice, &w.bob];
        let p = c
            .create_partition(&w.alice, KS, Mode::Serializable, both)
            .await
            .unwrap();
        // Five minutes apart: within the tolerance.
        c.set_clock(Rc::new(Ahead(w.clock.share(), 5 * 60 * 1000)));
        put(&mut c, p, &w.dave, b"a", b"1").await;
        // Five hours: refused, and nothing written.
        c.set_clock(Rc::new(Ahead(w.clock.share(), 5 * 3_600_000)));
        let r = try_put(&mut c, p, &w.dave, b"b", b"1").await;
        assert_eq!(r, Err(KvError::Corrupt));
        c.set_clock(Rc::new(w.clock.share()));
        assert_eq!(c.get(p, b"b", None).await.unwrap(), None);
    });
}

/// A delegate that may write submits only its own writes: it cannot relay a
/// member's mergeable write, as a member can (doc 14 §8).
#[test]
fn a_delegate_does_not_relay_a_members_write() {
    use kontor_client::delegation::Grant;
    run(18, |mut w| async move {
        let mut e = w.entropy.pop().unwrap();
        let (secret, public) = kem::generate(&mut e).unwrap();
        let erin = Signer::new(sig::generate::<S, _>(&mut e).unwrap());
        let mut c = w.create().await;
        c.add_principal(&w.alice, erin.verifying_key(), Role::Delegate)
            .await
            .unwrap();
        let both = [&w.alice, &w.bob];
        let p = c
            .create_partition(&w.alice, KS, Mode::Mergeable, both)
            .await
            .unwrap();
        let hour = LogTime::from_u64(1_800_000_000_000).window();
        let grant = Grant {
            delegate: erin.id(),
            partition: p,
            windows: hour..=hour + 1,
            write: true,
            to: &public,
            enclave: None,
        };
        let keys = c.delegate(&w.alice, grant).await.unwrap();
        let home = SimDisk::new(SIZE, 64, DiskFaults::NONE, SimRng::from_seed(6));
        let remote = Remote::connect(w.wire.share()).await.unwrap();
        let mut o = Opening::<S, _, _, _>::guest(remote, vec![home.store()], e, Custody::new())
            .await
            .unwrap();
        o.catch_up().await.unwrap();
        let mut g = o.finish().await.unwrap();
        g.receive_delegation(&keys, erin.id(), &secret)
            .await
            .unwrap();
        g.set_clock(Rc::new(w.clock.share()));
        let add = |c: &mut Remotely| {
            let mut t = c.begin(p).unwrap();
            t.write(Op::Add {
                key: b"hits".to_vec(),
                delta: 1,
                subject: None,
            });
            t
        };

        // Dave's write it does not submit, though bob may.
        let t = add(&mut c);
        let prepared = c.prepare(&w.dave, &t).await.unwrap();
        g.catch_up().await.unwrap();
        assert_eq!(
            g.submit(&prepared, &erin).await.unwrap_err(),
            KvError::Unauthorized
        );
        c.submit(&prepared, &w.bob).await.unwrap();
        assert_eq!(
            c.get(p, b"hits", None).await.unwrap(),
            Some(Value::Counter(1))
        );
    });
}

/// A delegate runs statements that members signed, for them, on the rows of
/// its windows, and says what it ran (D-86).
#[test]
fn a_delegate_answers_signed_statements() {
    use kontor_caps::WallClock;
    use kontor_client::database::{Database, DbError};
    use kontor_client::delegation::{ASK_AHEAD, ASK_LIFE, Grant, ask, read_answer};
    use kontor_client::{For, SignedIr};
    use kontor_ir::Value::Int;
    use kontor_ir::version::Versioned;
    run(17, |mut w| async move {
        let mut e = w.entropy.pop().unwrap();
        let (secret, public) = kem::generate(&mut e).unwrap();
        let erin = Signer::new(sig::generate::<S, _>(&mut e).unwrap());
        let eve = Signer::new(sig::generate::<S, _>(&mut e).unwrap());
        let mut c = w.create().await;
        c.add_principal(&w.alice, erin.verifying_key(), Role::Delegate)
            .await
            .unwrap();
        let home = c.control().domain().unwrap();
        let mut db = Database::new(c).unwrap();
        let both = [&w.alice, &w.bob];
        for sql in [
            "CREATE KEYSPACE s",
            "CREATE TABLE s.t (id INT PRIMARY KEY, n INT)",
        ] {
            let st = kontor_sql::parse(sql).unwrap();
            db.define(&w.alice, both, &st).await.unwrap();
        }
        let insert = |sql: &str| kontor_sql::parse(sql).unwrap();
        let hour = LogTime::from_u64(1_800_000_000_000).window();
        let st = insert("INSERT INTO s.t VALUES (1, 10), (2, 20)");
        db.run(&w.dave, &st, &[]).await.unwrap();
        w.sleep(1).await;
        let st = insert("INSERT INTO s.t VALUES (3, 30)");
        db.run(&w.dave, &st, &[]).await.unwrap();

        // The table's rows of hour 1, and the tables' definitions.
        db.refresh().await.unwrap();
        let t = kontor_ir::Table::new("s", "t");
        let data = db
            .catalog()
            .table(&t)
            .unwrap()
            .places
            .values()
            .next()
            .unwrap()
            .partition;
        let c = db.client(home).unwrap();
        let schema = c.control().schema().unwrap().partition;
        let mut bundles = Vec::new();
        for (p, windows) in [(data, hour + 1..=hour + 1), (schema, 0..=hour + 1)] {
            let grant = Grant {
                delegate: erin.id(),
                partition: p,
                windows,
                write: false,
                to: &public,
                enclave: None,
            };
            bundles.push(c.delegate(&w.alice, grant).await.unwrap());
        }
        let home_disk = SimDisk::new(SIZE, 64, DiskFaults::NONE, SimRng::from_seed(6));
        let remote = Remote::connect(w.wire.share()).await.unwrap();
        let mut o =
            Opening::<S, _, _, _>::guest(remote, vec![home_disk.store()], e, Custody::new())
                .await
                .unwrap();
        o.catch_up().await.unwrap();
        let mut g = o.finish().await.unwrap();
        for b in &bundles {
            g.receive_delegation(b, erin.id(), &secret).await.unwrap();
        }
        g.set_clock(Rc::new(w.clock.share()));
        let mut delegate = Database::new(g).unwrap();

        // Dave asks; the delegate runs it for him, on hour 1's rows only.
        let mut ent = w.entropy.pop().unwrap();
        let select = |sql: &str| Versioned::new(kontor_sql::parse(sql).unwrap());
        let ir = select("SELECT id, n FROM s.t WHERE id >= $1");
        let now = || w.clock.now().unwrap().to_millis();
        let to = For {
            domain: home,
            delegate: erin.id(),
            at: now(),
        };
        let sign =
            |ir: &Versioned, ps: &[kontor_ir::Value], to: For, who: &Signer<S>, e: &mut _| {
                SignedIr::<S>::sign(ir, ps, to, who, e).unwrap()
            };
        let signed = sign(&ir, &[Int(1)], to, &w.dave, &mut ent);
        let (answer, audited) = delegate.answer(&erin, &ask(&signed)).await;
        let audited = audited.unwrap();
        assert_eq!((audited.author, audited.hash), (w.dave.id(), signed.hash()));
        let answer = read_answer(&answer).unwrap();
        assert_eq!(answer.columns, ["id", "n"]);
        assert_eq!(answer.rows, [[Int(3), Int(30)]]);
        let other = sign(&ir, &[Int(4)], to, &w.dave, &mut ent);
        let (answer, audited) = delegate.answer(&erin, &ask(&other)).await;
        assert!(read_answer(&answer).unwrap().rows.is_empty());
        assert_ne!(audited.unwrap().hash, signed.hash());

        let refused = |answer: &[u8], audited: &Option<_>| {
            matches!(read_answer(answer), Err(DbError::Delegate(_))) && audited.is_none()
        };
        // Not run twice.
        let (answer, audited) = delegate.answer(&erin, &ask(&signed)).await;
        assert!(refused(&answer, &audited));
        // Nobody else's signature counts: not someone outside the domain's,
        // not a delegate's, and not a changed statement's.
        for who in [&eve, &erin] {
            let signed = sign(&ir, &[Int(1)], to, who, &mut ent);
            let (answer, audited) = delegate.answer(&erin, &ask(&signed)).await;
            assert!(refused(&answer, &audited));
        }
        // Signed by eve, claimed as dave's.
        let by_eve = sign(&ir, &[Int(1)], to, &eve, &mut ent).encode();
        let mut claimed = by_eve.clone();
        let at = 4 + ir.encode().len();
        let author = claimed.get_mut(at..at + 16).unwrap();
        author.copy_from_slice(&w.dave.id().to_bytes());
        let claimed = SignedIr::<S>::decode(&claimed).unwrap();
        let (answer, audited) = delegate.answer(&erin, &ask(&claimed)).await;
        assert!(refused(&answer, &audited));
        // Any byte changed: the statement, the values, whom it is for, when,
        // or the nonce.
        let fresh = sign(&ir, &[Int(1)], to, &w.dave, &mut ent).encode();
        let values = at + 16 + 4;
        for i in [
            10,
            values + 2,
            values + 12,
            values + 30,
            values + 55,
            values + 60,
        ] {
            let mut changed = fresh.clone();
            *changed.get_mut(i).unwrap() ^= 1;
            let (answer, audited) = delegate.answer(&erin, &changed).await;
            assert!(refused(&answer, &audited), "byte {i}");
        }
        // For another delegate, or another domain.
        assert_ne!(home.to_bytes(), [0xd0; 16]);
        let elsewhere = [
            For {
                delegate: eve.id(),
                ..to
            },
            For {
                domain: kontor_types::DomainId::from_bytes([0xd0; 16]),
                ..to
            },
        ];
        for to in elsewhere {
            let signed = sign(&ir, &[Int(1)], to, &w.dave, &mut ent);
            let (answer, audited) = delegate.answer(&erin, &ask(&signed)).await;
            assert!(refused(&answer, &audited), "{to:?}");
        }
        // Signed before the delegate started answering, too far ahead, or
        // too long ago.
        let early = For {
            at: to.at - 1,
            ..to
        };
        let ahead = For {
            at: now() + ASK_AHEAD + 1,
            ..to
        };
        for to in [early, ahead] {
            let signed = sign(&ir, &[Int(1)], to, &w.dave, &mut ent);
            let (answer, audited) = delegate.answer(&erin, &ask(&signed)).await;
            assert!(refused(&answer, &audited));
        }
        let old = sign(&ir, &[Int(1)], For { at: now(), ..to }, &w.dave, &mut ent);
        let d = MonoDuration::from_millis(ASK_LIFE + 1).unwrap();
        w.time
            .sleep_until(w.time.now().checked_add(d).unwrap())
            .await;
        let (answer, audited) = delegate.answer(&erin, &ask(&old)).await;
        assert!(refused(&answer, &audited));

        // A statement that fails is still audited.
        let to = For { at: now(), ..to };
        let wrong = sign(&select("SELECT x FROM s.t"), &[], to, &w.dave, &mut ent);
        let (answer, audited) = delegate.answer(&erin, &ask(&wrong)).await;
        assert!(matches!(read_answer(&answer), Err(DbError::Delegate(_))));
        assert_eq!(audited.unwrap().hash, wrong.hash());
    });
}

/// The keys of the rows `g` reads in partition `p`.
async fn seen(g: &mut Remotely, p: PartitionId) -> Vec<Vec<u8>> {
    let rows = g.scan(p, &[], None, None).await.unwrap();
    rows.into_iter().map(|(k, _)| k).collect()
}

/// A parent's floor binds a child once the child accepts it, until the parent
/// ends the relationship (D-23, D-48).
#[test]
fn a_floor_holds_until_the_parent_lifts_it() {
    run(16, |mut w| async move {
        let mut c = w.create().await;
        let (child, parent) = (c.control().domain().unwrap(), DomainId::from_bytes([8; 16]));
        let mut e = w.entropy.pop().unwrap();
        let keys = [(); 3].map(|()| sig::generate::<S, _>(&mut e).unwrap());
        let mut offer = |by: usize, next: usize, number, floor| {
            let next = keys.get(next).unwrap().verifying_key();
            let t = Terms::offer(
                parent,
                child,
                number,
                floor,
                keys.get(by).unwrap(),
                next,
                &mut e,
            )
            .unwrap();
            Terms::<S>::decode(&t.encode()).unwrap()
        };
        let keep = |retention| Policy {
            retention,
            ..Policy::default()
        };
        let refused = Err(KvError::Unauthorized);

        // The policy comes first, then the floor under it.
        let t = || Some(keep(30));
        assert_eq!(c.accept_terms(&w.alice, offer(0, 0, 0, t())).await, refused);
        c.set_policy(&w.alice, keep(40)).await.unwrap();
        assert_eq!(c.accept_terms(&w.dave, offer(0, 0, 0, t())).await, refused);
        c.accept_terms(&w.alice, offer(0, 0, 0, t())).await.unwrap();
        assert_eq!(c.set_policy(&w.alice, keep(29)).await, refused);
        c.set_policy(&w.alice, keep(30)).await.unwrap();

        // Terms count once, and only from the parent.
        assert_eq!(c.accept_terms(&w.alice, offer(0, 0, 0, t())).await, refused);
        let r = c.accept_terms(&w.alice, offer(2, 2, 1, None)).await;
        assert!(r.is_err());
        // The parent changes its key.
        c.accept_terms(&w.alice, offer(0, 1, 1, t())).await.unwrap();
        assert!(
            c.accept_terms(&w.alice, offer(0, 1, 2, None))
                .await
                .is_err()
        );

        // A higher floor needs the child's consent.
        let raised = offer(1, 1, 2, Some(keep(90)));
        assert_eq!(c.accept_terms(&w.alice, raised).await, refused);
        assert_eq!(c.control().parent().unwrap().floor, keep(30));
        drop(c);

        // All of it is in the log. The parent lets go.
        let mut c = w.open().await.unwrap();
        assert_eq!(c.control().parent().unwrap().floor, keep(30));
        c.accept_terms(&w.alice, offer(1, 1, 2, None))
            .await
            .unwrap();
        c.set_policy(&w.alice, keep(0)).await.unwrap();
        assert!(c.control().parent().is_none());
    });
}

/// A device with its own keys: its storage, what it keeps in memory, and who
/// it is.
struct Device {
    home: SimDisk,
    custody: Custody<S>,
    signer: Signer<S>,
    rng: SimRng,
}

const DOMAIN: DomainId = DomainId::from_bytes([7; 16]);

fn sig_key(seed: u64) -> sig::SigningKey<S> {
    let mut rng = SimRng::from_seed(seed);
    sig::generate(&mut SimEntropy::new(rng.fork())).unwrap()
}

impl Device {
    fn new(seed: u64) -> Self {
        let key = sig_key(seed);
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

    /// Opens a client without keys.
    async fn guest(&mut self, w: &World) -> Remotely {
        let remote = Remote::connect(w.wire.share()).await.unwrap();
        let (home, e) = (vec![self.home.store()], self.entropy());
        let mut o = Opening::guest(remote, home, e, self.custody.share())
            .await
            .unwrap();
        o.catch_up().await.unwrap();
        o.finish().await.unwrap()
    }

    /// Opens a client that applies to join the domain's group.
    async fn apply(&mut self, w: &World) -> (Remotely, Vec<u8>) {
        let e = self.entropy();
        let (m, package) = MlsMember::apply(DOMAIN, self.signer.id(), e).unwrap();
        let mut e = self.entropy();
        let application = sign_application(&self.signer, DOMAIN, &package, &mut e).unwrap();
        let remote = Remote::connect(w.wire.share()).await.unwrap();
        let (home, e) = (vec![self.home.store()], self.entropy());
        let mut o = Opening::guest(remote, home, e, self.custody.share())
            .await
            .unwrap();
        o.join(Box::new(m)).unwrap();
        o.catch_up().await.unwrap();
        (o.finish().await.unwrap(), application)
    }

    /// Opens the client again.
    async fn open(&mut self, w: &World) -> Remotely {
        let remote = Remote::connect(w.wire.share()).await.unwrap();
        let (home, e) = (vec![self.home.store()], self.entropy());
        let mut o = Opening::new(remote, home, e, self.custody.share())
            .await
            .unwrap();
        let m = MlsMember::load(o.stored_group().unwrap().unwrap(), self.entropy()).unwrap();
        o.join(Box::new(m)).unwrap();
        o.catch_up().await.unwrap();
        o.check(None).unwrap();
        o.finish().await.unwrap()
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

async fn reads(c: &mut Remotely, p: PartitionId, keys: &[&[u8]]) {
    c.catch_up().await.unwrap();
    for k in keys {
        let v = c.get(p, k, None).await;
        assert_eq!(v, Ok(Some(Value::Bytes(k.to_vec()))), "{k:?}");
    }
}

/// The first client and a partition, then another device in the same group.
async fn pair(w: &mut World) -> (Remotely, Device, Remotely, PartitionId) {
    let mut a = Box::pin(w.create()).await;
    let me = MlsMember::found(DOMAIN, w.alice.id(), w.entropy.pop().unwrap()).unwrap();
    a.found_group(Box::new(me)).await.unwrap();
    let both = [&w.alice, &w.bob];
    let mode = Mode::Serializable;
    let p = Box::pin(a.create_partition(&w.alice, KS, mode, both)).await;
    let p = p.unwrap();
    put_for(&mut a, p, &w.alice, b"a", b"erin").await;

    let mut d = Device::new(1);
    let (mut b, application) = Box::pin(d.apply(w)).await;
    assert_eq!(b.get(p, b"a", None).await, Err(KvError::KeyCustody));
    let key = d.signer.verifying_key();
    Box::pin(a.add_member(&w.alice, key, Role::Admin, &application))
        .await
        .unwrap();
    // It reads what was there before it joined.
    reads(&mut b, p, &[b"a"]).await;
    (a, d, b, p)
}

/// Members on different devices come to hold the same keys, whoever makes
/// them (D-24).
#[test]
fn members_share_keys_through_the_group() {
    run(17, |mut w| async move {
        let (mut a, mut d, mut b, p) = Box::pin(pair(&mut w)).await;
        let both = [&w.alice, &w.bob];
        put_for(&mut b, p, &d.signer, b"b", b"frank").await;
        reads(&mut a, p, &[b"a", b"b"]).await;
        put_for(&mut a, p, &w.alice, b"c", b"frank").await;
        b.catch_up().await.unwrap();
        b.rotate_epoch(&d.signer, p).await.unwrap();
        put_for(&mut b, p, &d.signer, b"d", b"erin").await;
        reads(&mut a, p, &[b"a", b"b", b"c", b"d"]).await;
        b.catch_up().await.unwrap();
        {
            let two = [&d.signer, &w.bob];
            let mode = Mode::Serializable;
            let q = Box::pin(b.create_partition(&d.signer, KS, mode, two)).await;
            let q = q.unwrap();
            put(&mut b, q, &d.signer, b"q", b"q").await;
            reads(&mut a, q, &[b"q"]).await;

            // A re-key reaches the other device.
            Box::pin(a.rekey(p, &w.alice, both, &both)).await.unwrap();
            reads(&mut b, p, &[b"a", b"b", b"c", b"d"]).await;
            Box::pin(b.rekey(p, &d.signer, two, &two)).await.unwrap();
            reads(&mut a, p, &[b"a", b"b", b"c", b"d"]).await;
        }

        // Both refresh their group secrets, and both can restart.
        a.refresh(&w.alice, 0).await.unwrap();
        b.catch_up().await.unwrap();
        b.refresh(&d.signer, 0).await.unwrap();
        drop(b);
        let mut b = Box::pin(d.open(&w)).await;
        put_for(&mut b, p, &d.signer, b"e", b"grace").await;
        reads(&mut a, p, &[b"a", b"e"]).await;
    });
}

/// A shred destroys the subject's key on every device, and a removed device
/// reads nothing new (D-44).
#[test]
fn members_lose_keys_together() {
    run(18, |mut w| async move {
        let (mut a, d, mut b, p) = Box::pin(pair(&mut w)).await;
        put_for(&mut b, p, &d.signer, b"b", b"frank").await;
        a.catch_up().await.unwrap();
        a.grant_shred(&w.alice, w.alice.id()).await.unwrap();
        a.shred(&w.alice, p, b"erin").await.unwrap();
        let x = a.rebuild(p, &w.alice).await.unwrap();
        let y = a.rebuild(p, &w.bob).await.unwrap();
        a.accept(p, x, y).await.unwrap();
        assert_eq!(a.complete_shreds(&w.alice, p).await, Ok(1));
        reads(&mut b, p, &[b"b"]).await;
        assert_eq!(b.get(p, b"a", None).await, Ok(None));

        Box::pin(a.remove_member(&w.alice, d.signer.id()))
            .await
            .unwrap();
        put(&mut a, p, &w.alice, b"f", b"f").await;
        reads(&mut a, p, &[b"b", b"f"]).await;
        b.catch_up().await.unwrap();
        assert_eq!(b.get(p, b"f", None).await, Err(KvError::KeyCustody));

        // The rest go on, and others can still join.
        let mut x = Device::new(2);
        let (mut c, application) = Box::pin(x.apply(&w)).await;
        let key = x.signer.verifying_key();
        Box::pin(a.add_member(&w.alice, key, Role::Member, &application))
            .await
            .unwrap();
        reads(&mut c, p, &[b"b", b"f"]).await;
    });
}

/// Devices that make keys at the same time end up with the same ones.
#[test]
fn members_settle_races_over_keys() {
    run(19, |mut w| async move {
        let (mut a, d, mut b, p) = Box::pin(pair(&mut w)).await;
        // Neither has seen the other's: the same subject, then the same epoch.
        put_for(&mut a, p, &w.alice, b"b", b"frank").await;
        put_for(&mut b, p, &d.signer, b"c", b"frank").await;
        reads(&mut a, p, &[b"b", b"c"]).await;
        reads(&mut b, p, &[b"b", b"c"]).await;
        a.rotate_epoch(&w.alice, p).await.unwrap();
        // The epoch it wanted is taken. It sees that, and starts the next.
        let _ = b.rotate_epoch(&d.signer, p).await;
        b.catch_up().await.unwrap();
        b.rotate_epoch(&d.signer, p).await.unwrap();
        put_for(&mut b, p, &d.signer, b"d", b"heidi").await;
        reads(&mut a, p, &[b"b", b"c", b"d"]).await;

        // A group change at the same time as another.
        a.refresh(&w.alice, u64::MAX).await.unwrap();
        b.refresh(&d.signer, u64::MAX).await.unwrap();
        put_for(&mut a, p, &w.alice, b"e", b"ivan").await;
        reads(&mut b, p, &[b"e"]).await;

        // Two re-keys at once, neither of which finishes yet.
        let both = [&w.alice, &w.bob];
        let two = [&d.signer, &w.bob];
        a.catch_up().await.unwrap();
        w.wire.lying.set((8, 8));
        w.wire.sent.borrow_mut().clear();
        let r = Box::pin(a.rekey(p, &w.alice, both, &both)).await;
        assert_eq!(r, Err(KvError::Corrupt));
        let sent = w.wire.sent.take();
        b.catch_up().await.unwrap();
        let r = Box::pin(b.rekey(p, &d.signer, two, &two)).await;
        assert_eq!(r, Err(KvError::Corrupt));
        w.wire.lying.set(HONEST);
        // The first cannot finish any more: everyone holds the second's keys.
        for request in sent.iter().filter(|r| matches!(r.first(), Some(7 | 8))) {
            let answer = w.wire.call(request).await.unwrap();
            let finish = request.first() == Some(&8);
            assert_eq!(answer.first() == Some(&0), !finish);
        }
        reads(&mut b, p, &[b"a", b"b", b"c", b"d", b"e"]).await;
        Box::pin(b.rekey(p, &d.signer, two, &two)).await.unwrap();
        reads(&mut a, p, &[b"a", b"b", b"c", b"d", b"e"]).await;
        reads(&mut b, p, &[b"a", b"b", b"c", b"d", b"e"]).await;
    });
}

fn holders(e: &mut SimEntropy) -> Vec<HolderKey<S>> {
    (0..3).map(|_| HolderKey::generate(e).unwrap().0).collect()
}

fn plan(needed: u8, keys: &[HolderKey<S>]) -> Plan<S> {
    let holders = keys
        .iter()
        .map(|k| Holder::new(Kind::Trustee, k).unwrap())
        .collect();
    Plan::new(needed, holders)
}

/// A domain that holds data only once lost keys can be recovered (D-26), by
/// any two of three holders.
async fn recoverable(w: &mut World, keys: &[HolderKey<S>]) -> (Remotely, PartitionId) {
    let mut a = Box::pin(w.create()).await;
    let policy = Policy {
        recovery: true,
        ..Policy::default()
    };
    a.set_policy(&w.alice, policy).await.unwrap();
    let mode = Mode::Serializable;
    let both = [&w.alice, &w.bob];
    let r = Box::pin(a.create_partition(&w.alice, KS, mode, both)).await;
    assert_eq!(r, Err(KvError::Unrecoverable));
    let r = a.set_recovery(&w.alice, plan(2, keys), vec![]).await;
    // New keys would not be recoverable without a group.
    assert_eq!(r, Err(KvError::Config));
    let me = MlsMember::found(DOMAIN, w.alice.id(), w.entropy.pop().unwrap()).unwrap();
    a.found_group(Box::new(me)).await.unwrap();
    a.set_recovery(&w.alice, plan(2, keys), vec![])
        .await
        .unwrap();
    for k in keys.iter().take(2) {
        let r = Box::pin(a.create_partition(&w.alice, KS, mode, both)).await;
        assert_eq!(r, Err(KvError::Unrecoverable));
        let present = a.check_holder(k).await.unwrap();
        a.confirm_holder(&w.dave, present).await.unwrap();
    }
    let p = Box::pin(a.create_partition(&w.alice, KS, mode, both)).await;
    (a, p.unwrap())
}

/// When every device is lost, enough holders bring the keys back, but none
/// that were destroyed.
#[test]
fn lost_keys_are_recovered() {
    run(21, |mut w| async move {
        let mut e = w.entropy.pop().unwrap();
        let keys = holders(&mut e);
        let (mut a, p) = Box::pin(recoverable(&mut w, &keys)).await;
        put_for(&mut a, p, &w.alice, b"a", b"erin").await;
        put_for(&mut a, p, &w.alice, b"b", b"frank").await;
        let slot = |c: &Remotely| {
            let slot = c.control().recovery().unwrap().slot.as_ref().unwrap();
            slot.pages.clone()
        };
        let old = slot(&a);
        a.grant_shred(&w.alice, w.alice.id()).await.unwrap();
        a.shred(&w.alice, p, b"erin").await.unwrap();
        let x = a.rebuild(p, &w.alice).await.unwrap();
        let y = a.rebuild(p, &w.bob).await.unwrap();
        a.accept(p, x, y).await.unwrap();
        assert_eq!(a.complete_shreds(&w.alice, p).await, Ok(1));
        // The old recovery key protects nothing any more.
        assert_ne!(slot(&a), old);
        let mut node = Remote::<S, _>::connect(w.wire.share()).await.unwrap();
        for h in &old {
            assert!(node.page(h).await.is_err());
        }
        assert!(a.reclaim(&w.alice, slot(&a)).await.is_err());
        // These keys are only in the log.
        a.rotate_epoch(&w.alice, p).await.unwrap();
        put_for(&mut a, p, &w.alice, b"c", b"grace").await;
        drop(a);
        let again = w.restarted().await;
        w.wire.node.set(Some(again));

        let mut d = Device::new(3);
        let (secret, public) = kem::generate(&mut e).unwrap();
        let id = d.signer.verifying_key();
        let mut approvals = Vec::new();
        for k in &keys {
            let mut g = Box::pin(Device::new(4).guest(&w)).await;
            approvals.push(g.approve_recovery(k, &id, &public).await.unwrap());
        }
        // Too few cannot make anyone an admin either.
        let g = Box::pin(Device::new(4).guest(&w)).await;
        let one = approvals.first().unwrap();
        let one = Approval::decode(Reader::new(one).bytes32().unwrap()).unwrap();
        let body = Body::Restore {
            key: Box::new(id),
            approvals: vec![one],
            replaces: Vec::new(),
        };
        let (now, key) = (node.time().await.unwrap(), sig_key(3));
        let entry = g.control().sign(body, now, &key, &mut e).unwrap();
        let r = node.append_control(entry).await;
        assert_eq!(r.err(), Some(KvError::Unauthorized));

        for enough in [1, 2] {
            d = Device::new(3);
            let g = Box::pin(d.guest(&w)).await;
            let me = MlsMember::found(DOMAIN, d.signer.id(), d.entropy()).unwrap();
            let some = approvals.get(..enough).unwrap();
            let r = Box::pin(g.recover(&d.signer, &secret, some, &[], Box::new(me))).await;
            if enough == 1 {
                assert_eq!(r.err(), Some(KvError::Unauthorized));
                continue;
            }
            let mut c = r.unwrap();
            reads(&mut c, p, &[b"b", b"c"]).await;
            assert_eq!(c.get(p, b"a", None).await, Ok(None));
            c.revoke(&d.signer, w.alice.id()).await.unwrap();
            put_for(&mut c, p, &d.signer, b"d", b"heidi").await;
            drop(c);
            let mut c = Box::pin(d.open(&w)).await;
            reads(&mut c, p, &[b"b", b"c", b"d"]).await;
        }

        // What they approved was for that device, then.
        let mut other = Device::new(5);
        let g = Box::pin(other.guest(&w)).await;
        let me = MlsMember::found(DOMAIN, other.signer.id(), other.entropy()).unwrap();
        let r = Box::pin(g.recover(&other.signer, &secret, &approvals, &[], Box::new(me))).await;
        assert!(r.is_err());
    });
}

/// Changing who can recover takes more than recovering, and time (D-128).
#[test]
fn recovery_plans_change_slowly() {
    run(22, |mut w| async move {
        let mut e = w.entropy.pop().unwrap();
        let (keys, thieves) = (holders(&mut e), holders(&mut e));
        let (mut a, _) = Box::pin(recoverable(&mut w, &keys)).await;
        let thief = sig_key(9);
        a.add_principal(&w.alice, thief.verifying_key(), Role::Admin)
            .await
            .unwrap();
        let next = || plan(1, &thieves);
        let approve = |a: &mut Remotely, n| {
            let some = keys.iter().take(n);
            some.map(|k| a.approve_plan(k, &next()).unwrap())
                .collect::<Vec<_>>()
        };
        let one = approve(&mut a, 1);
        let r = a.set_recovery(&w.alice, next(), one).await;
        assert_eq!(r, Err(KvError::Unauthorized));
        let two = approve(&mut a, 2);
        let r = a.set_recovery(&w.dave, next(), two).await;
        assert_eq!(r, Err(KvError::Unauthorized));
        // What it takes to recover is not enough to change the plan (D-128).
        let two = approve(&mut a, 2);
        let r = a.set_recovery(&w.alice, next(), two).await;
        assert_eq!(r, Err(KvError::Unauthorized));

        let current = |a: &Remotely| {
            let r = a.control().recovery().unwrap();
            (
                r.pending.is_some(),
                r.number(thieves.first().unwrap()).is_ok(),
            )
        };
        for cancel in [true, false] {
            let three = approve(&mut a, 3);
            a.set_recovery(&w.alice, next(), three).await.unwrap();
            a.renew_recovery(&w.alice).await.unwrap();
            assert_eq!(current(&a), (true, false));
            // An admin cannot hurry it, nor pretend that time has passed.
            let mut node = Remote::<S, _>::connect(w.wire.share()).await.unwrap();
            let now = node.time().await.unwrap();
            let later = LogTime::from_u64(now.to_u64().saturating_add(100 * 3_600_000));
            for (t, refused) in [(now, KvError::Missing), (later, KvError::Conflict)] {
                let slot = a.control().recovery().unwrap().slot.as_ref().unwrap();
                let body = Body::Slot {
                    next: true,
                    inbox: Box::new(kem::generate(&mut e).unwrap().1),
                    pages: slot.pages.clone(),
                };
                let entry = a.control().sign(body, t, &thief, &mut e).unwrap();
                assert_eq!(node.append_control(entry).await.err(), Some(refused));
            }
            if cancel {
                a.set_recovery(&w.alice, plan(2, &keys), vec![])
                    .await
                    .unwrap();
            }
            w.sleep(73).await;
            a.renew_recovery(&w.alice).await.unwrap();
            assert_eq!(current(&a), (false, !cancel));
        }
        assert!(a.check_holder(keys.first().unwrap()).await.is_err());
        let present = a.check_holder(thieves.first().unwrap()).await.unwrap();
        a.confirm_holder(&w.alice, present).await.unwrap();
    });
}

/// Rules nest: a device and a code, or two of three trustees.
#[test]
fn recovery_rules_nest() {
    run(23, |mut w| async move {
        let mut e = w.entropy.pop().unwrap();
        let keys: Vec<_> = holders(&mut e).into_iter().chain(holders(&mut e)).collect();
        let mut a = Box::pin(w.create()).await;
        let me = MlsMember::found(DOMAIN, w.alice.id(), w.entropy.pop().unwrap()).unwrap();
        a.found_group(Box::new(me)).await.unwrap();
        let any = |needed, of: Vec<u8>| Rule::Any {
            needed,
            of: of.into_iter().map(Rule::Holder).collect(),
        };
        let mut p = plan(1, &keys);
        p.rule = Rule::Any {
            needed: 1,
            of: vec![any(2, vec![0, 1]), any(2, vec![1, 3, 4])],
        };
        a.set_recovery(&w.alice, p, vec![]).await.unwrap();
        for (seed, by, works) in [(10, [0, 3], false), (11, [0, 1], true), (12, [1, 4], true)] {
            let mut d = Device::new(seed);
            let (secret, public) = kem::generate(&mut e).unwrap();
            let mut g = Box::pin(d.guest(&w)).await;
            let mut approvals = Vec::new();
            for n in by {
                let (k, id) = (keys.get(n).unwrap(), d.signer.verifying_key());
                approvals.push(g.approve_recovery(k, &id, &public).await.unwrap());
            }
            let me = MlsMember::found(DOMAIN, d.signer.id(), d.entropy()).unwrap();
            let r = Box::pin(g.recover(&d.signer, &secret, &approvals, &[], Box::new(me))).await;
            assert_eq!(r.is_ok(), works, "{by:?}");
        }
    });
}

/// Reads are on record, and only the auditor can tell whose pass was used
/// (D-15, D-229).
#[test]
fn reads_are_audited() {
    run(24, |mut w| async move {
        let mut e = w.entropy.pop().unwrap();
        let mut a = Box::pin(w.create()).await;
        let both = [&w.alice, &w.bob];
        let mode = Mode::Serializable;
        let p = Box::pin(a.create_partition(&w.alice, KS, mode, both)).await;
        let p = p.unwrap();
        put(&mut a, p, &w.dave, b"a", b"a").await;
        let x = a.rebuild(p, &w.alice).await.unwrap();
        let y = a.rebuild(p, &w.bob).await.unwrap();
        let page = x.pages.first().unwrap().2;
        a.accept(p, x, y).await.unwrap();

        let (auditor, _) = HolderKey::<S>::generate(&mut e).unwrap();
        assert!(a.request_passes(&w.dave).await.is_err());
        a.set_auditor(&w.alice, &auditor.seal).await.unwrap();
        let mut passes = a.request_passes(&w.dave).await.unwrap();
        a.request_passes(&w.bob).await.unwrap();
        let mut node = Remote::<S, _>::connect(w.wire.share()).await.unwrap();
        let now = node.time().await.unwrap();
        let until = LogTime::from_u64(now.to_u64().saturating_add(3 * 3_600_000));

        // A device that the node does not know needs a pass.
        w.wire.device.set(None);
        let pass = passes.pop().unwrap();
        let connect = |pass: &Pass| {
            let pass = Pass::from_bytes(*pass.to_bytes());
            let transport = w.wire.share();
            Remote::<S, _>::connect(Passed { transport, pass })
        };
        let refused = Some(KvError::Unauthorized);
        assert_eq!(connect(&pass).await.err(), refused);
        assert_eq!(a.catch_up().await.err(), refused);
        w.wire.device.set(Some(DEVICE));
        let none = HolderKey::<S>::generate(&mut e).unwrap().0;
        assert_eq!(a.issue_passes(&w.alice, &none, until).await, Ok(0));
        assert_eq!(a.issue_passes(&w.alice, &auditor, until).await, Ok(2));
        w.wire.device.set(None);
        let mut reader = connect(&pass).await.unwrap();
        reader.page(&page).await.unwrap();
        w.wire.device.set(Some(DEVICE));
        w.sleep(1).await;
        a.get(p, b"a", None).await.unwrap();
        a.catch_up().await.unwrap();
        let mut node = w.wire.node.take().unwrap();
        node.log_receipts().await.unwrap();
        w.wire.node.set(Some(node));

        for (key, who) in [
            (Some(&auditor), Who::Principal(w.dave.id())),
            (Some(&none), Who::Unknown),
            (None, Who::Unknown),
        ] {
            let log = a.audit(key).await.unwrap();
            let read = |by| {
                log.iter().any(|e| {
                    e.who == by
                        && matches!(&e.what, What::Read(Some(q), h) if *q == p && h.contains(&page))
                })
            };
            assert!(read(who));
            assert!(!read(Who::Principal(w.bob.id())));
            assert!(log.iter().any(|e| e.who == Who::Device(DEVICE)));
            let wrote = |e: &Event<S>| matches!(e.what, What::Commit(q, _) if q == p);
            let mut writes = log.iter().filter(|e| wrote(e));
            assert_eq!(writes.next().unwrap().who, Who::Principal(w.dave.id()));
        }

        // The node cannot change its receipts afterwards.
        w.wire.forge.replace(Some(Box::new(|r, answer| {
            if let Some(f) = frame_of(r, answer, F_RECEIPTS) {
                *f.last_mut().unwrap() ^= 1;
            }
        })));
        let r = a.audit(Some(&auditor)).await;
        assert_eq!(r.err(), Some(KvError::Fork));
        w.wire.forge.replace(None);

        // Passes end, sooner if they are withdrawn.
        w.wire.device.set(None);
        let mut other = connect(passes.first().unwrap()).await.unwrap();
        other.page(&page).await.unwrap();
        w.wire.device.set(Some(DEVICE));
        a.withdraw_passes(&w.alice, &auditor, w.bob.id())
            .await
            .unwrap();
        other.page(&page).await.unwrap();
        a.withdraw_passes(&w.alice, &auditor, w.dave.id())
            .await
            .unwrap();
        assert_eq!(other.page(&page).await.err(), refused);
        let mut more = a.request_passes(&w.dave).await.unwrap();
        a.issue_passes(&w.alice, &auditor, until).await.unwrap();
        let mut other = connect(&more.pop().unwrap()).await.unwrap();
        w.sleep(3).await;
        assert_eq!(other.page(&page).await.err(), refused);
    });
}

/// Nobody repairs the pages of old trees. Losing one loses nothing else.
#[test]
fn a_lost_old_tree_is_not_missed() {
    run(25, |mut w| async move {
        let mut a = Box::pin(w.create()).await;
        let both = [&w.alice, &w.bob];
        let mode = Mode::Serializable;
        let p = Box::pin(a.create_partition(&w.alice, KS, mode, both)).await;
        let p = p.unwrap();
        let mut trees = Vec::new();
        for k in [b"a", b"b"] {
            put(&mut a, p, &w.dave, k, k).await;
            let x = a.rebuild(p, &w.alice).await.unwrap();
            let y = a.rebuild(p, &w.bob).await.unwrap();
            trees.push(x.pages.iter().map(|x| x.2).collect::<Vec<_>>());
            a.accept(p, x, y).await.unwrap();
        }
        put(&mut a, p, &w.dave, b"c", b"c").await;
        let (old, new) = (trees.first().unwrap(), trees.last().unwrap());
        let lost: Vec<_> = old.iter().filter(|h| !new.contains(h)).copied().collect();
        assert!(!lost.is_empty());
        let node = w.restarted_without(&lost).await;
        w.wire.node.set(Some(node));
        a.catch_up().await.unwrap();
        for k in [b"a", b"b", b"c"] {
            let want = Some(Value::Bytes(k.to_vec()));
            assert_eq!(a.get(p, k, None).await, Ok(want));
        }
        put(&mut a, p, &w.dave, b"d", b"d").await;
    });
}

/// Offline, a client reads what its copy kept and queues writes; back
/// online, the node first shows that its log continues the copy, then the
/// queued write is ordered.
#[test]
fn an_offline_client_reads_and_queues() {
    use kontor_client::offline::{Outcome, WINDOW};
    run(42, |mut w| async move {
        const NOW: u64 = 1_800_000_000_000;
        let copy = SimDisk::new(SIZE, 64, DiskFaults::NONE, SimRng::from_seed(8));
        let kept = Kept::<S, _, _>::open(w.wire.share(), vec![copy.store()], SIZE);
        let kept = kept.await.unwrap().with_pages();
        let mut c = Client::create(
            Remote::connect(kept).await.unwrap(),
            vec![w.home.store()],
            w.entropy.pop().unwrap(),
            w.custody.share(),
            DomainId::from_bytes([7; 16]),
            &[&w.alice, &w.bob],
            2,
        )
        .await
        .unwrap();
        c.add_principal(&w.alice, w.dave.verifying_key(), Role::Member)
            .await
            .unwrap();
        c.set_policy(&w.alice, Policy::default()).await.unwrap();
        let both = [&w.alice, &w.bob];
        let p = c
            .create_partition(&w.alice, KS, Mode::Serializable, both)
            .await
            .unwrap();
        for (k, v) in [(b"a", b"1"), (b"b", b"2")] {
            let mut t = c.begin(p).unwrap();
            t.put(k, v);
            c.commit(t, &w.dave).await.unwrap();
        }
        // Rows in a tree, and one in the log after it.
        let a = c.rebuild(p, &w.alice).await.unwrap();
        let b = c.rebuild(p, &w.bob).await.unwrap();
        c.accept(p, a, b).await.unwrap();
        let earlier = w.restarted().await;
        let mut t = c.begin(p).unwrap();
        t.put(b"c", b"3");
        c.commit(t, &w.dave).await.unwrap();
        for k in [b"a", b"b", b"c"] {
            c.get(p, k, None).await.unwrap().unwrap();
        }
        let cp = c.checkpoint();
        drop(c);

        let server = w.wire.node.take().unwrap();
        let kept = Kept::<S, _, _>::open(w.wire.share(), vec![copy.store()], SIZE);
        let kept = kept.await.unwrap().with_pages();
        let mut o = Opening::new(
            Remote::connect(kept).await.unwrap(),
            vec![w.home.store()],
            w.entropy.pop().unwrap(),
            w.custody.share(),
        )
        .await
        .unwrap();
        assert!(!o.catch_up_or_offline().await.unwrap());
        o.check(Some(&cp)).unwrap();
        let mut c = o.finish().await.unwrap();
        let rows = c.scan(p, b"", None, None).await.unwrap();
        let rows: Vec<_> = rows.into_iter().map(|(k, _)| k).collect();
        assert_eq!(rows, [b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]);
        let mut t = c.begin(p).unwrap();
        assert!(c.txn_get(&mut t, b"a").await.unwrap().is_some());
        t.put(b"d", b"4");
        assert_eq!(c.queue(t, &w.dave, NOW).await.unwrap(), 0);
        let mut t = c.begin(p).unwrap();
        t.put(b"e", b"5");
        assert!(matches!(c.commit(t, &w.dave).await, Err(KvError::Io(_))));
        let report = c.submit_tentative(&w.dave, NOW, WINDOW).await;
        assert!(matches!(report.stopped, Some(KvError::Io(_))));
        assert_eq!(c.tentative().count(), 1);

        // A node that lost what the copy has is refused before anything
        // is sent.
        w.wire.node.set(Some(earlier));
        let report = c.submit_tentative(&w.dave, NOW, WINDOW).await;
        assert_eq!(report.stopped, Some(KvError::Rollback));
        assert_eq!(c.tentative().count(), 1);
        w.wire.node.set(Some(server));
        let report = c.submit_tentative(&w.dave, NOW, WINDOW).await;
        assert!(report.stopped.is_none());
        assert!(matches!(
            report.settled.as_slice(),
            [(_, Outcome::Committed(_))]
        ));
        assert_eq!(
            c.get(p, b"d", None).await.unwrap(),
            Some(Value::Bytes(b"4".to_vec()))
        );
    });
}

/// What a client asked of a node, and what it answered, in the session of
/// [`record_the_wire`]: each request and answer after its length.
type Exchanges = Vec<(Vec<u8>, Vec<u8>)>;

/// A client's session: a domain made, written, rekeyed, opened again and
/// read, every message as the client sent it and the node answered.
fn record_the_wire() -> Exchanges {
    let recorded: Rc<RefCell<Exchanges>> = Rc::default();
    let into = Rc::clone(&recorded);
    run(1, move |mut w| async move {
        *w.wire.forge.borrow_mut() = Some(Box::new(move |request: &[u8], answer: &mut Vec<u8>| {
            into.borrow_mut().push((request.to_vec(), answer.clone()));
        }));
        let mut c = w.create().await;
        let p = c
            .create_partition(&w.alice, KS, Mode::Serializable, [&w.alice, &w.bob])
            .await
            .unwrap();
        let mut t = c.begin(p).unwrap();
        t.put(b"a", b"1");
        t.write(Op::Put {
            key: b"s".to_vec(),
            value: b"2".to_vec(),
            subject: Some(b"erin".to_vec()),
        });
        c.commit(t, &w.dave).await.unwrap();
        let mut stale = c.begin(p).unwrap();
        c.txn_get(&mut stale, b"a").await.unwrap();
        let mut t = c.begin(p).unwrap();
        t.put(b"a", b"3");
        c.commit(t, &w.dave).await.unwrap();
        stale.put(b"b", b"4");
        assert_eq!(
            c.commit(stale, &w.dave).await.unwrap_err(),
            KvError::Conflict
        );
        c.rekey(p, &w.alice, [&w.alice, &w.bob], &[&w.alice, &w.bob])
            .await
            .unwrap();
        drop(c);
        let mut c = w.open().await.unwrap();
        let mut t = c.begin(p).unwrap();
        t.put(b"a", b"5");
        c.commit(t, &w.dave).await.unwrap();
        assert_eq!(
            c.get(p, b"a", None).await,
            Ok(Some(Value::Bytes(b"5".to_vec())))
        );
    });
    recorded.take()
}

fn encode_exchanges(e: &Exchanges) -> Vec<u8> {
    let mut out = Vec::new();
    for (request, answer) in e {
        for b in [request, answer] {
            out.extend_from_slice(&u32::try_from(b.len()).unwrap().to_be_bytes());
            out.extend_from_slice(b);
        }
    }
    out
}

fn decode_exchanges(mut bytes: &[u8]) -> Exchanges {
    fn take(bytes: &mut &[u8]) -> Vec<u8> {
        let (len, rest) = bytes.split_first_chunk::<4>().unwrap();
        let len = usize::try_from(u32::from_be_bytes(*len)).unwrap();
        let (b, rest) = rest.split_at(len);
        *bytes = rest;
        b.to_vec()
    }
    let mut out = Vec::new();
    while !bytes.is_empty() {
        let request = take(&mut bytes);
        out.push((request, take(&mut bytes)));
    }
    out
}

/// Golden files (spec doc 17 W15): what a client of `1.0.0-rc.1` asked, in
/// order, is asked of a node of this build, which must answer each with
/// the same bytes as the node of that version did. Written once, by
/// `write_wire_golden`.
const WIRE_GOLDEN: &[u8] = include_bytes!("golden/wire-1.0.0-rc.1");

#[test]
fn a_node_answers_as_earlier_versions_did() {
    let recorded = decode_exchanges(WIRE_GOLDEN);
    assert!(recorded.len() > 20, "{}", recorded.len());
    run(1, move |w| async move {
        let mut node = w.wire.node.take().unwrap();
        for (i, (request, answer)) in recorded.iter().enumerate() {
            let now = serve::<S, _>(&mut node, Some(DEVICE), request).await;
            assert!(
                now == *answer,
                "exchange {i}, request {}",
                request.first().unwrap()
            );
        }
    });
}

#[test]
#[ignore = "writes the golden file of the wire for a new version"]
#[expect(clippy::disallowed_methods, reason = "it writes the golden file, once")]
fn write_wire_golden() {
    let file =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/wire-1.0.0-rc.1");
    // An empty file stands in until the version's is written.
    assert!(
        std::fs::metadata(&file).map_or(true, |m| m.len() == 0),
        "never write over a golden file"
    );
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(file, encode_exchanges(&record_the_wire())).unwrap();
}

#[test]
fn the_session_recorded_is_the_same_each_time() {
    // So that the golden file holds this build's answers to these requests,
    // and the comparison above means what it says.
    let a = record_the_wire();
    assert_eq!(encode_exchanges(&a), encode_exchanges(&record_the_wire()));
}

/// OfflineSubmission.tla's VoidOnDiscard: a queued write that was sent,
/// and whose answer was lost, is in the log, so discarding it reports it
/// committed.
#[test]
fn discarding_a_write_that_was_ordered_says_it_committed() {
    use kontor_client::offline::{Outcome, Resolution, WINDOW};
    const NOW: u64 = 1_800_000_000_000;
    run(3, |mut w| async move {
        let mut c = w.create().await;
        let p = c
            .create_partition(&w.alice, KS, Mode::Serializable, [&w.alice, &w.bob])
            .await
            .unwrap();
        let mut t = c.begin(p).unwrap();
        t.put(b"a", b"1");
        let id = c.queue(t, &w.dave, NOW).await.unwrap();
        w.wire.lose_writes.set(true);
        let report = c.submit_tentative(&w.dave, NOW, WINDOW).await;
        assert!(matches!(report.stopped, Some(KvError::Io(_))));
        assert_eq!(c.tentative().count(), 1);
        w.wire.lose_writes.set(false);
        w.wire.node.set(w.wire.parked.take());

        let (_, outcome) = c
            .resolve_tentative(id, Resolution::Discard, &w.dave)
            .await
            .unwrap()
            .unwrap();
        // Another client that follows the log reads the write.
        let mut other = w.open().await.unwrap();
        let read = other.get(p, b"a", None).await.unwrap();
        assert_eq!(read, Some(Value::Bytes(b"1".to_vec())));
        assert!(
            matches!(outcome, Outcome::Committed(_)),
            "reported {}, yet the node ordered it",
            match outcome {
                Outcome::Committed(_) => "committed",
                Outcome::Aborted(_) => "aborted",
                Outcome::Discarded => "discarded",
            }
        );
        assert_eq!(c.tentative().count(), 0);
    });
}

/// OfflineSubmission.tla's ClientChecksLog: a queued write that was
/// ordered, whose answer was lost, is sent again; the node says it is a
/// duplicate, and the client reports it committed.
#[test]
fn a_write_sent_again_after_its_answer_was_lost_is_committed() {
    use kontor_client::offline::{Outcome, WINDOW};
    const NOW: u64 = 1_800_000_000_000;
    run(3, |mut w| async move {
        let mut c = w.create().await;
        let p = c
            .create_partition(&w.alice, KS, Mode::Serializable, [&w.alice, &w.bob])
            .await
            .unwrap();
        let mut t = c.begin(p).unwrap();
        t.put(b"a", b"1");
        c.queue(t, &w.dave, NOW).await.unwrap();
        w.wire.lose_writes.set(true);
        let report = c.submit_tentative(&w.dave, NOW, WINDOW).await;
        assert!(matches!(report.stopped, Some(KvError::Io(_))));
        w.wire.lose_writes.set(false);
        w.wire.node.set(w.wire.parked.take());

        let report = c.submit_tentative(&w.dave, NOW, WINDOW).await;
        assert!(report.stopped.is_none());
        match report.settled.as_slice() {
            [(_, Outcome::Committed(_))] => {}
            [(_, Outcome::Aborted(e))] => panic!("reported aborted: {e:?}"),
            _ => panic!("settled {}", report.settled.len()),
        }
        assert_eq!(
            c.get(p, b"a", None).await.unwrap(),
            Some(Value::Bytes(b"1".to_vec()))
        );
    });
}

/// A queued write whose answer was lost, refused when sent again (here
/// because its author was revoked meanwhile), is reported committed: the
/// log holds it. Sent by anyone but its author, it is not sent at all.
#[test]
fn a_write_refused_when_sent_again_is_committed_if_the_log_holds_it() {
    use kontor_client::offline::{Outcome, Resolution, WINDOW};
    const NOW: u64 = 1_800_000_000_000;
    run(3, |mut w| async move {
        let mut c = w.create().await;
        let p = c
            .create_partition(&w.alice, KS, Mode::Serializable, [&w.alice, &w.bob])
            .await
            .unwrap();
        // Another device revokes, so this one learns of it only by
        // following the log.
        let o = Box::pin(w.newcomer(w.wire.share())).await.unwrap();
        let mut other = Box::pin(o.finish()).await.unwrap();
        let mut t = c.begin(p).unwrap();
        t.put(b"a", b"1");
        let id = c.queue(t, &w.dave, NOW).await.unwrap();
        w.wire.lose_writes.set(true);
        let report = c.submit_tentative(&w.dave, NOW, WINDOW).await;
        assert!(matches!(report.stopped, Some(KvError::Io(_))));
        w.wire.lose_writes.set(false);
        w.wire.node.set(w.wire.parked.take());

        let r = c.resolve_tentative(id, Resolution::Submit, &w.alice).await;
        assert!(matches!(r, Err(KvError::Unauthorized)), "{:?}", r.err());
        assert_eq!(c.tentative().count(), 1);

        Box::pin(other.revoke(&w.alice, w.dave.id())).await.unwrap();
        let report = c.submit_tentative(&w.dave, NOW, WINDOW).await;
        assert!(report.stopped.is_none(), "{:?}", report.stopped);
        match report.settled.as_slice() {
            [(_, Outcome::Committed(_))] => {}
            [(_, Outcome::Aborted(e))] => panic!("reported aborted: {e:?}"),
            _ => panic!("settled {}", report.settled.len()),
        }
    });
}

/// What a queued write writes is not on the device's disk in the clear,
/// and once it settles, not even sealed under a key the device still has.
#[test]
fn queued_writes_are_sealed_on_the_device() {
    use kontor_client::offline::WINDOW;
    const NOW: u64 = 1_800_000_000_000;
    run(3, |mut w| async move {
        let mut c = w.create().await;
        let p = c
            .create_partition(&w.alice, KS, Mode::Serializable, [&w.alice, &w.bob])
            .await
            .unwrap();
        let mut t = c.begin(p).unwrap();
        t.put(b"k-a7f3c2", b"MARKER-7f3a9b");
        c.queue(t, &w.dave, NOW).await.unwrap();
        assert!(!w.home.holds(b"MARKER-7f3a9b"));
        assert!(!w.home.holds(b"k-a7f3c2"));
        // Reopened, the device reads its queue.
        drop(c);
        let mut c = w.open().await.unwrap();
        let queued: Vec<_> = c.tentative().map(|t| t.writes().count()).collect();
        assert_eq!(queued, [1]);
        let report = c.submit_tentative(&w.dave, NOW, WINDOW).await;
        assert!(report.stopped.is_none());
        assert_eq!(report.settled.len(), 1);
        assert_eq!(c.tentative().count(), 0);
        drop(c);
        let c = w.open().await.unwrap();
        assert_eq!(c.tentative().count(), 0);
    });
}

/// OfflineSubmission.tla's VoidOnDiscard, the other way: a queued write
/// whose request is held up in the network is discarded, through a lost
/// answer, and when the request reaches the node at last, it is not
/// ordered.
#[test]
fn a_discarded_write_that_arrives_late_is_not_ordered() {
    use kontor_client::offline::{Outcome, Resolution, WINDOW};
    const NOW: u64 = 1_800_000_000_000;
    run(3, |mut w| async move {
        let mut c = w.create().await;
        let p = c
            .create_partition(&w.alice, KS, Mode::Serializable, [&w.alice, &w.bob])
            .await
            .unwrap();
        let mut t = c.begin(p).unwrap();
        t.put(b"a", b"1");
        let id = c.queue(t, &w.dave, NOW).await.unwrap();
        w.wire.hold.set(true);
        let report = c.submit_tentative(&w.dave, NOW, WINDOW).await;
        assert!(matches!(report.stopped, Some(KvError::Io(_))));
        w.wire.node.set(w.wire.parked.take());

        // The replacement is ordered, and its answer lost: nothing is
        // decided yet.
        w.wire.lose_writes.set(true);
        let r = c.resolve_tentative(id, Resolution::Discard, &w.dave).await;
        assert!(matches!(r, Err(KvError::Io(_))));
        assert_eq!(c.tentative().count(), 1);
        w.wire.lose_writes.set(false);
        w.wire.node.set(w.wire.parked.take());

        // Asked again, the node says the number is used: by the
        // replacement, not the write.
        let (_, outcome) = c
            .resolve_tentative(id, Resolution::Discard, &w.dave)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(outcome, Outcome::Discarded));
        assert_eq!(c.tentative().count(), 0);

        // The request arrives.
        let late = w.wire.held.borrow_mut().pop().unwrap();
        let mut node = w.wire.node.take().unwrap();
        let _ = serve::<S, _>(&mut node, w.wire.device.get(), &late).await;
        w.wire.node.set(Some(node));
        let mut other = w.open().await.unwrap();
        assert_eq!(other.get(p, b"a", None).await.unwrap(), None);
    });
}

/// Delegation.tla's RotateOnEnd: a revoked delegate, like one whose
/// delegation was ended, reads nothing written after.
#[test]
fn a_revoked_delegate_reads_nothing_written_after() {
    use kontor_client::delegation::Grant;
    run(16, |mut w| async move {
        let mut e = w.entropy.pop().unwrap();
        let (secret, public) = kem::generate(&mut e).unwrap();
        let erin = Signer::new(sig::generate::<S, _>(&mut e).unwrap());
        let mut c = w.create().await;
        c.add_principal(&w.alice, erin.verifying_key(), Role::Delegate)
            .await
            .unwrap();
        let p = c
            .create_partition(&w.alice, KS, Mode::Serializable, [&w.alice, &w.bob])
            .await
            .unwrap();
        let hour = LogTime::from_u64(1_800_000_000_000).window();
        put(&mut c, p, &w.dave, b"a", b"0").await;
        let keys = c
            .delegate(
                &w.alice,
                Grant {
                    delegate: erin.id(),
                    partition: p,
                    windows: hour..=hour + 3,
                    write: false,
                    to: &public,
                    enclave: None,
                },
            )
            .await
            .unwrap();
        let home = SimDisk::new(SIZE, 64, DiskFaults::NONE, SimRng::from_seed(6));
        let remote = Remote::connect(w.wire.share()).await.unwrap();
        let mut o = Opening::<S, _, _, _>::guest(remote, vec![home.store()], e, Custody::new())
            .await
            .unwrap();
        o.catch_up().await.unwrap();
        let mut g = o.finish().await.unwrap();
        assert_eq!(g.receive_delegation(&keys, erin.id(), &secret).await, Ok(p));
        let is = |v: &[u8]| Ok(Some(Value::Bytes(v.to_vec())));
        assert_eq!(g.get(p, b"a", None).await, is(b"0"));

        // Narrowed to the hour before, it reads nothing written in this
        // one, though it was given its key.
        w.sleep(1).await;
        c.delegate(
            &w.alice,
            Grant {
                delegate: erin.id(),
                partition: p,
                windows: hour..=hour,
                write: false,
                to: &public,
                enclave: None,
            },
        )
        .await
        .unwrap();
        put(&mut c, p, &w.dave, b"n", b"1").await;
        g.catch_up().await.unwrap();
        assert_eq!(g.get(p, b"n", None).await, Ok(None));
        assert_eq!(g.get(p, b"a", None).await, is(b"0"));

        // Widened again, with keys for this hour: it reads what is written
        // now, until it is revoked.
        let keys = c
            .delegate(
                &w.alice,
                Grant {
                    delegate: erin.id(),
                    partition: p,
                    windows: hour..=hour + 3,
                    write: false,
                    to: &public,
                    enclave: None,
                },
            )
            .await
            .unwrap();
        g.catch_up().await.unwrap();
        assert_eq!(g.receive_delegation(&keys, erin.id(), &secret).await, Ok(p));
        put(&mut c, p, &w.dave, b"m", b"1").await;
        g.catch_up().await.unwrap();
        assert_eq!(g.get(p, b"m", None).await, is(b"1"));

        c.revoke(&w.alice, erin.id()).await.unwrap();
        assert!(c.control().delegation(&erin.id(), &p).is_none());
        put(&mut c, p, &w.dave, b"b", b"1").await;
        g.catch_up().await.unwrap();
        assert_eq!(g.get(p, b"b", None).await, Ok(None));
    });
}
