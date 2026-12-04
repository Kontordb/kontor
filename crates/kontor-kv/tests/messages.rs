//! A client and a storage node that exchange only bytes (spec doc 15 §9):
//! the client follows the log by reading and checking every frame, and
//! refuses a node that does not keep its word.

#![expect(
    clippy::unwrap_used,
    reason = "test-only crate: a panic is a test failure (D-76)"
)]

extern crate alloc;

use alloc::rc::Rc;
use core::cell::{Cell, RefCell};

use kontor_caps::{BlockReader as _, BlockStore as _, PageBuf, SegmentPos, Share as _};
use kontor_client::keytree::Custody;
use kontor_client::{Client, Op, Opening, Signer, Value};
use kontor_crypto::{V1Chacha, sig};
use kontor_kv::{Engine, KvError, Mirrors};
use kontor_log::control::{Entry, Mode, Role};
use kontor_log::log::{CommitFrame, NodeApi as _};
use kontor_log::store::{F_COMMIT, F_CONTROL, Frame, Store};
use kontor_node::Node;
use kontor_sim::{
    ClockFaults, DiskFaults, NetFaults, PerMillion, Sim, SimBlockStore, SimDisk, SimEntropy,
    SimLink, SimRng, SimWallClock,
};
use kontor_types::{DomainId, KeyspaceId, PageSize};
use kontor_wire::{Remote, Transport, serve};

type S = V1Chacha;
type Server = Node<S, SimBlockStore, SimWallClock>;
type Remotely = Client<S, Remote<S, Wire>, SimBlockStore, SimEntropy>;

const SIZE: PageSize = PageSize::MIN;
const KS: KeyspaceId = KeyspaceId::from_bytes([9; 16]);

/// Hands each request to the node in this process, as bytes.
struct Wire {
    node: Rc<Cell<Option<Server>>>,
    /// Acknowledge everything, but pass on nothing that changes the log.
    lying: Rc<Cell<bool>>,
    link: SimLink,
    /// Every request sent.
    sent: Rc<RefCell<Vec<Vec<u8>>>>,
    /// Damages this many answers in a million.
    mangle: Rc<Cell<u64>>,
    rng: Rc<RefCell<SimRng>>,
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
        }
    }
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
        // Requests 4 to 9 write.
        if self.lying.get() && (4..=9).contains(request.first().unwrap()) {
            return Ok(vec![0]);
        }
        self.link.trip().await.map_err(KvError::Io)?;
        let mut node = self.node.take().unwrap();
        let mut answer = serve::<S, _>(&mut node, request).await;
        self.node.set(Some(node));
        self.damage(&mut answer);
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
                lying: Rc::default(),
                link: sim.link(net),
                sent: Rc::default(),
                mangle: Rc::default(),
                rng: Rc::new(RefCell::new(SimRng::from_seed(sim.seed()))),
            },
            disk,
            clock,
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
            DomainId::from_bytes([7; 16]),
            &[&self.alice, &self.bob],
            2,
        )
        .await
        .unwrap();
        c.add_principal(&self.alice, self.dave.verifying_key(), Role::Member)
            .await
            .unwrap();
        c
    }

    /// A node recovered from a copy of this one's disk.
    async fn restarted(&self) -> Server {
        let copy = SimDisk::new(SIZE, 64, DiskFaults::NONE, SimRng::from_seed(5));
        let (from, to) = (self.disk.store(), copy.store());
        for i in 0..u64::try_from(self.disk.len()).unwrap() {
            let mut page = PageBuf::zeroed(SIZE).unwrap();
            let at = SegmentPos::new(i / 64, i % 64);
            from.read(at, &mut page).await.unwrap();
            to.append(&page).await.unwrap();
        }
        let store = Store::new(vec![to], SIZE).unwrap();
        Node::open(store, vec![self.clock.share()]).await.unwrap().0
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
    sim.run(f(world)).unwrap().completed().unwrap();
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
        w.wire.lying.set(true);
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
        assert!(r.reclaim(&pages).await.is_err());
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
                    serve::<S, _>(&mut node, &r).await;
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
