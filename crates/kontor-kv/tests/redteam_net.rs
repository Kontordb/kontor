//! Red-team claims about the node's request handling (D-243). Each test
//! reproduced its claim before the fix, and now shows that the attack fails,
//! or, where marked, records a limit.
//!
//! The memory test reads the process's peak resident size, so run it alone:
//! `cargo test -p kontor-kv --test redteam_net -- --test-threads=1`.

#![expect(
    clippy::unwrap_used,
    reason = "test-only crate: a panic is a test failure (D-76)"
)]
#![expect(clippy::print_stdout, reason = "the tests report what they measured")]

extern crate alloc;

use alloc::rc::Rc;
use core::cell::{Cell, RefCell};

use kontor_caps::{
    BlockReader as _, BlockStore as _, IoError, MonoDuration, MonotonicClock as _, PageBuf,
    PeerIdentity, SegmentPos, Share as _,
};
use kontor_client::audit::What;
use kontor_client::keytree::Custody;
use kontor_client::{Client, Opening, Signer};
use kontor_crypto::{HolderKey, Pass, V1Chacha, sig};
use kontor_kv::KvError;
use kontor_log::check::PageSource as _;
use kontor_log::control::{Mode, Role};
use kontor_log::domain::Policy;
use kontor_log::log::{CommitFrame, NodeApi as _, Reclaim};
use kontor_log::store::{F_RECERT, F_REWRITE, Frame, Store};
use kontor_node::Node;
use kontor_page::page::page_hash;
use kontor_sim::{
    ClockFaults, DiskFaults, Sim, SimBlockStore, SimClock, SimDisk, SimEntropy, SimRng,
    SimWallClock,
};
use kontor_types::{DomainId, KeyspaceId, LogTime, PageSize, PartitionId};
use kontor_wire::{Passed, Remote, Transport, serve};
use kontor_witness::note::{Checkpoint, NoteKey};
use kontor_witness::tree::{Hash, Tree, leaf};
use kontor_witness::{Heads, Witness, request};

type S = V1Chacha;
const DEVICE: PeerIdentity = PeerIdentity::from_bytes([5; 32]);
type Server = Node<S, SimBlockStore, SimWallClock>;
type Shared = Rc<Cell<Option<Server>>>;
type Remotely = Client<S, Remote<S, Wire>, SimBlockStore, SimEntropy>;

const SIZE: PageSize = PageSize::MIN;
const KS: KeyspaceId = KeyspaceId::from_bytes([9; 16]);

/// What an attacker does just before the honest client's next RECERTIFY.
type Hook = Box<dyn FnOnce(Shared) -> core::pin::Pin<Box<dyn Future<Output = ()>>>>;

/// The honest client's connection: a device the operator named.
struct Wire {
    node: Shared,
    before_recert: Rc<RefCell<Option<Hook>>>,
}

impl Wire {
    fn share(&self) -> Self {
        Self {
            node: Rc::clone(&self.node),
            before_recert: Rc::clone(&self.before_recert),
        }
    }
}

impl Transport for Wire {
    async fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, KvError> {
        if request.first() == Some(&8) {
            let hook = self.before_recert.borrow_mut().take();
            if let Some(h) = hook {
                h(Rc::clone(&self.node)).await;
            }
        }
        let mut node = self.node.take().unwrap();
        let answer = serve::<S, _>(&mut node, Some(DEVICE), request).await;
        self.node.set(Some(node));
        Ok(answer)
    }
}

/// A connection from a device the node does not know: it shows a pass.
struct Stranger(Shared);

impl Transport for Stranger {
    async fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, KvError> {
        let mut node = self.0.take().unwrap();
        let answer = serve::<S, _>(&mut node, None, request).await;
        self.0.set(Some(node));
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
    alice_key: sig::SigningKey<S>,
    bob: Signer<S>,
    dave: Signer<S>,
    dave_key: sig::SigningKey<S>,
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
        // The same key twice: one to sign with directly.
        let key = |seed| {
            let mut e = SimEntropy::new(SimRng::from_seed(seed));
            sig::generate::<S, _>(&mut e).unwrap()
        };
        Self {
            wire: Wire {
                node: Rc::new(Cell::new(Some(Node::new(store, vec![clock.share()])))),
                before_recert: Rc::default(),
            },
            disk,
            clock,
            time: sim.clock(),
            home: sim.disk(SIZE, 64, DiskFaults::NONE),
            custody: Custody::new(),
            alice: Signer::new(key(70)),
            alice_key: key(70),
            bob: signer(),
            dave: Signer::new(key(71)),
            dave_key: key(71),
            entropy: (0..6).map(|_| sim.entropy()).collect(),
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
        c.set_policy(&self.alice, Policy::default()).await.unwrap();
        c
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

    /// A node recovered from a copy of this one's disk, as after a crash.
    async fn restarted(&self) -> Server {
        let copy = SimDisk::new(SIZE, 64, DiskFaults::NONE, SimRng::from_seed(5));
        let (from, to) = (self.disk.store(), copy.store());
        for i in 0..u64::try_from(self.disk.len()).unwrap() {
            let mut page = PageBuf::zeroed(SIZE).unwrap();
            from.read(SegmentPos::new(i / 64, i % 64), &mut page)
                .await
                .unwrap();
            to.append(&page).await.unwrap();
        }
        let store = Store::new(vec![to], SIZE).unwrap();
        Node::open(store, vec![self.clock.share()]).await.unwrap().0
    }

    /// A pass, issued to member dave the way D-229 has it.
    async fn pass(&mut self, a: &mut Remotely) -> Pass {
        let mut e = self.entropy.pop().unwrap();
        let (auditor, _) = HolderKey::<S>::generate(&mut e).unwrap();
        a.set_auditor(&self.alice, &auditor.seal).await.unwrap();
        let mut passes = a.request_passes(&self.dave).await.unwrap();
        a.request_passes(&self.bob).await.unwrap();
        a.catch_up().await.unwrap();
        let mut node = Remote::<S, _>::connect(self.wire.share()).await.unwrap();
        let now = node.time().await.unwrap();
        let until = LogTime::from_u64(now.to_u64().saturating_add(24 * 3_600_000));
        assert_eq!(a.issue_passes(&self.alice, &auditor, until).await, Ok(2));
        passes.pop().unwrap()
    }

    /// The node, reached by a stranger with `pass`.
    async fn with_pass(&self, pass: &Pass) -> Remote<S, Passed<Stranger>> {
        let pass = Pass::from_bytes(*pass.to_bytes());
        let transport = Stranger(Rc::clone(&self.wire.node));
        Remote::connect(Passed { transport, pass }).await.unwrap()
    }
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

/// The id of the node's newest frame.
async fn last_frame(node: &Shared) -> u64 {
    let mut n = node.take().unwrap();
    let (mut last, mut from) = (0, 0);
    while let Some(f) = n.frame(from).await.unwrap() {
        last = f.id;
        from = f.id.checked_add(1).unwrap();
    }
    node.set(Some(n));
    last
}

/// A PUT_REWRITES request of `n` empty pages and no frames, from a device.
fn empty_pages(n: u32) -> Vec<u8> {
    let mut r = vec![7];
    r.extend_from_slice(&n.to_be_bytes());
    for _ in 0..n {
        r.extend_from_slice(&0u32.to_be_bytes());
    }
    r.extend_from_slice(&0u32.to_be_bytes());
    r.push(0);
    r
}

/// The peak resident size in KiB since the last reset, where Linux says
/// it; 0 elsewhere.
#[expect(clippy::disallowed_methods, reason = "a test measures its own process")]
fn peak_kib() -> u64 {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    let line = status.lines().find(|l| l.starts_with("VmHWM:")).unwrap();
    let n = line.split_whitespace().nth(1).unwrap();
    n.parse().unwrap()
}

#[expect(clippy::disallowed_methods, reason = "a test measures its own process")]
fn reset_peak() {
    // Only Linux has it; elsewhere the test checks the refusal alone.
    let _ = std::fs::write("/proc/self/clear_refs", "5");
}

/// Fixed. Claim 1: each empty page in a request became a whole page in
/// memory before the node looked at it. Now the node counts what the pages
/// will take before it pads any, and refuses more than a message's worth:
/// here 20,000 empty pages, 80 KB of request, 312 MiB padded.
#[test]
fn claim1_empty_pages_are_counted_before_they_are_padded() {
    let mut sim = Sim::new(1);
    let disk = sim.disk(PageSize::DEFAULT, 64, DiskFaults::NONE);
    let clock = SimWallClock::new(
        sim.clock(),
        1_800_000_000_000,
        ClockFaults::NONE,
        SimRng::from_seed(1),
    );
    let f = async move {
        let store = Store::new(vec![disk.store()], PageSize::DEFAULT).unwrap();
        let mut node: Server = Node::new(store, vec![clock]);
        let r = empty_pages(20_000);
        reset_peak();
        let before = peak_kib();
        let answer = serve::<S, _>(&mut node, Some(DEVICE), &r).await;
        let device = peak_kib().saturating_sub(before);
        std::println!("request {} bytes; peak grew {device} KiB", r.len());
        assert_eq!(answer.len(), 1);
        assert_ne!(answer.first(), Some(&0));
        assert!(device < 32 * 1024, "{device} KiB");
    };
    sim.run(Box::pin(f)).unwrap().completed().unwrap();
}

/// Fixed. Claim 2a: a pass holder made the node store pages that are nothing
/// but the magic, again and again. A pass is for reading now (D-229).
#[test]
fn claim2a_a_pass_holder_cannot_store_pages() {
    run(2, |mut w| async move {
        let mut a = Box::pin(w.create()).await;
        let pass = w.pass(&mut a).await;
        let mut r = w.with_pass(&pass).await;
        let page = {
            let mut p = b"KNTR".to_vec();
            p.resize(SIZE.to_usize().unwrap(), 0);
            p
        };
        let pages: Vec<&[u8]> = (0..64).map(|_| page.as_slice()).collect();
        let before = w.disk.len();
        let stored = r.put_rewrites(&pages, &[]).await;
        assert_eq!(stored, Err(KvError::Unauthorized));
        assert_eq!(w.disk.len(), before);
        let h = page_hash::<S>(&page);
        assert!(r.page(&h).await.is_err());
    });
}

/// Fixed. Claim 2b: a pass holder that read the rewrite frames as they were
/// stored tombstoned the rewritten log pages before the re-certification.
/// Then those pages were missing, and so was what needs them. Now a pass
/// cannot reclaim, a member cannot either, and even an admin cannot reclaim
/// pages of rewrites that wait for their re-certification (D-121).
#[test]
fn claim2b_nobody_tombstones_staged_rewrites() {
    claim2b(true);
}

/// The same without the attack: everything works.
#[test]
fn claim2b_control_without_the_attack() {
    claim2b(false);
}

fn claim2b(attack: bool) {
    run(3, move |mut w| async move {
        let mut a = Box::pin(w.create()).await;
        let pass = w.pass(&mut a).await;
        let both = [&w.alice, &w.bob];
        let p = Box::pin(a.create_partition(&w.alice, KS, Mode::Serializable, both)).await;
        let p = p.unwrap();
        put(&mut a, p, &w.dave, b"a", b"1").await;
        put(&mut a, p, &w.dave, b"b", b"2").await;
        let pass2 = Pass::from_bytes(*pass.to_bytes());
        let killed: Rc<RefCell<Vec<_>>> = Rc::default();
        let k = Rc::clone(&killed);

        // Reclaims that are not an admin's write nothing.
        let domain = DomainId::from_bytes([7; 16]);
        let mut e = SimEntropy::new(SimRng::from_seed(72));
        let junk = page_hash::<S>(b"nothing");
        let by_dave = Reclaim::sign(domain, w.dave.id(), &w.dave_key, vec![junk], &mut e).unwrap();
        let mut r = w.with_pass(&pass).await;
        let before = last_frame(&w.wire.node).await;
        assert_eq!(r.reclaim(&by_dave).await, Err(KvError::Unauthorized));
        let mut member = Remote::<S, _>::connect(w.wire.share()).await.unwrap();
        assert_eq!(member.reclaim(&by_dave).await, Err(KvError::Unauthorized));
        let after = last_frame(&w.wire.node).await;
        assert_eq!(after, before);
        let alice_key = core::mem::replace(&mut w.alice_key, {
            let mut e = SimEntropy::new(SimRng::from_seed(73));
            sig::generate::<S, _>(&mut e).unwrap()
        });
        let alice = w.alice.id();

        // The race: just before the honest client re-certifies.
        let hook: Hook = Box::new(move |node: Shared| {
            Box::pin(async move {
                let transport = Stranger(Rc::clone(&node));
                let mut r = Remote::<S, _>::connect(Passed {
                    transport,
                    pass: pass2,
                })
                .await
                .unwrap();
                let mut seen: Vec<Frame> = Vec::new();
                let mut from = 0;
                while let Some(f) = r.frame(from).await.unwrap() {
                    from = f.id.checked_add(1).unwrap();
                    seen.push(f);
                }
                let last_recert = seen
                    .iter()
                    .rfind(|f| f.kind == F_RECERT)
                    .map_or(0, |f| f.id);
                let mut dead = Vec::new();
                for f in seen
                    .iter()
                    .filter(|f| f.kind == F_REWRITE && f.id > last_recert)
                {
                    let frame = CommitFrame::<S>::decode(&f.payload).unwrap();
                    dead.extend(frame.signed.manifest().pages.iter().copied());
                }
                assert!(!dead.is_empty());
                // Even an admin's signature does not reclaim them.
                let mut e = SimEntropy::new(SimRng::from_seed(74));
                let by_alice = Reclaim::sign(domain, alice, &alice_key, dead.clone(), &mut e);
                let by_alice = by_alice.unwrap();
                assert_eq!(r.reclaim(&by_alice).await, Err(KvError::Unauthorized));
                let wire = Wire {
                    node,
                    before_recert: Rc::default(),
                };
                let mut admin = Remote::<S, _>::connect(wire).await.unwrap();
                assert_eq!(admin.reclaim(&by_alice).await, Err(KvError::Unauthorized));
                k.borrow_mut().extend(dead);
            })
        });
        if attack {
            w.wire.before_recert.replace(Some(hook));
        }
        let rekeyed = a.rekey(p, &w.alice, both, &both).await;
        std::println!("rekey under attack: {rekeyed:?}");
        rekeyed.unwrap();
        if !attack {
            let want = Ok(Some(kontor_client::Value::Bytes(b"1".to_vec())));
            assert_eq!(a.get(p, b"a", None).await, want);
            put(&mut a, p, &w.dave, b"c", b"3").await;
            a.rekey(p, &w.alice, both, &both).await.unwrap();
            drop(a);
            w.wire.node.set(Some(w.restarted().await));
            let mut c = w.open().await.unwrap();
            assert_eq!(c.get(p, b"a", None).await, want);
            return;
        }
        // The attack ran, and changed nothing.
        assert!(!killed.borrow().is_empty());
        let want = Ok(Some(kontor_client::Value::Bytes(b"1".to_vec())));
        assert_eq!(a.get(p, b"a", None).await, want);
        drop(a);
        w.wire.node.set(Some(w.restarted().await));
        let mut c = w.open().await.unwrap();
        assert_eq!(c.get(p, b"a", None).await, want);
    });
}

/// Fixed. Claim 3: receipts waited in memory until the next read after a
/// minute, so a node that stopped before that lost them, however long ago
/// the read was. A node with nothing to do now logs them once they are a
/// minute old (the server asks it to every 10 seconds).
#[test]
fn claim3_quiet_nodes_log_receipts() {
    run(4, |mut w| async move {
        let mut a = Box::pin(w.create()).await;
        let pass = w.pass(&mut a).await;
        let both = [&w.alice, &w.bob];
        let p = Box::pin(a.create_partition(&w.alice, KS, Mode::Serializable, both)).await;
        let p = p.unwrap();
        put(&mut a, p, &w.dave, b"a", b"1").await;
        let x = a.rebuild(p, &w.alice).await.unwrap();
        let y = a.rebuild(p, &w.bob).await.unwrap();
        let page = x.pages.first().unwrap().2;
        a.accept(p, x, y).await.unwrap();

        let mut reader = w.with_pass(&pass).await;
        reader.page(&page).await.unwrap();
        // Two hours without another request, then the node stops.
        w.sleep(2).await;
        let mut node = w.wire.node.take().unwrap();
        node.tend_receipts().await.unwrap();
        w.wire.node.set(Some(node));
        w.wire.node.set(Some(w.restarted().await));
        let read = |log: &[kontor_client::audit::Event<S>]| {
            log.iter()
                .any(|e| matches!(&e.what, What::Read(_, h) if h.contains(&page)))
        };
        let log = a.audit(None).await.unwrap();
        assert!(read(&log));

        // Control: the same read, with the receipts logged as a node that
        // stopped properly would.
        let mut reader = w.with_pass(&pass).await;
        reader.page(&page).await.unwrap();
        let mut node = w.wire.node.take().unwrap();
        node.log_receipts().await.unwrap();
        w.wire.node.set(Some(node));
        let log = a.audit(None).await.unwrap();
        assert!(read(&log));
    });
}

/// Heads of logs by origin only.
#[derive(Default)]
struct Memory(alloc::collections::BTreeMap<String, (u64, Hash)>);

impl Heads for Memory {
    async fn get(&self, origin: &str) -> Result<Option<(u64, Hash)>, IoError> {
        Ok(self.0.get(origin).copied())
    }

    async fn put(&mut self, origin: &str, size: u64, root: Hash) -> Result<(), IoError> {
        self.0.insert(origin.into(), (size, root));
        Ok(())
    }
}

/// A limit, recorded (doc 16). Claim 5: two logs configured under one origin
/// share one head. The second to ask looks rolled back, then forked. An
/// origin names one log, as in C2SP; the devices of a domain share it, so
/// the witness cannot refuse several keys for it.
#[test]
fn claim5_two_logs_under_one_origin_share_a_head() {
    run(5, |_| async move {
        let origin = "kontor.test/log";
        let one = NoteKey::log(origin, &[2; 32]).unwrap();
        let two = NoteKey::log(origin, &[3; 32]).unwrap();
        let key = NoteKey::witness("witness.test", &[1; 32]).unwrap();
        let logs = vec![one.verifier().clone(), two.verifier().clone()];
        let mut witness = Witness::new(key, logs, Memory::default());
        let tree = |tag: u8, n: u8| {
            let mut t = Tree::default();
            for i in 0..n {
                t.push(leaf(&[&[tag, i]]));
            }
            t
        };
        let head = |t: &Tree, n: u64, k: &NoteKey| {
            Checkpoint {
                origin: origin.into(),
                size: n,
                root: t.root(),
            }
            .sign(k)
        };
        let (a, b) = (tree(1, 3), tree(2, 2));
        let first = witness
            .add_checkpoint(&request(0, &[], &head(&a, 3, &one)), 1)
            .await;
        assert_eq!(first.status, 200);
        let second = witness
            .add_checkpoint(&request(0, &[], &head(&b, 2, &two)), 1)
            .await;
        assert_eq!((second.status, second.body.as_str()), (409, "3\n"));
        // It asks again from the size it was told: its history differs.
        let third = witness
            .add_checkpoint(&request(3, &[], &head(&b, 2, &two)), 1)
            .await;
        std::println!("second log: {} then {}", second.status, third.status);
        assert!(third.status == 400 || third.status == 422);
        let c = tree(2, 4);
        let proof = c.proof(2).unwrap_or_default();
        let fourth = witness
            .add_checkpoint(&request(3, &proof, &head(&c, 4, &two)), 1)
            .await;
        std::println!("second log, grown, from 3: {}", fourth.status);
        assert_eq!(fourth.status, 422);
    });
}
