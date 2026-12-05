//! Model-based simulation under disk and clock faults (spec doc 13 §4 W6
//! exit criterion): random transactions, reads, rebuilds, and crashes
//! against an in-memory model, over many seeds. Every acknowledged commit
//! must survive every crash, and every read must match the model.
//!
//! `KONTOR_SIM_SEEDS=n` runs `n` seeds (default 12); the nightly run uses
//! many more. `KONTOR_SIM_FROM=s` starts at seed `s`.
//!
//! `KONTOR_SIM_TRACE_DIR=dir` also writes each seed's trace (frame slots
//! written, syncs, acknowledged commits, failures, crashes, and recovered
//! heads) to `dir/seed-<n>/SimTrace.tla`, for
//! validation against `tla/SingleNodeCommit.tla` with
//! `tla/check-traces.sh` (spec doc 06 §4, D-37).

#![expect(
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "test-only crate: a panic is a test failure (D-76)"
)]
#![expect(
    clippy::disallowed_methods,
    clippy::print_stderr,
    reason = "the seed range and trace directory come from the environment, a run reports each seed's crash count, and traces are written to files"
)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use core::cell::RefCell;
use core::ops::{Deref, DerefMut};

use kontor_caps::{
    BlockReader, BlockStore, IoError, PageBuf, PeerIdentity, SecretStore, SegmentPos, Synced,
};

use kontor_caps::Share as _;
use kontor_client::{Client, Opening};
use kontor_crypto::{V1Chacha, sig};
use kontor_kv::control::{Mode, Role};
use kontor_kv::keytree::Custody;
use kontor_kv::{Checkpoint, Engine, KvError, Mirrors, Op, Recovery, Signer, Value};
use kontor_log::log::NodeApi;
use kontor_log::store::Store;
use kontor_node::Node;
use kontor_sim::{
    ClockFaults, DiskFaults, FaultEvent, NetFaults, PerMillion, SimBlockStore, SimDisk, SimEntropy,
    SimLink, SimRng, SimWallClock, check_seeds,
};
use kontor_types::{DomainId, KeyspaceId, PageSize, PartitionId};
use kontor_wire::{Remote, Transport, serve};

type S = V1Chacha;
const DEVICE: PeerIdentity = PeerIdentity::from_bytes([5; 32]);
type Server = Node<S, Traced, SimWallClock>;

/// How a run is put together: where the client's storage node is.
trait Kv: DerefMut<Target = Client<S, Self::Node, Traced, SimEntropy>> + Sized {
    type Node: NodeApi<S>;

    async fn create(ctx: &mut Ctx) -> Result<Self, KvError>;

    async fn open(
        ctx: &mut Ctx,
        newer: Option<&Checkpoint<[u8; 32]>>,
    ) -> Result<(Self, Recovery), KvError>;
}

/// Both in one process.
type Local = Engine<S, Traced, SimWallClock, SimEntropy>;

impl Kv for Local {
    type Node = Server;

    async fn create(ctx: &mut Ctx) -> Result<Self, KvError> {
        let (stores, clocks, e) = (ctx.stores(), ctx.clocks(), ctx.fork_entropy());
        let (custody, s) = (ctx.vault.custody()?, &ctx.signers);
        let admins = [&s[0], &s[1], &s[2]];
        Self::create(stores, SIZE, clocks, e, custody, DOMAIN, &admins, 2).await
    }

    async fn open(
        ctx: &mut Ctx,
        newer: Option<&Checkpoint<[u8; 32]>>,
    ) -> Result<(Self, Recovery), KvError> {
        let e = ctx.fork_entropy();
        let custody = ctx.vault.custody()?;
        Self::open(ctx.stores(), SIZE, ctx.clocks(), e, custody, newer).await
    }
}

/// A client and a node with a network between them. Both lose power in a
/// crash, and the node recovers on its own.
struct Networked(Client<S, Remote<S, Wire>, Traced, SimEntropy>);

impl Deref for Networked {
    type Target = Client<S, Remote<S, Wire>, Traced, SimEntropy>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for Networked {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

struct Wire {
    node: Server,
    link: SimLink,
}

impl Transport for Wire {
    async fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, KvError> {
        self.link.trip().await.map_err(KvError::Io)?;
        let answer = serve::<S, _>(&mut self.node, Some(DEVICE), request).await;
        self.link.trip().await.map_err(KvError::Io)?;
        Ok(answer)
    }
}

impl Kv for Networked {
    type Node = Remote<S, Wire>;

    async fn create(ctx: &mut Ctx) -> Result<Self, KvError> {
        let stores = ctx.stores();
        let node = Node::new(Store::new(stores.node, SIZE)?, ctx.clocks());
        let link = ctx.link.share();
        let remote = Remote::connect(Wire { node, link }).await?;
        let (e, custody, s) = (ctx.fork_entropy(), ctx.vault.custody()?, &ctx.signers);
        let admins = [&s[0], &s[1], &s[2]];
        let c = Client::create(remote, stores.client, e, custody, DOMAIN, &admins, 2);
        Ok(Self(c.await?))
    }

    async fn open(
        ctx: &mut Ctx,
        newer: Option<&Checkpoint<[u8; 32]>>,
    ) -> Result<(Self, Recovery), KvError> {
        let stores = ctx.stores();
        let store = Store::new(stores.node, SIZE)?;
        let (node, found) = Node::open(store, ctx.clocks()).await?;
        let link = ctx.link.share();
        let remote = Remote::connect(Wire { node, link }).await?;
        let (e, custody) = (ctx.fork_entropy(), ctx.vault.custody()?);
        let mut o = Opening::new(remote, stores.client, e, custody).await?;
        o.catch_up().await?;
        o.check(newer)?;
        Ok((Self(o.finish().await?), found))
    }
}

const DOMAIN: DomainId = DomainId::from_bytes([1; 16]);

const NET: NetFaults = NetFaults {
    max_delay_ms: 20,
    breaks: PerMillion::new(20_000).unwrap(),
};

const SIZE: PageSize = PageSize::MIN;

/// Faults the engine must survive: crashes losing or tearing unsynced
/// writes, bit rot, misdirected writes and stale reads on one mirror at a
/// time, and I/O errors.
const FAULTS: DiskFaults = DiskFaults {
    lost_on_crash: PerMillion::new(300_000).unwrap(),
    torn_on_crash: PerMillion::new(300_000).unwrap(),
    lying_sync: PerMillion::NEVER,
    misdirected_write: PerMillion::new(500).unwrap(),
    bitrot_per_read: PerMillion::new(500).unwrap(),
    io_error: PerMillion::new(2_000).unwrap(),
    stale_read: PerMillion::new(500).unwrap(),
    rollback_on_crash: PerMillion::NEVER,
};

const CLOCKS: ClockFaults = ClockFaults {
    max_offset_ms: 30_000,
    max_drift_ppm: 500,
    jump: PerMillion::new(20_000).unwrap(),
    max_jump_ms: 60_000,
    unavailable: PerMillion::new(20_000).unwrap(),
};

/// The model: rows of the serializable partition and counters of the
/// mergeable one.
#[derive(Default, Clone, PartialEq, Debug)]
struct Model {
    rows: BTreeMap<Vec<u8>, Vec<u8>>,
    counters: BTreeMap<Vec<u8>, i64>,
}

/// A change not yet known to be durable.
#[derive(Clone, Debug)]
enum Change {
    Put(Vec<u8>, Vec<u8>),
    Delete(Vec<u8>),
    Add(Vec<u8>, i64),
}

impl Model {
    fn apply(&mut self, c: &Change) {
        match c {
            Change::Put(k, v) => {
                self.rows.insert(k.clone(), v.clone());
            }
            Change::Delete(k) => {
                self.rows.remove(k);
            }
            Change::Add(k, d) => {
                let e = self.counters.entry(k.clone()).or_insert(0);
                *e = e.wrapping_add(*d);
            }
        }
    }
}

struct Ctx {
    /// The storage node's mirrors, then the client's own.
    disks: Vec<SimDisk>,
    clocks: Vec<SimWallClock>,
    entropy: SimEntropy,
    vault: Vault,
    rng: SimRng,
    signers: Vec<Signer<S>>,
    crashes: u32,
    trail: String,
    trace: Rc<RefCell<TraceLog>>,
    seed: u64,
    /// Whether the scenario also re-keys. Its traces are not validated: the
    /// TLA+ model has no re-keys.
    rekeys: bool,
    link: SimLink,
    /// Fault counts when both mirrors were last whole: after the last
    /// successful open, whose scrub restored every copy it relies on.
    whole: Vec<usize>,
}

/// The client's secure storage. A write can fail, before or after it happened.
struct Vault(Rc<RefCell<(Vec<u8>, SimRng)>>);

impl Vault {
    fn new(seed: u64) -> Self {
        // Its own stream: the other faults of a seed stay as they are.
        let rng = SimRng::from_seed(seed ^ 0x5ec2_e75e_c2e7);
        Self(Rc::new(RefCell::new((Vec::new(), rng))))
    }

    /// What a client that starts has left.
    fn custody(&self) -> Result<Custody<S>, KvError> {
        Custody::stored(Box::new(Self(Rc::clone(&self.0))))
    }
}

impl SecretStore for Vault {
    fn load(&mut self) -> Result<Vec<u8>, IoError> {
        Ok(self.0.borrow().0.clone())
    }

    fn replace(&mut self, secrets: &[u8]) -> Result<(), IoError> {
        let mut v = self.0.borrow_mut();
        let fails = v.1.chance(FAULTS.io_error);
        if !fails || v.1.below(2) == 0 {
            v.0 = secrets.to_vec();
        }
        if fails { Err(IoError::Device) } else { Ok(()) }
    }
}

/// Ends a seed whose recovery fell short after damage to both mirrors:
/// beyond the fault model, and reported by the engine (as a rollback
/// against the checkpoint) rather than hidden.
const DOUBLE_FAULT: &str = "recovery fell short after damage to both mirrors";

/// The trace for validation against `tla/SingleNodeCommitTrace.tla`,
/// shared by the traced mirrors and the scenario.
///
/// The mirrors record what the engine writes: each frame slot it appends
/// (decoded from the frame header, ENGINE.md) and each sync that succeeds
/// on every mirror. The scenario adds acknowledged commits, failures that
/// poison the engine, crashes, and the heads after recovery. Pages, and
/// slots re-appended unchanged by a scrub, are not frame writes and are
/// left out.
#[derive(Default)]
struct TraceLog {
    events: Vec<String>,
    /// Bytes last written to each frame slot `(id, part)`.
    written: BTreeMap<(u64, u16), Vec<u8>>,
    /// The frame being written, until a sync covers it.
    open: Option<u64>,
    /// Mirrors synced in the current round.
    synced: usize,
    mirrors: usize,
    /// Partition ids and their names in the trace.
    parts: Vec<([u8; 16], &'static str)>,
}

/// One trace event; unused fields stay zero or empty.
#[derive(Default)]
struct Ev {
    e: &'static str,
    p: &'static str,
    pos: u64,
    hp: u64,
    hq: u64,
    id: u64,
    kind: &'static str,
    parts: u64,
    m: usize,
    s: u64,
    first: u64,
    last: u64,
}

impl TraceLog {
    fn new(mirrors: usize) -> Self {
        Self {
            mirrors,
            ..Self::default()
        }
    }

    /// Starts over, as setup does on fresh disks.
    fn reset(&mut self) {
        *self = Self::new(self.mirrors);
    }

    fn push(&mut self, ev: &Ev) {
        self.events.push(format!(
            "[e |-> \"{}\", p |-> \"{}\", pos |-> {}, hp |-> {}, hq |-> {}, id |-> {}, \
             kind |-> \"{}\", parts |-> {}, m |-> \"m{}\", s |-> {}, first |-> {}, last |-> {}]",
            ev.e,
            ev.p,
            ev.pos,
            ev.hp,
            ev.hq,
            ev.id,
            ev.kind,
            ev.parts,
            ev.m + 1,
            ev.s,
            ev.first,
            ev.last
        ));
    }

    fn event(&mut self, e: &'static str) {
        if e == "crash" {
            // The frame in flight is abandoned; whatever recovery appends
            // next is a scrub copy or a new frame.
            self.open = None;
            self.synced = 0;
        }
        self.push(&Ev { e, ..Ev::default() });
    }

    fn name(&self, id: &[u8]) -> &'static str {
        self.parts
            .iter()
            .find(|(b, _)| b.as_slice() == id)
            .map_or("?", |(_, n)| *n)
    }

    /// A slot appended to mirror `m`. Frame slots start `KVFR`, version,
    /// kind, id (8 bytes), part, parts (2 each), payload length (4).
    fn append(&mut self, m: usize, b: &[u8]) {
        if b.get(..4) != Some(b"KVFR") {
            return;
        }
        let u =
            |r: core::ops::Range<usize>| b[r].iter().fold(0u64, |a, x| (a << 8) | u64::from(*x));
        let (kind, id, part, parts, len) = (b[5], u(6..14), u(14..16), u(16..18), u(18..22));
        let part16 = u16::try_from(part).unwrap();
        let payload = &b[22..22 + usize::try_from(len).unwrap()];
        // A new frame starts with its first slot on the first mirror; a
        // slot already written with these bytes is a scrub's copy.
        let fresh = self.written.get(&(id, part16)).map(Vec::as_slice) != Some(b);
        if part == 0 && m == 0 && fresh {
            let (kind, p, first, last) = match kind {
                2 => ("commit", self.name(&payload[..16]), 0, 0),
                8 => {
                    let v = |r: core::ops::Range<usize>| {
                        payload[r]
                            .iter()
                            .fold(0u64, |a, x| (a << 8) | u64::from(*x))
                    };
                    ("void", "", v(0..8), v(8..16))
                }
                _ => ("other", "", 0, 0),
            };
            self.push(&Ev {
                e: "begin",
                p,
                id,
                kind,
                parts,
                first,
                last,
                ..Ev::default()
            });
            self.open = Some(id);
        }
        if self.open != Some(id) {
            return; // scrub
        }
        self.written.insert((id, part16), b.to_vec());
        self.push(&Ev {
            e: "slot",
            id,
            m,
            s: part + 1,
            ..Ev::default()
        });
    }

    /// A sync on mirror `m` returned `ok`. The engine syncs the mirrors in
    /// order; the frame is durable once all of them succeed.
    fn sync(&mut self, m: usize, ok: bool) {
        if m == 0 {
            self.synced = 0;
        }
        if ok {
            self.synced += 1;
            if self.synced == self.mirrors && self.open.is_some() {
                self.open = None;
                self.event("sync");
            }
        }
    }

    /// The trace as a TLA+ module.
    fn module(&self) -> String {
        format!(
            "---- MODULE SimTrace ----\n\\* Generated by crates/kontor-kv/tests/sim.rs.\nTrace == <<\n{}\n>>\n====\n",
            self.events.join(",\n")
        )
    }
}

/// Mirrors in each set: the storage node's and the client's.
const MIRRORS: usize = 2;

/// A mirror that records frame writes in the trace. Only the storage
/// node's mirrors have one.
struct Traced {
    inner: SimBlockStore,
    mirror: usize,
    log: Option<Rc<RefCell<TraceLog>>>,
}

impl BlockReader for Traced {
    async fn read(&self, at: SegmentPos, buf: &mut PageBuf) -> Result<(), IoError> {
        self.inner.read(at, buf).await
    }
}

impl BlockStore for Traced {
    async fn append(&self, page: &PageBuf) -> Result<SegmentPos, IoError> {
        let r = self.inner.append(page).await;
        if let (Ok(_), Some(log)) = (&r, &self.log) {
            log.borrow_mut().append(self.mirror, page.as_bytes());
        }
        r
    }

    async fn sync(&self) -> Result<Synced, IoError> {
        let r = self.inner.sync().await;
        if let Some(log) = &self.log {
            log.borrow_mut().sync(self.mirror, r.is_ok());
        }
        r
    }
}

/// Records the heads an open recovered.
fn recovered<K: Kv>(ctx: &Ctx, kv: &K, p: PartitionId, q: PartitionId) {
    ctx.trace.borrow_mut().push(&Ev {
        e: "recover",
        hp: kv.head(p).unwrap().to_u64(),
        hq: kv.head(q).unwrap().to_u64(),
        ..Ev::default()
    });
}

impl Ctx {
    /// Faults recorded so far on each disk.
    fn fault_counts(&self) -> Vec<usize> {
        self.disks.iter().map(|d| d.faults().len()).collect()
    }

    /// Whether every mirror of a set has had a copy damaged (bit rot or a
    /// misdirected write) since `since`, normally [`Ctx::whole`]. Two
    /// mirrors survive one damaged copy of each page; damage to both
    /// before a scrub restores them is beyond the fault model, and the
    /// engine must report it, not hide it.
    fn double_fault(&self, since: &[usize]) -> bool {
        self.disks
            .chunks(MIRRORS)
            .zip(since.chunks(MIRRORS))
            .any(|(disks, since)| {
                disks.iter().zip(since).all(|(d, n)| {
                    d.faults().iter().skip(*n).any(|f| {
                        matches!(
                            f,
                            FaultEvent::BitRot { .. } | FaultEvent::Misdirected { .. }
                        )
                    })
                })
            })
    }

    fn stores(&self) -> Mirrors<Traced> {
        let (node, client) = self.disks.split_at(MIRRORS);
        let traced = |(mirror, d): (usize, &SimDisk), log| Traced {
            inner: d.store(),
            mirror,
            log,
        };
        Mirrors {
            node: node
                .iter()
                .enumerate()
                .map(|d| traced(d, Some(Rc::clone(&self.trace))))
                .collect(),
            client: client.iter().enumerate().map(|d| traced(d, None)).collect(),
        }
    }

    fn clocks(&self) -> Vec<SimWallClock> {
        self.clocks.iter().map(|c| c.share()).collect()
    }

    fn fork_entropy(&mut self) -> SimEntropy {
        let mut seed = [0u8; 8];
        self.rng.fill(&mut seed);
        SimEntropy::new(SimRng::from_seed(u64::from_le_bytes(seed)))
    }

    /// Power loss and restart: unsynced writes may be lost or torn, and
    /// recovery must reach at least the checkpoint.
    async fn crash<K: Kv>(
        &mut self,
        kv: Option<K>,
        last: &mut Option<Checkpoint<[u8; 32]>>,
    ) -> Result<K, String> {
        if let Some(kv) = kv {
            if kv.poisoned() {
                // A poisoned engine's in-memory state may be ahead of
                // storage; keep the last checkpoint from a live engine.
            } else {
                *last = Some(kv.checkpoint());
            }
        }
        let window = self.whole.clone();
        for d in &self.disks {
            d.crash();
        }
        self.crashes += 1;
        for attempt in 0..20 {
            let before = self.fault_counts();
            match K::open(self, last.as_ref()).await {
                Ok((kv, rec)) => {
                    let heads: Vec<_> = kv
                        .checkpoint()
                        .logs
                        .iter()
                        .map(|(_, v, _)| v.to_u64())
                        .collect();
                    self.trail
                        .push_str(&format!("recovered {rec:?} heads {heads:?}\n"));
                    // A copy can rot after recovery has checked it (seed
                    // 1000900), so what happened during it counts.
                    self.whole = before;
                    return Ok(kv);
                }
                // A node also writes to record what it serves. If that fails
                // and its answer is lost, the client asks again and hears that
                // the node has stopped (seed 2606, with a network).
                Err(KvError::Io(_) | KvError::Poisoned) => {}
                // Transient read faults on both mirrors can hide the newest
                // frame; open writes nothing before it reports a rollback,
                // so reopening is safe. A rollback that persists is real.
                Err(KvError::Rollback) if attempt < 4 => {}
                // After damage to both mirrors an open may fall short of
                // the checkpoint, or fail outright when what it lost was
                // control state (keys, the genesis frame).
                Err(
                    KvError::Rollback | KvError::DataLoss | KvError::Corrupt | KvError::KeyCustody,
                ) if self.double_fault(&window) => {
                    return Err(DOUBLE_FAULT.into());
                }
                Err(e) => {
                    let mut detail = String::new();
                    for _ in 0..20 {
                        match K::open(self, None).await {
                            Ok((kv, rec)) => {
                                detail = format!(
                                    "without checkpoint: {:?} {rec:?}; checkpoint {last:?}",
                                    kv.checkpoint()
                                );
                                break;
                            }
                            Err(e) => detail = format!("without checkpoint: {e:?}"),
                        }
                    }
                    let faults: Vec<_> = self.disks.iter().map(SimDisk::faults).collect();
                    return Err(format!(
                        "recovery failed: {e:?}; {detail}; faults {faults:?}\n{}",
                        self.trail
                    ));
                }
            }
        }
        Err("recovery kept failing with I/O errors".into())
    }
}

async fn check<K: Kv>(
    kv: &mut K,
    p: PartitionId,
    q: PartitionId,
    model: &Model,
) -> Result<(), KvError> {
    let rows: BTreeMap<Vec<u8>, Vec<u8>> = kv
        .scan(p, b"", None, None)
        .await?
        .into_iter()
        .map(|(k, v)| match v {
            Value::Bytes(b) => (k, b),
            Value::Counter(_) => (k, Vec::new()),
        })
        .collect();
    let counters: BTreeMap<Vec<u8>, i64> = kv
        .scan(q, b"", None, None)
        .await?
        .into_iter()
        .map(|(k, v)| match v {
            Value::Counter(n) => (k, n),
            Value::Bytes(_) => (k, i64::MIN),
        })
        .collect();
    if rows != model.rows || counters != model.counters {
        return Err(KvError::Corrupt);
    }
    Ok(())
}

async fn scenario<K: Kv>(mut ctx: Ctx, steps: u32) -> Result<String, String> {
    let mut kv = None;
    for _ in 0..20 {
        let r = Box::pin(async {
            let mut kv = K::create(&mut ctx).await?;
            kv.add_principal(
                &ctx.signers[0],
                ctx.signers[3].verifying_key(),
                Role::Member,
            )
            .await?;
            let none = kontor_kv::domain::Policy::default();
            kv.set_policy(&ctx.signers[0], none).await?;
            let p = kv
                .create_partition(
                    &ctx.signers[0],
                    KeyspaceId::from_bytes([2; 16]),
                    Mode::Serializable,
                    [&ctx.signers[0], &ctx.signers[1]],
                )
                .await?;
            let q = kv
                .create_partition(
                    &ctx.signers[0],
                    KeyspaceId::from_bytes([3; 16]),
                    Mode::Mergeable,
                    [&ctx.signers[0], &ctx.signers[1]],
                )
                .await?;
            Ok::<_, KvError>((kv, p, q))
        })
        .await;
        match r {
            Ok(x) => {
                kv = Some(x);
                break;
            }
            // Setup hit an I/O error: start over on fresh disks.
            Err(KvError::Io(_) | KvError::Poisoned) => {
                ctx.trace.borrow_mut().reset();
                for d in &mut ctx.disks {
                    *d = SimDisk::new(SIZE, 64, FAULTS, ctx.rng.fork());
                }
                ctx.vault.0.borrow_mut().0.clear();
            }
            Err(e) => return Err(format!("setup: {e:?}")),
        }
    }
    let (kv, p, q) = kv.ok_or("setup kept failing")?;
    let mut kv = Some(kv);
    let name = |part: PartitionId| if part == p { "p" } else { "q" };
    ctx.trace.borrow_mut().parts = vec![(p.to_bytes(), "p"), (q.to_bytes(), "q")];
    let mut model = Model::default();
    let mut last = None;
    let mut log = String::new();
    for step in 0..steps {
        let mut engine = match kv.take() {
            Some(k) => k,
            None => {
                ctx.trace.borrow_mut().event("crash");
                let k = Box::pin(ctx.crash(None, &mut last)).await?;
                recovered(&ctx, &k, p, q);
                k
            }
        };
        let roll = ctx.rng.below(100);
        let key = vec![b'k', u8::try_from(ctx.rng.below(12)).unwrap()];
        let mut inflight: Option<(Change, PartitionId)> = None;
        let r: Result<Option<Change>, KvError> = Box::pin(async {
            match roll {
                0..=34 => {
                    let mut t = engine.begin(p)?;
                    let v = vec![
                        u8::try_from(step % 251).unwrap();
                        usize::try_from(ctx.rng.below(300)).unwrap()
                    ];
                    let c = if ctx.rng.below(5) == 0 {
                        t.delete(&key);
                        Change::Delete(key.clone())
                    } else {
                        t.put(&key, &v);
                        Change::Put(key.clone(), v)
                    };
                    pending_commit(&mut engine, t, &ctx.signers[3], c, &mut inflight).await
                }
                35..=49 => {
                    let mut t = engine.begin(q)?;
                    let d = i64::try_from(ctx.rng.below(1000)).unwrap() - 500;
                    t.write(Op::Add {
                        key: key.clone(),
                        delta: d,
                        subject: None,
                    });
                    pending_commit(
                        &mut engine,
                        t,
                        &ctx.signers[3],
                        Change::Add(key.clone(), d),
                        &mut inflight,
                    )
                    .await
                }
                50..=59 => {
                    // Read-modify-write: no concurrency, so no conflict.
                    let mut t = engine.begin(p)?;
                    let cur = engine.txn_get(&mut t, &key).await?;
                    let want = model.rows.get(&key).cloned().map(Value::Bytes);
                    if cur != want {
                        return Err(KvError::Corrupt);
                    }
                    let mut v = match cur {
                        Some(Value::Bytes(b)) => b,
                        _ => Vec::new(),
                    };
                    v.push(b'+');
                    t.put(&key, &v);
                    pending_commit(
                        &mut engine,
                        t,
                        &ctx.signers[3],
                        Change::Put(key.clone(), v),
                        &mut inflight,
                    )
                    .await
                }
                60..=74 => {
                    let got = engine.get(p, &key, None).await?;
                    if got != model.rows.get(&key).cloned().map(Value::Bytes) {
                        return Err(KvError::Corrupt);
                    }
                    Ok(None)
                }
                75..=84 => {
                    let part = if ctx.rng.below(2) == 0 { p } else { q };
                    let a = Box::pin(engine.rebuild(part, &ctx.signers[0])).await?;
                    let b = Box::pin(engine.rebuild(part, &ctx.signers[3])).await?;
                    engine.accept(part, a, b).await?;
                    Ok(None)
                }
                85..=89 => {
                    check(&mut engine, p, q, &model).await?;
                    Ok(None)
                }
                // A re-key, then a crash half the time before anything else.
                90..=94 if ctx.rekeys => {
                    let part = if ctx.rng.below(2) == 0 { p } else { q };
                    let s = &ctx.signers;
                    engine
                        .rekey(part, &s[0], [&s[0], &s[3]], &[&s[0], &s[1]])
                        .await?;
                    if ctx.rng.below(2) == 0 {
                        return Err(KvError::Poisoned);
                    }
                    Ok(None)
                }
                _ => Err(KvError::Poisoned),
            }
        })
        .await;
        match r {
            Ok(Some(c)) => {
                let part = if matches!(c, Change::Add(..)) { q } else { p };
                let pos = engine.head(part).unwrap().to_u64();
                ctx.trace.borrow_mut().push(&Ev {
                    e: "ack",
                    p: name(part),
                    pos,
                    ..Ev::default()
                });
                model.apply(&c);
                last = Some(engine.checkpoint());
                kv = Some(engine);
            }
            Ok(None) => {
                last = Some(engine.checkpoint());
                kv = Some(engine);
            }
            Err(KvError::Corrupt) => {
                return Err(format!("step {step}: read does not match the model\n{log}"));
            }
            Err(KvError::Io(_) | KvError::Poisoned) => {
                // Crash. A commit in flight may or may not be durable.
                let heads = (engine.head(p).unwrap(), engine.head(q).unwrap());
                let inflight = inflight.take();
                let window = ctx.whole.clone();
                log.push_str(&format!("step {step}: crash (in flight: {inflight:?})\n"));
                if engine.poisoned() {
                    ctx.trace.borrow_mut().event("fail");
                }
                ctx.trace.borrow_mut().event("crash");
                let mut fresh = Box::pin(ctx.crash(Some(engine), &mut last)).await?;
                recovered(&ctx, &fresh, p, q);
                let after = (fresh.head(p).unwrap(), fresh.head(q).unwrap());
                if let Some((c, part)) = inflight {
                    let before = if part == p { heads.0 } else { heads.1 };
                    let now = if part == p { after.0 } else { after.1 };
                    if now > before {
                        model.apply(&c);
                    }
                }
                if after.0 < heads.0 || after.1 < heads.1 {
                    return Err(format!("step {step}: acknowledged commits lost\n{log}"));
                }
                match Box::pin(check(&mut fresh, p, q, &model)).await {
                    Ok(()) => {}
                    Err(KvError::Io(_)) => {}
                    Err(KvError::DataLoss) if ctx.double_fault(&window) => {
                        return Ok(format!(
                            "{} crashes, then data loss reported after damage to both mirrors",
                            ctx.crashes
                        ));
                    }
                    Err(e) => return Err(format!("step {step}: after recovery: {e:?}\n{log}")),
                }
                kv = Some(fresh);
            }
            Err(KvError::DataLoss) if ctx.double_fault(&ctx.whole) => {
                return Ok(format!(
                    "{} crashes, then data loss reported after damage to both mirrors",
                    ctx.crashes
                ));
            }
            Err(e) => return Err(format!("step {step}: {e:?}\n{log}")),
        }
    }
    ctx.trace.borrow_mut().event("crash");
    let mut kv = Box::pin(ctx.crash(kv, &mut last)).await?;
    recovered(&ctx, &kv, p, q);
    for _ in 0..5 {
        match Box::pin(check(&mut kv, p, q, &model)).await {
            Ok(()) => {
                if let Ok(dir) = std::env::var("KONTOR_SIM_TRACE_DIR")
                    && !ctx.rekeys
                {
                    let dir = std::path::Path::new(&dir).join(format!("seed-{}", ctx.seed));
                    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
                    std::fs::write(dir.join("SimTrace.tla"), ctx.trace.borrow().module())
                        .map_err(|e| e.to_string())?;
                }
                return Ok(format!("{} crashes", ctx.crashes));
            }
            Err(KvError::Io(_) | KvError::Poisoned) => {
                ctx.trace.borrow_mut().event("crash");
                kv = Box::pin(ctx.crash(Some(kv), &mut last)).await?;
                recovered(&ctx, &kv, p, q);
            }
            Err(KvError::DataLoss) if ctx.double_fault(&ctx.whole) => {
                return Ok(format!(
                    "{} crashes, then data loss reported in the final check after damage to both mirrors",
                    ctx.crashes
                ));
            }
            Err(e) => return Err(format!("final check: {e:?}\n{log}")),
        }
    }
    Err("final check kept failing with I/O errors".into())
}

/// Commits, remembering the change while it is in flight so a crash can
/// resolve it.
async fn pending_commit<K: Kv>(
    kv: &mut K,
    t: kontor_kv::Txn,
    author: &Signer<S>,
    c: Change,
    inflight: &mut Option<(Change, PartitionId)>,
) -> Result<Option<Change>, KvError> {
    *inflight = Some((c.clone(), t.partition()));
    kv.commit(t, author).await?;
    *inflight = None;
    Ok(Some(c))
}

fn seeds() -> u64 {
    std::env::var("KONTOR_SIM_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(12)
}

/// The first seed to run.
fn from() -> u64 {
    std::env::var("KONTOR_SIM_FROM")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

#[test]
fn model_under_faults() {
    assert_eq!(run_seeds::<Local>(from()..from() + seeds(), false), Ok(()));
}

/// The same scenario with re-keys, often interrupted by a crash.
#[test]
fn rekeys_under_faults() {
    assert_eq!(run_seeds::<Local>(from()..from() + seeds(), true), Ok(()));
}

/// And with a network between the client and its node.
#[test]
fn a_network_under_faults() {
    assert_eq!(
        run_seeds::<Networked>(from()..from() + seeds(), true),
        Ok(())
    );
}

/// Seeds that found engine or harness bugs. Changes to the engine change
/// the faults a seed draws, so these guard less than they did; they stay
/// cheap to run. 25: transient read faults on both mirrors made recovery
/// void an acknowledged commit before the checkpoint check. 42: a repair
/// lost in a crash. 27, 2260, 1002716 (slot 0 damaged on both mirrors)
/// and 2001752 (a page damaged on both while running): double faults the
/// engine must report.
/// 663: a transient false rollback, cleared by reopening.
/// 586: a stale read during the recovery scan hid a page's good copy.
/// 2895: an unacknowledged commit recovered from one mirror lost its only
/// page copy to rot before the scrub copied it.
/// 1931, 1000673: with log pages embedded in commit frames, a stale read
/// during the recovery scan indexed a frame slot where it does not live,
/// and the other mirror's copy then rotted. 2616: a double fault found by
/// the final check, which now accepts it as the run loop does. 1000132:
/// a high device-error rate failed 20 opens in a row, each on one failed
/// read during the recovery scan; those reads are now retried. 1582: a
/// stale read during the scan hid the only surviving slot of a frame
/// abandoned in a crash, so recovery reused its id and the next open found
/// that frame garbled and voided seven acknowledged commits; the scan now
/// reads again positions that look like a transient fault. 181: recovery
/// took the key tree's root out of custody, then hit an I/O error, and the
/// keys were gone; custody now keeps the root until recovery succeeds. 1917:
/// recovery relied on a tree whose page a crash had left on one mirror, and
/// that copy rotted before it was copied; then the repeated rebuild did not
/// write the page again, since its hash was indexed. 2040, with re-keys: a
/// frame's copy rotted between two passes of the recovery scan, which went on
/// counting it, so nothing replaced it before the other copy rotted too. 55,
/// with a network: a node whose sync had failed still served the frame, and
/// the client took the commit for done. 1002391, with a network: a lost page of
/// an old tree made recovery void every later frame. 1000237, with a network:
/// the same with the pages of an old re-key.
#[test]
fn seeds_that_found_bugs() {
    for seed in [
        25, 27, 42, 181, 586, 663, 1582, 1917, 1931, 2260, 2616, 2895, 1_000_132, 1_000_673,
        1_002_716, 2_001_752,
    ] {
        assert_eq!(
            run_seeds::<Local>(seed..seed + 1, false),
            Ok(()),
            "seed {seed}"
        );
    }
    assert_eq!(run_seeds::<Local>(2040..2041, true), Ok(()), "seed 2040");
    for seed in [55, 1_002_391, 1_000_237] {
        let r = run_seeds::<Networked>(seed..seed + 1, true);
        assert_eq!(r, Ok(()), "seed {seed}");
    }
}

fn run_seeds<K: Kv + 'static>(
    seeds: core::ops::Range<u64>,
    rekeys: bool,
) -> Result<(), kontor_sim::SeedFailure> {
    check_seeds(seeds, |sim| {
        let disks = (0..2 * MIRRORS)
            .map(|_| sim.disk(SIZE, 64, FAULTS))
            .collect();
        let mut rng = SimRng::from_seed(sim.seed() ^ 0x5eed);
        let clocks = (0..3)
            .map(|_| SimWallClock::new(sim.clock(), 1_800_000_000_000, CLOCKS, rng.fork()))
            .collect();
        let mut e = sim.entropy();
        let signers = (0..4)
            .map(|_| Signer::new(sig::generate::<S, _>(&mut e).unwrap()))
            .collect();
        let ctx = Ctx {
            disks,
            clocks,
            entropy: e,
            vault: Vault::new(sim.seed()),
            rng,
            signers,
            crashes: 0,
            trail: String::new(),
            trace: Rc::new(RefCell::new(TraceLog::new(MIRRORS))),
            seed: sim.seed(),
            rekeys,
            link: SimLink::new(sim.clock(), NET, SimRng::from_seed(sim.seed() ^ 0x1ee7)),
            whole: vec![0; 2 * MIRRORS],
        };
        let _ = &ctx.entropy;
        match sim.run(Box::pin(scenario::<K>(ctx, 80))) {
            Ok(out) => match out.completed() {
                Some(Ok(summary)) => {
                    std::eprintln!("seed {}: {summary}", sim.seed());
                    Ok(())
                }
                Some(Err(e)) if e == DOUBLE_FAULT => {
                    std::eprintln!("seed {}: {e}", sim.seed());
                    Ok(())
                }
                Some(Err(e)) => Err(e),
                None => Err("simulation did not finish".into()),
            },
            Err(e) => Err(format!("{e:?}")),
        }
    })
}
