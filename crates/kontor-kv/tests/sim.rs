//! Model-based simulation under disk and clock faults (spec doc 13 §4 W6
//! exit criterion): random transactions, reads, rebuilds, and crashes
//! against an in-memory model, over many seeds. Every acknowledged commit
//! must survive every crash, and every read must match the model.
//!
//! `KONTOR_SIM_SEEDS=n` runs `n` seeds (default 12); the nightly run uses
//! many more.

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
    reason = "the seed range comes from the environment, and a run reports each seed's crash count"
)]

extern crate alloc;

use alloc::collections::BTreeMap;

use kontor_caps::Share as _;
use kontor_crypto::{V1Chacha, sig};
use kontor_kv::control::{Mode, Role};
use kontor_kv::keytree::Custody;
use kontor_kv::{Engine, KvError, Op, Signer, Value};
use kontor_sim::{
    ClockFaults, DiskFaults, PerMillion, SimBlockStore, SimDisk, SimEntropy, SimRng, SimWallClock,
    check_seeds,
};
use kontor_types::{DomainId, KeyspaceId, PageSize, PartitionId};

type S = V1Chacha;
type Kv = Engine<S, SimBlockStore, SimWallClock, SimEntropy>;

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
    disks: Vec<SimDisk>,
    clocks: Vec<SimWallClock>,
    entropy: SimEntropy,
    custody: Custody<S>,
    rng: SimRng,
    signers: Vec<Signer<S>>,
    crashes: u32,
    trail: String,
}

impl Ctx {
    fn stores(&self) -> Vec<SimBlockStore> {
        self.disks.iter().map(SimDisk::store).collect()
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
    async fn crash(
        &mut self,
        kv: Option<Kv>,
        last: &mut Option<kontor_kv::Checkpoint<[u8; 32]>>,
    ) -> Result<Kv, String> {
        if let Some(kv) = kv {
            if kv.poisoned() {
                // A poisoned engine's in-memory state may be ahead of
                // storage; keep the last checkpoint from a live engine.
            } else {
                *last = Some(kv.checkpoint());
            }
        }
        for d in &self.disks {
            d.crash();
        }
        self.crashes += 1;
        for _ in 0..20 {
            let e = self.fork_entropy();
            match Kv::open(
                self.stores(),
                SIZE,
                self.clocks(),
                e,
                self.custody.share(),
                last.as_ref(),
            )
            .await
            {
                Ok((kv, rec)) => {
                    let heads: Vec<_> = kv
                        .checkpoint()
                        .logs
                        .iter()
                        .map(|(_, v, _)| v.to_u64())
                        .collect();
                    self.trail
                        .push_str(&format!("recovered {rec:?} heads {heads:?}\n"));
                    return Ok(kv);
                }
                Err(KvError::Io(_)) => {}
                Err(e) => {
                    let mut detail = String::new();
                    for _ in 0..20 {
                        let e2 = self.fork_entropy();
                        match Kv::open(
                            self.stores(),
                            SIZE,
                            self.clocks(),
                            e2,
                            self.custody.share(),
                            None,
                        )
                        .await
                        {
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

async fn check(kv: &mut Kv, p: PartitionId, q: PartitionId, model: &Model) -> Result<(), KvError> {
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

async fn scenario(mut ctx: Ctx, steps: u32) -> Result<String, String> {
    let mut kv = None;
    for _ in 0..20 {
        let r = async {
            let mut kv = Kv::create(
                ctx.stores(),
                SIZE,
                ctx.clocks(),
                ctx.fork_entropy(),
                ctx.custody.share(),
                DomainId::from_bytes([1; 16]),
                &[&ctx.signers[0], &ctx.signers[1], &ctx.signers[2]],
                2,
            )
            .await?;
            kv.add_principal(
                &ctx.signers[0],
                ctx.signers[3].verifying_key(),
                Role::Member,
            )
            .await?;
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
        }
        .await;
        match r {
            Ok(x) => {
                kv = Some(x);
                break;
            }
            // Setup hit an I/O error: start over on fresh disks.
            Err(KvError::Io(_) | KvError::Poisoned) => {
                for d in &mut ctx.disks {
                    *d = SimDisk::new(SIZE, 64, FAULTS, ctx.rng.fork());
                }
                ctx.custody = Custody::new();
            }
            Err(e) => return Err(format!("setup: {e:?}")),
        }
    }
    let (kv, p, q) = kv.ok_or("setup kept failing")?;
    let mut kv = Some(kv);
    let mut model = Model::default();
    let mut last = None;
    let mut log = String::new();
    for step in 0..steps {
        let mut engine = match kv.take() {
            Some(k) => k,
            None => ctx.crash(None, &mut last).await?,
        };
        let roll = ctx.rng.below(100);
        let key = vec![b'k', u8::try_from(ctx.rng.below(12)).unwrap()];
        let mut inflight: Option<(Change, PartitionId)> = None;
        let r: Result<Option<Change>, KvError> = async {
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
                    let a = engine.rebuild(part, &ctx.signers[0]).await?;
                    let b = engine.rebuild(part, &ctx.signers[3]).await?;
                    engine.accept(part, a, b).await?;
                    Ok(None)
                }
                85..=89 => {
                    check(&mut engine, p, q, &model).await?;
                    Ok(None)
                }
                _ => Err(KvError::Poisoned),
            }
        }
        .await;
        match r {
            Ok(Some(c)) => {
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
                log.push_str(&format!("step {step}: crash (in flight: {inflight:?})\n"));
                let mut fresh = ctx.crash(Some(engine), &mut last).await?;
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
                match check(&mut fresh, p, q, &model).await {
                    Ok(()) => {}
                    Err(KvError::Io(_)) => {}
                    Err(e) => return Err(format!("step {step}: after recovery: {e:?}\n{log}")),
                }
                kv = Some(fresh);
            }
            Err(e) => return Err(format!("step {step}: {e:?}\n{log}")),
        }
    }
    let mut kv = ctx.crash(kv, &mut last).await?;
    for _ in 0..5 {
        match check(&mut kv, p, q, &model).await {
            Ok(()) => return Ok(format!("{} crashes", ctx.crashes)),
            Err(KvError::Io(_) | KvError::Poisoned) => kv = ctx.crash(Some(kv), &mut last).await?,
            Err(e) => return Err(format!("final check: {e:?}\n{log}")),
        }
    }
    Err("final check kept failing with I/O errors".into())
}

/// Commits, remembering the change while it is in flight so a crash can
/// resolve it.
async fn pending_commit(
    kv: &mut Kv,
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

#[test]
fn model_under_faults() {
    let from = std::env::var("KONTOR_SIM_FROM")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let r = check_seeds(from..from + seeds(), |sim| {
        let disks = (0..2).map(|_| sim.disk(SIZE, 64, FAULTS)).collect();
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
            custody: Custody::new(),
            rng,
            signers,
            crashes: 0,
            trail: String::new(),
        };
        let _ = &ctx.entropy;
        match sim.run(scenario(ctx, 80)) {
            Ok(out) => match out.completed() {
                Some(Ok(summary)) => {
                    std::eprintln!("seed {}: {summary}", sim.seed());
                    Ok(())
                }
                Some(Err(e)) => Err(e),
                None => Err("simulation did not finish".into()),
            },
            Err(e) => Err(format!("{e:?}")),
        }
    });
    assert_eq!(r, Ok(()));
}
