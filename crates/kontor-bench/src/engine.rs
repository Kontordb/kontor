//! Engine costs that inform the rebuild cadence (Q-14.1): commit, full and
//! incremental rebuild, and verified reads, for partitions of growing size.
//!
//! The engine runs on the simulator's in-memory disks with no faults, so
//! the numbers are CPU costs (encryption, signatures, hashing, encoding)
//! without device latency. Timing uses the host's monotonic clock.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use kontor_caps::{MonotonicClock, Share as _};
use kontor_crypto::{V1Chacha, sig};
use kontor_host_std::SystemMonotonicClock;
use kontor_kv::control::{Mode, Role};
use kontor_kv::keytree::Custody;
use kontor_kv::{Engine, Mirrors, Signer};
use kontor_sim::{
    ClockFaults, DiskFaults, Sim, SimBlockStore, SimDisk, SimEntropy, SimRng, SimWallClock,
};
use kontor_types::{DomainId, KeyspaceId, PageSize};

use crate::{BenchError, write_table};

type S = V1Chacha;
type Kv = Engine<S, SimBlockStore, SimWallClock, SimEntropy>;

const PAGE: PageSize = PageSize::DEFAULT;
const ROWS_PER_TXN: usize = 16;
const VALUE_LEN: usize = 128;
const READS: usize = 1000;

/// What one run measured, in nanoseconds unless named otherwise.
struct Measured {
    rows: usize,
    commit_per_txn: u64,
    rebuild: u64,
    accept: u64,
    pages_rebuilt: usize,
    read_rebuilt: u64,
    tail_rows: usize,
    read_tail: u64,
    rebuild_tail: u64,
}

fn key(rng: &mut SimRng) -> Vec<u8> {
    let mut id = [0u8; 16];
    rng.fill(&mut id);
    let mut k = Vec::with_capacity(46);
    k.extend_from_slice(b"t00001/orders/");
    for b in id {
        let hex = |n: u8| {
            if n < 10 {
                b'0'.saturating_add(n)
            } else {
                b'a'.saturating_add(n.saturating_sub(10))
            }
        };
        k.push(hex(b >> 4));
        k.push(hex(b & 15));
    }
    k
}

/// Keys to read: [`READS`] picks of written keys.
fn picks(keys: &[Vec<u8>], rng: &mut SimRng) -> Vec<Vec<u8>> {
    let n = u64::try_from(keys.len()).unwrap_or(1);
    (0..READS)
        .filter_map(|_| {
            keys.get(usize::try_from(rng.below(n)).unwrap_or(0))
                .cloned()
        })
        .collect()
}

fn since(clock: &SystemMonotonicClock, start: kontor_caps::MonoInstant) -> u64 {
    clock.now().saturating_since(start).to_nanos()
}

fn per(total: u64, n: usize) -> u64 {
    total
        .checked_div(u64::try_from(n).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

async fn scenario(
    rows: usize,
    disks: Vec<SimDisk>,
    home: Vec<SimDisk>,
    wall: SimWallClock,
    mut entropy: SimEntropy,
) -> Result<Measured, BenchError> {
    let clock = SystemMonotonicClock::new();
    let err = |_| BenchError::Engine;
    let mut signer = || -> Result<Signer<S>, BenchError> {
        Ok(Signer::new(
            sig::generate::<S, _>(&mut entropy).map_err(|_| BenchError::Engine)?,
        ))
    };
    let (alice, bob, carol, dave) = (signer()?, signer()?, signer()?, signer()?);
    let custody = Custody::<S>::new();
    let stores = Mirrors {
        node: disks.iter().map(SimDisk::store).collect(),
        client: home.iter().map(SimDisk::store).collect(),
    };
    let mut kv = Kv::create(
        stores,
        PAGE,
        vec![wall.share()],
        entropy,
        custody.share(),
        DomainId::from_bytes([7; 16]),
        &[&alice, &bob, &carol],
        2,
    )
    .await
    .map_err(err)?;
    kv.add_principal(&alice, dave.verifying_key(), Role::Member)
        .await
        .map_err(err)?;
    let none = kontor_kv::domain::Policy::default();
    kv.set_policy(&alice, none).await.map_err(err)?;
    let p = kv
        .create_partition(
            &alice,
            KeyspaceId::from_bytes([9; 16]),
            Mode::Serializable,
            [&alice, &bob],
        )
        .await
        .map_err(err)?;

    let mut rng = SimRng::from_seed(u64::try_from(rows).unwrap_or(0));
    let mut keys = Vec::with_capacity(rows);
    let value = vec![0x5a; VALUE_LEN];
    let commit = |kv: &mut Kv, keys: &mut Vec<Vec<u8>>, rng: &mut SimRng, n: usize| {
        let batch: Vec<Vec<u8>> = (0..n).map(|_| key(rng)).collect();
        keys.extend(batch.iter().cloned());
        let txn = kv.begin(p).map(|mut t| {
            for k in &batch {
                t.put(k, &value);
            }
            t
        });
        (txn, batch.len())
    };

    let start = clock.now();
    let mut txns = 0usize;
    let mut left = rows;
    while left > 0 {
        let n = left.min(ROWS_PER_TXN);
        let (txn, _) = commit(&mut kv, &mut keys, &mut rng, n);
        kv.commit(txn.map_err(err)?, &dave).await.map_err(err)?;
        left = left.saturating_sub(n);
        txns = txns.saturating_add(1);
    }
    let commit_per_txn = per(since(&clock, start), txns);

    let before = disks.first().map_or(0, SimDisk::len);
    let start = clock.now();
    let a = kv.rebuild(p, &alice).await.map_err(err)?;
    let rebuild = since(&clock, start);
    let b = kv.rebuild(p, &bob).await.map_err(err)?;
    let start = clock.now();
    kv.accept(p, a, b).await.map_err(err)?;
    let accept = since(&clock, start);
    let pages_rebuilt = disks.first().map_or(0, SimDisk::len).saturating_sub(before);

    let chosen = picks(&keys, &mut rng);
    let start = clock.now();
    for k in &chosen {
        kv.get(p, k, None)
            .await
            .map_err(err)?
            .ok_or(BenchError::Engine)?;
    }
    let read_rebuilt = per(since(&clock, start), chosen.len());

    let tail_rows = rows.checked_div(10).unwrap_or(0).max(ROWS_PER_TXN);
    let mut left = tail_rows;
    while left > 0 {
        let n = left.min(ROWS_PER_TXN);
        let (txn, _) = commit(&mut kv, &mut keys, &mut rng, n);
        kv.commit(txn.map_err(err)?, &dave).await.map_err(err)?;
        left = left.saturating_sub(n);
    }
    let chosen = picks(&keys, &mut rng);
    let start = clock.now();
    for k in &chosen {
        kv.get(p, k, None)
            .await
            .map_err(err)?
            .ok_or(BenchError::Engine)?;
    }
    let read_tail = per(since(&clock, start), chosen.len());

    let start = clock.now();
    let a = kv.rebuild(p, &alice).await.map_err(err)?;
    let rebuild_tail = since(&clock, start);
    let b = kv.rebuild(p, &bob).await.map_err(err)?;
    kv.accept(p, a, b).await.map_err(err)?;

    Ok(Measured {
        rows,
        commit_per_txn,
        rebuild,
        accept,
        pages_rebuilt,
        read_rebuilt,
        tail_rows,
        read_tail,
        rebuild_tail,
    })
}

fn measure(rows: usize) -> Result<Measured, BenchError> {
    let mut sim = Sim::new(1);
    sim.set_step_limit(u64::MAX);
    let mut pair = || {
        (0..2)
            .map(|_| sim.disk(PAGE, 4096, DiskFaults::NONE))
            .collect()
    };
    let (disks, home) = (pair(), pair());
    let wall = SimWallClock::new(
        sim.clock(),
        1_800_000_000_000,
        ClockFaults::NONE,
        SimRng::from_seed(1),
    );
    let entropy = sim.entropy();
    sim.run(scenario(rows, disks, home, wall, entropy))
        .map_err(|_| BenchError::Engine)?
        .completed()
        .ok_or(BenchError::Engine)?
}

fn ms(nanos: u64) -> String {
    alloc::format!("{}.{:01} ms", nanos / 1_000_000, (nanos / 100_000) % 10)
}

fn us(nanos: u64) -> String {
    alloc::format!("{} us", nanos / 1000)
}

/// Runs the engine benchmark for each partition size.
pub(crate) fn run(sizes: &[usize]) -> Result<String, BenchError> {
    let mut table = vec![vec![
        "rows".into(),
        "commit / txn".into(),
        "full rebuild".into(),
        "per row".into(),
        "accept".into(),
        "pages written".into(),
        "read, rebuilt".into(),
        "read, +10% tail".into(),
        "rebuild of tail".into(),
    ]];
    for &n in sizes {
        let m = measure(n)?;
        table.push(vec![
            alloc::format!("{}", m.rows),
            us(m.commit_per_txn),
            ms(m.rebuild),
            us(per(m.rebuild, m.rows)),
            ms(m.accept),
            alloc::format!("{}", m.pages_rebuilt),
            us(m.read_rebuilt),
            us(m.read_tail),
            alloc::format!("{} ({} rows)", ms(m.rebuild_tail), m.tail_rows),
        ]);
    }
    let mut out = String::new();
    writeln!(out, "## Engine\n").map_err(|_| BenchError::Format)?;
    writeln!(
        out,
        "16 KiB pages, two mirrors in memory, transactions of {ROWS_PER_TXN} \
         puts of {VALUE_LEN}-byte values under random 46-byte keys, V1Chacha. \
         A rebuild is one member's; acceptance compares two. Reads are \
         verified point reads, averaged over {READS}.\n"
    )
    .map_err(|_| BenchError::Format)?;
    write_table(&mut out, &table)?;
    Ok(out)
}
