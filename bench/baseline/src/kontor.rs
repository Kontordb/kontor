//! Kontor's engine on the same workload: on files with `fsync` (durable),
//! or on the simulator's in-memory disks (memory).

use std::path::Path;
use std::time::Instant;

use kontor_caps::{BlockStore, Share as _};
use kontor_crypto::{V1Chacha, sig};
use kontor_exec::{Executor, Fifo};
use kontor_host_std::{FileBlockStore, OsEntropy, SystemWallClock};
use kontor_kv::control::{Mode as PartMode, Role};
use kontor_kv::keytree::Custody;
use kontor_kv::{Engine, Mirrors, Signer, Value};
use kontor_sim::{DiskFaults, Sim, SimDisk};
use kontor_types::{DomainId, KeyspaceId, PageSize};

use crate::{Measured, Mode, Res, SCAN, TXN, Workload, du, fresh};

type S = V1Chacha;
const PAGE: PageSize = PageSize::DEFAULT;

async fn scenario<B: BlockStore>(stores: Mirrors<B>, w: &Workload) -> Result<Measured, String> {
    let e = |e: kontor_kv::KvError| format!("{e:?}");
    let mut ent = OsEntropy::open().map_err(|e| format!("{e:?}"))?;
    let mut signer = || -> Result<Signer<S>, String> {
        Ok(Signer::new(
            sig::generate::<S, _>(&mut ent).map_err(|e| format!("{e:?}"))?,
        ))
    };
    let (alice, bob, carol, dave) = (signer()?, signer()?, signer()?, signer()?);
    let custody = Custody::<S>::new();
    let mut kv = Engine::<S, B, SystemWallClock, OsEntropy>::create(
        stores,
        PAGE,
        vec![SystemWallClock],
        OsEntropy::open().map_err(|e| format!("{e:?}"))?,
        custody.share(),
        DomainId::from_bytes([7; 16]),
        &[&alice, &bob, &carol],
        2,
    )
    .await
    .map_err(e)?;
    kv.add_principal(&alice, dave.verifying_key(), Role::Member)
        .await
        .map_err(e)?;
    let none = kontor_kv::domain::Policy::default();
    kv.set_policy(&alice, none).await.map_err(e)?;
    let p = kv
        .create_partition(
            &alice,
            KeyspaceId::from_bytes([9; 16]),
            PartMode::Serializable,
            [&alice, &bob],
        )
        .await
        .map_err(e)?;
    let mut m = Measured::default();
    for batch in w.rows.chunks(TXN) {
        let start = Instant::now();
        let mut t = kv.begin(p).map_err(e)?;
        for (k, v) in batch {
            t.put(k, v);
        }
        kv.commit(t, &dave).await.map_err(e)?;
        m.commit(start);
    }
    let start = Instant::now();
    let a = kv.rebuild(p, &alice).await.map_err(e)?;
    let b = kv.rebuild(p, &bob).await.map_err(e)?;
    kv.accept(p, a, b).await.map_err(e)?;
    m.rebuild = Some(start.elapsed());
    let start = Instant::now();
    for k in &w.reads {
        match kv.get(p, k, None).await.map_err(e)? {
            Some(Value::Bytes(v)) if v.len() == 128 => {}
            other => return Err(format!("read returned {other:?}")),
        }
    }
    m.reads = start.elapsed();
    let start = Instant::now();
    let rows = kv
        .scan(p, &w.scan_from, w.scan_to.as_deref(), None)
        .await
        .map_err(e)?;
    m.scan = start.elapsed();
    m.scanned = rows.len().min(SCAN);
    Ok(m)
}

pub fn run(dir: &Path, mode: Mode, w: &Workload, mirrors: usize) -> Res<Measured> {
    match mode {
        Mode::Durable => {
            let d = fresh(dir, &format!("kontor{mirrors}"))?;
            let open = |name: &str| {
                (0..mirrors)
                    .map(|i| FileBlockStore::open(&d.join(format!("{name}{i}")), PAGE, 1024))
                    .collect::<Result<Vec<_>, _>>()
            };
            let stores = Mirrors {
                node: open("m")?,
                client: open("home")?,
            };
            let w: &'static Workload = Box::leak(Box::new(Workload {
                rows: w.rows.clone(),
                reads: w.reads.clone(),
                scan_from: w.scan_from.clone(),
                scan_to: w.scan_to.clone(),
            }));
            let mut m = Executor::new(Fifo)
                .run(scenario(stores, w))
                .map_err(|e| format!("{e:?}"))?
                .ok_or("engine did not finish")??;
            m.bytes = du(&d);
            Ok(m)
        }
        Mode::Memory => {
            let mut sim = Sim::new(1);
            sim.set_step_limit(u64::MAX);
            let disks: Vec<SimDisk> = (0..2 * mirrors)
                .map(|_| sim.disk(PAGE, 4096, DiskFaults::NONE))
                .collect();
            let (node, client) = disks.split_at(mirrors);
            let stores = Mirrors {
                node: node.iter().map(SimDisk::store).collect(),
                client: client.iter().map(SimDisk::store).collect(),
            };
            let w: &'static Workload = Box::leak(Box::new(Workload {
                rows: w.rows.clone(),
                reads: w.reads.clone(),
                scan_from: w.scan_from.clone(),
                scan_to: w.scan_to.clone(),
            }));
            let mut m = sim
                .run(scenario(stores, w))
                .map_err(|e| format!("{e:?}"))?
                .completed()
                .ok_or("engine did not finish")??;
            let pages: usize = disks.iter().map(SimDisk::len).sum();
            m.bytes = (pages * PAGE.to_usize().map_err(|_| "page size")?) as u64;
            Ok(m)
        }
    }
}
