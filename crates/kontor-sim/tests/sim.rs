//! Simulator behaviour: determinism, virtual time, and each disk fault.

#![expect(
    clippy::unwrap_used,
    reason = "test-only crate: a panic is a test failure (D-76)"
)]

extern crate alloc;

use alloc::rc::Rc;
use core::cell::Cell;

use kontor_caps::{
    BlockReader, BlockStore, IoError, MonoDuration, MonoInstant, MonotonicClock, PageBuf,
    SegmentPos, Share, Spawner, WallClock,
};
use kontor_sim::{
    ClockEvent, ClockFaults, DiskFaults, FaultEvent, Outcome, PerMillion, Sim, SimRng,
    SimWallClock, check_seeds,
};
use kontor_types::PageSize;

const SIZE: PageSize = PageSize::MIN;

fn page(fill: u8) -> PageBuf {
    let mut p = PageBuf::zeroed(SIZE).unwrap();
    p.as_bytes_mut().fill(fill);
    p
}

async fn read(store: &impl BlockReader, at: SegmentPos) -> Result<Vec<u8>, IoError> {
    let mut buf = PageBuf::zeroed(SIZE)?;
    store.read(at, &mut buf).await?;
    Ok(buf.as_bytes().to_vec())
}

fn ms(n: u64) -> MonoDuration {
    MonoDuration::from_millis(n).unwrap()
}

/// Three writers interleave appends and sleeps; returns the run's trace
/// digest, injected faults, and final disk length.
fn writers(seed: u64) -> (u64, Vec<FaultEvent>, usize) {
    let mut sim = Sim::new(seed);
    let faults = DiskFaults {
        misdirected_write: PerMillion::new(100_000).unwrap(),
        ..DiskFaults::NONE
    };
    let disk = sim.disk(SIZE, 16, faults);
    let spawner = sim.spawner();
    let done = Rc::new(Cell::new(0u32));
    for w in 0..3u8 {
        let store = disk.store();
        let clock = sim.clock();
        let done = Rc::clone(&done);
        spawner
            .spawn(async move {
                for i in 0..4u8 {
                    store
                        .append(&page(w.wrapping_mul(16).wrapping_add(i)))
                        .await
                        .unwrap();
                    let delay = ms(u64::from(w)
                        .wrapping_add(1)
                        .wrapping_mul(u64::from(i).wrapping_add(1)));
                    clock
                        .sleep_until(clock.now().checked_add(delay).unwrap())
                        .await;
                }
                done.set(done.get().wrapping_add(1));
            })
            .unwrap();
    }
    let clock = sim.clock();
    let outcome = sim
        .run(async move {
            while done.get() < 3 {
                clock
                    .sleep_until(clock.now().checked_add(ms(1)).unwrap())
                    .await;
            }
        })
        .unwrap();
    assert_eq!(outcome, Outcome::Completed(()));
    (sim.trace_digest(), disk.faults(), disk.len())
}

#[test]
fn same_seed_replays_exactly() {
    for seed in 0..20 {
        assert_eq!(writers(seed), writers(seed), "seed {seed} did not replay");
    }
}

#[test]
fn different_seeds_explore_different_schedules() {
    let mut digests: Vec<u64> = (0..20).map(|s| writers(s).0).collect();
    digests.sort_unstable();
    digests.dedup();
    assert!(
        digests.len() > 10,
        "only {} distinct schedules",
        digests.len()
    );
}

#[test]
fn virtual_time_wakes_timers_in_deadline_order() {
    let mut sim = Sim::new(1);
    let clock = sim.clock();
    let order = Rc::new(Cell::new(Vec::new()));
    for (name, delay) in [(b'a', 5), (b'b', 3)] {
        let clock = clock.share();
        let order = Rc::clone(&order);
        sim.spawner()
            .spawn(async move {
                clock
                    .sleep_until(MonoInstant::ORIGIN.checked_add(ms(delay)).unwrap())
                    .await;
                let mut o = order.take();
                o.push(name);
                order.set(o);
            })
            .unwrap();
    }
    let main_clock = clock.share();
    let out = sim
        .run(async move {
            main_clock
                .sleep_until(MonoInstant::ORIGIN.checked_add(ms(10)).unwrap())
                .await;
            main_clock.now()
        })
        .unwrap();
    assert_eq!(out, Outcome::Completed(MonoInstant::from_nanos(10_000_000)));
    assert_eq!(order.take(), vec![b'b', b'a']);
}

#[test]
fn blocked_forever_is_stuck() {
    let mut sim = Sim::new(1);
    let out = sim.run(core::future::pending::<()>()).unwrap();
    assert_eq!(out, Outcome::Stuck);
}

#[test]
fn step_limit_stops_livelock() {
    let mut sim = Sim::new(1);
    sim.set_step_limit(100);
    let out = sim
        .run(async {
            loop {
                kontor_exec::yield_now().await;
            }
        })
        .unwrap();
    assert_eq!(out, Outcome::StepLimit);
}

/// The durability contract under honest syncs: whatever a sync covered
/// survives a crash intact; unsynced pages may be torn or lost.
#[test]
fn synced_pages_survive_crashes() {
    let crash_faults = DiskFaults {
        lost_on_crash: PerMillion::new(300_000).unwrap(),
        torn_on_crash: PerMillion::new(300_000).unwrap(),
        ..DiskFaults::NONE
    };
    let injected = Rc::new(Cell::new(0usize));
    let counter = Rc::clone(&injected);
    let result = check_seeds(0..200, move |sim| {
        let disk = sim.disk(SIZE, 4, crash_faults);
        let store = disk.store();
        let synced_through = sim
            .run(async move {
                for i in 0..4u8 {
                    store.append(&page(i.wrapping_add(1))).await?;
                }
                let synced = store.sync().await?;
                for i in 4..8u8 {
                    store.append(&page(i.wrapping_add(1))).await?;
                }
                Ok::<_, IoError>(synced.through())
            })
            .map_err(|e| e.to_string())?
            .completed()
            .ok_or("run did not complete")?
            .map_err(|e| e.to_string())?;
        if synced_through != Some(SegmentPos::new(0, 3)) {
            return Err(format!("unexpected barrier {synced_through:?}"));
        }
        disk.crash();
        counter.set(counter.get().wrapping_add(disk.faults().len()));
        let store = disk.store();
        let contents = sim
            .run(async move {
                let mut out = Vec::new();
                for slot in 0..4 {
                    out.push(read(&store, SegmentPos::new(0, slot)).await);
                }
                out
            })
            .map_err(|e| e.to_string())?
            .completed()
            .ok_or("read run did not complete")?;
        for (i, got) in (1u8..).zip(contents) {
            if got.as_deref() != Ok(page(i).as_bytes()) {
                return Err(format!("synced page {i} damaged by crash"));
            }
        }
        Ok(())
    });
    assert_eq!(result, Ok(()));
    assert!(injected.get() > 100, "crash faults rarely injected");
}

#[test]
fn lying_sync_loses_acknowledged_pages() {
    let mut sim = Sim::new(3);
    let faults = DiskFaults {
        lying_sync: PerMillion::ALWAYS,
        lost_on_crash: PerMillion::ALWAYS,
        ..DiskFaults::NONE
    };
    let disk = sim.disk(SIZE, 4, faults);
    let store = disk.store();
    let pos = sim
        .run(async move {
            let pos = store.append(&page(9)).await.unwrap();
            assert!(store.sync().await.unwrap().covers(pos));
            pos
        })
        .unwrap()
        .completed()
        .unwrap();
    disk.crash();
    assert_eq!(
        disk.faults(),
        vec![FaultEvent::LyingSync, FaultEvent::Lost(pos)]
    );
    let store = disk.store();
    let got = sim.run(async move { read(&store, pos).await }).unwrap();
    assert_eq!(got, Outcome::Completed(Err(IoError::OutOfRange)));
}

#[test]
fn bitrot_flips_one_bit() {
    let mut sim = Sim::new(4);
    let faults = DiskFaults {
        bitrot_per_read: PerMillion::ALWAYS,
        ..DiskFaults::NONE
    };
    let disk = sim.disk(SIZE, 4, faults);
    let store = disk.store();
    let got = sim
        .run(async move {
            let pos = store.append(&page(0)).await.unwrap();
            read(&store, pos).await.unwrap()
        })
        .unwrap()
        .completed()
        .unwrap();
    let flipped: u32 = got.iter().map(|b| b.count_ones()).sum();
    assert_eq!(flipped, 1);
    assert!(matches!(
        disk.faults().as_slice(),
        [FaultEvent::BitRot { .. }]
    ));
}

#[test]
fn misdirected_write_overwrites_another_slot() {
    let mut sim = Sim::new(5);
    let faults = DiskFaults {
        misdirected_write: PerMillion::ALWAYS,
        ..DiskFaults::NONE
    };
    let disk = sim.disk(SIZE, 4, faults);
    let store = disk.store();
    let (first, second) = sim
        .run(async move {
            let a = store.append(&page(1)).await.unwrap();
            let b = store.append(&page(2)).await.unwrap();
            (
                read(&store, a).await.unwrap(),
                read(&store, b).await.unwrap(),
            )
        })
        .unwrap()
        .completed()
        .unwrap();
    assert_eq!(first, page(2).as_bytes());
    assert_eq!(second, page(0).as_bytes());
    assert_eq!(
        disk.faults(),
        vec![FaultEvent::Misdirected {
            intended: SegmentPos::new(0, 1),
            actual: SegmentPos::new(0, 0),
        }]
    );
}

#[test]
fn torn_write_keeps_a_sector_prefix() {
    let mut sim = Sim::new(6);
    let faults = DiskFaults {
        torn_on_crash: PerMillion::ALWAYS,
        ..DiskFaults::NONE
    };
    let disk = sim.disk(SIZE, 4, faults);
    let store = disk.store();
    sim.run(async move { store.append(&page(0xaa)).await.unwrap() })
        .unwrap();
    disk.crash();
    let [FaultEvent::Torn { pos, kept_sectors }] = disk.faults()[..] else {
        panic!("expected one torn write, got {:?}", disk.faults());
    };
    let store = disk.store();
    let got = sim
        .run(async move { read(&store, pos).await.unwrap() })
        .unwrap()
        .completed()
        .unwrap();
    let cut = kept_sectors.checked_mul(512).unwrap();
    assert!(cut < got.len());
    let (kept, zeroed) = got.split_at(cut);
    assert!(kept.iter().all(|b| *b == 0xaa));
    assert!(zeroed.iter().all(|b| *b == 0));
}

#[test]
fn device_errors_surface() {
    let mut sim = Sim::new(7);
    let faults = DiskFaults {
        io_error: PerMillion::ALWAYS,
        ..DiskFaults::NONE
    };
    let disk = sim.disk(SIZE, 4, faults);
    let store = disk.store();
    let got = sim
        .run(async move { store.append(&page(1)).await })
        .unwrap();
    assert_eq!(got, Outcome::Completed(Err(IoError::Device)));
}

#[test]
fn wrong_page_size_is_rejected() {
    let mut sim = Sim::new(8);
    let disk = sim.disk(SIZE, 4, DiskFaults::NONE);
    let store = disk.store();
    let got = sim
        .run(async move {
            let big = PageBuf::zeroed(PageSize::DEFAULT).unwrap();
            store.append(&big).await
        })
        .unwrap();
    assert_eq!(got, Outcome::Completed(Err(IoError::SizeMismatch)));
}

#[test]
fn stale_read_serves_another_page() {
    let mut sim = Sim::new(8);
    let faults = DiskFaults {
        stale_read: PerMillion::ALWAYS,
        ..DiskFaults::NONE
    };
    let disk = sim.disk(SIZE, 4, faults);
    let store = disk.store();
    let got = sim
        .run(async move {
            let a = store.append(&page(1)).await.unwrap();
            for fill in 2..8 {
                store.append(&page(fill)).await.unwrap();
            }
            read(&store, a).await
        })
        .unwrap()
        .completed()
        .unwrap()
        .unwrap();
    let stale = disk
        .faults()
        .iter()
        .any(|e| matches!(e, FaultEvent::StaleRead { .. }));
    // Either the generator picked the page itself, or it served another.
    assert!(stale != (got.first() == Some(&1)));
}

#[test]
fn rollback_forgets_durable_pages() {
    let mut sim = Sim::new(9);
    let faults = DiskFaults {
        rollback_on_crash: PerMillion::ALWAYS,
        ..DiskFaults::NONE
    };
    let disk = sim.disk(SIZE, 4, faults);
    let store = disk.store();
    sim.run(async move {
        for fill in 0..10 {
            store.append(&page(fill)).await.unwrap();
        }
        let _ = store.sync().await.unwrap();
    })
    .unwrap();
    disk.crash();
    let [FaultEvent::Rollback { kept }] = disk.faults()[..] else {
        panic!("expected one rollback: {:?}", disk.faults());
    };
    assert!(kept < 10);
    assert_eq!(disk.len(), kept);
}

#[test]
fn wall_clocks_skew_drift_and_jump() {
    let sim = Sim::new(10);
    let faults = ClockFaults {
        max_offset_ms: 500,
        max_drift_ppm: 100,
        jump: PerMillion::new(10_000).unwrap(),
        max_jump_ms: 2_000,
        unavailable: PerMillion::new(10_000).unwrap(),
    };
    let wall = SimWallClock::new(sim.clock(), 1_700_000_000_000, faults, SimRng::from_seed(4));
    let mut failures = 0;
    for _ in 0..1_000 {
        match wall.now() {
            Ok(t) => {
                let err = t.to_millis().abs_diff(wall.true_time().to_millis());
                let jumps: u64 = wall
                    .events()
                    .iter()
                    .map(|e| match e {
                        ClockEvent::Jump(j) => j.unsigned_abs(),
                        ClockEvent::Unavailable => 0,
                    })
                    .sum();
                assert!(
                    err <= 500 + jumps,
                    "error {err} beyond offset plus jumps {jumps}"
                );
            }
            Err(_) => failures += 1,
        }
    }
    assert!(failures > 0, "unavailability never injected");
    let perfect = SimWallClock::new(sim.clock(), 7, ClockFaults::NONE, SimRng::from_seed(1));
    assert_eq!(perfect.now().unwrap(), perfect.true_time());
}
