//! The host capabilities on a real file system and clocks, and the engine
//! running on them.

#![expect(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_types,
    clippy::indexing_slicing,
    reason = "test-only crate: a panic is a test failure (D-76); tests set up and damage files directly"
)]

use core::future::Future;
use std::path::PathBuf;

use kontor_caps::{
    BlockReader, BlockStore, Entropy, IoError, MonoDuration, MonotonicClock, PageBuf, SegmentPos,
    Share, WallClock,
};
use kontor_crypto::{V1Aes, sig};
use kontor_exec::{Executor, Fifo};
use kontor_host_std::{FileBlockStore, OsEntropy, SystemMonotonicClock, SystemWallClock};
use kontor_kv::control::{Mode, Role};
use kontor_kv::keytree::Custody;
use kontor_kv::{Engine, Mirrors, Signer, Value};
use kontor_types::{DomainId, KeyspaceId, PageSize};

const SIZE: PageSize = PageSize::MIN;

/// A fresh directory under Cargo's per-target temporary directory.
fn dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("kontor-host-std")
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn block_on<T: 'static>(f: impl Future<Output = T> + 'static) -> T {
    Executor::new(Fifo).run(f).unwrap().unwrap()
}

fn page(fill: u8) -> PageBuf {
    let mut p = PageBuf::zeroed(SIZE).unwrap();
    p.as_bytes_mut().fill(fill);
    p
}

async fn read(s: &FileBlockStore, at: SegmentPos) -> Result<u8, IoError> {
    let mut buf = PageBuf::zeroed(SIZE)?;
    s.read(at, &mut buf).await?;
    Ok(buf.as_bytes()[0])
}

#[test]
fn pages_persist_across_reopen_and_segments() {
    let d = dir("persist");
    block_on(async move {
        let s = FileBlockStore::open(&d, SIZE, 3).unwrap();
        let mut at = Vec::new();
        for i in 0..7u8 {
            at.push(s.append(&page(i)).await.unwrap());
        }
        assert_eq!(at[3], SegmentPos::new(1, 0));
        assert_eq!(at[6], SegmentPos::new(2, 0));
        let synced = s.sync().await.unwrap();
        assert!(synced.covers(at[6]));
        drop(s);
        let s = FileBlockStore::open(&d, SIZE, 3).unwrap();
        for (i, p) in at.iter().enumerate() {
            assert_eq!(read(&s, *p).await, Ok(u8::try_from(i).unwrap()));
        }
        assert_eq!(
            read(&s, SegmentPos::new(2, 1)).await,
            Err(IoError::OutOfRange)
        );
        assert_eq!(s.append(&page(9)).await, Ok(SegmentPos::new(2, 1)));
    });
}

#[test]
fn torn_trailing_page_is_cut() {
    let d = dir("torn");
    let d2 = d.clone();
    block_on(async move {
        let s = FileBlockStore::open(&d, SIZE, 8).unwrap();
        s.append(&page(1)).await.unwrap();
        s.append(&page(2)).await.unwrap();
        let _ = s.sync().await.unwrap();
    });
    // Half of a third page reached the file before a crash.
    let f = std::fs::OpenOptions::new()
        .append(true)
        .open(d2.join("seg-0000000000000000"))
        .unwrap();
    use std::io::Write as _;
    (&f).write_all(&[3u8; 1000]).unwrap();
    drop(f);
    block_on(async move {
        let s = FileBlockStore::open(&d2, SIZE, 8).unwrap();
        assert_eq!(read(&s, SegmentPos::new(0, 1)).await, Ok(2));
        assert_eq!(
            read(&s, SegmentPos::new(0, 2)).await,
            Err(IoError::OutOfRange)
        );
        assert_eq!(s.append(&page(4)).await, Ok(SegmentPos::new(0, 2)));
        assert_eq!(read(&s, SegmentPos::new(0, 2)).await, Ok(4));
    });
}

#[test]
fn entropy_and_clocks() {
    let mut e = OsEntropy::open().unwrap();
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    e.fill(&mut a).unwrap();
    e.fill(&mut b).unwrap();
    assert_ne!(a, b);
    let wall = SystemWallClock.now().unwrap().to_millis();
    // After 2020 and before 2200.
    assert!(wall > 1_577_836_800_000 && wall < 7_258_118_400_000);
    let mono = SystemMonotonicClock::new();
    let t0 = mono.now();
    let deadline = t0
        .checked_add(MonoDuration::from_millis(5).unwrap())
        .unwrap();
    let m = mono.share();
    block_on(async move { m.sleep_until(deadline).await });
    assert!(mono.now() >= deadline);
}

#[test]
fn engine_on_files() {
    let d = dir("engine");
    block_on(async move {
        type S = V1Aes;
        type Kv = Engine<S, FileBlockStore, SystemWallClock, OsEntropy>;
        let mirrors = || {
            let open = |name| FileBlockStore::open(&d.join(name), SIZE, 256).unwrap();
            Mirrors {
                node: vec![open("a"), open("b")],
                client: vec![open("home-a"), open("home-b")],
            }
        };
        let mut e = OsEntropy::open().unwrap();
        let mut signer = || Signer::new(sig::generate::<S, _>(&mut e).unwrap());
        let (alice, bob, carol, dave) = (signer(), signer(), signer(), signer());
        let custody = Custody::<S>::new();
        let mut kv = Kv::create(
            mirrors(),
            SIZE,
            vec![SystemWallClock],
            OsEntropy::open().unwrap(),
            custody.share(),
            DomainId::from_bytes([1; 16]),
            &[&alice, &bob, &carol],
            2,
        )
        .await
        .unwrap();
        kv.add_principal(&alice, dave.verifying_key(), Role::Member)
            .await
            .unwrap();
        let none = kontor_kv::domain::Policy::default();
        kv.set_policy(&alice, none).await.unwrap();
        let p = kv
            .create_partition(
                &alice,
                KeyspaceId::from_bytes([2; 16]),
                Mode::Serializable,
                [&alice, &bob],
            )
            .await
            .unwrap();
        for i in 0u8..10 {
            let mut t = kv.begin(p).unwrap();
            t.put(&[i], &[i; 10]);
            kv.commit(t, &dave).await.unwrap();
        }
        let a = kv.rebuild(p, &alice).await.unwrap();
        let b = kv.rebuild(p, &bob).await.unwrap();
        kv.accept(p, a, b).await.unwrap();
        let cp = kv.checkpoint();
        drop(kv);
        let (mut kv, _) = Kv::open(
            mirrors(),
            SIZE,
            vec![SystemWallClock],
            OsEntropy::open().unwrap(),
            custody.share(),
            Some(&cp),
        )
        .await
        .unwrap();
        assert_eq!(
            kv.get(p, &[7], None).await.unwrap(),
            Some(Value::Bytes(vec![7; 10]))
        );
        assert_eq!(kv.scan(p, b"", None, None).await.unwrap().len(), 10);
    });
}
