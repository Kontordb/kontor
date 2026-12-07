//! End-to-end behaviour of the engine: commits, verified reads, conflicts,
//! rebuilds, recovery, counters, subjects and shreds, offline and relayed
//! writes, write-set verdicts, and re-keying.

#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test-only crate: a panic is a test failure (D-76)"
)]

extern crate alloc;

use alloc::rc::Rc;
use core::cell::Cell;
use core::future::Future;

use kontor_caps::{BlockReader, BlockStore, IoError, PageBuf, SegmentPos, Synced};
use kontor_crypto::{V1Chacha, sig};
use kontor_kv::control::{Mode, Role};
use kontor_kv::keytree::Custody;
use kontor_kv::{Engine, KvError, Mirrors, Op, ShredStatus, Signer, Value};
use kontor_sim::{
    ClockFaults, DiskFaults, Sim, SimBlockStore, SimDisk, SimEntropy, SimRng, SimWallClock,
};
use kontor_types::{DomainId, KeyspaceId, PageSize, Version};

type S = V1Chacha;
type Kv = Engine<S, SimBlockStore, SimWallClock, SimEntropy>;

const SIZE: PageSize = PageSize::MIN;
const DOMAIN: DomainId = DomainId::from_bytes([7; 16]);
const KS: KeyspaceId = KeyspaceId::from_bytes([9; 16]);

/// Everything a scenario needs, outside the engine.
struct World {
    disks: Vec<SimDisk>,
    home: Vec<SimDisk>,
    wall: SimWallClock,
    time: kontor_sim::SimClock,
    entropy: Vec<SimEntropy>,
    custody: Custody<S>,
    alice: Signer<S>,
    bob: Signer<S>,
    carol: Signer<S>,
    dave: Signer<S>,
}

impl World {
    fn new(sim: &mut Sim, faults: DiskFaults) -> Self {
        let disks = (0..2).map(|_| sim.disk(SIZE, 64, faults)).collect();
        let home = (0..2).map(|_| sim.disk(SIZE, 64, faults)).collect();
        let wall = SimWallClock::new(
            sim.clock(),
            1_800_000_000_000,
            ClockFaults::NONE,
            kontor_sim::SimRng::from_seed(1),
        );
        let mut e = sim.entropy();
        let mut signer = || Signer::new(sig::generate::<S, _>(&mut e).unwrap());
        let (alice, bob, carol, dave) = (signer(), signer(), signer(), signer());
        let entropy = (0..16).map(|_| sim.entropy()).collect();
        Self {
            disks,
            home,
            wall,
            time: sim.clock(),
            entropy,
            custody: Custody::new(),
            alice,
            bob,
            carol,
            dave,
        }
    }

    fn stores(&self) -> Mirrors<SimBlockStore> {
        Mirrors {
            node: self.disks.iter().map(SimDisk::store).collect(),
            client: self.home.iter().map(SimDisk::store).collect(),
        }
    }

    fn clocks(&self) -> Vec<SimWallClock> {
        use kontor_caps::Share as _;
        vec![self.wall.share()]
    }

    async fn sleep(&self, hours: u64) {
        use kontor_caps::{MonoDuration, MonotonicClock as _};
        let d = MonoDuration::from_millis(hours.saturating_mul(3_600_000)).unwrap();
        let until = self.time.now().checked_add(d).unwrap();
        self.time.sleep_until(until).await;
    }

    fn take_entropy(&mut self) -> SimEntropy {
        self.entropy.pop().unwrap()
    }

    /// A domain with admins alice, bob, carol (2 of 3) and member dave.
    async fn create(&mut self) -> Kv {
        use kontor_caps::Share as _;
        let e = self.take_entropy();
        let mut kv = Kv::create(
            self.stores(),
            SIZE,
            self.clocks(),
            e,
            self.custody.share(),
            DOMAIN,
            &[&self.alice, &self.bob, &self.carol],
            2,
        )
        .await
        .unwrap();
        kv.add_principal(&self.alice, self.dave.verifying_key(), Role::Member)
            .await
            .unwrap();
        let none = kontor_kv::domain::Policy::default();
        kv.set_policy(&self.alice, none).await.unwrap();
        kv
    }

    async fn reopen(&mut self, kv: Kv) -> Result<Kv, KvError> {
        use kontor_caps::Share as _;
        let cp = kv.checkpoint();
        drop(kv);
        let e = self.take_entropy();
        Kv::open(
            self.stores(),
            SIZE,
            self.clocks(),
            e,
            self.custody.share(),
            Some(&cp),
        )
        .await
        .map(|(kv, _)| kv)
    }
}

fn run<T: 'static, Fut: Future<Output = T> + 'static>(
    seed: u64,
    f: impl FnOnce(World) -> Fut,
) -> T {
    let mut sim = Sim::new(seed);
    let world = World::new(&mut sim, DiskFaults::NONE);
    sim.run(Box::pin(f(world))).unwrap().completed().unwrap()
}

fn bytes(v: &[u8]) -> Option<Value> {
    Some(Value::Bytes(v.to_vec()))
}

async fn rebuild(kv: &mut Kv, w: &World, p: kontor_types::PartitionId) {
    let a = kv.rebuild(p, &w.alice).await.unwrap();
    let b = kv.rebuild(p, &w.bob).await.unwrap();
    kv.accept(p, a, b).await.unwrap();
}

#[test]
fn commit_read_rebuild_recover() {
    run(1, |mut w| async move {
        let mut kv = w.create().await;
        let p = kv
            .create_partition(&w.alice, KS, Mode::Serializable, [&w.alice, &w.bob])
            .await
            .unwrap();
        for i in 0u8..40 {
            let mut t = kv.begin(p).unwrap();
            t.put(&[b'k', i], &[i; 100]);
            kv.commit(t, &w.dave).await.unwrap();
        }
        let mut t = kv.begin(p).unwrap();
        t.delete(&[b'k', 3]);
        kv.commit(t, &w.dave).await.unwrap();
        assert_eq!(kv.get(p, b"k\x05", None).await.unwrap(), bytes(&[5; 100]));
        assert_eq!(kv.get(p, b"k\x03", None).await.unwrap(), None);
        // A historical read sees the row before its delete.
        assert_eq!(
            kv.get(p, b"k\x03", Some(Version::from_u64(40)))
                .await
                .unwrap(),
            bytes(&[3; 100])
        );
        rebuild(&mut kv, &w, p).await;
        assert_eq!(kv.get(p, b"k\x05", None).await.unwrap(), bytes(&[5; 100]));
        assert_eq!(kv.get(p, b"k\x03", None).await.unwrap(), None);
        let rows = kv.scan(p, b"k\x10", Some(b"k\x14"), None).await.unwrap();
        assert_eq!(
            rows.iter().map(|(k, _)| k[1]).collect::<Vec<_>>(),
            vec![16, 17, 18, 19]
        );
        // Tail on top of a rebuilt tree; then a second rebuild splits leaves.
        for i in 40u8..120 {
            let mut t = kv.begin(p).unwrap();
            t.put(&[b'k', i], &[i; 100]);
            kv.commit(t, &w.dave).await.unwrap();
        }
        assert_eq!(kv.scan(p, b"", None, None).await.unwrap().len(), 119);
        rebuild(&mut kv, &w, p).await;
        assert_eq!(kv.scan(p, b"", None, None).await.unwrap().len(), 119);
        assert_eq!(
            kv.get(p, b"k\x70", None).await.unwrap(),
            bytes(&[0x70; 100])
        );
        let head = kv.head(p).unwrap();
        let mut kv = w.reopen(kv).await.unwrap();
        assert_eq!(kv.head(p).unwrap(), head);
        assert_eq!(kv.scan(p, b"", None, None).await.unwrap().len(), 119);
        assert_eq!(
            kv.get(p, b"k\x70", None).await.unwrap(),
            bytes(&[0x70; 100])
        );
        let mut t = kv.begin(p).unwrap();
        t.put(b"after", b"reopen");
        kv.commit(t, &w.dave).await.unwrap();
        assert_eq!(kv.get(p, b"after", None).await.unwrap(), bytes(b"reopen"));
    });
}

#[test]
fn conflicts_and_duplicates() {
    run(2, |w| async move {
        let mut w = w;
        let mut kv = w.create().await;
        let p = kv
            .create_partition(&w.alice, KS, Mode::Serializable, [&w.alice, &w.bob])
            .await
            .unwrap();
        let mut t = kv.begin(p).unwrap();
        t.put(b"a", b"1");
        t.put(b"m", b"1");
        kv.commit(t, &w.dave).await.unwrap();
        rebuild(&mut kv, &w, p).await;

        // Read-write conflict on a row.
        let mut t1 = kv.begin(p).unwrap();
        assert_eq!(kv.txn_get(&mut t1, b"a").await.unwrap(), bytes(b"1"));
        t1.put(b"b", b"x");
        let mut t2 = kv.begin(p).unwrap();
        t2.put(b"a", b"2");
        kv.commit(t2, &w.alice).await.unwrap();
        assert_eq!(kv.commit(t1, &w.dave).await.unwrap_err(), KvError::Conflict);

        // A scan conflicts with an insert into its range (phantom).
        let mut t3 = kv.begin(p).unwrap();
        kv.txn_scan(&mut t3, b"c", Some(b"z")).await.unwrap();
        t3.put(b"zz", b"x");
        let mut t4 = kv.begin(p).unwrap();
        t4.put(b"q", b"new");
        kv.commit(t4, &w.alice).await.unwrap();
        assert_eq!(kv.commit(t3, &w.dave).await.unwrap_err(), KvError::Conflict);

        // Blind writes do not conflict.
        let mut t5 = kv.begin(p).unwrap();
        t5.put(b"a", b"3");
        let mut t6 = kv.begin(p).unwrap();
        t6.put(b"a", b"4");
        kv.commit(t5, &w.alice).await.unwrap();
        kv.commit(t6, &w.dave).await.unwrap();
        assert_eq!(kv.get(p, b"a", None).await.unwrap(), bytes(b"4"));

        // Resubmitting a transaction is rejected.
        let mut t7 = kv.begin(p).unwrap();
        t7.put(b"d", b"1");
        let prepared = kv.prepare(&w.dave, &t7).await.unwrap();
        kv.submit(&prepared, &w.dave).await.unwrap();
        assert_eq!(
            kv.submit(&prepared, &w.dave).await.unwrap_err(),
            KvError::Duplicate
        );

        // A revoked member cannot write.
        let dave = w.dave.id();
        kv.revoke(&w.alice, dave).await.unwrap();
        let mut t8 = kv.begin(p).unwrap();
        t8.put(b"e", b"1");
        assert_eq!(
            kv.commit(t8, &w.dave).await.unwrap_err(),
            KvError::Unauthorized
        );
    });
}

#[test]
fn counters_merge_through_rebuilds() {
    run(3, |mut w| async move {
        let mut kv = w.create().await;
        let p = kv
            .create_partition(&w.alice, KS, Mode::Mergeable, [&w.alice, &w.bob])
            .await
            .unwrap();
        let mut want = 0i64;
        for i in 0..30i64 {
            let mut t = kv.begin(p).unwrap();
            let d = if i % 3 == 0 { -i } else { i };
            t.write(Op::Add {
                key: b"hits".to_vec(),
                delta: d,
                subject: None,
            });
            want += d;
            kv.commit(t, &w.dave).await.unwrap();
            if i % 10 == 9 {
                rebuild(&mut kv, &w, p).await;
            }
        }
        let mut t = kv.begin(p).unwrap();
        t.write(Op::Add {
            key: b"hits".to_vec(),
            delta: 5,
            subject: None,
        });
        kv.commit(t, &w.dave).await.unwrap();
        want += 5;
        assert_eq!(
            kv.get(p, b"hits", None).await.unwrap(),
            Some(Value::Counter(want))
        );
        // Serializable writes are refused in a mergeable keyspace.
        let mut t = kv.begin(p).unwrap();
        t.put(b"x", b"y");
        assert_eq!(kv.commit(t, &w.dave).await.unwrap_err(), KvError::Config);
        // A member relays an offline author's mergeable write.
        let mut t = kv.begin(p).unwrap();
        t.write(Op::Add {
            key: b"hits".to_vec(),
            delta: 100,
            subject: None,
        });
        let prepared = kv.prepare(&w.dave, &t).await.unwrap();
        kv.submit(&prepared, &w.carol).await.unwrap();
        want += 100;
        let mut kv = w.reopen(kv).await.unwrap();
        assert_eq!(
            kv.get(p, b"hits", None).await.unwrap(),
            Some(Value::Counter(want))
        );
        rebuild(&mut kv, &w, p).await;
        assert_eq!(
            kv.get(p, b"hits", None).await.unwrap(),
            Some(Value::Counter(want))
        );
    });
}

/// The node takes no write to a retired partition (D-81), even one built
/// before, by someone who still had the keys.
#[test]
fn retired_partitions_take_no_writes() {
    run(15, |mut w| async move {
        let mut kv = w.create().await;
        let p = kv
            .create_partition(&w.alice, KS, Mode::Serializable, [&w.alice, &w.bob])
            .await
            .unwrap();
        let mut t = kv.begin(p).unwrap();
        t.put(b"late", b"1");
        let prepared = kv.prepare(&w.dave, &t).await.unwrap();
        let built = kv.assemble(&prepared, &w.dave).unwrap();
        // Only admins retire.
        assert_eq!(kv.retire(&w.dave, p).await, Err(KvError::Unauthorized));
        kv.retire(&w.alice, p).await.unwrap();
        kv.retire(&w.alice, p).await.unwrap();
        assert!(kv.retired(p));
        assert_eq!(kv.order(built).await.unwrap_err(), KvError::RetiredEpoch);
        assert_eq!(kv.get(p, b"late", None).await, Err(KvError::KeyCustody));
        // Nor can its epoch move on.
        assert!(kv.rotate_epoch(&w.alice, p).await.is_err());
    });
}

/// Entries belong to the hour they are ordered in (D-126): a transaction
/// built for one hour is refused in the next, and the client builds it again
/// for the hour the node is in.
#[test]
fn entries_belong_to_their_hour() {
    run(44, |mut w| async move {
        let mut kv = w.create().await;
        let p = kv
            .create_partition(&w.alice, KS, Mode::Serializable, [&w.alice, &w.bob])
            .await
            .unwrap();
        let mut t = kv.begin(p).unwrap();
        t.put(b"first", b"1");
        kv.commit(t, &w.dave).await.unwrap();
        w.sleep(1).await;
        let mut t = kv.begin(p).unwrap();
        t.put(b"second", b"2");
        let prepared = kv.prepare(&w.dave, &t).await.unwrap();
        let built = kv.assemble(&prepared, &w.dave).unwrap();
        w.sleep(1).await;
        assert_eq!(kv.order(built).await.unwrap_err(), KvError::RetiredEpoch);
        kv.submit(&prepared, &w.dave).await.unwrap();
        assert_eq!(kv.get(p, b"first", None).await.unwrap(), bytes(b"1"));
        assert_eq!(kv.get(p, b"second", None).await.unwrap(), bytes(b"2"));
        rebuild(&mut kv, &w, p).await;
        let mut kv = w.reopen(kv).await.unwrap();
        assert_eq!(kv.get(p, b"first", None).await.unwrap(), bytes(b"1"));
        assert_eq!(kv.get(p, b"second", None).await.unwrap(), bytes(b"2"));
    });
}

#[test]
fn offline_writes_and_epochs() {
    run(4, |mut w| async move {
        let mut kv = w.create().await;
        let p = kv
            .create_partition(&w.alice, KS, Mode::Serializable, [&w.alice, &w.bob])
            .await
            .unwrap();
        let mut t = kv.begin(p).unwrap();
        t.put(b"offline", b"1");
        let prepared = kv.prepare(&w.dave, &t).await.unwrap();
        // Built under epoch 0, but the epoch rotates before it is ordered.
        let built = kv.assemble(&prepared, &w.dave).unwrap();
        kv.rotate_epoch(&w.alice, p).await.unwrap();
        assert_eq!(kv.order(built).await.unwrap_err(), KvError::RetiredEpoch);
        // Re-encrypted under the current epoch at submission, it commits.
        kv.submit(&prepared, &w.dave).await.unwrap();
        assert_eq!(kv.get(p, b"offline", None).await.unwrap(), bytes(b"1"));
        // Only mergeable writes may be relayed.
        let mut t = kv.begin(p).unwrap();
        t.put(b"relay", b"1");
        let prepared = kv.prepare(&w.dave, &t).await.unwrap();
        assert_eq!(
            kv.submit(&prepared, &w.alice).await.unwrap_err(),
            KvError::Unauthorized
        );
        rebuild(&mut kv, &w, p).await;
        let mut kv = w.reopen(kv).await.unwrap();
        assert_eq!(kv.get(p, b"offline", None).await.unwrap(), bytes(b"1"));
    });
}

#[test]
fn mismatched_write_set_is_a_flagged_no_op() {
    run(5, |mut w| async move {
        let mut kv = w.create().await;
        let p = kv
            .create_partition(&w.alice, KS, Mode::Serializable, [&w.alice, &w.bob])
            .await
            .unwrap();
        let mut t = kv.begin(p).unwrap();
        t.put(b"honest", b"1");
        kv.commit(t, &w.dave).await.unwrap();
        let mut t = kv.begin(p).unwrap();
        t.put(b"sneaky", b"1");
        let forged = kv
            .prepare_with_write_set(&w.dave, &t, vec![[0x55; 32]])
            .unwrap();
        let ack = kv.submit(&forged, &w.dave).await.unwrap();
        // Readers and rebuilders reach the same verdict.
        assert_eq!(kv.get(p, b"sneaky", None).await.unwrap(), None);
        rebuild(&mut kv, &w, p).await;
        assert_eq!(kv.get(p, b"sneaky", None).await.unwrap(), None);
        assert_eq!(kv.get(p, b"honest", None).await.unwrap(), bytes(b"1"));
        let flags = kv.flags(p).unwrap();
        assert_eq!(flags.len(), 1);
        assert_eq!(
            (flags[0].position, flags[0].author),
            (ack.position, w.dave.id())
        );
        let kv = w.reopen(kv).await.unwrap();
        assert_eq!(kv.flags(p).unwrap().len(), 1);
    });
}

#[test]
fn shred_deletes_a_subject_for_good() {
    run(6, |mut w| async move {
        let mut kv = w.create().await;
        let p = kv
            .create_partition(&w.alice, KS, Mode::Serializable, [&w.alice, &w.bob])
            .await
            .unwrap();
        let alice = w.alice.id();
        kv.grant_shred(&w.alice, alice).await.unwrap();
        for (k, s) in [(b"r1", b"sam"), (b"r2", b"sam"), (b"r3", b"ann")] {
            let mut t = kv.begin(p).unwrap();
            t.write(Op::Put {
                key: k.to_vec(),
                value: b"pii".to_vec(),
                subject: Some(s.to_vec()),
            });
            kv.commit(t, &w.dave).await.unwrap();
        }
        rebuild(&mut kv, &w, p).await;
        let mut t = kv.begin(p).unwrap();
        t.write(Op::Put {
            key: b"r4".to_vec(),
            value: b"pii".to_vec(),
            subject: Some(b"sam".to_vec()),
        });
        kv.commit(t, &w.dave).await.unwrap();
        // Only a granted admin may shred.
        assert_eq!(
            kv.shred(&w.bob, p, b"sam").await.unwrap_err(),
            KvError::Unauthorized
        );
        kv.shred(&w.alice, p, b"sam").await.unwrap();
        for k in [b"r1", b"r2", b"r4"] {
            assert_eq!(kv.get(p, k, None).await.unwrap(), None);
        }
        assert_eq!(kv.get(p, b"r3", None).await.unwrap(), bytes(b"pii"));
        // Later writes for the subject use its next key generation.
        let mut t = kv.begin(p).unwrap();
        t.write(Op::Put {
            key: b"r5".to_vec(),
            value: b"new".to_vec(),
            subject: Some(b"sam".to_vec()),
        });
        kv.commit(t, &w.dave).await.unwrap();
        // Not complete until the accepted tree is past the shred.
        assert_eq!(kv.complete_shreds(&w.alice, p).await.unwrap(), 0);
        rebuild(&mut kv, &w, p).await;
        assert_eq!(kv.complete_shreds(&w.alice, p).await.unwrap(), 1);
        assert_eq!(kv.shreds(p).unwrap()[0].1, ShredStatus::Complete);
        assert_eq!(kv.get(p, b"r1", None).await.unwrap(), None);
        assert_eq!(kv.get(p, b"r5", None).await.unwrap(), bytes(b"new"));
        let mut kv = w.reopen(kv).await.unwrap();
        assert_eq!(kv.shreds(p).unwrap()[0].1, ShredStatus::Complete);
        assert_eq!(kv.get(p, b"r5", None).await.unwrap(), bytes(b"new"));
        assert_eq!(kv.get(p, b"r3", None).await.unwrap(), bytes(b"pii"));
        // History before the shred is unreadable now.
        assert_eq!(
            kv.get(p, b"r1", Some(Version::from_u64(1))).await.unwrap(),
            None
        );
    });
}

#[test]
fn rekey_after_member_removal() {
    run(7, |mut w| async move {
        let mut kv = w.create().await;
        let p = kv
            .create_partition(&w.alice, KS, Mode::Serializable, [&w.alice, &w.bob])
            .await
            .unwrap();
        for i in 0u8..20 {
            let mut t = kv.begin(p).unwrap();
            let subject = (i % 4 == 0).then(|| b"sam".to_vec());
            t.write(Op::Put {
                key: vec![b'k', i],
                value: vec![i; 50],
                subject,
            });
            kv.commit(t, &w.dave).await.unwrap();
        }
        rebuild(&mut kv, &w, p).await;
        let mut t = kv.begin(p).unwrap();
        t.put(b"tail", b"1");
        kv.commit(t, &w.dave).await.unwrap();
        let before = kv.scan(p, b"", None, None).await.unwrap();
        let dave = w.dave.id();
        kv.revoke(&w.alice, dave).await.unwrap();
        kv.rotate_epoch(&w.alice, p).await.unwrap();
        // One admin signature is below the threshold of two.
        assert!(
            kv.rekey(p, &w.alice, [&w.alice, &w.bob], &[&w.alice])
                .await
                .is_err()
        );
        let mut kv = w.reopen(kv).await.unwrap();
        kv.rekey(p, &w.alice, [&w.alice, &w.bob], &[&w.alice, &w.carol])
            .await
            .unwrap();
        assert_eq!(kv.scan(p, b"", None, None).await.unwrap(), before);
        let mut t = kv.begin(p).unwrap();
        t.put(b"after", b"rekey");
        kv.commit(t, &w.bob).await.unwrap();
        let mut kv = w.reopen(kv).await.unwrap();
        assert_eq!(kv.get(p, b"after", None).await.unwrap(), bytes(b"rekey"));
        assert_eq!(kv.get(p, b"k\x04", None).await.unwrap(), bytes(&[4; 50]));
        rebuild(&mut kv, &w, p).await;
        let mut after = before.clone();
        after.insert(0, (b"after".to_vec(), Value::Bytes(b"rekey".to_vec())));
        assert_eq!(kv.scan(p, b"", None, None).await.unwrap(), after);
    });
}

/// A copy of a disk as it is now.
async fn copy(d: &SimDisk) -> SimDisk {
    let new = SimDisk::new(SIZE, 64, DiskFaults::NONE, SimRng::from_seed(3));
    let (from, to) = (d.store(), new.store());
    for i in 0..u64::try_from(d.len()).unwrap() {
        let mut page = PageBuf::zeroed(SIZE).unwrap();
        let at = SegmentPos::new(i / 64, i % 64);
        from.read(at, &mut page).await.unwrap();
        to.append(&page).await.unwrap();
    }
    let _synced = to.sync().await.unwrap();
    new
}

/// A storage node that serves the log as it was before a re-key must not
/// make the client take its new keys for leftovers and destroy them: the old
/// keys are gone already.
#[test]
fn a_rolled_back_node_does_not_cost_the_keys() {
    run(9, |mut w| async move {
        use kontor_caps::Share as _;
        let mut kv = w.create().await;
        let p = kv
            .create_partition(&w.alice, KS, Mode::Serializable, [&w.alice, &w.bob])
            .await
            .unwrap();
        let mut t = kv.begin(p).unwrap();
        t.put(b"a", b"1");
        kv.commit(t, &w.dave).await.unwrap();
        rebuild(&mut kv, &w, p).await;
        let old = vec![copy(&w.disks[0]).await, copy(&w.disks[1]).await];
        let before = kv.checkpoint();
        kv.rekey(p, &w.alice, [&w.alice, &w.bob], &[&w.alice, &w.carol])
            .await
            .unwrap();
        drop(kv);

        let now = core::mem::replace(&mut w.disks, old);
        let e = w.take_entropy();
        let r = Kv::open(w.stores(), SIZE, w.clocks(), e, w.custody.share(), None).await;
        assert_eq!(r.err(), Some(KvError::Rollback));

        // The re-key rewrote the hash chain, but the log is the same one.
        w.disks = now;
        let e = w.take_entropy();
        let r = Kv::open(
            w.stores(),
            SIZE,
            w.clocks(),
            e,
            w.custody.share(),
            Some(&before),
        )
        .await;
        let (mut kv, _) = r.unwrap();
        assert_eq!(kv.get(p, b"a", None).await.unwrap(), bytes(b"1"));
    });
}

/// The client remembers what it has seen: an older log is refused even if
/// the caller gives no checkpoint.
#[test]
fn a_stored_checkpoint_detects_rollback() {
    run(11, |mut w| async move {
        use kontor_caps::Share as _;
        let mut kv = w.create().await;
        let p = kv
            .create_partition(&w.alice, KS, Mode::Serializable, [&w.alice, &w.bob])
            .await
            .unwrap();
        let old = vec![copy(&w.disks[0]).await, copy(&w.disks[1]).await];
        let mut t = kv.begin(p).unwrap();
        t.put(b"a", b"1");
        kv.commit(t, &w.dave).await.unwrap();
        rebuild(&mut kv, &w, p).await;
        drop(kv);

        let now = core::mem::replace(&mut w.disks, old);
        let e = w.take_entropy();
        let r = Kv::open(w.stores(), SIZE, w.clocks(), e, w.custody.share(), None).await;
        assert_eq!(r.err(), Some(KvError::Rollback));

        w.disks = now;
        let e = w.take_entropy();
        let r = Kv::open(w.stores(), SIZE, w.clocks(), e, w.custody.share(), None).await;
        let (mut kv, _) = r.unwrap();
        assert_eq!(kv.get(p, b"a", None).await.unwrap(), bytes(b"1"));
    });
}

/// A store that starts failing after a number of appends, if given one.
struct Failing {
    inner: SimBlockStore,
    left: Option<Rc<Cell<u32>>>,
}

impl BlockReader for Failing {
    async fn read(&self, at: SegmentPos, buf: &mut PageBuf) -> Result<(), IoError> {
        self.inner.read(at, buf).await
    }
}

impl BlockStore for Failing {
    async fn append(&self, page: &PageBuf) -> Result<SegmentPos, IoError> {
        if let Some(left) = &self.left {
            let n = left.get().checked_sub(1).ok_or(IoError::Device)?;
            left.set(n);
        }
        self.inner.append(page).await
    }

    async fn sync(&self) -> Result<Synced, IoError> {
        self.inner.sync().await
    }
}

/// Wherever a re-key is interrupted on the client's side, a node that then
/// hides it must not cost the client the keys the honest log needs.
#[test]
fn hiding_an_interrupted_rekey_does_not_cost_the_keys() {
    interrupt_rekeys(false);
}

/// The same for a second re-key, with an epoch begun since the first.
#[test]
fn hiding_an_interrupted_second_rekey_does_not_cost_the_keys() {
    interrupt_rekeys(true);
}

fn interrupt_rekeys(second: bool) {
    let mut last_interrupted = 0;
    for appends in 0..40 {
        let done = run(10, move |mut w| async move {
            use kontor_caps::Share as _;
            let mut kv = w.create().await;
            let p = kv
                .create_partition(&w.alice, KS, Mode::Serializable, [&w.alice, &w.bob])
                .await
                .unwrap();
            let mut t = kv.begin(p).unwrap();
            t.put(b"a", b"1");
            kv.commit(t, &w.dave).await.unwrap();
            rebuild(&mut kv, &w, p).await;
            if second {
                kv.rekey(p, &w.alice, [&w.alice, &w.bob], &[&w.alice, &w.carol])
                    .await
                    .unwrap();
                kv.rotate_epoch(&w.alice, p).await.unwrap();
                let mut t = kv.begin(p).unwrap();
                t.put(b"b", b"2");
                kv.commit(t, &w.dave).await.unwrap();
            }
            drop(kv);
            let old = vec![copy(&w.disks[0]).await, copy(&w.disks[1]).await];

            let left = Rc::new(Cell::new(u32::MAX));
            let stores = w.stores();
            let wrap = |left: Option<&Rc<Cell<u32>>>, v: Vec<SimBlockStore>| {
                v.into_iter()
                    .map(|inner| Failing {
                        inner,
                        left: left.map(Rc::clone),
                    })
                    .collect()
            };
            let mirrors = Mirrors {
                node: wrap(None, stores.node),
                client: wrap(Some(&left), stores.client),
            };
            let e = w.take_entropy();
            let (mut kv, _) = Engine::<S, Failing, SimWallClock, SimEntropy>::open(
                mirrors,
                SIZE,
                w.clocks(),
                e,
                w.custody.share(),
                None,
            )
            .await
            .unwrap();
            left.set(appends);
            let done = kv
                .rekey(p, &w.alice, [&w.alice, &w.bob], &[&w.alice, &w.carol])
                .await
                .is_ok();
            drop(kv);

            // The node hides the re-key; the client may refuse or open.
            let now = core::mem::replace(&mut w.disks, old);
            let e = w.take_entropy();
            let _hidden = Kv::open(w.stores(), SIZE, w.clocks(), e, w.custody.share(), None).await;

            w.disks = now;
            let e = w.take_entropy();
            let r = Kv::open(w.stores(), SIZE, w.clocks(), e, w.custody.share(), None).await;
            let (mut kv, _) = r.unwrap();
            assert_eq!(
                kv.get(p, b"a", None).await,
                Ok(bytes(b"1")),
                "interrupted after {appends} appends"
            );
            if second {
                assert_eq!(kv.get(p, b"b", None).await, Ok(bytes(b"2")));
            }
            done
        });
        if done {
            break;
        }
        last_interrupted = appends;
    }
    // Some were interrupted, and the last attempt was not.
    assert!((1..39).contains(&last_interrupted), "{last_interrupted}");
}

#[test]
fn rollback_is_detected() {
    run(8, |mut w| async move {
        use kontor_caps::Share as _;
        let mut kv = w.create().await;
        let p = kv
            .create_partition(&w.alice, KS, Mode::Serializable, [&w.alice, &w.bob])
            .await
            .unwrap();
        let mut t = kv.begin(p).unwrap();
        t.put(b"a", b"1");
        kv.commit(t, &w.dave).await.unwrap();
        let mut cp = kv.checkpoint();
        drop(kv);
        // A client that saw one more commit than storage holds.
        cp.logs[0].1 = Version::from_u64(2);
        let e = w.take_entropy();
        let r = Kv::open(
            w.stores(),
            SIZE,
            w.clocks(),
            e,
            w.custody.share(),
            Some(&cp),
        )
        .await;
        assert_eq!(r.err(), Some(KvError::Rollback));
        // Without custody of the key tree root, nothing opens.
        let e = w.take_entropy();
        let r = Kv::open(w.stores(), SIZE, w.clocks(), e, Custody::new(), None).await;
        assert_eq!(r.err(), Some(KvError::KeyCustody));
        // Failed opens cost nothing: the root is still in custody.
        let e = w.take_entropy();
        let r = Kv::open(w.stores(), SIZE, w.clocks(), e, w.custody.share(), None).await;
        let (mut kv, _) = r.unwrap();
        assert_eq!(kv.get(p, b"a", None).await.unwrap(), bytes(b"1"));
    });
}

/// Callers hold an engine call's future by value, often several at once,
/// so a large one overflows a thread's stack (M1 stage 2a did, at 2 MiB).
#[test]
fn futures_stay_small() {
    run(40, |mut w| async move {
        let mut kv = w.create().await;
        let p = kv
            .create_partition(&w.alice, KS, Mode::Serializable, [&w.alice, &w.bob])
            .await
            .unwrap();
        let t = kv.begin(p).unwrap();
        let mut sizes = vec![("commit", size_of_val(&kv.commit(t, &w.dave)))];
        sizes.push(("get", size_of_val(&kv.get(p, b"a", None))));
        sizes.push(("scan", size_of_val(&kv.scan(p, b"a", None, None))));
        sizes.push(("rebuild", size_of_val(&kv.rebuild(p, &w.alice))));
        let a = kv.rebuild(p, &w.alice).await.unwrap();
        let b = kv.rebuild(p, &w.bob).await.unwrap();
        sizes.push(("accept", size_of_val(&kv.accept(p, a, b))));
        sizes.push(("rotate_epoch", size_of_val(&kv.rotate_epoch(&w.alice, p))));
        sizes.push(("shred", size_of_val(&kv.shred(&w.alice, p, b"s"))));
        sizes.push((
            "complete_shreds",
            size_of_val(&kv.complete_shreds(&w.alice, p)),
        ));
        for (call, size) in sizes {
            assert!(size <= 8 * 1024, "{call}'s future is {size} bytes");
        }
    });
}

/// Writes queued while offline outlive a restart, are re-encrypted under
/// the current epoch, and are checked against what was written since: one
/// whose reads changed aborts, one queued too long waits for the
/// application, and one by a device revoked since is refused.
#[test]
fn queued_writes_are_revalidated() {
    let mut sim = Sim::new(41);
    // A crash loses every page not synced.
    let faults = DiskFaults {
        lost_on_crash: kontor_sim::PerMillion::ALWAYS,
        ..DiskFaults::NONE
    };
    let world = World::new(&mut sim, faults);
    sim.run(Box::pin(queued_writes(world)))
        .unwrap()
        .completed()
        .unwrap();
}

async fn queued_writes(mut w: World) {
    use kontor_kv::offline::{Outcome, Resolution, WINDOW};
    {
        const NOW: u64 = 1_800_000_000_000;
        let mut kv = w.create().await;
        let p = kv
            .create_partition(&w.alice, KS, Mode::Serializable, [&w.alice, &w.bob])
            .await
            .unwrap();
        let mut t = kv.begin(p).unwrap();
        t.put(b"x", b"0");
        kv.commit(t, &w.alice).await.unwrap();

        // Reads x, which changes before it is sent.
        let mut t = kv.begin(p).unwrap();
        assert_eq!(kv.txn_get(&mut t, b"x").await.unwrap(), bytes(b"0"));
        t.put(b"y", b"1");
        assert_eq!(kv.queue(t, &w.dave, NOW).await.unwrap(), 0);
        // Reads z, which does not.
        let mut t = kv.begin(p).unwrap();
        assert_eq!(kv.txn_get(&mut t, b"z").await.unwrap(), None);
        t.put(b"z", b"2");
        assert_eq!(kv.queue(t, &w.dave, NOW).await.unwrap(), 1);
        // Queued eight days before.
        let mut t = kv.begin(p).unwrap();
        t.put(b"old", b"3");
        let eight_days = NOW - WINDOW - 86_400_000;
        assert_eq!(kv.queue(t, &w.dave, eight_days).await.unwrap(), 2);
        // Power fails: only what was synced is left.
        use kontor_caps::Share as _;
        let cp = kv.checkpoint();
        drop(kv);
        w.home.iter().for_each(SimDisk::crash);
        let e = w.take_entropy();
        let stores = w.stores();
        let opened = Kv::open(stores, SIZE, w.clocks(), e, w.custody.share(), Some(&cp)).await;
        let mut kv = opened.unwrap().0;
        assert_eq!(kv.tentative().count(), 3);

        let mut t = kv.begin(p).unwrap();
        t.put(b"x", b"changed");
        kv.commit(t, &w.alice).await.unwrap();
        kv.rotate_epoch(&w.alice, p).await.unwrap();
        let mut kv = w.reopen(kv).await.unwrap();
        assert_eq!(kv.tentative().count(), 3);
        // The queued writes keep their sequence numbers.
        let mut t = kv.begin(p).unwrap();
        t.put(b"live", b"4");
        kv.commit(t, &w.dave).await.unwrap();

        let report = kv.submit_tentative(&w.dave, NOW, WINDOW).await;
        assert!(report.stopped.is_none());
        assert_eq!(report.expired, [2]);
        let outcomes: Vec<_> = report.settled.iter().map(|(t, o)| (t.id(), o)).collect();
        assert!(matches!(
            outcomes.as_slice(),
            [
                (0, Outcome::Aborted(KvError::Conflict)),
                (1, Outcome::Committed(_))
            ]
        ));
        assert_eq!(kv.get(p, b"y", None).await.unwrap(), None);
        assert_eq!(kv.get(p, b"z", None).await.unwrap(), bytes(b"2"));
        assert_eq!(kv.get(p, b"live", None).await.unwrap(), bytes(b"4"));
        assert_eq!(kv.tentative().map(|t| t.id()).collect::<Vec<_>>(), [2]);

        // The application decides about the old one.
        let r = kv.resolve_tentative(2, Resolution::Submit, &w.dave).await;
        assert!(matches!(r.unwrap(), Some((_, Outcome::Committed(_)))));
        assert_eq!(kv.get(p, b"old", None).await.unwrap(), bytes(b"3"));

        // A device revoked while its write was queued.
        let mut t = kv.begin(p).unwrap();
        t.put(b"revoked", b"5");
        assert_eq!(kv.queue(t, &w.dave, NOW).await.unwrap(), 3);
        let mut t = kv.begin(p).unwrap();
        t.put(b"dropped", b"6");
        assert_eq!(kv.queue(t, &w.dave, NOW).await.unwrap(), 4);
        let r = kv.resolve_tentative(4, Resolution::Discard, &w.dave).await;
        assert!(matches!(r.unwrap(), Some((_, Outcome::Discarded))));
        kv.revoke(&w.alice, w.dave.id()).await.unwrap();
        let mut kv = w.reopen(kv).await.unwrap();
        let report = kv.submit_tentative(&w.dave, NOW, WINDOW).await;
        assert!(matches!(
            report.settled.as_slice(),
            [(_, Outcome::Aborted(KvError::Unauthorized))]
        ));
        assert_eq!(kv.get(p, b"revoked", None).await.unwrap(), None);
        assert_eq!(kv.get(p, b"dropped", None).await.unwrap(), None);
        let kv = w.reopen(kv).await.unwrap();
        assert_eq!(kv.tentative().count(), 0);
    }
}

/// A statement signed for a delegate holds only with its author's key, and
/// only as it was signed (D-86).
#[test]
fn statements_are_signed() {
    use kontor_ir::version::Versioned;
    use kontor_kv::{For, Refused, SignedIr};
    run(43, |mut w| async move {
        let ir = Versioned::parse("(kontor-ir 1 (select (scan s.t t) (filter (> n $1))))").unwrap();
        let params = [kontor_ir::Value::Int(1)];
        let to = For {
            domain: kontor_types::DomainId::from_bytes([1; 16]),
            delegate: w.bob.id(),
            at: 1_800_000_000_000,
        };
        let mut e = w.take_entropy();
        let signed = SignedIr::<S>::sign(&ir, &params, to, &w.alice, &mut e).unwrap();
        let bytes = signed.encode();
        let back = SignedIr::<S>::decode(&bytes).unwrap();
        let verified = back.verify(&w.alice.verifying_key());
        assert_eq!(verified, Ok((ir.clone(), params.to_vec())));
        assert_eq!(
            (back.author(), back.to(), back.nonce()),
            (w.alice.id(), to, signed.nonce())
        );
        assert_eq!(back.hash(), signed.hash());
        // Signed again, it is another request.
        let again = SignedIr::<S>::sign(&ir, &params, to, &w.alice, &mut e).unwrap();
        assert_ne!(
            (again.nonce(), again.hash()),
            (signed.nonce(), signed.hash())
        );
        // Another member's key.
        assert_eq!(back.verify(&w.bob.verifying_key()), Err(Refused::Signature));
        // Any byte changed: the statement, the author, the values, whom it
        // is for, when, the nonce, or the signature.
        for i in (0..bytes.len() - 3000).chain([bytes.len() - 20]) {
            let mut changed = bytes.clone();
            changed[i] ^= 1;
            let r = SignedIr::<S>::decode(&changed).map(|s| s.verify(&w.alice.verifying_key()));
            assert!(!matches!(r, Ok(Ok(_))), "byte {i}");
        }
        // Signed by bob, claimed as alice's.
        let by_bob = SignedIr::<S>::sign(&ir, &params, to, &w.bob, &mut e)
            .unwrap()
            .encode();
        let mut claimed = by_bob.clone();
        let at = 4 + ir.encode().len();
        claimed[at..at + 16].copy_from_slice(&w.alice.id().to_bytes());
        let claimed = SignedIr::<S>::decode(&claimed).unwrap();
        assert_eq!(
            claimed.verify(&w.alice.verifying_key()),
            Err(Refused::Signature)
        );
        assert_eq!(
            claimed.verify(&w.bob.verifying_key()),
            Err(Refused::Signature)
        );
        // A statement from a later version is refused after the signature.
        let later = Versioned {
            version: 2,
            statement: ir.statement.clone(),
        };
        let signed = SignedIr::<S>::sign(&later, &params, to, &w.alice, &mut e).unwrap();
        let r = signed.verify(&w.alice.verifying_key());
        assert_eq!(r, Err(Refused::Ir(kontor_ir::IrError::Newer)));
    });
}
