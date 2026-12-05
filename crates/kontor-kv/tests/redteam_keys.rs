//! Red-team checks on group keys and recovery (D-243). Each test reproduced
//! its claim before the fix, and now shows that the attack fails, or, where
//! marked, records a limit. Helpers are copied from `messages.rs`.

#![expect(
    clippy::unwrap_used,
    reason = "test-only crate: a panic is a test failure (D-76)"
)]

extern crate alloc;

use alloc::rc::Rc;
use core::cell::Cell;

use kontor_caps::{MonoDuration, MonotonicClock as _, PeerIdentity, Share as _};
use kontor_client::group::sign_application;
use kontor_client::keytree::Custody;
use kontor_client::{Client, Op, Opening, Signer, Value};
use kontor_crypto::{HolderKey, V1Chacha, kem, sig};
use kontor_kv::KvError;
use kontor_log::control::{Mode, Role};
use kontor_log::domain::Policy;
use kontor_log::recovery::{Approval, Holder, Kind, Plan};
use kontor_log::store::Store;
use kontor_mls::MlsMember;
use kontor_node::Node;
use kontor_sim::{
    ClockFaults, DiskFaults, NetFaults, Sim, SimBlockStore, SimClock, SimDisk, SimEntropy, SimLink,
    SimRng, SimWallClock,
};
use kontor_types::{AuthorId, DomainId, KeyspaceId, PageSize, PartitionId};
use kontor_wire::{Remote, Transport, serve};

type S = V1Chacha;
const DEVICE: PeerIdentity = PeerIdentity::from_bytes([5; 32]);
type Server = Node<S, SimBlockStore, SimWallClock>;
type Remotely = Client<S, Remote<S, Wire>, SimBlockStore, SimEntropy>;

const SIZE: PageSize = PageSize::MIN;
const KS: KeyspaceId = KeyspaceId::from_bytes([9; 16]);
const DOMAIN: DomainId = DomainId::from_bytes([7; 16]);

/// Hands each request to the node in this process, as bytes.
struct Wire {
    node: Rc<Cell<Option<Server>>>,
    link: SimLink,
}

impl Wire {
    fn share(&self) -> Self {
        Self {
            node: Rc::clone(&self.node),
            link: self.link.share(),
        }
    }
}

impl Transport for Wire {
    async fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, KvError> {
        self.link.trip().await.map_err(KvError::Io)?;
        let mut node = self.node.take().unwrap();
        let answer = serve::<S, _>(&mut node, Some(DEVICE), request).await;
        self.node.set(Some(node));
        self.link.trip().await.map_err(KvError::Io)?;
        Ok(answer)
    }
}

struct World {
    wire: Wire,
    time: SimClock,
    home: SimDisk,
    custody: Custody<S>,
    entropy: Vec<SimEntropy>,
    alice: Signer<S>,
    bob: Signer<S>,
    dave: Signer<S>,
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
        Self {
            wire: Wire {
                node: Rc::new(Cell::new(Some(Node::new(store, vec![clock.share()])))),
                link: sim.link(NetFaults::NONE),
            },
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

    /// Alice and Bob are admins, Dave a member. Only Alice's device will be
    /// in the group.
    async fn create(&mut self) -> Remotely {
        let mut c = Client::create(
            Remote::connect(self.wire.share()).await.unwrap(),
            vec![self.home.store()],
            self.entropy.pop().unwrap(),
            self.custody.share(),
            DOMAIN,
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
}

fn run<Fut: Future<Output = ()> + 'static>(seed: u64, f: impl FnOnce(World) -> Fut) {
    let mut sim = Sim::new(seed);
    let world = World::new(&mut sim);
    sim.run(Box::pin(f(world))).unwrap().completed().unwrap();
}

struct Device {
    home: SimDisk,
    custody: Custody<S>,
    signer: Signer<S>,
    rng: SimRng,
}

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

    async fn guest(&mut self, w: &World) -> Remotely {
        let remote = Remote::connect(w.wire.share()).await.unwrap();
        let (home, e) = (vec![self.home.store()], self.entropy());
        let mut o = Opening::guest(remote, home, e, self.custody.share())
            .await
            .unwrap();
        o.catch_up().await.unwrap();
        o.finish().await.unwrap()
    }

    /// Applies to join, but with `credential` as the principal its MLS
    /// leaf names: the only change from `messages.rs`, one argument.
    async fn apply_as(
        &mut self,
        w: &World,
        credential: kontor_types::AuthorId,
    ) -> (Remotely, Vec<u8>) {
        let e = self.entropy();
        let (m, package) = MlsMember::apply(DOMAIN, credential, e).unwrap();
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

async fn put(c: &mut Remotely, p: PartitionId, author: &Signer<S>, k: &[u8], v: &[u8]) {
    let mut t = c.begin(p).unwrap();
    t.put(k, v);
    c.commit(t, author).await.unwrap();
}

async fn reads(c: &mut Remotely, p: PartitionId, keys: &[&[u8]]) {
    c.catch_up().await.unwrap();
    for k in keys {
        let v = c.get(p, k, None).await;
        assert_eq!(v, Ok(Some(Value::Bytes(k.to_vec()))), "{k:?}");
    }
}

fn holders(e: &mut SimEntropy) -> Vec<HolderKey<S>> {
    (0..3).map(|_| HolderKey::generate(e).unwrap().0).collect()
}

/// A plan of device holders; the first is `first`'s device, if given.
fn plan(needed: u8, keys: &[HolderKey<S>], first: Option<AuthorId>) -> Plan<S> {
    let holders = keys
        .iter()
        .enumerate()
        .map(|(i, k)| match (i, first) {
            (0, Some(p)) => Holder::device(k, p).unwrap(),
            _ => Holder::new(Kind::Device, k).unwrap(),
        })
        .collect();
    Plan::new(needed, holders)
}

/// A domain with a group of Alice's device and a plan needing `needed` of
/// three device holders, all confirmed present.
async fn recoverable(
    w: &mut World,
    needed: u8,
    keys: &[HolderKey<S>],
    first: Option<AuthorId>,
) -> (Remotely, PartitionId) {
    let mut a = Box::pin(w.create()).await;
    let policy = Policy {
        recovery: true,
        ..Policy::default()
    };
    a.set_policy(&w.alice, policy).await.unwrap();
    let me = MlsMember::found(DOMAIN, w.alice.id(), w.entropy.pop().unwrap()).unwrap();
    a.found_group(Box::new(me)).await.unwrap();
    a.set_recovery(&w.alice, plan(needed, keys, first), vec![])
        .await
        .unwrap();
    for k in keys {
        let present = a.check_holder(k).await.unwrap();
        a.confirm_holder(&w.dave, present).await.unwrap();
    }
    let both = [&w.alice, &w.bob];
    let p = Box::pin(a.create_partition(&w.alice, KS, Mode::Serializable, both)).await;
    (a, p.unwrap())
}

/// Fixed. Claim 1: an applicant whose MLS credential named Bob (an admin who
/// is not in the group) was admitted, and removing the applicant removed no
/// leaf, so it read what was written after its removal. Now the package must
/// name the principal whose key signed the application.
#[test]
fn a_forged_credential_is_refused() {
    run(31, |mut w| async move {
        let mut a = Box::pin(w.create()).await;
        let me = MlsMember::found(DOMAIN, w.alice.id(), w.entropy.pop().unwrap()).unwrap();
        a.found_group(Box::new(me)).await.unwrap();
        let both = [&w.alice, &w.bob];
        let p = Box::pin(a.create_partition(&w.alice, KS, Mode::Serializable, both)).await;
        let p = p.unwrap();
        put_for(&mut a, p, &w.alice, b"a", b"erin").await;

        let mut d = Device::new(1);
        let bob = w.bob.id();
        let (_b, application) = Box::pin(d.apply_as(&w, bob)).await;
        // As itself, with a package that names Bob.
        let key = d.signer.verifying_key();
        let r = Box::pin(a.add_member(&w.alice, key, Role::Member, &application)).await;
        assert_eq!(r, Err(KvError::Unauthorized));
        // As Bob, whose key did not sign it.
        let r = Box::pin(a.add_member(&w.alice, w.bob.verifying_key(), Role::Member, &application));
        assert_eq!(r.await, Err(KvError::Unauthorized));
    });
}

/// Fixed. Claim 2: after the owner recovered, a thief holding the old admin
/// key revoked the recovered admin, which could then do nothing. Now the
/// restore revokes the admin keys it replaces, and an admin cannot revoke a
/// restored one for 72 hours (D-245).
#[test]
fn a_thief_cannot_revoke_the_recovered_admin() {
    run(32, |mut w| async move {
        let mut e = w.entropy.pop().unwrap();
        let keys = holders(&mut e);
        let (mut thief, p) = Box::pin(recoverable(&mut w, 2, &keys, None)).await;
        put_for(&mut thief, p, &w.alice, b"a", b"erin").await;

        let mut d = Device::new(3);
        let (secret, public) = kem::generate(&mut e).unwrap();
        let id = d.signer.verifying_key();
        let mut approvals = Vec::new();
        for k in keys.iter().take(2) {
            let mut g = Box::pin(Device::new(4).guest(&w)).await;
            approvals.push(g.approve_recovery(k, &id, &public).await.unwrap());
        }
        let g = Box::pin(d.guest(&w)).await;
        let me = MlsMember::found(DOMAIN, d.signer.id(), d.entropy()).unwrap();
        let lost = [w.alice.id()];
        let r = Box::pin(g.recover(&d.signer, &secret, &approvals, &lost, Box::new(me))).await;
        let mut owner = r.unwrap();

        // The stolen key is revoked, and another admin cannot act for it.
        thief.catch_up().await.unwrap();
        let r = thief.revoke(&w.alice, d.signer.id()).await;
        assert_eq!(r, Err(KvError::Unauthorized));
        let r = thief.revoke(&w.bob, d.signer.id()).await;
        assert_eq!(r, Err(KvError::Unauthorized));
        owner.catch_up().await.unwrap();
        owner.revoke(&d.signer, w.bob.id()).await.unwrap();
    });
}

/// Fixed. Claim 3: a removed device that was a holder of a one-of-n plan
/// (the person default of doc 02) recovered alone, and read what was written
/// after its removal. Now removal ends its part as a holder (D-246).
#[test]
fn a_removed_holder_cannot_recover() {
    run(33, |mut w| async move {
        let mut e = w.entropy.pop().unwrap();
        let keys = holders(&mut e);
        let mut d = Device::new(1);
        let mine = d.signer.id();
        let (mut a, p) = Box::pin(recoverable(&mut w, 1, &keys, Some(mine))).await;
        put_for(&mut a, p, &w.alice, b"a", b"erin").await;

        let (_b, application) = Box::pin(d.apply_as(&w, mine)).await;
        let key = d.signer.verifying_key();
        Box::pin(a.add_member(&w.alice, key, Role::Member, &application))
            .await
            .unwrap();
        Box::pin(a.remove_member(&w.alice, mine)).await.unwrap();
        a.renew_recovery(&w.alice).await.unwrap();
        put_for(&mut a, p, &w.alice, b"f", b"frank").await;

        // Its holder key (number 0) was all it needed. The new slot has no
        // share for it, so it cannot even approve.
        let n = Device::new(5);
        let (_, public) = kem::generate(&mut e).unwrap();
        let id = n.signer.verifying_key();
        let mut g = Box::pin(Device::new(6).guest(&w)).await;
        let held = keys.first().unwrap();
        assert!(g.approve_recovery(held, &id, &public).await.is_err());
        // Another holder still can.
        let other = keys.get(1).unwrap();
        assert!(g.approve_recovery(other, &id, &public).await.is_ok());
    });
}

/// Fixed. Claim 4: changing the plan took the same holders as recovering,
/// plus an admin and the delay. Now it takes one more holder (D-128).
#[test]
fn a_plan_change_needs_more_holders_than_recovery() {
    run(34, |mut w| async move {
        let mut e = w.entropy.pop().unwrap();
        let (keys, others) = (holders(&mut e), holders(&mut e));
        let (mut a, _) = Box::pin(recoverable(&mut w, 1, &keys, None)).await;
        let next = || plan(1, &others, None);
        let one = vec![a.approve_plan(keys.first().unwrap(), &next()).unwrap()];
        let r = a.set_recovery(&w.alice, next(), one).await;
        assert_eq!(r, Err(KvError::Unauthorized));
        let two = keys.iter().take(2);
        let two = two.map(|k| a.approve_plan(k, &next()).unwrap()).collect();
        a.set_recovery(&w.alice, next(), two).await.unwrap();
        assert!(a.control().recovery().unwrap().pending.is_some());
    });
}

/// A limit, recorded (doc 16). Claim 6: a holder's `Present` approval can be
/// logged again later, by any writer, as long as the slot has not changed;
/// not after it has. Slots change daily and after every deletion.
#[test]
fn a_present_approval_replays_within_its_slot() {
    run(36, |mut w| async move {
        let mut e = w.entropy.pop().unwrap();
        let keys = holders(&mut e);
        let (mut a, _) = Box::pin(recoverable(&mut w, 2, &keys, None)).await;
        let bytes = a
            .check_holder(keys.first().unwrap())
            .await
            .unwrap()
            .encode();
        a.confirm_holder(&w.dave, Approval::decode(&bytes).unwrap())
            .await
            .unwrap();
        let seen = |a: &Remotely| *a.control().recovery().unwrap().seen.first().unwrap();
        let before = seen(&a);
        w.sleep(24 * 30).await;
        a.catch_up().await.unwrap();
        a.confirm_holder(&w.dave, Approval::decode(&bytes).unwrap())
            .await
            .unwrap();
        assert!(seen(&a) > before);
        a.renew_recovery(&w.alice).await.unwrap();
        let r = a
            .confirm_holder(&w.dave, Approval::decode(&bytes).unwrap())
            .await;
        assert!(r.is_err());
    });
}

/// Control for claim 1: the same steps with an honest credential shut the
/// removed device out.
#[test]
fn an_honest_credential_is_removed() {
    run(31, |mut w| async move {
        let mut a = Box::pin(w.create()).await;
        let me = MlsMember::found(DOMAIN, w.alice.id(), w.entropy.pop().unwrap()).unwrap();
        a.found_group(Box::new(me)).await.unwrap();
        let both = [&w.alice, &w.bob];
        let p = Box::pin(a.create_partition(&w.alice, KS, Mode::Serializable, both)).await;
        let p = p.unwrap();
        put_for(&mut a, p, &w.alice, b"a", b"erin").await;

        let mut d = Device::new(1);
        let mine = d.signer.id();
        let (mut b, application) = Box::pin(d.apply_as(&w, mine)).await;
        let key = d.signer.verifying_key();
        Box::pin(a.add_member(&w.alice, key, Role::Member, &application))
            .await
            .unwrap();
        reads(&mut b, p, &[b"a"]).await;
        Box::pin(a.remove_member(&w.alice, mine)).await.unwrap();
        a.refresh(&w.alice, 0).await.unwrap();
        put(&mut a, p, &w.alice, b"f", b"f").await;
        b.catch_up().await.unwrap();
        assert_eq!(b.get(p, b"f", None).await, Err(KvError::KeyCustody));
    });
}
