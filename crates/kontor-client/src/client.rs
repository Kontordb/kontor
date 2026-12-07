//! The engine: control operations, the commit path, verified reads, and
//! crash recovery.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;

use kontor_caps::{BlockStore, Entropy, UnixTime, WallClock};
use kontor_crypto::{Blind, BlindingKey, CipherSuite, EpochKey, sig};
use kontor_page::entry::{Content, Op as RecOp, Origin, Record, SubjectRef};
use kontor_page::log::{BlindId, SignedStatement, StatementRecords, TxKind, VerifiedStatement};
use kontor_page::manifest::Verdict;
use kontor_page::txn::{
    BuiltTx, Committed, RecordSpec, TxMeta, assemble, commit_and_sign, commit_own,
};
use kontor_types::{AuthorId, DomainId, Epoch, KeyspaceId, LogTime, PartitionId, Seq, Version};

use crate::group::{Group, Membership};
use crate::keys::Keys;
use crate::keytree::{Custody, KeyTree, LeafKey, LeafLabel};
use crate::replay::{RecordContent, TxRecord, open_entries};
use crate::tree::{Pages, Tree, leaf_id};
use kontor_log::KvError;
use kontor_log::codec::Reader;
use kontor_log::control::{Body, Control, Entry as ControlEntry, Mode, id_of};
use kontor_log::log::{Appended, CommitFrame, NodeApi, Reclaim, Reply};
use kontor_log::state::{Checkpoint, Flag, LogState, Part};
use kontor_log::store::{
    F_ACCEPT, F_CHECKPOINT, F_COMMIT, F_CONTROL, F_KEYTREE, F_RECEIPTS, F_RECERT, F_REWRITE,
    F_TOMBSTONE, F_VOID, Frame, Store,
};
use kontor_log::verify::{AcceptFrame, Rewrites, verify_commit};
use kontor_witness::anchor::{self, AnchorError, Anchored, Anchors, Signers};
use kontor_witness::note::{Checkpoint as Head, NoteKey, Verifier};
use kontor_witness::tiles::{Reader as TileReader, Tiles};
use kontor_witness::tree::{Tree as History, leaf};
use kontor_witness::{Cosigner, request};

/// Verified, decrypted transactions kept per partition for reads and
/// rebuilds: 4,096, a few KiB each (the hybrid signature dominates).
/// Unbounded, memory grew with the log and kept every record's plaintext.
const VIEWS: usize = 4096;

/// Verified statements' record facts kept per partition: 65,536, about
/// 100 bytes each. A read that misses pays a log-page read and a hybrid
/// signature verification.
const STATEMENTS: usize = 65_536;

/// Opened tree pages kept for reads by default: 4,096 pages, 64 MiB of
/// 16 KiB pages. [`Client::set_page_cache`](crate::Client::set_page_cache)
/// changes it.
const OPENED_PAGES: usize = 4096;

/// How often a commit is assembled again when the node's epoch or
/// delegation window moved on under it.
const RETRIES: u32 = 3;

/// A principal's signing key, held on its device.
pub struct Signer<S: CipherSuite> {
    id: AuthorId,
    key: sig::SigningKey<S>,
}

impl<S: CipherSuite> Signer<S> {
    /// Wraps a signing key; the ID is its key ID.
    pub fn new(key: sig::SigningKey<S>) -> Self {
        Self {
            id: id_of(&key.verifying_key()),
            key,
        }
    }

    /// The principal's ID.
    pub const fn id(&self) -> AuthorId {
        self.id
    }

    /// The verifying key.
    pub fn verifying_key(&self) -> sig::VerifyingKey<S> {
        self.key.verifying_key()
    }

    pub(crate) const fn key(&self) -> &sig::SigningKey<S> {
        &self.key
    }
}

/// A write in a transaction. `subject` names the data subject of a row in
/// a table with a declared subject (D-18): the row is sealed under that
/// subject's current key generation.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Op {
    /// Sets a row (serializable keyspaces).
    Put {
        /// The key.
        key: Vec<u8>,
        /// The value.
        value: Vec<u8>,
        /// The data subject, if any.
        subject: Option<Vec<u8>>,
    },
    /// Removes a row (serializable keyspaces).
    Delete {
        /// The key.
        key: Vec<u8>,
        /// The data subject, if any.
        subject: Option<Vec<u8>>,
    },
    /// Adds to a counter (mergeable keyspaces).
    Add {
        /// The key.
        key: Vec<u8>,
        /// The delta.
        delta: i64,
        /// The data subject, if any.
        subject: Option<Vec<u8>>,
    },
}

/// A row's value.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Value {
    /// Bytes from a put.
    Bytes(Vec<u8>),
    /// A merged counter.
    Counter(i64),
}

/// Proof a transaction is durable and ordered.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ack<D> {
    /// The partition.
    pub partition: PartitionId,
    /// The commit position.
    pub position: Version,
    /// The log chain hash at that position.
    pub chain: D,
}

/// A signed transaction not yet submitted: kept by an offline author and
/// re-encrypted under the current epoch at submission (doc 14 §8).
pub struct Prepared<S: CipherSuite> {
    pub(crate) partition: PartitionId,
    pub(crate) envelope: SignedStatement<S>,
    pub(crate) records: Vec<(Record, Option<SubjectRef>, [u8; 32])>,
}

impl<S: CipherSuite> Clone for Prepared<S> {
    fn clone(&self) -> Self {
        Self {
            partition: self.partition,
            envelope: self.envelope.clone(),
            records: self.records.clone(),
        }
    }
}

impl<S: CipherSuite> Prepared<S> {
    /// The author.
    pub fn author(&self) -> AuthorId {
        self.envelope.statement().author
    }
}

/// A transaction in progress: reads recorded in blinded form, writes
/// buffered.
pub struct Txn {
    pub(crate) partition: PartitionId,
    pub(crate) read_version: Version,
    pub(crate) reads: BTreeSet<BlindId>,
    pub(crate) ops: Vec<Op>,
}

impl Txn {
    /// Buffers a put.
    pub fn put(&mut self, key: &[u8], value: &[u8]) {
        self.ops.push(Op::Put {
            key: key.to_vec(),
            value: value.to_vec(),
            subject: None,
        });
    }

    /// Buffers a delete.
    pub fn delete(&mut self, key: &[u8]) {
        self.ops.push(Op::Delete {
            key: key.to_vec(),
            subject: None,
        });
    }

    /// Buffers any write.
    pub fn write(&mut self, op: Op) {
        self.ops.push(op);
    }

    /// The snapshot version.
    pub const fn read_version(&self) -> Version {
        self.read_version
    }

    /// The partition.
    pub const fn partition(&self) -> PartitionId {
        self.partition
    }
}

/// A committed transaction as a member reads it.
pub(crate) struct TxView<S: CipherSuite> {
    pub(crate) position: Version,
    pub(crate) statement: VerifiedStatement<S>,
    pub(crate) records: Vec<TxRecord>,
}

/// The start of the key a discarded write's replacement deletes: see
/// [`Client::prepare_void`].
pub const VOID: &[u8] = b"\xffkontor/void/";

/// A client of one domain (spec doc 15 §9): the keys and everything that
/// needs them, working against a storage node that has none.
pub struct Client<S: CipherSuite, N, B, E> {
    pub(crate) node: N,
    pub(crate) local: Local<S, B, E>,
}

/// The client's state: key custody, the key tree, entropy, sequence
/// numbers and the offline queue.
pub(crate) struct Local<S: CipherSuite, B, E> {
    /// A write to `home` failed; this client must be reopened.
    pub(crate) poisoned: bool,
    /// The client's own storage, for its key tree. A storage node never
    /// holds it, even wrapped (spec doc 15 §9.1).
    pub(crate) home: Store<S, B>,
    pub(crate) entropy: E,
    pub(crate) custody: Custody<S>,
    pub(crate) keys: KeyTree<S>,
    pub(crate) next_seq: BTreeMap<AuthorId, Seq>,
    /// The members this client shares keys with, if there are others.
    pub(crate) group: Option<Membership<S>>,
    /// A shred or a re-key left keys to destroy.
    untidy: bool,
    /// The device's own clock, which bounds the node's time.
    clock: Option<Rc<dyn WallClock>>,
    /// The node's time when last asked, and the device's then.
    node_time: Option<(LogTime, Option<u64>)>,
    /// This client's own copy of what the logs say. It reads this, never
    /// the node's, and applies each entry itself.
    pub(crate) log: LogState<S>,
    /// The first log frame not yet read from a remote node.
    pub(crate) next_frame: u64,
    /// The tree over the log's frames, for witnesses, and the first frame not
    /// in it yet.
    pub(crate) history: History,
    pub(crate) history_next: u64,
    /// How much of it a witness has cosigned.
    witnessed: u64,
    /// Rewrites read from a remote node, until their re-certification.
    pub(crate) rewrites: Rewrites<S>,
    /// What each partition's shreds retired.
    pub(crate) subjects: BTreeMap<PartitionId, Subjects>,
    /// Per-partition caches of what this client has decrypted and verified.
    pub(crate) caches: BTreeMap<PartitionId, PartCache<S>>,
    /// Tree pages already verified and opened, so a read need not fetch,
    /// hash and decrypt every page on its path again (bench/baseline: that
    /// was most of a point read). Keyed by the accepted root's hash and the
    /// page's hash, as `Page::is_root_of` and `Page::is_child_of` require;
    /// a hit is still checked against where it is used.
    pub(crate) opened: crate::lru::Lru<crate::tree::CacheKey<S::Digest>, crate::tree::Shared<S>>,
    /// Writes queued while offline.
    pub(crate) queue: crate::offline::Queue<S>,
}

/// What a partition's shreds retired, as a key holder reads it from the
/// shred records. A storage node knows only that a shred was ordered.
#[derive(Default)]
pub(crate) struct Subjects {
    /// The subject key generation each shred retired, once read.
    pub(crate) targets: BTreeMap<Version, SubjectRef>,
    /// Each shredded subject's current generation, by subject tag.
    pub(crate) generations: BTreeMap<[u8; 16], u32>,
}

impl Subjects {
    /// Whether `s` was retired by a shred before position `v`.
    pub(crate) fn retired_before(&self, s: SubjectRef, v: Version) -> bool {
        self.targets.range(..v).any(|(_, t)| *t == s)
    }

    /// The generation new writes for subject `tag` use.
    pub(crate) fn generation(&self, tag: &[u8; 16]) -> u32 {
        self.generations.get(tag).copied().unwrap_or(0)
    }
}

/// What a client keeps per partition so it need not decrypt and verify
/// again. Only a client holds these: they hold plaintext.
pub(crate) struct PartCache<S: CipherSuite> {
    /// Transactions read and verified, decrypted, most recently used kept.
    pub(crate) views: crate::lru::Lru<Version, Rc<TxView<S>>>,
    /// What each verified transaction's statement vouches for, which is
    /// all a read checks a leaf record against: far smaller than a view,
    /// so many more are kept.
    pub(crate) statements: crate::lru::Lru<Version, StatementRecords<S::Digest>>,
    /// Rebuild verdicts (D-185) computed but not yet recorded in an
    /// accepted rebuild.
    pub(crate) verdicts: BTreeMap<Version, Verdict>,
}

impl<S: CipherSuite> Default for PartCache<S> {
    fn default() -> Self {
        Self {
            views: crate::lru::Lru::new(VIEWS),
            statements: crate::lru::Lru::new(STATEMENTS),
            verdicts: BTreeMap::new(),
        }
    }
}

/// How far the node's time may be from the device's clock, either way, for
/// the device to write in the node's window: ten minutes.
pub const SKEW: u64 = 10 * 60 * 1000;

/// How far past the device's clock the node's time may be, in milliseconds.
pub const AHEAD: u64 = 60 * 60 * 1000;

impl<S: CipherSuite, B, E> Local<S, B, E> {
    pub(crate) fn new(
        home: Store<S, B>,
        entropy: E,
        custody: Custody<S>,
        keys: KeyTree<S>,
    ) -> Self {
        Self {
            poisoned: false,
            home,
            entropy,
            custody,
            keys,
            next_seq: BTreeMap::new(),
            group: None,
            untidy: false,
            clock: None,
            node_time: None,
            log: LogState::new(),
            next_frame: 0,
            history: History::new(),
            history_next: 0,
            witnessed: 0,
            rewrites: Rewrites::new(),
            subjects: BTreeMap::new(),
            caches: BTreeMap::new(),
            opened: crate::lru::Lru::new(OPENED_PAGES),
            queue: crate::offline::Queue::default(),
        }
    }

    /// What partition `p`'s shreds retired, created empty on first use.
    pub(crate) fn subjects(&mut self, p: PartitionId) -> &mut Subjects {
        self.subjects.entry(p).or_default()
    }

    /// The caches for partition `p`, created empty on first use.
    pub(crate) fn cache(&mut self, p: PartitionId) -> &mut PartCache<S> {
        self.caches.entry(p).or_default()
    }

    /// Drops the decrypted transactions and statements kept for `p`, after
    /// a shred or a re-key makes them stale.
    pub(crate) fn forget_views(&mut self, p: PartitionId) {
        let c = self.cache(p);
        c.views.clear();
        c.statements.clear();
    }
}

impl<S, N, B, E> Client<S, N, B, E>
where
    S: CipherSuite,
    N: NodeApi<S>,
    B: BlockStore,
    E: Entropy,
{
    pub(crate) fn live(&self) -> Result<(), KvError> {
        if self.local.poisoned {
            return Err(KvError::Poisoned);
        }
        self.node.live()
    }

    /// Passes on the result of a write to the client's own storage. A failed
    /// one stops the client: there is no retry without re-verifying (doc 03
    /// §3).
    pub(crate) fn poison<T>(&mut self, r: Result<T, KvError>) -> Result<T, KvError> {
        if let Err(KvError::Io(_)) = &r {
            self.local.poisoned = true;
        }
        r
    }

    /// Whether a storage error stopped this client or its node; both must be
    /// reopened.
    pub fn poisoned(&self) -> bool {
        self.live().is_err()
    }

    /// The storage node.
    pub const fn node(&self) -> &N {
        &self.node
    }

    /// The control log.
    pub const fn control(&self) -> &Control<S> {
        &self.local.log.control
    }

    pub(crate) fn part(&self, p: &PartitionId) -> Result<&Part<S>, KvError> {
        self.local.log.part(p)
    }

    // ----- persistence -----

    /// Stores what this client has seen of the logs, to refuse an older one
    /// when it next opens them.
    pub(crate) async fn save_checkpoint(&mut self) -> Result<(), KvError> {
        let cp = self.checkpoint().encode()?;
        let r = async {
            self.local.home.put_frame(F_CHECKPOINT, &cp).await?;
            self.local.home.sync().await
        }
        .await;
        self.poison(r)
    }

    /// Writes the key tree: custody first gets the new root, then the
    /// wrapped tree is made durable, then older roots are destroyed. The
    /// checkpoint goes first, so keys are never destroyed while an older
    /// log would still be accepted.
    pub(crate) async fn persist_keys(&mut self) -> Result<(), KvError> {
        if let Some(m) = &mut self.local.group {
            let secrets = m.encode()?;
            m.changed = false;
            self.local
                .keys
                .set_vault(secrets, &mut self.local.entropy)?;
        }
        let l = &mut self.local;
        let r = l.keys.deposit(&l.custody, &mut l.entropy);
        self.poison(r)?;
        let snap = self.local.keys.snapshot()?;
        let cp = self.checkpoint().encode()?;
        let r = async {
            self.local.home.put_frame(F_CHECKPOINT, &cp).await?;
            self.local.home.put_frame(F_KEYTREE, &snap).await?;
            self.local.home.sync().await
        }
        .await;
        self.poison(r)?;
        let r = self.local.custody.keep_only(self.local.keys.version());
        self.poison(r)
    }

    pub(crate) async fn append_control(&mut self, entry: ControlEntry<S>) -> Result<(), KvError> {
        let (pos, chain) = (entry.pos, entry.chain()?);
        let appended = Box::pin(self.node.append_control(entry)).await?;
        if let Some(missing) = self.settle(appended).await? {
            let i = usize::try_from(pos.to_u64()).map_err(|_| KvError::Corrupt)?;
            confirm(self.local.log.control_heads.get(i) == Some(&chain), missing)?;
        }
        Ok(())
    }

    /// Lets the device's own clock bound the time the node gives: steps
    /// that depend on time use no time more than `AHEAD` (an hour) past it. A node
    /// whose clock is ahead can then neither shred history early nor cut
    /// short a delay (D-244); it can only hold such steps back.
    pub fn set_clock(&mut self, clock: Rc<dyn WallClock>) {
        self.local.clock = Some(clock);
    }

    /// The device's own clock, in milliseconds since the Unix epoch, if it
    /// has one that reads.
    pub(crate) fn wall_now(&self) -> Option<u64> {
        let clock = self.local.clock.as_ref()?;
        clock.now().ok().map(|t| t.to_millis())
    }

    /// The node's time, but no later than the device's clock allows.
    pub(crate) async fn time(&mut self) -> Result<LogTime, KvError> {
        let t = self.node.time().await?;
        let Some(clock) = &self.local.clock else {
            return Ok(t);
        };
        let mine = clock.now().map_err(|_| KvError::Config)?.to_millis();
        Ok(t.min(LogTime::from_u64(mine.saturating_add(AHEAD))))
    }

    /// Has the node reclaim pages nothing refers to any more (D-121).
    pub async fn reclaim(
        &mut self,
        admin: &Signer<S>,
        dead: Vec<S::Digest>,
    ) -> Result<(), KvError> {
        let domain = self.local.log.control.domain().ok_or(KvError::Missing)?;
        let e = &mut self.local.entropy;
        let r = Reclaim::sign(domain, admin.id(), admin.key(), dead, e)?;
        self.node.reclaim(&r).await
    }

    pub(crate) async fn sign_control(
        &mut self,
        admin: &Signer<S>,
        body: Body<S>,
    ) -> Result<(), KvError> {
        self.live()?;
        let t = self.time().await?;
        let entry = self
            .local
            .log
            .control
            .sign(body, t, admin.key(), &mut self.local.entropy)?;
        self.append_control(entry).await
    }

    // ----- creation and control operations -----

    /// Creates a domain on empty storage: the key tree, and the genesis
    /// control entry signed by the first admin.
    pub async fn create(
        node: N,
        home: Vec<B>,
        mut entropy: E,
        custody: Custody<S>,
        domain: DomainId,
        admins: &[&Signer<S>],
        threshold: u8,
    ) -> Result<Self, KvError> {
        let keys = KeyTree::new(&mut entropy)?;
        let home = Store::new(home, node.page_size())?;
        let mut e = Self {
            node,
            local: Local::new(home, entropy, custody, keys),
        };
        e.persist_keys().await?;
        let first = admins.first().ok_or(KvError::Config)?;
        let body = Body::Genesis {
            domain,
            admins: admins.iter().map(|a| a.verifying_key()).collect(),
            threshold,
        };
        e.sign_control(first, body).await?;
        Ok(e)
    }

    /// Adds a principal.
    pub async fn add_principal(
        &mut self,
        admin: &Signer<S>,
        key: sig::VerifyingKey<S>,
        role: kontor_log::control::Role,
    ) -> Result<AuthorId, KvError> {
        let id = id_of(&key);
        self.sign_control(
            admin,
            Body::Add {
                key: alloc::boxed::Box::new(key),
                role,
            },
        )
        .await?;
        Ok(id)
    }

    /// Revokes a principal (D-155), which ends its delegations. Each
    /// partition delegated to it starts a new epoch first, so that the
    /// window keys it holds open nothing ordered from here on. Callers
    /// rotate the epochs of the partitions a member could read
    /// ([`Client::remove_member`]).
    pub async fn revoke(&mut self, admin: &Signer<S>, id: AuthorId) -> Result<(), KvError> {
        let delegated: Vec<PartitionId> = self
            .control()
            .delegations()
            .filter(|d| d.delegate == id)
            .map(|d| d.partition)
            .collect();
        for p in delegated {
            self.rotate_epoch(admin, p).await?;
        }
        self.sign_control(admin, Body::Revoke(id)).await
    }

    /// Grants an admin the right to append shreds (D-182).
    pub async fn grant_shred(&mut self, admin: &Signer<S>, id: AuthorId) -> Result<(), KvError> {
        self.sign_control(admin, Body::ShredGrant(id)).await
    }

    /// Appends a heartbeat, advancing log time (D-173).
    pub async fn heartbeat(&mut self, admin: &Signer<S>) -> Result<(), KvError> {
        self.sign_control(admin, Body::Heartbeat).await
    }

    /// Creates a sealed partition with fresh blinding and epoch keys, and
    /// its genesis tree, rebuilt and cross-checked by two members.
    pub async fn create_partition(
        &mut self,
        admin: &Signer<S>,
        keyspace: KeyspaceId,
        mode: Mode,
        rebuilders: [&Signer<S>; 2],
    ) -> Result<PartitionId, KvError> {
        self.live()?;
        let mut id = [0u8; 16];
        self.local
            .entropy
            .fill(&mut id)
            .map_err(kontor_crypto::CryptoError::Entropy)?;
        let partition = PartitionId::from_bytes(id);
        let b = BlindingKey::generate(&mut self.local.entropy)?;
        self.local
            .create_key(LeafLabel::Blinding(partition), LeafKey::Blinding(b))?;
        let ek = EpochKey::generate(&mut self.local.entropy)?;
        self.local
            .create_key(LeafLabel::Epoch(partition, Epoch::ZERO), LeafKey::Epoch(ek))?;
        self.persist_keys().await?;
        Box::pin(self.publish(admin)).await?;
        let page_size = self.node.page_size();
        self.sign_control(
            admin,
            Body::Partition {
                keyspace,
                partition,
                mode,
                page_size,
            },
        )
        .await?;
        let [r1, r2] = rebuilders;
        let a = self.rebuild(partition, r1).await?;
        let b = self.rebuild(partition, r2).await?;
        self.accept(partition, a, b).await?;
        Ok(partition)
    }

    /// Starts a new epoch for a partition (D-44, D-126): a fresh epoch key,
    /// then the control entry from which older epochs are rejected.
    pub async fn rotate_epoch(
        &mut self,
        admin: &Signer<S>,
        partition: PartitionId,
    ) -> Result<Epoch, KvError> {
        self.live()?;
        let cur = self
            .local
            .log
            .control
            .partition(&partition)
            .ok_or(KvError::Missing)?
            .epoch;
        let next = cur.next()?;
        self.drop_unused_epoch(partition, next)?;
        if self
            .local
            .keys
            .get(&LeafLabel::Epoch(partition, next))
            .is_none()
        {
            let ek = EpochKey::generate(&mut self.local.entropy)?;
            self.local
                .create_key(LeafLabel::Epoch(partition, next), LeafKey::Epoch(ek))?;
            self.persist_keys().await?;
        }
        Box::pin(self.publish(admin)).await?;
        self.sign_control(admin, Body::Rotate(partition, next))
            .await?;
        Ok(next)
    }

    /// The partition's current epoch.
    pub fn epoch(&self, partition: PartitionId) -> Result<Epoch, KvError> {
        Ok(self
            .local
            .log
            .control
            .partition(&partition)
            .ok_or(KvError::Missing)?
            .epoch)
    }

    /// The partition's log head.
    pub fn head(&self, partition: PartitionId) -> Result<Version, KvError> {
        Ok(self.part(&partition)?.head())
    }

    /// Transactions applied as no-ops, with their authors.
    pub fn flags(&self, partition: PartitionId) -> Result<Vec<Flag>, KvError> {
        Ok(self.part(&partition)?.flags.clone())
    }

    /// What a client should remember (D-125).
    pub fn checkpoint(&self) -> Checkpoint<S::Digest> {
        Checkpoint {
            control: (
                self.local.log.control.next(),
                *self.local.log.control.head(),
            ),
            logs: self
                .local
                .log
                .parts
                .iter()
                .map(|(p, part)| (*p, part.head(), part.chain_at(part.head())))
                .collect(),
        }
    }

    // ----- writing -----

    fn blinding(&self, p: PartitionId) -> Result<&BlindingKey<S>, KvError> {
        Keys::new(&self.local.keys)
            .blinding(p)
            .ok_or(KvError::KeyCustody)
    }

    pub(crate) fn subject_tag(&self, p: PartitionId, subject: &[u8]) -> Result<[u8; 16], KvError> {
        let full = self.blinding(p)?.blind(Blind::Subject, subject);
        let mut tag = [0u8; 16];
        for (t, b) in tag.iter_mut().zip(full) {
            *t = b;
        }
        Ok(tag)
    }

    /// The current generation of a subject, creating its secret if needed.
    async fn subject_ref(
        &mut self,
        author: &Signer<S>,
        p: PartitionId,
        subject: &[u8],
    ) -> Result<SubjectRef, KvError> {
        let tag = self.subject_tag(p, subject)?;
        let generation = self.local.subjects(p).generation(&tag);
        let label = LeafLabel::Subject(p, tag, generation);
        if self.local.keys.get(&label).is_none() {
            let s = kontor_crypto::SubjectSecret::generate(&mut self.local.entropy)?;
            self.local.create_key(label, LeafKey::Subject(s))?;
            self.persist_keys().await?;
        }
        Box::pin(self.publish(author)).await?;
        Ok(SubjectRef { tag, generation })
    }

    /// Starts a transaction at the partition's head.
    pub fn begin(&self, partition: PartitionId) -> Result<Txn, KvError> {
        Ok(Txn {
            partition,
            read_version: self.part(&partition)?.head(),
            reads: BTreeSet::new(),
            ops: Vec::new(),
        })
    }

    /// Reads a row in a transaction, recording it in the read set.
    pub async fn txn_get(&mut self, txn: &mut Txn, key: &[u8]) -> Result<Option<Value>, KvError> {
        txn.reads
            .insert(self.blinding(txn.partition)?.blind(Blind::Row, key));
        self.get(txn.partition, key, Some(txn.read_version)).await
    }

    /// Scans `[lo, hi)` in a transaction, recording the rows read and the
    /// leaves covering the range, so later inserts into the range conflict
    /// (doc 04 §2).
    pub async fn txn_scan(
        &mut self,
        txn: &mut Txn,
        lo: &[u8],
        hi: Option<&[u8]>,
    ) -> Result<Vec<(Vec<u8>, Value)>, KvError> {
        let rows = self
            .scan(txn.partition, lo, hi, Some(txn.read_version))
            .await?;
        let p = txn.partition;
        let leaves = self.leaves_covering(p, txn.read_version, lo, hi).await?;
        let b = self.blinding(p)?;
        for (k, _) in &rows {
            txn.reads.insert(b.blind(Blind::Row, k));
        }
        for l in leaves {
            txn.reads.insert(leaf_id(b, l));
        }
        Ok(rows)
    }

    async fn leaves_covering(
        &mut self,
        p: PartitionId,
        at: Version,
        lo: &[u8],
        hi: Option<&[u8]>,
    ) -> Result<Vec<kontor_types::PageNo>, KvError> {
        let node = &mut self.node;
        let Local {
            keys,
            opened,
            log: LogState { parts, .. },
            ..
        } = &mut self.local;
        let mut src = Pages { node, opened };
        let part = parts.get(&p).ok_or(KvError::Missing)?;
        let Some(acc) = part
            .accepted_at(at)
            .or_else(|| part.accepted.first().map(Rc::as_ref))
        else {
            return Ok(Vec::new());
        };
        let k = Keys::new(keys);
        let mut tree = Tree::open(&mut src, &k, acc).await?;
        Ok(tree
            .leaves(&mut src, &k, lo, hi)
            .await?
            .into_iter()
            .map(|(n, _)| n)
            .collect())
    }

    /// Commits a transaction: prepares it as `author` and submits it.
    pub async fn commit(
        &mut self,
        txn: Txn,
        author: &Signer<S>,
    ) -> Result<Ack<S::Digest>, KvError> {
        let prepared = self.prepare_as(author, &txn, true).await?;
        self.submit(&prepared, author).await
    }

    /// Signs a transaction without submitting it: the author's content
    /// statement over commitments, blinded sets, and read version.
    pub async fn prepare(&mut self, author: &Signer<S>, txn: &Txn) -> Result<Prepared<S>, KvError> {
        self.prepare_as(author, txn, false).await
    }

    /// [`Client::prepare`]; `own`: the author will submit it itself, so
    /// the statement is not signed on its own (D-226).
    async fn prepare_as(
        &mut self,
        author: &Signer<S>,
        txn: &Txn,
        own: bool,
    ) -> Result<Prepared<S>, KvError> {
        self.live()?;
        let p = txn.partition;
        // Subjects are sealed under their current generations.
        if self.reads(p) {
            self.resolve_shreds(p).await?;
        }
        let part = self.part(&p)?;
        let mode = part.mode;
        let location = part.location;
        let kind = match mode {
            Mode::Serializable => TxKind::Serializable,
            Mode::Mergeable => TxKind::Mergeable,
        };
        let mut records = Vec::with_capacity(txn.ops.len());
        for op in &txn.ops {
            let (rec, subject) = match (op, mode) {
                (
                    Op::Put {
                        key,
                        value,
                        subject,
                    },
                    Mode::Serializable,
                ) => (
                    Record {
                        op: RecOp::Put,
                        key: key.clone(),
                        value: value.clone(),
                    },
                    subject,
                ),
                (Op::Delete { key, subject }, Mode::Serializable) => (
                    Record {
                        op: RecOp::Delete,
                        key: key.clone(),
                        value: Vec::new(),
                    },
                    subject,
                ),
                (
                    Op::Add {
                        key,
                        delta,
                        subject,
                    },
                    Mode::Mergeable,
                ) => (
                    Record {
                        op: RecOp::CounterAdd,
                        key: key.clone(),
                        value: delta.to_be_bytes().to_vec(),
                    },
                    subject,
                ),
                _ => return Err(KvError::Config),
            };
            let sref = match subject {
                Some(s) => Some(self.subject_ref(author, p, s).await?),
                None => None,
            };
            records.push((rec, sref));
        }
        let write_set = self
            .write_set(
                p,
                txn.read_version,
                records.iter().map(|(r, _)| r.key.as_slice()),
            )
            .await?;
        let read_set: Vec<BlindId> = txn.reads.iter().copied().collect();
        let seq = self.next_seq(author.id(), p);
        let meta = TxMeta {
            location,
            author: author.id(),
            seq,
            kind,
            read_version: txn.read_version,
            read_set,
            write_set,
        };
        self.prepare_records(author, meta, records, own)
    }

    /// Like [`Client::prepare`], with the write set given instead of
    /// computed and no subject rows: for exercising how rebuilds treat a
    /// write set that does not match its records (D-185).
    #[doc(hidden)]
    pub fn prepare_with_write_set(
        &mut self,
        author: &Signer<S>,
        txn: &Txn,
        write_set: Vec<BlindId>,
    ) -> Result<Prepared<S>, KvError> {
        self.live()?;
        let p = txn.partition;
        let part = self.part(&p)?;
        let (location, mode) = (part.location, part.mode);
        let mut records = Vec::with_capacity(txn.ops.len());
        for op in &txn.ops {
            let rec = match op {
                Op::Put {
                    key,
                    value,
                    subject: None,
                } => Record {
                    op: RecOp::Put,
                    key: key.clone(),
                    value: value.clone(),
                },
                Op::Delete { key, subject: None } => Record {
                    op: RecOp::Delete,
                    key: key.clone(),
                    value: Vec::new(),
                },
                Op::Add {
                    key,
                    delta,
                    subject: None,
                } => Record {
                    op: RecOp::CounterAdd,
                    key: key.clone(),
                    value: delta.to_be_bytes().to_vec(),
                },
                _ => return Err(KvError::Config),
            };
            records.push((rec, None));
        }
        let kind = match mode {
            Mode::Serializable => TxKind::Serializable,
            Mode::Mergeable => TxKind::Mergeable,
        };
        let seq = self.next_seq(author.id(), p);
        let meta = TxMeta {
            location,
            author: author.id(),
            seq,
            kind,
            read_version: txn.read_version,
            read_set: txn.reads.iter().copied().collect(),
            write_set,
        };
        self.prepare_records(author, meta, records, false)
    }

    /// A transaction of `author` in serializable partition `p`, under
    /// sequence number `seq`, that reads nothing and deletes a row no one
    /// has: [`VOID`] and 16 random bytes. Ordered, it uses that number, so
    /// that nothing else signed with it can be ordered after. (A
    /// transaction has at least one record.)
    pub(crate) async fn prepare_void(
        &mut self,
        author: &Signer<S>,
        p: PartitionId,
        seq: Seq,
    ) -> Result<Prepared<S>, KvError> {
        self.live()?;
        let mut random = [0u8; 16];
        self.local
            .entropy
            .fill(&mut random)
            .map_err(kontor_crypto::CryptoError::Entropy)?;
        let key = [VOID, random.as_slice()].concat();
        let part = self.part(&p)?;
        if part.mode != Mode::Serializable {
            return Err(KvError::Config);
        }
        let (location, read_version) = (part.location, part.head());
        let write_set = self
            .write_set(p, read_version, core::iter::once(key.as_slice()))
            .await?;
        let meta = TxMeta {
            location,
            author: author.id(),
            seq,
            kind: TxKind::Serializable,
            read_version,
            read_set: Vec::new(),
            write_set,
        };
        let record = Record {
            op: RecOp::Delete,
            key,
            value: Vec::new(),
        };
        self.prepare_records(author, meta, alloc::vec![(record, None)], true)
    }

    pub(crate) fn next_seq(&mut self, author: AuthorId, p: PartitionId) -> Seq {
        let used = self
            .local
            .log
            .parts
            .get(&p)
            .and_then(|part| {
                part.by_tx
                    .range((author, Seq::ZERO)..=(author, Seq::from_u64(u64::MAX)))
                    .next_back()
            })
            .map_or(Seq::ZERO, |((_, s), _)| *s);
        let mine = self
            .local
            .next_seq
            .get(&author)
            .copied()
            .unwrap_or(Seq::ZERO);
        let next = used.next().unwrap_or(used).max(mine);
        self.local
            .next_seq
            .insert(author, next.next().unwrap_or(next));
        next
    }

    pub(crate) fn prepare_records(
        &mut self,
        author: &Signer<S>,
        meta: TxMeta,
        records: Vec<(Record, Option<SubjectRef>)>,
        own: bool,
    ) -> Result<Prepared<S>, KvError> {
        let specs: Vec<RecordSpec<'_, S>> = records
            .iter()
            .map(|(r, _)| RecordSpec {
                record: r.clone(),
                subject: None,
            })
            .collect();
        let (envelope, committed) = if own {
            commit_own(&meta, specs, &mut self.local.entropy)?
        } else {
            commit_and_sign(&meta, specs, author.key(), &mut self.local.entropy)?
        };
        let records = committed
            .into_iter()
            .zip(records)
            .map(|(c, (r, s))| (r, s, c.blind))
            .collect();
        Ok(Prepared {
            partition: meta.location.partition,
            envelope,
            records,
        })
    }

    /// The blinded write set: each key's row ID and the ID of the leaf it
    /// falls in, in the latest tree at or before `at` (doc 04 §2).
    async fn write_set<'k>(
        &mut self,
        p: PartitionId,
        at: Version,
        keys_iter: impl Iterator<Item = &'k [u8]>,
    ) -> Result<Vec<BlindId>, KvError> {
        let node = &mut self.node;
        let Local {
            keys,
            opened,
            log: LogState { parts, .. },
            ..
        } = &mut self.local;
        let mut src = Pages { node, opened };
        let part = parts.get(&p).ok_or(KvError::Missing)?;
        let k = Keys::new(keys);
        let b = k.blinding(p).ok_or(KvError::KeyCustody)?;
        let mut tree = match part
            .accepted_at(at)
            .or_else(|| part.accepted.first().map(Rc::as_ref))
        {
            Some(a) => Some(Tree::open(&mut src, &k, a).await?),
            None => None,
        };
        let mut set = BTreeSet::new();
        for key in keys_iter {
            set.insert(b.blind(Blind::Row, key));
            if let Some(t) = tree.as_mut()
                && let Some(leaf) = t.leaf_for(&mut src, &k, key).await?
            {
                set.insert(leaf_id(b, leaf));
            }
        }
        Ok(set.into_iter().collect())
    }

    /// Submits a prepared transaction, encrypted under the current epoch,
    /// with `submitter` signing the manifest. The submitter is the author,
    /// or a relaying member for a mergeable transaction (doc 14 §8).
    pub async fn submit(
        &mut self,
        prepared: &Prepared<S>,
        submitter: &Signer<S>,
    ) -> Result<Ack<S::Digest>, KvError> {
        let mut tries = RETRIES;
        loop {
            let built = self.assemble(prepared, submitter)?;
            match Box::pin(self.order(built)).await {
                // The epoch rotated or the hour turned since the client last
                // looked: it learns both, and tries again. Near the turn of
                // an hour the node's clock may pass it between two tries.
                Err(KvError::RetiredEpoch) if tries > 0 => {
                    tries = tries.saturating_sub(1);
                    Box::pin(self.catch_up()).await?;
                    self.learn_time().await?;
                }
                r => return r,
            }
        }
    }

    /// Learns the node's time, to tell the delegation window it orders in.
    ///
    /// A device with a clock refuses a node whose time is more than
    /// [`SKEW`] from it: the window a write is sealed for is the node's,
    /// and a node free to choose it could have a day's writes sealed for
    /// the one hour a delegate holds.
    async fn learn_time(&mut self) -> Result<(), KvError> {
        let node = self.node.time().await?;
        let device = self.local.clock.as_ref().and_then(|c| c.now().ok());
        let device = device.map(UnixTime::to_millis);
        if device.is_some_and(|d| d.abs_diff(node.to_u64()) > SKEW) {
            return Err(KvError::Corrupt);
        }
        self.local.node_time = Some((node, device));
        Ok(())
    }

    /// The delegation window the node is likely ordering in: its time as
    /// last learned, moved on by the device's clock; without either, the
    /// time of the partition's newest commit.
    pub(crate) fn window_now(&self, p: PartitionId) -> u64 {
        let device = self.local.clock.as_ref().and_then(|c| c.now().ok());
        let device = device.map(|d| d.to_millis());
        let t = match (self.local.node_time, device) {
            (Some((node, Some(then))), Some(now)) => {
                node.to_u64().saturating_add(now.saturating_sub(then))
            }
            (Some((node, _)), _) => node.to_u64(),
            (None, Some(now)) => now,
            (None, None) => self
                .part(&p)
                .ok()
                .and_then(|part| part.commit(part.head()))
                .map_or(0, |c| c.link.log_time.to_u64()),
        };
        LogTime::from_u64(t).window()
    }

    /// Encrypts a prepared transaction under the current epoch without
    /// submitting it.
    pub fn assemble(
        &mut self,
        prepared: &Prepared<S>,
        submitter: &Signer<S>,
    ) -> Result<BuiltTx<S>, KvError> {
        self.live()?;
        let p = prepared.partition;
        let part = self.part(&p)?;
        let location = part.location;
        let limits = part.limits;
        let epoch = self.epoch(p)?;
        let window = self.window_now(p);
        let k = Keys::new(&self.local.keys);
        let n = k.window(p, epoch, window).ok_or(KvError::KeyCustody)?;
        let mut subject_keys = Vec::with_capacity(prepared.records.len());
        for (_, s, _) in &prepared.records {
            subject_keys.push(match s {
                Some(s) => Some((
                    *s,
                    k.subject_window(p, epoch, window, *s)
                        .ok_or(KvError::KeyCustody)?,
                )),
                None => None,
            });
        }
        let committed: Vec<Committed<'_, S>> = prepared
            .records
            .iter()
            .zip(&subject_keys)
            .map(|((r, _, blind), sk)| Committed {
                spec: RecordSpec {
                    record: r.clone(),
                    subject: sk.as_ref().map(|(s, k)| (*s, k)),
                },
                blind: *blind,
            })
            .collect();
        Ok(assemble(
            prepared.envelope.clone(),
            &committed,
            location,
            (epoch, window),
            n.get(),
            (submitter.id(), submitter.key()),
            &limits,
            &mut self.local.entropy,
        )?)
    }

    /// Orders a built transaction: the storage-node checks, conflict
    /// resolution, then durable append (doc 04 §2–§3, D-185, D-191).
    pub async fn order(&mut self, built: BuiltTx<S>) -> Result<Ack<S::Digest>, KvError> {
        // Boxed: the future holds signatures and pages by value, and every
        // caller up to the application would hold it on its stack.
        let m = built.manifest.manifest();
        let (p, tx) = (m.location.partition, (m.author, m.seq));
        let sent = built.manifest.encode()?;
        let pages = built.pages.into_iter().map(|(b, _)| b).collect();
        let appended = Box::pin(self.node.order(built.manifest, pages)).await?;
        let missing = self.settle(appended).await?;
        let part = self.part(&p)?;
        let position = part.by_tx.get(&tx).copied();
        let position = position.ok_or(missing.unwrap_or(KvError::Corrupt))?;
        if let Some(missing) = missing {
            let c = part.commit(position).ok_or(missing)?;
            confirm(c.manifest.signed().encode()? == sent, missing)?;
        }
        self.resolve_shreds(p).await?;
        Ok(Ack {
            partition: p,
            position,
            chain: self.part(&p)?.chain_at(position),
        })
    }

    /// Follows an entry the node appended: it must extend the log this
    /// client has followed. Everything the client keeps that the entry
    /// makes stale is dropped.
    pub(crate) fn follow(&mut self, a: Appended<S>) -> Result<(), KvError> {
        let c = &mut self.local;
        match a {
            Appended::Control(entry) => {
                c.log.apply_control(&entry)?;
                c.follow_group(&entry)?;
                // A completed shred leaves decrypted transactions stale.
                if let Body::ShredComplete { partition, .. } = &entry.body {
                    c.forget_views(*partition);
                    c.untidy = true;
                }
                // So does a retired partition, whose keys go.
                if let Body::Retire(p) = &entry.body {
                    c.caches.remove(p);
                    c.opened.clear();
                    c.untidy = true;
                }
            }
            Appended::Commit {
                partition,
                commit,
                statement,
            } => {
                let position = commit.link.position;
                c.log.apply_commit(partition, commit, &statement)?;
                // The statement was just verified (signatures, pages,
                // chain), so reads of the transaction's rows from the tree
                // can check them against it without loading and verifying
                // the transaction again.
                c.cache(partition)
                    .statements
                    .put(position, statement.records());
            }
            Appended::Accept(a) => {
                let end = c.log.apply_accept(a.partition, a.root, a.by)?;
                // Verdicts the rebuild records are no longer pending.
                c.cache(a.partition).verdicts.retain(|v, _| *v > end);
            }
            Appended::Rekey(r) => {
                let p = r.partition;
                c.log.apply_rekey(r)?;
                c.rewrites.clear(&p);
                let n = c.log.parts.get(&p).map_or(0, |x| x.rekeys);
                c.keys.set_rekey(p, n);
                c.untidy = true;
                // Pages opened under the old keys go with them.
                c.caches.remove(&p);
                c.opened.clear();
            }
        }
        Ok(())
    }

    /// Follows what a request appended. If the node did not hand it back, the
    /// caller must check that it is in the log, which has now been read. The
    /// error is for when it is not.
    pub(crate) async fn settle(&mut self, r: Reply<S>) -> Result<Option<KvError>, KvError> {
        let missing = match r {
            Reply::Appended(a, id) => return self.follow_frame(a, id).map(|()| None),
            Reply::Logged => KvError::Corrupt,
            Reply::Unsure(e) => e,
        };
        Box::pin(self.catch_up()).await?;
        Ok(Some(missing))
    }

    /// Follows what a node in this process appended in frame `id`.
    fn follow_frame(&mut self, a: Appended<S>, id: u64) -> Result<(), KvError> {
        self.follow(a)?;
        self.local.next_frame = id.checked_add(1).ok_or(KvError::TooLarge)?;
        Ok(())
    }

    /// Adds a frame to the tree that witnesses see.
    fn remember(&mut self, f: &Frame) -> Result<(), KvError> {
        self.local.history.push(leaf(&[&[f.kind], &f.payload]));
        self.local.history_next = f.id.checked_add(1).ok_or(KvError::TooLarge)?;
        Ok(())
    }

    fn head_of_log(&self, key: &NoteKey) -> Head {
        Head {
            origin: key.verifier().name().into(),
            size: self.local.history.size(),
            root: self.local.history.root(),
        }
    }

    /// How far this client has seen the log come, signed, to hand to other
    /// clients of the domain.
    pub async fn gossip(&mut self, key: &NoteKey) -> Result<String, KvError> {
        Box::pin(self.catch_up()).await?;
        Ok(self.head_of_log(key).sign(key))
    }

    /// Publishes the head of this domain's log as this client has seen it in
    /// a tiled transparency log (D-16, D-54), and checks that the log's
    /// checkpoint holds it and extends `seen`, the newest checkpoint of that
    /// log that this domain kept, if any. Then it checks, as
    /// [`compare`](Self::compare) does, every head of this domain that the
    /// log took since `seen`, whichever client anchored it: so a node that
    /// shows two clients two histories is caught once both have anchored.
    /// Returns the checkpoint, to keep.
    pub async fn anchor(
        &mut self,
        log: &mut TileReader<impl Anchors>,
        signers: &Signers<'_>,
        key: &NoteKey,
        seen: Option<&Head>,
    ) -> Result<Anchored, KvError> {
        Box::pin(self.catch_up()).await?;
        let entry = self.head_of_log(key).sign(key);
        let a = anchor::anchor(log, signers, entry.as_bytes(), seen).await;
        let a = a.map_err(anchor_error)?;
        let size = a.checkpoint.size;
        for i in seen.map_or(0, |s| s.size)..size {
            let entry = log.entry(size, i).await.map_err(KvError::Io)?;
            let entry = entry.ok_or(KvError::Rollback)?;
            // Other domains' heads, and anything else, are not this one's.
            let Ok(heard) = str::from_utf8(&entry) else {
                continue;
            };
            if Head::open(heard, key.verifier()).is_some() {
                Box::pin(self.compare(heard, key)).await?;
            }
        }
        Ok(a)
    }

    /// Checks the head anchored as entry `index` of a tiled log against this
    /// client's log, as [`compare`](Self::compare) does: it fails with
    /// [`KvError::Fork`] if that head is of another history, and the anchor
    /// itself fails if the log's checkpoint does not hold it or extend
    /// `seen`.
    pub async fn check_anchor(
        &mut self,
        log: &mut TileReader<impl Tiles>,
        signers: &Signers<'_>,
        index: u64,
        key: &NoteKey,
        seen: Option<&Head>,
    ) -> Result<Anchored, KvError> {
        let bytes = log.tiles().fetch("checkpoint").await.map_err(KvError::Io)?;
        let signed = String::from_utf8(bytes).map_err(|_| KvError::Unauthorized)?;
        let now = signers.open(&signed).ok_or(KvError::Unauthorized)?;
        let entry = log.entry(now.size, index).await.map_err(KvError::Io)?;
        let entry = entry.ok_or(KvError::Rollback)?;
        let a = anchor::check(log, signers, index, &entry, seen).await;
        let a = a.map_err(anchor_error)?;
        let heard = str::from_utf8(&entry).map_err(|_| KvError::Unauthorized)?;
        Box::pin(self.compare(heard, key)).await?;
        Ok(a)
    }

    /// Checks what another client has seen against this one's log, as
    /// [`attest`](Self::attest) does with a witness.
    pub async fn compare(&mut self, heard: &str, key: &NoteKey) -> Result<(), KvError> {
        let other = Head::open(heard, key.verifier()).ok_or(KvError::Unauthorized)?;
        if other.size > self.local.history.size() {
            Box::pin(self.catch_up()).await?;
        }
        match self.local.history.root_at(other.size) {
            None => Err(KvError::Rollback),
            Some(root) if root == other.root => Ok(()),
            Some(_) => Err(KvError::Fork),
        }
    }

    /// Asks a witness whether this log is the one it knows, and the newest
    /// (D-125). Fails with [`KvError::Rollback`] if the node withholds
    /// commits others have seen, and with [`KvError::Fork`] if it shows this
    /// client another history. Once it succeeds, the node can hide none of
    /// what this client has seen from anyone who asks the witness.
    ///
    /// `key` is the one the domain's clients sign this log's heads with.
    /// Returns when the witness signed, in seconds since 1970 by its clock.
    pub async fn attest(
        &mut self,
        witness: &mut impl Cosigner,
        known: &Verifier,
        key: &NoteKey,
    ) -> Result<u64, KvError> {
        let mut old = self.local.witnessed;
        for _ in 0..ATTEST_ATTEMPTS {
            Box::pin(self.read_log()).await?;
            // The witness has seen more than the node shows.
            let proof = self.local.history.proof(old).ok_or(KvError::Rollback)?;
            let head = self.head_of_log(key);
            let (text, signed) = (head.text(), head.sign(key));
            let answer = witness
                .add_checkpoint(&request(old, &proof, &signed))
                .await
                .map_err(KvError::Io)?;
            match answer.status {
                200 => {
                    let time = known.cosigned(&text, &answer.body);
                    self.local.witnessed = head.size;
                    return time.ok_or(KvError::Unauthorized);
                }
                409 => {
                    let size = answer.body.trim_end().parse();
                    old = size.map_err(|_| KvError::Corrupt)?;
                    // A witness that forgot what it signed is no witness.
                    if old < self.local.witnessed {
                        return Err(KvError::Rollback);
                    }
                }
                422 => return Err(KvError::Fork),
                403 | 404 => return Err(KvError::Unauthorized),
                _ => return Err(KvError::Corrupt),
            }
        }
        Err(KvError::Conflict)
    }

    /// Follows every log frame this client has not seen, checking each one:
    /// the node is not trusted.
    pub async fn catch_up(&mut self) -> Result<(), KvError> {
        Box::pin(self.read_log()).await?;
        if self.local.group.is_some() {
            Box::pin(self.settle_keys()).await?;
        }
        // Which writes count depends on the shreds: every client resolves
        // those it has followed before it reads or writes again.
        let ids: Vec<PartitionId> = self.local.log.parts.keys().copied().collect();
        self.resolve_all(&ids).await
    }

    /// Stores the keys other members sent, and destroys those that nobody
    /// needs any more.
    async fn settle_keys(&mut self) -> Result<(), KvError> {
        self.save_group().await?;
        if self.local.untidy {
            self.local.untidy = false;
            let ids: Vec<PartitionId> = self.local.log.parts.keys().copied().collect();
            self.resolve_all(&ids).await?;
            self.clean_keys().await?;
        }
        Ok(())
    }

    async fn resolve_all(&mut self, ids: &[PartitionId]) -> Result<(), KvError> {
        for p in ids {
            if self.reads(*p) {
                self.resolve_shreds(*p).await?;
            }
        }
        Ok(())
    }

    async fn read_log(&mut self) -> Result<(), KvError> {
        // What a node in this process handed over without its frame.
        while self.local.history_next < self.local.next_frame {
            let f = self.node.frame(self.local.history_next).await?;
            let f = f.filter(|f| f.id < self.local.next_frame);
            self.remember(&f.ok_or(KvError::Corrupt)?)?;
        }
        while let Some(f) = self.node.frame(self.local.next_frame).await? {
            if f.id < self.local.next_frame {
                return Err(KvError::Corrupt);
            }
            let Self { node, local } = self;
            let log = &local.log;
            let a = match f.kind {
                F_CONTROL => Some(Appended::Control(Box::new(ControlEntry::decode(
                    &f.payload,
                )?))),
                F_COMMIT => {
                    let frame = CommitFrame::decode(&f.payload)?;
                    let (partition, commit, statement) =
                        verify_commit(log, node, &f.payload, frame).await?;
                    Some(Appended::Commit {
                        partition,
                        commit,
                        statement: Box::new(statement),
                    })
                }
                F_ACCEPT => Some(Appended::Accept(
                    AcceptFrame::decode(&f.payload)?.verify(log)?,
                )),
                F_REWRITE => {
                    local.rewrites.stage(log, &f.payload, node.page_size())?;
                    None
                }
                F_RECERT => Some(Appended::Rekey(local.rewrites.verify(log, &f.payload)?)),
                F_TOMBSTONE | F_VOID | F_RECEIPTS => None,
                _ => return Err(KvError::Corrupt),
            };
            if let Some(a) = a {
                self.follow(a)?;
            }
            self.remember(&f)?;
            self.local.next_frame = self.local.history_next;
        }
        Ok(())
    }

    /// Reads the records of shreds not yet read, which needs keys, and
    /// advances their subjects' generations.
    pub(crate) async fn resolve_shreds(&mut self, p: PartitionId) -> Result<(), KvError> {
        let read = self.local.subjects.get(&p);
        let todo: Vec<Version> = self
            .local
            .log
            .part(&p)?
            .shreds
            .iter()
            .map(|s| s.position)
            .filter(|v| !read.is_some_and(|s| s.targets.contains_key(v)))
            .collect();
        for v in todo {
            let tx = self.view(p, v).await?;
            let target = tx.records.first().and_then(|r| match &r.content {
                RecordContent::Known { record, .. } => record.shred_target(),
                RecordContent::Hidden { .. } | RecordContent::OutOfScope => None,
            });
            if let Some(t) = target {
                let subjects = self.local.subjects(p);
                let g = subjects.generations.entry(t.tag).or_insert(0);
                if t.generation >= *g {
                    *g = t.generation.saturating_add(1);
                }
                subjects.targets.insert(v, t);
            }
        }
        Ok(())
    }

    // ----- reading -----

    /// A committed transaction as this member reads it, verified and cached.
    pub(crate) async fn view(
        &mut self,
        p: PartitionId,
        position: Version,
    ) -> Result<Rc<TxView<S>>, KvError> {
        self.part(&p)?;
        if let Some(v) = self.local.cache(p).views.get(&position) {
            return Ok(v);
        }
        let node = &mut self.node;
        let Local {
            keys,
            log: LogState { parts, control, .. },
            ..
        } = &mut self.local;
        let part = parts.get(&p).ok_or(KvError::Missing)?;
        let commit = part.commit(position).ok_or(KvError::Missing)?;
        let checked =
            kontor_log::check::check_pages(node, &commit.manifest, control, &part.limits).await?;
        let (statement, records) = open_entries(checked, p, &Keys::new(keys))?;
        let view = Rc::new(TxView {
            position,
            statement,
            records,
        });
        let cache = self.local.cache(p);
        cache.statements.put(position, view.statement.records());
        cache.views.put(position, Rc::clone(&view));
        Ok(view)
    }

    /// Sets how many opened tree pages are kept for reads (default 4,096).
    /// Each holds a decrypted page, so the cache takes up to about this
    /// many pages of memory; a miss costs a page read, its hash check, and
    /// its decryption. 0 keeps none.
    pub fn set_page_cache(&mut self, pages: usize) {
        self.local.opened.resize(pages);
    }

    /// Reads `key` as of `at` (default: the head): the latest accepted tree
    /// at or before `at`, then the verified log tail.
    pub async fn get(
        &mut self,
        p: PartitionId,
        key: &[u8],
        at: Option<Version>,
    ) -> Result<Option<Value>, KvError> {
        let rows = self.read(p, key, Some(key), at).await?;
        Ok(rows.into_iter().next().map(|(_, v)| v))
    }

    /// Reads every row in `[lo, hi)` as of `at`, in key order.
    pub async fn scan(
        &mut self,
        p: PartitionId,
        lo: &[u8],
        hi: Option<&[u8]>,
        at: Option<Version>,
    ) -> Result<Vec<(Vec<u8>, Value)>, KvError> {
        self.read(p, lo, hi, at).await
    }

    /// `hi == Some(lo)` reads the single key `lo`.
    async fn read(
        &mut self,
        p: PartitionId,
        lo: &[u8],
        hi: Option<&[u8]>,
        at: Option<Version>,
    ) -> Result<Vec<(Vec<u8>, Value)>, KvError> {
        let rows = self.rows(p, lo, hi, at).await?.into_iter();
        Ok(rows.filter_map(|(k, r)| r.value.map(|v| (k, v))).collect())
    }

    /// The same, with deleted rows, and with whose each row is.
    pub(crate) async fn rows(
        &mut self,
        p: PartitionId,
        lo: &[u8],
        hi: Option<&[u8]>,
        at: Option<Version>,
    ) -> Result<BTreeMap<Vec<u8>, Row>, KvError> {
        self.live()?;
        let head = self.part(&p)?.head();
        let at = at.unwrap_or(head).min(head);
        let single = hi == Some(lo);
        let in_range = |k: &[u8]| {
            if single {
                k == lo
            } else {
                k >= lo && hi.is_none_or(|h| k < h)
            }
        };
        let (rows, base_end) = self.tree_rows(p, at, lo, hi, single).await?;
        let mut rows = rows;
        let mut pos = base_end;
        while pos < at {
            pos = pos.next()?;
            let tx = self.view(p, pos).await?;
            if self.verdict(p, at, &tx).await? != Verdict::Applied {
                continue;
            }
            for r in &tx.records {
                if let RecordContent::Hidden { subject } = &r.content {
                    self.shredded(p, *subject)?;
                }
            }
            if tx
                .records
                .iter()
                .any(|r| r.content == RecordContent::OutOfScope)
            {
                // A delegate cannot read what was written outside its
                // windows: the rows it wrote read as absent from here on, not
                // as their older values.
                let k = Keys::new(&self.local.keys);
                let b = k.blinding(p).ok_or(KvError::KeyCustody)?;
                let written = &tx.statement.statement().write_set;
                for (key, row) in &mut rows {
                    if written.binary_search(&b.blind(Blind::Row, key)).is_ok() {
                        row.value = None;
                    }
                }
            }
            apply_tx(&mut rows, &tx, &in_range);
        }
        Ok(rows)
    }

    /// Rows from the tree, verified, with the tree's end position.
    async fn tree_rows(
        &mut self,
        p: PartitionId,
        at: Version,
        lo: &[u8],
        hi: Option<&[u8]>,
        single: bool,
    ) -> Result<(BTreeMap<Vec<u8>, Row>, Version), KvError> {
        let mut rows = BTreeMap::new();
        let (entries, end) = {
            let node = &mut self.node;
            let Local {
                keys,
                opened,
                log: LogState { parts, .. },
                ..
            } = &mut self.local;
            let mut src = Pages { node, opened };
            let part = parts.get(&p).ok_or(KvError::Missing)?;
            let Some(acc) = part.accepted_at(at) else {
                return Ok((rows, Version::ZERO));
            };
            let k = Keys::new(keys);
            let mut tree = Tree::open(&mut src, &k, acc).await?;
            let entries = if single {
                tree.get(&mut src, &k, lo)
                    .await?
                    .into_iter()
                    .collect::<Vec<_>>()
            } else {
                // Boundary leaves also hold keys outside the range: skip
                // those before paying to decrypt and verify them.
                tree.leaves(&mut src, &k, lo, hi)
                    .await?
                    .into_iter()
                    .flat_map(|(_, e)| e)
                    .filter(|e| match e.origin() {
                        Origin::LeafRecord { key, .. } | Origin::LeafMerged { key, .. } => {
                            key.as_slice() >= lo && hi.is_none_or(|h| key.as_slice() < h)
                        }
                        Origin::Log(_) => true,
                    })
                    .collect()
            };
            (entries, acc.manifest().end)
        };
        for entry in entries {
            let (key, row) = self.verify_leaf_entry(p, end, entry).await?;
            let keep = if single {
                key == lo
            } else {
                key.as_slice() >= lo && hi.is_none_or(|h| key.as_slice() < h)
            };
            if keep && let Some(row) = row {
                rows.insert(key, row);
            }
        }
        Ok((rows, end))
    }

    /// A row a delegate cannot read reads as absent, never as an older value
    /// (D-126). Anyone else is missing a key.
    fn out_of_scope(
        &self,
        p: PartitionId,
        key: Vec<u8>,
    ) -> Result<(Vec<u8>, Option<Row>), KvError> {
        if !Keys::new(&self.local.keys).delegated(p) {
            return Err(KvError::KeyCustody);
        }
        let row = Row {
            value: None,
            subject: None,
        };
        Ok((key, Some(row)))
    }

    /// A row whose subject key is not held is gone if the subject was
    /// shredded. Otherwise this client was never given the key, and must not
    /// take the row for a missing one.
    pub(crate) fn shredded(&self, p: PartitionId, s: SubjectRef) -> Result<(), KvError> {
        let known = self.local.subjects.get(&p);
        if known.is_some_and(|x| x.targets.values().any(|t| *t == s)) {
            Ok(())
        } else {
            Err(KvError::KeyCustody)
        }
    }

    /// Verifies one leaf entry: a record against its author's statement, or
    /// a merged value against the accepted root. `None`: a shredded row.
    pub(crate) async fn verify_leaf_entry(
        &mut self,
        p: PartitionId,
        end: Version,
        entry: kontor_page::entry::Entry<kontor_page::entry::Sealed<S>>,
    ) -> Result<(Vec<u8>, Option<Row>), KvError> {
        match entry.origin().clone() {
            Origin::LeafRecord { key, addr, .. } => {
                let pos = *self
                    .part(&p)?
                    .by_tx
                    .get(&(addr.author, addr.seq))
                    .ok_or(KvError::Missing)?;
                let statement = match self.local.cache(p).statements.get(&pos) {
                    Some(s) => s,
                    None => self.view(p, pos).await?.statement.records(),
                };
                let k = Keys::new(&self.local.keys);
                let Some(n) = k.window(p, addr.epoch, addr.window) else {
                    return self.out_of_scope(p, key);
                };
                let opened = entry.open(n.get())?;
                let subject = opened.subject();
                let opened = match subject {
                    Some(s) if opened.needs_subject_key() => {
                        match k.subject_window(p, addr.epoch, addr.window, s) {
                            Some(sk) => opened.open_subject(&sk)?,
                            None if k.delegated(p) => return self.out_of_scope(p, key),
                            None => return self.shredded(p, s).map(|()| (key, None)),
                        }
                    }
                    _ => opened,
                };
                let v = opened.verify_records(&statement)?;
                let Content::Record(r) = v.into_content() else {
                    return Err(KvError::Corrupt);
                };
                Ok((
                    key,
                    Some(Row {
                        value: Some(Value::Bytes(r.value)),
                        subject,
                    }),
                ))
            }
            Origin::LeafMerged {
                key,
                epoch,
                subject,
                ..
            } => {
                let k = Keys::new(&self.local.keys);
                let opened = match subject {
                    // Merged values are sealed under the epoch's key, which
                    // a delegate does not hold.
                    None if k.delegated(p) => return self.out_of_scope(p, key),
                    None => entry.open(k.entry(p, epoch).ok_or(KvError::KeyCustody)?.get())?,
                    Some(s) => match k.subject_entry(p, epoch, s) {
                        Some(sk) => entry.open(&sk)?,
                        None => return self.shredded(p, s).map(|()| (key, None)),
                    },
                };
                let part = self.part(&p)?;
                let acc = part.accepted_at(end).ok_or(KvError::Corrupt)?;
                let v = opened.verify_merged(acc)?;
                let Content::Merged(bytes) = v.into_content() else {
                    return Err(KvError::Corrupt);
                };
                let n = i64::from_be_bytes(
                    <[u8; 8]>::try_from(bytes.as_slice()).map_err(|_| KvError::Corrupt)?,
                );
                Ok((
                    key,
                    Some(Row {
                        value: Some(Value::Counter(n)),
                        subject,
                    }),
                ))
            }
            Origin::Log(_) => Err(KvError::Corrupt),
        }
    }
}

/// A client being opened. It has its keys, and follows the node's log from
/// the start before it can be used.
pub struct Opening<S: CipherSuite, N, B, E> {
    client: Client<S, N, B, E>,
    /// What the client stored when it was last open.
    checkpoint: Option<Checkpoint<S::Digest>>,
    /// Frame ids of the client's own storage that a crash left unusable.
    unusable: Option<(u64, u64)>,
}

impl<S, N, B, E> Opening<S, N, B, E>
where
    S: CipherSuite,
    N: NodeApi<S>,
    B: BlockStore,
    E: Entropy,
{
    /// A client that holds no keys yet, for a domain that will share some
    /// with it ([`Client::receive_share`]).
    pub async fn guest(
        node: N,
        home: Vec<B>,
        mut entropy: E,
        custody: Custody<S>,
    ) -> Result<Self, KvError> {
        let keys = KeyTree::new(&mut entropy)?;
        let home = Store::new(home, node.page_size())?;
        let mut client = Client {
            node,
            local: Local::new(home, entropy, custody, keys),
        };
        client.persist_keys().await?;
        Ok(Self {
            client,
            checkpoint: None,
            unusable: None,
        })
    }

    /// A client that reads the log again, with keys it did not have.
    pub(crate) const fn again(client: Client<S, N, B, E>, seen: Checkpoint<S::Digest>) -> Self {
        Self {
            client,
            checkpoint: Some(seen),
            unusable: None,
        }
    }

    /// Reads the client's own storage: its keys and its checkpoint.
    pub async fn new(
        node: N,
        home: Vec<B>,
        mut entropy: E,
        custody: Custody<S>,
    ) -> Result<Self, KvError> {
        let mut home = Store::new(home, node.page_size())?;
        let kept = home.scan().await?;
        // The newest stored tree whose root custody still holds. A tree its
        // root does not open was replaced before it was durable.
        let held = custody.versions();
        let mut keys = None;
        for f in kept.frames.iter().rev().filter(|f| f.kind == F_KEYTREE) {
            let mut r = Reader::new(&f.payload);
            let v = u64::from_be_bytes(r.array()?);
            if held.contains(&v)
                && let Some(root) = custody.copy(v, &mut entropy)?
                && let Ok(tree) = KeyTree::open(&f.payload, root)
            {
                keys = Some(tree);
                break;
            }
        }
        let keys = keys.ok_or(KvError::KeyCustody)?;
        let checkpoint = kept
            .frames
            .iter()
            .rfind(|f| f.kind == F_CHECKPOINT)
            .map(|f| Checkpoint::decode(&f.payload))
            .transpose()?;
        let (queue, seqs) = crate::offline::Queue::read(&kept.frames, &keys)?;
        let mut local = Local::new(home, entropy, custody, keys);
        local.queue = queue;
        local.next_seq = seqs;
        Ok(Self {
            client: Client { node, local },
            checkpoint,
            unusable: kept
                .max_id
                .filter(|m| *m >= kept.end)
                .map(|m| (kept.end, m)),
        })
    }

    /// The storage node.
    pub const fn node(&mut self) -> &mut N {
        &mut self.client.node
    }

    /// Follows what a node in this process replayed from frame `id`.
    pub fn follow(&mut self, a: Appended<S>, id: u64) -> Result<(), KvError> {
        self.client.follow_frame(a, id)
    }

    /// As [`Client::attest`], before anything is written.
    pub async fn attest(
        &mut self,
        witness: &mut impl Cosigner,
        known: &Verifier,
        key: &NoteKey,
    ) -> Result<u64, KvError> {
        self.client.attest(witness, known, key).await
    }

    /// Follows a remote node's whole log.
    pub async fn catch_up(&mut self) -> Result<(), KvError> {
        self.client.read_log().await
    }

    /// Follows a remote node's whole log, or, if the node cannot be reached,
    /// as much of it as this client's transport kept: then the client reads
    /// what it saw last, and queues writes ([`Client::queue`]). `false`:
    /// the node could not be reached.
    pub async fn catch_up_or_offline(&mut self) -> Result<bool, KvError> {
        match self.client.read_log().await {
            Ok(()) => Ok(true),
            // Each frame is followed whole or not at all, so the client is
            // as it was after the last one that came.
            Err(KvError::Io(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// What the group stored when this client was last open, if it was in
    /// one.
    pub fn stored_group(&self) -> Result<Option<&[u8]>, KvError> {
        self.client.local.stored_group()
    }

    /// Shares keys through this group, which was loaded from what it stored
    /// or has just applied to join. Must come before
    /// [`catch_up`](Self::catch_up).
    pub fn join(&mut self, group: Box<dyn Group>) -> Result<(), KvError> {
        self.client.local.join(group)
    }

    /// Refuses a log older than what this client has seen: its stored
    /// checkpoint, its keys, and `newer` if the caller kept a checkpoint too.
    /// Nothing has been written or deleted yet.
    pub fn check(&self, newer: Option<&Checkpoint<S::Digest>>) -> Result<(), KvError> {
        for cp in self.checkpoint.iter().chain(newer) {
            self.client.local.log.check_checkpoint(cp)?;
        }
        self.client.check_keys()
    }

    /// Finishes opening, once [`Self::check`] has passed.
    pub async fn finish(self) -> Result<Client<S, N, B, E>, KvError> {
        let mut e = self.client;
        // Only now is it certain which tree is in use: older roots go.
        let r = e.local.custody.keep_only(e.local.keys.version());
        e.poison(r)?;
        if let Some((first, last)) = self.unusable {
            let r = e.local.home.void(first, last).await;
            e.poison(r)?;
        }
        let r = e.local.home.sync_repairs().await;
        e.poison(r)?;
        let ids: Vec<PartitionId> = e.local.log.parts.keys().copied().collect();
        e.resolve_all(&ids).await?;
        e.save_group().await?;
        e.clean_keys().await?;
        Ok(e)
    }
}

/// How often to ask a witness again when other clients got there first.
const ATTEST_ATTEMPTS: u32 = 8;

/// Fails with `missing` unless what the client sent is in the log.
pub(crate) const fn confirm(there: bool, missing: KvError) -> Result<(), KvError> {
    if there { Ok(()) } else { Err(missing) }
}

/// A row while reading: `value: None` means deleted.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Row {
    pub(crate) value: Option<Value>,
    pub(crate) subject: Option<SubjectRef>,
}

/// Applies an applied transaction's records to `rows`.
pub(crate) fn apply_tx<S: CipherSuite>(
    rows: &mut BTreeMap<Vec<u8>, Row>,
    tx: &TxView<S>,
    in_range: &impl Fn(&[u8]) -> bool,
) {
    for r in &tx.records {
        let RecordContent::Known { record, subject } = &r.content else {
            continue;
        };
        match record.op {
            RecOp::Put if in_range(&record.key) => {
                rows.insert(
                    record.key.clone(),
                    Row {
                        value: Some(Value::Bytes(record.value.clone())),
                        subject: *subject,
                    },
                );
            }
            RecOp::Delete if in_range(&record.key) => {
                rows.insert(
                    record.key.clone(),
                    Row {
                        value: None,
                        subject: *subject,
                    },
                );
            }
            RecOp::CounterAdd if in_range(&record.key) => {
                let d = record.delta().unwrap_or(0);
                let e = rows.entry(record.key.clone()).or_insert(Row {
                    value: None,
                    subject: *subject,
                });
                let cur = match e.value {
                    Some(Value::Counter(c)) => c,
                    _ => 0,
                };
                e.value = Some(Value::Counter(cur.saturating_add(d)));
                e.subject = *subject;
            }
            RecOp::Shred => {
                if let Some(t) = record.shred_target() {
                    for row in rows.values_mut().filter(|row| row.subject == Some(t)) {
                        row.value = None;
                    }
                }
            }
            _ => {}
        }
    }
}

fn anchor_error(e: AnchorError) -> KvError {
    match e {
        AnchorError::Io(e) => KvError::Io(e),
        AnchorError::Unsigned => KvError::Unauthorized,
        // The log acknowledged an entry that its checkpoint lacks.
        AnchorError::Missing => KvError::Rollback,
        AnchorError::Fork => KvError::Fork,
    }
}
