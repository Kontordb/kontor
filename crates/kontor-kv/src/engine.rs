//! The engine: control operations, the commit path, verified reads, and
//! crash recovery.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::rc::Rc;
use alloc::vec::Vec;

use kontor_caps::{BlockStore, Entropy, WallClock};
use kontor_crypto::{Blind, BlindingKey, CipherSuite, DigestBytes, EpochKey, sig};
use kontor_page::entry::{Content, Limits, Op as RecOp, Origin, Record, SubjectRef};
use kontor_page::header::Location;
use kontor_page::log::{BlindId, SignedStatement, StatementRecords, TxKind, VerifiedStatement};
use kontor_page::manifest::{
    AcceptedRoot, LogLink, SignedLogManifest, Verdict, VerifiedLogManifest,
};
use kontor_page::page::RawPage;
use kontor_page::txn::{
    BuiltTx, Committed, RecordSpec, TxMeta, assemble, commit_and_sign, commit_own,
};
use kontor_types::{
    AuthorId, ControlPos, DomainId, Epoch, KeyspaceId, LogTime, PageIndex, PageSize, PartitionId,
    Seq, Version,
};

use crate::KvError;
use crate::codec::{Reader, Writer};
use crate::control::{Body, Control, Entry as ControlEntry, Mode, id_of};
use crate::keys::Keys;
use crate::keytree::{Custody, KeyTree, LeafKey, LeafLabel};
use crate::replay::{Checked, RecordContent, TxRecord, open_entries};
use crate::resolver::Resolver;
use crate::store::Store;
use crate::tree::{Pages, Tree, leaf_id};

pub(crate) const F_CONTROL: u8 = 1;
pub(crate) const F_COMMIT: u8 = 2;
pub(crate) const F_ACCEPT: u8 = 3;
pub(crate) const F_KEYTREE: u8 = 4;
pub(crate) const F_REWRITE: u8 = 5;
pub(crate) const F_RECERT: u8 = 6;
pub(crate) const F_TOMBSTONE: u8 = 7;
pub(crate) use crate::store::F_VOID;

/// Clocks may disagree by this much before it is counted (D-131).
const CLOCK_BOUND_MS: u64 = 5_000;

/// Verified, decrypted transactions kept per partition for reads and
/// rebuilds: 4,096, a few KiB each (the hybrid signature dominates).
/// Unbounded, memory grew with the log and kept every record's plaintext.
const VIEWS: usize = 4096;

/// Verified statements' record facts kept per partition: 65,536, about
/// 100 bytes each. A read that misses pays a log-page read and a hybrid
/// signature verification.
const STATEMENTS: usize = 65_536;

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

/// What a client remembers to detect rollback (D-125): control and
/// partition log heads it has seen.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Checkpoint<D> {
    /// Control-log entries seen and the chain hash after the last.
    pub control: (ControlPos, D),
    /// Each partition's log position and chain hash.
    pub logs: Vec<(PartitionId, Version, D)>,
}

/// What recovery found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Recovery {
    /// Frames discarded as never durable (after a gap or a missing page).
    pub discarded: usize,
    /// Why replay stopped early, if it did.
    pub stopped: Option<KvError>,
}

/// A shred's deletion-epoch status (D-118, D-182).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ShredStatus {
    /// Rows are unreadable to honest readers once rebuilt; the secret
    /// still exists.
    Pending,
    /// The subject generation's secret is destroyed.
    Complete,
}

/// A transaction applied as a no-op because its write set did not match
/// its records (D-185), attributed to its author.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Flag {
    /// Where.
    pub position: Version,
    /// Who.
    pub author: AuthorId,
}

/// A signed transaction not yet submitted: kept by an offline author and
/// re-encrypted under the current epoch at submission (doc 14 §8).
pub struct Prepared<S: CipherSuite> {
    pub(crate) partition: PartitionId,
    pub(crate) envelope: SignedStatement<S>,
    pub(crate) records: Vec<(Record, Option<SubjectRef>, [u8; 32])>,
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

/// One committed transaction.
pub(crate) struct Commit<S: CipherSuite> {
    pub(crate) link: LogLink<S::Digest>,
    pub(crate) manifest: VerifiedLogManifest<S>,
}

/// A committed transaction as a member reads it.
pub(crate) struct TxView<S: CipherSuite> {
    pub(crate) position: Version,
    pub(crate) statement: VerifiedStatement<S>,
    pub(crate) records: Vec<TxRecord>,
}

pub(crate) struct ShredRec {
    pub(crate) position: Version,
    /// The generation retired, once the shred record was read.
    pub(crate) target: Option<SubjectRef>,
    pub(crate) status: ShredStatus,
}

/// One partition's state.
pub(crate) struct Part<S: CipherSuite> {
    pub(crate) location: Location,
    pub(crate) limits: Limits,
    pub(crate) mode: Mode,
    pub(crate) commits: Vec<Commit<S>>,
    pub(crate) by_tx: BTreeMap<(AuthorId, Seq), Version>,
    pub(crate) resolver: Resolver,
    pub(crate) accepted: Vec<AcceptedRoot<S>>,
    pub(crate) generations: BTreeMap<[u8; 16], u32>,
    pub(crate) shreds: Vec<ShredRec>,
    pub(crate) progress: BTreeMap<AuthorId, Version>,
    pub(crate) flags: Vec<Flag>,
    /// Re-keys applied (doc 14 §7).
    pub(crate) rekeys: u32,
}

impl<S: CipherSuite> Part<S> {
    pub(crate) fn head(&self) -> Version {
        Version::from_u64(u64::try_from(self.commits.len()).unwrap_or(u64::MAX))
    }

    pub(crate) fn chain_at(&self, v: Version) -> S::Digest {
        self.commit(v)
            .map_or(S::Digest::ZERO, |c| c.link.chain::<S>())
    }

    pub(crate) fn commit(&self, v: Version) -> Option<&Commit<S>> {
        let i = usize::try_from(v.to_u64()).ok()?.checked_sub(1)?;
        self.commits.get(i)
    }

    pub(crate) fn epoch_at(&self, v: Version) -> Epoch {
        self.commit(v)
            .map_or(Epoch::ZERO, |c| c.manifest.manifest().epoch)
    }

    /// The latest accepted tree ending at or before `v`.
    pub(crate) fn accepted_at(&self, v: Version) -> Option<&AcceptedRoot<S>> {
        self.accepted.iter().rev().find(|a| a.manifest().end <= v)
    }

    /// The recorded verdict on position `v`, from the accepted rebuild
    /// covering it (D-195).
    pub(crate) fn recorded(&self, v: Version) -> Option<Verdict> {
        self.accepted
            .iter()
            .find(|a| a.manifest().start < v && v <= a.manifest().end)
            .and_then(|a| {
                a.manifest()
                    .verdicts
                    .iter()
                    .find(|(p, _)| *p == v)
                    .map(|(_, d)| *d)
            })
    }

    /// Whether `s` was retired by a shred before position `v`.
    pub(crate) fn retired_before(&self, s: SubjectRef, v: Version) -> bool {
        self.shreds
            .iter()
            .any(|r| r.target == Some(s) && r.position < v)
    }
}

/// The engine for one domain: a storage node and a client in one process
/// (spec doc 15 §9). The node holds no keys; the client holds the keys and
/// everything that needs them.
pub struct Engine<S: CipherSuite, B, W, E> {
    pub(crate) node: Node<S, B, W>,
    pub(crate) client: Client<S, E>,
}

/// The storage node's state: the mirrors, the control log, each
/// partition's log, resolver and accepted roots, and log time.
pub(crate) struct Node<S: CipherSuite, B, W> {
    pub(crate) store: Store<S, B>,
    pub(crate) clocks: Vec<W>,
    pub(crate) control: Control<S>,
    pub(crate) control_heads: Vec<S::Digest>,
    pub(crate) parts: BTreeMap<PartitionId, Part<S>>,
    pub(crate) last_time: LogTime,
    pub(crate) clock_disagreements: u64,
    pub(crate) poisoned: bool,
}

/// The client's state: key custody, the key tree, entropy, sequence
/// numbers and the offline queue.
pub(crate) struct Client<S: CipherSuite, E> {
    pub(crate) entropy: E,
    pub(crate) custody: Custody<S>,
    pub(crate) keys: KeyTree<S>,
    pub(crate) next_seq: BTreeMap<AuthorId, Seq>,
    pub(crate) pending: Pending<S>,
    /// Per-partition caches of what this client has decrypted and verified.
    pub(crate) caches: BTreeMap<PartitionId, PartCache<S>>,
    /// Tree pages already verified and opened, so a read need not fetch,
    /// hash and decrypt every page on its path again (bench/baseline: that
    /// was most of a point read). Keyed by the accepted root's hash and the
    /// page's hash, as `Page::is_root_of` and `Page::is_child_of` require;
    /// a hit is still checked against where it is used.
    pub(crate) opened: crate::lru::Lru<crate::tree::CacheKey<S::Digest>, crate::tree::Shared<S>>,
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

impl<S: CipherSuite, B, W> Node<S, B, W> {
    fn new(store: Store<S, B>, clocks: Vec<W>) -> Self {
        Self {
            store,
            clocks,
            control: Control::new(),
            control_heads: Vec::new(),
            parts: BTreeMap::new(),
            last_time: LogTime::ZERO,
            clock_disagreements: 0,
            poisoned: false,
        }
    }
}

impl<S: CipherSuite, E> Client<S, E> {
    fn new(entropy: E, custody: Custody<S>, keys: KeyTree<S>) -> Self {
        Self {
            entropy,
            custody,
            keys,
            next_seq: BTreeMap::new(),
            pending: Pending::default(),
            caches: BTreeMap::new(),
            opened: crate::lru::Lru::new(crate::store::OPENED_PAGES),
        }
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

/// A rewritten log link and its encoded manifest, by partition and
/// position.
pub(crate) type Rewrite<D> = (PartitionId, Version, LogLink<D>, Vec<u8>);

/// Rewrites waiting for their re-certification record (doc 14 §7).
pub(crate) struct Pending<S: CipherSuite> {
    pub(crate) rewrites: Vec<Rewrite<S::Digest>>,
}

impl<S: CipherSuite> Default for Pending<S> {
    fn default() -> Self {
        Self {
            rewrites: Vec::new(),
        }
    }
}

fn median(mut v: Vec<u64>) -> Option<u64> {
    v.sort_unstable();
    v.get(v.len().checked_div(2)?).copied()
}

/// Checks a transaction from its page bytes, without storage or keys:
/// what a storage node does before ordering.
pub(crate) fn check_tx<S: CipherSuite>(
    manifest: &VerifiedLogManifest<S>,
    pages: Vec<Vec<u8>>,
    page_size: PageSize,
    control: &Control<S>,
    limits: &Limits,
) -> Result<Checked<S>, KvError> {
    let mut verified = Vec::with_capacity(pages.len());
    for (i, bytes) in pages.into_iter().enumerate() {
        let index = PageIndex::from_u32(u32::try_from(i).map_err(|_| KvError::TooLarge)?);
        verified.push(RawPage::new(bytes, page_size)?.verify_log(manifest, index)?);
    }
    let tx = kontor_page::page::read_transaction(manifest, &verified, limits)?;
    let author = tx.envelope.statement().author;
    let key = &control.principal(&author).ok_or(KvError::Unauthorized)?.key;
    let statement = tx.envelope.verify_with(key, manifest)?;
    Ok(Checked {
        statement,
        entries: tx.entries,
    })
}

impl<S, B, W, E> Engine<S, B, W, E>
where
    S: CipherSuite,
    B: BlockStore,
    W: WallClock,
    E: Entropy,
{
    pub(crate) fn live(&self) -> Result<(), KvError> {
        if self.node.poisoned {
            Err(KvError::Poisoned)
        } else {
            Ok(())
        }
    }

    /// Runs a storage write; any failure poisons the engine (crash-only:
    /// no retry after a failed write or sync without re-verifying, doc 03
    /// §3).
    pub(crate) fn poison<T>(&mut self, r: Result<T, KvError>) -> Result<T, KvError> {
        if let Err(KvError::Io(_)) = &r {
            self.node.poisoned = true;
        }
        r
    }

    /// Log time now: the median of the readable clocks (the node's own and
    /// any witnesses), never below the last log time (D-131).
    pub(crate) fn log_time(&mut self) -> LogTime {
        let readings: Vec<u64> = self
            .node
            .clocks
            .iter()
            .filter_map(|c| c.now().ok())
            .map(|t| t.to_millis())
            .collect();
        if let (Some(lo), Some(hi)) = (readings.iter().min(), readings.iter().max())
            && hi.saturating_sub(*lo) > CLOCK_BOUND_MS
        {
            self.node.clock_disagreements = self.node.clock_disagreements.saturating_add(1);
        }
        let floor = self.node.last_time.max(self.node.control.log_time());
        let t = median(readings).map_or(floor, |m| LogTime::from_u64(m).max(floor));
        self.node.last_time = t;
        t
    }

    /// Whether a storage error poisoned the engine; it must be reopened.
    pub const fn poisoned(&self) -> bool {
        self.node.poisoned
    }

    /// Times the clocks disagreed by more than the bound.
    pub const fn clock_disagreements(&self) -> u64 {
        self.node.clock_disagreements
    }

    /// Pages repaired from a mirror so far.
    pub const fn repairs(&self) -> u64 {
        self.node.store.repairs()
    }

    /// The control log.
    pub const fn control(&self) -> &Control<S> {
        &self.node.control
    }

    pub(crate) fn part(&self, p: &PartitionId) -> Result<&Part<S>, KvError> {
        self.node.parts.get(p).ok_or(KvError::Missing)
    }

    pub(crate) fn part_mut(&mut self, p: &PartitionId) -> Result<&mut Part<S>, KvError> {
        self.node.parts.get_mut(p).ok_or(KvError::Missing)
    }

    // ----- persistence -----

    /// Writes the key tree: custody first gets the new root, then the
    /// wrapped tree is made durable, then older roots are destroyed.
    pub(crate) async fn persist_keys(&mut self) -> Result<(), KvError> {
        self.client
            .keys
            .deposit(&self.client.custody, &mut self.client.entropy)?;
        let snap = self.client.keys.snapshot()?;
        let r = async {
            self.node.store.put_frame(F_KEYTREE, &snap).await?;
            self.node.store.sync().await
        }
        .await;
        self.poison(r)?;
        self.client.custody.keep_only(self.client.keys.version());
        Ok(())
    }

    pub(crate) async fn write_frame(&mut self, kind: u8, payload: &[u8]) -> Result<(), KvError> {
        let r = async {
            self.node.store.put_frame(kind, payload).await?;
            self.node.store.sync().await
        }
        .await;
        self.poison(r)
    }

    pub(crate) async fn append_control(&mut self, entry: ControlEntry<S>) -> Result<(), KvError> {
        let bytes = entry.encode()?;
        self.write_frame(F_CONTROL, &bytes).await?;
        self.apply_control(&entry)
    }

    pub(crate) fn apply_control(&mut self, e: &ControlEntry<S>) -> Result<(), KvError> {
        self.node.control.apply(e)?;
        self.node.control_heads.push(*self.node.control.head());
        match &e.body {
            Body::Partition {
                keyspace,
                partition,
                mode,
                page_size,
            } => {
                let domain = self.node.control.domain().ok_or(KvError::Corrupt)?;
                let location = Location {
                    domain,
                    keyspace: *keyspace,
                    partition: *partition,
                };
                self.node.parts.insert(
                    *partition,
                    Part {
                        location,
                        limits: Limits::new(*page_size)?,
                        mode: *mode,
                        commits: Vec::new(),
                        by_tx: BTreeMap::new(),
                        resolver: Resolver::default(),
                        accepted: Vec::new(),
                        generations: BTreeMap::new(),
                        shreds: Vec::new(),
                        progress: BTreeMap::new(),
                        flags: Vec::new(),
                        rekeys: 0,
                    },
                );
            }
            Body::ShredComplete {
                partition,
                position,
            } => {
                let part = self.part_mut(partition)?;
                for s in part.shreds.iter_mut().filter(|s| s.position == *position) {
                    s.status = ShredStatus::Complete;
                }
                self.client.forget_views(*partition);
            }
            _ => {}
        }
        Ok(())
    }

    async fn sign_control(&mut self, admin: &Signer<S>, body: Body<S>) -> Result<(), KvError> {
        self.live()?;
        let t = self.log_time();
        let entry = self
            .node
            .control
            .sign(body, t, admin.key(), &mut self.client.entropy)?;
        self.append_control(entry).await
    }

    // ----- creation and control operations -----

    /// Creates a domain on empty storage: the key tree, and the genesis
    /// control entry signed by the first admin.
    #[expect(
        clippy::too_many_arguments,
        reason = "the capabilities and the domain's founding facts"
    )]
    pub async fn create(
        mirrors: Vec<B>,
        page_size: PageSize,
        clocks: Vec<W>,
        mut entropy: E,
        custody: Custody<S>,
        domain: DomainId,
        admins: &[&Signer<S>],
        threshold: u8,
    ) -> Result<Self, KvError> {
        let keys = KeyTree::new(&mut entropy)?;
        let mut e = Self {
            node: Node::new(Store::new(mirrors, page_size)?, clocks),
            client: Client::new(entropy, custody, keys),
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
        role: crate::control::Role,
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

    /// Revokes a principal (D-155). Callers rotate the epochs of the
    /// partitions it could write.
    pub async fn revoke(&mut self, admin: &Signer<S>, id: AuthorId) -> Result<(), KvError> {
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
        self.client
            .entropy
            .fill(&mut id)
            .map_err(kontor_crypto::CryptoError::Entropy)?;
        let partition = PartitionId::from_bytes(id);
        let b = BlindingKey::generate(&mut self.client.entropy)?;
        self.client.keys.insert(
            LeafLabel::Blinding(partition),
            LeafKey::Blinding(b),
            &mut self.client.entropy,
        )?;
        let ek = EpochKey::generate(&mut self.client.entropy)?;
        self.client.keys.insert(
            LeafLabel::Epoch(partition, Epoch::ZERO),
            LeafKey::Epoch(ek),
            &mut self.client.entropy,
        )?;
        self.persist_keys().await?;
        let page_size = self.node.store.page_size();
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
            .node
            .control
            .partition(&partition)
            .ok_or(KvError::Missing)?
            .epoch;
        let next = cur.next()?;
        if self
            .client
            .keys
            .get(&LeafLabel::Epoch(partition, next))
            .is_none()
        {
            let ek = EpochKey::generate(&mut self.client.entropy)?;
            self.client.keys.insert(
                LeafLabel::Epoch(partition, next),
                LeafKey::Epoch(ek),
                &mut self.client.entropy,
            )?;
            self.persist_keys().await?;
        }
        self.sign_control(admin, Body::Rotate(partition, next))
            .await?;
        Ok(next)
    }

    /// The partition's current epoch.
    pub fn epoch(&self, partition: PartitionId) -> Result<Epoch, KvError> {
        Ok(self
            .node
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
            control: (self.node.control.next(), *self.node.control.head()),
            logs: self
                .node
                .parts
                .iter()
                .map(|(p, part)| (*p, part.head(), part.chain_at(part.head())))
                .collect(),
        }
    }

    // ----- writing -----

    fn blinding(&self, p: PartitionId) -> Result<&BlindingKey<S>, KvError> {
        Keys::new(&self.client.keys)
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
    async fn subject_ref(&mut self, p: PartitionId, subject: &[u8]) -> Result<SubjectRef, KvError> {
        let tag = self.subject_tag(p, subject)?;
        let generation = self.part(&p)?.generations.get(&tag).copied().unwrap_or(0);
        let label = LeafLabel::Subject(p, tag, generation);
        if self.client.keys.get(&label).is_none() {
            let s = kontor_crypto::SubjectSecret::generate(&mut self.client.entropy)?;
            self.client
                .keys
                .insert(label, LeafKey::Subject(s), &mut self.client.entropy)?;
            self.persist_keys().await?;
        }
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
        let Node { store, parts, .. } = &mut self.node;
        let Client { keys, opened, .. } = &mut self.client;
        let mut src = Pages { store, opened };
        let part = parts.get(&p).ok_or(KvError::Missing)?;
        let Some(acc) = part.accepted_at(at).or_else(|| part.accepted.first()) else {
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

    /// [`Engine::prepare`]; `own`: the author will submit it itself, so
    /// the statement is not signed on its own (P-39).
    async fn prepare_as(
        &mut self,
        author: &Signer<S>,
        txn: &Txn,
        own: bool,
    ) -> Result<Prepared<S>, KvError> {
        self.live()?;
        let p = txn.partition;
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
                Some(s) => Some(self.subject_ref(p, s).await?),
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

    /// Like [`Engine::prepare`], with the write set given instead of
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

    pub(crate) fn next_seq(&mut self, author: AuthorId, p: PartitionId) -> Seq {
        let used = self
            .node
            .parts
            .get(&p)
            .and_then(|part| {
                part.by_tx
                    .range((author, Seq::ZERO)..=(author, Seq::from_u64(u64::MAX)))
                    .next_back()
            })
            .map_or(Seq::ZERO, |((_, s), _)| *s);
        let mine = self
            .client
            .next_seq
            .get(&author)
            .copied()
            .unwrap_or(Seq::ZERO);
        let next = used.next().unwrap_or(used).max(mine);
        self.client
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
            commit_own(&meta, specs, &mut self.client.entropy)?
        } else {
            commit_and_sign(&meta, specs, author.key(), &mut self.client.entropy)?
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
        let Node { store, parts, .. } = &mut self.node;
        let Client { keys, opened, .. } = &mut self.client;
        let mut src = Pages { store, opened };
        let part = parts.get(&p).ok_or(KvError::Missing)?;
        let k = Keys::new(keys);
        let b = k.blinding(p).ok_or(KvError::KeyCustody)?;
        let mut tree = match part.accepted_at(at).or_else(|| part.accepted.first()) {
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
        let built = self.assemble(prepared, submitter)?;
        self.order(built).await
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
        let k = Keys::new(&self.client.keys);
        let n = k.entry(p, epoch).ok_or(KvError::KeyCustody)?;
        let mut subject_keys = Vec::with_capacity(prepared.records.len());
        for (_, s, _) in &prepared.records {
            subject_keys.push(match s {
                Some(s) => Some((
                    *s,
                    k.subject_entry(p, epoch, *s).ok_or(KvError::KeyCustody)?,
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
            epoch,
            n.get(),
            (submitter.id(), submitter.key()),
            &limits,
            &mut self.client.entropy,
        )?)
    }

    /// Orders a built transaction: the storage-node checks, conflict
    /// resolution, then durable append (doc 04 §2–§3, D-185, D-191).
    pub async fn order(&mut self, built: BuiltTx<S>) -> Result<Ack<S::Digest>, KvError> {
        self.live()?;
        let submitter = built.manifest.submitter();
        let key = self.node.control.writer(&submitter)?;
        let manifest = built.manifest.verify(key)?;
        let p = manifest.manifest().location.partition;
        let pages: Vec<Vec<u8>> = built.pages.into_iter().map(|(b, _)| b).collect();
        let checked = {
            let part = self.part(&p)?;
            check_tx(
                &manifest,
                pages.clone(),
                self.node.store.page_size(),
                &self.node.control,
                &part.limits,
            )?
        };
        let position = self.part(&p)?.head().next()?;
        self.admit(p, &manifest, &checked.statement, position, true)?;
        let link = LogLink {
            position,
            log_time: self.log_time(),
            control: self.node.control.next(),
            manifest: *manifest.hash(),
            prev: self.part(&p)?.chain_at(self.part(&p)?.head()),
        };
        let mut frame = Writer::new();
        frame
            .put(&p.to_bytes())
            .bytes32(&link.encode())?
            .bytes32(&manifest.signed().encode()?)?
            .len16(pages.len())?;
        for page in &pages {
            frame.bytes32(trimmed(page))?;
        }
        let frame = frame.finish();
        let embedded: Vec<(S::Digest, usize, usize)> = manifest
            .manifest()
            .pages
            .iter()
            .copied()
            .zip(CommitFrame::<S>::decode(&frame)?.pages)
            .map(|(h, (offset, len))| (h, offset, len))
            .collect();
        let r = async {
            self.node
                .store
                .put_frame_with_pages(F_COMMIT, &frame, &embedded)
                .await?;
            self.node.store.sync().await
        }
        .await;
        self.poison(r)?;
        self.apply_commit(p, link, manifest, checked)?;
        self.resolve_shreds(p).await?;
        let chain = self.part(&p)?.chain_at(position);
        Ok(Ack {
            partition: p,
            position,
            chain,
        })
    }

    /// The ordering checks. `fresh` is false during recovery, when the
    /// epoch may since have rotated.
    pub(crate) fn admit(
        &self,
        p: PartitionId,
        manifest: &VerifiedLogManifest<S>,
        statement: &VerifiedStatement<S>,
        position: Version,
        fresh: bool,
    ) -> Result<(), KvError> {
        let part = self.part(&p)?;
        let config = self.node.control.partition(&p).ok_or(KvError::Missing)?;
        let m = manifest.manifest();
        let s = statement.statement();
        if m.location != part.location {
            return Err(KvError::Unauthorized);
        }
        if fresh && m.epoch != config.epoch {
            return Err(KvError::RetiredEpoch);
        }
        self.node.control.writer(&manifest.signed().submitter())?;
        match s.kind {
            TxKind::Shred => {
                self.node.control.shredder(&s.author)?;
            }
            _ => {
                self.node.control.writer(&s.author)?;
            }
        }
        if manifest.signed().submitter() != s.author && s.kind != TxKind::Mergeable {
            return Err(KvError::Unauthorized);
        }
        match (part.mode, s.kind) {
            (Mode::Serializable, TxKind::Serializable | TxKind::Shred)
            | (Mode::Mergeable, TxKind::Mergeable | TxKind::Shred) => {}
            _ => return Err(KvError::Unauthorized),
        }
        if part.resolver.is_used(s.author, s.seq) {
            return Err(KvError::Duplicate);
        }
        if s.read_version >= position {
            return Err(KvError::Corrupt);
        }
        if s.kind == TxKind::Serializable {
            part.resolver.check(&s.read_set, s.read_version)?;
        }
        Ok(())
    }

    pub(crate) fn apply_commit(
        &mut self,
        p: PartitionId,
        link: LogLink<S::Digest>,
        manifest: VerifiedLogManifest<S>,
        checked: Checked<S>,
    ) -> Result<(), KvError> {
        let s = checked.statement.statement().clone();
        let part = self.part_mut(&p)?;
        if link.position != part.head().next()? || link.prev != part.chain_at(part.head()) {
            return Err(KvError::Corrupt);
        }
        part.resolver
            .record(s.author, s.seq, &s.write_set, link.position);
        part.by_tx.insert((s.author, s.seq), link.position);
        if s.kind == TxKind::Shred {
            part.shreds.push(ShredRec {
                position: link.position,
                target: None,
                status: ShredStatus::Pending,
            });
        }
        let position = link.position;
        part.commits.push(Commit { link, manifest });
        // The statement was just verified (signatures, pages, chain), so
        // reads of the transaction's rows from the tree can check them
        // against it without loading and verifying the transaction again.
        self.client
            .cache(p)
            .statements
            .put(position, checked.statement.records());
        Ok(())
    }

    /// Reads the records of shreds not yet read, which needs keys, and
    /// advances their subjects' generations.
    pub(crate) async fn resolve_shreds(&mut self, p: PartitionId) -> Result<(), KvError> {
        let todo: Vec<Version> = self
            .part(&p)?
            .shreds
            .iter()
            .filter(|s| s.target.is_none())
            .map(|s| s.position)
            .collect();
        for v in todo {
            let tx = self.view(p, v).await?;
            let target = tx.records.first().and_then(|r| match &r.content {
                RecordContent::Known { record, .. } => record.shred_target(),
                RecordContent::Hidden { .. } => None,
            });
            let part = self.part_mut(&p)?;
            if let Some(t) = target {
                let g = part.generations.entry(t.tag).or_insert(0);
                if t.generation >= *g {
                    *g = t.generation.saturating_add(1);
                }
            }
            for s in part.shreds.iter_mut().filter(|s| s.position == v) {
                s.target = target;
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
        if let Some(v) = self.client.cache(p).views.get(&position) {
            return Ok(v);
        }
        let Node {
            store,
            parts,
            control,
            ..
        } = &mut self.node;
        let Client { keys, .. } = &mut self.client;
        let part = parts.get(&p).ok_or(KvError::Missing)?;
        let commit = part.commit(position).ok_or(KvError::Missing)?;
        let checked =
            crate::replay::check_pages(store, &commit.manifest, control, &part.limits).await?;
        let (statement, records) = open_entries(checked, p, &Keys::new(keys))?;
        let view = Rc::new(TxView {
            position,
            statement,
            records,
        });
        let cache = self.client.cache(p);
        cache.statements.put(position, view.statement.records());
        cache.views.put(position, Rc::clone(&view));
        Ok(view)
    }

    /// Sets how many opened tree pages are kept for reads (default 4,096).
    /// Each holds a decrypted page, so the cache takes up to about this
    /// many pages of memory; a miss costs a page read, its hash check, and
    /// its decryption. 0 keeps none.
    pub fn set_page_cache(&mut self, pages: usize) {
        self.client.opened.resize(pages);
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
            apply_tx(&mut rows, &tx, &in_range);
        }
        Ok(rows
            .into_iter()
            .filter_map(|(k, r)| r.value.map(|v| (k, v)))
            .collect())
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
            let Node { store, parts, .. } = &mut self.node;
            let Client { keys, opened, .. } = &mut self.client;
            let mut src = Pages { store, opened };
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
                let statement = match self.client.cache(p).statements.get(&pos) {
                    Some(s) => s,
                    None => self.view(p, pos).await?.statement.records(),
                };
                let k = Keys::new(&self.client.keys);
                let n = k.entry(p, addr.epoch).ok_or(KvError::KeyCustody)?;
                let opened = entry.open(n.get())?;
                let subject = opened.subject();
                let opened = match subject {
                    Some(s) if opened.needs_subject_key() => {
                        match k.subject_entry(p, addr.epoch, s) {
                            Some(sk) => opened.open_subject(&sk)?,
                            None => return Ok((key, None)),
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
                let k = Keys::new(&self.client.keys);
                let opened = match subject {
                    None => entry.open(k.entry(p, epoch).ok_or(KvError::KeyCustody)?.get())?,
                    Some(s) => match k.subject_entry(p, epoch, s) {
                        Some(sk) => entry.open(&sk)?,
                        None => return Ok((key, None)),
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

    // ----- recovery -----

    /// Opens a domain from storage: re-verifies every frame, page,
    /// signature, and chain, and checks the result against `checkpoint`.
    pub async fn open(
        mirrors: Vec<B>,
        page_size: PageSize,
        clocks: Vec<W>,
        entropy: E,
        custody: Custody<S>,
        checkpoint: Option<&Checkpoint<S::Digest>>,
    ) -> Result<(Self, Recovery), KvError> {
        let mut store = Store::new(mirrors, page_size)?;
        let scan = store.scan().await?;
        // Keys first: the newest stored tree whose root custody still holds.
        let held = custody.versions();
        let mut keys = None;
        for f in scan.frames.iter().rev().filter(|f| f.kind == F_KEYTREE) {
            let mut r = Reader::new(&f.payload);
            let v = u64::from_be_bytes(r.array()?);
            if held.contains(&v)
                && let Some(root) = custody.take(v)
            {
                keys = Some(KeyTree::open(&f.payload, root)?);
                break;
            }
        }
        let keys = keys.ok_or(KvError::KeyCustody)?;
        let mut e = Self {
            node: Node::new(store, clocks),
            client: Client::new(entropy, custody, keys),
        };
        e.client
            .keys
            .deposit(&e.client.custody, &mut e.client.entropy)?;
        e.client.custody.keep_only(e.client.keys.version());
        let total = scan.frames.len();
        let mut applied = 0usize;
        let mut first = scan.end;
        let mut stopped = None;
        for f in scan.frames {
            if let Err(err) = e.replay_frame(f.id, f.kind, &f.payload).await {
                if matches!(err, KvError::Io(_)) {
                    return Err(err);
                }
                first = f.id;
                stopped = Some(err);
                break;
            }
            applied = applied.saturating_add(1);
        }
        e.node.store.keep_embedding_frames();
        let discarded = total.saturating_sub(applied).saturating_add(scan.discarded);
        // The checkpoint is checked before anything is written: a recovery
        // that falls short of it must not void the frames it could not
        // read, which may be acknowledged commits.
        if let Some(cp) = checkpoint {
            e.check_checkpoint(cp)?;
        }
        if let Some(max) = scan.max_id.filter(|m| *m >= first) {
            // Frames from the first unusable one on are void: later frames
            // are numbered past every id seen, and a void marker records
            // the range so a later scan skips it.
            let mut w = Writer::new();
            w.put(&first.to_be_bytes()).put(&max.to_be_bytes());
            e.node.store.set_next_frame(max.saturating_add(1));
            e.write_frame(F_VOID, &w.finish()).await?;
        }
        // Scrub: every page the recovered state references gets a copy on
        // each mirror.
        let referenced: BTreeSet<S::Digest> = e
            .node
            .parts
            .values()
            .flat_map(|part| {
                let log = part
                    .commits
                    .iter()
                    .flat_map(|c| c.manifest.manifest().pages.iter().copied());
                let tree = part
                    .accepted
                    .iter()
                    .flat_map(|a| a.manifest().pages.iter().map(|(_, h)| *h));
                log.chain(tree).collect::<Vec<_>>()
            })
            .collect();
        for h in &referenced {
            match e.node.store.replicate(h).await {
                Ok(()) | Err(KvError::DataLoss | KvError::Missing) => {}
                Err(err) => return Err(err),
            }
        }
        // Scrub copies count only once durable.
        let r = e.node.store.sync_repairs().await;
        e.poison(r)?;
        let ids: Vec<PartitionId> = e.node.parts.keys().copied().collect();
        for p in &ids {
            e.resolve_shreds(*p).await?;
        }
        e.clean_keys().await?;
        e.node.last_time = e
            .node
            .parts
            .values()
            .filter_map(|p| p.commits.last())
            .map(|c| c.link.log_time)
            .max()
            .unwrap_or(LogTime::ZERO);
        Ok((e, Recovery { discarded, stopped }))
    }

    fn check_checkpoint(&self, cp: &Checkpoint<S::Digest>) -> Result<(), KvError> {
        let (pos, head) = cp.control;
        if pos != ControlPos::ZERO {
            let i = usize::try_from(pos.to_u64())
                .map_err(|_| KvError::Rollback)?
                .checked_sub(1)
                .ok_or(KvError::Rollback)?;
            if self.node.control_heads.get(i) != Some(&head) {
                return Err(KvError::Rollback);
            }
        }
        for (p, v, chain) in &cp.logs {
            let part = self.node.parts.get(p).ok_or(KvError::Rollback)?;
            if *v > part.head() || part.chain_at(*v) != *chain {
                return Err(KvError::Rollback);
            }
        }
        Ok(())
    }

    async fn replay_frame(&mut self, id: u64, kind: u8, payload: &[u8]) -> Result<(), KvError> {
        match kind {
            F_CONTROL => {
                let entry = ControlEntry::decode(payload)?;
                self.apply_control(&entry)
            }
            F_COMMIT => self.replay_commit(id, payload).await,
            F_ACCEPT => self.replay_accept(payload),
            F_KEYTREE => Ok(()),
            F_REWRITE => self.replay_rewrite(payload),
            F_RECERT => self.replay_recert(payload).await,
            F_TOMBSTONE => self.replay_tombstone(payload),
            F_VOID => Ok(()),
            _ => Err(KvError::Corrupt),
        }
    }

    async fn replay_commit(&mut self, id: u64, payload: &[u8]) -> Result<(), KvError> {
        let CommitFrame {
            partition: p,
            link,
            signed,
            pages,
        } = CommitFrame::<S>::decode(payload)?;
        let key = &self
            .node
            .control
            .principal(&signed.submitter())
            .ok_or(KvError::Unauthorized)?
            .key;
        let manifest = signed.verify(key)?;
        if link.manifest != *manifest.hash() {
            return Err(KvError::Corrupt);
        }
        let checked = {
            let Node {
                store,
                parts,
                control,
                ..
            } = &mut self.node;
            let part = parts.get(&p).ok_or(KvError::Missing)?;
            if pages.is_empty() {
                crate::replay::check_pages(store, &manifest, control, &part.limits).await?
            } else {
                let len = store.page_size().to_usize().map_err(|_| KvError::Config)?;
                let bytes = pages
                    .iter()
                    .map(|(offset, n)| {
                        let mut b = payload
                            .get(*offset..offset.saturating_add(*n))
                            .ok_or(KvError::Corrupt)?
                            .to_vec();
                        if b.len() > len {
                            return Err(KvError::Corrupt);
                        }
                        b.resize(len, 0);
                        Ok(b)
                    })
                    .collect::<Result<Vec<_>, KvError>>()?;
                check_tx(&manifest, bytes, store.page_size(), control, &part.limits)?
            }
        };
        self.admit(p, &manifest, &checked.statement, link.position, false)?;
        if link.control > self.node.control.next() {
            return Err(KvError::Corrupt);
        }
        let hashes = manifest.manifest().pages.clone();
        self.apply_commit(p, link, manifest, checked)?;
        for (h, (offset, n)) in hashes.into_iter().zip(pages) {
            self.node.store.embed(h, id, offset, n);
        }
        Ok(())
    }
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

/// A page with its trailing zero bytes dropped: how a commit frame embeds
/// its log pages, whose bodies end in zero padding (P-39). Reading pads
/// them back to the page size, and the page hash is checked as usual.
fn trimmed(page: &[u8]) -> &[u8] {
    let n = page
        .iter()
        .rposition(|b| *b != 0)
        .map_or(0, |i| i.saturating_add(1));
    page.get(..n).unwrap_or(page)
}

/// A commit frame's payload: partition, log link, signed log manifest,
/// then the transaction's log pages, trimmed (ENGINE.md).
struct CommitFrame<S: CipherSuite> {
    partition: PartitionId,
    link: LogLink<S::Digest>,
    signed: SignedLogManifest<S>,
    /// Each embedded page's offset and length in the payload, in page
    /// order. Empty: the pages are stored on their own.
    pages: Vec<(usize, usize)>,
}

impl<S: CipherSuite> CommitFrame<S> {
    fn decode(payload: &[u8]) -> Result<Self, KvError> {
        let mut r = Reader::new(payload);
        let partition = PartitionId::from_bytes(r.array()?);
        let link = LogLink::decode(r.bytes32()?)?;
        let signed = SignedLogManifest::<S>::decode(r.bytes32()?)?;
        let n = r.u16()?;
        let mut pages = Vec::with_capacity(usize::from(n));
        for _ in 0..n {
            let len = r.len32()?;
            let offset = payload
                .len()
                .checked_sub(r.remaining())
                .ok_or(KvError::Corrupt)?;
            r.take(len)?;
            pages.push((offset, len));
        }
        r.finish()?;
        if !pages.is_empty() && pages.len() != signed.manifest().pages.len() {
            return Err(KvError::Corrupt);
        }
        Ok(Self {
            partition,
            link,
            signed,
            pages,
        })
    }
}
