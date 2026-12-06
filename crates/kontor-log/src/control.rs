//! The control log (D-150, D-173): signed, hash-chained, plaintext entries
//! for facts storage nodes act on (membership, revocation, grants,
//! partitions, epoch rotation, log time, shred completion). It holds no
//! tenant data.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use kontor_caps::Entropy;
use kontor_crypto::kem::EncapsKey;
use kontor_crypto::{CipherSuite, DigestBytes, Label, SigContext, hash, sig};
use kontor_types::{
    AuthorId, ControlPos, DomainId, Epoch, KeyspaceId, LogTime, PageSize, PartitionId, Version,
};

use crate::KvError;
use crate::codec::{Reader, Writer};
use crate::domain::{Parent, Policy, Share, Terms};
use crate::recovery::{Approval, Plan, Recovery};

/// What a principal may do (D-145: delegates never rebuild).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    /// Signs control entries and re-certifications; may hold shred grants.
    Admin,
    /// Writes, relays, and rebuilds.
    Member,
    /// Reads within its grant; cannot write or rebuild.
    Delegate,
}

/// Consistency mode of a keyspace (doc 04 §4).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    /// Strictly serializable.
    Serializable,
    /// Mergeable (CRDT) writes.
    Mergeable,
}

/// A control-log entry's content.
pub enum Body<S: CipherSuite> {
    /// The first entry: the domain and its admins, with the
    /// re-certification threshold (D-143).
    Genesis {
        /// The domain.
        domain: DomainId,
        /// Admin keys.
        admins: Vec<sig::VerifyingKey<S>>,
        /// Admin signatures a re-certification needs.
        threshold: u8,
    },
    /// Adds a principal.
    Add {
        /// Its key.
        key: alloc::boxed::Box<sig::VerifyingKey<S>>,
        /// Its role.
        role: Role,
    },
    /// Revokes a principal from this position on (D-155).
    Revoke(AuthorId),
    /// Grants an admin the right to append shreds (D-182).
    ShredGrant(AuthorId),
    /// Creates a sealed partition.
    Partition {
        /// Its keyspace.
        keyspace: KeyspaceId,
        /// The blinded partition ID.
        partition: PartitionId,
        /// The keyspace's mode.
        mode: Mode,
        /// The keyspace's page size (D-51).
        page_size: PageSize,
    },
    /// Starts a new key epoch for a partition (D-44); writes under older
    /// epochs are rejected from here on (D-126).
    Rotate(PartitionId, Epoch),
    /// Advances log time (D-173).
    Heartbeat,
    /// A deletion epoch completed: the subject generation's secret is
    /// destroyed (D-118, D-182).
    ShredComplete {
        /// The partition.
        partition: PartitionId,
        /// The shred's log position.
        position: Version,
    },
    /// Sets the domain's policy, which must meet its floor (D-23).
    Policy(Policy),
    /// Accepts a parent's terms (D-48). The policy must meet them already.
    Accept(alloc::boxed::Box<Terms<S>>),
    /// Records that a partition's keys go to another domain (D-22).
    Share(Share<S::Digest>),
    /// Changes the group that gets the domain's keys (D-24).
    Group(Vec<u8>),
    /// Tells the group new keys. Members may, not only admins.
    Keys {
        /// The partition these keys re-key. Only the member who said so last
        /// can finish the re-key: the others hold that member's keys.
        rekey: Option<PartitionId>,
        /// For the group only.
        message: Vec<u8>,
    },
    /// Sets or changes the recovery plan (D-128). Setting the current one
    /// cancels a change.
    Plan {
        /// The plan.
        plan: alloc::boxed::Box<Plan<S>>,
        /// Holders of the current one who agree.
        approvals: Vec<Approval<S>>,
    },
    /// The domain's keys are now recoverable from here, and from nowhere else.
    Slot {
        /// The shares are for the pending plan, which takes effect.
        next: bool,
        /// Adds later keys.
        inbox: alloc::boxed::Box<EncapsKey>,
        /// The pages it is in.
        pages: Vec<S::Digest>,
    },
    /// A holder still has its share (D-27).
    Present(alloc::boxed::Box<Approval<S>>),
    /// Holders of enough shares make a new device an admin. It signs this
    /// itself, and revokes the admins it replaces in the same entry, so that
    /// a thief holding one of them cannot act after it (D-245).
    Restore {
        /// Its key.
        key: alloc::boxed::Box<sig::VerifyingKey<S>>,
        /// What they approved.
        approvals: Vec<Approval<S>>,
        /// The admins it replaces.
        replaces: Vec<AuthorId>,
    },
    /// Sets who can tell whose a pass is, by the key that seals requests.
    Auditor(alloc::boxed::Box<EncapsKey>),
    /// Asks for passes (D-229). Only the auditor can read which.
    Request(Vec<u8>),
    /// Issues passes, in an order that says nothing.
    Passes {
        /// When they end.
        until: LogTime,
        /// The new ones.
        issued: Vec<S::Digest>,
        /// Older ones that end now.
        withdrawn: Vec<S::Digest>,
    },
    /// Sets the domain's tables.
    Schema(Schema<S::Digest>),
    /// Retires a partition whose rows were moved elsewhere (D-81): nothing
    /// is written there from here on, and members destroy its keys.
    Retire(PartitionId),
    /// Delegates a partition's windows to a delegate (D-7, D-126), or
    /// changes what it delegated before.
    Delegate(Delegation<S::Digest>),
    /// Ends a delegation early. Its keys open what was written in its
    /// windows until the epoch rotates, so the client rotates it too.
    EndDelegation(AuthorId, PartitionId),
    /// An admin approves an extension, by the hash of its module, author,
    /// signature, name and capabilities (D-35). It runs once as many
    /// admins as re-certification needs have approved it.
    Approve(S::Digest),
    /// Withdraws every approval of an extension.
    Withdraw(S::Digest),
}

/// The most windows a delegation reaches ahead of the time it is made: 31
/// days of hours. It may reach back as far as it likes; there are keys only
/// for windows that hold entries.
pub const MAX_WINDOWS: u64 = 31 * 24;

/// A delegation (D-7, D-126): which windows of a partition a delegate may
/// read, and whether it may write in them. It holds the keys of those
/// windows only, which the delegating admin sealed to it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Delegation<D> {
    /// The delegate, a principal with the delegate role.
    pub delegate: AuthorId,
    /// The partition.
    pub partition: PartitionId,
    /// The first window.
    pub first: u64,
    /// The last window.
    pub last: u64,
    /// Whether it may write, in those windows only.
    pub write: bool,
    /// The hash of the sealed keys it was given.
    pub keys: D,
    /// The hash of the measurement of the attested code the keys were
    /// sealed to, when they were (D-5).
    pub enclave: Option<D>,
}

impl<D: DigestBytes> Delegation<D> {
    /// Whether it covers window `w`.
    pub const fn covers(&self, w: u64) -> bool {
        self.first <= w && w <= self.last
    }

    fn write(&self, w: &mut Writer) {
        w.put(&self.delegate.to_bytes())
            .put(&self.partition.to_bytes())
            .put(&self.first.to_be_bytes())
            .put(&self.last.to_be_bytes())
            .u8(u8::from(self.write))
            .put(self.keys.as_ref());
        match &self.enclave {
            None => {
                w.u8(0);
            }
            Some(m) => {
                w.u8(1).put(m.as_ref());
            }
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, KvError> {
        let digest = |r: &mut Reader<'_>| D::from_slice(r.take(D::LEN)?).ok_or(KvError::Corrupt);
        let delegate = AuthorId::from_bytes(r.array()?);
        let partition = PartitionId::from_bytes(r.array()?);
        let first = u64::from_be_bytes(r.array()?);
        let last = u64::from_be_bytes(r.array()?);
        let write = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(KvError::Corrupt),
        };
        let keys = digest(r)?;
        let enclave = match r.u8()? {
            0 => None,
            1 => Some(digest(r)?),
            _ => return Err(KvError::Corrupt),
        };
        Ok(Self {
            delegate,
            partition,
            first,
            last,
            write,
            keys,
            enclave,
        })
    }
}

/// Where the statements are that made the domain's tables. Everyone who can
/// write to the partition could change them there, so only this version counts.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Schema<D> {
    /// The partition.
    pub partition: PartitionId,
    /// The version.
    pub version: Version,
    /// Their hash, which says nothing about them.
    pub hash: D,
}

/// The longest request for passes.
const MAX_REQUEST: usize = 4096;

/// For how many hours an admin that holders restored can be revoked only by
/// another restore (D-245): the default delay of a recovery plan.
const RESTORED_GUARD: u32 = 72;

const HOUR: u64 = 3_600_000;

/// A signed control-log entry.
pub struct Entry<S: CipherSuite> {
    /// Its position.
    pub pos: ControlPos,
    /// The previous entry's chain hash.
    pub prev: S::Digest,
    /// Log time.
    pub log_time: LogTime,
    /// The content.
    pub body: Body<S>,
    /// The admin who signed it.
    pub signer: AuthorId,
    signature: sig::Signature<S>,
}

fn write_vk<S: CipherSuite>(w: &mut Writer, k: &sig::VerifyingKey<S>) {
    w.put(&k.to_bytes());
}

fn read_vk<S: CipherSuite>(r: &mut Reader<'_>) -> Result<sig::VerifyingKey<S>, KvError> {
    Ok(sig::VerifyingKey::from_bytes(&r.array()?)?)
}

fn write_digests<S: CipherSuite>(w: &mut Writer, all: &[S::Digest]) -> Result<(), KvError> {
    w.len32(all.len())?;
    for h in all {
        w.put(h.as_ref());
    }
    Ok(())
}

fn read_digests<S: CipherSuite>(r: &mut Reader<'_>) -> Result<Vec<S::Digest>, KvError> {
    let mut all = Vec::new();
    for _ in 0..r.len32()? {
        let h = r.take(<S::Digest as DigestBytes>::LEN)?;
        all.push(S::Digest::from_slice(h).ok_or(KvError::Corrupt)?);
    }
    Ok(all)
}

fn write_approvals<S: CipherSuite>(w: &mut Writer, all: &[Approval<S>]) -> Result<(), KvError> {
    w.len16(all.len())?;
    for a in all {
        a.write(w);
    }
    Ok(())
}

fn read_approvals<S: CipherSuite>(r: &mut Reader<'_>) -> Result<Vec<Approval<S>>, KvError> {
    let mut all = Vec::new();
    for _ in 0..r.u16()? {
        all.push(Approval::read(r)?);
    }
    Ok(all)
}

impl<S: CipherSuite> Body<S> {
    fn write(&self, w: &mut Writer) -> Result<(), KvError> {
        match self {
            Self::Genesis {
                domain,
                admins,
                threshold,
            } => {
                w.u8(1).put(&domain.to_bytes()).len16(admins.len())?;
                for a in admins {
                    write_vk(w, a);
                }
                w.u8(*threshold);
            }
            Self::Add { key, role } => {
                w.u8(2);
                write_vk(w, key);
                w.u8(match role {
                    Role::Admin => 1,
                    Role::Member => 2,
                    Role::Delegate => 3,
                });
            }
            Self::Revoke(id) => {
                w.u8(3).put(&id.to_bytes());
            }
            Self::ShredGrant(id) => {
                w.u8(4).put(&id.to_bytes());
            }
            Self::Partition {
                keyspace,
                partition,
                mode,
                page_size,
            } => {
                let size = u32::try_from(page_size.to_usize().map_err(|_| KvError::Config)?)
                    .map_err(|_| KvError::Config)?;
                w.u8(5)
                    .put(&keyspace.to_bytes())
                    .put(&partition.to_bytes())
                    .u8(match mode {
                        Mode::Serializable => 1,
                        Mode::Mergeable => 2,
                    });
                w.u32(size);
            }
            Self::Rotate(p, e) => {
                w.u8(6).put(&p.to_bytes()).put(&e.to_be_bytes());
            }
            Self::Heartbeat => {
                w.u8(7);
            }
            Self::ShredComplete {
                partition,
                position,
            } => {
                w.u8(8)
                    .put(&partition.to_bytes())
                    .put(&position.to_be_bytes());
            }
            Self::Policy(p) => p.write(w.u8(9)),
            Self::Accept(t) => {
                w.u8(10).put(&t.encode());
            }
            Self::Share(s) => {
                w.u8(11)
                    .put(&s.partition.to_bytes())
                    .put(&s.to.to_bytes())
                    .put(s.keys.as_ref());
            }
            Self::Group(m) => {
                w.u8(12).bytes32(m)?;
            }
            Self::Keys { rekey, message } => {
                match rekey {
                    None => w.u8(13),
                    Some(p) => w.u8(14).put(&p.to_bytes()),
                };
                w.bytes32(message)?;
            }
            Self::Plan { plan, approvals } => {
                plan.write(w.u8(15))?;
                write_approvals(w, approvals)?;
            }
            Self::Slot { next, inbox, pages } => {
                w.u8(16).u8(u8::from(*next)).put(&inbox.to_bytes());
                write_digests::<S>(w, pages)?;
            }
            Self::Present(a) => a.write(w.u8(17)),
            Self::Restore {
                key,
                approvals,
                replaces,
            } => {
                write_vk(w.u8(18), key);
                write_approvals(w, approvals)?;
                w.len32(replaces.len())?;
                for id in replaces {
                    w.put(&id.to_bytes());
                }
            }
            Self::Auditor(key) => {
                w.u8(19).put(&key.to_bytes());
            }
            Self::Request(m) => {
                w.u8(20).bytes32(m)?;
            }
            Self::Passes {
                until,
                issued,
                withdrawn,
            } => {
                w.u8(21).put(&until.to_be_bytes());
                write_digests::<S>(w, issued)?;
                write_digests::<S>(w, withdrawn)?;
            }
            Self::Schema(s) => {
                w.u8(22)
                    .put(&s.partition.to_bytes())
                    .put(&s.version.to_be_bytes())
                    .put(s.hash.as_ref());
            }
            Self::Retire(p) => {
                w.u8(23).put(&p.to_bytes());
            }
            Self::Delegate(d) => d.write(w.u8(24)),
            Self::EndDelegation(id, p) => {
                w.u8(25).put(&id.to_bytes()).put(&p.to_bytes());
            }
            Self::Approve(h) => {
                w.u8(26).put(h.as_ref());
            }
            Self::Withdraw(h) => {
                w.u8(27).put(h.as_ref());
            }
        }
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, KvError> {
        Ok(match r.u8()? {
            1 => {
                let domain = DomainId::from_bytes(r.array()?);
                let n = r.u16()?;
                let mut admins = Vec::new();
                for _ in 0..n {
                    admins.push(read_vk(r)?);
                }
                Self::Genesis {
                    domain,
                    admins,
                    threshold: r.u8()?,
                }
            }
            2 => {
                let key = read_vk(r)?;
                let role = match r.u8()? {
                    1 => Role::Admin,
                    2 => Role::Member,
                    3 => Role::Delegate,
                    _ => return Err(KvError::Corrupt),
                };
                Self::Add {
                    key: alloc::boxed::Box::new(key),
                    role,
                }
            }
            3 => Self::Revoke(AuthorId::from_bytes(r.array()?)),
            4 => Self::ShredGrant(AuthorId::from_bytes(r.array()?)),
            5 => {
                let keyspace = KeyspaceId::from_bytes(r.array()?);
                let partition = PartitionId::from_bytes(r.array()?);
                let mode = match r.u8()? {
                    1 => Mode::Serializable,
                    2 => Mode::Mergeable,
                    _ => return Err(KvError::Corrupt),
                };
                let page_size = PageSize::from_bytes(r.u32()?).ok_or(KvError::Corrupt)?;
                Self::Partition {
                    keyspace,
                    partition,
                    mode,
                    page_size,
                }
            }
            6 => Self::Rotate(
                PartitionId::from_bytes(r.array()?),
                Epoch::from_be_bytes(r.array()?),
            ),
            7 => Self::Heartbeat,
            8 => Self::ShredComplete {
                partition: PartitionId::from_bytes(r.array()?),
                position: kontor_types::Version::from_be_bytes(r.array()?),
            },
            9 => Self::Policy(Policy::read(r)?),
            10 => Self::Accept(alloc::boxed::Box::new(Terms::read(r)?)),
            11 => Self::Share(Share {
                partition: PartitionId::from_bytes(r.array()?),
                to: DomainId::from_bytes(r.array()?),
                keys: S::Digest::from_slice(r.take(<S::Digest as DigestBytes>::LEN)?)
                    .ok_or(KvError::Corrupt)?,
            }),
            12 => Self::Group(r.bytes32()?.to_vec()),
            13 => Self::Keys {
                rekey: None,
                message: r.bytes32()?.to_vec(),
            },
            14 => Self::Keys {
                rekey: Some(PartitionId::from_bytes(r.array()?)),
                message: r.bytes32()?.to_vec(),
            },
            15 => Self::Plan {
                plan: alloc::boxed::Box::new(Plan::read(r)?),
                approvals: read_approvals(r)?,
            },
            16 => {
                let next = match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(KvError::Corrupt),
                };
                let inbox = alloc::boxed::Box::new(EncapsKey::from_bytes(&r.array()?)?);
                let pages = read_digests::<S>(r)?;
                Self::Slot { next, inbox, pages }
            }
            17 => Self::Present(alloc::boxed::Box::new(Approval::read(r)?)),
            18 => Self::Restore {
                key: alloc::boxed::Box::new(read_vk(r)?),
                approvals: read_approvals(r)?,
                replaces: {
                    let n = r.len32()?;
                    let mut ids = Vec::new();
                    for _ in 0..n {
                        ids.push(AuthorId::from_bytes(r.array()?));
                    }
                    ids
                },
            },
            19 => Self::Auditor(alloc::boxed::Box::new(EncapsKey::from_bytes(&r.array()?)?)),
            20 => Self::Request(r.bytes32()?.to_vec()),
            21 => Self::Passes {
                until: LogTime::from_be_bytes(r.array()?),
                issued: read_digests::<S>(r)?,
                withdrawn: read_digests::<S>(r)?,
            },
            22 => Self::Schema(Schema {
                partition: PartitionId::from_bytes(r.array()?),
                version: Version::from_be_bytes(r.array()?),
                hash: S::Digest::from_slice(r.take(<S::Digest as DigestBytes>::LEN)?)
                    .ok_or(KvError::Corrupt)?,
            }),
            23 => Self::Retire(PartitionId::from_bytes(r.array()?)),
            24 => Self::Delegate(Delegation::read(r)?),
            25 => Self::EndDelegation(
                AuthorId::from_bytes(r.array()?),
                PartitionId::from_bytes(r.array()?),
            ),
            tag @ (26 | 27) => {
                let h = S::Digest::from_slice(r.take(<S::Digest as DigestBytes>::LEN)?)
                    .ok_or(KvError::Corrupt)?;
                if tag == 26 {
                    Self::Approve(h)
                } else {
                    Self::Withdraw(h)
                }
            }
            _ => return Err(KvError::Corrupt),
        })
    }
}

impl<S: CipherSuite> Entry<S> {
    fn message(
        pos: ControlPos,
        prev: &S::Digest,
        log_time: LogTime,
        body: &Body<S>,
    ) -> Result<Vec<u8>, KvError> {
        let mut w = Writer::new();
        w.put(&pos.to_be_bytes())
            .put(prev.as_ref())
            .put(&log_time.to_be_bytes());
        body.write(&mut w)?;
        Ok(w.finish())
    }

    /// Encoding, as stored.
    pub fn encode(&self) -> Result<Vec<u8>, KvError> {
        let mut w = Writer::new();
        w.put(&Self::message(
            self.pos,
            &self.prev,
            self.log_time,
            &self.body,
        )?)
        .put(&self.signer.to_bytes())
        .put(&self.signature.to_bytes());
        Ok(w.finish())
    }

    /// Decoding.
    pub fn decode(bytes: &[u8]) -> Result<Self, KvError> {
        let mut r = Reader::new(bytes);
        let pos = ControlPos::from_be_bytes(r.array()?);
        let prev = S::Digest::from_slice(r.take(<S::Digest as DigestBytes>::LEN)?)
            .ok_or(KvError::Corrupt)?;
        let log_time = LogTime::from_be_bytes(r.array()?);
        let body = Body::read(&mut r)?;
        let signer = AuthorId::from_bytes(r.array()?);
        let signature = sig::Signature::from_bytes(&r.array()?)?;
        r.finish()?;
        Ok(Self {
            pos,
            prev,
            log_time,
            body,
            signer,
            signature,
        })
    }

    /// The control chain hash after this entry.
    pub fn chain(&self) -> Result<S::Digest, KvError> {
        Ok(hash::<S>(Label::ControlChain, &[&self.encode()?]))
    }
}

/// A principal known to the control log.
pub struct Principal<S: CipherSuite> {
    /// Its key.
    pub key: sig::VerifyingKey<S>,
    /// Its role.
    pub role: Role,
    /// Where it was revoked, if it was.
    pub revoked: Option<ControlPos>,
    /// When recovery holders made it an admin, if they did.
    pub restored: Option<LogTime>,
}

/// A partition's configuration.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PartitionConfig {
    /// Its keyspace.
    pub keyspace: KeyspaceId,
    /// Its mode.
    pub mode: Mode,
    /// Its page size.
    pub page_size: PageSize,
    /// The current epoch.
    pub epoch: Epoch,
    /// When it started, in log time.
    pub since: LogTime,
    /// Who announced the keys of a re-key last.
    pub rekeyer: Option<AuthorId>,
    /// Whether it was retired: nothing more is written there.
    pub retired: bool,
}

/// The state the control log defines.
pub struct Control<S: CipherSuite> {
    domain: Option<DomainId>,
    threshold: u8,
    head: S::Digest,
    next: ControlPos,
    log_time: LogTime,
    principals: BTreeMap<AuthorId, Principal<S>>,
    shred_grants: BTreeSet<AuthorId>,
    partitions: BTreeMap<PartitionId, PartitionConfig>,
    policy: Policy,
    parent: Option<Parent<S>>,
    terms: u32,
    shares: Vec<Share<S::Digest>>,
    recovery: Option<alloc::boxed::Box<Recovery<S>>>,
    auditor: Option<alloc::boxed::Box<EncapsKey>>,
    requests: BTreeMap<AuthorId, Vec<u8>>,
    passes: BTreeMap<S::Digest, LogTime>,
    schema: Option<Schema<S::Digest>>,
    delegations: BTreeMap<(AuthorId, PartitionId), Delegation<S::Digest>>,
    /// Extensions, by their hash, and the admins that approved each.
    approvals: BTreeMap<S::Digest, BTreeSet<AuthorId>>,
}

/// A principal's ID: its key ID.
pub fn id_of<S: CipherSuite>(key: &sig::VerifyingKey<S>) -> AuthorId {
    AuthorId::from_bytes(key.key_id())
}

impl<S: CipherSuite> Default for Control<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: CipherSuite> Control<S> {
    /// An empty control log.
    pub fn new() -> Self {
        Self {
            domain: None,
            threshold: 0,
            head: S::Digest::ZERO,
            next: ControlPos::ZERO,
            log_time: LogTime::ZERO,
            principals: BTreeMap::new(),
            shred_grants: BTreeSet::new(),
            partitions: BTreeMap::new(),
            // Doing without recovery has to be chosen (D-26).
            policy: Policy {
                recovery: true,
                ..Policy::default()
            },
            parent: None,
            terms: 0,
            shares: Vec::new(),
            recovery: None,
            auditor: None,
            requests: BTreeMap::new(),
            passes: BTreeMap::new(),
            schema: None,
            delegations: BTreeMap::new(),
            approvals: BTreeMap::new(),
        }
    }

    /// The domain, once the genesis entry exists.
    pub const fn domain(&self) -> Option<DomainId> {
        self.domain
    }

    /// The domain's policy.
    pub const fn policy(&self) -> &Policy {
        &self.policy
    }

    /// The domain above this one.
    pub const fn parent(&self) -> Option<&Parent<S>> {
        self.parent.as_ref()
    }

    /// How many terms this domain has accepted.
    pub const fn terms(&self) -> u32 {
        self.terms
    }

    /// Every time keys went to another domain, oldest first.
    pub fn shares(&self) -> &[Share<S::Digest>] {
        &self.shares
    }

    /// How lost keys can be recovered, if a plan was ever set.
    pub fn recovery(&self) -> Option<&Recovery<S>> {
        self.recovery.as_deref()
    }

    /// Where the domain's tables are defined.
    pub const fn schema(&self) -> Option<&Schema<S::Digest>> {
        self.schema.as_ref()
    }

    /// Seals requests for passes to the auditor.
    pub fn auditor(&self) -> Option<&EncapsKey> {
        self.auditor.as_deref()
    }

    /// Each principal's request for passes, if it waits for an admin.
    pub const fn requests(&self) -> &BTreeMap<AuthorId, Vec<u8>> {
        &self.requests
    }

    /// Whether a pass counts at log time `now`.
    pub fn passes(&self, pass: &S::Digest, now: LogTime) -> bool {
        self.passes.get(pass).is_some_and(|until| now <= *until)
    }

    fn recoverable(&self) -> Result<&Recovery<S>, KvError> {
        self.recovery().ok_or(KvError::Missing)
    }

    /// Whether a parent's terms can be accepted.
    fn check_terms(&self, t: &Terms<S>) -> Result<(), KvError> {
        if Some(t.child) != self.domain || t.parent == t.child || t.number != self.terms {
            return Err(KvError::Unauthorized);
        }
        let key = match &self.parent {
            Some(p) if p.domain != t.parent => return Err(KvError::Exists),
            Some(p) => &p.key,
            // The child's admins vouch for a new parent's first key.
            None if t.floor.is_none() => return Err(KvError::Missing),
            None => &t.next,
        };
        t.verify(key)?;
        match &t.floor {
            Some(f) if !self.policy.meets(f) => Err(KvError::Unauthorized),
            _ => Ok(()),
        }
    }

    /// Admin signatures a re-certification needs.
    pub const fn threshold(&self) -> u8 {
        self.threshold
    }

    /// The next position.
    pub const fn next(&self) -> ControlPos {
        self.next
    }

    /// The chain head.
    pub const fn head(&self) -> &S::Digest {
        &self.head
    }

    /// The latest log time.
    pub const fn log_time(&self) -> LogTime {
        self.log_time
    }

    /// A principal.
    pub fn principal(&self, id: &AuthorId) -> Option<&Principal<S>> {
        self.principals.get(id)
    }

    /// Admins with their keys, unrevoked.
    pub fn admins(&self) -> Vec<(AuthorId, &sig::VerifyingKey<S>)> {
        self.principals
            .iter()
            .filter(|(_, p)| p.role == Role::Admin && p.revoked.is_none())
            .map(|(id, p)| (*id, &p.key))
            .collect()
    }

    /// Every principal there ever was.
    pub fn principals(&self) -> impl Iterator<Item = (&AuthorId, &Principal<S>)> {
        self.principals.iter()
    }

    /// A partition's configuration.
    pub fn partition(&self, p: &PartitionId) -> Option<&PartitionConfig> {
        self.partitions.get(p)
    }

    /// Every partition.
    pub fn partitions(&self) -> impl Iterator<Item = (&PartitionId, &PartitionConfig)> {
        self.partitions.iter()
    }

    fn active(&self, id: &AuthorId, roles: &[Role]) -> Option<&Principal<S>> {
        self.principals
            .get(id)
            .filter(|p| roles.contains(&p.role) && p.revoked.is_none())
    }

    /// The key of a principal that may write (members and admins).
    pub fn writer(&self, id: &AuthorId) -> Result<&sig::VerifyingKey<S>, KvError> {
        self.active(id, &[Role::Member, Role::Admin])
            .map(|p| &p.key)
            .ok_or(KvError::Unauthorized)
    }

    /// What `delegate` was delegated of partition `p`, unless it ended.
    pub fn delegation(
        &self,
        delegate: &AuthorId,
        p: &PartitionId,
    ) -> Option<&Delegation<S::Digest>> {
        self.delegations.get(&(*delegate, *p))
    }

    /// Whether an extension, by its hash, is approved (D-35): as many
    /// admins as re-certification needs approved it and are admins still.
    pub fn approved(&self, extension: &S::Digest) -> bool {
        let Some(admins) = self.approvals.get(extension) else {
            return false;
        };
        let active = admins
            .iter()
            .filter(|a| self.active(a, &[Role::Admin]).is_some());
        active.count() >= usize::from(self.threshold.max(1))
    }

    /// Every delegation in effect.
    pub fn delegations(&self) -> impl Iterator<Item = &Delegation<S::Digest>> {
        self.delegations.values()
    }

    /// The key of a principal that may submit transactions: a writer, or a
    /// delegate, whose delegation [`Self::delegated_writer`] checks.
    pub fn submitter(&self, id: &AuthorId) -> Result<&sig::VerifyingKey<S>, KvError> {
        self.active(id, &[Role::Member, Role::Admin, Role::Delegate])
            .map(|p| &p.key)
            .ok_or(KvError::Unauthorized)
    }

    /// The key of a delegate that may write to partition `p` in window `w`
    /// (D-7): its delegation is in effect, allows writes, and covers `w`.
    pub fn delegated_writer(
        &self,
        id: &AuthorId,
        p: &PartitionId,
        w: u64,
    ) -> Result<&sig::VerifyingKey<S>, KvError> {
        let key = self
            .active(id, &[Role::Delegate])
            .map(|p| &p.key)
            .ok_or(KvError::Unauthorized)?;
        match self.delegation(id, p) {
            Some(d) if d.write && d.covers(w) => Ok(key),
            _ => Err(KvError::Unauthorized),
        }
    }

    /// The key of a principal that may rebuild (D-145).
    pub fn rebuilder(&self, id: &AuthorId) -> Result<&sig::VerifyingKey<S>, KvError> {
        self.writer(id)
    }

    /// The key of an admin holding a shred grant (D-182).
    pub fn shredder(&self, id: &AuthorId) -> Result<&sig::VerifyingKey<S>, KvError> {
        if !self.shred_grants.contains(id) {
            return Err(KvError::Unauthorized);
        }
        self.active(id, &[Role::Admin])
            .map(|p| &p.key)
            .ok_or(KvError::Unauthorized)
    }

    /// Signs a new entry as `signer`, an admin (or the first admin, for the
    /// genesis entry).
    pub fn sign<E: Entropy>(
        &self,
        body: Body<S>,
        log_time: LogTime,
        signer: &sig::SigningKey<S>,
        entropy: &mut E,
    ) -> Result<Entry<S>, KvError> {
        let log_time = log_time.max(self.log_time);
        let m = Entry::message(self.next, &self.head, log_time, &body)?;
        let signature = signer.sign(entropy, SigContext::Control, &m)?;
        Ok(Entry {
            pos: self.next,
            prev: self.head,
            log_time,
            body,
            signer: id_of(&signer.verifying_key()),
            signature,
        })
    }

    /// Whether `e` can be applied next: its place in the chain, its
    /// signature, and what it does. Changes nothing.
    pub fn check(&self, e: &Entry<S>) -> Result<(), KvError> {
        if e.pos != self.next || e.prev != self.head || e.log_time < self.log_time {
            return Err(KvError::Corrupt);
        }
        let m = Entry::message(e.pos, &e.prev, e.log_time, &e.body)?;
        let key = match (&e.body, self.domain) {
            (Body::Genesis { admins, .. }, None) => admins.first().ok_or(KvError::Corrupt)?,
            (Body::Genesis { .. }, Some(_)) | (_, None) => return Err(KvError::Corrupt),
            (Body::Keys { .. } | Body::Present(_), Some(_)) => self.writer(&e.signer)?,
            (Body::Request(_), Some(_)) => {
                let roles = [Role::Delegate, Role::Member, Role::Admin];
                let p = self.active(&e.signer, &roles);
                &p.ok_or(KvError::Unauthorized)?.key
            }
            // Not a principal yet.
            (Body::Restore { key, .. }, Some(_)) => key,
            (_, Some(_)) => self
                .active(&e.signer, &[Role::Admin])
                .map(|p| &p.key)
                .ok_or(KvError::Unauthorized)?,
        };
        if id_of(key) != e.signer {
            return Err(KvError::Unauthorized);
        }
        key.verify(SigContext::Control, &m, &e.signature)?;
        let ok = match &e.body {
            Body::Genesis {
                admins, threshold, ..
            } => {
                if *threshold == 0 || usize::from(*threshold) > admins.len() {
                    return Err(KvError::Corrupt);
                }
                true
            }
            Body::Add { key, .. } => {
                if self.principals.contains_key(&id_of(key)) {
                    return Err(KvError::Exists);
                }
                true
            }
            Body::Revoke(id) => {
                let p = self.principals.get(id);
                // An admin that holders restored can be revoked only by
                // holders, until the delay is over (D-245).
                let guard = u64::from(RESTORED_GUARD).saturating_mul(HOUR);
                let fresh = p
                    .and_then(|p| p.restored)
                    .is_some_and(|t| e.log_time.to_u64() < t.to_u64().saturating_add(guard));
                if fresh {
                    return Err(KvError::Unauthorized);
                }
                p.is_some()
            }
            Body::ShredGrant(id) => {
                self.active(id, &[Role::Admin])
                    .ok_or(KvError::Unauthorized)?;
                true
            }
            Body::Partition {
                partition,
                page_size,
                ..
            } => {
                kontor_page::entry::Limits::new(*page_size)?;
                let ready = |r: &Recovery<S>| r.ready(LogTime::ZERO);
                if self.policy.recovery && !self.recovery().is_some_and(ready) {
                    return Err(KvError::Unrecoverable);
                }
                if self.partitions.contains_key(partition) {
                    return Err(KvError::Exists);
                }
                true
            }
            Body::Rotate(p, epoch) => {
                let c = self.partitions.get(p).ok_or(KvError::Missing)?;
                if *epoch <= c.epoch || c.retired {
                    return Err(KvError::Corrupt);
                }
                true
            }
            Body::Retire(p) => self.partitions.get(p).is_some_and(|c| !c.retired),
            Body::Delegate(d) => {
                self.active(&d.delegate, &[Role::Delegate])
                    .ok_or(KvError::Unauthorized)?;
                let from = d.first.max(e.log_time.window());
                if d.first > d.last || d.last.saturating_sub(from) >= MAX_WINDOWS {
                    return Err(KvError::TooLarge);
                }
                self.partitions
                    .get(&d.partition)
                    .is_some_and(|c| !c.retired)
            }
            Body::EndDelegation(id, p) => self.delegations.contains_key(&(*id, *p)),
            Body::Approve(h) => {
                if self.approvals.get(h).is_some_and(|a| a.contains(&e.signer)) {
                    return Err(KvError::Exists);
                }
                true
            }
            Body::Withdraw(h) => self.approvals.contains_key(h),
            Body::ShredComplete { partition, .. } | Body::Schema(Schema { partition, .. }) => {
                self.partitions.contains_key(partition)
            }
            Body::Heartbeat | Body::Group(_) | Body::Auditor(_) | Body::Passes { .. } => true,
            Body::Request(m) => self.auditor.is_some() && m.len() <= MAX_REQUEST,
            Body::Keys { rekey, .. } => rekey.is_none_or(|p| self.partitions.contains_key(&p)),
            Body::Policy(p) => {
                if self.parent.as_ref().is_some_and(|x| !p.meets(&x.floor)) {
                    return Err(KvError::Unauthorized);
                }
                let plan = self.recovery().map(|r| &r.plan);
                !p.escrow || plan.is_none_or(Plan::escrow)
            }
            Body::Accept(t) => {
                self.check_terms(t)?;
                true
            }
            Body::Share(s) => {
                Some(s.to) != self.domain && self.partitions.contains_key(&s.partition)
            }
            Body::Plan { plan, approvals } => {
                let domain = self.domain.ok_or(KvError::Missing)?;
                Recovery::check_plan(self.recovery(), domain, plan, approvals)?;
                !self.policy.escrow || plan.escrow()
            }
            Body::Slot { next, .. } => self.recoverable()?.check_slot(*next, e.log_time),
            Body::Present(a) => {
                let domain = self.domain.ok_or(KvError::Missing)?;
                self.recoverable()?.check_present(domain, a)?;
                true
            }
            Body::Restore {
                key,
                approvals,
                replaces,
            } => {
                if self.principals.contains_key(&id_of(key)) {
                    return Err(KvError::Exists);
                }
                if replaces
                    .iter()
                    .any(|id| self.active(id, &[Role::Admin]).is_none())
                {
                    return Err(KvError::Missing);
                }
                let domain = self.domain.ok_or(KvError::Missing)?;
                self.recoverable()?.check_restore(domain, key, approvals)?;
                true
            }
        };
        if ok { Ok(()) } else { Err(KvError::Missing) }
    }

    /// Checks and applies an entry: position, chain, monotonic log time,
    /// and an admin signature valid at this point of the log.
    pub fn apply(&mut self, e: &Entry<S>) -> Result<(), KvError> {
        self.check(e)?;
        self.apply_body(e)?;
        // Devices of revoked principals hold no shares any more (D-246).
        if matches!(
            e.body,
            Body::Revoke(_) | Body::Restore { .. } | Body::Plan { .. } | Body::Slot { .. }
        ) && let Some(r) = &mut self.recovery
        {
            r.revoked = self
                .principals
                .iter()
                .filter(|(_, p)| p.revoked.is_some())
                .map(|(id, _)| *id)
                .collect();
        }
        Ok(())
    }

    fn apply_body(&mut self, e: &Entry<S>) -> Result<(), KvError> {
        match &e.body {
            Body::Genesis {
                domain,
                admins,
                threshold,
            } => {
                if *threshold == 0 || usize::from(*threshold) > admins.len() {
                    return Err(KvError::Corrupt);
                }
                self.domain = Some(*domain);
                self.threshold = *threshold;
                for a in admins {
                    self.principals.insert(
                        id_of(a),
                        Principal {
                            key: a.clone(),
                            role: Role::Admin,
                            revoked: None,
                            restored: None,
                        },
                    );
                }
            }
            Body::Add { key, role } => {
                let id = id_of(key);
                if self.principals.contains_key(&id) {
                    return Err(KvError::Exists);
                }
                self.principals.insert(
                    id,
                    Principal {
                        key: (**key).clone(),
                        role: *role,
                        revoked: None,
                        restored: None,
                    },
                );
            }
            Body::Revoke(id) => {
                let p = self.principals.get_mut(id).ok_or(KvError::Missing)?;
                p.revoked.get_or_insert(e.pos);
                self.shred_grants.remove(id);
                self.delegations.retain(|(d, _), _| d != id);
            }
            Body::ShredGrant(id) => {
                self.active(id, &[Role::Admin])
                    .ok_or(KvError::Unauthorized)?;
                self.shred_grants.insert(*id);
            }
            Body::Partition {
                keyspace,
                partition,
                mode,
                page_size,
            } => {
                if self.partitions.contains_key(partition) {
                    return Err(KvError::Exists);
                }
                self.partitions.insert(
                    *partition,
                    PartitionConfig {
                        keyspace: *keyspace,
                        mode: *mode,
                        page_size: *page_size,
                        epoch: Epoch::ZERO,
                        since: e.log_time,
                        rekeyer: None,
                        retired: false,
                    },
                );
            }
            Body::Rotate(p, epoch) => {
                let c = self.partitions.get_mut(p).ok_or(KvError::Missing)?;
                if *epoch <= c.epoch {
                    return Err(KvError::Corrupt);
                }
                c.epoch = *epoch;
                c.since = e.log_time;
            }
            Body::Heartbeat | Body::ShredComplete { .. } | Body::Group(_) => {}
            Body::Keys { rekey, .. } => {
                if let Some(c) = rekey.and_then(|p| self.partitions.get_mut(&p)) {
                    c.rekeyer = Some(e.signer);
                }
            }
            Body::Policy(p) => self.policy = *p,
            Body::Accept(t) => {
                self.terms = self.terms.checked_add(1).ok_or(KvError::TooLarge)?;
                self.parent = t.floor.map(|floor| Parent {
                    domain: t.parent,
                    floor,
                    key: t.next.clone(),
                });
            }
            Body::Share(s) => self.shares.push(s.clone()),
            Body::Plan { plan, .. } => {
                let plan = plan.copy()?;
                match &mut self.recovery {
                    Some(r) => r.change(plan, e.log_time)?,
                    None => self.recovery = Some(alloc::boxed::Box::new(Recovery::new(plan))),
                }
            }
            Body::Slot { next, inbox, pages } => {
                let inbox = EncapsKey::from_bytes(&inbox.to_bytes())?;
                let r = self.recovery.as_mut().ok_or(KvError::Missing)?;
                r.renew(*next, e.pos, inbox, pages.clone())?;
            }
            Body::Present(a) => {
                let r = self.recovery.as_mut().ok_or(KvError::Missing)?;
                r.present(a.holder, e.log_time);
            }
            Body::Restore { key, replaces, .. } => {
                let admin = Principal {
                    key: (**key).clone(),
                    role: Role::Admin,
                    revoked: None,
                    restored: Some(e.log_time),
                };
                self.principals.insert(id_of(key), admin);
                for id in replaces {
                    let p = self.principals.get_mut(id).ok_or(KvError::Missing)?;
                    p.revoked.get_or_insert(e.pos);
                    self.shred_grants.remove(id);
                }
            }
            Body::Auditor(key) => {
                let key = EncapsKey::from_bytes(&key.to_bytes())?;
                self.auditor = Some(alloc::boxed::Box::new(key));
                // Nobody can open them any more.
                self.requests.clear();
            }
            Body::Schema(s) => self.schema = Some(*s),
            Body::Retire(p) => {
                let c = self.partitions.get_mut(p).ok_or(KvError::Missing)?;
                c.retired = true;
                self.delegations.retain(|(_, q), _| q != p);
            }
            Body::Delegate(d) => {
                self.delegations.insert((d.delegate, d.partition), *d);
            }
            Body::EndDelegation(id, p) => {
                self.delegations.remove(&(*id, *p));
            }
            Body::Approve(h) => {
                self.approvals.entry(*h).or_default().insert(e.signer);
            }
            Body::Withdraw(h) => {
                self.approvals.remove(h);
            }
            Body::Request(m) => {
                self.requests.insert(e.signer, m.clone());
            }
            Body::Passes {
                until,
                issued,
                withdrawn,
            } => {
                self.passes
                    .retain(|p, t| *t >= e.log_time && !withdrawn.contains(p));
                self.passes.extend(issued.iter().map(|p| (*p, *until)));
                if !issued.is_empty() {
                    self.requests.clear();
                }
            }
        }
        self.head = e.chain()?;
        self.log_time = e.log_time;
        self.next = self.next.next()?;
        Ok(())
    }
}
