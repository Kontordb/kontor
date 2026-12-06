//! Tentative offline writes (spec doc 04 §4, D-12, D-56, D-170).
//!
//! While its node cannot be reached, a client reads what it has kept and
//! queues writes as *tentative*: each is prepared and signed by its author
//! as usual, against the version the client last saw, and stored on the
//! client's own mirrors. On reconnect a queued write is encrypted under the
//! epoch current then, signed again as its submitter, and ordered like any
//! other: the node checks its read set against everything written since,
//! so it commits or aborts exactly as if it had been sent late. A write
//! queued longer than the window (7 days by default, D-56) is no longer
//! sent on its own; the application resolves it.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use kontor_caps::{BlockStore, Entropy};
use kontor_crypto::CipherSuite;
use kontor_log::KvError;
use kontor_log::codec::{Reader, Writer};
use kontor_log::log::NodeApi;
use kontor_log::store::{F_SETTLED, F_TENTATIVE, Frame};
use kontor_page::entry::{Op as RecOp, Record, SubjectRef};
use kontor_page::log::SignedStatement;
use kontor_types::{AuthorId, PartitionId, Seq, Version};

use crate::client::{Ack, Client, Prepared, Signer, Txn};

/// How long a queued write is sent on its own, in milliseconds: 7 days
/// (D-56).
pub const WINDOW: u64 = 7 * 24 * 60 * 60 * 1000;

/// A write queued while offline.
pub struct Tentative<S: CipherSuite> {
    id: u64,
    queued: u64,
    prepared: Prepared<S>,
}

impl<S: CipherSuite> Tentative<S> {
    /// Its number on this device, in the order writes were queued.
    pub const fn id(&self) -> u64 {
        self.id
    }

    /// When it was queued, in milliseconds since the Unix epoch, by the
    /// device's clock.
    pub const fn queued(&self) -> u64 {
        self.queued
    }

    /// The partition it writes.
    pub const fn partition(&self) -> PartitionId {
        self.prepared.partition
    }

    /// Its author.
    pub fn author(&self) -> AuthorId {
        self.prepared.author()
    }

    /// The version it read.
    pub fn read_version(&self) -> Version {
        self.prepared.envelope.statement().read_version
    }

    /// What it writes: each key, and its new value (`None`: deleted;
    /// counter deltas as their 8 bytes).
    pub fn writes(&self) -> impl Iterator<Item = (&[u8], Option<&[u8]>)> {
        self.prepared.records.iter().map(|(r, _, _)| {
            let value = (r.op != RecOp::Delete).then_some(r.value.as_slice());
            (r.key.as_slice(), value)
        })
    }

    fn encode(&self) -> Result<Vec<u8>, KvError> {
        let mut w = Writer::new();
        w.put(&self.id.to_be_bytes())
            .put(&self.queued.to_be_bytes())
            .put(&self.prepared.partition.to_bytes());
        w.bytes32(&self.prepared.envelope.encode()?)?;
        w.len32(self.prepared.records.len())?;
        for (record, subject, blind) in &self.prepared.records {
            w.bytes32(&record.encode()?)?;
            match subject {
                None => w.u8(0),
                Some(s) => w.u8(1).put(&s.tag).u32(s.generation),
            };
            w.put(blind);
        }
        Ok(w.finish())
    }

    fn decode(bytes: &[u8]) -> Result<Self, KvError> {
        let mut r = Reader::new(bytes);
        let id = u64::from_be_bytes(r.array()?);
        let queued = u64::from_be_bytes(r.array()?);
        let partition = PartitionId::from_bytes(r.array()?);
        let envelope = SignedStatement::decode(r.bytes32()?)?;
        let n = r.len32()?;
        let mut records = Vec::new();
        for _ in 0..n {
            let record = Record::decode(r.bytes32()?)?;
            let subject = match r.u8()? {
                0 => None,
                1 => Some(SubjectRef {
                    tag: r.array()?,
                    generation: r.u32()?,
                }),
                _ => return Err(KvError::Corrupt),
            };
            records.push((record, subject, r.array()?));
        }
        r.finish()?;
        Ok(Self {
            id,
            queued,
            prepared: Prepared {
                partition,
                envelope,
                records,
            },
        })
    }
}

/// What became of a queued write.
pub enum Outcome<D> {
    /// The node ordered it.
    Committed(Ack<D>),
    /// It was refused, and is no longer queued: most often
    /// [`KvError::Conflict`], because something it read changed while the
    /// device was offline, or [`KvError::KeyCustody`] or
    /// [`KvError::Unauthorized`], because the device was removed.
    Aborted(KvError),
    /// The application dropped it.
    Discarded,
}

/// What [`Client::submit_tentative`] did.
pub struct Report<S: CipherSuite> {
    /// The writes it settled, with what became of each.
    pub settled: Vec<(Tentative<S>, Outcome<S::Digest>)>,
    /// The writes queued longer than the window, which stay queued for
    /// [`Client::resolve_tentative`].
    pub expired: Vec<u64>,
    /// Why it stopped early, if it did: the node could not be reached or
    /// showed something the client refuses, or the client must be
    /// reopened. What is not settled stays queued.
    pub stopped: Option<KvError>,
}

/// What the application decides for a queued write.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Resolution {
    /// Send it now, however old.
    Submit,
    /// Drop it.
    Discard,
}

/// The writes queued on a device, read back from its own mirrors.
pub(crate) struct Queue<S: CipherSuite> {
    pub(crate) pending: BTreeMap<u64, Tentative<S>>,
    pub(crate) next: u64,
}

impl<S: CipherSuite> Default for Queue<S> {
    fn default() -> Self {
        Self {
            pending: BTreeMap::new(),
            next: 0,
        }
    }
}

impl<S: CipherSuite> Queue<S> {
    /// The queue that `frames` leave, and the sequence numbers its writes
    /// hold.
    pub(crate) fn read(frames: &[Frame]) -> Result<(Self, BTreeMap<AuthorId, Seq>), KvError> {
        let mut q = Self::default();
        for f in frames {
            match f.kind {
                F_TENTATIVE => {
                    let t = Tentative::decode(&f.payload)?;
                    q.next = q.next.max(t.id.checked_add(1).ok_or(KvError::Corrupt)?);
                    q.pending.insert(t.id, t);
                }
                F_SETTLED => {
                    let id = u64::from_be_bytes(
                        f.payload
                            .as_slice()
                            .try_into()
                            .map_err(|_| KvError::Corrupt)?,
                    );
                    q.pending.remove(&id);
                }
                _ => {}
            }
        }
        let mut seqs: BTreeMap<AuthorId, Seq> = BTreeMap::new();
        for t in q.pending.values() {
            let s = t.prepared.envelope.statement();
            let next = s.seq.next().map_err(|_| KvError::Corrupt)?;
            let e = seqs.entry(s.author).or_insert(next);
            *e = (*e).max(next);
        }
        Ok((q, seqs))
    }
}

impl<S, N, B, E> Client<S, N, B, E>
where
    S: CipherSuite,
    N: NodeApi<S>,
    B: BlockStore,
    E: Entropy,
{
    /// Queues a transaction of a serializable partition as a tentative
    /// write, to send when the node can be reached: it is prepared and
    /// signed now, against the version the client last saw, and stored
    /// durably before this returns. `now` is the device's time, in
    /// milliseconds since the Unix epoch. Reads do not see it until it
    /// commits.
    pub async fn queue(&mut self, txn: Txn, author: &Signer<S>, now: u64) -> Result<u64, KvError> {
        let prepared = self.prepare(author, &txn).await?;
        let id = self.local.queue.next;
        let t = Tentative {
            id,
            queued: now,
            prepared,
        };
        let bytes = t.encode()?;
        let r = async {
            self.local.home.put_frame(F_TENTATIVE, &bytes).await?;
            self.local.home.sync().await
        }
        .await;
        self.poison(r)?;
        self.local.queue.next = id.checked_add(1).ok_or(KvError::TooLarge)?;
        self.local.queue.pending.insert(id, t);
        Ok(id)
    }

    /// The writes still queued, oldest first.
    pub fn tentative(&self) -> impl Iterator<Item = &Tentative<S>> {
        self.local.queue.pending.values()
    }

    /// Sends the queued writes of `submitter`, their author, oldest
    /// first, encrypted under the current epoch and signed again for
    /// submission. Those queued more than `window` milliseconds before
    /// `now` stay queued, for the application to resolve.
    pub async fn submit_tentative(
        &mut self,
        submitter: &Signer<S>,
        now: u64,
        window: u64,
    ) -> Report<S> {
        let mut report = Report {
            settled: Vec::new(),
            expired: Vec::new(),
            stopped: None,
        };
        let mine = self.local.queue.pending.values();
        let mine = mine.filter(|t| t.author() == submitter.id());
        let todo: Vec<(u64, u64)> = mine.map(|t| (t.id, t.queued)).collect();
        for (id, queued) in todo {
            if now.saturating_sub(queued) > window {
                report.expired.push(id);
                continue;
            }
            match Box::pin(self.send(id, submitter)).await {
                Ok(settled) => report.settled.extend(settled),
                Err(e) => {
                    report.stopped = Some(e);
                    break;
                }
            }
        }
        report
    }

    /// Resolves a queued write, as the application decides: usually one
    /// that expired. `None` if there is none with that number.
    pub async fn resolve_tentative(
        &mut self,
        id: u64,
        resolution: Resolution,
        submitter: &Signer<S>,
    ) -> Result<Option<(Tentative<S>, Outcome<S::Digest>)>, KvError> {
        match resolution {
            Resolution::Discard => {
                let t = self.settle_tentative(id).await?;
                Ok(t.map(|t| (t, Outcome::Discarded)))
            }
            Resolution::Submit => Box::pin(self.send(id, submitter)).await,
        }
    }

    /// Orders queued write `id`. `Err` if nothing was decided about it: the
    /// node could not be reached or cannot be trusted, or this client must
    /// be reopened. Then the write stays queued.
    async fn send(
        &mut self,
        id: u64,
        submitter: &Signer<S>,
    ) -> Result<Option<(Tentative<S>, Outcome<S::Digest>)>, KvError> {
        let Some(t) = self.local.queue.pending.get(&id) else {
            return Ok(None);
        };
        let prepared = t.prepared.clone();
        let statement = prepared.envelope.statement();
        let (p, tx) = (prepared.partition, (statement.author, statement.seq));
        let outcome = match self.submit(&prepared, submitter).await {
            Ok(ack) => Outcome::Committed(ack),
            // Refusals of the write itself.
            Err(
                e @ (KvError::Conflict
                | KvError::Unauthorized
                | KvError::KeyCustody
                | KvError::RetiredEpoch
                | KvError::TooLarge
                | KvError::Config
                | KvError::Missing),
            ) => Outcome::Aborted(e),
            // Sent before, and ordered, but not settled here: a crash, or a
            // lost answer.
            Err(KvError::Duplicate) => match self.part(&p)?.by_tx.get(&tx).copied() {
                Some(position) => Outcome::Committed(Ack {
                    partition: p,
                    position,
                    chain: self.part(&p)?.chain_at(position),
                }),
                None => Outcome::Aborted(KvError::Duplicate),
            },
            // The node could not be reached, or showed something this
            // client refuses (a rollback, a fork, a forgery), or this client
            // must be reopened: nothing was decided about the write.
            Err(e) => return Err(e),
        };
        let t = self.settle_tentative(id).await?;
        Ok(t.map(|t| (t, outcome)))
    }

    /// Records durably that queued write `id` is settled, and takes it out
    /// of the queue.
    async fn settle_tentative(&mut self, id: u64) -> Result<Option<Tentative<S>>, KvError> {
        if !self.local.queue.pending.contains_key(&id) {
            return Ok(None);
        }
        let r = async {
            self.local
                .home
                .put_frame(F_SETTLED, &id.to_be_bytes())
                .await?;
            self.local.home.sync().await
        }
        .await;
        self.poison(r)?;
        Ok(self.local.queue.pending.remove(&id))
    }
}
