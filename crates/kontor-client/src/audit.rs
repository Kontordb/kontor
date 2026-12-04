//! The audit log (D-15): everything that happened to the domain, read from the
//! log, with whose passes the reads were made (D-229).

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use kontor_caps::{BlockStore, Entropy, PeerIdentity};
use kontor_crypto::kem::EncapsKey;
use kontor_crypto::{CipherSuite, DigestBytes, HolderKey, Pass, WrapKey, siv};
use kontor_log::KvError;
use kontor_log::audit::{Reader, Receipts};
use kontor_log::codec::{Reader as Input, Writer};
use kontor_log::control::{Body, Entry as ControlEntry};
use kontor_log::log::{CommitFrame, NodeApi};
use kontor_log::store::{F_COMMIT, F_CONTROL, F_RECEIPTS};
use kontor_types::{AuthorId, LogTime, PartitionId, Version};
use kontor_witness::tree::{Tree as History, leaf};

use crate::group::ATTEMPTS;
use crate::keytree::{read_ct, write_ct};
use crate::recovery::{open_key, seal_key};
use crate::{Client, Signer};

/// How many passes a member gets at a time: always as many, so that their
/// number says nothing.
pub const PASSES: usize = 32;

/// What a request's key is for.
const REQUEST: &[u8] = b"passes";

/// Who did something.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Who {
    /// A principal.
    Principal(AuthorId),
    /// A device that the node's operator allowed.
    Device(PeerIdentity),
    /// Someone with a pass this auditor cannot look up.
    Unknown,
}

/// What was done.
pub enum What<S: CipherSuite> {
    /// Something in the control log.
    Control(Box<ControlEntry<S>>),
    /// Submitted a transaction.
    Commit(PartitionId, Version),
    /// Fetched pages of a partition's data, or pages no longer in use.
    Read(Option<PartitionId>, Vec<S::Digest>),
    /// Followed the log, from the first frame to the last.
    Followed(u64, u64),
}

/// An entry of the audit log.
pub struct Event<S: CipherSuite> {
    /// When, in log time. Reads may be up to a minute older.
    pub time: LogTime,
    /// Who.
    pub who: Who,
    /// What.
    pub what: What<S>,
}

/// A request for passes: their IDs, sealed to the auditor.
fn seal_request<S: CipherSuite>(
    passes: &[Pass],
    auditor: &EncapsKey,
    entropy: &mut impl Entropy,
) -> Result<Vec<u8>, KvError> {
    let mut ids = Vec::new();
    for p in passes {
        ids.extend_from_slice(p.id::<S>().as_ref());
    }
    let key = WrapKey::<S>::generate(entropy)?;
    let mut w = Writer::new();
    w.bytes32(&seal_key(auditor, REQUEST, &key, entropy)?)?;
    write_ct(&mut w, &siv::seal(&key, REQUEST, &ids)?)?;
    Ok(w.finish())
}

fn open_request<S: CipherSuite>(
    request: &[u8],
    auditor: &HolderKey<S>,
) -> Result<Vec<S::Digest>, KvError> {
    let mut r = Input::new(request);
    let key = open_key::<S>(&auditor.open, REQUEST, r.bytes32()?)?;
    let ids = siv::open(&key, REQUEST, &read_ct(&mut r)?)?;
    r.finish()?;
    let len = <S::Digest as DigestBytes>::LEN;
    let ids = ids.chunks(len).map(S::Digest::from_slice);
    let ids: Option<Vec<S::Digest>> = ids.collect();
    ids.filter(|x| x.len() == PASSES).ok_or(KvError::Corrupt)
}

impl<S, N, B, E> Client<S, N, B, E>
where
    S: CipherSuite,
    N: NodeApi<S>,
    B: BlockStore,
    E: Entropy,
{
    /// Sets who can tell whose passes were used: the holder of a key made with
    /// [`HolderKey::generate`]. Whoever issues passes needs it too.
    pub async fn set_auditor(
        &mut self,
        admin: &Signer<S>,
        auditor: &EncapsKey,
    ) -> Result<(), KvError> {
        let key = EncapsKey::from_bytes(&auditor.to_bytes())?;
        self.sign_control(admin, Body::Auditor(Box::new(key))).await
    }

    /// Asks for passes. They count once an admin issues them. For privacy, use
    /// each for one session only, and not while writing.
    pub async fn request_passes(&mut self, who: &Signer<S>) -> Result<Vec<Pass>, KvError> {
        let mut passes = Vec::with_capacity(PASSES);
        for _ in 0..PASSES {
            passes.push(Pass::generate(&mut self.local.entropy)?);
        }
        let auditor = self.local.log.control.auditor().ok_or(KvError::Missing)?;
        let request = seal_request::<S>(&passes, auditor, &mut self.local.entropy)?;
        self.sign_control(who, Body::Request(request)).await?;
        Ok(passes)
    }

    /// Issues the passes that members asked for, until log time `until`. A
    /// pass is one of everybody's in the batch, so issue many members' at
    /// once. Returns how many members got theirs.
    pub async fn issue_passes(
        &mut self,
        admin: &Signer<S>,
        auditor: &HolderKey<S>,
        until: LogTime,
    ) -> Result<usize, KvError> {
        for _ in 0..ATTEMPTS {
            let requests = self.local.log.control.requests();
            // One that cannot be read gets nothing.
            let opened = requests.values().map(|r| open_request(r, auditor));
            let opened: Vec<Vec<S::Digest>> = opened.filter_map(Result::ok).collect();
            let members = opened.len();
            // Sorted, so that the order does not tell them apart.
            let issued: BTreeSet<S::Digest> = opened.into_iter().flatten().collect();
            if issued.is_empty() {
                return Ok(0);
            }
            let body = Body::Passes {
                until,
                issued: issued.into_iter().collect(),
                withdrawn: Vec::new(),
            };
            if self.log_next(admin, body).await? {
                return Ok(members);
            }
        }
        Err(KvError::Conflict)
    }

    /// Ends a principal's passes, for one that is revoked or suspended. The
    /// node learns which passes were theirs.
    pub async fn withdraw_passes(
        &mut self,
        admin: &Signer<S>,
        auditor: &HolderKey<S>,
        who: AuthorId,
    ) -> Result<(), KvError> {
        let (_, owners) = self.read_history(Some(auditor)).await?;
        let theirs = owners.into_iter().filter(|(_, id)| *id == who);
        let body = Body::Passes {
            until: LogTime::ZERO,
            issued: Vec::new(),
            withdrawn: theirs.map(|(p, _)| p).collect(),
        };
        self.sign_control(admin, body).await
    }

    /// Everything that happened to the domain, oldest first. Without the
    /// auditor's key, reads with a pass have no name.
    pub async fn audit(
        &mut self,
        auditor: Option<&HolderKey<S>>,
    ) -> Result<Vec<Event<S>>, KvError> {
        self.catch_up().await?;
        Ok(self.read_history(auditor).await?.0)
    }

    async fn read_history(
        &mut self,
        auditor: Option<&HolderKey<S>>,
    ) -> Result<(Vec<Event<S>>, BTreeMap<S::Digest, AuthorId>), KvError> {
        let places = self.places();
        let mut owners = BTreeMap::new();
        let mut events = Vec::new();
        let mut again = History::new();
        let mut next = 0;
        while next < self.local.history_next {
            let f = self.node.frame(next).await?.ok_or(KvError::Corrupt)?;
            if f.id < next || f.id >= self.local.history_next {
                return Err(KvError::Corrupt);
            }
            again.push(leaf(&[&[f.kind], &f.payload]));
            next = f.id.checked_add(1).ok_or(KvError::TooLarge)?;
            match f.kind {
                F_CONTROL => {
                    let e = ControlEntry::<S>::decode(&f.payload)?;
                    if let (Body::Request(r), Some(a)) = (&e.body, auditor)
                        && let Ok(ids) = open_request(r, a)
                    {
                        for id in ids {
                            // Only the first to ask for a pass can own it.
                            owners.entry(id).or_insert(e.signer);
                        }
                    }
                    events.push(Event {
                        time: e.log_time,
                        who: Who::Principal(e.signer),
                        what: What::Control(Box::new(e)),
                    });
                }
                F_COMMIT => {
                    let c = CommitFrame::<S>::decode(&f.payload)?;
                    events.push(Event {
                        time: c.link.log_time,
                        who: Who::Principal(c.signed.submitter()),
                        what: What::Commit(c.partition, c.link.position),
                    });
                }
                F_RECEIPTS => {
                    let r = Receipts::<S>::decode(&f.payload)?;
                    reads(&r, &owners, &places, &mut events);
                }
                _ => {}
            }
        }
        // The node could have shown something else this time.
        if again.root() != self.local.history.root() {
            return Err(KvError::Fork);
        }
        Ok((events, owners))
    }

    /// Which partition each page in use is for.
    fn places(&self) -> BTreeMap<S::Digest, PartitionId> {
        let mut places = BTreeMap::new();
        for (p, part) in &self.local.log.parts {
            for c in &part.commits {
                places.extend(c.manifest.manifest().pages.iter().map(|h| (*h, *p)));
            }
            for a in &part.accepted {
                places.extend(a.manifest().pages.iter().map(|(_, h)| (*h, *p)));
            }
        }
        places
    }
}

/// The events in a node's receipts.
fn reads<S: CipherSuite>(
    r: &Receipts<S>,
    owners: &BTreeMap<S::Digest, AuthorId>,
    places: &BTreeMap<S::Digest, PartitionId>,
    events: &mut Vec<Event<S>>,
) {
    for (reader, served) in &r.served {
        let who = match reader {
            Reader::Device(d) => Who::Device(PeerIdentity::from_bytes(*d)),
            Reader::Pass(p) => owners.get(p).map_or(Who::Unknown, |id| Who::Principal(*id)),
        };
        let mut pages: BTreeMap<Option<PartitionId>, Vec<S::Digest>> = BTreeMap::new();
        for h in &served.pages {
            pages.entry(places.get(h).copied()).or_default().push(*h);
        }
        let pages = pages.into_iter().map(|(p, hashes)| What::Read(p, hashes));
        let frames = served.frames.map(|(a, b)| What::Followed(a, b));
        for what in frames.into_iter().chain(pages) {
            events.push(Event {
                time: r.until,
                who,
                what,
            });
        }
    }
}
