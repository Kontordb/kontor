//! How a domain's members come to hold the same keys (D-24). Each client has
//! its own key tree. New keys, and changes to who gets them, travel through
//! the control log: every member sees them in the same order.

use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use kontor_caps::{BlockStore, Entropy};
use kontor_crypto::kem::DecapsKey;
use kontor_crypto::{CipherSuite, DigestBytes, Label, Secret32, SigContext, WrapKey, hash, sig};
use kontor_log::KvError;
use kontor_log::codec::{Reader, Writer};
use kontor_log::control::{Body, Control, Entry, Role, id_of};
use kontor_log::log::NodeApi;
use kontor_types::{AuthorId, ControlPos, DomainId, Epoch, PartitionId};

use crate::client::Local;
use crate::keytree::{KeyTree, LeafKey, LeafLabel, pack, unpack};
use crate::recovery::{KEYS, open_key, seal_key};
use crate::{Client, Signer};

/// Other members can act between reading the log and adding to it.
pub(crate) const ATTEMPTS: u32 = 8;

/// A change to who is in the group.
#[derive(Clone, Copy, Debug)]
pub enum Change<'a> {
    /// Adds the device of a principal by what it sent to apply.
    Add(AuthorId, &'a [u8]),
    /// Removes a principal's device.
    Remove(AuthorId),
    /// Replaces this device's own secrets, so that stolen ones are of no
    /// further use.
    Refresh,
}

/// The members of a domain, as a group that agrees on secrets. `kontor-mls`
/// implements it.
pub trait Group {
    /// A fresh secret, and the message that tells it to the other members.
    fn seal(&mut self) -> Result<(Vec<u8>, Secret32), KvError>;

    /// The secret in a message from `from`. `None` if it is not for this
    /// device, or not valid: no member can stop the others.
    fn open(&mut self, from: AuthorId, message: &[u8]) -> Option<Secret32>;

    /// Prepares a change. It takes effect when [`follow`](Self::follow) gets
    /// it back from the log.
    fn change(&mut self, change: Change<'_>) -> Result<Vec<u8>, KvError>;

    /// Follows a change that `from` logged. Ignores one that is not valid, or
    /// that brings in anyone who is not a `member`.
    fn follow(&mut self, from: AuthorId, change: &[u8], member: &dyn Fn(&AuthorId) -> bool);

    /// Everything needed to continue after a restart. It is secret.
    fn save(&self) -> Result<Vec<u8>, KvError>;
}

/// This client's part in the group.
pub(crate) struct Membership<S: CipherSuite> {
    group: Box<dyn Group>,
    /// The first control entry the group has not followed.
    next: ControlPos,
    /// Keys made here that no logged message has told the others yet.
    fresh: BTreeSet<LeafLabel>,
    /// The hash of the last message sent with them.
    sent: Option<S::Digest>,
    /// While recovering: opens what the old devices left, for the group there
    /// was is gone.
    pub(crate) inbox: Option<DecapsKey>,
    /// Something changed since the group was last stored.
    pub(crate) changed: bool,
}

/// What a device sends an admin to join `domain`: its group package, signed
/// with its principal's key.
pub fn sign_application<S: CipherSuite, E: Entropy>(
    signer: &Signer<S>,
    domain: DomainId,
    package: &[u8],
    entropy: &mut E,
) -> Result<Vec<u8>, KvError> {
    let message = [&domain.to_bytes()[..], package].concat();
    let signature = signer.key().sign(entropy, SigContext::Apply, &message)?;
    Ok([&signature.to_bytes()[..], package].concat())
}

/// The package in an application, if `key` signed it for `domain`.
fn check_application<'a, S: CipherSuite>(
    key: &sig::VerifyingKey<S>,
    domain: DomainId,
    application: &'a [u8],
) -> Result<&'a [u8], KvError> {
    let (signature, package) = application
        .split_first_chunk::<{ sig::SIGNATURE_LEN }>()
        .ok_or(KvError::Corrupt)?;
    let signature = sig::Signature::from_bytes(signature)?;
    let message = [&domain.to_bytes()[..], package].concat();
    key.verify(SigContext::Apply, &message, &signature)
        .map_err(|_| KvError::Unauthorized)?;
    Ok(package)
}

impl<S: CipherSuite> Membership<S> {
    fn new(group: Box<dyn Group>) -> Self {
        Self {
            group,
            next: ControlPos::ZERO,
            fresh: BTreeSet::new(),
            sent: None,
            inbox: None,
            changed: true,
        }
    }

    /// Takes the keys that were logged after `next` from a recovery inbox.
    pub(crate) fn recovering(group: Box<dyn Group>, next: ControlPos, inbox: DecapsKey) -> Self {
        let mut m = Self::new(group);
        m.next = next;
        m.inbox = Some(inbox);
        m
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>, KvError> {
        let mut w = Writer::new();
        w.put(&self.next.to_be_bytes());
        match &self.sent {
            None => w.u8(0),
            Some(h) => w.u8(1).put(h.as_ref()),
        };
        for l in &self.fresh {
            l.write(&mut w);
        }
        let mut out = Writer::new();
        out.bytes32(&w.finish())?.put(&self.group.save()?);
        Ok(out.finish())
    }

    /// Continues where a stored client left off.
    fn restore(&mut self, own: &[u8]) -> Result<(), KvError> {
        let mut r = Reader::new(own);
        self.next = ControlPos::from_be_bytes(r.array()?);
        self.sent = match r.u8()? {
            0 => None,
            _ => S::Digest::from_slice(r.take(<S::Digest as DigestBytes>::LEN)?),
        };
        while r.remaining() > 0 {
            self.fresh.insert(LeafLabel::read(&mut r)?);
        }
        self.changed = false;
        Ok(())
    }
}

impl<S: CipherSuite, B, E: Entropy> Local<S, B, E> {
    /// Adds a key made here. Before anything is written with it,
    /// [`Client::publish`] must have told the other members.
    pub(crate) fn create_key(&mut self, label: LeafLabel, key: LeafKey<S>) -> Result<(), KvError> {
        self.keys.insert(label, key, &mut self.entropy)?;
        if let Some(m) = &mut self.group {
            m.fresh.insert(label);
            m.changed = true;
        }
        Ok(())
    }

    /// Follows what a control entry means for the group.
    pub(crate) fn follow_group(&mut self, e: &Entry<S>) -> Result<(), KvError> {
        let control = &self.log.control;
        let Some(m) = self.group.as_mut().filter(|m| e.pos >= m.next) else {
            return Ok(());
        };
        m.next = e.pos.next()?;
        match &e.body {
            Body::Group(change) => {
                let member = |id: &AuthorId| control.writer(id).is_ok();
                m.group.follow(e.signer, change, &member);
            }
            Body::Keys { message, .. } if m.sent == Some(hash::<S>(Label::Share, &[message])) => {
                m.sent = None;
                m.fresh.clear();
            }
            Body::Keys { message, .. } => {
                let leaves = receive::<S>(m, e.signer, message);
                for (label, key) in leaves.unwrap_or_default() {
                    take(&mut self.keys, &mut self.entropy, control, m, label, key)?;
                }
            }
            _ => return Ok(()),
        }
        m.changed = true;
        Ok(())
    }
}

fn receive<S: CipherSuite>(
    m: &mut Membership<S>,
    from: AuthorId,
    message: &[u8],
) -> Option<Vec<(LeafLabel, LeafKey<S>)>> {
    let mut r = Reader::new(message);
    let (sealed, kept) = (r.bytes32().ok()?, r.bytes32().ok()?);
    let key = match &m.inbox {
        Some(inbox) => open_key(inbox, KEYS, kept).ok()?,
        None => WrapKey::from_secret(m.group.open(from, sealed)?),
    };
    unpack(&key, r.rest()).ok()
}

/// Keeps a key another member sent. A key in use is never replaced. One that
/// is not in effect yet is: the newest that the log holds counts for everyone.
fn take<S: CipherSuite>(
    keys: &mut KeyTree<S>,
    entropy: &mut impl Entropy,
    control: &Control<S>,
    m: &mut Membership<S>,
    label: LeafLabel,
    key: LeafKey<S>,
) -> Result<(), KvError> {
    let later = match label {
        LeafLabel::Epoch(p, e) => control.partition(&p).is_some_and(|c| e > c.epoch),
        LeafLabel::RekeyedEntry(p, _, n) | LeafLabel::RekeyedStructure(p, _, n) => {
            n > keys.rekey(&p)
        }
        LeafLabel::Blinding(_)
        | LeafLabel::Subject(..)
        | LeafLabel::Window(..)
        | LeafLabel::DelegatedStructure(..) => false,
    };
    // Another member was first with a key this client has also made.
    let late = m.fresh.remove(&label);
    if keys.get(&label).is_some() {
        if !later && !late {
            return Ok(());
        }
        keys.delete(&label, entropy)?;
    }
    keys.insert(label, key, entropy)
}

impl<S, N, B, E> Client<S, N, B, E>
where
    S: CipherSuite,
    N: NodeApi<S>,
    B: BlockStore,
    E: Entropy,
{
    /// Makes this client the first member of a group. Without one, it is the
    /// only holder of the domain's keys.
    pub async fn found_group(&mut self, group: Box<dyn Group>) -> Result<(), KvError> {
        self.live()?;
        if self.local.group.is_some() {
            return Err(KvError::Exists);
        }
        self.local.group = Some(Membership::new(group));
        self.persist_keys().await
    }

    /// Adds a device as a member, by its key and what it sent to apply, and
    /// tells the group every key this client holds. Safe to repeat. The
    /// application must be signed with `key` ([`sign_application`]), so a
    /// device cannot join as a principal whose key it does not hold.
    pub async fn add_member(
        &mut self,
        admin: &Signer<S>,
        key: sig::VerifyingKey<S>,
        role: Role,
        application: &[u8],
    ) -> Result<AuthorId, KvError> {
        let id = id_of(&key);
        let domain = self.control().domain().ok_or(KvError::Missing)?;
        let package = check_application(&key, domain, application)?;
        if self.control().principal(&id).is_none() {
            self.add_principal(admin, key, role).await?;
        }
        self.change_group(admin, Change::Add(id, package)).await?;
        for _ in 0..ATTEMPTS {
            let all = self.local.keys.labels();
            if self.send_keys(admin, &all, None).await? {
                return Ok(id);
            }
        }
        Err(KvError::Conflict)
    }

    /// Revokes a member and starts new epochs, whose keys it never gets
    /// (D-44).
    pub async fn remove_member(&mut self, admin: &Signer<S>, id: AuthorId) -> Result<(), KvError> {
        let known = self.control().principal(&id).ok_or(KvError::Missing)?;
        if known.revoked.is_none() {
            self.revoke(admin, id).await?;
        }
        self.change_group(admin, Change::Remove(id)).await?;
        // A new slot, without a share for its device if it was a holder
        // (D-246).
        if self.control().recovery().is_some_and(|r| r.slot.is_some()) {
            Box::pin(self.renew_recovery(admin)).await?;
        }
        self.rotate_epochs(admin, 0).await
    }

    /// Replaces this device's group secrets, then starts a new epoch for every
    /// partition whose current one is older than `age` milliseconds. To be
    /// called daily (D-44).
    pub async fn refresh(&mut self, admin: &Signer<S>, age: u64) -> Result<(), KvError> {
        self.change_group(admin, Change::Refresh).await?;
        self.rotate_epochs(admin, age).await
    }

    pub(crate) async fn rotate_epochs(
        &mut self,
        admin: &Signer<S>,
        age: u64,
    ) -> Result<(), KvError> {
        let now = self.time().await?.to_u64();
        let due: Vec<PartitionId> = self
            .control()
            .partitions()
            .filter(|(_, c)| now.saturating_sub(c.since.to_u64()) >= age)
            .map(|(p, _)| *p)
            .filter(|p| self.reads(*p))
            .collect();
        for p in due {
            self.rotate_epoch(admin, p).await?;
        }
        Ok(())
    }

    async fn change_group(&mut self, admin: &Signer<S>, change: Change<'_>) -> Result<(), KvError> {
        for _ in 0..ATTEMPTS {
            let m = self.local.group.as_mut().ok_or(KvError::Config)?;
            let message = m.group.change(change)?;
            if self.log_next(admin, Body::Group(message)).await? {
                return Ok(());
            }
        }
        Err(KvError::Conflict)
    }

    /// Tells the other members the keys made here since the last time.
    pub(crate) async fn publish(&mut self, signer: &Signer<S>) -> Result<(), KvError> {
        for _ in 0..ATTEMPTS {
            let fresh: Vec<LeafLabel> = match &self.local.group {
                Some(m) => m.fresh.iter().copied().collect(),
                None => return Ok(()),
            };
            if fresh.is_empty() || self.send_keys(signer, &fresh, None).await? {
                return Ok(());
            }
        }
        Err(KvError::Conflict)
    }

    /// Tells the other members the keys of a re-key this client is about to
    /// finish. Whoever does so last is the only one who can.
    pub(crate) async fn publish_rekey(
        &mut self,
        signer: &Signer<S>,
        p: PartitionId,
    ) -> Result<(), KvError> {
        let Some(m) = &self.local.group else {
            return Ok(());
        };
        let fresh: Vec<LeafLabel> = m.fresh.iter().copied().collect();
        if self.send_keys(signer, &fresh, Some(p)).await? {
            Ok(())
        } else {
            Err(KvError::Conflict)
        }
    }

    /// Whether the keys were logged; if not, another entry came first.
    async fn send_keys(
        &mut self,
        signer: &Signer<S>,
        labels: &[LeafLabel],
        rekey: Option<PartitionId>,
    ) -> Result<bool, KvError> {
        let m = self.local.group.as_mut().ok_or(KvError::Config)?;
        let (sealed, secret) = m.group.seal()?;
        let key = WrapKey::<S>::from_secret(secret);
        let recovery = self.local.log.control.recovery();
        let kept = match recovery.and_then(|r| r.slot.as_ref()) {
            Some(s) => seal_key(&s.inbox, KEYS, &key, &mut self.local.entropy)?,
            None => Vec::new(),
        };
        let leaves = self.local.keys.iter().filter(|(l, _)| labels.contains(l));
        let mut w = Writer::new();
        w.bytes32(&sealed)?
            .bytes32(&kept)?
            .put(&pack(&key, leaves)?);
        let message = w.finish();
        m.sent = Some(hash::<S>(Label::Share, &[&message]));
        self.log_next(signer, Body::Keys { rekey, message }).await
    }

    /// Logs a message from the group, if nobody logged anything since it was
    /// made.
    pub(crate) async fn log_next(
        &mut self,
        signer: &Signer<S>,
        body: Body<S>,
    ) -> Result<bool, KvError> {
        // The group has moved on. It must not do so twice from the same state.
        self.persist_keys().await?;
        let head = *self.control().head();
        match self.sign_control(signer, body).await {
            Ok(()) => self.save_group().await.map(|()| true),
            Err(e) => {
                Box::pin(self.catch_up()).await?;
                if *self.control().head() == head {
                    Err(e)
                } else {
                    Ok(false)
                }
            }
        }
    }

    /// Stores the group if it changed, with the keys it brought.
    pub(crate) async fn save_group(&mut self) -> Result<(), KvError> {
        if self.local.group.as_ref().is_some_and(|m| m.changed) {
            self.persist_keys().await?;
        }
        Ok(())
    }

    /// What a new epoch's key is: an earlier attempt's, if it can be used.
    /// With a group it cannot, for someone removed since may know it.
    pub(crate) fn drop_unused_epoch(&mut self, p: PartitionId, e: Epoch) -> Result<(), KvError> {
        let label = LeafLabel::Epoch(p, e);
        if self.local.group.is_some() && self.local.keys.get(&label).is_some() {
            self.local.keys.delete(&label, &mut self.local.entropy)?;
        }
        Ok(())
    }
}

impl<S: CipherSuite, B, E> Local<S, B, E> {
    /// What the group stored, for its implementation to load.
    pub(crate) fn stored_group(&self) -> Result<Option<&[u8]>, KvError> {
        let mut r = Reader::new(self.keys.vault());
        if r.remaining() == 0 {
            return Ok(None);
        }
        r.bytes32()?;
        Ok(Some(r.rest()))
    }

    /// Continues with a group: the stored one, or one just applied to.
    pub(crate) fn join(&mut self, group: Box<dyn Group>) -> Result<(), KvError> {
        let mut m = Membership::new(group);
        if !self.keys.vault().is_empty() {
            m.restore(Reader::new(self.keys.vault()).bytes32()?)?;
        }
        self.group = Some(m);
        Ok(())
    }
}
