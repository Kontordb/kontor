//! Getting a domain's keys back after losing its devices (spec doc 02 §4,
//! D-228). A recovery key wraps every key of the domain. Its shares are sealed
//! to their holders. Both are stored on the storage node outside the log, and
//! are replaced whenever a key is destroyed, so that the old copy cannot bring
//! it back (D-118).

use alloc::boxed::Box;
use alloc::vec::Vec;

use kontor_caps::{BlockStore, Entropy};
use kontor_crypto::kem::{DecapsKey, EncapsKey, KEM_CIPHERTEXT_LEN, KemCiphertext};
use kontor_crypto::{CipherSuite, HolderKey, WrapKey, sig};
use kontor_log::KvError;
use kontor_log::codec::{Reader, Writer};
use kontor_log::control::Body;
use kontor_log::log::NodeApi;
use kontor_log::recovery::{Act, Approval, Plan, Recovery, Rule, Slot};
use kontor_page::header::MAGIC;
use kontor_page::page::page_hash;
use kontor_types::{AuthorId, LogTime};

use crate::client::{Local, Opening};
use crate::group::{ATTEMPTS, Group, Membership};
use crate::keytree::{pack, read_ct, unpack, write_ct};
use crate::{Client, Signer};

/// What a key is sealed for: to open keys logged since the slot.
pub(crate) const KEYS: &[u8] = b"keys";
/// A share, sealed to its holder.
const HELD: &[u8] = b"held";
/// A share, sealed to the device that recovers.
const GIVEN: &[u8] = b"given";

/// Seals a key so that only the holder of `to`'s other half can open it.
pub(crate) fn seal_key<S: CipherSuite>(
    to: &EncapsKey,
    purpose: &[u8],
    key: &WrapKey<S>,
    entropy: &mut impl Entropy,
) -> Result<Vec<u8>, KvError> {
    let (ct, secret) = to.encapsulate(entropy)?;
    let k = WrapKey::<S>::agreed(&secret, &ct, purpose);
    let mut w = Writer::new();
    w.put(&ct.to_bytes());
    write_ct(&mut w, &k.wrap(purpose, key)?)?;
    Ok(w.finish())
}

/// Opens a key from [`seal_key`].
pub(crate) fn open_key<S: CipherSuite>(
    key: &DecapsKey,
    purpose: &[u8],
    sealed: &[u8],
) -> Result<WrapKey<S>, KvError> {
    let (ct, wrapped) = sealed
        .split_first_chunk::<KEM_CIPHERTEXT_LEN>()
        .ok_or(KvError::Corrupt)?;
    let ct = KemCiphertext::from_bytes(ct);
    let k = WrapKey::<S>::agreed(&key.decapsulate(&ct), &ct, purpose);
    let mut r = Reader::new(wrapped);
    let wrapped = read_ct(&mut r)?;
    r.finish()?;
    Ok(k.unwrap(purpose, &wrapped)?)
}

/// Splits `key` as `rule` says. Shares come in the order of
/// [`Rule::shares`].
fn split<S: CipherSuite>(
    rule: &Rule,
    key: WrapKey<S>,
    entropy: &mut impl Entropy,
    out: &mut Vec<WrapKey<S>>,
) -> Result<(), KvError> {
    match rule {
        Rule::Holder(_) => out.push(key),
        Rule::Any { needed, of } => {
            let n = u8::try_from(of.len()).map_err(|_| KvError::TooLarge)?;
            for (r, share) in of.iter().zip(key.split(*needed, n, entropy)?) {
                split(r, share, entropy, out)?;
            }
        }
    }
    Ok(())
}

/// The key that the shares at hand give, if they are enough.
fn combine<S: CipherSuite>(
    rule: &Rule,
    shares: &mut impl Iterator<Item = Option<WrapKey<S>>>,
) -> Result<Option<WrapKey<S>>, KvError> {
    let Rule::Any { needed, of } = rule else {
        return Ok(shares.next().flatten());
    };
    let mut found = Vec::new();
    for (n, r) in (0..=u8::MAX).zip(of) {
        if let Some(k) = combine(r, shares)? {
            found.push((n, k));
        }
    }
    if found.len() < usize::from(*needed) {
        return Ok(None);
    }
    let found: Vec<(u8, &WrapKey<S>)> = found.iter().map(|(n, k)| (*n, k)).collect();
    Ok(Some(WrapKey::combine(&found)?))
}

impl<S: CipherSuite, B, E: Entropy> Local<S, B, E> {
    /// A slot with every key, its inbox, and whether it is for the pending
    /// plan.
    fn make_slot(&mut self, now: LogTime) -> Result<(bool, EncapsKey, Vec<u8>), KvError> {
        let recovery = self.log.control.recovery().ok_or(KvError::Missing)?;
        let (next, plan) = recovery.due(now);
        let key = WrapKey::<S>::generate(&mut self.entropy)?;
        let (_, inbox) = key.inbox();
        let keys = pack(&key, self.keys.iter())?;
        let mut shares = Vec::new();
        split(&plan.rule, key, &mut self.entropy, &mut shares)?;
        let mut w = Writer::new();
        for (n, share) in plan.rule.shares().iter().zip(&shares) {
            let h = plan.holders.get(usize::from(*n)).ok_or(KvError::Corrupt)?;
            if recovery.gone(h) {
                // The device of a revoked principal gets nothing (D-246).
                w.bytes32(&[])?;
            } else {
                w.bytes32(&seal_key(&h.seal, HELD, share, &mut self.entropy)?)?;
            }
        }
        w.bytes32(&keys)?;
        Ok((next, inbox, w.finish()))
    }
}

impl<S, N, B, E> Client<S, N, B, E>
where
    S: CipherSuite,
    N: NodeApi<S>,
    B: BlockStore,
    E: Entropy,
{
    fn recovery(&self) -> Result<&Recovery<S>, KvError> {
        self.control().recovery().ok_or(KvError::Missing)
    }

    /// Sets who can recover the domain's keys, or asks to change it, with the
    /// approvals of enough current holders ([`Client::approve_plan`]). A
    /// change waits for the current plan's delay, until a slot is made after
    /// it ([`Client::renew_recovery`]). Setting the current plan again cancels
    /// a change.
    ///
    /// Keys must go through a group, which may have one member, so that new
    /// ones become recoverable too.
    pub async fn set_recovery(
        &mut self,
        admin: &Signer<S>,
        plan: Plan<S>,
        approvals: Vec<Approval<S>>,
    ) -> Result<(), KvError> {
        if self.local.group.is_none() {
            return Err(KvError::Config);
        }
        let plan = Box::new(plan);
        self.sign_control(admin, Body::Plan { plan, approvals })
            .await?;
        // The first plan has no keys yet.
        if self.recovery()?.slot.is_none() {
            return Box::pin(self.renew_recovery(admin)).await;
        }
        Ok(())
    }

    /// A holder's approval of another plan.
    pub fn approve_plan(
        &mut self,
        holder: &HolderKey<S>,
        plan: &Plan<S>,
    ) -> Result<Approval<S>, KvError> {
        self.sign_as(holder, Act::Change(plan))
    }

    fn sign_as(&mut self, holder: &HolderKey<S>, act: Act<'_, S>) -> Result<Approval<S>, KvError> {
        let c = &self.local.log.control;
        let domain = c.domain().ok_or(KvError::Missing)?;
        let r = c.recovery().ok_or(KvError::Missing)?;
        r.approve(domain, act, holder, &mut self.local.entropy)
    }

    /// Makes a new recovery key and erases what the old one protects. To be
    /// called daily, and after every deletion (D-118).
    pub async fn renew_recovery(&mut self, admin: &Signer<S>) -> Result<(), KvError> {
        self.live()?;
        for _ in 0..ATTEMPTS {
            let now = self.time().await?;
            let old = self.recovery()?.slot.as_ref().map(|s| s.pages.clone());
            let (next, inbox, slot) = self.local.make_slot(now)?;
            let size = self.node.page_size();
            let size = size.to_usize().map_err(|_| KvError::Config)?;
            // A node that restarts finds its pages by how they begin.
            let room = size.checked_sub(MAGIC.len()).ok_or(KvError::Config)?;
            let mut pages: Vec<Vec<u8>> = slot.chunks(room).map(|c| [&MAGIC, c].concat()).collect();
            for p in &mut pages {
                p.resize(size, 0);
            }
            let bytes: Vec<&[u8]> = pages.iter().map(Vec::as_slice).collect();
            self.node.put_rewrites(&bytes, &[]).await?;
            let pages: Vec<S::Digest> = pages.iter().map(|p| page_hash::<S>(p)).collect();
            let body = Body::Slot {
                next,
                inbox: Box::new(inbox),
                pages: pages.clone(),
            };
            if self.log_next(admin, body).await? {
                let old = old.unwrap_or_default();
                return if old.is_empty() {
                    Ok(())
                } else {
                    self.reclaim(admin, old).await
                };
            }
            // Others logged something first, perhaps keys that are missing
            // here.
            self.reclaim(admin, pages).await?;
        }
        Err(KvError::Conflict)
    }

    /// As [`Client::renew_recovery`], if the domain has a recovery plan.
    pub(crate) async fn forget_recoverable(&mut self, admin: &Signer<S>) -> Result<(), KvError> {
        match self.control().recovery() {
            Some(_) => Box::pin(self.renew_recovery(admin)).await,
            None => Ok(()),
        }
    }

    /// The current slot: its shares and the wrapped keys.
    async fn read_slot(&mut self) -> Result<(Vec<Vec<u8>>, Vec<u8>), KvError> {
        let r = self.recovery()?;
        let slot = r.slot.as_ref().ok_or(KvError::Missing)?;
        let (pages, n) = (slot.pages.clone(), r.plan.rule.shares().len());
        let mut bytes = Vec::new();
        for h in &pages {
            let page = self.node.page(h).await?;
            if page_hash::<S>(&page) != *h {
                return Err(KvError::Corrupt);
            }
            bytes.extend_from_slice(page.get(MAGIC.len()..).ok_or(KvError::Corrupt)?);
        }
        let mut r = Reader::new(&bytes);
        let mut shares = Vec::new();
        for _ in 0..n {
            shares.push(r.bytes32()?.to_vec());
        }
        Ok((shares, r.bytes32()?.to_vec()))
    }

    /// The shares of `holder`, by their place in [`Rule::shares`].
    async fn open_shares(
        &mut self,
        holder: &HolderKey<S>,
    ) -> Result<Vec<(u8, WrapKey<S>)>, KvError> {
        let (shares, _) = self.read_slot().await?;
        let r = self.recovery()?;
        let me = r.number(holder)?;
        let mut mine = Vec::new();
        for (i, (n, sealed)) in (0..=u8::MAX).zip(r.plan.rule.shares().iter().zip(&shares)) {
            if *n == me {
                mine.push((i, open_key(&holder.open, HELD, sealed)?));
            }
        }
        Ok(mine)
    }

    /// Shows that a holder still has its shares and can open them (D-27).
    /// Any client can do this, without keys; a member adds the result to the
    /// log with [`Client::confirm_holder`].
    pub async fn check_holder(&mut self, holder: &HolderKey<S>) -> Result<Approval<S>, KvError> {
        self.open_shares(holder).await?;
        self.sign_as(holder, Act::Present)
    }

    /// Logs what [`Client::check_holder`] found.
    pub async fn confirm_holder(
        &mut self,
        member: &Signer<S>,
        present: Approval<S>,
    ) -> Result<(), KvError> {
        self.sign_control(member, Body::Present(Box::new(present)))
            .await
    }

    /// Gives a holder's shares to a new device, which asks for them with its
    /// signing key and `to`. The holder must be sure whose device it is. Any
    /// client can do this, without keys.
    pub async fn approve_recovery(
        &mut self,
        holder: &HolderKey<S>,
        device: &sig::VerifyingKey<S>,
        to: &EncapsKey,
    ) -> Result<Vec<u8>, KvError> {
        let shares = self.open_shares(holder).await?;
        let approval = self.sign_as(holder, Act::Restore(device))?;
        let mut w = Writer::new();
        w.bytes32(&approval.encode())?;
        for (i, share) in &shares {
            let sealed = seal_key(to, GIVEN, share, &mut self.local.entropy)?;
            w.u8(*i).bytes32(&sealed)?;
        }
        Ok(w.finish())
    }

    /// Recovers the domain's keys with what enough holders approved, and makes
    /// this device an admin. This client has no keys yet
    /// ([`Opening::guest`]), and `group` is a new one: members of the old
    /// group who are still there have to apply again. Every epoch is rotated
    /// and the recovery key is replaced (D-128). Revoke lost devices next.
    pub async fn recover(
        mut self,
        device: &Signer<S>,
        key: &DecapsKey,
        approvals: &[Vec<u8>],
        replaces: &[AuthorId],
        group: Box<dyn Group>,
    ) -> Result<Self, KvError> {
        self.catch_up().await?;
        let (_, kept) = self.read_slot().await?;
        let r = self.recovery()?;
        let n = r.plan.rule.shares().len();
        let next = r.slot.as_ref().map(Slot::after).ok_or(KvError::Missing)??;
        let mut shares: Vec<Option<WrapKey<S>>> = (0..n).map(|_| None).collect();
        let mut approved = Vec::new();
        for a in approvals {
            let mut a = Reader::new(a);
            approved.push(Approval::decode(a.bytes32()?)?);
            while a.remaining() > 0 {
                let i = usize::from(a.u8()?);
                let share = open_key(key, GIVEN, a.bytes32()?)?;
                *shares.get_mut(i).ok_or(KvError::Corrupt)? = Some(share);
            }
        }
        let root = combine(&r.plan.rule, &mut shares.into_iter())?;
        let root = root.ok_or(KvError::Unauthorized)?;
        let leaves = unpack(&root, &kept)?;

        // Read the log again, now with keys.
        let checkpoint = self.checkpoint();
        let Self { node, local } = self;
        let Local {
            home,
            mut entropy,
            custody,
            mut keys,
            ..
        } = local;
        for (label, key) in leaves {
            if keys.get(&label).is_none() {
                keys.insert(label, key, &mut entropy)?;
            }
        }
        let mut local = Local::new(home, entropy, custody, keys);
        let (inbox, _) = root.inbox();
        local.group = Some(Membership::recovering(group, next, inbox));
        let mut opening = Opening::again(Self { node, local }, checkpoint);
        opening.catch_up().await?;
        opening.check(None)?;
        let mut c = Box::pin(opening.finish()).await?;
        if let Some(m) = &mut c.local.group {
            m.inbox = None;
        }
        let body = Body::Restore {
            key: Box::new(device.verifying_key()),
            approvals: approved,
            replaces: replaces.to_vec(),
        };
        c.sign_control(device, body).await?;
        Box::pin(c.renew_recovery(device)).await?;
        Box::pin(c.rotate_epochs(device, 0)).await?;
        Ok(c)
    }
}
