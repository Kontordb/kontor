//! How a domain gets its keys back after losing its devices (spec doc 02 §4):
//! who holds shares of the recovery key, and how many of them it takes.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use kontor_caps::Entropy;
use kontor_crypto::kem::EncapsKey;
use kontor_crypto::{CipherSuite, HolderKey, SigContext, sig};
use kontor_types::{AuthorId, ControlPos, DomainId, LogTime};

use crate::KvError;
use crate::codec::{Reader, Writer};

/// Rules nest at most this deep.
const DEPTH: u32 = 4;
const HOUR: u64 = 3_600_000;

/// What a holder is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// Another device.
    Device,
    /// A printed code.
    Code,
    /// A person trusted with a share.
    Trustee,
    /// An escrow party. Never the parent domain (D-128).
    Escrow,
    /// The parent domain, for devices and sites that it enrolls (D-25).
    Parent,
}

/// Someone or something that holds shares of the recovery key.
pub struct Holder<S: CipherSuite> {
    /// What it is.
    pub kind: Kind,
    /// Seals its shares.
    pub seal: EncapsKey,
    /// Checks what it approves.
    pub sign: sig::VerifyingKey<S>,
    /// The principal whose device it is, for a device: revoking the
    /// principal ends the holder's part (D-246).
    pub principal: Option<AuthorId>,
}

impl<S: CipherSuite> Holder<S> {
    /// The public half of a holder's keys.
    pub fn new(kind: Kind, key: &HolderKey<S>) -> Result<Self, KvError> {
        Ok(Self {
            kind,
            seal: EncapsKey::from_bytes(&key.seal.to_bytes())?,
            sign: key.sign.verifying_key(),
            principal: None,
        })
    }

    /// The device of `principal`, as a holder.
    pub fn device(key: &HolderKey<S>, principal: AuthorId) -> Result<Self, KvError> {
        Ok(Self {
            principal: Some(principal),
            ..Self::new(Kind::Device, key)?
        })
    }
}

/// Who it takes to recover.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Rule {
    /// One holder, by its number in the plan.
    Holder(u8),
    /// Enough of these.
    Any {
        /// How many.
        needed: u8,
        /// Of which.
        of: Vec<Self>,
    },
}

impl Rule {
    /// Whether these holders are enough to change the plan: one more than it
    /// takes to recover, where there is one more (D-128).
    pub fn met_strictly(&self, holders: &BTreeSet<u8>) -> bool {
        match self {
            Self::Holder(n) => holders.contains(n),
            Self::Any { needed, of } => {
                let more = usize::from(*needed).saturating_add(1).min(of.len());
                of.iter().filter(|r| r.met(holders)).count() >= more
            }
        }
    }

    /// Whether these holders are enough.
    pub fn met(&self, holders: &BTreeSet<u8>) -> bool {
        match self {
            Self::Holder(n) => holders.contains(n),
            Self::Any { needed, of } => {
                of.iter().filter(|r| r.met(holders)).count() >= usize::from(*needed)
            }
        }
    }

    /// The holder of each share, in order.
    pub fn shares(&self) -> Vec<u8> {
        match self {
            Self::Holder(n) => alloc::vec![*n],
            Self::Any { of, .. } => of.iter().flat_map(Self::shares).collect(),
        }
    }

    fn valid(&self, holders: usize, depth: u32) -> bool {
        match self {
            Self::Holder(n) => usize::from(*n) < holders,
            Self::Any { needed, of } => {
                depth < DEPTH
                    && *needed > 0
                    && usize::from(*needed) <= of.len()
                    && of.iter().all(|r| r.valid(holders, depth.saturating_add(1)))
            }
        }
    }

    fn write(&self, w: &mut Writer) -> Result<(), KvError> {
        match self {
            Self::Holder(n) => {
                w.u8(0).u8(*n);
            }
            Self::Any { needed, of } => {
                w.u8(*needed)
                    .u8(u8::try_from(of.len()).map_err(|_| KvError::TooLarge)?);
                for r in of {
                    r.write(w)?;
                }
            }
        }
        Ok(())
    }

    fn read(r: &mut Reader<'_>, depth: u32) -> Result<Self, KvError> {
        let needed = r.u8()?;
        let n = r.u8()?;
        if needed == 0 {
            return Ok(Self::Holder(n));
        }
        if depth >= DEPTH {
            return Err(KvError::Corrupt);
        }
        let mut of = Vec::new();
        for _ in 0..n {
            of.push(Self::read(r, depth.saturating_add(1))?);
        }
        Ok(Self::Any { needed, of })
    }
}

/// A domain's recovery plan.
pub struct Plan<S: CipherSuite> {
    /// Who holds shares.
    pub holders: Vec<Holder<S>>,
    /// How many of them it takes.
    pub rule: Rule,
    /// Hours before a change to this plan takes effect, so that a thief can be
    /// stopped in time (D-128).
    pub delay: u32,
}

impl<S: CipherSuite> Plan<S> {
    /// A plan that needs `needed` of these holders, with the default delay of
    /// 72 hours. For a person, one of their other devices and a printed code;
    /// for an organization, two of three admins; for a device or a site, its
    /// parent domain (D-25).
    pub fn new(needed: u8, holders: Vec<Holder<S>>) -> Self {
        let of = (0..=u8::MAX).zip(&holders).map(|(n, _)| Rule::Holder(n));
        Self {
            rule: Rule::Any {
                needed,
                of: of.collect(),
            },
            holders,
            delay: 72,
        }
    }

    /// Whether an escrow party takes part.
    pub fn escrow(&self) -> bool {
        let shares = self.rule.shares();
        let mut holders = (0..=u8::MAX).zip(&self.holders);
        holders.any(|(n, h)| h.kind == Kind::Escrow && shares.contains(&n))
    }

    fn valid(&self) -> bool {
        self.holders.len() <= usize::from(u8::MAX)
            && self.rule.valid(self.holders.len(), 0)
            && self.rule.shares().len() <= usize::from(u8::MAX)
    }

    pub(crate) fn write(&self, w: &mut Writer) -> Result<(), KvError> {
        w.u32(self.delay)
            .u8(u8::try_from(self.holders.len()).map_err(|_| KvError::TooLarge)?);
        for h in &self.holders {
            w.u8(match (h.kind, h.principal) {
                (Kind::Device, None) => 1,
                (Kind::Device, Some(_)) => 6,
                (Kind::Code, _) => 2,
                (Kind::Trustee, _) => 3,
                (Kind::Escrow, _) => 4,
                (Kind::Parent, _) => 5,
            })
            .put(&h.seal.to_bytes())
            .put(&h.sign.to_bytes());
            if let (Kind::Device, Some(p)) = (h.kind, h.principal) {
                w.put(&p.to_bytes());
            }
        }
        self.rule.write(w)
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self, KvError> {
        let delay = r.u32()?;
        let mut holders = Vec::new();
        for _ in 0..r.u8()? {
            let tag = r.u8()?;
            let kind = match tag {
                1 | 6 => Kind::Device,
                2 => Kind::Code,
                3 => Kind::Trustee,
                4 => Kind::Escrow,
                5 => Kind::Parent,
                _ => return Err(KvError::Corrupt),
            };
            let seal = EncapsKey::from_bytes(&r.array()?)?;
            let sign = sig::VerifyingKey::from_bytes(&r.array()?)?;
            let principal = if tag == 6 {
                Some(AuthorId::from_bytes(r.array()?))
            } else {
                None
            };
            holders.push(Holder {
                kind,
                seal,
                sign,
                principal,
            });
        }
        let rule = Rule::read(r, 0)?;
        Ok(Self {
            holders,
            rule,
            delay,
        })
    }

    fn encode(&self) -> Result<Vec<u8>, KvError> {
        let mut w = Writer::new();
        self.write(&mut w)?;
        Ok(w.finish())
    }

    pub(crate) fn copy(&self) -> Result<Self, KvError> {
        Self::read(&mut Reader::new(&self.encode()?))
    }
}

/// What a holder approves.
#[derive(Clone, Copy)]
pub enum Act<'a, S: CipherSuite> {
    /// Another plan.
    Change(&'a Plan<S>),
    /// Giving the domain's keys to a new device, as an admin.
    Restore(&'a sig::VerifyingKey<S>),
    /// Nothing: the holder still has its share (D-27).
    Present,
}

/// A holder's approval.
pub struct Approval<S: CipherSuite> {
    /// The holder's number in the plan.
    pub holder: u8,
    signature: sig::Signature<S>,
}

impl<S: CipherSuite> Approval<S> {
    pub(crate) fn write(&self, w: &mut Writer) {
        w.u8(self.holder).put(&self.signature.to_bytes());
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self, KvError> {
        Ok(Self {
            holder: r.u8()?,
            signature: sig::Signature::from_bytes(&r.array()?)?,
        })
    }

    /// Encoding, for whoever adds it to the log.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.write(&mut w);
        w.finish()
    }

    /// Decoding.
    pub fn decode(bytes: &[u8]) -> Result<Self, KvError> {
        let mut r = Reader::new(bytes);
        let a = Self::read(&mut r)?;
        r.finish()?;
        Ok(a)
    }
}

/// Where the domain's keys are, wrapped under the current recovery key, with
/// the shares of that key sealed to their holders. Not in the log, so that it
/// can be erased.
pub struct Slot<S: CipherSuite> {
    /// Its number, from 1.
    pub number: u32,
    /// Where in the control log it is.
    pub pos: ControlPos,
    /// Adds later keys.
    pub inbox: EncapsKey,
    /// The pages it is in.
    pub pages: Vec<S::Digest>,
}

impl<S: CipherSuite> Slot<S> {
    /// The first control entry after it.
    pub fn after(&self) -> Result<ControlPos, KvError> {
        Ok(self.pos.next()?)
    }
}

/// The state of a domain's recovery.
pub struct Recovery<S: CipherSuite> {
    /// The plan in effect.
    pub plan: Plan<S>,
    /// The plan that replaces it, and when it can. Programs should tell every
    /// device and holder about it.
    pub pending: Option<(Plan<S>, LogTime)>,
    /// The current slot, once there is one.
    pub slot: Option<Slot<S>>,
    /// When each holder last showed that it has its share.
    pub seen: Vec<Option<LogTime>>,
    /// Revoked principals: their devices hold no shares any more (D-246).
    pub(crate) revoked: BTreeSet<AuthorId>,
    /// Plans so far.
    plans: u32,
}

impl<S: CipherSuite> Recovery<S> {
    pub(crate) fn new(plan: Plan<S>) -> Self {
        Self {
            seen: plan.holders.iter().map(|_| None).collect(),
            plan,
            pending: None,
            slot: None,
            revoked: BTreeSet::new(),
            plans: 1,
        }
    }

    /// Whether a holder's part has ended: it is the device of a revoked
    /// principal. New slots give it no share, and nothing it approves counts.
    pub fn gone(&self, h: &Holder<S>) -> bool {
        h.principal.is_some_and(|p| self.revoked.contains(&p))
    }

    /// Whether holders seen since `t` could recover the domain's keys.
    pub fn ready(&self, t: LogTime) -> bool {
        let seen = (0..=u8::MAX).zip(&self.seen);
        let seen = seen.filter(|(_, s)| s.is_some_and(|s| s >= t));
        self.slot.is_some() && self.plan.rule.met(&seen.map(|(n, _)| n).collect())
    }

    /// The plan the next slot is for, at log time `now`.
    pub fn due(&self, now: LogTime) -> (bool, &Plan<S>) {
        match &self.pending {
            Some((p, t)) if *t <= now => (true, p),
            _ => (false, &self.plan),
        }
    }

    fn message(&self, domain: DomainId, act: Act<'_, S>) -> Result<Vec<u8>, KvError> {
        let slot = self.slot.as_ref().map_or(0, |s| s.number);
        let mut w = Writer::new();
        w.put(&domain.to_bytes());
        match act {
            Act::Change(p) => p.write(w.u8(1).u32(self.plans))?,
            Act::Restore(key) => {
                w.u8(2).u32(slot).put(&key.to_bytes());
            }
            Act::Present => {
                w.u8(3).u32(slot);
            }
        }
        Ok(w.finish())
    }

    /// The holder's number in the plan.
    pub fn number(&self, key: &HolderKey<S>) -> Result<u8, KvError> {
        let id = key.sign.verifying_key().key_id();
        let mut holders = (0..=u8::MAX).zip(&self.plan.holders);
        let found = holders.find(|(_, h)| h.sign.key_id() == id);
        found.map(|(n, _)| n).ok_or(KvError::Unauthorized)
    }

    /// Approves `act` as a holder.
    pub fn approve<E: Entropy>(
        &self,
        domain: DomainId,
        act: Act<'_, S>,
        key: &HolderKey<S>,
        entropy: &mut E,
    ) -> Result<Approval<S>, KvError> {
        let m = self.message(domain, act)?;
        Ok(Approval {
            holder: self.number(key)?,
            signature: key.sign.sign(entropy, SigContext::Recovery, &m)?,
        })
    }

    fn verify(
        &self,
        domain: DomainId,
        act: Act<'_, S>,
        approvals: &[Approval<S>],
    ) -> Result<BTreeSet<u8>, KvError> {
        let m = self.message(domain, act)?;
        let mut holders = BTreeSet::new();
        for a in approvals {
            let h = self.plan.holders.get(usize::from(a.holder));
            let h = h.filter(|h| !self.gone(h)).ok_or(KvError::Unauthorized)?;
            h.sign.verify(SigContext::Recovery, &m, &a.signature)?;
            holders.insert(a.holder);
        }
        Ok(holders)
    }

    /// Whether enough holders approve giving the keys to a new admin.
    pub(crate) fn check_restore(
        &self,
        domain: DomainId,
        key: &sig::VerifyingKey<S>,
        approvals: &[Approval<S>],
    ) -> Result<(), KvError> {
        let holders = self.verify(domain, Act::Restore(key), approvals)?;
        if self.slot.is_some() && self.plan.rule.met(&holders) {
            Ok(())
        } else {
            Err(KvError::Unauthorized)
        }
    }

    pub(crate) fn check_present(&self, domain: DomainId, a: &Approval<S>) -> Result<(), KvError> {
        self.verify(domain, Act::Present, core::slice::from_ref(a))?;
        Ok(())
    }

    pub(crate) fn present(&mut self, holder: u8, now: LogTime) {
        if let Some(s) = self.seen.get_mut(usize::from(holder)) {
            *s = Some(now);
        }
    }

    /// Whether the plan can change to `plan`. An admin asks for it, and one
    /// more holder agrees than it takes to recover, where the plan has one
    /// more (D-128). Keeping the plan, which cancels a change, needs no
    /// holders.
    pub(crate) fn check_plan(
        recovery: Option<&Self>,
        domain: DomainId,
        plan: &Plan<S>,
        approvals: &[Approval<S>],
    ) -> Result<(), KvError> {
        if !plan.valid() {
            return Err(KvError::Config);
        }
        let Some(r) = recovery.filter(|r| r.slot.is_some()) else {
            return Ok(());
        };
        let holders = r.verify(domain, Act::Change(plan), approvals)?;
        if r.plan.rule.met_strictly(&holders) || r.plan.encode()? == plan.encode()? {
            Ok(())
        } else {
            Err(KvError::Unauthorized)
        }
    }

    /// Changes the plan as checked: after its delay if there is a slot.
    pub(crate) fn change(&mut self, plan: Plan<S>, now: LogTime) -> Result<(), KvError> {
        self.plans = self.plans.checked_add(1).ok_or(KvError::TooLarge)?;
        let plans = self.plans;
        if self.slot.is_none() {
            *self = Self::new(plan);
            self.plans = plans;
        } else if self.plan.encode()? == plan.encode()? {
            self.pending = None;
        } else {
            let delay = u64::from(self.plan.delay).saturating_mul(HOUR);
            let at = LogTime::from_u64(now.to_u64().saturating_add(delay));
            self.pending = Some((plan, at));
        }
        Ok(())
    }

    /// Whether a slot for the pending plan, if `next`, can be logged now.
    pub(crate) fn check_slot(&self, next: bool, now: LogTime) -> bool {
        !next || self.due(now).0
    }

    pub(crate) fn renew(
        &mut self,
        next: bool,
        pos: ControlPos,
        inbox: EncapsKey,
        pages: Vec<S::Digest>,
    ) -> Result<(), KvError> {
        if next && let Some((plan, _)) = self.pending.take() {
            let before = |h: &Holder<S>| {
                let id = h.sign.key_id();
                let mut old = self.plan.holders.iter().zip(&self.seen);
                old.find(|(o, _)| o.sign.key_id() == id)
                    .and_then(|(_, s)| *s)
            };
            self.seen = plan.holders.iter().map(before).collect();
            self.plan = plan;
        }
        let number = self.slot.as_ref().map_or(0, |s| s.number);
        self.slot = Some(Slot {
            number: number.checked_add(1).ok_or(KvError::TooLarge)?,
            pos,
            inbox,
            pages,
        });
        Ok(())
    }
}
