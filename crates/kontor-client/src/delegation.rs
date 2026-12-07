//! Delegation (spec doc 01 §4, D-7, D-126): an admin gives a delegate the
//! keys of some hourly windows of a partition, so that queries can run near
//! the data. The control log records each delegation, and nodes refuse a
//! delegate's writes outside it.
//!
//! A delegate holds the partition's blinding key, its structure keys, and
//! the entry keys `N_e,w` of its windows only. It sees the partition's key
//! set and write timing over all history, as an epoch delegate did (doc 14
//! §2), but reads values only of entries ordered in its windows. Rows
//! written outside them read as absent. It never holds an epoch key, so it
//! cannot derive any other window's key, and it gets no subject secrets.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ops::RangeInclusive;

use kontor_caps::{BlockStore, Entropy};
use kontor_crypto::kem::{DecapsKey, EncapsKey, KEM_CIPHERTEXT_LEN, KemCiphertext};
use kontor_crypto::{CipherSuite, Label, WrapKey, hash};
use kontor_ir::{Ir, Node, Value};
use kontor_log::KvError;
use kontor_log::control::{Body, Delegation, MAX_WINDOWS, Role};
use kontor_log::log::NodeApi;
use kontor_types::{AuthorId, DomainId, Epoch, PartitionId};

use crate::database::{Answer, Database, DbError};
use crate::keys::Keys;
use crate::keytree::{LeafKey, LeafLabel, pack, unpack};
use crate::signed::SignedIr;
use crate::{Client, Signer};

/// Evidence that a key lives in attested code (D-5): a report the host has
/// already checked against its platform's signature chain (AMD SEV-SNP,
/// Intel TDX, Arm CCA and the like). Nothing depends on one; when given,
/// the delegation records the code's measurement, and its keys are sealed
/// only to the key that the report binds.
pub trait Attested {
    /// The measurement of the code.
    fn measurement(&self) -> &[u8];
    /// The data the report binds, which must begin with
    /// [`enclave_binding`] of the delegate's key.
    fn report_data(&self) -> &[u8];
}

/// What a report must bind for keys to be sealed to `key` in an enclave.
pub fn enclave_binding<S: CipherSuite>(key: &EncapsKey) -> S::Digest {
    hash::<S>(Label::Delegation, &[b"enclave-key", &key.to_bytes()])
}

/// What an admin delegates.
pub struct Grant<'a> {
    /// The delegate: a principal with the delegate role.
    pub delegate: AuthorId,
    /// The partition.
    pub partition: PartitionId,
    /// The windows: hours since the Unix epoch, reaching at most
    /// [`MAX_WINDOWS`] ahead.
    pub windows: RangeInclusive<u64>,
    /// Whether it may write in them.
    pub write: bool,
    /// The delegate's key, that the keys are sealed to.
    pub to: &'a EncapsKey,
    /// When the delegate's key is in attested code: the report.
    pub enclave: Option<&'a dyn Attested>,
}

/// What the wrapping key is bound to, besides the key encapsulation.
fn context(domain: DomainId, delegate: AuthorId, p: PartitionId) -> Vec<u8> {
    [
        &b"delegate"[..],
        &domain.to_bytes(),
        &delegate.to_bytes(),
        &p.to_bytes(),
    ]
    .concat()
}

impl<S, N, B, E> Client<S, N, B, E>
where
    S: CipherSuite,
    N: NodeApi<S>,
    B: BlockStore,
    E: Entropy,
{
    /// Delegates windows of a partition (D-7): seals their keys to the
    /// delegate and records the delegation, signed by `admin`. Returns the
    /// sealed keys, for the caller to deliver.
    ///
    /// The keys are those of the windows' entries ordered so far, and of
    /// the rest of the windows in the current epoch. Entries ordered after
    /// the epoch rotates need a new delegation, as epochs rotate daily.
    ///
    /// A delegation that replaces one and no longer covers some of its
    /// windows from now on starts a new epoch first, so that the keys of
    /// those windows open nothing ordered from here on.
    pub async fn delegate(
        &mut self,
        admin: &Signer<S>,
        grant: Grant<'_>,
    ) -> Result<Vec<u8>, KvError> {
        Box::pin(self.grant(admin, grant, true)).await
    }

    /// Like [`Client::delegate`], without the new epoch a narrowed
    /// delegation starts: for exercising the node's own check of a
    /// delegate's windows, as the delegate keeps keys it may no longer
    /// use.
    #[doc(hidden)]
    pub async fn delegate_keeping_epoch(
        &mut self,
        admin: &Signer<S>,
        grant: Grant<'_>,
    ) -> Result<Vec<u8>, KvError> {
        Box::pin(self.grant(admin, grant, false)).await
    }

    async fn grant(
        &mut self,
        admin: &Signer<S>,
        grant: Grant<'_>,
        rotate: bool,
    ) -> Result<Vec<u8>, KvError> {
        self.live()?;
        let p = grant.partition;
        let (first, last) = (*grant.windows.start(), *grant.windows.end());
        let now = self.window_now(grant.partition).max(first);
        if first > last || last.saturating_sub(now) >= MAX_WINDOWS {
            return Err(KvError::TooLarge);
        }
        let enclave = match grant.enclave {
            None => None,
            Some(report) => {
                let bound = enclave_binding::<S>(grant.to);
                if !report.report_data().starts_with(bound.as_ref()) {
                    return Err(KvError::Unauthorized);
                }
                Some(hash::<S>(
                    Label::Delegation,
                    &[b"measurement", report.measurement()],
                ))
            }
        };
        // A delegation it replaces may have given keys for windows from now
        // on that this one does not cover: a new epoch first, so that they
        // open nothing ordered from here on.
        let from = self.window_now(p);
        let narrowed = self
            .control()
            .delegation(&grant.delegate, &p)
            .is_some_and(|old| {
                let lo = old.first.max(from);
                lo <= old.last && (lo < first || old.last > last)
            });
        if rotate && narrowed {
            self.rotate_epoch(admin, p).await?;
        }
        let domain = self.control().domain().ok_or(KvError::Missing)?;
        let part = self.part(&p)?;
        let n = part.rekeys;
        let current = self.epoch(p)?;
        // Every (epoch, window) that entries in range were sealed under,
        // then the rest of the windows in the current epoch.
        let mut pairs: Vec<(Epoch, u64)> = part
            .commits
            .iter()
            .map(|c| {
                let m = c.manifest.manifest();
                (m.epoch, m.window)
            })
            .filter(|(_, w)| grant.windows.contains(w))
            .collect();
        pairs.extend((now..=last).map(|w| (current, w)));
        pairs.sort_unstable();
        pairs.dedup();
        let k = Keys::new(&self.local.keys);
        let mut owned: Vec<(LeafLabel, LeafKey<S>)> = Vec::new();
        let mut held: Vec<(LeafLabel, &LeafKey<S>)> = Vec::new();
        let blinding = LeafLabel::Blinding(p);
        held.push((
            blinding,
            self.local.keys.get(&blinding).ok_or(KvError::KeyCustody)?,
        ));
        for &(e, w) in &pairs {
            let key = k.entry(p, e).ok_or(KvError::KeyCustody)?.get().window(w);
            owned.push((LeafLabel::Window(p, e, w, n), LeafKey::Entry(key)));
        }
        // Structure keys of every epoch: trees of any age hold rows of
        // the windows.
        let mut e = Epoch::ZERO;
        loop {
            let label = LeafLabel::DelegatedStructure(p, e, n);
            let rekeyed = LeafLabel::RekeyedStructure(p, e, n);
            match self.local.keys.get(&rekeyed) {
                Some(key) => held.push((label, key)),
                None => {
                    if let Some(LeafKey::Epoch(ek)) = self.local.keys.get(&LeafLabel::Epoch(p, e)) {
                        owned.push((label, LeafKey::Structure(ek.structure_key(p))));
                    }
                }
            }
            if e >= current {
                break;
            }
            e = e.next()?;
        }
        let (ct, secret) = grant.to.encapsulate(&mut self.local.entropy)?;
        let wrap = WrapKey::<S>::agreed(&secret, &ct, &context(domain, grant.delegate, p));
        let mut bytes = ct.to_bytes().to_vec();
        let leaves = owned
            .iter()
            .map(|(l, k)| (l, k))
            .chain(held.iter().map(|(l, k)| (l, *k)));
        bytes.extend(pack(&wrap, leaves)?);
        let d = Delegation {
            delegate: grant.delegate,
            partition: p,
            first,
            last,
            write: grant.write,
            keys: hash::<S>(Label::Delegation, &[b"keys", &bytes]),
            enclave,
        };
        self.sign_control(admin, Body::Delegate(d)).await?;
        Ok(bytes)
    }

    /// Ends a delegation early, and rotates the partition's epoch: the
    /// delegate's keys open nothing ordered from here on (doc 01 §4).
    pub async fn end_delegation(
        &mut self,
        admin: &Signer<S>,
        delegate: AuthorId,
        p: PartitionId,
    ) -> Result<(), KvError> {
        self.live()?;
        // The new epoch first: nothing ordered between the two is sealed
        // under keys the delegate holds.
        self.rotate_epoch(admin, p).await?;
        self.sign_control(admin, Body::EndDelegation(delegate, p))
            .await
    }

    /// Takes the keys of a delegation to `me`. The control log must record
    /// it, with these keys.
    pub async fn receive_delegation(
        &mut self,
        bytes: &[u8],
        me: AuthorId,
        key: &DecapsKey,
    ) -> Result<PartitionId, KvError> {
        self.live()?;
        let keys = hash::<S>(Label::Delegation, &[b"keys", bytes]);
        let d = *self
            .control()
            .delegations()
            .find(|d| d.delegate == me && d.keys == keys)
            .ok_or(KvError::Unauthorized)?;
        let p = d.partition;
        let domain = self.control().domain().ok_or(KvError::Missing)?;
        let (ct, wrapped) = bytes
            .split_first_chunk::<KEM_CIPHERTEXT_LEN>()
            .ok_or(KvError::Corrupt)?;
        let ct = KemCiphertext::from_bytes(ct);
        let wrap = WrapKey::<S>::agreed(&key.decapsulate(&ct), &ct, &context(domain, me, p));
        let leaves = unpack(&wrap, wrapped)?;
        let fits = |l: &LeafLabel| match *l {
            LeafLabel::Blinding(q) | LeafLabel::DelegatedStructure(q, ..) => q == p,
            LeafLabel::Window(q, _, w, _) => q == p && d.covers(w),
            _ => false,
        };
        if !leaves.iter().all(|(l, _)| fits(l)) {
            return Err(KvError::Corrupt);
        }
        for (label, leaf) in leaves {
            if self.local.keys.get(&label).is_none() {
                self.local
                    .keys
                    .insert(label, leaf, &mut self.local.entropy)?;
            }
        }
        self.persist_keys().await?;
        self.local.forget_views(p);
        Ok(p)
    }
}

/// What a member sends a delegate: a statement it signed, with the values
/// of its parameters, for that delegate (D-86).
pub fn ask<S: CipherSuite>(signed: &SignedIr<S>) -> Vec<u8> {
    signed.encode()
}

/// Reads what a delegate answered to [`ask`].
pub fn read_answer(bytes: &[u8]) -> Result<Answer, DbError> {
    let (status, rest) = bytes.split_first().ok_or(KvError::Corrupt)?;
    if *status != 0 {
        let why = core::str::from_utf8(rest).map_err(|_| KvError::Corrupt)?;
        return Err(DbError::Delegate(why.into()));
    }
    let bad = |_| KvError::Corrupt;
    let Node::List(parts) = Node::decode(rest).map_err(bad)? else {
        return Err(KvError::Corrupt.into());
    };
    let [Node::List(columns), Node::List(rows), Node::Int(changed)] = parts.as_slice() else {
        return Err(KvError::Corrupt.into());
    };
    let columns = columns
        .iter()
        .map(|c| match c {
            Node::Text(t) => Ok(t.clone()),
            _ => Err(KvError::Corrupt),
        })
        .collect::<Result<_, _>>()?;
    let rows = rows
        .iter()
        .map(|r| match r {
            Node::List(vs) => vs.iter().map(Value::read).collect::<Result<Vec<_>, _>>(),
            _ => Err(kontor_ir::IrError::Shape),
        })
        .collect::<Result<_, _>>()
        .map_err(bad)?;
    Ok(Answer {
        columns,
        rows,
        changed: usize::try_from(*changed).map_err(|_| KvError::Corrupt)?,
    })
}

/// What a delegate ran, for its audit trail: who signed it, and its hash.
pub struct Audited<D> {
    /// The member who signed it.
    pub author: AuthorId,
    /// The hash of the signed statement.
    pub hash: D,
}

impl<S, N, B, E> Database<S, N, B, E>
where
    S: CipherSuite,
    N: NodeApi<S>,
    B: BlockStore,
    E: Entropy,
{
    /// Answers what a member sent with [`ask`], as the delegate `me`: checks
    /// that a member or admin of the domain signed the statement, runs it as
    /// that member's, with `me` signing any writes, and returns the answer
    /// to send back. It also returns what ran, which the delegate keeps in
    /// its audit trail before it answers (D-86).
    pub async fn answer(
        &mut self,
        me: &Signer<S>,
        request: &[u8],
    ) -> (Vec<u8>, Option<Audited<S::Digest>>) {
        match self.answered(me, request).await {
            Ok((answer, audited)) => {
                let node = Node::List(alloc::vec![
                    Node::List(answer.columns.iter().cloned().map(Node::Text).collect()),
                    Node::List(
                        answer
                            .rows
                            .iter()
                            .map(|r| Node::List(r.iter().map(Ir::node).collect()))
                            .collect(),
                    ),
                    Node::Int(i64::try_from(answer.changed).unwrap_or(i64::MAX)),
                ]);
                let mut out = alloc::vec![0];
                out.extend(node.encode());
                (out, Some(audited))
            }
            Err((e, audited)) => {
                let mut out = alloc::vec![1];
                out.extend(alloc::format!("{e}").into_bytes());
                (out, audited)
            }
        }
    }

    /// The answer, or why there is none.
    async fn answered(
        &mut self,
        me: &Signer<S>,
        request: &[u8],
    ) -> Result<(Answer, Audited<S::Digest>), (DbError, Option<Audited<S::Digest>>)> {
        let plain = |e: DbError| (e, None);
        let signed = SignedIr::<S>::decode(request).map_err(|e| plain(e.into()))?;
        let author = signed.author();
        let home = self.home;
        let client = self.client(home).map_err(|e| plain(e.into()))?;
        let now = client
            .wall_now()
            .ok_or_else(|| plain(KvError::Config.into()))?;
        Box::pin(client.catch_up())
            .await
            .map_err(|e| plain(e.into()))?;
        let member = client
            .control()
            .principal(&author)
            .filter(|p| p.revoked.is_none() && matches!(p.role, Role::Member | Role::Admin));
        let unauthorized = || plain(KvError::Unauthorized.into());
        let key = member.ok_or_else(unauthorized)?.key.clone();
        let (statement, params) = signed.verify(&key).map_err(|_| unauthorized())?;
        // For this delegate of this domain, signed since it started
        // answering and not long ago, and not run before.
        let to = signed.to();
        if to.domain != home || to.delegate != me.id() {
            return Err(unauthorized());
        }
        let since = self.answering.since;
        let fresh = to.at >= since
            && to.at <= now.saturating_add(ASK_AHEAD)
            && now <= to.at.saturating_add(ASK_LIFE);
        if !fresh {
            return Err(unauthorized());
        }
        let asked = &mut self.answering.asked;
        asked.retain(|_, at| now <= at.saturating_add(ASK_LIFE));
        if asked.insert(signed.nonce(), to.at).is_some() {
            return Err(plain(KvError::Duplicate.into()));
        }
        let audited = Audited {
            author,
            hash: signed.hash(),
        };
        match self
            .run_for(me, author, &statement.statement, &params)
            .await
        {
            Ok(a) => Ok((a, audited)),
            Err(e) => Err((e, Some(audited))),
        }
    }
}

/// How long after it was signed a delegate runs a statement: five minutes.
pub const ASK_LIFE: u64 = 5 * 60 * 1000;

/// How far ahead of the delegate's clock a statement's signing time may
/// be: a minute.
pub const ASK_AHEAD: u64 = 60 * 1000;

/// What a delegate remembers of the statements it ran: when it started
/// answering, by its clock, and the nonces it ran in the last [`ASK_LIFE`].
/// A statement signed before it started is refused, so that one run before
/// a restart cannot run again after it.
#[derive(Default)]
pub(crate) struct Answering {
    pub(crate) since: u64,
    pub(crate) asked: alloc::collections::BTreeMap<[u8; 16], u64>,
}
