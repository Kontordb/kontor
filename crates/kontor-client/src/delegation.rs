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

use alloc::vec::Vec;
use core::ops::RangeInclusive;

use kontor_caps::{BlockStore, Entropy};
use kontor_crypto::kem::{DecapsKey, EncapsKey, KEM_CIPHERTEXT_LEN, KemCiphertext};
use kontor_crypto::{CipherSuite, Label, WrapKey, hash};
use kontor_log::KvError;
use kontor_log::control::{Body, Delegation, MAX_WINDOWS};
use kontor_log::log::NodeApi;
use kontor_types::{AuthorId, DomainId, Epoch, PartitionId};

use crate::keys::Keys;
use crate::keytree::{LeafKey, LeafLabel, pack, unpack};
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
    /// The windows: hours since the Unix epoch, at most [`MAX_WINDOWS`].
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
    pub async fn delegate(
        &mut self,
        admin: &Signer<S>,
        grant: Grant<'_>,
    ) -> Result<Vec<u8>, KvError> {
        self.live()?;
        let p = grant.partition;
        let (first, last) = (*grant.windows.start(), *grant.windows.end());
        if first > last || last.saturating_sub(first) >= MAX_WINDOWS {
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
        let now = self.window_now(p).max(first);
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
        self.sign_control(admin, Body::EndDelegation(delegate, p))
            .await?;
        self.rotate_epoch(admin, p).await?;
        Ok(())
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
