//! Domains: policies, parents' terms, and sharing keys with other domains
//! (spec doc 02 §1).

use alloc::boxed::Box;
use alloc::vec::Vec;

use kontor_caps::{BlockStore, Entropy};
use kontor_crypto::kem::{DecapsKey, EncapsKey, KEM_CIPHERTEXT_LEN, KemCiphertext};
use kontor_crypto::{CipherSuite, Label, WrapKey, hash};
use kontor_log::KvError;
use kontor_log::control::Body;
use kontor_log::domain::{Policy, Share, Terms};
use kontor_log::log::NodeApi;
use kontor_types::{DomainId, PartitionId};

use crate::keys::Keys;
use crate::keytree::{LeafLabel, pack, unpack};
use crate::{Client, Signer};

/// What the wrapping key is bound to, besides the key encapsulation.
fn context(from: DomainId, to: DomainId, p: PartitionId) -> Vec<u8> {
    [from.to_bytes(), to.to_bytes(), p.to_bytes()].concat()
}

impl<S, N, B, E> Client<S, N, B, E>
where
    S: CipherSuite,
    N: NodeApi<S>,
    B: BlockStore,
    E: Entropy,
{
    /// Sets the domain's policy. It cannot go below the parent's floor
    /// (D-23).
    pub async fn set_policy(&mut self, admin: &Signer<S>, policy: Policy) -> Result<(), KvError> {
        self.sign_control(admin, Body::Policy(policy)).await
    }

    /// Accepts a parent's terms: a first floor, another one, or the end of
    /// the relationship (D-48). The policy must meet the floor already.
    pub async fn accept_terms(
        &mut self,
        admin: &Signer<S>,
        terms: Terms<S>,
    ) -> Result<(), KvError> {
        self.sign_control(admin, Body::Accept(Box::new(terms)))
            .await
    }

    /// Lets another domain read a partition as it is now (D-22): wraps the
    /// keys this client holds for it to `key`, for the caller to deliver.
    /// Later epochs and data subjects need another share. Rotating the epoch
    /// and not sharing again ends access to what is written from then on.
    pub async fn share_partition(
        &mut self,
        admin: &Signer<S>,
        partition: PartitionId,
        to: DomainId,
        key: &EncapsKey,
    ) -> Result<Vec<u8>, KvError> {
        self.live()?;
        self.resolve_shreds(partition).await?;
        let from = self.control().domain().ok_or(KvError::Missing)?;
        let (ct, secret) = key.encapsulate(&mut self.local.entropy)?;
        let k = WrapKey::<S>::agreed(&secret, &ct, &context(from, to, partition));
        let shredded = self.local.subjects.get(&partition);
        let leaves = self.local.keys.iter().filter(|(l, _)| match l {
            LeafLabel::Subject(_, tag, n) => {
                l.partition() == partition && shredded.is_none_or(|s| *n >= s.generation(tag))
            }
            _ => l.partition() == partition,
        });
        let mut bytes = ct.to_bytes().to_vec();
        bytes.extend(pack(&k, leaves)?);
        let share = Share {
            partition,
            to,
            keys: hash::<S>(Label::Share, &[&bytes]),
        };
        self.sign_control(admin, Body::Share(share)).await?;
        Ok(bytes)
    }

    /// Takes the keys another domain shared with this client's domain, `to`.
    /// The other domain's log must record that it did.
    pub async fn receive_share(
        &mut self,
        bytes: &[u8],
        to: DomainId,
        key: &DecapsKey,
    ) -> Result<PartitionId, KvError> {
        self.live()?;
        let keys = hash::<S>(Label::Share, &[bytes]);
        let shares = self.control().shares();
        let share = shares.iter().find(|s| s.keys == keys && s.to == to);
        let partition = share.ok_or(KvError::Unauthorized)?.partition;
        let from = self.control().domain().ok_or(KvError::Missing)?;
        let (ct, wrapped) = bytes
            .split_first_chunk::<KEM_CIPHERTEXT_LEN>()
            .ok_or(KvError::Corrupt)?;
        let ct = KemCiphertext::from_bytes(ct);
        let secret = key.decapsulate(&ct);
        let k = WrapKey::<S>::agreed(&secret, &ct, &context(from, to, partition));
        let leaves = unpack(&k, wrapped)?;
        if leaves.iter().any(|(l, _)| l.partition() != partition) {
            return Err(KvError::Corrupt);
        }
        for (label, key) in leaves {
            if self.local.keys.get(&label).is_none() {
                let e = &mut self.local.entropy;
                self.local.keys.insert(label, key, e)?;
            }
        }
        self.persist_keys().await?;
        // Records that were hidden may not be any more.
        self.local.forget_views(partition);
        self.resolve_shreds(partition).await?;
        self.clean_keys().await?;
        Ok(partition)
    }

    /// Whether this client was given a partition's keys.
    pub(crate) fn reads(&self, p: PartitionId) -> bool {
        Keys::new(&self.local.keys).blinding(p).is_some()
    }
}
