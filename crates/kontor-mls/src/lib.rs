//! Group key management for a domain's members (D-24, D-198): MLS
//! (RFC 9420) through OpenMLS, with Kontor's own cryptography.

extern crate alloc;

mod crypto;
#[cfg(test)]
mod tests;

use alloc::collections::{BTreeMap, BTreeSet};
use std::sync::PoisonError;

use openmls::prelude::{
    BasicCredential, Capabilities, CredentialWithKey, GroupId, KeyPackage, KeyPackageIn,
    LeafNodeIndex, LeafNodeParameters, Lifetime, MlsGroup, MlsGroupCreateConfig,
    MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn, MlsMessageOut, OpenMlsProvider,
    ProcessedMessageContent, ProcessedWelcome, ProtocolMessage, ProtocolVersion, SignatureScheme,
    StagedCommit, StagedWelcome, Welcome,
};
use openmls_memory_storage::MemoryStorage;
use openmls_traits::crypto::OpenMlsCrypto as _;
use openmls_traits::signatures::{Signer, SignerError};
use tls_codec::{Deserialize as _, Serialize as _};
use zeroize::Zeroizing;

use kontor_caps::Entropy;
use kontor_client::group::{Change, Group};
use kontor_crypto::{CryptoError, Secret32};
use kontor_log::KvError;
use kontor_log::codec::{Reader, Writer};
use kontor_types::{AuthorId, DomainId};

use crypto::{Crypto, SUITE};

struct Provider<E> {
    crypto: Crypto<E>,
    storage: MemoryStorage,
}

impl<E: Entropy + Send> OpenMlsProvider for Provider<E> {
    type CryptoProvider = Crypto<E>;
    type RandProvider = Crypto<E>;
    type StorageProvider = MemoryStorage;

    fn storage(&self) -> &MemoryStorage {
        &self.storage
    }

    fn crypto(&self) -> &Crypto<E> {
        &self.crypto
    }

    fn rand(&self) -> &Crypto<E> {
        &self.crypto
    }
}

/// The device's key for signing group messages.
struct DeviceKey<'a, E> {
    crypto: &'a Crypto<E>,
    secret: &'a [u8],
}

impl<E: Entropy + Send> Signer for DeviceKey<'_, E> {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.crypto
            .sign(self.signature_scheme(), payload, self.secret)
            .map_err(SignerError::CryptoError)
    }

    fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::MLDSA87
    }
}

/// One device's place in a domain's group.
pub struct MlsMember<E> {
    provider: Provider<E>,
    id: AuthorId,
    secret: Zeroizing<Vec<u8>>,
    public: Vec<u8>,
    group: Option<MlsGroup>,
    domain: DomainId,
    /// A change this device made that is not in the log yet.
    pending: Vec<u8>,
}

/// Anything OpenMLS refuses to do with what this device gave it.
fn refused<T>(_: T) -> KvError {
    KvError::Crypto(CryptoError::Malformed)
}

/// The lifetime of every key package: always. OpenMLS checks a new member's
/// package against each member's own clock as it follows the change, so a
/// package that can expire splits the group between those who followed in
/// time and those who did not (D-243). Membership ends by removal instead.
fn always() -> Lifetime {
    Lifetime::init(0, u64::MAX)
}

/// Whether a package's lifetime is [`always`].
fn lasts(l: &Lifetime) -> bool {
    l.not_before() == 0 && l.not_after() == u64::MAX
}

/// Runs `f` so that what OpenMLS does in parallel is done one piece at a
/// time, in order. OpenMLS hands that work to rayon, and each piece draws
/// from this device's entropy: on one thread, the same entropy gives the same
/// change (D-99, D-243).
fn in_order<R: Send>(f: impl FnOnce() -> R + Send) -> Result<R, KvError> {
    let one = rayon::ThreadPoolBuilder::new().num_threads(1).build();
    Ok(one.map_err(refused)?.install(f))
}

impl<E: Entropy + Send> MlsMember<E> {
    fn new(domain: DomainId, id: AuthorId, entropy: E) -> Result<Self, KvError> {
        let provider = Provider {
            crypto: Crypto::new(entropy),
            storage: MemoryStorage::default(),
        };
        let scheme = SUITE.signature_algorithm();
        let keys = provider.crypto.signature_key_gen(scheme);
        let (secret, public) = keys.map_err(refused)?;
        Ok(Self {
            provider,
            id,
            secret: Zeroizing::new(secret),
            public,
            group: None,
            domain,
            pending: Vec::new(),
        })
    }

    fn credential(&self) -> CredentialWithKey {
        CredentialWithKey {
            credential: BasicCredential::new(self.id.to_bytes().to_vec()).into(),
            signature_key: self.public.clone().into(),
        }
    }

    /// The first member of `domain`'s group. `id` is the device's principal.
    pub fn found(domain: DomainId, id: AuthorId, entropy: E) -> Result<Self, KvError> {
        let mut m = Self::new(domain, id, entropy)?;
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(SUITE)
            .capabilities(capabilities())
            .use_ratchet_tree_extension(true)
            .lifetime(always())
            .build();
        let signer = DeviceKey {
            crypto: &m.provider.crypto,
            secret: &m.secret,
        };
        let name = GroupId::from_slice(&domain.to_bytes());
        let g = MlsGroup::new_with_group_id(&m.provider, &signer, &config, name, m.credential());
        m.group = Some(g.map_err(refused)?);
        Ok(m)
    }

    /// A device that wants to join, and what it sends an admin to apply.
    pub fn apply(domain: DomainId, id: AuthorId, entropy: E) -> Result<(Self, Vec<u8>), KvError> {
        let m = Self::new(domain, id, entropy)?;
        let signer = DeviceKey {
            crypto: &m.provider.crypto,
            secret: &m.secret,
        };
        let package = KeyPackage::builder()
            .leaf_node_capabilities(capabilities())
            .key_package_lifetime(always())
            .build(SUITE, &m.provider, &signer, m.credential())
            .map_err(refused)?;
        let package = package.key_package().tls_serialize_detached();
        Ok((m, package.map_err(refused)?))
    }

    /// The device that [`Group::save`] stored.
    pub fn load(saved: &[u8], entropy: E) -> Result<Self, KvError> {
        let mut r = Reader::new(saved);
        let (domain, id) = (r.array()?, r.array()?);
        let secret = Zeroizing::new(r.bytes32()?.to_vec());
        let public = r.bytes32()?.to_vec();
        let pending = r.bytes32()?.to_vec();
        let storage = MemoryStorage::default();
        {
            let mut values = storage
                .values
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            while r.remaining() > 0 {
                values.insert(r.bytes32()?.to_vec(), r.bytes32()?.to_vec());
            }
        }
        let group = MlsGroup::load(&storage, &GroupId::from_slice(&domain)).map_err(refused)?;
        Ok(Self {
            provider: Provider {
                crypto: Crypto::new(entropy),
                storage,
            },
            id: AuthorId::from_bytes(id),
            secret,
            public,
            group,
            domain: DomainId::from_bytes(domain),
            pending,
        })
    }

    /// Who has a device in the group.
    fn present(&self) -> BTreeSet<AuthorId> {
        let members = self.group.iter().flat_map(MlsGroup::members);
        members
            .filter_map(|m| identity(m.credential.serialized_content()))
            .collect()
    }

    fn process(&mut self, from: AuthorId, message: &[u8]) -> Option<ProcessedMessageContent> {
        let g = self.group.as_mut().filter(|g| g.is_active())?;
        let message = MlsMessageIn::tls_deserialize_exact(message).ok()?;
        let message: ProtocolMessage = message.try_into_protocol_message().ok()?;
        let m = g.process_message(&self.provider, message).ok()?;
        (identity(m.credential().serialized_content()) == Some(from)).then(|| m.into_content())
    }

    /// Joins through a change that added this device.
    fn welcome(&self, welcome: &[u8], member: &dyn Fn(&AuthorId) -> bool) -> Option<MlsGroup> {
        let message = MlsMessageIn::tls_deserialize_exact(welcome).ok()?;
        let MlsMessageBodyIn::Welcome(w) = message.extract() else {
            return None;
        };
        let staged = self.stage(w)?;
        let ours = staged.group_context().group_id().as_slice() == self.domain.to_bytes();
        let known = staged
            .members()
            .all(|m| identity(m.credential.serialized_content()).is_some_and(|id| member(&id)));
        if !ours || !known {
            return None;
        }
        staged.into_group(&self.provider).ok()
    }

    fn stage(&self, w: Welcome) -> Option<StagedWelcome> {
        let config = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .build();
        let w = ProcessedWelcome::new_from_welcome(&self.provider, &config, w).ok()?;
        // Members' packages expire after they were added, not their membership.
        openmls::prelude::JoinBuilder::new(&self.provider, w)
            .skip_lifetime_validation()
            .build()
            .ok()
    }
}

fn capabilities() -> Capabilities {
    Capabilities::new(None, Some(&[SUITE]), None, None, None)
}

fn identity(credential: &[u8]) -> Option<AuthorId> {
    credential.try_into().ok().map(AuthorId::from_bytes)
}

/// Whether a change brings in only members, each with one device, and leaves
/// `from` who they are. `present` is who has a device in the group now.
fn acceptable(
    c: &StagedCommit,
    from: AuthorId,
    present: &BTreeSet<AuthorId>,
    member: &dyn Fn(&AuthorId) -> bool,
) -> bool {
    let is = |l: Option<&openmls::prelude::LeafNode>| {
        l.is_none_or(|l| identity(l.credential().serialized_content()) == Some(from))
    };
    let mut seen = present.clone();
    let added = c.add_proposals().all(|a| {
        let package = a.add_proposal().key_package();
        let leaf = package.leaf_node();
        lasts(package.life_time())
            && identity(leaf.credential().serialized_content()).is_some_and(|id| seen.insert(id))
    });
    is(c.update_path_leaf_node())
        && added
        && c.credentials_to_verify()
            .all(|x| identity(x.serialized_content()).is_some_and(|id| member(&id)))
}

fn encode(m: &MlsMessageOut) -> Result<Vec<u8>, KvError> {
    m.tls_serialize_detached().map_err(refused)
}

impl<E: Entropy + Send> Group for MlsMember<E> {
    fn seal(&mut self) -> Result<(Vec<u8>, Secret32), KvError> {
        let g = self.group.as_mut().ok_or(KvError::KeyCustody)?;
        let signer = DeviceKey {
            crypto: &self.provider.crypto,
            secret: &self.secret,
        };
        let secret = self.provider.crypto.random::<32>().map_err(refused)?;
        let m = g.create_message(&self.provider, &signer, secret.as_slice());
        Ok((encode(&m.map_err(refused)?)?, Secret32::from_bytes(*secret)))
    }

    fn open(&mut self, from: AuthorId, message: &[u8]) -> Option<Secret32> {
        match self.process(from, message)? {
            ProcessedMessageContent::ApplicationMessage(m) => {
                let secret = Zeroizing::new(m.into_bytes());
                let secret = <[u8; 32]>::try_from(secret.as_slice()).ok()?;
                Some(Secret32::from_bytes(secret))
            }
            _ => None,
        }
    }

    fn change(&mut self, change: Change<'_>) -> Result<Vec<u8>, KvError> {
        let g = self.group.as_mut().ok_or(KvError::KeyCustody)?;
        let (p, signer) = (
            &self.provider,
            DeviceKey {
                crypto: &self.provider.crypto,
                secret: &self.secret,
            },
        );
        // One that another member's entry overtook.
        g.clear_pending_commit(&p.storage).map_err(refused)?;
        let made = in_order(|| match change {
            Change::Add(id, package) => {
                let k = KeyPackageIn::tls_deserialize_exact(package).map_err(refused)?;
                let k = k.validate(&p.crypto, ProtocolVersion::Mls10);
                let k = k.map_err(refused)?;
                // The package names the principal it is for, which has no
                // device in the group yet.
                let named = identity(k.leaf_node().credential().serialized_content());
                let present = g
                    .members()
                    .any(|m| identity(m.credential.serialized_content()) == Some(id));
                if named != Some(id) || present || !lasts(k.life_time()) {
                    return Err(KvError::Unauthorized);
                }
                let packages = [k];
                let (c, w, _) = g.add_members(p, &signer, &packages).map_err(refused)?;
                Ok((c, Some(w)))
            }
            Change::Remove(id) => {
                let gone: Vec<LeafNodeIndex> = g
                    .members()
                    .filter(|m| identity(m.credential.serialized_content()) == Some(id))
                    .map(|m| m.index)
                    .collect();
                if gone.is_empty() {
                    return Err(KvError::Missing);
                }
                let (c, w, _) = g.remove_members(p, &signer, &gone).map_err(refused)?;
                Ok((c, w))
            }
            Change::Refresh => {
                let update = g.self_update(p, &signer, LeafNodeParameters::default());
                Ok((update.map_err(refused)?.into_commit(), None))
            }
        });
        let (commit, welcome) = made??;
        let mut w = Writer::new();
        w.bytes32(&encode(&commit)?)?;
        if let Some(m) = welcome {
            w.put(&encode(&m)?);
        }
        self.pending = w.finish();
        Ok(self.pending.clone())
    }

    fn follow(&mut self, from: AuthorId, change: &[u8], member: &dyn Fn(&AuthorId) -> bool) {
        let mut r = Reader::new(change);
        let Ok(commit) = r.bytes32() else { return };
        if self.group.is_none() {
            self.group = self.welcome(r.rest(), member);
            return;
        }
        if from == self.id && change == self.pending {
            if let Some(g) = self.group.as_mut() {
                // Only fails without a pending commit, which is what it was.
                let _ = g.merge_pending_commit(&self.provider);
            }
        } else if let Some(ProcessedMessageContent::StagedCommitMessage(c)) =
            self.process(from, commit)
            && acceptable(&c, from, &self.present(), member)
            && let Some(g) = self.group.as_mut()
        {
            let _ = g.merge_staged_commit(&self.provider, *c);
        }
        self.pending.clear();
    }

    fn save(&self) -> Result<Vec<u8>, KvError> {
        let mut w = Writer::new();
        w.put(&self.domain.to_bytes())
            .put(&self.id.to_bytes())
            .bytes32(&self.secret)?
            .bytes32(&self.public)?
            .bytes32(&self.pending)?;
        let values = self.provider.storage.values.read();
        let values = values.unwrap_or_else(PoisonError::into_inner);
        // In order, so that the same state is the same bytes.
        for (k, v) in values.iter().collect::<BTreeMap<_, _>>() {
            w.bytes32(k)?.bytes32(v)?;
        }
        Ok(w.finish())
    }
}
