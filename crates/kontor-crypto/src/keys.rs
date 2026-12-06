//! Typed keys and their derivations (spec doc 14 §2, §5).
//!
//! Every key is typed by its role and its suite, so a structure key cannot
//! be used as an entry key, and a key from one suite cannot be used with
//! another (D-71, D-72).

use alloc::vec::Vec;
use core::marker::PhantomData;
use zeroize::{Zeroize, Zeroizing};

use kontor_caps::Entropy;
use kontor_types::{Epoch, PartitionId, Version};

use crate::kem::KemCiphertext;
use crate::suite::IN;
use crate::{CipherSuite, CryptoError, Label, Secret32};

macro_rules! suite_key {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        pub struct $name<S> {
            secret: Secret32,
            suite: PhantomData<fn() -> S>,
        }

        impl<S: CipherSuite> $name<S> {
            /// The key with this secret, for keys received through a grant,
            /// a key unwrap, or a test vector.
            pub const fn from_secret(secret: Secret32) -> Self {
                Self { secret, suite: PhantomData }
            }

            /// Constant-time equality.
            pub fn ct_eq(&self, other: &Self) -> bool {
                self.secret.ct_eq(&other.secret)
            }
        }
    };
}

suite_key! {
    /// A partition's epoch key `E_e` (daily, from MLS, D-44).
    EpochKey
}

suite_key! {
    /// Structure key `S_e`: wraps tree pages (doc 14 §2).
    StructureKey
}

suite_key! {
    /// Entry key `N_e`, or `N_e,s` for subject-sealed rows: encrypts entry
    /// contents (doc 14 §2).
    EntryKey
}

suite_key! {
    /// One key generation of a subject's secret (D-192). Destroying it
    /// shreds the subject's rows of that generation.
    SubjectSecret
}

suite_key! {
    /// A partition's blinding key (D-117): keys the blinded identifiers in
    /// read and write sets, subject tags, and tombstones. It is stable
    /// across epochs, so conflicts and uniqueness are detected across
    /// rotations.
    BlindingKey
}

suite_key! {
    /// A node key of a key-deletion tree (D-53, D-186): wraps its children.
    WrapKey
}

suite_key! {
    /// A one-time re-keying secret (doc 14 §7). Deriving from it consumes
    /// it, so it is destroyed as soon as the new keys exist (D-187).
    RekeySecret
}

/// What a blinded identifier names. Each purpose has its own label, so an
/// identifier of one kind never equals one of another.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Blind {
    /// A row, by its key (doc 04 §2).
    Row,
    /// A leaf page, by its page number (D-156).
    Leaf,
    /// A data subject, by its subject identifier (doc 14 §4).
    Subject,
    /// A subject key generation's tombstone (D-182).
    Tombstone,
}

impl Blind {
    const fn label(self) -> Label {
        match self {
            Self::Row => Label::BlindRow,
            Self::Leaf => Label::LeafId,
            Self::Subject => Label::BlindSubject,
            Self::Tombstone => Label::BlindTombstone,
        }
    }
}

fn derive<S: CipherSuite>(keys: &[&[u8; 32]], label: Label, parts: &[&[u8]]) -> Secret32 {
    let mut out = [0u8; 32];
    S::kdf(IN, keys, label, parts, &mut out);
    let secret = Secret32::from_bytes(out);
    out.zeroize();
    secret
}

impl<S: CipherSuite> EpochKey<S> {
    /// A fresh epoch key. In M1 epoch keys come from MLS; this is for a
    /// single-process store and for tests.
    pub fn generate<E: Entropy>(entropy: &mut E) -> Result<Self, CryptoError> {
        Secret32::generate(entropy).map(Self::from_secret)
    }

    /// `S_e = KDF(E_e, "kontor/v1/structure" || partition_id)`.
    pub fn structure_key(&self, partition: PartitionId) -> StructureKey<S> {
        let id = partition.to_bytes();
        StructureKey::from_secret(derive::<S>(
            &[self.secret.expose()],
            Label::Structure,
            &[&id],
        ))
    }

    /// `N_e = KDF(E_e, "kontor/v1/entry" || partition_id)`.
    pub fn entry_key(&self, partition: PartitionId) -> EntryKey<S> {
        let id = partition.to_bytes();
        EntryKey::from_secret(derive::<S>(&[self.secret.expose()], Label::Entry, &[&id]))
    }
}

macro_rules! generate {
    ($($name:ident),*) => {$(
        impl<S: CipherSuite> $name<S> {
            /// A fresh random key.
            pub fn generate<E: Entropy>(entropy: &mut E) -> Result<Self, CryptoError> {
                Secret32::generate(entropy).map(Self::from_secret)
            }
        }
    )*};
}

generate!(SubjectSecret, BlindingKey, WrapKey, RekeySecret);

impl<S: CipherSuite> BlindingKey<S> {
    /// A blinded identifier: `PRF(B, label || data)`, where the label
    /// depends on what is blinded.
    pub fn blind(&self, purpose: Blind, data: &[u8]) -> [u8; 32] {
        S::prf(IN, self.secret.expose(), purpose.label(), &[data])
    }
}

impl<S: CipherSuite> RekeySecret<S> {
    /// For each re-keyed epoch `e`, the fresh entry and structure keys
    /// `N'_e = KDF(rekey_secret, "kontor/v1/rekey-entry" || partition_id
    /// || e)` and `S'_e` likewise (doc 14 §7). Consumes the secret.
    pub fn derive(
        self,
        partition: PartitionId,
        epochs: &[Epoch],
    ) -> Vec<(Epoch, EntryKey<S>, StructureKey<S>)> {
        let id = partition.to_bytes();
        epochs
            .iter()
            .map(|&e| {
                let eb = e.to_be_bytes();
                let k = [self.secret.expose()];
                (
                    e,
                    EntryKey::from_secret(derive::<S>(&k, Label::RekeyEntry, &[&id, &eb])),
                    StructureKey::from_secret(derive::<S>(&k, Label::RekeyStructure, &[&id, &eb])),
                )
            })
            .collect()
    }
}

impl<S: CipherSuite> EntryKey<S> {
    /// The deterministic blind of a CRDT merged value (D-188):
    /// `KDF(N_e, "kontor/v1/merge-blind" || row_id || end_position)`.
    pub fn merge_blind(&self, row_id: &[u8; 32], end: Version) -> [u8; 32] {
        let mut out = [0u8; 32];
        let end = end.to_be_bytes();
        S::kdf(
            IN,
            &[self.secret.expose()],
            Label::MergeBlind,
            &[row_id, &end],
            &mut out,
        );
        out
    }

    /// `N_e,w = KDF(N_e, "kontor/v1/window" || w)`: the entry key of
    /// delegation window `w` (doc 14 §12). A delegate for some windows gets
    /// only theirs, and cannot derive the others or `N_e`.
    pub fn window(&self, w: u64) -> Self {
        let keys = [self.secret.expose()];
        Self::from_secret(derive::<S>(&keys, Label::Window, &[&w.to_be_bytes()]))
    }

    /// `N_e,s = KDF(N_e || subject_secret, "kontor/v1/entry-subject")`:
    /// the entry key for a subject-sealed row.
    pub fn for_subject(&self, subject: &SubjectSecret<S>) -> Self {
        let keys = [self.secret.expose(), subject.secret.expose()];
        Self::from_secret(derive::<S>(&keys, Label::EntrySubject, &[]))
    }
}

/// A hiding commitment to a record:
/// `c_i = H("kontor/v1/commit" || r_i || blind_i)` (doc 14 §5).
pub fn commitment<S: CipherSuite>(record: &[u8], blind: &[u8; 32]) -> S::Digest {
    S::hash(IN, Label::Commit, &[record, blind])
}

/// Keys usable for synthetic-IV encryption.
pub trait SivKey<S: CipherSuite>: crate::suite::sealed::Sealed {
    #[doc(hidden)]
    fn siv_secret(&self) -> &Secret32;
}

impl<S> crate::suite::sealed::Sealed for StructureKey<S> {}
impl<S> crate::suite::sealed::Sealed for EntryKey<S> {}
impl<S> crate::suite::sealed::Sealed for WrapKey<S> {}
impl<S> crate::suite::sealed::Sealed for EpochKey<S> {}
impl<S> crate::suite::sealed::Sealed for SubjectSecret<S> {}
impl<S> crate::suite::sealed::Sealed for BlindingKey<S> {}

impl<S: CipherSuite> SivKey<S> for StructureKey<S> {
    fn siv_secret(&self) -> &Secret32 {
        &self.secret
    }
}

impl<S: CipherSuite> SivKey<S> for EntryKey<S> {
    fn siv_secret(&self) -> &Secret32 {
        &self.secret
    }
}

impl<S: CipherSuite> SivKey<S> for WrapKey<S> {
    fn siv_secret(&self) -> &Secret32 {
        &self.secret
    }
}

/// Keys that a key-deletion tree may hold (D-53, D-186).
pub trait Wrappable<S: CipherSuite>: crate::suite::sealed::Sealed + Sized {
    #[doc(hidden)]
    fn wrap_secret(&self) -> &Secret32;
    #[doc(hidden)]
    fn from_wrapped(secret: Secret32) -> Self;
}

macro_rules! wrappable {
    ($($name:ident),*) => {$(
        impl<S: CipherSuite> Wrappable<S> for $name<S> {
            fn wrap_secret(&self) -> &Secret32 {
                &self.secret
            }
            fn from_wrapped(secret: Secret32) -> Self {
                Self::from_secret(secret)
            }
        }
    )*};
}

wrappable!(
    EpochKey,
    StructureKey,
    EntryKey,
    SubjectSecret,
    BlindingKey,
    WrapKey
);

impl<S: CipherSuite> WrapKey<S> {
    pub(crate) const fn secret(&self) -> &Secret32 {
        &self.secret
    }

    /// The key itself, for a device's own secure storage and nothing else
    /// (D-118).
    pub fn reveal(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.secret.expose())
    }

    /// The key both sides of a key encapsulation derive, bound to its
    /// ciphertext and to `context`.
    pub fn agreed(secret: &Secret32, ciphertext: &KemCiphertext, context: &[u8]) -> Self {
        let parts: [&[u8]; 2] = [&ciphertext.to_bytes(), context];
        Self::from_secret(derive::<S>(&[secret.expose()], Label::ShareKey, &parts))
    }

    /// Wraps `key` under this node key, binding `ad` (the key's place in
    /// the tree). Keys are uniformly random, so synthetic-IV encryption is
    /// safe and deterministic.
    pub fn wrap<K: Wrappable<S>>(
        &self,
        ad: &[u8],
        key: &K,
    ) -> Result<crate::siv::SivCiphertext<S>, CryptoError> {
        crate::siv::seal(self, ad, key.wrap_secret().expose())
    }

    /// Unwraps a key wrapped by [`WrapKey::wrap`] with the same `ad`.
    pub fn unwrap<K: Wrappable<S>>(
        &self,
        ad: &[u8],
        wrapped: &crate::siv::SivCiphertext<S>,
    ) -> Result<K, CryptoError> {
        let mut bytes = crate::siv::open(self, ad, wrapped)?;
        let secret = <[u8; 32]>::try_from(bytes.as_slice())
            .map(Secret32::from_bytes)
            .map_err(|_| CryptoError::Malformed);
        bytes.zeroize();
        secret.map(K::from_wrapped)
    }
}
