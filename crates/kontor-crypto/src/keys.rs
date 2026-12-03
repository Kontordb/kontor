//! Typed keys and their derivations (spec doc 14 §2, §5).
//!
//! Every key is typed by its role and its suite, so a structure key cannot
//! be used as an entry key, and a key from one suite cannot be used with
//! another (D-71, D-72).

use core::marker::PhantomData;
use zeroize::Zeroize;

use kontor_caps::Entropy;
use kontor_types::PartitionId;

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

impl<S: CipherSuite> SubjectSecret<S> {
    /// A fresh subject key generation.
    pub fn generate<E: Entropy>(entropy: &mut E) -> Result<Self, CryptoError> {
        Secret32::generate(entropy).map(Self::from_secret)
    }
}

impl<S: CipherSuite> EntryKey<S> {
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
