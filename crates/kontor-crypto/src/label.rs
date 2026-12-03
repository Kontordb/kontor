//! The registry of domain-separation labels (spec doc 09 §6) and
//! signature contexts (doc 09 §3).

/// A KDF, PRF, or hash purpose. Labels are never reused across purposes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Label {
    /// Synthetic IV (doc 14 §3).
    Siv,
    /// Per-message AEAD key derived from the synthetic IV (doc 14 §3).
    SivKey,
    /// Per-message AEAD nonce derived from the synthetic IV (doc 14 §3).
    SivIv,
    /// Structure key for tree pages (doc 14 §2).
    Structure,
    /// Entry key (doc 14 §2).
    Entry,
    /// Entry key combined with a subject secret (doc 14 §2).
    EntrySubject,
    /// Deterministic blind for CRDT merged values (doc 14 §4).
    MergeBlind,
    /// Hiding commitment to a record (doc 14 §5).
    Commit,
    /// Hybrid signature input (doc 09 §3).
    Sig,
    /// Re-keyed entry key (doc 14 §7).
    RekeyEntry,
    /// Re-keyed structure key (doc 14 §7).
    RekeyStructure,
}

impl Label {
    /// Every label, for registry checks.
    pub const ALL: [Self; 11] = [
        Self::Siv,
        Self::SivKey,
        Self::SivIv,
        Self::Structure,
        Self::Entry,
        Self::EntrySubject,
        Self::MergeBlind,
        Self::Commit,
        Self::Sig,
        Self::RekeyEntry,
        Self::RekeyStructure,
    ];

    /// The label's registered string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Siv => "kontor/v1/siv",
            Self::SivKey => "kontor/v1/key",
            Self::SivIv => "kontor/v1/iv",
            Self::Structure => "kontor/v1/structure",
            Self::Entry => "kontor/v1/entry",
            Self::EntrySubject => "kontor/v1/entry-subject",
            Self::MergeBlind => "kontor/v1/merge-blind",
            Self::Commit => "kontor/v1/commit",
            Self::Sig => "kontor/v1/sig",
            Self::RekeyEntry => "kontor/v1/rekey-entry",
            Self::RekeyStructure => "kontor/v1/rekey-structure",
        }
    }
}

/// What a signature is for. A signature made for one context never
/// verifies for another (doc 09 §3).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SigContext {
    /// A transaction's author content statement (doc 14 §5).
    Txn,
    /// A submitter statement over a transaction and its manifest (doc 14
    /// §5).
    Submit,
    /// A key or delegation grant.
    Grant,
    /// A signed tree root.
    Root,
    /// Signed IR (D-86).
    Ir,
    /// An audit-log entry.
    Audit,
}

impl SigContext {
    /// Every context, for registry checks.
    pub const ALL: [Self; 6] = [
        Self::Txn,
        Self::Submit,
        Self::Grant,
        Self::Root,
        Self::Ir,
        Self::Audit,
    ];

    /// The context's registered string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Txn => "txn",
            Self::Submit => "submit",
            Self::Grant => "grant",
            Self::Root => "root",
            Self::Ir => "ir",
            Self::Audit => "audit",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_unique_and_versioned() {
        for (i, a) in Label::ALL.iter().enumerate() {
            assert!(a.as_str().starts_with("kontor/v1/"));
            for b in Label::ALL.iter().skip(i + 1) {
                assert_ne!(a.as_str(), b.as_str());
            }
        }
    }

    #[test]
    fn contexts_are_unique() {
        for (i, a) in SigContext::ALL.iter().enumerate() {
            for b in SigContext::ALL.iter().skip(i + 1) {
                assert_ne!(a.as_str(), b.as_str());
            }
        }
    }
}
