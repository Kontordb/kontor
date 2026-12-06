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
    /// Hash of a whole page: header, ciphertext, and tag (doc 10 §3).
    PageHash,
    /// Partition log hash chain (D-149).
    LogChain,
    /// Leaf identifier used for range conflicts and leaf lineage (D-156).
    LeafId,
    /// Interior node of a commitment Merkle tree (doc 14 §5).
    MerkleNode,
    /// Blinded row identifier in read and write sets (doc 04 §2).
    BlindRow,
    /// Blinded subject tag (doc 14 §4).
    BlindSubject,
    /// A shred's per-subject tombstone identifier (D-182).
    BlindTombstone,
    /// Hash of a signed author content statement (doc 14 §5).
    Statement,
    /// Hash of a log or rebuild manifest (doc 14 §9).
    Manifest,
    /// Control-log hash chain (D-150).
    ControlChain,
    /// A principal's key ID, from its verifying key.
    KeyId,
    /// Checksum of a local storage frame.
    Frame,
    /// Associated data of a wrapped key in a key-deletion tree (D-53).
    KeyTree,
    /// The key that wraps keys shared with another domain (D-22).
    ShareKey,
    /// Hash of keys shared with another domain, wrapped.
    Share,
    /// The key pair that adds to what a recovery key protects (D-228).
    RecoveryInbox,
    /// A recovery holder's keys, from the secret behind its code.
    Holder,
    /// Detects a mistyped recovery code.
    HolderCheck,
    /// What the log says of a pass (D-229).
    Pass,
    /// Hash of the statements that made the domain's tables.
    Schema,
    /// Hash of a signed statement, as the audit log records it (D-86).
    Ir,
    /// A delegation window's entry key (D-126).
    Window,
    /// What a delegation binds: its sealed keys, the delegate's key, an
    /// enclave's measurement (D-7).
    Delegation,
    /// What an admin approves of an extension (D-35).
    Extension,
}

impl Label {
    /// Every label, for registry checks.
    pub const ALL: [Self; 35] = [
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
        Self::PageHash,
        Self::LogChain,
        Self::LeafId,
        Self::MerkleNode,
        Self::BlindRow,
        Self::BlindSubject,
        Self::BlindTombstone,
        Self::Statement,
        Self::Manifest,
        Self::ControlChain,
        Self::KeyId,
        Self::Frame,
        Self::KeyTree,
        Self::ShareKey,
        Self::Share,
        Self::RecoveryInbox,
        Self::Holder,
        Self::HolderCheck,
        Self::Pass,
        Self::Schema,
        Self::Ir,
        Self::Window,
        Self::Delegation,
        Self::Extension,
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
            Self::PageHash => "kontor/v1/page-hash",
            Self::LogChain => "kontor/v1/log-chain",
            Self::LeafId => "kontor/v1/leaf-id",
            Self::MerkleNode => "kontor/v1/merkle-node",
            Self::BlindRow => "kontor/v1/blind-row",
            Self::BlindSubject => "kontor/v1/blind-subject",
            Self::BlindTombstone => "kontor/v1/blind-tombstone",
            Self::Statement => "kontor/v1/statement",
            Self::Manifest => "kontor/v1/manifest",
            Self::ControlChain => "kontor/v1/control-chain",
            Self::KeyId => "kontor/v1/key-id",
            Self::Frame => "kontor/v1/frame",
            Self::KeyTree => "kontor/v1/key-tree",
            Self::ShareKey => "kontor/v1/share-key",
            Self::Share => "kontor/v1/share",
            Self::RecoveryInbox => "kontor/v1/recovery-inbox",
            Self::Holder => "kontor/v1/holder",
            Self::HolderCheck => "kontor/v1/holder-check",
            Self::Pass => "kontor/v1/pass",
            Self::Schema => "kontor/v1/schema",
            Self::Ir => "kontor/v1/ir",
            Self::Window => "kontor/v1/window",
            Self::Delegation => "kontor/v1/delegation",
            Self::Extension => "kontor/v1/extension",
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
    /// A rebuild manifest, signed by each cross-checking rebuilder (D-116).
    Rebuild,
    /// A re-certification record mapping old roots to new (D-120, D-143).
    Recert,
    /// A control-log entry (D-150).
    Control,
    /// Terms a parent domain offers a child (D-23).
    Floor,
    /// What a recovery holder approves (D-128).
    Recovery,
    /// Pages an admin has a node reclaim (D-121).
    Reclaim,
    /// A device's application to join a domain's group.
    Apply,
    /// An extension's author over what it wrote (D-35).
    Extension,
}

impl SigContext {
    /// Every context, for registry checks.
    pub const ALL: [Self; 14] = [
        Self::Txn,
        Self::Submit,
        Self::Grant,
        Self::Root,
        Self::Ir,
        Self::Audit,
        Self::Rebuild,
        Self::Recert,
        Self::Control,
        Self::Floor,
        Self::Recovery,
        Self::Reclaim,
        Self::Apply,
        Self::Extension,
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
            Self::Rebuild => "rebuild",
            Self::Recert => "recert",
            Self::Control => "control",
            Self::Floor => "floor",
            Self::Recovery => "recovery",
            Self::Reclaim => "reclaim",
            Self::Apply => "apply",
            Self::Extension => "extension",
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
