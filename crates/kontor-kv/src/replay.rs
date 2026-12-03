//! Reading a committed transaction back through the verification chain:
//! signed manifest, verified pages, signed statement, then entries opened
//! and checked against the statement (spec doc 14 §5, §9).

use alloc::vec::Vec;

use kontor_caps::BlockStore;
use kontor_crypto::CipherSuite;
use kontor_page::entry::{Ciphertext, Content, Entry, Limits, Origin, Record, Sealed, SubjectRef};
use kontor_page::log::VerifiedStatement;
use kontor_page::manifest::VerifiedLogManifest;
use kontor_page::page::{RawPage, read_transaction};
use kontor_page::tree::RecordAddr;
use kontor_types::{PageIndex, PartitionId};

use crate::KvError;
use crate::control::Control;
use crate::keys::Keys;
use crate::store::Store;

/// A transaction's pages, verified, with its verified statement: what a
/// storage node can check without keys.
pub struct Checked<S: CipherSuite> {
    /// The author's statement.
    pub statement: VerifiedStatement<S>,
    /// The entries, still sealed.
    pub entries: Vec<Entry<Sealed<S>>>,
}

/// Reads and checks every page of the transaction `manifest` describes, and
/// its author statement. `author_ok` decides whether the author may write.
pub async fn check_pages<S: CipherSuite, B: BlockStore>(
    store: &mut Store<S, B>,
    manifest: &VerifiedLogManifest<S>,
    control: &Control<S>,
    limits: &Limits,
) -> Result<Checked<S>, KvError> {
    let m = manifest.manifest();
    let mut pages = Vec::with_capacity(m.pages.len());
    for (i, h) in m.pages.iter().enumerate() {
        let bytes = store.get_page(h).await?;
        let index = PageIndex::from_u32(u32::try_from(i).map_err(|_| KvError::TooLarge)?);
        pages.push(RawPage::new(bytes, store.page_size())?.verify_log(manifest, index)?);
    }
    let tx = read_transaction(manifest, &pages, limits)?;
    let author = tx.envelope.statement().author;
    let key = match control.principal(&author) {
        Some(p) => &p.key,
        None => return Err(KvError::Unauthorized),
    };
    let statement = tx.envelope.verify_with(key, manifest)?;
    Ok(Checked {
        statement,
        entries: tx.entries,
    })
}

/// What a member learns from one record.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum RecordContent {
    /// Opened and verified against the statement.
    Known {
        /// The record.
        record: Record,
        /// Its subject generation, for a subject row.
        subject: Option<SubjectRef>,
    },
    /// A subject row whose secret was destroyed: unreadable for good.
    Hidden {
        /// The shredded generation.
        subject: SubjectRef,
    },
}

/// One record of a transaction.
pub struct TxRecord {
    /// Where it lives.
    pub addr: RecordAddr,
    /// Its ciphertext, which a rebuild copies verbatim.
    pub ct: Ciphertext,
    /// What it says.
    pub content: RecordContent,
}

/// Opens every entry of a checked transaction with the member's keys and
/// verifies each record against the statement.
pub fn open_entries<S: CipherSuite>(
    checked: Checked<S>,
    partition: PartitionId,
    keys: &Keys<'_, S>,
) -> Result<(VerifiedStatement<S>, Vec<TxRecord>), KvError> {
    let mut out = Vec::with_capacity(checked.entries.len());
    for entry in checked.entries {
        let Origin::Log(addr) = *entry.origin() else {
            return Err(KvError::Corrupt);
        };
        let ct = entry.ciphertext().clone();
        let n = keys
            .entry(partition, addr.epoch)
            .ok_or(KvError::KeyCustody)?;
        let opened = entry.open(n.get())?;
        let subject = opened.subject();
        let opened = match subject {
            Some(s) if opened.needs_subject_key() => {
                match keys.subject_entry(partition, addr.epoch, s) {
                    Some(k) => opened.open_subject(&k)?,
                    None => {
                        out.push(TxRecord {
                            addr,
                            ct,
                            content: RecordContent::Hidden { subject: s },
                        });
                        continue;
                    }
                }
            }
            _ => opened,
        };
        let verified = opened.verify(&checked.statement)?;
        let Content::Record(record) = verified.into_content() else {
            return Err(KvError::Corrupt);
        };
        out.push(TxRecord {
            addr,
            ct,
            content: RecordContent::Known { record, subject },
        });
    }
    Ok((checked.statement, out))
}
