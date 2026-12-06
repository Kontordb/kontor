//! Reading a committed transaction back through the verification chain:
//! signed manifest, verified pages, signed statement, then entries opened
//! and checked against the statement (spec doc 14 §5, §9).

use alloc::vec::Vec;

use kontor_crypto::CipherSuite;
use kontor_page::entry::{Ciphertext, Content, Origin, Record, SubjectRef};
use kontor_page::log::VerifiedStatement;
use kontor_page::tree::RecordAddr;
use kontor_types::PartitionId;

use crate::keys::Keys;
use kontor_log::KvError;
use kontor_log::check::Checked;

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
            .window(partition, addr.epoch, addr.window)
            .ok_or(KvError::KeyCustody)?;
        let opened = entry.open(&n)?;
        let subject = opened.subject();
        let opened = match subject {
            Some(s) if opened.needs_subject_key() => {
                match keys.subject_window(partition, addr.epoch, addr.window, s) {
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
