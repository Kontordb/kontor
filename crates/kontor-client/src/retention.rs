//! Forgetting history (D-82).
//!
//! Rows of a table with a retention are sealed for the period they were written
//! in, like the rows of a data subject. When a period is old enough, what is
//! still current moves to the present one, and the period is shredded.

use alloc::boxed::Box;
use alloc::vec::Vec;

use kontor_caps::{BlockStore, Entropy};
use kontor_crypto::CipherSuite;
use kontor_log::KvError;
use kontor_log::log::NodeApi;
use kontor_page::entry::SubjectRef;
use kontor_types::{LogTime, PartitionId};

use crate::client::{Client, Op, Signer, Value};
use crate::keytree::LeafLabel;

/// Milliseconds.
const DAY: u64 = 86_400_000;

/// Rows that move in one transaction.
const ROWS: usize = 64;

/// The period that `now` is in, for a table whose history is kept for `days`.
pub(crate) fn period(now: LogTime, days: u32) -> u64 {
    let len = u64::from(days).saturating_mul(DAY);
    now.to_u64().checked_div(len).unwrap_or(0)
}

/// The periods whose history has been kept for at least `least` days, too.
pub(crate) fn over(now: LogTime, days: u32, least: u32) -> u64 {
    let keep = u64::from(days.max(least)).saturating_mul(DAY);
    let until = now.to_u64().saturating_sub(keep);
    period(LogTime::from_u64(until), days)
}

/// What a period is called, as a data subject.
pub(crate) fn name(table: u32, period: u64) -> Vec<u8> {
    [
        // Unlike a subject's (database.rs), whose first byte is 1.
        &[2][..],
        &b"retention"[..],
        &table.to_be_bytes(),
        &period.to_be_bytes(),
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
    /// Gives the rows of data subject `from` to `to`, and shreds `from`, so that
    /// only what is current remains. Returns whether there was anything to do.
    pub async fn succeed(
        &mut self,
        admin: &Signer<S>,
        p: PartitionId,
        from: &[u8],
        to: &[u8],
    ) -> Result<bool, KvError> {
        let tag = self.subject_tag(p, from)?;
        let generation = self.local.subjects(p).generation(&tag);
        if self
            .local
            .keys
            .get(&LeafLabel::Subject(p, tag, generation))
            .is_none()
        {
            return Ok(false);
        }
        let old = SubjectRef { tag, generation };
        loop {
            let rows = self.rows(p, &[], None, None).await?.into_iter();
            let rows: Vec<Vec<u8>> = rows
                .filter(|(_, r)| r.subject == Some(old) && r.value.is_some())
                .map(|(k, _)| k)
                .collect();
            if rows.is_empty() {
                break;
            }
            for keys in rows.chunks(ROWS) {
                let mut txn = self.begin(p)?;
                for key in keys {
                    if let Some(Value::Bytes(value)) = self.txn_get(&mut txn, key).await? {
                        txn.write(Op::Put {
                            key: key.clone(),
                            value,
                            subject: Some(to.to_vec()),
                        });
                    }
                }
                match Box::pin(self.commit(txn, admin)).await {
                    // Someone changed one of them. Look again.
                    Ok(_) | Err(KvError::Conflict) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        self.shred(admin, p, from).await?;
        Ok(true)
    }
}
