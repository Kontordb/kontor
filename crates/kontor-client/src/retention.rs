//! Forgetting history (D-82).
//!
//! Rows of a table with a retention are sealed for the period they were written
//! in, like the rows of a data subject. When a period is old enough, what is
//! still current moves to the present one, and the period is shredded.
//!
//! A table that has data subjects too seals each row for its subject and its
//! period together. A roster, sealed the same way, lists which subjects wrote
//! in each period: when the period ends, each of them moves on and is
//! shredded, and forgetting a subject shreds its periods.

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

/// What a data subject's rows of one period are called, in a table that has
/// both. Unlike a subject's or a period's, its first byte is 3.
pub(crate) fn pair(table: u32, period: u64, subject: &[u8]) -> Vec<u8> {
    [
        &[3][..],
        &table.to_be_bytes(),
        &period.to_be_bytes(),
        subject,
    ]
    .concat()
}

/// What a chunk of a time series is called, as a data subject. Unlike a
/// subject's, a period's or a pair's, its first byte is 4.
pub(crate) fn chunk(table: u32, chunk: i64) -> Vec<u8> {
    [&[4][..], &table.to_be_bytes(), &chunk.to_be_bytes()].concat()
}

/// Where a table's roster is. Tables and indexes never have this number.
const ROSTER: u32 = u32::MAX;

/// The first bytes of every key of a table's roster.
pub(crate) fn roster(table: u32) -> Vec<u8> {
    [ROSTER.to_be_bytes(), table.to_be_bytes()].concat()
}

/// The roster's key for a data subject's period, by the subject's tag.
pub(crate) fn roster_entry(table: u32, period: u64, tag: &[u8]) -> Vec<u8> {
    [&roster(table)[..], &period.to_be_bytes(), tag].concat()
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
        self.succeed_with(admin, p, from, to, None, None).await
    }

    /// As [`succeed`](Self::succeed), but rows whose keys start with `skip`
    /// stay, and `first` goes with the first rows that move.
    pub(crate) async fn succeed_with(
        &mut self,
        admin: &Signer<S>,
        p: PartitionId,
        from: &[u8],
        to: &[u8],
        skip: Option<&[u8]>,
        mut first: Option<Op>,
    ) -> Result<bool, KvError> {
        if !self.knows(p, from)? {
            return Ok(false);
        }
        let tag = self.subject_tag(p, from)?;
        let generation = self.local.subjects(p).generation(&tag);
        let old = SubjectRef { tag, generation };
        let stays = |k: &[u8]| skip.is_some_and(|s| k.starts_with(s));
        loop {
            let rows = self.rows(p, &[], None, None).await?.into_iter();
            let rows: Vec<Vec<u8>> = rows
                .filter(|(k, r)| r.subject == Some(old) && r.value.is_some() && !stays(k))
                .map(|(k, _)| k)
                .collect();
            if rows.is_empty() {
                break;
            }
            for keys in rows.chunks(ROWS) {
                let mut txn = self.begin(p)?;
                if let Some(op) = &first {
                    txn.write(op.clone());
                }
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
                    Ok(_) => first = None,
                    // Someone changed one of them. Look again.
                    Err(KvError::Conflict) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        self.shred(admin, p, from).await?;
        Ok(true)
    }

    /// Whether this client holds the secret of `subject`'s current
    /// generation: whether it has rows that are not shredded.
    pub(crate) fn knows(&mut self, p: PartitionId, subject: &[u8]) -> Result<bool, KvError> {
        let tag = self.subject_tag(p, subject)?;
        let generation = self.local.subjects(p).generation(&tag);
        let label = LeafLabel::Subject(p, tag, generation);
        Ok(self.local.keys.get(&label).is_some())
    }
}
