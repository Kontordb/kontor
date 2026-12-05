//! A client's copy of the log, so that it reads each entry from the storage
//! node once.
//!
//! It is trusted as little as the node: the client checks what comes from here
//! like everything else.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use kontor_caps::BlockStore;
use kontor_crypto::CipherSuite;
use kontor_log::KvError;
use kontor_log::store::{F_COPY, Store};
use kontor_types::PageSize;

use crate::{FRAME, Transport, call, request};

/// Keeps the log frames that come over a transport. Must be what
/// [`Remote`](crate::Remote) uses directly.
pub struct Kept<S: CipherSuite, T, B> {
    transport: T,
    /// `None` after a failed write.
    disk: Option<Store<S, B>>,
    /// Where each answer on `disk` is, by the log position it starts at.
    answers: BTreeMap<u64, u64>,
    /// The log position after them.
    end: u64,
    /// The newest answer, until the client asks for a frame after its start.
    /// The client reads frames in order, so by then it has checked the ones
    /// before that frame, and only those are kept.
    new: Option<(u64, Vec<u8>)>,
}

/// The last log frame in an answer, and the position after it.
fn last(answer: &[u8]) -> Option<(&[u8], u64)> {
    let (0, mut rest) = answer.split_first()? else {
        return None;
    };
    let mut last = None;
    while let Some(id) = rest.first_chunk() {
        let len = u32::from_be_bytes(rest.get(9..13)?.try_into().ok()?);
        let len = usize::try_from(len).ok()?.checked_add(13)?;
        let (frame, more) = rest.split_at_checked(len)?;
        last = Some((frame, u64::from_be_bytes(*id).checked_add(1)?));
        rest = more;
    }
    last
}

/// The frames in an answer that come before `to`, as an answer. `None` if
/// there are none.
fn before(answer: &[u8], to: u64) -> Option<Vec<u8>> {
    let (0, mut rest) = answer.split_first()? else {
        return None;
    };
    let mut out = alloc::vec![0];
    while let Some(id) = rest.first_chunk() {
        if u64::from_be_bytes(*id) >= to {
            break;
        }
        let len = u32::from_be_bytes(rest.get(9..13)?.try_into().ok()?);
        let len = usize::try_from(len).ok()?.checked_add(13)?;
        let (frame, more) = rest.split_at_checked(len)?;
        out.extend_from_slice(frame);
        rest = more;
    }
    (out.len() > 1).then_some(out)
}

impl<S: CipherSuite, T: Transport, B: BlockStore> Kept<S, T, B> {
    /// Reads the copy on `disks`. Refuses a node whose log does not continue
    /// it: a node sends only what cannot get lost any more.
    pub async fn open(mut transport: T, disks: Vec<B>, size: PageSize) -> Result<Self, KvError> {
        let mut disk = Store::new(disks, size)?;
        let found = disk.scan().await?;
        if let Some(m) = found.max_id.filter(|m| *m >= found.end) {
            disk.void(found.end, m).await?;
        }
        let (mut answers, mut end, mut newest) = (BTreeMap::new(), 0, None);
        for f in found.frames.iter().filter(|f| f.kind == F_COPY) {
            let (from, answer) = f.payload.split_first_chunk().ok_or(KvError::Corrupt)?;
            let from = u64::from_be_bytes(*from);
            if from == end
                && let Some((frame, next)) = last(answer)
            {
                answers.insert(from, f.id);
                end = next;
                newest = Some(frame);
            }
        }
        if let Some(frame) = newest {
            let mut w = request(FRAME);
            w.put(&end.saturating_sub(1).to_be_bytes());
            if !call(&mut transport, w).await.0?.starts_with(frame) {
                return Err(KvError::Rollback);
            }
        }
        Ok(Self {
            transport,
            disk: Some(disk),
            answers,
            end,
            new: None,
        })
    }

    async fn keep(&mut self, from: u64, answer: &[u8]) {
        let Some(disk) = &mut self.disk else { return };
        let Some((_, end)) = last(answer) else { return };
        let payload = [&from.to_be_bytes(), answer].concat();
        if disk.put_frame(F_COPY, &payload).await.is_ok() {
            self.end = end;
        } else {
            self.disk = None;
        }
    }

    async fn kept(&mut self, from: u64) -> Option<Vec<u8>> {
        let id = *self.answers.get(&from)?;
        let f = self.disk.as_mut()?.frame(id).await.ok()??;
        (f.id == id).then(|| f.payload.get(8..).map(<[u8]>::to_vec))?
    }
}

impl<S: CipherSuite, T: Transport, B: BlockStore> Transport for Kept<S, T, B> {
    async fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, KvError> {
        let from = match request.split_first() {
            Some((&FRAME, r)) => r.first_chunk().map(|f| u64::from_be_bytes(*f)),
            _ => None,
        };
        let Some(from) = from else {
            return self.transport.call(request).await;
        };
        // A request for a frame before the end of the newest answer is a
        // retry after the client found something wrong at that frame.
        if let Some((start, answer)) = self.new.take()
            && start < from
            && let Some(checked) = before(&answer, from)
        {
            self.keep(start, &checked).await;
        }
        if let Some(answer) = self.kept(from).await {
            return Ok(answer);
        }
        let answer = self.transport.call(request).await?;
        if from == self.end && last(&answer).is_some() {
            self.new = Some((from, answer.clone()));
        }
        Ok(answer)
    }
}
