//! A client's copy of the log, so that it reads each entry from the storage
//! node once, and, if asked, of the pages it read, so that it can read
//! them again while the node cannot be reached (D-12).
//!
//! It is trusted as little as the node: the client checks what comes from here
//! like everything else.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use kontor_caps::BlockStore;
use kontor_crypto::{CipherSuite, DigestBytes};
use kontor_log::KvError;
use kontor_log::log::CommitFrame;
use kontor_log::store::{F_COMMIT, F_COPY, F_HELLO, F_PAGE, Store};
use kontor_types::PageSize;

use crate::{FRAME, HELLO, PAGE, Transport, call, request};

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
    /// Whether pages are kept too.
    keep_pages: bool,
    /// Where each kept page is, by its hash.
    pages: BTreeMap<Vec<u8>, u64>,
    /// The node's answer to the greeting, the last time it gave one.
    hello: Option<Vec<u8>>,
    /// The newest kept frame and its position, while the node has not yet
    /// shown that its log continues the copy: it could not be reached when
    /// the copy was opened.
    unchecked: Option<(u64, Vec<u8>)>,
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
    pub async fn open(transport: T, disks: Vec<B>, size: PageSize) -> Result<Self, KvError> {
        let mut disk = Store::new(disks, size)?;
        let found = disk.scan().await?;
        if let Some(m) = found.max_id.filter(|m| *m >= found.end) {
            disk.void(found.end, m).await?;
        }
        let (mut answers, mut end, mut newest) = (BTreeMap::new(), 0, None);
        let mut pages = BTreeMap::new();
        for f in found.frames.iter().filter(|f| f.kind == F_PAGE) {
            if let Some(hash) = f.payload.get(..<S::Digest as DigestBytes>::LEN) {
                pages.insert(hash.to_vec(), f.id);
            }
        }
        let hello = found.frames.iter().rfind(|f| f.kind == F_HELLO);
        let hello = hello.map(|f| f.payload.clone());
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
        let unchecked = newest.map(|f| (end.saturating_sub(1), f.to_vec()));
        let mut kept = Self {
            transport,
            disk: Some(disk),
            answers,
            end,
            new: None,
            keep_pages: false,
            pages,
            hello,
            unchecked,
        };
        match kept.check().await {
            Err(KvError::Io(_)) | Ok(()) => Ok(kept),
            Err(e) => Err(e),
        }
    }

    /// Keeps the pages that the client reads as well, to read offline. They
    /// are kept until the copy is deleted.
    #[must_use]
    pub const fn with_pages(mut self) -> Self {
        self.keep_pages = true;
        self
    }

    /// Refuses a node whose log does not continue the copy. Until that is
    /// known, nothing new is asked of the node.
    async fn check(&mut self) -> Result<(), KvError> {
        let Some((at, frame)) = &self.unchecked else {
            return Ok(());
        };
        let mut w = request(FRAME);
        w.put(&at.to_be_bytes());
        if !call(&mut self.transport, w).await.0?.starts_with(frame) {
            return Err(KvError::Rollback);
        }
        self.unchecked = None;
        Ok(())
    }

    /// Answers a request that the node is not needed for: a kept page, or,
    /// while the node cannot be reached, its page size.
    async fn answer(&mut self, request: &[u8]) -> Option<Vec<u8>> {
        match request.split_first() {
            Some((&PAGE, r)) if self.keep_pages => {
                let hash = r.get(..<S::Digest as DigestBytes>::LEN)?;
                let id = *self.pages.get(hash)?;
                let f = self.disk.as_mut()?.frame(id).await.ok()??;
                let answer = f.payload.get(hash.len()..)?;
                (f.id == id && f.payload.starts_with(hash)).then(|| answer.to_vec())
            }
            _ => None,
        }
    }

    async fn keep_hello(&mut self, answer: &[u8]) {
        let Some(disk) = &mut self.disk else { return };
        if disk.put_frame(F_HELLO, answer).await.is_ok() {
            self.hello = Some(answer.to_vec());
        } else {
            self.disk = None;
        }
    }

    async fn keep_page(&mut self, request: &[u8], answer: &[u8]) {
        let Some((&PAGE, r)) = request.split_first() else {
            return;
        };
        let Some(hash) = r.get(..<S::Digest as DigestBytes>::LEN) else {
            return;
        };
        // Only an answer with the page, not an error.
        if !self.keep_pages || answer.first() != Some(&0) || self.pages.contains_key(hash) {
            return;
        }
        let Some(disk) = &mut self.disk else { return };
        match disk.add_frame(F_PAGE, &[hash, answer].concat()).await {
            Ok(id) => {
                self.pages.insert(hash.to_vec(), id);
            }
            Err(_) => self.disk = None,
        }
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
        if self.keep_pages {
            self.keep_embedded(answer).await;
        }
    }

    /// Keeps the pages that commits in `answer` carry, which the client
    /// reads from the frame and not with a request of its own.
    async fn keep_embedded(&mut self, answer: &[u8]) {
        let Some((0, mut rest)) = answer.split_first() else {
            return;
        };
        while let Some(header) = rest.get(..13) {
            let Some(len) = header.get(9..13).and_then(|l| l.try_into().ok()) else {
                return;
            };
            let Ok(len) = usize::try_from(u32::from_be_bytes(len)) else {
                return;
            };
            let Some((frame, more)) = rest.split_at_checked(len.saturating_add(13)) else {
                return;
            };
            rest = more;
            let (Some(&F_COMMIT), Some(payload)) = (frame.get(8), frame.get(13..)) else {
                continue;
            };
            let Ok(commit) = CommitFrame::<S>::decode(payload) else {
                continue;
            };
            for (hash, offset, n) in commit.embedded() {
                let Some(bytes) = payload.get(offset..offset.saturating_add(n)) else {
                    continue;
                };
                let page = [&[PAGE][..], hash.as_ref()].concat();
                self.keep_page(&page, &[&[0][..], bytes].concat()).await;
            }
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
        if let Some(answer) = self.answer(request).await {
            return Ok(answer);
        }
        let from = match request.split_first() {
            Some((&FRAME, r)) => r.first_chunk().map(|f| u64::from_be_bytes(*f)),
            _ => None,
        };
        if let Some(from) = from {
            // A request for a frame before the end of the newest answer is
            // a retry after the client found something wrong at that frame.
            if let Some((start, answer)) = self.new.take()
                && start < from
                && let Some(checked) = before(&answer, from)
            {
                self.keep(start, &checked).await;
            }
            if let Some(answer) = self.kept(from).await {
                return Ok(answer);
            }
        }
        let answer = match self.check().await {
            Ok(()) => self.transport.call(request).await,
            Err(e) => Err(e),
        };
        let answer = match answer {
            // The node cannot be reached, but how it answered is known.
            Err(KvError::Io(e)) if request.first() == Some(&HELLO) => {
                return self.hello.clone().ok_or(KvError::Io(e));
            }
            answer => answer?,
        };
        if request.first() == Some(&HELLO) && self.hello.as_ref() != Some(&answer) {
            self.keep_hello(&answer).await;
        }
        match from {
            Some(from) if from == self.end && last(&answer).is_some() => {
                self.new = Some((from, answer.clone()));
            }
            Some(_) => {}
            None => self.keep_page(request, &answer).await,
        }
        Ok(answer)
    }
}
