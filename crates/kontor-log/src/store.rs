//! Page and frame storage over one or more mirrored block stores (spec doc
//! 03 §3–§4, doc 10 §6).
//!
//! Pages are content-addressed by their page hash and verified on every
//! read; a copy that fails its hash is repaired from another mirror.
//! Engine metadata is written as frames: sequentially numbered records
//! split over page-sized slots, each slot checksummed, so a torn or lost
//! slot is detected rather than misread.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use kontor_caps::{BlockStore, IoError, PageBuf, SegmentPos};
use kontor_crypto::{CipherSuite, DigestBytes, Label, hash};
use kontor_page::header::MAGIC;
use kontor_page::page::page_hash;
use kontor_types::PageSize;

use crate::KvError;

const FRAME_MAGIC: [u8; 4] = *b"KVFR";
const FRAME_VERSION: u8 = 1;
/// magic 4, version 1, kind 1, frame id 8, part 2, parts 2, length 4.
const FRAME_HEADER: usize = 22;

// Frame kinds (ENGINE.md).
/// Frame kind of a control-log entry.
pub const F_CONTROL: u8 = 1;
/// Frame kind of a committed transaction.
pub const F_COMMIT: u8 = 2;
/// Frame kind of an accepted tree.
pub const F_ACCEPT: u8 = 3;
/// Frame kind of a wrapped key tree, on a client's own mirrors.
pub const F_KEYTREE: u8 = 4;
/// Frame kind of a transaction rewritten by a re-key.
pub const F_REWRITE: u8 = 5;
/// Frame kind of the re-certification that ends a re-key.
pub const F_RECERT: u8 = 6;
/// Frame kind of reclaimed page hashes.
pub const F_TOMBSTONE: u8 = 7;

/// Frame kind of a void marker: `first || last`, frame ids that recovery
/// discarded. A scan skips them, so ids after a discarded range stay
/// usable.
pub const F_VOID: u8 = 8;
/// Frame kind of a client's checkpoint, on its own mirrors.
pub const F_CHECKPOINT: u8 = 9;
/// What the node served, and to whom (D-15).
pub const F_RECEIPTS: u8 = 10;
/// Part of a client's copy of the log, on its own mirrors.
pub const F_COPY: u8 = 11;
/// A write a client queued while offline, on its own mirrors (D-56).
pub const F_TENTATIVE: u8 = 12;
/// The number of a queued write that is settled, on a client's own
/// mirrors.
pub const F_SETTLED: u8 = 13;
/// A page a client kept for reading offline, on its own mirrors.
pub const F_PAGE: u8 = 14;
/// A node's answer to a client's greeting, kept for when it cannot be
/// reached, on the client's own mirrors.
pub const F_HELLO: u8 = 15;
/// The number of a queued write that was sent at least once, on a
/// client's own mirrors.
pub const F_SENT: u8 = 16;

/// A frame read back during recovery.
pub struct Frame {
    /// Its sequence number.
    pub id: u64,
    /// What it holds: one of the `F_` kinds.
    pub kind: u8,
    /// Its contents, joined from its parts.
    pub payload: Vec<u8>,
}

/// What a recovery scan found.
pub struct Scan {
    /// Complete frames in id order, up to the first missing one.
    pub frames: Vec<Frame>,
    /// Frames after the first gap, which are discarded.
    pub discarded: usize,
    /// The id after the last frame in sequence.
    pub end: u64,
    /// The largest frame id seen in any valid slot.
    pub max_id: Option<u64>,
}

/// Mirrored storage of pages and frames.
pub struct Store<S: CipherSuite, B> {
    mirrors: Vec<B>,
    page_size: PageSize,
    page_len: usize,
    pages: BTreeMap<S::Digest, Vec<(usize, SegmentPos)>>,
    /// Pages stored inside a frame's payload rather than in slots of their
    /// own: a commit's log pages, in its commit frame.
    embedded: BTreeMap<S::Digest, Embedded>,
    /// The slot copies of each frame, part by part.
    frame_slots: BTreeMap<u64, FrameSlots>,
    /// Each frame's kind.
    kinds: BTreeMap<u64, u8>,
    next_frame: u64,
    last: Vec<Option<SegmentPos>>,
    repairs: u64,
    /// Repair copies appended since the last successful sync.
    unsynced_repairs: bool,
}

fn chunk_room<D: DigestBytes>(page_len: usize) -> Result<usize, KvError> {
    page_len
        .checked_sub(FRAME_HEADER)
        .and_then(|n| n.checked_sub(D::LEN))
        .ok_or(KvError::Config)
}

impl<S: CipherSuite, B: BlockStore> Store<S, B> {
    /// A store over `mirrors`, not yet scanned.
    pub fn new(mirrors: Vec<B>, page_size: PageSize) -> Result<Self, KvError> {
        let page_len = page_size.to_usize().map_err(|_| KvError::Config)?;
        if mirrors.is_empty() {
            return Err(KvError::Config);
        }
        let n = mirrors.len();
        Ok(Self {
            mirrors,
            page_size,
            page_len,
            pages: BTreeMap::new(),
            embedded: BTreeMap::new(),
            frame_slots: BTreeMap::new(),
            kinds: BTreeMap::new(),
            next_frame: 0,
            last: alloc::vec![None; n],
            repairs: 0,
            unsynced_repairs: false,
        })
    }

    /// The size of every page.
    pub const fn page_size(&self) -> PageSize {
        self.page_size
    }

    /// The id of the newest frame; 0 if there is none.
    pub const fn newest_frame(&self) -> u64 {
        self.next_frame.saturating_sub(1)
    }

    /// Copies repaired from another mirror so far.
    pub const fn repairs(&self) -> u64 {
        self.repairs
    }

    fn buf(&self, bytes: &[u8]) -> Result<PageBuf, KvError> {
        let mut buf = PageBuf::zeroed(self.page_size).map_err(KvError::Io)?;
        let dst = buf.as_bytes_mut();
        if bytes.len() != dst.len() {
            return Err(KvError::Config);
        }
        dst.copy_from_slice(bytes);
        Ok(buf)
    }

    async fn append_all(&mut self, bytes: &[u8]) -> Result<Vec<(usize, SegmentPos)>, KvError> {
        let buf = self.buf(bytes)?;
        let mut out = Vec::with_capacity(self.mirrors.len());
        for (i, m) in self.mirrors.iter().enumerate() {
            let pos = m.append(&buf).await.map_err(KvError::Io)?;
            if let Some(l) = self.last.get_mut(i) {
                *l = Some(pos);
            }
            out.push((i, pos));
        }
        Ok(out)
    }

    /// Stores a page on every mirror.
    pub async fn put_page(&mut self, bytes: &[u8]) -> Result<S::Digest, KvError> {
        // Recovery would not find it.
        if !bytes.starts_with(&MAGIC) {
            return Err(KvError::Corrupt);
        }
        let h = page_hash::<S>(bytes);
        // Always written, even if the page is already indexed: that happens
        // when a save a crash interrupted is repeated, and the copies it
        // left may be on one mirror only, or damaged.
        let at = self.append_all(bytes).await?;
        self.pages.insert(h, at);
        Ok(h)
    }

    /// Whether a page with this hash is stored.
    pub fn has_page(&self, h: &S::Digest) -> bool {
        self.pages.contains_key(h) || self.embedded.contains_key(h)
    }

    /// Records that the page with hash `h` is bytes `offset..offset + len`
    /// of frame `frame`'s payload, its trailing zero padding trimmed.
    pub fn embed(&mut self, h: S::Digest, frame: u64, offset: usize, len: usize) {
        self.embedded.insert(h, Embedded { frame, offset, len });
    }

    /// The first frame at or after `from`, read back and checked.
    pub async fn frame(&mut self, from: u64) -> Result<Option<Frame>, KvError> {
        let Some((&id, &kind)) = self.kinds.range(from..).next() else {
            return Ok(None);
        };
        let room = chunk_room::<S::Digest>(self.page_len)?;
        let parts = self.frame_slots.get(&id).map_or(0, Vec::len);
        let mut payload = Vec::new();
        for part in 0..parts {
            payload.extend_from_slice(&self.frame_part(id, part, room).await?);
        }
        let _ = self.sync_repairs().await;
        Ok(Some(Frame { id, kind, payload }))
    }

    /// Reads the page with this hash, checking it. A copy that fails is
    /// replaced by appending a good one to that mirror (self-healing).
    pub async fn get_page(&mut self, h: &S::Digest) -> Result<Vec<u8>, KvError> {
        if !self.pages.contains_key(h)
            && let Some(e) = self.embedded.get(h).copied()
        {
            return self.get_embedded(h, e).await;
        }
        let copies = self.pages.get(h).cloned().ok_or(KvError::Missing)?;
        let mut good: Option<Vec<u8>> = None;
        let mut bad = Vec::new();
        let mut io = None;
        // Read faults can be transient (a stale read, a flipped bit on the
        // read path), so when every copy fails the copies are read again
        // before the page is declared lost.
        for _ in 0..READ_ATTEMPTS {
            for (m, pos) in &copies {
                let Some(store) = self.mirrors.get(*m) else {
                    continue;
                };
                let mut buf = PageBuf::zeroed(self.page_size).map_err(KvError::Io)?;
                match store.read(*pos, &mut buf).await {
                    Ok(()) if page_hash::<S>(buf.as_bytes()) == *h => {
                        if good.is_none() {
                            good = Some(buf.as_bytes().to_vec());
                        }
                    }
                    Ok(()) | Err(IoError::OutOfRange) => {
                        if !bad.contains(&(*m, *pos)) {
                            bad.push((*m, *pos));
                        }
                    }
                    Err(e) => io = Some(e),
                }
                if good.is_some() && bad.is_empty() {
                    break;
                }
            }
            if good.is_some() {
                break;
            }
        }
        if good.is_none() && io.is_none() {
            good = self.search(h).await?;
        }
        let Some(bytes) = good else {
            return Err(io.map_or(KvError::DataLoss, KvError::Io));
        };
        // Mirrors with no copy at all get one too: a page recovered from a
        // single mirror (the other copy unsynced and lost in a crash) is
        // otherwise one fault from loss, and the next read of that copy
        // could be the one that rots it (found by the simulation).
        let held: Vec<usize> = self
            .pages
            .get(h)
            .map(|c| c.iter().map(|(m, _)| *m).collect())
            .unwrap_or_default();
        let absent = (0..self.mirrors.len())
            .filter(|m| !held.contains(m))
            .map(|m| (m, None));
        let repairs: Vec<(usize, Option<SegmentPos>)> = bad
            .into_iter()
            .map(|(m, pos)| (m, Some(pos)))
            .chain(absent)
            .collect();
        for (m, old) in repairs {
            let buf = self.buf(&bytes)?;
            let Some(store) = self.mirrors.get(m) else {
                continue;
            };
            let Ok(new) = store.append(&buf).await else {
                continue;
            };
            if let Some(copies) = self.pages.get_mut(h) {
                if let Some(pos) = old {
                    copies.retain(|c| *c != (m, pos));
                }
                copies.push((m, new));
            }
            if let Some(l) = self.last.get_mut(m) {
                *l = Some(new);
            }
            self.repairs = self.repairs.saturating_add(1);
            self.unsynced_repairs = true;
        }
        // A repair copy counts only once durable: until then a crash can
        // lose it, and the next fault on the other mirror loses the page.
        // Best effort: the read itself has succeeded, and a failed sync
        // leaves the repair to the next one.
        let _ = self.sync_repairs().await;
        Ok(bytes)
    }

    /// Reads an embedded page from its frame: only the frame parts the
    /// page spans, each from the first mirror with a valid slot, then pads
    /// the trimmed bytes back to a page and checks the hash. Slot copies
    /// that fail, and mirrors with none, get a good copy appended, as for
    /// a page of its own.
    async fn get_embedded(&mut self, h: &S::Digest, e: Embedded) -> Result<Vec<u8>, KvError> {
        let room = chunk_room::<S::Digest>(self.page_len)?;
        let end = e.offset.checked_add(e.len).ok_or(KvError::Corrupt)?;
        let first = e.offset.checked_div(room).ok_or(KvError::Config)?;
        let last = end
            .saturating_sub(1)
            .checked_div(room)
            .ok_or(KvError::Config)?
            .max(first);
        let mut bytes = Vec::with_capacity(self.page_len);
        for part in first..=last {
            let chunk = self.frame_part(e.frame, part, room).await?;
            let base = part.checked_mul(room).ok_or(KvError::TooLarge)?;
            let lo = e.offset.saturating_sub(base);
            let hi = end.saturating_sub(base).min(chunk.len());
            bytes.extend_from_slice(chunk.get(lo..hi).ok_or(KvError::Corrupt)?);
        }
        if bytes.len() != e.len || bytes.len() > self.page_len {
            return Err(KvError::Corrupt);
        }
        bytes.resize(self.page_len, 0);
        if page_hash::<S>(&bytes) != *h {
            return Err(KvError::Corrupt);
        }
        let _ = self.sync_repairs().await;
        Ok(bytes)
    }

    /// Part `part` of frame `id`'s payload, read and checked, repairing
    /// copies that fail and mirrors that hold none.
    async fn frame_part(&mut self, id: u64, part: usize, room: usize) -> Result<Vec<u8>, KvError> {
        let copies = self
            .frame_slots
            .get(&id)
            .and_then(|s| s.get(part))
            .cloned()
            .ok_or(KvError::Missing)?;
        let want = u16::try_from(part).map_err(|_| KvError::TooLarge)?;
        let mut good: Option<(Vec<u8>, Vec<u8>)> = None;
        let mut bad = Vec::new();
        let mut io = None;
        for _ in 0..READ_ATTEMPTS {
            for (m, pos) in &copies {
                let Some(store) = self.mirrors.get(*m) else {
                    continue;
                };
                let mut buf = PageBuf::zeroed(self.page_size).map_err(KvError::Io)?;
                match store.read(*pos, &mut buf).await {
                    Ok(()) => match parse_slot::<S>(buf.as_bytes(), room) {
                        Some((i, _, p, _, chunk)) if i == id && p == want => {
                            if good.is_none() {
                                good = Some((buf.as_bytes().to_vec(), chunk));
                            }
                        }
                        _ => {
                            if !bad.contains(&(*m, *pos)) {
                                bad.push((*m, *pos));
                            }
                        }
                    },
                    Err(IoError::OutOfRange) => {
                        if !bad.contains(&(*m, *pos)) {
                            bad.push((*m, *pos));
                        }
                    }
                    Err(e) => io = Some(e),
                }
                if good.is_some() && bad.is_empty() {
                    break;
                }
            }
            if good.is_some() {
                break;
            }
        }
        if good.is_none()
            && io.is_none()
            && let Some((at, slot, chunk)) = self.search_slot(id, want, room).await?
        {
            if let Some(c) = self.frame_slots.get_mut(&id).and_then(|s| s.get_mut(part))
                && !c.contains(&at)
            {
                c.push(at);
            }
            good = Some((slot, chunk));
        }
        let Some((slot, chunk)) = good else {
            return Err(io.map_or(KvError::DataLoss, KvError::Io));
        };
        let held: Vec<usize> = self
            .frame_slots
            .get(&id)
            .and_then(|s| s.get(part))
            .map(|c| c.iter().map(|(m, _)| *m).collect())
            .unwrap_or_default();
        let absent = (0..self.mirrors.len())
            .filter(|m| !held.contains(m))
            .map(|m| (m, None));
        let repairs: Vec<(usize, Option<SegmentPos>)> = bad
            .into_iter()
            .map(|(m, pos)| (m, Some(pos)))
            .chain(absent)
            .collect();
        for (m, old) in repairs {
            let buf = self.buf(&slot)?;
            let Some(store) = self.mirrors.get(m) else {
                continue;
            };
            let Ok(new) = store.append(&buf).await else {
                continue;
            };
            if let Some(c) = self.frame_slots.get_mut(&id).and_then(|s| s.get_mut(part)) {
                if let Some(pos) = old {
                    c.retain(|x| *x != (m, pos));
                }
                c.push((m, new));
            }
            if let Some(l) = self.last.get_mut(m) {
                *l = Some(new);
            }
            self.repairs = self.repairs.saturating_add(1);
            self.unsynced_repairs = true;
        }
        Ok(chunk)
    }

    /// [`Store::search`] for a frame slot: the first valid slot of frame
    /// `id`, part `part`, on any mirror, with where it is. A stale read
    /// during the recovery scan can record a frame slot at the position
    /// read rather than where it lives (found by the simulation).
    async fn search_slot(
        &self,
        id: u64,
        part: u16,
        room: usize,
    ) -> Result<Option<((usize, SegmentPos), Vec<u8>, Vec<u8>)>, KvError> {
        for (m, store) in self.mirrors.iter().enumerate() {
            let mut segment = 0u64;
            loop {
                let mut slot = 0u64;
                loop {
                    let pos = SegmentPos::new(segment, slot);
                    let mut buf = PageBuf::zeroed(self.page_size).map_err(KvError::Io)?;
                    match read_retrying(store, pos, &mut buf).await {
                        Ok(()) => {}
                        Err(IoError::OutOfRange) => break,
                        Err(e) => return Err(KvError::Io(e)),
                    }
                    if let Some((i, _, p, _, chunk)) = parse_slot::<S>(buf.as_bytes(), room)
                        && i == id
                        && p == part
                    {
                        return Ok(Some(((m, pos), buf.as_bytes().to_vec(), chunk)));
                    }
                    slot = slot.checked_add(1).ok_or(KvError::TooLarge)?;
                }
                if slot == 0 {
                    break;
                }
                segment = segment.checked_add(1).ok_or(KvError::TooLarge)?;
            }
        }
        Ok(None)
    }

    /// Makes repair and scrub copies durable, if any are pending.
    pub async fn sync_repairs(&mut self) -> Result<(), KvError> {
        if self.unsynced_repairs {
            self.sync().await?;
        }
        Ok(())
    }

    /// The last resort before a page is declared lost: reads every slot of
    /// every mirror for a copy the index does not know. A stale read during
    /// the recovery scan serves another slot's page, so the index can miss
    /// a good copy (found by the simulation: that copy was the only one
    /// left once the other mirror's rotted). Records and returns the first
    /// copy found.
    async fn search(&mut self, h: &S::Digest) -> Result<Option<Vec<u8>>, KvError> {
        for (m, store) in self.mirrors.iter().enumerate() {
            let mut segment = 0u64;
            loop {
                let mut slot = 0u64;
                loop {
                    let pos = SegmentPos::new(segment, slot);
                    let mut buf = PageBuf::zeroed(self.page_size).map_err(KvError::Io)?;
                    match read_retrying(store, pos, &mut buf).await {
                        Ok(()) => {}
                        Err(IoError::OutOfRange) => break,
                        Err(e) => return Err(KvError::Io(e)),
                    }
                    if page_hash::<S>(buf.as_bytes()) == *h {
                        let copies = self.pages.entry(*h).or_default();
                        if !copies.contains(&(m, pos)) {
                            copies.push((m, pos));
                        }
                        return Ok(Some(buf.as_bytes().to_vec()));
                    }
                    slot = slot.checked_add(1).ok_or(KvError::TooLarge)?;
                }
                if slot == 0 {
                    break;
                }
                segment = segment.checked_add(1).ok_or(KvError::TooLarge)?;
            }
        }
        Ok(None)
    }

    /// Scrub: copies a page to every mirror without a valid copy of it.
    pub async fn replicate(&mut self, h: &S::Digest) -> Result<(), KvError> {
        // An embedded page is scrubbed with its frame.
        if !self.pages.contains_key(h) && self.embedded.contains_key(h) {
            return Ok(());
        }
        let have: Vec<usize> = self
            .pages
            .get(h)
            .map(|c| c.iter().map(|(m, _)| *m).collect())
            .unwrap_or_default();
        if (0..self.mirrors.len()).all(|m| have.contains(&m)) {
            return Ok(());
        }
        let bytes = self.get_page(h).await?;
        let have: Vec<usize> = self
            .pages
            .get(h)
            .map(|c| c.iter().map(|(m, _)| *m).collect())
            .unwrap_or_default();
        let buf = self.buf(&bytes)?;
        for (m, store) in self.mirrors.iter().enumerate() {
            if have.contains(&m) {
                continue;
            }
            let pos = store.append(&buf).await.map_err(KvError::Io)?;
            if let Some(copies) = self.pages.get_mut(h) {
                copies.push((m, pos));
            }
            if let Some(l) = self.last.get_mut(m) {
                *l = Some(pos);
            }
            self.repairs = self.repairs.saturating_add(1);
            self.unsynced_repairs = true;
        }
        Ok(())
    }

    /// Forgets a reclaimed page (D-121): it is never served or repaired
    /// again.
    pub fn forget(&mut self, h: &S::Digest) {
        self.pages.remove(h);
        self.embedded.remove(h);
    }

    /// Appends a frame: the next id, split over slots.
    /// Voids the frame ids from `first` to `last`, which recovery could not
    /// use: later frames are numbered past every id seen, and a durable
    /// void marker records the range so a later scan skips it.
    pub async fn void(&mut self, first: u64, last: u64) -> Result<(), KvError> {
        self.next_frame = last.saturating_add(1);
        self.frame_slots.retain(|id, _| *id < first);
        self.kinds.retain(|id, _| *id < first);
        let mut range = first.to_be_bytes().to_vec();
        range.extend_from_slice(&last.to_be_bytes());
        self.put_frame(F_VOID, &range).await?;
        self.sync().await
    }

    /// Writes a frame to every mirror. It is durable after the next sync.
    pub async fn put_frame(&mut self, kind: u8, payload: &[u8]) -> Result<(), KvError> {
        self.append_frame(kind, payload).await.map(|_| ())
    }

    /// [`Self::put_frame`], returning the frame's id.
    pub async fn add_frame(&mut self, kind: u8, payload: &[u8]) -> Result<u64, KvError> {
        self.append_frame(kind, payload).await
    }

    /// Appends a frame whose payload holds pages: each `(hash, offset,
    /// len)` is a page's bytes, trailing zeros trimmed. The pages are then
    /// read from the frame (D-226: a commit's log pages share its slot).
    pub async fn put_frame_with_pages(
        &mut self,
        kind: u8,
        payload: &[u8],
        pages: &[(S::Digest, usize, usize)],
    ) -> Result<(), KvError> {
        let id = self.append_frame(kind, payload).await?;
        for (h, offset, len) in pages {
            self.embed(*h, id, *offset, *len);
        }
        Ok(())
    }

    async fn append_frame(&mut self, kind: u8, payload: &[u8]) -> Result<u64, KvError> {
        let room = chunk_room::<S::Digest>(self.page_len)?;
        let chunks: Vec<&[u8]> = if payload.is_empty() {
            alloc::vec![&[][..]]
        } else {
            payload.chunks(room).collect()
        };
        let parts = u16::try_from(chunks.len()).map_err(|_| KvError::TooLarge)?;
        let id = self.next_frame;
        let mut slots = Vec::with_capacity(chunks.len());
        for (part, chunk) in chunks.iter().enumerate() {
            let part = u16::try_from(part).map_err(|_| KvError::TooLarge)?;
            let len = u32::try_from(chunk.len()).map_err(|_| KvError::TooLarge)?;
            let mut slot = Vec::with_capacity(self.page_len);
            slot.extend_from_slice(&FRAME_MAGIC);
            slot.push(FRAME_VERSION);
            slot.push(kind);
            slot.extend_from_slice(&id.to_be_bytes());
            slot.extend_from_slice(&part.to_be_bytes());
            slot.extend_from_slice(&parts.to_be_bytes());
            slot.extend_from_slice(&len.to_be_bytes());
            slot.extend_from_slice(chunk);
            let body = self
                .page_len
                .checked_sub(<S::Digest as DigestBytes>::LEN)
                .ok_or(KvError::Config)?;
            slot.resize(body, 0);
            let sum = hash::<S>(Label::Frame, &[&slot]);
            slot.extend_from_slice(sum.as_ref());
            slots.push(self.append_all(&slot).await?);
        }
        self.next_frame = self.next_frame.checked_add(1).ok_or(KvError::TooLarge)?;
        self.frame_slots.insert(id, slots);
        self.kinds.insert(id, kind);
        Ok(id)
    }

    /// A durability barrier on every mirror. Succeeds only if each
    /// mirror's barrier covers everything appended to it.
    pub async fn sync(&mut self) -> Result<(), KvError> {
        for (i, m) in self.mirrors.iter().enumerate() {
            let synced = m.sync().await.map_err(KvError::Io)?;
            let want = self.last.get(i).copied().flatten();
            if want.is_some_and(|p| !synced.covers(p)) {
                return Err(KvError::Io(IoError::Device));
            }
        }
        self.unsynced_repairs = false;
        Ok(())
    }

    /// Reads every mirror from the start and rebuilds the page index and
    /// the frame sequence.
    ///
    /// A gap in the sequence with later frames present means frames will be
    /// voided, for good. A transient read fault (a stale read on one
    /// mirror while the other has rotted) can fake such a gap, so before
    /// trusting it the mirrors are read again, up to `SCAN_PASSES` times
    /// in all, until a pass finds nothing new; every valid slot found in
    /// any pass is kept. A slot really lost or torn stays lost, and a copy
    /// that rots between passes is replaced like any other.
    pub async fn scan(&mut self) -> Result<Scan, KvError> {
        let room = chunk_room::<S::Digest>(self.page_len)?;
        let mut found = Found::default();
        let mut passes = 0u32;
        let (complete, max_id) = loop {
            let grew = self.read_all(room, &mut found).await?;
            passes = passes.saturating_add(1);
            let (complete, end) = sequence(&found.parts);
            let max_id = found.parts.keys().next_back().copied();
            let gap = max_id.is_some_and(|m| m >= end);
            if !gap || !grew || passes >= SCAN_PASSES {
                break (complete, max_id);
            }
        };
        let mut complete = complete;
        let mut frames = Vec::new();
        let voids = void_markers(&complete);
        let mut expect = 0u64;
        loop {
            if let Some(v) = voids.get(&expect).copied() {
                expect = v;
            }
            let Some((kind, payload)) = complete.remove(&expect) else {
                break;
            };
            frames.push(Frame {
                id: expect,
                kind,
                payload,
            });
            expect = expect.checked_add(1).ok_or(KvError::TooLarge)?;
        }
        let discarded = complete.range(expect..).count();
        self.pages = found.pages;
        // Scrub: every frame slot recovery relies on gets a copy on each
        // mirror that lost or rotted its own.
        let mut frame_slots: BTreeMap<u64, FrameSlots> = BTreeMap::new();
        for ((id, part), (slot, have)) in found.holders.range(..(expect, 0)) {
            let mut copies = have.clone();
            for m in 0..self.mirrors.len() {
                if !have.iter().any(|(h, _)| *h == m) {
                    let buf = self.buf(slot)?;
                    if let Some(store) = self.mirrors.get(m) {
                        let pos = store.append(&buf).await.map_err(KvError::Io)?;
                        if let Some(l) = self.last.get_mut(m) {
                            *l = Some(pos);
                        }
                        copies.push((m, pos));
                        self.repairs = self.repairs.saturating_add(1);
                        self.unsynced_repairs = true;
                    }
                }
            }
            let parts = frame_slots.entry(*id).or_default();
            if usize::from(*part) == parts.len() {
                parts.push(copies);
            }
        }
        self.frame_slots = frame_slots;
        self.kinds = frames.iter().map(|f| (f.id, f.kind)).collect();
        self.embedded.clear();
        self.next_frame = expect;
        Ok(Scan {
            frames,
            discarded,
            end: expect,
            max_id,
        })
    }

    /// One pass over every mirror, adding what it finds to `found`. Returns
    /// whether it found anything new.
    async fn read_all(
        &mut self,
        room: usize,
        found: &mut Found<S::Digest>,
    ) -> Result<bool, KvError> {
        let before = found.size();
        let mut suspects: Vec<(usize, SegmentPos)> = Vec::new();
        for (m, store) in self.mirrors.iter().enumerate() {
            let mut segment = 0u64;
            loop {
                let mut slot = 0u64;
                loop {
                    let pos = SegmentPos::new(segment, slot);
                    let mut buf = PageBuf::zeroed(self.page_size).map_err(KvError::Io)?;
                    match read_retrying(store, pos, &mut buf).await {
                        Ok(()) => {}
                        Err(IoError::OutOfRange) => break,
                        Err(e) => return Err(KvError::Io(e)),
                    }
                    if let Some(l) = self.last.get_mut(m) {
                        *l = Some(pos);
                    }
                    for s in found.take::<S>(m, pos, buf.as_bytes(), room) {
                        if !suspects.contains(&s) {
                            suspects.push(s);
                        }
                    }
                    slot = slot.checked_add(1).ok_or(KvError::TooLarge)?;
                }
                if slot == 0 {
                    break;
                }
                segment = segment.checked_add(1).ok_or(KvError::TooLarge)?;
            }
        }
        // A transient read fault can hide a slot without leaving a gap
        // (D-224): a stale read serves another position's bytes, which show
        // up as a second copy on the same mirror, and a flipped bit leaves
        // bytes that do not parse. If the hidden slot belonged to a frame
        // abandoned in a crash, recovery would not void it and would reuse
        // its id, and the next open would find that frame garbled (found by
        // the simulation, seed 1582). So those positions are read again.
        let mut bad = BTreeSet::new();
        for (m, pos) in suspects {
            let Some(store) = self.mirrors.get(m) else {
                continue;
            };
            let mut buf = PageBuf::zeroed(self.page_size).map_err(KvError::Io)?;
            match read_retrying(store, pos, &mut buf).await {
                Ok(()) => {
                    if found.take::<S>(m, pos, buf.as_bytes(), room) == [(m, pos)] {
                        bad.insert((m, pos));
                    }
                }
                Err(e) => return Err(KvError::Io(e)),
            }
        }
        let grew = found.size() > before;
        // An earlier pass may have read a good copy there. It has rotted
        // since, and the scrub must replace it while another copy is left
        // (found by the simulation, seed 2040).
        found.forget(&bad);
        Ok(grew)
    }
}

/// Times the copies of a page are read before it is declared lost.
const READ_ATTEMPTS: u32 = 3;

/// Reads one slot of a mirror walk, retrying a failed read: a read changes
/// nothing, so it is retried, as page reads are. Without this every open
/// over a long log is likelier to meet one transient device error and fail
/// (found by the simulation, seed 1000132). The end of the mirror
/// (`OutOfRange`) is not retried.
async fn read_retrying<B: BlockStore>(
    store: &B,
    pos: SegmentPos,
    buf: &mut PageBuf,
) -> Result<(), IoError> {
    let mut result = store.read(pos, buf).await;
    for _ in 1..READ_ATTEMPTS {
        match result {
            Ok(()) | Err(IoError::OutOfRange) => break,
            Err(_) => result = store.read(pos, buf).await,
        }
    }
    result
}

/// Passes a scan makes at most when it finds a gap.
const SCAN_PASSES: u32 = 3;

/// What scan passes have found so far.
struct Found<D> {
    pages: BTreeMap<D, Vec<(usize, SegmentPos)>>,
    parts: BTreeMap<u64, Parts>,
    /// Each frame slot's bytes and the valid copies: mirror and position.
    holders: BTreeMap<(u64, u16), (Vec<u8>, FrameCopies)>,
}

impl<D: Ord + Copy> Found<D> {
    /// Indexes the bytes read at `pos` on mirror `m`. Returns the positions
    /// worth reading again: this one if the bytes are not a valid page or
    /// frame slot, and both copies if the same bytes are already held at
    /// another position on this mirror (what a stale read looks like).
    fn take<S: CipherSuite<Digest = D>>(
        &mut self,
        m: usize,
        pos: SegmentPos,
        b: &[u8],
        room: usize,
    ) -> Vec<(usize, SegmentPos)> {
        if b.get(..4) == Some(&MAGIC[..]) {
            let at = self.pages.entry(page_hash::<S>(b)).or_default();
            let twin = at.iter().find(|(x, p)| *x == m && *p != pos).copied();
            if !at.contains(&(m, pos)) {
                at.push((m, pos));
            }
            return twin.map_or_else(Vec::new, |t| alloc::vec![t, (m, pos)]);
        }
        let Some((id, kind, part, total, chunk)) = parse_slot::<S>(b, room) else {
            return alloc::vec![(m, pos)];
        };
        let h = self
            .holders
            .entry((id, part))
            .or_insert_with(|| (b.to_vec(), Vec::new()));
        let mut twin = None;
        if h.0 == b {
            match h.1.iter().find(|(x, _)| *x == m) {
                Some(&(_, p)) if p != pos => twin = Some((m, p)),
                Some(_) => {}
                None => h.1.push((m, pos)),
            }
        }
        let e = self
            .parts
            .entry(id)
            .or_insert_with(|| (kind, total, BTreeMap::new()));
        if e.0 == kind && e.1 == total {
            e.2.entry(part).or_insert(chunk);
        }
        twin.map_or_else(Vec::new, |t| alloc::vec![t, (m, pos)])
    }
}

impl<D: Ord> Found<D> {
    /// Stops counting the copies at `bad`. What a frame slot held is kept.
    fn forget(&mut self, bad: &BTreeSet<(usize, SegmentPos)>) {
        if bad.is_empty() {
            return;
        }
        for (_, copies) in self.holders.values_mut() {
            copies.retain(|c| !bad.contains(c));
        }
        self.pages.retain(|_, copies| {
            copies.retain(|c| !bad.contains(c));
            !copies.is_empty()
        });
    }
}

impl<D> Found<D> {
    /// Valid copies found: page positions and frame slot holders.
    fn size(&self) -> usize {
        let pages: usize = self.pages.values().map(Vec::len).sum();
        let slots: usize = self.holders.values().map(|(_, h)| h.len()).sum();
        pages
            .saturating_add(slots)
            .saturating_add(self.holders.len())
    }
}

impl<D> Default for Found<D> {
    fn default() -> Self {
        Self {
            pages: BTreeMap::new(),
            parts: BTreeMap::new(),
            holders: BTreeMap::new(),
        }
    }
}

/// Complete frames by id, and the id after the last frame in sequence.
fn sequence(parts: &BTreeMap<u64, Parts>) -> (BTreeMap<u64, (u8, Vec<u8>)>, u64) {
    let mut complete: BTreeMap<u64, (u8, Vec<u8>)> = BTreeMap::new();
    for (id, (kind, total, chunks)) in parts {
        if usize::from(*total) == chunks.len() {
            complete.insert(*id, (*kind, chunks.values().flatten().copied().collect()));
        }
    }
    let voids = void_markers(&complete);
    let mut expect = 0u64;
    loop {
        if let Some(v) = voids.get(&expect).copied() {
            expect = v;
        }
        if !complete.contains_key(&expect) {
            break;
        }
        let Some(n) = expect.checked_add(1) else {
            break;
        };
        expect = n;
    }
    (complete, expect)
}

/// Void markers by the first id they discard; the latest wins.
fn void_markers(complete: &BTreeMap<u64, (u8, Vec<u8>)>) -> BTreeMap<u64, u64> {
    let mut voids: BTreeMap<u64, u64> = BTreeMap::new();
    for (id, (kind, payload)) in complete {
        if *kind == F_VOID
            && let (Some(a), Some(b)) = (payload.get(..8), payload.get(8..16))
            && let (Ok(a), Ok(b)) = (<[u8; 8]>::try_from(a), <[u8; 8]>::try_from(b))
        {
            let (first, last) = (u64::from_be_bytes(a), u64::from_be_bytes(b));
            if first <= last && *id > last {
                let e = voids.entry(first).or_insert(*id);
                *e = (*e).max(*id);
            }
        }
    }
    voids
}

type Slot = (u64, u8, u16, u16, Vec<u8>);

/// The copies of one frame slot: mirror and position.
type FrameCopies = Vec<(usize, SegmentPos)>;

/// The copies of each part of a frame, in part order.
type FrameSlots = Vec<FrameCopies>;

/// Where an embedded page is: bytes `offset..offset + len` of a frame's
/// payload.
#[derive(Clone, Copy)]
struct Embedded {
    frame: u64,
    offset: usize,
    len: usize,
}

/// A frame's kind, part count, and the parts found so far.
type Parts = (u8, u16, BTreeMap<u16, Vec<u8>>);

fn parse_slot<S: CipherSuite>(b: &[u8], room: usize) -> Option<Slot> {
    let d = <S::Digest as DigestBytes>::LEN;
    let body_len = b.len().checked_sub(d)?;
    let (body, sum) = b.split_at_checked(body_len)?;
    if hash::<S>(Label::Frame, &[body]).as_ref() != sum {
        return None;
    }
    if body.get(..4)? != FRAME_MAGIC || *body.get(4)? != FRAME_VERSION {
        return None;
    }
    let kind = *body.get(5)?;
    let id = u64::from_be_bytes(body.get(6..14)?.try_into().ok()?);
    let part = u16::from_be_bytes(body.get(14..16)?.try_into().ok()?);
    let total = u16::from_be_bytes(body.get(16..18)?.try_into().ok()?);
    let len = usize::try_from(u32::from_be_bytes(body.get(18..22)?.try_into().ok()?)).ok()?;
    if len > room || part >= total {
        return None;
    }
    let chunk = body
        .get(FRAME_HEADER..FRAME_HEADER.checked_add(len)?)?
        .to_vec();
    Some((id, kind, part, total, chunk))
}
