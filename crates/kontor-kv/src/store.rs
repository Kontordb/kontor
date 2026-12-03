//! Page and frame storage over one or more mirrored block stores (spec doc
//! 03 §3–§4, doc 10 §6).
//!
//! Pages are content-addressed by their page hash and verified on every
//! read; a copy that fails its hash is repaired from another mirror.
//! Engine metadata is written as frames: sequentially numbered records
//! split over page-sized slots, each slot checksummed, so a torn or lost
//! slot is detected rather than misread.

use alloc::collections::BTreeMap;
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

/// Frame kind of a void marker: `first || last`, frame ids that recovery
/// discarded. A scan skips them, so ids after a discarded range stay
/// usable.
pub(crate) const F_VOID: u8 = 8;

/// A frame read back during recovery.
pub(crate) struct Frame {
    pub(crate) id: u64,
    pub(crate) kind: u8,
    pub(crate) payload: Vec<u8>,
}

/// What a recovery scan found.
pub(crate) struct Scan {
    /// Complete frames in id order, up to the first missing one.
    pub(crate) frames: Vec<Frame>,
    /// Frames after the first gap, which are discarded.
    pub(crate) discarded: usize,
    /// The id after the last frame in sequence.
    pub(crate) end: u64,
    /// The largest frame id seen in any valid slot.
    pub(crate) max_id: Option<u64>,
}

/// Mirrored storage of pages and frames.
pub(crate) struct Store<S: CipherSuite, B> {
    mirrors: Vec<B>,
    page_size: PageSize,
    page_len: usize,
    pages: BTreeMap<S::Digest, Vec<(usize, SegmentPos)>>,
    next_frame: u64,
    last: Vec<Option<SegmentPos>>,
    repairs: u64,
    /// Repair copies appended since the last successful sync.
    unsynced_repairs: bool,
    /// Tree pages already verified and opened, so a read need not fetch,
    /// hash and decrypt every page on its path again (bench/baseline: that
    /// was most of a point read). Keyed by the accepted root's hash and the
    /// page's hash, as `Page::is_root_of` and `Page::is_child_of` require;
    /// a hit is still checked against where it is used.
    pub(crate) opened: crate::lru::Lru<crate::tree::CacheKey<S::Digest>, crate::tree::Shared<S>>,
}

fn chunk_room<D: DigestBytes>(page_len: usize) -> Result<usize, KvError> {
    page_len
        .checked_sub(FRAME_HEADER)
        .and_then(|n| n.checked_sub(D::LEN))
        .ok_or(KvError::Config)
}

impl<S: CipherSuite, B: BlockStore> Store<S, B> {
    pub(crate) fn new(mirrors: Vec<B>, page_size: PageSize) -> Result<Self, KvError> {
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
            next_frame: 0,
            last: alloc::vec![None; n],
            repairs: 0,
            unsynced_repairs: false,
            opened: crate::lru::Lru::new(OPENED_PAGES),
        })
    }

    pub(crate) const fn page_size(&self) -> PageSize {
        self.page_size
    }

    /// Copies repaired from another mirror so far.
    pub(crate) const fn repairs(&self) -> u64 {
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

    /// Stores a page unless a copy with this hash is already indexed.
    pub(crate) async fn put_page(&mut self, bytes: &[u8]) -> Result<S::Digest, KvError> {
        let h = page_hash::<S>(bytes);
        if !self.pages.contains_key(&h) {
            let at = self.append_all(bytes).await?;
            self.pages.insert(h, at);
        }
        Ok(h)
    }

    /// Whether a page with this hash is stored.
    pub(crate) fn has_page(&self, h: &S::Digest) -> bool {
        self.pages.contains_key(h)
    }

    /// Reads the page with this hash, checking it. A copy that fails is
    /// replaced by appending a good one to that mirror (self-healing).
    pub(crate) async fn get_page(&mut self, h: &S::Digest) -> Result<Vec<u8>, KvError> {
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

    /// Makes repair and scrub copies durable, if any are pending.
    pub(crate) async fn sync_repairs(&mut self) -> Result<(), KvError> {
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
                    match store.read(pos, &mut buf).await {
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
    pub(crate) async fn replicate(&mut self, h: &S::Digest) -> Result<(), KvError> {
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
    pub(crate) fn forget(&mut self, h: &S::Digest) {
        self.pages.remove(h);
    }

    /// Appends a frame: the next id, split over slots.
    pub(crate) async fn put_frame(&mut self, kind: u8, payload: &[u8]) -> Result<(), KvError> {
        let room = chunk_room::<S::Digest>(self.page_len)?;
        let chunks: Vec<&[u8]> = if payload.is_empty() {
            alloc::vec![&[][..]]
        } else {
            payload.chunks(room).collect()
        };
        let parts = u16::try_from(chunks.len()).map_err(|_| KvError::TooLarge)?;
        let id = self.next_frame;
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
            self.append_all(&slot).await?;
        }
        self.next_frame = self.next_frame.checked_add(1).ok_or(KvError::TooLarge)?;
        Ok(())
    }

    /// Numbers later frames from `id`.
    pub(crate) const fn set_next_frame(&mut self, id: u64) {
        self.next_frame = id;
    }

    /// A durability barrier on every mirror. Succeeds only if each
    /// mirror's barrier covers everything appended to it.
    pub(crate) async fn sync(&mut self) -> Result<(), KvError> {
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
    /// trusting it the mirrors are read again, up to [`SCAN_PASSES`] times
    /// in all, until a pass finds nothing new; every valid slot found in
    /// any pass is kept. A slot really lost or torn stays lost.
    pub(crate) async fn scan(&mut self) -> Result<Scan, KvError> {
        let room = chunk_room::<S::Digest>(self.page_len)?;
        let mut found = Found::default();
        let mut passes = 0u32;
        let mut size = 0usize;
        let (complete, max_id) = loop {
            self.read_all(room, &mut found).await?;
            passes = passes.saturating_add(1);
            let (complete, end) = sequence(&found.parts);
            let max_id = found.parts.keys().next_back().copied();
            let gap = max_id.is_some_and(|m| m >= end);
            let now = found.size();
            let grew = passes == 1 || now > size;
            size = now;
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
        for (slot, have) in found.holders.range(..(expect, 0)).map(|(_, v)| v) {
            for m in 0..self.mirrors.len() {
                if !have.contains(&m) {
                    let buf = self.buf(slot)?;
                    if let Some(store) = self.mirrors.get(m) {
                        let pos = store.append(&buf).await.map_err(KvError::Io)?;
                        if let Some(l) = self.last.get_mut(m) {
                            *l = Some(pos);
                        }
                        self.repairs = self.repairs.saturating_add(1);
                        self.unsynced_repairs = true;
                    }
                }
            }
        }
        self.next_frame = expect;
        Ok(Scan {
            frames,
            discarded,
            end: expect,
            max_id,
        })
    }

    /// One pass over every mirror, adding what it finds to `found`.
    async fn read_all(&mut self, room: usize, found: &mut Found<S::Digest>) -> Result<(), KvError> {
        for (m, store) in self.mirrors.iter().enumerate() {
            let mut segment = 0u64;
            loop {
                let mut slot = 0u64;
                loop {
                    let pos = SegmentPos::new(segment, slot);
                    let mut buf = PageBuf::zeroed(self.page_size).map_err(KvError::Io)?;
                    match store.read(pos, &mut buf).await {
                        Ok(()) => {}
                        Err(IoError::OutOfRange) => break,
                        Err(e) => return Err(KvError::Io(e)),
                    }
                    if let Some(l) = self.last.get_mut(m) {
                        *l = Some(pos);
                    }
                    let b = buf.as_bytes();
                    if b.get(..4) == Some(&MAGIC[..]) {
                        let at = found.pages.entry(page_hash::<S>(b)).or_default();
                        if !at.contains(&(m, pos)) {
                            at.push((m, pos));
                        }
                    } else if let Some((id, kind, part, total, chunk)) = parse_slot::<S>(b, room) {
                        let h = found
                            .holders
                            .entry((id, part))
                            .or_insert_with(|| (b.to_vec(), Vec::new()));
                        if h.0 == b && !h.1.contains(&m) {
                            h.1.push(m);
                        }
                        let e = found
                            .parts
                            .entry(id)
                            .or_insert_with(|| (kind, total, BTreeMap::new()));
                        if e.0 == kind && e.1 == total {
                            e.2.entry(part).or_insert(chunk);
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
        Ok(())
    }
}

/// Times the copies of a page are read before it is declared lost.
const READ_ATTEMPTS: u32 = 3;

/// Opened tree pages kept for reads: 1,024 pages, 16 MiB of 16 KiB pages.
const OPENED_PAGES: usize = 1024;

/// Passes a scan makes at most when it finds a gap.
const SCAN_PASSES: u32 = 3;

/// What scan passes have found so far.
struct Found<D> {
    pages: BTreeMap<D, Vec<(usize, SegmentPos)>>,
    parts: BTreeMap<u64, Parts>,
    /// Each frame slot's bytes and the mirrors holding a valid copy.
    holders: BTreeMap<(u64, u16), (Vec<u8>, Vec<usize>)>,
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
