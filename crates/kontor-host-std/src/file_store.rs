//! A [`BlockStore`] over segment files in one directory.
//!
//! Segment `n` is the file `seg-<n as 16 hex digits>`. It holds up to
//! `slots_per_segment` pages, slot `s` at byte offset `s * page_len`.
//! Appends write at the end. A sync calls `fdatasync` on every segment
//! written since the last sync, and `fsync` on the directory if a segment
//! file was created, so the file itself survives a crash. On open, a
//! partial trailing page (a torn write) is cut off.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::rc::Rc;
use core::cell::Cell;
use std::fs::{DirBuilder, File};
use std::io;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use kontor_caps::{BlockReader, BlockStore, IoError, PageBuf, SegmentPos, Share, Synced};
use kontor_types::PageSize;

struct Inner {
    dir: PathBuf,
    page_size: PageSize,
    page_len: u64,
    slots_per_segment: u64,
    files: BTreeMap<u64, File>,
    next: SegmentPos,
    last: Option<SegmentPos>,
    dirty: BTreeSet<u64>,
    new_files: bool,
}

/// Pages in segment files under one directory. Handles made with
/// [`Share::share`] use the same files.
pub struct FileBlockStore {
    inner: Rc<Cell<Option<Inner>>>,
}

impl Share for FileBlockStore {
    fn share(&self) -> Self {
        Self {
            inner: Rc::clone(&self.inner),
        }
    }
}

fn segment_name(n: u64) -> String {
    format!("seg-{n:016x}")
}

fn parse_segment(name: &str) -> Option<u64> {
    let hex = name.strip_prefix("seg-")?;
    if hex.len() != 16 {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

fn device(_: io::Error) -> IoError {
    IoError::Device
}

#[expect(
    clippy::disallowed_types,
    reason = "this module implements the BlockStore capability over the file system (D-66)"
)]
fn open_segment(dir: &Path, n: u64, create: bool) -> io::Result<File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(create)
        .truncate(false)
        .open(dir.join(segment_name(n)))
}

impl FileBlockStore {
    /// Opens or creates the store in `dir`, with pages of `page_size` and
    /// `slots_per_segment` pages per segment file. The same values must be
    /// used every time the directory is opened.
    #[expect(
        clippy::disallowed_methods,
        reason = "this module implements the BlockStore capability over the file system (D-66)"
    )]
    pub fn open(dir: &Path, page_size: PageSize, slots_per_segment: u64) -> io::Result<Self> {
        let page_len = page_size.to_bytes().to_u64();
        let slots_per_segment = slots_per_segment.max(1);
        DirBuilder::new().recursive(true).create(dir)?;
        let mut segments = BTreeSet::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            if let Some(n) = entry.file_name().to_str().and_then(parse_segment) {
                segments.insert(n);
            }
        }
        let mut files = BTreeMap::new();
        let mut next = SegmentPos::new(0, 0);
        let mut last = None;
        if let Some(&top) = segments.last() {
            for n in &segments {
                files.insert(*n, open_segment(dir, *n, false)?);
            }
            let f = files
                .get(&top)
                .ok_or_else(|| io::Error::other("segment vanished"))?;
            let len = f.metadata()?.len();
            let slots = len
                .checked_div(page_len)
                .unwrap_or(0)
                .min(slots_per_segment);
            let whole = slots.saturating_mul(page_len);
            if whole != len {
                f.set_len(whole)?;
                f.sync_data()?;
            }
            next = if slots >= slots_per_segment {
                SegmentPos::new(top.saturating_add(1), 0)
            } else {
                SegmentPos::new(top, slots)
            };
            last = match slots.checked_sub(1) {
                Some(s) => Some(SegmentPos::new(top, s)),
                None => top
                    .checked_sub(1)
                    .map(|t| SegmentPos::new(t, slots_per_segment.saturating_sub(1))),
            };
        }
        let inner = Inner {
            dir: dir.to_path_buf(),
            page_size,
            page_len,
            slots_per_segment,
            files,
            next,
            last,
            dirty: BTreeSet::new(),
            new_files: false,
        };
        Ok(Self {
            inner: Rc::new(Cell::new(Some(inner))),
        })
    }

    fn with<R>(&self, f: impl FnOnce(&mut Inner) -> Result<R, IoError>) -> Result<R, IoError> {
        let mut inner = self.inner.take().ok_or(IoError::Device)?;
        let r = f(&mut inner);
        self.inner.set(Some(inner));
        r
    }
}

impl Inner {
    fn offset(&self, slot: u64) -> Result<u64, IoError> {
        slot.checked_mul(self.page_len).ok_or(IoError::OutOfRange)
    }

    fn read(&self, at: SegmentPos, buf: &mut PageBuf) -> Result<(), IoError> {
        if buf.size() != self.page_size {
            return Err(IoError::SizeMismatch);
        }
        if at >= self.next || at.slot() >= self.slots_per_segment {
            return Err(IoError::OutOfRange);
        }
        let f = self.files.get(&at.segment()).ok_or(IoError::OutOfRange)?;
        f.read_exact_at(buf.as_bytes_mut(), self.offset(at.slot())?)
            .map_err(|e| match e.kind() {
                io::ErrorKind::UnexpectedEof => IoError::OutOfRange,
                _ => IoError::Device,
            })
    }

    fn append(&mut self, page: &PageBuf) -> Result<SegmentPos, IoError> {
        if page.size() != self.page_size {
            return Err(IoError::SizeMismatch);
        }
        let at = self.next;
        if let alloc_entry @ alloc::collections::btree_map::Entry::Vacant(_) =
            self.files.entry(at.segment())
        {
            let f = open_segment(&self.dir, at.segment(), true).map_err(device)?;
            alloc_entry.or_insert(f);
            self.new_files = true;
        }
        let f = self.files.get(&at.segment()).ok_or(IoError::Device)?;
        f.write_all_at(page.as_bytes(), self.offset(at.slot())?)
            .map_err(|e| match e.raw_os_error() {
                Some(28) => IoError::Full,
                _ => IoError::Device,
            })?;
        self.dirty.insert(at.segment());
        let slot = at.slot().checked_add(1).ok_or(IoError::Full)?;
        self.next = if slot >= self.slots_per_segment {
            SegmentPos::new(at.segment().checked_add(1).ok_or(IoError::Full)?, 0)
        } else {
            SegmentPos::new(at.segment(), slot)
        };
        self.last = Some(at);
        Ok(at)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "this module implements the BlockStore capability; durability is attested only after fsync (D-4)"
    )]
    fn sync(&mut self) -> Result<Synced, IoError> {
        for n in core::mem::take(&mut self.dirty) {
            if let Some(f) = self.files.get(&n) {
                f.sync_data().map_err(device)?;
            }
        }
        if self.new_files {
            File::open(&self.dir)
                .and_then(|d| d.sync_all())
                .map_err(device)?;
            self.new_files = false;
        }
        Ok(Synced::after_durable_barrier(self.last))
    }
}

impl BlockReader for FileBlockStore {
    async fn read(&self, at: SegmentPos, buf: &mut PageBuf) -> Result<(), IoError> {
        self.with(|s| s.read(at, buf))
    }
}

impl BlockStore for FileBlockStore {
    async fn append(&self, page: &PageBuf) -> Result<SegmentPos, IoError> {
        self.with(|s| s.append(page))
    }

    async fn sync(&self) -> Result<Synced, IoError> {
        self.with(Inner::sync)
    }
}
