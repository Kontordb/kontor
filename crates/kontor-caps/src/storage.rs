//! Page storage (spec doc 11 §2.3, doc 10 §6).

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use kontor_types::PageSize;

/// Where a page was appended: a segment and a page-sized slot within it
/// (D-107). Positions order by segment, then slot, which is append order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct SegmentPos {
    segment: u64,
    slot: u64,
}

impl SegmentPos {
    /// The position of `slot` in `segment`.
    pub const fn new(segment: u64, slot: u64) -> Self {
        Self { segment, slot }
    }

    /// The segment number.
    pub const fn segment(self) -> u64 {
        self.segment
    }

    /// The slot within the segment.
    pub const fn slot(self) -> u64 {
        self.slot
    }
}

/// A page-sized buffer.
pub struct PageBuf {
    size: PageSize,
    bytes: Box<[u8]>,
}

impl PageBuf {
    /// A zero-filled buffer of `size` bytes. Fails rather than aborting if
    /// the allocation fails (spec doc 08 §1.1).
    pub fn zeroed(size: PageSize) -> Result<Self, IoError> {
        let len = size.to_usize().map_err(|_| IoError::SizeMismatch)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(len)
            .map_err(|_| IoError::OutOfMemory)?;
        bytes.resize(len, 0);
        Ok(Self {
            size,
            bytes: bytes.into_boxed_slice(),
        })
    }

    /// The buffer's page size.
    pub const fn size(&self) -> PageSize {
        self.size
    }

    /// The page bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The page bytes, for writing.
    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        &mut self.bytes
    }
}

impl fmt::Debug for PageBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Page contents may be plaintext after decryption; never print them.
        f.debug_struct("PageBuf")
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

/// A storage operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoError {
    /// The device reported an error.
    Device,
    /// The position has never been written.
    OutOfRange,
    /// No space is left.
    Full,
    /// The buffer's page size does not match the store's.
    SizeMismatch,
    /// A page buffer could not be allocated.
    OutOfMemory,
    /// The capability was revoked (D-112).
    Revoked,
}

impl fmt::Display for IoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Device => "storage device error",
            Self::OutOfRange => "position never written",
            Self::Full => "storage full",
            Self::SizeMismatch => "page size mismatch",
            Self::OutOfMemory => "page buffer allocation failed",
            Self::Revoked => "storage capability revoked",
        })
    }
}

impl core::error::Error for IoError {}

/// Proof that a durability barrier completed: every page appended at or
/// before [`through`](Self::through) is durable (D-4).
///
/// Acknowledging a commit requires a `Synced` that covers it, so "acked
/// before durable" cannot compile (D-72). Only [`BlockStore`]
/// implementations may create one: `clippy.toml` disallows
/// [`after_durable_barrier`](Self::after_durable_barrier) everywhere else.
#[derive(Debug)]
#[must_use = "a durability proof is needed to acknowledge a commit"]
pub struct Synced {
    through: Option<SegmentPos>,
}

impl Synced {
    /// Attests that every page appended at or before `through` (or none, if
    /// `None`) is durable. For [`BlockStore::sync`] implementations only.
    pub const fn after_durable_barrier(through: Option<SegmentPos>) -> Self {
        Self { through }
    }

    /// The last position the barrier covered, if any page had been appended.
    pub const fn through(&self) -> Option<SegmentPos> {
        self.through
    }

    /// Whether the page appended at `pos` is durable.
    pub fn covers(&self, pos: SegmentPos) -> bool {
        self.through.is_some_and(|through| pos <= through)
    }
}

/// Reads pages.
pub trait BlockReader {
    /// Reads the page appended at `at` into `buf`.
    async fn read(&self, at: SegmentPos, buf: &mut PageBuf) -> Result<(), IoError>;
}

/// Appends fixed-size pages and makes them durable (D-51, D-107).
///
/// Pages are immutable once written. A page is durable only once a later
/// [`sync`](Self::sync) returns a [`Synced`] that covers it.
///
/// ```
/// use kontor_caps::{BlockStore, IoError, PageBuf, SegmentPos};
///
/// /// Writes a page and returns its position once it is durable.
/// async fn write_durably<B: BlockStore>(
///     store: &B,
///     page: &PageBuf,
/// ) -> Result<SegmentPos, IoError> {
///     let pos = store.append(page).await?;
///     let synced = store.sync().await?;
///     if synced.covers(pos) { Ok(pos) } else { Err(IoError::Device) }
/// }
/// ```
pub trait BlockStore: BlockReader {
    /// Appends a page; it is not durable until a later sync covers it.
    async fn append(&self, page: &PageBuf) -> Result<SegmentPos, IoError>;

    /// Durability barrier: makes every page appended so far durable.
    async fn sync(&self) -> Result<Synced, IoError>;
}

/// Attenuation: read access only (spec doc 11 §2.3). The wrapped store
/// cannot be reached through it to append or sync.
///
/// ```compile_fail,E0599
/// use kontor_caps::{BlockStore, PageBuf, ReadOnly};
///
/// async fn f<B: BlockStore>(store: B, page: &PageBuf) {
///     let reader = ReadOnly::new(store);
///     let _ = reader.append(page).await; // no append on ReadOnly
/// }
/// ```
pub struct ReadOnly<B> {
    inner: B,
}

impl<B: BlockReader> ReadOnly<B> {
    /// Narrows `store` to reads.
    pub const fn new(store: B) -> Self {
        Self { inner: store }
    }
}

impl<B: BlockReader> BlockReader for ReadOnly<B> {
    async fn read(&self, at: SegmentPos, buf: &mut PageBuf) -> Result<(), IoError> {
        self.inner.read(at, buf).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positions_order_by_segment_then_slot() {
        assert!(SegmentPos::new(0, 9) < SegmentPos::new(1, 0));
        assert!(SegmentPos::new(1, 0) < SegmentPos::new(1, 1));
    }

    #[test]
    fn synced_covers_positions_up_to_its_barrier() {
        let synced = Synced::after_durable_barrier(Some(SegmentPos::new(0, 5)));
        assert!(synced.covers(SegmentPos::new(0, 5)));
        assert!(!synced.covers(SegmentPos::new(0, 6)));
        let empty = Synced::after_durable_barrier(None);
        assert!(!empty.covers(SegmentPos::new(0, 0)));
    }

    #[test]
    fn page_buf_is_zeroed_and_sized() {
        let buf = PageBuf::zeroed(PageSize::MIN).unwrap();
        assert_eq!(buf.as_bytes().len(), 4096);
        assert!(buf.as_bytes().iter().all(|b| *b == 0));
    }
}
