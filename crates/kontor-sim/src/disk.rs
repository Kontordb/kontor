//! A fault-injecting simulated disk (spec doc 06 §3, doc 13 §6).

use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::Cell;

use kontor_caps::{BlockReader, BlockStore, IoError, PageBuf, SegmentPos, Share, Synced};
use kontor_exec::yield_now;
use kontor_types::PageSize;

use crate::{PerMillion, SimRng};

/// Sector size: a torn write persists a whole number of sectors.
const SECTOR: usize = 512;

/// How often each disk fault happens.
#[derive(Clone, Copy, Debug)]
pub struct DiskFaults {
    /// On crash, an unsynced page is lost entirely.
    pub lost_on_crash: PerMillion,
    /// On crash, an unsynced page persists only a prefix of its sectors.
    pub torn_on_crash: PerMillion,
    /// A sync reports success without making anything durable.
    pub lying_sync: PerMillion,
    /// An append lands on another, already written slot.
    pub misdirected_write: PerMillion,
    /// A read finds one bit of the stored page flipped, permanently.
    pub bitrot_per_read: PerMillion,
    /// A read, append, or sync fails with [`IoError::Device`].
    pub io_error: PerMillion,
    /// Byzantine storage: a read returns another stored page's contents.
    pub stale_read: PerMillion,
    /// Byzantine storage: on restart, the device presents an older state,
    /// forgetting even durable pages after some point (a rollback).
    pub rollback_on_crash: PerMillion,
}

impl DiskFaults {
    /// A perfect disk.
    pub const NONE: Self = Self {
        lost_on_crash: PerMillion::NEVER,
        torn_on_crash: PerMillion::NEVER,
        lying_sync: PerMillion::NEVER,
        misdirected_write: PerMillion::NEVER,
        bitrot_per_read: PerMillion::NEVER,
        io_error: PerMillion::NEVER,
        stale_read: PerMillion::NEVER,
        rollback_on_crash: PerMillion::NEVER,
    };
}

/// A fault the disk injected, recorded so a failing run can be explained.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FaultEvent {
    /// A crash lost the unsynced page at this position.
    Lost(SegmentPos),
    /// A crash kept only the first `kept_sectors` sectors of this page.
    Torn {
        /// The torn page.
        pos: SegmentPos,
        /// Sectors that persisted.
        kept_sectors: usize,
    },
    /// A sync returned success without making anything durable.
    LyingSync,
    /// An append meant for `intended` overwrote `actual`.
    Misdirected {
        /// Where the page should have gone; left zeroed.
        intended: SegmentPos,
        /// Where it went.
        actual: SegmentPos,
    },
    /// Bit `bit` of byte `byte` in this page flipped.
    BitRot {
        /// The rotted page.
        pos: SegmentPos,
        /// Byte offset.
        byte: usize,
        /// Bit within the byte.
        bit: u8,
    },
    /// An operation failed with a device error.
    DeviceError,
    /// A read of `pos` was served the page stored at `served`.
    StaleRead {
        /// The position read.
        pos: SegmentPos,
        /// The position whose contents were returned.
        served: SegmentPos,
    },
    /// On restart the device kept only its first `kept` pages.
    Rollback {
        /// Pages kept.
        kept: usize,
    },
}

struct StoredPage {
    data: Box<[u8]>,
    durable: bool,
}

struct DiskState {
    page_size: PageSize,
    page_len: usize,
    slots_per_segment: u64,
    faults: DiskFaults,
    rng: SimRng,
    pages: Vec<StoredPage>,
    events: Vec<FaultEvent>,
}

impl DiskState {
    fn pos(&self, index: usize) -> Option<SegmentPos> {
        let index = u64::try_from(index).ok()?;
        Some(SegmentPos::new(
            index.checked_div(self.slots_per_segment)?,
            index.checked_rem(self.slots_per_segment)?,
        ))
    }

    fn index(&self, pos: SegmentPos) -> Option<usize> {
        if pos.slot() >= self.slots_per_segment {
            return None;
        }
        let index = pos
            .segment()
            .checked_mul(self.slots_per_segment)?
            .checked_add(pos.slot())?;
        usize::try_from(index).ok()
    }

    fn device_error(&mut self) -> Result<(), IoError> {
        if self.rng.chance(self.faults.io_error) {
            self.events.push(FaultEvent::DeviceError);
            Err(IoError::Device)
        } else {
            Ok(())
        }
    }

    fn read(&mut self, at: SegmentPos, buf: &mut PageBuf) -> Result<(), IoError> {
        if buf.size() != self.page_size {
            return Err(IoError::SizeMismatch);
        }
        self.device_error()?;
        let index = self.index(at).ok_or(IoError::OutOfRange)?;
        let rot = self.rng.chance(self.faults.bitrot_per_read);
        let byte = self.rng.index(self.page_len);
        let bit = u8::try_from(self.rng.below(8)).unwrap_or(0);
        let page = self.pages.get_mut(index).ok_or(IoError::OutOfRange)?;
        if rot && let Some(b) = page.data.get_mut(byte) {
            *b ^= 1u8.wrapping_shl(u32::from(bit));
            self.events.push(FaultEvent::BitRot { pos: at, byte, bit });
        }
        buf.as_bytes_mut().copy_from_slice(&page.data);
        if self.faults.stale_read != PerMillion::NEVER
            && self.pages.len() > 1
            && self.rng.chance(self.faults.stale_read)
        {
            let other = self.rng.index(self.pages.len());
            if other != index
                && let (Some(p), Some(served)) = (self.pages.get(other), self.pos(other))
            {
                buf.as_bytes_mut().copy_from_slice(&p.data);
                self.events.push(FaultEvent::StaleRead { pos: at, served });
            }
        }
        Ok(())
    }

    fn append(&mut self, page: &PageBuf) -> Result<SegmentPos, IoError> {
        if page.size() != self.page_size {
            return Err(IoError::SizeMismatch);
        }
        self.device_error()?;
        let intended_index = self.pages.len();
        let intended = self.pos(intended_index).ok_or(IoError::Full)?;
        let data: Box<[u8]> = page.as_bytes().into();
        let misdirect = intended_index > 0 && self.rng.chance(self.faults.misdirected_write);
        if misdirect {
            let target = self.rng.index(intended_index);
            let actual = self.pos(target).ok_or(IoError::Full)?;
            if let Some(victim) = self.pages.get_mut(target) {
                *victim = StoredPage {
                    data,
                    durable: false,
                };
            }
            let zeros = vec![0u8; self.page_len].into_boxed_slice();
            self.pages.push(StoredPage {
                data: zeros,
                durable: false,
            });
            self.events
                .push(FaultEvent::Misdirected { intended, actual });
        } else {
            self.pages.push(StoredPage {
                data,
                durable: false,
            });
        }
        Ok(intended)
    }

    fn sync(&mut self) -> Result<Option<SegmentPos>, IoError> {
        self.device_error()?;
        if self.rng.chance(self.faults.lying_sync) {
            self.events.push(FaultEvent::LyingSync);
        } else {
            self.pages.iter_mut().for_each(|p| p.durable = true);
        }
        let last = self.pages.len().checked_sub(1);
        Ok(last.and_then(|i| self.pos(i)))
    }

    fn crash(&mut self) {
        let sectors = self.page_len.checked_div(SECTOR).unwrap_or(0);
        let mut lost_indices = Vec::new();
        for index in 0..self.pages.len() {
            let Some(pos) = self.pos(index) else { continue };
            let lost = self.rng.chance(self.faults.lost_on_crash);
            let torn = self.rng.chance(self.faults.torn_on_crash);
            let kept_sectors = self.rng.index(sectors);
            let Some(page) = self.pages.get_mut(index) else {
                continue;
            };
            if page.durable {
                continue;
            }
            if lost {
                page.data.fill(0);
                lost_indices.push(index);
                self.events.push(FaultEvent::Lost(pos));
            } else if torn {
                let cut = kept_sectors.saturating_mul(SECTOR);
                if let Some(tail) = page.data.get_mut(cut..) {
                    tail.fill(0);
                }
                self.events.push(FaultEvent::Torn { pos, kept_sectors });
            }
            page.durable = true;
        }
        // A log-structured store's tail ends at the last page that reached
        // the disk; trailing lost pages are gone, earlier ones are holes.
        while let Some(last) = self.pages.len().checked_sub(1)
            && lost_indices.contains(&last)
        {
            self.pages.pop();
        }
        if self.faults.rollback_on_crash != PerMillion::NEVER
            && !self.pages.is_empty()
            && self.rng.chance(self.faults.rollback_on_crash)
        {
            let kept = self.rng.index(self.pages.len());
            self.pages.truncate(kept);
            self.events.push(FaultEvent::Rollback { kept });
        }
    }
}

/// Shared disk state, accessed by taking it out of the cell and putting it
/// back with no await in between, so there are no borrow panics.
struct Disk(Cell<Option<DiskState>>);

impl Disk {
    fn with<R>(&self, f: impl FnOnce(&mut DiskState) -> R) -> Option<R> {
        let mut state = self.0.take()?;
        let out = f(&mut state);
        self.0.set(Some(state));
        Some(out)
    }
}

/// The simulator's handle on a disk: injects crashes and inspects faults.
/// Storage authority goes to the code under test through
/// [`SimDisk::store`].
pub struct SimDisk {
    disk: Rc<Disk>,
}

impl SimDisk {
    /// An empty disk of `page_size` pages, `slots_per_segment` pages per
    /// segment, with `faults`, drawing from `rng`.
    pub fn new(
        page_size: PageSize,
        slots_per_segment: u64,
        faults: DiskFaults,
        rng: SimRng,
    ) -> Self {
        let page_len = page_size.to_usize().unwrap_or(0);
        let state = DiskState {
            page_size,
            page_len,
            slots_per_segment: slots_per_segment.max(1),
            faults,
            rng,
            pages: Vec::new(),
            events: Vec::new(),
        };
        Self {
            disk: Rc::new(Disk(Cell::new(Some(state)))),
        }
    }

    /// A [`BlockStore`] capability over this disk.
    pub fn store(&self) -> SimBlockStore {
        SimBlockStore {
            disk: Rc::clone(&self.disk),
        }
    }

    /// Power loss: each unsynced page persists, is torn, or is lost, as the
    /// fault rates and the seed decide. Store handles see the result, as
    /// after a restart.
    pub fn crash(&self) {
        self.disk.with(DiskState::crash);
    }

    /// Faults injected so far, in order.
    pub fn faults(&self) -> Vec<FaultEvent> {
        self.disk.with(|s| s.events.clone()).unwrap_or_default()
    }

    /// Pages currently stored.
    pub fn len(&self) -> usize {
        self.disk.with(|s| s.pages.len()).unwrap_or(0)
    }

    /// Whether `bytes` appear in any stored page, as a thief who took the
    /// disk would look for them.
    pub fn holds(&self, bytes: &[u8]) -> bool {
        self.disk
            .with(|s| {
                s.pages
                    .iter()
                    .any(|p| p.data.windows(bytes.len()).any(|w| w == bytes))
            })
            .unwrap_or(false)
    }

    /// Whether no page is stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A simulated [`BlockStore`]. Every operation yields to the scheduler
/// first, so the simulator can interleave other tasks at each I/O.
pub struct SimBlockStore {
    disk: Rc<Disk>,
}

impl Share for SimBlockStore {
    fn share(&self) -> Self {
        Self {
            disk: Rc::clone(&self.disk),
        }
    }
}

impl BlockReader for SimBlockStore {
    async fn read(&self, at: SegmentPos, buf: &mut PageBuf) -> Result<(), IoError> {
        yield_now().await;
        self.disk
            .with(|s| s.read(at, buf))
            .unwrap_or(Err(IoError::Device))
    }
}

impl BlockStore for SimBlockStore {
    async fn append(&self, page: &PageBuf) -> Result<SegmentPos, IoError> {
        yield_now().await;
        self.disk
            .with(|s| s.append(page))
            .unwrap_or(Err(IoError::Device))
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "a BlockStore implementation attests its own barrier"
    )]
    async fn sync(&self) -> Result<Synced, IoError> {
        yield_now().await;
        let through = self
            .disk
            .with(DiskState::sync)
            .unwrap_or(Err(IoError::Device))?;
        Ok(Synced::after_durable_barrier(through))
    }
}
