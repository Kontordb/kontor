//! A block store over the browser's storage (D-88): pages appended in
//! order, held in memory until a sync writes them all at once, and durable
//! only when the browser says the write is done.
//!
//! Positions are laid out as on an operating system's files: `SLOTS` pages
//! to a segment. A store reopened after a crash has the pages that were
//! synced; those appended since are gone, and their positions are used
//! again.

use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

use kontor_caps::{BlockReader, BlockStore, IoError, PageBuf, SegmentPos, Synced};
use kontor_types::PageSize;

/// Pages per segment.
pub const SLOTS: u64 = 4096;

/// Where pages are kept: an OPFS file, an IndexedDB store, or memory.
#[expect(
    async_fn_in_trait,
    reason = "the engine runs on one thread per core (D-114): no future need be Send"
)]
pub trait Pages {
    /// How many pages are kept.
    async fn count(&self) -> Result<u64, IoError>;

    /// Reads page `index` into `buf`.
    async fn load(&self, index: u64, buf: &mut [u8]) -> Result<(), IoError>;

    /// Writes `pages` from `index` on, and returns once they are durable.
    async fn save(&self, index: u64, pages: &[Vec<u8>]) -> Result<(), IoError>;
}

/// Pages in memory: a store that lasts only as long as the session.
#[derive(Clone, Default)]
pub struct Memory(Rc<RefCell<Vec<Vec<u8>>>>);

impl Pages for Memory {
    async fn count(&self) -> Result<u64, IoError> {
        u64::try_from(self.0.borrow().len()).map_err(|_| IoError::Device)
    }

    async fn load(&self, index: u64, buf: &mut [u8]) -> Result<(), IoError> {
        let i = usize::try_from(index).map_err(|_| IoError::OutOfRange)?;
        let pages = self.0.borrow();
        let page = pages.get(i).ok_or(IoError::OutOfRange)?;
        if page.len() != buf.len() {
            return Err(IoError::SizeMismatch);
        }
        buf.copy_from_slice(page);
        Ok(())
    }

    async fn save(&self, index: u64, pages: &[Vec<u8>]) -> Result<(), IoError> {
        let i = usize::try_from(index).map_err(|_| IoError::Device)?;
        let mut kept = self.0.borrow_mut();
        kept.truncate(i);
        if kept.len() != i {
            return Err(IoError::Device);
        }
        kept.extend_from_slice(pages);
        Ok(())
    }
}

/// A block store over `P`.
pub struct PageStore<P> {
    pages: P,
    size: PageSize,
    state: RefCell<State>,
}

struct State {
    /// How many pages are durable, once known.
    durable: Option<u64>,
    /// Pages appended since, in order, those a sync is writing among them.
    pending: Vec<Vec<u8>>,
    /// Whether a sync is writing.
    syncing: bool,
}

impl<P: Pages> PageStore<P> {
    /// A store of pages of `size` over `pages`.
    pub const fn new(pages: P, size: PageSize) -> Self {
        Self {
            pages,
            size,
            state: RefCell::new(State {
                durable: None,
                pending: Vec::new(),
                syncing: false,
            }),
        }
    }

    /// How many pages are durable: asked of the storage the first time.
    async fn durable(&self) -> Result<u64, IoError> {
        if let Some(n) = self.state.borrow().durable {
            return Ok(n);
        }
        let n = self.pages.count().await?;
        let mut s = self.state.borrow_mut();
        // Another call may have asked meanwhile; the first answer stands.
        Ok(*s.durable.get_or_insert(n))
    }

    /// Writes `pages` from `durable` on, if the storage holds as many
    /// pages as this store knows of: if it holds more, another store over
    /// it (another tab, or another command at once) wrote them, and
    /// writing here would overwrite pages it attested durable.
    async fn write(&self, durable: u64, pages: &[Vec<u8>]) -> Result<u64, IoError> {
        let count = u64::try_from(pages.len()).map_err(|_| IoError::Full)?;
        if count > 0 {
            if self.pages.count().await? != durable {
                return Err(IoError::Device);
            }
            self.pages.save(durable, pages).await?;
        }
        Ok(count)
    }

    fn index(pos: SegmentPos) -> Option<u64> {
        if pos.slot() >= SLOTS {
            return None;
        }
        pos.segment().checked_mul(SLOTS)?.checked_add(pos.slot())
    }

    fn position(index: u64) -> Result<SegmentPos, IoError> {
        let segment = index.checked_div(SLOTS).ok_or(IoError::Device)?;
        let slot = index.checked_rem(SLOTS).ok_or(IoError::Device)?;
        Ok(SegmentPos::new(segment, slot))
    }
}

impl<P: Pages> BlockReader for PageStore<P> {
    async fn read(&self, at: SegmentPos, buf: &mut PageBuf) -> Result<(), IoError> {
        if buf.size() != self.size {
            return Err(IoError::SizeMismatch);
        }
        let index = Self::index(at).ok_or(IoError::OutOfRange)?;
        let durable = self.durable().await?;
        if index < durable {
            return self.pages.load(index, buf.as_bytes_mut()).await;
        }
        let state = self.state.borrow();
        let i = usize::try_from(index.saturating_sub(durable)).map_err(|_| IoError::OutOfRange)?;
        let page = state.pending.get(i).ok_or(IoError::OutOfRange)?;
        buf.as_bytes_mut().copy_from_slice(page);
        Ok(())
    }
}

impl<P: Pages> BlockStore for PageStore<P> {
    async fn append(&self, page: &PageBuf) -> Result<SegmentPos, IoError> {
        if page.size() != self.size {
            return Err(IoError::SizeMismatch);
        }
        let durable = self.durable().await?;
        let mut state = self.state.borrow_mut();
        let pending = u64::try_from(state.pending.len()).map_err(|_| IoError::Full)?;
        let index = durable.checked_add(pending).ok_or(IoError::Full)?;
        let pos = Self::position(index)?;
        state.pending.push(page.as_bytes().to_vec());
        Ok(pos)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "a BlockStore implementation attests durability once the browser has (D-72)"
    )]
    async fn sync(&self) -> Result<Synced, IoError> {
        let durable = self.durable().await?;
        // The pages stay pending, and keep their positions, until they are
        // written: one appended meanwhile follows them.
        let pending = {
            let mut s = self.state.borrow_mut();
            if s.syncing {
                // Two syncs at once could finish in either order, the
                // shorter last: one engine uses a store at a time.
                return Err(IoError::Device);
            }
            s.syncing = true;
            s.pending.clone()
        };
        let written = self.write(durable, &pending).await;
        let mut s = self.state.borrow_mut();
        s.syncing = false;
        let count = written?;
        s.pending.drain(..pending.len());
        let total = durable.checked_add(count).ok_or(IoError::Full)?;
        s.durable = Some(total);
        let through = match total.checked_sub(1) {
            Some(last) => Some(Self::position(last)?),
            None => None,
        };
        Ok(Synced::after_durable_barrier(through))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs `f`, which never waits: memory answers at once.
    fn run<T>(f: impl Future<Output = T>) -> T {
        let mut f = core::pin::pin!(f);
        let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
        match f.as_mut().poll(&mut cx) {
            core::task::Poll::Ready(t) => t,
            core::task::Poll::Pending => panic!("it waited"),
        }
    }

    fn page(size: PageSize, b: u8) -> PageBuf {
        let mut p = PageBuf::zeroed(size).unwrap();
        p.as_bytes_mut().fill(b);
        p
    }

    #[test]
    fn pages_are_durable_once_synced() {
        let size = PageSize::MIN;
        let memory = Memory::default();
        let store = PageStore::new(memory.clone(), size);
        run(async {
            let a = store.append(&page(size, 1)).await.unwrap();
            let b = store.append(&page(size, 2)).await.unwrap();
            assert_eq!((a, b), (SegmentPos::new(0, 0), SegmentPos::new(0, 1)));
            // Readable before the sync, but not durable.
            let mut buf = PageBuf::zeroed(size).unwrap();
            store.read(b, &mut buf).await.unwrap();
            assert!(buf.as_bytes().iter().all(|x| *x == 2));
            assert_eq!(memory.count().await.unwrap(), 0);
            let synced = store.sync().await.unwrap();
            assert!(synced.covers(b));
            assert_eq!(memory.count().await.unwrap(), 2);
            // Nothing past the end.
            let e = store.read(SegmentPos::new(0, 2), &mut buf).await;
            assert_eq!(e, Err(IoError::OutOfRange));
            let e = store.read(SegmentPos::new(1, 0), &mut buf).await;
            assert_eq!(e, Err(IoError::OutOfRange));
            // An empty sync covers what there is.
            assert!(store.sync().await.unwrap().covers(b));
        });
        // Reopened: the synced pages, and what was appended after is gone.
        let again = PageStore::new(memory.clone(), size);
        run(async {
            again.append(&page(size, 3)).await.unwrap();
        });
        drop(again);
        let again = PageStore::new(memory, size);
        run(async {
            let mut buf = PageBuf::zeroed(size).unwrap();
            again.read(SegmentPos::new(0, 1), &mut buf).await.unwrap();
            assert!(buf.as_bytes().iter().all(|x| *x == 2));
            let next = again.append(&page(size, 4)).await.unwrap();
            assert_eq!(next, SegmentPos::new(0, 2));
            // The first page past the durable ones is read from memory.
            again.read(next, &mut buf).await.unwrap();
            assert!(buf.as_bytes().iter().all(|x| *x == 4));
            assert_eq!(again.sync().await.unwrap().through(), Some(next));
        });
    }

    /// Two stores over the same pages, as two tabs or two commands at once
    /// would have: the second to sync finds pages it did not know of, and
    /// refuses, rather than write over pages the first attested durable.
    #[test]
    fn a_store_does_not_write_over_anothers_pages() {
        let size = PageSize::MIN;
        let memory = Memory::default();
        let (a, b) = (
            PageStore::new(memory.clone(), size),
            PageStore::new(memory.clone(), size),
        );
        run(async {
            let at = a.append(&page(size, 1)).await.unwrap();
            b.append(&page(size, 2)).await.unwrap();
            assert!(b.sync().await.unwrap().covers(at));
            assert_eq!(a.sync().await.err(), Some(IoError::Device));
            let mut buf = PageBuf::zeroed(size).unwrap();
            b.read(at, &mut buf).await.unwrap();
            assert!(buf.as_bytes().iter().all(|x| *x == 2));
        });
    }

    /// Memory that takes a turn to save: the first poll of a save waits.
    #[derive(Clone, Default)]
    struct Slow(Memory);

    impl Pages for Slow {
        async fn count(&self) -> Result<u64, IoError> {
            self.0.count().await
        }

        async fn load(&self, index: u64, buf: &mut [u8]) -> Result<(), IoError> {
            self.0.load(index, buf).await
        }

        async fn save(&self, index: u64, pages: &[Vec<u8>]) -> Result<(), IoError> {
            let mut waited = false;
            core::future::poll_fn(|cx| {
                if waited {
                    core::task::Poll::Ready(())
                } else {
                    waited = true;
                    cx.waker().wake_by_ref();
                    core::task::Poll::Pending
                }
            })
            .await;
            self.0.save(index, pages).await
        }
    }

    /// A page appended while a sync is writing gets a position of its own,
    /// and is written by the next sync.
    #[test]
    fn appends_during_a_sync_follow_what_it_writes() {
        let size = PageSize::MIN;
        let store = PageStore::new(Slow::default(), size);
        let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
        run(store.append(&page(size, 1))).unwrap();
        let mut sync = core::pin::pin!(store.sync());
        assert!(sync.as_mut().poll(&mut cx).is_pending());
        let next = run(store.append(&page(size, 2))).unwrap();
        assert_eq!(next, SegmentPos::new(0, 1));
        let core::task::Poll::Ready(Ok(synced)) = sync.as_mut().poll(&mut cx) else {
            panic!("the sync did not finish");
        };
        assert!(!synced.covers(next));
        let mut again = core::pin::pin!(store.sync());
        assert!(again.as_mut().poll(&mut cx).is_pending());
        let core::task::Poll::Ready(Ok(synced)) = again.as_mut().poll(&mut cx) else {
            panic!("the sync did not finish");
        };
        assert!(synced.covers(next));
        let mut buf = PageBuf::zeroed(size).unwrap();
        run(store.read(SegmentPos::new(0, 0), &mut buf)).unwrap();
        assert!(buf.as_bytes().iter().all(|x| *x == 1));
        run(store.read(next, &mut buf)).unwrap();
        assert!(buf.as_bytes().iter().all(|x| *x == 2));
    }

    #[test]
    fn segments_follow_one_another() {
        let size = PageSize::MIN;
        let store = PageStore::new(Memory::default(), size);
        run(async {
            let mut last = None;
            for _ in 0..=SLOTS {
                last = Some(store.append(&page(size, 0)).await.unwrap());
            }
            assert_eq!(last, Some(SegmentPos::new(1, 0)));
            let _ = store.sync().await.unwrap();
            let mut buf = PageBuf::zeroed(size).unwrap();
            store.read(SegmentPos::new(1, 0), &mut buf).await.unwrap();
            let e = store.read(SegmentPos::new(0, SLOTS), &mut buf).await;
            assert_eq!(e, Err(IoError::OutOfRange));
        });
    }

    /// Storage that fails its next write.
    struct Failing(Memory, core::cell::Cell<bool>);

    impl Pages for Failing {
        async fn count(&self) -> Result<u64, IoError> {
            self.0.count().await
        }

        async fn load(&self, index: u64, buf: &mut [u8]) -> Result<(), IoError> {
            self.0.load(index, buf).await
        }

        async fn save(&self, index: u64, pages: &[Vec<u8>]) -> Result<(), IoError> {
            if self.1.replace(false) {
                return Err(IoError::Full);
            }
            self.0.save(index, pages).await
        }
    }

    #[test]
    fn a_failed_sync_keeps_the_pages_to_write() {
        let size = PageSize::MIN;
        let store = PageStore::new(Failing(Memory::default(), true.into()), size);
        run(async {
            let a = store.append(&page(size, 1)).await.unwrap();
            assert_eq!(store.sync().await.unwrap_err(), IoError::Full);
            let b = store.append(&page(size, 2)).await.unwrap();
            assert_eq!(b, SegmentPos::new(0, 1));
            let synced = store.sync().await.unwrap();
            assert!(synced.covers(a) && synced.covers(b));
            let mut buf = PageBuf::zeroed(size).unwrap();
            store.read(a, &mut buf).await.unwrap();
            assert!(buf.as_bytes().iter().all(|x| *x == 1));
        });
    }

    #[test]
    fn pages_of_another_size_are_refused() {
        let store = PageStore::new(Memory::default(), PageSize::MIN);
        let other = PageSize::from_bytes(8192).unwrap();
        run(async {
            let e = store.append(&page(other, 0)).await;
            assert_eq!(e, Err(IoError::SizeMismatch));
        });
    }
}
