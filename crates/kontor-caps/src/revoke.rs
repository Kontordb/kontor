//! Revocable capabilities (spec doc 11 §3, D-112).

use alloc::rc::Rc;
use core::cell::Cell;
use core::future::Future;

use crate::{
    BlockReader, BlockStore, Entropy, EntropyError, IoError, PageBuf, SegmentPos, Share,
    SpawnError, Spawner, Synced, TaskId,
};

/// Wraps `cap` so the returned [`Revoker`] can withdraw it.
///
/// Used for authority handed outward: WASM extensions (D-35), delegates
/// (D-7), and client sessions. After revocation every call fails with the
/// capability's `Revoked` error.
///
/// ```
/// use kontor_caps::{revocable, Entropy, EntropyError};
///
/// struct Zeros;
/// impl Entropy for Zeros {
///     fn fill(&mut self, buf: &mut [u8]) -> Result<(), EntropyError> {
///         buf.fill(0);
///         Ok(())
///     }
/// }
///
/// let (mut granted, revoker) = revocable(Zeros);
/// assert!(granted.fill(&mut [0u8; 4]).is_ok());
/// revoker.revoke();
/// assert_eq!(granted.fill(&mut [0u8; 4]), Err(EntropyError::Revoked));
/// ```
pub fn revocable<C>(cap: C) -> (Revocable<C>, Revoker) {
    let revoked = Rc::new(Cell::new(false));
    let revoker = Revoker {
        revoked: Rc::clone(&revoked),
    };
    (
        Revocable {
            inner: cap,
            revoked,
        },
        revoker,
    )
}

/// Withdraws a [`Revocable`] capability and every share of it.
#[derive(Debug)]
pub struct Revoker {
    revoked: Rc<Cell<bool>>,
}

impl Revoker {
    /// Revokes the capability. Calls already in progress finish; every
    /// later call fails.
    pub fn revoke(&self) {
        self.revoked.set(true);
    }
}

/// A capability that its giver can revoke.
#[derive(Debug)]
pub struct Revocable<C> {
    inner: C,
    revoked: Rc<Cell<bool>>,
}

impl<C> Revocable<C> {
    /// Whether the capability has been revoked.
    pub fn is_revoked(&self) -> bool {
        self.revoked.get()
    }

    fn live(&self) -> Option<&C> {
        if self.revoked.get() {
            None
        } else {
            Some(&self.inner)
        }
    }
}

impl<C: Share> Share for Revocable<C> {
    fn share(&self) -> Self {
        Self {
            inner: self.inner.share(),
            revoked: Rc::clone(&self.revoked),
        }
    }
}

impl<B: BlockReader> BlockReader for Revocable<B> {
    async fn read(&self, at: SegmentPos, buf: &mut PageBuf) -> Result<(), IoError> {
        self.live().ok_or(IoError::Revoked)?.read(at, buf).await
    }
}

impl<B: BlockStore> BlockStore for Revocable<B> {
    async fn append(&self, page: &PageBuf) -> Result<SegmentPos, IoError> {
        self.live().ok_or(IoError::Revoked)?.append(page).await
    }

    async fn sync(&self) -> Result<Synced, IoError> {
        self.live().ok_or(IoError::Revoked)?.sync().await
    }
}

impl<E: Entropy> Entropy for Revocable<E> {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), EntropyError> {
        if self.revoked.get() {
            return Err(EntropyError::Revoked);
        }
        self.inner.fill(buf)
    }
}

impl<S: Spawner> Spawner for Revocable<S> {
    fn spawn<F: Future<Output = ()> + 'static>(&self, task: F) -> Result<TaskId, SpawnError> {
        self.live().ok_or(SpawnError::Revoked)?.spawn(task)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Counter;
    impl Share for Counter {
        fn share(&self) -> Self {
            Counter
        }
    }
    impl Entropy for Counter {
        fn fill(&mut self, buf: &mut [u8]) -> Result<(), EntropyError> {
            buf.fill(7);
            Ok(())
        }
    }

    #[test]
    fn revoking_reaches_every_share() {
        let (mut a, revoker) = revocable(Counter);
        let mut b = a.share();
        assert!(b.fill(&mut [0u8; 1]).is_ok());
        revoker.revoke();
        assert!(a.is_revoked());
        assert_eq!(a.fill(&mut [0u8; 1]), Err(EntropyError::Revoked));
        assert_eq!(b.fill(&mut [0u8; 1]), Err(EntropyError::Revoked));
    }
}
