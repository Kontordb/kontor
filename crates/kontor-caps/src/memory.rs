//! Memory budgets (spec doc 11 §2.5, doc 08 §1.1).

use core::cell::Cell;
use core::fmt;
use kontor_types::Bytes;

/// A reservation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutOfBudget {
    /// Bytes asked for.
    pub requested: Bytes,
    /// Bytes still available when asked.
    pub available: Bytes,
}

impl fmt::Display for OutOfBudget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "memory budget exceeded: requested {} bytes, {} available",
            self.requested.to_u64(),
            self.available.to_u64()
        )
    }
}

impl core::error::Error for OutOfBudget {}

/// Limits data-sized allocations, the mitigation for the global allocator
/// exception (spec doc 08 §1.1): reserve first, then allocate.
///
/// ```
/// use kontor_caps::{FixedBudget, MemoryBudget};
/// use kontor_types::Bytes;
///
/// let budget = FixedBudget::new(Bytes::from_u64(100));
/// let held = budget.try_reserve(Bytes::from_u64(60)).unwrap();
/// assert!(budget.try_reserve(Bytes::from_u64(60)).is_err());
/// drop(held); // released
/// assert!(budget.try_reserve(Bytes::from_u64(60)).is_ok());
/// ```
pub trait MemoryBudget {
    /// Holds reserved bytes; releases them when dropped.
    type Reservation<'a>
    where
        Self: 'a;

    /// Reserves `bytes`, or refuses if the budget would be exceeded.
    fn try_reserve(&self, bytes: Bytes) -> Result<Self::Reservation<'_>, OutOfBudget>;
}

impl<M: MemoryBudget> MemoryBudget for &M {
    type Reservation<'a>
        = M::Reservation<'a>
    where
        Self: 'a;

    fn try_reserve(&self, bytes: Bytes) -> Result<Self::Reservation<'_>, OutOfBudget> {
        (**self).try_reserve(bytes)
    }
}

/// A budget with a fixed limit, for one core.
#[derive(Debug)]
pub struct FixedBudget {
    limit: Bytes,
    used: Cell<Bytes>,
}

impl FixedBudget {
    /// A budget of `limit` bytes.
    pub const fn new(limit: Bytes) -> Self {
        Self {
            limit,
            used: Cell::new(Bytes::ZERO),
        }
    }

    /// Bytes currently reserved.
    pub fn used(&self) -> Bytes {
        self.used.get()
    }
}

impl MemoryBudget for FixedBudget {
    type Reservation<'a> = Reservation<'a>;

    fn try_reserve(&self, bytes: Bytes) -> Result<Reservation<'_>, OutOfBudget> {
        let used = self.used.get();
        let available = self.limit.checked_sub(used).unwrap_or(Bytes::ZERO);
        match used.checked_add(bytes) {
            Ok(total) if total <= self.limit => {
                self.used.set(total);
                Ok(Reservation {
                    budget: self,
                    bytes,
                })
            }
            _ => Err(OutOfBudget {
                requested: bytes,
                available,
            }),
        }
    }
}

/// Bytes reserved from a [`FixedBudget`], released on drop.
#[derive(Debug)]
#[must_use = "dropping a reservation releases it immediately"]
pub struct Reservation<'a> {
    budget: &'a FixedBudget,
    bytes: Bytes,
}

impl Reservation<'_> {
    /// Bytes held.
    pub const fn bytes(&self) -> Bytes {
        self.bytes
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        let used = self.budget.used.get();
        // Cannot underflow: this reservation's bytes are part of `used`.
        self.budget
            .used
            .set(used.checked_sub(self.bytes).unwrap_or(Bytes::ZERO));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reservations_are_bounded_and_released() {
        let budget = FixedBudget::new(Bytes::from_u64(10));
        let a = budget.try_reserve(Bytes::from_u64(6)).unwrap();
        let err = budget.try_reserve(Bytes::from_u64(5)).unwrap_err();
        assert_eq!(err.available, Bytes::from_u64(4));
        let b = budget.try_reserve(Bytes::from_u64(4)).unwrap();
        assert_eq!(budget.used(), Bytes::from_u64(10));
        drop(a);
        drop(b);
        assert_eq!(budget.used(), Bytes::ZERO);
    }

    #[test]
    fn overflowing_request_is_refused() {
        let budget = FixedBudget::new(Bytes::from_u64(10));
        let _held = budget.try_reserve(Bytes::from_u64(1)).unwrap();
        assert!(budget.try_reserve(Bytes::from_u64(u64::MAX)).is_err());
    }
}
