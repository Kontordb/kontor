//! Newtypes for Kontor identifiers, positions, and units (spec doc 08 §5.2,
//! D-71).
//!
//! Every identifier, version, epoch, and size has its own type, so one
//! cannot be passed where another is expected. There are no `From`, `Into`,
//! `Deref`, or `AsRef` impls: every conversion is a named function that
//! states its intent, and every arithmetic step that can overflow returns
//! [`Overflow`] instead of wrapping or panicking (D-70).
//!
//! Encodings are big-endian, as on disk (spec doc 10).

#![no_std]

#[cfg(test)]
extern crate std;

use core::fmt;

/// An arithmetic step would leave the type's range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Overflow;

impl fmt::Display for Overflow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("value out of range")
    }
}

impl core::error::Error for Overflow {}

/// Defines a 16-byte opaque identifier.
macro_rules! opaque_id {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; 16]);

        impl $name {
            /// Length of the encoded identifier, in bytes.
            pub const LEN: usize = 16;

            /// The all-zero identifier, reserved to mean "none" where a
            /// format needs that (spec doc 14 §9).
            pub const ZERO: Self = Self([0; 16]);

            /// The identifier with these bytes.
            pub const fn from_bytes(bytes: [u8; 16]) -> Self {
                Self(bytes)
            }

            /// The identifier's bytes.
            pub const fn to_bytes(self) -> [u8; 16] {
                self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "("))?;
                for byte in self.0 {
                    write!(f, "{byte:02x}")?;
                }
                f.write_str(")")
            }
        }
    };
}

/// Defines a 64-bit counter that only moves forward by named steps.
macro_rules! counter {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
        pub struct $name(u64);

        impl $name {
            /// The first value.
            pub const ZERO: Self = Self(0);

            /// Length of the encoded value, in bytes.
            pub const LEN: usize = 8;

            /// The value with this number.
            pub const fn from_u64(value: u64) -> Self {
                Self(value)
            }

            /// The value's number.
            pub const fn to_u64(self) -> u64 {
                self.0
            }

            /// The value after this one.
            pub const fn next(self) -> Result<Self, Overflow> {
                match self.0.checked_add(1) {
                    Some(v) => Ok(Self(v)),
                    None => Err(Overflow),
                }
            }

            /// Big-endian encoding.
            pub const fn to_be_bytes(self) -> [u8; 8] {
                self.0.to_be_bytes()
            }

            /// Decodes a big-endian encoding.
            pub const fn from_be_bytes(bytes: [u8; 8]) -> Self {
                Self(u64::from_be_bytes(bytes))
            }
        }
    };
}

opaque_id! {
    /// A domain: stable, random, and opaque to storage nodes (D-47).
    DomainId
}

opaque_id! {
    /// A keyspace within a domain (D-77).
    KeyspaceId
}

opaque_id! {
    /// A sealed partition of a keyspace (D-46). Blinded in page headers
    /// (D-148).
    PartitionId
}

counter! {
    /// A tree page's number within its partition (spec doc 14 §9).
    PageNo
}

counter! {
    /// A position in a partition's committed log. A tree page's version is
    /// the log position the rebuild that wrote it ends at (spec doc 14 §9).
    Version
}

counter! {
    /// A key epoch. Epoch keys rotate daily and on membership changes
    /// (D-44).
    Epoch
}

opaque_id! {
    /// An author: the key ID of a user or device that writes transactions
    /// (spec doc 14 §9).
    AuthorId
}

counter! {
    /// An author's transaction sequence number (spec doc 14 §8).
    Seq
}

counter! {
    /// Log time: milliseconds since the Unix epoch, UTC (D-131, D-194).
    /// Monotonic by construction along a log.
    LogTime
}

/// Milliseconds in a delegation window: an hour (D-44, D-126).
pub const WINDOW_MS: u64 = 3_600_000;

impl LogTime {
    /// The delegation window this time is in: hours since the Unix epoch.
    /// Each window's entries have their own key (spec doc 14 §12).
    pub const fn window(self) -> u64 {
        self.to_u64() / WINDOW_MS
    }
}

counter! {
    /// A position in a domain's control log (D-150, D-173).
    ControlPos
}

/// A page's index within one transaction's log pages (spec doc 14 §9).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct PageIndex(u32);

impl PageIndex {
    /// The first page.
    pub const ZERO: Self = Self(0);

    /// The index with this number.
    pub const fn from_u32(index: u32) -> Self {
        Self(index)
    }

    /// The index's number.
    pub const fn to_u32(self) -> u32 {
        self.0
    }

    /// The next page's index.
    pub const fn next(self) -> Result<Self, Overflow> {
        match self.0.checked_add(1) {
            Some(v) => Ok(Self(v)),
            None => Err(Overflow),
        }
    }
}

/// A record's index within its transaction (spec doc 14 §3), which is
/// also its leaf index in the transaction's commitment tree (§5).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct RecordIndex(u16);

impl RecordIndex {
    /// The first record.
    pub const ZERO: Self = Self(0);

    /// The index with this number.
    pub const fn from_u16(index: u16) -> Self {
        Self(index)
    }

    /// The index's number.
    pub const fn to_u16(self) -> u16 {
        self.0
    }

    /// The next record's index.
    pub const fn next(self) -> Result<Self, Overflow> {
        match self.0.checked_add(1) {
            Some(v) => Ok(Self(v)),
            None => Err(Overflow),
        }
    }
}

/// A size in bytes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Bytes(u64);

impl Bytes {
    /// No bytes.
    pub const ZERO: Self = Self(0);

    /// This many bytes.
    pub const fn from_u64(count: u64) -> Self {
        Self(count)
    }

    /// The number of bytes.
    pub const fn to_u64(self) -> u64 {
        self.0
    }

    /// The number of bytes as a `usize`, for buffer sizes; fails where
    /// `usize` is narrower than the value.
    pub fn to_usize(self) -> Result<usize, Overflow> {
        usize::try_from(self.0).map_err(|_| Overflow)
    }

    /// The sum of two sizes.
    pub const fn checked_add(self, other: Self) -> Result<Self, Overflow> {
        match self.0.checked_add(other.0) {
            Some(v) => Ok(Self(v)),
            None => Err(Overflow),
        }
    }

    /// This size less another; fails if `other` is larger.
    pub const fn checked_sub(self, other: Self) -> Result<Self, Overflow> {
        match self.0.checked_sub(other.0) {
            Some(v) => Ok(Self(v)),
            None => Err(Overflow),
        }
    }
}

/// A keyspace's fixed page size (D-51, D-102): a power of two from 4 KiB
/// to 64 KiB, chosen at keyspace creation. The default is 16 KiB.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct PageSize(u32);

impl PageSize {
    /// The smallest page size, 4 KiB.
    pub const MIN: Self = Self(4 * 1024);
    /// The default page size, 16 KiB.
    pub const DEFAULT: Self = Self(16 * 1024);
    /// The largest page size, 64 KiB.
    pub const MAX: Self = Self(64 * 1024);

    /// The page size of this many bytes, if it is a power of two between
    /// [`Self::MIN`] and [`Self::MAX`].
    pub const fn from_bytes(bytes: u32) -> Option<Self> {
        if bytes.is_power_of_two() && bytes >= Self::MIN.0 && bytes <= Self::MAX.0 {
            Some(Self(bytes))
        } else {
            None
        }
    }

    /// The page size in bytes.
    pub fn to_bytes(self) -> Bytes {
        Bytes::from_u64(u64::from(self.0))
    }

    /// The page size in bytes as a `usize`, for buffer lengths.
    pub fn to_usize(self) -> Result<usize, Overflow> {
        usize::try_from(self.0).map_err(|_| Overflow)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn id_round_trips_and_formats_as_hex() {
        let mut raw = [0u8; 16];
        raw[0] = 0xab;
        raw[15] = 0x01;
        let id = DomainId::from_bytes(raw);
        assert_eq!(id.to_bytes(), raw);
        assert_eq!(
            format!("{id:?}"),
            "DomainId(ab000000000000000000000000000001)"
        );
    }

    #[test]
    fn counter_next_and_overflow() {
        assert_eq!(Epoch::ZERO.next(), Ok(Epoch::from_u64(1)));
        assert_eq!(Epoch::from_u64(u64::MAX).next(), Err(Overflow));
    }

    #[test]
    fn counter_is_big_endian() {
        let v = Version::from_u64(0x0102_0304_0506_0708);
        assert_eq!(v.to_be_bytes(), [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(Version::from_be_bytes(v.to_be_bytes()), v);
    }

    #[test]
    fn counters_order_numerically() {
        assert!(PageNo::from_u64(2) < PageNo::from_u64(10));
    }

    #[test]
    fn page_sizes_are_powers_of_two_in_range() {
        assert_eq!(PageSize::from_bytes(16 * 1024), Some(PageSize::DEFAULT));
        assert_eq!(PageSize::from_bytes(4 * 1024), Some(PageSize::MIN));
        assert_eq!(PageSize::from_bytes(64 * 1024), Some(PageSize::MAX));
        assert_eq!(PageSize::from_bytes(2 * 1024), None);
        assert_eq!(PageSize::from_bytes(128 * 1024), None);
        assert_eq!(PageSize::from_bytes(12 * 1024), None);
        assert_eq!(PageSize::DEFAULT.to_bytes(), Bytes::from_u64(16384));
    }

    #[test]
    fn bytes_arithmetic_is_checked() {
        let four = Bytes::from_u64(4);
        assert_eq!(four.checked_add(four), Ok(Bytes::from_u64(8)));
        assert_eq!(Bytes::from_u64(u64::MAX).checked_add(four), Err(Overflow));
        assert_eq!(Bytes::ZERO.checked_sub(four), Err(Overflow));
        assert_eq!(four.to_usize(), Ok(4));
    }
}
