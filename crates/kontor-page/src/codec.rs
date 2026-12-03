//! Bounds-checked big-endian reading and writing.

use alloc::vec::Vec;

use crate::FormatError;

/// Reads fields from a byte slice, failing on truncation.
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], FormatError> {
        let (head, rest) = self.buf.split_at_checked(n).ok_or(FormatError::Truncated)?;
        self.buf = rest;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], FormatError> {
        <[u8; N]>::try_from(self.take(N)?).map_err(|_| FormatError::Truncated)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, FormatError> {
        self.array::<1>().map(u8::from_be_bytes)
    }

    pub(crate) fn u16(&mut self) -> Result<u16, FormatError> {
        self.array().map(u16::from_be_bytes)
    }

    pub(crate) fn u32(&mut self) -> Result<u32, FormatError> {
        self.array().map(u32::from_be_bytes)
    }

    /// A `u32` length, as a `usize`.
    pub(crate) fn len32(&mut self) -> Result<usize, FormatError> {
        usize::try_from(self.u32()?).map_err(|_| FormatError::TooLarge)
    }

    /// A `u16`-length-prefixed byte string.
    pub(crate) fn bytes16(&mut self) -> Result<&'a [u8], FormatError> {
        let n = self.u16()?;
        self.take(usize::from(n))
    }

    /// A `u32`-length-prefixed byte string.
    pub(crate) fn bytes32(&mut self) -> Result<&'a [u8], FormatError> {
        let n = self.len32()?;
        self.take(n)
    }

    pub(crate) fn digest<D: kontor_crypto::DigestBytes>(&mut self) -> Result<D, FormatError> {
        D::from_slice(self.take(D::LEN)?).ok_or(FormatError::Truncated)
    }

    pub(crate) const fn remaining(&self) -> usize {
        self.buf.len()
    }

    /// Consumes the rest, which must be empty.
    pub(crate) fn finish(self) -> Result<(), FormatError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(FormatError::NonCanonical)
        }
    }

    /// Consumes the rest, which must be zero padding.
    pub(crate) fn zeros(self) -> Result<(), FormatError> {
        if self.buf.iter().all(|&b| b == 0) {
            Ok(())
        } else {
            Err(FormatError::NonCanonical)
        }
    }
}

/// Appends fields to a byte vector.
pub(crate) struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub(crate) const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub(crate) fn with_capacity(n: usize) -> Self {
        Self {
            buf: Vec::with_capacity(n),
        }
    }

    pub(crate) fn put(&mut self, bytes: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(bytes);
        self
    }

    pub(crate) fn u8(&mut self, v: u8) -> &mut Self {
        self.put(&[v])
    }

    pub(crate) fn u16(&mut self, v: u16) -> &mut Self {
        self.put(&v.to_be_bytes())
    }

    pub(crate) fn u32(&mut self, v: u32) -> &mut Self {
        self.put(&v.to_be_bytes())
    }

    /// A count or length that must fit in a `u16`.
    pub(crate) fn len16(&mut self, n: usize) -> Result<&mut Self, FormatError> {
        let n = u16::try_from(n).map_err(|_| FormatError::TooLarge)?;
        Ok(self.u16(n))
    }

    /// A count or length that must fit in a `u32`.
    pub(crate) fn len32(&mut self, n: usize) -> Result<&mut Self, FormatError> {
        let n = u32::try_from(n).map_err(|_| FormatError::TooLarge)?;
        Ok(self.u32(n))
    }

    pub(crate) fn bytes16(&mut self, bytes: &[u8]) -> Result<&mut Self, FormatError> {
        self.len16(bytes.len())?;
        Ok(self.put(bytes))
    }

    pub(crate) fn bytes32(&mut self, bytes: &[u8]) -> Result<&mut Self, FormatError> {
        self.len32(bytes.len())?;
        Ok(self.put(bytes))
    }

    pub(crate) fn len(&self) -> usize {
        self.buf.len()
    }

    /// Pads with zeros to exactly `n` bytes, failing if already longer.
    pub(crate) fn pad_to(&mut self, n: usize) -> Result<&mut Self, FormatError> {
        if self.buf.len() > n {
            return Err(FormatError::TooLarge);
        }
        self.buf.resize(n, 0);
        Ok(self)
    }

    pub(crate) fn finish(self) -> Vec<u8> {
        self.buf
    }
}

/// `a + b`, or [`FormatError::TooLarge`].
pub(crate) fn add(a: usize, b: usize) -> Result<usize, FormatError> {
    a.checked_add(b).ok_or(FormatError::TooLarge)
}

/// `a - b`, or [`FormatError::TooLarge`] if `b > a`.
pub(crate) fn sub(a: usize, b: usize) -> Result<usize, FormatError> {
    a.checked_sub(b).ok_or(FormatError::TooLarge)
}
