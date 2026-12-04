//! Bounds-checked big-endian reading and writing.

use alloc::vec::Vec;

use crate::KvError as FormatError;

/// Reads fields from a byte slice, failing on truncation.
pub struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Reads from the start of `buf`.
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    /// Bytes not yet read.
    pub const fn remaining(&self) -> usize {
        self.buf.len()
    }

    /// The next `n` bytes.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], FormatError> {
        let (head, rest) = self.buf.split_at_checked(n).ok_or(FormatError::Corrupt)?;
        self.buf = rest;
        Ok(head)
    }

    /// The next `N` bytes.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], FormatError> {
        <[u8; N]>::try_from(self.take(N)?).map_err(|_| FormatError::Corrupt)
    }

    /// The next byte.
    pub fn u8(&mut self) -> Result<u8, FormatError> {
        self.array::<1>().map(u8::from_be_bytes)
    }

    /// A big-endian `u16`.
    pub fn u16(&mut self) -> Result<u16, FormatError> {
        self.array().map(u16::from_be_bytes)
    }

    /// A big-endian `u32`.
    pub fn u32(&mut self) -> Result<u32, FormatError> {
        self.array().map(u32::from_be_bytes)
    }

    /// A `u32` length, as a `usize`.
    pub fn len32(&mut self) -> Result<usize, FormatError> {
        usize::try_from(self.u32()?).map_err(|_| FormatError::TooLarge)
    }

    /// A `u32`-length-prefixed byte string.
    pub fn bytes32(&mut self) -> Result<&'a [u8], FormatError> {
        let n = self.len32()?;
        self.take(n)
    }

    /// Everything left.
    pub const fn rest(self) -> &'a [u8] {
        self.buf
    }

    /// Consumes the rest, which must be empty.
    pub fn finish(self) -> Result<(), FormatError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(FormatError::Corrupt)
        }
    }
}

/// Appends fields to a byte vector.
#[derive(Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    /// An empty buffer.
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Appends bytes as they are.
    pub fn put(&mut self, bytes: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(bytes);
        self
    }

    /// Appends a byte.
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.put(&[v])
    }

    /// Appends a big-endian `u16`.
    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.put(&v.to_be_bytes())
    }

    /// Appends a big-endian `u32`.
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.put(&v.to_be_bytes())
    }

    /// A count or length that must fit in a `u16`.
    pub fn len16(&mut self, n: usize) -> Result<&mut Self, FormatError> {
        let n = u16::try_from(n).map_err(|_| FormatError::TooLarge)?;
        Ok(self.u16(n))
    }

    /// A count or length that must fit in a `u32`.
    pub fn len32(&mut self, n: usize) -> Result<&mut Self, FormatError> {
        let n = u32::try_from(n).map_err(|_| FormatError::TooLarge)?;
        Ok(self.u32(n))
    }

    /// Appends a `u32` length, then the bytes.
    pub fn bytes32(&mut self, bytes: &[u8]) -> Result<&mut Self, FormatError> {
        self.len32(bytes.len())?;
        Ok(self.put(bytes))
    }

    /// The bytes written.
    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}
