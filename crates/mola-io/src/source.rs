//! Where capture bytes come from, and how to decode them.

use std::io::{ErrorKind, Read};
use std::ops::Range;

use crate::ReadError;

/// The largest block accepted, so that a corrupt length is caught early.
const MAX_BLOCK: u32 = 128 * 1024 * 1024;

const INITIAL_BUFFER: usize = 64 * 1024;

/// Hands out consecutive blocks of bytes.
pub(crate) trait Source {
    /// Moves on to the next `len` bytes, or returns `false` if none are left.
    fn take_or_end(&mut self, len: u32) -> Result<bool, ReadError>;

    /// The bytes last taken.
    fn block(&self) -> &[u8];

    /// Moves on to the next `len` bytes, which must exist.
    fn take(&mut self, len: u32) -> Result<(), ReadError> {
        if self.take_or_end(len)? {
            Ok(())
        } else {
            Err(ReadError::Truncated)
        }
    }
}

/// Bytes already in memory. Blocks are slices of them.
#[derive(Debug)]
pub(crate) struct Slice<'a> {
    pub block: &'a [u8],
    pub rest: &'a [u8],
}

impl Source for Slice<'_> {
    fn take_or_end(&mut self, len: u32) -> Result<bool, ReadError> {
        check_len(len)?;
        if let Some((block, rest)) = self.rest.split_at_checked(len as usize) {
            (self.block, self.rest) = (block, rest);
            Ok(true)
        } else if self.rest.is_empty() {
            Ok(false)
        } else {
            Err(ReadError::Truncated)
        }
    }

    fn block(&self) -> &[u8] {
        self.block
    }
}

/// Bytes read in large chunks. Blocks are slices of the read buffer, so only
/// those that straddle two chunks are moved.
#[derive(Debug)]
pub(crate) struct Stream<R> {
    source: R,
    buffer: Vec<u8>,
    /// How much of `buffer` holds data.
    filled: usize,
    block: Range<usize>,
}

impl<R> Stream<R> {
    pub fn new(source: R) -> Self {
        Self {
            source,
            buffer: vec![0; INITIAL_BUFFER],
            filled: 0,
            block: 0..0,
        }
    }
}

impl<R: Read> Source for Stream<R> {
    fn take_or_end(&mut self, len: u32) -> Result<bool, ReadError> {
        check_len(len)?;
        let len = len as usize;
        let mut start = self.block.end;
        if self.filled - start < len {
            self.buffer.copy_within(start..self.filled, 0);
            self.filled -= start;
            start = 0;
            self.block = 0..0;
        }
        while self.filled - start < len {
            if self.filled == self.buffer.len() {
                // Grows with the data that arrives, not to the claimed length.
                self.buffer.resize(self.filled * 2, 0);
            }
            match self.source.read(&mut self.buffer[self.filled..]) {
                Ok(0) if self.filled == 0 => return Ok(false),
                Ok(0) => return Err(ReadError::Truncated),
                Ok(read) => self.filled += read,
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => return Err(error.into()),
            }
        }
        self.block = start..start + len;
        Ok(true)
    }

    fn block(&self) -> &[u8] {
        &self.buffer[self.block.clone()]
    }
}

pub(crate) fn check_len(len: u32) -> Result<(), ReadError> {
    if len > MAX_BLOCK {
        return Err(ReadError::Invalid("length is implausibly large"));
    }
    Ok(())
}

/// Copies bytes out of a block whose size was already checked.
pub(crate) fn array<const N: usize>(data: &[u8], at: usize) -> [u8; N] {
    data[at..at + N].try_into().expect("slice has length N")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Endian {
    Little,
    Big,
}

impl Endian {
    pub fn u16(self, data: &[u8], at: usize) -> u16 {
        match self {
            Self::Little => u16::from_le_bytes(array(data, at)),
            Self::Big => u16::from_be_bytes(array(data, at)),
        }
    }

    pub fn u32(self, data: &[u8], at: usize) -> u32 {
        match self {
            Self::Little => u32::from_le_bytes(array(data, at)),
            Self::Big => u32::from_be_bytes(array(data, at)),
        }
    }

    pub fn i64(self, data: &[u8], at: usize) -> i64 {
        match self {
            Self::Little => i64::from_le_bytes(array(data, at)),
            Self::Big => i64::from_be_bytes(array(data, at)),
        }
    }
}
