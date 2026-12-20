//! Stands in for decryption without the `decrypt` feature, and does nothing.

use std::ops::Range;

use mola_core::StreamContext;

#[derive(Debug)]
pub(super) struct Decryption;

impl Decryption {
    pub fn new(_tls: &super::Tls) -> Self {
        Self
    }

    pub fn begin(&mut self, _context: &StreamContext<'_>) {}

    pub fn is_active(&self) -> bool {
        false
    }

    pub fn reads(&self, _at: usize) -> bool {
        false
    }

    pub fn client_hello(
        &mut self,
        _hello: &[u8],
        _range: Range<usize>,
        _context: &mut StreamContext<'_>,
    ) {
    }

    pub fn server_hello(&mut self, _accepted: bool, _v1_3: bool, _suite: Option<u16>) {}

    pub fn record(
        &mut self,
        _at: usize,
        _header: &[u8],
        _record: &[u8],
        _context: &mut StreamContext<'_>,
    ) {
    }

    pub fn lose(&mut self, _at: usize) {}
}
