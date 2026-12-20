//! The classic pcap format.

use mola_core::{LinkType, Timestamp};

use crate::ReadError;
use crate::reader::Record;
use crate::source::{Endian, Source, check_len};

#[derive(Debug)]
pub(crate) struct Pcap {
    endian: Endian,
    nanos_per_tick: i64,
    link_type: LinkType,
}

impl Pcap {
    pub fn open(magic: [u8; 4], source: &mut impl Source) -> Result<Self, ReadError> {
        let (endian, nanos_per_tick) = match magic {
            [0xd4, 0xc3, 0xb2, 0xa1] => (Endian::Little, 1000),
            [0xa1, 0xb2, 0xc3, 0xd4] => (Endian::Big, 1000),
            [0x4d, 0x3c, 0xb2, 0xa1] => (Endian::Little, 1),
            [0xa1, 0xb2, 0x3c, 0x4d] => (Endian::Big, 1),
            _ => return Err(ReadError::UnknownFormat),
        };
        source.take(20)?;
        let header = source.block();
        if endian.u16(header, 0) != 2 {
            return Err(ReadError::Invalid("unsupported pcap version"));
        }
        // The upper half of this field describes the frame check sequence.
        let link_type = LinkType(endian.u32(header, 16) as u16);
        Ok(Self {
            endian,
            nanos_per_tick,
            link_type,
        })
    }

    /// Whether `rest` has a whole record, or one that is refused anyway.
    pub fn is_ready(&self, rest: &[u8]) -> bool {
        rest.len() >= 16 && {
            let len = self.endian.u32(rest, 8);
            check_len(len).is_err() || rest.len() - 16 >= len as usize
        }
    }

    pub fn next(&mut self, source: &mut impl Source) -> Result<Option<Record>, ReadError> {
        if !source.take_or_end(16)? {
            return Ok(None);
        }
        let field = |at| self.endian.u32(source.block(), at);
        let seconds = i64::from(field(0));
        let ticks = i64::from(field(4));
        let (captured_len, original_len) = (field(8), field(12));
        source.take(captured_len)?;
        Ok(Some(Record {
            timestamp: Some(Timestamp::from_nanos(
                seconds * 1_000_000_000 + ticks * self.nanos_per_tick,
            )),
            link_type: self.link_type,
            interface: 0,
            original_len,
            data: 0..captured_len as usize,
        }))
    }
}
