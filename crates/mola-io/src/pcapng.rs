//! The pcapng format.

use mola_core::{LinkType, Timestamp};

use crate::ReadError;
use crate::reader::Record;
use crate::source::{Endian, Source, array, check_len};

/// The type of a section header block, which reads the same in either byte
/// order.
pub(crate) const SECTION_HEADER: [u8; 4] = [0x0a, 0x0d, 0x0d, 0x0a];

const INTERFACE_DESCRIPTION: u32 = 1;
const OBSOLETE_PACKET: u32 = 2;
const SIMPLE_PACKET: u32 = 3;
const ENHANCED_PACKET: u32 = 6;

const OPTION_END: u16 = 0;
const OPTION_TIMESTAMP_RESOLUTION: u16 = 9;
const OPTION_TIMESTAMP_OFFSET: u16 = 14;

const TOO_SHORT: ReadError = ReadError::Invalid("block is too short");

#[derive(Debug)]
pub(crate) struct PcapNg {
    endian: Endian,
    /// Interfaces of the current section.
    interfaces: Vec<Interface>,
    /// How many interfaces earlier sections had. Keeps numbers unique.
    earlier_interfaces: u32,
}

#[derive(Debug)]
struct Interface {
    link_type: LinkType,
    snap_len: u32,
    /// As encoded: a power of ten, or of two if the top bit is set.
    resolution: u8,
    offset_seconds: i64,
}

impl PcapNg {
    /// Starts reading just after the type of the first section header.
    pub fn open(source: &mut impl Source) -> Result<Self, ReadError> {
        Ok(Self {
            endian: section_header(source)?,
            interfaces: Vec::new(),
            earlier_interfaces: 0,
        })
    }

    /// Whether `rest` has a whole packet block, or one that is refused anyway. Does not
    /// look into another section.
    pub fn is_ready(&self, mut rest: &[u8]) -> bool {
        while rest.len() >= 8 && rest[..4] != SECTION_HEADER {
            let len = self.endian.u32(rest, 4);
            if len < 12 || check_len(len).is_err() {
                return true;
            }
            let Some(next) = rest.get((len as usize).next_multiple_of(4)..) else {
                return false;
            };
            let kind = self.endian.u32(rest, 0);
            if matches!(kind, ENHANCED_PACKET | OBSOLETE_PACKET | SIMPLE_PACKET) {
                return true;
            }
            rest = next;
        }
        false
    }

    pub fn next(&mut self, source: &mut impl Source) -> Result<Option<Record>, ReadError> {
        while source.take_or_end(4)? {
            if *source.block() == SECTION_HEADER {
                self.endian = section_header(source)?;
                self.earlier_interfaces += self.interfaces.len() as u32;
                self.interfaces.clear();
                continue;
            }
            let block_type = self.endian.u32(source.block(), 0);
            source.take(4)?;
            let len = self.endian.u32(source.block(), 0);
            let body = block_body(source, self.endian, len, 8)?;
            match block_type {
                INTERFACE_DESCRIPTION => {
                    let interface = self.interface(body)?;
                    self.interfaces.push(interface);
                }
                ENHANCED_PACKET | OBSOLETE_PACKET => {
                    return self.packet(body, block_type).map(Some);
                }
                SIMPLE_PACKET => return self.simple_packet(body).map(Some),
                _ => {}
            }
        }
        Ok(None)
    }

    fn interface(&self, body: &[u8]) -> Result<Interface, ReadError> {
        if body.len() < 8 {
            return Err(TOO_SHORT);
        }
        let mut interface = Interface {
            link_type: LinkType(self.endian.u16(body, 0)),
            snap_len: self.endian.u32(body, 4),
            resolution: 6,
            offset_seconds: 0,
        };
        let mut options = &body[8..];
        while options.len() >= 4 {
            let code = self.endian.u16(options, 0);
            let len = usize::from(self.endian.u16(options, 2));
            if code == OPTION_END {
                break;
            }
            let value = options
                .get(4..4 + len)
                .ok_or(ReadError::Invalid("option overruns its block"))?;
            match (code, len) {
                (OPTION_TIMESTAMP_RESOLUTION, 1) => interface.resolution = value[0],
                (OPTION_TIMESTAMP_OFFSET, 8) => {
                    interface.offset_seconds = self.endian.i64(value, 0);
                }
                _ => {}
            }
            options = options
                .get(4 + len.next_multiple_of(4)..)
                .unwrap_or_default();
        }
        Ok(interface)
    }

    fn packet(&self, body: &[u8], block_type: u32) -> Result<Record, ReadError> {
        if body.len() < 20 {
            return Err(TOO_SHORT);
        }
        let index = if block_type == OBSOLETE_PACKET {
            self.endian.u16(body, 0).into()
        } else {
            self.endian.u32(body, 0)
        };
        let high = u64::from(self.endian.u32(body, 4));
        let low = u64::from(self.endian.u32(body, 8));
        let captured_len = self.endian.u32(body, 12);
        let mut record = self.record(index, 20, captured_len, body)?;
        record.original_len = self.endian.u32(body, 16);
        record.timestamp = Some(self.interfaces[index as usize].timestamp(high << 32 | low));
        Ok(record)
    }

    fn simple_packet(&self, body: &[u8]) -> Result<Record, ReadError> {
        if body.len() < 4 {
            return Err(TOO_SHORT);
        }
        let original_len = self.endian.u32(body, 0);
        // The captured length is not stored; the snap length implies it.
        let captured_len = match self.interfaces.first() {
            Some(interface) if interface.snap_len != 0 => original_len.min(interface.snap_len),
            _ => original_len,
        };
        let mut record = self.record(0, 4, captured_len, body)?;
        record.original_len = original_len;
        Ok(record)
    }

    fn record(
        &self,
        index: u32,
        start: usize,
        captured_len: u32,
        body: &[u8],
    ) -> Result<Record, ReadError> {
        let interface = self
            .interfaces
            .get(index as usize)
            .ok_or(ReadError::Invalid("packet names an undeclared interface"))?;
        if captured_len as usize > body.len() - start {
            return Err(ReadError::Invalid("packet overruns its block"));
        }
        Ok(Record {
            timestamp: None,
            link_type: interface.link_type,
            interface: self.earlier_interfaces + index,
            original_len: captured_len,
            data: start..start + captured_len as usize,
        })
    }
}

impl Interface {
    fn timestamp(&self, ticks: u64) -> Timestamp {
        const NANOS: u128 = 1_000_000_000;
        let exponent = u32::from(self.resolution & 0x7f);
        // At most 94 bits, so this cannot overflow.
        let scaled = u128::from(ticks) * NANOS;
        let nanos = if self.resolution & 0x80 != 0 {
            scaled >> exponent
        } else {
            // A divisor too large to represent leaves less than a nanosecond.
            10u128.checked_pow(exponent).map_or(0, |d| scaled / d)
        };
        let nanos = nanos as i128 + i128::from(self.offset_seconds) * NANOS as i128;
        let nanos = nanos.clamp(i64::MIN.into(), i64::MAX.into());
        Timestamp::from_nanos(nanos as i64)
    }
}

/// Reads a section header after its type, and returns the section's byte order.
fn section_header(source: &mut impl Source) -> Result<Endian, ReadError> {
    source.take(8)?;
    let endian = match array(source.block(), 4) {
        [0x4d, 0x3c, 0x2b, 0x1a] => Endian::Little,
        [0x1a, 0x2b, 0x3c, 0x4d] => Endian::Big,
        _ => return Err(ReadError::Invalid("bad byte-order magic")),
    };
    let len = endian.u32(source.block(), 0);
    let body = block_body(source, endian, len, 12)?;
    if body.len() < 12 {
        return Err(TOO_SHORT);
    }
    if endian.u16(body, 0) != 1 {
        return Err(ReadError::Invalid("unsupported pcapng version"));
    }
    Ok(endian)
}

/// Takes the rest of a block of `len` bytes, of which `already_read` are gone,
/// checks the length repeated at its end, and returns the body.
fn block_body(
    source: &mut impl Source,
    endian: Endian,
    len: u32,
    already_read: u32,
) -> Result<&[u8], ReadError> {
    if len % 4 != 0 || len < already_read + 4 {
        return Err(ReadError::Invalid("bad block length"));
    }
    source.take(len - already_read)?;
    let (body, trailer) = source.block().split_at((len - already_read - 4) as usize);
    if endian.u32(trailer, 0) != len {
        return Err(ReadError::Invalid("block lengths disagree"));
    }
    Ok(body)
}
