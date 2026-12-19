use std::fs::File;
use std::io::Read;
use std::ops::Range;
use std::path::Path;

use mola_core::{LinkType, Packet, Timestamp};

use crate::source::{Slice, Source, Stream, array};
use crate::{ReadError, pcap, pcapng};

/// Reads packets from a pcap or pcapng capture, in file order.
///
/// The format is detected from the first bytes. Captures of any size can be
/// read, since only a small part is held in memory at a time. Packets are
/// slices of the reader's own buffer.
#[derive(Debug)]
pub struct CaptureReader<R> {
    source: Stream<R>,
    parser: Parser,
}

impl CaptureReader<File> {
    /// Opens a capture file.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ReadError> {
        Self::new(File::open(path)?)
    }
}

impl<R: Read> CaptureReader<R> {
    /// Reads a capture from any source. There is no need to buffer it.
    pub fn new(source: R) -> Result<Self, ReadError> {
        let mut source = Stream::new(source);
        let parser = Parser::open(&mut source)?;
        Ok(Self { source, parser })
    }

    /// Reads the next packet, or returns `None` at the end.
    ///
    /// Nothing more can be read after an error, so later calls return `None`.
    pub fn next_packet(&mut self) -> Result<Option<Packet<'_>>, ReadError> {
        let record = self.parser.next(&mut self.source)?;
        Ok(record.map(|r| r.packet(self.parser.packets, self.source.block())))
    }
}

/// Iterates over the packets of a capture held in memory, in file order.
///
/// Packets are slices of the capture itself, so nothing is copied, and they can
/// be kept or sent to other threads for as long as the capture lives. The
/// iterator ends after the first error.
#[derive(Debug)]
pub struct CaptureSlice<'a> {
    source: Slice<'a>,
    parser: Parser,
}

impl<'a> CaptureSlice<'a> {
    /// Reads a whole pcap or pcapng capture.
    pub fn new(capture: &'a [u8]) -> Result<Self, ReadError> {
        let mut source = Slice {
            block: &[],
            rest: capture,
        };
        let parser = Parser::open(&mut source)?;
        Ok(Self { source, parser })
    }
}

impl<'a> Iterator for CaptureSlice<'a> {
    type Item = Result<Packet<'a>, ReadError>;

    fn next(&mut self) -> Option<Self::Item> {
        let record = self.parser.next(&mut self.source).transpose()?;
        Some(record.map(|r| r.packet(self.parser.packets, self.source.block)))
    }
}

#[derive(Debug)]
pub(crate) struct Parser {
    format: Format,
    /// How many packets have been read.
    pub(crate) packets: u64,
    finished: bool,
}

#[derive(Debug)]
enum Format {
    Pcap(pcap::Pcap),
    PcapNg(pcapng::PcapNg),
}

impl Parser {
    pub(crate) fn open(source: &mut impl Source) -> Result<Self, ReadError> {
        source.take(4)?;
        let magic = array(source.block(), 0);
        let format = if magic == pcapng::SECTION_HEADER {
            Format::PcapNg(pcapng::PcapNg::open(source)?)
        } else {
            Format::Pcap(pcap::Pcap::open(magic, source)?)
        };
        Ok(Self {
            format,
            packets: 0,
            finished: false,
        })
    }

    pub(crate) fn next(&mut self, source: &mut impl Source) -> Result<Option<Record>, ReadError> {
        if self.finished {
            return Ok(None);
        }
        let result = match &mut self.format {
            Format::Pcap(pcap) => pcap.next(source),
            Format::PcapNg(pcapng) => pcapng.next(source),
        };
        match result {
            Ok(Some(_)) => self.packets += 1,
            _ => self.finished = true,
        }
        result
    }
}

/// A packet whose bytes are in the source's current block.
#[derive(Debug)]
pub(crate) struct Record {
    pub timestamp: Option<Timestamp>,
    pub link_type: LinkType,
    pub interface: u32,
    pub original_len: u32,
    pub data: Range<usize>,
}

impl Record {
    fn packet(self, number: u64, block: &[u8]) -> Packet<'_> {
        Packet {
            number,
            timestamp: self.timestamp,
            link_type: self.link_type,
            interface: self.interface,
            original_len: self.original_len,
            data: &block[self.data],
        }
    }
}
