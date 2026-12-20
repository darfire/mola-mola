//! Reading a capture in chunks that can be shared between threads.

use std::fs::File;
use std::io::{ErrorKind, Read};
use std::ops::Range;
use std::path::Path;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Instant;

use mola_core::{
    Capture, CaptureStats, Captured, Checksums, LinkType, Packet, PacketBlock, Timestamp,
};

use crate::ReadError;
use crate::reader::Parser;
use crate::source::{Source, check_len};

/// The usual size of a chunk.
pub const CHUNK_SIZE: usize = 4 << 20;

/// Reads a pcap or pcapng capture in large chunks, each holding whole packets.
///
/// Unlike [`CaptureReader`](crate::CaptureReader), packets point into chunks
/// that can be kept and passed to other threads, for example with
/// [`Parallel::run_capture`](mola_core::Parallel::run_capture). Only packets that
/// straddle two reads are moved. A chunk's memory is reused once it is dropped.
///
/// Packets that arrive slowly, such as from a running `tcpdump -w -`, do not wait for
/// a chunk to fill up. Waiting for the next one can take forever, though: see
/// [`Background`](crate::Background).
#[derive(Debug)]
pub struct ChunkReader<R> {
    stream: ChunkStream<R>,
    parser: Parser,
    /// Packets read into the current buffer.
    pending: Vec<Info>,
    error: Option<ReadError>,
    finished: bool,
    received: u64,
}

/// Whole packets from a capture, sharing one buffer.
#[derive(Debug)]
pub struct Chunk {
    data: Vec<u8>,
    packets: Vec<Info>,
    /// Where the buffer goes when the chunk is dropped.
    home: Sender<Vec<u8>>,
}

#[derive(Debug, Clone)]
struct Info {
    number: u64,
    timestamp: Option<Timestamp>,
    link_type: LinkType,
    interface: u32,
    original_len: u32,
    data: Range<usize>,
}

impl ChunkReader<File> {
    /// Opens a capture file.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ReadError> {
        Self::new(File::open(path)?)
    }
}

impl<R: Read> ChunkReader<R> {
    /// Reads a capture from any source, in chunks of [`CHUNK_SIZE`].
    pub fn new(source: R) -> Result<Self, ReadError> {
        Self::with_chunk_size(source, CHUNK_SIZE)
    }

    /// Like [`new`](Self::new), with chunks of about `size` bytes. A packet
    /// larger than that gets a chunk of its own.
    pub fn with_chunk_size(source: R, size: usize) -> Result<Self, ReadError> {
        let (home, spare) = channel();
        let mut stream = ChunkStream {
            source,
            buffer: vec![0; size.max(1)],
            filled: 0,
            block: 0..0,
            pinned: false,
            size: size.max(1),
            completed: None,
            drained: false,
            spare,
            home,
        };
        let parser = Parser::open(&mut stream)?;
        Ok(Self {
            stream,
            parser,
            pending: Vec::new(),
            error: None,
            finished: false,
            received: 0,
        })
    }

    /// Reads the next chunk, or returns `None` at the end. The packets before
    /// an error come in a chunk of their own; the error follows, and then
    /// nothing more.
    pub fn next_chunk(&mut self) -> Result<Option<Chunk>, ReadError> {
        if let Some(error) = self.error.take() {
            return Err(error);
        }
        if self.finished {
            return Ok(None);
        }
        loop {
            let stream = &mut self.stream;
            let rest = &stream.buffer[stream.block.end..stream.filled];
            if stream.drained && !self.pending.is_empty() && !self.parser.is_ready(rest) {
                // The next packet may take a while.
                let data = stream.detach();
                return Ok(Some(self.chunk(data)));
            }
            let result = self.parser.next(&mut self.stream);
            // A read that did not fit finished the buffer the earlier packets
            // are in.
            let completed = self.stream.completed.take();
            match result {
                Ok(Some(record)) => {
                    let block = self.stream.block.start;
                    let info = Info {
                        number: self.parser.packets,
                        timestamp: record.timestamp,
                        link_type: record.link_type,
                        interface: record.interface,
                        original_len: record.original_len,
                        data: block + record.data.start..block + record.data.end,
                    };
                    let chunk = completed.map(|data| self.chunk(data));
                    self.pending.push(info);
                    self.stream.pinned = true;
                    if let Some(chunk) = chunk {
                        return Ok(Some(chunk));
                    }
                }
                Ok(None) | Err(_) => {
                    self.finished = true;
                    if let Err(error) = result {
                        self.error = Some(error);
                    }
                    if self.pending.is_empty() {
                        return self.error.take().map_or(Ok(None), Err);
                    }
                    let data = match completed {
                        Some(data) => data,
                        None => std::mem::take(&mut self.stream.buffer),
                    };
                    return Ok(Some(self.chunk(data)));
                }
            }
        }
    }

    fn chunk(&mut self, data: Vec<u8>) -> Chunk {
        Chunk {
            data,
            packets: std::mem::take(&mut self.pending),
            home: self.stream.home.clone(),
        }
    }
}

impl<R: Read> Capture for ChunkReader<R> {
    type Block = Chunk;
    type Error = ReadError;

    /// Takes as long as the source does, whatever the deadline.
    fn next(&mut self, _deadline: Instant) -> Result<Captured<Chunk>, ReadError> {
        let chunk = self.next_chunk()?;
        self.received += chunk.as_ref().map_or(0, |chunk| chunk.len() as u64);
        Ok(chunk.map_or(Captured::End, Captured::Block))
    }

    fn stats(&mut self) -> CaptureStats {
        CaptureStats {
            received: self.received,
            dropped: 0,
        }
    }
}

impl<R: Read> Iterator for ChunkReader<R> {
    type Item = Result<Chunk, ReadError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_chunk().transpose()
    }
}

impl Chunk {
    /// The packets, in file order.
    pub fn packets(&self) -> impl Iterator<Item = Packet<'_>> {
        (0..self.packets.len()).map(|index| self.packet(index))
    }
}

impl PacketBlock for Chunk {
    fn len(&self) -> usize {
        self.packets.len()
    }

    fn packet(&self, index: usize) -> Packet<'_> {
        let info = &self.packets[index];
        Packet {
            number: info.number,
            timestamp: info.timestamp,
            link_type: info.link_type,
            interface: info.interface,
            original_len: info.original_len,
            checksums: Checksums::Unknown,
            data: &self.data[info.data.clone()],
        }
    }
}

impl Drop for Chunk {
    fn drop(&mut self) {
        // The reader may be gone, and then the memory is simply freed.
        let _ = self.home.send(std::mem::take(&mut self.data));
    }
}

/// Like [`Stream`](crate::source::Stream), but never moves bytes that packets
/// point to: when a read does not fit, the buffer is finished as it is, and the
/// unread rest moves to a fresh one.
#[derive(Debug)]
struct ChunkStream<R> {
    source: R,
    buffer: Vec<u8>,
    filled: usize,
    block: Range<usize>,
    /// Whether packets point into the buffer, so that it must not move.
    pinned: bool,
    size: usize,
    /// A buffer finished by the last read, with the packets before it.
    completed: Option<Vec<u8>>,
    /// Whether the last read got less than it could have, so that the next may have
    /// to wait.
    drained: bool,
    spare: Receiver<Vec<u8>>,
    home: Sender<Vec<u8>>,
}

impl<R> ChunkStream<R> {
    /// Gives away the buffer, and moves what is unread to a fresh one.
    fn detach(&mut self) -> Vec<u8> {
        let unread = self.block.end..self.filled;
        let rest = unread.len();
        let mut fresh = self.fresh(rest);
        fresh[..rest].copy_from_slice(&self.buffer[unread]);
        self.filled = rest;
        self.block = 0..0;
        self.pinned = false;
        std::mem::replace(&mut self.buffer, fresh)
    }

    /// A buffer for at least `len` bytes, reused if one came back.
    fn fresh(&self, len: usize) -> Vec<u8> {
        let want = len.max(self.size);
        match self.spare.try_recv() {
            Ok(mut buffer) if buffer.capacity() >= want => {
                // Its bytes are overwritten before they are read.
                buffer.resize(buffer.capacity(), 0);
                buffer
            }
            _ => vec![0; want],
        }
    }
}

impl<R: Read> Source for ChunkStream<R> {
    fn take_or_end(&mut self, len: u32) -> Result<bool, ReadError> {
        check_len(len)?;
        let len = len as usize;
        let mut start = self.block.end;
        if self.filled - start < len && self.buffer.len() - start < len {
            if self.pinned {
                self.completed = Some(self.detach());
            } else {
                let rest = self.filled - start;
                if self.buffer.is_empty() {
                    self.buffer = self.fresh(rest);
                }
                self.buffer.copy_within(start..self.filled, 0);
                self.filled = rest;
                self.block = 0..0;
            }
            start = 0;
        }
        while self.filled - start < len {
            if self.filled == self.buffer.len() {
                // Grows with the data that arrives, not to the claimed length.
                let grown = (self.buffer.len() * 2).max(self.size);
                self.buffer.resize(grown, 0);
            }
            match self.source.read(&mut self.buffer[self.filled..]) {
                Ok(0) if self.filled == start => return Ok(false),
                Ok(0) => return Err(ReadError::Truncated),
                Ok(read) => {
                    self.filled += read;
                    self.drained = self.filled < self.buffer.len();
                }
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
