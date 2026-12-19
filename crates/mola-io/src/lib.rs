//! Packet sources that feed `mola-core`: capture files and live interfaces.
//!
//! All readers take pcap and pcapng. [`CaptureReader`] streams from a file or
//! any other source. [`CaptureSlice`] reads a capture already in memory, such as
//! a memory-mapped file, without copying it. [`ChunkReader`] streams in chunks
//! that other threads can share. Live capture is still to come.

mod chunk;
mod error;
mod pcap;
mod pcapng;
mod reader;
mod source;

pub use chunk::{CHUNK_SIZE, Chunk, ChunkReader};
pub use error::ReadError;
pub use reader::{CaptureReader, CaptureSlice};
