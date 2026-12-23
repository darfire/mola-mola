//! Packet sources that feed `mola-core`, from pcap and pcapng captures.
//!
//! - [`ChunkReader`] reads a file, or a pipe from another program, in chunks that
//!   several threads can share.
//! - [`CaptureSlice`] reads a capture already in memory, such as a memory-mapped
//!   file, without copying it.
//! - [`CaptureReader`] hands out one packet at a time, with little memory.
//!
//! The first two are a [`Capture`](mola_core::Capture), the interface that any other
//! source can have too. `mola-afpacket` has one for live traffic on Linux. [`Background`] is for those that may have to wait.

#![doc(
    html_logo_url = "https://raw.githubusercontent.com/darfire/mola-mola/main/assets/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/darfire/mola-mola/main/assets/favicon.png"
)]

mod background;
mod chunk;
mod error;
mod pcap;
mod pcapng;
mod reader;
mod source;

pub use background::Background;
pub use chunk::{CHUNK_SIZE, Chunk, ChunkReader};
pub use error::ReadError;
pub use reader::{CaptureReader, CaptureSlice};
