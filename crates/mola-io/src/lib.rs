//! Packet sources that feed `mola-core`: capture files and live interfaces.
//!
//! Both readers take pcap and pcapng. [`CaptureReader`] streams from a file or
//! any other source. [`CaptureSlice`] reads a capture already in memory, such as
//! a memory-mapped file, without copying it. Live capture is still to come.

mod error;
mod pcap;
mod pcapng;
mod reader;
mod source;

pub use error::ReadError;
pub use reader::{CaptureReader, CaptureSlice};
