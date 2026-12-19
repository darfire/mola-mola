//! The Mola-mola analysis engine: packets in, protocol events out.
//!
//! This crate performs no I/O. Files, live capture and host applications all
//! feed the same [`Engine`]. [`Depth`] decides how far it looks, and a
//! [`Registry`] holds the dissectors it can use.

pub mod bench;
pub mod decode;
mod depth;
mod dissect;
mod engine;
mod event;
mod hash;
mod id;
mod keys;
mod packet;
mod registry;

pub use depth::{Depth, Filter, Level, Settings};
pub use dissect::{
    Direction, DissectError, FieldList, LayerContext, Next, PacketDissector, Probe, ProbeContext,
    Resync, Selector, StreamDissector, StreamProtocol,
};
pub use engine::{Engine, MAX_LAYERS};
pub use event::{Event, EventKind, Field, Layer, UndissectedReason, Value};
pub use id::{FieldId, ProtocolId};
pub use keys::Keys;
pub use packet::{LinkType, Packet, Timestamp};
pub use registry::Registry;
