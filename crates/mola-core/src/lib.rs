//! The Mola-mola analysis engine: packets in, protocol events out.
//!
//! This crate performs no I/O. Files, live capture and host applications all
//! feed the same [`Engine`]. [`Depth`] decides how far it looks, and a
//! [`Registry`] holds the dissectors it can use.

pub mod bench;
mod connections;
pub mod decode;
mod depth;
mod dissect;
mod engine;
mod event;
mod events;
mod hash;
mod id;
mod keys;
mod mola;
mod packet;
mod parallel;
mod plan;
mod reassembly;
mod registry;
mod streams;

pub use connections::{ConnectionLimits, ConnectionStats};
pub use depth::{Depth, Filter, Level, Settings};
pub use dissect::{
    Carries, Connections, Direction, DissectError, FieldList, Fragment, FragmentKey, LayerContext,
    Layout, Next, NextProtocol, PacketDissector, Probe, ProbeContext, Probes, Require, Resync,
    Selector, Signal, StreamDissector, StreamProtocol,
};
pub use engine::{Engine, MAX_LAYERS};
pub use event::{
    ConnectionEnd, ConnectionId, ConnectionInfo, Discard, DiscardReason, EndReason, Event,
    EventKind, Field, Layer, Origin, Piece, StreamData, StreamEnd, StreamGap, UndissectedReason,
    Value,
};
pub use events::{
    CONNECTION_END, CONNECTION_PACKET, CONNECTION_START, ConnectionStart, DISCARDED, EventType,
    Notice, OnLayer, PACKET, ProtocolEvent, STREAM_DATA, STREAM_END, STREAM_GAP, UNDISSECTED,
    Undissected, global,
};
pub use id::{EventId, FieldId, ProtocolId};
pub use keys::Keys;
pub use mola::{Builder, Layers, Mola, PacketEvent};
pub use packet::{LinkType, Packet, Timestamp};
pub use parallel::{
    FlowKey, KeyBuilder, PacketBlock, Parallel, Sink, StackKey, Walk, WorkerPanicked,
};
pub use plan::BuildError;
pub use reassembly::{ReassemblyLimits, ReassemblyStats};
pub use registry::Registry;
pub use streams::Segment;
