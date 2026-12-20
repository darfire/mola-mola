//! The Mola-mola analysis engine: packets in, protocol events out.
//!
//! This crate performs no I/O. Files, live capture and host applications all
//! feed the same [`Mola`]. Its filter and the events that callbacks are registered
//! for decide how far it looks, and a [`Registry`] holds the dissectors it can use.
//! [`Parallel`] does the same on several threads, with packets from any [`Capture`].

pub mod bench;
mod capture;
mod connection;
mod connections;
pub mod decode;
mod dissect;
mod event;
mod events;
mod filter;
mod hash;
mod id;
mod keys;
mod memory;
mod messages;
mod mola;
mod packet;
mod panics;
mod parallel;
mod plan;
mod reassembly;
mod registry;
mod stats;
mod streams;

pub use capture::{Capture, CaptureRun, CaptureStats, Captured, Packets, Until};
pub use connection::{Connection, Endpoint};
pub use connections::{ConnectionLimits, ConnectionStats};
pub use dissect::{
    Carries, Connections, Direction, DissectError, FieldList, Fragment, FragmentKey, LayerContext,
    Layout, Next, NextProtocol, PacketDissector, Probe, ProbeContext, Probes,
    ReadAs::{self, Guess},
    Require, Resync, Selector, Signal, StreamContext, StreamDissector, StreamProtocol,
};
pub use event::{
    ConnectionEnd, ConnectionId, ConnectionInfo, Discard, DiscardReason, EndReason, Field, Layer,
    Origin, Piece, StreamConflict, StreamData, StreamEnd, StreamGap, StreamOutOfOrder,
    StreamRetransmission, UndissectedReason, Value,
};
pub use events::{
    CONNECTION_END, CONNECTION_PACKET, CONNECTION_START, ConnectionStart, DISCARDED, EventType,
    INNER_DATA, Notice, OnLayer, PACKET, PANICKED, ProtocolEvent, STREAM_CONFLICT, STREAM_DATA,
    STREAM_END, STREAM_GAP, STREAM_OUT_OF_ORDER, STREAM_RETRANSMISSION, STREAM_UNRECOGNIZED,
    UNDISSECTED, Undissected, global,
};
pub use filter::Filter;
pub use id::{EventId, FieldId, Names, ProtocolId};
pub use keys::Keys;
pub use mola::{Builder, Layers, MAX_LAYERS, Mola, PacketEvent};
pub use packet::{LinkType, Packet, Timestamp};
pub use panics::Panicked;
pub use parallel::{FlowKey, KeyBuilder, PacketBlock, Parallel, StackKey, Walk, WorkerPanicked};
pub use plan::BuildError;
pub use reassembly::{ReassemblyLimits, ReassemblyStats};
pub use registry::Registry;
pub use stats::{Metrics, RunStats, Stats};
pub use streams::Segment;
