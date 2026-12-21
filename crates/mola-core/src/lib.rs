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
mod context;
pub mod decode;
mod dissect;
mod event;
mod events;
mod hash;
mod id;
mod keys;
mod memory;
mod messages;
mod mola;
mod packet;
mod panics;
mod parallel;
mod path;
mod plan;
mod reassembly;
mod registry;
mod stack;
mod stats;
mod streams;

pub use capture::{Capture, CaptureRun, CaptureStats, Captured, Packets, Until};
pub use connection::{Connection, Endpoint};
pub use connections::{ConnectionLimits, ConnectionStats};
pub use context::{Context, ContextHandle, MAX_CONTEXTS};
pub use dissect::{
    Carries, Connections, Direction, DissectError, FieldList, Form, Fragment, FragmentKey,
    LayerContext, Layout, Next, NextProtocol, PacketDissector, Probe, ProbeContext, Probes,
    ReadAs::{self, Guess},
    Require, Rest, Resync, Selector, Signal, StreamContext, StreamDissector, StreamProtocol,
};
pub use event::{
    ConnectionEnd, ConnectionId, ConnectionInfo, Discard, DiscardReason, EndReason, Field, Layer,
    Origin, Piece, StreamConflict, StreamData, StreamEnd, StreamGap, StreamOutOfOrder,
    StreamRetransmission, UndissectedReason, Value,
};
pub use events::{
    CONNECTION_END, CONNECTION_PACKET, CONNECTION_START, ConnectionStart, Ctx, DISCARDED,
    EventType, Notice, OnLayer, OnStreamConflict, OnStreamData, OnStreamEnd, OnStreamGap,
    OnStreamOutOfOrder, OnStreamRetransmission, PACKET, PANICKED, ProtocolEvent,
    STREAM_UNRECOGNIZED, UNDISSECTED, Undissected, global,
};
pub use id::{EventId, FieldDef, FieldId, Names, ProtocolId};
pub use keys::Keys;
pub use mola::{Builder, Layers, MAX_LAYERS, Mola, PacketEvent};
pub use packet::{Checksums, LinkType, Packet, Timestamp};
pub use panics::Panicked;
pub use parallel::{FlowKey, KeyBuilder, PacketBlock, Parallel, StackKey, Walk, WorkerPanicked};
pub use path::{Path, PathEntry};
pub use plan::BuildError;
pub use reassembly::{ReassemblyLimits, ReassemblyStats};
pub use registry::Registry;
pub use stack::{Choice, Stack, Step, Test};
pub use stats::{Metrics, RunStats, Stats};
pub use streams::Segment;
