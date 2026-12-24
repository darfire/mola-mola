//! The Mola-mola analysis engine: packets in, protocol events out. Mola-mola stands
//! for Minimal-Overhead Lazy Analysis, Many Observers Listening Along.
//!
//! This crate performs no I/O. Files, live capture and host applications all
//! feed the same [`Mola`]. Its filter and the events that callbacks are registered
//! for decide how far it looks, and a [`Registry`] holds the dissectors it can use.
//! [`Parallel`] does the same on several threads, with packets from any [`Capture`].
//!
//! Several analyses can share one engine, each a [`Tap`] with its own state,
//! filter and callbacks, while packets are read and dissected once for all of them.
//! A tap that is done with a connection [skips](Connection::skip) it; once every tap
//! that saw it is, the engine stops following it. The same goes for one
//! [stream](Stream::skip) in a connection, such as an HTTP/2 or QUIC stream.

#![doc(
    html_logo_url = "https://raw.githubusercontent.com/darfire/mola-mola/main/assets/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/darfire/mola-mola/main/assets/favicon.png"
)]

pub mod bench;
mod capture;
mod connection;
mod connections;
pub mod decode;
mod dissect;
mod drops;
mod event;
mod events;
mod graph;
mod graph_builder;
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
mod stack;
mod stats;
mod stream_stack;
mod streams;
mod tap;

pub use capture::{Capture, CaptureRun, CaptureStats, Captured, MemoryCapture, Until};
pub use connection::{Connection, Endpoint, Stream};
pub use connections::{ConnectionLimits, ConnectionStats};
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
    CONNECTION_END, CONNECTION_PACKET, CONNECTION_START, ConnectionStart, DISCARDED, EngineEvent,
    EventType, Notice, OnLayer, OnStreamConflict, OnStreamData, OnStreamEnd, OnStreamGap,
    OnStreamOutOfOrder, OnStreamRetransmission, PACKET, PANICKED, ProtocolEvent,
    STREAM_UNRECOGNIZED, UNDISSECTED, Undissected, global,
};
pub use graph::{Graph, NodeId, NodeMut, Test};
pub use graph_builder::{Branch, Ends, GraphBuilder, IntoNode, Node, NodeDissector};
pub use id::{EventId, FieldDef, FieldId, Names, ProtocolId};
pub use keys::{FlowKey, KeyLayerOf, KeyPlace, Keys};
pub use mola::{Builder, Finished, MAX_LAYERS, Mola, PacketEvent, PacketLayers};
pub use packet::{Checksums, LinkType, Packet, Timestamp};
pub use panics::Panicked;
pub use parallel::{
    DistributionKey, KeyBuilder, PacketBlock, Parallel, StackKey, Walk, WorkerPanicked,
};
pub use plan::BuildError;
pub use reassembly::{ReassemblyLimits, ReassemblyStats};
pub use registry::Registry;
pub use stack::{LayerId, PacketLayer, Stack, StackLayer, StreamLayer};
pub use stats::{Metrics, RunStats, Stats};
pub use stream_stack::StackEntry;
pub use streams::Segment;
pub use tap::{MAX_TAPS, OneThread, PerWorker, Tap, TapHandle, Threads};
