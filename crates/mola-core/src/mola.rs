//! The application's way in: a filter, and callbacks on events. Together they
//! decide how much work each packet takes.

use std::borrow::Cow;
use std::fmt;
use std::marker::PhantomData;
use std::ops::Range;
use std::sync::Arc;

use crate::StackEntry;
use crate::capture::{Pulled, pull};
use crate::connection::{Connection, Link};
use crate::connections::{Id, Out, Seen, Tracker, connection_key};
use crate::drops::{At, Drops, LayersPlace, Rule, StreamsPlace};
use crate::event::FieldSource;
use crate::events::{
    Asking, Asks, At as WaitsAt, Callbacks, ConnectionStart, Kind, ProtocolEvent, Slot, States,
    UNPLACED as UNPLACED_GRAPH, bit,
};
use crate::graph::{Matching, OnPath};
use crate::graph_builder::NodeDissector;
use crate::keys::Key;
use crate::keys::{FlowKey, KeyOrigin};
use crate::keys::{StreamPick, StreamStep};
use crate::memory::{Memory, Shares};
use crate::messages::{Message, Protocols, Told, Wanted};
use crate::panics;
use crate::plan::{Needs, Plan};
use crate::reassembly::{Arrival, Reassembler};
use crate::registry::Entry;
use crate::stream_stack::StreamStack;
use crate::streams::StreamOut;
use crate::tap::Source as Initial;
use crate::tap::{PerWorker, Threads};
use crate::{
    BuildError, Capture, ConnectionId, ConnectionLimits, ConnectionStats, Connections, Direction,
    Discard, DissectError, DistributionKey, EventId, FieldId, Fragment, Graph, Keys, Layer,
    LayerContext, Next, Notice, Origin, Packet, PacketBlock, Parallel, Piece, ProbeContext,
    ProtocolId, ReadAs, ReassemblyLimits, ReassemblyStats, Registry, Segment, Selector, Signal,
    Stats, StreamConflict, StreamData, StreamEnd, StreamGap, StreamOutOfOrder,
    StreamRetransmission, Tap, TapHandle, Timestamp, Undissected, UndissectedReason, Value,
};

/// What the state accessors say when a tap's state is gone.
pub(crate) const TAKEN: &str = "the tap's state was taken";
/// What they say when a handle is of another engine.
pub(crate) const OTHER: &str = "the handle is of another engine";

/// The most layers analyzed in one packet, reassembled payloads included, which
/// bounds the work that nested tunnels can cause.
pub const MAX_LAYERS: usize = 32;

/// Analyzes packets, and calls back on events: those of its [taps](Tap), each an
/// analysis with a state of its own.
///
/// ```
/// # use mola_core::*;
/// # fn example(registry: Registry, packets: &[Packet<'_>]) -> Result<(), BuildError> {
/// let sizes = Tap::new(0usize).on(PACKET, |bytes, event| *bytes += event.packet.data.len());
/// let (builder, bytes) = Mola::new(registry).tap(sizes);
/// let mut mola = builder.build()?;
/// for packet in packets {
///     mola.process(packet);
/// }
/// println!("{} bytes", mola.finish().take(bytes));
/// # Ok(())
/// # }
/// ```
///
/// Does only the work that the taps' graphs and registered events need. For
/// example, streams are put back in order only if a stream event is registered.
///
/// Callbacks run inside [`process`](Self::process), on its thread. To use several
/// threads, see [`Builder::parallel`].
pub struct Mola {
    setup: Setup<()>,
    live: Live<()>,
}

/// What stays the same during a run. Workers share it.
pub(crate) struct Setup<S> {
    pub registry: Registry,
    pub plan: Plan,
    callbacks: Callbacks<S>,
    /// Which of the layer callbacks are for each registered protocol.
    layer_callbacks: Box<[Vec<usize>]>,
    /// The events wanted from each registered protocol.
    wanted: Box<[Vec<EventId>]>,
    stream_protocols: Protocols,
    /// Whether panics in callbacks and dissectors are caught.
    pub catches: bool,
    pub fragment_limits: ReassemblyLimits,
    connection_limits: ConnectionLimits,
    /// The limit for everything, if there is one.
    memory: Option<usize>,
    /// What each tap starts with, for workers.
    initial: Vec<Initial>,
    filters: Filters,
    zones: Zones,
    /// The graphs of graph taps, to tell which nodes take which layers.
    nodes: Vec<Graph>,
    /// The events that open what follows a layer that nodes follow.
    openers: Vec<EventId>,
    /// The stream protocols of the registry, in its order.
    stream_ids: Vec<ProtocolId>,
}

/// Says where the callbacks on graphs wait: which of `graphs` is theirs, by owner, and
/// that each callback on a node is for an event of the node's protocol.
fn place_callbacks<S>(
    callbacks: &mut Callbacks<S>,
    (graphs, index_of): (&[Graph], &[(Option<usize>, usize)]),
    registry: &Registry,
) -> Result<(), BuildError> {
    let mut failed = None;
    let carries = |protocol: ProtocolId| {
        let entries = registry.entries().iter();
        entries
            .filter(|entry| entry.protocol == protocol)
            .any(|entry| entry.connection.is_some())
    };
    callbacks.visit(&mut |kind, owner, at| {
        let graph = index_of
            .iter()
            .find(|(of, _)| *of == owner)
            .map(|(_, index)| *index);
        match (*at, graph) {
            (WaitsAt::Graph(UNPLACED_GRAPH), Some(graph)) if !matches!(kind, Kind::Whole) => {
                *at = WaitsAt::Graph(graph);
            }
            (WaitsAt::Graph(UNPLACED_GRAPH), _) => *at = WaitsAt::Anywhere,
            (WaitsAt::Node(UNPLACED_GRAPH, node), Some(graph)) => {
                let protocol = graphs[graph].protocol_of(node);
                let fits = protocol.is_some_and(|protocol| match kind {
                    Kind::Layer(of) | Kind::Stream(of) => of == protocol,
                    Kind::Event(event) => event.protocol() == protocol,
                    Kind::Connection => carries(protocol),
                    Kind::Whole => false,
                });
                if let (false, Some(protocol)) = (fits, protocol) {
                    failed.get_or_insert(BuildError::NotAtNode(protocol));
                }
                *at = WaitsAt::Node(graph, node);
            }
            _ => {}
        }
    });
    failed.map_or(Ok(()), Err)
}

/// What tells connections apart beyond their endpoints.
struct Zones {
    /// Those of [`Builder::connection_zone`], and their labels.
    graphs: Vec<Graph>,
    labels: Vec<Vec<&'static str>>,
    /// Whether any protocol declares zones.
    declared: bool,
}

/// Which taps have a filter, and where its graphs are among the plan's.
#[derive(Default)]
struct Filters {
    /// The bits of taps with callbacks and no filter.
    open: u64,
    /// The bits of those with a filter.
    filtered: u64,
    /// The graphs of each, and its bit.
    groups: Box<[(Range<usize>, u64)]>,
}

/// What changes with each packet. Each worker has its own.
pub(crate) struct Live<S> {
    state: States<S>,
    reassembler: Reassembler,
    tracker: Tracker,
    /// Flows that taps dropped.
    drops: Drops,
    /// Scratch space, kept to avoid allocating per packet.
    steps: Vec<Step>,
    /// The layers that the labels of each tap's filter name in this packet.
    marks: Vec<Mark>,
    /// What the events of those steps are about, within their layer.
    events: Vec<(EventId, Range<usize>)>,
    selectors: Vec<Selector>,
    keys: Vec<Vec<Key<'static>>>,
    /// How far the filter's graphs got in the packet.
    matching: Matching,
    /// How far the graphs of zones got.
    zones: Matching,
    /// How far the graphs of graph taps got.
    nodes: Matching,
    /// For events that no packet caused, such as timeouts.
    last_packet: u64,
    packets: u64,
    bytes: u64,
    /// By protocol, as in the registry.
    errors: Box<[u64]>,
    bad_checksums: u64,
    panics: u64,
}

/// Sets up a [`Mola`]. `T` says whether it can have workers: [`PerWorker`] until a tap
/// with a single state is added, which makes it [`OneThread`](crate::OneThread), and
/// [`parallel`](Builder::parallel) is only there for the former.
///
/// ```compile_fail
/// # use mola_core::*;
/// # fn example(registry: Registry, keys: Vec<DistributionKey>) {
/// let (builder, _) = Mola::new(registry).tap(Tap::new(0u64));
/// builder.parallel(2, keys);
/// # }
/// ```
pub struct Builder<T = PerWorker> {
    registry: Registry,
    callbacks: Callbacks<()>,
    taps: Vec<Initial>,
    tap_filters: Vec<Option<Vec<Graph>>>,
    stop_after: Vec<ProtocolId>,
    defragment: bool,
    verify: bool,
    fragment_limits: ReassemblyLimits,
    connection_limits: ConnectionLimits,
    memory: Option<usize>,
    zones: Vec<(Graph, Vec<&'static str>)>,
    /// The graphs of taps.
    tap_graphs: Vec<Option<Graph>>,
    /// The dissectors that the nodes of taps' graphs brought.
    dissectors: Vec<NodeDissector>,
    threads: PhantomData<T>,
}

impl Mola {
    /// Starts setting one up, with the protocols in `registry`.
    #[allow(clippy::new_ret_no_self)] // Where everyone looks first.
    pub fn new(registry: Registry) -> Builder {
        Builder {
            registry,
            callbacks: Callbacks::default(),
            taps: Vec::new(),
            tap_filters: Vec::new(),
            stop_after: Vec::new(),
            defragment: false,
            verify: false,
            fragment_limits: ReassemblyLimits::default(),
            connection_limits: ConnectionLimits::default(),
            memory: None,
            zones: Vec::new(),
            tap_graphs: Vec::new(),
            dissectors: Vec::new(),
            threads: PhantomData,
        }
    }
}

impl Builder<PerWorker> {
    /// Finishes the setup for a run on this many worker threads. They share the
    /// callbacks, and each has a state of its own, and a copy of each
    /// [tap](crate::Tap)'s; [`Parallel::take`] gives those back.
    ///
    /// `keys` say which packets belong together, and so go to the same worker: the
    /// first key that fits a packet counts. Packets that fit none go to any
    /// worker. At least one key is needed; there is no default, as which layers a
    /// capture has, and what should stay together, is the application's to say. See
    /// [`DistributionKey`], and [stack keys](DistributionKey::stack) for the fastest.
    ///
    /// # Panics
    ///
    /// If a [stack key](crate::DistributionKey::stack) does not work with the registered
    /// protocols; the message says why.
    pub fn parallel(
        self,
        workers: usize,
        keys: impl IntoIterator<Item = DistributionKey>,
    ) -> Result<Parallel, BuildError> {
        Parallel::new(self.setup()?, workers, keys.into_iter().collect())
    }
}

impl<T> Builder<T> {
    /// Says what tells connections apart on the paths of `graph`, beyond their own
    /// endpoints and those of the nearest layer below, such as TCP's ports and IP's
    /// addresses: the [keys](crate::PacketDissector::keys) of the layers with these
    /// labels, whole. Pairs of endpoints, such as the outer addresses of a tunnel, are
    /// taken in one order, so both directions still agree.
    ///
    /// It counts for a connection whose layer is where the graph's path ends; the first
    /// graph that fits counts. Elsewhere, connections are told apart by the
    /// [zones](crate::PacketDissector::zones) of the layers below: VLAN IDs and VXLAN
    /// VNIs, so that the same addresses in two networks are two connections. With no
    /// labels, only the endpoints count, as for captures of several links, where each
    /// direction can come with another VLAN.
    ///
    /// Outer addresses split a connection whose directions take different tunnel ends,
    /// as with equal-cost paths or anycast ends: name them only where the same inner
    /// addresses are in tunnels that nothing else tells apart, as with IP in IP.
    ///
    /// Zones are the engine's, not a tap's: every tap sees the same connections.
    ///
    /// ```
    /// use mola_core::{Graph, Mola, ProtocolId};
    /// # fn example(registry: mola_core::Registry, [ipv4, tcp]: [ProtocolId; 2]) {
    /// // TCP in IP in IP: the outer addresses too.
    /// let graph = Graph::build(|g| {
    ///     g.start(ipv4).label("outer").then(ipv4).then(tcp);
    /// });
    /// let builder = Mola::new(registry).connection_zone(&graph, ["outer"]);
    /// # }
    /// ```
    pub fn connection_zone(
        mut self,
        graph: &Graph,
        labels: impl IntoIterator<Item = &'static str>,
    ) -> Self {
        self.zones
            .push((graph.clone(), labels.into_iter().collect()));
        self
    }

    /// Adds a tap: an analysis of the packets, with a state of its own. The handle
    /// gives that state back, from the engine that this builds. A tap with a single
    /// state makes this a builder for [one thread](crate::OneThread).
    #[allow(clippy::type_complexity)] // Says what it is.
    pub fn tap<C: Send + 'static, K: Threads>(
        mut self,
        tap: Tap<C, K>,
    ) -> (Builder<K::With<T>>, TapHandle<C>) {
        let index = self.taps.len();
        let (initial, (graphs, graph), callbacks, dissectors) = tap.into_parts();
        self.dissectors.extend(dissectors);
        self.taps.push(initial);
        self.tap_filters.push(graphs);
        self.tap_graphs.push(graph);
        self.callbacks.add(callbacks, index);
        let builder = Builder {
            registry: self.registry,
            callbacks: self.callbacks,
            taps: self.taps,
            tap_filters: self.tap_filters,
            stop_after: self.stop_after,
            defragment: self.defragment,
            verify: self.verify,
            fragment_limits: self.fragment_limits,
            connection_limits: self.connection_limits,
            memory: self.memory,
            zones: self.zones,
            tap_graphs: self.tap_graphs,
            dissectors: self.dissectors,
            threads: PhantomData,
        };
        (builder, TapHandle::new(index))
    }

    /// Leaves alone what these protocols carry, in every packet. Neither the filter
    /// nor any event sees it, and it is not reported as
    /// [`UNDISSECTED`](crate::UNDISSECTED) either. Streams are still followed.
    pub fn stop_after(mut self, protocols: impl IntoIterator<Item = ProtocolId>) -> Self {
        self.stop_after.extend(protocols);
        self
    }

    /// Makes [`PACKET`](crate::PACKET) callbacks see the layers of fragmented
    /// payloads, in the packet that completes them. This takes looking for
    /// fragments in every packet. Other events need no such request.
    pub fn defragment(mut self) -> Self {
        self.defragment = true;
        self
    }

    /// Leaves out what the receiver ignores since its checksum is wrong: IPv4 headers, TCP
    /// segments, UDP datagrams, and ICMP messages, with all that is inside. They are no part
    /// of connections, streams and fragmented payloads.
    ///
    /// Without it, somebody can send data that only an analyzer takes for real, with a wrong
    /// checksum. The data that the receiver gets then comes second, and is ignored here.
    ///
    /// The packet itself still causes events. The layer has the error
    /// [`BadChecksum`](crate::DissectError::BadChecksum), and [`Stats::bad_checksums`]
    /// counts it. Whatever cannot be checked is let through, such as what the capture
    /// cut short. In files, this includes segments that look as if the capturing machine sent
    /// them, which can be forged. To rule that out for a capture made elsewhere, set
    /// [`Packet::checksums`] to [`Final`](crate::Checksums::Final).
    ///
    /// This takes reading all of every TCP, UDP and ICMP packet that is looked into.
    pub fn verify_checksums(mut self) -> Self {
        self.verify = true;
        self
    }

    /// Sets how much may be held while putting fragmented payloads back together.
    pub fn fragment_limits(mut self, limits: ReassemblyLimits) -> Self {
        self.fragment_limits = limits;
        self
    }

    /// Sets how many connections to keep track of, and how much may be held for
    /// their streams.
    pub fn connection_limits(mut self, limits: ConnectionLimits) -> Self {
        self.connection_limits = limits;
        self
    }

    /// Sets one limit, in bytes, for everything that is held for later: connections,
    /// early stream data, unfinished messages, and fragments. Workers get equal
    /// shares.
    ///
    /// Takes the place of [`ConnectionLimits::connections`],
    /// [`ConnectionLimits::stream_memory`] and [`ReassemblyLimits::memory`]. The
    /// other limits still apply, such as how much one direction of a stream may
    /// hold. Connections get up to half of it, and whatever needs room first gets
    /// the rest. When it is full, the oldest connections or fragments go, and holes
    /// in streams are given up, all of which events and
    /// [metrics](crate::Metrics) tell.
    ///
    /// Not included: the states of taps, packets on their way to workers,
    /// what a [`Capture`](crate::Capture) holds, and whatever a [stream
    /// dissector](crate::StreamDissector) keeps for itself beyond half a kilobyte.
    /// Less than a megabyte for each worker makes little sense.
    pub fn memory(mut self, bytes: usize) -> Self {
        self.memory = Some(bytes);
        self
    }

    /// Finishes the setup. Each [tap](crate::Tap) starts with its state, which
    /// [`Mola::state_of`] shows and [`Finished::take`] gives back.
    pub fn build(self) -> Result<Mola, BuildError> {
        let mut setup = self.setup()?;
        let taps = setup.initial.drain(..).map(|c| Some(c.into_state()));
        let state = States::new((), taps.collect());
        let live = Live::new(&setup, state, 0, 1);
        Ok(Mola { setup, live })
    }

    fn setup(mut self) -> Result<Setup<()>, BuildError> {
        if self.taps.len() > crate::MAX_TAPS {
            return Err(BuildError::TooManyTaps);
        }
        // Nodes parse with their own dissectors: one kind for each protocol, for now.
        let mut kinds: Vec<(ProtocolId, std::any::TypeId)> = Vec::new();
        for node in &self.dissectors {
            let protocol = node.dissector.protocol();
            match kinds.iter().find(|(p, _)| *p == protocol) {
                Some((_, kind)) if *kind != node.kind => {
                    return Err(BuildError::TwoDissectors(protocol));
                }
                Some(_) => {}
                None => {
                    kinds.push((protocol, node.kind));
                    self.registry.use_dissector(&node.dissector)?;
                }
            }
        }
        let mut callbacks = self.callbacks;
        let catches = !callbacks.panicked.is_empty();
        if catches {
            callbacks.catch_panics();
            self.registry = self.registry.caught();
        }
        let (streams, inner) = streams_of(&self.registry, &callbacks)?;
        let unrecognized = !callbacks.stream_unrecognized.is_empty();
        let owners = std::iter::once((None, None));
        let owners = owners.chain(
            self.tap_graphs
                .into_iter()
                .enumerate()
                .map(|(i, g)| (Some(i), g)),
        );
        let mut nodes = Vec::new();
        let mut index_of = Vec::new();
        for (owner, graph) in owners {
            if let Some(graph) = graph {
                crate::plan::check(&graph, &self.registry)?;
                index_of.push((owner, nodes.len()));
                nodes.push(graph);
            }
        }
        // Where nodes follow one, what opens what follows is wanted.
        let mut openers: Vec<EventId> = Vec::new();
        for protocol in nodes.iter().flat_map(Graph::going_on) {
            let streams = self.registry.streams().iter();
            let streams = streams.filter(|stream| stream.protocol() == protocol);
            openers.extend(streams.flat_map(|stream| stream.opening_events()));
        }
        openers.dedup();
        let events = callbacks.protocol.iter().map(|(id, _)| *id);
        let events: Vec<_> = events.chain(openers.iter().copied()).collect();
        let needs = Needs {
            layers: callbacks.layer.iter().map(|(p, _)| *p).collect(),
            events,
            connections: !callbacks.connection_start.is_empty()
                || !callbacks.connection_packet.is_empty()
                || !callbacks.connection_end.is_empty(),
            streams,
            inner,
            unrecognized,
            stop: self.stop_after,
            all: self.defragment
                || !callbacks.undissected.is_empty()
                || !callbacks.discarded.is_empty(),
            verify: self.verify,
        };
        // Taps without callbacks do not count, nor do their filters, which are
        // still checked.
        let present = callbacks.bits();
        let filters = std::iter::once((None, None));
        let filters = filters.chain(
            self.tap_filters
                .into_iter()
                .enumerate()
                .map(|(i, f)| (Some(i), f)),
        );
        let (mut graphs, mut groups, mut open, mut filtered) = (Vec::new(), Vec::new(), 0, 0);
        for (tap, filter) in filters {
            let bit = bit(tap);
            match filter {
                _ if present & bit == 0 => {
                    let mut graphs = filter.iter().flatten();
                    graphs.try_for_each(|graph| crate::plan::check(graph, &self.registry))?;
                }
                None => open |= bit,
                Some(filter) => {
                    let start = graphs.len();
                    graphs.extend(filter);
                    groups.push((start..graphs.len(), bit));
                    filtered |= bit;
                }
            }
        }
        let filter = (filtered != 0).then_some(&graphs[..]);
        let plan = Plan::new(&self.registry, filter, &needs)?;
        for (graph, labels) in &self.zones {
            crate::plan::check(graph, &self.registry)?;
            if let Some(label) = labels.iter().find(|label| !graph.has_label(label)) {
                return Err(BuildError::NoSuchLabel(label));
            }
        }
        place_callbacks(&mut callbacks, (&nodes, &index_of), &self.registry)?;
        let (zone_graphs, zone_labels) = self.zones.into_iter().unzip();
        let zones = Zones {
            graphs: zone_graphs,
            labels: zone_labels,
            declared: self
                .registry
                .entries()
                .iter()
                .any(|entry| !entry.zones.is_empty()),
        };
        let filters = Filters {
            open,
            filtered,
            groups: groups.into(),
        };
        let layer_callbacks = self
            .registry
            .entries()
            .iter()
            .map(|entry| {
                let of_entry =
                    |(i, (p, _)): (usize, &(ProtocolId, _))| (*p == entry.protocol).then_some(i);
                callbacks
                    .layer
                    .iter()
                    .enumerate()
                    .filter_map(of_entry)
                    .collect()
            })
            .collect();
        let wanted = self
            .registry
            .entries()
            .iter()
            .map(|entry| {
                let is_wanted = |id: &EventId| needs.events.contains(id);
                entry.events.iter().copied().filter(is_wanted).collect()
            })
            .collect();
        let stream_protocols = self.registry.streams().iter().map(|dissector| {
            let declared = dissector.events().iter().copied();
            let wanted = declared.filter(|id| needs.events.contains(id));
            let events: Vec<_> = wanted.collect();
            let inner = needs.inner.contains(&dissector.protocol());
            Wanted {
                follow: !events.is_empty() || inner,
                inner,
                protocol: Arc::clone(dissector),
                events,
            }
        });
        let stream_ids = self
            .registry
            .streams()
            .iter()
            .map(|s| s.protocol())
            .collect();
        Ok(Setup {
            stream_protocols: Protocols::new(
                stream_protocols.collect(),
                needs.streams,
                unrecognized,
            ),
            registry: self.registry,
            plan,
            callbacks,
            layer_callbacks,
            wanted,
            catches,
            fragment_limits: self.fragment_limits,
            connection_limits: self.connection_limits,
            memory: self.memory,
            zones,
            nodes,
            openers,
            stream_ids,
            initial: self.taps,
            filters,
        })
    }
}

/// Which protocols the registered stream events are of: those whose connections carry
/// streams, and those that make some from what they carry.
fn streams_of<S>(
    registry: &Registry,
    callbacks: &Callbacks<S>,
) -> Result<(Vec<ProtocolId>, Vec<ProtocolId>), BuildError> {
    fn of<C>(list: &[(ProtocolId, C)]) -> impl Iterator<Item = ProtocolId> {
        list.iter().map(|(protocol, _)| *protocol)
    }
    // What is made from other streams has no such events.
    let transport = of(&callbacks.stream_gap)
        .chain(of(&callbacks.stream_end))
        .chain(of(&callbacks.stream_retransmission))
        .chain(of(&callbacks.stream_out_of_order))
        .chain(of(&callbacks.stream_conflict))
        .map(|protocol| (protocol, false));
    let data = of(&callbacks.stream_data).map(|protocol| (protocol, true));
    let (mut streams, mut inner) = (Vec::new(), Vec::new());
    for (protocol, can_be_inner) in data.chain(transport) {
        let mut entries = registry.entries().iter().filter(|e| e.protocol == protocol);
        let mut makers = registry
            .streams()
            .iter()
            .filter(|s| s.protocol() == protocol);
        let carries = entries
            .clone()
            .any(|e| e.connection.is_some_and(|c| c.streams));
        let makes = can_be_inner && makers.clone().any(|s| s.has_inner());
        if carries {
            streams.push(protocol);
        }
        if makes {
            inner.push(protocol);
        }
        if !carries && !makes {
            return Err(match entries.next().is_some() || makers.next().is_some() {
                true => BuildError::NoStreams(protocol),
                false => BuildError::UnknownProtocol(protocol),
            });
        }
    }
    Ok((streams, inner))
}

impl Mola {
    /// Analyzes one packet, and calls back on what happens.
    ///
    /// Copies no packet data, except fragments and early stream data, and
    /// allocates nothing once its buffers fit the traffic.
    pub fn process(&mut self, packet: &Packet<'_>) {
        self.live.process(&self.setup, packet);
    }

    /// Lets time pass without a packet, so that timeouts still happen on a quiet
    /// link. Events it causes carry the number of the last packet.
    pub fn tick(&mut self, now: Timestamp) {
        self.live.tick(&self.setup, now);
    }

    /// Analyzes the packets of `capture`, until it ends or fails: a file, a live
    /// interface, or packets already in memory, as [`MemoryCapture`](crate::MemoryCapture).
    /// Returns the error that ended it, if any. [`finish`](Self::finish) still ends
    /// the run, so that more captures can come first.
    ///
    /// Timeouts are noticed on a quiet link too, if the capture keeps its
    /// deadlines: time then goes on from the last packet's.
    ///
    /// ```
    /// # use mola_core::*;
    /// # fn example(registry: Registry, packets: Vec<Packet<'_>>) -> Result<(), BuildError> {
    /// let (builder, count) = Mola::new(registry).tap(Tap::new(0u64).on(PACKET, |count, _| *count += 1));
    /// let mut mola = builder.build()?;
    /// let Ok(()) = mola.run(&mut MemoryCapture::new(packets));
    /// println!("{} packets", mola.finish().take(count));
    /// # Ok(())
    /// # }
    /// ```
    pub fn run<C: Capture>(&mut self, capture: &mut C) -> Result<(), C::Error> {
        let error = pull(
            capture,
            |_| {},
            |step| {
                match step {
                    Pulled::Block(block) => {
                        for index in 0..block.len() {
                            self.live.process(&self.setup, &block.packet(index));
                        }
                    }
                    Pulled::Time(now) => self.live.tick(&self.setup, now),
                }
                true
            },
        );
        error.map_or(Ok(()), Err)
    }

    /// Ends the run. Connections still open end as
    /// [`Unfinished`](crate::EndReason::Unfinished). Gives back the states of the taps.
    pub fn finish(mut self) -> Finished {
        self.live.end(&self.setup);
        let ((), taps) = self.live.into_states();
        Finished { taps }
    }

    /// The state of a tap.
    ///
    /// # Panics
    ///
    /// If it was [taken](Self::take), or the handle is of another engine.
    pub fn state_of<C: 'static>(&self, tap: TapHandle<C>) -> &C {
        let slot = self.live.state.taps.get(tap.index);
        let state = slot.and_then(Option::as_ref).expect(TAKEN);
        state.downcast_ref().expect(OTHER)
    }

    /// The state of a tap, for changing it between packets.
    ///
    /// # Panics
    ///
    /// As [`state_of`](Self::state_of).
    pub fn state_of_mut<C: 'static>(&mut self, tap: TapHandle<C>) -> &mut C {
        let slot = self.live.state.taps.get_mut(tap.index);
        let state = slot.and_then(Option::as_mut).expect(TAKEN);
        state.downcast_mut().expect(OTHER)
    }

    /// Takes the state of a tap, which ends it: its callbacks are not called
    /// any more.
    ///
    /// # Panics
    ///
    /// As [`state_of`](Self::state_of).
    pub fn take<C: 'static>(&mut self, tap: TapHandle<C>) -> C {
        let slot = self.live.state.taps.get_mut(tap.index);
        let state = slot.and_then(Option::take).expect(TAKEN);
        match state.downcast() {
            Ok(state) => *state,
            Err(state) => {
                // Back as it was.
                self.live.state.taps[tap.index] = Some(state);
                panic!("{OTHER}");
            }
        }
    }

    /// Everything counted so far. Takes longer than looking at one part, such as
    /// [`connection_stats`](Self::connection_stats).
    pub fn stats(&self) -> Stats {
        let mut stats = Stats::default();
        self.live.stats(&self.setup, &mut stats);
        stats
    }

    /// What connection tracking has done so far. All zero if no event needs it.
    pub fn connection_stats(&self) -> ConnectionStats {
        self.live.connection_stats()
    }

    /// What putting fragments together has done so far. All zero if neither the
    /// filter nor an event needs it.
    pub fn fragment_stats(&self) -> ReassemblyStats {
        self.live.reassembler.stats()
    }
}

/// The states of the taps at the end of a run; see [`Mola::finish`].
pub struct Finished {
    taps: Vec<Slot>,
}

impl Finished {
    /// Takes the state of a tap.
    ///
    /// # Panics
    ///
    /// If it was taken already, or the handle is of another engine.
    pub fn take<C: 'static>(&mut self, tap: TapHandle<C>) -> C {
        let slot = self.taps.get_mut(tap.index);
        let state = slot.and_then(Option::take).expect(TAKEN);
        *state.downcast().expect(OTHER)
    }
}

impl fmt::Debug for Finished {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Finished").finish_non_exhaustive()
    }
}

impl<S> Setup<S> {
    /// How the limit for everything is shared out, if there is one.
    pub fn shares(&self, workers: usize) -> Option<Shares> {
        let mut entries = 0..self.registry.entries().len();
        let tracks = entries.any(|i| self.plan.track[i]);
        let cost: Option<fn(usize) -> usize> = tracks.then_some(Tracker::cost);
        Some(Shares::new(self.memory?, workers, cost))
    }
}

impl<S> Setup<S> {
    /// What each tap starts with.
    pub fn initial(&self) -> &[Initial] {
        &self.initial
    }

    /// The graphs of all filters, if every tap with callbacks has one.
    pub fn union(&self) -> Option<&[Graph]> {
        let filters = &self.filters;
        (filters.open == 0 && filters.filtered != 0).then(|| self.plan.graphs())
    }
}

impl<S> Live<S> {
    /// The state, and those of the taps.
    pub fn into_states(self) -> (S, Vec<Slot>) {
        (self.state.main, self.state.taps)
    }

    /// Applies what taps said about connections they are done with. Returns
    /// the taps that are done with `within`.
    #[cold]
    fn apply_skips(&mut self, within: Option<Id>) -> u64 {
        let mut done = 0;
        for asked in self.tracker.asks().take() {
            match asked.stream {
                None => {
                    self.tracker.skip(&asked.key, asked.bit);
                    if within == Some(asked.key) {
                        done |= asked.bit;
                    }
                }
                Some(stream) => self.tracker.skip_stream(&asked.key, stream, asked.bit),
            }
        }
        done
    }

    /// For one of `workers`, which get equal shares of the limits and never give
    /// connections the same number.
    pub fn new(setup: &Setup<S>, state: States<S>, worker: usize, workers: usize) -> Self {
        // A limit of nothing stays that.
        let share = |n: usize| (n / workers).max(n.min(1));
        let (fragments, connections) = (setup.fragment_limits, setup.connection_limits);
        let shares = setup.shares(workers);
        let memory = |limit| Memory::new(share(limit));
        let (held, streams) = match shares {
            Some(shares) => {
                let all = Memory::new(shares.held);
                (all.clone(), [all.clone(), all])
            }
            None => (
                memory(fragments.memory),
                [(); 2].map(|()| memory(connections.stream_memory)),
            ),
        };
        let most = shares.map(|shares| shares.connections);
        let limits = ConnectionLimits {
            connections: most.unwrap_or(share(connections.connections)),
            ..connections
        };
        let drops = Drops::new(share(limits.drop_rules), limits.drop_idle);
        let mut tracker = Tracker::new(limits, streams, setup.stream_protocols.clone());
        if most.is_some() {
            tracker.reserve();
        }
        tracker.number_from(worker as u64, workers as u64);
        Self {
            state,
            reassembler: Reassembler::new(
                ReassemblyLimits {
                    payloads: share(fragments.payloads),
                    ..fragments
                },
                held,
            ),
            tracker,
            drops,
            steps: Vec::new(),
            marks: Vec::new(),
            events: Vec::new(),
            selectors: Vec::new(),
            keys: Vec::new(),
            matching: Matching::default(),
            zones: Matching::default(),
            nodes: Matching::default(),
            last_packet: 0,
            packets: 0,
            bytes: 0,
            errors: vec![0; setup.registry.entries().len()].into(),
            bad_checksums: 0,
            panics: 0,
        }
    }

    pub fn process(&mut self, setup: &Setup<S>, packet: &Packet<'_>) {
        self.packets += 1;
        self.bytes += u64::from(packet.original_len);
        self.analyze(setup, packet);
        // Whatever no packet causes is for every tap.
        self.state.active = u64::MAX;
        if setup.catches && panics::any() {
            self.report_panics(setup, packet.timestamp);
        }
    }

    /// Reports what was caught since the last call.
    #[cold]
    #[inline(never)]
    fn report_panics(&mut self, setup: &Setup<S>, timestamp: Option<Timestamp>) {
        for what in panics::take() {
            self.panics += 1;
            for callback in &setup.callbacks.panicked {
                let mut notice = Notice {
                    packet: self.last_packet,
                    timestamp,
                    origin: Origin::Packet,
                    what: what.clone(),
                    connection: Link::None,
                    path: StreamStack::NOWHERE,
                    choice: None,
                    marks: Marks::NONE,
                    steps: Steps::NONE,
                    nodes: Nodes::NONE,
                };
                callback.call(&mut self.state, &mut notice);
            }
            // Not those in these callbacks, or it might never end.
            self.panics += panics::take().len() as u64;
        }
    }

    fn analyze(&mut self, setup: &Setup<S>, packet: &Packet<'_>) {
        self.last_packet = packet.number;
        if let Some(now) = packet.timestamp {
            self.expire(setup, packet.number, now);
        }
        let (accepted, pending) = (setup.filters.open, setup.filters.filtered);
        if accepted | pending == 0 {
            return;
        }
        let matched = pending == 0;
        if matched {
            self.state.active = accepted;
        }
        self.steps.clear();
        self.marks.clear();
        self.events.clear();
        // Made anew for each packet, but cheap: references, numbers and flags on the stack.
        // Only `setup` stays the same for the whole run. Whatever takes memory is in `Live`
        // and used again, so most packets allocate nothing.
        let mut walk = Walk {
            setup,
            live: self,
            packet,
            layers: 0,
            matched,
            accepted,
            pending,
            reported: 0,
            all: setup.plan.all,
            lower: None,
            within: None,
            skipped: 0,
            deciding: None,
        };
        let whole = Buffer {
            data: packet.data,
            pieces: None,
            outer: None,
            depth: 0,
            verifiable: true,
        };
        if matched && !setup.plan.wants_layers() {
            walk.end(&whole, &Keys::new(), false);
            return;
        }
        let mut keys = Keys(recycle(walk.live.keys.pop().unwrap_or_default()));
        walk.live.matching.start(setup.plan.graphs());
        walk.live.zones.start(&setup.zones.graphs);
        walk.live.nodes.start(&setup.nodes);
        walk.live.selectors.clear();
        let start = Selector::LinkType(packet.link_type);
        walk.live.selectors.push(start);
        walk.run(&whole, None, &mut keys);
        self.keys.push(recycle(keys.0));
    }

    pub fn tick(&mut self, setup: &Setup<S>, now: Timestamp) {
        self.expire(setup, self.last_packet, now);
        if setup.catches {
            self.report_panics(setup, Some(now));
        }
    }

    fn expire(&mut self, setup: &Setup<S>, packet: u64, now: Timestamp) {
        let callbacks = &setup.callbacks;
        let live = self;
        let state = &mut live.state;
        if !live.reassembler.is_idle() {
            live.reassembler.expire(now, &mut |discard| {
                discarded(callbacks, state, packet, Some(now), discard);
            });
        }
        if !live.drops.is_empty() {
            live.drops.expire(now);
        }
        if !live.tracker.is_idle() {
            let at = Source {
                packet,
                timestamp: Some(now),
                pieces: None,
                keys: &[],
                taps: None,
                streams: InStreams::of(setup, None),
                marks: Marks::NONE,
                steps: Steps::NONE,
                nodes: Nodes::of(setup, None),
            };
            live.tracker
                .expire(now, &mut |out| end_connection(callbacks, state, &at, out));
        }
    }

    /// What connection tracking and drops have done so far.
    fn connection_stats(&self) -> ConnectionStats {
        let counts = self.drops.stats;
        ConnectionStats {
            drop_rules: self.drops.len(),
            drops_expired: counts.expired,
            drops_evicted: counts.evicted,
            dropped: counts.dropped,
            ..self.tracker.stats()
        }
    }

    /// What it has done so far, written over `stats`.
    pub fn stats(&self, setup: &Setup<S>, stats: &mut Stats) {
        stats.packets = self.packets;
        stats.bytes = self.bytes;
        stats.panics = self.panics;
        stats.bad_checksums = self.bad_checksums;
        stats.connections = self.connection_stats();
        stats.fragments = self.reassembler.stats();
        stats.errors.clear();
        for (entry, count) in setup.registry.entries().iter().zip(&self.errors) {
            stats.add_errors(entry.protocol, *count);
        }
        let streams = setup.registry.streams().iter();
        for (protocol, count) in streams.zip(self.tracker.stream_errors()) {
            stats.add_errors(protocol.protocol(), *count);
        }
    }

    /// Ends what is still open.
    pub fn end(&mut self, setup: &Setup<S>) {
        let live = self;
        let at = Source {
            streams: InStreams::of(setup, None),
            marks: Marks::NONE,
            steps: Steps::NONE,
            nodes: Nodes::of(setup, None),
            packet: live.last_packet,
            timestamp: None,
            pieces: None,
            keys: &[],
            taps: None,
        };
        let state = &mut live.state;
        live.tracker
            .finish(&mut |out| end_connection(&setup.callbacks, state, &at, out));
        if setup.catches {
            live.report_panics(setup, None);
        }
    }
}

/// Bytes being analyzed: a packet, or a payload put back together from
/// fragments, with whatever its last fragment came in.
#[derive(Clone, Copy)]
struct Buffer<'a> {
    data: &'a [u8],
    pieces: Option<&'a [Piece]>,
    outer: Option<&'a Buffer<'a>>,
    depth: usize,
    /// Whether the layers around it allow checking checksums.
    verifiable: bool,
}

impl<'a> Buffer<'a> {
    fn at(&self, depth: usize) -> Buffer<'a> {
        let mut buffer = *self;
        while buffer.depth > depth {
            let Some(outer) = buffer.outer else { break };
            buffer = *outer;
        }
        buffer
    }
}

/// Where a layer is.
#[derive(Debug, Clone, Copy)]
struct Place {
    /// Which [`Buffer`].
    depth: usize,
    offset: usize,
    len: usize,
    /// Its protocol's index in the registry.
    entry: usize,
    /// What it carries, in the same bytes.
    payload: Option<(usize, usize)>,
}

/// What a layer carries, from what its dissector returned, in the bytes the layer is in.
fn payload_of(next: &Result<Next, DissectError>, offset: usize) -> Option<(usize, usize)> {
    match next {
        Ok(Next::Payload(payload) | Next::Fragment(payload)) => {
            Some((offset + payload.start, offset + payload.end))
        }
        Ok(Next::Done) | Err(_) => None,
    }
}

/// Something found in a packet, noted until the filter is decided, or for
/// [`PacketEvent::packet_layers`]. Refers to bytes by place, so that it can be kept.
enum Step {
    Layer {
        place: Place,
        error: Option<DissectError>,
        /// Which keys are its own; those before are of the layers below.
        keys: Range<usize>,
        track: Option<Track>,
        /// Where its events are in [`Live::events`].
        events: Range<usize>,
    },
    Undissected {
        depth: usize,
        what: Undissected,
    },
}

/// A layer's part in a connection.
struct Track {
    signal: Option<Signal>,
    /// The segment, or `None` for a datagram, its payload within the layer, and how many
    /// more bytes it had.
    segment: Option<(Option<Segment>, Range<usize>, usize)>,
    /// The nearest layer below with endpoints.
    lower: Option<Place>,
    /// The stream protocol that its port suggests.
    hint: Option<usize>,
}

/// The analysis of one packet.
struct Walk<'w, S> {
    setup: &'w Setup<S>,
    live: &'w mut Live<S>,
    packet: &'w Packet<'w>,
    /// How many layers there were so far.
    layers: usize,
    /// Whether the filters are decided, and the packet passed one: callbacks are
    /// called from now on.
    matched: bool,
    /// The taps whose filter it passed, or that have none.
    accepted: u64,
    /// The taps whose filter is undecided.
    pending: u64,
    /// How many steps were passed on to callbacks.
    reported: usize,
    /// Whether to go on to the end, whatever the events need.
    all: bool,
    /// The last layer with endpoints.
    lower: Option<Place>,
    /// The last connection reported.
    within: Option<(Id, ConnectionId)>,
    /// The taps for which the rest of the packet belongs to a connection that
    /// they are done with.
    skipped: u64,
    /// While the filters are decided at a layer that is not noted yet: its tag, its
    /// protocol's index in the registry, and its own keys.
    deciding: Option<Deciding>,
}

/// A layer that the filters are decided at, before it is noted as a step.
#[derive(Debug, Clone, Copy)]
struct Deciding {
    tag: usize,
    entry: usize,
    /// Where its keys start and end.
    keys: (usize, usize),
}

impl<S> Walk<'_, S> {
    /// Whether to stop, given whether an event may still come.
    fn enough(&self, wanted: bool) -> bool {
        self.matched && !self.all && (self.accepted & !self.skipped == 0 || !wanted)
    }

    /// Analyzes a buffer layer by layer, as far as needed, starting with the
    /// selectors already named. `parent` is the protocol that carries it.
    fn run<'d>(&mut self, buffer: &Buffer<'d>, mut parent: Option<usize>, keys: &mut Keys<'d>) {
        let (registry, plan) = (&self.setup.registry, &self.setup.plan);
        let data = buffer.data;
        let depth = buffer.depth;
        let mut range = 0..data.len();
        let mut missing = match buffer.pieces {
            None => (self.packet.original_len as usize).saturating_sub(data.len()),
            Some(_) => 0,
        };
        let mut verifiable = buffer.verifiable;
        loop {
            // 1. Is there anything left, and may it have another layer?
            if range.is_empty() {
                break;
            }
            let undissected = |reason| Step::Undissected {
                depth,
                what: Undissected {
                    reason,
                    offset: range.start,
                    len: range.len(),
                },
            };
            if self.layers == MAX_LAYERS {
                self.note(undissected(UndissectedReason::LayerLimit), buffer, keys);
                break;
            }
            self.layers += 1;

            // 2. Which protocol is it? The layer before named candidates, or else its first
            // bytes tell.
            let layer_data = &data[range.clone()];
            let context = ProbeContext {
                parent: parent.map(|i: usize| registry.entries()[i].protocol),
                link_type: self.packet.link_type,
                keys,
            };
            let found = registry.find_index(&self.live.selectors, layer_data, context);
            let Some(index) = found else {
                self.note(undissected(UndissectedReason::NoDissector), buffer, keys);
                break;
            };

            // 3. Is there any point in going on? Not if no graph of the filter can have
            // this protocol here, nor if the packet passed and no event can come from here
            // on.
            let protocol = registry.entries()[index].protocol;
            if !self.matched && !self.could_take(protocol) && !self.reject_pending(buffer, keys) {
                return;
            }
            if self.enough(plan.wants(Some(index), None)) {
                break;
            }

            // 4. Have its dissector parse the frame: its keys, events, what it carries, and
            // candidates for the next protocol. Fields are left for when a callback asks.
            let entry = &registry.entries()[index];
            let live = &mut *self.live;
            let offset = range.start;
            let events = live.events.len();
            let own_keys = keys.0.len();
            let wanted: &[EventId] = &self.setup.wanted[index];
            let parsed = parse(
                entry,
                layer_data,
                offset,
                self.packet,
                keys,
                &mut live.selectors,
                (&mut missing, &mut verifiable),
                plan.verify,
                (wanted, &mut live.events),
            );
            let events = events..live.events.len();
            if parsed.next.is_err() {
                live.errors[index] += 1;
                if parsed.next == Err(DissectError::BadChecksum) {
                    live.bad_checksums += 1;
                }
            }
            if !self.setup.zones.graphs.is_empty() {
                let own = &keys.0[own_keys..];
                let read = |id: FieldId| layer_value(id, layer_data, own);
                let (graphs, tag) = (&self.setup.zones.graphs, Some(live.steps.len()));
                live.zones.advance(graphs, protocol, &read, tag);
            }
            if !self.setup.nodes.is_empty() {
                let own = &keys.0[own_keys..];
                let read = |id: FieldId| layer_value(id, layer_data, own);
                let tag = Some(live.steps.len());
                live.nodes.advance(&self.setup.nodes, protocol, &read, tag);
            }
            // Now the filter can test the layer's fields.
            if !self.matched {
                let own = &keys.0[own_keys..];
                let read = |id: FieldId| layer_value(id, layer_data, own);
                let tag = (plan.labels || plan.in_streams).then_some(live.steps.len());
                live.matching.advance(plan.graphs(), protocol, &read, tag);
                self.deciding = tag.map(|tag| Deciding {
                    tag,
                    entry: index,
                    keys: (own_keys, keys.0.len()),
                });
                let decided = self.settle(false, buffer, keys);
                self.deciding = None;
                if !decided {
                    return;
                }
            }
            let place = Place {
                depth,
                offset,
                len: layer_data.len(),
                entry: index,
                payload: payload_of(&parsed.next, offset),
            };

            // 5. If its connection matters, say what the layer means for that: a piece of a
            // stream, a datagram, an opening or an end. Not if there was an error.
            let carries_datagrams = entry.connection.is_some_and(|c| !c.streams);
            let hint = match parsed.next {
                Ok(Next::Payload(_)) if self.setup.stream_protocols.any() => {
                    let form = entry.connection.as_ref().map(Connections::form);
                    form.and_then(|form| registry.bound_stream(&self.live.selectors, form))
                }
                _ => None,
            };
            let track = (plan.track[index] && parsed.next.is_ok()).then(|| Track {
                signal: parsed.signal,
                segment: match (&parsed.next, parsed.segment) {
                    (Ok(Next::Payload(payload)), Some(segment)) if plan.streams => {
                        Some((Some(segment), payload.clone(), missing))
                    }
                    (Ok(Next::Payload(payload)), None) if plan.datagrams && carries_datagrams => {
                        Some((None, payload.clone(), missing))
                    }
                    _ => None,
                },
                lower: self.lower,
                hint,
            });

            // 6. Note the layer. If the packet passed the filter, this also calls the
            // callbacks and follows the connection, with what is in its stream. Otherwise
            // that waits until the filter is decided.
            let step = Step::Layer {
                place,
                error: parsed.next.as_ref().err().copied(),
                keys: own_keys..keys.0.len(),
                track,
                events,
            };
            self.note(step, buffer, keys);
            if !entry.endpoints.is_empty() {
                self.lower = Some(place);
            }

            // 7. Move on to what it carries, unless that is a piece of a stream, such as
            // TCP's: then it belongs to the stream, not to more layers of the packet.
            let (payload, fragment) = match parsed.next {
                Ok(Next::Payload(payload)) => (payload, None),
                Ok(Next::Fragment(payload)) => (payload, Some(parsed.fragment)),
                Ok(Next::Done) | Err(_) => break,
            };
            if plan.stop[index] || parsed.segment.is_some() {
                break;
            }
            parent = Some(index);
            range = offset + payload.start..offset + payload.end;

            // 8. A fragment waits for the others. The last one to arrive runs this function
            // again, on the whole payload.
            if let Some(fragment) = fragment {
                let mut fragment = fragment.unwrap_or(UNPLACED);
                if missing > 0 {
                    fragment.key = None;
                }
                let around = Buffer {
                    verifiable,
                    ..*buffer
                };
                match self.fragment(&around, range.clone(), index, fragment, keys) {
                    Some(false) => return,
                    Some(true) => break,
                    // The rest of the payload is elsewhere.
                    None => verifiable = false,
                }
            }
            if self.enough(plan.wants(None, Some(index))) {
                break;
            }
        }

        // 9. No more layers, so now the filter has its answer. Last come the callbacks for
        // the packet as a whole.
        if !self.matched {
            self.settle(true, buffer, keys);
        }
        let complete = self.all;
        self.end(buffer, keys, complete);
    }

    /// Handles a piece of a larger payload. Returns `None` if it can be analyzed
    /// as it is: a first piece that cannot be put back. Otherwise returns whether
    /// the packet ends here, rather than being dropped, waiting for the rest or
    /// already dealt with.
    #[cold]
    #[inline(never)]
    fn fragment(
        &mut self,
        buffer: &Buffer<'_>,
        range: Range<usize>,
        index: usize,
        fragment: Fragment,
        keys: &Keys<'_>,
    ) -> Option<bool> {
        let (registry, plan) = (&self.setup.registry, &self.setup.plan);
        if fragment.key.is_none() && fragment.offset == 0 {
            return None;
        }
        // What the whole payload will start with, if selectors say.
        let next = registry.bound(&self.live.selectors);
        if let (false, Some(next)) = (self.matched, next) {
            let protocol = registry.entries()[next].protocol;
            if !self.could_take(protocol) && !self.reject_pending(buffer, keys) {
                return Some(false);
            }
        }
        if !range.is_empty() {
            let what = Undissected {
                reason: UndissectedReason::Fragment,
                offset: range.start,
                len: range.len(),
            };
            let depth = buffer.depth;
            self.note(Step::Undissected { depth, what }, buffer, keys);
        }
        let Some(key) = fragment.key else {
            return Some(true);
        };
        if self.enough(plan.wants(next, Some(index))) {
            return Some(true);
        }
        let entry = &registry.entries()[index];
        let arrival = Arrival {
            protocol: entry.protocol,
            key,
            offset: fragment.offset,
            more: fragment.more,
            bytes: &buffer.data[range.clone()],
            packet: self.packet.number,
            packet_offset: range.start,
            timestamp: self.packet.timestamp,
            timeout: entry
                .fragment_timeout
                .unwrap_or(ReassemblyLimits::DEFAULT_TIMEOUT),
        };
        let (number, timestamp) = (self.packet.number, self.packet.timestamp);
        let live = &mut *self.live;
        let state = &mut live.state;
        let assembly = live.reassembler.add(arrival, &mut |discard| {
            discarded(&self.setup.callbacks, state, number, timestamp, discard);
        });
        let Some(assembly) = assembly else {
            // Undecided filters wait for the whole payload. This packet is for the
            // taps that took it already.
            if !self.matched {
                self.reject_pending(buffer, keys);
            }
            return Some(self.matched);
        };
        let inner = Buffer {
            data: &assembly.data,
            pieces: Some(&assembly.pieces),
            outer: Some(buffer),
            depth: buffer.depth + 1,
            verifiable: buffer.verifiable,
        };
        // Nobody can find these layers again later.
        self.all |= !self.setup.callbacks.packet.is_empty();
        // They see the keys of the layers around them.
        let mut inner_keys = Keys(recycle(self.live.keys.pop().unwrap_or_default()));
        inner_keys.0.extend_from_slice(&keys.0);
        self.run(&inner, Some(index), &mut inner_keys);
        self.live.keys.push(recycle(inner_keys.0));
        self.live.reassembler.recycle(assembly);
        Some(false)
    }

    /// Notes a step, and passes it on if the packet passed the filter.
    fn note(&mut self, step: Step, buffer: &Buffer<'_>, keys: &Keys<'_>) {
        let layer = matches!(step, Step::Layer { .. });
        self.live.steps.push(step);
        if layer && !self.live.drops.is_empty() {
            self.check_layers(keys);
        }
        if self.matched {
            self.report(buffer, keys);
        }
    }

    /// The taps that dropped the flow up to the layer just noted get nothing more of the
    /// packet, from that layer on.
    fn check_layers(&mut self, keys: &Keys<'_>) {
        let bits = (self.accepted | self.pending) & !self.skipped;
        let live = &mut *self.live;
        if !live.drops.has_layers(bits) {
            return;
        }
        let entries = self.setup.registry.entries();
        let protocols: Vec<ProtocolId> = live
            .steps
            .iter()
            .filter_map(|step| match step {
                Step::Layer { place, .. } => Some(entries[place.entry].protocol),
                Step::Undissected { .. } => None,
            })
            .collect();
        let fits = |of: &[Option<ProtocolId>]| {
            let mut pairs = of.iter().zip(&protocols);
            pairs.all(|(rule, packet)| rule.is_none_or(|rule| rule == *packet))
        };
        let places: Vec<LayersPlace> = live
            .drops
            .layers_at(protocols.len(), bits)
            .filter(|(_, of, _)| fits(of))
            .map(|(bit, of, one_way)| (bit, of.into(), one_way))
            .collect();
        if places.is_empty() {
            return;
        }
        let full = layers_key(&live.steps, &keys.0, entries, |_| None);
        for (bit, of, one_way) in places {
            if self.skipped & bit != 0 {
                continue;
            }
            let key = full.shaped_as(&of, one_way);
            let rule = Rule {
                at: At::Layers(bit, of),
                key,
            };
            if live.drops.hit(&rule, self.packet.timestamp) {
                self.skipped |= bit;
            }
        }
    }

    /// Whether an undecided filter can take a layer of this protocol next.
    fn could_take(&self, protocol: ProtocolId) -> bool {
        let graphs = self.setup.plan.graphs();
        let mut groups = self.setup.filters.groups.iter();
        groups.any(|(range, bit)| {
            self.pending & bit != 0
                && self
                    .live
                    .matching
                    .could_take_in(graphs, range.clone(), protocol)
        })
    }

    /// Decides the filters that have an answer now, or with `end` all of them.
    /// Returns whether the packet is still in for some tap.
    fn settle(&mut self, end: bool, buffer: &Buffer<'_>, keys: &Keys<'_>) -> bool {
        for (range, bit) in &self.setup.filters.groups {
            if self.pending & bit == 0 {
                continue;
            }
            let (matching, graphs) = (&self.live.matching, self.setup.plan.graphs());
            let decided = match end {
                true => Some(matching.finish_in(graphs, range.clone())),
                false => matching.decided_in(graphs, range.clone()),
            };
            if let Some(passed) = decided {
                self.pending &= !bit;
                if passed {
                    self.accepted |= bit;
                    if self.setup.plan.labels {
                        let live = &mut *self.live;
                        let from = live.marks.len();
                        let marks = &mut live.marks;
                        let graphs = self.setup.plan.graphs();
                        live.matching.path_in(graphs, range.clone(), false, |at| {
                            marks.push(Mark { bit: *bit, at });
                        });
                        marks[from..].reverse();
                        let entries = self.setup.registry.entries();
                        if !live.drops.is_empty()
                            && dropped(
                                (live, entries, self.deciding),
                                (*bit, from),
                                (buffer, keys),
                                self.packet.timestamp,
                            )
                        {
                            self.accepted &= !bit;
                            live.marks.truncate(from);
                        }
                    }
                }
            }
        }
        self.decided(buffer, keys)
    }

    /// Takes the undecided filters as failed. Returns whether the packet is still
    /// in for some tap.
    fn reject_pending(&mut self, buffer: &Buffer<'_>, keys: &Keys<'_>) -> bool {
        self.pending = 0;
        self.decided(buffer, keys)
    }

    /// Starts calling back once every filter is decided, if the packet passed one.
    fn decided(&mut self, buffer: &Buffer<'_>, keys: &Keys<'_>) -> bool {
        if self.pending != 0 {
            return true;
        }
        if self.accepted == 0 {
            return false;
        }
        self.live.state.active = self.accepted;
        self.matched(buffer, keys);
        true
    }

    /// Passes on everything noted before the filter was decided.
    fn matched(&mut self, buffer: &Buffer<'_>, keys: &Keys<'_>) {
        self.matched = true;
        self.report(buffer, keys);
    }

    /// Passes on the steps that callbacks have not seen yet.
    fn report(&mut self, buffer: &Buffer<'_>, keys: &Keys<'_>) {
        for index in self.reported..self.live.steps.len() {
            let inside = self.accepted & !self.skipped;
            if inside == 0 {
                break;
            }
            self.live.state.active = inside;
            match &self.live.steps[index] {
                Step::Undissected { .. } => self.report_rest(index, buffer, keys),
                Step::Layer { .. } => self.report_layer(index, buffer, keys),
            }
            self.apply_skips();
        }
        self.reported = self.live.steps.len();
    }

    /// Applies what taps said about connections and flows they are done with.
    fn apply_skips(&mut self) {
        if self.live.tracker.asks().any() {
            let within = self.within.map(|(key, _)| key);
            self.skipped |= self.live.apply_skips(within);
            for (bit, rule) in self.live.tracker.asks().take_drops() {
                // Nothing more of this packet for that tap, either, unless the rule is
                // about streams, which are skipped one by one.
                if !matches!(rule.at, At::Streams(..)) {
                    self.skipped |= bit;
                }
                self.live.drops.add(rule, self.packet.timestamp);
            }
        }
    }

    fn report_rest(&mut self, index: usize, buffer: &Buffer<'_>, keys: &Keys<'_>) {
        let callbacks = &self.setup.callbacks.undissected;
        let live = &mut *self.live;
        let Step::Undissected { depth, what } = &live.steps[index] else {
            return;
        };
        if !callbacks.is_empty() {
            let marks = (&live.marks[..], &live.steps[..], &live.tracker);
            let marks = MarksOf::new(marks, (buffer, keys), self.setup);
            let steps = StepsOf::new(
                &live.steps[..index],
                (buffer, keys),
                self.setup,
                self.packet,
            );
            let steps = steps.asking(&live.tracker);
            let mut notice = Notice {
                packet: self.packet.number,
                timestamp: self.packet.timestamp,
                origin: origin(buffer.at(*depth).pieces),
                what: *what,
                connection: Link::within(&live.tracker, &self.within),
                path: StreamStack::NOWHERE,
                choice: None,
                marks: Marks(marks.as_ref()),
                steps: Steps(Some(&steps)),
                nodes: Nodes::NONE,
            };
            for callback in callbacks {
                callback.call(&mut live.state, &mut notice);
            }
        }
    }

    fn report_layer(&mut self, index: usize, buffer: &Buffer<'_>, keys: &Keys<'_>) {
        let setup = self.setup;
        let callbacks = &setup.callbacks;
        let live = &mut *self.live;
        let Step::Layer {
            place,
            error,
            keys: count,
            track,
            events,
        } = &live.steps[index]
        else {
            return;
        };
        let entry = &setup.registry.entries()[place.entry];
        let wanted = &setup.layer_callbacks[place.entry];
        // Where callbacks are told who they are is added where the tracker is not busy.
        let steps = StepsOf::new(&live.steps[..=index], (buffer, keys), setup, self.packet);
        if !wanted.is_empty() {
            let mut notice = layer(entry, buffer, *place, *error, self.packet);
            let marks = (&live.marks[..], &live.steps[..], &live.tracker);
            let marks = MarksOf::new(marks, (buffer, keys), setup);
            notice.marks = Marks(marks.as_ref());
            let steps = steps.asking(&live.tracker);
            notice.steps = Steps(Some(&steps));
            notice.nodes = Nodes::of(setup, Some((&live.nodes, index)));
            // Its own connection, if it is to have one, is not known yet.
            if track.is_none() {
                notice.connection = Link::within(&live.tracker, &self.within);
            }
            for index in wanted {
                callbacks.layer[*index].1.call(&mut live.state, &mut notice);
            }
        }
        if let Some(track) = track {
            let (tracker, state) = (&mut live.tracker, &mut live.state);
            let drops = &mut live.drops;
            let streams = InStreams::of(setup, live.matching.after_tag(index));
            let marks = (!live.marks.is_empty()).then(|| MarksOf {
                marks: &live.marks,
                steps: &live.steps,
                keys: &keys.0,
                buffer,
                entries: setup.registry.entries(),
                asks: None,
                connection: Some((index, streams)),
                deciding: None,
                filters: (setup.plan.graphs(), &setup.filters.groups),
            });
            let zone = zone_of(setup, (&live.steps, &live.zones), &keys.0, index);
            let keys = &keys.0[..count.end];
            let (within, done) = follow(
                setup,
                (tracker, state, drops),
                buffer,
                self.packet,
                (place, zone),
                track,
                keys,
                (streams, Marks(marks.as_ref()), Steps(Some(&steps))),
                Nodes::of(setup, Some((&live.nodes, index))),
            );
            if within.is_some() {
                self.within = within;
            }
            self.skipped |= done;
        }
        let asked = asked_of(&live.tracker, &self.within);
        let inside = self.accepted & !self.skipped & !asked;
        if events.is_empty() || inside == 0 {
            return;
        }
        live.state.active = inside;
        let marks = (&live.marks[..], &live.steps[..], &live.tracker);
        let marks = MarksOf::new(marks, (buffer, keys), setup);
        let steps = steps.asking(&live.tracker);
        for (id, range) in &live.events[events.clone()] {
            let Notice {
                packet,
                timestamp,
                origin,
                what: layer,
                ..
            } = layer(entry, buffer, *place, *error, self.packet);
            let range = place.offset + range.start..place.offset + range.end;
            let mut notice = Notice {
                packet,
                timestamp,
                origin,
                what: ProtocolEvent {
                    id: *id,
                    range: range.clone(),
                    bytes: &buffer.at(place.depth).data[range],
                    layer,
                },
                connection: Link::within(&live.tracker, &self.within),
                path: StreamStack::NOWHERE,
                choice: None,
                marks: Marks(marks.as_ref()),
                steps: Steps(Some(&steps)),
                nodes: Nodes::of(setup, Some((&live.nodes, index))),
            };
            for (_, callback) in callbacks.protocol.iter().filter(|(of, _)| of == id) {
                callback.call(&mut live.state, &mut notice);
            }
            let asked = asked_of(&live.tracker, &self.within);
            live.state.active &= !asked;
            if live.state.active == 0 {
                return;
            }
        }
    }

    /// The packet is done. `complete` says that every layer was noted.
    fn end(&mut self, buffer: &Buffer<'_>, keys: &Keys<'_>, complete: bool) {
        let callbacks = &self.setup.callbacks.packet;
        if !self.matched || callbacks.is_empty() {
            return;
        }
        let live = &mut *self.live;
        let marks = (&live.marks[..], &live.steps[..], &live.tracker);
        let marks = MarksOf::new(marks, (buffer, keys), self.setup);
        let mut event = PacketEvent {
            packet: self.packet,
            registry: &self.setup.registry,
            plan: &self.setup.plan,
            found: complete.then_some((&live.steps, buffer)),
            selectors: &mut live.selectors,
            keys: &mut live.keys,
            connection: Link::within(&live.tracker, &self.within),
            marks: Marks(marks.as_ref()),
        };
        // About the packet, so for every tap that took it.
        live.state.active = self.accepted;
        for callback in callbacks {
            callback.call(&mut live.state, &mut event);
        }
        self.apply_skips();
    }
}

/// A fragment whose dissector did not say where it belongs.
const UNPLACED: Fragment = Fragment {
    key: None,
    offset: 1,
    more: true,
};

/// What a dissector made of a layer.
struct Parsed {
    next: Result<Next, DissectError>,
    fragment: Option<Fragment>,
    signal: Option<Signal>,
    segment: Option<Segment>,
}

/// Has a layer's dissector parse its frame, and collects its keys. Afterwards,
/// `selectors` are those it named.
#[allow(clippy::too_many_arguments)] // Two calls, both with all of them.
#[inline]
fn parse<'d>(
    entry: &Entry,
    data: &'d [u8],
    offset: usize,
    packet: &Packet<'_>,
    keys: &mut Keys<'d>,
    selectors: &mut Vec<Selector>,
    (missing, verifiable): (&mut usize, &mut bool),
    verify: bool,
    (wanted, events): (&[EventId], &mut Vec<(EventId, Range<usize>)>),
) -> Parsed {
    // The dissector reports the others.
    for id in entry.keys {
        if let Some(position) = id.position() {
            keys.0.extend(Key::new(*id, data, offset, position));
        }
    }
    selectors.clear();
    let (mut fragment, mut signal, mut segment) = (None, None, None);
    let mut context = LayerContext {
        data,
        offset,
        timestamp: packet.timestamp,
        declared: entry.keys,
        keys,
        selectors,
        fragment: &mut fragment,
        signal: &mut signal,
        segment: &mut segment,
        missing,
        checksums: packet.checksums,
        verify,
        verifiable,
        declared_events: entry.events,
        wanted,
        events,
    };
    let next = entry.dissector.parse_frame(data, &mut context);
    debug_assert!(
        entry.carries.is_none_or(|carries| selectors
            .iter()
            .all(|s| carries.iter().any(|c| c.covers(*s)))),
        "`{}` named a selector that it does not list in `carries`",
        entry.protocol
    );
    // Dissectors can come from outside this crate, so check the range.
    let next = match next {
        Ok(Next::Payload(p) | Next::Fragment(p)) if data.get(p.clone()).is_none() => {
            Err(DissectError::Truncated)
        }
        next => next,
    };
    Parsed {
        next,
        fragment,
        signal,
        segment,
    }
}

/// A field of a layer that a filter can test: at a fixed position, or one of the keys
/// that its dissector found.
pub(crate) fn layer_value<'d>(id: FieldId, data: &'d [u8], keys: &[Key<'d>]) -> Option<Value<'d>> {
    match id.position() {
        Some(at) => data.get(at.clone()).map(|_| (id.decoder())(data, at)),
        None => keys.iter().rev().find(|key| key.id() == id).map(Key::value),
    }
}

fn origin(pieces: Option<&[Piece]>) -> Origin<'_> {
    match pieces {
        None => Origin::Packet,
        Some(pieces) => Origin::Reassembled(Cow::Borrowed(pieces)),
    }
}

/// A layer, as callbacks see it.
fn layer<'a>(
    entry: &'a Entry,
    buffer: &Buffer<'a>,
    place: Place,
    error: Option<DissectError>,
    packet: &Packet<'_>,
) -> Notice<'a, Layer<'a>> {
    let buffer = buffer.at(place.depth);
    Notice {
        packet: packet.number,
        timestamp: packet.timestamp,
        origin: origin(buffer.pieces),
        what: Layer {
            protocol: entry.protocol,
            offset: place.offset,
            len: place.len,
            payload: place.payload.map(|(start, end)| start..end),
            error,
            source: FieldSource::Dissector {
                dissector: &*entry.dissector,
                data: &buffer.data[place.offset..place.offset + place.len],
            },
        },
        connection: Link::None,
        path: StreamStack::NOWHERE,
        choice: None,
        marks: Marks::NONE,
        steps: Steps::NONE,
        nodes: Nodes::NONE,
    }
}

fn layer_of<'a>(
    entry: &'a Entry,
    buffer: &Buffer<'a>,
    place: Place,
    error: Option<DissectError>,
) -> Layer<'a> {
    let buffer = buffer.at(place.depth);
    Layer {
        protocol: entry.protocol,
        offset: place.offset,
        len: place.len,
        payload: place.payload.map(|(start, end)| start..end),
        error,
        source: FieldSource::Dissector {
            dissector: &*entry.dissector,
            data: &buffer.data[place.offset..place.offset + place.len],
        },
    }
}

/// Whether the tap with this bit dropped the packet's flow at one of the labels of its
/// marks, from `from` on.
fn dropped<S>(
    (live, entries, deciding): (&mut Live<S>, &[Entry], Option<Deciding>),
    (bit, from): (u64, usize),
    (buffer, keys): (&Buffer<'_>, &Keys<'_>),
    now: Option<Timestamp>,
) -> bool {
    let marks = &live.marks[from..];
    // Each label once.
    let first = |at: usize, (graph, label): (usize, &str)| {
        !marks[..at]
            .iter()
            .any(|mark| (mark.at.index, mark.at.label) == (graph, Some(label)))
    };
    let found: Vec<(usize, &'static str)> = marks
        .iter()
        .enumerate()
        .filter_map(|(index, mark)| {
            let label = (mark.at.index, mark.at.label?);
            (first(index, label) && live.drops.has(label.0, label.1)).then_some(label)
        })
        .collect();
    let of = MarksOf {
        marks: &live.marks[from..],
        steps: &live.steps,
        keys: &keys.0,
        buffer,
        entries,
        asks: None,
        connection: None,
        deciding,
        filters: (&[], &[]),
    };
    let keys: Vec<_> = found
        .into_iter()
        .filter_map(|(graph, label)| Some(((graph, label), Marks(Some(&of)).key(bit, label)?)))
        .collect();
    keys.iter()
        .any(|(at, key)| live.drops.hit_any(*at, key, now))
}

/// A layer on the path that a tap's filter took, or a label there; the step is its tag.
#[derive(Debug, Clone, Copy)]
struct Mark {
    bit: u64,
    at: OnPath,
}

/// What callbacks can ask about the layers that the labels of their filter name.
#[derive(Clone, Copy, Default)]
pub(crate) struct Marks<'a>(Option<&'a MarksOf<'a>>);

/// The layers of the packet that caused an event, as far as the event goes. See
/// [`Notice::stack`].
#[derive(Clone, Copy)]
pub(crate) struct Steps<'a>(Option<&'a StepsOf<'a>>);

impl fmt::Debug for Steps<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let steps = self.0.map_or(0, |of| of.steps.len());
        f.debug_struct("Steps").field("steps", &steps).finish()
    }
}

/// The key of these steps' layers, each with the label that `label` gives its step.
fn layers_key(
    steps: &[Step],
    keys: &[Key<'_>],
    entries: &[Entry],
    label: impl Fn(usize) -> Option<&'static str>,
) -> FlowKey {
    let mut key = FlowKey::default();
    for (at, step) in steps.iter().enumerate() {
        if let Step::Layer {
            place, keys: own, ..
        } = step
        {
            let entry = &entries[place.entry];
            key.push(
                label(at),
                entry.protocol,
                &keys[own.clone()],
                entry.endpoints,
            );
        }
    }
    key
}

/// Kept by whoever makes the events, which point to it, so that those stay small.
#[derive(Clone, Copy)]
struct StepsOf<'a> {
    steps: &'a [Step],
    buffer: &'a Buffer<'a>,
    keys: &'a [Key<'a>],
    entries: &'a [Entry],
    packet: &'a Packet<'a>,
    /// Where callbacks are told who they are, unless their event has a connection,
    /// which knows.
    asks: Option<&'a Asks>,
}

impl<'a> StepsOf<'a> {
    fn new<S>(
        steps: &'a [Step],
        (buffer, keys): (&'a Buffer<'a>, &'a Keys<'a>),
        setup: &'a Setup<S>,
        packet: &'a Packet<'a>,
    ) -> Self {
        let entries = setup.registry.entries();
        Self {
            steps,
            buffer,
            keys: &keys.0,
            entries,
            packet,
            asks: None,
        }
    }

    /// The same, with where callbacks are told who they are.
    fn asking(self, tracker: &'a Tracker) -> Self {
        let asks = Some(tracker.asks());
        Self { asks, ..self }
    }
}

impl<'a> Steps<'a> {
    pub(crate) const NONE: Self = Self(None);

    /// Where callbacks are told who they are.
    pub(crate) fn asks(self) -> Option<&'a Asks> {
        self.0.and_then(|of| of.asks)
    }

    /// The key of the layers up to the one of this step, for the tap with this bit,
    /// with the labels that `label` says its filter gave them.
    pub(crate) fn key(
        self,
        bit: u64,
        tag: usize,
        label: impl Fn(usize) -> Option<&'static str>,
    ) -> Option<FlowKey> {
        let of = self.0?;
        let mut key = layers_key(of.steps.get(..=tag)?, of.keys, of.entries, label);
        key.made_of(KeyOrigin::Layers(bit));
        Some(key)
    }

    /// Each layer, with its step, and whether its protocol has connections.
    pub(crate) fn layers(self) -> impl Iterator<Item = (usize, Notice<'a, Layer<'a>>, bool)> + 'a {
        self.0.into_iter().flat_map(|of| {
            of.steps
                .iter()
                .enumerate()
                .filter_map(move |(tag, step)| match step {
                    Step::Layer {
                        place,
                        error,
                        track,
                        ..
                    } => {
                        let entry = &of.entries[place.entry];
                        let layer = layer(entry, of.buffer, *place, *error, of.packet);
                        Some((tag, layer, track.is_some()))
                    }
                    Step::Undissected { .. } => None,
                })
        })
    }
}

impl fmt::Debug for Marks<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let marks = self.0.map_or(0, |of| of.marks.len());
        f.debug_struct("Marks").field("marks", &marks).finish()
    }
}

#[derive(Clone, Copy)]
struct MarksOf<'a> {
    marks: &'a [Mark],
    steps: &'a [Step],
    keys: &'a [Key<'a>],
    buffer: &'a Buffer<'a>,
    entries: &'a [Entry],
    /// Where callbacks are told who they are, unless their event has a connection, which
    /// knows.
    asks: Option<&'a Asks>,
    /// For the events of a connection: the step of its layer, and where the graphs were
    /// there.
    connection: Option<(usize, Option<InStreams<'a>>)>,
    /// The layer that the filters are decided at, if it is not a step yet.
    deciding: Option<Deciding>,
    /// The filter's graphs, and which are of which tap.
    filters: TapGraphs<'a>,
}

/// The filter's graphs, and which are of which tap.
type TapGraphs<'a> = (&'a [Graph], &'a [(Range<usize>, u64)]);

impl<'a> MarksOf<'a> {
    /// Kept by whoever makes the events, which point to it, so that those stay small.
    fn new<S>(
        (marks, steps, tracker): (&'a [Mark], &'a [Step], &'a Tracker),
        (buffer, keys): (&'a Buffer<'a>, &'a Keys<'a>),
        setup: &'a Setup<S>,
    ) -> Option<Self> {
        (!marks.is_empty()).then_some(MarksOf {
            marks,
            steps,
            keys: &keys.0,
            buffer,
            entries: setup.registry.entries(),
            asks: Some(tracker.asks()),
            connection: None,
            deciding: None,
            filters: (setup.plan.graphs(), &setup.filters.groups),
        })
    }
}

impl<'a> Marks<'a> {
    pub(crate) const NONE: Self = Self(None);

    /// Where the calling tap's callbacks are told who they are.
    pub(crate) fn asks(&self) -> Option<&'a Asks> {
        self.0.and_then(|of| of.asks)
    }

    /// The marks of the tap with this bit.
    fn own(self, bit: u64) -> impl DoubleEndedIterator<Item = &'a Mark> {
        let marks = self.0.map_or(&[][..], |of| of.marks);
        marks.iter().filter(move |mark| mark.bit == bit)
    }

    pub(crate) fn labels(self, bit: u64) -> impl Iterator<Item = &'static str> {
        let labels = self
            .own(bit)
            .enumerate()
            .filter_map(|(at, mark)| Some((at, mark.at.label?)));
        labels.filter_map(move |(at, label)| {
            let earlier = self
                .own(bit)
                .take(at)
                .any(|other| other.at.label == Some(label));
            (!earlier).then_some(label)
        })
    }

    /// The label that the tap with this bit gave the layer of this step, if any.
    pub(crate) fn label_of(self, bit: u64, tag: usize) -> Option<&'static str> {
        let mark = self
            .own(bit)
            .rfind(|mark| mark.at.tag == tag && mark.at.label.is_some());
        mark.and_then(|mark| mark.at.label)
    }

    /// The innermost mark of this label.
    fn labelled(self, bit: u64, label: &str) -> Option<&'a Mark> {
        self.own(bit).rfind(|mark| mark.at.label == Some(label))
    }

    pub(crate) fn layer(self, bit: u64, label: &str) -> Option<Layer<'a>> {
        let of = self.0?;
        let mark = self.labelled(bit, label)?;
        let Step::Layer { place, error, .. } = &of.steps[mark.at.tag] else {
            return None;
        };
        Some(layer_of(
            &of.entries[place.entry],
            of.buffer,
            *place,
            *error,
        ))
    }

    /// The key of the flow up to the layer of this label, for the tap with this bit:
    /// those of the layers on the way of the same graph, outermost first, each with its
    /// label; the unkeyed ones count by being there.
    pub(crate) fn key(self, bit: u64, label: &str) -> Option<FlowKey> {
        let of = self.0?;
        let mark = self.labelled(bit, label)?;
        let (graph, last) = (mark.at.index, mark.at.tag);
        let on_way = |other: &&Mark| {
            let at = other.at;
            at.index == graph && at.label.is_none() && at.tag <= last
        };
        let mut key = FlowKey::default();
        key.made_of(KeyOrigin::Label(graph, mark.at.label.unwrap_or_default()));
        for mark in self.own(bit).filter(on_way) {
            let label = self.own(bit).find_map(|other| {
                let at = other.at;
                (at.index == graph && at.tag == mark.at.tag).then_some(at.label)?
            });
            let (entry, keys) = match (of.steps.get(mark.at.tag), &of.deciding) {
                (Some(Step::Layer { place, keys, .. }), _) => (place.entry, keys.clone()),
                (None, Some(deciding)) if deciding.tag == mark.at.tag => {
                    (deciding.entry, deciding.keys.0..deciding.keys.1)
                }
                _ => continue,
            };
            let entry = &of.entries[entry];
            if !mark.at.keyed {
                key.push_unkeyed(label, entry.protocol);
                continue;
            }
            key.push(
                label,
                entry.protocol,
                &of.keys[keys.clone()],
                entry.endpoints,
            );
        }
        Some(key)
    }

    /// The calling tap drops the flow at this label: one of the packet's layers, then
    /// also the event's connection if that layer is the connection's or one below it; or
    /// a stream node of the event's path, which is then skipped.
    pub(crate) fn drop_at(
        self,
        asks: &Asks,
        label: &str,
        (connection, path): (Option<Connection<'_>>, StreamStack<'_>),
    ) -> bool {
        let Some(of) = self.0 else {
            return false;
        };
        let bit = asks.current.get();
        if let Some(key) = self.key(bit, label) {
            return self.drop(asks, key, connection);
        }
        let (Some(connection), Some((_, Some(streams)))) = (connection, of.connection) else {
            return false;
        };
        let Some(entries) = streams.entries_at(bit, label, path) else {
            return false;
        };
        connection.skip_within(entries);
        true
    }

    /// The label of the stream node of the tap with this bit that took the protocol of
    /// `path` with this many before it after the connection's, for an event of a
    /// connection.
    pub(crate) fn stream_label(
        self,
        bit: u64,
        path: StreamStack<'_>,
        entry: usize,
    ) -> Option<&'static str> {
        let (_, Some(streams)) = self.0?.connection? else {
            return None;
        };
        streams.label_at(bit, path, entry)
    }

    /// The calling tap drops the flow with this key, made by [`Self::key`] for this tap
    /// and maybe shortened since. If the key is two-way and its layer is this packet's
    /// connection's or one below it, the connection is skipped too.
    pub(crate) fn drop(
        self,
        asks: &Asks,
        key: FlowKey,
        connection: Option<Connection<'_>>,
    ) -> bool {
        let Some(of) = self.0 else {
            return false;
        };
        let bit = asks.current.get();
        let Some(KeyOrigin::Label(graph, label)) = key.origin() else {
            return false;
        };
        let (graphs, groups) = of.filters;
        let of_tap = groups
            .iter()
            .any(|(range, of)| *of == bit && range.contains(&graph));
        let known = |label: &str| graphs.get(graph).is_some_and(|g| g.has_label(label));
        if !of_tap || !key.left_out().all(known) {
            return false;
        }
        let step = self
            .own(bit)
            .find(|mark| (mark.at.index, mark.at.label) == (graph, Some(label)))
            .map(|mark| mark.at.tag);
        let skip = !key.is_one_way();
        asks.drop_flow((
            bit,
            Rule {
                at: At::Label(graph, label),
                key,
            },
        ));
        if let (Some(connection), Some((at, _)), Some(step)) = (connection, of.connection, step) {
            if skip && step <= at {
                connection.skip();
            }
        }
        true
    }
}

/// Hashes what tells a zone apart, for a connection's key.
struct ZoneHash(u64);

impl ZoneHash {
    fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }

    fn add(&mut self, bytes: &[u8]) {
        for byte in (bytes.len() as u32).to_le_bytes().iter().chain(bytes) {
            self.0 = (self.0 ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3);
        }
    }

    /// Its protocol, then its keys: the pairs of endpoints in one order, whichever way
    /// the packet goes, then the others.
    fn add_layer(&mut self, entry: &Entry, keys: &[Key<'_>]) {
        self.add(&entry.protocol.number().to_le_bytes());
        let find = |id: FieldId| keys.iter().find(|key| key.id() == id).map(Key::bytes);
        let (mut a, mut b) = (Vec::new(), Vec::new());
        for (x, y) in entry.endpoints {
            if let (Some(x), Some(y)) = (find(*x), find(*y)) {
                a.extend(x);
                b.extend(y);
            }
        }
        let (low, high) = if a <= b { (a, b) } else { (b, a) };
        self.add(&low);
        self.add(&high);
        let paired = |id: FieldId| entry.endpoints.iter().any(|(x, y)| *x == id || *y == id);
        for key in keys.iter().filter(|key| !paired(key.id())) {
            self.add(key.bytes());
        }
    }
}

/// The zone of the connection whose layer is the step at `index`: the keys of the
/// labelled layers of the first graph of zones whose path ends there, or else the
/// zone keys of the layers below. 0 for none.
fn zone_of<S>(
    setup: &Setup<S>,
    (steps, matching): (&[Step], &Matching),
    keys: &[Key<'_>],
    index: usize,
) -> u64 {
    let entries = setup.registry.entries();
    let layer = |at: usize| match steps.get(at) {
        Some(Step::Layer {
            place, keys: own, ..
        }) => Some((&entries[place.entry], &keys[own.clone()])),
        _ => None,
    };
    let zones = &setup.zones;
    let mut hash = ZoneHash::new();
    if !zones.graphs.is_empty() {
        // Each graph's path, innermost layer first: where it ends, then its labels.
        let mut path = Vec::new();
        let graphs = &zones.graphs;
        matching.path_in(graphs, 0..graphs.len(), true, |at| path.push(at));
        let ends_here = |graph: usize| {
            path.iter()
                .find(|at| at.index == graph)
                .is_some_and(|at| at.tag == index)
        };
        if let Some(graph) = (0..graphs.len()).find(|graph| ends_here(*graph)) {
            let wanted = &zones.labels[graph];
            let mut labelled: Vec<_> = path
                .iter()
                .filter(|at| {
                    at.index == graph && at.label.is_some_and(|label| wanted.contains(&label))
                })
                .map(|at| at.tag)
                .collect();
            labelled.sort_unstable();
            labelled.dedup();
            let mut any = false;
            for (entry, own) in labelled.into_iter().filter_map(layer) {
                hash.add_layer(entry, own);
                any = true;
            }
            return if any { hash.0 } else { 0 };
        }
    }
    if !zones.declared {
        return 0;
    }
    let mut any = false;
    for at in 0..index {
        let Some((entry, own)) = layer(at) else {
            continue;
        };
        for key in own.iter().filter(|key| entry.zones.contains(&key.id())) {
            hash.add(&entry.protocol.number().to_le_bytes());
            hash.add(key.bytes());
            any = true;
        }
    }
    if any { hash.0 } else { 0 }
}

/// Records a layer in its connection, and passes on what that leads to. Returns
/// the connection, if that was reported, and whether it is a skipped one.
#[allow(clippy::too_many_arguments)] // One call, kept out of line.
#[inline(never)]
fn follow<S>(
    setup: &Setup<S>,
    (tracker, state, drops): (&mut Tracker, &mut States<S>, &mut Drops),
    buffer: &Buffer<'_>,
    packet: &Packet<'_>,
    (place, zone): (&Place, u64),
    track: &Track,
    keys: &[Key<'_>],
    (streams, marks, steps): (Option<InStreams<'_>>, Marks<'_>, Steps<'_>),
    nodes: Nodes<'_>,
) -> (Option<(Id, ConnectionId)>, u64) {
    let entries = setup.registry.entries();
    let entry = &entries[place.entry];
    let bytes = |place: &Place| {
        let data = buffer.at(place.depth).data;
        &data[place.offset..place.offset + place.len]
    };
    let own = bytes(place);
    let lower = track.lower.as_ref();
    let lower = lower.map(|below| (bytes(below), entries[below.entry].endpoints));
    let (Some(connections), Some((key, sender_is_lower))) = (
        entry.connection,
        connection_key(lower, (own, entry.endpoints), zone),
    ) else {
        return (None, 0);
    };
    let seen = Seen {
        protocol: entry.protocol,
        key,
        sender_is_lower,
        pairs: [lower.map_or(&[], |(_, pairs)| pairs), entry.endpoints],
        len: own.len(),
        timestamp: packet.timestamp,
        signal: track.signal,
        idle: connections.idle,
        hint: track.hint,
        form: connections.form(),
        taps: state.active,
    };
    let segment = track.segment.as_ref();
    let segment =
        segment.map(|(segment, range, missing)| (*segment, &own[range.clone()], *missing));
    let at = Source {
        packet: packet.number,
        timestamp: packet.timestamp,
        pieces: buffer.at(place.depth).pieces,
        keys,
        taps: Some(state.active),
        streams,
        marks,
        steps,
        nodes,
    };
    let id = (entry.protocol, key);
    let mut within = None;
    let mut started = false;
    let done = tracker.track(seen, segment, &mut |out| {
        if let Out::Connection(_, info, _) = &out {
            within = Some((id, info.id));
            started = info.started;
        }
        // Others may be evicted before this one is known.
        let ours = within.is_some();
        if ours || !matches!(out, Out::Ended(..) | Out::Stream(..) | Out::Message(..)) {
            // Rules in streams count from the next event.
            if let Out::Message(of, _) = &out {
                for (_, rule) in of.asks.take_stream_drops() {
                    drops.add(rule, at.timestamp);
                }
            }
            if let (Out::Message(of, message), false) = (&out, drops.is_empty()) {
                let bits = at.taps.unwrap_or(0);
                check_streams(drops, (at.steps, at.timestamp), of, message.path, bits);
            }
            connection(&setup.callbacks, state, &at, out);
        } else {
            // Where the graphs were for another connection is not known.
            let streams = at.streams.map(|s| InStreams { after: None, ..s });
            let alone = Source {
                taps: None,
                streams,
                marks: Marks::NONE,
                steps: Steps::NONE,
                nodes: at.nodes.without_packet(),
                ..at
            };
            connection(&setup.callbacks, state, &alone, out);
        }
    });
    if let Some(nodes) = at.nodes.at_connection().filter(|_| started) {
        tracker.remember_nodes(&id, nodes);
    }
    (within, done)
}

/// Has the taps `bits` skip the streams of a message's path that their rules in streams
/// match, given the layers of the connection's packet.
fn check_streams(
    drops: &mut Drops,
    (steps, now): (Steps<'_>, Option<Timestamp>),
    of: &Connection<'_>,
    path: StreamStack<'_>,
    bits: u64,
) {
    let Some(packet) = steps.0 else {
        return;
    };
    let places: Vec<StreamsPlace> = drops.streams_of(bits).cloned().collect();
    if places.is_empty() {
        return;
    }
    // The steps of the packet's layers.
    let layers: Vec<usize> = packet
        .steps
        .iter()
        .enumerate()
        .filter_map(|(tag, step)| matches!(step, Step::Layer { .. }).then_some(tag))
        .collect();
    let protocol = |tag: usize| match &packet.steps[tag] {
        Step::Layer { place, .. } => Some(packet.entries[place.entry].protocol),
        Step::Undissected { .. } => None,
    };
    let entries: Vec<StackEntry> = path.iter().skip(1).collect();
    for (bit, protocols, kinds) in places {
        let (Some(&last), true) = (
            protocols.len().checked_sub(1).and_then(|at| layers.get(at)),
            kinds.len() <= entries.len() && !kinds.is_empty(),
        ) else {
            continue;
        };
        let fits = (protocols.iter().zip(&layers))
            .all(|(of, tag)| of.is_none_or(|of| Some(of) == protocol(*tag)))
            && (kinds.iter().zip(&entries))
                .all(|(kind, entry)| kind.protocol.is_none_or(|of| of == entry.protocol));
        if !fits {
            continue;
        }
        let steps = kinds.iter().zip(&entries).map(|(kind, entry)| StreamStep {
            protocol: kind.protocol,
            stream: match kind.stream {
                StreamPick::Is(_) => StreamPick::Is(entry.stream),
                other => other,
            },
        });
        let flow = layers_key(&packet.steps[..=last], packet.keys, packet.entries, |_| {
            None
        });
        let key = flow.shaped_as(&protocols, false);
        let rule = Rule {
            at: At::Streams(bit, protocols, steps.collect()),
            key,
        };
        if !drops.hit(&rule, now) {
            continue;
        }
        let len = kinds.len();
        let within = match kinds[len - 1].stream {
            // The protocol itself: the stream that it is in, or else the connection.
            StreamPick::Inside => entries[..len - 1]
                .iter()
                .rposition(|entry| entry.stream.is_some())
                .map(|at| at + 1),
            _ => Some(len),
        };
        let stream = within.map(|len| entries[..len].into());
        of.asks.skip_for(bit, *of.key, stream);
    }
}

/// What an event about a connection comes from.
#[derive(Clone, Copy)]
struct Source<'a> {
    packet: u64,
    timestamp: Option<Timestamp>,
    pieces: Option<&'a [Piece]>,
    keys: &'a [Key<'a>],
    /// The taps that the packet is for, if a packet of this connection
    /// caused it.
    taps: Option<u64>,
    /// With filters that go on into streams, what they let through.
    streams: Option<InStreams<'a>>,
    /// What the labels of filters name, if a packet of this connection caused it.
    marks: Marks<'a>,
    /// The layers of that packet, up to the connection's.
    steps: Steps<'a>,
    /// Which nodes of graph taps took its layers.
    nodes: Nodes<'a>,
}

/// Which nodes of the graphs of graph taps took an event's layer.
#[derive(Clone, Copy)]
pub(crate) struct Nodes<'a>(Option<NodesOf<'a>>);

impl std::fmt::Debug for Nodes<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Nodes")
    }
}

#[derive(Clone, Copy)]
struct NodesOf<'a> {
    graphs: &'a [Graph],
    openers: &'a [EventId],
    stream_ids: &'a [ProtocolId],
    /// How far they went in the packet at hand, if a packet of the event's own caused it,
    /// and the tag of the event's own layer, or of its connection's.
    matching: Option<(&'a Matching, usize)>,
}

impl<'a> Nodes<'a> {
    pub(crate) const NONE: Self = Self(None);

    fn of<S>(setup: &'a Setup<S>, matching: Option<(&'a Matching, usize)>) -> Self {
        let graphs = &setup.nodes[..];
        Self((!graphs.is_empty()).then_some(NodesOf {
            graphs,
            openers: &setup.openers,
            stream_ids: &setup.stream_ids,
            matching,
        }))
    }

    /// The same, for events that no packet of theirs caused.
    fn without_packet(self) -> Self {
        Self(self.0.map(|of| NodesOf {
            matching: None,
            ..of
        }))
    }

    /// How to read what an event opens, as the nodes that come after the one that took the
    /// event's layer say: `None` if the event opens nothing, or nothing comes after.
    fn read_after(
        &self,
        event: EventId,
        path: StreamStack<'_>,
        remembered: Option<&[(u8, u64)]>,
    ) -> Option<ReadAs> {
        let of = self.0?;
        if !of.openers.contains(&event) {
            return None;
        }
        let mut among = 0u64;
        let mut ids = Vec::new();
        for (graph, nodes) in of.graphs.iter().enumerate() {
            let Some(node) = self.taken(graph, path, remembered) else {
                continue;
            };
            for protocol in nodes.protocols_after(node) {
                let streams = of.stream_ids.iter().enumerate().take(64);
                for (at, _) in streams.filter(|(_, id)| **id == protocol) {
                    among |= 1 << at;
                    if !ids.contains(&protocol) {
                        ids.push(protocol);
                    }
                }
            }
        }
        match ids[..] {
            [] => None,
            [protocol] => Some(ReadAs::Protocol(protocol)),
            _ => Some(ReadAs::Among(among)),
        }
    }

    /// For each graph, the node that took the connection's layer and where the graph was
    /// after it, to remember for events without its packet.
    fn at_connection(&self) -> Option<Box<[(u8, u64)]>> {
        let of = self.0?;
        let (matching, tag) = of.matching?;
        let after = matching.after_tag(tag)?;
        let each = (0..of.graphs.len()).map(|graph| {
            let node = matching.taken(graph, tag).unwrap_or(u8::MAX);
            (node, after.get(graph).copied().unwrap_or(0))
        });
        Some(each.collect())
    }

    /// The node of graph `graph` that took the layer of an event in `path`: of the packet
    /// at hand, of its connection, or of a stream in it. Without the connection's packet,
    /// what was `remembered` of its first one counts, or else a guess from its protocol.
    pub(crate) fn taken(
        &self,
        graph: usize,
        path: StreamStack<'_>,
        remembered: Option<&[(u8, u64)]>,
    ) -> Option<u8> {
        let of = self.0?;
        let nodes = of.graphs.get(graph)?;
        let mut entries = path.iter();
        let Some(connection) = entries.next() else {
            let (matching, tag) = of.matching?;
            return matching.taken(graph, tag);
        };
        let remembered = remembered.and_then(|all| all.get(graph).copied());
        // A numbered stream is its protocol's layer: `http2[1]`, or `http2 > http2[1]`.
        let mut before: Option<StackEntry> = Some(connection);
        let entries = entries.filter(move |entry| {
            let same = before.is_some_and(|b| {
                b.protocol == entry.protocol && b.stream.is_none() && entry.stream.is_some()
            });
            before = Some(*entry);
            !same
        });
        let mut inside = entries.peekable();
        if inside.peek().is_none() {
            return match (of.matching, remembered) {
                (Some((matching, tag)), _) => matching.taken(graph, tag),
                (None, Some((node, _))) => (node != u8::MAX).then_some(node),
                (None, None) => nodes.first_of(connection.protocol),
            };
        }
        let start = match (of.matching, remembered) {
            (Some((matching, tag)), _) => *matching.after_tag(tag)?.get(graph)?,
            (None, Some((_, after))) => after,
            (None, None) => nodes.after_any(connection.protocol),
        };
        nodes.node_in_streams(start, inside.map(|entry| entry.protocol))
    }
}

/// Where the graphs of filters were at the layer of a connection, to tell which taps
/// the events in its streams are for.
#[derive(Clone, Copy)]
struct InStreams<'a> {
    graphs: &'a [Graph],
    groups: &'a [(Range<usize>, u64)],
    /// Where each graph was, if a packet of the connection is at hand.
    after: Option<&'a [u64]>,
}

impl<'a> InStreams<'a> {
    fn of<S>(setup: &'a Setup<S>, after: Option<&'a [u64]>) -> Option<Self> {
        setup.plan.in_streams.then(|| Self {
            graphs: setup.plan.graphs(),
            groups: &setup.filters.groups,
            after,
        })
    }

    /// The entries of `path` after the connection's, up to the one that a stream node
    /// with this label took, in a graph of the tap with this bit.
    fn entries_at(
        &self,
        bit: u64,
        label: &str,
        path: StreamStack<'_>,
    ) -> Option<Box<[StackEntry]>> {
        let after = self.after?;
        let (range, _) = self.groups.iter().find(|(_, of)| *of == bit)?;
        let protocols = || path.iter().skip(1).map(|entry| entry.protocol);
        let at = range
            .clone()
            .find_map(|index| self.graphs[index].label_entry(after[index], protocols(), label))?;
        Some(path.iter().skip(1).take(at + 1).collect())
    }

    /// The label of the stream node that took the protocol of `path` with this many
    /// before it after the connection's, in a graph of the tap with this bit.
    fn label_at(&self, bit: u64, path: StreamStack<'_>, entry: usize) -> Option<&'static str> {
        let after = self.after?;
        let (range, _) = self.groups.iter().find(|(_, of)| *of == bit)?;
        let protocols = || path.iter().skip(1).map(|entry| entry.protocol);
        range.clone().find_map(|index| {
            let graph = &self.graphs[index];
            let mut labels = graph.labels();
            labels.find(|label| graph.label_entry(after[index], protocols(), label) == Some(entry))
        })
    }

    /// Those of the taps `to` whose filters this path can still match. A tap whose
    /// filter has no stream nodes is not asked.
    fn keep(&self, mut to: u64, path: StreamStack<'_>) -> u64 {
        let connection = path.iter().next().map(|entry| entry.protocol);
        let Some(connection) = connection else {
            return to;
        };
        for (range, bit) in self.groups {
            let graphs = &self.graphs[range.clone()];
            if to & bit == 0 || !graphs.iter().any(Graph::has_streams) {
                continue;
            }
            let mut each = graphs.iter().enumerate();
            let follows = each.any(|(index, graph)| {
                let start = match self.after {
                    Some(after) => after[range.start + index],
                    None => graph.after_any(connection),
                };
                graph.follows(start, path.iter().skip(1).map(|entry| entry.protocol))
            });
            if !follows {
                to &= !bit;
            }
        }
        to
    }
}

impl<'a> Source<'a> {
    fn notice<'n, T>(&self, connection: Connection<'n>, what: T) -> Notice<'n, T>
    where
        'a: 'n,
    {
        Notice {
            packet: self.packet,
            timestamp: self.timestamp,
            origin: origin(self.pieces),
            what,
            connection: Link::Known(connection),
            path: StreamStack::connection(connection.protocol()),
            choice: None,
            marks: self.marks,
            steps: self.steps,
            nodes: self.nodes,
        }
    }
}

/// The callbacks for this protocol's event.
fn of_protocol<C>(list: &[(ProtocolId, C)], protocol: ProtocolId) -> impl Iterator<Item = &C> {
    let of_it = list.iter().filter(move |(of, _)| *of == protocol);
    of_it.map(|(_, callback)| callback)
}

fn stream_data<'a>(
    of: Connection<'_>,
    direction: Direction,
    offset: u64,
    bytes: &'a [u8],
) -> StreamData<'a> {
    StreamData {
        connection: of.id(),
        direction,
        offset,
        bytes: Cow::Borrowed(bytes),
    }
}

/// Where some bytes are: in a connection's own stream, or in one inside.
fn in_stream(inner: bool, direction: Direction, place: Range<u64>) -> Origin<'static> {
    match inner {
        false => Origin::Stream { direction, place },
        true => Origin::Inner { direction, place },
    }
}

/// Passes on what happened to connections that are ending, one after another.
fn end_connection<S>(
    callbacks: &Callbacks<S>,
    state: &mut States<S>,
    at: &Source<'_>,
    out: Out<'_>,
) {
    connection(callbacks, state, at, out);
}

/// Passes on what happened to a connection, to the taps it is for. Once a
/// tap is done with it, that is only its start and end.
fn connection<S>(callbacks: &Callbacks<S>, state: &mut States<S>, at: &Source<'_>, out: Out<'_>) {
    let (Out::Connection(of, ..) | Out::Stream(of, _) | Out::Message(of, _) | Out::Ended(of, _)) =
        &out;
    let facts = of.facts;
    let taps = at.taps.unwrap_or(facts.seen);
    let to = match &out {
        Out::Ended(..) => facts.seen,
        Out::Connection(_, info, _) if info.started => taps,
        _ => taps & !facts.done & !of.asks.of(of.key),
    };
    // Streams in it that taps are done with.
    let to = match &out {
        Out::Message(_, message) if facts.streams.is_some() || of.asks.any() => {
            let path = message.path;
            to & !facts.stream_skips(path) & !of.asks.of_stream(of.key, path)
        }
        _ => to,
    };
    // Those whose filters do not go that way.
    let to = match (&out, &at.streams) {
        (Out::Message(_, message), Some(streams)) if to != 0 => streams.keep(to, message.path),
        _ => to,
    };
    if to == 0 {
        return;
    }
    let previous = std::mem::replace(&mut state.active, to);
    dispatch(callbacks, state, at, out);
    state.active = previous;
}

fn dispatch<S>(callbacks: &Callbacks<S>, state: &mut States<S>, at: &Source<'_>, out: Out<'_>) {
    match out {
        Out::Connection(of, info, choice) => {
            if info.started {
                for callback in &callbacks.connection_start {
                    let what = ConnectionStart {
                        connection: info,
                        keys: at.keys,
                    };
                    let mut notice = at.notice(of, what);
                    notice.choice = Some(choice);
                    callback.call(state, &mut notice);
                }
            }
            for callback in &callbacks.connection_packet {
                callback.call(state, &mut at.notice(of, info));
            }
        }
        Out::Ended(of, end) => {
            for callback in &callbacks.connection_end {
                callback.call(state, &mut at.notice(of, end));
            }
        }
        Out::Stream(
            of,
            StreamOut::Data {
                direction,
                offset,
                bytes,
            },
        ) => {
            for callback in of_protocol(&callbacks.stream_data, of.protocol()) {
                let what = StreamData {
                    connection: of.id(),
                    direction,
                    offset,
                    bytes: Cow::Borrowed(bytes),
                };
                callback.call(state, &mut at.notice(of, what));
            }
        }
        Out::Stream(
            of,
            StreamOut::Gap {
                direction,
                offset,
                len,
            },
        ) => {
            for callback in of_protocol(&callbacks.stream_gap, of.protocol()) {
                let what = StreamGap {
                    connection: of.id(),
                    direction,
                    offset,
                    len,
                };
                callback.call(state, &mut at.notice(of, what));
            }
        }
        Out::Stream(
            of,
            StreamOut::Repeated {
                direction,
                offset,
                len,
            },
        ) => {
            for callback in of_protocol(&callbacks.stream_retransmission, of.protocol()) {
                let what = StreamRetransmission {
                    connection: of.id(),
                    direction,
                    offset,
                    len,
                };
                callback.call(state, &mut at.notice(of, what));
            }
        }
        Out::Stream(
            of,
            StreamOut::Early {
                direction,
                offset,
                len,
                ahead,
            },
        ) => {
            for callback in of_protocol(&callbacks.stream_out_of_order, of.protocol()) {
                let what = StreamOutOfOrder {
                    connection: of.id(),
                    direction,
                    offset,
                    len,
                    ahead,
                };
                callback.call(state, &mut at.notice(of, what));
            }
        }
        Out::Stream(
            of,
            StreamOut::Conflict {
                direction,
                offset,
                kept,
                dropped,
            },
        ) => {
            for callback in of_protocol(&callbacks.stream_conflict, of.protocol()) {
                let what = StreamConflict {
                    connection: of.id(),
                    direction,
                    offset,
                    kept: Cow::Borrowed(kept),
                    dropped: Cow::Borrowed(dropped),
                };
                callback.call(state, &mut at.notice(of, what));
            }
        }
        Out::Message(
            of,
            Message {
                direction,
                path,
                inner,
                what: Told::Unrecognized { offset, bytes },
            },
        ) => {
            for callback in &callbacks.stream_unrecognized {
                let mut notice = at.notice(of, stream_data(of, direction, offset, bytes));
                notice.path = path;
                if inner {
                    let place = offset..offset + bytes.len() as u64;
                    notice.origin = in_stream(inner, direction, place);
                }
                callback.call(state, &mut notice);
            }
        }
        Out::Message(
            of,
            Message {
                direction,
                path,
                inner,
                what: Told::Inner { offset, bytes },
            },
        ) => {
            let protocol = path.last().map_or(of.protocol(), |last| last.protocol);
            for callback in of_protocol(&callbacks.stream_data, protocol) {
                let mut notice = at.notice(of, stream_data(of, direction, offset, bytes));
                notice.path = path;
                let place = offset..offset + bytes.len() as u64;
                notice.origin = in_stream(inner, direction, place);
                callback.call(state, &mut notice);
            }
        }
        Out::Message(
            of,
            Message {
                direction,
                path,
                inner,
                what:
                    Told::Event {
                        protocol,
                        event,
                        place,
                        bytes,
                        known,
                        choice,
                    },
            },
        ) => {
            for (_, callback) in callbacks.protocol.iter().filter(|(of, _)| *of == event) {
                let what = ProtocolEvent {
                    id: event,
                    range: 0..bytes.len(),
                    bytes,
                    layer: Layer {
                        protocol: event.protocol(),
                        offset: 0,
                        len: bytes.len(),
                        payload: None,
                        error: None,
                        source: FieldSource::Message {
                            protocol,
                            event,
                            data: bytes,
                            known,
                        },
                    },
                };
                let origin = in_stream(inner, direction, place.clone());
                callback.call(
                    state,
                    &mut Notice {
                        packet: at.packet,
                        timestamp: at.timestamp,
                        origin,
                        what,
                        connection: Link::Known(of),
                        path,
                        choice: Some(choice),
                        marks: at.marks,
                        steps: at.steps,
                        nodes: at.nodes,
                    },
                );
            }
            // Unless a callback chose, the graphs say how to read what it opens.
            if choice.get().is_none() {
                let remembered = of.facts.nodes.as_deref();
                if let Some(read) = at.nodes.read_after(event, path, remembered) {
                    choice.set(Some(read));
                }
            }
        }
        Out::Stream(of, StreamOut::End { direction, offset }) => {
            for callback in of_protocol(&callbacks.stream_end, of.protocol()) {
                let what = StreamEnd {
                    connection: of.id(),
                    direction,
                    offset,
                };
                callback.call(state, &mut at.notice(of, what));
            }
        }
    }
}

fn discarded<S>(
    callbacks: &Callbacks<S>,
    state: &mut States<S>,
    packet: u64,
    timestamp: Option<Timestamp>,
    what: Discard,
) {
    for callback in &callbacks.discarded {
        let mut notice = Notice {
            packet,
            timestamp,
            origin: Origin::Packet,
            what,
            connection: Link::None,
            path: StreamStack::NOWHERE,
            choice: None,
            marks: Marks::NONE,
            steps: Steps::NONE,
            nodes: Nodes::NONE,
        };
        callback.call(state, &mut notice);
    }
}

/// The taps that said they are done with the packet's connection, since that
/// was last applied.
fn asked_of(tracker: &Tracker, within: &Option<(Id, ConnectionId)>) -> u64 {
    let asks = tracker.asks();
    match within {
        Some((key, _)) if asks.any() => asks.of(key),
        _ => 0,
    }
}

/// A packet that passed the filter. See [`PACKET`](crate::PACKET).
pub struct PacketEvent<'a> {
    /// The packet.
    pub packet: &'a Packet<'a>,
    registry: &'a Registry,
    plan: &'a Plan,
    /// Every step, if the analysis went through the whole packet.
    found: Option<(&'a [Step], &'a Buffer<'a>)>,
    selectors: &'a mut Vec<Selector>,
    keys: &'a mut Vec<Vec<Key<'static>>>,
    connection: Link<'a>,
    marks: Marks<'a>,
}

impl Asking for PacketEvent<'_> {
    fn asks(&self) -> Option<&Asks> {
        self.connection.asks().or(self.marks.asks())
    }
}

impl<'a> PacketEvent<'a> {
    /// The labels that the calling tap's filter gave the packet's layers; see
    /// [`Notice::labels`].
    pub fn labels(&self) -> impl Iterator<Item = &'static str> + 'a {
        self.marks.labels(self.bit())
    }

    /// The bit of the tap whose callback runs.
    fn bit(&self) -> u64 {
        self.asks().map_or(0, |asks| asks.current.get())
    }

    /// The layer that matched the node with this label; see [`Notice::layer_at`].
    pub fn layer_at(&self, label: &str) -> Option<Layer<'a>> {
        self.marks.layer(self.bit(), label)
    }

    /// A value of that layer; see [`Notice::value_at`].
    pub fn value_at(&self, label: &str, field: FieldId) -> Option<Value<'a>> {
        self.marks.layer(self.bit(), label)?.lasting_value(field)
    }

    /// Whose traffic this is, up to that layer; see [`Notice::key_at`].
    pub fn key_at(&self, label: &str) -> Option<FlowKey> {
        self.marks.key(self.bit(), label)
    }

    /// Drops the flow as far as that layer; see [`Notice::drop_at`].
    pub fn drop_at(&self, label: &str) -> bool {
        let Some(asks) = self.asks() else {
            return false;
        };
        self.marks
            .drop_at(asks, label, (None, StreamStack::NOWHERE))
    }

    /// Drops the flow of this key; see [`Notice::drop`].
    pub fn drop(&self, key: FlowKey) -> bool {
        let Some(asks) = self.asks() else {
            return false;
        };
        self.marks.drop(asks, key, None)
    }
}

impl PacketEvent<'_> {
    /// The innermost connection that the packet belongs to, if connections are
    /// tracked; see [`Notice::connection_id`].
    pub fn connection_id(&self) -> Option<ConnectionId> {
        self.connection.id()
    }

    /// That connection; see [`Notice::connection`].
    pub fn connection(&self) -> Option<Connection<'_>> {
        self.connection.get()
    }

    /// The packet's layers, outermost first. They are found as you ask for them,
    /// unless other events needed that already.
    ///
    /// Layers of fragmented payloads are included only if something else needed
    /// them put together; see [`Builder::defragment`].
    pub fn packet_layers(&mut self) -> PacketLayers<'_> {
        let source = match self.found {
            Some((steps, buffer)) => Found::Steps {
                steps: steps.iter(),
                buffer,
                entries: self.registry.entries(),
                packet: self.packet,
            },
            None => {
                self.selectors.clear();
                self.selectors
                    .push(Selector::LinkType(self.packet.link_type));
                Found::Ahead {
                    packet: self.packet,
                    registry: self.registry,
                    plan: self.plan,
                    keys: Keys(recycle(self.keys.pop().unwrap_or_default())),
                    pool: self.keys,
                    selectors: self.selectors,
                    range: 0..self.packet.data.len(),
                    missing: (self.packet.original_len as usize)
                        .saturating_sub(self.packet.data.len()),
                    verifiable: true,
                    parent: None,
                    left: MAX_LAYERS,
                }
            }
        };
        PacketLayers {
            connection: self.connection,
            source,
        }
    }
}

/// The layers of a packet, outermost first. See [`PacketEvent::packet_layers`].
pub struct PacketLayers<'a> {
    connection: Link<'a>,
    source: Found<'a>,
}

enum Found<'a> {
    Steps {
        steps: std::slice::Iter<'a, Step>,
        buffer: &'a Buffer<'a>,
        entries: &'a [Entry],
        packet: &'a Packet<'a>,
    },
    /// Still to be looked for.
    Ahead {
        packet: &'a Packet<'a>,
        registry: &'a Registry,
        plan: &'a Plan,
        keys: Keys<'a>,
        /// Where the memory of `keys` goes back to.
        pool: &'a mut Vec<Vec<Key<'static>>>,
        selectors: &'a mut Vec<Selector>,
        range: Range<usize>,
        /// These two as in `Walk::run`.
        missing: usize,
        verifiable: bool,
        parent: Option<ProtocolId>,
        left: usize,
    },
}

impl<'a> Iterator for PacketLayers<'a> {
    type Item = Notice<'a, Layer<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        let mut notice = self.find_next()?;
        notice.connection = self.connection;
        Some(notice)
    }
}

impl<'a> PacketLayers<'a> {
    fn find_next(&mut self) -> Option<Notice<'a, Layer<'a>>> {
        match &mut self.source {
            Found::Steps {
                steps,
                buffer,
                entries,
                packet,
            } => steps.find_map(|step| match step {
                Step::Layer { place, error, .. } => {
                    let entry = &entries[place.entry];
                    Some(layer(entry, buffer, *place, *error, packet))
                }
                Step::Undissected { .. } => None,
            }),
            Found::Ahead {
                packet,
                registry,
                plan,
                keys,
                selectors,
                range,
                missing,
                verifiable,
                parent,
                left,
                ..
            } => {
                if range.start >= range.end || *left == 0 {
                    return None;
                }
                *left -= 1;
                let data = &packet.data[range.clone()];
                let context = ProbeContext {
                    parent: *parent,
                    link_type: packet.link_type,
                    keys,
                };
                let Some(index) = registry.find_index(selectors, data, context) else {
                    *left = 0;
                    return None;
                };
                let entry = &registry.entries()[index];
                let offset = range.start;
                let none: (&[EventId], _) = (&[], &mut Vec::new());
                let parsed = parse(
                    entry,
                    data,
                    offset,
                    packet,
                    keys,
                    selectors,
                    (missing, verifiable),
                    plan.verify,
                    none,
                );
                *parent = Some(entry.protocol);
                let place = Place {
                    depth: 0,
                    offset,
                    len: data.len(),
                    entry: index,
                    payload: payload_of(&parsed.next, offset),
                };
                let error = parsed.next.as_ref().err().copied();
                // The rest of the payload is elsewhere.
                *verifiable &= !matches!(parsed.next, Ok(Next::Fragment(_)));
                let later = parsed.fragment.unwrap_or(UNPLACED).offset != 0;
                *range = match parsed.next {
                    _ if plan.stop[index] || parsed.segment.is_some() => 0..0,
                    // Only a first fragment makes sense alone.
                    Ok(Next::Fragment(_)) if later => 0..0,
                    Ok(Next::Payload(p) | Next::Fragment(p)) => offset + p.start..offset + p.end,
                    Ok(Next::Done) | Err(_) => 0..0,
                };
                let whole = Buffer {
                    data: packet.data,
                    pieces: None,
                    outer: None,
                    depth: 0,
                    verifiable: true,
                };
                Some(layer(entry, &whole, place, error, packet))
            }
        }
    }
}

impl Drop for Found<'_> {
    fn drop(&mut self) {
        if let Self::Ahead { keys, pool, .. } = self {
            pool.push(recycle(std::mem::take(&mut keys.0)));
        }
    }
}

/// Empties a vector and changes the lifetime of its items, keeping its memory.
/// `A` and `B` are the same type but for lifetimes.
pub(crate) fn recycle<A, B>(mut items: Vec<A>) -> Vec<B> {
    items.clear();
    // Collecting in place reuses the allocation. The standard library does not
    // promise this, so a test checks it.
    items
        .into_iter()
        .map(|_| unreachable!("the vector is empty"))
        .collect()
}
