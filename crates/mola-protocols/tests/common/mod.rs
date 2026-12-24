//! Helpers shared by the protocol tests.

#![allow(dead_code)] // Not every test file uses all of them.

use mola_core::*;
use mola_protocols::tcp;

/// An event, copied so that it can be kept and compared.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    pub packet: u64,
    pub timestamp: Option<Timestamp>,
    pub origin: Origin<'static>,
    pub kind: EventKind,
}

#[derive(Debug, Clone, PartialEq)]
pub enum EventKind {
    Layer(Layer<'static>),
    Undissected {
        reason: UndissectedReason,
        offset: usize,
        len: usize,
    },
    Discarded(Discard),
    Connection(ConnectionInfo),
    ConnectionEnded(ConnectionEnd),
    StreamData(StreamData<'static>),
    StreamGap(StreamGap),
    StreamEnd(StreamEnd),
}

fn keep<T>(events: &mut Vec<Event>, notice: &Notice<'_, T>, kind: EventKind) {
    events.push(Event {
        packet: notice.packet,
        timestamp: notice.timestamp,
        origin: notice.origin.clone().into_owned(),
        kind,
    });
}

/// Keeps what is found in packets: layers, leftovers and discarded payloads.
pub fn keep_layers(registry: Registry) -> Pair<Vec<Event>> {
    pair(registry, Vec::new()).inspect(|i| {
        i.layers(|events: &mut Vec<Event>, e| {
            keep(events, e, EventKind::Layer(e.what.clone().into_owned()));
        })
        .leftovers(|events, e| {
            let Undissected {
                reason,
                offset,
                len,
            } = e.what;
            let kind = EventKind::Undissected {
                reason,
                offset,
                len,
            };
            keep(events, e, kind);
        })
        .discards(|events, e| {
            keep(events, e, EventKind::Discarded(e.what));
        })
    })
}

/// Keeps what happens to the connections of the graph's nodes.
pub fn connection_events(g: &GraphBuilder<Vec<Event>>) {
    g.on(CONNECTION_PACKET, |events, e| {
        keep(events, e, EventKind::Connection(e.what));
    });
    g.on(CONNECTION_END, |events, e| {
        keep(events, e, EventKind::ConnectionEnded(e.what));
    });
}

/// Keeps what happens to connections.
pub fn keep_connections(tap: Pair<Vec<Event>>) -> Pair<Vec<Event>> {
    tap.on(CONNECTION_PACKET, |events, e| {
        keep(events, e, EventKind::Connection(e.what));
    })
    .on(CONNECTION_END, |events, e| {
        keep(events, e, EventKind::ConnectionEnded(e.what));
    })
}

/// Keeps what streams carry.
pub fn keep_streams(tap: Pair<Vec<Event>>) -> Pair<Vec<Event>> {
    tap.on(tcp::STREAM_DATA, |events, e| {
        let data = StreamData {
            bytes: e.bytes.to_vec().into(),
            ..e.what
        };
        keep(events, e, EventKind::StreamData(data));
    })
    .on(tcp::STREAM_GAP, |events, e| {
        keep(events, e, EventKind::StreamGap(e.what));
    })
    .on(tcp::STREAM_END, |events, e| {
        keep(events, e, EventKind::StreamEnd(e.what));
    })
}

fn packet(link_type: LinkType, data: &[u8]) -> Packet<'_> {
    Packet {
        number: 1,
        timestamp: None,
        link_type,
        interface: 0,
        original_len: data.len() as u32,
        checksums: Checksums::Unknown,
        data,
    }
}

/// Analyzes one packet with every built-in protocol.
pub fn run_on(link_type: LinkType, data: &[u8]) -> Vec<EventKind> {
    let mut mola = keep_layers(mola_protocols::registry()).build().unwrap();
    mola.process(&packet(link_type, data));
    mola.finish().into_iter().map(|e| e.kind).collect()
}

pub fn run(data: &[u8]) -> Vec<EventKind> {
    run_on(LinkType::ETHERNET, data)
}

/// Whether a packet passes a filter of one graph.
pub fn passes(graph: Graph, link_type: LinkType, data: &[u8]) -> bool {
    let mut mola = pair(mola_protocols::registry(), false)
        .graph(|g| g.include(graph))
        .on(PACKET, |passed, _| *passed = true)
        .build()
        .unwrap();
    mola.process(&packet(link_type, data));
    mola.finish()
}

pub fn layers<'a>(events: &'a [EventKind]) -> Vec<&'a Layer<'static>> {
    let layer = |event: &'a EventKind| match event {
        EventKind::Layer(layer) => Some(layer),
        _ => None,
    };
    events.iter().filter_map(layer).collect()
}

pub fn names(events: &[EventKind]) -> Vec<&'static str> {
    layers(events).iter().map(|l| l.protocol.name()).collect()
}

/// The fields by name, for comparison at a glance.
pub fn fields(layer: &Layer<'_>) -> Vec<(&'static str, Value<'static>)> {
    let field = |f: &Field<'_>| (f.id().name(), f.value().into_owned());
    layer.fields().iter().map(field).collect()
}

/// Cuts and corrupts a packet in many ways, and reads every value each time.
/// Panics if a dissector does, or if a field lies outside the packet.
pub fn torture(link_type: LinkType, packet: &[u8]) {
    let check = |data: &[u8]| {
        for layer in layers(&run_on(link_type, data)) {
            for field in layer.fields() {
                assert!(field.range().end <= data.len());
            }
        }
    };
    for cut in 0..packet.len() {
        check(&packet[..cut]);
    }
    for at in 0..packet.len() {
        for value in [0, 1, 0x0f, 0x40, 0x60, 0x7f, 0x80, 0xf0, 0xff] {
            let mut corrupt = packet.to_vec();
            corrupt[at] = value;
            check(&corrupt);
        }
    }
}

/// Spreads traffic over workers by addresses, ports and protocol, the same in both
/// directions, from the first layer with ports.
///
/// Stacks of Ethernet, with a VLAN tag or not, IPv4 or IPv6, then TCP or UDP are read
/// at fixed offsets; so are raw IP and Linux cooked captures. ICMP and other protocols
/// without ports go by their addresses. A walked key comes last, for everything else.
pub fn distribution_keys() -> Vec<mola_core::DistributionKey> {
    use mola_core::DistributionKey;
    use mola_protocols::sll::{self, v2::SLL2};
    use mola_protocols::{ethernet, icmp, icmpv6, ipv4, ipv6, tcp, udp, vlan};
    let mut keys = Vec::new();
    let ethernet = DistributionKey::stack()
        .start(ethernet::ETHERNET)
        .unkeyed()
        .maybe(vlan::VLAN)
        .unkeyed();
    let links = [
        Some(ethernet),
        None,
        Some(DistributionKey::stack().start(sll::SLL).unkeyed()),
        Some(DistributionKey::stack().start(SLL2).unkeyed()),
    ];
    for link in links {
        for ip in [ipv4::IPV4, ipv6::IPV6] {
            let base = match &link {
                Some(link) => link.clone().then(ip),
                None => DistributionKey::stack().start(ip),
            };
            keys.push(base.clone().then(tcp::TCP).into());
            keys.push(base.clone().then(udp::UDP).into());
            keys.push(base.into());
        }
    }
    keys.push(
        DistributionKey::new()
            .pair(ipv4::SRC, ipv4::DST)
            .pair(ipv6::SRC, ipv6::DST)
            .pair(tcp::SRC_PORT, tcp::DST_PORT)
            .pair(udp::SRC_PORT, udp::DST_PORT)
            .stop_after([tcp::TCP, udp::UDP, icmp::ICMP, icmpv6::ICMPV6]),
    );
    keys
}

/// An engine with one tap, as most tests need: [`finish`](Self::finish) gives the tap's
/// state back, and the rest is the engine's.
pub struct One<C> {
    mola: Mola,
    tap: TapHandle<C>,
}

/// Builds an engine with this one tap.
pub fn one<C: Send + 'static, K: Threads, T>(
    builder: Builder<T>,
    tap: Tap<C, K>,
) -> Result<One<C>, BuildError> {
    let (builder, tap) = builder.tap(tap);
    Ok(One {
        mola: builder.build()?,
        tap,
    })
}

impl<C: 'static> One<C> {
    pub fn finish(self) -> C {
        self.mola.finish().take(self.tap)
    }

    pub fn state(&self) -> &C {
        self.mola.state_of(self.tap)
    }

    pub fn state_mut(&mut self) -> &mut C {
        self.mola.state_of_mut(self.tap)
    }
}

impl<C> std::ops::Deref for One<C> {
    type Target = Mola;

    fn deref(&self) -> &Mola {
        &self.mola
    }
}

impl<C> std::ops::DerefMut for One<C> {
    fn deref_mut(&mut self) -> &mut Mola {
        &mut self.mola
    }
}

/// An engine's setup and one tap's, for helpers that callers add to: callbacks go to the
/// tap, settings to the engine.
pub struct Pair<C, T = PerWorker> {
    pub builder: Builder<T>,
    pub tap: Tap<C, PerWorker>,
}

/// The setup of an engine with these protocols and a tap with this state, copied for
/// each worker if there are several.
pub fn pair<C: Clone + Send + Sync + 'static>(registry: Registry, state: C) -> Pair<C> {
    Pair {
        builder: Mola::new(registry),
        tap: Tap::per_worker(move |_| state.clone()),
    }
}

impl<C: Send + 'static, T> Pair<C, T> {
    pub fn on<E: IntoEvent>(
        mut self,
        event: E,
        callback: impl for<'a, 'b> Fn(&'b mut C, &'b mut <E::Event as EventType>::Data<'a>)
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.tap = self.tap.on(event, callback);
        self
    }

    pub fn inspect(mut self, inspect: impl FnOnce(Inspect<C>) -> Inspect<C>) -> Self {
        self.tap = self.tap.inspect(inspect);
        self
    }

    pub fn graph(mut self, build: impl FnOnce(&GraphBuilder<C>)) -> Self {
        self.tap = self.tap.graph(build);
        self
    }

    /// Changes the engine's setup.
    pub fn engine(mut self, change: impl FnOnce(Builder<T>) -> Builder<T>) -> Self {
        self.builder = change(self.builder);
        self
    }

    pub fn defragment(self) -> Self {
        self.engine(Builder::defragment)
    }

    pub fn verify_checksums(self) -> Self {
        self.engine(Builder::verify_checksums)
    }

    pub fn stop_after(self, protocols: impl IntoIterator<Item = ProtocolId>) -> Self {
        self.engine(|builder| builder.stop_after(protocols))
    }

    pub fn connection_limits(self, limits: ConnectionLimits) -> Self {
        self.engine(|builder| builder.connection_limits(limits))
    }

    pub fn fragment_limits(self, limits: ReassemblyLimits) -> Self {
        self.engine(|builder| builder.fragment_limits(limits))
    }

    pub fn memory(self, bytes: usize) -> Self {
        self.engine(|builder| builder.memory(bytes))
    }

    /// Adds another tap.
    pub fn tap<D: Send + 'static, K: Threads>(
        self,
        tap: Tap<D, K>,
    ) -> (Pair<C, K::With<T>>, TapHandle<D>) {
        let (builder, handle) = self.builder.tap(tap);
        let pair = Pair {
            builder,
            tap: self.tap,
        };
        (pair, handle)
    }

    pub fn build(self) -> Result<One<C>, BuildError> {
        one(self.builder, self.tap)
    }
}

impl<C: Send + 'static> Pair<C> {
    /// For workers.
    pub fn parallel(
        self,
        workers: usize,
        keys: impl IntoIterator<Item = DistributionKey>,
    ) -> Result<Workers<C>, BuildError> {
        let (builder, tap) = self.builder.tap(self.tap);
        let parallel = builder.parallel(workers, keys)?;
        Ok(Workers { parallel, tap })
    }
}

/// Workers with one tap, whose states each run gives back.
pub struct Workers<C> {
    parallel: Parallel,
    tap: TapHandle<C>,
}

/// What came of a run of [`Workers`].
pub struct Run<C, E> {
    /// The tap's state in each worker.
    pub states: Vec<C>,
    pub error: Option<E>,
}

impl<C: 'static> Workers<C> {
    pub fn run<K: Capture>(&self, capture: &mut K) -> Result<Run<C, K::Error>, WorkerPanicked> {
        let error = self.parallel.run(capture)?.error;
        let states = self.parallel.take(self.tap);
        Ok(Run { states, error })
    }

    pub fn seed(mut self, seed: u64) -> Self {
        self.parallel = self.parallel.seed(seed);
        self
    }

    pub fn fixed_offsets(mut self, on: bool) -> Self {
        self.parallel = self.parallel.fixed_offsets(on);
        self
    }

    pub fn distribute_only<G: Into<Graph>>(
        mut self,
        graphs: impl IntoIterator<Item = G>,
    ) -> Result<Self, BuildError> {
        self.parallel = self.parallel.distribute_only(graphs)?;
        Ok(self)
    }
}

impl<C> std::ops::Deref for Workers<C> {
    type Target = Parallel;

    fn deref(&self) -> &Parallel {
        &self.parallel
    }
}
