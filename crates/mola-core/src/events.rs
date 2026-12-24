//! The events that an application can register callbacks for.
//!
//! Each is a constant that says what its callbacks get. Those here are global;
//! a protocol declares its own, as an [`EventId`], has an [`OnLayer`] for its
//! layers, and an [`OnStreamData`] if it provides streams.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::ops::{Deref, Range};

use crate::connection::{Connection, Link, Stream};
use crate::connections::Id;

use crate::drops::Rule;
use crate::keys::Key;
use crate::mola::{Marks, Nodes, Steps};
use crate::panics;
use crate::stack::Stack;
use crate::stream_stack::StreamStack;
use crate::{
    ConnectionEnd, ConnectionId, ConnectionInfo, Discard, EventId, FieldId, FlowKey, Layer, Origin,
    PacketEvent, Panicked, ProtocolId, ReadAs, StackEntry, StreamConflict, StreamData, StreamEnd,
    StreamGap, StreamOutOfOrder, StreamRetransmission, Timestamp, UndissectedReason, Value,
};

/// Something that happened, and where.
///
/// Gives direct access to the fields and methods of [`what`](Self::what).
#[derive(Debug, Clone)]
pub struct Notice<'a, T> {
    /// The [`number`](crate::Packet::number) of the packet that caused it. For a
    /// timeout, the packet that made time pass.
    pub packet: u64,
    /// The time it happened, if known.
    pub timestamp: Option<Timestamp>,
    /// Which bytes offsets and ranges refer to.
    pub origin: Origin<'a>,
    /// What happened.
    pub what: T,
    pub(crate) connection: Link<'a>,
    pub(crate) path: StreamStack<'a>,
    pub(crate) choice: Option<&'a Cell<Option<ReadAs>>>,
    pub(crate) marks: Marks<'a>,
    pub(crate) steps: Steps<'a>,
    pub(crate) nodes: Nodes<'a>,
}

impl<'a, T> Notice<'a, T> {
    /// The [labels](crate::NodeMut::label) that the calling tap's filter gave the
    /// packet's layers, outermost first, each once: those of the nodes on the way that
    /// the packet took through the filter's graph. With several ways, the one that ends
    /// last counts.
    ///
    /// None without a filter or labels, nor for the events of a connection that no
    /// packet of its own caused, such as those of one that timed out.
    ///
    /// ```
    /// # use mola_core::*;
    /// # fn example(registry: Registry, graph: Graph, ip: ProtocolId) -> Tap<Vec<String>> {
    /// Tap::new(Vec::new()).graph(|g| g.include(graph)).on(OnLayer::new(ip), |log: &mut Vec<String>, layer| {
    ///     let labels: Vec<_> = layer.labels().collect();
    ///     log.push(labels.join(" "));
    /// })
    /// # }
    /// ```
    pub fn labels(&self) -> impl Iterator<Item = &'static str> + 'a {
        self.marks.labels(self.bit())
    }

    /// The bit of the tap whose callback runs.
    fn bit(&self) -> u64 {
        self.asks().map_or(0, |asks| asks.current.get())
    }

    /// The layer that matched the node with this label in the calling tap's filter.
    pub fn layer_at(&self, label: &str) -> Option<Layer<'a>> {
        self.marks.layer(self.bit(), label)
    }

    /// A value of that layer, such as the address of the inner IP in a tunnel:
    ///
    /// ```
    /// # use mola_core::*;
    /// # fn example(notice: &Notice<'_, ()>, src: FieldId) {
    /// let inner = notice.value_at("inner", src);
    /// # }
    /// ```
    pub fn value_at(&self, label: &str, field: FieldId) -> Option<Value<'a>> {
        self.marks.layer(self.bit(), label)?.lasting_value(field)
    }

    /// Whose traffic this is, up to the layer with this label: the protocols of the layers
    /// on the calling tap's graph's way there, and the keys of that layer and of those
    /// that [add to connections](crate::NodeMut::adds_connection). Both directions of a flow have equal keys.
    ///
    /// ```
    /// # use mola_core::*;
    /// # fn example(notice: &Notice<'_, ()>) -> Option<()> {
    /// // The inner flow of a tunnel, whatever the tunnel, in this direction alone.
    /// let key = notice.key_at("inner")?.without_label("outer").one_way();
    /// # Some(())
    /// # }
    /// ```
    pub fn key_at(&self, label: &str) -> Option<FlowKey> {
        self.marks.key(self.bit(), label)
    }

    /// The calling tap is done with this flow, as far as the layer with this label: it
    /// gets no more packets with the same [key](Self::key_at) there, nor their events,
    /// from the next packet on, until the flow is idle for a while; see
    /// [`ConnectionLimits::drop_idle`](crate::ConnectionLimits::drop_idle). Other taps
    /// still get them. If that layer is the event's connection's or one below it, the
    /// connection is [skipped](crate::Connection::skip) too.
    ///
    /// The label can also be of a stream node, such as HTTP/2 after TLS: then the stream
    /// of the event's [stack](Self::stack) that the node took is
    /// [skipped](crate::Stream::skip), with what is inside it.
    ///
    /// Returns false if the label names no layer of this packet, nor a stream of the
    /// event.
    ///
    /// ```
    /// # use mola_core::*;
    /// # fn example(registry: Registry, graph: Graph, request: EventId) -> Tap<u64> {
    /// // Ten events in all; after that, each inner flow is dropped as it comes.
    /// Tap::new(0).graph(|g| g.include(graph)).on(request, |count: &mut u64, event| {
    ///     *count += 1;
    ///     if *count >= 10 {
    ///         event.drop_at("inner");
    ///     }
    /// })
    /// # }
    /// ```
    pub fn drop_at(&self, label: &str) -> bool {
        let Some(asks) = self.asks() else {
            return false;
        };
        let connection = self.connection();
        self.marks.drop_at(asks, label, (connection, self.path))
    }

    /// The calling tap is done with the flow of this key, as [`drop_at`](Self::drop_at)
    /// with the key's label, or [`PacketLayer::drop`](crate::PacketLayer::drop) at the
    /// key's layer, but the key can leave out layers, so that it drops more than this
    /// flow, or be [one way](FlowKey::one_way), so that it drops this direction alone; a
    /// one-way drop does not skip the connection.
    ///
    /// The key is from [`key_at`](Self::key_at) or
    /// [`PacketLayer::key`](crate::PacketLayer::key) for the same tap, of this packet or
    /// an earlier one. Returns false if it is not, or if a key of a label leaves out a
    /// label that the tap's filter does not have.
    ///
    /// Rules are kept by each worker of a [parallel](crate::Parallel) run: they drop
    /// what the worker that made them gets.
    ///
    /// ```
    /// # use mola_core::*;
    /// # fn example(notice: &Notice<'_, ()>) -> Option<()> {
    /// // Through any tunnel, IPv4 or IPv6.
    /// let key = notice.key_at("inner")?.without_label("outer4").without_label("outer6");
    /// notice.drop(key);
    /// # Some(())
    /// # }
    /// ```
    pub fn drop(&self, key: FlowKey) -> bool {
        if matches!(key.origin(), Some(crate::keys::KeyOrigin::Layers(_))) {
            return self.stack().drop_key(key);
        }
        let Some(asks) = self.asks() else {
            return false;
        };
        self.marks.drop(asks, key, self.connection())
    }

    /// The connection that this is about, or that carries it: both sides' addresses
    /// and ports, and what was counted so far. `None` if
    /// [`connection_id`](Self::connection_id) is.
    ///
    /// ```
    /// # use mola_core::*;
    /// # fn example(registry: Registry) -> Tap<Vec<String>> {
    /// Tap::new(Vec::new()).on(CONNECTION_END, |log: &mut Vec<String>, end| {
    ///     if let Some(connection) = end.connection() {
    ///         let (from, to) = (connection.initiator(), connection.responder());
    ///         log.push(format!("{from} to {to}: {:?}", connection.bytes()));
    ///     }
    /// })
    /// # }
    /// ```
    pub fn connection(&self) -> Option<Connection<'_>> {
        self.connection.get()
    }

    /// The connection that this is about, or that carries it, if connections of
    /// that protocol are tracked. They are if an event about connections or
    /// streams is registered, or one of a protocol that can be in streams.
    ///
    /// The layer that carries a connection, such as TCP's, is reported before its
    /// connection is known, so its own events have none.
    pub fn connection_id(&self) -> Option<ConnectionId> {
        self.connection.id()
    }

    /// Which of the streams in this connection it is in or about, if a protocol there
    /// carries several at once and numbers them, as HTTP/2 does. Also for events of
    /// whatever is inside such a stream. If that numbers streams of its own, this is
    /// the innermost number. Numbers are only unique within their connection.
    pub fn stream_id(&self) -> Option<u64> {
        self.path.stream()
    }

    /// The protocols that this sits on, outermost first, up to the one whose event it
    /// is: the layers of the packet that caused it, then those of streams. See
    /// [`Stack`].
    ///
    /// ```
    /// # use mola_core::*;
    /// # fn example(registry: Registry, request: EventId) -> Tap<Vec<String>> {
    /// // Such as "ethernet > ipv4 > tcp > tls > http2 > http2[5]".
    /// Tap::new(Vec::new()).on(request, |log: &mut Vec<String>, event| {
    ///     log.push(event.stack().to_string());
    /// })
    /// # }
    /// ```
    pub fn stack(&self) -> Stack<'a> {
        Stack::new(self.steps, self.path, self.connection, self.marks)
    }

    /// The innermost numbered stream that this is in or about, such as an HTTP/2
    /// stream, if there is one and its connection is tracked. See
    /// [`stream_id`](Self::stream_id).
    pub fn stream(&self) -> Option<Stream<'_>> {
        Stream::new(self.connection()?, self.path)
    }

    /// Says how to read what comes next in this connection: as some protocol, or as
    /// whatever its first bytes [look like](ReadAs::Guess).
    ///
    /// ```
    /// # use mola_core::*;
    /// # fn example(registry: Registry, ours: ProtocolId) -> Tap<()> {
    /// Tap::new(Default::default()).on(CONNECTION_START, move |_, start| {
    ///     let Some(to) = start.connection().map(|c| c.responder()) else {
    ///         return;
    ///     };
    ///     if to.port() == Some(9000) {
    ///         start.read_as(ours);
    ///     } else {
    ///         start.read_as(Guess);
    ///     }
    /// })
    /// # }
    /// ```
    ///
    /// Works in events that say so, and does nothing in others:
    ///
    /// - [`CONNECTION_START`], where it goes before the connection's port.
    /// - Events of protocols that make way for another one, such as a proxy's tunnel.
    ///   What comes next is left alone if no callback asks for it.
    /// - Events of protocols that carry another one in a form of their own, such as
    ///   encrypted. This is then about what is inside.
    ///
    /// The other protocol's events then happen as usual, for the same connection, if
    /// they are registered. [`STREAM_UNRECOGNIZED`] happens if there is no
    /// such protocol. If several callbacks ask, the last one counts. At most
    /// [`MAX_LAYERS`](crate::MAX_LAYERS) protocols can follow each other.
    pub fn read_as(&self, protocol: impl Into<ReadAs>) {
        if let Some(choice) = self.choice {
            choice.set(Some(protocol.into()));
        }
    }
}

impl<T> Deref for Notice<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.what
    }
}

/// A connection that was just seen for the first time.
#[derive(Debug, Clone)]
pub struct ConnectionStart<'a> {
    /// Which connection, and which side sent this first packet.
    pub connection: ConnectionInfo,
    pub(crate) keys: &'a [Key<'a>],
}

impl ConnectionStart<'_> {
    /// A key field of the packet, such as an address or a port, from the layer
    /// that carries the connection or the nearest one below that has it.
    pub fn key(&self, id: FieldId) -> Option<Value<'_>> {
        self.keys
            .iter()
            .rev()
            .find(|k| k.id() == id)
            .map(Key::value)
    }
}

/// Bytes that were left over, with nothing to analyze them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Undissected {
    /// Why.
    pub reason: UndissectedReason,
    /// Where they start; see [`Notice::origin`].
    pub offset: usize,
    /// How many there are.
    pub len: usize,
}

/// An event that a protocol declares, about some bytes of a layer, or of a stream.
/// A stream has no layers, so `layer` is then just those bytes and their fields.
///
/// Gives direct access to the fields of the [`layer`](Self::layer).
#[derive(Debug, Clone)]
pub struct ProtocolEvent<'a> {
    /// Which event.
    pub id: EventId,
    /// Where the bytes it is about are; see [`Notice::origin`].
    pub range: Range<usize>,
    /// Those bytes.
    pub bytes: &'a [u8],
    /// The layer it happened in.
    pub layer: Layer<'a>,
}

impl<'a> Deref for ProtocolEvent<'a> {
    type Target = Layer<'a>;

    fn deref(&self) -> &Layer<'a> {
        &self.layer
    }
}

/// Workers share callbacks, so they cannot change what they capture; they change
/// the state of their tap, `S`.
type Function<S, E> =
    dyn for<'a, 'b> Fn(&'b mut S, &'b mut <E as EventType>::Data<'a>) + Send + Sync;

/// Which taps are done with which connections, as callbacks say.
#[derive(Debug)]
pub struct Asks {
    /// The bit of the tap whose callback runs now: the application's own,
    /// unless a callback of another tap runs.
    pub(crate) current: Cell<u64>,
    /// Connections, or streams in them, that taps are done with, since the engine
    /// last looked.
    skips: RefCell<Vec<Asked>>,
    /// Flows that taps dropped, since the engine last looked.
    drops: RefCell<Vec<(u64, Rule)>>,
    /// Whether either has any, which is checked after every callback.
    any: Cell<bool>,
}

/// A connection, or a stream in it, that a tap is done with.
#[derive(Debug)]
pub(crate) struct Asked {
    pub key: Id,
    /// The stream, as [`StreamStack::stream_entries`] names it; none for the whole connection.
    pub stream: Option<Box<[StackEntry]>>,
    /// The tap's bit.
    pub bit: u64,
}

impl Default for Asks {
    fn default() -> Self {
        Self {
            current: Cell::new(bit(None)),
            skips: RefCell::new(Vec::new()),
            drops: RefCell::new(Vec::new()),
            any: Cell::new(false),
        }
    }
}

impl Asks {
    /// The tap of the callback that runs now is done with this connection, or with
    /// this stream in it.
    pub(crate) fn skip(&self, key: Id, stream: Option<Box<[StackEntry]>>) {
        self.skip_for(self.current.get(), key, stream);
    }

    /// The same for the tap with this bit.
    pub(crate) fn skip_for(&self, bit: u64, key: Id, stream: Option<Box<[StackEntry]>>) {
        self.skips.borrow_mut().push(Asked { key, stream, bit });
        self.any.set(true);
    }

    /// The tap of the callback that runs now drops this flow.
    pub(crate) fn drop_flow(&self, rule: (u64, Rule)) {
        self.drops.borrow_mut().push(rule);
        self.any.set(true);
    }

    /// Whether any tap said so, since the last time they were taken.
    pub(crate) fn any(&self) -> bool {
        self.any.get()
    }

    /// The flows that taps dropped, and forgets them.
    /// The rules in streams that taps made since, leaving the others.
    pub(crate) fn take_stream_drops(&self) -> Vec<(u64, Rule)> {
        let mut drops = self.drops.borrow_mut();
        if drops.is_empty() {
            return Vec::new();
        }
        let (streams, others) = drops
            .drain(..)
            .partition(|(_, rule)| matches!(rule.at, crate::drops::At::Streams(..)));
        *drops = others;
        streams
    }

    pub(crate) fn take_drops(&self) -> Vec<(u64, Rule)> {
        self.any.set(!self.skips.borrow().is_empty());
        self.drops.take()
    }

    /// The taps that are done with this connection, since the last time they
    /// were taken.
    pub(crate) fn of(&self, key: &Id) -> u64 {
        let skips = self.skips.borrow();
        let ours = skips.iter().filter(|a| a.key == *key && a.stream.is_none());
        ours.fold(0, |bits, asked| bits | asked.bit)
    }

    /// The taps that are done with a stream that `path` is within, since the last
    /// time they were taken.
    pub(crate) fn of_stream(&self, key: &Id, path: StreamStack<'_>) -> u64 {
        let skips = self.skips.borrow();
        let ours = skips
            .iter()
            .filter(|a| a.key == *key && a.stream.as_ref().is_some_and(|s| path.is_within(s)));
        ours.fold(0, |bits, asked| bits | asked.bit)
    }

    /// The connections and streams that taps are done with, and forgets them.
    pub(crate) fn take(&self) -> Vec<Asked> {
        self.any.set(!self.drops.borrow().is_empty());
        self.skips.take()
    }
}

/// What callbacks get, as far as saying whose they are goes.
pub trait Asking {
    #[doc(hidden)]
    fn asks(&self) -> Option<&Asks>;

    /// The node of graph `graph` that took the event's own layer, if one did.
    #[doc(hidden)]
    fn taken(&self, _graph: usize) -> Option<u8> {
        None
    }
}

impl<T> Asking for Notice<'_, T> {
    fn asks(&self) -> Option<&Asks> {
        let asks = self.connection.asks().or(self.marks.asks());
        asks.or(self.steps.asks())
    }

    fn taken(&self, graph: usize) -> Option<u8> {
        let remembered = self
            .connection
            .get()
            .and_then(|of| of.facts.nodes.as_deref());
        self.nodes.taken(graph, self.path, remembered)
    }
}

/// The state of a [tap](crate::Tap), or nothing once it was taken.
pub(crate) type Slot = Option<Box<dyn Any + Send>>;

/// The states of a run: the application's own, and one for each tap.
pub(crate) struct States<S> {
    pub main: S,
    pub taps: Vec<Slot>,
    /// The taps whose callbacks are called now, a bit each: the application's
    /// own first.
    pub active: u64,
}

impl<S> States<S> {
    pub fn new(main: S, taps: Vec<Slot>) -> Self {
        Self {
            main,
            taps,
            active: u64::MAX,
        }
    }
}

/// The bit of tap `tap`, or of the application's own for `None`.
pub(crate) fn bit(tap: Option<usize>) -> u64 {
    tap.map_or(1, |tap| 2 << tap)
}

/// A callback of a tap, given the tap's slot.
type OfTap<E> = dyn for<'a, 'b> Fn(&'b mut Slot, &'b mut <E as EventType>::Data<'a>) + Send + Sync;

/// Whose state a callback works with.
enum Of<S, E: EventType> {
    Main(Box<Function<S, E>>),
    Tap(Box<OfTap<E>>),
}

/// Where in its graph a callback waits for its event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum At {
    /// Wherever it happens.
    Anywhere,
    /// Where a node of this graph took the event's layer.
    Graph(usize),
    /// Where this node of this graph took it.
    Node(usize, u8),
}

/// A graph whose index is not known yet.
pub(crate) const UNPLACED: usize = usize::MAX;

/// A registered callback.
pub struct Callback<S, E: EventType> {
    function: Of<S, E>,
    /// Which tap it is of, if it is of one.
    tap: usize,
    /// The bit of that tap.
    bit: u64,
    /// Whether its panics are caught.
    catches: bool,
    at: At,
}

impl<S, E: EventType> Callback<S, E> {
    pub(crate) fn new(function: Box<Function<S, E>>) -> Self {
        Self {
            function: Of::Main(function),
            tap: 0,
            bit: bit(None),
            catches: false,
            at: At::Anywhere,
        }
    }

    /// The same, waiting for its event there.
    pub(crate) fn at(mut self, at: At) -> Self {
        self.at = at;
        self
    }

    /// A callback of a tap, with a state of type `C`.
    pub(crate) fn of_tap<C: 'static>(
        function: impl for<'a, 'b> Fn(&'b mut C, &'b mut E::Data<'a>) + Send + Sync + 'static,
    ) -> Self {
        let function = move |slot: &mut Slot, data: &mut E::Data<'_>| {
            if let Some(state) = slot.as_mut().and_then(|state| state.downcast_mut::<C>()) {
                function(state, data);
            }
        };
        Self {
            function: Of::Tap(Box::new(function)),
            tap: 0,
            bit: 0,
            catches: false,
            at: At::Anywhere,
        }
    }

    /// The same callback of the application's state `S`, as one of a tap with that state.
    fn into_tap(self) -> Callback<(), E>
    where
        S: 'static,
    {
        let function = match self.function {
            Of::Main(function) => function,
            Of::Tap(_) => unreachable!("only callbacks of the application move to a tap"),
        };
        let callback = Callback::<(), E>::of_tap::<S>(move |state, data| function(state, data));
        callback.at(self.at)
    }

    /// The same callback, in an engine whose application state is `T`.
    fn moved<T>(self, tap: usize) -> Callback<T, E> {
        let Of::Tap(function) = self.function else {
            unreachable!("only callbacks of taps move");
        };
        Callback {
            function: Of::Tap(function),
            tap,
            bit: bit(Some(tap)),
            catches: self.catches,
            at: self.at,
        }
    }

    #[inline]
    pub(crate) fn call(&self, states: &mut States<S>, data: &mut E::Data<'_>) {
        if states.active & self.bit == 0 {
            return;
        }
        match self.at {
            At::Anywhere => {}
            At::Graph(graph) if data.taken(graph).is_some() => {}
            At::Node(graph, node) if data.taken(graph) == Some(node) => {}
            _ => return,
        }
        if self.catches {
            self.call_caught(states, data);
        } else {
            self.call_now(states, data);
        }
    }

    #[inline]
    fn call_now(&self, states: &mut States<S>, data: &mut E::Data<'_>) {
        match &self.function {
            Of::Main(function) => function(&mut states.main, data),
            Of::Tap(function) => {
                // Only events with a connection can skip it, so the others pay
                // nothing.
                if let Some(asks) = data.asks() {
                    asks.current.set(self.bit);
                }
                function(&mut states.taps[self.tap], data);
                if let Some(asks) = data.asks() {
                    asks.current.set(bit(None));
                }
            }
        }
    }

    // Out of line, so that runs without it do not pay for it.
    #[inline(never)]
    fn call_caught(&self, states: &mut States<S>, data: &mut E::Data<'_>) {
        panics::guard(None, || self.call_now(states, data));
        // In case it panicked before saying whose callbacks run.
        if let Some(asks) = data.asks() {
            asks.current.set(bit(None));
        }
    }
}

/// Callbacks for an event that each protocol has its own of.
type OfProtocol<S, E> = Vec<(ProtocolId, Callback<S, E>)>;

/// Every registered callback.
pub struct Callbacks<S> {
    pub(crate) packet: Vec<Callback<S, global::OnPacket>>,
    pub(crate) layer: OfProtocol<S, OnLayer>,
    pub(crate) protocol: Vec<(EventId, Callback<S, EventId>)>,
    pub(crate) undissected: Vec<Callback<S, global::OnUndissected>>,
    pub(crate) discarded: Vec<Callback<S, global::OnDiscarded>>,
    pub(crate) connection_start: Vec<Callback<S, global::OnConnectionStart>>,
    pub(crate) connection_packet: Vec<Callback<S, global::OnConnectionPacket>>,
    pub(crate) connection_end: Vec<Callback<S, global::OnConnectionEnd>>,
    pub(crate) stream_data: OfProtocol<S, OnStreamData>,
    pub(crate) stream_gap: OfProtocol<S, OnStreamGap>,
    pub(crate) stream_end: OfProtocol<S, OnStreamEnd>,
    pub(crate) stream_retransmission: OfProtocol<S, OnStreamRetransmission>,
    pub(crate) stream_out_of_order: OfProtocol<S, OnStreamOutOfOrder>,
    pub(crate) stream_conflict: OfProtocol<S, OnStreamConflict>,
    pub(crate) stream_unrecognized: Vec<Callback<S, global::OnStreamUnrecognized>>,
    pub(crate) panicked: Vec<Callback<S, global::OnPanicked>>,
}

impl<S> Default for Callbacks<S> {
    fn default() -> Self {
        Self {
            packet: Vec::new(),
            layer: Vec::new(),
            protocol: Vec::new(),
            undissected: Vec::new(),
            discarded: Vec::new(),
            connection_start: Vec::new(),
            connection_packet: Vec::new(),
            connection_end: Vec::new(),
            stream_data: Vec::new(),
            stream_gap: Vec::new(),
            stream_end: Vec::new(),
            stream_retransmission: Vec::new(),
            stream_out_of_order: Vec::new(),
            stream_conflict: Vec::new(),
            stream_unrecognized: Vec::new(),
            panicked: Vec::new(),
        }
    }
}

/// What a list of callbacks is for, to check where in a graph they can wait.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Kind {
    /// The layers of a protocol.
    Layer(ProtocolId),
    /// An event that a protocol declares.
    Event(EventId),
    /// A connection's start, packets and end.
    Connection,
    /// What a protocol's streams carry, and what happens to them.
    Stream(ProtocolId),
    /// Something about a whole packet, or about nothing in a graph.
    Whole,
}

impl<S> Callbacks<S> {
    /// Calls `visit` with what each callback is for, whose it is (`None` for the
    /// application's own), and where it waits, which it may change.
    pub(crate) fn visit(&mut self, visit: &mut dyn FnMut(Kind, Option<usize>, &mut At)) {
        fn all<S, E: EventType>(
            list: &mut [Callback<S, E>],
            kind: Kind,
            visit: &mut dyn FnMut(Kind, Option<usize>, &mut At),
        ) {
            for c in list {
                let owner = matches!(c.function, Of::Tap(_)).then_some(c.tap);
                visit(kind, owner, &mut c.at);
            }
        }
        fn keyed<S, K: Copy, E: EventType>(
            list: &mut [(K, Callback<S, E>)],
            kind: impl Fn(K) -> Kind,
            visit: &mut dyn FnMut(Kind, Option<usize>, &mut At),
        ) {
            for (key, c) in list {
                let owner = matches!(c.function, Of::Tap(_)).then_some(c.tap);
                visit(kind(*key), owner, &mut c.at);
            }
        }
        keyed(&mut self.layer, Kind::Layer, visit);
        keyed(&mut self.protocol, Kind::Event, visit);
        all(&mut self.packet, Kind::Whole, visit);
        all(&mut self.undissected, Kind::Whole, visit);
        all(&mut self.discarded, Kind::Whole, visit);
        all(&mut self.connection_start, Kind::Connection, visit);
        all(&mut self.connection_packet, Kind::Connection, visit);
        all(&mut self.connection_end, Kind::Connection, visit);
        keyed(&mut self.stream_data, Kind::Stream, visit);
        keyed(&mut self.stream_gap, Kind::Stream, visit);
        keyed(&mut self.stream_end, Kind::Stream, visit);
        keyed(&mut self.stream_retransmission, Kind::Stream, visit);
        keyed(&mut self.stream_out_of_order, Kind::Stream, visit);
        keyed(&mut self.stream_conflict, Kind::Stream, visit);
        all(&mut self.stream_unrecognized, Kind::Whole, visit);
        all(&mut self.panicked, Kind::Whole, visit);
    }

    /// These callbacks of the application's state, as those of a tap with that state.
    pub(crate) fn into_tap(self) -> Callbacks<()>
    where
        S: 'static,
    {
        fn all<S: 'static, E: EventType>(list: Vec<Callback<S, E>>) -> Vec<Callback<(), E>> {
            list.into_iter().map(Callback::into_tap).collect()
        }
        fn keyed<S: 'static, K, E: EventType>(
            list: Vec<(K, Callback<S, E>)>,
        ) -> Vec<(K, Callback<(), E>)> {
            list.into_iter().map(|(k, c)| (k, c.into_tap())).collect()
        }
        Callbacks {
            packet: all(self.packet),
            layer: keyed(self.layer),
            protocol: keyed(self.protocol),
            undissected: all(self.undissected),
            discarded: all(self.discarded),
            connection_start: all(self.connection_start),
            connection_packet: all(self.connection_packet),
            connection_end: all(self.connection_end),
            stream_data: keyed(self.stream_data),
            stream_gap: keyed(self.stream_gap),
            stream_end: keyed(self.stream_end),
            stream_retransmission: keyed(self.stream_retransmission),
            stream_out_of_order: keyed(self.stream_out_of_order),
            stream_conflict: keyed(self.stream_conflict),
            stream_unrecognized: all(self.stream_unrecognized),
            panicked: all(self.panicked),
        }
    }

    /// Adds callbacks of the same state after those already there.
    pub(crate) fn append(&mut self, mut other: Self) {
        self.packet.append(&mut other.packet);
        self.layer.append(&mut other.layer);
        self.protocol.append(&mut other.protocol);
        self.undissected.append(&mut other.undissected);
        self.discarded.append(&mut other.discarded);
        self.connection_start.append(&mut other.connection_start);
        self.connection_packet.append(&mut other.connection_packet);
        self.connection_end.append(&mut other.connection_end);
        self.stream_data.append(&mut other.stream_data);
        self.stream_gap.append(&mut other.stream_gap);
        self.stream_end.append(&mut other.stream_end);
        self.stream_retransmission
            .append(&mut other.stream_retransmission);
        self.stream_out_of_order
            .append(&mut other.stream_out_of_order);
        self.stream_conflict.append(&mut other.stream_conflict);
        self.stream_unrecognized
            .append(&mut other.stream_unrecognized);
        self.panicked.append(&mut other.panicked);
    }

    /// From now on, catches the panics of every callback.
    pub(crate) fn catch_panics(&mut self) {
        fn all<S, E: EventType>(list: &mut [Callback<S, E>]) {
            list.iter_mut().for_each(|callback| callback.catches = true);
        }
        fn of_protocol<S, E: EventType>(list: &mut OfProtocol<S, E>) {
            list.iter_mut().for_each(|(_, c)| c.catches = true);
        }
        of_protocol(&mut self.layer);
        self.protocol.iter_mut().for_each(|(_, c)| c.catches = true);
        all(&mut self.packet);
        all(&mut self.undissected);
        all(&mut self.discarded);
        all(&mut self.connection_start);
        all(&mut self.connection_packet);
        all(&mut self.connection_end);
        of_protocol(&mut self.stream_data);
        of_protocol(&mut self.stream_gap);
        of_protocol(&mut self.stream_end);
        of_protocol(&mut self.stream_retransmission);
        of_protocol(&mut self.stream_out_of_order);
        of_protocol(&mut self.stream_conflict);
        all(&mut self.stream_unrecognized);
        all(&mut self.panicked);
    }

    /// The bits of the taps that have callbacks.
    pub(crate) fn bits(&self) -> u64 {
        fn all<S, E: EventType>(list: &[Callback<S, E>]) -> u64 {
            list.iter().fold(0, |bits, c| bits | c.bit)
        }
        fn keyed<S, K, E: EventType>(list: &[(K, Callback<S, E>)]) -> u64 {
            list.iter().fold(0, |bits, (_, c)| bits | c.bit)
        }
        keyed(&self.layer)
            | keyed(&self.protocol)
            | all(&self.packet)
            | all(&self.undissected)
            | all(&self.discarded)
            | all(&self.connection_start)
            | all(&self.connection_packet)
            | all(&self.connection_end)
            | keyed(&self.stream_data)
            | keyed(&self.stream_gap)
            | keyed(&self.stream_end)
            | keyed(&self.stream_retransmission)
            | keyed(&self.stream_out_of_order)
            | keyed(&self.stream_conflict)
            | all(&self.stream_unrecognized)
            | all(&self.panicked)
    }

    /// Adds the callbacks of a tap, which is number `tap`, after those
    /// already there.
    pub(crate) fn add<C>(&mut self, other: Callbacks<C>, tap: usize) {
        fn all<S, C, E: EventType>(
            to: &mut Vec<Callback<S, E>>,
            from: Vec<Callback<C, E>>,
            tap: usize,
        ) {
            to.extend(from.into_iter().map(|c| c.moved(tap)));
        }
        fn keyed<S, C, K, E: EventType>(
            to: &mut Vec<(K, Callback<S, E>)>,
            from: Vec<(K, Callback<C, E>)>,
            tap: usize,
        ) {
            to.extend(from.into_iter().map(|(k, c)| (k, c.moved(tap))));
        }
        keyed(&mut self.layer, other.layer, tap);
        keyed(&mut self.protocol, other.protocol, tap);
        all(&mut self.packet, other.packet, tap);
        all(&mut self.undissected, other.undissected, tap);
        all(&mut self.discarded, other.discarded, tap);
        all(&mut self.connection_start, other.connection_start, tap);
        all(&mut self.connection_packet, other.connection_packet, tap);
        all(&mut self.connection_end, other.connection_end, tap);
        keyed(&mut self.stream_data, other.stream_data, tap);
        keyed(&mut self.stream_gap, other.stream_gap, tap);
        keyed(&mut self.stream_end, other.stream_end, tap);
        keyed(
            &mut self.stream_retransmission,
            other.stream_retransmission,
            tap,
        );
        keyed(
            &mut self.stream_out_of_order,
            other.stream_out_of_order,
            tap,
        );
        keyed(&mut self.stream_conflict, other.stream_conflict, tap);
        all(
            &mut self.stream_unrecognized,
            other.stream_unrecognized,
            tap,
        );
        all(&mut self.panicked, other.panicked, tap);
    }
}

mod sealed {
    pub trait Sealed {}
}

/// An event of the engine itself, rather than of a protocol: one that a
/// [graph](crate::GraphBuilder::on) can wait for as a whole.
pub trait EngineEvent: EventType {}

/// A kind of event, for [`Tap::on`](crate::Tap::on).
pub trait EventType: Copy + sealed::Sealed + 'static {
    /// What callbacks get.
    type Data<'a>: Asking;

    #[doc(hidden)]
    fn register<S>(self, callback: Callback<S, Self>, callbacks: &mut Callbacks<S>);
}

macro_rules! of_protocol {
    ($($(#[$doc:meta])* $type:ident => $data:ty, $list:ident;)*) => {$(
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct $type(ProtocolId);

        impl $type {
            /// The event for this protocol.
            pub const fn new(protocol: ProtocolId) -> Self {
                Self(protocol)
            }
        }

        impl sealed::Sealed for $type {}

        impl EventType for $type {
            type Data<'a> = $data;

            fn register<S>(self, callback: Callback<S, Self>, callbacks: &mut Callbacks<S>) {
                callbacks.$list.push((self.0, callback));
            }
        }
    )*};
}

// Kinds of events that several protocols can have, so none of them is about TCP alone: each
// makes constants of its own from them, such as `tcp::STREAM_DATA` and `http2::STREAM_DATA`.
// They are here since the engine is what reports them. It puts streams in order for any
// protocol whose connections carry them, though TCP is the only built-in one so far.
of_protocol! {
    /// Happens for each layer of one protocol. Protocols declare one each, such as
    /// `arp::LAYER`.
    OnLayer => Notice<'a, Layer<'a>>, layer;
    /// Happens for the next bytes of one direction of a stream that this protocol
    /// provides, in order. Protocols with streams declare one each, such as
    /// `tcp::STREAM_DATA`.
    ///
    /// That is a protocol whose [connections carry streams](crate::Connections::streams),
    /// or one that makes a [stream of its own](crate::StreamProtocol::has_inner) from
    /// what it carries, for example by decrypting it. Offsets then count from the start
    /// of that stream, [`Notice::origin`] says so, [`Notice::stack`] says what it is
    /// in, and [`Notice::stream_id`] which one it is if there are several. Nothing has to ask for those with
    /// [`Notice::read_as`].
    OnStreamData => Notice<'a, StreamData<'a>>, stream_data;
    /// Happens when bytes of a stream will never be seen. This and the events below
    /// are for protocols whose [connections carry streams](crate::Connections::streams),
    /// which declare one each, such as `tcp::STREAM_GAP`.
    OnStreamGap => Notice<'a, StreamGap>, stream_gap;
    /// Happens when one direction of a stream is closed. Protocols declare one each,
    /// such as `tcp::STREAM_END`.
    OnStreamEnd => Notice<'a, StreamEnd>, stream_end;
    /// Happens when stream data arrives again: usually a retransmission, because
    /// it or its acknowledgment was lost on the way. A keep-alive that repeats one
    /// byte counts too, and so does data that comes after its [gap](OnStreamGap) was
    /// reported. Protocols declare one each, such as `tcp::STREAM_RETRANSMISSION`.
    OnStreamRetransmission => Notice<'a, StreamRetransmission>, stream_retransmission;
    /// Happens when a segment arrives before the data that goes before it, which
    /// was lost or took longer. Its data waits, and is part of the stream later.
    /// Protocols declare one each, such as `tcp::STREAM_OUT_OF_ORDER`.
    OnStreamOutOfOrder => Notice<'a, StreamOutOfOrder>, stream_out_of_order;
    /// Happens when stream data arrives again with other contents, which no
    /// proper sender does. It can be an attempt to show an analyzer something
    /// else than the receiver. Noticed only while the first version waits for
    /// data before it, since nothing is kept once it was passed on. Protocols declare
    /// one each, such as `tcp::STREAM_CONFLICT`.
    OnStreamConflict => Notice<'a, StreamConflict<'a>>, stream_conflict;
}

impl sealed::Sealed for EventId {}

impl EventType for EventId {
    type Data<'a> = Notice<'a, ProtocolEvent<'a>>;

    fn register<S>(self, callback: Callback<S, Self>, callbacks: &mut Callbacks<S>) {
        callbacks.protocol.push((self, callback));
    }
}

/// The types of the global events. Use the constants instead, such as
/// [`PACKET`].
pub mod global {
    use super::*;

    macro_rules! global {
        ($($(#[$doc:meta])* $name:ident = $type:ident => $data:ty, $list:ident;)*) => {$(
            #[doc = concat!("The type of [`", stringify!($name), "`](crate::", stringify!($name), ").")]
            #[derive(Debug, Clone, Copy, PartialEq, Eq)]
            pub struct $type;

            $(#[$doc])*
            pub const $name: $type = $type;

            impl sealed::Sealed for $type {}

            impl EngineEvent for $type {}

            impl EventType for $type {
                type Data<'a> = $data;

                fn register<S>(self, callback: Callback<S, Self>, callbacks: &mut Callbacks<S>) {
                    callbacks.$list.push(callback);
                }
            }
        )*};
    }

    global! {
        /// Happens once for each packet that passes the filter, after its other
        /// events. Layers are found when the callback asks for them.
        PACKET = OnPacket => PacketEvent<'a>, packet;
        /// Happens when bytes are left over that nothing could analyze.
        UNDISSECTED = OnUndissected => Notice<'a, Undissected>, undissected;
        /// Happens when a fragmented payload is given up on. The filter does not
        /// apply, since such a payload was never whole.
        DISCARDED = OnDiscarded => Notice<'a, Discard>, discarded;
        /// Happens at the first packet of a connection. Its callbacks can say [how to
        /// read](Notice::read_as) the stream.
        CONNECTION_START = OnConnectionStart => Notice<'a, ConnectionStart<'a>>, connection_start;
        /// Happens for each packet of a connection, the first included.
        CONNECTION_PACKET = OnConnectionPacket => Notice<'a, ConnectionInfo>, connection_packet;
        /// Happens when a connection is over, or the capture ended while it was
        /// open.
        CONNECTION_END = OnConnectionEnd => Notice<'a, ConnectionEnd>, connection_end;
        /// Happens when a callback asked to [read a stream](Notice::read_as) as a
        /// protocol that is not in the registry, or to guess and nothing fits. Has the
        /// first bytes that could not be read. Does not happen for other connections
        /// whose protocol is unknown.
        STREAM_UNRECOGNIZED = OnStreamUnrecognized => Notice<'a, StreamData<'a>>, stream_unrecognized;
        /// Happens when a callback or a dissector panicked. Registering it keeps the
        /// panic from ending the run; without it, panics go on as usual.
        ///
        /// A callback that panics is left at that point, and may leave the
        /// state of its tap half changed. The others still run. A dissector that
        /// panics counts as one that found an [error](crate::DissectError::Panicked):
        /// the layer is reported, and the rest of the packet is not looked at. If it
        /// was following a stream, it no longer follows that connection.
        ///
        /// Comes after the other events of the packet. At most 16 are reported for
        /// each packet. A panic in a callback for this event is not reported.
        ///
        /// Not caught: panics in Mola itself, in functions that decode a custom field
        /// when a filter uses it, and in programs built with `panic = "abort"`. Each
        /// panic still goes through the panic hook, which prints it, unless the
        /// application [sets another](std::panic::set_hook).
        PANICKED = OnPanicked => Notice<'a, Panicked>, panicked;
    }
}

pub use global::{
    CONNECTION_END, CONNECTION_PACKET, CONNECTION_START, DISCARDED, PACKET, PANICKED,
    STREAM_UNRECOGNIZED, UNDISSECTED,
};
