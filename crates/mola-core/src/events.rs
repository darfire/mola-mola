//! The events that an application can register callbacks for.
//!
//! Each is a constant that says what its callbacks get. Those here are global;
//! a protocol declares its own, as an [`EventId`], has an [`OnLayer`] for its
//! layers, and an [`OnStreamData`] if it provides streams.

use std::any::Any;
use std::cell::{Cell, RefMut};
use std::fmt;
use std::ops::{Deref, DerefMut, Range};

use crate::connection::{Connection, Link};

use crate::keys::Key;
use crate::panics;
use crate::{
    ConnectionEnd, ConnectionId, ConnectionInfo, Discard, EventId, FieldId, Layer, Origin,
    PacketEvent, Panicked, Path, ProtocolId, ReadAs, StreamConflict, StreamData, StreamEnd,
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
    pub(crate) path: Path<'a>,
    pub(crate) choice: Option<&'a Cell<Option<ReadAs>>>,
}

impl<T> Notice<'_, T> {
    /// The connection that this is about, or that carries it: both sides' addresses
    /// and ports, and what was counted so far. `None` if
    /// [`connection_id`](Self::connection_id) is.
    ///
    /// ```
    /// # use mola_core::*;
    /// # fn example(registry: Registry) -> Builder<Vec<String>> {
    /// Mola::new(registry).on(CONNECTION_END, |log: &mut Ctx<Vec<String>>, end| {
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

    /// Which protocols this sits on, from the connection's to the one whose event it
    /// is, such as TCP, TLS and HTTP. Just the connection's for events about connections,
    /// and empty for events about packets and their layers.
    pub fn path(&self) -> Path<'_> {
        self.path
    }

    /// Says how to read what comes next in this connection: as some protocol, or as
    /// whatever its first bytes [look like](ReadAs::Guess).
    ///
    /// ```
    /// # use mola_core::*;
    /// # fn example(registry: Registry, ours: ProtocolId) -> Builder<()> {
    /// Mola::new(registry).on(CONNECTION_START, move |_, start| {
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
/// the state of their context, `S`.
type Function<S, E> =
    dyn for<'a, 'b> Fn(&'b mut Ctx<S>, &'b mut <E as EventType>::Data<'a>) + Send + Sync;

/// What a callback works with: the state of its [context](crate::Context), or the
/// application's own, and what it says about connections. Gives direct access to
/// the state.
pub struct Ctx<C> {
    state: C,
    /// Which context it is of: 0 for the application's own, then one more than the
    /// context's index.
    owner: usize,
    /// Connections that the context is done with, since the engine last looked.
    skips: Vec<ConnectionId>,
}

impl<C> Ctx<C> {
    /// The application's own, with `None`, or that of context `index`.
    pub(crate) fn of(state: C, index: Option<usize>) -> Self {
        Self {
            state,
            owner: index.map_or(0, |index| index + 1),
            skips: Vec::new(),
        }
    }

    /// Another with a copy of the state, for a worker.
    pub(crate) fn copy(&self) -> Self
    where
        C: Clone,
    {
        Self::of(self.state.clone(), self.owner.checked_sub(1))
    }

    pub(crate) fn into_state(self) -> C {
        self.state
    }

    /// The state.
    pub fn state(&self) -> &C {
        &self.state
    }

    /// The state, to change it.
    pub fn state_mut(&mut self) -> &mut C {
        &mut self.state
    }

    /// Says that this context is done with a connection: `connection`, or the one
    /// numbered so, such as a [`ConnectionId`] kept from an earlier event. Once every
    /// context that saw it is, that saves the work of following it.
    ///
    /// From now on, nothing that it carries causes events for this context:
    /// neither its stream nor the layers inside, in this packet or later ones. Only
    /// [`CONNECTION_END`] still happens. So do events about the layers up to the
    /// connection's own, and [`PACKET`], since those are about packets. Other
    /// contexts go on as before.
    ///
    /// Takes effect once the callbacks for the current event are done: the others for
    /// it still run. Has no effect on connections that ended or are not tracked.
    /// Connections other than that of the current event take looking for.
    pub fn skip_connection(&mut self, connection: impl Into<ConnectionId>) {
        self.skips.push(connection.into());
    }

    /// What this context keeps about `connection`: one value of each type, made with
    /// `T::default()` when first asked for. Other contexts keep their own.
    ///
    /// Dropped once [`CONNECTION_END`] callbacks are done with it, or at the end of
    /// the run. Not counted in the memory limits.
    ///
    /// # Panics
    ///
    /// If what is kept about that connection, of any type or context, is still
    /// borrowed: let the earlier one go first.
    pub fn connection_data<'c, T: Default + Send + 'static>(
        &self,
        connection: Connection<'c>,
    ) -> RefMut<'c, T> {
        connection.facts.data.get(self.owner)
    }
}

impl<C> Deref for Ctx<C> {
    type Target = C;

    fn deref(&self) -> &C {
        &self.state
    }
}

impl<C> DerefMut for Ctx<C> {
    fn deref_mut(&mut self) -> &mut C {
        &mut self.state
    }
}

impl<C: fmt::Debug> fmt::Debug for Ctx<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ctx")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// The `Ctx` of a context, whatever its state.
pub(crate) trait AnyCtx: Send {
    fn skips(&mut self) -> &mut Vec<ConnectionId>;
    fn queued(&self) -> &[ConnectionId];
    fn as_any(&self) -> &dyn Any;
    fn as_any_mut(&mut self) -> &mut dyn Any;
    fn into_any(self: Box<Self>) -> Box<dyn Any>;
}

impl<C: Send + 'static> AnyCtx for Ctx<C> {
    fn skips(&mut self) -> &mut Vec<ConnectionId> {
        &mut self.skips
    }

    fn queued(&self) -> &[ConnectionId] {
        &self.skips
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// The `Ctx` of a [context](crate::Context), or nothing once its state was taken.
pub(crate) type Slot = Option<Box<dyn AnyCtx>>;

/// The states of a run: the application's own, and one for each context.
pub(crate) struct States<S> {
    pub main: Ctx<S>,
    pub contexts: Vec<Slot>,
    /// The contexts whose callbacks are called now, a bit each: the application's
    /// own first.
    pub active: u64,
    /// Whether a context said that it is done with a connection.
    pub skipping: bool,
}

impl<S> States<S> {
    pub fn new(main: S, contexts: Vec<Slot>) -> Self {
        Self {
            main: Ctx::of(main, None),
            contexts,
            active: u64::MAX,
            skipping: false,
        }
    }

    /// The contexts that said they are done with this connection, since they were
    /// last taken.
    pub fn skips_of(&self, id: ConnectionId) -> u64 {
        if !self.skipping {
            return 0;
        }
        let mut bits = 0;
        if self.main.skips.contains(&id) {
            bits |= bit(None);
        }
        for (index, slot) in self.contexts.iter().enumerate() {
            if slot.as_ref().is_some_and(|ctx| ctx.queued().contains(&id)) {
                bits |= bit(Some(index));
            }
        }
        bits
    }

    /// Hands over each connection that a context is done with, with its bit, and
    /// forgets them.
    pub fn take_skips(&mut self, mut each: impl FnMut(ConnectionId, u64)) {
        if !std::mem::take(&mut self.skipping) {
            return;
        }
        for id in self.main.skips.drain(..) {
            each(id, bit(None));
        }
        for (index, slot) in self.contexts.iter_mut().enumerate() {
            if let Some(ctx) = slot {
                for id in ctx.skips().drain(..) {
                    each(id, bit(Some(index)));
                }
            }
        }
    }

    /// Notes whether any context said that it is done with a connection.
    fn note_skips(&mut self) {
        let contexts = self.contexts.iter().flatten();
        let any =
            !self.main.skips.is_empty() || contexts.into_iter().any(|c| !c.queued().is_empty());
        self.skipping |= any;
    }
}

/// The bit of context `context`, or of the application's own for `None`.
pub(crate) fn bit(context: Option<usize>) -> u64 {
    context.map_or(1, |context| 2 << context)
}

/// A callback of a context, given the context's slot.
type OfContext<E> =
    dyn for<'a, 'b> Fn(&'b mut Slot, &'b mut <E as EventType>::Data<'a>) + Send + Sync;

/// Whose state a callback works with.
enum Of<S, E: EventType> {
    Main(Box<Function<S, E>>),
    Context(Box<OfContext<E>>),
}

/// A registered callback.
pub struct Callback<S, E: EventType> {
    function: Of<S, E>,
    /// Which context it is of, if it is of one.
    context: usize,
    /// The bit of that context.
    bit: u64,
    /// Whether its panics are caught.
    catches: bool,
}

impl<S, E: EventType> Callback<S, E> {
    pub(crate) fn new(function: Box<Function<S, E>>) -> Self {
        Self {
            function: Of::Main(function),
            context: 0,
            bit: bit(None),
            catches: false,
        }
    }

    /// A callback of a context, with a state of type `C`.
    pub(crate) fn of_context<C: 'static>(
        function: impl for<'a, 'b> Fn(&'b mut Ctx<C>, &'b mut E::Data<'a>) + Send + Sync + 'static,
    ) -> Self {
        let function = move |slot: &mut Slot, data: &mut E::Data<'_>| {
            let ctx = slot
                .as_mut()
                .and_then(|ctx| ctx.as_any_mut().downcast_mut::<Ctx<C>>());
            if let Some(ctx) = ctx {
                function(ctx, data);
            }
        };
        Self {
            function: Of::Context(Box::new(function)),
            context: 0,
            bit: 0,
            catches: false,
        }
    }

    /// The same callback, in an engine whose application state is `T`.
    fn moved<T>(self, context: usize) -> Callback<T, E> {
        let Of::Context(function) = self.function else {
            unreachable!("only callbacks of contexts move");
        };
        Callback {
            function: Of::Context(function),
            context,
            bit: bit(Some(context)),
            catches: self.catches,
        }
    }

    #[inline]
    pub(crate) fn call(&self, states: &mut States<S>, data: &mut E::Data<'_>) {
        if states.active & self.bit == 0 {
            return;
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
            Of::Main(function) => {
                function(&mut states.main, data);
                states.skipping |= !states.main.skips.is_empty();
            }
            Of::Context(function) => {
                let slot = &mut states.contexts[self.context];
                function(slot, data);
                states.skipping |= slot.as_ref().is_some_and(|ctx| !ctx.queued().is_empty());
            }
        }
    }

    // Out of line, so that runs without it do not pay for it.
    #[inline(never)]
    fn call_caught(&self, states: &mut States<S>, data: &mut E::Data<'_>) {
        panics::guard(None, || self.call_now(states, data));
        // In case it panicked after asking.
        states.note_skips();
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

impl<S> Callbacks<S> {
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

    /// The bits of the contexts that have callbacks.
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

    /// Adds the callbacks of a context, which is number `context`, after those
    /// already there.
    pub(crate) fn add<C>(&mut self, other: Callbacks<C>, context: usize) {
        fn all<S, C, E: EventType>(
            to: &mut Vec<Callback<S, E>>,
            from: Vec<Callback<C, E>>,
            context: usize,
        ) {
            to.extend(from.into_iter().map(|c| c.moved(context)));
        }
        fn keyed<S, C, K, E: EventType>(
            to: &mut Vec<(K, Callback<S, E>)>,
            from: Vec<(K, Callback<C, E>)>,
            context: usize,
        ) {
            to.extend(from.into_iter().map(|(k, c)| (k, c.moved(context))));
        }
        keyed(&mut self.layer, other.layer, context);
        keyed(&mut self.protocol, other.protocol, context);
        all(&mut self.packet, other.packet, context);
        all(&mut self.undissected, other.undissected, context);
        all(&mut self.discarded, other.discarded, context);
        all(&mut self.connection_start, other.connection_start, context);
        all(
            &mut self.connection_packet,
            other.connection_packet,
            context,
        );
        all(&mut self.connection_end, other.connection_end, context);
        keyed(&mut self.stream_data, other.stream_data, context);
        keyed(&mut self.stream_gap, other.stream_gap, context);
        keyed(&mut self.stream_end, other.stream_end, context);
        keyed(
            &mut self.stream_retransmission,
            other.stream_retransmission,
            context,
        );
        keyed(
            &mut self.stream_out_of_order,
            other.stream_out_of_order,
            context,
        );
        keyed(&mut self.stream_conflict, other.stream_conflict, context);
        all(
            &mut self.stream_unrecognized,
            other.stream_unrecognized,
            context,
        );
        all(&mut self.panicked, other.panicked, context);
    }
}

mod sealed {
    pub trait Sealed {}
}

/// A kind of event, for [`Builder::on`](crate::Builder::on).
pub trait EventType: Copy + sealed::Sealed + 'static {
    /// What callbacks get.
    type Data<'a>;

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
    /// of that stream, [`Notice::origin`] says so, [`Notice::path`] says what it is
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
        /// application's state half changed. The others still run. A dissector that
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
