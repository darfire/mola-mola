//! The protocols that an event sits on: the packet's layers, then those of streams.

use std::fmt;
use std::ops::Deref;

use crate::connection::{Connection, Link};
use crate::events::Asks;
use crate::keys::{KeyLayerOf, KeyPlace, StreamPick, StreamStep};
use crate::mola::{Marks, Steps};
use crate::stream_stack::{StackEntry, StreamStack};
use crate::{ConnectionId, FlowKey, Layer, Notice, ProtocolId};

/// The protocols that an event sits on, outermost first, up to the one whose event it
/// is, in two parts:
///
/// - [`packet`](Self::packet): the layers of the packet that caused the event, with
///   their fields, up to the event's own. For an event in a stream, up to the layer
///   that carries the [connection](Self::connection), such as TCP.
/// - [`streams`](Self::streams): then the protocols of streams on that connection,
///   such as TLS, HTTP/2 and HTTP. A stream that a protocol numbers is a layer of its
///   own, after its protocol's: `http2 > http2[5]`.
///
/// Shown as `ethernet > ipv4 > tcp > tls > http2 > http2[5]`. What no packet
/// caused, such as a connection that timed out, has no packet layers, and is shown from
/// the connection's protocol on. Packet layers further in than the event are not looked
/// for: [`PACKET`](crate::PACKET) has them all.
///
/// Each layer can be told apart from others, to keep more about it aside, and the
/// calling tap can be done with it: packet layers by the [`FlowKey`] up to them, and
/// layers of streams by the same kind of key, with their streams after the packet's
/// layers; a [`LayerId`] names a layer of a stream. [`find_protocol`](Self::find_protocol) and
/// [`find_label`](Self::find_label) find one.
///
/// ```
/// # use mola_core::*;
/// # fn example([tcp, tls, http]: [ProtocolId; 3], request: EventId) -> Tap<usize> {
/// // Those that were encrypted.
/// let count = move |count: &mut usize, event: &mut Notice<'_, ProtocolEvent<'_>>| {
///     *count += usize::from(event.stack().contains(tls));
/// };
/// Tap::new(0).graph(|g| {
///     let tcp = g.start(tcp);
///     tcp.branch().then(http).on(request, count);
///     tcp.branch().then(tls).then(http).on(request, count);
/// })
/// # }
/// ```
#[derive(Clone, Copy)]
pub struct Stack<'a> {
    steps: Steps<'a>,
    streams: StreamStack<'a>,
    connection: Link<'a>,
    marks: Marks<'a>,
    /// Only from the connection's layer on.
    from_connection: bool,
}

/// A layer of the packet in a [`Stack`]: the [`Layer`], with its fields, and what the
/// calling tap's filter says about it.
#[derive(Clone)]
pub struct PacketLayer<'a> {
    layer: Notice<'a, Layer<'a>>,
    /// Its step, which the labels of filters refer to.
    tag: usize,
    /// How many layers there are before it.
    position: usize,
    is_connection: bool,
    stack: Stack<'a>,
}

/// A layer of a [`Stack`], of either kind, as [`Stack::find_protocol`] and
/// [`Stack::find_label`] find it.
#[derive(Debug, Clone)]
// Returned on the stack, which is cheaper in callbacks than a box.
#[allow(clippy::large_enum_variant)]
pub enum StackLayer<'a> {
    /// A layer of the packet.
    Packet(PacketLayer<'a>),
    /// A layer of a stream.
    Stream(StreamLayer<'a>),
}

/// A layer of a stream in a [`Stack`]: a protocol, or one of the streams that it
/// numbers.
#[derive(Clone, Copy)]
pub struct StreamLayer<'a> {
    protocol: ProtocolId,
    stream: Option<u64>,
    /// Where its protocol is among those of streams, the connection's first.
    at: usize,
    /// How many layers of streams there are up to this one.
    count: usize,
    stack: Stack<'a>,
}

/// Names a layer of a stream within a run: such as HTTP/2 in TLS in connection 17, or
/// its stream 5. The same for all their events, so it can key what the application
/// keeps about them. See [`StreamLayer::id`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LayerId {
    /// The connection.
    pub connection: ConnectionId,
    /// The layers of streams on it, up to this one.
    pub layers: Box<[StackEntry]>,
}

impl<'a> Stack<'a> {
    pub(crate) fn new(
        steps: Steps<'a>,
        streams: StreamStack<'a>,
        connection: Link<'a>,
        marks: Marks<'a>,
    ) -> Self {
        Self {
            steps,
            streams,
            connection,
            marks,
            from_connection: false,
        }
    }

    /// Only from the connection on: its packet layer and those above, and the layers of
    /// streams, such as `tcp > tls > http`. Empty if the event is not about a
    /// connection.
    pub fn from_connection(&self) -> Self {
        Self {
            from_connection: true,
            ..*self
        }
    }

    /// The connection that the event is about or in, if it is tracked. Its packet layer
    /// is among [`packet`](Self::packet)'s, if a packet of it caused the event, but not
    /// for the events of that layer itself, which come before the connection is known.
    pub fn connection(&self) -> Option<Connection<'a>> {
        self.connection.get()
    }

    /// The layers of the packet, outermost first.
    pub fn packet(&self) -> impl Iterator<Item = PacketLayer<'a>> + use<'a> {
        let stack = *self;
        let protocol = self.connection().map(|connection| connection.protocol());
        // The packet's layer that carries the connection.
        let junction = protocol.and_then(|protocol| {
            let layers = self.steps.layers();
            let ours = layers.filter(|(_, layer, tracked)| *tracked && layer.protocol == protocol);
            ours.map(|(tag, ..)| tag).last()
        });
        let wanted = move |tag: usize| !stack.from_connection || junction.is_some_and(|j| tag >= j);
        let layers = self.steps.layers().enumerate();
        let layers = layers.filter(move |(_, (tag, ..))| wanted(*tag));
        layers.map(move |(position, (tag, layer, _))| PacketLayer {
            layer,
            tag,
            position,
            is_connection: junction == Some(tag),
            stack,
        })
    }

    /// The innermost layer of this protocol, of the streams or else of the packet. For a
    /// protocol that numbers streams, its own layer rather than one of a stream.
    ///
    /// ```
    /// # use mola_core::*;
    /// # fn example(notice: &Notice<'_, ()>, vlan: ProtocolId) -> Option<()> {
    /// // The VLAN's own layer.
    /// let StackLayer::Packet(layer) = notice.stack().find_protocol(vlan)? else {
    ///     return None;
    /// };
    /// println!("{:?}", layer.key());
    /// # Some(())
    /// # }
    /// ```
    pub fn find_protocol(&self, protocol: ProtocolId) -> Option<StackLayer<'a>> {
        let stream = self.streams().filter(|layer| layer.stream.is_none());
        if let Some(layer) = stream.filter(|layer| layer.protocol == protocol).last() {
            return Some(StackLayer::Stream(layer));
        }
        let packet = self
            .packet()
            .filter(|layer| layer.protocol == protocol)
            .last();
        packet.map(StackLayer::Packet)
    }

    /// The layer that the calling tap's filter gave this label: of the packet, or of a
    /// stream, for a label of a node of a stream protocol, such as TLS after TCP.
    pub fn find_label(&self, label: &str) -> Option<StackLayer<'a>> {
        let stream = self
            .streams()
            .filter(|layer| layer.label() == Some(label))
            .last();
        if let Some(layer) = stream {
            return Some(StackLayer::Stream(layer));
        }
        let packet = self
            .packet()
            .filter(|layer| layer.label() == Some(label))
            .last();
        packet.map(StackLayer::Packet)
    }

    /// The layers of streams on the connection, outermost first.
    pub fn streams(&self) -> impl Iterator<Item = StreamLayer<'a>> + use<'a> {
        let stack = *self;
        let entries = self.streams.iter().enumerate().skip(1);
        let layers = entries.flat_map(|(at, entry)| {
            let own = [Some(None), entry.stream.map(Some)];
            own.into_iter()
                .flatten()
                .map(move |stream| (at, entry.protocol, stream))
        });
        layers
            .enumerate()
            .map(move |(index, (at, protocol, stream))| StreamLayer {
                protocol,
                stream,
                at,
                count: index + 1,
                stack,
            })
    }

    /// Each protocol as shown, with the number of the stream for a layer of one,
    /// outermost first.
    pub fn protocols(&self) -> impl Iterator<Item = StackEntry> + use<'a> {
        let packet = self.packet().map(|layer| StackEntry {
            protocol: layer.protocol,
            stream: None,
        });
        // Without a packet layer, the connection's protocol starts it.
        let has_packet = self.packet().next().is_some();
        let connection = self.streams.iter().next().filter(|_| !has_packet);
        let streams = self.streams().map(|layer| StackEntry {
            protocol: layer.protocol,
            stream: layer.stream,
        });
        packet.chain(connection).chain(streams)
    }

    /// How many layers there are, of both kinds.
    pub fn len(&self) -> usize {
        self.protocols().count()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.protocols().next().is_none()
    }

    /// Whether this protocol is among them.
    pub fn contains(&self, protocol: ProtocolId) -> bool {
        self.protocols().any(|entry| entry.protocol == protocol)
    }

    /// Where the calling tap's callbacks are told who they are.
    fn asks(&self) -> Option<&'a Asks> {
        let asks = self.connection.asks().or(self.marks.asks());
        asks.or(self.steps.asks())
    }

    /// The bit of the tap whose callback runs.
    fn bit(&self) -> u64 {
        self.asks().map_or(0, |asks| asks.current.get())
    }
}

impl PacketLayer<'_> {
    /// Whether this is the layer that carries the connection, such as TCP.
    pub fn is_connection(&self) -> bool {
        self.is_connection
    }

    /// The label that the calling tap's filter gave this layer, if any.
    pub fn label(&self) -> Option<&'static str> {
        self.stack.marks.label_of(self.stack.bit(), self.tag)
    }

    /// The key of the flow up to this layer: the protocols of the packet's layers up to
    /// it, and their keys, with the labels that the calling tap's filter gave them, if
    /// it has one. See [`FlowKey`].
    pub fn key(&self) -> FlowKey {
        let (stack, bit) = (&self.stack, self.stack.bit());
        let label = |tag| stack.marks.label_of(bit, tag);
        stack.steps.key(bit, self.tag, label).unwrap_or_default()
    }
}

impl StackLayer<'_> {
    /// Its protocol.
    pub fn protocol(&self) -> ProtocolId {
        match self {
            Self::Packet(layer) => layer.protocol,
            Self::Stream(layer) => layer.protocol,
        }
    }
}

impl<'a> StackLayer<'a> {
    /// The label that the calling tap's filter gave it, if any.
    pub fn label(&self) -> Option<&'static str> {
        match self {
            Self::Packet(layer) => layer.label(),
            Self::Stream(layer) => layer.label(),
        }
    }

    /// Its key: see [`PacketLayer::key`] and [`StreamLayer::key`].
    pub fn key(&self) -> Option<FlowKey> {
        match self {
            Self::Packet(layer) => Some(layer.key()),
            Self::Stream(layer) => layer.key(),
        }
    }

    /// The layer of the packet, if it is one.
    pub fn as_packet(&self) -> Option<&PacketLayer<'a>> {
        match self {
            Self::Packet(layer) => Some(layer),
            Self::Stream(_) => None,
        }
    }

    /// The layer of a stream, if it is one.
    pub fn as_stream(&self) -> Option<&StreamLayer<'a>> {
        match self {
            Self::Packet(_) => None,
            Self::Stream(layer) => Some(layer),
        }
    }
}

impl KeyLayerOf for PacketLayer<'_> {
    fn place(&self) -> KeyPlace {
        KeyPlace::Packet(self.position)
    }
}

impl KeyLayerOf for StreamLayer<'_> {
    fn place(&self) -> KeyPlace {
        KeyPlace::Stream {
            at: self.at - 1,
            stream: self.stream.is_some(),
        }
    }
}

impl KeyLayerOf for StackLayer<'_> {
    fn place(&self) -> KeyPlace {
        match self {
            Self::Packet(layer) => layer.place(),
            Self::Stream(layer) => layer.place(),
        }
    }
}

impl<'a> Deref for PacketLayer<'a> {
    type Target = Notice<'a, Layer<'a>>;

    fn deref(&self) -> &Self::Target {
        &self.layer
    }
}

impl StreamLayer<'_> {
    /// The protocol.
    pub fn protocol(&self) -> ProtocolId {
        self.protocol
    }

    /// The label that the calling tap's filter gave the node that took this protocol, if
    /// any. None for the layer of a stream that the protocol numbers.
    pub fn label(&self) -> Option<&'static str> {
        if self.stream.is_some() {
            return None;
        }
        let stack = &self.stack;
        stack
            .marks
            .stream_label(stack.bit(), stack.streams, self.at - 1)
    }

    /// The stream's number, for the layer of one of the streams that the protocol
    /// numbers, as HTTP/2 does. None for the protocol's own layer.
    pub fn stream(&self) -> Option<u64> {
        self.stream
    }

    /// What names this layer within the run, if the connection is tracked: to keep more
    /// about it aside.
    pub fn id(&self) -> Option<LayerId> {
        let connection = self.stack.connection.id()?;
        let layers = self
            .stack
            .streams()
            .take(self.count)
            .map(|layer| StackEntry {
                protocol: layer.protocol,
                stream: layer.stream,
            });
        Some(LayerId {
            connection,
            layers: layers.collect(),
        })
    }

    /// The protocols of streams up to this one, after the connection's.
    fn entries(&self) -> Vec<StackEntry> {
        self.stack.streams.iter().skip(1).take(self.at).collect()
    }

    /// The key of this layer: that of its connection's packet layers, then the protocols
    /// of streams up to it, with the numbers of their streams. None if no packet of the
    /// connection caused the event. See [`FlowKey`].
    pub fn key(&self) -> Option<FlowKey> {
        let connection = self.stack.packet().find(|layer| layer.is_connection());
        let flow = connection?.key();
        let entries = self.entries();
        let last = entries.len() - 1;
        let layers = entries.iter().enumerate().map(|(at, entry)| StreamStep {
            protocol: Some(entry.protocol),
            stream: match (at == last, self.stream) {
                (true, None) => StreamPick::Inside,
                _ => StreamPick::Is(entry.stream),
            },
        });
        Some(flow.with_streams(layers.collect()))
    }
}

impl fmt::Display for StreamLayer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.stream {
            Some(stream) => write!(f, "{}[{stream}]", self.protocol),
            None => write!(f, "{}", self.protocol),
        }
    }
}

impl fmt::Debug for StreamLayer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StreamLayer({self})")
    }
}

impl fmt::Debug for PacketLayer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PacketLayer({})", self.layer.protocol)
    }
}

impl fmt::Display for Stack<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, entry) in self.protocols().enumerate() {
            if i > 0 {
                f.write_str(" > ")?;
            }
            write!(f, "{entry}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Stack<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Stack({self})")
    }
}
