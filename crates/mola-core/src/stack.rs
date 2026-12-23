//! The protocols that an event sits on, from the packet's first layer to streams.

use std::fmt;

use crate::connection::{Connection, Link};
use crate::mola::Steps;
use crate::stream_stack::{StackEntry, StreamStack};
use crate::{ConnectionId, FieldId, Layer, Notice, ProtocolId, Value};

/// The protocols that an event sits on, outermost first, up to the one whose event it
/// is. Shown as `ethernet > ipv4 > tcp > tls > http2[5] > http`, with the number of a
/// stream if it has one.
///
/// Two kinds of [layer](StackLayer) make it up:
///
/// - Layers of the packet that caused the event, with their fields, up to the event's
///   own. For an event in a stream, up to the layer that carries the connection, such
///   as TCP, which also has the [connection](StackLayer::connection).
/// - Then the protocols of streams on that connection, such as TLS, HTTP/2 and HTTP.
///   They have no fields of their own, just the connection and a
///   [key](StackLayer::key) that names them, for keeping more about them aside.
///
/// What no packet caused, such as a connection that timed out, starts at the
/// connection, without packet layers. Packet layers further in than the event are not
/// looked for: [`PACKET`](crate::PACKET) has them all.
///
/// ```
/// # use mola_core::*;
/// # fn example(registry: Registry, tls: ProtocolId, request: EventId) -> Builder<usize> {
/// // Those that were encrypted.
/// Mola::new(registry).on(request, move |count: &mut usize, event| {
///     *count += usize::from(event.stack().contains(tls));
/// })
/// # }
/// ```
#[derive(Clone, Copy)]
pub struct Stack<'a> {
    steps: Steps<'a>,
    streams: StreamStack<'a>,
    connection: Link<'a>,
    /// Only from the connection on.
    from_connection: bool,
}

/// One protocol of a [`Stack`].
#[derive(Clone)]
pub struct StackLayer<'a> {
    protocol: ProtocolId,
    layer: Option<Notice<'a, Layer<'a>>>,
    stream: Option<u64>,
    /// For the connection's layer and those above it.
    connection: Option<Link<'a>>,
    /// For the connection's layer and streams: how many protocols of streams there
    /// are up to this one.
    depth: Option<usize>,
    streams: StreamStack<'a>,
}

/// Names a layer of a connection, or of a stream in it, within a run: such as
/// stream 5 of HTTP/2 in TLS in connection 17. See [`StackLayer::key`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LayerKey {
    /// The connection.
    pub connection: ConnectionId,
    /// The protocols of streams on it, up to the layer, with stream numbers. Empty for
    /// the connection's own layer.
    pub streams: Box<[StackEntry]>,
}

impl<'a> Stack<'a> {
    pub(crate) fn new(steps: Steps<'a>, streams: StreamStack<'a>, connection: Link<'a>) -> Self {
        Self {
            steps,
            streams,
            connection,
            from_connection: false,
        }
    }

    /// Only the layers from the connection's on, such as `tcp > tls > http`. Empty if
    /// the event is not about a connection.
    pub fn from_connection(&self) -> Self {
        Self {
            from_connection: true,
            ..*self
        }
    }

    /// Each layer, outermost first.
    pub fn iter(&self) -> impl Iterator<Item = StackLayer<'a>> + use<'a> {
        let link = self.connection;
        let connection = link.get().map(|connection| connection.protocol());
        // The packet's layer that carries the connection.
        let junction = connection.and_then(|protocol| {
            let layers = self.steps.layers().enumerate();
            let ours =
                layers.filter(|(_, (layer, tracked))| *tracked && layer.protocol == protocol);
            ours.map(|(at, _)| at).last()
        });
        let (streams, from_connection) = (self.streams, self.from_connection);
        let packet = self.steps.layers().enumerate();
        let packet =
            packet.filter(move |(at, _)| !from_connection || junction.is_some_and(|j| *at >= j));
        let packet = packet.map(move |(at, (layer, _))| {
            let inside = junction.is_some_and(|j| at >= j);
            StackLayer {
                protocol: layer.protocol,
                layer: Some(layer),
                stream: None,
                connection: inside.then_some(link),
                depth: (junction == Some(at)).then_some(0),
                streams,
            }
        });
        // The connection's own protocol is the packet's layer, if there is one.
        let skip = usize::from(junction.is_some());
        let known = connection.is_some();
        let above = streams
            .iter()
            .enumerate()
            .skip(skip)
            .map(move |(depth, entry)| StackLayer {
                protocol: entry.protocol,
                layer: None,
                stream: entry.stream,
                connection: known.then_some(link),
                depth: Some(depth),
                streams,
            });
        packet.chain(above)
    }

    /// How many layers there are.
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// Whether there are none, as for an event that no packet caused and that is not
    /// about a connection.
    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }

    /// The innermost layer: the event's own, or the one that it is about.
    pub fn last(&self) -> Option<StackLayer<'a>> {
        self.iter().last()
    }

    /// Whether this protocol is among them.
    pub fn contains(&self, protocol: ProtocolId) -> bool {
        self.iter().any(|layer| layer.protocol == protocol)
    }
}

impl<'a> StackLayer<'a> {
    /// The protocol.
    pub fn protocol(&self) -> ProtocolId {
        self.protocol
    }

    /// The layer of the packet, with its fields, unless this is the protocol of a
    /// stream.
    pub fn layer(&self) -> Option<&Notice<'a, Layer<'a>>> {
        self.layer.as_ref()
    }

    /// A field of the packet's layer; see [`Layer::value`]. None for the protocol of a
    /// stream.
    pub fn value(&self, id: FieldId) -> Option<Value<'_>> {
        self.layer.as_ref()?.value(id)
    }

    /// Which of its streams this is, if the protocol numbers them, as HTTP/2 does.
    pub fn stream(&self) -> Option<u64> {
        self.stream
    }

    /// The connection, for the layer that carries it and those above, if it is
    /// tracked. Not yet for the events of the layer that a connection starts at, which
    /// come first.
    pub fn connection(&self) -> Option<Connection<'a>> {
        self.connection?.get()
    }

    /// Whether this is the layer that carries the connection, such as TCP.
    pub fn is_connection(&self) -> bool {
        self.depth == Some(0)
    }

    /// What names this layer within the run, for the connection's and those of streams
    /// on it. The same for all their events, so it can key what the application keeps
    /// about them.
    pub fn key(&self) -> Option<LayerKey> {
        let depth = self.depth?;
        let connection = self.connection?.id()?;
        let streams = self.streams.iter().skip(1).take(depth).collect();
        Some(LayerKey {
            connection,
            streams,
        })
    }
}

impl fmt::Display for StackLayer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.stream {
            Some(stream) => write!(f, "{}[{stream}]", self.protocol),
            None => write!(f, "{}", self.protocol),
        }
    }
}

impl fmt::Debug for StackLayer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StackLayer({self})")
    }
}

impl fmt::Display for Stack<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, layer) in self.iter().enumerate() {
            if i > 0 {
                f.write_str(" > ")?;
            }
            write!(f, "{layer}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Stack<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Stack({self})")
    }
}
