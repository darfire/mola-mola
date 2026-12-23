//! What callbacks can ask about a connection.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use crate::StackEntry;
use crate::connections::{Id, Tracker};
use crate::events::Asks;
use crate::stream_stack::StreamStack;
use crate::{ConnectionId, Direction, FieldId, ProtocolId, Timestamp, Value};

/// Fields that swap places in the reply direction.
pub(crate) type Pairs = &'static [(FieldId, FieldId)];

/// What is known of a connection, apart from its key.
#[derive(Debug)]
pub(crate) struct Facts {
    pub id: ConnectionId,
    /// Whether the initiator is the lower side of the key.
    pub initiator_is_lower: bool,
    /// What the key is made of: the pairs of the layer below, then of its own.
    pub pairs: [Pairs; 2],
    pub first_seen: Option<Timestamp>,
    pub last_seen: Option<Timestamp>,
    pub packets: [u64; 2],
    pub bytes: [u64; 2],
    /// The taps that took a packet of it, a bit each.
    pub seen: u64,
    /// Those that are done with it.
    pub done: u64,
    /// Streams in it that taps are done with, as [`StreamStack::stream_entries`] names
    /// them, with the bits of those taps.
    // Most connections have none: one word for them, rather than a vector's three.
    #[allow(clippy::box_collection)]
    pub streams: Option<Box<Vec<Skipped>>>,
    /// For each graph of graph taps, the node that took its layer in its first packet
    /// (`u8::MAX` for none), and where the graph was after it.
    pub nodes: Option<Box<[(u8, u64)]>>,
}

/// A stream that taps are done with, as [`StreamStack::stream_entries`] names it, and the
/// bits of those taps.
pub(crate) type Skipped = (Box<[StackEntry]>, u64);

impl Facts {
    /// The taps that are done with a stream that `path` is within.
    pub fn stream_skips(&self, path: StreamStack<'_>) -> u64 {
        let Some(streams) = &self.streams else {
            return 0;
        };
        let ours = streams.iter().filter(|(stream, _)| path.is_within(stream));
        ours.fold(0, |bits, (_, taps)| bits | taps)
    }
}

/// A connection as it is now: the current packet is counted, later ones are not.
///
/// The initiator is the side that opened it, or that was seen first if the
/// opening was not captured.
#[derive(Clone, Copy)]
pub struct Connection<'a> {
    pub(crate) key: &'a Id,
    pub(crate) facts: &'a Facts,
    pub(crate) asks: &'a Asks,
}

impl<'a> Connection<'a> {
    /// Its number.
    pub fn id(&self) -> ConnectionId {
        self.facts.id
    }

    /// Says that the callback's [tap](crate::Tap) is done with this
    /// connection. Once every tap that saw it is, that saves the work of
    /// following it.
    ///
    /// From now on, nothing that it carries causes events for that tap: neither
    /// its stream nor the layers inside, in this packet or later ones. Only
    /// [`CONNECTION_END`](crate::CONNECTION_END) still happens. So do events about
    /// the layers up to the connection's own, and [`PACKET`](crate::PACKET), since
    /// those are about packets. Other taps go on as before.
    ///
    /// Takes effect once the callbacks for the current event are done: the others for
    /// it still run.
    pub fn skip(&self) {
        self.asks.skip(*self.key, None);
    }

    /// The same for the stream in it that these entries of a path name, as
    /// [`Stream::skip`] does for the innermost one.
    pub(crate) fn skip_within(&self, entries: Box<[StackEntry]>) {
        self.asks.skip(*self.key, Some(entries));
    }

    /// The protocol that carries it, such as TCP.
    pub fn protocol(&self) -> ProtocolId {
        self.key.0
    }

    /// The side that opened it.
    pub fn initiator(&self) -> Endpoint<'a> {
        self.side(Direction::FromInitiator)
    }

    /// The other side.
    pub fn responder(&self) -> Endpoint<'a> {
        self.side(Direction::FromResponder)
    }

    /// The side that sends in this direction.
    pub fn side(&self, sender: Direction) -> Endpoint<'a> {
        let lower = (sender == Direction::FromInitiator) == self.facts.initiator_is_lower;
        Endpoint {
            words: self.key.1.side(lower),
            pairs: self.facts.pairs,
        }
    }

    /// Capture time of its first packet, if known.
    pub fn first_seen(&self) -> Option<Timestamp> {
        self.facts.first_seen
    }

    /// Capture time of its latest packet, if known.
    pub fn last_seen(&self) -> Option<Timestamp> {
        self.facts.last_seen
    }

    /// Packets so far from the initiator, then from the responder.
    pub fn packets(&self) -> [u64; 2] {
        self.facts.packets
    }

    /// Bytes so far of the connection's layer and what it carries, from the
    /// initiator, then from the responder.
    pub fn bytes(&self) -> [u64; 2] {
        self.facts.bytes
    }
}

impl fmt::Debug for Connection<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection")
            .field("id", &self.id())
            .field("protocol", &self.protocol())
            .field("initiator", &self.initiator())
            .field("responder", &self.responder())
            .finish_non_exhaustive()
    }
}

/// One side of a [`Connection`]: what tells it apart, such as its address and
/// port. Shown as `10.0.0.1:443`.
#[derive(Clone, Copy)]
pub struct Endpoint<'a> {
    words: &'a [u64],
    pairs: [Pairs; 2],
}

impl Endpoint<'_> {
    /// This side's value of an endpoint field. It does not matter which of a pair
    /// you ask for: the source port and the destination port give the same.
    pub fn value(&self, id: FieldId) -> Option<Value<'static>> {
        let mut values = self.values();
        values.find_map(|(_, (src, dst), value)| (id == src || id == dst).then_some(value))
    }

    /// Its IP address, if it has one.
    pub fn ip(&self) -> Option<IpAddr> {
        self.values().find_map(|(_, _, value)| match value {
            Value::Ip(ip) => Some(ip),
            _ => None,
        })
    }

    /// Its port, if the protocol that carries the connection has one.
    pub fn port(&self) -> Option<u16> {
        self.values().find_map(|(own, _, value)| match value {
            Value::Unsigned(port) if own => port.try_into().ok(),
            _ => None,
        })
    }

    /// Every value, with its fields, and whether they are of the protocol that
    /// carries the connection rather than the one below.
    fn values(&self) -> impl Iterator<Item = (bool, (FieldId, FieldId), Value<'static>)> {
        let [below, own] = self.pairs;
        let below = below.iter().map(|pair| (false, *pair));
        let mut words = self.words.iter();
        below
            .chain(own.iter().map(|pair| (true, *pair)))
            .filter_map(move |(own, pair)| {
                let len = pair.0.position()?.len();
                let mut bytes = [0; 16];
                if len > 8 {
                    bytes[..8].copy_from_slice(&words.next()?.to_be_bytes());
                }
                bytes[8..].copy_from_slice(&words.next()?.to_be_bytes());
                let value = (pair.0.decoder())(&bytes, 16 - len..16);
                Some((own, pair, value.into_owned()))
            })
    }
}

impl fmt::Display for Endpoint<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let (Some(ip), Some(port)) = (self.ip(), self.port()) {
            return SocketAddr::new(ip, port).fmt(f);
        }
        for (i, (_, _, value)) in self.values().enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            value.fmt(f)?;
        }
        Ok(())
    }
}

impl fmt::Debug for Endpoint<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Endpoint({self})")
    }
}

/// An event's way to its connection.
#[derive(Clone, Copy)]
pub(crate) enum Link<'a> {
    None,
    Known(Connection<'a>),
    /// To be looked up only if somebody asks.
    Within(&'a Tracker, &'a (Id, ConnectionId)),
}

impl<'a> Link<'a> {
    pub fn within(tracker: &'a Tracker, connection: &'a Option<(Id, ConnectionId)>) -> Self {
        match connection {
            Some(connection) => Self::Within(tracker, connection),
            None => Self::None,
        }
    }

    pub fn id(&self) -> Option<ConnectionId> {
        match self {
            Self::None => None,
            Self::Known(connection) => Some(connection.id()),
            Self::Within(_, (_, id)) => Some(*id),
        }
    }

    /// Where callbacks say what they are done with, if there is a connection.
    pub fn asks(&self) -> Option<&'a Asks> {
        match self {
            Self::None => None,
            Self::Known(connection) => Some(connection.asks),
            Self::Within(tracker, _) => Some(tracker.asks()),
        }
    }

    pub fn get(&self) -> Option<Connection<'a>> {
        match self {
            Self::None => None,
            Self::Known(connection) => Some(*connection),
            Self::Within(tracker, (key, _)) => tracker.get(key),
        }
    }
}

/// One of the streams that a protocol carries in a connection, such as an HTTP/2
/// stream, as it is now.
#[derive(Clone, Copy)]
pub struct Stream<'a> {
    connection: Connection<'a>,
    /// The path of the event that it was found from.
    path: StreamStack<'a>,
}

impl<'a> Stream<'a> {
    pub(crate) fn new(connection: Connection<'a>, path: StreamStack<'a>) -> Option<Self> {
        path.stream().map(|_| Self { connection, path })
    }

    /// Its number, as the protocol that carries it gives it. Only unique within its
    /// connection.
    pub fn id(&self) -> u64 {
        self.path.stream().expect("streams have numbers")
    }

    /// The connection that it is in.
    pub fn connection(&self) -> Connection<'a> {
        self.connection
    }

    /// Says that the callback's [tap](crate::Tap) is done with this stream. The
    /// rest of the connection goes on.
    ///
    /// From now on, nothing that it carries causes events for that tap: neither
    /// those of the protocol that carries it about it, its end included, nor those
    /// of protocols inside it. Other streams and other taps go on as before. Once
    /// every tap that follows the connection is done with the stream, it is not
    /// followed any more, and the protocol that carries it can leave its data alone.
    ///
    /// Takes effect once the callbacks for the current event are done: the others for
    /// it still run.
    pub fn skip(&self) {
        let entries = self.path.stream_entries();
        let asks = self.connection.asks;
        asks.skip(*self.connection.key, entries);
    }
}

impl fmt::Debug for Stream<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Stream")
            .field("connection", &self.connection.id())
            .field("id", &self.id())
            .finish()
    }
}

impl fmt::Debug for Link<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.id().fmt(f)
    }
}
