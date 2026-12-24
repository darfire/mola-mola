//! What callbacks can ask about a connection.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use crate::connections::{Flows, Id};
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
    /// For each graph of graph taps, the node that took its layer in its first packet
    /// (`u8::MAX` for none), and where the graph was after it.
    pub nodes: Option<Box<[(u8, u64)]>>,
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
    /// To be looked up only if somebody asks: the connection of the packet in each flow
    /// table, of which the calling tap's counts.
    Within(&'a Flows, &'a [Option<(Id, ConnectionId)>]),
}

impl<'a> Link<'a> {
    pub fn within(flows: &'a Flows, within: &'a [Option<(Id, ConnectionId)>]) -> Self {
        match within.iter().any(Option::is_some) {
            true => Self::Within(flows, within),
            false => Self::None,
        }
    }

    /// The table of the calling tap that has a connection for the packet, and that
    /// connection: of the innermost layer, if its nodes took several.
    fn ours(
        flows: &'a Flows,
        within: &'a [Option<(Id, ConnectionId)>],
    ) -> Option<(usize, &'a (Id, ConnectionId))> {
        let bit = flows.asks.current.get();
        let tables = (0..within.len())
            .rev()
            .filter(|table| flows.taps(*table) & bit != 0);
        tables
            .into_iter()
            .find_map(|table| Some((table, within[table].as_ref()?)))
    }

    pub fn id(&self) -> Option<ConnectionId> {
        match self {
            Self::None => None,
            Self::Known(connection) => Some(connection.id()),
            Self::Within(flows, within) => Self::ours(flows, within).map(|(_, (_, id))| *id),
        }
    }

    /// Where callbacks say what they are done with, if there is a connection.
    pub fn asks(&self) -> Option<&'a Asks> {
        match self {
            Self::None => None,
            Self::Known(connection) => Some(connection.asks),
            Self::Within(flows, _) => Some(&flows.asks),
        }
    }

    pub fn get(&self) -> Option<Connection<'a>> {
        match self {
            Self::None => None,
            Self::Known(connection) => Some(*connection),
            Self::Within(flows, within) => {
                let (table, (key, _)) = Self::ours(flows, within)?;
                flows.get(table, key)
            }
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
