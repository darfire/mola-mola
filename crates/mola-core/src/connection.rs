//! What callbacks can ask about a connection.

use std::any::{Any, TypeId};
use std::cell::{RefCell, RefMut};
use std::fmt;
use std::net::{IpAddr, SocketAddr};

use crate::connections::{Id, Tracker};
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
    /// The contexts that took a packet of it, a bit each.
    pub seen: u64,
    /// Those that are done with it.
    pub done: u64,
    /// What callbacks keep about it.
    pub data: Data,
}

/// What callbacks keep about a connection: one value for each context and type.
#[derive(Default)]
pub(crate) struct Data(RefCell<Vec<Kept>>);

/// A value that a context keeps: whose it is, its type, and itself.
type Kept = (usize, TypeId, Box<dyn Any + Send>);

impl Data {
    /// The value of type `T` of context `owner`, made if there is none.
    pub fn get<T: Default + Send + 'static>(&self, owner: usize) -> RefMut<'_, T> {
        let slots = self.0.borrow_mut();
        RefMut::map(slots, |slots| {
            let at = slots
                .iter()
                .position(|(of, kind, _)| *of == owner && *kind == TypeId::of::<T>());
            let at = at.unwrap_or_else(|| {
                slots.push((owner, TypeId::of::<T>(), Box::new(T::default())));
                slots.len() - 1
            });
            slots[at].2.downcast_mut().expect("kept by its type")
        })
    }

    /// Drops it all.
    pub fn clear(&mut self) {
        let slots = self.0.get_mut();
        // Gives the room back too: most connections never have any.
        *slots = Vec::new();
    }
}

impl fmt::Debug for Data {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.0.try_borrow().map(|slots| slots.len());
        f.debug_struct("Data").field("values", &count.ok()).finish()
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
}

impl From<Connection<'_>> for ConnectionId {
    fn from(connection: Connection<'_>) -> Self {
        connection.id()
    }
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

    pub fn get(&self) -> Option<Connection<'a>> {
        match self {
            Self::None => None,
            Self::Known(connection) => Some(*connection),
            Self::Within(tracker, (key, _)) => tracker.get(key),
        }
    }
}

impl fmt::Debug for Link<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.id().fmt(f)
    }
}
