use std::fmt;
use std::ops::Range;

use crate::{Field, FieldId, Keys, Level, LinkType, ProtocolId, Timestamp};

/// A key that leads to the protocol of a payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Selector {
    /// The capture's link-layer type, for the start of a packet.
    LinkType(LinkType),
    /// A number assigned by the protocol that carries the payload, such as a
    /// UDP port. Protocols that share a numbering, such as Ethernet types,
    /// agree on one of them to name here.
    Protocol(ProtocolId, u64),
}

/// Why a dissector gave up on a layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DissectError {
    /// The data ended early, because the packet is malformed or the capture
    /// cut it short.
    Truncated,
    /// The data breaks the protocol's rules, as described.
    Invalid(&'static str),
}

impl fmt::Display for DissectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("data ended early"),
            Self::Invalid(what) => f.write_str(what),
        }
    }
}

impl std::error::Error for DissectError {}

/// What follows a dissected layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    /// Nothing to analyze further.
    Done,
    /// A payload, as a range of the bytes given to the dissector.
    Payload(Range<usize>),
}

/// How sure a dissector is that data belongs to its protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Probe {
    /// It does not.
    No,
    /// It could.
    Maybe,
    /// It almost certainly does.
    Likely,
}

/// What surrounds data that is being probed.
#[derive(Debug, Clone, Copy)]
pub struct ProbeContext<'a> {
    /// The protocol carrying the data, or `None` at the start of a packet.
    pub parent: Option<ProtocolId>,
    /// The key fields of the layers below.
    pub keys: &'a Keys<'a>,
}

/// Dissects a protocol whose units each fit in one packet.
///
/// `'p` is the lifetime of the packet. Fields refer to its bytes, and nothing is
/// copied.
///
/// One instance serves every flow, so it holds no per-flow state.
pub trait PacketDissector: Send + Sync {
    /// The protocol this dissects.
    fn protocol(&self) -> ProtocolId;

    /// Judges whether `data` is this protocol. Consulted only when no selector
    /// leads to a registered dissector.
    fn probe(&self, _data: &[u8], _context: ProbeContext<'_>) -> Probe {
        Probe::No
    }

    /// Dissects the layer at the start of `data`.
    ///
    /// `data` may include trailing bytes such as link-layer padding. Fields
    /// recorded before an error are still reported.
    fn dissect<'p>(
        &self,
        data: &'p [u8],
        context: &mut LayerContext<'_, 'p>,
    ) -> Result<Next, DissectError>;
}

/// A dissector's view of the one layer it is working on, and where it reports.
///
/// Holds nothing from earlier packets.
#[derive(Debug)]
pub struct LayerContext<'a, 'p> {
    pub(crate) level: Level,
    pub(crate) eager: bool,
    pub(crate) data: &'p [u8],
    /// Where `data` starts in the packet.
    pub(crate) offset: usize,
    pub(crate) timestamp: Option<Timestamp>,
    pub(crate) keys: &'a mut Keys<'p>,
    pub(crate) fields: &'a mut Vec<Field<'p>>,
    pub(crate) selectors: &'a mut Vec<Selector>,
}

impl<'p> LayerContext<'_, 'p> {
    /// The level requested for this protocol. Check it to avoid costly work;
    /// [`header`](Self::header) and [`detail`](Self::detail) already do.
    pub fn level(&self) -> Level {
        self.level
    }

    /// Capture time, if known.
    pub fn timestamp(&self) -> Option<Timestamp> {
        self.timestamp
    }

    /// The key fields found so far, in this layer and those below.
    pub fn keys(&self) -> &Keys<'p> {
        self.keys
    }

    /// Reports where a main header field is, if the level is [`Level::Headers`]
    /// or more.
    ///
    /// `range` is relative to the bytes given to the dissector. The value is
    /// normally decoded only if someone asks for it, so check its validity here if it
    /// matters.
    ///
    /// The engine takes note of a [key](FieldId::key) at every level, so always
    /// report those.
    pub fn header(&mut self, id: FieldId, range: Range<usize>) {
        self.field(Level::Headers, id, range);
    }

    /// Reports where a finer detail is, if the level is [`Level::Full`].
    /// Otherwise works like [`header`](Self::header).
    pub fn detail(&mut self, id: FieldId, range: Range<usize>) {
        self.field(Level::Full, id, range);
    }

    fn field(&mut self, level: Level, id: FieldId, range: Range<usize>) {
        let field = Field::encoded(id, self.data, self.offset, range);
        if id.is_key() {
            self.keys.push(field.clone());
        }
        if self.level >= level {
            self.fields
                .push(if self.eager { field.decoded() } else { field });
        }
    }

    /// Names a candidate for the payload's protocol. Call it again for
    /// alternatives; the first that leads to a registered dissector is used.
    pub fn select(&mut self, selector: Selector) {
        self.selectors.push(selector);
    }
}

/// Which side of a connection sent the data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// From the side that opened the connection, or that was seen first if the
    /// opening was not captured.
    FromInitiator,
    /// From the other side.
    FromResponder,
}

/// What a stream dissector wants after data went missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resync {
    /// Keep sending it data.
    Continue,
    /// It cannot recover this flow.
    GiveUp,
}

/// A protocol carried over a reassembled byte stream.
///
/// The engine does not drive stream protocols yet; that comes with TCP
/// reassembly.
pub trait StreamProtocol: Send + Sync {
    /// The protocol this dissects.
    fn protocol(&self) -> ProtocolId;

    /// Judges whether a stream whose next bytes are `data` is this protocol.
    /// The stream may have been picked up in the middle.
    fn probe(&self, _data: &[u8], _context: ProbeContext<'_>) -> Probe {
        Probe::No
    }

    /// Creates the state for one connection.
    fn open(&self) -> Box<dyn StreamDissector>;
}

/// Dissects one connection, both directions included.
pub trait StreamDissector: Send {
    /// Handles the next bytes sent in one direction, and returns how many it
    /// consumed. The rest is offered again, followed by newer data.
    ///
    /// Consuming everything avoids a copy, since leftovers must be stored.
    fn data<'p>(
        &mut self,
        direction: Direction,
        data: &'p [u8],
        context: &mut LayerContext<'_, 'p>,
    ) -> Result<usize, DissectError>;

    /// Reports missing data, with its length if known. Unconsumed bytes from
    /// before the gap are not offered again.
    fn gap(&mut self, _direction: Direction, _len: Option<u64>) -> Resync {
        Resync::GiveUp
    }

    /// Reports that one direction ended, so nothing more will arrive on it.
    fn end(&mut self, _direction: Direction, _context: &mut LayerContext<'_, '_>) {}
}
