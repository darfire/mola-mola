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
    /// Like `Payload`, but a later part of a fragmented one, which cannot be
    /// analyzed on its own.
    Fragment(Range<usize>),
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
    /// The link-layer type of the packet.
    pub link_type: LinkType,
    /// The key fields of the layers below.
    pub keys: &'a Keys<'a>,
}

/// Dissects a protocol whose units each fit in one packet.
///
/// The work is in two parts. [`parse_frame`](Self::parse_frame) runs for every layer and
/// does only what the engine needs. [`parse_fields`](Self::parse_fields) runs if the caller
/// wants to see the fields.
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

    /// Checks the layer at the start of `data`, reports its keys, and finds what
    /// it carries.
    ///
    /// `data` may include trailing bytes such as link-layer padding. Keys
    /// reported before an error still count.
    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError>;

    /// Lists the fields of the layer at the start of `data`, in order, keys
    /// included.
    ///
    /// Also called for layers that [`parse_frame`](Self::parse_frame) rejected, so
    /// nothing about `data` can be taken for granted. There is no need to check
    /// ranges, though: fields that do not fit are left out.
    fn parse_fields(&self, data: &[u8], list: &mut FieldList<'_>);
}

/// What a dissector knows about the one layer it is working on, and where it
/// reports to the engine.
///
/// Holds nothing from earlier packets.
#[derive(Debug)]
pub struct LayerContext<'a, 'p> {
    pub(crate) data: &'p [u8],
    /// Where `data` starts in the packet.
    pub(crate) offset: usize,
    pub(crate) timestamp: Option<Timestamp>,
    pub(crate) keys: &'a mut Keys<'p>,
    pub(crate) selectors: &'a mut Vec<Selector>,
}

impl<'p> LayerContext<'_, 'p> {
    /// Capture time, if known.
    pub fn timestamp(&self) -> Option<Timestamp> {
        self.timestamp
    }

    /// The key fields found so far, in this layer and those below.
    pub fn keys(&self) -> &Keys<'p> {
        self.keys
    }

    /// Reports where a [key](FieldId::key) is, for [`Depth`](crate::Depth) rules.
    ///
    /// `range` is relative to the bytes given to the dissector. A key that does
    /// not fit is ignored.
    pub fn key(&mut self, id: FieldId, range: Range<usize>) {
        debug_assert!(id.is_key(), "`{id}` was not declared as a key");
        if let Some(field) = Field::encoded(id, self.data, self.offset, range) {
            self.keys.push(field);
        }
    }

    /// Names a candidate for the payload's protocol. Call it again for
    /// alternatives; the first that leads to a registered dissector is used.
    pub fn select(&mut self, selector: Selector) {
        self.selectors.push(selector);
    }
}

/// Where a dissector lists its fields.
///
/// Every `range` is relative to the bytes given to the dissector. The values are
/// decoded only if someone reads them.
pub struct FieldList<'a> {
    pub(crate) level: Level,
    pub(crate) visit: &'a mut dyn FnMut(&FieldId, Range<usize>),
}

impl FieldList<'_> {
    /// The level requested for this protocol. Check it to avoid costly work;
    /// [`header`](Self::header) and [`detail`](Self::detail) already do.
    pub fn level(&self) -> Level {
        self.level
    }

    /// Lists a main header field, if the level is [`Level::Headers`] or more.
    pub fn header(&mut self, id: FieldId, range: Range<usize>) {
        if self.level >= Level::Headers {
            (self.visit)(&id, range);
        }
    }

    /// Lists a finer detail, if the level is [`Level::Full`].
    pub fn detail(&mut self, id: FieldId, range: Range<usize>) {
        if self.level >= Level::Full {
            (self.visit)(&id, range);
        }
    }
}

impl fmt::Debug for FieldList<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FieldList")
            .field("level", &self.level)
            .finish_non_exhaustive()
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
/// reassembly, and so does a way for them to report fields.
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
    fn data(
        &mut self,
        direction: Direction,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<usize, DissectError>;

    /// Reports missing data, with its length if known. Unconsumed bytes from
    /// before the gap are not offered again.
    fn gap(&mut self, _direction: Direction, _len: Option<u64>) -> Resync {
        Resync::GiveUp
    }

    /// Reports that one direction ended, so nothing more will arrive on it.
    fn end(&mut self, _direction: Direction, _context: &mut LayerContext<'_, '_>) {}
}
