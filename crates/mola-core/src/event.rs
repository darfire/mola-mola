use std::borrow::Cow;
use std::fmt;
use std::net::IpAddr;
use std::ops::Range;

use crate::{
    DissectError, EventId, FieldId, FieldList, PacketDissector, ProtocolId, StreamProtocol,
    Timestamp,
};

/// The bytes that an event's offsets and ranges refer to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin<'a> {
    /// The captured packet.
    Packet,
    /// A payload put back together from fragments, which arrived as these
    /// pieces, in the order they fill it. The event's packet is the one that
    /// completed it.
    Reassembled(Cow<'a, [Piece]>),
    /// The bytes of the event itself, which were somewhere within this part of a
    /// stream.
    Stream {
        /// Which side sent them.
        direction: crate::Direction,
        /// Where they were in that side's stream.
        place: Range<u64>,
    },
    /// As for [`Stream`](Self::Stream), but in a stream that a protocol made from what
    /// it carries, for example by decrypting it. Places count from that stream's own
    /// start. [`Notice::stack`](crate::Notice::stack) says which protocols it is inside of.
    Inner {
        /// Which side sent them.
        direction: crate::Direction,
        /// Where they were in that side's inner stream.
        place: Range<u64>,
    },
}

impl Origin<'_> {
    /// Copies whatever is borrowed.
    pub fn into_owned(self) -> Origin<'static> {
        match self {
            Self::Packet => Origin::Packet,
            Self::Reassembled(pieces) => Origin::Reassembled(Cow::Owned(pieces.into_owned())),
            Self::Stream { direction, place } => Origin::Stream { direction, place },
            Self::Inner { direction, place } => Origin::Inner { direction, place },
        }
    }
}

/// Where one fragment's bytes went in a reassembled payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Piece {
    /// The packet that carried them.
    pub packet: u64,
    /// Where they are in that packet.
    pub offset: usize,
    /// Where they went in the reassembled payload.
    pub start: usize,
    /// How many bytes there are. Bytes that an earlier piece already supplied
    /// are counted again.
    pub len: usize,
}

/// The next bytes of a stream. Borrowed from the packet if they arrived in
/// order, from a buffer if they had to wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamData<'a> {
    /// The connection.
    pub connection: ConnectionId,
    /// Which side sent them.
    pub direction: crate::Direction,
    /// Where they start in that side's stream.
    pub offset: u64,
    /// The bytes.
    pub bytes: Cow<'a, [u8]>,
}

/// A hole in a stream that will not fill.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamGap {
    /// The connection.
    pub connection: ConnectionId,
    /// Which side's stream.
    pub direction: crate::Direction,
    /// Where the missing bytes start.
    pub offset: u64,
    /// How many there are.
    pub len: u64,
}

/// One side of a stream is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamEnd {
    /// The connection.
    pub connection: ConnectionId,
    /// Which side closed.
    pub direction: crate::Direction,
    /// The length of that side's stream.
    pub offset: u64,
}

/// Stream data that was seen before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamRetransmission {
    /// The connection.
    pub connection: ConnectionId,
    /// Which side sent it again.
    pub direction: crate::Direction,
    /// Where it starts in that side's stream.
    pub offset: u64,
    /// How many bytes came again.
    pub len: u64,
}

/// A segment that arrived before the data that goes before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamOutOfOrder {
    /// The connection.
    pub connection: ConnectionId,
    /// Which side sent it.
    pub direction: crate::Direction,
    /// Where it starts in that side's stream.
    pub offset: u64,
    /// How many bytes it has.
    pub len: u64,
    /// How many bytes there are between the end of what was passed on and this
    /// segment. Some of them may be waiting already.
    pub ahead: u64,
}

/// Two versions of the same stream bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamConflict<'a> {
    /// The connection.
    pub connection: ConnectionId,
    /// Which side sent them.
    pub direction: crate::Direction,
    /// Where they start in that side's stream.
    pub offset: u64,
    /// The version that arrived first, which the stream has.
    pub kept: Cow<'a, [u8]>,
    /// The version that arrived now, as long as the other one.
    pub dropped: Cow<'a, [u8]>,
}

/// Tells connections apart, within one run, also across workers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnectionId(pub u64);

impl fmt::Display for ConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Which connection a packet belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionInfo {
    /// The connection.
    pub id: ConnectionId,
    /// The protocol that carries it.
    pub protocol: ProtocolId,
    /// Which side sent the packet.
    pub direction: crate::Direction,
    /// Whether this is its first packet.
    pub started: bool,
}

/// A connection that is over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionEnd {
    /// The connection.
    pub id: ConnectionId,
    /// The protocol that carried it.
    pub protocol: ProtocolId,
    /// Why it is over.
    pub reason: EndReason,
    /// Capture times of its first and last packets, if known.
    pub first_seen: Option<Timestamp>,
    /// See `first_seen`.
    pub last_seen: Option<Timestamp>,
    /// Packets from the initiator, then from the responder.
    pub packets: [u64; 2],
    /// Bytes of the connection's layer and what it carried, from the initiator,
    /// then from the responder.
    pub bytes: [u64; 2],
}

/// Why a connection is over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EndReason {
    /// Both sides closed it.
    Closed,
    /// A side aborted it.
    Reset,
    /// It was silent for too long.
    Timeout,
    /// Room was needed for newer connections.
    Evicted,
    /// The capture ended while it was open.
    Unfinished,
}

impl fmt::Display for EndReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Closed => "closed",
            Self::Reset => "reset",
            Self::Timeout => "timeout",
            Self::Evicted => "evicted",
            Self::Unfinished => "unfinished",
        })
    }
}

/// A fragmented payload that was given up on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Discard {
    /// Why.
    pub reason: DiscardReason,
    /// The protocol whose payload it was.
    pub protocol: ProtocolId,
    /// The packet of its first fragment to arrive.
    pub first_packet: u64,
    /// How many fragments had arrived.
    pub fragments: usize,
    /// How many bytes were held for it.
    pub bytes: usize,
}

/// Why a fragmented payload was given up on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DiscardReason {
    /// Its missing pieces did not arrive in time.
    Timeout,
    /// Room was needed for newer payloads.
    Evicted,
    /// Two pieces disagreed about the same bytes, or about where it ends.
    Conflict,
    /// It would be larger than the protocol allows, or than the memory limit.
    TooLarge,
}

impl fmt::Display for DiscardReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Timeout => "timeout",
            Self::Evicted => "evicted",
            Self::Conflict => "conflict",
            Self::TooLarge => "too large",
        })
    }
}

/// Why bytes were left unanalyzed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UndissectedReason {
    /// No registered dissector claimed them.
    NoDissector,
    /// They are a later part of a fragmented packet, and mean nothing alone.
    Fragment,
    /// The packet nests more than [`MAX_LAYERS`](crate::MAX_LAYERS) layers.
    LayerLimit,
}

impl fmt::Display for UndissectedReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoDissector => "no dissector",
            Self::Fragment => "fragment",
            Self::LayerLimit => "layer limit",
        })
    }
}

/// One protocol layer within a packet.
///
/// Its fields are only looked at when asked for. Those with a fixed position are
/// read directly. The dissector looks for the others, anew for each call.
#[derive(Clone)]
pub struct Layer<'a> {
    /// The protocol.
    pub protocol: ProtocolId,
    /// Where the layer starts in the packet, or in the reassembled payload; see
    /// [`Notice::origin`](crate::Notice::origin).
    pub offset: usize,
    /// Length of the layer, including everything it carries.
    pub len: usize,
    /// What it carries, in the same bytes as [`offset`](Self::offset): its payload, or a
    /// piece of one, also when that goes on to a stream, as TCP's does, and not to
    /// another layer. None if it carries nothing, or if dissection failed.
    pub payload: Option<Range<usize>>,
    /// Set if dissection failed. There can still be fields.
    pub error: Option<DissectError>,
    pub(crate) source: FieldSource<'a>,
}

/// Where a layer's fields come from.
#[derive(Clone)]
pub(crate) enum FieldSource<'a> {
    Dissector {
        dissector: &'a dyn PacketDissector,
        data: &'a [u8],
    },
    /// An event in a stream.
    Message {
        protocol: &'a dyn StreamProtocol,
        event: EventId,
        data: &'a [u8],
        /// What the dissector knows besides.
        known: Option<(FieldId, &'a str)>,
    },
    Owned(Vec<Field<'static>>),
}

impl<'a> Layer<'a> {
    /// Passes each field to `visit`: first those with a fixed position, then the
    /// others. Allocates nothing.
    pub fn visit_fields<'s>(&'s self, mut visit: impl FnMut(Field<'s>)) {
        match &self.source {
            FieldSource::Dissector { dissector, data } => {
                // Those with a fixed position come first in the table.
                let fixed = |id: &&FieldId| id.position().is_some();
                for id in dissector.fields().iter().take_while(fixed) {
                    if let Some(field) = self.fixed(id, data) {
                        visit(field);
                    }
                }
                self.visit_listed(data, &mut visit);
            }
            FieldSource::Message { data, known, .. } => {
                if let Some((id, text)) = known {
                    visit(Field::new(*id, *text));
                }
                self.visit_listed(data, &mut visit);
            }
            FieldSource::Owned(fields) => fields.iter().for_each(|f| visit(f.borrowed())),
        }
    }

    fn visit_listed<'s>(&'s self, data: &'s [u8], visit: &mut impl FnMut(Field<'s>)) {
        self.search(|id, range| {
            if let Some(field) = Field::encoded(*id, data, self.offset, range) {
                visit(field);
            }
            false
        });
    }

    /// Every field, in the same order as [`visit_fields`](Self::visit_fields),
    /// which avoids allocating.
    pub fn fields(&self) -> Vec<Field<'_>> {
        let mut fields = Vec::new();
        self.visit_fields(|field| fields.push(field));
        fields
    }

    /// The first field with this identity.
    pub fn field(&self, id: FieldId) -> Option<Field<'_>> {
        if !id.is_of(self.protocol) {
            return None;
        }
        let data = match &self.source {
            FieldSource::Message {
                known: Some((known, text)),
                ..
            } if *known == id => return Some(Field::new(id, *text)),
            FieldSource::Dissector { data, .. } | FieldSource::Message { data, .. } => *data,
            FieldSource::Owned(fields) => {
                return fields.iter().find(|f| f.id == id).map(Field::borrowed);
            }
        };
        if id.position().is_some() {
            return self.fixed(&id, data);
        }
        let mut found = None;
        self.search(|candidate, range| {
            if *candidate == id {
                found = Field::encoded(*candidate, data, self.offset, range);
            }
            found.is_some()
        });
        found
    }

    /// The value of the first field with this identity.
    pub fn value(&self, id: FieldId) -> Option<Value<'_>> {
        self.field(id).map(Field::into_value)
    }

    /// The same, borrowed from the bytes that the layer is in rather than from the
    /// layer, so that it outlasts it.
    pub(crate) fn lasting_value(&self, id: FieldId) -> Option<Value<'a>> {
        let FieldSource::Dissector { data, .. } = &self.source else {
            return self.value(id).map(Value::into_owned);
        };
        let data: &'a [u8] = data;
        if !id.is_of(self.protocol) {
            return None;
        }
        if id.position().is_some() {
            return self.fixed(&id, data).map(Field::into_value);
        }
        let mut found = None;
        self.search(|candidate, range| {
            if *candidate == id {
                found = Field::encoded(*candidate, data, self.offset, range);
            }
            found.is_some()
        });
        found.map(Field::into_value)
    }

    /// A field with a fixed position, if it has one and fits.
    fn fixed<'s>(&self, id: &FieldId, data: &'s [u8]) -> Option<Field<'s>> {
        let position = id.position()?;
        Field::encoded(*id, data, self.offset, position)
    }

    /// Has the dissector look for the other fields, until `visit` returns `true`.
    fn search(&self, mut visit: impl FnMut(&FieldId, Range<usize>) -> bool) {
        let mut list = FieldList {
            visit: &mut visit,
            done: false,
        };
        match &self.source {
            FieldSource::Dissector { dissector, data } => dissector.parse_fields(data, &mut list),
            FieldSource::Message {
                protocol,
                event,
                data,
                ..
            } => protocol.parse_fields(*event, data, &mut list),
            FieldSource::Owned(_) => {}
        }
    }

    /// Decodes every field and copies whatever is borrowed.
    pub fn into_owned(self) -> Layer<'static> {
        let fields = match self.source {
            FieldSource::Owned(fields) => fields,
            _ => self.fields().into_iter().map(Field::into_owned).collect(),
        };
        Layer {
            protocol: self.protocol,
            offset: self.offset,
            len: self.len,
            payload: self.payload,
            error: self.error,
            source: FieldSource::Owned(fields),
        }
    }
}

impl PartialEq for Layer<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.protocol == other.protocol
            && self.offset == other.offset
            && self.len == other.len
            && self.error == other.error
            && self.fields() == other.fields()
    }
}

impl fmt::Debug for Layer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Layer")
            .field("protocol", &self.protocol)
            .field("offset", &self.offset)
            .field("len", &self.len)
            .field("error", &self.error)
            .field("fields", &self.fields())
            .finish()
    }
}

/// A field found in a packet.
///
/// Its value is decoded each time it is asked for, and not before.
#[derive(Clone)]
pub struct Field<'a> {
    id: FieldId,
    range: Range<usize>,
    content: Content<'a>,
}

#[derive(Clone)]
enum Content<'a> {
    Encoded {
        layer: &'a [u8],
        /// Where the layer starts in the packet.
        offset: usize,
    },
    Decoded(Value<'a>),
}

impl<'a> Field<'a> {
    /// Creates a field whose value is already known and has no bytes of its own.
    pub fn new(id: FieldId, value: impl Into<Value<'a>>) -> Self {
        Self {
            id,
            range: 0..0,
            content: Content::Decoded(value.into()),
        }
    }

    /// Creates a field from its layer and its range there, if that fits.
    pub(crate) fn encoded(
        id: FieldId,
        layer: &'a [u8],
        offset: usize,
        range: Range<usize>,
    ) -> Option<Self> {
        layer.get(range.clone())?;
        Some(Self::located(id, layer, offset, range))
    }

    /// Creates a field from its layer and its range there, which fits.
    pub(crate) fn located(
        id: FieldId,
        layer: &'a [u8],
        offset: usize,
        range: Range<usize>,
    ) -> Self {
        Self {
            id,
            range: offset + range.start..offset + range.end,
            content: Content::Encoded { layer, offset },
        }
    }

    /// Which field of the protocol this is.
    pub fn id(&self) -> FieldId {
        self.id
    }

    /// The bytes of the packet that the value comes from. Always within the
    /// packet. Empty if the value has no bytes of its own.
    pub fn range(&self) -> Range<usize> {
        self.range.clone()
    }

    /// The decoded value.
    pub fn value(&self) -> Value<'_> {
        match &self.content {
            Content::Encoded { layer, offset } => self.decode(layer, *offset),
            Content::Decoded(value) => value.borrowed(),
        }
    }

    /// What the value stands for, such as `TLS 1.2` for 0x0303, if it is a number
    /// that the protocol [has a name for](crate::FieldDef::names).
    pub fn value_name(&self) -> Option<&'static str> {
        let names = self.id.known_names()?;
        match self.value() {
            Value::Unsigned(number) => names.get(number),
            _ => None,
        }
    }

    /// The decoded value, which can outlive the field.
    pub fn into_value(self) -> Value<'a> {
        match self.content {
            Content::Encoded { layer, offset } => self.decode(layer, offset),
            Content::Decoded(value) => value,
        }
    }

    fn decode<'b>(&self, layer: &'b [u8], offset: usize) -> Value<'b> {
        let range = self.range.start - offset..self.range.end - offset;
        self.id.decoder()(layer, range)
    }

    /// The same field, borrowing from this one instead of copying.
    fn borrowed(&self) -> Field<'_> {
        Field {
            id: self.id,
            range: self.range(),
            content: match &self.content {
                Content::Encoded { layer, offset } => Content::Encoded {
                    layer,
                    offset: *offset,
                },
                Content::Decoded(value) => Content::Decoded(value.borrowed()),
            },
        }
    }

    /// Decodes the value and copies whatever is borrowed.
    pub fn into_owned(self) -> Field<'static> {
        Field {
            id: self.id,
            range: self.range(),
            content: Content::Decoded(self.into_value().into_owned()),
        }
    }
}

impl PartialEq for Field<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id && self.range == other.range && self.value() == other.value()
    }
}

impl fmt::Debug for Field<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Field")
            .field("id", &self.id)
            .field("range", &self.range)
            .field("value", &self.value())
            .finish()
    }
}

/// A decoded value.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Value<'a> {
    /// A flag.
    Bool(bool),
    /// An unsigned number.
    Unsigned(u64),
    /// A signed number.
    Signed(i64),
    /// Text. Borrowed if the packet holds it in readable form.
    Text(Cow<'a, str>),
    /// Raw bytes. Borrowed unless they had to be decoded first.
    Bytes(Cow<'a, [u8]>),
    /// An IPv4 or IPv6 address.
    Ip(IpAddr),
    /// A 48-bit hardware address.
    Mac([u8; 6]),
}

impl Value<'_> {
    /// The same value, borrowing from this one instead of copying.
    pub fn borrowed(&self) -> Value<'_> {
        match self {
            Self::Text(v) => Value::Text(Cow::Borrowed(v)),
            Self::Bytes(v) => Value::Bytes(Cow::Borrowed(v)),
            Self::Bool(v) => Value::Bool(*v),
            Self::Unsigned(v) => Value::Unsigned(*v),
            Self::Signed(v) => Value::Signed(*v),
            Self::Ip(v) => Value::Ip(*v),
            Self::Mac(v) => Value::Mac(*v),
        }
    }

    /// Copies whatever is borrowed.
    pub fn into_owned(self) -> Value<'static> {
        match self {
            Self::Bool(v) => Value::Bool(v),
            Self::Unsigned(v) => Value::Unsigned(v),
            Self::Signed(v) => Value::Signed(v),
            Self::Text(v) => Value::Text(Cow::Owned(v.into_owned())),
            Self::Bytes(v) => Value::Bytes(Cow::Owned(v.into_owned())),
            Self::Ip(v) => Value::Ip(v),
            Self::Mac(v) => Value::Mac(v),
        }
    }
}

/// Numbers in decimal, bytes in hexadecimal, and addresses in their usual
/// notation.
impl fmt::Display for Value<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bool(v) => write!(f, "{v}"),
            Self::Unsigned(v) => write!(f, "{v}"),
            Self::Signed(v) => write!(f, "{v}"),
            Self::Text(v) => f.write_str(v),
            Self::Bytes(v) => v.iter().try_for_each(|byte| write!(f, "{byte:02x}")),
            Self::Ip(v) => write!(f, "{v}"),
            Self::Mac([a, b, c, d, e, g]) => {
                write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
            }
        }
    }
}

macro_rules! value_from {
    ($($from:ty => |$v:ident| $value:expr;)*) => {$(
        impl<'a> From<$from> for Value<'a> {
            fn from($v: $from) -> Self {
                $value
            }
        }
    )*};
}

value_from! {
    bool => |v| Self::Bool(v);
    u8 => |v| Self::Unsigned(v.into());
    u16 => |v| Self::Unsigned(v.into());
    u32 => |v| Self::Unsigned(v.into());
    u64 => |v| Self::Unsigned(v);
    i64 => |v| Self::Signed(v);
    &'a str => |v| Self::Text(v.into());
    String => |v| Self::Text(v.into());
    Cow<'a, str> => |v| Self::Text(v);
    &'a [u8] => |v| Self::Bytes(v.into());
    Vec<u8> => |v| Self::Bytes(v.into());
    IpAddr => |v| Self::Ip(v);
    [u8; 6] => |v| Self::Mac(v);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_read_as_people_expect() {
        let shown = |value: Value<'_>| value.to_string();
        assert_eq!(shown(true.into()), "true");
        assert_eq!(shown(1500u16.into()), "1500");
        assert_eq!(shown(Value::Signed(-3)), "-3");
        assert_eq!(shown(Value::Text("a b".into())), "a b");
        assert_eq!(shown(b"\x00\xab"[..].into()), "00ab");
        assert_eq!(shown(IpAddr::from([10, 0, 0, 1]).into()), "10.0.0.1");
        assert_eq!(shown([2, 0, 0xab, 0, 0, 9].into()), "02:00:ab:00:00:09");
    }
}
