use std::borrow::Cow;
use std::fmt;
use std::net::IpAddr;
use std::ops::{Deref, Range};

use crate::{DissectError, FieldId, Level, ProtocolId, Timestamp};

/// Something the engine learned from a packet.
///
/// Events borrow from the packet and the engine. Use
/// [`into_owned`](Self::into_owned) to keep one for longer.
#[derive(Debug, Clone, PartialEq)]
pub struct Event<'a> {
    /// Number of the packet, counted from one in the order the engine saw them.
    pub packet: u64,
    /// Capture time of the packet, if known.
    pub timestamp: Option<Timestamp>,
    /// What was learned.
    pub kind: EventKind<'a>,
}

impl Event<'_> {
    /// Decodes every field and copies whatever is borrowed.
    pub fn into_owned(self) -> Event<'static> {
        Event {
            packet: self.packet,
            timestamp: self.timestamp,
            kind: match self.kind {
                EventKind::Layer(layer) => EventKind::Layer(layer.into_owned()),
                EventKind::Undissected {
                    reason,
                    offset,
                    len,
                } => EventKind::Undissected {
                    reason,
                    offset,
                    len,
                },
            },
        }
    }
}

/// The kinds of [`Event`].
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum EventKind<'a> {
    /// One protocol layer was recognized.
    Layer(Layer<'a>),
    /// Bytes were left over that the engine could not analyze. Not reported
    /// where [`Depth`](crate::Depth) asked it to stop.
    Undissected {
        /// Why analysis ended here.
        reason: UndissectedReason,
        /// Where the bytes start in the packet.
        offset: usize,
        /// How many bytes there are.
        len: usize,
    },
}

/// Why bytes were left unanalyzed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UndissectedReason {
    /// No registered dissector claimed them.
    NoDissector,
    /// The packet nests more than [`MAX_LAYERS`](crate::MAX_LAYERS) layers.
    LayerLimit,
}

/// One protocol layer within a packet.
#[derive(Debug, Clone, PartialEq)]
pub struct Layer<'a> {
    /// The protocol.
    pub protocol: ProtocolId,
    /// The level it was analyzed at.
    pub level: Level,
    /// Where the layer starts in the packet.
    pub offset: usize,
    /// Length of the layer, including everything it carries.
    pub len: usize,
    /// The fields, in the order the dissector produced them.
    pub fields: Fields<'a>,
    /// Set if dissection failed. `fields` then holds what was found first.
    pub error: Option<DissectError>,
}

impl Layer<'_> {
    /// The first field with this identity.
    pub fn field(&self, id: FieldId) -> Option<&Field<'_>> {
        self.fields.iter().find(|f| f.id() == id)
    }

    /// Decodes every field and copies whatever is borrowed.
    pub fn into_owned(self) -> Layer<'static> {
        Layer {
            protocol: self.protocol,
            level: self.level,
            offset: self.offset,
            len: self.len,
            fields: self.fields.into_owned(),
            error: self.error,
        }
    }
}

/// A layer's fields. Use it as a slice of [`Field`].
// Not a `Cow`, which would be invariant over `'a` and so make events awkward to
// borrow from.
#[derive(Debug, Clone)]
pub struct Fields<'a>(Storage<'a>);

#[derive(Debug, Clone)]
enum Storage<'a> {
    Borrowed(&'a [Field<'a>]),
    Owned(Vec<Field<'a>>),
}

impl Fields<'_> {
    /// Decodes every field and copies whatever is borrowed.
    pub fn into_owned(self) -> Fields<'static> {
        let fields = match self.0 {
            Storage::Borrowed(fields) => fields.to_vec(),
            Storage::Owned(fields) => fields,
        };
        Fields(Storage::Owned(
            fields.into_iter().map(Field::into_owned).collect(),
        ))
    }
}

impl<'a> Deref for Fields<'a> {
    type Target = [Field<'a>];

    fn deref(&self) -> &Self::Target {
        match &self.0 {
            Storage::Borrowed(fields) => fields,
            Storage::Owned(fields) => fields,
        }
    }
}

impl<'a> From<&'a [Field<'a>]> for Fields<'a> {
    fn from(fields: &'a [Field<'a>]) -> Self {
        Self(Storage::Borrowed(fields))
    }
}

impl PartialEq for Fields<'_> {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}

/// A field found in a packet.
///
/// Its value is decoded each time it is asked for, and not before, unless
/// [`Settings::eager`](crate::Settings::eager) is set.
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

    /// Creates a field from its layer and its range there. The range is cut to
    /// fit the layer.
    pub(crate) fn encoded(
        id: FieldId,
        layer: &'a [u8],
        offset: usize,
        range: Range<usize>,
    ) -> Self {
        let end = range.end.min(layer.len());
        let start = range.start.min(end);
        Self {
            id,
            range: offset + start..offset + end,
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

    /// The value, decoded now if it was not before.
    pub fn value(&self) -> Value<'_> {
        match &self.content {
            Content::Encoded { layer, offset } => self.decode(layer, *offset),
            Content::Decoded(value) => value.borrowed(),
        }
    }

    /// Decodes the value for good.
    pub(crate) fn decoded(self) -> Self {
        let value = match self.content {
            Content::Encoded { layer, offset } => self.decode(layer, offset),
            Content::Decoded(value) => value,
        };
        Self {
            id: self.id,
            range: self.range,
            content: Content::Decoded(value),
        }
    }

    fn decode<'b>(&self, layer: &'b [u8], offset: usize) -> Value<'b> {
        let range = self.range.start - offset..self.range.end - offset;
        self.id.decoder()(layer, range)
    }

    /// Decodes the value and copies whatever is borrowed.
    pub fn into_owned(self) -> Field<'static> {
        let field = self.decoded();
        let Content::Decoded(value) = field.content else {
            unreachable!("just decoded");
        };
        Field {
            id: field.id,
            range: field.range,
            content: Content::Decoded(value.into_owned()),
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
