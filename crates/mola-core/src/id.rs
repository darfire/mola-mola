use std::fmt;
use std::hash::{Hash, Hasher};
use std::ops::Range;

use crate::decode::Decoder;

/// A protocol's identity, made from its stable, lowercase name, such as `tcp`.
///
/// The name is turned into a number at compile time, and only the numbers are
/// compared.
#[derive(Clone, Copy)]
pub struct ProtocolId {
    number: u64,
    name: &'static str,
}

impl ProtocolId {
    /// Creates an identifier. Two identifiers with the same name are equal.
    pub const fn new(name: &'static str) -> Self {
        Self {
            number: hash(HASH_SEED, name),
            name,
        }
    }

    /// The protocol's name.
    pub const fn name(self) -> &'static str {
        self.name
    }

    /// The number made of its name, the same from run to run.
    pub(crate) const fn number(self) -> u64 {
        self.number
    }
}

/// Declares the fields of a protocol, and a table with all of them.
///
/// The table's name comes first. Its order is the order in which fields are
/// shown. Those without a fixed position must come last.
///
/// ```
/// use mola_core::{FieldId, ProtocolId, decode, fields};
///
/// pub const UDP: ProtocolId = ProtocolId::new("udp");
///
/// fields! {
///     /// Every field of UDP.
///     pub const FIELDS;
///
///     /// Source port.
///     pub const SRC_PORT = FieldId::new(UDP, "src_port", decode::unsigned).at(0..2);
///     /// Destination port.
///     pub const DST_PORT = FieldId::new(UDP, "dst_port", decode::unsigned).at(2..4);
///     /// Checksum.
///     pub const CHECKSUM = FieldId::new(UDP, "checksum", decode::unsigned).at(6..8).detail();
/// }
///
/// assert_eq!(FIELDS, [SRC_PORT, DST_PORT, CHECKSUM]);
/// ```
#[macro_export]
macro_rules! fields {
    (
        $(#[$table_attribute:meta])*
        $table_visibility:vis const $table:ident;
        $(
            $(#[$attribute:meta])*
            $visibility:vis const $field:ident = $id:expr;
        )*
    ) => {
        $(
            $(#[$attribute])*
            $visibility const $field: $crate::FieldId = $crate::field!($id);
        )*
        $(#[$table_attribute])*
        $table_visibility const $table: &[$crate::FieldId] = &[$($field),*];
    };
}

/// A list of events that lives as long as the program, from [`EventId`]s and typed
/// [`Event`](crate::Event)s alike, such as for
/// [`PacketDissector::events`](crate::PacketDissector::events).
///
/// ```
/// use mola_core::{Event, EventId, ProtocolId, events};
///
/// const DNS: ProtocolId = ProtocolId::new("dns");
/// const QUERY: Event<()> = Event::new(DNS, "query");
/// const RESPONSE: EventId = EventId::new(DNS, "response");
/// let both: &'static [EventId] = events![QUERY, RESPONSE];
/// assert_eq!(both, [QUERY.id(), RESPONSE]);
/// ```
#[macro_export]
macro_rules! events {
    ($($event:expr),* $(,)?) => {{
        const EVENTS: &[$crate::EventId] = &[$($event.id()),*];
        EVENTS
    }};
}

/// Makes the identity of one field from its [declaration](crate::FieldDef), for a constant.
///
/// ```
/// use mola_core::{FieldId, ProtocolId, decode, field};
///
/// const UDP: ProtocolId = ProtocolId::new("udp");
/// const LENGTH: FieldId = field!(FieldId::new(UDP, "length", decode::unsigned).at(4..6));
/// assert_eq!(LENGTH.position(), Some(4..6));
/// ```
#[macro_export]
macro_rules! field {
    ($declaration:expr) => {{
        static DECLARATION: $crate::FieldDef = $declaration;
        $crate::FieldId::of(&DECLARATION)
    }};
}

/// What the numbers in a field stand for, such as 6 for TCP. See
/// [`FieldDef::names`].
#[derive(Debug)]
pub struct Names(&'static [(u64, &'static str)]);

impl Names {
    /// A table of numbers and their names.
    ///
    /// # Panics
    ///
    /// If the numbers are not in ascending order. In a constant, that is an error
    /// while compiling.
    pub const fn new(table: &'static [(u64, &'static str)]) -> Self {
        let mut i = 1;
        while i < table.len() {
            assert!(table[i - 1].0 < table[i].0, "not in ascending order");
            i += 1;
        }
        Self(table)
    }

    /// The name of a number, if it has one.
    pub fn get(&self, number: u64) -> Option<&'static str> {
        let found = self.0.binary_search_by_key(&number, |(number, _)| *number);
        found.ok().map(|i| self.0[i].1)
    }

    /// Every number that has a name, in order.
    pub fn iter(&self) -> impl Iterator<Item = (u64, &'static str)> + use<> {
        self.0.iter().copied()
    }
}

/// A field of a protocol: its name, how to decode it, and where it is if that
/// never varies.
///
/// Declare them with [`fields!`](crate::fields), or one by one with
/// [`field!`](crate::field). It is only a pointer to its [declaration](FieldDef), so it is
/// cheap to copy and to compare: two are equal if they come from the same declaration.
#[derive(Clone, Copy)]
pub struct FieldId(&'static FieldDef);

/// What declares a field, such as `FieldId::new(UDP, "length", decode::unsigned).at(4..6)`.
/// [`fields!`](crate::fields) and [`field!`](crate::field) make it a [`FieldId`].
#[derive(Clone, Copy)]
pub struct FieldDef {
    /// Stays the same from run to run, for hashing.
    number: u64,
    protocol: u64,
    name: &'static str,
    decode: Decoder,
    position: Option<(u16, u16)>,
    detail: bool,
    names: Option<&'static Names>,
}

impl FieldId {
    /// Declares a main header field. See [`FieldDef`].
    #[allow(clippy::new_ret_no_self)] // The declaration becomes the identity in a static.
    pub const fn new(protocol: ProtocolId, name: &'static str, decode: Decoder) -> FieldDef {
        FieldDef {
            number: hash(protocol.number, name),
            protocol: protocol.number,
            name,
            decode,
            position: None,
            detail: false,
            names: None,
        }
    }

    /// The identity of a declaration in a static. Use [`field!`](crate::field) instead.
    #[doc(hidden)]
    pub const fn of(declaration: &'static FieldDef) -> Self {
        Self(declaration)
    }

    /// What the field's numbers stand for, if its protocol says.
    pub const fn known_names(self) -> Option<&'static Names> {
        self.0.names
    }

    /// The field's name, without its protocol.
    pub const fn name(self) -> &'static str {
        self.0.name
    }

    /// How the field's bytes become its value.
    pub const fn decoder(self) -> Decoder {
        self.0.decode
    }

    /// The field's position in the layer, if it never varies.
    pub const fn position(self) -> Option<Range<usize>> {
        match self.0.position {
            Some((start, end)) => Some(start as usize..end as usize),
            None => None,
        }
    }

    /// Whether this is a [`detail`](FieldDef::detail), not a main header field.
    pub const fn is_detail(self) -> bool {
        self.0.detail
    }

    /// Whether the field belongs to this protocol.
    pub const fn is_of(self, protocol: ProtocolId) -> bool {
        self.0.protocol == protocol.number
    }
}

impl FieldDef {
    /// Fixes the field's position, as a range of the layer's bytes. It is then
    /// read directly, without the dissector's help.
    ///
    /// Only for a field that every layer of the protocol has, always in the same
    /// place. Dissectors look for the others.
    ///
    /// # Panics
    ///
    /// If the range is reversed or goes beyond 65535.
    pub const fn at(self, range: Range<usize>) -> Self {
        assert!(range.start <= range.end && range.end <= u16::MAX as usize);
        Self {
            position: Some((range.start as u16, range.end as u16)),
            ..self
        }
    }

    /// Marks this as a finer detail, which a summary would leave out.
    pub const fn detail(self) -> Self {
        Self {
            detail: true,
            ..self
        }
    }

    /// Says what the field's numbers stand for. The value stays a number; see
    /// [`Field::value_name`](crate::Field::value_name).
    pub const fn names(self, names: &'static Names) -> Self {
        Self {
            names: Some(names),
            ..self
        }
    }
}

impl FieldId {
    /// The number made of its protocol and name, the same from run to run.
    pub(crate) const fn number(self) -> u64 {
        self.0.number
    }
}

impl PartialEq for FieldId {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self.0, other.0)
    }
}

impl Eq for FieldId {}

impl Hash for FieldId {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u64(self.0.number);
    }
}

impl fmt::Display for FieldId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.name)
    }
}

impl fmt::Debug for FieldId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.name)
    }
}

/// An event that a protocol declares, such as a certificate in TLS. See
/// [`PacketDissector::events`](crate::PacketDissector::events).
///
/// As with [`ProtocolId`], only numbers are compared.
#[derive(Clone, Copy)]
pub struct EventId {
    number: u64,
    protocol: ProtocolId,
    name: &'static str,
}

impl EventId {
    /// Declares an event. Two are equal if their protocols and names are.
    pub const fn new(protocol: ProtocolId, name: &'static str) -> Self {
        Self {
            number: hash(protocol.number, name),
            protocol,
            name,
        }
    }

    /// Itself, as [`Event::id`](crate::Event::id) gives it for a typed event.
    pub const fn id(self) -> Self {
        self
    }

    /// The event's name, without its protocol.
    pub const fn name(self) -> &'static str {
        self.name
    }

    /// The protocol that declares it.
    pub const fn protocol(self) -> ProtocolId {
        self.protocol
    }
}

impl PartialEq for EventId {
    fn eq(&self, other: &Self) -> bool {
        self.number == other.number
    }
}

impl Eq for EventId {}

/// Formats as `protocol.event`.
impl fmt::Display for EventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.protocol, self.name)
    }
}

impl fmt::Debug for EventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

macro_rules! compare_by_number {
    ($($id:ty)*) => {$(
        impl PartialEq for $id {
            fn eq(&self, other: &Self) -> bool {
                self.number == other.number
            }
        }

        impl Eq for $id {}

        impl Hash for $id {
            fn hash<H: Hasher>(&self, state: &mut H) {
                state.write_u64(self.number);
            }
        }

        impl fmt::Display for $id {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.name)
            }
        }

        impl fmt::Debug for $id {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.name)
            }
        }
    )*};
}

compare_by_number!(ProtocolId);

const HASH_SEED: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a, which is simple enough to run at compile time.
const fn hash(seed: u64, name: &str) -> u64 {
    let bytes = name.as_bytes();
    let mut hash = seed;
    let mut i = 0;
    while i < bytes.len() {
        hash = (hash ^ bytes[i] as u64).wrapping_mul(0x0100_0000_01b3);
        i += 1;
    }
    // Separates a protocol's name from a field's.
    (hash ^ 0xff).wrapping_mul(0x0100_0000_01b3)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::{bytes, unsigned};

    const UDP: ProtocolId = ProtocolId::new("udp");

    #[test]
    fn declarations_carry_position_and_detail() {
        const LENGTH: FieldId = field!(FieldId::new(UDP, "length", unsigned));
        assert_eq!((LENGTH.position(), LENGTH.is_detail()), (None, false));
        const FIXED: FieldId = field!(FieldId::new(UDP, "length", unsigned).at(4..6).detail());
        assert_eq!((FIXED.position(), FIXED.is_detail()), (Some(4..6), true));
        assert!(FIXED.is_of(UDP) && !FIXED.is_of(ProtocolId::new("tcp")));
        assert_eq!(size_of::<FieldId>(), size_of::<usize>());
    }

    #[test]
    fn identity_is_the_declaration() {
        const TCP: ProtocolId = ProtocolId::new("tcp");
        assert_ne!(UDP, TCP);
        const PORT: FieldId = field!(FieldId::new(UDP, "port", unsigned));
        const AGAIN: FieldId = field!(FieldId::new(UDP, "port", bytes));
        let copy = PORT;
        assert_eq!(copy, PORT);
        assert_ne!(PORT, AGAIN);
    }

    #[test]
    fn hashes_stay_the_same_from_run_to_run() {
        use std::hash::BuildHasher;
        const PORT: FieldId = field!(FieldId::new(UDP, "port", bytes));
        let hashed =
            std::hash::BuildHasherDefault::<crate::hash::FastHasher>::default().hash_one(PORT);
        // From the protocol and the name, as a number written in no address.
        assert_eq!(
            hashed,
            std::hash::BuildHasherDefault::<crate::hash::FastHasher>::default()
                .hash_one(hash(UDP.number, "port"))
        );
    }
}
