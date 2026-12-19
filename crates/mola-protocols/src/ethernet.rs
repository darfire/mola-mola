//! Ethernet II and IEEE 802.3.

use mola_core::{
    DissectError, FieldId, FieldList, Filter, LayerContext, Next, PacketDissector, ProtocolId,
    Selector, decode,
};

use crate::be16;

/// Ethernet.
pub const ETHERNET: ProtocolId = ProtocolId::new("ethernet");
/// Destination address.
pub const DST: FieldId = FieldId::key(ETHERNET, "dst", decode::mac);
/// Source address.
pub const SRC: FieldId = FieldId::key(ETHERNET, "src", decode::mac);
/// Type of the payload, in Ethernet II frames.
pub const TYPE: FieldId = FieldId::new(ETHERNET, "type", decode::unsigned);
/// Length of the payload, in IEEE 802.3 frames.
pub const LENGTH: FieldId = FieldId::new(ETHERNET, "length", decode::unsigned);

/// Matches frames from or to an address.
pub fn address(address: [u8; 6]) -> Filter {
    Filter::Any(vec![
        Filter::Field(SRC, address.into()),
        Filter::Field(DST, address.into()),
    ])
}

/// Selects a payload by its type. Every protocol that uses Ethernet's types
/// shares these.
pub fn ether_type(number: u16) -> Selector {
    Selector::Protocol(ETHERNET, number.into())
}

/// The Ethernet dissector. Expects frames without preamble.
#[derive(Debug, Clone, Copy)]
pub struct Ethernet;

impl PacketDissector for Ethernet {
    fn protocol(&self) -> ProtocolId {
        ETHERNET
    }

    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        if data.len() < 14 {
            return Err(DissectError::Truncated);
        }
        context.key(DST, 0..6);
        context.key(SRC, 6..12);
        payload(data, 12, context)
    }

    fn parse_fields(&self, data: &[u8], list: &mut FieldList<'_>) {
        list.header(DST, 0..6);
        list.header(SRC, 6..12);
        type_or_length(data, 12, TYPE, LENGTH, list);
    }
}

/// The two bytes after the addresses, or after a VLAN tag.
enum TypeOrLength {
    Type(u16),
    Length(u16),
    Neither,
}

impl TypeOrLength {
    fn read(data: &[u8], at: usize) -> Self {
        match be16(data, at) {
            number @ 0x0600.. => Self::Type(number),
            length @ ..=1500 => Self::Length(length),
            _ => Self::Neither,
        }
    }
}

/// Finds the payload that follows the type or length at `at`.
pub(crate) fn payload(
    data: &[u8],
    at: usize,
    context: &mut LayerContext<'_, '_>,
) -> Result<Next, DissectError> {
    let start = at + 2;
    match TypeOrLength::read(data, at) {
        // What follows is the payload and any padding. Only the payload's own
        // protocol can tell them apart.
        TypeOrLength::Type(number) => {
            context.select(ether_type(number));
            Ok(Next::Payload(start..data.len()))
        }
        // The capture may have cut the frame short.
        TypeOrLength::Length(length) => {
            let end = data.len().min(start + usize::from(length));
            Ok(Next::Payload(start..end))
        }
        TypeOrLength::Neither => Err(DissectError::Invalid("neither a type nor a length")),
    }
}

/// Lists the type or length at `at`, whichever it is.
pub(crate) fn type_or_length(
    data: &[u8],
    at: usize,
    type_field: FieldId,
    length_field: FieldId,
    list: &mut FieldList<'_>,
) {
    if data.len() < at + 2 {
        return;
    }
    match TypeOrLength::read(data, at) {
        TypeOrLength::Type(_) => list.header(type_field, at..at + 2),
        TypeOrLength::Length(_) => list.header(length_field, at..at + 2),
        TypeOrLength::Neither => {}
    }
}
