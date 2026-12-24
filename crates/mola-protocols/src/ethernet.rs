//! Ethernet II and IEEE 802.3.

use mola_core::{
    Carries, DissectError, FieldId, FieldList, LayerContext, Layout, Next, NextProtocol, OnLayer,
    PacketDissector, ProtocolId, Selector, Test, decode, fields,
};
use mola_core::{Dissector, Protocol};

use crate::{be16, names};

/// Ethernet.
pub const ETHERNET: ProtocolId = ProtocolId::new("ethernet");

/// Happens for each layer of this protocol.
pub const LAYER: OnLayer<Ethernet> = OnLayer::of(ETHERNET);

fields! {
    /// Every field of Ethernet.
    pub const FIELDS;

    /// Destination address.
    pub const DST = FieldId::new(ETHERNET, "dst", decode::mac).at(0..6);
    /// Source address.
    pub const SRC = FieldId::new(ETHERNET, "src", decode::mac).at(6..12);
    /// Type of the payload, in Ethernet II frames.
    pub const TYPE = FieldId::new(ETHERNET, "type", decode::unsigned).names(&names::ETHER_TYPES);
    /// Length of the payload, in IEEE 802.3 frames.
    pub const LENGTH = FieldId::new(ETHERNET, "length", decode::unsigned);
}

/// For an Ethernet node of a [`Graph`](mola_core::Graph): from or to an address.
pub fn address(address: [u8; 6]) -> Test {
    Test::Any(vec![
        Test::Is(SRC, address.into()),
        Test::Is(DST, address.into()),
    ])
}

/// Selects a payload by its type. Every protocol that uses Ethernet's types
/// shares these.
pub const fn ether_type(number: u16) -> Selector {
    Selector::Protocol(ETHERNET, number as u64)
}

/// The protocols that Ethernet's types name, for every protocol that uses them.
pub(crate) const NEXT: &[(Selector, mola_core::ProtocolId)] = &[
    (ether_type(0x0800), crate::ipv4::IPV4),
    (ether_type(0x86dd), crate::ipv6::IPV6),
    (ether_type(0x0806), crate::arp::ARP),
    (ether_type(0x8100), crate::vlan::VLAN),
    (ether_type(0x88a8), crate::vlan::VLAN),
    (ether_type(0x9100), crate::vlan::VLAN),
];

/// The Ethernet dissector. Expects frames without preamble.
#[derive(Debug, Clone, Copy, Default)]
pub struct Ethernet;

impl Ethernet {
    /// The dissector, for a node of a graph.
    pub const fn new() -> Self {
        Self
    }
}

impl Protocol for Ethernet {
    type Kind = Self;

    fn dissector(self) -> Dissector {
        Dissector::packet(self)
    }
}

impl PacketDissector for Ethernet {
    fn next_protocols(&self) -> &'static [(mola_core::Selector, mola_core::ProtocolId)] {
        NEXT
    }

    fn link_types(&self) -> &'static [mola_core::LinkType] {
        &[mola_core::LinkType::ETHERNET]
    }

    fn protocol(&self) -> ProtocolId {
        ETHERNET
    }

    fn carries(&self) -> Option<&'static [Carries]> {
        Some(&[Carries::Numbers(ETHERNET)])
    }

    fn fields(&self) -> &'static [FieldId] {
        FIELDS
    }

    fn keys(&self) -> &'static [FieldId] {
        &[SRC, DST]
    }

    fn endpoints(&self) -> &'static [(FieldId, FieldId)] {
        &[(SRC, DST)]
    }

    fn layout(&self) -> Option<Layout> {
        // Ethernet II; IEEE 802.3 frames have a length there instead, which no
        // Ethernet type matches.
        Some(Layout {
            len: 14,
            requires: &[],
            next: NextProtocol::Number(12..14, ETHERNET),
            fragments: &[],
        })
    }

    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        if data.len() < 14 {
            return Err(DissectError::Truncated);
        }
        payload(data, 12, context)
    }

    fn parse_fields(&self, data: &[u8], list: &mut FieldList<'_>) {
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
        TypeOrLength::Type(_) => list.add(type_field, at..at + 2),
        TypeOrLength::Length(_) => list.add(length_field, at..at + 2),
        TypeOrLength::Neither => {}
    }
}
