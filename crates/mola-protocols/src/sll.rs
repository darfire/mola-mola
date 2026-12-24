//! Linux cooked captures: what `tcpdump -i any` writes. The capture replaces each
//! packet's link-layer header with one of these, since interfaces can have different
//! ones.

use mola_core::{
    Carries, DissectError, FieldId, FieldList, LayerContext, Layout, Next, NextProtocol, OnLayer,
    PacketDissector, ProtocolId, decode, fields,
};
use mola_core::{Dissector, Protocol};

use crate::ethernet::{ETHERNET, ether_type};
use crate::{be16, names};

/// A Linux cooked header.
pub const SLL: ProtocolId = ProtocolId::new("sll");

/// Happens for each layer of this protocol.
pub const LAYER: OnLayer<Sll> = OnLayer::of(SLL);

fields! {
    /// Every field of a Linux cooked header.
    pub const FIELDS;

    /// Whether the packet was for this machine, or from it.
    pub const PACKET_TYPE = FieldId::new(SLL, "packet_type", decode::unsigned).at(0..2).names(&names::LINUX_PACKET_TYPES);
    /// Kind of interface.
    pub const HARDWARE_TYPE = FieldId::new(SLL, "hardware_type", decode::unsigned).at(2..4).names(&names::LINUX_HARDWARE);
    /// Length of the sender's address. Only its first 8 bytes are there.
    pub const ADDRESS_LENGTH = FieldId::new(SLL, "address_length", decode::unsigned).at(4..6).detail();
    /// The sender's link-layer address, if it has one.
    pub const SRC = FieldId::new(SLL, "src", decode::mac);
    /// Type of the payload, mostly as in Ethernet.
    pub const TYPE = FieldId::new(SLL, "type", decode::unsigned).names(&names::ETHER_TYPES);
}

/// The second version of the Linux cooked header, which also has the interface.
pub mod v2 {
    use super::*;

    /// A Linux cooked header, version 2.
    pub const SLL2: ProtocolId = ProtocolId::new("sll2");

    /// Happens for each layer of this protocol.
    pub const LAYER: OnLayer<Sll2> = OnLayer::of(SLL2);

    fields! {
        /// Every field of the second version.
        pub const FIELDS;

        /// Type of the payload, mostly as in Ethernet.
        pub const TYPE = FieldId::new(SLL2, "type", decode::unsigned).at(0..2).names(&names::ETHER_TYPES);
        /// Number of the interface on the machine that captured.
        pub const INTERFACE = FieldId::new(SLL2, "interface", decode::unsigned).at(4..8);
        /// Kind of interface.
        pub const HARDWARE_TYPE = FieldId::new(SLL2, "hardware_type", decode::unsigned).at(8..10).names(&names::LINUX_HARDWARE);
        /// Whether the packet was for this machine, or from it.
        pub const PACKET_TYPE = FieldId::new(SLL2, "packet_type", decode::unsigned).at(10..11).names(&names::LINUX_PACKET_TYPES);
        /// Length of the sender's address. Only its first 8 bytes are there.
        pub const ADDRESS_LENGTH = FieldId::new(SLL2, "address_length", decode::unsigned).at(11..12).detail();
        /// The sender's link-layer address, if it has one.
        pub const SRC = FieldId::new(SLL2, "src", decode::mac);
    }

    /// The dissector for version 2.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct Sll2;

    impl Sll2 {
        /// The dissector, for a node of a graph.
        pub const fn new() -> Self {
            Self
        }
    }

    impl mola_core::Protocol for Sll2 {
        type Kind = Self;

        fn dissector(self) -> mola_core::Dissector {
            mola_core::Dissector::packet(self)
        }
    }

    impl PacketDissector for Sll2 {
        fn next_protocols(&self) -> &'static [(mola_core::Selector, mola_core::ProtocolId)] {
            crate::ethernet::NEXT
        }

        fn link_types(&self) -> &'static [mola_core::LinkType] {
            &[mola_core::LinkType::LINUX_SLL2]
        }

        fn protocol(&self) -> ProtocolId {
            SLL2
        }

        fn carries(&self) -> Option<&'static [Carries]> {
            Some(&[Carries::Numbers(ETHERNET)])
        }

        fn fields(&self) -> &'static [FieldId] {
            FIELDS
        }

        fn layout(&self) -> Option<Layout> {
            Some(layout(20, 0))
        }

        fn parse_frame(
            &self,
            data: &[u8],
            context: &mut LayerContext<'_, '_>,
        ) -> Result<Next, DissectError> {
            payload(data, 20, 0, context)
        }

        fn parse_fields(&self, data: &[u8], list: &mut FieldList<'_>) {
            if data.len() >= 20 {
                address(usize::from(data[11]), 12, SRC, list);
            }
        }
    }
}

/// The dissector for version 1.
#[derive(Debug, Clone, Copy, Default)]
pub struct Sll;

impl Sll {
    /// The dissector, for a node of a graph.
    pub const fn new() -> Self {
        Self
    }
}

impl Protocol for Sll {
    type Kind = Self;

    fn dissector(self) -> Dissector {
        Dissector::packet(self)
    }
}

impl PacketDissector for Sll {
    fn next_protocols(&self) -> &'static [(mola_core::Selector, mola_core::ProtocolId)] {
        crate::ethernet::NEXT
    }

    fn link_types(&self) -> &'static [mola_core::LinkType] {
        &[mola_core::LinkType::LINUX_SLL]
    }

    fn protocol(&self) -> ProtocolId {
        SLL
    }

    fn carries(&self) -> Option<&'static [Carries]> {
        Some(&[Carries::Numbers(ETHERNET)])
    }

    fn fields(&self) -> &'static [FieldId] {
        FIELDS
    }

    fn layout(&self) -> Option<Layout> {
        Some(layout(16, 14))
    }

    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        payload(data, 16, 14, context)
    }

    fn parse_fields(&self, data: &[u8], list: &mut FieldList<'_>) {
        if data.len() >= 16 {
            address(usize::from(be16(data, 4)), 6, SRC, list);
            list.add(TYPE, 14..16);
        }
    }
}

fn layout(len: usize, kind: usize) -> Layout {
    Layout {
        len,
        requires: &[],
        next: NextProtocol::Number(kind..kind + 2, ETHERNET),
        fragments: &[],
    }
}

/// Finds the payload, whose type is at `kind`. Linux has numbers of its own below those
/// of Ethernet, for what has no such type.
fn payload(
    data: &[u8],
    len: usize,
    kind: usize,
    context: &mut LayerContext<'_, '_>,
) -> Result<Next, DissectError> {
    if data.len() < len {
        return Err(DissectError::Truncated);
    }
    context.select(ether_type(be16(data, kind)));
    Ok(Next::Payload(len..data.len()))
}

/// Lists an address of `len` bytes, as far as it is there.
fn address(len: usize, at: usize, field: FieldId, list: &mut FieldList<'_>) {
    if len > 0 {
        list.add(field, at..at + len.min(8));
    }
}
