//! The loopback interface of macOS and the BSDs, which many tunnels there look like too.
//! Linux has Ethernet headers there instead.

use std::ops::Range;

use mola_core::{
    Carries, DissectError, FieldId, LayerContext, Next, OnLayer, PacketDissector, ProtocolId,
    Selector, Value, decode, fields,
};
use mola_core::{Dissector, Protocol};

use crate::names;

/// The BSD loopback header.
pub const LOOPBACK: ProtocolId = ProtocolId::new("loopback");

/// Happens for each layer of this protocol.
pub const LAYER: OnLayer<Loopback> = OnLayer::of(LOOPBACK);

fields! {
    /// Every field of the loopback header.
    pub const FIELDS;

    /// Which kind of address the payload has. Each system has its own number for IPv6.
    pub const FAMILY = FieldId::new(LOOPBACK, "family", family).at(0..4).names(&names::ADDRESS_FAMILIES);
}

/// Selects a payload by its address family.
pub const fn address_family(number: u32) -> Selector {
    Selector::Protocol(LOOPBACK, number as u64)
}

/// The protocols that address families name: IPv6 by those of Windows, NetBSD and
/// OpenBSD, FreeBSD, and macOS.
const NEXT: &[(Selector, mola_core::ProtocolId)] = &[
    (address_family(2), crate::ipv4::IPV4),
    (address_family(23), crate::ipv6::IPV6),
    (address_family(24), crate::ipv6::IPV6),
    (address_family(28), crate::ipv6::IPV6),
    (address_family(30), crate::ipv6::IPV6),
];

/// Reads the family, which is in the byte order of the machine that captured, or
/// in network byte order. They are all small, so it shows which.
fn family(data: &[u8], range: Range<usize>) -> Value<'_> {
    match decode::unsigned(data, range) {
        Value::Unsigned(number) => u64::from(swapped(number as u32)).into(),
        other => other,
    }
}

fn swapped(number: u32) -> u32 {
    match number > 0xffff {
        true => number.swap_bytes(),
        false => number,
    }
}

/// The loopback dissector.
#[derive(Debug, Clone, Copy, Default)]
pub struct Loopback;

impl Loopback {
    /// The dissector, for a node of a graph.
    pub const fn new() -> Self {
        Self
    }
}

impl Protocol for Loopback {
    type Kind = Self;

    fn dissector(self) -> Dissector {
        Dissector::packet(self)
    }
}

impl PacketDissector for Loopback {
    fn next_protocols(&self) -> &'static [(mola_core::Selector, mola_core::ProtocolId)] {
        NEXT
    }

    fn link_types(&self) -> &'static [mola_core::LinkType] {
        &[mola_core::LinkType::BSD_NULL, mola_core::LinkType::BSD_LOOP]
    }

    fn protocol(&self) -> ProtocolId {
        LOOPBACK
    }

    fn carries(&self) -> Option<&'static [Carries]> {
        Some(&[Carries::Numbers(LOOPBACK)])
    }

    fn fields(&self) -> &'static [FieldId] {
        FIELDS
    }

    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        let number = *data.first_chunk().ok_or(DissectError::Truncated)?;
        context.select(address_family(swapped(u32::from_be_bytes(number))));
        Ok(Next::Payload(4..data.len()))
    }
}
