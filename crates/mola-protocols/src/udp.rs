//! The User Datagram Protocol.

use std::time::Duration;

use mola_core::Event;
use mola_core::{
    Carries, Connections, DissectError, EventId, FieldId, LayerContext, Layout, Next, NextProtocol,
    OnLayer, PacketDissector, ProtocolId, Selector, Test, decode, fields,
};
use mola_core::{Dissector, Protocol};

use crate::{be16, checksum};

/// UDP.
pub const UDP: ProtocolId = ProtocolId::new("udp");

/// Happens for each layer of this protocol.
pub const LAYER: OnLayer<Udp> = OnLayer::of(UDP);

/// The checksum is wrong, so the receiver ignores the datagram.
///
/// Never happens if that is not certain: if there is no checksum, if bytes are missing, or
/// if the capturing machine sent the packet before its network card filled it in. Takes
/// reading the whole datagram. The event's bytes are the checksum.
pub const BAD_CHECKSUM: Event<Udp> = Event::new(UDP, "bad_checksum");

fields! {
    /// Every field of UDP.
    pub const FIELDS;

    /// Source port.
    pub const SRC_PORT = FieldId::new(UDP, "src_port", decode::unsigned).at(0..2);
    /// Destination port.
    pub const DST_PORT = FieldId::new(UDP, "dst_port", decode::unsigned).at(2..4);
    /// Length of the datagram in bytes, header included. Zero if it is too large
    /// for this field, or if the capturing machine left it to its network card.
    pub const LENGTH = FieldId::new(UDP, "length", decode::unsigned).at(4..6);
    /// Checksum, or zero if there is none. See [`BAD_CHECKSUM`].
    pub const CHECKSUM = FieldId::new(UDP, "checksum", decode::unsigned).at(6..8).detail();
}

const HEADER: usize = 8;

/// For a UDP node of a [`Graph`](mola_core::Graph): from or to a port.
pub fn port(port: u16) -> Test {
    Test::Any(vec![
        Test::Is(SRC_PORT, port.into()),
        Test::Is(DST_PORT, port.into()),
    ])
}

/// Selects a payload by the port that its service uses, on either side. If both
/// ports have a protocol, the lower one decides.
pub const fn service(port: u16) -> Selector {
    Selector::Protocol(UDP, port as u64)
}

/// The protocols that ports hint at.
const NEXT: &[(Selector, mola_core::ProtocolId)] = &[
    (service(53), crate::dns::DNS),
    (service(67), crate::dhcp::DHCP),
    (service(68), crate::dhcp::DHCP),
    (service(546), crate::dhcpv6::DHCPV6),
    (service(547), crate::dhcpv6::DHCPV6),
    (service(crate::vxlan::PORT), crate::vxlan::VXLAN),
    (service(443), crate::quic::QUIC),
];

/// The UDP dissector.
#[derive(Debug, Clone, Copy, Default)]
pub struct Udp;

impl Udp {
    /// The dissector, for a node of a graph.
    pub const fn new() -> Self {
        Self
    }
}

/// Its nodes can wait for the start, packets and end of its connections.
impl mola_core::Stateful for Udp {}

impl Protocol for Udp {
    type Kind = Self;

    fn dissector(self) -> Dissector {
        Dissector::packet(self)
    }
}

impl PacketDissector for Udp {
    fn next_protocols(&self) -> &'static [(mola_core::Selector, mola_core::ProtocolId)] {
        NEXT
    }

    fn protocol(&self) -> ProtocolId {
        UDP
    }

    fn carries(&self) -> Option<&'static [Carries]> {
        Some(&[Carries::Numbers(UDP)])
    }

    fn fields(&self) -> &'static [FieldId] {
        FIELDS
    }

    fn events(&self) -> &'static [EventId] {
        mola_core::events![BAD_CHECKSUM]
    }

    fn keys(&self) -> &'static [FieldId] {
        &[SRC_PORT, DST_PORT]
    }

    fn endpoints(&self) -> &'static [(FieldId, FieldId)] {
        &[(SRC_PORT, DST_PORT)]
    }

    fn connection(&self) -> Option<Connections> {
        Some(Connections {
            idle: Duration::from_secs(60),
            streams: false,
        })
    }

    fn layout(&self) -> Option<Layout> {
        // Ports may hint at what follows, but cannot be relied on.
        Some(Layout {
            len: HEADER,
            requires: &[],
            next: NextProtocol::AnyOf(&[0..2, 2..4], UDP),
            fragments: &[],
        })
    }

    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        if data.len() < HEADER {
            return Err(DissectError::Truncated);
        }
        // Past the end are bytes that were not captured, or a later fragment.
        let end = match usize::from(be16(data, 4)) {
            0 => data.len(),
            length if length < HEADER => {
                return Err(DissectError::Invalid("length is too small"));
            }
            length => length.min(data.len()),
        };
        // A length past the end means that the rest is missing.
        if be16(data, 6) != 0 && usize::from(be16(data, 4)) <= end {
            checksum::check_transport(BAD_CHECKSUM.id(), &data[..end], 6, 17, context)?;
        }
        let (src, dst) = (be16(data, 0), be16(data, 2));
        context.select(service(src.min(dst)));
        context.select(service(src.max(dst)));
        Ok(Next::Payload(HEADER..end))
    }
}
