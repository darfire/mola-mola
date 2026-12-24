//! The Internet Protocol, version 6.
//!
//! Extension headers are layers of their own, in [`crate::ipv6_ext`].

use mola_core::{
    Carries, DissectError, FieldId, LayerContext, Layout, LinkType, Next, NextProtocol, OnLayer,
    PacketDissector, Probe, ProbeContext, Probes, ProtocolId, Require, decode, fields,
};
use mola_core::{Dissector, Protocol};

use crate::{be16, ipv6_ext, names};

/// IPv6.
pub const IPV6: ProtocolId = ProtocolId::new("ipv6");

/// Happens for each layer of this protocol.
pub const LAYER: OnLayer<Ipv6> = OnLayer::of(IPV6);

fields! {
    /// Every field of IPv6.
    pub const FIELDS;

    /// Version, always 6.
    pub const VERSION = FieldId::new(IPV6, "version", decode::bits::<4, 4>).at(0..1).detail();
    /// Differentiated services code point.
    pub const DSCP = FieldId::new(IPV6, "dscp", decode::bits::<6, 6>).at(0..2).detail().names(&names::DSCP);
    /// Explicit congestion notification.
    pub const ECN = FieldId::new(IPV6, "ecn", decode::bits::<4, 2>).at(0..2).detail().names(&names::ECN);
    /// Label shared by the packets of a flow.
    pub const FLOW_LABEL = FieldId::new(IPV6, "flow_label", decode::bits::<0, 20>).at(1..4).detail();
    /// Length of what follows this header, in bytes. Zero if the packet is too
    /// large for it, or if the capturing machine left it to its network card.
    pub const PAYLOAD_LENGTH = FieldId::new(IPV6, "payload_length", decode::unsigned).at(4..6);
    /// Protocol of the payload, or the kind of extension header that comes first.
    pub const NEXT_HEADER = FieldId::new(IPV6, "next_header", decode::unsigned).at(6..7).names(&names::IP_PROTOCOLS);
    /// How many more hops the packet may take.
    pub const HOP_LIMIT = FieldId::new(IPV6, "hop_limit", decode::unsigned).at(7..8);
    /// Source address.
    pub const SRC = FieldId::new(IPV6, "src", decode::ip).at(8..24);
    /// Destination address.
    pub const DST = FieldId::new(IPV6, "dst", decode::ip).at(24..40);
}

const HEADER: usize = 40;

/// The IPv6 dissector.
#[derive(Debug, Clone, Copy, Default)]
pub struct Ipv6;

impl Ipv6 {
    /// The dissector, for a node of a graph.
    pub const fn new() -> Self {
        Self
    }
}

impl Protocol for Ipv6 {
    type Kind = Self;

    fn dissector(self) -> Dissector {
        Dissector::packet(self)
    }
}

impl PacketDissector for Ipv6 {
    fn next_protocols(&self) -> &'static [(mola_core::Selector, mola_core::ProtocolId)] {
        crate::ip::NEXT
    }

    fn link_types(&self) -> &'static [mola_core::LinkType] {
        &[mola_core::LinkType::IPV6]
    }

    fn protocol(&self) -> ProtocolId {
        IPV6
    }

    fn adds_connection(&self) -> bool {
        true
    }

    fn carries(&self) -> Option<&'static [Carries]> {
        Some(&[Carries::Numbers(crate::ip::IP)])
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
        // Extension headers come as layers of their own.
        Some(Layout {
            len: HEADER,
            requires: &[Require {
                at: 0..1,
                mask: 0xf0,
                value: 0x60,
            }],
            next: NextProtocol::Number(6..7, crate::ip::IP),
            // The fragment header.
            fragments: &[44],
        })
    }

    fn probes(&self) -> Probes {
        Probes::Start
    }

    fn probe(&self, data: &[u8], context: ProbeContext<'_>) -> Probe {
        let raw = context.parent.is_none() && context.link_type == LinkType::RAW_IP;
        if raw && data[0] >> 4 == 6 {
            Probe::Likely
        } else {
            Probe::No
        }
    }

    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        if data[0] >> 4 != 6 {
            return Err(DissectError::Invalid("version is not 6"));
        }
        if data.len() < HEADER {
            return Err(DissectError::Truncated);
        }
        // Past the end are link-layer padding, or bytes that were not captured.
        let end = match usize::from(be16(data, 4)) {
            0 => data.len(),
            length => data.len().min(HEADER + length),
        };
        // A length of zero says nothing, as in jumbograms.
        let length = usize::from(be16(data, 4));
        match length {
            // Padding may follow the payload.
            0 => context.not_verifiable(),
            _ => context.missing(HEADER + length - end),
        }
        Ok(ipv6_ext::payload(data[6], None, HEADER..end, context))
    }
}
