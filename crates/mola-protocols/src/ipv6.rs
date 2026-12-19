//! The Internet Protocol, version 6.
//!
//! Extension headers are layers of their own, in [`crate::ipv6_ext`].

use mola_core::{
    DissectError, FieldId, FieldList, LayerContext, LinkType, Next, PacketDissector, Probe,
    ProbeContext, ProtocolId, decode,
};

use crate::{be16, ipv6_ext};

/// IPv6.
pub const IPV6: ProtocolId = ProtocolId::new("ipv6");
/// Version, always 6.
pub const VERSION: FieldId = FieldId::new(IPV6, "version", decode::bits::<4, 4>);
/// Differentiated services code point.
pub const DSCP: FieldId = FieldId::new(IPV6, "dscp", decode::bits::<6, 6>);
/// Explicit congestion notification.
pub const ECN: FieldId = FieldId::new(IPV6, "ecn", decode::bits::<4, 2>);
/// Label shared by the packets of a flow.
pub const FLOW_LABEL: FieldId = FieldId::new(IPV6, "flow_label", decode::bits::<0, 20>);
/// Length of what follows this header, in bytes. Zero if the packet is too
/// large for it, or if the capturing machine left it to its network card.
pub const PAYLOAD_LENGTH: FieldId = FieldId::new(IPV6, "payload_length", decode::unsigned);
/// Protocol of the payload, or the kind of extension header that comes first.
pub const NEXT_HEADER: FieldId = FieldId::new(IPV6, "next_header", decode::unsigned);
/// How many more hops the packet may take.
pub const HOP_LIMIT: FieldId = FieldId::new(IPV6, "hop_limit", decode::unsigned);
/// Source address.
pub const SRC: FieldId = FieldId::key(IPV6, "src", decode::ip);
/// Destination address.
pub const DST: FieldId = FieldId::key(IPV6, "dst", decode::ip);

const HEADER: usize = 40;

/// The IPv6 dissector.
#[derive(Debug, Clone, Copy)]
pub struct Ipv6;

impl PacketDissector for Ipv6 {
    fn protocol(&self) -> ProtocolId {
        IPV6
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
        context.key(SRC, 8..24);
        context.key(DST, 24..40);
        // Past the end are link-layer padding, or bytes that were not captured.
        let end = match usize::from(be16(data, 4)) {
            0 => data.len(),
            length => data.len().min(HEADER + length),
        };
        Ok(ipv6_ext::payload(data[6], 0, HEADER..end, context))
    }

    fn parse_fields(&self, _data: &[u8], list: &mut FieldList<'_>) {
        list.detail(VERSION, 0..1);
        list.detail(DSCP, 0..2);
        list.detail(ECN, 0..2);
        list.detail(FLOW_LABEL, 1..4);
        list.header(PAYLOAD_LENGTH, 4..6);
        list.header(NEXT_HEADER, 6..7);
        list.header(HOP_LIMIT, 7..8);
        list.header(SRC, 8..24);
        list.header(DST, 24..40);
    }
}
