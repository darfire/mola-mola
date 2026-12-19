//! IPv6 extension headers, which sit between the IPv6 header and the payload.

use std::ops::Range;

use mola_core::{
    DissectError, FieldId, FieldList, LayerContext, Next, PacketDissector, ProtocolId, decode,
    fields,
};

use crate::{be16, ip};

/// A hop-by-hop or destination options header.
pub const IPV6_OPTIONS: ProtocolId = ProtocolId::new("ipv6_options");

fields! {
    /// Every field of an options header.
    pub const OPTIONS_FIELDS;

    /// What follows an options header.
    pub const OPTIONS_NEXT_HEADER = FieldId::new(IPV6_OPTIONS, "next_header", decode::unsigned).at(0..1);
    /// The options and their padding, undecoded.
    pub const OPTIONS = FieldId::new(IPV6_OPTIONS, "options", decode::bytes).detail();
}

/// A routing header.
pub const IPV6_ROUTING: ProtocolId = ProtocolId::new("ipv6_routing");

fields! {
    /// Every field of a routing header.
    pub const ROUTING_FIELDS;

    /// What follows a routing header.
    pub const ROUTING_NEXT_HEADER = FieldId::new(IPV6_ROUTING, "next_header", decode::unsigned).at(0..1);
    /// Kind of routing header. 4 is segment routing.
    pub const ROUTING_TYPE = FieldId::new(IPV6_ROUTING, "type", decode::unsigned).at(2..3);
    /// How many listed nodes are still to be visited.
    pub const SEGMENTS_LEFT = FieldId::new(IPV6_ROUTING, "segments_left", decode::unsigned).at(3..4);
    /// The rest of a routing header, undecoded.
    pub const ROUTING_DATA = FieldId::new(IPV6_ROUTING, "data", decode::bytes).detail();
}

/// A fragment header.
pub const IPV6_FRAGMENT: ProtocolId = ProtocolId::new("ipv6_fragment");

fields! {
    /// Every field of a fragment header.
    pub const FRAGMENT_FIELDS;

    /// What the original packet had after its fragment header.
    pub const FRAGMENT_NEXT_HEADER = FieldId::new(IPV6_FRAGMENT, "next_header", decode::unsigned).at(0..1);
    /// Where this fragment belongs in the original payload, in bytes.
    pub const FRAGMENT_OFFSET = FieldId::new(IPV6_FRAGMENT, "offset", decode::scaled::<3, 13, 8>).at(2..4);
    /// Whether more fragments follow.
    pub const MORE_FRAGMENTS = FieldId::new(IPV6_FRAGMENT, "more_fragments", decode::flag::<0>).at(2..4);
    /// Identification, shared by the fragments of a packet.
    pub const FRAGMENT_ID = FieldId::new(IPV6_FRAGMENT, "id", decode::unsigned).at(4..8);
}

/// Says that nothing follows.
const NO_NEXT_HEADER: u8 = 59;

/// Like [`ip::payload`], for a payload that may also be absent.
pub(crate) fn payload(
    next_header: u8,
    fragment_offset: u16,
    range: Range<usize>,
    context: &mut LayerContext<'_, '_>,
) -> Next {
    if next_header == NO_NEXT_HEADER {
        return Next::Done;
    }
    ip::payload(next_header, fragment_offset, range, context)
}

/// The length of an options or routing header, if enough of it is there to tell.
fn header_bytes(data: &[u8]) -> Option<usize> {
    data.get(1).map(|units| (usize::from(*units) + 1) * 8)
}

fn parse_frame(data: &[u8], context: &mut LayerContext<'_, '_>) -> Result<Next, DissectError> {
    match header_bytes(data) {
        Some(end) if end <= data.len() => Ok(payload(data[0], 0, end..data.len(), context)),
        _ => Err(DissectError::Truncated),
    }
}

/// The dissector for hop-by-hop and destination options headers.
#[derive(Debug, Clone, Copy)]
pub struct Ipv6Options;

impl PacketDissector for Ipv6Options {
    fn protocol(&self) -> ProtocolId {
        IPV6_OPTIONS
    }

    fn fields(&self) -> &'static [FieldId] {
        OPTIONS_FIELDS
    }

    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        parse_frame(data, context)
    }

    fn parse_fields(&self, data: &[u8], list: &mut FieldList<'_>) {
        if let Some(end) = header_bytes(data) {
            list.add(OPTIONS, 2..end);
        }
    }
}

/// The dissector for routing headers.
#[derive(Debug, Clone, Copy)]
pub struct Ipv6Routing;

impl PacketDissector for Ipv6Routing {
    fn protocol(&self) -> ProtocolId {
        IPV6_ROUTING
    }

    fn fields(&self) -> &'static [FieldId] {
        ROUTING_FIELDS
    }

    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        parse_frame(data, context)
    }

    fn parse_fields(&self, data: &[u8], list: &mut FieldList<'_>) {
        if let Some(end) = header_bytes(data) {
            list.add(ROUTING_DATA, 4..end);
        }
    }
}

/// The dissector for fragment headers.
#[derive(Debug, Clone, Copy)]
pub struct Ipv6Fragment;

impl PacketDissector for Ipv6Fragment {
    fn protocol(&self) -> ProtocolId {
        IPV6_FRAGMENT
    }

    fn fields(&self) -> &'static [FieldId] {
        FRAGMENT_FIELDS
    }

    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        if data.len() < 8 {
            return Err(DissectError::Truncated);
        }
        let offset = be16(data, 2) >> 3;
        Ok(payload(data[0], offset, 8..data.len(), context))
    }
}
