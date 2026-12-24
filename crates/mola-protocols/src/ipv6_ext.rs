//! IPv6 extension headers, which sit between the IPv6 header and the payload.

use std::net::IpAddr;
use std::ops::Range;
use std::time::Duration;

use mola_core::{
    Carries, DissectError, FieldId, FieldList, FragmentKey, Keys, LayerContext, Next, OnLayer,
    PacketDissector, ProtocolId, Value, decode, fields,
};
use mola_core::{Dissector, Protocol};

use crate::{be16, ip, ipv6, names};

/// A hop-by-hop or destination options header.
pub const IPV6_OPTIONS: ProtocolId = ProtocolId::new("ipv6_options");

/// Happens for each such header.
pub const OPTIONS_LAYER: OnLayer<Ipv6Options> = OnLayer::of(IPV6_OPTIONS);

fields! {
    /// Every field of an options header.
    pub const OPTIONS_FIELDS;

    /// What follows an options header.
    pub const OPTIONS_NEXT_HEADER = FieldId::new(IPV6_OPTIONS, "next_header", decode::unsigned).at(0..1).names(&names::IP_PROTOCOLS);
    /// The options and their padding, undecoded.
    pub const OPTIONS = FieldId::new(IPV6_OPTIONS, "options", decode::bytes).detail();
}

/// A routing header.
pub const IPV6_ROUTING: ProtocolId = ProtocolId::new("ipv6_routing");

/// Happens for each such header.
pub const ROUTING_LAYER: OnLayer<Ipv6Routing> = OnLayer::of(IPV6_ROUTING);

fields! {
    /// Every field of a routing header.
    pub const ROUTING_FIELDS;

    /// What follows a routing header.
    pub const ROUTING_NEXT_HEADER = FieldId::new(IPV6_ROUTING, "next_header", decode::unsigned).at(0..1).names(&names::IP_PROTOCOLS);
    /// Kind of routing header. 4 is segment routing.
    pub const ROUTING_TYPE = FieldId::new(IPV6_ROUTING, "type", decode::unsigned).at(2..3);
    /// How many listed nodes are still to be visited.
    pub const SEGMENTS_LEFT = FieldId::new(IPV6_ROUTING, "segments_left", decode::unsigned).at(3..4);
    /// The rest of a routing header, undecoded.
    pub const ROUTING_DATA = FieldId::new(IPV6_ROUTING, "data", decode::bytes).detail();
}

/// A fragment header.
pub const IPV6_FRAGMENT: ProtocolId = ProtocolId::new("ipv6_fragment");

/// Happens for each such header.
pub const FRAGMENT_LAYER: OnLayer<Ipv6Fragment> = OnLayer::of(IPV6_FRAGMENT);

fields! {
    /// Every field of a fragment header.
    pub const FRAGMENT_FIELDS;

    /// What the original packet had after its fragment header.
    pub const FRAGMENT_NEXT_HEADER = FieldId::new(IPV6_FRAGMENT, "next_header", decode::unsigned).at(0..1).names(&names::IP_PROTOCOLS);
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
    piece: Option<ip::Piece>,
    range: Range<usize>,
    context: &mut LayerContext<'_, '_>,
) -> Next {
    if next_header == NO_NEXT_HEADER && piece.is_none() {
        return Next::Done;
    }
    ip::payload(next_header, piece, range, context)
}

/// Tells apart the fragmented payloads of different packets: by the addresses
/// of the IPv6 header this follows, and the identification.
fn fragment_key(keys: &Keys<'_>, id: &[u8]) -> Option<FragmentKey> {
    let octets = |field| match keys.get(field) {
        Some(Value::Ip(IpAddr::V6(address))) => Some(address.octets()),
        _ => None,
    };
    FragmentKey::new(&[&octets(ipv6::SRC)?, &octets(ipv6::DST)?, id])
}

/// The length of an options or routing header, if enough of it is there to tell.
fn header_bytes(data: &[u8]) -> Option<usize> {
    data.get(1).map(|units| (usize::from(*units) + 1) * 8)
}

fn parse_frame(data: &[u8], context: &mut LayerContext<'_, '_>) -> Result<Next, DissectError> {
    match header_bytes(data) {
        Some(end) if end <= data.len() => Ok(payload(data[0], None, end..data.len(), context)),
        _ => Err(DissectError::Truncated),
    }
}

/// The dissector for hop-by-hop and destination options headers.
#[derive(Debug, Clone, Copy, Default)]
pub struct Ipv6Options;

impl Ipv6Options {
    /// The dissector, for a node of a graph.
    pub const fn new() -> Self {
        Self
    }
}

/// Whether the options give the sender's home address, which checksums inside cover in place
/// of the source.
fn is_away_from_home(mut options: &[u8]) -> bool {
    while let [kind, rest @ ..] = options {
        options = match (kind, rest) {
            (0, _) => rest,
            (201, _) => return true,
            (_, [len, rest @ ..]) => rest.get(usize::from(*len)..).unwrap_or(&[]),
            _ => &[],
        };
    }
    false
}

impl Protocol for Ipv6Options {
    type Kind = Self;

    fn dissector(self) -> Dissector {
        Dissector::packet(self)
    }
}

impl PacketDissector for Ipv6Options {
    fn next_protocols(&self) -> &'static [(mola_core::Selector, mola_core::ProtocolId)] {
        crate::ip::NEXT
    }

    fn protocol(&self) -> ProtocolId {
        IPV6_OPTIONS
    }

    fn carries(&self) -> Option<&'static [Carries]> {
        Some(&[Carries::Numbers(crate::ip::IP)])
    }

    fn fields(&self) -> &'static [FieldId] {
        OPTIONS_FIELDS
    }

    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        let options = header_bytes(data).and_then(|end| data.get(2..end));
        if options.is_some_and(is_away_from_home) {
            context.not_verifiable();
        }
        parse_frame(data, context)
    }

    fn parse_fields(&self, data: &[u8], list: &mut FieldList<'_>) {
        if let Some(end) = header_bytes(data) {
            list.add(OPTIONS, 2..end);
        }
    }
}

/// The dissector for routing headers.
#[derive(Debug, Clone, Copy, Default)]
pub struct Ipv6Routing;

impl Ipv6Routing {
    /// The dissector, for a node of a graph.
    pub const fn new() -> Self {
        Self
    }
}

impl Protocol for Ipv6Routing {
    type Kind = Self;

    fn dissector(self) -> Dissector {
        Dissector::packet(self)
    }
}

impl PacketDissector for Ipv6Routing {
    fn next_protocols(&self) -> &'static [(mola_core::Selector, mola_core::ProtocolId)] {
        crate::ip::NEXT
    }

    fn protocol(&self) -> ProtocolId {
        IPV6_ROUTING
    }

    fn carries(&self) -> Option<&'static [Carries]> {
        Some(&[Carries::Numbers(crate::ip::IP)])
    }

    fn fields(&self) -> &'static [FieldId] {
        ROUTING_FIELDS
    }

    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        // The destination is only the next stop. Checksums inside are for the last one.
        if data.get(3).is_some_and(|left| *left != 0) {
            context.not_verifiable();
        }
        parse_frame(data, context)
    }

    fn parse_fields(&self, data: &[u8], list: &mut FieldList<'_>) {
        if let Some(end) = header_bytes(data) {
            list.add(ROUTING_DATA, 4..end);
        }
    }
}

/// The dissector for fragment headers.
#[derive(Debug, Clone, Copy, Default)]
pub struct Ipv6Fragment;

impl Ipv6Fragment {
    /// The dissector, for a node of a graph.
    pub const fn new() -> Self {
        Self
    }
}

impl Protocol for Ipv6Fragment {
    type Kind = Self;

    fn dissector(self) -> Dissector {
        Dissector::packet(self)
    }
}

impl PacketDissector for Ipv6Fragment {
    fn next_protocols(&self) -> &'static [(mola_core::Selector, mola_core::ProtocolId)] {
        crate::ip::NEXT
    }

    fn protocol(&self) -> ProtocolId {
        IPV6_FRAGMENT
    }

    fn carries(&self) -> Option<&'static [Carries]> {
        Some(&[Carries::Numbers(crate::ip::IP)])
    }

    fn fields(&self) -> &'static [FieldId] {
        FRAGMENT_FIELDS
    }

    /// As RFC 8200 says.
    fn fragment_timeout(&self) -> Option<Duration> {
        Some(Duration::from_secs(60))
    }

    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        if data.len() < 8 {
            return Err(DissectError::Truncated);
        }
        let field = be16(data, 2);
        let offset = usize::from(field >> 3) * 8;
        let more = field & 1 != 0;
        // Offset zero and no more is an atomic fragment: the whole payload.
        let piece = (offset != 0 || more).then(|| ip::Piece {
            key: fragment_key(context.keys(), &data[4..8]),
            offset,
            more,
        });
        Ok(payload(data[0], piece, 8..data.len(), context))
    }
}
