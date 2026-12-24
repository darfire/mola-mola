//! The Internet Protocol, version 4.

use mola_core::Event;
use mola_core::{
    Carries, DissectError, EventId, FieldId, FieldList, FragmentKey, LayerContext, Layout,
    LinkType, Next, NextProtocol, OnLayer, PacketDissector, Probe, ProbeContext, Probes,
    ProtocolId, Require, decode, fields,
};
use mola_core::{Dissector, Protocol};

use crate::{be16, checksum, ip, names};

/// IPv4.
pub const IPV4: ProtocolId = ProtocolId::new("ipv4");

/// Happens for each layer of this protocol.
pub const LAYER: OnLayer<Ipv4> = OnLayer::of(IPV4);

/// The checksum of the header is wrong, so routers and the receiver ignore the packet. Any
/// layers inside are still analyzed, unless
/// [`verify_checksums`](mola_core::Builder::verify_checksums) is set.
///
/// Does not happen if there is only zero, unless the source knows better: some systems leave
/// it to the network card. The event's bytes are the checksum.
pub const BAD_CHECKSUM: Event<Ipv4> = Event::new(IPV4, "bad_checksum");

fields! {
    /// Every field of IPv4.
    pub const FIELDS;

    /// Version, always 4.
    pub const VERSION = FieldId::new(IPV4, "version", decode::bits::<4, 4>).at(0..1).detail();
    /// Length of the header in bytes, options included.
    pub const HEADER_LENGTH = FieldId::new(IPV4, "header_length", decode::scaled::<0, 4, 4>).at(0..1).detail();
    /// Differentiated services code point.
    pub const DSCP = FieldId::new(IPV4, "dscp", decode::bits::<2, 6>).at(1..2).detail().names(&names::DSCP);
    /// Explicit congestion notification.
    pub const ECN = FieldId::new(IPV4, "ecn", decode::bits::<0, 2>).at(1..2).detail().names(&names::ECN);
    /// Length of the packet in bytes, header included. Zero if the capturing
    /// machine left it to its network card.
    pub const TOTAL_LENGTH = FieldId::new(IPV4, "total_length", decode::unsigned).at(2..4);
    /// Identification, shared by the fragments of a packet.
    pub const ID = FieldId::new(IPV4, "id", decode::unsigned).at(4..6).detail();
    /// Whether routers must not fragment the packet.
    pub const DONT_FRAGMENT = FieldId::new(IPV4, "dont_fragment", decode::flag::<14>).at(6..8).detail();
    /// Whether more fragments follow.
    pub const MORE_FRAGMENTS = FieldId::new(IPV4, "more_fragments", decode::flag::<13>).at(6..8).detail();
    /// Where this fragment belongs in the original payload, in bytes.
    pub const FRAGMENT_OFFSET = FieldId::new(IPV4, "fragment_offset", decode::scaled::<0, 13, 8>).at(6..8).detail();
    /// How many more hops the packet may take.
    pub const TTL = FieldId::new(IPV4, "ttl", decode::unsigned).at(8..9);
    /// Protocol of the payload.
    pub const PROTOCOL = FieldId::new(IPV4, "protocol", decode::unsigned).at(9..10).names(&names::IP_PROTOCOLS);
    /// Checksum of the header. See [`BAD_CHECKSUM`].
    pub const CHECKSUM = FieldId::new(IPV4, "checksum", decode::unsigned).at(10..12).detail();
    /// Source address.
    pub const SRC = FieldId::new(IPV4, "src", decode::ip).at(12..16);
    /// Destination address.
    pub const DST = FieldId::new(IPV4, "dst", decode::ip).at(16..20);
    /// Options and their padding, undecoded.
    pub const OPTIONS = FieldId::new(IPV4, "options", decode::bytes).detail();
}

const MIN_HEADER: usize = 20;

/// The IPv4 dissector.
#[derive(Debug, Clone, Copy, Default)]
pub struct Ipv4;

impl Ipv4 {
    /// The dissector, for a node of a graph.
    pub const fn new() -> Self {
        Self
    }
}

impl Protocol for Ipv4 {
    type Kind = Self;

    fn dissector(self) -> Dissector {
        Dissector::packet(self)
    }
}

impl PacketDissector for Ipv4 {
    fn next_protocols(&self) -> &'static [(mola_core::Selector, mola_core::ProtocolId)] {
        crate::ip::NEXT
    }

    fn link_types(&self) -> &'static [mola_core::LinkType] {
        &[mola_core::LinkType::IPV4]
    }

    fn protocol(&self) -> ProtocolId {
        IPV4
    }

    fn adds_connection(&self) -> bool {
        true
    }

    fn carries(&self) -> Option<&'static [Carries]> {
        Some(&[Carries::Numbers(ip::IP)])
    }

    fn fields(&self) -> &'static [FieldId] {
        FIELDS
    }

    fn events(&self) -> &'static [EventId] {
        mola_core::events![BAD_CHECKSUM]
    }

    fn keys(&self) -> &'static [FieldId] {
        &[SRC, DST]
    }

    fn endpoints(&self) -> &'static [(FieldId, FieldId)] {
        &[(SRC, DST)]
    }

    fn layout(&self) -> Option<Layout> {
        // No options, and not a fragment.
        Some(Layout {
            len: MIN_HEADER,
            requires: &[
                // Version 4, a 20-byte header.
                Require {
                    at: 0..1,
                    mask: 0xff,
                    value: 0x45,
                },
                // No more fragments, at offset 0.
                Require {
                    at: 6..8,
                    mask: 0x3fff,
                    value: 0,
                },
            ],
            next: NextProtocol::Number(9..10, ip::IP),
            fragments: &[],
        })
    }

    fn probes(&self) -> Probes {
        Probes::Start
    }

    fn probe(&self, data: &[u8], context: ProbeContext<'_>) -> Probe {
        let raw = context.parent.is_none() && context.link_type == LinkType::RAW_IP;
        if raw && data[0] >> 4 == 4 {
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
        if data[0] >> 4 != 4 {
            return Err(DissectError::Invalid("version is not 4"));
        }
        if data.len() < MIN_HEADER {
            return Err(DissectError::Truncated);
        }

        let header = header_bytes(data);
        if header < MIN_HEADER {
            return Err(DissectError::Invalid("header length is too small"));
        }
        if let Some(header) = data.get(..header) {
            checksum::check_header(BAD_CHECKSUM.id(), header, context)?;
            if is_on_a_detour(&header[MIN_HEADER..]) {
                context.not_verifiable();
            }
        }
        // Past the end are link-layer padding, or bytes that were not captured.
        let end = match usize::from(be16(data, 2)) {
            0 => data.len(),
            total if total < header => {
                return Err(DissectError::Invalid("total length is too small"));
            }
            total => total.min(data.len()),
        };
        if header > end {
            return Err(DissectError::Truncated);
        }
        let flags = be16(data, 6);
        let offset = usize::from(flags & 0x1fff) * 8;
        let more = flags & 0x2000 != 0;
        // Tells padding from bytes that were not captured. A length of zero says
        // nothing, as when the capturing machine sends large segments.
        let total = usize::from(be16(data, 2));
        match total {
            // Padding may follow the payload.
            0 => context.not_verifiable(),
            _ => context.missing(total - end.min(total)),
        }
        if offset == 0 && !more {
            return Ok(ip::payload(data[9], None, header..end, context));
        }
        // A fragment that was not captured whole cannot be put back in place.
        let whole = end >= total;
        let key = whole
            .then(|| FragmentKey::new(&[&data[12..20], &data[9..10], &data[4..6]]))
            .flatten();
        let piece = ip::Piece { key, offset, more };
        Ok(ip::payload(data[9], Some(piece), header..end, context))
    }

    fn parse_fields(&self, data: &[u8], list: &mut FieldList<'_>) {
        let header = header_bytes(data);
        if header > MIN_HEADER {
            list.add(OPTIONS, MIN_HEADER..header);
        }
    }
}

/// Whether the destination is only the next stop: the sender chose the way, and it is not
/// done. Checksums inside are for the last one.
fn is_on_a_detour(mut options: &[u8]) -> bool {
    while let [kind, rest @ ..] = options {
        match (kind, rest) {
            (0, _) => return false,
            (1, _) => options = rest,
            (131 | 137, [len, next, ..]) => return next <= len,
            (_, [len, ..]) if *len >= 2 => {
                options = options.get(usize::from(*len)..).unwrap_or(&[]);
            }
            _ => return false,
        }
    }
    false
}

/// The length that the header claims for itself.
fn header_bytes(data: &[u8]) -> usize {
    usize::from(data[0] & 0x0f) * 4
}
