//! The Internet Protocol, version 4.

use mola_core::{
    DissectError, FieldId, FieldList, LayerContext, LinkType, Next, PacketDissector, Probe,
    ProbeContext, ProtocolId, decode,
};

use crate::{be16, ip};

/// IPv4.
pub const IPV4: ProtocolId = ProtocolId::new("ipv4");
/// Version, always 4.
pub const VERSION: FieldId = FieldId::new(IPV4, "version", decode::bits::<4, 4>);
/// Length of the header in bytes, options included.
pub const HEADER_LENGTH: FieldId = FieldId::new(IPV4, "header_length", decode::scaled::<0, 4, 4>);
/// Differentiated services code point.
pub const DSCP: FieldId = FieldId::new(IPV4, "dscp", decode::bits::<2, 6>);
/// Explicit congestion notification.
pub const ECN: FieldId = FieldId::new(IPV4, "ecn", decode::bits::<0, 2>);
/// Length of the packet in bytes, header included. Zero if the capturing
/// machine left it to its network card.
pub const TOTAL_LENGTH: FieldId = FieldId::new(IPV4, "total_length", decode::unsigned);
/// Identification, shared by the fragments of a packet.
pub const ID: FieldId = FieldId::new(IPV4, "id", decode::unsigned);
/// Whether routers must not fragment the packet.
pub const DONT_FRAGMENT: FieldId = FieldId::new(IPV4, "dont_fragment", decode::flag::<14>);
/// Whether more fragments follow.
pub const MORE_FRAGMENTS: FieldId = FieldId::new(IPV4, "more_fragments", decode::flag::<13>);
/// Where this fragment belongs in the original payload, in bytes.
pub const FRAGMENT_OFFSET: FieldId =
    FieldId::new(IPV4, "fragment_offset", decode::scaled::<0, 13, 8>);
/// How many more hops the packet may take.
pub const TTL: FieldId = FieldId::new(IPV4, "ttl", decode::unsigned);
/// Protocol of the payload.
pub const PROTOCOL: FieldId = FieldId::new(IPV4, "protocol", decode::unsigned);
/// Checksum of the header. Not verified.
pub const CHECKSUM: FieldId = FieldId::new(IPV4, "checksum", decode::unsigned);
/// Source address.
pub const SRC: FieldId = FieldId::key(IPV4, "src", decode::ip);
/// Destination address.
pub const DST: FieldId = FieldId::key(IPV4, "dst", decode::ip);
/// Options and their padding, undecoded.
pub const OPTIONS: FieldId = FieldId::new(IPV4, "options", decode::bytes);

const MIN_HEADER: usize = 20;

/// The IPv4 dissector.
#[derive(Debug, Clone, Copy)]
pub struct Ipv4;

impl PacketDissector for Ipv4 {
    fn protocol(&self) -> ProtocolId {
        IPV4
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
        context.key(SRC, 12..16);
        context.key(DST, 16..20);

        let header = header_bytes(data);
        if header < MIN_HEADER {
            return Err(DissectError::Invalid("header length is too small"));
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
        let offset = be16(data, 6) & 0x1fff;
        Ok(ip::payload(data[9], offset, header..end, context))
    }

    fn parse_fields(&self, data: &[u8], list: &mut FieldList<'_>) {
        list.detail(VERSION, 0..1);
        list.detail(HEADER_LENGTH, 0..1);
        list.detail(DSCP, 1..2);
        list.detail(ECN, 1..2);
        list.header(TOTAL_LENGTH, 2..4);
        list.detail(ID, 4..6);
        list.detail(DONT_FRAGMENT, 6..8);
        list.detail(MORE_FRAGMENTS, 6..8);
        list.detail(FRAGMENT_OFFSET, 6..8);
        list.header(TTL, 8..9);
        list.header(PROTOCOL, 9..10);
        list.detail(CHECKSUM, 10..12);
        list.header(SRC, 12..16);
        list.header(DST, 16..20);
        let header = header_bytes(data);
        if header > MIN_HEADER {
            list.detail(OPTIONS, MIN_HEADER..header);
        }
    }
}

/// The length that the header claims for itself.
fn header_bytes(data: &[u8]) -> usize {
    usize::from(data[0] & 0x0f) * 4
}
