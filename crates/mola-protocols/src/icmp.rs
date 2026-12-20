//! The Internet Control Message Protocol, for IPv4.
//!
//! An error message quotes the start of the packet that caused it, which shows
//! up as further layers. A [`Filter`](mola_core::Filter) sees those too, so
//! that one on an address or port also covers the errors about it. Quotes are
//! often cut short, so errors in those layers are normal.

use mola_core::{
    Carries, DissectError, FieldId, FieldList, LayerContext, Next, OnLayer, PacketDissector,
    ProtocolId, decode, fields,
};

use crate::{ip, names};

/// ICMP for IPv4.
pub const ICMP: ProtocolId = ProtocolId::new("icmp");

/// Happens for each layer of this protocol.
pub const LAYER: OnLayer = OnLayer::new(ICMP);

fields! {
    /// Every field of ICMP.
    pub const FIELDS;

    /// Kind of message, such as 8 for an echo request.
    pub const TYPE = FieldId::new(ICMP, "type", decode::unsigned).at(0..1).names(&names::ICMP_TYPES);
    /// Finer distinction within the type.
    pub const CODE = FieldId::new(ICMP, "code", decode::unsigned).at(1..2);
    /// Checksum. Not verified.
    pub const CHECKSUM = FieldId::new(ICMP, "checksum", decode::unsigned).at(2..4).detail();
    /// Identifier that a reply shares with its request.
    pub const ID = FieldId::new(ICMP, "id", decode::unsigned);
    /// Sequence number that a reply shares with its request.
    pub const SEQ = FieldId::new(ICMP, "seq", decode::unsigned);
    /// The better router, in a redirect.
    pub const GATEWAY = FieldId::new(ICMP, "gateway", decode::ip);
    /// Largest packet that would have fit, if fragmentation was needed. Old
    /// routers leave it zero.
    pub const MTU = FieldId::new(ICMP, "mtu", decode::unsigned);
    /// Offset of the byte at fault, in a parameter problem.
    pub const POINTER = FieldId::new(ICMP, "pointer", decode::unsigned);
    /// What follows the header, undecoded. Not there in error messages.
    pub const DATA = FieldId::new(ICMP, "data", decode::bytes).detail();
}

const HEADER: usize = 8;

const UNREACHABLE: u8 = 3;
const SOURCE_QUENCH: u8 = 4;
const REDIRECT: u8 = 5;
const TIME_EXCEEDED: u8 = 11;
const PARAMETER_PROBLEM: u8 = 12;

/// The ICMP dissector.
#[derive(Debug, Clone, Copy)]
pub struct Icmp;

impl PacketDissector for Icmp {
    fn protocol(&self) -> ProtocolId {
        ICMP
    }

    fn carries(&self) -> Option<&'static [Carries]> {
        Some(&[Carries::Numbers(ip::IP)])
    }

    fn fields(&self) -> &'static [FieldId] {
        FIELDS
    }

    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        if data.len() < HEADER {
            return Err(DissectError::Truncated);
        }
        let quoted_words = match data[0] {
            UNREACHABLE | TIME_EXCEEDED | PARAMETER_PROBLEM => data[5],
            SOURCE_QUENCH | REDIRECT => 0,
            _ => return Ok(Next::Done),
        };
        context.select(ip::protocol(4));
        Ok(quote(data, usize::from(quoted_words) * 4))
    }

    fn parse_fields(&self, data: &[u8], list: &mut FieldList<'_>) {
        let code = data.get(1).copied();
        match data[0] {
            // Echo, timestamp, information and address mask, with their replies.
            0 | 8 | 13..=18 => {
                list.add(ID, 4..6);
                list.add(SEQ, 6..8);
            }
            // Extended echo has a shorter one.
            42 | 43 => {
                list.add(ID, 4..6);
                list.add(SEQ, 6..7);
            }
            UNREACHABLE if code == Some(4) => list.add(MTU, 6..8),
            REDIRECT => list.add(GATEWAY, 4..8),
            PARAMETER_PROBLEM => list.add(POINTER, 4..5),
            _ => {}
        }
        match data[0] {
            UNREACHABLE | SOURCE_QUENCH | REDIRECT | TIME_EXCEEDED | PARAMETER_PROBLEM => {}
            _ if data.len() > HEADER => list.add(DATA, HEADER..data.len()),
            _ => {}
        }
    }
}

/// The quoted packet in an error message. `len` is zero if the message does not
/// say where the quote ends and extensions begin. A quote is only a copy, so a
/// fragment in it is not put together with others.
pub(crate) fn quote(data: &[u8], len: usize) -> Next {
    let end = match len {
        0 => data.len(),
        len => data.len().min(HEADER + len),
    };
    Next::Quote(HEADER..end)
}
