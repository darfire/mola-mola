//! The Internet Control Message Protocol for IPv6, with neighbor discovery.
//!
//! As in [`crate::icmp`], error messages quote a packet, which shows up as
//! further layers.

use mola_core::{
    Carries, DissectError, FieldId, FieldList, LayerContext, Next, OnLayer, PacketDissector,
    ProtocolId, decode, fields,
};

use crate::{icmp, ip, names};

/// ICMP for IPv6.
pub const ICMPV6: ProtocolId = ProtocolId::new("icmpv6");

/// Happens for each layer of this protocol.
pub const LAYER: OnLayer = OnLayer::new(ICMPV6);

fields! {
    /// Every field of ICMPv6.
    pub const FIELDS;

    /// Kind of message, such as 128 for an echo request. Errors are below 128.
    pub const TYPE = FieldId::new(ICMPV6, "type", decode::unsigned).at(0..1).names(&names::ICMPV6_TYPES);
    /// Finer distinction within the type.
    pub const CODE = FieldId::new(ICMPV6, "code", decode::unsigned).at(1..2);
    /// Checksum. Not verified.
    pub const CHECKSUM = FieldId::new(ICMPV6, "checksum", decode::unsigned).at(2..4).detail();
    /// Identifier that an echo reply, extended or not, shares with its request.
    pub const ID = FieldId::new(ICMPV6, "id", decode::unsigned);
    /// Sequence number that an echo reply, extended or not, shares with its
    /// request.
    pub const SEQ = FieldId::new(ICMPV6, "seq", decode::unsigned);
    /// Largest packet that would have fit, if one was too big.
    pub const MTU = FieldId::new(ICMPV6, "mtu", decode::unsigned);
    /// Offset of the byte at fault, in a parameter problem.
    pub const POINTER = FieldId::new(ICMPV6, "pointer", decode::unsigned);
    /// The address that a neighbor message is about, or the better next hop in a
    /// redirect.
    pub const TARGET = FieldId::new(ICMPV6, "target", decode::ip);
    /// The address that a redirect is for.
    pub const DESTINATION = FieldId::new(ICMPV6, "destination", decode::ip);
    /// Link-layer address of the sender, in neighbor discovery.
    pub const SOURCE_MAC = FieldId::new(ICMPV6, "source_mac", decode::mac);
    /// Link-layer address of the target, in neighbor discovery.
    pub const TARGET_MAC = FieldId::new(ICMPV6, "target_mac", decode::mac);
    /// What follows the 8-byte header, undecoded. Not there in error messages.
    pub const DATA = FieldId::new(ICMPV6, "data", decode::bytes).detail();
}

const HEADER: usize = 8;

const UNREACHABLE: u8 = 1;
const PACKET_TOO_BIG: u8 = 2;
const TIME_EXCEEDED: u8 = 3;
const PARAMETER_PROBLEM: u8 = 4;

/// The ICMPv6 dissector.
#[derive(Debug, Clone, Copy)]
pub struct Icmpv6;

impl PacketDissector for Icmpv6 {
    fn protocol(&self) -> ProtocolId {
        ICMPV6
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
        let quoted_units = match data[0] {
            UNREACHABLE | TIME_EXCEEDED => data[4],
            PACKET_TOO_BIG | PARAMETER_PROBLEM => 0,
            _ => return Ok(Next::Done),
        };
        context.select(ip::protocol(41));
        Ok(icmp::quote(data, usize::from(quoted_units) * 8))
    }

    fn parse_fields(&self, data: &[u8], list: &mut FieldList<'_>) {
        // Where neighbor discovery options start, in messages that have them.
        let mut options = None;
        match data[0] {
            UNREACHABLE | TIME_EXCEEDED => return,
            PACKET_TOO_BIG => return list.add(MTU, 4..8),
            PARAMETER_PROBLEM => return list.add(POINTER, 4..8),
            128 | 129 => {
                list.add(ID, 4..6);
                list.add(SEQ, 6..8);
            }
            // Extended echo has a shorter one.
            160 | 161 => {
                list.add(ID, 4..6);
                list.add(SEQ, 6..7);
            }
            133 => options = Some(8),
            134 => options = Some(16),
            135 | 136 => {
                list.add(TARGET, 8..24);
                options = Some(24);
            }
            137 => {
                list.add(TARGET, 8..24);
                list.add(DESTINATION, 24..40);
                options = Some(40);
            }
            _ => {}
        }
        if let Some(start) = options {
            add_options(data, start, list);
        }
        if data.len() > HEADER {
            list.add(DATA, HEADER..data.len());
        }
    }
}

fn add_options(data: &[u8], mut at: usize, list: &mut FieldList<'_>) {
    while let Some(&[kind, units]) = data.get(at..at + 2) {
        // A length of zero is invalid, and would never end.
        if units == 0 || list.is_done() {
            return;
        }
        match (kind, units) {
            (1, 1) => list.add(SOURCE_MAC, at + 2..at + 8),
            (2, 1) => list.add(TARGET_MAC, at + 2..at + 8),
            _ => {}
        }
        at += usize::from(units) * 8;
    }
}
