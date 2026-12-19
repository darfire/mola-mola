//! The Address Resolution Protocol.

use mola_core::{
    DissectError, FieldId, FieldList, LayerContext, Next, PacketDissector, ProtocolId, decode,
};

/// ARP.
pub const ARP: ProtocolId = ProtocolId::new("arp");
/// Kind of hardware address. 1 is Ethernet.
pub const HARDWARE_TYPE: FieldId = FieldId::new(ARP, "hardware_type", decode::unsigned);
/// Kind of protocol address, as an Ethernet type.
pub const PROTOCOL_TYPE: FieldId = FieldId::new(ARP, "protocol_type", decode::unsigned);
/// Length of each hardware address.
pub const HARDWARE_LENGTH: FieldId = FieldId::new(ARP, "hardware_length", decode::unsigned);
/// Length of each protocol address.
pub const PROTOCOL_LENGTH: FieldId = FieldId::new(ARP, "protocol_length", decode::unsigned);
/// What the message does. 1 is a request and 2 a reply.
pub const OPERATION: FieldId = FieldId::new(ARP, "operation", decode::unsigned);
/// Hardware address of the sender.
pub const SENDER_MAC: FieldId = FieldId::new(ARP, "sender_mac", decode::mac);
/// Protocol address of the sender.
pub const SENDER_IP: FieldId = FieldId::new(ARP, "sender_ip", decode::ip);
/// Hardware address of the target. Meaningless in a request.
pub const TARGET_MAC: FieldId = FieldId::new(ARP, "target_mac", decode::mac);
/// Protocol address of the target.
pub const TARGET_IP: FieldId = FieldId::new(ARP, "target_ip", decode::ip);

/// The ARP dissector. Addresses that are not MAC or IP addresses come out as
/// bytes.
#[derive(Debug, Clone, Copy)]
pub struct Arp;

impl PacketDissector for Arp {
    fn protocol(&self) -> ProtocolId {
        ARP
    }

    fn parse_frame(
        &self,
        data: &[u8],
        _context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        let &[_, _, _, _, mac, ip, _, _, ref addresses @ ..] = data else {
            return Err(DissectError::Truncated);
        };
        if addresses.len() < 2 * (usize::from(mac) + usize::from(ip)) {
            return Err(DissectError::Truncated);
        }
        Ok(Next::Done)
    }

    fn parse_fields(&self, data: &[u8], list: &mut FieldList<'_>) {
        list.detail(HARDWARE_TYPE, 0..2);
        list.detail(PROTOCOL_TYPE, 2..4);
        list.detail(HARDWARE_LENGTH, 4..5);
        list.detail(PROTOCOL_LENGTH, 5..6);
        list.header(OPERATION, 6..8);
        let &[_, _, _, _, mac, ip, ..] = data else {
            return;
        };
        let mut start = 8;
        for (field, len) in [
            (SENDER_MAC, mac),
            (SENDER_IP, ip),
            (TARGET_MAC, mac),
            (TARGET_IP, ip),
        ] {
            let end = start + usize::from(len);
            list.header(field, start..end);
            start = end;
        }
    }
}
