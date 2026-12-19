//! The Address Resolution Protocol.

use mola_core::{
    DissectError, FieldId, FieldList, LayerContext, Next, PacketDissector, ProtocolId, decode,
    fields,
};

/// ARP.
pub const ARP: ProtocolId = ProtocolId::new("arp");

fields! {
    /// Every field of ARP.
    pub const FIELDS;

    /// Kind of hardware address. 1 is Ethernet.
    pub const HARDWARE_TYPE = FieldId::new(ARP, "hardware_type", decode::unsigned).at(0..2).detail();
    /// Kind of protocol address, as an Ethernet type.
    pub const PROTOCOL_TYPE = FieldId::new(ARP, "protocol_type", decode::unsigned).at(2..4).detail();
    /// Length of each hardware address.
    pub const HARDWARE_LENGTH = FieldId::new(ARP, "hardware_length", decode::unsigned).at(4..5).detail();
    /// Length of each protocol address.
    pub const PROTOCOL_LENGTH = FieldId::new(ARP, "protocol_length", decode::unsigned).at(5..6).detail();
    /// What the message does. 1 is a request and 2 a reply.
    pub const OPERATION = FieldId::new(ARP, "operation", decode::unsigned).at(6..8);
    /// Hardware address of the sender.
    pub const SENDER_MAC = FieldId::new(ARP, "sender_mac", decode::mac);
    /// Protocol address of the sender.
    pub const SENDER_IP = FieldId::new(ARP, "sender_ip", decode::ip);
    /// Hardware address of the target. Meaningless in a request.
    pub const TARGET_MAC = FieldId::new(ARP, "target_mac", decode::mac);
    /// Protocol address of the target.
    pub const TARGET_IP = FieldId::new(ARP, "target_ip", decode::ip);
}

/// The ARP dissector. Addresses that are not MAC or IP addresses come out as
/// bytes.
#[derive(Debug, Clone, Copy)]
pub struct Arp;

impl PacketDissector for Arp {
    fn protocol(&self) -> ProtocolId {
        ARP
    }

    fn fields(&self) -> &'static [FieldId] {
        FIELDS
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
            list.add(field, start..end);
            start = end;
        }
    }
}
