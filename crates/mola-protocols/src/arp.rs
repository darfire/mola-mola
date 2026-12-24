//! The Address Resolution Protocol.

use crate::{be16, names};

use mola_core::{
    Carries, DissectError, FieldId, FieldList, LayerContext, Next, OnLayer, PacketDissector,
    ProtocolId, decode, fields,
};
use mola_core::{Dissector, Protocol};

/// ARP.
pub const ARP: ProtocolId = ProtocolId::new("arp");

/// Happens for each layer of this protocol.
pub const LAYER: OnLayer<Arp> = OnLayer::of(ARP);

fields! {
    /// Every field of ARP.
    pub const FIELDS;

    /// Kind of hardware address. 1 is Ethernet.
    pub const HARDWARE_TYPE = FieldId::new(ARP, "hardware_type", decode::unsigned).at(0..2).detail().names(&names::ARP_HARDWARE);
    /// Kind of protocol address, as an Ethernet type.
    pub const PROTOCOL_TYPE = FieldId::new(ARP, "protocol_type", decode::unsigned).at(2..4).detail().names(&names::ETHER_TYPES);
    /// Length of each hardware address.
    pub const HARDWARE_LENGTH = FieldId::new(ARP, "hardware_length", decode::unsigned).at(4..5).detail();
    /// Length of each protocol address.
    pub const PROTOCOL_LENGTH = FieldId::new(ARP, "protocol_length", decode::unsigned).at(5..6).detail();
    /// What the message does. 1 is a request and 2 a reply.
    pub const OPERATION = FieldId::new(ARP, "operation", decode::unsigned).at(6..8).names(&names::ARP_OPERATIONS);
    /// MAC address of the sender, if the hardware is Ethernet.
    pub const SENDER_MAC = FieldId::new(ARP, "sender_mac", decode::mac);
    /// IPv4 address of the sender, if that is the protocol.
    pub const SENDER_IP = FieldId::new(ARP, "sender_ip", decode::ip);
    /// MAC address of the target, if the hardware is Ethernet. Meaningless in a
    /// request.
    pub const TARGET_MAC = FieldId::new(ARP, "target_mac", decode::mac);
    /// IPv4 address of the target, if that is the protocol.
    pub const TARGET_IP = FieldId::new(ARP, "target_ip", decode::ip);
    /// Hardware address of the sender, for other kinds of hardware.
    pub const SENDER_HARDWARE = FieldId::new(ARP, "sender_hardware", decode::bytes);
    /// Protocol address of the sender, for other protocols.
    pub const SENDER_PROTOCOL = FieldId::new(ARP, "sender_protocol", decode::bytes);
    /// Hardware address of the target, for other kinds of hardware.
    pub const TARGET_HARDWARE = FieldId::new(ARP, "target_hardware", decode::bytes);
    /// Protocol address of the target, for other protocols.
    pub const TARGET_PROTOCOL = FieldId::new(ARP, "target_protocol", decode::bytes);
}

/// Hardware types whose addresses are MAC addresses: Ethernet and IEEE 802.
const ETHERNET_HARDWARE: [u16; 2] = [1, 6];
/// The protocol type of IPv4.
const IPV4: u16 = 0x0800;

/// The ARP dissector. Addresses that the message does not declare as MAC or
/// IPv4 addresses come out as bytes, in fields of their own.
#[derive(Debug, Clone, Copy, Default)]
pub struct Arp;

impl Arp {
    /// The dissector, for a node of a graph.
    pub const fn new() -> Self {
        Self
    }
}

impl Protocol for Arp {
    type Kind = Self;

    fn dissector(self) -> Dissector {
        Dissector::packet(self)
    }
}

impl PacketDissector for Arp {
    fn protocol(&self) -> ProtocolId {
        ARP
    }

    fn carries(&self) -> Option<&'static [Carries]> {
        Some(&[])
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
        let is_mac = ETHERNET_HARDWARE.contains(&be16(data, 0)) && mac == 6;
        let is_ip = be16(data, 2) == IPV4 && ip == 4;
        let (sender_hardware, target_hardware) = match is_mac {
            true => (SENDER_MAC, TARGET_MAC),
            false => (SENDER_HARDWARE, TARGET_HARDWARE),
        };
        let (sender_protocol, target_protocol) = match is_ip {
            true => (SENDER_IP, TARGET_IP),
            false => (SENDER_PROTOCOL, TARGET_PROTOCOL),
        };
        let mut start = 8;
        for (field, len) in [
            (sender_hardware, mac),
            (sender_protocol, ip),
            (target_hardware, mac),
            (target_protocol, ip),
        ] {
            let end = start + usize::from(len);
            list.add(field, start..end);
            start = end;
        }
    }
}
