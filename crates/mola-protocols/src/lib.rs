//! Built-in protocol dissectors, implemented on the traits in `mola-core`.
//!
//! Each module has the protocol's identifier, its fields, its dissector, and
//! shorthands for depth rules.

pub mod arp;
pub mod ethernet;
pub mod vlan;

use mola_core::{LinkType, Registry, Selector};

/// A registry with every built-in protocol.
pub fn registry() -> Registry {
    let mut registry = Registry::new();
    registry
        .register(ethernet::Ethernet)
        .bind(Selector::LinkType(LinkType::ETHERNET), ethernet::ETHERNET)
        .register(vlan::Vlan)
        .bind(ethernet::ether_type(0x8100), vlan::VLAN)
        .bind(ethernet::ether_type(0x88a8), vlan::VLAN)
        .bind(ethernet::ether_type(0x9100), vlan::VLAN)
        .register(arp::Arp)
        .bind(ethernet::ether_type(0x0806), arp::ARP);
    registry
}

/// Reads a big-endian number that is known to be there.
fn be16(data: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([data[at], data[at + 1]])
}
