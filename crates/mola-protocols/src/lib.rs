//! Built-in protocol dissectors, implemented on the traits in `mola-core`.
//!
//! Each module has the protocol's identifier, its fields, its dissector, and
//! shorthands for depth rules.

pub mod arp;
pub mod ethernet;
pub mod icmp;
pub mod icmpv6;
pub mod ip;
pub mod ipv4;
pub mod ipv6;
pub mod ipv6_ext;
pub mod tcp;
pub mod udp;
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
        .bind(ethernet::ether_type(0x0806), arp::ARP)
        .register(ipv4::Ipv4)
        .bind(Selector::LinkType(LinkType::IPV4), ipv4::IPV4)
        .bind(ethernet::ether_type(0x0800), ipv4::IPV4)
        .bind(ip::protocol(4), ipv4::IPV4)
        .register(ipv6::Ipv6)
        .bind(Selector::LinkType(LinkType::IPV6), ipv6::IPV6)
        .bind(ethernet::ether_type(0x86dd), ipv6::IPV6)
        .bind(ip::protocol(41), ipv6::IPV6)
        .register(ipv6_ext::Ipv6Options)
        .bind(ip::protocol(0), ipv6_ext::IPV6_OPTIONS)
        .bind(ip::protocol(60), ipv6_ext::IPV6_OPTIONS)
        .register(ipv6_ext::Ipv6Routing)
        .bind(ip::protocol(43), ipv6_ext::IPV6_ROUTING)
        .register(ipv6_ext::Ipv6Fragment)
        .bind(ip::protocol(44), ipv6_ext::IPV6_FRAGMENT)
        .register(icmp::Icmp)
        .bind(ip::protocol(1), icmp::ICMP)
        .register(icmpv6::Icmpv6)
        .bind(ip::protocol(58), icmpv6::ICMPV6)
        .register(tcp::Tcp)
        .bind(ip::protocol(6), tcp::TCP)
        .register(udp::Udp)
        .bind(ip::protocol(17), udp::UDP);
    registry
}

/// Reads a big-endian number that is known to be there.
fn be16(data: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([data[at], data[at + 1]])
}
