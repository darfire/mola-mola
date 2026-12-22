//! Built-in protocol dissectors, implemented on the traits in `mola-core`.
//!
//! Each module has the protocol's identifier, its fields, its dissector, and
//! shorthands for filters.

pub mod arp;
mod checksum;
pub mod dhcp;
pub mod dhcpv6;
pub mod dns;
pub mod ethernet;
pub mod grpc;
mod headers;
mod hpack;
pub mod http;
pub mod http2;
#[cfg(feature = "decrypt")]
pub mod http3;
pub mod icmp;
pub mod icmpv6;
pub mod ip;
pub mod ipv4;
pub mod ipv6;
pub mod ipv6_ext;
#[cfg(feature = "decrypt")]
pub mod keys;
pub mod loopback;
mod messages;
mod names;
pub mod protobuf;
#[cfg(feature = "decrypt")]
mod qpack;
pub mod quic;
mod sha256;
pub mod sll;
pub mod ssh;
pub mod tcp;
pub mod tls;
pub mod udp;
pub mod vlan;
pub mod vxlan;
pub mod websocket;
pub mod x509;

use mola_core::{DistributionKey, Graph, LinkType, NodeMut, ProtocolId, Registry, Selector};

/// Adds IP over any link that this crate reads, then `protocol`, to a filter's graph:
/// Ethernet, a Linux cooked capture, loopback or nothing at all, up to two VLAN tags, then
/// IPv4, or IPv6 with its options and routing headers in the order that RFC 8200 asks for. Returns the node of `protocol`, to test
/// it or go on from it.
///
/// ```
/// use mola_core::Graph;
/// use mola_protocols::{over_ip, tcp};
///
/// let mut https = Graph::new();
/// over_ip(&mut https, tcp::TCP).test(tcp::port(443));
/// ```
///
/// # Panics
///
/// If the graph would have more than [`Graph::MAX_NODES`] nodes; this takes 12.
pub fn over_ip(graph: &mut Graph, protocol: ProtocolId) -> NodeMut<'_> {
    let tag = graph.start_maybe(ethernet::ETHERNET).maybe(vlan::VLAN).id();
    for link in [sll::SLL, sll::v2::SLL2, loopback::LOOPBACK] {
        graph.start_maybe(link).link(tag);
    }
    let tags = graph.at(tag).maybe(vlan::VLAN).id();
    let next = graph.at(tags).then(ipv4::IPV4).then(protocol).id();
    // Extension headers in the order that RFC 8200 asks for: hop-by-hop options,
    // destination options, routing, and destination options for the last address.
    let v6 = graph.at(tags).then(ipv6::IPV6);
    let options = v6
        .maybe(ipv6_ext::IPV6_OPTIONS)
        .maybe(ipv6_ext::IPV6_OPTIONS);
    let routing = options.maybe(ipv6_ext::IPV6_ROUTING);
    routing.maybe(ipv6_ext::IPV6_OPTIONS).link(next);
    graph.at(next)
}

/// The usual way to spread traffic over workers: by addresses, ports and
/// protocol, the same in both directions, from the first layer with ports.
///
/// Stacks of Ethernet, an optional VLAN tag, IPv4 or IPv6, then TCP or UDP are
/// read at fixed offsets; so are raw IP and Linux cooked captures. ICMP and other protocols
/// without ports go by their addresses. A walk-based key comes last, for
/// everything else. UDP tunnels such as VXLAN set their outer source port from
/// the inner flow, so tunneled traffic spreads too.
pub fn distribution_keys() -> Vec<DistributionKey> {
    use ethernet::ETHERNET;
    use sll::SLL;
    use sll::v2::SLL2;
    use vlan::VLAN;
    let mut keys = Vec::new();
    let links: [&[ProtocolId]; 5] = [&[ETHERNET], &[ETHERNET, VLAN], &[], &[SLL], &[SLL2]];
    for link in links {
        for (ip, src, dst) in [
            (ipv4::IPV4, ipv4::SRC, ipv4::DST),
            (ipv6::IPV6, ipv6::SRC, ipv6::DST),
        ] {
            let base: Vec<ProtocolId> = link.iter().copied().chain([ip]).collect();
            for (transport, src_port, dst_port) in [
                (tcp::TCP, tcp::SRC_PORT, tcp::DST_PORT),
                (udp::UDP, udp::SRC_PORT, udp::DST_PORT),
            ] {
                let stack = base.iter().copied().chain([transport]);
                let key = DistributionKey::stack(stack)
                    .pair(-2, src, dst)
                    .pair(-1, src_port, dst_port);
                keys.push(key.into());
            }
            keys.push(DistributionKey::stack(base).pair(-1, src, dst).into());
        }
    }
    keys.push(
        DistributionKey::new()
            .pair(ipv4::SRC, ipv4::DST)
            .pair(ipv6::SRC, ipv6::DST)
            .pair(tcp::SRC_PORT, tcp::DST_PORT)
            .pair(udp::SRC_PORT, udp::DST_PORT)
            .stop_after([tcp::TCP, udp::UDP, icmp::ICMP, icmpv6::ICMPV6]),
    );
    keys
}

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
        .register(sll::Sll)
        .bind(Selector::LinkType(LinkType::LINUX_SLL), sll::SLL)
        .register(sll::v2::Sll2)
        .bind(Selector::LinkType(LinkType::LINUX_SLL2), sll::v2::SLL2)
        .register(loopback::Loopback)
        .bind(Selector::LinkType(LinkType::BSD_NULL), loopback::LOOPBACK)
        .bind(Selector::LinkType(LinkType::BSD_LOOP), loopback::LOOPBACK)
        .register(arp::Arp)
        .bind(ethernet::ether_type(0x0806), arp::ARP)
        .register(ipv4::Ipv4)
        .bind(Selector::LinkType(LinkType::IPV4), ipv4::IPV4)
        .bind(ethernet::ether_type(0x0800), ipv4::IPV4)
        .bind(loopback::address_family(2), ipv4::IPV4)
        .bind(ip::protocol(4), ipv4::IPV4)
        .register(ipv6::Ipv6)
        .bind(Selector::LinkType(LinkType::IPV6), ipv6::IPV6)
        .bind(ethernet::ether_type(0x86dd), ipv6::IPV6)
        // Windows, NetBSD and OpenBSD, FreeBSD, macOS.
        .bind(loopback::address_family(23), ipv6::IPV6)
        .bind(loopback::address_family(24), ipv6::IPV6)
        .bind(loopback::address_family(28), ipv6::IPV6)
        .bind(loopback::address_family(30), ipv6::IPV6)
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
        .bind(ip::protocol(17), udp::UDP)
        .register(vxlan::Vxlan)
        .bind(vxlan::selector(), vxlan::VXLAN)
        .register(dns::Dns)
        .register_stream(dns::Dns)
        .bind(udp::service(53), dns::DNS)
        .bind(tcp::service(53), dns::DNS)
        .register(dhcp::Dhcp)
        .bind(udp::service(67), dhcp::DHCP)
        .bind(udp::service(68), dhcp::DHCP)
        .register(dhcpv6::Dhcpv6)
        .bind(udp::service(546), dhcpv6::DHCPV6)
        .bind(udp::service(547), dhcpv6::DHCPV6)
        .bind(dhcpv6::relayed(), dhcpv6::DHCPV6)
        .register_stream(tls::Tls::new())
        .bind(tcp::service(443), tls::TLS)
        .register_stream(quic::Quic::new())
        .bind(udp::service(443), quic::QUIC)
        .register_stream(http::Http)
        .bind(tcp::service(80), http::HTTP)
        .register_stream(ssh::Ssh)
        .bind(tcp::service(22), ssh::SSH)
        .register_stream(http2::Http2)
        .register_stream(websocket::WebSocket)
        .register_stream(grpc::Grpc);
    #[cfg(feature = "decrypt")]
    registry.register_stream(http3::Http3);
    registry
}

/// Reads a big-endian number that is known to be there.
fn be16(data: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([data[at], data[at + 1]])
}
