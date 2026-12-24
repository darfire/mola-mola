//! Built-in protocol dissectors, implemented on the traits in `mola-core`.
//!
//! Each module has the protocol's identifier, its fields, its dissector, and
//! shorthands for filters.
//!
//! A node of a graph made from a protocol's type waits only for that protocol's events,
//! and for those of its connections if it has them; anything else does not compile:
//!
//! ```
//! use mola_core::{CONNECTION_START, Tap};
//! use mola_protocols::{ethernet::Ethernet, ipv4::Ipv4, tcp::{self, Tcp}, tls::{self, Tls}};
//!
//! let tap = Tap::new(0u64).graph(|g| {
//!     g.start(Ethernet)
//!         .then(Ipv4)
//!         .then_with(Tcp, |n| n.on(CONNECTION_START, |count, _| *count += 1))
//!         .then_with(Tls::new(), |n| n.on(tls::CLIENT_HELLO, |count, _| *count += 1));
//! });
//! ```
//!
//! ```compile_fail
//! # use mola_core::Tap;
//! # use mola_protocols::{ethernet::Ethernet, ipv4::Ipv4, tcp::Tcp, tls};
//! let tap = Tap::new(0u64).graph(|g| {
//!     g.start(Ethernet)
//!         .then(Ipv4)
//!         .then_with(Tcp, |n| n.on(tls::CLIENT_HELLO, |count, _| *count += 1));
//! });
//! ```
//!
//! ```compile_fail
//! # use mola_core::{CONNECTION_START, Tap};
//! # use mola_protocols::{ethernet::Ethernet, ipv4::Ipv4};
//! let tap = Tap::new(0u64).graph(|g| {
//!     g.start(Ethernet)
//!         .then_with(Ipv4, |n| n.on(CONNECTION_START, |count, _| *count += 1));
//! });
//! ```

#![doc(
    html_logo_url = "https://raw.githubusercontent.com/darfire/mola-mola/main/assets/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/darfire/mola-mola/main/assets/favicon.png"
)]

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

use mola_core::{Graph, NodeMut, ProtocolId, Registry};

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

/// A registry with every built-in protocol.
pub fn registry() -> Registry {
    let mut registry = Registry::new();
    registry
        .register(ethernet::Ethernet)
        .register(vlan::Vlan)
        .register(sll::Sll)
        .register(sll::v2::Sll2)
        .register(loopback::Loopback)
        .register(arp::Arp)
        .register(ipv4::Ipv4)
        .register(ipv6::Ipv6)
        .register(ipv6_ext::Ipv6Options)
        .register(ipv6_ext::Ipv6Routing)
        .register(ipv6_ext::Ipv6Fragment)
        .register(icmp::Icmp)
        .register(icmpv6::Icmpv6)
        .register(tcp::Tcp)
        .register(udp::Udp)
        .register(vxlan::Vxlan)
        .register(dns::Dns)
        .register_stream(dns::Dns)
        .register(dhcp::Dhcp)
        .register(dhcpv6::Dhcpv6)
        .register_stream(tls::Tls::new())
        .register_stream(quic::Quic::new())
        .register_stream(http::Http::new().follow_connect().follow_upgrade())
        .register_stream(ssh::Ssh)
        .register_stream(http2::Http2::new().follow_connect())
        .register_stream(websocket::WebSocket)
        .register_stream(grpc::Grpc);
    #[cfg(feature = "decrypt")]
    registry.register_stream(http3::Http3::new());
    registry
}

/// Reads a big-endian number that is known to be there.
fn be16(data: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([data[at], data[at + 1]])
}
