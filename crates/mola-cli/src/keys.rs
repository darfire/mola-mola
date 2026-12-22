//! How the CLI spreads traffic over workers.

/// Spreads traffic over workers by addresses, ports and protocol, the same in both
/// directions, from the first layer with ports.
///
/// Stacks of Ethernet, with a VLAN tag or not, IPv4 or IPv6, then TCP or UDP are read
/// at fixed offsets; so are raw IP and Linux cooked captures. ICMP and other protocols
/// without ports go by their addresses. A walked key comes last, for everything else.
pub(crate) fn distribution_keys() -> Vec<mola_core::DistributionKey> {
    use mola_core::DistributionKey;
    use mola_protocols::sll::{self, v2::SLL2};
    use mola_protocols::{ethernet, icmp, icmpv6, ipv4, ipv6, tcp, udp, vlan};
    let mut keys = Vec::new();
    let ethernet = DistributionKey::stack()
        .start(ethernet::ETHERNET)
        .unkeyed()
        .maybe(vlan::VLAN)
        .unkeyed();
    let links = [
        Some(ethernet),
        None,
        Some(DistributionKey::stack().start(sll::SLL).unkeyed()),
        Some(DistributionKey::stack().start(SLL2).unkeyed()),
    ];
    for link in links {
        for ip in [ipv4::IPV4, ipv6::IPV6] {
            let base = match &link {
                Some(link) => link.clone().then(ip),
                None => DistributionKey::stack().start(ip),
            };
            keys.push(base.clone().then(tcp::TCP).into());
            keys.push(base.clone().then(udp::UDP).into());
            keys.push(base.into());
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
