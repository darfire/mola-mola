//! What IPv4 and IPv6 have in common.

use std::net::IpAddr;
use std::ops::Range;

use mola_core::{Fragment, FragmentKey, LayerContext, Next, ProtocolId, Selector, Test};

use crate::{ipv4, ipv6};

/// Names the numbering of protocols carried over IP, whatever its version.
pub(crate) const IP: ProtocolId = ProtocolId::new("ip");

/// For an IPv4 or IPv6 node of a [`Graph`](mola_core::Graph), whichever the
/// address is: from or to it.
pub fn address(address: IpAddr) -> Test {
    let (src, dst) = match address {
        IpAddr::V4(_) => (ipv4::SRC, ipv4::DST),
        IpAddr::V6(_) => (ipv6::SRC, ipv6::DST),
    };
    Test::Any(vec![
        Test::Is(src, address.into()),
        Test::Is(dst, address.into()),
    ])
}

/// Selects a payload by its IP protocol number, such as 6 for TCP.
pub const fn protocol(number: u8) -> Selector {
    Selector::Protocol(IP, number as u64)
}

/// The protocols that IP's protocol numbers name, for IPv4, IPv6 and its extensions.
pub(crate) const NEXT: &[(Selector, mola_core::ProtocolId)] = &[
    (protocol(6), crate::tcp::TCP),
    (protocol(17), crate::udp::UDP),
    (protocol(1), crate::icmp::ICMP),
    (protocol(58), crate::icmpv6::ICMPV6),
    (protocol(4), crate::ipv4::IPV4),
    (protocol(41), crate::ipv6::IPV6),
    (protocol(0), crate::ipv6_ext::IPV6_OPTIONS),
    (protocol(60), crate::ipv6_ext::IPV6_OPTIONS),
    (protocol(43), crate::ipv6_ext::IPV6_ROUTING),
    (protocol(44), crate::ipv6_ext::IPV6_FRAGMENT),
];

/// Where a fragment belongs in the payload it was split from.
pub(crate) struct Piece {
    /// `None` if it cannot be put back.
    pub key: Option<FragmentKey>,
    /// In bytes.
    pub offset: usize,
    pub more: bool,
}

/// Passes on a payload, given its protocol and, if it is a fragment, where it
/// belongs.
pub(crate) fn payload(
    number: u8,
    piece: Option<Piece>,
    range: Range<usize>,
    context: &mut LayerContext<'_, '_>,
) -> Next {
    // Also for fragments: it applies to the payload once put together.
    context.select(protocol(number));
    match piece {
        None => Next::Payload(range),
        Some(Piece { key, offset, more }) => {
            context.fragment(Fragment { key, offset, more }, range)
        }
    }
}
