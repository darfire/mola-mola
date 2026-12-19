//! What IPv4 and IPv6 have in common.

use std::net::IpAddr;
use std::ops::Range;

use mola_core::{Filter, LayerContext, Next, ProtocolId, Selector};

use crate::{ipv4, ipv6};

/// Names the numbering of protocols carried over IP, whatever its version.
const IP: ProtocolId = ProtocolId::new("ip");

/// Matches packets from or to an address. In a tunnel, any of the nested
/// packets will do.
pub fn address(address: IpAddr) -> Filter {
    let (src, dst) = match address {
        IpAddr::V4(_) => (ipv4::SRC, ipv4::DST),
        IpAddr::V6(_) => (ipv6::SRC, ipv6::DST),
    };
    Filter::Any(vec![
        Filter::Field(src, address.into()),
        Filter::Field(dst, address.into()),
    ])
}

/// Selects a payload by its IP protocol number, such as 6 for TCP.
pub fn protocol(number: u8) -> Selector {
    Selector::Protocol(IP, number.into())
}

/// Passes on a payload, given its protocol and where it belongs in the original
/// packet.
pub(crate) fn payload(
    number: u8,
    fragment_offset: u16,
    range: Range<usize>,
    context: &mut LayerContext<'_, '_>,
) -> Next {
    if fragment_offset != 0 {
        return Next::Fragment(range);
    }
    // A first fragment has the next header, so that much can be analyzed.
    context.select(protocol(number));
    Next::Payload(range)
}
