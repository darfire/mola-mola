//! What IPv4 and IPv6 have in common.

use std::net::IpAddr;
use std::ops::Range;

use mola_core::{Filter, Fragment, FragmentKey, LayerContext, Next, ProtocolId, Selector};

use crate::{ipv4, ipv6};

/// Names the numbering of protocols carried over IP, whatever its version.
pub(crate) const IP: ProtocolId = ProtocolId::new("ip");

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
