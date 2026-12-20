//! The checksum that IPv4, TCP, UDP and ICMP share, from RFC 1071.
//!
//! What cannot be checked is never called wrong.

use std::net::IpAddr;
use std::ops::Range;

use mola_core::{Checksums, DissectError, EventId, LayerContext, Value};

use crate::{be16, ipv4, ipv6};

/// What checking a checksum told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Good,
    Bad,
    /// Not all that it covers is there, or it was never filled in.
    Unknown,
}

/// Whether anybody wants to know.
fn matters(event: EventId, context: &LayerContext<'_, '_>) -> bool {
    context.verifies_checksums() || context.wants(event)
}

/// Reports a wrong checksum, which is an error if the application says so.
#[cold]
fn wrong(
    event: EventId,
    field: Range<usize>,
    context: &mut LayerContext<'_, '_>,
) -> Result<(), DissectError> {
    context.event(event, field);
    match context.verifies_checksums() {
        true => Err(DissectError::BadChecksum),
        false => Ok(()),
    }
}

/// Reports the event if the checksum of an IPv4 header is wrong.
pub(crate) fn check_header(
    event: EventId,
    header: &[u8],
    context: &mut LayerContext<'_, '_>,
) -> Result<(), DissectError> {
    const FIELD: Range<usize> = 10..12;
    if !matters(event, context) || is_right(words(header)) {
        return Ok(());
    }
    // Some systems leave it to the network card, with nothing in its place.
    if be16(header, FIELD.start) == 0 && context.checksums() != Checksums::Final {
        return Ok(());
    }
    wrong(event, FIELD, context)
}

/// Reports the event if the checksum of an ICMP message, which covers nothing else, is
/// wrong.
pub(crate) fn check_message(
    event: EventId,
    message: &[u8],
    context: &mut LayerContext<'_, '_>,
) -> Result<(), DissectError> {
    if matters(event, context) && context.is_verifiable() && !is_right(words(message)) {
        return wrong(event, 2..4, context);
    }
    Ok(())
}

/// Reports the event if a checksum that also covers the IP addresses is wrong. `at` is
/// where in the message it is, and `protocol` is the message's IP protocol number.
pub(crate) fn check_transport(
    event: EventId,
    message: &[u8],
    at: usize,
    protocol: u8,
    context: &mut LayerContext<'_, '_>,
) -> Result<(), DissectError> {
    if matters(event, context) && verify_transport(message, at, protocol, context) == Verdict::Bad {
        return wrong(event, at..at + 2, context);
    }
    Ok(())
}

fn verify_transport(
    message: &[u8],
    at: usize,
    protocol: u8,
    context: &LayerContext<'_, '_>,
) -> Verdict {
    if !context.is_verifiable() || context.checksums() == Checksums::Unfinished {
        return Verdict::Unknown;
    }
    // The packet that this is in, and whether it is in a tunnel.
    let sources = |id| id == ipv4::SRC || id == ipv6::SRC;
    let keys = context.keys();
    let mut packets = keys.iter().rev().filter(|key| sources(key.id()));
    let Some(source) = packets.next() else {
        return Verdict::Unknown;
    };
    if context.checksums() == Checksums::Verified && packets.next().is_none() {
        return Verdict::Good;
    }
    let destination = match source.id() == ipv4::SRC {
        true => keys.get(ipv4::DST),
        false => keys.get(ipv6::DST),
    };
    let (Some(source), Some(destination)) = (address(&source.value()), destination) else {
        return Verdict::Unknown;
    };
    let Some(destination) = address(&destination) else {
        return Verdict::Unknown;
    };
    let addresses = source + destination + u64::from(protocol);
    let covered = addresses + message.len() as u64;
    if is_right(covered + words(message)) {
        return Verdict::Good;
    }
    // A sender that leaves the rest to its network card puts the sum of what is not in
    // the message there. Some leave out the length, as the card may split the message.
    let found = u64::from(be16(message, at)) % 0xffff;
    let unfinished = found == covered % 0xffff || found == addresses % 0xffff;
    if unfinished && context.checksums() == Checksums::Unknown {
        return Verdict::Unknown;
    }
    Verdict::Bad
}

/// What an address adds to a checksum.
fn address(value: &Value<'_>) -> Option<u64> {
    match value {
        Value::Ip(IpAddr::V4(address)) => Some(words(&address.octets())),
        Value::Ip(IpAddr::V6(address)) => Some(words(&address.octets())),
        _ => None,
    }
}

/// Whether a sum is what it has to be with the checksum included. Only zeros add up to zero,
/// and their checksum is not zero.
fn is_right(sum: u64) -> bool {
    sum != 0 && sum % 0xffff == 0
}

/// Adds up 32-bit words, which gives the same as 16-bit ones once divided by 0xffff. An odd
/// end counts as if zeros followed. Cannot overflow with less than 16 GB.
fn words(bytes: &[u8]) -> u64 {
    let mut chunks = bytes.chunks_exact(4);
    let total: u64 = chunks
        .by_ref()
        .map(|c| u64::from(u32::from_be_bytes([c[0], c[1], c[2], c[3]])))
        .sum();
    let mut last = [0; 4];
    let rest = chunks.remainder();
    last[..rest.len()].copy_from_slice(rest);
    total + u64::from(u32::from_be_bytes(last))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sum(bytes: &[u8]) -> u64 {
        words(bytes) % 0xffff
    }

    #[test]
    fn sums_are_as_in_the_standard() {
        // The example of RFC 1071, section 3.
        let bytes = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(sum(&bytes), 0xddf2);
        // Every length gives the same as adding 16 bits at a time.
        let data: Vec<u8> = (0..99u8).map(|n| n.wrapping_mul(151) ^ 0x5a).collect();
        for len in 0..data.len() {
            let slow = data[..len].chunks(2).fold(0u64, |total, pair| {
                let low = pair.get(1).copied().unwrap_or(0);
                total + u64::from(u16::from_be_bytes([pair[0], low]))
            });
            assert_eq!(sum(&data[..len]), slow % 0xffff, "{len}");
        }
    }
}
