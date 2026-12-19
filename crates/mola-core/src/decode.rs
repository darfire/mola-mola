//! Decoders for common field encodings, for use with
//! [`FieldId`](crate::FieldId).
//!
//! If the bytes do not fit the encoding, they are returned as they are, as
//! [`Value::Bytes`].

use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::Range;

use crate::Value;

/// Turns the bytes of a field into its value.
///
/// Receives the whole layer and where the field is in it, so that a value can
/// depend on bytes elsewhere, like a compressed DNS name. The range always lies
/// within the layer, but may be shorter than the dissector intended, so a
/// decoder must not panic on an unexpected length.
pub type Decoder = for<'a> fn(&'a [u8], Range<usize>) -> Value<'a>;

/// A big-endian unsigned number of one to eight bytes.
pub fn unsigned(layer: &[u8], range: Range<usize>) -> Value<'_> {
    let bytes = &layer[range];
    if !(1..=8).contains(&bytes.len()) {
        return bytes.into();
    }
    let number = bytes
        .iter()
        .fold(0, |number, byte| number << 8 | u64::from(*byte));
    number.into()
}

/// `WIDTH` bits of a big-endian number of up to eight bytes, after skipping the
/// lowest `SHIFT` bits.
pub fn bits<const SHIFT: u32, const WIDTH: u32>(layer: &[u8], range: Range<usize>) -> Value<'_> {
    const { assert!(WIDTH > 0 && SHIFT + WIDTH <= 64) };
    match unsigned(layer, range) {
        Value::Unsigned(number) => (number >> SHIFT & u64::MAX >> (64 - WIDTH)).into(),
        other => other,
    }
}

/// Like [`bits`], multiplied by `UNIT`, for lengths that are not in bytes.
pub fn scaled<const SHIFT: u32, const WIDTH: u32, const UNIT: u64>(
    layer: &[u8],
    range: Range<usize>,
) -> Value<'_> {
    match bits::<SHIFT, WIDTH>(layer, range) {
        Value::Unsigned(number) => number.saturating_mul(UNIT).into(),
        other => other,
    }
}

/// One bit of a big-endian number of up to eight bytes, counted from the lowest.
pub fn flag<const BIT: u32>(layer: &[u8], range: Range<usize>) -> Value<'_> {
    match bits::<BIT, 1>(layer, range) {
        Value::Unsigned(bit) => (bit == 1).into(),
        other => other,
    }
}

/// Raw bytes.
pub fn bytes(layer: &[u8], range: Range<usize>) -> Value<'_> {
    layer[range].into()
}

/// UTF-8 text. Invalid sequences are replaced, which takes a copy.
pub fn text(layer: &[u8], range: Range<usize>) -> Value<'_> {
    String::from_utf8_lossy(&layer[range]).into()
}

/// An IPv4 or IPv6 address, depending on the length.
pub fn ip(layer: &[u8], range: Range<usize>) -> Value<'_> {
    let bytes = &layer[range];
    if let Ok(v4) = <[u8; 4]>::try_from(bytes) {
        Value::Ip(Ipv4Addr::from(v4).into())
    } else if let Ok(v6) = <[u8; 16]>::try_from(bytes) {
        Value::Ip(Ipv6Addr::from(v6).into())
    } else {
        bytes.into()
    }
}

/// A 48-bit hardware address.
pub fn mac(layer: &[u8], range: Range<usize>) -> Value<'_> {
    let bytes = &layer[range];
    <[u8; 6]>::try_from(bytes).map_or(bytes.into(), Value::Mac)
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;

    #[test]
    fn decodes_each_encoding() {
        assert_eq!(unsigned(&[9, 1, 2, 9], 1..3), 0x0102u16.into());
        assert_eq!(unsigned(&[0xff; 8], 0..8), u64::MAX.into());
        assert_eq!(bits::<4, 8>(&[0xab, 0xcd], 0..2), 0xbcu8.into());
        assert_eq!(bits::<0, 64>(&[0xff; 8], 0..8), u64::MAX.into());
        assert_eq!(scaled::<4, 4, 4>(&[0x5f], 0..1), 20u8.into());
        assert_eq!(flag::<15>(&[0x80, 0], 0..2), true.into());
        assert_eq!(flag::<14>(&[0x80, 0], 0..2), false.into());
        assert_eq!(bytes(b"abcd", 1..3), b"bc"[..].into());
        assert_eq!(text(b"abcd", 1..3), "bc".into());
        assert_eq!(ip(&[10, 0, 0, 1], 0..4), IpAddr::from([10, 0, 0, 1]).into());
        assert_eq!(ip(&[0; 16], 0..16), IpAddr::from([0u8; 16]).into());
        assert_eq!(mac(&[1; 6], 0..6), [1; 6].into());
    }

    #[test]
    fn unexpected_lengths_give_bytes() {
        let decoders: [Decoder; 5] = [unsigned, bits::<0, 1>, flag::<0>, ip, mac];
        for decode in decoders {
            for len in [0, 9] {
                assert_eq!(decode(&[7; 9], 0..len), [7; 9][..len].into());
            }
        }
    }
}
