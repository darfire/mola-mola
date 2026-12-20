//! Protocol Buffers, with the definitions of their messages or without.
//!
//! Without them, [`Fields`] finds a message's numbered fields, but neither names nor exact
//! types. With them, a [`Schema`] knows those too.

mod schema;

pub use schema::{Definition, Item, Items, Message, Method, Schema, Typed};

/// The fields of a message, in order. Ends early if the rest is malformed, see
/// [`rest`](Self::rest).
///
/// ```
/// use mola_protocols::protobuf::{Fields, Value};
///
/// let mut fields = Fields::new(b"\x08\x96\x01\x12\x02hi");
/// assert_eq!(fields.next(), Some((1, Value::Varint(150))));
/// assert_eq!(fields.next(), Some((2, Value::Bytes(b"hi"))));
/// assert_eq!((fields.next(), fields.rest()), (None, &b""[..]));
/// ```
#[derive(Debug, Clone)]
pub struct Fields<'a> {
    data: &'a [u8],
}

/// What a field has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value<'a> {
    /// An integer, a flag or one of several choices. Signed types have their own ways
    /// to be in here.
    Varint(u64),
    /// Eight bytes: an integer or an `f64`, see [`f64::from_bits`].
    Fixed64(u64),
    /// Text, bytes, another message, or several numbers.
    Bytes(&'a [u8]),
    /// Four bytes: an integer or an `f32`, see [`f32::from_bits`].
    Fixed32(u32),
}

impl<'a> Fields<'a> {
    /// Reads this message.
    pub fn new(message: &'a [u8]) -> Self {
        Self { data: message }
    }

    /// What was not read yet. Not empty at the end if the message is malformed, or if this
    /// is not one.
    pub fn rest(&self) -> &'a [u8] {
        self.data
    }
}

impl<'a> Iterator for Fields<'a> {
    type Item = (u32, Value<'a>);

    fn next(&mut self) -> Option<Self::Item> {
        let mut rest = self.data;
        let key = varint(&mut rest)?;
        let number = u32::try_from(key >> 3)
            .ok()
            .filter(|n| (1..1 << 29).contains(n))?;
        let value = match key & 7 {
            0 => Value::Varint(varint(&mut rest)?),
            1 => Value::Fixed64(u64::from_le_bytes(array(&mut rest)?)),
            2 => {
                let len = usize::try_from(varint(&mut rest)?).ok()?;
                let (bytes, after) = rest.split_at_checked(len)?;
                rest = after;
                Value::Bytes(bytes)
            }
            5 => Value::Fixed32(u32::from_le_bytes(array(&mut rest)?)),
            // Groups are long gone.
            _ => return None,
        };
        self.data = rest;
        Some((number, value))
    }
}

fn array<const N: usize>(data: &mut &[u8]) -> Option<[u8; N]> {
    let (array, rest) = data.split_first_chunk()?;
    *data = rest;
    Some(*array)
}

/// Seven bits in each byte, the lowest first.
fn varint(data: &mut &[u8]) -> Option<u64> {
    let mut number = 0;
    for i in 0..10 {
        let [byte] = array(data)?;
        number |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            // The tenth has room for one bit.
            return (i < 9 || byte < 2).then_some(number);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind() {
        let message = b"\x09\x01\0\0\0\0\0\0\0\x15\x02\0\0\0\x1a\0\x20\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01";
        let found: Vec<_> = Fields::new(message).collect();
        let expected = [
            (1, Value::Fixed64(1)),
            (2, Value::Fixed32(2)),
            (3, Value::Bytes(b"")),
            (4, Value::Varint(u64::MAX)),
        ];
        assert_eq!(found, expected);
    }

    #[test]
    fn malformed_messages_end_early() {
        for message in [
            &b"\x08"[..],
            b"\x00\x01",
            b"\x0b",
            b"\x12\x05abc",
            b"\x0d\x01",
            b"\x08\xff\xff\xff\xff\xff\xff\xff\xff\xff\x02",
            b"\x12\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01",
        ] {
            let mut fields = Fields::new(message);
            assert_eq!((fields.next(), fields.rest()), (None, message));
        }
    }
}
