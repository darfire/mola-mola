use std::fmt;
use std::hash::{Hash, Hasher};

use crate::decode::Decoder;

/// A protocol's identity, made from its stable, lowercase name, such as `tcp`.
///
/// The name is turned into a number at compile time, and only the numbers are
/// compared.
#[derive(Clone, Copy)]
pub struct ProtocolId {
    number: u64,
    name: &'static str,
}

impl ProtocolId {
    /// Creates an identifier. Two identifiers with the same name are equal.
    pub const fn new(name: &'static str) -> Self {
        Self {
            number: hash(HASH_SEED, name),
            name,
        }
    }

    /// The protocol's name.
    pub const fn name(self) -> &'static str {
        self.name
    }
}

/// A field's identity within its protocol, and how to decode it.
///
/// Protocols define theirs as constants:
///
/// ```
/// use mola_core::{FieldId, ProtocolId, decode};
///
/// pub const UDP: ProtocolId = ProtocolId::new("udp");
/// pub const SRC_PORT: FieldId = FieldId::key(UDP, "src_port", decode::unsigned);
/// pub const DST_PORT: FieldId = FieldId::key(UDP, "dst_port", decode::unsigned);
/// pub const LENGTH: FieldId = FieldId::new(UDP, "length", decode::unsigned);
/// ```
///
/// As with [`ProtocolId`], only numbers are compared.
#[derive(Clone, Copy)]
pub struct FieldId {
    number: u64,
    name: &'static str,
    decode: Decoder,
    key: bool,
}

impl FieldId {
    /// Creates an identifier. Two are equal if their protocols and names are.
    pub const fn new(protocol: ProtocolId, name: &'static str, decode: Decoder) -> Self {
        Self {
            number: hash(protocol.number, name),
            name,
            decode,
            key: false,
        }
    }

    /// Like [`new`](Self::new), for a field that tells traffic apart, such as an
    /// address or a port. [`Depth`](crate::Depth) rules can use it, so the
    /// dissector must report it with [`LayerContext::key`](crate::LayerContext::key).
    pub const fn key(protocol: ProtocolId, name: &'static str, decode: Decoder) -> Self {
        Self {
            key: true,
            ..Self::new(protocol, name, decode)
        }
    }

    /// The field's name, without its protocol.
    pub const fn name(self) -> &'static str {
        self.name
    }

    /// How the field's bytes become its value.
    pub const fn decoder(self) -> Decoder {
        self.decode
    }

    /// Whether this was made with [`key`](Self::key).
    pub const fn is_key(self) -> bool {
        self.key
    }
}

macro_rules! compare_by_number {
    ($($id:ty)*) => {$(
        impl PartialEq for $id {
            fn eq(&self, other: &Self) -> bool {
                self.number == other.number
            }
        }

        impl Eq for $id {}

        impl Hash for $id {
            fn hash<H: Hasher>(&self, state: &mut H) {
                state.write_u64(self.number);
            }
        }

        impl fmt::Display for $id {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.name)
            }
        }

        impl fmt::Debug for $id {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.name)
            }
        }
    )*};
}

compare_by_number!(ProtocolId FieldId);

const HASH_SEED: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a, which is simple enough to run at compile time.
const fn hash(seed: u64, name: &str) -> u64 {
    let bytes = name.as_bytes();
    let mut hash = seed;
    let mut i = 0;
    while i < bytes.len() {
        hash = (hash ^ bytes[i] as u64).wrapping_mul(0x0100_0000_01b3);
        i += 1;
    }
    // Separates a protocol's name from a field's.
    (hash ^ 0xff).wrapping_mul(0x0100_0000_01b3)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::{bytes, unsigned};

    #[test]
    fn identity_is_protocol_and_name() {
        const UDP: ProtocolId = ProtocolId::new("udp");
        const TCP: ProtocolId = ProtocolId::new("tcp");
        assert_ne!(UDP, TCP);
        let port = FieldId::new(UDP, "port", unsigned);
        assert_eq!(port, FieldId::key(UDP, "port", bytes));
        assert_ne!(port, FieldId::new(TCP, "port", unsigned));
        assert_ne!(
            FieldId::new(ProtocolId::new("ab"), "c", bytes),
            FieldId::new(ProtocolId::new("a"), "bc", bytes)
        );
    }
}
