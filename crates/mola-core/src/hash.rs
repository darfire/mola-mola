use std::collections::HashMap;
use std::hash::{BuildHasher, BuildHasherDefault, Hasher};

/// A map for small keys that come from configuration, not from traffic. Its
/// hash is fast but easy to attack, so never insert keys that a packet chose.
pub(crate) type FastMap<K, V> = HashMap<K, V, BuildHasherDefault<FastHasher>>;

#[derive(Default)]
pub(crate) struct FastHasher(u64);

impl Hasher for FastHasher {
    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.write_u64((*byte).into());
        }
    }

    fn write_u8(&mut self, number: u8) {
        self.write_u64(number.into());
    }

    fn write_u16(&mut self, number: u16) {
        self.write_u64(number.into());
    }

    fn write_u64(&mut self, number: u64) {
        // An odd constant with well-spread bits: 2^64 divided by the golden ratio.
        self.0 = (self.0.rotate_left(5) ^ number).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }

    fn write_usize(&mut self, number: usize) {
        self.write_u64(number as u64);
    }

    fn finish(&self) -> u64 {
        // Multiplying mixes upwards, and the map also looks at the lowest bits.
        self.0 ^ self.0 >> 32
    }
}

/// A fast hash for keys that traffic chooses, such as flow and connection keys,
/// mixing 8 bytes at a time into a seeded state. Keys spread as evenly as with a
/// strong hash, but someone who knew the seed could craft keys that collide;
/// seeds are random unless a user fixes one.
#[derive(Clone)]
pub(crate) struct SeededHasher(u64);

/// An odd constant with well-spread bits: 2^64 divided by the golden ratio.
const MIX: u64 = 0x9e37_79b9_7f4a_7c15;

impl SeededHasher {
    pub(crate) fn new(seed: u64) -> Self {
        Self(seed ^ MIX)
    }

    pub(crate) fn mix(&mut self, word: u64) {
        self.0 = (self.0.rotate_left(23) ^ word).wrapping_mul(MIX);
    }

    /// Writes a field's bytes, or a marker for a field the packet lacks.
    pub(crate) fn write_part(&mut self, bytes: Option<&[u8]>) {
        match bytes {
            Some(bytes) => self.write(bytes),
            None => self.mix(u64::MAX),
        }
    }
}

impl Hasher for SeededHasher {
    fn write(&mut self, bytes: &[u8]) {
        let mut chunks = bytes.chunks_exact(8);
        for chunk in &mut chunks {
            self.mix(u64::from_le_bytes(chunk.try_into().expect("eight bytes")));
        }
        let rest = chunks.remainder();
        // Shifts, not a copy, so that no library call is made.
        let last = rest
            .iter()
            .enumerate()
            .fold(0, |word, (i, byte)| word | u64::from(*byte) << (8 * i));
        // The length keeps "ab" and "ab\0" apart.
        self.mix(last ^ (rest.len() as u64) << 56);
    }

    fn write_u64(&mut self, number: u64) {
        self.mix(number);
    }

    fn write_usize(&mut self, number: usize) {
        self.mix(number as u64);
    }

    fn write_u8(&mut self, number: u8) {
        self.mix(number.into());
    }

    fn finish(&self) -> u64 {
        // Spreads every bit of the state over the result, as MurmurHash3 does.
        let mut x = self.0;
        x ^= x >> 33;
        x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
        x ^= x >> 33;
        x = x.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
        x ^ x >> 33
    }
}

/// Makes [`SeededHasher`]s with one random seed, for maps whose keys traffic
/// chooses.
#[derive(Clone)]
pub(crate) struct Seeded(u64);

impl Seeded {
    pub(crate) fn random() -> Self {
        Self(std::hash::RandomState::new().hash_one(0x6d6f_6c61_u64))
    }
}

impl BuildHasher for Seeded {
    type Hasher = SeededHasher;

    fn build_hasher(&self) -> SeededHasher {
        SeededHasher::new(self.0)
    }
}
