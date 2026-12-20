//! The keys of QUIC's packets.

use aes::cipher::{BlockCipherEncrypt, KeyInit, KeyIvInit, StreamCipher, StreamCipherSeek};
use aes::{Aes128, Aes256};
use chacha20::ChaCha20;
use hkdf::Hkdf;
use sha2::Sha256;

use super::{LONG, V1, V2};
use crate::keys::Secret;
use crate::tls::cipher::{Cipher, Suite, TAG};

const V1_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const V2_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// The labels that keys are made with.
struct Labels {
    key: &'static str,
    iv: &'static str,
    mask: &'static str,
    update: &'static str,
}

const V1_LABELS: Labels = Labels {
    key: "quic key",
    iv: "quic iv",
    mask: "quic hp",
    update: "quic ku",
};
const V2_LABELS: Labels = Labels {
    key: "quicv2 key",
    iv: "quicv2 iv",
    mask: "quicv2 hp",
    update: "quicv2 ku",
};

fn labels(version: u32) -> &'static Labels {
    match version {
        V2 => &V2_LABELS,
        _ => &V1_LABELS,
    }
}

/// How much of a packet hides its header, and where that starts after it.
const SAMPLE: usize = 16;
const SAMPLE_AT: usize = 4;

/// The bit of a short header that says which keys it goes with, of those that take turns.
const PHASE: u8 = 4;

/// What one side encrypts packets with.
pub(super) struct PacketKeys {
    seal: Seal,
    mask: Mask,
}

/// What protects a packet's content.
struct Seal {
    cipher: Cipher,
    iv: [u8; 12],
}

/// What hides a packet's number, and some of its first byte.
#[allow(clippy::large_enum_variant)] // The keys are boxed as a whole.
enum Mask {
    Aes128(Aes128),
    Aes256(Aes256),
    ChaCha20([u8; 32]),
}

/// A packet whose header is not hidden any more, or that is wholly decrypted.
pub(super) struct Opened {
    pub number: u64,
    packet: Vec<u8>,
    /// Where its content starts.
    from: usize,
}

impl Opened {
    /// Its frames.
    pub fn payload(&self) -> &[u8] {
        &self.packet[self.from..]
    }
}

impl Seal {
    fn new(version: u32, suite: Suite, secret: &Secret) -> Option<Self> {
        let (mut key, mut iv) = ([0; 32], [0; 12]);
        let key = &mut key[..suite.key_len()];
        suite.expand(secret, labels(version).key, key)?;
        suite.expand(secret, labels(version).iv, &mut iv)?;
        let cipher = suite.cipher(key)?;
        Some(Self { cipher, iv })
    }

    /// Decrypts a packet in place. Returns whether it was encrypted with these keys, and not
    /// changed.
    fn open(&self, opened: &mut Opened) -> bool {
        let mut nonce = self.iv;
        for (byte, number) in nonce[4..].iter_mut().zip(opened.number.to_be_bytes()) {
            *byte ^= number;
        }
        let Some(len) = opened.packet.len().checked_sub(TAG) else {
            return false;
        };
        let mut tag = [0; TAG];
        tag.copy_from_slice(&opened.packet[len..]);
        if len < opened.from {
            return false;
        }
        opened.packet.truncate(len);
        let (header, data) = opened.packet.split_at_mut(opened.from);
        self.cipher.open(nonce, header, data, tag)
    }
}

impl Mask {
    fn new(version: u32, suite: Suite, secret: &Secret) -> Option<Self> {
        let mut key = [0; 32];
        let len = suite.key_len();
        suite.expand(secret, labels(version).mask, &mut key[..len])?;
        Some(match suite {
            Suite::Aes128 => Self::Aes128(Aes128::new_from_slice(&key[..len]).ok()?),
            Suite::Aes256 => Self::Aes256(Aes256::new_from_slice(&key).ok()?),
            Suite::ChaCha20 => Self::ChaCha20(key),
        })
    }

    fn bytes(&self, sample: [u8; SAMPLE]) -> [u8; 5] {
        let mut block = sample.into();
        match self {
            Self::Aes128(aes) => aes.encrypt_block(&mut block),
            Self::Aes256(aes) => aes.encrypt_block(&mut block),
            Self::ChaCha20(key) => {
                let [a, b, c, d, nonce @ ..] = sample;
                let mut cipher = ChaCha20::new(&(*key).into(), &nonce.into());
                // The counter is in blocks of 64 bytes. The last one has no place after it.
                let at = u64::from(u32::from_le_bytes([a, b, c, d])) * 64;
                let mut mask = [0; 5];
                let _ = cipher.try_seek(at);
                let _ = cipher.try_apply_keystream(&mut mask);
                return mask;
            }
        }
        [block[0], block[1], block[2], block[3], block[4]]
    }

    /// Finds the number of a packet whose header has `len` bytes without it. `expected` is
    /// the number after the highest so far.
    fn remove(&self, packet: &[u8], len: usize, expected: u64) -> Option<Opened> {
        let sample: [u8; SAMPLE] = *packet.get(len + SAMPLE_AT..)?.first_chunk()?;
        let [first, mask @ ..] = self.bytes(sample);
        let mut packet = packet.to_vec();
        packet[0] ^= first & if packet[0] & LONG != 0 { 0x0f } else { 0x1f };
        let size = usize::from(packet[0] & 3) + 1;
        let mut sent = 0;
        for (byte, mask) in packet[len..len + size].iter_mut().zip(mask) {
            *byte ^= mask;
            sent = sent << 8 | u64::from(*byte);
        }
        Some(Opened {
            number: whole_number(sent, size, expected),
            packet,
            from: len + size,
        })
    }
}

impl PacketKeys {
    /// The client's and the server's keys for the first packets, which anyone can compute
    /// from the identifier that the client made up.
    pub fn initial(version: u32, id: &[u8]) -> Option<[Self; 2]> {
        let salt = match version {
            V1 => V1_SALT,
            V2 => V2_SALT,
            _ => return None,
        };
        let secret = Secret::new(&Hkdf::<Sha256>::extract(Some(&salt), id).0)?;
        let side = |label| {
            let mut own = [0; 32];
            Suite::Aes128.expand(&secret, label, &mut own)?;
            Self::new(version, Suite::Aes128, &Secret::new(&own)?)
        };
        Some([side("client in")?, side("server in")?])
    }

    pub fn new(version: u32, suite: Suite, secret: &Secret) -> Option<Self> {
        Some(Self {
            seal: Seal::new(version, suite, secret)?,
            mask: Mask::new(version, suite, secret)?,
        })
    }

    /// Encrypts a packet, whose header has a number of one byte.
    #[cfg(test)]
    pub fn seal(&self, header: &[u8], payload: &[u8]) -> Vec<u8> {
        use aes_gcm::aead::AeadInOut;
        let mut nonce = self.seal.iv;
        nonce[11] ^= header[header.len() - 1];
        let nonce = nonce.into();
        let mut data = payload.to_vec();
        let bytes = data.as_mut_slice().into();
        let tag = match &self.seal.cipher {
            Cipher::Aes128(aes) => aes.encrypt_inout_detached(&nonce, header, bytes),
            Cipher::Aes256(aes) => aes.encrypt_inout_detached(&nonce, header, bytes),
            Cipher::ChaCha20(c) => c.encrypt_inout_detached(&nonce, header, bytes),
        };
        let mut packet = [header, &data, &tag.unwrap()].concat();
        let at = header.len() - 1;
        let mask = self
            .mask
            .bytes(*packet[at + SAMPLE_AT..].first_chunk().unwrap());
        packet[0] ^= mask[0] & if packet[0] & LONG != 0 { 0x0f } else { 0x1f };
        packet[at] ^= mask[1];
        packet
    }

    /// Decrypts a packet with a header of `len` bytes. `None` if it was not encrypted
    /// with these keys, or was changed. `expected` is the number after the highest so far.
    pub fn open(&self, packet: &[u8], len: usize, expected: u64) -> Option<Opened> {
        let mut opened = self.mask.remove(packet, len, expected)?;
        self.seal.open(&mut opened).then_some(opened)
    }
}

/// What one side encrypts packets with after the handshake. It can change these keys at any
/// time, again and again.
pub(super) struct DataKeys {
    mask: Mask,
    now: Seal,
    /// Those of before, for packets that come late.
    before: Option<Seal>,
    next: Seal,
    /// What the keys after those are made from.
    secret: Secret,
    version: u32,
    suite: Suite,
    phase: u8,
    /// The lowest number with the keys of now.
    first: u64,
}

impl DataKeys {
    pub fn new(version: u32, suite: Suite, secret: &Secret) -> Option<Self> {
        let next = update(version, suite, secret)?;
        Some(Self {
            mask: Mask::new(version, suite, secret)?,
            now: Seal::new(version, suite, secret)?,
            before: None,
            next: Seal::new(version, suite, &next)?,
            secret: next,
            version,
            suite,
            phase: 0,
            first: 0,
        })
    }

    /// The same as [`PacketKeys::open`].
    pub fn open(&mut self, packet: &[u8], len: usize, expected: u64) -> Option<Opened> {
        let mut opened = self.mask.remove(packet, len, expected)?;
        if opened.packet[0] & PHASE == self.phase {
            if !self.now.open(&mut opened) {
                return None;
            }
            self.first = self.first.min(opened.number);
            return Some(opened);
        }
        if opened.number < self.first {
            let before = self.before.as_ref()?;
            return before.open(&mut opened).then_some(opened);
        }
        if !self.next.open(&mut opened) {
            return None;
        }
        let secret = update(self.version, self.suite, &self.secret)?;
        let next = Seal::new(self.version, self.suite, &secret)?;
        let now = std::mem::replace(&mut self.next, next);
        self.before = Some(std::mem::replace(&mut self.now, now));
        self.secret = secret;
        self.phase ^= PHASE;
        self.first = opened.number;
        Some(opened)
    }
}

/// The secret after this one.
fn update(version: u32, suite: Suite, secret: &Secret) -> Option<Secret> {
    let mut next = [0; 48];
    let next = &mut next[..suite.secret_len()];
    suite.expand(secret, labels(version).update, next)?;
    Secret::new(next)
}

/// A packet's number from its last `size` bytes: the one closest to what is expected.
fn whole_number(sent: u64, size: usize, expected: u64) -> u64 {
    let window = 1 << (8 * size);
    let number = expected & !(window - 1) | sent;
    if number + window / 2 <= expected && number < (1 << 62) - window {
        number + window
    } else if number > expected + window / 2 && number >= window {
        number - window
    } else {
        number
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// From the examples of RFC 9000.
    #[test]
    fn numbers() {
        assert_eq!(whole_number(0x9b32, 2, 0xa82f_30eb), 0xa82f_9b32);
        assert_eq!(whole_number(0, 1, 0), 0);
        assert_eq!(whole_number(0xff, 1, 0x100), 0xff);
        assert_eq!(whole_number(1, 1, 0xff), 0x101);
    }

    /// From the examples of RFC 9001 and 9369: the keys that hide headers, seen through
    /// what they make of nothing.
    #[test]
    fn first_keys() {
        let id = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let v1 = [
            (
                0xfa04_4b2f_42a3_fd3b_46fb_255c,
                0x9f50_449e_04a0_e810_283a_1e99_33ad_edd2,
            ),
            (
                0x0ac1_493c_a190_5853_b0bb_a03e,
                0xc206_b8d9_b9f0_f376_4443_0b49_0eea_a314,
            ),
        ];
        let v2 = [
            (
                0x91f7_3e23_51d8_fa91_660e_909f,
                0x45b9_5e15_235d_6f45_a6b1_9cbc_b029_4ba9,
            ),
            (
                0xdd13_c276_499c_0249_d331_0652,
                0xedf6_d05c_8312_1201_b436_e168_7759_3c3a,
            ),
        ];
        for (version, sides) in [(V1, v1), (V2, v2)] {
            let keys = PacketKeys::initial(version, &id).unwrap();
            for (keys, (iv, mask)) in keys.iter().zip(sides) {
                let (iv, mask): (u128, u128) = (iv, mask);
                assert_eq!(keys.seal.iv, iv.to_be_bytes()[4..]);
                let mut theirs = [0; 16].into();
                let expected = Aes128::new_from_slice(&mask.to_be_bytes()).unwrap();
                expected.encrypt_block(&mut theirs);
                assert_eq!(keys.mask.bytes([0; 16]), theirs[..5]);
            }
        }
        assert!(PacketKeys::initial(7, &id).is_none());
    }

    /// The example with ChaCha20 in RFC 9001.
    #[test]
    fn chacha20() {
        let secret = [
            0x9a, 0xc3, 0x12, 0xa7, 0xf8, 0x77, 0x46, 0x8e, 0xbe, 0x69, 0x42, 0x27, 0x48, 0xad,
            0x00, 0xa1, 0x54, 0x43, 0xf1, 0x82, 0x03, 0xa0, 0x7d, 0x60, 0x60, 0xf6, 0x88, 0xf3,
            0x0f, 0x21, 0x63, 0x2b,
        ];
        let packet = [
            0x4c, 0xfe, 0x41, 0x89, 0x65, 0x5e, 0x5c, 0xd5, 0x5c, 0x41, 0xf6, 0x90, 0x80, 0x57,
            0x5d, 0x79, 0x99, 0xc2, 0x5a, 0x5b, 0xfb,
        ];
        let secret = Secret::new(&secret).unwrap();
        let mut keys = DataKeys::new(V1, Suite::ChaCha20, &secret).unwrap();
        let opened = keys.open(&packet, 1, 654_360_564).unwrap();
        assert_eq!((opened.number, opened.payload()), (654_360_564, &[1][..]));
    }

    /// Keys change while packets of before and after overtake each other.
    #[test]
    fn updates() {
        for suite in [Suite::Aes128, Suite::Aes256, Suite::ChaCha20] {
            for version in [V1, V2] {
                let secret = Secret::new(&[7; 48][..suite.secret_len()]).unwrap();
                let original = secret;
                let mut keys = DataKeys::new(version, suite, &secret).unwrap();
                let first = PacketKeys::new(version, suite, &secret).unwrap();
                let secret = update(version, suite, &secret).unwrap();
                let mut second = PacketKeys::new(version, suite, &secret).unwrap();
                let secret = update(version, suite, &secret).unwrap();
                let mut third = PacketKeys::new(version, suite, &secret).unwrap();
                // This one stays.
                second.mask = Mask::new(version, suite, &original).unwrap();
                third.mask = Mask::new(version, suite, &original).unwrap();
                let mut next = 0;
                for (number, with) in [(0, 0), (3, 1), (1, 0), (2, 1), (9, 2), (4, 1), (8, 2)] {
                    let phase = if with == 1 { PHASE } else { 0 };
                    let by = [&first, &second, &third][with];
                    let packet = by.seal(&[0x40 | phase, 5, number], &[number; 30]);
                    let opened = keys.open(&packet, 2, next).unwrap();
                    assert_eq!(opened.number, u64::from(number));
                    assert_eq!(opened.payload(), [number; 30]);
                    next = next.max(opened.number + 1);
                    for byte in 0..packet.len() {
                        let mut damaged = packet.clone();
                        damaged[byte] ^= 1;
                        assert!(keys.open(&damaged, 2, next).is_none());
                    }
                }
            }
        }
    }
}
