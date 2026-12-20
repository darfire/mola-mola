//! The keys of QUIC's packets.

use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use hkdf::Hkdf;
use sha2::Sha256;

use super::{V1, V2};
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

/// How much of a packet hides its header, and where that starts after it.
const SAMPLE: usize = 16;
const SAMPLE_AT: usize = 4;

/// What one side encrypts packets with.
pub(super) struct PacketKeys {
    cipher: Cipher,
    iv: [u8; 12],
    /// Hides the header.
    mask: Aes128,
}

/// A packet that was decrypted.
pub(super) struct Opened {
    pub number: u64,
    /// Its frames.
    pub payload: Vec<u8>,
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
            Self::new(version, &Secret::new(&own)?)
        };
        Some([side("client in")?, side("server in")?])
    }

    fn new(version: u32, secret: &Secret) -> Option<Self> {
        let [key_label, iv_label, mask_label] = match version {
            V2 => ["quicv2 key", "quicv2 iv", "quicv2 hp"],
            _ => ["quic key", "quic iv", "quic hp"],
        };
        let suite = Suite::Aes128;
        let (mut key, mut iv, mut mask) = ([0; 16], [0; 12], [0; 16]);
        suite.expand(secret, key_label, &mut key)?;
        suite.expand(secret, iv_label, &mut iv)?;
        suite.expand(secret, mask_label, &mut mask)?;
        Some(Self {
            cipher: suite.cipher(&key)?,
            iv,
            mask: Aes128::new_from_slice(&mask).ok()?,
        })
    }

    /// Encrypts a packet, whose header has a number of one byte.
    #[cfg(test)]
    pub fn seal(&self, header: &[u8], payload: &[u8]) -> Vec<u8> {
        use aes_gcm::aead::AeadInOut;
        let mut nonce = self.iv;
        nonce[11] ^= header[header.len() - 1];
        let Cipher::Aes128(aes) = &self.cipher else {
            unreachable!();
        };
        let mut data = payload.to_vec();
        let tag = aes.encrypt_inout_detached(&nonce.into(), header, data.as_mut_slice().into());
        let mut packet = [header, &data, &tag.unwrap()].concat();
        let at = header.len() - 1;
        let sample: [u8; SAMPLE] = *packet[at + SAMPLE_AT..].first_chunk().unwrap();
        let mut mask = sample.into();
        self.mask.encrypt_block(&mut mask);
        packet[0] ^= mask[0] & 0x0f;
        packet[at] ^= mask[1];
        packet
    }

    /// Decrypts a packet with a long header of `len` bytes. `None` if it was not encrypted
    /// with these keys, or was changed. `expected` is the number after the highest so far.
    pub fn open(&self, packet: &[u8], len: usize, expected: u64) -> Option<Opened> {
        let sample: [u8; SAMPLE] = *packet.get(len + SAMPLE_AT..)?.first_chunk()?;
        let mut mask = sample.into();
        self.mask.encrypt_block(&mut mask);
        // The last bits of the first byte, and the packet's number, whose length they say.
        let first = packet[0] ^ mask[0] & 0x0f;
        let size = usize::from(first & 3) + 1;
        let mut header = packet[..len + size].to_vec();
        header[0] = first;
        for (byte, mask) in header[len..].iter_mut().zip(&mask[1..]) {
            *byte ^= mask;
        }
        let sent = header[len..].iter();
        let sent = sent.fold(0, |number, byte| number << 8 | u64::from(*byte));
        let number = whole_number(sent, size, expected);
        let mut nonce = self.iv;
        for (byte, number) in nonce[4..].iter_mut().zip(number.to_be_bytes()) {
            *byte ^= number;
        }
        let (data, tag) = packet[len + size..].split_last_chunk::<TAG>()?;
        let mut payload = data.to_vec();
        let opened = self.cipher.open(nonce, &header, &mut payload, *tag);
        opened.then_some(Opened { number, payload })
    }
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
                assert_eq!(keys.iv, iv.to_be_bytes()[4..]);
                let (mut ours, mut theirs) = ([0; 16].into(), [0; 16].into());
                keys.mask.encrypt_block(&mut ours);
                let expected = Aes128::new_from_slice(&mask.to_be_bytes()).unwrap();
                expected.encrypt_block(&mut theirs);
                assert_eq!(ours, theirs);
            }
        }
        assert!(PacketKeys::initial(7, &id).is_none());
    }
}
