//! The keys of TLS 1.2 and 1.3, and the ciphers that use them.

use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use hkdf::hmac::{Hmac, Mac};
use sha2::{Sha256, Sha384};

use crate::keys::Secret;

pub(crate) const TAG: usize = 16;
/// The part of a nonce that TLS 1.2 sends along with AES.
const SENT: usize = 8;

/// What one side encrypts with, until it changes keys.
pub(super) struct RecordKeys {
    cipher: Cipher,
    iv: [u8; 12],
    suite: Suite,
    /// What these keys and the next ones are made from, in TLS 1.3. `None` in 1.2.
    secret: Option<Secret>,
}

/// What the keys of a connection with TLS 1.2 are made from.
pub(super) struct Master {
    pub secret: Secret,
    pub client_random: [u8; 32],
    pub server_random: [u8; 32],
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Suite {
    Aes128,
    Aes256,
    ChaCha20,
}

#[allow(clippy::large_enum_variant)] // The keys are boxed as a whole.
pub(crate) enum Cipher {
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
    ChaCha20(ChaCha20Poly1305),
}

impl Suite {
    /// What a cipher suite encrypts with. `None` for old or rare ones.
    pub fn new(number: u16, v1_3: bool) -> Option<Self> {
        Some(match (v1_3, number) {
            (true, 0x1301) => Self::Aes128,
            (true, 0x1302) => Self::Aes256,
            (true, 0x1303) => Self::ChaCha20,
            // RSA, then DHE and ECDHE with either signature.
            (false, 0x009c | 0x009e | 0xc02b | 0xc02f) => Self::Aes128,
            (false, 0x009d | 0x009f | 0xc02c | 0xc030) => Self::Aes256,
            (false, 0xcca8..=0xccaa) => Self::ChaCha20,
            _ => return None,
        })
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128 => 16,
            Self::Aes256 | Self::ChaCha20 => 32,
        }
    }

    pub fn cipher(self, key: &[u8]) -> Option<Cipher> {
        Some(match self {
            Self::Aes128 => Cipher::Aes128(Aes128Gcm::new_from_slice(key).ok()?),
            Self::Aes256 => Cipher::Aes256(Aes256Gcm::new_from_slice(key).ok()?),
            Self::ChaCha20 => Cipher::ChaCha20(ChaCha20Poly1305::new_from_slice(key).ok()?),
        })
    }

    /// Makes as many bytes from a secret as fit in `out`. `None` if the secret does
    /// not belong to this suite.
    pub fn expand(self, secret: &Secret, label: &str, out: &mut [u8]) -> Option<()> {
        let len = (out.len() as u16).to_be_bytes();
        let label = [b"tls13 ", label.as_bytes()].concat();
        let info = [&len[..], &[label.len() as u8], &label[..], &[0]].concat();
        let secret = secret.as_bytes();
        if secret.len() != self.secret_len() {
            return None;
        }
        match self {
            Self::Aes256 => {
                let hkdf = Hkdf::<Sha384>::from_prk(secret).ok()?;
                hkdf.expand(&info, out).ok()
            }
            Self::Aes128 | Self::ChaCha20 => {
                let hkdf = Hkdf::<Sha256>::from_prk(secret).ok()?;
                hkdf.expand(&info, out).ok()
            }
        }
    }

    pub fn secret_len(self) -> usize {
        match self {
            Self::Aes256 => 48,
            Self::Aes128 | Self::ChaCha20 => 32,
        }
    }
}

impl RecordKeys {
    /// For TLS 1.3, from the secret of one side.
    pub fn new(suite: Suite, secret: Secret) -> Option<Self> {
        let mut iv = [0; 12];
        suite.expand(&secret, "iv", &mut iv)?;
        let mut key = [0; 32];
        let key = &mut key[..suite.key_len()];
        suite.expand(&secret, "key", key)?;
        Some(Self {
            cipher: suite.cipher(key)?,
            iv,
            suite,
            secret: Some(secret),
        })
    }

    /// For TLS 1.2, from the secret that both sides share.
    pub fn v1_2(suite: Suite, master: &Master, client: bool) -> Option<Self> {
        let iv_len = match suite {
            Suite::ChaCha20 => 12,
            Suite::Aes128 | Suite::Aes256 => 12 - SENT,
        };
        let mut seed = b"key expansion".to_vec();
        seed.extend(master.server_random);
        seed.extend(master.client_random);
        let secret = master.secret.as_bytes();
        if secret.len() != 48 {
            return None;
        }
        let mut block = [0; 2 * (32 + 12)];
        match suite {
            Suite::Aes256 => stretch::<Hmac<Sha384>>(secret, &seed, &mut block)?,
            Suite::Aes128 | Suite::ChaCha20 => {
                stretch::<Hmac<Sha256>>(secret, &seed, &mut block)?;
            }
        }
        // Both keys, then what goes into the nonces, each for the client first.
        let (keys, ivs) = block.split_at(2 * suite.key_len());
        let side = usize::from(!client);
        let mut iv = [0; 12];
        iv[..iv_len].copy_from_slice(&ivs[side * iv_len..][..iv_len]);
        Some(Self {
            cipher: suite.cipher(&keys[side * suite.key_len()..][..suite.key_len()])?,
            iv,
            suite,
            secret: None,
        })
    }

    /// The keys that a side changes to, in TLS 1.3.
    pub fn next(&self) -> Option<Self> {
        let mut secret = [0; 48];
        let secret = &mut secret[..self.suite.secret_len()];
        self.suite
            .expand(self.secret.as_ref()?, "traffic upd", secret)?;
        Self::new(self.suite, Secret::new(secret)?)
    }

    /// Decrypts the side's record with this number in place, and cuts off what
    /// encryption added. Returns whether it was encrypted with these keys and is
    /// whole. If not, what is in it means nothing.
    pub fn open(&self, number: u64, header: &[u8], record: &mut Vec<u8>) -> bool {
        let v1_2 = self.secret.is_none();
        let sent = match v1_2 && self.suite != Suite::ChaCha20 {
            true => SENT,
            false => 0,
        };
        let Some(len) = record.len().checked_sub(sent + TAG) else {
            return false;
        };
        let mut nonce = self.iv;
        if sent > 0 {
            nonce[12 - SENT..].copy_from_slice(&record[..SENT]);
        } else {
            for (byte, number) in nonce[4..].iter_mut().zip(number.to_be_bytes()) {
                *byte ^= number;
            }
        }
        // TLS 1.2 also protects the number, and the length without what it adds.
        let mut protected = [0; 13];
        let header = match v1_2 {
            true => {
                protected[..8].copy_from_slice(&number.to_be_bytes());
                protected[8..11].copy_from_slice(&header[..3]);
                protected[11..].copy_from_slice(&(len as u16).to_be_bytes());
                &protected[..]
            }
            false => header,
        };
        let (data, tag) = record[sent..].split_at_mut(len);
        let mut bytes = [0; TAG];
        bytes.copy_from_slice(tag);
        let opened = self.cipher.open(nonce, header, data, bytes);
        record.truncate(sent + len);
        record.drain(..sent);
        opened
    }
}

impl Cipher {
    /// Decrypts in place. Returns whether this is the right key and nothing was changed. If
    /// not, what is there means nothing.
    pub fn open(&self, nonce: [u8; 12], header: &[u8], data: &mut [u8], tag: [u8; TAG]) -> bool {
        let (nonce, tag) = (nonce.into(), tag.into());
        let opened = match self {
            Self::Aes128(aes) => aes.decrypt_inout_detached(&nonce, header, data.into(), &tag),
            Self::Aes256(aes) => aes.decrypt_inout_detached(&nonce, header, data.into(), &tag),
            Self::ChaCha20(c) => c.decrypt_inout_detached(&nonce, header, data.into(), &tag),
        };
        opened.is_ok()
    }
}

/// Makes as many bytes from a secret as fit in `out`, the way of TLS 1.2.
fn stretch<H: Mac + hkdf::hmac::KeyInit>(secret: &[u8], seed: &[u8], out: &mut [u8]) -> Option<()> {
    let hash = |parts: &[&[u8]]| {
        let mut mac = <H as hkdf::hmac::KeyInit>::new_from_slice(secret).ok()?;
        parts.iter().for_each(|part| mac.update(part));
        Some(mac.finalize().into_bytes())
    };
    let mut step = hash(&[seed])?;
    for piece in out.chunks_mut(step.len()) {
        piece.copy_from_slice(&hash(&[&step, seed])?[..piece.len()]);
        step = hash(&[&step])?;
    }
    Some(())
}
