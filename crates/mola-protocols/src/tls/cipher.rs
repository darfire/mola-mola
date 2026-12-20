//! The keys of TLS 1.3, and the ciphers that use them.

use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use sha2::{Sha256, Sha384};

use crate::keys::Secret;

const TAG: usize = 16;

/// What one side encrypts with, until it changes keys.
pub(super) struct RecordKeys {
    cipher: Cipher,
    iv: [u8; 12],
    /// What these keys and the next ones are made from.
    secret: Secret,
    suite: Suite,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Suite {
    Aes128,
    Aes256,
    ChaCha20,
}

#[allow(clippy::large_enum_variant)] // The keys are boxed as a whole.
enum Cipher {
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
    ChaCha20(ChaCha20Poly1305),
}

impl Suite {
    /// A cipher suite of TLS 1.3, unless it is one that hardly anybody uses.
    pub fn new(number: u16) -> Option<Self> {
        Some(match number {
            0x1301 => Self::Aes128,
            0x1302 => Self::Aes256,
            0x1303 => Self::ChaCha20,
            _ => return None,
        })
    }

    /// Makes as many bytes from a secret as fit in `out`. `None` if the secret does
    /// not belong to this suite.
    fn expand(self, secret: &Secret, label: &str, out: &mut [u8]) -> Option<()> {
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

    fn secret_len(self) -> usize {
        match self {
            Self::Aes256 => 48,
            Self::Aes128 | Self::ChaCha20 => 32,
        }
    }
}

impl RecordKeys {
    pub fn new(suite: Suite, secret: Secret) -> Option<Self> {
        let mut iv = [0; 12];
        suite.expand(&secret, "iv", &mut iv)?;
        let mut key = [0; 32];
        let key = match suite {
            Suite::Aes128 => &mut key[..16],
            Suite::Aes256 | Suite::ChaCha20 => &mut key[..],
        };
        suite.expand(&secret, "key", key)?;
        let cipher = match suite {
            Suite::Aes128 => Cipher::Aes128(Aes128Gcm::new_from_slice(key).ok()?),
            Suite::Aes256 => Cipher::Aes256(Aes256Gcm::new_from_slice(key).ok()?),
            Suite::ChaCha20 => Cipher::ChaCha20(ChaCha20Poly1305::new_from_slice(key).ok()?),
        };
        Some(Self {
            cipher,
            iv,
            secret,
            suite,
        })
    }

    /// The keys that a side changes to.
    pub fn next(&self) -> Option<Self> {
        let mut secret = [0; 48];
        let secret = &mut secret[..self.suite.secret_len()];
        self.suite.expand(&self.secret, "traffic upd", secret)?;
        Self::new(self.suite, Secret::new(secret)?)
    }

    /// Decrypts the side's record with this number in place, and cuts off what
    /// encryption added. Returns whether it was encrypted with these keys and is
    /// whole. If not, what is in it means nothing.
    pub fn open(&self, number: u64, header: &[u8], record: &mut Vec<u8>) -> bool {
        let Some(len) = record.len().checked_sub(TAG) else {
            return false;
        };
        let mut nonce = self.iv;
        for (byte, number) in nonce[4..].iter_mut().zip(number.to_be_bytes()) {
            *byte ^= number;
        }
        let (data, tag) = record.split_at_mut(len);
        let mut bytes = [0; TAG];
        bytes.copy_from_slice(tag);
        let (nonce, tag) = (nonce.into(), bytes.into());
        let opened = match &self.cipher {
            Cipher::Aes128(aes) => aes.decrypt_inout_detached(&nonce, header, data.into(), &tag),
            Cipher::Aes256(aes) => aes.decrypt_inout_detached(&nonce, header, data.into(), &tag),
            Cipher::ChaCha20(c) => c.decrypt_inout_detached(&nonce, header, data.into(), &tag),
        };
        record.truncate(len);
        opened.is_ok()
    }
}
