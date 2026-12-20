//! Secrets that decryption needs, and where they come from.
//!
//! Only with the `decrypt` feature. See [`Tls::with_keys`](crate::tls::Tls::with_keys).

mod keylog;

pub use keylog::{KeyLog, KeyLogStats};

use std::fmt;
use std::sync::Arc;

/// Where the secrets of TLS connections come from.
///
/// Workers share it and may ask at the same time, in the middle of their work, so it
/// should answer quickly.
pub trait KeySource: Send + Sync {
    /// A secret of the connection whose client hello has these random bytes. `None` if
    /// it is not known, at least not yet: it may be asked for again.
    fn secret(&self, client_random: &[u8; 32], kind: SecretKind) -> Option<Secret>;
}

impl<T: KeySource + ?Sized> KeySource for Arc<T> {
    fn secret(&self, client_random: &[u8; 32], kind: SecretKind) -> Option<Secret> {
        (**self).secret(client_random, kind)
    }
}

/// What a secret is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecretKind {
    /// The master secret, up to TLS 1.2. The others are of TLS 1.3.
    Master,
    /// What the client sends before the server answers.
    ClientEarly,
    /// The client's part of the handshake.
    ClientHandshake,
    /// The server's part of the handshake.
    ServerHandshake,
    /// The client's data, up to the first change of keys.
    ClientTraffic,
    /// The server's data, up to the first change of keys.
    ServerTraffic,
}

impl SecretKind {
    pub(crate) const COUNT: usize = 6;

    /// From its name in a key log.
    pub(crate) fn from_label(label: &str) -> Option<Self> {
        Some(match label {
            "CLIENT_RANDOM" => Self::Master,
            "CLIENT_EARLY_TRAFFIC_SECRET" => Self::ClientEarly,
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET" => Self::ClientHandshake,
            "SERVER_HANDSHAKE_TRAFFIC_SECRET" => Self::ServerHandshake,
            "CLIENT_TRAFFIC_SECRET_0" => Self::ClientTraffic,
            "SERVER_TRAFFIC_SECRET_0" => Self::ServerTraffic,
            _ => return None,
        })
    }
}

/// A secret that keys are made from. Shown without its bytes, so that it does not end
/// up in logs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Secret {
    bytes: [u8; 48],
    len: u8,
}

impl Secret {
    /// `None` if no secret has that length: they have 32 or 48 bytes.
    pub fn new(secret: &[u8]) -> Option<Self> {
        if !matches!(secret.len(), 32 | 48) {
            return None;
        }
        let mut bytes = [0; 48];
        bytes[..secret.len()].copy_from_slice(secret);
        Some(Self {
            bytes,
            len: secret.len() as u8,
        })
    }

    /// The secret itself.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret({} bytes)", self.len)
    }
}
