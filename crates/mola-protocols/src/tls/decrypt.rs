//! Reads what TLS 1.2 and 1.3 encrypt, with secrets from the application.

use std::fmt;
use std::ops::Range;
use std::sync::Arc;

use mola_core::{EventId, StreamContext};

use super::cipher::{Master, RecordKeys, Suite};
use super::{
    ALERT, ALERTS, CERTIFICATE, CERTIFICATES, CIPHER_CHANGE, CLIENT, DATA, DECRYPTED,
    ENCRYPTED_EXTENSIONS, ENCRYPTED_EXTENSIONS_MESSAGE, HANDSHAKE, KEYS_MISSING, MESSAGE_HEADER,
    chosen_suite, message,
};
use crate::keys::{KeySource, SecretKind};

/// Other handshake message types.
const FINISHED: u8 = 20;
const KEY_UPDATE: u8 = 24;

/// How many records of one side may fail to decrypt. Some can at the start, if
/// secrets come late or the client sends data early.
const MAX_FAILURES: u8 = 16;

/// Follows the encryption of one connection.
pub(super) struct Decryption {
    keys: Option<Arc<dyn KeySource>>,
    client_random: Option<[u8; 32]>,
    server_random: Option<[u8; 32]>,
    v1_3: bool,
    suite: Option<Suite>,
    sides: [Side; 2],
    /// Whether the application was told that there is something to read.
    opened: bool,
    /// Whether it was told that secrets are missing.
    missing: bool,
    reserved: bool,
}

#[derive(Default)]
struct Side {
    /// Whether its handshake is over, so that it uses the keys for data. Always so in
    /// TLS 1.2, which has only one kind.
    data: bool,
    keys: Option<Box<RecordKeys>>,
    /// The number of its next record with those keys.
    number: u64,
    failures: u8,
    /// Whether nothing more can be read, or nobody wants to.
    off: bool,
}

impl fmt::Debug for Decryption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decryption")
            .field("active", &self.is_active())
            .finish_non_exhaustive()
    }
}

impl Decryption {
    pub fn new(tls: &super::Tls) -> Self {
        Self {
            keys: tls.keys.clone(),
            client_random: None,
            server_random: None,
            v1_3: false,
            suite: None,
            sides: Default::default(),
            opened: false,
            missing: false,
            reserved: false,
        }
    }

    /// Finds out whether anybody wants something that takes keys.
    pub fn begin(&mut self, context: &StreamContext<'_>) {
        let wanted = context.wants_opened(DECRYPTED)
            || [CERTIFICATE, ENCRYPTED_EXTENSIONS, KEYS_MISSING]
                .iter()
                .any(|event| context.wants(*event));
        if !wanted {
            self.keys = None;
        }
    }

    /// Whether something may still be decrypted.
    pub fn is_active(&self) -> bool {
        self.keys.is_some() && self.sides.iter().any(|side| !side.off)
    }

    /// Whether to decrypt what this side encrypts.
    pub fn reads(&self, at: usize) -> bool {
        self.keys.is_some() && self.suite.is_some() && !self.sides[at].off
    }

    /// Takes note of the client's hello, or the server's. `v1_3` says whether the server
    /// chose that; `None` if it did not choose yet.
    pub fn hello(
        &mut self,
        hello: &[u8],
        v1_3: Option<bool>,
        range: Range<usize>,
        context: &mut StreamContext<'_>,
    ) {
        if !self.is_active() {
            return;
        }
        let random = hello.get(MESSAGE_HEADER + 2..MESSAGE_HEADER + 34);
        let random = random.and_then(|random| random.try_into().ok());
        if hello[0] != CLIENT {
            if let Some(v1_3) = v1_3 {
                self.server_random = random;
                self.chosen(hello, v1_3, range, context);
            }
            return;
        }
        self.client_random = random;
        // There is another one if the server asked for it.
        context.forget();
        context.remember(hello, range);
    }

    /// The server chose.
    fn chosen(
        &mut self,
        hello: &[u8],
        v1_3: bool,
        range: Range<usize>,
        context: &mut StreamContext<'_>,
    ) {
        self.v1_3 = v1_3;
        // 1.0 and 1.1 have none of these suites.
        self.suite = chosen_suite(hello).and_then(|suite| Suite::new(suite, v1_3));
        // TLS 1.2 sends its certificates in the clear.
        let wanted = v1_3 || context.wants_opened(DECRYPTED) || context.wants(KEYS_MISSING);
        if !wanted || self.suite.is_none() || self.client_random.is_none() {
            self.keys = None;
            return;
        }
        if !v1_3 {
            self.sides.iter_mut().for_each(|side| side.data = true);
            // It also has the protocol that the server chose.
            context.remember(hello, range);
        }
    }

    /// Gives up on one side.
    pub fn lose(&mut self, at: usize) {
        self.sides[at].off = true;
        self.sides[at].keys = None;
    }

    /// Reads a whole record that is encrypted.
    pub fn record(
        &mut self,
        at: usize,
        header: &[u8],
        record: &[u8],
        context: &mut StreamContext<'_>,
    ) {
        if self.sides[at].data && self.opened && !context.wants_inner() {
            return self.lose(at);
        }
        if !self.reserved {
            let size = size_of::<Self>() + 2 * size_of::<RecordKeys>();
            self.reserved = context.reserve(size);
            if !self.reserved {
                self.keys = None;
                return;
            }
        }
        if !self.decrypt(at, header, record, context) {
            context.inner().clear();
            return;
        }
        let kind = match self.v1_3 {
            false => Some(header[0]),
            true => {
                // The type is last. Zeros can follow it, to hide the length.
                let content = context.inner();
                let padding = content.iter().rev().take_while(|byte| **byte == 0).count();
                content.truncate(content.len() - padding);
                content.pop()
            }
        };
        match kind {
            Some(DATA) => self.data(at, context),
            Some(kind) => {
                let mut content = std::mem::take(context.inner());
                let range = 0..record.len();
                match kind {
                    HANDSHAKE => self.handshake(at, &content, range, context),
                    ALERTS => self.alert(at, &content, range, context),
                    // Keys from another handshake within this one, which is rare.
                    CIPHER_CHANGE => self.lose(at),
                    _ => {}
                }
                content.clear();
                *context.inner() = content;
            }
            None => {
                context.malformed();
                self.lose(at);
            }
        }
    }

    /// Decrypts a record into the inner stream's buffer. Returns whether that worked.
    fn decrypt(
        &mut self,
        at: usize,
        header: &[u8],
        record: &[u8],
        context: &mut StreamContext<'_>,
    ) -> bool {
        let mut open = |keys: &RecordKeys, number| {
            let buffer = context.inner();
            buffer.clear();
            buffer.extend_from_slice(record);
            keys.open(number, header, buffer)
        };
        if self.sides[at].keys.is_none() {
            self.sides[at].keys = self.look_up(at, self.sides[at].data);
        }
        let side = &self.sides[at];
        let had_keys = side.keys.is_some();
        let number = side.number;
        if side.keys.as_ref().is_some_and(|keys| open(keys, number)) {
            self.sides[at].number += 1;
            return true;
        }
        if !side.data {
            // Perhaps the end of the handshake was missed.
            if let Some(keys) = self.look_up(at, true) {
                if open(&keys, 0) {
                    self.sides[at].data = true;
                    self.sides[at].number = 1;
                    self.sides[at].keys = Some(keys);
                    return true;
                }
            }
        }
        let side = &mut self.sides[at];
        side.failures += 1;
        if had_keys {
            if side.data {
                context.malformed();
                self.lose(at);
                return false;
            }
        } else {
            // They may still come, and this one counts.
            side.number += 1;
            if !self.missing {
                self.missing = true;
                context.event_remembered(KEYS_MISSING);
            }
        }
        if self.sides[at].failures == MAX_FAILURES {
            self.lose(at);
        }
        false
    }

    /// Makes the keys for what one side sends, if the secret is known.
    fn look_up(&self, at: usize, data: bool) -> Option<Box<RecordKeys>> {
        if !self.v1_3 {
            let master = Master {
                client_random: self.client_random?,
                server_random: self.server_random?,
                secret: self
                    .keys
                    .as_ref()?
                    .secret(self.client_random.as_ref()?, SecretKind::Master)?,
            };
            return RecordKeys::v1_2(self.suite?, &master, at == 0).map(Box::new);
        }
        let kind = match (at, data) {
            (0, false) => SecretKind::ClientHandshake,
            (0, true) => SecretKind::ClientTraffic,
            (_, false) => SecretKind::ServerHandshake,
            (_, true) => SecretKind::ServerTraffic,
        };
        let secret = self
            .keys
            .as_ref()?
            .secret(self.client_random.as_ref()?, kind)?;
        RecordKeys::new(self.suite?, secret).map(Box::new)
    }

    /// Passes on data, which is in the inner stream's buffer.
    fn data(&mut self, at: usize, context: &mut StreamContext<'_>) {
        if !self.opened {
            self.opened = true;
            context.open_inner(DECRYPTED);
            context.forget();
        }
        if !context.wants_inner() {
            context.inner().clear();
            self.lose(at);
        }
    }

    fn alert(
        &mut self,
        at: usize,
        alert: &[u8],
        range: Range<usize>,
        context: &mut StreamContext<'_>,
    ) {
        let &[_, description] = alert else {
            return;
        };
        context.event_about(ALERT, alert, range);
        // Says that nothing more comes.
        if description == 0 {
            context.end_inner();
            self.lose(at);
        }
    }

    /// Reads handshake messages, which can be spread over several records.
    fn handshake(
        &mut self,
        at: usize,
        mut data: &[u8],
        range: Range<usize>,
        context: &mut StreamContext<'_>,
    ) {
        while !data.is_empty() {
            let kept = context.kept().len();
            if kept == 0 && data.len() >= MESSAGE_HEADER {
                let Some(len) = message(data) else {
                    return self.malformed(at, context);
                };
                if len <= data.len() {
                    if let Some(event) = event_of(data[0]) {
                        context.event_about(event, &data[..len], range.clone());
                    }
                    self.message(at, &data[..len], context);
                    data = &data[len..];
                    continue;
                }
            }
            let total = match kept {
                ..MESSAGE_HEADER => MESSAGE_HEADER,
                _ => match message(context.kept()) {
                    Some(len) => len,
                    None => return self.malformed(at, context),
                },
            };
            let here = (total - kept).min(data.len());
            if !context.keep_bytes(&data[..here], range.clone()) {
                // What follows can be found again once there is data.
                return context.clear_kept();
            }
            data = &data[here..];
            let whole = context.kept();
            if whole.len() >= MESSAGE_HEADER && message(whole) == Some(whole.len()) {
                if let Some(event) = event_of(whole[0]) {
                    context.event_kept(event);
                }
                let whole = context.kept().to_vec();
                context.clear_kept();
                self.message(at, &whole, context);
            }
        }
    }

    fn malformed(&mut self, at: usize, context: &mut StreamContext<'_>) {
        context.malformed();
        context.clear_kept();
        self.lose(at);
    }

    /// Takes note of a handshake message.
    fn message(&mut self, at: usize, message: &[u8], context: &mut StreamContext<'_>) {
        let side = &mut self.sides[at];
        match message[0] {
            // Has what the server chose. What was remembered is the client hello.
            ENCRYPTED_EXTENSIONS_MESSAGE if !self.opened => {
                context.remember(message, 0..0);
            }
            FINISHED if !side.data => {
                side.data = true;
                side.number = 0;
                side.failures = 0;
                side.keys = None;
                if !context.wants_opened(DECRYPTED) {
                    self.lose(at);
                }
            }
            KEY_UPDATE if side.data && self.v1_3 => {
                let next = side.keys.as_ref().and_then(|keys| keys.next());
                side.keys = next.map(Box::new);
                side.number = 0;
            }
            _ => {}
        }
    }
}

fn event_of(kind: u8) -> Option<EventId> {
    match kind {
        ENCRYPTED_EXTENSIONS_MESSAGE => Some(ENCRYPTED_EXTENSIONS.id()),
        CERTIFICATES => Some(CERTIFICATE.id()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_it_takes() {
        // So that the limit for memory means what it says. See `reserve`.
        assert!(size_of::<Decryption>() < 300);
        assert!(
            size_of::<RecordKeys>() < 1200,
            "{}",
            size_of::<RecordKeys>()
        );
    }
}
