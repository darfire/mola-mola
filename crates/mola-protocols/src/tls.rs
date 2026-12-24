//! Transport Layer Security, versions 1.0 to 1.3, and SSL 3.0.
//!
//! Reads what is sent in the clear: the records' headers, and the handshake until
//! encryption starts. TLS 1.3 encrypts everything after the server hello, its
//! certificates included. Resumed sessions have no certificates either.
//!
//! With the `decrypt` feature and secrets from the application, it reads the rest too,
//! of TLS 1.2 and 1.3. See `Tls::with_keys`.

#[cfg(feature = "decrypt")]
pub(crate) mod cipher;
#[cfg(feature = "decrypt")]
mod decrypt;
#[cfg(not(feature = "decrypt"))]
#[path = "tls/no_decrypt.rs"]
mod decrypt;

#[cfg(feature = "decrypt")]
use std::sync::Arc;

use mola_core::Event;
use mola_core::{
    Direction, DissectError, EventId, FieldId, FieldList, Probe, ProtocolId, Resync, StreamContext,
    StreamDissector, StreamProtocol, decode, fields,
};
use mola_core::{Dissector, Protocol};

use decrypt::Decryption;

#[cfg(feature = "decrypt")]
use crate::keys::KeySource;
use crate::{be16, names};

/// TLS.
pub const TLS: ProtocolId = ProtocolId::new("tls");

/// Happens for each record, encrypted or not, as soon as its header is there.
/// The event's bytes are the header.
pub const RECORD: Event<Tls> = Event::new(TLS, "record");
/// The client opens the handshake. Happens again if the server asks for another
/// one. The event's bytes are the handshake message, as for the next two.
///
/// TLS in a proxy's tunnel is only looked at if a callback for
/// [`http::TUNNEL`](crate::http::TUNNEL) asks for it.
/// QUIC has one like it, with the `decrypt` feature: see [`everywhere`].
pub const CLIENT_HELLO: Event<Tls> = Event::new(TLS, "client_hello");
/// The server answers, perhaps to ask for another client hello. See
/// [`RETRY_RANDOM`].
pub const SERVER_HELLO: Event<Tls> = Event::new(TLS, "server_hello");
/// One side sends its certificates. Visible up to TLS 1.2, or with the secrets of the
/// connection. Some servers compress them in TLS 1.3, which is not read yet.
pub const CERTIFICATE: Event<Tls> = Event::new(TLS, "certificate");
/// An alert. Encrypted ones are included while the data is decrypted too.
pub const ALERT: Event<Tls> = Event::new(TLS, "alert");
/// One side starts to encrypt. In TLS 1.3 it has no meaning, but may be sent.
pub const CHANGE_CIPHER_SPEC: Event<Tls> = Event::new(TLS, "change_cipher_spec");
/// What a connection carries can be read from now on, as its secrets are known. The
/// event's bytes are the client hello, followed by what the server chose, unless that
/// was missed. It has the fields of [`CLIENT_HELLO`], except that [`ALPN`] is the
/// server's choice, if it made one.
///
/// QUIC has one like it, and its streams are then read together: see
/// [`quic`](crate::quic).
///
/// What is inside is read as the node after TLS's in a tap's graph of the protocol that
/// both sides agreed on ([`ALPN`]: `h2`, `http/1.1`), or if they did not say, of several
/// nodes, as the one it looks like:
///
/// ```
/// use mola_core::Tap;
/// use mola_protocols::keys::KeyLog;
/// use mola_protocols::{ethernet, http, http2, ipv4, tcp, tls};
///
/// let keys = KeyLog::new();
/// Tap::new(Vec::new()).graph(move |g| {
///     let tls = (g.start(ethernet::ETHERNET).then(ipv4::IPV4).then(tcp::TCP))
///         .then(tls::Tls::with_keys(keys));
///     tls.branch()
///         .then(http::Http::new())
///         .on(http::REQUEST, |paths: &mut Vec<String>, request| {
///             paths.extend(request.value(http::TARGET).map(|path| path.to_string()));
///         });
///     tls.branch().then(http2::Http2::new());
/// });
/// ```
#[cfg(feature = "decrypt")]
pub const DECRYPTED: Event<Tls> = Event::new(TLS, "decrypted");
/// The next bytes that one side sent, decrypted.
#[cfg(feature = "decrypt")]
pub const STREAM_DATA: mola_core::OnStreamData<Tls> = mola_core::OnStreamData::of(TLS);
/// What the server chose, such as the [`ALPN`], in a message that TLS 1.3 encrypts.
#[cfg(feature = "decrypt")]
pub const ENCRYPTED_EXTENSIONS: Event<Tls> = Event::new(TLS, "encrypted_extensions");
/// Something could not be decrypted, since a secret is not known. The event has the
/// fields of the client hello, and bytes as for [`DECRYPTED`]. Happens once for a connection, and
/// [`DECRYPTED`] can still follow if the secret comes in time.
#[cfg(feature = "decrypt")]
pub const KEYS_MISSING: Event<Tls> = Event::new(TLS, "keys_missing");

const EVENTS: &[EventId] = &[
    RECORD.id(),
    CLIENT_HELLO.id(),
    SERVER_HELLO.id(),
    CERTIFICATE.id(),
    ALERT.id(),
    CHANGE_CIPHER_SPEC.id(),
    #[cfg(feature = "decrypt")]
    DECRYPTED.id(),
    #[cfg(feature = "decrypt")]
    ENCRYPTED_EXTENSIONS.id(),
    #[cfg(feature = "decrypt")]
    KEYS_MISSING.id(),
];

fields! {
    /// Every field of TLS.
    pub const FIELDS;

    /// What a record has: 20 for a change of cipher, 21 for an alert, 22 for the
    /// handshake, 23 for data, 24 for a heartbeat. TLS 1.3 says 23 for everything
    /// that it encrypts.
    pub const CONTENT_TYPE = FieldId::new(TLS, "content_type", decode::unsigned).names(&names::TLS_CONTENT_TYPES);
    /// The record's version, which says little: TLS 1.3 uses that of 1.2.
    pub const RECORD_VERSION = FieldId::new(TLS, "record_version", decode::unsigned).names(&names::TLS_VERSIONS);
    /// Length of the record in bytes, without its header.
    pub const RECORD_LENGTH = FieldId::new(TLS, "record_length", decode::unsigned);
    /// A hello's version, such as 0x0303 for TLS 1.2. For TLS 1.3, see
    /// [`SUPPORTED_VERSION`].
    pub const VERSION = FieldId::new(TLS, "version", decode::unsigned).names(&names::TLS_VERSIONS);
    /// A hello's random bytes.
    pub const RANDOM = FieldId::new(TLS, "random", decode::bytes).detail();
    /// A hello's session identifier.
    pub const SESSION_ID = FieldId::new(TLS, "session_id", decode::bytes).detail();
    /// A cipher suite. Repeated in a client hello. The server's is its choice.
    pub const CIPHER_SUITE = FieldId::new(TLS, "cipher_suite", decode::unsigned).names(&names::TLS_CIPHER_SUITES);
    /// The type of an extension. Repeated, in the order sent.
    pub const EXTENSION = FieldId::new(TLS, "extension", decode::unsigned).detail().names(&names::TLS_EXTENSIONS);
    /// The name of the server that the client wants.
    pub const SERVER_NAME = FieldId::new(TLS, "server_name", decode::text);
    /// An application protocol, such as `h2`. Repeated in a client hello.
    pub const ALPN = FieldId::new(TLS, "alpn", decode::text);
    /// A version from the extension that TLS 1.3 uses. Repeated in a client hello.
    /// The server's is its choice.
    pub const SUPPORTED_VERSION = FieldId::new(TLS, "supported_version", decode::unsigned).names(&names::TLS_VERSIONS);
    /// A key exchange group that the client supports. Repeated.
    pub const SUPPORTED_GROUP =
        FieldId::new(TLS, "supported_group", decode::unsigned).detail().names(&names::TLS_GROUPS);
    /// An elliptic curve point format. Repeated.
    pub const POINT_FORMAT = FieldId::new(TLS, "point_format", decode::unsigned).detail().names(&names::TLS_POINT_FORMATS);
    /// A signature algorithm that the client supports. Repeated.
    pub const SIGNATURE_ALGORITHM =
        FieldId::new(TLS, "signature_algorithm", decode::unsigned).detail().names(&names::TLS_SIGNATURES);
    /// A certificate, in DER. Repeated: the sender's own comes first, usually
    /// followed by those of the authorities that vouch for it.
    pub const CERTIFICATE_DER = FieldId::new(TLS, "certificate_der", decode::bytes);
    /// 1 for a warning, 2 for a fatal alert.
    pub const ALERT_LEVEL = FieldId::new(TLS, "alert_level", decode::unsigned).names(&names::TLS_ALERT_LEVELS);
    /// What the alert is about.
    pub const ALERT_DESCRIPTION = FieldId::new(TLS, "alert_description", decode::unsigned).names(&names::TLS_ALERTS);
}

/// The [`RANDOM`] of a server hello that asks for another client hello, in TLS
/// 1.3.
pub const RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Content types.
const CIPHER_CHANGE: u8 = 20;
const ALERTS: u8 = 21;
const HANDSHAKE: u8 = 22;
const DATA: u8 = 23;
const HEARTBEAT: u8 = 24;

/// Handshake message types.
pub(crate) const CLIENT: u8 = 1;
pub(crate) const SERVER: u8 = 2;
#[cfg(feature = "decrypt")]
pub(crate) const ENCRYPTED_EXTENSIONS_MESSAGE: u8 = 8;
pub(crate) const CERTIFICATES: u8 = 11;

const RECORD_HEADER: usize = 5;
pub(crate) const MESSAGE_HEADER: usize = 4;
/// The most that a record may have, with what encryption adds.
const MAX_RECORD: usize = (1 << 14) + 2048;
const TLS_1_3: u16 = 0x0304;

/// The TLS dissector.
#[derive(Clone, Default)]
pub struct Tls {
    #[cfg(feature = "decrypt")]
    keys: Option<Arc<dyn KeySource>>,
}

impl Tls {
    /// Reads only what is not encrypted.
    pub fn new() -> Self {
        Self::default()
    }

    /// Decrypts the connections whose secrets `keys` has, such as a
    /// [`KeyLog`](crate::keys::KeyLog). Register it in place of the usual one; see
    /// [`DECRYPTED`].
    ///
    /// Happens only if it is of use: if one of [`DECRYPTED`], [`CERTIFICATE`],
    /// [`ENCRYPTED_EXTENSIONS`], [`KEYS_MISSING`] or
    /// [`STREAM_DATA`] is registered, and the data only if
    /// somebody reads it.
    ///
    /// This takes TLS 1.2 or 1.3 with AES-GCM or ChaCha20. Other connections stay
    /// encrypted without notice, and so does what follows another handshake within a
    /// connection, which TLS 1.2 allows. Secrets must be there when
    /// the data arrives. What a client sends early, before the server answers, is not
    /// read. After bytes went missing from a side, nothing more of it is.
    #[cfg(feature = "decrypt")]
    pub fn with_keys(keys: impl KeySource + 'static) -> Self {
        Self {
            keys: Some(Arc::new(keys)),
        }
    }
}

impl std::fmt::Debug for Tls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tls").finish_non_exhaustive()
    }
}

impl Protocol for Tls {
    type Kind = Self;

    fn dissector(self) -> Dissector {
        Dissector::stream(self)
    }
}

impl StreamProtocol for Tls {
    fn protocol(&self) -> ProtocolId {
        TLS
    }

    fn fields(&self) -> &'static [FieldId] {
        FIELDS
    }

    fn events(&self) -> &'static [EventId] {
        EVENTS
    }

    fn probe(&self, data: &[u8]) -> Probe {
        match record(data) {
            Some(_) => Probe::Likely,
            None if unsure(data) => Probe::TooShort,
            None => Probe::No,
        }
    }

    #[cfg(feature = "decrypt")]
    fn has_inner(&self) -> bool {
        true
    }

    #[cfg(feature = "decrypt")]
    fn opening_events(&self) -> &'static [EventId] {
        mola_core::events![DECRYPTED]
    }

    /// HTTP/2 or HTTP/1.1, as the application protocol that both sides agreed on.
    #[cfg(feature = "decrypt")]
    fn handed_over(&self, event: EventId, opening: &mola_core::Layer<'_>) -> Option<ProtocolId> {
        (event == DECRYPTED)
            .then(|| agreed(opening, ALPN))
            .flatten()
    }

    fn open(&self) -> Box<dyn StreamDissector> {
        Box::new(Conversation {
            decryption: Decryption::new(self),
            begun: false,
            sides: Default::default(),
            client_hello: false,
            accepted: false,
            v1_3: false,
        })
    }

    fn parse_fields(&self, event: EventId, data: &[u8], list: &mut FieldList<'_>) {
        if event == RECORD {
            list.add(CONTENT_TYPE, 0..1);
            list.add(RECORD_VERSION, 1..3);
            list.add(RECORD_LENGTH, 3..5);
        } else if event == ALERT {
            list.add(ALERT_LEVEL, 0..1);
            list.add(ALERT_DESCRIPTION, 1..2);
        } else if event == CERTIFICATE {
            let mut reader = Reader::new(data, MESSAGE_HEADER);
            let _ = certificates(&mut reader, list);
        } else if event == CLIENT_HELLO || event == SERVER_HELLO {
            let mut reader = Reader::new(data, MESSAGE_HEADER);
            let _ = hello(&mut reader, list, event == CLIENT_HELLO, true);
        }
        #[cfg(feature = "decrypt")]
        if event == DECRYPTED || event == ENCRYPTED_EXTENSIONS || event == KEYS_MISSING {
            let mut at = 0;
            while let Some(Some(len)) = data.get(at..at + MESSAGE_HEADER).map(message) {
                let end = data.len().min(at + len);
                let mut reader = Reader::new(data, at + MESSAGE_HEADER);
                reader.end = end;
                let _ = match data[at] {
                    CLIENT => hello(&mut reader, list, true, event != DECRYPTED),
                    // This one is only about the client.
                    _ if event == KEYS_MISSING => None,
                    SERVER => after_choice(&mut reader)
                        .and_then(|()| extensions(&mut reader, list, false, true)),
                    _ => extensions(&mut reader, list, false, true),
                };
                at = end;
            }
        }
    }
}

/// Its events of the handshake that QUIC has too, each in its own form.
#[cfg(feature = "decrypt")]
pub(crate) const HANDSHAKE_EVENTS: [EventId; 6] = [
    DECRYPTED.id(),
    CLIENT_HELLO.id(),
    SERVER_HELLO.id(),
    ENCRYPTED_EXTENSIONS.id(),
    CERTIFICATE.id(),
    KEYS_MISSING.id(),
];

/// Its fields of the handshake that QUIC has too.
pub(crate) const HANDSHAKE_FIELDS: [FieldId; 12] = [
    VERSION,
    RANDOM,
    SESSION_ID,
    CIPHER_SUITE,
    EXTENSION,
    SERVER_NAME,
    ALPN,
    SUPPORTED_VERSION,
    SUPPORTED_GROUP,
    POINT_FORMAT,
    SIGNATURE_ALGORITHM,
    CERTIFICATE_DER,
];

/// The same event of the handshake in TLS and, with the `decrypt` feature, in QUIC,
/// which has the handshake of TLS: `CLIENT_HELLO`, `SERVER_HELLO`,
/// `ENCRYPTED_EXTENSIONS`, `CERTIFICATE`, `KEYS_MISSING` or `DECRYPTED` of either.
/// Another event alone.
///
/// ```
/// use mola_core::{Notice, ProtocolEvent, Tap};
/// use mola_protocols::{ipv4::Ipv4, tcp::Tcp, tls};
///
/// assert_eq!(tls::everywhere(tls::CLIENT_HELLO)[0], tls::CLIENT_HELLO);
/// // What they carry reads the same; QUIC's hellos too, with `decrypt`.
/// fn name(names: &mut Vec<String>, hello: &mut Notice<'_, ProtocolEvent<'_>>) {
///     names.extend(tls::value(hello, tls::SERVER_NAME).map(|name| name.to_string()));
/// }
/// let names = Tap::new(Vec::new()).graph(|g| {
///     g.start(Ipv4)
///         .then(Tcp)
///         .then(tls::Tls::new())
///         .on(tls::CLIENT_HELLO, name);
/// });
/// ```
pub fn everywhere(event: impl Into<EventId>) -> Vec<EventId> {
    let event = event.into();
    #[cfg(feature = "decrypt")]
    {
        let quic = &crate::quic::HANDSHAKE_EVENTS;
        let at = HANDSHAKE_EVENTS.iter().position(|e| *e == event);
        if let Some(at) = at.or_else(|| quic.iter().position(|e| *e == event)) {
            return vec![HANDSHAKE_EVENTS[at], quic[at]];
        }
    }
    vec![event]
}

/// A field of the handshake, named as TLS's, of TLS or of QUIC: reads QUIC's own in its
/// events.
pub fn value<'a>(
    message: &'a mola_core::Layer<'_>,
    field: FieldId,
) -> Option<mola_core::Value<'a>> {
    let at = HANDSHAKE_FIELDS.iter().position(|f| *f == field);
    let field = match at {
        Some(at) if message.protocol == crate::quic::QUIC => crate::quic::HANDSHAKE_FIELDS[at],
        _ => field,
    };
    message.value(field)
}

/// The content type and length of the record at the start of `data`, if it looks
/// like one.
fn record(data: &[u8]) -> Option<(u8, usize)> {
    let &[kind @ CIPHER_CHANGE..=HEARTBEAT, 3, 0..=4, high, low, ..] = data else {
        return None;
    };
    let len = usize::from(u16::from_be_bytes([high, low]));
    // Only data may be empty.
    let allowed = usize::from(kind != DATA)..=MAX_RECORD;
    allowed.contains(&len).then_some((kind, len))
}

/// Whether `data` is too short to tell, but could be the start of a record.
fn unsure(data: &[u8]) -> bool {
    matches!(
        data,
        [CIPHER_CHANGE..=HEARTBEAT]
            | [CIPHER_CHANGE..=HEARTBEAT, 3]
            | [CIPHER_CHANGE..=HEARTBEAT, 3, 0..=4]
            | [CIPHER_CHANGE..=HEARTBEAT, 3, 0..=4, _]
    )
}

/// The total length of the handshake message at the start of `data`, which has
/// its header, or `None` if there is no such message.
pub(crate) fn message(data: &[u8]) -> Option<usize> {
    let known = matches!(data[0], 0..=6 | 8 | 11..=16 | 20..=25 | 67 | 254);
    let len = u32::from_be_bytes([0, data[1], data[2], data[3]]) as usize;
    known.then_some(MESSAGE_HEADER + len)
}

/// What is known of a connection.
#[derive(Debug)]
struct Conversation {
    decryption: Decryption,
    begun: bool,
    sides: [Side; 2],
    client_hello: bool,
    /// Whether the server accepted a client hello.
    accepted: bool,
    /// Whether the server chose TLS 1.3.
    v1_3: bool,
}

#[derive(Debug, Default)]
struct Side {
    /// Whether it is known where records start.
    in_step: bool,
    /// The type of the record being read, and how much of it is left.
    kind: u8,
    left: usize,
    /// Whether it is one to decrypt.
    encrypted: bool,
    /// Its header.
    header: [u8; RECORD_HEADER],
    /// How much is left of a handshake message that nobody needs, perhaps in the
    /// next records.
    pass: usize,
    /// Whether it changed ciphers.
    changed: bool,
    /// Whether it sent data, which is always encrypted.
    data: bool,
    /// Whether its handshake cannot be followed any more.
    lost: bool,
}

impl Conversation {
    /// Whether this side's handshake is readable, as far as is known.
    fn readable(&self, side: usize) -> bool {
        let side = &self.sides[side];
        // After a change of cipher in TLS 1.3, another hello may still come.
        !side.lost && (!side.changed || self.v1_3)
    }

    /// Whether the event may still come.
    fn expects(&self, event: EventId) -> bool {
        let retrying = self.v1_3 && !self.accepted;
        let encrypts = |side: &Side| side.changed || side.data;
        let encrypted = !retrying && self.sides.iter().all(encrypts);
        let over = |side: &Side| encrypts(side) || side.lost;
        let unreadable = !retrying && self.sides.iter().all(over);
        if event == RECORD {
            true
        } else if event == CLIENT_HELLO {
            !(unreadable || self.accepted && self.client_hello)
        } else if event == SERVER_HELLO {
            !(unreadable || self.accepted)
        } else if event == CERTIFICATE {
            !(unreadable || self.accepted && self.v1_3)
        } else {
            !encrypted
        }
    }

    /// Reads the next part of a record whose payload is readable.
    fn payload(&mut self, at: usize, data: &[u8], context: &mut StreamContext<'_>) -> usize {
        let left = self.sides[at].left;
        match self.sides[at].kind {
            _ if self.sides[at].encrypted => {
                let Some(record) = data.get(..left) else {
                    return 0;
                };
                let header = self.sides[at].header;
                self.decryption.record(at, &header, record, context);
            }
            HANDSHAKE => return self.handshake(at, data, context),
            // Encrypted ones are longer.
            ALERTS if left == 2 && context.wants(ALERT) => {
                if data.len() < 2 {
                    return 0;
                }
                context.event(ALERT, 0..2);
            }
            CIPHER_CHANGE if left == 1 => {
                context.event(CHANGE_CIPHER_SPEC, 0..1);
                context.clear_kept();
                self.sides[at].pass = 0;
                self.sides[at].changed = true;
            }
            _ => {}
        }
        self.sides[at].left = 0;
        left
    }

    /// Reads the next handshake message, or the next part of one that is spread
    /// over several records.
    fn handshake(&mut self, at: usize, data: &[u8], context: &mut StreamContext<'_>) -> usize {
        let readable = self.readable(at);
        let side = &mut self.sides[at];
        let left = side.left;
        let here = left.min(data.len());
        let kept = context.kept().len();
        if !readable {
            side.left = 0;
            return left;
        }
        if side.pass > 0 {
            let len = side.pass.min(left);
            side.pass -= len;
            side.left -= len;
            return len;
        }
        if kept > 0 {
            let total = match kept {
                ..MESSAGE_HEADER => MESSAGE_HEADER,
                _ => message(context.kept()).unwrap_or(kept),
            };
            return self.collect(at, here.min(total - kept), context);
        }
        if left < MESSAGE_HEADER {
            return self.collect(at, here, context);
        }
        if here < MESSAGE_HEADER {
            return 0;
        }
        let Some(total) = message(data) else {
            // Encrypted, and the change was missed.
            side.lost = true;
            side.left = 0;
            return left;
        };
        if !self.needed(data[0], context) {
            self.note(data);
            let side = &mut self.sides[at];
            let len = total.min(left);
            side.pass = total - len;
            side.left -= len;
            return len;
        }
        if total > left {
            return self.collect(at, here, context);
        }
        if data.len() < total {
            return 0;
        }
        self.note(&data[..total]);
        self.sides[at].left -= total;
        if let Some(event) = event_of(data[0]) {
            context.event(event, 0..total);
        }
        if matches!(data[0], CLIENT | SERVER) {
            let v1_3 = self.accepted.then_some(self.v1_3);
            self.decryption
                .hello(&data[..total], v1_3, 0..total, context);
        }
        total
    }

    /// Keeps the next `len` bytes of a message that is spread over several
    /// records, and reports it once it is complete.
    fn collect(&mut self, at: usize, len: usize, context: &mut StreamContext<'_>) -> usize {
        let side = &mut self.sides[at];
        side.left -= len;
        if !context.keep(0..len) {
            side.lost = true;
            context.clear_kept();
            return len;
        }
        let kept = context.kept();
        if kept.len() < MESSAGE_HEADER {
            return len;
        }
        let Some(total) = message(kept) else {
            side.lost = true;
            context.clear_kept();
            return len;
        };
        if !self.needed(kept[0], context) {
            self.sides[at].pass = total - kept.len();
            self.note(kept);
            context.clear_kept();
        } else if kept.len() == total {
            self.note(kept);
            if let Some(event) = event_of(kept[0]) {
                context.event_kept(event);
            }
            if matches!(context.kept()[0], CLIENT | SERVER) && self.decryption.is_active() {
                let hello = context.kept().to_vec();
                let v1_3 = self.accepted.then_some(self.v1_3);
                self.decryption.hello(&hello, v1_3, 0..len, context);
            }
            context.clear_kept();
        }
        len
    }

    /// Takes note of a hello.
    fn note(&mut self, message: &[u8]) {
        match message[0] {
            CLIENT => self.client_hello = true,
            SERVER => {
                let random = message.get(MESSAGE_HEADER + 2..MESSAGE_HEADER + 34);
                self.accepted = random != Some(&RETRY_RANDOM);
                self.v1_3 |= chosen_version(message) == Some(TLS_1_3);
            }
            _ => {}
        }
    }

    /// Whether a handshake message of this type must be read. Server hellos tell when
    /// encryption starts.
    fn needed(&self, kind: u8, context: &StreamContext<'_>) -> bool {
        kind == SERVER
            || kind == CLIENT && self.decryption.is_active()
            || event_of(kind).is_some_and(|event| context.wants(event))
    }

    /// Whether nothing more of interest can come.
    fn is_over(&self, context: &StreamContext<'_>) -> bool {
        !self.decryption.is_active()
            && !EVENTS.iter().any(|e| context.wants(*e) && self.expects(*e))
    }
}

fn event_of(kind: u8) -> Option<EventId> {
    match kind {
        CLIENT => Some(CLIENT_HELLO.id()),
        SERVER => Some(SERVER_HELLO.id()),
        CERTIFICATES => Some(CERTIFICATE.id()),
        _ => None,
    }
}

impl StreamDissector for Conversation {
    fn data(
        &mut self,
        data: &[u8],
        context: &mut StreamContext<'_>,
    ) -> Result<usize, DissectError> {
        let at = match context.direction() {
            Direction::FromInitiator => 0,
            Direction::FromResponder => 1,
        };
        if !self.begun {
            self.begun = true;
            self.decryption.begin(context);
        }
        if self.sides[at].left > 0 {
            let used = self.payload(at, data, context);
            if used > 0 && self.is_over(context) {
                context.stop();
            }
            return Ok(used);
        }
        let side = &mut self.sides[at];
        let Some((kind, len)) = record(data) else {
            if unsure(data) {
                return Ok(0);
            }
            if side.in_step {
                return Err(DissectError::Invalid("not a record"));
            }
            // Perhaps one starts with the next segment.
            return Ok(data.len());
        };
        side.in_step = true;
        context.event(RECORD, 0..RECORD_HEADER);
        side.data |= kind == DATA;
        // The payload is of no use if only records matter.
        // TLS 1.2 tells what kind of record it encrypts, 1.3 says that it is data.
        let hidden = match self.v1_3 {
            true => kind == DATA,
            false => self.sides[at].changed,
        };
        let encrypted = hidden && self.decryption.reads(at);
        let opaque = match kind {
            _ if encrypted => false,
            DATA | HEARTBEAT => true,
            _ => {
                let wanted = EVENTS[1..].iter().any(|event| context.wants(*event));
                !wanted && !self.decryption.is_active()
            }
        };
        if opaque {
            if self.is_over(context) {
                context.stop();
            }
            return Ok(RECORD_HEADER + len);
        }
        if len == 0 {
            return Ok(RECORD_HEADER);
        }
        let side = &mut self.sides[at];
        side.kind = kind;
        side.left = len;
        side.encrypted = encrypted;
        side.header.copy_from_slice(&data[..RECORD_HEADER]);
        Ok(RECORD_HEADER)
    }

    fn gap(&mut self, direction: Direction, len: u64) -> Resync {
        let at = match direction {
            Direction::FromInitiator => 0,
            Direction::FromResponder => 1,
        };
        self.decryption.lose(at);
        let side = &mut self.sides[at];
        // Within a record, it is known where the next one starts. Either way, a
        // handshake message may have been cut.
        match usize::try_from(len) {
            Ok(len) if len <= side.left => side.left -= len,
            _ => {
                side.left = 0;
                side.in_step = false;
            }
        }
        side.pass = 0;
        side.lost = true;
        Resync::Continue
    }
}

/// Goes through the parts of a message. Every method returns `None` at its end.
#[derive(Clone, Copy)]
struct Reader<'a> {
    data: &'a [u8],
    at: usize,
    end: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8], at: usize) -> Self {
        Self {
            data,
            at,
            end: data.len(),
        }
    }

    fn take(&mut self, len: usize) -> Option<std::ops::Range<usize>> {
        let range = self.at..self.at.checked_add(len)?;
        if range.end > self.end {
            return None;
        }
        self.at = range.end;
        Some(range)
    }

    /// A number of `width` bytes.
    fn number(&mut self, width: usize) -> Option<usize> {
        let range = self.take(width)?;
        let bytes = self.data[range].iter();
        Some(bytes.fold(0, |number, byte| number << 8 | usize::from(*byte)))
    }

    /// A part that starts with its length, as a number of `width` bytes. If it was
    /// cut short, what there is of it.
    fn part(&mut self, width: usize) -> Option<Reader<'a>> {
        let len = self.number(width)?;
        let end = self.end.min(self.at + len);
        let part = Reader { end, ..*self };
        self.at = end;
        Some(part)
    }

    /// Lists everything left as fields of `width` bytes.
    fn each(&mut self, id: FieldId, width: usize, list: &mut FieldList<'_>) {
        while !list.is_done() {
            let Some(range) = self.take(width) else {
                return;
            };
            list.add(id, range);
        }
    }

    fn rest(&self) -> std::ops::Range<usize> {
        self.at..self.end
    }
}

/// Extension types.
const NAME: usize = 0;
const GROUPS: usize = 10;
const POINT_FORMATS: usize = 11;
const SIGNATURES: usize = 13;
const PROTOCOLS: usize = 16;
const VERSIONS: usize = 43;

/// `offers`: whether to list the protocols that a client offers.
fn hello(
    reader: &mut Reader<'_>,
    list: &mut FieldList<'_>,
    client: bool,
    offers: bool,
) -> Option<()> {
    list.add(VERSION, reader.take(2)?);
    list.add(RANDOM, reader.take(32)?);
    list.add(SESSION_ID, reader.part(1)?.rest());
    if client {
        reader.part(2)?.each(CIPHER_SUITE, 2, list);
        reader.part(1)?;
    } else {
        list.add(CIPHER_SUITE, reader.take(2)?);
        reader.take(1)?;
    }
    extensions(reader, list, client, offers)
}

fn extensions(
    reader: &mut Reader<'_>,
    list: &mut FieldList<'_>,
    client: bool,
    offers: bool,
) -> Option<()> {
    let mut extensions = reader.part(2)?;
    while !list.is_done() {
        list.add(EXTENSION, extensions.take(2)?);
        let kind = usize::from(be16(extensions.data, extensions.at - 2));
        let mut body = extensions.part(2)?;
        // One broken extension does not hide the others.
        if offers || kind != PROTOCOLS {
            let _ = extension(kind, &mut body, list, client);
        }
    }
    Some(())
}

fn extension(
    kind: usize,
    body: &mut Reader<'_>,
    list: &mut FieldList<'_>,
    client: bool,
) -> Option<()> {
    match kind {
        // The server's is empty.
        NAME => {
            let mut names = body.part(2)?;
            while let Some(kind) = names.number(1) {
                let name = names.part(2)?;
                if kind == 0 {
                    list.add(SERVER_NAME, name.rest());
                }
            }
        }
        PROTOCOLS => {
            let mut protocols = body.part(2)?;
            while let Some(protocol) = protocols.part(1) {
                list.add(ALPN, protocol.rest());
            }
        }
        VERSIONS if client => body.part(1)?.each(SUPPORTED_VERSION, 2, list),
        VERSIONS => list.add(SUPPORTED_VERSION, body.take(2)?),
        GROUPS => body.part(2)?.each(SUPPORTED_GROUP, 2, list),
        POINT_FORMATS => body.part(1)?.each(POINT_FORMAT, 1, list),
        SIGNATURES => body.part(2)?.each(SIGNATURE_ALGORITHM, 2, list),
        _ => {}
    }
    Some(())
}

/// The protocol of HTTP that an opening's `alpn` field names, if it has only one: the
/// server's choice, or the client's only offer.
#[cfg(feature = "decrypt")]
pub(crate) fn agreed(opening: &mola_core::Layer<'_>, alpn: FieldId) -> Option<ProtocolId> {
    let mut named = None;
    let mut count = 0;
    opening.visit_fields(|field| {
        if field.id() == alpn {
            count += 1;
            named = match field.value().borrowed() {
                mola_core::Value::Text(name) => match &*name {
                    "h2" => Some(crate::http2::HTTP2),
                    "http/1.1" | "http/1.0" => Some(crate::http::HTTP),
                    "h3" => Some(crate::http3::HTTP3),
                    _ => None,
                },
                _ => None,
            };
        }
    });
    named.filter(|_| count == 1)
}

/// Goes to the extensions of a server hello.
#[cfg(feature = "decrypt")]
fn after_choice(reader: &mut Reader<'_>) -> Option<()> {
    reader.take(34)?;
    reader.part(1)?;
    reader.take(3).map(|_| ())
}

/// The cipher suite that a server hello chooses.
#[cfg(feature = "decrypt")]
pub(crate) fn chosen_suite(message: &[u8]) -> Option<u16> {
    let mut reader = Reader::new(message, MESSAGE_HEADER + 34);
    reader.part(1)?;
    reader.take(2).map(|range| be16(message, range.start))
}

/// The application protocol that a client hello offers, if it is only one.
#[cfg(feature = "decrypt")]
pub(crate) fn only_offer(message: &[u8]) -> Option<&[u8]> {
    let mut reader = Reader::new(message, MESSAGE_HEADER + 34);
    reader.part(1)?;
    reader.part(2)?;
    reader.part(1)?;
    let mut extensions = reader.part(2)?;
    loop {
        let kind = extensions.number(2)?;
        let mut body = extensions.part(2)?;
        if kind == PROTOCOLS {
            let mut offers = body.part(2)?;
            let first = offers.part(1)?.rest();
            return offers.part(1).is_none().then(|| &message[first]);
        }
    }
}

/// The version that a server hello chooses in its extensions, as TLS 1.3 does.
fn chosen_version(message: &[u8]) -> Option<u16> {
    let mut reader = Reader::new(message, MESSAGE_HEADER + 34);
    reader.part(1)?;
    reader.take(3)?;
    let mut extensions = reader.part(2)?;
    loop {
        let kind = extensions.number(2)?;
        let mut body = extensions.part(2)?;
        if kind == VERSIONS {
            return body.take(2).map(|range| be16(message, range.start));
        }
    }
}

fn certificates(reader: &mut Reader<'_>, list: &mut FieldList<'_>) -> Option<()> {
    // TLS 1.3 has something else first, and extensions after each.
    let (start, size) = (*reader, reader.rest().len());
    let v1_3 = reader.number(3)? + 3 != size;
    *reader = start;
    if v1_3 {
        reader.part(1)?;
    }
    let mut all = reader.part(3)?;
    while !list.is_done() {
        list.add(CERTIFICATE_DER, all.part(3)?.rest());
        if v1_3 {
            all.part(2)?;
        }
    }
    Some(())
}
