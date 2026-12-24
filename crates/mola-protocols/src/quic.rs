//! QUIC (RFC 9000 and 9369), which carries HTTP/3 and other protocols over UDP.
//!
//! Almost everything in it is encrypted. What can be read without secrets are the headers
//! of its packets, and, with the `decrypt` feature, the first messages of the handshake:
//! those are encrypted with a key that anyone can compute. They are those of TLS, and its
//! events are like TLS's, with fields like TLS's of its own, such as `CLIENT_HELLO` with
//! `SERVER_NAME`. [`everywhere`](crate::tls::everywhere) and
//! [`value`](crate::tls::value) of TLS work with both. With the connection's secrets,
//! everything else can be read too: see `Quic::with_keys`.
//!
//! What the streams carry is up to the graph, as for TLS: what `DECRYPTED` opens is read
//! as the node after QUIC's, all streams together, such as HTTP/3; with
//! `Quic::open_streams`, each stream by itself after a [raw](mola_core::Raw) node.
//!
//! Packets with short headers do not say whose they are. They count to the connection
//! between the same addresses and ports, so one that moves to others is not followed.

#[cfg(feature = "decrypt")]
mod assembly;
#[cfg(feature = "decrypt")]
mod frame;
#[cfg(feature = "decrypt")]
mod keys;
#[cfg(feature = "decrypt")]
mod session;
#[cfg(feature = "decrypt")]
mod streams;
#[cfg(all(test, feature = "decrypt"))]
mod tests;

use std::ops::Range;
#[cfg(feature = "decrypt")]
use std::sync::Arc;

use mola_core::Event;
use mola_core::{
    Direction, DissectError, EventId, FieldId, FieldList, Form, Probe, ProtocolId, StreamContext,
    StreamDissector, StreamProtocol, Value, decode, fields,
};
use mola_core::{Dissector, Protocol};

#[cfg(feature = "decrypt")]
use crate::keys::KeySource;
use crate::names;
#[cfg(feature = "decrypt")]
use crate::tls;

/// QUIC.
pub const QUIC: ProtocolId = ProtocolId::new("quic");

/// Happens for each packet. A datagram can have several. The event's bytes are the packet's
/// header, as far as it can be read.
pub const PACKET: Event<Quic> = Event::new(QUIC, "packet");
/// A server does not know the client's version, and says which ones it does. The event's
/// bytes are the packet, as for [`RETRY`].
pub const VERSION_NEGOTIATION: Event<Quic> = Event::new(QUIC, "version_negotiation");
/// A server has the client start again, with a [`TOKEN`], to see that its address is real.
/// Busy servers do this.
pub const RETRY: Event<Quic> = Event::new(QUIC, "retry");

/// A stream opens. It can go [both ways or only one](STREAM_TYPE).
/// [`Notice::stream_id`](mola_core::Notice::stream_id) says which one this and the other
/// events are about.
///
/// What it carries by itself is a [raw](mola_core::Raw) stream, which a graph reads after
/// [`Quic::open_streams`].
/// For this and all that follows, the connection's
/// secrets must be known: see [`Quic::with_keys`].
#[cfg(feature = "decrypt")]
pub const STREAM_START: Event<Quic> = Event::new(QUIC, "stream_start");
/// A stream is over: whoever could send in it is done. If one side [cut it off](RESET), the
/// event has the last [`APPLICATION_ERROR`]. Does not happen if the connection ended before
/// that.
#[cfg(feature = "decrypt")]
pub const STREAM_END: Event<Quic> = Event::new(QUIC, "stream_end");
/// The next bytes that one side sent in a stream.
#[cfg(feature = "decrypt")]
pub const STREAM_DATA: mola_core::OnStreamData<Quic> = mola_core::OnStreamData::of(QUIC);
/// One side cuts off what it sends in a stream. Some of that may be missing.
#[cfg(feature = "decrypt")]
pub const RESET: Event<Quic> = Event::new(QUIC, "reset");
/// One side wants no more of what the other sends in a stream.
#[cfg(feature = "decrypt")]
pub const STOP_SENDING: Event<Quic> = Event::new(QUIC, "stop_sending");
/// The rest of what one side sends in a stream is left out. Too much came after bytes that
/// are missing, which can wait only up to a
/// [limit](mola_core::ConnectionLimits::stream_buffer). [`STREAM_END`] can still follow.
#[cfg(feature = "decrypt")]
pub const STREAM_LOST: Event<Quic> = Event::new(QUIC, "stream_lost");
/// One side closes the connection, either QUIC itself for the reason in [`ERROR_CODE`],
/// or the application for that in [`APPLICATION_ERROR`]. Connections can also end
/// without it, if nobody says anything any more.
#[cfg(feature = "decrypt")]
pub const CLOSE: Event<Quic> = Event::new(QUIC, "close");

const EVENTS: &[EventId] = &[
    PACKET.id(),
    VERSION_NEGOTIATION.id(),
    RETRY.id(),
    #[cfg(feature = "decrypt")]
    STREAM_START.id(),
    #[cfg(feature = "decrypt")]
    STREAM_END.id(),
    #[cfg(feature = "decrypt")]
    RESET.id(),
    #[cfg(feature = "decrypt")]
    STOP_SENDING.id(),
    #[cfg(feature = "decrypt")]
    STREAM_LOST.id(),
    #[cfg(feature = "decrypt")]
    CLOSE.id(),
    #[cfg(feature = "decrypt")]
    DECRYPTED.id(),
    #[cfg(feature = "decrypt")]
    CLIENT_HELLO.id(),
    #[cfg(feature = "decrypt")]
    SERVER_HELLO.id(),
    #[cfg(feature = "decrypt")]
    ENCRYPTED_EXTENSIONS.id(),
    #[cfg(feature = "decrypt")]
    CERTIFICATE.id(),
    #[cfg(feature = "decrypt")]
    KEYS_MISSING.id(),
];

/// The client starts the handshake, as [`tls::CLIENT_HELLO`] does in TLS, with the
/// same fields in QUIC's. Can be read without secrets.
#[cfg(feature = "decrypt")]
pub const CLIENT_HELLO: Event<Quic> = Event::new(QUIC, "client_hello");
/// The server answers, as [`tls::SERVER_HELLO`].
#[cfg(feature = "decrypt")]
pub const SERVER_HELLO: Event<Quic> = Event::new(QUIC, "server_hello");
/// What the server tells once it encrypts, as [`tls::ENCRYPTED_EXTENSIONS`]. Takes the
/// connection's secrets.
#[cfg(feature = "decrypt")]
pub const ENCRYPTED_EXTENSIONS: Event<Quic> = Event::new(QUIC, "encrypted_extensions");
/// One side sends its certificates, as [`tls::CERTIFICATE`]. Takes the connection's
/// secrets.
#[cfg(feature = "decrypt")]
pub const CERTIFICATE: Event<Quic> = Event::new(QUIC, "certificate");
/// The connection's secrets are not known, as [`tls::KEYS_MISSING`].
#[cfg(feature = "decrypt")]
pub const KEYS_MISSING: Event<Quic> = Event::new(QUIC, "keys_missing");
/// What the connection carries can be read from now on, as with
/// [`tls::DECRYPTED`], whose fields it has. A graph reads the streams, all of them
/// together, as the node after QUIC's, such as HTTP/3.
#[cfg(feature = "decrypt")]
pub const DECRYPTED: Event<Quic> = Event::new(QUIC, "decrypted");

/// Its events of the handshake, in the order of [`tls::HANDSHAKE_EVENTS`].
#[cfg(feature = "decrypt")]
pub(crate) const HANDSHAKE_EVENTS: [EventId; 6] = [
    DECRYPTED.id(),
    CLIENT_HELLO.id(),
    SERVER_HELLO.id(),
    ENCRYPTED_EXTENSIONS.id(),
    CERTIFICATE.id(),
    KEYS_MISSING.id(),
];

/// Its fields of the handshake, in the order of [`tls::HANDSHAKE_FIELDS`].
pub(crate) const HANDSHAKE_FIELDS: [FieldId; 12] = [
    TLS_VERSION,
    RANDOM,
    SESSION_ID,
    CIPHER_SUITE,
    EXTENSION,
    SERVER_NAME,
    ALPN,
    TLS_SUPPORTED_VERSION,
    SUPPORTED_GROUP,
    POINT_FORMAT,
    SIGNATURE_ALGORITHM,
    CERTIFICATE_DER,
];

fields! {
    /// Every field of QUIC.
    pub const FIELDS;

    /// What kind of packet it is: `initial`, `0-RTT`, `handshake`, `retry`,
    /// `version negotiation`, or `1-RTT` for those with a short header, after the
    /// handshake. `unknown` for other versions of QUIC.
    pub const PACKET_TYPE = FieldId::new(QUIC, "packet_type", packet_type);
    /// The version of QUIC, such as 1. Not in short headers.
    pub const VERSION = FieldId::new(QUIC, "version", decode::unsigned).names(&names::QUIC_VERSIONS);
    /// What the receiver knows the connection by. Either side can have several. In short
    /// headers, it is only there if the receiver was seen choosing one.
    pub const DESTINATION_ID = FieldId::new(QUIC, "destination_id", decode::bytes);
    /// What the sender wants to know the connection by.
    pub const SOURCE_ID = FieldId::new(QUIC, "source_id", decode::bytes);
    /// What a client got from the server, now or in an earlier connection, to show that its
    /// address is real.
    pub const TOKEN = FieldId::new(QUIC, "token", decode::bytes);
    /// Each version that a server knows. Some are made up, so that clients learn to
    /// ignore them.
    pub const SUPPORTED_VERSION = FieldId::new(QUIC, "supported_version", decode::unsigned).names(&names::QUIC_VERSIONS);
    /// The number of a stream. Each side counts its own, in steps of 4.
    pub const STREAM = FieldId::new(QUIC, "stream", number);
    /// Who opened a stream, and whether it goes both ways: `client, both ways`,
    /// `server, both ways`, `client, one way` or `server, one way`.
    pub const STREAM_TYPE = FieldId::new(QUIC, "stream_type", stream_type);
    /// Why QUIC closes the connection. Those from 0x100 on are alerts of TLS.
    pub const ERROR_CODE = FieldId::new(QUIC, "error_code", number).names(&names::QUIC_ERRORS);
    /// Why the application ends something, in its own terms.
    pub const APPLICATION_ERROR = FieldId::new(QUIC, "application_error", number);
    /// The type of the frame that something was wrong with, or 0.
    pub const FRAME_TYPE = FieldId::new(QUIC, "frame_type", number);
    /// How much was sent in a stream in all.
    pub const FINAL_SIZE = FieldId::new(QUIC, "final_size", number);
    /// More about why the connection ends, for whoever looks into it.
    pub const REASON = FieldId::new(QUIC, "reason", decode::text);

    // Those of the handshake, the same as TLS's.
    /// A hello's version, such as 0x0303 for TLS 1.2. For TLS 1.3, see
    /// [`TLS_SUPPORTED_VERSION`].
    pub const TLS_VERSION = FieldId::new(QUIC, "tls_version", decode::unsigned).names(&names::TLS_VERSIONS);
    /// A hello's random bytes.
    pub const RANDOM = FieldId::new(QUIC, "random", decode::bytes).detail();
    /// A hello's session identifier.
    pub const SESSION_ID = FieldId::new(QUIC, "session_id", decode::bytes).detail();
    /// A cipher suite. Repeated in a client hello. The server's is its choice.
    pub const CIPHER_SUITE = FieldId::new(QUIC, "cipher_suite", decode::unsigned).names(&names::TLS_CIPHER_SUITES);
    /// The type of an extension. Repeated, in the order sent.
    pub const EXTENSION = FieldId::new(QUIC, "extension", decode::unsigned).detail().names(&names::TLS_EXTENSIONS);
    /// The name of the server that the client wants.
    pub const SERVER_NAME = FieldId::new(QUIC, "server_name", decode::text);
    /// An application protocol, such as `h2`. Repeated in a client hello.
    pub const ALPN = FieldId::new(QUIC, "alpn", decode::text);
    /// A version from the extension that TLS 1.3 uses. Repeated in a client hello.
    /// The server's is its choice.
    pub const TLS_SUPPORTED_VERSION = FieldId::new(QUIC, "tls_supported_version", decode::unsigned).names(&names::TLS_VERSIONS);
    /// A key exchange group that the client supports. Repeated.
    pub const SUPPORTED_GROUP =
        FieldId::new(QUIC, "supported_group", decode::unsigned).detail().names(&names::TLS_GROUPS);
    /// An elliptic curve point format. Repeated.
    pub const POINT_FORMAT = FieldId::new(QUIC, "point_format", decode::unsigned).detail().names(&names::TLS_POINT_FORMATS);
    /// A signature algorithm that the client supports. Repeated.
    pub const SIGNATURE_ALGORITHM =
        FieldId::new(QUIC, "signature_algorithm", decode::unsigned).detail().names(&names::TLS_SIGNATURES);
    /// A certificate, in DER. Repeated: the sender's own comes first, usually
    /// followed by those of the authorities that vouch for it.
    pub const CERTIFICATE_DER = FieldId::new(QUIC, "certificate_der", decode::bytes);
}

pub(crate) const V1: u32 = 1;
pub(crate) const V2: u32 = 0x6b33_43cf;

/// The longest identifier in these versions.
const MAX_ID: usize = 20;
/// What a retry has at its end.
const RETRY_TAG: usize = 16;
/// A packet's number and what encryption adds take at least this.
const MIN_PAYLOAD: usize = 20;

/// The bits of the first byte: whether the header is long, and one that is set at first.
/// Later, both sides can agree not to care (RFC 9287).
const LONG: u8 = 0x80;
const FIXED: u8 = 0x40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Initial,
    Early,
    Handshake,
    Retry,
    Negotiation,
    /// Of a version that is not known.
    Unknown,
}

impl Kind {
    fn new(first: u8, version: u32) -> Self {
        // Version 2 has the same ones under other numbers.
        let shift = match version {
            0 => return Self::Negotiation,
            V1 => 0,
            V2 => 3,
            _ => return Self::Unknown,
        };
        match ((first >> 4) + shift) % 4 {
            0 => Self::Initial,
            1 => Self::Early,
            2 => Self::Handshake,
            _ => Self::Retry,
        }
    }
}

fn packet_type(header: &[u8], range: Range<usize>) -> Value<'_> {
    let text = match *header {
        [first, ..] if first & LONG == 0 => "1-RTT",
        [first, a, b, c, d, ..] => match Kind::new(first, u32::from_be_bytes([a, b, c, d])) {
            Kind::Initial => "initial",
            Kind::Early => "0-RTT",
            Kind::Handshake => "handshake",
            Kind::Retry => "retry",
            Kind::Negotiation => "version negotiation",
            Kind::Unknown => "unknown",
        },
        _ => return decode::bytes(header, range),
    };
    text.into()
}

/// A number whose first two bits say how long it is.
pub(crate) fn number(data: &[u8], range: Range<usize>) -> Value<'_> {
    match varint(&data[..range.end], &mut { range.start }) {
        Some(number) => number.into(),
        None => decode::bytes(data, range),
    }
}

fn stream_type(data: &[u8], range: Range<usize>) -> Value<'_> {
    let id = varint(&data[..range.end], &mut { range.start }).unwrap_or_default();
    let text = match id & 3 {
        0 => "client, both ways",
        1 => "server, both ways",
        2 => "client, one way",
        _ => "server, one way",
    };
    text.into()
}

/// Whether only the side that opened a stream sends in it, by its number.
pub fn is_one_way(stream: u64) -> bool {
    stream & 2 != 0
}

/// Writes a number the way QUIC does, always as long.
#[cfg(feature = "decrypt")]
fn stream_number(number: u64) -> [u8; 8] {
    (number | 3 << 62).to_be_bytes()
}

/// Reads a number whose first two bits say how long it is.
pub(crate) fn varint(data: &[u8], at: &mut usize) -> Option<u64> {
    let first = *data.get(*at)?;
    let len = 1 << (first >> 6);
    let bytes = data.get(*at..*at + len)?;
    *at += len;
    let rest = bytes[1..].iter();
    Some(rest.fold(u64::from(first & 0x3f), |number, byte| {
        number << 8 | u64::from(*byte)
    }))
}

/// A long header.
#[derive(Debug, Clone)]
struct Header {
    kind: Kind,
    #[cfg(feature = "decrypt")]
    version: u32,
    destination: Range<usize>,
    source: Range<usize>,
    /// Empty if there is none.
    token: Range<usize>,
    /// Where it ends, and the packet's number follows, encrypted.
    len: usize,
    /// Where the packet ends.
    end: usize,
    /// Whether all of it was captured.
    whole: bool,
}

impl Header {
    /// `None` if the packet is malformed, or was cut short within its header.
    fn read(data: &[u8]) -> Option<Self> {
        let version = u32::from_be_bytes(*data.get(1..)?.first_chunk()?);
        let kind = Kind::new(*data.first()?, version);
        // Google's first versions, such as `Q046`, had other headers.
        if matches!(version.to_be_bytes(), [b'Q', b'0', b'0'..=b'4', _]) {
            return None;
        }
        let mut at = 5;
        let mut id = |limit| {
            let len = usize::from(*data.get(at)?);
            let range = at + 1..at + 1 + len;
            at = range.end;
            (len <= limit && at <= data.len()).then_some(range)
        };
        let limit = match kind {
            Kind::Unknown | Kind::Negotiation => 255,
            _ => MAX_ID,
        };
        let (destination, source) = (id(limit)?, id(limit)?);
        let mut header = Self {
            kind,
            #[cfg(feature = "decrypt")]
            version,
            destination,
            source,
            token: 0..0,
            len: at,
            end: data.len(),
            whole: true,
        };
        match kind {
            Kind::Unknown | Kind::Negotiation => return Some(header),
            Kind::Retry => {
                let end = data.len().checked_sub(RETRY_TAG)?;
                header.token = at..end;
                return (at <= end).then_some(header);
            }
            Kind::Initial => {
                let len = usize::try_from(varint(data, &mut at)?).ok()?;
                let end = at.checked_add(len)?;
                if end > data.len() {
                    return None;
                }
                header.token = at..end;
                at = end;
            }
            Kind::Early | Kind::Handshake => {}
        }
        let len = usize::try_from(varint(data, &mut at)?).ok()?;
        let end = at.checked_add(len)?;
        header.len = at;
        header.whole = end <= data.len();
        header.end = end.min(data.len());
        (len >= MIN_PAYLOAD).then_some(header)
    }
}

/// Dissects QUIC. Bound to UDP port 443, and found by its first bytes on others.
#[derive(Clone, Default)]
pub struct Quic {
    #[cfg(feature = "decrypt")]
    keys: Option<Arc<dyn KeySource>>,
    #[cfg(feature = "decrypt")]
    streams: bool,
}

impl Quic {
    /// Reads only what takes no secrets.
    pub fn new() -> Self {
        Self::default()
    }

    /// Decrypts the connections whose secrets `keys` has, such as a
    /// [`KeyLog`](crate::keys::KeyLog), which can be the same as for
    /// [TLS](crate::tls::Tls::with_keys). Register it in place of the usual one.
    ///
    /// Then there are events about the rest of the handshake, such as
    /// [`CERTIFICATE`], and about streams, such as
    /// [`STREAM_DATA`]. [`DECRYPTED`] comes before the first of those. Only what is of use for the registered ones is decrypted.
    ///
    /// The start of the connection must have been seen. Secrets can come a little later than
    /// what they are for: the first packets of each side are kept, within
    /// [limits](mola_core::ConnectionLimits::stream_buffer). If they are missing after that,
    /// the connection is not read. The same limit goes for what waits in a stream for
    /// missing bytes; beyond it, the rest of what that side sends in the stream is
    /// [left out](STREAM_LOST).
    /// What a client sends early, before the server answers, is not read.
    #[cfg(feature = "decrypt")]
    pub fn with_keys(keys: impl KeySource + 'static) -> Self {
        Self {
            keys: Some(Arc::new(keys)),
            streams: false,
        }
    }

    /// Reads what each [stream](STREAM_START) carries by itself, as the nodes after a
    /// [`Raw`](mola_core::Raw) node after this one. What
    /// [all of them together](DECRYPTED) carry is read as the nodes right after it in any case.
    #[cfg(feature = "decrypt")]
    pub fn open_streams(self) -> Self {
        Self {
            streams: true,
            ..self
        }
    }
}

impl std::fmt::Debug for Quic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Quic").finish_non_exhaustive()
    }
}

impl Protocol for Quic {
    type Kind = Self;

    fn dissector(self) -> Dissector {
        Dissector::stream(self)
    }
}

impl StreamProtocol for Quic {
    fn protocol(&self) -> ProtocolId {
        QUIC
    }

    fn fields(&self) -> &'static [FieldId] {
        FIELDS
    }

    fn events(&self) -> &'static [EventId] {
        EVENTS
    }

    #[cfg(feature = "decrypt")]
    fn has_inner(&self) -> bool {
        true
    }

    #[cfg(feature = "decrypt")]
    fn opening_events(&self) -> &'static [EventId] {
        mola_core::events![DECRYPTED, STREAM_START]
    }

    #[cfg(feature = "decrypt")]
    fn raw_openings(&self) -> &'static [EventId] {
        mola_core::events![STREAM_START]
    }

    /// HTTP/3, as the application protocol that both sides agreed on.
    #[cfg(feature = "decrypt")]
    fn handed_over(&self, event: EventId, opening: &mola_core::Layer<'_>) -> Option<ProtocolId> {
        (event == DECRYPTED)
            .then(|| tls::agreed(opening, ALPN))
            .flatten()
    }

    #[cfg(feature = "decrypt")]
    fn follows(&self) -> &'static [EventId] {
        match self.streams {
            true => mola_core::events![DECRYPTED, STREAM_START],
            false => mola_core::events![DECRYPTED],
        }
    }

    fn form(&self) -> Form {
        Form::Datagrams
    }

    fn probe(&self, data: &[u8]) -> Probe {
        let is_long = data.first().is_some_and(|first| first & LONG != 0);
        match Header::read(data).filter(|_| is_long) {
            Some(header) => match header.kind {
                Kind::Unknown => Probe::No,
                Kind::Negotiation => Probe::Maybe,
                _ if data[0] & FIXED == 0 => Probe::No,
                _ => Probe::Likely,
            },
            None => Probe::No,
        }
    }

    fn open(&self) -> Box<dyn StreamDissector> {
        Box::new(Conversation {
            #[cfg(feature = "decrypt")]
            session: session::Session::new(self.keys.clone()),
            ..Conversation::default()
        })
    }

    fn parse_fields(&self, event: EventId, data: &[u8], list: &mut FieldList<'_>) {
        #[cfg(feature = "decrypt")]
        if let Some(at) = HANDSHAKE_EVENTS.iter().position(|e| *e == event) {
            let tls = tls::HANDSHAKE_EVENTS[at];
            return list.renaming(&tls::HANDSHAKE_FIELDS, &HANDSHAKE_FIELDS, |list| {
                tls::Tls::new().parse_fields(tls, data, list);
            });
        }
        #[cfg(feature = "decrypt")]
        if EVENTS[3..9].contains(&event) {
            let _ = frame_fields(event, data, list);
            return;
        }
        let Some(first) = data.first() else {
            return;
        };
        list.add(PACKET_TYPE, 0..1);
        if first & LONG == 0 {
            if data.len() > 1 {
                list.add(DESTINATION_ID, 1..data.len());
            }
            return;
        }
        list.add(VERSION, 1..5);
        let Some(header) = Header::read(data) else {
            return;
        };
        list.add(DESTINATION_ID, header.destination);
        list.add(SOURCE_ID, header.source);
        if !header.token.is_empty() {
            list.add(TOKEN, header.token);
        }
        if event == VERSION_NEGOTIATION {
            for at in (header.len..data.len().saturating_sub(3)).step_by(4) {
                list.add(SUPPORTED_VERSION, at..at + 4);
            }
        }
    }
}

/// The fields of events about frames and streams.
#[cfg(feature = "decrypt")]
fn frame_fields(event: EventId, data: &[u8], list: &mut FieldList<'_>) -> Option<()> {
    let mut at = 0;
    let mut next = || {
        let start = at;
        let number = varint(data, &mut at)?;
        Some((number, start..at))
    };
    if event == CLOSE {
        if next()?.0 == frame::CLOSE {
            list.add(ERROR_CODE, next()?.1);
            list.add(FRAME_TYPE, next()?.1);
        } else {
            list.add(APPLICATION_ERROR, next()?.1);
        }
        let (len, range) = next()?;
        if len > 0 {
            list.add(REASON, range.end..data.len());
        }
        return Some(());
    }
    if event == RESET || event == STOP_SENDING {
        next()?;
    }
    let (_, stream) = next()?;
    list.add(STREAM, stream.clone());
    list.add(STREAM_TYPE, stream);
    list.add(APPLICATION_ERROR, next()?.1);
    list.add(FINAL_SIZE, next()?.1);
    Some(())
}

/// What is known of a connection.
#[derive(Debug, Default)]
struct Conversation {
    /// Whether a packet was seen that makes sense.
    begun: bool,
    /// How long the identifiers are that each side chooses.
    ids: [Option<u8>; 2],
    /// Follows what is encrypted.
    #[cfg(feature = "decrypt")]
    session: session::Session,
}

impl Conversation {
    /// Whether nothing more of interest can come.
    fn is_over(&self, context: &StreamContext<'_>) -> bool {
        #[cfg(feature = "decrypt")]
        if !self.session.is_over() {
            return false;
        }
        ![PACKET, VERSION_NEGOTIATION, RETRY]
            .iter()
            .any(|event| context.wants(*event))
    }

    /// Takes note of a packet with a long header.
    fn long(&mut self, at: usize, header: &Header, data: &[u8], context: &mut StreamContext<'_>) {
        if matches!(header.kind, Kind::Initial | Kind::Handshake | Kind::Retry) {
            self.ids[at] = Some(header.source.len() as u8);
        }
        match header.kind {
            Kind::Negotiation => {
                context.event(PACKET, 0..header.len);
                context.event(VERSION_NEGOTIATION, 0..header.end);
            }
            Kind::Retry => {
                context.event(PACKET, 0..header.end);
                context.event(RETRY, 0..header.end);
            }
            _ => context.event(PACKET, 0..header.len),
        }
        #[cfg(feature = "decrypt")]
        self.session.long(at, header, data, context);
        #[cfg(not(feature = "decrypt"))]
        let _ = data;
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
        let is_long = data[0] & LONG != 0;
        let fits = match self.begun {
            // Zeros can fill a datagram.
            true => data.iter().any(|byte| *byte != 0),
            // The negotiation of versions never has that bit for sure.
            false => data[0] & FIXED != 0 || is_long && data.get(1..5) == Some(&[0; 4]),
        };
        let header = match is_long && fits {
            true => Header::read(data),
            false => None,
        };
        if !fits || is_long && header.is_none() {
            // After a packet, this may be a damaged one.
            return match self.begun {
                true => Ok(data.len()),
                false => Err(DissectError::Invalid("not a packet")),
            };
        }
        self.begun = true;
        let end = match header {
            Some(header) => {
                self.long(at, &header, data, context);
                header.end
            }
            None => {
                let id = self.ids[1 - at].map_or(0, usize::from);
                context.event(PACKET, 0..data.len().min(1 + id));
                #[cfg(feature = "decrypt")]
                self.session.short(at, 1 + id, data, context);
                data.len()
            }
        };
        if self.is_over(context) {
            context.stop();
        }
        Ok(end)
    }
}
