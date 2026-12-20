//! QUIC (RFC 9000 and 9369), which carries HTTP/3 and other protocols over UDP.
//!
//! Almost everything in it is encrypted. What can be read without secrets are the headers
//! of its packets, and, with the `decrypt` feature, the first messages of the handshake:
//! those are encrypted with a key that anyone can compute. They are the same as in TLS, and
//! so are their events, such as [`CLIENT_HELLO`](crate::tls::CLIENT_HELLO) with the
//! name of the server.
//!
//! Packets with short headers do not say whose they are. They count to the connection
//! between the same addresses and ports, so one that moves to others is not followed.

#[cfg(feature = "decrypt")]
mod assembly;
#[cfg(feature = "decrypt")]
mod initial;
#[cfg(feature = "decrypt")]
mod keys;

use std::ops::Range;

use mola_core::{
    Direction, DissectError, EventId, FieldId, FieldList, Probe, ProtocolId, StreamContext,
    StreamDissector, StreamProtocol, Value, decode, fields,
};

use crate::names;
#[cfg(feature = "decrypt")]
use crate::tls;

/// QUIC.
pub const QUIC: ProtocolId = ProtocolId::new("quic");

/// Happens for each packet. A datagram can have several. The event's bytes are the packet's
/// header, as far as it can be read.
pub const PACKET: EventId = EventId::new(QUIC, "packet");
/// A server does not know the client's version, and says which ones it does. The event's
/// bytes are the packet, as for [`RETRY`].
pub const VERSION_NEGOTIATION: EventId = EventId::new(QUIC, "version_negotiation");
/// A server has the client start again, with a [`TOKEN`], to see that its address is real.
/// Busy servers do this.
pub const RETRY: EventId = EventId::new(QUIC, "retry");

const EVENTS: &[EventId] = &[PACKET, VERSION_NEGOTIATION, RETRY];

/// Events of TLS that it also has.
#[cfg(feature = "decrypt")]
const SHARED: &[EventId] = &[tls::CLIENT_HELLO, tls::SERVER_HELLO];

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

/// Reads a number whose first two bits say how long it is.
fn varint(data: &[u8], at: &mut usize) -> Option<u64> {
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
#[derive(Debug, Clone, Copy, Default)]
pub struct Quic;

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
    fn shared_events(&self) -> &'static [EventId] {
        SHARED
    }

    fn datagrams(&self) -> bool {
        true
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
        Box::new(Conversation::default())
    }

    fn parse_fields(&self, event: EventId, data: &[u8], list: &mut FieldList<'_>) {
        #[cfg(feature = "decrypt")]
        if event.protocol() == tls::TLS {
            return tls::Tls::new().parse_fields(event, data, list);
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

/// What is known of a connection.
#[derive(Debug, Default)]
struct Conversation {
    /// Whether a packet was seen that makes sense.
    begun: bool,
    /// How long the identifiers are that each side chooses.
    ids: [Option<u8>; 2],
    /// Follows the first messages of the handshake.
    #[cfg(feature = "decrypt")]
    initial: initial::Initial,
}

impl Conversation {
    /// Whether nothing more of interest can come.
    fn is_over(&self, context: &StreamContext<'_>) -> bool {
        #[cfg(feature = "decrypt")]
        if !self.initial.is_over(context) {
            return false;
        }
        !EVENTS.iter().any(|event| context.wants(*event))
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
        self.initial.packet(at, header, data, context);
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
                self.initial.beyond(at, context);
                data.len()
            }
        };
        if self.is_over(context) {
            context.stop();
        }
        Ok(end)
    }
}

#[cfg(all(test, feature = "decrypt"))]
mod tests {
    use mola_core::{LinkType, Mola, Packet};

    use super::*;

    /// A client's first packet, with these frames.
    fn packet(version: u32, number: u8, frames: &[u8]) -> Vec<u8> {
        let id = [1, 2, 3, 4, 5, 6, 7, 8];
        let first = if version == V2 { 0xd0 } else { 0xc0 };
        let mut header = vec![first];
        header.extend(version.to_be_bytes());
        header.push(8);
        header.extend(id);
        // No identifier of its own, and no token.
        header.extend([0, 0]);
        header.extend((0x4000 | (1 + frames.len() + 16) as u16).to_be_bytes());
        header.push(number);
        keys::PacketKeys::initial(version, &id).unwrap()[0].seal(&header, frames)
    }

    fn crypto(offset: u16, data: &[u8]) -> Vec<u8> {
        let mut frame = vec![6];
        frame.extend((0x4000 | offset).to_be_bytes());
        frame.extend((0x4000 | data.len() as u16).to_be_bytes());
        frame.extend(data);
        frame
    }

    fn hello(name: &str) -> Vec<u8> {
        let len = name.len() as u8;
        let mut body = vec![3, 3];
        body.extend([7; 32]);
        body.extend([0, 0, 2, 0x13, 1, 1, 0]);
        body.extend([0, len + 9, 0, 0, 0, len + 5, 0, len + 3, 0, 0, len]);
        body.extend(name.as_bytes());
        [&[1, 0, 0, body.len() as u8], &body[..]].concat()
    }

    /// The names that these datagrams ask for, each with the packet's type.
    fn names(datagrams: &[Vec<u8>]) -> Vec<String> {
        let mut mola = Mola::new(crate::registry())
            .on(PACKET, |log: &mut Vec<String>, packet| {
                log.extend(packet.value(PACKET_TYPE).map(|kind| kind.to_string()));
            })
            .on(tls::CLIENT_HELLO, |log, hello| {
                assert!(hello.path().contains(QUIC));
                log.extend(hello.value(tls::SERVER_NAME).map(|name| name.to_string()));
            })
            .build(Vec::new())
            .unwrap();
        for datagram in datagrams {
            let len = datagram.len() as u16;
            let mut data = vec![0x45, 0];
            data.extend((28 + len).to_be_bytes());
            data.extend([0, 1, 0x40, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
            data.extend([0x9c, 0x40, 1, 0xbb]);
            data.extend((8 + len).to_be_bytes());
            data.extend([0, 0]);
            data.extend(datagram);
            mola.process(&Packet {
                number: 0,
                timestamp: None,
                link_type: LinkType::IPV4,
                interface: 0,
                original_len: data.len() as u32,
                data: &data,
            });
        }
        mola.finish()
    }

    #[test]
    fn both_versions() {
        for version in [V1, V2] {
            let first = packet(version, 0, &crypto(0, &hello("a.example")));
            assert_eq!(names(&[first]), ["initial", "a.example"]);
        }
    }

    #[test]
    fn pieces() {
        let hello = hello("b.example");
        let (start, end) = hello.split_at(50);
        // An acknowledgment, the end, a ping, and some padding.
        let mut frames = vec![2, 5, 0, 1, 1, 0, 0];
        frames.extend(crypto(50, end));
        frames.extend([1, 0, 0, 0]);
        let end = packet(V1, 1, &frames);
        let start = packet(V1, 0, &crypto(0, start));
        for order in [[&start, &end], [&end, &start]] {
            let separate = order.map(Clone::clone);
            assert_eq!(names(&separate), ["initial", "initial", "b.example"]);
            // Both in one datagram, which zeros fill.
            let together = [&order.map(Clone::clone).concat()[..], &[0; 30]].concat();
            assert_eq!(names(&[together]), ["initial", "initial", "b.example"]);
        }
    }

    #[test]
    fn nonsense() {
        // Frames that are cut short, or claim more than there is.
        let huge = [0xff; 8];
        for frames in [
            [&[6], &huge[..], &huge[..]].concat(),
            [&[2, 0, 0], &huge[..], &[0; 40]].concat(),
            [&[6, 0], &huge[..], &[0; 40]].concat(),
            [&[6], &huge[..], &[4, 1, 0, 0, 0], &[0; 40]].concat(),
            vec![0x1c; 40],
            crypto(0, &[0xff; 40]),
        ] {
            let after = packet(V1, 1, &crypto(0, &hello("c.example")));
            let found = names(&[packet(V1, 0, &frames), after]);
            assert_eq!(found[..2], ["initial", "initial"]);
        }
        // More than any hello takes.
        let mut far = packet(V1, 0, &crypto(16000, &[0; 900]));
        assert_eq!(names(&[far.clone()]), ["initial"]);
        // Damaged.
        *far.last_mut().unwrap() ^= 1;
        assert_eq!(names(&[far]), ["initial"]);
    }
}
