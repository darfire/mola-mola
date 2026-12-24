//! The Domain Name System, over UDP and TCP.
//!
//! A message in UDP is a [layer](LAYER), one in TCP is not, as it can be spread
//! over several packets. [`QUERY`] and [`RESPONSE`] happen for both, with the same
//! fields.
//!
//! Fields come in the order of the message: first its questions, then its records,
//! each starting with a [`RECORD_NAME`]. [`records`] reads them one by one, and
//! says which section each is in.

use std::fmt::Write;
use std::net::IpAddr;
use std::ops::Range;

use mola_core::Event;
use mola_core::{
    Carries, Direction, DissectError, EventId, FieldId, FieldList, LayerContext, Next, OnLayer,
    PacketDissector, ProtocolId, Resync, StreamContext, StreamDissector, StreamProtocol, Value,
    decode, fields,
};
use mola_core::{Dissector, Protocol};

use crate::{be16, names};

/// DNS.
pub const DNS: ProtocolId = ProtocolId::new("dns");

/// Happens for each layer of this protocol: each message in UDP.
pub const LAYER: OnLayer<Dns> = OnLayer::of(DNS);

/// Somebody asks. The event's bytes are the message, as for [`RESPONSE`].
pub const QUERY: Event<Dns> = Event::new(DNS, "query");
/// A server answers.
pub const RESPONSE: Event<Dns> = Event::new(DNS, "response");

const EVENTS: &[EventId] = &[QUERY.id(), RESPONSE.id()];

fields! {
    /// Every field of DNS.
    pub const FIELDS;

    /// Ties a response to its query.
    pub const ID = FieldId::new(DNS, "id", decode::unsigned);
    /// Whether this is a response.
    pub const IS_RESPONSE = FieldId::new(DNS, "is_response", decode::flag::<15>);
    /// What is asked for: 0 for an ordinary query.
    pub const OPCODE = FieldId::new(DNS, "opcode", decode::bits::<11, 4>).detail().names(&names::DNS_OPCODES);
    /// Whether the server is responsible for the name.
    pub const AUTHORITATIVE = FieldId::new(DNS, "authoritative", decode::flag::<10>).detail();
    /// Whether the message was too long, so that the client should ask over TCP.
    pub const TRUNCATED = FieldId::new(DNS, "truncated", decode::flag::<9>).detail();
    /// Whether the server should ask others.
    pub const RECURSION_DESIRED = FieldId::new(DNS, "recursion_desired", decode::flag::<8>).detail();
    /// Whether the server does ask others.
    pub const RECURSION_AVAILABLE = FieldId::new(DNS, "recursion_available", decode::flag::<7>).detail();
    /// Whether the server verified the records with DNSSEC.
    pub const AUTHENTIC_DATA = FieldId::new(DNS, "authentic_data", decode::flag::<5>).detail();
    /// Whether the server should not verify them.
    pub const CHECKING_DISABLED = FieldId::new(DNS, "checking_disabled", decode::flag::<4>).detail();
    /// How it went: 0 if well, 3 if there is no such name. Only its lower 4 bits;
    /// see [`EXTENDED_RESPONSE_CODE`].
    pub const RESPONSE_CODE = FieldId::new(DNS, "response_code", decode::bits::<0, 4>).names(&names::DNS_RESPONSE_CODES);
    /// How many questions the message says it has.
    pub const QUESTION_COUNT = FieldId::new(DNS, "question_count", decode::unsigned).detail();
    /// How many answers the message says it has. They are its first records.
    pub const ANSWER_COUNT = FieldId::new(DNS, "answer_count", decode::unsigned).detail();
    /// How many records about responsible servers come next.
    pub const AUTHORITY_COUNT = FieldId::new(DNS, "authority_count", decode::unsigned).detail();
    /// How many other records come last.
    pub const ADDITIONAL_COUNT = FieldId::new(DNS, "additional_count", decode::unsigned).detail();

    /// The name asked for. See [`name`] for its form.
    pub const QUESTION_NAME = FieldId::new(DNS, "question_name", name);
    /// The type of record asked for, such as 1 for IPv4 addresses.
    pub const QUESTION_TYPE = FieldId::new(DNS, "question_type", decode::unsigned).names(&names::DNS_TYPES);
    /// The class asked for: 1 for the Internet.
    pub const QUESTION_CLASS = FieldId::new(DNS, "question_class", decode::unsigned).detail().names(&names::DNS_CLASSES);

    /// The name that a record is about.
    pub const RECORD_NAME = FieldId::new(DNS, "record_name", name);
    /// The type of a record.
    pub const RECORD_TYPE = FieldId::new(DNS, "record_type", decode::unsigned).names(&names::DNS_TYPES);
    /// The class of a record. Not for EDNS.
    pub const RECORD_CLASS = FieldId::new(DNS, "record_class", decode::unsigned).detail().names(&names::DNS_CLASSES);
    /// How long a record may be reused, in seconds. Not for EDNS.
    pub const RECORD_TTL = FieldId::new(DNS, "record_ttl", decode::unsigned);

    /// The address in an A or AAAA record.
    pub const ADDRESS = FieldId::new(DNS, "address", decode::ip);
    /// Which server to try first, in MX, SRV, SVCB and HTTPS records: the lowest.
    pub const PRIORITY = FieldId::new(DNS, "priority", decode::unsigned);
    /// How often to use a server, in SRV records.
    pub const WEIGHT = FieldId::new(DNS, "weight", decode::unsigned);
    /// The port of a service, in SRV records.
    pub const PORT = FieldId::new(DNS, "port", decode::unsigned);
    /// The name that a record leads to, in CNAME, DNAME, NS, PTR, MX, SRV, SVCB
    /// and HTTPS records.
    pub const TARGET = FieldId::new(DNS, "target", name);
    /// Each string of a TXT or SPF record.
    pub const TEXT = FieldId::new(DNS, "text", decode::text);
    /// The contents of other records, and the parameters in SVCB and HTTPS ones.
    /// Names in it can be compressed.
    pub const DATA = FieldId::new(DNS, "data", decode::bytes);

    /// The largest message that the sender takes over UDP, in an OPT record, which
    /// is how EDNS extends the message's header.
    pub const EDNS_UDP_SIZE = FieldId::new(DNS, "edns_udp_size", decode::unsigned);
    /// The whole response code, of which [`RESPONSE_CODE`] is a part.
    pub const EXTENDED_RESPONSE_CODE = FieldId::new(DNS, "extended_response_code", extended_response_code).names(&names::DNS_RESPONSE_CODES);
    /// The version of EDNS.
    pub const EDNS_VERSION = FieldId::new(DNS, "edns_version", decode::unsigned).detail();
    /// Whether the sender wants DNSSEC records.
    pub const DNSSEC_OK = FieldId::new(DNS, "dnssec_ok", decode::flag::<15>).detail();
}

const HEADER: usize = 12;

/// The longest a name can be, with the length before each label.
const MAX_NAME: usize = 255;

/// Record types with a layout of their own.
mod kind {
    pub const A: u16 = 1;
    pub const NS: u16 = 2;
    pub const CNAME: u16 = 5;
    pub const PTR: u16 = 12;
    pub const MX: u16 = 15;
    pub const TXT: u16 = 16;
    pub const AAAA: u16 = 28;
    pub const SRV: u16 = 33;
    pub const DNAME: u16 = 39;
    pub const OPT: u16 = 41;
    pub const SVCB: u16 = 64;
    pub const HTTPS: u16 = 65;
    pub const SPF: u16 = 99;
}

/// Decodes a name, such as `www.example.org`, and `.` for the root. The rest of a
/// compressed name is elsewhere in the message, so `message` must be all of it.
///
/// As in zone files, a dot or backslash within a label follows a backslash, and a
/// byte that is no printable ASCII is written as `\` and three decimal digits.
///
/// A name is given as raw bytes if it is too long, if it is cut short, or if it
/// refers to anything but an earlier place, which could go on forever.
pub fn name(message: &[u8], range: Range<usize>) -> Value<'_> {
    match read_name(message, range.start) {
        Some(name) => Value::Text(name.into()),
        None => decode::bytes(message, range),
    }
}

fn read_name(message: &[u8], start: usize) -> Option<String> {
    let mut text = String::new();
    let mut at = start;
    // Where the current run of labels started. Each must be before the last.
    let mut run = start;
    let mut total = 0;
    loop {
        let len = usize::from(*message.get(at)?);
        match len {
            0 => break,
            1..=0x3f => {
                let label = message.get(at + 1..at + 1 + len)?;
                total += 1 + len;
                // The end takes one more.
                if total >= MAX_NAME {
                    return None;
                }
                if !text.is_empty() {
                    text.push('.');
                }
                for &byte in label {
                    match byte {
                        b'.' | b'\\' => text.extend(['\\', byte.into()]),
                        b'!'..=b'~' => text.push(byte.into()),
                        _ => write!(text, "\\{byte:03}").ok()?,
                    }
                }
                at += 1 + len;
            }
            0xc0.. => {
                at = (len & 0x3f) << 8 | usize::from(*message.get(at + 1)?);
                if at >= run {
                    return None;
                }
                run = at;
            }
            _ => return None,
        }
    }
    if text.is_empty() {
        text.push('.');
    }
    Some(text)
}

/// Where the name at `at` ends. Does not look at what it refers to.
pub(crate) fn name_end(message: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let len = *message.get(at)?;
        at += 1;
        match len {
            0 => return Some(at),
            1..=0x3f => at += usize::from(len),
            0xc0.. => return (at < message.len()).then_some(at + 1),
            _ => return None,
        }
    }
}

/// Adds the header's part of the response code to the one in the OPT record.
fn extended_response_code(message: &[u8], range: Range<usize>) -> Value<'_> {
    match (message.get(3), message.get(range.clone())) {
        (Some(low), Some([high])) => (u16::from(*high) << 4 | u16::from(low & 0xf)).into(),
        _ => decode::bytes(message, range),
    }
}

/// A part of a message with records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Section {
    /// The answers.
    Answer,
    /// Which servers are responsible.
    Authority,
    /// What else may be useful, such as those servers' addresses.
    Additional,
}

/// A record of a message. See [`records`].
#[derive(Debug, Clone)]
pub struct Record<'a> {
    message: &'a [u8],
    section: Section,
    name: Range<usize>,
    data: Range<usize>,
}

impl<'a> Record<'a> {
    /// The part of the message that it is in.
    pub fn section(&self) -> Section {
        self.section
    }

    /// The name that it is about, in the form that [`name`] gives, or `None` if it
    /// is malformed.
    pub fn name(&self) -> Option<String> {
        read_name(self.message, self.name.start)
    }

    /// Its type, such as 1 for an IPv4 address.
    pub fn kind(&self) -> u16 {
        be16(self.message, self.name.end)
    }

    /// Its class: 1 for the Internet.
    pub fn class(&self) -> u16 {
        be16(self.message, self.name.end + 2)
    }

    /// How long it may be reused, in seconds.
    pub fn ttl(&self) -> u32 {
        let at = self.name.end;
        let high = u32::from(be16(self.message, at + 4));
        high << 16 | u32::from(be16(self.message, at + 6))
    }

    /// Its contents. Names in it can be compressed.
    pub fn data(&self) -> &'a [u8] {
        &self.message[self.data.clone()]
    }

    /// The address in an A or AAAA record.
    pub fn address(&self) -> Option<IpAddr> {
        match self.kind() {
            kind::A => Some(<[u8; 4]>::try_from(self.data()).ok()?.into()),
            kind::AAAA => Some(<[u8; 16]>::try_from(self.data()).ok()?.into()),
            _ => None,
        }
    }

    /// The name it leads to, if it has a [`TARGET`].
    pub fn target(&self) -> Option<String> {
        read_name(self.message, self.target_range()?.start)
    }

    fn target_range(&self) -> Option<Range<usize>> {
        let before = match self.kind() {
            kind::NS | kind::CNAME | kind::PTR | kind::DNAME => 0,
            kind::MX | kind::SVCB | kind::HTTPS => 2,
            kind::SRV => 6,
            _ => return None,
        };
        let start = self.data.start + before;
        let end = name_end(self.message, start)?;
        (end <= self.data.end).then_some(start..end)
    }

    fn list(&self, list: &mut FieldList<'_>) {
        let at = self.name.end;
        let data = self.data.clone();
        list.add(RECORD_NAME, self.name.clone());
        list.add(RECORD_TYPE, at..at + 2);
        let kind = self.kind();
        if kind == kind::OPT {
            list.add(EDNS_UDP_SIZE, at + 2..at + 4);
            list.add(EXTENDED_RESPONSE_CODE, at + 4..at + 5);
            list.add(EDNS_VERSION, at + 5..at + 6);
            list.add(DNSSEC_OK, at + 6..at + 8);
        } else {
            list.add(RECORD_CLASS, at + 2..at + 4);
            list.add(RECORD_TTL, at + 4..at + 8);
        }
        if let Some(target) = self.target_range() {
            let numbers = [PRIORITY, WEIGHT, PORT].into_iter();
            for (id, at) in numbers.zip((data.start..target.start).step_by(2)) {
                list.add(id, at..at + 2);
            }
            let rest = target.end..data.end;
            list.add(TARGET, target);
            if !rest.is_empty() {
                list.add(DATA, rest);
            }
            return;
        }
        match kind {
            kind::A | kind::AAAA if self.address().is_some() => list.add(ADDRESS, data),
            kind::TXT | kind::SPF => {
                let mut at = data.start;
                while at < data.end && !list.is_done() {
                    let end = at + 1 + usize::from(self.message[at]);
                    list.add(TEXT, at + 1..end.min(data.end));
                    at = end;
                }
            }
            _ if data.is_empty() => {}
            _ => list.add(DATA, data),
        }
    }
}

/// The records of a message, such as the bytes of a [`RESPONSE`]. Ends early if the
/// message does, or if it is malformed.
///
/// ```
/// # use std::collections::HashMap;
/// # use std::net::IpAddr;
/// # use mola_core::Tap;
/// # use mola_protocols::{dns, ethernet::Ethernet, ipv4::Ipv4, udp::Udp};
/// // The names that addresses were given for.
/// let names = Tap::new(HashMap::new()).graph(|g| {
///     g.start(Ethernet).then(Ipv4).then(Udp).then(dns::Dns).on(
///         dns::RESPONSE,
///         |names: &mut HashMap<IpAddr, String>, response| {
///             for record in dns::records(response.bytes) {
///                 if let (Some(address), Some(name)) = (record.address(), record.name()) {
///                     names.insert(address, name);
///                 }
///             }
///         },
///     );
/// });
/// ```
pub fn records(message: &[u8]) -> Records<'_> {
    let mut at = Some(HEADER);
    let mut left = [0; 3];
    if message.len() >= HEADER {
        for _ in 0..be16(message, 4) {
            at = at.and_then(|at| question(message, at));
            if at.is_none() {
                break;
            }
        }
        left = [6, 8, 10].map(|at| be16(message, at));
    }
    Records { message, at, left }
}

/// Where the question at `at` ends.
fn question(message: &[u8], at: usize) -> Option<usize> {
    let end = name_end(message, at)? + 4;
    (end <= message.len()).then_some(end)
}

/// The records of a message. Made by [`records`].
#[derive(Debug, Clone)]
pub struct Records<'a> {
    message: &'a [u8],
    /// Where the next one is, unless the message is malformed.
    at: Option<usize>,
    /// How many are left in each section.
    left: [u16; 3],
}

impl<'a> Iterator for Records<'a> {
    type Item = Record<'a>;

    fn next(&mut self) -> Option<Record<'a>> {
        let section = self.left.iter().position(|left| *left > 0)?;
        self.left[section] -= 1;
        let start = self.at.take()?;
        let end = name_end(self.message, start)?;
        // Type, class, time to live and length.
        let data = end + 10;
        if data > self.message.len() {
            return None;
        }
        let data = data..data + usize::from(be16(self.message, end + 8));
        if data.end > self.message.len() {
            return None;
        }
        self.at = Some(data.end);
        Some(Record {
            message: self.message,
            section: [Section::Answer, Section::Authority, Section::Additional][section],
            name: start..end,
            data,
        })
    }
}

fn list_fields(message: &[u8], list: &mut FieldList<'_>) {
    list.add(ID, 0..2);
    let flags = [
        IS_RESPONSE,
        OPCODE,
        AUTHORITATIVE,
        TRUNCATED,
        RECURSION_DESIRED,
        RECURSION_AVAILABLE,
        AUTHENTIC_DATA,
        CHECKING_DISABLED,
        RESPONSE_CODE,
    ];
    for id in flags {
        list.add(id, 2..4);
    }
    let counts = [
        QUESTION_COUNT,
        ANSWER_COUNT,
        AUTHORITY_COUNT,
        ADDITIONAL_COUNT,
    ];
    for (id, at) in counts.into_iter().zip((4..).step_by(2)) {
        list.add(id, at..at + 2);
    }
    if message.len() < HEADER {
        return;
    }
    let mut at = HEADER;
    for _ in 0..be16(message, 4) {
        let Some(end) = question(message, at) else {
            return;
        };
        list.add(QUESTION_NAME, at..end - 4);
        list.add(QUESTION_TYPE, end - 4..end - 2);
        list.add(QUESTION_CLASS, end - 2..end);
        if list.is_done() {
            return;
        }
        at = end;
    }
    let records = Records {
        message,
        at: Some(at),
        left: [6, 8, 10].map(|at| be16(message, at)),
    };
    for record in records {
        if list.is_done() {
            return;
        }
        record.list(list);
    }
}

/// The event for a message whose header is there.
fn event_of(message: &[u8]) -> EventId {
    match message[2] & 0x80 {
        0 => QUERY.id(),
        _ => RESPONSE.id(),
    }
}

/// The DNS dissector, for UDP and for TCP. Bound to port 53. For another port,
/// [bind](mola_core::Registry::bind) it to [`DNS`].
#[derive(Debug, Clone, Copy, Default)]
pub struct Dns;

impl Dns {
    /// The dissector, for a node of a graph: DNS in datagrams, such as UDP's.
    pub const fn new() -> Self {
        Self
    }

    /// The same for DNS in a stream, such as TCP's.
    pub const fn over_stream() -> DnsStream {
        DnsStream
    }
}

impl Protocol for Dns {
    type Kind = Self;

    fn dissector(self) -> Dissector {
        Dissector::packet(self)
    }
}

/// DNS in a stream, such as TCP's, for a node of a graph: see [`Dns::over_stream`].
#[derive(Debug, Clone, Copy, Default)]
pub struct DnsStream;

impl Protocol for DnsStream {
    type Kind = Dns;

    fn dissector(self) -> Dissector {
        Dissector::stream(Dns)
    }
}

impl PacketDissector for Dns {
    fn protocol(&self) -> ProtocolId {
        DNS
    }

    fn carries(&self) -> Option<&'static [Carries]> {
        Some(&[])
    }

    fn fields(&self) -> &'static [FieldId] {
        FIELDS
    }

    fn events(&self) -> &'static [EventId] {
        EVENTS
    }

    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        if data.len() < HEADER {
            return Err(DissectError::Truncated);
        }
        context.event(event_of(data), 0..data.len());
        Ok(Next::Done)
    }

    fn parse_fields(&self, data: &[u8], list: &mut FieldList<'_>) {
        list_fields(data, list);
    }
}

impl StreamProtocol for Dns {
    fn protocol(&self) -> ProtocolId {
        DNS
    }

    fn fields(&self) -> &'static [FieldId] {
        FIELDS
    }

    fn events(&self) -> &'static [EventId] {
        EVENTS
    }

    fn open(&self) -> Box<dyn StreamDissector> {
        Box::new(Conversation::default())
    }

    fn parse_fields(&self, _event: EventId, data: &[u8], list: &mut FieldList<'_>) {
        list_fields(data, list);
    }
}

/// The length that precedes each message in a stream.
const PREFIX: usize = 2;

/// Whether it is known where messages start, for each side.
#[derive(Debug, Default)]
struct Conversation {
    in_step: [bool; 2],
}

fn index(direction: Direction) -> usize {
    match direction {
        Direction::FromInitiator => 0,
        Direction::FromResponder => 1,
    }
}

/// Whether this could be the start of a message, for streams picked up in the
/// middle.
fn plausible(header: &[u8]) -> bool {
    let opcode = header[2] >> 3 & 0xf;
    let reserved = header[3] & 0x40;
    let records = [6, 8, 10].iter().any(|at| be16(header, *at) > 0);
    opcode <= 6 && reserved == 0 && matches!((be16(header, 4), records), (1, _) | (0, true))
}

impl StreamDissector for Conversation {
    fn data(
        &mut self,
        data: &[u8],
        context: &mut StreamContext<'_>,
    ) -> Result<usize, DissectError> {
        if data.len() < PREFIX + HEADER {
            return Ok(0);
        }
        let in_step = &mut self.in_step[index(context.direction())];
        let len = usize::from(be16(data, 0));
        let message = &data[PREFIX..];
        if !*in_step && (len < HEADER || !plausible(message)) {
            // Perhaps one starts with the next segment.
            return Ok(data.len());
        }
        if len < HEADER {
            return Err(DissectError::Invalid("message is too short"));
        }
        *in_step = true;
        let event = event_of(message);
        if context.wants(event) {
            if message.len() < len {
                return Ok(0);
            }
            context.event(event, PREFIX..PREFIX + len);
        }
        Ok(PREFIX + len)
    }

    fn gap(&mut self, direction: Direction, _len: u64) -> Resync {
        self.in_step[index(direction)] = false;
        Resync::Continue
    }
}
