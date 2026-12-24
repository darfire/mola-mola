//! The Hypertext Transfer Protocol, versions 1.0 and 1.1. [HTTP/2](crate::http2)
//! reports the same events, except those that only make sense here.
//!
//! [`REQUEST`] and [`RESPONSE`] happen once the head of a message is there: its
//! first line and its headers. Its body, if it has one, then comes in pieces, as
//! [`BODY`], without waiting for the rest or keeping any of it. [`END`] says that
//! the message is complete. [`header`] looks up a header by name.
//!
//! Bodies are passed on as they were sent, only without the chunked encoding:
//! decompressing them is up to the application.
//!
//! After a malformed message, such as one that does not have the length it says,
//! reading goes on at the next one that starts with a segment.
//!
//! Once a proxy turns a connection into a [`TUNNEL`], or both sides turn to another
//! protocol, such as WebSocket, with an [`UPGRADE`], the application decides how to
//! read what follows.

use std::collections::VecDeque;
use std::ops::Range;

use mola_core::Event;
use mola_core::{
    Direction, DissectError, EventId, FieldId, FieldList, Layer, Probe, ProtocolId, Resync,
    StreamContext, StreamDissector, StreamProtocol, Value, decode, fields,
};
use mola_core::{Dissector, Protocol};

/// HTTP/1.0 and HTTP/1.1.
pub const HTTP: ProtocolId = ProtocolId::new("http");

/// A client asks for something. The event's bytes are the head of the message, up to
/// and including the empty line.
pub const REQUEST: Event<Http> = Event::new(HTTP, "request");
/// A server answers. The event's bytes are as for [`REQUEST`]. Includes interim
/// responses, with a [status](STATUS) below 200, which another one follows.
pub const RESPONSE: Event<Http> = Event::new(HTTP, "response");
/// The next piece of a message's body, as the event's bytes. It belongs to the last
/// message from the same side. Has no fields.
pub const BODY: Event<Http> = Event::new(HTTP, "body");
/// A message is complete, with its body. The event's bytes are the headers that can
/// follow a chunked body, if any. Does not happen if the end of the message was not
/// seen, such as after a connection was reset.
pub const END: Event<Http> = Event::new(HTTP, "end");
/// A message does not say clearly where it ends: with more than one length, with a
/// length and a chunked encoding, or with a length that is no number. Programs that
/// disagree about it can be made to see different messages, known as request
/// smuggling. Comes after its [`REQUEST`] or [`RESPONSE`], with the same bytes and
/// fields.
pub const UNCLEAR_LENGTH: Event<Http> = Event::new(HTTP, "unclear_length");
/// A proxy agreed to a `CONNECT` request, so from now on the connection carries
/// whatever both sides like, most often TLS. The event's bytes and fields are those of
/// the request, whose [`TARGET`] says where the tunnel leads. They are empty if there
/// was no room to keep them.
///
/// What is in the tunnel is left alone unless a tap's graph follows it, with
/// [`Http::follow_connect`]. Nothing says what a tunnel carries, and its port is only a
/// hint: it is a [raw](mola_core::Raw) stream, read as the node after the raw one, or of
/// several, as the one it looks like.
///
/// ```
/// use mola_core::{Raw, Tap};
/// use mola_protocols::http::Http;
/// use mola_protocols::{ethernet, ipv4, tcp, tls};
///
/// Tap::new(Vec::new()).graph(|g| {
///     g.start(ethernet::ETHERNET)
///         .then(ipv4::IPV4)
///         .then(tcp::TCP)
///         .then(Http::new().follow_connect())
///         .then(Raw::new())
///         .then(tls::Tls::new())
///         .on(tls::CLIENT_HELLO, |names: &mut Vec<String>, hello| {
///             names.extend(hello.value(tls::SERVER_NAME).map(|name| name.to_string()));
///         });
/// });
/// ```
pub const TUNNEL: Event<Http> = Event::new(HTTP, "tunnel");
/// A server agreed to go on with another protocol in this connection, which the client
/// asked for with an `Upgrade` header. The event's bytes and fields are those of the
/// request. They are empty if there was no room to keep them.
///
/// As with [`TUNNEL`], what follows is left alone unless a callback asks for it. See
/// [`websocket`](crate::websocket) for an example.
pub const UPGRADE: Event<Http> = Event::new(HTTP, "upgrade");

const EVENTS: &[EventId] = &[
    REQUEST.id(),
    RESPONSE.id(),
    BODY.id(),
    END.id(),
    UNCLEAR_LENGTH.id(),
    TUNNEL.id(),
    UPGRADE.id(),
];

fields! {
    /// Every field of HTTP.
    pub const FIELDS;

    /// What a request wants done, such as `GET`.
    pub const METHOD = FieldId::new(HTTP, "method", decode::text);
    /// What a request is about: usually a path and query. The host is in a header.
    pub const TARGET = FieldId::new(HTTP, "target", decode::text);
    /// The version that the sender speaks: `1.0`, `1.1` or `2`.
    pub const VERSION = FieldId::new(HTTP, "version", decode::text);
    /// How it went, such as 200 if well.
    pub const STATUS = FieldId::new(HTTP, "status", decimal);
    /// The same in words, if the server says. Means nothing to clients.
    pub const REASON = FieldId::new(HTTP, "reason", decode::text).detail();
    /// The name of a header, as it was sent. Upper and lower case mean the same.
    pub const HEADER_NAME = FieldId::new(HTTP, "header_name", decode::text);
    /// The value of the header just before, without the spaces around it.
    pub const HEADER_VALUE = FieldId::new(HTTP, "header_value", unfolded);
}

/// The fields that HTTP/1.1, HTTP/2 and HTTP/3 have alike, each in its own form, in
/// this order.
pub(crate) const MESSAGE_FIELDS: [FieldId; 6] =
    [METHOD, TARGET, VERSION, STATUS, HEADER_NAME, HEADER_VALUE];

/// Those fields of the protocol of this layer, if it is a version of HTTP.
fn message_fields_of(protocol: ProtocolId) -> Option<&'static [FieldId; 6]> {
    VERSIONS
        .iter()
        .find_map(|(of, _, fields)| (*of == protocol).then_some(*fields))
}

/// Each version of HTTP, with the events and fields of its messages.
type Version = (ProtocolId, [EventId; 4], &'static [FieldId; 6]);

const VERSIONS: &[Version] = &[
    (
        HTTP,
        [REQUEST.id(), RESPONSE.id(), BODY.id(), END.id()],
        &MESSAGE_FIELDS,
    ),
    (
        crate::http2::HTTP2,
        crate::http2::MESSAGE_EVENTS,
        &crate::http2::MESSAGE_FIELDS,
    ),
    #[cfg(feature = "decrypt")]
    (
        crate::http3::HTTP3,
        crate::http3::MESSAGE_EVENTS,
        &crate::http3::MESSAGE_FIELDS,
    ),
];

/// The same event in each version of HTTP: of HTTP/1.1, HTTP/2 and, with the `decrypt`
/// feature, HTTP/3. Gives [`REQUEST`], [`RESPONSE`], [`BODY`] or [`END`] of any of
/// them; another event alone.
///
/// ```
/// use mola_core::{Notice, ProtocolEvent, Tap};
/// use mola_protocols::{http, http2, ipv4::Ipv4, tcp::Tcp};
///
/// assert_eq!(
///     http::every_version(http::REQUEST)[..2],
///     [http::REQUEST.id(), http2::REQUEST.id()]
/// );
/// // What they carry reads the same.
/// fn method(methods: &mut Vec<String>, request: &mut Notice<'_, ProtocolEvent<'_>>) {
///     methods.extend(http::value(request, http::METHOD).map(|m| m.to_string()));
/// }
/// let methods = Tap::new(Vec::new()).graph(|g| {
///     let tcp = g.start(Ipv4).then(Tcp);
///     tcp.branch().then(http::Http::new()).on(http::REQUEST, method);
///     tcp.branch().then(http2::Http2::new()).on(http2::REQUEST, method);
/// });
/// ```
pub fn every_version(event: impl Into<EventId>) -> Vec<EventId> {
    let event = event.into();
    let mut events = VERSIONS.iter().map(|(_, events, _)| events);
    match events.find_map(|events| events.iter().position(|e| *e == event)) {
        Some(at) => VERSIONS.iter().map(|(_, events, _)| events[at]).collect(),
        None => vec![event],
    }
}

/// A field of a message of any version of HTTP, named as HTTP/1.1's: [`METHOD`],
/// [`TARGET`], [`VERSION`], [`STATUS`], [`HEADER_NAME`] or [`HEADER_VALUE`]. Reads
/// the same field of HTTP/2 or HTTP/3 in their messages.
pub fn value<'a>(message: &'a Layer<'_>, field: FieldId) -> Option<Value<'a>> {
    message.value(same_field(message, field))
}

/// The field of the message's version that is the same as this one of HTTP/1.1.
fn same_field(message: &Layer<'_>, field: FieldId) -> FieldId {
    let at = MESSAGE_FIELDS.iter().position(|f| *f == field);
    let fields = message_fields_of(message.protocol);
    at.zip(fields).map_or(field, |(at, fields)| fields[at])
}

/// The value of the first header with this name, in a message or after its body, of any
/// version of HTTP. Upper and lower case mean the same.
///
/// ```
/// use mola_core::Tap;
/// use mola_protocols::{http, ipv4::Ipv4, tcp::Tcp};
///
/// Tap::new(Vec::new()).graph(|g| {
///     g.start(Ipv4)
///         .then(Tcp)
///         .then(http::Http::new())
///         .on(http::REQUEST, |hosts: &mut Vec<String>, request| {
///             if let Some(host) = http::header(request, "host") {
///                 hosts.push(host.to_string());
///             }
///         });
/// });
/// ```
pub fn header<'a>(message: &'a Layer<'_>, name: &str) -> Option<Value<'a>> {
    let mut found = None;
    let mut here = false;
    let (header_name, header_value) = (
        same_field(message, HEADER_NAME),
        same_field(message, HEADER_VALUE),
    );
    message.visit_fields(|field| {
        if found.is_some() {
            return;
        }
        if field.id() == header_name {
            here = matches!(field.value().borrowed(), Value::Text(text) if text.eq_ignore_ascii_case(name));
        } else if here && field.id() == header_value {
            found = Some(field.into_value());
        }
    });
    found
}

/// A number in decimal digits.
pub(crate) fn decimal(data: &[u8], range: Range<usize>) -> Value<'_> {
    match number(&data[range.clone()]) {
        Some(number) => number.into(),
        None => decode::text(data, range),
    }
}

/// Text that may go on in the next line, in an old way of writing long headers.
pub(crate) fn unfolded(data: &[u8], range: Range<usize>) -> Value<'_> {
    let bytes = &data[range.clone()];
    if !bytes.contains(&b'\n') {
        return decode::text(data, range);
    }
    let lines = bytes.split(|byte| *byte == b'\n').map(<[u8]>::trim_ascii);
    let lines: Vec<_> = lines.map(String::from_utf8_lossy).collect();
    lines.join(" ").into()
}

fn number(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0u64, |number, byte| {
        let digit = char::from(*byte).to_digit(10)?;
        number.checked_mul(10)?.checked_add(digit.into())
    })
}

/// Dissects HTTP/1.0 and HTTP/1.1.
#[derive(Debug, Clone, Copy, Default)]
pub struct Http {
    connect: bool,
    upgrade: bool,
}

impl Http {
    /// A node of a graph for it, that follows nothing that HTTP makes way for.
    pub const fn new() -> Self {
        Self {
            connect: false,
            upgrade: false,
        }
    }

    /// Reads what a `CONNECT` [tunnel](TUNNEL) carries, as the nodes after a
    /// [`Raw`](mola_core::Raw) node after this one.
    pub const fn follow_connect(self) -> Self {
        Self {
            connect: true,
            ..self
        }
    }

    /// Reads what comes after an [upgrade](UPGRADE): WebSocket as the node of that protocol
    /// after this one, if the request asks for it, or else as the nodes after this one.
    pub const fn follow_upgrade(self) -> Self {
        Self {
            upgrade: true,
            ..self
        }
    }
}

impl Protocol for Http {
    type Kind = Self;

    fn dissector(self) -> Dissector {
        Dissector::stream(self)
    }
}

impl StreamProtocol for Http {
    fn protocol(&self) -> ProtocolId {
        HTTP
    }

    fn fields(&self) -> &'static [FieldId] {
        FIELDS
    }

    fn events(&self) -> &'static [EventId] {
        EVENTS
    }

    fn opening_events(&self) -> &'static [EventId] {
        mola_core::events![TUNNEL, UPGRADE]
    }

    fn follows(&self) -> &'static [EventId] {
        match (self.connect, self.upgrade) {
            (true, true) => mola_core::events![TUNNEL, UPGRADE],
            (true, false) => mola_core::events![TUNNEL],
            (false, true) => mola_core::events![UPGRADE],
            (false, false) => &[],
        }
    }

    fn raw_openings(&self) -> &'static [EventId] {
        mola_core::events![TUNNEL]
    }

    /// WebSocket, for an upgrade to it.
    fn handed_over(&self, event: EventId, opening: &Layer<'_>) -> Option<ProtocolId> {
        let to = (event == UPGRADE)
            .then(|| header(opening, "upgrade"))
            .flatten()?;
        let websocket = matches!(to, Value::Text(to) if to.eq_ignore_ascii_case("websocket"));
        websocket.then_some(crate::websocket::WEBSOCKET)
    }

    fn probe(&self, data: &[u8]) -> Probe {
        let method = data.split(|byte| *byte == b' ').next().unwrap_or(data);
        let request = data.len() > method.len() && METHODS.contains(&method);
        if request || data.starts_with(RESPONSE_START) {
            return Probe::Likely;
        }
        let begun = METHODS.iter().any(|method| method.starts_with(data));
        match begun || RESPONSE_START.starts_with(data) {
            true => Probe::TooShort,
            false => Probe::No,
        }
    }

    fn open(&self) -> Box<dyn StreamDissector> {
        Box::new(Conversation::default())
    }

    fn parse_fields(&self, event: EventId, data: &[u8], list: &mut FieldList<'_>) {
        let from = if event == END {
            0
        } else if event == BODY {
            return;
        } else {
            match Start::read(data) {
                Start::Request(start) => {
                    list.add(METHOD, start.method);
                    list.add(TARGET, start.target);
                    list.add(VERSION, start.version);
                    start.end
                }
                Start::Response(start) => {
                    list.add(VERSION, start.version);
                    list.add(STATUS, start.status);
                    if !start.reason.is_empty() {
                        list.add(REASON, start.reason);
                    }
                    start.end
                }
                Start::Partial | Start::Other => return,
            }
        };
        for (name, value) in (Headers { data, at: from }) {
            if list.is_done() {
                break;
            }
            list.add(HEADER_NAME, name);
            list.add(HEADER_VALUE, value);
        }
    }
}

const RESPONSE_START: &[u8] = b"HTTP/1.";

/// Methods to recognize HTTP by on other ports.
const METHODS: [&[u8]; 15] = [
    b"GET",
    b"POST",
    b"HEAD",
    b"PUT",
    b"DELETE",
    b"OPTIONS",
    b"PATCH",
    b"CONNECT",
    b"TRACE",
    b"PROPFIND",
    b"PROPPATCH",
    b"REPORT",
    b"NOTIFY",
    b"SUBSCRIBE",
    b"M-SEARCH",
];

/// The longest method.
const MAX_METHOD: usize = 40;

/// The longest line with the size of a chunk.
const MAX_SIZE_LINE: usize = 4096;

/// Most requests whose answer is still to come, for each connection.
const MAX_WAITING: usize = 256;

/// The line that starts at `at`, without its end, and where the next one starts.
/// `None` if it is not all there.
fn line(data: &[u8], at: usize) -> Option<(Range<usize>, usize)> {
    let len = data.get(at..)?.iter().position(|byte| *byte == b'\n')?;
    let end = at + len;
    // Some senders leave out the `\r`, and receivers should not mind.
    let text = match data[at..end].last() {
        Some(b'\r') => at..end - 1,
        _ => at..end,
    };
    Some((text, end + 1))
}

fn trimmed(data: &[u8], mut range: Range<usize>) -> Range<usize> {
    while range.start < range.end && data[range.start].is_ascii_whitespace() {
        range.start += 1;
    }
    while range.start < range.end && data[range.end - 1].is_ascii_whitespace() {
        range.end -= 1;
    }
    range
}

/// The names and values of headers, up to the empty line. Leaves out lines that are
/// not headers.
pub(crate) struct Headers<'a> {
    pub data: &'a [u8],
    pub at: usize,
}

impl Iterator for Headers<'_> {
    type Item = (Range<usize>, Range<usize>);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let (text, mut next) = line(self.data, self.at)?;
            if text.is_empty() {
                return None;
            }
            let mut end = text.end;
            // Lines that start with a space belong to the one before.
            while matches!(self.data.get(next), Some(b' ' | b'\t')) {
                let Some((more, after)) = line(self.data, next) else {
                    break;
                };
                (end, next) = (more.end, after);
            }
            self.at = next;
            let colon = self.data[text.clone()].iter().position(|b| *b == b':');
            if let Some(colon) = colon.filter(|colon| *colon > 0) {
                let colon = text.start + colon;
                return Some((
                    trimmed(self.data, text.start..colon),
                    trimmed(self.data, colon + 1..end),
                ));
            }
        }
    }
}

/// The first line of a message.
enum Start {
    Request(RequestLine),
    Response(StatusLine),
    /// It may be one, once there is more of it.
    Partial,
    Other,
}

struct RequestLine {
    method: Range<usize>,
    target: Range<usize>,
    version: Range<usize>,
    /// Where the next line starts.
    end: usize,
}

struct StatusLine {
    version: Range<usize>,
    status: Range<usize>,
    reason: Range<usize>,
    end: usize,
}

/// A character that methods can have.
pub(crate) fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

impl Start {
    fn read(data: &[u8]) -> Self {
        let known = data.len().min(RESPONSE_START.len());
        if data[..known] == RESPONSE_START[..known] {
            return match line(data, 0) {
                Some((text, end)) => Self::status_line(data, text, end),
                None => Self::Partial,
            };
        }
        let len = data.iter().take_while(|byte| is_token(**byte)).count();
        if len == 0 || len > MAX_METHOD || data.get(len).is_some_and(|byte| *byte != b' ') {
            return Self::Other;
        }
        let Some((text, end)) = line(data, 0) else {
            return Self::Partial;
        };
        // What is between the first and the last space is the target, whatever it
        // has in it.
        let last = data[text.clone()].iter().rposition(|byte| *byte == b' ');
        let last = last.unwrap_or(0);
        let version = last + 1..text.end;
        if last <= len || !is_version(&data[version.clone()]) {
            return Self::Other;
        }
        Self::Request(RequestLine {
            method: 0..len,
            target: trimmed(data, len + 1..last),
            version: version.start + 5..version.end,
            end,
        })
    }

    fn status_line(data: &[u8], text: Range<usize>, end: usize) -> Self {
        let space = RESPONSE_START.len() + 1;
        let status = space + 1..space + 4;
        let sound = text.end >= status.end
            && is_version(&data[..space])
            && data[space] == b' '
            && number(&data[status.clone()]).is_some()
            && (text.end == status.end || data[status.end] == b' ');
        if !sound {
            return Self::Other;
        }
        Self::Response(StatusLine {
            version: 5..space,
            reason: trimmed(data, status.end..text.end),
            status,
            end,
        })
    }
}

fn is_version(text: &[u8]) -> bool {
    text.len() == 8 && text.starts_with(RESPONSE_START) && text[7].is_ascii_digit()
}

/// How a message says where its body ends.
#[derive(Debug, Clone, Copy, Default)]
struct Framing {
    length: Option<u64>,
    /// Whether it has a transfer encoding, and whether that is chunked.
    encoded: Option<bool>,
    unclear: bool,
}

impl Framing {
    fn read(data: &[u8], from: usize) -> Self {
        let mut framing = Self::default();
        for (name, value) in (Headers { data, at: from }) {
            let (name, value) = (&data[name], &data[value]);
            if name.eq_ignore_ascii_case(b"content-length") {
                // The same one several times over is fine.
                for part in value.split(|byte| *byte == b',') {
                    let length = number(part.trim_ascii());
                    framing.unclear |=
                        length.is_none() || framing.length.is_some() && framing.length != length;
                    framing.length = framing.length.or(length);
                }
            } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
                let last = value.rsplit(|byte| *byte == b',').next();
                let last = last.unwrap_or_default().trim_ascii();
                framing.encoded = Some(last.eq_ignore_ascii_case(b"chunked"));
            }
        }
        framing.unclear |= framing.length.is_some() && framing.encoded.is_some();
        framing
    }
}

/// What one side sends next.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum State {
    #[default]
    Head,
    /// So many more bytes of a body.
    Body(u64),
    /// A body that goes on until the connection closes.
    Rest,
    ChunkSize,
    /// So many more bytes of a chunk.
    Chunk(u64),
    /// The end of the line after a chunk.
    ChunkEnd,
    Trailers,
}

#[derive(Debug, Default)]
struct Side {
    state: State,
    /// Whether it is known where the next message starts.
    in_step: bool,
    /// How much of an incomplete head was searched for its end.
    searched: usize,
    /// Whether the body that comes next may not be there, as for an answer to a
    /// request that was not seen.
    doubtful: bool,
}

/// What an answer depends on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asked {
    Head,
    Connect,
    Upgrade,
    Other,
}

impl Asked {
    /// Whether the connection may then go on with something else.
    fn turns(&self) -> bool {
        matches!(self, Self::Connect | Self::Upgrade)
    }
}

#[derive(Debug, Default)]
struct Conversation {
    sides: [Side; 2],
    /// Requests that were not answered yet.
    waiting: VecDeque<Asked>,
    /// Whether requests were missed, so that it is not known which answer is whose.
    missed: bool,
}

fn index(direction: Direction) -> usize {
    match direction {
        Direction::FromInitiator => 0,
        Direction::FromResponder => 1,
    }
}

/// Where the empty line after some headers ends, looking from `from` on, a place that
/// may be in the middle of a line.
fn end_of_headers(data: &[u8], from: usize) -> Option<usize> {
    let mut at = from;
    loop {
        at += data.get(at..)?.iter().position(|byte| *byte == b'\n')? + 1;
        match data.get(at..)? {
            [b'\n', ..] => return Some(at + 1),
            [b'\r', b'\n', ..] => return Some(at + 2),
            _ => {}
        }
    }
}

impl Side {
    /// Finds the end of headers, without searching the same bytes again as more of
    /// them come.
    fn find_end(&mut self, data: &[u8]) -> Option<usize> {
        let end = end_of_headers(data, self.searched);
        self.searched = match end {
            Some(_) => 0,
            // An end may have started in the last bytes.
            None => data.len().saturating_sub(3).max(self.searched),
        };
        end
    }

    /// Reads the next bytes of a body, of which there are `left` more. Returns how
    /// many it used, and how many are left then.
    fn piece(left: u64, data: &[u8], context: &mut StreamContext<'_>) -> (usize, u64) {
        if context.wants(BODY) || context.wants(END) {
            let here = usize::try_from(left).unwrap_or(usize::MAX).min(data.len());
            context.event(BODY, 0..here);
            (here, left - here as u64)
        } else {
            let skipped = usize::try_from(left).unwrap_or(usize::MAX);
            (skipped, left - skipped as u64)
        }
    }
}

impl Conversation {
    fn head(
        &mut self,
        at: usize,
        data: &[u8],
        context: &mut StreamContext<'_>,
    ) -> Result<usize, DissectError> {
        let side = &mut self.sides[at];
        // Some senders put an empty line between messages.
        let blank = data.iter().take_while(|b| matches!(b, b'\r' | b'\n'));
        let blank = blank.count();
        if side.in_step && blank > 0 && side.searched == 0 {
            return Ok(blank);
        }
        if side.searched > 0 && !data[side.searched..].contains(&b'\n') {
            side.searched = data.len().saturating_sub(3).max(side.searched);
            return Ok(0);
        }
        let start = match Start::read(data) {
            // In the middle of a body, there can be text that starts like one.
            Start::Partial if !side.in_step && !data[0].is_ascii_uppercase() => {
                return Ok(data.len());
            }
            Start::Partial => {
                // Not its last bytes, which `find_end` must see again.
                side.searched = data.len().saturating_sub(3);
                return Ok(0);
            }
            // Some clients do not wait for the proxy's answer.
            Start::Other if side.in_step && self.waiting.back().is_some_and(Asked::turns) => {
                return Ok(0);
            }
            Start::Other if side.in_step => {
                return Err(DissectError::Invalid("not a message"));
            }
            // Perhaps one starts with the next segment.
            Start::Other => {
                side.searched = 0;
                return Ok(data.len());
            }
            start => start,
        };
        // The first line is there, which does not end the headers.
        let Some(end) = side.find_end(data) else {
            return Ok(0);
        };
        side.in_step = true;
        let head = &data[..end];
        let (event, lines) = match &start {
            Start::Request(line) => (REQUEST, line.end),
            Start::Response(line) => (RESPONSE, line.end),
            Start::Partial | Start::Other => return Ok(0),
        };
        let framing = Framing::read(head, lines);
        context.event(event, 0..end);
        if framing.unclear {
            context.event(UNCLEAR_LENGTH, 0..end);
        }
        let state = match start {
            Start::Request(line) => {
                let asked = match &data[line.method] {
                    b"HEAD" => Asked::Head,
                    b"CONNECT" => Asked::Connect,
                    _ if context.wants(UPGRADE) && asks_to_upgrade(head, line.end) => {
                        Asked::Upgrade
                    }
                    _ => Asked::Other,
                };
                if self.waiting.len() == MAX_WAITING {
                    self.waiting.clear();
                    self.missed = true;
                }
                if asked.turns() && (context.wants(TUNNEL) || context.wants(UPGRADE)) {
                    // With two at once, which is not allowed, it would not be clear
                    // which one is meant.
                    let only = !self.waiting.iter().any(Asked::turns);
                    context.forget();
                    if only {
                        context.remember(&data[..end], 0..end);
                    }
                }
                self.waiting.push_back(asked);
                request_body(framing)
            }
            Start::Response(line) => {
                let status = number(&data[line.status]).unwrap_or(0);
                let interim = (100..200).contains(&status) && status != 101;
                let asked = match interim {
                    true => None,
                    false => self.waiting.pop_front(),
                };
                let asked = asked.filter(|_| !self.missed);
                let tunnel = asked == Some(Asked::Connect) && status / 100 == 2;
                if status == 101 || tunnel {
                    context.event(END, end..end);
                    match asked {
                        _ if tunnel => context.hand_over(TUNNEL),
                        Some(Asked::Upgrade) => context.hand_over(UPGRADE),
                        _ => context.stop(),
                    }
                    return Ok(end);
                }
                self.sides[at].doubtful = asked.is_none();
                let none = status < 200 || matches!(status, 204 | 304);
                match none || asked == Some(Asked::Head) {
                    true => State::Body(0),
                    false => response_body(framing),
                }
            }
            Start::Partial | Start::Other => return Ok(0),
        };
        let side = &mut self.sides[at];
        side.state = state;
        if state == State::Body(0) {
            side.state = State::Head;
            context.event(END, end..end);
        }
        Ok(end)
    }
}

/// Whether a request offers to go on with another protocol. Its headers start at `at`.
fn asks_to_upgrade(head: &[u8], at: usize) -> bool {
    Headers { data: head, at }.any(|(name, _)| head[name].eq_ignore_ascii_case(b"upgrade"))
}

fn request_body(framing: Framing) -> State {
    match framing.encoded {
        Some(true) => State::ChunkSize,
        // It should not do that. There is no telling where it ends.
        Some(false) => State::Rest,
        None => State::Body(framing.length.unwrap_or(0)),
    }
}

fn response_body(framing: Framing) -> State {
    match (framing.encoded, framing.length) {
        (Some(true), _) => State::ChunkSize,
        (None, Some(length)) => State::Body(length),
        (Some(false), _) | (None, None) => State::Rest,
    }
}

/// The size at the start of a chunk. Anything may follow it after a semicolon.
fn chunk_size(line: &[u8]) -> Option<u64> {
    let size = line.split(|byte| *byte == b';').next()?.trim_ascii();
    if size.is_empty() {
        return None;
    }
    size.iter().try_fold(0u64, |size, byte| {
        let digit = char::from(*byte).to_digit(16)?;
        size.checked_mul(16)?.checked_add(digit.into())
    })
}

impl StreamDissector for Conversation {
    fn data(
        &mut self,
        data: &[u8],
        context: &mut StreamContext<'_>,
    ) -> Result<usize, DissectError> {
        self.next(data, context).or_else(|_| {
            context.malformed();
            self.lose(index(context.direction()));
            Ok(data.len())
        })
    }

    fn gap(&mut self, direction: Direction, len: u64) -> Resync {
        let at = index(direction);
        let side = &mut self.sides[at];
        side.searched = 0;
        side.doubtful = false;
        side.state = match side.state {
            State::Rest => State::Rest,
            State::Body(left) if len < left => State::Body(left - len),
            State::Body(left) if len == left => State::Head,
            State::Chunk(left) if len < left => State::Chunk(left - len),
            State::Chunk(left) if len == left => State::ChunkEnd,
            _ => {
                self.lose(at);
                return Resync::Continue;
            }
        };
        Resync::Continue
    }

    fn end(&mut self, context: &mut StreamContext<'_>) {
        let side = &self.sides[index(context.direction())];
        if side.state == State::Rest {
            context.event(END, 0..0);
        }
    }
}

impl Conversation {
    /// Notes that it is not known any more where this side's next message starts.
    fn lose(&mut self, at: usize) {
        self.sides[at] = Side::default();
        // There may have been requests, from whichever side.
        self.missed = true;
    }

    /// Reads the next part of a message. Returns how long it is.
    fn next(
        &mut self,
        data: &[u8],
        context: &mut StreamContext<'_>,
    ) -> Result<usize, DissectError> {
        let at = index(context.direction());
        let side = &mut self.sides[at];
        if std::mem::take(&mut side.doubtful) && data.starts_with(RESPONSE_START) {
            // Another answer already: the last one had no body after all.
            side.state = State::Head;
        }
        match side.state {
            State::Head => self.head(at, data, context),
            State::Body(left) => {
                let (used, left) = Side::piece(left, data, context);
                side.state = State::Body(left);
                if left == 0 {
                    side.state = State::Head;
                    context.event(END, used..used);
                }
                Ok(used)
            }
            State::Rest => {
                context.event(BODY, 0..data.len());
                Ok(data.len())
            }
            State::ChunkSize => {
                let Some((text, next)) = line(data, 0) else {
                    return match data.len() {
                        ..MAX_SIZE_LINE => Ok(0),
                        _ => Err(DissectError::Invalid("no size of a chunk")),
                    };
                };
                side.state = match chunk_size(&data[text]) {
                    Some(0) => State::Trailers,
                    Some(size) => State::Chunk(size),
                    None => return Err(DissectError::Invalid("no size of a chunk")),
                };
                Ok(next)
            }
            State::Chunk(left) => {
                let (used, left) = Side::piece(left, data, context);
                side.state = match left {
                    0 => State::ChunkEnd,
                    _ => State::Chunk(left),
                };
                Ok(used)
            }
            State::ChunkEnd => {
                let used = match data {
                    [b'\r', b'\n', ..] => 2,
                    [b'\n', ..] => 1,
                    [b'\r'] => return Ok(0),
                    _ => return Err(DissectError::Invalid("chunk does not end")),
                };
                side.state = State::ChunkSize;
                Ok(used)
            }
            State::Trailers => {
                let end = match data {
                    [b'\r', b'\n', ..] if side.searched == 0 => 2,
                    [b'\n', ..] if side.searched == 0 => 1,
                    _ => match side.find_end(data) {
                        Some(end) => end,
                        None => return Ok(0),
                    },
                };
                side.state = State::Head;
                context.event(END, 0..end);
                Ok(end)
            }
        }
    }
}
