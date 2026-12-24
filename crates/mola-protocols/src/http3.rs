//! HTTP/3 (RFC 9114), which spreads the requests of a connection over the streams of
//! [QUIC](crate::quic).
//!
//! All of it is encrypted, so it takes the connection's secrets, and a graph with it after
//! QUIC, which reads what [`quic::DECRYPTED`](crate::quic::DECRYPTED) opens:
//!
//! ```
//! use mola_core::Tap;
//! use mola_protocols::keys::KeyLog;
//! use mola_protocols::{ethernet, http3, ipv4, quic, udp};
//!
//! let keys = KeyLog::new();
//! Tap::new(Vec::new())
//!     .graph(move |g| {
//!         g.start(ethernet::ETHERNET)
//!             .then(ipv4::IPV4)
//!             .then(udp::UDP)
//!             .then(quic::Quic::with_keys(keys))
//!             .then(http3::Http3::new());
//!     })
//!     .on(http3::REQUEST, |paths: &mut Vec<String>, request| {
//!         paths.extend(request.value(http3::TARGET).map(|path| path.to_string()));
//!     });
//! ```
//!
//! As for [HTTP/2](crate::http2), there are events at three levels:
//!
//! - Frames: [`FRAME`] for each one as it was sent, and [`SETTINGS`] and [`GOAWAY`] for what
//!   is in some of them.
//! - Streams: [`STREAM_START`] and [`STREAM_END`], and [`STREAM_DATA`] for what they carry.
//!   A graph reads it with [`Http3::open_streams`].
//! - Messages: [`REQUEST`], [`RESPONSE`], [`BODY`] and [`END`], like HTTP/1.1's, with
//!   fields of their own. [`http::every_version`], [`http::value`] and [`http::header`]
//!   work with those of every version.
//!
//! [`Notice::stream_id`](mola_core::Notice::stream_id) says which of QUIC's streams an event is
//! about. That of one that is cut off comes from there: see
//! [`quic::RESET`](crate::quic::RESET).
//!
//! Headers are compressed with the help of others, which can come later. Then everything in the
//! stream from there on waits for those, within
//! [limits](mola_core::ConnectionLimits::stream_buffer), and its events come with a later
//! packet. What servers send without a request is not read.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use mola_core::Event;
use mola_core::{
    Direction, DissectError, EventId, FieldId, FieldList, Form, Layer, OnStreamData, ProtocolId,
    Rest, StreamContext, StreamDissector, StreamProtocol, decode, fields,
};
use mola_core::{Dissector, Protocol};

use crate::headers::{Headers, MAX_HEADERS, header_fields, message_fields};
use crate::qpack::{Read, Table};
use crate::quic::{is_one_way, number, varint};
use crate::{http, names, tls};

/// HTTP/3.
pub const HTTP3: ProtocolId = ProtocolId::new("http3");

/// Happens for each frame, as soon as its header is there. The event's bytes are that
/// header.
pub const FRAME: Event<Http3> = Event::new(HTTP3, "frame");
/// One side says what it can take. The event's bytes are those settings.
pub const SETTINGS: Event<Http3> = Event::new(HTTP3, "settings");
/// One side is about to close the connection: see [`LAST_STREAM`].
pub const GOAWAY: Event<Http3> = Event::new(HTTP3, "goaway");
/// A stream opens for a request. The event's bytes are its headers, as for
/// [HTTP/2](crate::http2::STREAM_START). A callback can say how to read what the stream
/// carries in the same way, for example if it is gRPC.
pub const STREAM_START: Event<Http3> = Event::new(HTTP3, "stream_start");
/// A stream is over: both sides sent all they had. Does not happen if one of them cut it off,
/// or if bytes went missing.
pub const STREAM_END: Event<Http3> = Event::new(HTTP3, "stream_end");
/// The next bytes that one side sent in a stream, such as the body of a message.
pub const STREAM_DATA: OnStreamData<Http3> = OnStreamData::of(HTTP3);

/// A client asks for something, as [`http::REQUEST`] does in HTTP/1.1, with the same
/// fields in HTTP/3's: the event's bytes are the head of the message, written as
/// HTTP/1.1 writes it.
pub const REQUEST: Event<Http3> = Event::new(HTTP3, "request");
/// A server answers, as [`http::RESPONSE`] does in HTTP/1.1. The event's bytes are as
/// for [`REQUEST`].
pub const RESPONSE: Event<Http3> = Event::new(HTTP3, "response");
/// The next piece of a message's body, as the event's bytes. Has no fields.
pub const BODY: Event<Http3> = Event::new(HTTP3, "body");
/// A message is complete, with its body. The event's bytes are its trailing headers, if
/// any.
pub const END: Event<Http3> = Event::new(HTTP3, "end");

/// The events of messages, in the order of [`http::every_version`].
pub(crate) const MESSAGE_EVENTS: [EventId; 4] = [REQUEST.id(), RESPONSE.id(), BODY.id(), END.id()];

/// The fields of messages, in the order of HTTP's.
pub(crate) const MESSAGE_FIELDS: [FieldId; 6] =
    [METHOD, TARGET, VERSION, STATUS, HEADER_NAME, HEADER_VALUE];

const EVENTS: &[EventId] = &[
    FRAME.id(),
    SETTINGS.id(),
    GOAWAY.id(),
    STREAM_START.id(),
    STREAM_END.id(),
    REQUEST.id(),
    RESPONSE.id(),
    BODY.id(),
    END.id(),
];

fields! {
    /// Every field of HTTP/3.
    pub const FIELDS;

    /// What a request wants done, such as `GET`: its `:method`.
    pub const METHOD = FieldId::new(HTTP3, "method", decode::text);
    /// What a request is about: its `:path`, or for a tunnel its `:authority`.
    pub const TARGET = FieldId::new(HTTP3, "target", decode::text);
    /// The version: `3`.
    pub const VERSION = FieldId::new(HTTP3, "version", decode::text);
    /// How it went, such as 200 if well: the `:status`.
    pub const STATUS = FieldId::new(HTTP3, "status", http::decimal);
    /// The name of a header. Those that say what is asked for start with a colon.
    pub const HEADER_NAME = FieldId::new(HTTP3, "header_name", decode::text);
    /// The value of the header just before.
    pub const HEADER_VALUE = FieldId::new(HTTP3, "header_value", http::unfolded);

    /// What kind of frame it is. Some have no meaning, so that nobody gets used to only the
    /// known ones.
    pub const TYPE = FieldId::new(HTTP3, "type", number).names(&names::HTTP3_FRAMES);
    /// How long a frame is, without its header.
    pub const LENGTH = FieldId::new(HTTP3, "length", number);
    /// Which setting this is.
    pub const SETTING = FieldId::new(HTTP3, "setting", number).names(&names::HTTP3_SETTINGS);
    /// The value of the setting just before.
    pub const SETTING_VALUE = FieldId::new(HTTP3, "setting_value", number);
    /// From a server, the first of the client's streams that it does not look at any more. The
    /// client can send that one and later ones again elsewhere.
    pub const LAST_STREAM = FieldId::new(HTTP3, "last_stream", number);
}

/// Dissects HTTP/3. See the [module](self) for how to ask for it.
#[derive(Debug, Clone, Copy, Default)]
pub struct Http3 {
    streams: bool,
}

impl Http3 {
    /// A node of a graph for it, that reads nothing that its streams carry.
    pub const fn new() -> Self {
        Self { streams: false }
    }

    /// Reads what each [stream](STREAM_START) carries: gRPC as the node of that protocol
    /// after this one, if its headers say so, or else as the nodes after a
    /// [`Raw`](mola_core::Raw) node after this one.
    pub const fn open_streams(self) -> Self {
        Self { streams: true }
    }
}

impl Protocol for Http3 {
    type Kind = Self;

    fn dissector(self) -> Dissector {
        Dissector::stream(self)
    }
}

impl StreamProtocol for Http3 {
    fn protocol(&self) -> ProtocolId {
        HTTP3
    }

    fn fields(&self) -> &'static [FieldId] {
        FIELDS
    }

    fn events(&self) -> &'static [EventId] {
        EVENTS
    }

    fn form(&self) -> Form {
        Form::MultiStream
    }

    fn has_inner(&self) -> bool {
        true
    }

    fn opening_events(&self) -> &'static [EventId] {
        mola_core::events![STREAM_START]
    }

    fn follows(&self) -> &'static [EventId] {
        match self.streams {
            true => mola_core::events![STREAM_START],
            false => &[],
        }
    }

    fn raw_openings(&self) -> &'static [EventId] {
        mola_core::events![STREAM_START]
    }

    /// WebSocket or gRPC, for a stream whose headers say so.
    fn handed_over(&self, event: EventId, opening: &Layer<'_>) -> Option<ProtocolId> {
        (event == STREAM_START)
            .then(|| crate::http2::in_stream(opening))
            .flatten()
    }

    fn open(&self) -> Box<dyn StreamDissector> {
        Box::new(Conversation::default())
    }

    /// Goes by the protocol that both sides agreed on. Drafts had names such as `h3-29`.
    fn open_inside(&self, opening: &Layer<'_>) -> Option<Box<dyn StreamDissector>> {
        let name = tls::value(opening, tls::ALPN)?.to_string();
        (name == "h3" || name.starts_with("h3-")).then(|| self.open())
    }

    fn parse_fields(&self, event: EventId, data: &[u8], list: &mut FieldList<'_>) {
        let mut at = 0;
        let mut next = || {
            let start = at;
            varint(data, &mut at).map(|_| start..at)
        };
        if event == FRAME || event == SETTINGS {
            let [first, second] = match event == FRAME {
                true => [TYPE, LENGTH],
                false => [SETTING, SETTING_VALUE],
            };
            while let (Some(one), Some(other)) = (next(), next()) {
                list.add(first, one);
                list.add(second, other);
            }
        } else if event == GOAWAY {
            list.add(LAST_STREAM, next().unwrap_or(0..0));
        } else if event == STREAM_START {
            list.renaming(&http::MESSAGE_FIELDS, &MESSAGE_FIELDS, |list| {
                header_fields(data, list)
            });
        } else if event != BODY && event != STREAM_END {
            let http = http::every_version(event)[0];
            list.renaming(&http::MESSAGE_FIELDS, &MESSAGE_FIELDS, |list| {
                message_fields(http, data, list);
            });
        }
    }
}

/// The longest frame that is waited for, if it is not of headers. Those that matter are short.
const MAX_WAIT: usize = 16 << 10;

/// How many streams of one connection are kept track of.
const MAX_STREAMS: usize = 10_000;

/// About what it takes to keep track of one.
const STREAM_MEMORY: usize = size_of::<(u64, Stream)>() * 3 / 2;

// Kinds of frames.
const DATA: u64 = 0;
const HEADERS: u64 = 1;
const SETTINGS_FRAME: u64 = 4;
const GOAWAY_FRAME: u64 = 7;

/// The setting that says how large the table for headers can be.
const TABLE_CAPACITY: u64 = 1;

/// What a stream is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A request and its response.
    Request,
    /// Goes one way, and starts with a number that says what for.
    Unknown,
    /// Has frames about the connection.
    Control,
    /// Has the changes of the table for headers.
    Table,
    Ignored,
}

#[derive(Debug)]
struct Stream {
    kind: Kind,
    /// Whether its first headers were seen.
    open: bool,
    /// What each side sends.
    halves: [Half; 2],
}

/// How far the messages of one side are.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Progress {
    /// No headers yet, but perhaps of an interim response.
    #[default]
    Waiting,
    /// The body can follow.
    Body,
    /// Other headers came after that. Nothing else can.
    Trailers,
    /// That was all.
    Done,
    /// Something was missed, or makes no sense.
    Lost,
}

#[derive(Debug, Clone, Copy, Default)]
enum State {
    /// A frame's header comes next.
    #[default]
    Header,
    /// The rest of a frame that matters, with its kind and how much of it.
    Payload(u64, u64),
    /// The rest of one that does not.
    Skip(u64),
}

#[derive(Debug, Default)]
struct Half {
    state: State,
    progress: Progress,
    /// What was not read yet.
    left: Vec<u8>,
    /// Whether that starts with headers that refer to some that did not come yet.
    blocked: bool,
    /// Whether nothing comes after that.
    ended: bool,
    /// Whether it cannot be read any more.
    gone: bool,
}

/// What all streams share.
#[derive(Debug)]
struct Shared {
    /// What each side refers to in its headers. Gone if some of that was missed.
    tables: [Option<Table>; 2],
    /// How large the table of each side can be, once the other one said so.
    capacity: [Option<usize>; 2],
    /// Which streams wait for a side's table.
    blocked: [BTreeSet<u64>; 2],
    /// Whether some of them may go on.
    changed: [bool; 2],
    /// Whether anybody wants more than frames.
    follows: bool,
    /// Memory that was counted.
    reserved: usize,
}

#[derive(Debug, Default)]
struct Conversation {
    streams: BTreeMap<u64, Stream>,
    shared: Option<Box<Shared>>,
}

impl Shared {
    fn new(context: &StreamContext<'_>) -> Self {
        Self {
            tables: [Some(Table::default()), Some(Table::default())],
            capacity: [None; 2],
            blocked: Default::default(),
            changed: [false; 2],
            follows: context.wants_opened(STREAM_START)
                || context.wants(STREAM_END)
                || MESSAGE_EVENTS.iter().any(|event| context.wants(*event)),
            reserved: 0,
        }
    }

    /// Counts the memory for the tables and this many streams. Returns whether there is room.
    fn reserve(&mut self, streams: usize, context: &mut StreamContext<'_>) -> bool {
        // Small entries take more than they count for.
        let tables: usize = self.tables.iter().flatten().map(Table::memory).sum();
        let needed = size_of::<Self>() + tables * 3 / 2 + streams * STREAM_MEMORY;
        if needed <= self.reserved {
            return true;
        }
        // Not for every little bit.
        let more = needed - self.reserved + 512;
        let fits = context.reserve(more);
        self.reserved += if fits { more } else { 0 };
        fits
    }
}

impl StreamDissector for Conversation {
    /// Everything comes in pieces of streams.
    fn data(
        &mut self,
        _data: &[u8],
        _context: &mut StreamContext<'_>,
    ) -> Result<usize, DissectError> {
        Err(DissectError::Invalid("not in several streams"))
    }

    fn piece(
        &mut self,
        id: u64,
        bytes: &[u8],
        rest: Rest,
        context: &mut StreamContext<'_>,
    ) -> Result<(), DissectError> {
        let at = match context.direction() {
            Direction::FromInitiator => 0,
            Direction::FromResponder => 1,
        };
        // Streams that a server opens both ways have no use.
        if id & 3 == 1 {
            return Ok(());
        }
        self.unblock(at, context);
        let new = || Box::new(Shared::new(context));
        let shared = self.shared.get_or_insert_with(new);
        if !self.streams.contains_key(&id) {
            if rest == Rest::Lost {
                return Ok(());
            }
            let count = self.streams.len() + 1;
            if count > MAX_STREAMS || !shared.reserve(count, context) {
                // The rest of it would make no sense later.
                context.stop();
                return Ok(());
            }
        }
        let stream = self.streams.entry(id).or_insert_with(|| Stream::new(id));
        context.select(id);
        stream.halves[at].ended |= rest != Rest::Open;
        if rest == Rest::Lost {
            stream.lose(at, context);
        } else {
            stream.take(id, at, bytes, shared, context);
        }
        // Without all of it, what follows cannot be known.
        if stream.kind == Kind::Table && stream.halves[at].gone {
            shared.tables[at] = None;
            shared.changed[at] = true;
        }
        if stream.is_over(id, at) {
            self.streams.remove(&id);
        }
        self.unblock(at, context);
        Ok(())
    }
}

impl Conversation {
    /// Goes on with the streams of one side that waited for its table.
    fn unblock(&mut self, at: usize, context: &mut StreamContext<'_>) {
        let Some(shared) = &mut self.shared else {
            return;
        };
        if !std::mem::take(&mut shared.changed[at]) {
            return;
        }
        let streams = self.streams.len();
        if shared.tables[at].is_some() && !shared.reserve(streams, context) {
            shared.tables[at] = None;
        }
        for id in std::mem::take(&mut shared.blocked[at]) {
            let Some(stream) = self.streams.get_mut(&id) else {
                continue;
            };
            context.select(id);
            stream.halves[at].blocked = false;
            stream.go_on(id, at, NOT_HERE, shared, context);
            if stream.is_over(id, at) {
                self.streams.remove(&id);
            }
        }
    }
}

/// For bytes that came in an earlier packet.
const NOT_HERE: usize = usize::MAX;

/// Where `range` is in the current data, if that starts after `old` bytes.
fn place(range: Range<usize>, old: usize) -> Range<usize> {
    range.start.saturating_sub(old)..range.end.saturating_sub(old)
}

impl Stream {
    fn new(id: u64) -> Self {
        Self {
            kind: match is_one_way(id) {
                true => Kind::Unknown,
                false => Kind::Request,
            },
            open: false,
            halves: Default::default(),
        }
    }

    /// Whether nothing more comes from anyone who can send. `at` is one that does.
    fn is_over(&self, id: u64, at: usize) -> bool {
        let over = |half: &Half| half.ended && !half.blocked;
        match is_one_way(id) {
            true => over(&self.halves[at]),
            false => self.halves.iter().all(over),
        }
    }

    /// Takes in the next bytes of one side.
    fn take(
        &mut self,
        id: u64,
        at: usize,
        bytes: &[u8],
        shared: &mut Shared,
        context: &mut StreamContext<'_>,
    ) {
        let half = &mut self.halves[at];
        if half.gone {
            return;
        }
        let old = half.left.len();
        if old > 0 {
            if self.keep(at, bytes, context) && !self.halves[at].blocked {
                self.go_on(id, at, old, shared, context);
            }
            return;
        }
        // Usually there is nothing to copy.
        match self.read(id, at, bytes, 0, shared, context) {
            Ok(used) => {
                if self.keep(at, &bytes[used..], context) {
                    self.finish(at, bytes.len(), context);
                }
            }
            Err(_) => self.malformed(at, context),
        }
    }

    /// Reads what was kept, whose first `old` bytes came earlier.
    fn go_on(
        &mut self,
        id: u64,
        at: usize,
        old: usize,
        shared: &mut Shared,
        context: &mut StreamContext<'_>,
    ) {
        let mut left = std::mem::take(&mut self.halves[at].left);
        match self.read(id, at, &left, old, shared, context) {
            Ok(used) => {
                let end = place(0..left.len(), old).end;
                context.release(used);
                match used == left.len() {
                    true => left = Vec::new(),
                    false => drop(left.drain(..used)),
                }
                self.halves[at].left = left;
                self.finish(at, end, context);
            }
            Err(_) => {
                self.halves[at].left = left;
                self.malformed(at, context);
            }
        }
    }

    /// Keeps bytes for later. Returns whether there was room.
    fn keep(&mut self, at: usize, bytes: &[u8], context: &mut StreamContext<'_>) -> bool {
        if bytes.is_empty() {
            return true;
        }
        let half = &mut self.halves[at];
        let fits = half.left.len() + bytes.len() <= context.buffer_limit();
        if !fits || !context.reserve(bytes.len()) {
            self.malformed(at, context);
            return false;
        }
        half.left.extend_from_slice(bytes);
        true
    }

    fn malformed(&mut self, at: usize, context: &mut StreamContext<'_>) {
        context.malformed();
        self.lose(at, context);
    }

    /// Gives up on what one side sends.
    fn lose(&mut self, at: usize, context: &mut StreamContext<'_>) {
        let half = &mut self.halves[at];
        half.gone = true;
        half.blocked = false;
        context.release(std::mem::take(&mut half.left).len());
        self.miss(at, context);
    }

    /// Notes that the rest of one side's message is not known.
    fn miss(&mut self, at: usize, context: &mut StreamContext<'_>) {
        if self.kind == Kind::Request && self.halves[at].progress != Progress::Done {
            self.halves[at].progress = Progress::Lost;
            context.lose_inner();
        }
    }

    /// Reads as much as it can. Returns how much that was.
    fn read(
        &mut self,
        id: u64,
        at: usize,
        data: &[u8],
        old: usize,
        shared: &mut Shared,
        context: &mut StreamContext<'_>,
    ) -> Result<usize, DissectError> {
        let mut used = 0;
        loop {
            let rest = &data[used..];
            let next = match self.kind {
                Kind::Ignored => return Ok(data.len()),
                Kind::Table => {
                    let Some(table) = &mut shared.tables[at] else {
                        return Ok(data.len());
                    };
                    let len = table.update(rest)?;
                    shared.changed[at] |= len > 0;
                    return Ok(used + len);
                }
                Kind::Unknown => {
                    let mut len = 0;
                    let kind = varint(rest, &mut len);
                    self.kind = match kind {
                        None => return Ok(used),
                        Some(0) => Kind::Control,
                        Some(2) if shared.follows => Kind::Table,
                        Some(_) => Kind::Ignored,
                    };
                    Some(len)
                }
                Kind::Request | Kind::Control => {
                    self.frame(id, at, data, used, old, shared, context)?
                }
            };
            match next {
                Some(len) => used += len,
                None => return Ok(used),
            }
        }
    }

    /// Reads the next part of a frame, from `from` on. Returns how long it is, or `None` if
    /// that is not complete.
    #[allow(clippy::too_many_arguments)]
    fn frame(
        &mut self,
        id: u64,
        at: usize,
        data: &[u8],
        from: usize,
        old: usize,
        shared: &mut Shared,
        context: &mut StreamContext<'_>,
    ) -> Result<Option<usize>, DissectError> {
        let rest = &data[from..];
        let is_request = self.kind == Kind::Request;
        let half = &mut self.halves[at];
        let (kind, len) = match half.state {
            State::Header => {
                let mut len = 0;
                let (Some(kind), Some(left)) = (varint(rest, &mut len), varint(rest, &mut len))
                else {
                    return Ok(None);
                };
                context.event_about(FRAME, &rest[..len], place(from..from + len, old));
                let needed = match kind {
                    DATA | HEADERS if is_request => {
                        shared.follows && !matches!(half.progress, Progress::Lost)
                    }
                    SETTINGS_FRAME => !is_request,
                    GOAWAY_FRAME => !is_request && context.wants(GOAWAY),
                    _ => false,
                };
                let limit = match kind {
                    DATA => u64::MAX,
                    HEADERS => context.buffer_limit() as u64,
                    _ => MAX_WAIT as u64,
                };
                half.state = match needed && left <= limit {
                    true => State::Payload(kind, left),
                    false => State::Skip(left),
                };
                if needed && left > limit {
                    context.malformed();
                    self.miss(at, context);
                }
                return Ok(Some(len));
            }
            State::Skip(left) => {
                let len = left.min(rest.len() as u64);
                half.state = match left - len {
                    0 => State::Header,
                    left => State::Skip(left),
                };
                return Ok((left == 0 || len > 0).then_some(len as usize));
            }
            State::Payload(DATA, left) => {
                let len = left.min(rest.len() as u64);
                if left > 0 && len == 0 {
                    return Ok(None);
                }
                if half.progress != Progress::Body {
                    return Err(DissectError::Invalid("a body without headers"));
                }
                half.state = match left - len {
                    0 => State::Header,
                    left => State::Payload(DATA, left),
                };
                let len = len as usize;
                if len > 0 {
                    if context.wants_inner() {
                        context.inner().extend_from_slice(&rest[..len]);
                        context.pass_on_inner();
                    }
                    context.event_about(BODY, &rest[..len], place(from..from + len, old));
                }
                return Ok(Some(len));
            }
            State::Payload(kind, len) => (kind, len as usize),
        };
        let Some(payload) = rest.get(..len) else {
            return Ok(None);
        };
        let place = place(from..from + len, old);
        match kind {
            HEADERS => {
                if !self.headers(at, payload, place, shared, context) {
                    self.halves[at].blocked = true;
                    shared.blocked[at].insert(id);
                    return Ok(None);
                }
            }
            SETTINGS_FRAME => {
                let mut next = 0;
                // Without that one, there is no table.
                let mut capacity = 0;
                while next < payload.len() {
                    let setting = varint(payload, &mut next);
                    let value = varint(payload, &mut next).ok_or(DissectError::Truncated)?;
                    if setting == Some(TABLE_CAPACITY) {
                        capacity = value.min(u32::MAX.into()) as usize;
                    }
                }
                // It is about what the other side sends. Streams of that are read again when
                // more comes from there.
                shared.capacity[1 - at] = Some(capacity);
                shared.changed[1 - at] = true;
                context.event_about(SETTINGS, payload, place);
            }
            _ => context.event_about(GOAWAY, payload, place),
        }
        self.halves[at].state = State::Header;
        Ok(Some(len))
    }

    /// Reads all the headers in a frame. Returns `false` if they have to wait.
    fn headers(
        &mut self,
        at: usize,
        section: &[u8],
        place: Range<usize>,
        shared: &mut Shared,
        context: &mut StreamContext<'_>,
    ) -> bool {
        let mut headers = Headers::default();
        let add = |header: crate::hpack::Header<'_>| headers.add(header.name, header.value);
        // Many do not need the table.
        let mut none = Table::default();
        let has_table = shared.tables[at].is_some();
        let table = shared.tables[at].as_mut().unwrap_or(&mut none);
        let read = table.decode(section, shared.capacity[at], MAX_HEADERS, add);
        match read {
            Ok(Read::Blocked) if has_table => return false,
            Err(_) | Ok(Read::Blocked) => {
                context.malformed();
                self.miss(at, context);
                return true;
            }
            Ok(Read::Some) => context.malformed(),
            Ok(Read::All) if headers.malformed => context.malformed(),
            Ok(Read::All) => {}
        }
        let half = &mut self.halves[at];
        let event = match (&headers.method, &headers.status) {
            (Some(_), _) => REQUEST,
            (None, Some(_)) => RESPONSE,
            (None, None) => END,
        };
        // Other headers can only come after the body.
        let fits = match event == END {
            true => half.progress == Progress::Body,
            false => half.progress == Progress::Waiting,
        };
        if !fits {
            context.malformed();
            self.miss(at, context);
            return true;
        }
        // Another answer follows those.
        let interim = headers.get(&headers.status).starts_with(b"1");
        half.progress = match event == END {
            true => Progress::Trailers,
            false if interim => Progress::Waiting,
            false => Progress::Body,
        };
        if !std::mem::replace(&mut self.open, true) && context.wants_opened(STREAM_START) {
            context.forget();
            if context.wants(STREAM_START) {
                context.remember(&headers.lines, place.clone());
            }
            context.open_inner(STREAM_START);
            context.forget();
        }
        if context.wants(event) {
            context.event_about(event, &headers.message(b"HTTP/3"), place.clone());
        }
        if interim {
            context.event_about(END, &[], place.end..place.end);
        }
        true
    }

    /// Ends what one side sends, if that was all, before `end`.
    fn finish(&mut self, at: usize, end: usize, context: &mut StreamContext<'_>) {
        let half = &mut self.halves[at];
        let is_request = self.kind == Kind::Request;
        if !half.ended || half.blocked || half.gone || !is_request {
            return;
        }
        let whole = half.left.is_empty() && matches!(half.state, State::Header);
        match half.progress {
            Progress::Body if whole => context.event_about(END, &[], end..end),
            Progress::Trailers if whole => {}
            Progress::Lost | Progress::Done => return,
            Progress::Waiting if whole => return self.miss(at, context),
            _ => return self.malformed(at, context),
        }
        half.progress = Progress::Done;
        context.end_inner();
        context.pass_on_inner();
        if self.halves.iter().all(|h| h.progress == Progress::Done) {
            context.reset_inner();
            context.event_about(STREAM_END, &[], end..end);
        }
    }
}
