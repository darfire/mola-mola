//! HTTP/2 (RFC 9113), which carries many requests at once in one connection.
//!
//! There are events at three levels, to be used together or not:
//!
//! - Frames: [`FRAME`] for each one as it was sent, and [`SETTINGS`], [`RESET`] and
//!   [`GOAWAY`] for what is in some of them.
//! - Streams: [`STREAM_START`] and [`STREAM_END`], and [`STREAM_DATA`] for what they
//!   carry. Callbacks for the first can say how to [read](mola_core::Notice::read_as)
//!   it.
//! - Messages: [`http::REQUEST`], [`http::RESPONSE`], [`http::BODY`] and [`http::END`],
//!   the same as for HTTP/1.1.
//!
//! [`Notice::stream_id`](mola_core::Notice::stream_id) says which stream an event is
//! about. It is 0 for what concerns the whole connection.
//!
//! Only frames can be read without having seen the start of the connection, since
//! headers are compressed with the help of those before them. The same goes for a side
//! that bytes went missing from: what it goes on sending is not read beyond frames,
//! except in the clear, where it takes up to the next frame that starts with a segment.
//!
//! A connection that starts as HTTP/1.1 and then changes to HTTP/2 is not read.

use std::collections::BTreeMap;
use std::ops::Range;

use mola_core::{
    Direction, DissectError, EventId, FieldId, FieldList, OnStreamData, Probe, ProtocolId, Resync,
    StreamContext, StreamDissector, StreamProtocol, Value, decode, fields,
};

use crate::hpack::Decoder;
use crate::{http, names};

/// HTTP/2.
pub const HTTP2: ProtocolId = ProtocolId::new("http2");

/// Happens for each frame, as soon as its header is there. The event's bytes are that
/// header. Takes nothing to be decompressed.
pub const FRAME: EventId = EventId::new(HTTP2, "frame");
/// One side says what it can take. The event's bytes are those settings. Does not happen
/// when the other side confirms them.
pub const SETTINGS: EventId = EventId::new(HTTP2, "settings");
/// One side gave up on a stream, for the reason in [`ERROR_CODE`]. Also happens for
/// streams that are over.
pub const RESET: EventId = EventId::new(HTTP2, "reset");
/// One side is about to close the connection: see [`ERROR_CODE`] and [`LAST_STREAM`].
pub const GOAWAY: EventId = EventId::new(HTTP2, "goaway");
/// A stream opens. The event's bytes are its first headers, usually those of a request,
/// as lines of a name, a colon and a value, the way HTTP/1.1 has them. That includes those
/// that say what is asked for, such as `:path`. [`http::header`] finds them too. They are
/// empty if there was no room to keep them.
///
/// A callback can say how to read what the stream carries, for example if it is a tunnel
/// or a protocol of your own:
///
/// ```
/// use mola_core::{Guess, Mola};
/// use mola_protocols::{http, http2, registry, tls};
///
/// Mola::new(registry())
///     .on(http2::STREAM_START, |_, stream| {
///         if http::header(stream, ":method") == Some("CONNECT".into()) {
///             stream.read_as(Guess);
///         }
///     })
///     .on(tls::CLIENT_HELLO, |tunneled: &mut usize, _| *tunneled += 1);
/// ```
pub const STREAM_START: EventId = EventId::new(HTTP2, "stream_start");
/// A stream is over: both sides sent all they had, or one of them gave up on it. Then the
/// event has an [`ERROR_CODE`]. Does not happen if the connection ended before that, or
/// if bytes went missing.
pub const STREAM_END: EventId = EventId::new(HTTP2, "stream_end");
/// The next bytes that one side sent in a stream, such as the body of a message.
pub const STREAM_DATA: OnStreamData = OnStreamData::new(HTTP2);

const EVENTS: &[EventId] = &[FRAME, SETTINGS, RESET, GOAWAY, STREAM_START, STREAM_END];

const SHARED: &[EventId] = &[http::REQUEST, http::RESPONSE, http::BODY, http::END];

fields! {
    /// Every field of HTTP/2.
    pub const FIELDS;

    /// How long a frame is, without its header.
    pub const LENGTH = FieldId::new(HTTP2, "length", decode::unsigned);
    /// What kind of frame it is.
    pub const TYPE = FieldId::new(HTTP2, "type", decode::unsigned).names(&names::HTTP2_FRAMES);
    /// The frame's flags. What they mean depends on its kind.
    pub const FLAGS = FieldId::new(HTTP2, "flags", decode::unsigned);
    /// Which stream the frame belongs to, or 0.
    pub const STREAM = FieldId::new(HTTP2, "stream", stream_number);
    /// Which setting this is.
    pub const SETTING = FieldId::new(HTTP2, "setting", decode::unsigned).names(&names::HTTP2_SETTINGS);
    /// The value of the setting just before.
    pub const SETTING_VALUE = FieldId::new(HTTP2, "setting_value", decode::unsigned);
    /// Why a stream or the connection ends.
    pub const ERROR_CODE = FieldId::new(HTTP2, "error_code", decode::unsigned).names(&names::HTTP2_ERRORS);
    /// The last of the other side's streams that was looked at. It can send later ones
    /// again elsewhere.
    pub const LAST_STREAM = FieldId::new(HTTP2, "last_stream", stream_number);
    /// More about why the connection ends, for whoever looks into it.
    pub const DEBUG_DATA = FieldId::new(HTTP2, "debug_data", decode::bytes).detail();
}

/// A number of 31 bits, after one that has no meaning.
fn stream_number(data: &[u8], range: Range<usize>) -> Value<'_> {
    u64::from(number(&data[range]) & 0x7fff_ffff).into()
}

fn number(bytes: &[u8]) -> u32 {
    let add = |number, byte: &u8| number << 8 | u32::from(*byte);
    bytes.iter().fold(0, add)
}

/// Dissects HTTP/2.
#[derive(Debug, Clone, Copy, Default)]
pub struct Http2;

impl StreamProtocol for Http2 {
    fn protocol(&self) -> ProtocolId {
        HTTP2
    }

    fn fields(&self) -> &'static [FieldId] {
        FIELDS
    }

    fn events(&self) -> &'static [EventId] {
        EVENTS
    }

    fn shared_events(&self) -> &'static [EventId] {
        SHARED
    }

    fn has_inner(&self) -> bool {
        true
    }

    fn probe(&self, data: &[u8]) -> Probe {
        let line = &PREFACE[..PREFACE_LINE];
        // The server can be first, with its settings.
        if data.starts_with(line) || first_settings(data) == Some(true) {
            Probe::Likely
        } else if data.starts_with(NO_SETTINGS) {
            Probe::Maybe
        } else if line.starts_with(data) || begins_settings(data) {
            Probe::TooShort
        } else {
            Probe::No
        }
    }

    fn open(&self) -> Box<dyn StreamDissector> {
        Box::new(Conversation::default())
    }

    fn parse_fields(&self, event: EventId, data: &[u8], list: &mut FieldList<'_>) {
        if event == FRAME {
            list.add(LENGTH, 0..3);
            list.add(TYPE, 3..4);
            list.add(FLAGS, 4..5);
            list.add(STREAM, 5..9);
        } else if event == SETTINGS {
            for at in (0..data.len() / SETTING_LEN).map(|i| i * SETTING_LEN) {
                list.add(SETTING, at..at + 2);
                list.add(SETTING_VALUE, at + 2..at + SETTING_LEN);
            }
        } else if event == RESET || event == STREAM_END {
            list.add(ERROR_CODE, 0..4);
        } else if event == GOAWAY {
            list.add(LAST_STREAM, 0..4);
            list.add(ERROR_CODE, 4..8);
            if data.len() > 8 {
                list.add(DEBUG_DATA, 8..data.len());
            }
        } else if event == STREAM_START {
            // Names can start with a colon here.
            let mut at = 0;
            while let Some((name, value, next)) = header_line(data, at) {
                if list.is_done() {
                    break;
                }
                list.add(http::HEADER_NAME, name);
                list.add(http::HEADER_VALUE, value);
                at = next;
            }
        } else if event != http::BODY {
            message_fields(event, data, list);
        }
    }
}

/// The header in the line that starts at `at`, as [`Headers`] writes them, and where the
/// next one starts.
fn header_line(data: &[u8], at: usize) -> Option<(Range<usize>, Range<usize>, usize)> {
    let len = data.get(at..)?.iter().position(|byte| *byte == b'\r')?;
    let end = at + len;
    let colon = data.get(at + 1..end)?.iter().position(|b| *b == b':')? + at + 1;
    Some((at..colon, colon + 2..end, end + 2))
}

/// The fields of a message, written by [`Headers::message`].
fn message_fields(event: EventId, data: &[u8], list: &mut FieldList<'_>) {
    let mut from = 0;
    if event != http::END {
        let Some(end) = data.iter().position(|byte| *byte == b'\r') else {
            return;
        };
        let line = &data[..end];
        let first = line.iter().position(|byte| *byte == b' ').unwrap_or(end);
        if event == http::REQUEST {
            let last = line.iter().rposition(|byte| *byte == b' ');
            let last = last.unwrap_or(end).max(first);
            list.add(http::METHOD, 0..first);
            list.add(http::TARGET, (first + 1).min(last)..last);
            list.add(http::VERSION, last + 1 + VERSION_AT..end);
        } else {
            list.add(http::VERSION, VERSION_AT..first);
            list.add(http::STATUS, first + 1..end);
        }
        from = end + 2;
    }
    for (name, value) in (http::Headers { data, at: from }) {
        if list.is_done() {
            break;
        }
        list.add(http::HEADER_NAME, name);
        list.add(http::HEADER_VALUE, value);
    }
}

/// Where the number is in `HTTP/2`.
const VERSION_AT: usize = 5;

/// What a client sends first. Its first line is chosen so that other servers do not
/// take it for a request.
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const PREFACE_LINE: usize = 16;

/// A frame of settings, without any.
const NO_SETTINGS: &[u8] = &[0, 0, 0, SETTINGS_FRAME, 0, 0, 0, 0, 0];

/// The length of a frame's header.
const HEADER: usize = 9;

const SETTING_LEN: usize = 6;

/// The longest frame that is waited for, if it is not of headers. Those that matter are
/// short.
const MAX_WAIT: usize = 16 << 10;

/// How much the headers of one message can count for, with 32 bytes more for each. Others
/// are left out.
const MAX_HEADERS: usize = 60_000;

/// How many streams of one connection are kept track of.
const MAX_STREAMS: usize = 10_000;

/// About what it takes to keep track of one.
const STREAM_MEMORY: usize = 32;

// Kinds of frames.
const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RST_STREAM: u8 = 3;
const SETTINGS_FRAME: u8 = 4;
const PUSH_PROMISE: u8 = 5;
const PING: u8 = 6;
const GOAWAY_FRAME: u8 = 7;
const CONTINUATION: u8 = 9;

// Their flags.
const ACK: u8 = 1;
const END_STREAM: u8 = 1;
const END_HEADERS: u8 = 4;
const PADDED: u8 = 8;
const PRIORITY: u8 = 0x20;

#[derive(Debug, Clone, Copy)]
struct Frame {
    kind: u8,
    flags: u8,
    stream: u32,
    /// How much of it is still to come.
    left: usize,
    /// How much of that only fills it up, once known.
    padding: Option<usize>,
}

impl Frame {
    /// Reads a frame's header, if it makes sense.
    fn read(data: &[u8]) -> Option<Self> {
        let header = data.first_chunk::<HEADER>()?;
        let frame = Self {
            kind: header[3],
            flags: header[4],
            stream: number(&header[5..]) & 0x7fff_ffff,
            left: number(&header[..3]) as usize,
            padding: None,
        };
        let sound = match frame.kind {
            SETTINGS_FRAME => {
                frame.stream == 0
                    && frame.left % SETTING_LEN == 0
                    && (frame.flags & ACK == 0 || frame.left == 0)
            }
            PING => frame.stream == 0 && frame.left == 8,
            GOAWAY_FRAME => frame.stream == 0 && frame.left >= 8,
            RST_STREAM => frame.stream != 0 && frame.left == 4,
            DATA | HEADERS | PUSH_PROMISE | CONTINUATION => frame.stream != 0,
            _ => true,
        };
        sound.then_some(frame)
    }

    fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

/// Whether the data starts with a frame of settings, and whether it has any that are
/// known, which is hardly by chance.
fn first_settings(data: &[u8]) -> Option<bool> {
    let frame = Frame::read(data).filter(|f| f.kind == SETTINGS_FRAME && f.left <= 100)?;
    let first = data.get(HEADER..HEADER + 2).filter(|_| frame.left > 0);
    Some(frame.flags == 0 && first.is_some_and(|id| matches!(number(id), 1..=9)))
}

/// Whether this could be the start of settings, but is too short to tell.
fn begins_settings(data: &[u8]) -> bool {
    let fits = |(i, byte): (usize, &u8)| match i {
        2 => byte % SETTING_LEN as u8 == 0 && (1..=100).contains(byte),
        3 => *byte == SETTINGS_FRAME,
        _ => *byte == 0,
    };
    data.len() < HEADER + 2 && data.iter().enumerate().all(fits)
}

/// Whether the data probably starts with a frame, when it is not known where one does.
fn looks_like_frame(data: &[u8]) -> bool {
    let sound = |data| Frame::read(data).filter(|f| f.kind <= CONTINUATION && f.left <= MAX_WAIT);
    let Some(frame) = sound(data) else {
        return false;
    };
    // So should what comes after it.
    let next = data.get(HEADER + frame.left..).unwrap_or_default();
    next.len() < HEADER || sound(next).is_some()
}

/// What is next from one side.
#[derive(Debug, Clone, Copy, Default)]
enum State {
    #[default]
    Start,
    /// A frame's header.
    Header,
    /// The rest of a frame.
    Payload(Frame),
    /// It is not known where the next frame starts.
    Lost,
}

/// Headers that are spread over several frames.
#[derive(Debug, Clone, Copy)]
struct Block {
    /// Which stream they are for.
    stream: u32,
    /// Which stream the frames are in.
    sent_in: u32,
    /// Whether that side then sends nothing more in the stream.
    last: bool,
    /// Whether it is a request that the server makes up, to send its answer early.
    pushed: bool,
}

#[derive(Debug)]
struct Side {
    state: State,
    /// Gone if its headers cannot be read any more.
    decoder: Option<Decoder>,
    block: Option<Block>,
}

impl Default for Side {
    fn default() -> Self {
        Self {
            state: State::default(),
            decoder: Some(Decoder::default()),
            block: None,
        }
    }
}

/// What is known of one side of a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Progress {
    /// More can come.
    Open,
    /// That was all.
    Done,
    /// Something was missed.
    Lost,
}

#[derive(Debug, Default)]
struct Conversation {
    sides: [Side; 2],
    /// Streams that are open, and how far each side is.
    streams: BTreeMap<u32, [Progress; 2]>,
    /// The highest numbers seen, of the streams that clients open and of the others.
    /// Those below that are not in `streams` are over.
    latest: [u32; 2],
    /// Memory that was counted.
    reserved: usize,
}

fn index(direction: Direction) -> usize {
    match direction {
        Direction::FromInitiator => 0,
        Direction::FromResponder => 1,
    }
}

/// The headers of one message, as lines.
#[derive(Debug, Default)]
struct Headers {
    /// Each as a name, a colon, a space, a value, and the end of the line.
    lines: Vec<u8>,
    /// Where the values are that say what the message is.
    method: Option<Range<usize>>,
    path: Option<Range<usize>>,
    authority: Option<Range<usize>>,
    status: Option<Range<usize>>,
    /// Whether some were not allowed.
    malformed: bool,
}

impl Headers {
    /// Adds a header. They can have anything in them, but must not look like several.
    fn add(&mut self, name: &[u8], value: &[u8]) {
        let plain = name.strip_prefix(b":").unwrap_or(name);
        if plain.is_empty() || !plain.iter().all(|byte| http::is_token(*byte)) {
            self.malformed = true;
            return;
        }
        self.lines.extend_from_slice(name);
        self.lines.extend_from_slice(b": ");
        let start = self.lines.len();
        self.lines.extend_from_slice(value);
        for byte in &mut self.lines[start..] {
            if matches!(byte, b'\r' | b'\n' | 0) {
                *byte = b' ';
                self.malformed = true;
            }
        }
        let place = start..self.lines.len();
        self.lines.extend_from_slice(b"\r\n");
        match name {
            b":method" => self.method = Some(place),
            b":path" => self.path = Some(place),
            b":authority" => self.authority = Some(place),
            b":status" => self.status = Some(place),
            _ => {}
        }
    }

    fn get(&self, place: &Option<Range<usize>>) -> &[u8] {
        place.clone().map_or(&[], |place| &self.lines[place])
    }

    /// The message as HTTP/1.1 would have it, without its first line if it has none.
    fn message(&self) -> Vec<u8> {
        let mut message = Vec::with_capacity(self.lines.len() + 32);
        let authority = self.get(&self.authority);
        if self.method.is_some() {
            // Without a path, it asks for a tunnel.
            let target = match &self.path {
                Some(_) => self.get(&self.path),
                None => authority,
            };
            for part in [self.get(&self.method), b" ", target, b" HTTP/2\r\n"] {
                message.extend_from_slice(part);
            }
            if !authority.is_empty() {
                message.extend_from_slice(b"host: ");
                message.extend_from_slice(authority);
                message.extend_from_slice(b"\r\n");
            }
        } else if self.status.is_some() {
            message.extend_from_slice(b"HTTP/2 ");
            message.extend_from_slice(self.get(&self.status));
            message.extend_from_slice(b"\r\n");
        }
        for line in self.lines.split_inclusive(|byte| *byte == b'\n') {
            let repeated = line.strip_prefix(b"host: ").map(<[u8]>::trim_ascii_end);
            let repeated = repeated.is_some_and(|host| host == authority);
            if line[0] != b':' && !repeated {
                message.extend_from_slice(line);
            }
        }
        message.extend_from_slice(b"\r\n");
        message
    }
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

    fn gap(&mut self, direction: Direction, _len: u64) -> Resync {
        self.lose(index(direction));
        Resync::Continue
    }

    fn end(&mut self, context: &mut StreamContext<'_>) {
        // What is not complete must not look like it is.
        let at = index(context.direction());
        for (stream, sides) in &mut self.streams {
            if sides[at] == Progress::Open {
                sides[at] = Progress::Lost;
                context.select(u64::from(*stream));
                context.reset_inner();
            }
        }
    }
}

impl Conversation {
    /// Notes that it is not known any more where this side's next frame starts.
    fn lose(&mut self, at: usize) {
        self.sides[at].state = State::Lost;
        self.lose_headers(at);
        for sides in self.streams.values_mut() {
            if sides[at] == Progress::Open {
                sides[at] = Progress::Lost;
            }
        }
        self.forget_finished();
    }

    /// Notes that this side's headers cannot be read any more.
    fn lose_headers(&mut self, at: usize) {
        self.sides[at].decoder = None;
        self.sides[at].block = None;
    }

    fn forget_finished(&mut self) {
        self.streams
            .retain(|_, sides| sides.contains(&Progress::Open));
    }

    /// Whether anybody wants more than frames.
    fn follows_streams(context: &StreamContext<'_>) -> bool {
        context.wants_opened(STREAM_START)
            || context.wants(STREAM_END)
            || SHARED.iter().any(|event| context.wants(*event))
    }

    /// Reads the next part. Returns how long it is.
    fn next(
        &mut self,
        data: &[u8],
        context: &mut StreamContext<'_>,
    ) -> Result<usize, DissectError> {
        let at = index(context.direction());
        match self.sides[at].state {
            State::Start => {
                if data.len() < PREFACE.len() && PREFACE.starts_with(data) {
                    return Ok(0);
                }
                if data.starts_with(PREFACE) {
                    self.sides[at].state = State::Header;
                    return Ok(PREFACE.len());
                }
                if data.len() < HEADER {
                    return Ok(0);
                }
                if first_settings(data).is_none() {
                    // It started earlier.
                    self.lose(at);
                    return self.next(data, context);
                }
                self.sides[at].state = State::Header;
                self.header(at, data, context)
            }
            State::Lost => {
                // Perhaps a frame starts with the next segment.
                if !looks_like_frame(data) {
                    return Ok(data.len());
                }
                self.sides[at].state = State::Header;
                self.header(at, data, context)
            }
            State::Header => self.header(at, data, context),
            State::Payload(frame) => self.payload(at, frame, data, context),
        }
    }

    fn header(
        &mut self,
        at: usize,
        data: &[u8],
        context: &mut StreamContext<'_>,
    ) -> Result<usize, DissectError> {
        if data.len() < HEADER {
            return Ok(0);
        }
        let frame = Frame::read(data).ok_or(DissectError::Invalid("not a frame"))?;
        context.select(frame.stream.into());
        context.event(FRAME, 0..HEADER);
        if let Some(block) = self.sides[at].block {
            // Nothing else may come before the rest of the headers.
            if frame.kind != CONTINUATION || frame.stream != block.sent_in {
                context.malformed();
                context.clear_kept();
                self.lose_headers(at);
            }
        }
        let follows = Self::follows_streams(context);
        let needed = match frame.kind {
            DATA => follows && self.progress(frame.stream, at) == Some(Progress::Open),
            HEADERS | PUSH_PROMISE => follows && self.sides[at].decoder.is_some(),
            CONTINUATION => self.sides[at].block.is_some(),
            RST_STREAM => follows || context.wants(RESET),
            SETTINGS_FRAME => !frame.has(ACK) && context.wants(SETTINGS),
            GOAWAY_FRAME => context.wants(GOAWAY),
            _ => false,
        };
        if !needed {
            if frame.kind == HEADERS && frame.has(END_STREAM) {
                // Nobody knows what they said.
                self.miss(frame.stream, at, context);
            }
            return Ok(HEADER + frame.left);
        }
        let waits = !matches!(frame.kind, DATA | HEADERS | PUSH_PROMISE | CONTINUATION);
        if waits && frame.left > MAX_WAIT {
            context.malformed();
            return Ok(HEADER + frame.left);
        }
        // There may be no more data to come for an empty one.
        if frame.left == 0 {
            self.payload(at, frame, &[], context)?;
        } else {
            self.sides[at].state = State::Payload(frame);
        }
        Ok(HEADER)
    }

    fn payload(
        &mut self,
        at: usize,
        frame: Frame,
        data: &[u8],
        context: &mut StreamContext<'_>,
    ) -> Result<usize, DissectError> {
        context.select(frame.stream.into());
        if frame.kind == DATA {
            return self.body(at, frame, data, context);
        }
        let Some(payload) = data.get(..frame.left) else {
            return Ok(0);
        };
        self.sides[at].state = State::Header;
        match frame.kind {
            SETTINGS_FRAME => context.event(SETTINGS, 0..payload.len()),
            GOAWAY_FRAME => context.event(GOAWAY, 0..payload.len()),
            RST_STREAM => {
                context.event(RESET, 0..payload.len());
                if self.streams.remove(&frame.stream).is_some() {
                    context.reset_inner();
                    context.event(STREAM_END, 0..payload.len());
                }
            }
            _ => self.headers(at, frame, payload, context)?,
        }
        Ok(payload.len())
    }

    /// Reads the next bytes of a frame of data.
    fn body(
        &mut self,
        at: usize,
        mut frame: Frame,
        data: &[u8],
        context: &mut StreamContext<'_>,
    ) -> Result<usize, DissectError> {
        let mut start = 0;
        let padding = match frame.padding {
            Some(padding) => padding,
            None if frame.has(PADDED) => {
                let too_long = DissectError::Invalid("more padding than there is room");
                let padding = usize::from(*data.first().ok_or(too_long)?);
                start = 1;
                frame.left -= 1;
                if padding > frame.left {
                    return Err(too_long);
                }
                padding
            }
            None => 0,
        };
        frame.padding = Some(padding);
        let len = (frame.left - padding).min(data.len() - start);
        let end = start + len;
        // It may be gone by now, if the other side gave up on it.
        let open = self.progress(frame.stream, at) == Some(Progress::Open);
        if open && len > 0 {
            if context.wants_inner() {
                context.inner().extend_from_slice(&data[start..end]);
                context.pass_on_inner();
            }
            context.event(http::BODY, start..end);
        }
        frame.left -= len;
        if frame.left > padding {
            self.sides[at].state = State::Payload(frame);
            return Ok(end);
        }
        self.sides[at].state = State::Header;
        if open && frame.has(END_STREAM) {
            context.event(http::END, end..end);
            self.finish(frame.stream, at, end, context);
        }
        // The rest only fills it up.
        Ok(end + padding)
    }

    /// Reads a frame with headers, or with more of them.
    fn headers(
        &mut self,
        at: usize,
        frame: Frame,
        payload: &[u8],
        context: &mut StreamContext<'_>,
    ) -> Result<(), DissectError> {
        let cut = DissectError::Invalid("headers cut short");
        let mut range = 0..payload.len();
        if frame.kind != CONTINUATION && frame.has(PADDED) {
            let padding = usize::from(*payload.first().ok_or(cut)?);
            range = 1..range.end.saturating_sub(padding);
        }
        if frame.kind == HEADERS && frame.has(PRIORITY) {
            range.start += 5;
        }
        let block = match (frame.kind, self.sides[at].block.take()) {
            (CONTINUATION, Some(block)) => block,
            (PUSH_PROMISE, _) => {
                let promised = payload.get(range.start..range.start + 4);
                range.start += 4;
                Block {
                    stream: number(promised.ok_or(cut)?) & 0x7fff_ffff,
                    sent_in: frame.stream,
                    last: false,
                    pushed: true,
                }
            }
            _ => Block {
                stream: frame.stream,
                sent_in: frame.stream,
                last: frame.has(END_STREAM),
                pushed: false,
            },
        };
        let part = payload.get(range.clone()).ok_or(cut)?;
        if frame.has(END_HEADERS) && context.kept().is_empty() {
            return self.block(at, block, part, range, context);
        }
        if !context.keep(range.clone()) {
            // Too long.
            context.malformed();
            context.clear_kept();
            self.lose_headers(at);
            return Ok(());
        }
        if frame.has(END_HEADERS) {
            let all = context.kept().to_vec();
            context.clear_kept();
            return self.block(at, block, &all, range, context);
        }
        self.sides[at].block = Some(block);
        Ok(())
    }

    /// Reads all the headers of a message. The last of them are at `range` in the data.
    fn block(
        &mut self,
        at: usize,
        block: Block,
        bytes: &[u8],
        range: Range<usize>,
        context: &mut StreamContext<'_>,
    ) -> Result<(), DissectError> {
        let Some(decoder) = &mut self.sides[at].decoder else {
            return Ok(());
        };
        let mut headers = Headers::default();
        let add = |header: crate::hpack::Header<'_>| headers.add(header.name, header.value);
        let read = decoder.decode(bytes, MAX_HEADERS, add);
        if headers.malformed || read != Ok(true) {
            context.malformed();
        }
        if read.is_err() || !self.reserve(context) {
            // Frames can still be read, and so can what is in the streams.
            self.lose_headers(at);
            if block.last {
                self.miss(block.stream, at, context);
            }
            return Ok(());
        }
        context.select(block.stream.into());
        let known = self.streams.contains_key(&block.stream);
        if !known && !self.start(at, block, &headers, range.clone(), context) {
            return Ok(());
        }
        if self.progress(block.stream, at) != Some(Progress::Open) {
            return Ok(());
        }
        let end = range.end;
        // Others come after the body.
        let event = match (&headers.method, &headers.status) {
            (Some(_), _) => Some(http::REQUEST),
            (None, Some(_)) => Some(http::RESPONSE),
            (None, None) => None,
        };
        if let Some(event) = event.filter(|event| context.wants(*event)) {
            context.event_about(event, &headers.message(), range.clone());
        }
        // Another answer follows those.
        let interim = headers.status.is_some() && headers.get(&headers.status).starts_with(b"1");
        if block.last || block.pushed || interim {
            if event.is_some() {
                context.event(http::END, end..end);
            } else if context.wants(http::END) {
                context.event_about(http::END, &headers.message(), range);
            }
        }
        if block.last {
            self.finish(block.stream, at, end, context);
        }
        Ok(())
    }

    /// Opens a stream. Returns whether it is followed.
    fn start(
        &mut self,
        at: usize,
        block: Block,
        headers: &Headers,
        range: Range<usize>,
        context: &mut StreamContext<'_>,
    ) -> bool {
        let latest = &mut self.latest[(block.stream % 2) as usize];
        let is_request = headers.method.is_some();
        if block.stream <= *latest
            || !is_request && headers.status.is_none()
            || self.streams.len() >= MAX_STREAMS
        {
            return false;
        }
        *latest = block.stream;
        let mut sides = [Progress::Open; 2];
        sides[1 - at] = match () {
            // The client has nothing to add.
            () if block.pushed => Progress::Done,
            // Its request was missed.
            () if !is_request => Progress::Lost,
            // There is no telling what the answer is.
            () if self.sides[1 - at].decoder.is_none() => Progress::Lost,
            () => Progress::Open,
        };
        self.streams.insert(block.stream, sides);
        if context.wants_opened(STREAM_START) {
            context.forget();
            if context.wants(STREAM_START) {
                context.remember(&headers.lines, range);
            }
            context.open_inner(STREAM_START);
            context.forget();
        }
        true
    }

    /// Counts the memory that this takes. Returns whether there is room.
    fn reserve(&mut self, context: &mut StreamContext<'_>) -> bool {
        let decoders = self.sides.iter().filter_map(|side| side.decoder.as_ref());
        // Small entries take more than they count for.
        let tables: usize = decoders.map(|decoder| decoder.memory() * 3 / 2).sum();
        let needed = tables + self.streams.len() * STREAM_MEMORY;
        let more = needed.saturating_sub(self.reserved);
        // Not for every little bit.
        let more = if more > 0 { more + 512 } else { 0 };
        let fits = more == 0 || context.reserve(more);
        if fits {
            self.reserved += more;
        }
        fits
    }

    fn progress(&self, stream: u32, at: usize) -> Option<Progress> {
        self.streams.get(&stream).map(|sides| sides[at])
    }

    /// Notes that this side sends nothing more in a stream, before `end`.
    fn finish(&mut self, stream: u32, at: usize, end: usize, context: &mut StreamContext<'_>) {
        let Some(sides) = self.streams.get_mut(&stream) else {
            return;
        };
        sides[at] = Progress::Done;
        context.end_inner();
        context.pass_on_inner();
        if sides.contains(&Progress::Open) {
            return;
        }
        let complete = !sides.contains(&Progress::Lost);
        self.streams.remove(&stream);
        context.reset_inner();
        if complete {
            context.event(STREAM_END, end..end);
        }
    }

    /// Notes that this side sends nothing more in a stream, but that some of it was
    /// missed.
    fn miss(&mut self, stream: u32, at: usize, context: &mut StreamContext<'_>) {
        let Some(sides) = self.streams.get_mut(&stream) else {
            return;
        };
        sides[at] = Progress::Lost;
        if !sides.contains(&Progress::Open) {
            self.streams.remove(&stream);
            context.select(stream.into());
            context.reset_inner();
        }
    }
}
