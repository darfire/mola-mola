//! WebSocket (RFC 6455): messages in both directions, most often between web pages and
//! servers.
//!
//! A WebSocket starts as an HTTP request, which says so: a tap's graph reads it after an
//! upgrade of HTTP/1.1, or in a stream of HTTP/2:
//!
//! ```
//! use mola_core::{Notice, ProtocolEvent, Tap};
//! use mola_protocols::{ethernet, http, http2, ipv4, tcp, websocket};
//!
//! fn text(messages: &mut Vec<String>, text: &mut Notice<'_, ProtocolEvent<'_>>) {
//!     messages.push(String::from_utf8_lossy(text.bytes).into_owned());
//! }
//! Tap::new(Vec::new()).graph(|g| {
//!     let tcp = g.start(ethernet::ETHERNET).then(ipv4::IPV4).then(tcp::TCP);
//!     (tcp.branch().then(http::Http::new().follow_upgrade()))
//!         .then(websocket::WebSocket::new())
//!         .on(websocket::TEXT, text);
//!     (tcp.branch().then(http2::Http2::new().open_streams()))
//!         .then(websocket::WebSocket::new())
//!         .on(websocket::TEXT, text);
//! });
//! ```
//!
//! After bytes went missing from a side, the rest of what it sends is not read.

use mola_core::Event;
use mola_core::{
    Direction, DissectError, EventId, FieldId, FieldList, ProtocolId, StreamContext,
    StreamDissector, StreamProtocol, decode, fields,
};
use mola_core::{Dissector, Protocol};

use crate::messages::Message;
use crate::{be16, names};

/// WebSocket.
pub const WEBSOCKET: ProtocolId = ProtocolId::new("websocket");

/// Happens for each frame, as soon as its header is there. The event's bytes are that
/// header. A message can take several.
pub const FRAME: Event<WebSocket> = Event::new(WEBSOCKET, "frame");
/// A complete message of text. The event's bytes are that text, in UTF-8 unless the
/// sender made a mistake.
pub const TEXT: Event<WebSocket> = Event::new(WEBSOCKET, "text");
/// A complete message of other data. The event's bytes are that data.
pub const BINARY: Event<WebSocket> = Event::new(WEBSOCKET, "binary");
/// A complete message that is compressed. The event's bytes are as they were sent,
/// but unmasked: with `permessage-deflate`, the only usual way, they are a DEFLATE stream
/// without its last four bytes, `00 00 ff ff`, that can refer to earlier messages.
pub const COMPRESSED: Event<WebSocket> = Event::new(WEBSOCKET, "compressed");
/// A message that is too long to [keep](mola_core::ConnectionLimits::stream_buffer). The
/// event's bytes are its beginning. The rest is left out.
pub const TOO_LONG: Event<WebSocket> = Event::new(WEBSOCKET, "too_long");
/// One side asks whether the other is still there. The event's bytes are what the
/// answer should have.
pub const PING: Event<WebSocket> = Event::new(WEBSOCKET, "ping");
/// The answer to a [`PING`].
pub const PONG: Event<WebSocket> = Event::new(WEBSOCKET, "pong");
/// One side is done. The event's bytes are its reason, if it gave one.
pub const CLOSE: Event<WebSocket> = Event::new(WEBSOCKET, "close");

const EVENTS: &[EventId] = &[
    FRAME.id(),
    TEXT.id(),
    BINARY.id(),
    COMPRESSED.id(),
    TOO_LONG.id(),
    PING.id(),
    PONG.id(),
    CLOSE.id(),
];

fields! {
    /// Every field of WebSocket.
    pub const FIELDS;

    /// Whether this is the last frame of a message.
    pub const FINAL = FieldId::new(WEBSOCKET, "final", decode::flag::<7>);
    /// Whether the message is compressed. Only its first frame says so.
    pub const IS_COMPRESSED = FieldId::new(WEBSOCKET, "is_compressed", decode::flag::<6>);
    /// What kind of frame it is.
    pub const OPCODE = FieldId::new(WEBSOCKET, "opcode", decode::bits::<0, 4>).names(&names::WEBSOCKET_OPCODES);
    /// Whether the frame's data is masked, as clients have to.
    pub const MASKED = FieldId::new(WEBSOCKET, "masked", decode::flag::<7>).detail();
    /// How much data the frame has.
    pub const LENGTH = FieldId::new(WEBSOCKET, "length", length);
    /// Why a side is done.
    pub const CLOSE_CODE = FieldId::new(WEBSOCKET, "close_code", decode::unsigned).names(&names::WEBSOCKET_CLOSE_CODES);
    /// The same in words.
    pub const CLOSE_REASON = FieldId::new(WEBSOCKET, "close_reason", decode::text);
}

/// The length, without the bit that shares its first byte.
fn length(data: &[u8], range: std::ops::Range<usize>) -> mola_core::Value<'_> {
    match range.len() {
        1 => decode::bits::<0, 7>(data, range),
        _ => decode::unsigned(data, range),
    }
}

/// Dissects WebSocket.
#[derive(Debug, Clone, Copy, Default)]
pub struct WebSocket;

impl WebSocket {
    /// A node of a graph for it.
    pub const fn new() -> Self {
        Self
    }
}

impl Protocol for WebSocket {
    type Kind = Self;

    fn dissector(self) -> Dissector {
        Dissector::stream(self)
    }
}

impl StreamProtocol for WebSocket {
    fn protocol(&self) -> ProtocolId {
        WEBSOCKET
    }

    fn fields(&self) -> &'static [FieldId] {
        FIELDS
    }

    fn events(&self) -> &'static [EventId] {
        EVENTS
    }

    // There is no probing: a frame's two bytes look like anything.

    fn open(&self) -> Box<dyn StreamDissector> {
        Box::new(Conversation::default())
    }

    fn parse_fields(&self, event: EventId, data: &[u8], list: &mut FieldList<'_>) {
        if event == FRAME {
            list.add(FINAL, 0..1);
            list.add(IS_COMPRESSED, 0..1);
            list.add(OPCODE, 0..1);
            list.add(MASKED, 1..2);
            let length = match data.get(1).map(|byte| byte & 0x7f) {
                Some(126) => 2..4,
                Some(127) => 2..10,
                _ => 1..2,
            };
            list.add(LENGTH, length);
        } else if event == CLOSE && data.len() >= 2 {
            list.add(CLOSE_CODE, 0..2);
            if data.len() > 2 {
                list.add(CLOSE_REASON, 2..data.len());
            }
        }
    }
}

// Kinds of frames.
const CONTINUATION: u8 = 0;
const TEXT_FRAME: u8 = 1;
const BINARY_FRAME: u8 = 2;
const CLOSE_FRAME: u8 = 8;
const PING_FRAME: u8 = 9;
const PONG_FRAME: u8 = 10;

/// The longest frame that is not part of a message.
const MAX_CONTROL: u64 = 125;

#[derive(Debug, Clone, Copy)]
struct Frame {
    last: bool,
    compressed: bool,
    opcode: u8,
    mask: Option<[u8; 4]>,
    /// How much of its data is still to come.
    left: u64,
}

impl Frame {
    /// Reads a frame's header, and returns its length too. `None` if it is incomplete.
    fn read(data: &[u8]) -> Result<Option<(Self, usize)>, DissectError> {
        let &[first, second, ..] = data else {
            return Ok(None);
        };
        let (extended, mut at) = match second & 0x7f {
            126 => (data.get(2..4).map(|_| u64::from(be16(data, 2))), 4),
            127 => (
                data.get(2..10)
                    .and_then(|bytes| bytes.try_into().ok())
                    .map(u64::from_be_bytes),
                10,
            ),
            short => (Some(short.into()), 2),
        };
        let Some(left) = extended else {
            return Ok(None);
        };
        let mask = match second & 0x80 != 0 {
            true => {
                let Some(mask) = data.get(at..).and_then(|rest| rest.first_chunk()) else {
                    return Ok(None);
                };
                at += 4;
                Some(*mask)
            }
            false => None,
        };
        let frame = Self {
            last: first & 0x80 != 0,
            compressed: first & 0x40 != 0,
            opcode: first & 0x0f,
            mask,
            left,
        };
        let sound = match frame.opcode {
            CONTINUATION | TEXT_FRAME | BINARY_FRAME => left >> 63 == 0,
            CLOSE_FRAME | PING_FRAME | PONG_FRAME => frame.last && left <= MAX_CONTROL,
            _ => false,
        };
        match sound && first & 0x30 == 0 {
            true => Ok(Some((frame, at))),
            false => Err(DissectError::Invalid("not a frame")),
        }
    }
}

#[derive(Debug, Default)]
struct Side {
    /// The frame whose data is next, if not a header.
    frame: Option<Frame>,
    /// The message that the frames are part of, and what it will be reported as.
    message: Option<(EventId, Message)>,
}

#[derive(Debug, Default)]
struct Conversation {
    sides: [Side; 2],
}

impl StreamDissector for Conversation {
    fn data(
        &mut self,
        data: &[u8],
        context: &mut StreamContext<'_>,
    ) -> Result<usize, DissectError> {
        let side = match context.direction() {
            Direction::FromInitiator => &mut self.sides[0],
            Direction::FromResponder => &mut self.sides[1],
        };
        let mut start = 0;
        let mut frame = match side.frame.take() {
            Some(frame) => frame,
            None => {
                let Some((frame, len)) = Frame::read(data)? else {
                    return Ok(0);
                };
                if frame.opcode >= CLOSE_FRAME {
                    return control(frame, len, data, context);
                }
                side.message = match (frame.opcode, side.message) {
                    (CONTINUATION, Some(message)) => Some(message),
                    (CONTINUATION, None) | (_, Some(_)) => {
                        return Err(DissectError::Invalid("not the frame that comes next"));
                    }
                    _ if frame.compressed => Some((COMPRESSED.id(), Message::default())),
                    (TEXT_FRAME, _) => Some((TEXT.id(), Message::default())),
                    _ => Some((BINARY.id(), Message::default())),
                };
                context.event(FRAME, 0..len);
                start = len;
                frame
            }
        };
        let Some((event, message)) = &mut side.message else {
            return Err(DissectError::Invalid("not in a message"));
        };
        let wanted = context.wants(*event) || context.wants(TOO_LONG);
        if !wanted {
            // Nobody needs to see the data.
            if frame.last {
                side.message = None;
            }
            let left = usize::try_from(frame.left).unwrap_or(usize::MAX);
            return Ok(start.saturating_add(left));
        }
        let here = data.len() - start;
        let len = usize::try_from(frame.left).map_or(here, |left| left.min(here));
        let end = start + len;
        let complete = len as u64 == frame.left;
        let alone = complete && frame.last && frame.opcode != CONTINUATION && start > 0;
        if alone && frame.mask.is_none() {
            // All of it is here as it is.
            context.event(*event, start..end);
            side.message = None;
            return Ok(end);
        }
        unmask(&mut frame.mask, &data[start..end], |part, at| {
            let range = start + at..start + at + part.len();
            message.add(part, range, TOO_LONG.id(), context);
        });
        frame.left -= len as u64;
        if !complete {
            side.frame = Some(frame);
        } else if frame.last {
            message.end(*event, context);
            side.message = None;
        }
        Ok(end)
    }
}

/// Reads a whole frame that is not part of a message.
fn control(
    mut frame: Frame,
    start: usize,
    data: &[u8],
    context: &mut StreamContext<'_>,
) -> Result<usize, DissectError> {
    let end = start + frame.left as usize;
    let Some(bytes) = data.get(start..end) else {
        return Ok(0);
    };
    context.event(FRAME, 0..start);
    let event = match frame.opcode {
        PING_FRAME => PING,
        PONG_FRAME => PONG,
        _ => CLOSE,
    };
    if bytes.is_empty() {
        context.event(event, start..end);
    }
    unmask(&mut frame.mask, bytes, |plain, _| {
        context.event_about(event, plain, start..end);
    });
    Ok(end)
}

/// How much is unmasked at a time. More than any control frame has.
const PART: usize = 4096;

/// Passes on the data without its mask, in parts, with where each starts. The mask is
/// then the one for what follows.
fn unmask(mask: &mut Option<[u8; 4]>, data: &[u8], mut out: impl FnMut(&[u8], usize)) {
    let Some(mask) = mask else {
        if !data.is_empty() {
            out(data, 0);
        }
        return;
    };
    let mut plain = [0; PART];
    for (i, part) in data.chunks(PART).enumerate() {
        let plain = &mut plain[..part.len()];
        for (at, (to, byte)) in plain.iter_mut().zip(part).enumerate() {
            *to = byte ^ mask[at % 4];
        }
        out(plain, i * PART);
    }
    mask.rotate_left(data.len() % 4);
}
