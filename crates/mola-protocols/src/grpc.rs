//! gRPC: the messages of remote calls, each call in a stream of [HTTP/2](crate::http2).
//!
//! A tap's graph reads them after HTTP/2 that [opens its
//! streams](crate::http2::Http2::open_streams): HTTP/2 says that a stream is gRPC by its
//! `content-type`. One that does not say so is a [raw](mola_core::Raw) stream. What comes
//! after the last message says in `grpc-status` how the call went.
//!
//! ```
//! use mola_core::Tap;
//! use mola_protocols::{ethernet, grpc, http, http2, ipv4, tcp};
//!
//! Tap::new(Vec::new())
//!     .graph(|g| {
//!         g.start(ethernet::ETHERNET)
//!             .then(ipv4::IPV4)
//!             .then(tcp::TCP)
//!             .then(http2::Http2::new().open_streams())
//!             .then(grpc::Grpc::new());
//!     })
//!     .on(grpc::MESSAGE, |calls: &mut Vec<String>, message| {
//!         if let Some(method) = message.value(grpc::METHOD) {
//!             calls.push(format!("{method}: {} bytes", message.bytes.len()));
//!         }
//!     })
//!     .on(http2::END, |calls, end| {
//!         calls.extend(http::header(end, "grpc-status").map(|status| status.to_string()));
//!     });
//! ```
//!
//! Messages are most often in Protocol Buffers. [`protobuf`](crate::protobuf) reads them,
//! with their definitions or without.

use std::sync::Arc;

use mola_core::Event;
use mola_core::{
    Direction, DissectError, EventId, FieldId, Layer, ProtocolId, StreamContext, StreamDissector,
    StreamProtocol, decode, fields,
};
use mola_core::{Dissector, Protocol};

use crate::http;
use crate::messages::Message;

/// gRPC.
pub const GRPC: ProtocolId = ProtocolId::new("grpc");

/// A complete message. The event's bytes are the message itself.
pub const MESSAGE: Event<Grpc> = Event::new(GRPC, "message");
/// A complete message that is compressed, in the way that the header `grpc-encoding`
/// says. The event's bytes are as they were sent.
pub const COMPRESSED: Event<Grpc> = Event::new(GRPC, "compressed");
/// A message that is too long to [keep](mola_core::ConnectionLimits::stream_buffer). The
/// event's bytes are its beginning. The rest is left out.
pub const TOO_LONG: Event<Grpc> = Event::new(GRPC, "too_long");

fields! {
    /// Every field of gRPC.
    pub const FIELDS;

    /// The method that is called, such as `/shop.Cart/AddItem`. Every message has it, in
    /// either direction, unless it was not seen or is too long.
    pub const METHOD = FieldId::new(GRPC, "method", decode::text);
}

/// The longest method to remember with each stream.
const MAX_METHOD: usize = 400;

/// Dissects gRPC.
#[derive(Debug, Clone, Copy, Default)]
pub struct Grpc;

impl Grpc {
    /// A node of a graph for it.
    pub const fn new() -> Self {
        Self
    }
}

impl Protocol for Grpc {
    type Kind = Self;

    fn dissector(self) -> Dissector {
        Dissector::stream(self)
    }
}

impl StreamProtocol for Grpc {
    fn protocol(&self) -> ProtocolId {
        GRPC
    }

    fn fields(&self) -> &'static [FieldId] {
        FIELDS
    }

    fn events(&self) -> &'static [EventId] {
        mola_core::events![MESSAGE, COMPRESSED, TOO_LONG]
    }

    // There is no probing: the five bytes before a message look like anything.

    fn open(&self) -> Box<dyn StreamDissector> {
        Box::new(Conversation::default())
    }

    fn open_inside(&self, opening: &Layer<'_>) -> Option<Box<dyn StreamDissector>> {
        let method = http::header(opening, ":path")?.to_string();
        let method = (method.len() <= MAX_METHOD).then(|| method.into());
        Some(Box::new(Conversation {
            method,
            ..Conversation::default()
        }))
    }
}

/// What comes before each message: whether it is compressed, and its length.
const PREFIX: usize = 5;

#[derive(Debug, Default)]
struct Conversation {
    method: Option<Arc<str>>,
    /// The message that is not complete yet, how much is to come, and what it will be
    /// reported as.
    sides: [Option<(Message, usize, EventId)>; 2],
}

impl StreamDissector for Conversation {
    fn data(
        &mut self,
        data: &[u8],
        context: &mut StreamContext<'_>,
    ) -> Result<usize, DissectError> {
        if let Some(method) = &self.method {
            context.know(METHOD, Arc::clone(method));
        }
        let side = match context.direction() {
            Direction::FromInitiator => &mut self.sides[0],
            Direction::FromResponder => &mut self.sides[1],
        };
        let mut start = 0;
        let (mut message, left, event) = match side.take() {
            Some(message) => message,
            None => {
                let Some(&[compressed, a, b, c, d]) = data.first_chunk::<PREFIX>() else {
                    return Ok(0);
                };
                let event = match compressed {
                    0 => MESSAGE.id(),
                    1 => COMPRESSED.id(),
                    _ => return Err(DissectError::Invalid("not the start of a message")),
                };
                let len = u32::from_be_bytes([a, b, c, d]) as usize;
                let end = PREFIX.saturating_add(len);
                if !context.wants(event) && !context.wants(TOO_LONG) {
                    return Ok(end);
                }
                if end <= data.len() {
                    context.event(event, PREFIX..end);
                    return Ok(end);
                }
                start = PREFIX;
                (Message::default(), len, event)
            }
        };
        let len = left.min(data.len() - start);
        let end = start + len;
        message.add(&data[start..end], start..end, TOO_LONG.id(), context);
        match left == len {
            true => message.end(event, context),
            false => *side = Some((message, left - len, event)),
        }
        Ok(end)
    }
}
