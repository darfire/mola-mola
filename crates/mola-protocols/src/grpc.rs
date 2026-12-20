//! gRPC: the messages of remote calls, each call in a stream of [HTTP/2](crate::http2).
//!
//! The application decides to read them, by the stream's headers. Those also have the
//! rest: the request's target says which method is called, and what comes after the last
//! message says in `grpc-status` how it went.
//!
//! ```
//! use mola_core::Mola;
//! use mola_protocols::{grpc, http, http2, registry};
//!
//! Mola::new(registry())
//!     .on(http2::STREAM_START, |calls: &mut Vec<String>, stream| {
//!         let kind = http::header(stream, "content-type").map(|kind| kind.to_string());
//!         if kind.is_some_and(|kind| kind.starts_with("application/grpc")) {
//!             stream.read_as(grpc::GRPC);
//!             calls.extend(http::header(stream, ":path").map(|path| path.to_string()));
//!         }
//!     })
//!     .on(grpc::MESSAGE, |calls, message| {
//!         calls.push(format!("{} bytes", message.bytes.len()));
//!     })
//!     .on(http::END, |calls, end| {
//!         calls.extend(http::header(end, "grpc-status").map(|status| status.to_string()));
//!     });
//! ```
//!
//! Messages are most often in Protocol Buffers, whose numbered fields
//! [`protobuf`](crate::protobuf) reads.

use mola_core::{
    Direction, DissectError, EventId, FieldId, ProtocolId, StreamContext, StreamDissector,
    StreamProtocol,
};

use crate::messages::Message;

/// gRPC.
pub const GRPC: ProtocolId = ProtocolId::new("grpc");

/// A complete message. The event's bytes are the message itself.
pub const MESSAGE: EventId = EventId::new(GRPC, "message");
/// A complete message that is compressed, in the way that the header `grpc-encoding`
/// says. The event's bytes are as they were sent.
pub const COMPRESSED: EventId = EventId::new(GRPC, "compressed");
/// A message that is too long to [keep](mola_core::ConnectionLimits::stream_buffer). The
/// event's bytes are its beginning. The rest is left out.
pub const TOO_LONG: EventId = EventId::new(GRPC, "too_long");

/// Dissects gRPC.
#[derive(Debug, Clone, Copy, Default)]
pub struct Grpc;

impl StreamProtocol for Grpc {
    fn protocol(&self) -> ProtocolId {
        GRPC
    }

    fn fields(&self) -> &'static [FieldId] {
        &[]
    }

    fn events(&self) -> &'static [EventId] {
        &[MESSAGE, COMPRESSED, TOO_LONG]
    }

    // There is no probing: the five bytes before a message look like anything.

    fn open(&self) -> Box<dyn StreamDissector> {
        Box::new(Conversation::default())
    }
}

/// What comes before each message: whether it is compressed, and its length.
const PREFIX: usize = 5;

#[derive(Debug, Default)]
struct Conversation {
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
                    0 => MESSAGE,
                    1 => COMPRESSED,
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
        message.add(&data[start..end], start..end, TOO_LONG, context);
        match left == len {
            true => message.end(event, context),
            false => *side = Some((message, left - len, event)),
        }
        Ok(end)
    }
}
