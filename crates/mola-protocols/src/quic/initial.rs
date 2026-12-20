//! Reads the first packets of each side, for the hellos of TLS in them.

use std::fmt;

use mola_core::StreamContext;

use super::assembly::Assembly;
use super::keys::{Opened, PacketKeys};
use super::{Header, Kind, SHARED, varint};
use crate::tls::{self, CLIENT, CLIENT_HELLO, MESSAGE_HEADER, RETRY_RANDOM, SERVER, SERVER_HELLO};

/// The most that the hellos of one side can take.
const MAX_HELLOS: usize = 16 << 10;

/// Frames that these packets can have.
mod frame {
    pub const PADDING: u64 = 0;
    pub const PING: u64 = 1;
    pub const ACK: u64 = 2;
    pub const ACK_WITH_MARKS: u64 = 3;
    pub const CRYPTO: u64 = 6;
}

/// What is known of the hellos.
#[derive(Debug, Default)]
pub(super) struct Initial {
    state: Option<Box<State>>,
    /// Whether the server had the client start again, which it did not do yet.
    retry: bool,
    /// Whether nothing more is to be read.
    over: bool,
}

struct State {
    /// The client's and the server's.
    keys: [PacketKeys; 2],
    /// What they are made from, and what they were made from before the server had the client
    /// start again.
    id: Vec<u8>,
    before: Option<Vec<u8>>,
    /// What the client wants to be known by.
    source: Vec<u8>,
    /// Which side is the client.
    client: usize,
    /// What each side sent, by side.
    sides: [Side; 2],
    client_hello: bool,
    /// Whether the server accepted it.
    accepted: bool,
}

#[derive(Debug, Default)]
struct Side {
    stream: Assembly,
    /// The packet number to expect.
    next: u64,
    /// Whether it cannot be followed any more.
    lost: bool,
}

impl fmt::Debug for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("State")
            .field("client", &self.client)
            .field("sides", &self.sides)
            .finish_non_exhaustive()
    }
}

impl Initial {
    /// Whether no hello that is wanted can come any more.
    pub fn is_over(&self, context: &StreamContext<'_>) -> bool {
        self.over || !SHARED.iter().any(|event| context.wants(*event))
    }

    /// Reads no more, and gives back its memory.
    fn finish(&mut self, context: &mut StreamContext<'_>) {
        self.over = true;
        if let Some(state) = self.state.take() {
            context.release(state.memory());
        }
    }

    /// Takes note of a packet with keys from the handshake. The client needs the server's
    /// hello for those, so nothing more comes after that. The server can have sent some
    /// while its hello got lost.
    pub fn beyond(&mut self, at: usize, context: &mut StreamContext<'_>) {
        if self.state.as_ref().is_none_or(|state| state.client == at) {
            self.finish(context);
        }
    }

    /// Takes in a packet, which can be of any kind.
    pub fn packet(
        &mut self,
        at: usize,
        header: &Header,
        data: &[u8],
        context: &mut StreamContext<'_>,
    ) {
        if self.is_over(context) {
            return;
        }
        match header.kind {
            Kind::Initial if header.whole => {}
            Kind::Retry => {
                self.retry = true;
                return;
            }
            Kind::Handshake => return self.beyond(at, context),
            _ => return,
        }
        let packet = &data[..header.end];
        let known = self.state.as_mut().and_then(|state| {
            let keys = &state.keys[usize::from(at != state.client)];
            keys.open(packet, header.len, state.sides[at].next)
        });
        let Some(opened) = known.or_else(|| self.begin(at, header, packet, context)) else {
            return;
        };
        let Some(state) = &mut self.state else {
            return;
        };
        state.sides[at].next = state.sides[at].next.max(opened.number + 1);
        state.frames(at, &opened.payload, 0..header.end, context);
        if state.client_hello && state.accepted {
            self.finish(context);
        }
    }

    /// Decrypts a client's packet that starts something new: the connection, another try
    /// after the server asked for that, or another connection in its place.
    fn begin(
        &mut self,
        at: usize,
        header: &Header,
        packet: &[u8],
        context: &mut StreamContext<'_>,
    ) -> Option<Opened> {
        if self.state.as_ref().is_some_and(|state| state.client != at) {
            return None;
        }
        let id = &packet[header.destination.clone()];
        let before = self
            .state
            .as_ref()
            .and_then(|state| state.before.as_deref());
        if before == Some(id) {
            // A late one, from before.
            return None;
        }
        let keys = PacketKeys::initial(header.version, id)?;
        let opened = keys[0].open(packet, header.len, 0)?;
        let source = &packet[header.source.clone()];
        // The server may have asked several times, each time with another identifier, or
        // that was not seen. A client without an identifier might be another one.
        let asked = std::mem::take(&mut self.retry) || !source.is_empty();
        let again = asked && !header.token.is_empty();
        match &mut self.state {
            // The client goes on where it was.
            Some(state) if again && state.source == source => {
                state.keys = keys;
                state.before = Some(std::mem::replace(&mut state.id, id.to_vec()));
            }
            old => {
                if let Some(old) = old.take() {
                    context.release(old.memory());
                }
                if !context.reserve(size_of::<State>()) {
                    self.over = true;
                    return None;
                }
                *old = Some(Box::new(State {
                    keys,
                    id: id.to_vec(),
                    before: None,
                    source: source.to_vec(),
                    client: at,
                    sides: Default::default(),
                    client_hello: false,
                    accepted: false,
                }));
            }
        }
        Some(opened)
    }
}

impl State {
    /// How much memory was reserved for it.
    fn memory(&self) -> usize {
        size_of::<Self>()
            + self
                .sides
                .iter()
                .map(|side| side.stream.len())
                .sum::<usize>()
    }

    /// Goes through the frames of a packet. `place` is where that is in the datagram.
    fn frames(
        &mut self,
        at: usize,
        data: &[u8],
        place: std::ops::Range<usize>,
        context: &mut StreamContext<'_>,
    ) {
        let mut next = 0;
        while next < data.len() {
            let Some((offset, piece)) = crypto(data, &mut next) else {
                return;
            };
            if piece.is_empty() || self.sides[at].lost {
                continue;
            }
            let side = &mut self.sides[at];
            let needs = side.stream.needs(offset, piece.len(), MAX_HELLOS);
            let fits = needs.is_some_and(|bytes| context.reserve(bytes));
            let before = side.stream.len();
            let taken = fits && side.stream.add(offset, piece);
            if fits {
                // It may have taken less, if all was there already.
                let used = side.stream.len() - before;
                context.release(needs.unwrap_or(0) - used);
            }
            if !taken {
                side.lost = true;
            }
            self.messages(at, place.clone(), context);
        }
    }

    /// Reports what is complete.
    fn messages(
        &mut self,
        at: usize,
        place: std::ops::Range<usize>,
        context: &mut StreamContext<'_>,
    ) {
        let is_client = at == self.client;
        loop {
            let ready = self.sides[at].stream.ready();
            if ready.len() < MESSAGE_HEADER {
                return;
            }
            let Some(len) = tls::message(ready).filter(|len| *len <= MAX_HELLOS) else {
                self.sides[at].lost = true;
                return;
            };
            let Some(message) = ready.get(..len) else {
                return;
            };
            match (is_client, message[0]) {
                (true, CLIENT) => {
                    self.client_hello = true;
                    context.event_about(CLIENT_HELLO, message, place.clone());
                }
                (false, SERVER) => {
                    let random = message.get(MESSAGE_HEADER + 2..MESSAGE_HEADER + 34);
                    self.accepted = random != Some(&RETRY_RANDOM);
                    context.event_about(SERVER_HELLO, message, place.clone());
                }
                _ => {}
            }
            self.sides[at].stream.consume(len);
            context.release(len);
        }
    }
}

/// Reads the next frame, and returns its part of the handshake, which is empty if it has
/// none. `None` if the frame is malformed, or has no place here.
fn crypto<'a>(data: &'a [u8], at: &mut usize) -> Option<(u64, &'a [u8])> {
    let kind = varint(data, at)?;
    match kind {
        frame::PADDING | frame::PING => {}
        frame::ACK | frame::ACK_WITH_MARKS => {
            varint(data, at)?;
            varint(data, at)?;
            let ranges = varint(data, at)?;
            varint(data, at)?;
            let marks = if kind == frame::ACK_WITH_MARKS { 3 } else { 0 };
            // There cannot be more than there are bytes.
            for _ in 0..ranges.checked_mul(2)?.checked_add(marks)? {
                varint(data, at)?;
            }
        }
        frame::CRYPTO => {
            let offset = varint(data, at)?;
            let len = usize::try_from(varint(data, at)?).ok()?;
            let piece = data.get(*at..at.checked_add(len)?)?;
            *at += len;
            return Some((offset, piece));
        }
        _ => return None,
    }
    Some((0, &[]))
}
