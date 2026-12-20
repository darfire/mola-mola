//! Drives stream dissectors: gives each connection the one for its protocol, and
//! keeps the bytes of unfinished messages until the rest arrives.

use std::fmt;
use std::ops::Range;
use std::sync::Arc;

use crate::memory::{ALLOCATION, Pool};
use crate::streams::StreamOut;
use crate::{Direction, EventId, Probe, Resync, StreamContext, StreamDissector, StreamProtocol};

/// A stream protocol, and the events that are wanted from it.
pub(crate) type Wanted = (Arc<dyn StreamProtocol>, Vec<EventId>);

/// The registered stream protocols, and which of their events are wanted.
#[derive(Clone)]
pub(crate) struct Protocols {
    list: Arc<[Wanted]>,
    /// Whether any event is wanted.
    any: bool,
    /// Whether the application wants the streams themselves.
    raw: bool,
}

impl Protocols {
    pub fn new(list: Vec<Wanted>, raw: bool) -> Self {
        Self {
            any: list.iter().any(|(_, events)| !events.is_empty()),
            list: list.into(),
            raw,
        }
    }

    /// Whether to look for messages at all.
    pub fn any(&self) -> bool {
        self.any
    }
}

impl fmt::Debug for Protocols {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names = self.list.iter().map(|(p, events)| (p.protocol(), events));
        f.debug_map().entries(names).finish()
    }
}

/// An event that a stream dissector reported.
pub(crate) struct Message<'a> {
    pub protocol: &'a dyn StreamProtocol,
    pub event: EventId,
    pub direction: Direction,
    /// Where it is in that side's stream.
    pub place: Range<u64>,
    pub bytes: &'a [u8],
}

/// Memory for unfinished messages, shared by every connection of a worker.
#[derive(Debug)]
pub(crate) struct Room {
    pub pool: Pool,
    pub held: usize,
    pub per_direction: usize,
    /// How many streams each protocol gave up on, by its place in the list.
    pub errors: Vec<u64>,
}

impl Room {
    pub fn count_error(&mut self, index: usize) {
        if self.errors.len() <= index {
            self.errors.resize(index + 1, 0);
        }
        self.errors[index] += 1;
    }

    /// Adds to a buffer. Returns whether there was room.
    fn append(&mut self, buffer: &mut Vec<u8>, bytes: &[u8]) -> bool {
        if bytes.is_empty() {
            return true;
        }
        let len = buffer.len() + bytes.len();
        // A buffer that is too small doubles.
        let more = match len > buffer.capacity() {
            true => len.max(2 * buffer.capacity()) - buffer.capacity() + ALLOCATION,
            false => 0,
        };
        if len > self.per_direction || !self.pool.fits(more) {
            return false;
        }
        self.held += bytes.len();
        self.pool.extend(buffer, bytes);
        true
    }

    /// Takes away the first `len` bytes of a buffer.
    fn remove(&mut self, buffer: &mut Vec<u8>, len: usize) {
        if len == buffer.len() {
            self.give_back(std::mem::take(buffer));
        } else {
            self.held -= len;
            buffer.drain(..len);
        }
    }

    fn give_back(&mut self, buffer: Vec<u8>) {
        self.held -= buffer.len();
        self.pool.give_back(buffer);
    }
}

/// What is known of the protocol in a connection's streams.
#[derive(Debug)]
pub(crate) enum Follower {
    /// Nothing, as there was no data yet. Its port may suggest one, by its place in
    /// the list.
    Undecided(Option<usize>),
    Following(Box<Conversation>),
    /// Nothing more is wanted.
    Done,
}

/// What following a connection takes besides its unfinished messages, if the
/// dissector's own state is not unusually large.
pub(crate) const FOLLOWING: usize = size_of::<Conversation>() + 512 + 2 * ALLOCATION;

pub(crate) struct Conversation {
    /// Its protocol's place in the list.
    index: usize,
    dissector: Box<dyn StreamDissector>,
    sides: [Side; 2],
}

impl fmt::Debug for Conversation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Conversation")
            .field("index", &self.index)
            .field("sides", &self.sides)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Default)]
struct Side {
    /// The start of a message that is not complete.
    left: Vec<u8>,
    kept: Kept,
    /// How many more bytes nobody needs.
    skip: u64,
    done: bool,
}

/// Parts of one message that a dissector collects.
#[derive(Debug, Default)]
pub(crate) struct Kept {
    pub bytes: Vec<u8>,
    /// Where they came from in the stream, from the first to the last.
    pub place: Range<u64>,
}

fn index(direction: Direction) -> usize {
    match direction {
        Direction::FromInitiator => 0,
        Direction::FromResponder => 1,
    }
}

impl Follower {
    /// Whether anybody wants the bytes that this side sends.
    pub fn wants(&self, protocols: &Protocols, direction: Direction) -> bool {
        protocols.raw
            || match self {
                Self::Undecided(_) => protocols.any,
                Self::Following(conversation) => !conversation.sides[index(direction)].done,
                Self::Done => false,
            }
    }

    /// Takes in what a stream's reassembly found.
    pub fn take(
        &mut self,
        protocols: &Protocols,
        found: StreamOut<'_>,
        room: &mut Room,
        out: &mut dyn FnMut(Message<'_>),
    ) {
        if !matches!(
            found,
            StreamOut::Data { .. } | StreamOut::Gap { .. } | StreamOut::End { .. }
        ) {
            return;
        }
        if let (Self::Undecided(hint), StreamOut::Data { bytes, .. }) = (&*self, &found) {
            *self = match choose(protocols, *hint, bytes) {
                Some(index) => Self::Following(Box::new(Conversation {
                    index,
                    dissector: protocols.list[index].0.open(),
                    sides: Default::default(),
                })),
                None => Self::Done,
            };
        }
        if let Self::Following(conversation) = self {
            if !conversation.take(protocols, found, room, out) {
                self.finish(room);
            }
        }
    }

    /// Wants nothing more, and gives back its memory.
    pub fn finish(&mut self, room: &mut Room) {
        if let Self::Following(conversation) = self {
            for side in &mut conversation.sides {
                side.clear(room);
            }
        }
        *self = Self::Done;
    }
}

/// Chooses a stream's protocol: the one that its port suggests, or else the one
/// that its first bytes look most like. `None` if nobody wants its events.
fn choose(protocols: &Protocols, hint: Option<usize>, bytes: &[u8]) -> Option<usize> {
    let wanted = |index: &usize| !protocols.list[*index].1.is_empty();
    if hint.is_some() {
        return hint.filter(wanted);
    }
    let mut best = (Probe::No, None);
    for index in (0..protocols.list.len()).filter(wanted) {
        let probe = protocols.list[index].0.probe(bytes);
        if probe > best.0 {
            best = (probe, Some(index));
        }
    }
    best.1
}

impl Conversation {
    /// Returns whether it wants to go on.
    fn take(
        &mut self,
        protocols: &Protocols,
        found: StreamOut<'_>,
        room: &mut Room,
        out: &mut dyn FnMut(Message<'_>),
    ) -> bool {
        let (protocol, wanted) = &protocols.list[self.index];
        let (StreamOut::Data { direction, .. }
        | StreamOut::Gap { direction, .. }
        | StreamOut::End { direction, .. }) = found
        else {
            return true;
        };
        let side = &mut self.sides[index(direction)];
        if side.done {
            return true;
        }
        let mut stopped = false;
        let mut emit = |event, bytes: &[u8], place| {
            out(Message {
                protocol: &**protocol,
                event,
                direction,
                place,
                bytes,
            });
        };
        let (offset, bytes) = match found {
            StreamOut::Data { offset, bytes, .. } => {
                let skipped = side.skip.min(bytes.len() as u64);
                side.skip -= skipped;
                (offset + skipped, &bytes[skipped as usize..])
            }
            StreamOut::Gap { len, .. } => {
                let skipped = side.skip.min(len);
                side.skip -= skipped;
                if skipped == len {
                    return true;
                }
                let lost = side.left.len() as u64 + len - skipped;
                side.clear(room);
                side.done = self.dissector.gap(direction, lost) == Resync::GiveUp;
                return self.sides.iter().any(|side| !side.done);
            }
            StreamOut::End { offset, .. } => (offset, &[][..]),
            _ => return true,
        };
        let mut context = StreamContext {
            declared: protocol.events(),
            wanted,
            direction,
            offset,
            data: &[],
            kept: &mut side.kept,
            room,
            emit: &mut emit,
            index: self.index,
            stopped: &mut stopped,
        };
        if matches!(found, StreamOut::End { .. }) {
            self.dissector.end(&mut context);
            side.clear(room);
            side.done = true;
            return !stopped && self.sides.iter().any(|side| !side.done);
        }
        let (left, skip) = (&mut side.left, &mut side.skip);
        let alive = if bytes.is_empty() {
            true
        } else if left.is_empty() {
            match read(&mut *self.dissector, &mut context, bytes, offset) {
                Some(used) => {
                    let gone = used.min(bytes.len());
                    *skip = (used - gone) as u64;
                    context.room.append(left, &bytes[gone..])
                }
                None => {
                    context.room.count_error(self.index);
                    false
                }
            }
        } else {
            let start = offset - left.len() as u64;
            context.room.append(left, bytes)
                && match read(&mut *self.dissector, &mut context, left, start) {
                    Some(used) => {
                        let gone = used.min(left.len());
                        *skip = (used - gone) as u64;
                        context.room.remove(left, gone);
                        true
                    }
                    None => {
                        context.room.count_error(self.index);
                        false
                    }
                }
        };
        alive && !stopped
    }
}

/// Has the dissector read messages until one is incomplete. Returns how many bytes
/// it is done with, perhaps more than there are, or `None` if it gives up.
fn read(
    dissector: &mut dyn StreamDissector,
    context: &mut StreamContext<'_>,
    bytes: &[u8],
    offset: u64,
) -> Option<usize> {
    let mut at = 0;
    while at < bytes.len() {
        let mut context = StreamContext {
            declared: context.declared,
            wanted: context.wanted,
            direction: context.direction,
            offset: offset + at as u64,
            data: &bytes[at..],
            kept: context.kept,
            room: context.room,
            emit: context.emit,
            index: context.index,
            stopped: context.stopped,
        };
        let used = dissector.data(&bytes[at..], &mut context).ok()?;
        at = at.saturating_add(used);
        if used == 0 || *context.stopped {
            break;
        }
    }
    Some(at)
}

impl Side {
    fn clear(&mut self, room: &mut Room) {
        room.give_back(std::mem::take(&mut self.left));
        self.kept.clear(room);
        self.skip = 0;
    }
}

impl Kept {
    /// Returns whether there was room.
    pub fn add(&mut self, bytes: &[u8], place: Range<u64>, room: &mut Room) -> bool {
        if self.bytes.is_empty() {
            self.place = place.clone();
        }
        self.place.end = place.end;
        room.append(&mut self.bytes, bytes)
    }

    pub fn clear(&mut self, room: &mut Room) {
        room.give_back(std::mem::take(&mut self.bytes));
    }
}
