//! Drives stream dissectors: gives each connection the one for its protocol, and
//! keeps the bytes of unfinished messages until the rest arrives.

use std::cell::Cell;
use std::fmt;
use std::ops::Range;
use std::sync::Arc;

use crate::memory::{ALLOCATION, Pool};
use crate::streams::StreamOut;
use crate::{
    Direction, EventId, MAX_LAYERS, Probe, ReadAs, Resync, StreamContext, StreamDissector,
    StreamProtocol,
};

/// A stream protocol, and the events that are wanted from it.
pub(crate) type Wanted = (Arc<dyn StreamProtocol>, Vec<EventId>);

/// The registered stream protocols, and which of their events are wanted.
#[derive(Clone)]
pub(crate) struct Protocols {
    list: Arc<[Wanted]>,
    /// Whether any event is wanted, or to know of streams that cannot be read.
    any: bool,
    /// Whether the application wants the streams themselves.
    raw: bool,
}

impl Protocols {
    pub fn new(list: Vec<Wanted>, raw: bool, unrecognized: bool) -> Self {
        Self {
            any: unrecognized || list.iter().any(|(_, events)| !events.is_empty()),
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

/// What following a stream finds.
pub(crate) enum Message<'a> {
    /// An event that a stream dissector reported.
    Event {
        protocol: &'a dyn StreamProtocol,
        event: EventId,
        direction: Direction,
        /// Where it is in that side's stream.
        place: Range<u64>,
        bytes: &'a [u8],
        /// Where callbacks can leave how to read what comes next.
        choice: &'a Cell<Option<ReadAs>>,
    },
    /// The first bytes of a stream that cannot be read as was asked.
    Unrecognized {
        direction: Direction,
        offset: u64,
        bytes: &'a [u8],
    },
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
    /// Nothing, as there was no data yet.
    Undecided(Start),
    Following(Box<Conversation>),
    /// Nothing more is wanted.
    Done,
}

/// How to choose the protocol, once there is data. Small, since every connection has
/// one.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Start {
    how: How,
    /// How many protocols came before in this connection.
    depth: u8,
    /// Sides that nothing more comes from.
    done: [bool; 2],
}

#[derive(Debug, Clone, Copy)]
enum How {
    /// By what it looks like, among the protocols that are wanted.
    Probe,
    /// This one, by its place in the list.
    Known(u32),
    /// By what it looks like, as the application asked.
    Guess,
    /// The application asked for one that is not in the list.
    Missing,
}

impl How {
    fn asked(protocols: &Protocols, choice: ReadAs) -> Self {
        let ReadAs::Protocol(id) = choice else {
            return Self::Guess;
        };
        match protocols.list.iter().position(|(p, _)| p.protocol() == id) {
            Some(index) => Self::Known(index as u32),
            None => Self::Missing,
        }
    }
}

/// What a conversation wants after some data.
enum Then {
    GoOn,
    Stop,
    /// What comes next is to be read like this.
    Turn(ReadAs),
}

/// What following a connection takes besides its unfinished messages, if the
/// dissector's own state is not unusually large.
pub(crate) const FOLLOWING: usize = size_of::<Conversation>() + 512 + 2 * ALLOCATION;

pub(crate) struct Conversation {
    /// Its protocol's place in the list.
    index: usize,
    dissector: Box<dyn StreamDissector>,
    sides: [Side; 2],
    /// How many protocols came before in this connection.
    depth: u8,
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
    /// Where the bytes that came so far end.
    end: u64,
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

const DIRECTIONS: [Direction; 2] = [Direction::FromInitiator, Direction::FromResponder];

impl Follower {
    /// For a new connection. Its port may suggest a protocol, by its place in the
    /// list.
    pub fn by_port(hint: Option<usize>) -> Self {
        Self::Undecided(Start {
            how: hint.map_or(How::Probe, |index| How::Known(index as u32)),
            depth: 0,
            done: [false; 2],
        })
    }

    /// For a new connection that the application wants read like this.
    pub fn asked(protocols: &Protocols, choice: ReadAs) -> Self {
        Self::Undecided(Start {
            how: How::asked(protocols, choice),
            depth: 0,
            done: [false; 2],
        })
    }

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
        let mut turn = self.read(protocols, found, room, out);
        // What the old protocol did not read is for the new one, which may itself make
        // way for another one.
        let mut unread: [Option<(u64, Vec<u8>)>; 2] = [None, None];
        while let (Some(choice), Self::Following(conversation)) = (turn.take(), &mut *self) {
            let depth = conversation.depth + 1;
            let mut done = [false; 2];
            for (i, side) in conversation.sides.iter_mut().enumerate() {
                done[i] = side.done || side.skip > 0;
                if !side.left.is_empty() {
                    let left = std::mem::take(&mut side.left);
                    unread[i] = Some((side.end - left.len() as u64, left));
                }
            }
            self.finish(room);
            if usize::from(depth) < MAX_LAYERS {
                *self = Self::Undecided(Start {
                    how: How::asked(protocols, choice),
                    depth,
                    done,
                });
            }
            for (direction, unread) in DIRECTIONS.into_iter().zip(&mut unread) {
                let Some((offset, bytes)) = unread.take() else {
                    continue;
                };
                let data = StreamOut::Data {
                    direction,
                    offset,
                    bytes: &bytes,
                };
                turn = self.read(protocols, data, room, out);
                room.give_back(bytes);
                if turn.is_some() {
                    break;
                }
            }
        }
    }

    /// Reads the next part of the stream. Returns how to read the rest if that is
    /// another protocol.
    fn read(
        &mut self,
        protocols: &Protocols,
        found: StreamOut<'_>,
        room: &mut Room,
        out: &mut dyn FnMut(Message<'_>),
    ) -> Option<ReadAs> {
        if let (
            Self::Undecided(start),
            StreamOut::Data {
                direction,
                offset,
                bytes,
            },
        ) = (&*self, &found)
        {
            let chosen = choose(protocols, start.how, bytes);
            if matches!((chosen, start.how), (None, How::Guess | How::Missing)) {
                out(Message::Unrecognized {
                    direction: *direction,
                    offset: *offset,
                    bytes,
                });
            }
            // Perhaps nobody wants its events.
            let chosen = chosen.filter(|index| !protocols.list[*index].1.is_empty());
            *self = match chosen {
                Some(index) => Self::Following(Box::new(Conversation {
                    index,
                    dissector: protocols.list[index].0.open(),
                    sides: start.done.map(|done| Side {
                        done,
                        ..Side::default()
                    }),
                    depth: start.depth,
                })),
                None => Self::Done,
            };
        }
        let Self::Following(conversation) = self else {
            return None;
        };
        match conversation.take(protocols, found, room, out) {
            Then::GoOn => None,
            Then::Stop => {
                self.finish(room);
                None
            }
            Then::Turn(choice) => Some(choice),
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

/// Chooses a stream's protocol, perhaps by its first bytes. `None` if none fits.
fn choose(protocols: &Protocols, how: How, bytes: &[u8]) -> Option<usize> {
    let all = match how {
        How::Known(index) => return Some(index as usize),
        How::Missing => return None,
        How::Guess => true,
        How::Probe => false,
    };
    let mut best = (Probe::No, None);
    for index in 0..protocols.list.len() {
        if !all && protocols.list[index].1.is_empty() {
            continue;
        }
        let probe = protocols.list[index].0.probe(bytes);
        if probe > best.0 {
            best = (probe, Some(index));
        }
    }
    best.1
}

impl Conversation {
    fn take(
        &mut self,
        protocols: &Protocols,
        found: StreamOut<'_>,
        room: &mut Room,
        out: &mut dyn FnMut(Message<'_>),
    ) -> Then {
        let (protocol, wanted) = &protocols.list[self.index];
        let (StreamOut::Data { direction, .. }
        | StreamOut::Gap { direction, .. }
        | StreamOut::End { direction, .. }) = found
        else {
            return Then::GoOn;
        };
        let [first, second] = &mut self.sides;
        let (side, other) = match direction {
            Direction::FromInitiator => (first, second),
            Direction::FromResponder => (second, first),
        };
        if side.done {
            return Then::GoOn;
        }
        let go_on = |yes| if yes { Then::GoOn } else { Then::Stop };
        let (mut stopped, mut turned) = (false, None);
        let choice = Cell::new(None);
        let mut emit = |event, direction, bytes: &[u8], place| {
            out(Message::Event {
                protocol: &**protocol,
                event,
                direction,
                place,
                bytes,
                choice: &choice,
            });
        };
        let (offset, bytes) = match found {
            StreamOut::Data { offset, bytes, .. } => {
                side.end = offset + bytes.len() as u64;
                let skipped = side.skip.min(bytes.len() as u64);
                side.skip -= skipped;
                (offset + skipped, &bytes[skipped as usize..])
            }
            StreamOut::Gap { len, .. } => {
                let skipped = side.skip.min(len);
                side.skip -= skipped;
                if skipped == len {
                    return Then::GoOn;
                }
                let lost = side.left.len() as u64 + len - skipped;
                side.clear(room);
                side.done = self.dissector.gap(direction, lost) == Resync::GiveUp;
                return go_on(self.sides.iter().any(|side| !side.done));
            }
            StreamOut::End { offset, .. } => (offset, &[][..]),
            _ => return Then::GoOn,
        };
        let mut context = StreamContext {
            declared: protocol.events(),
            wanted,
            direction,
            offset,
            data: &[],
            kept: &mut side.kept,
            other_kept: &mut other.kept,
            room,
            emit: &mut emit,
            index: self.index,
            stopped: &mut stopped,
            choice: &choice,
            turned: &mut turned,
        };
        if matches!(found, StreamOut::End { .. }) {
            self.dissector.end(&mut context);
            side.clear(room);
            side.done = true;
            return go_on(!stopped && self.sides.iter().any(|side| !side.done));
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
        match turned {
            Some(choice) if alive => Then::Turn(choice),
            _ => go_on(alive && !stopped),
        }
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
            other_kept: context.other_kept,
            room: context.room,
            emit: context.emit,
            index: context.index,
            stopped: context.stopped,
            choice: context.choice,
            turned: context.turned,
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
