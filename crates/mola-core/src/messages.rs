//! Drives stream dissectors: gives each connection the one for its protocol, and
//! keeps the bytes of unfinished messages until the rest arrives.

use std::cell::Cell;
use std::fmt;
use std::ops::Range;
use std::sync::Arc;

use crate::event::FieldSource;
use crate::memory::{ALLOCATION, Pool};
use crate::stream_stack::StreamStack;
use crate::stream_stack::{Before, Node};
use crate::streams::StreamOut;
use crate::{
    Direction, EventId, FieldId, Form, Layer, MAX_LAYERS, Probe, ProtocolId, ReadAs, Rest, Resync,
    StackEntry, StreamContext, StreamDissector, StreamProtocol,
};

/// A stream protocol, and the events that are wanted from it.
pub(crate) struct Wanted {
    pub protocol: Arc<dyn StreamProtocol>,
    pub events: Vec<EventId>,
    /// Whether to follow it at all, which can have other reasons.
    pub follow: bool,
    /// Whether the application wants the streams that it makes.
    pub inner: bool,
}

/// The registered stream protocols, and which of their events are wanted.
#[derive(Clone)]
pub(crate) struct Protocols {
    list: Arc<[Wanted]>,
    /// Whether any event is wanted, or to know of streams that cannot be read.
    any: bool,
    /// Protocols whose streams the application wants themselves.
    raw: Arc<[ProtocolId]>,
}

impl Protocols {
    pub fn new(list: Vec<Wanted>, raw: Vec<ProtocolId>, unrecognized: bool) -> Self {
        Self {
            any: unrecognized || list.iter().any(|one| one.follow),
            list: list.into(),
            raw: raw.into(),
        }
    }

    /// Whether the application wants the streams themselves that this protocol
    /// carries.
    pub fn raw(&self, protocol: ProtocolId) -> bool {
        self.raw.contains(&protocol)
    }

    /// Whether it wants those that this one makes, by its place in the list.
    pub fn wants_inner(&self, index: usize) -> bool {
        self.list[index].inner
    }

    pub fn get(&self, index: usize) -> &dyn StreamProtocol {
        &*self.list[index].protocol
    }

    pub fn wanted(&self, index: usize) -> &[EventId] {
        &self.list[index].events
    }

    /// Whether to look for messages at all.
    pub fn any(&self) -> bool {
        self.any
    }
}

impl fmt::Debug for Protocols {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names = self.list.iter().map(|p| (p.protocol.protocol(), &p.events));
        f.debug_map().entries(names).finish()
    }
}

/// What following a stream finds.
pub(crate) struct Message<'a> {
    pub direction: Direction,
    /// The protocols it sits on.
    pub path: StreamStack<'a>,
    /// Whether its place is in a stream that a protocol made, not the connection's own.
    pub inner: bool,
    pub what: Told<'a>,
}

pub(crate) enum Told<'a> {
    /// An event that a stream dissector reported.
    Event {
        protocol: &'a dyn StreamProtocol,
        event: EventId,
        /// Where it is in that side's stream.
        place: Range<u64>,
        bytes: &'a [u8],
        /// A field that is not in the bytes.
        known: Option<(FieldId, &'a str)>,
        /// Where callbacks can leave how to read what comes next.
        choice: &'a Cell<Option<ReadAs>>,
    },
    /// The first bytes of a stream that cannot be read as was asked.
    Unrecognized { offset: u64, bytes: &'a [u8] },
    /// The next bytes of a stream that a protocol made.
    Inner { offset: u64, bytes: &'a [u8] },
}

/// Memory for unfinished messages, shared by every connection of a worker.
#[derive(Debug)]
pub(crate) struct Room {
    pub pool: Pool,
    pub held: usize,
    pub per_direction: usize,
    /// How many streams each protocol gave up on, by its place in the list.
    pub errors: Vec<u64>,
    /// What a dissector just made for an inner stream, and whether that ends. Passed
    /// on at once, so one is enough.
    pub made: Vec<u8>,
    pub made_end: bool,
    /// How many inner streams a connection can have open.
    pub inner_streams: usize,
    /// How many were left out, for lack of room.
    pub inner_refused: u64,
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
#[derive(Debug)]
pub(crate) struct Start {
    how: How,
    /// In what form it comes.
    form: Form,
    /// How many protocols came before in this connection.
    depth: u8,
    /// Those that this same stream had.
    before: Option<Box<Before>>,
    /// Sides that nothing more comes from.
    done: [bool; 2],
    /// The first bytes of each side and where they start, if they were too few to choose
    /// by.
    waiting: Option<Box<Waiting>>,
    /// The protocol's state, if it wanted to know how the stream was opened.
    ready: Option<Opened>,
}

pub(crate) struct Opened(Box<dyn StreamDissector>);

impl fmt::Debug for Opened {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Opened")
    }
}

type Waiting = [(u64, Vec<u8>); 2];

/// What keeping them takes, besides the bytes.
const WAITING: usize = size_of::<Waiting>() + ALLOCATION;

/// How many bytes to choose by at most.
const MAX_WAITING: usize = 1024;

impl Start {
    /// Keeps bytes to choose by later. Returns whether there was room.
    fn wait(&mut self, at: usize, offset: u64, bytes: &[u8], room: &mut Room) -> bool {
        if self.waiting.is_none() {
            if !room.pool.fits(WAITING) {
                return false;
            }
            room.pool.add(WAITING);
        }
        let side = &mut self.waiting.get_or_insert_default()[at];
        if side.1.is_empty() {
            side.0 = offset;
        }
        room.append(&mut side.1, bytes)
    }
}

/// What to do with a part of a stream.
#[derive(Debug, Clone, Copy)]
enum Ready {
    /// Nothing yet.
    Wait,
    /// Read it.
    Now,
    /// Read what waited, which includes it.
    Unread,
}

#[derive(Debug, Clone, Copy)]
enum How {
    /// By what it looks like, among the protocols that are wanted.
    Probe,
    /// This one, as its port says, unless it is clearly another that is wanted.
    Hint(u32),
    /// This one, by its place in the list.
    Known(u32),
    /// By what it looks like, as the application asked.
    Guess,
    /// The same, among these, a bit each by their place in the list.
    Among(u64),
    /// The application asked for one that is not in the list.
    Missing,
}

impl How {
    fn asked(protocols: &Protocols, choice: ReadAs, form: Form) -> Self {
        let id = match choice {
            ReadAs::Protocol(id) => id,
            ReadAs::Guess => return Self::Guess,
            ReadAs::Among(among) => return Self::Among(among),
        };
        match protocols
            .list
            .iter()
            .position(|p| p.protocol.protocol() == id && p.protocol.form() == form)
        {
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

/// What remembering an earlier protocol takes.
const BEFORE: usize = size_of::<Before>() + ALLOCATION;

/// Forgets the earlier protocols, and gives back their memory.
fn forget(before: &mut Option<Box<Before>>, room: &mut Room) {
    while let Some(one) = before.take() {
        room.pool.remove(BEFORE);
        *before = one.before;
    }
}

pub(crate) struct Conversation {
    /// Its protocol's place in the list.
    index: usize,
    dissector: Box<dyn StreamDissector>,
    sides: [Side; 2],
    /// How many protocols came before in this connection.
    depth: u8,
    /// Those that this same stream had.
    before: Option<Box<Before>>,
    inner: InnerStreams,
    noted: Noted,
    /// Memory that was counted for the dissector.
    reserved: usize,
}

/// A stream that a dissector makes from what it reads, and who follows that.
pub(crate) struct Inner {
    protocol: ProtocolId,
    /// Whether the application wants its bytes.
    wanted: bool,
    follower: Follower,
    /// How much each side sent.
    at: [u64; 2],
    /// Sides that nothing more comes from.
    over: [bool; 2],
    /// Memory that was counted for it.
    counted: usize,
}

/// What one takes, besides following it.
const INNER: usize = size_of::<Inner>() + 2 * ALLOCATION + 4 * size_of::<(Option<u64>, usize)>();

/// The streams that a dissector has open, by their numbers, if they have any.
///
/// Numbers mostly grow, so that new ones go to the end.
#[derive(Default)]
pub(crate) struct InnerStreams {
    list: Vec<(Option<u64>, Box<Inner>)>,
    /// Who follows all of them together.
    pub together: Option<Box<Inner>>,
}

impl InnerStreams {
    fn find(&self, number: Option<u64>) -> Result<usize, usize> {
        self.list
            .binary_search_by_key(&number, |(number, _)| *number)
    }

    pub fn get(&self, number: Option<u64>) -> Option<&Inner> {
        self.find(number).ok().map(|at| &*self.list[at].1)
    }

    /// Gives one the next bytes of one side, and perhaps its end.
    #[allow(clippy::too_many_arguments)]
    fn take(
        &mut self,
        number: Option<u64>,
        protocols: &Protocols,
        within: StreamStack<'_>,
        direction: Direction,
        bytes: &[u8],
        end: bool,
        room: &mut Room,
        out: &mut dyn FnMut(Message<'_>),
    ) {
        if let Ok(at) = self.find(number) {
            let inner = &mut self.list[at].1;
            inner.take(number, protocols, within, direction, bytes, end, room, out);
            if inner.over == [true; 2] {
                self.remove(number, room);
            }
        }
    }

    /// Forgets one, and gives back its memory.
    pub fn remove(&mut self, number: Option<u64>, room: &mut Room) {
        if let Ok(at) = self.find(number) {
            self.list.remove(at).1.finish(room);
        }
    }

    /// Ends one side of all of them.
    fn end(
        &mut self,
        protocols: &Protocols,
        within: StreamStack<'_>,
        direction: Direction,
        room: &mut Room,
        out: &mut dyn FnMut(Message<'_>),
    ) {
        for (number, inner) in &mut self.list {
            inner.take(*number, protocols, within, direction, &[], true, room, out);
        }
        self.clean(room);
    }

    /// Gives up on one side of all of them.
    fn lose(&mut self, direction: Direction, room: &mut Room) {
        for (_, inner) in &mut self.list {
            inner.over[index(direction)] = true;
            inner.follower.lose(direction, room);
        }
        self.clean(room);
    }

    /// Gives up on one side of one.
    pub fn lose_side(&mut self, number: Option<u64>, direction: Direction, room: &mut Room) {
        if let Ok(at) = self.find(number) {
            let inner = &mut self.list[at].1;
            inner.over[index(direction)] = true;
            inner.follower.lose(direction, room);
            if inner.over == [true; 2] {
                self.remove(number, room);
            }
        }
    }

    /// Forgets those that are over.
    fn clean(&mut self, room: &mut Room) {
        self.list.retain_mut(|(_, inner)| {
            let over = inner.over == [true; 2];
            if over {
                inner.finish(room);
            }
            !over
        });
    }

    fn finish(&mut self, room: &mut Room) {
        for (_, mut inner) in std::mem::take(&mut self.list) {
            inner.finish(room);
        }
        self.close_together(room);
    }

    /// Ends who follows all of them together.
    pub fn close_together(&mut self, room: &mut Room) {
        if let Some(mut inner) = self.together.take() {
            inner.finish(room);
        }
    }
}

/// The largest buffer that is kept for what dissectors make.
const MAX_MADE: usize = 32 << 10;

impl Inner {
    pub fn wants(&self, direction: Direction) -> bool {
        !self.over[index(direction)] && (self.wanted || self.follower.reads(direction))
    }

    /// Takes in the next bytes of one side, and perhaps its end.
    #[allow(clippy::too_many_arguments)]
    fn take(
        &mut self,
        stream: Option<u64>,
        protocols: &Protocols,
        within: StreamStack<'_>,
        direction: Direction,
        bytes: &[u8],
        end: bool,
        room: &mut Room,
        out: &mut dyn FnMut(Message<'_>),
    ) {
        let side = index(direction);
        if self.over[side] {
            return;
        }
        let node = Node {
            protocol: self.protocol,
            stream,
            within,
        };
        let path = StreamStack::node(&node);
        let offset = self.at[side];
        self.at[side] += bytes.len() as u64;
        if !bytes.is_empty() {
            if self.wanted {
                out(Message {
                    direction,
                    path,
                    inner: true,
                    what: Told::Inner { offset, bytes },
                });
            }
            let data = StreamOut::Data {
                direction,
                offset,
                bytes,
            };
            self.follower.take(protocols, path, data, room, out);
        }
        if end {
            self.over[side] = true;
            let end = StreamOut::End {
                direction,
                offset: self.at[side],
            };
            self.follower.take(protocols, path, end, room, out);
        }
    }

    /// Gives back its memory.
    fn finish(&mut self, room: &mut Room) {
        self.follower.finish(room);
        room.pool.remove(std::mem::take(&mut self.counted));
    }
}

impl StreamContext<'_> {
    pub(crate) fn start_inner(&mut self, event: EventId, choice: Option<ReadAs>) {
        let Err(at) = self.inner.find(self.selected) else {
            return;
        };
        let wanted = self.protocols.wants_inner(self.index);
        if choice.is_none() && !wanted || usize::from(self.depth) + 1 >= MAX_LAYERS {
            return;
        }
        let counted = INNER + if choice.is_some() { FOLLOWING } else { 0 };
        if self.inner.list.len() >= self.room.inner_streams || !self.room.pool.fits(counted) {
            self.room.inner_refused += 1;
            return;
        }
        self.room.pool.add(counted);
        let start = |ready, how| Start {
            how,
            form: Form::Stream,
            depth: self.depth + 1,
            before: None,
            done: [false; 2],
            waiting: None,
            ready,
        };
        let inner = Box::new(Inner {
            protocol: self.protocols.get(self.index).protocol(),
            wanted,
            follower: choice.map_or(Follower::Done, |choice| {
                let how = How::asked(self.protocols, choice, Form::Stream);
                Follower::Undecided(start(self.opened(event, how), how))
            }),
            at: [0; 2],
            over: [false; 2],
            counted,
        });
        self.inner.list.insert(at, (self.selected, inner));
    }

    /// Has a protocol follow all streams together.
    pub(crate) fn start_together(&mut self, event: EventId, choice: ReadAs) {
        if self.inner.together.is_some() || usize::from(self.depth) + 1 >= MAX_LAYERS {
            return;
        }
        let counted = INNER + FOLLOWING;
        if !self.room.pool.fits(counted) {
            self.room.inner_refused += 1;
            return;
        }
        let mut how = How::asked(self.protocols, choice, Form::MultiStream);
        let mut ready = self.opened(event, how);
        if let How::Guess | How::Among(_) = how {
            // The first that thinks so. There is no telling by the first bytes, as any stream
            // can be first.
            let among = match how {
                How::Among(among) => among,
                _ => u64::MAX,
            };
            how = How::Missing;
            for (index, wanted) in self.protocols.list.iter().enumerate() {
                let known = How::Known(index as u32);
                let may = among == u64::MAX || index < 64 && among & 1 << index != 0;
                if may && wanted.protocol.form() == Form::MultiStream && ready.is_none() {
                    ready = self.opened(event, known);
                    how = if ready.is_some() { known } else { how };
                }
            }
        }
        self.room.pool.add(counted);
        self.inner.together = Some(Box::new(Inner {
            protocol: self.protocols.get(self.index).protocol(),
            wanted: false,
            follower: Follower::Undecided(Start {
                how,
                form: Form::MultiStream,
                depth: self.depth + 1,
                before: None,
                done: [false; 2],
                waiting: None,
                ready,
            }),
            at: [0; 2],
            over: [false; 2],
            counted,
        }));
    }

    /// The state of a protocol for a stream that this event opened, if it wants to know
    /// about that.
    fn opened(&self, event: EventId, how: How) -> Option<Opened> {
        let How::Known(index) = how else {
            return None;
        };
        let wanted = &self.protocols.list[index as usize];
        if !wanted.follow {
            return None;
        }
        let bytes = &self.noted.kept.bytes;
        let opening = Layer {
            protocol: event.protocol(),
            offset: 0,
            len: bytes.len(),
            payload: None,
            error: None,
            source: FieldSource::Message {
                protocol: self.protocols.get(self.index),
                event,
                data: bytes,
                known: None,
            },
        };
        wanted.protocol.open_inside(&opening).map(Opened)
    }

    /// Passes on what the dissector made for the selected stream, if that is `good`.
    pub(crate) fn pass_on_made(&mut self, good: bool) {
        if self.room.made.is_empty() && !self.room.made_end {
            return;
        }
        // Streams inside use the same place.
        let mut made = std::mem::take(&mut self.room.made);
        let end = std::mem::take(&mut self.room.made_end);
        if good {
            let (number, direction) = (self.selected, self.direction);
            let (protocols, room) = (self.protocols, &mut *self.room);
            self.inner.take(
                number,
                protocols,
                self.within,
                direction,
                &made,
                end,
                room,
                self.out,
            );
            let rest = if end { Rest::Ended } else { Rest::Open };
            self.pass_on_together(&made, rest);
        }
        made.clear();
        made.shrink_to(MAX_MADE);
        self.room.made = made;
    }
}

impl StreamContext<'_> {
    /// Passes on the next bytes of the selected stream to who follows all of them.
    pub(crate) fn pass_on_together(&mut self, bytes: &[u8], rest: Rest) {
        let (Some(stream), Some(inner)) = (self.selected, &mut self.inner.together) else {
            return;
        };
        let node = Node {
            protocol: inner.protocol,
            stream: None,
            within: self.within,
        };
        let piece = Piece {
            direction: self.direction,
            stream,
            bytes,
            rest,
        };
        let follower = &mut inner.follower;
        follower.piece(
            self.protocols,
            StreamStack::node(&node),
            piece,
            self.room,
            self.out,
        );
        if matches!(follower, Follower::Done) {
            self.inner.close_together(self.room);
        }
    }
}

/// The next bytes of one of several streams that are read together.
struct Piece<'a> {
    direction: Direction,
    stream: u64,
    bytes: &'a [u8],
    rest: Rest,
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

/// What a dissector remembers for an event that comes later.
#[derive(Debug, Default)]
pub(crate) struct Noted {
    pub kept: Kept,
    /// Which side sent the first of it.
    pub direction: Option<Direction>,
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
    pub fn by_port(hint: Option<usize>, form: Form) -> Self {
        Self::Undecided(Start {
            how: hint.map_or(How::Probe, |index| How::Hint(index as u32)),
            form,
            depth: 0,
            before: None,
            done: [false; 2],
            waiting: None,
            ready: None,
        })
    }

    /// For a new connection that the application wants read like this.
    pub fn asked(protocols: &Protocols, choice: ReadAs, form: Form) -> Self {
        Self::Undecided(Start {
            how: How::asked(protocols, choice, form),
            form,
            depth: 0,
            before: None,
            done: [false; 2],
            waiting: None,
            ready: None,
        })
    }

    /// Whether it needs the bytes that this side sends.
    pub fn wants(&self, protocols: &Protocols, direction: Direction) -> bool {
        protocols.any && self.reads(direction)
    }

    /// Whether it reads the bytes that this side sends.
    fn reads(&self, direction: Direction) -> bool {
        match self {
            Self::Undecided(start) => !start.done[index(direction)],
            Self::Following(conversation) => !conversation.sides[index(direction)].done,
            Self::Done => false,
        }
    }

    /// Stops reading what one side sends.
    fn lose(&mut self, direction: Direction, room: &mut Room) {
        match self {
            Self::Undecided(start) => {
                start.done[index(direction)] = true;
                if let Some(waiting) = &mut start.waiting {
                    room.give_back(std::mem::take(&mut waiting[index(direction)].1));
                }
            }
            Self::Following(conversation) => {
                let side = &mut conversation.sides[index(direction)];
                side.clear(room);
                side.done = true;
                conversation.inner.lose(direction, room);
                if conversation.sides.iter().all(|side| side.done) {
                    self.finish(room);
                }
            }
            Self::Done => {}
        }
    }

    /// Takes in a datagram.
    pub fn datagram(
        &mut self,
        protocols: &Protocols,
        within: StreamStack<'_>,
        direction: Direction,
        bytes: &[u8],
        room: &mut Room,
        out: &mut dyn FnMut(Message<'_>),
    ) {
        let offset = match self {
            Self::Following(conversation) => conversation.sides[index(direction)].end,
            _ => 0,
        };
        let found = StreamOut::Data {
            direction,
            offset,
            bytes,
        };
        if !bytes.is_empty() {
            self.take(protocols, within, found, room, out);
        }
    }

    /// Takes in what a stream's reassembly found. `within` says whose stream it is.
    pub fn take(
        &mut self,
        protocols: &Protocols,
        within: StreamStack<'_>,
        found: StreamOut<'_>,
        room: &mut Room,
        out: &mut dyn FnMut(Message<'_>),
    ) {
        let matters = matches!(
            found,
            StreamOut::Data { .. } | StreamOut::Gap { .. } | StreamOut::End { .. }
        );
        if !matters || matches!(self, Self::Done) {
            return;
        }
        // What was not read yet. A side's bytes can wait here for a protocol to be chosen,
        // or were left by one that makes way for another, which may do the same.
        let mut unread: [Option<(u64, Vec<u8>)>; 2] = [None, None];
        let mut turn = None;
        let ready = self.decide(protocols, &found, &mut unread, room);
        match ready {
            Ready::Wait => return,
            Ready::Unread => {}
            Ready::Now => turn = self.read(protocols, &within, &found, room, out),
        }
        loop {
            if let (Some(choice), Self::Following(conversation)) = (turn.take(), &mut *self) {
                let depth = conversation.depth + 1;
                let mut done = [false; 2];
                for (i, side) in conversation.sides.iter_mut().enumerate() {
                    done[i] = side.done || side.skip > 0;
                    if !side.left.is_empty() {
                        let left = std::mem::take(&mut side.left);
                        unread[i] = Some((side.end - left.len() as u64, left));
                    }
                }
                let protocol = protocols.get(conversation.index);
                let (protocol, form) = (protocol.protocol(), protocol.form());
                let mut before = conversation.before.take();
                self.finish(room);
                if usize::from(depth) >= MAX_LAYERS || !room.pool.fits(BEFORE) {
                    forget(&mut before, room);
                } else {
                    room.pool.add(BEFORE);
                    let before = Some(Box::new(Before { protocol, before }));
                    *self = Self::Undecided(Start {
                        how: How::asked(protocols, choice, form),
                        form,
                        depth,
                        before,
                        done,
                        waiting: None,
                        ready: None,
                    });
                }
            }
            let Some(i) = unread.iter().position(Option::is_some) else {
                break;
            };
            let Some((offset, bytes)) = unread[i].take() else {
                break;
            };
            let data = StreamOut::Data {
                direction: DIRECTIONS[i],
                offset,
                bytes: &bytes,
            };
            if let Ready::Now = self.decide(protocols, &data, &mut unread, room) {
                turn = self.read(protocols, &within, &data, room, out);
            }
            room.give_back(bytes);
        }
        if matches!(ready, Ready::Unread) && !matches!(found, StreamOut::Data { .. }) {
            // What was waiting came before it.
            self.take(protocols, within, found, room, out);
        }
    }

    /// Chooses the protocol if that is still to be done, unless there is too little to
    /// tell. Then it is kept.
    fn decide(
        &mut self,
        protocols: &Protocols,
        found: &StreamOut<'_>,
        unread: &mut [Option<(u64, Vec<u8>)>; 2],
        room: &mut Room,
    ) -> Ready {
        let Self::Undecided(start) = self else {
            return Ready::Now;
        };
        if matches!(start.how, How::Known(_) | How::Missing) {
            return Ready::Now;
        }
        let (direction, offset, bytes) = match *found {
            StreamOut::Data {
                direction,
                offset,
                bytes,
            } => (direction, offset, bytes),
            StreamOut::Gap { direction, .. } | StreamOut::End { direction, .. } => {
                (direction, 0, &[][..])
            }
            _ => return Ready::Now,
        };
        let at = index(direction);
        let waits = start
            .waiting
            .as_deref()
            .is_some_and(|w| !w[at].1.is_empty());
        if bytes.is_empty() && !waits {
            return Ready::Now;
        }
        let mut chosen = None;
        let mut short = false;
        if !waits {
            chosen = choose(protocols, start, bytes);
            // The rest is not in the next datagram.
            short = is_short(chosen)
                && start.form == Form::Stream
                && start.wait(at, offset, bytes, room);
        } else if start.wait(at, offset, bytes, room) {
            let all = start.waiting.as_deref().map_or(&[][..], |w| &w[at].1);
            chosen = choose(protocols, start, all);
            // Nothing more comes after a gap or the end.
            short = is_short(chosen) && !bytes.is_empty() && all.len() < MAX_WAITING;
        }
        if short {
            return Ready::Wait;
        }
        let mut chosen = chosen.filter(|_| !is_short(chosen));
        if let (None, How::Hint(index)) = (chosen, start.how) {
            chosen = Some((Probe::No, index as usize));
        }
        match (chosen, start.how) {
            (Some((_, index)), _) => start.how = How::Known(index as u32),
            (None, How::Probe) => {
                self.finish(room);
                return Ready::Now;
            }
            (None, _) => start.how = How::Missing,
        }
        if let Some(waiting) = start.waiting.take() {
            room.pool.remove(WAITING);
            for (i, (offset, bytes)) in waiting.into_iter().enumerate() {
                // The other side's do not matter if nothing fits.
                if bytes.is_empty() || (chosen.is_none() && i != at) {
                    room.give_back(bytes);
                } else {
                    unread[i] = Some((offset, bytes));
                }
            }
        }
        match waits {
            true => Ready::Unread,
            false => Ready::Now,
        }
    }

    /// Reads the next part of the stream. Returns how to read the rest if that is
    /// another protocol.
    fn read(
        &mut self,
        protocols: &Protocols,
        within: &StreamStack<'_>,
        found: &StreamOut<'_>,
        room: &mut Room,
        out: &mut dyn FnMut(Message<'_>),
    ) -> Option<ReadAs> {
        if let StreamOut::Data {
            direction,
            offset,
            bytes,
        } = *found
        {
            self.begin(protocols, within, direction, offset, bytes, room, out);
        }
        let Self::Following(conversation) = self else {
            return None;
        };
        match conversation.take(protocols, within, *found, room, out) {
            Then::GoOn => None,
            Then::Stop => {
                self.finish(room);
                None
            }
            Then::Turn(choice) => Some(choice),
        }
    }

    /// Takes in a piece of one of several streams that are read together.
    fn piece(
        &mut self,
        protocols: &Protocols,
        within: StreamStack<'_>,
        piece: Piece<'_>,
        room: &mut Room,
        out: &mut dyn FnMut(Message<'_>),
    ) {
        let (direction, bytes) = (piece.direction, piece.bytes);
        self.begin(protocols, &within, direction, 0, bytes, room, out);
        if let Self::Following(conversation) = self {
            if !conversation.piece(protocols, &within, piece, room, out) {
                self.finish(room);
            }
        }
    }

    /// Opens the protocol that was chosen, if it is not open yet, now that its first bytes are
    /// there.
    #[allow(clippy::too_many_arguments)]
    fn begin(
        &mut self,
        protocols: &Protocols,
        within: &StreamStack<'_>,
        direction: Direction,
        offset: u64,
        bytes: &[u8],
        room: &mut Room,
        out: &mut dyn FnMut(Message<'_>),
    ) {
        if let Self::Undecided(start) = self {
            let chosen = match start.how {
                How::Known(index) | How::Hint(index) => Some(index as usize),
                _ => None,
            };
            // Most datagrams are no mystery: what they carry has its own layer. So this is only
            // of interest to whom asked.
            let silent = start.form == Form::Datagrams && matches!(start.how, How::Probe);
            if chosen.is_none() && !silent {
                out(Message {
                    direction,
                    path: StreamStack::after(start.before.as_deref(), within),
                    inner: within.is_inner(),
                    what: Told::Unrecognized { offset, bytes },
                });
            }
            // Perhaps nobody wants its events.
            let chosen = chosen.filter(|index| protocols.list[*index].follow);
            match chosen {
                Some(index) => {
                    let conversation = Box::new(Conversation {
                        index,
                        dissector: match start.ready.take() {
                            Some(Opened(dissector)) => dissector,
                            None => protocols.get(index).open(),
                        },
                        sides: start.done.map(|done| Side {
                            done,
                            ..Side::default()
                        }),
                        depth: start.depth,
                        before: start.before.take(),
                        inner: InnerStreams::default(),
                        noted: Noted::default(),
                        reserved: 0,
                    });
                    *self = Self::Following(conversation);
                }
                None => self.finish(room),
            }
        }
    }

    /// Wants nothing more, and gives back its memory.
    /// Stops following the inner stream that these entries of a
    /// [stream stack](StreamStack::stream_entries) lead to: nobody wants it. Returns whether it was
    /// still followed.
    pub fn release(
        &mut self,
        protocols: &Protocols,
        entries: &[StackEntry],
        room: &mut Room,
    ) -> bool {
        let (Self::Following(conversation), Some((first, rest))) = (self, entries.split_first())
        else {
            return false;
        };
        if protocols.get(conversation.index).protocol() != first.protocol {
            return false;
        }
        let streams = &mut conversation.inner;
        let inner = match (streams.find(first.stream), first.stream) {
            (Ok(at), _) => &mut streams.list[at].1,
            // Who reads all of them together has no number of its own.
            (Err(_), None) => match &mut streams.together {
                Some(together) => together,
                None => return false,
            },
            (Err(_), Some(_)) => return false,
        };
        if !rest.is_empty() {
            return inner.follower.release(protocols, rest, room);
        }
        let followed = inner.wanted || !matches!(inner.follower, Self::Done);
        inner.wanted = false;
        inner.follower.finish(room);
        followed
    }

    pub fn finish(&mut self, room: &mut Room) {
        if let Self::Undecided(start) = self {
            forget(&mut start.before, room);
            if let Some(waiting) = start.waiting.take() {
                room.pool.remove(WAITING);
                waiting.into_iter().for_each(|side| room.give_back(side.1));
            }
        }
        if let Self::Following(conversation) = self {
            forget(&mut conversation.before, room);
            for side in &mut conversation.sides {
                side.clear(room);
            }
            conversation.noted.kept.clear(room);
            room.pool.remove(conversation.reserved);
            conversation.inner.finish(room);
        }
        *self = Self::Done;
    }
}

fn is_short(chosen: Option<(Probe, usize)>) -> bool {
    chosen.is_some_and(|(probe, _)| probe == Probe::TooShort)
}

/// Chooses a stream's protocol by its first bytes. `None` if none fits.
fn choose(protocols: &Protocols, start: &Start, bytes: &[u8]) -> Option<(Probe, usize)> {
    let all = matches!(start.how, How::Guess | How::Among(_));
    let among = match start.how {
        How::Among(among) => among,
        _ => u64::MAX,
    };
    let mut best = None;
    let mut sure = Probe::No;
    for index in 0..protocols.list.len() {
        if !all && !protocols.list[index].follow || protocols.get(index).form() != start.form {
            continue;
        }
        if among != u64::MAX && (index >= 64 || among & 1 << index == 0) {
            continue;
        }
        let probe = protocols.get(index).probe(bytes);
        if probe > sure {
            sure = probe;
            best = Some((probe, index));
        }
    }
    if let How::Hint(index) = start.how {
        let hinted = (protocols.get(index as usize).probe(bytes), index as usize);
        // What others only might be is no reason to doubt the port.
        if hinted.0 == Probe::Likely || sure == Probe::Maybe {
            return Some((Probe::Likely, hinted.1));
        }
    }
    best
}

impl Conversation {
    fn take(
        &mut self,
        protocols: &Protocols,
        within: &StreamStack<'_>,
        found: StreamOut<'_>,
        room: &mut Room,
        out: &mut dyn FnMut(Message<'_>),
    ) -> Then {
        let (StreamOut::Data { direction, .. }
        | StreamOut::Gap { direction, .. }
        | StreamOut::End { direction, .. }) = found
        else {
            return Then::GoOn;
        };
        let [first, second] = &mut self.sides;
        let side = match direction {
            Direction::FromInitiator => first,
            Direction::FromResponder => second,
        };
        if side.done {
            return Then::GoOn;
        }
        let go_on = |yes| if yes { Then::GoOn } else { Then::Stop };
        let datagrams = protocols.get(self.index).form() == Form::Datagrams;
        let (mut stopped, mut turned) = (false, None);
        let choice = Cell::new(None);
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
                self.inner.lose(direction, room);
                return go_on(self.sides.iter().any(|side| !side.done));
            }
            StreamOut::End { offset, .. } => (offset, &[][..]),
            _ => return Then::GoOn,
        };
        let mut context = StreamContext {
            protocols,
            direction,
            offset,
            data: &[],
            kept: &mut side.kept,
            noted: &mut self.noted,
            room,
            out: &mut *out,
            inner: &mut self.inner,
            reserved: &mut self.reserved,
            selected: None,
            within: StreamStack::after(self.before.as_deref(), within),
            depth: self.depth,
            index: self.index,
            stopped: &mut stopped,
            choice: &choice,
            turned: &mut turned,
            known: None,
        };
        if matches!(found, StreamOut::End { .. }) {
            self.dissector.end(&mut context);
            context.pass_on_made(true);
            context.inner.end(
                protocols,
                context.within,
                direction,
                context.room,
                context.out,
            );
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
                    datagrams || {
                        *skip = (used - gone) as u64;
                        context.room.append(left, &bytes[gone..])
                    }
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

impl Conversation {
    /// Takes in a piece of one of several streams. Returns whether it wants more.
    fn piece(
        &mut self,
        protocols: &Protocols,
        within: &StreamStack<'_>,
        piece: Piece<'_>,
        room: &mut Room,
        out: &mut dyn FnMut(Message<'_>),
    ) -> bool {
        let side = &mut self.sides[index(piece.direction)];
        if side.done {
            return true;
        }
        let offset = side.end;
        side.end += piece.bytes.len() as u64;
        let (mut stopped, mut turned) = (false, None);
        let mut context = StreamContext {
            protocols,
            direction: piece.direction,
            offset,
            data: piece.bytes,
            kept: &mut side.kept,
            noted: &mut self.noted,
            room,
            out,
            inner: &mut self.inner,
            reserved: &mut self.reserved,
            selected: None,
            within: StreamStack::after(self.before.as_deref(), within),
            depth: self.depth,
            index: self.index,
            stopped: &mut stopped,
            choice: &Cell::new(None),
            turned: &mut turned,
            known: None,
        };
        let Piece {
            stream,
            bytes,
            rest,
            ..
        } = piece;
        let read = self.dissector.piece(stream, bytes, rest, &mut context);
        context.pass_on_made(read.is_ok());
        if read.is_err() {
            context.room.count_error(self.index);
        }
        read.is_ok() && !stopped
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
            protocols: context.protocols,
            direction: context.direction,
            offset: offset + at as u64,
            data: &bytes[at..],
            kept: context.kept,
            noted: context.noted,
            room: context.room,
            out: &mut *context.out,
            inner: context.inner,
            reserved: context.reserved,
            selected: None,
            within: context.within,
            depth: context.depth,
            index: context.index,
            stopped: context.stopped,
            choice: context.choice,
            turned: context.turned,
            known: None,
        };
        let used = dissector.data(&bytes[at..], &mut context);
        context.pass_on_made(used.is_ok());
        let used = used.ok()?;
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
