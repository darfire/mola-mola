//! The streams of a connection.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use mola_core::StreamContext;

use super::assembly::Assembly;
use super::frame::Frame;
use super::session::Held;
use super::{
    RESET, STOP_SENDING, STREAM_END, STREAM_LOST, STREAM_START, is_one_way, stream_number,
};

/// How many streams of one connection are kept track of at a time.
const MAX_STREAMS: usize = 10_000;

/// How many streams to remember that did not come yet, but later ones did.
const MAX_UNSEEN: usize = 1000;

/// What keeping track of one takes, besides its bytes.
const STREAM_MEMORY: usize = size_of::<(u64, Stream)>() * 3 / 2;

#[derive(Debug, Default)]
pub(super) struct Streams {
    open: BTreeMap<u64, Stream>,
    /// The first of each of the four kinds that did not come yet, counting only those.
    next: [u64; 4],
    /// Those before that which did not come either. Any others are over.
    unseen: BTreeSet<u64>,
}

#[derive(Debug, Default)]
struct Stream {
    /// What each side sends.
    halves: [Half; 2],
    /// Why one side cut it off.
    error: Option<u64>,
}

#[derive(Debug, Default)]
struct Half {
    pieces: Assembly,
    /// How long it is, once that is known.
    len: Option<u64>,
    over: bool,
    /// Whether the rest is left out.
    lost: bool,
    /// Whether the other side asked for it to stop.
    stopped: bool,
}

impl Streams {
    /// Takes in a frame from one side, with its bytes, and where they were.
    #[allow(clippy::too_many_arguments)]
    pub fn frame(
        &mut self,
        at: usize,
        is_client: bool,
        frame: Frame<'_>,
        bytes: &[u8],
        place: &Range<usize>,
        held: &mut Held,
        context: &mut StreamContext<'_>,
    ) {
        let (Frame::Stream { id, .. } | Frame::Reset { id, .. } | Frame::Stop { id }) = frame
        else {
            return;
        };
        // Who started it sends, and the other does if it goes both ways.
        let sends = !is_one_way(id) || (id & 1 == 0) == is_client;
        let about_other = matches!(frame, Frame::Stop { .. });
        if !is_one_way(id) || sends != about_other {
            self.known(id, place, held, context);
        }
        let Some(stream) = self.open.get_mut(&id) else {
            return;
        };
        context.select(id);
        let half = &mut stream.halves[if about_other { 1 - at } else { at }];
        if half.over {
            return;
        }
        match frame {
            Frame::Stream {
                offset, data, end, ..
            } => {
                if !half.data(offset, data, end, held, context) {
                    context.event_about(STREAM_LOST, &stream_number(id), place.clone());
                }
            }
            Frame::Reset { error, .. } => {
                context.event_about(RESET, bytes, place.clone());
                context.lose_inner();
                half.lose(held, context);
                half.over = true;
                stream.error = Some(error);
            }
            _ => {
                if !std::mem::replace(&mut half.stopped, true) {
                    context.event_about(STOP_SENDING, bytes, place.clone());
                }
            }
        }
        let over = |half: &Half| half.over;
        let is_over = match is_one_way(id) {
            true => stream.halves.iter().any(over),
            false => stream.halves.iter().all(over),
        };
        if is_over {
            let error = stream.error;
            // The side that never sends is still open.
            context.reset_inner();
            self.open.remove(&id);
            held.give_back(STREAM_MEMORY, context);
            let mut event = stream_number(id).to_vec();
            event.extend(error.map(stream_number).into_iter().flatten());
            context.event_about(STREAM_END, &event, place.clone());
        }
    }

    /// Opens a stream if it is new.
    fn known(
        &mut self,
        id: u64,
        place: &Range<usize>,
        held: &mut Held,
        context: &mut StreamContext<'_>,
    ) {
        if self.open.contains_key(&id) {
            return;
        }
        // Each kind is numbered without holes, but packets can overtake each other.
        let next = &mut self.next[(id & 3) as usize];
        if id >> 2 < *next {
            if !self.unseen.remove(&id) {
                return;
            }
        } else {
            let from = (id >> 2).saturating_sub(MAX_UNSEEN as u64).max(*next);
            self.unseen.extend((from..id >> 2).map(|i| i << 2 | id & 3));
            while self.unseen.len() > MAX_UNSEEN {
                self.unseen.pop_first();
            }
            *next = (id >> 2) + 1;
        }
        if self.open.len() >= MAX_STREAMS || !held.take(STREAM_MEMORY, context) {
            return;
        }
        self.open.insert(id, Stream::default());
        context.select(id);
        if context.wants_opened(STREAM_START) {
            context.forget();
            context.remember(&stream_number(id), place.clone());
            context.open_inner(STREAM_START);
            context.forget();
        }
    }

    /// Gives up on what one side sends.
    pub fn lose(&mut self, at: usize, held: &mut Held, context: &mut StreamContext<'_>) {
        for (id, stream) in &mut self.open {
            context.select(*id);
            context.lose_inner();
            stream.halves[at].lose(held, context);
        }
        context.unselect();
    }

    /// Cuts off all of them.
    pub fn clear(&mut self, held: &mut Held, context: &mut StreamContext<'_>) {
        for (id, mut stream) in std::mem::take(&mut self.open) {
            context.select(id);
            context.reset_inner();
            for half in &mut stream.halves {
                half.lose(held, context);
            }
            held.give_back(STREAM_MEMORY, context);
        }
        self.unseen.clear();
        context.unselect();
        context.close_streams();
    }
}

impl Half {
    /// Takes in a piece, and passes on what is complete. Returns whether there was room.
    fn data(
        &mut self,
        offset: u64,
        piece: &[u8],
        end: bool,
        held: &mut Held,
        context: &mut StreamContext<'_>,
    ) -> bool {
        if end {
            self.len = Some(offset.saturating_add(piece.len() as u64));
        }
        if self.lost || !context.wants_inner() {
            self.lose(held, context);
            self.over = self.len.is_some();
            return true;
        }
        if self.pieces.pass(offset, piece.len()) {
            context.inner().extend_from_slice(piece);
        } else if self.pieces.keep(offset, piece, held, context) {
            let ready = self.pieces.ready();
            let len = ready.len();
            context.inner().extend_from_slice(ready);
            self.pieces.consume(len);
            held.give_back(len, context);
        } else {
            // What is missing may never have been seen.
            context.lose_inner();
            self.lose(held, context);
            self.lost = true;
            self.over = self.len.is_some();
            return false;
        }
        if self.len == Some(self.pieces.start()) {
            context.end_inner();
            self.over = true;
        }
        context.pass_on_inner();
        true
    }

    /// Forgets its bytes.
    fn lose(&mut self, held: &mut Held, context: &mut StreamContext<'_>) {
        held.give_back(std::mem::take(&mut self.pieces).len(), context);
    }
}
