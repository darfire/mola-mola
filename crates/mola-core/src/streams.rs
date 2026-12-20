//! Puts the segments of a stream back in order, within fixed limits.
//!
//! Data that arrives in order is passed on borrowed from its packet. Data that
//! arrives early is copied until the hole before it fills. Where pieces overlap,
//! the version that arrived first counts. Data already passed on is not kept, so a
//! retransmission that disagrees with it cannot be noticed; disagreements with data
//! still waiting are.

use crate::Direction;
use crate::memory::{ALLOCATION, Memory, Pool};

/// Where a segment of a stream belongs, as its protocol says. See
/// [`LayerContext::segment`](crate::LayerContext::segment).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment {
    /// The sequence number of its first byte, counting each direction's bytes
    /// from any start, with wraparound, as TCP does.
    pub seq: u32,
    /// Whether it opens the direction, taking one sequence number before the
    /// data, as a TCP SYN does.
    pub syn: bool,
    /// Whether it closes the direction, taking one sequence number after the
    /// data, as a TCP FIN does.
    pub fin: bool,
}

/// What reassembly found, for one direction of one connection.
#[derive(Clone, Copy)]
pub(crate) enum StreamOut<'a> {
    /// The next bytes of the stream, from `offset` on.
    Data {
        direction: Direction,
        offset: u64,
        bytes: &'a [u8],
    },
    /// Bytes that will never be seen.
    Gap {
        direction: Direction,
        offset: u64,
        len: u64,
    },
    /// The direction is closed; `offset` is its length.
    End { direction: Direction, offset: u64 },
    /// Bytes that came before, or whose gap was already reported.
    Repeated {
        direction: Direction,
        offset: u64,
        len: u64,
    },
    /// A segment that came `ahead` bytes too early.
    Early {
        direction: Direction,
        offset: u64,
        len: u64,
        ahead: u64,
    },
    /// Two versions of the same bytes.
    Conflict {
        direction: Direction,
        offset: u64,
        kept: &'a [u8],
        dropped: &'a [u8],
    },
}

/// Counts kept by reassembly.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct StreamCounts {
    pub out_of_order: u64,
    pub retransmitted_bytes: u64,
    pub gaps: u64,
    pub gap_bytes: u64,
    pub conflicts: u64,
}

/// Memory for early data, shared by every stream of a worker.
#[derive(Debug)]
pub(crate) struct Buffers {
    pool: Pool,
    /// Bytes held for early data now.
    pub held: usize,
    pub per_direction: usize,
    pub counts: StreamCounts,
}

/// What a piece of early data takes besides its bytes: its place in a list that has
/// up to twice the room it needs.
const PIECE: usize = 2 * size_of::<Early>() + ALLOCATION;

impl Buffers {
    pub fn new(per_direction: usize, memory: Memory) -> Self {
        Self {
            pool: Pool::new(memory),
            held: 0,
            per_direction,
            counts: StreamCounts::default(),
        }
    }

    /// Whether one direction that holds these pieces can hold another.
    fn has_room(&mut self, pieces: usize, len: usize) -> bool {
        // Tiny pieces would take much more than their bytes, and long to go through.
        pieces < self.per_direction / 64 + 8 && self.pool.fits(len + PIECE + ALLOCATION)
    }

    fn copy(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut buffer = Vec::new();
        self.pool.extend(&mut buffer, bytes);
        self.pool.add(PIECE);
        self.held += bytes.len();
        buffer
    }

    fn give_back(&mut self, buffer: Vec<u8>) {
        self.held -= buffer.len();
        self.pool.remove(PIECE);
        self.pool.give_back(buffer);
    }
}

/// A segment that arrived ahead of a hole.
#[derive(Debug)]
struct Early {
    /// Its position in the stream.
    at: u64,
    /// A copy of its captured bytes.
    bytes: Vec<u8>,
    /// How many more it had.
    missing: usize,
}

impl Early {
    /// Where its captured bytes end.
    fn end(&self) -> u64 {
        self.at + self.bytes.len() as u64
    }
}

/// One direction of a connection.
#[derive(Debug, Default)]
pub(crate) struct Stream {
    /// The sequence number of the next byte to pass on, once known.
    next: Option<u32>,
    /// Its position in the stream.
    offset: u64,
    /// Where the direction closes, once known.
    fin: Option<u32>,
    ended: bool,
    /// Early data, sorted by position, without overlaps.
    pending: Vec<Early>,
    /// Bytes in `pending`, with those that were not captured.
    buffered: usize,
    /// The stream is known to go on to here, but with bytes that were not
    /// captured. They will not come again, since the receiver got them.
    cut_to: u64,
}

impl Stream {
    /// Takes in one segment of this direction. It had `missing` more bytes after
    /// `payload`, which were not captured.
    pub fn segment(
        &mut self,
        direction: Direction,
        segment: Segment,
        payload: &[u8],
        missing: usize,
        buffers: &mut Buffers,
        out: &mut impl FnMut(StreamOut<'_>),
    ) {
        let seq = if segment.syn {
            segment.seq.wrapping_add(1)
        } else {
            segment.seq
        };
        // Picked up in the middle, the stream starts where it was first seen.
        let next = *self.next.get_or_insert(seq);
        // How far ahead of what is expected, wraparound included.
        let ahead = i64::from(seq.wrapping_sub(next) as i32);
        let start = self.offset as i64 + ahead;
        // Bytes from before the stream was picked up are of no use.
        let before = usize::try_from(-start).unwrap_or(0).min(payload.len());
        let (at, fresh) = (start.max(0) as u64, &payload[before..]);
        self.compare(direction, at, fresh, buffers, out);
        if self.ended {
            return;
        }
        let len = payload.len() + missing;
        if segment.fin {
            self.fin = Some(seq.wrapping_add(len as u32));
        }
        if len > 0 {
            let end = (start + len as i64).max(0) as u64;
            if ahead > 0 {
                buffers.counts.out_of_order += 1;
                out(StreamOut::Early {
                    direction,
                    offset: at,
                    len: payload.len() as u64,
                    ahead: ahead as u64,
                });
            }
            let too_far = ahead > buffers.per_direction as i64;
            let fits = ahead > 0
                && !too_far
                && self.buffered + len <= buffers.per_direction
                && buffers.has_room(self.pending.len(), payload.len());
            if fits {
                self.hold(at, payload, missing, buffers);
            } else {
                if ahead > 0 {
                    // The hole will not fill in time: give up on it.
                    self.skip_to(direction, at, buffers, out);
                }
                self.cut(end, missing);
                self.deliver(direction, at, fresh, buffers, out);
            }
            self.drain(direction, buffers, out);
        }
        self.check_end(direction, out);
    }

    /// Passes on what is still waiting, with gaps for the holes, because the
    /// connection is over.
    pub fn flush(
        &mut self,
        direction: Direction,
        buffers: &mut Buffers,
        out: &mut impl FnMut(StreamOut<'_>),
    ) {
        while let Some(at) = self.first_early() {
            self.skip_to(direction, at, buffers, out);
            self.drain(direction, buffers, out);
        }
    }

    /// Gives back what is still held, without passing it on.
    pub fn release(&mut self, buffers: &mut Buffers) {
        for early in std::mem::take(&mut self.pending) {
            buffers.give_back(early.bytes);
        }
        self.buffered = 0;
    }

    /// Notes that the stream goes on to `end`, if some of it was not captured.
    fn cut(&mut self, end: u64, missing: usize) {
        if missing > 0 {
            self.cut_to = self.cut_to.max(end);
        }
    }

    /// Where the first early data is.
    fn first_early(&self) -> Option<u64> {
        self.pending.first().map(|early| early.at)
    }

    fn pass_on(&mut self, direction: Direction, bytes: &[u8], out: &mut impl FnMut(StreamOut<'_>)) {
        out(StreamOut::Data {
            direction,
            offset: self.offset,
            bytes,
        });
        self.advance(bytes.len() as u64);
    }

    fn advance(&mut self, len: u64) {
        self.offset += len;
        if let Some(next) = &mut self.next {
            *next = next.wrapping_add(len as u32);
        }
    }

    /// Reports which of these bytes came before, and where they disagree with data
    /// that waits.
    fn compare(
        &self,
        direction: Direction,
        at: u64,
        bytes: &[u8],
        buffers: &mut Buffers,
        out: &mut impl FnMut(StreamOut<'_>),
    ) {
        if bytes.is_empty() || (at >= self.offset && self.pending.is_empty()) {
            return;
        }
        let end = at + bytes.len() as u64;
        let (mut from, mut to) = (at, end.min(self.offset).max(at));
        for early in &self.pending {
            let overlap = at.max(early.at)..end.min(early.end());
            if overlap.is_empty() {
                continue;
            }
            let dropped = &bytes[(overlap.start - at) as usize..(overlap.end - at) as usize];
            let kept = (overlap.start - early.at) as usize..(overlap.end - early.at) as usize;
            let kept = &early.bytes[kept];
            if kept != dropped {
                buffers.counts.conflicts += 1;
                out(StreamOut::Conflict {
                    direction,
                    offset: overlap.start,
                    kept,
                    dropped,
                });
            }
            if overlap.start != to {
                report_repeated(direction, from, to, buffers, out);
                from = overlap.start;
            }
            to = overlap.end;
        }
        report_repeated(direction, from, to, buffers, out);
    }

    /// Passes on data that is due, except where an earlier version waits.
    fn deliver(
        &mut self,
        direction: Direction,
        at: u64,
        bytes: &[u8],
        buffers: &mut Buffers,
        out: &mut impl FnMut(StreamOut<'_>),
    ) {
        let end = at + bytes.len() as u64;
        while self.offset < end {
            let from = self.offset;
            let to = self
                .first_early()
                .map_or(end, |early| early.clamp(from, end));
            if from < to {
                let due = (from - at) as usize..(to - at) as usize;
                self.pass_on(direction, &bytes[due], out);
            }
            self.take_ready(direction, buffers, out);
        }
    }

    /// Copies early data, except where an earlier version waits already.
    fn hold(&mut self, at: u64, bytes: &[u8], missing: usize, buffers: &mut Buffers) {
        let end = at + bytes.len() as u64;
        let (mut from, mut place) = (at, 0);
        while from < end {
            match self.pending.get(place) {
                Some(early) if early.end() <= from => place += 1,
                Some(early) if early.at <= from => from = early.end(),
                next => {
                    let to = next.map_or(end, |early| early.at.min(end));
                    let new = &bytes[(from - at) as usize..(to - at) as usize];
                    let early = Early {
                        at: from,
                        bytes: buffers.copy(new),
                        missing: 0,
                    };
                    self.buffered += new.len();
                    self.pending.insert(place, early);
                    from = to;
                }
            }
        }
        if missing == 0 {
            return;
        }
        // Where the bytes that were not captured are, unless that is known.
        let goal = end + missing as u64;
        let mut near = self.pending.iter_mut().filter(|early| early.at <= end);
        if near.any(|early| early.end() + early.missing as u64 >= goal) {
            return;
        }
        match self.pending.iter_mut().find(|early| early.end() == end) {
            Some(early) => {
                self.buffered += missing - early.missing;
                early.missing = missing;
            }
            None => {
                let place = self.pending.partition_point(|early| early.at <= end);
                let early = Early {
                    at: end,
                    bytes: buffers.copy(&[]),
                    missing,
                };
                self.buffered += missing;
                self.pending.insert(place, early);
            }
        }
    }

    /// Passes on waiting data that now continues the stream.
    fn take_ready(
        &mut self,
        direction: Direction,
        buffers: &mut Buffers,
        out: &mut impl FnMut(StreamOut<'_>),
    ) {
        while self.first_early().is_some_and(|at| at <= self.offset) {
            let early = self.pending.remove(0);
            let (len, room) = (self.pending.len(), self.pending.capacity());
            if len == 0 || room > 8 && len < room / 4 {
                // Connections may stay for long, and there may be many.
                self.pending.shrink_to(len * 2);
            }
            self.buffered -= early.bytes.len() + early.missing;
            self.cut(early.end() + early.missing as u64, early.missing);
            let seen = (self.offset - early.at) as usize;
            if seen < early.bytes.len() {
                self.pass_on(direction, &early.bytes[seen..], out);
            }
            buffers.give_back(early.bytes);
        }
    }

    /// Passes on waiting data that now continues the stream, and reports bytes
    /// that were not captured.
    fn drain(
        &mut self,
        direction: Direction,
        buffers: &mut Buffers,
        out: &mut impl FnMut(StreamOut<'_>),
    ) {
        loop {
            self.take_ready(direction, buffers, out);
            // Data that waits may have what a segment lacks.
            let first = self.first_early();
            let to = first.map_or(self.cut_to, |at| at.min(self.cut_to));
            if to <= self.offset {
                return;
            }
            self.gap_to(direction, to, buffers, out);
        }
    }

    /// Reports the bytes up to `at` as missing, passing on whatever waits
    /// before it.
    fn skip_to(
        &mut self,
        direction: Direction,
        at: u64,
        buffers: &mut Buffers,
        out: &mut impl FnMut(StreamOut<'_>),
    ) {
        while let Some(start) = self.first_early() {
            if start >= at {
                break;
            }
            self.gap_to(direction, start, buffers, out);
            self.take_ready(direction, buffers, out);
        }
        self.gap_to(direction, at, buffers, out);
    }

    fn gap_to(
        &mut self,
        direction: Direction,
        at: u64,
        buffers: &mut Buffers,
        out: &mut impl FnMut(StreamOut<'_>),
    ) {
        if at > self.offset {
            let len = at - self.offset;
            buffers.counts.gaps += 1;
            buffers.counts.gap_bytes += len;
            out(StreamOut::Gap {
                direction,
                offset: self.offset,
                len,
            });
            self.advance(len);
        }
    }

    fn check_end(&mut self, direction: Direction, out: &mut impl FnMut(StreamOut<'_>)) {
        if !self.ended && self.fin.is_some() && self.fin == self.next {
            self.ended = true;
            out(StreamOut::End {
                direction,
                offset: self.offset,
            });
        }
    }
}

fn report_repeated(
    direction: Direction,
    from: u64,
    to: u64,
    buffers: &mut Buffers,
    out: &mut impl FnMut(StreamOut<'_>),
) {
    if from < to {
        buffers.counts.retransmitted_bytes += to - from;
        out(StreamOut::Repeated {
            direction,
            offset: from,
            len: to - from,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIRECTION: Direction = Direction::FromInitiator;

    /// What a stream passes on, as text: data as is, gaps as `_` per byte, the
    /// end as `|`.
    /// `_` at the end of a segment's data stands for a byte not captured.
    fn run(segments: &[(u32, bool, bool, &str)], per_direction: usize) -> (String, StreamCounts) {
        let mut stream = Stream::default();
        let mut buffers = Buffers::new(per_direction, Memory::new(1 << 20));
        let mut text = String::new();
        let mut expected = 0;
        for &(seq, syn, fin, data) in segments {
            let segment = Segment { seq, syn, fin };
            let captured = data.trim_end_matches('_');
            stream.segment(
                DIRECTION,
                segment,
                captured.as_bytes(),
                data.len() - captured.len(),
                &mut buffers,
                &mut |out| match out {
                    StreamOut::Data { offset, bytes, .. } => {
                        assert_eq!(offset, expected, "in order");
                        expected += bytes.len() as u64;
                        text.push_str(std::str::from_utf8(bytes).unwrap());
                    }
                    StreamOut::Gap { offset, len, .. } => {
                        assert_eq!(offset, expected, "in order");
                        expected += len;
                        text.push_str(&"_".repeat(len as usize));
                    }
                    StreamOut::End { offset, .. } => {
                        assert_eq!(offset, expected);
                        text.push('|');
                    }
                    _ => {}
                },
            );
        }
        stream.flush(DIRECTION, &mut buffers, &mut |out| {
            if let StreamOut::Data { bytes, .. } = out {
                text.push_str(std::str::from_utf8(bytes).unwrap());
            } else if let StreamOut::Gap { len, .. } = out {
                text.push_str(&"_".repeat(len as usize));
            }
        });
        assert_eq!(buffers.held, 0, "everything given back");
        (text, buffers.counts)
    }

    #[test]
    fn in_order_reordered_duplicated() {
        let base = 1000;
        let all = [
            (base, true, false, ""),
            (base + 1, false, false, "hello "),
            (base + 7, false, false, "wide "),
            (base + 12, false, true, "world"),
        ];
        assert_eq!(run(&all, 1024).0, "hello wide world|");
        let shuffled = [all[0], all[3], all[1], all[2]];
        let (text, counts) = run(&shuffled, 1024);
        assert_eq!(
            (text.as_str(), counts.out_of_order),
            ("hello wide world|", 1)
        );
        let doubled = [all[0], all[1], all[1], all[2], all[3], all[3]];
        let (text, counts) = run(&doubled, 1024);
        assert_eq!(
            (text.as_str(), counts.retransmitted_bytes),
            ("hello wide world|", 6 + 5)
        );
    }

    #[test]
    fn sequence_numbers_wrap_around() {
        let start = u32::MAX - 3;
        let segments = [
            (start, false, false, "abcd"),
            (start.wrapping_add(4), false, false, "efgh"),
        ];
        assert_eq!(run(&segments, 1024).0, "abcdefgh");
    }

    #[test]
    fn picked_up_in_the_middle() {
        let segments = [(500, false, false, "middle"), (506, false, true, " end")];
        assert_eq!(run(&segments, 1024).0, "middle end|");
    }

    #[test]
    fn holes_that_never_fill_become_gaps() {
        // Data after a lost segment, then the end of the connection.
        let segments = [(0, false, false, "abc"), (6, false, false, "ghi")];
        let (text, counts) = run(&segments, 1024);
        assert_eq!(
            (text.as_str(), counts.gaps, counts.gap_bytes),
            ("abc___ghi", 1, 3)
        );
        // The direction's buffer fills first.
        let segments = [
            (0, false, false, "ab"),
            (4, false, false, "ef"),
            (8, false, false, "ijkl"),
        ];
        let (text, _) = run(&segments, 4);
        assert_eq!(text, "ab__ef__ijkl");
        // Too far ahead to wait for.
        let segments = [(0, false, false, "ab"), (100, false, false, "far")];
        let (text, _) = run(&segments, 10);
        assert_eq!(text, format!("ab{}far", "_".repeat(98)));
    }

    #[test]
    fn the_first_version_wins_and_disagreements_are_counted() {
        // Two early pieces that disagree about the same bytes.
        let segments = [
            (0, false, false, "a"),
            (2, false, false, "XYZ"),
            (3, false, false, "yz!"),
            (1, false, false, "b"),
        ];
        let (text, counts) = run(&segments, 1024);
        assert_eq!((text.as_str(), counts.conflicts), ("abXYZ!", 1));
    }

    #[test]
    fn what_arrived_first_wins_wherever_the_later_one_starts() {
        // The later one starts earlier, and waits too.
        let segments = [
            (0, false, false, "a"),
            (4, false, false, "EFGH"),
            (2, false, false, "cdef"),
            (1, false, false, "b"),
        ];
        let (text, counts) = run(&segments, 1024);
        assert_eq!((text.as_str(), counts.conflicts), ("abcdEFGH", 1));
        // It fills the hole, and goes past what waits.
        let segments = [
            (0, false, false, "a"),
            (2, false, false, "CD"),
            (1, false, false, "bcdef"),
        ];
        let (text, counts) = run(&segments, 1024);
        assert_eq!((text.as_str(), counts.conflicts), ("abCDef", 1));
    }

    /// The findings of each segment, as text.
    fn findings(segments: &[(u32, &str)]) -> Vec<Vec<String>> {
        let mut stream = Stream::default();
        let mut buffers = Buffers::new(1024, Memory::new(2048));
        let text = |bytes: &[u8]| std::str::from_utf8(bytes).unwrap().to_owned();
        let each = segments.iter().map(|&(seq, data)| {
            let (syn, fin) = (false, false);
            let segment = Segment { seq, syn, fin };
            let mut found = Vec::new();
            let data = data.as_bytes();
            stream.segment(DIRECTION, segment, data, 0, &mut buffers, &mut |out| {
                found.extend(match out {
                    StreamOut::Repeated { offset, len, .. } => {
                        Some(format!("{len} again at {offset}"))
                    }
                    StreamOut::Early { offset, ahead, .. } => {
                        Some(format!("{offset} early by {ahead}"))
                    }
                    StreamOut::Conflict {
                        offset,
                        kept,
                        dropped,
                        ..
                    } => Some(format!("{} not {} at {offset}", text(kept), text(dropped))),
                    _ => None,
                });
            });
            found
        });
        each.collect()
    }

    #[test]
    fn findings_belong_to_the_segment_that_caused_them() {
        let found = findings(&[
            (100, "abcd"),
            (102, "cdef"),
            (110, "klm"),
            (114, "op"),
            // Repeats both that wait, and has what is between them.
            (109, "jKlmnoP"),
            (110, "klm"),
            // Fills the hole, and repeats everything after it.
            (106, "ghijklmnop"),
            // From before the stream was picked up.
            (95, "vwxyzab"),
        ]);
        let expected: [&[&str]; 8] = [
            &[],
            &["2 again at 2"],
            &["10 early by 4"],
            &["14 early by 8"],
            &[
                "klm not Klm at 10",
                "op not oP at 14",
                "3 again at 10",
                "2 again at 14",
                "9 early by 3",
            ],
            &["3 again at 10", "10 early by 4"],
            &["7 again at 9"],
            &["2 again at 0"],
        ];
        assert_eq!(found, expected);
    }

    #[test]
    fn any_mix_of_segments_keeps_what_arrived_first() {
        let mut random = 7u64;
        let mut next = |below: u64| {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            random % below
        };
        for _ in 0..2000 {
            let mut stream = Stream::default();
            let mut buffers = Buffers::new(1024, Memory::new(1 << 20));
            let mut first: [Option<u8>; 64] = [None; 64];
            let (mut passed, mut again, mut conflicts) = (Vec::new(), 0, false);
            // The first one says where the stream starts.
            let mut segments = vec![(0, 1)];
            segments.extend((0..next(20)).map(|_| (next(48) as usize, 1 + next(16) as usize)));
            // In the end, everything came.
            segments.extend([(0, 32), (32, 32)]);
            for (at, len) in segments {
                let data: Vec<u8> = (0..len).map(|_| b'a' + next(2) as u8).collect();
                let mut expected = (0, false);
                for (place, byte) in first[at..].iter_mut().zip(&data) {
                    let waits = place.is_some_and(|b| b != *byte);
                    expected.0 += u64::from(place.is_some());
                    expected.1 |= waits;
                    place.get_or_insert(*byte);
                }
                let before = passed.len();
                let segment = Segment {
                    seq: at as u32,
                    syn: false,
                    fin: false,
                };
                let mut found = (0, false);
                stream.segment(
                    DIRECTION,
                    segment,
                    &data,
                    0,
                    &mut buffers,
                    &mut |out| match out {
                        StreamOut::Data { offset, bytes, .. } => {
                            assert_eq!(offset, passed.len() as u64);
                            passed.extend_from_slice(bytes);
                        }
                        StreamOut::Repeated { len, .. } => found.0 += len,
                        StreamOut::Conflict { .. } => found.1 = true,
                        StreamOut::Gap { .. } | StreamOut::End { .. } => {
                            panic!("nothing is missing")
                        }
                        StreamOut::Early { .. } => assert!(at > before),
                    },
                );
                assert_eq!(found.0, expected.0);
                // Not noticed for bytes that were passed on.
                assert!(expected.1 || !found.1);
                again += found.0;
                conflicts |= found.1;
                let held: usize = stream.pending.iter().map(|early| early.bytes.len()).sum();
                assert_eq!((held, held), (stream.buffered, buffers.held));
            }
            let first: Vec<u8> = first.iter().map(|byte| byte.unwrap()).collect();
            assert_eq!(passed, first);
            assert_eq!(buffers.counts.retransmitted_bytes, again);
            assert_eq!(buffers.counts.conflicts > 0, conflicts);
            assert_eq!(buffers.held, 0);
            assert!(buffers.pool.fits(1 << 20), "all was given back");
        }
    }

    #[test]
    fn bytes_that_were_not_captured_become_gaps_at_once() {
        let segments = [(0, false, false, "abc__"), (5, false, true, "fg_")];
        let (text, counts) = run(&segments, 1024);
        assert_eq!((text.as_str(), counts.gap_bytes), ("abc__fg_|", 3));
        assert_eq!(counts.out_of_order, 0);
        // Only headers were captured.
        let segments = [(0, false, false, "____"), (4, false, true, "__")];
        assert_eq!(run(&segments, 1024).0, "______|");
        // Early, so it waits.
        let segments = [
            (0, false, false, "a"),
            (3, false, false, "de__"),
            (7, false, true, "h"),
            (1, false, false, "bc"),
        ];
        assert_eq!(run(&segments, 1024).0, "abcde__h|");
        // A whole copy that was waiting fills in what was not captured.
        let segments = [
            (0, false, false, "a"),
            (3, false, false, "def"),
            (1, false, false, "bc___"),
        ];
        assert_eq!(run(&segments, 1024).0, "abcdef");
        // A copy of what is known to be missing adds nothing.
        let segments = [(0, false, false, "ab__"), (0, false, false, "ab__")];
        assert_eq!(run(&segments, 1024).0, "ab__");
    }

    #[test]
    fn giving_up_on_a_hole_does_not_repeat_bytes() {
        let segments = [
            (0, false, false, "a"),
            (2, false, false, "cdef"),
            (4, false, false, "efgh"),
        ];
        assert_eq!(run(&segments, 5).0, "a_cdefgh");
    }

    #[test]
    fn data_after_the_end_is_ignored() {
        let segments = [(0, false, true, "done"), (5, false, false, "late")];
        assert_eq!(run(&segments, 1024).0, "done|");
    }
}
