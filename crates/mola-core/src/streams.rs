//! Puts the segments of a stream back in order, within fixed limits.
//!
//! Data that arrives in order is passed on borrowed from its packet. Data that
//! arrives early is copied until the hole before it fills. Data already passed
//! on is not kept, so a retransmission that disagrees with it cannot be
//! noticed; disagreements between pieces both still waiting are.

use crate::Direction;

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
    /// Emptied buffers, kept to avoid allocating.
    spare: Vec<Vec<u8>>,
    /// Bytes held for early data now.
    pub held: usize,
    pub per_direction: usize,
    pub total: usize,
    pub counts: StreamCounts,
}

/// Most emptied buffers kept for reuse.
const MAX_SPARE: usize = 256;

impl Buffers {
    pub fn new(per_direction: usize, total: usize) -> Self {
        Self {
            spare: Vec::new(),
            held: 0,
            per_direction,
            total,
            counts: StreamCounts::default(),
        }
    }

    fn copy(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut buffer = self.spare.pop().unwrap_or_default();
        buffer.extend_from_slice(bytes);
        self.held += bytes.len();
        buffer
    }

    fn give_back(&mut self, mut buffer: Vec<u8>) {
        self.held -= buffer.len();
        if self.spare.len() < MAX_SPARE {
            buffer.clear();
            self.spare.push(buffer);
        }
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
    /// Early data, sorted by position.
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
        if self.ended {
            return;
        }
        let seq = if segment.syn {
            segment.seq.wrapping_add(1)
        } else {
            segment.seq
        };
        // Picked up in the middle, the stream starts where it was first seen.
        let next = *self.next.get_or_insert(seq);
        let len = payload.len() + missing;
        if segment.fin {
            self.fin = Some(seq.wrapping_add(len as u32));
        }
        // How far ahead of what is expected, wraparound included.
        let ahead = i64::from(seq.wrapping_sub(next) as i32);
        if len > 0 {
            if ahead <= 0 {
                let seen = usize::try_from(-ahead).unwrap_or(usize::MAX);
                buffers.counts.retransmitted_bytes += seen.min(payload.len()) as u64;
                if seen < len {
                    self.cut(self.offset + (len - seen) as u64, missing);
                }
                if seen < payload.len() {
                    self.pass_on(direction, &payload[seen..], out);
                }
            } else {
                buffers.counts.out_of_order += 1;
                let at = self.offset + ahead as u64;
                let too_far = ahead as usize > buffers.per_direction;
                let too_much = self.buffered + len > buffers.per_direction
                    || buffers.held + payload.len() > buffers.total;
                if too_far || too_much {
                    // The hole will not fill in time: give up on it.
                    self.skip_to(direction, at, buffers, out);
                    // Data that waited may have covered its start.
                    let seen = (self.offset - at) as usize;
                    if seen < len {
                        self.cut(at + len as u64, missing);
                    }
                    if seen < payload.len() {
                        self.pass_on(direction, &payload[seen..], out);
                    }
                } else {
                    self.hold(at, payload, missing, buffers);
                }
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
        for early in self.pending.drain(..) {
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

    /// Copies early data, noting any disagreement with data already waiting.
    fn hold(&mut self, at: u64, bytes: &[u8], missing: usize, buffers: &mut Buffers) {
        let end = at + bytes.len() as u64;
        let mut covered = false;
        for early in &self.pending {
            let (start, stop) = (early.at, early.end());
            let (from, to) = (at.max(start), end.min(stop));
            if from < to {
                let mine = &bytes[(from - at) as usize..(to - at) as usize];
                let theirs = &early.bytes[(from - start) as usize..(to - start) as usize];
                if mine != theirs {
                    buffers.counts.conflicts += 1;
                }
            }
            covered |=
                start <= at && stop >= end && stop + early.missing as u64 >= end + missing as u64;
        }
        // A copy of data already waiting adds nothing.
        if covered {
            return;
        }
        let early = Early {
            at,
            bytes: buffers.copy(bytes),
            missing,
        };
        self.buffered += bytes.len() + missing;
        let place = self.pending.partition_point(|early| early.at <= at);
        self.pending.insert(place, early);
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
            let first = self.first_early();
            if first.is_none_or(|at| at > self.offset) {
                // Data that waits may have what this segment lacks.
                let to = first.map_or(self.cut_to, |at| at.min(self.cut_to));
                if to <= self.offset {
                    return;
                }
                self.gap_to(direction, to, buffers, out);
                continue;
            }
            let early = self.pending.remove(0);
            self.buffered -= early.bytes.len() + early.missing;
            self.cut(early.end() + early.missing as u64, early.missing);
            let (at, buffer) = (early.at, early.bytes);
            // The first version wins: bytes already passed on are skipped.
            let seen = (self.offset - at) as usize;
            if seen < buffer.len() {
                self.pass_on(direction, &buffer[seen..], out);
            } else {
                buffers.counts.retransmitted_bytes += buffer.len() as u64;
            }
            buffers.give_back(buffer);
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
            self.drain(direction, buffers, out);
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

#[cfg(test)]
mod tests {
    use super::*;

    const DIRECTION: Direction = Direction::FromInitiator;

    /// What a stream passes on, as text: data as is, gaps as `_` per byte, the
    /// end as `|`.
    /// `_` at the end of a segment's data stands for a byte not captured.
    fn run(segments: &[(u32, bool, bool, &str)], per_direction: usize) -> (String, StreamCounts) {
        let mut stream = Stream::default();
        let mut buffers = Buffers::new(per_direction, 1 << 20);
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
        // The second "world" comes after the end, and is ignored.
        let doubled = [all[0], all[1], all[1], all[2], all[3], all[3]];
        let (text, counts) = run(&doubled, 1024);
        assert_eq!(
            (text.as_str(), counts.retransmitted_bytes),
            ("hello wide world|", 6)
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
