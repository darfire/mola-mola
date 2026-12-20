//! Puts the pieces of a stream in order.

use std::ops::Range;

use mola_core::StreamContext;

use super::session::Held;

/// More pieces than this with holes between them are not normal.
const MAX_PIECES: usize = 64;

/// The bytes of a stream that were not used yet.
#[derive(Debug, Default)]
pub(super) struct Assembly {
    /// Where the first of them is in the stream.
    start: u64,
    /// With holes, which have zeros.
    data: Vec<u8>,
    /// What is there, in order, and never next to each other.
    there: Vec<Range<usize>>,
}

impl Assembly {
    /// Where the next byte is in the stream.
    pub fn start(&self) -> u64 {
        self.start
    }

    /// Takes note of a piece that is used right away. Returns whether it is the next one, with
    /// nothing else there.
    pub fn pass(&mut self, offset: u64, len: usize) -> bool {
        let next = offset == self.start && self.data.is_empty();
        if next {
            self.start = self.start.saturating_add(len as u64);
        }
        next
    }

    /// Adds a piece, if it is not too far ahead and there is room. Returns whether that is so.
    pub fn keep(
        &mut self,
        offset: u64,
        piece: &[u8],
        held: &mut Held,
        context: &mut StreamContext<'_>,
    ) -> bool {
        let Some(needs) = self.needs(offset, piece.len(), context.buffer_limit()) else {
            return false;
        };
        if !held.take(needs, context) {
            return false;
        }
        let before = self.len();
        let taken = self.add(offset, piece);
        held.give_back(needs - (self.len() - before), context);
        taken
    }

    /// How much memory it needs to add a piece. `None` if that is too far ahead.
    fn needs(&self, offset: u64, len: usize, limit: usize) -> Option<usize> {
        let end = offset.checked_add(len as u64)?.saturating_sub(self.start);
        let end = usize::try_from(end).ok().filter(|end| *end <= limit)?;
        Some(end.saturating_sub(self.data.len()))
    }

    /// Adds a piece that [`needs`](Self::needs) accepted. What is there already stays as
    /// it is. Returns whether it was taken.
    fn add(&mut self, offset: u64, bytes: &[u8]) -> bool {
        // Some of it may have been used before.
        let old = self.start.saturating_sub(offset).min(bytes.len() as u64);
        let bytes = &bytes[old as usize..];
        if bytes.is_empty() {
            return true;
        }
        let at = (offset + old - self.start) as usize;
        let end = at + bytes.len();
        // Those that it touches become one.
        let first = self.there.partition_point(|there| there.end < at);
        let last = self.there.partition_point(|there| there.start <= end);
        if first == last && self.there.len() == MAX_PIECES {
            return false;
        }
        if self.data.len() < end {
            self.data.resize(end, 0);
        }
        let mut from = at;
        let mut whole = at..end;
        for there in &self.there[first..last] {
            if from < there.start {
                self.data[from..there.start].copy_from_slice(&bytes[from - at..there.start - at]);
            }
            from = from.max(there.end);
            whole = whole.start.min(there.start)..whole.end.max(there.end);
        }
        if from < end {
            self.data[from..end].copy_from_slice(&bytes[from - at..]);
        }
        self.there.splice(first..last, [whole]);
        true
    }

    /// The next bytes, up to the first hole.
    pub fn ready(&self) -> &[u8] {
        match self.there.first() {
            Some(there) if there.start == 0 => &self.data[..there.end],
            _ => &[],
        }
    }

    /// Is done with the next bytes, which are [ready](Self::ready).
    pub fn consume(&mut self, len: usize) {
        self.data.drain(..len);
        self.start += len as u64;
        for there in &mut self.there {
            *there = there.start.saturating_sub(len)..there.end - len;
        }
        self.there.retain(|there| !there.is_empty());
        if self.data.is_empty() {
            self.data = Vec::new();
        }
    }

    /// How much memory it takes.
    pub fn len(&self) -> usize {
        self.data.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pieces_in_any_order() {
        let text: Vec<u8> = (0..60).collect();
        // Every way to cut it in three overlapping pieces, in every order.
        for a in (1..60_usize).step_by(7) {
            for b in (a..60).step_by(5) {
                let pieces = [0..a, a.saturating_sub(3)..b, b.saturating_sub(1)..60];
                for order in [
                    [0, 1, 2],
                    [0, 2, 1],
                    [1, 0, 2],
                    [1, 2, 0],
                    [2, 0, 1],
                    [2, 1, 0],
                ] {
                    let mut assembly = Assembly::default();
                    for i in order {
                        let piece = pieces[i].clone();
                        assert!(
                            assembly
                                .needs(piece.start as u64, piece.len(), 60)
                                .is_some()
                        );
                        assert!(assembly.add(piece.start as u64, &text[piece]));
                    }
                    assert_eq!(assembly.ready(), text);
                    assert_eq!(assembly.there.len(), 1);
                }
            }
        }
    }

    #[test]
    fn what_was_used_does_not_come_again() {
        let mut assembly = Assembly::default();
        assert!(assembly.add(0, b"abcd") && assembly.add(6, b"gh"));
        assembly.consume(3);
        assert_eq!((assembly.ready(), assembly.len()), (&b"d"[..], 5));
        assert!(assembly.add(0, b"xyz") && assembly.add(2, b"cdef"));
        assert_eq!(assembly.ready(), b"defgh");
        // The first to come counts.
        assert!(assembly.add(3, b"DEFGHI"));
        assert_eq!(assembly.ready(), b"defghI");
        assembly.consume(6);
        assert_eq!((assembly.ready(), assembly.len()), (&b""[..], 0));
    }

    #[test]
    fn limits() {
        let assembly = Assembly::default();
        assert_eq!(assembly.needs(90, 10, 100), Some(100));
        assert_eq!(assembly.needs(90, 11, 100), None);
        assert_eq!(assembly.needs(u64::MAX, 2, 100), None);
        let mut assembly = Assembly::default();
        for i in 0..MAX_PIECES as u64 {
            assert!(assembly.add(1 + i * 2, b"a"));
        }
        assert!(!assembly.add(999, b"a"));
        // One that closes holes is still welcome.
        assert!(assembly.add(0, &[b'a'; 20]));
    }
}
