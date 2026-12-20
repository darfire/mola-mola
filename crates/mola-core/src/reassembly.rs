//! Puts fragmented payloads back together, within fixed limits.

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use crate::memory::{ALLOCATION, Memory};
use crate::{Discard, DiscardReason, FragmentKey, Piece, ProtocolId, Timestamp};

/// How much may be held while putting fragmented payloads back together, and
/// for how long. Workers share it out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReassemblyLimits {
    /// Bytes held for incomplete payloads, in all, with what it takes to keep track of
    /// them. 4 MiB by default.
    pub memory: usize,
    /// Incomplete payloads at once. 1024 by default.
    pub payloads: usize,
    /// How long to wait for missing pieces, in capture time, for every
    /// protocol. By default, each protocol's own
    /// [`fragment_timeout`](crate::PacketDissector::fragment_timeout), or
    /// [`DEFAULT_TIMEOUT`](Self::DEFAULT_TIMEOUT) for those without one.
    pub timeout: Option<Duration>,
    /// The largest payload put back together. 65535 bytes by default, the most
    /// that IPv4 and IPv6 can split up.
    pub max_payload: usize,
}

impl ReassemblyLimits {
    /// The wait for protocols that do not say: 30 seconds, as Linux has for
    /// IPv4.
    pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
}

impl Default for ReassemblyLimits {
    fn default() -> Self {
        Self {
            memory: 4 << 20,
            payloads: 1024,
            timeout: None,
            max_payload: 65535,
        }
    }
}

/// What putting fragments together has done so far.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReassemblyStats {
    /// Incomplete payloads held now.
    pub open: usize,
    /// Bytes held for them now.
    pub bytes_held: usize,
    /// Payloads put back together.
    pub completed: u64,
    /// Payloads given up on, by reason.
    pub timed_out: u64,
    /// See [`DiscardReason::Evicted`].
    pub evicted: u64,
    /// See [`DiscardReason::Conflict`].
    pub conflicts: u64,
    /// See [`DiscardReason::TooLarge`].
    pub too_large: u64,
}

impl ReassemblyStats {
    /// Adds what another worker did.
    pub(crate) fn add(&mut self, other: &Self) {
        self.open += other.open;
        self.bytes_held += other.bytes_held;
        self.completed += other.completed;
        self.timed_out += other.timed_out;
        self.evicted += other.evicted;
        self.conflicts += other.conflicts;
        self.too_large += other.too_large;
    }
}

type Id = (ProtocolId, FragmentKey);

/// The incomplete payloads, oldest first.
#[derive(Debug)]
pub(crate) struct Reassembler {
    limits: ReassemblyLimits,
    open: HashMap<Id, Box<Assembly>>,
    /// Open payloads in the order they started, one queue per timeout, for
    /// timeouts and eviction. Entries whose serial number no longer matches
    /// are left over from payloads that are gone, and are skipped.
    order: Vec<(Duration, VecDeque<(Id, u64)>)>,
    /// Emptied assemblies, kept to avoid allocating. Boxed, so that handing
    /// one out and taking it back moves a pointer rather than the whole thing.
    #[allow(clippy::vec_box)]
    spare: Vec<Box<Assembly>>,
    /// What payloads take, spare ones included.
    memory: Memory,
    spare_bytes: usize,
    /// Their bytes.
    held: usize,
    serial: u64,
    /// The latest capture time seen.
    now: Option<Timestamp>,
    stats: ReassemblyStats,
}

/// One payload being put back together.
#[derive(Debug, Default)]
pub(crate) struct Assembly {
    serial: u64,
    first_seen: Option<Timestamp>,
    first_packet: u64,
    pub(crate) data: Vec<u8>,
    /// The ranges received, sorted, without overlaps or gaps between them.
    have: Vec<(usize, usize)>,
    /// The length, once the last piece arrived.
    total: Option<usize>,
    pub(crate) pieces: Vec<Piece>,
    /// What was counted for it.
    size: usize,
}

/// What a payload takes besides its lists: itself, and its places in the table and
/// in a queue.
const PAYLOAD: usize = size_of::<Assembly>() + 6 * size_of::<(Id, u64)>() + 4 * ALLOCATION;

/// What a list takes once it has so many more items.
fn grown<T>(list: &Vec<T>, len: usize) -> usize {
    let room = match len > list.capacity() {
        true => len.max(2 * list.capacity()).max(4),
        false => list.capacity(),
    };
    room * size_of::<T>()
}

impl Assembly {
    /// What it takes, or would with data up to `end` and another piece.
    fn size(&self, more: Option<usize>) -> usize {
        let another = usize::from(more.is_some());
        PAYLOAD
            + grown(&self.data, more.unwrap_or(0))
            + grown(&self.have, self.have.len() + another)
            + grown(&self.pieces, self.pieces.len() + another)
    }
}

/// A piece that just arrived.
#[derive(Clone, Copy)]
pub(crate) struct Arrival<'a> {
    pub protocol: ProtocolId,
    pub key: FragmentKey,
    pub offset: usize,
    pub more: bool,
    pub bytes: &'a [u8],
    pub packet: u64,
    /// Where the bytes are in their packet.
    pub packet_offset: usize,
    pub timestamp: Option<Timestamp>,
    /// How long to wait for the rest, if this piece starts a payload.
    pub timeout: Duration,
}

/// Most emptied assemblies kept for reuse.
const MAX_SPARE: usize = 64;

impl Reassembler {
    /// `memory` is the limit for bytes, not the one in `limits`.
    pub fn new(limits: ReassemblyLimits, memory: Memory) -> Self {
        Self {
            limits,
            memory,
            spare_bytes: 0,
            open: HashMap::new(),
            order: Vec::new(),
            spare: Vec::new(),
            held: 0,
            serial: 0,
            now: None,
            stats: ReassemblyStats::default(),
        }
    }

    pub fn is_idle(&self) -> bool {
        self.open.is_empty()
    }

    pub fn stats(&self) -> ReassemblyStats {
        ReassemblyStats {
            open: self.open.len(),
            bytes_held: self.held,
            ..self.stats
        }
    }

    /// Gives up on payloads whose pieces did not all arrive in time. Time only
    /// moves forward, whatever order the packets come in.
    // Kept out of line, so that the engine's common path stays small.
    #[cold]
    #[inline(never)]
    pub fn expire(&mut self, now: Timestamp, discard: &mut impl FnMut(Discard)) {
        let now = self.now.map_or(now, |seen| seen.max(now));
        self.now = Some(now);
        for queue in 0..self.order.len() {
            let timeout = i64::try_from(self.order[queue].0.as_nanos()).unwrap_or(i64::MAX);
            while let Some(&(id, serial)) = self.order[queue].1.front() {
                match self.open.get(&id) {
                    Some(assembly) if assembly.serial == serial => {
                        // Payloads without capture times never time out.
                        let Some(seen) = assembly.first_seen else {
                            break;
                        };
                        if now.as_nanos().saturating_sub(seen.as_nanos()) <= timeout {
                            break;
                        }
                        self.order[queue].1.pop_front();
                        self.give_up(&id, DiscardReason::Timeout, discard);
                    }
                    _ => {
                        self.order[queue].1.pop_front();
                    }
                }
            }
        }
    }

    /// Adds a piece. Returns the whole payload if this piece completed it.
    #[cold]
    #[inline(never)]
    pub fn add(
        &mut self,
        arrival: Arrival<'_>,
        discard: &mut impl FnMut(Discard),
    ) -> Option<Box<Assembly>> {
        let id = (arrival.protocol, arrival.key);
        let (offset, bytes) = (arrival.offset, arrival.bytes);
        let end = offset.saturating_add(bytes.len());
        if end > self.limits.max_payload || end > self.memory.limit() {
            if self.open.contains_key(&id) {
                self.give_up(&id, DiscardReason::TooLarge, discard);
            } else {
                self.stats.too_large += 1;
                discard(Discard {
                    reason: DiscardReason::TooLarge,
                    protocol: arrival.protocol,
                    first_packet: arrival.packet,
                    fragments: 1,
                    bytes: 0,
                });
            }
            return None;
        }
        if !self.open.contains_key(&id) {
            while self.open.len() >= self.limits.payloads.max(1) {
                if !self.evict_oldest(&id, discard) {
                    break;
                }
            }
            self.start(id, &arrival);
        }

        let assembly = &self.open[&id];
        let ends_elsewhere = match assembly.total {
            Some(total) => end > total || (!arrival.more && end != total),
            None => !arrival.more && assembly.have.last().is_some_and(|&(_, e)| e > end),
        };
        let disagrees = assembly.have.iter().any(|&(start, stop)| {
            let (from, to) = (start.max(offset), stop.min(end));
            from < to && assembly.data[from..to] != bytes[from - offset..to - offset]
        });
        if ends_elsewhere || disagrees {
            self.give_up(&id, DiscardReason::Conflict, discard);
            return None;
        }

        let grow = end.saturating_sub(assembly.data.len());
        let more = assembly.size(Some(end)) - assembly.size;
        while !self.fits(more) {
            if !self.evict_oldest(&id, discard) {
                self.give_up(&id, DiscardReason::Evicted, discard);
                return None;
            }
        }
        let assembly = self.open.get_mut(&id).expect("just checked");
        if assembly.data.len() < end {
            assembly.data.resize(end, 0);
            self.held += grow;
        }
        assembly.data[offset..end].copy_from_slice(bytes);
        if !arrival.more {
            assembly.total = Some(end);
        }
        merge(&mut assembly.have, (offset, end));
        assembly.pieces.push(Piece {
            packet: arrival.packet,
            offset: arrival.packet_offset,
            start: offset,
            len: bytes.len(),
        });
        let size = assembly.size(None);
        self.memory.add(size.saturating_sub(assembly.size));
        self.memory.remove(assembly.size.saturating_sub(size));
        assembly.size = size;
        let complete = match assembly.total {
            Some(0) => true,
            Some(total) => assembly.have == [(0, total)],
            None => false,
        };
        if !complete {
            return None;
        }
        let mut assembly = self.take(&id)?;
        self.stats.completed += 1;
        // In the order they fill the payload, as promised by `Origin`.
        assembly.pieces.sort_by_key(|piece| piece.start);
        Some(assembly)
    }

    /// Takes back a payload that was handed out, to reuse its memory.
    pub fn recycle(&mut self, mut assembly: Box<Assembly>) {
        let room = self.spare_bytes + assembly.size <= self.memory.limit() / 4;
        if !room || self.spare.len() == MAX_SPARE {
            self.memory.remove(assembly.size);
        } else {
            self.spare_bytes += assembly.size;
            assembly.data.clear();
            assembly.have.clear();
            assembly.pieces.clear();
            assembly.total = None;
            self.spare.push(assembly);
        }
    }

    /// Whether there is room for so much more. Gives up spare payloads for it.
    fn fits(&mut self, more: usize) -> bool {
        if self.memory.fits(more) {
            return true;
        }
        self.memory.remove(self.spare_bytes);
        self.spare_bytes = 0;
        self.spare.clear();
        self.memory.fits(more)
    }

    fn start(&mut self, id: Id, arrival: &Arrival<'_>) {
        self.serial += 1;
        let mut assembly = self.spare.pop().unwrap_or_default();
        // A spare one is counted already. Whether a new one fits is seen next.
        self.spare_bytes -= assembly.size;
        if assembly.size == 0 {
            assembly.size = assembly.size(None);
            self.memory.add(assembly.size);
        }
        assembly.serial = self.serial;
        assembly.first_seen = arrival.timestamp;
        assembly.first_packet = arrival.packet;
        self.open.insert(id, assembly);
        let timeout = self.limits.timeout.unwrap_or(arrival.timeout);
        let queue = match self.order.iter().position(|(t, _)| *t == timeout) {
            Some(queue) => queue,
            None => {
                self.order.push((timeout, VecDeque::new()));
                self.order.len() - 1
            }
        };
        self.order[queue].1.push_back((id, self.serial));
        // Left-over entries pile up behind a payload that never times out.
        let queued: usize = self.order.iter().map(|(_, q)| q.len()).sum();
        if queued > 2 * self.open.len() + 16 {
            let open = &self.open;
            for (_, queue) in &mut self.order {
                queue.retain(|(id, serial)| open.get(id).is_some_and(|a| a.serial == *serial));
            }
        }
    }

    /// Gives up on the oldest payload other than `keep`. Returns whether there
    /// was one.
    fn evict_oldest(&mut self, keep: &Id, discard: &mut impl FnMut(Discard)) -> bool {
        // The oldest is the live one with the lowest serial number, at or near
        // the front of some queue.
        let mut oldest: Option<(u64, usize, usize)> = None;
        for (q, (_, queue)) in self.order.iter_mut().enumerate() {
            let mut index = 0;
            while let Some(&(id, serial)) = queue.get(index) {
                let live = self.open.get(&id).is_some_and(|a| a.serial == serial);
                if !live {
                    queue.remove(index);
                } else if id == *keep {
                    index += 1;
                } else {
                    if oldest.is_none_or(|(s, _, _)| serial < s) {
                        oldest = Some((serial, q, index));
                    }
                    break;
                }
            }
        }
        let Some((_, q, index)) = oldest else {
            return false;
        };
        let (id, _) = self.order[q].1.remove(index).expect("found above");
        self.give_up(&id, DiscardReason::Evicted, discard);
        true
    }

    fn give_up(&mut self, id: &Id, reason: DiscardReason, discard: &mut impl FnMut(Discard)) {
        let Some(assembly) = self.take(id) else {
            return;
        };
        let counter = match reason {
            DiscardReason::Timeout => &mut self.stats.timed_out,
            DiscardReason::Evicted => &mut self.stats.evicted,
            DiscardReason::Conflict => &mut self.stats.conflicts,
            DiscardReason::TooLarge => &mut self.stats.too_large,
        };
        *counter += 1;
        discard(Discard {
            reason,
            protocol: id.0,
            first_packet: assembly.first_packet,
            fragments: assembly.pieces.len(),
            bytes: assembly.data.len(),
        });
        self.recycle(assembly);
    }

    fn take(&mut self, id: &Id) -> Option<Box<Assembly>> {
        let assembly = self.open.remove(id)?;
        self.held -= assembly.data.len();
        Some(assembly)
    }
}

/// Adds a range to a sorted list of ranges, joining any it touches.
fn merge(ranges: &mut Vec<(usize, usize)>, (start, end): (usize, usize)) {
    ranges.push((start, end));
    ranges.sort_unstable();
    let mut joined = 0;
    for i in 1..ranges.len() {
        if ranges[i].0 <= ranges[joined].1 {
            ranges[joined].1 = ranges[joined].1.max(ranges[i].1);
        } else {
            joined += 1;
            ranges[joined] = ranges[i];
        }
    }
    ranges.truncate(joined + 1);
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP: ProtocolId = ProtocolId::new("ip");

    fn key(n: u8) -> FragmentKey {
        FragmentKey::new(&[&[n]]).unwrap()
    }

    fn arrival(n: u8, offset: usize, more: bool, bytes: &[u8], seconds: i64) -> Arrival<'_> {
        Arrival {
            protocol: IP,
            key: key(n),
            offset,
            more,
            bytes,
            packet: seconds as u64,
            packet_offset: 0,
            timestamp: Some(Timestamp::from_nanos(seconds * 1_000_000_000)),
            timeout: ReassemblyLimits::DEFAULT_TIMEOUT,
        }
    }

    fn limits() -> ReassemblyLimits {
        ReassemblyLimits {
            memory: 0,
            payloads: 2,
            timeout: Some(Duration::from_secs(5)),
            max_payload: 60,
        }
    }

    fn small(limits: ReassemblyLimits) -> Reassembler {
        Reassembler::new(limits, Memory::new(10 * PAYLOAD))
    }

    /// Adds pieces and returns what completed, and why anything was given up.
    fn feed(
        reassembler: &mut Reassembler,
        pieces: &[Arrival<'_>],
    ) -> (Vec<Vec<u8>>, Vec<DiscardReason>) {
        let (mut done, mut discarded) = (Vec::new(), Vec::new());
        for piece in pieces {
            let piece = *piece;
            let mut note = |d: Discard| discarded.push(d.reason);
            if let Some(time) = piece.timestamp {
                reassembler.expire(time, &mut note);
            }
            if let Some(assembly) = reassembler.add(piece, &mut note) {
                done.push(assembly.data.clone());
                reassembler.recycle(assembly);
            }
        }
        (done, discarded)
    }

    #[test]
    fn pieces_in_any_order_give_the_same_payload() {
        let pieces = [
            arrival(1, 0, true, b"abc", 1),
            arrival(1, 3, true, b"def", 1),
            arrival(1, 6, false, b"g", 1),
        ];
        for order in [
            &[0, 1, 2][..],
            &[2, 1, 0],
            &[1, 2, 0],
            &[0, 0, 2, 1],
            &[1, 0, 1, 2],
        ] {
            let mut reassembler = small(limits());
            let chosen: Vec<_> = order.iter().map(|&i| pieces[i]).collect();
            let (done, discarded) = feed(&mut reassembler, &chosen);
            assert_eq!(done, [b"abcdefg".to_vec()], "{order:?}");
            assert!(discarded.is_empty());
            assert_eq!(reassembler.stats().open, 0);
            assert_eq!(reassembler.stats().bytes_held, 0);
        }
        // A copy arriving after the payload is complete starts a new one.
        let mut reassembler = small(limits());
        assert_eq!(
            feed(
                &mut reassembler,
                &[pieces[0], pieces[1], pieces[2], pieces[1]]
            )
            .0
            .len(),
            1
        );
        assert_eq!(reassembler.stats().open, 1);
    }

    #[test]
    fn overlaps_must_agree() {
        let mut reassembler = small(limits());
        let agree = [
            arrival(1, 0, true, b"abcd", 1),
            arrival(1, 2, false, b"cdef", 1),
        ];
        assert_eq!(feed(&mut reassembler, &agree).0, [b"abcdef".to_vec()]);
        let disagree = [
            arrival(1, 0, true, b"abcd", 1),
            arrival(1, 2, false, b"XXef", 1),
        ];
        let (done, discarded) = feed(&mut reassembler, &disagree);
        assert!(done.is_empty());
        assert_eq!(discarded, [DiscardReason::Conflict]);
        let two_ends = [
            arrival(2, 4, false, b"ef", 1),
            arrival(2, 0, false, b"ab", 1),
        ];
        assert_eq!(
            feed(&mut reassembler, &two_ends).1,
            [DiscardReason::Conflict]
        );
        let past_the_end = [arrival(3, 2, false, b"cd", 1), arrival(3, 4, true, b"e", 1)];
        assert_eq!(
            feed(&mut reassembler, &past_the_end).1,
            [DiscardReason::Conflict]
        );
        assert_eq!(reassembler.stats().conflicts, 3);
    }

    #[test]
    fn missing_pieces_time_out_on_capture_time() {
        let mut reassembler = small(ReassemblyLimits {
            payloads: 10,
            ..limits()
        });
        let pieces = [
            arrival(1, 0, true, b"abc", 1),
            arrival(2, 0, true, b"abc", 4),
            arrival(3, 0, true, b"abc", 7),
        ];
        let (_, discarded) = feed(&mut reassembler, &pieces);
        assert_eq!(discarded, [DiscardReason::Timeout]);
        // A late piece of the first payload starts afresh.
        let late = [arrival(1, 3, false, b"d", 8)];
        assert!(feed(&mut reassembler, &late).0.is_empty());
        let stats = reassembler.stats();
        assert_eq!((stats.open, stats.timed_out), (3, 1));
    }

    #[test]
    fn each_protocol_waits_as_long_as_it_says() {
        let mut reassembler = small(ReassemblyLimits {
            timeout: None,
            payloads: 10,
            ..limits()
        });
        let patient = Arrival {
            timeout: Duration::from_secs(60),
            ..arrival(1, 0, true, b"a", 0)
        };
        let quick = arrival(2, 0, true, b"b", 1);
        let later = arrival(3, 0, true, b"c", 40);
        let (_, discarded) = feed(&mut reassembler, &[patient, quick, later]);
        // The quick one expired behind the patient one, which still waits.
        assert_eq!(discarded, [DiscardReason::Timeout]);
        assert_eq!(reassembler.stats().open, 2);
        let (_, discarded) = feed(&mut reassembler, &[arrival(4, 0, true, b"d", 61)]);
        assert_eq!(discarded, [DiscardReason::Timeout]);
    }

    #[test]
    fn limits_evict_the_oldest() {
        let mut reassembler = small(limits());
        let too_many = [
            arrival(1, 0, true, b"a", 1),
            arrival(2, 0, true, b"b", 1),
            arrival(3, 0, true, b"c", 1),
        ];
        assert_eq!(
            feed(&mut reassembler, &too_many).1,
            [DiscardReason::Evicted]
        );
        assert_eq!(reassembler.stats().open, 2);

        let limits = ReassemblyLimits {
            max_payload: 60_000,
            ..limits()
        };
        let mut reassembler = Reassembler::new(limits, Memory::new(2 * PAYLOAD + 8000));
        let big = [0; 5000];
        let too_much = [
            arrival(1, 0, true, &big, 1),
            arrival(2, 0, true, &big[..1000], 1),
        ];
        assert!(feed(&mut reassembler, &too_much).1.is_empty());
        let more = [arrival(2, 1000, true, &big, 1)];
        assert_eq!(feed(&mut reassembler, &more).1, [DiscardReason::Evicted]);
        assert_eq!(reassembler.stats().bytes_held, 6000);
        // One that does not fit alone is given up too.
        let alone = [arrival(2, 6000, true, &big[..3000], 1)];
        assert_eq!(feed(&mut reassembler, &alone).1, [DiscardReason::Evicted]);
        assert_eq!(reassembler.stats().bytes_held, 0);
        assert!(reassembler.fits(2 * PAYLOAD + 8000), "nothing is left");
    }

    #[test]
    fn oversized_payloads_are_refused() {
        let mut reassembler = small(limits());
        let pieces = [
            arrival(1, 0, true, b"ab", 1),
            arrival(1, 59, true, b"cd", 1),
        ];
        let (_, discarded) = feed(&mut reassembler, &pieces);
        assert_eq!(discarded, [DiscardReason::TooLarge]);
        assert_eq!(reassembler.stats().open, 0);
    }

    #[test]
    fn ranges_join() {
        let mut ranges = Vec::new();
        for range in [(4, 6), (0, 2), (2, 3), (5, 9), (11, 12)] {
            merge(&mut ranges, range);
        }
        assert_eq!(ranges, [(0, 3), (4, 9), (11, 12)]);
    }
}
