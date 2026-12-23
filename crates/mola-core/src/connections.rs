//! Tells which connection each packet belongs to, within fixed limits.

use std::cell::Cell;
use std::collections::{HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::time::Duration;

use crate::connection::{Connection, Facts, Pairs};
use crate::events::Asks;
use crate::hash::Seeded;
use crate::memory::{ALLOCATION, Memory, Pool};
use crate::messages::{FOLLOWING, Follower, Message, Protocols, Room};
use crate::stream_stack::StreamStack;
use crate::streams::{Buffers, Segment, Stream, StreamOut};
use crate::{
    ConnectionEnd, ConnectionId, ConnectionInfo, Direction, EndReason, Form, ProtocolId, ReadAs,
    Signal, StackEntry, Timestamp,
};

/// How many connections to keep track of. Workers share out the number of
/// connections and the memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionLimits {
    /// Connections at once; the one silent longest makes room for a new one.
    /// About a million by default.
    pub connections: usize,
    /// How long any connection may be silent, overriding what each protocol
    /// says, such as 5 minutes for TCP and 1 minute for UDP.
    pub idle: Option<Duration>,
    /// How long a closed or reset connection is remembered, so that its last
    /// packets, such as TCP's final acknowledgments, still count as part of
    /// it. 10 seconds by default.
    pub linger: Duration,
    /// Early stream data held per direction while waiting for a hole to fill.
    /// 64 KiB by default; past it, the hole is reported as a gap.
    pub stream_buffer: usize,
    /// Early stream data held in all, with what it takes to keep track of it. 64 MiB
    /// by default. Unfinished messages of
    /// [stream protocols](crate::StreamProtocol) may take as much again, and
    /// `stream_buffer` each; past either, their connection is no longer looked into.
    pub stream_memory: usize,
    /// [Inner streams](crate::StreamProtocol::has_inner) that one connection can have open, such as
    /// those of a protocol that carries many. 1000 by default; more are
    /// [not followed](ConnectionStats::inner_refused).
    pub inner_streams: usize,
    /// Flows that taps [dropped](crate::Notice::drop_at), remembered at once; the one
    /// idle longest makes room for a new one. 65536 by default.
    pub drop_rules: usize,
    /// How long a dropped flow is remembered after its last packet. 1 minute by
    /// default, as long as UDP traffic counts as one connection.
    pub drop_idle: Duration,
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        Self {
            connections: 1 << 20,
            idle: None,
            linger: Duration::from_secs(10),
            stream_buffer: 64 << 10,
            stream_memory: 64 << 20,
            inner_streams: 1000,
            drop_rules: 1 << 16,
            drop_idle: Duration::from_secs(60),
        }
    }
}

/// What connection tracking has done so far.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConnectionStats {
    /// Connections open now.
    pub open: usize,
    /// Connections seen.
    pub started: u64,
    /// Connections over, by reason.
    pub closed: u64,
    /// See [`EndReason::Reset`].
    pub reset: u64,
    /// See [`EndReason::Timeout`].
    pub timed_out: u64,
    /// See [`EndReason::Evicted`].
    pub evicted: u64,
    /// Stream segments that arrived ahead of a hole.
    pub out_of_order: u64,
    /// Stream bytes that arrived again. See
    /// [`OnStreamRetransmission`](crate::OnStreamRetransmission).
    pub retransmitted_bytes: u64,
    /// Connections that the application chose to skip: every tap that saw
    /// them, if there are several.
    pub skipped: u64,
    /// Streams in connections, such as HTTP/2 streams, that every tap that follows
    /// the connection chose to skip, so that they were not followed any more.
    pub streams_skipped: u64,
    /// Holes in streams that never filled.
    pub gaps: u64,
    /// Bytes in those holes.
    pub gap_bytes: u64,
    /// Early pieces of a stream that disagreed about the same bytes.
    pub conflicts: u64,
    /// Inner streams that were not followed, as too many were open or there was no
    /// memory.
    pub inner_refused: u64,
    /// Early stream data and unfinished messages held now, in bytes.
    pub buffered_bytes: usize,
    /// Flows that taps [dropped](crate::Notice::drop_at), remembered now.
    pub drop_rules: usize,
    /// Those forgotten after being idle.
    pub drops_expired: u64,
    /// Those forgotten to make room for others.
    pub drops_evicted: u64,
    /// Packets that a tap did not get, as it had dropped their flow.
    pub dropped: u64,
}

impl ConnectionStats {
    /// Adds what another worker did.
    pub(crate) fn add(&mut self, other: &Self) {
        self.open += other.open;
        self.started += other.started;
        self.closed += other.closed;
        self.reset += other.reset;
        self.timed_out += other.timed_out;
        self.evicted += other.evicted;
        self.out_of_order += other.out_of_order;
        self.retransmitted_bytes += other.retransmitted_bytes;
        self.skipped += other.skipped;
        self.streams_skipped += other.streams_skipped;
        self.gaps += other.gaps;
        self.gap_bytes += other.gap_bytes;
        self.conflicts += other.conflicts;
        self.inner_refused += other.inner_refused;
        self.buffered_bytes += other.buffered_bytes;
        self.drop_rules += other.drop_rules;
        self.drops_expired += other.drops_expired;
        self.drops_evicted += other.drops_evicted;
        self.dropped += other.dropped;
    }
}

/// What the tracker reports, in the order it happens.
pub(crate) enum Out<'a> {
    /// Which connection the packet belongs to. When it starts, callbacks can leave
    /// how to read it.
    Connection(Connection<'a>, ConnectionInfo, &'a Cell<Option<ReadAs>>),
    /// What its stream's reassembly found.
    Stream(Connection<'a>, StreamOut<'a>),
    /// What a protocol in its streams reports.
    Message(Connection<'a>, Message<'a>),
    /// A connection is over.
    Ended(Connection<'a>, ConnectionEnd),
}

/// Both endpoints of a connection, the lower side first, as 64-bit words, and its
/// zone. Unused words stay zero, so that whole keys can be compared at once.
#[derive(Clone, Copy)]
pub(crate) struct ConnectionKey {
    /// Which pairs these are, the zone, then each side's words.
    words: [u64; 2 + 2 * ConnectionKey::SIDE],
}

impl ConnectionKey {
    /// Words per side: an IPv6 address takes two, a port one.
    const SIDE: usize = 4;

    /// The words of one side.
    pub fn side(&self, lower: bool) -> &[u64] {
        let (low, high) = self.words[2..].split_at(Self::SIDE);
        if lower { low } else { high }
    }
}

impl PartialEq for ConnectionKey {
    fn eq(&self, other: &Self) -> bool {
        // Every word, with no early exit, so that this is not turned into a
        // call to `memcmp`.
        let differences = self.words.iter().zip(&other.words);
        differences.fold(0, |any, (a, b)| any | (a ^ b)) == 0
    }
}

impl Eq for ConnectionKey {}

impl Hash for ConnectionKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for word in self.words {
            state.write_u64(word);
        }
    }
}

impl std::fmt::Debug for ConnectionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ConnectionKey({:x?})", self.words)
    }
}

/// The endpoints of one layer: its bytes, and the pairs that swap.
pub(crate) type Endpoints<'a> = (&'a [u8], Pairs);

/// A field of up to 16 bytes as one or two words, without library calls.
fn words(bytes: &[u8]) -> Option<(u64, Option<u64>)> {
    let fold = |bytes: &[u8]| {
        bytes
            .iter()
            .fold(0u64, |word, byte| word << 8 | u64::from(*byte))
    };
    match bytes.len() {
        0..=8 => Some((fold(bytes), None)),
        9..=16 => {
            let (high, low) = bytes.split_at(bytes.len() - 8);
            Some((fold(high), Some(fold(low))))
        }
        _ => None,
    }
}

/// Whether `a` sorts no later than `b`, word by word, without library calls.
fn not_greater(a: &[u64], b: &[u64]) -> bool {
    for (x, y) in a.iter().zip(b) {
        if x != y {
            return x < y;
        }
    }
    true
}

/// Builds a connection's key from the endpoints of the layer that carries it
/// and of the nearest one below, and its zone, which is 0 for none. Returns the
/// key, and whether the packet's sender is the lower side. `None` if an endpoint
/// is missing or too long.
pub(crate) fn connection_key(
    lower: Option<Endpoints<'_>>,
    own: Endpoints<'_>,
    zone: u64,
) -> Option<(ConnectionKey, bool)> {
    let side = ConnectionKey::SIDE;
    let (mut a, mut b) = ([0u64; ConnectionKey::SIDE], [0u64; ConnectionKey::SIDE]);
    let mut len = 0;
    let mut tag = 0u64;
    for (data, pairs) in lower.into_iter().chain([own]) {
        for (x, y) in pairs {
            // Which pairs: IPv4 and IPv6 addresses must not be confused.
            tag = tag.rotate_left(13)
                ^ u64::from(x.position()?.len() as u32)
                ^ (pairs.len() as u64) << 32;
            let (x, y) = (
                words(data.get(x.position()?)?)?,
                words(data.get(y.position()?)?)?,
            );
            for (wx, wy) in [(Some(x.0), Some(y.0)), (x.1, y.1)] {
                let (Some(wx), Some(wy)) = (wx, wy) else {
                    continue;
                };
                if len == side {
                    return None;
                }
                a[len] = wx;
                b[len] = wy;
                len += 1;
            }
        }
    }
    let sender_is_lower = not_greater(&a, &b);
    let (low, high) = if sender_is_lower { (a, b) } else { (b, a) };
    let mut words = [0u64; 2 + 2 * ConnectionKey::SIDE];
    words[0] = tag;
    words[1] = zone;
    words[2..2 + side].copy_from_slice(&low);
    words[2 + side..].copy_from_slice(&high);
    Some((ConnectionKey { words }, sender_is_lower))
}

/// What tells a connection apart: the protocol that carries it, and its key.
pub(crate) type Id = (ProtocolId, ConnectionKey);

#[derive(Debug)]
struct Flow {
    facts: Facts,
    serial: u64,
    /// When it was last put in its queue.
    queued_at: Option<Timestamp>,
    /// Which sides have closed.
    closed: [bool; 2],
    /// Whether every tap that saw it is done with it, so that only its end
    /// matters.
    skipped: bool,
    /// Whether its end was reported, so that only lingering is left.
    ended: bool,
    idle: Duration,
    /// Each direction's stream, for protocols that report segments.
    streams: Option<Box<[Stream; 2]>>,
    follower: Follower,
}

/// The connections being tracked.
#[derive(Debug)]
pub(crate) struct Tracker {
    limits: ConnectionLimits,
    table: HashMap<Id, Flow, Seeded>,
    /// Connections in the order they were last queued, one queue per idle
    /// time. Entries whose serial number no longer matches are left over.
    queues: Vec<(Duration, VecDeque<(Id, u64)>)>,
    serial: u64,
    next_id: u64,
    id_step: u64,
    now: Option<Timestamp>,
    /// When to look for silent connections next, in nanoseconds.
    next_check: i64,
    stats: ConnectionStats,
    buffers: Buffers,
    protocols: Protocols,
    room: Room,
    /// Where callbacks say which connections they are done with.
    asks: Asks,
}

/// How often silent connections are looked for, in capture time. Timeouts are
/// seconds long, so they end at most this much late.
const CHECK_EVERY: i64 = 1_000_000_000;

/// A packet's part in its connection.
pub(crate) struct Seen {
    pub protocol: ProtocolId,
    pub key: ConnectionKey,
    pub sender_is_lower: bool,
    /// What the key is made of.
    pub pairs: [Pairs; 2],
    pub len: usize,
    pub timestamp: Option<Timestamp>,
    pub signal: Option<Signal>,
    pub idle: Duration,
    /// The stream protocol that its port suggests.
    pub hint: Option<usize>,
    /// In what form it carries data.
    pub form: Form,
    /// The taps whose callbacks the packet is for.
    pub taps: u64,
}

fn index(direction: Direction) -> usize {
    match direction {
        Direction::FromInitiator => 0,
        Direction::FromResponder => 1,
    }
}

impl Tracker {
    /// What so many connections take at most, if room for them is
    /// [reserved](Self::reserve) and their streams are followed.
    pub fn cost(connections: usize) -> usize {
        // Sizes of tables are powers of two, of which 7/8 can be used.
        let table = (2 * connections * 8).div_ceil(7).next_power_of_two();
        // A connection can have two places in the queues, which can have up to twice
        // the room that they need, and for a moment take half of that again.
        let queues = 5 * connections * size_of::<(Id, u64)>();
        let streams = size_of::<[Stream; 2]>() + ALLOCATION;
        table * (size_of::<(Id, Flow)>() + 1) + queues + connections * (streams + FOLLOWING)
    }

    /// Makes room for as many connections as there can be, so that it never takes
    /// more for a moment while a full table moves to a larger one.
    pub fn reserve(&mut self) {
        self.table.reserve(2 * self.limits.connections);
    }

    /// Early data and unfinished messages are held in `memory`, each up to its
    /// limit.
    pub fn new(limits: ConnectionLimits, memory: [Memory; 2], protocols: Protocols) -> Self {
        let [early, messages] = memory;
        Self {
            limits,
            table: HashMap::with_hasher(Seeded::random()),
            queues: Vec::new(),
            serial: 0,
            next_id: 0,
            id_step: 1,
            now: None,
            next_check: i64::MIN,
            stats: ConnectionStats::default(),
            buffers: Buffers::new(limits.stream_buffer, early),
            protocols,
            room: Room {
                pool: Pool::new(messages),
                held: 0,
                per_direction: limits.stream_buffer,
                errors: Vec::new(),
                made: Vec::new(),
                made_end: false,
                inner_streams: limits.inner_streams,
                inner_refused: 0,
            },
            asks: Asks::default(),
        }
    }

    /// Numbers connections `first`, `first + step`, and so on, so that several
    /// workers never share a number.
    pub fn number_from(&mut self, first: u64, step: u64) {
        self.next_id = first;
        self.id_step = step.max(1);
    }

    pub fn is_idle(&self) -> bool {
        self.table.is_empty()
    }

    pub fn stats(&self) -> ConnectionStats {
        let counts = self.buffers.counts;
        ConnectionStats {
            out_of_order: counts.out_of_order,
            retransmitted_bytes: counts.retransmitted_bytes,
            gaps: counts.gaps,
            gap_bytes: counts.gap_bytes,
            conflicts: counts.conflicts,
            inner_refused: self.room.inner_refused,
            buffered_bytes: self.buffers.held + self.room.held,
            ..self.stats
        }
    }

    /// Records a packet, and reports to `out`, in order: connections evicted to
    /// make room, which connection the packet belongs to, what its stream
    /// segment adds, and the connection's end if the packet ends it. Of a skipped
    /// connection, only the end. Returns the taps that are done with it, all
    /// of them if it is skipped.
    pub fn track(
        &mut self,
        seen: Seen,
        segment: Option<(Option<Segment>, &[u8], usize)>,
        out: &mut impl FnMut(Out<'_>),
    ) -> u64 {
        if let Some(time) = seen.timestamp {
            self.now = Some(self.now.map_or(time, |now| now.max(time)));
        }
        let id = (seen.protocol, seen.key);
        let reopening = seen.signal == Some(Signal::Open);
        // A known connection takes one lookup.
        let (info, reason) = match self.table.get_mut(&id) {
            // A new opening on a connection already over starts a new one.
            Some(flow) if !(reopening && flow.ended) => observe(flow, &seen, false),
            found => {
                if found.is_some() {
                    if let Some(mut old) = self.remove(&id) {
                        self.release(&mut old);
                    }
                }
                if self.table.len() >= self.limits.connections.max(1) {
                    self.evict_oldest(out);
                }
                self.start(id, &seen);
                let flow = self.table.get_mut(&id).expect("just made");
                observe(flow, &seen, true)
            }
        };
        let flow = self.table.get_mut(&id).expect("still there");
        flow.facts.seen |= seen.taps;
        let connection = Connection {
            key: &id,
            facts: &flow.facts,
            asks: &self.asks,
        };
        let skipped = flow.skipped;
        let done = if skipped { u64::MAX } else { flow.facts.done };
        if !skipped {
            let choice = Cell::new(None);
            out(Out::Connection(connection, info, &choice));
            if let Some(choice) = choice.get() {
                flow.follower = Follower::asked(&self.protocols, choice, seen.form);
            }
        }
        let raw = self.protocols.raw(id.0);
        let wanted = |f: &Follower| raw || f.wants(&self.protocols, info.direction);
        let unwanted = flow.ended || skipped || !wanted(&flow.follower);
        if let (Some((None, payload, _)), false) = (segment, unwanted) {
            let out = &mut |m: Message<'_>| out(Out::Message(connection, m));
            let path = StreamStack::connection(id.0);
            let protocols = &self.protocols;
            flow.follower.datagram(
                protocols,
                path,
                info.direction,
                payload,
                &mut self.room,
                out,
            );
        }
        if let (Some((Some(segment), payload, missing)), false) = (segment, unwanted) {
            let streams = flow.streams.get_or_insert_with(Default::default);
            let stream = &mut streams[index(info.direction)];
            stream.segment(
                info.direction,
                segment,
                payload,
                missing,
                &mut self.buffers,
                &mut |s| {
                    out(Out::Stream(connection, s));
                    if self.protocols.any() {
                        let out = &mut |m: Message<'_>| out(Out::Message(connection, m));
                        let path = StreamStack::connection(id.0);
                        flow.follower
                            .take(&self.protocols, path, s, &mut self.room, out);
                    }
                },
            );
            if !wanted(&flow.follower) {
                stream.release(&mut self.buffers);
            }
        }
        let Some(reason) = reason else {
            return done;
        };
        let linger = self.limits.linger;
        let mut flow = self.table.remove(&id).expect("still there");
        self.flush(&id, &mut flow, out);
        flow.ended = true;
        // Remembered a little longer, for its last packets.
        flow.idle = linger;
        self.count(reason);
        out(end_of(&id, &flow, reason, &self.asks));
        self.table.insert(id, flow);
        self.queue(id);
        done
    }

    /// Where callbacks say which connections they are done with.
    pub fn asks(&self) -> &Asks {
        &self.asks
    }

    /// Remembers, for events without a packet, which nodes of graph taps took the layer
    /// of a connection.
    pub fn remember_nodes(&mut self, key: &Id, nodes: Box<[(u8, u64)]>) {
        if let Some(flow) = self.table.get_mut(key) {
            flow.facts.nodes = Some(nodes);
        }
    }

    pub fn get<'a>(&'a self, key: &'a Id) -> Option<Connection<'a>> {
        let facts = &self.table.get(key)?.facts;
        Some(Connection {
            key,
            facts,
            asks: &self.asks,
        })
    }

    /// How many streams each stream protocol gave up on, by its place in the list.
    pub fn stream_errors(&self) -> &[u64] {
        &self.room.errors
    }

    /// Notes that these taps are done with a connection. Once all that saw it
    /// are, stops following it, and frees what its streams hold.
    #[cold]
    pub fn skip(&mut self, id: &Id, taps: u64) {
        let Some(flow) = self.table.get_mut(id).filter(|flow| !flow.skipped) else {
            return;
        };
        flow.facts.done |= taps;
        if flow.facts.seen & !flow.facts.done != 0 {
            // Streams that only these taps still wanted are not wanted any more.
            self.stats.streams_skipped += release_streams(flow, &self.protocols, &mut self.room);
            return;
        }
        flow.skipped = true;
        flow.follower.finish(&mut self.room);
        self.stats.skipped += 1;
        if let Some(mut streams) = flow.streams.take() {
            for stream in streams.iter_mut() {
                stream.release(&mut self.buffers);
            }
        }
    }

    /// Notes that these taps are done with a stream in a connection, as
    /// [`StreamStack::stream_entries`](crate::stream_stack::StreamStack::stream_entries) names it. Once all that follow the
    /// connection are, stops following the stream.
    #[cold]
    pub fn skip_stream(&mut self, id: &Id, stream: Box<[StackEntry]>, taps: u64) {
        let Some(flow) = self.table.get_mut(id).filter(|flow| !flow.skipped) else {
            return;
        };
        let streams = flow.facts.streams.get_or_insert_with(Box::default);
        match streams.iter_mut().find(|(known, _)| *known == stream) {
            Some((_, known)) => *known |= taps,
            None => streams.push((stream, taps)),
        }
        self.stats.streams_skipped += release_streams(flow, &self.protocols, &mut self.room);
    }

    /// Ends connections that were silent too long.
    pub fn expire(&mut self, now: Timestamp, out: &mut impl FnMut(Out<'_>)) {
        let now = self.now.map_or(now, |seen| seen.max(now));
        self.now = Some(now);
        if now.as_nanos() < self.next_check {
            return;
        }
        self.next_check = now.as_nanos().saturating_add(CHECK_EVERY);
        for queue in 0..self.queues.len() {
            let idle = i64::try_from(self.queues[queue].0.as_nanos()).unwrap_or(i64::MAX);
            while let Some(&(id, serial)) = self.queues[queue].1.front() {
                let Some(flow) = self.table.get(&id).filter(|f| f.serial == serial) else {
                    self.queues[queue].1.pop_front();
                    continue;
                };
                // Connections without capture times never time out.
                let Some(last) = flow.facts.last_seen else {
                    break;
                };
                // Its last packet came after it was queued, and those behind it were
                // queued later still: none can be silent too long yet.
                let recent = |at: Timestamp| now.as_nanos().saturating_sub(at.as_nanos()) <= idle;
                if flow.queued_at.is_some_and(recent) {
                    break;
                }
                if now.as_nanos().saturating_sub(last.as_nanos()) > idle {
                    self.queues[queue].1.pop_front();
                    if let Some(flow) = self.remove(&id) {
                        self.end(&id, flow, EndReason::Timeout, out);
                    }
                } else if flow.queued_at != flow.facts.last_seen {
                    // Active since it was queued: to the back, in order again.
                    self.queues[queue].1.pop_front();
                    self.queue(id);
                } else {
                    break;
                }
            }
        }
    }

    /// Reports every open connection as unfinished, and forgets them all.
    pub fn finish(&mut self, out: &mut impl FnMut(Out<'_>)) {
        let mut all: Vec<_> = self.table.drain().collect();
        all.sort_by_key(|(_, flow)| flow.facts.id);
        for (id, flow) in all {
            self.end(&id, flow, EndReason::Unfinished, out);
        }
        self.queues.clear();
    }

    /// Ends a connection taken out of the table: passes on what its streams
    /// still hold, then reports its end, unless that was done already.
    fn end(&mut self, id: &Id, mut flow: Flow, reason: EndReason, out: &mut impl FnMut(Out<'_>)) {
        if flow.ended {
            self.release(&mut flow);
            return;
        }
        self.flush(id, &mut flow, out);
        self.count(reason);
        out(end_of(id, &flow, reason, &self.asks));
    }

    /// Passes on what a connection's streams still hold, with gaps for the
    /// holes, and gives their memory back.
    fn flush(&mut self, id: &Id, flow: &mut Flow, out: &mut impl FnMut(Out<'_>)) {
        let connection = Connection {
            key: id,
            facts: &flow.facts,
            asks: &self.asks,
        };
        if let Some(streams) = &mut flow.streams {
            for (stream, direction) in streams
                .iter_mut()
                .zip([Direction::FromInitiator, Direction::FromResponder])
            {
                stream.flush(direction, &mut self.buffers, &mut |s| {
                    out(Out::Stream(connection, s));
                    if self.protocols.any() {
                        let out = &mut |m: Message<'_>| out(Out::Message(connection, m));
                        let path = StreamStack::connection(id.0);
                        flow.follower
                            .take(&self.protocols, path, s, &mut self.room, out);
                    }
                });
            }
        }
        self.release(flow);
    }

    fn release(&mut self, flow: &mut Flow) {
        flow.follower.finish(&mut self.room);
        if let Some(mut streams) = flow.streams.take() {
            for stream in streams.iter_mut() {
                stream.release(&mut self.buffers);
            }
        }
    }

    fn start(&mut self, id: Id, seen: &Seen) {
        self.serial += 1;
        let connection = ConnectionId(self.next_id);
        self.next_id += self.id_step;
        self.stats.started += 1;
        self.stats.open += 1;
        // An acceptance seen first means the opening was missed: the other side
        // opened.
        let initiator_is_lower = match seen.signal {
            Some(Signal::Accept) => !seen.sender_is_lower,
            _ => seen.sender_is_lower,
        };
        let idle = self.limits.idle.unwrap_or(seen.idle);
        self.table.insert(
            id,
            Flow {
                facts: Facts {
                    id: connection,
                    initiator_is_lower,
                    pairs: seen.pairs,
                    first_seen: seen.timestamp,
                    last_seen: seen.timestamp,
                    packets: [0; 2],
                    bytes: [0; 2],
                    seen: 0,
                    done: 0,
                    streams: None,
                    nodes: None,
                },
                serial: self.serial,
                queued_at: None,
                closed: [false; 2],
                skipped: false,
                ended: false,
                idle,
                streams: None,
                follower: Follower::by_port(seen.hint, seen.form),
            },
        );
        self.queue(id);
    }

    /// Puts a connection at the back of the queue for its idle time.
    fn queue(&mut self, id: Id) {
        self.serial += 1;
        let serial = self.serial;
        let Some(flow) = self.table.get_mut(&id) else {
            return;
        };
        flow.serial = serial;
        flow.queued_at = flow.facts.last_seen;
        let idle = flow.idle;
        let queue = match self.queues.iter().position(|(d, _)| *d == idle) {
            Some(queue) => queue,
            None => {
                self.queues.push((idle, VecDeque::new()));
                self.queues.len() - 1
            }
        };
        self.queues[queue].1.push_back((id, serial));
        // Left-over entries pile up behind a connection without capture times.
        let queued: usize = self.queues.iter().map(|(_, q)| q.len()).sum();
        if queued > 2 * self.table.len() + 16 {
            let table = &self.table;
            for (_, queue) in &mut self.queues {
                queue.retain(|(id, serial)| table.get(id).is_some_and(|f| f.serial == *serial));
                queue.shrink_to(2 * queue.len() + 16);
            }
        }
    }

    /// Makes room by ending the connection that was queued longest ago.
    fn evict_oldest(&mut self, out: &mut impl FnMut(Out<'_>)) {
        let mut oldest: Option<(u64, usize)> = None;
        for (q, (_, queue)) in self.queues.iter_mut().enumerate() {
            while let Some(&(id, serial)) = queue.front() {
                if self.table.get(&id).is_some_and(|f| f.serial == serial) {
                    if oldest.is_none_or(|(s, _)| serial < s) {
                        oldest = Some((serial, q));
                    }
                    break;
                }
                queue.pop_front();
            }
        }
        let Some((_, q)) = oldest else {
            return;
        };
        let (id, _) = self.queues[q].1.pop_front().expect("found above");
        if let Some(flow) = self.remove(&id) {
            self.end(&id, flow, EndReason::Evicted, out);
        }
    }

    fn remove(&mut self, id: &Id) -> Option<Flow> {
        self.table.remove(id)
    }

    /// Counts the end of a connection, once for each.
    fn count(&mut self, reason: EndReason) {
        self.stats.open -= 1;
        let counter = match reason {
            EndReason::Closed => &mut self.stats.closed,
            EndReason::Reset => &mut self.stats.reset,
            EndReason::Timeout => &mut self.stats.timed_out,
            EndReason::Evicted => &mut self.stats.evicted,
            EndReason::Unfinished => return,
        };
        *counter += 1;
    }
}

/// Stops following the streams of a connection that no tap that follows it wants.
/// Returns how many were still followed.
fn release_streams(flow: &mut Flow, protocols: &Protocols, room: &mut Room) -> u64 {
    let following = flow.facts.seen & !flow.facts.done;
    let Some(streams) = &flow.facts.streams else {
        return 0;
    };
    let unwanted = streams.iter().filter(|(_, taps)| following & !taps == 0);
    let released = unwanted.filter(|(stream, _)| flow.follower.release(protocols, stream, room));
    released.count() as u64
}

/// Counts a packet in its connection. Returns what to report, and a reason to
/// end the connection if the packet ends it.
fn observe(flow: &mut Flow, seen: &Seen, started: bool) -> (ConnectionInfo, Option<EndReason>) {
    let direction = if seen.sender_is_lower == flow.facts.initiator_is_lower {
        Direction::FromInitiator
    } else {
        Direction::FromResponder
    };
    let side = index(direction);
    flow.facts.packets[side] += 1;
    flow.facts.bytes[side] += seen.len as u64;
    flow.facts.last_seen = seen.timestamp.or(flow.facts.last_seen);
    let info = ConnectionInfo {
        id: flow.facts.id,
        protocol: seen.protocol,
        direction,
        started,
    };
    let reason = match seen.signal {
        Some(Signal::Reset) => Some(EndReason::Reset),
        Some(Signal::Close) => {
            flow.closed[side] = true;
            flow.closed.iter().all(|c| *c).then_some(EndReason::Closed)
        }
        _ => None,
    };
    // Only once.
    (info, reason.filter(|_| !flow.ended))
}

fn end_of<'a>(key: &'a Id, flow: &'a Flow, reason: EndReason, asks: &'a Asks) -> Out<'a> {
    let end = ConnectionEnd {
        id: flow.facts.id,
        protocol: key.0,
        reason,
        first_seen: flow.facts.first_seen,
        last_seen: flow.facts.last_seen,
        packets: flow.facts.packets,
        bytes: flow.facts.bytes,
    };
    let facts = &flow.facts;
    Out::Ended(Connection { key, facts, asks }, end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode;
    use crate::{FieldId, field};

    const IP: ProtocolId = ProtocolId::new("ip");
    const SRC: FieldId = field!(FieldId::new(IP, "src", decode::bytes).at(0..2));
    const DST: FieldId = field!(FieldId::new(IP, "dst", decode::bytes).at(2..4));

    #[test]
    fn both_directions_share_a_key() {
        let pairs: &'static [(FieldId, FieldId)] = &[(SRC, DST)];
        let (forward, lower) = connection_key(None, (&[1, 1, 2, 2], pairs), 0).unwrap();
        let (backward, other) = connection_key(None, (&[2, 2, 1, 1], pairs), 0).unwrap();
        assert!(forward == backward);
        assert_ne!(lower, other);
        assert!(
            connection_key(None, (&[1, 1, 2], pairs), 0).is_none(),
            "too short"
        );
    }
}
