//! Tells which connection each packet belongs to, within fixed limits.

use std::collections::{HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::time::Duration;

use crate::hash::Seeded;
use crate::{
    ConnectionEnd, ConnectionId, ConnectionInfo, Direction, EndReason, FieldId, ProtocolId, Signal,
    Timestamp,
};

/// How many connections an [`Engine`](crate::Engine) keeps track of.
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
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        Self {
            connections: 1 << 20,
            idle: None,
            linger: Duration::from_secs(10),
        }
    }
}

/// What an engine's connection tracking has done so far.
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
}

/// Both endpoints of a connection, the lower side first, as 64-bit words.
/// Unused words stay zero, so that whole keys can be compared at once.
#[derive(Clone, Copy)]
pub(crate) struct ConnectionKey {
    /// Which pairs these are, then each side's words.
    words: [u64; 1 + 2 * ConnectionKey::SIDE],
}

impl ConnectionKey {
    /// Words per side: an IPv6 address takes two, a port one.
    const SIDE: usize = 4;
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
pub(crate) type Endpoints<'a> = (&'a [u8], &'static [(FieldId, FieldId)]);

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
/// and of the nearest one below. Returns the key, and whether the packet's
/// sender is the lower side. `None` if an endpoint is missing or too long.
pub(crate) fn connection_key(
    lower: Option<Endpoints<'_>>,
    own: Endpoints<'_>,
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
    let mut words = [0u64; 1 + 2 * ConnectionKey::SIDE];
    words[0] = tag;
    words[1..=side].copy_from_slice(&low);
    words[1 + side..].copy_from_slice(&high);
    Some((ConnectionKey { words }, sender_is_lower))
}

type Id = (ProtocolId, ConnectionKey);

#[derive(Debug)]
struct Flow {
    id: ConnectionId,
    serial: u64,
    /// Whether the initiator is the lower side of the key.
    initiator_is_lower: bool,
    first_seen: Option<Timestamp>,
    last_seen: Option<Timestamp>,
    /// When it was last put in its queue.
    queued_at: Option<Timestamp>,
    packets: [u64; 2],
    bytes: [u64; 2],
    /// Which sides have closed.
    closed: [bool; 2],
    /// Whether its end was reported, so that only lingering is left.
    ended: bool,
    idle: Duration,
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
}

/// How often silent connections are looked for, in capture time. Timeouts are
/// seconds long, so they end at most this much late.
const CHECK_EVERY: i64 = 1_000_000_000;

/// A packet's part in its connection.
pub(crate) struct Seen {
    pub protocol: ProtocolId,
    pub key: ConnectionKey,
    pub sender_is_lower: bool,
    pub len: usize,
    pub timestamp: Option<Timestamp>,
    pub signal: Option<Signal>,
    pub idle: Duration,
}

fn index(direction: Direction) -> usize {
    match direction {
        Direction::FromInitiator => 0,
        Direction::FromResponder => 1,
    }
}

impl Tracker {
    pub fn new(limits: ConnectionLimits) -> Self {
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
        }
    }

    /// Numbers connections `first`, `first + step`, and so on, so that several
    /// engines never share a number.
    pub fn number_from(&mut self, first: u64, step: u64) {
        self.next_id = first;
        self.id_step = step.max(1);
    }

    pub fn is_idle(&self) -> bool {
        self.table.is_empty()
    }

    pub fn stats(&self) -> ConnectionStats {
        let open = self.table.values().filter(|flow| !flow.ended).count();
        ConnectionStats { open, ..self.stats }
    }

    /// Records a packet. Returns which connection it belongs to, and its end if
    /// this packet closed or reset it. Reports connections evicted to make room
    /// to `ended`.
    pub fn track(
        &mut self,
        seen: Seen,
        ended: &mut impl FnMut(ConnectionEnd),
    ) -> (ConnectionInfo, Option<ConnectionEnd>) {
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
                    self.remove(&id);
                }
                if self.table.len() >= self.limits.connections.max(1) {
                    self.evict_oldest(ended);
                }
                self.start(id, &seen);
                let flow = self.table.get_mut(&id).expect("just made");
                observe(flow, &seen, true)
            }
        };
        let Some(reason) = reason else {
            return (info, None);
        };
        let linger = self.limits.linger;
        let flow = self.table.get_mut(&id).expect("still there");
        flow.ended = true;
        // Remembered a little longer, for its last packets.
        flow.idle = linger;
        let end = end_of(flow, seen.protocol, reason);
        self.count(reason);
        self.queue(id);
        (info, Some(end))
    }

    /// Ends connections that were silent too long.
    pub fn expire(&mut self, now: Timestamp, ended: &mut impl FnMut(ConnectionEnd)) {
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
                let Some(last) = flow.last_seen else {
                    break;
                };
                if now.as_nanos().saturating_sub(last.as_nanos()) > idle {
                    self.queues[queue].1.pop_front();
                    if let Some(flow) = self.remove(&id) {
                        if !flow.ended {
                            self.count(EndReason::Timeout);
                            ended(end_of(&flow, id.0, EndReason::Timeout));
                        }
                    }
                } else if flow.queued_at != flow.last_seen {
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
    pub fn finish(&mut self, ended: &mut impl FnMut(ConnectionEnd)) {
        let mut open: Vec<_> = self.table.drain().filter(|(_, flow)| !flow.ended).collect();
        open.sort_by_key(|(_, flow)| flow.id);
        for ((protocol, _), flow) in open {
            ended(end_of(&flow, protocol, EndReason::Unfinished));
        }
        self.queues.clear();
    }

    fn start(&mut self, id: Id, seen: &Seen) {
        self.serial += 1;
        let connection = ConnectionId(self.next_id);
        self.next_id += self.id_step;
        self.stats.started += 1;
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
                id: connection,
                serial: self.serial,
                initiator_is_lower,
                first_seen: seen.timestamp,
                last_seen: seen.timestamp,
                queued_at: None,
                packets: [0; 2],
                bytes: [0; 2],
                closed: [false; 2],
                ended: false,
                idle,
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
        flow.queued_at = flow.last_seen;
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
            }
        }
    }

    /// Makes room by ending the connection that was queued longest ago.
    fn evict_oldest(&mut self, ended: &mut impl FnMut(ConnectionEnd)) {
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
            if !flow.ended {
                self.count(EndReason::Evicted);
                ended(end_of(&flow, id.0, EndReason::Evicted));
            }
        }
    }

    fn remove(&mut self, id: &Id) -> Option<Flow> {
        self.table.remove(id)
    }

    fn count(&mut self, reason: EndReason) {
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

/// Counts a packet in its connection. Returns what to report, and a reason to
/// end the connection if the packet ends it.
fn observe(flow: &mut Flow, seen: &Seen, started: bool) -> (ConnectionInfo, Option<EndReason>) {
    let direction = if seen.sender_is_lower == flow.initiator_is_lower {
        Direction::FromInitiator
    } else {
        Direction::FromResponder
    };
    let side = index(direction);
    flow.packets[side] += 1;
    flow.bytes[side] += seen.len as u64;
    flow.last_seen = seen.timestamp.or(flow.last_seen);
    let info = ConnectionInfo {
        id: flow.id,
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

fn end_of(flow: &Flow, protocol: ProtocolId, reason: EndReason) -> ConnectionEnd {
    ConnectionEnd {
        id: flow.id,
        protocol,
        reason,
        first_seen: flow.first_seen,
        last_seen: flow.last_seen,
        packets: flow.packets,
        bytes: flow.bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode;

    const IP: ProtocolId = ProtocolId::new("ip");
    const SRC: FieldId = FieldId::new(IP, "src", decode::bytes).at(0..2);
    const DST: FieldId = FieldId::new(IP, "dst", decode::bytes).at(2..4);

    #[test]
    fn both_directions_share_a_key() {
        let pairs: &'static [(FieldId, FieldId)] = &[(SRC, DST)];
        let (forward, lower) = connection_key(None, (&[1, 1, 2, 2], pairs)).unwrap();
        let (backward, other) = connection_key(None, (&[2, 2, 1, 1], pairs)).unwrap();
        assert!(forward == backward);
        assert_ne!(lower, other);
        assert!(
            connection_key(None, (&[1, 1, 2], pairs)).is_none(),
            "too short"
        );
    }
}
