use std::borrow::Cow;
use std::ops::Range;

use crate::connections::{Endpoints, Out, Seen, Tracker, connection_key};
use crate::event::FieldSource;
use crate::reassembly::{Arrival, Assembly, Reassembler};
use crate::streams::StreamOut;
use crate::{
    ConnectionLimits, ConnectionStats, Depth, Discard, DissectError, Event, EventKind, Field,
    Fragment, Keys, Layer, LayerContext, Level, LinkType, Next, Origin, Packet, Piece,
    ProbeContext, ProtocolId, ReassemblyLimits, ReassemblyStats, Registry, Selector, Signal,
    StreamData, StreamEnd, StreamGap, Timestamp, UndissectedReason,
};

/// The most layers analyzed in one packet, reassembled payloads included, which
/// bounds the work that nested tunnels can cause.
pub const MAX_LAYERS: usize = 32;

/// Turns packets into events.
#[derive(Debug)]
pub struct Engine {
    registry: Registry,
    depth: Depth,
    reassembler: Option<Reassembler>,
    connections: Option<Tracker>,
    /// Scratch space, always left empty. Kept to avoid allocating per packet.
    keys: Keys<'static>,
    inner_keys: Vec<Field<'static>>,
    selectors: Vec<Selector>,
    /// For events that no packet caused, such as timeouts.
    last_packet: u64,
}

impl Engine {
    /// Creates an engine. It puts fragmented payloads back together within the
    /// default [`ReassemblyLimits`]; see [`reassembly`](Self::reassembly).
    ///
    /// # Panics
    ///
    /// If a depth rule uses a field that its protocol does not list as a
    /// [key](crate::PacketDissector::keys), since it could then never match.
    /// Rules on protocols that are not registered are accepted.
    pub fn new(registry: Registry, depth: Depth) -> Self {
        for filter in depth.filters() {
            filter.visit_ids(&mut |id| {
                assert!(
                    !registry.rules_out(id),
                    "depth rule on `{id}`, which is not a key"
                );
            });
        }
        Self {
            registry,
            depth,
            reassembler: Some(Reassembler::new(ReassemblyLimits::default())),
            connections: Some(Tracker::new(ConnectionLimits::default())),
            selectors: Vec::new(),
            keys: Keys::new(),
            inner_keys: Vec::new(),
            last_packet: 0,
        }
    }

    /// Sets how much may be held while putting fragmented payloads back
    /// together, or with `None`, leaves fragments apart. Then the first
    /// fragment is analyzed as far as it goes, and the others are reported as
    /// [`Fragment`](UndissectedReason::Fragment).
    ///
    /// Payloads being put together are given up on.
    pub fn reassembly(mut self, limits: Option<ReassemblyLimits>) -> Self {
        self.reassembler = limits.map(Reassembler::new);
        self
    }

    /// Sets how many connections to keep track of, or with `None`, tracks none.
    /// Then no connection events are reported.
    pub fn connections(mut self, limits: Option<ConnectionLimits>) -> Self {
        self.connections = limits.map(Tracker::new);
        self
    }

    /// What connection tracking has done so far. All zero if it is off.
    pub fn connection_stats(&self) -> ConnectionStats {
        self.connections
            .as_ref()
            .map_or_else(ConnectionStats::default, Tracker::stats)
    }

    /// Numbers connections from `first` in steps of `step`, so that engines
    /// working side by side never share a number.
    pub(crate) fn number_connections(&mut self, first: u64, step: u64) {
        if let Some(tracker) = &mut self.connections {
            tracker.number_from(first, step);
        }
    }

    /// Ends the run: reports every connection still open as
    /// [`Unfinished`](crate::EndReason::Unfinished), with its totals, and forgets
    /// it.
    /// Events carry the number of the last packet.
    pub fn finish(&mut self, mut sink: impl FnMut(Event<'_>)) {
        if let Some(tracker) = &mut self.connections {
            let packet = self.last_packet;
            tracker.finish(&mut |out| sink(tracked(packet, None, None, out)));
        }
    }

    /// What reassembly has done so far. All zero if it is off.
    pub fn reassembly_stats(&self) -> ReassemblyStats {
        self.reassembler
            .as_ref()
            .map_or_else(ReassemblyStats::default, Reassembler::stats)
    }

    /// Lets time pass without a packet, so that timeouts still happen on a
    /// quiet link. Events it causes carry the number of the last packet.
    pub fn tick(&mut self, now: Timestamp, mut sink: impl FnMut(Event<'_>)) {
        let packet = self.last_packet;
        if let Some(reassembler) = &mut self.reassembler {
            reassembler.expire(now, &mut |discard| {
                sink(discarded(packet, Some(now), discard));
            });
        }
        if let Some(tracker) = &mut self.connections {
            tracker.expire(now, &mut |out| sink(tracked(packet, Some(now), None, out)));
        }
    }

    /// Analyzes one packet and passes what it finds to `sink`, outermost layer
    /// first. If the packet completes a fragmented payload, the layers in that
    /// payload follow.
    ///
    /// Copies no packet data, except fragments, and allocates nothing once its
    /// buffers fit the traffic. Leaves fields alone, except for keys that depth
    /// rules ask about, until `sink` asks a [`Layer`] for them.
    pub fn process(&mut self, packet: &Packet<'_>, mut sink: impl FnMut(Event<'_>)) {
        self.last_packet = packet.number;
        if let (Some(reassembler), Some(now)) = (&mut self.reassembler, packet.timestamp) {
            if !reassembler.is_idle() {
                reassembler.expire(now, &mut |discard| {
                    sink(discarded(packet.number, packet.timestamp, discard));
                });
            }
        }
        if let (Some(tracker), Some(now)) = (&mut self.connections, packet.timestamp) {
            if !tracker.is_idle() {
                tracker.expire(now, &mut |out| {
                    sink(tracked(packet.number, packet.timestamp, None, out));
                });
            }
        }
        let mut keys = Keys(recycle(std::mem::take(&mut self.keys.0)));
        let at = At {
            packet: packet.number,
            timestamp: packet.timestamp,
            link_type: packet.link_type,
            missing: (packet.original_len as usize).saturating_sub(packet.data.len()),
        };
        let mut layers = 0;
        let start = Selector::LinkType(packet.link_type);
        let completed = self.walk(
            &at,
            packet.data,
            None,
            Some(start),
            None,
            &mut layers,
            &mut keys,
            &mut sink,
            None,
        );
        if let Some(completed) = completed {
            self.reassembled(&at, completed, &mut layers, &keys, &mut sink);
        }
        self.keys = Keys(recycle(keys.0));
    }

    /// Analyzes payloads that fragments completed. Out of line, so that the
    /// common path stays small.
    #[cold]
    #[inline(never)]
    fn reassembled(
        &mut self,
        at: &At,
        completed: Completed<'_>,
        layers: &mut usize,
        keys: &Keys<'_>,
        sink: &mut impl FnMut(Event<'_>),
    ) {
        let mut inner: Vec<Field<'static>> = recycle(std::mem::take(&mut self.inner_keys));
        let mut completed = Some(completed);
        while let Some((assembly, parent, endpoints)) = completed {
            // The payload's layers see the keys of the layers around it.
            let mut inner_keys = Keys(recycle(inner));
            inner_keys.0.extend(keys.0.iter().cloned());
            completed = self
                .walk(
                    at,
                    &assembly.data,
                    Some(&assembly.pieces),
                    None,
                    Some(parent),
                    layers,
                    &mut inner_keys,
                    sink,
                    endpoints,
                )
                // A payload inside this one would carry its own addresses; rare
                // enough to go without.
                .map(|(assembly, parent, _)| (assembly, parent, None));
            inner = recycle(inner_keys.0);
            if let Some(reassembler) = &mut self.reassembler {
                reassembler.recycle(assembly);
            }
        }
        self.inner_keys = recycle(inner);
    }
}

/// A payload that fragments completed, the protocol it belongs to, and the
/// endpoints of the layer below it, such as IP's addresses.
type Completed<'p> = (Box<Assembly>, ProtocolId, Option<Endpoints<'p>>);

/// The packet being analyzed.
struct At {
    packet: u64,
    timestamp: Option<Timestamp>,
    link_type: LinkType,
    /// Bytes at its end that were not captured.
    missing: usize,
}

impl Engine {
    /// Analyzes `data` layer by layer: the packet, or a payload reassembled from
    /// `pieces`. Starts with `start`, or else with the selectors that the last
    /// fragment named. Returns a payload that a fragment completed, and the
    /// protocol that it belongs to. `layers` counts the layers analyzed so far
    /// in the packet.
    #[allow(clippy::too_many_arguments)] // All of them differ between calls.
    fn walk<'d>(
        &mut self,
        at: &At,
        data: &'d [u8],
        pieces: Option<&[Piece]>,
        start: Option<Selector>,
        mut parent: Option<ProtocolId>,
        layers: &mut usize,
        keys: &mut Keys<'d>,
        sink: &mut impl FnMut(Event<'_>),
        mut endpoints: Option<Endpoints<'d>>,
    ) -> Option<Completed<'d>> {
        let timestamp = at.timestamp;

        let mut range = 0..data.len();
        // Bytes that the payload had beyond the captured ones.
        let mut missing = if pieces.is_none() { at.missing } else { 0 };
        // Inside a copy of another packet, which must not change any state.
        let mut quoted = false;
        if let Some(start) = start {
            self.selectors.clear();
            self.selectors.push(start);
        }

        loop {
            if range.is_empty() {
                return None;
            }
            let layer_data = &data[range.clone()];
            let undissected = |reason| EventKind::Undissected {
                reason,
                offset: range.start,
                len: range.len(),
            };
            if *layers == MAX_LAYERS {
                sink(event(
                    at,
                    pieces,
                    undissected(UndissectedReason::LayerLimit),
                ));
                return None;
            }
            *layers += 1;
            let context = ProbeContext {
                parent,
                link_type: at.link_type,
                keys,
            };
            let Some(entry) = self.registry.find(&self.selectors, layer_data, context) else {
                sink(event(
                    at,
                    pieces,
                    undissected(UndissectedReason::NoDissector),
                ));
                return None;
            };
            let protocol = entry.protocol;
            let fragment_timeout = entry.fragment_timeout;
            let dissector = &*entry.dissector;
            let level = self.depth.level(protocol, keys);
            if level == Level::Skip {
                return None;
            }

            // The dissector reports the others.
            for id in entry.keys {
                if let Some(position) = id.position() {
                    keys.0
                        .extend(Field::encoded(*id, layer_data, range.start, position));
                }
            }
            self.selectors.clear();
            let (own_endpoints, own_connections) = (entry.endpoints, entry.connection);
            let mut fragment = None;
            let mut signal = None;
            let mut segment = None;
            let mut context = LayerContext {
                data: layer_data,
                offset: range.start,
                timestamp,
                declared: entry.keys,
                keys,
                selectors: &mut self.selectors,
                fragment: &mut fragment,
                signal: &mut signal,
                segment: &mut segment,
                missing: &mut missing,
                declared_events: entry.events,
                wanted: &[],
                events: &mut Vec::new(),
            };
            // Dissectors can come from outside this crate, so check the range.
            let result = match dissector.parse_frame(layer_data, &mut context) {
                Ok(Next::Payload(p) | Next::Quote(p) | Next::Fragment(p))
                    if layer_data.get(p.clone()).is_none() =>
                {
                    Err(DissectError::Truncated)
                }
                result => result,
            };
            sink(event(
                at,
                pieces,
                EventKind::Layer(Layer {
                    protocol,
                    level,
                    offset: range.start,
                    len: range.len(),
                    error: result.as_ref().err().copied(),
                    source: FieldSource::Dissector {
                        dissector,
                        data: layer_data,
                    },
                }),
            ));
            if let (Some(connections), Some(tracker), Ok(_), false) =
                (own_connections, &mut self.connections, &result, quoted)
            {
                let own = (layer_data, own_endpoints);
                let seen = (protocol, connections.idle, range.len(), signal);
                let segment = match (&result, segment) {
                    (Ok(Next::Payload(payload)), Some(segment)) => {
                        Some((segment, &layer_data[payload.clone()], missing))
                    }
                    _ => None,
                };
                track(tracker, at, pieces, endpoints, own, seen, segment, sink);
            }
            if !own_endpoints.is_empty() {
                endpoints = Some((layer_data, own_endpoints));
            }

            let (payload, fragment) = match result {
                Ok(Next::Payload(payload)) => (payload, None),
                Ok(Next::Quote(payload)) => {
                    quoted = true;
                    (payload, None)
                }
                // Without details, it cannot be put back or even placed.
                Ok(Next::Fragment(payload)) => (
                    payload,
                    Some(fragment.unwrap_or(Fragment {
                        key: None,
                        offset: 1,
                        more: true,
                    })),
                ),
                Ok(Next::Done) | Err(_) => return None,
            };
            if self.depth.stops_after(protocol, keys) {
                return None;
            }
            parent = Some(protocol);
            range = range.start + payload.start..range.start + payload.end;
            let Some(mut fragment) = fragment else {
                continue;
            };
            // A piece that was not captured whole cannot be put back.
            if missing > 0 {
                fragment.key = None;
            }

            match self.piece(
                at,
                data,
                pieces,
                range.clone(),
                protocol,
                fragment,
                quoted,
                fragment_timeout,
                sink,
            ) {
                None => continue,
                Some(completed) => return completed.map(|(a, p)| (a, p, endpoints)),
            }
        }
    }
    /// Handles a piece of a larger payload. Returns `None` to go on analyzing it
    /// as it is: a first piece that cannot be put back. Otherwise returns what
    /// [`walk`](Self::walk) does. Out of line, so that the common path stays
    /// small.
    #[allow(clippy::too_many_arguments)]
    #[cold]
    #[inline(never)]
    fn piece(
        &mut self,
        at: &At,
        data: &[u8],
        pieces: Option<&[Piece]>,
        range: Range<usize>,
        protocol: ProtocolId,
        fragment: Fragment,
        quoted: bool,
        timeout: Option<std::time::Duration>,
        sink: &mut impl FnMut(Event<'_>),
    ) -> Option<Option<(Box<Assembly>, ProtocolId)>> {
        let reassembler = match &mut self.reassembler {
            Some(reassembler) if !quoted && fragment.key.is_some() => Some(reassembler),
            // Without reassembly, the first piece is worth analyzing alone.
            _ if fragment.offset == 0 => return None,
            _ => None,
        };
        if !range.is_empty() {
            sink(event(
                at,
                pieces,
                EventKind::Undissected {
                    reason: UndissectedReason::Fragment,
                    offset: range.start,
                    len: range.len(),
                },
            ));
        }
        let (Some(reassembler), Some(key)) = (reassembler, fragment.key) else {
            return Some(None);
        };
        let arrival = Arrival {
            protocol,
            key,
            offset: fragment.offset,
            more: fragment.more,
            bytes: &data[range.clone()],
            packet: at.packet,
            packet_offset: range.start,
            timestamp: at.timestamp,
            timeout: timeout.unwrap_or(ReassemblyLimits::DEFAULT_TIMEOUT),
        };
        let assembly = reassembler.add(arrival, &mut |discard| {
            sink(discarded(at.packet, at.timestamp, discard));
        });
        Some(assembly.map(|assembly| (assembly, protocol)))
    }
}

/// Records a packet in its connection, and reports which one it is. Out of
/// line, so that the engine's common path stays small.
#[inline(never)]
#[allow(clippy::too_many_arguments)] // One call, kept out of line.
fn track(
    tracker: &mut Tracker,
    at: &At,
    pieces: Option<&[Piece]>,
    lower: Option<Endpoints<'_>>,
    own: Endpoints<'_>,
    (protocol, idle, len, signal): (ProtocolId, std::time::Duration, usize, Option<Signal>),
    segment: Option<(crate::Segment, &[u8], usize)>,
    sink: &mut impl FnMut(Event<'_>),
) {
    let Some((key, sender_is_lower)) = connection_key(lower, own) else {
        return;
    };
    let seen = Seen {
        protocol,
        key,
        sender_is_lower,
        len,
        timestamp: at.timestamp,
        signal,
        idle,
    };
    tracker.track(seen, segment, &mut |out| {
        sink(tracked(at.packet, at.timestamp, pieces, out));
    });
}

/// An event for what the connection tracker reports.
fn tracked<'a>(
    packet: u64,
    timestamp: Option<Timestamp>,
    pieces: Option<&'a [Piece]>,
    out: Out<'a>,
) -> Event<'a> {
    let kind = match out {
        Out::Connection(info) => EventKind::Connection(info),
        Out::Ended(end) => EventKind::ConnectionEnded(end),
        Out::Stream(
            connection,
            StreamOut::Data {
                direction,
                offset,
                bytes,
            },
        ) => EventKind::StreamData(StreamData {
            connection,
            direction,
            offset,
            bytes: Cow::Borrowed(bytes),
        }),
        Out::Stream(
            connection,
            StreamOut::Gap {
                direction,
                offset,
                len,
            },
        ) => EventKind::StreamGap(StreamGap {
            connection,
            direction,
            offset,
            len,
        }),
        Out::Stream(connection, StreamOut::End { direction, offset }) => {
            EventKind::StreamEnd(StreamEnd {
                connection,
                direction,
                offset,
            })
        }
    };
    let origin = match pieces {
        None => Origin::Packet,
        Some(pieces) => Origin::Reassembled(Cow::Borrowed(pieces)),
    };
    Event {
        packet,
        timestamp,
        origin,
        kind,
    }
}

/// An event about the packet, or about a payload reassembled from `pieces`.
fn event<'a>(at: &At, pieces: Option<&'a [Piece]>, kind: EventKind<'a>) -> Event<'a> {
    let origin = match pieces {
        None => Origin::Packet,
        Some(pieces) => Origin::Reassembled(Cow::Borrowed(pieces)),
    };
    Event {
        packet: at.packet,
        timestamp: at.timestamp,
        origin,
        kind,
    }
}

fn discarded(packet: u64, timestamp: Option<Timestamp>, discard: Discard) -> Event<'static> {
    Event {
        packet,
        timestamp,
        origin: Origin::Packet,
        kind: EventKind::Discarded(discard),
    }
}

/// Empties a vector and changes the lifetime of its items, keeping its memory.
/// `A` and `B` are the same type but for lifetimes.
pub(crate) fn recycle<A, B>(mut items: Vec<A>) -> Vec<B> {
    items.clear();
    // Collecting in place reuses the allocation. The standard library does not
    // promise this, so a test checks it.
    items
        .into_iter()
        .map(|_| unreachable!("the vector is empty"))
        .collect()
}
