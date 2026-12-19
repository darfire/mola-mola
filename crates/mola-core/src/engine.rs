use crate::event::FieldSource;
use crate::{
    Depth, DissectError, Event, EventKind, Field, Keys, Layer, LayerContext, Level, Next, Packet,
    ProbeContext, Registry, Selector, UndissectedReason,
};

/// The most layers analyzed in one packet, which bounds the work that nested
/// tunnels can cause.
pub const MAX_LAYERS: usize = 32;

/// Turns packets into events.
#[derive(Debug)]
pub struct Engine {
    registry: Registry,
    depth: Depth,
    /// Scratch space, always left empty. Kept to avoid allocating per packet.
    keys: Keys<'static>,
    selectors: Vec<Selector>,
}

impl Engine {
    /// Creates an engine.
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
            selectors: Vec::new(),
            keys: Keys::new(),
        }
    }

    /// Analyzes one packet and passes what it finds to `sink`, outermost layer
    /// first.
    ///
    /// Copies no packet data, and allocates nothing once its buffers fit the
    /// traffic. Leaves fields alone, except for keys that depth rules ask about,
    /// until `sink` asks a [`Layer`] for them.
    pub fn process(&mut self, packet: &Packet<'_>, sink: impl FnMut(Event<'_>)) {
        let mut keys = Keys(recycle(std::mem::take(&mut self.keys.0)));
        self.walk(packet, &mut keys, sink);
        self.keys = Keys(recycle(keys.0));
    }

    fn walk<'p>(
        &mut self,
        packet: &Packet<'p>,
        keys: &mut Keys<'p>,
        mut sink: impl FnMut(Event<'_>),
    ) {
        let mut emit = |kind: EventKind<'_>| {
            sink(Event {
                packet: packet.number,
                timestamp: packet.timestamp,
                kind,
            });
        };

        let mut parent = None;
        let mut range = 0..packet.data.len();
        self.selectors.clear();
        self.selectors.push(Selector::LinkType(packet.link_type));

        for depth in 0.. {
            if range.is_empty() {
                return;
            }
            let data = &packet.data[range.clone()];
            let undissected = |reason| EventKind::Undissected {
                reason,
                offset: range.start,
                len: range.len(),
            };
            if depth == MAX_LAYERS {
                emit(undissected(UndissectedReason::LayerLimit));
                return;
            }
            let context = ProbeContext {
                parent,
                link_type: packet.link_type,
                keys,
            };
            let Some(entry) = self.registry.find(&self.selectors, data, context) else {
                emit(undissected(UndissectedReason::NoDissector));
                return;
            };
            let protocol = entry.protocol;
            let dissector = &*entry.dissector;
            let level = self.depth.level(protocol, keys);
            if level == Level::Skip {
                return;
            }

            // The dissector reports the others.
            for id in entry.keys {
                if let Some(position) = id.position() {
                    keys.0
                        .extend(Field::encoded(*id, data, range.start, position));
                }
            }
            self.selectors.clear();
            let mut context = LayerContext {
                data,
                offset: range.start,
                timestamp: packet.timestamp,
                declared: entry.keys,
                keys,
                selectors: &mut self.selectors,
            };
            // Dissectors can come from outside this crate, so check the range.
            let result = match dissector.parse_frame(data, &mut context) {
                Ok(Next::Payload(p) | Next::Fragment(p)) if data.get(p.clone()).is_none() => {
                    Err(DissectError::Truncated)
                }
                result => result,
            };
            emit(EventKind::Layer(Layer {
                protocol,
                level,
                offset: range.start,
                len: range.len(),
                error: result.as_ref().err().copied(),
                source: FieldSource::Dissector { dissector, data },
            }));

            let (payload, whole) = match result {
                Ok(Next::Payload(payload)) => (payload, true),
                Ok(Next::Fragment(payload)) => (payload, false),
                Ok(Next::Done) | Err(_) => return,
            };
            if self.depth.stops_after(protocol, keys) {
                return;
            }
            parent = Some(protocol);
            range = range.start + payload.start..range.start + payload.end;
            if !whole {
                if !range.is_empty() {
                    emit(EventKind::Undissected {
                        reason: UndissectedReason::Fragment,
                        offset: range.start,
                        len: range.len(),
                    });
                }
                return;
            }
        }
    }
}

/// Empties a vector and changes the lifetime of its items, keeping its memory.
/// `A` and `B` are the same type but for lifetimes.
fn recycle<A, B>(mut items: Vec<A>) -> Vec<B> {
    items.clear();
    // Collecting in place reuses the allocation. The standard library does not
    // promise this, so a test checks it.
    items
        .into_iter()
        .map(|_| unreachable!("the vector is empty"))
        .collect()
}
