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
    packets: u64,
    /// Scratch space, always left empty. Kept to avoid allocating per packet.
    fields: Vec<Field<'static>>,
    keys: Keys<'static>,
    selectors: Vec<Selector>,
}

impl Engine {
    /// Creates an engine.
    pub fn new(registry: Registry, depth: Depth) -> Self {
        Self {
            registry,
            depth,
            packets: 0,
            fields: Vec::new(),
            selectors: Vec::new(),
            keys: Keys::new(),
        }
    }

    /// Analyzes one packet and passes what it finds to `sink`, outermost layer
    /// first.
    ///
    /// Copies no packet data, and allocates nothing once its buffers fit the
    /// traffic. Decodes only the fields that depth rules ask about, unless
    /// [`Settings::eager`](crate::Settings::eager) is set.
    pub fn process(&mut self, packet: &Packet<'_>, sink: impl FnMut(Event<'_>)) {
        let mut fields = recycle(std::mem::take(&mut self.fields));
        let mut keys = Keys(recycle(std::mem::take(&mut self.keys.0)));
        self.walk(packet, &mut fields, &mut keys, sink);
        self.fields = recycle(fields);
        self.keys = Keys(recycle(keys.0));
    }

    fn walk<'p>(
        &mut self,
        packet: &Packet<'p>,
        fields: &mut Vec<Field<'p>>,
        keys: &mut Keys<'p>,
        mut sink: impl FnMut(Event<'_>),
    ) {
        self.packets += 1;
        let number = self.packets;
        let mut emit = |kind: EventKind<'_>| {
            sink(Event {
                packet: number,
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
            let context = ProbeContext { parent, keys };
            let Some(dissector) = self.registry.find(&self.selectors, data, context) else {
                emit(undissected(UndissectedReason::NoDissector));
                return;
            };
            let protocol = dissector.protocol();
            let level = self.depth.level(protocol, keys);
            if level == Level::Skip {
                return;
            }

            self.selectors.clear();
            fields.clear();
            let mut context = LayerContext {
                level,
                eager: self.depth.is_eager(keys),
                data,
                offset: range.start,
                timestamp: packet.timestamp,
                keys,
                fields,
                selectors: &mut self.selectors,
            };
            // Dissectors can come from outside this crate, so check the range.
            let result = match dissector.dissect(data, &mut context) {
                Ok(Next::Payload(p)) if data.get(p.clone()).is_none() => {
                    Err(DissectError::Truncated)
                }
                result => result,
            };
            emit(EventKind::Layer(Layer {
                protocol,
                level,
                offset: range.start,
                len: range.len(),
                fields: fields.as_slice().into(),
                error: result.as_ref().err().copied(),
            }));

            let Ok(Next::Payload(payload)) = result else {
                return;
            };
            if self.depth.stops_after(protocol, keys) {
                return;
            }
            parent = Some(protocol);
            range = range.start + payload.start..range.start + payload.end;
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
