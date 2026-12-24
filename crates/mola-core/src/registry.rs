use std::fmt;
use std::sync::Arc;

use crate::hash::FastMap;
use crate::panics::{CaughtPacket, CaughtStream};
use crate::{
    Carries, EventId, FieldId, Form, PacketDissector, Probe, ProbeContext, Probes, ProtocolId,
    Selector, StreamProtocol,
};

/// The protocols an engine knows: what each declares (fields, events, keys,
/// connections), which numbers mean it ([bindings](Self::bind)), and a dissector
/// for it. Nodes of a [tap's graph](crate::Tap::graph) can bring dissectors of their
/// own for a registered protocol, such as `Tcp::new()`; the registered one parses
/// where they do not.
#[derive(Clone, Default)]
pub struct Registry {
    packet: Vec<Entry>,
    streams: Vec<Arc<dyn StreamProtocol>>,
    bindings: FastMap<Selector, ProtocolId>,
    /// Protocols with a dissector of each kind.
    dual: Vec<ProtocolId>,
}

fn check_fields(protocol: ProtocolId, fields: &[FieldId]) {
    for (i, field) in fields.iter().enumerate() {
        assert!(
            field.is_of(protocol),
            "`{field}` is not a field of `{protocol}`"
        );
        assert!(
            !fields[..i].iter().any(|other| other.name() == field.name()),
            "`{protocol}` has two fields named `{field}`"
        );
    }
}

fn check_events(protocol: ProtocolId, events: &[EventId]) {
    for (i, event) in events.iter().enumerate() {
        assert!(
            event.protocol() == protocol,
            "`{event}` is not an event of `{protocol}`"
        );
        assert!(
            !events[..i].contains(event),
            "`{protocol}` has two events named `{event}`"
        );
    }
}

#[derive(Clone)]
pub(crate) struct Entry {
    pub protocol: ProtocolId,
    pub dissector: Arc<dyn PacketDissector>,
    pub keys: &'static [FieldId],
    pub fragment_timeout: Option<std::time::Duration>,
    pub endpoints: &'static [(FieldId, FieldId)],
    pub identity: &'static [FieldId],
    /// Whether it adds to the connections and flows above it, unless a node says.
    pub adds: bool,
    pub connection: Option<crate::Connections>,
    pub probes: Probes,
    pub events: &'static [EventId],
    pub carries: Option<&'static [Carries]>,
}

impl Registry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a dissector, replacing any other for the same protocol. The protocols that it
    /// [names](PacketDissector::next_protocols) are bound to what it selects for them, and
    /// it to its [link types](PacketDissector::link_types), unless something else already
    /// is.
    ///
    /// # Panics
    ///
    /// If the dissector's table has another protocol's field, or the same field
    /// twice, or lacks one of its keys, or does not start with the fields that
    /// have a fixed position. The same goes for its events. Also if two
    /// different protocol names share a number, which is vanishingly unlikely.
    /// Renaming one of them resolves it.
    pub fn register(&mut self, dissector: impl PacketDissector + 'static) -> &mut Self {
        let protocol = dissector.protocol();
        let fields = dissector.fields();
        check_fields(protocol, fields);
        assert!(
            fields.is_sorted_by_key(|field| field.position().is_none()),
            "`{protocol}` must list fields with a fixed position first"
        );
        let keys = dissector.keys();
        for key in keys {
            assert!(
                fields.contains(key),
                "`{key}` is a key but not a field of `{protocol}`"
            );
        }
        let endpoints = dissector.endpoints();
        for (a, b) in endpoints {
            for id in [a, b] {
                assert!(
                    fields.contains(id) && id.position().is_some(),
                    "endpoint `{id}` is not a fixed field of `{protocol}`"
                );
            }
        }
        let identity = dissector.identity();
        for key in identity {
            assert!(
                keys.contains(key),
                "identity `{key}` is not a key of `{protocol}`"
            );
        }
        let events = dissector.events();
        check_events(protocol, events);
        for (selector, next) in dissector.next_protocols() {
            self.bindings.entry(*selector).or_insert(*next);
        }
        for link in dissector.link_types() {
            self.bindings
                .entry(Selector::LinkType(*link))
                .or_insert(protocol);
        }
        let entry = Entry {
            protocol,
            endpoints,
            identity,
            adds: dissector.adds_connection(),
            connection: dissector.connection(),
            probes: dissector.probes(),
            events,
            carries: dissector.carries(),
            fragment_timeout: dissector.fragment_timeout(),
            dissector: Arc::new(dissector),
            keys,
        };
        match self.packet.iter_mut().find(|e| e.protocol == protocol) {
            Some(existing) => {
                assert_eq!(
                    existing.protocol.name(),
                    protocol.name(),
                    "protocol names share a number"
                );
                *existing = entry;
            }
            None => self.packet.push(entry),
        }
        self.note_dual(protocol);
        self
    }

    /// Adds a protocol that streams carry, replacing any other for the same
    /// protocol. One protocol can have a dissector of each kind, such as DNS over
    /// TCP and over UDP. What streams carry then goes to this one alone.
    ///
    /// # Panics
    ///
    /// If its table has another protocol's field or event, or the same one twice, or
    /// a field with a fixed position.
    pub fn register_stream(&mut self, dissector: impl StreamProtocol + 'static) -> &mut Self {
        let protocol = dissector.protocol();
        check_fields(protocol, dissector.fields());
        check_events(protocol, dissector.events());
        for field in dissector.fields() {
            assert!(
                field.position().is_none(),
                "`{field}` of stream protocol `{protocol}` has a fixed position"
            );
        }
        let dissector = Arc::new(dissector);
        match self.streams.iter_mut().find(|d| d.protocol() == protocol) {
            Some(existing) => *existing = dissector,
            None => self.streams.push(dissector),
        }
        self.note_dual(protocol);
        self
    }

    /// The same dissectors, with their panics caught.
    pub(crate) fn caught(mut self) -> Self {
        for entry in &mut self.packet {
            entry.dissector = Arc::new(CaughtPacket(Arc::clone(&entry.dissector)));
        }
        for dissector in &mut self.streams {
            *dissector = Arc::new(CaughtStream(Arc::clone(dissector)));
        }
        self
    }

    fn note_dual(&mut self, protocol: ProtocolId) {
        let in_streams = self.streams.iter().any(|d| d.protocol() == protocol);
        if in_streams && self.index(protocol).is_some() && !self.dual.contains(&protocol) {
            self.dual.push(protocol);
        }
    }

    /// Whether the payload that `selector` marks is a piece of a stream that
    /// `protocol` reads as a whole, not a message of its own.
    fn is_piece(&self, selector: &Selector, protocol: ProtocolId) -> bool {
        let Selector::Protocol(carrier, _) = selector else {
            return false;
        };
        self.dual.contains(&protocol)
            && self.packet.iter().any(|e| {
                e.protocol == *carrier && e.connection.is_some_and(|connection| connection.streams)
            })
    }

    /// A protocol that only has a packet dissector, bound to what a stream carries,
    /// which no packet reaches.
    pub(crate) fn packet_in_stream(&self) -> Option<ProtocolId> {
        let mut bindings: Vec<_> = self.bindings.iter().collect();
        // The same one each time.
        bindings.sort_by_key(|(_, protocol)| protocol.name());
        bindings.into_iter().find_map(|(selector, protocol)| {
            let Selector::Protocol(carrier, _) = selector else {
                return None;
            };
            let in_stream = self.packet.iter().any(|e| {
                e.protocol == *carrier && e.connection.is_some_and(|connection| connection.streams)
            });
            let packet_only = self.index(*protocol).is_some()
                && !self.streams.iter().any(|d| d.protocol() == *protocol);
            (in_stream && packet_only).then_some(*protocol)
        })
    }

    /// Sends payloads marked with `selector` to `protocol`, replacing any
    /// earlier binding, such as one that a dissector [named](PacketDissector::next_protocols). Has no effect while that protocol is unregistered. A protocol
    /// bound to what a stream carries, such as a TCP port, needs a
    /// [stream protocol](StreamProtocol): building refuses one that only reads packets.
    pub fn bind(&mut self, selector: Selector, protocol: ProtocolId) -> &mut Self {
        self.bindings.insert(selector, protocol);
        self
    }

    /// The registered protocols that have layers in packets.
    pub fn protocols(&self) -> impl Iterator<Item = ProtocolId> {
        self.packet.iter().map(|e| e.protocol)
    }

    /// Every field that a protocol can have, or `None` if it is not registered.
    pub fn fields(&self, protocol: ProtocolId) -> Option<&'static [FieldId]> {
        let entry = self.packet.iter().find(|e| e.protocol == protocol)?;
        Some(entry.dissector.fields())
    }

    /// The fields of a protocol that filters and distribution keys can use, or `None` if it
    /// is not registered.
    pub fn keys(&self, protocol: ProtocolId) -> Option<&'static [FieldId]> {
        let entry = self.packet.iter().find(|e| e.protocol == protocol)?;
        Some(entry.keys)
    }

    /// How a protocol carries connections, or `None` if it does not or is not
    /// registered.
    pub fn connections(&self, protocol: ProtocolId) -> Option<crate::Connections> {
        let entry = self.packet.iter().find(|e| e.protocol == protocol)?;
        entry.connection
    }

    /// The registered dissector of a protocol.
    pub(crate) fn dissector(&self, protocol: ProtocolId) -> Option<&dyn PacketDissector> {
        let entry = self.packet.iter().find(|e| e.protocol == protocol)?;
        Some(&*entry.dissector)
    }

    /// The numbers in `space` that lead to `protocol`, such as the Ethernet
    /// types of VLAN tags.
    pub(crate) fn numbers_for(&self, space: ProtocolId, protocol: ProtocolId) -> Vec<u64> {
        let mut numbers: Vec<u64> = self
            .bindings
            .iter()
            .filter_map(|(selector, bound)| match selector {
                Selector::Protocol(s, n) if *s == space && *bound == protocol => Some(*n),
                _ => None,
            })
            .collect();
        numbers.sort_unstable();
        numbers
    }

    /// The link-layer types whose packets start with `protocol`.
    pub(crate) fn link_types_for(&self, protocol: ProtocolId) -> Vec<crate::LinkType> {
        let mut types: Vec<_> = self
            .bindings
            .iter()
            .filter_map(|(selector, bound)| match selector {
                Selector::LinkType(t) if *bound == protocol => Some(*t),
                _ => None,
            })
            .collect();
        types.sort_unstable_by_key(|t| t.0);
        types
    }

    /// Whether a registered protocol has this field, but not as a key.
    pub(crate) fn rules_out(&self, id: FieldId) -> bool {
        let owner = self.packet.iter().find(|e| id.is_of(e.protocol));
        owner.is_some_and(|e| !e.keys.contains(&id))
    }

    /// Picks by selector first, then by the most confident probe. The earliest
    /// registered wins a tie. Returns an index into [`entries`](Self::entries).
    pub(crate) fn find_index(
        &self,
        selectors: &[Selector],
        data: &[u8],
        context: ProbeContext<'_>,
    ) -> Option<usize> {
        self.bound(selectors).or_else(|| {
            let mut best = (Probe::TooShort, None);
            for (index, entry) in self.packet.iter().enumerate() {
                let look = match entry.probes {
                    Probes::Never => false,
                    Probes::Start => context.parent.is_none(),
                    Probes::Anywhere => true,
                };
                if look {
                    let probe = entry.dissector.probe(data, context);
                    if probe > best.0 {
                        best = (probe, Some(index));
                    }
                }
            }
            best.1
        })
    }

    /// The protocol that selectors alone lead to.
    pub(crate) fn bound(&self, selectors: &[Selector]) -> Option<usize> {
        let (selector, protocol, index) = selectors.iter().find_map(|selector| {
            let protocol = *self.bindings.get(selector)?;
            Some((selector, protocol, self.index(protocol)?))
        })?;
        (!self.is_piece(selector, protocol)).then_some(index)
    }

    /// Where a protocol is in [`entries`](Self::entries).
    pub(crate) fn index(&self, protocol: ProtocolId) -> Option<usize> {
        self.packet.iter().position(|e| e.protocol == protocol)
    }

    pub(crate) fn streams(&self) -> &[Arc<dyn StreamProtocol>] {
        &self.streams
    }

    /// The stream protocol that selectors lead to, as an index into
    /// [`streams`](Self::streams): one that reads this form.
    pub(crate) fn bound_stream(&self, selectors: &[Selector], form: Form) -> Option<usize> {
        selectors.iter().find_map(|selector| {
            let protocol = self.bindings.get(selector)?;
            self.streams
                .iter()
                .position(|d| d.protocol() == *protocol && d.form() == form)
        })
    }

    /// Dissects a registered protocol with this dissector instead: of packets, or of
    /// what streams carry.
    pub(crate) fn use_dissector(
        &mut self,
        dissector: &crate::Dissector,
    ) -> Result<(), crate::BuildError> {
        let dissector = match dissector {
            crate::Dissector::Packet(dissector) => dissector,
            crate::Dissector::Stream(stream) => return self.use_stream(stream),
        };
        let protocol = dissector.protocol();
        let entry = self.packet.iter_mut().find(|e| e.protocol == protocol);
        let entry = entry.ok_or(crate::BuildError::UnknownProtocol(protocol))?;
        let registered = &entry.dissector;
        let alike = dissector.fields() == registered.fields()
            && dissector.events() == registered.events()
            && dissector.keys() == registered.keys()
            && dissector.endpoints() == registered.endpoints()
            && dissector.connection() == registered.connection()
            && dissector.identity() == registered.identity()
            && dissector.adds_connection() == registered.adds_connection();
        if !alike {
            return Err(crate::BuildError::UnlikeDissector(protocol));
        }
        entry.dissector = Arc::clone(dissector);
        Ok(())
    }

    /// Reads what streams carry of a registered protocol with this one instead.
    fn use_stream(&mut self, stream: &Arc<dyn StreamProtocol>) -> Result<(), crate::BuildError> {
        let protocol = stream.protocol();
        let registered = self.streams.iter_mut().find(|s| s.protocol() == protocol);
        let registered = registered.ok_or(crate::BuildError::UnknownProtocol(protocol))?;
        let alike = stream.fields() == registered.fields()
            && stream.events() == registered.events()
            && stream.form() == registered.form()
            && stream.has_inner() == registered.has_inner()
            && stream.opening_events() == registered.opening_events();
        if !alike {
            return Err(crate::BuildError::UnlikeDissector(protocol));
        }
        *registered = Arc::clone(stream);
        Ok(())
    }

    pub(crate) fn entries(&self) -> &[Entry] {
        &self.packet
    }

    /// The protocols that can come right after the one at `index`.
    pub(crate) fn followers(&self, index: usize) -> Vec<usize> {
        let all = 0..self.packet.len();
        let Some(carries) = self.packet[index].carries else {
            return all.collect();
        };
        let mut found: Vec<usize> = all
            .filter(|i| self.packet[*i].probes == Probes::Anywhere)
            .collect();
        for (selector, protocol) in &self.bindings {
            let covered = carries.iter().any(|c| c.covers(*selector));
            if covered && !self.is_piece(selector, *protocol) {
                found.extend(self.index(*protocol));
            }
        }
        found
    }
}

impl fmt::Debug for Registry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Registry")
            .field("protocols", &self.protocols().collect::<Vec<_>>())
            .field("bindings", &self.bindings)
            .finish()
    }
}
