use std::fmt;
use std::sync::Arc;

use crate::hash::FastMap;
use crate::{FieldId, PacketDissector, Probe, ProbeContext, ProtocolId, Selector};

/// The dissectors an engine can use, and how to choose between them.
#[derive(Clone, Default)]
pub struct Registry {
    packet: Vec<Entry>,
    bindings: FastMap<Selector, ProtocolId>,
}

#[derive(Clone)]
pub(crate) struct Entry {
    pub protocol: ProtocolId,
    pub dissector: Arc<dyn PacketDissector>,
    pub keys: &'static [FieldId],
    pub fragment_timeout: Option<std::time::Duration>,
    pub endpoints: &'static [(FieldId, FieldId)],
    pub connection: Option<crate::Connections>,
}

impl Registry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a dissector, replacing any other for the same protocol.
    ///
    /// # Panics
    ///
    /// If the dissector's table has another protocol's field, or the same field
    /// twice, or lacks one of its keys, or does not start with the fields that
    /// have a fixed position. Also if two different protocol names share a number, which is
    /// vanishingly unlikely. Renaming one of them resolves it.
    pub fn register(&mut self, dissector: impl PacketDissector + 'static) -> &mut Self {
        let protocol = dissector.protocol();
        let fields = dissector.fields();
        for (i, field) in fields.iter().enumerate() {
            assert!(
                field.is_of(protocol),
                "`{field}` is not a field of `{protocol}`"
            );
            assert!(
                !fields[..i].contains(field),
                "`{protocol}` has two fields named `{field}`"
            );
        }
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
        let entry = Entry {
            protocol,
            endpoints,
            connection: dissector.connection(),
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
        self
    }

    /// Sends payloads marked with `selector` to `protocol`, replacing any
    /// earlier binding. Has no effect while that protocol is unregistered.
    pub fn bind(&mut self, selector: Selector, protocol: ProtocolId) -> &mut Self {
        self.bindings.insert(selector, protocol);
        self
    }

    /// The registered protocols.
    pub fn protocols(&self) -> impl Iterator<Item = ProtocolId> {
        self.packet.iter().map(|e| e.protocol)
    }

    /// Every field that a protocol can have, or `None` if it is not registered.
    pub fn fields(&self, protocol: ProtocolId) -> Option<&'static [FieldId]> {
        let entry = self.packet.iter().find(|e| e.protocol == protocol)?;
        Some(entry.dissector.fields())
    }

    /// The fields of a protocol that [`Depth`](crate::Depth) rules can use, or
    /// `None` if it is not registered.
    pub fn keys(&self, protocol: ProtocolId) -> Option<&'static [FieldId]> {
        let entry = self.packet.iter().find(|e| e.protocol == protocol)?;
        Some(entry.keys)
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
    /// registered wins a tie.
    pub(crate) fn find(
        &self,
        selectors: &[Selector],
        data: &[u8],
        context: ProbeContext<'_>,
    ) -> Option<&Entry> {
        let bound = selectors.iter().find_map(|selector| {
            let protocol = self.bindings.get(selector)?;
            self.packet.iter().find(|e| e.protocol == *protocol)
        });
        bound.or_else(|| {
            let mut best = (Probe::No, None);
            for entry in &self.packet {
                let probe = entry.dissector.probe(data, context);
                if probe > best.0 {
                    best = (probe, Some(entry));
                }
            }
            best.1
        })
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
