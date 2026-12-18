use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use crate::{PacketDissector, Probe, ProbeContext, ProtocolId, Selector};

/// The dissectors an engine can use, and how to choose between them.
#[derive(Clone, Default)]
pub struct Registry {
    packet: Vec<Arc<dyn PacketDissector>>,
    bindings: HashMap<Selector, ProtocolId>,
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
    /// If two different protocol names share a number, which is vanishingly
    /// unlikely. Renaming one of them resolves it.
    pub fn register(&mut self, dissector: impl PacketDissector + 'static) -> &mut Self {
        let dissector: Arc<dyn PacketDissector> = Arc::new(dissector);
        let protocol = dissector.protocol();
        match self.packet.iter_mut().find(|d| d.protocol() == protocol) {
            Some(existing) => {
                assert_eq!(
                    existing.protocol().name(),
                    protocol.name(),
                    "protocol names share a number"
                );
                *existing = dissector;
            }
            None => self.packet.push(dissector),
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
        self.packet.iter().map(|d| d.protocol())
    }

    /// Picks by selector first, then by the most confident probe. The earliest
    /// registered wins a tie.
    pub(crate) fn find(
        &self,
        selectors: &[Selector],
        data: &[u8],
        context: ProbeContext<'_>,
    ) -> Option<&dyn PacketDissector> {
        let bound = selectors.iter().find_map(|selector| {
            let protocol = self.bindings.get(selector)?;
            self.packet.iter().find(|d| d.protocol() == *protocol)
        });
        let found = bound.or_else(|| {
            let mut best = (Probe::No, None);
            for dissector in &self.packet {
                let probe = dissector.probe(data, context);
                if probe > best.0 {
                    best = (probe, Some(dissector));
                }
            }
            best.1
        });
        found.map(|d| &**d)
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
