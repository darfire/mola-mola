//! Works out how far each packet must be analyzed, from the filter and the
//! events that the application registered.

use std::fmt;

use crate::dissect::reports;
use crate::registry::Registry;
use crate::{EventId, FieldId, Form, Graph, ProtocolId};

/// Why a [`Builder`](crate::Builder) could not make a [`Mola`](crate::Mola).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BuildError {
    /// An event belongs to a protocol that is not registered.
    UnknownProtocol(ProtocolId),
    /// No registered protocol declares this event.
    UnknownEvent(EventId),
    /// A distribution key uses a field of a protocol that is not registered.
    UnknownField(FieldId),
    /// A distribution key uses a field that its protocol does not list as a
    /// [key](crate::PacketDissector::keys).
    NotAKey(FieldId),
    /// A node of a filter tests a field that is not of its protocol.
    NotOfNode(FieldId),
    /// A filter tests a field that is neither a key nor at a fixed position, so
    /// it is not known while the packet is analyzed.
    Untestable(FieldId),
    /// A filter tests a field of a stream protocol. Stream nodes go by their protocol
    /// alone, for now.
    StreamField(FieldId),
    /// A stream event is of a protocol that provides no streams, or none that have such
    /// events.
    NoStreams(ProtocolId),
    /// Workers need a distribution key, and there is none.
    NoDistributionKey,
    /// There are more than [`MAX_TAPS`](crate::MAX_TAPS) taps.
    TooManyTaps,
    /// A filter's graph can come back to a node of this protocol.
    Cycle(ProtocolId),
    /// Two nodes of a filter's graph have this label; a label names one node.
    SameLabel(&'static str),
    /// A protocol with only a [packet dissector](crate::PacketDissector) is
    /// [bound](crate::Registry::bind) to what a stream carries, such as a TCP port.
    /// What streams carry is read from the stream, so no packet reaches it: it needs a
    /// [stream protocol](crate::StreamProtocol).
    PacketInStream(ProtocolId),
    /// A callback is on a node of this protocol, which does not make its event.
    NotAtNode(ProtocolId),
    /// A node of this protocol never takes a layer where it could: an alternative
    /// before it, of the same protocol, takes all of those it would.
    Hidden(ProtocolId),
    /// A node brought a dissector of this protocol that declares other fields, events,
    /// keys, endpoints or connections than the registered one.
    UnlikeDissector(ProtocolId),
    /// Nodes brought dissectors of different kinds for this protocol. An engine parses
    /// each protocol with one kind, for now.
    TwoDissectors(ProtocolId),
    /// A tap's nodes say otherwise than their protocols whether their layers add to
    /// connections, while other taps have callbacks too, or more taps do. Taps that
    /// tell connections apart differently need connections of their own, which are to
    /// come.
    ConnectionsDiffer,
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownProtocol(id) => write!(f, "protocol `{id}` is not registered"),
            Self::UnknownEvent(id) => write!(f, "no registered protocol has event `{id}`"),
            Self::UnknownField(id) => {
                write!(f, "the protocol of field `{id}` is not registered")
            }
            Self::NotAKey(id) => {
                write!(f, "field `{id}` is not a key, so nothing can go by it")
            }
            Self::NotOfNode(id) => write!(f, "field `{id}` is not of the protocol of its node"),
            Self::Untestable(id) => {
                write!(f, "field `{id}` is neither a key nor at a fixed position")
            }
            Self::StreamField(id) => {
                write!(
                    f,
                    "field `{id}` is of a stream protocol, which filters cannot test"
                )
            }
            Self::NoStreams(id) => write!(f, "protocol `{id}` has no such stream events"),
            Self::NoDistributionKey => f.write_str("workers need a distribution key"),
            Self::TooManyTaps => write!(f, "more than {} taps", crate::MAX_TAPS),
            Self::Hidden(id) => write!(f, "an earlier `{id}` node always comes first"),
            Self::UnlikeDissector(id) => write!(
                f,
                "a node's `{id}` dissector declares other fields, events or keys than the registered one"
            ),
            Self::ConnectionsDiffer => write!(
                f,
                "taps tell connections apart differently, which needs connections of their own"
            ),
            Self::TwoDissectors(id) => {
                write!(f, "nodes bring dissectors of different kinds for `{id}`")
            }
            Self::Cycle(id) => write!(f, "a filter comes back to `{id}`"),
            Self::SameLabel(label) => write!(f, "two nodes of a filter are labelled `{label}`"),
            Self::PacketInStream(id) => write!(
                f,
                "`{id}` is bound to what a stream carries, but it has no stream protocol"
            ),
            Self::NotAtNode(id) => {
                write!(f, "an event is on a `{id}` node, which does not make it")
            }
        }
    }
}

impl std::error::Error for BuildError {}

/// Protocols by their index in the registry.
type Set = Box<[bool]>;

/// What to look for. Protocols are named by their index in the registry.
pub(crate) struct Plan {
    /// The filter's graphs, if there is a filter.
    graphs: Option<Box<[Graph]>>,
    /// Whether a graph has labels, so that the layers they name are noted.
    pub labels: bool,
    /// Whether a graph goes on into streams, so that where each graph is at the layers
    /// of connections is noted.
    pub in_streams: bool,
    /// Whether an event can happen after each protocol, however far in.
    wanted_after: Set,
    /// The same, or at that protocol itself.
    wanted_from: Set,
    /// Protocols whose connections matter.
    pub track: Set,
    /// Whether streams matter, themselves or for what they carry.
    pub streams: bool,
    /// Whether datagrams matter for what they carry.
    pub datagrams: bool,
    /// Protocols whose payload is left alone.
    pub stop: Set,
    /// Whether packets must be analyzed to the end.
    pub all: bool,
    /// Whether layers with a wrong checksum are left out.
    pub verify: bool,
}

/// What the registered events need.
#[derive(Default)]
pub(crate) struct Needs {
    /// Protocols with layer events.
    pub layers: Vec<ProtocolId>,
    /// Events that protocols declare.
    pub events: Vec<EventId>,
    pub connections: bool,
    /// Protocols whose connections carry streams that matter themselves.
    pub streams: Vec<ProtocolId>,
    /// Protocols that make streams which matter.
    pub inner: Vec<ProtocolId>,
    /// Whether streams matter that cannot be read.
    pub unrecognized: bool,
    /// Protocols whose payload is left alone.
    pub stop: Vec<ProtocolId>,
    pub all: bool,
    pub verify: bool,
}

impl Plan {
    pub fn new(
        registry: &Registry,
        filter: Option<&[Graph]>,
        needs: &Needs,
    ) -> Result<Self, BuildError> {
        if let Some(protocol) = registry.packet_in_stream() {
            return Err(BuildError::PacketInStream(protocol));
        }
        let count = registry.entries().len();
        let mut stop = vec![false; count].into_boxed_slice();
        for protocol in &needs.stop {
            let index = registry.index(*protocol);
            stop[index.ok_or(BuildError::UnknownProtocol(*protocol))?] = true;
        }
        let followers: Vec<_> = (0..count)
            .map(|i| match stop[i] {
                true => Vec::new(),
                false => registry.followers(i),
            })
            .collect();
        let after: Box<[Set]> = (0..count)
            .map(|from| {
                let mut seen = vec![false; count].into_boxed_slice();
                let mut next = followers[from].clone();
                while let Some(index) = next.pop() {
                    if !std::mem::replace(&mut seen[index], true) {
                        next.extend(&followers[index]);
                    }
                }
                seen
            })
            .collect();
        let connections = needs.connections;
        // Events of protocols in streams take the streams.
        let in_streams = |event: &EventId| registry.streams().iter().any(|d| reports(&**d, *event));
        let followed = |form: Form| {
            let mut protocols = registry.streams().iter();
            protocols.any(|d| {
                d.form() == form
                    && (needs.inner.contains(&d.protocol())
                        || needs.events.iter().any(|event| reports(&**d, *event)))
            })
        };
        let inside = needs.unrecognized || followed(Form::Stream);
        // Those that cannot be read are reported only if the application said how to read
        // them, which it can do once it knows of the connection.
        let datagrams = followed(Form::Datagrams) || needs.unrecognized && connections;
        let streams = inside || !needs.streams.is_empty();
        // Some of those also come in packets of their own. They have a connection
        // either way.
        let both: Set = registry
            .entries()
            .iter()
            .map(|e| {
                let mut events = needs.events.iter();
                events.any(|event| e.events.contains(event) && in_streams(event))
            })
            .collect();
        let track: Set = registry
            .entries()
            .iter()
            .enumerate()
            .map(|(i, entry)| {
                let carries = || followers[i].iter().any(|next| both[*next]);
                entry.connection.is_some_and(|c| {
                    connections
                        || (c.streams && (inside || needs.streams.contains(&entry.protocol)))
                        || (!c.streams && datagrams)
                        || carries()
                })
            })
            .collect();
        let mut wanted = track.clone();
        for protocol in &needs.layers {
            let index = registry.index(*protocol);
            wanted[index.ok_or(BuildError::UnknownProtocol(*protocol))?] = true;
        }
        for event in &needs.events {
            let entries = registry.entries().iter();
            let index = entries.enumerate().find(|(_, e)| e.events.contains(event));
            match index {
                Some((index, _)) => wanted[index] = true,
                None if in_streams(event) => {}
                None => return Err(BuildError::UnknownEvent(*event)),
            }
        }
        let wanted_after: Set = after
            .iter()
            .map(|set| set.iter().zip(&wanted).any(|(can, want)| *can && *want))
            .collect();
        let wanted_from = wanted
            .iter()
            .zip(&wanted_after)
            .map(|(here, after)| *here || *after)
            .collect();
        if let Some(graphs) = filter {
            graphs.iter().try_for_each(|graph| check(graph, registry))?;
        }
        let is_stream = |protocol| registry.streams().iter().any(|s| s.protocol() == protocol);
        let graphs = filter.map(|graphs| {
            let mut graphs: Box<[Graph]> = graphs.into();
            graphs
                .iter_mut()
                .for_each(|graph| graph.mark_streams(is_stream));
            graphs
        });
        let any = |has: fn(&Graph) -> bool| graphs.as_ref().is_some_and(|g| g.iter().any(has));
        Ok(Self {
            labels: any(Graph::has_labels),
            in_streams: any(Graph::has_streams),
            graphs,
            wanted_after,
            wanted_from,
            track,
            streams,
            datagrams,
            stop,
            all: needs.all,
            verify: needs.verify,
        })
    }

    /// The filter's graphs, none if there is no filter.
    pub fn graphs(&self) -> &[Graph] {
        self.graphs.as_deref().unwrap_or_default()
    }

    /// Whether any event needs layers at all.
    pub fn wants_layers(&self) -> bool {
        self.all || self.wanted_from.contains(&true)
    }

    /// Whether an event can happen at or after a layer that comes next:
    /// `index`, or if that is not known, anything that can follow `last`.
    pub fn wants(&self, index: Option<usize>, last: Option<usize>) -> bool {
        match (index, last) {
            (Some(index), _) => self.wanted_from[index],
            (None, Some(last)) => self.wanted_after[last],
            (None, None) => true,
        }
    }
}

/// Whether a filter's graph can be matched while packets are analyzed.
pub(crate) fn check(graph: &Graph, registry: &Registry) -> Result<(), BuildError> {
    if let Some(protocol) = graph.cycle() {
        return Err(BuildError::Cycle(protocol));
    }
    graph.check_labels()?;
    if let Some(protocol) = graph.hidden() {
        return Err(BuildError::Hidden(protocol));
    }
    let is_stream = |protocol| registry.streams().iter().any(|s| s.protocol() == protocol);
    for protocol in graph.protocols() {
        if registry.index(protocol).is_none() && !is_stream(protocol) {
            return Err(BuildError::UnknownProtocol(protocol));
        }
    }
    for (protocol, field) in graph.fields() {
        if !field.is_of(protocol) {
            return Err(BuildError::NotOfNode(field));
        }
        let Some(index) = registry.index(protocol) else {
            return Err(BuildError::StreamField(field));
        };
        if field.position().is_none() && !registry.entries()[index].keys.contains(&field) {
            return Err(BuildError::Untestable(field));
        }
    }
    Ok(())
}
