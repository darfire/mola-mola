//! Works out how far each packet must be analyzed, from the filter and the
//! events that the application registered.

use std::fmt;

use crate::dissect::reports;
use crate::registry::Registry;
use crate::{EventId, FieldId, Form, ProtocolId, Stack};

/// Why a [`Builder`](crate::Builder) could not make a [`Mola`](crate::Mola).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BuildError {
    /// An event belongs to a protocol that is not registered.
    UnknownProtocol(ProtocolId),
    /// No registered protocol declares this event.
    UnknownEvent(EventId),
    /// A flow key uses a field of a protocol that is not registered.
    UnknownField(FieldId),
    /// A flow key uses a field that its protocol does not list as a
    /// [key](crate::PacketDissector::keys).
    NotAKey(FieldId),
    /// A step of a filter tests a field of none of its protocols.
    NotOfStep(FieldId),
    /// A filter tests a field that is neither a key nor at a fixed position, so
    /// it is not known while the packet is analyzed.
    Untestable(FieldId),
    /// A stream event is of a protocol that provides no streams, or none that have such
    /// events.
    NoStreams(ProtocolId),
    /// Workers need a flow key, and there is none.
    NoFlowKey,
    /// There are more than [`MAX_CONTEXTS`](crate::MAX_CONTEXTS) contexts.
    TooManyContexts,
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
            Self::NotOfStep(id) => write!(f, "field `{id}` is not of the protocol of its step"),
            Self::Untestable(id) => {
                write!(f, "field `{id}` is neither a key nor at a fixed position")
            }
            Self::NoStreams(id) => write!(f, "protocol `{id}` has no such stream events"),
            Self::NoFlowKey => f.write_str("workers need a flow key"),
            Self::TooManyContexts => write!(f, "more than {} contexts", crate::MAX_CONTEXTS),
        }
    }
}

impl std::error::Error for BuildError {}

/// Protocols by their index in the registry.
type Set = Box<[bool]>;

/// What to look for. Protocols are named by their index in the registry.
pub(crate) struct Plan {
    /// The filter's stacks, if there is a filter.
    stacks: Option<Box<[Stack]>>,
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
        filter: Option<&[Stack]>,
        needs: &Needs,
    ) -> Result<Self, BuildError> {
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
        if let Some(stacks) = filter {
            stacks.iter().try_for_each(|stack| check(stack, registry))?;
        }
        Ok(Self {
            stacks: filter.map(Into::into),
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

    pub fn has_filter(&self) -> bool {
        self.stacks.is_some()
    }

    /// The filter's stacks, none if there is no filter.
    pub fn stacks(&self) -> &[Stack] {
        self.stacks.as_deref().unwrap_or_default()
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

/// Whether a filter's stack can be matched while packets are analyzed.
fn check(stack: &Stack, registry: &Registry) -> Result<(), BuildError> {
    for protocol in stack.protocols() {
        registry
            .index(protocol)
            .ok_or(BuildError::UnknownProtocol(protocol))?;
    }
    for (protocols, field) in stack.fields() {
        let owner = protocols
            .into_iter()
            .find(|protocol| field.is_of(*protocol));
        let protocol = owner.ok_or(BuildError::NotOfStep(field))?;
        let index = registry
            .index(protocol)
            .ok_or(BuildError::UnknownProtocol(protocol))?;
        if field.position().is_none() && !registry.entries()[index].keys.contains(&field) {
            return Err(BuildError::Untestable(field));
        }
    }
    Ok(())
}
