//! Works out how far each packet must be analyzed, from the filter and the
//! events that the application registered.

use std::fmt;

use crate::registry::Registry;
use crate::{EventId, FieldId, Filter, Keys, ProtocolId, Value};

/// Why a [`Builder`](crate::Builder) could not make a [`Mola`](crate::Mola).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BuildError {
    /// An event belongs to a protocol that is not registered.
    UnknownProtocol(ProtocolId),
    /// No registered protocol declares this event.
    UnknownEvent(EventId),
    /// The filter uses a field of a protocol that is not registered.
    UnknownField(FieldId),
    /// The filter uses a field that its protocol does not list as a
    /// [key](crate::PacketDissector::keys).
    NotAKey(FieldId),
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownProtocol(id) => write!(f, "protocol `{id}` is not registered"),
            Self::UnknownEvent(id) => write!(f, "no registered protocol has event `{id}`"),
            Self::UnknownField(id) => {
                write!(f, "the protocol of field `{id}` is not registered")
            }
            Self::NotAKey(id) => write!(f, "field `{id}` is not a key, so filters cannot use it"),
        }
    }
}

impl std::error::Error for BuildError {}

/// Protocols by their index in the registry.
type Set = Box<[bool]>;

/// What to look for. Protocols are named by their index in the registry.
pub(crate) struct Plan {
    filter: Option<Test>,
    /// For each protocol, those that can follow it, however far in.
    after: Box<[Set]>,
    /// Protocols with fields that the filter asks about.
    asked: Set,
    /// Whether all of those can still come when each protocol comes next. Then
    /// the filter is no closer to a decision than before.
    open_from: Set,
    /// The same, after each protocol.
    open_after: Set,
    /// Whether an event can happen after each protocol, however far in.
    wanted_after: Set,
    /// The same, or at that protocol itself.
    wanted_from: Set,
    /// Protocols whose connections matter.
    pub track: Set,
    /// Whether stream events matter.
    pub streams: bool,
    /// Protocols whose payload is left alone.
    pub stop: Set,
    /// Whether packets must be analyzed to the end.
    pub all: bool,
}

/// What the registered events need.
pub(crate) struct Needs {
    /// Protocols with layer events.
    pub layers: Vec<ProtocolId>,
    /// Events that protocols declare.
    pub events: Vec<EventId>,
    pub connections: bool,
    pub streams: bool,
    /// Protocols whose payload is left alone.
    pub stop: Vec<ProtocolId>,
    pub all: bool,
}

impl Plan {
    pub fn new(
        registry: &Registry,
        filter: Option<&Filter>,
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
        let track: Set = registry
            .entries()
            .iter()
            .map(|entry| {
                entry
                    .connection
                    .is_some_and(|c| connections || (needs.streams && c.streams))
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
            wanted[index.ok_or(BuildError::UnknownEvent(*event))?.0] = true;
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
        let filter = filter.map(|f| Test::new(f, registry)).transpose()?;
        let mut owners = Vec::new();
        if let Some(test) = &filter {
            test.owners(&mut owners);
        }
        let open_after = (0..count)
            .map(|i| owners.iter().all(|o| after[i][*o]))
            .collect();
        let open_from = (0..count)
            .map(|i| owners.iter().all(|o| *o == i || after[i][*o]))
            .collect();
        Ok(Self {
            filter,
            asked: (0..count).map(|i| owners.contains(&i)).collect(),
            open_from,
            open_after,
            after,
            wanted_after,
            wanted_from,
            track,
            streams: needs.streams,
            stop,
            all: needs.all,
        })
    }

    pub fn has_filter(&self) -> bool {
        self.filter.is_some()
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

    /// Whether the packet passes the filter, or `None` if that depends on what
    /// may come: layers that can follow. `last` is the layer just seen; the
    /// earlier ones were already considered.
    pub fn passes(&self, keys: &Keys<'_>, last: Option<usize>, ahead: Ahead) -> Option<bool> {
        let Some(test) = &self.filter else {
            return Some(true);
        };
        let open = match ahead {
            Ahead::Nothing => false,
            Ahead::From(next) => self.open_from[next],
            Ahead::After(last) => self.open_after[last],
        };
        // Only a layer with a field that the filter asks about changes anything.
        if open && !last.is_some_and(|last| self.asked[last]) {
            return None;
        }
        let can_come = |index: usize| match ahead {
            Ahead::Nothing => false,
            Ahead::From(next) => next == index || self.after[next][index],
            Ahead::After(last) => self.after[last][index],
        };
        test.decide(keys, &can_come)
    }
}

/// What may still come in a packet.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Ahead {
    Nothing,
    /// This protocol, and what can follow it.
    From(usize),
    /// What can follow this protocol.
    After(usize),
}

/// A filter whose fields know which registered protocol they belong to.
enum Test {
    Field(FieldId, Value<'static>, usize),
    All(Vec<Test>),
    Any(Vec<Test>),
    Not(Box<Test>),
}

impl Test {
    fn new(filter: &Filter, registry: &Registry) -> Result<Self, BuildError> {
        let many = |filters: &[Filter]| -> Result<Vec<_>, _> {
            filters.iter().map(|f| Self::new(f, registry)).collect()
        };
        Ok(match filter {
            Filter::Field(id, value) => {
                let owner = registry.entries().iter().position(|e| id.is_of(e.protocol));
                let owner = owner.ok_or(BuildError::UnknownField(*id))?;
                if !registry.entries()[owner].keys.contains(id) {
                    return Err(BuildError::NotAKey(*id));
                }
                Self::Field(*id, value.clone(), owner)
            }
            Filter::All(filters) => Self::All(many(filters)?),
            Filter::Any(filters) => Self::Any(many(filters)?),
            Filter::Not(filter) => Self::Not(Box::new(Self::new(filter, registry)?)),
        })
    }

    /// The protocols whose fields it asks about.
    fn owners(&self, owners: &mut Vec<usize>) {
        match self {
            Self::Field(_, _, owner) => owners.push(*owner),
            Self::All(tests) | Self::Any(tests) => tests.iter().for_each(|t| t.owners(owners)),
            Self::Not(test) => test.owners(owners),
        }
    }

    /// A field matches if any layer has the value. Until then, it is undecided
    /// while its protocol can still come.
    fn decide(&self, keys: &Keys<'_>, can_come: &dyn Fn(usize) -> bool) -> Option<bool> {
        match self {
            Self::Field(id, value, owner) => match keys.include(*id, value) {
                Some(true) => Some(true),
                _ if can_come(*owner) => None,
                _ => Some(false),
            },
            Self::All(tests) => combine(tests, keys, can_come, false),
            Self::Any(tests) => combine(tests, keys, can_come, true),
            Self::Not(test) => test.decide(keys, can_come).map(|matched| !matched),
        }
    }
}

/// `decisive` settles the result as soon as one test returns it.
fn combine(
    tests: &[Test],
    keys: &Keys<'_>,
    can_come: &dyn Fn(usize) -> bool,
    decisive: bool,
) -> Option<bool> {
    let mut result = Some(!decisive);
    for test in tests {
        match test.decide(keys, can_come) {
            Some(matched) if matched == decisive => return Some(decisive),
            Some(_) => {}
            None => result = None,
        }
    }
    result
}
