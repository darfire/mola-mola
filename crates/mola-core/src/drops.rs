//! What taps dropped: flows, by the key at a label of their filter, or at a layer.

use std::collections::HashMap;

use crate::keys::{Shape, StreamStep};
use crate::{FlowKey, ProtocolId, Timestamp};

/// How often idle rules are looked for, in capture time.
const CHECK_EVERY: i64 = 1_000_000_000;

/// A flow that a tap dropped: where it is checked, and the key there.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Rule {
    pub at: At,
    pub key: FlowKey,
}

/// Where a rule is checked.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum At {
    /// A label of one of the plan's graphs, which is of one tap.
    Label(usize, &'static str),
    /// For the tap with this bit, the last of these layers of a packet: their
    /// protocols, or `None` for any.
    Layers(u64, Box<[Option<ProtocolId>]>),
    /// For the tap with this bit, a stream on a connection whose packet starts with these
    /// layers, after these protocols of streams.
    Streams(u64, Box<[Option<ProtocolId>]>, Box<[StreamStep]>),
}

impl Rule {
    /// The rule for this key: at its label, at its layers, or in streams if it ends with
    /// a layer of a stream.
    pub fn of(key: FlowKey) -> Option<Self> {
        let at = match key.origin()? {
            crate::keys::KeyOrigin::Label(graph, label) => At::Label(graph, label),
            crate::keys::KeyOrigin::Layers(bit) if !key.streams().is_empty() => {
                let steps = key.streams().into();
                let key = key.packet_part();
                return Some(Self {
                    at: At::Streams(bit, key.protocols(), steps),
                    key,
                });
            }
            crate::keys::KeyOrigin::Layers(bit) => At::Layers(bit, key.protocols()),
        };
        Some(Self { at, key })
    }
}

/// A place of rules in streams: as [`At::Streams`], with the kinds of streams but not
/// their numbers.
pub(crate) type StreamsPlace = (u64, Box<[Option<ProtocolId>]>, Box<[StreamStep]>);

/// The place of rules in streams that this one is at.
fn streams_place(bit: u64, protocols: &[Option<ProtocolId>], steps: &[StreamStep]) -> StreamsPlace {
    let kinds = steps.iter().map(|step| StreamStep {
        stream: step.stream.kind(),
        ..*step
    });
    (bit, protocols.into(), kinds.collect())
}

/// The rules of one worker.
#[derive(Debug)]
pub(crate) struct Drops {
    /// Each rule, with when it last dropped something, if packets have times.
    rules: HashMap<Rule, Option<i64>>,
    /// How many rules each graph and label has, by the shape of their keys, to know
    /// where to look.
    labels: Vec<(Place, usize)>,
    /// How many rules there are at each place in the layers, by whether their keys are
    /// for one direction.
    layers: Vec<(LayersPlace, usize)>,
    /// How many rules there are at each place in streams.
    streams: Vec<(StreamsPlace, usize)>,
    limit: usize,
    idle: i64,
    next_check: i64,
    pub stats: DropCounts,
}

/// A tap's bit, the protocols of the layers up to one, `None` for any, and whether keys
/// there are for one direction.
pub(crate) type LayersPlace = (u64, Box<[Option<ProtocolId>]>, bool);

/// A graph, a label, and the shape of keys there.
type Place = (usize, &'static str, Shape);

/// What the rules did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct DropCounts {
    pub expired: u64,
    pub evicted: u64,
    pub dropped: u64,
}

impl Drops {
    pub fn new(limit: usize, idle: std::time::Duration) -> Self {
        Self {
            rules: HashMap::new(),
            labels: Vec::new(),
            layers: Vec::new(),
            streams: Vec::new(),
            limit,
            idle: i64::try_from(idle.as_nanos()).unwrap_or(i64::MAX),
            next_check: i64::MIN,
            stats: DropCounts::default(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Whether this graph has rules at this label.
    pub fn has(&self, graph: usize, label: &str) -> bool {
        self.labels
            .iter()
            .any(|((g, l, _), _)| *g == graph && *l == label)
    }

    /// Whether there are rules at layers, of the taps `bits`.
    pub fn has_layers(&self, bits: u64) -> bool {
        self.layers.iter().any(|((bit, ..), _)| bits & bit != 0)
    }

    /// The places of rules in streams, of the taps `bits`.
    pub fn streams_of(&self, bits: u64) -> impl Iterator<Item = &StreamsPlace> {
        let places = self.streams.iter().map(|(place, _)| place);
        places.filter(move |(bit, ..)| bits & bit != 0)
    }

    /// The places of rules at layers whose last layer is the `len`th, of the taps `bits`,
    /// with whether their keys are for one direction.
    pub fn layers_at(
        &self,
        len: usize,
        bits: u64,
    ) -> impl Iterator<Item = (u64, &[Option<ProtocolId>], bool)> {
        let places = self
            .layers
            .iter()
            .map(|((bit, protocols, one_way), _)| (*bit, &protocols[..], *one_way));
        places.filter(move |(bit, protocols, _)| bits & bit != 0 && protocols.len() == len)
    }

    /// Whether a rule drops a packet with this full key at this label of this graph,
    /// whatever the rule leaves out of it.
    pub fn hit_any(
        &mut self,
        (graph, label): (usize, &'static str),
        key: &FlowKey,
        now: Option<Timestamp>,
    ) -> bool {
        for at in 0..self.labels.len() {
            let (g, l, shape) = &self.labels[at].0;
            if (*g, *l) != (graph, label) {
                continue;
            }
            let key = shape.apply(key);
            if self.hit(
                &Rule {
                    at: At::Label(graph, label),
                    key,
                },
                now,
            ) {
                return true;
            }
        }
        false
    }

    /// Adds a rule; the one idle longest makes room for it.
    pub fn add(&mut self, rule: Rule, now: Option<Timestamp>) {
        let now = now.map(Timestamp::as_nanos);
        if let Some(seen) = self.rules.get_mut(&rule) {
            *seen = now;
            return;
        }
        if self.limit == 0 {
            return;
        }
        if self.rules.len() >= self.limit {
            let oldest = self.rules.iter().min_by_key(|(_, seen)| **seen);
            if let Some(oldest) = oldest.map(|(rule, _)| rule.clone()) {
                self.remove(&oldest);
                self.stats.evicted += 1;
            }
        }
        match &rule.at {
            At::Label(graph, label) => {
                let at = (*graph, *label, rule.key.shape());
                count(&mut self.labels, at);
            }
            At::Layers(bit, protocols) => {
                let at = (*bit, protocols.clone(), rule.key.is_one_way());
                count(&mut self.layers, at);
            }
            At::Streams(bit, protocols, steps) => {
                count(&mut self.streams, streams_place(*bit, protocols, steps));
            }
        }
        self.rules.insert(rule, now);
    }

    fn remove(&mut self, rule: &Rule) {
        if self.rules.remove(rule).is_none() {
            return;
        }
        match &rule.at {
            At::Label(graph, label) => {
                uncount(&mut self.labels, &(*graph, *label, rule.key.shape()));
            }
            At::Layers(bit, protocols) => {
                let at = (*bit, protocols.clone(), rule.key.is_one_way());
                uncount(&mut self.layers, &at);
            }
            At::Streams(bit, protocols, steps) => {
                uncount(&mut self.streams, &streams_place(*bit, protocols, steps));
            }
        }
    }

    /// Whether a rule drops this, which then counts as active again.
    pub fn hit(&mut self, rule: &Rule, now: Option<Timestamp>) -> bool {
        let Some(seen) = self.rules.get_mut(rule) else {
            return false;
        };
        if let Some(now) = now {
            *seen = Some(now.as_nanos());
        }
        self.stats.dropped += 1;
        true
    }

    /// Forgets rules that dropped nothing for a while. Those made without capture times
    /// stay.
    pub fn expire(&mut self, now: Timestamp) {
        let now = now.as_nanos();
        if now < self.next_check {
            return;
        }
        self.next_check = now.saturating_add(CHECK_EVERY);
        let idle =
            |seen: &Option<i64>| seen.is_some_and(|seen| now.saturating_sub(seen) > self.idle);
        let old: Vec<Rule> = self
            .rules
            .iter()
            .filter(|(_, seen)| idle(seen))
            .map(|(rule, _)| rule.clone())
            .collect();
        for rule in &old {
            self.remove(rule);
        }
        self.stats.expired += old.len() as u64;
    }
}

/// One more rule at this place.
fn count<P: PartialEq>(places: &mut Vec<(P, usize)>, at: P) {
    match places.iter_mut().find(|(of, _)| *of == at) {
        Some((_, count)) => *count += 1,
        None => places.push((at, 1)),
    }
}

/// One rule less at this place.
fn uncount<P: PartialEq>(places: &mut Vec<(P, usize)>, at: &P) {
    if let Some(index) = places.iter().position(|(of, _)| of == at) {
        places[index].1 -= 1;
        if places[index].1 == 0 {
            places.swap_remove(index);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn rule(label: &'static str) -> Rule {
        Rule {
            at: At::Label(0, label),
            key: FlowKey::default(),
        }
    }

    fn at(seconds: i64) -> Option<Timestamp> {
        Some(Timestamp::from_nanos(seconds * 1_000_000_000))
    }

    #[test]
    fn rules_expire_when_idle() {
        let mut drops = Drops::new(10, Duration::from_secs(60));
        drops.add(rule("ip"), at(0));
        assert!(drops.has(0, "ip") && !drops.has(0, "tcp") && !drops.has(1, "ip"));
        assert!(drops.hit(&rule("ip"), at(50)));
        drops.expire(at(100).unwrap());
        assert!(drops.has(0, "ip"), "active 50 s ago");
        drops.expire(at(111).unwrap());
        assert!(drops.is_empty() && !drops.has(0, "ip"));
        assert!(!drops.hit(&rule("ip"), at(112)));
        assert_eq!(
            drops.stats,
            DropCounts {
                expired: 1,
                evicted: 0,
                dropped: 1
            }
        );
        // Without times, they stay.
        drops.add(rule("ip"), None);
        drops.expire(at(1000).unwrap());
        assert_eq!(drops.len(), 1);
    }

    #[test]
    fn the_idle_one_makes_room() {
        let mut drops = Drops::new(2, Duration::from_secs(60));
        drops.add(rule("a"), at(0));
        drops.add(rule("b"), at(1));
        drops.hit(&rule("a"), at(2));
        drops.add(rule("c"), at(3));
        assert!(drops.has(0, "a") && !drops.has(0, "b") && drops.has(0, "c"));
        assert_eq!(drops.stats.evicted, 1);
        assert!(Drops::new(0, Duration::ZERO).add_refused());
    }

    impl Drops {
        fn add_refused(&mut self) -> bool {
            self.add(rule("a"), at(0));
            self.is_empty()
        }
    }
}
