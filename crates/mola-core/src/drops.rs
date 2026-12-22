//! What taps dropped: flows, by the key at a label of their filter.

use std::collections::HashMap;

use crate::keys::Shape;
use crate::{FlowKey, Timestamp};

/// How often idle rules are looked for, in capture time.
const CHECK_EVERY: i64 = 1_000_000_000;

/// A flow that a tap dropped: a label of one of its filter's graphs, and the key there.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Rule {
    /// Which graph, among the plan's; it is of one tap.
    pub graph: usize,
    pub label: &'static str,
    pub key: FlowKey,
}

/// The rules of one worker.
#[derive(Debug)]
pub(crate) struct Drops {
    /// Each rule, with when it last dropped something, if packets have times.
    rules: HashMap<Rule, Option<i64>>,
    /// How many rules each graph and label has, by the shape of their keys, to know
    /// where to look.
    labels: Vec<(Place, usize)>,
    limit: usize,
    idle: i64,
    next_check: i64,
    pub stats: DropCounts,
}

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
            if self.hit(&Rule { graph, label, key }, now) {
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
        let at = (rule.graph, rule.label, rule.key.shape());
        match self.labels.iter_mut().find(|(of, _)| *of == at) {
            Some((_, count)) => *count += 1,
            None => self.labels.push((at, 1)),
        }
        self.rules.insert(rule, now);
    }

    fn remove(&mut self, rule: &Rule) {
        if self.rules.remove(rule).is_none() {
            return;
        }
        let at = (rule.graph, rule.label, rule.key.shape());
        if let Some(index) = self.labels.iter().position(|(of, _)| *of == at) {
            self.labels[index].1 -= 1;
            if self.labels[index].1 == 0 {
                self.labels.swap_remove(index);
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn rule(label: &'static str) -> Rule {
        Rule {
            graph: 0,
            label,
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
