use std::collections::{HashMap, HashSet};

use crate::{FieldId, Keys, ProtocolId, Value};

/// How much work to spend on one protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    /// Ignore the protocol and everything it carries.
    Skip,
    /// Report that the protocol is present, without fields.
    Identify,
    /// Also report its main header fields.
    Headers,
    /// Report everything the dissector can decode.
    Full,
}

/// A set of depth choices. Anything left unset falls through to the next
/// applicable settings.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    default_level: Option<Level>,
    levels: HashMap<ProtocolId, Level>,
    stop_after: Option<HashSet<ProtocolId>>,
    eager: Option<bool>,
}

impl Settings {
    /// Creates settings with nothing set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the level for protocols that have none of their own.
    pub fn default_level(mut self, level: Level) -> Self {
        self.default_level = Some(level);
        self
    }

    /// Sets the level for one protocol.
    pub fn level(mut self, protocol: ProtocolId, level: Level) -> Self {
        self.levels.insert(protocol, level);
        self
    }

    /// Sets the protocols whose payload is left alone, replacing any earlier
    /// choice. An empty list means never stopping early.
    pub fn stop_after(mut self, protocols: impl IntoIterator<Item = ProtocolId>) -> Self {
        self.stop_after = Some(protocols.into_iter().collect());
        self
    }

    /// Sets whether field values are decoded as they are found, rather than each
    /// time they are read. Worthwhile if most values are read, or the same ones
    /// repeatedly. Fields that the level leaves out are not decoded either way.
    pub fn eager(mut self, eager: bool) -> Self {
        self.eager = Some(eager);
        self
    }

    fn level_for(&self, protocol: ProtocolId) -> Option<Level> {
        self.levels.get(&protocol).copied().or(self.default_level)
    }
}

/// How deep to analyze: up the protocol stack, and within each protocol.
///
/// The default is [`Level::Headers`] for every protocol, with no stop and lazy
/// decoding.
///
/// Rules override the base settings for matching traffic. They are tried in
/// the order they were added, and for each choice the first matching rule that
/// sets it wins.
///
/// A rule sees only what the layers dissected so far have revealed. A rule on a
/// UDP port therefore affects whether to stop after UDP, and everything it
/// carries, but not the level of UDP or the layers below.
///
/// ```
/// use mola_core::{Depth, FieldId, Filter, Level, ProtocolId, Settings, decode};
///
/// const UDP: ProtocolId = ProtocolId::new("udp");
/// const DST_PORT: FieldId = FieldId::key(UDP, "dst_port", decode::unsigned);
/// const DNS: ProtocolId = ProtocolId::new("dns");
///
/// // Stop at UDP, except for DNS queries, which are decoded in full.
/// let depth = Depth::new(Settings::new().stop_after([UDP])).rule(
///     Filter::Field(DST_PORT, 53u16.into()),
///     Settings::new().level(DNS, Level::Full).stop_after([]),
/// );
/// # let _ = depth;
/// ```
#[derive(Debug, Clone, Default)]
pub struct Depth {
    base: Settings,
    rules: Vec<(Filter, Settings)>,
}

impl Depth {
    /// Creates a configuration that applies `base` to all traffic.
    pub fn new(base: Settings) -> Self {
        Self {
            base,
            rules: Vec::new(),
        }
    }

    /// Adds an override for traffic that matches `filter`.
    ///
    /// # Panics
    ///
    /// If the filter uses a field that is not a [key](FieldId::key), since the
    /// rule could then never match.
    pub fn rule(mut self, filter: Filter, settings: Settings) -> Self {
        filter.check();
        self.rules.push((filter, settings));
        self
    }

    /// The level for `protocol`, given the keys found so far.
    pub fn level(&self, protocol: ProtocolId, keys: &Keys<'_>) -> Level {
        self.applicable(keys)
            .find_map(|s| s.level_for(protocol))
            .unwrap_or(Level::Headers)
    }

    /// Whether to leave the payload of `protocol` alone.
    pub fn stops_after(&self, protocol: ProtocolId, keys: &Keys<'_>) -> bool {
        self.applicable(keys)
            .find_map(|s| s.stop_after.as_ref())
            .is_some_and(|stop| stop.contains(&protocol))
    }

    /// Whether to decode field values as they are found.
    pub fn is_eager(&self, keys: &Keys<'_>) -> bool {
        self.applicable(keys).find_map(|s| s.eager).unwrap_or(false)
    }

    fn applicable<'a>(&'a self, keys: &'a Keys<'_>) -> impl Iterator<Item = &'a Settings> {
        self.rules
            .iter()
            .filter(|(filter, _)| filter.matches(keys) == Some(true))
            .map(|(_, settings)| settings)
            .chain([&self.base])
    }
}

/// Selects traffic by its key fields.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Filter {
    /// A key field has this value. In a tunnel, any of the nested layers will
    /// do.
    Field(FieldId, Value<'static>),
    /// Every filter matches.
    All(Vec<Filter>),
    /// At least one filter matches.
    Any(Vec<Filter>),
    /// The filter does not match. Stays undecided, and so does not match either,
    /// until the field it asks about has been seen.
    Not(Box<Filter>),
}

impl Filter {
    /// Whether the traffic matches, or `None` if too little is known yet.
    pub fn matches(&self, keys: &Keys<'_>) -> Option<bool> {
        match self {
            Self::Field(id, value) => keys.include(*id, value),
            Self::All(filters) => combine(filters, keys, false),
            Self::Any(filters) => combine(filters, keys, true),
            Self::Not(filter) => filter.matches(keys).map(|matched| !matched),
        }
    }

    fn check(&self) {
        match self {
            Self::Field(id, _) => assert!(id.is_key(), "depth rule on `{id}`, which is not a key"),
            Self::All(filters) | Self::Any(filters) => filters.iter().for_each(Self::check),
            Self::Not(filter) => filter.check(),
        }
    }
}

/// `decisive` settles the result as soon as one filter returns it.
fn combine(filters: &[Filter], keys: &Keys<'_>, decisive: bool) -> Option<bool> {
    let mut result = Some(!decisive);
    for filter in filters {
        match filter.matches(keys) {
            Some(matched) if matched == decisive => return Some(decisive),
            Some(_) => {}
            None => result = None,
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Field, decode};

    const VLAN: ProtocolId = ProtocolId::new("vlan");
    const TAG: FieldId = FieldId::key(VLAN, "id", decode::unsigned);
    const UDP: ProtocolId = ProtocolId::new("udp");
    const PORT: FieldId = FieldId::key(UDP, "dst_port", decode::unsigned);
    const DNS: ProtocolId = ProtocolId::new("dns");

    fn to_port(port: u16) -> Keys<'static> {
        let mut keys = Keys::new();
        keys.push(Field::new(PORT, port));
        keys
    }

    fn port(port: u16) -> Filter {
        Filter::Field(PORT, port.into())
    }

    #[test]
    fn first_matching_rule_that_sets_a_choice_wins() {
        let base = Settings::new()
            .default_level(Level::Identify)
            .stop_after([UDP]);
        let depth = Depth::new(base)
            .rule(port(53), Settings::new().stop_after([]))
            .rule(
                port(53),
                Settings::new().level(DNS, Level::Full).stop_after([UDP]),
            );
        let dns = to_port(53);
        assert_eq!(depth.level(DNS, &dns), Level::Full);
        assert_eq!(depth.level(UDP, &dns), Level::Identify);
        assert!(!depth.stops_after(UDP, &dns));
        assert!(depth.stops_after(UDP, &to_port(1)));
    }

    #[test]
    fn any_nested_layer_matches() {
        let mut keys = to_port(4789);
        keys.push(Field::new(TAG, 7u16));
        keys.push(Field::new(PORT, 53u16));
        for wanted in [port(4789), port(53), Filter::Field(TAG, 7u16.into())] {
            assert_eq!(wanted.matches(&keys), Some(true), "{wanted:?}");
        }
        assert_eq!(port(7).matches(&keys), Some(false));
        assert_eq!(keys.get(PORT), Some(53u16.into()), "innermost");
    }

    #[test]
    fn unseen_fields_never_match_even_when_negated() {
        let not_dns = Filter::Not(Box::new(port(53)));
        assert_eq!(not_dns.matches(&Keys::new()), None);
        assert_eq!(not_dns.matches(&to_port(1)), Some(true));
        assert_eq!(not_dns.matches(&to_port(53)), Some(false));
    }

    #[test]
    fn combinations_settle_early_when_one_side_is_unknown() {
        let seen = to_port(1);
        let unknown = Filter::Field(TAG, 1u16.into());
        let all = |p| Filter::All(vec![unknown.clone(), port(p)]).matches(&seen);
        let any = |p| Filter::Any(vec![unknown.clone(), port(p)]).matches(&seen);
        assert_eq!((all(1), all(9)), (None, Some(false)));
        assert_eq!((any(1), any(9)), (Some(true), None));
    }

    #[test]
    #[should_panic(expected = "`length`, which is not a key")]
    fn a_rule_that_could_never_match_is_refused() {
        let length = Filter::Field(FieldId::new(UDP, "length", decode::unsigned), 8u16.into());
        let filter = Filter::Any(vec![port(53), Filter::Not(Box::new(length))]);
        let _ = Depth::default().rule(filter, Settings::new());
    }
}
