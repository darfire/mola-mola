use crate::{FieldId, Keys, Value};

/// Selects traffic by its key fields.
///
/// Combine filters with [`and`](Self::and), [`or`](Self::or) and
/// [`not`](Self::not).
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
    /// The filter does not match. This includes packets without the field it asks
    /// about.
    Not(Box<Filter>),
}

impl Filter {
    /// Matches what both filters match.
    pub fn and(self, other: Filter) -> Filter {
        match self {
            Self::All(mut filters) => {
                filters.push(other);
                Self::All(filters)
            }
            first => Self::All(vec![first, other]),
        }
    }

    /// Matches what either filter matches.
    pub fn or(self, other: Filter) -> Filter {
        match self {
            Self::Any(mut filters) => {
                filters.push(other);
                Self::Any(filters)
            }
            first => Self::Any(vec![first, other]),
        }
    }

    /// Matches what this filter does not.
    #[allow(clippy::should_implement_trait)] // Reads better, without an import.
    pub fn not(self) -> Filter {
        Self::Not(Box::new(self))
    }

    /// Whether traffic with these keys matches, or `None` while a field that
    /// matters has not been seen.
    pub fn matches(&self, keys: &Keys<'_>) -> Option<bool> {
        match self {
            Self::Field(id, value) => keys.include(*id, value),
            Self::All(filters) => combine(filters, keys, false),
            Self::Any(filters) => combine(filters, keys, true),
            Self::Not(filter) => filter.matches(keys).map(|matched| !matched),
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
    use crate::{ProtocolId, decode, field};

    const VLAN: ProtocolId = ProtocolId::new("vlan");
    const TAG: FieldId = field!(FieldId::new(VLAN, "id", decode::unsigned));
    const UDP: ProtocolId = ProtocolId::new("udp");
    const PORT: FieldId = field!(FieldId::new(UDP, "dst_port", decode::unsigned));

    fn to_port(port: u16) -> Keys<'static> {
        let mut keys = Keys::new();
        keys.push(PORT, bytes(port), 0..2);
        keys
    }

    /// A number's bytes, for as long as the test runs.
    fn bytes(number: u16) -> &'static [u8] {
        Box::leak(Box::new(number.to_be_bytes()))
    }

    fn port(port: u16) -> Filter {
        Filter::Field(PORT, port.into())
    }

    #[test]
    fn any_nested_layer_matches() {
        let mut keys = to_port(4789);
        keys.push(TAG, bytes(7), 0..2);
        keys.push(PORT, bytes(53), 0..2);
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
}
