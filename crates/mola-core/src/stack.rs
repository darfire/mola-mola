//! Filters as stacks of layers: which protocols, in which order, with which values.

use std::ops::{Range, RangeInclusive};

use crate::{FieldId, ProtocolId, Value};

/// The layers that a packet must have, from the first one on, such as Ethernet, then
/// an optional VLAN tag, then IPv4 from one address, then UDP to port 53.
///
/// Every layer up to the last step is accounted for. More layers may follow, unless
/// the stack [ends](Self::end) there.
///
/// ```
/// use mola_core::{FieldId, ProtocolId, Stack, Step, decode, fields};
/// # const ETHERNET: ProtocolId = ProtocolId::new("ethernet");
/// # const VLAN: ProtocolId = ProtocolId::new("vlan");
/// # const IPV4: ProtocolId = ProtocolId::new("ipv4");
/// # const IPV6: ProtocolId = ProtocolId::new("ipv6");
/// # const UDP: ProtocolId = ProtocolId::new("udp");
/// # fields! {
/// #     const FIELDS;
/// #     const ID = FieldId::new(VLAN, "id", decode::unsigned).at(0..2);
/// #     const DST_PORT = FieldId::new(UDP, "dst_port", decode::unsigned).at(2..4);
/// # }
/// let dns = Stack::new()
///     .layer(ETHERNET)
///     .maybe(VLAN)
///     .with(ID, 100u16)
///     .layer([Step::of(IPV4), Step::of(IPV6)])
///     .layer(UDP)
///     .with(DST_PORT, 53u16);
/// # let _ = dns;
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct Stack {
    steps: Vec<Element>,
    end: bool,
    /// Where it can be before the first layer, worked out as steps are added.
    start: u64,
}

/// One step of a stack, or one of several alternatives: a protocol and what its
/// layer must hold.
#[derive(Debug, Clone, PartialEq)]
pub struct Step {
    protocol: ProtocolId,
    tests: Vec<Test>,
}

/// What a field of a layer must hold. A layer without the field fails every test,
/// [`Not`](Self::Not) included.
#[derive(Debug, Clone, PartialEq)]
pub enum Test {
    /// Has this value.
    Is(FieldId, Value<'static>),
    /// Has one of these values.
    OneOf(FieldId, Vec<Value<'static>>),
    /// Has a value, but not this one.
    Not(FieldId, Value<'static>),
    /// Is a number in this range.
    Within(FieldId, RangeInclusive<u64>),
    /// At least one of these holds, such as for a source or a destination port.
    Any(Vec<Test>),
}

/// How many layers a step takes.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Count {
    One,
    Maybe,
    Repeat,
}

#[derive(Debug, Clone, PartialEq)]
struct Element {
    choices: Vec<Step>,
    count: Count,
}

/// One protocol, or a list of alternatives, for a step of a [`Stack`].
#[derive(Debug, Clone, PartialEq)]
pub struct Choice(Vec<Step>);

impl From<ProtocolId> for Choice {
    fn from(protocol: ProtocolId) -> Self {
        Self(vec![Step::of(protocol)])
    }
}

impl From<Step> for Choice {
    fn from(step: Step) -> Self {
        Self(vec![step])
    }
}

impl<const N: usize> From<[Step; N]> for Choice {
    fn from(steps: [Step; N]) -> Self {
        Self(steps.into())
    }
}

impl From<Vec<Step>> for Choice {
    fn from(steps: Vec<Step>) -> Self {
        Self(steps)
    }
}

impl<const N: usize> From<[ProtocolId; N]> for Choice {
    fn from(protocols: [ProtocolId; N]) -> Self {
        Self(protocols.into_iter().map(Step::of).collect())
    }
}

impl Default for Stack {
    fn default() -> Self {
        Self::new()
    }
}

impl Stack {
    /// The most steps a stack can have.
    pub const MAX_STEPS: usize = 63;

    /// A stack with no steps yet, which every packet matches.
    pub fn new() -> Self {
        Self {
            steps: Vec::new(),
            end: false,
            start: 1,
        }
    }

    /// Exactly one layer: this protocol, or one of these alternatives.
    pub fn layer(self, choice: impl Into<Choice>) -> Self {
        self.step(choice, Count::One)
    }

    /// One such layer, or none.
    pub fn maybe(self, choice: impl Into<Choice>) -> Self {
        self.step(choice, Count::Maybe)
    }

    /// Any number of such layers, none included, such as stacked VLAN tags.
    pub fn repeat(self, choice: impl Into<Choice>) -> Self {
        self.step(choice, Count::Repeat)
    }

    /// The last step's layer must have this value. With alternatives, the field must
    /// belong to one of them; layers of the others fail the test.
    pub fn with(self, field: FieldId, value: impl Into<Value<'static>>) -> Self {
        self.test(Test::Is(field, value.into()))
    }

    /// The last step's layer must have one of these values.
    pub fn with_any<V: Into<Value<'static>>>(
        self,
        field: FieldId,
        values: impl IntoIterator<Item = V>,
    ) -> Self {
        let values = values.into_iter().map(Into::into).collect();
        self.test(Test::OneOf(field, values))
    }

    /// The last step's layer must have the field, but not this value.
    pub fn without(self, field: FieldId, value: impl Into<Value<'static>>) -> Self {
        self.test(Test::Not(field, value.into()))
    }

    /// The last step's layer must pass this test. With alternatives, as for
    /// [`with`](Self::with).
    ///
    /// # Panics
    ///
    /// If there is no step yet.
    pub fn test(mut self, test: Test) -> Self {
        let last = self.steps.last_mut().expect("a step to test");
        for step in &mut last.choices {
            step.tests.push(test.clone());
        }
        self
    }

    /// No more layers may follow the last step.
    pub fn end(mut self) -> Self {
        self.end = true;
        self
    }

    /// Every field that the stack tests, with the protocol of its step.
    pub(crate) fn fields(&self) -> impl Iterator<Item = (Vec<ProtocolId>, FieldId)> + '_ {
        self.steps.iter().flat_map(|element| {
            let protocols: Vec<_> = element.choices.iter().map(|s| s.protocol).collect();
            let tests = element.choices.iter().flat_map(|step| &step.tests);
            tests
                .flat_map(Test::fields)
                .map(move |field| (protocols.clone(), field))
        })
    }

    /// Every protocol that the stack names.
    pub(crate) fn protocols(&self) -> impl Iterator<Item = ProtocolId> + '_ {
        let steps = self.steps.iter().flat_map(|element| &element.choices);
        steps.map(|step| step.protocol)
    }

    /// # Panics
    ///
    /// If the stack would have too many steps.
    fn step(mut self, choice: impl Into<Choice>, count: Count) -> Self {
        assert!(self.steps.len() < Self::MAX_STEPS, "too many steps");
        let choices = choice.into().0;
        self.steps.push(Element { choices, count });
        self.start = self.closure(1);
        self
    }

    /// The positions reachable from these without taking a layer: past steps that
    /// may take none.
    fn closure(&self, mut positions: u64) -> u64 {
        for (at, element) in self.steps.iter().enumerate() {
            if positions & (1 << at) != 0 && element.count != Count::One {
                positions |= 1 << (at + 1);
            }
        }
        positions
    }

    /// Where the stack can be after this layer.
    fn advance<'v>(
        &self,
        positions: u64,
        protocol: ProtocolId,
        read: &dyn Fn(FieldId) -> Option<Value<'v>>,
    ) -> u64 {
        // Only fields of the layer's own protocol are there.
        let own = |id: FieldId| id.is_of(protocol).then(|| read(id)).flatten();
        // Done, and more layers may follow: it stays done.
        let mut next = match self.end {
            false => positions & (1 << self.steps.len()),
            true => 0,
        };
        for (at, element) in self.steps.iter().enumerate() {
            if positions & (1 << at) == 0 {
                continue;
            }
            let fits = element
                .choices
                .iter()
                .any(|step| step.protocol == protocol && step.tests.iter().all(|t| t.holds(&own)));
            if fits {
                next |= match element.count {
                    Count::Repeat => (1 << at) | (1 << (at + 1)),
                    Count::One | Count::Maybe => 1 << (at + 1),
                };
            }
        }
        self.closure(next)
    }

    /// Whether a layer of this protocol can come next.
    fn takes(&self, positions: u64, protocol: ProtocolId) -> bool {
        if self.done(positions) && !self.end {
            return true;
        }
        let mut elements = self.steps.iter().enumerate();
        elements.any(|(at, element)| {
            positions & (1 << at) != 0 && element.choices.iter().any(|s| s.protocol == protocol)
        })
    }

    fn done(&self, positions: u64) -> bool {
        positions & (1 << self.steps.len()) != 0
    }
}

impl Step {
    /// A layer of this protocol.
    pub fn of(protocol: ProtocolId) -> Self {
        Self {
            protocol,
            tests: Vec::new(),
        }
    }

    /// The layer must have this value.
    pub fn with(self, field: FieldId, value: impl Into<Value<'static>>) -> Self {
        self.test(Test::Is(field, value.into()))
    }

    /// The layer must pass this test.
    pub fn test(mut self, test: Test) -> Self {
        self.tests.push(test);
        self
    }
}

impl Test {
    fn holds<'v>(&self, read: &dyn Fn(FieldId) -> Option<Value<'v>>) -> bool {
        match self {
            Self::Is(field, value) => read(*field).is_some_and(|v| v == *value),
            Self::OneOf(field, values) => read(*field).is_some_and(|v| values.contains(&v)),
            Self::Not(field, value) => read(*field).is_some_and(|v| v != *value),
            Self::Within(field, range) => {
                matches!(read(*field), Some(Value::Unsigned(n)) if range.contains(&n))
            }
            Self::Any(tests) => tests.iter().any(|t| t.holds(read)),
        }
    }

    fn fields(&self) -> Box<dyn Iterator<Item = FieldId> + '_> {
        match self {
            Self::Is(field, _)
            | Self::OneOf(field, _)
            | Self::Not(field, _)
            | Self::Within(field, _) => Box::new(std::iter::once(*field)),
            Self::Any(tests) => Box::new(tests.iter().flat_map(Test::fields)),
        }
    }
}

/// How far each stack of a filter got in one packet.
#[derive(Debug, Clone, Default)]
pub(crate) struct Matching {
    positions: Vec<u64>,
}

impl Matching {
    /// Before the first layer.
    pub(crate) fn start(&mut self, stacks: &[Stack]) {
        self.positions.clear();
        self.positions
            .extend(stacks.iter().map(|stack| stack.start));
    }

    /// Takes one more layer into account.
    pub(crate) fn advance<'v>(
        &mut self,
        stacks: &[Stack],
        protocol: ProtocolId,
        read: &dyn Fn(FieldId) -> Option<Value<'v>>,
    ) {
        for (positions, stack) in self.positions.iter_mut().zip(stacks) {
            if *positions != 0 {
                *positions = stack.advance(*positions, protocol, read);
            }
        }
    }

    /// Whether any stack can take a layer of this protocol next.
    pub(crate) fn could_take(&self, stacks: &[Stack], protocol: ProtocolId) -> bool {
        self.could_take_in(stacks, 0..stacks.len(), protocol)
    }

    /// The same, for the stacks in `range` alone.
    pub(crate) fn could_take_in(
        &self,
        stacks: &[Stack],
        range: Range<usize>,
        protocol: ProtocolId,
    ) -> bool {
        let mut each = self.positions[range.clone()].iter().zip(&stacks[range]);
        each.any(|(positions, stack)| stack.takes(*positions, protocol))
    }

    /// The answer, if more layers cannot change it.
    pub(crate) fn decided(&self, stacks: &[Stack]) -> Option<bool> {
        self.decided_in(stacks, 0..stacks.len())
    }

    /// The same, for the stacks in `range` alone.
    pub(crate) fn decided_in(&self, stacks: &[Stack], range: Range<usize>) -> Option<bool> {
        let mut open = false;
        for (positions, stack) in self.positions[range.clone()].iter().zip(&stacks[range]) {
            if stack.done(*positions) && !stack.end {
                return Some(true);
            }
            open |= *positions != 0;
        }
        (!open).then_some(false)
    }

    /// The answer when no more layers come.
    pub(crate) fn finish(&self, stacks: &[Stack]) -> bool {
        self.finish_in(stacks, 0..stacks.len())
    }

    /// The same, for the stacks in `range` alone.
    pub(crate) fn finish_in(&self, stacks: &[Stack], range: Range<usize>) -> bool {
        let mut each = self.positions[range.clone()].iter().zip(&stacks[range]);
        each.any(|(positions, stack)| stack.done(*positions))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{decode, field};

    const ETH: ProtocolId = ProtocolId::new("eth");
    const VLAN: ProtocolId = ProtocolId::new("vlan");
    const IPV4: ProtocolId = ProtocolId::new("ipv4");
    const IPV6: ProtocolId = ProtocolId::new("ipv6");
    const UDP: ProtocolId = ProtocolId::new("udp");
    const TCP: ProtocolId = ProtocolId::new("tcp");
    const VXLAN: ProtocolId = ProtocolId::new("vxlan");
    const ID: FieldId = field!(FieldId::new(VLAN, "id", decode::unsigned));
    const SRC: FieldId = field!(FieldId::new(UDP, "src", decode::unsigned));
    const DST: FieldId = field!(FieldId::new(UDP, "dst", decode::unsigned));

    /// A layer for the tests: its protocol and its field values.
    type Layer = (ProtocolId, &'static [(FieldId, u64)]);

    /// What each layer leaves undecided, then the answer at the end.
    fn walk(stacks: &[Stack], layers: &[Layer]) -> (Vec<Option<bool>>, bool) {
        let mut matching = Matching::default();
        matching.start(stacks);
        let mut decisions = Vec::new();
        for (protocol, values) in layers {
            let read = |id: FieldId| {
                values
                    .iter()
                    .find(|(f, _)| *f == id)
                    .map(|(_, v)| Value::Unsigned(*v))
            };
            matching.advance(stacks, *protocol, &read);
            decisions.push(matching.decided(stacks));
        }
        (decisions, matching.finish(stacks))
    }

    fn passes(stacks: &[Stack], layers: &[Layer]) -> bool {
        walk(stacks, layers).1
    }

    const PLAIN: &[Layer] = &[(ETH, &[]), (IPV4, &[]), (UDP, &[(SRC, 5000), (DST, 53)])];

    #[test]
    fn every_layer_in_order() {
        let dns = Stack::new()
            .layer(ETH)
            .layer(IPV4)
            .layer(UDP)
            .with(DST, 53u16);
        assert!(passes(std::slice::from_ref(&dns), PLAIN));
        assert!(!passes(&[dns.clone().with(SRC, 1u16)], PLAIN));
        // Starts at the first layer: no skipping.
        assert!(!passes(&[Stack::new().layer(IPV4)], PLAIN));
        assert!(!passes(&[Stack::new().layer(ETH).layer(UDP)], PLAIN));
        // More may follow, unless it ends.
        assert!(passes(&[Stack::new().layer(ETH)], PLAIN));
        assert!(!passes(&[Stack::new().layer(ETH).end()], PLAIN));
        assert!(passes(&[dns.end()], PLAIN));
    }

    #[test]
    fn optional_and_repeated_layers() {
        let tagged = |tags: &'static [Layer]| -> Vec<Layer> {
            [&[(ETH, &[][..])][..], tags, &PLAIN[1..]].concat()
        };
        let stack = Stack::new()
            .layer(ETH)
            .maybe(VLAN)
            .with(ID, 100u16)
            .layer(IPV4);
        assert!(passes(std::slice::from_ref(&stack), &tagged(&[])));
        assert!(passes(
            std::slice::from_ref(&stack),
            &tagged(&[(VLAN, &[(ID, 100)])])
        ));
        assert!(!passes(
            std::slice::from_ref(&stack),
            &tagged(&[(VLAN, &[(ID, 200)])])
        ));
        assert!(!passes(
            &[stack],
            &tagged(&[(VLAN, &[(ID, 100)]), (VLAN, &[(ID, 100)])])
        ));

        let any_tags = Stack::new().layer(ETH).repeat(VLAN).layer(IPV4).layer(UDP);
        const ONE: &[Layer] = &[(VLAN, &[])];
        const THREE: &[Layer] = &[(VLAN, &[]), (VLAN, &[]), (VLAN, &[])];
        for tags in [&[][..], ONE, THREE] {
            assert!(passes(std::slice::from_ref(&any_tags), &tagged(tags)));
        }
        // Each repetition passes the tests.
        let low = Stack::new()
            .layer(ETH)
            .repeat(VLAN)
            .test(Test::Within(ID, 1..=10))
            .layer(IPV4);
        assert!(passes(
            std::slice::from_ref(&low),
            &tagged(&[(VLAN, &[(ID, 1)]), (VLAN, &[(ID, 10)])])
        ));
        assert!(!passes(
            &[low],
            &tagged(&[(VLAN, &[(ID, 1)]), (VLAN, &[(ID, 11)])])
        ));
    }

    #[test]
    fn alternatives() {
        let either = Stack::new().layer(ETH).layer([IPV4, IPV6]).layer(UDP);
        let v6: &[Layer] = &[(ETH, &[]), (IPV6, &[]), (UDP, &[])];
        assert!(passes(std::slice::from_ref(&either), PLAIN));
        assert!(passes(std::slice::from_ref(&either), v6));
        let only = Stack::new()
            .layer(ETH)
            .layer([Step::of(IPV6), Step::of(TCP)]);
        assert!(!passes(&[only], PLAIN));
        // Several stacks: any of them.
        let v4 = Stack::new().layer(ETH).layer(IPV4);
        let six = Stack::new().layer(ETH).layer(IPV6);
        assert!(passes(&[six.clone(), v4], PLAIN));
        assert!(!passes(&[six], PLAIN));
        assert!(!passes(&[], PLAIN), "no stack, no packet");
    }

    #[test]
    fn inner_and_outer_layers_differ() {
        let tunnel: &[Layer] = &[
            (ETH, &[]),
            (IPV4, &[]),
            (UDP, &[(SRC, 1), (DST, 4789)]),
            (VXLAN, &[]),
            (ETH, &[]),
            (IPV4, &[]),
            (UDP, &[(SRC, 5000), (DST, 53)]),
        ];
        let outer = Stack::new().layer(ETH).layer(IPV4).layer(UDP);
        let inner = outer
            .clone()
            .with(DST, 4789u16)
            .layer(VXLAN)
            .layer(ETH)
            .layer(IPV4)
            .layer(UDP);
        assert!(passes(&[inner.clone().with(DST, 53u16)], tunnel));
        assert!(!passes(&[inner.with(DST, 4789u16)], tunnel));
        assert!(!passes(&[outer.with(DST, 53u16)], tunnel));
    }

    #[test]
    fn tests_on_values() {
        let udp = || Stack::new().layer(ETH).layer(IPV4).layer(UDP);
        let port = |n: u16| Test::Any(vec![Test::Is(SRC, n.into()), Test::Is(DST, n.into())]);
        assert!(passes(&[udp().test(port(5000))], PLAIN));
        assert!(passes(&[udp().test(port(53))], PLAIN));
        assert!(!passes(&[udp().test(port(80))], PLAIN));
        assert!(passes(&[udp().with_any(DST, [53u16, 853])], PLAIN));
        assert!(!passes(&[udp().with_any(DST, [80u16, 443])], PLAIN));
        assert!(passes(&[udp().without(DST, 22u16)], PLAIN));
        assert!(!passes(&[udp().without(DST, 53u16)], PLAIN));
        assert!(passes(
            &[udp().test(Test::Within(SRC, 1024..=65535))],
            PLAIN
        ));
        // A field the layer lacks fails, even negated.
        let missing: &[Layer] = &[(ETH, &[]), (IPV4, &[]), (UDP, &[])];
        assert!(!passes(&[udp().without(DST, 22u16)], missing));
        assert!(!passes(
            &[udp().test(Test::Within(SRC, 0..=u64::MAX))],
            missing
        ));
    }

    #[test]
    fn decided_as_soon_as_possible() {
        let dns = Stack::new()
            .layer(ETH)
            .layer(IPV4)
            .layer(UDP)
            .with(DST, 53u16);
        assert_eq!(
            walk(std::slice::from_ref(&dns), PLAIN).0,
            [None, None, Some(true)]
        );
        let tcp = Stack::new().layer(ETH).layer(IPV4).layer(TCP);
        assert_eq!(
            walk(std::slice::from_ref(&tcp), PLAIN).0,
            [None, None, Some(false)]
        );
        let v6 = Stack::new().layer(ETH).layer(IPV6);
        assert_eq!(
            walk(std::slice::from_ref(&v6), PLAIN).0,
            [None, Some(false), Some(false)]
        );
        // One stack still open keeps it undecided; one done decides.
        assert_eq!(walk(&[v6, tcp.clone()], PLAIN).0, [None, None, Some(false)]);
        assert_eq!(
            walk(&[tcp, Stack::new().layer(ETH)], PLAIN).0,
            [Some(true); 3]
        );
        // A stack that ends only knows at the end.
        let ended = dns.end();
        assert_eq!(
            walk(std::slice::from_ref(&ended), PLAIN),
            (vec![None, None, None], true)
        );
        let longer = [PLAIN, &[(VXLAN, &[][..])]].concat();
        assert_eq!(
            walk(&[ended], &longer),
            (vec![None, None, None, Some(false)], false)
        );
        // Every packet matches an empty stack.
        assert_eq!(walk(&[Stack::new()], PLAIN).0, [Some(true); 3]);
    }

    #[test]
    fn names_its_fields_and_protocols() {
        let stack = Stack::new()
            .layer(ETH)
            .maybe(VLAN)
            .with(ID, 1u16)
            .layer(UDP)
            .test(Test::Any(vec![
                Test::Is(SRC, 1u16.into()),
                Test::Is(DST, 1u16.into()),
            ]));
        let fields: Vec<_> = stack.fields().collect();
        assert_eq!(
            fields,
            [(vec![VLAN], ID), (vec![UDP], SRC), (vec![UDP], DST)]
        );
        // With alternatives, the test is for the one that has the field.
        let either = Stack::new().layer([IPV4, UDP]).with(DST, 53u16);
        let read = |_: FieldId| Some(Value::Unsigned(53));
        let mut matching = Matching::default();
        for (protocol, passes) in [(UDP, true), (IPV4, false)] {
            matching.start(std::slice::from_ref(&either));
            matching.advance(std::slice::from_ref(&either), protocol, &read);
            assert_eq!(matching.finish(std::slice::from_ref(&either)), passes);
        }
        assert_eq!(stack.protocols().collect::<Vec<_>>(), [ETH, VLAN, UDP]);
    }
}
