//! Filters as graphs of layers: which protocols may follow which, with which values.

use std::ops::{Range, RangeInclusive};

use crate::{EventId, FieldId, ProtocolId, Value};

/// The layers that a packet must have, from the first one on, as a graph: each node is
/// one protocol, and leads to the nodes that may come after it.
///
/// A graph is built one layer after the other, and can branch: alternatives, such as IPv4
/// or IPv6, are separate nodes after the same one, and [`link`](NodeMut::link) joins them
/// again. Keep a node's [`id`](NodeMut::id) to go on from it [later](Self::at). A node
/// takes one layer, or [maybe](NodeMut::maybe) none; for more, such as stacked VLAN tags,
/// there are more nodes. No way may lead back to a node: that is a
/// [`BuildError::Cycle`](crate::BuildError::Cycle).
///
/// A packet matches when its layers go from a node that [starts](Self::start) the graph
/// to one that nothing follows; more layers may come after that, unless that node
/// [ends](NodeMut::end) there.
///
/// Each layer is taken by one node, for good: of the nodes that could take it, the one
/// added first, so alternatives are tried in the order they were added, and a way that
/// does not fit later layers is not tried again with another. An alternative after one
/// that always fits first, such as a second IPv4 node after the same one, is never taken.
///
/// Nodes after that of a connection, such as TCP, can be of the protocols in its streams,
/// such as TLS and HTTP/2, by protocol alone. A packet passes once it reaches one; then
/// each event in a stream is for the tap only while the protocols of its
/// [stack](crate::Notice::stack) can still go that way.
///
/// ```
/// use mola_core::{FieldId, Graph, ProtocolId, decode, fields};
/// # const ETHERNET: ProtocolId = ProtocolId::new("ethernet");
/// # const VLAN: ProtocolId = ProtocolId::new("vlan");
/// # const IPV4: ProtocolId = ProtocolId::new("ipv4");
/// # const IPV6: ProtocolId = ProtocolId::new("ipv6");
/// # const UDP: ProtocolId = ProtocolId::new("udp");
/// # fields! {
/// #     const FIELDS;
/// #     const DST_PORT = FieldId::new(UDP, "dst_port", decode::unsigned).at(2..4);
/// # }
/// let mut graph = Graph::new();
/// let vlan = graph.start(ETHERNET).maybe(VLAN).id();
/// let dns = graph.at(vlan).then(IPV4).label("ip4").then(UDP).with(DST_PORT, 53u16).id();
/// graph.at(vlan).then(IPV6).label("ip6").link(dns);
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct Graph {
    nodes: Vec<Node>,
    /// What each node leads to, and the nodes that start the graph.
    children: Vec<u64>,
    roots: u64,
    /// Worked out as the graph grows: where it can be before the first layer, after each
    /// node, and whether that is the end.
    start: u64,
    after: Vec<u64>,
    /// The nodes that have a label.
    labelled: u64,
    /// The nodes of stream protocols, once the engine said which those are. Reaching one
    /// is as good as done for a packet; the rest is up to the events in its streams.
    streamed: u64,
}

/// One node of a graph: a protocol, what its layer must hold, and how often it may come.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Node {
    protocol: ProtocolId,
    tests: Vec<Test>,
    count: Count,
    label: Option<&'static str>,
    end: bool,
    /// Whether its layer adds to the connections and flows above it, if it says.
    adds: Option<bool>,
    /// For a stream protocol, the opening events whose openings it follows.
    follows: Option<&'static [EventId]>,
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

/// A node of a [`Graph`], to go on from it [later](Graph::at).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NodeId(u8);

/// The node of a [`Graph`] just added, or [gone back to](Graph::at): what follows it is
/// added after it, and tests and names are for it.
#[derive(Debug)]
pub struct NodeMut<'g> {
    graph: &'g mut Graph,
    id: NodeId,
}

impl NodeId {
    pub(crate) fn bit(self) -> u64 {
        1 << self.0
    }

    pub(crate) fn index(self) -> u8 {
        self.0
    }
}

/// How many layers a node takes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Count {
    One,
    Maybe,
}

/// Reached the end of a path through the graph: more layers may follow.
const DONE: u64 = 1 << 62;
/// The same, at a node that ends there: no more layers may follow.
const DONE_ENDED: u64 = 1 << 63;

impl Default for Graph {
    fn default() -> Self {
        Self::new()
    }
}

impl Graph {
    /// The most nodes a graph can have.
    pub const MAX_NODES: usize = 62;

    /// A graph with no nodes yet, which every packet matches.
    pub fn new() -> Self {
        Self {
            nodes: Vec::new(),
            children: Vec::new(),
            roots: 0,
            start: DONE,
            after: Vec::new(),
            labelled: 0,
            streamed: 0,
        }
    }

    /// A graph made by `build`, for a filter written in one place:
    ///
    /// ```
    /// # use mola_core::{Graph, ProtocolId};
    /// # const ETHERNET: ProtocolId = ProtocolId::new("ethernet");
    /// # const ARP: ProtocolId = ProtocolId::new("arp");
    /// let arp = Graph::build(|graph| {
    ///     graph.start(ETHERNET).then(ARP);
    /// });
    /// ```
    pub fn build(build: impl FnOnce(&mut Self)) -> Self {
        let mut graph = Self::new();
        build(&mut graph);
        graph
    }

    /// Whether it has no nodes, and so every packet matches.
    pub(crate) fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// A node for the first layer. There can be several, as alternatives.
    ///
    /// # Panics
    ///
    /// If the graph would have too many nodes.
    pub fn start(&mut self, protocol: ProtocolId) -> NodeMut<'_> {
        let id = self.add(None, protocol, Count::One);
        NodeMut { graph: self, id }
    }

    /// The same, for a first layer that may not be there.
    pub fn start_maybe(&mut self, protocol: ProtocolId) -> NodeMut<'_> {
        let id = self.add(None, protocol, Count::Maybe);
        NodeMut { graph: self, id }
    }

    /// Goes back to a node, to add another one after it or to link it.
    ///
    /// # Panics
    ///
    /// If the node is of another graph.
    pub fn at(&mut self, id: NodeId) -> NodeMut<'_> {
        assert!(usize::from(id.0) < self.nodes.len(), "a node of this graph");
        NodeMut { graph: self, id }
    }

    /// Adds a node after `parent`, or at the start.
    pub(crate) fn add(
        &mut self,
        parent: Option<NodeId>,
        protocol: ProtocolId,
        count: Count,
    ) -> NodeId {
        assert!(self.nodes.len() < Self::MAX_NODES, "too many nodes");
        let id = NodeId(self.nodes.len() as u8);
        self.nodes.push(Node {
            protocol,
            tests: Vec::new(),
            count,
            label: None,
            end: false,
            adds: None,
            follows: None,
        });
        self.children.push(0);
        match parent {
            Some(parent) => self.children[usize::from(parent.0)] |= id.bit(),
            None => self.roots |= id.bit(),
        }
        self.work_out();
        id
    }

    /// Lets `to` also come after `from`.
    pub(crate) fn link_to(&mut self, from: NodeId, to: NodeId) {
        assert!(usize::from(to.0) < self.nodes.len(), "a node of this graph");
        self.children[usize::from(from.0)] |= to.bit();
        self.work_out();
    }

    /// Changes a node, then works out the graph again.
    fn change(&mut self, id: NodeId, change: impl FnOnce(&mut Node)) {
        change(&mut self.nodes[usize::from(id.0)]);
        self.work_out();
    }

    /// Where the graph can be before the first layer and after each node.
    fn work_out(&mut self) {
        let nodes = self.nodes.iter().enumerate();
        self.labelled = nodes.fold(0, |set, (at, node)| match node.label {
            Some(_) => set | 1 << at,
            None => set,
        });
        self.start = self.next(self.roots, false);
        self.after = (0..self.nodes.len())
            .map(|at| self.next(self.children[at], self.nodes[at].end))
            .collect();
    }

    /// The nodes that may take no layer.
    fn optional(&self) -> u64 {
        let nodes = self.nodes.iter().enumerate();
        nodes.fold(0, |set, (at, node)| match node.count {
            Count::One => set,
            Count::Maybe => set | 1 << at,
        })
    }

    /// The nodes that can take the next layer when it can be any of `nodes`, with those
    /// past nodes that may take none, and whether that can be the end: with none, it is,
    /// and no more layers may follow if `ends`; past an optional node that nothing
    /// follows, it is too, and more may follow unless that one ends.
    fn next(&self, nodes: u64, ends: bool) -> u64 {
        let optional = self.optional();
        let mut reach = nodes;
        loop {
            let more = bits(reach & optional).fold(reach, |more, at| more | self.children[at]);
            if more == reach {
                break;
            }
            reach = more;
        }
        let (mut done, mut ended) = (nodes == 0 && !ends, nodes == 0 && ends);
        let leaves = bits(reach & optional).filter(|at| self.children[*at] == 0);
        for at in leaves {
            match self.nodes[at].end {
                true => ended = true,
                false => done = true,
            }
        }
        reach
            | match (done, ended) {
                (true, _) => DONE,
                (false, true) => DONE_ENDED,
                (false, false) => 0,
            }
    }

    /// Every field that the graph tests, with the protocol of its node.
    pub(crate) fn fields(&self) -> impl Iterator<Item = (ProtocolId, FieldId)> + '_ {
        self.nodes.iter().flat_map(|node| {
            let fields = node.tests.iter().flat_map(Test::fields);
            fields.map(move |field| (node.protocol, field))
        })
    }

    /// The protocol of a node that can come again after itself, if there is one.
    pub(crate) fn cycle(&self) -> Option<ProtocolId> {
        let comes_back = |at: usize| {
            let mut reach = self.children[at];
            loop {
                let more = bits(reach).fold(reach, |more, next| more | self.children[next]);
                if more == reach {
                    return reach & 1 << at != 0;
                }
                reach = more;
            }
        };
        let mut nodes = self.nodes.iter().enumerate();
        let back = nodes.find(|(at, _)| comes_back(*at));
        back.map(|(_, node)| node.protocol)
    }

    /// Whether each label names one node.
    /// A node that an earlier alternative hides, at some point of the graph: one of the
    /// same protocol whose tests are among its own, so that it takes every layer the
    /// node would, and after which not all can follow that could after the node. A
    /// `maybe` node followed by one of its protocol hides it so; two `maybe` nodes of
    /// one protocol in a row do not.
    pub(crate) fn hidden(&self) -> Option<ProtocolId> {
        let points = std::iter::once(self.start).chain(self.after.iter().copied());
        for point in points {
            let nodes = point & !(DONE | DONE_ENDED);
            for at in bits(nodes) {
                let node = &self.nodes[at];
                let hides = |earlier: usize| {
                    let follows = self.after[earlier] & self.after[at] == self.after[at];
                    let earlier = &self.nodes[earlier];
                    earlier.protocol == node.protocol
                        && earlier.tests.iter().all(|test| node.tests.contains(test))
                        && !follows
                };
                if bits(nodes & ((1 << at) - 1)).any(hides) {
                    return Some(node.protocol);
                }
            }
        }
        None
    }

    pub(crate) fn check_labels(&self) -> Result<(), crate::BuildError> {
        for (at, node) in self.nodes.iter().enumerate() {
            let Some(label) = node.label else {
                continue;
            };
            if self.nodes[..at]
                .iter()
                .any(|other| other.label == Some(label))
            {
                return Err(crate::BuildError::SameLabel(label));
            }
        }
        Ok(())
    }

    /// Every label that the graph has.
    pub(crate) fn labels(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.nodes.iter().filter_map(|node| node.label)
    }

    /// The protocols of the nodes that can come right after this one.
    pub(crate) fn protocols_after(&self, node: u8) -> impl Iterator<Item = ProtocolId> + '_ {
        let after = self.after.get(usize::from(node)).copied().unwrap_or(0);
        let protocols = bits(after & !(DONE | DONE_ENDED)).map(|at| self.nodes[at].protocol);
        protocols.filter(|protocol| *protocol != crate::RAW)
    }

    /// The protocols of the nodes that can come after a [`Raw`](crate::Raw) node after this
    /// one.
    pub(crate) fn protocols_after_raw(&self, node: u8) -> Vec<ProtocolId> {
        let after = self.after.get(usize::from(node)).copied().unwrap_or(0);
        let raw =
            bits(after & !(DONE | DONE_ENDED)).filter(|at| self.nodes[*at].protocol == crate::RAW);
        raw.flat_map(|at| self.protocols_after(at as u8)).collect()
    }

    /// Each node, and its protocol.
    pub(crate) fn nodes(&self) -> impl Iterator<Item = (u8, ProtocolId)> + '_ {
        (0u8..).zip(self.nodes.iter().map(|node| node.protocol))
    }

    /// The opening events whose openings a node follows.
    pub(crate) fn follows_of(&self, node: u8) -> &'static [EventId] {
        let node = self.nodes.get(usize::from(node));
        node.and_then(|node| node.follows).unwrap_or(&[])
    }

    /// Has a node follow the openings of these events.
    pub(crate) fn set_follows(&mut self, node: NodeId, follows: &'static [EventId]) {
        self.nodes[usize::from(node.0)].follows = Some(follows);
    }

    /// Has the nodes that did not say follow what `default` says for their protocol.
    pub(crate) fn follow_by_default(
        &mut self,
        default: impl Fn(ProtocolId) -> Option<&'static [EventId]>,
    ) {
        for node in &mut self.nodes {
            if node.follows.is_none() {
                node.follows = default(node.protocol);
            }
        }
    }

    /// The opening events whose openings nodes that others come after follow.
    pub(crate) fn openers(&self) -> impl Iterator<Item = EventId> + '_ {
        let nodes = self.after.iter().zip(&self.nodes);
        let going_on = nodes.filter(|(after, _)| **after & !(DONE | DONE_ENDED) != 0);
        going_on.flat_map(|(_, node)| node.follows.unwrap_or(&[]).iter().copied())
    }

    /// The protocol of a node.
    /// Whether a node says if its layer adds to connections, and what.
    pub(crate) fn adds_of(&self, node: u8) -> Option<bool> {
        self.nodes.get(usize::from(node))?.adds
    }

    /// The nodes that say whether their layers add to connections: their protocols, and
    /// what they say.
    pub(crate) fn overrides(&self) -> impl Iterator<Item = (ProtocolId, bool)> + '_ {
        let nodes = self.nodes.iter();
        nodes.filter_map(|node| Some((node.protocol, node.adds?)))
    }

    pub(crate) fn protocol_of(&self, node: u8) -> Option<ProtocolId> {
        self.nodes.get(usize::from(node)).map(|node| node.protocol)
    }

    /// The first node of this protocol, if any.
    pub(crate) fn first_of(&self, protocol: ProtocolId) -> Option<u8> {
        let at = self
            .nodes
            .iter()
            .position(|node| node.protocol == protocol)?;
        Some(at as u8)
    }

    /// The node that takes the last of these protocols inside a stream, from `positions`
    /// at the layer of its connection, if the graph goes that way.
    pub(crate) fn node_in_streams(
        &self,
        mut positions: u64,
        protocols: impl Iterator<Item = ProtocolId>,
    ) -> Option<u8> {
        let mut node = None;
        for protocol in protocols {
            let took;
            (positions, took) = self.advance(positions, protocol, &|_| None);
            if took == 0 {
                return None;
            }
            node = Some(took.trailing_zeros() as u8);
        }
        node
    }

    /// Every protocol that the graph names.
    pub(crate) fn protocols(&self) -> impl Iterator<Item = ProtocolId> + '_ {
        self.nodes.iter().map(|node| node.protocol)
    }

    /// Where the graph can be after this layer, and the node that took it: of those that
    /// could, the one added first, for good. Nodes are added in the order of the
    /// alternatives, so the first alternative that fits takes the layer.
    fn advance<'v>(
        &self,
        positions: u64,
        protocol: ProtocolId,
        read: &dyn Fn(FieldId) -> Option<Value<'v>>,
    ) -> (u64, u64) {
        // Only fields of the layer's own protocol are there.
        let own = |id: FieldId| id.is_of(protocol).then(|| read(id)).flatten();
        let positions = self.through_raw(positions);
        // Done, and more layers may follow: it stays done.
        let done = positions & DONE;
        let taker = bits(positions & !(DONE | DONE_ENDED)).find(|at| {
            let node = &self.nodes[*at];
            node.protocol == protocol && node.tests.iter().all(|t| t.holds(&own))
        });
        match taker {
            Some(at) => (done | self.after[at], 1 << at),
            None => (done, 0),
        }
    }

    /// Whether any node has a label.
    pub(crate) fn has_labels(&self) -> bool {
        self.labelled != 0
    }

    /// Notes which nodes are of stream protocols.
    pub(crate) fn mark_streams(&mut self, is_stream: impl Fn(ProtocolId) -> bool) {
        let nodes = self.nodes.iter().enumerate();
        self.streamed = nodes.fold(0, |set, (at, node)| match is_stream(node.protocol) {
            true => set | 1 << at,
            false => set,
        });
    }

    /// Whether any node is of a stream protocol.
    pub(crate) fn has_streams(&self) -> bool {
        self.streamed != 0
    }

    /// Where the graph can be after a layer of this protocol, whatever its fields: a
    /// guess at where a connection's streams start when the packet is not known.
    pub(crate) fn after_any(&self, protocol: ProtocolId) -> u64 {
        let nodes = self.nodes.iter().enumerate();
        let of = nodes.filter(|(_, node)| node.protocol == protocol);
        of.fold(0, |positions, (at, _)| positions | self.after[at])
    }

    /// Which of these protocols inside a stream, from `positions` at the layer of its
    /// connection, a node with this label takes, counted from 0.
    pub(crate) fn label_entry(
        &self,
        mut positions: u64,
        protocols: impl Iterator<Item = ProtocolId>,
        label: &str,
    ) -> Option<usize> {
        for (at, protocol) in protocols.enumerate() {
            let nodes = bits(positions & !(DONE | DONE_ENDED)).map(|at| &self.nodes[at]);
            if nodes
                .into_iter()
                .any(|node| node.protocol == protocol && node.label == Some(label))
            {
                return Some(at);
            }
            positions = self.advance(positions, protocol, &|_| None).0;
            if positions == 0 {
                return None;
            }
        }
        None
    }

    /// Whether a stream with these protocols inside, from `positions` at the layer of its
    /// connection, can still lead to a match.
    pub(crate) fn follows(
        &self,
        mut positions: u64,
        protocols: impl Iterator<Item = ProtocolId>,
    ) -> bool {
        for protocol in protocols {
            if positions == 0 {
                return false;
            }
            positions = self.advance(positions, protocol, &|_| None).0;
        }
        positions != 0
    }

    /// The same positions, and those after any [`Raw`](crate::Raw) node among them: a raw
    /// stream takes no layer, what comes after it takes the stream's.
    fn through_raw(&self, mut positions: u64) -> u64 {
        for at in bits(positions & !(DONE | DONE_ENDED)) {
            if self.nodes[at].protocol == crate::RAW {
                positions |= self.after[at];
            }
        }
        positions
    }

    /// Whether a layer of this protocol can come next.
    fn takes(&self, positions: u64, protocol: ProtocolId) -> bool {
        let positions = self.through_raw(positions);
        positions & DONE != 0
            || bits(positions & !(DONE | DONE_ENDED)).any(|at| self.nodes[at].protocol == protocol)
    }
}

impl NodeMut<'_> {
    /// Exactly one layer of this protocol, after this one.
    ///
    /// # Panics
    ///
    /// If the graph would have too many nodes.
    pub fn then(self, protocol: ProtocolId) -> Self {
        self.add(protocol, Count::One)
    }

    /// One such layer, or none.
    pub fn maybe(self, protocol: ProtocolId) -> Self {
        self.add(protocol, Count::Maybe)
    }

    fn add(self, protocol: ProtocolId, count: Count) -> Self {
        let id = self.graph.add(Some(self.id), protocol, count);
        Self { id, ..self }
    }

    /// Lets a node that is already there also come after this one, such as UDP after
    /// IPv6 as well as after IPv4.
    ///
    /// # Panics
    ///
    /// If the node is of another graph.
    pub fn link(self, to: NodeId) -> Self {
        self.graph.link_to(self.id, to);
        self
    }

    /// This layer must have this value.
    pub fn with(self, field: FieldId, value: impl Into<Value<'static>>) -> Self {
        self.test(Test::Is(field, value.into()))
    }

    /// This layer must have one of these values.
    pub fn with_any<V: Into<Value<'static>>>(
        self,
        field: FieldId,
        values: impl IntoIterator<Item = V>,
    ) -> Self {
        let values = values.into_iter().map(Into::into).collect();
        self.test(Test::OneOf(field, values))
    }

    /// This layer must have the field, but not this value.
    pub fn without(self, field: FieldId, value: impl Into<Value<'static>>) -> Self {
        self.test(Test::Not(field, value.into()))
    }

    /// This layer must pass this test.
    pub fn test(self, test: Test) -> Self {
        self.graph.change(self.id, |node| node.tests.push(test));
        self
    }

    /// Names this node, so that callbacks can tell which layer matched it. Each label is
    /// of one node of the graph, such as `outer4` and `outer6` for the IPv4 and IPv6
    /// nodes of a tunnel; see [`BuildError::SameLabel`](crate::BuildError::SameLabel).
    ///
    /// If a layer could have matched more than one node, such as a single VLAN tag
    /// before two [optional](Self::maybe) VLAN nodes, the node added first takes it. For
    /// another choice, give each case its own branch.
    pub fn label(self, label: &'static str) -> Self {
        self.graph.change(self.id, |node| node.label = Some(label));
        self
    }

    /// Whether this node's layer tells apart the connections and flows above it, by its
    /// endpoints and identity, rather than as its protocol
    /// [says](crate::PacketDissector::adds_connection): `false` for the outer IP of a
    /// tunnel whose two directions take different paths, `true` for MAC addresses that
    /// matter. A layer that does not add is still part of a flow's key, as a protocol
    /// without keys would be.
    ///
    /// In a tap's graph, a node that says otherwise than its protocol gives the tap
    /// connections of its own, told apart its way.
    pub fn adds_connection(self, adds: bool) -> Self {
        self.graph.change(self.id, |node| node.adds = Some(adds));
        self
    }

    /// No more layers may follow this one, if nothing follows it in the graph.
    pub fn end(self) -> Self {
        self.graph.change(self.id, |node| node.end = true);
        self
    }

    /// This node, to go on from it later.
    pub fn id(&self) -> NodeId {
        self.id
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

/// The positions of the bits that are set.
fn bits(mut set: u64) -> impl Iterator<Item = usize> {
    std::iter::from_fn(move || {
        let at = set.trailing_zeros();
        (set != 0).then(|| {
            set &= set - 1;
            at as usize
        })
    })
}

/// A layer on the path that a graph took: once for the layer, then once for each label
/// that it has there.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct OnPath {
    /// Which graph.
    pub index: usize,
    /// What the caller calls the layer.
    pub tag: usize,
    /// Whether the layer adds to flows, if its node says.
    pub adds: Option<bool>,
    pub label: Option<&'static str>,
}

/// How far each graph of a filter got in one packet.
#[derive(Debug, Clone, Default)]
pub(crate) struct Matching {
    positions: Vec<u64>,
    /// With labels or stream nodes: for each layer so far, the nodes of each graph that
    /// took it, where each graph was after it, and what the caller calls that layer.
    trail: Vec<u64>,
    held: Vec<u64>,
    tags: Vec<usize>,
}

impl Matching {
    /// Before the first layer.
    pub(crate) fn start(&mut self, graphs: &[Graph]) {
        self.positions.clear();
        self.positions
            .extend(graphs.iter().map(|graph| graph.start));
        self.trail.clear();
        self.held.clear();
        self.tags.clear();
    }

    /// Takes one more layer into account. With a `tag`, notes which nodes took it, to
    /// tell later which layer has which label.
    pub(crate) fn advance<'v>(
        &mut self,
        graphs: &[Graph],
        protocol: ProtocolId,
        read: &dyn Fn(FieldId) -> Option<Value<'v>>,
        tag: Option<usize>,
    ) {
        for (positions, graph) in self.positions.iter_mut().zip(graphs) {
            let mut took = 0;
            if *positions != 0 {
                (*positions, took) = graph.advance(*positions, protocol, read);
            }
            if tag.is_some() {
                self.trail.push(took);
                self.held.push(*positions);
            }
        }
        self.tags.extend(tag);
    }

    /// The node of graph `graph` that took the layer with this tag, if one did.
    pub(crate) fn taken(&self, graph: usize, tag: usize) -> Option<u8> {
        let count = self.positions.len();
        let at = self.tags.binary_search(&tag).ok()?;
        let took = *self.trail.get(at * count + graph)?;
        (took != 0).then(|| took.trailing_zeros() as u8)
    }

    /// Where each graph was after the layer with this tag, if that was noted.
    pub(crate) fn after_tag(&self, tag: usize) -> Option<&[u64]> {
        let count = self.positions.len();
        let at = self.tags.binary_search(&tag).ok()?;
        Some(&self.held[at * count..(at + 1) * count])
    }

    /// The path that each graph in `range` with labels took, if it matched, innermost
    /// layer first. Only the path counts: a node that took a layer on a way that went
    /// nowhere does not. A path ends as late as it can, so that it names as many layers as
    /// it can. Each layer was taken by one node, the first added that fit.
    ///
    /// Graphs without labels are left out, but with `unlabelled`.
    pub(crate) fn path_in(
        &self,
        graphs: &[Graph],
        range: Range<usize>,
        unlabelled: bool,
        mut found: impl FnMut(OnPath),
    ) {
        let (count, layers) = (graphs.len(), self.tags.len());
        for (index, graph) in graphs.iter().enumerate().take(range.end).skip(range.start) {
            if graph.labelled == 0 && !unlabelled {
                continue;
            }
            let took = |layer: usize| self.trail[layer * count + index];
            let after = |layer: usize, wanted: u64| {
                bits(took(layer)).fold(0, |on, at| match graph.after[at] & wanted {
                    0 => on,
                    _ => on | 1 << at,
                })
            };
            // The last layer that a path can end at; an end that lets nothing follow,
            // only at the last one.
            let end = (0..layers).rev().find_map(|layer| {
                let ends = graph.streamed
                    | if layer + 1 == layers {
                        DONE | DONE_ENDED
                    } else {
                        DONE
                    };
                let on = after(layer, ends);
                (on != 0).then_some((layer, on))
            });
            let Some((end, on)) = end else {
                continue;
            };
            // One way, if more fit: at each layer from the last one back, the node added
            // first among those that could have taken it.
            let first = |on: u64| on & on.wrapping_neg();
            let mut on = first(on);
            for layer in (0..=end).rev() {
                if layer < end {
                    on = first(after(layer, on));
                }
                let adds = bits(on).find_map(|at| graph.nodes[at].adds);
                let (tag, label) = (self.tags[layer], None);
                found(OnPath {
                    index,
                    tag,
                    adds,
                    label,
                });
                for at in bits(on & graph.labelled) {
                    let label = graph.nodes[at].label;
                    found(OnPath {
                        index,
                        tag,
                        adds,
                        label,
                    });
                }
            }
        }
    }

    /// Whether any graph can take a layer of this protocol next.
    pub(crate) fn could_take(&self, graphs: &[Graph], protocol: ProtocolId) -> bool {
        self.could_take_in(graphs, 0..graphs.len(), protocol)
    }

    /// The same, for the graphs in `range` alone.
    pub(crate) fn could_take_in(
        &self,
        graphs: &[Graph],
        range: Range<usize>,
        protocol: ProtocolId,
    ) -> bool {
        let mut each = self.positions[range.clone()].iter().zip(&graphs[range]);
        each.any(|(positions, graph)| graph.takes(*positions, protocol))
    }

    /// The answer, if more layers cannot change it.
    pub(crate) fn decided(&self, graphs: &[Graph]) -> Option<bool> {
        self.decided_in(graphs, 0..graphs.len())
    }

    /// The same, for the graphs in `range` alone.
    pub(crate) fn decided_in(&self, graphs: &[Graph], range: Range<usize>) -> Option<bool> {
        let mut open = false;
        for (positions, graph) in self.positions[range.clone()].iter().zip(&graphs[range]) {
            if positions & (DONE | graph.streamed) != 0 {
                return Some(true);
            }
            open |= *positions != 0;
        }
        (!open).then_some(false)
    }

    /// The answer when no more layers come.
    pub(crate) fn finish(&self, graphs: &[Graph]) -> bool {
        self.finish_in(graphs, 0..graphs.len())
    }

    /// The same, for the graphs in `range` alone.
    pub(crate) fn finish_in(&self, graphs: &[Graph], range: Range<usize>) -> bool {
        let mut each = self.positions[range.clone()].iter().zip(&graphs[range]);
        each.any(|(positions, graph)| positions & (DONE | DONE_ENDED | graph.streamed) != 0)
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
    const DNS: ProtocolId = ProtocolId::new("dns");
    const ID: FieldId = field!(FieldId::new(VLAN, "id", decode::unsigned));
    const SRC: FieldId = field!(FieldId::new(UDP, "src", decode::unsigned));
    const DST: FieldId = field!(FieldId::new(UDP, "dst", decode::unsigned));

    /// A layer for the tests: its protocol and its field values.
    type Layer = (ProtocolId, &'static [(FieldId, u64)]);

    /// What each layer leaves undecided, then the answer at the end.
    fn walk(graphs: &[Graph], layers: &[Layer]) -> (Vec<Option<bool>>, bool) {
        let mut matching = Matching::default();
        matching.start(graphs);
        let mut decisions = Vec::new();
        for (protocol, values) in layers {
            let read = |id: FieldId| {
                let value = values.iter().find(|(f, _)| *f == id);
                value.map(|(_, v)| Value::Unsigned(*v))
            };
            matching.advance(graphs, *protocol, &read, None);
            decisions.push(matching.decided(graphs));
        }
        (decisions, matching.finish(graphs))
    }

    fn passes(graph: &Graph, layers: &[Layer]) -> bool {
        walk(std::slice::from_ref(graph), layers).1
    }

    /// Whether layers of these protocols, with no fields, match.
    fn matches(graph: &Graph, protocols: &[ProtocolId]) -> bool {
        let layers: Vec<Layer> = protocols.iter().map(|p| (*p, &[][..])).collect();
        passes(graph, &layers)
    }

    fn graph(build: impl FnOnce(&mut Graph)) -> Graph {
        Graph::build(build)
    }

    const PLAIN: &[Layer] = &[(ETH, &[]), (IPV4, &[]), (UDP, &[(SRC, 5000), (DST, 53)])];

    #[test]
    fn every_layer_in_order() {
        let dns = graph(|g| {
            g.start(ETH).then(IPV4).then(UDP).with(DST, 53u16);
        });
        assert!(passes(&dns, PLAIN));
        let mut other = dns.clone();
        other.at(NodeId(2)).with(SRC, 1u16);
        assert!(!passes(&other, PLAIN));
        // Starts at the first layer: no skipping.
        assert!(!passes(
            &graph(|g| {
                g.start(IPV4);
            }),
            PLAIN
        ));
        assert!(!passes(
            &graph(|g| {
                g.start(ETH).then(UDP);
            }),
            PLAIN
        ));
        // More may follow, unless it ends.
        assert!(passes(
            &graph(|g| {
                g.start(ETH);
            }),
            PLAIN
        ));
        assert!(!passes(
            &graph(|g| {
                g.start(ETH).end();
            }),
            PLAIN
        ));
        let mut ended = dns;
        ended.at(NodeId(2)).end();
        assert!(passes(&ended, PLAIN));
    }

    /// IPv4 or IPv6, possibly tagged, then UDP to port 53 or any TCP.
    fn branching() -> Graph {
        graph(|g| {
            let vlan = g.start(ETH).maybe(VLAN).id();
            let v4 = g.at(vlan).then(IPV4).label("ip4").id();
            let udp = g.at(v4).then(UDP).with(DST, 53u16).id();
            let tcp = g.at(v4).then(TCP).id();
            g.at(vlan).then(IPV6).label("ip6").link(udp).link(tcp);
        })
    }

    #[test]
    fn branches_and_joins() {
        let graph = branching();
        assert!(passes(&graph, PLAIN));
        let v6: &[Layer] = &[(ETH, &[]), (VLAN, &[]), (IPV6, &[]), (UDP, &[(DST, 53)])];
        assert!(passes(&graph, v6));
        assert!(matches(&graph, &[ETH, IPV6, TCP]));
        assert!(!matches(&graph, &[ETH, IPV6]));
        assert!(!matches(&graph, &[ETH, VLAN, VLAN, IPV4, TCP]));
        assert!(!matches(&graph, &[ETH, UDP]));
        let other_port: &[Layer] = &[(ETH, &[]), (IPV6, &[]), (UDP, &[(DST, 80)])];
        assert_eq!(
            walk(std::slice::from_ref(&graph), other_port).0.last(),
            Some(&Some(false))
        );
        // Known as soon as the last layer of a path is there.
        let dns = [PLAIN, &[(DNS, &[][..])]].concat();
        assert_eq!(walk(&[graph], &dns).0[2..], [Some(true); 2]);
        // Several graphs: any of them.
        let v4 = graph_of(&[ETH, IPV4]);
        let six = graph_of(&[ETH, IPV6]);
        assert!(walk(&[six.clone(), v4], PLAIN).1);
        assert!(!walk(&[six], PLAIN).1);
        assert!(!walk(&[], PLAIN).1, "no graph, no packet");
    }

    fn graph_of(protocols: &[ProtocolId]) -> Graph {
        graph(|g| {
            let mut node = g.start(protocols[0]).id();
            for protocol in &protocols[1..] {
                node = g.at(node).then(*protocol).id();
            }
        })
    }

    #[test]
    fn labels_and_ids() {
        let graph = branching();
        let labels: Vec<_> = graph.nodes.iter().map(|node| node.label).collect();
        let (v4, v6) = (Some("ip4"), Some("ip6"));
        assert_eq!(labels, [None, None, v4, None, None, v6]);
        assert_eq!(graph_of(&[ETH, IPV4]).nodes.len(), 2);
        assert_eq!(graph.check_labels(), Ok(()));
    }

    #[test]
    fn a_label_names_one_layer() {
        let same = graph(|g| {
            let eth = g.start(ETH).id();
            g.at(eth).then(IPV4).label("ip");
            g.at(eth).then(IPV6).label("ip");
        });
        let error = crate::BuildError::SameLabel("ip");
        assert_eq!(same.check_labels(), Err(error));
    }

    #[test]
    fn optional_layers() {
        let tagged = |tags: &'static [Layer]| -> Vec<Layer> {
            [&[(ETH, &[][..])][..], tags, &PLAIN[1..]].concat()
        };
        let one_tag = graph(|g| {
            g.start(ETH).maybe(VLAN).with(ID, 100u16).then(IPV4);
        });
        assert!(passes(&one_tag, &tagged(&[])));
        assert!(passes(&one_tag, &tagged(&[(VLAN, &[(ID, 100)])])));
        assert!(!passes(&one_tag, &tagged(&[(VLAN, &[(ID, 200)])])));
        const TWO: &[Layer] = &[(VLAN, &[(ID, 100)]), (VLAN, &[(ID, 100)])];
        assert!(!passes(&one_tag, &tagged(TWO)));
        // Each node its own tests.
        let low = graph(|g| {
            let first = g.start(ETH).maybe(VLAN).test(Test::Within(ID, 1..=10));
            first.maybe(VLAN).test(Test::Within(ID, 1..=5)).then(IPV4);
        });
        assert!(passes(&low, &tagged(&[])));
        const FITS: &[Layer] = &[(VLAN, &[(ID, 10)]), (VLAN, &[(ID, 5)])];
        const TOO_HIGH: &[Layer] = &[(VLAN, &[(ID, 10)]), (VLAN, &[(ID, 6)])];
        assert!(passes(&low, &tagged(FITS)));
        assert!(!passes(&low, &tagged(TOO_HIGH)));
        // A first layer that may be missing.
        let maybe_tagged = graph(|g| {
            g.start_maybe(VLAN).maybe(VLAN).then(IPV4);
        });
        assert!(matches(&maybe_tagged, &[IPV4]));
        assert!(matches(&maybe_tagged, &[VLAN, VLAN, IPV4]));
        assert!(!matches(&maybe_tagged, &[VLAN, VLAN, VLAN, IPV4]));
        assert!(!matches(&maybe_tagged, &[VLAN, VLAN, UDP]));
        // A last layer that may be missing: done before it.
        let last = graph(|g| {
            g.start(ETH).maybe(VLAN);
        });
        assert!(matches(&last, &[ETH]));
        assert!(matches(&last, &[ETH, IPV4]));
        assert!(!matches(&last, &[IPV4]));
    }

    #[test]
    fn optional_nodes_end_where_the_last_one_ends() {
        let ended = graph(|g| {
            g.start(ETH).maybe(VLAN).maybe(VLAN).end();
        });
        for protocols in [&[ETH][..], &[ETH, VLAN], &[ETH, VLAN, VLAN]] {
            assert!(matches(&ended, protocols), "{protocols:?}");
        }
        // Skipping the first optional node does not end the path there.
        assert!(!matches(&ended, &[ETH, IPV4]));
        assert!(!matches(&ended, &[ETH, VLAN, IPV4]));
        let open = graph(|g| {
            g.start(ETH).maybe(VLAN).maybe(VLAN);
        });
        assert!(matches(&open, &[ETH, VLAN, IPV4]));
    }

    #[test]
    fn ends() {
        let ended = graph(|g| {
            g.start(ETH).then(IPV4).end();
        });
        assert!(matches(&ended, &[ETH, IPV4]));
        assert!(!matches(&ended, &[ETH, IPV4, UDP]));
        let maybe = graph(|g| {
            g.start(ETH).maybe(VLAN).end();
        });
        assert!(matches(&maybe, &[ETH]));
        assert!(matches(&maybe, &[ETH, VLAN]));
        assert!(!matches(&maybe, &[ETH, IPV4]));
        // One branch that ends and one that does not: more may follow the other.
        let either = graph(|g| {
            let eth = g.start(ETH).id();
            g.at(eth).then(IPV4).end();
            g.at(eth).then(IPV6);
        });
        assert!(!matches(&either, &[ETH, IPV4, UDP]));
        assert!(matches(&either, &[ETH, IPV6, UDP]));
        assert!(
            matches(&Graph::new(), &[ETH]),
            "an empty graph takes everything"
        );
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
        let inside = |port: u16| {
            graph(|g| {
                let outer = g.start(ETH).then(IPV4).then(UDP).with(DST, 4789u16);
                outer
                    .then(VXLAN)
                    .then(ETH)
                    .then(IPV4)
                    .then(UDP)
                    .with(DST, port);
            })
        };
        assert!(passes(&inside(53), tunnel));
        assert!(!passes(&inside(4789), tunnel));
        let outside = graph(|g| {
            g.start(ETH).then(IPV4).then(UDP).with(DST, 53u16);
        });
        assert!(!passes(&outside, tunnel));
    }

    #[test]
    fn tests_on_values() {
        let udp = |test: Test| {
            graph(|g| {
                g.start(ETH).then(IPV4).then(UDP).test(test);
            })
        };
        let port = |n: u16| Test::Any(vec![Test::Is(SRC, n.into()), Test::Is(DST, n.into())]);
        assert!(passes(&udp(port(5000)), PLAIN));
        assert!(passes(&udp(port(53)), PLAIN));
        assert!(!passes(&udp(port(80)), PLAIN));
        let one_of = |ports: [u16; 2]| Test::OneOf(DST, ports.map(Into::into).into());
        assert!(passes(&udp(one_of([53, 853])), PLAIN));
        assert!(!passes(&udp(one_of([80, 443])), PLAIN));
        assert!(passes(&udp(Test::Not(DST, 22u16.into())), PLAIN));
        assert!(!passes(&udp(Test::Not(DST, 53u16.into())), PLAIN));
        assert!(passes(&udp(Test::Within(SRC, 1024..=65535)), PLAIN));
        // A field the layer lacks fails, even negated.
        let missing: &[Layer] = &[(ETH, &[]), (IPV4, &[]), (UDP, &[])];
        assert!(!passes(&udp(Test::Not(DST, 22u16.into())), missing));
        assert!(!passes(&udp(Test::Within(SRC, 0..=u64::MAX)), missing));
        // Only fields of the layer's own protocol are there.
        let wrong = graph(|g| {
            g.start(ETH).then(IPV4).with(DST, 53u16);
        });
        assert!(!passes(&wrong, PLAIN));
    }

    #[test]
    fn decided_as_soon_as_possible() {
        let dns = graph(|g| {
            g.start(ETH).then(IPV4).then(UDP).with(DST, 53u16);
        });
        assert_eq!(
            walk(std::slice::from_ref(&dns), PLAIN).0,
            [None, None, Some(true)]
        );
        let tcp = graph_of(&[ETH, IPV4, TCP]);
        assert_eq!(
            walk(std::slice::from_ref(&tcp), PLAIN).0,
            [None, None, Some(false)]
        );
        let v6 = graph_of(&[ETH, IPV6]);
        assert_eq!(
            walk(std::slice::from_ref(&v6), PLAIN).0,
            [None, Some(false), Some(false)]
        );
        // One graph still open keeps it undecided; one done decides.
        assert_eq!(walk(&[v6, tcp.clone()], PLAIN).0, [None, None, Some(false)]);
        assert_eq!(walk(&[tcp, graph_of(&[ETH])], PLAIN).0, [Some(true); 3]);
        // A graph that ends only knows at the end.
        let mut ended = dns;
        ended.at(NodeId(2)).end();
        assert_eq!(walk(&[ended.clone()], PLAIN), (vec![None; 3], true));
        let longer = [PLAIN, &[(VXLAN, &[][..])]].concat();
        let after = (vec![None, None, None, Some(false)], false);
        assert_eq!(walk(&[ended], &longer), after);
        // Every packet matches an empty graph.
        assert_eq!(walk(&[Graph::new()], PLAIN).0, [Some(true); 3]);
    }

    /// The labels of each graph's path, with the index of their layer, outermost first.
    fn labels(graphs: &[Graph], protocols: &[ProtocolId]) -> Vec<(&'static str, usize)> {
        let mut matching = Matching::default();
        matching.start(graphs);
        for (at, protocol) in protocols.iter().enumerate() {
            matching.advance(graphs, *protocol, &|_| None, Some(at));
        }
        let mut found = Vec::new();
        matching.path_in(graphs, 0..graphs.len(), false, |at| {
            found.extend(at.label.map(|label| (label, at.tag)));
        });
        found.reverse();
        found
    }

    #[test]
    fn labels_on_the_path_taken() {
        let tagged = graph(|g| {
            let eth = g.start(ETH).label("eth").id();
            let vlan = g.at(eth).maybe(VLAN).maybe(VLAN).id();
            g.at(vlan).then(IPV4).label("v4").then(UDP);
            g.at(eth)
                .then(IPV4)
                .label("plain v4")
                .then(TCP)
                .label("tcp");
        });
        // The dead branch gives no labels.
        let found = labels(std::slice::from_ref(&tagged), &[ETH, VLAN, VLAN, IPV4, UDP]);
        let all = [("eth", 0), ("v4", 3)];
        assert_eq!(found, all);
        // The IPv4 node past the optional VLANs was added first, so it takes IPv4 for
        // good, and its way ends at TCP: "plain v4" is never reached.
        assert_eq!(
            labels(std::slice::from_ref(&tagged), &[ETH, IPV4, TCP, DNS]),
            []
        );
        // Repeated nodes may take no layer at all.
        let untagged = labels(std::slice::from_ref(&tagged), &[ETH, IPV4, UDP]);
        assert_eq!(untagged, [("eth", 0), ("v4", 1)]);
        // No match, no labels.
        assert_eq!(labels(std::slice::from_ref(&tagged), &[ETH, IPV6]), []);
        // Each graph its own, and the path that ends last.
        let open = graph(|g| {
            let ip = g.start(IPV4).label("ip").id();
            g.at(ip).maybe(UDP).label("udp");
        });
        let both = labels(&[open.clone(), tagged], &[IPV4, UDP]);
        assert_eq!(both, [("ip", 0), ("udp", 1)]);
        assert_eq!(labels(&[open], &[IPV4, TCP]), [("ip", 0)]);
        // An end counts only at the last layer.
        let ended = graph(|g| {
            g.start(IPV4).label("ip").then(UDP).label("udp").end();
        });
        assert_eq!(
            labels(std::slice::from_ref(&ended), &[IPV4, UDP]),
            [("ip", 0), ("udp", 1)]
        );
        assert_eq!(labels(&[ended], &[IPV4, UDP, DNS]), []);
    }

    #[test]
    fn one_way_when_more_fit() {
        let tags = graph(|g| {
            let outer = g.start(ETH).maybe(VLAN).label("outer tag");
            outer.maybe(VLAN).label("inner tag").then(IPV4).label("ip");
        });
        let one = std::slice::from_ref(&tags);
        assert_eq!(
            labels(one, &[ETH, VLAN, IPV4]),
            [("outer tag", 1), ("ip", 2)]
        );
        assert_eq!(
            labels(one, &[ETH, VLAN, VLAN, IPV4]),
            [("outer tag", 1), ("inner tag", 2), ("ip", 3)]
        );
        assert_eq!(labels(one, &[ETH, IPV4]), [("ip", 1)]);
    }

    #[test]
    fn the_path_says_which_layers_are_keyed() {
        let adding = graph(|g| {
            let eth = g.start(ETH).adds_connection(false).id();
            g.at(eth).then(IPV4).label("ip").then(UDP);
            g.at(eth).then(IPV4).adds_connection(false).then(TCP);
        });
        let mut matching = Matching::default();
        let graphs = std::slice::from_ref(&adding);
        matching.start(graphs);
        for (at, protocol) in [ETH, IPV4, UDP].into_iter().enumerate() {
            matching.advance(graphs, protocol, &|_| None, Some(at + 10));
        }
        let mut path = Vec::new();
        matching.path_in(graphs, 0..1, false, |at| {
            path.push((at.tag, at.adds, at.label))
        });
        path.reverse();
        // The IPv4 node that adds nothing was not on the way.
        let way = [
            (10, Some(false), None),
            (11, None, Some("ip")),
            (11, None, None),
            (12, None, None),
        ];
        assert_eq!(path, way);
    }

    #[test]
    fn stream_nodes() {
        // DNS stands in for a stream protocol, VXLAN for one inside it.
        let mut dns = graph(|g| {
            let udp = g.start(ETH).then(IPV4).then(UDP).with(DST, 53u16).id();
            g.at(udp).then(DNS).then(VXLAN);
        });
        dns.mark_streams(|protocol| [DNS, VXLAN].contains(&protocol));
        assert!(dns.has_streams());
        // Reaching a stream node decides the packet.
        let packet = walk(std::slice::from_ref(&dns), PLAIN);
        assert_eq!(packet, (vec![None, None, Some(true)], true));
        let other = [(ETH, &[][..]), (IPV4, &[]), (UDP, &[(DST, 54)])];
        assert!(!passes(&dns, &other));
        // The rest is up to the protocols in the stream.
        let at_udp = dns.after_any(UDP);
        assert!(dns.follows(at_udp, [].into_iter()));
        assert!(dns.follows(at_udp, [DNS].into_iter()));
        assert!(dns.follows(at_udp, [DNS, VXLAN, ETH].into_iter()));
        assert!(!dns.follows(at_udp, [VXLAN].into_iter()));
        assert!(!dns.follows(at_udp, [DNS, DNS].into_iter()));
        assert!(!dns.follows(0, [].into_iter()));
    }

    #[test]
    fn names_its_fields_and_protocols() {
        let graph = graph(|g| {
            let udp = g.start(ETH).maybe(VLAN).with(ID, 1u16).then(UDP);
            udp.test(Test::Any(vec![
                Test::Is(SRC, 1u16.into()),
                Test::Is(DST, 1u16.into()),
            ]));
        });
        let fields: Vec<_> = graph.fields().collect();
        assert_eq!(fields, [(VLAN, ID), (UDP, SRC), (UDP, DST)]);
        assert_eq!(graph.protocols().collect::<Vec<_>>(), [ETH, VLAN, UDP]);
    }

    #[test]
    fn no_way_back() {
        assert_eq!(branching().cycle(), None);
        let tunnels = graph(|g| {
            let eth = g.start(ETH).id();
            g.at(eth).then(IPV4).then(UDP).then(VXLAN).link(eth);
        });
        assert_eq!(tunnels.cycle(), Some(ETH));
        let maybe = graph(|g| {
            let tag = g.start(ETH).maybe(VLAN).id();
            g.at(tag).link(tag);
        });
        assert_eq!(maybe.cycle(), Some(VLAN));
    }

    #[test]
    #[should_panic(expected = "too many nodes")]
    fn has_a_limit() {
        graph_of(&[ETH; Graph::MAX_NODES + 1]);
    }
}
