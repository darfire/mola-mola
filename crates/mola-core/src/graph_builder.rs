//! Graphs that say, node by node, which events their tap waits for.

use std::any::TypeId;
use std::cell::RefCell;
use std::sync::Arc;

use crate::events::{At, Callback, Callbacks, UNPLACED};
use crate::graph::Count;
use std::marker::PhantomData;

use crate::{
    EngineEvent, EventOf, EventType, FieldId, Graph, IntoEvent, NodeId, PacketDissector,
    ProtocolId, StreamProtocol, Test, Untyped, Value,
};

/// What a node of a [`GraphBuilder`] is of: a protocol by its id, parsed by the
/// registry's dissector, or a dissector of its own, such as `Tcp::new()`, for the
/// protocol it is of. Several dissectors can be of one protocol; they declare the same
/// fields, events and keys as the one registered.
pub trait IntoNode {
    /// What the node's events are of: the protocol's [kind](Protocol::Kind), or
    /// [`Untyped`] for a node of a [`ProtocolId`].
    type Kind: 'static;

    /// The protocol, and the node's own dissector if it has one.
    #[doc(hidden)]
    fn into_node(self) -> (ProtocolId, Option<NodeDissector>);
}

/// A protocol that can be a node of a [graph](crate::Tap::graph), configured as the node
/// wants it, such as `Tcp::new()` or `Http2::new()`: a dissector of a packet's layers,
/// or of what streams carry.
///
/// ```
/// use mola_core::{Dissector, Protocol};
/// # use mola_core::*;
/// # #[derive(Default)]
/// # struct Mine;
/// # impl PacketDissector for Mine {
/// #     fn protocol(&self) -> ProtocolId { ProtocolId::new("mine") }
/// #     fn fields(&self) -> &'static [FieldId] { &[] }
/// #     fn parse_frame(&self, _: &[u8], _: &mut LayerContext<'_, '_>) -> Result<Next, DissectError> {
/// #         Ok(Next::Done)
/// #     }
/// # }
/// impl Protocol for Mine {
///     type Kind = Self;
///
///     fn dissector(self) -> Dissector {
///         Dissector::packet(self)
///     }
/// }
/// ```
pub trait Protocol: Sized + 'static {
    /// What its events are of, which nodes of it can wait for: itself, or the protocol
    /// that it is a form of, such as DNS for DNS over a stream.
    type Kind: Protocol;

    /// What dissects it.
    fn dissector(self) -> Dissector;
}

/// What dissects a [protocol](Protocol): a packet dissector, or a stream protocol.
#[derive(Clone)]
pub enum Dissector {
    /// Of a layer of packets, such as TCP.
    Packet(Arc<dyn PacketDissector>),
    /// Of what streams carry, such as TLS.
    Stream(Arc<dyn StreamProtocol>),
}

impl Dissector {
    /// A packet dissector.
    pub fn packet(dissector: impl PacketDissector + 'static) -> Self {
        Self::Packet(Arc::new(dissector))
    }

    /// A stream protocol.
    pub fn stream(protocol: impl StreamProtocol + 'static) -> Self {
        Self::Stream(Arc::new(protocol))
    }

    /// The protocol it dissects.
    pub fn protocol(&self) -> ProtocolId {
        match self {
            Self::Packet(dissector) => dissector.protocol(),
            Self::Stream(protocol) => protocol.protocol(),
        }
    }

    pub(crate) fn is_stream(&self) -> bool {
        matches!(self, Self::Stream(_))
    }
}

/// A dissector that a node brought, and its type.
#[doc(hidden)]
#[derive(Clone)]
pub struct NodeDissector {
    pub(crate) kind: TypeId,
    pub(crate) dissector: Dissector,
}

/// A stream of bytes that a protocol opened without knowing what it carries, such as
/// what an HTTP `CONNECT` tunnel carries, or an HTTP/2 stream: a [node](GraphBuilder) of
/// it says that what comes after is read so. It takes no layer of its own: the node after
/// it reads the stream, or of several, the one whose protocol its first bytes look like.
///
/// ```text
/// Http2::new().follow_connect() -> Raw -> Tls::new()
/// ```
///
/// Which openings are such streams, each protocol [says](StreamProtocol::raw_openings).
#[derive(Debug, Clone, Copy, Default)]
pub struct Raw;

impl Raw {
    /// The node.
    pub const fn new() -> Self {
        Self
    }
}

/// What a [`Raw`] node is of.
pub const RAW: ProtocolId = ProtocolId::new("raw");

impl IntoNode for Raw {
    type Kind = Raw;

    fn into_node(self) -> (ProtocolId, Option<NodeDissector>) {
        (RAW, None)
    }
}

impl IntoNode for ProtocolId {
    type Kind = Untyped;

    fn into_node(self) -> (ProtocolId, Option<NodeDissector>) {
        (self, None)
    }
}

impl<P: Protocol> IntoNode for P {
    type Kind = P::Kind;

    fn into_node(self) -> (ProtocolId, Option<NodeDissector>) {
        let dissector = NodeDissector {
            kind: TypeId::of::<P>(),
            dissector: self.dissector(),
        };
        (dissector.dissector.protocol(), Some(dissector))
    }
}

/// Builds the graph of a [tap](crate::Tap::graph): which protocols may follow which, as a
/// [`Graph`] does, and the events that its callbacks wait for, on its nodes.
///
/// A node is of a protocol by its id, such as `tcp::TCP`, or of a dissector, such as
/// `Tcp::new()`, which then parses the layers that node takes; see [`IntoNode`].
///
/// A callback on a node gets the events of the layers that node took, whether or not the
/// packet goes further up the graph: on the inner IPv6 of a tunnel, only those of the
/// inner IPv6. Events of protocols go on nodes. The graph itself, with [`on`](Self::on),
/// waits for those of the engine: [`PACKET`](crate::PACKET) and the others about whole
/// packets for every packet, and those of connections where a node of the graph took
/// the connection's layer.
///
/// Each layer is taken by the first node that fits, of the alternatives in the order
/// they were added; see [`Graph`].
///
/// ```
/// # use mola_core::*;
/// # fn example(registry: Registry, [ethernet, ipv6, udp, vxlan]: [ProtocolId; 4]) {
/// let tap = Tap::new(0u64).graph(|g| {
///     g.start(ethernet)
///         .then_with(ipv6, |n| n.label("outer"))
///         .then(udp)
///         .then(vxlan)
///         .then(ethernet)
///         .then_with(ipv6, |n| n.label("inner").on(OnLayer::new(ipv6), |count, _| *count += 1));
/// });
/// # }
/// ```
pub struct GraphBuilder<C> {
    graph: RefCell<Graph>,
    callbacks: RefCell<Callbacks<C>>,
    /// How each node goes on.
    goes_on: RefCell<Vec<GoesOn>>,
    /// Graphs made beforehand.
    included: RefCell<Vec<Graph>>,
    /// The dissectors that nodes brought.
    dissectors: RefCell<Vec<NodeDissector>>,
}

/// What a [`GraphBuilder`] made.
pub(crate) struct Finished<C> {
    pub graph: Graph,
    pub callbacks: Callbacks<C>,
    pub included: Vec<Graph>,
    pub dissectors: Vec<NodeDissector>,
}

/// How a node goes on: with one node after it, or with alternatives.
#[derive(Debug, Clone, Copy, PartialEq)]
enum GoesOn {
    Not,
    Then,
    Branches,
}

/// A node of a graph being built, to set up and to go on from.
///
/// Of the protocol of kind `K`, whose events alone its callbacks can wait for, or of
/// any protocol, [`Untyped`], for a node of a [`ProtocolId`].
pub struct Node<'g, C, K = Untyped> {
    builder: &'g GraphBuilder<C>,
    id: NodeId,
    kind: PhantomData<fn() -> K>,
}

impl<C, K> Clone for Node<'_, C, K> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<C, K> Copy for Node<'_, C, K> {}

impl<C, K> From<Node<'_, C, K>> for NodeId {
    fn from(node: Node<'_, C, K>) -> Self {
        node.id
    }
}

/// One alternative after a node; see [`Node::branch`].
pub struct Branch<'g, C> {
    node: Node<'g, C>,
}

/// Where a graph goes on from: nodes that the same node comes after, as
/// [`GraphBuilder::join`] gives them, one node, one [alternative](Node::branch) after a
/// node, or the start of the graph. Each of those converts into it, so a subgraph, a
/// function that takes `impl Into<Ends>`, goes on from any of them:
///
/// ```
/// # use mola_core::*;
/// # fn example([ethernet, ipv4, udp, vxlan]: [ProtocolId; 4]) {
/// /// IPv4 with this label, then UDP.
/// fn ip_udp<'g, C>(
///     at: impl Into<Ends<'g, C>>,
///     [ipv4, udp]: [ProtocolId; 2],
///     label: &'static str,
/// ) -> Node<'g, C> {
///     at.into().then_with(ipv4, |n| n.label(label)).then(udp)
/// }
/// Tap::new(0u64).graph(|g| {
///     g.start(ethernet)
///         .sub(|n| ip_udp(n, [ipv4, udp], "outer"))
///         .then(vxlan)
///         .then(ethernet)
///         .sub(|n| ip_udp(n, [ipv4, udp], "inner"));
/// });
/// # }
/// ```
pub struct Ends<'g, C> {
    builder: &'g GraphBuilder<C>,
    /// Empty for the start.
    nodes: Vec<NodeId>,
    /// Whether they are one alternative after a node, rather than all that follows.
    branch: bool,
}

impl<'g, C, K> From<Node<'g, C, K>> for Ends<'g, C> {
    fn from(node: Node<'g, C, K>) -> Self {
        Self {
            builder: node.builder,
            nodes: vec![node.id],
            branch: false,
        }
    }
}

impl<'g, C> From<Branch<'g, C>> for Ends<'g, C> {
    fn from(branch: Branch<'g, C>) -> Self {
        Self {
            branch: true,
            ..branch.node.into()
        }
    }
}

impl<'g, C> From<&'g GraphBuilder<C>> for Ends<'g, C> {
    fn from(builder: &'g GraphBuilder<C>) -> Self {
        Self {
            builder,
            nodes: Vec::new(),
            branch: false,
        }
    }
}

impl<C> GraphBuilder<C> {
    pub(crate) fn new() -> Self {
        Self {
            graph: RefCell::new(Graph::new()),
            callbacks: RefCell::new(Callbacks::default()),
            goes_on: RefCell::new(Vec::new()),
            included: RefCell::new(Vec::new()),
            dissectors: RefCell::new(Vec::new()),
        }
    }

    /// The graph, the callbacks of its nodes, the graphs included, and the dissectors
    /// that nodes brought.
    pub(crate) fn finish(self) -> Finished<C> {
        Finished {
            graph: self.graph.into_inner(),
            callbacks: self.callbacks.into_inner(),
            included: self.included.into_inner(),
            dissectors: self.dissectors.into_inner(),
        }
    }

    /// Wants the traffic that a [`Graph`] made beforehand matches, too. It is matched
    /// on its own, as another way in: a packet that matches either is wanted. It has no
    /// callbacks of its own; those of the whole graph get its traffic.
    ///
    /// ```
    /// # use mola_core::*;
    /// # fn example(ethernet: ProtocolId, arp: ProtocolId) -> Tap<u64> {
    /// let arp = Graph::build(|graph| {
    ///     graph.start(ethernet).then(arp);
    /// });
    /// Tap::new(0).graph(|g| {
    ///     g.include(arp);
    ///     g.on(PACKET, |count, _| *count += 1);
    /// })
    /// # }
    /// ```
    pub fn include(&self, graph: impl Into<Graph>) {
        self.included.borrow_mut().push(graph.into());
    }

    /// A node for the first layer. There can be several, as
    /// alternatives, tried in the order they were added.
    ///
    /// # Panics
    ///
    /// If the graph would have too many nodes.
    pub fn start<P: IntoNode>(&self, protocol: P) -> Node<'_, C, P::Kind> {
        self.start_with(protocol, |n| n)
    }

    /// The same, set up by `node`.
    pub fn start_with<P: IntoNode>(
        &self,
        protocol: P,
        node: impl FnOnce(Node<'_, C, P::Kind>) -> Node<'_, C, P::Kind>,
    ) -> Node<'_, C, P::Kind> {
        self.add(&[], protocol, Count::One, node)
    }

    /// The same, for a first layer that may not be there.
    pub fn start_maybe<P: IntoNode>(&self, protocol: P) -> Node<'_, C, P::Kind> {
        self.start_maybe_with(protocol, |n| n)
    }

    /// The same, set up by `node`.
    pub fn start_maybe_with<P: IntoNode>(
        &self,
        protocol: P,
        node: impl FnOnce(Node<'_, C, P::Kind>) -> Node<'_, C, P::Kind>,
    ) -> Node<'_, C, P::Kind> {
        self.add(&[], protocol, Count::Maybe, node)
    }

    /// Joins ways again: what comes next comes after any of these nodes.
    ///
    /// # Panics
    ///
    /// If there are none.
    pub fn join<'g>(&'g self, nodes: impl IntoIterator<Item = impl Into<NodeId>>) -> Ends<'g, C> {
        let nodes: Vec<_> = nodes.into_iter().map(Into::into).collect();
        assert!(!nodes.is_empty(), "nothing to join");
        Ends {
            builder: self,
            nodes,
            branch: false,
        }
    }

    /// Goes on from the start with a subgraph: `sub(self)`.
    pub fn sub<'g, R>(&'g self, sub: impl FnOnce(Ends<'g, C>) -> R) -> R {
        sub(self.into())
    }

    /// Calls `callback` on each `event` of the engine: for events about whole packets,
    /// such as [`PACKET`](crate::PACKET) and [`UNDISSECTED`](crate::UNDISSECTED), on
    /// every one; for those of connections, such as
    /// [`CONNECTION_START`](crate::CONNECTION_START), where a node of this graph took the
    /// connection's layer. Events of protocols go on [nodes](Node::on).
    ///
    /// ```compile_fail
    /// # use mola_core::*;
    /// # fn example(dns: ProtocolId) {
    /// Tap::new(0u64).graph(|g| {
    ///     g.on(OnLayer::new(dns), |count, _| *count += 1);
    /// });
    /// # }
    /// ```
    pub fn on<E: EngineEvent>(
        &self,
        event: E,
        callback: impl for<'a, 'b> Fn(&'b mut C, &'b mut E::Data<'a>) + Send + Sync + 'static,
    ) -> &Self {
        let callback = Callback::new(Box::new(callback)).at(At::Graph(UNPLACED));
        event.register(callback, &mut self.callbacks.borrow_mut());
        self
    }

    /// Adds a node after `parents`, or at the start, and sets it up.
    fn add<'g, P: IntoNode>(
        &'g self,
        parents: &[NodeId],
        protocol: P,
        count: Count,
        node: impl FnOnce(Node<'g, C, P::Kind>) -> Node<'g, C, P::Kind>,
    ) -> Node<'g, C, P::Kind> {
        let (protocol, dissector) = protocol.into_node();
        let follows = match &dissector {
            Some(NodeDissector {
                dissector: Dissector::Stream(stream),
                ..
            }) => Some(stream.follows()),
            _ => None,
        };
        self.dissectors.borrow_mut().extend(dissector);
        let id = {
            let mut graph = self.graph.borrow_mut();
            let id = graph.add(parents.first().copied(), protocol, count);
            if let Some(follows) = follows {
                graph.set_follows(id, follows);
            }
            for parent in parents.iter().skip(1) {
                graph.link_to(*parent, id);
            }
            id
        };
        self.goes_on.borrow_mut().push(GoesOn::Not);
        node(Node {
            builder: self,
            id,
            kind: PhantomData,
        })
    }

    /// Notes how a node goes on.
    ///
    /// # Panics
    ///
    /// If it already went on otherwise: with one node after it, or with alternatives.
    fn goes_on(&self, id: NodeId, how: GoesOn) {
        let mut goes_on = self.goes_on.borrow_mut();
        let was = &mut goes_on[usize::from(id.index())];
        match (*was, how) {
            (GoesOn::Not, _) | (GoesOn::Branches, GoesOn::Branches) => *was = how,
            _ => panic!("a node goes on with one `then`, or with several `branch()`es, not both"),
        }
    }
}

impl<'g, C, K> Node<'g, C, K> {
    /// Gives the node a label, which must be unique in the graph, even in other
    /// branches; see [`NodeMut::label`](crate::NodeMut::label).
    pub fn label(self, label: &'static str) -> Self {
        self.change(|node| node.label(label))
    }

    /// This layer must have this value; see [`NodeMut::with`](crate::NodeMut::with).
    pub fn with(self, field: FieldId, value: impl Into<Value<'static>>) -> Self {
        self.test(Test::Is(field, value.into()))
    }

    /// This layer must pass this test; see [`NodeMut::test`](crate::NodeMut::test).
    pub fn test(self, test: Test) -> Self {
        self.change(|node| node.test(test))
    }

    /// Whether its layer tells apart the connections and flows above it; see
    /// [`NodeMut::adds_connection`](crate::NodeMut::adds_connection).
    pub fn adds_connection(self, adds: bool) -> Self {
        self.change(|node| node.adds_connection(adds))
    }

    /// No more layers may follow this one, if nothing follows it in the graph.
    pub fn end(self) -> Self {
        self.change(|node| node.end())
    }

    /// Adds the one node that comes after this one.
    ///
    /// # Panics
    ///
    /// If this node already goes on with [alternatives](Self::branch) or another node.
    pub fn then<P: IntoNode>(self, protocol: P) -> Node<'g, C, P::Kind> {
        self.then_with(protocol, |n| n)
    }

    /// The same, set up by `node`.
    pub fn then_with<P: IntoNode>(
        self,
        protocol: P,
        node: impl FnOnce(Node<'g, C, P::Kind>) -> Node<'g, C, P::Kind>,
    ) -> Node<'g, C, P::Kind> {
        self.builder.goes_on(self.id, GoesOn::Then);
        self.builder.add(&[self.id], protocol, Count::One, node)
    }

    /// The same, for a layer that may not be there.
    pub fn maybe<P: IntoNode>(self, protocol: P) -> Node<'g, C, P::Kind> {
        self.maybe_with(protocol, |n| n)
    }

    /// The same, set up by `node`.
    pub fn maybe_with<P: IntoNode>(
        self,
        protocol: P,
        node: impl FnOnce(Node<'g, C, P::Kind>) -> Node<'g, C, P::Kind>,
    ) -> Node<'g, C, P::Kind> {
        self.builder.goes_on(self.id, GoesOn::Then);
        self.builder.add(&[self.id], protocol, Count::Maybe, node)
    }

    /// One more alternative after this node. Alternatives are tried in the order they
    /// were added, and the first that fits takes the layer.
    ///
    /// # Panics
    ///
    /// If this node already goes on with [one node](Self::then).
    pub fn branch(self) -> Branch<'g, C> {
        self.builder.goes_on(self.id, GoesOn::Branches);
        Branch {
            node: self.untyped(),
        }
    }

    /// Goes on with a subgraph: `sub(self)`. A subgraph is a function from where it
    /// starts to where it ends; see [`Ends`].
    #[allow(clippy::should_implement_trait)]
    pub fn sub<R>(self, sub: impl FnOnce(Self) -> R) -> R {
        sub(self)
    }

    /// Its id in the graph.
    pub fn id(self) -> NodeId {
        self.id
    }

    /// Calls `callback` on each `event` of a layer that this node took.
    fn wait<E: IntoEvent>(
        self,
        event: E,
        callback: impl for<'a, 'b> Fn(&'b mut C, &'b mut <E::Event as EventType>::Data<'a>)
        + Send
        + Sync
        + 'static,
    ) -> Self {
        let at = At::Node(UNPLACED, self.id.index());
        let callback = Callback::new(Box::new(callback)).at(at);
        let event = event.into_event();
        event.register(callback, &mut self.builder.callbacks.borrow_mut());
        self
    }

    /// The same node, as one of any protocol, such as to keep nodes of several
    /// protocols together: its events are checked when the engine is built.
    pub fn untyped(self) -> Node<'g, C> {
        Node {
            builder: self.builder,
            id: self.id,
            kind: PhantomData,
        }
    }

    fn change(self, change: impl FnOnce(NodeMut<'_>) -> NodeMut<'_>) -> Self {
        change(self.builder.graph.borrow_mut().at(self.id));
        self
    }
}

use crate::NodeMut;

impl<'g, C, K: Protocol> Node<'g, C, K> {
    /// Calls `callback` on each `event` of a layer that this node took, whether or not
    /// the packet goes further up the graph. The event must be of the node's protocol:
    /// its layers ([`OnLayer`](crate::OnLayer)), its events, what its streams carry, or
    /// if it is [`Stateful`](crate::Stateful), the start, packets and end of its
    /// connections. Anything else does not compile.
    pub fn on<E: EventOf<K>>(
        self,
        event: E,
        callback: impl for<'a, 'b> Fn(&'b mut C, &'b mut <E::Event as EventType>::Data<'a>)
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.wait(event, callback)
    }
}

impl<'g, C> Node<'g, C> {
    /// Calls `callback` on each `event` of a layer that this node took, whether or not
    /// the packet goes further up the graph. The event must be of the node's protocol:
    /// its layers ([`OnLayer`](crate::OnLayer)), its events, the start, packets and end
    /// of its connections, or what its streams carry; else building fails with
    /// [`BuildError::NotAtNode`](crate::BuildError::NotAtNode).
    pub fn on<E: IntoEvent>(
        self,
        event: E,
        callback: impl for<'a, 'b> Fn(&'b mut C, &'b mut <E::Event as EventType>::Data<'a>)
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.wait(event, callback)
    }
}

impl<'g, C> Branch<'g, C> {
    /// The alternative's first node.
    pub fn then<P: IntoNode>(self, protocol: P) -> Node<'g, C, P::Kind> {
        self.then_with(protocol, |n| n)
    }

    /// The same, set up by `node`.
    pub fn then_with<P: IntoNode>(
        self,
        protocol: P,
        node: impl FnOnce(Node<'g, C, P::Kind>) -> Node<'g, C, P::Kind>,
    ) -> Node<'g, C, P::Kind> {
        let at = self.node;
        at.builder.add(&[at.id], protocol, Count::One, node)
    }

    /// The same, for a layer that may not be there.
    pub fn maybe<P: IntoNode>(self, protocol: P) -> Node<'g, C, P::Kind> {
        self.maybe_with(protocol, |n| n)
    }

    /// The same, set up by `node`.
    pub fn maybe_with<P: IntoNode>(
        self,
        protocol: P,
        node: impl FnOnce(Node<'g, C, P::Kind>) -> Node<'g, C, P::Kind>,
    ) -> Node<'g, C, P::Kind> {
        let at = self.node;
        at.builder.add(&[at.id], protocol, Count::Maybe, node)
    }

    /// Goes on with a subgraph: `sub(self)`.
    #[allow(clippy::should_implement_trait)]
    pub fn sub<R>(self, sub: impl FnOnce(Self) -> R) -> R {
        sub(self)
    }
}

impl<'g, C> Ends<'g, C> {
    /// The node that comes after each of these.
    ///
    /// # Panics
    ///
    /// If one of them already goes on otherwise.
    pub fn then<P: IntoNode>(self, protocol: P) -> Node<'g, C, P::Kind> {
        self.then_with(protocol, |n| n)
    }

    /// The same, set up by `node`.
    pub fn then_with<P: IntoNode>(
        self,
        protocol: P,
        node: impl FnOnce(Node<'g, C, P::Kind>) -> Node<'g, C, P::Kind>,
    ) -> Node<'g, C, P::Kind> {
        self.go_on(protocol, Count::One, node)
    }

    /// The same, for a layer that may not be there.
    pub fn maybe<P: IntoNode>(self, protocol: P) -> Node<'g, C, P::Kind> {
        self.maybe_with(protocol, |n| n)
    }

    /// The same, set up by `node`.
    pub fn maybe_with<P: IntoNode>(
        self,
        protocol: P,
        node: impl FnOnce(Node<'g, C, P::Kind>) -> Node<'g, C, P::Kind>,
    ) -> Node<'g, C, P::Kind> {
        self.go_on(protocol, Count::Maybe, node)
    }

    fn go_on<P: IntoNode>(
        self,
        protocol: P,
        count: Count,
        node: impl FnOnce(Node<'g, C, P::Kind>) -> Node<'g, C, P::Kind>,
    ) -> Node<'g, C, P::Kind> {
        if !self.branch {
            for id in &self.nodes {
                self.builder.goes_on(*id, GoesOn::Then);
            }
        }
        self.builder.add(&self.nodes, protocol, count, node)
    }

    /// Goes on with a subgraph: `sub(self)`.
    #[allow(clippy::should_implement_trait)]
    pub fn sub<R>(self, sub: impl FnOnce(Self) -> R) -> R {
        sub(self)
    }
}
