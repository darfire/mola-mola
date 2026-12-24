//! Several analyses on one stream of packets, each with its own state.

use std::any::Any;
use std::fmt;
use std::marker::PhantomData;
use std::sync::{Arc, Mutex, PoisonError};

use crate::events::{Callback, Callbacks};
use crate::graph_builder::{Finished, NodeDissector};
use crate::{
    DISCARDED, Discard, EventType, Graph, Layer, Notice, OnLayer, ProtocolId, UNDISSECTED,
    Undissected,
};

/// A callback on every layer, registered for each protocol when the engine is built.
type EveryLayer = Box<dyn Fn(&mut Callbacks<()>, ProtocolId) + Send>;

/// A callback of a tap's state on every layer.
type OnEveryLayer<C> = dyn for<'a, 'b> Fn(&'b mut C, &'b mut Notice<'a, Layer<'a>>) + Send + Sync;

/// A tap's graph: the graphs of the traffic it wants, any of which may match, and the
/// one whose nodes have callbacks.
pub(crate) type Graphs = (Option<Vec<Graph>>, Option<Graph>);

/// The most taps in one engine.
pub const MAX_TAPS: usize = 63;

/// One analysis of the packets: its own state, the [graph](Self::graph) of the
/// traffic it wants, and callbacks that work with it. An engine runs any number of
/// them, and analyzes packets once for all.
///
/// ```
/// # use mola_core::*;
/// # fn example(registry: Registry, packets: &[Packet<'_>]) -> Result<(), BuildError> {
/// let sizes = Tap::new(0usize).inspect(|i| i.packets(|bytes, event| *bytes += event.packet.data.len()));
/// let count = Tap::new(0u64).inspect(|i| i.packets(|count, _| *count += 1));
/// let (builder, bytes) = Mola::new(registry).tap(sizes);
/// let (builder, packets_seen) = builder.tap(count);
/// let mut mola = builder.build()?;
/// for packet in packets {
///     mola.process(packet);
/// }
/// let mut finished = mola.finish();
/// println!("{} bytes", finished.take(bytes));
/// println!("{} packets", finished.take(packets_seen));
/// # Ok(())
/// # }
/// ```
///
/// Callbacks of all taps run in the order they were registered in. A tap whose graph has
/// a node that carries connections, such as TCP, has the flows of those connections to
/// itself.
/// In a [parallel](crate::Parallel) run, each worker makes its own state, so taps
/// there are made with [`per_worker`](Self::per_worker), and
/// [`Parallel::take`](crate::Parallel::take) gives the states back.
///
/// The `taps` example of `mola-cli` runs two on one capture.
pub struct Tap<C, K = OneThread> {
    state: Start<C>,
    kind: PhantomData<K>,
    graphs: Option<Vec<Graph>>,
    nodes: Option<Graph>,
    /// The dissectors that its graph's nodes brought.
    dissectors: Vec<NodeDissector>,
    callbacks: Callbacks<()>,
    /// Callbacks on every layer, of [`inspect`](Self::inspect).
    every_layer: Vec<EveryLayer>,
}

/// What a tap [inspects](Tap::inspect): every packet and every layer, what no dissector
/// took, and what the engine discarded, in each packet that the tap gets. For tests and tools that
/// look at whole packets, rather than at the nodes of a graph.
pub struct Inspect<C> {
    callbacks: Callbacks<()>,
    every_layer: Vec<Arc<OnEveryLayer<C>>>,
}

impl<C: 'static> Inspect<C> {
    /// Calls `callback` on each packet, after its other events, as on
    /// [`PACKET`](crate::PACKET).
    pub fn packets(
        mut self,
        callback: impl for<'a, 'b> Fn(&'b mut C, &'b mut crate::PacketEvent<'a>) + Send + Sync + 'static,
    ) -> Self {
        let callback = Callback::<(), crate::global::OnPacket>::of_tap(callback);
        crate::PACKET.register(callback, &mut self.callbacks);
        self
    }

    /// Calls `callback` on each layer of every registered protocol.
    pub fn layers(
        mut self,
        callback: impl for<'a, 'b> Fn(&'b mut C, &'b mut Notice<'a, Layer<'a>>) + Send + Sync + 'static,
    ) -> Self {
        self.every_layer.push(Arc::new(callback));
        self
    }

    /// Calls `callback` on what no dissector took: the [`UNDISSECTED`] bytes of a
    /// packet.
    pub fn leftovers(
        mut self,
        callback: impl for<'a, 'b> Fn(&'b mut C, &'b mut Notice<'a, Undissected>)
        + Send
        + Sync
        + 'static,
    ) -> Self {
        UNDISSECTED.register(
            Callback::<(), crate::global::OnUndissected>::of_tap(callback),
            &mut self.callbacks,
        );
        self
    }

    /// Calls `callback` on what the engine [`DISCARDED`].
    pub fn discards(
        mut self,
        callback: impl for<'a, 'b> Fn(&'b mut C, &'b mut Notice<'a, Discard>) + Send + Sync + 'static,
    ) -> Self {
        DISCARDED.register(
            Callback::<(), crate::global::OnDiscarded>::of_tap(callback),
            &mut self.callbacks,
        );
        self
    }
}

/// What a tap starts with.
enum Start<C> {
    State(C),
    PerWorker(Box<dyn Fn(usize) -> C + Send + Sync>),
}

/// A tap with a single state, which keeps its engine on [one thread](crate::Builder).
#[derive(Debug)]
pub struct OneThread;

/// A tap that makes a state for each worker, which can be in a
/// [parallel](crate::Builder::parallel) engine.
#[derive(Debug)]
pub struct PerWorker;

/// What a kind of tap makes of the builder it is added to.
pub trait Threads: sealed::Sealed {
    /// The builder's kind after the tap, from its kind `T` before.
    type With<T>;
}

impl Threads for OneThread {
    type With<T> = OneThread;
}

impl Threads for PerWorker {
    type With<T> = T;
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::OneThread {}
    impl Sealed for super::PerWorker {}
}

impl<C: Send + 'static> Tap<C> {
    /// A tap with this state, for an engine on one thread. Workers need
    /// [`per_worker`](Tap::per_worker).
    pub fn new(state: C) -> Self {
        Self::starting(Start::State(state))
    }
}

impl<C: Send + 'static> Tap<C, PerWorker> {
    /// A tap whose state `make` makes, for each worker of a
    /// [parallel](crate::Parallel) run, given its number, and for each run. An engine on
    /// one thread makes it once, as worker 0.
    ///
    /// ```
    /// # use mola_core::*;
    /// let counts = Tap::per_worker(|_worker| 0u64).inspect(|i| i.packets(|count, _| *count += 1));
    /// ```
    pub fn per_worker(make: impl Fn(usize) -> C + Send + Sync + 'static) -> Self {
        Self::starting(Start::PerWorker(Box::new(make)))
    }
}

impl<C: Send + 'static, K> Tap<C, K> {
    fn starting(state: Start<C>) -> Self {
        Self {
            state,
            kind: PhantomData,
            graphs: None,
            nodes: None,
            dissectors: Vec::new(),
            callbacks: Callbacks::default(),
            every_layer: Vec::new(),
        }
    }

    /// Inspects the packets that the tap gets, as `inspect` sets up: every layer, what
    /// no dissector took and what the engine discarded; see [`Inspect`]. Without a
    /// [graph](Self::graph), that is every packet.
    ///
    /// ```
    /// # use mola_core::*;
    /// let tap = Tap::new(Vec::new()).inspect(|i| {
    ///     i.layers(|names: &mut Vec<String>, layer| names.push(layer.what.protocol.to_string()))
    ///         .leftovers(|names, _| names.push("?".into()))
    /// });
    /// ```
    pub fn inspect(mut self, inspect: impl FnOnce(Inspect<C>) -> Inspect<C>) -> Self {
        let inspect = inspect(Inspect {
            callbacks: Callbacks::default(),
            every_layer: Vec::new(),
        });
        self.callbacks.append(inspect.callbacks);
        for callback in inspect.every_layer {
            self.every_layer.push(Box::new(move |callbacks, protocol| {
                let callback = Arc::clone(&callback);
                let callback =
                    Callback::of_tap(move |state: &mut C, layer: &mut _| callback(state, layer));
                OnLayer::new(protocol).register(callback, callbacks);
            }));
        }
        self
    }

    /// Gives this tap a graph, built by `build`: the traffic it wants, as which
    /// protocols may follow which, and, node by node, the events it waits for; see
    /// [`GraphBuilder`](crate::GraphBuilder). [Graphs made
    /// beforehand](crate::GraphBuilder::include) can be part of it. Without a graph, a
    /// tap wants everything.
    ///
    /// The tap gets only packets that match the graph, as [`Graph`] says; the others
    /// cause it no events, not even on the nodes that took some of their layers. Other
    /// taps are not affected. Fragments that cannot be judged alone are judged once
    /// their payload is whole, as part of the packet that completed it. A packet that
    /// no tap wants never becomes part of a connection or stream. Replaces any earlier
    /// graph.
    pub fn graph(mut self, build: impl FnOnce(&crate::GraphBuilder<C>)) -> Self {
        let builder = crate::GraphBuilder::new();
        build(&builder);
        let Finished {
            graph,
            callbacks,
            included,
            dissectors,
        } = builder.finish();
        self.callbacks.append(callbacks.into_tap());
        self.dissectors = dissectors;
        // With nothing else, the graphs included are all that the tap wants.
        let built = (!graph.is_empty() || included.is_empty()).then(|| graph.clone());
        self.graphs = Some(built.into_iter().chain(included).collect());
        // Nodes are followed only if there are some.
        self.nodes = (!graph.is_empty()).then_some(graph);
        self
    }

    /// Calls `callback` on each `event`, with this tap's state. Any number can be
    /// registered, also for the same event, which then calls them in this order.
    pub fn on<E: crate::IntoEvent>(
        mut self,
        event: E,
        callback: impl for<'a, 'b> Fn(&'b mut C, &'b mut <E::Event as EventType>::Data<'a>)
        + Send
        + Sync
        + 'static,
    ) -> Self {
        let event = event.into_event();
        event.register(Callback::of_tap(callback), &mut self.callbacks);
        self
    }

    /// Its parts, as the builder keeps them.
    pub(crate) fn into_parts(
        self,
        protocols: impl Iterator<Item = ProtocolId>,
    ) -> (Source, Graphs, Callbacks<()>, Vec<NodeDissector>) {
        let mut callbacks = self.callbacks;
        for protocol in protocols {
            for every_layer in &self.every_layer {
                every_layer(&mut callbacks, protocol);
            }
        }
        let source = match self.state {
            Start::State(state) => Source::State(Mutex::new(Some(Box::new(state)))),
            Start::PerWorker(make) => Source::PerWorker(Box::new(move |worker| {
                let state: Box<dyn Any + Send> = Box::new(make(worker));
                state
            })),
        };
        let parts = (self.graphs, self.nodes);
        (source, parts, callbacks, self.dissectors)
    }
}

impl<C, K> fmt::Debug for Tap<C, K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tap").finish_non_exhaustive()
    }
}

/// Which tap a state is of, from [`Builder::tap`](crate::Builder::tap).
/// Only for the engine that it was made for.
pub struct TapHandle<C> {
    pub(crate) index: usize,
    of: PhantomData<fn() -> C>,
}

impl<C> TapHandle<C> {
    pub(crate) fn new(index: usize) -> Self {
        Self {
            index,
            of: PhantomData,
        }
    }
}

impl<C> Clone for TapHandle<C> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<C> Copy for TapHandle<C> {}

impl<C> fmt::Debug for TapHandle<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("TapHandle").field(&self.index).finish()
    }
}

/// What a tap starts with, as the engine keeps it.
pub(crate) enum Source {
    /// One state, for an engine on one thread.
    State(Mutex<Option<Box<dyn Any + Send>>>),
    /// A state for each worker.
    PerWorker(Box<dyn Fn(usize) -> Box<dyn Any + Send> + Send + Sync>),
}

impl Source {
    /// The state, for an engine on one thread.
    pub fn into_state(self) -> Box<dyn Any + Send> {
        match self {
            Self::State(state) => {
                let state = state.into_inner().unwrap_or_else(PoisonError::into_inner);
                state.expect("a state is taken once")
            }
            Self::PerWorker(make) => make(0),
        }
    }

    /// A state for a worker. Only engines that can have workers ask.
    pub fn for_worker(&self, worker: usize) -> Box<dyn Any + Send> {
        match self {
            Self::State(_) => unreachable!("a tap with one state keeps its engine on one thread"),
            Self::PerWorker(make) => make(worker),
        }
    }
}
