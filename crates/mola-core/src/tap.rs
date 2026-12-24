//! Several analyses on one stream of packets, each with its own state.

use std::any::Any;
use std::fmt;
use std::marker::PhantomData;
use std::sync::{Mutex, PoisonError};

use crate::events::{Callback, Callbacks};
use crate::{EventType, Graph};

/// A tap's filter, and its graph.
pub(crate) type Graphs = (Option<Vec<Graph>>, Option<Graph>);

/// The most taps in one engine.
pub const MAX_TAPS: usize = 63;

/// One analysis of the packets: its own state, and callbacks that work with it. An
/// engine runs any number of them, and analyzes packets once for all.
///
/// ```
/// # use mola_core::*;
/// # fn example(registry: Registry, packets: &[Packet<'_>]) -> Result<(), BuildError> {
/// let sizes = Tap::new(0usize).on(PACKET, |bytes, event| *bytes += event.packet.data.len());
/// let count = Tap::new(0u64).on(PACKET, |count, _| *count += 1);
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
/// Callbacks of all taps run in the order they were registered in. A callback that
/// [skips](crate::Connection::skip) a connection skips it for its own tap only.
/// In a [parallel](crate::Parallel) run, each worker makes its own state, so taps
/// there are made with [`per_worker`](Self::per_worker), and
/// [`Parallel::take`](crate::Parallel::take) gives the states back.
///
/// The `taps` example of `mola-cli` runs two on one capture.
pub struct Tap<C, K = OneThread> {
    state: Start<C>,
    kind: PhantomData<K>,
    filter: Option<Vec<Graph>>,
    graph: Option<Graph>,
    callbacks: Callbacks<()>,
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
    /// let counts = Tap::per_worker(|_worker| 0u64).on(PACKET, |count, _| *count += 1);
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
            filter: None,
            graph: None,
            callbacks: Callbacks::default(),
        }
    }

    /// Gives this tap only packets that match one of these graphs. The others cause it
    /// no events. Other taps are not affected. Replaces any earlier filter.
    ///
    /// A packet is out as soon as no graph can match its layers so far, and in as soon
    /// as one has matched, unless it [ends](crate::NodeMut::end) there. Fragments that
    /// cannot be judged alone are judged once their payload is whole, as part of the
    /// packet that completed it. A packet that no tap wants never becomes part of a
    /// connection or stream.
    pub fn filter<G: Into<Graph>>(mut self, graphs: impl IntoIterator<Item = G>) -> Self {
        self.filter = Some(graphs.into_iter().map(Into::into).collect());
        self.graph = None;
        self
    }

    /// Gives this tap a graph, built by `build`, that says which protocols may follow
    /// which and, node by node, the events it waits for; see
    /// [`GraphBuilder`](crate::GraphBuilder). Replaces any filter: the tap then sees
    /// every packet, and its callbacks on nodes the layers their nodes took.
    pub fn graph(mut self, build: impl FnOnce(&crate::GraphBuilder<C>)) -> Self {
        let builder = crate::GraphBuilder::new();
        build(&builder);
        let (graph, callbacks) = builder.finish();
        self.callbacks.append(callbacks.into_tap());
        self.graph = Some(graph);
        self.filter = None;
        self
    }

    /// Calls `callback` on each `event`, with this tap's state. Any number can be
    /// registered, also for the same event, which then calls them in this order.
    pub fn on<E: EventType>(
        mut self,
        event: E,
        callback: impl for<'a, 'b> Fn(&'b mut C, &'b mut E::Data<'a>) + Send + Sync + 'static,
    ) -> Self {
        event.register(Callback::of_tap(callback), &mut self.callbacks);
        self
    }

    /// Its parts, as the builder keeps them.
    pub(crate) fn into_parts(self) -> (Source, Graphs, Callbacks<()>) {
        let source = match self.state {
            Start::State(state) => Source::State(Mutex::new(Some(Box::new(state)))),
            Start::PerWorker(make) => Source::PerWorker(Box::new(move |worker| {
                let state: Box<dyn Any + Send> = Box::new(make(worker));
                state
            })),
        };
        (source, (self.filter, self.graph), self.callbacks)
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
