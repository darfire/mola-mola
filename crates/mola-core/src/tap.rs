//! Several analyses on one stream of packets, each with its own state.

use std::any::Any;
use std::fmt;
use std::marker::PhantomData;
use std::sync::{Mutex, PoisonError};

use crate::events::{Callback, Callbacks};
use crate::{EventType, Graph};

/// A tap's filter, and its graph.
pub(crate) type Graphs = (Option<Vec<Graph>>, Option<Graph>);

/// The most taps in one engine, the application's own state included.
pub const MAX_TAPS: usize = 64;

/// One analysis among several that share an engine: its own state, and callbacks
/// that work with it. Packets are analyzed once for all of them.
///
/// ```
/// # use mola_core::*;
/// # fn example(registry: Registry, packets: &[Packet<'_>]) -> Result<(), BuildError> {
/// let sizes = Tap::new(0usize).on(PACKET, |bytes, event| *bytes += event.packet.data.len());
/// let (builder, bytes) = Mola::new(registry)
///     .on(PACKET, |count: &mut u64, _| *count += 1)
///     .tap(sizes);
/// let mut mola = builder.build(0)?;
/// for packet in packets {
///     mola.process(packet);
/// }
/// println!("{} bytes", mola.take(bytes));
/// println!("{} packets", mola.finish());
/// # Ok(())
/// # }
/// ```
///
/// Callbacks of all taps run in the order they were registered in, those of
/// [`Builder::on`](crate::Builder::on) included. A callback that
/// [skips](crate::Connection::skip) a connection skips it for its own tap only.
/// In a [parallel](crate::Parallel) run, each worker has its own copy of each tap's
/// state, and [`Parallel::take`](crate::Parallel::take) gives them all back.
///
/// The `taps` example of `mola-cli` runs two on one capture.
pub struct Tap<C> {
    state: C,
    filter: Option<Vec<Graph>>,
    graph: Option<Graph>,
    callbacks: Callbacks<()>,
}

impl<C: Clone + Send + 'static> Tap<C> {
    /// A tap with this state. Each worker of a [parallel](crate::Parallel) run
    /// gets a copy.
    pub fn new(state: C) -> Self {
        Self {
            state,
            filter: None,
            graph: None,
            callbacks: Callbacks::default(),
        }
    }

    /// Gives this tap only packets that match one of these graphs, as
    /// [`Builder::filter`](crate::Builder::filter) does for the application's own
    /// callbacks. Other taps are not affected. Replaces any earlier filter.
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

    /// Calls `callback` on each `event`, with this tap's state. As
    /// [`Builder::on`](crate::Builder::on) does otherwise.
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
        let source = Source {
            state: Mutex::new(Box::new(self.state)),
            copy: copy::<C>,
        };
        (source, (self.filter, self.graph), self.callbacks)
    }
}

impl<C> fmt::Debug for Tap<C> {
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

/// The state that a tap starts with, in each worker.
pub(crate) struct Source {
    state: Mutex<Box<dyn Any + Send>>,
    copy: fn(&(dyn Any + Send)) -> Box<dyn Any + Send>,
}

impl Source {
    /// The state itself, for a single engine.
    pub fn into_state(self) -> Box<dyn Any + Send> {
        self.state
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// A copy, for a worker.
    pub fn copy(&self) -> Box<dyn Any + Send> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        (self.copy)(&**state)
    }
}

fn copy<C: Clone + Send + 'static>(state: &(dyn Any + Send)) -> Box<dyn Any + Send> {
    let state = state.downcast_ref::<C>().expect("a source keeps its type");
    Box::new(state.clone())
}
