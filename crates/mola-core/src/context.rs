//! Several analyses on one stream of packets, each with its own state.

use std::fmt;
use std::marker::PhantomData;
use std::sync::{Mutex, PoisonError};

use crate::events::{AnyCtx, Callback, Callbacks, Ctx};
use crate::{EventType, Stack};

/// The most contexts in one engine, the application's own state included.
pub const MAX_CONTEXTS: usize = 64;

/// One analysis among several that share an engine: its own state, and callbacks
/// that work with it. Packets are analyzed once for all of them.
///
/// ```
/// # use mola_core::*;
/// # fn example(registry: Registry, packets: &[Packet<'_>]) -> Result<(), BuildError> {
/// let sizes = Context::new(0usize).on(PACKET, |bytes, event| **bytes += event.packet.data.len());
/// let (builder, bytes) = Mola::new(registry)
///     .on(PACKET, |count: &mut Ctx<u64>, _| **count += 1)
///     .context(sizes);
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
/// Callbacks of all contexts run in the order they were registered in, those of
/// [`Builder::on`](crate::Builder::on) included.
pub struct Context<C> {
    state: C,
    filter: Option<Vec<Stack>>,
    callbacks: Callbacks<()>,
}

impl<C: Clone + Send + 'static> Context<C> {
    /// A context with this state. Each worker of a [parallel](crate::Parallel) run
    /// gets a copy.
    pub fn new(state: C) -> Self {
        Self {
            state,
            filter: None,
            callbacks: Callbacks::default(),
        }
    }

    /// Gives this context only packets that match one of these stacks, as
    /// [`Builder::filter`](crate::Builder::filter) does for the application's own
    /// callbacks. Other contexts are not affected. Replaces any earlier filter.
    pub fn filter(mut self, stacks: impl IntoIterator<Item = Stack>) -> Self {
        self.filter = Some(stacks.into_iter().collect());
        self
    }

    /// Calls `callback` on each `event`, with a [`Ctx`](crate::Ctx) for this context's state. As
    /// [`Builder::on`](crate::Builder::on) does otherwise.
    pub fn on<E: EventType>(
        mut self,
        event: E,
        callback: impl for<'a, 'b> Fn(&'b mut Ctx<C>, &'b mut E::Data<'a>) + Send + Sync + 'static,
    ) -> Self {
        event.register(Callback::of_context(callback), &mut self.callbacks);
        self
    }

    /// Its parts, as the builder keeps them.
    /// Its parts, for context `index` of an engine.
    pub(crate) fn into_parts(self, index: usize) -> (Source, Option<Vec<Stack>>, Callbacks<()>) {
        let source = Source {
            ctx: Mutex::new(Box::new(Ctx::of(self.state, Some(index)))),
            copy: copy::<C>,
        };
        (source, self.filter, self.callbacks)
    }
}

impl<C> fmt::Debug for Context<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Context").finish_non_exhaustive()
    }
}

/// Which context a state is of, from [`Builder::context`](crate::Builder::context).
/// Only for the engine that it was made for.
pub struct ContextHandle<C> {
    pub(crate) index: usize,
    of: PhantomData<fn() -> C>,
}

impl<C> ContextHandle<C> {
    pub(crate) fn new(index: usize) -> Self {
        Self {
            index,
            of: PhantomData,
        }
    }
}

impl<C> Clone for ContextHandle<C> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<C> Copy for ContextHandle<C> {}

impl<C> fmt::Debug for ContextHandle<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ContextHandle").field(&self.index).finish()
    }
}

/// The state that a context starts with, in each worker.
pub(crate) struct Source {
    ctx: Mutex<Box<dyn AnyCtx>>,
    copy: fn(&dyn AnyCtx) -> Box<dyn AnyCtx>,
}

impl Source {
    /// The state itself, for a single engine.
    pub fn into_state(self) -> Box<dyn AnyCtx> {
        self.ctx
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// A copy, for a worker.
    pub fn copy(&self) -> Box<dyn AnyCtx> {
        let ctx = self.ctx.lock().unwrap_or_else(PoisonError::into_inner);
        (self.copy)(&**ctx)
    }
}

fn copy<C: Clone + Send + 'static>(ctx: &dyn AnyCtx) -> Box<dyn AnyCtx> {
    let ctx = ctx
        .as_any()
        .downcast_ref::<Ctx<C>>()
        .expect("a source keeps its type");
    Box::new(ctx.copy())
}
