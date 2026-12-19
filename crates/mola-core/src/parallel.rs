//! Analysis on several threads. One thread distributes packets by flow, and
//! each worker analyzes its share with an engine of its own.

use std::collections::HashMap;
use std::fmt;
use std::hash::{BuildHasher, DefaultHasher, Hash, Hasher, RandomState};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, SyncSender, channel, sync_channel};
use std::time::Duration;

use crate::engine::recycle;
use crate::event::FieldSource;
use crate::{
    Depth, Engine, Event, Field, FieldId, Fragment, FragmentKey, Keys, Layer, LayerContext, Level,
    MAX_LAYERS, Next, Packet, ProbeContext, ProtocolId, ReassemblyLimits, Registry, Selector,
    Timestamp,
};

/// Which fields decide the worker that a packet goes to. Packets with the same
/// values always go to the same worker, in the order they were captured.
///
/// Built from [keys](crate::PacketDissector::keys), so that the packets of one
/// connection agree. Fields that a packet lacks are left out; a packet with
/// none of them goes to any worker.
///
/// ```
/// use mola_core::{FieldId, FlowKey, ProtocolId, decode};
///
/// const UDP: ProtocolId = ProtocolId::new("udp");
/// const SRC_PORT: FieldId = FieldId::new(UDP, "src_port", decode::unsigned).at(0..2);
/// const DST_PORT: FieldId = FieldId::new(UDP, "dst_port", decode::unsigned).at(2..4);
///
/// // Both directions of a conversation go to the same worker.
/// let key = FlowKey::new().pair(SRC_PORT, DST_PORT).stop_after([UDP]);
/// # let _ = key;
/// ```
#[derive(Clone, Default)]
pub struct FlowKey {
    parts: Vec<Part>,
    innermost: bool,
    stop_after: Vec<ProtocolId>,
    custom: Option<Arc<CustomKey>>,
}

type CustomKey = dyn Fn(&Layer<'_>, &mut KeyBuilder) -> Walk + Send + Sync;

#[derive(Debug, Clone, Copy)]
enum Part {
    One(FieldId),
    Pair(FieldId, FieldId),
}

/// Whether a [`FlowKey::custom`] function wants to see further layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Walk {
    /// Look at the next layer, if there is one.
    Continue,
    /// The key is complete.
    Stop,
}

/// Collects the values of a flow key.
pub struct KeyBuilder {
    hasher: DefaultHasher,
    empty: bool,
}

impl KeyBuilder {
    /// Adds a value.
    pub fn add(&mut self, value: impl Hash) {
        value.hash(&mut self.hasher);
        self.empty = false;
    }

    /// Adds two values that swap between the directions of a conversation,
    /// such as source and destination ports.
    pub fn add_pair(&mut self, a: impl Hash, b: impl Hash) {
        let (a, b) = (self.digest(a), self.digest(b));
        self.add((a.min(b), a.max(b)));
    }

    fn digest(&self, value: impl Hash) -> u64 {
        let mut hasher = self.hasher.clone();
        value.hash(&mut hasher);
        hasher.finish()
    }
}

impl fmt::Debug for KeyBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyBuilder")
            .field("empty", &self.empty)
            .finish()
    }
}

impl FlowKey {
    /// An empty key, which sends packets to any worker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a field.
    pub fn field(mut self, id: FieldId) -> Self {
        self.parts.push(Part::One(id));
        self
    }

    /// Adds two fields that swap between the directions of a conversation, so
    /// that both directions go to the same worker.
    pub fn pair(mut self, a: FieldId, b: FieldId) -> Self {
        self.parts.push(Part::Pair(a, b));
        self
    }

    /// Takes each field from the innermost layer that has it, such as inside a
    /// tunnel, instead of the outermost. Packets are then analyzed as deep as
    /// they go before they are distributed.
    pub fn innermost(mut self) -> Self {
        self.innermost = true;
        self
    }

    /// Looks no further than the first of these protocols. Without this, the
    /// distributor goes as deep as the packet does.
    pub fn stop_after(mut self, protocols: impl IntoIterator<Item = ProtocolId>) -> Self {
        self.stop_after = protocols.into_iter().collect();
        self
    }

    /// Computes the key with a function instead, which sees each layer in turn.
    /// It must give the same key to every packet of a connection; nothing
    /// checks that.
    pub fn custom(
        function: impl Fn(&Layer<'_>, &mut KeyBuilder) -> Walk + Send + Sync + 'static,
    ) -> Self {
        Self {
            custom: Some(Arc::new(function)),
            ..Self::default()
        }
    }

    fn ids(&self) -> impl Iterator<Item = FieldId> + '_ {
        self.parts
            .iter()
            .flat_map(|part| match *part {
                Part::One(id) => [Some(id), None],
                Part::Pair(a, b) => [Some(a), Some(b)],
            })
            .flatten()
    }
}

impl fmt::Debug for FlowKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FlowKey")
            .field("parts", &self.parts)
            .field("innermost", &self.innermost)
            .field("stop_after", &self.stop_after)
            .field("custom", &self.custom.is_some())
            .finish()
    }
}

/// Receives a worker's events. Closures that take an [`Event`] are sinks; a
/// struct can be one too, to keep results that are merged after the run.
pub trait Sink: Send {
    /// Called before the events of each packet, even one that has none.
    fn start(&mut self, _packet: &Packet<'_>) {}

    /// Handles one event.
    fn event(&mut self, event: Event<'_>);
}

impl<F: FnMut(Event<'_>) + Send> Sink for F {
    fn event(&mut self, event: Event<'_>) {
        self(event);
    }
}

/// Packets that share one buffer, such as a chunk read from a file. Workers
/// read them from the block itself, so nothing is copied. See
/// [`Parallel::run_blocks`].
pub trait PacketBlock: Send + Sync {
    /// How many packets there are.
    fn len(&self) -> usize;

    /// Whether there are none.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// One packet, by its index.
    fn packet(&self, index: usize) -> Packet<'_>;
}

/// Runs analysis on several threads.
///
/// A distributor on the calling thread decides each packet's worker by its
/// [`FlowKey`]. Every worker has an engine of its own and a [`Sink`] made for
/// it. Each worker sees its packets in capture order, except that a fragment
/// which arrived before the first piece of its payload waits for that piece.
/// Across workers there is no order.
///
/// The pieces of a fragmented payload go where its first piece goes, which is
/// where the first piece's key says: the same worker as the rest of its
/// conversation.
#[derive(Debug, Clone)]
pub struct Parallel {
    registry: Registry,
    depth: Depth,
    workers: usize,
    flow_key: FlowKey,
    reassembly: Option<ReassemblyLimits>,
}

/// Packets handed to a worker at once.
const BATCH: usize = 256;
/// Messages that can wait for each worker.
const QUEUE: usize = 8;
/// How often idle workers are told the time, so that their timeouts fire.
const TICK_EVERY: u64 = 1 << 16;
/// Most fragments held while waiting for the first piece of their payload.
const MAX_HELD: usize = 4096;
/// How long to remember where a fragmented payload went, without limits that
/// say: the longest wait of IPv4 and IPv6.
const STEERING_TIMEOUT: Duration = Duration::from_secs(60);

/// A worker panicked, so the run stopped early.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerPanicked {
    /// Which worker.
    pub worker: usize,
    /// What it said, if it said it with text.
    pub message: String,
}

impl fmt::Display for WorkerPanicked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "worker {} panicked: {}", self.worker, self.message)
    }
}

impl std::error::Error for WorkerPanicked {}

enum Message<'p, B> {
    Packets(Vec<Packet<'p>>),
    /// Some packets of a block, by index.
    Block(Arc<B>, Vec<u32>),
    Tick(Timestamp),
}

/// A packet the distributor holds back: borrowed, or in a block.
enum Held<'p, B> {
    Packet(Packet<'p>),
    InBlock(Arc<B>, u32),
}

/// The block type of runs without blocks. It has no values.
enum NoBlock {}

impl PacketBlock for NoBlock {
    fn len(&self) -> usize {
        match *self {}
    }

    fn packet(&self, _index: usize) -> Packet<'_> {
        match *self {}
    }
}

impl Parallel {
    /// Prepares a run with one worker per processor and an empty flow key.
    ///
    /// # Panics
    ///
    /// Like [`Engine::new`], if a depth rule uses a field that is not a key.
    pub fn new(registry: Registry, depth: Depth) -> Self {
        drop(Engine::new(registry.clone(), depth.clone()));
        let workers = std::thread::available_parallelism().map_or(1, |n| n.get());
        Self {
            registry,
            depth,
            workers,
            flow_key: FlowKey::new(),
            reassembly: Some(ReassemblyLimits::default()),
        }
    }

    /// Sets the number of workers. With one, no threads are started.
    pub fn workers(mut self, workers: usize) -> Self {
        self.workers = workers.max(1);
        self
    }

    /// Sets how packets are distributed.
    ///
    /// # Panics
    ///
    /// If the key uses a field that its protocol does not list as a key, since
    /// that could split a connection between workers.
    pub fn flow_key(mut self, key: FlowKey) -> Self {
        for id in key.ids() {
            assert!(
                !self.registry.rules_out(id),
                "flow key on `{id}`, which is not a key"
            );
        }
        self.flow_key = key;
        self
    }

    /// Sets the limits for putting fragments back together, shared out among
    /// the workers, or turns it off. See [`Engine::reassembly`].
    pub fn reassembly(mut self, limits: Option<ReassemblyLimits>) -> Self {
        self.reassembly = limits;
        self
    }

    /// Analyzes `packets`, calling `make_sink(worker)` once in each worker for
    /// the [`Sink`] that gets its events. Returns the sinks, in worker order, so
    /// that their results can be merged.
    ///
    /// Packets are passed by reference: nothing is copied.
    pub fn run<'p, S: Sink>(
        &self,
        packets: impl IntoIterator<Item = Packet<'p>>,
        make_sink: impl Fn(usize) -> S + Sync,
    ) -> Result<Vec<S>, WorkerPanicked> {
        if self.workers == 1 {
            let (mut engine, mut sink) = (self.engine(), make_sink(0));
            for packet in packets {
                analyze(&mut engine, &mut sink, &packet);
            }
            return Ok(vec![sink]);
        }
        self.spawn::<NoBlock, S>(make_sink, |feeder| {
            for packet in packets {
                if feeder.packet(packet).is_err() {
                    return;
                }
            }
        })
    }

    /// Like [`run`](Self::run), for packets that come in blocks, such as chunks
    /// read from a file. Workers read packets from the blocks, and each block
    /// is dropped once every worker is done with it.
    pub fn run_blocks<B: PacketBlock, S: Sink>(
        &self,
        blocks: impl IntoIterator<Item = B>,
        make_sink: impl Fn(usize) -> S + Sync,
    ) -> Result<Vec<S>, WorkerPanicked> {
        if self.workers == 1 {
            let (mut engine, mut sink) = (self.engine(), make_sink(0));
            for block in blocks {
                for index in 0..block.len() {
                    analyze(&mut engine, &mut sink, &block.packet(index));
                }
            }
            return Ok(vec![sink]);
        }
        self.spawn::<B, S>(make_sink, |feeder| {
            for block in blocks {
                if feeder.block(block).is_err() {
                    return;
                }
            }
        })
    }

    /// Runs only the distributor, and counts the packets that each worker would
    /// get. Shows how evenly a flow key spreads some traffic, and what
    /// distributing costs.
    pub fn distribution<'p>(&self, packets: impl IntoIterator<Item = Packet<'p>>) -> Vec<u64> {
        let mut distributor = self.distributor::<()>();
        let mut counts = vec![0; self.workers];
        let mut ready = Vec::new();
        for packet in packets {
            if let Some(worker) = distributor.assign(&packet, || (), &mut ready) {
                counts[worker] += 1;
            }
            for (worker, ()) in ready.drain(..) {
                counts[worker] += 1;
            }
        }
        distributor.release_all(&mut ready);
        for (worker, ()) in ready {
            counts[worker] += 1;
        }
        counts
    }

    fn engine(&self) -> Engine {
        let share = |n: usize| (n / self.workers).max(1);
        let limits = self.reassembly.map(|limits| ReassemblyLimits {
            memory: share(limits.memory),
            payloads: share(limits.payloads),
            ..limits
        });
        Engine::new(self.registry.clone(), self.depth.clone()).reassembly(limits)
    }

    fn distributor<H>(&self) -> Distributor<'_, H> {
        let timeout = self.reassembly.and_then(|l| l.timeout);
        Distributor::new(
            &self.registry,
            &self.flow_key,
            self.workers,
            timeout.unwrap_or(STEERING_TIMEOUT),
        )
    }

    /// Starts the workers, lets `feed` hand them packets, then collects their
    /// sinks.
    fn spawn<'p, B: PacketBlock, S: Sink>(
        &self,
        make_sink: impl Fn(usize) -> S + Sync,
        feed: impl FnOnce(&mut Feeder<'_, 'p, B>),
    ) -> Result<Vec<S>, WorkerPanicked> {
        std::thread::scope(|scope| {
            let mut queues = Vec::new();
            let mut handles = Vec::new();
            for worker in 0..self.workers {
                let (send, receive) = sync_channel::<Message<'p, B>>(QUEUE);
                let (give_back, take_back) = channel::<Vec<Packet<'p>>>();
                let mut engine = self.engine();
                let make_sink = &make_sink;
                handles.push(scope.spawn(move || {
                    let mut sink = make_sink(worker);
                    work(&mut engine, &mut sink, receive, give_back);
                    sink
                }));
                queues.push(Queue {
                    send,
                    take_back,
                    batch: Vec::with_capacity(BATCH),
                });
            }
            let mut feeder = Feeder {
                distributor: self.distributor(),
                queues,
                ready: Vec::new(),
                seen: 0,
                now: None,
            };
            feed(&mut feeder);
            let _ = feeder.finish();
            // Closing the queues lets the workers finish.
            drop(feeder);
            let mut sinks = Vec::new();
            for (worker, handle) in handles.into_iter().enumerate() {
                match handle.join() {
                    Ok(sink) => sinks.push(sink),
                    Err(panic) => {
                        let message = panic
                            .downcast_ref::<&str>()
                            .map(|s| (*s).to_owned())
                            .or_else(|| panic.downcast_ref::<String>().cloned())
                            .unwrap_or_default();
                        return Err(WorkerPanicked { worker, message });
                    }
                }
            }
            Ok(sinks)
        })
    }
}

fn analyze(engine: &mut Engine, sink: &mut impl Sink, packet: &Packet<'_>) {
    sink.start(packet);
    engine.process(packet, |event| sink.event(event));
}

fn work<'p, B: PacketBlock>(
    engine: &mut Engine,
    sink: &mut impl Sink,
    receive: Receiver<Message<'p, B>>,
    give_back: Sender<Vec<Packet<'p>>>,
) {
    for message in receive {
        match message {
            Message::Packets(mut batch) => {
                for packet in &batch {
                    analyze(engine, sink, packet);
                }
                batch.clear();
                // The distributor may be gone already.
                let _ = give_back.send(batch);
            }
            Message::Block(block, indices) => {
                for index in indices {
                    analyze(engine, sink, &block.packet(index as usize));
                }
            }
            Message::Tick(now) => engine.tick(now, |event| sink.event(event)),
        }
    }
}

/// The worker is gone.
struct Gone;

/// The distributor's end of one worker's queue.
struct Queue<'p, B> {
    send: SyncSender<Message<'p, B>>,
    take_back: Receiver<Vec<Packet<'p>>>,
    batch: Vec<Packet<'p>>,
}

impl<'p, B> Queue<'p, B> {
    fn push(&mut self, packet: Packet<'p>) -> Result<(), Gone> {
        self.batch.push(packet);
        if self.batch.len() == BATCH {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Gone> {
        if self.batch.is_empty() {
            return Ok(());
        }
        // Reuse a batch the worker is done with, to avoid allocating.
        let empty = self
            .take_back
            .try_recv()
            .unwrap_or_else(|_| Vec::with_capacity(BATCH));
        let full = std::mem::replace(&mut self.batch, empty);
        self.send(Message::Packets(full))
    }

    fn send(&self, message: Message<'p, B>) -> Result<(), Gone> {
        self.send.send(message).map_err(|_| Gone)
    }
}

/// The distributor's side of a run: decides, batches and sends.
struct Feeder<'a, 'p, B> {
    distributor: Distributor<'a, Held<'p, B>>,
    queues: Vec<Queue<'p, B>>,
    ready: Vec<(usize, Held<'p, B>)>,
    seen: u64,
    now: Option<Timestamp>,
}

impl<'p, B: PacketBlock> Feeder<'_, 'p, B> {
    fn packet(&mut self, packet: Packet<'p>) -> Result<(), Gone> {
        let worker = self
            .distributor
            .assign(&packet, || Held::Packet(packet), &mut self.ready);
        self.send_ready()?;
        if let Some(worker) = worker {
            self.queues[worker].push(packet)?;
        }
        self.count(packet.timestamp)
    }

    fn block(&mut self, block: B) -> Result<(), Gone> {
        let block = Arc::new(block);
        let mut shares: Vec<Vec<u32>> = vec![Vec::new(); self.queues.len()];
        for index in 0..block.len() {
            let packet = block.packet(index);
            let hold = || Held::InBlock(Arc::clone(&block), index as u32);
            let worker = self.distributor.assign(&packet, hold, &mut self.ready);
            // Held pieces were captured earlier than this block's packets.
            self.send_ready()?;
            if let Some(worker) = worker {
                shares[worker].push(index as u32);
            }
            self.now = packet.timestamp.or(self.now);
            self.seen += 1;
        }
        for (queue, share) in self.queues.iter().zip(shares) {
            if !share.is_empty() {
                queue.send(Message::Block(Arc::clone(&block), share))?;
            }
        }
        self.tick_if_due()
    }

    fn send_ready(&mut self) -> Result<(), Gone> {
        for (worker, held) in self.ready.drain(..) {
            match held {
                Held::Packet(packet) => self.queues[worker].push(packet)?,
                Held::InBlock(block, index) => {
                    self.queues[worker].flush()?;
                    self.queues[worker].send(Message::Block(block, vec![index]))?;
                }
            }
        }
        Ok(())
    }

    fn count(&mut self, timestamp: Option<Timestamp>) -> Result<(), Gone> {
        self.now = timestamp.or(self.now);
        self.seen += 1;
        if self.seen % TICK_EVERY == 0 {
            self.tick_if_due()?;
        }
        Ok(())
    }

    /// Lets held pieces that waited too long go, and tells every worker the
    /// time.
    fn tick_if_due(&mut self) -> Result<(), Gone> {
        self.distributor.expire(&mut self.ready);
        self.send_ready()?;
        if let Some(now) = self.now {
            for queue in &mut self.queues {
                queue.flush()?;
                queue.send(Message::Tick(now))?;
            }
        }
        Ok(())
    }

    /// Sends whatever is left.
    fn finish(&mut self) -> Result<(), Gone> {
        self.distributor.release_all(&mut self.ready);
        self.send_ready()?;
        for queue in &mut self.queues {
            queue.flush()?;
        }
        Ok(())
    }
}

type Id = (ProtocolId, FragmentKey);

/// Fragments seen while looking for a flow key.
enum Seen {
    None,
    /// The first piece, which goes where its key says.
    First(Id),
    /// A later piece, which follows the first.
    Later(Id),
}

/// Decides which worker each packet goes to. `H` is what it keeps of a packet
/// that it holds back.
struct Distributor<'r, H> {
    registry: &'r Registry,
    key: &'r FlowKey,
    workers: usize,
    state: RandomState,
    keys: Vec<Field<'static>>,
    selectors: Vec<Selector>,
    /// Where the pieces of fragmented payloads go, and since when.
    steering: HashMap<Id, (usize, Option<Timestamp>)>,
    /// Later pieces whose first piece has not arrived: where they go if it
    /// never does, since when, and the pieces.
    held: HashMap<Id, (usize, Option<Timestamp>, Vec<H>)>,
    held_count: usize,
    next: usize,
    now: Option<Timestamp>,
    timeout: Duration,
}

impl<'r, H> Distributor<'r, H> {
    fn new(registry: &'r Registry, key: &'r FlowKey, workers: usize, timeout: Duration) -> Self {
        Self {
            registry,
            key,
            workers,
            state: RandomState::new(),
            keys: Vec::new(),
            selectors: Vec::new(),
            steering: HashMap::new(),
            held: HashMap::new(),
            held_count: 0,
            next: 0,
            now: None,
            timeout,
        }
    }

    /// Decides where `packet` goes. Returns its worker, or `None` if it is held
    /// back, as kept by `hold`. Adds held pieces that can now go to `ready`;
    /// they were captured earlier, so they go first.
    fn assign(
        &mut self,
        packet: &Packet<'_>,
        hold: impl FnOnce() -> H,
        ready: &mut Vec<(usize, H)>,
    ) -> Option<usize> {
        if let Some(time) = packet.timestamp {
            self.now = Some(self.now.map_or(time, |now| now.max(time)));
        }
        let mut builder = KeyBuilder {
            hasher: self.state.build_hasher(),
            empty: true,
        };
        let seen = self.walk(packet, &mut builder);
        let worker = self.choose(&builder);
        match seen {
            Seen::None => Some(worker),
            Seen::First(id) => {
                self.steering.insert(id, (worker, packet.timestamp));
                if let Some((_, _, pieces)) = self.held.remove(&id) {
                    self.held_count -= pieces.len();
                    ready.extend(pieces.into_iter().map(|piece| (worker, piece)));
                }
                Some(worker)
            }
            Seen::Later(id) => match self.steering.get(&id) {
                Some(&(worker, _)) => Some(worker),
                None => {
                    // `worker` here comes from the addresses alone.
                    let entry =
                        self.held
                            .entry(id)
                            .or_insert((worker, packet.timestamp, Vec::new()));
                    entry.2.push(hold());
                    self.held_count += 1;
                    if self.held_count > MAX_HELD {
                        self.release_all(ready);
                    }
                    None
                }
            },
        }
    }

    /// Forgets payloads whose pieces have stopped coming, and lets go of
    /// pieces that waited too long.
    fn expire(&mut self, ready: &mut Vec<(usize, H)>) {
        let Some(now) = self.now else {
            return;
        };
        let timeout = i64::try_from(self.timeout.as_nanos()).unwrap_or(i64::MAX);
        let old = |since: &Option<Timestamp>| {
            since.is_some_and(|since| now.as_nanos().saturating_sub(since.as_nanos()) > timeout)
        };
        self.steering.retain(|_, (_, since)| !old(since));
        let stale: Vec<Id> = self
            .held
            .iter()
            .filter(|(_, (_, since, _))| old(since))
            .map(|(id, _)| *id)
            .collect();
        for id in stale {
            if let Some((worker, _, pieces)) = self.held.remove(&id) {
                self.held_count -= pieces.len();
                ready.extend(pieces.into_iter().map(|piece| (worker, piece)));
            }
        }
    }

    /// Lets go of every held piece, to where its addresses say.
    fn release_all(&mut self, ready: &mut Vec<(usize, H)>) {
        for (_, (worker, _, pieces)) in self.held.drain() {
            ready.extend(pieces.into_iter().map(|piece| (worker, piece)));
        }
        self.held_count = 0;
    }

    fn choose(&mut self, builder: &KeyBuilder) -> usize {
        if builder.empty {
            self.next = (self.next + 1) % self.workers;
            return self.next;
        }
        let hash = builder.hasher.finish();
        ((u128::from(hash) * self.workers as u128) >> 64) as usize
    }

    /// Walks the packet as far as the key needs, adding to `builder`.
    fn walk(&mut self, packet: &Packet<'_>, builder: &mut KeyBuilder) -> Seen {
        let mut keys = Keys(recycle(std::mem::take(&mut self.keys)));
        self.selectors.clear();
        self.selectors.push(Selector::LinkType(packet.link_type));
        let data = packet.data;
        let mut range = 0..data.len();
        let mut parent = None;
        let mut seen = Seen::None;
        for _ in 0..MAX_LAYERS {
            if range.is_empty() {
                break;
            }
            let layer_data = &data[range.clone()];
            let context = ProbeContext {
                parent,
                link_type: packet.link_type,
                keys: &keys,
            };
            let Some(entry) = self.registry.find(&self.selectors, layer_data, context) else {
                break;
            };
            let protocol = entry.protocol;
            for id in entry.keys {
                if let Some(position) = id.position() {
                    keys.0
                        .extend(Field::encoded(*id, layer_data, range.start, position));
                }
            }
            self.selectors.clear();
            let mut fragment = None;
            let mut context = LayerContext {
                data: layer_data,
                offset: range.start,
                timestamp: packet.timestamp,
                declared: entry.keys,
                keys: &mut keys,
                selectors: &mut self.selectors,
                fragment: &mut fragment,
            };
            let result = entry.dissector.parse_frame(layer_data, &mut context);
            if let Some(custom) = &self.key.custom {
                let layer = Layer {
                    protocol,
                    level: Level::Full,
                    offset: range.start,
                    len: range.len(),
                    error: result.as_ref().err().copied(),
                    source: FieldSource::Dissector {
                        dissector: &*entry.dissector,
                        data: layer_data,
                    },
                };
                if custom(&layer, builder) == Walk::Stop {
                    break;
                }
            }
            let payload = match result {
                Ok(Next::Payload(payload) | Next::Quote(payload)) => payload,
                Ok(Next::Fragment(payload)) => {
                    let Some(Fragment {
                        key: Some(key),
                        offset,
                        ..
                    }) = fragment
                    else {
                        break;
                    };
                    if offset != 0 {
                        seen = Seen::Later((protocol, key));
                        break;
                    }
                    // The first piece has the next headers; look into them.
                    seen = Seen::First((protocol, key));
                    payload
                }
                Ok(Next::Done) | Err(_) => break,
            };
            if layer_data.get(payload.clone()).is_none() || self.key.stop_after.contains(&protocol)
            {
                break;
            }
            parent = Some(protocol);
            range = range.start + payload.start..range.start + payload.end;
        }
        self.add_parts(&keys, data, builder);
        self.keys = recycle(keys.0);
        seen
    }

    /// Adds the key's fields, as their raw bytes.
    fn add_parts(&self, keys: &Keys<'_>, data: &[u8], builder: &mut KeyBuilder) {
        let bytes = |id: FieldId| {
            let mut matches = keys.0.iter().filter(|field| field.id() == id);
            let field = if self.key.innermost {
                matches.next_back()
            } else {
                matches.next()
            };
            field.and_then(|field| data.get(field.range()))
        };
        for part in &self.key.parts {
            match *part {
                Part::One(id) => {
                    if let Some(value) = bytes(id) {
                        builder.add((id, value));
                    }
                }
                Part::Pair(a, b) => {
                    let (x, y) = (bytes(a), bytes(b));
                    if x.is_some() || y.is_some() {
                        // In a fixed order, so that both directions agree. The
                        // identity tells apart, say, TCP and UDP ports.
                        let (low, high) = if x <= y { (x, y) } else { (y, x) };
                        builder.add((a, low, high));
                    }
                }
            }
        }
    }
}
