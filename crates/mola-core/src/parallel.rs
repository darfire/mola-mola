//! Analysis on several threads. One thread distributes packets by flow, and
//! each worker analyzes its share with an engine of its own.

use std::collections::HashMap;
use std::fmt;
use std::hash::{BuildHasher, Hash, Hasher, RandomState};
use std::ops::Range;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, SyncSender, channel, sync_channel};
use std::time::Duration;

use crate::engine::recycle;
use crate::event::FieldSource;
use crate::{
    Depth, Engine, Event, Field, FieldId, Fragment, FragmentKey, Keys, Layer, LayerContext, Layout,
    Level, LinkType, MAX_LAYERS, Next, NextProtocol, Packet, ProbeContext, ProtocolId,
    ReassemblyLimits, Registry, Selector, Timestamp, Value,
};

/// Which fields decide the worker that a packet goes to. Packets with the same
/// values always go to the same worker, in the order they were captured.
///
/// Built from [keys](crate::PacketDissector::keys), so that the packets of one
/// connection agree. There are three kinds:
///
/// - [`FlowKey::stack`]: fields of a fixed protocol stack, read at fixed
///   offsets when the headers have their usual shape. The fastest.
/// - [`FlowKey::new`]: fields wherever the packet has them, found by walking
///   its layers.
/// - [`FlowKey::custom`]: a function that sees each layer.
///
/// Fields that a packet lacks are left out; a packet that matches no key at
/// all goes to any worker.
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
    stack: Option<StackKey>,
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
    hasher: KeyHasher,
    empty: bool,
}

/// A fast hash for flow keys, mixing 8 bytes at a time into a seeded state.
/// Traffic spreads as evenly as with a strong hash, but someone who knew the
/// seed could craft conversations that land on one worker; the seed is
/// random per run unless [`Parallel::seed`] fixes it.
#[derive(Clone)]
struct KeyHasher(u64);

/// An odd constant with well-spread bits: 2^64 divided by the golden ratio.
const MIX: u64 = 0x9e37_79b9_7f4a_7c15;

impl KeyHasher {
    fn mix(&mut self, word: u64) {
        self.0 = (self.0.rotate_left(23) ^ word).wrapping_mul(MIX);
    }

    /// Writes a field's bytes, or a marker for a field the packet lacks.
    fn write_part(&mut self, bytes: Option<&[u8]>) {
        match bytes {
            Some(bytes) => self.write(bytes),
            None => self.mix(u64::MAX),
        }
    }
}

impl Hasher for KeyHasher {
    fn write(&mut self, bytes: &[u8]) {
        let mut chunks = bytes.chunks_exact(8);
        for chunk in &mut chunks {
            self.mix(u64::from_le_bytes(chunk.try_into().expect("eight bytes")));
        }
        let rest = chunks.remainder();
        // Shifts, not a copy, so that no library call is made.
        let last = rest
            .iter()
            .enumerate()
            .fold(0, |word, (i, byte)| word | u64::from(*byte) << (8 * i));
        // The length keeps "ab" and "ab\0" apart.
        self.mix(last ^ (rest.len() as u64) << 56);
    }

    fn write_u64(&mut self, number: u64) {
        self.mix(number);
    }

    fn write_usize(&mut self, number: usize) {
        self.mix(number as u64);
    }

    fn write_u8(&mut self, number: u8) {
        self.mix(number.into());
    }

    fn finish(&self) -> u64 {
        // Spreads every bit of the state over the result, as MurmurHash3 does.
        let mut x = self.0;
        x ^= x >> 33;
        x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
        x ^= x >> 33;
        x = x.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
        x ^ x >> 33
    }
}

impl KeyBuilder {
    fn new(seed: u64) -> Self {
        Self {
            hasher: KeyHasher(seed ^ MIX),
            empty: true,
        }
    }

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

    /// Adds one part of a key, as raw bytes. Fast and slow paths both come
    /// here, so that they agree.
    fn add_part(&mut self, id: FieldId, x: Option<&[u8]>, y: Option<Option<&[u8]>>) {
        // Straight into the hasher: this runs for every packet.
        match y {
            None => {
                if x.is_some() {
                    // The identity tells apart, say, TCP and UDP ports.
                    id.hash(&mut self.hasher);
                    self.hasher.write_part(x);
                    self.empty = false;
                }
            }
            Some(y) => {
                if x.is_some() || y.is_some() {
                    id.hash(&mut self.hasher);
                    // Each side on its own, then in a fixed order, so that both
                    // directions agree.
                    let digest = |bytes| {
                        let mut side = self.hasher.clone();
                        side.write_part(bytes);
                        side.finish()
                    };
                    let (x, y) = (digest(x), digest(y));
                    self.hasher.mix(x.min(y));
                    self.hasher.mix(x.max(y));
                    self.empty = false;
                }
            }
        }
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

    /// A key for packets that have exactly this stack of protocols, outermost
    /// first. It compiles to checks and reads at fixed offsets, for headers of
    /// their usual shape; packets with other shapes, such as IPv4 with options,
    /// or fragments, are walked layer by layer instead, with the same result.
    ///
    /// Every protocol but the last needs a [`Layout`](crate::Layout).
    ///
    /// Fixed offsets check the layout, not everything a dissector checks: a
    /// packet that a dissector would reject as malformed, such as an IPv4
    /// total length shorter than its header, may go to a different worker
    /// than the walk would choose. Well-formed packets go to the same one.
    pub fn stack(protocols: impl IntoIterator<Item = ProtocolId>) -> StackKey {
        StackKey {
            protocols: protocols.into_iter().collect(),
            checks: Vec::new(),
            parts: Vec::new(),
        }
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

    /// The fields the key reads, which must be keys.
    fn ids(&self) -> impl Iterator<Item = FieldId> + '_ {
        let parts = self.parts.iter();
        let stacked = self
            .stack
            .iter()
            .flat_map(|s| s.parts.iter().map(|(_, p)| p));
        parts
            .chain(stacked)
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
            .field("stack", &self.stack)
            .finish()
    }
}

/// A flow key for one stack of protocols, made by [`FlowKey::stack`].
///
/// Protocols are named by their position in the stack, from 0; negative
/// positions count from the end, so -1 is the last.
#[derive(Debug, Clone)]
pub struct StackKey {
    protocols: Vec<ProtocolId>,
    checks: Vec<(isize, FieldId, u64)>,
    parts: Vec<(isize, Part)>,
}

impl StackKey {
    /// Requires a field of the protocol at `position` to have this value.
    /// Flags count as 0 or 1. Needed after a protocol whose header does not
    /// say what follows, such as UDP before VXLAN.
    pub fn check(mut self, position: isize, id: FieldId, value: u64) -> Self {
        self.checks.push((position, id, value));
        self
    }

    /// Adds a field of the protocol at `position`.
    pub fn field(mut self, position: isize, id: FieldId) -> Self {
        self.parts.push((position, Part::One(id)));
        self
    }

    /// Adds two fields of the protocol at `position` that swap between the
    /// directions of a conversation.
    pub fn pair(mut self, position: isize, a: FieldId, b: FieldId) -> Self {
        self.parts.push((position, Part::Pair(a, b)));
        self
    }
}

impl From<StackKey> for FlowKey {
    fn from(stack: StackKey) -> Self {
        Self {
            stack: Some(stack),
            ..Self::default()
        }
    }
}

/// A stack key, compiled against a registry.
#[derive(Debug, Clone)]
struct Program {
    link_types: Vec<LinkType>,
    /// The shortest packet the checks and reads fit in.
    len: usize,
    steps: Vec<Step>,
    /// Absolute byte ranges of the parts, for the fast path.
    reads: Vec<(FieldId, Range<usize>, Option<Range<usize>>)>,
    /// The same key by position in the stack, for walked packets.
    protocols: Vec<ProtocolId>,
    checks: Vec<(usize, FieldId, u64)>,
    parts: Vec<(usize, Part)>,
}

#[derive(Debug, Clone)]
enum Step {
    /// A big-endian number at these bytes is one of these.
    Number { at: Range<usize>, any_of: Vec<u64> },
    /// A big-endian number at these bytes, masked, has this value, or the
    /// packet needs walking.
    Masked {
        at: Range<usize>,
        mask: u64,
        value: u64,
    },
    /// A big-endian number at these bytes is none of these, or the packet
    /// needs walking.
    NotNumber {
        at: Range<usize>,
        none_of: &'static [u64],
    },
    /// A field of the layer that starts here has this value.
    Field {
        id: FieldId,
        start: usize,
        want: u64,
        /// Whether it says which protocol this is, rather than which shape.
        identity: bool,
    },
}

/// What the fast path found.
enum Fast {
    Match,
    /// Not this stack.
    Other,
    /// Maybe this stack, in an unusual shape: walk the packet.
    Unsure,
}

/// Turns a position in a stack of `len` into an index.
fn index(position: isize, len: usize) -> Option<usize> {
    let index = if position < 0 {
        len.checked_sub(position.unsigned_abs())?
    } else {
        position as usize
    };
    (index < len).then_some(index)
}

/// A flag or number as compared by checks.
fn as_number(value: &Value<'_>) -> Option<u64> {
    match value {
        Value::Unsigned(n) => Some(*n),
        Value::Bool(b) => Some(u64::from(*b)),
        _ => None,
    }
}

/// The value of a fixed-position field in a layer starting at `start`, as a
/// number.
fn field_number(data: &[u8], start: usize, id: FieldId) -> Option<u64> {
    let position = id.position()?;
    let layer = data.get(start..)?;
    layer.get(position.clone())?;
    as_number(&(id.decoder())(layer, position))
}

fn big_endian(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0, |n, byte| n << 8 | u64::from(*byte))
}

impl Program {
    /// Compiles a stack key. Panics with the reason if it cannot be.
    fn compile(registry: &Registry, key: &StackKey) -> Self {
        let protocols = &key.protocols;
        let n = protocols.len();
        assert!(n > 0, "a flow key stack needs a protocol");
        let at = |position: isize| {
            index(position, n)
                .unwrap_or_else(|| panic!("position {position} is outside a stack of {n}"))
        };
        let layouts: Vec<Option<Layout>> = protocols
            .iter()
            .map(|p| {
                let dissector = registry
                    .dissector(*p)
                    .unwrap_or_else(|| panic!("`{p}` is not registered"));
                dissector.layout()
            })
            .collect();
        let mut starts = vec![0];
        for (i, layout) in layouts[..n - 1].iter().enumerate() {
            let layout = layout
                .as_ref()
                .unwrap_or_else(|| panic!("`{}` has no fixed layout", protocols[i]));
            starts.push(starts[i] + layout.len);
        }
        let link_types = registry.link_types_for(protocols[0]);
        assert!(
            !link_types.is_empty(),
            "no link-layer type starts with `{}`",
            protocols[0]
        );
        let checks: Vec<(usize, FieldId, u64)> = key
            .checks
            .iter()
            .map(|&(p, id, v)| (at(p), id, v))
            .collect();
        let parts: Vec<(usize, Part)> = key.parts.iter().map(|&(p, part)| (at(p), part)).collect();
        let fixed = |i: usize, id: FieldId| {
            assert!(
                id.is_of(protocols[i]),
                "`{id}` is not a field of `{}`",
                protocols[i]
            );
            id.position()
                .unwrap_or_else(|| panic!("`{id}` has no fixed position"))
        };

        let mut steps = Vec::new();
        for i in 0..n {
            if i > 0 {
                match &layouts[i - 1].as_ref().expect("checked above").next {
                    NextProtocol::Number(bytes, space) => {
                        let any_of = registry.numbers_for(*space, protocols[i]);
                        assert!(
                            !any_of.is_empty(),
                            "nothing leads from `{}` to `{}`",
                            protocols[i - 1],
                            protocols[i]
                        );
                        let start = starts[i - 1];
                        steps.push(Step::Number {
                            at: start + bytes.start..start + bytes.end,
                            any_of,
                        });
                    }
                    NextProtocol::Always(next) => assert_eq!(
                        *next,
                        protocols[i],
                        "`{}` always carries `{next}`",
                        protocols[i - 1]
                    ),
                    NextProtocol::Unknown => assert!(
                        checks.iter().any(|(j, _, _)| *j == i - 1),
                        "`{}` does not say what it carries: check one of its fields",
                        protocols[i - 1]
                    ),
                }
            }
            for &(_, id, want) in checks.iter().filter(|(j, _, _)| *j == i) {
                fixed(i, id);
                steps.push(Step::Field {
                    id,
                    start: starts[i],
                    want,
                    identity: true,
                });
            }
            // A fragment announced anywhere, the last layer included, needs the
            // walk.
            if let Some(layout) = &layouts[i] {
                if let (NextProtocol::Number(bytes, _), false) =
                    (&layout.next, layout.fragments.is_empty())
                {
                    steps.push(Step::NotNumber {
                        at: starts[i] + bytes.start..starts[i] + bytes.end,
                        none_of: layout.fragments,
                    });
                }
            }
            // The last layer's length does not matter, so neither does its shape.
            if i < n - 1 {
                let layout = layouts[i].as_ref().expect("checked above");
                for require in layout.requires {
                    let start = starts[i];
                    steps.push(Step::Masked {
                        at: start + require.at.start..start + require.at.end,
                        mask: require.mask,
                        value: require.value,
                    });
                }
            }
        }
        let absolute = |i: usize, id: FieldId| {
            let position = fixed(i, id);
            starts[i] + position.start..starts[i] + position.end
        };
        let reads = parts
            .iter()
            .map(|&(i, part)| match part {
                Part::One(id) => (id, absolute(i, id), None),
                Part::Pair(a, b) => (a, absolute(i, a), Some(absolute(i, b))),
            })
            .collect::<Vec<_>>();
        let ends = steps.iter().map(|step| match step {
            Step::Number { at, .. } | Step::NotNumber { at, .. } | Step::Masked { at, .. } => {
                at.end
            }
            Step::Field { id, start, .. } => start + id.position().map_or(0, |p| p.end),
        });
        let read_ends = reads
            .iter()
            .flat_map(|(_, a, b)| [Some(a.end), b.as_ref().map(|b| b.end)])
            .flatten();
        let len = ends.chain(read_ends).max().unwrap_or(0);
        Self {
            link_types,
            len,
            steps,
            reads,
            protocols: protocols.clone(),
            checks,
            parts,
        }
    }

    /// Checks whether the key fits at fixed offsets.
    fn run(&self, packet: &Packet<'_>) -> Fast {
        if !self.link_types.contains(&packet.link_type) {
            return Fast::Other;
        }
        let data = packet.data;
        if data.len() < self.len {
            return Fast::Unsure;
        }
        for step in &self.steps {
            match step {
                Step::Number { at, any_of } => {
                    if !any_of.contains(&big_endian(&data[at.clone()])) {
                        return Fast::Other;
                    }
                }
                Step::Masked { at, mask, value } => {
                    if big_endian(&data[at.clone()]) & mask != *value {
                        return Fast::Unsure;
                    }
                }
                Step::NotNumber { at, none_of } => {
                    if none_of.contains(&big_endian(&data[at.clone()])) {
                        return Fast::Unsure;
                    }
                }
                Step::Field {
                    id,
                    start,
                    want,
                    identity,
                } => {
                    if field_number(data, *start, *id) != Some(*want) {
                        return if *identity { Fast::Other } else { Fast::Unsure };
                    }
                }
            }
        }
        Fast::Match
    }

    /// Reads the key of a packet that fits.
    fn read(&self, data: &[u8], builder: &mut KeyBuilder) {
        for (id, a, b) in &self.reads {
            builder.add_part(
                *id,
                Some(&data[a.clone()]),
                b.clone().map(|b| Some(&data[b])),
            );
        }
    }

    /// Tries the key on a walked packet, whose layers start where `layers`
    /// says.
    fn matches(
        &self,
        layers: &[(ProtocolId, usize)],
        data: &[u8],
        builder: &mut KeyBuilder,
    ) -> bool {
        if layers.len() < self.protocols.len()
            || layers.iter().zip(&self.protocols).any(|((p, _), q)| p != q)
        {
            return false;
        }
        for &(i, id, want) in &self.checks {
            if field_number(data, layers[i].1, id) != Some(want) {
                return false;
            }
        }
        let bytes = |i: usize, id: FieldId| {
            let position = id.position()?;
            let start = layers[i].1;
            data.get(start + position.start..start + position.end)
        };
        for &(i, part) in &self.parts {
            match part {
                Part::One(id) => builder.add_part(id, bytes(i, id), None),
                Part::Pair(a, b) => builder.add_part(a, bytes(i, a), Some(bytes(i, b))),
            }
        }
        true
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
    keys: Vec<FlowKey>,
    /// The stack keys among `keys`, compiled.
    programs: Vec<Option<Program>>,
    fast: bool,
    seed: Option<u64>,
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
            keys: Vec::new(),
            programs: Vec::new(),
            fast: true,
            seed: None,
            reassembly: Some(ReassemblyLimits::default()),
        }
    }

    /// Sets the number of workers. With one, no threads are started.
    pub fn workers(mut self, workers: usize) -> Self {
        self.workers = workers.max(1);
        self
    }

    /// Sets how packets are distributed: by one key.
    ///
    /// # Panics
    ///
    /// Like [`flow_keys`](Self::flow_keys).
    pub fn flow_key(self, key: impl Into<FlowKey>) -> Self {
        self.flow_keys([key.into()])
    }

    /// Sets how packets are distributed: by the first of these keys that fits
    /// a packet. Packets that fit none go to any worker.
    ///
    /// # Panics
    ///
    /// If a key uses a field that its protocol does not list as a key, since
    /// that could split a connection between workers, or if a stack key cannot
    /// be compiled; the message says why.
    pub fn flow_keys(mut self, keys: impl IntoIterator<Item = FlowKey>) -> Self {
        let keys: Vec<FlowKey> = keys.into_iter().collect();
        for key in &keys {
            for id in key.ids() {
                assert!(
                    !self.registry.rules_out(id),
                    "flow key on `{id}`, which is not a key"
                );
            }
        }
        self.programs = keys
            .iter()
            .map(|key| {
                key.stack
                    .as_ref()
                    .map(|stack| Program::compile(&self.registry, stack))
            })
            .collect();
        self.keys = keys;
        self
    }

    /// Turns reading stack keys at fixed offsets on or off. Off, every packet
    /// is walked layer by layer; the result is the same, only slower. For
    /// checking and measuring.
    pub fn fixed_offsets(mut self, on: bool) -> Self {
        self.fast = on;
        self
    }

    /// Hashes keys with this seed instead of a random one, so that runs can be
    /// compared. Traffic could then be crafted to land on one worker, so leave
    /// it random otherwise.
    pub fn seed(mut self, seed: u64) -> Self {
        self.seed = Some(seed);
        self
    }

    /// The worker each packet would go to, or `None` for fragments held back
    /// at that moment. For checking how keys spread traffic.
    pub fn assignments<'p>(
        &self,
        packets: impl IntoIterator<Item = Packet<'p>>,
    ) -> Vec<Option<usize>> {
        let mut distributor = self.distributor::<()>();
        let mut ready = Vec::new();
        packets
            .into_iter()
            .map(|packet| distributor.assign(&packet, || (), &mut ready))
            .collect()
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
        let seed = self
            .seed
            .unwrap_or_else(|| RandomState::new().hash_one(std::process::id()));
        Distributor::new(self, seed, timeout.unwrap_or(STEERING_TIMEOUT))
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
    keys: &'r [FlowKey],
    programs: &'r [Option<Program>],
    fast: bool,
    workers: usize,
    seed: u64,
    /// How many layers the walk must reach, for stack keys.
    deepest: usize,
    /// Whether some key needs the walk to go on as far as the packet does.
    unbounded: bool,
    keys_found: Vec<Field<'static>>,
    layers: Vec<(ProtocolId, usize)>,
    selectors: Vec<Selector>,
    custom: Vec<(KeyBuilder, bool)>,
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
    fn new(parallel: &'r Parallel, seed: u64, timeout: Duration) -> Self {
        let deepest = parallel
            .keys
            .iter()
            .filter_map(|key| key.stack.as_ref())
            .map(|stack| stack.protocols.len())
            .max()
            .unwrap_or(0);
        // Field keys stop where they say; custom ones say as they go.
        let unbounded = parallel
            .keys
            .iter()
            .any(|key| key.stack.is_none() && (key.custom.is_some() || key.stop_after.is_empty()));
        Self {
            registry: &parallel.registry,
            keys: &parallel.keys,
            programs: &parallel.programs,
            fast: parallel.fast,
            workers: parallel.workers,
            seed,
            deepest,
            unbounded,
            keys_found: Vec::new(),
            layers: Vec::new(),
            selectors: Vec::new(),
            custom: Vec::new(),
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
        if self.fast {
            for program in self.programs {
                let Some(program) = program else {
                    break;
                };
                match program.run(packet) {
                    Fast::Match => {
                        let mut builder = KeyBuilder::new(self.seed);
                        program.read(packet.data, &mut builder);
                        return Some(self.choose(&builder));
                    }
                    Fast::Other => {}
                    Fast::Unsure => break,
                }
            }
        }
        let (seen, builder) = self.walk(packet);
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

    /// Walks the packet as far as the keys need, then builds the first key
    /// that fits. For a later fragment that fits none, builds one from the keys
    /// found, so that its pieces stay together.
    fn walk(&mut self, packet: &Packet<'_>) -> (Seen, KeyBuilder) {
        let mut keys = Keys(recycle(std::mem::take(&mut self.keys_found)));
        self.layers.clear();
        self.custom.clear();
        for key in self.keys {
            if key.custom.is_some() {
                self.custom.push((KeyBuilder::new(self.seed), false));
            }
        }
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
            self.layers.push((protocol, range.start));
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
            if !self.custom.is_empty() {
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
                let customs = self.keys.iter().filter_map(|key| key.custom.as_ref());
                for (custom, (builder, done)) in customs.zip(&mut self.custom) {
                    if !*done && custom(&layer, builder) == Walk::Stop {
                        *done = true;
                    }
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
            if layer_data.get(payload.clone()).is_none() || self.walked_enough(protocol) {
                break;
            }
            parent = Some(protocol);
            range = range.start + payload.start..range.start + payload.end;
        }
        let builder = self.build(&keys, data, &seen);
        self.keys_found = recycle(keys.0);
        (seen, builder)
    }

    /// Whether no key needs layers beyond this one.
    fn walked_enough(&self, protocol: ProtocolId) -> bool {
        if self.layers.len() < self.deepest {
            return false;
        }
        let customs_done = self.custom.iter().all(|(_, done)| *done);
        let field_keys_done = self
            .keys
            .iter()
            .filter(|key| key.stack.is_none() && key.custom.is_none())
            .all(|key| key.stop_after.contains(&protocol));
        !self.unbounded || (customs_done && field_keys_done)
    }

    /// The first key that fits the walked packet.
    fn build(&mut self, keys: &Keys<'_>, data: &[u8], seen: &Seen) -> KeyBuilder {
        let mut customs = std::mem::take(&mut self.custom).into_iter();
        for (key, program) in self.keys.iter().zip(self.programs) {
            let mut builder = KeyBuilder::new(self.seed);
            if let Some(program) = program {
                if program.matches(&self.layers, data, &mut builder) {
                    return builder;
                }
            } else if key.custom.is_some() {
                let (custom, _) = customs.next().expect("one per custom key");
                if !custom.empty {
                    return custom;
                }
            } else {
                add_parts(key, keys, data, &mut builder);
                if !builder.empty {
                    return builder;
                }
            }
        }
        let mut builder = KeyBuilder::new(self.seed);
        if matches!(seen, Seen::Later(_)) {
            for field in &keys.0 {
                builder.add_part(field.id(), data.get(field.range()), None);
            }
        }
        builder
    }
}

/// Adds a field key's fields, as their raw bytes.
fn add_parts(key: &FlowKey, keys: &Keys<'_>, data: &[u8], builder: &mut KeyBuilder) {
    let bytes = |id: FieldId| {
        let mut matches = keys.0.iter().filter(|field| field.id() == id);
        let field = if key.innermost {
            matches.next_back()
        } else {
            matches.next()
        };
        field.and_then(|field| data.get(field.range()))
    };
    for part in &key.parts {
        match *part {
            Part::One(id) => builder.add_part(id, bytes(id), None),
            Part::Pair(a, b) => builder.add_part(a, bytes(a), Some(bytes(b))),
        }
    }
}
