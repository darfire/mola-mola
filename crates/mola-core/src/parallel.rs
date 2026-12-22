//! Analysis on several threads. One thread distributes packets by flow, and
//! each worker analyzes its share.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::hash::{BuildHasher, Hash, Hasher, RandomState};
use std::ops::Range;
use std::sync::mpsc::{Receiver, Sender, SyncSender, channel, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crate::capture::{Pulled, pull};
use crate::event::FieldSource;
use crate::events::{Slot, States};
use crate::graph::Matching;
use crate::keys::Key;
use crate::mola::{Live, OTHER, Setup, TAKEN, layer_value, recycle};
use crate::panics;
use crate::plan::{Needs, Plan};
use crate::stats::{Board, Metrics};
use crate::{
    BuildError, Capture, CaptureRun, Field, FieldId, Fragment, FragmentKey, Graph, Keys, Layer,
    LayerContext, Layout, LinkType, MAX_LAYERS, Next, NextProtocol, Packet, ProbeContext,
    ProtocolId, Registry, Selector, TapHandle, Timestamp, Value,
};

/// Which fields decide the worker that a packet goes to. Packets with the same
/// values always go to the same worker, in the order they were captured.
///
/// Built from [keys](crate::PacketDissector::keys), so that the packets of one
/// connection agree. There are three kinds:
///
/// - [`DistributionKey::stack`]: the keys of the layers of a stack of protocols,
///   some of them optional, read at fixed offsets when the headers have their usual
///   shape. The fastest.
/// - [`DistributionKey::new`]: fields wherever the packet has them, found by walking
///   its layers.
/// - [`DistributionKey::custom`]: a function that sees each layer.
///
/// Fields that a packet lacks are left out; a packet that matches no key at
/// all goes to any worker.
///
/// ```
/// use mola_core::{FieldId, DistributionKey, ProtocolId, decode, field};
///
/// const UDP: ProtocolId = ProtocolId::new("udp");
/// const SRC_PORT: FieldId = field!(FieldId::new(UDP, "src_port", decode::unsigned).at(0..2));
/// const DST_PORT: FieldId = field!(FieldId::new(UDP, "dst_port", decode::unsigned).at(2..4));
///
/// // Both directions of a conversation go to the same worker.
/// let key = DistributionKey::new().pair(SRC_PORT, DST_PORT).stop_after([UDP]);
/// # let _ = key;
/// ```
#[derive(Clone, Default)]
pub struct DistributionKey {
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

/// Whether a [`DistributionKey::custom`] function wants to see further layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Walk {
    /// Look at the next layer, if there is one.
    Continue,
    /// The key is complete.
    Stop,
}

/// Collects the values of a distribution key.
pub struct KeyBuilder {
    hasher: KeyHasher,
    empty: bool,
}

use crate::hash::SeededHasher as KeyHasher;

impl KeyBuilder {
    fn new(seed: u64) -> Self {
        Self {
            hasher: KeyHasher::new(seed),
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

impl DistributionKey {
    /// An empty key, to add fields to. As it is, it sends packets to any worker.
    pub fn new() -> Self {
        Self::default()
    }

    /// A key for packets of a stack of protocols, outermost first, made one layer
    /// after the other: `DistributionKey::stack().start(ETHERNET).unkeyed().maybe(VLAN)`
    /// `.unkeyed().then(IPV4).then(TCP)`. Each layer adds its
    /// [keys](crate::PacketDissector::keys), such as addresses and ports, unless it is
    /// [unkeyed](StackKey::unkeyed), those that swap between the two directions of a
    /// conversation in one order, so that both go to the same worker. More layers may
    /// follow the stack's last one.
    ///
    /// It compiles to masks over the packet's first bytes, for headers of their usual
    /// shape; packets with other shapes, such as IPv4 with options, or fragments, are
    /// walked layer by layer instead, with the same result. Every protocol but the
    /// last needs a [`Layout`](crate::Layout), and keys at fixed positions.
    ///
    /// Fixed offsets check the layout, not everything a dissector checks: a
    /// packet that a dissector would reject as malformed, such as an IPv4
    /// total length shorter than its header, may go to a different worker
    /// than the walk would choose. Well-formed packets go to the same one.
    pub fn stack() -> StackKey {
        StackKey::default()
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
        self.parts
            .iter()
            .flat_map(|part| match *part {
                Part::One(id) => [Some(id), None],
                Part::Pair(a, b) => [Some(a), Some(b)],
            })
            .flatten()
    }
}

impl fmt::Debug for DistributionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DistributionKey")
            .field("parts", &self.parts)
            .field("innermost", &self.innermost)
            .field("stop_after", &self.stop_after)
            .field("custom", &self.custom.is_some())
            .field("stack", &self.stack)
            .finish()
    }
}

/// A distribution key for packets of one stack of protocols, made by
/// [`DistributionKey::stack`]: each layer, outermost first, and whether it is part of
/// the key.
#[derive(Debug, Clone, Default)]
pub struct StackKey {
    layers: Vec<StackLayer>,
}

#[derive(Debug, Clone)]
struct StackLayer {
    protocol: ProtocolId,
    optional: bool,
    keyed: bool,
    checks: Vec<(FieldId, Value<'static>)>,
}

/// Most stacks that one stack key stands for, with and without its optional layers.
const MAX_STACKS: usize = 64;

impl StackKey {
    /// The first layer.
    ///
    /// # Panics
    ///
    /// If the stack has a layer already.
    pub fn start(self, protocol: ProtocolId) -> Self {
        assert!(self.layers.is_empty(), "a stack starts once");
        self.then(protocol)
    }

    /// A layer of this protocol next.
    pub fn then(self, protocol: ProtocolId) -> Self {
        self.add(protocol, false)
    }

    /// A layer of this protocol next, or none, such as a VLAN tag. The key stands for
    /// both stacks, the one with the layer first.
    pub fn maybe(self, protocol: ProtocolId) -> Self {
        self.add(protocol, true)
    }

    fn add(mut self, protocol: ProtocolId, optional: bool) -> Self {
        self.layers.push(StackLayer {
            protocol,
            optional,
            keyed: true,
            checks: Vec::new(),
        });
        self
    }

    /// Leaves the last layer's keys out, such as MAC addresses, which differ from one
    /// capture point to the other.
    ///
    /// # Panics
    ///
    /// If there is no layer yet.
    pub fn unkeyed(mut self) -> Self {
        self.last().keyed = false;
        self
    }

    /// The last layer must have this value in a field at a fixed position. Needed
    /// after a protocol whose header does not say what follows, such as UDP before
    /// VXLAN. Flags count as 0 or 1.
    ///
    /// # Panics
    ///
    /// If there is no layer yet.
    pub fn with(mut self, field: FieldId, value: impl Into<Value<'static>>) -> Self {
        self.last().checks.push((field, value.into()));
        self
    }

    fn last(&mut self) -> &mut StackLayer {
        self.layers.last_mut().expect("a stack starts with a layer")
    }

    /// Each stack that the key stands for, with and without each optional layer, in
    /// that order.
    fn expand(&self) -> Vec<Vec<&StackLayer>> {
        let mut stacks = vec![Vec::new()];
        for layer in &self.layers {
            stacks = stacks
                .into_iter()
                .flat_map(|stack: Vec<&StackLayer>| {
                    let mut with = stack.clone();
                    with.push(layer);
                    if layer.optional {
                        vec![with, stack]
                    } else {
                        vec![with]
                    }
                })
                .collect();
        }
        stacks.retain(|stack| !stack.is_empty());
        assert!(
            !stacks.is_empty(),
            "a distribution key stack needs a protocol"
        );
        assert!(
            stacks.len() <= MAX_STACKS,
            "a distribution key stack stands for more than {MAX_STACKS} stacks"
        );
        stacks
    }
}

impl From<StackKey> for DistributionKey {
    fn from(stack: StackKey) -> Self {
        Self {
            stack: Some(stack),
            ..Self::default()
        }
    }
}

/// One stack of a stack key, compiled against a registry: masks over the first bytes
/// of a packet.
#[derive(Debug, Clone)]
struct Program {
    link_types: Vec<LinkType>,
    /// The shortest packet the masks and reads fit in.
    len: usize,
    /// Each 8 bytes that have something to check, by where they start, big-endian:
    /// what says which protocols these are, and what says that their headers have
    /// their usual shape.
    words: Vec<(usize, Word)>,
    /// Fields that must have a value, by where their layer starts; they say which
    /// protocols these are.
    checks: Vec<(usize, FieldId, u64)>,
    /// Numbers that announce a fragment, which the walk must see.
    fragments: Vec<(Range<usize>, &'static [u64])>,
    /// Where the first layer says what the second is, and what it says.
    head: Option<(Range<usize>, u64)>,
    /// Whether it is the first of its stack's programs, which differ only in the
    /// numbers that a walk does not look at.
    walked: bool,
    /// Absolute byte ranges of the parts, for the fast path.
    reads: Vec<(FieldId, Range<usize>, Option<Range<usize>>)>,
    /// The same key by layer, for walked packets.
    protocols: Vec<ProtocolId>,
    /// Where they start, for the fast path.
    starts: Vec<usize>,
    layer_checks: Vec<(usize, FieldId, u64)>,
    parts: Vec<(usize, Part)>,
}

/// The programs of the stack keys that come first, by link type and by the number
/// that their first layer gives the second, such as an EtherType, so that a packet
/// tries only those that can fit it, in their order. One left out would find another
/// number at a place that the first layer's shape does not change.
#[derive(Debug, Default)]
struct Index {
    links: Vec<(LinkType, Lookup)>,
}

/// The programs of one link type.
#[derive(Debug, Default)]
struct Lookup {
    /// Where all of them find the number, if they do at one place.
    at: Option<Range<usize>>,
    by_number: Vec<(u64, Vec<(usize, usize)>)>,
    /// All of them, for packets too short to have the number, or if they do not
    /// find it at one place.
    all: Vec<(usize, usize)>,
}

impl Index {
    /// Indexes the programs of the stack keys before the first other key.
    fn new(programs: &[Vec<Program>]) -> Self {
        let mut index = Self::default();
        let leading = programs.iter().take_while(|programs| !programs.is_empty());
        for (i, programs) in leading.enumerate() {
            for (j, program) in programs.iter().enumerate() {
                for link in &program.link_types {
                    let lookup = match index.links.iter().position(|(l, _)| l == link) {
                        Some(at) => &mut index.links[at].1,
                        None => {
                            let at = program.head.as_ref().map(|(at, _)| at.clone());
                            let lookup = Lookup {
                                at,
                                ..Lookup::default()
                            };
                            index.links.push((*link, lookup));
                            &mut index.links.last_mut().expect("just pushed").1
                        }
                    };
                    lookup.all.push((i, j));
                    match &program.head {
                        Some((at, number)) if lookup.at.as_ref() == Some(at) => {
                            match lookup.by_number.iter_mut().find(|(n, _)| n == number) {
                                Some((_, those)) => those.push((i, j)),
                                None => lookup.by_number.push((*number, vec![(i, j)])),
                            }
                        }
                        _ => lookup.at = None,
                    }
                }
            }
        }
        index
    }

    /// The programs that a packet can fit, in their order.
    fn candidates(&self, link: LinkType, data: &[u8]) -> &[(usize, usize)] {
        let Some((_, lookup)) = self.links.iter().find(|(l, _)| *l == link) else {
            return &[];
        };
        let Some(at) = &lookup.at else {
            return &lookup.all;
        };
        let Some(bytes) = data.get(at.clone()) else {
            return &lookup.all;
        };
        let number = big_endian(bytes);
        let found = lookup.by_number.iter().find(|(n, _)| *n == number);
        found.map_or(&[], |(_, those)| those)
    }
}

/// Eight bytes of a packet: a mask and a value for which protocols these are, and
/// another for the usual shape of their headers.
#[derive(Debug, Clone, Copy, Default)]
struct Word {
    protocol: (u64, u64),
    shape: (u64, u64),
}

/// Bits that must have a value, byte by byte.
#[derive(Debug, Clone, Default)]
struct Bytes {
    mask: Vec<u8>,
    value: Vec<u8>,
}

impl Bytes {
    /// The big-endian number at `at`, masked, must be `value`.
    fn set(&mut self, at: Range<usize>, mask: u64, value: u64) {
        if self.mask.len() < at.end {
            self.mask.resize(at.end, 0);
            self.value.resize(at.end, 0);
        }
        let width = at.len();
        for (j, i) in at.enumerate() {
            let shift = 8 * (width - 1 - j);
            let (m, v) = (
                (mask >> shift) as u8,
                (value >> shift) as u8 & (mask >> shift) as u8,
            );
            assert!(
                self.mask[i] & m & (self.value[i] ^ v) == 0,
                "a distribution key stack wants two values of byte {i}"
            );
            self.mask[i] |= m;
            self.value[i] |= v;
        }
    }

    /// Byte `i`'s mask and value, none past the end.
    fn at(&self, i: usize) -> (u8, u8) {
        (
            self.mask.get(i).copied().unwrap_or(0),
            self.value.get(i).copied().unwrap_or(0),
        )
    }
}

/// A mask of every bit of `width` bytes.
fn all(width: usize) -> u64 {
    if width >= 8 {
        u64::MAX
    } else {
        (1 << (8 * width)) - 1
    }
}

/// Eight bytes from `start`, big-endian, with zeros past the end.
fn word(data: &[u8], start: usize) -> u64 {
    match data.get(start..start + 8) {
        Some(bytes) => u64::from_be_bytes(bytes.try_into().expect("8 bytes")),
        None => {
            let mut bytes = [0; 8];
            let rest = data.get(start..).unwrap_or_default();
            bytes[..rest.len()].copy_from_slice(rest);
            u64::from_be_bytes(bytes)
        }
    }
}

/// What the fast path found.
enum Fast {
    Match,
    /// Not this stack.
    Other,
    /// Maybe this stack, in an unusual shape: walk the packet.
    Unsure,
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

pub(crate) fn big_endian(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0, |n, byte| n << 8 | u64::from(*byte))
}

impl Program {
    /// Compiles each stack of a stack key. Panics with the reason if one cannot be.
    fn compile_key(registry: &Registry, key: &StackKey) -> Vec<Self> {
        let stacks = key.expand();
        stacks
            .iter()
            .flat_map(|stack| Self::compile(registry, stack))
            .collect()
    }

    /// Compiles one stack: a program for each number that can announce each of its
    /// layers.
    fn compile(registry: &Registry, stack: &[&StackLayer]) -> Vec<Self> {
        let protocols: Vec<ProtocolId> = stack.iter().map(|layer| layer.protocol).collect();
        let n = protocols.len();
        let dissector = |p: ProtocolId| {
            registry
                .dissector(p)
                .unwrap_or_else(|| panic!("`{p}` is not registered"))
        };
        let layouts: Vec<Option<Layout>> =
            protocols.iter().map(|p| dissector(*p).layout()).collect();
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
        let fixed = |i: usize, id: FieldId| {
            assert!(
                id.is_of(protocols[i]),
                "`{id}` is not a field of `{}`",
                protocols[i]
            );
            id.position()
                .unwrap_or_else(|| panic!("`{id}` has no fixed position"))
        };
        let mut layer_checks = Vec::new();
        for (i, layer) in stack.iter().enumerate() {
            for (id, value) in &layer.checks {
                let want = as_number(value)
                    .unwrap_or_else(|| panic!("`{id}` can only be checked against a number"));
                fixed(i, *id);
                layer_checks.push((i, *id, want));
            }
        }
        // Each keyed layer's keys: the pairs that swap between directions, then the
        // others.
        let mut parts = Vec::new();
        for (i, layer) in stack.iter().enumerate().filter(|(_, layer)| layer.keyed) {
            let dissector = dissector(layer.protocol);
            let pairs = dissector.endpoints();
            parts.extend(pairs.iter().map(|&(a, b)| (i, Part::Pair(a, b))));
            let in_pairs = |id: &FieldId| pairs.iter().any(|(a, b)| a == id || b == id);
            let others = dissector.keys().iter().filter(|id| !in_pairs(id));
            parts.extend(others.map(|&id| (i, Part::One(id))));
        }

        let mut shape = Bytes::default();
        let mut numbers = Vec::new();
        let mut fragments = Vec::new();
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
                        numbers.push((start + bytes.start..start + bytes.end, any_of, i));
                    }
                    NextProtocol::Always(next) => assert_eq!(
                        *next,
                        protocols[i],
                        "`{}` always carries `{next}`",
                        protocols[i - 1]
                    ),
                    NextProtocol::AnyOf(..) | NextProtocol::Unknown => assert!(
                        layer_checks.iter().any(|(j, _, _)| *j == i - 1),
                        "`{}` does not say what it carries: check one of its fields",
                        protocols[i - 1]
                    ),
                }
            }
            // A fragment announced anywhere, the last layer included, needs the
            // walk.
            if let Some(layout) = &layouts[i] {
                if let (NextProtocol::Number(bytes, _), false) =
                    (&layout.next, layout.fragments.is_empty())
                {
                    let at = starts[i] + bytes.start..starts[i] + bytes.end;
                    fragments.push((at, layout.fragments));
                }
            }
            // The last layer's length does not matter, so neither does its shape.
            if i < n - 1 {
                let layout = layouts[i].as_ref().expect("checked above");
                for require in layout.requires {
                    let start = starts[i];
                    let at = start + require.at.start..start + require.at.end;
                    shape.set(at, require.mask, require.value);
                }
            }
        }
        let checks: Vec<(usize, FieldId, u64)> = layer_checks
            .iter()
            .map(|&(i, id, want)| (starts[i], id, want))
            .collect();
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
        let ends = [shape.mask.len()].into_iter();
        let ends = ends.chain(numbers.iter().map(|(at, _, _)| at.end));
        let ends = ends.chain(fragments.iter().map(|(at, _)| at.end));
        let ends = ends.chain(
            checks
                .iter()
                .map(|(start, id, _)| start + id.position().map_or(0, |p| p.end)),
        );
        let read_ends = reads
            .iter()
            .flat_map(|(_, a, b)| [Some(a.end), b.as_ref().map(|b| b.end)])
            .flatten();
        let len = ends.chain(read_ends).max().unwrap_or(0);

        // A program for each choice of the numbers that announce the layers.
        let mut choices: Vec<Vec<u64>> = vec![Vec::new()];
        for (_, any_of, _) in &numbers {
            choices = choices
                .into_iter()
                .flat_map(|choice| {
                    any_of.iter().map(move |number| {
                        let mut choice = choice.clone();
                        choice.push(*number);
                        choice
                    })
                })
                .collect();
        }
        choices
            .into_iter()
            .enumerate()
            .map(|(c, choice)| {
                let mut protocol = Bytes::default();
                for ((at, _, _), number) in numbers.iter().zip(&choice) {
                    protocol.set(at.clone(), all(at.len()), *number);
                }
                let head = match (numbers.first(), choice.first()) {
                    (Some((at, _, 1)), Some(number)) => Some((at.clone(), *number)),
                    _ => None,
                };
                let pack = |bytes: &Bytes, start: usize| {
                    (0..8).fold((0, 0), |(mask, value), j| {
                        let (m, v) = bytes.at(start + j);
                        (mask << 8 | u64::from(m), value << 8 | u64::from(v))
                    })
                };
                let words = (0..len.div_ceil(8))
                    .map(|w| {
                        let word = Word {
                            protocol: pack(&protocol, 8 * w),
                            shape: pack(&shape, 8 * w),
                        };
                        (8 * w, word)
                    })
                    .filter(|(_, word)| word.protocol.0 | word.shape.0 != 0)
                    .collect();
                Self {
                    link_types: link_types.clone(),
                    len,
                    words,
                    checks: checks.clone(),
                    fragments: fragments.clone(),
                    head,
                    walked: c == 0,
                    reads: reads.clone(),
                    protocols: protocols.clone(),
                    starts: starts.clone(),
                    layer_checks: layer_checks.clone(),
                    parts: parts.clone(),
                }
            })
            .collect()
    }

    /// Checks whether the key fits at fixed offsets. What fails first decides: bytes
    /// further on are only where they are said to be if the headers before them have
    /// their usual shape.
    fn run(&self, packet: &Packet<'_>) -> Fast {
        if !self.link_types.contains(&packet.link_type) {
            return Fast::Other;
        }
        let data = packet.data;
        if data.len() < self.len {
            return Fast::Unsure;
        }
        // The first byte that rules this stack out, and the first that needs the walk.
        let (mut other, mut unsure) = (usize::MAX, usize::MAX);
        for &(start, word) in &self.words {
            let bytes = self::word(data, start);
            let first = |(mask, value): (u64, u64)| {
                let diff = (bytes ^ value) & mask;
                (diff != 0).then(|| start + diff.leading_zeros() as usize / 8)
            };
            let (protocol, shape) = (first(word.protocol), first(word.shape));
            if protocol.is_some() || shape.is_some() {
                other = protocol.unwrap_or(usize::MAX);
                unsure = shape.unwrap_or(usize::MAX);
                break;
            }
        }
        for &(start, id, want) in &self.checks {
            if field_number(data, start, id) != Some(want) {
                let at = start + id.position().map_or(0, |p| p.start);
                other = other.min(at);
            }
        }
        for (at, none_of) in &self.fragments {
            if none_of.contains(&big_endian(&data[at.clone()])) {
                unsure = unsure.min(at.start);
            }
        }
        match (unsure <= other, other) {
            (true, _) if unsure != usize::MAX => Fast::Unsure,
            (_, usize::MAX) => Fast::Match,
            _ => Fast::Other,
        }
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
        for &(i, id, want) in &self.layer_checks {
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

/// Packets that share one buffer, such as a chunk read from a file. Workers
/// read them from the block itself, so nothing is copied. See [`Capture`].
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

impl PacketBlock for Vec<Packet<'_>> {
    fn len(&self) -> usize {
        self.as_slice().len()
    }

    fn packet(&self, index: usize) -> Packet<'_> {
        self[index]
    }
}

/// A [`Mola`](crate::Mola) on several threads, made by
/// [`Builder::parallel`](crate::Builder::parallel).
///
/// A distributor on the calling thread decides each packet's worker by its
/// [`DistributionKey`]. Workers call the same callbacks, each with a state of its own, so
/// nothing needs a lock; the states are merged after the run. The limits hold for
/// all workers together.
///
/// Each worker sees its packets in capture order, except that a fragment
/// which arrived before the first piece of its payload waits for that piece.
/// Across workers there is no order.
///
/// The pieces of a fragmented payload go where its first piece goes, which is
/// where the first piece's key says: the same worker as the rest of its
/// conversation.
pub struct Parallel<S> {
    setup: Setup<S>,
    workers: usize,
    keys: Vec<DistributionKey>,
    /// The stack keys among `keys`, compiled.
    programs: Vec<Vec<Program>>,
    index: Index,
    only: Option<Only>,
    fast: bool,
    seed: Option<u64>,
    /// Where runs write what they did.
    board: Arc<Board>,
    /// The states of the taps after the last run, by worker.
    taps: Mutex<Vec<Vec<Slot>>>,
}

/// Which packets to distribute at all.
struct Only {
    /// Whether it is the union of the taps' filters, rather than one of its own.
    union: bool,
    plan: Plan,
    /// For each program of each stack key, the shortest packet its filter fields fit
    /// in, or `None` if some need the walk.
    fits: Vec<Vec<Option<usize>>>,
}

impl Only {
    /// Decides a packet that fits the stack key `program`, at its fixed offsets,
    /// if the key's layers are enough to tell.
    fn decide(
        &self,
        (i, j): (usize, usize),
        program: &Program,
        data: &[u8],
        matching: &mut Matching,
    ) -> Option<bool> {
        if data.len() < self.fits[i][j]? {
            return None;
        }
        let graphs = self.plan.graphs();
        matching.start(graphs);
        for (protocol, start) in program.protocols.iter().zip(&program.starts) {
            let layer = &data[*start..];
            let read = |id: FieldId| {
                let position = id.position()?;
                layer.get(position.clone())?;
                Some((id.decoder())(layer, position))
            };
            matching.advance(graphs, *protocol, &read, None);
            if let Some(decided) = matching.decided(graphs) {
                return Some(decided);
            }
        }
        None
    }
}

/// The shortest packet that the fields `graphs` test in the layers of
/// `program` fit in, or `None` if one of them has no fixed position.
fn fits(program: &Program, graphs: &[Graph]) -> Option<usize> {
    let mut len = 0;
    let fields: Vec<FieldId> = graphs
        .iter()
        .flat_map(Graph::fields)
        .map(|(_, f)| f)
        .collect();
    for (protocol, start) in program.protocols.iter().zip(&program.starts) {
        for field in fields.iter().filter(|f| f.is_of(*protocol)) {
            len = len.max(start + field.position()?.end);
        }
    }
    Some(len)
}

/// Packets handed to a worker at once.
const BATCH: usize = 256;
/// Messages that can wait for each worker.
const QUEUE: usize = 8;
/// How often idle workers are told the time, so that their timeouts fire.
const TICK_EVERY: u64 = 1 << 16;
/// The same, in nanoseconds of capture time.
const TICK_AFTER: i64 = 1_000_000_000;
/// Most fragments held while waiting for the first piece of their payload.
const MAX_HELD: usize = 4096;
/// Most bytes of them that are copied, without a limit for everything.
const MAX_HELD_BYTES: usize = 8 << 20;
/// Most fragmented payloads whose worker is remembered, without a limit for
/// everything.
const MAX_STEERED: usize = 1 << 16;
/// What remembering one takes: places in a table and in a queue, which can have twice
/// the room that they need, and for a moment take half of that again.
const STEERED: usize =
    4 * size_of::<(Id, (Option<usize>, Option<Timestamp>))>() + 3 * size_of::<Id>();
/// What a fragment that is held takes besides its bytes.
const HELD: usize = 512;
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
    Copy(PacketCopy),
    Tick(Timestamp),
}

/// A packet the distributor holds back. One in a block is copied, so as not to keep
/// the whole block, which its source may be waiting for.
enum Held<'p> {
    Packet(Packet<'p>),
    Copy(PacketCopy),
}

/// A packet with bytes of its own.
struct PacketCopy {
    /// Without its bytes.
    packet: Packet<'static>,
    data: Box<[u8]>,
}

impl PacketCopy {
    fn new(packet: &Packet<'_>) -> Self {
        Self {
            packet: Packet {
                data: &[],
                ..*packet
            },
            data: packet.data.into(),
        }
    }

    fn packet(&self) -> Packet<'_> {
        Packet {
            data: &self.data,
            ..self.packet
        }
    }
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

impl<S> Parallel<S> {
    pub(crate) fn new(
        setup: Setup<S>,
        workers: usize,
        keys: Vec<DistributionKey>,
    ) -> Result<Self, BuildError> {
        if keys.is_empty() {
            return Err(BuildError::NoDistributionKey);
        }
        // Other fields could split a connection between workers.
        let not_key = |id: &FieldId| setup.registry.rules_out(*id);
        if let Some(id) = keys.iter().flat_map(DistributionKey::ids).find(not_key) {
            return Err(BuildError::NotAKey(id));
        }
        let compile = |stack| Program::compile_key(&setup.registry, stack);
        let programs: Vec<_> = keys
            .iter()
            .map(|key| key.stack.as_ref().map(compile).unwrap_or_default())
            .collect();
        let mut keys = keys;
        if setup.catches {
            for custom in keys.iter_mut().filter_map(|key| key.custom.as_mut()) {
                let function = Arc::clone(custom);
                *custom =
                    Arc::new(move |layer, key| panics::distribution_key(|| function(layer, key)));
            }
        }
        let mut parallel = Self {
            index: Index::new(&programs),
            programs,
            setup,
            board: Board::new(workers.max(1)),
            workers: workers.max(1),
            keys,
            only: None,
            fast: true,
            seed: None,
            taps: Mutex::new(Vec::new()),
        };
        if let Some(union) = parallel.setup.union() {
            let union = union.to_vec();
            parallel.only = Some(parallel.only(union, true)?);
        }
        Ok(parallel)
    }

    /// Hands only packets that match to the workers. The rest costs no more than
    /// the distributor's look at it. Replaces any earlier filter.
    ///
    /// A packet in a usual shape for a [stack key](DistributionKey::stack) is judged at
    /// fixed offsets if the key's layers are enough to tell and the fields tested
    /// there have fixed positions. Other packets are walked layer by layer.
    ///
    /// Matches as [`Builder::filter`](crate::Builder::filter) does, except for
    /// fragments: those follow the first piece of their payload. Pieces that
    /// cannot be judged are let through, so use both filters if that matters.
    /// Packets with malformed lengths can be judged differently too, as stack keys
    /// do not check those.
    ///
    /// Without it, if every [tap](crate::Tap) with callbacks has a filter,
    /// the application's own included, packets that none of them can take are not
    /// distributed. Workers still apply each filter.
    pub fn distribute_only<G: Into<Graph>>(
        mut self,
        graphs: impl IntoIterator<Item = G>,
    ) -> Result<Self, BuildError> {
        let graphs: Vec<_> = graphs.into_iter().map(Into::into).collect();
        self.only = Some(self.only(graphs, false)?);
        Ok(self)
    }

    fn only(&self, graphs: Vec<Graph>, union: bool) -> Result<Only, BuildError> {
        let registry = &self.setup.registry;
        let stops = registry.entries().iter().zip(&self.setup.plan.stop);
        let needs = Needs {
            stop: stops
                .filter(|(_, s)| **s)
                .map(|(e, _)| e.protocol)
                .collect(),
            ..Needs::default()
        };
        let plan = Plan::new(registry, Some(&graphs), &needs)?;
        let fits = self
            .programs
            .iter()
            .map(|programs| programs.iter().map(|p| fits(p, &graphs)).collect());
        let fits = fits.collect();
        Ok(Only { union, plan, fits })
    }

    /// The states of a tap after the last run, in worker order: none before
    /// one.
    ///
    /// # Panics
    ///
    /// If they were taken already, or the handle is of another engine.
    pub fn take<C: 'static>(&self, tap: TapHandle<C>) -> Vec<C> {
        let mut taps = self.taps.lock().unwrap_or_else(PoisonError::into_inner);
        let slots = taps.iter_mut().map(|slots| slots.get_mut(tap.index));
        let states: Vec<_> = slots
            .map(|slot| slot.and_then(Option::take).expect(TAKEN))
            .collect();
        let typed = states
            .into_iter()
            .map(|state| state.downcast::<C>().map(|state| *state));
        typed
            .collect::<Result<_, _>>()
            .unwrap_or_else(|_| panic!("{OTHER}"))
    }

    /// Whether runs need the distributor: for several workers, or a filter of its
    /// own.
    fn distributes(&self) -> bool {
        self.workers > 1 || self.only.as_ref().is_some_and(|only| !only.union)
    }

    /// Keeps the states of the taps, and returns the application's own.
    fn keep(&self, states: Vec<(S, Vec<Slot>)>) -> Vec<S> {
        let (states, taps): (Vec<_>, Vec<_>) = states.into_iter().unzip();
        *self.taps.lock().unwrap_or_else(PoisonError::into_inner) = taps;
        states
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

    /// Shows what a run does while it goes on, from any thread. Get it before the run
    /// starts.
    pub fn metrics(&self) -> Metrics {
        Metrics {
            board: Arc::clone(&self.board),
        }
    }

    /// The worker each packet would go to, or `None` for packets filtered out and
    /// fragments held back at that moment. For checking how keys spread traffic.
    pub fn assignments<'p>(
        &self,
        packets: impl IntoIterator<Item = Packet<'p>>,
    ) -> Vec<Option<usize>> {
        let mut distributor = self.distributor::<()>();
        let mut ready = Vec::new();
        packets
            .into_iter()
            .map(|packet| distributor.assign(&packet, || (), &mut ready).worker())
            .collect()
    }

    /// Analyzes `packets`, calling `make_state(worker)` once in each worker for
    /// the state that its callbacks work with. Returns the states, in worker order,
    /// so that their results can be merged.
    ///
    /// Packets are passed by reference: nothing is copied. With one worker and no
    /// [filter](Self::distribute_only), no threads are started.
    pub fn run<'p>(
        &self,
        packets: impl IntoIterator<Item = Packet<'p>>,
        make_state: impl Fn(usize) -> S + Sync,
    ) -> Result<Vec<S>, WorkerPanicked>
    where
        S: Send,
    {
        if !self.distributes() {
            self.board.clear();
            let mut live = self.live(0, make_state(0));
            let tell = |live: &Live<S>, seen| {
                live.stats(&self.setup, &mut self.board.worker(0));
                self.board.source().capture.received = seen;
            };
            let mut seen = 0;
            for packet in packets {
                live.process(&self.setup, &packet);
                seen += 1;
                if seen % BATCH as u64 == 0 {
                    tell(&live, seen);
                }
            }
            live.end(&self.setup);
            tell(&live, seen);
            return Ok(self.keep(vec![live.into_states()]));
        }
        self.spawn::<NoBlock>(make_state, |feeder| {
            for packet in packets {
                if feeder.packet(packet).is_err() {
                    return;
                }
                if feeder.seen % BATCH as u64 == 0 {
                    self.board.source().capture.received = feeder.seen;
                    feeder.tell();
                }
            }
            self.board.source().capture.received = feeder.seen;
        })
    }

    /// Like [`run`](Self::run), for packets from a [`Capture`], until it ends or
    /// fails. Workers read packets from its blocks.
    ///
    /// Timeouts are noticed on a quiet link too, if the capture keeps its
    /// deadlines: time then goes on from the last packet's.
    pub fn run_capture<C: Capture>(
        &self,
        capture: &mut C,
        make_state: impl Fn(usize) -> S + Sync,
    ) -> Result<CaptureRun<S, C::Error>, WorkerPanicked>
    where
        S: Send,
    {
        let count = |stats| self.board.source().capture = stats;
        if !self.distributes() {
            self.board.clear();
            let mut live = self.live(0, make_state(0));
            let tell = |live: &Live<S>| live.stats(&self.setup, &mut self.board.worker(0));
            let error = pull(capture, count, |step| {
                match step {
                    Pulled::Block(block) => {
                        for index in 0..block.len() {
                            live.process(&self.setup, &block.packet(index));
                        }
                    }
                    Pulled::Time(now) => live.tick(&self.setup, now),
                }
                tell(&live);
                true
            });
            live.end(&self.setup);
            tell(&live);
            let states = self.keep(vec![live.into_states()]);
            return Ok(CaptureRun { states, error });
        }
        let mut error = None;
        let states = self.spawn::<C::Block>(make_state, |feeder| {
            error = pull(capture, count, |step| {
                let result = match step {
                    Pulled::Block(block) => feeder.block(block),
                    Pulled::Time(now) => feeder.time(now),
                };
                result.is_ok()
            });
        })?;
        Ok(CaptureRun { states, error })
    }

    /// Runs only the distributor, and counts the packets that each worker would
    /// get. Shows how evenly a distribution key spreads some traffic, and what
    /// distributing costs.
    pub fn distribution<'p>(&self, packets: impl IntoIterator<Item = Packet<'p>>) -> Vec<u64> {
        let mut distributor = self.distributor::<()>();
        let mut counts = vec![0; self.workers];
        let mut ready = Vec::new();
        for packet in packets {
            if let To::Worker(worker) = distributor.assign(&packet, || (), &mut ready) {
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

    fn live(&self, worker: usize, state: S) -> Live<S> {
        let taps = self.setup.initial().iter().map(|c| Some(c.copy()));
        let state = States::new(state, taps.collect());
        Live::new(&self.setup, state, worker, self.workers)
    }

    fn distributor<H>(&self) -> Distributor<'_, H> {
        let timeout = self.setup.fragment_limits.timeout;
        let seed = self
            .seed
            .unwrap_or_else(|| RandomState::new().hash_one(std::process::id()));
        Distributor::new(self, seed, timeout.unwrap_or(STEERING_TIMEOUT))
    }

    /// Starts the workers, lets `feed` hand them packets, then collects their
    /// states.
    fn spawn<'p, B: PacketBlock>(
        &self,
        make_state: impl Fn(usize) -> S + Sync,
        feed: impl FnOnce(&mut Feeder<'_, 'p, B>),
    ) -> Result<Vec<S>, WorkerPanicked>
    where
        S: Send,
    {
        self.board.clear();
        std::thread::scope(|scope| {
            let mut queues = Vec::new();
            let mut handles = Vec::new();
            for worker in 0..self.workers {
                let (send, receive) = sync_channel::<Message<'p, B>>(QUEUE);
                let (give_back, take_back) = channel::<Vec<Packet<'p>>>();
                let make_state = &make_state;
                handles.push(scope.spawn(move || {
                    let live = self.live(worker, make_state(worker));
                    work(&self.setup, live, receive, give_back, &self.board, worker)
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
                board: &self.board,
                filtered_out: 0,
                key_panics: 0,
                seen: 0,
                now: None,
                ticked: (0, None),
            };
            feed(&mut feeder);
            let _ = feeder.finish();
            feeder.tell();
            // Closing the queues lets the workers finish.
            drop(feeder);
            let mut states = Vec::new();
            for (worker, handle) in handles.into_iter().enumerate() {
                match handle.join() {
                    Ok(state) => states.push(state),
                    Err(panic) => {
                        let message = panics::message(&*panic);
                        return Err(WorkerPanicked { worker, message });
                    }
                }
            }
            Ok(self.keep(states))
        })
    }
}

/// One worker's share of a run. Returns its state.
fn work<'p, S, B: PacketBlock>(
    setup: &Setup<S>,
    mut live: Live<S>,
    receive: Receiver<Message<'p, B>>,
    give_back: Sender<Vec<Packet<'p>>>,
    board: &Board,
    worker: usize,
) -> (S, Vec<Slot>) {
    for message in receive {
        match message {
            Message::Packets(mut batch) => {
                for packet in &batch {
                    live.process(setup, packet);
                }
                batch.clear();
                // The distributor may be gone already.
                let _ = give_back.send(batch);
            }
            Message::Block(block, indices) => {
                for index in indices {
                    live.process(setup, &block.packet(index as usize));
                }
            }
            Message::Copy(copy) => live.process(setup, &copy.packet()),
            Message::Tick(now) => live.tick(setup, now),
        }
        live.stats(setup, &mut board.worker(worker));
    }
    // Connections still open get their totals.
    live.end(setup);
    live.stats(setup, &mut board.worker(worker));
    live.into_states()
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
    distributor: Distributor<'a, Held<'p>>,
    queues: Vec<Queue<'p, B>>,
    ready: Vec<(usize, Held<'p>)>,
    board: &'a Board,
    filtered_out: u64,
    key_panics: u64,
    seen: u64,
    now: Option<Timestamp>,
    /// How many packets there were, and the time, when workers were last told it.
    ticked: (u64, Option<Timestamp>),
}

impl<'p, B: PacketBlock> Feeder<'_, 'p, B> {
    /// Counts panics in custom keys. Dissectors panic again in the worker, which
    /// reports it.
    #[cold]
    fn count_panics(&mut self) {
        let caught = panics::take();
        let in_keys = caught.iter().filter(|panic| panic.protocol.is_none());
        self.key_panics += in_keys.count() as u64;
    }

    /// Tells what it did so far.
    fn tell(&mut self) {
        let mut stats = self.board.source();
        stats.filtered_out = self.filtered_out;
        stats.fragments_waiting = self.distributor.held_count;
        stats.key_panics = self.key_panics;
    }

    fn packet(&mut self, packet: Packet<'p>) -> Result<(), Gone> {
        let worker = self
            .distributor
            .assign(&packet, || Held::Packet(packet), &mut self.ready);
        if panics::any() {
            self.count_panics();
        }
        self.send_ready()?;
        match worker {
            To::Worker(worker) => self.queues[worker].push(packet)?,
            To::Wait => {}
            To::Nowhere => self.filtered_out += 1,
        }
        self.count(packet.timestamp)
    }

    fn block(&mut self, block: B) -> Result<(), Gone> {
        let block = Arc::new(block);
        let mut shares: Vec<Vec<u32>> = vec![Vec::new(); self.queues.len()];
        for index in 0..block.len() {
            let packet = block.packet(index);
            let hold = || Held::Copy(PacketCopy::new(&packet));
            let worker = self.distributor.assign(&packet, hold, &mut self.ready);
            if panics::any() {
                self.count_panics();
            }
            // Held pieces were captured earlier than this block's packets.
            self.send_ready()?;
            match worker {
                To::Worker(worker) => shares[worker].push(index as u32),
                To::Wait => {}
                To::Nowhere => self.filtered_out += 1,
            }
            self.now = packet.timestamp.or(self.now);
            self.seen += 1;
        }
        for (queue, share) in self.queues.iter().zip(shares) {
            if !share.is_empty() {
                queue.send(Message::Block(Arc::clone(&block), share))?;
            }
        }
        self.tell();
        // Blocks can be small, so not after each.
        let (seen, time) = self.ticked;
        let later = match (time, self.now) {
            (Some(then), Some(now)) => now.as_nanos().saturating_sub(then.as_nanos()) >= TICK_AFTER,
            (None, now) => now.is_some(),
            (Some(_), None) => false,
        };
        if later || self.seen - seen >= TICK_EVERY {
            self.tick()?;
        }
        Ok(())
    }

    /// Nothing came for a while, and this is the time.
    fn time(&mut self, now: Timestamp) -> Result<(), Gone> {
        self.now = Some(self.now.map_or(now, |seen| seen.max(now)));
        self.distributor.now = self.now;
        self.tick()
    }

    fn send_ready(&mut self) -> Result<(), Gone> {
        for (worker, held) in self.ready.drain(..) {
            match held {
                Held::Packet(packet) => self.queues[worker].push(packet)?,
                Held::Copy(copy) => {
                    self.queues[worker].flush()?;
                    self.queues[worker].send(Message::Copy(copy))?;
                }
            }
        }
        Ok(())
    }

    fn count(&mut self, timestamp: Option<Timestamp>) -> Result<(), Gone> {
        self.now = timestamp.or(self.now);
        self.seen += 1;
        if self.seen % TICK_EVERY == 0 {
            self.tick()?;
        }
        Ok(())
    }

    /// Lets held pieces that waited too long go, and tells every worker the
    /// time.
    fn tick(&mut self) -> Result<(), Gone> {
        self.ticked = (self.seen, self.now);
        self.distributor.expire(&mut self.ready);
        self.tell();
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

/// Fragments seen while looking for a distribution key.
enum Seen {
    None,
    /// The first piece, which goes where its key says.
    First(Id),
    /// A later piece, which follows the first.
    Later(Id),
}

/// Where a packet goes.
enum To {
    Worker(usize),
    /// Held back until the first piece of its payload comes.
    Wait,
    /// Nowhere: filtered out.
    Nowhere,
}

impl To {
    fn worker(self) -> Option<usize> {
        match self {
            Self::Worker(worker) => Some(worker),
            Self::Wait | Self::Nowhere => None,
        }
    }
}

/// Decides which worker each packet goes to. `H` is what it keeps of a packet
/// that it holds back.
struct Distributor<'r, H> {
    registry: &'r Registry,
    keys: &'r [DistributionKey],
    programs: &'r [Vec<Program>],
    index: &'r Index,
    only: Option<&'r Only>,
    verify: bool,
    fast: bool,
    workers: usize,
    seed: u64,
    /// How many layers the walk must reach, for stack keys.
    deepest: usize,
    /// Whether some key needs the walk to go on as far as the packet does.
    unbounded: bool,
    keys_found: Vec<Field<'static>>,
    /// How far the filter's graphs got in the packet.
    matching: Matching,
    layers: Vec<(ProtocolId, usize)>,
    selectors: Vec<Selector>,
    custom: Vec<(KeyBuilder, bool)>,
    /// Where the pieces of fragmented payloads go, if anywhere, and since when.
    steering: HashMap<Id, (Option<usize>, Option<Timestamp>)>,
    /// The same payloads, oldest first.
    steered: VecDeque<Id>,
    max_steered: usize,
    /// Later pieces whose first piece has not arrived: where they go if it
    /// never does, since when, what they take, and the pieces.
    held: HashMap<Id, (usize, Option<Timestamp>, usize, Vec<H>)>,
    held_count: usize,
    /// What they take, and the most that they may.
    held_bytes: usize,
    max_held_bytes: usize,
    next: usize,
    now: Option<Timestamp>,
    timeout: Duration,
}

impl<H> Drop for Distributor<'_, H> {
    fn drop(&mut self) {
        // Workers look at the same packets, and report what happens there.
        panics::take();
    }
}

impl<'r, H> Distributor<'r, H> {
    fn new<S>(parallel: &'r Parallel<S>, seed: u64, timeout: Duration) -> Self {
        let deepest = parallel
            .programs
            .iter()
            .flatten()
            .map(|program| program.protocols.len())
            .max()
            .unwrap_or(0);
        // Field keys stop where they say; custom ones say as they go.
        let unbounded = parallel
            .keys
            .iter()
            .any(|key| key.stack.is_none() && (key.custom.is_some() || key.stop_after.is_empty()));
        // Half for each of its two lists.
        let memory = parallel.setup.shares(parallel.workers);
        let memory = memory.map(|shares| shares.distributor / 2);
        Self {
            registry: &parallel.setup.registry,
            keys: &parallel.keys,
            programs: &parallel.programs,
            index: &parallel.index,
            only: parallel.only.as_ref(),
            verify: parallel.setup.plan.verify,
            fast: parallel.fast,
            workers: parallel.workers,
            seed,
            deepest,
            unbounded,
            keys_found: Vec::new(),
            matching: Matching::default(),
            layers: Vec::new(),
            selectors: Vec::new(),
            custom: Vec::new(),
            steering: HashMap::new(),
            steered: VecDeque::new(),
            max_steered: memory.map_or(MAX_STEERED, |bytes| (bytes / STEERED).max(1)),
            held: HashMap::new(),
            held_count: 0,
            held_bytes: 0,
            max_held_bytes: memory.unwrap_or(MAX_HELD_BYTES),
            next: 0,
            now: None,
            timeout,
        }
    }

    /// Decides where `packet` goes. One that has to wait is kept by `hold`. Adds held pieces that can now go to `ready`;
    /// they were captured earlier, so they go first.
    fn assign(
        &mut self,
        packet: &Packet<'_>,
        hold: impl FnOnce() -> H,
        ready: &mut Vec<(usize, H)>,
    ) -> To {
        if let Some(time) = packet.timestamp {
            self.now = Some(self.now.map_or(time, |now| now.max(time)));
        }
        if self.fast {
            for &(i, j) in self.index.candidates(packet.link_type, packet.data) {
                let program = &self.programs[i][j];
                match program.run(packet) {
                    Fast::Match => {
                        if let Some(only) = self.only {
                            match only.decide((i, j), program, packet.data, &mut self.matching) {
                                Some(true) => {}
                                Some(false) => return To::Nowhere,
                                None => break,
                            }
                        }
                        let mut builder = KeyBuilder::new(self.seed);
                        program.read(packet.data, &mut builder);
                        return To::Worker(self.choose(&builder));
                    }
                    Fast::Other => {}
                    Fast::Unsure => break,
                }
            }
        }
        let (seen, builder) = self.walk(packet);
        let Some(builder) = builder else {
            if let Seen::First(id) = seen {
                self.steer(id, None, packet.timestamp);
                self.unhold(&id);
            }
            return To::Nowhere;
        };
        let worker = self.choose(&builder);
        match seen {
            Seen::None => To::Worker(worker),
            Seen::First(id) => {
                self.steer(id, Some(worker), packet.timestamp);
                if let Some((_, pieces)) = self.unhold(&id) {
                    ready.extend(pieces.into_iter().map(|piece| (worker, piece)));
                }
                To::Worker(worker)
            }
            Seen::Later(id) => match self.steering.get(&id) {
                Some(&(worker, _)) => worker.map_or(To::Nowhere, To::Worker),
                None => {
                    // `worker` here comes from the addresses alone.
                    let entry =
                        self.held
                            .entry(id)
                            .or_insert((worker, packet.timestamp, 0, Vec::new()));
                    let size = packet.data.len() + HELD;
                    entry.2 += size;
                    entry.3.push(hold());
                    self.held_count += 1;
                    self.held_bytes += size;
                    if self.held_count > MAX_HELD || self.held_bytes > self.max_held_bytes {
                        self.release_all(ready);
                    }
                    To::Wait
                }
            },
        }
    }

    /// Remembers where the pieces of a payload go. Forgets the oldest if that is too
    /// many: pieces that still come then go where their addresses say.
    fn steer(&mut self, id: Id, worker: Option<usize>, since: Option<Timestamp>) {
        if self.steering.insert(id, (worker, since)).is_none() {
            self.steered.push_back(id);
        }
        while self.steered.len() > self.max_steered {
            if let Some(oldest) = self.steered.pop_front() {
                self.steering.remove(&oldest);
            }
        }
    }

    /// Takes out the held pieces of a payload, and where their addresses say they go.
    fn unhold(&mut self, id: &Id) -> Option<(usize, Vec<H>)> {
        let (worker, _, size, pieces) = self.held.remove(id)?;
        self.held_count -= pieces.len();
        self.held_bytes -= size;
        Some((worker, pieces))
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
            .filter(|(_, (_, since, ..))| old(since))
            .map(|(id, _)| *id)
            .collect();
        for id in stale {
            if let Some((worker, pieces)) = self.unhold(&id) {
                ready.extend(pieces.into_iter().map(|piece| (worker, piece)));
            }
        }
    }

    /// Lets go of every held piece, to where its addresses say.
    fn release_all(&mut self, ready: &mut Vec<(usize, H)>) {
        for (_, (worker, _, _, pieces)) in self.held.drain() {
            ready.extend(pieces.into_iter().map(|piece| (worker, piece)));
        }
        self.held_count = 0;
        self.held_bytes = 0;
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
    /// found, so that its pieces stay together. Returns no key for a packet that
    /// the filter rejects.
    fn walk(&mut self, packet: &Packet<'_>) -> (Seen, Option<KeyBuilder>) {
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
        // Whether the packet passes, once known, and whether it ends too early to
        // tell from what is there.
        let mut passes = self.only.is_none().then_some(true);
        let graphs = self.only.map_or(&[][..], |only| only.plan.graphs());
        self.matching.start(graphs);
        let mut cut = false;
        for _ in 0..MAX_LAYERS {
            if range.is_empty() {
                cut = true;
                break;
            }
            let layer_data = &data[range.clone()];
            let context = ProbeContext {
                parent: parent.map(|i: usize| self.registry.entries()[i].protocol),
                link_type: packet.link_type,
                keys: &keys,
            };
            let found = self
                .registry
                .find_index(&self.selectors, layer_data, context);
            let Some(index) = found else {
                break;
            };
            let protocol = self.registry.entries()[index].protocol;
            if passes.is_none() && !self.matching.could_take(graphs, protocol) {
                passes = Some(false);
                break;
            }
            parent = Some(index);
            let entry = &self.registry.entries()[index];
            self.layers.push((protocol, range.start));
            let own_keys = keys.0.len();
            for id in entry.keys {
                if let Some(position) = id.position() {
                    keys.0
                        .extend(Key::new(*id, layer_data, range.start, position));
                }
            }
            self.selectors.clear();
            let mut fragment = None;
            let mut signal = None;
            let mut segment = None;
            let mut missing = 0;
            let mut context = LayerContext {
                data: layer_data,
                offset: range.start,
                timestamp: packet.timestamp,
                declared: entry.keys,
                keys: &mut keys,
                selectors: &mut self.selectors,
                fragment: &mut fragment,
                signal: &mut signal,
                segment: &mut segment,
                missing: &mut missing,
                checksums: packet.checksums,
                // Forged fragments must not lead the others to another worker. The
                // checksums of whole payloads are left to the workers.
                verify: self.verify,
                verifiable: &mut false,
                declared_events: entry.events,
                wanted: &[],
                events: &mut Vec::new(),
            };
            let result = entry.dissector.parse_frame(layer_data, &mut context);
            if passes.is_none() {
                let own = &keys.0[own_keys..];
                let read = |id: FieldId| layer_value(id, layer_data, own);
                self.matching.advance(graphs, protocol, &read, None);
                passes = self.matching.decided(graphs);
            }
            if !self.custom.is_empty() {
                let layer = Layer {
                    protocol,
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
                Ok(Next::Payload(payload)) => payload,
                Ok(Next::Fragment(payload)) => {
                    let Some(Fragment { key, offset, .. }) = fragment else {
                        break;
                    };
                    // Without a key, it cannot be put back, only looked at as it is.
                    match key.map(|key| (protocol, key)) {
                        Some(id) if offset != 0 => {
                            seen = Seen::Later(id);
                            break;
                        }
                        None if offset != 0 => break,
                        Some(id) => seen = Seen::First(id),
                        None => {}
                    }
                    // The first piece has the next headers; look into them.
                    payload
                }
                Ok(Next::Done) => break,
                Err(_) => {
                    cut = true;
                    break;
                }
            };
            if let (None, Some(only)) = (passes, self.only) {
                if only.plan.stop[index] {
                    // The filter sees no further.
                    passes = Some(self.matching.finish(graphs));
                }
            }
            if layer_data.get(payload.clone()).is_none() {
                cut = true;
                break;
            }
            if passes == Some(false) || (passes.is_some() && self.walked_enough(protocol)) {
                break;
            }
            range = range.start + payload.start..range.start + payload.end;
        }
        if passes.is_none() {
            passes = match (&seen, parent) {
                // What the whole payload starts with, if selectors say, must fit.
                (Seen::Later(_), Some(_)) => {
                    let next = self.registry.bound(&self.selectors);
                    let entries = self.registry.entries();
                    let fits =
                        |next: usize| self.matching.could_take(graphs, entries[next].protocol);
                    next.filter(|next| !fits(*next)).map(|_| false)
                }
                // The rest may be in the other pieces.
                (Seen::First(_), Some(_)) if cut => None,
                _ => Some(self.matching.finish(graphs)),
            };
        }
        let builder = match passes {
            Some(false) => None,
            _ => Some(self.build(&keys, data, &seen)),
        };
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
        for (key, programs) in self.keys.iter().zip(self.programs) {
            let mut builder = KeyBuilder::new(self.seed);
            if key.stack.is_some() {
                for program in programs.iter().filter(|program| program.walked) {
                    if program.matches(&self.layers, data, &mut builder) {
                        return builder;
                    }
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
fn add_parts(key: &DistributionKey, keys: &Keys<'_>, data: &[u8], builder: &mut KeyBuilder) {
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
