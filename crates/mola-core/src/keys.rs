use std::hash::{Hash, Hasher};
use std::ops::Range;

use crate::{Field, FieldId, ProtocolId, Value};

/// The key fields found so far in one packet, outermost layer first.
///
/// They say whose traffic this is. A tunnel can contribute the same field more
/// than once.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Keys<'a>(pub(crate) Vec<Key<'a>>);

impl<'a> Keys<'a> {
    /// Creates an empty list.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a field of the innermost layer: `range` of the layer's bytes, with the
    /// layer at the start of the packet. A field that does not fit is ignored.
    pub fn push(&mut self, id: FieldId, layer: &'a [u8], range: Range<usize>) {
        self.0.extend(Key::new(id, layer, 0, range));
    }

    /// Every field, outermost layer first.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = Field<'a>> + '_ {
        self.0.iter().map(Key::field)
    }

    /// The innermost value of a field.
    pub fn get(&self, id: FieldId) -> Option<Value<'a>> {
        self.0.iter().rev().find(|k| k.id == id).map(Key::value)
    }
}

/// Where a key is: little enough to copy for every packet. The [`Field`] is only
/// made when asked for.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Key<'a> {
    id: FieldId,
    /// The whole layer, which decoders may look at.
    layer: &'a [u8],
    /// Where the layer starts in the packet.
    offset: u32,
    /// Where the key is in the layer.
    start: u32,
    end: u32,
}

impl<'a> Key<'a> {
    /// The key at `range` of the layer, if it fits.
    #[inline]
    pub(crate) fn new(
        id: FieldId,
        layer: &'a [u8],
        offset: usize,
        range: Range<usize>,
    ) -> Option<Self> {
        layer.get(range.clone())?;
        // Packets and payloads that big are refused long before.
        let number = |n: usize| u32::try_from(n).ok();
        Some(Self {
            id,
            layer,
            offset: number(offset)?,
            start: number(range.start)?,
            end: number(range.end)?,
        })
    }

    pub(crate) fn id(&self) -> FieldId {
        self.id
    }

    /// Where it is in the packet.
    pub(crate) fn range(&self) -> Range<usize> {
        let offset = self.offset as usize;
        offset + self.start as usize..offset + self.end as usize
    }

    pub(crate) fn value(&self) -> Value<'a> {
        self.id.decoder()(self.layer, self.start as usize..self.end as usize)
    }

    /// Its bytes.
    pub(crate) fn bytes(&self) -> &'a [u8] {
        &self.layer[self.start as usize..self.end as usize]
    }

    pub(crate) fn field(&self) -> Field<'a> {
        Field::located(
            self.id,
            self.layer,
            self.offset as usize,
            self.start as usize..self.end as usize,
        )
    }
}

/// Whose traffic a packet is, up to one of its layers: the [keys](crate::PacketDissector::keys)
/// of its layers up to there, outermost first, such as the MAC addresses, the outer IP
/// addresses, the VXLAN VNI, the inner IP addresses and the ports.
///
/// There are two kinds, which can be dropped with [`Notice::drop`](crate::Notice::drop):
///
/// - Of a layer of the [stack](crate::Stack), from
///   [`PacketLayer::key`](crate::PacketLayer::key): the protocols of the packet's layers
///   up to it, and their keys. A rule made of it is checked at the layer in the same place
///   of later packets, with the same protocols before it.
/// - Of a label of the calling tap's filter, from
///   [`Notice::key_at`](crate::Notice::key_at): the layers on the way of the filter to the
///   labelled node. A rule made of it is checked where later packets reach that node,
///   whatever way they took.
///
/// Both directions of a flow have equal keys: keys that swap places in replies, such as
/// source and destination addresses, are kept in one order.
/// [`same_way`](Self::same_way) also tells the directions apart, a key made
/// [`one_way`](Self::one_way) equals only those of its own direction, and
/// [`revert`](Self::revert) turns it the other way.
///
/// Whole layers can be left out, so that the key stands for more flows, and their keys
/// can be replaced by those of another key:
///
/// ```
/// # use mola_core::*;
/// # fn example(key: FlowKey, vlan: ProtocolId, ipv6: ProtocolId) -> FlowKey {
/// // Any VLAN, and any outer IPv6 addresses: the innermost IPv6 layer goes first.
/// key.without_protocol(vlan).without_protocol(ipv6).without_protocol(ipv6)
/// # }
/// ```
///
/// Methods that name a protocol act on its innermost layer in the key. None of them
/// fails: one that names no layer of the key changes nothing.
#[derive(Clone, Default)]
pub struct FlowKey {
    bytes: Vec<u8>,
    /// Each layer, outermost first.
    layers: Vec<KeyLayer>,
    /// For showing it: each value.
    shown: Vec<(FieldId, Value<'static>)>,
    pub(crate) one_way: bool,
    origin: Option<KeyOrigin>,
    /// For a key of a label: what was left out since, in order, as rules made of it leave
    /// it out of the keys of other packets.
    left_out: Vec<LeftOut>,
}

/// What a key was made of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyOrigin {
    /// The way of a graph of a filter to the node of this label.
    Label(usize, &'static str),
    /// The layers of a packet, up to one, for the tap with this bit.
    Layers(u64),
}

/// A layer left out of a key of a label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeftOut {
    Label(&'static str),
    Protocol(ProtocolId),
}

/// What a key of a label leaves out, in order, and whether it is for one direction: the
/// rules of a label are looked up by it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Shape {
    pub left_out: Box<[LeftOut]>,
    pub one_way: bool,
}

impl Shape {
    /// A full key made the same shape.
    pub fn apply(&self, key: &FlowKey) -> FlowKey {
        let mut key = self
            .left_out
            .iter()
            .fold(key.clone(), |key, out| match *out {
                LeftOut::Label(label) => key.without_label(label),
                LeftOut::Protocol(protocol) => key.without_protocol(protocol),
            });
        key.one_way |= self.one_way;
        key
    }
}

/// A layer of a flow key.
#[derive(Debug, Clone, Copy)]
struct KeyLayer {
    protocol: Option<ProtocolId>,
    label: Option<&'static str>,
    /// Its keys that swap places in replies.
    pairs: &'static [(FieldId, FieldId)],
    /// Where its bytes and its shown values end.
    ends: (usize, usize),
    /// Whether this packet had its pairs the other way around.
    swapped: bool,
    /// Whether it was left out: it has no bytes, and in a key of layers, any protocol
    /// can be in its place.
    removed: bool,
}

/// What becomes of a layer when a key is made anew.
enum Change<'k> {
    Keep,
    Remove,
    /// Takes the keys of this layer of another key.
    Take(&'k FlowKey, usize),
}

impl FlowKey {
    /// Whether this is the same flow in the same direction.
    pub fn same_way(&self, other: &Self) -> bool {
        self.bytes == other.bytes && self.swaps() == other.swaps()
    }

    /// The same key, for this direction of the flow alone: it no longer equals the
    /// key of a packet going the other way.
    #[must_use]
    pub fn one_way(mut self) -> Self {
        self.one_way = true;
        self
    }

    /// Whether the key is for one direction alone.
    pub fn is_one_way(&self) -> bool {
        self.one_way
    }

    /// The same key, the other way around: the key of the replies. Made
    /// [`one_way`](Self::one_way), it then equals theirs alone; otherwise it still equals
    /// the keys of both directions.
    #[must_use]
    pub fn revert(mut self) -> Self {
        for index in 0..self.layers.len() {
            let layer = self.layers[index];
            if layer.removed {
                continue;
            }
            self.layers[index].swapped = !layer.swapped;
            let start = self.starts(index).1;
            let shown = &mut self.shown[start..layer.ends.1];
            for (a, b) in layer.pairs {
                let find = |id: FieldId| shown.iter().position(|(of, _)| *of == id);
                if let (Some(a), Some(b)) = (find(*a), find(*b)) {
                    let value = shown[a].1.clone();
                    shown[a].1 = std::mem::replace(&mut shown[b].1, value);
                }
            }
        }
        self
    }

    /// The same key without the layer that this label of the calling tap's filter
    /// names. For a key of a label, a label of the filter that names none of the key's
    /// layers, such as `outer6` in a packet that went through `outer4`, changes nothing
    /// here, but is still noted, so that a rule made from the key leaves the layer out of
    /// the keys of other packets that have it.
    #[must_use]
    pub fn without_label(&self, label: &'static str) -> Self {
        let at = self
            .layers
            .iter()
            .rposition(|layer| layer.label == Some(label));
        self.leave_out(at, LeftOut::Label(label))
    }

    /// The same key without the innermost layer of this protocol that it still has.
    /// For a key of a label, it is noted as for [`without_label`](Self::without_label).
    #[must_use]
    pub fn without_protocol(&self, protocol: ProtocolId) -> Self {
        let of = |layer: &KeyLayer| !layer.removed && layer.protocol == Some(protocol);
        let at = self.layers.iter().rposition(of);
        self.leave_out(at, LeftOut::Protocol(protocol))
    }

    fn leave_out(&self, at: Option<usize>, out: LeftOut) -> Self {
        let label = matches!(self.origin, Some(KeyOrigin::Label(..)));
        let mut key = self.rebuilt(|index, _| match Some(index) == at {
            true => Change::Remove,
            false => Change::Keep,
        });
        // Each time for a protocol, as each takes out another layer of it.
        let again = matches!(out, LeftOut::Protocol(_)) || !key.left_out.contains(&out);
        if label && again {
            key.left_out.push(out);
        }
        key
    }

    /// The same key, with the keys of the layer of this label replaced by those of
    /// `from`'s layer of the same label, if both have it with the same protocol.
    #[must_use]
    pub fn replace_at_label(&self, label: &'static str, from: &FlowKey) -> Self {
        let find = |key: &FlowKey| key.layers.iter().rposition(|l| l.label == Some(label));
        self.replace((find(self), find(from)), from)
    }

    /// The same key, with the keys of its innermost layer of this protocol replaced by
    /// those of `from`'s innermost layer of it.
    #[must_use]
    pub fn replace_at_protocol(&self, protocol: ProtocolId, from: &FlowKey) -> Self {
        let find = |key: &FlowKey| {
            let of = |layer: &KeyLayer| !layer.removed && layer.protocol == Some(protocol);
            key.layers.iter().rposition(of)
        };
        self.replace((find(self), find(from)), from)
    }

    fn replace(&self, at: (Option<usize>, Option<usize>), from: &FlowKey) -> Self {
        let (Some(at), Some(other)) = at else {
            return self.clone();
        };
        let (mine, theirs) = (self.layers[at], from.layers[other]);
        if mine.removed || theirs.removed || mine.protocol != theirs.protocol {
            return self.clone();
        }
        self.rebuilt(|index, _| match index == at {
            true => Change::Take(from, other),
            false => Change::Keep,
        })
    }

    /// Where the bytes and the shown values of a layer start.
    fn starts(&self, index: usize) -> (usize, usize) {
        index
            .checked_sub(1)
            .map_or((0, 0), |before| self.layers[before].ends)
    }

    /// The same key, with each layer changed as said.
    fn rebuilt<'k>(&self, mut change: impl FnMut(usize, &KeyLayer) -> Change<'k>) -> Self {
        let mut key = FlowKey {
            one_way: self.one_way,
            origin: self.origin,
            left_out: self.left_out.clone(),
            ..FlowKey::default()
        };
        for (index, layer) in self.layers.iter().enumerate() {
            let (of, at) = match change(index, layer) {
                Change::Keep => (self, index),
                Change::Take(from, at) => (from, at),
                Change::Remove => {
                    key.layers.push(KeyLayer {
                        ends: (key.bytes.len(), key.shown.len()),
                        swapped: false,
                        removed: true,
                        ..*layer
                    });
                    continue;
                }
            };
            let (part, starts) = (of.layers[at], of.starts(at));
            key.bytes.extend(&of.bytes[starts.0..part.ends.0]);
            key.shown
                .extend_from_slice(&of.shown[starts.1..part.ends.1]);
            key.layers.push(KeyLayer {
                ends: (key.bytes.len(), key.shown.len()),
                swapped: part.swapped,
                removed: part.removed,
                pairs: part.pairs,
                ..*layer
            });
        }
        key
    }

    /// What a key of a label leaves out, to check that the filter has those labels.
    pub(crate) fn left_out(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.left_out.iter().filter_map(|out| match out {
            LeftOut::Label(label) => Some(*label),
            LeftOut::Protocol(_) => None,
        })
    }

    pub(crate) fn origin(&self) -> Option<KeyOrigin> {
        self.origin
    }

    pub(crate) fn made_of(&mut self, origin: KeyOrigin) {
        self.origin = Some(origin);
    }

    /// For a key of layers: the protocol of each layer, or `None` where it was left out.
    pub(crate) fn protocols(&self) -> Box<[Option<ProtocolId>]> {
        let protocols = self.layers.iter().map(|layer| match layer.removed {
            true => None,
            false => layer.protocol,
        });
        protocols.collect()
    }

    /// The same key, with the layers left out where `protocols` has `None`, as a rule
    /// at those layers has it.
    pub(crate) fn shaped_as(&self, protocols: &[Option<ProtocolId>], one_way: bool) -> Self {
        let mut key = self.rebuilt(|index, _| match protocols.get(index) {
            Some(None) => Change::Remove,
            _ => Change::Keep,
        });
        key.one_way = one_way;
        key
    }

    /// How many layers it was made of, including those left out.
    pub(crate) fn len(&self) -> usize {
        self.layers.len()
    }

    pub(crate) fn shape(&self) -> Shape {
        Shape {
            left_out: self.left_out.clone().into(),
            one_way: self.one_way,
        }
    }

    /// For each layer that has keys, whether its pairs were the other way around.
    fn swaps(&self) -> u64 {
        let mut start = 0;
        let keyed = self.layers.iter().filter(|layer| {
            let has = layer.ends.0 > start;
            start = layer.ends.0;
            has
        });
        keyed.take(64).enumerate().fold(0, |swaps, (at, layer)| {
            swaps | u64::from(layer.swapped) << at
        })
    }

    /// Adds a layer that has a label but no part in the key, so that the label can still
    /// be left out.
    pub(crate) fn push_unkeyed(&mut self, label: Option<&'static str>, protocol: ProtocolId) {
        self.layers.push(KeyLayer {
            protocol: Some(protocol),
            label,
            pairs: &[],
            ends: (self.bytes.len(), self.shown.len()),
            swapped: false,
            removed: false,
        });
    }

    /// Adds a layer: its protocol, then its keys that swap places, in one order, then
    /// its others.
    pub(crate) fn push(
        &mut self,
        label: Option<&'static str>,
        protocol: ProtocolId,
        keys: &[Key<'_>],
        pairs: &'static [(FieldId, FieldId)],
    ) {
        self.bytes.extend(protocol.number().to_le_bytes());
        let find = |id: FieldId| keys.iter().find(|key| key.id == id);
        let side = |of: fn(&(FieldId, FieldId)) -> FieldId| {
            let mut side = Vec::new();
            for pair in pairs {
                let bytes = find(of(pair)).map_or(&[][..], Key::bytes);
                side.extend((bytes.len() as u16).to_le_bytes());
                side.extend(bytes);
            }
            side
        };
        let (a, b) = (side(|pair| pair.0), side(|pair| pair.1));
        let swapped = a > b;
        let (first, second) = if swapped { (b, a) } else { (a, b) };
        self.bytes.extend(first);
        self.bytes.extend(second);
        let in_pairs = |id: FieldId| pairs.iter().any(|(x, y)| *x == id || *y == id);
        for key in keys.iter().filter(|key| !in_pairs(key.id)) {
            self.bytes.extend(key.id.number().to_le_bytes());
            self.bytes.extend((key.bytes().len() as u16).to_le_bytes());
            self.bytes.extend(key.bytes());
        }
        self.shown
            .extend(keys.iter().map(|key| (key.id, key.value().into_owned())));
        self.layers.push(KeyLayer {
            protocol: Some(protocol),
            label,
            pairs,
            ends: (self.bytes.len(), self.shown.len()),
            swapped,
            removed: false,
        });
    }
}

impl PartialEq for FlowKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
            && self.one_way == other.one_way
            && (!self.one_way || self.swaps() == other.swaps())
    }
}

impl Eq for FlowKey {}

impl Hash for FlowKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
        if self.one_way {
            self.swaps().hash(state);
        }
    }
}

impl std::fmt::Debug for FlowKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut list = f.debug_list();
        for (index, layer) in self.layers.iter().enumerate() {
            if layer.removed {
                match layer.protocol {
                    Some(protocol) => list.entry(&format_args!("any {protocol}")),
                    None => list.entry(&format_args!("any")),
                };
                continue;
            }
            for (id, value) in &self.shown[self.starts(index).1..layer.ends.1] {
                list.entry(&format_args!("{id}={value}"));
            }
        }
        if self.one_way {
            list.entry(&format_args!("one way"));
        }
        list.finish()
    }
}

/// Whose traffic a layer of a stream is: the [`FlowKey`] of its connection's packet
/// layers, then the protocols of the streams on that connection up to it, with the
/// numbers of their streams. From [`StreamLayer::key`](crate::StreamLayer::key), to drop
/// with [`StreamLayer::drop_key`](crate::StreamLayer::drop_key).
///
/// Its flow is always for both directions, as streams are.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct StreamKey {
    pub(crate) flow: FlowKey,
    pub(crate) layers: Box<[StreamStep]>,
}

/// A protocol of a stream in a [`StreamKey`], and which of its streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct StreamStep {
    pub protocol: ProtocolId,
    pub stream: StreamPick,
}

/// Which streams of a protocol a [`StreamStep`] stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum StreamPick {
    /// This one; `None` for a protocol that carries one alone.
    Is(Option<u64>),
    /// Any.
    Any,
    /// Whatever the stream: the key is of the protocol itself, its last layer.
    Inside,
}

impl StreamPick {
    /// The same kind, without the number.
    pub fn kind(self) -> Self {
        match self {
            Self::Is(_) => Self::Is(None),
            other => other,
        }
    }
}

impl StreamKey {
    /// The key of its connection's packet layers.
    pub fn flow(&self) -> &FlowKey {
        &self.flow
    }

    /// The same, with this key of packet layers instead, such as one that leaves out the
    /// ports, or of the IP layer alone: then it stands for any connection whose packet
    /// layers start the same way. Made for both directions.
    #[must_use]
    pub fn with_flow(self, flow: FlowKey) -> Self {
        let mut flow = flow;
        flow.one_way = false;
        Self { flow, ..self }
    }

    /// The same for any stream of the protocols that number them, such as any HTTP/2
    /// stream of a connection rather than stream 5.
    #[must_use]
    pub fn any_stream(mut self) -> Self {
        for step in &mut self.layers {
            if let StreamPick::Is(Some(_)) = step.stream {
                step.stream = StreamPick::Any;
            }
        }
        self
    }
}

impl std::fmt::Debug for StreamKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.flow)?;
        for step in &self.layers {
            match step.stream {
                StreamPick::Is(Some(stream)) => write!(f, " > {}[{stream}]", step.protocol)?,
                StreamPick::Any => write!(f, " > {}[*]", step.protocol)?,
                StreamPick::Is(None) | StreamPick::Inside => write!(f, " > {}", step.protocol)?,
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ProtocolId, decode, field};

    const IP: ProtocolId = ProtocolId::new("ip");
    const SRC: FieldId = field!(FieldId::new(IP, "src", decode::unsigned).at(1..3));

    #[test]
    fn small_enough_for_every_packet() {
        assert!(size_of::<Key<'_>>() <= 40);
    }

    #[test]
    fn fields_are_made_when_asked_for() {
        let layer = [9, 1, 2, 3];
        let key = Key::new(SRC, &layer, 100, 1..3).unwrap();
        assert_eq!(key.range(), 101..103);
        let field = key.field();
        assert_eq!((field.id(), field.range()), (SRC, 101..103));
        assert_eq!(field.value(), 0x0102u16.into());
        assert_eq!(key.value(), 0x0102u16.into());
        assert_eq!(Key::new(SRC, &layer, 100, 3..5), None, "does not fit");
    }
}
