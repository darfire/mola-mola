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
/// of the layers on the way of a filter to a node, outermost first, such as the MAC
/// addresses, the outer IP addresses, the ports, the VXLAN VNI and the inner IP
/// addresses. See [`Notice::key_at`](crate::Notice::key_at).
///
/// Both directions of a flow have equal keys: keys that swap places in replies, such as
/// source and destination addresses, are kept in one order.
/// [`same_way`](Self::same_way) also tells the directions apart, and a key made
/// [`one_way`](Self::one_way) equals only those of its own direction.
///
/// A key can leave out labelled layers, as in
/// `key.without("outer4").without("outer6")` for the inner flow of a tunnel whatever the
/// tunnel.
#[derive(Clone, Default)]
pub struct FlowKey {
    bytes: Vec<u8>,
    /// Each layer, outermost first.
    layers: Vec<KeyLayer>,
    /// For showing it: each value.
    shown: Vec<(FieldId, Value<'static>)>,
    one_way: bool,
    /// The graph and the label it was made at, and the labels left out since, in order.
    origin: Option<(usize, &'static str)>,
    left_out: Vec<&'static str>,
}

/// Which labels a key leaves out, in order, and whether it is for one direction: the
/// rules of a label are looked up by it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Shape {
    pub left_out: Box<[&'static str]>,
    pub one_way: bool,
}

impl Shape {
    /// A full key made the same shape.
    pub fn apply(&self, key: &FlowKey) -> FlowKey {
        let mut key = self
            .left_out
            .iter()
            .fold(key.clone(), |key, label| key.without(label));
        key.one_way |= self.one_way;
        key
    }
}

/// A layer of a flow key.
#[derive(Debug, Clone, Copy)]
struct KeyLayer {
    label: Option<&'static str>,
    /// Where its bytes and its shown values end.
    ends: (usize, usize),
    /// Whether this packet had its pairs the other way around.
    swapped: bool,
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

    /// The same key without the layer that this label names. A label of the filter
    /// that names none of the key's layers, such as `outer6` in a packet that went
    /// through `outer4`, changes nothing, but is still noted, so that a rule made from
    /// the key leaves the layer out of the keys of other packets that have it.
    #[must_use]
    pub fn without(&self, label: &'static str) -> Self {
        if self.left_out.contains(&label) {
            return self.clone();
        }
        let mut left_out = self.left_out.clone();
        left_out.push(label);
        let mut key = FlowKey {
            one_way: self.one_way,
            origin: self.origin,
            left_out,
            ..FlowKey::default()
        };
        let mut starts = (0, 0);
        for layer in &self.layers {
            if layer.label != Some(label) {
                key.bytes.extend(&self.bytes[starts.0..layer.ends.0]);
                key.shown
                    .extend_from_slice(&self.shown[starts.1..layer.ends.1]);
                key.layers.push(KeyLayer {
                    ends: (key.bytes.len(), key.shown.len()),
                    ..*layer
                });
            }
            starts = layer.ends;
        }
        key
    }

    /// The labels left out, to check that the filter has them.
    pub(crate) fn left_out(&self) -> &[&'static str] {
        &self.left_out
    }

    /// The graph and the label that the key was made at.
    pub(crate) fn origin(&self) -> Option<(usize, &'static str)> {
        self.origin
    }

    pub(crate) fn made_at(&mut self, graph: usize, label: &'static str) {
        self.origin = Some((graph, label));
    }

    pub(crate) fn shape(&self) -> Shape {
        let mut left_out = self.left_out.clone();
        left_out.sort_unstable();
        Shape {
            left_out: left_out.into(),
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
    pub(crate) fn push_unkeyed(&mut self, label: Option<&'static str>) {
        self.layers.push(KeyLayer {
            label,
            ends: (self.bytes.len(), self.shown.len()),
            swapped: false,
        });
    }

    /// Adds a layer: its protocol, then its keys that swap places, in one order, then
    /// its others.
    pub(crate) fn push(
        &mut self,
        label: Option<&'static str>,
        protocol: ProtocolId,
        keys: &[Key<'_>],
        pairs: &[(FieldId, FieldId)],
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
            label,
            ends: (self.bytes.len(), self.shown.len()),
            swapped,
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
        for (id, value) in &self.shown {
            list.entry(&format_args!("{id}={value}"));
        }
        if self.one_way {
            list.entry(&format_args!("one way"));
        }
        list.finish()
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
