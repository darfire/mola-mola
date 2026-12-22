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
/// [`same_way`](Self::same_way) also tells the directions apart.
#[derive(Clone, Default)]
pub struct FlowKey {
    bytes: Vec<u8>,
    /// A bit for each layer: whether this packet had its pairs the other way around.
    swapped: u64,
    /// For showing it: each value.
    shown: Vec<(FieldId, Value<'static>)>,
}

impl FlowKey {
    /// Whether this is the same flow in the same direction.
    pub fn same_way(&self, other: &Self) -> bool {
        self == other && self.swapped == other.swapped
    }

    /// Adds the layer at `index` among those of the key: its protocol, then its keys
    /// that swap places, in one order, then its others.
    pub(crate) fn push(
        &mut self,
        index: usize,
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
        if swapped && index < 64 {
            self.swapped |= 1 << index;
        }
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
    }
}

impl PartialEq for FlowKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for FlowKey {}

impl Hash for FlowKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
    }
}

impl std::fmt::Debug for FlowKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut list = f.debug_list();
        for (id, value) in &self.shown {
            list.entry(&format_args!("{id}={value}"));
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
