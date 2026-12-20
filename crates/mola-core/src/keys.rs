use std::ops::Range;

use crate::{Field, FieldId, Value};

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

    /// Whether any layer has this value for the field, or `None` if the field
    /// has not been seen.
    pub fn include(&self, id: FieldId, value: &Value<'_>) -> Option<bool> {
        let mut result = None;
        for key in self.0.iter().filter(|k| k.id == id) {
            if key.value() == *value {
                return Some(true);
            }
            result = Some(false);
        }
        result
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

    pub(crate) fn field(&self) -> Field<'a> {
        Field::located(
            self.id,
            self.layer,
            self.offset as usize,
            self.start as usize..self.end as usize,
        )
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
