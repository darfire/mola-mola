use crate::{Field, FieldId, Value};

/// The key fields found so far in one packet, outermost layer first.
///
/// They say whose traffic this is. A tunnel can contribute the same field more
/// than once.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Keys<'a>(pub(crate) Vec<Field<'a>>);

impl<'a> Keys<'a> {
    /// Creates an empty list.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a field of the innermost layer.
    pub fn push(&mut self, field: Field<'a>) {
        self.0.push(field);
    }

    /// Every field, outermost layer first.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &Field<'a>> {
        self.0.iter()
    }

    /// The innermost value of a field.
    pub fn get(&self, id: FieldId) -> Option<Value<'_>> {
        self.0.iter().rev().find(|f| f.id() == id).map(Field::value)
    }

    /// Whether any layer has this value for the field, or `None` if the field
    /// has not been seen.
    pub fn include(&self, id: FieldId, value: &Value<'_>) -> Option<bool> {
        let mut result = None;
        for field in self.0.iter().filter(|f| f.id() == id) {
            if field.value() == *value {
                return Some(true);
            }
            result = Some(false);
        }
        result
    }
}
