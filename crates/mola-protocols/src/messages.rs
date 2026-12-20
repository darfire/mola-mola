//! Messages that come in pieces, for protocols whose messages can be long.

use std::ops::Range;

use mola_core::{EventId, StreamContext};

/// How much of a message came so far.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Message {
    /// Whether it was too long to keep, so that the rest is left out.
    cut: bool,
}

impl Message {
    /// Adds bytes that come from `range` in the data. If there is no more room,
    /// reports `too_long` about those before, once.
    pub fn add(
        &mut self,
        bytes: &[u8],
        range: Range<usize>,
        too_long: EventId,
        context: &mut StreamContext<'_>,
    ) {
        if !self.cut && !context.keep_bytes(bytes, range) {
            self.cut = true;
            context.event_kept(too_long);
            context.clear_kept();
        }
    }

    /// Reports the whole message, unless it was too long.
    pub fn end(self, event: EventId, context: &mut StreamContext<'_>) {
        if !self.cut {
            context.event_kept(event);
            context.clear_kept();
        }
    }
}
