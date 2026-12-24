//! Keeps panics in callbacks and dissectors from ending a run, if the application
//! asks to be told of them instead.
//!
//! Each is caught where this crate calls outside code, so that none passes through
//! the engine, whose own state stays whole.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::Duration;

use crate::{
    Carries, Connections, Direction, DissectError, EventId, FieldId, FieldList, Form, Layer,
    LayerContext, Layout, Next, PacketDissector, Probe, ProbeContext, Probes, ProtocolId, Rest,
    Resync, StreamContext, StreamDissector, StreamProtocol,
};

/// A panic that did not end the run. See [`PANICKED`](crate::PANICKED).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Panicked {
    /// The protocol whose dissector panicked, or `None` if a callback did.
    pub protocol: Option<ProtocolId>,
    /// What it said, if it said it with text.
    pub message: String,
}

/// Most panics kept until the packet that caused them is done.
const MAX_WAITING: usize = 16;

thread_local! {
    /// Whether there are any in `WAITING`, for a quick look after each packet.
    static ANY: Cell<bool> = const { Cell::new(false) };
    /// Those on this thread that were not reported yet.
    static WAITING: RefCell<Vec<Panicked>> = const { RefCell::new(Vec::new()) };
}

/// What a panic said, if it said it with text.
pub(crate) fn message(panic: &(dyn Any + Send)) -> String {
    let text = panic.downcast_ref::<&str>().copied();
    let text = text.or_else(|| panic.downcast_ref::<String>().map(String::as_str));
    text.unwrap_or_default().to_owned()
}

/// Runs outside code. Notes a panic, and returns `None` then.
///
/// What the code was changing may be left half done. The state of a tap is its own
/// business, and whatever else is passed in must not be used again.
#[inline]
pub(crate) fn guard<T>(protocol: Option<ProtocolId>, run: impl FnOnce() -> T) -> Option<T> {
    match catch_unwind(AssertUnwindSafe(run)) {
        Ok(result) => Some(result),
        Err(panic) => {
            note(protocol, message(&*panic));
            None
        }
    }
}

#[cold]
#[inline(never)]
fn note(protocol: Option<ProtocolId>, message: String) {
    ANY.set(true);
    WAITING.with_borrow_mut(|waiting| {
        if waiting.len() < MAX_WAITING {
            waiting.push(Panicked { protocol, message });
        }
    });
}

/// Whether there are any.
#[inline]
pub(crate) fn any() -> bool {
    ANY.get()
}

/// Takes the panics on this thread that were not reported yet.
pub(crate) fn take() -> Vec<Panicked> {
    ANY.set(false);
    WAITING.take()
}

/// Runs a distribution key's function. One that panics adds nothing more to the key.
pub(crate) fn distribution_key(run: impl FnOnce() -> crate::Walk) -> crate::Walk {
    guard(None, run).unwrap_or(crate::Walk::Stop)
}

/// A packet dissector whose panics are caught.
pub(crate) struct CaughtPacket(pub Arc<dyn PacketDissector>);

impl PacketDissector for CaughtPacket {
    fn protocol(&self) -> ProtocolId {
        self.0.protocol()
    }

    fn probes(&self) -> Probes {
        self.0.probes()
    }

    fn carries(&self) -> Option<&'static [Carries]> {
        self.0.carries()
    }

    fn probe(&self, data: &[u8], context: ProbeContext<'_>) -> Probe {
        guard(Some(self.protocol()), || self.0.probe(data, context)).unwrap_or(Probe::No)
    }

    fn fields(&self) -> &'static [FieldId] {
        self.0.fields()
    }

    fn keys(&self) -> &'static [FieldId] {
        self.0.keys()
    }

    fn events(&self) -> &'static [EventId] {
        self.0.events()
    }

    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        let parsed = guard(Some(self.protocol()), || self.0.parse_frame(data, context));
        parsed.unwrap_or(Err(DissectError::Panicked))
    }

    /// Runs only when a callback reads fields, and calls it back for each, so a
    /// panic here is left to the callback's guard.
    fn parse_fields(&self, data: &[u8], list: &mut FieldList<'_>) {
        self.0.parse_fields(data, list);
    }

    fn fragment_timeout(&self) -> Option<Duration> {
        self.0.fragment_timeout()
    }

    fn endpoints(&self) -> &'static [(FieldId, FieldId)] {
        self.0.endpoints()
    }

    fn identity(&self) -> &'static [FieldId] {
        self.0.identity()
    }

    fn adds_connection(&self) -> bool {
        self.0.adds_connection()
    }

    fn next_protocols(&self) -> &'static [(crate::Selector, ProtocolId)] {
        self.0.next_protocols()
    }

    fn link_types(&self) -> &'static [crate::LinkType] {
        self.0.link_types()
    }

    fn connection(&self) -> Option<Connections> {
        self.0.connection()
    }

    fn layout(&self) -> Option<Layout> {
        self.0.layout()
    }
}

/// A stream protocol whose panics are caught.
pub(crate) struct CaughtStream(pub Arc<dyn StreamProtocol>);

impl StreamProtocol for CaughtStream {
    fn protocol(&self) -> ProtocolId {
        self.0.protocol()
    }

    fn fields(&self) -> &'static [FieldId] {
        self.0.fields()
    }

    fn events(&self) -> &'static [EventId] {
        self.0.events()
    }

    fn form(&self) -> Form {
        self.0.form()
    }

    fn has_inner(&self) -> bool {
        self.0.has_inner()
    }

    fn opening_events(&self) -> &'static [EventId] {
        self.0.opening_events()
    }

    fn follows(&self) -> &'static [EventId] {
        self.0.follows()
    }

    fn raw_openings(&self) -> &'static [EventId] {
        self.0.raw_openings()
    }

    fn handed_over(&self, event: EventId, opening: &Layer<'_>) -> Option<ProtocolId> {
        self.0.handed_over(event, opening)
    }

    fn probe(&self, data: &[u8]) -> Probe {
        guard(Some(self.protocol()), || self.0.probe(data)).unwrap_or(Probe::No)
    }

    fn open(&self) -> Box<dyn StreamDissector> {
        let protocol = self.protocol();
        Box::new(CaughtReader {
            protocol,
            reader: guard(Some(protocol), || self.0.open()),
        })
    }

    fn open_inside(&self, opening: &Layer<'_>) -> Option<Box<dyn StreamDissector>> {
        let protocol = self.protocol();
        // Caught, it counts as a reader that panicked.
        let reader = match guard(Some(protocol), || self.0.open_inside(opening)) {
            Some(reader) => Some(reader?),
            None => None,
        };
        Some(Box::new(CaughtReader { protocol, reader }))
    }

    /// As for packets.
    fn parse_fields(&self, event: EventId, data: &[u8], list: &mut FieldList<'_>) {
        self.0.parse_fields(event, data, list);
    }
}

/// Follows a connection until its dissector panics.
struct CaughtReader {
    protocol: ProtocolId,
    /// Gone once it panicked, since it may not make sense any more.
    reader: Option<Box<dyn StreamDissector>>,
}

impl CaughtReader {
    fn run<T>(&mut self, run: impl FnOnce(&mut dyn StreamDissector) -> T) -> Option<T> {
        let mut reader = self.reader.take()?;
        let result = guard(Some(self.protocol), || run(&mut *reader))?;
        self.reader = Some(reader);
        Some(result)
    }
}

impl StreamDissector for CaughtReader {
    fn data(
        &mut self,
        data: &[u8],
        context: &mut StreamContext<'_>,
    ) -> Result<usize, DissectError> {
        self.run(|reader| reader.data(data, context))
            .unwrap_or(Err(DissectError::Panicked))
    }

    fn piece(
        &mut self,
        stream: u64,
        bytes: &[u8],
        rest: Rest,
        context: &mut StreamContext<'_>,
    ) -> Result<(), DissectError> {
        self.run(|reader| reader.piece(stream, bytes, rest, context))
            .unwrap_or(Err(DissectError::Panicked))
    }

    fn gap(&mut self, direction: Direction, len: u64) -> Resync {
        self.run(|reader| reader.gap(direction, len))
            .unwrap_or(Resync::GiveUp)
    }

    fn end(&mut self, context: &mut StreamContext<'_>) {
        self.run(|reader| reader.end(context));
    }
}
