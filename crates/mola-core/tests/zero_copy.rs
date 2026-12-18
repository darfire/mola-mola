//! Checks that the engine neither copies packet data, nor decodes fields nobody
//! reads, nor allocates per packet.

#![allow(unsafe_code)] // Counting allocations takes a custom allocator.

use std::alloc::{GlobalAlloc, Layout, System};
use std::borrow::Cow;
use std::cell::Cell;

use mola_core::*;

thread_local! {
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
    static DECODED: Cell<usize> = const { Cell::new(0) };
}

struct Counting;

// SAFETY: defers to the system allocator for everything but the count.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.set(ALLOCATIONS.get() + 1);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const CHUNK: ProtocolId = ProtocolId::new("chunk");
const BYTES: FieldId = FieldId::key(CHUNK, "bytes", decode::bytes);
const TEXT: FieldId = FieldId::new(CHUNK, "text", counted_text);

fn counted_text(layer: &[u8], range: std::ops::Range<usize>) -> Value<'_> {
    DECODED.set(DECODED.get() + 1);
    decode::text(layer, range)
}

/// Each layer is four bytes of text, followed by the next layer.
struct Chunk;

impl PacketDissector for Chunk {
    fn protocol(&self) -> ProtocolId {
        CHUNK
    }

    fn probe(&self, _data: &[u8], _context: ProbeContext<'_>) -> Probe {
        Probe::Likely
    }

    fn dissect<'p>(
        &self,
        data: &'p [u8],
        context: &mut LayerContext<'_, 'p>,
    ) -> Result<Next, DissectError> {
        data.get(..4).ok_or(DissectError::Truncated)?;
        context.header(BYTES, 0..4);
        context.header(TEXT, 0..4);
        context.select(Selector::Protocol(CHUNK, 0));
        Ok(Next::Payload(4..data.len()))
    }
}

#[test]
fn values_are_borrowed_and_lazy_and_buffers_reused() {
    let mut registry = Registry::new();
    registry.register(Chunk);
    let depth = Depth::default().rule(
        Filter::Field(BYTES, b"only".to_vec().into()),
        Settings::new().level(CHUNK, Level::Full),
    );
    let mut engine = Engine::new(registry, depth);

    let mut per_packet = Vec::with_capacity(3);
    for _ in 0..3 {
        // New each time, to show that the engine keeps no hold on a packet.
        let data = b"onlyfourwordhere".to_vec();
        let packet = Packet {
            number: 7,
            timestamp: None,
            link_type: LinkType::ETHERNET,
            interface: 0,
            original_len: data.len() as u32,
            data: &data,
        };
        let mut layers = 0;
        let before = ALLOCATIONS.get();
        engine.process(&packet, |event| {
            let EventKind::Layer(layer) = event.kind else {
                panic!("expected a layer");
            };
            // Looks at the values of the first layer only.
            let before = DECODED.get();
            for field in layer.fields.iter().filter(|_| layers == 0) {
                let start = match field.value() {
                    Value::Bytes(Cow::Borrowed(bytes)) => bytes.as_ptr(),
                    Value::Text(Cow::Borrowed(text)) => text.as_ptr(),
                    other => panic!("expected a borrowed value, got {other:?}"),
                };
                assert_eq!(start, data[field.range()].as_ptr());
            }
            assert_eq!(DECODED.get() - before, usize::from(layers == 0));
            layers += 1;
        });
        per_packet.push(ALLOCATIONS.get() - before);
        assert_eq!(layers, 4);
        assert_eq!(DECODED.take(), 1, "unread values are never decoded");
    }
    assert!(per_packet[0] > 0, "the first packet fills the buffers");
    assert_eq!(per_packet[1..], [0, 0]);
}

#[test]
fn eager_settings_decode_once_whether_read_or_not() {
    let mut registry = Registry::new();
    registry.register(Chunk);
    let rule = |settings: Settings| {
        let filter = Filter::Field(BYTES, b"word".to_vec().into());
        let mut engine = Engine::new(
            registry.clone(),
            Depth::default().rule(filter, settings.eager(true)),
        );
        let packet = Packet {
            number: 7,
            timestamp: None,
            link_type: LinkType::ETHERNET,
            interface: 0,
            original_len: 12,
            data: b"wordnextlast",
        };
        let mut texts = Vec::new();
        DECODED.set(0);
        engine.process(&packet, |event| {
            let EventKind::Layer(layer) = event.kind else {
                panic!("expected a layer");
            };
            let before = DECODED.get();
            if let Some(field) = layer.field(TEXT) {
                // The rule applies from the second layer on.
                let reads = if layer.offset == 0 { 2 } else { 0 };
                assert_eq!(field.value(), field.value());
                assert_eq!(DECODED.get() - before, reads);
                texts.push((field.range(), field.value().into_owned()));
            }
        });
        texts
    };
    let expected = [(0..4, "word"), (4..8, "next"), (8..12, "last")];
    assert_eq!(
        rule(Settings::new()),
        expected.map(|(range, text)| (range, text.into()))
    );
    // Once lazily for the first layer's final read and twice for the
    // comparison, then once for each eager layer.
    assert_eq!(DECODED.get(), 5);

    // Fields that are not reported are not decoded.
    rule(Settings::new().default_level(Level::Identify));
    assert_eq!(DECODED.get(), 3);
}
