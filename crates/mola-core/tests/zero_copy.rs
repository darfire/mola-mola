//! Checks that the engine neither copies packet data, nor decodes fields nobody
//! reads, nor allocates per packet.

#![allow(unsafe_code)] // Counting allocations takes a custom allocator.

use std::alloc::{GlobalAlloc, Layout, System};
use std::borrow::Cow;
use std::cell::Cell;

use mola_core::*;

thread_local! {
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
    static LISTED: Cell<usize> = const { Cell::new(0) };
    static ONLY_TEXT: Cell<bool> = const { Cell::new(false) };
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

fields! {
    const FIELDS;
    const BYTES = FieldId::new(CHUNK, "bytes", decode::bytes).at(0..4);
    const TEXT = FieldId::new(CHUNK, "text", counted_text);
}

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

    fn fields(&self) -> &'static [FieldId] {
        FIELDS
    }

    fn keys(&self) -> &'static [FieldId] {
        &[BYTES]
    }

    fn probes(&self) -> Probes {
        Probes::Anywhere
    }

    fn probe(&self, _data: &[u8], _context: ProbeContext<'_>) -> Probe {
        Probe::Likely
    }

    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        data.get(..4).ok_or(DissectError::Truncated)?;
        context.select(Selector::Protocol(CHUNK, 0));
        Ok(Next::Payload(4..data.len()))
    }

    fn parse_fields(&self, _data: &[u8], list: &mut FieldList<'_>) {
        LISTED.set(LISTED.get() + 1);
        assert!(!list.is_done());
        list.add(TEXT, 0..4);
        ONLY_TEXT.set(list.is_done());
    }
}

/// Runs `look` on each layer of a few packets, and returns how many allocations
/// the later ones took.
fn run(look: impl Fn(&Layer<'_>, &[u8])) -> usize {
    let mut registry = Registry::new();
    registry.register(Chunk);
    // A rule, since those look at keys.
    let depth = Depth::default().rule(
        Filter::Field(BYTES, b"only".to_vec().into()),
        Settings::new().level(CHUNK, Level::Full),
    );
    let mut engine = Engine::new(registry, depth);
    let mut allocations = 0;
    for round in 0..3 {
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
            look(&layer, &data);
            layers += 1;
        });
        // The first packet fills the engine's buffers.
        if round > 0 {
            allocations += ALLOCATIONS.get() - before;
        }
        assert_eq!(layers, 4);
    }
    allocations
}

#[test]
fn nothing_is_listed_or_decoded_unless_asked_for() {
    assert_eq!(run(|_, _| {}), 0);
    assert_eq!((LISTED.take(), DECODED.take()), (0, 0));

    run(|layer, _| layer.visit_fields(|_| {}));
    assert_eq!((LISTED.take(), DECODED.take()), (3 * 4, 0));
    assert!(!ONLY_TEXT.get());

    // Fixed positions need no searching.
    let look = |layer: &Layer<'_>, data: &[u8]| {
        let expected = &data[layer.offset..layer.offset + 4];
        assert_eq!(layer.value(BYTES), Some(expected.into()));
    };
    assert_eq!(run(look), 0);
    assert_eq!((LISTED.take(), DECODED.take()), (0, 0));

    // Only the layer and the field that are asked for.
    let look = |layer: &Layer<'_>, _: &[u8]| {
        if layer.offset == 4 {
            assert_eq!(layer.value(TEXT), Some("four".into()));
        }
    };
    assert_eq!(run(look), 0);
    assert_eq!((LISTED.take(), DECODED.take()), (3, 3));
    assert!(ONLY_TEXT.get(), "the dissector can stop once it is found");
}

#[test]
fn values_point_into_the_packet() {
    let allocations = run(|layer, data| {
        layer.visit_fields(|field| {
            let start = match field.value() {
                Value::Bytes(Cow::Borrowed(bytes)) => bytes.as_ptr(),
                Value::Text(Cow::Borrowed(text)) => text.as_ptr(),
                other => panic!("expected a borrowed value, got {other:?}"),
            };
            assert_eq!(start, data[field.range()].as_ptr());
        });
    });
    assert_eq!(allocations, 0);
}

#[test]
fn owned_layers_keep_their_values() {
    run(|layer, _| {
        let owned = layer.clone().into_owned();
        DECODED.set(0);
        assert_eq!(owned.value(TEXT), layer.value(TEXT));
        assert_eq!(DECODED.get(), 1, "only the original decodes");
        assert_eq!(owned, *layer);
    });
}
