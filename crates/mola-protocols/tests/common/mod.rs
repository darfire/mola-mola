//! Helpers shared by the protocol tests.

#![allow(dead_code)] // Not every test file uses all of them.

use mola_core::*;

/// Analyzes one packet with every built-in protocol.
pub fn run_on(link_type: LinkType, depth: Depth, data: &[u8]) -> Vec<EventKind<'static>> {
    run_with(
        Engine::new(mola_protocols::registry(), depth),
        link_type,
        data,
    )
}

/// Like [`run_on`], with fragments left apart.
pub fn run_apart(link_type: LinkType, depth: Depth, data: &[u8]) -> Vec<EventKind<'static>> {
    let engine = Engine::new(mola_protocols::registry(), depth).reassembly(None);
    run_with(engine, link_type, data)
}

/// Analyzes one packet. Connections are not tracked: these tests are about
/// layers, and connections have tests of their own.
fn run_with(engine: Engine, link_type: LinkType, data: &[u8]) -> Vec<EventKind<'static>> {
    let mut engine = engine.connections(None);
    let packet = Packet {
        number: 1,
        timestamp: None,
        link_type,
        interface: 0,
        original_len: data.len() as u32,
        data,
    };
    let mut events = Vec::new();
    engine.process(&packet, |event| events.push(event.into_owned().kind));
    events
}

pub fn run(depth: Depth, data: &[u8]) -> Vec<EventKind<'static>> {
    run_on(LinkType::ETHERNET, depth, data)
}

pub fn full() -> Depth {
    Depth::new(Settings::new().default_level(Level::Full))
}

pub fn layers<'a>(events: &'a [EventKind<'a>]) -> Vec<&'a Layer<'a>> {
    let layer = |event: &'a EventKind<'a>| match event {
        EventKind::Layer(layer) => Some(layer),
        _ => None,
    };
    events.iter().filter_map(layer).collect()
}

pub fn names(events: &[EventKind<'_>]) -> Vec<&'static str> {
    layers(events).iter().map(|l| l.protocol.name()).collect()
}

/// The fields by name, for comparison at a glance.
pub fn fields(layer: &Layer<'_>) -> Vec<(&'static str, Value<'static>)> {
    let field = |f: &Field<'_>| (f.id().name(), f.value().into_owned());
    layer.fields().iter().map(field).collect()
}

/// Cuts and corrupts a packet in many ways, and reads every value each time.
/// Panics if a dissector does, or if a field lies outside the packet.
pub fn torture(link_type: LinkType, packet: &[u8]) {
    let check = |data: &[u8]| {
        for layer in layers(&run_on(link_type, full(), data)) {
            for field in layer.fields() {
                assert!(field.range().end <= data.len());
            }
        }
    };
    for cut in 0..packet.len() {
        check(&packet[..cut]);
    }
    for at in 0..packet.len() {
        for value in [0, 1, 0x0f, 0x40, 0x60, 0x7f, 0x80, 0xf0, 0xff] {
            let mut corrupt = packet.to_vec();
            corrupt[at] = value;
            check(&corrupt);
        }
    }
}
