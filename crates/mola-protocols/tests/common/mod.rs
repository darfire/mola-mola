//! Helpers shared by the protocol tests.

#![allow(dead_code)] // Not every test file uses all of them.

use mola_core::*;
use mola_protocols::tcp;

/// An event, copied so that it can be kept and compared.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    pub packet: u64,
    pub timestamp: Option<Timestamp>,
    pub origin: Origin<'static>,
    pub kind: EventKind,
}

#[derive(Debug, Clone, PartialEq)]
pub enum EventKind {
    Layer(Layer<'static>),
    Undissected {
        reason: UndissectedReason,
        offset: usize,
        len: usize,
    },
    Discarded(Discard),
    Connection(ConnectionInfo),
    ConnectionEnded(ConnectionEnd),
    StreamData(StreamData<'static>),
    StreamGap(StreamGap),
    StreamEnd(StreamEnd),
}

fn keep<T>(events: &mut Vec<Event>, notice: &Notice<'_, T>, kind: EventKind) {
    events.push(Event {
        packet: notice.packet,
        timestamp: notice.timestamp,
        origin: notice.origin.clone().into_owned(),
        kind,
    });
}

/// Keeps what is found in packets: layers, leftovers and discarded payloads.
pub fn keep_layers(registry: Registry) -> Builder<Vec<Event>> {
    let mut builder = Mola::new(registry.clone())
        .on(UNDISSECTED, |events: &mut Vec<Event>, e| {
            let Undissected {
                reason,
                offset,
                len,
            } = e.what;
            let kind = EventKind::Undissected {
                reason,
                offset,
                len,
            };
            keep(events, e, kind);
        })
        .on(DISCARDED, |events, e| {
            keep(events, e, EventKind::Discarded(e.what));
        });
    for protocol in registry.protocols() {
        builder = builder.on(OnLayer::new(protocol), |events, e| {
            keep(events, e, EventKind::Layer(e.what.clone().into_owned()));
        });
    }
    builder
}

/// Keeps what happens to connections.
pub fn keep_connections(builder: Builder<Vec<Event>>) -> Builder<Vec<Event>> {
    builder
        .on(CONNECTION_PACKET, |events, e| {
            keep(events, e, EventKind::Connection(e.what));
        })
        .on(CONNECTION_END, |events, e| {
            keep(events, e, EventKind::ConnectionEnded(e.what));
        })
}

/// Keeps what streams carry.
pub fn keep_streams(builder: Builder<Vec<Event>>) -> Builder<Vec<Event>> {
    builder
        .on(tcp::STREAM_DATA, |events, e| {
            let data = StreamData {
                bytes: e.bytes.to_vec().into(),
                ..e.what
            };
            keep(events, e, EventKind::StreamData(data));
        })
        .on(tcp::STREAM_GAP, |events, e| {
            keep(events, e, EventKind::StreamGap(e.what));
        })
        .on(tcp::STREAM_END, |events, e| {
            keep(events, e, EventKind::StreamEnd(e.what));
        })
}

fn packet(link_type: LinkType, data: &[u8]) -> Packet<'_> {
    Packet {
        number: 1,
        timestamp: None,
        link_type,
        interface: 0,
        original_len: data.len() as u32,
        checksums: Checksums::Unknown,
        data,
    }
}

/// Analyzes one packet with every built-in protocol.
pub fn run_on(link_type: LinkType, data: &[u8]) -> Vec<EventKind> {
    let builder = keep_layers(mola_protocols::registry());
    let mut mola = builder.build(Vec::new()).unwrap();
    mola.process(&packet(link_type, data));
    mola.finish().into_iter().map(|e| e.kind).collect()
}

pub fn run(data: &[u8]) -> Vec<EventKind> {
    run_on(LinkType::ETHERNET, data)
}

/// Whether a packet passes a filter of one graph.
pub fn passes(graph: Graph, link_type: LinkType, data: &[u8]) -> bool {
    let mut mola = Mola::new(mola_protocols::registry())
        .filter([graph])
        .on(PACKET, |passed, _| *passed = true)
        .build(false)
        .unwrap();
    mola.process(&packet(link_type, data));
    mola.finish()
}

pub fn layers<'a>(events: &'a [EventKind]) -> Vec<&'a Layer<'static>> {
    let layer = |event: &'a EventKind| match event {
        EventKind::Layer(layer) => Some(layer),
        _ => None,
    };
    events.iter().filter_map(layer).collect()
}

pub fn names(events: &[EventKind]) -> Vec<&'static str> {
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
        for layer in layers(&run_on(link_type, data)) {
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

/// Spreads traffic over workers by addresses, ports and protocol, the same in both
/// directions, from the first layer with ports.
///
/// Stacks of Ethernet, with a VLAN tag or not, IPv4 or IPv6, then TCP or UDP are read
/// at fixed offsets; so are raw IP and Linux cooked captures. ICMP and other protocols
/// without ports go by their addresses. A walked key comes last, for everything else.
pub fn distribution_keys() -> Vec<mola_core::DistributionKey> {
    use mola_core::DistributionKey;
    use mola_protocols::sll::{self, v2::SLL2};
    use mola_protocols::{ethernet, icmp, icmpv6, ipv4, ipv6, tcp, udp, vlan};
    let mut keys = Vec::new();
    let ethernet = DistributionKey::stack()
        .start(ethernet::ETHERNET)
        .unkeyed()
        .maybe(vlan::VLAN)
        .unkeyed();
    let links = [
        Some(ethernet),
        None,
        Some(DistributionKey::stack().start(sll::SLL).unkeyed()),
        Some(DistributionKey::stack().start(SLL2).unkeyed()),
    ];
    for link in links {
        for ip in [ipv4::IPV4, ipv6::IPV6] {
            let base = match &link {
                Some(link) => link.clone().then(ip),
                None => DistributionKey::stack().start(ip),
            };
            keys.push(base.clone().then(tcp::TCP).into());
            keys.push(base.clone().then(udp::UDP).into());
            keys.push(base.into());
        }
    }
    keys.push(
        DistributionKey::new()
            .pair(ipv4::SRC, ipv4::DST)
            .pair(ipv6::SRC, ipv6::DST)
            .pair(tcp::SRC_PORT, tcp::DST_PORT)
            .pair(udp::SRC_PORT, udp::DST_PORT)
            .stop_after([tcp::TCP, udp::UDP, icmp::ICMP, icmpv6::ICMPV6]),
    );
    keys
}
