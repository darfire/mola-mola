//! Ethernet, VLAN and ARP, through the engine.

use mola_core::*;
use mola_protocols::{arp, ethernet, vlan};

fn run(depth: Depth, data: &[u8]) -> Vec<EventKind<'static>> {
    let packet = Packet {
        number: 1,
        timestamp: None,
        link_type: LinkType::ETHERNET,
        interface: 0,
        original_len: data.len() as u32,
        data,
    };
    let mut events = Vec::new();
    Engine::new(mola_protocols::registry(), depth)
        .process(&packet, |event| events.push(event.into_owned().kind));
    events
}

fn full() -> Depth {
    Depth::new(Settings::new().default_level(Level::Full))
}

fn layers<'a>(events: &'a [EventKind<'a>]) -> Vec<&'a Layer<'a>> {
    let layer = |event: &'a EventKind<'a>| match event {
        EventKind::Layer(layer) => Some(layer),
        _ => None,
    };
    events.iter().filter_map(layer).collect()
}

/// The fields as text, for comparison at a glance.
fn fields(layer: &Layer<'_>) -> Vec<(&'static str, Value<'static>)> {
    let field = |f: &Field<'_>| (f.id().name(), f.value().into_owned());
    layer.fields().iter().map(field).collect()
}

const DST: [u8; 6] = [0xff; 6];
const SRC: [u8; 6] = [0, 0x0b, 0x82, 1, 0xfc, 0x42];

fn frame(rest: &[&[u8]]) -> Vec<u8> {
    [&DST[..], &SRC]
        .into_iter()
        .chain(rest.iter().copied())
        .flatten()
        .copied()
        .collect()
}

const ARP_REQUEST: &[u8] = &[
    0, 1, 8, 0, 6, 4, 0, 1, // header
    0, 0x0b, 0x82, 1, 0xfc, 0x42, 10, 0, 0, 1, // sender
    0, 0, 0, 0, 0, 0, 10, 0, 0, 2, // target
];

#[test]
fn arp_over_stacked_vlans_with_padding() {
    let data = frame(&[
        &[0x88, 0xa8, 0x00, 0x64],
        &[0x81, 0x00, 0xb0, 0xc8],
        &[0x08, 0x06],
        ARP_REQUEST,
        &[0; 10],
    ]);
    let events = run(full(), &data);
    let [ethernet, outer, inner, arp] = layers(&events)[..] else {
        panic!("{events:?}");
    };
    assert_eq!(events.len(), 4, "padding is not reported");
    assert_eq!(
        fields(ethernet),
        [
            ("dst", DST.into()),
            ("src", SRC.into()),
            ("type", 0x88a8u16.into())
        ]
    );
    assert_eq!(
        fields(outer),
        [
            ("priority", 0u8.into()),
            ("drop_eligible", false.into()),
            ("id", 100u8.into()),
            ("type", 0x8100u16.into()),
        ]
    );
    assert_eq!(
        fields(inner),
        [
            ("priority", 5u8.into()),
            ("drop_eligible", true.into()),
            ("id", 200u8.into()),
            ("type", 0x0806u16.into()),
        ]
    );
    let ip = |last| std::net::IpAddr::from([10, 0, 0, last]).into();
    assert_eq!(
        fields(arp),
        [
            ("hardware_type", 1u8.into()),
            ("protocol_type", 0x0800u16.into()),
            ("hardware_length", 6u8.into()),
            ("protocol_length", 4u8.into()),
            ("operation", 1u8.into()),
            ("sender_mac", SRC.into()),
            ("sender_ip", ip(1)),
            ("target_mac", [0; 6].into()),
            ("target_ip", ip(2)),
        ]
    );
    assert_eq!(arp.field(arp::TARGET_IP).unwrap().range(), 46..50);
}

#[test]
fn a_length_in_place_of_a_type_excludes_padding() {
    let data = frame(&[&[0, 3], b"llc", &[0; 43]]);
    let events = run(Depth::default(), &data);
    let length = layers(&events)[0].value(ethernet::LENGTH);
    assert_eq!(length, Some(3u8.into()));
    let rest = EventKind::Undissected {
        reason: UndissectedReason::NoDissector,
        offset: 14,
        len: 3,
    };
    assert_eq!(events[1], rest);
    // A capture that cut the payload short still yields what there is.
    let events = run(Depth::default(), &data[..16]);
    assert!(matches!(events[1], EventKind::Undissected { len: 2, .. }));
}

#[test]
fn numbers_between_lengths_and_types_are_invalid() {
    let events = run(Depth::default(), &frame(&[&[0x05, 0xdd], b"abc"]));
    let error = layers(&events)[0].error;
    assert!(matches!(error, Some(DissectError::Invalid(_))));
}

#[test]
fn rules_match_addresses_and_vlans() {
    let data = frame(&[&[0x81, 0, 0, 7, 0x08, 0x06], ARP_REQUEST]);
    let level = |filter| {
        let settings = Settings::new().level(arp::ARP, Level::Identify);
        let events = run(Depth::default().rule(filter, settings), &data);
        layers(&events)[2].level
    };
    for matching in [ethernet::address(SRC), ethernet::address(DST), vlan::id(7)] {
        assert_eq!(level(matching), Level::Identify);
    }
    for other in [ethernet::address([9; 6]), vlan::id(8)] {
        assert_eq!(level(other), Level::Headers);
    }
}

#[test]
fn arp_with_other_address_sizes_gives_bytes() {
    let message = [&[0, 1, 8, 0, 2, 1, 0, 2][..], b"mmpMMP"].concat();
    let events = run(Depth::default(), &frame(&[&[8, 6], &message]));
    let arp = layers(&events)[1];
    assert_eq!(arp.error, None);
    let value = |id| arp.value(id).unwrap();
    assert_eq!(value(arp::SENDER_MAC), b"mm"[..].into());
    assert_eq!(value(arp::TARGET_IP), b"P"[..].into());
}

#[test]
fn every_cut_point_is_reported_and_never_panics() {
    let data = frame(&[&[0x81, 0, 0, 7, 0x08, 0x06], ARP_REQUEST]);
    for cut in 1..data.len() {
        let events = run(full(), &data[..cut]);
        let layers = layers(&events);
        let last = layers.last().unwrap();
        // A cut exactly between two layers leaves nothing to complain about.
        let between = cut == 14 || cut == 18;
        let expected = (!between).then_some(DissectError::Truncated);
        assert_eq!(last.error, expected, "cut at {cut}");
        for layer in layers {
            for field in layer.fields() {
                assert!(field.range().end <= cut);
            }
        }
    }
}
