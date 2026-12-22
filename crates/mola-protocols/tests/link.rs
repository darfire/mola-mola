//! Ethernet, VLAN and ARP, through `Mola`.

mod common;

use common::*;
use mola_core::*;
use mola_protocols::{arp, ethernet, ipv4, loopback, sll, vlan};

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
    let events = run(&data);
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
    let events = run(&data);
    let length = layers(&events)[0].value(ethernet::LENGTH);
    assert_eq!(length, Some(3u8.into()));
    let rest = EventKind::Undissected {
        reason: UndissectedReason::NoDissector,
        offset: 14,
        len: 3,
    };
    assert_eq!(events[1], rest);
    // A capture that cut the payload short still yields what there is.
    let events = run(&data[..16]);
    assert!(matches!(events[1], EventKind::Undissected { len: 2, .. }));
}

#[test]
fn numbers_between_lengths_and_types_are_invalid() {
    let events = run(&frame(&[&[0x05, 0xdd], b"abc"]));
    let error = layers(&events)[0].error;
    assert!(matches!(error, Some(DissectError::Invalid(_))));
}

#[test]
fn filters_match_addresses_and_vlans() {
    let data = frame(&[&[0x81, 0, 0, 7, 0x08, 0x06], ARP_REQUEST]);
    let passes = |graph| passes(graph, LinkType::ETHERNET, &data);
    let ethernet = |test| {
        Graph::build(|g| {
            g.start(ethernet::ETHERNET).test(test);
        })
    };
    let vlan = |id| {
        Graph::build(|g| {
            g.start(ethernet::ETHERNET)
                .then(vlan::VLAN)
                .test(vlan::id(id));
        })
    };
    for matching in [
        ethernet(ethernet::address(SRC)),
        ethernet(ethernet::address(DST)),
        vlan(7),
    ] {
        assert!(passes(matching));
    }
    for other in [ethernet(ethernet::address([9; 6])), vlan(8)] {
        assert!(!passes(other));
    }
    // With a tag, a graph that wants none does not match.
    let untagged = Graph::build(|g| {
        g.start(ethernet::ETHERNET).then(arp::ARP);
    });
    assert!(!passes(untagged));
    let tagged = Graph::build(|g| {
        g.start(ethernet::ETHERNET).maybe(vlan::VLAN).then(arp::ARP);
    });
    assert!(passes(tagged));
}

#[test]
fn arp_with_other_address_sizes_gives_bytes() {
    let message = [&[0, 1, 8, 0, 2, 1, 0, 2][..], b"mmpMMP"].concat();
    let events = run(&frame(&[&[8, 6], &message]));
    let arp = layers(&events)[1];
    assert_eq!(arp.error, None);
    let value = |id| arp.value(id);
    assert_eq!(value(arp::SENDER_HARDWARE), Some(b"mm"[..].into()));
    assert_eq!(value(arp::TARGET_PROTOCOL), Some(b"P"[..].into()));
    assert_eq!(value(arp::SENDER_MAC), None);
    assert_eq!(value(arp::TARGET_IP), None);
}

#[test]
fn arp_addresses_are_typed_only_when_declared() {
    let names = |hardware: u16, protocol: u16| {
        let mut message = ARP_REQUEST.to_vec();
        message[0..2].copy_from_slice(&hardware.to_be_bytes());
        message[2..4].copy_from_slice(&protocol.to_be_bytes());
        let events = run(&frame(&[&[8, 6], &message]));
        let names: Vec<_> = layers(&events)[1]
            .fields()
            .iter()
            .filter(|f| !f.id().is_detail())
            .map(|f| f.id().name())
            .collect();
        names[1..].to_vec()
    };
    let typed = ["sender_mac", "sender_ip", "target_mac", "target_ip"];
    assert_eq!(names(1, 0x0800), typed);
    assert_eq!(names(6, 0x0800), typed, "IEEE 802");
    let raw = [
        "sender_hardware",
        "sender_protocol",
        "target_hardware",
        "target_protocol",
    ];
    let [hardware, protocol, target_hardware, target_protocol] = raw;
    assert_eq!(names(37, 0), raw);
    assert_eq!(
        names(37, 0x0800),
        [hardware, "sender_ip", target_hardware, "target_ip"]
    );
    assert_eq!(
        names(1, 0x86dd),
        ["sender_mac", protocol, "target_mac", target_protocol]
    );
}

#[test]
fn every_cut_point_is_reported_and_never_panics() {
    let data = frame(&[&[0x81, 0, 0, 7, 0x08, 0x06], ARP_REQUEST]);
    for cut in 1..data.len() {
        let events = run(&data[..cut]);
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
    torture(LinkType::ETHERNET, &data);
}

/// Linux cooked headers with an address of this length, both versions.
fn cooked(address_length: u8, kind: u16, payload: &[u8]) -> [(LinkType, Vec<u8>); 2] {
    let kind = kind.to_be_bytes();
    let address = [SRC[0], SRC[1], SRC[2], SRC[3], SRC[4], SRC[5], 0, 0];
    let first = [
        &[0, 4, 0, 1, 0, address_length],
        &address[..],
        &kind,
        payload,
    ];
    let second = [0, 0, 0, 0, 0, 3, 0, 1, 4, address_length];
    let second = [&kind, &second[..], &address, payload];
    [
        (LinkType::LINUX_SLL, first.concat()),
        (LinkType::LINUX_SLL2, second.concat()),
    ]
}

#[test]
fn linux_cooked_headers() {
    let [(link, first), (link2, second)] = cooked(6, 0x0806, ARP_REQUEST);
    let events = run_on(link, &first);
    assert_eq!(names(&events), ["sll", "arp"]);
    let expected = [
        ("packet_type", 4u8.into()),
        ("hardware_type", 1u8.into()),
        ("address_length", 6u8.into()),
        ("src", SRC.into()),
        ("type", 0x0806u16.into()),
    ];
    assert_eq!(fields(layers(&events)[0]), expected);
    let events = run_on(link2, &second);
    assert_eq!(names(&events), ["sll2", "arp"]);
    let expected = [
        ("type", 0x0806u16.into()),
        ("interface", 3u8.into()),
        ("hardware_type", 1u8.into()),
        ("packet_type", 4u8.into()),
        ("address_length", 6u8.into()),
        ("src", SRC.into()),
    ];
    assert_eq!(fields(layers(&events)[0]), expected);
    torture(link, &first);
    torture(link2, &second);
}

#[test]
fn filters_look_into_the_new_link_types() {
    let mut packet = vec![0x45, 0, 0, 20, 0, 0, 0, 0, 64, 200, 0, 0];
    packet.extend([10, 0, 0, 1, 10, 0, 0, 2]);
    let mut captured = cooked(6, 0x0800, &packet).to_vec();
    captured.push((LinkType::BSD_NULL, [&[2, 0, 0, 0], &packet[..]].concat()));
    let source = |last| {
        let links = [sll::SLL, sll::v2::SLL2, loopback::LOOPBACK];
        let address = std::net::IpAddr::from([10, 0, 0, last]);
        Graph::build(|g| {
            let ip = g
                .start(links[0])
                .then(ipv4::IPV4)
                .with(ipv4::SRC, address)
                .id();
            for link in &links[1..] {
                g.start(*link).link(ip);
            }
        })
    };
    for (link, data) in captured {
        assert!(passes(source(1), link, &data));
        assert!(!passes(source(2), link, &data));
    }
}

#[test]
fn linux_cooked_addresses_have_any_length() {
    // Tunnels have none, and some have more than there is room for.
    for (length, expected) in [(0, None), (4, Some(4)), (8, Some(8)), (20, Some(8))] {
        for (link, data) in cooked(length, 0x0806, ARP_REQUEST) {
            let events = run_on(link, &data);
            let layer = layers(&events)[0];
            let address = layer.value(sll::SRC).or(layer.value(sll::v2::SRC));
            let found = address.map(|address| match address {
                Value::Bytes(bytes) => bytes.len(),
                other => panic!("{other:?}"),
            });
            assert_eq!(found, expected, "{link:?}");
            assert_eq!(names(&events).last(), Some(&"arp"));
        }
    }
    // Linux's own number for frames without an Ethernet type.
    for (link, data) in cooked(6, 4, b"llc") {
        let events = run_on(link, &data);
        assert!(matches!(events[1], EventKind::Undissected { len: 3, .. }));
    }
}

#[test]
fn loopback_in_either_byte_order() {
    let mut packet = vec![0x45, 0, 0, 20, 0, 0, 0, 0, 64, 200, 0, 0];
    packet.extend([127, 0, 0, 1, 127, 0, 0, 1]);
    let mut v6 = vec![0x60, 0, 0, 0, 0, 0, 59, 1];
    v6.extend([0; 32]);
    let families = [(2u32, "ipv4", &packet), (24, "ipv6", &v6)];
    let families = families
        .into_iter()
        .chain([(28, "ipv6", &v6), (30, "ipv6", &v6)]);
    for (family, expected, payload) in families {
        for bytes in [family.to_le_bytes(), family.to_be_bytes()] {
            for link in [LinkType::BSD_NULL, LinkType::BSD_LOOP] {
                let data = [&bytes, &payload[..]].concat();
                let events = run_on(link, &data);
                assert_eq!(names(&events), ["loopback", expected]);
                let found = layers(&events)[0].value(loopback::FAMILY);
                assert_eq!(found, Some(family.into()));
                torture(link, &data);
            }
        }
    }
    let events = run_on(LinkType::BSD_NULL, &[7, 0, 0, 0, 1, 2]);
    assert!(matches!(events[1], EventKind::Undissected { len: 2, .. }));
    let events = run_on(LinkType::BSD_NULL, &[2, 0, 0]);
    assert_eq!(layers(&events)[0].error, Some(DissectError::Truncated));
}
