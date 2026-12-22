//! IPv4, IPv6 and extension headers, through `Mola`.

mod common;

use std::net::{IpAddr, Ipv6Addr};

use common::*;
use mola_core::*;
use mola_protocols::{ip, ipv4, ipv6, ipv6_ext};

/// A protocol number reserved for experiments, so nothing dissects it.
const UNUSED: u8 = 253;

/// An IPv4 packet with the given flags and fragment offset.
fn v4(protocol: u8, fragment: u16, options: &[u8], payload: &[u8]) -> Vec<u8> {
    let header = 20 + options.len();
    let mut packet = vec![0x40 | (header / 4) as u8, 0xb9];
    packet.extend(((header + payload.len()) as u16).to_be_bytes());
    packet.extend(0x1234u16.to_be_bytes());
    packet.extend(fragment.to_be_bytes());
    packet.extend([64, protocol, 0xab, 0xcd, 10, 0, 0, 1, 10, 0, 0, 2]);
    packet.extend(options);
    packet.extend(payload);
    packet
}

fn v6(next_header: u8, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x6b, 0x9a, 0xbc, 0xde];
    packet.extend((payload.len() as u16).to_be_bytes());
    packet.extend([next_header, 63]);
    packet.extend(v6_address(1).octets());
    packet.extend(v6_address(2).octets());
    packet.extend(payload);
    packet
}

fn v6_address(last: u16) -> Ipv6Addr {
    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last)
}

fn v4_address(last: u8) -> IpAddr {
    [10, 0, 0, last].into()
}

fn undissected(reason: UndissectedReason, offset: usize, len: usize) -> EventKind {
    EventKind::Undissected {
        reason,
        offset,
        len,
    }
}

#[test]
fn ipv4_fields_and_payload_without_padding() {
    let mut data = v4(UNUSED, 0x4000, &[1, 1, 1, 0], b"payload");
    data.extend([0; 9]);
    let events = run_on(LinkType::IPV4, &data);
    assert_eq!(
        fields(layers(&events)[0]),
        [
            ("version", 4u8.into()),
            ("header_length", 24u8.into()),
            ("dscp", 46u8.into()),
            ("ecn", 1u8.into()),
            ("total_length", 31u8.into()),
            ("id", 0x1234u16.into()),
            ("dont_fragment", true.into()),
            ("more_fragments", false.into()),
            ("fragment_offset", 0u8.into()),
            ("ttl", 64u8.into()),
            ("protocol", UNUSED.into()),
            ("checksum", 0xabcdu16.into()),
            ("src", v4_address(1).into()),
            ("dst", v4_address(2).into()),
            ("options", [1u8, 1, 1, 0][..].into()),
        ]
    );
    assert_eq!(
        events[1],
        undissected(UndissectedReason::NoDissector, 24, 7)
    );
}

#[test]
fn ipv4_lengths_that_cannot_be_right() {
    let error = |change: fn(&mut Vec<u8>)| {
        let mut data = v4(UNUSED, 0, &[], b"payload");
        change(&mut data);
        layers(&run_on(LinkType::IPV4, &data))[0].error
    };
    let invalid = |error| matches!(error, Some(DissectError::Invalid(_)));
    assert!(invalid(error(|d| d[0] = 0x55)), "version");
    assert!(invalid(error(|d| d[0] = 0x44)), "header length");
    assert!(invalid(error(|d| d[3] = 19)), "total length");
    assert!(error(|d| d[0] = 0x4f).is_some(), "options past the end");
    // Left for the network card to fill in.
    assert_eq!(error(|d| d[2..4].fill(0)), None);
    // The capture was cut short, which is not the packet's fault.
    assert_eq!(error(|d| d.truncate(22)), None);
}

#[test]
fn fragments_are_left_until_whole() {
    const MORE: u16 = 0x2000;
    let last = |fragment| run_on(LinkType::IPV4, &v4(UNUSED, fragment, &[], b"part")).remove(1);
    let fragment = undissected(UndissectedReason::Fragment, 20, 4);
    for flags_and_offset in [MORE, MORE | 1, 185] {
        assert_eq!(last(flags_and_offset), fragment);
    }

    let events = run_on(LinkType::IPV4, &v4(UNUSED, MORE | 185, &[], b"part"));
    let offset = layers(&events)[0].value(ipv4::FRAGMENT_OFFSET);
    assert_eq!(offset, Some(1480u16.into()));

    // The same for IPv6, where a header says so.
    let last = |offset_and_more: u16| {
        let mut header = vec![UNUSED, 0];
        header.extend(offset_and_more.to_be_bytes());
        header.extend([0, 0, 0, 9]);
        header.extend(b"part");
        run_on(LinkType::IPV6, &v6(44, &header)).remove(2)
    };
    for offset_and_more in [1, 8] {
        let fragment = undissected(UndissectedReason::Fragment, 48, 4);
        assert_eq!(last(offset_and_more), fragment);
    }
}

#[test]
fn a_packet_alone_shows_what_its_first_fragment_starts_with() {
    let count = |fragment| {
        let data = v4(4, fragment, &[], &v4(UNUSED, 0, &[], b"part"));
        let mut mola = Mola::new(mola_protocols::registry())
            .on(PACKET, |count, packet| *count = packet.layers().count())
            .build(0)
            .unwrap();
        mola.process(&Packet {
            number: 1,
            timestamp: None,
            link_type: LinkType::IPV4,
            interface: 0,
            original_len: data.len() as u32,
            checksums: Checksums::Unknown,
            data: &data,
        });
        mola.finish()
    };
    assert_eq!(count(0x2000), 2);
    assert_eq!(count(0x2001), 1, "the middle of something");
}

#[test]
fn ipv6_fields() {
    let mut data = v6(UNUSED, b"payload");
    data.extend([0; 9]);
    let events = run_on(LinkType::IPV6, &data);
    assert_eq!(
        fields(layers(&events)[0]),
        [
            ("version", 6u8.into()),
            ("dscp", 46u8.into()),
            ("ecn", 1u8.into()),
            ("flow_label", 0xabcdeu32.into()),
            ("payload_length", 7u8.into()),
            ("next_header", UNUSED.into()),
            ("hop_limit", 63u8.into()),
            ("src", IpAddr::from(v6_address(1)).into()),
            ("dst", IpAddr::from(v6_address(2)).into()),
        ]
    );
    assert_eq!(
        events[1],
        undissected(UndissectedReason::NoDissector, 40, 7)
    );
}

/// Hop-by-hop options, a routing header, an unfragmented fragment header, and
/// destination options of 16 bytes.
fn extensions(last: u8) -> Vec<u8> {
    let mut headers = vec![43, 0, 1, 4, 0, 0, 0, 0];
    headers.extend([44, 0, 4, 2, 9, 9, 9, 9]);
    headers.extend([60, 0, 0, 0, 0, 0, 0, 7]);
    headers.extend([last, 1, 1, 12]);
    headers.extend([0; 12]);
    headers
}

#[test]
fn ipv6_extension_headers_are_followed() {
    let mut payload = extensions(UNUSED);
    payload.extend(b"payload");
    let events = run_on(LinkType::IPV6, &v6(0, &payload));
    assert_eq!(
        names(&events),
        [
            "ipv6",
            "ipv6_options",
            "ipv6_routing",
            "ipv6_fragment",
            "ipv6_options"
        ]
    );
    let layers = layers(&events);
    assert_eq!(
        fields(layers[2]),
        [
            ("next_header", 44u8.into()),
            ("type", 4u8.into()),
            ("segments_left", 2u8.into()),
            ("data", [9u8; 4][..].into()),
        ]
    );
    assert_eq!(
        fields(layers[3]),
        [
            ("next_header", 60u8.into()),
            ("offset", 0u8.into()),
            ("more_fragments", false.into()),
            ("id", 7u8.into()),
        ]
    );
    let options = layers[4].field(ipv6_ext::OPTIONS).unwrap();
    assert_eq!(options.range(), 66..80);
    assert_eq!(
        events[5],
        undissected(UndissectedReason::NoDissector, 80, 7)
    );
}

#[test]
fn filters_go_through_extension_headers() {
    let mut payload = extensions(UNUSED);
    payload.extend(b"payload");
    let data = v6(0, &payload);
    let passes = |graph| passes(graph, LinkType::IPV6, &data);
    let (options, fragment) = (ipv6_ext::IPV6_OPTIONS, ipv6_ext::IPV6_FRAGMENT);
    // Any of these headers, in any order, and nothing after them.
    let headers = |routing: Option<u8>| {
        Graph::build(|g| {
            let ip = g.start(ipv6::IPV6).id();
            let mut all = vec![g.at(ip).repeat(options).end().id()];
            all.push(g.at(ip).repeat(fragment).end().id());
            if let Some(left) = routing {
                let routing = g.at(ip).repeat(ipv6_ext::IPV6_ROUTING);
                all.push(routing.with(ipv6_ext::SEGMENTS_LEFT, left).end().id());
            }
            for from in &all {
                all.iter().for_each(|to| {
                    g.at(*from).link(*to);
                });
            }
        })
    };
    assert!(passes(headers(Some(2))));
    assert!(!passes(headers(Some(3))));
    assert!(!passes(headers(None)));
    // Not the end: more headers follow.
    assert!(passes(Graph::build(|g| {
        g.start(ipv6::IPV6).then(options);
    })));
    assert!(!passes(Graph::build(|g| {
        g.start(ipv6::IPV6).then(options).end();
    })));
}

#[test]
fn no_next_header_ends_the_packet() {
    let mut payload = extensions(59);
    payload.extend(b"ignored");
    let events = run_on(LinkType::IPV6, &v6(0, &payload));
    assert_eq!(events.len(), 5, "{events:?}");
}

#[test]
fn raw_captures_tell_the_version_from_the_data() {
    let first = |data: &[u8]| run_on(LinkType::RAW_IP, data).remove(0);
    let name = |event| names(&[event]).first().copied();
    assert_eq!(name(first(&v4(UNUSED, 0, &[], b""))), Some("ipv4"));
    assert_eq!(name(first(&v6(UNUSED, b""))), Some("ipv6"));
    assert_eq!(name(first(&[0x50; 40])), None);
    // Nowhere else is that enough to go by.
    let events = run_on(LinkType(999), &v4(UNUSED, 0, &[], b""));
    assert_eq!(names(&events), [""; 0]);
}

#[test]
fn address_filters_match_either_end_at_their_own_depth() {
    let data = v4(41, 0, &[], &v6(4, &v4(UNUSED, 0, &[], b"inner")));
    let outer = |address: IpAddr| {
        Graph::build(|g| {
            g.start(ipv4::IPV4).test(ip::address(address));
        })
    };
    let middle = |address: IpAddr| {
        Graph::build(|g| {
            g.start(ipv4::IPV4)
                .then(ipv6::IPV6)
                .test(ip::address(address));
        })
    };
    let inner = |address: IpAddr| {
        Graph::build(|g| {
            let ip = g.start(ipv4::IPV4).then(ipv6::IPV6).then(ipv4::IPV4);
            ip.test(ip::address(address));
        })
    };
    let passes = |graph| passes(graph, LinkType::IPV4, &data);
    // The outer and the inner packet have the same addresses here.
    for address in [v4_address(1), v4_address(2)] {
        assert!(passes(outer(address)));
        assert!(passes(inner(address)));
    }
    for address in [v6_address(1), v6_address(2)] {
        assert!(passes(middle(address.into())));
    }
    assert!(!passes(outer(v4_address(3))));
    assert!(!passes(middle(v6_address(3).into())));
}

#[test]
fn damaged_packets_do_not_panic() {
    torture(
        LinkType::IPV4,
        &v4(4, 0, &[1; 8], &v4(UNUSED, 0, &[], b"payload")),
    );
    let mut payload = extensions(4);
    payload.extend(v4(UNUSED, 0, &[], b"payload"));
    torture(LinkType::IPV6, &v6(0, &payload));
}
