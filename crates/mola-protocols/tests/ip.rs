//! IPv4, IPv6 and extension headers, through the engine.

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

fn undissected(reason: UndissectedReason, offset: usize, len: usize) -> EventKind<'static> {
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
    let events = run_on(LinkType::IPV4, full(), &data);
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
        layers(&run_on(LinkType::IPV4, full(), &data))[0].error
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
fn without_reassembly_only_the_first_fragment_is_analyzed_further() {
    const MORE: u16 = 0x2000;
    let last =
        |fragment| run_apart(LinkType::IPV4, full(), &v4(UNUSED, fragment, &[], b"part")).remove(1);
    let no_dissector = undissected(UndissectedReason::NoDissector, 20, 4);
    let fragment = undissected(UndissectedReason::Fragment, 20, 4);
    assert_eq!(last(MORE), no_dissector);
    assert_eq!(last(MORE | 1), fragment);
    assert_eq!(last(185), fragment);

    let events = run_on(
        LinkType::IPV4,
        full(),
        &v4(UNUSED, MORE | 185, &[], b"part"),
    );
    let offset = layers(&events)[0].value(ipv4::FRAGMENT_OFFSET);
    assert_eq!(offset, Some(1480u16.into()));

    // The same for IPv6, where a header says so.
    let last = |offset_and_more: u16| {
        let mut header = vec![UNUSED, 0];
        header.extend(offset_and_more.to_be_bytes());
        header.extend([0, 0, 0, 9]);
        header.extend(b"part");
        run_apart(LinkType::IPV6, full(), &v6(44, &header)).remove(2)
    };
    assert_eq!(last(1), undissected(UndissectedReason::NoDissector, 48, 4));
    assert_eq!(last(8), undissected(UndissectedReason::Fragment, 48, 4));
}

#[test]
fn ipv6_fields() {
    let mut data = v6(UNUSED, b"payload");
    data.extend([0; 9]);
    let events = run_on(LinkType::IPV6, full(), &data);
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
    let events = run_on(LinkType::IPV6, full(), &v6(0, &payload));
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
fn no_next_header_ends_the_packet() {
    let mut payload = extensions(59);
    payload.extend(b"ignored");
    let events = run_on(LinkType::IPV6, full(), &v6(0, &payload));
    assert_eq!(events.len(), 5, "{events:?}");
}

#[test]
fn raw_captures_tell_the_version_from_the_data() {
    let first = |data: &[u8]| run_on(LinkType::RAW_IP, full(), data).remove(0);
    let name = |event| names(&[event]).first().copied();
    assert_eq!(name(first(&v4(UNUSED, 0, &[], b""))), Some("ipv4"));
    assert_eq!(name(first(&v6(UNUSED, b""))), Some("ipv6"));
    assert_eq!(name(first(&[0x50; 40])), None);
    // Nowhere else is that enough to go by.
    let events = run_on(LinkType(999), full(), &v4(UNUSED, 0, &[], b""));
    assert_eq!(names(&events), [""; 0]);
}

#[test]
fn address_rules_match_either_end_of_any_nested_packet() {
    let data = v4(41, 0, &[], &v6(4, &v4(UNUSED, 0, &[], b"payload")));
    let stopped = |address: IpAddr| {
        let depth = Depth::default().rule(
            ip::address(address),
            Settings::new().stop_after([ipv6::IPV6]),
        );
        names(&run_on(LinkType::IPV4, depth, &data)) == ["ipv4", "ipv6"]
    };
    assert!(stopped(v4_address(1)));
    assert!(stopped(v4_address(2)));
    assert!(stopped(v6_address(1).into()));
    assert!(stopped(v6_address(2).into()));
    assert!(!stopped(v4_address(3)));
    assert!(!stopped(v6_address(3).into()));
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
