//! What ICMP and ICMPv6 messages say, and their events.

mod common;
use common::one;

use common::*;
use mola_core::*;
use mola_protocols::{icmp, icmpv6, ipv4::Ipv4, ipv6::Ipv6, registry};

const HOST: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7];

fn v4(message: &[u8]) -> Vec<u8> {
    let len = (20 + message.len() as u16).to_be_bytes();
    let start = [0x45, 0, len[0], len[1], 0, 1, 0, 0, 64, 1, 0, 0];
    [&start[..], &[10, 0, 0, 1, 10, 0, 0, 2], message].concat()
}

fn v6(message: &[u8]) -> Vec<u8> {
    let len = (message.len() as u16).to_be_bytes();
    let start = [0x60, 0, 0, 0, len[0], len[1], 58, 255];
    [&start[..], &HOST, &HOST, message].concat()
}

/// The fields after the checksum.
fn shown(link_type: LinkType, packet: &[u8]) -> Vec<String> {
    torture(link_type, packet);
    let events = run_on(link_type, packet);
    let fields = fields(layers(&events)[1]).into_iter().skip(3);
    fields
        .map(|(name, value)| format!("{name}={value}"))
        .collect()
}

fn log(log: &mut Vec<String>, event: &mut Notice<'_, ProtocolEvent<'_>>) {
    log.push(event.id.to_string());
}

fn events(link_type: LinkType, packet: &[u8]) -> Vec<String> {
    let registry = registry();
    let tap = Tap::new(Vec::new()).graph(|g| {
        let v4 = g.start(Ipv4).then(icmp::Icmp);
        let v6 = g.start(Ipv6).then(icmpv6::Icmpv6);
        for id in [
            icmp::ECHO_REQUEST,
            icmp::ECHO_REPLY,
            icmp::UNREACHABLE,
            icmp::REDIRECT,
            icmp::TIME_EXCEEDED,
            icmp::PARAMETER_PROBLEM,
        ] {
            v4.on(id, log);
        }
        for id in [
            icmpv6::UNREACHABLE,
            icmpv6::PACKET_TOO_BIG,
            icmpv6::TIME_EXCEEDED,
            icmpv6::PARAMETER_PROBLEM,
            icmpv6::ECHO_REQUEST,
            icmpv6::ECHO_REPLY,
            icmpv6::LISTENER_QUERY,
            icmpv6::LISTENER_REPORT,
            icmpv6::LISTENER_DONE,
            icmpv6::ROUTER_SOLICITATION,
            icmpv6::ROUTER_ADVERTISEMENT,
            icmpv6::NEIGHBOR_SOLICITATION,
            icmpv6::NEIGHBOR_ADVERTISEMENT,
            icmpv6::REDIRECT,
        ] {
            v6.on(id, log);
        }
    });
    let mut mola = one(Mola::new(registry.clone()), tap).unwrap();
    mola.process(&Packet {
        number: 0,
        timestamp: None,
        link_type,
        interface: 0,
        original_len: packet.len() as u32,
        checksums: Checksums::Unknown,
        data: packet,
    });
    mola.finish()
}

#[test]
fn each_kind_has_its_event() {
    let of = |kind: u8| events(LinkType::IPV4, &v4(&[&[kind, 0][..], &[0; 18]].concat()));
    let names = [
        (8, "echo_request"),
        (0, "echo_reply"),
        (3, "unreachable"),
        (5, "redirect"),
        (11, "time_exceeded"),
        (12, "parameter_problem"),
    ];
    for (kind, name) in names {
        assert_eq!(of(kind), [format!("icmp.{name}")]);
    }
    assert_eq!(of(13), [""; 0]);
    let of = |kind: u8| events(LinkType::IPV6, &v6(&[&[kind, 0][..], &[0; 38]].concat()));
    let names = [
        (1, "unreachable"),
        (2, "packet_too_big"),
        (3, "time_exceeded"),
        (4, "parameter_problem"),
        (128, "echo_request"),
        (129, "echo_reply"),
        (130, "listener_query"),
        (131, "listener_report"),
        (132, "listener_done"),
        (133, "router_solicitation"),
        (134, "router_advertisement"),
        (135, "neighbor_solicitation"),
        (136, "neighbor_advertisement"),
        (137, "redirect"),
        (143, "listener_report"),
    ];
    for (kind, name) in names {
        assert_eq!(of(kind), [format!("icmpv6.{name}")]);
    }
    assert_eq!(of(200), [""; 0]);
}

#[test]
fn quoted_messages_have_no_event() {
    let ping = v4(&[8, 0, 0, 0, 0, 1, 0, 1]);
    let error = v4(&[&[11, 0, 0, 0, 0, 0, 0, 0][..], &ping].concat());
    assert_eq!(events(LinkType::IPV4, &error), ["icmp.time_exceeded"]);
}

#[test]
fn reasons() {
    let v4 = |kind, code| shown(LinkType::IPV4, &v4(&[kind, code, 0, 0, 0, 0, 0, 0]));
    assert_eq!(v4(3, 3), ["reason=port unreachable"]);
    assert_eq!(v4(3, 13), ["reason=communication prohibited"]);
    assert_eq!(v4(11, 0), ["reason=hop limit exceeded"]);
    assert_eq!(v4(5, 1), ["reason=for the host", "gateway=0.0.0.0"]);
    assert_eq!(v4(3, 16), [""; 0]);
    let v6 = |kind, code| shown(LinkType::IPV6, &v6(&[kind, code, 0, 0, 0, 0, 0, 0]));
    assert_eq!(v6(1, 4), ["reason=port unreachable"]);
    assert_eq!(v6(4, 1), ["reason=unknown next header", "pointer=0"]);
    assert_eq!(v6(1, 99), [""; 0]);
}

#[test]
fn old_questions() {
    let times = [13, 0, 0, 0, 0, 1, 0, 2, 0, 0, 0, 5, 0, 0, 0, 6, 0, 0, 0, 7];
    let expected = [
        "id=1",
        "seq=2",
        "originate_time=5",
        "receive_time=6",
        "transmit_time=7",
    ];
    assert_eq!(shown(LinkType::IPV4, &v4(&times)), expected);
    let mask = [18, 0, 0, 0, 0, 1, 0, 2, 255, 255, 255, 0];
    let expected = ["id=1", "seq=2", "address_mask=255.255.255.0"];
    assert_eq!(shown(LinkType::IPV4, &v4(&mask)), expected);
    // Two routers, then something that does not count.
    let routers = [
        &[9, 0, 0, 0, 2, 2, 7, 8][..],
        &[10, 0, 0, 1, 0, 0, 0, 0],
        &[10, 0, 0, 2, 0, 0, 0, 0],
        &[10, 0, 0, 3, 0, 0, 0, 0],
    ];
    let expected = ["router_lifetime=1800", "router=10.0.0.1", "router=10.0.0.2"];
    assert_eq!(shown(LinkType::IPV4, &v4(&routers.concat())), expected);
}

#[test]
fn a_router_introduces_itself() {
    let network = [0x20, 1, 0xd, 0xb8, 0, 1, 0, 0];
    let message = [
        &[134, 0, 0, 0, 64, 0b1100_1000, 7, 8][..],
        &[0, 0, 0, 1, 0, 0, 0, 2],
        &[1, 1, 2, 0, 0, 0, 0, 9],
        &[5, 1, 0, 0, 0, 0, 5, 0xdc],
        &[3, 4, 64, 0xc0, 0, 0, 0, 90, 0, 0, 0, 60, 0, 0, 0, 0],
        &network,
        &[0; 8],
        // A route with half an address, and one without any.
        &[24, 2, 48, 0, 0, 0, 0, 30],
        &network,
        &[24, 1, 0, 0, 0, 0, 0, 31],
        &[25, 3, 0, 0, 0, 0, 0, 20],
        &HOST,
        &[31, 3, 0, 0, 0, 0, 0, 10],
        b"\x03eng\x03org\0\x02hr\0\0\0\0",
        b"\x25\x02https://a\0\0\0\0\0",
    ];
    let expected = [
        "hop_limit=64",
        "managed=true",
        "other_config=true",
        "router_preference=1",
        "router_lifetime=1800",
        "reachable_time=1",
        "retransmit_time=2",
        "source_mac=02:00:00:00:00:09",
        "mtu=1500",
        "prefix=2001:db8:1::/64",
        "on_link=true",
        "autonomous=true",
        "valid_lifetime=90",
        "preferred_lifetime=60",
        "route=2001:db8:1::/48",
        "route_lifetime=30",
        "route=::/0",
        "route_lifetime=31",
        "dns_lifetime=20",
        "dns_server=fe80::7",
        "dns_lifetime=10",
        "domain_search=eng.org",
        "domain_search=hr",
        "captive_portal=https://a",
    ];
    assert_eq!(shown(LinkType::IPV6, &v6(&message.concat())), expected);
    let preference = Field::new(icmpv6::ROUTER_PREFERENCE, 1u8);
    assert_eq!(preference.value_name(), Some("high"));
}

#[test]
fn neighbors() {
    let answer = [
        &[136, 0, 0, 0, 0x60, 0, 0, 0][..],
        &HOST,
        &[2, 1, 2, 0, 0, 0, 0, 9],
    ];
    let expected = [
        "is_router=false",
        "solicited=true",
        "override=true",
        "target=fe80::7",
        "target_mac=02:00:00:00:00:09",
    ];
    assert_eq!(shown(LinkType::IPV6, &v6(&answer.concat())), expected);
}

#[test]
fn who_listens_to_groups() {
    let query = [&[130, 0, 0, 0, 0x27, 0x10, 0, 0][..], &[0; 16]].concat();
    let expected = ["max_response=10000", "group=::"];
    assert_eq!(shown(LinkType::IPV6, &v6(&query)), expected);
    let newer = [&query[..], &[2, 125, 0, 1], &HOST].concat();
    let expected = ["max_response=10000", "group=::", "group_source=fe80::7"];
    assert_eq!(shown(LinkType::IPV6, &v6(&newer)), expected);
    // Two records, the first with something more at its end.
    let report = [
        &[143, 0, 0, 0, 0, 0, 0, 2][..],
        &[1, 1, 0, 1],
        &HOST,
        &HOST,
        &[9; 4],
        &[4, 0, 0, 0],
        &HOST,
    ];
    let expected = [
        "record_type=1",
        "group=fe80::7",
        "group_source=fe80::7",
        "record_type=4",
        "group=fe80::7",
    ];
    assert_eq!(shown(LinkType::IPV6, &v6(&report.concat())), expected);
}
