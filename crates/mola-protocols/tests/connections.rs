//! Telling which connection each packet belongs to.

mod common;
use common::{One, one, pair};

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use common::{Event, EventKind, connection_events};
use mola_core::*;
use mola_protocols::icmp::Icmp;
use mola_protocols::{ipv4::Ipv4, ipv6, ipv6::Ipv6, tcp, tcp::Tcp, udp, udp::Udp};

const A: [u8; 4] = [10, 0, 0, 1];
const B: [u8; 4] = [10, 0, 0, 2];
const SYN: u8 = 0x02;
const ACK: u8 = 0x10;
const FIN: u8 = 0x01;
const RST: u8 = 0x04;
const PSH: u8 = 0x08;

fn ipv4(src: [u8; 4], dst: [u8; 4], protocol: u8, flags: u16, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x45, 0];
    packet.extend((20 + payload.len() as u16).to_be_bytes());
    packet.extend([0, 1]);
    packet.extend(flags.to_be_bytes());
    packet.extend([64, protocol, 0, 0]);
    packet.extend(src);
    packet.extend(dst);
    packet.extend(payload);
    packet
}

fn segment(src: u16, dst: u16, flags: u8, data: &[u8]) -> Vec<u8> {
    let mut segment = Vec::new();
    segment.extend(src.to_be_bytes());
    segment.extend(dst.to_be_bytes());
    segment.extend([0, 0, 0, 1, 0, 0, 0, 1, 0x50, flags, 0x20, 0, 0, 0, 0, 0]);
    segment.extend(data);
    segment
}

fn datagram(src: u16, dst: u16, data: &[u8]) -> Vec<u8> {
    let mut datagram = Vec::new();
    datagram.extend(src.to_be_bytes());
    datagram.extend(dst.to_be_bytes());
    datagram.extend((8 + data.len() as u16).to_be_bytes());
    datagram.extend([0, 0]);
    datagram.extend(data);
    datagram
}

/// A TCP segment from `from` to the other end, on ports 40000 and 80.
fn tcp_from(from: [u8; 4], flags: u8, data: &[u8]) -> Vec<u8> {
    let (to, src, dst) = if from == A {
        (B, 40000, 80)
    } else {
        (A, 80, 40000)
    };
    ipv4(from, to, 6, 0x4000, &segment(src, dst, flags, data))
}

fn udp_from(from: [u8; 4], data: &[u8]) -> Vec<u8> {
    let (to, src, dst) = if from == A {
        (B, 5000, 53)
    } else {
        (A, 53, 5000)
    };
    ipv4(from, to, 17, 0, &datagram(src, dst, data))
}

/// Raw IPv4 packets, `seconds` apart from the start.
fn packets(datas: &[(i64, Vec<u8>)]) -> Vec<Packet<'_>> {
    datas
        .iter()
        .enumerate()
        .map(|(i, (seconds, data))| Packet {
            number: i as u64 + 1,
            timestamp: Some(Timestamp::from_nanos(seconds * 1_000_000_000)),
            link_type: LinkType::IPV4,
            interface: 0,
            original_len: data.len() as u32,
            checksums: Checksums::Unknown,
            data,
        })
        .collect()
}

/// TCP, UDP and ICMP over IPv4, UDP in IPv4 in IPv4, and UDP over IPv6.
/// Gives the node of TCP.
fn graph<C>(g: &GraphBuilder<C>) -> Node<'_, C, Tcp> {
    let v4 = g.start(Ipv4);
    let tcp = v4.branch().then(Tcp);
    v4.branch().then(Udp);
    v4.branch().then(Icmp);
    v4.branch().then(Ipv4).then(Udp);
    g.start(Ipv6).then(Udp);
    tcp
}

fn engine() -> One<Vec<Event>> {
    limited(ConnectionLimits::default())
}

fn limited(limits: ConnectionLimits) -> One<Vec<Event>> {
    let builder = pair(mola_protocols::registry(), Default::default()).graph(|g| {
        graph(g);
        connection_events(g);
    });
    builder.connection_limits(limits).build().unwrap()
}

/// The events of these packets, per packet number.
fn run(engine: &mut One<Vec<Event>>, packets: &[Packet<'_>]) -> Vec<(u64, EventKind)> {
    packets.iter().for_each(|packet| engine.process(packet));
    let events = std::mem::take(engine.state_mut());
    events.into_iter().map(|e| (e.packet, e.kind)).collect()
}

/// Protocols and reasons of the connections that ended.
fn ended(events: Vec<Event>) -> Vec<ConnectionEnd> {
    let events: Vec<_> = events.into_iter().map(|e| (e.packet, e.kind)).collect();
    ends(&events).into_iter().map(|(_, end)| end).collect()
}

fn infos(events: &[(u64, EventKind)]) -> Vec<ConnectionInfo> {
    let info = |(_, event): &(u64, EventKind)| match event {
        EventKind::Connection(info) => Some(*info),
        _ => None,
    };
    events.iter().filter_map(info).collect()
}

fn ends(events: &[(u64, EventKind)]) -> Vec<(u64, ConnectionEnd)> {
    let end = |(packet, event): &(u64, EventKind)| match event {
        EventKind::ConnectionEnded(end) => Some((*packet, *end)),
        _ => None,
    };
    events.iter().filter_map(end).collect()
}

use Direction::{FromInitiator as Initiator, FromResponder as Responder};

#[test]
fn both_directions_are_one_connection() {
    let datas = vec![
        (0, tcp_from(A, SYN, b"")),
        (0, tcp_from(B, SYN | ACK, b"")),
        (0, tcp_from(A, ACK, b"")),
        (1, tcp_from(A, ACK | PSH, b"hello")),
        (1, tcp_from(B, ACK | PSH, b"hi")),
    ];
    let events = run(&mut engine(), &packets(&datas));
    let infos = infos(&events);
    assert_eq!(infos.len(), 5);
    assert!(
        infos
            .iter()
            .all(|i| i.id == infos[0].id && i.protocol == tcp::TCP)
    );
    let directions: Vec<_> = infos.iter().map(|i| i.direction).collect();
    assert_eq!(
        directions,
        [Initiator, Responder, Initiator, Initiator, Responder]
    );
    let started: Vec<_> = infos.iter().map(|i| i.started).collect();
    assert_eq!(started, [true, false, false, false, false]);
}

#[test]
fn a_missed_opening_is_worked_out() {
    // The capture starts with B accepting: A opened.
    let datas = vec![(0, tcp_from(B, SYN | ACK, b"")), (0, tcp_from(A, ACK, b""))];
    let directions: Vec<_> = infos(&run(&mut engine(), &packets(&datas)))
        .iter()
        .map(|i| i.direction)
        .collect();
    assert_eq!(directions, [Responder, Initiator]);
    // Picked up mid-stream: whoever is seen first counts as the initiator.
    let datas = vec![(0, tcp_from(B, ACK, b"x")), (0, tcp_from(A, ACK, b""))];
    let directions: Vec<_> = infos(&run(&mut engine(), &packets(&datas)))
        .iter()
        .map(|i| i.direction)
        .collect();
    assert_eq!(directions, [Initiator, Responder]);
}

#[test]
fn closing_ends_a_connection_and_its_last_packets_still_belong() {
    let datas = vec![
        (0, tcp_from(A, SYN, b"")),
        (0, tcp_from(B, SYN | ACK, b"")),
        (1, tcp_from(A, ACK | PSH, b"hello")),
        (2, tcp_from(A, FIN | ACK, b"")),
        (2, tcp_from(B, FIN | ACK, b"")),
        (2, tcp_from(A, ACK, b"")),
        // The same ports again, later: a new connection.
        (3, tcp_from(A, SYN, b"")),
    ];
    let events = run(&mut engine(), &packets(&datas));
    let ends = ends(&events);
    assert_eq!(ends.len(), 1);
    let (packet, end) = ends[0];
    assert_eq!((packet, end.reason), (5, EndReason::Closed));
    assert_eq!(end.packets, [3, 2]);
    assert_eq!(end.bytes, [20 + 25 + 20, 20 + 20]);
    let infos = infos(&events);
    assert_eq!(infos[5].id, infos[0].id, "the last acknowledgment");
    assert_ne!(infos[6].id, infos[0].id, "a reused port");
    assert!(infos[6].started);
}

#[test]
fn a_reset_ends_a_connection() {
    let datas = vec![(0, tcp_from(A, SYN, b"")), (0, tcp_from(B, RST | ACK, b""))];
    let ends = ends(&run(&mut engine(), &packets(&datas)));
    assert_eq!(
        ends.iter().map(|(_, e)| e.reason).collect::<Vec<_>>(),
        [EndReason::Reset]
    );
}

#[test]
fn silent_connections_time_out_each_as_its_protocol_says() {
    let datas = vec![(0, tcp_from(A, SYN, b"")), (0, udp_from(A, b"query"))];
    let mut engine = engine();
    run(&mut engine, &packets(&datas));
    let mut after = |seconds: i64| {
        engine.tick(Timestamp::from_nanos(seconds * 1_000_000_000));
        let ended = ended(std::mem::take(engine.state_mut()));
        let summary = ended.iter().map(|e| (e.protocol.name(), e.reason));
        summary.collect::<Vec<_>>()
    };
    assert_eq!(after(61), [("udp", EndReason::Timeout)]);
    assert!(after(299).is_empty());
    assert_eq!(after(301), [("tcp", EndReason::Timeout)]);
    assert_eq!(engine.connection_stats().timed_out, 2);
}

#[test]
fn activity_keeps_a_connection_open() {
    let datas: Vec<_> = (0..10)
        .map(|i| (i * 50, udp_from(A, b"keepalive")))
        .collect();
    let events = run(&mut engine(), &packets(&datas));
    assert!(ends(&events).is_empty());
    assert_eq!(infos(&events).iter().filter(|i| i.started).count(), 1);
}

#[test]
fn finishing_reports_what_is_still_open() {
    let datas = vec![
        (0, tcp_from(A, SYN, b"")),
        (0, udp_from(A, b"query")),
        (1, udp_from(B, b"answer!")),
    ];
    let mut engine = engine();
    run(&mut engine, &packets(&datas));
    let summary: Vec<_> = ended(engine.finish())
        .iter()
        .map(|e| (e.protocol.name(), e.reason, e.packets, e.bytes))
        .collect();
    assert_eq!(
        summary,
        [
            ("tcp", EndReason::Unfinished, [1, 0], [20, 0]),
            ("udp", EndReason::Unfinished, [1, 1], [13, 15]),
        ]
    );
}

#[test]
fn the_oldest_makes_room_at_the_limit() {
    let limits = ConnectionLimits {
        connections: 1,
        ..ConnectionLimits::default()
    };
    let mut engine = limited(limits);
    // Two conversations of one node, which keeps its own connections.
    let other = ipv4(A, B, 17, 0, &datagram(5001, 53, b"query"));
    let datas = vec![(0, udp_from(A, b"query")), (1, other)];
    let events = run(&mut engine, &packets(&datas));
    let ends = ends(&events);
    assert_eq!(ends.len(), 1);
    assert_eq!(
        (ends[0].0, ends[0].1.reason, ends[0].1.protocol),
        (2, EndReason::Evicted, udp::UDP)
    );
}

#[test]
fn a_tunnel_uses_the_inner_addresses() {
    // Two inner conversations inside one outer one.
    let inner = |from: [u8; 4]| ipv4(from, B, 17, 0, &datagram(5000, 53, b"x"));
    let outer = |payload: Vec<u8>| ipv4([192, 0, 2, 1], [192, 0, 2, 2], 4, 0, &payload);
    let datas = vec![(0, outer(inner(A))), (0, outer(inner([10, 0, 0, 3])))];
    let infos = infos(&run(&mut engine(), &packets(&datas)));
    assert_eq!(infos.len(), 2);
    assert_ne!(infos[0].id, infos[1].id);
}

#[test]
fn reassembled_datagrams_and_quotes() {
    let whole = datagram(5000, 53, &[7; 40]);
    let first = ipv4(A, B, 17, 0x2000, &whole[..24]);
    let last = ipv4(A, B, 17, 3, &whole[24..]);
    // An ICMP error quoting a datagram of another conversation.
    let mut error = vec![3, 3, 0, 0, 0, 0, 0, 0];
    error.extend(ipv4(B, [10, 0, 0, 9], 17, 0, &datagram(9, 9, b"")));
    let icmp = ipv4(B, A, 1, 0, &error);
    let datas = vec![(0, first), (0, last), (0, icmp), (0, udp_from(A, b"more"))];
    let events = run(&mut engine(), &packets(&datas));
    let packets_with_connections: Vec<u64> = events.iter().map(|(p, _)| *p).collect();
    // The datagram counts once it is whole; the quote counts never.
    assert_eq!(packets_with_connections, [2, 4]);
    let infos = infos(&events);
    assert_eq!(infos[0].id, infos[1].id);
}

#[test]
fn workers_number_connections_apart() {
    let datas: Vec<_> = (0..200u16)
        .flat_map(|port| {
            let request = ipv4(A, B, 17, 0, &datagram(10000 + port, 53, b"q"));
            let reply = ipv4(B, A, 17, 0, &datagram(53, 10000 + port, b"a"));
            [(0, request), (0, reply)]
        })
        .collect();
    let packets = packets(&datas);
    let counts = pair(mola_protocols::registry(), Default::default())
        .graph(|g| {
            let _ = graph(g);
            g.on(CONNECTION_PACKET, |counts: &mut HashMap<_, _>, info| {
                *counts.entry(info.id).or_insert(0) += 1;
            });
        })
        .parallel(4, common::distribution_keys())
        .unwrap()
        .run(&mut MemoryCapture::new(packets.iter().copied()))
        .unwrap()
        .states;
    let connections: usize = counts.iter().map(HashMap::len).sum();
    assert_eq!(connections, 200, "one per port");
    let ids: HashSet<ConnectionId> = counts.iter().flat_map(HashMap::keys).copied().collect();
    assert_eq!(ids.len(), 200, "numbers not shared");
    assert!(counts.iter().flat_map(HashMap::values).all(|n| *n == 2));
}

#[test]
fn ids_are_stable_within_a_run_and_time_is_capture_time() {
    let limits = ConnectionLimits {
        idle: Some(Duration::from_secs(1)),
        ..ConnectionLimits::default()
    };
    let datas = vec![(0, udp_from(A, b"q")), (5, udp_from(A, b"q"))];
    let events = run(&mut limited(limits), &packets(&datas));
    let ends = ends(&events);
    assert_eq!(
        (ends.len(), ends[0].0, ends[0].1.reason),
        (1, 2, EndReason::Timeout)
    );
    let infos = infos(&events);
    assert_ne!(
        infos[0].id, infos[1].id,
        "after the timeout, a new connection"
    );
}

type Log = Vec<String>;

/// What an event's connection looks like: both sides, and packets so far.
fn describe(connection: Option<Connection<'_>>) -> String {
    let Some(connection) = connection else {
        return "none".into();
    };
    let (from, to) = (connection.initiator(), connection.responder());
    let packets = connection.packets();
    format!("{} {from} > {to} {packets:?}", connection.protocol())
}

#[test]
fn events_know_their_connection() {
    let mut mola = one(
        Mola::new(mola_protocols::registry()),
        Tap::new(Log::new()).graph(|g| {
            let tcp = graph(g);
            g.on(CONNECTION_START, |log: &mut Log, start| {
                let connection = start.connection().unwrap();
                assert_eq!(Some(connection.id()), start.connection_id());
                assert_eq!(connection.first_seen(), start.timestamp);
                log.push(format!("start {}", describe(Some(connection))));
            });
            g.on(PACKET, |log, packet| {
                let inner = packet.packet_layers().last().unwrap();
                let inner = describe(inner.connection());
                let own = describe(packet.connection());
                assert_eq!(own, inner);
                log.push(format!("packet {own}"));
            });
            g.on(CONNECTION_END, |log, end| {
                let connection = end.connection().unwrap();
                assert_eq!(connection.packets(), end.packets);
                assert_eq!(connection.bytes(), end.bytes);
                assert_eq!(connection.last_seen(), end.last_seen);
                log.push(format!("end {}", describe(Some(connection))));
            });
            tcp.on(tcp::STREAM_DATA, |log, data| {
                let sender = data.connection().unwrap().side(data.direction);
                log.push(format!("{} bytes from {sender}", data.bytes.len()));
            })
            .on(tcp::LAYER, |_, layer| {
                assert!(layer.connection().is_none(), "not known yet");
            });
        }),
    )
    .unwrap();
    let datas = [
        // Seen from the reply on.
        (0, tcp_from(B, SYN | ACK, b"")),
        (1, tcp_from(B, ACK, b"hello")),
        (2, tcp_from(A, RST, b"")),
        (3, ipv4(A, B, 1, 0, &[8, 0, 0, 0, 0, 1, 0, 1])),
    ];
    packets(&datas).iter().for_each(|p| mola.process(p));
    let tcp = "tcp 10.0.0.1:40000 > 10.0.0.2:80";
    assert_eq!(
        mola.finish(),
        [
            format!("start {tcp} [0, 1]"),
            format!("packet {tcp} [0, 1]"),
            // The first one took the place of the SYN.
            "4 bytes from 10.0.0.2:80".into(),
            format!("packet {tcp} [0, 2]"),
            format!("end {tcp} [1, 2]"),
            format!("packet {tcp} [1, 2]"),
            "packet none".into(),
        ]
    );
}

#[test]
fn a_connection_that_makes_room_is_told_apart_from_the_new_one() {
    let limits = ConnectionLimits {
        connections: 1,
        ..ConnectionLimits::default()
    };
    let mut mola = one(
        Mola::new(mola_protocols::registry()).connection_limits(limits),
        Tap::new(Log::new()).graph(|g| {
            let _ = graph(g);
            g.on(CONNECTION_END, |log: &mut Log, end| {
                log.push(describe(end.connection()));
            });
        }),
    )
    .unwrap();
    let other = ipv4(A, B, 17, 0, &datagram(5001, 53, b"other"));
    let datas = [(0, udp_from(A, b"query")), (1, other)];
    packets(&datas).iter().for_each(|p| mola.process(p));
    assert_eq!(
        mola.finish(),
        [
            "udp 10.0.0.1:5000 > 10.0.0.2:53 [1, 0]",
            "udp 10.0.0.1:5001 > 10.0.0.2:53 [1, 0]"
        ]
    );
}

#[test]
fn endpoints_of_either_family() {
    let mut data = vec![0x60, 0, 0, 0, 0, 12, 17, 64];
    data.extend([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    data.extend([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    data.extend(datagram(5000, 53, b"what"));
    let mut mola = one(
        Mola::new(mola_protocols::registry()),
        Tap::new(0).graph(|g| {
            let _ = graph(g);
            g.on(CONNECTION_START, |count: &mut usize, start| {
                let connection = start.connection().unwrap();
                let (from, to) = (connection.initiator(), connection.responder());
                assert_eq!(from.to_string(), "[2001:db8::1]:5000");
                assert_eq!(to.ip(), Some("2001:db8::2".parse().unwrap()));
                assert_eq!((from.port(), to.port()), (Some(5000), Some(53)));
                // Either field of a pair gives this side's value.
                assert_eq!(to.value(udp::SRC_PORT), Some(53u16.into()));
                assert_eq!(to.value(udp::DST_PORT), Some(53u16.into()));
                assert_eq!(to.value(ipv6::SRC), to.ip().map(Value::Ip));
                assert_eq!(to.value(tcp::SRC_PORT), None);
                assert_eq!(to.value(udp::LENGTH), None);
                *count += 1;
            });
        }),
    )
    .unwrap();
    mola.process(&Packet {
        number: 1,
        timestamp: None,
        link_type: LinkType::IPV6,
        interface: 0,
        original_len: data.len() as u32,
        checksums: Checksums::Unknown,
        data: &data,
    });
    assert_eq!(mola.finish(), 1);
}
