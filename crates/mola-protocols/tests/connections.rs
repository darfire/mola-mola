//! Telling which connection each packet belongs to.

use std::collections::HashMap;
use std::time::Duration;

use mola_core::*;
use mola_protocols::tcp;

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
            data,
        })
        .collect()
}

fn engine() -> Engine {
    Engine::new(mola_protocols::registry(), Depth::default())
}

/// Connection events only, per packet number.
fn run(engine: &mut Engine, packets: &[Packet<'_>]) -> Vec<(u64, EventKind<'static>)> {
    let mut events = Vec::new();
    let mut keep = |event: Event<'_>| {
        if matches!(
            event.kind,
            EventKind::Connection(_) | EventKind::ConnectionEnded(_)
        ) {
            events.push((event.packet, event.into_owned().kind));
        }
    };
    for packet in packets {
        engine.process(packet, &mut keep);
    }
    events
}

fn infos(events: &[(u64, EventKind<'static>)]) -> Vec<ConnectionInfo> {
    let info = |(_, event): &(u64, EventKind<'static>)| match event {
        EventKind::Connection(info) => Some(*info),
        _ => None,
    };
    events.iter().filter_map(info).collect()
}

fn ends(events: &[(u64, EventKind<'static>)]) -> Vec<(u64, ConnectionEnd)> {
    let end = |(packet, event): &(u64, EventKind<'static>)| match event {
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
        let mut ended = Vec::new();
        engine.tick(Timestamp::from_nanos(seconds * 1_000_000_000), |event| {
            if let EventKind::ConnectionEnded(end) = event.kind {
                ended.push((end.protocol.name(), end.reason));
            }
        });
        ended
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
    let mut ended = Vec::new();
    engine.finish(|event| {
        if let EventKind::ConnectionEnded(end) = event.kind {
            ended.push(end);
        }
    });
    let summary: Vec<_> = ended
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
    assert_eq!(engine.connection_stats().open, 0);
}

#[test]
fn the_oldest_makes_room_at_the_limit() {
    let limits = ConnectionLimits {
        connections: 1,
        ..ConnectionLimits::default()
    };
    let mut engine = engine().connections(Some(limits));
    let datas = vec![(0, tcp_from(A, SYN, b"")), (1, udp_from(A, b"query"))];
    let events = run(&mut engine, &packets(&datas));
    let ends = ends(&events);
    assert_eq!(ends.len(), 1);
    assert_eq!(
        (ends[0].0, ends[0].1.reason, ends[0].1.protocol),
        (2, EndReason::Evicted, tcp::TCP)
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
fn tracking_can_be_off() {
    let datas = vec![(0, tcp_from(A, SYN, b""))];
    let mut engine = engine().connections(None);
    assert!(run(&mut engine, &packets(&datas)).is_empty());
    assert_eq!(engine.connection_stats(), ConnectionStats::default());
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
    let owners = std::sync::Mutex::new(HashMap::<ConnectionId, (usize, u32)>::new());
    Parallel::new(mola_protocols::registry(), Depth::default())
        .workers(4)
        .flow_keys(mola_protocols::flow_keys())
        .run(packets.iter().copied(), |worker| {
            let owners = &owners;
            move |event: Event<'_>| {
                if let EventKind::Connection(info) = event.kind {
                    let mut owners = owners.lock().unwrap();
                    let entry = owners.entry(info.id).or_insert((worker, 0));
                    assert_eq!(entry.0, worker, "a connection on two workers");
                    entry.1 += 1;
                }
            }
        })
        .unwrap();
    let owners = owners.into_inner().unwrap();
    assert_eq!(
        owners.len(),
        200,
        "one connection per port, numbers not shared"
    );
    assert!(owners.values().all(|(_, packets)| *packets == 2));
}

#[test]
fn ids_are_stable_within_a_run_and_time_is_capture_time() {
    let limits = ConnectionLimits {
        idle: Some(Duration::from_secs(1)),
        ..ConnectionLimits::default()
    };
    let datas = vec![(0, udp_from(A, b"q")), (5, udp_from(A, b"q"))];
    let events = run(&mut engine().connections(Some(limits)), &packets(&datas));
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
