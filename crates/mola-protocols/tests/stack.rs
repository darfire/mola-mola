//! The protocols that any event sits on.

mod common;
use common::{Pair, one, pair};

use mola_core::*;
use mola_protocols::{dns, http, ipv4, tcp, udp};

const A: [u8; 4] = [10, 0, 0, 1];
const B: [u8; 4] = [10, 0, 0, 2];
const SYN: u8 = 0x02;
const ACK: u8 = 0x10;

/// `flags` holds the fragment offset and flags too.
fn ipv4(protocol: u8, flags: u16, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x45, 0];
    packet.extend((20 + payload.len() as u16).to_be_bytes());
    packet.extend([0, 7]);
    packet.extend(flags.to_be_bytes());
    packet.extend([64, protocol, 0, 0]);
    packet.extend(A);
    packet.extend(B);
    packet.extend(payload);
    packet
}

fn udp(src: u16, dst: u16, data: &[u8]) -> Vec<u8> {
    let mut datagram = Vec::new();
    datagram.extend(src.to_be_bytes());
    datagram.extend(dst.to_be_bytes());
    datagram.extend((8 + data.len() as u16).to_be_bytes());
    datagram.extend([0, 0]);
    datagram.extend(data);
    datagram
}

fn tcp(seq: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    let mut segment = Vec::new();
    segment.extend(40000u16.to_be_bytes());
    segment.extend(80u16.to_be_bytes());
    segment.extend(seq.to_be_bytes());
    segment.extend([0, 0, 0, 0, 0x50, flags, 0x20, 0, 0, 0, 0, 0]);
    segment.extend(data);
    segment
}

/// A query for `a.example`.
fn query() -> Vec<u8> {
    let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    query.extend(b"\x01a\x07example\x00");
    query.extend([0, 1, 0, 1]);
    query
}

fn dns_over_udp() -> Vec<u8> {
    udp(5000, 53, &query())
}

fn http_request() -> Vec<Vec<u8>> {
    let request = b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n";
    vec![
        ipv4(6, 0x4000, &tcp(1, SYN, b"")),
        ipv4(6, 0x4000, &tcp(2, ACK, request)),
    ]
}

fn packets(datas: &[Vec<u8>]) -> Vec<Packet<'_>> {
    datas
        .iter()
        .enumerate()
        .map(|(i, data)| Packet {
            number: i as u64 + 1,
            timestamp: Some(Timestamp::from_nanos(i as i64 * 1_000_000)),
            link_type: LinkType::IPV4,
            interface: 0,
            original_len: data.len() as u32,
            checksums: Checksums::Unknown,
            data,
        })
        .collect()
}

/// The stack, with `*` after the layer that carries the connection.
fn names(stack: Stack<'_>) -> String {
    let mut names: Vec<_> = stack
        .packet()
        .map(|layer| match layer.is_connection() {
            true => format!("{}*", layer.protocol),
            false => layer.protocol.to_string(),
        })
        .collect();
    if names.is_empty() {
        names.extend(stack.connection().map(|c| format!("{}*", c.protocol())));
    }
    names.extend(stack.streams().map(|layer| layer.to_string()));
    names.join(" > ")
}

/// Every event that can have layers, with them.
fn logging() -> Pair<Vec<String>> {
    pair(mola_protocols::registry(), Default::default())
        .on(udp::LAYER, |log: &mut Vec<String>, e| {
            log.push(format!("udp layer: {}", names(e.stack())));
        })
        .on(dns::QUERY, |log, e| {
            log.push(format!("dns query: {}", names(e.stack())));
        })
        .on(UNDISSECTED, |log, e| {
            log.push(format!("undissected: {}", names(e.stack())));
        })
        .on(CONNECTION_START, |log, e| {
            log.push(format!("start: {}", names(e.stack())));
        })
        .on(CONNECTION_END, |log, e| {
            log.push(format!("end: {}", names(e.stack())));
        })
        .on(http::REQUEST, |log, e| {
            let stack = e.stack();
            log.push(format!(
                "http request: {} | {}",
                names(stack),
                stack.from_connection()
            ));
        })
}

fn run(datas: &[Vec<u8>]) -> Vec<String> {
    let mut mola = logging().build().unwrap();
    let Ok(()) = mola.run(&mut MemoryCapture::new(packets(datas)));
    mola.finish()
}

#[test]
fn a_packet_event_has_the_layers_up_to_its_own() {
    let log = run(&[ipv4(17, 0, &dns_over_udp())]);
    assert_eq!(
        log,
        [
            // The connection is not known yet at the layer that starts it.
            "udp layer: ipv4 > udp",
            "start: ipv4 > udp*",
            "dns query: ipv4 > udp* > dns",
            // Ended by the end of the capture, not by a packet.
            "end: udp*",
        ]
    );
}

#[test]
fn undissected_bytes_have_the_layers_before_them() {
    let log = run(&[ipv4(17, 0, &udp(40001, 40002, b"\xff\xfe\xfd"))]);
    assert!(
        log.contains(&"undissected: ipv4 > udp*".to_string()),
        "{log:?}"
    );
}

#[test]
fn a_stream_event_has_packet_layers_then_streams() {
    let log = run(&http_request());
    assert_eq!(
        log,
        [
            "start: ipv4 > tcp*",
            "http request: ipv4 > tcp* > http | tcp > http",
            // What the stream carries is not left over from the packet.
            "end: tcp*",
        ]
    );
}

#[test]
fn packet_layers_then_the_connection_then_streams() {
    let datas = http_request();
    let mut mola = one(
        Mola::new(mola_protocols::registry()),
        Tap::new(Vec::new())
            .on(CONNECTION_START, |log: &mut Vec<String>, e| {
                let stack = e.stack();
                let tcp = stack.packet().last().unwrap();
                let id = stack.connection().unwrap().id().0;
                log.push(format!("start {id} {}", tcp.is_connection()));
            })
            .on(http::REQUEST, |log, e| {
                let stack = e.stack();
                for layer in stack.packet() {
                    let port = layer.value(tcp::DST_PORT).map(|v| v.to_string());
                    log.push(format!(
                        "{} {port:?} {}",
                        layer.protocol,
                        layer.is_connection()
                    ));
                }
                let port = stack.connection().and_then(|c| c.responder().port());
                log.push(format!("connection {port:?}"));
                for layer in stack.streams() {
                    let key = layer.id().unwrap();
                    let layers: Vec<_> = key.layers.iter().map(|l| l.to_string()).collect();
                    log.push(format!("{layer} {} {layers:?}", key.connection.0));
                }
            }),
    )
    .unwrap();
    let Ok(()) = mola.run(&mut MemoryCapture::new(packets(&datas)));
    assert_eq!(
        mola.finish(),
        [
            "start 0 true",
            // The packet's layers, with their fields.
            "ipv4 None false",
            "tcp Some(\"80\") true",
            "connection Some(80)",
            // A stream on it, with a key.
            "http 0 [\"http\"]",
        ]
    );
}

#[test]
fn a_tunnel_shows_both_sides() {
    let inner = ipv4(17, 0, &dns_over_udp());
    let log = run(&[ipv4(4, 0, &inner)]);
    assert!(
        log.contains(&"dns query: ipv4 > ipv4 > udp* > dns".to_string()),
        "{log:?}"
    );
}

#[test]
fn reassembled_layers_follow_the_completing_fragment() {
    let whole = dns_over_udp();
    let (first, second) = whole.split_at(16);
    let datas = [ipv4(17, 0x2000, first), ipv4(17, 2, second)];
    let packets = packets(&datas);
    let mut mola = one(
        Mola::new(mola_protocols::registry()),
        Tap::new(Vec::new()).on(dns::QUERY, |log: &mut Vec<String>, e| {
            for layer in e.stack().packet() {
                let whole = matches!(layer.origin, Origin::Reassembled(_));
                log.push(format!("{} {whole}", layer.protocol));
            }
        }),
    )
    .unwrap();
    let Ok(()) = mola.run(&mut MemoryCapture::new(packets));
    assert_eq!(
        mola.finish(),
        ["ipv4 false", "udp true", "dns true"],
        "the IPv4 layer is the last fragment's"
    );
}

#[test]
fn workers_see_the_same_layers() {
    let mut datas = vec![ipv4(17, 0, &dns_over_udp())];
    datas.extend(http_request());
    let mut one = run(&datas);
    one.sort();
    for workers in [1, 3] {
        let parallel = logging()
            .parallel(workers, common::distribution_keys())
            .unwrap();
        let run = parallel.run(&mut MemoryCapture::new(packets(&datas)));
        let mut all = run.unwrap().states.concat();
        all.sort();
        assert_eq!(all, one, "{workers} workers");
    }
}

#[test]
fn layers_say_what_they_carry() {
    let datas = http_request();
    let mut mola = one(
        Mola::new(mola_protocols::registry()),
        Tap::new(Vec::new()).on(PACKET, |log: &mut Vec<String>, e| {
            for layer in e.packet_layers() {
                log.push(format!("{} {:?}", layer.protocol, layer.payload));
            }
        }),
    )
    .unwrap();
    let Ok(()) = mola.run(&mut MemoryCapture::new(packets(&datas)));
    let request = datas[1].len();
    assert_eq!(
        mola.finish(),
        [
            // The SYN: TCP carries nothing.
            "ipv4 Some(20..40)".to_string(),
            "tcp Some(40..40)".to_string(),
            "ipv4 Some(20..".to_string() + &format!("{request})"),
            // The request goes to TCP's stream, and the packet has no more layers.
            "tcp Some(40..".to_string() + &format!("{request})"),
        ]
    );
}

#[test]
fn packet_layers_have_the_labels_of_the_filter() {
    let request = b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n";
    let mut datas = http_request();
    let next = 2 + request.len() as u32;
    datas.push(ipv4(6, 0x4000, &tcp(next, ACK, request)));
    let mut mola = one(
        Mola::new(mola_protocols::registry()),
        Tap::new(Vec::new())
            .graph(|g| {
                g.include(Graph::build(|g| {
                    g.start(ipv4::IPV4).label("ip").then(tcp::TCP).label("tcp");
                }))
            })
            .on(http::REQUEST, |log: &mut Vec<String>, e| {
                let stack = e.stack();
                for layer in stack.packet() {
                    let key = layer.key();
                    log.push(format!("{} {:?} {key:?}", layer.protocol, layer.label()));
                }
                // Done with this flow up to TCP: no more of it, from the next packet on.
                let tcp = stack.packet().find(|layer| layer.is_connection()).unwrap();
                log.push(format!("dropped {}", tcp.drop()));
            }),
    )
    .unwrap();
    let Ok(()) = mola.run(&mut MemoryCapture::new(packets(&datas)));
    assert_eq!(
        mola.finish(),
        [
            "ipv4 Some(\"ip\") [ipv4 src=10.0.0.1 dst=10.0.0.2]",
            "tcp Some(\"tcp\") [ipv4 src=10.0.0.1 dst=10.0.0.2, tcp src_port=40000 dst_port=80]",
            "dropped true"
        ]
    );
}

const C: [u8; 4] = [10, 0, 0, 3];

/// A DNS query between these addresses and ports.
fn query_between(from: [u8; 4], to: [u8; 4], ports: (u16, u16)) -> Vec<u8> {
    let datagram = udp(ports.0, ports.1, &query());
    let mut packet = ipv4(17, 0, &datagram);
    packet[12..16].copy_from_slice(&from);
    packet[16..20].copy_from_slice(&to);
    packet
}

/// A:5000 to B:53 twice, A:5001 to B:53, the reply B:53 to A:5000, and C:5000 to B:53.
fn queries() -> Vec<Vec<u8>> {
    vec![
        query_between(A, B, (5000, 53)),
        query_between(A, B, (5000, 53)),
        query_between(A, B, (5001, 53)),
        query_between(B, A, (53, 5000)),
        query_between(C, B, (5000, 53)),
    ]
}

type Seen = (Vec<String>, Option<FlowKey>);

/// The numbers of the packets whose query the tap saw, when `first` is called at the first.
fn seen_when(
    first: impl Fn(&mut Seen, &Notice<'_, ProtocolEvent<'_>>) + Send + Sync + 'static,
) -> Vec<String> {
    let datas = queries();
    let mut mola = one(
        Mola::new(mola_protocols::registry()),
        Tap::new((Vec::new(), None)).on(dns::QUERY, move |seen: &mut Seen, e| {
            seen.0.push(e.packet.to_string());
            if e.packet == 1 {
                first(seen, e);
            }
        }),
    )
    .unwrap();
    let Ok(()) = mola.run(&mut MemoryCapture::new(packets(&datas)));
    mola.finish().0
}

/// The layer of this protocol in the event's stack.
fn layer<'a>(e: &Notice<'a, ProtocolEvent<'a>>, protocol: ProtocolId) -> PacketLayer<'a> {
    let found = e.stack().find_protocol(protocol).unwrap();
    found.as_packet().unwrap().clone()
}

#[test]
fn any_layer_drops_its_flow_without_a_filter() {
    // Both directions of A:5000 to B:53.
    let seen = seen_when(|_, e| assert!(layer(e, udp::UDP).drop()));
    assert_eq!(seen, ["1", "3", "5"]);
    // Every port between A and B.
    let seen = seen_when(|_, e| assert!(layer(e, ipv4::IPV4).drop()));
    assert_eq!(seen, ["1", "5"]);
}

#[test]
fn keys_can_leave_layers_out() {
    let seen = seen_when(|_, e| {
        let udp = layer(e, udp::UDP);
        let key = udp.key().without_protocol(udp::UDP);
        assert_eq!(format!("{key:?}"), "[ipv4 src=10.0.0.1 dst=10.0.0.2, any]");
        assert!(udp.drop_key(key));
    });
    assert_eq!(seen, ["1", "5"]);
    // Whatever the addresses: ports 5000 and 53, also from C.
    let seen = seen_when(|_, e| {
        let udp = layer(e, udp::UDP);
        assert!(udp.drop_key(udp.key().without_protocol(ipv4::IPV4)));
    });
    assert_eq!(seen, ["1", "3"]);
}

#[test]
fn one_way_keys_drop_one_direction() {
    let seen = seen_when(|_, e| {
        let udp = layer(e, udp::UDP);
        assert!(udp.drop_key(udp.key().one_way()));
    });
    assert_eq!(seen, ["1", "3", "4", "5"]);
    // The replies alone.
    let seen = seen_when(|_, e| {
        let udp = layer(e, udp::UDP);
        assert!(udp.drop_key(udp.key().one_way().revert()));
    });
    assert_eq!(seen, ["1", "2", "3", "5"]);
}

#[test]
fn layers_of_keys_can_be_replaced() {
    let datas = queries();
    let mut mola = one(
        Mola::new(mola_protocols::registry()),
        Tap::new((Vec::new(), None)).on(dns::QUERY, |seen: &mut Seen, e| {
            let key = layer(e, udp::UDP).key();
            let Some(first) = &seen.1 else {
                seen.1 = Some(key);
                return;
            };
            let other = key.replace_at_protocol(udp::UDP, first);
            let address = key.replace_at_protocol(ipv4::IPV4, first);
            seen.0.push(format!(
                "{} ports {} addresses {}",
                e.packet,
                other == *first,
                address == *first
            ));
        }),
    )
    .unwrap();
    let Ok(()) = mola.run(&mut MemoryCapture::new(packets(&datas)));
    assert_eq!(
        mola.finish().0,
        [
            "2 ports true addresses true",
            // Another port: the same with the first's ports.
            "3 ports true addresses false",
            // The reply is the same flow.
            "4 ports true addresses true",
            "5 ports false addresses true",
        ]
    );
}

#[test]
fn a_key_drops_only_at_its_own_layer() {
    let seen = seen_when(|_, e| {
        let (ip, udp) = (layer(e, ipv4::IPV4), layer(e, udp::UDP));
        assert!(!ip.drop_key(udp.key()));
        assert!(!udp.drop_key(ip.key()));
        // Other methods that name no layer change nothing.
        let key = udp.key();
        assert_eq!(key.without_protocol(tcp::TCP), key);
        assert_eq!(key.without_label("nowhere"), key);
        assert_eq!(key.replace_at_protocol(tcp::TCP, &ip.key()), key);
    });
    assert_eq!(seen, ["1", "2", "3", "4", "5"]);
}

#[test]
fn layers_are_found_by_protocol_and_label() {
    let datas = http_request();
    let mut mola = one(
        Mola::new(mola_protocols::registry()),
        Tap::new(Vec::new())
            .graph(|g| {
                g.include(Graph::build(|g| {
                    g.start(ipv4::IPV4).label("ip").then(tcp::TCP);
                }))
            })
            .on(http::REQUEST, |log: &mut Vec<String>, e| {
                let stack = e.stack();
                let found = |layer: Option<StackLayer<'_>>| match layer {
                    Some(StackLayer::Packet(layer)) => format!("packet {}", layer.protocol),
                    Some(StackLayer::Stream(layer)) => format!("stream {layer}"),
                    None => "none".to_string(),
                };
                log.push(found(stack.find_protocol(tcp::TCP)));
                log.push(found(stack.find_protocol(http::HTTP)));
                log.push(found(stack.find_protocol(dns::DNS)));
                log.push(found(stack.find_label("ip")));
                log.push(found(stack.find_label("tcp")));
            }),
    )
    .unwrap();
    let Ok(()) = mola.run(&mut MemoryCapture::new(packets(&datas)));
    assert_eq!(
        mola.finish(),
        ["packet tcp", "stream http", "none", "packet ipv4", "none"]
    );
}

/// A query from A:`port` to B:53, in IP-in-IP from `outer` to B.
fn tunneled_query(outer: [u8; 4], port: u16) -> Vec<u8> {
    let mut packet = ipv4(4, 0, &query_between(A, B, (port, 53)));
    packet[12..16].copy_from_slice(&outer);
    packet
}

#[test]
fn layers_of_keys_are_named_by_the_stack() {
    let datas = [
        tunneled_query(A, 5000),
        tunneled_query(C, 5000),
        tunneled_query(A, 5001),
    ];
    let mut mola = one(
        Mola::new(mola_protocols::registry()),
        Tap::new((Vec::new(), None)).on(dns::QUERY, |seen: &mut Seen, e| {
            seen.0.push(e.packet.to_string());
            let stack = e.stack();
            let outer = stack.packet().next().unwrap();
            let udp = layer(e, udp::UDP);
            let Some(first) = &seen.1 else {
                // This inner flow through any tunnel; not the inner addresses instead.
                let key = udp.key();
                let shown = |key: FlowKey| format!("{key:?}");
                let ports = "udp src_port=5000 dst_port=53]";
                let inner = "ipv4 src=10.0.0.1 dst=10.0.0.2";
                assert_eq!(
                    shown(key.without_layer(&outer)),
                    format!("[any, {inner}, {ports}")
                );
                // By protocol, the innermost goes.
                let by_protocol = shown(key.without_protocol(ipv4::IPV4));
                assert_eq!(by_protocol, format!("[{inner}, any, {ports}"));
                assert!(udp.drop_key(key.without_layer(&outer)));
                seen.1 = Some(key);
                return;
            };
            // The first's outer addresses make this one the same.
            let same = udp.key().replace_layer(&outer, first) == *first;
            seen.0.push(format!("same {same}"));
        }),
    )
    .unwrap();
    let Ok(()) = mola.run(&mut MemoryCapture::new(packets(&datas)));
    assert_eq!(mola.finish().0, ["1", "3", "same false"]);
}
