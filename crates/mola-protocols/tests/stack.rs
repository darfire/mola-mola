//! The protocols that any event sits on.

mod common;

use mola_core::*;
use mola_protocols::{dns, http, tcp, udp};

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
    let names: Vec<_> = stack
        .iter()
        .map(|layer| match layer.is_connection() {
            true => format!("{layer}*"),
            false => layer.to_string(),
        })
        .collect();
    names.join(" > ")
}

/// Every event that can have layers, with them.
fn logging() -> Builder<Vec<String>> {
    Mola::new(mola_protocols::registry())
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
    let mut mola = logging().build(Vec::new()).unwrap();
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
fn layers_of_a_connection_have_it_and_a_key() {
    let datas = http_request();
    let mut mola = Mola::new(mola_protocols::registry())
        .on(CONNECTION_START, |log: &mut Vec<String>, e| {
            let tcp = e.stack().last().unwrap();
            let key = tcp.key().unwrap();
            log.push(format!("start {} {:?}", key.connection.0, key.streams));
        })
        .on(http::REQUEST, |log, e| {
            for layer in e.stack().iter() {
                let port = layer.value(tcp::DST_PORT).map(|v| v.to_string());
                let key = layer.key().map(|key| (key.connection.0, key.streams.len()));
                let ports = layer.connection().and_then(|c| c.responder().port());
                log.push(format!("{layer} {port:?} {key:?} {ports:?}"));
            }
        })
        .build(Vec::new())
        .unwrap();
    let Ok(()) = mola.run(&mut MemoryCapture::new(packets(&datas)));
    assert_eq!(
        mola.finish(),
        [
            "start 0 []",
            // Below the connection: fields, no connection, no key.
            "ipv4 None None None",
            // The connection's layer: fields, the connection and its key.
            "tcp Some(\"80\") Some((0, 0)) Some(80)",
            // A stream on it: no fields, the connection, a key of its own.
            "http None Some((0, 1)) Some(80)",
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
    let mut mola = Mola::new(mola_protocols::registry())
        .on(dns::QUERY, |log: &mut Vec<String>, e| {
            for layer in e.stack().iter() {
                let origin = &layer.layer().unwrap().origin;
                let whole = matches!(origin, Origin::Reassembled(_));
                log.push(format!("{layer} {whole}"));
            }
        })
        .build(Vec::new())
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
        let run = parallel.run(&mut MemoryCapture::new(packets(&datas)), |_| Vec::new());
        let mut all = run.unwrap().states.concat();
        all.sort();
        assert_eq!(all, one, "{workers} workers");
    }
}

#[test]
fn layers_say_what_they_carry() {
    let datas = http_request();
    let mut mola = Mola::new(mola_protocols::registry())
        .on(PACKET, |log: &mut Vec<String>, e| {
            for layer in e.packet_layers() {
                log.push(format!("{} {:?}", layer.protocol, layer.payload));
            }
        })
        .build(Vec::new())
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
