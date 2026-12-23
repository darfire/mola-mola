//! Graph taps: callbacks on the nodes of a graph get the events of the layers those
//! nodes took.

use mola_core::*;
use mola_protocols::{dns, ethernet, ipv4, registry, tcp, udp, vlan, vxlan};

const A: [u8; 4] = [10, 0, 0, 1];
const B: [u8; 4] = [10, 0, 0, 2];
const C: [u8; 4] = [192, 168, 0, 3];
const D: [u8; 4] = [192, 168, 0, 4];

fn ipv4(protocol: u8, (src, dst): ([u8; 4], [u8; 4]), payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x45, 0];
    packet.extend((20 + payload.len() as u16).to_be_bytes());
    packet.extend([0, 7, 0x40, 0, 64, protocol, 0, 0]);
    packet.extend(src);
    packet.extend(dst);
    packet.extend(payload);
    packet
}

fn udp((src, dst): (u16, u16), data: &[u8]) -> Vec<u8> {
    let mut datagram = Vec::new();
    datagram.extend(src.to_be_bytes());
    datagram.extend(dst.to_be_bytes());
    datagram.extend((8 + data.len() as u16).to_be_bytes());
    datagram.extend([0, 0]);
    datagram.extend(data);
    datagram
}

fn tcp((src, dst): (u16, u16), seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut segment = Vec::new();
    segment.extend(src.to_be_bytes());
    segment.extend(dst.to_be_bytes());
    segment.extend(seq.to_be_bytes());
    segment.extend([0, 0, 0, 0, 0x50, flags, 0x20, 0, 0, 0, 0, 0]);
    segment.extend(payload);
    segment
}

/// A DNS query for `a.b`.
fn query() -> Vec<u8> {
    let mut query = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    query.extend([1, b'a', 1, b'b', 0, 0, 1, 0, 1]);
    query
}

/// An Ethernet frame of IPv4, in this VLAN if any.
fn frame(vlan: Option<u8>, ip: &[u8]) -> Vec<u8> {
    let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1];
    if let Some(vlan) = vlan {
        frame.extend([0x81, 0, 0, vlan]);
    }
    frame.extend([0x08, 0]);
    frame.extend(ip);
    frame
}

/// This IPv4 packet in a VXLAN tunnel between C and D.
fn in_vxlan(ip: &[u8]) -> Vec<u8> {
    let mut vxlan = vec![8, 0, 0, 0, 0, 0, 7, 0];
    vxlan.extend(frame(None, ip));
    frame(None, &ipv4(17, (C, D), &udp((50000, 4789), &vxlan)))
}

fn dns_query() -> Vec<u8> {
    ipv4(17, (A, B), &udp((5000, 53), &query()))
}

fn run<S>(builder: Builder<S>, state: S, datas: &[Vec<u8>]) -> S {
    let packets = datas.iter().enumerate().map(|(i, data)| Packet {
        number: i as u64 + 1,
        timestamp: Some(Timestamp::from_nanos(i as i64 * 1_000_000)),
        link_type: LinkType::ETHERNET,
        interface: 0,
        original_len: data.len() as u32,
        checksums: Checksums::Unknown,
        data,
    });
    let mut mola = builder.build(state).unwrap();
    let Ok(()) = mola.run(&mut MemoryCapture::new(packets));
    mola.finish()
}

type Log = Vec<String>;

/// The graph of a tunnel: Ethernet, IPv4 and UDP outside, VXLAN, then the same inside.
fn tunnel(g: &GraphBuilder<Log>, outer: &'static str, inner: &'static str) {
    let note = |what: &'static str| {
        move |log: &mut Log, layer: &mut Notice<'_, Layer<'_>>| {
            let dst = layer.value(ipv4::DST).map(|dst| dst.to_string());
            log.push(format!("{what} {}", dst.unwrap_or_default()));
        }
    };
    let outside = g
        .start(ethernet::ETHERNET, |n| n)
        .then(ipv4::IPV4, |n| n.label(outer).on(ipv4::LAYER, note(outer)));
    // A tunnel, or else anything over UDP.
    let udp = outside.then(udp::UDP, |n| n);
    udp.branch()
        .then(vxlan::VXLAN, |n| n)
        .then(ethernet::ETHERNET, |n| n)
        .then(ipv4::IPV4, |n| n.label(inner).on(ipv4::LAYER, note(inner)));
    udp.branch().then(dns::DNS, |n| n);
}

#[test]
fn a_node_gets_only_the_layers_it_took() {
    let builder = Mola::new(registry()).graph(|g| tunnel(g, "outer", "inner"));
    let log = run(
        builder,
        Log::new(),
        &[in_vxlan(&dns_query()), frame(None, &dns_query())],
    );
    assert_eq!(
        log,
        ["outer 192.168.0.4", "inner 10.0.0.2", "outer 10.0.0.2"]
    );
}

#[test]
fn a_tap_has_a_graph_of_its_own() {
    let tap = Tap::new(Log::new()).graph(|g| tunnel(g, "outer", "inner"));
    let builder = Mola::new(registry()).on(ipv4::LAYER, |count: &mut usize, _| *count += 1);
    let (builder, handle) = builder.tap(tap);
    let data = in_vxlan(&dns_query());
    let mut mola = builder.build(0).unwrap();
    mola.process(&Packet {
        number: 1,
        timestamp: Some(Timestamp::from_nanos(0)),
        link_type: LinkType::ETHERNET,
        interface: 0,
        original_len: data.len() as u32,
        checksums: Checksums::Unknown,
        data: &data,
    });
    assert_eq!(mola.take(handle), ["outer 192.168.0.4", "inner 10.0.0.2"]);
    assert_eq!(mola.finish(), 2);
}

#[test]
fn a_node_tests_its_layer() {
    let builder = Mola::new(registry()).graph(|g| {
        g.start(ethernet::ETHERNET, |n| n)
            .then(vlan::VLAN, |n| n.with(vlan::ID, 20u64))
            .then(ipv4::IPV4, |n| {
                n.on(ipv4::LAYER, |count: &mut usize, _| *count += 1)
            });
    });
    let datas = [
        frame(Some(10), &dns_query()),
        frame(Some(20), &dns_query()),
        frame(None, &dns_query()),
    ];
    assert_eq!(run(builder, 0, &datas), 1);
}

#[test]
fn events_of_the_engine_on_the_graph() {
    // UDP only outside tunnels: VXLAN ends the graph.
    let builder = Mola::new(registry()).graph(|g| {
        let udp = g
            .start(ethernet::ETHERNET, |n| n)
            .then(ipv4::IPV4, |n| n)
            .then(udp::UDP, |n| n);
        udp.branch().then(vxlan::VXLAN, |n| n);
        udp.branch().then(dns::DNS, |n| n);
        // Connections where a node took their layer, packets all.
        g.on(CONNECTION_START, |count: &mut usize, _| *count += 1);
        g.on(PACKET, |count: &mut usize, _| *count += 100);
    });
    let datas = [in_vxlan(&dns_query()), frame(None, &dns_query())];
    // The outer UDP of the tunnel and the plain one; not the UDP inside the tunnel.
    assert_eq!(run(builder, 0, &datas), 202);
}

#[test]
fn connection_events_on_the_node_that_took_the_connection() {
    let builder = Mola::new(registry()).graph(|g| {
        let start = |what: &'static str| {
            move |log: &mut Log, start: &mut Notice<'_, ConnectionStart>| {
                log.push(format!("{what} {}", start.stack().len()));
            }
        };
        // Ends come without a packet, at the finish.
        let end = |what: &'static str| {
            move |log: &mut Log, _: &mut Notice<'_, ConnectionEnd>| log.push(format!("{what} end"))
        };
        g.start(ethernet::ETHERNET, |n| n)
            .then(ipv4::IPV4, |n| n)
            .then(udp::UDP, |n| {
                n.on(CONNECTION_START, start("outer"))
                    .on(CONNECTION_END, end("outer"))
            })
            .then(vxlan::VXLAN, |n| n)
            .then(ethernet::ETHERNET, |n| n)
            .then(ipv4::IPV4, |n| n)
            .then(udp::UDP, |n| {
                n.on(CONNECTION_START, start("inner"))
                    .on(CONNECTION_END, end("inner"))
            });
    });
    let mut log = run(builder, Log::new(), &[in_vxlan(&dns_query())]);
    log[2..].sort();
    // Three layers outside, seven with those inside.
    assert_eq!(log, ["outer 3", "inner 7", "inner end", "outer end"]);
}

#[test]
fn stream_events_on_the_node_that_took_the_stream() {
    let segment = |seq, flags, data: &[u8]| ipv4(6, (A, B), &tcp((5000, 80), seq, flags, data));
    let builder = Mola::new(registry()).graph(|g| {
        let data = |what: &'static str| {
            move |log: &mut Log, data: &mut Notice<'_, StreamData<'_>>| {
                log.push(format!("{what} {}", String::from_utf8_lossy(&data.bytes)));
            }
        };
        let udp = g.start(ethernet::ETHERNET, |n| n).then(ipv4::IPV4, |n| n);
        udp.branch()
            .then(udp::UDP, |n| n)
            .then(vxlan::VXLAN, |n| n)
            .then(ethernet::ETHERNET, |n| n)
            .then(ipv4::IPV4, |n| n)
            .then(tcp::TCP, |n| n.on(tcp::STREAM_DATA, data("inner")));
        udp.branch()
            .then(tcp::TCP, |n| n.on(tcp::STREAM_DATA, data("outer")));
    });
    let datas = [
        frame(None, &segment(0, 0x02, b"")),
        in_vxlan(&segment(0, 0x02, b"")),
        in_vxlan(&segment(1, 0x18, b"in")),
        frame(None, &segment(1, 0x18, b"out")),
    ];
    let mut log = run(builder, Log::new(), &datas);
    log.sort();
    assert_eq!(log, ["inner in", "outer out"]);
}

#[test]
fn events_must_be_of_their_nodes() {
    let built = Mola::new(registry())
        .graph(|g| {
            g.start(ethernet::ETHERNET, |n| n)
                .then(ipv4::IPV4, |n| n.on(udp::LAYER, |_: &mut usize, _| {}));
        })
        .build(0);
    assert_eq!(built.err(), Some(BuildError::NotAtNode(ipv4::IPV4)));
    let built = Mola::new(registry())
        .graph(|g| {
            g.start(ethernet::ETHERNET, |n| {
                n.on(CONNECTION_START, |_: &mut usize, _| {})
            });
        })
        .build(0);
    assert_eq!(built.err(), Some(BuildError::NotAtNode(ethernet::ETHERNET)));
}

#[test]
#[should_panic(expected = "not both")]
fn a_node_goes_on_one_way() {
    let _ = Mola::<usize>::new(registry()).graph(|g| {
        let ip = g.start(ipv4::IPV4, |n| n);
        ip.then(udp::UDP, |n| n);
        ip.branch().then(tcp::TCP, |n| n);
    });
}
