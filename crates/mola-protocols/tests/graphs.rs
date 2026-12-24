//! Graph taps: callbacks on the nodes of a graph get the events of the layers those
//! nodes took.

use mola_core::*;

mod common;
use common::{Pair, one, pair};
use mola_protocols::{dns, ethernet, http, http2, ipv4, registry, tcp, udp, vlan, vxlan};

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

fn run<S: Clone + Send + 'static>(builder: Pair<S>, datas: &[Vec<u8>]) -> S {
    let packets = datas.iter().enumerate().map(|(i, data)| Packet {
        number: i as u64 + 1,
        timestamp: Some(Timestamp::from_nanos(i as i64 * 1_000_000)),
        link_type: LinkType::ETHERNET,
        interface: 0,
        original_len: data.len() as u32,
        checksums: Checksums::Unknown,
        data,
    });
    let mut mola = builder.build().unwrap();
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
        .start(ethernet::ETHERNET)
        .then_with(ipv4::IPV4, |n| n.label(outer).on(ipv4::LAYER, note(outer)));
    // A tunnel, or else anything over UDP.
    let udp = outside.then(udp::UDP);
    udp.branch()
        .then(vxlan::VXLAN)
        .then(ethernet::ETHERNET)
        .then_with(ipv4::IPV4, |n| n.label(inner).on(ipv4::LAYER, note(inner)));
    udp.branch().then(dns::DNS);
}

#[test]
fn a_node_gets_only_the_layers_it_took() {
    let builder = pair(registry(), Default::default()).graph(|g| tunnel(g, "outer", "inner"));
    let log = run(
        builder,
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
    // Another one counts both IP layers, through the tunnel with no labels.
    fn count(count: &mut usize, _: &mut Notice<'_, Layer<'_>>) {
        *count += 1;
    }
    let builder = pair(registry(), Default::default()).graph(|g| {
        g.start(ethernet::Ethernet)
            .then(ipv4::Ipv4)
            .on(ipv4::LAYER, count)
            .then(udp::Udp)
            .then(vxlan::Vxlan)
            .then(ethernet::Ethernet)
            .then(ipv4::Ipv4)
            .on(ipv4::LAYER, count);
    });
    let (builder, handle) = builder.tap(tap);
    let data = in_vxlan(&dns_query());
    let mut mola = builder.build().unwrap();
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
    let builder = pair(registry(), Default::default()).graph(|g| {
        g.start(ethernet::ETHERNET)
            .then(vlan::VLAN)
            .with(vlan::ID, 20u64)
            .then_with(ipv4::IPV4, |n| {
                n.on(ipv4::LAYER, |count: &mut usize, _| *count += 1)
            });
    });
    let datas = [
        frame(Some(10), &dns_query()),
        frame(Some(20), &dns_query()),
        frame(None, &dns_query()),
    ];
    assert_eq!(run(builder, &datas), 1);
}

#[test]
fn events_of_the_engine_on_the_graph() {
    // UDP only outside tunnels: VXLAN ends the graph.
    let builder = pair(registry(), Default::default()).graph(|g| {
        let udp = g.start(ethernet::ETHERNET).then(ipv4::IPV4).then(udp::UDP);
        udp.branch().then(vxlan::VXLAN);
        udp.branch().then(dns::DNS);
        // Connections where a node took their layer, packets all.
        g.on(CONNECTION_START, |count: &mut usize, _| *count += 1);
        g.on(PACKET, |count: &mut usize, _| *count += 100);
    });
    let datas = [in_vxlan(&dns_query()), frame(None, &dns_query())];
    // The outer UDP of the tunnel and the plain one; not the UDP inside the tunnel.
    assert_eq!(run(builder, &datas), 202);
}

#[test]
fn a_tap_sees_only_what_its_graph_wants() {
    // TCP only: a UDP packet leaves the graph after IPv4, and so causes nothing, not
    // even on the IPv4 node that took a layer of it.
    let builder = pair(registry(), Default::default()).graph(|g| {
        g.start(ethernet::ETHERNET)
            .then_with(ipv4::IPV4, |n| {
                n.on(ipv4::LAYER, |count: &mut usize, _| *count += 1)
            })
            .then(tcp::TCP);
        g.on(CONNECTION_START, |count: &mut usize, _| *count += 10);
        g.on(PACKET, |count: &mut usize, _| *count += 100);
    });
    let datas = [
        frame(None, &dns_query()),
        frame(None, &ipv4(6, (A, B), &tcp((5000, 80), 1, 0x02, &[]))),
    ];
    assert_eq!(run(builder, &datas), 111);
}

#[test]
fn connection_events_on_the_node_that_took_the_connection() {
    let builder = pair(registry(), Default::default()).graph(|g| {
        let start = |what: &'static str| {
            move |log: &mut Log, start: &mut Notice<'_, ConnectionStart>| {
                log.push(format!("{what} {}", start.stack().len()));
            }
        };
        // Ends come without a packet, at the finish.
        let end = |what: &'static str| {
            move |log: &mut Log, _: &mut Notice<'_, ConnectionEnd>| log.push(format!("{what} end"))
        };
        g.start(ethernet::ETHERNET)
            .then(ipv4::IPV4)
            .then_with(udp::UDP, |n| {
                n.on(CONNECTION_START, start("outer"))
                    .on(CONNECTION_END, end("outer"))
            })
            .then(vxlan::VXLAN)
            .then(ethernet::ETHERNET)
            .then(ipv4::IPV4)
            .then_with(udp::UDP, |n| {
                n.on(CONNECTION_START, start("inner"))
                    .on(CONNECTION_END, end("inner"))
            });
    });
    let mut log = run(builder, &[in_vxlan(&dns_query())]);
    log[2..].sort();
    // Three layers outside, seven with those inside.
    assert_eq!(log, ["outer 3", "inner 7", "inner end", "outer end"]);
}

#[test]
fn carriers_name_what_they_carry() {
    // No bindings: Ethernet names IPv4, IPv4 names UDP, and UDP's port 53 DNS.
    let mut registry = Registry::new();
    registry
        .register(ethernet::Ethernet)
        .register(ipv4::Ipv4)
        .register(udp::Udp)
        .register(dns::Dns);
    let builder = pair(registry, Default::default()).graph(|g| {
        g.start(ethernet::ETHERNET)
            .then(ipv4::IPV4)
            .then(udp::UDP)
            .then_with(dns::DNS, |n| {
                n.on(dns::LAYER, |log: &mut Log, _| log.push("dns".into()))
            });
    });
    assert_eq!(run(builder, &[frame(None, &dns_query())]), ["dns"]);
}

#[test]
fn each_stateful_node_has_its_own_connections() {
    // Room for one connection: each UDP node has room for its own.
    let limits = ConnectionLimits {
        connections: 1,
        ..ConnectionLimits::default()
    };
    let builder = pair(registry(), Default::default())
        .connection_limits(limits)
        .graph(|g| {
            let started = |what: &'static str| {
                move |log: &mut Log, _: &mut Notice<'_, ConnectionStart>| log.push(what.into())
            };
            g.start(ethernet::ETHERNET)
                .then(ipv4::IPV4)
                .then_with(udp::UDP, |n| n.on(CONNECTION_START, started("outer")))
                .then(vxlan::VXLAN)
                .then(ethernet::ETHERNET)
                .then(ipv4::IPV4)
                .then_with(udp::UDP, |n| n.on(CONNECTION_START, started("inner")));
        });
    // Neither pushes out the other.
    let log = run(builder, &[in_vxlan(&dns_query()), in_vxlan(&dns_query())]);
    assert_eq!(log, ["outer", "inner"]);
}

#[test]
fn stream_events_on_the_node_that_took_the_stream() {
    let segment = |seq, flags, data: &[u8]| ipv4(6, (A, B), &tcp((5000, 80), seq, flags, data));
    let builder = pair(registry(), Default::default()).graph(|g| {
        let data = |what: &'static str| {
            move |log: &mut Log, data: &mut Notice<'_, StreamData<'_>>| {
                log.push(format!("{what} {}", String::from_utf8_lossy(&data.bytes)));
            }
        };
        let udp = g.start(ethernet::ETHERNET).then(ipv4::IPV4);
        udp.branch()
            .then(udp::UDP)
            .then(vxlan::VXLAN)
            .then(ethernet::ETHERNET)
            .then(ipv4::IPV4)
            .then_with(tcp::TCP, |n| n.on(tcp::STREAM_DATA, data("inner")));
        udp.branch()
            .then_with(tcp::TCP, |n| n.on(tcp::STREAM_DATA, data("outer")));
    });
    let datas = [
        frame(None, &segment(0, 0x02, b"")),
        in_vxlan(&segment(0, 0x02, b"")),
        in_vxlan(&segment(1, 0x18, b"in")),
        frame(None, &segment(1, 0x18, b"out")),
    ];
    let mut log = run(builder, &datas);
    log.sort();
    assert_eq!(log, ["inner in", "outer out"]);
}

#[test]
fn each_version_of_http_has_its_own_requests() {
    let build = |graph: fn(&GraphBuilder<usize>)| {
        one(Mola::new(registry()), Tap::new(0).graph(graph)).err()
    };
    let own = build(|g| {
        g.start(ethernet::ETHERNET)
            .then(ipv4::IPV4)
            .then(tcp::TCP)
            .then_with(http2::HTTP2, |n| n.on(http2::REQUEST, |_, _| {}));
    });
    assert_eq!(own, None);
    let of_http = build(|g| {
        g.start(ethernet::ETHERNET)
            .then(ipv4::IPV4)
            .then(tcp::TCP)
            .then_with(http2::HTTP2, |n| n.on(http::REQUEST, |_, _| {}));
    });
    assert_eq!(of_http, Some(BuildError::NotAtNode(http2::HTTP2)));
}

#[test]
fn events_must_be_of_their_nodes() {
    let built = one(
        Mola::new(registry()),
        Tap::new(0).graph(|g| {
            g.start(ethernet::ETHERNET)
                .then_with(ipv4::IPV4, |n| n.on(udp::LAYER, |_: &mut usize, _| {}));
        }),
    );
    assert_eq!(built.err(), Some(BuildError::NotAtNode(ipv4::IPV4)));
    let built = one(
        Mola::new(registry()),
        Tap::new(0).graph(|g| {
            g.start_with(ethernet::ETHERNET, |n| {
                n.on(CONNECTION_START, |_: &mut usize, _| {})
            });
        }),
    );
    assert_eq!(built.err(), Some(BuildError::NotAtNode(ethernet::ETHERNET)));
}

/// IPv4 with this label and a callback on it, then UDP.
fn ip_udp<'g>(at: impl Into<Ends<'g, Log>>, label: &'static str) -> Node<'g, Log> {
    let ip = at.into().then_with(ipv4::IPV4, |n| {
        n.label(label)
            .on(ipv4::LAYER, move |log: &mut Log, _| log.push(label.into()))
    });
    ip.then(udp::UDP)
}

#[test]
fn subgraphs_go_on_from_anywhere() {
    let builder = pair(registry(), Default::default()).graph(|g| {
        let outer = g.start(ethernet::ETHERNET).sub(|n| ip_udp(n, "outer"));
        outer
            .branch()
            .then(vxlan::VXLAN)
            .then(ethernet::ETHERNET)
            .sub(|n| ip_udp(n, "inner"));
        outer.branch().sub(|n| n.then(dns::DNS));
    });
    let log = run(
        builder,
        &[in_vxlan(&dns_query()), frame(None, &dns_query())],
    );
    assert_eq!(log, ["outer", "inner", "outer"]);
    // From the start: IPv4 without Ethernet never comes on Ethernet links.
    let builder = pair(registry(), Default::default()).graph(|g| {
        g.sub(|start| ip_udp(start, "bare"));
    });
    assert_eq!(run(builder, &[frame(None, &dns_query())]), Log::new());
}

#[test]
fn alternatives_that_never_win_are_refused() {
    let build = |graph: fn(&GraphBuilder<usize>)| {
        one(Mola::new(registry()), Tap::new(0).graph(graph)).err()
    };
    // The optional VLAN takes every VLAN, so one alone never reaches IPv4.
    let hidden = build(|g| {
        g.start(ethernet::ETHERNET)
            .maybe(vlan::VLAN)
            .then(vlan::VLAN)
            .then(ipv4::IPV4);
    });
    assert_eq!(hidden, Some(BuildError::Hidden(vlan::VLAN)));
    // The first IPv4 takes every IPv4, so UDP never follows.
    let hidden = build(|g| {
        let ethernet = g.start(ethernet::ETHERNET);
        ethernet.branch().then(ipv4::IPV4).then(tcp::TCP);
        ethernet.branch().then(ipv4::IPV4).then(udp::UDP);
    });
    assert_eq!(hidden, Some(BuildError::Hidden(ipv4::IPV4)));
    // Unless it tests more.
    let fine = build(|g| {
        let ethernet = g.start(ethernet::ETHERNET);
        ethernet
            .branch()
            .then_with(ipv4::IPV4, |n| n.with(ipv4::TTL, 64u8))
            .then(tcp::TCP);
        ethernet.branch().then(ipv4::IPV4).then(udp::UDP);
    });
    assert_eq!(fine, None);
    // Two optional VLANs in a row lose nothing.
    let fine = build(|g| {
        g.start(ethernet::ETHERNET)
            .maybe(vlan::VLAN)
            .maybe(vlan::VLAN)
            .then(ipv4::IPV4);
    });
    assert_eq!(fine, None);
}

#[test]
#[should_panic(expected = "not both")]
fn a_node_goes_on_one_way() {
    let _ = pair::<usize>(registry(), Default::default()).graph(|g| {
        let ip = g.start(ipv4::IPV4);
        ip.then(udp::UDP);
        ip.branch().then(tcp::TCP);
    });
}

/// IPv4 as usual, counting the layers it parses.
#[derive(Clone)]
struct CountingIpv4(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl Protocol for CountingIpv4 {
    type Kind = ipv4::Ipv4;

    fn dissector(self) -> Dissector {
        Dissector::packet(self)
    }
}

impl PacketDissector for CountingIpv4 {
    fn protocol(&self) -> ProtocolId {
        ipv4::IPV4
    }
    fn probes(&self) -> Probes {
        ipv4::Ipv4.probes()
    }
    fn carries(&self) -> Option<&'static [Carries]> {
        ipv4::Ipv4.carries()
    }
    fn probe(&self, data: &[u8], context: ProbeContext<'_>) -> Probe {
        ipv4::Ipv4.probe(data, context)
    }
    fn fields(&self) -> &'static [FieldId] {
        ipv4::Ipv4.fields()
    }
    fn keys(&self) -> &'static [FieldId] {
        ipv4::Ipv4.keys()
    }
    fn identity(&self) -> &'static [FieldId] {
        ipv4::Ipv4.identity()
    }
    fn adds_connection(&self) -> bool {
        ipv4::Ipv4.adds_connection()
    }
    fn events(&self) -> &'static [EventId] {
        ipv4::Ipv4.events()
    }
    fn parse_frame(
        &self,
        data: &[u8],
        context: &mut LayerContext<'_, '_>,
    ) -> Result<Next, DissectError> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        ipv4::Ipv4.parse_frame(data, context)
    }
    fn parse_fields(&self, data: &[u8], list: &mut FieldList<'_>) {
        ipv4::Ipv4.parse_fields(data, list);
    }
    fn fragment_timeout(&self) -> Option<std::time::Duration> {
        ipv4::Ipv4.fragment_timeout()
    }
    fn endpoints(&self) -> &'static [(FieldId, FieldId)] {
        ipv4::Ipv4.endpoints()
    }
    fn connection(&self) -> Option<Connections> {
        ipv4::Ipv4.connection()
    }
    fn layout(&self) -> Option<Layout> {
        ipv4::Ipv4.layout()
    }
}

#[test]
fn nodes_bring_their_own_dissectors() {
    use mola_protocols::{dns::Dns, ethernet::Ethernet, udp::Udp};
    let parsed = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counting = CountingIpv4(std::sync::Arc::clone(&parsed));
    let builder = pair(registry(), Default::default()).graph(move |g| {
        g.start(Ethernet::new())
            .then_with(counting, |n| {
                n.on(ipv4::LAYER, |count: &mut usize, _| *count += 1)
            })
            .then(Udp::new())
            .then(Dns::new());
    });
    let datas = [frame(None, &dns_query()), frame(None, &dns_query())];
    assert_eq!(run(builder, &datas), 2);
    // The node's dissector parsed them, not the registered one.
    assert_eq!(parsed.load(std::sync::atomic::Ordering::Relaxed), 2);
}

/// DNS over a stream, that counts the streams it reads.
struct CountingDns(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl Protocol for CountingDns {
    type Kind = dns::Dns;

    fn dissector(self) -> Dissector {
        Dissector::stream(self)
    }
}

impl StreamProtocol for CountingDns {
    fn protocol(&self) -> ProtocolId {
        dns::DNS
    }
    fn fields(&self) -> &'static [FieldId] {
        StreamProtocol::fields(&dns::Dns)
    }
    fn events(&self) -> &'static [EventId] {
        StreamProtocol::events(&dns::Dns)
    }
    fn probe(&self, data: &[u8]) -> Probe {
        StreamProtocol::probe(&dns::Dns, data)
    }
    fn open(&self) -> Box<dyn StreamDissector> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        dns::Dns.open()
    }
    fn parse_fields(&self, event: EventId, data: &[u8], list: &mut FieldList<'_>) {
        StreamProtocol::parse_fields(&dns::Dns, event, data, list);
    }
}

#[test]
fn stream_nodes_bring_their_own_protocols() {
    use mola_protocols::{ethernet::Ethernet, ipv4::Ipv4, tcp::Tcp};
    let opened = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counting = CountingDns(std::sync::Arc::clone(&opened));
    let builder = pair(registry(), Default::default()).graph(move |g| {
        g.start(Ethernet::new())
            .then(Ipv4::new())
            .then(Tcp::new())
            .then_with(counting, |n| {
                n.on(dns::QUERY, |count: &mut usize, _| *count += 1)
            });
    });
    let mut message = (query().len() as u16).to_be_bytes().to_vec();
    message.extend(query());
    let segment =
        |seq, flags, data: &[u8]| frame(None, &ipv4(6, (A, B), &tcp((5000, 53), seq, flags, data)));
    let datas = [segment(0, 0x02, &[]), segment(1, 0x18, &message)];
    assert_eq!(run(builder, &datas), 1);
    // The node's protocol read the stream, not the registered one.
    assert_eq!(opened.load(std::sync::atomic::Ordering::Relaxed), 1);
    // The same by the protocols' own types.
    let builder = pair(registry(), Default::default()).graph(|g| {
        g.start(Ethernet::new())
            .then(Ipv4::new())
            .then(Tcp::new())
            .then_with(dns::Dns::over_stream(), |n| {
                n.on(dns::QUERY, |count: &mut usize, _| *count += 1)
            });
    });
    assert_eq!(run(builder, &datas), 1);
}

/// IPv4 that declares no fields.
#[derive(Clone, Copy)]
struct Bare;

impl Protocol for Bare {
    type Kind = Self;

    fn dissector(self) -> Dissector {
        Dissector::packet(self)
    }
}

impl PacketDissector for Bare {
    fn protocol(&self) -> ProtocolId {
        ipv4::IPV4
    }
    fn fields(&self) -> &'static [FieldId] {
        &[]
    }
    fn parse_frame(&self, _: &[u8], _: &mut LayerContext<'_, '_>) -> Result<Next, DissectError> {
        Err(DissectError::Invalid("bare"))
    }
}

#[test]
fn dissectors_of_nodes_are_checked() {
    let build = |taps: Vec<Tap<usize, PerWorker>>| {
        let mut builder = Mola::new(registry());
        for tap in taps {
            builder = builder.tap(tap).0;
        }
        builder.build().err()
    };
    let with = |node: fn(&GraphBuilder<usize>)| Tap::per_worker(|_| 0).graph(node);
    // It declares what the registered one does.
    let bare = with(|g| {
        g.start(ethernet::Ethernet::new()).then(Bare);
    });
    assert_eq!(
        build(vec![bare]),
        Some(BuildError::UnlikeDissector(ipv4::IPV4))
    );
    // One kind for each protocol, whichever tap brings it.
    let counting = Tap::per_worker(|_| 0).graph(|g| {
        let parsed = std::sync::Arc::default();
        g.start(ethernet::ETHERNET).then(CountingIpv4(parsed));
    });
    let plain = with(|g| {
        g.start(ethernet::ETHERNET).then(ipv4::Ipv4::new());
    });
    assert_eq!(
        build(vec![counting, plain]),
        Some(BuildError::TwoDissectors(ipv4::IPV4))
    );
    // Of a registered protocol.
    let unknown = Tap::new(0).graph(|g| {
        g.start(ethernet::Ethernet::new());
    });
    let built = one(Mola::new(Registry::new()), unknown).err();
    assert_eq!(built, Some(BuildError::UnknownProtocol(ethernet::ETHERNET)));
}
