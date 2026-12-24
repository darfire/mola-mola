//! The application's interface: a filter and callbacks on events.

use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};

use mola_core::*;
use mola_protocols::{arp, ethernet, ip, ipv4, registry, tcp, udp, vlan, vxlan};

mod common;
use common::{Pair, one, pair};

const A: [u8; 4] = [10, 0, 0, 1];
const B: [u8; 4] = [10, 0, 0, 2];

fn ethernet(ether_type: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1];
    frame.extend(ether_type.to_be_bytes());
    frame.extend(payload);
    frame
}

/// `fragment` is the flags and offset field.
fn ipv4(protocol: u8, id: u16, fragment: u16, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x45, 0];
    packet.extend((20 + payload.len() as u16).to_be_bytes());
    packet.extend(id.to_be_bytes());
    packet.extend(fragment.to_be_bytes());
    packet.extend([64, protocol, 0, 0]);
    packet.extend(A);
    packet.extend(B);
    packet.extend(payload);
    packet
}

fn udp(src: u16, dst: u16, payload: &[u8]) -> Vec<u8> {
    let mut datagram = Vec::new();
    datagram.extend(src.to_be_bytes());
    datagram.extend(dst.to_be_bytes());
    datagram.extend((8 + payload.len() as u16).to_be_bytes());
    datagram.extend([0, 0]);
    datagram.extend(payload);
    datagram
}

fn tcp(src: u16, dst: u16, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut segment = Vec::new();
    segment.extend(src.to_be_bytes());
    segment.extend(dst.to_be_bytes());
    segment.extend(seq.to_be_bytes());
    segment.extend([0, 0, 0, 0, 0x50, flags, 0x20, 0, 0, 0, 0, 0]);
    segment.extend(payload);
    segment
}

fn arp_request() -> Vec<u8> {
    let mut request = vec![0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 1];
    request.extend(A);
    request.extend([0; 6]);
    request.extend(B);
    ethernet(0x0806, &request)
}

fn over_ip(protocol: u8, payload: &[u8]) -> Vec<u8> {
    ethernet(0x0800, &ipv4(protocol, 1, 0, payload))
}

fn run(mola: &mut Mola, datas: &[Vec<u8>]) {
    for (i, data) in datas.iter().enumerate() {
        mola.process(&Packet {
            number: i as u64 + 1,
            timestamp: Some(Timestamp::from_nanos(i as i64 * 1_000_000)),
            link_type: LinkType::ETHERNET,
            interface: 0,
            original_len: data.len() as u32,
            checksums: Checksums::Unknown,
            data,
        });
    }
}

/// Layers of these protocols, one after the other; the last one must pass these tests.
fn path(protocols: &[ProtocolId], tests: impl IntoIterator<Item = Test>) -> Graph {
    Graph::build(|g| {
        let mut node = g.start(protocols[0]).id();
        for protocol in &protocols[1..] {
            node = g.at(node).then(*protocol).id();
        }
        tests.into_iter().for_each(|test| {
            g.at(node).test(test);
        });
    })
}

const IP: &[ProtocolId] = &[ethernet::ETHERNET, ipv4::IPV4];
const TCP: &[ProtocolId] = &[ethernet::ETHERNET, ipv4::IPV4, tcp::TCP];
const UDP: &[ProtocolId] = &[ethernet::ETHERNET, ipv4::IPV4, udp::UDP];

/// The numbers of the packets that a graph of these lets through.
fn passing<G: Into<Graph>>(stacks: impl IntoIterator<Item = G>, datas: &[Vec<u8>]) -> Vec<u64> {
    let mut mola = one(
        Mola::new(registry()),
        Tap::new(Vec::new())
            .graph(|g| stacks.into_iter().for_each(|graph| g.include(graph)))
            .on(PACKET, |seen: &mut Vec<u64>, event| {
                seen.push(event.packet.number);
            }),
    )
    .unwrap();
    run(&mut mola, datas);
    mola.finish()
}

#[test]
fn callbacks_share_the_state_and_run_in_order() {
    let mut mola = one(
        Mola::new(registry()),
        Tap::new(vec!["start".to_string()])
            .on(PACKET, |log: &mut Vec<String>, event| {
                log.push(format!("packet {}", event.packet.number));
            })
            .on(arp::LAYER, |log, layer| {
                log.push(format!("arp {}", layer.value(arp::OPERATION).unwrap()));
            })
            .on(arp::LAYER, |log, _| log.push("again".into())),
    )
    .unwrap();
    run(&mut mola, &[arp_request(), over_ip(17, &udp(1, 2, b"x"))]);
    assert_eq!(mola.state().len(), 5);
    mola.state_mut().push("end".into());
    let log = mola.finish();
    assert_eq!(
        log,
        ["start", "arp 1", "again", "packet 1", "packet 2", "end"]
    );
}

#[test]
fn packet_layers_are_found_on_demand() {
    let mut mola = one(
        Mola::new(registry()),
        Tap::new(Vec::new()).on(PACKET, |seen: &mut Vec<String>, event| {
            let names: Vec<_> = event.packet_layers().map(|l| l.protocol.name()).collect();
            seen.push(names.join(" "));
            // Asking again starts over, and stopping early is fine.
            assert_eq!(event.packet_layers().next().unwrap().offset, 0);
            let port = event.packet_layers().find_map(|l| {
                let value = l.value(tcp::DST_PORT)?;
                Some(value.into_owned())
            });
            seen.push(format!("{port:?}"));
        }),
    )
    .unwrap();
    run(&mut mola, &[over_ip(6, &tcp(5, 80, 0, 0x10, b"hi"))]);
    assert_eq!(mola.finish(), ["ethernet ipv4 tcp", "Some(Unsigned(80))"]);
}

#[test]
fn filters_keep_matching_packets_only() {
    let datas = [
        arp_request(),
        over_ip(6, &tcp(443, 50000, 0, 0x10, b"")),
        over_ip(6, &tcp(50000, 443, 0, 0x10, b"")),
        over_ip(6, &tcp(50000, 80, 0, 0x10, b"")),
        over_ip(17, &udp(50000, 443, b"")),
        ethernet(
            0x8100,
            &[&[0, 12, 8, 0][..], &ipv4(17, 1, 0, &udp(1, 55, b""))].concat(),
        ),
    ];
    let pass = |graphs: &[Graph]| passing(graphs.to_vec(), &datas);
    let tcp = |tests: Vec<Test>| path(TCP, tests);
    let udp = |tests: Vec<Test>| {
        Graph::build(|g| {
            let udp = g
                .start(ethernet::ETHERNET)
                .maybe(vlan::VLAN)
                .then(ipv4::IPV4)
                .then(udp::UDP);
            tests.into_iter().fold(udp, NodeMut::test);
        })
    };
    assert_eq!(pass(&[tcp(vec![tcp::port(443)])]), [2, 3]);
    assert_eq!(
        pass(&[tcp(vec![Test::Is(tcp::DST_PORT, 443u16.into())])]),
        [3]
    );
    let either = [tcp(vec![tcp::port(443)]), udp(vec![udp::port(55)])];
    assert_eq!(pass(&either), [2, 3, 6]);
    let tagged = |id, then: &[ProtocolId], tests: Vec<Test>| {
        Graph::build(|g| {
            let mut node = g
                .start(ethernet::ETHERNET)
                .then(vlan::VLAN)
                .test(vlan::id(id))
                .then(ipv4::IPV4)
                .id();
            for protocol in then {
                node = g.at(node).then(*protocol).id();
            }
            tests.into_iter().fold(g.at(node), NodeMut::test);
        })
    };
    assert_eq!(pass(&[tagged(12, &[udp::UDP], vec![udp::port(55)])]), [6]);
    assert_eq!(pass(&[tagged(13, &[], vec![])]), [0u64; 0]);
    // Everything but port 443: what each graph allows.
    let not_443 = tcp(vec![
        Test::Not(tcp::SRC_PORT, 443u16.into()),
        Test::Not(tcp::DST_PORT, 443u16.into()),
    ]);
    let arp = path(&[ethernet::ETHERNET, arp::ARP], []);
    assert_eq!(pass(&[arp, not_443, udp(vec![])]), [1, 4, 5, 6]);
    let address = ip::address(IpAddr::from(A));
    let from_a = Graph::build(|g| {
        g.start(ethernet::ETHERNET)
            .maybe(vlan::VLAN)
            .then(ipv4::IPV4)
            .test(address);
    });
    assert_eq!(pass(&[from_a]), [2, 3, 4, 5, 6]);
    assert_eq!(
        pass(&[]),
        [1, 2, 3, 4, 5, 6],
        "an empty graph wants everything"
    );
}

#[test]
fn filters_tell_tunnels_apart() {
    let inner = over_ip(6, &tcp(50000, 443, 0, 0x10, b""));
    let mut tunneled = vec![8, 0, 0, 0, 0, 0, 7, 0];
    tunneled.extend(&inner);
    let datas = [over_ip(17, &udp(9999, 4789, &tunneled)), inner];
    let outer = path(TCP, [tcp::port(443)]);
    let tunneled = Graph::build(|g| {
        let vxlan = g.start(ethernet::ETHERNET).then(ipv4::IPV4).then(udp::UDP);
        let vxlan = vxlan.with(udp::DST_PORT, 4789u16).then(vxlan::VXLAN);
        let inner = vxlan
            .then(ethernet::ETHERNET)
            .then(ipv4::IPV4)
            .then(tcp::TCP);
        inner.test(tcp::port(443));
    });
    assert_eq!(passing([outer.clone()], &datas), [2]);
    assert_eq!(passing([tunneled.clone()], &datas), [1]);
    assert_eq!(passing([outer, tunneled.clone()], &datas), [1, 2]);
    // Layers found before the filter was decided are still reported, in order.
    let mut mola = one(
        Mola::new(registry()),
        Tap::new(Vec::new())
            .graph(|g| g.include(tunneled))
            .on(udp::LAYER, |log: &mut Vec<&str>, _| log.push("udp"))
            .on(ethernet::LAYER, |log, _| log.push("ethernet"))
            .on(vxlan::LAYER, |log, _| log.push("vxlan"))
            .on(tcp::LAYER, |log, _| log.push("tcp")),
    )
    .unwrap();
    run(&mut mola, &datas[..1]);
    assert_eq!(
        mola.finish(),
        ["ethernet", "udp", "vxlan", "ethernet", "tcp"]
    );
}

#[test]
fn graphs_branch_and_join() {
    let datas = [
        arp_request(),
        over_ip(6, &tcp(443, 50000, 0, 0x10, b"")),
        over_ip(6, &tcp(50000, 80, 0, 0x10, b"")),
        over_ip(17, &udp(50000, 443, b"")),
        ethernet(
            0x8100,
            &[&[0, 12, 8, 0][..], &ipv4(17, 1, 0, &udp(1, 55, b""))].concat(),
        ),
    ];
    // TCP to or from port 443 or UDP to or from port 55, tagged or not.
    let mut graph = Graph::new();
    let v4 = graph
        .start(ethernet::ETHERNET)
        .maybe(vlan::VLAN)
        .then(ipv4::IPV4)
        .id();
    graph.at(v4).then(tcp::TCP).test(tcp::port(443));
    graph.at(v4).then(udp::UDP).test(udp::port(55));
    assert_eq!(passing([graph], &datas), [2, 5]);
    // Joined again after the branch: any TCP or UDP, but not ARP.
    let mut graph = Graph::new();
    let ethernet = graph.start(ethernet::ETHERNET).id();
    let v4 = graph.at(ethernet).then(ipv4::IPV4).id();
    let tagged = graph
        .at(ethernet)
        .then(vlan::VLAN)
        .test(vlan::id(12))
        .then(ipv4::IPV4)
        .id();
    let tcp = graph.at(v4).then(tcp::TCP).id();
    let udp = graph.at(v4).then(udp::UDP).id();
    graph.at(tagged).link(tcp).link(udp);
    assert_eq!(passing([graph.clone()], &datas), [2, 3, 4, 5]);
    // Errors are found as for stacks.
    graph.at(udp).with(tcp::DST_PORT, 1u8);
    let error = one(
        Mola::new(registry()),
        Tap::new(()).graph(|g| g.include(graph)),
    )
    .err();
    assert_eq!(error, Some(BuildError::NotOfNode(tcp::DST_PORT)));
}

/// A UDP datagram to port 55 in three fragments, then one to port 54.
fn fragmented() -> Vec<Vec<u8>> {
    let mut datas = Vec::new();
    for (id, port) in [(7, 55), (8, 54)] {
        let whole = udp(1, port, &[b'x'; 40]);
        for (i, piece) in whole.chunks(16).enumerate() {
            let more = if i < 2 { 0x2000 } else { 0 };
            datas.push(ethernet(
                0x0800,
                &ipv4(17, id, more | (i as u16 * 2), piece),
            ));
        }
    }
    datas
}

#[test]
fn fragments_are_judged_once_whole() {
    let datas = fragmented();
    assert_eq!(passing([path(UDP, [udp::port(55)])], &datas), [3]);
    let not_55 = Test::Not(udp::DST_PORT, 55u16.into());
    assert_eq!(passing([path(UDP, [not_55])], &datas), [6]);
    // Addresses are in every fragment.
    let address = ip::address(IpAddr::from(A));
    assert_eq!(passing([path(IP, [address])], &datas), [1, 2, 3, 4, 5, 6]);
    let mut mola = one(
        Mola::new(registry()),
        Tap::new(Vec::new())
            .graph(|g| g.include(path(UDP, [udp::port(55)])))
            .on(ipv4::LAYER, |log: &mut Vec<String>, layer| {
                log.push(format!("{} ip", layer.packet));
            })
            .on(udp::LAYER, |log, layer| {
                let pieces = match &layer.origin {
                    Origin::Reassembled(pieces) => pieces.len(),
                    _ => 0,
                };
                log.push(format!("{} udp {} {pieces}", layer.packet, layer.len));
            })
            .on(PACKET, |log, event| {
                let count = event.packet_layers().count();
                log.push(format!("{} packet {count}", event.packet.number));
            }),
    )
    .unwrap();
    run(&mut mola, &datas);
    assert_eq!(mola.fragment_stats().completed, 2);
    assert_eq!(mola.finish(), ["3 ip", "3 udp 48 3", "3 packet 3"]);
}

#[test]
fn packets_alone_are_not_put_together_unless_asked() {
    let count = |log: &mut Vec<usize>, event: &mut PacketEvent<'_>| {
        log.push(event.packet_layers().count());
    };
    let mut alone = one(
        Mola::new(registry()),
        Tap::new(Vec::new()).on(PACKET, count),
    )
    .unwrap();
    run(&mut alone, &fragmented());
    assert_eq!(alone.fragment_stats().completed, 0);
    // The first fragment shows its UDP header.
    assert_eq!(alone.finish(), [3, 2, 2, 3, 2, 2]);
    let mut whole = one(
        Mola::new(registry()).defragment(),
        Tap::new(Vec::new()).on(PACKET, count),
    )
    .unwrap();
    run(&mut whole, &fragmented());
    assert_eq!(whole.finish(), [2, 2, 3, 2, 2, 3]);
}

#[test]
fn a_match_outside_a_tunnel_does_not_wait_for_what_is_inside() {
    // The tunneled packet is a first fragment, whose rest never comes.
    let mut tunneled = vec![8, 0, 0, 0, 0, 0, 7, 0];
    tunneled.extend(ethernet(0x0800, &ipv4(17, 1, 0x2000, &udp(1, 55, b""))));
    let datas = [over_ip(17, &udp(9999, 4789, &tunneled))];
    assert_eq!(passing([path(UDP, [udp::port(4789)])], &datas), [1]);
}

/// How often the dissector below ran.
static PARSED: AtomicUsize = AtomicUsize::new(0);
const COUNTED: ProtocolId = ProtocolId::new("counted");

/// Counts the times it is asked to parse.
struct Counted;

impl PacketDissector for Counted {
    fn protocol(&self) -> ProtocolId {
        COUNTED
    }

    fn fields(&self) -> &'static [FieldId] {
        &[]
    }

    fn carries(&self) -> Option<&'static [Carries]> {
        Some(&[])
    }

    fn parse_frame(&self, _: &[u8], _: &mut LayerContext<'_, '_>) -> Result<Next, DissectError> {
        PARSED.fetch_add(1, Ordering::Relaxed);
        Ok(Next::Done)
    }
}

#[test]
fn only_needed_layers_are_parsed() {
    let with_counted = || {
        let mut registry = registry();
        registry.register(Counted).bind(ip::protocol(253), COUNTED);
        registry
    };
    let datas = [over_ip(253, b"data"), arp_request()];
    let parsed = |builder: Pair<usize>| {
        let before = PARSED.load(Ordering::Relaxed);
        let mut mola = builder.build().unwrap();
        run(&mut mola, &datas);
        let seen = mola.finish();
        (PARSED.load(Ordering::Relaxed) - before, seen)
    };
    let count = |seen: &mut usize, _: &mut Notice<'_, Layer<'_>>| *seen += 1;
    let mola = || pair(with_counted(), Default::default());
    assert_eq!(parsed(mola()), (0, 0), "nothing registered");
    let packets = |seen: &mut usize, _: &mut PacketEvent<'_>| *seen += 1;
    assert_eq!(parsed(mola().on(PACKET, packets)), (0, 2));
    assert_eq!(parsed(mola().on(arp::LAYER, count)), (0, 1));
    assert_eq!(parsed(mola().on(ipv4::LAYER, count)), (0, 1));
    assert_eq!(parsed(mola().on(CONNECTION_START, |_, _| {})), (0, 0));
    let filtered = mola()
        .graph(|g| g.include(path(TCP, [tcp::port(1)])))
        .on(PACKET, packets);
    assert_eq!(parsed(filtered), (0, 0));
    let counted = mola().on(OnLayer::new(COUNTED), count);
    assert_eq!(parsed(counted), (1, 1));
}

#[test]
fn connections_and_streams_are_followed_only_if_asked() {
    let datas = [
        over_ip(6, &tcp(50000, 80, 0, 0x02, b"")),
        over_ip(6, &tcp(50000, 80, 1, 0x10, b"ab")),
        over_ip(6, &tcp(50000, 80, 5, 0x10, b"ef")),
        over_ip(6, &tcp(50000, 80, 3, 0x10, b"cd")),
        over_ip(17, &udp(1, 55, b"question")),
    ];
    let mut layers = one(
        Mola::new(registry()),
        Tap::new(()).on(tcp::LAYER, |_, _| {}),
    )
    .unwrap();
    run(&mut layers, &datas);
    assert_eq!(layers.connection_stats(), ConnectionStats::default());

    let mut connections = one(
        Mola::new(registry()),
        Tap::new(Vec::new())
            .on(CONNECTION_START, |log: &mut Vec<String>, start| {
                let (from, port) = (start.key(ipv4::SRC), start.key(tcp::DST_PORT));
                let show = |v: Option<Value<'_>>| v.map_or("-".into(), |v| v.to_string());
                let protocol = start.connection.protocol;
                log.push(format!("{protocol} {} {}", show(from), show(port)));
            })
            .on(CONNECTION_END, |log, end| {
                log.push(format!("{} {:?}", end.reason, end.packets));
            }),
    )
    .unwrap();
    run(&mut connections, &datas);
    let stats = connections.connection_stats();
    assert_eq!((stats.started, stats.out_of_order), (2, 0));
    assert_eq!(
        connections.finish(),
        [
            "tcp 10.0.0.1 80",
            "udp 10.0.0.1 -",
            "unfinished [4, 0]",
            "unfinished [1, 0]"
        ]
    );

    let mut streams = one(
        Mola::new(registry()),
        Tap::new(Vec::new()).on(tcp::STREAM_DATA, |bytes: &mut Vec<u8>, data| {
            bytes.extend(&*data.bytes);
        }),
    )
    .unwrap();
    run(&mut streams, &datas);
    let stats = streams.connection_stats();
    assert_eq!(
        (stats.started, stats.out_of_order),
        (1, 1),
        "UDP has no streams"
    );
    assert_eq!(streams.finish(), b"abcdef");
}

#[test]
fn filtered_packets_never_join_a_connection() {
    let datas = [
        over_ip(6, &tcp(50000, 80, 0, 0x10, b"no")),
        over_ip(6, &tcp(50000, 443, 0, 0x10, b"yes")),
    ];
    let mut mola = one(
        Mola::new(registry()),
        Tap::new(Vec::new())
            .graph(|g| g.include(path(TCP, [tcp::port(443)])))
            .on(tcp::STREAM_DATA, |bytes: &mut Vec<u8>, data| {
                bytes.extend(&*data.bytes);
            }),
    )
    .unwrap();
    run(&mut mola, &datas);
    assert_eq!(mola.connection_stats().started, 1);
    assert_eq!(mola.finish(), b"yes");
}

#[test]
fn leftovers_are_reported() {
    let mut mola = one(
        Mola::new(registry()),
        Tap::new(Vec::new())
            .on(UNDISSECTED, |log: &mut Vec<String>, rest| {
                log.push(format!("{} {}", rest.reason, rest.len));
            })
            .on(DISCARDED, |log, discard| {
                log.push(discard.reason.to_string());
            }),
    )
    .unwrap();
    run(&mut mola, &[over_ip(17, &udp(1, 2, b"abc"))]);
    run(&mut mola, &fragmented()[..1]);
    mola.tick(Timestamp::from_nanos(3600 * 1_000_000_000));
    assert_eq!(mola.finish(), ["no dissector 3", "fragment 16", "timeout"]);
}

#[test]
fn mistakes_are_found_when_building() {
    const OTHER: ProtocolId = ProtocolId::new("other");
    const FIELD: FieldId = field!(FieldId::new(OTHER, "field", decode::unsigned));
    let error = |builder: Pair<()>| builder.build().err();
    let mola = || pair(registry(), ());
    assert_eq!(error(mola()), None);
    assert_eq!(
        error(mola().on(OnLayer::new(OTHER), |_, _| {})),
        Some(BuildError::UnknownProtocol(OTHER))
    );
    let filter = |graph: Graph| mola().graph(|g| g.include(graph));
    let other = path(&[OTHER], [Test::Is(FIELD, 1u8.into())]);
    assert_eq!(
        error(filter(other)),
        Some(BuildError::UnknownProtocol(OTHER))
    );
    let tcp = |field| path(TCP, [Test::Is(field, 1u8.into())]);
    assert_eq!(error(filter(tcp(tcp::WINDOW))), None);
    let mss = filter(tcp(tcp::MSS));
    assert_eq!(error(mss), Some(BuildError::Untestable(tcp::MSS)));
    let wrong = filter(tcp(udp::DST_PORT));
    assert_eq!(error(wrong), Some(BuildError::NotOfNode(udp::DST_PORT)));
}

#[test]
fn taps_have_their_own_state_and_run_in_order() {
    let datas = [arp_request(), over_ip(6, &tcp(5, 80, 0, 0x10, b"hi"))];
    let log = |name: &'static str| {
        move |log: &mut Vec<String>, event: &mut PacketEvent<'_>| {
            log.push(format!("{name} {}", event.packet.number));
        }
    };
    let ports = Tap::new(Vec::new()).on(tcp::LAYER, |ports: &mut Vec<u16>, layer| {
        if let Some(Value::Unsigned(port)) = layer.value(tcp::DST_PORT) {
            ports.push(port as u16);
        }
    });
    let (builder, packets) = pair(registry(), Default::default())
        .on(PACKET, log("main"))
        .tap(Tap::new(Vec::new()).on(PACKET, log("tap")));
    let (builder, ports) = builder.on(PACKET, log("main again")).tap(ports);
    let mut mola = builder.build().unwrap();
    run(&mut mola, &datas);
    assert_eq!(mola.state_of(ports), &[80]);
    mola.state_of_mut(packets).push("changed".into());
    assert_eq!(mola.state_of(packets), &["tap 1", "tap 2", "changed"]);
    // Taking a state ends its tap.
    assert_eq!(mola.take(ports), [80]);
    run(&mut mola, &datas);
    assert_eq!(mola.take(packets).len(), 5);
    assert_eq!(
        mola.finish(),
        [
            "main 1",
            "main again 1",
            "main 2",
            "main again 2",
            "main 1",
            "main again 1",
            "main 2",
            "main again 2"
        ]
    );
}

#[test]
#[should_panic(expected = "taken")]
fn a_taken_state_is_gone() {
    let (builder, count) = pair(registry(), ()).tap(Tap::new(0u8));
    let mut mola = builder.build().unwrap();
    mola.take(count);
    mola.state_of(count);
}

#[test]
#[should_panic(expected = "another engine")]
fn handles_are_of_one_engine() {
    let (builder, _) = pair(registry(), ()).tap(Tap::new(0u8));
    let (_, other) = pair(registry(), ()).tap(Tap::new(String::new()));
    let mola = builder.build().unwrap();
    mola.state_of(other);
}

#[test]
fn taps_are_limited() {
    let with = |count: usize| {
        let mut builder = pair(registry(), ());
        for _ in 0..count {
            builder = builder.tap(Tap::per_worker(|_| ())).0;
        }
        builder.build().err()
    };
    assert_eq!(with(MAX_TAPS - 1), None, "the pair's tap counts");
    assert_eq!(with(MAX_TAPS), Some(BuildError::TooManyTaps));
}

#[test]
fn each_worker_has_a_copy_of_each_tap() {
    use std::sync::Arc;
    let datas: Vec<_> = (0..40)
        .map(|i| over_ip(6, &tcp(1000 + i, 80, 0, 0x10, b"")))
        .collect();
    let seen = Arc::new(AtomicUsize::new(0));
    let all = Arc::clone(&seen);
    let tap = Tap::per_worker(move |_| (0usize, Arc::clone(&all))).on(PACKET, |(own, all), _| {
        *own += 1;
        all.fetch_add(1, Ordering::Relaxed);
    });
    let (builder, _) = pair(registry(), ()).tap(tap);
    let packets = datas.iter().enumerate().map(|(i, data)| Packet {
        number: i as u64 + 1,
        timestamp: Some(Timestamp::from_nanos(i as i64)),
        link_type: LinkType::ETHERNET,
        interface: 0,
        original_len: data.len() as u32,
        checksums: Checksums::Unknown,
        data,
    });
    let parallel = builder.parallel(3, common::distribution_keys()).unwrap();
    parallel.run(&mut MemoryCapture::new(packets)).unwrap();
    assert_eq!(seen.load(Ordering::Relaxed), 40);
}

/// A tap that notes the numbers of the packets it sees.
fn numbers(filter: Option<Vec<Graph>>) -> Tap<Vec<u64>> {
    let tap = Tap::new(Vec::new()).on(PACKET, |seen: &mut Vec<u64>, event| {
        seen.push(event.packet.number);
    });
    match filter {
        Some(graphs) => tap.graph(|g| graphs.into_iter().for_each(|graph| g.include(graph))),
        None => tap,
    }
}

#[test]
fn each_tap_has_its_own_filter() {
    let datas = [
        over_ip(6, &tcp(50000, 443, 0, 0x10, b"a")),
        over_ip(6, &tcp(50000, 80, 0, 0x10, b"b")),
        over_ip(17, &udp(50000, 53, b"")),
        arp_request(),
    ];
    let https = path(TCP, [tcp::port(443)]);
    let dns = path(UDP, [udp::port(53)]);
    let streams = Tap::new(Vec::new())
        .graph(|g| g.include(https.clone()))
        .on(tcp::STREAM_DATA, |bytes: &mut Vec<u8>, data| {
            bytes.extend(&*data.bytes)
        });
    // The application's own filter, without callbacks, keeps nothing from the others.
    let (builder, web) = pair(registry(), ())
        .graph(|g| g.include(dns.clone()))
        .tap(numbers(Some(vec![https])));
    let (builder, names) = builder.tap(numbers(Some(vec![dns])));
    let (builder, all) = builder.tap(numbers(None));
    let (builder, streams) = builder.tap(streams);
    let mut mola = builder.build().unwrap();
    run(&mut mola, &datas);
    assert_eq!(mola.state_of(web), &[1]);
    assert_eq!(mola.state_of(names), &[3]);
    assert_eq!(mola.state_of(all), &[1, 2, 3, 4]);
    assert_eq!(mola.state_of(streams), b"a");
    // Port 80 joins a connection too: the tap without a filter took it.
    assert_eq!(mola.connection_stats().started, 2);
}

#[test]
fn a_tap_waits_for_the_whole_payload_alone() {
    let datas = fragmented();
    let (builder, port) = pair(registry(), ()).tap(numbers(Some(vec![path(UDP, [udp::port(55)])])));
    let (builder, all) = builder.tap(numbers(None));
    let mut mola = builder.build().unwrap();
    run(&mut mola, &datas);
    assert_eq!(mola.state_of(port), &[3]);
    assert_eq!(mola.state_of(all), &[1, 2, 3, 4, 5, 6]);
}

#[test]
fn filtered_taps_follow_only_their_connections() {
    let datas = [
        over_ip(6, &tcp(50000, 80, 0, 0x10, b"no")),
        over_ip(6, &tcp(50000, 443, 0, 0x10, b"yes")),
    ];
    let starts = |port: u16| {
        Tap::new(0usize)
            .graph(|g| g.include(path(TCP, [tcp::port(port)])))
            .on(CONNECTION_START, |count: &mut usize, _| *count += 1)
    };
    let (builder, web) = pair(registry(), ()).tap(starts(443));
    let (builder, ssh) = builder.tap(starts(22));
    let mut mola = builder.build().unwrap();
    run(&mut mola, &datas);
    assert_eq!((*mola.state_of(web), *mola.state_of(ssh)), (1, 0));
    assert_eq!(
        mola.connection_stats().started,
        1,
        "port 80 passed no filter"
    );
}

#[test]
fn filters_of_taps_are_checked() {
    let wrong =
        Tap::new(()).graph(|g| g.include(path(TCP, [Test::Is(udp::DST_PORT, 1u16.into())])));
    let refused = pair(registry(), ()).tap(wrong).0.build().err();
    assert_eq!(refused, Some(BuildError::NotOfNode(udp::DST_PORT)));
}

/// A connection that sends "ab", "cd" and "ef", in order.
fn three_pieces() -> Vec<Vec<u8>> {
    vec![
        over_ip(6, &tcp(50000, 80, 0, 0x02, b"")),
        over_ip(6, &tcp(50000, 80, 1, 0x10, b"ab")),
        over_ip(6, &tcp(50000, 80, 3, 0x10, b"cd")),
        over_ip(6, &tcp(50000, 80, 5, 0x10, b"ef")),
    ]
}

/// What a tap saw: stream data, and how it ended. Skips after `skip_after`
/// bytes, if given.
#[derive(Clone, Default, Debug, PartialEq)]
struct Seen {
    bytes: Vec<u8>,
    ends: usize,
    packets: usize,
}

fn watcher(skip_after: Option<usize>) -> Tap<Seen> {
    Tap::new(Seen::default())
        .on(tcp::STREAM_DATA, move |seen: &mut Seen, data| {
            seen.bytes.extend(&*data.bytes);
            if skip_after.is_some_and(|after| seen.bytes.len() >= after) {
                if let Some(connection) = data.connection() {
                    connection.skip();
                }
            }
        })
        .on(CONNECTION_END, |seen, _| seen.ends += 1)
        .on(PACKET, |seen, _| seen.packets += 1)
}

#[test]
fn a_skip_is_for_its_own_tap() {
    // The application's own callbacks skip; a tap keeps the stream.
    let (builder, all) = pair(registry(), Default::default())
        .on(tcp::STREAM_DATA, |bytes: &mut Vec<u8>, data| {
            bytes.extend(&*data.bytes);
            if let Some(connection) = data.connection() {
                connection.skip();
            }
        })
        .tap(watcher(None));
    let (builder, early) = builder.tap(watcher(Some(2)));
    let mut mola = builder.build().unwrap();
    run(&mut mola, &three_pieces());
    assert_eq!(mola.connection_stats().skipped, 0, "one tap still wants it");
    let all = mola.take(all);
    assert_eq!((&all.bytes[..], all.packets), (&b"abcdef"[..], 4));
    let early = mola.take(early);
    // Packets still count, since those are about packets.
    assert_eq!((&early.bytes[..], early.packets), (&b"ab"[..], 4));
    assert_eq!(mola.finish(), b"ab");
}

#[test]
fn a_connection_is_skipped_once_all_are_done() {
    let (builder, first) = pair(registry(), ()).tap(watcher(Some(2)));
    let (builder, second) = builder.tap(watcher(Some(4)));
    let mut mola = builder.build().unwrap();
    run(&mut mola, &three_pieces());
    assert_eq!(mola.connection_stats().skipped, 1);
    assert_eq!(mola.state_of(first).bytes, b"ab");
    assert_eq!(mola.state_of(second).bytes, b"abcd");
}

#[test]
fn ends_reach_the_taps_that_saw_the_connection() {
    let (builder, skipping) = pair(registry(), ()).tap(watcher(Some(2)));
    let (builder, elsewhere) = builder.tap(watcher(None).graph(|g| g.include(path(UDP, []))));
    let (builder, all) = builder.tap(watcher(None));
    let mut mola = builder.build().unwrap();
    run(&mut mola, &three_pieces());
    // Time passes, without packets: the connection times out.
    mola.tick(Timestamp::from_nanos(1 << 60));
    assert_eq!(mola.connection_stats().timed_out, 1);
    let ends = |seen: &Seen| (seen.ends, seen.bytes.len());
    assert_eq!(ends(mola.state_of(skipping)), (1, 2));
    assert_eq!(ends(mola.state_of(elsewhere)), (0, 0));
    assert_eq!(ends(mola.state_of(all)), (1, 6));
}

/// TCP to port 443 inside VXLAN, then the same without the tunnel. The inner IP has
/// other addresses than the outer one.
fn tunneled_and_not() -> [Vec<u8>; 2] {
    let mut inner = ipv4(6, 1, 0, &tcp(50000, 443, 0, 0x10, b""));
    inner[12..20].copy_from_slice(&[192, 168, 0, 3, 192, 168, 0, 4]);
    let mut tunneled = vec![8, 0, 0, 0, 0, 0, 7, 0];
    tunneled.extend(ethernet(0x0800, &inner));
    let plain = over_ip(6, &tcp(50000, 443, 0, 0x10, b""));
    [over_ip(17, &udp(9999, 4789, &tunneled)), plain]
}

/// A tap that notes, for each TCP layer, the labels and what they name.
fn labelled(graph: Graph) -> Tap<Vec<String>> {
    Tap::new(Vec::new()).graph(|g| g.include(graph)).on(
        tcp::LAYER,
        |log: &mut Vec<String>, layer| {
            let labels: Vec<_> = layer.labels().collect();
            let src = |label| layer.value_at(label, ipv4::SRC).map(|v| v.to_string());
            let named = layer.layer_at("tcp").map(|named| named.protocol.name());
            let (outer, inner) = (src("outer"), src("inner"));
            log.push(format!(
                "{} {outer:?} {inner:?} {named:?}",
                labels.join(",")
            ));
        },
    )
}

#[test]
fn labels_name_the_layers_of_the_way_taken() {
    // TCP to port 443, inside VXLAN or not.
    let graph = Graph::build(|g| {
        let outer = g
            .start(ethernet::ETHERNET)
            .then(ipv4::IPV4)
            .label("outer")
            .id();
        let tcp = g
            .at(outer)
            .then(tcp::TCP)
            .test(tcp::port(443))
            .label("tcp")
            .id();
        let udp = g.at(outer).then(udp::UDP).with(udp::DST_PORT, 4789u16);
        let inner = udp
            .then(vxlan::VXLAN)
            .then(ethernet::ETHERNET)
            .then(ipv4::IPV4);
        inner.label("inner").link(tcp);
    });
    // Two ways that start alike: the one added first would take IPv4 for good, so the
    // other is never reached, and building refuses it.
    let alike = Graph::build(|g| {
        let ethernet = g.start(ethernet::ETHERNET).id();
        g.at(ethernet)
            .then(ipv4::IPV4)
            .label("udp ip")
            .then(udp::UDP);
        g.at(ethernet)
            .then(ipv4::IPV4)
            .label("tcp ip")
            .then(tcp::TCP);
    });
    let (builder, tunnels) = pair(registry(), Default::default()).tap(labelled(graph));
    let built = pair(registry(), ()).tap(labelled(alike)).0.build();
    assert_eq!(built.err(), Some(BuildError::Hidden(ipv4::IPV4)));
    let (builder, plain) = builder.tap(labelled(path(TCP, [])));
    let mut mola = builder
        .graph(|g| g.include(path(IP, [])))
        .on(PACKET, |labels: &mut Vec<usize>, event| {
            labels.push(event.labels().count())
        })
        .build()
        .unwrap();
    run(&mut mola, &tunneled_and_not());
    let outer = Some("10.0.0.1".to_string());
    let inner = Some("192.168.0.3".to_string());
    assert_eq!(
        mola.state_of(tunnels),
        &[
            format!("outer,inner,tcp {outer:?} {inner:?} Some(\"tcp\")"),
            format!("outer,tcp {outer:?} None Some(\"tcp\")"),
        ]
    );
    assert_eq!(mola.state_of(plain), &[" None None None"]);
    assert_eq!(mola.finish(), [0, 0], "no labels of its own");
}

/// UDP between two hosts inside VXLAN, from the first to the second or back. Each layer
/// swaps its addresses on the way back, but the tunnel goes to port 4789 both ways.
fn in_tunnel(back: bool, vni: u8, mac: u8) -> Vec<u8> {
    let swap = |a: Vec<u8>, b: Vec<u8>| {
        if back {
            [b, a].concat()
        } else {
            [a, b].concat()
        }
    };
    let ethernet = |macs: Vec<u8>, payload: &[u8]| [macs, vec![8, 0], payload.to_vec()].concat();
    let ipv4 = |addresses: Vec<u8>, payload: &[u8]| {
        let mut packet = vec![0x45, 0];
        packet.extend((20 + payload.len() as u16).to_be_bytes());
        packet.extend([0, 1, 0, 0, 64, 17, 0, 0]);
        [packet, addresses, payload.to_vec()].concat()
    };
    let ports = swap(1000u16.to_be_bytes().into(), 2000u16.to_be_bytes().into());
    let inner = udp(0, 0, b"hi");
    let inner = [ports, inner[4..].to_vec()].concat();
    let inner = ipv4(swap(vec![192, 168, 0, 3], vec![192, 168, 0, 4]), &inner);
    let inner = ethernet(swap(vec![2, 0, 0, 0, 0, 3], vec![2, 0, 0, 0, 0, 4]), &inner);
    let vxlan = [vec![8, 0, 0, 0, 0, 0, vni, 0], inner].concat();
    let outer = ipv4(swap(A.into(), B.into()), &udp(50000, 4789, &vxlan));
    ethernet(
        swap(vec![2, 0, 0, 0, 0, mac], vec![2, 0, 0, 0, 0, 2]),
        &outer,
    )
}

/// VXLAN with "outer" and "inner" IP layers; `link` makes the first Ethernet node.
fn tunnel_graph(link: impl Fn(&mut Graph) -> NodeId) -> Graph {
    Graph::build(|g| {
        let link = link(g);
        let udp = g.at(link).then(ipv4::IPV4).label("outer").then(udp::UDP);
        let inside = udp.with(udp::DST_PORT, 4789u16).then(vxlan::VXLAN);
        inside
            .then(ethernet::ETHERNET)
            .then(ipv4::IPV4)
            .label("inner")
            .then(udp::UDP);
    })
}

/// The keys of each packet up to the outer and the inner IP layer.
fn keys_of(graph: Graph, packets: &[Vec<u8>]) -> Vec<(FlowKey, FlowKey)> {
    let mut mola = one(
        Mola::new(registry()),
        Tap::new(Vec::new())
            .graph(|g| g.include(graph))
            .on(PACKET, |keys: &mut Vec<_>, packet| {
                let (outer, inner) = (packet.key_at("outer"), packet.key_at("inner"));
                assert!(packet.key_at("nowhere").is_none());
                keys.push((outer.unwrap(), inner.unwrap()));
            }),
    )
    .unwrap();
    run(&mut mola, packets);
    mola.finish()
}

#[test]
fn keys_of_layers() {
    let packets = [
        in_tunnel(false, 7, 1),
        in_tunnel(true, 7, 1),
        in_tunnel(false, 8, 1),
        in_tunnel(false, 7, 9),
    ];
    let keys = keys_of(tunnel_graph(|g| g.start(ethernet::ETHERNET).id()), &packets);
    let [
        (outer, inner),
        (outer_back, inner_back),
        (_, other_vni),
        (_, other_mac),
    ] = &keys[..]
    else {
        panic!("{keys:?}");
    };
    // Both directions are one flow, but not the same way.
    assert_eq!((outer, inner), (outer_back, inner_back));
    assert!(inner.same_way(inner) && !inner.same_way(inner_back));
    // The outer layers and the VNI are part of the inner key; nothing inner is part of
    // the outer one.
    assert_ne!(inner, other_vni);
    // MAC addresses change at every router, so they are no part of keys by default.
    assert_eq!(inner, other_mac);
    assert_eq!(outer, &keys[2].0);
    assert_ne!(outer, inner);
    assert_eq!(format!("{outer:?}").matches('=').count(), 2, "{outer:?}");
    // Where the outer MACs add to keys, a router on the way matters.
    let macs = tunnel_graph(|g| g.start(ethernet::ETHERNET).adds_connection(true).id());
    let keys = keys_of(macs, &packets);
    assert_ne!(keys[0].1, keys[3].1);
    assert_ne!(keys[0].1, keys[2].1);
}

#[test]
fn keys_leave_out_labelled_layers() {
    let packets = [
        in_tunnel(false, 7, 1),
        in_tunnel(true, 7, 1),
        in_tunnel(false, 7, 9),
    ];
    let keys = keys_of(linked(|g| g.adds_connection(true)), &packets);
    let inner = |at: usize| keys[at].1.without_label("link").without_label("outer");
    assert_eq!(inner(0), inner(2), "whichever router");
    assert_ne!(inner(0), keys[0].1);
    assert_eq!(
        format!("{:?}", inner(0)).matches('=').count(),
        format!("{:?}", keys[0].1).matches('=').count() - 4
    );
    // A label that names no layer of the key changes nothing in it.
    assert_eq!(keys[0].1.without_label("nowhere"), keys[0].1);
    assert_eq!(inner(0).without_label("outer"), inner(0));
    // Both directions are still one flow, unless the key is for one way.
    assert_eq!(inner(0), inner(1));
    assert!(!inner(0).same_way(&inner(1)));
    let one_way = inner(0).one_way();
    assert!(one_way.is_one_way() && format!("{one_way:?}").ends_with("one way]"));
    assert_eq!(one_way, inner(0).one_way());
    assert_ne!(one_way, inner(1).one_way());
    assert_ne!(one_way, inner(0));
    // A layer that adds nothing still counts by being there, until it is left out.
    let keys = keys_of(linked(|g| g), &packets);
    assert_ne!(keys[0].1.without_label("link"), keys[0].1);
    assert!(format!("{:?}", keys[0].1).starts_with("[ethernet, ipv4 "));
}

/// The tunnel graph, with the outer Ethernet labelled "link" and changed by `change`.
fn linked(change: fn(NodeMut<'_>) -> NodeMut<'_>) -> Graph {
    tunnel_graph(|g| change(g.start(ethernet::ETHERNET).label("link")).id())
}

#[test]
fn labels_are_unique() {
    let twice = Graph::build(|g| {
        g.start(ethernet::ETHERNET)
            .label("ip")
            .then(ipv4::IPV4)
            .label("ip");
    });
    let built = one(
        Mola::new(registry()),
        Tap::new(()).graph(|g| g.include(twice)),
    );
    assert_eq!(built.err(), Some(BuildError::SameLabel("ip")));
}

/// The inner flow of a packet, through any router and tunnel.
fn inner_alone(packet: &PacketEvent<'_>) -> FlowKey {
    let key = packet.key_at("inner").unwrap();
    key.without_label("link").without_label("outer")
}

/// A tap that notes the inner key of each packet that it gets, and then lets `act` do
/// something with the packet, given how many it got before. The outer MACs add to keys.
fn acting(act: fn(usize, &PacketEvent<'_>)) -> Tap<Vec<FlowKey>> {
    Tap::new(Vec::new())
        .graph(|g| g.include(linked(|g| g.adds_connection(true))))
        .on(PACKET, move |seen: &mut Vec<FlowKey>, packet| {
            seen.push(packet.key_at("inner").unwrap());
            act(seen.len() - 1, packet);
        })
}

#[test]
fn taps_drop_flows_by_shorter_keys() {
    let packets = [
        in_tunnel(false, 7, 1),
        in_tunnel(false, 7, 9),
        in_tunnel(true, 7, 9),
        in_tunnel(false, 8, 1),
    ];
    // Through any router, both ways; but not in another VNI.
    let (builder, both) = pair(registry(), ()).tap(acting(|at, packet| {
        if at == 0 {
            assert!(packet.drop(inner_alone(packet)));
        }
    }));
    // This way alone.
    let (builder, one) = builder.tap(acting(|at, packet| {
        if at == 0 {
            assert!(packet.drop(inner_alone(packet).one_way()));
        }
    }));
    // The same, leaving out both Ethernet layers by protocol: the innermost first.
    let (builder, by_protocol) = builder.tap(acting(|at, packet| {
        if at == 0 {
            let key = packet.key_at("inner").unwrap();
            let key = key.without_protocol(ethernet::ETHERNET);
            let key = key
                .without_protocol(ethernet::ETHERNET)
                .without_label("outer");
            assert!(packet.drop(key));
        }
    }));
    // Not if the filter has no such label.
    let (builder, typo) = builder.tap(acting(|at, packet| {
        let key = packet.key_at("inner").unwrap();
        assert!(!packet.drop(key.without_label("outter")), "{at}");
    }));
    let mut mola = builder.build().unwrap();
    run(&mut mola, &packets);
    assert_eq!(mola.state_of(both).len(), 2);
    assert_eq!(mola.state_of(one).len(), 3);
    assert_eq!(mola.state_of(by_protocol).len(), 2);
    assert_eq!(mola.state_of(typo).len(), 4);
    let stats = mola.connection_stats();
    assert_eq!((stats.drop_rules, stats.dropped), (3, 2 + 1 + 2));
}

#[test]
fn every_label_with_rules_is_looked_at() {
    // The inner flow, then the outer one through another router: the inner rule still
    // drops the first flow again, though the outer one has rules too.
    let packets = [
        in_tunnel(false, 7, 1),
        in_tunnel(false, 7, 9),
        in_tunnel(false, 7, 1),
    ];
    let (builder, tap) = pair(registry(), ()).tap(acting(|at, packet| match at {
        0 => assert!(packet.drop_at("inner")),
        _ => assert!(packet.drop_at("outer")),
    }));
    let mut mola = builder.build().unwrap();
    run(&mut mola, &packets);
    assert_eq!(mola.state_of(tap).len(), 2);
}

/// A tap that notes the inner key of each packet, and drops at `label` the first flow
/// that it sees.
fn dropping(label: &'static str) -> Tap<Vec<FlowKey>> {
    let graph = tunnel_graph(|g| g.start(ethernet::ETHERNET).id());
    Tap::new(Vec::new()).graph(|g| g.include(graph)).on(
        PACKET,
        move |seen: &mut Vec<FlowKey>, packet| {
            seen.push(packet.key_at("inner").unwrap());
            assert!(!packet.drop_at("nowhere"));
            if seen.len() == 1 {
                assert!(packet.drop_at(label));
            }
        },
    )
}

#[test]
fn taps_drop_flows_at_a_label() {
    let packets = [
        in_tunnel(false, 7, 1),
        in_tunnel(true, 7, 1),
        in_tunnel(false, 8, 1),
        in_tunnel(false, 7, 1),
    ];
    let (builder, inner) = pair(registry(), ()).tap(dropping("inner"));
    let (builder, outer) = builder.tap(dropping("outer"));
    let counting = Tap::new(0).graph(|g| g.include(path(IP, [])));
    let (builder, all) = builder.tap(counting.on(PACKET, |count: &mut usize, _| *count += 1));
    let mut mola = builder.build().unwrap();
    run(&mut mola, &packets);
    // The first flow both ways, but not the one in another VNI.
    let inner = mola.state_of(inner);
    assert_eq!(inner.len(), 2);
    assert_ne!(inner[0], inner[1]);
    // The outer flow is the same for both VNIs.
    assert_eq!(mola.state_of(outer).len(), 1);
    assert_eq!(*mola.state_of(all), 4, "other taps still get everything");
    let stats = mola.connection_stats();
    assert_eq!((stats.drop_rules, stats.dropped), (2, 2 + 3));
}
