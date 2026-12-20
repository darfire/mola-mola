//! The application's interface: a filter and callbacks on events.

use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};

use mola_core::*;
use mola_protocols::{arp, ethernet, ip, ipv4, registry, tcp, udp, vlan, vxlan};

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

fn run<S>(mola: &mut Mola<S>, datas: &[Vec<u8>]) {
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

/// The numbers of the packets that pass a filter.
fn passing(filter: Filter, datas: &[Vec<u8>]) -> Vec<u64> {
    let mut mola = Mola::new(registry())
        .filter(filter)
        .on(PACKET, |seen: &mut Vec<u64>, event| {
            seen.push(event.packet.number);
        })
        .build(Vec::new())
        .unwrap();
    run(&mut mola, datas);
    mola.finish()
}

#[test]
fn callbacks_share_the_state_and_run_in_order() {
    let mut mola = Mola::new(registry())
        .on(PACKET, |log: &mut Vec<String>, event| {
            log.push(format!("packet {}", event.packet.number));
        })
        .on(arp::LAYER, |log, layer| {
            log.push(format!("arp {}", layer.value(arp::OPERATION).unwrap()));
        })
        .on(arp::LAYER, |log, _| log.push("again".into()))
        .build(vec!["start".to_string()])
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
    let mut mola = Mola::new(registry())
        .on(PACKET, |seen: &mut Vec<String>, event| {
            let names: Vec<_> = event.layers().map(|l| l.protocol.name()).collect();
            seen.push(names.join(" "));
            // Asking again starts over, and stopping early is fine.
            assert_eq!(event.layers().next().unwrap().offset, 0);
            let port = event.layers().find_map(|l| {
                let value = l.value(tcp::DST_PORT)?;
                Some(value.into_owned())
            });
            seen.push(format!("{port:?}"));
        })
        .build(Vec::new())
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
    let pass = |filter| passing(filter, &datas);
    assert_eq!(pass(tcp::port(443)), [2, 3]);
    let to_server = Filter::Field(tcp::DST_PORT, 443u16.into());
    assert_eq!(pass(to_server), [3]);
    assert_eq!(pass(tcp::port(443).or(udp::port(55))), [2, 3, 6]);
    assert_eq!(pass(vlan::id(12).and(udp::port(55))), [6]);
    assert_eq!(pass(vlan::id(13).and(udp::port(55))), [0u64; 0]);
    // A packet without ports is not on port 443 either.
    assert_eq!(pass(tcp::port(443).not()), [1, 4, 5, 6]);
    let address = ip::address(IpAddr::from(A));
    assert_eq!(pass(address.clone().and(tcp::port(443).not())), [4, 5, 6]);
    assert_eq!(pass(address.not()), [1]);
}

#[test]
fn filters_look_into_tunnels() {
    let inner = over_ip(6, &tcp(50000, 443, 0, 0x10, b""));
    let mut tunneled = vec![8, 0, 0, 0, 0, 0, 7, 0];
    tunneled.extend(&inner);
    let datas = [over_ip(17, &udp(9999, 4789, &tunneled)), inner];
    assert_eq!(passing(tcp::port(443), &datas), [1, 2]);
    assert_eq!(passing(tcp::port(443).not(), &datas), [0u64; 0]);
    // Layers found before the filter was decided are still reported, in order.
    let mut mola = Mola::new(registry())
        .filter(tcp::port(443))
        .on(udp::LAYER, |log: &mut Vec<&str>, _| log.push("udp"))
        .on(ethernet::LAYER, |log, _| log.push("ethernet"))
        .on(vxlan::LAYER, |log, _| log.push("vxlan"))
        .on(tcp::LAYER, |log, _| log.push("tcp"))
        .build(Vec::new())
        .unwrap();
    run(&mut mola, &datas[..1]);
    assert_eq!(
        mola.finish(),
        ["ethernet", "udp", "vxlan", "ethernet", "tcp"]
    );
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
    assert_eq!(passing(udp::port(55), &datas), [3]);
    assert_eq!(passing(udp::port(55).not(), &datas), [6]);
    // Addresses are in every fragment.
    let address = ip::address(IpAddr::from(A));
    assert_eq!(passing(address, &datas), [1, 2, 3, 4, 5, 6]);
    let mut mola = Mola::new(registry())
        .filter(udp::port(55))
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
            let count = event.layers().count();
            log.push(format!("{} packet {count}", event.packet.number));
        })
        .build(Vec::new())
        .unwrap();
    run(&mut mola, &datas);
    assert_eq!(mola.fragment_stats().completed, 2);
    assert_eq!(mola.finish(), ["3 ip", "3 udp 48 3", "3 packet 3"]);
}

#[test]
fn packets_alone_are_not_put_together_unless_asked() {
    let count = |log: &mut Vec<usize>, event: &mut PacketEvent<'_>| {
        log.push(event.layers().count());
    };
    let mut alone = Mola::new(registry())
        .on(PACKET, count)
        .build(Vec::new())
        .unwrap();
    run(&mut alone, &fragmented());
    assert_eq!(alone.fragment_stats().completed, 0);
    // The first fragment shows its UDP header.
    assert_eq!(alone.finish(), [3, 2, 2, 3, 2, 2]);
    let mut whole = Mola::new(registry())
        .on(PACKET, count)
        .defragment()
        .build(Vec::new())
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
    assert_eq!(passing(udp::port(4789), &datas), [1]);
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
    let parsed = |builder: Builder<usize>| {
        let before = PARSED.load(Ordering::Relaxed);
        let mut mola = builder.build(0).unwrap();
        run(&mut mola, &datas);
        let seen = mola.finish();
        (PARSED.load(Ordering::Relaxed) - before, seen)
    };
    let count = |seen: &mut usize, _: &mut Notice<'_, Layer<'_>>| *seen += 1;
    let mola = || Mola::new(with_counted());
    assert_eq!(parsed(mola()), (0, 0), "nothing registered");
    let packets = |seen: &mut usize, _: &mut PacketEvent<'_>| *seen += 1;
    assert_eq!(parsed(mola().on(PACKET, packets)), (0, 2));
    assert_eq!(parsed(mola().on(arp::LAYER, count)), (0, 1));
    assert_eq!(parsed(mola().on(ipv4::LAYER, count)), (0, 1));
    assert_eq!(parsed(mola().on(CONNECTION_START, |_, _| {})), (0, 0));
    let filtered = mola().filter(tcp::port(1)).on(PACKET, packets);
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
    let mut layers = Mola::new(registry())
        .on(tcp::LAYER, |_, _| {})
        .build(())
        .unwrap();
    run(&mut layers, &datas);
    assert_eq!(layers.connection_stats(), ConnectionStats::default());

    let mut connections = Mola::new(registry())
        .on(CONNECTION_START, |log: &mut Vec<String>, start| {
            let (from, port) = (start.key(ipv4::SRC), start.key(tcp::DST_PORT));
            let show = |v: Option<Value<'_>>| v.map_or("-".into(), |v| v.to_string());
            let protocol = start.connection.protocol;
            log.push(format!("{protocol} {} {}", show(from), show(port)));
        })
        .on(CONNECTION_END, |log, end| {
            log.push(format!("{} {:?}", end.reason, end.packets));
        })
        .build(Vec::new())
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

    let mut streams = Mola::new(registry())
        .on(tcp::STREAM_DATA, |bytes: &mut Vec<u8>, data| {
            bytes.extend(&*data.bytes);
        })
        .build(Vec::new())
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
    let mut mola = Mola::new(registry())
        .filter(tcp::port(443))
        .on(tcp::STREAM_DATA, |bytes: &mut Vec<u8>, data| {
            bytes.extend(&*data.bytes);
        })
        .build(Vec::new())
        .unwrap();
    run(&mut mola, &datas);
    assert_eq!(mola.connection_stats().started, 1);
    assert_eq!(mola.finish(), b"yes");
}

#[test]
fn leftovers_are_reported() {
    let mut mola = Mola::new(registry())
        .on(UNDISSECTED, |log: &mut Vec<String>, rest| {
            log.push(format!("{} {}", rest.reason, rest.len));
        })
        .on(DISCARDED, |log, discard| {
            log.push(discard.reason.to_string());
        })
        .build(Vec::new())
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
    let error = |builder: Builder<()>| builder.build(()).err();
    let mola = || Mola::new(registry());
    assert_eq!(error(mola()), None);
    assert_eq!(
        error(mola().on(OnLayer::new(OTHER), |_, _| {})),
        Some(BuildError::UnknownProtocol(OTHER))
    );
    assert_eq!(
        error(mola().filter(Filter::Field(FIELD, 1u8.into()))),
        Some(BuildError::UnknownField(FIELD))
    );
    let window = Filter::Field(tcp::WINDOW, 1u8.into());
    assert_eq!(
        error(mola().filter(window.not())),
        Some(BuildError::NotAKey(tcp::WINDOW))
    );
}
