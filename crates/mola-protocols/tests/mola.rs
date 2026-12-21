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
fn passing(stacks: impl IntoIterator<Item = Stack>, datas: &[Vec<u8>]) -> Vec<u64> {
    let mut mola = Mola::new(registry())
        .filter(stacks)
        .on(PACKET, |seen: &mut Ctx<Vec<u64>>, event| {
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
        .on(PACKET, |log: &mut Ctx<Vec<String>>, event| {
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
        .on(PACKET, |seen: &mut Ctx<Vec<String>>, event| {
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
    let pass = |stacks: &[Stack]| passing(stacks.to_vec(), &datas);
    let eth = || Stack::new().layer(ethernet::ETHERNET);
    let tcp = || eth().layer(ipv4::IPV4).layer(tcp::TCP);
    let udp = || eth().maybe(vlan::VLAN).layer(ipv4::IPV4).layer(udp::UDP);
    assert_eq!(pass(&[tcp().test(tcp::port(443))]), [2, 3]);
    assert_eq!(pass(&[tcp().with(tcp::DST_PORT, 443u16)]), [3]);
    let either = [tcp().test(tcp::port(443)), udp().test(udp::port(55))];
    assert_eq!(pass(&either), [2, 3, 6]);
    let tagged = |id| eth().layer(vlan::VLAN).test(vlan::id(id)).layer(ipv4::IPV4);
    assert_eq!(pass(&[tagged(12).layer(udp::UDP).test(udp::port(55))]), [6]);
    assert_eq!(pass(&[tagged(13)]), [0u64; 0]);
    // Everything but port 443: what each stack allows.
    let not_443 = tcp()
        .without(tcp::SRC_PORT, 443u16)
        .without(tcp::DST_PORT, 443u16);
    assert_eq!(
        pass(&[eth().layer(arp::ARP), not_443.clone(), udp()]),
        [1, 4, 5, 6]
    );
    let address = ip::address(IpAddr::from(A));
    let from_a = eth().maybe(vlan::VLAN).layer(ipv4::IPV4).test(address);
    assert_eq!(pass(&[from_a]), [2, 3, 4, 5, 6]);
    assert_eq!(pass(&[]), [0u64; 0], "no stack, no packet");
}

#[test]
fn filters_tell_tunnels_apart() {
    let inner = over_ip(6, &tcp(50000, 443, 0, 0x10, b""));
    let mut tunneled = vec![8, 0, 0, 0, 0, 0, 7, 0];
    tunneled.extend(&inner);
    let datas = [over_ip(17, &udp(9999, 4789, &tunneled)), inner];
    let ip = || Stack::new().layer(ethernet::ETHERNET).layer(ipv4::IPV4);
    let outer = ip().layer(tcp::TCP).test(tcp::port(443));
    let vxlan = ip()
        .layer(udp::UDP)
        .with(udp::DST_PORT, 4789u16)
        .layer(vxlan::VXLAN);
    let tunneled = vxlan
        .layer(ethernet::ETHERNET)
        .layer(ipv4::IPV4)
        .layer(tcp::TCP);
    let tunneled = tunneled.test(tcp::port(443));
    assert_eq!(passing([outer.clone()], &datas), [2]);
    assert_eq!(passing([tunneled.clone()], &datas), [1]);
    assert_eq!(passing([outer, tunneled.clone()], &datas), [1, 2]);
    // Layers found before the filter was decided are still reported, in order.
    let mut mola = Mola::new(registry())
        .filter([tunneled])
        .on(udp::LAYER, |log: &mut Ctx<Vec<&str>>, _| log.push("udp"))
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
    let ip = || Stack::new().layer(ethernet::ETHERNET).layer(ipv4::IPV4);
    let udp = || ip().layer(udp::UDP);
    assert_eq!(passing([udp().test(udp::port(55))], &datas), [3]);
    assert_eq!(passing([udp().without(udp::DST_PORT, 55u16)], &datas), [6]);
    // Addresses are in every fragment.
    let address = ip::address(IpAddr::from(A));
    assert_eq!(passing([ip().test(address)], &datas), [1, 2, 3, 4, 5, 6]);
    let mut mola = Mola::new(registry())
        .filter([udp().test(udp::port(55))])
        .on(ipv4::LAYER, |log: &mut Ctx<Vec<String>>, layer| {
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
    let count = |log: &mut Ctx<Vec<usize>>, event: &mut PacketEvent<'_>| {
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
    let outer = Stack::new()
        .layer(ethernet::ETHERNET)
        .layer(ipv4::IPV4)
        .layer(udp::UDP);
    assert_eq!(passing([outer.test(udp::port(4789))], &datas), [1]);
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
    let count = |seen: &mut Ctx<usize>, _: &mut Notice<'_, Layer<'_>>| **seen += 1;
    let mola = || Mola::new(with_counted());
    assert_eq!(parsed(mola()), (0, 0), "nothing registered");
    let packets = |seen: &mut Ctx<usize>, _: &mut PacketEvent<'_>| **seen += 1;
    assert_eq!(parsed(mola().on(PACKET, packets)), (0, 2));
    assert_eq!(parsed(mola().on(arp::LAYER, count)), (0, 1));
    assert_eq!(parsed(mola().on(ipv4::LAYER, count)), (0, 1));
    assert_eq!(parsed(mola().on(CONNECTION_START, |_, _| {})), (0, 0));
    let tcp = Stack::new()
        .layer(ethernet::ETHERNET)
        .layer(ipv4::IPV4)
        .layer(tcp::TCP);
    let filtered = mola().filter([tcp.test(tcp::port(1))]).on(PACKET, packets);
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
        .on(CONNECTION_START, |log: &mut Ctx<Vec<String>>, start| {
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
        .on(tcp::STREAM_DATA, |bytes: &mut Ctx<Vec<u8>>, data| {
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
    let tcp = Stack::new()
        .layer(ethernet::ETHERNET)
        .layer(ipv4::IPV4)
        .layer(tcp::TCP);
    let mut mola = Mola::new(registry())
        .filter([tcp.test(tcp::port(443))])
        .on(tcp::STREAM_DATA, |bytes: &mut Ctx<Vec<u8>>, data| {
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
        .on(UNDISSECTED, |log: &mut Ctx<Vec<String>>, rest| {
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
    let filter = |stack: Stack| mola().filter([stack]);
    let other = Stack::new().layer(OTHER).with(FIELD, 1u8);
    assert_eq!(
        error(filter(other)),
        Some(BuildError::UnknownProtocol(OTHER))
    );
    let tcp = || {
        Stack::new()
            .layer(ethernet::ETHERNET)
            .layer(ipv4::IPV4)
            .layer(tcp::TCP)
    };
    assert_eq!(error(filter(tcp().with(tcp::WINDOW, 1u8))), None);
    let mss = filter(tcp().with(tcp::MSS, 1u8));
    assert_eq!(error(mss), Some(BuildError::Untestable(tcp::MSS)));
    let wrong = filter(tcp().with(udp::DST_PORT, 1u8));
    assert_eq!(error(wrong), Some(BuildError::NotOfStep(udp::DST_PORT)));
}

#[test]
fn contexts_have_their_own_state_and_run_in_order() {
    let datas = [arp_request(), over_ip(6, &tcp(5, 80, 0, 0x10, b"hi"))];
    let log = |name: &'static str| {
        move |log: &mut Ctx<Vec<String>>, event: &mut PacketEvent<'_>| {
            log.push(format!("{name} {}", event.packet.number));
        }
    };
    let ports = Context::new(Vec::new()).on(tcp::LAYER, |ports: &mut Ctx<Vec<u16>>, layer| {
        if let Some(Value::Unsigned(port)) = layer.value(tcp::DST_PORT) {
            ports.push(port as u16);
        }
    });
    let (builder, packets) = Mola::new(registry())
        .on(PACKET, log("main"))
        .context(Context::new(Vec::new()).on(PACKET, log("context")));
    let (builder, ports) = builder.on(PACKET, log("main again")).context(ports);
    let mut mola = builder.build(Vec::new()).unwrap();
    run(&mut mola, &datas);
    assert_eq!(mola.state_of(ports), &[80]);
    mola.state_of_mut(packets).push("changed".into());
    assert_eq!(
        mola.state_of(packets),
        &["context 1", "context 2", "changed"]
    );
    // Taking a state ends its context.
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
    let (builder, count) = Mola::new(registry()).context(Context::new(0u8));
    let mut mola = builder.build(()).unwrap();
    mola.take(count);
    mola.state_of(count);
}

#[test]
#[should_panic(expected = "another engine")]
fn handles_are_of_one_engine() {
    let (builder, _) = Mola::new(registry()).context(Context::new(0u8));
    let (_, other) = Mola::<()>::new(registry()).context(Context::new(String::new()));
    let mola = builder.build(()).unwrap();
    mola.state_of(other);
}

#[test]
fn contexts_are_limited() {
    let with = |count: usize| {
        let mut builder = Mola::new(registry());
        for _ in 0..count {
            builder = builder.context(Context::new(())).0;
        }
        builder.build(()).err()
    };
    assert_eq!(
        with(MAX_CONTEXTS - 1),
        None,
        "the application's own state counts"
    );
    assert_eq!(with(MAX_CONTEXTS), Some(BuildError::TooManyContexts));
}

#[test]
fn each_worker_has_a_copy_of_each_context() {
    use std::sync::Arc;
    let datas: Vec<_> = (0..40)
        .map(|i| over_ip(6, &tcp(1000 + i, 80, 0, 0x10, b"")))
        .collect();
    let seen = Arc::new(AtomicUsize::new(0));
    let context = Context::new((0usize, Arc::clone(&seen))).on(PACKET, |ctx, _| {
        let (own, all) = ctx.state_mut();
        *own += 1;
        all.fetch_add(1, Ordering::Relaxed);
    });
    let (builder, _) = Mola::new(registry()).context(context);
    let packets = datas.iter().enumerate().map(|(i, data)| Packet {
        number: i as u64 + 1,
        timestamp: Some(Timestamp::from_nanos(i as i64)),
        link_type: LinkType::ETHERNET,
        interface: 0,
        original_len: data.len() as u32,
        checksums: Checksums::Unknown,
        data,
    });
    let parallel = builder.parallel(3, mola_protocols::flow_keys()).unwrap();
    parallel.run(packets, |_| ()).unwrap();
    assert_eq!(seen.load(Ordering::Relaxed), 40);
}

/// A context that notes the numbers of the packets it sees.
fn numbers(filter: Option<Vec<Stack>>) -> Context<Vec<u64>> {
    let context = Context::new(Vec::new()).on(PACKET, |seen: &mut Ctx<Vec<u64>>, event| {
        seen.push(event.packet.number);
    });
    match filter {
        Some(stacks) => context.filter(stacks),
        None => context,
    }
}

#[test]
fn each_context_has_its_own_filter() {
    let datas = [
        over_ip(6, &tcp(50000, 443, 0, 0x10, b"a")),
        over_ip(6, &tcp(50000, 80, 0, 0x10, b"b")),
        over_ip(17, &udp(50000, 53, b"")),
        arp_request(),
    ];
    let ip = || Stack::new().layer(ethernet::ETHERNET).layer(ipv4::IPV4);
    let https = ip().layer(tcp::TCP).test(tcp::port(443));
    let dns = ip().layer(udp::UDP).test(udp::port(53));
    let streams = Context::new(Vec::new())
        .filter([https.clone()])
        .on(tcp::STREAM_DATA, |bytes: &mut Ctx<Vec<u8>>, data| {
            bytes.extend(&*data.bytes)
        });
    // The application's own filter, without callbacks, keeps nothing from the others.
    let (builder, web) = Mola::new(registry())
        .filter([dns.clone()])
        .context(numbers(Some(vec![https])));
    let (builder, names) = builder.context(numbers(Some(vec![dns])));
    let (builder, all) = builder.context(numbers(None));
    let (builder, streams) = builder.context(streams);
    let mut mola = builder.build(()).unwrap();
    run(&mut mola, &datas);
    assert_eq!(mola.state_of(web), &[1]);
    assert_eq!(mola.state_of(names), &[3]);
    assert_eq!(mola.state_of(all), &[1, 2, 3, 4]);
    assert_eq!(mola.state_of(streams), b"a");
    // Port 80 joins a connection too: the context without a filter took it.
    assert_eq!(mola.connection_stats().started, 2);
}

#[test]
fn a_context_waits_for_the_whole_payload_alone() {
    let datas = fragmented();
    let udp = Stack::new()
        .layer(ethernet::ETHERNET)
        .layer(ipv4::IPV4)
        .layer(udp::UDP);
    let (builder, port) =
        Mola::new(registry()).context(numbers(Some(vec![udp.test(udp::port(55))])));
    let (builder, all) = builder.context(numbers(None));
    let mut mola = builder.build(()).unwrap();
    run(&mut mola, &datas);
    assert_eq!(mola.state_of(port), &[3]);
    assert_eq!(mola.state_of(all), &[1, 2, 3, 4, 5, 6]);
}

#[test]
fn filtered_contexts_follow_only_their_connections() {
    let datas = [
        over_ip(6, &tcp(50000, 80, 0, 0x10, b"no")),
        over_ip(6, &tcp(50000, 443, 0, 0x10, b"yes")),
    ];
    let tcp = || {
        Stack::new()
            .layer(ethernet::ETHERNET)
            .layer(ipv4::IPV4)
            .layer(tcp::TCP)
    };
    let starts = |port: u16| {
        Context::new(0usize)
            .filter([tcp().test(tcp::port(port))])
            .on(CONNECTION_START, |count: &mut Ctx<usize>, _| **count += 1)
    };
    let (builder, web) = Mola::new(registry()).context(starts(443));
    let (builder, ssh) = builder.context(starts(22));
    let mut mola = builder.build(()).unwrap();
    run(&mut mola, &datas);
    assert_eq!((*mola.state_of(web), *mola.state_of(ssh)), (1, 0));
    assert_eq!(
        mola.connection_stats().started,
        1,
        "port 80 passed no filter"
    );
}

#[test]
fn filters_of_contexts_are_checked() {
    let tcp = Stack::new()
        .layer(ethernet::ETHERNET)
        .layer(ipv4::IPV4)
        .layer(tcp::TCP);
    let wrong = Context::new(()).filter([tcp.with(udp::DST_PORT, 1u16)]);
    let refused = Mola::new(registry()).context(wrong).0.build(()).err();
    assert_eq!(refused, Some(BuildError::NotOfStep(udp::DST_PORT)));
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

/// What a context saw: stream data, and how it ended. Skips after `skip_after`
/// bytes, if given.
#[derive(Clone, Default, Debug, PartialEq)]
struct Seen {
    bytes: Vec<u8>,
    ends: usize,
    packets: usize,
}

fn watcher(skip_after: Option<usize>) -> Context<Seen> {
    Context::new(Seen::default())
        .on(tcp::STREAM_DATA, move |seen: &mut Ctx<Seen>, data| {
            seen.bytes.extend(&*data.bytes);
            if skip_after.is_some_and(|after| seen.bytes.len() >= after) {
                if let Some(connection) = data.connection() {
                    seen.skip_connection(connection);
                }
            }
        })
        .on(CONNECTION_END, |seen, _| seen.ends += 1)
        .on(PACKET, |seen, _| seen.packets += 1)
}

#[test]
fn a_skip_is_for_its_own_context() {
    // The application's own callbacks skip; a context keeps the stream.
    let (builder, all) = Mola::new(registry())
        .on(tcp::STREAM_DATA, |bytes: &mut Ctx<Vec<u8>>, data| {
            bytes.extend(&*data.bytes);
            if let Some(connection) = data.connection() {
                bytes.skip_connection(connection);
            }
        })
        .context(watcher(None));
    let (builder, early) = builder.context(watcher(Some(2)));
    let mut mola = builder.build(Vec::new()).unwrap();
    run(&mut mola, &three_pieces());
    assert_eq!(
        mola.connection_stats().skipped,
        0,
        "one context still wants it"
    );
    let all = mola.take(all);
    assert_eq!((&all.bytes[..], all.packets), (&b"abcdef"[..], 4));
    let early = mola.take(early);
    // Packets still count, since those are about packets.
    assert_eq!((&early.bytes[..], early.packets), (&b"ab"[..], 4));
    assert_eq!(mola.finish(), b"ab");
}

#[test]
fn a_connection_is_skipped_once_all_are_done() {
    let (builder, first) = Mola::new(registry()).context(watcher(Some(2)));
    let (builder, second) = builder.context(watcher(Some(4)));
    let mut mola = builder.build(()).unwrap();
    run(&mut mola, &three_pieces());
    assert_eq!(mola.connection_stats().skipped, 1);
    assert_eq!(mola.state_of(first).bytes, b"ab");
    assert_eq!(mola.state_of(second).bytes, b"abcd");
}

#[test]
fn ends_reach_the_contexts_that_saw_the_connection() {
    let udp = Stack::new()
        .layer(ethernet::ETHERNET)
        .layer(ipv4::IPV4)
        .layer(udp::UDP);
    let (builder, skipping) = Mola::new(registry()).context(watcher(Some(2)));
    let (builder, elsewhere) = builder.context(watcher(None).filter([udp]));
    let (builder, all) = builder.context(watcher(None));
    let mut mola = builder.build(()).unwrap();
    run(&mut mola, &three_pieces());
    // Time passes, without packets: the connection times out.
    mola.tick(Timestamp::from_nanos(1 << 60));
    assert_eq!(mola.connection_stats().timed_out, 1);
    let ends = |seen: &Seen| (seen.ends, seen.bytes.len());
    assert_eq!(ends(mola.state_of(skipping)), (1, 2));
    assert_eq!(ends(mola.state_of(elsewhere)), (0, 0));
    assert_eq!(ends(mola.state_of(all)), (1, 6));
}
