//! Analysis on several threads gives the same events as on one.

mod common;
use common::one;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::{Event, EventKind, Workers, connection_events, keep_layers, pair, stream_events};
use mola_core::*;
use mola_protocols::{arp, ethernet, icmp, ipv4, ipv6, loopback, sll, tcp, udp, vlan, vxlan};

/// An Ethernet frame with an IPv4 packet.
fn frame(src: [u8; 4], dst: [u8; 4], protocol: u8, id: u16, flags: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![2, 0, 0, 0, 0, dst[3], 2, 0, 0, 0, 0, src[3], 0x08, 0x00];
    frame.extend([0x45, 0]);
    frame.extend((20 + payload.len() as u16).to_be_bytes());
    frame.extend(id.to_be_bytes());
    frame.extend(flags.to_be_bytes());
    frame.extend([64, protocol, 0, 0]);
    frame.extend(src);
    frame.extend(dst);
    frame.extend(payload);
    frame
}

fn ports(src: u16, dst: u16, rest: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend(src.to_be_bytes());
    data.extend(dst.to_be_bytes());
    data.extend(rest);
    data
}

fn tcp_segment(src: u16, dst: u16) -> Vec<u8> {
    let mut rest = vec![0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x10, 0x20, 0, 0, 0, 0, 0];
    rest.extend(b"data");
    ports(src, dst, &rest)
}

fn udp_datagram(src: u16, dst: u16, len: usize) -> Vec<u8> {
    let mut rest = Vec::new();
    rest.extend(((8 + len) as u16).to_be_bytes());
    rest.extend([0, 0]);
    rest.extend((0..len).map(|n| n as u8));
    ports(src, dst, &rest)
}

/// Many conversations in both directions, ARP, ICMP, and fragmented
/// datagrams, some of them with later pieces first.
fn traffic() -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    for round in 0..20u16 {
        for host in 1..30u8 {
            let (a, b) = ([10, 0, 0, host], [10, 0, 1, host]);
            let port = 40000 + u16::from(host);
            frames.push(frame(a, b, 6, round, 0x4000, &tcp_segment(port, 443)));
            frames.push(frame(b, a, 6, round, 0x4000, &tcp_segment(443, port)));
            frames.push(frame(a, b, 17, round, 0, &udp_datagram(port, 53, 12)));
            if host % 5 == 0 {
                let id = 1000 + round * 100 + u16::from(host);
                let datagram = udp_datagram(port, 2049, 40);
                let first = frame(a, b, 17, id, 0x2000, &datagram[..24]);
                let last = frame(a, b, 17, id, 3, &datagram[24..]);
                if round % 2 == 0 {
                    frames.extend([first, last]);
                } else {
                    frames.extend([last, first]);
                }
            }
        }
        let mut arp = vec![0xff; 6];
        arp.extend([2, 0, 0, 0, 0, 1, 0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 1]);
        arp.extend([2, 0, 0, 0, 0, 1, 10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 10, 0, 0, 9]);
        frames.push(arp);
        frames.push(frame(
            [10, 0, 0, 1],
            [10, 0, 0, 9],
            1,
            round,
            0,
            &[8, 0, 0, 0, 0, 1, 0, 1],
        ));
    }
    frames
}

fn packets(frames: &[Vec<u8>]) -> Vec<Packet<'_>> {
    frames
        .iter()
        .enumerate()
        .map(|(i, data)| Packet {
            number: i as u64 + 1,
            timestamp: Some(Timestamp::from_nanos(i as i64 * 1_000_000)),
            link_type: LinkType::ETHERNET,
            interface: 0,
            original_len: data.len() as u32,
            checksums: Checksums::Unknown,
            data,
        })
        .collect()
}

/// Workers that keep every event.
fn parallel(workers: usize) -> Workers<Vec<Event>> {
    by(workers, common::distribution_keys()).unwrap()
}

/// The same, with other keys.
fn by(
    workers: usize,
    keys: impl IntoIterator<Item = DistributionKey>,
) -> Result<Workers<Vec<Event>>, BuildError> {
    keep_layers(mola_protocols::registry())
        .graph(everything)
        .parallel(workers, keys)
}

/// Every link type and shape of the traffic here, keeping what connections and
/// streams do.
fn everything(g: &GraphBuilder<Vec<Event>>) {
    connection_events(g);
    let links = [
        g.start(ethernet::Ethernet).id(),
        g.start(sll::Sll).id(),
        g.start(sll::v2::Sll2).id(),
    ];
    let tags = g.join(links).maybe(vlan::Vlan).maybe(vlan::Vlan);
    tags.branch().maybe(arp::Arp);
    let v4 = tags.branch().then(ipv4::Ipv4);
    transport(v4.untyped(), true);
    transport(tags.branch().then(ipv6::Ipv6).untyped(), false);
    let loopback = g.start(loopback::Loopback);
    transport(loopback.branch().then(ipv4::Ipv4).untyped(), false);
    transport(loopback.branch().then(ipv6::Ipv6).untyped(), false);
    transport(g.start(ipv4::Ipv4).untyped(), false);
    transport(g.start(ipv6::Ipv6).untyped(), false);
}

/// TCP, UDP and ICMP after `ip`, and VXLAN after UDP when `tunnels`.
fn transport(ip: Node<'_, Vec<Event>>, tunnels: bool) {
    stream_events(ip.branch().maybe(tcp::Tcp));
    let udp = ip.branch().maybe(udp::Udp);
    ip.branch().maybe(icmp::Icmp);
    if tunnels {
        let inner = udp
            .maybe(vxlan::Vxlan)
            .then(ethernet::Ethernet)
            .then(ipv4::Ipv4);
        transport(inner.untyped(), false);
    }
}

/// Each worker's events.
fn events(parallel: Workers<Vec<Event>>, packets: &[Packet<'_>]) -> Vec<Vec<Event>> {
    parallel
        .run(&mut MemoryCapture::new(packets.iter().copied()))
        .unwrap()
        .states
}

/// Every worker's events, in packet order, comparable between runs: workers
/// number connections differently, so they are numbered again in order of
/// first appearance; and each worker reports its unfinished connections at
/// its own end, so those come last, in that order.
fn merged(events: Vec<Vec<Event>>) -> Vec<Event> {
    let mut all: Vec<_> = events.into_iter().flatten().collect();
    let unfinished = |event: &Event| matches!(&event.kind, EventKind::ConnectionEnded(end) if end.reason == EndReason::Unfinished);
    let (mut ends, mut all): (Vec<_>, Vec<_>) = all.drain(..).partition(unfinished);
    // A packet's events all come from one worker, in order.
    all.sort_by_key(|event| event.packet);
    let mut numbers: HashMap<ConnectionId, ConnectionId> = HashMap::new();
    let mut renumber = |id: &mut ConnectionId| {
        let next = ConnectionId(numbers.len() as u64);
        *id = *numbers.entry(*id).or_insert(next);
    };
    for event in &mut all {
        match &mut event.kind {
            EventKind::Connection(info) => renumber(&mut info.id),
            EventKind::ConnectionEnded(end) => renumber(&mut end.id),
            EventKind::StreamData(data) => renumber(&mut data.connection),
            EventKind::StreamGap(gap) => renumber(&mut gap.connection),
            EventKind::StreamEnd(end) => renumber(&mut end.connection),
            _ => {}
        }
    }
    for event in &mut ends {
        if let EventKind::ConnectionEnded(end) = &mut event.kind {
            renumber(&mut end.id);
            event.packet = 0;
        }
    }
    ends.sort_by_key(|event| match &event.kind {
        EventKind::ConnectionEnded(end) => end.id,
        _ => ConnectionId(0),
    });
    all.extend(ends);
    all
}

#[test]
fn several_workers_give_the_same_events_as_one() {
    let frames = traffic();
    let packets = packets(&frames);
    let one = merged(events(parallel(1), &packets));
    assert!(
        one.iter()
            .any(|e| matches!(e.origin, Origin::Reassembled(_)))
    );
    assert!(
        !one.iter()
            .any(|e| matches!(e.kind, EventKind::Discarded(_)))
    );
    for workers in [2, 4] {
        assert_eq!(
            merged(events(parallel(workers), &packets)),
            one,
            "{workers} workers"
        );
    }
}

/// The conversation of a layer, the same in both directions.
fn conversation(ip: &Layer<'_>, transport: &Layer<'_>, src: FieldId, dst: FieldId) -> String {
    let value = |layer: &Layer<'_>, id| layer.value(id).unwrap().to_string();
    let mut ends = [
        (value(ip, ipv4::SRC), value(transport, src)),
        (value(ip, ipv4::DST), value(transport, dst)),
    ];
    ends.sort();
    format!("{ends:?}")
}

#[test]
fn each_conversation_stays_on_one_worker() {
    let frames = traffic();
    let packets = packets(&frames);
    let mut owners: HashMap<String, usize> = HashMap::new();
    let mut used = std::collections::HashSet::new();
    for (worker, events) in events(parallel(4), &packets).iter().enumerate() {
        let mut last_ip = None;
        for event in events {
            let EventKind::Layer(layer) = &event.kind else {
                continue;
            };
            let ports = match layer.protocol {
                p if p == ipv4::IPV4 => {
                    last_ip = Some(layer.clone());
                    continue;
                }
                p if p == tcp::TCP => (tcp::SRC_PORT, tcp::DST_PORT),
                p if p == udp::UDP => (udp::SRC_PORT, udp::DST_PORT),
                _ => continue,
            };
            let key = conversation(last_ip.as_ref().unwrap(), layer, ports.0, ports.1);
            let owner = *owners.entry(key.clone()).or_insert(worker);
            assert_eq!(owner, worker, "{key} on two workers");
            used.insert(worker);
        }
    }
    assert_eq!(used.len(), 4, "traffic spreads over every worker");
}

/// Frames in shared blocks, as a chunked reader would hand them out.
struct Block {
    frames: Vec<(u64, Vec<u8>)>,
    alive: Arc<AtomicUsize>,
}

impl PacketBlock for Block {
    fn len(&self) -> usize {
        self.frames.len()
    }

    fn packet(&self, index: usize) -> Packet<'_> {
        let (number, data) = &self.frames[index];
        Packet {
            number: *number,
            timestamp: Some(Timestamp::from_nanos((*number as i64 - 1) * 1_000_000)),
            link_type: LinkType::ETHERNET,
            interface: 0,
            original_len: data.len() as u32,
            checksums: Checksums::Unknown,
            data,
        }
    }
}

impl Drop for Block {
    fn drop(&mut self) {
        self.alive.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A source of blocks. Once it has no more, it is quiet for a while, then fails.
struct Source {
    blocks: std::vec::IntoIter<Vec<(u64, Vec<u8>)>>,
    /// How many blocks workers still have.
    alive: Arc<AtomicUsize>,
    /// Whether to wait for those, as a source with one block does.
    single: bool,
    quiet: u32,
}

impl Source {
    fn new(frames: &[Vec<u8>], size: usize) -> Self {
        let numbered: Vec<(u64, Vec<u8>)> = (1..).zip(frames.iter().cloned()).collect();
        let blocks: Vec<_> = numbered.chunks(size).map(<[_]>::to_vec).collect();
        Self {
            blocks: blocks.into_iter(),
            alive: Arc::default(),
            single: false,
            quiet: 0,
        }
    }
}

impl Capture for Source {
    type Block = Block;
    type Error = std::io::Error;

    fn next(&mut self, deadline: Instant) -> std::io::Result<Captured<Block>> {
        let start = Instant::now();
        while self.single && self.alive.load(Ordering::SeqCst) > 0 {
            assert!(start.elapsed() < Duration::from_secs(20), "a block is kept");
            std::thread::yield_now();
        }
        if let Some(frames) = self.blocks.next() {
            self.alive.fetch_add(1, Ordering::SeqCst);
            return Ok(Captured::Block(Block {
                frames,
                alive: Arc::clone(&self.alive),
            }));
        }
        if self.quiet > 0 {
            self.quiet -= 1;
            std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
            return Ok(Captured::Idle);
        }
        Err(std::io::Error::other("unplugged"))
    }

    fn stats(&mut self) -> CaptureStats {
        CaptureStats::default()
    }
}

#[test]
fn blocks_are_given_back_at_once() {
    // Later fragments whose first piece never comes, and some that come too early.
    let mut frames = vec![frame([1, 1, 1, 1], [2, 2, 2, 2], 17, 9, 0x0005, &[0; 40])];
    frames.extend(traffic());
    let one = merged(events(parallel(1), &packets(&frames)));
    for workers in [1, 4] {
        let mut source = Source::new(&frames, 3);
        source.single = true;
        let run = parallel(workers).run(&mut source);
        assert_eq!(merged(run.unwrap().states), one, "{workers} workers");
        assert_eq!(source.alive.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn timeouts_happen_on_a_quiet_link() {
    let frames = [frame(
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        17,
        1,
        0,
        &udp_datagram(5000, 5001, 8),
    )];
    for workers in [1, 3] {
        let mut source = Source::new(&frames, 1);
        source.quiet = 2;
        let run = pair(mola_protocols::registry(), Default::default())
            .graph(|g| {
                g.on(CONNECTION_END, |ends: &mut Vec<EndReason>, end| {
                    ends.push(end.reason);
                });
                g.start(ethernet::Ethernet).then(ipv4::Ipv4).then(udp::Udp);
            })
            .connection_limits(ConnectionLimits {
                idle: Some(Duration::from_millis(500)),
                ..ConnectionLimits::default()
            })
            .parallel(workers, common::distribution_keys())
            .unwrap()
            .run(&mut source)
            .unwrap();
        assert_eq!(run.states.concat(), [EndReason::Timeout], "{workers}");
        // What came before the error is there all the same.
        assert_eq!(run.error.unwrap().to_string(), "unplugged");
    }
}

#[test]
fn every_capture_gives_the_same_events() {
    let frames = traffic();
    let packets = packets(&frames);
    let one = merged(events(parallel(1), &packets));
    for workers in [1, 4] {
        let run = parallel(workers).run(&mut Source::new(&frames, 97));
        assert_eq!(merged(run.unwrap().states), one, "{workers} workers");
        let mut memory = MemoryCapture::new(packets.iter().copied());
        let run = parallel(workers).run(&mut memory);
        assert_eq!(merged(run.unwrap().states), one, "{workers} workers");
        assert_eq!(memory.stats().received, packets.len() as u64);
        // Blocks of any size.
        for size in [1, 7, 100_000] {
            let mut memory = MemoryCapture::new(packets.iter().copied()).block_size(size);
            let run = parallel(workers).run(&mut memory);
            assert_eq!(
                merged(run.unwrap().states),
                one,
                "{workers} workers, {size}"
            );
        }
    }
}

#[test]
fn a_custom_key_decides_too() {
    let frames = traffic();
    let packets = packets(&frames);
    // By source address only.
    let key = DistributionKey::custom(|layer, key| {
        if layer.protocol == ipv4::IPV4 {
            key.add(layer.value(ipv4::SRC));
            return Walk::Stop;
        }
        Walk::Continue
    });
    let mut owners: HashMap<String, usize> = HashMap::new();
    let events = events(by(4, [key]).unwrap(), &packets);
    for (worker, events) in events.iter().enumerate() {
        for event in events {
            if let EventKind::Layer(layer) = &event.kind {
                if layer.protocol == ipv4::IPV4 && matches!(event.origin, Origin::Packet) {
                    let src = layer.value(ipv4::SRC).unwrap().to_string();
                    let owner = *owners.entry(src.clone()).or_insert(worker);
                    assert_eq!(owner, worker, "{src} on two workers");
                }
            }
        }
    }
    assert!(owners.len() > 4);
}

#[test]
fn a_panicking_worker_ends_the_run_with_an_error() {
    let frames = traffic();
    let packets = packets(&frames);
    let workers = pair(mola_protocols::registry(), ())
        .inspect(|i| {
            i.packets(|_, event| {
                if event.packet.number == 101 {
                    panic!("on purpose");
                }
            })
        })
        .parallel(3, common::distribution_keys())
        .unwrap()
        .seed(1);
    let worker = workers.assignments(packets.iter().copied())[100].unwrap();
    let result = workers.run(&mut MemoryCapture::new(packets.iter().copied()));
    let error = result.err().unwrap();
    assert_eq!(
        (error.worker, error.message.as_str()),
        (worker, "on purpose")
    );
}

#[test]
fn workers_need_keys_that_are_keys() {
    let refused = |keys: Vec<DistributionKey>| by(2, keys).err();
    assert_eq!(refused(vec![]), Some(BuildError::NoDistributionKey));
    let ttl = DistributionKey::new().field(ipv4::TTL);
    assert_eq!(refused(vec![ttl]), Some(BuildError::NotAKey(ipv4::TTL)));
    let mss = ip(&[tcp::TCP], [Test::Is(tcp::MSS, 1460u16.into())]);
    let refused = parallel(2).distribute_only([mss]).err();
    assert_eq!(refused, Some(BuildError::Untestable(tcp::MSS)));
}

/// Ethernet with up to two VLAN tags, or nothing, then IPv4 or IPv6, then these layers: the
/// shape of every filter below. The last one must pass these tests.
fn ip(then: &[ProtocolId], tests: impl IntoIterator<Item = Test>) -> Graph {
    Graph::build(|g| {
        let tags = g
            .start_maybe(ethernet::ETHERNET)
            .maybe(vlan::VLAN)
            .maybe(vlan::VLAN)
            .id();
        let mut node = g.at(tags).then(ipv4::IPV4).then(then[0]).id();
        g.at(tags).then(ipv6::IPV6).link(node);
        for protocol in &then[1..] {
            node = g.at(node).then(*protocol).id();
        }
        tests.into_iter().fold(g.at(node), NodeMut::test);
    })
}

/// The same shape, from or to an IPv4 address.
fn address(address: [u8; 4]) -> Graph {
    Graph::build(|g| {
        let ip = g
            .start_maybe(ethernet::ETHERNET)
            .maybe(vlan::VLAN)
            .maybe(vlan::VLAN)
            .then(ipv4::IPV4);
        ip.test(mola_protocols::ip::address(address.into()));
    })
}

fn not(field: FieldId, port: u16) -> Test {
    Test::Not(field, port.into())
}

/// An IPv4 packet in a frame, with options if asked, inside VLAN tags if
/// asked.
fn shaped(vlans: &[u16], options: &[u8], protocol: u8, flags: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1];
    for vlan in vlans {
        frame.extend([0x81, 0x00]);
        frame.extend(vlan.to_be_bytes());
    }
    frame.extend([0x08, 0x00]);
    let header = 20 + options.len();
    frame.extend([0x40 | (header / 4) as u8, 0]);
    frame.extend(((header + payload.len()) as u16).to_be_bytes());
    frame.extend([0, 7]);
    frame.extend(flags.to_be_bytes());
    frame.extend([64, protocol, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
    frame.extend(options);
    frame.extend(payload);
    frame
}

/// The same frame as raw IPv6.
fn v6(next: u8, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x60, 0, 0, 0];
    packet.extend((payload.len() as u16).to_be_bytes());
    packet.extend([next, 64]);
    packet.extend([0x20, 1, 0xd, 0xb8].iter().chain(&[0; 11]).chain(&[1]));
    packet.extend([0x20, 1, 0xd, 0xb8].iter().chain(&[0; 11]).chain(&[2]));
    packet.extend(payload);
    packet
}

/// A VXLAN packet whose outer UDP source port is `entropy`, carrying an inner
/// TCP conversation.
fn vxlan(entropy: u16, inner_port: u16) -> Vec<u8> {
    let inner = shaped(&[], &[], 6, 0, &tcp_segment(inner_port, 80));
    let mut payload = vec![0x08, 0, 0, 0, 0, 0, 42, 0];
    payload.extend(inner);
    let udp = udp_datagram_with(entropy, 4789, &payload);
    shaped(&[], &[], 17, 0, &udp)
}

fn udp_datagram_with(src: u16, dst: u16, payload: &[u8]) -> Vec<u8> {
    let mut rest = Vec::new();
    rest.extend(((8 + payload.len()) as u16).to_be_bytes());
    rest.extend([0, 0]);
    rest.extend(payload);
    ports(src, dst, &rest)
}

/// What Linux cooked captures have in place of an Ethernet header, in both versions.
fn cooked(frame: &[u8]) -> [(LinkType, Vec<u8>); 2] {
    let (kind, payload) = (&frame[12..14], &frame[14..]);
    let first = [&[0, 0, 0, 1, 0, 6, 2, 0, 0, 0, 0, 1, 0, 0], kind, payload];
    let second = [0, 0, 0, 0, 0, 3, 0, 1, 0, 6, 2, 0, 0, 0, 0, 1, 0, 0];
    let second = [kind, &second, payload];
    [
        (LinkType::LINUX_SLL, first.concat()),
        (LinkType::LINUX_SLL2, second.concat()),
    ]
}

/// Every shape at once: plain, tagged, with options, fragments, raw IPv6, ICMP,
/// and VXLAN.
fn shapes() -> Vec<(LinkType, Vec<u8>)> {
    let eth = LinkType::ETHERNET;
    let mut frames = Vec::new();
    for port in [1000u16, 2000, 3000] {
        let segment = tcp_segment(port, 443);
        frames.push((eth, shaped(&[], &[], 6, 0x4000, &segment)));
        frames.push((eth, shaped(&[7], &[], 6, 0x4000, &segment)));
        frames.push((eth, shaped(&[7, 8], &[], 6, 0x4000, &segment)));
        frames.push((eth, shaped(&[], &[1, 1, 1, 0], 6, 0x4000, &segment)));
        let datagram = udp_datagram(port, 53, 40);
        frames.push((eth, shaped(&[], &[], 17, 0x2000, &datagram[..24])));
        frames.push((eth, shaped(&[], &[], 17, 3, &datagram[24..])));
        frames.push((LinkType::IPV6, v6(6, &segment)));
        frames.push((eth, shaped(&[], &[], 1, 0, &[8, 0, 0, 0, 0, 1, 0, 1])));
        frames.push((eth, vxlan(port, 5000)));
    }
    frames
}

/// In the other link types.
fn other_links() -> Vec<(LinkType, Vec<u8>)> {
    let mut frames = Vec::new();
    for port in [1000u16, 2000, 3000] {
        let segment = tcp_segment(port, 443);
        frames.extend(cooked(&shaped(&[], &[], 6, 0x4000, &segment)));
        frames.extend(cooked(&shaped(&[7], &[], 6, 0x4000, &segment)));
        let family = [&[30, 0, 0, 0][..], &v6(6, &segment)].concat();
        frames.push((LinkType::BSD_NULL, family));
    }
    frames
}

fn shaped_packets(frames: &[(LinkType, Vec<u8>)]) -> Vec<Packet<'_>> {
    frames
        .iter()
        .enumerate()
        .map(|(i, (link_type, data))| Packet {
            number: i as u64 + 1,
            timestamp: Some(Timestamp::from_nanos(i as i64)),
            link_type: *link_type,
            interface: 0,
            original_len: data.len() as u32,
            checksums: Checksums::Unknown,
            data,
        })
        .collect()
}

#[test]
fn fixed_offsets_choose_the_same_workers_as_walking() {
    let frames = [shapes(), other_links()].concat();
    let packets = shaped_packets(&frames);
    let run = |fast| {
        parallel(16)
            .seed(7)
            .fixed_offsets(fast)
            .assignments(packets.iter().copied())
    };
    assert_eq!(run(true), run(false));
}

/// However it was captured.
#[test]
fn a_conversation_has_one_worker_in_every_link_type() {
    let frame = shaped(&[], &[], 6, 0x4000, &tcp_segment(1000, 443));
    let mut frames = cooked(&frame).to_vec();
    frames.push((LinkType::BSD_LOOP, [&[0, 0, 0, 2], &frame[14..]].concat()));
    frames.push((LinkType::IPV4, frame[14..].to_vec()));
    frames.push((LinkType::ETHERNET, frame));
    let packets = shaped_packets(&frames);
    let assigned = parallel(16).assignments(packets.iter().copied());
    assert_eq!(assigned.len(), 5);
    assert!(assigned.iter().all(|worker| *worker == assigned[0]));
}

#[test]
fn options_and_tags_keep_a_conversation_on_one_worker() {
    let frames = shapes();
    let packets = shaped_packets(&frames);
    let workers = parallel(64).seed(3).assignments(packets.iter().copied());
    // Per port: plain, tagged, with options and raw IPv6 are one conversation
    // only for IPv4; IPv6 addresses differ.
    for round in workers.chunks(9) {
        let (plain, tagged, options) = (round[0], round[1], round[3]);
        assert_eq!(plain, tagged, "a VLAN tag changes nothing");
        assert_eq!(plain, options, "IPv4 options change nothing");
        // A first fragment goes with its later piece.
        assert_eq!(round[4], round[5]);
    }
}

#[test]
fn a_vxlan_key_follows_the_inner_conversation() {
    use mola_protocols::{ethernet, vxlan};
    let key = DistributionKey::stack()
        .start(ethernet::ETHERNET)
        .unkeyed()
        .then(ipv4::IPV4)
        .unkeyed()
        .then(udp::UDP)
        .with(udp::DST_PORT, 4789u16)
        .unkeyed()
        .then(vxlan::VXLAN)
        .unkeyed()
        .then(ethernet::ETHERNET)
        .unkeyed()
        .then(ipv4::IPV4)
        .then(tcp::TCP);
    let frames: Vec<_> = (0..50u16)
        .flat_map(|entropy| [vxlan(1000 + entropy, 5000), vxlan(1000 + entropy, 6000)])
        .map(|data| (LinkType::ETHERNET, data))
        .collect();
    let packets = shaped_packets(&frames);
    for fast in [true, false] {
        let workers = by(16, [key.clone().into()])
            .unwrap()
            .fixed_offsets(fast)
            .assignments(packets.iter().copied());
        // Inner port 5000 at even positions, 6000 at odd ones.
        let first = |parity| workers.iter().skip(parity).step_by(2).collect::<Vec<_>>();
        for parity in [0, 1] {
            let seen = first(parity);
            assert!(
                seen.iter().all(|w| *w == seen[0]),
                "one inner conversation, one worker"
            );
        }
    }
}

#[test]
fn stack_keys_that_cannot_compile_are_refused() {
    use mola_protocols::{ethernet, vxlan};
    let refused = |key: StackKey| {
        let result = std::panic::catch_unwind(|| by(2, [key.into()]));
        let panic = result.err().expect("refused");
        panic
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| panic.downcast_ref::<&str>().map(|s| (*s).to_owned()))
            .unwrap_or_default()
    };
    let eth = || DistributionKey::stack().start(ethernet::ETHERNET);
    let message = refused(eth().then(ipv4::IPV4).then(udp::UDP).then(vxlan::VXLAN));
    assert!(
        message.contains("does not say what it carries"),
        "{message}"
    );
    let message = refused(eth().then(tcp::TCP));
    assert!(message.contains("nothing leads from"), "{message}");
    let message = refused(eth().then(ipv4::IPV4).with(tcp::SRC_PORT, 1u16));
    assert!(message.contains("is not a field of"), "{message}");
    let message = refused(eth().then(ipv4::IPV4).with(ipv4::SRC, "1.2.3.4"));
    assert!(message.contains("against a number"), "{message}");
    let message = refused(DistributionKey::stack());
    assert!(message.contains("needs a protocol"), "{message}");
    let message = refused(eth().then(ipv4::IPV4).then(tcp::TCP).then(udp::UDP));
    assert!(
        message.contains("does not say what it carries"),
        "{message}"
    );
    let many = (0..7).fold(eth(), |key, _| key.maybe(mola_protocols::vlan::VLAN));
    let message = refused(many);
    assert!(message.contains("more than 64 stacks"), "{message}");
}

/// The packets that reach workers with a filter, by whether it is also decided
/// at fixed offsets.
fn distributed(filter: &[Graph], packets: &[Packet<'_>], fast: bool) -> Vec<u64> {
    let states = pair(mola_protocols::registry(), Default::default())
        .inspect(|i| {
            i.packets(|seen: &mut Vec<u64>, event| {
                seen.push(event.packet.number);
            })
        })
        .parallel(3, common::distribution_keys())
        .unwrap()
        .fixed_offsets(fast)
        .distribute_only(filter.to_vec())
        .unwrap()
        .run(&mut MemoryCapture::new(packets.iter().copied()))
        .unwrap()
        .states;
    let mut seen: Vec<u64> = states.into_iter().flatten().collect();
    seen.sort_unstable();
    seen
}

#[test]
fn only_matching_packets_are_distributed() {
    let frames = shapes();
    let packets = shaped_packets(&frames);
    let whole = |p: &&Packet<'_>| !matches!((p.number - 1) % 9, 4 | 5);
    let packets: Vec<_> = packets.iter().filter(whole).copied().collect();
    let tcp = |port| ip(&[tcp::TCP], [tcp::port(port)]);
    let not_2000 = [not(tcp::SRC_PORT, 2000), not(tcp::DST_PORT, 2000)];
    let tunnel = |inner: bool| {
        Graph::build(|g| {
            let tags = g
                .start_maybe(ethernet::ETHERNET)
                .maybe(vlan::VLAN)
                .maybe(vlan::VLAN)
                .id();
            let udp = g
                .at(tags)
                .then(ipv4::IPV4)
                .then(udp::UDP)
                .with(udp::DST_PORT, 4789u16)
                .id();
            g.at(tags).then(ipv6::IPV6).link(udp);
            let vxlan = g.at(udp).then(vxlan::VXLAN);
            if inner {
                let tcp = vxlan
                    .then(ethernet::ETHERNET)
                    .then(ipv4::IPV4)
                    .then(tcp::TCP);
                tcp.test(tcp::port(5000));
            }
        })
    };
    let tagged = |id, tcp: bool| {
        Graph::build(|g| {
            let tag = g
                .start(ethernet::ETHERNET)
                .then(vlan::VLAN)
                .test(vlan::id(id));
            if tcp {
                let tags = tag.maybe(vlan::VLAN).maybe(vlan::VLAN).id();
                let next = g
                    .at(tags)
                    .then(ipv4::IPV4)
                    .then(tcp::TCP)
                    .test(tcp::port(443))
                    .id();
                g.at(tags).then(ipv6::IPV6).link(next);
            }
        })
    };
    for filter in [
        vec![tcp(443)],
        vec![tcp(2000)],
        vec![ip(&[tcp::TCP], not_2000.clone())],
        vec![tunnel(true)],
        vec![tunnel(false)],
        vec![ip(&[udp::UDP], [not(udp::DST_PORT, 4789)])],
        vec![tagged(8, false)],
        vec![tagged(7, true)],
        vec![tcp(1000), ip(&[udp::UDP], [udp::port(3000)])],
        vec![address([10, 0, 0, 2])],
        vec![address([9, 9, 9, 9])],
    ] {
        // The same as the filter of a single engine.
        let mut mola = one(
            Mola::new(mola_protocols::registry()),
            Tap::new(Vec::new()).graph(|g| {
                filter
                    .clone()
                    .into_iter()
                    .for_each(|graph| g.include(graph));
                g.on(PACKET, |seen: &mut Vec<u64>, event| {
                    seen.push(event.packet.number);
                });
            }),
        )
        .unwrap();
        packets.iter().for_each(|packet| mola.process(packet));
        let expected = mola.finish();
        for fast in [true, false] {
            let seen = distributed(&filter, &packets, fast);
            assert_eq!(seen, expected, "{filter:?}, fixed offsets: {fast}");
        }
    }
}

#[test]
fn fragments_follow_the_first_piece_through_the_filter() {
    let datagram = udp_datagram(5000, 53, 40);
    let first = shaped(&[], &[], 17, 0x2000, &datagram[..24]);
    let later = shaped(&[], &[], 17, 3, &datagram[24..]);
    let frames = |order: [&Vec<u8>; 2]| order.map(|f| (LinkType::ETHERNET, f.clone()));
    for order in [[&first, &later], [&later, &first]] {
        let frames = frames(order);
        let packets = shaped_packets(&frames);
        let not = |port: u16| {
            ip(
                &[udp::UDP],
                [not(udp::SRC_PORT, port), not(udp::DST_PORT, port)],
            )
        };
        let dns = ip(&[udp::UDP], [udp::port(53)]);
        assert_eq!(distributed(&[dns], &packets, true), [1, 2]);
        assert!(distributed(&[not(54)], &packets, true).len() == 2);
        assert!(distributed(&[not(53)], &packets, true).is_empty());
        let tcp = ip(&[tcp::TCP], [tcp::port(53)]);
        assert!(distributed(&[tcp], &packets, true).is_empty());
    }
    // Nobody knows what this belongs to, so it is let through.
    let alone = |frame, filter: Graph| {
        let frames = [(LinkType::ETHERNET, frame)];
        distributed(&[filter], &shaped_packets(&frames), true)
    };
    assert_eq!(alone(later, ip(&[udp::UDP], [udp::port(54)])), [1]);
    // Unless its addresses already tell. TCP carries no further ones.
    let later = shaped(&[], &[], 6, 3, &[0; 16]);
    let elsewhere = address([9, 9, 9, 9]);
    assert!(alone(later, elsewhere).is_empty());
}

#[test]
fn one_worker_filters_too() {
    let frames = shapes();
    let packets = shaped_packets(&frames);
    let counts = parallel(1)
        .distribute_only([ip(&[tcp::TCP], [tcp::port(2000)])])
        .unwrap()
        .run(&mut MemoryCapture::new(packets.iter().copied()))
        .unwrap()
        .states;
    let mut seen: Vec<u64> = counts[0].iter().map(|e| e.packet).collect();
    seen.dedup();
    assert_eq!(seen.len(), 5, "plain, two tagged, with options, and IPv6");
}

#[test]
fn a_cut_first_fragment_is_judged_as_it_is() {
    let mut frame = shaped(&[], &[], 6, 0x2000, &tcp_segment(1000, 443));
    let len = frame.len() as u32 + 500;
    frame[16..18].copy_from_slice(&(len as u16 - 14).to_be_bytes());
    let frames = [(LinkType::ETHERNET, frame)];
    let mut packets = shaped_packets(&frames);
    packets[0].original_len = len;
    let tcp = |port| ip(&[tcp::TCP], [tcp::port(port)]);
    for fast in [true, false] {
        assert_eq!(distributed(&[tcp(443)], &packets, fast), [1]);
        assert!(distributed(&[tcp(80)], &packets, fast).is_empty());
    }
}

/// A tap that notes the numbers of the packets that pass its filter.
fn noting(filter: Graph) -> Tap<Vec<u64>, PerWorker> {
    Tap::per_worker(|_| Vec::new()).graph(|g| {
        g.include(filter);
        g.on(PACKET, |seen: &mut Vec<u64>, event| {
            seen.push(event.packet.number)
        });
    })
}

#[test]
fn workers_give_each_tap_what_one_engine_does() {
    let frames = shapes();
    let packets = shaped_packets(&frames);
    let builder = || {
        let web = noting(ip(&[tcp::TCP], [tcp::port(443)]));
        let dns = noting(ip(&[udp::UDP], [udp::port(53)]));
        let (builder, web) = Mola::new(mola_protocols::registry()).tap(web);
        let (builder, dns) = builder.tap(dns);
        (builder, web, dns)
    };
    let (one, web, dns) = builder();
    let mut one = one.build().unwrap();
    packets.iter().for_each(|packet| one.process(packet));
    let expected = (one.take(web), one.take(dns));
    assert!(!expected.0.is_empty() && !expected.1.is_empty());
    let merged = |states: Vec<Vec<u64>>| {
        let mut all = states.concat();
        all.sort_unstable();
        all
    };
    for workers in [1, 3] {
        let (parallel, web, dns) = builder();
        let parallel = parallel
            .parallel(workers, common::distribution_keys())
            .unwrap();
        parallel
            .run(&mut MemoryCapture::new(packets.iter().copied()))
            .unwrap();
        let web = parallel.take(web);
        assert_eq!(web.len(), workers, "a state for each worker");
        assert_eq!((merged(web), merged(parallel.take(dns))), expected);
    }
}

#[test]
fn packets_that_no_tap_takes_are_not_distributed() {
    let frames = shapes();
    let packets = shaped_packets(&frames);
    let filtered_out = |everything: bool| {
        let web = noting(ip(&[tcp::TCP], [tcp::port(443)]));
        let (mut builder, _) = Mola::new(mola_protocols::registry()).tap(web);
        if everything {
            let count = Tap::per_worker(|_| 0u64).inspect(|i| i.packets(|count, _| *count += 1));
            builder = builder.tap(count).0;
        }
        let parallel = builder.parallel(2, common::distribution_keys()).unwrap();
        let metrics = parallel.metrics();
        parallel
            .run(&mut MemoryCapture::new(packets.iter().copied()))
            .unwrap();
        metrics.read().filtered_out
    };
    assert!(filtered_out(false) > 0);
    assert_eq!(filtered_out(true), 0, "a tap without a filter takes all");
}
