//! Analysis on several threads gives the same events as on one.

use std::collections::HashMap;

use mola_core::*;
use mola_protocols::{ipv4, tcp, udp};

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
            data,
        })
        .collect()
}

fn parallel(workers: usize) -> Parallel {
    let depth = Depth::new(Settings::new().default_level(Level::Full));
    Parallel::new(mola_protocols::registry(), depth)
        .workers(workers)
        .flow_key(mola_protocols::flow_key())
}

/// Keeps the events it is given, and which worker it is.
struct Collector {
    worker: usize,
    events: Vec<Event<'static>>,
}

impl Sink for Collector {
    fn event(&mut self, event: Event<'_>) {
        self.events.push(event.into_owned());
    }
}

fn collectors(parallel: Parallel, packets: &[Packet<'_>]) -> Vec<Collector> {
    let make = |worker| Collector {
        worker,
        events: Vec::new(),
    };
    parallel.run(packets.iter().copied(), make).unwrap()
}

/// Every worker's events, in packet order.
fn merged(collectors: Vec<Collector>) -> Vec<Event<'static>> {
    let mut all: Vec<_> = collectors.into_iter().flat_map(|c| c.events).collect();
    // A packet's events all come from one worker, in order.
    all.sort_by_key(|event| event.packet);
    all
}

#[test]
fn several_workers_give_the_same_events_as_one() {
    let frames = traffic();
    let packets = packets(&frames);
    let one = merged(collectors(parallel(1), &packets));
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
            merged(collectors(parallel(workers), &packets)),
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
    for collector in collectors(parallel(4), &packets) {
        let mut last_ip = None;
        for event in &collector.events {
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
            let owner = *owners.entry(key.clone()).or_insert(collector.worker);
            assert_eq!(owner, collector.worker, "{key} on two workers");
            used.insert(collector.worker);
        }
    }
    assert_eq!(used.len(), 4, "traffic spreads over every worker");
}

/// Frames in shared blocks, as a chunked reader would hand them out.
struct Block(Vec<(u64, Vec<u8>)>);

impl PacketBlock for Block {
    fn len(&self) -> usize {
        self.0.len()
    }

    fn packet(&self, index: usize) -> Packet<'_> {
        let (number, data) = &self.0[index];
        Packet {
            number: *number,
            timestamp: Some(Timestamp::from_nanos((*number as i64 - 1) * 1_000_000)),
            link_type: LinkType::ETHERNET,
            interface: 0,
            original_len: data.len() as u32,
            data,
        }
    }
}

#[test]
fn blocks_give_the_same_events_as_borrowed_packets() {
    let frames = traffic();
    let packets = packets(&frames);
    let one = merged(collectors(parallel(1), &packets));
    let numbered: Vec<(u64, Vec<u8>)> = (1..).zip(frames.iter().cloned()).collect();
    for workers in [1, 4] {
        let blocks = numbered.chunks(97).map(|chunk| Block(chunk.to_vec()));
        let make = |worker| Collector {
            worker,
            events: Vec::new(),
        };
        let per_worker = parallel(workers).run_blocks(blocks, make).unwrap();
        assert_eq!(merged(per_worker), one, "{workers} workers");
    }
}

#[test]
fn a_custom_key_decides_too() {
    let frames = traffic();
    let packets = packets(&frames);
    // By source address only.
    let key = FlowKey::custom(|layer, key| {
        if layer.protocol == ipv4::IPV4 {
            key.add(layer.value(ipv4::SRC));
            return Walk::Stop;
        }
        Walk::Continue
    });
    let mut owners: HashMap<String, usize> = HashMap::new();
    for collector in collectors(parallel(4).flow_key(key), &packets) {
        for event in &collector.events {
            if let EventKind::Layer(layer) = &event.kind {
                if layer.protocol == ipv4::IPV4 && matches!(event.origin, Origin::Packet) {
                    let src = layer.value(ipv4::SRC).unwrap().to_string();
                    let owner = *owners.entry(src.clone()).or_insert(collector.worker);
                    assert_eq!(owner, collector.worker, "{src} on two workers");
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
    let result = parallel(3).run(packets.iter().copied(), |worker| {
        move |event: Event<'_>| {
            if worker == 1 && event.packet > 100 {
                panic!("on purpose");
            }
        }
    });
    let error = result.err().unwrap();
    assert_eq!((error.worker, error.message.as_str()), (1, "on purpose"));
}

#[test]
#[should_panic(expected = "`ttl`, which is not a key")]
fn flow_keys_must_use_keys() {
    let _ = parallel(2).flow_key(FlowKey::new().field(ipv4::TTL));
}
