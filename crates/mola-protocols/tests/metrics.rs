//! What a run tells about itself while it goes on.

use std::convert::Infallible;
use std::time::{Duration, Instant};

use common::{Pair, distribution_keys, pair};
use mola_core::*;
use mola_protocols::{dns, ipv4, registry, tcp, tls, udp};

mod common;

fn ip(protocol: u8, client: u16, port: u16, rest: &[u8], data: &[u8]) -> Vec<u8> {
    let len = (24 + rest.len() + data.len()) as u16;
    let mut packet = vec![0x45, 0];
    packet.extend(len.to_be_bytes());
    packet.extend([0, 1, 0x40, 0, 64, protocol, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
    packet.extend(client.to_be_bytes());
    packet.extend(port.to_be_bytes());
    packet.extend(rest);
    packet.extend(data);
    packet
}

fn datagram(client: u16, port: u16, data: &[u8]) -> Vec<u8> {
    let [a, b] = (8 + data.len() as u16).to_be_bytes();
    ip(17, client, port, &[a, b, 0, 0], data)
}

const ACK: u8 = 0x10;
const RST: u8 = 0x04;

fn segment(client: u16, port: u16, seq: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    let mut rest = seq.to_be_bytes().to_vec();
    rest.extend([0, 0, 0, 0, 0x50, flags, 0x20, 0, 0, 0, 0, 0]);
    ip(6, client, port, &rest, data)
}

/// For each client: early data in a connection that stays open, one that is reset,
/// broken TLS, broken DNS, and a fragment without the rest.
fn traffic() -> Vec<Vec<u8>> {
    let mut datas = Vec::new();
    for client in 1001..1101 {
        datas.push(segment(client, 80, 1, ACK, b"some"));
        datas.push(segment(client, 80, 100, ACK, b"early"));
        datas.push(segment(client, 81, 1, ACK, b"some"));
        datas.push(segment(client, 81, 5, RST, b""));
        // A whole record, then no record.
        let broken = [23, 3, 3, 0, 1, 0, 255, 255, 255, 255, 255, 255];
        datas.push(segment(client, 443, 1, ACK, &broken));
        datas.push(datagram(client, 53, b"short"));
        let mut first = datagram(client, 55, &[0; 24]);
        first[4..6].copy_from_slice(&client.to_be_bytes());
        first[6] = 0x20;
        datas.push(first);
    }
    datas
}

fn packet(number: u64, data: &[u8]) -> Packet<'_> {
    Packet {
        number,
        timestamp: Some(Timestamp::from_nanos(number as i64)),
        link_type: LinkType::IPV4,
        interface: 0,
        // As if it had been cut.
        original_len: data.len() as u32 + 1,
        checksums: Checksums::Unknown,
        data,
    }
}

fn packets(datas: &[Vec<u8>]) -> Vec<Packet<'_>> {
    (1..).zip(datas).map(|(n, data)| packet(n, data)).collect()
}

/// TLS over TCP, and DNS over UDP, with callbacks that need all of it, and what `more`
/// adds.
fn builder_with(more: impl FnOnce(&GraphBuilder<u64>)) -> Pair<u64> {
    pair(registry(), Default::default())
        .graph(|g| {
            g.on(CONNECTION_END, |ends, _| *ends += 1);
            let ip = g.start(ipv4::Ipv4);
            ip.branch()
                .then(tcp::Tcp)
                .on(tcp::STREAM_DATA, |_, _| {})
                .maybe(tls::Tls::new())
                .on(tls::RECORD, |_, _| {});
            ip.branch()
                .then(udp::Udp)
                .maybe(dns::Dns)
                .on(dns::QUERY, |_, _| {});
            more(g);
        })
        .defragment()
}

fn builder() -> Pair<u64> {
    builder_with(|_| {})
}

#[test]
fn one_mola_counts_what_it_sees() {
    let datas = traffic();
    let mut mola = builder().build().unwrap();
    for packet in packets(&datas) {
        mola.process(&packet);
        let stats = mola.connection_stats();
        let ended = stats.closed + stats.reset + stats.timed_out + stats.evicted;
        assert_eq!(
            (ended, stats.open as u64),
            (*mola.state(), stats.started - ended)
        );
    }
    let stats = mola.stats();
    assert_eq!(stats.packets, 700);
    let len: usize = datas.iter().map(|data| data.len() + 1).sum();
    assert_eq!(stats.bytes, len as u64);
    let errors = |protocol| stats.errors.iter().find(|(p, _)| *p == protocol);
    assert_eq!(errors(dns::DNS), Some(&(dns::DNS, 100)), "{stats:?}");
    assert_eq!(errors(tls::TLS), Some(&(tls::TLS, 100)), "{stats:?}");
    assert_eq!(errors(ipv4::IPV4), None);
    assert_eq!(stats.connections.buffered_bytes, 500);
    assert_eq!(stats.connections, mola.connection_stats());
    assert_eq!((stats.fragments.open, stats.panics), (100, 0));
}

fn sorted(mut stats: Stats) -> Stats {
    stats.errors.sort_by_key(|(protocol, _)| protocol.name());
    stats
}

#[test]
fn workers_add_up_to_one() {
    let datas = traffic();
    let one = builder().parallel(1, distribution_keys()).unwrap();
    one.run(&mut MemoryCapture::new(packets(&datas))).unwrap();
    let one = sorted(one.metrics().read().total());
    assert_eq!((one.packets, one.connections.open), (700, 0));
    for workers in [1, 3] {
        let parallel = builder().parallel(workers, distribution_keys()).unwrap();
        let metrics = parallel.metrics();
        assert_eq!(metrics.read().total(), Stats::default());
        // Each run starts over.
        for _ in 0..2 {
            parallel
                .run(&mut MemoryCapture::new(packets(&datas)))
                .unwrap();
            let now = metrics.read();
            assert_eq!(now.workers.len(), workers);
            assert_eq!(sorted(now.total()), one);
            assert_eq!(now.capture.received, 700);
            assert_eq!((now.filtered_out, now.fragments_waiting), (0, 0));
        }
        let mut memory = MemoryCapture::new(packets(&datas));
        parallel.run(&mut memory).unwrap();
        let now = metrics.read();
        assert_eq!(sorted(now.total()), one);
        assert_eq!(now.capture, memory.stats());
    }
}

#[test]
fn the_distributor_counts_too() {
    let datas = traffic();
    let only_tcp = [Graph::build(|g| {
        g.start(ipv4::IPV4).then(tcp::TCP);
    })];
    let parallel = builder().parallel(2, distribution_keys()).unwrap();
    let parallel = parallel.seed(1).distribute_only(only_tcp).unwrap();
    let metrics = parallel.metrics();
    parallel
        .run(&mut MemoryCapture::new(packets(&datas)))
        .unwrap();
    let now = metrics.read();
    assert_eq!((now.filtered_out, now.total().packets), (200, 500));
    parallel
        .run(&mut MemoryCapture::new(packets(&datas)))
        .unwrap();
    assert_eq!(metrics.read(), now);

    // A key that panics at 100 packets, and a callback at 10 others, segments to port 80:
    // the tap gets no fragment that stays alone.
    let key = DistributionKey::custom(|layer, key| {
        key.add(layer.value(udp::SRC_PORT));
        assert!(layer.value(tcp::DST_PORT) != Some(443u16.into()), "key");
        Walk::Continue
    });
    let parallel = builder_with(|g| {
        g.on(PACKET, |_, event| assert!(event.packet.number % 70 != 1));
        g.on(PANICKED, |_, _| {});
    })
    .parallel(2, [key])
    .unwrap();
    parallel
        .run(&mut MemoryCapture::new(packets(&datas)))
        .unwrap();
    let now = parallel.metrics().read();
    assert_eq!((now.key_panics, now.total().panics), (100, 10));
}

/// Hands over one packet at a time, each only once the last one was counted.
struct Watched {
    metrics: Metrics,
    datas: Vec<Vec<u8>>,
    sent: usize,
}

struct One(Vec<u8>, u64);

impl PacketBlock for One {
    fn len(&self) -> usize {
        1
    }

    fn packet(&self, _index: usize) -> Packet<'_> {
        packet(self.1, &self.0)
    }
}

impl Capture for Watched {
    type Block = One;
    type Error = Infallible;

    fn next(&mut self, _deadline: Instant) -> Result<Captured<One>, Infallible> {
        let start = Instant::now();
        while self.metrics.read().total().packets < self.sent as u64 {
            assert!(start.elapsed() < Duration::from_secs(20), "not counted");
            std::thread::yield_now();
        }
        let now = self.metrics.read();
        assert_eq!(now.capture.received, self.sent as u64);
        assert_eq!(now.capture.dropped, self.sent as u64 * 2);
        let Some(data) = self.datas.get(self.sent) else {
            assert_eq!(now.total().connections.open, 5);
            return Ok(Captured::End);
        };
        self.sent += 1;
        Ok(Captured::Block(One(data.clone(), self.sent as u64)))
    }

    fn stats(&mut self) -> CaptureStats {
        CaptureStats {
            received: self.sent as u64,
            dropped: self.sent as u64 * 2,
        }
    }
}

#[test]
fn metrics_are_live() {
    for workers in [1, 2] {
        let parallel = builder().parallel(workers, distribution_keys()).unwrap();
        let datas = (1001..1006).map(|client| datagram(client, 55, b"x"));
        let mut capture = Watched {
            metrics: parallel.metrics(),
            datas: datas.collect(),
            sent: 0,
        };
        let run = parallel.run(&mut capture).unwrap();
        assert_eq!(run.states.iter().sum::<u64>(), 5);
        assert_eq!(parallel.metrics().read().total().connections.open, 0);
    }
}
