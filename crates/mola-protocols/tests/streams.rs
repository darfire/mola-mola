//! TCP streams put back in order, through `Mola`.

use std::borrow::Cow;
use std::collections::BTreeMap;

use mola_core::*;
use mola_protocols::{ipv4::Ipv4, tcp};

mod common;
use common::{One, Pair, pair};

const A: [u8; 4] = [10, 0, 0, 1];
const B: [u8; 4] = [10, 0, 0, 2];
const SYN: u8 = 0x02;
const ACK: u8 = 0x10;
const FIN: u8 = 0x01;

/// A TCP segment over IPv4 from `from`, with its sequence number.
fn segment(from: [u8; 4], seq: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    let (to, src, dst) = if from == A {
        (B, 40000u16, 80u16)
    } else {
        (A, 80, 40000)
    };
    let mut tcp = Vec::new();
    tcp.extend(src.to_be_bytes());
    tcp.extend(dst.to_be_bytes());
    tcp.extend(seq.to_be_bytes());
    tcp.extend([0, 0, 0, 0, 0x50, flags, 0x20, 0, 0, 0, 0, 0]);
    tcp.extend(data);
    let mut packet = vec![0x45, 0];
    packet.extend((20 + tcp.len() as u16).to_be_bytes());
    packet.extend([0, 1, 0x40, 0, 64, 6, 0, 0]);
    packet.extend(from);
    packet.extend(to);
    packet.extend(tcp);
    packet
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

/// Each direction's stream as text: data as is, gaps as `_` per byte, the end
/// as `|`. Checks that offsets follow on.
#[derive(Default, Debug, Clone, PartialEq)]
struct Streams {
    text: BTreeMap<(u64, bool), String>,
    next: BTreeMap<(u64, bool), u64>,
    borrowed: usize,
    owned: usize,
    ended: Vec<EndReason>,
}

impl Streams {
    /// The text of one side, after checking that `offset` follows on.
    fn follow(
        &mut self,
        connection: ConnectionId,
        direction: Direction,
        offset: u64,
        len: u64,
    ) -> &mut String {
        let key = (connection.0, direction == Direction::FromInitiator);
        let next = self.next.entry(key).or_default();
        assert_eq!(offset, *next, "offsets follow on");
        *next += len;
        self.text.entry(key).or_default()
    }

    fn builder() -> Pair<Self> {
        pair(mola_protocols::registry(), Default::default()).graph(|g| {
            g.on(CONNECTION_END, |streams: &mut Self, end| {
                streams.ended.push(end.reason);
            });
            g.start(Ipv4)
                .then(tcp::Tcp)
                .on(tcp::STREAM_DATA, |streams: &mut Self, data| {
                    let len = data.bytes.len() as u64;
                    let text = streams.follow(data.connection, data.direction, data.offset, len);
                    text.push_str(std::str::from_utf8(&data.bytes).unwrap());
                    match data.bytes {
                        Cow::Borrowed(_) => streams.borrowed += 1,
                        Cow::Owned(_) => streams.owned += 1,
                    }
                })
                .on(tcp::STREAM_GAP, |streams, gap| {
                    let text = streams.follow(gap.connection, gap.direction, gap.offset, gap.len);
                    text.push_str(&"_".repeat(gap.len as usize));
                })
                .on(tcp::STREAM_END, |streams, end| {
                    let text = streams.follow(end.connection, end.direction, end.offset, 0);
                    text.push('|');
                });
        })
    }

    /// The two directions of connection 0, initiator first.
    fn both(&self) -> (String, String) {
        let get = |side| self.text.get(&(0, side)).cloned().unwrap_or_default();
        (get(true), get(false))
    }
}

fn run(engine: &mut One<Streams>, datas: &[Vec<u8>]) {
    for packet in packets(datas) {
        engine.process(&packet);
    }
}

fn engine() -> One<Streams> {
    Streams::builder().build().unwrap()
}

/// The streams of a whole capture.
fn streams(datas: &[Vec<u8>]) -> Streams {
    let mut engine = engine();
    run(&mut engine, datas);
    engine.finish()
}

/// A whole conversation: handshake, a request, a reply in two parts, closing.
fn conversation() -> Vec<Vec<u8>> {
    let (a, b) = (1000u32, 5000u32);
    vec![
        segment(A, a, SYN, b""),
        segment(B, b, SYN | ACK, b""),
        segment(A, a + 1, ACK, b"GET / HTTP/1.1\r\n\r\n"),
        segment(B, b + 1, ACK, b"HTTP/1.1 200 OK\r\n"),
        segment(B, b + 18, ACK, b"\r\nhello"),
        segment(A, a + 19, FIN | ACK, b""),
        segment(B, b + 25, FIN | ACK, b""),
        segment(A, a + 20, ACK, b""),
    ]
}

#[test]
fn a_conversation_in_order() {
    let streams = streams(&conversation());
    let (request, reply) = streams.both();
    assert_eq!(request, "GET / HTTP/1.1\r\n\r\n|");
    assert_eq!(reply, "HTTP/1.1 200 OK\r\n\r\nhello|");
    assert_eq!(streams.ended, [EndReason::Closed]);
    assert_eq!((streams.borrowed, streams.owned), (3, 0), "nothing copied");
}

#[test]
fn reordered_segments_come_out_in_order() {
    let mut datas = conversation();
    // The reply's second part arrives before its first.
    datas.swap(3, 4);
    let mut engine = engine();
    run(&mut engine, &datas);
    let stats = engine.connection_stats();
    let streams = engine.finish();
    assert_eq!(streams.both().1, "HTTP/1.1 200 OK\r\n\r\nhello|");
    // The early part waited in a buffer; it too is lent, not handed over.
    assert_eq!(streams.owned, 0);
    assert_eq!((stats.out_of_order, stats.buffered_bytes), (1, 0));
}

#[test]
fn retransmissions_are_dropped() {
    let mut datas = conversation();
    datas.insert(4, datas[3].clone());
    datas.insert(3, datas[2].clone());
    let mut engine = engine();
    run(&mut engine, &datas);
    assert_eq!(engine.state().both().1, "HTTP/1.1 200 OK\r\n\r\nhello|");
    assert_eq!(engine.connection_stats().retransmitted_bytes, 18 + 17);
}

#[test]
fn a_lost_segment_becomes_a_gap_when_the_capture_ends() {
    let mut datas = conversation();
    datas.remove(3);
    // Without the FINs, the capture just ends.
    datas.truncate(4);
    let streams = streams(&datas);
    let (_, reply) = streams.both();
    assert_eq!(reply, format!("{}\r\nhello", "_".repeat(17)));
    assert_eq!(streams.ended, [EndReason::Unfinished]);
}

#[test]
fn bytes_cut_off_by_the_capture_become_gaps() {
    // Every packet cut to 45 bytes: 40 of headers, then 5 of data.
    let mut datas = conversation();
    let lengths: Vec<_> = datas.iter().map(|data| data.len() as u32).collect();
    for data in &mut datas {
        data.truncate(45);
    }
    let mut packets = packets(&datas);
    for (packet, len) in packets.iter_mut().zip(lengths) {
        packet.original_len = len;
    }
    let mut engine = engine();
    packets.iter().for_each(|packet| engine.process(packet));
    let stats = engine.connection_stats();
    assert_eq!((stats.out_of_order, stats.gaps), (0, 3));
    let streams = engine.finish();
    let (request, reply) = streams.both();
    assert_eq!(request, format!("GET /{}|", "_".repeat(13)));
    assert_eq!(reply, format!("HTTP/{}\r\nhel__|", "_".repeat(12)));
    assert_eq!(streams.ended, [EndReason::Closed]);
}

#[test]
fn a_packet_cannot_claim_bytes_it_never_had() {
    let mut datas = conversation();
    // An IP length of 800 in a packet that was captured whole.
    datas[2][2..4].copy_from_slice(&800u16.to_be_bytes());
    let streams = streams(&datas);
    assert_eq!(streams.both().0, "GET / HTTP/1.1\r\n\r\n|");
}

#[test]
fn a_full_buffer_gives_up_on_the_hole() {
    let limits = ConnectionLimits {
        stream_buffer: 8,
        ..ConnectionLimits::default()
    };
    let datas = vec![
        segment(A, 0, ACK, b"ab"),
        segment(A, 4, ACK, b"ef"),
        segment(A, 8, ACK, b"ijklmnop"),
    ];
    let builder = Streams::builder().connection_limits(limits);
    let mut engine = builder.build().unwrap();
    run(&mut engine, &datas);
    // Before the end, which would pass it on too.
    assert_eq!(engine.state().both().0, "ab__ef__ijklmnop");
}

#[test]
fn a_reset_passes_on_what_was_waiting() {
    let datas = vec![
        segment(A, 0, ACK, b"ab"),
        segment(A, 4, ACK, b"ef"),
        segment(B, 0, 0x04 | ACK, b""),
    ];
    let mut engine = engine();
    run(&mut engine, &datas);
    assert_eq!(engine.state().both().0, "ab__ef");
    assert_eq!(engine.state().ended, [EndReason::Reset]);
}

#[test]
fn udp_has_no_stream() {
    let mut udp = vec![0x45, 0, 0, 32, 0, 1, 0, 0, 64, 17, 0, 0];
    udp.extend(A);
    udp.extend(B);
    udp.extend([0x13, 0x88, 0, 53, 0, 12, 0, 0, b'a', b'b', b'c', b'd']);
    assert!(streams(&[udp]).text.is_empty());
}

#[test]
fn several_workers_give_the_same_streams() {
    // Many conversations on different ports, each with a reordered segment.
    let mut datas = Vec::new();
    for port in 0..50u16 {
        for data in conversation() {
            let mut data = data;
            // Move the conversation to its own client port.
            let client = 40000 + port;
            let at = if data[12..16] == A { 20 } else { 22 };
            data[at..at + 2].copy_from_slice(&client.to_be_bytes());
            datas.push(data);
        }
        let n = datas.len();
        datas.swap(n - 5, n - 4);
    }
    let packets = packets(&datas);
    let gather = |workers| {
        let states = Streams::builder()
            .parallel(workers, common::distribution_keys())
            .unwrap()
            .run(&mut MemoryCapture::new(packets.iter().copied()))
            .unwrap()
            .states;
        // How often each text was seen on each side.
        let mut all = BTreeMap::new();
        for ((_, side), text) in states.into_iter().flat_map(|streams| streams.text) {
            *all.entry((side, text)).or_insert(0) += 1;
        }
        all
    };
    let one = gather(1);
    assert_eq!(one.values().sum::<i32>(), 100, "two sides of 50");
    assert_eq!(gather(4), one);
}
