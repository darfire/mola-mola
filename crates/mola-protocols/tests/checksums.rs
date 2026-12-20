//! Which checksums are called wrong, and which cannot be told.

use mola_core::*;
use mola_protocols::{flow_keys, icmp, icmpv6, ipv4, registry, tcp, udp};

const V4: [u8; 8] = [10, 0, 0, 1, 10, 0, 0, 2];
const V6: [u8; 32] = {
    let mut both = [0x20; 32];
    both[15] = 1;
    both[31] = 2;
    both
};

/// As the standard says: 16 bits at a time, with the carry added back.
fn add(bytes: &[u8]) -> u16 {
    bytes.chunks(2).fold(0, |sum: u16, pair| {
        let word = u16::from_be_bytes([pair[0], pair.get(1).copied().unwrap_or(0)]);
        let (sum, carry) = sum.overflowing_add(word);
        sum + u16::from(carry)
    })
}

/// What a checksum covers besides the message.
fn pseudo(addresses: &[u8], protocol: u8, len: usize) -> Vec<u8> {
    [addresses, &[0, protocol], &(len as u16).to_be_bytes()].concat()
}

/// Fills in the checksum at some place in a message.
fn signed(mut message: Vec<u8>, at: usize, before: &[u8]) -> Vec<u8> {
    message[at..at + 2].fill(0);
    let sum = !add(&[before, &message].concat());
    message[at..at + 2].copy_from_slice(&sum.to_be_bytes());
    message
}

fn tcp_to(addresses: &[u8], data: &[u8]) -> Vec<u8> {
    let start = [
        0x9c, 0x40, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x10, 1, 0, 0, 0, 0, 0,
    ];
    let segment = [&start[..], data].concat();
    let before = pseudo(addresses, 6, segment.len());
    signed(segment, 16, &before)
}

fn udp_to(addresses: &[u8], port: u16, data: &[u8]) -> Vec<u8> {
    let len = 8 + data.len() as u16;
    let start = [40000, port, len, 0].map(u16::to_be_bytes).concat();
    let datagram = [&start[..], data].concat();
    let before = pseudo(addresses, 17, datagram.len());
    signed(datagram, 6, &before)
}

/// A piece of an IPv4 packet. `fragment` is its place and whether more follow.
fn v4_piece(protocol: u8, fragment: u16, options: &[u8], data: &[u8]) -> Vec<u8> {
    let header = 20 + options.len();
    let len = ((header + data.len()) as u16).to_be_bytes();
    let first = 0x40 | (header / 4) as u8;
    let place = fragment.to_be_bytes();
    let start = [
        first, 0, len[0], len[1], 0, 7, place[0], place[1], 64, protocol, 0, 0,
    ];
    let header = signed([&start[..], &V4, options].concat(), 10, &[]);
    [&header[..], data].concat()
}

fn v4(protocol: u8, data: &[u8]) -> Vec<u8> {
    v4_piece(protocol, 0, &[], data)
}

fn v6(next: u8, data: &[u8]) -> Vec<u8> {
    let len = (data.len() as u16).to_be_bytes();
    [&[0x60, 0, 0, 0, len[0], len[1], next, 64][..], &V6, data].concat()
}

fn packet(number: u64, data: &[u8], checksums: Checksums) -> Packet<'_> {
    Packet {
        number,
        timestamp: None,
        link_type: LinkType::RAW_IP,
        interface: 0,
        original_len: data.len() as u32,
        checksums,
        data,
    }
}

fn builder() -> Builder<Vec<String>> {
    let mut builder = Mola::new(registry());
    for id in [
        ipv4::BAD_CHECKSUM,
        tcp::BAD_CHECKSUM,
        udp::BAD_CHECKSUM,
        icmp::BAD_CHECKSUM,
        icmpv6::BAD_CHECKSUM,
    ] {
        builder = builder.on(id, |log: &mut Vec<String>, event| {
            assert_eq!(event.bytes.len(), 2);
            log.push(event.id.to_string());
        });
    }
    builder
}

fn run(packets: &[Packet<'_>], builder: Builder<Vec<String>>) -> Vec<String> {
    let mut mola = builder.build(Vec::new()).unwrap();
    packets.iter().for_each(|packet| mola.process(packet));
    mola.finish()
}

fn bad_if(data: &[u8], checksums: Checksums) -> Vec<String> {
    run(&[packet(1, data, checksums)], builder())
}

fn bad(data: &[u8]) -> Vec<String> {
    bad_if(data, Checksums::Unknown)
}

const NONE: [&str; 0] = [];

#[test]
fn any_changed_byte_is_noticed() {
    // Of odd and even lengths.
    for text in [&b"some data"[..], b"some more data", b""] {
        let echo = |kind| [&[kind, 0, 0, 0, 0, 1, 0, 2][..], text].concat();
        let echo_v6 = echo(128);
        let before = pseudo(&V6, 58, echo_v6.len());
        for (name, start, good) in [
            ("tcp", 20, v4(6, &tcp_to(&V4, text))),
            ("tcp", 40, v6(6, &tcp_to(&V6, text))),
            ("udp", 20, v4(17, &udp_to(&V4, 9, text))),
            ("udp", 40, v6(17, &udp_to(&V6, 9, text))),
            ("icmp", 20, v4(1, &signed(echo(8), 2, &[]))),
            ("icmpv6", 40, v6(58, &signed(echo_v6, 2, &before))),
        ] {
            assert_eq!(bad(&good), NONE, "{name} {}", text.len());
            for at in start..good.len() {
                // Other lengths make it something else.
                let length = name == "udp" && (4..6).contains(&(at - start));
                if length {
                    continue;
                }
                let mut changed = good.clone();
                changed[at] ^= 0x15;
                assert_eq!(bad(&changed), [format!("{name}.bad_checksum")], "{at}");
            }
        }
    }
}

#[test]
fn addresses_and_headers_are_covered() {
    let good = v4(6, &tcp_to(&V4, b"hello"));
    let mut changed = good.clone();
    changed[15] ^= 1;
    assert_eq!(bad(&changed), ["ipv4.bad_checksum", "tcp.bad_checksum"]);
    // Only the header counts the hops.
    changed = good.clone();
    changed[8] -= 1;
    assert_eq!(bad(&changed), ["ipv4.bad_checksum"]);
    // Nothing in its place: the network card may fill it in, unless that is ruled out.
    changed[10..12].fill(0);
    assert_eq!(bad(&changed), NONE);
    assert_eq!(bad_if(&changed, Checksums::Final), ["ipv4.bad_checksum"]);
    let mut v6 = v6(6, &tcp_to(&V6, b"hello"));
    v6[30] ^= 1;
    assert_eq!(bad(&v6), ["tcp.bad_checksum"]);
}

#[test]
fn zeros_are_not_right() {
    // Their checksum is 0xffff.
    let mut message = signed(vec![0; 12], 2, &[]);
    assert_eq!(bad(&v4(1, &message)), NONE);
    message.fill(0);
    assert_eq!(bad(&v4(1, &message)), ["icmp.bad_checksum"]);
}

#[test]
fn datagrams_can_do_without() {
    let mut datagram = udp_to(&V4, 9, b"hello");
    datagram[6..8].fill(0);
    assert_eq!(bad(&v4(17, &datagram)), NONE);
    // One that happens to be zero is sent as 0xffff.
    let filler = (0..=u16::MAX)
        .map(|n| udp_to(&V4, 9, &n.to_be_bytes()))
        .find(|datagram| datagram[6..8] == [0, 0]);
    let mut datagram = filler.unwrap();
    datagram[6..8].fill(0xff);
    assert_eq!(bad(&v4(17, &datagram)), NONE);
}

#[test]
fn missing_bytes_leave_it_open() {
    for good in [
        v4(6, &tcp_to(&V4, &[7; 100])),
        v4(17, &udp_to(&V4, 9, &[7; 100])),
        v6(6, &tcp_to(&V6, &[7; 100])),
        v4(1, &signed(vec![8; 100], 2, &[])),
    ] {
        let mut cut = packet(1, &good[..good.len() - 10], Checksums::Final);
        cut.original_len += 10;
        assert_eq!(run(&[cut], builder()), NONE);
        // What was added on the way does not count.
        assert_eq!(bad(&[&good[..], &[1; 6]].concat()), NONE);
    }
}

#[test]
fn without_a_length_nobody_knows_where_it_ends() {
    let padded = [&tcp_to(&V4, b"hello")[..], &[1; 6]].concat();
    let mut data = v4(6, &padded);
    assert_eq!(bad(&data), ["tcp.bad_checksum"]);
    data[2..4].fill(0);
    assert_eq!(bad(&data), ["ipv4.bad_checksum"]);
    let mut data = v6(6, &padded);
    data[4..6].fill(0);
    assert_eq!(bad(&data), NONE);
}

#[test]
fn unfinished_ones_are_not_wrong() {
    let whole = tcp_to(&V4, b"hello");
    // With the length or without, as the card may split the segment.
    for len in [whole.len(), 0] {
        let mut segment = whole.clone();
        let start = add(&pseudo(&V4, 6, len)).to_be_bytes();
        segment[16..18].copy_from_slice(&start);
        let data = v4(6, &segment);
        assert_eq!(bad(&data), NONE);
        assert_eq!(bad_if(&data, Checksums::Unfinished), NONE);
        // Anyone could send this, so it counts if the source knows.
        assert_eq!(bad_if(&data, Checksums::Final), ["tcp.bad_checksum"]);
    }
    let mut segment = whole;
    segment[16] ^= 1;
    let data = v4(6, &segment);
    assert_eq!(bad(&data), ["tcp.bad_checksum"]);
    assert_eq!(bad_if(&data, Checksums::Unfinished), NONE);
    assert_eq!(bad_if(&data, Checksums::Verified), NONE);
    // Only of the outer packet does a network card know.
    let vxlan = [&[8, 0, 0, 0, 0, 0, 1, 0][..], &[2; 12], &[8, 0], &data].concat();
    let mut tunnel = udp_to(&V4, 4789, &vxlan);
    assert_eq!(bad(&v4(17, &tunnel)), ["tcp.bad_checksum"]);
    tunnel[6] ^= 1;
    let data = v4(17, &tunnel);
    assert_eq!(bad(&data), ["udp.bad_checksum", "tcp.bad_checksum"]);
    assert_eq!(bad_if(&data, Checksums::Verified), ["tcp.bad_checksum"]);
}

#[test]
fn fragments_count_once_together() {
    let good = udp_to(&V4, 9, &[7; 100]);
    let mut wrong = good.clone();
    wrong[50] ^= 1;
    for (datagram, expected) in [(good, vec![]), (wrong, vec!["udp.bad_checksum"])] {
        let pieces = [
            v4_piece(17, 0x2000, &[], &datagram[..64]),
            v4_piece(17, 8, &[], &datagram[64..]),
        ];
        let packets = [1, 2].map(|n| packet(n, &pieces[n as usize - 1], Checksums::Final));
        assert_eq!(run(&packets, builder().defragment()), expected);
        // The first alone says nothing.
        assert_eq!(run(&packets[..1], builder().defragment()), NONE);
    }
}

#[test]
fn a_first_fragment_that_stays_alone_leaves_it_open() {
    let datagram = udp_to(&V4, 9, &[7; 100]);
    let piece = v4_piece(17, 0x2000, &[], &datagram[..64]);
    // With more than was captured, it cannot be put back, only looked at.
    let longer = [&piece[..], &[0; 8]].concat();
    for data in [&piece, &longer] {
        assert_eq!(bad(data), NONE);
    }
    let mut cut = packet(1, &piece[..60], Checksums::Final);
    cut.original_len += 24;
    assert_eq!(run(&[cut], builder()), NONE);
}

#[test]
fn quotes_do_not_count() {
    let mut segment = tcp_to(&V4, b"hello");
    segment[16] ^= 1;
    let error = [&[3, 1, 0, 0, 0, 0, 0, 0][..], &v4(6, &segment)].concat();
    assert_eq!(bad(&v4(1, &signed(error, 2, &[]))), NONE);
}

#[test]
fn other_addresses_than_usual_leave_it_open() {
    // For a last stop, or a sender, that the IP header does not have.
    let other = tcp_to(&[9; 8], b"hello");
    assert_eq!(bad(&v4(6, &other)), ["tcp.bad_checksum"]);
    let route = |next| [1, 131, 7, next, 9, 9, 9, 9];
    assert_eq!(bad(&v4_piece(6, 0, &route(4), &other)), NONE);
    let there = v4_piece(6, 0, &route(8), &other);
    assert_eq!(bad(&there), ["tcp.bad_checksum"]);

    let other = tcp_to(&[9; 32], b"hello");
    let with = |kind, header: &[u8]| v6(kind, &[header, &other].concat());
    let route = |left| [&[6, 2, 0, left, 0, 0, 0, 0][..], &[9; 16]].concat();
    assert_eq!(bad(&with(43, &route(1))), NONE);
    assert_eq!(bad(&with(43, &route(0))), ["tcp.bad_checksum"]);
    // After two bytes of padding.
    let home = [&[6, 2, 1, 0, 201, 16][..], &[9; 16], &[1, 0]].concat();
    assert_eq!(bad(&with(60, &home)), NONE);
    let padding = [6, 0, 1, 4, 0, 0, 0, 0];
    assert_eq!(bad(&with(60, &padding)), ["tcp.bad_checksum"]);
}

#[test]
fn odd_options_do_no_harm() {
    let segment = tcp_to(&V4, b"hello");
    for options in [[7, 0, 0, 0], [7, 1, 0, 0], [7, 2, 7, 255], [1, 1, 1, 131]] {
        assert_eq!(bad(&v4_piece(6, 0, &options, &segment)), NONE);
    }
}

#[test]
fn workers_agree() {
    let datas: Vec<Vec<u8>> = (0..60u8)
        .map(|n| {
            let addresses = [10, 0, 0, n, 10, 0, 0, 2];
            let mut data = v4(6, &tcp_to(&addresses, &[n; 30]));
            data[15] = n;
            data[50] ^= u8::from(n % 3 == 0);
            data
        })
        .collect();
    let packets: Vec<_> = (1..)
        .zip(&datas)
        .map(|(number, data)| packet(number, data, Checksums::Unknown))
        .collect();
    let mola = Mola::new(registry())
        .on(tcp::BAD_CHECKSUM, |log: &mut Vec<u64>, event| {
            log.push(event.packet);
        })
        .parallel(3, flow_keys())
        .unwrap();
    let states = mola.run(packets, |_| Vec::new()).unwrap();
    let mut found: Vec<u64> = states.into_iter().flatten().collect();
    found.sort_unstable();
    assert_eq!(found, (1..=60).step_by(3).collect::<Vec<_>>());
}
