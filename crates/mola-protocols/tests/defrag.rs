//! Putting IPv4 and IPv6 fragments back together, through `Mola`.

#![allow(unsafe_code)] // Counting allocations takes a custom allocator.

mod common;
use common::{One, one};

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::time::Duration;

use common::{Event, EventKind, keep_layers, layers, names};
use mola_core::*;
use mola_protocols::ipv6_ext::Ipv6Fragment;
use mola_protocols::{ipv4, ipv6::Ipv6, udp};

thread_local! {
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

struct Counting;

// SAFETY: defers to the system allocator for everything but the count.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.set(ALLOCATIONS.get() + 1);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// A UDP datagram of 40 bytes: header, then 32 bytes of data.
fn datagram() -> Vec<u8> {
    let mut data = Vec::new();
    for number in [50000u16, 55, 40, 0] {
        data.extend(number.to_be_bytes());
    }
    data.extend((0..32).map(|n| b'a' + n));
    data
}

/// IPv4 fragments of `payload`, cut at the given offsets.
fn v4_fragments(id: u16, payload: &[u8], cuts: &[usize]) -> Vec<Vec<u8>> {
    pieces(payload, cuts)
        .map(|(offset, more, piece)| {
            let flags = (offset / 8) as u16 | if more { 0x2000 } else { 0 };
            let mut packet = vec![0x45, 0];
            packet.extend((20 + piece.len() as u16).to_be_bytes());
            packet.extend(id.to_be_bytes());
            packet.extend(flags.to_be_bytes());
            packet.extend([64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
            packet.extend(piece);
            packet
        })
        .collect()
}

/// IPv6 packets with fragment headers, cut at the given offsets.
fn v6_fragments(id: u32, payload: &[u8], cuts: &[usize]) -> Vec<Vec<u8>> {
    pieces(payload, cuts)
        .map(|(offset, more, piece)| {
            let mut header = vec![17, 0];
            header.extend((offset as u16 | u16::from(more)).to_be_bytes());
            header.extend(id.to_be_bytes());
            header.extend(piece);
            let mut packet = vec![0x60, 0, 0, 0];
            packet.extend((header.len() as u16).to_be_bytes());
            packet.extend([44, 64]);
            packet.extend([0x20, 1, 0xd, 0xb8].iter().chain(&[0; 11]).chain(&[1]));
            packet.extend([0x20, 1, 0xd, 0xb8].iter().chain(&[0; 11]).chain(&[2]));
            packet.extend(header);
            packet
        })
        .collect()
}

/// Each piece's offset, whether more follow, and its bytes.
fn pieces<'a>(
    payload: &'a [u8],
    cuts: &'a [usize],
) -> impl Iterator<Item = (usize, bool, &'a [u8])> + 'a {
    let starts = std::iter::once(0).chain(cuts.iter().copied());
    let ends = cuts.iter().copied().chain(std::iter::once(payload.len()));
    starts
        .zip(ends)
        .map(move |(start, end)| (start, end < payload.len(), &payload[start..end]))
}

fn engine() -> One<Vec<Event>> {
    let builder = keep_layers(mola_protocols::registry());
    builder.build().unwrap()
}

/// Analyzes packets in turn, one second apart, and returns all events.
fn run(engine: &mut One<Vec<Event>>, link_type: LinkType, packets: &[Vec<u8>]) -> Vec<Event> {
    for (i, data) in packets.iter().enumerate() {
        let packet = Packet {
            number: i as u64 + 1,
            timestamp: Some(Timestamp::from_nanos(i as i64 * 1_000_000_000)),
            link_type,
            interface: 0,
            original_len: data.len() as u32,
            checksums: Checksums::Unknown,
            data,
        };
        engine.process(&packet);
    }
    std::mem::take(engine.state_mut())
}

fn kinds(events: &[Event]) -> Vec<EventKind> {
    events.iter().map(|e| e.kind.clone()).collect()
}

/// The layers found in reassembled payloads.
fn reassembled(events: &[Event]) -> Vec<EventKind> {
    let inside = |e: &&Event| matches!(e.origin, Origin::Reassembled(_));
    events
        .iter()
        .filter(inside)
        .map(|e| e.kind.clone())
        .collect()
}

fn discards(events: &[Event]) -> Vec<DiscardReason> {
    let reason = |e: &Event| match e.kind {
        EventKind::Discarded(discard) => Some(discard.reason),
        _ => None,
    };
    events.iter().filter_map(reason).collect()
}

#[test]
fn ipv4_fragments_in_any_order_are_put_together() {
    let fragments = v4_fragments(7, &datagram(), &[16, 32]);
    for order in [&[0, 1, 2][..], &[2, 0, 1], &[1, 2, 0], &[1, 1, 0, 2]] {
        let packets: Vec<_> = order.iter().map(|&i| fragments[i].clone()).collect();
        let events = run(&mut engine(), LinkType::IPV4, &packets);
        let inside = reassembled(&events);
        assert_eq!(names(&inside), ["udp"], "{order:?}");
        let udp = layers(&inside)[0];
        assert_eq!(udp.value(udp::DST_PORT), Some(55u8.into()));
        assert_eq!(udp.value(udp::LENGTH), Some(40u8.into()));
        let rest = EventKind::Undissected {
            reason: UndissectedReason::NoDissector,
            offset: 8,
            len: 32,
        };
        assert_eq!(inside[1], rest);
        // Every fragment is still reported as one.
        let fragment = |e: &EventKind| {
            matches!(
                e,
                EventKind::Undissected {
                    reason: UndissectedReason::Fragment,
                    ..
                }
            )
        };
        assert_eq!(
            kinds(&events).iter().filter(|e| fragment(e)).count(),
            order.len()
        );
        assert!(discards(&events).is_empty());
    }
}

#[test]
fn reassembled_bytes_lead_back_to_their_packets() {
    let fragments = v4_fragments(7, &datagram(), &[16, 32]);
    let packets = [
        fragments[2].clone(),
        fragments[0].clone(),
        fragments[1].clone(),
    ];
    let events = run(&mut engine(), LinkType::IPV4, &packets);
    let last = events
        .iter()
        .find(|e| matches!(e.origin, Origin::Reassembled(_)))
        .unwrap();
    assert_eq!(last.packet, 3, "the packet that completed it");
    let Origin::Reassembled(pieces) = &last.origin else {
        unreachable!()
    };
    let piece = |packet, start, len| Piece {
        packet,
        offset: 20,
        start,
        len,
    };
    assert_eq!(
        pieces[..],
        [piece(2, 0, 16), piece(3, 16, 16), piece(1, 32, 8)]
    );
}

#[test]
fn ipv6_fragments_are_put_together() {
    let fragments = v6_fragments(0x1234_5678, &datagram(), &[24]);
    let events = run(
        &mut engine(),
        LinkType::IPV6,
        &[fragments[1].clone(), fragments[0].clone()],
    );
    let inside = reassembled(&events);
    assert_eq!(names(&inside), ["udp"]);
    assert_eq!(
        layers(&inside)[0].value(udp::SRC_PORT),
        Some(50000u16.into())
    );
    assert_eq!(engine().fragment_stats(), ReassemblyStats::default());
}

#[test]
fn fragments_of_different_packets_stay_apart() {
    let mut other = datagram();
    other[3] = 54;
    let a = v4_fragments(7, &datagram(), &[16]);
    let b = v4_fragments(8, &other, &[16]);
    let packets = [a[0].clone(), b[0].clone(), b[1].clone(), a[1].clone()];
    let events = run(&mut engine(), LinkType::IPV4, &packets);
    let inside = reassembled(&events);
    let ports: Vec<_> = layers(&inside)
        .iter()
        .map(|l| l.value(udp::DST_PORT).unwrap().into_owned())
        .collect();
    assert_eq!(ports, [54u8.into(), 55u8.into()]);
}

#[test]
fn conflicting_fragments_are_refused() {
    let fragments = v4_fragments(7, &datagram(), &[16]);
    let mut forged = v4_fragments(7, &[b'X'; 24], &[16]);
    // Covers the same bytes as the first fragment, with different ones.
    forged[0].truncate(20 + 16);
    let packets = [
        fragments[0].clone(),
        forged[0].clone(),
        fragments[1].clone(),
    ];
    let mut engine = engine();
    let events = run(&mut engine, LinkType::IPV4, &packets);
    assert_eq!(discards(&events), [DiscardReason::Conflict]);
    assert!(reassembled(&events).is_empty());
    assert_eq!(engine.fragment_stats().conflicts, 1);
}

#[test]
fn quoted_fragments_change_nothing() {
    let fragments = v4_fragments(7, &datagram(), &[16]);
    let forged = v4_fragments(7, &[b'X'; 40], &[16]);
    // An ICMP error quoting a forged first fragment, between the real ones.
    let mut error = vec![3, 3, 0, 0, 0, 0, 0, 0];
    error.extend(&forged[0]);
    let mut icmp = vec![0x45, 0];
    icmp.extend((20 + error.len() as u16).to_be_bytes());
    icmp.extend([0, 0, 0, 0, 64, 1, 0, 0, 10, 0, 0, 9, 10, 0, 0, 1]);
    icmp.extend(error);
    let packets = [fragments[0].clone(), icmp, fragments[1].clone()];
    let events = run(&mut engine(), LinkType::IPV4, &packets);
    assert!(discards(&events).is_empty());
    assert_eq!(names(&reassembled(&events)), ["udp"]);
}

#[test]
fn missing_fragments_time_out() {
    let fragments = v4_fragments(7, &datagram(), &[16]);
    let unrelated = v4_fragments(1, &datagram(), &[]).remove(0);
    let mut packets = vec![fragments[0].clone()];
    // One second apart, so the 32nd packet comes after 31 seconds.
    packets.extend(std::iter::repeat_n(unrelated, 31));
    let mut engine = engine();
    let events = run(&mut engine, LinkType::IPV4, &packets);
    let discard = events
        .iter()
        .find(|e| matches!(e.kind, EventKind::Discarded(_)))
        .unwrap();
    assert_eq!(discard.packet, 32);
    let EventKind::Discarded(discard) = discard.kind else {
        unreachable!()
    };
    assert_eq!(
        (discard.reason, discard.protocol, discard.first_packet),
        (DiscardReason::Timeout, ipv4::IPV4, 1)
    );
    assert_eq!((discard.fragments, discard.bytes), (1, 16));

    // Time also passes without packets.
    let mut engine = self::engine();
    run(&mut engine, LinkType::IPV4, &[fragments[0].clone()]);
    engine.tick(Timestamp::from_nanos(31_000_000_000));
    assert_eq!(discards(engine.state()), [DiscardReason::Timeout]);
    assert_eq!(engine.fragment_stats().open, 0);
}

#[test]
fn ipv6_waits_longer_than_ipv4() {
    let v4 = v4_fragments(7, &datagram(), &[16]).remove(0);
    let v6 = v6_fragments(7, &datagram(), &[24]).remove(0);
    let timed_out = |seconds: i64| {
        let mut engine = engine();
        for (data, link_type) in [(&v4, LinkType::IPV4), (&v6, LinkType::IPV6)] {
            let packet = Packet {
                number: 1,
                timestamp: Some(Timestamp::from_nanos(0)),
                link_type,
                interface: 0,
                original_len: data.len() as u32,
                checksums: Checksums::Unknown,
                data,
            };
            engine.process(&packet);
        }
        engine.tick(Timestamp::from_nanos(seconds * 1_000_000_000));
        let gone = |e: &Event| match e.kind {
            EventKind::Discarded(discard) => Some(discard.protocol.name()),
            _ => None,
        };
        engine.state().iter().filter_map(gone).collect::<Vec<_>>()
    };
    assert_eq!(timed_out(31), ["ipv4"]);
    assert_eq!(timed_out(61), ["ipv4", "ipv6_fragment"]);
}

#[test]
fn limits_are_settings() {
    let limits = ReassemblyLimits {
        payloads: 1,
        timeout: Some(Duration::from_secs(1)),
        ..ReassemblyLimits::default()
    };
    let a = v4_fragments(7, &datagram(), &[16]);
    let b = v4_fragments(8, &datagram(), &[16]);
    let builder = keep_layers(mola_protocols::registry()).fragment_limits(limits);
    let mut engine = builder.build().unwrap();
    let events = run(&mut engine, LinkType::IPV4, &[a[0].clone(), b[0].clone()]);
    assert_eq!(discards(&events), [DiscardReason::Evicted]);
    let stats = engine.fragment_stats();
    assert_eq!((stats.open, stats.bytes_held, stats.evicted), (1, 16, 1));
}

#[test]
fn stopping_below_the_payload_skips_reassembly() {
    let fragments = v4_fragments(7, &datagram(), &[16]);
    let builder = keep_layers(mola_protocols::registry()).stop_after([ipv4::IPV4]);
    let mut engine = builder.build().unwrap();
    let events = run(&mut engine, LinkType::IPV4, &fragments);
    assert_eq!(events.len(), 2, "a layer each, and nothing left over");
    assert_eq!(engine.fragment_stats(), ReassemblyStats::default());
}

#[test]
fn fragments_cut_short_by_the_capture_are_left_apart() {
    let mut fragments = v4_fragments(7, &datagram(), &[16]);
    fragments[1].truncate(20 + 4);
    let mut engine = engine();
    let events = run(&mut engine, LinkType::IPV4, &fragments);
    assert!(reassembled(&events).is_empty());
    assert!(discards(&events).is_empty());
    assert_eq!(
        engine.fragment_stats().open,
        1,
        "still waiting for the whole last piece"
    );
}

#[test]
fn reassembly_allocates_nothing_once_warmed_up() {
    let mut mola = one(
        Mola::new(mola_protocols::registry()),
        Tap::new(0).graph(|g| {
            fn count(count: &mut i32, _: &mut Notice<'_, Layer<'_>>) {
                *count += 1;
            }
            g.start(ipv4::Ipv4).then(udp::Udp).on(udp::LAYER, count);
            g.start(Ipv6)
                .maybe(Ipv6Fragment)
                .then(udp::Udp)
                .on(udp::LAYER, count);
        }),
    )
    .unwrap();
    let mut sets = Vec::new();
    for id in 0..50u16 {
        sets.push(v4_fragments(id, &datagram(), &[16, 32]));
        sets.push(v6_fragments(u32::from(id), &datagram(), &[24]));
    }
    let round = |mola: &mut One<i32>| {
        let before = ALLOCATIONS.get();
        for set in &sets {
            let link_type = if set[0][0] >> 4 == 4 {
                LinkType::IPV4
            } else {
                LinkType::IPV6
            };
            for data in set.iter().rev() {
                let packet = Packet {
                    number: 1,
                    timestamp: Some(Timestamp::from_nanos(0)),
                    link_type,
                    interface: 0,
                    original_len: data.len() as u32,
                    checksums: Checksums::Unknown,
                    data,
                };
                mola.process(&packet);
            }
        }
        ALLOCATIONS.get() - before
    };
    round(&mut mola);
    assert_eq!(round(&mut mola), 0);
    assert_eq!(mola.finish(), 200);
}
