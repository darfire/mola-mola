//! Events about what is unusual in a TCP connection.

use common::{Pair, distribution_keys, pair};
use mola_core::*;
use mola_protocols::{ipv4::Ipv4, registry, tcp};

mod common;

const SYN: u8 = 0x02;
const ACK: u8 = 0x10;
const RST: u8 = 0x04;

/// A segment from the client, or from the server, with room for `window` bytes.
fn segment(reply: bool, seq: u32, flags: u8, window: u16, data: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x45, 0];
    packet.extend((40 + data.len() as u16).to_be_bytes());
    packet.extend([0, 1, 0x40, 0, 64, 6, 0, 0]);
    let (src, dst, from, to) = match reply {
        true => (80u16, 40000u16, 2, 1),
        false => (40000, 80, 1, 2),
    };
    packet.extend([10, 0, 0, from, 10, 0, 0, to]);
    packet.extend(src.to_be_bytes());
    packet.extend(dst.to_be_bytes());
    packet.extend(seq.to_be_bytes());
    packet.extend([0, 0, 0, 0, 0x50, flags]);
    packet.extend(window.to_be_bytes());
    packet.extend([0, 0, 0, 0]);
    packet.extend(data);
    packet
}

fn packets(datas: &[Vec<u8>]) -> Vec<Packet<'_>> {
    let numbered = (1..).zip(datas);
    numbered
        .map(|(number, data)| Packet {
            number,
            timestamp: None,
            link_type: LinkType::IPV4,
            interface: 0,
            original_len: data.len() as u32,
            checksums: Checksums::Unknown,
            data,
        })
        .collect()
}

type Log = Vec<String>;

/// The packet and the side that an event is about.
fn at<T>(notice: &Notice<'_, T>, direction: Direction) -> String {
    let sender = notice.connection().unwrap().side(direction);
    format!("{} {sender}", notice.packet)
}

/// TCP over IPv4, its node set up by `setup`.
fn graph<C: 'static>(
    setup: impl for<'g> FnOnce(Node<'g, C, tcp::Tcp>) -> Node<'g, C, tcp::Tcp>,
) -> impl FnOnce(&GraphBuilder<C>) {
    move |g| {
        g.start(Ipv4).then_with(tcp::Tcp, setup);
    }
}

fn everything() -> Pair<Log> {
    pair(registry(), Default::default()).graph(graph(|n| {
        n.on(tcp::STREAM_RETRANSMISSION, |log: &mut Log, e| {
            log.push(format!(
                "{}: {} again at {}",
                at(e, e.direction),
                e.len,
                e.offset
            ));
        })
        .on(tcp::STREAM_OUT_OF_ORDER, |log, e| {
            let at = at(e, e.direction);
            log.push(format!(
                "{at}: {} at {}, early by {}",
                e.len, e.offset, e.ahead
            ));
        })
        .on(tcp::STREAM_CONFLICT, |log, e| {
            let text = |bytes| String::from_utf8_lossy(bytes).into_owned();
            let (kept, dropped) = (text(&e.kept), text(&e.dropped));
            log.push(format!(
                "{}: {kept} not {dropped} at {}",
                at(e, e.direction),
                e.offset
            ));
        })
        .on(tcp::ZERO_WINDOW, |log, e| {
            assert_eq!(e.value(tcp::WINDOW), Some(0u8.into()));
            assert_eq!(e.bytes, [0, 0]);
            let source = e.value(tcp::SRC_PORT).unwrap();
            log.push(format!("{} from {source}: zero window", e.packet));
        })
    }))
}

fn conversation() -> Vec<Vec<u8>> {
    vec![
        // A zero window says nothing yet while opening.
        segment(false, 0, SYN, 0, b""),
        segment(true, 0, SYN | ACK, 100, b""),
        segment(false, 1, ACK, 100, b"hello"),
        segment(false, 1, ACK, 100, b"hello"),
        segment(true, 3, ACK, 100, b"cd"),
        segment(true, 2, ACK, 0, b"bCd"),
        segment(true, 1, ACK, 100, b"a"),
        segment(false, 6, RST, 0, b""),
    ]
}

#[test]
fn each_finding_is_an_event() {
    let mut mola = everything().build().unwrap();
    let datas = conversation();
    packets(&datas).iter().for_each(|p| mola.process(p));
    let stats = mola.connection_stats();
    assert_eq!((stats.retransmitted_bytes, stats.conflicts), (5 + 2, 1));
    assert_eq!(
        mola.finish(),
        [
            "4 10.0.0.1:40000: 5 again at 0",
            "5 10.0.0.2:80: 2 at 2, early by 2",
            "6 10.0.0.2:80: cd not Cd at 2",
            "6 10.0.0.2:80: 2 again at 2",
            "6 10.0.0.2:80: 3 at 1, early by 1",
            "6 from 80: zero window",
        ]
    );
}

#[test]
fn one_finding_alone_is_enough_to_follow_streams() {
    let datas = conversation();
    let count = |mola: Pair<usize>| {
        let mut mola = mola.build().unwrap();
        packets(&datas).iter().for_each(|p| mola.process(p));
        (mola.connection_stats().started, mola.finish())
    };
    fn mola(
        setup: impl for<'g> FnOnce(Node<'g, usize, tcp::Tcp>) -> Node<'g, usize, tcp::Tcp>,
    ) -> Pair<usize> {
        pair(registry(), Default::default()).graph(graph(setup))
    }
    assert_eq!(
        count(mola(|n| n.on(tcp::STREAM_RETRANSMISSION, |n, _| *n += 1))),
        (1, 2)
    );
    assert_eq!(
        count(mola(|n| n.on(tcp::STREAM_OUT_OF_ORDER, |n, _| *n += 1))),
        (1, 2)
    );
    assert_eq!(
        count(mola(|n| n.on(tcp::STREAM_CONFLICT, |n, _| *n += 1))),
        (1, 1)
    );
    // This one is about a packet, and follows nothing.
    assert_eq!(
        count(mola(|n| n.on(tcp::ZERO_WINDOW, |n, _| *n += 1))),
        (0, 1)
    );
}

#[test]
fn workers_agree_on_findings() {
    let datas = conversation();
    let workers = everything().parallel(3, distribution_keys()).unwrap();
    let logs = workers
        .run(&mut MemoryCapture::new(packets(&datas)))
        .unwrap()
        .states;
    assert_eq!(logs.concat().len(), 6);
}
