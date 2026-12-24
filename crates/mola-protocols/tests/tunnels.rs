//! The application decides how to read streams, and what is in tunnels.

use mola_core::*;

mod common;
use common::{Pair, pair};
use mola_protocols::{http, registry, tls};

const ACK: u8 = 0x10;

/// What the client sent, or the server.
#[derive(Clone, Copy)]
enum Part<'a> {
    Client(&'a [u8]),
    Server(&'a [u8]),
}
use Part::*;

/// The packets of a conversation, with at most `size` bytes in each.
fn packets(port: u16, parts: &[Part<'_>], size: usize) -> Vec<Vec<u8>> {
    let mut next = [1u32; 2];
    let mut packets = Vec::new();
    for part in parts {
        let (side, from, to, ports, data) = match *part {
            Client(data) => (0, 1, 2, [40000, port], data),
            Server(data) => (1, 2, 1, [port, 40000], data),
        };
        for piece in data.chunks(size) {
            let mut packet = vec![0x45, 0];
            packet.extend((40 + piece.len() as u16).to_be_bytes());
            packet.extend([0, 1, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, from, 10, 0, 0, to]);
            packet.extend(ports.map(u16::to_be_bytes).concat());
            packet.extend(next[side].to_be_bytes());
            packet.extend([0, 0, 0, 0, 0x50, ACK, 0x20, 0, 0, 0, 0, 0]);
            packet.extend(piece);
            next[side] += piece.len() as u32;
            packets.push(packet);
        }
    }
    packets
}

type Log = Vec<String>;

fn log(log: &mut Log, event: &mut Notice<'_, ProtocolEvent<'_>>) {
    let Origin::Stream { direction, place } = &event.origin else {
        panic!("not from a stream: {:?}", event.origin);
    };
    let side = match direction {
        Direction::FromInitiator => "<",
        Direction::FromResponder => ">",
    };
    let target = event.value(http::TARGET);
    let target = target.map_or(String::new(), |target| format!(" {target}"));
    log.push(format!("{side}{} {}{target}", place.start, event.id));
}

fn unrecognized(log: &mut Log, data: &mut Notice<'_, StreamData<'_>>) {
    let text = String::from_utf8_lossy(&data.bytes);
    log.push(format!("{} unrecognized {text}", data.offset));
}

fn run(builder: Pair<Log>, port: u16, parts: &[Part<'_>], size: usize) -> (Log, Stats) {
    let mut mola = builder.build().unwrap();
    for (number, data) in (1..).zip(&packets(port, parts, size)) {
        mola.process(&Packet {
            number,
            timestamp: None,
            link_type: LinkType::IPV4,
            interface: 0,
            original_len: data.len() as u32,
            checksums: Checksums::Unknown,
            data,
        });
    }
    let stats = mola.stats();
    (mola.finish(), stats)
}

fn everything() -> Pair<Log> {
    pair(registry(), Default::default())
        .on(http::REQUEST, log)
        .on(http::RESPONSE, log)
        .on(http::TUNNEL, log)
        .on(tls::RECORD, log)
        .on(STREAM_UNRECOGNIZED, unrecognized)
}

fn guessing() -> Pair<Log> {
    everything().on(http::TUNNEL, |_, tunnel| tunnel.read_as(Guess))
}

const CONNECT: &[u8] = b"CONNECT a:443 HTTP/1.1\r\n\r\n";
const YES: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n";
const NO: &[u8] = b"HTTP/1.1 407 Who?\r\nContent-Length: 0\r\n\r\n";
const HELLO: &[u8] = b"\x16\x03\x01\x00\x05\x01\x00\x00\x01a";
const ANSWER: &[u8] = b"\x16\x03\x03\x00\x05\x02\x00\x00\x01a";

const OPENED: [&str; 3] = [
    "<0 http.request a:443",
    ">0 http.response",
    "<0 http.tunnel a:443",
];

#[test]
fn a_guess_finds_what_is_inside() {
    let parts = [Client(CONNECT), Server(YES), Client(HELLO), Server(ANSWER)];
    let found = run(guessing(), 80, &parts, 1400).0;
    assert_eq!(found[..3], OPENED);
    // Places still count from the start of the stream.
    assert_eq!(found[3..], ["<26 tls.record", ">19 tls.record"]);
    for size in [1, 3, 7] {
        let (split, stats) = run(guessing(), 80, &parts, size);
        assert_eq!(split, found, "in pieces of {size}");
        assert_eq!(stats.connections.buffered_bytes, 0);
    }
}

#[test]
fn nothing_is_read_unless_asked() {
    let parts = [Client(CONNECT), Server(YES), Client(HELLO), Server(ANSWER)];
    assert_eq!(run(everything(), 80, &parts, 1400).0, OPENED);
    let builder = pair(registry(), Default::default()).on(tls::RECORD, log);
    assert!(run(builder, 80, &parts, 1400).0.is_empty());
}

#[test]
fn the_application_can_choose() {
    let choosing = || {
        everything().on(http::TUNNEL, |_, tunnel| {
            match tunnel.value(http::TARGET) == Some("a:443".into()) {
                true => tunnel.read_as(tls::TLS),
                false => tunnel.read_as(ProtocolId::new("unheard_of")),
            }
        })
    };
    // Other bytes than a guess would take for TLS.
    let odd = b"\x16\x03\x01\x00\x01a";
    let found = run(
        choosing(),
        80,
        &[Client(CONNECT), Server(YES), Client(odd)],
        9,
    );
    assert_eq!(found.0[3..], ["<26 tls.record"]);
    let other = b"CONNECT b:1 HTTP/1.1\r\n\r\n";
    let parts = [Client(other), Server(YES), Client(b"hi")];
    let found = run(choosing(), 80, &parts, 1400).0;
    assert_eq!(found[3..], ["24 unrecognized hi"]);
}

#[test]
fn a_guess_can_find_nothing() {
    let parts = [
        Client(CONNECT),
        Server(YES),
        Server(b"220 ready\r\n"),
        Client(b"SSH-2.0-y\r\n"),
    ];
    let found = run(guessing(), 80, &parts, 1400).0;
    assert_eq!(found[3..], ["19 unrecognized 220 ready\r\n"], "once");
    // Known, but nobody wants to see it.
    let builder = pair(registry(), Default::default())
        .on(http::TUNNEL, |_, tunnel| tunnel.read_as(Guess))
        .on(STREAM_UNRECOGNIZED, unrecognized);
    let parts = [Client(CONNECT), Server(YES), Client(HELLO)];
    assert!(run(builder, 80, &parts, 1400).0.is_empty());
}

#[test]
fn bytes_that_came_early_are_not_lost() {
    // Together with the answer, or before it.
    let both = [YES, ANSWER].concat();
    for size in [1, 7, 1400] {
        let parts = [Client(CONNECT), Client(HELLO), Server(&both)];
        let (found, stats) = run(guessing(), 80, &parts, size);
        assert_eq!(found[..3], OPENED);
        assert_eq!(found[3..], ["<26 tls.record", ">19 tls.record"], "{size}");
        assert_eq!(
            (stats.errors, stats.connections.buffered_bytes),
            (vec![], 0)
        );
    }
}

#[test]
fn only_if_the_proxy_agrees() {
    let retry = b"CONNECT b:1 HTTP/1.1\r\n\r\n";
    let parts = [Client(CONNECT), Server(NO), Client(retry), Server(YES)];
    let found = run(guessing(), 80, &parts, 1400).0;
    let tunnels: Vec<_> = found.iter().filter(|e| e.contains("tunnel")).collect();
    assert_eq!(tunnels, ["<26 http.tunnel b:1"]);
    // Two at once: whose answer it is would be a guess.
    let parts = [Client(CONNECT), Client(retry), Server(NO), Server(YES)];
    let found = run(guessing(), 80, &parts, 1400).0;
    assert_eq!(found.last().unwrap(), ">40 http.tunnel");
}

#[test]
fn tunnels_in_tunnels() {
    let parts = [
        Client(CONNECT),
        Server(YES),
        Client(CONNECT),
        Server(YES),
        Client(HELLO),
    ];
    let found = run(guessing(), 80, &parts, 1400).0;
    assert_eq!(found.len(), 7);
    assert_eq!(found[5..], ["<26 http.tunnel a:443", "<52 tls.record"]);
    // Not without end.
    let parts = [Client(CONNECT), Server(YES)].repeat(100);
    let found = run(guessing(), 80, &parts, 1400).0;
    let tunnels = found.iter().filter(|event| event.contains("tunnel"));
    assert_eq!(tunnels.count(), MAX_LAYERS);
}

#[test]
fn connections_can_be_read_as_something_else() {
    let parts = [Client(HELLO), Server(ANSWER)];
    let records = ["<0 tls.record", ">0 tls.record"];
    // The port says HTTP, but it clearly is something else.
    assert_eq!(run(everything(), 80, &parts, 1400).0, records);
    // Not clear enough to doubt the port.
    let other = [Client(b"what"), Server(b"ever")];
    assert!(run(everything(), 80, &other, 1400).0.is_empty());
    for choice in [Guess, tls::TLS.into()] {
        let builder = everything().on(CONNECTION_START, move |_, start| start.read_as(choice));
        assert_eq!(run(builder, 80, &parts, 1400).0, records);
    }
    // Without any event of a protocol.
    let builder = pair(registry(), Default::default())
        .on(CONNECTION_START, |_, start| start.read_as(Guess))
        .on(STREAM_UNRECOGNIZED, unrecognized);
    let found = run(builder, 80, &[Client(b"what"), Server(b"ever")], 1400).0;
    assert_eq!(found, ["0 unrecognized what"]);
}

#[test]
fn a_panic_in_a_callback_is_caught() {
    let builder = guessing()
        .on(STREAM_UNRECOGNIZED, |_, _| panic!("on purpose"))
        .on(PANICKED, |log: &mut Log, what| {
            log.push(what.message.clone())
        });
    let parts = [Client(CONNECT), Server(YES), Client(b"hi")];
    let found = run(builder, 80, &parts, 1400).0;
    assert_eq!(found[3..], ["26 unrecognized hi", "on purpose"]);
}

/// How the bytes are divided is up to the network.
#[test]
fn a_guess_waits_for_enough() {
    let parts = [Client(CONNECT), Server(YES), Client(HELLO), Server(ANSWER)];
    for size in [1, 2, 3, 1400] {
        let (found, stats) = run(guessing(), 80, &parts, size);
        assert_eq!(found[3..], ["<26 tls.record", ">19 tls.record"], "{size}");
        assert_eq!(stats.connections.buffered_bytes, 0);
    }
    // Like the start of a request, until it is not.
    let parts = [
        Client(CONNECT),
        Server(YES),
        Client(b"P"),
        Client(b"O"),
        Client(b"NG"),
    ];
    let (found, stats) = run(guessing(), 80, &parts, 1400);
    assert_eq!(found[3..], ["26 unrecognized PONG"]);
    assert_eq!(stats.connections.buffered_bytes, 0);
}
