//! The application decides how to read streams, and what is in tunnels.

use mola_core::*;

mod common;
use common::{Pair, pair};
use mola_protocols::{http, ipv4, registry, tcp, tls};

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

/// The nodes of a graph whose events are logged.
type Nodes<'g, const H: usize, const T: usize> =
    ([Node<'g, Log, http::Http>; H], [Node<'g, Log, tls::Tls>; T]);

/// HTTP, which may open tunnels, or TLS, over TCP; nothing after them.
fn plain(g: &GraphBuilder<Log>) -> Nodes<'_, 1, 1> {
    let tcp = g.start(ipv4::Ipv4).then(tcp::Tcp);
    let http = tcp.branch().then(http::Http::new().follow_connect());
    ([http], [tcp.branch().then(tls::Tls::new())])
}

/// Logs what HTTP and TLS nodes find, and streams that nothing recognized.
fn logged<const H: usize, const T: usize>(g: &GraphBuilder<Log>, (http, tls): Nodes<'_, H, T>) {
    g.on(STREAM_UNRECOGNIZED, unrecognized);
    for node in http {
        node.on(http::REQUEST, log)
            .on(http::RESPONSE, log)
            .on(http::TUNNEL, log);
    }
    for node in tls {
        node.on(tls::RECORD, log);
    }
}

/// Logs everything that a graph of `nodes` finds.
fn logging<const H: usize, const T: usize>(
    nodes: impl for<'g> FnOnce(&'g GraphBuilder<Log>) -> Nodes<'g, H, T>,
) -> Pair<Log> {
    pair(registry(), Default::default()).graph(|g| logged(g, nodes(g)))
}

fn everything() -> Pair<Log> {
    logging(plain)
}

/// Reads what tunnels carry as TLS, or HTTP with tunnels of TLS, whichever it looks like.
fn guess(g: &GraphBuilder<Log>) -> Nodes<'_, 2, 2> {
    let proxy = g
        .start(ipv4::Ipv4)
        .then(tcp::Tcp)
        .then(http::Http::new().follow_connect());
    let raw = proxy.then(Raw::new());
    let tls = raw.branch().then(tls::Tls::new());
    let inner = raw.branch().then(http::Http::new().follow_connect());
    let inner_tls = inner.then(Raw::new()).then(tls::Tls::new());
    ([proxy, inner], [tls, inner_tls])
}

fn guessing() -> Pair<Log> {
    logging(guess)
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
    let builder = pair(registry(), Default::default()).graph(|g| {
        plain(g).1[0].on(tls::RECORD, log);
    });
    assert!(run(builder, 80, &parts, 1400).0.is_empty());
}

#[test]
fn one_node_after_the_raw_stream_reads_it() {
    let choosing = || {
        logging(|g| {
            let http = g
                .start(ipv4::Ipv4)
                .then(tcp::Tcp)
                .then(http::Http::new().follow_connect());
            ([http], [http.then(Raw::new()).then(tls::Tls::new())])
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
}

#[test]
fn a_tunnel_carries_a_raw_stream() {
    // Not TLS, though it looks like it: what is inside is not known to HTTP.
    let builder = logging(|g| {
        let http = g
            .start(ipv4::Ipv4)
            .then(tcp::Tcp)
            .then(http::Http::new().follow_connect());
        ([http], [http.then(tls::Tls::new())])
    });
    let parts = [Client(CONNECT), Server(YES), Client(HELLO), Server(ANSWER)];
    assert_eq!(run(builder, 80, &parts, 1400).0, OPENED);
    // Nor without following tunnels.
    let builder = logging(|g| {
        let http = g.start(ipv4::Ipv4).then(tcp::Tcp).then(http::Http::new());
        ([http], [http.then(Raw::new()).then(tls::Tls::new())])
    });
    assert_eq!(run(builder, 80, &parts, 1400).0, OPENED);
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
    let builder = pair(registry(), Default::default()).graph(|g| {
        guess(g);
        g.on(STREAM_UNRECOGNIZED, unrecognized);
    });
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
}

#[test]
fn connections_that_clearly_are_something_else() {
    let parts = [Client(HELLO), Server(ANSWER)];
    let records = ["<0 tls.record", ">0 tls.record"];
    // The port says HTTP, but it clearly is something else.
    assert_eq!(run(everything(), 80, &parts, 1400).0, records);
    // Not clear enough to doubt the port.
    let other = [Client(b"what"), Server(b"ever")];
    assert!(run(everything(), 80, &other, 1400).0.is_empty());
}

#[test]
fn a_panic_in_a_callback_is_caught() {
    let builder = pair(registry(), Default::default()).graph(|g| {
        logged(g, guess(g));
        g.on(STREAM_UNRECOGNIZED, |_, _| panic!("on purpose"));
        g.on(PANICKED, |log: &mut Log, what| {
            log.push(what.message.clone())
        });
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
