//! Streams that a protocol makes from what it carries.

use mola_core::*;
use mola_protocols::{http, registry};

#[path = "common/veil.rs"]
mod veil;
use veil::{OPENED, PORT, VEIL, hide};

const ACK: u8 = 0x10;
const FIN: u8 = 0x01;

#[derive(Clone, Copy)]
enum Part<'a> {
    Client(&'a [u8]),
    Server(&'a [u8]),
    /// Bytes of the client's that nobody saw.
    Lost(&'a [u8]),
    /// The server is done.
    Close,
}
use Part::*;

fn packets(port: u16, parts: &[Part<'_>], size: usize) -> Vec<Vec<u8>> {
    let mut next = [1u32; 2];
    let mut packets = Vec::new();
    for part in parts {
        let (side, flags, data) = match *part {
            Client(data) => (0, ACK, data),
            Server(data) => (1, ACK, data),
            Close => (1, ACK | FIN, &b""[..]),
            Lost(data) => {
                next[0] += data.len() as u32;
                continue;
            }
        };
        let (from, to, ports) = match side {
            0 => (1, 2, [40000, port]),
            _ => (2, 1, [port, 40000]),
        };
        let mut pieces: Vec<_> = data.chunks(size).collect();
        if data.is_empty() {
            pieces.push(data);
        }
        for piece in pieces {
            let mut packet = vec![0x45, 0];
            packet.extend((40 + piece.len() as u16).to_be_bytes());
            packet.extend([0, 1, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, from, 10, 0, 0, to]);
            packet.extend(ports.map(u16::to_be_bytes).concat());
            packet.extend(next[side].to_be_bytes());
            packet.extend([0, 0, 0, 0, 0x50, flags, 0x20, 0, 0, 0, 0, 0]);
            packet.extend(piece);
            next[side] += piece.len() as u32;
            packets.push(packet);
        }
    }
    packets
}

type Log = Vec<String>;

/// Which side, how many streams inside, and where.
fn place(origin: &Origin<'_>) -> String {
    let (level, direction, place) = match origin {
        Origin::Stream { direction, place } => (0, direction, place),
        Origin::Inner {
            protocol,
            level,
            direction,
            place,
        } => {
            assert_eq!(*protocol, VEIL);
            (*level, direction, place)
        }
        other => panic!("not from a stream: {other:?}"),
    };
    let side = match direction {
        Direction::FromInitiator => "<",
        Direction::FromResponder => ">",
    };
    format!("{side}{level}:{}", place.start)
}

fn log(log: &mut Log, event: &mut Notice<'_, ProtocolEvent<'_>>) {
    log.push(format!("{} {}", place(&event.origin), event.id.name()));
}

fn log_data(log: &mut Log, data: &mut Notice<'_, StreamData<'_>>) {
    let text = String::from_utf8_lossy(&data.bytes);
    log.push(format!("{} {text}", place(&data.origin)));
}

fn new() -> Builder<Log> {
    let mut registry = registry();
    veil::register(&mut registry);
    Mola::new(registry)
}

fn everything() -> Builder<Log> {
    new()
        .on(OPENED, log)
        .on(http::REQUEST, log)
        .on(http::RESPONSE, log)
        .on(http::END, log)
}

fn guessing() -> Builder<Log> {
    everything().on(OPENED, |_, opened| opened.read_as(Guess))
}

fn run_on(port: u16, builder: Builder<Log>, parts: &[Part<'_>], size: usize) -> (Log, Stats) {
    let mut mola = builder.build(Log::new()).unwrap();
    for (number, data) in (1..).zip(&packets(port, parts, size)) {
        mola.process(&Packet {
            number,
            timestamp: None,
            link_type: LinkType::IPV4,
            interface: 0,
            original_len: data.len() as u32,
            data,
        });
    }
    let stats = mola.stats();
    (mola.finish(), stats)
}

fn run(builder: Builder<Log>, parts: &[Part<'_>]) -> Log {
    run_on(PORT, builder, parts, 1400).0
}

const OPEN: &[u8] = b"\x03oabc";
const GET: &[u8] = b"GET / HTTP/1.1\r\n\r\n";
const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

#[test]
fn what_is_inside_is_read() {
    let (first, second) = GET.split_at(5);
    let get = [hide(first), hide(second), hide(GET)].concat();
    let ok = hide(OK);
    let parts = [Client(OPEN), Client(&get), Server(&ok)];
    let expected = [
        "<0:2 opened",
        // Places count from the start of the inner stream.
        "<1:0 request",
        "<1:18 end",
        "<1:18 request",
        "<1:36 end",
        ">1:0 response",
        ">1:38 end",
    ];
    for size in [1, 3, 8, 1400] {
        let (found, stats) = run_on(PORT, guessing(), &parts, size);
        assert_eq!(found, expected, "in pieces of {size}");
        assert_eq!(
            (stats.errors, stats.connections.buffered_bytes),
            (vec![], 0)
        );
    }
}

#[test]
fn nothing_is_read_unless_asked() {
    let (get, ok) = (hide(GET), hide(OK));
    let parts = [Client(OPEN), Client(&get), Server(&ok)];
    assert_eq!(run(everything(), &parts), ["<0:2 opened"]);
    let what = || hide(b"what");
    let choosing = everything()
        .on(OPENED, |_, opened| {
            assert_eq!(opened.bytes, b"abc");
            opened.read_as(http::HTTP);
        })
        .on(STREAM_UNRECOGNIZED, log_data);
    assert_eq!(run(choosing, &parts).len(), 5);
    let guessing = guessing().on(STREAM_UNRECOGNIZED, log_data);
    let found = run(guessing, &[Client(OPEN), Server(&what())]);
    assert_eq!(found, ["<0:2 opened", ">1:0 what"]);
}

#[test]
fn the_bytes_themselves() {
    let (get, ok) = (hide(b"anything"), hide(b"at all"));
    let parts = [Client(OPEN), Client(&get), Server(&ok), Client(&get)];
    let expected = ["<1:0 anything", ">1:0 at all", "<1:8 anything"];
    // Nothing else has to be registered, or asked for.
    assert_eq!(run(new().on(INNER_DATA, log_data), &parts), expected);
    let catching = new().on(INNER_DATA, log_data).on(PANICKED, |_, _| {});
    assert_eq!(run(catching, &parts), expected);
    // The connection's own bytes are something else.
    let raw = new().on(STREAM_DATA, |log: &mut Log, data| {
        log.push(data.bytes.len().to_string());
    });
    assert_eq!(run(raw, &parts), ["5", "10", "8", "10"]);
}

#[test]
fn inner_streams_end() {
    // Without a length, a body goes on until the end.
    let answer = hide(b"HTTP/1.1 200 OK\r\n\r\nbody");
    let said: &[u8] = b"\x00e";
    let get = hide(GET);
    for end in [Server(said), Close] {
        let more = hide(OK);
        let parts = [
            Client(OPEN),
            Client(&get),
            Server(&answer),
            end,
            Client(&more),
        ];
        let found = run(guessing(), &parts);
        assert_eq!(found[3..5], [">1:0 response", ">1:23 end"]);
    }
    let after = hide(OK);
    let parts = [Client(OPEN), Server(said), Server(&after)];
    assert_eq!(run(guessing(), &parts).len(), 1, "nothing after the end");
}

#[test]
fn after_lost_bytes_only_the_other_side_goes_on() {
    let (get, ok) = (hide(GET), hide(OK));
    let parts = [
        Client(OPEN),
        Client(&get),
        Lost(&get),
        Client(&get),
        Server(&ok),
    ];
    let found = run(guessing().on(INNER_DATA, log_data), &parts);
    let from_client = found.iter().filter(|line| line.starts_with("<1"));
    assert_eq!(from_client.count(), 3, "one request: {found:?}");
    assert!(found.contains(&">1:0 response".into()), "{found:?}");
}

#[test]
fn nothing_comes_of_an_error() {
    let bad = [b"\x02x".as_slice(), &[!b'h', !b'i']].concat();
    let good = hide(b"good");
    let parts = [Client(OPEN), Client(&good), Client(&bad), Client(&good)];
    let (found, stats) = run_on(PORT, new().on(INNER_DATA, log_data), &parts, 1400);
    assert_eq!(found, ["<1:0 good"]);
    assert_eq!(stats.errors, [(VEIL, 1)]);
}

#[test]
fn streams_in_streams() {
    let nested = |levels: usize| {
        let mut data = GET.to_vec();
        for _ in 0..levels {
            data = [OPEN, &hide(&data)].concat();
        }
        data
    };
    let found = run(guessing(), &[Client(&nested(2))]);
    let expected = ["<0:2 opened", "<1:2 opened", "<2:0 request", "<2:18 end"];
    assert_eq!(found, expected);
    // Not without end.
    let found = run(guessing(), &[Client(&nested(40))]);
    assert_eq!(found.len(), MAX_LAYERS);
}

#[test]
fn in_a_tunnel() {
    let get = hide(GET);
    let parts = [
        Client(b"CONNECT a:1 HTTP/1.1\r\n\r\n"),
        Server(b"HTTP/1.1 200 OK\r\n\r\n"),
        Client(OPEN),
        Client(&get),
    ];
    let builder = guessing().on(http::TUNNEL, |_, tunnel| tunnel.read_as(Guess));
    let found = run_on(80, builder, &parts, 1400).0;
    assert_eq!(found[4..], ["<0:26 opened", "<1:0 request", "<1:18 end"]);
}
