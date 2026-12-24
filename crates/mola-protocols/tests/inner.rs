//! Streams that a protocol makes from what it carries.

use mola_core::*;

mod common;
use common::{Pair, pair};
use mola_protocols::{http, registry, tcp, udp};

#[path = "common/veil.rs"]
mod veil;
use veil::{OPENED, PORT, VEIL, hide, numbered_message as about};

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
fn place<T>(notice: &Notice<'_, T>, is_event: bool) -> String {
    let path = notice.stack().from_connection();
    let (direction, place) = match &notice.origin {
        Origin::Stream { direction, place } => (direction, place),
        Origin::Inner { direction, place } => (direction, place),
        other => panic!("not from a stream: {other:?}"),
    };
    let made = path
        .streams()
        .filter(|layer| layer.protocol() == VEIL && layer.stream().is_none())
        .count();
    // Its own event is about the stream it reads, not about one it makes.
    let level = made - usize::from(is_event && path.streams().last().unwrap().protocol() == VEIL);
    let inner = matches!(notice.origin, Origin::Inner { .. });
    assert_eq!(inner, level > 0);
    let side = match direction {
        Direction::FromInitiator => "<",
        Direction::FromResponder => ">",
    };
    format!("{side}{level}:{}", place.start)
}

fn log(log: &mut Log, event: &mut Notice<'_, ProtocolEvent<'_>>) {
    log.push(format!("{} {}", place(event, true), event.id.name()));
}

fn log_data(log: &mut Log, data: &mut Notice<'_, StreamData<'_>>) {
    let text = String::from_utf8_lossy(&data.bytes);
    log.push(format!("{} {text}", place(data, false)));
}

fn new() -> Pair<Log> {
    let mut registry = registry();
    veil::register(&mut registry);
    pair(registry, Default::default())
}

fn everything() -> Pair<Log> {
    new()
        .on(OPENED, log)
        .on(http::REQUEST, log)
        .on(http::RESPONSE, log)
        .on(http::END, log)
}

fn guessing() -> Pair<Log> {
    everything().on(OPENED, |_, opened| opened.read_as(Guess))
}

fn run_on(port: u16, builder: Pair<Log>, parts: &[Part<'_>], size: usize) -> (Log, Stats) {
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

fn run(builder: Pair<Log>, parts: &[Part<'_>]) -> Log {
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
    assert_eq!(run(new().on(veil::STREAM_DATA, log_data), &parts), expected);
    let catching = new()
        .on(veil::STREAM_DATA, log_data)
        .on(PANICKED, |_, _| {});
    assert_eq!(run(catching, &parts), expected);
    // The connection's own bytes are something else.
    let raw = new().on(tcp::STREAM_DATA, |log: &mut Log, data| {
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
    let found = run(guessing().on(veil::STREAM_DATA, log_data), &parts);
    let from_client = found.iter().filter(|line| line.starts_with("<1"));
    assert_eq!(from_client.count(), 3, "one request: {found:?}");
    assert!(found.contains(&">1:0 response".into()), "{found:?}");
}

#[test]
fn nothing_comes_of_an_error() {
    let bad = [b"\x02x".as_slice(), &[!b'h', !b'i']].concat();
    let good = hide(b"good");
    let parts = [Client(OPEN), Client(&good), Client(&bad), Client(&good)];
    let (found, stats) = run_on(PORT, new().on(veil::STREAM_DATA, log_data), &parts, 1400);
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

/// With the number of the stream.
fn log_numbered(log: &mut Log, event: &mut Notice<'_, ProtocolEvent<'_>>) {
    let (id, place) = (event.stream_id(), place(event, true));
    log.push(format!("{id:?} {place} {}", event.id.name()));
}

fn log_numbered_data(log: &mut Log, data: &mut Notice<'_, StreamData<'_>>) {
    let text = String::from_utf8_lossy(&data.bytes);
    log.push(format!(
        "{:?} {} {text}",
        data.stream_id(),
        place(data, false)
    ));
}

fn numbered() -> Pair<Log> {
    new()
        .on(OPENED, log_numbered)
        .on(http::REQUEST, log_numbered)
        .on(http::RESPONSE, log_numbered)
        .on(http::END, log_numbered)
}

#[test]
fn many_at_once() {
    let (first, second) = GET.split_at(5);
    let both = [OK, OK].concat();
    let client = [
        about(b'O', 7, b""),
        about(b'O', 3, b""),
        about(b'D', 7, first),
        about(b'D', 3, first),
        about(b'D', 7, second),
        about(b'D', 3, second),
    ]
    .concat();
    let server = [about(b'D', 3, OK), about(b'D', 7, OK)].concat();
    let parts = [Client(&client), Server(&server)];
    let expected = [
        "Some(7) <0:0 opened",
        "Some(3) <0:4 opened",
        "Some(7) <1:0 request",
        "Some(7) <1:18 end",
        "Some(3) <1:0 request",
        "Some(3) <1:18 end",
        "Some(3) >1:0 response",
        "Some(3) >1:38 end",
        "Some(7) >1:0 response",
        "Some(7) >1:38 end",
    ];
    let reading = || numbered().on(OPENED, |_, opened| opened.read_as(Guess));
    for size in [1400, 1] {
        assert_eq!(run_on(PORT, reading(), &parts, size).0, expected);
    }
    // One message can have something for several.
    let client = [
        about(b'O', 3, b""),
        about(b'O', 4, b""),
        about(b'B', 3, &both),
    ]
    .concat();
    let found = run(
        new().on(veil::STREAM_DATA, log_numbered_data),
        &[Client(&client)],
    );
    let ok = String::from_utf8_lossy(OK);
    let expected = [3, 4].map(|n| format!("Some({n}) <1:0 {ok}"));
    assert_eq!(found, expected);
}

#[test]
fn each_is_read_as_asked() {
    let client: Vec<u8> = (0..4)
        .flat_map(|n| [about(b'O', n, b""), about(b'D', n, GET)].concat())
        .collect();
    let builder = numbered().on(OPENED, |_, opened| {
        if opened.stream_id() == Some(2) {
            opened.read_as(http::HTTP);
        }
    });
    let found = run(builder, &[Client(&client)]);
    let read: Vec<_> = found.iter().filter(|l| !l.ends_with("opened")).collect();
    assert_eq!(read, ["Some(2) <1:0 request", "Some(2) <1:18 end"]);
}

#[test]
fn each_ends_on_its_own() {
    // Without a length, a body goes on until the end.
    let answer = b"HTTP/1.1 200 OK\r\n\r\nbody";
    let open: Vec<u8> = (1..=3).flat_map(|n| about(b'O', n, b"")).collect();
    let server = [
        about(b'D', 1, answer),
        about(b'D', 2, answer),
        about(b'D', 3, answer),
        about(b'E', 1, b""),
        // Looks like it ended, but was cut off.
        about(b'R', 2, b""),
        about(b'D', 1, b"more"),
        about(b'D', 2, b"more"),
    ]
    .concat();
    let reading = || numbered().on(OPENED, |_, opened| opened.read_as(Guess));
    let ends = |parts: &[Part<'_>]| {
        let (found, stats) = run_on(PORT, reading(), parts, 1400);
        assert_eq!(stats.errors, []);
        found
            .into_iter()
            .filter(|line| line.ends_with(" end"))
            .collect::<Vec<_>>()
    };
    let parts = [Client(&open), Server(&server)];
    assert_eq!(ends(&parts), ["Some(1) >1:23 end"]);
    let parts = [Client(&open), Server(&server), Close];
    assert_eq!(ends(&parts), ["Some(1) >1:23 end", "Some(3) >1:23 end"]);
}

#[test]
fn what_a_reset_comes_with_is_passed_on() {
    let client = [about(b'O', 1, b""), about(b'R', 1, b"last words")].concat();
    let found = run(
        new().on(veil::STREAM_DATA, log_numbered_data),
        &[Client(&client)],
    );
    assert_eq!(found, ["Some(1) <1:0 last words"]);
}

#[test]
fn the_innermost_number_counts() {
    let inside = [about(b'O', 5, b""), about(b'D', 5, GET)].concat();
    let plain = [OPEN, &hide(GET)].concat();
    let reading = || {
        numbered().on(OPENED, |_, opened| match opened.bytes {
            b"http" => opened.read_as(http::HTTP),
            _ => opened.read_as(VEIL),
        })
    };
    let around = |data: &[u8]| [about(b'O', 9, b""), about(b'D', 9, data)].concat();
    let found = run(reading(), &[Client(&around(&inside))]);
    assert_eq!(found, ["Some(9) <0:0 opened", "Some(5) <1:0 opened"]);
    // Without one of its own, it is that of the stream around it.
    let found = run(reading(), &[Client(&around(&plain))]);
    assert_eq!(found, ["Some(9) <0:0 opened", "Some(9) <1:2 opened"]);
    // And the other way around.
    let found = run(reading(), &[Client(&[OPEN, &hide(&inside)].concat())]);
    assert_eq!(found, ["None <0:2 opened", "Some(5) <1:0 opened"]);
}

#[test]
fn only_so_many_are_open() {
    let limits = ConnectionLimits {
        inner_streams: 2,
        ..ConnectionLimits::default()
    };
    let messages = [
        about(b'O', 1, b""),
        about(b'O', 2, b""),
        about(b'O', 3, b""),
        about(b'D', 3, b"left out"),
        about(b'R', 1, b""),
        about(b'O', 4, b""),
        about(b'D', 4, b"there is room again"),
    ]
    .concat();
    let builder = new().on(veil::STREAM_DATA, log_numbered_data);
    let builder = builder.connection_limits(limits);
    let (found, stats) = run_on(PORT, builder, &[Client(&messages)], 1400);
    assert_eq!(found, ["Some(4) <1:0 there is room again"]);
    assert_eq!(stats.connections.inner_refused, 1);
    // Ending both sides makes room, too.
    let (open, end) = (about(b'O', 1, b""), about(b'E', 1, b""));
    let more = [about(b'O', 2, b""), about(b'O', 3, b"")].concat();
    for (close, refused) in [(Server(&end), 0), (Client(&end), 1)] {
        let parts = [Client(&open), Client(&end), close, Client(&more)];
        let builder = new().on(veil::STREAM_DATA, log_numbered_data);
        let builder = builder.connection_limits(limits);
        let (_, stats) = run_on(PORT, builder, &parts, 1400);
        assert_eq!(stats.connections.inner_refused, refused);
    }
}

#[test]
fn lost_bytes_end_that_side_of_all() {
    let open = [about(b'O', 1, b""), about(b'O', 2, b"")].concat();
    let data = [about(b'D', 1, b"a"), about(b'D', 2, b"b")].concat();
    let parts = [
        Client(&open),
        Client(&data),
        Lost(&data),
        Client(&data),
        Server(&data),
    ];
    let found = run(new().on(veil::STREAM_DATA, log_numbered_data), &parts);
    let expected = [
        "Some(1) <1:0 a",
        "Some(2) <1:0 b",
        "Some(1) >1:0 a",
        "Some(2) >1:0 b",
    ];
    assert_eq!(found, expected);
}

#[test]
fn only_what_is_asked_for_is_followed() {
    // Veil would find a mistake in this.
    let parts = [Client(OPEN), Client(b"\x01xy")];
    let count = |log: &mut Log, _: &mut Notice<'_, StreamData<'_>>| log.push("data".into());
    let (found, stats) = run_on(PORT, new().on(tcp::STREAM_DATA, count), &parts, 1400);
    assert_eq!((found.len(), stats.errors), (2, vec![]));
    let (found, stats) = run_on(PORT, new().on(veil::STREAM_DATA, count), &parts, 1400);
    assert_eq!((found.len(), stats.errors), (0, vec![(VEIL, 1)]));
}

#[test]
fn stream_events_need_a_protocol_with_streams() {
    let refused = |builder: Pair<Log>| builder.build().err();
    let data = |protocol| new().on(OnStreamData::new(protocol), |_, _| {});
    assert_eq!(refused(data(tcp::TCP)), None);
    assert_eq!(refused(data(VEIL)), None);
    for none in [udp::UDP, http::HTTP] {
        assert_eq!(refused(data(none)), Some(BuildError::NoStreams(none)));
    }
    let other = ProtocolId::new("other");
    assert_eq!(
        refused(data(other)),
        Some(BuildError::UnknownProtocol(other))
    );
    // It makes its stream from one without gaps.
    let gap = new().on(OnStreamGap::new(VEIL), |_, _| {});
    assert_eq!(refused(gap), Some(BuildError::NoStreams(VEIL)));
}

#[test]
fn paths_have_every_protocol() {
    fn note(log: &mut Log, path: Stack<'_>) {
        log.push(path.to_string());
    }
    let watch = |builder: Pair<Log>| {
        builder
            .on(OPENED, |_, opened| opened.read_as(Guess))
            .on(http::TUNNEL, |_, tunnel| tunnel.read_as(Guess))
            .on(http::REQUEST, |log, e| {
                note(log, e.stack().from_connection())
            })
            .on(veil::STREAM_DATA, |log, e| {
                note(log, e.stack().from_connection())
            })
    };
    let around =
        |number, data: &[u8]| [about(b'O', number, b""), about(b'D', number, data)].concat();
    let inside = around(5, GET);
    let found = run(watch(new()), &[Client(&around(9, &inside))]);
    let expected = [
        "tcp > veil > veil[9]",
        "tcp > veil > veil[9] > veil > veil[5]",
        "tcp > veil > veil[9] > veil > veil[5] > http",
    ];
    assert_eq!(found, expected);

    // In a tunnel, and in one in that.
    let connect: &[u8] = b"CONNECT a:1 HTTP/1.1\r\n\r\n";
    let agreed: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n";
    let hidden = [OPEN, &hide(GET)].concat();
    let parts = [
        Client(connect),
        Server(agreed),
        Client(connect),
        Server(agreed),
        Client(&hidden),
    ];
    let found = run_on(80, watch(new()), &parts, 1400).0;
    let expected = [
        "tcp > http",
        "tcp > http > http",
        "tcp > http > http > veil",
        "tcp > http > http > veil > http",
    ];
    assert_eq!(found, expected);

    // Nothing fits what comes in the tunnel.
    let parts = [Client(connect), Server(agreed), Client(b"\0\0\0\0")];
    let builder = new()
        .on(http::TUNNEL, |_, tunnel| tunnel.read_as(Guess))
        .on(STREAM_UNRECOGNIZED, |log: &mut Log, data| {
            let path = data.stack().from_connection();
            assert!(path.contains(http::HTTP) && !path.contains(VEIL));
            let first = path.protocols().next().map(|entry| entry.protocol);
            assert_eq!((path.len(), first), (2, Some(tcp::TCP)));
            note(log, path);
        });
    assert_eq!(run_on(80, builder, &parts, 1400).0, ["tcp > http"]);

    // Events about connections, and about layers.
    let builder = new()
        .on(CONNECTION_START, |log, e| {
            note(log, e.stack().from_connection())
        })
        .on(tcp::LAYER, |log, e| note(log, e.stack().from_connection()));
    assert_eq!(run(builder, &[Client(b"x")]), ["", "tcp"]);
}

#[test]
fn earlier_protocols_do_not_use_up_memory() {
    let parts = [
        Client(b"CONNECT a:1 HTTP/1.1\r\n\r\n"),
        Server(b"HTTP/1.1 200 OK\r\n\r\n"),
    ];
    // One is read further, and one waits for what comes next.
    let hidden = [OPEN, &hide(GET)].concat();
    let count: u16 = 2000;
    let mut mola = new()
        .connection_limits(ConnectionLimits {
            connections: 4,
            stream_memory: 16 << 10,
            ..ConnectionLimits::default()
        })
        .on(http::TUNNEL, |log: &mut Log, tunnel| {
            log.push("tunnel".into());
            tunnel.read_as(Guess);
        })
        .on(OPENED, |log, _| log.push("opened".into()))
        .build()
        .unwrap();
    for n in 0..count {
        let mut all = parts.to_vec();
        if n % 2 == 0 {
            all.push(Client(&hidden));
        }
        for mut data in packets(80, &all, 1400) {
            let client = if data[15] == 1 { 20 } else { 22 };
            data[client..client + 2].copy_from_slice(&(1024 + n).to_be_bytes());
            mola.process(&Packet {
                number: 1,
                timestamp: None,
                link_type: LinkType::IPV4,
                interface: 0,
                original_len: data.len() as u32,
                checksums: Checksums::Unknown,
                data: &data,
            });
        }
    }
    let found = mola.finish();
    let count_of = |what: &str| found.iter().filter(|line| *line == what).count();
    assert_eq!((count_of("tunnel"), count_of("opened")), (2000, 1000));
}
