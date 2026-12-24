//! HTTP/1.0 and HTTP/1.1.

use mola_core::*;

mod common;
use common::{Pair, one, pair};
use mola_protocols::{http, ipv4::Ipv4, registry, tcp::Tcp};

const ACK: u8 = 0x10;
const FIN: u8 = 0x01;

/// One side's bytes.
#[derive(Clone, Copy)]
enum Part<'a> {
    Client(&'a [u8]),
    Server(&'a [u8]),
    /// Bytes that nobody saw.
    Lost(bool, u32),
    Close(bool),
}
use Part::*;

fn segment(reply: bool, port: u16, seq: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x45, 0];
    packet.extend((40 + data.len() as u16).to_be_bytes());
    packet.extend([0, 1, 0x40, 0, 64, 6, 0, 0, 10, 0, 0]);
    let (from, src, dst) = match reply {
        true => ([2, 10, 0, 0, 1], port, 40000),
        false => ([1, 10, 0, 0, 2], 40000, port),
    };
    packet.extend(from);
    packet.extend(src.to_be_bytes());
    packet.extend(dst.to_be_bytes());
    packet.extend(seq.to_be_bytes());
    packet.extend([0, 0, 0, 0, 0x50, flags, 0x20, 0, 0, 0, 0, 0]);
    packet.extend(data);
    packet
}

/// The packets of a conversation, with at most `size` bytes in each.
fn conversation(port: u16, parts: &[Part<'_>], size: usize) -> Vec<Vec<u8>> {
    let mut at = [1u32; 2];
    let mut datas = Vec::new();
    for part in parts {
        let (reply, data) = match *part {
            Client(data) => (false, data),
            Server(data) => (true, data),
            Lost(reply, len) => {
                at[usize::from(reply)] += len;
                continue;
            }
            Close(reply) => {
                datas.push(segment(reply, port, at[usize::from(reply)], ACK | FIN, b""));
                continue;
            }
        };
        for piece in data.chunks(size) {
            let at = &mut at[usize::from(reply)];
            datas.push(segment(reply, port, *at, ACK, piece));
            *at += piece.len() as u32;
        }
    }
    datas
}

type Log = Vec<String>;

/// Logs an event. Pieces of one body are put together.
fn log(log: &mut Log, event: &mut Notice<'_, ProtocolEvent<'_>>) {
    let Origin::Stream { direction, place } = &event.origin else {
        panic!("not from a stream: {:?}", event.origin);
    };
    assert_eq!(place.end - place.start, event.bytes.len() as u64);
    let side = match direction {
        Direction::FromInitiator => "<",
        Direction::FromResponder => ">",
    };
    let name = event.id.name();
    if event.id == http::BODY {
        assert!(event.fields().is_empty());
        let text = String::from_utf8_lossy(event.bytes);
        let start = format!("{side} body ");
        match log.last_mut().filter(|last| last.starts_with(&start)) {
            Some(last) => last.push_str(&text),
            None => log.push(start + &text),
        }
        return;
    }
    let fields = event.fields();
    let values = fields.iter().map(|field| format!(" {}", field.value()));
    log.push(format!("{side} {name}{}", values.collect::<String>()));
}

/// HTTP over TCP, its node set up by `setup`.
fn graph(
    setup: impl for<'g> FnOnce(Node<'g, Log, http::Http>) -> Node<'g, Log, http::Http>,
) -> impl FnOnce(&GraphBuilder<Log>) {
    move |g| {
        g.start(Ipv4).then(Tcp).then_with(http::Http::new(), setup);
    }
}

fn over_tcp(
    setup: impl for<'g> FnOnce(Node<'g, Log, http::Http>) -> Node<'g, Log, http::Http>,
) -> Pair<Log> {
    pair(registry(), Default::default()).graph(graph(setup))
}

fn everything() -> Pair<Log> {
    over_tcp(|n| {
        n.on(http::REQUEST, log)
            .on(http::RESPONSE, log)
            .on(http::BODY, log)
            .on(http::END, log)
            .on(http::UNCLEAR_LENGTH, log)
    })
}

fn run_with(builder: Pair<Log>, datas: &[Vec<u8>]) -> (Log, Stats) {
    let mut mola = builder.build().unwrap();
    for (number, data) in (1..).zip(datas) {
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

/// What happens, which must not depend on how the bytes are split.
fn run(parts: &[Part<'_>]) -> Log {
    let (whole, stats) = run_with(everything(), &conversation(80, parts, 1400));
    assert_eq!(
        (stats.errors, stats.connections.buffered_bytes),
        (vec![], 0)
    );
    // A response without its request may not be told from a body in pieces.
    for size in [1, 2, 3, 7, 50] {
        let (split, _) = run_with(everything(), &conversation(80, parts, size));
        assert_eq!(split, whole, "in pieces of {size}");
    }
    whole
}

#[test]
fn a_request_and_its_response() {
    let found = run(&[
        Client(b"POST /form?a=1 HTTP/1.1\r\nHost: example.org\r\ncontent-length:  5 \r\n\r\nhello"),
        Server(b"HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\nEmpty:\r\n\r\nnope"),
        Client(b"GET / HTTP/1.0\n\n"),
        Server(b"HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n"),
    ]);
    let expected = [
        "< request POST /form?a=1 1.1 Host example.org content-length 5",
        "< body hello",
        "< end",
        "> response 1.1 404 Not Found Content-Length 4 Empty ",
        "> body nope",
        "> end",
        "< request GET / 1.0",
        "< end",
        "> response 1.1 200 Content-Length 0",
        "> end",
    ];
    assert_eq!(found, expected);
}

#[test]
fn chunks_are_put_together() {
    let found = run(&[
        Client(b"GET /a HTTP/1.1\r\n\r\n"),
        Server(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, Chunked\r\n\r\n"),
        Server(b"4\r\nwiki\r\n00A;x=\"y\"\r\npedia in \n\r\n0\r\n\r\n"),
        Client(b"PUT /b HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n1\nx\n0\nDigest: abc\r\nMore: d\r\n\r\n"),
        Server(b"HTTP/1.1 204 No Content\r\n\r\n"),
    ]);
    let expected = [
        "< request GET /a 1.1",
        "< end",
        "> response 1.1 200 OK Transfer-Encoding gzip, Chunked",
        "> body wikipedia in \n",
        "> end",
        "< request PUT /b 1.1 Transfer-Encoding chunked",
        "< body x",
        "< end Digest abc More d",
        "> response 1.1 204 No Content",
        "> end",
    ];
    assert_eq!(found, expected);
}

#[test]
fn answers_without_a_body() {
    // All at once, so that each must find its request.
    let found = run(&[
        Client(b"HEAD /1 HTTP/1.1\r\n\r\nGET /2 HTTP/1.1\r\n\r\nPOST /3 HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 1\r\n\r\n"),
        Server(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"),
        Server(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 100\r\n\r\n"),
        Server(b"HTTP/1.1 100 Continue\r\n\r\n"),
        Client(b"x"),
        Server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
    ]);
    let answers: Vec<_> = found.iter().filter(|line| line.starts_with('>')).collect();
    let expected = [
        "> response 1.1 200 OK Content-Length 100",
        "> end",
        "> response 1.1 304 Not Modified Content-Length 100",
        "> end",
        "> response 1.1 100 Continue",
        "> end",
        "> response 1.1 200 OK Content-Length 2",
        "> body ok",
        "> end",
    ];
    assert_eq!(answers, expected);
}

#[test]
fn a_body_until_the_connection_closes() {
    let parts = [
        Client(b"GET / HTTP/1.0\r\n\r\n"),
        Server(b"HTTP/1.0 200 OK\r\n\r\nall of "),
        Server(b"it"),
        Close(true),
    ];
    let found = run(&parts);
    assert_eq!(found[3..], ["> body all of it", "> end"]);
    // Not known to be complete.
    assert_eq!(run(&parts[..3])[3..], ["> body all of it"]);
}

#[test]
fn other_protocols_take_over() {
    let found = run(&[
        Client(b"GET /chat HTTP/1.1\r\nUpgrade: websocket\r\n\r\n"),
        Server(b"HTTP/1.1 101 Switching Protocols\r\n\r\n\x81\x02hi"),
        Client(b"\x81\x82aaaa"),
    ]);
    assert_eq!(found.len(), 4, "{found:?}");
    let found = run(&[
        Client(b"CONNECT example.org:443 HTTP/1.1\r\n\r\n"),
        Server(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 2\r\n\r\nno"),
        Client(b"CONNECT example.org:443 HTTP/1.1\r\n\r\n"),
        Server(b"HTTP/1.1 200 OK\r\n\r\n"),
        Client(b"\x16\x03\x01\x00\x02aa"),
        Server(b"GET / HTTP/1.1\r\n\r\n"),
    ]);
    assert_eq!(found.len(), 9, "{found:?}");
}

#[test]
fn unclear_lengths_are_reported() {
    let unclear = |headers: &str| {
        let request = format!("POST / HTTP/1.1\r\n{headers}\r\n\r\n0\r\n\r\n");
        let (found, _) = run_with(
            everything(),
            &conversation(80, &[Client(request.as_bytes())], 1400),
        );
        found
            .iter()
            .any(|line| line.starts_with("< unclear_length POST / 1.1 "))
    };
    assert!(unclear("Content-Length: 5\r\nTransfer-Encoding: chunked"));
    assert!(unclear("Transfer-Encoding: x\r\nContent-Length: 5"));
    assert!(unclear("Content-Length: 5\r\nContent-Length: 6"));
    assert!(unclear("Content-Length: 5, 6"));
    assert!(unclear("Content-Length: +5"));
    assert!(unclear("Content-Length:"));
    assert!(unclear("Content-Length: 99999999999999999999999"));
    assert!(!unclear("Content-Length: 5\r\ncontent-length: 5,5"));
    assert!(!unclear("Transfer-Encoding: chunked"));
}

#[test]
fn headers_can_be_looked_up() {
    let mut mola = one(
        Mola::new(registry()),
        Tap::new(Log::new()).graph(graph(|n| {
            n.on(http::REQUEST, |log: &mut Log, request| {
                for name in ["host", "X-Long", "x-twice", "none"] {
                    let value = http::header(request, name).map(|value| value.to_string());
                    log.push(format!("{value:?}"));
                }
                assert_eq!(request.value(http::METHOD), Some("GET".into()));
                let connection = request.connection().unwrap();
                assert_eq!(connection.responder().to_string(), "10.0.0.2:8000");
            })
            .on(http::RESPONSE, |log, response| {
                assert_eq!(response.value(http::STATUS), Some(200u16.into()));
                let reason = response.value(http::REASON);
                log.push(format!("{reason:?}"));
            })
        })),
    )
    .unwrap();
    // On a port that says nothing. With a name that has spaces, a line that is no
    // header, and one that goes on.
    let request = b"GET /a b HTTP/1.1\r\nHOST : h\r\nnothing\r\n: none\r\nX-Long: a\r\n\tb \r\n  c\r\nX-Twice: 1\r\nX-Twice: 2\r\n\r\n";
    let datas = conversation(
        8000,
        &[Client(request), Server(b"HTTP/1.1 200 \r\n\r\n")],
        1400,
    );
    for (number, data) in (1..).zip(&datas) {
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
    let some = |text: &str| format!("{:?}", Some(text));
    let expected = [
        some("h"),
        some("a b c"),
        some("1"),
        "None".into(),
        "None".into(),
    ];
    assert_eq!(mola.finish(), expected);
}

#[test]
fn lost_bytes() {
    // Within a body, the rest of it is still known.
    let found = run(&[
        Client(b"GET /1 HTTP/1.1\r\n\r\n"),
        Server(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nstart"),
        Lost(true, 900),
        Server(&[b'x'; 95]),
        Client(b"GET /2 HTTP/1.1\r\n\r\n"),
        Server(b"HTTP/1.1 201 Created\r\nContent-Length: 1\r\n\r\ny"),
        Close(true),
        Close(false),
    ]);
    // The hole is given up when the connection ends, after the next request.
    let rest = format!("> body {}", "x".repeat(95));
    let expected = [
        "> body start",
        "< request GET /2 1.1",
        "< end",
        &rest,
        "> end",
        "> response 1.1 201 Created Content-Length 1",
        "> body y",
        "> end",
    ];
    assert_eq!(found[3..], expected);
    // Past the end of a body, the next message must be found.
    let found = run(&[
        Client(b"GET /1 HTTP/1.1\r\n\r\n"),
        Server(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nstart"),
        Lost(true, 900),
        Server(b"some text of another body, "),
        Client(b"GET /2 HTTP/1.1\r\n\r\n"),
        Close(false),
        Close(true),
    ]);
    assert_eq!(found[3], "> body start");
    let parts = [
        Client(b"HEAD /1 HTTP/1.1\r\n\r\n"),
        Lost(false, 50),
        Client(b"HEAD /3 HTTP/1.1\r\n\r\n"),
        Server(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n"),
        Server(b"HTTP/1.1 201 OK\r\nContent-Length: 2\r\n\r\nok"),
        Server(b"HTTP/1.1 202 OK\r\nContent-Length: 10\r\n\r\n"),
        Close(false),
        Close(true),
    ];
    // After the lost requests, it is not known which had a body, except by what
    // comes next.
    let (found, _) = run_with(everything(), &conversation(80, &parts, 1400));
    let answers: Vec<_> = found.iter().filter(|line| line.starts_with('>')).collect();
    let expected = [
        "> response 1.1 200 OK Content-Length 10",
        "> end",
        "> response 1.1 201 OK Content-Length 2",
        "> body ok",
        "> end",
        "> response 1.1 202 OK Content-Length 10",
    ];
    assert_eq!(answers, expected);
}

#[test]
fn picked_up_in_the_middle() {
    // The server is seen first, in the middle of a body.
    let parts = [
        Server(b"The rest of a body"),
        Server(b"\r\nGET is a word in it"),
        Client(b"GET /2 HTTP/1.1\r\n\r\n"),
        Server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
    ];
    let (found, stats) = run_with(everything(), &conversation(80, &parts, 1400));
    let expected = [
        "> request GET /2 1.1",
        "> end",
        "< response 1.1 200 OK Content-Length 2",
        "< body ok",
        "< end",
    ];
    assert_eq!(
        (found.as_slice(), stats.errors),
        (&expected.map(String::from)[..], vec![])
    );
}

#[test]
fn after_a_malformed_message_comes_another() {
    for broken in [
        &b"GET / HTTP/1.1\r\n\r\n\x00\x01\x02"[..],
        b"GET / HTTP/1.1\r\n\r\nGET / HTTP/3.1\r\n",
        b"PUT / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nx\r\n",
        b"PUT / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n11111111111111111\r\n",
        b"PUT / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nabc",
    ] {
        let parts = [
            Client(broken),
            Client(b"\x00 more\r\n"),
            Client(b"GET /next HTTP/1.1\r\n\r\n"),
            Server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
        ];
        let (found, stats) = run_with(everything(), &conversation(80, &parts, 1400));
        assert!(found[0].starts_with("< request "), "{found:?}");
        let expected = [
            "< request GET /next 1.1",
            "< end",
            "> response 1.1 200 OK Content-Length 2",
            "> body ok",
            "> end",
        ];
        assert_eq!(found[found.len() - 5..], expected);
        assert_eq!(stats.errors, [(http::HTTP, 1)]);
        assert_eq!(stats.connections.buffered_bytes, 0);
    }
}

#[test]
fn only_what_is_wanted() {
    // A body that nobody wants is not waited for, and the next message is found.
    let body = vec![b'x'; 100_000];
    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
    let parts = [
        Client(b"GET /1 HTTP/1.1\r\n\r\nGET /2 HTTP/1.1\r\n\r\n"),
        Server(head.as_bytes()),
        Server(&body),
        Server(b"HTTP/1.1 201 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"),
        Server(b"HTTP/1.1 202 OK\r\n\r\n"),
    ];
    let builder = over_tcp(|n| {
        n.on(http::RESPONSE, |log: &mut Log, response| {
            log.push(response.value(http::STATUS).unwrap().to_string());
        })
    });
    let (found, stats) = run_with(builder, &conversation(80, &parts, 1000));
    assert_eq!(found, ["200", "201", "202"]);
    assert_eq!(stats.connections.buffered_bytes, 0);
    // Ends of bodies can be had without the bodies.
    let builder = over_tcp(|n| {
        n.on(http::END, |log: &mut Log, end| {
            log.push(end.packet.to_string());
        })
    });
    let (found, _) = run_with(builder, &conversation(80, &parts, 1000));
    assert_eq!(found, ["1", "1", "102", "103"]);
}

#[test]
fn anything_goes_in() {
    // Changes bytes of a sound conversation. Nothing may panic, or hold on to
    // anything after the end.
    let parts = [
        Client(b"POST /a HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX: y\r\n\r\n"),
        Server(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc"),
        Client(b"HEAD /b HTTP/1.1\r\nHost: h\r\n x\r\n\r\n"),
        Server(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n"),
        Close(false),
        Close(true),
    ];
    let mut seed = 1u32;
    let mut random = |below: usize| {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (seed >> 8) as usize % below
    };
    for round in 0..3000 {
        let mut datas = conversation(80, &parts, 1 + round % 60);
        for _ in 0..1 + random(4) {
            let index = random(datas.len());
            let data = &mut datas[index];
            if data.len() > 40 {
                let at = 40 + random(data.len() - 40);
                data[at] = b"\r\n :;0159aH\xff"[random(12)];
            }
        }
        let (_, stats) = run_with(everything(), &datas);
        assert_eq!(stats.connections.buffered_bytes, 0);
    }
}

/// Logs requests on the outer HTTP node and, if `inner`, on one after it, which reads what
/// goes through tunnels: after a raw stream, or if not `raw`, right after it.
fn tunnel_graph(inner: bool, raw: bool) -> Pair<Log> {
    let note = |what: &'static str| {
        move |log: &mut Log, request: &mut Notice<'_, ProtocolEvent<'_>>| {
            let target = request.value(http::TARGET).unwrap();
            log.push(format!("{what} {target}"));
        }
    };
    pair(registry(), Default::default()).graph(move |g| {
        let outer = g
            .start(mola_protocols::ipv4::IPV4)
            .then(mola_protocols::tcp::TCP)
            .then(http::HTTP)
            .on(http::REQUEST, note("outer"));
        match (inner, raw) {
            (true, true) => {
                let raw = outer.then(Raw::new());
                raw.then(http::HTTP).on(http::REQUEST, note("inner"));
            }
            (true, false) => {
                outer.then(http::HTTP).on(http::REQUEST, note("inner"));
            }
            _ => {}
        }
    })
}

#[test]
fn tunnels_are_read_as_the_graph_goes_on() {
    let connect = Client(b"CONNECT example.org:443 HTTP/1.1\r\n\r\n");
    let inside = Client(b"GET /inside HTTP/1.1\r\n\r\n");
    let accepted = [connect, Server(b"HTTP/1.1 200 OK\r\n\r\n"), inside];
    let found = |graph, parts: &[Part<'_>]| run_with(graph, &conversation(80, parts, 1400)).0;
    assert_eq!(
        found(tunnel_graph(true, true), &accepted),
        ["outer example.org:443", "inner /inside"]
    );
    // A tunnel carries a raw stream, not HTTP.
    assert_eq!(
        found(tunnel_graph(true, false), &accepted),
        ["outer example.org:443"]
    );
    // Nothing after HTTP: the tunnel is not read.
    assert_eq!(
        found(tunnel_graph(false, true), &accepted),
        ["outer example.org:443"]
    );
    // Nor is there one if the proxy refuses.
    let refused = [
        connect,
        Server(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n"),
        inside,
    ];
    assert_eq!(
        found(tunnel_graph(true, true), &refused),
        ["outer example.org:443", "outer /inside"]
    );
}
