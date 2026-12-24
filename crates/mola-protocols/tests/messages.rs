//! WebSocket and gRPC, which have messages inside HTTP.

use mola_core::*;

mod common;
use common::{Pair, pair};
use mola_protocols::{grpc, http, http2, ipv4, registry, tcp, websocket};

/// Whether the server sent it, and what.
type Part = (bool, Vec<u8>);

const UPGRADE: &[u8] = b"GET /chat HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n\r\n";
const SWITCH: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n";

type Log = Vec<String>;

fn run(builder: Pair<Log>, parts: &[Part], size: usize) -> (Log, Stats) {
    let mut mola = builder.build().unwrap();
    let mut next = [1u32; 2];
    for (reply, data) in parts {
        for piece in data.chunks(size) {
            let seq = &mut next[usize::from(*reply)];
            let mut packet = vec![0x45, 0];
            packet.extend((40 + piece.len() as u16).to_be_bytes());
            packet.extend([0, 1, 0x40, 0, 64, 6, 0, 0]);
            let (hosts, ports) = match reply {
                true => ([10, 0, 0, 2, 10, 0, 0, 1], [9000u16, 40000]),
                false => ([10, 0, 0, 1, 10, 0, 0, 2], [40000, 9000]),
            };
            packet.extend(hosts);
            packet.extend(ports.map(u16::to_be_bytes).concat());
            packet.extend(seq.to_be_bytes());
            packet.extend([0, 0, 0, 0, 0x50, 0x10, 0x20, 0, 0, 0, 0, 0]);
            packet.extend(piece);
            *seq += piece.len() as u32;
            mola.process(&Packet {
                number: 0,
                timestamp: None,
                link_type: LinkType::IPV4,
                interface: 0,
                original_len: packet.len() as u32,
                checksums: Checksums::Unknown,
                data: &packet,
            });
        }
    }
    let stats = mola.stats();
    (mola.finish(), stats)
}

/// In segments of several sizes, which must not matter.
fn run_all(builder: impl Fn() -> Pair<Log>, parts: &[Part]) -> Log {
    let (found, stats) = run(builder(), parts, 1400);
    assert_eq!(stats.errors, []);
    for size in [1, 2, 7, 100, 30_000] {
        let (again, stats) = run(builder(), parts, size);
        assert_eq!(again, found, "{size}");
        assert_eq!(
            (stats.errors, stats.connections.buffered_bytes),
            (vec![], 0)
        );
    }
    found
}

fn log(log: &mut Log, event: &mut Notice<'_, ProtocolEvent<'_>>) {
    let (Origin::Stream { direction, .. } | Origin::Inner { direction, .. }) = event.origin else {
        panic!("{:?}", event.origin);
    };
    let side = match direction {
        Direction::FromInitiator => '<',
        Direction::FromResponder => '>',
    };
    let mut line = format!("{side} {}", event.id.name());
    if event.id == websocket::FRAME || event.id == websocket::CLOSE {
        event.visit_fields(|field| line += &format!(" {}", field.value()));
    } else if event.bytes.len() > 100 {
        line += &format!(" {} bytes", event.bytes.len());
    } else {
        line += &format!(" {}", String::from_utf8_lossy(event.bytes));
    }
    log.push(line);
}

/// A frame, masked if a client sends it.
fn frame(reply: bool, first: u8, data: &[u8]) -> Part {
    let mask = if reply { 0 } else { 0x80 };
    let mut frame = vec![first];
    match data.len() {
        len @ ..=125 => frame.push(mask | len as u8),
        len @ ..=0xffff => {
            frame.push(mask | 126);
            frame.extend((len as u16).to_be_bytes());
        }
        len => {
            frame.push(mask | 127);
            frame.extend((len as u64).to_be_bytes());
        }
    }
    if reply {
        frame.extend(data);
    } else {
        let mask = [0xde, 0xad, 0xbe, 0xef];
        frame.extend(mask);
        frame.extend(data.iter().zip(mask.iter().cycle()).map(|(a, b)| a ^ b));
    }
    (reply, frame)
}

fn opened(frames: &[Part]) -> Vec<Part> {
    let mut parts = vec![(false, UPGRADE.to_vec()), (true, SWITCH.to_vec())];
    parts.extend_from_slice(frames);
    parts
}

type Of<'g, K> = Node<'g, Log, K>;

/// Reads WebSocket after HTTP upgrades, the nodes set up by `http` and `websocket`.
fn upgraded(
    http: impl for<'g> FnOnce(Of<'g, http::Http>) -> Of<'g, http::Http>,
    websocket: impl for<'g> FnOnce(Of<'g, websocket::WebSocket>) -> Of<'g, websocket::WebSocket>,
) -> Pair<Log> {
    pair(registry(), Default::default()).graph(|g| {
        g.start(ipv4::Ipv4)
            .then(tcp::Tcp)
            .then_with(http::Http::new().follow_upgrade(), http)
            .then_with(websocket::WebSocket::new(), websocket);
    })
}

/// Reads what HTTP/2 streams carry as `protocol`: those that say so with their headers,
/// or if `raw`, those that do not. `h2` and `setup` set up the nodes.
fn in_streams<P: Protocol>(
    protocol: P,
    raw: bool,
    h2: impl for<'g> FnOnce(Of<'g, http2::Http2>) -> Of<'g, http2::Http2>,
    setup: impl for<'g> FnOnce(Of<'g, P::Kind>) -> Of<'g, P::Kind>,
) -> Pair<Log> {
    pair(registry(), Default::default()).graph(move |g| {
        let h2 = g
            .start(ipv4::Ipv4)
            .then(tcp::Tcp)
            .then_with(http2::Http2::new().open_streams(), h2);
        match raw {
            true => h2.then(Raw::new()).then_with(protocol, setup),
            false => h2.then_with(protocol, setup),
        };
    })
}

fn messages() -> Pair<Log> {
    upgraded(
        |n| {
            n.on(http::UPGRADE, |_, upgrade| {
                assert_eq!(upgrade.bytes, UPGRADE);
                assert_eq!(upgrade.value(http::TARGET), Some("/chat".into()));
            })
        },
        |n| {
            n.on(websocket::TEXT, log)
                .on(websocket::BINARY, log)
                .on(websocket::COMPRESSED, log)
                .on(websocket::TOO_LONG, log)
                .on(websocket::PING, log)
                .on(websocket::PONG, log)
                .on(websocket::CLOSE, log)
        },
    )
}

fn frames() -> Pair<Log> {
    upgraded(|n| n, |n| n.on(websocket::FRAME, log))
}

#[test]
fn websocket_messages() {
    let parts = opened(&[
        frame(false, 0x81, b"hello"),
        frame(true, 0x82, b"hi"),
        frame(true, 0x81, b""),
        // In three parts, with something else in between.
        frame(false, 0x01, b"one "),
        frame(false, 0x89, b"there?"),
        frame(true, 0x8a, b"there?"),
        frame(false, 0x00, b""),
        frame(false, 0x80, b"two"),
        frame(true, 0xc1, b"packed"),
        frame(false, 0x89, b""),
        frame(false, 0x88, b"\x03\xe8bye"),
        frame(true, 0x88, b""),
    ]);
    let expected = [
        "< text hello",
        "> binary hi",
        "> text ",
        "< ping there?",
        "> pong there?",
        "< text one two",
        "> compressed packed",
        "< ping ",
        "< close 1000 bye",
        "> close",
    ];
    assert_eq!(run_all(messages, &parts), expected);
    let found = run_all(frames, &parts);
    assert_eq!(found.len(), 12);
    assert_eq!(
        found[..2],
        [
            "< frame true false 1 true 5",
            "> frame true false 2 false 2"
        ]
    );
}

#[test]
fn long_websocket_messages() {
    let parts = opened(&[
        frame(false, 0x82, &[b'x'; 60_000]),
        frame(true, 0x82, &[b'x'; 65_536]),
        frame(false, 0x02, &[b'x'; 100_000]),
        frame(false, 0x80, b"more"),
        frame(true, 0x82, &[b'x'; 100_000]),
        frame(false, 0x81, b"next"),
        frame(true, 0x81, b"next"),
    ]);
    let found = run_all_long(messages, &parts);
    let expected = [
        "< binary 60000 bytes",
        "> binary 65536 bytes",
        "< too_long",
        "> too_long",
        "< text next",
        "> text next",
    ];
    assert_eq!(found, expected);
    assert_eq!(run_all(frames, &parts).len(), 7);
}

/// How much of a long message is kept depends on the segments.
fn run_all_long(builder: fn() -> Pair<Log>, parts: &[Part]) -> Log {
    let mut all = [1400, 1000, 30_000].map(|size| {
        let (mut found, stats) = run(builder(), parts, size);
        assert_eq!(
            (stats.errors, stats.connections.buffered_bytes),
            (vec![], 0)
        );
        for line in &mut found {
            if let Some(at) = line.find("too_long") {
                let len: usize = line[at + 9..].split(' ').next().unwrap().parse().unwrap();
                assert!((30_000..=65_536).contains(&len), "{line}");
                line.truncate(at + 8);
            }
        }
        found
    });
    assert!(all[1..].iter().all(|found| *found == all[0]));
    std::mem::take(&mut all[0])
}

#[test]
fn what_is_not_a_websocket() {
    for wrong in [
        // Unknown, reserved bits, a continuation of nothing, a long or split ping, and
        // a message within another.
        vec![frame(false, 0x83, b"a")],
        vec![frame(false, 0xa1, b"a")],
        vec![frame(false, 0x80, b"a")],
        vec![frame(false, 0x89, &[0; 126])],
        vec![frame(false, 0x09, b"a")],
        vec![frame(false, 0x01, b"a"), frame(false, 0x81, b"a")],
    ] {
        let (found, stats) = run(messages(), &opened(&wrong), 1400);
        assert_eq!(found, Log::new());
        assert_eq!(stats.errors, [(websocket::WEBSOCKET, 1)]);
        assert_eq!(stats.connections.buffered_bytes, 0);
    }
}

#[test]
fn upgrades_are_for_the_application() {
    let parts = opened(&[frame(false, 0x81, b"hello")]);
    // HTTP that does not follow upgrades makes no way for WebSocket.
    let builder = pair(registry(), Default::default()).graph(|g| {
        g.start(ipv4::Ipv4)
            .then(tcp::Tcp)
            .then(http::Http::new())
            .then(websocket::WebSocket::new())
            .on(websocket::TEXT, log);
    });
    assert!(run(builder, &parts, 1400).0.is_empty());
    // The server does not agree, and later it does.
    let no = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec();
    let plain = b"GET / HTTP/1.1\r\n\r\n".to_vec();
    let mut refused = vec![(false, UPGRADE.to_vec()), (true, no.clone())];
    refused.extend([(false, plain), (true, no)]);
    refused.extend(parts);
    assert_eq!(run_all(messages, &refused), ["< text hello"]);
}

fn h2(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = (payload.len() as u32).to_be_bytes()[1..].to_vec();
    frame.extend([kind, flags]);
    frame.extend(stream.to_be_bytes());
    frame.extend(payload);
    frame
}

fn fields(headers: &[(&str, &str)]) -> Vec<u8> {
    let mut block = Vec::new();
    for (name, value) in headers {
        block.extend([0x40, name.len() as u8]);
        block.extend(name.bytes());
        block.push(value.len() as u8);
        block.extend(value.bytes());
    }
    block
}

fn h2_start() -> Vec<Part> {
    let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    vec![
        (false, [&preface[..], &h2(4, 0, 0, &[])].concat()),
        (true, h2(4, 0, 0, &[])),
    ]
}

#[test]
fn websocket_in_http2() {
    let connect = fields(&[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":path", "/"),
    ]);
    let message = frame(false, 0x81, b"hello").1;
    let mut parts = h2_start();
    parts.extend([
        (false, h2(1, 4, 1, &connect)),
        (true, h2(1, 4, 1, &fields(&[(":status", "200")]))),
        (false, h2(0, 0, 1, &message[..3])),
        (false, h2(0, 0, 1, &message[3..])),
        (true, h2(0, 0, 1, &frame(true, 0x81, b"hi").1)),
    ]);
    let builder = |raw| {
        move || {
            in_streams(
                websocket::WebSocket::new(),
                raw,
                |n| n,
                |n| {
                    n.on(websocket::TEXT, |found: &mut Log, text| {
                        found.push(text.stack().from_connection().to_string());
                        log(found, text);
                    })
                },
            )
        }
    };
    let path = "tcp > http2 > http2[1] > websocket";
    let expected = [path, "< text hello", path, "> text hi"];
    assert_eq!(run_all(builder(false), &parts), expected);
    // HTTP/2 says the stream is WebSocket, so it is not a raw stream.
    assert!(run_all(builder(true), &parts).is_empty());
}

fn calls() -> Pair<Log> {
    // Its streams do not say that they are gRPC.
    in_streams(
        grpc::Grpc::new(),
        true,
        |n| {
            n.on(http2::END, |found: &mut Log, end| {
                let status = http::header(end, "grpc-status");
                found.extend(status.map(|status| format!("status {status}")));
            })
        },
        |n| {
            n.on(grpc::MESSAGE, |_, message| {
                assert_eq!(message.value(grpc::METHOD), Some("/a.B/C".into()));
                assert_eq!(message.fields().len(), 1);
            })
            .on(grpc::MESSAGE, log)
            .on(grpc::COMPRESSED, log)
            .on(grpc::TOO_LONG, log)
        },
    )
}

fn message(compressed: u8, data: &[u8]) -> Vec<u8> {
    let mut message = vec![compressed];
    message.extend((data.len() as u32).to_be_bytes());
    message.extend(data);
    message
}

fn call(request: &[u8], answer: &[u8]) -> Vec<Part> {
    let mut parts = h2_start();
    parts.push((
        false,
        h2(
            1,
            4,
            1,
            &fields(&[(":method", "POST"), (":path", "/a.B/C")]),
        ),
    ));
    parts.extend(
        request
            .chunks(16_000)
            .map(|part| (false, h2(0, 0, 1, part))),
    );
    parts.push((false, h2(0, 1, 1, &[])));
    parts.push((true, h2(1, 4, 1, &fields(&[(":status", "200")]))));
    parts.extend(answer.chunks(16_000).map(|part| (true, h2(0, 0, 1, part))));
    parts.push((true, h2(1, 5, 1, &fields(&[("grpc-status", "0")]))));
    parts
}

#[test]
fn grpc_messages() {
    let request = [message(0, b"one"), message(0, b""), message(1, b"packed")].concat();
    let parts = call(&request, &message(0, b"answer"));
    let expected = [
        "< message one",
        "< message ",
        "< compressed packed",
        "> message answer",
        "status 0",
    ];
    assert_eq!(run_all(calls, &parts), expected);
}

#[test]
fn long_grpc_messages() {
    let request = [
        message(0, &[1; 65_536]),
        message(0, &[1; 100_000]),
        message(0, b"next"),
    ];
    let parts = call(&request.concat(), b"");
    let expected = [
        "< message 65536 bytes",
        "< too_long",
        "< message next",
        "status 0",
    ];
    assert_eq!(run_all_long(calls, &parts), expected);
}

#[test]
fn what_is_not_grpc() {
    let (found, stats) = run(calls(), &call(b"hello world", b""), 1400);
    assert_eq!(found, ["status 0"]);
    assert_eq!(stats.errors, [(grpc::GRPC, 1)]);
    assert_eq!(stats.connections.buffered_bytes, 0);
}
