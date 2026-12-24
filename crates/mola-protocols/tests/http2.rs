//! HTTP/2, in the clear.

use std::collections::BTreeMap;

use mola_core::*;
use mola_protocols::{http, http2, ipv4, registry, tcp};

mod common;
use common::{Pair, one, pair};

/// A side's bytes: whether they are the server's, what they are, and whether they were
/// seen.
type Part = (bool, Vec<u8>, bool);

fn client(frames: &[Vec<u8>]) -> Part {
    (false, frames.concat(), true)
}

fn server(frames: &[Vec<u8>]) -> Part {
    (true, frames.concat(), true)
}

fn lost(part: Part) -> Part {
    (part.0, part.1, false)
}

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const PUSH_PROMISE: u8 = 5;
const GOAWAY: u8 = 7;
const CONTINUATION: u8 = 9;

const END_STREAM: u8 = 1;
const END_HEADERS: u8 = 4;
const PADDED: u8 = 8;
const PRIORITY: u8 = 0x20;
const LAST: u8 = END_STREAM | END_HEADERS;

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = (payload.len() as u32).to_be_bytes()[1..].to_vec();
    frame.extend([kind, flags]);
    frame.extend(stream.to_be_bytes());
    frame.extend(payload);
    frame
}

/// Headers, not compressed. Each goes into the table.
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

fn get(path: &str) -> Vec<u8> {
    let method = (":method", "GET");
    fields(&[method, (":authority", "a.example"), (":path", path)])
}

fn ok() -> Vec<u8> {
    fields(&[(":status", "200")])
}

/// What both sides start with.
fn opening() -> [Part; 2] {
    let settings = frame(SETTINGS, 0, 0, &[0, 3, 0, 0, 0, 100]);
    [
        client(&[PREFACE.to_vec(), settings.clone()]),
        server(&[settings]),
    ]
}

type Log = Vec<String>;

fn process(mola: &mut Mola, parts: &[Part], size: usize) {
    process_on(9000, mola, parts, size);
}

fn process_on(port: u16, mola: &mut Mola, parts: &[Part], size: usize) {
    for data in segments(port, parts, size) {
        mola.process(&packet(&data));
    }
}

fn packet(data: &[u8]) -> Packet<'_> {
    Packet {
        number: 0,
        timestamp: None,
        link_type: LinkType::IPV4,
        interface: 0,
        original_len: data.len() as u32,
        checksums: Checksums::Unknown,
        data,
    }
}

/// The packets that carry the parts that were seen, in pieces of this size.
fn segments(port: u16, parts: &[Part], size: usize) -> Vec<Vec<u8>> {
    let mut segments = Vec::new();
    let mut next = [1u32; 2];
    for (reply, data, seen) in parts {
        for piece in data.chunks(size) {
            let seq = &mut next[usize::from(*reply)];
            let mut packet = vec![0x45, 0];
            packet.extend((40 + piece.len() as u16).to_be_bytes());
            packet.extend([0, 1, 0x40, 0, 64, 6, 0, 0, 10, 0, 0]);
            let (from, ports) = match reply {
                true => ([2, 10, 0, 0, 1], [port, 40000]),
                false => ([1, 10, 0, 0, 2], [40000, port]),
            };
            packet.extend(from);
            packet.extend(ports.map(u16::to_be_bytes).concat());
            packet.extend(seq.to_be_bytes());
            packet.extend([0, 0, 0, 0, 0x50, 0x10, 0x20, 0, 0, 0, 0, 0]);
            packet.extend(piece);
            *seq += piece.len() as u32;
            if *seen {
                segments.push(packet);
            }
        }
    }
    segments
}

fn run_in(builder: Pair<Log>, parts: &[Part], size: usize) -> (Log, Stats) {
    let mut mola = builder.build().unwrap();
    process(&mut mola, parts, size);
    let stats = mola.stats();
    (mola.finish(), stats)
}

/// Runs it in segments of several sizes, which must not matter.
fn run(builder: impl Fn() -> Pair<Log>, parts: &[Part]) -> Log {
    let (found, stats) = run_in(builder(), parts, 1400);
    assert_eq!(stats.errors, []);
    assert_eq!(stats.connections.buffered_bytes, 0);
    for size in [1, 7, 100] {
        let (again, stats) = run_in(builder(), parts, size);
        assert_eq!(stats.errors, []);
        // Bodies come in more pieces then.
        assert_eq!(without_data(&again), without_data(&found), "{size}");
    }
    // Nor must a port that usually means something else.
    for (port, size) in [(80, 1400), (80, 1), (80, 10), (443, 1400), (443, 1)] {
        let mut mola = builder().build().unwrap();
        process_on(port, &mut mola, parts, size);
        assert_eq!(mola.connection_stats().buffered_bytes, 0);
        let again = mola.finish();
        assert_eq!(
            without_data(&again),
            without_data(&found),
            "port {port}, {size}"
        );
    }
    found
}

fn without_data(log: &Log) -> Log {
    let is_data = |line: &&String| line.contains(" data") || line.contains(" body");
    log.iter().filter(|line| !is_data(line)).cloned().collect()
}

fn side(direction: Direction) -> char {
    match direction {
        Direction::FromInitiator => '<',
        Direction::FromResponder => '>',
    }
}

fn start<T>(event: &Notice<'_, T>) -> String {
    let (Origin::Stream { direction, .. } | Origin::Inner { direction, .. }) = event.origin else {
        panic!("not from a stream: {:?}", event.origin);
    };
    format!("{}{}", side(direction), event.stream_id().unwrap_or(0))
}

fn log(log: &mut Log, event: &mut Notice<'_, ProtocolEvent<'_>>) {
    let mut line = format!("{} {}", start(event), event.id.name());
    for id in [
        http2::METHOD,
        http2::TARGET,
        http2::STATUS,
        http2::TYPE,
        http2::SETTING,
        http2::SETTING_VALUE,
        http2::LAST_STREAM,
        http2::ERROR_CODE,
        http2::DEBUG_DATA,
    ] {
        if let Some(field) = event.field(id) {
            line += &format!(" {}", field.value());
        }
    }
    if event.id == http2::BODY {
        line += &format!(" {}", String::from_utf8_lossy(event.bytes));
    }
    log.push(line);
}

fn log_data(log: &mut Log, data: &mut Notice<'_, StreamData<'_>>) {
    let text = String::from_utf8_lossy(&data.bytes);
    log.push(format!("{} data {text}", start(data)));
}

fn streams() -> Pair<Log> {
    pair(registry(), Default::default())
        .on(http2::STREAM_START, log)
        .on(http2::STREAM_END, log)
        .on(http2::STREAM_DATA, log_data)
        .on(http2::RESET, log)
        .on(http2::GOAWAY, log)
}

fn messages() -> Pair<Log> {
    pair(registry(), Default::default())
        .on(http2::REQUEST, log)
        .on(http2::RESPONSE, log)
        .on(http2::BODY, log)
        .on(http2::END, log)
}

fn everything() -> Pair<Log> {
    streams()
        .on(http2::FRAME, log)
        .on(http2::SETTINGS, log)
        .on(http2::REQUEST, log)
        .on(http2::RESPONSE, log)
        .on(http2::BODY, log)
        .on(http2::END, log)
}

/// A request and its answer, with what came before.
fn exchange() -> Vec<Part> {
    let mut parts = opening().to_vec();
    parts.push(client(&[frame(HEADERS, LAST, 1, &get("/a"))]));
    parts.push(server(&[
        frame(HEADERS, END_HEADERS, 1, &ok()),
        frame(DATA, END_STREAM, 1, b"hello"),
    ]));
    parts
}

#[test]
fn every_level_in_order() {
    let expected = [
        "<0 frame 4",
        "<0 settings 3 100",
        ">0 frame 4",
        ">0 settings 3 100",
        "<1 frame 1",
        "<1 stream_start",
        "<1 request GET /a",
        "<1 end",
        ">1 frame 1",
        ">1 response 200",
        ">1 frame 0",
        ">1 data hello",
        ">1 body hello",
        ">1 end",
        ">1 stream_end",
    ];
    assert_eq!(run(everything, &exchange()), expected);
}

#[test]
fn paths_and_fields() {
    fn check(event: &mut Notice<'_, ProtocolEvent<'_>>, path: &str) {
        assert_eq!(event.stack().from_connection().to_string(), path);
        assert_eq!(event.stream_id(), Some(1));
    }
    let header = |event: &Notice<'_, ProtocolEvent<'_>>, name| {
        http::header(event, name).map(|value| value.to_string())
    };
    let builder = pair(registry(), Default::default())
        .on(http2::STREAM_START, move |count: &mut usize, event| {
            check(event, "tcp > http2 > http2[1]");
            assert_eq!(header(event, ":path").unwrap(), "/a");
            assert_eq!(header(event, ":authority").unwrap(), "a.example");
            *count += 1;
        })
        .on(http2::REQUEST, move |count, event| {
            check(event, "tcp > http2 > http2[1]");
            let head = b"GET /a HTTP/2\r\nhost: a.example\r\n\r\n";
            assert_eq!(event.bytes, head);
            assert_eq!(event.value(http2::VERSION).unwrap().to_string(), "2");
            assert_eq!(header(event, "Host").unwrap(), "a.example");
            assert_eq!(event.protocol, http2::HTTP2);
            *count += 1;
        })
        .on(http2::RESPONSE, move |count, event| {
            check(event, "tcp > http2 > http2[1]");
            assert_eq!(event.bytes, b"HTTP/2 200\r\n\r\n");
            assert_eq!(event.value(http2::VERSION).unwrap().to_string(), "2");
            *count += 1;
        });
    let mut mola = builder.build().unwrap();
    process(&mut mola, &exchange(), 1400);
    assert_eq!(mola.finish(), 3);
}

/// What one stream of the recording had.
#[derive(Debug, Default, Clone, PartialEq)]
struct Seen {
    heads: String,
    bodies: [Vec<u8>; 2],
    ends: usize,
    trailers: String,
}

fn recording() -> Vec<Part> {
    let part = |line: &str| {
        let hex = &line[2..];
        let byte = |i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap();
        let data = (0..hex.len()).step_by(2).map(byte).collect();
        (line.starts_with('>'), data, true)
    };
    include_str!("data/http2.txt").lines().map(part).collect()
}

fn collect() -> Pair<BTreeMap<u64, Seen>> {
    fn of<'s, T>(all: &'s mut BTreeMap<u64, Seen>, event: &Notice<'_, T>) -> &'s mut Seen {
        all.entry(event.stream_id().unwrap_or(0)).or_default()
    }
    pair(registry(), Default::default())
        .on(http2::REQUEST, |all, event| {
            let (method, target) = (event.value(http2::METHOD), event.value(http2::TARGET));
            let head = format!("{} {}", method.unwrap(), target.unwrap());
            of(all, event).heads += &head;
        })
        .on(http2::RESPONSE, |all, event| {
            of(all, event).heads += &format!(" {}", event.value(http2::STATUS).unwrap());
        })
        .on(http2::BODY, |all, event| {
            let Origin::Stream { direction, .. } = event.origin else {
                panic!("{:?}", event.origin);
            };
            let body = usize::from(direction == Direction::FromResponder);
            of(all, event).bodies[body].extend(event.bytes);
        })
        .on(http2::END, |all, event| {
            let trailer = http::header(event, "x-sum").map(|value| value.to_string());
            let seen = of(all, event);
            seen.ends += 1;
            seen.trailers.extend(trailer);
        })
}

/// Between programs that know nothing of this one.
#[test]
fn a_recorded_session() {
    let body = |len: usize, add: usize| -> Vec<u8> {
        let byte = |i| b'a' + ((i * 7 + add) % 26) as u8;
        (0..len).map(byte).collect()
    };
    let reversed: Vec<u8> = body(500, 3).into_iter().rev().collect();
    let expected = [
        ("GET /first 200", vec![], b"hello /first".to_vec(), ""),
        ("GET /large 200", vec![], body(20000, 1), ""),
        ("POST /echo 200", body(500, 3), reversed, ""),
        ("GET /none 204", vec![], vec![], ""),
        ("GET /trailers 200", vec![], b"with trailers".to_vec(), "42"),
        (
            "GET /a?b=c%20d 200",
            vec![],
            b"hello /a?b=c%20d".to_vec(),
            "",
        ),
        ("GET /reset 200", vec![], b"partial".to_vec(), ""),
        ("GET /first 200", vec![], b"hello /first".to_vec(), ""),
    ];
    for size in [1400, 1, 50] {
        let mut mola = collect().build().unwrap();
        process(&mut mola, &recording(), size);
        let stats = mola.stats();
        assert_eq!(
            (stats.errors, stats.connections.buffered_bytes),
            (vec![], 0)
        );
        let found = mola.finish();
        assert_eq!(found.len(), expected.len());
        for (seen, (heads, sent, answer, trailers)) in found.values().zip(&expected) {
            assert_eq!(seen.heads, *heads);
            assert!(seen.bodies == [sent.clone(), answer.clone()], "{heads}");
            assert_eq!(seen.trailers, *trailers);
            // The answer that was cut off has none.
            let ends = if heads.contains("reset") { 1 } else { 2 };
            assert_eq!(seen.ends, ends, "{heads}");
        }
    }
}

#[test]
fn frames_take_no_decompression() {
    let mut parts = opening().to_vec();
    // No header has the number 127.
    parts.push(client(&[
        frame(HEADERS, LAST, 1, &[0xff, 0]),
        frame(99, 0, 3, b"unknown"),
        frame(GOAWAY, 0, 0, &[0; 8]),
    ]));
    let frames = || pair(registry(), Default::default()).on(http2::FRAME, log);
    let expected = [
        "<0 frame 4",
        ">0 frame 4",
        "<1 frame 1",
        "<3 frame 99",
        "<0 frame 7",
    ];
    assert_eq!(run(frames, &parts), expected);
    // Others find the mistake, and still see all the frames.
    let (found, stats) = run_in(messages().on(http2::FRAME, log), &parts, 1400);
    assert_eq!(found, expected);
    assert_eq!(stats.errors, [(http2::HTTP2, 1)]);
}

#[test]
fn headers_in_every_shape() {
    let block = get("/b");
    let (first, rest) = block.split_at(10);
    let (second, third) = rest.split_at(3);
    let padded = |before: &[u8], data: &[u8]| [&[4u8][..], before, data, &[0; 4]].concat();
    let shapes = [
        vec![frame(HEADERS, LAST | PADDED, 1, &padded(&[], &block))],
        vec![frame(
            HEADERS,
            LAST | PRIORITY,
            1,
            &[&[0, 0, 0, 0, 9], &block[..]].concat(),
        )],
        vec![frame(
            HEADERS,
            LAST | PRIORITY | PADDED,
            1,
            &padded(&[0, 0, 0, 0, 9], &block),
        )],
        vec![
            frame(HEADERS, END_STREAM | PADDED, 1, &padded(&[], first)),
            frame(CONTINUATION, 0, 1, second),
            frame(CONTINUATION, 0, 1, &[]),
            frame(CONTINUATION, END_HEADERS, 1, third),
        ],
        vec![
            frame(HEADERS, END_STREAM, 1, &block),
            frame(CONTINUATION, END_HEADERS, 1, &[]),
        ],
    ];
    for frames in shapes {
        let mut parts = opening().to_vec();
        parts.push(client(&frames));
        assert_eq!(run(messages, &parts), ["<1 request GET /b", "<1 end"]);
    }
}

#[test]
fn bodies_in_every_shape() {
    let mut parts = opening().to_vec();
    parts.push(client(&[
        frame(HEADERS, END_HEADERS, 1, &get("/b")),
        frame(DATA, PADDED, 1, b"\x03one\0\0\0"),
        frame(DATA, 0, 1, b""),
        // Nothing but padding.
        frame(DATA, PADDED, 1, b"\x02\0\0"),
        frame(DATA, PADDED, 1, b"\x00two"),
        frame(DATA, END_STREAM, 1, b""),
    ]));
    let expected = ["<1 request GET /b", "<1 body one", "<1 body two", "<1 end"];
    assert_eq!(run(messages, &parts), expected);
    // Longer than it can be.
    let mut parts = opening().to_vec();
    parts.push(client(&[
        frame(HEADERS, END_HEADERS, 1, &get("/b")),
        frame(DATA, PADDED, 1, b"\x09no"),
    ]));
    let (found, stats) = run_in(messages(), &parts, 1400);
    assert_eq!(found, ["<1 request GET /b"]);
    assert_eq!(stats.errors, [(http2::HTTP2, 1)]);
}

#[test]
fn streams_take_turns() {
    let mut parts = opening().to_vec();
    parts.push(client(&[
        frame(HEADERS, LAST, 1, &get("/1")),
        frame(HEADERS, LAST, 3, &get("/3")),
    ]));
    parts.push(server(&[
        frame(HEADERS, END_HEADERS, 3, &ok()),
        frame(DATA, 0, 3, b"a"),
        frame(HEADERS, END_HEADERS, 1, &ok()),
        frame(DATA, 0, 1, b"b"),
        frame(DATA, END_STREAM, 3, b"c"),
        frame(DATA, END_STREAM, 1, b"d"),
    ]));
    let expected = [
        "<1 stream_start",
        "<3 stream_start",
        ">3 data a",
        ">1 data b",
        ">3 data c",
        ">3 stream_end",
        ">1 data d",
        ">1 stream_end",
    ];
    assert_eq!(run(streams, &parts), expected);
}

#[test]
fn interim_answers_and_trailers() {
    let mut parts = opening().to_vec();
    parts.push(client(&[frame(HEADERS, LAST, 1, &get("/a"))]));
    parts.push(server(&[
        frame(HEADERS, END_HEADERS, 1, &fields(&[(":status", "103")])),
        frame(HEADERS, END_HEADERS, 1, &ok()),
        frame(DATA, 0, 1, b"x"),
        frame(HEADERS, LAST, 1, &fields(&[("grpc-status", "0")])),
    ]));
    let expected = [
        "<1 request GET /a",
        "<1 end",
        ">1 response 103",
        ">1 end",
        ">1 response 200",
        ">1 body x",
        ">1 end",
    ];
    assert_eq!(run(messages, &parts), expected);
}

#[test]
fn a_reset_stream_is_not_complete() {
    let code = [0, 0, 0, 8];
    let mut parts = opening().to_vec();
    parts.push(client(&[frame(HEADERS, LAST, 1, &get("/a"))]));
    parts.push(server(&[
        frame(HEADERS, END_HEADERS, 1, &ok()),
        frame(DATA, 0, 1, b"half"),
    ]));
    parts.push(client(&[frame(RST_STREAM, 0, 1, &code)]));
    // Already on its way.
    parts.push(server(&[
        frame(DATA, END_STREAM, 1, b"more"),
        frame(HEADERS, LAST, 1, &fields(&[(":status", "500")])),
    ]));
    parts.push(client(&[frame(RST_STREAM, 0, 1, &code)]));
    let expected = [
        "<1 stream_start",
        ">1 data half",
        "<1 reset 8",
        "<1 stream_end 8",
        "<1 reset 8",
    ];
    assert_eq!(run(streams, &parts), expected);
    let found = run(messages, &parts);
    assert_eq!(found.iter().filter(|l| l.ends_with(" end")).count(), 1);
}

#[test]
fn the_end_of_a_connection() {
    let mut parts = exchange();
    parts.push(server(&[frame(GOAWAY, 0, 0, b"\0\0\0\x01\0\0\0\x0bcalm")]));
    let found = run(streams, &parts);
    assert_eq!(found.last().unwrap(), ">0 goaway 1 11 63616c6d");
}

#[test]
fn streams_are_read_as_asked() {
    let connect = fields(&[(":method", "CONNECT"), (":authority", "b.example:80")]);
    let mut parts = opening().to_vec();
    let inside = b"GET /inside HTTP/1.1\r\n\r\n";
    parts.push(client(&[
        frame(HEADERS, END_HEADERS, 1, &connect),
        frame(HEADERS, END_HEADERS, 3, &get("/not-a-tunnel")),
    ]));
    parts.push(server(&[frame(HEADERS, END_HEADERS, 1, &ok())]));
    parts.push(client(&[
        frame(DATA, 0, 1, &inside[..9]),
        frame(DATA, 0, 3, inside),
        frame(DATA, 0, 1, &inside[9..]),
    ]));
    let builder = || {
        requests(tunnels(), |log: &mut Log, request| {
            let target = http::value(request, http::TARGET).unwrap();
            log.push(format!("{} {target}", request.stack().from_connection()));
        })
    };
    // Requests of HTTP/2 are its own; HTTP/1.1 in the tunnel is on top of the stream.
    let expected = [
        "tcp > http2 > http2[1] b.example:80",
        "tcp > http2 > http2[3] /not-a-tunnel",
        "tcp > http2 > http2[1] > http /inside",
    ];
    assert_eq!(run(builder, &parts), expected);
}

/// A CONNECT on stream 1, a request on stream 3, then one through the tunnel.
fn tunnel_parts() -> Vec<Part> {
    let connect = fields(&[(":method", "CONNECT"), (":authority", "b.example:80")]);
    let mut parts = opening().to_vec();
    let inside = b"GET /inside HTTP/1.1\r\n\r\n";
    parts.push(client(&[
        frame(HEADERS, END_HEADERS, 1, &connect),
        frame(HEADERS, END_HEADERS, 3, &get("/not-a-tunnel")),
    ]));
    parts.push(server(&[frame(HEADERS, END_HEADERS, 1, &ok())]));
    parts.push(client(&[frame(DATA, 0, 1, inside)]));
    parts
}

/// Calls `callback` on requests of HTTP/2, and of HTTP/1.1 in its tunnels.
fn requests<S: Clone + Send + 'static>(
    builder: Pair<S>,
    callback: impl for<'a, 'b> Fn(&'b mut S, &'b mut Notice<'a, ProtocolEvent<'a>>)
    + Clone
    + Send
    + Sync
    + 'static,
) -> Pair<S> {
    builder
        .on(http2::REQUEST, callback.clone())
        .on(http::REQUEST, callback)
}

fn tunnels() -> Pair<Log> {
    pair(registry(), Default::default()).on(http2::STREAM_START, |_, stream| {
        if http::header(stream, ":method") == Some("CONNECT".into()) {
            stream.read_as(Guess);
        }
    })
}

#[test]
fn stream_layers_have_keys() {
    let builder = || {
        requests(tunnels(), |log: &mut Log, request| {
            let keys: Vec<_> = request
                .stack()
                .streams()
                .map(|layer| {
                    let key = layer.id().unwrap();
                    let layers: Vec<_> = key.layers.iter().map(|l| l.to_string()).collect();
                    format!("{layer}={}", layers.join(","))
                })
                .collect();
            log.push(keys.join(" "));
        })
    };
    let expected = [
        "http2=http2 http2[1]=http2,http2[1]",
        // The same HTTP/2, another stream.
        "http2=http2 http2[3]=http2,http2[3]",
        // HTTP/1.1 in the tunnel.
        "http2=http2 http2[1]=http2,http2[1] http=http2,http2[1],http",
    ];
    assert_eq!(run(builder, &tunnel_parts()), expected);
}

#[test]
fn any_stream_layer_can_be_skipped() {
    // At the CONNECT, the layer that skip() is called on.
    let skipping = |which: &'static str| {
        move || {
            requests(tunnels(), move |log: &mut Log, request| {
                let target = http::value(request, http::TARGET).unwrap();
                log.push(target.to_string());
                if target.to_string() == "b.example:80" {
                    let stack = request.stack();
                    let layer = stack.streams().find(|layer| layer.to_string() == which);
                    assert!(layer.unwrap().skip());
                }
            })
        }
    };
    let parts = tunnel_parts();
    // Its stream: what goes through the tunnel, but not stream 3.
    let stream = ["b.example:80", "/not-a-tunnel"];
    assert_eq!(run(skipping("http2[1]"), &parts), stream);
    // A protocol in no stream: the whole connection.
    assert_eq!(run(skipping("http2"), &parts), ["b.example:80"]);
}

#[test]
fn a_request_that_the_server_makes_up() {
    let mut parts = opening().to_vec();
    parts.push(client(&[frame(HEADERS, LAST, 1, &get("/a"))]));
    parts.push(server(&[
        frame(
            PUSH_PROMISE,
            END_HEADERS,
            1,
            &[&[0, 0, 0, 2], &get("/style")[..]].concat(),
        ),
        frame(HEADERS, LAST, 1, &ok()),
        frame(HEADERS, END_HEADERS, 2, &ok()),
        frame(DATA, END_STREAM, 2, b"css"),
    ]));
    let found = run(|| messages().on(http2::STREAM_END, log), &parts);
    let expected = [
        "<1 request GET /a",
        "<1 end",
        ">2 request GET /style",
        ">2 end",
        ">1 response 200",
        ">1 end",
        ">1 stream_end",
        ">2 response 200",
        ">2 body css",
        ">2 end",
        ">2 stream_end",
    ];
    assert_eq!(found, expected);
}

#[test]
fn after_lost_bytes_only_frames_are_read() {
    let mut parts = opening().to_vec();
    parts.push(client(&[frame(HEADERS, LAST, 1, &get("/1"))]));
    parts.push(server(&[
        frame(HEADERS, END_HEADERS, 1, &ok()),
        frame(DATA, 0, 1, b"a"),
    ]));
    parts.push(lost(server(&[frame(DATA, 0, 1, b"b")])));
    parts.push(server(&[
        frame(DATA, END_STREAM, 1, b"c"),
        frame(HEADERS, LAST, 1, &ok()),
    ]));
    // The client's side is as before.
    parts.push(client(&[frame(HEADERS, LAST, 3, &get("/3"))]));
    let (found, stats) = run_in(everything(), &parts, 1400);
    assert_eq!(stats.errors, []);
    let expected = [
        ">1 data a",
        ">1 body a",
        "<3 frame 1",
        "<3 stream_start",
        "<3 request GET /3",
        "<3 end",
        // These waited for what was lost.
        ">1 frame 0",
        ">1 frame 1",
    ];
    assert_eq!(found[found.len() - 8..], expected);
}

/// Without the start, there is no reading headers.
#[test]
fn a_connection_that_was_joined_late() {
    let parts = &exchange()[2..];
    let (found, stats) = run_in(everything(), parts, 1400);
    assert_eq!((found.len(), stats.errors), (0, vec![]));
    let builder = everything().on(CONNECTION_START, |_, start| start.read_as(http2::HTTP2));
    let (found, stats) = run_in(builder, parts, 1400);
    assert_eq!(found, ["<1 frame 1", ">1 frame 1", ">1 frame 0"]);
    assert_eq!(stats.errors, []);
}

#[test]
fn bodies_go_on_after_bad_headers() {
    let mut parts = opening().to_vec();
    parts.push(client(&[
        frame(HEADERS, END_HEADERS, 1, &get("/1")),
        frame(HEADERS, LAST, 3, &[0xff, 0]),
        frame(DATA, END_STREAM, 1, b"body"),
        frame(HEADERS, LAST, 5, &get("/5")),
    ]));
    let (found, stats) = run_in(messages(), &parts, 1400);
    assert_eq!(found, ["<1 request GET /1", "<1 body body", "<1 end"]);
    assert_eq!(stats.errors, [(http2::HTTP2, 1)]);
    // Something else between two parts of the same headers.
    let mut parts = opening().to_vec();
    parts.push(client(&[
        frame(HEADERS, END_STREAM, 1, &get("/1")),
        frame(DATA, 0, 1, b"body"),
        frame(CONTINUATION, END_HEADERS, 1, b""),
    ]));
    let (found, stats) = run_in(messages(), &parts, 1400);
    assert_eq!((found.len(), stats.errors), (0, vec![(http2::HTTP2, 1)]));
}

/// A value cannot pretend to be another header.
#[test]
fn headers_stay_apart() {
    let block = fields(&[
        (":method", "GET"),
        (":path", "/ HTTP/2\r\nhost: evil"),
        ("a", "b\r\nhost: evil"),
        ("host: evil\r\nc", "d"),
        ("e f", "g"),
        ("", "h"),
    ]);
    let mut parts = opening().to_vec();
    parts.push(client(&[frame(HEADERS, LAST, 1, &block)]));
    let check = |count: &mut usize, event: &mut Notice<'_, ProtocolEvent<'_>>| {
        assert_eq!(http::header(event, "host"), None);
        let value = http::header(event, "a").unwrap().to_string();
        assert_eq!(value, "b  host: evil");
        *count += 1;
    };
    let mut mola = one(
        Mola::new(registry()),
        Tap::new(0)
            .on(http2::REQUEST, check)
            .on(http2::STREAM_START, check),
    )
    .unwrap();
    process(&mut mola, &parts, 1400);
    assert_eq!(mola.stats().errors, [(http2::HTTP2, 1)]);
    assert_eq!(mola.finish(), 2);
}

/// A few bytes that stand for a lot.
#[test]
fn headers_that_expand() {
    let large = "x".repeat(100);
    let mut block = fields(&[(":method", "GET"), (":path", "/"), ("a", &large)]);
    block.extend([0xbe; 10_000]);
    let mut parts = opening().to_vec();
    parts.push(client(&[frame(HEADERS, LAST, 1, &block)]));
    parts.push(client(&[frame(HEADERS, LAST, 3, &get("/next"))]));
    let builder =
        pair(registry(), Default::default()).on(http2::REQUEST, |log: &mut Log, request| {
            log.push((request.bytes.len() < 60_000).to_string());
        });
    let (found, stats) = run_in(builder, &parts, 1400);
    assert_eq!(found, ["true", "true"]);
    assert_eq!(stats.errors, [(http2::HTTP2, 1)]);
}

#[test]
fn damage_does_no_harm() {
    let original = recording();
    let mut seed = 7u64;
    let mut random = |below: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed >> 11) as usize % below
    };
    for round in 0..300 {
        let mut parts = original.clone();
        for _ in 0..1 + random(4) {
            let part = random(parts.len());
            let data = &mut parts[part].1;
            match random(4) {
                0 => parts[part].2 = false,
                1 => {
                    let from = random(data.len());
                    data.drain(from..(from + 1 + random(20)).min(data.len()));
                }
                // Mostly where the frames are short.
                _ => {
                    let at = random(data.len().min(400));
                    data[at] = random(256) as u8;
                }
            }
        }
        run_in(everything(), &parts, [1400, 100, 9][round % 3]);
    }
}

/// Two streams whose answers take turns.
fn taking_turns() -> Vec<Part> {
    let mut parts = opening().to_vec();
    parts.push(client(&[
        frame(HEADERS, LAST, 1, &get("/1")),
        frame(HEADERS, LAST, 3, &get("/3")),
    ]));
    parts.push(server(&[
        frame(HEADERS, END_HEADERS, 3, &ok()),
        frame(DATA, 0, 3, b"a"),
        frame(HEADERS, END_HEADERS, 1, &ok()),
        frame(DATA, 0, 1, b"b"),
        frame(DATA, END_STREAM, 3, b"c"),
        frame(DATA, END_STREAM, 1, b"d"),
    ]));
    parts
}

/// Skips the first stream as it starts.
fn skip_first<T>(_: &mut T, start: &mut Notice<'_, ProtocolEvent<'_>>) {
    if start.stream_id() == Some(1) {
        start.stream().unwrap().skip();
    }
}

#[test]
fn a_skipped_stream_goes_quiet() {
    let skipping = || streams().on(http2::STREAM_START, skip_first);
    let expected = [
        "<1 stream_start",
        "<3 stream_start",
        ">3 data a",
        ">3 data c",
        ">3 stream_end",
    ];
    assert_eq!(run(skipping, &taking_turns()), expected);
    let mut mola = skipping().build().unwrap();
    process(&mut mola, &taking_turns(), 1400);
    let stats = mola.connection_stats();
    assert_eq!((stats.streams_skipped, stats.skipped), (1, 0));
}

#[test]
fn another_tap_still_sees_a_skipped_stream() {
    let all = Tap::new(Log::new())
        .on(http2::STREAM_START, log)
        .on(http2::STREAM_END, log)
        .on(http2::STREAM_DATA, log_data);
    let (builder, all) = pair(registry(), ())
        .on(http2::STREAM_START, skip_first)
        .tap(all);
    let mut mola = builder.build().unwrap();
    process(&mut mola, &taking_turns(), 7);
    // Still followed, for the other.
    assert_eq!(mola.connection_stats().streams_skipped, 0);
    let unskipped = run_in(streams(), &taking_turns(), 7).0;
    assert_eq!(mola.take(all), unskipped);
}

#[test]
fn headers_of_skipped_streams_are_still_read() {
    // The second answer refers to what the first put in the table.
    let mut parts = opening().to_vec();
    parts.push(client(&[
        frame(HEADERS, LAST, 1, &get("/1")),
        frame(HEADERS, LAST, 3, &get("/3")),
    ]));
    parts.push(server(&[
        frame(HEADERS, END_HEADERS, 1, &ok()),
        frame(DATA, END_STREAM, 1, b"b"),
        frame(HEADERS, END_HEADERS, 3, &[0x80 | 62]),
        frame(DATA, END_STREAM, 3, b"c"),
    ]));
    let skipping = || messages().on(http2::STREAM_START, skip_first);
    let expected = [
        "<3 request GET /3",
        "<3 end",
        ">3 response 200",
        ">3 body c",
        ">3 end",
    ];
    assert_eq!(run(skipping, &parts), expected);
}

#[test]
fn a_skipped_connection_has_no_streams_to_skip() {
    let mut mola = one(
        Mola::new(registry()),
        Tap::new(()).on(http2::STREAM_START, |(), start| {
            start.connection().unwrap().skip();
            start.stream().unwrap().skip();
        }),
    )
    .unwrap();
    process(&mut mola, &taking_turns(), 1400);
    let stats = mola.connection_stats();
    assert_eq!((stats.skipped, stats.streams_skipped), (1, 0));
}

#[test]
fn workers_skip_streams_as_one_engine_does() {
    // Connections on several ports, so that they spread over the workers.
    let segments: Vec<_> = (9000..9008)
        .flat_map(|port| segments(port, &taking_turns(), 100))
        .collect();
    let skipping = || streams().on(http2::STREAM_START, skip_first);
    let mut one = skipping().build().unwrap();
    segments.iter().for_each(|data| one.process(&packet(data)));
    let mut expected = one.finish();
    expected.sort();
    let parallel = skipping().parallel(3, common::distribution_keys()).unwrap();
    let packets = segments.iter().map(|data| packet(data));
    let mut all = parallel
        .run(&mut MemoryCapture::new(packets))
        .unwrap()
        .states
        .concat();
    all.sort();
    assert_eq!(all, expected);
    assert!(!all.iter().any(|line| line.contains("1 data")));
}

#[test]
fn connection_events_are_in_no_stream() {
    let mut parts = opening().to_vec();
    parts.push(client(&[frame(HEADERS, LAST, 1, &get("/a"))]));
    let builder = || {
        let note = |log: &mut Log, e: &mut Notice<'_, ProtocolEvent<'_>>| {
            let stack = e.stack().from_connection();
            log.push(format!("{} {stack} {:?}", e.id.name(), e.stream_id()));
        };
        pair(registry(), Default::default())
            .on(http2::SETTINGS, note)
            .on(http2::STREAM_START, note)
    };
    let expected = [
        "settings tcp > http2 None",
        "settings tcp > http2 None",
        "stream_start tcp > http2 > http2[1] Some(1)",
    ];
    assert_eq!(run(builder, &parts), expected);
}

/// The layer of HTTP/2 itself in the request's stack.
fn h2_of<'a>(request: &Notice<'a, ProtocolEvent<'a>>) -> StreamLayer<'a> {
    let found = request.stack().find_protocol(http2::HTTP2).unwrap();
    *found.as_stream().unwrap()
}

/// The layer of the request's HTTP/2 stream.
fn stream_of<'a>(request: &Notice<'a, ProtocolEvent<'a>>) -> StreamLayer<'a> {
    let stack = request.stack();
    let streams = stack
        .streams()
        .filter(|layer| layer.protocol() == http2::HTTP2);
    streams.last().unwrap()
}

/// Logs each request's target; `act` decides what to do at the CONNECT.
fn acting_at_connect(act: fn(&Notice<'_, ProtocolEvent<'_>>) -> bool) -> impl Fn() -> Pair<Log> {
    move || {
        requests(tunnels(), move |log: &mut Log, request| {
            let target = http::value(request, http::TARGET).unwrap().to_string();
            if target == "b.example:80" {
                assert!(act(request));
            }
            log.push(target);
        })
    }
}

#[test]
fn another_stream_can_be_skipped() {
    // At stream 1, stream 3: its request, in the same packet, is not seen.
    let act = acting_at_connect(|request| h2_of(request).skip_stream(3));
    assert_eq!(run(act, &tunnel_parts()), ["b.example:80", "/inside"]);
    // Not from the layer of a stream.
    let act = acting_at_connect(|request| !stream_of(request).skip_stream(3));
    assert_eq!(
        run(act, &tunnel_parts()),
        ["b.example:80", "/not-a-tunnel", "/inside"]
    );
}

#[test]
fn stream_rules_reach_streams_in_progress() {
    // This stream alone.
    let act = acting_at_connect(|request| stream_of(request).drop());
    assert_eq!(run(act, &tunnel_parts()), ["b.example:80", "/not-a-tunnel"]);
    // Any stream of this HTTP/2: stream 3 is skipped at its next event.
    let act = acting_at_connect(|request| {
        let stream = stream_of(request);
        stream.drop_key(stream.key().unwrap().any_stream())
    });
    assert_eq!(run(act, &tunnel_parts()), ["b.example:80"]);
    // A key of another layer is refused.
    let act =
        acting_at_connect(|request| !h2_of(request).drop_key(stream_of(request).key().unwrap()));
    assert_eq!(
        run(act, &tunnel_parts()),
        ["b.example:80", "/not-a-tunnel", "/inside"]
    );
}

#[test]
fn stream_rules_reach_other_connections() {
    let parts = tunnel_parts();
    let run_on = |act: fn(&Notice<'_, ProtocolEvent<'_>>) -> bool, ports: &[u16]| {
        let builder = requests(tunnels(), move |log: &mut Log, request| {
            let target = http::value(request, http::TARGET).unwrap().to_string();
            log.push(format!(
                "{} {target}",
                request.connection().unwrap().responder().port().unwrap()
            ));
            if target == "b.example:80" && log.len() == 1 {
                assert!(act(request));
            }
        });
        let mut mola = builder.build().unwrap();
        for port in ports {
            process_on(*port, &mut mola, &parts, 1400);
        }
        mola.finish()
    };
    // HTTP/2 in no stream: the whole connection, and the same flow again, after it is
    // over.
    let same = |request: &Notice<'_, ProtocolEvent<'_>>| h2_of(request).drop();
    assert_eq!(run_on(same, &[8080, 8080]), ["8080 b.example:80"]);
    // Another port is another flow.
    let found = run_on(same, &[8080, 8081]);
    assert_eq!(
        found[1..],
        ["8081 b.example:80", "8081 /not-a-tunnel", "8081 /inside"]
    );
    // Unless the key leaves the ports out: HTTP/2 between these addresses.
    let any_port = |request: &Notice<'_, ProtocolEvent<'_>>| {
        let h2 = h2_of(request);
        h2.drop_key(h2.key().unwrap().without_protocol(tcp::TCP))
    };
    assert_eq!(run_on(any_port, &[8080, 8081]), ["8080 b.example:80"]);
    // Stream 1 of any connection between them: the request in stream 3 goes on.
    let stream_one = |request: &Notice<'_, ProtocolEvent<'_>>| {
        let stream = stream_of(request);
        stream.drop_key(stream.key().unwrap().without_protocol(tcp::TCP))
    };
    let found = run_on(stream_one, &[8080, 8081]);
    assert_eq!(
        found,
        [
            "8080 b.example:80",
            "8080 /not-a-tunnel",
            "8081 /not-a-tunnel"
        ]
    );
}

#[test]
fn one_key_for_both_kinds_of_layers() {
    // Stream layers come after the packet's, in the same key.
    let act = acting_at_connect(|request| {
        let key = stream_of(request).key().unwrap();
        let shown = format!("{key:?}");
        let any = format!("{:?}", key.clone().without_protocol(http2::HTTP2));
        let h2 = format!("{:?}", h2_of(request).key().unwrap());
        shown.starts_with("[ipv4 src=10.0.0.1 dst=10.0.0.2, tcp src_port=40000 dst_port=")
            && shown.ends_with(", http2[1]]")
            && any.ends_with(", any[*]]")
            && h2.ends_with(", http2]")
            && key.clone().any_stream() == stream_of(request).key().unwrap().any_stream()
    });
    assert_eq!(
        run(act, &tunnel_parts()),
        ["b.example:80", "/not-a-tunnel", "/inside"]
    );
    // Without the stream's protocol: any stream of any protocol there.
    let act = acting_at_connect(|request| {
        let stream = stream_of(request);
        stream.drop_key(stream.key().unwrap().without_protocol(http2::HTTP2))
    });
    assert_eq!(run(act, &tunnel_parts()), ["b.example:80"]);
    // A one-way key is taken for both ways.
    let act = acting_at_connect(|request| {
        let stream = stream_of(request);
        stream.drop_key(stream.key().unwrap().one_way())
    });
    assert_eq!(run(act, &tunnel_parts()), ["b.example:80", "/not-a-tunnel"]);
}

#[test]
fn layers_of_either_kind_drop_alike() {
    let found = |protocol: ProtocolId| {
        move |request: &Notice<'_, ProtocolEvent<'_>>| {
            let layer = request.stack().find_protocol(protocol).unwrap();
            layer.key().is_some() && layer.drop()
        }
    };
    // TCP, a packet layer: the connection.
    let tcp = found(tcp::TCP);
    let act = move || tunnels_acting(tcp);
    assert_eq!(run(act, &tunnel_parts()), ["b.example:80"]);
    // HTTP/2 in no stream: the connection too.
    let h2 = found(http2::HTTP2);
    let act = move || tunnels_acting(h2);
    assert_eq!(run(act, &tunnel_parts()), ["b.example:80"]);
}

/// Logs each request's target, after `act` at the CONNECT.
fn tunnels_acting(
    act: impl Fn(&Notice<'_, ProtocolEvent<'_>>) -> bool + Clone + Send + Sync + 'static,
) -> Pair<Log> {
    requests(tunnels(), move |log: &mut Log, request| {
        let target = http::value(request, http::TARGET).unwrap().to_string();
        if target == "b.example:80" {
            assert!(act(request));
        }
        log.push(target);
    })
}

/// A CONNECT in stream 1, answered with `status`, then a request through it, and a GET in
/// stream 3.
fn tunnel_answered(status: &str) -> Vec<Part> {
    let connect = fields(&[(":method", "CONNECT"), (":authority", "b.example:80")]);
    let mut parts = opening().to_vec();
    parts.push(client(&[
        frame(HEADERS, END_HEADERS, 1, &connect),
        frame(HEADERS, LAST, 3, &get("/not-a-tunnel")),
    ]));
    let answer = fields(&[(":status", status)]);
    parts.push(server(&[frame(HEADERS, END_HEADERS, 1, &answer)]));
    parts.push(client(&[frame(
        DATA,
        0,
        1,
        b"GET /inside HTTP/1.1\r\n\r\n",
    )]));
    parts
}

/// Logs requests of HTTP/2 and, if `inner`, of HTTP/1.1 after it, in its tunnels.
fn tunnel_graph(g: &GraphBuilder<Log>, inner: bool) {
    let h2 = g.start(ipv4::IPV4).then(tcp::TCP).then(http2::HTTP2).on(
        http2::REQUEST,
        |log: &mut Log, request| {
            log.push(format!("h2 {}", request.value(http2::TARGET).unwrap()));
        },
    );
    if inner {
        h2.then(http::HTTP)
            .on(http::REQUEST, |log: &mut Log, request| {
                log.push(format!("inner {}", request.value(http::TARGET).unwrap()));
            });
    }
}

#[test]
fn tunnels_are_read_as_the_graph_goes_on() {
    let graph =
        |inner| move || pair(registry(), Default::default()).graph(move |g| tunnel_graph(g, inner));
    let found = run(graph(true), &tunnel_answered("200"));
    assert_eq!(
        found,
        ["h2 b.example:80", "h2 /not-a-tunnel", "inner /inside"]
    );
    // Nothing after HTTP/2: what goes through is not read.
    let found = run(graph(false), &tunnel_answered("200"));
    assert_eq!(found, ["h2 b.example:80", "h2 /not-a-tunnel"]);
    // Nor is there a tunnel if the proxy refuses.
    let found = run(graph(true), &tunnel_answered("403"));
    assert_eq!(found, ["h2 b.example:80", "h2 /not-a-tunnel"]);
}

#[test]
fn a_tunnel_that_one_tap_reads_others_see() {
    let builder = || {
        let reads = Tap::per_worker(|_| Log::new()).graph(|g| tunnel_graph(g, true));
        let (builder, _) = pair(registry(), Default::default())
            .graph(|g| tunnel_graph(g, false))
            // Not on a node: wherever HTTP/1.1 is read.
            .on(http::REQUEST, |log: &mut Log, request| {
                log.push(format!("any {}", request.value(http::TARGET).unwrap()));
            })
            .tap(reads);
        builder
    };
    let found = run(builder, &tunnel_answered("200"));
    assert_eq!(
        found,
        ["h2 b.example:80", "h2 /not-a-tunnel", "any /inside"]
    );
}

#[test]
fn callbacks_choose_before_the_graph() {
    // A callback that leaves the tunnel alone wins over the graph.
    let builder = || {
        pair(registry(), Default::default())
            .graph(|g| tunnel_graph(g, true))
            .on(http2::TUNNEL, |_, tunnel| {
                assert_eq!(tunnel.value(http2::TARGET), Some("b.example:80".into()));
                tunnel.read_as(tcp::TCP);
            })
    };
    let found = run(builder, &tunnel_answered("200"));
    assert_eq!(found, ["h2 b.example:80", "h2 /not-a-tunnel"]);
}
