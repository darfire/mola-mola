//! HTTP/3: a recorded connection whose headers refer to others, and handmade ones over a
//! protocol that only has streams.
#![cfg(feature = "decrypt")]

use std::collections::BTreeMap;

use mola_core::*;
use mola_protocols::keys::KeyLog;
use mola_protocols::{grpc, http, http3, quic, registry, tls};

/// Whether the server sent it, and what.
type Part = (bool, Vec<u8>);
type Log = Vec<String>;

const PORT: u16 = 443;

fn run<S>(builder: Builder<S>, state: S, port: u16, parts: &[Part]) -> (S, Stats) {
    let mut mola = builder.build(state).unwrap();
    for (reply, data) in parts {
        let mut packet = vec![0x45, 0];
        packet.extend((28 + data.len() as u16).to_be_bytes());
        packet.extend([0, 1, 0x40, 0, 64, 17, 0, 0]);
        let (hosts, ports) = match reply {
            true => ([10, 0, 0, 2, 10, 0, 0, 1], [port, 40000]),
            false => ([10, 0, 0, 1, 10, 0, 0, 2], [40000, port]),
        };
        packet.extend(hosts);
        packet.extend(ports.map(u16::to_be_bytes).concat());
        packet.extend((8 + data.len() as u16).to_be_bytes());
        packet.extend([0, 0]);
        packet.extend(data);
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
    let stats = mola.stats();
    (mola.finish(), stats)
}

fn from_server<T>(notice: &Notice<'_, T>) -> bool {
    let Origin::Inner { direction, .. } = notice.origin else {
        panic!("not in a stream");
    };
    // The server can be the first one seen.
    let server_first = notice.connection().unwrap().initiator().port() == Some(PORT);
    (direction == Direction::FromResponder) != server_first
}

/// The headers of an event, as lines.
fn headers(event: &Notice<'_, ProtocolEvent<'_>>) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    event.visit_fields(|field| {
        if field.id() == http::HEADER_NAME {
            lines.push(field.value().to_string());
        } else if field.id() == http::HEADER_VALUE {
            let line = lines.last_mut().unwrap();
            *line += &format!(": {}", field.value());
        }
    });
    lines
}

/// One side of a stream: its messages, how long their bodies are, and whether that was all.
#[derive(Debug, Default, Clone, PartialEq)]
struct Found {
    lines: Vec<String>,
    body: usize,
    ended: bool,
}

type All = BTreeMap<(u64, bool), Found>;

mod recorded {
    use super::*;

    fn parts() -> Vec<Part> {
        let hex = |text: &str| -> Vec<u8> {
            let digits = (0..text.len()).step_by(2);
            digits
                .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
                .collect()
        };
        let lines = include_str!("data/http3.txt").lines();
        lines
            .map(|line| (line.starts_with('<'), hex(&line[2..])))
            .collect()
    }

    /// What the programs at both ends sent, and which of it they cut off.
    fn said() -> Vec<((u64, bool), Found)> {
        let lines = include_str!("data/http3_said.txt").lines();
        lines
            .map(|line| {
                let mut parts = line.split('|').map(str::to_owned);
                let stream = parts.next().unwrap().parse().unwrap();
                let side = parts.next().unwrap() == "server";
                let body = parts.next().unwrap().parse();
                let found = Found {
                    ended: body.is_ok(),
                    body: body.unwrap_or(0),
                    lines: parts.collect(),
                };
                ((stream, side), found)
            })
            .collect()
    }

    fn find(parts: &[Part], how: ReadAs) -> All {
        let keys = KeyLog::new();
        keys.add(include_str!("data/http3_keys.txt"));
        let mut registry = registry();
        registry.register_stream(quic::Quic::with_keys(keys));
        let mut builder = Mola::new(registry).on(tls::DECRYPTED, move |_: &mut All, inside| {
            assert_eq!(
                inside.stack().from_connection().to_string(),
                "udp > quic > tls"
            );
            // If the server's answer is missing, it could also be the other one.
            let chosen = inside.value(tls::ALPN);
            assert!(chosen == Some("h3".into()) || chosen.is_none() && how != Guess);
            let name = inside.value(tls::SERVER_NAME).unwrap().to_string();
            assert_eq!(name, "host13.example.org");
            inside.read_as(how);
        });
        for event in [http::REQUEST, http::RESPONSE, http::END] {
            builder = builder.on(event, move |all, notice| {
                let id = notice.stream_id().unwrap();
                let path = format!("udp > quic > http3 > http3[{id}] > http");
                assert_eq!(notice.stack().from_connection().to_string(), path);
                let found = all.entry((id, from_server(notice))).or_default();
                let mut lines = headers(notice);
                lines.sort();
                let value = |id| notice.value(id).unwrap().to_string();
                if event == http::REQUEST {
                    lines.insert(
                        0,
                        format!("{} {}", value(http::METHOD), value(http::TARGET)),
                    );
                } else if event == http::RESPONSE {
                    assert_eq!(value(http::VERSION), "3");
                    lines.insert(0, value(http::STATUS));
                } else if found.lines[0] == "103" && found.lines.len() == 2 || !lines.is_empty() {
                    found.ended = !lines.is_empty();
                    lines.insert(0, "END".into());
                } else {
                    found.ended = true;
                }
                found.lines.extend(lines);
            });
        }
        let builder = builder.on(http::BODY, |all, body| {
            let key = (body.stream_id().unwrap(), from_server(body));
            all.get_mut(&key).unwrap().body += body.bytes.len();
        });
        let (all, stats) = run(builder, All::new(), 443, parts);
        assert_eq!(stats.connections.buffered_bytes, 0);
        all
    }

    #[test]
    fn as_sent() {
        for how in [Guess, http3::HTTP3.into()] {
            let all = find(&parts(), how);
            for (key, sent) in said() {
                let found = &all[&key];
                assert_eq!((&found.lines, found.ended), (&sent.lines, sent.ended));
                assert!(found.body == sent.body || !sent.ended, "{key:?}");
            }
        }
        assert!(find(&parts(), http::HTTP.into()).is_empty());
    }

    #[test]
    fn a_skipped_stream_goes_quiet() {
        let keys = KeyLog::new();
        keys.add(include_str!("data/http3_keys.txt"));
        let mut registry = registry();
        registry.register_stream(quic::Quic::with_keys(keys));
        type Seen = BTreeMap<u64, Vec<String>>;
        let note = |seen: &mut Seen, id: u64, what: &str| {
            seen.entry(id).or_default().push(what.to_owned());
        };
        let builder = Mola::new(registry)
            .on(tls::DECRYPTED, |_: &mut Seen, inside| inside.read_as(Guess))
            .on(http3::STREAM_START, move |seen, start| {
                let id = start.stream_id().unwrap();
                note(seen, id, "start");
                if id == 0 {
                    start.stream().unwrap().skip();
                }
            })
            .on(http::RESPONSE, move |seen, response| {
                note(seen, response.stream_id().unwrap(), "response");
            })
            // So that the streams are followed.
            .on(http3::STREAM_DATA, move |seen, data| {
                note(seen, data.stream_id().unwrap(), "data");
            });
        let (seen, stats) = run(builder, Seen::new(), 443, &parts());
        assert_eq!(seen[&0], ["start"]);
        let answered = |lines: &Vec<String>| lines.iter().any(|line| line == "response");
        let others = said()
            .into_iter()
            .filter(|((id, server), _)| *server && *id != 0);
        let others: Vec<_> = others.map(|((id, _), _)| id).collect();
        assert!(!others.is_empty());
        for id in others {
            assert!(answered(&seen[&id]), "{id}: {:?}", seen[&id]);
        }
        assert_eq!(stats.connections.streams_skipped, 1);
    }

    /// Whatever is missing, damaged or out of order, what is complete is right.
    #[test]
    fn lost_and_damaged() {
        let parts = parts();
        let whole = find(&parts, Guess);
        let check = |parts: &[Part]| {
            for (key, found) in find(parts, http3::HTTP3.into()) {
                let sent = &whole[&key];
                assert!(sent.lines.starts_with(&found.lines), "{key:?}: {found:?}");
                assert!(!found.ended || found == *sent, "{key:?}: {found:?}");
            }
        };
        for at in 0..parts.len() {
            let mut other = parts.clone();
            other.remove(at);
            check(&other);
            let mut other = parts.clone();
            other.insert(at, parts[at].clone());
            check(&other);
            let mut other = parts.clone();
            let middle = other[at].1.len() / 2;
            other[at].1[middle] ^= 1;
            check(&other);
            if at > 0 {
                let mut other = parts.clone();
                other.swap(at, at - 1);
                check(&other);
            }
        }
    }
}

/// A protocol with several streams and nothing else. Each datagram has the number of one, what
/// comes after, and the next bytes.
struct Bundle;

const BUNDLE: ProtocolId = ProtocolId::new("bundle");
const OPENED: EventId = EventId::new(BUNDLE, "opened");

fields! {
    const BUNDLE_FIELDS;
}

#[derive(Default)]
struct Bundled(bool);

const OPEN: u8 = 0;
const END: u8 = 1;
const LOST: u8 = 2;
const CLOSE: u8 = 3;

impl StreamProtocol for Bundle {
    fn protocol(&self) -> ProtocolId {
        BUNDLE
    }

    fn fields(&self) -> &'static [FieldId] {
        BUNDLE_FIELDS
    }

    fn events(&self) -> &'static [EventId] {
        &[OPENED]
    }

    fn form(&self) -> Form {
        Form::Datagrams
    }

    fn has_inner(&self) -> bool {
        true
    }

    fn open(&self) -> Box<dyn StreamDissector> {
        Box::new(Bundled::default())
    }
}

impl StreamDissector for Bundled {
    fn data(
        &mut self,
        data: &[u8],
        context: &mut StreamContext<'_>,
    ) -> Result<usize, DissectError> {
        if !std::mem::replace(&mut self.0, true) {
            context.open_streams(OPENED);
        }
        context.select(data[0].into());
        context.inner().extend_from_slice(&data[2..]);
        match data[1] {
            END => context.end_inner(),
            LOST => context.lose_inner(),
            CLOSE => context.close_streams(),
            _ => {}
        }
        Ok(data.len())
    }
}

fn bundled() -> Builder<Log> {
    let mut registry = registry();
    registry.register_stream(Bundle);
    registry.bind(mola_protocols::udp::service(PORT), BUNDLE);
    Mola::new(registry).on(OPENED, |_, opened| opened.read_as(http3::HTTP3))
}

fn name(event: EventId, notice: &Notice<'_, ProtocolEvent<'_>>) -> String {
    let side = if from_server(notice) { '<' } else { '>' };
    let name = event.name();
    format!("{side}{} {name}", notice.stream_id().unwrap())
}

/// The messages, and when streams start and end.
fn messages() -> Builder<Log> {
    let mut builder = bundled();
    for event in [
        http3::STREAM_START,
        http::REQUEST,
        http::RESPONSE,
        http::BODY,
        http::END,
        http3::STREAM_END,
    ] {
        builder = builder.on(event, move |log: &mut Log, notice| {
            let mut line = name(event, notice);
            if event == http::BODY {
                line += &format!(" {}", String::from_utf8_lossy(notice.bytes));
            }
            let first = [http::METHOD, http::TARGET, http::STATUS];
            for value in first.into_iter().filter_map(|id| notice.value(id)) {
                line += &format!(" {value}");
            }
            for header in headers(notice) {
                line += &format!(" [{header}]");
            }
            log.push(line);
        });
    }
    builder
}

fn piece(from_server: bool, stream: u8, rest: u8, bytes: &[u8]) -> Part {
    (from_server, [&[stream, rest][..], bytes].concat())
}

fn client(stream: u8, rest: u8, bytes: &[u8]) -> Part {
    piece(false, stream, rest, bytes)
}

fn server(stream: u8, rest: u8, bytes: &[u8]) -> Part {
    piece(true, stream, rest, bytes)
}

fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() < 1 << 14);
    let len = (payload.len() as u16 | 1 << 14).to_be_bytes();
    [&[kind][..], &len, payload].concat()
}

const DATA: u8 = 0;
const HEADERS: u8 = 1;

/// Headers from the static table: `GET /` and a status of 200.
const GET: &[u8] = &[0, 0, 0xd1, 0xc1];
const FINE: &[u8] = &[0, 0, 0xd9];

/// What the server can take: a table with 4096 bytes.
fn settings() -> Part {
    server(3, OPEN, &[0, 4, 3, 1, 0x50, 0])
}

/// The client's table, which gets `a: 1` and `b: 2`.
fn table() -> Part {
    client(2, OPEN, b"\x02\x3f\xe1\x1f\x41a\x011\x41b\x012")
}

/// `GET /` with both of those.
const REFERRING: &[u8] = &[3, 0, 0xd1, 0xc1, 0x81, 0x80];

#[test]
fn request_and_response() {
    let parts = [
        client(0, END, &frame(HEADERS, GET)),
        server(0, OPEN, &frame(HEADERS, &[0, 0, 0xd8])),
        server(
            0,
            OPEN,
            &[frame(HEADERS, FINE), frame(DATA, b"hello")].concat(),
        ),
        // Frames nobody knows, and empty ones.
        server(0, OPEN, &[frame(0x21, b"xxx"), frame(DATA, b"")].concat()),
        server(0, OPEN, &frame(DATA, b" world")),
        server(0, END, &frame(HEADERS, b"\0\0\x21a\x011")),
    ];
    let (log, stats) = run(messages(), Log::new(), PORT, &parts);
    assert_eq!(
        log,
        [
            ">0 stream_start [:method: GET] [:path: /]",
            ">0 request GET /",
            ">0 end",
            "<0 response 103",
            "<0 end",
            "<0 response 200",
            "<0 body hello",
            "<0 body  world",
            "<0 end [a: 1]",
            "<0 stream_end",
        ]
    );
    assert!(stats.errors.is_empty());
}

/// Every order in which streams can overtake each other, and every size of the pieces.
#[test]
fn headers_that_wait() {
    let request = [frame(HEADERS, REFERRING), frame(DATA, b"body")].concat();
    let expected = [
        ">0 stream_start [:method: GET] [:path: /] [a: 1] [b: 2]",
        ">0 request GET / [a: 1] [b: 2]",
        ">0 body body",
        ">0 end",
    ];
    let (settings, table) = (settings(), table());
    let request = client(0, END, &request);
    // The last one is only there so that the client sends something.
    let more = client(6, OPEN, &[0]);
    for order in [
        [&settings, &table, &request],
        [&settings, &request, &table],
        [&table, &settings, &request],
        [&table, &request, &settings],
        [&request, &settings, &table],
        [&request, &table, &settings],
    ] {
        let parts = [order[0], order[1], order[2], &more].map(Clone::clone);
        let (log, stats) = run(messages(), Log::new(), PORT, &parts);
        assert_eq!(log, expected, "{order:?}");
        assert!(stats.errors.is_empty());
        assert_eq!(stats.connections.buffered_bytes, 0);
        for size in 1..20 {
            let mut pieces = Vec::new();
            for (reply, part) in &parts {
                let chunks = part[2..].chunks(size);
                let last = chunks.len() - 1;
                for (i, chunk) in chunks.enumerate() {
                    let rest = if i == last { part[1] } else { OPEN };
                    pieces.push(piece(*reply, part[0], rest, chunk));
                }
            }
            let (log, _) = run(messages(), Log::new(), PORT, &pieces);
            let body = |line: &String| line.strip_prefix(">0 body ").map(str::to_owned);
            let bodies: Vec<_> = log.iter().filter_map(body).collect();
            assert_eq!(bodies.concat(), "body");
            let others: Vec<_> = log.iter().filter(|line| body(line).is_none()).collect();
            assert_eq!(others, [expected[0], expected[1], expected[3]], "{size}");
        }
    }
}

#[test]
fn without_the_table() {
    let waiting = client(0, END, &frame(HEADERS, REFERRING));
    let other = client(4, END, &frame(HEADERS, GET));
    let lost = client(2, LOST, b"");
    let parts = [settings(), client(2, OPEN, &[2]), waiting, lost, other];
    let (log, stats) = run(messages(), Log::new(), PORT, &parts);
    // What does not need it can still be read.
    let start = ">4 stream_start [:method: GET] [:path: /]";
    assert_eq!(log, [start, ">4 request GET /", ">4 end"]);
    assert_eq!(stats.errors.len(), 1);
    // The same if it makes no sense.
    let bad = client(2, OPEN, &[2, 0]);
    let parts = [&parts[..1], &[bad], &parts[2..3], &parts[4..]].concat();
    assert_eq!(run(messages(), Log::new(), PORT, &parts).0, log);
}

/// What was not seen to the end is not said to have ended.
#[test]
fn cut_off() {
    let start = [
        client(0, OPEN, &frame(HEADERS, GET)),
        server(0, OPEN, &frame(HEADERS, FINE)),
    ];
    let full = frame(DATA, b"hello");
    let cases = [
        (client(0, LOST, b""), 0),
        (client(0, END, &full[..5]), 1),
        (client(0, END, &full[..2]), 1),
        (client(0, CLOSE, b""), 0),
        // Not valid.
        (client(0, END, &frame(HEADERS, GET)), 1),
        (client(0, END, &frame(HEADERS, &[0, 0, 0xff])), 1),
    ];
    for (last, errors) in cases {
        let parts = [&start[..], &[last, server(0, END, b"")]].concat();
        let (log, stats) = run(messages(), Log::new(), PORT, &parts);
        assert!(!log.iter().any(|line| line == ">0 end"), "{log:?}");
        assert!(!log.iter().any(|line| line.contains("stream_end")));
        assert_eq!(stats.errors.len(), errors, "{log:?}");
    }
    // A body needs headers.
    let parts = [client(0, END, &full)];
    let (log, stats) = run(messages(), Log::new(), PORT, &parts);
    assert!(log.is_empty() && stats.errors.len() == 1);
}

#[test]
fn frames() {
    let builder = bundled()
        .on(http3::FRAME, |log: &mut Log, frame| {
            let value = |id| frame.value(id).unwrap().to_string();
            let line = name(http3::FRAME, frame);
            log.push(format!(
                "{line} {} {}",
                value(http3::TYPE),
                value(http3::LENGTH)
            ));
        })
        .on(http3::SETTINGS, |log, settings| {
            settings.visit_fields(|field| {
                let name = field.value_name().map(str::to_owned);
                log.push(name.unwrap_or_else(|| field.value().to_string()));
            });
        })
        .on(http3::GOAWAY, |log, goaway| {
            log.push(format!(
                "from {}",
                goaway.value(http3::LAST_STREAM).unwrap()
            ));
        });
    let parts = [
        settings(),
        client(
            0,
            END,
            &[frame(HEADERS, GET), frame(DATA, b"hello")].concat(),
        ),
        server(3, OPEN, &[7, 1, 4]),
        // Streams that nobody knows, or that are not for a request.
        server(7, OPEN, &frame(0x21, b"abc")),
        server(1, OPEN, &frame(DATA, b"abc")),
    ];
    let (log, stats) = run(builder, Log::new(), PORT, &parts);
    assert_eq!(
        log,
        [
            "<3 frame 4 3",
            "QPACK_MAX_TABLE_CAPACITY",
            "4096",
            ">0 frame 1 4",
            ">0 frame 0 5",
            "<3 frame 7 1",
            "from 4",
        ]
    );
    assert!(stats.errors.is_empty());
}

/// What streams carry can be read like that of HTTP/2.
#[test]
fn inside() {
    let path = b"\0\0\xd4\x51\x06/a.B/C";
    let message = b"\0\0\0\0\x05hello";
    let parts = [
        client(0, OPEN, &frame(HEADERS, path)),
        client(0, OPEN, &frame(DATA, &message[..3])),
        client(0, END, &frame(DATA, &message[3..])),
    ];
    let builder = bundled()
        .on(http3::STREAM_START, |_, start| start.read_as(grpc::GRPC))
        .on(http3::STREAM_DATA, |log: &mut Log, data| {
            log.push(format!("{} at {}", data.bytes.len(), data.offset));
        })
        .on(grpc::MESSAGE, |log, message| {
            let text = String::from_utf8_lossy(message.bytes);
            let method = message.value(grpc::METHOD).unwrap();
            log.push(format!(
                "{} {method} {text}",
                message.stack().from_connection()
            ));
        });
    let (log, _) = run(builder, Log::new(), PORT, &parts);
    let message = "udp > bundle > http3 > http3[0] > grpc /a.B/C hello";
    assert_eq!(log, ["3 at 0", "7 at 3", message]);
}

/// However much waits, it stays within limits, and is given back.
#[test]
fn memory() {
    let limits = |stream_memory| ConnectionLimits {
        stream_memory,
        stream_buffer: 8 << 10,
        ..ConnectionLimits::default()
    };
    let mut parts = vec![settings()];
    for stream in 0..60 {
        let id = stream * 4;
        parts.push(client(id, OPEN, &frame(HEADERS, REFERRING)));
        // The first has more than fits.
        for _ in 0..if stream == 0 { 10 } else { 2 } {
            parts.push(client(id, OPEN, &frame(DATA, &[b'x'; 1000])));
        }
        parts.push(client(id, END, b""));
    }
    parts.push(table());
    for (memory, most) in [(16 << 20, 59), (64 << 10, 40)] {
        let builder = messages().connection_limits(limits(memory));
        let (log, stats) = run(builder, Log::new(), PORT, &parts);
        let ended = log.iter().filter(|line| line.ends_with(" end")).count();
        let started = log.iter().filter(|line| line.contains(" request ")).count();
        assert_eq!(ended, started);
        assert!(
            ended <= most && (memory < 1 << 20 || ended == most),
            "{ended}"
        );
        assert!(stats.connections.buffered_bytes == 0);
    }
}

#[test]
fn a_skipped_stream_goes_quiet() {
    let exchange = |stream| {
        [
            client(stream, END, &frame(HEADERS, GET)),
            server(stream, OPEN, &frame(HEADERS, FINE)),
            server(stream, END, &frame(DATA, b"hi")),
        ]
    };
    let parts: Vec<_> = exchange(0).into_iter().chain(exchange(4)).collect();
    let skipping = messages()
        .on(http3::STREAM_START, |_, start| {
            if start.stream_id() == Some(0) {
                start.stream().unwrap().skip();
            }
        })
        // So that the streams are followed.
        .on(http3::STREAM_DATA, |log: &mut Log, data| {
            let text = String::from_utf8_lossy(&data.bytes);
            log.push(format!("{} data {text}", data.stream_id().unwrap()));
        });
    let (log, stats) = run(skipping, Log::new(), PORT, &parts);
    assert_eq!(
        log,
        [
            ">0 stream_start [:method: GET] [:path: /]",
            ">4 stream_start [:method: GET] [:path: /]",
            ">4 request GET /",
            ">4 end",
            "<4 response 200",
            "4 data hi",
            "<4 body hi",
            "<4 end",
            "<4 stream_end",
        ]
    );
    assert!(stats.errors.is_empty());
    // Nobody wants it, so it is not followed any more.
    assert_eq!(stats.connections.streams_skipped, 1);
}
