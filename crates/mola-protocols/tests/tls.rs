//! TLS, in handmade connections.

use mola_core::*;

mod common;
use common::{One, one, pair};
use mola_protocols::{registry, tls};

const SYN: u8 = 0x02;
const ACK: u8 = 0x10;
const PORT: u16 = 443;

/// A TCP segment of the client's, or of the server's, in IPv4.
fn segment(port: u16, reply: bool, seq: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x45, 0];
    packet.extend((40 + data.len() as u16).to_be_bytes());
    packet.extend([0, 1, 0x40, 0, 64, 6, 0, 0]);
    let (src, dst, from, to) = match reply {
        true => (port, 40000, 2, 1),
        false => (40000, port, 1, 2),
    };
    packet.extend([10, 0, 0, from, 10, 0, 0, to]);
    packet.extend(src.to_be_bytes());
    packet.extend(dst.to_be_bytes());
    packet.extend(seq.to_be_bytes());
    packet.extend([0, 0, 0, 0, 0x50, flags, 0x20, 0, 0, 0, 0, 0]);
    packet.extend(data);
    packet
}

/// `data`, after its length as a number of `width` bytes.
fn part(width: usize, data: &[u8]) -> Vec<u8> {
    let len = (data.len() as u32).to_be_bytes();
    [&len[4 - width..], data].concat()
}

fn record(kind: u8, data: &[u8]) -> Vec<u8> {
    [&[kind, 3, 3], &part(2, data)[..]].concat()
}

fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    [&[kind][..], &part(3, body)].concat()
}

fn extension(kind: u16, body: &[u8]) -> Vec<u8> {
    [&kind.to_be_bytes()[..], &part(2, body)].concat()
}

fn client_hello() -> Vec<u8> {
    let name = part(2, &[&[0][..], &part(2, b"example.org")].concat());
    let protocols = part(2, &[part(1, b"h2"), part(1, b"http/1.1")].concat());
    let extensions = [
        extension(0x1a1a, b""),
        extension(0, &name),
        extension(10, &part(2, &[0, 29, 0, 23])),
        extension(11, &part(1, &[0])),
        extension(13, &part(2, &[4, 3, 8, 4])),
        extension(16, &protocols),
        extension(43, &part(1, &[3, 4, 3, 3])),
    ];
    let body = [
        &[3, 3][..],
        &[7; 32],
        &part(1, &[9; 32]),
        &part(2, &[0x13, 0x01, 0xc0, 0x2f]),
        &part(1, &[0]),
        &part(2, &extensions.concat()),
    ];
    message(1, &body.concat())
}

fn server_hello(random: [u8; 32], v1_3: bool) -> Vec<u8> {
    let extensions = match v1_3 {
        true => extension(43, &[3, 4]),
        false => extension(0xff01, &[0]),
    };
    let suite = [0xc0, 0x2f, 0];
    let body = [&[3, 3][..], &random, &[0], &suite, &part(2, &extensions)];
    message(2, &body.concat())
}

fn certificates(all: &[&[u8]]) -> Vec<u8> {
    let list: Vec<u8> = all.iter().flat_map(|one| part(3, one)).collect();
    message(11, &part(3, &list))
}

const CHANGE: &[u8] = &[20, 3, 3, 0, 1, 1];

/// An encrypted handshake message, which starts like a hello request.
fn finished() -> Vec<u8> {
    record(22, &[&[0; 8][..], &[0xee; 32]].concat())
}

type Log = Vec<String>;

fn log(log: &mut Log, event: &mut Notice<'_, ProtocolEvent<'_>>) {
    let Origin::Stream { direction, place } = &event.origin else {
        panic!("not from a stream: {:?}", event.origin);
    };
    let side = match direction {
        Direction::FromInitiator => "client",
        Direction::FromResponder => "server",
    };
    assert!(place.end - place.start >= event.bytes.len() as u64);
    let what = if event.id == tls::RECORD {
        format!(
            " {} {}",
            event.value(tls::CONTENT_TYPE).unwrap(),
            event.value(tls::RECORD_LENGTH).unwrap()
        )
    } else if event.id == tls::ALERT {
        format!(" {}", event.value(tls::ALERT_DESCRIPTION).unwrap())
    } else if event.id == tls::CERTIFICATE {
        values(&event.layer, tls::CERTIFICATE_DER)
            .iter()
            .map(|v| match v {
                Value::Bytes(v) => format!(" {}", v.len()),
                _ => panic!("{v}"),
            })
            .collect()
    } else {
        String::new()
    };
    log.push(format!("{side} {}{what}", event.id.name()));
}

fn values(layer: &Layer<'_>, id: FieldId) -> Vec<Value<'static>> {
    let mut found = Vec::new();
    layer.visit_fields(|field| {
        if field.id() == id {
            found.push(field.value().into_owned());
        }
    });
    found
}

const ALL: [EventId; 6] = [
    tls::RECORD,
    tls::CLIENT_HELLO,
    tls::SERVER_HELLO,
    tls::CERTIFICATE,
    tls::ALERT,
    tls::CHANGE_CIPHER_SPEC,
];

/// Everything but records.
const MESSAGES: &[EventId] = ALL.split_at(1).1;

fn wanting(events: &[EventId]) -> One<Log> {
    let start = pair(registry(), Default::default());
    let with = events.iter().fold(start, |b, event| b.on(*event, log));
    with.build().unwrap()
}

/// Feeds a conversation: who speaks, and what, in segments of at most `size`.
fn talk(mola: &mut One<Log>, port: u16, talk: &[(bool, Vec<u8>)], size: usize) {
    let mut next = [1u32; 2];
    feed(mola, &segment(port, false, 0, SYN, b""));
    feed(mola, &segment(port, true, 0, SYN | ACK, b""));
    for (reply, data) in talk {
        for piece in data.chunks(size) {
            let seq = &mut next[usize::from(*reply)];
            feed(mola, &segment(port, *reply, *seq, ACK, piece));
            *seq += piece.len() as u32;
        }
    }
}

fn feed(mola: &mut One<Log>, data: &[u8]) {
    mola.process(&Packet {
        number: 1,
        timestamp: None,
        link_type: LinkType::IPV4,
        interface: 0,
        original_len: data.len() as u32,
        checksums: Checksums::Unknown,
        data,
    });
}

fn heard(events: &[EventId], conversation: &[(bool, Vec<u8>)], size: usize) -> Log {
    let mut mola = wanting(events);
    talk(&mut mola, PORT, conversation, size);
    assert_eq!(mola.connection_stats().buffered_bytes, 0, "by {size}");
    mola.finish()
}

/// A full handshake of TLS 1.2 in which the client has a certificate too.
fn full() -> Vec<(bool, Vec<u8>)> {
    let server = [
        server_hello([5; 32], false),
        certificates(&[&[0x30; 900], &[0x31; 700]]),
        message(12, &[1; 300]),
        message(13, &[2; 30]),
        message(14, b""),
    ];
    let client = [certificates(&[&[0x32; 400]]), message(16, &[4; 66])].concat();
    vec![
        (false, record(22, &client_hello())),
        (true, record(22, &server.concat())),
        (false, record(22, &client)),
        (false, [CHANGE, &finished()].concat()),
        (true, [CHANGE, &finished()].concat()),
        (false, record(23, &[0xaa; 100])),
        (true, record(23, &[0xbb; 3000])),
        (true, record(21, &[0xcc; 26])),
    ]
}

const FULL: [&str; 6] = [
    "client client_hello",
    "server server_hello",
    "server certificate 900 700",
    "client certificate 400",
    "client change_cipher_spec",
    "server change_cipher_spec",
];

#[test]
fn a_full_handshake() {
    for size in [1, 2, 3, 4, 5, 6, 7, 9, 50, 536, 1460, 5000] {
        assert_eq!(heard(MESSAGES, &full(), size), FULL, "by {size}");
        let records: Log = heard(&ALL, &full(), size);
        let (records, others): (Log, Log) = records
            .into_iter()
            .partition(|line| line.contains("record"));
        assert_eq!(others, FULL, "by {size}");
        assert_eq!(records.len(), 10, "by {size}");
        assert_eq!(
            records[0],
            format!("client record 22 {}", client_hello().len())
        );
        assert_eq!(records[8], "server record 23 3000");
        assert_eq!(records[9], "server record 21 26");
    }
}

#[test]
fn messages_spread_over_records() {
    for limit in [1, 2, 3, 4, 5, 7, 64, 600] {
        let conversation: Vec<_> = full()
            .into_iter()
            .map(|(reply, data)| match data[0] {
                22 => {
                    let pieces = data[5..].chunks(limit);
                    (reply, pieces.flat_map(|p| record(22, p)).collect())
                }
                _ => (reply, data),
            })
            .collect();
        for size in [1, 10, 1460] {
            let found = heard(MESSAGES, &conversation, size);
            assert_eq!(found, FULL, "records of {limit} by {size}");
            let found = heard(&[tls::CERTIFICATE], &conversation, size);
            assert_eq!(found, [FULL[2], FULL[3]], "records of {limit} by {size}");
        }
    }
}

#[test]
fn fields_of_hellos() {
    let mut mola = one(
        Mola::new(registry()),
        Tap::new(Log::new())
            .on(tls::CLIENT_HELLO, |log: &mut Log, hello| {
                assert_eq!(hello.bytes, client_hello());
                assert_eq!(hello.value(tls::VERSION), Some(0x0303u16.into()));
                assert_eq!(hello.value(tls::RANDOM), Some([7u8; 32][..].into()));
                assert_eq!(hello.value(tls::SESSION_ID), Some([9u8; 32][..].into()));
                assert_eq!(hello.value(tls::SERVER_NAME), Some("example.org".into()));
                let all = |id| values(&hello.layer, id);
                assert_eq!(all(tls::ALPN), ["h2".into(), "http/1.1".into()]);
                let numbers = |id, expected: &[u16]| {
                    let expected: Vec<Value<'_>> = expected.iter().map(|n| (*n).into()).collect();
                    assert_eq!(all(id), expected, "{id}");
                };
                numbers(tls::CIPHER_SUITE, &[0x1301, 0xc02f]);
                numbers(tls::EXTENSION, &[0x1a1a, 0, 10, 11, 13, 16, 43]);
                numbers(tls::SUPPORTED_VERSION, &[0x0304, 0x0303]);
                numbers(tls::SUPPORTED_GROUP, &[29, 23]);
                numbers(tls::POINT_FORMAT, &[0]);
                numbers(tls::SIGNATURE_ALGORITHM, &[0x0403, 0x0804]);
                log.push("client".into());
            })
            .on(tls::SERVER_HELLO, |log, hello| {
                assert_eq!(hello.value(tls::CIPHER_SUITE), Some(0xc02fu16.into()));
                assert_eq!(hello.value(tls::SUPPORTED_VERSION), Some(0x0304u16.into()));
                assert_eq!(values(&hello.layer, tls::EXTENSION), [43u16.into()]);
                log.push("server".into());
            }),
    )
    .unwrap();
    let conversation = [
        (false, record(22, &client_hello())),
        (true, record(22, &server_hello([5; 32], true))),
    ];
    talk(&mut mola, PORT, &conversation, 1460);
    assert_eq!(mola.finish(), ["client", "server"]);
}

#[test]
fn tls_1_3_with_a_retry() {
    let data = || record(23, &[0xdd; 500]);
    let conversation = [
        // With early data, which the server then refuses.
        (
            false,
            [record(22, &client_hello()), CHANGE.into(), data()].concat(),
        ),
        (true, record(22, &server_hello(tls::RETRY_RANDOM, true))),
        (true, CHANGE.into()),
        (false, record(22, &client_hello())),
        (
            true,
            [record(22, &server_hello([5; 32], true)), data()].concat(),
        ),
        (false, data()),
        (true, data()),
    ];
    for size in [1, 100, 1460] {
        assert_eq!(
            heard(MESSAGES, &conversation, size),
            [
                "client client_hello",
                "client change_cipher_spec",
                "server server_hello",
                "server change_cipher_spec",
                "client client_hello",
                "server server_hello"
            ],
            "by {size}"
        );
    }
}

#[test]
fn it_stops_when_nothing_more_can_come() {
    // Later segments would wait for the missing ones, if anyone still listened.
    let waits = |events: &[EventId], conversation: &[(bool, Vec<u8>)]| {
        let mut mola = wanting(events);
        talk(&mut mola, PORT, conversation, 1460);
        feed(&mut mola, &segment(PORT, true, 20_000, ACK, &[1; 9]));
        mola.connection_stats().buffered_bytes > 0
    };
    let full = full();
    let hello = [
        (false, record(22, &client_hello())),
        (true, record(22, &server_hello([5; 32], true))),
    ];
    assert!(!waits(&[tls::CERTIFICATE], &hello), "encrypted in TLS 1.3");
    assert!(!waits(&[tls::CLIENT_HELLO], &hello));
    assert!(waits(&[tls::CLIENT_HELLO], &hello[..1]), "a retry may come");
    assert!(waits(&[tls::ALERT], &hello));
    assert!(!waits(&[tls::SERVER_HELLO], &full[..2]));
    assert!(waits(&[tls::CERTIFICATE], &full[..4]));
    assert!(!waits(MESSAGES, &full[..5]), "both sides encrypt");
    assert!(waits(&ALL, &full), "there may be more records");
}

#[test]
fn alerts() {
    let conversation = [
        (false, record(22, &client_hello())),
        (true, record(21, &[2, 40])),
    ];
    for size in [1, 1460] {
        let found = heard(MESSAGES, &conversation, size);
        assert_eq!(found, ["client client_hello", "server alert 40"]);
    }
}

#[test]
fn other_ports_go_by_content() {
    let mut mola = wanting(&[tls::CERTIFICATE]);
    talk(&mut mola, 9443, &full(), 1460);
    assert_eq!(mola.finish(), [FULL[2], FULL[3]]);

    let mut mola = wanting(&ALL);
    let other = [(false, b"GET / HTTP/1.1\r\n\r\n".to_vec())];
    talk(&mut mola, 9443, &other, 1460);
    talk(&mut mola, PORT, &other, 1460);
    assert!(mola.finish().is_empty());
}

#[test]
fn records_are_found_again_after_a_gap() {
    let first = record(23, &[1; 200]);
    let second = record(23, &[2; 300]);
    let stream = [first, second].concat();
    let reset = || segment(PORT, false, 1000, 0x04, b"");
    let run = |pieces: &[(usize, &[u8])]| {
        let mut mola = wanting(&ALL);
        for (at, piece) in pieces {
            feed(&mut mola, &segment(PORT, true, *at as u32, ACK, piece));
        }
        feed(&mut mola, &reset());
        assert_eq!(mola.connection_stats().buffered_bytes, 0);
        mola.finish()
    };
    let (first, second) = ("client record 23 200", "client record 23 300");
    // Within a record.
    assert_eq!(
        run(&[(0, &stream[..50]), (90, &stream[90..])]),
        [first, second]
    );
    // The next record's header is lost, and what follows is in its middle.
    let third = record(23, &[3; 10]);
    assert_eq!(
        run(&[(0, &stream[..50]), (250, &stream[250..]), (510, &third)]),
        [first, "client record 23 10"]
    );
    // Picked up in the middle.
    assert_eq!(
        run(&[(50, &stream[50..205]), (205, &stream[205..])]),
        [second]
    );

    // Handshake messages after a gap may be anything.
    let hello = record(22, &server_hello([5; 32], false));
    let rest = record(22, &certificates(&[&[9; 100]]));
    let all = [hello, rest].concat();
    assert_eq!(
        run(&[(0, &all[..30]), (40, &all[40..])]),
        ["client record 22 49", "client record 22 110"]
    );
}

#[test]
fn long_messages_are_limited() {
    let long = certificates(&[&vec![7; 100_000]]);
    let records: Vec<u8> = long.chunks(16_000).flat_map(|p| record(22, p)).collect();
    let conversation = [
        (true, record(22, &server_hello([5; 32], false))),
        (true, records),
        (true, record(21, &[2, 40])),
    ];
    let run = |stream_buffer| {
        let limits = ConnectionLimits {
            stream_buffer,
            ..ConnectionLimits::default()
        };
        let mut mola = one(
            Mola::new(registry()).connection_limits(limits),
            Tap::new(Log::new())
                .on(tls::CERTIFICATE, log)
                .on(tls::ALERT, log),
        )
        .unwrap();
        talk(&mut mola, PORT, &conversation, 1460);
        assert_eq!(mola.connection_stats().buffered_bytes, 0);
        mola.finish()
    };
    let alert = "server alert 40";
    assert_eq!(run(200_000), ["server certificate 100000", alert]);
    assert_eq!(run(50_000), [alert]);
}

#[test]
fn damaged_data_does_no_harm() {
    let conversation = full();
    let mut random = 1u64;
    let mut next = |below: usize| {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        (random % below as u64) as usize
    };
    for _ in 0..3000 {
        let mut broken = conversation.clone();
        for _ in 0..=next(4) {
            let data = &mut broken[next(8)].1;
            match next(3) {
                0 => data.truncate(next(data.len()).max(1)),
                _ => {
                    let at = next(data.len().min(400));
                    data[at] = next(256) as u8;
                }
            }
        }
        let mut tap = Tap::new(Log::new());
        for event in ALL {
            tap = tap.on(event, |log: &mut Log, event| {
                event.layer.visit_fields(|field| {
                    std::hint::black_box(field.value());
                });
                log.push(String::new());
            });
        }
        let mut mola = one(Mola::new(registry()), tap).unwrap();
        talk(&mut mola, PORT, &broken, 1 + next(1460));
        mola.tick(Timestamp::from_nanos(0));
        mola.finish();
    }
}

#[test]
fn a_certificate_knows_whose_it_is() {
    let mut mola = one(
        Mola::new(registry()),
        Tap::new(Log::new()).on(tls::CERTIFICATE, |log: &mut Log, event| {
            let Origin::Stream { direction, .. } = event.origin else {
                panic!("not from a stream");
            };
            let connection = event.connection().unwrap();
            log.push(connection.side(direction).to_string());
        }),
    )
    .unwrap();
    talk(&mut mola, PORT, &full(), 1460);
    assert_eq!(mola.finish(), ["10.0.0.2:443", "10.0.0.1:40000"]);
}

/// A tap that notes the events of TLS and HTTP that its filter lets through.
fn going(stream: Option<ProtocolId>) -> Tap<Log> {
    let graph = Graph::build(|g| {
        let tcp = mola_protocols::over_ip(g, mola_protocols::tcp::TCP);
        if let Some(stream) = stream {
            tcp.then(stream);
        }
    });
    let note = |log: &mut Log, event: &mut Notice<'_, ProtocolEvent<'_>>| {
        log.push(event.id.to_string());
    };
    let tap = Tap::new(Log::new()).graph(|g| g.include(graph));
    tap.on(tls::CLIENT_HELLO, note)
        .on(mola_protocols::http::REQUEST, note)
}

#[test]
fn filters_go_on_into_streams() {
    use mola_protocols::http::HTTP;
    let (builder, tls_only) = pair(registry(), Default::default()).tap(going(Some(tls::TLS)));
    let (builder, http_only) = builder.tap(going(Some(HTTP)));
    let (builder, both) = builder.tap(going(None));
    let mut mola = builder.build().unwrap();
    talk(
        &mut mola,
        PORT,
        &[(false, record(22, &client_hello()))],
        1000,
    );
    let request = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".to_vec();
    talk(&mut mola, 80, &[(false, request)], 1000);
    assert_eq!(mola.state_of(tls_only), &["tls.client_hello"]);
    assert_eq!(mola.state_of(http_only), &["http.request"]);
    assert_eq!(mola.state_of(both), &["tls.client_hello", "http.request"]);
}

#[test]
fn stream_nodes_go_by_protocol_alone() {
    let graph = Graph::build(|g| {
        let tcp = mola_protocols::over_ip(g, mola_protocols::tcp::TCP);
        tcp.then(tls::TLS).with(tls::VERSION, 0x0303u16);
    });
    let built = one(
        Mola::new(registry()),
        Tap::new(Log::new()).graph(|g| g.include(graph)),
    );
    assert_eq!(built.err(), Some(BuildError::StreamField(tls::VERSION)));
}

/// IPv4, TCP and TLS, each labelled, and a tap that notes each TLS record with the
/// labels it sees, and drops at `label` after the first one.
fn records_until(label: Option<&'static str>) -> Tap<Log> {
    use mola_protocols::{ipv4, tcp::TCP};
    let graph = Graph::build(|g| {
        g.start(ipv4::IPV4)
            .label("ip")
            .then(TCP)
            .label("tcp")
            .then(tls::TLS)
            .label("tls");
    });
    Tap::new(Log::new()).graph(|g| g.include(graph)).on(
        tls::RECORD,
        move |log: &mut Log, record| {
            let labels: Vec<_> = record.labels().collect();
            let src = record.value_at("ip", ipv4::SRC).map(|v| v.to_string());
            let src = src.unwrap_or_default();
            log.push(format!("{} {src}", labels.join(",")));
            if let Some(label) = label {
                if log.len() == 1 {
                    assert!(record.drop_at(label), "{label} {log:?}");
                }
            }
        },
    )
}

#[test]
fn stream_events_drop_at_labels() {
    // A packet layer makes a rule; TLS, which has no keys, a stream skip.
    for label in ["ip", "tcp", "tls"] {
        let (builder, dropping) =
            pair(registry(), Default::default()).tap(records_until(Some(label)));
        let (builder, all) = builder.tap(records_until(None));
        let mut mola = builder.build().unwrap();
        talk(&mut mola, PORT, &full(), 1000);
        let stats = mola.connection_stats();
        // The labels of packet layers, and their values, from the packet that carried
        // the record.
        assert_eq!(mola.state_of(dropping), &["ip,tcp 10.0.0.1"], "{label}");
        assert_eq!(mola.state_of(all).len(), 10, "{label}");
        // Another tap still follows the connection, so it is not skipped for good.
        assert_eq!(stats.skipped, 0, "{label}");
        let rules = usize::from(label != "tls");
        assert_eq!(stats.drop_rules, rules, "{label}");
    }
}

#[test]
fn dropping_alone_stops_following() {
    let (builder, dropping) = pair(registry(), Default::default()).tap(records_until(Some("tcp")));
    let mut mola = builder.build().unwrap();
    talk(&mut mola, PORT, &full(), 1000);
    assert_eq!(mola.state_of(dropping).len(), 1);
    let stats = mola.connection_stats();
    assert_eq!((stats.skipped, stats.drop_rules), (1, 1));
}

#[test]
fn labels_of_stream_nodes_are_found() {
    use mola_protocols::{ipv4, tcp::TCP};
    let graph = Graph::build(|g| {
        g.start(ipv4::IPV4)
            .label("ip")
            .then(TCP)
            .label("tcp")
            .then(tls::TLS)
            .label("tls");
    });
    let mut mola = one(
        Mola::new(registry()),
        Tap::new(Log::new()).graph(|g| g.include(graph)).on(
            tls::RECORD,
            |log: &mut Log, record| {
                let stack = record.stack();
                let found = |label| match stack.find_label(label) {
                    Some(StackLayer::Packet(layer)) => format!("packet {}", layer.protocol),
                    Some(StackLayer::Stream(layer)) => {
                        format!("stream {layer} {:?}", layer.label())
                    }
                    None => "none".to_string(),
                };
                log.push(format!(
                    "{} / {} / {} / {}",
                    found("ip"),
                    found("tcp"),
                    found("tls"),
                    found("nowhere")
                ));
            },
        ),
    )
    .unwrap();
    talk(&mut mola, PORT, &full(), 1000);
    let log = mola.finish();
    assert_eq!(log.len(), 10);
    assert!(log.iter().all(|line| *line == log[0]), "{log:?}");
    assert_eq!(
        log[0],
        "packet ipv4 / packet tcp / stream tls Some(\"tls\") / none"
    );
}
