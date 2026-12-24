//! Decryption of TLS, in connections that were recorded between OpenSSL's client and
//! server.

#![cfg(feature = "decrypt")]

use std::sync::Arc;

use mola_core::*;

mod common;
use common::{One, Pair, pair};
use mola_protocols::keys::KeyLog;
use mola_protocols::tls::{self, Tls};
use mola_protocols::{http, http2, ipv4, registry, tcp};

/// The secrets, then what each side sent.
struct Recording {
    keys: String,
    parts: Vec<(bool, Vec<u8>)>,
}

fn recording(text: &str) -> Recording {
    let (mut keys, mut parts) = (String::new(), Vec::new());
    for line in text.lines() {
        let Some(hex) = line.strip_prefix("< ").or(line.strip_prefix("> ")) else {
            keys.extend([line, "\n"]);
            continue;
        };
        let byte = |i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap();
        let data = (0..hex.len()).step_by(2).map(byte).collect();
        parts.push((line.starts_with('>'), data));
    }
    Recording { keys, parts }
}

fn aes128() -> Recording {
    recording(include_str!("data/tls13_aes128.txt"))
}

/// With another hello, padding, and keys that change. The server sends back every line
/// reversed.
fn update() -> Recording {
    recording(include_str!("data/tls13_update.txt"))
}

fn packet(reply: bool, seq: u32, data: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x45, 0];
    packet.extend((40 + data.len() as u16).to_be_bytes());
    packet.extend([0, 1, 0x40, 0, 64, 6, 0, 0, 10, 0, 0]);
    let (from, src, dst) = match reply {
        true => ([2, 10, 0, 0, 1], 443u16, 40000u16),
        false => ([1, 10, 0, 0, 2], 40000, 443),
    };
    packet.extend(from);
    packet.extend(src.to_be_bytes());
    packet.extend(dst.to_be_bytes());
    packet.extend(seq.to_be_bytes());
    packet.extend([0, 0, 0, 0, 0x50, 0x10, 0x20, 0, 0, 0, 0, 0]);
    packet.extend(data);
    packet
}

type Log = Vec<String>;

/// Feeds a connection, `size` bytes at a time, without those that are `lost`.
fn talk(mola: &mut One<Log>, parts: &[(bool, Vec<u8>)], size: usize, lost: impl Fn(usize) -> bool) {
    talk_from(mola, [1; 2], parts, size, lost);
}

/// The same from some sequence numbers on. Returns the next ones.
fn talk_from(
    mola: &mut One<Log>,
    mut next: [u32; 2],
    parts: &[(bool, Vec<u8>)],
    size: usize,
    lost: impl Fn(usize) -> bool,
) -> [u32; 2] {
    for (i, (reply, data)) in parts.iter().enumerate() {
        for piece in data.chunks(size) {
            let seq = &mut next[usize::from(*reply)];
            let data = packet(*reply, *seq, piece);
            *seq += piece.len() as u32;
            if !lost(i) {
                mola.process(&Packet {
                    number: 0,
                    timestamp: None,
                    link_type: LinkType::IPV4,
                    interface: 0,
                    original_len: data.len() as u32,
                    checksums: Checksums::Unknown,
                    data: &data,
                });
            }
        }
    }
    next
}

type TlsNode<'g> = Node<'g, Log, Tls>;

fn key_log(keys: &str) -> Arc<KeyLog> {
    let log = KeyLog::new();
    log.add(keys);
    Arc::new(log)
}

/// TLS over TCP, which knows these secrets, its node set up by `setup`.
fn knowing(keys: &str, setup: impl for<'g> FnOnce(TlsNode<'g>) -> TlsNode<'g>) -> Pair<Log> {
    let keys = key_log(keys);
    pair(registry(), Default::default()).graph(|g| {
        g.start(ipv4::Ipv4)
            .then(tcp::Tcp)
            .then_with(Tls::with_keys(keys), setup);
    })
}

fn run(builder: Pair<Log>, recording: &Recording, size: usize) -> (Log, Stats) {
    let mut mola = builder.build().unwrap();
    talk(&mut mola, &recording.parts, size, |_| false);
    let stats = mola.stats();
    (mola.finish(), stats)
}

fn side(origin: &Origin<'_>) -> char {
    let (Origin::Stream { direction, .. } | Origin::Inner { direction, .. }) = origin else {
        panic!("not from a stream: {origin:?}");
    };
    match direction {
        Direction::FromInitiator => '<',
        Direction::FromResponder => '>',
    }
}

/// Logs an event with some of its fields.
fn log(log: &mut Log, event: &mut Notice<'_, ProtocolEvent<'_>>) {
    let mut line = format!("{} {}", side(&event.origin), event.id.name());
    for id in [
        tls::SERVER_NAME,
        tls::ALPN,
        tls::ALERT_DESCRIPTION,
        http::TARGET,
        http::STATUS,
    ] {
        event.layer.visit_fields(|field| {
            if field.id() == id {
                line += &format!(" {}", field.value());
            }
        });
    }
    log.push(line);
}

/// Logs decrypted bytes. Those that follow each other are put together.
fn log_data(log: &mut Log, data: &mut Notice<'_, StreamData<'_>>) {
    assert!(matches!(data.origin, Origin::Inner { .. }));
    assert_eq!(data.stack().from_connection().to_string(), "tcp > tls");
    let start = format!("{} ", side(&data.origin));
    let text = String::from_utf8_lossy(&data.bytes).into_owned();
    match log.last_mut().filter(|last| last.starts_with(&start)) {
        Some(last) => last.push_str(&text),
        None => log.push(start + &text),
    }
}

/// Reads what TLS, which knows `keys`, decrypted as HTTP/1.1 or HTTP/2, whichever it
/// looks like. Logs what TLS hands over or cannot, and HTTP/1.1, and what `more` adds
/// to the node of TLS.
fn reading(keys: Arc<KeyLog>, more: impl for<'g> FnOnce(TlsNode<'g>) -> TlsNode<'g>) -> Pair<Log> {
    pair(registry(), Default::default()).graph(|g| {
        let tls = g
            .start(ipv4::Ipv4)
            .then(tcp::Tcp)
            .then_with(Tls::with_keys(keys), |n| {
                more(n.on(tls::DECRYPTED, log).on(tls::KEYS_MISSING, log))
            });
        tls.branch()
            .then(http::Http::new())
            .on(http::REQUEST, log)
            .on(http::RESPONSE, log)
            .on(http::END, log);
        tls.branch().then(http2::Http2::new());
    })
}

#[test]
fn http_inside_of_every_cipher() {
    for text in [
        include_str!("data/tls13_aes128.txt"),
        include_str!("data/tls13_aes256.txt"),
        include_str!("data/tls13_chacha20.txt"),
        include_str!("data/tls12_aes128.txt"),
        include_str!("data/tls12_aes256.txt"),
        include_str!("data/tls12_chacha20.txt"),
        // Without certificates, and the server finishes first.
        include_str!("data/tls12_resumed.txt"),
    ] {
        let recording = recording(text);
        let expected = [
            // The client offers h2 too.
            "< decrypted example.org http/1.1",
            "< request /index.html",
            "< end",
            "> response 200",
            "> end",
        ];
        for size in [1, 7, 100, 1400] {
            let builder = reading(key_log(&recording.keys), |n| n);
            let (found, stats) = run(builder, &recording, size);
            assert_eq!(found, expected, "in pieces of {size}");
            assert_eq!(stats.errors, []);
        }
    }
}

#[test]
fn tls_1_2_with_late_or_wrong_secrets() {
    let recording = recording(include_str!("data/tls12_aes128.txt"));
    let missing = "< keys_missing example.org h2 http/1.1";
    let (found, stats) = run(reading(key_log(""), |n| n), &recording, 1400);
    assert_eq!((found, stats.errors), (vec![missing.to_string()], vec![]));
    // All but the last digit.
    let wrong = recording.keys.trim_end();
    let last = if wrong.ends_with('0') { "1" } else { "0" };
    let wrong = [&wrong[..wrong.len() - 1], last].concat();
    let found = run(reading(key_log(&wrong), |n| n), &recording, 1400).0;
    assert!(found.is_empty(), "{found:?}");
    // The first encrypted records are already over.
    let log = Arc::new(KeyLog::new());
    let mut mola = reading(Arc::clone(&log), |n| n).build().unwrap();
    let (first, rest) = recording.parts.split_at(4);
    let next = talk_from(&mut mola, [1; 2], first, 1400, |_| false);
    log.add(&recording.keys);
    talk_from(&mut mola, next, rest, 1400, |_| false);
    let found = mola.finish();
    assert_eq!(found[..2], [missing, "< decrypted example.org http/1.1"]);
    assert_eq!(found.len(), 6, "{found:?}");
}

#[test]
fn old_ciphers_stay_encrypted() {
    let recording = recording(include_str!("data/tls12_cbc.txt"));
    let builder = reading(key_log(&recording.keys), |n| n.on(tls::CERTIFICATE, log));
    let (found, stats) = run(builder, &recording, 1400);
    assert_eq!(
        (found, stats.errors),
        (vec!["> certificate".into()], vec![])
    );
}

#[test]
fn keys_that_change() {
    let recording = update();
    let builder = || knowing(&recording.keys, |n| n.on(tls::STREAM_DATA, log_data));
    let expected = ["< first\n", "> tsrif\n", "< second\n", "> dnoces\n"];
    for size in [1, 64, 1400] {
        let (found, stats) = run(builder(), &recording, size);
        assert_eq!(found, expected, "in pieces of {size}");
        assert_eq!(
            (stats.errors, stats.connections.buffered_bytes),
            (vec![], 0)
        );
    }
    // Also with panics caught, which wraps every dissector.
    let keys = key_log(&recording.keys);
    let catching = pair(registry(), Default::default()).graph(|g| {
        g.on(PANICKED, |_, _| panic!("there is none"));
        g.start(ipv4::Ipv4)
            .then(tcp::Tcp)
            .then(Tls::with_keys(keys))
            .on(tls::STREAM_DATA, log_data);
    });
    assert_eq!(run(catching, &recording, 1400).0, expected);
}

#[test]
fn the_encrypted_part_of_the_handshake() {
    let recording = aes128();
    let builder = |keys: &str| {
        knowing(keys, |n| {
            n.on(tls::CLIENT_HELLO, log)
                .on(tls::ENCRYPTED_EXTENSIONS, log)
                .on(tls::CERTIFICATE, log)
                .on(tls::CERTIFICATE, |log: &mut Log, message| {
                    let der = message.value(tls::CERTIFICATE_DER).unwrap();
                    let Value::Bytes(der) = der.borrowed() else {
                        panic!("not bytes");
                    };
                    // A sequence, of as many bytes as there are.
                    let len = usize::from(u16::from_be_bytes([der[2], der[3]]));
                    assert_eq!((&der[..2], der.len()), (&[0x30, 0x82][..], len + 4));
                    log.push("certificate".into());
                })
        })
    };
    let hello = "< client_hello example.org h2 http/1.1";
    let expected = [
        hello,
        "> encrypted_extensions http/1.1",
        "> certificate",
        "certificate",
    ];
    for size in [1, 1400] {
        let (found, stats) = run(builder(&recording.keys), &recording, size);
        assert_eq!(found, expected);
        assert_eq!(stats.connections.buffered_bytes, 0);
    }
    assert_eq!(run(builder(""), &recording, 1400).0, [hello]);
}

/// Without the lines of some secrets.
fn without(keys: &str, label: &str) -> String {
    let lines = keys.lines().filter(|line| !line.contains(label));
    lines.flat_map(|line| [line, "\n"]).collect()
}

#[test]
fn missing_secrets() {
    let recording = aes128();
    let missing = "< keys_missing example.org h2 http/1.1";
    let found = run(reading(key_log(""), |n| n), &recording, 1400).0;
    assert_eq!(found, [missing]);
    // Those for data are enough, but do not say what the server chose.
    let keys = without(&recording.keys, "HANDSHAKE");
    let found = run(reading(key_log(&keys), |n| n), &recording, 1400).0;
    assert_eq!(found[..2], [missing, "< decrypted example.org"]);
    assert_eq!(found[2..].len(), 4, "{found:?}");
    // Only one side.
    let keys = without(&recording.keys, "SERVER_TRAFFIC");
    let found = run(reading(key_log(&keys), |n| n), &recording, 1400).0;
    assert!(found.contains(&"< request /index.html".into()), "{found:?}");
    assert!(!found.contains(&"> response 200".into()), "{found:?}");
    // A wrong one.
    let other = without(&recording.keys, "SERVER_TRAFFIC")
        .replace("SERVER_HANDSHAKE_TRAFFIC_SECRET", "SERVER_TRAFFIC_SECRET_0");
    let (found, _) = run(reading(key_log(&other), |n| n), &recording, 1400);
    assert!(!found.contains(&"> response 200".into()), "{found:?}");
}

#[test]
fn secrets_can_come_a_little_late() {
    let recording = aes128();
    let log = Arc::new(KeyLog::new());
    let mut mola = reading(Arc::clone(&log), |n| n).build().unwrap();
    // The client's and the server's hellos, with the start of what is encrypted.
    let (first, rest) = recording.parts.split_at(2);
    let next = talk_from(&mut mola, [1; 2], first, 1400, |_| false);
    assert_eq!(mola.state().len(), 1, "{:?}", mola.state());
    log.add(&recording.keys);
    talk_from(&mut mola, next, rest, 1400, |_| false);
    let found = mola.finish();
    for line in ["< decrypted example.org", "< request /index.html"] {
        assert!(found.contains(&line.into()), "{found:?}");
    }
    assert!(found.contains(&"> response 200".into()), "{found:?}");
}

#[test]
fn lost_bytes_end_one_side() {
    let recording = update();
    // The server's first line.
    let lost = |(reply, data): &(bool, Vec<u8>)| *reply && data.starts_with(&[23, 3, 3, 0, 23]);
    let lost = recording.parts.iter().position(lost).unwrap();
    let mut mola = knowing(&recording.keys, |n| n.on(tls::STREAM_DATA, log_data))
        .build()
        .unwrap();
    talk(&mut mola, &recording.parts, 1400, |i| i == lost);
    let found = mola.finish();
    assert!(!found.concat().contains("tsrif"), "{found:?}");
    let client: String = found.iter().filter_map(|l| l.strip_prefix("< ")).collect();
    assert_eq!(client, "first\nsecond\n");
    assert!(!found.concat().contains("dnoces"), "{found:?}");
}

#[test]
fn damaged_records_do_no_harm() {
    damage(include_str!("data/tls13_aes128.txt"));
    damage(include_str!("data/tls12_aes256.txt"));
}

fn damage(text: &str) {
    let Recording { keys, parts } = recording(text);
    let mut seed = 7u64;
    let mut random = |below: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed as usize % below
    };
    let good = reading(key_log(&keys), |n| n.on(tls::STREAM_DATA, log_data));
    let good = run(
        good,
        &recording(include_str!("data/tls13_aes128.txt")),
        1400,
    );
    let mut complete = 0;
    for _ in 0..300 {
        let mut parts = parts.clone();
        let part = random(parts.len());
        let at = random(parts[part].1.len());
        parts[part].1[at] ^= 1 << random(8);
        let builder = reading(key_log(&keys), |n| n.on(tls::STREAM_DATA, log_data));
        let damaged = Recording {
            keys: String::new(),
            parts,
        };
        let (found, stats) = run(builder, &damaged, 1400);
        complete += usize::from(found == good.0);
        assert!(stats.connections.buffered_bytes < 70_000);
    }
    assert!(complete < 150, "damage must show: {complete}");
}

#[test]
fn only_as_much_as_is_wanted() {
    let recording = aes128();
    // The application does not want to look inside: nothing comes after TLS.
    let builder = knowing(&recording.keys, |n| n.on(tls::DECRYPTED, log));
    let expected = ["< decrypted example.org http/1.1"];
    assert_eq!(run(builder, &recording, 1400).0, expected);
    // Without keys, it is the same as without decryption.
    let builder = pair(registry(), Default::default()).graph(|g| {
        g.start(ipv4::Ipv4)
            .then(tcp::Tcp)
            .then(Tls::new())
            .on(tls::DECRYPTED, log)
            .on(tls::KEYS_MISSING, log)
            .on(tls::STREAM_DATA, log_data);
    });
    assert!(run(builder, &recording, 1400).0.is_empty());
}

/// Every request of a browser, usually.
#[test]
fn http2_inside() {
    let recording = recording(include_str!("data/http2_tls.txt"));
    let keys = key_log(&recording.keys);
    let builder = pair(registry(), Default::default()).graph(|g| {
        let tls = g
            .start(ipv4::Ipv4)
            .then(tcp::Tcp)
            .then(Tls::with_keys(keys));
        tls.branch().then(http::Http::new());
        tls.branch()
            .then(http2::Http2::new())
            .on(http2::REQUEST, |log: &mut Log, request| {
                let target = http::value(request, http::TARGET).unwrap();
                log.push(format!("{} {target}", request.stack().from_connection()));
            });
    });
    let (found, stats) = run(builder, &recording, 1400);
    assert_eq!(stats.errors, []);
    let paths = [
        "/first",
        "/large",
        "/echo",
        "/none",
        "/trailers",
        "/a?b=c%20d",
        "/reset",
        "/first",
    ];
    let expected = (0..).zip(paths);
    let expected =
        expected.map(|(i, path)| format!("tcp > tls > http2 > http2[{}] {path}", 2 * i + 1));
    assert_eq!(found, expected.collect::<Vec<_>>());
}

/// TLS says what it hands over by the application protocol that both sides agreed on.
#[test]
fn tls_names_the_agreed_protocol() {
    for (recording, named) in [
        (aes128(), http::HTTP),
        (recording(include_str!("data/http2_tls.txt")), http2::HTTP2),
    ] {
        let builder = knowing(&recording.keys, |n| {
            n.on(tls::DECRYPTED, |log: &mut Log, inside| {
                let named = Tls::new().handed_over(tls::DECRYPTED.id(), &inside.layer);
                log.push(format!("{named:?}"));
            })
        });
        let found = run(builder, &recording, 1400).0;
        assert_eq!(found, [format!("{:?}", Some(named))]);
    }
}
