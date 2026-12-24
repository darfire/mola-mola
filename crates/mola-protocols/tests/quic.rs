//! QUIC: a recorded connection, whose server has the client start again and then asks for
//! another hello, one with several streams, and handmade packets.

use mola_core::*;

mod common;
#[cfg(feature = "decrypt")]
use common::one;
use common::{One, Pair, pair};
use mola_protocols::{quic, registry};

/// Whether the server sent it, and what.
type Part = (bool, Vec<u8>);
type Log = Vec<String>;

fn recorded() -> Vec<Part> {
    read(include_str!("data/quic.txt"))
}

fn read(lines: &str) -> Vec<Part> {
    let hex = |text: &str| -> Vec<u8> {
        let digits = (0..text.len()).step_by(2);
        digits
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    };
    lines
        .lines()
        .map(|line| (line.starts_with('<'), hex(&line[2..])))
        .collect()
}

fn packet((client, port): (u16, u16), reply: bool, data: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x45, 0];
    packet.extend((28 + data.len() as u16).to_be_bytes());
    packet.extend([0, 1, 0x40, 0, 64, 17, 0, 0]);
    let (hosts, ports) = match reply {
        true => ([10, 0, 0, 2, 10, 0, 0, 1], [port, client]),
        false => ([10, 0, 0, 1, 10, 0, 0, 2], [client, port]),
    };
    packet.extend(hosts);
    packet.extend(ports.map(u16::to_be_bytes).concat());
    packet.extend((8 + data.len() as u16).to_be_bytes());
    packet.extend([0, 0]);
    packet.extend(data);
    packet
}

fn send<'a>(
    mola: &mut One<Log>,
    (client, port): (u16, u16),
    parts: impl IntoIterator<Item = &'a Part>,
) {
    for (reply, data) in parts {
        let packet = packet((client, port), *reply, data);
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

fn run<'a>(builder: Pair<Log>, port: u16, parts: impl IntoIterator<Item = &'a Part>) -> Log {
    let mut mola = builder.build().unwrap();
    send(&mut mola, (40000, port), parts);
    assert!(mola.stats().errors.is_empty());
    mola.finish()
}

/// The type of each packet, and whose.
fn packets() -> Pair<Log> {
    pair(registry(), Default::default()).on(quic::PACKET, |log: &mut Log, packet| {
        let Origin::Stream { direction, .. } = packet.origin else {
            panic!("not in a connection");
        };
        let side = match direction {
            Direction::FromInitiator => '>',
            Direction::FromResponder => '<',
        };
        let kind = packet.value(quic::PACKET_TYPE).unwrap();
        log.push(format!("{side} {kind}"));
    })
}

#[test]
fn every_packet() {
    let parts = recorded();
    let log = run(packets(), 443, &parts);
    assert_eq!(log[..3], ["> initial", "> initial", "< retry"]);
    for kind in ["< initial", "< handshake", "> handshake", "> 1-RTT"] {
        assert!(log.iter().any(|line| line == kind), "{kind}: {log:?}");
    }
    // A datagram can have several.
    assert!(log.len() > parts.len());
    // On another port, it is found by what it looks like.
    assert_eq!(run(packets(), 5000, &parts), log);
}

#[test]
fn identifiers() {
    let builder = pair(registry(), Default::default()).on(quic::PACKET, |log: &mut Log, packet| {
        let mut line = String::new();
        for id in [quic::DESTINATION_ID, quic::SOURCE_ID, quic::TOKEN] {
            let value = packet.value(id).map(|value| value.to_string());
            line += &format!("{} ", value.unwrap_or("-".into()));
        }
        log.push(line);
    });
    let log = run(builder, 443, &recorded());
    let parts = |line: &str| -> Vec<String> { line.split(' ').map(str::to_owned).collect() };
    let (first, retry, again) = (parts(&log[0]), parts(&log[2]), parts(&log[3]));
    assert_eq!((&first[1], &first[2][..]), (&retry[0], "-"));
    // What the server asks for.
    assert_eq!(
        again,
        [
            retry[1].clone(),
            first[1].clone(),
            retry[2].clone(),
            String::new()
        ]
    );
    // Short headers have the identifier that the server chose last.
    let last = parts(log.last().unwrap());
    let server = log
        .iter()
        .map(|line| parts(line))
        .rfind(|p| p[0] == first[1] && p[1] != "-");
    assert_eq!((&last[0], &last[1][..]), (&server.unwrap()[1], "-"));
}

#[test]
fn versions() {
    let first = [&[0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 2, 8, 9, 1, 7][..], &[0; 40]].concat();
    let answer = vec![
        0x80, 0, 0, 0, 0, 1, 7, 2, 8, 9, 0, 0, 0, 1, 0x6b, 0x33, 0x43, 0xcf, 5,
    ];
    let parts = [(false, first), (true, answer)];
    let builder = packets().on(quic::VERSION_NEGOTIATION, |log, packet| {
        packet.visit_fields(|field| {
            if field.id() == quic::SUPPORTED_VERSION {
                log.extend(field.value_name().map(str::to_owned));
            }
        });
    });
    let log = run(builder, 443, &parts);
    assert_eq!(log[..2], ["> unknown", "< version negotiation"]);
    assert_eq!(log.len(), 4);
    assert!(
        log[2].contains("QUIC v1") && log[3].contains("QUIC v2"),
        "{log:?}"
    );
}

/// What is not QUIC is left alone, and nobody is told that it cannot be read.
#[test]
fn other_datagrams() {
    let query = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x01a\0\0\x01\0\x01".to_vec();
    let parts = [(false, query), (true, vec![0x40; 50]), (false, vec![0; 3])];
    let events = || {
        packets().on(STREAM_UNRECOGNIZED, |log, _| {
            log.push("unrecognized".into())
        })
    };
    assert!(run(events(), 53, &parts).is_empty());
    assert!(run(events(), 5000, &parts[1..]).is_empty());
    // Unless it was asked to be QUIC, or anything.
    let guess = events().on(CONNECTION_START, |_, start| start.read_as(Guess));
    assert_eq!(run(guess, 5000, &parts[1..]), ["unrecognized"]);
    // Google's first versions are something else.
    let mut mola = packets().build().unwrap();
    let old = [&[0xc3, b'Q', b'0', b'4', b'6', 0x50][..], &[1; 60]].concat();
    send(&mut mola, (40000, 443), &[(false, old)]);
    assert_eq!(mola.stats().errors.len(), 1);
    assert!(mola.finish().is_empty());
}

#[cfg(feature = "decrypt")]
mod hellos {
    use mola_protocols::tls;

    use super::*;

    const NAME: &str = "host27.example.org";

    fn hellos() -> Pair<Log> {
        pair(registry(), Default::default())
            .on(quic::CLIENT_HELLO, |log: &mut Log, hello| {
                let path: Vec<_> = hello
                    .stack()
                    .from_connection()
                    .protocols()
                    .map(|p| p.protocol.name())
                    .collect();
                assert_eq!(path, ["udp", "quic"]);
                let name = hello.value(quic::SERVER_NAME).unwrap().to_string();
                let mut offers = 0;
                hello.visit_fields(|field| offers += usize::from(field.id() == quic::ALPN));
                log.push(format!("{} {offers}", name.trim_start_matches('x')));
            })
            .on(quic::SERVER_HELLO, |log, hello| {
                let again = hello.value(quic::RANDOM) == Some(tls::RETRY_RANDOM[..].into());
                log.push(if again { "again" } else { "server" }.into());
            })
    }

    fn expected() -> [String; 4] {
        let hello = format!("{NAME} 89");
        [hello.clone(), "again".into(), hello, "server".into()]
    }

    #[test]
    fn recorded_connection() {
        assert_eq!(run(hellos(), 443, &recorded()), expected());
        assert_eq!(run(hellos(), 5000, &recorded()), expected());
    }

    #[test]
    fn repeated_and_swapped() {
        let parts = recorded();
        let twice = parts.iter().flat_map(|part| [part, part]);
        assert_eq!(run(hellos(), 443, twice), expected());
        for at in 0..parts.len() - 1 {
            let mut swapped = parts.clone();
            swapped.swap(at, at + 1);
            let log = run(hellos(), 443, &swapped);
            let names = log.iter().filter(|line| line.starts_with(NAME)).count();
            assert!(names >= 1 && log.len() <= 4, "{at}: {log:?}");
        }
    }

    /// Whatever is missing or damaged, what is reported is right.
    #[test]
    fn lost_and_damaged() {
        let parts = recorded();
        let check = |parts: &[Part]| {
            let mut mola = hellos().build().unwrap();
            send(&mut mola, (40000, 443), parts);
            let log = mola.finish();
            assert!(log.len() <= 4);
            assert!(log.iter().all(|line| expected().contains(line)), "{log:?}");
        };
        for at in 0..parts.len() {
            let mut fewer = parts.clone();
            fewer.remove(at);
            check(&fewer);
            for byte in (0..60)
                .step_by(3)
                .chain((60..parts[at].1.len()).step_by(131))
            {
                let mut damaged = parts.clone();
                if let Some(byte) = damaged[at].1.get_mut(byte) {
                    *byte ^= 0x55;
                }
                check(&damaged);
                damaged[at].1 = parts[at].1.iter().take(byte).copied().collect();
                check(&damaged);
            }
        }
    }

    /// What unfinished connections hold is given back.
    #[test]
    fn memory() {
        let parts = recorded();
        let limits = ConnectionLimits {
            connections: 2,
            stream_memory: 8 << 10,
            ..ConnectionLimits::default()
        };
        let mut mola = hellos().connection_limits(limits).build().unwrap();
        for client in 0..500 {
            // Only the second half of the hello.
            send(&mut mola, (1000 + client, 443), &parts[1..2]);
        }
        send(&mut mola, (40000, 443), &parts);
        send(&mut mola, (40001, 443), &parts);
        assert_eq!(mola.finish(), [expected(), expected()].concat());
    }
}

/// A connection whose client opens four streams, cuts one off, and closes it.
#[cfg(feature = "decrypt")]
mod streams {
    use std::collections::BTreeMap;

    use mola_protocols::keys::KeyLog;

    use super::*;

    /// What each side sent in each stream, and the events.
    type Found = (BTreeMap<(u64, bool), Vec<u8>>, Log);

    fn parts() -> Vec<Part> {
        read(include_str!("data/quic_streams.txt"))
    }

    fn find(parts: &[Part]) -> Found {
        let keys = KeyLog::new();
        keys.add(include_str!("data/quic_keys.txt"));
        let mut registry = registry();
        registry.register_stream(quic::Quic::with_keys(keys));
        let mut builder =
            pair(registry, Default::default()).on(quic::STREAM_DATA, |found: &mut Found, data| {
                let from_server = data.direction == Direction::FromResponder;
                let key = (data.stream_id().unwrap(), from_server);
                let all = found.0.entry(key).or_default();
                assert_eq!(all.len() as u64, data.offset);
                all.extend(&data.bytes[..]);
            });
        for event in [
            quic::STREAM_START,
            quic::STREAM_END,
            quic::STREAM_LOST,
            quic::RESET,
            quic::CLOSE,
            quic::CERTIFICATE,
            quic::ENCRYPTED_EXTENSIONS,
            quic::KEYS_MISSING,
        ] {
            builder = builder.on(event, move |found: &mut Found, notice| {
                let id = notice.stream_id().map(|id| format!(" {id}"));
                let error = notice.value(quic::APPLICATION_ERROR);
                let error = error.map(|error| format!(" ({error})"));
                let parts = [id, error].map(Option::unwrap_or_default).concat();
                found.1.push(format!("{}{parts}", event.name()));
            });
        }
        let mut mola = builder.build().unwrap();
        for (reply, data) in parts {
            mola.process(&Packet {
                number: 0,
                timestamp: None,
                link_type: LinkType::IPV4,
                interface: 0,
                original_len: 28 + data.len() as u32,
                checksums: Checksums::Unknown,
                data: &packet((40000, 443), *reply, data),
            });
        }
        assert_eq!(mola.stats().connections.buffered_bytes, 0);
        mola.finish()
    }

    fn hash(bytes: &[u8]) -> u64 {
        let add = |hash: u64, byte: &u8| (hash ^ u64::from(*byte)).wrapping_mul(0x100_0000_01b3);
        bytes.iter().fold(0xcbf2_9ce4_8422_2325, add)
    }

    #[test]
    fn a_skipped_stream_goes_quiet() {
        let keys = KeyLog::new();
        keys.add(include_str!("data/quic_keys.txt"));
        let mut registry = registry();
        registry.register_stream(quic::Quic::with_keys(keys));
        type Seen = (BTreeMap<u64, usize>, Log);
        let mut mola = one(
            Mola::new(registry),
            Tap::new(Seen::default())
                .on(quic::STREAM_START, |seen: &mut Seen, start| {
                    let id = start.stream_id().unwrap();
                    seen.1.push(format!("start {id}"));
                    if id == 0 {
                        start.stream().unwrap().skip();
                    }
                })
                .on(quic::STREAM_END, |seen, end| {
                    seen.1.push(format!("end {}", end.stream_id().unwrap()));
                })
                .on(quic::STREAM_DATA, |seen, data| {
                    *seen.0.entry(data.stream_id().unwrap()).or_default() += data.bytes.len();
                }),
        )
        .unwrap();
        for (reply, data) in parts() {
            mola.process(&Packet {
                number: 0,
                timestamp: None,
                link_type: LinkType::IPV4,
                interface: 0,
                original_len: 28 + data.len() as u32,
                checksums: Checksums::Unknown,
                data: &packet((40000, 443), reply, &data),
            });
        }
        let stats = mola.stats().connections;
        let (bytes, log) = mola.finish();
        assert!(!bytes.contains_key(&0), "{bytes:?}");
        assert_eq!(bytes.get(&8), Some(&(1257 * 2)));
        assert!(log.contains(&"start 0".to_owned()));
        assert!(!log.contains(&"end 0".to_owned()), "{log:?}");
        assert!(log.contains(&"end 8".to_owned()), "{log:?}");
        assert_eq!(stats.streams_skipped, 1);
        assert_eq!(stats.buffered_bytes, 0);
    }

    #[test]
    fn recorded_streams() {
        let (streams, log) = find(&parts());
        // As the programs at both ends say.
        let sent = [
            (0, false, 300, 0x634b_6384_6593_87b8),
            (0, true, 300, 0x2004_21f0_0d11_6862),
            (2, false, 1913, 0x5e86_575c_f98d_c9dc),
            (3, true, 700, 0x2404_42a8_719e_b397),
            (8, false, 1257, 0x9089_cdf7_6e84_685c),
            (8, true, 1257, 0x4820_ef53_9916_6e50),
        ];
        for (id, from_server, len, sum) in sent {
            let bytes = &streams[&(id, from_server)];
            assert_eq!((bytes.len(), hash(bytes)), (len, sum), "{id} {from_server}");
        }
        for line in [
            "encrypted_extensions",
            "certificate",
            "reset 4 (55)",
            "stream_end 0",
            "stream_end 2",
            "stream_end 3",
            "stream_end 8",
            "close (99)",
        ] {
            let count = log.iter().filter(|l| *l == line).count();
            assert_eq!(count, 1, "{line}: {log:?}");
        }
    }

    /// Whatever is missing or damaged, what is found of each stream is right.
    #[test]
    fn lost_and_damaged() {
        let parts = parts();
        let (whole, _) = find(&parts);
        let check = |parts: &[Part]| {
            let (streams, _) = find(parts);
            for (key, bytes) in streams {
                assert!(whole[&key].starts_with(&bytes), "{key:?}");
            }
        };
        for at in 0..parts.len() {
            let mut other = parts.clone();
            other.remove(at);
            check(&other);
            let len = parts[at].1.len();
            for byte in (0..30).step_by(4).chain((30..len).step_by(301)) {
                let mut other = parts.clone();
                if let Some(byte) = other[at].1.get_mut(byte) {
                    *byte ^= 0x55;
                }
                check(&other);
                other[at].1.truncate(byte);
                check(&other);
            }
            if at > 0 {
                let mut other = parts.clone();
                other.swap(at, at - 1);
                check(&other);
            }
        }
    }
}
