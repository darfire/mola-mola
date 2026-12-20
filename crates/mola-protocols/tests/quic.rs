//! QUIC: a recorded connection, whose server has the client start again and then asks for
//! another hello, and handmade packets.

use mola_core::*;
use mola_protocols::{quic, registry};

/// Whether the server sent it, and what.
type Part = (bool, Vec<u8>);
type Log = Vec<String>;

fn recorded() -> Vec<Part> {
    let hex = |text: &str| -> Vec<u8> {
        let digits = (0..text.len()).step_by(2);
        digits
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    };
    include_str!("data/quic.txt")
        .lines()
        .map(|line| (line.starts_with('<'), hex(&line[2..])))
        .collect()
}

fn send<'a>(
    mola: &mut Mola<Log>,
    (client, port): (u16, u16),
    parts: impl IntoIterator<Item = &'a Part>,
) {
    for (reply, data) in parts {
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
        mola.process(&Packet {
            number: 0,
            timestamp: None,
            link_type: LinkType::IPV4,
            interface: 0,
            original_len: packet.len() as u32,
            data: &packet,
        });
    }
}

fn run<'a>(builder: Builder<Log>, port: u16, parts: impl IntoIterator<Item = &'a Part>) -> Log {
    let mut mola = builder.build(Log::new()).unwrap();
    send(&mut mola, (40000, port), parts);
    assert!(mola.stats().errors.is_empty());
    mola.finish()
}

/// The type of each packet, and whose.
fn packets() -> Builder<Log> {
    Mola::new(registry()).on(quic::PACKET, |log: &mut Log, packet| {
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
    let builder = Mola::new(registry()).on(quic::PACKET, |log: &mut Log, packet| {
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
    let mut mola = packets().build(Log::new()).unwrap();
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

    fn hellos() -> Builder<Log> {
        Mola::new(registry())
            .on(tls::CLIENT_HELLO, |log: &mut Log, hello| {
                let path: Vec<_> = hello.path().iter().map(|p| p.protocol.name()).collect();
                assert_eq!(path, ["udp", "quic", "tls"]);
                let name = hello.value(tls::SERVER_NAME).unwrap().to_string();
                let mut offers = 0;
                hello.visit_fields(|field| offers += usize::from(field.id() == tls::ALPN));
                log.push(format!("{} {offers}", name.trim_start_matches('x')));
            })
            .on(tls::SERVER_HELLO, |log, hello| {
                let again = hello.value(tls::RANDOM) == Some(tls::RETRY_RANDOM[..].into());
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
            let mut mola = hellos().build(Log::new()).unwrap();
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
        let mut mola = hellos()
            .connection_limits(limits)
            .build(Log::new())
            .unwrap();
        for client in 0..500 {
            // Only the second half of the hello.
            send(&mut mola, (1000 + client, 443), &parts[1..2]);
        }
        send(&mut mola, (40000, 443), &parts);
        send(&mut mola, (40001, 443), &parts);
        assert_eq!(mola.finish(), [expected(), expected()].concat());
    }
}
